// Copyright (c) 2026 bosonnetwork.io
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use boson_api::{CryptoIdentity, Id, Identity};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot};
use tokio::time::timeout;

use crate::channel::ChannelSpawnParams;
use crate::ice::select_local_bind_addresses;
use crate::tests::mock_turn::MockTurnServer;
use crate::{
    BoxFuture, ChannelError, ChannelState, CongestionControl, DataChannel, DataChannelConfig,
    ErrorCode, IceServer, IceServerProvider, IncomingSignal, Result, SignalMessage, SignalType,
    SignalingChannel, StaticIceServerProvider,
};

type SignalHook = Arc<dyn Fn(&Id, &Id, SignalMessage) -> Option<SignalMessage> + Send + Sync>;

struct InMemoryBus {
    peers: Mutex<HashMap<Id, Vec<mpsc::UnboundedSender<IncomingSignal>>>>,
    hook: Mutex<Option<SignalHook>>,
    sent_log: Mutex<Vec<(Id, Id, SignalType)>>,
}

impl InMemoryBus {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            peers: Mutex::new(HashMap::new()),
            hook: Mutex::new(None),
            sent_log: Mutex::new(Vec::new()),
        })
    }

    fn set_hook(&self, hook: SignalHook) {
        *self.hook.lock().unwrap() = Some(hook);
    }

    fn channel_for(self: &Arc<Self>, peer_id: Id) -> Arc<InMemorySignalingChannel> {
        Arc::new(InMemorySignalingChannel {
            local_id: peer_id,
            bus: self.clone(),
        })
    }

    fn deliver(&self, from: Id, to: Id, msg: SignalMessage) {
        self.sent_log
            .lock()
            .unwrap()
            .push((from, to, msg.signal_type()));
        let hook = self.hook.lock().unwrap().clone();
        let effective = match hook {
            Some(f) => match f(&from, &to, msg) {
                Some(m) => m,
                None => return,
            },
            None => msg,
        };
        let senders = self
            .peers
            .lock()
            .unwrap()
            .get(&to)
            .cloned()
            .unwrap_or_default();
        for tx in senders {
            let _ = tx.send(IncomingSignal {
                from,
                message: effective.clone(),
            });
        }
    }

    fn count_signal_type(&self, ty: SignalType) -> usize {
        self.sent_log
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, _, t)| *t == ty)
            .count()
    }
}

struct InMemorySignalingChannel {
    local_id: Id,
    bus: Arc<InMemoryBus>,
}

impl SignalingChannel for InMemorySignalingChannel {
    fn send(&self, remote_peer_id: Id, message: SignalMessage) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            self.bus.deliver(self.local_id, remote_peer_id, message);
            Ok(())
        })
    }

    fn subscribe_messages(&self) -> mpsc::UnboundedReceiver<IncomingSignal> {
        let (tx, rx) = mpsc::unbounded_channel();
        self.bus
            .peers
            .lock()
            .unwrap()
            .entry(self.local_id)
            .or_default()
            .push(tx);
        rx
    }
}

fn require_usable_host_ip() -> bool {
    !select_local_bind_addresses(&DataChannelConfig::default()).is_empty()
}

fn test_config() -> DataChannelConfig {
    DataChannelConfig::builder()
        .connect_timeout(Duration::from_secs(10))
        .keepalive_interval(Duration::from_secs(5))
        .require_identity_binding(false)
        .build()
        .unwrap()
}

fn deterministic_payload(len: usize, seed: u8) -> Vec<u8> {
    let mut out = vec![0u8; len];
    let mut state: u64 = 0x9e37_79b9_7f4a_7c15 ^ (seed as u64);
    for b in &mut out {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
        *b = (state >> 56) as u8;
    }
    out
}

fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().into()
}

struct TestPair {
    alice: DataChannel,
    bob: DataChannel,
    bus: Arc<InMemoryBus>,
    _routers: Vec<tokio::task::JoinHandle<()>>,
}

async fn spawn_connected_pair(
    alice_cfg: DataChannelConfig,
    bob_cfg: DataChannelConfig,
    alice_app_data: Option<Vec<u8>>,
    bob_app_data: Option<Vec<u8>>,
    hook: Option<SignalHook>,
) -> TestPair {
    let alice_id = Arc::new(CryptoIdentity::random());
    let bob_id = Arc::new(CryptoIdentity::random());
    let bus = InMemoryBus::new();
    if let Some(h) = hook {
        bus.set_hook(h);
    }

    let alice_sig: Arc<dyn SignalingChannel> = bus.channel_for(*alice_id.id());
    let bob_sig: Arc<dyn SignalingChannel> = bus.channel_for(*bob_id.id());
    let mut alice_rx = alice_sig.subscribe_messages();
    let mut bob_rx = bob_sig.subscribe_messages();

    let empty_ice: Arc<dyn crate::IceServerProvider> =
        Arc::new(StaticIceServerProvider::new(Vec::new()));

    let alice = DataChannel::spawn(ChannelSpawnParams {
        device_identity: alice_id.clone(),
        remote_peer_id: *bob_id.id(),
        session_id: "test-session-0001".to_owned(),
        offerer: true,
        tie_breaker: 1001,
        config: alice_cfg,
        local_app_data: alice_app_data,
        initial_offer: None,
        signaling: alice_sig,
        ice_server_provider: empty_ice.clone(),
        on_terminate: None,
    })
    .expect("spawn alice");

    let alice_for_router = alice.clone();
    let alice_router = tokio::spawn(async move {
        while let Some(inc) = alice_rx.recv().await {
            alice_for_router.handle_signal(inc.message);
        }
    });

    let (bob_tx, bob_ready_rx) = oneshot::channel();
    let bob_id_for_router = bob_id.clone();
    let alice_peer_id = *alice_id.id();
    let bob_router = tokio::spawn(async move {
        let mut bob_chan: Option<DataChannel> = None;
        let mut bob_tx = Some(bob_tx);
        while let Some(inc) = bob_rx.recv().await {
            if bob_chan.is_none() && inc.message.signal_type() == SignalType::Offer {
                let ch = DataChannel::spawn(ChannelSpawnParams {
                    device_identity: bob_id_for_router.clone(),
                    remote_peer_id: alice_peer_id,
                    session_id: inc.message.session_id().to_owned(),
                    offerer: false,
                    tie_breaker: 2002,
                    config: bob_cfg.clone(),
                    local_app_data: bob_app_data.clone(),
                    initial_offer: Some(inc.message),
                    signaling: bob_sig.clone(),
                    ice_server_provider: empty_ice.clone(),
                    on_terminate: None,
                })
                .expect("spawn bob");
                if let Some(tx) = bob_tx.take() {
                    let _ = tx.send(ch.clone());
                }
                bob_chan = Some(ch);
            } else if let Some(ref ch) = bob_chan {
                ch.handle_signal(inc.message);
            }
        }
    });

    let bob = timeout(Duration::from_secs(5), bob_ready_rx)
        .await
        .expect("bob offer timed out")
        .expect("bob channel dropped");

    let res = timeout(Duration::from_secs(10), async {
        let (ar, br) = tokio::join!(alice.when_ready(), bob.when_ready());
        ar.expect("alice ready");
        br.expect("bob ready");
    })
    .await;
    if res.is_err() {
        let log = bus.sent_log.lock().unwrap().clone();
        panic!(
            "handshake timed out: alice_state={:?} bob_state={:?} alice_pair={:?} bob_pair={:?} signals={:?}",
            alice.state(),
            bob.state(),
            alice.selected_pair(),
            bob.selected_pair(),
            log
        );
    }

    TestPair {
        alice,
        bob,
        bus,
        _routers: vec![alice_router, bob_router],
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_bidi_and_uni_streams_echo_and_split() {
    if !require_usable_host_ip() {
        return;
    }

    let cfg = DataChannelConfig::builder()
        .alpn("boson-test/1")
        .connect_timeout(Duration::from_secs(10))
        .require_identity_binding(false)
        .build()
        .unwrap();
    let pair = spawn_connected_pair(
        cfg.clone(),
        cfg,
        Some(b"offer-app-data".to_vec()),
        Some(b"answer-app-data".to_vec()),
        None,
    )
    .await;

    assert_eq!(pair.alice.state(), ChannelState::Connected);
    assert_eq!(pair.bob.state(), ChannelState::Connected);
    assert_eq!(pair.alice.negotiated_alpn(), "boson-test/1");
    assert_eq!(pair.bob.negotiated_alpn(), "boson-test/1");
    assert_eq!(pair.alice.local_app_data(), Some(&b"offer-app-data"[..]));
    assert_eq!(
        pair.alice.remote_app_data().as_deref(),
        Some(&b"answer-app-data"[..])
    );
    assert_eq!(
        pair.bob.remote_app_data().as_deref(),
        Some(&b"offer-app-data"[..])
    );
    let sp = pair.alice.selected_pair().expect("selected pair set");
    assert!(!sp.is_relayed());

    // 1. Bidirectional stream opened by Alice (offerer = QUIC server -> stream ID 1).
    let alice_bidi = pair.alice.open_stream().await.unwrap();
    assert_eq!(alice_bidi.id(), 1);
    assert!(alice_bidi.is_bidirectional());
    assert!(alice_bidi.is_locally_initiated());
    assert!(alice_bidi.is_readable());
    assert!(alice_bidi.is_writable());

    let (mut a_recv, mut a_send) = alice_bidi.into_split();
    let alice_write_task = tokio::spawn(async move {
        a_send.write_all(b"hello from alice").await.unwrap();
        a_send.shutdown().await.unwrap();
    });

    let mut bob_bidi = timeout(Duration::from_secs(5), pair.bob.accept_stream())
        .await
        .unwrap()
        .expect("bob accept bidi");
    assert_eq!(bob_bidi.id(), 1);
    assert!(bob_bidi.is_bidirectional());
    assert!(!bob_bidi.is_locally_initiated());

    let mut got = Vec::new();
    bob_bidi.read_to_end(&mut got).await.unwrap();
    assert_eq!(got, b"hello from alice");
    bob_bidi.write_all(b"echo from bob").await.unwrap();
    bob_bidi.shutdown().await.unwrap();

    alice_write_task.await.unwrap();
    let mut alice_got = Vec::new();
    a_recv.read_to_end(&mut alice_got).await.unwrap();
    assert_eq!(alice_got, b"echo from bob");

    // 2. Unidirectional stream opened by Bob (answerer = QUIC client -> stream ID 2).
    let mut bob_uni = pair.bob.open_uni_stream().await.unwrap();
    assert_eq!(bob_uni.id(), 2);
    assert!(!bob_uni.is_bidirectional());
    bob_uni.write_all(b"uni payload from bob").await.unwrap();
    bob_uni.shutdown().await.unwrap();

    let mut alice_uni = timeout(Duration::from_secs(5), pair.alice.accept_stream())
        .await
        .unwrap()
        .expect("alice accept uni");
    assert_eq!(alice_uni.id(), 2);
    assert!(!alice_uni.is_bidirectional());
    assert!(alice_uni.is_readable());
    assert!(!alice_uni.is_writable());
    let mut uni_buf = Vec::new();
    alice_uni.read_to_end(&mut uni_buf).await.unwrap();
    assert_eq!(uni_buf, b"uni payload from bob");

    // 3. Unidirectional stream opened by Alice (offerer = QUIC server -> stream ID 3).
    let mut alice_uni_out = pair.alice.open_uni_stream().await.unwrap();
    assert_eq!(alice_uni_out.id(), 3);
    alice_uni_out
        .write_all(b"uni payload from alice")
        .await
        .unwrap();
    alice_uni_out.shutdown().await.unwrap();

    let mut bob_uni_in = timeout(Duration::from_secs(5), pair.bob.accept_stream())
        .await
        .unwrap()
        .expect("bob accept uni");
    assert_eq!(bob_uni_in.id(), 3);
    let mut uni_buf2 = Vec::new();
    bob_uni_in.read_to_end(&mut uni_buf2).await.unwrap();
    assert_eq!(uni_buf2, b"uni payload from alice");

    // 4. Graceful close propagates cleanly to peer without error.
    pair.alice.close(0, "done").await.unwrap();
    let bob_close_err = timeout(Duration::from_secs(5), pair.bob.when_closed())
        .await
        .expect("bob close timeout");
    assert!(
        bob_close_err.is_none(),
        "expected clean close, got {bob_close_err:?}"
    );
    assert!(pair.alice.is_closed());
    assert!(pair.bob.is_closed());
    assert!(pair.bus.count_signal_type(SignalType::Close) >= 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_tight_window_flow_control_2mib_bidirectional() {
    if !require_usable_host_ip() {
        return;
    }

    let cfg = DataChannelConfig::builder()
        .connect_timeout(Duration::from_secs(10))
        .initial_max_data(64 * 1024)
        .initial_max_stream_data(16 * 1024)
        .stream_read_buffer_bytes(16 * 1024)
        .require_identity_binding(false)
        .build()
        .unwrap();
    let pair = spawn_connected_pair(cfg.clone(), cfg, None, None, None).await;

    const SIZE: usize = 2 * 1024 * 1024;
    let alice_payload = deterministic_payload(SIZE, 0x11);
    let bob_payload = deterministic_payload(SIZE, 0x22);
    let alice_sha = sha256_bytes(&alice_payload);
    let bob_sha = sha256_bytes(&bob_payload);

    // Also open an odd-sized unidirectional stream (16 KiB + 1 byte) to exercise
    // the 1-byte credit & FIN watermark edge case under the tight 16 KiB stream window.
    let odd_payload = deterministic_payload(16 * 1024 + 1, 0x33);
    let odd_sha = sha256_bytes(&odd_payload);

    let alice_bidi = pair.alice.open_stream().await.unwrap();
    let (mut a_recv, mut a_send) = alice_bidi.into_split();

    let mut alice_odd = pair.alice.open_uni_stream().await.unwrap();
    let odd_send_task = tokio::spawn(async move {
        alice_odd.write_all(&odd_payload).await.unwrap();
        alice_odd.shutdown().await.unwrap();
    });

    let a_send_task = tokio::spawn(async move {
        a_send.write_all(&alice_payload).await.unwrap();
        a_send.shutdown().await.unwrap();
    });
    let a_recv_task = tokio::spawn(async move {
        let mut buf = Vec::with_capacity(SIZE);
        a_recv.read_to_end(&mut buf).await.unwrap();
        buf
    });

    // Accept both streams on Bob (order may be bidi then uni or uni then bidi).
    let mut bob_bidi = None;
    let mut bob_odd = None;
    for _ in 0..2 {
        let s = timeout(Duration::from_secs(5), pair.bob.accept_stream())
            .await
            .unwrap()
            .expect("bob stream");
        if s.is_bidirectional() {
            bob_bidi = Some(s);
        } else {
            bob_odd = Some(s);
        }
    }
    let (mut b_recv, mut b_send) = bob_bidi.expect("bob bidi").into_split();
    let mut bob_odd = bob_odd.expect("bob odd");

    let b_send_task = tokio::spawn(async move {
        b_send.write_all(&bob_payload).await.unwrap();
        b_send.shutdown().await.unwrap();
    });
    let b_recv_task = tokio::spawn(async move {
        let mut buf = Vec::with_capacity(SIZE);
        b_recv.read_to_end(&mut buf).await.unwrap();
        buf
    });
    let b_odd_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        bob_odd.read_to_end(&mut buf).await.unwrap();
        buf
    });

    let (a_got, b_got, odd_got) = timeout(Duration::from_secs(20), async {
        a_send_task.await.unwrap();
        b_send_task.await.unwrap();
        odd_send_task.await.unwrap();
        (
            a_recv_task.await.unwrap(),
            b_recv_task.await.unwrap(),
            b_odd_task.await.unwrap(),
        )
    })
    .await
    .expect("2 MiB tight-window transfer timed out");

    assert_eq!(a_got.len(), SIZE);
    assert_eq!(b_got.len(), SIZE);
    assert_eq!(sha256_bytes(&b_got), alice_sha);
    assert_eq!(sha256_bytes(&a_got), bob_sha);
    assert_eq!(odd_got.len(), 16 * 1024 + 1);
    assert_eq!(sha256_bytes(&odd_got), odd_sha);

    pair.alice.close(0, "done").await.unwrap();
    let _ = timeout(Duration::from_secs(5), pair.bob.when_closed()).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_empty_fin_only_stream_and_eof_survives_channel_close() {
    if !require_usable_host_ip() {
        return;
    }

    let cfg = DataChannelConfig::builder()
        .connect_timeout(Duration::from_secs(10))
        .keepalive_interval(Duration::ZERO)
        .require_identity_binding(false)
        .build()
        .unwrap();
    let pair = spawn_connected_pair(cfg.clone(), cfg, None, None, None).await;

    // 1. Empty FIN-only unidirectional stream must complete with clean EOF even with keepalive off.
    let mut empty_uni = pair.alice.open_uni_stream().await.unwrap();
    empty_uni.shutdown().await.unwrap();

    let mut bob_empty = timeout(Duration::from_secs(5), pair.bob.accept_stream())
        .await
        .unwrap()
        .expect("bob empty uni");
    let mut data = Vec::new();
    timeout(Duration::from_secs(5), bob_empty.read_to_end(&mut data))
        .await
        .expect("empty FIN read timed out")
        .expect("empty FIN read must succeed");
    assert!(data.is_empty());

    // 2. Final payload + FIN buffered before channel close must still deliver payload + clean EOF.
    let mut final_uni = pair.alice.open_uni_stream().await.unwrap();
    final_uni
        .write_all(b"final-chunk-before-close")
        .await
        .unwrap();
    final_uni.shutdown().await.unwrap();

    let mut bob_final = timeout(Duration::from_secs(5), pair.bob.accept_stream())
        .await
        .unwrap()
        .expect("bob final uni");
    // Read first byte to confirm stream data+FIN has reached Bob's driver buffer.
    let mut first = [0u8; 5];
    bob_final.read_exact(&mut first).await.unwrap();
    assert_eq!(&first, b"final");

    // 3. A completed stream still waiting in Bob's accept queue when Alice closes gracefully
    // must also preserve its buffered payload and clean EOF after channel close.
    let mut unaccepted_uni = pair.alice.open_uni_stream().await.unwrap();
    unaccepted_uni
        .write_all(b"unaccepted-before-close")
        .await
        .unwrap();
    unaccepted_uni.shutdown().await.unwrap();

    // Allow both streams' FINs to arrive in Bob's driver, then close channel from Alice.
    tokio::time::sleep(Duration::from_millis(80)).await;
    pair.alice.close(0, "done").await.unwrap();
    let _ = timeout(Duration::from_secs(5), pair.bob.when_closed()).await;

    let mut rest = Vec::new();
    bob_final
        .read_to_end(&mut rest)
        .await
        .expect("buffered EOF must survive channel close");
    assert_eq!(rest, b"-chunk-before-close");

    let mut bob_unaccepted = timeout(Duration::from_secs(2), pair.bob.accept_stream())
        .await
        .unwrap()
        .expect("queued unaccepted stream must remain available after graceful close");
    let mut queued_payload = Vec::new();
    bob_unaccepted
        .read_to_end(&mut queued_payload)
        .await
        .expect("unaccepted completed stream payload and EOF must survive graceful close");
    assert_eq!(queued_payload, b"unaccepted-before-close");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_stream_reset_and_stop_sending_error_propagation() {
    if !require_usable_host_ip() {
        return;
    }

    let cfg = test_config();
    let pair = spawn_connected_pair(cfg.clone(), cfg, None, None, None).await;

    // 1. RESET_STREAM: Alice writes partial data then resets with 0x42.
    let mut alice_s = pair.alice.open_stream().await.unwrap();
    alice_s.write_all(b"hello").await.unwrap();
    alice_s.flush().await.unwrap();

    let mut bob_s = timeout(Duration::from_secs(5), pair.bob.accept_stream())
        .await
        .unwrap()
        .expect("bob accept");
    let mut prefix = [0u8; 5];
    bob_s.read_exact(&mut prefix).await.unwrap();
    assert_eq!(&prefix, b"hello");

    alice_s.reset(0x42);
    let mut tail = Vec::new();
    let err = timeout(Duration::from_secs(5), bob_s.read_to_end(&mut tail))
        .await
        .expect("reset read timed out")
        .expect_err("reset must fail read");
    let chan_err = err
        .get_ref()
        .and_then(|e| e.downcast_ref::<ChannelError>())
        .expect("embedded ChannelError");
    assert_eq!(chan_err.code(), ErrorCode::StreamReset);
    assert_eq!(chan_err.application_error_code(), 0x42);

    // 2. STOP_SENDING: Bob opens stream, Alice calls stop_sending(0x77), Bob sees StreamReset(0x77).
    let mut bob_s2 = pair.bob.open_stream().await.unwrap();
    bob_s2.write_all(b"ping").await.unwrap();
    bob_s2.flush().await.unwrap();

    let mut alice_s2 = timeout(Duration::from_secs(5), pair.alice.accept_stream())
        .await
        .unwrap()
        .expect("alice accept");
    let mut ping = [0u8; 4];
    alice_s2.read_exact(&mut ping).await.unwrap();
    assert_eq!(&ping, b"ping");

    alice_s2.stop_sending(0x77);
    // Keep writing small chunks until STOP_SENDING arrives at Bob's quiche stack.
    let stop_err = timeout(Duration::from_secs(5), async {
        loop {
            match bob_s2.write_all(&[0xaa; 1024]).await {
                Ok(()) => {
                    if let Err(e) = bob_s2.flush().await {
                        return e;
                    }
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                Err(e) => return e,
            }
        }
    })
    .await
    .expect("STOP_SENDING error timed out");

    let stop_chan_err = stop_err
        .get_ref()
        .and_then(|e| e.downcast_ref::<ChannelError>())
        .expect("embedded ChannelError");
    assert_eq!(stop_chan_err.code(), ErrorCode::StreamReset);
    assert_eq!(stop_chan_err.application_error_code(), 0x77);

    pair.alice.close(0, "done").await.unwrap();
    let _ = timeout(Duration::from_secs(5), pair.bob.when_closed()).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_datagrams_and_too_large_error() {
    if !require_usable_host_ip() {
        return;
    }

    let cfg = test_config();
    let pair = spawn_connected_pair(cfg.clone(), cfg, None, None, None).await;

    let max_dgram = pair
        .alice
        .max_datagram_size()
        .expect("datagrams enabled by default");
    assert!(max_dgram > 100);

    // Oversized datagram returns DatagramTooLarge immediately.
    let oversized = vec![0x55u8; max_dgram + 64];
    let err = pair
        .alice
        .send_datagram(&oversized)
        .await
        .expect_err("oversized datagram must fail");
    assert_eq!(err.code(), ErrorCode::DatagramTooLarge);

    // Exchange datagrams in both directions.
    pair.alice.send_datagram(b"dgram-a-to-b").await.unwrap();
    let b_got = timeout(Duration::from_secs(5), pair.bob.recv_datagram())
        .await
        .unwrap()
        .expect("bob recv datagram");
    assert_eq!(b_got.as_ref(), b"dgram-a-to-b");

    pair.bob.send_datagram(b"dgram-b-to-a").await.unwrap();
    let a_got = timeout(Duration::from_secs(5), pair.alice.recv_datagram())
        .await
        .unwrap()
        .expect("alice recv datagram");
    assert_eq!(a_got.as_ref(), b"dgram-b-to-a");

    pair.alice.close(0, "done").await.unwrap();
    let _ = timeout(Duration::from_secs(5), pair.bob.when_closed()).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_fingerprint_tamper_rejected_with_auth_failed() {
    if !require_usable_host_ip() {
        return;
    }

    let alice_id = Arc::new(CryptoIdentity::random());
    let bob_id = Arc::new(CryptoIdentity::random());
    let bus = InMemoryBus::new();

    // Tamper 1 byte of cert_fingerprint in Bob's ANSWER before Alice sees it.
    bus.set_hook(Arc::new(|_from, _to, msg| {
        if msg.signal_type() == SignalType::Answer {
            let mut fp = msg.cert_fingerprint().unwrap();
            fp[0] ^= 0xff;
            let mut b = SignalMessage::builder(SignalType::Answer, msg.session_id().to_owned())
                .ice_credentials(
                    msg.ice_ufrag().unwrap().to_owned(),
                    msg.ice_password().unwrap().to_owned(),
                )
                .cert_fingerprint(fp)
                .end_of_candidates(msg.end_of_candidates());
            if let Some(alpn) = msg.alpn() {
                b = b.alpn(alpn.to_owned());
            }
            for c in msg.candidates() {
                b = b.add_candidate(c.clone());
            }
            return Some(b.build().unwrap());
        }
        Some(msg)
    }));

    let alice_sig: Arc<dyn SignalingChannel> = bus.channel_for(*alice_id.id());
    let bob_sig: Arc<dyn SignalingChannel> = bus.channel_for(*bob_id.id());
    let mut alice_rx = alice_sig.subscribe_messages();
    let mut bob_rx = bob_sig.subscribe_messages();
    let empty_ice: Arc<dyn crate::IceServerProvider> =
        Arc::new(StaticIceServerProvider::new(Vec::new()));
    let cfg = test_config();

    let alice = DataChannel::spawn(ChannelSpawnParams {
        device_identity: alice_id.clone(),
        remote_peer_id: *bob_id.id(),
        session_id: "tamper-session-01".to_owned(),
        offerer: true,
        tie_breaker: 1,
        config: cfg.clone(),
        local_app_data: None,
        initial_offer: None,
        signaling: alice_sig,
        ice_server_provider: empty_ice.clone(),
        on_terminate: None,
    })
    .unwrap();

    let alice_for_router = alice.clone();
    let _r1 = tokio::spawn(async move {
        while let Some(inc) = alice_rx.recv().await {
            alice_for_router.handle_signal(inc.message);
        }
    });

    let (bob_tx, bob_rx_once) = oneshot::channel();
    let bob_id_clone = bob_id.clone();
    let alice_peer = *alice_id.id();
    let _r2 = tokio::spawn(async move {
        let mut bob_ch: Option<DataChannel> = None;
        let mut bob_tx = Some(bob_tx);
        while let Some(inc) = bob_rx.recv().await {
            if bob_ch.is_none() && inc.message.signal_type() == SignalType::Offer {
                let ch = DataChannel::spawn(ChannelSpawnParams {
                    device_identity: bob_id_clone.clone(),
                    remote_peer_id: alice_peer,
                    session_id: inc.message.session_id().to_owned(),
                    offerer: false,
                    tie_breaker: 2,
                    config: cfg.clone(),
                    local_app_data: None,
                    initial_offer: Some(inc.message),
                    signaling: bob_sig.clone(),
                    ice_server_provider: empty_ice.clone(),
                    on_terminate: None,
                })
                .unwrap();
                if let Some(tx) = bob_tx.take() {
                    let _ = tx.send(ch.clone());
                }
                bob_ch = Some(ch);
            } else if let Some(ref ch) = bob_ch {
                ch.handle_signal(inc.message);
            }
        }
    });

    let bob = timeout(Duration::from_secs(5), bob_rx_once)
        .await
        .unwrap()
        .unwrap();

    let alice_err = timeout(Duration::from_secs(10), alice.when_ready())
        .await
        .expect("alice tamper failure timed out")
        .expect_err("tampered fingerprint must fail");
    assert_eq!(alice_err.code(), ErrorCode::AuthFailed);
    assert_ne!(alice.state(), ChannelState::Connected);

    // In TLS 1.3 mutual auth over QUIC, the client (Bob) validates Alice's untampered
    // server cert in Flight 2 and sends its own client cert in Flight 3; Alice then rejects
    // Bob's cert and sends QUIC CRYPTO_ERROR (bad_certificate), terminating Bob with AuthFailed.
    let bob_close_err = timeout(Duration::from_secs(10), bob.when_closed())
        .await
        .expect("bob tamper close timed out")
        .expect("bob should terminate with auth error");
    assert_eq!(bob_close_err.code(), ErrorCode::AuthFailed);

    // Also test tampering OFFER fingerprint so the QUIC client (Bob) rejects Alice directly
    // during Flight 2 before either side can become established.
    let alice_id2 = Arc::new(CryptoIdentity::random());
    let bob_id2 = Arc::new(CryptoIdentity::random());
    let bus2 = InMemoryBus::new();
    bus2.set_hook(Arc::new(|_from, _to, msg| {
        if msg.signal_type() == SignalType::Offer {
            let mut fp = msg.cert_fingerprint().unwrap();
            fp[31] ^= 0xff;
            let mut b = SignalMessage::builder(SignalType::Offer, msg.session_id().to_owned())
                .ice_credentials(
                    msg.ice_ufrag().unwrap().to_owned(),
                    msg.ice_password().unwrap().to_owned(),
                )
                .cert_fingerprint(fp)
                .tie_breaker(msg.tie_breaker())
                .created_at(msg.created_at())
                .end_of_candidates(msg.end_of_candidates());
            if let Some(alpn) = msg.alpn() {
                b = b.alpn(alpn.to_owned());
            }
            for c in msg.candidates() {
                b = b.add_candidate(c.clone());
            }
            return Some(b.build().unwrap());
        }
        Some(msg)
    }));
    let alice_sig2: Arc<dyn SignalingChannel> = bus2.channel_for(*alice_id2.id());
    let bob_sig2: Arc<dyn SignalingChannel> = bus2.channel_for(*bob_id2.id());
    let mut alice_rx2 = alice_sig2.subscribe_messages();
    let mut bob_rx2 = bob_sig2.subscribe_messages();
    let empty_ice2: Arc<dyn crate::IceServerProvider> =
        Arc::new(StaticIceServerProvider::new(Vec::new()));
    let cfg2 = test_config();

    let alice2 = DataChannel::spawn(ChannelSpawnParams {
        device_identity: alice_id2.clone(),
        remote_peer_id: *bob_id2.id(),
        session_id: "tamper-offer-session-02".to_owned(),
        offerer: true,
        tie_breaker: 3,
        config: cfg2.clone(),
        local_app_data: None,
        initial_offer: None,
        signaling: alice_sig2,
        ice_server_provider: empty_ice2.clone(),
        on_terminate: None,
    })
    .unwrap();
    let alice2_for_router = alice2.clone();
    let _r3 = tokio::spawn(async move {
        while let Some(inc) = alice_rx2.recv().await {
            alice2_for_router.handle_signal(inc.message);
        }
    });
    let (bob2_tx, bob2_rx_once) = oneshot::channel();
    let alice2_peer = *alice_id2.id();
    let _r4 = tokio::spawn(async move {
        let mut bob_ch: Option<DataChannel> = None;
        let mut bob_tx = Some(bob2_tx);
        while let Some(inc) = bob_rx2.recv().await {
            if bob_ch.is_none() && inc.message.signal_type() == SignalType::Offer {
                let ch = DataChannel::spawn(ChannelSpawnParams {
                    device_identity: bob_id2.clone(),
                    remote_peer_id: alice2_peer,
                    session_id: inc.message.session_id().to_owned(),
                    offerer: false,
                    tie_breaker: 4,
                    config: cfg2.clone(),
                    local_app_data: None,
                    initial_offer: Some(inc.message),
                    signaling: bob_sig2.clone(),
                    ice_server_provider: empty_ice2.clone(),
                    on_terminate: None,
                })
                .unwrap();
                if let Some(tx) = bob_tx.take() {
                    let _ = tx.send(ch.clone());
                }
                bob_ch = Some(ch);
            } else if let Some(ref ch) = bob_ch {
                ch.handle_signal(inc.message);
            }
        }
    });
    let bob2 = timeout(Duration::from_secs(5), bob2_rx_once)
        .await
        .unwrap()
        .unwrap();
    let bob2_err = timeout(Duration::from_secs(10), bob2.when_ready())
        .await
        .expect("bob2 tamper timed out")
        .expect_err("tampered offer fingerprint must fail on bob");
    assert_eq!(bob2_err.code(), ErrorCode::AuthFailed);
    let alice2_err = timeout(Duration::from_secs(10), alice2.when_ready())
        .await
        .expect("alice2 tamper timed out")
        .expect_err("tampered offer fingerprint must fail on alice");
    assert_eq!(alice2_err.code(), ErrorCode::AuthFailed);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_identity_binding_pass_and_mismatch_rejected() {
    if !require_usable_host_ip() {
        return;
    }

    // 1. Matching Ed25519 identity binding succeeds.
    let strict_cfg = DataChannelConfig::builder()
        .connect_timeout(Duration::from_secs(10))
        .require_identity_binding(true)
        .build()
        .unwrap();
    let pair = spawn_connected_pair(strict_cfg.clone(), strict_cfg.clone(), None, None, None).await;
    assert_eq!(pair.alice.state(), ChannelState::Connected);
    assert_eq!(pair.bob.state(), ChannelState::Connected);
    pair.alice.close(0, "done").await.unwrap();
    let _ = timeout(Duration::from_secs(5), pair.bob.when_closed()).await;

    // 2. Mismatched Ed25519 identity binding fails with AuthFailed (0x1001).
    let alice_id = Arc::new(CryptoIdentity::random());
    let bob_real_id = Arc::new(CryptoIdentity::random());
    let spoofed_bob_id = *CryptoIdentity::random().id();

    let bus = InMemoryBus::new();
    let alice_sig: Arc<dyn SignalingChannel> = bus.channel_for(*alice_id.id());
    // Bob subscribes under spoofed_bob_id on the signaling bus, while signing his TLS cert
    // with bob_real_id's Ed25519 key!
    let bob_sig: Arc<dyn SignalingChannel> = bus.channel_for(spoofed_bob_id);
    let mut alice_rx = alice_sig.subscribe_messages();
    let mut bob_rx = bob_sig.subscribe_messages();
    let empty_ice: Arc<dyn crate::IceServerProvider> =
        Arc::new(StaticIceServerProvider::new(Vec::new()));

    let alice = DataChannel::spawn(ChannelSpawnParams {
        device_identity: alice_id.clone(),
        remote_peer_id: spoofed_bob_id,
        session_id: "id-bind-mismatch-01".to_owned(),
        offerer: true,
        tie_breaker: 10,
        config: strict_cfg.clone(),
        local_app_data: None,
        initial_offer: None,
        signaling: alice_sig,
        ice_server_provider: empty_ice.clone(),
        on_terminate: None,
    })
    .unwrap();

    let alice_for_router = alice.clone();
    let _r1 = tokio::spawn(async move {
        while let Some(inc) = alice_rx.recv().await {
            alice_for_router.handle_signal(inc.message);
        }
    });

    let (bob_tx, bob_rx_once) = oneshot::channel();
    let alice_peer = *alice_id.id();
    let bob_cfg = strict_cfg.clone();
    let _r2 = tokio::spawn(async move {
        let mut bob_ch: Option<DataChannel> = None;
        let mut bob_tx = Some(bob_tx);
        while let Some(inc) = bob_rx.recv().await {
            if bob_ch.is_none() && inc.message.signal_type() == SignalType::Offer {
                let ch = DataChannel::spawn(ChannelSpawnParams {
                    device_identity: bob_real_id.clone(),
                    remote_peer_id: alice_peer,
                    session_id: inc.message.session_id().to_owned(),
                    offerer: false,
                    tie_breaker: 20,
                    config: bob_cfg.clone(),
                    local_app_data: None,
                    initial_offer: Some(inc.message),
                    signaling: bob_sig.clone(),
                    ice_server_provider: empty_ice.clone(),
                    on_terminate: None,
                })
                .unwrap();
                if let Some(tx) = bob_tx.take() {
                    let _ = tx.send(ch.clone());
                }
                bob_ch = Some(ch);
            } else if let Some(ref ch) = bob_ch {
                ch.handle_signal(inc.message);
            }
        }
    });

    let bob = timeout(Duration::from_secs(5), bob_rx_once)
        .await
        .unwrap()
        .unwrap();

    let alice_err = timeout(Duration::from_secs(10), alice.when_ready())
        .await
        .expect("alice mismatch timed out")
        .expect_err("identity mismatch must fail on alice");
    assert_eq!(alice_err.code(), ErrorCode::AuthFailed);

    let bob_close_err = timeout(Duration::from_secs(10), bob.when_closed())
        .await
        .expect("bob mismatch close timed out")
        .expect("bob should receive auth failure");
    assert_eq!(bob_close_err.code(), ErrorCode::AuthFailed);
    assert_eq!(bob_close_err.application_error_code(), 0x1001);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_congestion_control_algorithms_cubic_reno_bbr2() {
    if !require_usable_host_ip() {
        return;
    }

    const PAYLOAD_LEN: usize = 256 * 1024;
    let payload = deterministic_payload(PAYLOAD_LEN, 0x5a);
    let expected_sha = sha256_bytes(&payload);

    for cc in [
        CongestionControl::Cubic,
        CongestionControl::Reno,
        CongestionControl::Bbr2,
    ] {
        let cfg = DataChannelConfig::builder()
            .connect_timeout(Duration::from_secs(10))
            .congestion_control(cc)
            .require_identity_binding(false)
            .build()
            .unwrap();
        let pair = spawn_connected_pair(cfg.clone(), cfg, None, None, None).await;

        let mut a_stream = pair.alice.open_uni_stream().await.unwrap();
        let send_bytes = payload.clone();
        let send_task = tokio::spawn(async move {
            a_stream.write_all(&send_bytes).await.unwrap();
            a_stream.shutdown().await.unwrap();
        });

        let mut b_stream = timeout(Duration::from_secs(5), pair.bob.accept_stream())
            .await
            .unwrap()
            .expect("bob stream");
        let mut received = Vec::with_capacity(PAYLOAD_LEN);
        timeout(Duration::from_secs(15), b_stream.read_to_end(&mut received))
            .await
            .expect("cc transfer timed out")
            .expect("cc transfer read");
        send_task.await.unwrap();

        assert_eq!(received.len(), PAYLOAD_LEN, "cc={cc}");
        assert_eq!(sha256_bytes(&received), expected_sha, "cc={cc}");

        pair.alice.close(0, "done").await.unwrap();
        let _ = timeout(Duration::from_secs(5), pair.bob.when_closed()).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_remote_signaling_rejection_and_connect_timeout() {
    if !require_usable_host_ip() {
        return;
    }

    // 1. Remote sends signaling CLOSE with reason_code = 403 during setup -> Rejected(403).
    let alice_id = Arc::new(CryptoIdentity::random());
    let bob_id = Arc::new(CryptoIdentity::random());
    let bus = InMemoryBus::new();
    let alice_sig: Arc<dyn SignalingChannel> = bus.channel_for(*alice_id.id());
    let bob_sig: Arc<dyn SignalingChannel> = bus.channel_for(*bob_id.id());
    let mut alice_rx = alice_sig.subscribe_messages();
    let mut bob_rx = bob_sig.subscribe_messages();
    let empty_ice: Arc<dyn crate::IceServerProvider> =
        Arc::new(StaticIceServerProvider::new(Vec::new()));

    let alice = DataChannel::spawn(ChannelSpawnParams {
        device_identity: alice_id.clone(),
        remote_peer_id: *bob_id.id(),
        session_id: "reject-session-01".to_owned(),
        offerer: true,
        tie_breaker: 7,
        config: test_config(),
        local_app_data: None,
        initial_offer: None,
        signaling: alice_sig,
        ice_server_provider: empty_ice.clone(),
        on_terminate: None,
    })
    .unwrap();

    let alice_for_router = alice.clone();
    let _r1 = tokio::spawn(async move {
        while let Some(inc) = alice_rx.recv().await {
            alice_for_router.handle_signal(inc.message);
        }
    });

    let alice_peer = *alice_id.id();
    let _r2 = tokio::spawn(async move {
        if let Some(inc) = bob_rx.recv().await {
            let reject =
                SignalMessage::builder(SignalType::Close, inc.message.session_id().to_owned())
                    .reason_code(403)
                    .build()
                    .unwrap();
            let _ = bob_sig.send(alice_peer, reject).await;
        }
    });

    let err = timeout(Duration::from_secs(5), alice.when_ready())
        .await
        .expect("rejection timed out")
        .expect_err("rejection must fail ready");
    assert_eq!(err.code(), ErrorCode::Rejected);
    assert_eq!(err.application_error_code(), 403);

    // 2. Connect timeout with unreachable peer (signals dropped).
    let timeout_cfg = DataChannelConfig::builder()
        .connect_timeout(Duration::from_millis(300))
        .require_identity_binding(false)
        .build()
        .unwrap();
    let silent_bus = InMemoryBus::new();
    let silent_sig: Arc<dyn SignalingChannel> = silent_bus.channel_for(*alice_id.id());
    let ch = DataChannel::spawn(ChannelSpawnParams {
        device_identity: alice_id,
        remote_peer_id: *bob_id.id(),
        session_id: "timeout-session-01".to_owned(),
        offerer: true,
        tie_breaker: 8,
        config: timeout_cfg,
        local_app_data: None,
        initial_offer: None,
        signaling: silent_sig,
        ice_server_provider: empty_ice,
        on_terminate: None,
    })
    .unwrap();

    let timeout_err = timeout(Duration::from_secs(5), ch.when_ready())
        .await
        .expect("connect timeout test itself timed out")
        .expect_err("must time out");
    assert_eq!(timeout_err.code(), ErrorCode::Timeout);
    assert_eq!(ch.state(), ChannelState::Failed);
}

async fn run_turn_relay_only_case(use_tcp: bool) {
    let host_ips = select_local_bind_addresses(&DataChannelConfig::default());
    let Some(host_ip) = host_ips.into_iter().find(|ip| ip.is_ipv4()) else {
        return;
    };

    let mock_turn = MockTurnServer::start(host_ip, "boson-user", "boson-pass").await;
    let uri = if use_tcp {
        format!("turn:{}?transport=tcp", mock_turn.tcp_addr())
    } else {
        format!("turn:{}", mock_turn.udp_addr())
    };
    let server = IceServer::parse_uri(&uri, Some("boson-user"), Some("boson-pass")).unwrap();
    let provider: Arc<dyn IceServerProvider> = Arc::new(StaticIceServerProvider::new(vec![server]));

    let relay_cfg = DataChannelConfig::builder()
        .connect_timeout(Duration::from_secs(10))
        .enable_host_candidates(false)
        .require_identity_binding(false)
        .build()
        .unwrap();

    let alice_id = Arc::new(CryptoIdentity::random());
    let bob_id = Arc::new(CryptoIdentity::random());
    let bus = InMemoryBus::new();
    let alice_sig: Arc<dyn SignalingChannel> = bus.channel_for(*alice_id.id());
    let bob_sig: Arc<dyn SignalingChannel> = bus.channel_for(*bob_id.id());
    let mut alice_rx = alice_sig.subscribe_messages();
    let mut bob_rx = bob_sig.subscribe_messages();

    let alice = DataChannel::spawn(ChannelSpawnParams {
        device_identity: alice_id.clone(),
        remote_peer_id: *bob_id.id(),
        session_id: if use_tcp {
            "turn-tcp-session-01".to_owned()
        } else {
            "turn-udp-session-01".to_owned()
        },
        offerer: true,
        tie_breaker: 501,
        config: relay_cfg.clone(),
        local_app_data: None,
        initial_offer: None,
        signaling: alice_sig,
        ice_server_provider: provider.clone(),
        on_terminate: None,
    })
    .unwrap();

    let alice_for_router = alice.clone();
    let _r1 = tokio::spawn(async move {
        while let Some(inc) = alice_rx.recv().await {
            alice_for_router.handle_signal(inc.message);
        }
    });

    let (bob_tx, bob_rx_once) = oneshot::channel();
    let bob_id_clone = bob_id.clone();
    let alice_peer = *alice_id.id();
    let _r2 = tokio::spawn(async move {
        let mut bob_ch: Option<DataChannel> = None;
        let mut bob_tx = Some(bob_tx);
        while let Some(inc) = bob_rx.recv().await {
            if bob_ch.is_none() && inc.message.signal_type() == SignalType::Offer {
                let ch = DataChannel::spawn(ChannelSpawnParams {
                    device_identity: bob_id_clone.clone(),
                    remote_peer_id: alice_peer,
                    session_id: inc.message.session_id().to_owned(),
                    offerer: false,
                    tie_breaker: 502,
                    config: relay_cfg.clone(),
                    local_app_data: None,
                    initial_offer: Some(inc.message),
                    signaling: bob_sig.clone(),
                    ice_server_provider: provider.clone(),
                    on_terminate: None,
                })
                .unwrap();
                if let Some(tx) = bob_tx.take() {
                    let _ = tx.send(ch.clone());
                }
                bob_ch = Some(ch);
            } else if let Some(ref ch) = bob_ch {
                ch.handle_signal(inc.message);
            }
        }
    });

    let bob = timeout(Duration::from_secs(5), bob_rx_once)
        .await
        .expect("bob turn offer timed out")
        .unwrap();

    timeout(Duration::from_secs(10), async {
        let (ar, br) = tokio::join!(alice.when_ready(), bob.when_ready());
        ar.expect("alice turn ready");
        br.expect("bob turn ready");
    })
    .await
    .expect("turn relay handshake timed out");

    let alice_pair = alice.selected_pair().expect("alice selected pair");
    let bob_pair = bob.selected_pair().expect("bob selected pair");
    assert!(
        alice_pair.is_relayed(),
        "expected relayed pair on alice: {alice_pair:?}"
    );
    assert!(
        bob_pair.is_relayed(),
        "expected relayed pair on bob: {bob_pair:?}"
    );

    // Transfer 64 KiB over the TURN relay + exchange a datagram.
    let payload = deterministic_payload(64 * 1024, if use_tcp { 0x71 } else { 0x72 });
    let expected_sha = sha256_bytes(&payload);

    let mut a_stream = alice.open_uni_stream().await.unwrap();
    let send_bytes = payload.clone();
    let send_task = tokio::spawn(async move {
        a_stream.write_all(&send_bytes).await.unwrap();
        a_stream.shutdown().await.unwrap();
    });
    let mut b_stream = timeout(Duration::from_secs(5), bob.accept_stream())
        .await
        .unwrap()
        .expect("bob stream");
    let mut got = Vec::new();
    timeout(Duration::from_secs(10), b_stream.read_to_end(&mut got))
        .await
        .expect("turn stream read timed out")
        .unwrap();
    send_task.await.unwrap();
    assert_eq!(got.len(), payload.len());
    assert_eq!(sha256_bytes(&got), expected_sha);

    alice.send_datagram(b"turn-dgram").await.unwrap();
    let dgram = timeout(Duration::from_secs(5), bob.recv_datagram())
        .await
        .unwrap()
        .expect("bob turn datagram");
    assert_eq!(dgram.as_ref(), b"turn-dgram");

    // Graceful close should issue TURN Refresh(Lifetime=0) DELETE on both peers.
    alice.close(0, "done").await.unwrap();
    let bob_err = timeout(Duration::from_secs(5), bob.when_closed())
        .await
        .expect("bob turn close timed out");
    assert!(bob_err.is_none());
    assert!(
        mock_turn.delete_count() >= 1,
        "expected TURN Lifetime=0 DELETE on graceful close, got {}",
        mock_turn.delete_count()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_turn_udp_relay_only_and_graceful_delete() {
    run_turn_relay_only_case(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_turn_tcp_relay_only_and_graceful_delete() {
    run_turn_relay_only_case(true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_incoming_datagram_and_stream_queues_respect_bounds() {
    if !require_usable_host_ip() {
        return;
    }

    let alice_cfg = DataChannelConfig::builder()
        .connect_timeout(Duration::from_secs(10))
        .datagram_queue_capacity(16)
        .require_identity_binding(false)
        .build()
        .unwrap();
    let bob_cfg = DataChannelConfig::builder()
        .connect_timeout(Duration::from_secs(10))
        .datagram_queue_capacity(2)
        .max_uni_streams(4)
        .require_identity_binding(false)
        .build()
        .unwrap();

    let pair = spawn_connected_pair(alice_cfg, bob_cfg, None, None, None).await;

    // 1. Sending 12 datagrams while Bob is not consuming must retain at most capacity=2.
    for i in 0..12u8 {
        pair.alice
            .send_datagram(format!("dgram-{i:02}"))
            .await
            .unwrap();
    }
    tokio::time::sleep(Duration::from_millis(150)).await;

    let d1 = timeout(Duration::from_secs(2), pair.bob.recv_datagram())
        .await
        .unwrap()
        .expect("first datagram");
    let d2 = timeout(Duration::from_secs(2), pair.bob.recv_datagram())
        .await
        .unwrap()
        .expect("second datagram");
    assert_ne!(d1, d2);
    assert!(
        timeout(Duration::from_millis(150), pair.bob.recv_datagram())
            .await
            .is_err(),
        "datagram queue exceeded configured capacity of 2"
    );

    // 2. With max_uni_streams=4 and Bob not calling accept_stream(), Alice can open at most 4
    // completed unidirectional streams; QUIC MAX_STREAMS credit must not replenish until Bob
    // actually accepts and drains a stream.
    for i in 0..4u8 {
        let mut s = pair
            .alice
            .open_uni_stream()
            .await
            .expect("within max_uni_streams=4");
        s.write_all(format!("uni-{i}").as_bytes()).await.unwrap();
        s.shutdown().await.unwrap();
    }
    tokio::time::sleep(Duration::from_millis(150)).await;

    let limit_err = pair
        .alice
        .open_uni_stream()
        .await
        .expect_err("5th uni stream must be blocked by MAX_STREAMS while 4 are unaccepted");
    assert_eq!(limit_err.code(), ErrorCode::QuicError);

    // Accepting and draining one stream releases QUIC MAX_STREAMS credit for stream #5.
    let mut first = timeout(Duration::from_secs(2), pair.bob.accept_stream())
        .await
        .unwrap()
        .expect("first uni stream");
    let mut first_buf = Vec::new();
    timeout(Duration::from_secs(2), first.read_to_end(&mut first_buf))
        .await
        .unwrap()
        .unwrap();
    assert!(first_buf.starts_with(b"uni-"));

    let mut fifth = timeout(Duration::from_secs(3), async {
        loop {
            match pair.alice.open_uni_stream().await {
                Ok(s) => break s,
                Err(_) => tokio::time::sleep(Duration::from_millis(20)).await,
            }
        }
    })
    .await
    .expect("5th uni stream should open after Bob accepts one stream");
    fifth.write_all(b"uni-4").await.unwrap();
    fifth.shutdown().await.unwrap();

    let mut payloads = vec![first_buf];
    for _ in 0..4 {
        let mut s = timeout(Duration::from_secs(3), pair.bob.accept_stream())
            .await
            .unwrap()
            .expect("remaining uni stream");
        let mut buf = Vec::new();
        timeout(Duration::from_secs(3), s.read_to_end(&mut buf))
            .await
            .unwrap()
            .unwrap();
        payloads.push(buf);
    }
    payloads.sort();
    assert_eq!(
        payloads,
        vec![
            b"uni-0".to_vec(),
            b"uni-1".to_vec(),
            b"uni-2".to_vec(),
            b"uni-3".to_vec(),
            b"uni-4".to_vec(),
        ]
    );

    pair.alice.close(0, "done").await.unwrap();
    let _ = timeout(Duration::from_secs(5), pair.bob.when_closed()).await;
}

struct FailingSignalingChannel;

impl SignalingChannel for FailingSignalingChannel {
    fn send(&self, _remote_peer_id: Id, _message: SignalMessage) -> BoxFuture<'_, Result<()>> {
        Box::pin(async { Err(ChannelError::signaling("simulated OFFER send failure")) })
    }

    fn subscribe_messages(&self) -> mpsc::UnboundedReceiver<IncomingSignal> {
        let (_tx, rx) = mpsc::unbounded_channel();
        rx
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_signaling_write_failure_fails_fast_with_signaling_error() {
    if !require_usable_host_ip() {
        return;
    }

    let alice_id = Arc::new(CryptoIdentity::random());
    let bob_peer_id = *CryptoIdentity::random().id();
    let cfg = DataChannelConfig::builder()
        .connect_timeout(Duration::from_secs(10))
        .require_identity_binding(false)
        .build()
        .unwrap();

    let ch = DataChannel::spawn(ChannelSpawnParams {
        device_identity: alice_id,
        remote_peer_id: bob_peer_id,
        session_id: "sig-send-fail-01".to_owned(),
        offerer: true,
        tie_breaker: 1,
        config: cfg,
        local_app_data: None,
        initial_offer: None,
        signaling: Arc::new(FailingSignalingChannel),
        ice_server_provider: Arc::new(StaticIceServerProvider::new(Vec::new())),
        on_terminate: None,
    })
    .unwrap();

    // Must fail promptly with SignalingError rather than waiting for the 10s connect_timeout.
    let err = timeout(Duration::from_secs(3), ch.when_ready())
        .await
        .expect("channel waited for connect timeout instead of failing fast")
        .expect_err("OFFER send failure must fail channel");
    assert_eq!(err.code(), ErrorCode::SignalingError);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_turn_tcp_socket_closed_before_when_closed_completes() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_addr = listener.local_addr().unwrap();
    let (accepted_tx, accepted_rx) = oneshot::channel();
    let (eof_tx, eof_rx) = oneshot::channel();

    // Silent TURN-TCP server: accepts the socket and keeps its write half open indefinitely,
    // verifying the client tears down both halves on close.
    tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 256];
        // Wait for initial STUN Allocate request bytes so we know the TCP task is active.
        let n = sock.read(&mut buf).await.unwrap_or(0);
        let _ = accepted_tx.send(n > 0);
        // Never close our write half; wait until the client closes its TCP socket.
        loop {
            match sock.read(&mut buf).await {
                Ok(0) | Err(_) => {
                    let _ = eof_tx.send(());
                    break;
                }
                Ok(_) => {}
            }
        }
    });

    let alice_id = Arc::new(CryptoIdentity::random());
    let bob_peer_id = *CryptoIdentity::random().id();
    let cfg = DataChannelConfig::builder()
        .connect_timeout(Duration::from_secs(10))
        .enable_host_candidates(false)
        .bind_addresses([std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)])
        .require_identity_binding(false)
        .build()
        .unwrap();
    let turn_server = IceServer::turn(
        "127.0.0.1",
        server_addr.port(),
        crate::IceTransport::Tcp,
        "user",
        "pass",
    )
    .unwrap();

    let ch = DataChannel::spawn(ChannelSpawnParams {
        device_identity: alice_id,
        remote_peer_id: bob_peer_id,
        session_id: "turn-tcp-teardown-01".to_owned(),
        offerer: true,
        tie_breaker: 1,
        config: cfg,
        local_app_data: None,
        initial_offer: None,
        signaling: InMemoryBus::new().channel_for(*CryptoIdentity::random().id()),
        ice_server_provider: Arc::new(StaticIceServerProvider::new(vec![turn_server])),
        on_terminate: None,
    })
    .unwrap();

    let got_bytes = timeout(Duration::from_secs(5), accepted_rx)
        .await
        .expect("TURN-TCP client never connected to silent server")
        .unwrap();
    assert!(got_bytes, "expected STUN Allocate bytes over TURN-TCP");

    ch.close(0, "shutdown").await.unwrap();
    let _ = timeout(Duration::from_secs(5), ch.when_closed())
        .await
        .expect("when_closed timed out");

    timeout(Duration::from_millis(500), eof_rx)
        .await
        .expect("TURN-TCP socket remained open after channel when_closed completed")
        .unwrap();
}
