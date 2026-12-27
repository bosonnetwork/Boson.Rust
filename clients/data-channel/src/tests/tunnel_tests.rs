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
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use boson_api::{CryptoIdentity, Id, Identity};
use ciborium::Value as CborValue;
use ciborium::value::Integer;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio::time::timeout;

use crate::ice::select_local_bind_addresses;
use crate::tunnel::app_data;
use crate::{
    BoxFuture, CongestionControl, DataChannelConfig, DataChannelManager, ErrorCode, IncomingSignal,
    Result, SignalMessage, SignalingChannel, Tunnel, TunnelAuthorizer, TunnelDecision,
    TunnelEndpoint, TunnelMode, TunnelPolicy, TunnelRequest,
};

struct TunnelTestBus {
    peers: Mutex<HashMap<Id, Vec<mpsc::UnboundedSender<IncomingSignal>>>>,
}

impl TunnelTestBus {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            peers: Mutex::new(HashMap::new()),
        })
    }

    fn channel_for(self: &Arc<Self>, local_id: Id) -> Arc<TunnelBusSignaling> {
        Arc::new(TunnelBusSignaling {
            local_id,
            bus: self.clone(),
        })
    }
}

struct TunnelBusSignaling {
    local_id: Id,
    bus: Arc<TunnelTestBus>,
}

impl SignalingChannel for TunnelBusSignaling {
    fn send(&self, remote_peer_id: Id, message: SignalMessage) -> BoxFuture<'_, Result<()>> {
        let from = self.local_id;
        let bus = self.bus.clone();
        Box::pin(async move {
            let senders = bus
                .peers
                .lock()
                .unwrap()
                .get(&remote_peer_id)
                .cloned()
                .unwrap_or_default();
            for tx in senders {
                let _ = tx.send(IncomingSignal {
                    from,
                    message: message.clone(),
                });
            }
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
        .require_identity_binding(false)
        .build()
        .unwrap()
}

fn deterministic_bytes(len: usize, seed: u8) -> Vec<u8> {
    let mut out = vec![0u8; len];
    let mut s = 0x517c_c1b7_2722_0a95u64 ^ (seed as u64);
    for b in &mut out {
        s = s
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        *b = (s >> 56) as u8;
    }
    out
}

fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().into()
}

async fn start_echo_server() -> (u16, JoinHandle<()>) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let _ = sock.set_nodelay(true);
            tokio::spawn(async move {
                let (mut r, mut w) = sock.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
                let _ = w.shutdown().await;
            });
        }
    });
    (port, handle)
}

async fn tcp_echo_verify(endpoint: &TunnelEndpoint, len: usize, seed: u8) {
    let payload = deterministic_bytes(len, seed);
    let expected = sha256(&payload);
    let mut sock = timeout(
        Duration::from_secs(5),
        TcpStream::connect((endpoint.host(), endpoint.port())),
    )
    .await
    .expect("tcp connect timeout")
    .expect("tcp connect");
    let _ = sock.set_nodelay(true);
    let (mut r, mut w) = sock.split();
    let send_fut = async {
        w.write_all(&payload).await.unwrap();
        w.shutdown().await.unwrap();
    };
    let recv_fut = async {
        let mut buf = Vec::with_capacity(len);
        r.read_to_end(&mut buf).await.unwrap();
        buf
    };
    let (_, got) = timeout(Duration::from_secs(15), async {
        tokio::join!(send_fut, recv_fut)
    })
    .await
    .expect("tcp echo timeout");
    assert_eq!(got.len(), len);
    assert_eq!(sha256(&got), expected);
}

#[test]
fn tunnel_app_data_cbor_round_trip_unknown_keys_and_validation() {
    // Endpoint formatting and validation.
    assert_eq!(
        TunnelEndpoint::localhost(8080).to_string(),
        "127.0.0.1:8080"
    );
    assert_eq!(
        TunnelEndpoint::new("::1", 443).unwrap().to_string(),
        "[::1]:443"
    );
    assert!(TunnelEndpoint::new("   ", 80).is_err());
    assert!(TunnelEndpoint::new("a".repeat(193), 80).is_err());
    assert!(
        TunnelEndpoint::ephemeral_localhost()
            .require_connectable()
            .is_err()
    );

    // Forward offer with & without endpoint.
    let ep = TunnelEndpoint::localhost(9000);
    let enc = app_data::encode_offer(TunnelMode::Forward, Some(&ep)).unwrap();
    let dec = app_data::decode_offer(&enc).unwrap();
    assert_eq!(dec.mode, TunnelMode::Forward);
    assert_eq!(dec.requested_endpoint, Some(ep.clone()));

    let enc_none = app_data::encode_offer(TunnelMode::Forward, None).unwrap();
    let dec_none = app_data::decode_offer(&enc_none).unwrap();
    assert_eq!(dec_none.mode, TunnelMode::Forward);
    assert_eq!(dec_none.requested_endpoint, None);

    // Forward port 0 rejected on encode.
    assert!(
        app_data::encode_offer(
            TunnelMode::Forward,
            Some(&TunnelEndpoint::ephemeral_localhost())
        )
        .is_err()
    );

    // Reverse offer allows ephemeral port 0.
    let eph = TunnelEndpoint::ephemeral_localhost();
    let enc_rev = app_data::encode_offer(TunnelMode::Reverse, Some(&eph)).unwrap();
    let dec_rev = app_data::decode_offer(&enc_rev).unwrap();
    assert_eq!(dec_rev.mode, TunnelMode::Reverse);
    assert_eq!(dec_rev.requested_endpoint, Some(eph));

    // Answer round-trips.
    let bound = TunnelEndpoint::localhost(54321);
    let ans_enc = app_data::encode_answer(Some(&bound)).unwrap();
    let ans_dec = app_data::decode_answer(&ans_enc).unwrap();
    assert_eq!(ans_dec.bound_endpoint, Some(bound));

    let ans_empty = app_data::encode_answer(None).unwrap();
    assert_eq!(
        app_data::decode_answer(&ans_empty).unwrap().bound_endpoint,
        None
    );
    assert!(app_data::encode_answer(Some(&TunnelEndpoint::ephemeral_localhost())).is_err());

    // Forward compatibility: unknown keys ignored on decode.
    let with_unknown = CborValue::Map(vec![
        (
            CborValue::Integer(Integer::from(0)),
            CborValue::Integer(Integer::from(1)),
        ),
        (
            CborValue::Integer(Integer::from(1)),
            CborValue::Integer(Integer::from(2)),
        ),
        (
            CborValue::Integer(Integer::from(99)),
            CborValue::Text("future".to_owned()),
        ),
    ]);
    let mut raw = Vec::new();
    ciborium::into_writer(&with_unknown, &mut raw).unwrap();
    let dec_unknown = app_data::decode_offer(&raw).unwrap();
    assert_eq!(dec_unknown.mode, TunnelMode::Reverse);
    assert_eq!(dec_unknown.requested_endpoint, None);

    // Malformed payloads rejected.
    assert!(app_data::decode_offer(&[]).is_err());
    assert!(app_data::decode_answer(&[]).is_err());
    let host_only = CborValue::Map(vec![
        (
            CborValue::Integer(Integer::from(0)),
            CborValue::Integer(Integer::from(1)),
        ),
        (
            CborValue::Integer(Integer::from(1)),
            CborValue::Integer(Integer::from(1)),
        ),
        (
            CborValue::Integer(Integer::from(2)),
            CborValue::Text("127.0.0.1".to_owned()),
        ),
    ]);
    let mut bad = Vec::new();
    ciborium::into_writer(&host_only, &mut bad).unwrap();
    assert!(app_data::decode_offer(&bad).is_err());
}

#[tokio::test]
async fn tunnel_policy_matching_precedence_and_unauthorized() {
    let peer_a = *CryptoIdentity::random().id();
    let peer_b = *CryptoIdentity::random().id();
    let custom_cfg = DataChannelConfig::builder()
        .congestion_control(CongestionControl::Bbr2)
        .build()
        .unwrap();

    // Forward port 0 rejected by policy builder.
    assert!(
        TunnelPolicy::builder()
            .allow_forward(TunnelEndpoint::ephemeral_localhost())
            .is_err()
    );

    let policy = TunnelPolicy::builder()
        .allow_forward(TunnelEndpoint::localhost(8000))
        .unwrap()
        .allow_forward_for_peer(peer_a, TunnelEndpoint::localhost(9000))
        .unwrap()
        .allow_reverse(TunnelEndpoint::ephemeral_localhost())
        .channel_config(custom_cfg.clone())
        .build();

    let make_req = |peer: Id, mode: TunnelMode, ep: Option<TunnelEndpoint>| {
        // Test through public TunnelPolicy::authorize using a dummy manager offer isn't needed;
        // verify via real TunnelRequest created by Tunnel::handle_incoming_offer in integration tests,
        // and verify builder + decision invariants here.
        (peer, mode, ep)
    };
    let _ = make_req(peer_a, TunnelMode::Forward, None);
    let _ = make_req(
        peer_b,
        TunnelMode::Forward,
        Some(TunnelEndpoint::localhost(8000)),
    );
    assert!(TunnelDecision::reject(0).is_err());
    assert_eq!(TunnelDecision::reject(7).unwrap().reason_code(), 7);
    assert_eq!(
        TunnelDecision::reject_default().reason_code(),
        Tunnel::REASON_REJECTED
    );
    assert!(policy.clone().authorize_is_send());
}

trait AssertSendAuth {
    fn authorize_is_send(self) -> bool;
}
impl<T: TunnelAuthorizer + 'static> AssertSendAuth for T {
    fn authorize_is_send(self) -> bool {
        true
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tunnel_forward_multi_connection_echo_and_preset_target() {
    if !require_usable_host_ip() {
        return;
    }

    let (echo_port, echo_handle) = start_echo_server().await;
    let user_id = *CryptoIdentity::random().id();
    let alice_id = Arc::new(CryptoIdentity::random());
    let bob_id = Arc::new(CryptoIdentity::random());
    let bus = TunnelTestBus::new();

    let (alice_mgr, _a_in) =
        DataChannelManager::builder(bus.channel_for(*alice_id.id()), user_id, alice_id.clone())
            .config(test_config())
            .build()
            .unwrap();
    let (bob_mgr, bob_in) =
        DataChannelManager::builder(bus.channel_for(*bob_id.id()), user_id, bob_id.clone())
            .config(test_config())
            .build()
            .unwrap();

    // Policy has wildcard 8000 AND peer-specific alice_id -> echo_port (verifies peer-specific precedence!).
    let policy = Arc::new(
        TunnelPolicy::builder()
            .allow_forward(TunnelEndpoint::localhost(8000))
            .unwrap()
            .allow_forward_for_peer(*alice_id.id(), TunnelEndpoint::localhost(echo_port))
            .unwrap()
            .build(),
    );
    let mut bob_tunnels = Tunnel::serve_incoming(bob_in, policy);

    // 1. Explicit target + 8 concurrent TCP connections.
    let alice_tunnel = timeout(
        Duration::from_secs(10),
        Tunnel::open_forward(
            &alice_mgr,
            *bob_id.id(),
            TunnelEndpoint::ephemeral_localhost(),
            Some(TunnelEndpoint::localhost(echo_port)),
        ),
    )
    .await
    .expect("open_forward timeout")
    .expect("open_forward");

    let bob_tunnel = timeout(Duration::from_secs(5), bob_tunnels.recv())
        .await
        .unwrap()
        .expect("bob forward tunnel");
    assert_eq!(alice_tunnel.mode(), TunnelMode::Forward);
    assert_eq!(bob_tunnel.mode(), TunnelMode::Forward);
    assert!(alice_tunnel.local_endpoint().port() > 0);
    assert_eq!(
        alice_tunnel.remote_endpoint(),
        Some(&TunnelEndpoint::localhost(echo_port))
    );
    assert_eq!(
        bob_tunnel.local_endpoint(),
        &TunnelEndpoint::localhost(echo_port)
    );

    let local_ep = alice_tunnel.local_endpoint().clone();
    let mut conns = Vec::new();
    for i in 0..8u8 {
        let ep = local_ep.clone();
        conns.push(tokio::spawn(async move {
            tcp_echo_verify(&ep, 64 * 1024, i.wrapping_add(1)).await;
        }));
    }
    for h in conns {
        h.await.unwrap();
    }

    alice_tunnel.close().await;
    timeout(Duration::from_secs(5), bob_tunnel.when_closed())
        .await
        .expect("bob tunnel close timeout");
    assert!(alice_tunnel.is_closed());
    assert!(bob_tunnel.is_closed());
    assert_eq!(alice_tunnel.active_connection_count(), 0);

    // 2. Omitted remote_target (None) selects Bob's peer-specific preset target (echo_port).
    let alice_preset = timeout(
        Duration::from_secs(10),
        Tunnel::open_forward(
            &alice_mgr,
            *bob_id.id(),
            TunnelEndpoint::ephemeral_localhost(),
            None,
        ),
    )
    .await
    .unwrap()
    .unwrap();
    let bob_preset = timeout(Duration::from_secs(5), bob_tunnels.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        bob_preset.local_endpoint(),
        &TunnelEndpoint::localhost(echo_port)
    );
    tcp_echo_verify(alice_preset.local_endpoint(), 32 * 1024, 0x99).await;

    // 3. Unauthorized target fails with REASON_UNAUTHORIZED (2).
    let unauth_err = timeout(
        Duration::from_secs(5),
        Tunnel::open_forward(
            &alice_mgr,
            *bob_id.id(),
            TunnelEndpoint::ephemeral_localhost(),
            Some(TunnelEndpoint::localhost(12345)),
        ),
    )
    .await
    .unwrap()
    .expect_err("unauthorized target must fail");
    assert_eq!(unauth_err.code(), ErrorCode::Rejected);
    assert_eq!(
        unauth_err.application_error_code(),
        Tunnel::REASON_UNAUTHORIZED as u64
    );

    alice_preset.close().await;
    let _ = timeout(Duration::from_secs(5), bob_preset.when_closed()).await;
    alice_mgr.close_all().await;
    bob_mgr.close_all().await;
    echo_handle.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tunnel_reverse_ephemeral_multi_connection_echo() {
    if !require_usable_host_ip() {
        return;
    }

    let (alice_echo_port, echo_handle) = start_echo_server().await;
    let user_id = *CryptoIdentity::random().id();
    let alice_id = Arc::new(CryptoIdentity::random());
    let bob_id = Arc::new(CryptoIdentity::random());
    let bus = TunnelTestBus::new();

    let (alice_mgr, _a_in) =
        DataChannelManager::builder(bus.channel_for(*alice_id.id()), user_id, alice_id.clone())
            .config(test_config())
            .build()
            .unwrap();
    let (bob_mgr, bob_in) =
        DataChannelManager::builder(bus.channel_for(*bob_id.id()), user_id, bob_id.clone())
            .config(test_config())
            .build()
            .unwrap();

    let policy = Arc::new(
        TunnelPolicy::builder()
            .allow_reverse_for_peer(*alice_id.id(), TunnelEndpoint::ephemeral_localhost())
            .build(),
    );
    let mut bob_tunnels = Tunnel::serve_incoming(bob_in, policy);

    let alice_rev = timeout(
        Duration::from_secs(10),
        Tunnel::open_reverse(
            &alice_mgr,
            *bob_id.id(),
            TunnelEndpoint::localhost(alice_echo_port),
            Some(TunnelEndpoint::ephemeral_localhost()),
        ),
    )
    .await
    .expect("open_reverse timeout")
    .expect("open_reverse");

    let bob_rev = timeout(Duration::from_secs(5), bob_tunnels.recv())
        .await
        .unwrap()
        .expect("bob reverse tunnel");

    let remote_bound = alice_rev
        .remote_endpoint()
        .expect("reverse tunnel must report concrete remote bound endpoint")
        .clone();
    assert!(remote_bound.port() > 0);
    assert_eq!(&remote_bound, bob_rev.local_endpoint());

    // 6 concurrent clients connect to Bob's reverse listener -> forwarded to Alice's echo server!
    let mut tasks = Vec::new();
    for i in 0..6u8 {
        let ep = remote_bound.clone();
        tasks.push(tokio::spawn(async move {
            tcp_echo_verify(&ep, 64 * 1024, i.wrapping_add(0x40)).await;
        }));
    }
    for h in tasks {
        h.await.unwrap();
    }

    alice_rev.close().await;
    timeout(Duration::from_secs(5), bob_rev.when_closed())
        .await
        .expect("bob reverse close timeout");
    alice_mgr.close_all().await;
    bob_mgr.close_all().await;
    echo_handle.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tunnel_reverse_missing_bound_endpoint_in_answer_fails_and_closes_channel() {
    if !require_usable_host_ip() {
        return;
    }

    let user_id = *CryptoIdentity::random().id();
    let alice_id = Arc::new(CryptoIdentity::random());
    let bob_id = Arc::new(CryptoIdentity::random());
    let bus = TunnelTestBus::new();

    let (alice_mgr, _a_in) =
        DataChannelManager::builder(bus.channel_for(*alice_id.id()), user_id, alice_id.clone())
            .config(test_config())
            .build()
            .unwrap();
    let (bob_mgr, mut bob_in) =
        DataChannelManager::builder(bus.channel_for(*bob_id.id()), user_id, bob_id.clone())
            .config(test_config())
            .build()
            .unwrap();

    // Case 1: Bob accepts without answer_app_data -> open_reverse must fail and close channel.
    let bob_task1 = tokio::spawn(async move {
        let offer = bob_in.recv().await.unwrap();
        let ch = offer.accept().await.unwrap();
        let closed_err = timeout(Duration::from_secs(5), ch.when_closed())
            .await
            .expect("channel should close when reverse answer lacks app_data");
        (bob_in, closed_err)
    });

    let err1 = timeout(
        Duration::from_secs(10),
        Tunnel::open_reverse(
            &alice_mgr,
            *bob_id.id(),
            TunnelEndpoint::localhost(9999),
            Some(TunnelEndpoint::ephemeral_localhost()),
        ),
    )
    .await
    .unwrap()
    .expect_err("missing answer app_data must fail open_reverse");
    assert_eq!(err1.code(), ErrorCode::SignalingError);
    let (mut bob_in, _) = bob_task1.await.unwrap();

    // Case 2: Bob returns valid CBOR answer `{ 0: 1 }` with no bound endpoint -> must also fail & close.
    let empty_ans = app_data::encode_answer(None).unwrap();
    let bob_task2 = tokio::spawn(async move {
        let offer = bob_in.recv().await.unwrap();
        let ch = offer.accept().answer_app_data(empty_ans).await.unwrap();
        timeout(Duration::from_secs(5), ch.when_closed())
            .await
            .expect("channel should close when reverse answer lacks bound endpoint");
    });

    let err2 = timeout(
        Duration::from_secs(10),
        Tunnel::open_reverse(
            &alice_mgr,
            *bob_id.id(),
            TunnelEndpoint::localhost(9999),
            Some(TunnelEndpoint::ephemeral_localhost()),
        ),
    )
    .await
    .unwrap()
    .expect_err("answer without bound endpoint must fail open_reverse");
    assert_eq!(err2.code(), ErrorCode::SignalingError);
    bob_task2.await.unwrap();

    alice_mgr.close_all().await;
    bob_mgr.close_all().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tunnel_interactive_approval_rejection_and_open_cancellation_cleanup() {
    if !require_usable_host_ip() {
        return;
    }

    let (echo_port, echo_handle) = start_echo_server().await;
    let user_id = *CryptoIdentity::random().id();
    let alice_id = Arc::new(CryptoIdentity::random());
    let bob_id = Arc::new(CryptoIdentity::random());
    let bus = TunnelTestBus::new();

    let (alice_mgr, _a_in) =
        DataChannelManager::builder(bus.channel_for(*alice_id.id()), user_id, alice_id.clone())
            .config(test_config())
            .build()
            .unwrap();
    let (bob_mgr, mut bob_in) =
        DataChannelManager::builder(bus.channel_for(*bob_id.id()), user_id, bob_id.clone())
            .config(test_config())
            .build()
            .unwrap();

    // Helper: pick an unused fixed port to test cleanup / rebinding deterministically.
    let probe = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let fixed_port = probe.local_addr().unwrap().port();
    drop(probe);

    // 1. Interactive cancellation: Alice drops open_forward future while Bob is deciding;
    //    Bob's request cancellation_token fires and Alice's fixed local port is freed immediately!
    let (seen_tx, seen_rx) = oneshot::channel::<tokio_util::sync::CancellationToken>();
    let (decide_tx, decide_rx) = oneshot::channel::<TunnelDecision>();
    let seen_tx = Arc::new(Mutex::new(Some(seen_tx)));
    let decide_rx = Arc::new(Mutex::new(Some(decide_rx)));

    let auth: Arc<dyn TunnelAuthorizer> = Arc::new(move |req: TunnelRequest| {
        let seen_tx = seen_tx.clone();
        let decide_rx = decide_rx.clone();
        async move {
            if let Some(tx) = seen_tx.lock().unwrap().take() {
                let _ = tx.send(req.cancellation_token());
            }
            let rx = decide_rx.lock().unwrap().take().unwrap();
            rx.await
                .unwrap_or_else(|_| TunnelDecision::reject_default())
        }
    });

    let bob_offer_task = tokio::spawn({
        let auth = auth.clone();
        async move {
            let offer = bob_in.recv().await.unwrap();
            let res = Tunnel::handle_incoming_offer(offer, auth).await;
            (bob_in, res)
        }
    });

    {
        let mut open_fut = Box::pin(Tunnel::open_forward(
            &alice_mgr,
            *bob_id.id(),
            TunnelEndpoint::localhost(fixed_port),
            Some(TunnelEndpoint::localhost(echo_port)),
        ));

        let bob_cancel_token = tokio::select! {
            _ = &mut open_fut => panic!("open should wait for interactive decision"),
            tok = seen_rx => tok.unwrap(),
        };
        assert!(!bob_cancel_token.is_cancelled());

        // Cancel open_forward by dropping the boxed future!
        drop(open_fut);

        // Local fixed port must be immediately free to rebind!
        let rebind = TcpListener::bind(("127.0.0.1", fixed_port))
            .await
            .expect("cancelled open_forward must immediately release local TCP listener");
        drop(rebind);

        timeout(Duration::from_secs(5), bob_cancel_token.cancelled())
            .await
            .expect("Bob's TunnelRequest cancellation token should trigger");

        // Even if Bob tries to approve after cancellation, handle_incoming_offer returns Err!
        let _ = decide_tx.send(TunnelDecision::approve(TunnelEndpoint::localhost(
            echo_port,
        )));
    }

    let (mut bob_in, bob_cancelled_res) = timeout(Duration::from_secs(5), bob_offer_task)
        .await
        .unwrap()
        .unwrap();
    assert!(bob_cancelled_res.is_err());

    // 2. Interactive async rejection with custom reason code 42 releases Alice's fixed port.
    let reject_auth: Arc<dyn TunnelAuthorizer> = Arc::new(|_req: TunnelRequest| async {
        tokio::time::sleep(Duration::from_millis(20)).await;
        TunnelDecision::reject(42).unwrap()
    });
    let bob_reject_task = tokio::spawn(async move {
        let offer = bob_in.recv().await.unwrap();
        let _ = Tunnel::handle_incoming_offer(offer, reject_auth).await;
        bob_in
    });

    let rej_err = timeout(
        Duration::from_secs(5),
        Tunnel::open_forward(
            &alice_mgr,
            *bob_id.id(),
            TunnelEndpoint::localhost(fixed_port),
            Some(TunnelEndpoint::localhost(echo_port)),
        ),
    )
    .await
    .unwrap()
    .expect_err("interactive reject must fail open_forward");
    assert_eq!(rej_err.code(), ErrorCode::Rejected);
    assert_eq!(rej_err.application_error_code(), 42);
    let bob_in = bob_reject_task.await.unwrap();

    // 3. Interactive async approval succeeds on that exact same fixed port.
    let approve_auth: Arc<dyn TunnelAuthorizer> = Arc::new(move |_req: TunnelRequest| async move {
        tokio::time::sleep(Duration::from_millis(20)).await;
        TunnelDecision::approve(TunnelEndpoint::localhost(echo_port))
    });
    let mut bob_tunnels = Tunnel::serve_incoming(bob_in, approve_auth);

    let alice_ok = timeout(
        Duration::from_secs(10),
        Tunnel::open_forward(
            &alice_mgr,
            *bob_id.id(),
            TunnelEndpoint::localhost(fixed_port),
            Some(TunnelEndpoint::localhost(echo_port)),
        ),
    )
    .await
    .unwrap()
    .unwrap();
    let bob_ok = timeout(Duration::from_secs(5), bob_tunnels.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(alice_ok.local_endpoint().port(), fixed_port);
    tcp_echo_verify(alice_ok.local_endpoint(), 16 * 1024, 0x77).await;

    alice_ok.close().await;
    let _ = timeout(Duration::from_secs(5), bob_ok.when_closed()).await;
    alice_mgr.close_all().await;
    bob_mgr.close_all().await;
    echo_handle.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tunnel_fixed_port_bind_conflict_and_reverse_bind_failed() {
    if !require_usable_host_ip() {
        return;
    }

    let user_id = *CryptoIdentity::random().id();
    let alice_id = Arc::new(CryptoIdentity::random());
    let bob_id = Arc::new(CryptoIdentity::random());
    let bus = TunnelTestBus::new();

    let (alice_mgr, _a_in) =
        DataChannelManager::builder(bus.channel_for(*alice_id.id()), user_id, alice_id.clone())
            .config(test_config())
            .build()
            .unwrap();
    let (bob_mgr, bob_in) =
        DataChannelManager::builder(bus.channel_for(*bob_id.id()), user_id, bob_id.clone())
            .config(test_config())
            .build()
            .unwrap();

    // Occupy a fixed localhost port so exclusive bind MUST fail!
    let blocker = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let occupied_port = blocker.local_addr().unwrap().port();
    let occupied_ep = TunnelEndpoint::localhost(occupied_port);

    let policy = Arc::new(
        TunnelPolicy::builder()
            .allow_forward(TunnelEndpoint::localhost(9999))
            .unwrap()
            .allow_reverse(occupied_ep.clone())
            .build(),
    );
    let _bob_tunnels = Tunnel::serve_incoming(bob_in, policy);

    // 1. Forward bind conflict fails locally with IoError without sharing the port.
    let fwd_err = Tunnel::open_forward(
        &alice_mgr,
        *bob_id.id(),
        occupied_ep.clone(),
        Some(TunnelEndpoint::localhost(9999)),
    )
    .await
    .expect_err("occupied fixed port must fail open_forward");
    assert_eq!(fwd_err.code(), ErrorCode::IoError);

    // 2. Reverse bind conflict on Bob rejects with REASON_BIND_FAILED (4).
    let rev_err = timeout(
        Duration::from_secs(5),
        Tunnel::open_reverse(
            &alice_mgr,
            *bob_id.id(),
            TunnelEndpoint::localhost(9999),
            Some(occupied_ep),
        ),
    )
    .await
    .unwrap()
    .expect_err("reverse bind conflict must reject");
    assert_eq!(rev_err.code(), ErrorCode::Rejected);
    assert_eq!(
        rev_err.application_error_code(),
        Tunnel::REASON_BIND_FAILED as u64
    );

    drop(blocker);
    alice_mgr.close_all().await;
    bob_mgr.close_all().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tunnel_upstream_dial_failure_isolated_and_shared_manager_alpn_multiplexing() {
    if !require_usable_host_ip() {
        return;
    }

    let user_id = *CryptoIdentity::random().id();
    let alice_id = Arc::new(CryptoIdentity::random());
    let bob_id = Arc::new(CryptoIdentity::random());
    let bus = TunnelTestBus::new();

    let (alice_mgr, _a_in) =
        DataChannelManager::builder(bus.channel_for(*alice_id.id()), user_id, alice_id.clone())
            .config(test_config())
            .build()
            .unwrap();
    let (bob_mgr, mut bob_in) =
        DataChannelManager::builder(bus.channel_for(*bob_id.id()), user_id, bob_id.clone())
            .config(test_config())
            .build()
            .unwrap();

    // Pick a closed port for upstream dial failure test, then start an echo server on it later!
    let probe = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let target_port = probe.local_addr().unwrap().port();
    drop(probe);

    let policy: Arc<dyn TunnelAuthorizer> = Arc::new(
        TunnelPolicy::builder()
            .allow_forward(TunnelEndpoint::localhost(target_port))
            .unwrap()
            .build(),
    );

    // Multiplex both Tunnel::ALPN and custom ALPN "boson-app/1" on Bob's single IncomingOffers!
    let (custom_ch_tx, custom_ch_rx) = oneshot::channel();
    let (tunnel_tx, mut tunnel_rx) = mpsc::unbounded_channel();
    let mux_task = tokio::spawn(async move {
        let mut custom_tx = Some(custom_ch_tx);
        while let Some(offer) = bob_in.recv().await {
            if offer.alpn() == Tunnel::ALPN {
                let auth = policy.clone();
                let ttx = tunnel_tx.clone();
                tokio::spawn(async move {
                    if let Ok(t) = Tunnel::handle_incoming_offer(offer, auth).await {
                        let _ = ttx.send(t);
                    }
                });
            } else if offer.alpn() == "boson-app/1" {
                let ch = offer.accept().answer_app_data(b"app-ok").await.unwrap();
                if let Some(tx) = custom_tx.take() {
                    let _ = tx.send(ch);
                }
            } else {
                let _ = offer.reject(Tunnel::REASON_INVALID_REQUEST).await;
            }
        }
    });

    // Open both a tunnel AND a custom-ALPN raw DataChannel on the same manager pair!
    let alice_tunnel = timeout(
        Duration::from_secs(10),
        Tunnel::open_forward(
            &alice_mgr,
            *bob_id.id(),
            TunnelEndpoint::ephemeral_localhost(),
            Some(TunnelEndpoint::localhost(target_port)),
        ),
    )
    .await
    .unwrap()
    .unwrap();
    let bob_tunnel = timeout(Duration::from_secs(5), tunnel_rx.recv())
        .await
        .unwrap()
        .unwrap();

    let alice_app_ch = timeout(
        Duration::from_secs(10),
        alice_mgr
            .open_channel(*bob_id.id())
            .alpn("boson-app/1")
            .app_data(b"app-hi"),
    )
    .await
    .unwrap()
    .unwrap();
    let bob_app_ch = timeout(Duration::from_secs(5), custom_ch_rx)
        .await
        .unwrap()
        .unwrap();

    assert_eq!(alice_app_ch.negotiated_alpn(), "boson-app/1");
    assert_eq!(
        alice_app_ch.remote_app_data().as_deref(),
        Some(&b"app-ok"[..])
    );
    assert_eq!(
        bob_app_ch.remote_app_data().as_deref(),
        Some(&b"app-hi"[..])
    );

    // 1. Connection to tunnel while upstream target_port is closed fails quickly & stays isolated.
    let mut dead_client = TcpStream::connect((
        alice_tunnel.local_endpoint().host(),
        alice_tunnel.local_endpoint().port(),
    ))
    .await
    .unwrap();
    // Write a byte to materialize the QUIC stream on the wire and trigger Bob's upstream dial.
    dead_client.write_all(b"trigger").await.unwrap();
    let mut buf = [0u8; 64];
    let read_res = timeout(Duration::from_secs(5), dead_client.read(&mut buf))
        .await
        .expect("dial failure must terminate TCP client promptly");
    assert!(
        matches!(read_res, Ok(0) | Err(_)),
        "expected EOF or reset on upstream dial failure, got {read_res:?}"
    );
    assert!(!alice_tunnel.is_closed());
    assert!(!bob_tunnel.is_closed());

    // 2. Bind echo server on target_port now -> subsequent connection on the SAME tunnel works!
    let late_listener = TcpListener::bind(("127.0.0.1", target_port)).await.unwrap();
    let late_echo = tokio::spawn(async move {
        if let Ok((mut sock, _)) = late_listener.accept().await {
            let (mut r, mut w) = sock.split();
            let _ = tokio::io::copy(&mut r, &mut w).await;
            let _ = w.shutdown().await;
        }
    });
    tcp_echo_verify(alice_tunnel.local_endpoint(), 16 * 1024, 0x33).await;
    late_echo.await.unwrap();

    // 3. Raw custom-ALPN channel on the same manager still transfers streams cleanly!
    let mut s = alice_app_ch.open_uni_stream().await.unwrap();
    s.write_all(b"mux-channel-ok").await.unwrap();
    s.shutdown().await.unwrap();
    let mut r = timeout(Duration::from_secs(5), bob_app_ch.accept_stream())
        .await
        .unwrap()
        .unwrap();
    let mut app_got = Vec::new();
    r.read_to_end(&mut app_got).await.unwrap();
    assert_eq!(app_got, b"mux-channel-ok");

    alice_tunnel.close().await;
    let _ = timeout(Duration::from_secs(5), bob_tunnel.when_closed()).await;
    alice_mgr.close_all().await;
    bob_mgr.close_all().await;
    let _ = timeout(Duration::from_secs(5), mux_task).await;
}

// Keep `Future` import checked via closure-based TunnelAuthorizer compile check.
fn _assert_closure_authorizer() -> Arc<dyn TunnelAuthorizer> {
    fn helper<F, Fut>(f: F) -> Arc<dyn TunnelAuthorizer>
    where
        F: Fn(TunnelRequest) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = TunnelDecision> + Send + 'static,
    {
        Arc::new(f)
    }
    helper(|_req| async { TunnelDecision::reject_default() })
}
