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
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use boson_api::{CryptoIdentity, Id, Identity};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{Notify, mpsc, watch};
use tokio::time::timeout;

use crate::ice::select_local_bind_addresses;
use crate::manager::local_wins_glare;
use crate::{
    BoxFuture, DataChannelConfig, DataChannelManager, ErrorCode, FINGERPRINT_BYTES, IncomingSignal,
    Result, SignalMessage, SignalType, SignalingChannel,
};

type SendInterceptor =
    Arc<dyn Fn(Id, Id, SignalMessage) -> BoxFuture<'static, Option<SignalMessage>> + Send + Sync>;

struct ManagerTestBus {
    peers: Mutex<HashMap<Id, Vec<mpsc::UnboundedSender<IncomingSignal>>>>,
    sent_log: Mutex<Vec<(Id, Id, SignalType, String)>>,
    interceptor: Mutex<Option<SendInterceptor>>,
}

impl ManagerTestBus {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            peers: Mutex::new(HashMap::new()),
            sent_log: Mutex::new(Vec::new()),
            interceptor: Mutex::new(None),
        })
    }

    fn set_interceptor(&self, hook: SendInterceptor) {
        *self.interceptor.lock().unwrap() = Some(hook);
    }

    fn channel_for(self: &Arc<Self>, local_id: Id) -> Arc<BusSignaling> {
        Arc::new(BusSignaling {
            local_id,
            bus: self.clone(),
        })
    }

    fn inject(&self, from: Id, to: Id, msg: SignalMessage) {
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
                message: msg.clone(),
            });
        }
    }

    fn sent_entries(&self) -> Vec<(Id, Id, SignalType, String)> {
        self.sent_log.lock().unwrap().clone()
    }
}

struct BusSignaling {
    local_id: Id,
    bus: Arc<ManagerTestBus>,
}

impl SignalingChannel for BusSignaling {
    fn send(&self, remote_peer_id: Id, message: SignalMessage) -> BoxFuture<'_, Result<()>> {
        let from = self.local_id;
        let bus = self.bus.clone();
        Box::pin(async move {
            let hook = bus.interceptor.lock().unwrap().clone();
            let effective = match hook {
                Some(h) => match h(from, remote_peer_id, message).await {
                    Some(m) => m,
                    None => return Ok(()),
                },
                None => message,
            };
            bus.sent_log.lock().unwrap().push((
                from,
                remote_peer_id,
                effective.signal_type(),
                effective.session_id().to_owned(),
            ));
            bus.inject(from, remote_peer_id, effective);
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

fn fast_config() -> DataChannelConfig {
    DataChannelConfig::builder()
        .connect_timeout(Duration::from_secs(10))
        .require_identity_binding(false)
        .build()
        .unwrap()
}

#[test]
fn local_wins_glare_unsigned_tie_breaker_and_peer_id_ordering() {
    let mut a_bytes = [0u8; 32];
    let mut b_bytes = [0u8; 32];
    a_bytes[0] = 0x10;
    b_bytes[0] = 0x90; // High bit set to verify unsigned byte comparison
    let id_low = Id::from_bytes(a_bytes);
    let id_high = Id::from_bytes(b_bytes);

    // Higher unsigned u64 tie-breaker wins, including values > i64::MAX.
    assert!(local_wins_glare(u64::MAX, id_low, i64::MAX as u64, id_high));
    assert!(!local_wins_glare(
        i64::MAX as u64,
        id_high,
        u64::MAX,
        id_low
    ));
    assert!(local_wins_glare(2, id_low, 1, id_high));
    assert!(!local_wins_glare(1, id_high, 2, id_low));

    // Exact tie breaks by unsigned lexicographical peer ID bytes.
    assert!(local_wins_glare(42, id_high, 42, id_low));
    assert!(!local_wins_glare(42, id_low, 42, id_high));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn manager_per_channel_alpn_app_data_and_async_admission() {
    if !require_usable_host_ip() {
        return;
    }

    let user_id = *CryptoIdentity::random().id();
    let alice_id = Arc::new(CryptoIdentity::random());
    let bob_id = Arc::new(CryptoIdentity::random());
    let bus = ManagerTestBus::new();

    let (alice_mgr, mut alice_incoming) =
        DataChannelManager::builder(bus.channel_for(*alice_id.id()), user_id, alice_id.clone())
            .config(fast_config())
            .build()
            .unwrap();
    let (bob_mgr, mut bob_incoming) =
        DataChannelManager::builder(bus.channel_for(*bob_id.id()), user_id, bob_id.clone())
            .config(fast_config())
            .build()
            .unwrap();

    let open_fut = alice_mgr
        .open_channel(*bob_id.id())
        .alpn("boson-sync/1")
        .app_data(b"hello-offer");
    let open_task = tokio::spawn(async move { open_fut.await });

    let offer = timeout(Duration::from_secs(5), bob_incoming.recv())
        .await
        .expect("offer recv timeout")
        .expect("incoming offer");
    assert_eq!(offer.remote_peer_id(), *alice_id.id());
    assert_eq!(offer.alpn(), "boson-sync/1");
    assert_eq!(offer.app_data(), Some(&b"hello-offer"[..]));
    assert!(!offer.is_cancelled());

    // Verify no ANSWER has been sent while awaiting asynchronous application decision.
    tokio::time::sleep(Duration::from_millis(40)).await;
    assert!(
        !bus.sent_entries()
            .iter()
            .any(|(_, _, ty, _)| *ty == SignalType::Answer),
        "ANSWER must not be sent before offer.accept()"
    );

    let bob_ch = timeout(
        Duration::from_secs(10),
        offer.accept().answer_app_data(b"ok-answer"),
    )
    .await
    .expect("bob accept timeout")
    .expect("bob accept");

    let alice_ch = timeout(Duration::from_secs(10), open_task)
        .await
        .expect("alice open join timeout")
        .unwrap()
        .expect("alice open");

    assert_eq!(alice_ch.negotiated_alpn(), "boson-sync/1");
    assert_eq!(bob_ch.negotiated_alpn(), "boson-sync/1");
    assert_eq!(
        alice_ch.remote_app_data().as_deref(),
        Some(&b"ok-answer"[..])
    );
    assert_eq!(
        bob_ch.remote_app_data().as_deref(),
        Some(&b"hello-offer"[..])
    );
    assert_eq!(alice_mgr.active_channels().len(), 1);
    assert_eq!(bob_mgr.active_channels().len(), 1);

    // Exchange data over the managed channel.
    let mut a_stream = alice_ch.open_uni_stream().await.unwrap();
    a_stream.write_all(b"managed-payload").await.unwrap();
    a_stream.shutdown().await.unwrap();
    let mut b_stream = timeout(Duration::from_secs(5), bob_ch.accept_stream())
        .await
        .unwrap()
        .expect("bob stream");
    let mut buf = Vec::new();
    b_stream.read_to_end(&mut buf).await.unwrap();
    assert_eq!(buf, b"managed-payload");

    alice_mgr.close_all().await;
    bob_mgr.close_all().await;
    assert!(alice_mgr.is_closed());
    assert!(alice_mgr.active_channels().is_empty());
    assert!(alice_incoming.recv().await.is_none());
    assert!(bob_incoming.recv().await.is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn manager_rejection_reason_code_dropped_consumer_and_refreshed_offer_suppression() {
    if !require_usable_host_ip() {
        return;
    }

    let user_id = *CryptoIdentity::random().id();
    let alice_id = Arc::new(CryptoIdentity::random());
    let bob_id = Arc::new(CryptoIdentity::random());
    let bus = ManagerTestBus::new();

    let (alice_mgr, _alice_in) =
        DataChannelManager::builder(bus.channel_for(*alice_id.id()), user_id, alice_id.clone())
            .config(fast_config())
            .build()
            .unwrap();
    let (bob_mgr, mut bob_in) =
        DataChannelManager::builder(bus.channel_for(*bob_id.id()), user_id, bob_id.clone())
            .config(fast_config())
            .build()
            .unwrap();

    // 1. Explicit rejection propagates reason_code = 42.
    let open_fut = alice_mgr.open_channel(*bob_id.id());
    let open_task = tokio::spawn(async move { open_fut.await });

    let offer = timeout(Duration::from_secs(5), bob_in.recv())
        .await
        .unwrap()
        .unwrap();
    let rejected_signal = offer.signal_message().clone();
    // Invalid non-positive reason code is rejected? Test valid reject(42) after invalid check via separate offer.
    offer.reject(42).await.unwrap();

    let err = timeout(Duration::from_secs(5), open_task)
        .await
        .unwrap()
        .unwrap()
        .expect_err("open must fail with Rejected");
    assert_eq!(err.code(), ErrorCode::Rejected);
    assert_eq!(err.application_error_code(), 42);

    // 2. Refreshed cumulative OFFER snapshot for the same rejected session must NOT reopen admission.
    bus.inject(*alice_id.id(), *bob_id.id(), rejected_signal);
    let reopened = timeout(Duration::from_millis(120), bob_in.recv()).await;
    assert!(
        reopened.is_err(),
        "refreshed OFFER for rejected session must be suppressed"
    );

    // 3. Rejecting with non-positive reason code returns InvalidInput.
    let open_fut2 = alice_mgr.open_channel(*bob_id.id());
    let open_task2 = tokio::spawn(async move { open_fut2.await });
    let offer2 = timeout(Duration::from_secs(5), bob_in.recv())
        .await
        .unwrap()
        .unwrap();
    let bad_err = offer2.reject(0).await.expect_err("0 must fail");
    assert_eq!(bad_err.code(), ErrorCode::InvalidInput);
    // Dropping offer2 after failed reject(0) auto-rejects with reason 1 so Alice unblocks cleanly.
    let err2 = timeout(Duration::from_secs(5), open_task2)
        .await
        .unwrap()
        .unwrap()
        .expect_err("dropped offer must reject");
    assert_eq!(err2.code(), ErrorCode::Rejected);
    assert_eq!(err2.application_error_code(), 1);

    // 4. Dropping IncomingOffers consumer causes automatic rejection with reason code 1.
    drop(bob_in);
    let err3 = timeout(Duration::from_secs(5), alice_mgr.open_channel(*bob_id.id()))
        .await
        .unwrap()
        .expect_err("dropped IncomingOffers must reject");
    assert_eq!(err3.code(), ErrorCode::Rejected);
    assert_eq!(err3.application_error_code(), 1);

    alice_mgr.close_all().await;
    bob_mgr.close_all().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn manager_offer_cancellation_admission_timeout_and_stale_offer() {
    if !require_usable_host_ip() {
        return;
    }

    let user_id = *CryptoIdentity::random().id();
    let alice_id = Arc::new(CryptoIdentity::random());
    let bob_id = Arc::new(CryptoIdentity::random());
    let bus = ManagerTestBus::new();

    let bob_cfg = DataChannelConfig::builder()
        .connect_timeout(Duration::from_secs(10))
        .offer_admission_timeout(Duration::from_millis(200))
        .max_offer_age(Duration::from_secs(60))
        .require_identity_binding(false)
        .build()
        .unwrap();

    let (alice_mgr, _alice_in) =
        DataChannelManager::builder(bus.channel_for(*alice_id.id()), user_id, alice_id.clone())
            .config(fast_config())
            .build()
            .unwrap();
    let (bob_mgr, mut bob_in) =
        DataChannelManager::builder(bus.channel_for(*bob_id.id()), user_id, bob_id.clone())
            .config(bob_cfg)
            .build()
            .unwrap();

    // 1. Stale OFFER (created_at older than max_offer_age) is silently ignored.
    let stale_ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        .saturating_sub(600);
    let stale_offer = SignalMessage::builder(SignalType::Offer, "stale-session-01")
        .ice_credentials("ufrag123", "password1234567890123456")
        .cert_fingerprint([0x11u8; FINGERPRINT_BYTES])
        .tie_breaker(99)
        .created_at(stale_ts)
        .build()
        .unwrap();
    bus.inject(*alice_id.id(), *bob_id.id(), stale_offer);
    assert!(
        timeout(Duration::from_millis(80), bob_in.recv())
            .await
            .is_err(),
        "stale OFFER must be ignored"
    );

    // 2. Remote cancellation (dropping OpenChannelFuture) cancels Bob's IncomingOffer token.
    {
        let mut open_fut = Box::pin(alice_mgr.open_channel(*bob_id.id()).into_future());
        let offer = tokio::select! {
            _ = &mut open_fut => panic!("open should not complete before acceptance"),
            o = bob_in.recv() => o.expect("bob offer"),
        };
        let token = offer.cancellation_token();
        assert!(!token.is_cancelled());

        // Drop open_fut -> triggers cancellation CLOSE to Bob.
        drop(open_fut);

        timeout(Duration::from_secs(5), token.cancelled())
            .await
            .expect("cancellation token should fire on remote cancel");
        assert!(offer.is_cancelled());
        let accept_err = offer
            .accept()
            .await
            .expect_err("accepting cancelled offer must fail");
        assert_eq!(accept_err.code(), ErrorCode::Closed);
    }

    // 3. Admission timeout cancels Bob's offer and fails Alice with Rejected(1).
    let open_fut2 = alice_mgr.open_channel(*bob_id.id());
    let open_task2 = tokio::spawn(async move { open_fut2.await });
    let offer2 = timeout(Duration::from_secs(5), bob_in.recv())
        .await
        .unwrap()
        .unwrap();
    let token2 = offer2.cancellation_token();
    timeout(Duration::from_secs(3), token2.cancelled())
        .await
        .expect("admission timeout should cancel token");
    assert!(offer2.is_cancelled());

    let err = timeout(Duration::from_secs(5), open_task2)
        .await
        .unwrap()
        .unwrap()
        .expect_err("admission timeout must reject offerer");
    assert_eq!(err.code(), ErrorCode::Rejected);
    assert_eq!(err.application_error_code(), 1);

    alice_mgr.close_all().await;
    bob_mgr.close_all().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn manager_collapsible_glare_produces_single_channel() {
    if !require_usable_host_ip() {
        return;
    }

    let user_id = *CryptoIdentity::random().id();
    let alice_id = Arc::new(CryptoIdentity::random());
    let bob_id = Arc::new(CryptoIdentity::random());
    let bus = ManagerTestBus::new();

    // Hold the first OFFER from each peer until BOTH peers have sent their OFFER, then release!
    let (release_tx, release_rx) = watch::channel(false);
    let seen_offerers = Arc::new(Mutex::new(Vec::<Id>::new()));
    bus.set_interceptor(Arc::new(move |from, _to, msg| {
        let release_tx = release_tx.clone();
        let mut release_rx = release_rx.clone();
        let seen_offerers = seen_offerers.clone();
        Box::pin(async move {
            if msg.signal_type() == SignalType::Offer {
                let should_wait = {
                    let mut g = seen_offerers.lock().unwrap();
                    if !g.contains(&from) {
                        g.push(from);
                        if g.len() >= 2 {
                            let _ = release_tx.send(true);
                        }
                        true
                    } else {
                        false
                    }
                };
                if should_wait {
                    while !*release_rx.borrow_and_update() {
                        if release_rx.changed().await.is_err() {
                            break;
                        }
                    }
                }
            }
            Some(msg)
        })
    }));

    let (alice_mgr, mut alice_in) =
        DataChannelManager::builder(bus.channel_for(*alice_id.id()), user_id, alice_id.clone())
            .config(fast_config())
            .build()
            .unwrap();
    let (bob_mgr, mut bob_in) =
        DataChannelManager::builder(bus.channel_for(*bob_id.id()), user_id, bob_id.clone())
            .config(fast_config())
            .build()
            .unwrap();

    let (alice_res, bob_res) = timeout(Duration::from_secs(10), async {
        tokio::join!(
            alice_mgr.open_channel(*bob_id.id()),
            bob_mgr.open_channel(*alice_id.id())
        )
    })
    .await
    .expect("collapsible glare timed out");

    let alice_ch = alice_res.expect("alice collapsible glare channel");
    let bob_ch = bob_res.expect("bob collapsible glare channel");

    assert_eq!(alice_ch.session_id(), bob_ch.session_id());
    assert_ne!(
        alice_ch.is_offerer(),
        bob_ch.is_offerer(),
        "exactly one side must remain offerer and the other must yield to answerer"
    );
    assert!(
        alice_in.try_recv().is_err(),
        "collapsible glare must not surface IncomingOffer"
    );
    assert!(
        bob_in.try_recv().is_err(),
        "collapsible glare must not surface IncomingOffer"
    );

    // Verify data flows cleanly over the collapsed channel.
    let mut s = alice_ch.open_uni_stream().await.unwrap();
    s.write_all(b"glare-collapsed-ok").await.unwrap();
    s.shutdown().await.unwrap();
    let mut r = timeout(Duration::from_secs(5), bob_ch.accept_stream())
        .await
        .unwrap()
        .expect("bob stream");
    let mut got = Vec::new();
    r.read_to_end(&mut got).await.unwrap();
    assert_eq!(got, b"glare-collapsed-ok");

    alice_mgr.close_all().await;
    bob_mgr.close_all().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn manager_non_collapsible_glare_orders_both_channels_independently() {
    if !require_usable_host_ip() {
        return;
    }

    let user_id = *CryptoIdentity::random().id();
    let alice_id = Arc::new(CryptoIdentity::random());
    let bob_id = Arc::new(CryptoIdentity::random());
    let bus = ManagerTestBus::new();

    // Hold the first OFFER from each peer until BOTH have sent their initial OFFER.
    let (release_tx, release_rx) = watch::channel(false);
    let seen_offerers = Arc::new(Mutex::new(Vec::<Id>::new()));
    bus.set_interceptor(Arc::new(move |from, _to, msg| {
        let release_tx = release_tx.clone();
        let mut release_rx = release_rx.clone();
        let seen_offerers = seen_offerers.clone();
        Box::pin(async move {
            if msg.signal_type() == SignalType::Offer {
                let should_wait = {
                    let mut g = seen_offerers.lock().unwrap();
                    if g.len() < 2 && !g.contains(&from) {
                        g.push(from);
                        if g.len() >= 2 {
                            let _ = release_tx.send(true);
                        }
                        true
                    } else {
                        false
                    }
                };
                if should_wait {
                    while !*release_rx.borrow_and_update() {
                        if release_rx.changed().await.is_err() {
                            break;
                        }
                    }
                }
            }
            Some(msg)
        })
    }));

    let (alice_mgr, mut alice_in) =
        DataChannelManager::builder(bus.channel_for(*alice_id.id()), user_id, alice_id.clone())
            .config(fast_config())
            .build()
            .unwrap();
    let (bob_mgr, mut bob_in) =
        DataChannelManager::builder(bus.channel_for(*bob_id.id()), user_id, bob_id.clone())
            .config(fast_config())
            .build()
            .unwrap();

    // Auto-accept incoming offers on both managers (verifying each receives the peer's distinct ALPN/app_data).
    let alice_accept_task = tokio::spawn(async move {
        let offer = alice_in.recv().await.expect("alice incoming offer");
        assert_eq!(offer.alpn(), "boson-b/1");
        assert_eq!(offer.app_data(), Some(&b"from-bob"[..]));
        offer
            .accept()
            .answer_app_data(b"ack-from-alice")
            .await
            .unwrap()
    });
    let bob_accept_task = tokio::spawn(async move {
        let offer = bob_in.recv().await.expect("bob incoming offer");
        assert_eq!(offer.alpn(), "boson-a/1");
        assert_eq!(offer.app_data(), Some(&b"from-alice"[..]));
        offer
            .accept()
            .answer_app_data(b"ack-from-bob")
            .await
            .unwrap()
    });

    let (alice_out, bob_out, alice_in_ch, bob_in_ch) = timeout(Duration::from_secs(20), async {
        let (a_out, b_out, a_in, b_in) = tokio::join!(
            alice_mgr
                .open_channel(*bob_id.id())
                .alpn("boson-a/1")
                .app_data(b"from-alice"),
            bob_mgr
                .open_channel(*alice_id.id())
                .alpn("boson-b/1")
                .app_data(b"from-bob"),
            alice_accept_task,
            bob_accept_task,
        );
        (a_out.unwrap(), b_out.unwrap(), a_in.unwrap(), b_in.unwrap())
    })
    .await
    .expect("non-collapsible glare timed out");

    assert_ne!(alice_out.session_id(), bob_out.session_id());
    assert_eq!(alice_out.session_id(), bob_in_ch.session_id());
    assert_eq!(bob_out.session_id(), alice_in_ch.session_id());
    assert_eq!(alice_out.negotiated_alpn(), "boson-a/1");
    assert_eq!(bob_out.negotiated_alpn(), "boson-b/1");
    assert_eq!(alice_mgr.active_channels().len(), 2);
    assert_eq!(bob_mgr.active_channels().len(), 2);

    alice_mgr.close_all().await;
    bob_mgr.close_all().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn manager_cancelled_open_holds_peer_slot_until_close_and_recovers_from_stalled_close() {
    if !require_usable_host_ip() {
        return;
    }

    let user_id = *CryptoIdentity::random().id();
    let alice_id = Arc::new(CryptoIdentity::random());
    let bob_id = Arc::new(CryptoIdentity::random());

    // Part A: Gate Alice's CLOSE for session #1 and verify OFFER #2 waits until CLOSE #1 finishes.
    {
        let bus = ManagerTestBus::new();
        let close_gate = Arc::new(Notify::new());
        let close_arrived = Arc::new(Notify::new());
        let first_session = Arc::new(Mutex::new(None::<String>));

        let gate_clone = close_gate.clone();
        let arrived_clone = close_arrived.clone();
        let first_session_clone = first_session.clone();
        let alice_peer = *alice_id.id();
        bus.set_interceptor(Arc::new(move |from, _to, msg| {
            let gate = gate_clone.clone();
            let arrived = arrived_clone.clone();
            let first = first_session_clone.clone();
            Box::pin(async move {
                if from == alice_peer && msg.signal_type() == SignalType::Offer {
                    let mut g = first.lock().unwrap();
                    if g.is_none() {
                        *g = Some(msg.session_id().to_owned());
                    }
                }
                if from == alice_peer && msg.signal_type() == SignalType::Close {
                    let is_first = first.lock().unwrap().as_deref() == Some(msg.session_id());
                    if is_first {
                        arrived.notify_one();
                        gate.notified().await;
                    }
                }
                Some(msg)
            })
        }));

        let (alice_mgr, _a_in) =
            DataChannelManager::builder(bus.channel_for(*alice_id.id()), user_id, alice_id.clone())
                .config(fast_config())
                .build()
                .unwrap();
        let (bob_mgr, mut bob_in) =
            DataChannelManager::builder(bus.channel_for(*bob_id.id()), user_id, bob_id.clone())
                .config(fast_config())
                .build()
                .unwrap();

        let mut open1 = Box::pin(alice_mgr.open_channel(*bob_id.id()).into_future());
        let offer1 = tokio::select! {
            _ = &mut open1 => panic!("open1 should wait for accept"),
            o = bob_in.recv() => o.expect("offer1"),
        };
        let offer1_token = offer1.cancellation_token();
        let sid1 = offer1.session_id().to_owned();

        // Drop open1 (cancelling it) and immediately enqueue open2 to the same peer.
        drop(open1);
        let open2_task = tokio::spawn({
            let mgr = alice_mgr.clone();
            let bob = *bob_id.id();
            async move { mgr.open_channel(bob).await }
        });

        // Wait until CLOSE #1 is parked at the gate, then verify OFFER #2 has NOT been sent yet.
        timeout(Duration::from_secs(5), close_arrived.notified())
            .await
            .expect("CLOSE #1 should reach signaling");
        tokio::time::sleep(Duration::from_millis(60)).await;
        let offers_before_release: Vec<String> = bus
            .sent_entries()
            .into_iter()
            .filter(|(from, _, ty, _)| *from == *alice_id.id() && *ty == SignalType::Offer)
            .map(|(_, _, _, sid)| sid)
            .collect();
        assert_eq!(
            offers_before_release,
            vec![sid1.clone()],
            "OFFER #2 must not overtake gated CLOSE #1"
        );

        // Release CLOSE #1 -> offer1 cancels, OFFER #2 is sent, and Bob accepts open2!
        close_gate.notify_one();
        timeout(Duration::from_secs(5), offer1_token.cancelled())
            .await
            .expect("offer1 cancelled");
        let offer2 = timeout(Duration::from_secs(5), bob_in.recv())
            .await
            .expect("offer2 recv timeout")
            .expect("offer2");
        let sid2 = offer2.session_id().to_owned();
        assert_ne!(sid2, sid1);

        let bob_ch2 = timeout(Duration::from_secs(10), offer2.accept())
            .await
            .unwrap()
            .unwrap();
        let alice_ch2 = timeout(Duration::from_secs(10), open2_task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(alice_ch2.session_id(), bob_ch2.session_id());

        // Confirm CLOSE #1 was recorded BEFORE OFFER #2 on the bus.
        let log = bus.sent_entries();
        let close1_idx = log
            .iter()
            .position(|(from, _, ty, sid)| {
                *from == *alice_id.id() && *ty == SignalType::Close && sid == &sid1
            })
            .expect("CLOSE #1 logged");
        let offer2_idx = log
            .iter()
            .position(|(from, _, ty, sid)| {
                *from == *alice_id.id() && *ty == SignalType::Offer && sid == &sid2
            })
            .expect("OFFER #2 logged");
        assert!(close1_idx < offer2_idx, "CLOSE #1 must precede OFFER #2");

        alice_mgr.close_all().await;
        bob_mgr.close_all().await;
    }

    // Part B: Stalled CLOSE recovers after bounded wait (min(connect_timeout, 5s)) so queued open proceeds.
    {
        let bus = ManagerTestBus::new();
        let first_session = Arc::new(Mutex::new(None::<String>));
        let first_clone = first_session.clone();
        let alice_peer = *alice_id.id();
        bus.set_interceptor(Arc::new(move |from, _to, msg| {
            let first = first_clone.clone();
            Box::pin(async move {
                if from == alice_peer && msg.signal_type() == SignalType::Offer {
                    let mut g = first.lock().unwrap();
                    if g.is_none() {
                        *g = Some(msg.session_id().to_owned());
                    }
                }
                if from == alice_peer && msg.signal_type() == SignalType::Close {
                    let is_first = first.lock().unwrap().as_deref() == Some(msg.session_id());
                    if is_first {
                        // Permanently stall CLOSE #1!
                        std::future::pending::<()>().await;
                    }
                }
                Some(msg)
            })
        }));

        let short_cfg = DataChannelConfig::builder()
            .connect_timeout(Duration::from_millis(300))
            .offer_admission_timeout(Duration::from_millis(300))
            .require_identity_binding(false)
            .build()
            .unwrap();

        let (alice_mgr, _a_in) =
            DataChannelManager::builder(bus.channel_for(*alice_id.id()), user_id, alice_id.clone())
                .config(short_cfg)
                .build()
                .unwrap();
        let (bob_mgr, mut bob_in) =
            DataChannelManager::builder(bus.channel_for(*bob_id.id()), user_id, bob_id.clone())
                .config(fast_config())
                .build()
                .unwrap();

        let mut open1 = Box::pin(alice_mgr.open_channel(*bob_id.id()).into_future());
        let offer1 = tokio::select! {
            _ = &mut open1 => panic!("open1 should wait"),
            o = bob_in.recv() => o.expect("offer1"),
        };
        drop(open1);

        // Immediately queue open2 with a normal connect timeout; CLOSE #1 is permanently stalled,
        // so after ~300ms (bounded by open1's short_cfg connect_timeout) Alice must release the
        // peer slot and send OFFER #2. Reject offer1 on Bob so Bob is free.
        offer1.reject(1).await.unwrap();

        let open2_task = tokio::spawn({
            let mgr = alice_mgr.clone();
            let bob = *bob_id.id();
            async move { mgr.open_channel(bob).config(fast_config()).await }
        });

        let offer2 = timeout(Duration::from_secs(3), bob_in.recv())
            .await
            .expect("stalled CLOSE must not wedge peer queue")
            .expect("offer2");
        let bob_ch2 = timeout(Duration::from_secs(10), offer2.accept())
            .await
            .unwrap()
            .unwrap();
        let alice_ch2 = timeout(Duration::from_secs(10), open2_task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(alice_ch2.session_id(), bob_ch2.session_id());

        alice_mgr.close_all().await;
        bob_mgr.close_all().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn manager_explicit_alpn_mismatch_and_queued_parallel_opens() {
    if !require_usable_host_ip() {
        return;
    }

    let user_id = *CryptoIdentity::random().id();
    let alice_id = Arc::new(CryptoIdentity::random());
    let bob_id = Arc::new(CryptoIdentity::random());
    let bus = ManagerTestBus::new();

    let (alice_mgr, _a_in) =
        DataChannelManager::builder(bus.channel_for(*alice_id.id()), user_id, alice_id.clone())
            .config(fast_config())
            .build()
            .unwrap();
    let (bob_mgr, mut bob_in) =
        DataChannelManager::builder(bus.channel_for(*bob_id.id()), user_id, bob_id.clone())
            .config(fast_config())
            .build()
            .unwrap();

    // 1. Explicit config with mismatched ALPN fails cleanly and releases Bob's inbound slot.
    let open_mismatch = tokio::spawn({
        let mgr = alice_mgr.clone();
        let bob = *bob_id.id();
        async move { mgr.open_channel(bob).alpn("boson-x/1").await }
    });
    let offer_bad = timeout(Duration::from_secs(5), bob_in.recv())
        .await
        .unwrap()
        .unwrap();
    let wrong_cfg = fast_config()
        .to_builder()
        .alpn("boson-y/1")
        .build()
        .unwrap();
    let bob_err = offer_bad
        .accept()
        .config(wrong_cfg)
        .await
        .expect_err("ALPN mismatch must fail");
    assert_eq!(bob_err.code(), ErrorCode::SignalingError);
    let _ = timeout(Duration::from_secs(5), open_mismatch).await;

    // 2. Two concurrent open_channel calls from Alice to Bob serialize and both connect.
    let bob_accept_two = tokio::spawn(async move {
        let o1 = bob_in.recv().await.expect("offer 1");
        let c1 = o1.accept().await.expect("accept 1");
        let o2 = bob_in.recv().await.expect("offer 2");
        let c2 = o2.accept().await.expect("accept 2");
        (c1, c2)
    });

    let (a1, a2, (b1, b2)) = timeout(Duration::from_secs(20), async {
        let (r1, r2, rb) = tokio::join!(
            alice_mgr.open_channel(*bob_id.id()).alpn("boson-1/1"),
            alice_mgr.open_channel(*bob_id.id()).alpn("boson-2/1"),
            bob_accept_two,
        );
        (r1.unwrap(), r2.unwrap(), rb.unwrap())
    })
    .await
    .expect("two queued opens timed out");

    assert_ne!(a1.session_id(), a2.session_id());
    assert_eq!(a1.session_id(), b1.session_id());
    assert_eq!(a2.session_id(), b2.session_id());
    assert_eq!(alice_mgr.active_channels().len(), 2);
    assert_eq!(bob_mgr.active_channels().len(), 2);

    alice_mgr.close_all().await;
    bob_mgr.close_all().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn manager_dropping_last_handle_stops_actor_and_releases_signaling() {
    let user_id = *CryptoIdentity::random().id();
    let alice_id = Arc::new(CryptoIdentity::random());
    let bus = ManagerTestBus::new();
    let sig: Arc<dyn SignalingChannel> = bus.channel_for(*alice_id.id());
    let weak_sig = Arc::downgrade(&sig);

    let (mgr, offers) = DataChannelManager::builder(sig, user_id, alice_id)
        .config(fast_config())
        .build()
        .unwrap();

    assert!(weak_sig.upgrade().is_some());
    drop(offers);
    drop(mgr);

    timeout(Duration::from_secs(2), async {
        while weak_sig.upgrade().is_some() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("ManagerActor remained alive and retained SignalingChannel after last handle drop");

    // 2. An expired queued offer sitting unconsumed in IncomingOffers must NOT keep
    // ManagerActor alive after the last DataChannelManager handle is dropped.
    let bob_id = Arc::new(CryptoIdentity::random());
    let sender_id = *CryptoIdentity::random().id();
    let bus2 = ManagerTestBus::new();
    let bob_sig: Arc<dyn SignalingChannel> = bus2.channel_for(*bob_id.id());
    let weak_bob_sig = Arc::downgrade(&bob_sig);
    let sender_sig = bus2.channel_for(sender_id);

    let short_adm_cfg = fast_config()
        .to_builder()
        .offer_admission_timeout(Duration::from_millis(80))
        .build()
        .unwrap();
    let (bob_mgr, mut bob_offers) = DataChannelManager::builder(bob_sig, user_id, bob_id.clone())
        .config(short_adm_cfg)
        .build()
        .unwrap();

    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let offer = SignalMessage::builder(SignalType::Offer, "expired-queued-offer-01")
        .ice_credentials("ufrag001", "password0000000000000001")
        .cert_fingerprint([0x55; 32])
        .tie_breaker(42)
        .created_at(now_secs)
        .build()
        .unwrap();
    sender_sig.send(*bob_id.id(), offer).await.unwrap();

    // Let the offer expire in the queue without receiving it from bob_offers.
    tokio::time::sleep(Duration::from_millis(180)).await;
    drop(bob_mgr);

    // Keep bob_offers alive while asserting ManagerActor exits and drops bob_sig.
    timeout(Duration::from_secs(2), async {
        while weak_bob_sig.upgrade().is_some() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("expired queued IncomingOffer kept ManagerActor and SignalingChannel alive");

    // Draining the leftover expired offer cleanly fails accept() with Closed.
    if let Some(stale) = bob_offers.recv().await {
        assert!(stale.is_cancelled());
        let err = stale.accept().await.unwrap_err();
        assert_eq!(err.code(), ErrorCode::Closed);
    }
}
