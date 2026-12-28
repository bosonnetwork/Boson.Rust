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
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use boson_api::{
    AnnounceOutcome, AnnounceResult, AnnounceTarget, ApiResult, BoxFuture as ApiBoxFuture,
    ConnectionStatusListener, CryptoBox, CryptoContext, CryptoIdentity, EncryptedBuilder, Id,
    Identity, ListenerRegistration, LookupOption, Node, NodeError, NodeErrorKind, NodeInfo,
    NodeResult, PeerInfo, Subscription, SubscriptionListener, Value, signature,
};
use tokio::sync::watch;
use tokio::time::timeout;

use crate::signal::dht::SEQUENCE_EPOCH_SECONDS;
use crate::{
    DhtSignalingChannel, ErrorCode, FINGERPRINT_BYTES, IceCandidateType, IceTransport,
    SignalCandidate, SignalCodec, SignalMessage, SignalType, SignalingChannel,
};

fn fill_fp(seed: u8) -> [u8; FINGERPRINT_BYTES] {
    let mut out = [0u8; FINGERPRINT_BYTES];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = seed.wrapping_add((i as u8).wrapping_mul(17));
    }
    out
}

fn encrypted_value(
    slot_kp: &signature::KeyPair,
    recipient: &Id,
    seq: i32,
    msg: &SignalMessage,
) -> Value {
    let bytes = SignalCodec::encode(msg).unwrap();
    EncryptedBuilder::new(&bytes, recipient)
        .with_keypair(slot_kp)
        .with_sequence_number(seq)
        .build()
        .unwrap()
}

struct NoopRegistration;
impl ListenerRegistration for NoopRegistration {
    fn close(&mut self) {}
}

type ListenerEntry = (u64, Arc<dyn SubscriptionListener<Value>>);
type ListenerMap = Arc<Mutex<HashMap<Id, Vec<ListenerEntry>>>>;

struct FakeSubscription {
    target: Id,
    cancelled: Arc<AtomicBool>,
    listeners: ListenerMap,
    sub_id: u64,
}

impl Subscription for FakeSubscription {
    fn target(&self) -> &Id {
        &self.target
    }

    fn subscribed_nodes(&self) -> usize {
        if self.is_cancelled() { 0 } else { 1 }
    }

    fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }

    fn cancel(&self) -> ApiBoxFuture<'_, ()> {
        Box::pin(async move {
            self.cancelled.store(true, Ordering::Release);
            let mut map = self.listeners.lock().unwrap();
            if let Some(entries) = map.get_mut(&self.target) {
                entries.retain(|(id, _)| *id != self.sub_id);
            }
        })
    }
}

struct FakeDhtNode {
    identity: CryptoIdentity,
    stored: Mutex<HashMap<Id, Value>>,
    listeners: ListenerMap,
    next_sub_id: AtomicUsize,
    subscribe_calls: AtomicUsize,
    store_calls: AtomicUsize,
    last_cancelled: Mutex<Option<Arc<AtomicBool>>>,
    all_cancelled: Mutex<Vec<Arc<AtomicBool>>>,
    subscribe_gate: Mutex<Option<watch::Receiver<bool>>>,
    fail_next_stores: AtomicUsize,
    unannounced_next_stores: AtomicUsize,
}

impl FakeDhtNode {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            identity: CryptoIdentity::random(),
            stored: Mutex::new(HashMap::new()),
            listeners: Arc::new(Mutex::new(HashMap::new())),
            next_sub_id: AtomicUsize::new(1),
            subscribe_calls: AtomicUsize::new(0),
            store_calls: AtomicUsize::new(0),
            last_cancelled: Mutex::new(None),
            all_cancelled: Mutex::new(Vec::new()),
            subscribe_gate: Mutex::new(None),
            fail_next_stores: AtomicUsize::new(0),
            unannounced_next_stores: AtomicUsize::new(0),
        })
    }

    fn set_subscribe_gate(&self, gate: Option<watch::Receiver<bool>>) {
        *self.subscribe_gate.lock().unwrap() = gate;
    }

    fn deliver_raw(&self, slot_id: &Id, value: &Value) {
        let listeners: Vec<Arc<dyn SubscriptionListener<Value>>> = self
            .listeners
            .lock()
            .unwrap()
            .get(slot_id)
            .map(|list| list.iter().map(|(_, l)| l.clone()).collect())
            .unwrap_or_default();
        for listener in listeners {
            listener.on_update(value);
        }
    }

    fn stored_value(&self, id: &Id) -> Option<Value> {
        self.stored.lock().unwrap().get(id).cloned()
    }
}

impl Identity for FakeDhtNode {
    fn id(&self) -> &Id {
        self.identity.id()
    }
    fn sign(&self, data: &[u8]) -> ApiResult<Vec<u8>> {
        self.identity.sign(data)
    }
    fn sign_into(&self, data: &[u8], sig: &mut [u8]) -> ApiResult<usize> {
        self.identity.sign_into(data, sig)
    }
    fn verify(&self, data: &[u8], sig: &[u8]) -> ApiResult<bool> {
        self.identity.verify(data, sig)
    }
    fn encrypt(&self, rec: &Id, plain: &[u8]) -> ApiResult<Vec<u8>> {
        self.identity.encrypt(rec, plain)
    }
    fn decrypt(&self, sender: &Id, cipher: &[u8]) -> ApiResult<Vec<u8>> {
        self.identity.decrypt(sender, cipher)
    }
    fn encrypt_into(&self, recipient: &Id, plain: &[u8], cipher: &mut [u8]) -> ApiResult<usize> {
        self.identity.encrypt_into(recipient, plain, cipher)
    }
    fn decrypt_into(&self, sender: &Id, cipher: &[u8], plain: &mut [u8]) -> ApiResult<usize> {
        self.identity.decrypt_into(sender, cipher, plain)
    }
    fn encrypt_with_nonce(&self, rec: &Id, nonce: &[u8], plain: &[u8]) -> ApiResult<Vec<u8>> {
        self.identity.encrypt_with_nonce(rec, nonce, plain)
    }
    fn decrypt_with_nonce(&self, sender: &Id, nonce: &[u8], cipher: &[u8]) -> ApiResult<Vec<u8>> {
        self.identity.decrypt_with_nonce(sender, nonce, cipher)
    }
    fn encrypt_with_nonce_into(
        &self,
        recipient: &Id,
        nonce: &[u8],
        plain: &[u8],
        cipher: &mut [u8],
    ) -> ApiResult<usize> {
        self.identity
            .encrypt_with_nonce_into(recipient, nonce, plain, cipher)
    }
    fn decrypt_with_nonce_into(
        &self,
        sender: &Id,
        nonce: &[u8],
        cipher: &[u8],
        plain: &mut [u8],
    ) -> ApiResult<usize> {
        self.identity
            .decrypt_with_nonce_into(sender, nonce, cipher, plain)
    }
    fn create_crypto_context(&self, id: &Id) -> ApiResult<CryptoContext> {
        self.identity.create_crypto_context(id)
    }
}

impl Node for FakeDhtNode {
    fn node_info(&self) -> Option<NodeInfo> {
        None
    }
    fn version(&self) -> String {
        "fake-dht/1".to_owned()
    }
    fn set_default_lookup_option(&self, _option: LookupOption) {}
    fn default_lookup_option(&self) -> LookupOption {
        LookupOption::Arbitrary
    }
    fn add_connection_status_listener(
        &self,
        _listener: Box<dyn ConnectionStatusListener>,
    ) -> Box<dyn ListenerRegistration> {
        Box::new(NoopRegistration)
    }
    fn start(&self) -> ApiBoxFuture<'_, NodeResult<()>> {
        Box::pin(async { Ok(()) })
    }
    fn stop(&self) -> ApiBoxFuture<'_, NodeResult<()>> {
        Box::pin(async { Ok(()) })
    }
    fn is_running(&self) -> bool {
        true
    }
    fn bootstrap<'a>(&'a self, _nodes: &'a [NodeInfo]) -> ApiBoxFuture<'a, NodeResult<()>> {
        Box::pin(async { Ok(()) })
    }
    fn find_node<'a>(
        &'a self,
        _id: &'a Id,
        _option: Option<LookupOption>,
    ) -> ApiBoxFuture<'a, NodeResult<Option<NodeInfo>>> {
        Box::pin(async { Ok(None) })
    }
    fn find_value<'a>(
        &'a self,
        id: &'a Id,
        _expected_seq: i32,
        _option: Option<LookupOption>,
    ) -> ApiBoxFuture<'a, NodeResult<Option<Value>>> {
        let found = self.stored.lock().unwrap().get(id).cloned();
        Box::pin(async move { Ok(found) })
    }
    fn find_peer<'a>(
        &'a self,
        _id: &'a Id,
        _expected_seq: i32,
        _expected_count: usize,
        _option: Option<LookupOption>,
    ) -> ApiBoxFuture<'a, NodeResult<Vec<PeerInfo>>> {
        Box::pin(async { Ok(Vec::new()) })
    }
    fn store_value<'a>(
        &'a self,
        value: &'a Value,
        _expected_seq: i32,
        _persistent: bool,
    ) -> ApiBoxFuture<'a, NodeResult<AnnounceResult>> {
        self.store_calls.fetch_add(1, Ordering::SeqCst);
        let value = value.clone();
        Box::pin(async move {
            let prev_fail = self.fail_next_stores.load(Ordering::SeqCst);
            if prev_fail > 0
                && self
                    .fail_next_stores
                    .compare_exchange(prev_fail, prev_fail - 1, Ordering::SeqCst, Ordering::SeqCst)
                    .is_ok()
            {
                return Err(NodeError::new(
                    NodeErrorKind::Network,
                    std::io::Error::other("simulated store failure"),
                ));
            }
            let prev_unannounced = self.unannounced_next_stores.load(Ordering::SeqCst);
            if prev_unannounced > 0
                && self
                    .unannounced_next_stores
                    .compare_exchange(
                        prev_unannounced,
                        prev_unannounced - 1,
                        Ordering::SeqCst,
                        Ordering::SeqCst,
                    )
                    .is_ok()
            {
                // Mimics Web Gateway HTTP 201 with {"targets": []} (NO_TARGETS) or KadNode with
                // empty routing table: operation succeeded locally, zero DHT nodes acknowledged.
                return Ok(AnnounceResult::empty());
            }
            self.stored.lock().unwrap().insert(value.id(), value);
            Ok(AnnounceResult::of([AnnounceTarget::new(
                *self.identity.id(),
                AnnounceOutcome::Acknowledged,
                None,
            )]))
        })
    }
    fn announce_peer<'a>(
        &'a self,
        _peer: &'a PeerInfo,
        _expected_seq: i32,
        _persistent: bool,
    ) -> ApiBoxFuture<'a, NodeResult<AnnounceResult>> {
        Box::pin(async move {
            Ok(AnnounceResult::of([AnnounceTarget::new(
                *self.identity.id(),
                AnnounceOutcome::Acknowledged,
                None,
            )]))
        })
    }
    fn subscribe_value<'a>(
        &'a self,
        id: &'a Id,
        _known_seq: i32,
        listener: Box<dyn SubscriptionListener<Value>>,
    ) -> ApiBoxFuture<'a, NodeResult<Box<dyn Subscription>>> {
        self.subscribe_calls.fetch_add(1, Ordering::SeqCst);
        let target = *id;
        let mut gate = self.subscribe_gate.lock().unwrap().clone();
        let listener: Arc<dyn SubscriptionListener<Value>> = Arc::from(listener);
        Box::pin(async move {
            if let Some(ref mut rx) = gate {
                let _ = rx.wait_for(|&released| released).await;
            }
            let sub_id = self.next_sub_id.fetch_add(1, Ordering::SeqCst) as u64;
            let cancelled = Arc::new(AtomicBool::new(false));
            self.listeners
                .lock()
                .unwrap()
                .entry(target)
                .or_default()
                .push((sub_id, listener));
            *self.last_cancelled.lock().unwrap() = Some(cancelled.clone());
            self.all_cancelled.lock().unwrap().push(cancelled.clone());
            Ok(Box::new(FakeSubscription {
                target,
                cancelled,
                listeners: self.listeners.clone(),
                sub_id,
            }) as Box<dyn Subscription>)
        })
    }
    fn subscribe_peer<'a>(
        &'a self,
        _id: &'a Id,
        _listener: Box<dyn SubscriptionListener<PeerInfo>>,
    ) -> ApiBoxFuture<'a, NodeResult<Box<dyn Subscription>>> {
        Box::pin(async {
            Err(NodeError::new(
                NodeErrorKind::Unsupported,
                std::io::Error::other("unused"),
            ))
        })
    }
    fn get_value<'a>(&'a self, id: &'a Id) -> ApiBoxFuture<'a, NodeResult<Option<Value>>> {
        let found = self.stored.lock().unwrap().get(id).cloned();
        Box::pin(async move { Ok(found) })
    }
    fn remove_value<'a>(&'a self, id: &'a Id) -> ApiBoxFuture<'a, NodeResult<bool>> {
        let removed = self.stored.lock().unwrap().remove(id).is_some();
        Box::pin(async move { Ok(removed) })
    }
    fn get_peers<'a>(&'a self, _id: &'a Id) -> ApiBoxFuture<'a, NodeResult<Vec<PeerInfo>>> {
        Box::pin(async { Ok(Vec::new()) })
    }
    fn get_peer<'a>(
        &'a self,
        _id: &'a Id,
        _fingerprint: u64,
    ) -> ApiBoxFuture<'a, NodeResult<Option<PeerInfo>>> {
        Box::pin(async { Ok(None) })
    }
    fn remove_peers<'a>(&'a self, _id: &'a Id) -> ApiBoxFuture<'a, NodeResult<bool>> {
        Box::pin(async { Ok(false) })
    }
    fn remove_peer<'a>(
        &'a self,
        _id: &'a Id,
        _fingerprint: u64,
    ) -> ApiBoxFuture<'a, NodeResult<bool>> {
        Box::pin(async { Ok(false) })
    }
}

#[test]
fn dht_slot_keypair_derivation_is_symmetric_and_directional() {
    let alice = CryptoIdentity::random();
    let bob = CryptoIdentity::random();

    let a_to_b_from_a =
        DhtSignalingChannel::derive_slot_keypair(&alice, bob.id(), alice.id(), bob.id()).unwrap();
    let a_to_b_from_b =
        DhtSignalingChannel::derive_slot_keypair(&bob, alice.id(), alice.id(), bob.id()).unwrap();
    assert_eq!(a_to_b_from_a.public_key(), a_to_b_from_b.public_key());
    assert_eq!(a_to_b_from_a.private_key(), a_to_b_from_b.private_key());

    let b_to_a_from_b =
        DhtSignalingChannel::derive_slot_keypair(&bob, alice.id(), bob.id(), alice.id()).unwrap();
    let b_to_a_from_a =
        DhtSignalingChannel::derive_slot_keypair(&alice, bob.id(), bob.id(), alice.id()).unwrap();
    assert_eq!(b_to_a_from_b.public_key(), b_to_a_from_a.public_key());
    assert_ne!(
        a_to_b_from_a.public_key(),
        b_to_a_from_b.public_key(),
        "directional slots A->B and B->A must be distinct"
    );
}

#[test]
fn dht_budget_trimming_preserves_headers_relayed_and_srflx() {
    let mut candidates = Vec::new();
    for i in 0u32..55 {
        candidates.push(
            SignalCandidate::new(
                1,
                IceCandidateType::Host,
                IceTransport::Udp,
                2_000_000_000 - i,
                SocketAddr::new(
                    IpAddr::V6(format!("2001:db8::{}", i + 1).parse::<Ipv6Addr>().unwrap()),
                    10000 + i as u16,
                ),
            )
            .unwrap(),
        );
    }
    let srflx = SignalCandidate::new(
        1,
        IceCandidateType::ServerReflexive,
        IceTransport::Udp,
        500_000,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)), 60000),
    )
    .unwrap();
    let relayed = SignalCandidate::new(
        1,
        IceCandidateType::Relayed,
        IceTransport::Udp,
        10_000,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)), 49152),
    )
    .unwrap();
    candidates.push(srflx.clone());
    candidates.push(relayed.clone());

    let fp = fill_fp(9);
    let huge = SignalMessage::builder(SignalType::Offer, "sess-budget-0001")
        .ice_credentials("ufrag1234", "password1234567890123456")
        .cert_fingerprint(fp)
        .candidates(candidates)
        .end_of_candidates(true)
        .build()
        .unwrap();

    let max_plain = Value::MAX_ENCRYPTED_DATA_BYTES - CryptoBox::MAC_BYTES;
    assert!(SignalCodec::encode(&huge).unwrap().len() > max_plain);

    let trimmed = DhtSignalingChannel::encode_fitting_budget(&huge).unwrap();
    assert!(trimmed.len() <= max_plain);

    let decoded = SignalCodec::decode(&trimmed).unwrap();
    assert_eq!(decoded.signal_type(), SignalType::Offer);
    assert_eq!(decoded.cert_fingerprint(), Some(fp));
    assert_eq!(decoded.ice_ufrag(), Some("ufrag1234"));
    assert!(decoded.candidates().contains(&relayed));
    assert!(decoded.candidates().contains(&srflx));
    assert!(decoded.candidates().len() >= 15);
}

#[tokio::test]
async fn dht_signaling_seeds_sequence_merges_snapshots_and_clears_on_close() {
    let alice = Arc::new(CryptoIdentity::random());
    let bob = Arc::new(CryptoIdentity::random());
    let dht = FakeDhtNode::new();

    // Seed slot with sequence 7 from a prior run.
    let slot_kp =
        DhtSignalingChannel::derive_slot_keypair(alice.as_ref(), bob.id(), alice.id(), bob.id())
            .unwrap();
    let slot_id = Id::from(slot_kp.public_key());
    let prior = encrypted_value(
        &slot_kp,
        bob.id(),
        7,
        &SignalMessage::builder(SignalType::Close, "sess-prev-000001")
            .build()
            .unwrap(),
    );
    dht.stored.lock().unwrap().insert(slot_id, prior);

    let ch = DhtSignalingChannel::with_clock(
        dht.clone(),
        alice.clone(),
        Arc::new(|| SEQUENCE_EPOCH_SECONDS + 3),
    );

    let fp = fill_fp(3);
    let c1 = SignalCandidate::new(
        1,
        IceCandidateType::Host,
        IceTransport::Udp,
        2_130_706_431,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)), 5000),
    )
    .unwrap();
    let c2 = SignalCandidate::new(
        1,
        IceCandidateType::ServerReflexive,
        IceTransport::Udp,
        1_694_498_815,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)), 6000),
    )
    .unwrap();

    let session_id = "sess-merge-00001";
    let offer = SignalMessage::builder(SignalType::Offer, session_id)
        .ice_credentials("ufragA", "passwordAAAAAAAAAAAAAAAA")
        .cert_fingerprint(fp)
        .add_candidate(c1)
        .tie_breaker(12345)
        .build()
        .unwrap();
    ch.send(*bob.id(), offer).await.unwrap();

    let v_offer = dht.stored_value(&slot_id).unwrap();
    assert_eq!(v_offer.sequence_number(), 8);
    let dec_offer = SignalCodec::decode(&v_offer.decrypt_data(&bob).unwrap()).unwrap();
    assert_eq!(dec_offer.signal_type(), SignalType::Offer);
    assert_eq!(dec_offer.candidates().len(), 1);

    // Trickled candidates coalesce into OFFER snapshot at seq 9.
    let trickle = SignalMessage::builder(SignalType::Candidates, session_id)
        .add_candidate(c2)
        .end_of_candidates(true)
        .build()
        .unwrap();
    ch.send(*bob.id(), trickle).await.unwrap();

    let v_merged = dht.stored_value(&slot_id).unwrap();
    assert_eq!(v_merged.sequence_number(), 9);
    let dec_merged = SignalCodec::decode(&v_merged.decrypt_data(&bob).unwrap()).unwrap();
    assert_eq!(dec_merged.signal_type(), SignalType::Offer);
    assert_eq!(dec_merged.ice_ufrag(), Some("ufragA"));
    assert_eq!(dec_merged.cert_fingerprint(), Some(fp));
    assert_eq!(dec_merged.candidates().len(), 2);
    assert!(dec_merged.end_of_candidates());

    // CLOSE clears snapshot state at seq 10.
    let close = SignalMessage::builder(SignalType::Close, session_id)
        .reason_code(7)
        .build()
        .unwrap();
    ch.send(*bob.id(), close).await.unwrap();
    let v_close = dht.stored_value(&slot_id).unwrap();
    assert_eq!(v_close.sequence_number(), 10);
    let dec_close = SignalCodec::decode(&v_close.decrypt_data(&bob).unwrap()).unwrap();
    assert_eq!(dec_close.signal_type(), SignalType::Close);
    assert_eq!(dec_close.reason_code(), 7);

    ch.close().await;
}

#[tokio::test]
async fn dht_signaling_chains_subscribe_before_offer_and_deduplicates_subscribes() {
    let alice = Arc::new(CryptoIdentity::random());
    let bob = Arc::new(CryptoIdentity::random());
    let dht = FakeDhtNode::new();
    let (gate_tx, gate_rx) = watch::channel(false);
    dht.set_subscribe_gate(Some(gate_rx));

    let ch = DhtSignalingChannel::with_clock(
        dht.clone(),
        alice.clone(),
        Arc::new(|| SEQUENCE_EPOCH_SECONDS + 3),
    );

    let sub1 = tokio::spawn({
        let ch = ch.clone();
        let bob_id = *bob.id();
        async move { ch.subscribe_peer(bob_id).await }
    });
    let sub2 = tokio::spawn({
        let ch = ch.clone();
        let bob_id = *bob.id();
        async move { ch.subscribe_peer(bob_id).await }
    });

    // Wait briefly so both subscribe calls hit the actor.
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert_eq!(dht.subscribe_calls.load(Ordering::SeqCst), 1);

    let send_task = tokio::spawn({
        let ch = ch.clone();
        let bob_id = *bob.id();
        async move {
            let offer = SignalMessage::builder(SignalType::Offer, "sess-gate-000001")
                .ice_credentials("ufragA", "passwordAAAAAAAAAAAAAAAA")
                .cert_fingerprint(fill_fp(5))
                .tie_breaker(99)
                .build()
                .unwrap();
            ch.send(bob_id, offer).await
        }
    });

    tokio::time::sleep(Duration::from_millis(30)).await;
    assert_eq!(
        dht.store_calls.load(Ordering::SeqCst),
        0,
        "OFFER must wait for return-slot subscription before store_value"
    );

    let _ = gate_tx.send(true);
    sub1.await.unwrap().unwrap();
    sub2.await.unwrap().unwrap();
    send_task.await.unwrap().unwrap();

    assert_eq!(dht.subscribe_calls.load(Ordering::SeqCst), 1);
    assert_eq!(dht.store_calls.load(Ordering::SeqCst), 1);
    ch.close().await;
}

#[tokio::test]
async fn dht_signaling_filters_stale_inbound_cancels_on_close_and_handles_late_subscribe() {
    let alice = Arc::new(CryptoIdentity::random());
    let bob = Arc::new(CryptoIdentity::random());
    let dht = FakeDhtNode::new();
    let bob_to_alice_kp =
        DhtSignalingChannel::derive_slot_keypair(bob.as_ref(), alice.id(), bob.id(), alice.id())
            .unwrap();
    let bob_to_alice_id = Id::from(bob_to_alice_kp.public_key());

    let ch = DhtSignalingChannel::with_identity(dht.clone(), alice.clone());
    let mut rx = ch.subscribe_messages();
    ch.subscribe_peer(*bob.id()).await.unwrap();

    let m5 = SignalMessage::builder(SignalType::Close, "sess-inb-0000001")
        .reason_code(5)
        .build()
        .unwrap();
    let m3 = SignalMessage::builder(SignalType::Close, "sess-inb-0000002")
        .reason_code(3)
        .build()
        .unwrap();
    let m6 = SignalMessage::builder(SignalType::Close, "sess-inb-0000003")
        .reason_code(6)
        .build()
        .unwrap();

    dht.deliver_raw(
        &bob_to_alice_id,
        &encrypted_value(&bob_to_alice_kp, alice.id(), 5, &m5),
    );
    dht.deliver_raw(
        &bob_to_alice_id,
        &encrypted_value(&bob_to_alice_kp, alice.id(), 5, &m5),
    );
    dht.deliver_raw(
        &bob_to_alice_id,
        &encrypted_value(&bob_to_alice_kp, alice.id(), 3, &m3),
    );
    dht.deliver_raw(
        &bob_to_alice_id,
        &encrypted_value(&bob_to_alice_kp, alice.id(), 6, &m6),
    );

    let first = timeout(Duration::from_secs(2), rx.recv())
        .await
        .unwrap()
        .unwrap();
    let second = timeout(Duration::from_secs(2), rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(first.from, *bob.id());
    assert_eq!(first.message.reason_code(), 5);
    assert_eq!(second.message.reason_code(), 6);

    // Unsubscribe + reset_inbound_sequence allows accepting seq 0 from a fresh generation.
    ch.unsubscribe_peer(*bob.id()).await;
    ch.reset_inbound_sequence(*bob.id()).await;
    ch.subscribe_peer(*bob.id()).await.unwrap();
    let m0 = SignalMessage::builder(SignalType::Close, "sess-inb-0000004")
        .reason_code(9)
        .build()
        .unwrap();
    dht.deliver_raw(
        &bob_to_alice_id,
        &encrypted_value(&bob_to_alice_kp, alice.id(), 0, &m0),
    );
    let third = timeout(Duration::from_secs(2), rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(third.message.reason_code(), 9);

    ch.close().await;
    let last_cancelled = dht.last_cancelled.lock().unwrap().clone().unwrap();
    assert!(last_cancelled.load(Ordering::Acquire));

    let err = ch.send(*bob.id(), m6).await.unwrap_err();
    assert_eq!(err.code(), ErrorCode::Closed);

    // Also verify close() settles a gated pending subscribe and cancels the late DHT handle.
    let dht2 = FakeDhtNode::new();
    let (gate_tx, gate_rx) = watch::channel(false);
    dht2.set_subscribe_gate(Some(gate_rx));
    let ch2 = DhtSignalingChannel::with_identity(dht2.clone(), alice.clone());
    let pending = tokio::spawn({
        let ch2 = ch2.clone();
        let bob_id = *bob.id();
        async move { ch2.subscribe_peer(bob_id).await }
    });
    tokio::time::sleep(Duration::from_millis(30)).await;
    ch2.close().await;
    assert_eq!(
        pending.await.unwrap().unwrap_err().code(),
        ErrorCode::Closed
    );

    // Release the late subscribe_value and confirm the handle gets cancelled automatically.
    let _ = gate_tx.send(true);
    tokio::time::sleep(Duration::from_millis(40)).await;
    let late_cancelled = dht2.last_cancelled.lock().unwrap().clone().unwrap();
    assert!(late_cancelled.load(Ordering::Acquire));
}

#[tokio::test]
async fn dht_signaling_allows_rejection_close_for_second_session_and_retries_failed_close() {
    let alice = Arc::new(CryptoIdentity::random());
    let bob = Arc::new(CryptoIdentity::random());
    let dht = FakeDhtNode::new();
    let slot_kp =
        DhtSignalingChannel::derive_slot_keypair(alice.as_ref(), bob.id(), alice.id(), bob.id())
            .unwrap();
    let slot_id = Id::from(slot_kp.public_key());

    let ch = DhtSignalingChannel::with_clock(
        dht.clone(),
        alice.clone(),
        Arc::new(|| SEQUENCE_EPOCH_SECONDS + 10),
    );

    // Session 1 ANSWER occupies base_session_message.
    let ans1 = SignalMessage::builder(SignalType::Answer, "sess-active-0001")
        .ice_credentials("ufrag1", "password1111111111111111")
        .cert_fingerprint(fill_fp(11))
        .build()
        .unwrap();
    ch.send(*bob.id(), ans1).await.unwrap();
    assert_eq!(dht.store_calls.load(Ordering::SeqCst), 1);

    // Rejection CLOSE for a distinct second session fails first (simulated NO_TARGETS),
    // A failed store OR an Ok(NO_TARGETS) store (0 acknowledged DHT nodes, e.g. HTTP 201 with
    // {"targets": []}) for a second session's rejection CLOSE must NOT retire the session,
    // and retry must publish it to DHT.
    dht.fail_next_stores.store(1, Ordering::SeqCst);
    dht.unannounced_next_stores.store(1, Ordering::SeqCst);
    let reject2 = SignalMessage::builder(SignalType::Close, "sess-reject-0002")
        .reason_code(2)
        .build()
        .unwrap();
    let first_err = ch.send(*bob.id(), reject2.clone()).await.unwrap_err();
    assert_eq!(first_err.code(), ErrorCode::SignalingError);

    let unannounced_err = ch.send(*bob.id(), reject2.clone()).await.unwrap_err();
    assert_eq!(unannounced_err.code(), ErrorCode::SignalingError);
    assert!(
        unannounced_err.message().contains("NO_TARGETS"),
        "expected NO_TARGETS status in error: {unannounced_err}"
    );

    ch.send(*bob.id(), reject2.clone()).await.unwrap();
    let stored = dht.stored_value(&slot_id).unwrap();
    let decoded = SignalCodec::decode(&stored.decrypt_data(&bob).unwrap()).unwrap();
    assert_eq!(decoded.signal_type(), SignalType::Close);
    assert_eq!(decoded.session_id(), "sess-reject-0002");
    assert_eq!(decoded.reason_code(), 2);

    // Duplicate CLOSE for the now-announced retired session is deduplicated (no extra store).
    let stores_after_reject = dht.store_calls.load(Ordering::SeqCst);
    ch.send(*bob.id(), reject2).await.unwrap();
    assert_eq!(dht.store_calls.load(Ordering::SeqCst), stores_after_reject);

    // Late CLOSE for superseded session 1 is also ignored (no extra store).
    let late_close1 = SignalMessage::builder(SignalType::Close, "sess-active-0001")
        .reason_code(0)
        .build()
        .unwrap();
    ch.send(*bob.id(), late_close1).await.unwrap();
    assert_eq!(dht.store_calls.load(Ordering::SeqCst), stores_after_reject);

    ch.close().await;
}

#[tokio::test]
async fn dht_signaling_unsubscribe_followed_by_resubscribe_does_not_lose_new_subscription() {
    let alice = Arc::new(CryptoIdentity::random());
    let bob = Arc::new(CryptoIdentity::random());
    let dht = FakeDhtNode::new();
    let (gate1_tx, gate1_rx) = watch::channel(false);
    dht.set_subscribe_gate(Some(gate1_rx));

    let ch = DhtSignalingChannel::with_identity(dht.clone(), alice.clone());
    let first_sub = tokio::spawn({
        let ch = ch.clone();
        let bob_id = *bob.id();
        async move { ch.subscribe_peer(bob_id).await }
    });
    tokio::time::sleep(Duration::from_millis(30)).await;

    // Unsubscribe while first subscribe is gated, remove gate, and immediately resubscribe.
    ch.unsubscribe_peer(*bob.id()).await;
    assert_eq!(
        first_sub.await.unwrap().unwrap_err().code(),
        ErrorCode::Closed
    );

    dht.set_subscribe_gate(None);
    ch.subscribe_peer(*bob.id()).await.unwrap();

    // Release the stale first subscribe; it must cancel itself without disturbing the active one.
    let _ = gate1_tx.send(true);
    tokio::time::sleep(Duration::from_millis(40)).await;

    let mut rx = ch.subscribe_messages();
    let bob_to_alice_kp =
        DhtSignalingChannel::derive_slot_keypair(bob.as_ref(), alice.id(), bob.id(), alice.id())
            .unwrap();
    let bob_to_alice_id = Id::from(bob_to_alice_kp.public_key());
    let msg = SignalMessage::builder(SignalType::Close, "sess-resub-00001")
        .reason_code(13)
        .build()
        .unwrap();
    dht.deliver_raw(
        &bob_to_alice_id,
        &encrypted_value(&bob_to_alice_kp, alice.id(), 1, &msg),
    );

    let received = timeout(Duration::from_secs(2), rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(received.message.reason_code(), 13);

    ch.close().await;
    let all = dht.all_cancelled.lock().unwrap().clone();
    assert_eq!(all.len(), 2);
    assert!(all.iter().all(|flag| flag.load(Ordering::Acquire)));
}
