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

//! Reference [`SignalingChannel`] backed by Boson DHT encrypted mutable values
//! and [`Node::subscribe_value`].

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use boson_api::{
    CryptoBox, EncryptedBuilder, Id, Identity, Node, Subscription, SubscriptionListener, Value,
    signature,
};
use sha2::{Digest, Sha256};
use tokio::sync::{mpsc, oneshot};
use tracing::debug;

use crate::error::{ChannelError, ErrorCode, Result};
use crate::ice::BoxFuture;
use crate::signal::{
    IceCandidateType, IncomingSignal, SignalCandidate, SignalCodec, SignalMessage, SignalType,
    SignalingChannel,
};

const SLOT_NONCE_PREFIX: &[u8] = b"boson:datachannel:dht-slot-nonce:v1:";
const SLOT_PLAINTEXT: &[u8] = b"boson:datachannel:dht-slot:v1";
const MAX_PLAINTEXT_BYTES: usize = Value::MAX_ENCRYPTED_DATA_BYTES - CryptoBox::MAC_BYTES;
const MAX_RETIRED_SESSIONS: usize = 128;

/// `2025-01-01T00:00:00Z` epoch offset for monotonic DHT sequence floors
/// (fits in signed 32-bit `i32` until 2093).
pub const SEQUENCE_EPOCH_SECONDS: u64 = 1_735_689_600;

type ClockFn = Arc<dyn Fn() -> u64 + Send + Sync>;

/// Reference [`SignalingChannel`] backed by Boson DHT encrypted mutable values and
/// [`Node::subscribe_value`].
///
/// For each ordered pair `(sender_id, receiver_id)`, both endpoints deterministically derive
/// a private directional Ed25519 slot keypair from their Curve25519 Diffie-Hellman shared
/// secret using [`Identity::encrypt_with_nonce`]. Because DHT mutable values overwrite by
/// sequence number rather than queuing, this adapter coalesces cumulative candidate snapshots
/// for active `OFFER`/`ANSWER` sessions while staying strictly within the 816-byte encrypted
/// DHT plaintext ceiling.
///
/// Must be constructed inside a Tokio runtime context. All state runs inside a single
/// non-blocking Tokio actor task on the caller's runtime.
#[derive(Clone)]
pub struct DhtSignalingChannel {
    commands: mpsc::UnboundedSender<Command>,
    subscribers: Arc<Mutex<Vec<mpsc::UnboundedSender<IncomingSignal>>>>,
    closed: Arc<AtomicBool>,
}

impl fmt::Debug for DhtSignalingChannel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DhtSignalingChannel")
            .field("closed", &self.closed.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl DhtSignalingChannel {
    /// Creates a DHT signaling adapter using `node` for both DHT operations and local identity.
    ///
    /// # Panics
    ///
    /// Panics if called outside a Tokio runtime context.
    pub fn new(node: Arc<dyn Node>) -> Self {
        let identity: Arc<dyn Identity + Send + Sync> = Arc::new(NodeIdentityAdapter(node.clone()));
        Self::with_clock(node, identity, Arc::new(system_unix_seconds))
    }

    /// Creates a DHT signaling adapter using `node` for DHT storage/subscriptions and
    /// `local_identity` for directional DH slot derivation and end-to-end encryption.
    ///
    /// # Panics
    ///
    /// Panics if called outside a Tokio runtime context.
    pub fn with_identity(
        node: Arc<dyn Node>,
        local_identity: Arc<dyn Identity + Send + Sync>,
    ) -> Self {
        Self::with_clock(node, local_identity, Arc::new(system_unix_seconds))
    }

    pub(crate) fn with_clock(
        node: Arc<dyn Node>,
        local_identity: Arc<dyn Identity + Send + Sync>,
        clock_seconds: ClockFn,
    ) -> Self {
        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
        let (event_tx, event_rx) = mpsc::unbounded_channel();
        let subscribers = Arc::new(Mutex::new(Vec::new()));
        let closed = Arc::new(AtomicBool::new(false));
        let actor = Actor {
            node,
            local_identity,
            clock_seconds,
            event_tx,
            subscribers: subscribers.clone(),
            inbound: HashMap::new(),
            outbound: HashMap::new(),
            next_generation: 1,
            closed: false,
        };
        tokio::spawn(actor.run(cmd_rx, event_rx));
        Self {
            commands: cmd_tx,
            subscribers,
            closed,
        }
    }

    /// Deterministically derives the directional Ed25519 slot keypair for signaling from
    /// `sender_id` to `receiver_id`. Both endpoints compute the exact same keypair.
    pub fn derive_slot_keypair(
        local_identity: &dyn Identity,
        remote_peer_id: &Id,
        sender_id: &Id,
        receiver_id: &Id,
    ) -> Result<signature::KeyPair> {
        let mut hasher = Sha256::new();
        hasher.update(SLOT_NONCE_PREFIX);
        hasher.update(sender_id.as_bytes());
        hasher.update(receiver_id.as_bytes());
        let nonce_digest = hasher.finalize();
        let nonce = &nonce_digest[..Value::NONCE_BYTES];

        let ciphertext = local_identity
            .encrypt_with_nonce(remote_peer_id, nonce, SLOT_PLAINTEXT)
            .map_err(|e| {
                ChannelError::with_source(
                    ErrorCode::SignalingError,
                    format!("Failed to derive DHT signaling slot for peer {remote_peer_id}"),
                    e,
                )
            })?;

        let seed = Sha256::digest(&ciphertext);
        signature::KeyPair::try_from_seed(&seed).map_err(|e| {
            ChannelError::with_source(
                ErrorCode::SignalingError,
                format!("Failed to construct DHT slot keypair for peer {remote_peer_id}"),
                e,
            )
        })
    }

    /// Subscribes to incoming DHT signaling updates from `remote_peer_id`.
    ///
    /// Calling this method for an already-subscribed peer returns immediately. Concurrent
    /// calls for the same peer coalesce into a single [`Node::subscribe_value`] call.
    /// Dropping the returned future only stops the caller's wait; use [`Self::unsubscribe_peer`]
    /// to cancel the DHT subscription.
    pub async fn subscribe_peer(&self, remote_peer_id: Id) -> Result<()> {
        if self.closed.load(Ordering::Acquire) {
            return Err(ChannelError::closed("DhtSignalingChannel is closed"));
        }
        let (reply, rx) = oneshot::channel();
        self.commands
            .send(Command::SubscribePeer {
                peer_id: remote_peer_id,
                reply,
            })
            .map_err(|_| ChannelError::closed("DhtSignalingChannel is closed"))?;
        rx.await
            .map_err(|_| ChannelError::closed("DhtSignalingChannel is closed"))?
    }

    /// Cancels the DHT subscription for `remote_peer_id`, if active.
    pub async fn unsubscribe_peer(&self, remote_peer_id: Id) {
        let (done, rx) = oneshot::channel();
        if self
            .commands
            .send(Command::UnsubscribePeer {
                peer_id: remote_peer_id,
                done,
            })
            .is_ok()
        {
            let _ = rx.await;
        }
    }

    /// Clears the cached inbound sequence watermark for `remote_peer_id`, allowing a
    /// subsequent [`Self::subscribe_peer`] call to accept a fresh slot generation from sequence `0`.
    pub async fn reset_inbound_sequence(&self, remote_peer_id: Id) {
        let (done, rx) = oneshot::channel();
        if self
            .commands
            .send(Command::ResetInboundSequence {
                peer_id: remote_peer_id,
                done,
            })
            .is_ok()
        {
            let _ = rx.await;
        }
    }

    /// Closes this signaling channel, failing pending requests and cancelling all active
    /// DHT subscriptions.
    pub async fn close(&self) {
        self.closed.store(true, Ordering::Release);
        let (done, rx) = oneshot::channel();
        if self.commands.send(Command::Close { done }).is_ok() {
            let _ = rx.await;
        }
    }

    /// Returns `true` if [`Self::close`] has been called.
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    /// Encodes `message` to compact CBOR, trimming lowest-priority candidates when needed so
    /// the plaintext stays within the 816-byte DHT encrypted value budget while preserving at
    /// least one `Relayed` and one `ServerReflexive` candidate whenever possible.
    pub(crate) fn encode_fitting_budget(message: &SignalMessage) -> Result<Vec<u8>> {
        let encoded = SignalCodec::encode(message)?;
        if encoded.len() <= MAX_PLAINTEXT_BYTES {
            return Ok(encoded);
        }

        let mut trimmed: Vec<SignalCandidate> = message.candidates().to_vec();
        trimmed.sort_by_key(|a| std::cmp::Reverse(a.priority()));

        let mut protected_relayed = trimmed
            .iter()
            .find(|c| c.candidate_type() == IceCandidateType::Relayed)
            .cloned();
        let mut protected_srflx = trimmed
            .iter()
            .find(|c| c.candidate_type() == IceCandidateType::ServerReflexive)
            .cloned();

        while !trimmed.is_empty() {
            let drop_idx = find_lowest_priority_droppable_index(
                &trimmed,
                protected_relayed.as_ref(),
                protected_srflx.as_ref(),
            );
            let idx = match drop_idx {
                Some(i) => i,
                None => {
                    if protected_srflx.is_some() {
                        protected_srflx = None;
                        continue;
                    }
                    if protected_relayed.is_some() {
                        protected_relayed = None;
                        continue;
                    }
                    trimmed.len() - 1
                }
            };
            trimmed.remove(idx);

            let reduced = message
                .to_builder()
                .clear_candidates()
                .candidates(trimmed.iter().cloned())
                .build()?;
            let encoded = SignalCodec::encode(&reduced)?;
            if encoded.len() <= MAX_PLAINTEXT_BYTES {
                return Ok(encoded);
            }
        }

        Err(ChannelError::signaling(format!(
            "Signaling message exceeds DHT encrypted plaintext ceiling ({MAX_PLAINTEXT_BYTES} bytes)"
        )))
    }
}

impl SignalingChannel for DhtSignalingChannel {
    fn send(&self, remote_peer_id: Id, message: SignalMessage) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            if self.closed.load(Ordering::Acquire) {
                return Err(ChannelError::closed("DhtSignalingChannel is closed"));
            }
            let (reply, rx) = oneshot::channel();
            self.commands
                .send(Command::Send {
                    peer_id: remote_peer_id,
                    message: Box::new(message),
                    reply,
                })
                .map_err(|_| ChannelError::closed("DhtSignalingChannel is closed"))?;
            rx.await
                .map_err(|_| ChannelError::closed("DhtSignalingChannel is closed"))?
        })
    }

    fn subscribe_messages(&self) -> mpsc::UnboundedReceiver<IncomingSignal> {
        let (tx, rx) = mpsc::unbounded_channel();
        if !self.closed.load(Ordering::Acquire)
            && let Ok(mut subs) = self.subscribers.lock()
            && !self.closed.load(Ordering::Acquire)
        {
            subs.push(tx);
        }
        rx
    }
}

struct NodeIdentityAdapter(Arc<dyn Node>);

impl Identity for NodeIdentityAdapter {
    fn id(&self) -> &Id {
        self.0.id()
    }
    fn sign(&self, data: &[u8]) -> boson_api::ApiResult<Vec<u8>> {
        self.0.sign(data)
    }
    fn sign_into(&self, data: &[u8], sig: &mut [u8]) -> boson_api::ApiResult<usize> {
        self.0.sign_into(data, sig)
    }
    fn verify(&self, data: &[u8], sig: &[u8]) -> boson_api::ApiResult<bool> {
        self.0.verify(data, sig)
    }
    fn encrypt(&self, rec: &Id, plain: &[u8]) -> boson_api::ApiResult<Vec<u8>> {
        self.0.encrypt(rec, plain)
    }
    fn decrypt(&self, sender: &Id, cipher: &[u8]) -> boson_api::ApiResult<Vec<u8>> {
        self.0.decrypt(sender, cipher)
    }
    fn encrypt_into(
        &self,
        recipient: &Id,
        plain: &[u8],
        cipher: &mut [u8],
    ) -> boson_api::ApiResult<usize> {
        self.0.encrypt_into(recipient, plain, cipher)
    }
    fn decrypt_into(
        &self,
        sender: &Id,
        cipher: &[u8],
        plain: &mut [u8],
    ) -> boson_api::ApiResult<usize> {
        self.0.decrypt_into(sender, cipher, plain)
    }
    fn encrypt_with_nonce(
        &self,
        rec: &Id,
        nonce: &[u8],
        plain: &[u8],
    ) -> boson_api::ApiResult<Vec<u8>> {
        self.0.encrypt_with_nonce(rec, nonce, plain)
    }
    fn decrypt_with_nonce(
        &self,
        sender: &Id,
        nonce: &[u8],
        cipher: &[u8],
    ) -> boson_api::ApiResult<Vec<u8>> {
        self.0.decrypt_with_nonce(sender, nonce, cipher)
    }
    fn encrypt_with_nonce_into(
        &self,
        recipient: &Id,
        nonce: &[u8],
        plain: &[u8],
        cipher: &mut [u8],
    ) -> boson_api::ApiResult<usize> {
        self.0
            .encrypt_with_nonce_into(recipient, nonce, plain, cipher)
    }
    fn decrypt_with_nonce_into(
        &self,
        sender: &Id,
        nonce: &[u8],
        cipher: &[u8],
        plain: &mut [u8],
    ) -> boson_api::ApiResult<usize> {
        self.0.decrypt_with_nonce_into(sender, nonce, cipher, plain)
    }
    fn create_crypto_context(&self, id: &Id) -> boson_api::ApiResult<boson_api::CryptoContext> {
        self.0.create_crypto_context(id)
    }
}

enum Command {
    SubscribePeer {
        peer_id: Id,
        reply: oneshot::Sender<Result<()>>,
    },
    UnsubscribePeer {
        peer_id: Id,
        done: oneshot::Sender<()>,
    },
    ResetInboundSequence {
        peer_id: Id,
        done: oneshot::Sender<()>,
    },
    Send {
        peer_id: Id,
        message: Box<SignalMessage>,
        reply: oneshot::Sender<Result<()>>,
    },
    Close {
        done: oneshot::Sender<()>,
    },
}

enum ActorEvent {
    SubscribeFinished {
        peer_id: Id,
        generation: u64,
        result: Result<Box<dyn Subscription>>,
    },
    InboundValue {
        peer_id: Id,
        generation: u64,
        value: Value,
    },
    SeedFinished {
        peer_id: Id,
        existing_seq: Option<i32>,
    },
    StoreFinished {
        peer_id: Id,
        snapshot_type: SignalType,
        snapshot_session_id: String,
        result: Result<()>,
        reply: oneshot::Sender<Result<()>>,
    },
}

enum InboundState {
    Pending {
        waiters: Vec<oneshot::Sender<Result<()>>>,
    },
    Active {
        handle: Box<dyn Subscription>,
    },
    Inactive,
}

struct InboundSlot {
    generation: u64,
    highest_seq: i32,
    state: InboundState,
}

struct PendingSend {
    message: SignalMessage,
    reply: oneshot::Sender<Result<()>>,
    waiting_sub_generation: Option<u64>,
}

struct OutboundSlot {
    slot_keypair: signature::KeyPair,
    slot_id: Id,
    seeded: bool,
    seed_in_flight: bool,
    send_in_flight: bool,
    next_sequence: i32,
    base_session_message: Option<SignalMessage>,
    accumulated_candidates: Vec<SignalCandidate>,
    end_of_candidates: bool,
    retired_sessions: VecDeque<String>,
    pending_queue: VecDeque<PendingSend>,
}

impl OutboundSlot {
    fn new(slot_keypair: signature::KeyPair, initial_seq: i32) -> Self {
        let slot_id = Id::from(slot_keypair.public_key());
        Self {
            slot_keypair,
            slot_id,
            seeded: false,
            seed_in_flight: false,
            send_in_flight: false,
            next_sequence: initial_seq,
            base_session_message: None,
            accumulated_candidates: Vec::new(),
            end_of_candidates: false,
            retired_sessions: VecDeque::new(),
            pending_queue: VecDeque::new(),
        }
    }

    fn remember_retired_session(&mut self, session_id: &str) {
        if let Some(pos) = self.retired_sessions.iter().position(|s| s == session_id) {
            self.retired_sessions.remove(pos);
        }
        self.retired_sessions.push_back(session_id.to_owned());
        while self.retired_sessions.len() > MAX_RETIRED_SESSIONS {
            self.retired_sessions.pop_front();
        }
    }

    fn is_retired(&self, session_id: &str) -> bool {
        self.retired_sessions.iter().any(|s| s == session_id)
    }

    fn merge_for_snapshot(&mut self, incoming: SignalMessage) -> Result<Option<SignalMessage>> {
        let incoming_sid = incoming.session_id().to_owned();
        match incoming.signal_type() {
            SignalType::Close => {
                if self.is_retired(&incoming_sid) {
                    // Do not let a late CLOSE for a previously superseded or already-closed
                    // session clobber a newer OFFER, ANSWER, or rejection CLOSE.
                    return Ok(None);
                }
                // Defer retiring until node.store_value confirms publication so transient
                // failures remain retryable.
                Ok(Some(incoming))
            }
            SignalType::Offer | SignalType::Answer => {
                if let Some(prev) = &self.base_session_message
                    && prev.session_id() != incoming_sid
                {
                    let prev_sid = prev.session_id().to_owned();
                    self.remember_retired_session(&prev_sid);
                }
                if let Some(pos) = self
                    .retired_sessions
                    .iter()
                    .position(|s| s == &incoming_sid)
                {
                    self.retired_sessions.remove(pos);
                }
                self.accumulated_candidates.clear();
                for cand in incoming.candidates() {
                    if !self.accumulated_candidates.contains(cand) {
                        self.accumulated_candidates.push(cand.clone());
                    }
                }
                self.end_of_candidates = incoming.end_of_candidates();
                self.base_session_message = Some(incoming.clone());
                Ok(Some(incoming))
            }
            SignalType::Candidates => {
                let wrong_base = self
                    .base_session_message
                    .as_ref()
                    .is_some_and(|b| b.session_id() != incoming_sid);
                if wrong_base || self.is_retired(&incoming_sid) {
                    return Ok(None);
                }
                if let Some(base) = &self.base_session_message {
                    for cand in incoming.candidates() {
                        if !self.accumulated_candidates.contains(cand) {
                            self.accumulated_candidates.push(cand.clone());
                        }
                    }
                    self.end_of_candidates |= incoming.end_of_candidates();
                    let merged = base
                        .to_builder()
                        .clear_candidates()
                        .candidates(self.accumulated_candidates.iter().cloned())
                        .end_of_candidates(self.end_of_candidates)
                        .build()?;
                    return Ok(Some(merged));
                }
                Ok(Some(incoming))
            }
        }
    }

    fn commit_announced_close(&mut self, closed_session_id: &str) {
        if let Some(prev) = &self.base_session_message
            && prev.session_id() != closed_session_id
        {
            let prev_sid = prev.session_id().to_owned();
            self.remember_retired_session(&prev_sid);
        }
        self.remember_retired_session(closed_session_id);
        self.base_session_message = None;
        self.accumulated_candidates.clear();
        self.end_of_candidates = false;
    }
}

struct ValueListenerBridge {
    peer_id: Id,
    generation: u64,
    event_tx: mpsc::UnboundedSender<ActorEvent>,
}

impl SubscriptionListener<Value> for ValueListenerBridge {
    fn on_update(&self, record: &Value) {
        // Non-blocking O(1) handoff from the DHT/Higgs worker thread into the signaling actor.
        let _ = self.event_tx.send(ActorEvent::InboundValue {
            peer_id: self.peer_id,
            generation: self.generation,
            value: record.clone(),
        });
    }
}

struct Actor {
    node: Arc<dyn Node>,
    local_identity: Arc<dyn Identity + Send + Sync>,
    clock_seconds: ClockFn,
    event_tx: mpsc::UnboundedSender<ActorEvent>,
    subscribers: Arc<Mutex<Vec<mpsc::UnboundedSender<IncomingSignal>>>>,
    inbound: HashMap<Id, InboundSlot>,
    outbound: HashMap<Id, OutboundSlot>,
    next_generation: u64,
    closed: bool,
}

impl Actor {
    async fn run(
        mut self,
        mut cmd_rx: mpsc::UnboundedReceiver<Command>,
        mut event_rx: mpsc::UnboundedReceiver<ActorEvent>,
    ) {
        loop {
            tokio::select! {
                cmd = cmd_rx.recv() => {
                    match cmd {
                        Some(Command::Close { done }) => {
                            self.handle_close().await;
                            let _ = done.send(());
                            break;
                        }
                        Some(other) => self.handle_command(other),
                        None => {
                            self.handle_close().await;
                            break;
                        }
                    }
                }
                event = event_rx.recv() => {
                    if let Some(ev) = event {
                        self.handle_event(ev);
                    }
                }
            }
        }
    }

    fn current_epoch_sequence_floor(&self) -> i32 {
        let now = (self.clock_seconds)();
        let delta = now.saturating_sub(SEQUENCE_EPOCH_SECONDS);
        let capped = delta.min((i32::MAX as u64) - 65_536);
        capped as i32
    }

    fn handle_command(&mut self, cmd: Command) {
        match cmd {
            Command::SubscribePeer { peer_id, reply } => {
                if self.closed {
                    let _ = reply.send(Err(ChannelError::closed("DhtSignalingChannel is closed")));
                    return;
                }
                self.ensure_subscribed(peer_id, Some(reply));
            }
            Command::UnsubscribePeer { peer_id, done } => {
                self.cancel_inbound_slot(
                    peer_id,
                    ChannelError::closed("DHT peer subscription cancelled"),
                );
                let _ = done.send(());
            }
            Command::ResetInboundSequence { peer_id, done } => {
                if let Some(slot) = self.inbound.get_mut(&peer_id) {
                    if matches!(slot.state, InboundState::Inactive) {
                        self.inbound.remove(&peer_id);
                    } else {
                        slot.highest_seq = -1;
                    }
                }
                let _ = done.send(());
            }
            Command::Send {
                peer_id,
                message,
                reply,
            } => {
                if self.closed {
                    let _ = reply.send(Err(ChannelError::closed("DhtSignalingChannel is closed")));
                    return;
                }
                if !self.outbound.contains_key(&peer_id) {
                    let keypair = match DhtSignalingChannel::derive_slot_keypair(
                        self.local_identity.as_ref(),
                        &peer_id,
                        self.local_identity.id(),
                        &peer_id,
                    ) {
                        Ok(kp) => kp,
                        Err(e) => {
                            let _ = reply.send(Err(e));
                            return;
                        }
                    };
                    let floor = self.current_epoch_sequence_floor();
                    self.outbound
                        .insert(peer_id, OutboundSlot::new(keypair, floor));
                }
                if let Some(slot) = self.outbound.get_mut(&peer_id) {
                    slot.pending_queue.push_back(PendingSend {
                        message: *message,
                        reply,
                        waiting_sub_generation: None,
                    });
                }
                self.drive_outbound_slot(peer_id);
            }
            Command::Close { .. } => unreachable!("handled in run loop"),
        }
    }

    fn ensure_subscribed(
        &mut self,
        peer_id: Id,
        reply: Option<oneshot::Sender<Result<()>>>,
    ) -> Option<u64> {
        if let Some(slot) = self.inbound.get_mut(&peer_id) {
            match &mut slot.state {
                InboundState::Active { .. } => {
                    if let Some(tx) = reply {
                        let _ = tx.send(Ok(()));
                    }
                    return Some(slot.generation);
                }
                InboundState::Pending { waiters } => {
                    if let Some(tx) = reply {
                        waiters.push(tx);
                    }
                    return Some(slot.generation);
                }
                InboundState::Inactive => {}
            }
        }

        let known_seq = self
            .inbound
            .get(&peer_id)
            .map_or(-1, |slot| slot.highest_seq);
        let slot_kp = match DhtSignalingChannel::derive_slot_keypair(
            self.local_identity.as_ref(),
            &peer_id,
            &peer_id,
            self.local_identity.id(),
        ) {
            Ok(kp) => kp,
            Err(err) => {
                if let Some(tx) = reply {
                    let _ = tx.send(Err(err));
                }
                return None;
            }
        };
        let slot_id = Id::from(slot_kp.public_key());
        let generation = self.next_generation;
        self.next_generation += 1;

        let mut waiters = Vec::new();
        if let Some(tx) = reply {
            waiters.push(tx);
        }
        self.inbound.insert(
            peer_id,
            InboundSlot {
                generation,
                highest_seq: known_seq,
                state: InboundState::Pending { waiters },
            },
        );

        let node = self.node.clone();
        let event_tx = self.event_tx.clone();
        let listener = Box::new(ValueListenerBridge {
            peer_id,
            generation,
            event_tx: event_tx.clone(),
        });
        tokio::spawn(async move {
            let result = node
                .subscribe_value(&slot_id, known_seq, listener)
                .await
                .map_err(|e| {
                    ChannelError::with_source(
                        ErrorCode::SignalingError,
                        format!("Failed to subscribe to DHT signaling slot for {peer_id}: {e}"),
                        e,
                    )
                });
            if let Err(mpsc::error::SendError(ActorEvent::SubscribeFinished {
                result: Ok(handle),
                ..
            })) = event_tx.send(ActorEvent::SubscribeFinished {
                peer_id,
                generation,
                result,
            }) {
                handle.cancel().await;
            }
        });

        Some(generation)
    }

    fn cancel_inbound_slot(&mut self, peer_id: Id, err: ChannelError) {
        let Some(slot) = self.inbound.get_mut(&peer_id) else {
            return;
        };
        // Bump generation and publish inactive state before settling waiters so any
        // late completion or reentrant resubscribe cannot clobber the newer generation.
        slot.generation = self.next_generation;
        self.next_generation += 1;
        let prev_state = std::mem::replace(&mut slot.state, InboundState::Inactive);
        match prev_state {
            InboundState::Pending { waiters } => {
                for tx in waiters {
                    let _ = tx.send(Err(err.clone()));
                }
            }
            InboundState::Active { handle } => {
                tokio::spawn(async move {
                    handle.cancel().await;
                });
            }
            InboundState::Inactive => {}
        }

        // Fail any head outbound send that was waiting specifically on the cancelled subscription.
        if let Some(out) = self.outbound.get_mut(&peer_id)
            && out
                .pending_queue
                .front()
                .is_some_and(|p| p.waiting_sub_generation.is_some())
        {
            if let Some(pending) = out.pending_queue.pop_front() {
                let _ = pending.reply.send(Err(err));
            }
            self.drive_outbound_slot(peer_id);
        }
    }

    fn handle_event(&mut self, event: ActorEvent) {
        match event {
            ActorEvent::SubscribeFinished {
                peer_id,
                generation,
                result,
            } => {
                let is_current = !self.closed
                    && self.inbound.get(&peer_id).is_some_and(|slot| {
                        slot.generation == generation
                            && matches!(slot.state, InboundState::Pending { .. })
                    });
                if !is_current {
                    if let Ok(handle) = result {
                        tokio::spawn(async move {
                            handle.cancel().await;
                        });
                    }
                    return;
                }

                let slot = self.inbound.get_mut(&peer_id).expect("checked present");
                match result {
                    Ok(handle) => {
                        let prev =
                            std::mem::replace(&mut slot.state, InboundState::Active { handle });
                        if let InboundState::Pending { waiters } = prev {
                            for tx in waiters {
                                let _ = tx.send(Ok(()));
                            }
                        }
                        self.drive_outbound_slot(peer_id);
                    }
                    Err(err) => {
                        let prev = std::mem::replace(&mut slot.state, InboundState::Inactive);
                        if let InboundState::Pending { waiters } = prev {
                            for tx in waiters {
                                let _ = tx.send(Err(err.clone()));
                            }
                        }
                        // Fail any head outbound send waiting on this failed subscription attempt.
                        if let Some(out) = self.outbound.get_mut(&peer_id)
                            && out
                                .pending_queue
                                .front()
                                .is_some_and(|p| p.waiting_sub_generation == Some(generation))
                        {
                            if let Some(pending) = out.pending_queue.pop_front() {
                                let _ = pending.reply.send(Err(err));
                            }
                            self.drive_outbound_slot(peer_id);
                        }
                    }
                }
            }
            ActorEvent::InboundValue {
                peer_id,
                generation,
                value,
            } => {
                if self.closed || !value.is_encrypted() {
                    return;
                }
                let Some(slot) = self.inbound.get_mut(&peer_id) else {
                    return;
                };
                if slot.generation != generation || matches!(slot.state, InboundState::Inactive) {
                    return;
                }

                let plain = match value.decrypt_data_with_identity(self.local_identity.as_ref()) {
                    Ok(p) => p,
                    Err(e) => {
                        debug!(
                            peer = %peer_id,
                            error = %e,
                            "Ignoring undecryptable DHT signaling value"
                        );
                        return;
                    }
                };
                let message = match SignalCodec::decode(&plain) {
                    Ok(m) => m,
                    Err(e) => {
                        debug!(
                            peer = %peer_id,
                            error = %e.message(),
                            "Ignoring malformed DHT signaling payload"
                        );
                        return;
                    }
                };

                let seq = value.sequence_number();
                if seq <= slot.highest_seq {
                    debug!(
                        peer = %peer_id,
                        seq,
                        "Ignoring stale or duplicate DHT signaling value"
                    );
                    return;
                }
                slot.highest_seq = seq;

                let incoming = IncomingSignal {
                    from: peer_id,
                    message,
                };
                if let Ok(mut subs) = self.subscribers.lock() {
                    subs.retain(|tx| tx.send(incoming.clone()).is_ok());
                }
            }
            ActorEvent::SeedFinished {
                peer_id,
                existing_seq,
            } => {
                if self.closed {
                    return;
                }
                let floor = self.current_epoch_sequence_floor();
                if let Some(slot) = self.outbound.get_mut(&peer_id) {
                    slot.seed_in_flight = false;
                    slot.seeded = true;
                    if let Some(existing) = existing_seq {
                        let candidate = floor.max(existing.saturating_add(1));
                        if candidate > slot.next_sequence {
                            slot.next_sequence = candidate;
                        }
                    }
                }
                self.drive_outbound_slot(peer_id);
            }
            ActorEvent::StoreFinished {
                peer_id,
                snapshot_type,
                snapshot_session_id,
                result,
                reply,
            } => {
                if let Some(slot) = self.outbound.get_mut(&peer_id) {
                    slot.send_in_flight = false;
                    if result.is_ok() && snapshot_type == SignalType::Close {
                        slot.commit_announced_close(&snapshot_session_id);
                    }
                }
                let _ = reply.send(result);
                if !self.closed {
                    self.drive_outbound_slot(peer_id);
                }
            }
        }
    }

    fn drive_outbound_slot(&mut self, peer_id: Id) {
        if self.closed {
            return;
        }
        loop {
            let (needs_seed, head_type) = {
                let Some(slot) = self.outbound.get(&peer_id) else {
                    return;
                };
                if slot.send_in_flight || slot.seed_in_flight {
                    return;
                }
                let Some(head) = slot.pending_queue.front() else {
                    return;
                };
                (!slot.seeded, head.message.signal_type())
            };

            if needs_seed {
                let slot = self.outbound.get_mut(&peer_id).expect("checked present");
                slot.seed_in_flight = true;
                let slot_id = slot.slot_id;
                let node = self.node.clone();
                let event_tx = self.event_tx.clone();
                tokio::spawn(async move {
                    let existing_seq = match node.find_value(&slot_id, -1, None).await {
                        Ok(Some(v)) => Some(v.sequence_number()),
                        Ok(None) => None,
                        Err(e) => {
                            debug!(
                                slot = %slot_id,
                                error = %e,
                                "Initial DHT sequence lookup failed; using epoch floor"
                            );
                            None
                        }
                    };
                    let _ = event_tx.send(ActorEvent::SeedFinished {
                        peer_id,
                        existing_seq,
                    });
                });
                return;
            }

            if head_type != SignalType::Close {
                let sub_active = self
                    .inbound
                    .get(&peer_id)
                    .is_some_and(|s| matches!(s.state, InboundState::Active { .. }));
                if !sub_active {
                    let sub_generation = self.ensure_subscribed(peer_id, None);
                    match sub_generation {
                        Some(sub_gen) => {
                            if let Some(slot) = self.outbound.get_mut(&peer_id)
                                && let Some(head) = slot.pending_queue.front_mut()
                            {
                                head.waiting_sub_generation = Some(sub_gen);
                            }
                            return;
                        }
                        None => {
                            // Derivation failed; fail head send and proceed.
                            if let Some(slot) = self.outbound.get_mut(&peer_id)
                                && let Some(head) = slot.pending_queue.pop_front()
                            {
                                let _ = head.reply.send(Err(ChannelError::signaling(format!(
                                    "Failed to derive inbound DHT signaling slot for {peer_id}"
                                ))));
                            }
                            continue;
                        }
                    }
                }
            }

            let floor = self.current_epoch_sequence_floor();
            let slot = self.outbound.get_mut(&peer_id).expect("checked present");
            let pending = slot.pending_queue.pop_front().expect("checked non-empty");

            let snapshot = match slot.merge_for_snapshot(pending.message) {
                Ok(Some(s)) => s,
                Ok(None) => {
                    let _ = pending.reply.send(Ok(()));
                    continue;
                }
                Err(e) => {
                    let _ = pending.reply.send(Err(e));
                    continue;
                }
            };

            let encoded = match DhtSignalingChannel::encode_fitting_budget(&snapshot) {
                Ok(bytes) => bytes,
                Err(e) => {
                    let _ = pending.reply.send(Err(e));
                    continue;
                }
            };

            if floor > slot.next_sequence {
                slot.next_sequence = floor;
            }
            let seq = slot.next_sequence;
            slot.next_sequence = slot.next_sequence.saturating_add(1);

            let value = match EncryptedBuilder::new(&encoded, &peer_id)
                .with_keypair(&slot.slot_keypair)
                .with_sequence_number(seq)
                .build()
            {
                Ok(v) => v,
                Err(e) => {
                    let _ = pending.reply.send(Err(ChannelError::with_source(
                        ErrorCode::SignalingError,
                        format!("Failed to encrypt DHT signaling value: {e}"),
                        e,
                    )));
                    continue;
                }
            };

            slot.send_in_flight = true;
            let node = self.node.clone();
            let event_tx = self.event_tx.clone();
            let snapshot_type = snapshot.signal_type();
            let snapshot_session_id = snapshot.session_id().to_owned();
            let reply = pending.reply;

            tokio::spawn(async move {
                let result = match node.store_value(&value, -1, false).await {
                    Ok(announce) if announce.is_announced() => Ok(()),
                    Ok(announce) => Err(ChannelError::signaling(format!(
                        "DHT signaling value was not announced to any node (status={})",
                        announce.status()
                    ))),
                    Err(e) => Err(ChannelError::with_source(
                        ErrorCode::SignalingError,
                        format!("DHT signaling value store failed: {e}"),
                        e,
                    )),
                };
                let _ = event_tx.send(ActorEvent::StoreFinished {
                    peer_id,
                    snapshot_type,
                    snapshot_session_id,
                    result,
                    reply,
                });
            });
            return;
        }
    }

    async fn handle_close(&mut self) {
        if self.closed {
            return;
        }
        self.closed = true;
        if let Ok(mut subs) = self.subscribers.lock() {
            subs.clear();
        }

        let closed_err = ChannelError::closed("DhtSignalingChannel is closed");

        for (_, slot) in self.outbound.drain() {
            for pending in slot.pending_queue {
                let _ = pending.reply.send(Err(closed_err.clone()));
            }
        }

        let mut active_handles = Vec::new();
        for (_, slot) in self.inbound.drain() {
            match slot.state {
                InboundState::Pending { waiters } => {
                    for tx in waiters {
                        let _ = tx.send(Err(closed_err.clone()));
                    }
                }
                InboundState::Active { handle } => {
                    active_handles.push(handle);
                }
                InboundState::Inactive => {}
            }
        }

        for handle in active_handles {
            handle.cancel().await;
        }
        debug!(target: "boson_datachannel::signal::dht", "DhtSignalingChannel closed");
    }
}

fn find_lowest_priority_droppable_index(
    sorted: &[SignalCandidate],
    protected_relayed: Option<&SignalCandidate>,
    protected_srflx: Option<&SignalCandidate>,
) -> Option<usize> {
    for idx in (0..sorted.len()).rev() {
        let cand = &sorted[idx];
        if protected_relayed.is_some_and(|p| p == cand)
            || protected_srflx.is_some_and(|p| p == cand)
        {
            continue;
        }
        return Some(idx);
    }
    None
}

fn system_unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}
