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

//! Coordinates outbound and inbound [`DataChannel`] sessions over a [`SignalingChannel`],
//! including async offer admission, per-peer negotiation serialization, and deterministic
//! simultaneous-open glare resolution.

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::future::{Future, IntoFuture};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use boson_api::{CryptoIdentity, Id, Identity};
use rand::RngExt;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

use crate::channel::{ChannelSpawnParams, DataChannel};
use crate::config::DataChannelConfig;
use crate::error::{ChannelError, Result};
use crate::ice::{BosonIceServerProvider, IceServerProvider, StaticIceServerProvider};
use crate::signal::{
    DEFAULT_ALPN, IncomingSignal, MAX_APP_DATA_BYTES, SignalMessage, SignalType, SignalingChannel,
};

const MAX_TERMINAL_INBOUND_SESSIONS: usize = 1024;
const MIN_TERMINAL_SESSION_RETENTION: Duration = Duration::from_secs(60);
const REJECTION_CLOSE_WAIT_TIMEOUT: Duration = Duration::from_secs(5);

static LAST_SESSION_ID_MILLIS: AtomicU64 = AtomicU64::new(0);

/// Builder for [`DataChannelManager`].
pub struct DataChannelManagerBuilder {
    signaling: Arc<dyn SignalingChannel>,
    user_id: Id,
    device_identity: Arc<CryptoIdentity>,
    ice_server_provider: Option<Arc<dyn IceServerProvider>>,
    ice_service_peer_id: Option<Id>,
    ice_service_url: Option<String>,
    config: DataChannelConfig,
}

impl fmt::Debug for DataChannelManagerBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DataChannelManagerBuilder")
            .field("user_id", &self.user_id)
            .field("local_peer_id", self.device_identity.id())
            .field("has_ice_provider", &self.ice_server_provider.is_some())
            .field("ice_service_peer_id", &self.ice_service_peer_id)
            .finish()
    }
}

impl DataChannelManagerBuilder {
    fn new(
        signaling: Arc<dyn SignalingChannel>,
        user_id: Id,
        device_identity: Arc<CryptoIdentity>,
    ) -> Self {
        Self {
            signaling,
            user_id,
            device_identity,
            ice_server_provider: None,
            ice_service_peer_id: None,
            ice_service_url: None,
            config: DataChannelConfig::default(),
        }
    }

    /// Sets an explicit STUN/TURN [`IceServerProvider`].
    ///
    /// Overrides any endpoint configured via [`Self::ice_server`].
    pub fn ice_server_provider(mut self, provider: Arc<dyn IceServerProvider>) -> Self {
        self.ice_server_provider = Some(provider);
        self
    }

    /// Configures a manager-owned [`BosonIceServerProvider`] targeting the specified Boson
    /// TURN service endpoint.
    ///
    /// Ignored if an explicit [`Self::ice_server_provider`] is also supplied. The owned
    /// provider is closed automatically when [`DataChannelManager::close_all`] runs.
    pub fn ice_server(
        mut self,
        turn_service_peer_id: Id,
        turn_service_url: impl Into<String>,
    ) -> Self {
        self.ice_service_peer_id = Some(turn_service_peer_id);
        self.ice_service_url = Some(turn_service_url.into());
        self
    }

    /// Sets the default [`DataChannelConfig`] used for outbound and accepted channels.
    pub fn config(mut self, config: DataChannelConfig) -> Self {
        self.config = config;
        self
    }

    /// Builds the [`DataChannelManager`] and its companion [`IncomingOffers`] receiver,
    /// spawning the control-plane actor task on the current Tokio runtime.
    ///
    /// Dropping the returned [`IncomingOffers`] receiver causes the manager to reject all
    /// non-glare incoming offers automatically with rejection reason code `1`.
    pub fn build(self) -> Result<(DataChannelManager, IncomingOffers)> {
        let mut owned_ice_provider: Option<Arc<BosonIceServerProvider>> = None;
        let ice_server_provider: Arc<dyn IceServerProvider> = if let Some(provider) =
            self.ice_server_provider
        {
            provider
        } else if let (Some(peer_id), Some(url)) = (self.ice_service_peer_id, self.ice_service_url)
        {
            let provider = Arc::new(
                BosonIceServerProvider::builder()
                    .user_id(self.user_id)
                    .device_identity(self.device_identity.clone())
                    .turn_service_peer_id(peer_id)
                    .turn_service_url(url)
                    .build()?,
            );
            owned_ice_provider = Some(provider.clone());
            provider
        } else {
            Arc::new(StaticIceServerProvider::new(Vec::new()))
        };

        let sig_rx = self.signaling.subscribe_messages();
        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
        let (internal_tx, internal_rx) = mpsc::unbounded_channel();
        let (incoming_tx, incoming_rx) = mpsc::unbounded_channel();
        let (closed_done_tx, closed_done_rx) = watch::channel(false);

        let local_peer_id = *self.device_identity.id();
        let active_snapshot = Arc::new(Mutex::new(HashMap::new()));
        let closed = Arc::new(AtomicBool::new(false));
        let next_id = Arc::new(AtomicU64::new(1));

        let actor_cmd_tx = cmd_tx.downgrade();
        let shared = Arc::new(ManagerShared {
            user_id: self.user_id,
            local_peer_id,
            config: self.config.clone(),
            closed: closed.clone(),
            next_id,
            active_snapshot: active_snapshot.clone(),
            cmd_tx,
            closed_done_rx,
        });

        let retention = self
            .config
            .max_offer_age()
            .max(MIN_TERMINAL_SESSION_RETENTION);

        let actor = ManagerActor {
            local_peer_id,
            device_identity: self.device_identity,
            signaling: self.signaling,
            ice_server_provider,
            owned_ice_provider,
            config: self.config,
            closed_flag: closed,
            closed: false,
            cmd_tx: actor_cmd_tx,
            internal_tx,
            incoming_tx: Some(incoming_tx),
            closed_done_tx,
            active_snapshot,
            channels_by_session: HashMap::new(),
            admitting_by_session: HashMap::new(),
            session_by_offer_id: HashMap::new(),
            negotiations_by_peer: HashMap::new(),
            peer_by_pending_id: HashMap::new(),
            terminal_inbound: TerminalSessionCache::new(retention),
            next_offer_id: 1,
        };

        tokio::spawn(actor.run(sig_rx, cmd_rx, internal_rx));

        Ok((
            DataChannelManager { shared },
            IncomingOffers { rx: incoming_rx },
        ))
    }
}

struct ManagerShared {
    user_id: Id,
    local_peer_id: Id,
    config: DataChannelConfig,
    closed: Arc<AtomicBool>,
    next_id: Arc<AtomicU64>,
    active_snapshot: Arc<Mutex<HashMap<String, DataChannel>>>,
    cmd_tx: mpsc::UnboundedSender<ManagerCmd>,
    closed_done_rx: watch::Receiver<bool>,
}

/// Coordinates outbound and inbound [`DataChannel`] sessions over a [`SignalingChannel`],
/// including async offer admission, per-peer negotiation queues, and deterministic glare
/// resolution.
///
/// `DataChannelManager` is a lightweight `Clone + Send + Sync` handle backed by a single
/// control-plane Tokio task.
#[derive(Clone)]
pub struct DataChannelManager {
    shared: Arc<ManagerShared>,
}

impl fmt::Debug for DataChannelManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DataChannelManager")
            .field("user_id", &self.shared.user_id)
            .field("local_peer_id", &self.shared.local_peer_id)
            .field("closed", &self.is_closed())
            .finish()
    }
}

impl DataChannelManager {
    /// Starts building a [`DataChannelManager`].
    pub fn builder(
        signaling: Arc<dyn SignalingChannel>,
        user_id: Id,
        device_identity: Arc<CryptoIdentity>,
    ) -> DataChannelManagerBuilder {
        DataChannelManagerBuilder::new(signaling, user_id, device_identity)
    }

    /// Returns the Boson user ID owning this device.
    pub fn user_id(&self) -> Id {
        self.shared.user_id
    }

    /// Returns the local device Boson peer ID.
    pub fn local_peer_id(&self) -> Id {
        self.shared.local_peer_id
    }

    /// Returns the manager's default [`DataChannelConfig`].
    pub fn config(&self) -> &DataChannelConfig {
        &self.shared.config
    }

    /// Returns `true` once [`Self::close_all`] has been initiated.
    pub fn is_closed(&self) -> bool {
        self.shared.closed.load(Ordering::Acquire)
    }

    /// Returns a snapshot of currently tracked active or negotiating [`DataChannel`]s.
    pub fn active_channels(&self) -> Vec<DataChannel> {
        self.shared
            .active_snapshot
            .lock()
            .map(|g| g.values().cloned().collect())
            .unwrap_or_default()
    }

    /// Begins building an outbound [`DataChannel`] open request to `remote_peer_id`.
    ///
    /// Await directly (`manager.open_channel(peer).await?`) or chain `.config(...)`,
    /// `.alpn(...)`, and/or `.app_data(...)` before `.await`.
    ///
    /// Dropping the returned future before completion cancels the pending open and waits
    /// inside the manager for any cancellation `CLOSE` signal before releasing that peer's
    /// negotiation slot.
    pub fn open_channel(&self, remote_peer_id: Id) -> OpenChannel {
        OpenChannel {
            manager: self.clone(),
            remote_peer_id,
            config: None,
            alpn: None,
            app_data: None,
        }
    }

    /// Closes all active channels, cancels pending incoming offers, fails queued outbound
    /// opens, closes any manager-owned [`BosonIceServerProvider`], and shuts down the
    /// control-plane actor.
    pub async fn close_all(&self) {
        self.shared.closed.store(true, Ordering::Release);
        let _ = self.shared.cmd_tx.send(ManagerCmd::CloseAll);
        let mut done_rx = self.shared.closed_done_rx.clone();
        while !*done_rx.borrow_and_update() {
            if done_rx.changed().await.is_err() {
                break;
            }
        }
    }
}

/// Fluent builder for an outbound [`DataChannel`] open request created by
/// [`DataChannelManager::open_channel`].
pub struct OpenChannel {
    manager: DataChannelManager,
    remote_peer_id: Id,
    config: Option<DataChannelConfig>,
    alpn: Option<String>,
    app_data: Option<Vec<u8>>,
}

impl fmt::Debug for OpenChannel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenChannel")
            .field("remote_peer_id", &self.remote_peer_id)
            .field("alpn", &self.alpn)
            .field("app_data_len", &self.app_data.as_ref().map(Vec::len))
            .finish()
    }
}

impl OpenChannel {
    /// Overrides the [`DataChannelConfig`] for this channel.
    pub fn config(mut self, config: DataChannelConfig) -> Self {
        self.config = Some(config);
        self
    }

    /// Overrides the QUIC ALPN protocol identifier for this channel.
    pub fn alpn(mut self, alpn: impl Into<String>) -> Self {
        self.alpn = Some(alpn.into());
        self
    }

    /// Attaches optional opaque application data (at most [`MAX_APP_DATA_BYTES`] bytes)
    /// carried in the `OFFER` signaling message.
    pub fn app_data(mut self, data: impl AsRef<[u8]>) -> Self {
        let slice = data.as_ref();
        self.app_data = if slice.is_empty() {
            None
        } else {
            Some(slice.to_vec())
        };
        self
    }
}

impl IntoFuture for OpenChannel {
    type Output = Result<DataChannel>;
    type IntoFuture = OpenChannelFuture;

    fn into_future(self) -> Self::IntoFuture {
        if self.manager.is_closed() {
            return OpenChannelFuture::immediate(Err(ChannelError::closed(
                "DataChannelManager is closed",
            )));
        }
        let app_data = match validate_app_data(self.app_data) {
            Ok(data) => data,
            Err(err) => return OpenChannelFuture::immediate(Err(err)),
        };

        let base_cfg = self
            .config
            .unwrap_or_else(|| self.manager.shared.config.clone());
        let effective_cfg = match self.alpn {
            Some(alpn) => match base_cfg.to_builder().alpn(alpn).build() {
                Ok(cfg) => cfg,
                Err(err) => return OpenChannelFuture::immediate(Err(err)),
            },
            None => base_cfg,
        };

        let pending_id = self.manager.shared.next_id.fetch_add(1, Ordering::Relaxed);
        let (reply_tx, reply_rx) = oneshot::channel();
        if self
            .manager
            .shared
            .cmd_tx
            .send(ManagerCmd::OpenChannel {
                pending_id,
                remote_peer_id: self.remote_peer_id,
                config: effective_cfg,
                app_data,
                reply: reply_tx,
            })
            .is_err()
        {
            return OpenChannelFuture::immediate(Err(ChannelError::closed(
                "DataChannelManager is closed",
            )));
        }

        OpenChannelFuture {
            pending_id,
            cmd_tx: Some(self.manager.shared.cmd_tx.clone()),
            rx: Some(reply_rx),
            immediate: None,
            completed: false,
        }
    }
}

/// Future returned by awaiting [`OpenChannel`].
///
/// Dropping this future before completion automatically cancels the pending open and closes
/// any channel whose connection raced with cancellation.
pub struct OpenChannelFuture {
    pending_id: u64,
    cmd_tx: Option<mpsc::UnboundedSender<ManagerCmd>>,
    rx: Option<oneshot::Receiver<Result<DataChannel>>>,
    immediate: Option<Result<DataChannel>>,
    completed: bool,
}

impl fmt::Debug for OpenChannelFuture {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenChannelFuture")
            .field("pending_id", &self.pending_id)
            .field("completed", &self.completed)
            .finish()
    }
}

impl OpenChannelFuture {
    fn immediate(res: Result<DataChannel>) -> Self {
        Self {
            pending_id: 0,
            cmd_tx: None,
            rx: None,
            immediate: Some(res),
            completed: false,
        }
    }
}

impl Future for OpenChannelFuture {
    type Output = Result<DataChannel>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        if let Some(res) = self.immediate.take() {
            self.completed = true;
            return Poll::Ready(res);
        }
        let Some(rx) = self.rx.as_mut() else {
            self.completed = true;
            return Poll::Ready(Err(ChannelError::closed("DataChannelManager is closed")));
        };
        match Pin::new(rx).poll(cx) {
            Poll::Ready(Ok(res)) => {
                self.completed = true;
                self.rx = None;
                Poll::Ready(res)
            }
            Poll::Ready(Err(_)) => {
                self.completed = true;
                self.rx = None;
                Poll::Ready(Err(ChannelError::closed("DataChannelManager is closed")))
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl Drop for OpenChannelFuture {
    fn drop(&mut self) {
        if self.completed {
            return;
        }
        // Handle the race where the manager already delivered a connected DataChannel into
        // `rx` before this future was polled again.
        if let Some(mut rx) = self.rx.take()
            && let Ok(Ok(ch)) = rx.try_recv()
        {
            tokio::spawn(async move {
                let _ = ch.close(0, "open cancelled").await;
            });
            return;
        }
        if let Some(ref tx) = self.cmd_tx {
            let _ = tx.send(ManagerCmd::CancelOutbound {
                pending_id: self.pending_id,
            });
        }
    }
}

/// Async receiver for incoming [`IncomingOffer`]s awaiting application admission.
pub struct IncomingOffers {
    rx: mpsc::UnboundedReceiver<IncomingOffer>,
}

impl fmt::Debug for IncomingOffers {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IncomingOffers").finish_non_exhaustive()
    }
}

impl IncomingOffers {
    /// Receives the next incoming [`IncomingOffer`], or `None` once the owning
    /// [`DataChannelManager`] closes.
    pub async fn recv(&mut self) -> Option<IncomingOffer> {
        self.rx.recv().await
    }

    /// Attempts to receive an already-queued [`IncomingOffer`] without blocking.
    pub fn try_recv(&mut self) -> std::result::Result<IncomingOffer, mpsc::error::TryRecvError> {
        self.rx.try_recv()
    }

    /// Closes this receiver so subsequent incoming offers are rejected automatically.
    pub fn close(&mut self) {
        self.rx.close();
    }
}

/// A pending incoming [`DataChannel`] offer awaiting application admission.
///
/// No local UDP/TCP sockets, ICE candidate gathering, TURN relay allocations, or QUIC
/// handshakes begin on the answering peer until [`Self::accept`] is awaited. Dropping an
/// `IncomingOffer` without calling [`Self::accept`] or [`Self::reject`] automatically
/// rejects it with reason code `1`.
pub struct IncomingOffer {
    offer_id: u64,
    remote_peer_id: Id,
    session_id: String,
    alpn: String,
    offer: SignalMessage,
    default_config: DataChannelConfig,
    cancel_token: CancellationToken,
    cmd_tx: mpsc::WeakUnboundedSender<ManagerCmd>,
    decided: bool,
}

impl fmt::Debug for IncomingOffer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IncomingOffer")
            .field("remote_peer_id", &self.remote_peer_id)
            .field("session_id", &self.session_id)
            .field("alpn", &self.alpn)
            .field("cancelled", &self.is_cancelled())
            .finish()
    }
}

impl IncomingOffer {
    /// Returns the remote peer's Boson [`Id`].
    pub fn remote_peer_id(&self) -> Id {
        self.remote_peer_id
    }

    /// Returns the signaling session identifier.
    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    /// Returns the requested QUIC ALPN protocol identifier.
    pub fn alpn(&self) -> &str {
        &self.alpn
    }

    /// Returns optional opaque application data carried in the `OFFER`, if any.
    pub fn app_data(&self) -> Option<&[u8]> {
        self.offer.app_data()
    }

    /// Returns the underlying `OFFER` [`SignalMessage`].
    pub fn signal_message(&self) -> &SignalMessage {
        &self.offer
    }

    /// Returns the owning [`DataChannelManager`]'s default [`DataChannelConfig`].
    pub fn default_config(&self) -> &DataChannelConfig {
        &self.default_config
    }

    /// Returns a [`CancellationToken`] that triggers if this offer is cancelled before a
    /// decision (due to remote `CLOSE`, admission timeout, or manager shutdown).
    pub fn cancellation_token(&self) -> CancellationToken {
        self.cancel_token.clone()
    }

    /// Returns `true` if this offer was cancelled before being accepted or rejected.
    pub fn is_cancelled(&self) -> bool {
        self.cancel_token.is_cancelled()
    }

    /// Begins accepting this incoming offer.
    ///
    /// Await directly (`offer.accept().await?`) to accept with the manager's default
    /// configuration adapted to the offer's ALPN, or chain `.config(...)` and/or
    /// `.answer_app_data(...)` before `.await`.
    pub fn accept(mut self) -> AcceptOffer {
        self.decided = true;
        AcceptOffer {
            offer_id: self.offer_id,
            offer_alpn: self.alpn.clone(),
            default_config: self.default_config.clone(),
            cancel_token: self.cancel_token.clone(),
            cmd_tx: self.cmd_tx.clone(),
            config: None,
            answer_app_data: None,
            submitted: false,
        }
    }

    /// Rejects this incoming offer with a positive application-defined rejection `reason_code`
    /// sent to the remote peer in a signaling `CLOSE` message.
    pub async fn reject(mut self, reason_code: i32) -> Result<()> {
        if reason_code <= 0 {
            return Err(ChannelError::invalid_input(
                "rejection reason_code must be positive",
            ));
        }
        self.decided = true;
        if let Some(tx) = self.cmd_tx.upgrade() {
            let (done_tx, done_rx) = oneshot::channel();
            let _ = tx.send(ManagerCmd::RejectOffer {
                offer_id: self.offer_id,
                reason_code,
                done: Some(done_tx),
            });
            let _ = done_rx.await;
        }
        Ok(())
    }

    /// Rejects this incoming offer with the default rejection reason code (`1`).
    pub async fn reject_default(self) -> Result<()> {
        self.reject(1).await
    }
}

impl Drop for IncomingOffer {
    fn drop(&mut self) {
        if !self.decided
            && !self.cancel_token.is_cancelled()
            && let Some(tx) = self.cmd_tx.upgrade()
        {
            let _ = tx.send(ManagerCmd::RejectOffer {
                offer_id: self.offer_id,
                reason_code: 1,
                done: None,
            });
        }
    }
}

/// Fluent builder returned by [`IncomingOffer::accept`].
pub struct AcceptOffer {
    offer_id: u64,
    offer_alpn: String,
    default_config: DataChannelConfig,
    cancel_token: CancellationToken,
    cmd_tx: mpsc::WeakUnboundedSender<ManagerCmd>,
    config: Option<DataChannelConfig>,
    answer_app_data: Option<Vec<u8>>,
    submitted: bool,
}

impl fmt::Debug for AcceptOffer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AcceptOffer")
            .field("offer_id", &self.offer_id)
            .field("offer_alpn", &self.offer_alpn)
            .field(
                "answer_app_data_len",
                &self.answer_app_data.as_ref().map(Vec::len),
            )
            .finish()
    }
}

impl AcceptOffer {
    /// Overrides the [`DataChannelConfig`] used for the accepted channel.
    ///
    /// Note that the supplied config's ALPN must match the incoming offer's ALPN.
    pub fn config(mut self, config: DataChannelConfig) -> Self {
        self.config = Some(config);
        self
    }

    /// Attaches optional opaque application data (at most [`MAX_APP_DATA_BYTES`] bytes)
    /// returned to the offerer in the `ANSWER` signaling message.
    pub fn answer_app_data(mut self, data: impl AsRef<[u8]>) -> Self {
        let slice = data.as_ref();
        self.answer_app_data = if slice.is_empty() {
            None
        } else {
            Some(slice.to_vec())
        };
        self
    }
}

impl Drop for AcceptOffer {
    fn drop(&mut self) {
        if !self.submitted
            && !self.cancel_token.is_cancelled()
            && let Some(tx) = self.cmd_tx.upgrade()
        {
            let _ = tx.send(ManagerCmd::RejectOffer {
                offer_id: self.offer_id,
                reason_code: 1,
                done: None,
            });
        }
    }
}

impl IntoFuture for AcceptOffer {
    type Output = Result<DataChannel>;
    type IntoFuture = AcceptOfferFuture;

    fn into_future(mut self) -> Self::IntoFuture {
        self.submitted = true;
        let answer_app_data = match validate_app_data(self.answer_app_data.take()) {
            Ok(data) => data,
            Err(err) => {
                // Reject offer so peer slot is not leaked on invalid answer_app_data.
                if let Some(tx) = self.cmd_tx.upgrade() {
                    let _ = tx.send(ManagerCmd::RejectOffer {
                        offer_id: self.offer_id,
                        reason_code: 1,
                        done: None,
                    });
                }
                return AcceptOfferFuture::immediate(Err(err));
            }
        };

        let effective_cfg = match self.config.take() {
            Some(cfg) => cfg,
            None => match self
                .default_config
                .to_builder()
                .alpn(self.offer_alpn.clone())
                .build()
            {
                Ok(cfg) => cfg,
                Err(err) => {
                    if let Some(tx) = self.cmd_tx.upgrade() {
                        let _ = tx.send(ManagerCmd::RejectOffer {
                            offer_id: self.offer_id,
                            reason_code: 1,
                            done: None,
                        });
                    }
                    return AcceptOfferFuture::immediate(Err(err));
                }
            },
        };

        let Some(strong_tx) = self.cmd_tx.upgrade() else {
            return AcceptOfferFuture::immediate(Err(ChannelError::closed(
                "DataChannelManager is closed",
            )));
        };

        let (reply_tx, reply_rx) = oneshot::channel();
        if strong_tx
            .send(ManagerCmd::AcceptOffer {
                offer_id: self.offer_id,
                config: effective_cfg,
                answer_app_data,
                reply: reply_tx,
            })
            .is_err()
        {
            return AcceptOfferFuture::immediate(Err(ChannelError::closed(
                "DataChannelManager is closed",
            )));
        }

        AcceptOfferFuture {
            offer_id: self.offer_id,
            cmd_tx: Some(strong_tx),
            rx: Some(reply_rx),
            immediate: None,
            completed: false,
        }
    }
}

/// Future returned by awaiting [`AcceptOffer`].
///
/// Dropping this future before completion cancels the accepted answerer negotiation and
/// closes any channel whose completion raced with drop.
pub struct AcceptOfferFuture {
    offer_id: u64,
    cmd_tx: Option<mpsc::UnboundedSender<ManagerCmd>>,
    rx: Option<oneshot::Receiver<Result<DataChannel>>>,
    immediate: Option<Result<DataChannel>>,
    completed: bool,
}

impl fmt::Debug for AcceptOfferFuture {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AcceptOfferFuture")
            .field("offer_id", &self.offer_id)
            .field("completed", &self.completed)
            .finish()
    }
}

impl AcceptOfferFuture {
    fn immediate(res: Result<DataChannel>) -> Self {
        Self {
            offer_id: 0,
            cmd_tx: None,
            rx: None,
            immediate: Some(res),
            completed: false,
        }
    }
}

impl Future for AcceptOfferFuture {
    type Output = Result<DataChannel>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        if let Some(res) = self.immediate.take() {
            self.completed = true;
            return Poll::Ready(res);
        }
        let Some(rx) = self.rx.as_mut() else {
            self.completed = true;
            return Poll::Ready(Err(ChannelError::closed("DataChannelManager is closed")));
        };
        match Pin::new(rx).poll(cx) {
            Poll::Ready(Ok(res)) => {
                self.completed = true;
                self.rx = None;
                Poll::Ready(res)
            }
            Poll::Ready(Err(_)) => {
                self.completed = true;
                self.rx = None;
                Poll::Ready(Err(ChannelError::closed("DataChannelManager is closed")))
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl Drop for AcceptOfferFuture {
    fn drop(&mut self) {
        if self.completed {
            return;
        }
        if let Some(mut rx) = self.rx.take()
            && let Ok(Ok(ch)) = rx.try_recv()
        {
            tokio::spawn(async move {
                let _ = ch.close(0, "accept cancelled").await;
            });
            return;
        }
        if let Some(ref tx) = self.cmd_tx {
            let _ = tx.send(ManagerCmd::CancelInboundAccept {
                offer_id: self.offer_id,
            });
        }
    }
}

// ---- Control-plane actor internals --------------------------------------------------------------

enum ManagerCmd {
    OpenChannel {
        pending_id: u64,
        remote_peer_id: Id,
        config: DataChannelConfig,
        app_data: Option<Vec<u8>>,
        reply: oneshot::Sender<Result<DataChannel>>,
    },
    CancelOutbound {
        pending_id: u64,
    },
    AcceptOffer {
        offer_id: u64,
        config: DataChannelConfig,
        answer_app_data: Option<Vec<u8>>,
        reply: oneshot::Sender<Result<DataChannel>>,
    },
    RejectOffer {
        offer_id: u64,
        reason_code: i32,
        done: Option<oneshot::Sender<()>>,
    },
    CancelInboundAccept {
        offer_id: u64,
    },
    CloseAll,
}

enum InternalEvent {
    OutboundReady {
        pending_id: u64,
        peer_id: Id,
        session_id: String,
        result: Result<()>,
    },
    OutboundSlotReleased {
        pending_id: u64,
        peer_id: Id,
    },
    InboundReady {
        offer_id: u64,
        peer_id: Id,
        session_id: String,
        result: Result<()>,
    },
    InboundSlotReleased {
        peer_id: Id,
    },
    ChannelTerminated {
        peer_id: Id,
        session_id: String,
        is_inbound: bool,
    },
    AdmissionTimeout {
        offer_id: u64,
    },
}

struct PendingOutbound {
    pending_id: u64,
    config: DataChannelConfig,
    app_data: Option<Vec<u8>>,
    reply: Option<oneshot::Sender<Result<DataChannel>>>,
    channel: Option<DataChannel>,
    active_session_id: Option<String>,
    remote_responded: bool,
    claimed: bool,
    cancelled: bool,
    slot_release_spawned: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum OfferState {
    Pending,
    Accepted,
    Rejected,
    Cancelled,
}

struct AdmittingOffer {
    offer_id: u64,
    peer_id: Id,
    session_id: String,
    offer: SignalMessage,
    deferred: Vec<SignalMessage>,
    state: OfferState,
    cancel_token: CancellationToken,
    timeout_handle: Option<JoinHandle<()>>,
    accept_reply: Option<oneshot::Sender<Result<DataChannel>>>,
    answerer_channel: Option<DataChannel>,
    slot_release_spawned: bool,
    done: bool,
}

struct QueuedInboundOffer {
    from_peer_id: Id,
    session_id: String,
    offer: SignalMessage,
}

impl QueuedInboundOffer {
    fn merge_candidates(&mut self, update: &SignalMessage) {
        let mut merged = self.offer.candidates().to_vec();
        for c in update.candidates() {
            if !merged.contains(c) {
                merged.push(c.clone());
            }
        }
        if let Ok(rebuilt) = self
            .offer
            .to_builder()
            .clear_candidates()
            .candidates(merged)
            .end_of_candidates(self.offer.end_of_candidates() || update.end_of_candidates())
            .build()
        {
            self.offer = rebuilt;
        }
    }
}

#[derive(Default)]
struct PeerNegotiationState {
    inbound_active: bool,
    outbound_active: bool,
    inbound_queue: VecDeque<QueuedInboundOffer>,
    outbound_queue: VecDeque<PendingOutbound>,
}

enum GlareOutcome {
    None,
    LocalWins,
    Deferred,
    Collapse { pending_id: u64 },
    RequeueOutbound { yielded_channel: DataChannel },
}

struct TerminalSessionCache {
    retention: Duration,
    entries: HashMap<(Id, String), Instant>,
    order: VecDeque<((Id, String), Instant)>,
}

impl TerminalSessionCache {
    fn new(retention: Duration) -> Self {
        Self {
            retention,
            entries: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    fn remember(&mut self, peer_id: Id, session_id: String) {
        let now = Instant::now();
        self.prune_expired(now);
        let key = (peer_id, session_id);
        let expires_at = now + self.retention;
        self.entries.insert(key.clone(), expires_at);
        self.order.push_back((key, expires_at));
        while self.entries.len() > MAX_TERMINAL_INBOUND_SESSIONS {
            let Some((oldest_key, oldest_exp)) = self.order.pop_front() else {
                break;
            };
            if self.entries.get(&oldest_key) == Some(&oldest_exp) {
                self.entries.remove(&oldest_key);
            }
        }
    }

    fn contains(&mut self, peer_id: Id, session_id: &str) -> bool {
        let now = Instant::now();
        self.prune_expired(now);
        self.entries
            .get(&(peer_id, session_id.to_owned()))
            .is_some_and(|exp| *exp > now)
    }

    fn prune_expired(&mut self, now: Instant) {
        while let Some((_, exp)) = self.order.front() {
            if *exp <= now {
                let (k, e) = self.order.pop_front().expect("checked front");
                if self.entries.get(&k) == Some(&e) {
                    self.entries.remove(&k);
                }
            } else {
                break;
            }
        }
    }

    fn clear(&mut self) {
        self.entries.clear();
        self.order.clear();
    }
}

struct ManagerActor {
    local_peer_id: Id,
    device_identity: Arc<CryptoIdentity>,
    signaling: Arc<dyn SignalingChannel>,
    ice_server_provider: Arc<dyn IceServerProvider>,
    owned_ice_provider: Option<Arc<BosonIceServerProvider>>,
    config: DataChannelConfig,
    closed_flag: Arc<AtomicBool>,
    closed: bool,

    cmd_tx: mpsc::WeakUnboundedSender<ManagerCmd>,
    internal_tx: mpsc::UnboundedSender<InternalEvent>,
    incoming_tx: Option<mpsc::UnboundedSender<IncomingOffer>>,
    closed_done_tx: watch::Sender<bool>,

    active_snapshot: Arc<Mutex<HashMap<String, DataChannel>>>,
    channels_by_session: HashMap<String, DataChannel>,
    admitting_by_session: HashMap<String, AdmittingOffer>,
    session_by_offer_id: HashMap<u64, String>,
    negotiations_by_peer: HashMap<Id, PeerNegotiationState>,
    peer_by_pending_id: HashMap<u64, Id>,
    terminal_inbound: TerminalSessionCache,
    next_offer_id: u64,
}

impl ManagerActor {
    async fn run(
        mut self,
        mut sig_rx: mpsc::UnboundedReceiver<IncomingSignal>,
        mut cmd_rx: mpsc::UnboundedReceiver<ManagerCmd>,
        mut internal_rx: mpsc::UnboundedReceiver<InternalEvent>,
    ) {
        while !self.closed {
            tokio::select! {
                biased;

                cmd = cmd_rx.recv() => {
                    match cmd {
                        Some(c) => self.handle_command(c),
                        None => {
                            // All external DataChannelManager handles dropped.
                            self.handle_close_all();
                        }
                    }
                }

                ev = internal_rx.recv() => {
                    if let Some(e) = ev {
                        self.handle_internal_event(e);
                    }
                }

                sig = sig_rx.recv() => {
                    match sig {
                        Some(inc) => self.on_signal_received(inc.from, inc.message),
                        None => {
                            // Signaling stream closed; keep serving commands until close_all.
                            debug!("Signaling incoming message stream ended");
                            while !self.closed {
                                tokio::select! {
                                    biased;
                                    cmd = cmd_rx.recv() => {
                                        match cmd {
                                            Some(c) => self.handle_command(c),
                                            None => self.handle_close_all(),
                                        }
                                    }
                                    ev = internal_rx.recv() => {
                                        if let Some(e) = ev {
                                            self.handle_internal_event(e);
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    fn handle_command(&mut self, cmd: ManagerCmd) {
        match cmd {
            ManagerCmd::OpenChannel {
                pending_id,
                remote_peer_id,
                config,
                app_data,
                reply,
            } => self.handle_open_channel(pending_id, remote_peer_id, config, app_data, reply),
            ManagerCmd::CancelOutbound { pending_id } => {
                self.handle_cancel_outbound(pending_id);
            }
            ManagerCmd::AcceptOffer {
                offer_id,
                config,
                answer_app_data,
                reply,
            } => self.handle_accept_offer(offer_id, config, answer_app_data, reply),
            ManagerCmd::RejectOffer {
                offer_id,
                reason_code,
                done,
            } => self.handle_reject_offer(offer_id, reason_code, done),
            ManagerCmd::CancelInboundAccept { offer_id } => {
                self.handle_cancel_inbound_accept(offer_id);
            }
            ManagerCmd::CloseAll => self.handle_close_all(),
        }
    }

    fn handle_internal_event(&mut self, ev: InternalEvent) {
        match ev {
            InternalEvent::OutboundReady {
                pending_id,
                peer_id,
                session_id,
                result,
            } => self.on_outbound_ready(pending_id, peer_id, &session_id, result),
            InternalEvent::OutboundSlotReleased {
                pending_id,
                peer_id,
            } => self.finish_pending_outbound(peer_id, pending_id),
            InternalEvent::InboundReady {
                offer_id,
                peer_id,
                session_id,
                result,
            } => self.on_inbound_ready(offer_id, peer_id, &session_id, result),
            InternalEvent::InboundSlotReleased { peer_id } => {
                self.finish_inbound_negotiation(peer_id);
            }
            InternalEvent::ChannelTerminated {
                peer_id,
                session_id,
                is_inbound,
            } => {
                self.remove_channel(&session_id);
                if is_inbound && !self.closed {
                    self.terminal_inbound.remember(peer_id, session_id);
                }
            }
            InternalEvent::AdmissionTimeout { offer_id } => {
                self.on_admission_timeout(offer_id);
            }
        }
    }

    fn insert_channel(&mut self, session_id: String, ch: DataChannel) {
        self.channels_by_session
            .insert(session_id.clone(), ch.clone());
        if let Ok(mut g) = self.active_snapshot.lock() {
            g.insert(session_id, ch);
        }
    }

    fn remove_channel(&mut self, session_id: &str) -> Option<DataChannel> {
        let removed = self.channels_by_session.remove(session_id);
        if removed.is_some()
            && let Ok(mut g) = self.active_snapshot.lock()
        {
            g.remove(session_id);
        }
        removed
    }

    fn new_session_id(&self) -> String {
        let local_b58 = self.local_peer_id.to_base58();
        let now_ms = unix_now_millis();
        let mut prev = LAST_SESSION_ID_MILLIS.load(Ordering::Acquire);
        let ts = loop {
            let next = now_ms.max(prev.saturating_add(1));
            match LAST_SESSION_ID_MILLIS.compare_exchange_weak(
                prev,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break next,
                Err(actual) => prev = actual,
            }
        };
        let prefix = &local_b58[..3.min(local_b58.len())];
        let suffix = &local_b58[local_b58.len().saturating_sub(3)..];
        format!("{prefix}{suffix}-{ts}")
    }

    fn handle_open_channel(
        &mut self,
        pending_id: u64,
        remote_peer_id: Id,
        config: DataChannelConfig,
        app_data: Option<Vec<u8>>,
        reply: oneshot::Sender<Result<DataChannel>>,
    ) {
        if self.closed {
            let _ = reply.send(Err(ChannelError::closed("DataChannelManager is closed")));
            return;
        }
        let pending = PendingOutbound {
            pending_id,
            config,
            app_data,
            reply: Some(reply),
            channel: None,
            active_session_id: None,
            remote_responded: false,
            claimed: false,
            cancelled: false,
            slot_release_spawned: false,
        };
        self.peer_by_pending_id.insert(pending_id, remote_peer_id);
        let state = self.negotiations_by_peer.entry(remote_peer_id).or_default();
        state.outbound_queue.push_back(pending);
        if !state.outbound_active && !state.inbound_active {
            state.outbound_active = true;
            self.drive_outbound_negotiation(remote_peer_id);
        }
    }

    fn handle_cancel_outbound(&mut self, pending_id: u64) {
        let Some(&peer_id) = self.peer_by_pending_id.get(&pending_id) else {
            return;
        };
        let Some(state) = self.negotiations_by_peer.get_mut(&peer_id) else {
            self.peer_by_pending_id.remove(&pending_id);
            return;
        };
        let Some(pos) = state
            .outbound_queue
            .iter()
            .position(|p| p.pending_id == pending_id)
        else {
            self.peer_by_pending_id.remove(&pending_id);
            return;
        };

        let pending = &mut state.outbound_queue[pos];
        if pending.cancelled {
            return;
        }
        pending.cancelled = true;
        if let Some(reply) = pending.reply.take() {
            let _ = reply.send(Err(ChannelError::closed("open_channel cancelled")));
        }

        let is_head = pos == 0 && state.outbound_active;
        let ch_opt = pending.channel.clone();

        if !pending.claimed {
            pending.claimed = true;
            if let Some(ch) = ch_opt {
                if !pending.slot_release_spawned {
                    pending.slot_release_spawned = true;
                    // Keep the peer slot reserved until cancellation signaling CLOSE settles
                    // so a replacement OFFER cannot overtake CLOSE on DHT signaling.
                    let internal_tx = self.internal_tx.clone();
                    tokio::spawn(async move {
                        let _ = ch.close_and_await_signaling(0, "open cancelled").await;
                        let _ = internal_tx.send(InternalEvent::OutboundSlotReleased {
                            pending_id,
                            peer_id,
                        });
                    });
                }
                return;
            }
            if is_head {
                self.finish_pending_outbound(peer_id, pending_id);
            } else {
                state.outbound_queue.remove(pos);
                self.peer_by_pending_id.remove(&pending_id);
                if !state.outbound_active
                    && !state.inbound_active
                    && state.outbound_queue.is_empty()
                    && state.inbound_queue.is_empty()
                {
                    self.negotiations_by_peer.remove(&peer_id);
                }
            }
            return;
        }

        // Already claimed (e.g., collapsible glare replacement in flight): close replacement
        // channel and wait for its signaling CLOSE before releasing the peer slot.
        if let Some(ch) = ch_opt {
            if !pending.slot_release_spawned {
                pending.slot_release_spawned = true;
                let internal_tx = self.internal_tx.clone();
                tokio::spawn(async move {
                    let _ = ch.close_and_await_signaling(0, "open cancelled").await;
                    let _ = internal_tx.send(InternalEvent::OutboundSlotReleased {
                        pending_id,
                        peer_id,
                    });
                });
            }
        } else if is_head && !pending.slot_release_spawned {
            self.finish_pending_outbound(peer_id, pending_id);
        }
    }

    fn drive_outbound_negotiation(&mut self, remote_peer_id: Id) {
        loop {
            let head_id = {
                let Some(state) = self.negotiations_by_peer.get(&remote_peer_id) else {
                    return;
                };
                match state.outbound_queue.front() {
                    Some(p) => p.pending_id,
                    None => {
                        if let Some(s) = self.negotiations_by_peer.get_mut(&remote_peer_id) {
                            s.outbound_active = false;
                        }
                        self.advance_peer_queue(remote_peer_id);
                        return;
                    }
                }
            };

            if self.start_single_outbound(remote_peer_id, head_id) {
                return;
            }

            // Failed synchronously to spawn; remove head and advance.
            if let Some(state) = self.negotiations_by_peer.get_mut(&remote_peer_id)
                && state
                    .outbound_queue
                    .front()
                    .is_some_and(|p| p.pending_id == head_id)
            {
                state.outbound_queue.pop_front();
                state.outbound_active = false;
            }
            self.peer_by_pending_id.remove(&head_id);

            let has_next_outbound = self.advance_peer_queue_return_if_outbound(remote_peer_id);
            if !has_next_outbound {
                return;
            }
        }
    }

    fn start_single_outbound(&mut self, remote_peer_id: Id, pending_id: u64) -> bool {
        let (config, app_data, cancelled) = {
            let Some(state) = self.negotiations_by_peer.get_mut(&remote_peer_id) else {
                return false;
            };
            let Some(head) = state.outbound_queue.front_mut() else {
                return false;
            };
            if head.pending_id != pending_id {
                return false;
            }
            if self.closed || head.cancelled {
                if !head.claimed {
                    head.claimed = true;
                    if let Some(reply) = head.reply.take() {
                        let _ = reply.send(Err(ChannelError::closed(if head.cancelled {
                            "open_channel cancelled"
                        } else {
                            "DataChannelManager is closed"
                        })));
                    }
                }
                return false;
            }
            (head.config.clone(), head.app_data.clone(), head.cancelled)
        };
        if cancelled {
            return false;
        }

        let session_id = self.new_session_id();
        let tie_breaker = random_tie_breaker();
        let internal_tx = self.internal_tx.clone();
        let term_session = session_id.clone();

        let created = DataChannel::spawn(ChannelSpawnParams {
            device_identity: self.device_identity.clone(),
            remote_peer_id,
            session_id: session_id.clone(),
            offerer: true,
            tie_breaker,
            config,
            local_app_data: app_data,
            initial_offer: None,
            signaling: self.signaling.clone(),
            ice_server_provider: self.ice_server_provider.clone(),
            on_terminate: Some(Box::new(move || {
                let _ = internal_tx.send(InternalEvent::ChannelTerminated {
                    peer_id: remote_peer_id,
                    session_id: term_session,
                    is_inbound: false,
                });
            })),
        });

        let ch = match created {
            Ok(ch) => ch,
            Err(err) => {
                if let Some(state) = self.negotiations_by_peer.get_mut(&remote_peer_id)
                    && let Some(head) = state.outbound_queue.front_mut()
                    && head.pending_id == pending_id
                    && !head.claimed
                {
                    head.claimed = true;
                    if let Some(reply) = head.reply.take() {
                        let _ = reply.send(Err(err));
                    }
                }
                return false;
            }
        };

        if let Some(state) = self.negotiations_by_peer.get_mut(&remote_peer_id)
            && let Some(head) = state.outbound_queue.front_mut()
            && head.pending_id == pending_id
        {
            head.channel = Some(ch.clone());
            head.active_session_id = Some(session_id.clone());
            head.remote_responded = false;
        }

        self.insert_channel(session_id.clone(), ch.clone());

        let ready_tx = self.internal_tx.clone();
        let ready_session = session_id;
        tokio::spawn(async move {
            let res = ch.when_ready().await;
            let _ = ready_tx.send(InternalEvent::OutboundReady {
                pending_id,
                peer_id: remote_peer_id,
                session_id: ready_session,
                result: res,
            });
        });

        true
    }

    fn on_outbound_ready(
        &mut self,
        pending_id: u64,
        peer_id: Id,
        session_id: &str,
        result: Result<()>,
    ) {
        let Some(state) = self.negotiations_by_peer.get_mut(&peer_id) else {
            return;
        };
        let Some(pos) = state
            .outbound_queue
            .iter()
            .position(|p| p.pending_id == pending_id)
        else {
            return;
        };
        let pending = &mut state.outbound_queue[pos];

        // Ignore stale completions from a channel yielded by glare.
        if pending.active_session_id.as_deref() != Some(session_id) {
            return;
        }
        if pending.cancelled {
            return;
        }
        if pending.slot_release_spawned {
            return;
        }

        let Some(ch) = pending.channel.clone() else {
            return;
        };

        pending.claimed = true;
        match result {
            Ok(()) => {
                let delivered = pending
                    .reply
                    .take()
                    .is_some_and(|tx| tx.send(Ok(ch.clone())).is_ok());
                if delivered {
                    self.finish_pending_outbound(peer_id, pending_id);
                } else {
                    // Caller dropped OpenChannelFuture while we were completing: close orphan
                    // channel and keep peer slot reserved until CLOSE settles.
                    pending.cancelled = true;
                    pending.slot_release_spawned = true;
                    let internal_tx = self.internal_tx.clone();
                    tokio::spawn(async move {
                        let _ = ch.close_and_await_signaling(0, "open cancelled").await;
                        let _ = internal_tx.send(InternalEvent::OutboundSlotReleased {
                            pending_id,
                            peer_id,
                        });
                    });
                }
            }
            Err(err) => {
                if let Some(reply) = pending.reply.take() {
                    let _ = reply.send(Err(err));
                }
                pending.slot_release_spawned = true;
                let internal_tx = self.internal_tx.clone();
                tokio::spawn(async move {
                    let _ = ch.wait_signaling_close().await;
                    let _ = internal_tx.send(InternalEvent::OutboundSlotReleased {
                        pending_id,
                        peer_id,
                    });
                });
            }
        }
    }

    fn on_signal_received(&mut self, from_peer_id: Id, msg: SignalMessage) {
        if self.closed {
            return;
        }
        let session_id = msg.session_id().to_owned();
        if msg.signal_type() == SignalType::Offer {
            self.handle_incoming_offer(from_peer_id, session_id, msg);
            return;
        }

        if let Some(existing) = self.channels_by_session.get(&session_id).cloned() {
            if existing.remote_peer_id() != from_peer_id {
                warn!(
                    signal = ?msg.signal_type(),
                    from = %from_peer_id,
                    expected = %existing.remote_peer_id(),
                    "Ignoring signal from unexpected peer"
                );
                return;
            }
            if matches!(msg.signal_type(), SignalType::Answer | SignalType::Close)
                && existing.is_offerer()
                && let Some(peer_state) = self.negotiations_by_peer.get_mut(&from_peer_id)
                && peer_state.outbound_active
                && let Some(head) = peer_state.outbound_queue.front_mut()
                && head.active_session_id.as_deref() == Some(session_id.as_str())
            {
                head.remote_responded = true;
            }
            existing.handle_signal(msg);
            return;
        }

        if self.buffer_for_admitting_session(from_peer_id, &session_id, msg.clone()) {
            return;
        }
        if self.update_queued_inbound_offer(from_peer_id, &session_id, &msg) {
            return;
        }

        debug!(
            signal = ?msg.signal_type(),
            from = %from_peer_id,
            "Dropping signal for unknown session"
        );
    }

    fn handle_incoming_offer(
        &mut self,
        from_peer_id: Id,
        session_id: String,
        offer: SignalMessage,
    ) {
        if let Some(existing) = self.channels_by_session.get(&session_id).cloned() {
            if existing.remote_peer_id() == from_peer_id {
                forward_offer_candidates(&existing, &offer);
            }
            return;
        }

        if self.is_stale_offer(&offer) {
            debug!(
                from = %from_peer_id,
                created_at = offer.created_at(),
                "Ignoring stale incoming OFFER"
            );
            return;
        }

        if self.terminal_inbound.contains(from_peer_id, &session_id) {
            debug!(
                from = %from_peer_id,
                session_id = %session_id,
                "Ignoring refreshed OFFER for terminated session"
            );
            return;
        }

        if self.admitting_by_session.contains_key(&session_id) {
            if self.buffer_for_admitting_session(from_peer_id, &session_id, offer.clone()) {
                return;
            }
            self.admitting_by_session.remove(&session_id);
        }

        if let Some(existing_state) = self.negotiations_by_peer.get_mut(&from_peer_id) {
            for queued in &mut existing_state.inbound_queue {
                if queued.session_id == session_id {
                    queued.merge_candidates(&offer);
                    return;
                }
            }
        }

        let glare = self.resolve_glare_or_reserve_inbound(from_peer_id, &session_id, &offer);
        match glare {
            GlareOutcome::LocalWins => {
                debug!(peer = %from_peer_id, "Glare: local offer wins; ignoring remote offer");
                return;
            }
            GlareOutcome::Deferred => {
                debug!(peer = %from_peer_id, "Deferring incoming OFFER behind active negotiation");
                return;
            }
            GlareOutcome::Collapse { pending_id } => {
                self.handle_collapsible_glare(from_peer_id, session_id, offer, pending_id);
                return;
            }
            GlareOutcome::RequeueOutbound { yielded_channel } => {
                debug!(
                    peer = %from_peer_id,
                    "Non-collapsible glare: remote offer goes first; deferring local outbound retry"
                );
                self.remove_channel(yielded_channel.session_id());
                yielded_channel.yield_silently_for_glare(true);
            }
            GlareOutcome::None => {}
        }

        if !self.start_inbound_admission(from_peer_id, session_id, offer) {
            self.finish_inbound_negotiation(from_peer_id);
        }
    }

    fn resolve_glare_or_reserve_inbound(
        &mut self,
        remote_peer_id: Id,
        session_id: &str,
        offer: &SignalMessage,
    ) -> GlareOutcome {
        let state = self.negotiations_by_peer.entry(remote_peer_id).or_default();
        if state.outbound_active
            && let Some(head) = state.outbound_queue.front_mut()
        {
            if let Some(local_ch) = head.channel.clone()
                && !head.claimed
                && !head.remote_responded
            {
                if local_wins_glare(
                    local_ch.tie_breaker(),
                    self.local_peer_id,
                    offer.tie_breaker(),
                    remote_peer_id,
                ) {
                    return GlareOutcome::LocalWins;
                }
                let local_alpn = head.config.alpn();
                let remote_alpn = offer.alpn().unwrap_or(DEFAULT_ALPN);
                let collapsible = local_alpn == remote_alpn
                    && head.app_data.is_none()
                    && offer.app_data().is_none();
                if collapsible {
                    head.claimed = true;
                    let pending_id = head.pending_id;
                    return GlareOutcome::Collapse { pending_id };
                }
                // Non-collapsible glare: yield local offer and retry after remote offer.
                head.channel = None;
                head.active_session_id = None;
                head.remote_responded = false;
                state.outbound_active = false;
                state.inbound_active = true;
                return GlareOutcome::RequeueOutbound {
                    yielded_channel: local_ch,
                };
            }
            enqueue_or_update_inbound(state, remote_peer_id, session_id, offer);
            return GlareOutcome::Deferred;
        }
        if state.inbound_active {
            enqueue_or_update_inbound(state, remote_peer_id, session_id, offer);
            return GlareOutcome::Deferred;
        }
        state.inbound_active = true;
        GlareOutcome::None
    }

    fn handle_collapsible_glare(
        &mut self,
        from_peer_id: Id,
        session_id: String,
        offer: SignalMessage,
        pending_id: u64,
    ) {
        debug!(
            peer = %from_peer_id,
            "Glare: remote offer wins (collapsible); switching to answerer"
        );
        let (local_ch, cfg) = {
            let Some(state) = self.negotiations_by_peer.get_mut(&from_peer_id) else {
                return;
            };
            let Some(head) = state.outbound_queue.front_mut() else {
                return;
            };
            if head.pending_id != pending_id {
                return;
            }
            (head.channel.take(), head.config.clone())
        };

        if let Some(ch) = local_ch {
            self.remove_channel(ch.session_id());
            ch.yield_silently_for_glare(false);
        }

        let internal_tx = self.internal_tx.clone();
        let term_session = session_id.clone();
        let answerer = DataChannel::spawn(ChannelSpawnParams {
            device_identity: self.device_identity.clone(),
            remote_peer_id: from_peer_id,
            session_id: session_id.clone(),
            offerer: false,
            tie_breaker: 0,
            config: cfg,
            local_app_data: None,
            initial_offer: Some(offer),
            signaling: self.signaling.clone(),
            ice_server_provider: self.ice_server_provider.clone(),
            on_terminate: Some(Box::new(move || {
                let _ = internal_tx.send(InternalEvent::ChannelTerminated {
                    peer_id: from_peer_id,
                    session_id: term_session,
                    is_inbound: true,
                });
            })),
        });

        let ch = match answerer {
            Ok(ch) => ch,
            Err(err) => {
                self.terminal_inbound.remember(from_peer_id, session_id);
                if let Some(state) = self.negotiations_by_peer.get_mut(&from_peer_id)
                    && let Some(head) = state.outbound_queue.front_mut()
                    && head.pending_id == pending_id
                    && let Some(reply) = head.reply.take()
                {
                    let _ = reply.send(Err(err));
                }
                self.finish_pending_outbound(from_peer_id, pending_id);
                return;
            }
        };

        if let Some(state) = self.negotiations_by_peer.get_mut(&from_peer_id)
            && let Some(head) = state.outbound_queue.front_mut()
            && head.pending_id == pending_id
        {
            head.channel = Some(ch.clone());
            head.active_session_id = Some(session_id.clone());
        }

        self.insert_channel(session_id.clone(), ch.clone());

        let ready_tx = self.internal_tx.clone();
        tokio::spawn(async move {
            let res = ch.when_ready().await;
            let _ = ready_tx.send(InternalEvent::OutboundReady {
                pending_id,
                peer_id: from_peer_id,
                session_id,
                result: res,
            });
        });
    }

    fn start_inbound_admission(
        &mut self,
        from_peer_id: Id,
        session_id: String,
        offer: SignalMessage,
    ) -> bool {
        if self.closed || self.is_stale_offer(&offer) {
            return false;
        }
        if self.channels_by_session.contains_key(&session_id) {
            return false;
        }

        let can_deliver = self.incoming_tx.as_ref().is_some_and(|tx| !tx.is_closed());
        if !can_deliver {
            debug!(
                from = %from_peer_id,
                "Rejecting incoming OFFER: no IncomingOffers consumer attached"
            );
            self.terminal_inbound
                .remember(from_peer_id, session_id.clone());
            self.send_rejection_close(from_peer_id, session_id, 1, None);
            return false;
        }

        if self.cmd_tx.upgrade().is_none() {
            self.handle_close_all();
            return false;
        }

        let offer_id = self.next_offer_id;
        self.next_offer_id += 1;
        let cancel_token = CancellationToken::new();
        let alpn = offer.alpn().unwrap_or(DEFAULT_ALPN).to_owned();

        let timeout_dur = self.config.offer_admission_timeout();
        let timeout_handle = if !timeout_dur.is_zero() {
            let tx = self.internal_tx.clone();
            Some(tokio::spawn(async move {
                tokio::time::sleep(timeout_dur).await;
                let _ = tx.send(InternalEvent::AdmissionTimeout { offer_id });
            }))
        } else {
            None
        };

        let incoming = IncomingOffer {
            offer_id,
            remote_peer_id: from_peer_id,
            session_id: session_id.clone(),
            alpn,
            offer: offer.clone(),
            default_config: self.config.clone(),
            cancel_token: cancel_token.clone(),
            cmd_tx: self.cmd_tx.clone(),
            decided: false,
        };

        let admitting = AdmittingOffer {
            offer_id,
            peer_id: from_peer_id,
            session_id: session_id.clone(),
            offer,
            deferred: Vec::new(),
            state: OfferState::Pending,
            cancel_token,
            timeout_handle,
            accept_reply: None,
            answerer_channel: None,
            slot_release_spawned: false,
            done: false,
        };

        let send_ok = self
            .incoming_tx
            .as_ref()
            .is_some_and(|tx| tx.send(incoming).is_ok());
        if !send_ok {
            if let Some(handle) = admitting.timeout_handle {
                handle.abort();
            }
            self.terminal_inbound
                .remember(from_peer_id, session_id.clone());
            self.send_rejection_close(from_peer_id, session_id, 1, None);
            return false;
        }

        self.session_by_offer_id
            .insert(offer_id, session_id.clone());
        self.admitting_by_session.insert(session_id, admitting);
        true
    }

    fn handle_accept_offer(
        &mut self,
        offer_id: u64,
        config: DataChannelConfig,
        answer_app_data: Option<Vec<u8>>,
        reply: oneshot::Sender<Result<DataChannel>>,
    ) {
        let Some(session_id) = self.session_by_offer_id.get(&offer_id).cloned() else {
            let _ = reply.send(Err(ChannelError::closed(
                "Incoming offer is no longer pending",
            )));
            return;
        };
        let Some(admitting) = self.admitting_by_session.get_mut(&session_id) else {
            self.session_by_offer_id.remove(&offer_id);
            let _ = reply.send(Err(ChannelError::closed(
                "Incoming offer is no longer pending",
            )));
            return;
        };
        if admitting.state != OfferState::Pending {
            let _ = reply.send(Err(ChannelError::closed(
                "Incoming offer is no longer pending",
            )));
            return;
        }
        if self.closed {
            self.cancel_admitting_offer(&session_id, false, 0);
            let _ = reply.send(Err(ChannelError::closed("DataChannelManager is closed")));
            return;
        }

        admitting.state = OfferState::Accepted;
        if let Some(handle) = admitting.timeout_handle.take() {
            handle.abort();
        }

        let peer_id = admitting.peer_id;
        let offer = admitting.offer.clone();
        let deferred = std::mem::take(&mut admitting.deferred);
        admitting.done = true;

        let internal_tx = self.internal_tx.clone();
        let term_session = session_id.clone();
        let answerer = DataChannel::spawn(ChannelSpawnParams {
            device_identity: self.device_identity.clone(),
            remote_peer_id: peer_id,
            session_id: session_id.clone(),
            offerer: false,
            tie_breaker: 0,
            config,
            local_app_data: answer_app_data,
            initial_offer: Some(offer),
            signaling: self.signaling.clone(),
            ice_server_provider: self.ice_server_provider.clone(),
            on_terminate: Some(Box::new(move || {
                let _ = internal_tx.send(InternalEvent::ChannelTerminated {
                    peer_id,
                    session_id: term_session,
                    is_inbound: true,
                });
            })),
        });

        let ch = match answerer {
            Ok(ch) => ch,
            Err(err) => {
                warn!(peer = %peer_id, error = %err, "Failed to start answerer channel");
                self.admitting_by_session.remove(&session_id);
                self.session_by_offer_id.remove(&offer_id);
                self.terminal_inbound.remember(peer_id, session_id);
                let _ = reply.send(Err(err));
                self.finish_inbound_negotiation(peer_id);
                return;
            }
        };

        self.insert_channel(session_id.clone(), ch.clone());

        // Replay any candidates / signals buffered during admission.
        for sig in deferred {
            if sig.signal_type() == SignalType::Offer {
                forward_offer_candidates(&ch, &sig);
            } else {
                ch.handle_signal(sig);
            }
        }

        if let Some(adm) = self.admitting_by_session.get_mut(&session_id) {
            adm.accept_reply = Some(reply);
            adm.answerer_channel = Some(ch.clone());
        }

        let ready_tx = self.internal_tx.clone();
        tokio::spawn(async move {
            let res = ch.when_ready().await;
            let _ = ready_tx.send(InternalEvent::InboundReady {
                offer_id,
                peer_id,
                session_id,
                result: res,
            });
        });
    }

    fn on_inbound_ready(
        &mut self,
        offer_id: u64,
        peer_id: Id,
        session_id: &str,
        result: Result<()>,
    ) {
        let Some(mut admitting) = self.admitting_by_session.remove(session_id) else {
            return;
        };
        if admitting.offer_id != offer_id {
            self.admitting_by_session
                .insert(session_id.to_owned(), admitting);
            return;
        }
        self.session_by_offer_id.remove(&offer_id);
        if admitting.slot_release_spawned {
            return;
        }

        let Some(ch) = admitting.answerer_channel.take() else {
            self.finish_inbound_negotiation(peer_id);
            return;
        };

        match result {
            Ok(()) => {
                let delivered = admitting
                    .accept_reply
                    .take()
                    .is_some_and(|tx| tx.send(Ok(ch.clone())).is_ok());
                if delivered {
                    self.finish_inbound_negotiation(peer_id);
                } else {
                    let internal_tx = self.internal_tx.clone();
                    tokio::spawn(async move {
                        let _ = ch.close_and_await_signaling(0, "accept cancelled").await;
                        let _ = internal_tx.send(InternalEvent::InboundSlotReleased { peer_id });
                    });
                }
            }
            Err(err) => {
                if let Some(reply) = admitting.accept_reply.take() {
                    let _ = reply.send(Err(err));
                }
                let internal_tx = self.internal_tx.clone();
                tokio::spawn(async move {
                    let _ = ch.wait_signaling_close().await;
                    let _ = internal_tx.send(InternalEvent::InboundSlotReleased { peer_id });
                });
            }
        }
    }

    fn handle_cancel_inbound_accept(&mut self, offer_id: u64) {
        let Some(session_id) = self.session_by_offer_id.remove(&offer_id) else {
            return;
        };
        let Some(mut admitting) = self.admitting_by_session.remove(&session_id) else {
            return;
        };
        let peer_id = admitting.peer_id;
        if let Some(reply) = admitting.accept_reply.take() {
            let _ = reply.send(Err(ChannelError::closed("accept cancelled")));
        }
        if let Some(ch) = admitting.answerer_channel.take() {
            if !admitting.slot_release_spawned {
                let internal_tx = self.internal_tx.clone();
                tokio::spawn(async move {
                    let _ = ch.close_and_await_signaling(0, "accept cancelled").await;
                    let _ = internal_tx.send(InternalEvent::InboundSlotReleased { peer_id });
                });
            }
        } else if admitting.state == OfferState::Pending {
            if let Some(handle) = admitting.timeout_handle.take() {
                handle.abort();
            }
            admitting.cancel_token.cancel();
            self.terminal_inbound.remember(peer_id, session_id.clone());
            self.send_rejection_close(peer_id, session_id, 1, None);
            self.finish_inbound_negotiation(peer_id);
        } else {
            self.finish_inbound_negotiation(peer_id);
        }
    }

    fn handle_reject_offer(
        &mut self,
        offer_id: u64,
        reason_code: i32,
        done: Option<oneshot::Sender<()>>,
    ) {
        let Some(session_id) = self.session_by_offer_id.get(&offer_id).cloned() else {
            if let Some(tx) = done {
                let _ = tx.send(());
            }
            return;
        };
        let Some(admitting) = self.admitting_by_session.get(&session_id) else {
            self.session_by_offer_id.remove(&offer_id);
            if let Some(tx) = done {
                let _ = tx.send(());
            }
            return;
        };
        if admitting.state != OfferState::Pending {
            if let Some(tx) = done {
                let _ = tx.send(());
            }
            return;
        }
        let mut admitting = self
            .admitting_by_session
            .remove(&session_id)
            .expect("checked present");
        self.session_by_offer_id.remove(&offer_id);
        admitting.state = OfferState::Rejected;
        admitting.done = true;
        if let Some(handle) = admitting.timeout_handle.take() {
            handle.abort();
        }
        let peer_id = admitting.peer_id;
        self.terminal_inbound.remember(peer_id, session_id.clone());
        self.send_rejection_close(peer_id, session_id, reason_code, done);
        if !self.closed {
            self.finish_inbound_negotiation(peer_id);
        }
    }

    fn on_admission_timeout(&mut self, offer_id: u64) {
        let Some(session_id) = self.session_by_offer_id.get(&offer_id).cloned() else {
            return;
        };
        if let Some(admitting) = self.admitting_by_session.get(&session_id)
            && admitting.state == OfferState::Pending
        {
            debug!(
                peer = %admitting.peer_id,
                timeout_ms = self.config.offer_admission_timeout().as_millis() as u64,
                "Incoming OFFER timed out awaiting admission"
            );
            self.cancel_admitting_offer(&session_id, true, 1);
        }
    }

    fn cancel_admitting_offer(&mut self, session_id: &str, send_close: bool, reason_code: i32) {
        let Some(mut admitting) = self.admitting_by_session.remove(session_id) else {
            return;
        };
        self.session_by_offer_id.remove(&admitting.offer_id);
        if admitting.state != OfferState::Pending {
            return;
        }
        admitting.state = OfferState::Cancelled;
        admitting.done = true;
        if let Some(handle) = admitting.timeout_handle.take() {
            handle.abort();
        }
        admitting.cancel_token.cancel();

        let peer_id = admitting.peer_id;
        if !self.closed {
            self.terminal_inbound
                .remember(peer_id, admitting.session_id.clone());
        }
        if send_close {
            self.send_rejection_close(peer_id, admitting.session_id, reason_code, None);
        }
        if !self.closed {
            self.finish_inbound_negotiation(peer_id);
        }
    }

    fn buffer_for_admitting_session(
        &mut self,
        from_peer_id: Id,
        session_id: &str,
        msg: SignalMessage,
    ) -> bool {
        let Some(admitting) = self.admitting_by_session.get_mut(session_id) else {
            return false;
        };
        if admitting.peer_id != from_peer_id {
            return true;
        }
        if admitting.done {
            return false;
        }
        if msg.signal_type() == SignalType::Close {
            self.cancel_admitting_offer(session_id, false, 0);
            return true;
        }
        admitting.deferred.push(msg);
        true
    }

    fn update_queued_inbound_offer(
        &mut self,
        from_peer_id: Id,
        session_id: &str,
        msg: &SignalMessage,
    ) -> bool {
        let Some(state) = self.negotiations_by_peer.get_mut(&from_peer_id) else {
            return false;
        };
        let Some(pos) = state
            .inbound_queue
            .iter()
            .position(|q| q.session_id == session_id)
        else {
            return false;
        };
        match msg.signal_type() {
            SignalType::Close => {
                state.inbound_queue.remove(pos);
                self.terminal_inbound
                    .remember(from_peer_id, session_id.to_owned());
                if !state.inbound_active
                    && !state.outbound_active
                    && state.inbound_queue.is_empty()
                    && state.outbound_queue.is_empty()
                {
                    self.negotiations_by_peer.remove(&from_peer_id);
                }
                true
            }
            SignalType::Offer | SignalType::Candidates => {
                state.inbound_queue[pos].merge_candidates(msg);
                true
            }
            SignalType::Answer => false,
        }
    }

    fn finish_pending_outbound(&mut self, peer_id: Id, pending_id: u64) {
        self.peer_by_pending_id.remove(&pending_id);
        let Some(state) = self.negotiations_by_peer.get_mut(&peer_id) else {
            return;
        };
        if let Some(pos) = state
            .outbound_queue
            .iter()
            .position(|p| p.pending_id == pending_id)
        {
            let was_head = pos == 0;
            state.outbound_queue.remove(pos);
            if was_head {
                state.outbound_active = false;
            }
        }
        self.advance_peer_queue(peer_id);
    }

    fn finish_inbound_negotiation(&mut self, peer_id: Id) {
        let Some(state) = self.negotiations_by_peer.get_mut(&peer_id) else {
            return;
        };
        state.inbound_active = false;
        self.advance_peer_queue(peer_id);
    }

    fn advance_peer_queue(&mut self, peer_id: Id) {
        if self.advance_peer_queue_return_if_outbound(peer_id) {
            self.drive_outbound_negotiation(peer_id);
        }
    }

    /// Promotes queued inbound offers (synchronously looping over any that reject/expire)
    /// and returns `true` if an outbound negotiation was activated at the head.
    fn advance_peer_queue_return_if_outbound(&mut self, peer_id: Id) -> bool {
        loop {
            let next_action = {
                let Some(state) = self.negotiations_by_peer.get_mut(&peer_id) else {
                    return false;
                };
                if state.outbound_active || state.inbound_active {
                    return false;
                }
                if self.closed {
                    if state.outbound_queue.is_empty() && state.inbound_queue.is_empty() {
                        self.negotiations_by_peer.remove(&peer_id);
                    }
                    return false;
                }
                if let Some(queued) = state.inbound_queue.pop_front() {
                    state.inbound_active = true;
                    Some(queued)
                } else if !state.outbound_queue.is_empty() {
                    state.outbound_active = true;
                    return true;
                } else {
                    self.negotiations_by_peer.remove(&peer_id);
                    return false;
                }
            };

            if let Some(queued) = next_action {
                if self.admitting_by_session.contains_key(&queued.session_id) {
                    let _ = self.buffer_for_admitting_session(
                        queued.from_peer_id,
                        &queued.session_id,
                        queued.offer,
                    );
                    if let Some(state) = self.negotiations_by_peer.get_mut(&peer_id) {
                        state.inbound_active = false;
                    }
                    continue;
                }
                if self
                    .terminal_inbound
                    .contains(queued.from_peer_id, &queued.session_id)
                {
                    if let Some(state) = self.negotiations_by_peer.get_mut(&peer_id) {
                        state.inbound_active = false;
                    }
                    continue;
                }
                if self.start_inbound_admission(
                    queued.from_peer_id,
                    queued.session_id,
                    queued.offer,
                ) {
                    return false;
                }
                if let Some(state) = self.negotiations_by_peer.get_mut(&peer_id) {
                    state.inbound_active = false;
                }
            }
        }
    }

    fn send_rejection_close(
        &self,
        peer_id: Id,
        session_id: String,
        reason_code: i32,
        done: Option<oneshot::Sender<()>>,
    ) {
        let Ok(msg) = SignalMessage::builder(SignalType::Close, session_id)
            .reason_code(reason_code)
            .build()
        else {
            if let Some(tx) = done {
                let _ = tx.send(());
            }
            return;
        };
        let signaling = self.signaling.clone();
        tokio::spawn(async move {
            let res =
                tokio::time::timeout(REJECTION_CLOSE_WAIT_TIMEOUT, signaling.send(peer_id, msg))
                    .await;
            if let Ok(Err(err)) = res {
                debug!(
                    peer = %peer_id,
                    error_code = %err.code(),
                    "Failed to send rejection CLOSE"
                );
            }
            if let Some(tx) = done {
                let _ = tx.send(());
            }
        });
    }

    fn is_stale_offer(&self, offer: &SignalMessage) -> bool {
        let created_at = offer.created_at();
        let max_age_secs = self.config.max_offer_age().as_secs();
        if created_at == 0 || max_age_secs == 0 {
            return false;
        }
        let now_secs = unix_now_secs();
        now_secs.saturating_sub(created_at) > max_age_secs
    }

    fn handle_close_all(&mut self) {
        if self.closed {
            return;
        }
        self.closed = true;
        self.closed_flag.store(true, Ordering::Release);
        self.incoming_tx = None;

        // Cancel all pending/accepting inbound offers without emitting rejection CLOSE.
        let admitting_sessions: Vec<String> = self.admitting_by_session.keys().cloned().collect();
        for sid in admitting_sessions {
            if let Some(mut adm) = self.admitting_by_session.remove(&sid) {
                if let Some(h) = adm.timeout_handle.take() {
                    h.abort();
                }
                adm.cancel_token.cancel();
                if let Some(reply) = adm.accept_reply.take() {
                    let _ = reply.send(Err(ChannelError::closed("DataChannelManager is closed")));
                }
            }
        }
        self.session_by_offer_id.clear();

        // Fail all queued outbound opens that have not yet delivered a channel.
        for (_, mut peer_state) in self.negotiations_by_peer.drain() {
            for mut pending in peer_state.outbound_queue.drain(..) {
                if let Some(reply) = pending.reply.take() {
                    let _ = reply.send(Err(ChannelError::closed("DataChannelManager is closed")));
                }
            }
        }
        self.peer_by_pending_id.clear();
        self.terminal_inbound.clear();

        if let Some(ref provider) = self.owned_ice_provider {
            provider.close();
        }

        let active: Vec<DataChannel> = self.channels_by_session.drain().map(|(_, ch)| ch).collect();
        if let Ok(mut g) = self.active_snapshot.lock() {
            g.clear();
        }

        let done_tx = self.closed_done_tx.clone();
        tokio::spawn(async move {
            let mut handles = Vec::with_capacity(active.len());
            for ch in active {
                handles.push(tokio::spawn(async move {
                    let _ = ch.close(0, "manager closed").await;
                }));
            }
            for h in handles {
                let _ = h.await;
            }
            let _ = done_tx.send(true);
        });
    }
}

fn enqueue_or_update_inbound(
    state: &mut PeerNegotiationState,
    from_peer_id: Id,
    session_id: &str,
    offer: &SignalMessage,
) {
    for existing in &mut state.inbound_queue {
        if existing.session_id == session_id {
            existing.merge_candidates(offer);
            return;
        }
    }
    state.inbound_queue.push_back(QueuedInboundOffer {
        from_peer_id,
        session_id: session_id.to_owned(),
        offer: offer.clone(),
    });
}

fn forward_offer_candidates(channel: &DataChannel, offer: &SignalMessage) {
    if let Ok(msg) = SignalMessage::builder(SignalType::Candidates, offer.session_id().to_owned())
        .candidates(offer.candidates().to_vec())
        .end_of_candidates(offer.end_of_candidates())
        .build()
    {
        channel.handle_signal(msg);
    }
}

fn validate_app_data(data: Option<Vec<u8>>) -> Result<Option<Vec<u8>>> {
    match data {
        None => Ok(None),
        Some(v) if v.is_empty() => Ok(None),
        Some(v) if v.len() > MAX_APP_DATA_BYTES => Err(ChannelError::invalid_input(format!(
            "app_data length {} exceeds maximum of {MAX_APP_DATA_BYTES} bytes",
            v.len()
        ))),
        Some(v) => Ok(Some(v)),
    }
}

/// Deterministic glare tie-breaker: higher unsigned 64-bit `tie_breaker` wins; exact ties
/// break by unsigned lexicographical comparison of Boson peer ID bytes.
pub(crate) fn local_wins_glare(
    local_tie_breaker: u64,
    local_id: Id,
    remote_tie_breaker: u64,
    remote_id: Id,
) -> bool {
    match local_tie_breaker.cmp(&remote_tie_breaker) {
        std::cmp::Ordering::Greater => true,
        std::cmp::Ordering::Less => false,
        std::cmp::Ordering::Equal => local_id.as_bytes() > remote_id.as_bytes(),
    }
}

fn random_tie_breaker() -> u64 {
    // Non-zero 63-bit unsigned value so CBOR always encodes Major Type 0 (u64-compatible with Java long).
    let val = rand::rng().random::<u64>() & (i64::MAX as u64);
    if val == 0 { 1 } else { val }
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn unix_now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}
