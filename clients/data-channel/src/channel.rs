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

//! End-to-end encrypted peer-to-peer QUIC-over-ICE DataChannel transport.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::Poll;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use boson_api::{CryptoIdentity, Id};
use bytes::{Buf, Bytes, BytesMut};
use rand::{Rng, RngExt};
use rice_proto::AddressFamily;
use rice_proto::agent::{Agent, AgentPoll};
use rice_proto::candidate::{Candidate as RiceCandidate, TransportType as RiceTransportType};
use rice_proto::component::ComponentConnectionState;
use rice_proto::stream::Credentials as RiceCredentials;
use rice_proto::turn::{TurnConfig, TurnCredentials};
use stun_proto::Instant as IceInstant;
use stun_proto::agent::{StunError, Transmit};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream, UdpSocket};
use tokio::sync::{Mutex as AsyncMutex, mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tokio::time::{Instant, Sleep, sleep_until};
use tokio_util::sync::CancellationToken;
use tracing::{Level, debug, enabled, warn};

use crate::certificate::ChannelCertificate;
use crate::config::{ChannelState, DataChannelConfig};
use crate::error::{ChannelError, ErrorCode, Result};
use crate::ice::{
    IceServer, IceServerProvider, SelectedPair, bind_udp_socket, select_local_bind_addresses,
    select_outbound_local_ip,
};
use crate::signal::{
    IceTransport, MAX_APP_DATA_BYTES, SignalCandidate, SignalMessage, SignalType, SignalingChannel,
};
use crate::stream::{DataStream, SendStream, StreamShared, StreamWake};

const QUIC_SCID_LEN: usize = 16;
const QUIC_MAX_SEND_UDP_PAYLOAD: usize = 1200;
const QUIC_MAX_RECV_UDP_PAYLOAD: usize = 1350;
const APP_ERROR_AUTH_FAILED: u64 = 0x1001;
const GRACEFUL_CLOSE_TIMEOUT: Duration = Duration::from_millis(500);
const SIGNALING_CLOSE_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_EARLY_QUIC_PACKETS: usize = 16;
const UDP_RECV_BUFFER_CAPACITY: usize = 2048;
const UDP_MAX_MESSAGES_PER_READ: usize = 64;
const UDP_MAX_SEND_BURST: usize = 64;
const MAX_STREAM_WAKES_PER_BATCH: usize = 128;
const MAX_INCOMING_STREAM_QUEUE_CAP: usize = 4096;
const STREAM_WRITE_QUANTUM: usize = 32 * 1024;
const MAX_LOGGED_REMOTE_CANDIDATES: usize = 64;
const PACING_THRESHOLD: Duration = Duration::from_micros(50);
const SEND_BACKOFF_DELAY: Duration = Duration::from_micros(200);
const MAX_CONSECUTIVE_SEND_BACKOFFS: u8 = 8;

// Stable virtual 4-tuple presented to quiche so ICE candidate pair switches never
// disturb QUIC path validation state.
const VIRTUAL_SERVER_ADDR: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 10000);
const VIRTUAL_CLIENT_ADDR: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 20000);

const ICE_CRED_ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

/// Snapshot of QUIC transport and stream tracking statistics for a [`DataChannel`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChannelStats {
    /// Total QUIC packets sent.
    pub sent: usize,
    /// Total QUIC packets received.
    pub recv: usize,
    /// Total QUIC packets declared lost.
    pub lost: usize,
    /// Total QUIC packets retransmitted.
    pub retrans: usize,
    /// Total QUIC bytes sent on the wire.
    pub sent_bytes: u64,
    /// Total QUIC bytes received on the wire.
    pub recv_bytes: u64,
    /// Number of `DATA_BLOCKED` frames sent (connection flow-control limit hit).
    pub data_blocked_sent_count: u64,
    /// Number of `STREAM_DATA_BLOCKED` frames sent (stream flow-control limit hit).
    pub stream_data_blocked_sent_count: u64,
    /// Estimated smoothed path round-trip time.
    pub rtt: Duration,
    /// Number of streams currently tracked by the channel driver.
    pub tracked_streams: usize,
}

struct SharedMeta {
    remote_peer_id: Id,
    session_id: String,
    offerer: bool,
    tie_breaker: u64,
    config: DataChannelConfig,
    local_app_data: Option<Vec<u8>>,
    remote_app_data: Mutex<Option<Vec<u8>>>,
    negotiated_alpn: Mutex<String>,
    selected_pair: Mutex<Option<SelectedPair>>,
    terminal_error: Mutex<Option<ChannelError>>,
    max_datagram_size: AtomicI64,
    state_rx: watch::Receiver<ChannelState>,
    ready_rx: watch::Receiver<Option<Result<()>>>,
    signaling_close_rx: watch::Receiver<Option<Result<()>>>,
    wake_tx: mpsc::UnboundedSender<StreamWake>,
    unaccepted_bidi_streams: AtomicUsize,
    unaccepted_uni_streams: AtomicUsize,
    incoming_streams: AsyncMutex<mpsc::Receiver<DataStream>>,
    incoming_datagrams: AsyncMutex<mpsc::Receiver<Bytes>>,
}

/// End-to-end encrypted peer-to-peer QUIC-over-ICE data channel between two Boson peers.
///
/// `DataChannel` is a lightweight `Clone + Send + Sync` handle backed by a dedicated
/// single-owner Tokio driver task on the caller's runtime. All ICE, QUIC, UDP/TCP socket,
/// pacing, and timer state lives exclusively inside that driver task with zero mutexes
/// on the packet hot path.
#[derive(Clone)]
pub struct DataChannel {
    meta: Arc<SharedMeta>,
    cmd_tx: mpsc::UnboundedSender<ChannelCmd>,
}

impl fmt::Debug for DataChannel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DataChannel")
            .field("remote_peer_id", &self.meta.remote_peer_id)
            .field("session_id", &self.meta.session_id)
            .field("offerer", &self.meta.offerer)
            .field("state", &self.state())
            .finish()
    }
}

pub(crate) struct ChannelSpawnParams {
    pub(crate) device_identity: Arc<CryptoIdentity>,
    pub(crate) remote_peer_id: Id,
    pub(crate) session_id: String,
    pub(crate) offerer: bool,
    pub(crate) tie_breaker: u64,
    pub(crate) config: DataChannelConfig,
    pub(crate) local_app_data: Option<Vec<u8>>,
    pub(crate) initial_offer: Option<SignalMessage>,
    pub(crate) signaling: Arc<dyn SignalingChannel>,
    pub(crate) ice_server_provider: Arc<dyn IceServerProvider>,
    pub(crate) on_terminate: Option<Box<dyn FnOnce() + Send>>,
}

impl DataChannel {
    /// Spawns a new DataChannel driver task on the current Tokio runtime.
    pub(crate) fn spawn(params: ChannelSpawnParams) -> Result<Self> {
        if let Some(ref data) = params.local_app_data
            && data.len() > MAX_APP_DATA_BYTES
        {
            return Err(ChannelError::invalid_input(format!(
                "local_app_data length {} exceeds maximum of {MAX_APP_DATA_BYTES} bytes",
                data.len()
            )));
        }
        let local_certificate = ChannelCertificate::generate_with_identity(
            params.device_identity.signature_key().private_key(),
        )?;
        let local_ice_credentials = random_ice_credentials();

        let (state_tx, state_rx) = watch::channel(ChannelState::New);
        let (ready_tx, ready_rx) = watch::channel(None);
        let (sig_close_tx, sig_close_rx) = watch::channel(None);
        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
        let (wake_tx, wake_rx) = mpsc::unbounded_channel();
        let stream_queue_cap = params
            .config
            .max_bidi_streams()
            .saturating_add(params.config.max_uni_streams())
            .clamp(1, MAX_INCOMING_STREAM_QUEUE_CAP as u64) as usize;
        let dgram_queue_cap = params.config.datagram_queue_capacity().max(1);
        let (streams_tx, streams_rx) = mpsc::channel(stream_queue_cap);
        let (dgrams_tx, dgrams_rx) = mpsc::channel(dgram_queue_cap);

        let initial_alpn = params
            .initial_offer
            .as_ref()
            .and_then(|o| o.alpn())
            .unwrap_or_else(|| params.config.alpn())
            .to_owned();
        let initial_remote_app_data = params
            .initial_offer
            .as_ref()
            .and_then(|o| o.app_data().map(|b| b.to_vec()));

        let meta = Arc::new(SharedMeta {
            remote_peer_id: params.remote_peer_id,
            session_id: params.session_id.clone(),
            offerer: params.offerer,
            tie_breaker: params.tie_breaker,
            config: params.config.clone(),
            local_app_data: params.local_app_data.clone().filter(|b| !b.is_empty()),
            remote_app_data: Mutex::new(initial_remote_app_data),
            negotiated_alpn: Mutex::new(initial_alpn),
            selected_pair: Mutex::new(None),
            terminal_error: Mutex::new(None),
            max_datagram_size: AtomicI64::new(-1),
            state_rx,
            ready_rx,
            signaling_close_rx: sig_close_rx,
            wake_tx: wake_tx.clone(),
            unaccepted_bidi_streams: AtomicUsize::new(0),
            unaccepted_uni_streams: AtomicUsize::new(0),
            incoming_streams: AsyncMutex::new(streams_rx),
            incoming_datagrams: AsyncMutex::new(dgrams_rx),
        });

        let (sig_send_tx, sig_send_rx) = mpsc::unbounded_channel::<OutboundSignalJob>();
        let (sig_err_tx, sig_err_rx) = mpsc::unbounded_channel::<(SignalType, ChannelError)>();
        spawn_signaling_sender(
            params.signaling.clone(),
            params.remote_peer_id,
            sig_send_rx,
            sig_err_tx,
        );

        let driver = ChannelDriver::new(
            meta.clone(),
            params,
            local_certificate,
            local_ice_credentials,
            state_tx,
            ready_tx,
            sig_close_tx,
            wake_tx,
            streams_tx,
            dgrams_tx,
            sig_send_tx,
        );
        tokio::spawn(driver.run(cmd_rx, wake_rx, sig_err_rx));

        Ok(Self { meta, cmd_tx })
    }

    /// Returns the remote Boson peer ID.
    pub fn remote_peer_id(&self) -> Id {
        self.meta.remote_peer_id
    }

    /// Returns this channel's signaling session ID.
    pub fn session_id(&self) -> &str {
        &self.meta.session_id
    }

    /// Returns `true` if the local peer initiated the offer (ICE Controlling / QUIC Server).
    pub fn is_offerer(&self) -> bool {
        self.meta.offerer
    }

    /// Returns the channel configuration.
    pub fn config(&self) -> &DataChannelConfig {
        &self.meta.config
    }

    /// Returns the current lifecycle [`ChannelState`].
    pub fn state(&self) -> ChannelState {
        *self.meta.state_rx.borrow()
    }

    /// Returns `true` when the channel is in [`ChannelState::Connected`].
    pub fn is_connected(&self) -> bool {
        self.state() == ChannelState::Connected
    }

    /// Returns `true` when the channel has reached [`ChannelState::Closed`] or [`ChannelState::Failed`].
    pub fn is_closed(&self) -> bool {
        self.state().is_terminal()
    }

    /// Returns a [`watch::Receiver`] that observes every [`ChannelState`] transition.
    pub fn state_watch(&self) -> watch::Receiver<ChannelState> {
        self.meta.state_rx.clone()
    }

    /// Returns the negotiated QUIC ALPN protocol string.
    pub fn negotiated_alpn(&self) -> String {
        self.meta
            .negotiated_alpn
            .lock()
            .map(|g| g.clone())
            .unwrap_or_else(|_| self.meta.config.alpn().to_owned())
    }

    /// Returns the currently selected ICE candidate pair, if nominated.
    pub fn selected_pair(&self) -> Option<SelectedPair> {
        self.meta.selected_pair.lock().ok().and_then(|g| g.clone())
    }

    /// Returns optional opaque application data sent by the local peer in `OFFER`/`ANSWER`.
    pub fn local_app_data(&self) -> Option<&[u8]> {
        self.meta.local_app_data.as_deref()
    }

    /// Returns optional opaque application data received from the remote peer in `OFFER`/`ANSWER`.
    pub fn remote_app_data(&self) -> Option<Vec<u8>> {
        self.meta
            .remote_app_data
            .lock()
            .ok()
            .and_then(|g| g.clone())
    }

    /// Returns the maximum writable QUIC datagram payload length, or `None` if datagrams
    /// are disabled or the channel is not yet connected.
    pub fn max_datagram_size(&self) -> Option<usize> {
        let raw = self.meta.max_datagram_size.load(Ordering::Acquire);
        if raw >= 0 { Some(raw as usize) } else { None }
    }

    /// Waits until this channel reaches [`ChannelState::Connected`] or fails.
    pub async fn when_ready(&self) -> Result<()> {
        let mut rx = self.meta.ready_rx.clone();
        loop {
            if let Some(res) = rx.borrow_and_update().clone() {
                return res;
            }
            if rx.changed().await.is_err() {
                return Err(self
                    .terminal_error()
                    .unwrap_or_else(|| ChannelError::closed("DataChannel closed")));
            }
        }
    }

    /// Waits until this channel reaches a terminal state (`Closed` or `Failed`),
    /// returning `None` on graceful close or `Some(err)` on failure.
    pub async fn when_closed(&self) -> Option<ChannelError> {
        let mut rx = self.meta.state_rx.clone();
        loop {
            if rx.borrow_and_update().is_terminal() {
                return self.terminal_error();
            }
            if rx.changed().await.is_err() {
                return self.terminal_error();
            }
        }
    }

    /// Opens a new reliable bidirectional QUIC [`DataStream`].
    pub async fn open_stream(&self) -> Result<DataStream> {
        let (reply, rx) = oneshot::channel();
        self.cmd_tx
            .send(ChannelCmd::OpenBidiStream { reply })
            .map_err(|_| ChannelError::closed("DataChannel is closed"))?;
        rx.await
            .map_err(|_| ChannelError::closed("DataChannel is closed"))?
    }

    /// Opens a new reliable unidirectional write-only QUIC [`SendStream`].
    pub async fn open_uni_stream(&self) -> Result<SendStream> {
        let (reply, rx) = oneshot::channel();
        self.cmd_tx
            .send(ChannelCmd::OpenUniStream { reply })
            .map_err(|_| ChannelError::closed("DataChannel is closed"))?;
        rx.await
            .map_err(|_| ChannelError::closed("DataChannel is closed"))?
    }

    /// Accepts the next peer-initiated bidirectional or unidirectional [`DataStream`].
    /// Returns `None` once the channel terminates.
    pub async fn accept_stream(&self) -> Option<DataStream> {
        let mut rx = self.meta.incoming_streams.lock().await;
        let stream = rx.recv().await?;
        stream.mark_accepted();
        let counter = if stream.is_bidirectional() {
            &self.meta.unaccepted_bidi_streams
        } else {
            &self.meta.unaccepted_uni_streams
        };
        counter.fetch_sub(1, Ordering::AcqRel);
        let _ = self
            .meta
            .wake_tx
            .send(StreamWake::StreamAccepted(stream.id()));
        Some(stream)
    }

    /// Sends an unreliable low-latency QUIC DATAGRAM (RFC 9221).
    pub async fn send_datagram(&self, data: impl AsRef<[u8]>) -> Result<()> {
        let payload = Bytes::copy_from_slice(data.as_ref());
        let (reply, rx) = oneshot::channel();
        self.cmd_tx
            .send(ChannelCmd::SendDatagram { payload, reply })
            .map_err(|_| ChannelError::closed("DataChannel is closed"))?;
        rx.await
            .map_err(|_| ChannelError::closed("DataChannel is closed"))?
    }

    /// Receives the next incoming QUIC DATAGRAM. Returns `None` once the channel terminates.
    pub async fn recv_datagram(&self) -> Option<Bytes> {
        let mut rx = self.meta.incoming_datagrams.lock().await;
        rx.recv().await
    }

    /// Queries a live [`ChannelStats`] snapshot from the channel driver, returning `None`
    /// if the QUIC connection is not initialized or the channel has closed.
    pub async fn stats(&self) -> Option<ChannelStats> {
        let (reply, rx) = oneshot::channel();
        self.cmd_tx.send(ChannelCmd::Stats { reply }).ok()?;
        rx.await.ok().flatten()
    }

    /// Initiates a graceful close (flushing QUIC `CONNECTION_CLOSE`, signaling `CLOSE`,
    /// and TURN `Lifetime = 0` DELETE) and waits for teardown to complete.
    pub async fn close(&self, app_error_code: u64, reason: impl Into<String>) -> Result<()> {
        let (reply, rx) = oneshot::channel();
        let send_ok = self
            .cmd_tx
            .send(ChannelCmd::Close {
                app_error_code,
                reason: reason.into(),
                reply,
            })
            .is_ok();
        if send_ok {
            let _ = rx.await;
        }
        let _ = self.wait_signaling_close().await;
        Ok(())
    }

    /// Returns this channel's signaling glare tie-breaker.
    pub(crate) fn tie_breaker(&self) -> u64 {
        self.meta.tie_breaker
    }

    /// Initiates graceful close and awaits only the bounded signaling `CLOSE` settlement
    /// (used by [`crate::DataChannelManager`] to serialize peer slots on cancellation).
    pub(crate) async fn close_and_await_signaling(
        &self,
        app_error_code: u64,
        reason: impl Into<String>,
    ) -> Result<()> {
        let (reply, _rx) = oneshot::channel();
        let _ = self.cmd_tx.send(ChannelCmd::Close {
            app_error_code,
            reason: reason.into(),
            reply,
        });
        self.wait_signaling_close().await
    }

    /// Delivers an inbound signaling message for this channel's session.
    pub(crate) fn handle_signal(&self, message: SignalMessage) {
        let _ = self.cmd_tx.send(ChannelCmd::Signal(Box::new(message)));
    }

    /// Silently tears down this channel due to glare resolution, optionally retiring the
    /// local offer via signaling `CLOSE` when `retire_signal` is `true` (non-collapsible glare).
    pub(crate) fn yield_silently_for_glare(&self, retire_signal: bool) {
        let _ = self.cmd_tx.send(ChannelCmd::YieldForGlare {
            requeued: retire_signal,
        });
    }

    /// Waits for this channel's cancellation/teardown signaling `CLOSE` (if any) to settle,
    /// bounded by `min(connect_timeout, SIGNALING_CLOSE_TIMEOUT)`.
    pub(crate) async fn wait_signaling_close(&self) -> Result<()> {
        let mut rx = self.meta.signaling_close_rx.clone();
        loop {
            if let Some(res) = rx.borrow_and_update().clone() {
                return res;
            }
            if rx.changed().await.is_err() {
                return Ok(());
            }
        }
    }

    fn terminal_error(&self) -> Option<ChannelError> {
        self.meta.terminal_error.lock().ok().and_then(|g| g.clone())
    }
}

enum ChannelCmd {
    Signal(Box<SignalMessage>),
    OpenBidiStream {
        reply: oneshot::Sender<Result<DataStream>>,
    },
    OpenUniStream {
        reply: oneshot::Sender<Result<SendStream>>,
    },
    SendDatagram {
        payload: Bytes,
        reply: oneshot::Sender<Result<()>>,
    },
    Stats {
        reply: oneshot::Sender<Option<ChannelStats>>,
    },
    Close {
        app_error_code: u64,
        reason: String,
        reply: oneshot::Sender<()>,
    },
    YieldForGlare {
        requeued: bool,
    },
}

struct OutboundSignalJob {
    message: SignalMessage,
    done: Option<oneshot::Sender<Result<()>>>,
}

fn spawn_signaling_sender(
    signaling: Arc<dyn SignalingChannel>,
    remote_peer_id: Id,
    mut rx: mpsc::UnboundedReceiver<OutboundSignalJob>,
    sig_err_tx: mpsc::UnboundedSender<(SignalType, ChannelError)>,
) {
    tokio::spawn(async move {
        while let Some(job) = rx.recv().await {
            let signal_type = job.message.signal_type();
            let res = signaling.send(remote_peer_id, job.message).await;
            if let Err(ref err) = res {
                debug!(
                    peer = %remote_peer_id,
                    signal_type = ?signal_type,
                    error_code = %err.code(),
                    "Signaling send failed"
                );
                if job.done.is_none() && signal_type != SignalType::Close {
                    let _ = sig_err_tx.send((signal_type, err.clone()));
                }
            }
            if let Some(done) = job.done {
                let _ = done.send(res);
            }
        }
    });
}

struct TcpConnEntry {
    writer: mpsc::UnboundedSender<Bytes>,
    cancel: CancellationToken,
    task: JoinHandle<()>,
}

enum TcpEvent {
    Connected {
        from: SocketAddr,
        to: SocketAddr,
        local_addr: SocketAddr,
        stream: TcpStream,
    },
    ConnectFailed {
        from: SocketAddr,
        to: SocketAddr,
    },
    Data {
        local: SocketAddr,
        remote: SocketAddr,
        data: Bytes,
    },
    Closed {
        local: SocketAddr,
        remote: SocketAddr,
    },
}

struct ResolvedIceServer {
    server: IceServer,
    server_addr: SocketAddr,
    outbound_ip: Option<IpAddr>,
}

struct ChannelDriver {
    meta: Arc<SharedMeta>,
    remote_peer_id: Id,
    session_id: String,
    offerer: bool,
    tie_breaker: u64,
    config: DataChannelConfig,
    local_app_data: Option<Vec<u8>>,
    initial_offer: Option<SignalMessage>,
    ice_server_provider: Arc<dyn IceServerProvider>,
    on_terminate: Option<Box<dyn FnOnce() + Send>>,

    local_certificate: ChannelCertificate,
    local_ice_credentials: RiceCredentials,
    start_instant: Instant,

    state_tx: watch::Sender<ChannelState>,
    ready_tx: watch::Sender<Option<Result<()>>>,
    sig_close_tx: watch::Sender<Option<Result<()>>>,
    wake_tx: mpsc::UnboundedSender<StreamWake>,
    streams_tx: Option<mpsc::Sender<DataStream>>,
    dgrams_tx: Option<mpsc::Sender<Bytes>>,
    sig_send_tx: mpsc::UnboundedSender<OutboundSignalJob>,

    tcp_event_tx: mpsc::UnboundedSender<TcpEvent>,
    tcp_event_rx: mpsc::UnboundedReceiver<TcpEvent>,
    tcp_shutdown: CancellationToken,
    pending_tcp_connects: Vec<JoinHandle<()>>,
    aborted_tcp_tasks: Vec<JoinHandle<()>>,

    state: ChannelState,
    ice_agent: Option<Agent>,
    ice_stream_id: usize,
    ice_component_id: usize,
    ice_connected: bool,
    ice_pair_selected: bool,
    quic_started: bool,
    initial_signal_sent: bool,
    local_gathering_complete: bool,
    gathered_local_candidate_count: usize,
    buffered_local_candidates: Vec<SignalCandidate>,
    pending_trickle_batch: Vec<SignalCandidate>,
    pending_trickle_eoc: bool,

    remote_credentials_applied: bool,
    pending_remote_creds: Option<RiceCredentials>,
    pending_remote_candidates: Vec<SignalCandidate>,
    pending_remote_eoc: bool,
    remote_eoc_applied: bool,
    logged_remote_candidates: Option<HashSet<SignalCandidate>>,
    logged_remote_candidate_count: usize,
    remote_cert_fingerprint: Option<[u8; 32]>,
    negotiated_alpn: String,

    quic_config: Option<quiche::Config>,
    quic_conn: Option<quiche::Connection>,
    quic_established: bool,
    early_quic_packets: VecDeque<Vec<u8>>,

    next_local_bidi_stream_id: u64,
    next_local_uni_stream_id: u64,
    streams: HashMap<u64, Arc<Mutex<StreamShared>>>,
    streams_with_pending_writes: Vec<u64>,
    ready_write_streams: VecDeque<u64>,

    udp_sockets: Vec<(SocketAddr, Arc<UdpSocket>)>,
    udp_index_by_addr: HashMap<SocketAddr, usize>,
    cached_rx_udp_idx: usize,
    cached_tx_udp_idx: Option<(SocketAddr, usize)>,
    tcp_conns: HashMap<(SocketAddr, SocketAddr), TcpConnEntry>,

    dgram_scratch: Vec<u8>,
    rx_quic_buf: Vec<u8>,
    tx_buf: Vec<u8>,
    readable_ids_scratch: Vec<u64>,
    paced_buf: Vec<u8>,
    paced_len: usize,
    paced_at: Option<Instant>,
    tx_burst_yield: bool,
    consecutive_send_backoffs: u8,

    ice_deadline: Option<Instant>,
    quic_deadline: Option<Instant>,
    keepalive_deadline: Option<Instant>,
    connect_deadline: Option<Instant>,
    close_deadline: Option<Instant>,

    silent_yield: bool,
    ice_closing: bool,
    disposed: bool,
    terminal_notified: bool,
    signaling_close_sent: bool,
    terminal_cause: Option<ChannelError>,
    close_waiters: Vec<oneshot::Sender<()>>,
}

impl ChannelDriver {
    #[allow(clippy::too_many_arguments)]
    fn new(
        meta: Arc<SharedMeta>,
        params: ChannelSpawnParams,
        local_certificate: ChannelCertificate,
        local_ice_credentials: RiceCredentials,
        state_tx: watch::Sender<ChannelState>,
        ready_tx: watch::Sender<Option<Result<()>>>,
        sig_close_tx: watch::Sender<Option<Result<()>>>,
        wake_tx: mpsc::UnboundedSender<StreamWake>,
        streams_tx: mpsc::Sender<DataStream>,
        dgrams_tx: mpsc::Sender<Bytes>,
        sig_send_tx: mpsc::UnboundedSender<OutboundSignalJob>,
    ) -> Self {
        let (tcp_event_tx, tcp_event_rx) = mpsc::unbounded_channel();
        let negotiated_alpn = meta
            .negotiated_alpn
            .lock()
            .map(|g| g.clone())
            .unwrap_or_else(|_| params.config.alpn().to_owned());
        let (next_bidi, next_uni) = if params.offerer { (1, 3) } else { (0, 2) };
        let start_instant = Instant::now();
        let connect_deadline = Some(start_instant + params.config.connect_timeout());

        Self {
            meta,
            remote_peer_id: params.remote_peer_id,
            session_id: params.session_id,
            offerer: params.offerer,
            tie_breaker: params.tie_breaker,
            config: params.config,
            local_app_data: params.local_app_data.filter(|b| !b.is_empty()),
            initial_offer: params.initial_offer,
            ice_server_provider: params.ice_server_provider,
            on_terminate: params.on_terminate,
            local_certificate,
            local_ice_credentials,
            start_instant,
            state_tx,
            ready_tx,
            sig_close_tx,
            wake_tx,
            streams_tx: Some(streams_tx),
            dgrams_tx: Some(dgrams_tx),
            sig_send_tx,
            tcp_event_tx,
            tcp_event_rx,
            tcp_shutdown: CancellationToken::new(),
            pending_tcp_connects: Vec::new(),
            aborted_tcp_tasks: Vec::new(),
            state: ChannelState::New,
            ice_agent: None,
            ice_stream_id: 0,
            ice_component_id: 0,
            ice_connected: false,
            ice_pair_selected: false,
            quic_started: false,
            initial_signal_sent: false,
            local_gathering_complete: false,
            gathered_local_candidate_count: 0,
            buffered_local_candidates: Vec::new(),
            pending_trickle_batch: Vec::new(),
            pending_trickle_eoc: false,
            remote_credentials_applied: false,
            pending_remote_creds: None,
            pending_remote_candidates: Vec::new(),
            pending_remote_eoc: false,
            remote_eoc_applied: false,
            logged_remote_candidates: None,
            logged_remote_candidate_count: 0,
            remote_cert_fingerprint: None,
            negotiated_alpn,
            quic_config: None,
            quic_conn: None,
            quic_established: false,
            early_quic_packets: VecDeque::new(),
            next_local_bidi_stream_id: next_bidi,
            next_local_uni_stream_id: next_uni,
            streams: HashMap::new(),
            streams_with_pending_writes: Vec::new(),
            ready_write_streams: VecDeque::new(),
            udp_sockets: Vec::new(),
            udp_index_by_addr: HashMap::new(),
            cached_rx_udp_idx: 0,
            cached_tx_udp_idx: None,
            tcp_conns: HashMap::new(),
            dgram_scratch: vec![0u8; UDP_RECV_BUFFER_CAPACITY],
            rx_quic_buf: vec![0u8; UDP_RECV_BUFFER_CAPACITY],
            tx_buf: vec![0u8; UDP_RECV_BUFFER_CAPACITY],
            readable_ids_scratch: Vec::new(),
            paced_buf: vec![0u8; UDP_RECV_BUFFER_CAPACITY],
            paced_len: 0,
            paced_at: None,
            tx_burst_yield: false,
            consecutive_send_backoffs: 0,
            ice_deadline: None,
            quic_deadline: None,
            keepalive_deadline: None,
            connect_deadline,
            close_deadline: None,
            silent_yield: false,
            ice_closing: false,
            disposed: false,
            terminal_notified: false,
            signaling_close_sent: false,
            terminal_cause: None,
            close_waiters: Vec::new(),
        }
    }

    async fn run(
        mut self,
        cmd_rx: mpsc::UnboundedReceiver<ChannelCmd>,
        wake_rx: mpsc::UnboundedReceiver<StreamWake>,
        sig_err_rx: mpsc::UnboundedReceiver<(SignalType, ChannelError)>,
    ) {
        self.run_inner(cmd_rx, wake_rx, sig_err_rx).await;
        self.finalize_disposal();
        self.complete_teardown().await;
    }

    async fn run_inner(
        &mut self,
        mut cmd_rx: mpsc::UnboundedReceiver<ChannelCmd>,
        mut wake_rx: mpsc::UnboundedReceiver<StreamWake>,
        mut sig_err_rx: mpsc::UnboundedReceiver<(SignalType, ChannelError)>,
    ) {
        self.transition_to(ChannelState::Signaling);

        // If answerer, ingest the initial offer metadata/candidates immediately.
        if let Some(offer) = self.initial_offer.take()
            && let Err(err) = self.ingest_initial_offer(&offer)
        {
            self.fail_channel(err);
            return;
        }

        // Startup: fetch ICE servers and resolve hosts while remaining responsive to commands and timeouts.
        let mut startup_signals: Vec<SignalMessage> = Vec::new();
        let servers = match self
            .fetch_ice_servers_responsive(&mut cmd_rx, &mut startup_signals)
            .await
        {
            Some(Ok(servers)) => servers,
            Some(Err(err)) => {
                self.fail_channel(err);
                return;
            }
            None => {
                // Closed, yielded, or timed out during startup.
                self.finalize_disposal();
                return;
            }
        };

        if enabled!(Level::DEBUG) {
            let formatted: Vec<String> = servers.iter().map(ToString::to_string).collect();
            debug!(
                peer = %self.remote_peer_id,
                ice_servers = ?formatted,
                "Resolved ICE server list"
            );
        }

        let Some((host_ips, resolved_servers)) = self
            .discover_and_resolve_responsive(servers, &mut cmd_rx, &mut startup_signals)
            .await
        else {
            self.finalize_disposal();
            return;
        };

        if let Err(err) = self.bind_sockets_and_start_ice(host_ips, resolved_servers) {
            self.fail_channel(err);
            return;
        }

        for sig in startup_signals {
            self.handle_signal_message(sig);
            if self.disposed {
                return;
            }
        }

        // Steady-state single-owner event loop.
        let far_future = Instant::now() + Duration::from_secs(3600 * 24);
        let ice_sleep = sleep_until(far_future);
        let quic_sleep = sleep_until(far_future);
        let pacing_sleep = sleep_until(far_future);
        let keepalive_sleep = sleep_until(far_future);
        let deadline_sleep = sleep_until(far_future);
        tokio::pin!(
            ice_sleep,
            quic_sleep,
            pacing_sleep,
            keepalive_sleep,
            deadline_sleep
        );

        let mut first_udp_buf = vec![0u8; UDP_RECV_BUFFER_CAPACITY];

        while !self.disposed {
            let ice_armed = reset_timer(ice_sleep.as_mut(), self.ice_deadline);
            let quic_armed = reset_timer(quic_sleep.as_mut(), self.quic_deadline);
            let pacing_armed = reset_timer(pacing_sleep.as_mut(), self.paced_at);
            let keepalive_armed = reset_timer(keepalive_sleep.as_mut(), self.keepalive_deadline);
            let active_deadline = self.close_deadline.or(self.connect_deadline);
            let deadline_armed = reset_timer(deadline_sleep.as_mut(), active_deadline);

            tokio::select! {
                biased;

                cmd = cmd_rx.recv() => {
                    match cmd {
                        Some(c) => {
                            self.handle_command(c);
                            while !self.disposed {
                                match cmd_rx.try_recv() {
                                    Ok(next) => self.handle_command(next),
                                    Err(_) => break,
                                }
                            }
                        }
                        None => {
                            // All external DataChannel handles dropped.
                            self.initiate_graceful_close(0, "handle dropped", None, true);
                        }
                    }
                }

                _ = &mut deadline_sleep, if deadline_armed => {
                    if self.close_deadline.is_some() {
                        self.close_deadline = None;
                        self.finalize_disposal();
                    } else if self.connect_deadline.is_some() {
                        self.connect_deadline = None;
                        self.fail_channel(ChannelError::timeout(format!(
                            "DataChannel connect timed out after {} ms",
                            self.config.connect_timeout().as_millis()
                        )));
                    }
                }

                Some((signal_type, err)) = sig_err_rx.recv() => {
                    if !self.disposed
                        && !self.state.is_terminal()
                        && self.state != ChannelState::Closing
                    {
                        self.fail_channel(ChannelError::with_source(
                            ErrorCode::SignalingError,
                            format!(
                                "Signaling send failed ({signal_type:?}): {}",
                                err.message()
                            ),
                            err,
                        ));
                    }
                }

                udp_res = recv_any_udp(&self.udp_sockets, self.cached_rx_udp_idx, &mut first_udp_buf), if !self.udp_sockets.is_empty() => {
                    if let Some((sock_idx, res)) = udp_res {
                        self.handle_udp_burst(sock_idx, res, &mut first_udp_buf, &mut wake_rx);
                    }
                }

                tcp_ev = self.tcp_event_rx.recv() => {
                    if let Some(ev) = tcp_ev {
                        self.handle_tcp_event(ev, &mut wake_rx);
                    }
                }

                _ = &mut quic_sleep, if quic_armed => {
                    self.quic_deadline = None;
                    self.on_quic_timeout();
                }

                _ = &mut ice_sleep, if ice_armed => {
                    self.ice_deadline = None;
                    self.drive_ice();
                }

                _ = &mut keepalive_sleep, if keepalive_armed => {
                    self.on_keepalive_timer();
                }

                _ = &mut pacing_sleep, if pacing_armed => {
                    self.drive_quic_send_and_check();
                    if !self.tx_burst_yield
                        && self.paced_at.is_none()
                        && self.quic_established
                        && !self.streams_with_pending_writes.is_empty()
                    {
                        self.flush_all_pending_writes();
                        self.drive_quic_send_and_check();
                    }
                }

                _ = std::future::ready(()), if self.tx_burst_yield => {
                    self.drive_quic_send_and_check();
                    if !self.tx_burst_yield
                        && self.paced_at.is_none()
                        && self.quic_established
                        && !self.streams_with_pending_writes.is_empty()
                    {
                        self.flush_all_pending_writes();
                        self.drive_quic_send_and_check();
                    }
                }

                wake = wake_rx.recv() => {
                    if let Some(w) = wake {
                        self.handle_stream_wake(w);
                        let mut drained = 1usize;
                        while drained < MAX_STREAM_WAKES_PER_BATCH && !self.disposed {
                            match wake_rx.try_recv() {
                                Ok(next) => {
                                    self.handle_stream_wake(next);
                                    drained += 1;
                                }
                                Err(_) => break,
                            }
                        }
                        self.pump_after_stream_wakes();
                    }
                }
            }
        }
    }

    async fn fetch_ice_servers_responsive(
        &mut self,
        cmd_rx: &mut mpsc::UnboundedReceiver<ChannelCmd>,
        startup_signals: &mut Vec<SignalMessage>,
    ) -> Option<Result<Vec<IceServer>>> {
        let provider = Arc::clone(&self.ice_server_provider);
        let fetch_fut = provider.get_ice_servers();
        tokio::pin!(fetch_fut);
        let deadline = self
            .connect_deadline
            .unwrap_or_else(|| Instant::now() + self.config.connect_timeout());
        let timeout_sleep = sleep_until(deadline);
        tokio::pin!(timeout_sleep);

        loop {
            tokio::select! {
                res = &mut fetch_fut => return Some(res),
                _ = &mut timeout_sleep => {
                    self.connect_deadline = None;
                    return Some(Err(ChannelError::timeout(format!(
                        "DataChannel connect timed out awaiting ICE servers after {} ms",
                        self.config.connect_timeout().as_millis()
                    ))));
                }
                cmd = cmd_rx.recv() => {
                    if self.handle_startup_command(cmd, startup_signals) {
                        return None;
                    }
                }
            }
        }
    }

    async fn discover_and_resolve_responsive(
        &mut self,
        servers: Vec<IceServer>,
        cmd_rx: &mut mpsc::UnboundedReceiver<ChannelCmd>,
        startup_signals: &mut Vec<SignalMessage>,
    ) -> Option<(Vec<IpAddr>, Vec<ResolvedIceServer>)> {
        let cfg = self.config.clone();
        let resolve_fut = async move {
            let host_ips = if cfg.enable_host_candidates() {
                tokio::task::spawn_blocking(move || select_local_bind_addresses(&cfg))
                    .await
                    .unwrap_or_default()
            } else {
                Vec::new()
            };

            let mut resolved = Vec::with_capacity(servers.len());
            for server in servers {
                let lookup_target = (server.host(), server.port());
                match tokio::net::lookup_host(lookup_target).await {
                    Ok(addrs) => {
                        let mut seen = HashSet::new();
                        for addr in addrs {
                            if !seen.insert(addr) {
                                continue;
                            }
                            let outbound_ip = if server.is_turn() {
                                select_outbound_local_ip(addr, &host_ips)
                            } else {
                                None
                            };
                            resolved.push(ResolvedIceServer {
                                server: server.clone(),
                                server_addr: addr,
                                outbound_ip,
                            });
                        }
                    }
                    Err(e) => {
                        warn!(
                            host = %server.host(),
                            error = %e,
                            "Failed to resolve ICE server host"
                        );
                    }
                }
            }
            (host_ips, resolved)
        };
        tokio::pin!(resolve_fut);

        let deadline = self
            .connect_deadline
            .unwrap_or_else(|| Instant::now() + self.config.connect_timeout());
        let timeout_sleep = sleep_until(deadline);
        tokio::pin!(timeout_sleep);

        loop {
            tokio::select! {
                out = &mut resolve_fut => return Some(out),
                _ = &mut timeout_sleep => {
                    self.connect_deadline = None;
                    self.fail_channel(ChannelError::timeout(format!(
                        "DataChannel connect timed out resolving ICE servers after {} ms",
                        self.config.connect_timeout().as_millis()
                    )));
                    return None;
                }
                cmd = cmd_rx.recv() => {
                    if self.handle_startup_command(cmd, startup_signals) {
                        return None;
                    }
                }
            }
        }
    }

    /// Handles commands arriving while startup async steps are in progress.
    /// Returns `true` if startup should abort immediately.
    fn handle_startup_command(
        &mut self,
        cmd: Option<ChannelCmd>,
        startup_signals: &mut Vec<SignalMessage>,
    ) -> bool {
        match cmd {
            Some(ChannelCmd::Signal(msg)) => {
                if msg.signal_type() == SignalType::Close {
                    self.handle_remote_close(&msg);
                    return true;
                }
                startup_signals.push(*msg);
                false
            }
            Some(ChannelCmd::Close {
                app_error_code,
                reason,
                reply,
            }) => {
                self.close_waiters.push(reply);
                self.initiate_graceful_close(app_error_code, &reason, None, true);
                true
            }
            Some(ChannelCmd::YieldForGlare { requeued }) => {
                self.handle_yield_for_glare(requeued);
                true
            }
            Some(ChannelCmd::OpenBidiStream { reply }) => {
                let _ = reply.send(Err(ChannelError::new(
                    ErrorCode::QuicError,
                    "DataChannel is not connected yet",
                )));
                false
            }
            Some(ChannelCmd::OpenUniStream { reply }) => {
                let _ = reply.send(Err(ChannelError::new(
                    ErrorCode::QuicError,
                    "DataChannel is not connected yet",
                )));
                false
            }
            Some(ChannelCmd::SendDatagram { reply, .. }) => {
                let _ = reply.send(Err(ChannelError::new(
                    ErrorCode::QuicError,
                    "DataChannel is not connected yet",
                )));
                false
            }
            Some(ChannelCmd::Stats { reply }) => {
                let _ = reply.send(None);
                false
            }
            None => {
                self.initiate_graceful_close(0, "handle dropped", None, true);
                true
            }
        }
    }

    fn ingest_initial_offer(&mut self, offer: &SignalMessage) -> Result<()> {
        let ufrag = offer
            .ice_ufrag()
            .ok_or_else(|| ChannelError::signaling("OFFER missing ice_ufrag"))?;
        let password = offer
            .ice_password()
            .ok_or_else(|| ChannelError::signaling("OFFER missing ice_password"))?;
        let fp = offer
            .cert_fingerprint()
            .ok_or_else(|| ChannelError::signaling("OFFER missing cert_fingerprint"))?;

        self.remote_cert_fingerprint = Some(fp);
        self.pending_remote_creds =
            Some(RiceCredentials::new(ufrag.to_owned(), password.to_owned()));
        if let Some(alpn) = offer.alpn() {
            if alpn != self.config.alpn() {
                return Err(ChannelError::signaling(format!(
                    "Incompatible remote ALPN '{}' (expected '{}')",
                    alpn,
                    self.config.alpn()
                )));
            }
            self.negotiated_alpn = alpn.to_owned();
            if let Ok(mut g) = self.meta.negotiated_alpn.lock() {
                *g = self.negotiated_alpn.clone();
            }
        }
        if let Some(app_data) = offer.app_data()
            && let Ok(mut g) = self.meta.remote_app_data.lock()
        {
            *g = Some(app_data.to_vec());
        }
        self.pending_remote_candidates
            .extend(offer.candidates().iter().cloned());
        self.pending_remote_eoc |= offer.end_of_candidates();

        self.quic_config = Some(self.build_quic_config(fp, &self.negotiated_alpn)?);
        Ok(())
    }

    fn bind_sockets_and_start_ice(
        &mut self,
        host_ips: Vec<IpAddr>,
        resolved_servers: Vec<ResolvedIceServer>,
    ) -> Result<()> {
        let mut local_sockets: Vec<(RiceTransportType, SocketAddr)> = Vec::new();
        for ip in &host_ips {
            match bind_udp_socket(*ip) {
                Ok((local_addr, sock)) => {
                    self.register_udp_socket(local_addr, sock);
                    local_sockets.push((RiceTransportType::Udp, local_addr));
                }
                Err(e) => {
                    warn!(ip = %ip, error = %e, "Skipping host UDP bind");
                }
            }
        }

        let mut stun_servers: Vec<(RiceTransportType, SocketAddr)> = Vec::new();
        let mut turn_configs: Vec<(SocketAddr, TurnConfig)> = Vec::new();

        for rs in resolved_servers {
            if !rs.server.is_turn() {
                stun_servers.push((rs.server.transport().to_rice(), rs.server_addr));
                continue;
            }
            let (Some(user), Some(pass)) = (rs.server.username(), rs.server.password()) else {
                continue;
            };
            let Some(outbound_ip) = rs.outbound_ip else {
                debug!(
                    server = %rs.server_addr,
                    peer = %self.remote_peer_id,
                    "Skipping TURN server: no usable outbound local IP"
                );
                continue;
            };
            let fam = if rs.server_addr.is_ipv6() {
                AddressFamily::IPV6
            } else {
                AddressFamily::IPV4
            };
            let creds = TurnCredentials::new(user, pass);
            match rs.server.transport() {
                IceTransport::Udp => match bind_udp_socket(outbound_ip) {
                    Ok((turn_local, sock)) => {
                        self.register_udp_socket(turn_local, sock);
                        let mut turn_cfg =
                            TurnConfig::new(RiceTransportType::Udp, rs.server_addr, creds);
                        turn_cfg.set_allocation_transport(RiceTransportType::Udp);
                        turn_cfg.set_address_family(fam);
                        turn_configs.push((turn_local, turn_cfg));
                    }
                    Err(e) => {
                        warn!(
                            ip = %outbound_ip,
                            server = %rs.server_addr,
                            error = %e,
                            "Skipping TURN-UDP bind"
                        );
                    }
                },
                IceTransport::Tcp => {
                    let local_hint = SocketAddr::new(outbound_ip, 0);
                    let mut turn_cfg =
                        TurnConfig::new(RiceTransportType::Tcp, rs.server_addr, creds);
                    turn_cfg.set_allocation_transport(RiceTransportType::Udp);
                    turn_cfg.set_address_family(fam);
                    turn_configs.push((local_hint, turn_cfg));
                }
            }
        }

        if local_sockets.is_empty() && turn_configs.is_empty() {
            return Err(ChannelError::new(
                ErrorCode::IceFailed,
                "No host UDP sockets or TURN servers available for ICE gathering",
            ));
        }

        let mut agent = Agent::builder()
            .controlling(self.offerer)
            .trickle_ice(self.config.trickle_ice())
            .build();
        let stream_id = agent.add_stream();
        let component_id = agent
            .mut_stream(stream_id)
            .ok_or_else(|| ChannelError::new(ErrorCode::IceFailed, "Missing ICE stream"))?
            .add_component()
            .map_err(|e| {
                ChannelError::new(
                    ErrorCode::IceFailed,
                    format!("Failed to add ICE component: {e}"),
                )
            })?;
        agent
            .mut_stream(stream_id)
            .expect("stream exists")
            .set_local_credentials(self.local_ice_credentials.clone());

        self.ice_agent = Some(agent);
        self.ice_stream_id = stream_id;
        self.ice_component_id = component_id;

        if let Some(remote_creds) = self.pending_remote_creds.take() {
            self.apply_remote_ice_state(remote_creds);
        }

        debug!(
            peer = %self.remote_peer_id,
            role = if self.offerer { "controlling" } else { "controlled" },
            trickle = self.config.trickle_ice(),
            local_sockets = local_sockets.len(),
            stun = stun_servers.len(),
            turn = turn_configs.len(),
            "Starting ICE gathering"
        );

        let turn_refs: Vec<(SocketAddr, &TurnConfig)> =
            turn_configs.iter().map(|(a, c)| (*a, c)).collect();
        self.ice_agent
            .as_mut()
            .expect("agent initialized")
            .mut_stream(stream_id)
            .expect("stream exists")
            .mut_component(component_id)
            .expect("component exists")
            .gather_candidates(&local_sockets, &stun_servers, &turn_refs)
            .map_err(|e| {
                ChannelError::new(
                    ErrorCode::IceFailed,
                    format!("ICE candidate gathering failed: {e}"),
                )
            })?;

        self.drive_ice();

        if self.config.trickle_ice()
            && !self.initial_signal_sent
            && !self.disposed
            && !self.state.is_terminal()
            && self.state != ChannelState::Closing
        {
            self.send_initial_signal();
        }
        if !self.offerer && self.state == ChannelState::Signaling {
            self.transition_to(ChannelState::IceConnecting);
        }

        Ok(())
    }

    fn register_udp_socket(&mut self, local_addr: SocketAddr, sock: Arc<UdpSocket>) {
        let idx = self.udp_sockets.len();
        self.udp_sockets.push((local_addr, sock));
        self.udp_index_by_addr.insert(local_addr, idx);
    }

    fn apply_remote_ice_state(&mut self, remote_creds: RiceCredentials) {
        let Some(agent) = self.ice_agent.as_mut() else {
            self.pending_remote_creds = Some(remote_creds);
            return;
        };
        if let Some(mut stream) = agent.mut_stream(self.ice_stream_id) {
            stream.set_remote_credentials(remote_creds);
        }
        self.remote_credentials_applied = true;

        let pending = std::mem::take(&mut self.pending_remote_candidates);
        for cand in pending {
            self.add_remote_candidate(cand);
        }
        if self.pending_remote_eoc {
            self.pending_remote_eoc = false;
            self.mark_remote_end_of_candidates();
        }
    }

    fn add_remote_candidate(&mut self, sc: SignalCandidate) {
        if !self.remote_credentials_applied {
            if !self.pending_remote_candidates.contains(&sc) {
                self.pending_remote_candidates.push(sc);
            }
            return;
        }
        let Some(agent) = self.ice_agent.as_mut() else {
            return;
        };
        if let Some(mut stream) = agent.mut_stream(self.ice_stream_id) {
            stream.add_remote_candidate(sc.to_rice());
        }
        // Bounded, lazy DEBUG-only remote candidate dedup logging (ignored post-EOC).
        if enabled!(Level::DEBUG) && !self.remote_eoc_applied {
            let set = self
                .logged_remote_candidates
                .get_or_insert_with(HashSet::new);
            if set.len() < MAX_LOGGED_REMOTE_CANDIDATES && set.insert(sc.clone()) {
                self.logged_remote_candidate_count += 1;
                debug!(
                    peer = %self.remote_peer_id,
                    candidate = %sc,
                    "Applied remote ICE candidate"
                );
            }
        }
    }

    fn mark_remote_end_of_candidates(&mut self) {
        if !self.remote_credentials_applied {
            self.pending_remote_eoc = true;
            return;
        }
        if self.remote_eoc_applied {
            return;
        }
        self.remote_eoc_applied = true;
        self.logged_remote_candidates = None;
        if let Some(agent) = self.ice_agent.as_mut()
            && let Some(mut stream) = agent.mut_stream(self.ice_stream_id)
        {
            stream.end_of_remote_candidates();
        }
        debug!(
            peer = %self.remote_peer_id,
            count = self.logged_remote_candidate_count,
            "Remote end-of-candidates reached"
        );
    }

    fn ice_now(&self) -> IceInstant {
        let nanos = self
            .start_instant
            .elapsed()
            .as_nanos()
            .min(i64::MAX as u128) as i64;
        IceInstant::from_nanos(nanos)
    }

    fn drive_ice(&mut self) {
        if self.disposed {
            return;
        }
        let mut next_wait: Option<Instant> = None;

        loop {
            if self.disposed || self.ice_agent.is_none() {
                break;
            }
            let now = self.ice_now();
            let poll = self.ice_agent.as_mut().expect("checked some").poll(now);
            match poll {
                AgentPoll::WaitUntil(inst) => {
                    let target_nanos = inst.as_nanos();
                    let now_nanos = now.as_nanos();
                    let delta = target_nanos.saturating_sub(now_nanos).max(0) as u64;
                    // Cap timer delta to 60 s to avoid Instant overflow on far-future deadlines.
                    let wait_dur = Duration::from_nanos(delta).min(Duration::from_secs(60));
                    next_wait = Some(Instant::now() + wait_dur);
                    break;
                }
                AgentPoll::Closed => {
                    self.drain_ice_transmits();
                    debug!(peer = %self.remote_peer_id, "ICE agent closed");
                    if self.ice_closing {
                        self.finalize_disposal();
                    }
                    return;
                }
                AgentPoll::AllocateSocket(sock) => {
                    if sock.transport == RiceTransportType::Tcp {
                        self.spawn_turn_tcp_connect(sock.from, sock.to);
                    } else {
                        // UDP sockets were pre-bound during startup; notify immediately if unknown.
                        if let Some(agent) = self.ice_agent.as_mut()
                            && let Some(mut stream) = agent.mut_stream(sock.stream_id)
                        {
                            let res = if self.udp_index_by_addr.contains_key(&sock.from) {
                                Ok(sock.from)
                            } else {
                                Err(StunError::ResourceNotFound)
                            };
                            stream.allocated_socket(
                                sock.component_id,
                                sock.transport,
                                sock.from,
                                sock.to,
                                res,
                                now,
                            );
                        }
                    }
                }
                AgentPoll::RemoveSocket(sock) => {
                    if sock.transport == RiceTransportType::Tcp
                        && let Some(entry) = self.tcp_conns.remove(&(sock.from, sock.to))
                    {
                        self.abort_tcp_entry(entry);
                    }
                }
                AgentPoll::GatheredCandidate(gc) => {
                    let cand_clone = gc.gathered.candidate.clone();
                    if let Some(agent) = self.ice_agent.as_mut()
                        && let Some(mut stream) = agent.mut_stream(gc.stream_id)
                    {
                        stream.add_local_gathered_candidate(gc.gathered);
                    }
                    self.on_local_candidate_gathered(&cand_clone);
                }
                AgentPoll::GatheringComplete(done) => {
                    if let Some(agent) = self.ice_agent.as_mut()
                        && let Some(mut stream) = agent.mut_stream(done.stream_id)
                    {
                        stream.end_of_local_candidates();
                    }
                    self.on_local_gathering_complete();
                }
                AgentPoll::ComponentStateChange(chg) => {
                    self.on_ice_component_state_changed(chg.state);
                }
                AgentPoll::SelectedPair(sp) => {
                    let pair = sp.selected.candidate_pair().clone();
                    if let Some(agent) = self.ice_agent.as_mut()
                        && let Some(mut stream) = agent.mut_stream(sp.stream_id)
                        && let Some(mut comp) = stream.mut_component(sp.component_id)
                    {
                        let _ = comp.set_selected_pair(pair.clone());
                    }
                    self.ice_pair_selected = true;
                    self.on_ice_selected_pair(&pair.local, &pair.remote);
                }
            }
        }

        self.ice_deadline = next_wait;
        self.drain_ice_transmits();
        self.flush_trickle_candidates();

        if self.ice_connected
            && self.ice_pair_selected
            && !self.quic_started
            && !self.disposed
            && self.state != ChannelState::Closing
            && !self.state.is_terminal()
        {
            self.quic_started = true;
            self.on_ice_connected();
        }
    }

    fn drain_ice_transmits(&mut self) {
        loop {
            if self.disposed {
                break;
            }
            let now = self.ice_now();
            let tx = self
                .ice_agent
                .as_mut()
                .and_then(|agent| agent.poll_transmit(now));
            let Some(tx) = tx else {
                break;
            };
            self.send_wire_packet(
                tx.transmit.transport,
                tx.transmit.from,
                tx.transmit.to,
                tx.transmit.data.as_ref(),
            );
        }
    }

    fn send_wire_packet(
        &mut self,
        transport: RiceTransportType,
        from: SocketAddr,
        to: SocketAddr,
        data: &[u8],
    ) -> SendWireResult {
        send_wire_packet_fields(
            &self.udp_sockets,
            &self.udp_index_by_addr,
            &mut self.cached_tx_udp_idx,
            &self.tcp_conns,
            transport,
            from,
            to,
            data,
        )
    }

    fn spawn_turn_tcp_connect(&mut self, from: SocketAddr, to: SocketAddr) {
        self.pending_tcp_connects.retain(|h| !h.is_finished());
        let tx = self.tcp_event_tx.clone();
        let cancel = self.tcp_shutdown.clone();
        let handle = tokio::spawn(async move {
            let sock_res = if to.is_ipv6() {
                TcpSocket::new_v6()
            } else {
                TcpSocket::new_v4()
            };
            let Ok(sock) = sock_res else {
                let _ = tx.send(TcpEvent::ConnectFailed { from, to });
                return;
            };
            if from.ip() != IpAddr::V4(Ipv4Addr::UNSPECIFIED)
                && sock.bind(SocketAddr::new(from.ip(), 0)).is_err()
            {
                let _ = tx.send(TcpEvent::ConnectFailed { from, to });
                return;
            }
            let connect_res = tokio::select! {
                biased;
                _ = cancel.cancelled() => return,
                res = tokio::time::timeout(Duration::from_secs(10), sock.connect(to)) => res,
            };
            match connect_res {
                Ok(Ok(stream)) => {
                    if cancel.is_cancelled() {
                        return;
                    }
                    let _ = stream.set_nodelay(true);
                    match stream.local_addr() {
                        Ok(local_addr) => {
                            let _ = tx.send(TcpEvent::Connected {
                                from,
                                to,
                                local_addr,
                                stream,
                            });
                        }
                        Err(_) => {
                            let _ = tx.send(TcpEvent::ConnectFailed { from, to });
                        }
                    }
                }
                _ => {
                    let _ = tx.send(TcpEvent::ConnectFailed { from, to });
                }
            }
        });
        self.pending_tcp_connects.push(handle);
    }

    fn handle_tcp_event(
        &mut self,
        ev: TcpEvent,
        wake_rx: &mut mpsc::UnboundedReceiver<StreamWake>,
    ) {
        if self.disposed {
            return;
        }
        match ev {
            TcpEvent::Connected {
                from,
                to,
                local_addr,
                mut stream,
            } => {
                debug!(
                    peer = %self.remote_peer_id,
                    local = %local_addr,
                    remote = %to,
                    "Connected TURN-TCP socket"
                );
                let (wtx, mut wrx) = mpsc::unbounded_channel::<Bytes>();
                let conn_cancel = self.tcp_shutdown.child_token();
                let task_cancel = conn_cancel.clone();
                let ev_tx = self.tcp_event_tx.clone();
                let task = tokio::spawn(async move {
                    let (mut rd, mut wr) = stream.split();
                    let writer_fut = async {
                        while let Some(chunk) = wrx.recv().await {
                            if wr.write_all(&chunk).await.is_err() {
                                return Err(());
                            }
                        }
                        let _ = wr.shutdown().await;
                        Ok(())
                    };
                    let reader_fut = async {
                        let mut buf = vec![0u8; 4096];
                        loop {
                            match rd.read(&mut buf).await {
                                Ok(0) | Err(_) => return,
                                Ok(n) => {
                                    if ev_tx
                                        .send(TcpEvent::Data {
                                            local: local_addr,
                                            remote: to,
                                            data: Bytes::copy_from_slice(&buf[..n]),
                                        })
                                        .is_err()
                                    {
                                        return;
                                    }
                                }
                            }
                        }
                    };
                    tokio::pin!(writer_fut);
                    tokio::pin!(reader_fut);
                    let mut writer_done = false;
                    let mut cancelled = false;
                    loop {
                        tokio::select! {
                            biased;
                            _ = task_cancel.cancelled() => {
                                cancelled = true;
                                break;
                            }
                            _ = &mut reader_fut => break,
                            res = &mut writer_fut, if !writer_done => {
                                writer_done = true;
                                if res.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                    if !cancelled {
                        let _ = ev_tx.send(TcpEvent::Closed {
                            local: local_addr,
                            remote: to,
                        });
                    }
                });
                if let Some(prev) = self.tcp_conns.insert(
                    (local_addr, to),
                    TcpConnEntry {
                        writer: wtx,
                        cancel: conn_cancel,
                        task,
                    },
                ) {
                    self.abort_tcp_entry(prev);
                }

                let now = self.ice_now();
                if let Some(agent) = self.ice_agent.as_mut()
                    && let Some(mut stream) = agent.mut_stream(self.ice_stream_id)
                {
                    stream.allocated_socket(
                        self.ice_component_id,
                        RiceTransportType::Tcp,
                        from,
                        to,
                        Ok(local_addr),
                        now,
                    );
                }
                self.drive_ice();
            }
            TcpEvent::ConnectFailed { from, to } => {
                debug!(
                    peer = %self.remote_peer_id,
                    remote = %to,
                    "TURN-TCP socket connect failed"
                );
                let now = self.ice_now();
                if let Some(agent) = self.ice_agent.as_mut()
                    && let Some(mut stream) = agent.mut_stream(self.ice_stream_id)
                {
                    stream.allocated_socket(
                        self.ice_component_id,
                        RiceTransportType::Tcp,
                        from,
                        to,
                        Err(StunError::ResourceNotFound),
                        now,
                    );
                }
                self.drive_ice();
            }
            TcpEvent::Data {
                local,
                remote,
                data,
            } => {
                let fed =
                    self.process_incoming_wire_packet(RiceTransportType::Tcp, remote, local, &data);
                if fed && !self.disposed {
                    self.drive_quic_after_recv(Some(wake_rx));
                }
                if !self.disposed {
                    self.drive_ice();
                }
            }
            TcpEvent::Closed { local, remote } => {
                if let Some(entry) = self.tcp_conns.remove(&(local, remote)) {
                    self.abort_tcp_entry(entry);
                }
            }
        }
    }

    fn abort_tcp_entry(&mut self, entry: TcpConnEntry) {
        self.aborted_tcp_tasks.retain(|h| !h.is_finished());
        entry.cancel.cancel();
        entry.task.abort();
        self.aborted_tcp_tasks.push(entry.task);
    }

    fn handle_udp_burst(
        &mut self,
        sock_idx: usize,
        first_res: io::Result<(usize, SocketAddr)>,
        rx_buf: &mut [u8],
        wake_rx: &mut mpsc::UnboundedReceiver<StreamWake>,
    ) {
        let Ok((first_len, first_peer)) = first_res else {
            return;
        };
        let Some((local_addr, sock)) = self.udp_sockets.get(sock_idx) else {
            return;
        };
        let local_addr = *local_addr;
        let sock = sock.clone();
        self.cached_rx_udp_idx = sock_idx;

        let mut fed_quic = self.process_incoming_wire_packet(
            RiceTransportType::Udp,
            first_peer,
            local_addr,
            &rx_buf[..first_len],
        );

        let mut drained = 1usize;
        while drained < UDP_MAX_MESSAGES_PER_READ && !self.disposed {
            match sock.try_recv_from(rx_buf) {
                Ok((len, peer)) => {
                    fed_quic |= self.process_incoming_wire_packet(
                        RiceTransportType::Udp,
                        peer,
                        local_addr,
                        &rx_buf[..len],
                    );
                    drained += 1;
                }
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(_) => break,
            }
        }

        if fed_quic && !self.disposed {
            self.drive_quic_after_recv(Some(wake_rx));
        }
        if !self.disposed
            && (!self.quic_established
                || self.ice_closing
                || !fed_quic
                || self.ice_deadline.is_some_and(|d| d <= Instant::now()))
        {
            self.drive_ice();
        }
    }

    fn process_incoming_wire_packet(
        &mut self,
        transport: RiceTransportType,
        from: SocketAddr,
        to: SocketAddr,
        raw: &[u8],
    ) -> bool {
        if self.disposed || raw.is_empty() {
            return false;
        }
        let now = self.ice_now();
        let mut first_len = 0usize;
        let mut extra_payloads: Vec<Vec<u8>> = Vec::new();
        {
            let Some(agent) = self.ice_agent.as_mut() else {
                return false;
            };
            let Some(mut stream) = agent.mut_stream(self.ice_stream_id) else {
                return false;
            };
            let transmit = Transmit::new(raw, transport, from, to);
            let reply = stream.handle_incoming_data(self.ice_component_id, transmit, now);
            if let Some(d) = reply.data {
                let bytes = d.as_ref();
                if !bytes.is_empty() {
                    if self.rx_quic_buf.len() < bytes.len() {
                        self.rx_quic_buf.resize(bytes.len(), 0);
                    }
                    self.rx_quic_buf[..bytes.len()].copy_from_slice(bytes);
                    first_len = bytes.len();
                }
            }
            if reply.have_more_data {
                while let Some(pending) = stream.poll_recv() {
                    if pending.component_id == self.ice_component_id && !pending.data.is_empty() {
                        extra_payloads.push(pending.data);
                    }
                }
            }
        }

        let mut fed = false;
        let had_data = first_len > 0 || !extra_payloads.is_empty();
        if first_len > 0 {
            let mut rx_buf = std::mem::take(&mut self.rx_quic_buf);
            fed |= self.handle_incoming_quic_packet(&mut rx_buf[..first_len]);
            self.rx_quic_buf = rx_buf;
        }
        for mut pkt in extra_payloads {
            if !self.disposed {
                fed |= self.handle_incoming_quic_packet(&mut pkt);
            }
        }
        if !had_data && !self.disposed {
            // Packet was consumed as ICE/STUN/TURN control traffic: advance ICE state
            // immediately so any subsequent QUIC packets in the same UDP burst see
            // updated selected-pair state.
            self.drive_ice();
        }
        fed
    }

    fn on_local_candidate_gathered(&mut self, cand: &RiceCandidate) {
        let Ok(sc) = SignalCandidate::from_rice(cand) else {
            return;
        };
        self.gathered_local_candidate_count += 1;
        if enabled!(Level::DEBUG) {
            if let Some(rel) = cand.related_address {
                debug!(
                    peer = %self.remote_peer_id,
                    candidate = %sc,
                    related = %rel,
                    "Gathered local ICE candidate"
                );
            } else {
                debug!(
                    peer = %self.remote_peer_id,
                    candidate = %sc,
                    "Gathered local ICE candidate"
                );
            }
        }

        if !self.initial_signal_sent {
            if !self.buffered_local_candidates.contains(&sc) {
                self.buffered_local_candidates.push(sc);
            }
        } else if self.config.trickle_ice() && !self.pending_trickle_batch.contains(&sc) {
            self.pending_trickle_batch.push(sc);
        }
    }

    fn on_local_gathering_complete(&mut self) {
        if self.local_gathering_complete {
            return;
        }
        self.local_gathering_complete = true;
        debug!(
            peer = %self.remote_peer_id,
            candidates = self.gathered_local_candidate_count,
            elapsed_ms = self.start_instant.elapsed().as_millis() as u64,
            "Local ICE gathering complete"
        );
        if !self.initial_signal_sent {
            self.send_initial_signal();
        } else if self.config.trickle_ice() {
            self.pending_trickle_eoc = true;
        }
    }

    fn send_initial_signal(&mut self) {
        if self.initial_signal_sent || self.disposed || self.state == ChannelState::Closing {
            return;
        }
        self.initial_signal_sent = true;
        let signal_type = if self.offerer {
            SignalType::Offer
        } else {
            SignalType::Answer
        };

        let mut builder = SignalMessage::builder(signal_type, self.session_id.clone())
            .ice_credentials(
                self.local_ice_credentials.ufrag.clone(),
                self.local_ice_credentials.passwd.clone(),
            )
            .cert_fingerprint(self.local_certificate.sha256_fingerprint())
            .candidates(std::mem::take(&mut self.buffered_local_candidates))
            .end_of_candidates(self.local_gathering_complete)
            .alpn(self.negotiated_alpn.clone());

        if self.offerer {
            builder = builder
                .tie_breaker(self.tie_breaker)
                .created_at(unix_now_secs());
        }
        if let Some(ref app_data) = self.local_app_data {
            builder = builder.app_data(app_data);
        }

        match builder.build() {
            Ok(msg) => {
                let _ = self.sig_send_tx.send(OutboundSignalJob {
                    message: msg,
                    done: None,
                });
            }
            Err(err) => {
                self.fail_channel(err);
            }
        }
    }

    fn flush_trickle_candidates(&mut self) {
        if !self.initial_signal_sent
            || self.disposed
            || self.state == ChannelState::Closing
            || (self.pending_trickle_batch.is_empty() && !self.pending_trickle_eoc)
        {
            return;
        }
        let batch = std::mem::take(&mut self.pending_trickle_batch);
        let eoc = std::mem::take(&mut self.pending_trickle_eoc);
        if let Ok(msg) = SignalMessage::builder(SignalType::Candidates, self.session_id.clone())
            .candidates(batch)
            .end_of_candidates(eoc)
            .build()
        {
            let _ = self.sig_send_tx.send(OutboundSignalJob {
                message: msg,
                done: None,
            });
        }
    }

    fn on_ice_selected_pair(&mut self, local: &RiceCandidate, remote: &RiceCandidate) {
        if let (Ok(l), Ok(r)) = (
            SignalCandidate::from_rice(local),
            SignalCandidate::from_rice(remote),
        ) {
            let pair = SelectedPair::new(l, r);
            debug!(
                peer = %self.remote_peer_id,
                path = %pair.describe_path(),
                local = %pair.local(),
                remote = %pair.remote(),
                "ICE selected pair"
            );
            if let Ok(mut g) = self.meta.selected_pair.lock() {
                *g = Some(pair);
            }
        }
    }

    fn on_ice_component_state_changed(&mut self, comp_state: ComponentConnectionState) {
        debug!(
            peer = %self.remote_peer_id,
            ice_state = ?comp_state,
            "ICE component state changed"
        );
        match comp_state {
            ComponentConnectionState::Connecting => {
                if self.state == ChannelState::Signaling {
                    self.transition_to(ChannelState::IceConnecting);
                }
            }
            ComponentConnectionState::Connected => {
                if !self.ice_connected {
                    self.ice_connected = true;
                    // Fallback selected-pair read in case CONNECTED arrived without prior event.
                    if let Some(agent) = self.ice_agent.as_ref()
                        && let Some(stream) = agent.stream(self.ice_stream_id)
                        && let Some(comp) = stream.component(self.ice_component_id)
                        && let Some(pair) = comp.selected_pair()
                    {
                        self.ice_pair_selected = true;
                        if self
                            .meta
                            .selected_pair
                            .lock()
                            .ok()
                            .is_none_or(|g| g.is_none())
                        {
                            let local = pair.local.clone();
                            let remote = pair.remote.clone();
                            self.on_ice_selected_pair(&local, &remote);
                        }
                    }
                }
            }
            ComponentConnectionState::Failed => {
                if !self.disposed && self.state != ChannelState::Closing {
                    self.fail_channel(ChannelError::new(
                        ErrorCode::IceFailed,
                        "ICE connectivity checks failed",
                    ));
                }
            }
            ComponentConnectionState::New => {}
        }
    }

    fn on_ice_connected(&mut self) {
        if self.disposed || self.state == ChannelState::Closing {
            return;
        }
        if !self.offerer {
            // Answerer acts as QUIC Client: create client connection and start handshake immediately.
            if self.quic_conn.is_none() {
                let Some(mut quic_cfg) = self.quic_config.take() else {
                    self.fail_channel(ChannelError::new(
                        ErrorCode::QuicError,
                        "Missing QUIC config on answerer",
                    ));
                    return;
                };
                let scid_bytes = random_scid();
                let scid = quiche::ConnectionId::from_ref(&scid_bytes);
                match quiche::connect(
                    None,
                    &scid,
                    VIRTUAL_CLIENT_ADDR,
                    VIRTUAL_SERVER_ADDR,
                    &mut quic_cfg,
                ) {
                    Ok(conn) => {
                        self.quic_config = Some(quic_cfg);
                        self.quic_conn = Some(conn);
                        self.transition_to(ChannelState::QuicHandshaking);
                        self.drive_quic_send_and_check();
                        self.replay_early_quic_packets();
                    }
                    Err(e) => {
                        self.fail_channel(ChannelError::with_source(
                            ErrorCode::QuicError,
                            format!("Failed to initiate QUIC client connection: {e}"),
                            e,
                        ));
                    }
                }
            }
        } else {
            if self.state == ChannelState::Signaling || self.state == ChannelState::IceConnecting {
                self.transition_to(ChannelState::QuicHandshaking);
            }
            self.replay_early_quic_packets();
        }
    }

    fn build_quic_config(
        &self,
        expected_remote_fp: [u8; 32],
        alpn: &str,
    ) -> Result<quiche::Config> {
        let mut cfg = self
            .local_certificate
            .build_quiche_tls_config(expected_remote_fp)?;
        cfg.set_application_protos(&[alpn.as_bytes()])
            .map_err(|e| {
                ChannelError::with_source(
                    ErrorCode::QuicError,
                    format!("Failed to configure QUIC ALPN: {e}"),
                    e,
                )
            })?;
        cfg.set_cc_algorithm(self.config.congestion_control().to_quiche());
        cfg.set_max_send_udp_payload_size(QUIC_MAX_SEND_UDP_PAYLOAD);
        cfg.set_max_recv_udp_payload_size(QUIC_MAX_RECV_UDP_PAYLOAD);
        cfg.discover_pmtu(false);
        cfg.set_max_idle_timeout(self.config.idle_timeout().as_millis() as u64);
        cfg.set_initial_max_data(self.config.initial_max_data());
        cfg.set_initial_max_stream_data_bidi_local(self.config.initial_max_stream_data());
        cfg.set_initial_max_stream_data_bidi_remote(self.config.initial_max_stream_data());
        cfg.set_initial_max_stream_data_uni(self.config.initial_max_stream_data());
        cfg.set_initial_max_streams_bidi(self.config.max_bidi_streams());
        cfg.set_initial_max_streams_uni(self.config.max_uni_streams());
        if self.config.datagram_queue_capacity() > 0 {
            cfg.enable_dgram(
                true,
                self.config.datagram_queue_capacity(),
                self.config.datagram_queue_capacity(),
            );
        }
        Ok(cfg)
    }

    fn handle_incoming_quic_packet(&mut self, pkt: &mut [u8]) -> bool {
        if pkt.is_empty()
            || self.disposed
            || self.state == ChannelState::Closing
            || self.state.is_terminal()
        {
            return false;
        }
        if self.quic_conn.is_none() {
            if !self.offerer {
                self.buffer_early_quic_packet(pkt);
                return false;
            }
            if self.quic_config.is_none() {
                self.buffer_early_quic_packet(pkt);
                return false;
            }
            let header = match quiche::Header::from_slice(pkt, QUIC_SCID_LEN) {
                Ok(h) => h,
                Err(e) => {
                    debug!(error = %e, "Ignoring non-QUIC packet before server accept");
                    return false;
                }
            };
            if header.ty != quiche::Type::Initial {
                debug!(ty = ?header.ty, "Ignoring non-Initial QUIC packet before server accept");
                return false;
            }
            let mut quic_cfg = self.quic_config.take().expect("checked some");
            let scid_bytes = random_scid();
            let scid = quiche::ConnectionId::from_ref(&scid_bytes);
            match quiche::accept(
                &scid,
                None,
                VIRTUAL_SERVER_ADDR,
                VIRTUAL_CLIENT_ADDR,
                &mut quic_cfg,
            ) {
                Ok(conn) => {
                    self.quic_config = Some(quic_cfg);
                    self.quic_conn = Some(conn);
                    if self.state == ChannelState::Signaling
                        || self.state == ChannelState::IceConnecting
                    {
                        self.transition_to(ChannelState::QuicHandshaking);
                    }
                }
                Err(e) => {
                    self.fail_channel(ChannelError::with_source(
                        ErrorCode::QuicError,
                        format!("Failed to accept QUIC connection: {e}"),
                        e,
                    ));
                    return false;
                }
            }
        }

        let (from, to) = if self.offerer {
            (VIRTUAL_CLIENT_ADDR, VIRTUAL_SERVER_ADDR)
        } else {
            (VIRTUAL_SERVER_ADDR, VIRTUAL_CLIENT_ADDR)
        };
        let recv_info = quiche::RecvInfo { from, to };

        let mut offset = 0usize;
        while offset < pkt.len() {
            let Some(conn) = self.quic_conn.as_mut() else {
                return false;
            };
            match conn.recv(&mut pkt[offset..], recv_info) {
                Ok(consumed) => {
                    if consumed == 0 {
                        break;
                    }
                    offset += consumed;
                }
                Err(quiche::Error::Done) => break,
                Err(e) => {
                    self.handle_quic_failure(e);
                    return false;
                }
            }
        }
        true
    }

    fn buffer_early_quic_packet(&mut self, pkt: &[u8]) {
        if self.early_quic_packets.len() < MAX_EARLY_QUIC_PACKETS {
            self.early_quic_packets.push_back(pkt.to_vec());
        }
    }

    fn replay_early_quic_packets(&mut self) {
        if self.early_quic_packets.is_empty() || self.disposed {
            return;
        }
        if self.offerer && self.quic_config.is_none() {
            return;
        }
        let mut fed = false;
        while let Some(mut pkt) = self.early_quic_packets.pop_front() {
            if self.disposed {
                break;
            }
            fed |= self.handle_incoming_quic_packet(&mut pkt);
        }
        if fed && !self.disposed {
            self.drive_quic_after_recv(None);
        }
    }

    fn drive_quic_after_recv(&mut self, wake_rx: Option<&mut mpsc::UnboundedReceiver<StreamWake>>) {
        if self.disposed || self.quic_conn.is_none() {
            return;
        }
        let is_established = self
            .quic_conn
            .as_ref()
            .is_some_and(quiche::Connection::is_established);
        if !self.quic_established && is_established {
            self.on_quic_established();
            if self.disposed || self.state == ChannelState::Closing || self.state.is_terminal() {
                return;
            }
        }

        if self.quic_established {
            if self.config.datagram_queue_capacity() > 0 {
                self.drain_incoming_datagrams();
            }
            self.drain_readable_streams();
            if let Some(rx) = wake_rx {
                self.drain_pending_stream_wakes(rx);
            }
            self.flush_all_pending_writes();
        }

        self.drive_quic_send_and_check();
    }

    fn drain_pending_stream_wakes(&mut self, wake_rx: &mut mpsc::UnboundedReceiver<StreamWake>) {
        let mut drained = 0usize;
        while drained < MAX_STREAM_WAKES_PER_BATCH && !self.disposed {
            match wake_rx.try_recv() {
                Ok(wake) => {
                    self.handle_stream_wake(wake);
                    drained += 1;
                }
                Err(_) => break,
            }
        }
    }

    fn on_quic_established(&mut self) {
        if self.config.require_identity_binding() {
            let peer_der = self
                .quic_conn
                .as_ref()
                .and_then(quiche::Connection::peer_cert)
                .unwrap_or(&[]);
            if let Err(err) =
                ChannelCertificate::verify_peer_identity_binding(peer_der, &self.remote_peer_id)
            {
                warn!(
                    peer = %self.remote_peer_id,
                    error_code = %err.code(),
                    "Peer failed Boson Ed25519 identity binding verification"
                );
                self.initiate_graceful_close(
                    APP_ERROR_AUTH_FAILED,
                    "identity binding verification failed",
                    Some(err),
                    true,
                );
                return;
            }
        }

        self.quic_established = true;
        self.connect_deadline = None;

        if let Some(conn) = self.quic_conn.as_ref() {
            let max_dgram = conn.dgram_max_writable_len().map_or(-1i64, |v| v as i64);
            self.meta
                .max_datagram_size
                .store(max_dgram, Ordering::Release);
            let proto = conn.application_proto();
            if !proto.is_empty()
                && let Ok(s) = std::str::from_utf8(proto)
            {
                self.negotiated_alpn = s.to_owned();
                if let Ok(mut g) = self.meta.negotiated_alpn.lock() {
                    *g = self.negotiated_alpn.clone();
                }
            }

            if enabled!(Level::DEBUG) {
                let path_desc = self
                    .meta
                    .selected_pair
                    .lock()
                    .ok()
                    .and_then(|g| g.as_ref().map(SelectedPair::describe_path))
                    .unwrap_or_else(|| "unknown".to_owned());
                let rtt_ms = conn
                    .path_stats()
                    .next()
                    .map(|p| p.rtt.as_millis() as u64)
                    .unwrap_or(0);
                debug!(
                    peer = %self.remote_peer_id,
                    elapsed_ms = self.start_instant.elapsed().as_millis() as u64,
                    alpn = %self.negotiated_alpn,
                    path = %path_desc,
                    rtt_ms,
                    cc = %self.config.congestion_control(),
                    "DataChannel connected"
                );
            }
        }

        self.arm_keepalive_timer();
        self.transition_to(ChannelState::Connected);
        let _ = self.ready_tx.send(Some(Ok(())));
    }

    fn drain_incoming_datagrams(&mut self) {
        while !self.disposed && self.state == ChannelState::Connected {
            let Some(conn) = self.quic_conn.as_mut() else {
                break;
            };
            if conn.dgram_recv_queue_len() == 0 {
                break;
            }
            match conn.dgram_recv(&mut self.dgram_scratch) {
                Ok(n) => {
                    if let Some(ref tx) = self.dgrams_tx
                        && let Ok(permit) = tx.try_reserve()
                    {
                        permit.send(Bytes::copy_from_slice(&self.dgram_scratch[..n]));
                    }
                }
                Err(quiche::Error::Done) => break,
                Err(e) => {
                    debug!(error = %e, "QUIC dgram_recv error");
                    break;
                }
            }
        }
    }

    fn try_admit_peer_stream(&mut self, stream_id: u64) -> bool {
        if self.streams.contains_key(&stream_id) {
            return true;
        }
        let bidi = (stream_id & 0x2) == 0;
        let server_init = (stream_id & 0x1) != 0;
        let local_init = server_init == self.offerer;
        if local_init {
            return false;
        }
        let (counter, max_streams) = if bidi {
            (
                &self.meta.unaccepted_bidi_streams,
                self.config.max_bidi_streams() as usize,
            )
        } else {
            (
                &self.meta.unaccepted_uni_streams,
                self.config.max_uni_streams() as usize,
            )
        };
        if max_streams == 0 || counter.load(Ordering::Acquire) >= max_streams {
            return false;
        }
        let Some(ref tx) = self.streams_tx else {
            return false;
        };
        let Ok(permit) = tx.try_reserve() else {
            return false;
        };
        let shared = Arc::new(Mutex::new(StreamShared::new(
            stream_id,
            bidi,
            false,
            self.config.stream_read_buffer_bytes(),
        )));
        self.streams.insert(stream_id, shared.clone());
        counter.fetch_add(1, Ordering::AcqRel);
        let stream_handle = DataStream::from_shared(shared, self.wake_tx.clone());
        permit.send(stream_handle);
        true
    }

    fn drain_readable_streams(&mut self) {
        if self.disposed || self.state != ChannelState::Connected {
            return;
        }
        let mut readable_ids = std::mem::take(&mut self.readable_ids_scratch);
        readable_ids.clear();
        if let Some(conn) = self.quic_conn.as_ref() {
            readable_ids.extend(conn.readable());
        }
        for &stream_id in &readable_ids {
            if self.disposed || self.state != ChannelState::Connected {
                break;
            }
            if self.try_admit_peer_stream(stream_id) {
                self.drain_single_stream_read(stream_id);
            }
        }
        self.readable_ids_scratch = readable_ids;
    }

    fn drain_single_stream_read(&mut self, stream_id: u64) {
        if self.disposed || self.state != ChannelState::Connected {
            return;
        }
        let Some(shared) = self.streams.get(&stream_id).cloned() else {
            return;
        };
        let mut wake_reader = None;
        if let Ok(mut guard) = shared.lock() {
            loop {
                if self.disposed {
                    break;
                }
                let Some(dst) = guard.read_writable_slice(false) else {
                    break;
                };
                let Some(conn) = self.quic_conn.as_mut() else {
                    break;
                };
                match conn.stream_recv(stream_id, dst) {
                    Ok((n, fin)) => {
                        if let Some(w) = guard.commit_read_bytes(n, fin) {
                            wake_reader = Some(w);
                        }
                        if fin {
                            break;
                        }
                    }
                    Err(quiche::Error::Done) => break,
                    Err(quiche::Error::StreamReset(code))
                    | Err(quiche::Error::StreamStopped(code)) => {
                        let err = ChannelError::stream_reset(
                            code,
                            format!("Stream {stream_id} reset by peer (code={code})"),
                        );
                        if let Some(w) = guard.fail_read(err) {
                            wake_reader = Some(w);
                        }
                        break;
                    }
                    Err(quiche::Error::InvalidStreamState(_)) => {
                        if conn.stream_finished(stream_id)
                            && let Some(w) = guard.commit_read_bytes(0, true)
                        {
                            wake_reader = Some(w);
                        }
                        break;
                    }
                    Err(e) => {
                        let err = ChannelError::with_source(
                            ErrorCode::QuicError,
                            format!("Stream {stream_id} read failed: {e}"),
                            e,
                        );
                        if let Some(w) = guard.fail_read(err) {
                            wake_reader = Some(w);
                        }
                        break;
                    }
                }
            }
        }
        if let Some(w) = wake_reader {
            w.wake();
        }
        self.maybe_evict_stream(stream_id);
    }

    fn enqueue_pending_write_stream(&mut self, stream_id: u64) {
        if !self.streams_with_pending_writes.contains(&stream_id) {
            self.streams_with_pending_writes.push(stream_id);
        }
        if !self.ready_write_streams.contains(&stream_id) {
            self.ready_write_streams.push_back(stream_id);
        }
    }

    fn flush_all_pending_writes(&mut self) {
        if self.streams_with_pending_writes.is_empty()
            || self.disposed
            || self.state != ChannelState::Connected
        {
            self.ready_write_streams.clear();
            return;
        }

        if let Some(conn) = self.quic_conn.as_mut() {
            while let Some(writable_id) = conn.stream_writable_next() {
                if self.streams_with_pending_writes.contains(&writable_id)
                    && !self.ready_write_streams.contains(&writable_id)
                {
                    self.ready_write_streams.push_back(writable_id);
                }
            }
            // Probe remaining parked streams directly via stream_capacity():
            // quiche 0.30.1's is_writable uses strict '<', so with send_lowat=1 a stream with
            // exactly 1 byte of stream credit left (or a pending FIN-only write) can be omitted
            // from stream_writable_next().
            if self.streams_with_pending_writes.len() > self.ready_write_streams.len() {
                for &stream_id in &self.streams_with_pending_writes {
                    if self.ready_write_streams.contains(&stream_id) {
                        continue;
                    }
                    match conn.stream_capacity(stream_id) {
                        Ok(cap) if cap > 0 => self.ready_write_streams.push_back(stream_id),
                        Err(_) => self.ready_write_streams.push_back(stream_id),
                        Ok(_) => {
                            let fin_only = self
                                .streams
                                .get(&stream_id)
                                .and_then(|s| s.lock().ok())
                                .is_some_and(|g| {
                                    g.write_buf.is_empty()
                                        && g.local_fin_queued
                                        && !g.local_fin_sent
                                });
                            if fin_only {
                                self.ready_write_streams.push_back(stream_id);
                            }
                        }
                    }
                }
            }
        }

        while !self.ready_write_streams.is_empty()
            && !self.disposed
            && self.state == ChannelState::Connected
        {
            let pass_len = self.ready_write_streams.len();
            let mut pass_progress = false;
            for _ in 0..pass_len {
                if self.disposed || self.state != ChannelState::Connected {
                    return;
                }
                let Some(stream_id) = self.ready_write_streams.pop_front() else {
                    break;
                };
                let quantum = if self.streams_with_pending_writes.len() <= 1 {
                    usize::MAX
                } else {
                    STREAM_WRITE_QUANTUM
                };
                if self.flush_single_stream_writes(stream_id, quantum) {
                    pass_progress = true;
                }
            }
            if !pass_progress {
                break;
            }
        }
    }

    fn flush_single_stream_writes(&mut self, stream_id: u64, max_bytes: usize) -> bool {
        let Some(shared) = self.streams.get(&stream_id).cloned() else {
            self.remove_pending_write_stream(stream_id);
            return false;
        };

        let mut bytes_written = 0usize;
        let mut made_progress = false;
        let mut hit_quantum = false;
        let mut remove_pending = false;
        let mut wake_writer = None;

        if let Ok(mut guard) = shared.lock() {
            loop {
                if self.disposed || self.state != ChannelState::Connected {
                    break;
                }
                guard.write_notified_driver = false;
                if guard.write_reset || guard.write_error.is_some() || guard.local_fin_sent {
                    remove_pending = true;
                    break;
                }
                let buf_len = guard.write_buf.len();
                let fin_queued = guard.local_fin_queued;
                if buf_len == 0 && !fin_queued {
                    remove_pending = true;
                    break;
                }

                let Some(conn) = self.quic_conn.as_mut() else {
                    break;
                };

                let chunk_len = if buf_len == 0 {
                    0
                } else {
                    if bytes_written >= max_bytes {
                        hit_quantum = true;
                        break;
                    }
                    let capacity = match conn.stream_capacity(stream_id) {
                        Ok(cap) => cap,
                        Err(quiche::Error::StreamStopped(code))
                        | Err(quiche::Error::StreamReset(code)) => {
                            let err = ChannelError::stream_reset(
                                code,
                                format!("Stream {stream_id} stopped by peer (code={code})"),
                            );
                            if let Some(w) = guard.fail_write(err) {
                                wake_writer = Some(w);
                            }
                            remove_pending = true;
                            break;
                        }
                        Err(quiche::Error::InvalidStreamState(_)) => buf_len,
                        Err(e) => {
                            let err = ChannelError::with_source(
                                ErrorCode::QuicError,
                                format!("Stream {stream_id} capacity check failed: {e}"),
                                e,
                            );
                            if let Some(w) = guard.fail_write(err) {
                                wake_writer = Some(w);
                            }
                            remove_pending = true;
                            break;
                        }
                    };
                    if capacity == 0 {
                        // Arm watermark 1 so quiche wakes us as soon as positive credit opens.
                        let _ = conn.stream_writable(stream_id, 1);
                        break;
                    }
                    let budget = max_bytes.saturating_sub(bytes_written);
                    buf_len.min(capacity).min(budget)
                };

                let send_fin = fin_queued && chunk_len == buf_len;
                match conn.stream_send(stream_id, &guard.write_buf[..chunk_len], send_fin) {
                    Ok(written) => {
                        if written > 0 {
                            let to_drop = written.min(guard.write_buf.len());
                            guard.write_buf.advance(to_drop);
                            bytes_written += written;
                            made_progress = true;
                            if let Some(w) = guard.write_waker.take() {
                                wake_writer = Some(w);
                            }
                        }
                        let finished_fin = send_fin && written == chunk_len;
                        if finished_fin {
                            guard.local_fin_sent = true;
                            if guard.write_buf.is_empty() {
                                guard.write_buf = BytesMut::new();
                            }
                            made_progress = true;
                            if let Some(w) = guard.write_waker.take() {
                                wake_writer = Some(w);
                            }
                        }
                        if !guard.has_pending_write() {
                            remove_pending = true;
                            break;
                        }
                        if written == 0 && !finished_fin {
                            let _ = conn.stream_writable(stream_id, 1);
                            break;
                        }
                    }
                    Err(quiche::Error::Done) => {
                        if buf_len > 0 {
                            let _ = conn.stream_writable(stream_id, 1);
                        }
                        break;
                    }
                    Err(quiche::Error::StreamStopped(code))
                    | Err(quiche::Error::StreamReset(code)) => {
                        let err = ChannelError::stream_reset(
                            code,
                            format!("Stream {stream_id} stopped by peer (code={code})"),
                        );
                        if let Some(w) = guard.fail_write(err) {
                            wake_writer = Some(w);
                        }
                        remove_pending = true;
                        break;
                    }
                    Err(e) => {
                        let err = ChannelError::with_source(
                            ErrorCode::QuicError,
                            format!("Stream {stream_id} write failed: {e}"),
                            e,
                        );
                        if let Some(w) = guard.fail_write(err) {
                            wake_writer = Some(w);
                        }
                        remove_pending = true;
                        break;
                    }
                }
            }
        }

        if remove_pending {
            self.remove_pending_write_stream(stream_id);
        } else if hit_quantum && !self.ready_write_streams.contains(&stream_id) {
            self.ready_write_streams.push_back(stream_id);
        }
        if let Some(w) = wake_writer {
            w.wake();
        }
        self.maybe_evict_stream(stream_id);
        made_progress
    }

    fn remove_pending_write_stream(&mut self, stream_id: u64) {
        self.streams_with_pending_writes
            .retain(|&id| id != stream_id);
        self.ready_write_streams.retain(|&id| id != stream_id);
    }

    fn maybe_evict_stream(&mut self, stream_id: u64) {
        let done = self
            .streams
            .get(&stream_id)
            .and_then(|s| s.lock().ok())
            .is_some_and(|g| g.is_driver_done());
        if done {
            self.streams.remove(&stream_id);
            self.remove_pending_write_stream(stream_id);
        }
    }

    fn drive_quic_send_and_check(&mut self) {
        if self.disposed || self.quic_conn.is_none() {
            return;
        }

        let mut sent_in_burst = 0usize;

        // Transmit previously paced, backpressured, or burst-yielded packet if ready.
        let send_parked = if let Some(release_at) = self.paced_at {
            if Instant::now() + PACING_THRESHOLD < release_at {
                self.update_quic_timer();
                return;
            }
            self.paced_at = None;
            true
        } else if self.tx_burst_yield {
            self.tx_burst_yield = false;
            true
        } else {
            false
        };
        if send_parked {
            let len = self.paced_len;
            self.paced_len = 0;
            if len > 0 {
                let now = self.ice_now();
                let res = send_quic_payload_fields(
                    &mut self.ice_agent,
                    self.ice_stream_id,
                    self.ice_component_id,
                    now,
                    &self.udp_sockets,
                    &self.udp_index_by_addr,
                    &mut self.cached_tx_udp_idx,
                    &self.tcp_conns,
                    &self.paced_buf[..len],
                );
                if res == SendWireResult::WouldBlock
                    && self.state != ChannelState::Closing
                    && self.consecutive_send_backoffs < MAX_CONSECUTIVE_SEND_BACKOFFS
                {
                    self.consecutive_send_backoffs += 1;
                    self.paced_len = len;
                    self.paced_at = Some(Instant::now() + SEND_BACKOFF_DELAY);
                    self.update_quic_timer();
                    return;
                }
                self.consecutive_send_backoffs = 0;
                sent_in_burst += 1;
            }
        }

        loop {
            if self.disposed {
                return;
            }
            let send_res = match self.quic_conn.as_mut() {
                Some(conn) => conn.send(&mut self.tx_buf),
                None => return,
            };
            match send_res {
                Ok((len, send_info)) => {
                    if self.state != ChannelState::Closing {
                        let target = Instant::from_std(send_info.at);
                        let now = Instant::now();
                        if target > now + PACING_THRESHOLD {
                            std::mem::swap(&mut self.tx_buf, &mut self.paced_buf);
                            self.paced_len = len;
                            self.paced_at = Some(target);
                            break;
                        }
                        if sent_in_burst >= UDP_MAX_SEND_BURST {
                            // Yield to the event loop after a full TX burst so incoming UDP
                            // packets (ACKs, flow-control updates, peer data) are drained
                            // before sending the next burst.
                            std::mem::swap(&mut self.tx_buf, &mut self.paced_buf);
                            self.paced_len = len;
                            self.tx_burst_yield = true;
                            break;
                        }
                    }
                    let ice_now = self.ice_now();
                    let res = send_quic_payload_fields(
                        &mut self.ice_agent,
                        self.ice_stream_id,
                        self.ice_component_id,
                        ice_now,
                        &self.udp_sockets,
                        &self.udp_index_by_addr,
                        &mut self.cached_tx_udp_idx,
                        &self.tcp_conns,
                        &self.tx_buf[..len],
                    );
                    if res == SendWireResult::WouldBlock
                        && self.state != ChannelState::Closing
                        && self.consecutive_send_backoffs < MAX_CONSECUTIVE_SEND_BACKOFFS
                    {
                        self.consecutive_send_backoffs += 1;
                        std::mem::swap(&mut self.tx_buf, &mut self.paced_buf);
                        self.paced_len = len;
                        self.paced_at = Some(Instant::now() + SEND_BACKOFF_DELAY);
                        break;
                    }
                    self.consecutive_send_backoffs = 0;
                    sent_in_burst += 1;
                }
                Err(quiche::Error::Done) => break,
                Err(e) => {
                    self.handle_quic_failure(e);
                    return;
                }
            }
        }

        self.update_quic_timer();
        self.check_quic_terminal_state();
    }

    fn update_quic_timer(&mut self) {
        self.quic_deadline = self
            .quic_conn
            .as_ref()
            .and_then(quiche::Connection::timeout)
            .map(|d| Instant::now() + d);
    }

    fn on_quic_timeout(&mut self) {
        if self.disposed {
            return;
        }
        if let Some(conn) = self.quic_conn.as_mut() {
            conn.on_timeout();
        }
        self.drive_quic_send_and_check();
    }

    fn arm_keepalive_timer(&mut self) {
        let interval = self.config.keepalive_interval();
        if !interval.is_zero() && !self.disposed && self.quic_established {
            self.keepalive_deadline = Some(Instant::now() + interval);
        } else {
            self.keepalive_deadline = None;
        }
    }

    fn on_keepalive_timer(&mut self) {
        if self.disposed || self.state != ChannelState::Connected {
            self.keepalive_deadline = None;
            return;
        }
        if let Some(conn) = self.quic_conn.as_mut() {
            let _ = conn.send_ack_eliciting();
        }
        self.arm_keepalive_timer();
        self.drive_quic_send_and_check();
    }

    fn check_quic_terminal_state(&mut self) {
        if self.disposed || self.state == ChannelState::Closing {
            return;
        }
        let Some(conn) = self.quic_conn.as_ref() else {
            return;
        };
        if !conn.is_closed() && !conn.is_draining() {
            return;
        }
        if conn.is_timed_out() {
            self.fail_channel(ChannelError::timeout("QUIC connection idle timeout"));
            return;
        }
        if let Some(peer_err) = conn.peer_error() {
            if peer_err.is_app && peer_err.error_code == APP_ERROR_AUTH_FAILED {
                self.fail_channel(ChannelError::with_app_code(
                    ErrorCode::AuthFailed,
                    peer_err.error_code,
                    "Peer rejected TLS certificate identity binding",
                ));
            } else if peer_err.is_app && peer_err.error_code == 0 {
                self.initiate_graceful_close(0, "peer closed", None, false);
            } else {
                let code = if peer_err.is_app {
                    ErrorCode::Closed
                } else if (0x100..0x200).contains(&peer_err.error_code) {
                    // RFC 9000 Section 20.1 CRYPTO_ERROR (TLS alert, e.g. bad_certificate
                    // after client Finished in TLS 1.3 mutual authentication).
                    ErrorCode::AuthFailed
                } else {
                    ErrorCode::QuicError
                };
                self.fail_channel(ChannelError::with_app_code(
                    code,
                    peer_err.error_code,
                    format!(
                        "Peer closed QUIC connection (app={}, code={})",
                        peer_err.is_app, peer_err.error_code
                    ),
                ));
            }
            return;
        }
        if let Some(local_err) = conn.local_error() {
            if local_err.error_code == 0 {
                self.initiate_graceful_close(0, "closed", None, false);
            } else {
                let code = if !self.quic_established && local_err.error_code >= 0x100 {
                    ErrorCode::AuthFailed
                } else {
                    ErrorCode::QuicError
                };
                self.fail_channel(ChannelError::with_app_code(
                    code,
                    local_err.error_code,
                    format!(
                        "QUIC connection closed locally (code={})",
                        local_err.error_code
                    ),
                ));
            }
            return;
        }
        self.initiate_graceful_close(0, "quic closed", None, false);
    }

    fn handle_quic_failure(&mut self, err: quiche::Error) {
        let code = match err {
            quiche::Error::TlsFail | quiche::Error::CryptoFail => ErrorCode::AuthFailed,
            _ => ErrorCode::QuicError,
        };
        self.fail_channel(ChannelError::with_source(
            code,
            format!("QUIC error: {err}"),
            err,
        ));
    }

    fn handle_command(&mut self, cmd: ChannelCmd) {
        match cmd {
            ChannelCmd::Signal(msg) => self.handle_signal_message(*msg),
            ChannelCmd::OpenBidiStream { reply } => {
                let res = self.open_local_stream(true);
                let _ = reply.send(res);
            }
            ChannelCmd::OpenUniStream { reply } => {
                let res = self.open_local_stream(false).map(|s| s.into_split().1);
                let _ = reply.send(res);
            }
            ChannelCmd::SendDatagram { payload, reply } => {
                let res = self.send_datagram_internal(&payload);
                let _ = reply.send(res);
            }
            ChannelCmd::Stats { reply } => {
                let snapshot = if self.disposed {
                    None
                } else {
                    self.quic_conn.as_ref().map(|conn| {
                        let s = conn.stats();
                        let rtt = conn
                            .path_stats()
                            .next()
                            .map(|p| p.rtt)
                            .unwrap_or(Duration::ZERO);
                        ChannelStats {
                            sent: s.sent,
                            recv: s.recv,
                            lost: s.lost,
                            retrans: s.retrans,
                            sent_bytes: s.sent_bytes,
                            recv_bytes: s.recv_bytes,
                            data_blocked_sent_count: s.data_blocked_sent_count,
                            stream_data_blocked_sent_count: s.stream_data_blocked_sent_count,
                            rtt,
                            tracked_streams: self.streams.len(),
                        }
                    })
                };
                let _ = reply.send(snapshot);
            }
            ChannelCmd::Close {
                app_error_code,
                reason,
                reply,
            } => {
                if self.disposed {
                    let _ = reply.send(());
                } else {
                    self.close_waiters.push(reply);
                    self.initiate_graceful_close(app_error_code, &reason, None, true);
                }
            }
            ChannelCmd::YieldForGlare { requeued } => self.handle_yield_for_glare(requeued),
        }
    }

    fn handle_signal_message(&mut self, msg: SignalMessage) {
        if self.disposed || self.state == ChannelState::Closing {
            return;
        }
        match msg.signal_type() {
            SignalType::Answer => {
                if !self.offerer {
                    return;
                }
                if self.quic_config.is_none() {
                    let Some(fp) = msg.cert_fingerprint() else {
                        self.fail_channel(ChannelError::signaling(
                            "ANSWER missing cert_fingerprint",
                        ));
                        return;
                    };
                    self.remote_cert_fingerprint = Some(fp);
                    if let Some(alpn) = msg.alpn() {
                        self.negotiated_alpn = alpn.to_owned();
                        if let Ok(mut g) = self.meta.negotiated_alpn.lock() {
                            *g = self.negotiated_alpn.clone();
                        }
                    }
                    if let Some(app_data) = msg.app_data()
                        && let Ok(mut g) = self.meta.remote_app_data.lock()
                    {
                        *g = Some(app_data.to_vec());
                    }
                    match self.build_quic_config(fp, &self.negotiated_alpn) {
                        Ok(cfg) => self.quic_config = Some(cfg),
                        Err(err) => {
                            self.fail_channel(err);
                            return;
                        }
                    }
                }
                if !self.remote_credentials_applied
                    && let (Some(ufrag), Some(pwd)) = (msg.ice_ufrag(), msg.ice_password())
                {
                    self.apply_remote_ice_state(RiceCredentials::new(
                        ufrag.to_owned(),
                        pwd.to_owned(),
                    ));
                }
                for cand in msg.candidates() {
                    self.add_remote_candidate(cand.clone());
                }
                if msg.end_of_candidates() {
                    self.mark_remote_end_of_candidates();
                }
                if self.state == ChannelState::Signaling {
                    self.transition_to(ChannelState::IceConnecting);
                }
                self.drive_ice();
                self.replay_early_quic_packets();
            }
            SignalType::Candidates => {
                for cand in msg.candidates() {
                    self.add_remote_candidate(cand.clone());
                }
                if msg.end_of_candidates() {
                    self.mark_remote_end_of_candidates();
                }
                self.drive_ice();
            }
            SignalType::Offer => {
                // Refreshed cumulative OFFER snapshot: apply any new candidates / EOC.
                for cand in msg.candidates() {
                    self.add_remote_candidate(cand.clone());
                }
                if msg.end_of_candidates() {
                    self.mark_remote_end_of_candidates();
                }
                self.drive_ice();
            }
            SignalType::Close => {
                self.handle_remote_close(&msg);
            }
        }
    }

    fn handle_remote_close(&mut self, msg: &SignalMessage) {
        if self.disposed || self.state == ChannelState::Closing {
            return;
        }
        let reason_code = msg.reason_code();
        if reason_code == APP_ERROR_AUTH_FAILED as i32 {
            let err = ChannelError::with_app_code(
                ErrorCode::AuthFailed,
                APP_ERROR_AUTH_FAILED,
                "Remote peer rejected TLS authentication",
            );
            self.initiate_graceful_close(0, "remote auth failure", Some(err), false);
            return;
        }
        if !self.quic_established {
            let err = if reason_code != 0 {
                ChannelError::rejected(
                    reason_code,
                    format!("Remote peer rejected channel offer (reason={reason_code})"),
                )
            } else {
                ChannelError::closed("Remote peer closed channel during setup")
            };
            self.initiate_graceful_close(0, "remote signaling close", Some(err), false);
        } else {
            self.initiate_graceful_close(0, "remote signaling close", None, false);
        }
    }

    fn open_local_stream(&mut self, bidirectional: bool) -> Result<DataStream> {
        if self.disposed || self.state != ChannelState::Connected {
            return Err(ChannelError::closed("DataChannel is not connected"));
        }
        let Some(conn) = self.quic_conn.as_mut() else {
            return Err(ChannelError::closed("DataChannel is not connected"));
        };
        if conn.is_closed() || conn.is_draining() {
            return Err(ChannelError::closed("DataChannel is closing"));
        }
        let left = if bidirectional {
            conn.peer_streams_left_bidi()
        } else {
            conn.peer_streams_left_uni()
        };
        if left == 0 {
            return Err(ChannelError::new(
                ErrorCode::QuicError,
                "Peer stream concurrency limit reached",
            ));
        }
        let stream_id = if bidirectional {
            self.next_local_bidi_stream_id
        } else {
            self.next_local_uni_stream_id
        };
        if let Err(err) = conn.stream_priority(stream_id, 127, false) {
            return Err(match err {
                quiche::Error::StreamLimit => ChannelError::with_source(
                    ErrorCode::QuicError,
                    "Peer stream concurrency limit reached",
                    err,
                ),
                other => ChannelError::with_source(
                    ErrorCode::QuicError,
                    format!("Failed to open QUIC stream: {other}"),
                    other,
                ),
            });
        }
        if bidirectional {
            self.next_local_bidi_stream_id += 4;
        } else {
            self.next_local_uni_stream_id += 4;
        }

        let shared = Arc::new(Mutex::new(StreamShared::new(
            stream_id,
            bidirectional,
            true,
            self.config.stream_read_buffer_bytes(),
        )));
        self.streams.insert(stream_id, shared.clone());
        Ok(DataStream::from_shared(shared, self.wake_tx.clone()))
    }

    fn send_datagram_internal(&mut self, payload: &[u8]) -> Result<()> {
        if self.disposed || self.state != ChannelState::Connected {
            return Err(ChannelError::closed("DataChannel is not connected"));
        }
        if self.config.datagram_queue_capacity() == 0 {
            return Err(ChannelError::new(
                ErrorCode::QuicError,
                "QUIC datagrams are disabled",
            ));
        }
        let Some(conn) = self.quic_conn.as_mut() else {
            return Err(ChannelError::closed("DataChannel is not connected"));
        };
        if let Some(max_len) = conn.dgram_max_writable_len() {
            self.meta
                .max_datagram_size
                .store(max_len as i64, Ordering::Release);
            if payload.len() > max_len {
                return Err(ChannelError::new(
                    ErrorCode::DatagramTooLarge,
                    format!(
                        "Datagram payload ({} bytes) exceeds max writable size ({max_len} bytes)",
                        payload.len()
                    ),
                ));
            }
        }
        match conn.dgram_send(payload) {
            Ok(()) => {
                self.drive_quic_send_and_check();
                Ok(())
            }
            Err(quiche::Error::InvalidState) | Err(quiche::Error::BufferTooShort) => {
                Err(ChannelError::new(
                    ErrorCode::DatagramTooLarge,
                    "Datagram exceeds peer/path maximum datagram size",
                ))
            }
            Err(quiche::Error::Done) => Err(ChannelError::new(
                ErrorCode::QuicError,
                "QUIC datagram send queue is full",
            )),
            Err(e) => Err(ChannelError::with_source(
                ErrorCode::QuicError,
                format!("Failed to queue QUIC datagram: {e}"),
                e,
            )),
        }
    }

    fn handle_stream_wake(&mut self, wake: StreamWake) {
        if self.disposed || self.state != ChannelState::Connected {
            return;
        }
        match wake {
            StreamWake::WriteReady(stream_id) => {
                if self.streams.contains_key(&stream_id) {
                    self.enqueue_pending_write_stream(stream_id);
                }
            }
            StreamWake::ReadReady(stream_id) => {
                self.drain_single_stream_read(stream_id);
            }
            StreamWake::StreamAccepted(stream_id) => {
                self.drain_single_stream_read(stream_id);
                self.drain_readable_streams();
            }
            StreamWake::Reset {
                stream_id,
                error_code,
            } => {
                if let Some(conn) = self.quic_conn.as_mut() {
                    let _ = conn.stream_shutdown(stream_id, quiche::Shutdown::Write, error_code);
                }
                self.remove_pending_write_stream(stream_id);
                self.maybe_evict_stream(stream_id);
            }
            StreamWake::StopSending {
                stream_id,
                error_code,
            } => {
                if let Some(conn) = self.quic_conn.as_mut() {
                    let _ = conn.stream_shutdown(stream_id, quiche::Shutdown::Read, error_code);
                }
                self.maybe_evict_stream(stream_id);
            }
        }
    }

    fn pump_after_stream_wakes(&mut self) {
        if self.disposed || self.state != ChannelState::Connected {
            return;
        }
        self.flush_all_pending_writes();
        self.drive_quic_send_and_check();
    }

    fn handle_yield_for_glare(&mut self, retire_signal: bool) {
        self.silent_yield = true;
        let err = ChannelError::new(
            ErrorCode::GlareYielded,
            if retire_signal {
                "Local offer yielded for non-collapsible glare and requeued"
            } else {
                "Local offer yielded silently for collapsible glare"
            },
        );
        self.initiate_graceful_close(0, "glare yielded", Some(err), retire_signal);
    }

    fn fail_channel(&mut self, err: ChannelError) {
        let app_code = if err.application_error_code() != 0 {
            err.application_error_code()
        } else if err.code() == ErrorCode::AuthFailed {
            APP_ERROR_AUTH_FAILED
        } else {
            0
        };
        self.initiate_graceful_close(app_code, "channel failed", Some(err), !self.silent_yield);
    }

    fn initiate_graceful_close(
        &mut self,
        app_error_code: u64,
        reason: &str,
        cause: Option<ChannelError>,
        send_signaling_close: bool,
    ) {
        if self.disposed {
            return;
        }
        if self.terminal_cause.is_none() && cause.is_some() {
            self.terminal_cause = cause;
        }
        if self.state == ChannelState::Closing {
            return;
        }

        self.transition_to(ChannelState::Closing);
        self.connect_deadline = None;
        self.keepalive_deadline = None;
        self.paced_at = None;
        self.paced_len = 0;
        self.tx_burst_yield = false;
        self.consecutive_send_backoffs = 0;

        // Flush QUIC CONNECTION_CLOSE frame before closing ICE / TURN.
        // Preserve any transport error (such as TLS CRYPTO_ERROR) already queued by quiche.
        if let Some(conn) = self.quic_conn.as_mut()
            && !conn.is_closed()
            && conn.local_error().is_none()
        {
            let _ = conn.close(true, app_error_code, reason.as_bytes());
        }
        self.drive_quic_send_and_check();

        // Send signaling CLOSE when requested, not already sent, and the remote peer knows
        // about this session (offerer already sent OFFER, or answerer was spawned from OFFER).
        let peer_knows_session = self.initial_signal_sent || !self.offerer;
        if send_signaling_close && !self.signaling_close_sent && peer_knows_session {
            self.signaling_close_sent = true;
            let reason_code = app_error_code.min(i32::MAX as u64) as i32;
            if let Ok(close_msg) =
                SignalMessage::builder(SignalType::Close, self.session_id.clone())
                    .reason_code(reason_code)
                    .build()
            {
                let (done_tx, done_rx) = oneshot::channel();
                let _ = self.sig_send_tx.send(OutboundSignalJob {
                    message: close_msg,
                    done: Some(done_tx),
                });
                let sig_close_tx = self.sig_close_tx.clone();
                let close_wait = self.config.connect_timeout().min(SIGNALING_CLOSE_TIMEOUT);
                tokio::spawn(async move {
                    let res = match tokio::time::timeout(close_wait, done_rx).await {
                        Ok(Ok(r)) => r,
                        Ok(Err(_)) => Err(ChannelError::signaling(
                            "Signaling CLOSE sender closed before completing",
                        )),
                        Err(_) => Err(ChannelError::timeout(
                            "Signaling CLOSE timed out waiting for transport",
                        )),
                    };
                    let _ = sig_close_tx.send(Some(res));
                });
            } else {
                let _ = self.sig_close_tx.send(Some(Ok(())));
            }
        } else if !self.signaling_close_sent {
            self.signaling_close_sent = true;
            let _ = self.sig_close_tx.send(Some(Ok(())));
        }

        // Initiate ICE graceful close (sends TURN Lifetime = 0 DELETE packets).
        let now = self.ice_now();
        if let Some(agent) = self.ice_agent.as_mut() {
            self.ice_closing = true;
            agent.close(now);
            self.drive_ice();
            if self.disposed {
                return;
            }
            self.close_deadline = Some(Instant::now() + GRACEFUL_CLOSE_TIMEOUT);
        } else {
            self.finalize_disposal();
        }
    }

    fn finalize_disposal(&mut self) {
        if self.disposed {
            return;
        }
        self.disposed = true;
        self.ice_deadline = None;
        self.quic_deadline = None;
        self.keepalive_deadline = None;
        self.connect_deadline = None;
        self.close_deadline = None;
        self.paced_at = None;
        self.tx_burst_yield = false;
        self.logged_remote_candidates = None;

        let terminal_state = if self.terminal_cause.is_some() {
            ChannelState::Failed
        } else {
            ChannelState::Closed
        };

        // Structured credential-safe DEBUG close summary (never logs raw error strings/HTTP bodies).
        if enabled!(Level::DEBUG) {
            let err_code = self.terminal_cause.as_ref().map(ChannelError::code);
            let app_code = self
                .terminal_cause
                .as_ref()
                .map_or(0, ChannelError::application_error_code);
            if let Some(conn) = self.quic_conn.as_ref() {
                let stats = conn.stats();
                debug!(
                    peer = %self.remote_peer_id,
                    state = %terminal_state,
                    error_code = ?err_code,
                    app_error_code = app_code,
                    sent = stats.sent,
                    recv = stats.recv,
                    lost = stats.lost,
                    retrans = stats.retrans,
                    "DataChannel closed"
                );
            } else {
                debug!(
                    peer = %self.remote_peer_id,
                    state = %terminal_state,
                    error_code = ?err_code,
                    app_error_code = app_code,
                    "DataChannel closed"
                );
            }
        }

        if let Some(ref cause) = self.terminal_cause
            && let Ok(mut g) = self.meta.terminal_error.lock()
        {
            *g = Some(cause.clone());
        }

        // Drain any already-buffered bytes/FIN from quiche for readable streams already
        // admitted into the accept queue (bounded by max_bidi_streams + max_uni_streams)
        // before failing unfinished directions and dropping quic_conn. Limiting the drain
        // to conn.readable() avoids lazily allocating read rings for idle streams, and no
        // QUIC frames are sent afterward so MAX_STREAMS credit is never replenished.
        if let Some(conn) = self.quic_conn.as_ref()
            && !self.streams.is_empty()
        {
            let stream_ids: Vec<u64> = conn
                .readable()
                .filter(|id| self.streams.contains_key(id))
                .collect();
            for stream_id in stream_ids {
                let mut wake_reader = None;
                if let Some(shared) = self.streams.get(&stream_id).cloned()
                    && let Ok(mut guard) = shared.lock()
                    && let Some(conn) = self.quic_conn.as_mut()
                {
                    while let Some(dst) = guard.read_writable_slice(true) {
                        match conn.stream_recv(stream_id, dst) {
                            Ok((n, fin)) => {
                                if let Some(w) = guard.commit_read_bytes(n, fin) {
                                    wake_reader = Some(w);
                                }
                                if fin {
                                    break;
                                }
                            }
                            Err(quiche::Error::InvalidStreamState(_)) => {
                                if conn.stream_finished(stream_id)
                                    && let Some(w) = guard.commit_read_bytes(0, true)
                                {
                                    wake_reader = Some(w);
                                }
                                break;
                            }
                            Err(_) => break,
                        }
                    }
                }
                if let Some(w) = wake_reader {
                    w.wake();
                }
            }
        }

        // Fail all remaining unfinished streams cleanly (preserving finished EOF directions).
        let stream_err = self
            .terminal_cause
            .clone()
            .unwrap_or_else(|| ChannelError::closed("DataChannel closed"));
        for (_, shared) in self.streams.drain() {
            let (rw, ww) = shared
                .lock()
                .map(|mut g| g.fail_all(&stream_err))
                .unwrap_or((None, None));
            if let Some(w) = rw {
                w.wake();
            }
            if let Some(w) = ww {
                w.wake();
            }
        }
        self.streams_with_pending_writes.clear();
        self.ready_write_streams.clear();

        // Drop channels and sockets, cancelling and aborting all TURN-TCP tasks.
        self.streams_tx = None;
        self.dgrams_tx = None;
        self.tcp_shutdown.cancel();
        for (_, entry) in self.tcp_conns.drain() {
            entry.cancel.cancel();
            entry.task.abort();
            self.aborted_tcp_tasks.push(entry.task);
        }
        for handle in self.pending_tcp_connects.drain(..) {
            handle.abort();
            self.aborted_tcp_tasks.push(handle);
        }
        self.udp_sockets.clear();
        self.udp_index_by_addr.clear();
        self.quic_conn = None;
        self.quic_config = None;
        self.ice_agent = None;
    }

    async fn complete_teardown(&mut self) {
        if self.terminal_notified {
            return;
        }
        self.terminal_notified = true;

        for handle in self.aborted_tcp_tasks.drain(..) {
            let _ = handle.await;
        }
        // Close and drain tcp_event_rx so any already-queued TcpEvent::Connected stream
        // drops its socket before terminal state wakes when_closed().
        self.tcp_event_rx.close();
        while self.tcp_event_rx.try_recv().is_ok() {}

        let terminal_state = if self.terminal_cause.is_some() {
            ChannelState::Failed
        } else {
            ChannelState::Closed
        };
        self.transition_to(terminal_state);

        if self.ready_tx.borrow().is_none() {
            let ready_err = self
                .terminal_cause
                .clone()
                .unwrap_or_else(|| ChannelError::closed("DataChannel closed before ready"));
            let _ = self.ready_tx.send(Some(Err(ready_err)));
        }
        if !self.signaling_close_sent && self.sig_close_tx.borrow().is_none() {
            let _ = self.sig_close_tx.send(Some(Ok(())));
        }
        for waiter in self.close_waiters.drain(..) {
            let _ = waiter.send(());
        }
        if let Some(cb) = self.on_terminate.take() {
            cb();
        }
    }

    fn transition_to(&mut self, next: ChannelState) {
        if self.state != next {
            self.state = next;
            let _ = self.state_tx.send(next);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SendWireResult {
    Sent,
    WouldBlock,
    Dropped,
}

fn is_transient_send_error(err: &io::Error) -> bool {
    if err.kind() == io::ErrorKind::WouldBlock {
        return true;
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    if err.raw_os_error() == Some(55) {
        return true;
    }
    #[cfg(target_os = "linux")]
    if err.raw_os_error() == Some(105) {
        return true;
    }
    false
}

#[allow(clippy::too_many_arguments)]
fn send_wire_packet_fields(
    udp_sockets: &[(SocketAddr, Arc<UdpSocket>)],
    udp_index_by_addr: &HashMap<SocketAddr, usize>,
    cached_tx_udp_idx: &mut Option<(SocketAddr, usize)>,
    tcp_conns: &HashMap<(SocketAddr, SocketAddr), TcpConnEntry>,
    transport: RiceTransportType,
    from: SocketAddr,
    to: SocketAddr,
    data: &[u8],
) -> SendWireResult {
    match transport {
        RiceTransportType::Udp => {
            let idx = if let Some((cached_addr, cached_idx)) = *cached_tx_udp_idx
                && cached_addr == from
            {
                Some(cached_idx)
            } else {
                let found = udp_index_by_addr.get(&from).copied();
                if let Some(i) = found {
                    *cached_tx_udp_idx = Some((from, i));
                }
                found
            };
            if let Some(i) = idx
                && let Some((_, sock)) = udp_sockets.get(i)
            {
                match sock.try_send_to(data, to) {
                    Ok(_) => SendWireResult::Sent,
                    Err(ref e) if is_transient_send_error(e) => SendWireResult::WouldBlock,
                    Err(_) => SendWireResult::Dropped,
                }
            } else {
                SendWireResult::Dropped
            }
        }
        RiceTransportType::Tcp => {
            if let Some(entry) = tcp_conns.get(&(from, to)) {
                if entry.writer.send(Bytes::copy_from_slice(data)).is_ok() {
                    SendWireResult::Sent
                } else {
                    SendWireResult::Dropped
                }
            } else {
                SendWireResult::Dropped
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn send_quic_payload_fields(
    ice_agent: &mut Option<Agent>,
    ice_stream_id: usize,
    ice_component_id: usize,
    now: IceInstant,
    udp_sockets: &[(SocketAddr, Arc<UdpSocket>)],
    udp_index_by_addr: &HashMap<SocketAddr, usize>,
    cached_tx_udp_idx: &mut Option<(SocketAddr, usize)>,
    tcp_conns: &HashMap<(SocketAddr, SocketAddr), TcpConnEntry>,
    payload: &[u8],
) -> SendWireResult {
    if payload.is_empty() {
        return SendWireResult::Dropped;
    }
    let Some(agent) = ice_agent.as_mut() else {
        return SendWireResult::Dropped;
    };
    let Some(mut stream) = agent.mut_stream(ice_stream_id) else {
        return SendWireResult::Dropped;
    };
    let Some(mut comp) = stream.mut_component(ice_component_id) else {
        return SendWireResult::Dropped;
    };
    match comp.send(payload, now) {
        Ok(t) => send_wire_packet_fields(
            udp_sockets,
            udp_index_by_addr,
            cached_tx_udp_idx,
            tcp_conns,
            t.transport,
            t.from,
            t.to,
            t.data.as_ref(),
        ),
        Err(e) => {
            debug!(error = %e, "ICE component.send dropped QUIC packet");
            SendWireResult::Dropped
        }
    }
}

fn reset_timer(mut sleep: Pin<&mut Sleep>, deadline: Option<Instant>) -> bool {
    match deadline {
        Some(at) => {
            if sleep.is_elapsed() || sleep.deadline() != at {
                sleep.as_mut().reset(at);
            }
            true
        }
        None => false,
    }
}

async fn recv_any_udp(
    sockets: &[(SocketAddr, Arc<UdpSocket>)],
    preferred_idx: usize,
    buf: &mut [u8],
) -> Option<(usize, io::Result<(usize, SocketAddr)>)> {
    if sockets.is_empty() {
        std::future::pending::<()>().await;
        return None;
    }
    std::future::poll_fn(|cx| {
        let count = sockets.len();
        let start = preferred_idx.min(count - 1);
        for offset in 0..count {
            let idx = (start + offset) % count;
            let mut read_buf = tokio::io::ReadBuf::new(buf);
            match sockets[idx].1.poll_recv_from(cx, &mut read_buf) {
                Poll::Ready(Ok(peer)) => {
                    let len = read_buf.filled().len();
                    return Poll::Ready(Some((idx, Ok((len, peer)))));
                }
                Poll::Ready(Err(e)) => {
                    return Poll::Ready(Some((idx, Err(e))));
                }
                Poll::Pending => {}
            }
        }
        Poll::Pending
    })
    .await
}

fn random_ice_credentials() -> RiceCredentials {
    let mut rng = rand::rng();
    let mut gen_str = |len: usize| -> String {
        (0..len)
            .map(|_| {
                let idx = rng.random_range(0..ICE_CRED_ALPHABET.len());
                ICE_CRED_ALPHABET[idx] as char
            })
            .collect()
    };
    RiceCredentials::new(gen_str(8), gen_str(24))
}

fn random_scid() -> [u8; QUIC_SCID_LEN] {
    let mut scid = [0u8; QUIC_SCID_LEN];
    rand::rng().fill_bytes(&mut scid);
    scid
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}
