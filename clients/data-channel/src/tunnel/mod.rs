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

//! Built-in end-to-end encrypted peer-to-peer TCP port-forwarding and reverse
//! port-forwarding [`Tunnel`] over [`DataChannel`] (`boson-tunnel/1`).

/// Compact CBOR codec for tunnel signaling `app_data` (`boson-tunnel/1`).
pub mod app_data;

use std::fmt;
use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use boson_api::Id;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;
use tracing::debug;

use crate::channel::DataChannel;
use crate::config::DataChannelConfig;
use crate::error::{ChannelError, ErrorCode, Result};
use crate::ice::BoxFuture;
use crate::manager::{DataChannelManager, IncomingOffer, IncomingOffers};
use crate::stream::DataStream;

const DEFAULT_DIAL_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const TUNNEL_COPY_BUF_BYTES: usize = 32 * 1024;

/// Operating mode of a peer-to-peer [`Tunnel`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TunnelMode {
    /// Forward port forwarding (`-L`): initiating peer binds a local TCP listener and
    /// forwards each accepted connection over a QUIC stream to an upstream target dialed
    /// by the answering peer.
    Forward,
    /// Reverse port forwarding (`-R`): answering peer binds a local TCP listener and
    /// forwards each accepted connection over a QUIC stream to a local target dialed by
    /// the initiating peer.
    Reverse,
}

impl TunnelMode {
    /// Returns the compact integer wire code used in CBOR tunnel signaling `app_data`.
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Forward => 1,
            Self::Reverse => 2,
        }
    }

    /// Decodes a CBOR wire code into a [`TunnelMode`].
    pub fn from_wire_code(code: u8) -> Result<Self> {
        match code {
            1 => Ok(Self::Forward),
            2 => Ok(Self::Reverse),
            _ => Err(ChannelError::signaling(format!(
                "Unknown TunnelMode wire code: {code}"
            ))),
        }
    }
}

impl fmt::Display for TunnelMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Forward => f.write_str("FORWARD"),
            Self::Reverse => f.write_str("REVERSE"),
        }
    }
}

/// Immutable TCP host and port endpoint used for [`Tunnel`] bind addresses and dial targets.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TunnelEndpoint {
    host: String,
    port: u16,
}

impl TunnelEndpoint {
    /// Localhost IPv4 loopback address (`127.0.0.1`).
    pub const LOCALHOST: &'static str = "127.0.0.1";

    /// Maximum UTF-8 byte length of a host string so CBOR `app_data` fits inside signaling.
    pub const MAX_HOST_BYTES: usize = 192;

    /// Creates a [`TunnelEndpoint`] with the given host and TCP port (`0..=65535`).
    /// Port `0` is valid for listener bind endpoints (OS-assigned ephemeral port).
    pub fn new(host: impl AsRef<str>, port: u16) -> Result<Self> {
        let trimmed = host.as_ref().trim();
        if trimmed.is_empty() || trimmed.len() > Self::MAX_HOST_BYTES {
            return Err(ChannelError::invalid_input(format!(
                "host length must be between 1 and {} UTF-8 bytes",
                Self::MAX_HOST_BYTES
            )));
        }
        Ok(Self {
            host: trimmed.to_owned(),
            port,
        })
    }

    /// Creates an endpoint targeting or binding `127.0.0.1` on `port`.
    pub fn localhost(port: u16) -> Self {
        Self {
            host: Self::LOCALHOST.to_owned(),
            port,
        }
    }

    /// Creates a listener bind endpoint using an OS-assigned ephemeral port (`0`) on `host`.
    pub fn ephemeral(host: impl AsRef<str>) -> Result<Self> {
        Self::new(host, 0)
    }

    /// Creates a listener bind endpoint using an OS-assigned ephemeral port (`0`) on `127.0.0.1`.
    pub fn ephemeral_localhost() -> Self {
        Self::localhost(0)
    }

    /// Creates a [`TunnelEndpoint`] from a concrete [`SocketAddr`].
    pub fn from_socket_addr(addr: SocketAddr) -> Self {
        Self {
            host: addr.ip().to_string(),
            port: addr.port(),
        }
    }

    /// Returns the host or IP address string.
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Returns the TCP port (`0..=65535`).
    pub const fn port(&self) -> u16 {
        self.port
    }

    /// Returns `true` when `port == 0` (OS-assigned ephemeral bind port).
    pub const fn is_ephemeral(&self) -> bool {
        self.port == 0
    }

    /// Validates that this endpoint has a concrete dialable port (`1..=65535`).
    pub fn require_connectable(&self) -> Result<&Self> {
        if self.port == 0 {
            return Err(ChannelError::invalid_input(format!(
                "Connectable target endpoint requires port 1..=65535: {self}"
            )));
        }
        Ok(self)
    }
}

impl fmt::Display for TunnelEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.host.contains(':') && !self.host.starts_with('[') {
            write!(f, "[{}]:{}", self.host, self.port)
        } else {
            write!(f, "{}:{}", self.host, self.port)
        }
    }
}

/// Describes an incoming [`Tunnel`] request presented to a [`TunnelAuthorizer`] before any
/// ICE, TURN, or QUIC negotiation begins on the answering peer.
#[derive(Debug, Clone)]
pub struct TunnelRequest {
    remote_peer_id: Id,
    session_id: String,
    mode: TunnelMode,
    requested_endpoint: Option<TunnelEndpoint>,
    default_config: DataChannelConfig,
    cancel_token: CancellationToken,
}

impl TunnelRequest {
    /// Returns the initiating remote peer's Boson [`Id`].
    pub fn remote_peer_id(&self) -> Id {
        self.remote_peer_id
    }

    /// Returns the signaling session identifier.
    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    /// Returns the requested [`TunnelMode`].
    pub const fn mode(&self) -> TunnelMode {
        self.mode
    }

    /// Returns the endpoint requested by the remote peer, or `None` if the remote peer
    /// deferred endpoint selection to local policy.
    pub fn requested_endpoint(&self) -> Option<&TunnelEndpoint> {
        self.requested_endpoint.as_ref()
    }

    /// Returns the default [`DataChannelConfig`] of the receiving [`DataChannelManager`].
    pub fn default_config(&self) -> &DataChannelConfig {
        &self.default_config
    }

    /// Returns a [`CancellationToken`] that fires if the underlying offer is cancelled
    /// before authorization finishes (useful for dismissing interactive UI prompts).
    pub fn cancellation_token(&self) -> CancellationToken {
        self.cancel_token.clone()
    }

    /// Returns `true` if the underlying offer has been cancelled.
    pub fn is_cancelled(&self) -> bool {
        self.cancel_token.is_cancelled()
    }
}

/// Authorization outcome returned by a [`TunnelAuthorizer`] for an incoming [`TunnelRequest`].
#[derive(Debug, Clone)]
pub struct TunnelDecision {
    approved: bool,
    local_endpoint: Option<TunnelEndpoint>,
    channel_config: Option<DataChannelConfig>,
    reason_code: i32,
}

impl TunnelDecision {
    /// Approves the tunnel request using `local_endpoint` on the answering peer:
    /// - For [`TunnelMode::Forward`]: the concrete upstream target (`port 1..=65535`) to dial.
    /// - For [`TunnelMode::Reverse`]: the local bind address/port (`0..=65535`) to listen on.
    pub fn approve(local_endpoint: TunnelEndpoint) -> Self {
        Self {
            approved: true,
            local_endpoint: Some(local_endpoint),
            channel_config: None,
            reason_code: 0,
        }
    }

    /// Approves the tunnel request with an explicit [`DataChannelConfig`] override
    /// (the tunnel ALPN `boson-tunnel/1` is applied automatically).
    pub fn approve_with_config(
        local_endpoint: TunnelEndpoint,
        channel_config: DataChannelConfig,
    ) -> Self {
        Self {
            approved: true,
            local_endpoint: Some(local_endpoint),
            channel_config: Some(channel_config),
            reason_code: 0,
        }
    }

    /// Rejects the tunnel request with [`Tunnel::REASON_REJECTED`].
    pub const fn reject_default() -> Self {
        Self {
            approved: false,
            local_endpoint: None,
            channel_config: None,
            reason_code: Tunnel::REASON_REJECTED,
        }
    }

    /// Rejects the tunnel request with a positive application-defined rejection reason code.
    pub fn reject(reason_code: i32) -> Result<Self> {
        if reason_code <= 0 {
            return Err(ChannelError::invalid_input(
                "rejection reason_code must be positive",
            ));
        }
        Ok(Self {
            approved: false,
            local_endpoint: None,
            channel_config: None,
            reason_code,
        })
    }

    /// Returns `true` if approved.
    pub const fn is_approved(&self) -> bool {
        self.approved
    }

    /// Returns the local endpoint when approved.
    pub fn local_endpoint(&self) -> Option<&TunnelEndpoint> {
        self.local_endpoint.as_ref()
    }

    /// Returns the optional per-channel [`DataChannelConfig`] override.
    pub fn channel_config(&self) -> Option<&DataChannelConfig> {
        self.channel_config.as_ref()
    }

    /// Returns the positive rejection reason code when rejected, or `0` when approved.
    pub const fn reason_code(&self) -> i32 {
        self.reason_code
    }
}

/// Authorizes incoming [`TunnelRequest`]s before ICE, TURN, or QUIC negotiation begins.
///
/// Implemented by [`TunnelPolicy`] for preset allowlists and by any async closure
/// `Fn(TunnelRequest) -> impl Future<Output = TunnelDecision> + Send + 'static` for
/// interactive consent prompts.
pub trait TunnelAuthorizer: Send + Sync {
    /// Evaluates `request` and returns the [`TunnelDecision`].
    fn authorize(&self, request: TunnelRequest) -> BoxFuture<'_, TunnelDecision>;
}

impl<F, Fut> TunnelAuthorizer for F
where
    F: Fn(TunnelRequest) -> Fut + Send + Sync,
    Fut: Future<Output = TunnelDecision> + Send + 'static,
{
    fn authorize(&self, request: TunnelRequest) -> BoxFuture<'_, TunnelDecision> {
        Box::pin((self)(request))
    }
}

#[derive(Debug, Clone)]
struct PolicyRule {
    peer_id: Option<Id>,
    mode: TunnelMode,
    endpoint: TunnelEndpoint,
}

/// Preset allowlist [`TunnelAuthorizer`] matching incoming [`TunnelMode::Forward`] and
/// [`TunnelMode::Reverse`] requests against explicitly configured rules.
///
/// Unmatched requests are rejected with [`Tunnel::REASON_UNAUTHORIZED`]. When a peer omits
/// `requested_endpoint`, the first matching rule (preferring peer-specific rules over
/// wildcard-peer rules) supplies the local endpoint.
#[derive(Debug, Clone)]
pub struct TunnelPolicy {
    rules: Vec<PolicyRule>,
    channel_config: Option<DataChannelConfig>,
}

impl TunnelPolicy {
    /// Starts building a [`TunnelPolicy`].
    pub fn builder() -> TunnelPolicyBuilder {
        TunnelPolicyBuilder::default()
    }

    fn match_rule(
        &self,
        peer_id: Id,
        mode: TunnelMode,
        requested: Option<&TunnelEndpoint>,
    ) -> Option<&PolicyRule> {
        let mut wildcard_fallback: Option<&PolicyRule> = None;
        for rule in &self.rules {
            if rule.mode != mode {
                continue;
            }
            let peer_specific = rule.peer_id.is_some();
            if let Some(allowed_peer) = rule.peer_id
                && allowed_peer != peer_id
            {
                continue;
            }
            if let Some(req_ep) = requested
                && &rule.endpoint != req_ep
            {
                continue;
            }
            if peer_specific {
                return Some(rule);
            }
            if wildcard_fallback.is_none() {
                wildcard_fallback = Some(rule);
            }
        }
        wildcard_fallback
    }
}

impl TunnelAuthorizer for TunnelPolicy {
    fn authorize(&self, request: TunnelRequest) -> BoxFuture<'_, TunnelDecision> {
        let decision = match self.match_rule(
            request.remote_peer_id(),
            request.mode(),
            request.requested_endpoint(),
        ) {
            None => TunnelDecision {
                approved: false,
                local_endpoint: None,
                channel_config: None,
                reason_code: Tunnel::REASON_UNAUTHORIZED,
            },
            Some(rule) => match &self.channel_config {
                Some(cfg) => {
                    TunnelDecision::approve_with_config(rule.endpoint.clone(), cfg.clone())
                }
                None => TunnelDecision::approve(rule.endpoint.clone()),
            },
        };
        Box::pin(async move { decision })
    }
}

/// Builder for immutable [`TunnelPolicy`] allowlists.
#[derive(Debug, Default)]
pub struct TunnelPolicyBuilder {
    rules: Vec<PolicyRule>,
    channel_config: Option<DataChannelConfig>,
}

impl TunnelPolicyBuilder {
    /// Allows any peer to forward connections to `target` (`port 1..=65535`).
    pub fn allow_forward(mut self, target: TunnelEndpoint) -> Result<Self> {
        target.require_connectable()?;
        self.rules.push(PolicyRule {
            peer_id: None,
            mode: TunnelMode::Forward,
            endpoint: target,
        });
        Ok(self)
    }

    /// Allows only `peer_id` to forward connections to `target` (`port 1..=65535`).
    pub fn allow_forward_for_peer(mut self, peer_id: Id, target: TunnelEndpoint) -> Result<Self> {
        target.require_connectable()?;
        self.rules.push(PolicyRule {
            peer_id: Some(peer_id),
            mode: TunnelMode::Forward,
            endpoint: target,
        });
        Ok(self)
    }

    /// Allows any peer to establish a reverse tunnel bound to `bind_endpoint` (`port 0..=65535`).
    pub fn allow_reverse(mut self, bind_endpoint: TunnelEndpoint) -> Self {
        self.rules.push(PolicyRule {
            peer_id: None,
            mode: TunnelMode::Reverse,
            endpoint: bind_endpoint,
        });
        self
    }

    /// Allows only `peer_id` to establish a reverse tunnel bound to `bind_endpoint` (`port 0..=65535`).
    pub fn allow_reverse_for_peer(mut self, peer_id: Id, bind_endpoint: TunnelEndpoint) -> Self {
        self.rules.push(PolicyRule {
            peer_id: Some(peer_id),
            mode: TunnelMode::Reverse,
            endpoint: bind_endpoint,
        });
        self
    }

    /// Sets an optional [`DataChannelConfig`] override applied to tunnels approved by this policy.
    pub fn channel_config(mut self, config: DataChannelConfig) -> Self {
        self.channel_config = Some(config);
        self
    }

    /// Builds the immutable [`TunnelPolicy`].
    pub fn build(self) -> TunnelPolicy {
        TunnelPolicy {
            rules: self.rules,
            channel_config: self.channel_config,
        }
    }
}

struct TunnelInner {
    mode: TunnelMode,
    remote_peer_id: Id,
    channel: DataChannel,
    local_endpoint: TunnelEndpoint,
    remote_endpoint: Option<TunnelEndpoint>,
    active_connections: Arc<AtomicUsize>,
    close_token: CancellationToken,
    closed: AtomicBool,
    closed_done_rx: watch::Receiver<bool>,
}

/// End-to-end encrypted peer-to-peer TCP port-forwarding and reverse port-forwarding tunnel
/// built on [`DataChannel`] and [`DataStream`].
///
/// Each `Tunnel` uses a single [`DataChannel`] negotiated with ALPN [`Self::ALPN`] and maps
/// each forwarded TCP connection 1:1 onto an independent bidirectional QUIC [`DataStream`].
#[derive(Clone)]
pub struct Tunnel {
    inner: Arc<TunnelInner>,
}

impl fmt::Debug for Tunnel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Tunnel")
            .field("mode", &self.inner.mode)
            .field("remote_peer_id", &self.inner.remote_peer_id)
            .field("local_endpoint", &self.inner.local_endpoint)
            .field("remote_endpoint", &self.inner.remote_endpoint)
            .field("active_connections", &self.active_connection_count())
            .field("closed", &self.is_closed())
            .finish()
    }
}

impl Tunnel {
    /// QUIC ALPN protocol identifier used by Boson P2P tunnels.
    pub const ALPN: &'static str = "boson-tunnel/1";

    /// Generic or user-denied rejection reason code sent in signaling `CLOSE`.
    pub const REASON_REJECTED: i32 = 1;

    /// Rejection reason code when the peer or requested endpoint is not authorized by policy.
    pub const REASON_UNAUTHORIZED: i32 = 2;

    /// Rejection reason code for non-tunnel ALPN or malformed tunnel signaling `app_data`.
    pub const REASON_INVALID_REQUEST: i32 = 3;

    /// Rejection reason code when a reverse tunnel fails to bind its local TCP listener.
    pub const REASON_BIND_FAILED: i32 = 4;

    /// QUIC stream reset error code for unexpected unidirectional or unsupported streams.
    pub const STREAM_ERR_UNSUPPORTED: u64 = 1;

    /// QUIC stream reset error code when dialing the local upstream TCP target fails.
    pub const STREAM_ERR_CONNECT_FAILED: u64 = 2;

    /// QUIC stream reset error code for local TCP I/O or tunnel shutdown errors.
    pub const STREAM_ERR_IO: u64 = 3;

    /// Opens a forward port-forwarding tunnel ([`TunnelMode::Forward`], `-L` style) using
    /// `manager`'s default [`DataChannelConfig`].
    pub async fn open_forward(
        manager: &DataChannelManager,
        remote_peer_id: Id,
        local_bind: TunnelEndpoint,
        remote_target: Option<TunnelEndpoint>,
    ) -> Result<Self> {
        Self::open_forward_with_config(
            manager,
            remote_peer_id,
            local_bind,
            remote_target,
            manager.config().clone(),
        )
        .await
    }

    /// Opens a forward port-forwarding tunnel ([`TunnelMode::Forward`], `-L` style) with an
    /// explicit [`DataChannelConfig`] override (ALPN [`Self::ALPN`] is applied automatically).
    ///
    /// Dropping the returned future before completion automatically drops the bound local
    /// TCP listener and cancels/closes the underlying [`DataChannel`].
    pub async fn open_forward_with_config(
        manager: &DataChannelManager,
        remote_peer_id: Id,
        local_bind: TunnelEndpoint,
        remote_target: Option<TunnelEndpoint>,
        channel_config: DataChannelConfig,
    ) -> Result<Self> {
        if let Some(ref target) = remote_target {
            target.require_connectable()?;
        }
        let offer_app_data = app_data::encode_offer(TunnelMode::Forward, remote_target.as_ref())?;
        let effective_cfg = channel_config.to_builder().alpn(Self::ALPN).build()?;

        // Bind local listener exclusively before opening the DataChannel; dropping this future
        // on cancellation automatically drops `listener` and closes the socket.
        let (listener, actual_local) = bind_exclusive_listener(&local_bind).await?;

        let channel = manager
            .open_channel(remote_peer_id)
            .config(effective_cfg)
            .app_data(offer_app_data)
            .await?;

        Ok(Self::start_listener_tunnel(
            TunnelMode::Forward,
            remote_peer_id,
            channel,
            listener,
            actual_local,
            remote_target,
        ))
    }

    /// Opens a reverse port-forwarding tunnel ([`TunnelMode::Reverse`], `-R` style) using
    /// `manager`'s default [`DataChannelConfig`].
    pub async fn open_reverse(
        manager: &DataChannelManager,
        remote_peer_id: Id,
        local_target: TunnelEndpoint,
        remote_bind: Option<TunnelEndpoint>,
    ) -> Result<Self> {
        Self::open_reverse_with_config(
            manager,
            remote_peer_id,
            local_target,
            remote_bind,
            manager.config().clone(),
        )
        .await
    }

    /// Opens a reverse port-forwarding tunnel ([`TunnelMode::Reverse`], `-R` style) with an
    /// explicit [`DataChannelConfig`] override (ALPN [`Self::ALPN`] is applied automatically).
    ///
    /// Strictly requires the remote peer's `ANSWER` `app_data` to carry a concrete bound
    /// endpoint (`port 1..=65535`); otherwise closes the channel and returns
    /// [`ErrorCode::SignalingError`].
    pub async fn open_reverse_with_config(
        manager: &DataChannelManager,
        remote_peer_id: Id,
        local_target: TunnelEndpoint,
        remote_bind: Option<TunnelEndpoint>,
        channel_config: DataChannelConfig,
    ) -> Result<Self> {
        local_target.require_connectable()?;
        let offer_app_data = app_data::encode_offer(TunnelMode::Reverse, remote_bind.as_ref())?;
        let effective_cfg = channel_config.to_builder().alpn(Self::ALPN).build()?;

        let channel = manager
            .open_channel(remote_peer_id)
            .config(effective_cfg)
            .app_data(offer_app_data)
            .await?;

        let Some(answer_bytes) = channel.remote_app_data() else {
            let _ = channel.close(0, "missing tunnel answer app_data").await;
            return Err(ChannelError::signaling(
                "Reverse tunnel ANSWER missing bound endpoint app_data",
            ));
        };
        let answer = match app_data::decode_answer(&answer_bytes) {
            Ok(a) => a,
            Err(err) => {
                let _ = channel.close(0, "invalid tunnel answer app_data").await;
                return Err(err);
            }
        };
        let Some(bound_remote) = answer.bound_endpoint else {
            let _ = channel
                .close(0, "missing reverse tunnel bound endpoint")
                .await;
            return Err(ChannelError::signaling(
                "Reverse tunnel ANSWER missing confirmed bound endpoint",
            ));
        };

        Ok(Self::start_dialer_tunnel(
            TunnelMode::Reverse,
            remote_peer_id,
            channel,
            local_target,
            Some(bound_remote),
        ))
    }

    /// Authorizes and accepts a single incoming [`IncomingOffer`] using `authorizer`.
    ///
    /// Designed to compose cleanly when multiplexing multiple ALPNs on a single
    /// [`DataChannelManager`]: inspect `offer.alpn() == Tunnel::ALPN` in your accept loop
    /// and spawn `Tunnel::handle_incoming_offer(offer, authorizer.clone())` for tunnel offers.
    /// Non-tunnel offers or malformed tunnel `app_data` passed directly to this function are
    /// rejected with [`Self::REASON_INVALID_REQUEST`].
    pub async fn handle_incoming_offer(
        offer: IncomingOffer,
        authorizer: Arc<dyn TunnelAuthorizer>,
    ) -> Result<Self> {
        if offer.alpn() != Self::ALPN {
            let _ = offer.reject(Self::REASON_INVALID_REQUEST).await;
            return Err(ChannelError::signaling(
                "Incoming offer ALPN is not boson-tunnel/1",
            ));
        }

        let parsed = match offer.app_data() {
            Some(raw) => match app_data::decode_offer(raw) {
                Ok(p) => p,
                Err(err) => {
                    debug!(
                        peer = %offer.remote_peer_id(),
                        error = %err,
                        "Rejecting malformed tunnel offer"
                    );
                    let _ = offer.reject(Self::REASON_INVALID_REQUEST).await;
                    return Err(err);
                }
            },
            None => {
                let _ = offer.reject(Self::REASON_INVALID_REQUEST).await;
                return Err(ChannelError::signaling(
                    "Tunnel offer missing required app_data",
                ));
            }
        };

        let remote_peer_id = offer.remote_peer_id();
        let default_config = offer.default_config().clone();
        let cancel_token = offer.cancellation_token();
        let request = TunnelRequest {
            remote_peer_id,
            session_id: offer.session_id().to_owned(),
            mode: parsed.mode,
            requested_endpoint: parsed.requested_endpoint,
            default_config: default_config.clone(),
            cancel_token: cancel_token.clone(),
        };

        let decision = tokio::select! {
            biased;
            _ = cancel_token.cancelled() => {
                return Err(ChannelError::closed("Incoming tunnel offer was cancelled"));
            }
            dec = authorizer.authorize(request) => dec,
        };

        if cancel_token.is_cancelled() {
            return Err(ChannelError::closed("Incoming tunnel offer was cancelled"));
        }

        if !decision.is_approved() {
            let reason = if decision.reason_code() > 0 {
                decision.reason_code()
            } else {
                Self::REASON_REJECTED
            };
            let _ = offer.reject(reason).await;
            return Err(ChannelError::rejected(
                reason,
                format!("Tunnel offer rejected locally (reason={reason})"),
            ));
        }

        let Some(local_endpoint) = decision.local_endpoint().cloned() else {
            let _ = offer.reject(Self::REASON_INVALID_REQUEST).await;
            return Err(ChannelError::invalid_input(
                "Approved TunnelDecision missing local_endpoint",
            ));
        };

        if parsed.mode == TunnelMode::Forward && local_endpoint.port() == 0 {
            let _ = offer.reject(Self::REASON_INVALID_REQUEST).await;
            return Err(ChannelError::invalid_input(
                "FORWARD tunnel decision requires concrete local target port 1..=65535",
            ));
        }

        let base_cfg = decision.channel_config().cloned().unwrap_or(default_config);
        let effective_cfg = base_cfg.to_builder().alpn(Self::ALPN).build()?;

        match parsed.mode {
            TunnelMode::Forward => {
                let channel = offer.accept().config(effective_cfg).await?;
                Ok(Self::start_dialer_tunnel(
                    TunnelMode::Forward,
                    remote_peer_id,
                    channel,
                    local_endpoint,
                    None,
                ))
            }
            TunnelMode::Reverse => {
                let (listener, actual_local) = match bind_exclusive_listener(&local_endpoint).await
                {
                    Ok(pair) => pair,
                    Err(err) => {
                        debug!(
                            peer = %remote_peer_id,
                            bind = %local_endpoint,
                            error = %err,
                            "Reverse tunnel bind failed"
                        );
                        let _ = offer.reject(Self::REASON_BIND_FAILED).await;
                        return Err(err);
                    }
                };
                if cancel_token.is_cancelled() {
                    drop(listener);
                    return Err(ChannelError::closed(
                        "Incoming reverse tunnel offer cancelled during bind",
                    ));
                }
                let answer_app_data = match app_data::encode_answer(Some(&actual_local)) {
                    Ok(bytes) => bytes,
                    Err(err) => {
                        drop(listener);
                        let _ = offer.reject(Self::REASON_BIND_FAILED).await;
                        return Err(err);
                    }
                };

                let channel = offer
                    .accept()
                    .config(effective_cfg)
                    .answer_app_data(answer_app_data)
                    .await?;

                Ok(Self::start_listener_tunnel(
                    TunnelMode::Reverse,
                    remote_peer_id,
                    channel,
                    listener,
                    actual_local,
                    None,
                ))
            }
        }
    }

    /// Spawns a background task that consumes all offers from `incoming`, authorizes each
    /// with `authorizer` via [`Self::handle_incoming_offer`], and yields established
    /// [`Tunnel`] instances on the returned channel.
    pub fn serve_incoming(
        mut incoming: IncomingOffers,
        authorizer: Arc<dyn TunnelAuthorizer>,
    ) -> mpsc::UnboundedReceiver<Self> {
        let (tx, rx) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            while let Some(offer) = incoming.recv().await {
                let auth = authorizer.clone();
                let tx_clone = tx.clone();
                tokio::spawn(async move {
                    if let Ok(tunnel) = Self::handle_incoming_offer(offer, auth).await
                        && tx_clone.send(tunnel.clone()).is_err()
                    {
                        tunnel.close().await;
                    }
                });
            }
        });
        rx
    }

    /// Returns this tunnel's [`TunnelMode`].
    pub fn mode(&self) -> TunnelMode {
        self.inner.mode
    }

    /// Returns the remote Boson peer ID.
    pub fn remote_peer_id(&self) -> Id {
        self.inner.remote_peer_id
    }

    /// Returns a reference to the underlying [`DataChannel`].
    pub fn channel(&self) -> &DataChannel {
        &self.inner.channel
    }

    /// Returns the concrete local endpoint owned by this side of the tunnel:
    /// - Listener side (`Forward` initiator or `Reverse` acceptor): bound TCP listen address/port.
    /// - Dialer side (`Forward` acceptor or `Reverse` initiator): local upstream target dialed.
    pub fn local_endpoint(&self) -> &TunnelEndpoint {
        &self.inner.local_endpoint
    }

    /// Returns the remote endpoint associated with this tunnel, if known:
    /// - `Forward` initiator: requested remote target (or `None` if omitted).
    /// - `Reverse` initiator: concrete remote bound endpoint reported in `ANSWER`.
    /// - Answering peer: `None`.
    pub fn remote_endpoint(&self) -> Option<&TunnelEndpoint> {
        self.inner.remote_endpoint.as_ref()
    }

    /// Returns the number of currently active forwarded TCP connections.
    pub fn active_connection_count(&self) -> usize {
        self.inner.active_connections.load(Ordering::Acquire)
    }

    /// Returns `true` once this tunnel has started or completed closing.
    pub fn is_closed(&self) -> bool {
        self.inner.closed.load(Ordering::Acquire)
    }

    /// Waits until this tunnel has released its local TCP listener/connections and its
    /// underlying [`DataChannel`] has closed.
    pub async fn when_closed(&self) {
        let mut rx = self.inner.closed_done_rx.clone();
        while !*rx.borrow_and_update() {
            if rx.changed().await.is_err() {
                break;
            }
        }
    }

    /// Gracefully closes this tunnel, stopping its local TCP listener (if any), aborting
    /// active forwarded sockets, and closing the underlying [`DataChannel`].
    pub async fn close(&self) {
        self.inner.closed.store(true, Ordering::Release);
        self.inner.close_token.cancel();
        if !self.inner.channel.is_closed() {
            let _ = self.inner.channel.close(0, "tunnel closed").await;
        }
        self.when_closed().await;
    }

    fn start_listener_tunnel(
        mode: TunnelMode,
        remote_peer_id: Id,
        channel: DataChannel,
        listener: TcpListener,
        local_endpoint: TunnelEndpoint,
        remote_endpoint: Option<TunnelEndpoint>,
    ) -> Self {
        let active_connections = Arc::new(AtomicUsize::new(0));
        let close_token = CancellationToken::new();
        let (closed_done_tx, closed_done_rx) = watch::channel(false);

        let inner = Arc::new(TunnelInner {
            mode,
            remote_peer_id,
            channel: channel.clone(),
            local_endpoint,
            remote_endpoint,
            active_connections: active_connections.clone(),
            close_token: close_token.clone(),
            closed: AtomicBool::new(false),
            closed_done_rx,
        });

        // Monitor channel closure and reject any unexpected remote-initiated streams.
        let mon_inner = inner.clone();
        let mon_channel = channel.clone();
        let mon_token = close_token.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = mon_token.cancelled() => break,
                    _ = mon_channel.when_closed() => {
                        mon_inner.closed.store(true, Ordering::Release);
                        mon_token.cancel();
                        break;
                    }
                    stream_opt = mon_channel.accept_stream() => {
                        match stream_opt {
                            Some(stream) => {
                                stream.reset(Self::STREAM_ERR_UNSUPPORTED);
                            }
                            None => {
                                mon_inner.closed.store(true, Ordering::Release);
                                mon_token.cancel();
                                break;
                            }
                        }
                    }
                }
            }
        });

        // Listener accept loop owns `listener` directly so cancelling `close_token` immediately
        // drops `listener` (releasing the TCP port) before marking `closed_done_tx = true`.
        let accept_inner = inner.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = close_token.cancelled() => break,
                    accept_res = listener.accept() => {
                        match accept_res {
                            Ok((tcp, _peer)) => {
                                let _ = tcp.set_nodelay(true);
                                let ch = channel.clone();
                                let count = active_connections.clone();
                                let token = close_token.clone();
                                tokio::spawn(async move {
                                    let _guard = ActiveConnGuard::new(count);
                                    let stream = tokio::select! {
                                        biased;
                                        _ = token.cancelled() => return,
                                        res = ch.open_stream() => match res {
                                            Ok(s) => s,
                                            Err(err) => {
                                                debug!(
                                                    peer = %remote_peer_id,
                                                    error = %err,
                                                    "Failed to open tunnel DataStream"
                                                );
                                                return;
                                            }
                                        },
                                    };
                                    bridge_tcp_and_stream(tcp, stream, token).await;
                                });
                            }
                            Err(err) => {
                                debug!(
                                    peer = %remote_peer_id,
                                    error = %err,
                                    "Tunnel TCP accept error"
                                );
                                tokio::time::sleep(Duration::from_millis(20)).await;
                            }
                        }
                    }
                }
            }
            drop(listener);
            accept_inner.closed.store(true, Ordering::Release);
            let _ = closed_done_tx.send(true);
        });

        Self { inner }
    }

    fn start_dialer_tunnel(
        mode: TunnelMode,
        remote_peer_id: Id,
        channel: DataChannel,
        local_target: TunnelEndpoint,
        remote_endpoint: Option<TunnelEndpoint>,
    ) -> Self {
        let active_connections = Arc::new(AtomicUsize::new(0));
        let close_token = CancellationToken::new();
        let (closed_done_tx, closed_done_rx) = watch::channel(false);

        let inner = Arc::new(TunnelInner {
            mode,
            remote_peer_id,
            channel: channel.clone(),
            local_endpoint: local_target.clone(),
            remote_endpoint,
            active_connections: active_connections.clone(),
            close_token: close_token.clone(),
            closed: AtomicBool::new(false),
            closed_done_rx,
        });

        let dial_inner = inner.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = close_token.cancelled() => break,
                    _ = channel.when_closed() => {
                        dial_inner.closed.store(true, Ordering::Release);
                        close_token.cancel();
                        break;
                    }
                    stream_opt = channel.accept_stream() => {
                        let Some(stream) = stream_opt else {
                            dial_inner.closed.store(true, Ordering::Release);
                            close_token.cancel();
                            break;
                        };
                        if !stream.is_bidirectional() {
                            stream.reset(Self::STREAM_ERR_UNSUPPORTED);
                            continue;
                        }
                        let target = local_target.clone();
                        let count = active_connections.clone();
                        let token = close_token.clone();
                        tokio::spawn(async move {
                            let dial_fut = timeout(
                                DEFAULT_DIAL_CONNECT_TIMEOUT,
                                TcpStream::connect((target.host(), target.port())),
                            );
                            let tcp = tokio::select! {
                                biased;
                                _ = token.cancelled() => {
                                    stream.reset(Self::STREAM_ERR_IO);
                                    return;
                                }
                                res = dial_fut => match res {
                                    Ok(Ok(sock)) => sock,
                                    Ok(Err(err)) => {
                                        debug!(
                                            peer = %remote_peer_id,
                                            target = %target,
                                            error = %err,
                                            "Tunnel upstream dial failed"
                                        );
                                        stream.reset(Self::STREAM_ERR_CONNECT_FAILED);
                                        return;
                                    }
                                    Err(_) => {
                                        debug!(
                                            peer = %remote_peer_id,
                                            target = %target,
                                            "Tunnel upstream dial timed out"
                                        );
                                        stream.reset(Self::STREAM_ERR_CONNECT_FAILED);
                                        return;
                                    }
                                },
                            };
                            let _ = tcp.set_nodelay(true);
                            let _guard = ActiveConnGuard::new(count);
                            bridge_tcp_and_stream(tcp, stream, token).await;
                        });
                    }
                }
            }
            dial_inner.closed.store(true, Ordering::Release);
            let _ = closed_done_tx.send(true);
        });

        Self { inner }
    }
}

async fn bind_exclusive_listener(
    bind_endpoint: &TunnelEndpoint,
) -> Result<(TcpListener, TunnelEndpoint)> {
    let listener = TcpListener::bind((bind_endpoint.host(), bind_endpoint.port()))
        .await
        .map_err(|e| {
            ChannelError::with_source(
                ErrorCode::IoError,
                format!("Failed to bind local tunnel listener on {bind_endpoint}: {e}"),
                e,
            )
        })?;
    let local_addr = listener.local_addr().map_err(|e| {
        ChannelError::with_source(
            ErrorCode::IoError,
            format!("Failed to read bound tunnel address on {bind_endpoint}: {e}"),
            e,
        )
    })?;
    let actual = TunnelEndpoint::new(bind_endpoint.host(), local_addr.port())?;
    Ok((listener, actual))
}

async fn copy_with_buf<R, W>(reader: &mut R, writer: &mut W) -> std::io::Result<u64>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; TUNNEL_COPY_BUF_BYTES];
    let mut total = 0u64;
    loop {
        let n = reader.read(&mut buf).await?;
        if n == 0 {
            return Ok(total);
        }
        writer.write_all(&buf[..n]).await?;
        total += n as u64;
    }
}

async fn bridge_tcp_and_stream(
    mut tcp: TcpStream,
    stream: DataStream,
    close_token: CancellationToken,
) {
    let (mut tcp_read, mut tcp_write) = tcp.split();
    let (mut stream_read, mut stream_write) = stream.into_split();

    let mut tcp_to_stream_done = false;
    let mut stream_to_tcp_done = false;
    let mut errored = false;

    {
        let tcp_to_stream = async {
            let res = copy_with_buf(&mut tcp_read, &mut stream_write).await;
            if res.is_ok() {
                let _ = stream_write.shutdown().await;
            }
            res
        };

        let stream_to_tcp = async {
            let res = copy_with_buf(&mut stream_read, &mut tcp_write).await;
            if res.is_ok() {
                let _ = tcp_write.shutdown().await;
            }
            res
        };

        tokio::pin!(tcp_to_stream);
        tokio::pin!(stream_to_tcp);

        while !tcp_to_stream_done || !stream_to_tcp_done {
            tokio::select! {
                biased;
                _ = close_token.cancelled() => {
                    errored = true;
                    break;
                }
                res = &mut tcp_to_stream, if !tcp_to_stream_done => {
                    tcp_to_stream_done = true;
                    if res.is_err() {
                        errored = true;
                        break;
                    }
                }
                res = &mut stream_to_tcp, if !stream_to_tcp_done => {
                    stream_to_tcp_done = true;
                    if res.is_err() {
                        errored = true;
                        break;
                    }
                }
            }
        }
    }

    if errored {
        if !tcp_to_stream_done {
            stream_write.reset(Tunnel::STREAM_ERR_IO);
        }
        if !stream_to_tcp_done {
            stream_read.stop_sending(Tunnel::STREAM_ERR_IO);
        }
    }
}

struct ActiveConnGuard {
    counter: Arc<AtomicUsize>,
}

impl ActiveConnGuard {
    fn new(counter: Arc<AtomicUsize>) -> Self {
        counter.fetch_add(1, Ordering::AcqRel);
        Self { counter }
    }
}

impl Drop for ActiveConnGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}
