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

//! Configuration, lifecycle state, and congestion control types for Boson DataChannel.

use std::fmt;
use std::net::IpAddr;
use std::time::Duration;

use crate::error::{ChannelError, Result};
use crate::signal::{DEFAULT_ALPN, MAX_ALPN_BYTES};

/// Lifecycle state of a DataChannel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ChannelState {
    /// Channel created, awaiting ICE server fetch and initial local setup.
    New,
    /// Gathering ICE candidates and exchanging Offer/Answer over signaling.
    Signaling,
    /// Performing ICE connectivity checks to nominate a direct or relayed pair.
    IceConnecting,
    /// ICE pair nominated; executing the QUIC TLS 1.3 mutual-authentication handshake.
    QuicHandshaking,
    /// QUIC handshake and peer authentication succeeded; streams and datagrams are open.
    Connected,
    /// Graceful QUIC close and TURN deallocation in progress.
    Closing,
    /// Channel has terminated and released all sockets and handles.
    Closed,
    /// Channel failed before or during connection.
    Failed,
}

impl ChannelState {
    /// Returns `true` if this state is terminal ([`Self::Closed`] or [`Self::Failed`]).
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Closed | Self::Failed)
    }
}

impl fmt::Display for ChannelState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::New => "NEW",
            Self::Signaling => "SIGNALING",
            Self::IceConnecting => "ICE_CONNECTING",
            Self::QuicHandshaking => "QUIC_HANDSHAKING",
            Self::Connected => "CONNECTED",
            Self::Closing => "CLOSING",
            Self::Closed => "CLOSED",
            Self::Failed => "FAILED",
        };
        f.write_str(name)
    }
}

/// QUIC congestion control algorithms supported by DataChannel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum CongestionControl {
    /// CUBIC congestion control (default).
    #[default]
    Cubic,
    /// Classic Reno congestion control.
    Reno,
    /// BBRv2 congestion control (`Bbr2Gcongestion`).
    Bbr2,
}

impl CongestionControl {
    /// Converts this algorithm to the matching `quiche` enum variant.
    pub(crate) const fn to_quiche(self) -> quiche::CongestionControlAlgorithm {
        match self {
            Self::Cubic => quiche::CongestionControlAlgorithm::CUBIC,
            Self::Reno => quiche::CongestionControlAlgorithm::Reno,
            Self::Bbr2 => quiche::CongestionControlAlgorithm::Bbr2Gcongestion,
        }
    }
}

impl fmt::Display for CongestionControl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::Cubic => "CUBIC",
            Self::Reno => "RENO",
            Self::Bbr2 => "BBR2",
        };
        f.write_str(name)
    }
}

/// Immutable configuration for DataChannel and DataChannelManager.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataChannelConfig {
    alpn: String,
    congestion_control: CongestionControl,
    connect_timeout: Duration,
    idle_timeout: Duration,
    keepalive_interval: Duration,
    max_offer_age: Duration,
    offer_admission_timeout: Duration,
    max_bidi_streams: u64,
    max_uni_streams: u64,
    initial_max_data: u64,
    initial_max_stream_data: u64,
    datagram_queue_capacity: usize,
    stream_read_buffer_bytes: usize,
    require_identity_binding: bool,
    trickle_ice: bool,
    enable_host_candidates: bool,
    bind_addresses: Vec<IpAddr>,
}

impl DataChannelConfig {
    /// Default QUIC ALPN protocol string (`"boson-dc/1"`).
    pub const DEFAULT_ALPN: &'static str = DEFAULT_ALPN;
    /// Default QUIC congestion control algorithm ([`CongestionControl::Cubic`]).
    pub const DEFAULT_CONGESTION_CONTROL: CongestionControl = CongestionControl::Cubic;
    /// Default overall ICE + QUIC connect timeout (30 seconds).
    pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
    /// Default QUIC idle timeout (30 seconds).
    pub const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
    /// Default periodic QUIC ACK-eliciting keepalive interval (15 seconds).
    pub const DEFAULT_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(15);
    /// Default maximum age for incoming signaling offers (5 minutes).
    pub const DEFAULT_MAX_OFFER_AGE: Duration = Duration::from_secs(300);
    /// Default maximum time an incoming offer may await asynchronous admission (30 seconds).
    pub const DEFAULT_OFFER_ADMISSION_TIMEOUT: Duration = Self::DEFAULT_CONNECT_TIMEOUT;
    /// Default maximum concurrent peer-initiated bidirectional streams (128).
    pub const DEFAULT_MAX_BIDI_STREAMS: u64 = 128;
    /// Default maximum concurrent peer-initiated unidirectional streams (128).
    pub const DEFAULT_MAX_UNI_STREAMS: u64 = 128;
    /// Default connection-level receive flow-control window (4 MiB).
    pub const DEFAULT_INITIAL_MAX_DATA: u64 = 4 * 1024 * 1024;
    /// Default per-stream receive flow-control window (1 MiB).
    pub const DEFAULT_INITIAL_MAX_STREAM_DATA: u64 = 1024 * 1024;
    /// Default QUIC DATAGRAM send and receive queue capacities (128).
    pub const DEFAULT_DATAGRAM_QUEUE_CAPACITY: usize = 128;
    /// Default per-stream unread read buffer high watermark (256 KiB).
    pub const DEFAULT_STREAM_READ_BUFFER_BYTES: usize = 256 * 1024;

    /// Creates a new [`DataChannelConfigBuilder`] initialized with defaults.
    pub fn builder() -> DataChannelConfigBuilder {
        DataChannelConfigBuilder::default()
    }

    /// Creates a new [`DataChannelConfigBuilder`] pre-populated with this configuration's values.
    pub fn to_builder(&self) -> DataChannelConfigBuilder {
        DataChannelConfigBuilder {
            alpn: self.alpn.clone(),
            congestion_control: self.congestion_control,
            connect_timeout: self.connect_timeout,
            idle_timeout: self.idle_timeout,
            keepalive_interval: self.keepalive_interval,
            max_offer_age: self.max_offer_age,
            offer_admission_timeout: self.offer_admission_timeout,
            max_bidi_streams: self.max_bidi_streams,
            max_uni_streams: self.max_uni_streams,
            initial_max_data: self.initial_max_data,
            initial_max_stream_data: self.initial_max_stream_data,
            datagram_queue_capacity: self.datagram_queue_capacity,
            stream_read_buffer_bytes: self.stream_read_buffer_bytes,
            require_identity_binding: self.require_identity_binding,
            trickle_ice: self.trickle_ice,
            enable_host_candidates: self.enable_host_candidates,
            bind_addresses: self.bind_addresses.clone(),
        }
    }

    /// Returns the QUIC ALPN protocol identifier.
    pub fn alpn(&self) -> &str {
        &self.alpn
    }

    /// Returns the QUIC congestion control algorithm.
    pub const fn congestion_control(&self) -> CongestionControl {
        self.congestion_control
    }

    /// Returns the overall connect timeout covering signaling, ICE, and QUIC handshake.
    pub const fn connect_timeout(&self) -> Duration {
        self.connect_timeout
    }

    /// Returns the QUIC `max_idle_timeout` (`Duration::ZERO` disables idle timeout).
    pub const fn idle_timeout(&self) -> Duration {
        self.idle_timeout
    }

    /// Returns the periodic QUIC keepalive interval (`Duration::ZERO` disables keepalive).
    pub const fn keepalive_interval(&self) -> Duration {
        self.keepalive_interval
    }

    /// Returns the maximum allowed age for incoming signaling offers (`Duration::ZERO` disables age checks).
    pub const fn max_offer_age(&self) -> Duration {
        self.max_offer_age
    }

    /// Returns the maximum duration an incoming offer may await asynchronous admission
    /// (`Duration::ZERO` disables the timeout).
    pub const fn offer_admission_timeout(&self) -> Duration {
        self.offer_admission_timeout
    }

    /// Returns the initial maximum concurrent peer-initiated bidirectional streams.
    pub const fn max_bidi_streams(&self) -> u64 {
        self.max_bidi_streams
    }

    /// Returns the initial maximum concurrent peer-initiated unidirectional streams.
    pub const fn max_uni_streams(&self) -> u64 {
        self.max_uni_streams
    }

    /// Returns the initial connection-level receive flow-control window in bytes.
    pub const fn initial_max_data(&self) -> u64 {
        self.initial_max_data
    }

    /// Returns the initial per-stream receive flow-control window in bytes.
    pub const fn initial_max_stream_data(&self) -> u64 {
        self.initial_max_stream_data
    }

    /// Returns the QUIC DATAGRAM send and receive queue capacity (`0` disables datagrams).
    pub const fn datagram_queue_capacity(&self) -> usize {
        self.datagram_queue_capacity
    }

    /// Returns the per-stream read buffer high watermark in bytes.
    pub const fn stream_read_buffer_bytes(&self) -> usize {
        self.stream_read_buffer_bytes
    }

    /// Returns whether a verified Boson Ed25519 identity binding is required on peer TLS certs.
    pub const fn require_identity_binding(&self) -> bool {
        self.require_identity_binding
    }

    /// Returns whether RFC 8838 trickle ICE is enabled.
    pub const fn trickle_ice(&self) -> bool {
        self.trickle_ice
    }

    /// Returns whether local host UDP sockets are bound for direct/srflx candidates.
    pub const fn enable_host_candidates(&self) -> bool {
        self.enable_host_candidates
    }

    /// Returns explicit local interface addresses to bind, or an empty slice for automatic discovery.
    pub fn bind_addresses(&self) -> &[IpAddr] {
        &self.bind_addresses
    }
}

impl Default for DataChannelConfig {
    fn default() -> Self {
        Self {
            alpn: Self::DEFAULT_ALPN.to_owned(),
            congestion_control: Self::DEFAULT_CONGESTION_CONTROL,
            connect_timeout: Self::DEFAULT_CONNECT_TIMEOUT,
            idle_timeout: Self::DEFAULT_IDLE_TIMEOUT,
            keepalive_interval: Self::DEFAULT_KEEPALIVE_INTERVAL,
            max_offer_age: Self::DEFAULT_MAX_OFFER_AGE,
            offer_admission_timeout: Self::DEFAULT_OFFER_ADMISSION_TIMEOUT,
            max_bidi_streams: Self::DEFAULT_MAX_BIDI_STREAMS,
            max_uni_streams: Self::DEFAULT_MAX_UNI_STREAMS,
            initial_max_data: Self::DEFAULT_INITIAL_MAX_DATA,
            initial_max_stream_data: Self::DEFAULT_INITIAL_MAX_STREAM_DATA,
            datagram_queue_capacity: Self::DEFAULT_DATAGRAM_QUEUE_CAPACITY,
            stream_read_buffer_bytes: Self::DEFAULT_STREAM_READ_BUFFER_BYTES,
            require_identity_binding: false,
            trickle_ice: true,
            enable_host_candidates: true,
            bind_addresses: Vec::new(),
        }
    }
}

/// Builder for [`DataChannelConfig`].
#[derive(Debug, Clone)]
pub struct DataChannelConfigBuilder {
    alpn: String,
    congestion_control: CongestionControl,
    connect_timeout: Duration,
    idle_timeout: Duration,
    keepalive_interval: Duration,
    max_offer_age: Duration,
    offer_admission_timeout: Duration,
    max_bidi_streams: u64,
    max_uni_streams: u64,
    initial_max_data: u64,
    initial_max_stream_data: u64,
    datagram_queue_capacity: usize,
    stream_read_buffer_bytes: usize,
    require_identity_binding: bool,
    trickle_ice: bool,
    enable_host_candidates: bool,
    bind_addresses: Vec<IpAddr>,
}

impl Default for DataChannelConfigBuilder {
    fn default() -> Self {
        DataChannelConfig::default().to_builder()
    }
}

impl DataChannelConfigBuilder {
    /// Sets the QUIC ALPN protocol identifier (`1..=255` UTF-8 bytes).
    pub fn alpn(mut self, alpn: impl Into<String>) -> Self {
        self.alpn = alpn.into();
        self
    }

    /// Sets the QUIC congestion control algorithm.
    pub const fn congestion_control(mut self, congestion_control: CongestionControl) -> Self {
        self.congestion_control = congestion_control;
        self
    }

    /// Sets the overall connect timeout (must be non-zero).
    pub const fn connect_timeout(mut self, connect_timeout: Duration) -> Self {
        self.connect_timeout = connect_timeout;
        self
    }

    /// Sets the QUIC `max_idle_timeout` (`Duration::ZERO` disables idle timeout).
    pub const fn idle_timeout(mut self, idle_timeout: Duration) -> Self {
        self.idle_timeout = idle_timeout;
        self
    }

    /// Sets the periodic QUIC keepalive interval (`Duration::ZERO` disables keepalive).
    pub const fn keepalive_interval(mut self, keepalive_interval: Duration) -> Self {
        self.keepalive_interval = keepalive_interval;
        self
    }

    /// Sets the maximum allowed age for incoming offers (`Duration::ZERO` disables age checks).
    pub const fn max_offer_age(mut self, max_offer_age: Duration) -> Self {
        self.max_offer_age = max_offer_age;
        self
    }

    /// Sets the maximum duration an incoming offer may await admission (`Duration::ZERO` disables timeout).
    pub const fn offer_admission_timeout(mut self, offer_admission_timeout: Duration) -> Self {
        self.offer_admission_timeout = offer_admission_timeout;
        self
    }

    /// Sets the maximum concurrent peer-initiated bidirectional streams.
    pub const fn max_bidi_streams(mut self, max_bidi_streams: u64) -> Self {
        self.max_bidi_streams = max_bidi_streams;
        self
    }

    /// Sets the maximum concurrent peer-initiated unidirectional streams.
    pub const fn max_uni_streams(mut self, max_uni_streams: u64) -> Self {
        self.max_uni_streams = max_uni_streams;
        self
    }

    /// Sets the initial connection-level receive flow-control window in bytes (must be positive).
    pub const fn initial_max_data(mut self, initial_max_data: u64) -> Self {
        self.initial_max_data = initial_max_data;
        self
    }

    /// Sets the initial per-stream receive flow-control window in bytes (must be positive).
    pub const fn initial_max_stream_data(mut self, initial_max_stream_data: u64) -> Self {
        self.initial_max_stream_data = initial_max_stream_data;
        self
    }

    /// Sets the QUIC DATAGRAM send and receive queue capacities (`0` disables datagrams).
    pub const fn datagram_queue_capacity(mut self, capacity: usize) -> Self {
        self.datagram_queue_capacity = capacity;
        self
    }

    /// Sets the per-stream read buffer high watermark in bytes (must be positive).
    pub const fn stream_read_buffer_bytes(mut self, bytes: usize) -> Self {
        self.stream_read_buffer_bytes = bytes;
        self
    }

    /// Configures whether to require a verified Boson Ed25519 identity binding in the peer's cert.
    pub const fn require_identity_binding(mut self, require: bool) -> Self {
        self.require_identity_binding = require;
        self
    }

    /// Enables or disables RFC 8838 trickle ICE.
    pub const fn trickle_ice(mut self, trickle_ice: bool) -> Self {
        self.trickle_ice = trickle_ice;
        self
    }

    /// Enables or disables local host UDP sockets (`false` forces relay-only TURN gathering).
    pub const fn enable_host_candidates(mut self, enable: bool) -> Self {
        self.enable_host_candidates = enable;
        self
    }

    /// Restricts local host socket binding to explicit concrete local IP addresses.
    pub fn bind_addresses(mut self, addresses: impl IntoIterator<Item = IpAddr>) -> Self {
        self.bind_addresses = addresses.into_iter().collect();
        self
    }

    /// Validates all parameters and builds an immutable [`DataChannelConfig`].
    pub fn build(self) -> Result<DataChannelConfig> {
        let alpn_len = self.alpn.len();
        if alpn_len == 0 || alpn_len > MAX_ALPN_BYTES {
            return Err(ChannelError::invalid_input(format!(
                "alpn length must be between 1 and {MAX_ALPN_BYTES} UTF-8 bytes"
            )));
        }
        if self.connect_timeout.is_zero() {
            return Err(ChannelError::invalid_input(
                "connect_timeout must be positive",
            ));
        }
        if self.initial_max_data == 0 {
            return Err(ChannelError::invalid_input(
                "initial_max_data must be positive",
            ));
        }
        if self.initial_max_stream_data == 0 {
            return Err(ChannelError::invalid_input(
                "initial_max_stream_data must be positive",
            ));
        }
        if self.stream_read_buffer_bytes == 0 {
            return Err(ChannelError::invalid_input(
                "stream_read_buffer_bytes must be positive",
            ));
        }
        if self.bind_addresses.iter().any(IpAddr::is_unspecified) {
            return Err(ChannelError::invalid_input(
                "bind_addresses must contain concrete IPs, not wildcard",
            ));
        }
        Ok(DataChannelConfig {
            alpn: self.alpn,
            congestion_control: self.congestion_control,
            connect_timeout: self.connect_timeout,
            idle_timeout: self.idle_timeout,
            keepalive_interval: self.keepalive_interval,
            max_offer_age: self.max_offer_age,
            offer_admission_timeout: self.offer_admission_timeout,
            max_bidi_streams: self.max_bidi_streams,
            max_uni_streams: self.max_uni_streams,
            initial_max_data: self.initial_max_data,
            initial_max_stream_data: self.initial_max_stream_data,
            datagram_queue_capacity: self.datagram_queue_capacity,
            stream_read_buffer_bytes: self.stream_read_buffer_bytes,
            require_identity_binding: self.require_identity_binding,
            trickle_ice: self.trickle_ice,
            enable_host_candidates: self.enable_host_candidates,
            bind_addresses: self.bind_addresses,
        })
    }
}
