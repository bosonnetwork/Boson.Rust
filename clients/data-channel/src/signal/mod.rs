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

//! Compact integer-keyed CBOR signaling DTOs, wire codec, and signaling transports.

pub mod dht;

use std::fmt;
use std::io::Cursor;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use boson_api::Id;
use ciborium::Value as CborValue;
use rice_proto::candidate::{
    Candidate as RiceCandidate, CandidateType as RiceCandidateType,
    TransportType as RiceTransportType,
};
use sha2::{Digest, Sha256};
use tokio::sync::mpsc;

use crate::error::{ChannelError, ErrorCode, Result};
use crate::ice::BoxFuture;

pub use dht::DhtSignalingChannel;

/// Current signaling wire protocol version.
pub const PROTOCOL_VERSION: u32 = 1;

/// Minimum session ID length in Unicode scalar characters.
pub const MIN_SESSION_ID_LEN: usize = 8;

/// Maximum session ID length in Unicode scalar characters.
pub const MAX_SESSION_ID_LEN: usize = 64;

/// Fixed SHA-256 certificate fingerprint length in bytes.
pub const FINGERPRINT_BYTES: usize = 32;

/// Maximum UTF-8 byte length of a QUIC ALPN protocol identifier (RFC 7301).
pub const MAX_ALPN_BYTES: usize = 255;

/// Maximum length in bytes of optional opaque application data carried on OFFER/ANSWER.
pub const MAX_APP_DATA_BYTES: usize = 256;

/// Default QUIC ALPN protocol identifier for Boson DataChannel.
pub const DEFAULT_ALPN: &str = "boson-dc/1";

/// Maximum number of candidates accepted in a single decoded [`SignalMessage`].
pub const MAX_CANDIDATES: usize = 64;

const KEY_VERSION: u8 = 0;
const KEY_TYPE: u8 = 1;
const KEY_SESSION_ID: u8 = 2;
const KEY_ICE_UFRAG: u8 = 3;
const KEY_ICE_PASSWORD: u8 = 4;
const KEY_CERT_FINGERPRINT: u8 = 5;
const KEY_CANDIDATES: u8 = 6;
const KEY_END_OF_CANDIDATES: u8 = 7;
const KEY_ALPN: u8 = 8;
const KEY_TIE_BREAKER: u8 = 9;
const KEY_REASON_CODE: u8 = 10;
const KEY_CREATED_AT: u8 = 11;
const KEY_APP_DATA: u8 = 12;

/// ICE candidate category.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IceCandidateType {
    /// Local host interface candidate.
    Host,
    /// STUN server-reflexive candidate.
    ServerReflexive,
    /// Peer-reflexive candidate discovered during connectivity checks.
    PeerReflexive,
    /// TURN relayed candidate.
    Relayed,
}

impl IceCandidateType {
    /// Returns the compact 2-bit wire code used in packed [`SignalCandidate`]s.
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Host => 0,
            Self::ServerReflexive => 1,
            Self::PeerReflexive => 2,
            Self::Relayed => 3,
        }
    }

    /// Decodes a compact 2-bit wire code into an [`IceCandidateType`].
    pub fn from_wire_code(code: u8) -> Result<Self> {
        match code {
            0 => Ok(Self::Host),
            1 => Ok(Self::ServerReflexive),
            2 => Ok(Self::PeerReflexive),
            3 => Ok(Self::Relayed),
            _ => Err(ChannelError::invalid_input(format!(
                "Unknown candidate type code: {code}"
            ))),
        }
    }

    pub(crate) const fn from_rice(kind: RiceCandidateType) -> Self {
        match kind {
            RiceCandidateType::Host => Self::Host,
            RiceCandidateType::ServerReflexive => Self::ServerReflexive,
            RiceCandidateType::PeerReflexive => Self::PeerReflexive,
            RiceCandidateType::Relayed => Self::Relayed,
        }
    }

    pub(crate) const fn to_rice(self) -> RiceCandidateType {
        match self {
            Self::Host => RiceCandidateType::Host,
            Self::ServerReflexive => RiceCandidateType::ServerReflexive,
            Self::PeerReflexive => RiceCandidateType::PeerReflexive,
            Self::Relayed => RiceCandidateType::Relayed,
        }
    }
}

impl fmt::Display for IceCandidateType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::Host => "HOST",
            Self::ServerReflexive => "SERVER_REFLEXIVE",
            Self::PeerReflexive => "PEER_REFLEXIVE",
            Self::Relayed => "RELAYED",
        };
        f.write_str(name)
    }
}

/// ICE transport protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IceTransport {
    /// UDP transport.
    Udp,
    /// TCP transport.
    Tcp,
}

impl IceTransport {
    /// Returns the compact wire code used in packed [`SignalCandidate`]s.
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Udp => 0,
            Self::Tcp => 1,
        }
    }

    /// Decodes a compact wire code into an [`IceTransport`].
    pub fn from_wire_code(code: u8) -> Result<Self> {
        match code {
            0 => Ok(Self::Udp),
            1 => Ok(Self::Tcp),
            _ => Err(ChannelError::invalid_input(format!(
                "Unknown candidate transport code: {code}"
            ))),
        }
    }

    pub(crate) const fn from_rice(transport: RiceTransportType) -> Self {
        match transport {
            RiceTransportType::Udp => Self::Udp,
            RiceTransportType::Tcp => Self::Tcp,
        }
    }

    pub(crate) const fn to_rice(self) -> RiceTransportType {
        match self {
            Self::Udp => RiceTransportType::Udp,
            Self::Tcp => RiceTransportType::Tcp,
        }
    }
}

impl fmt::Display for IceTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::Udp => "UDP",
            Self::Tcp => "TCP",
        };
        f.write_str(name)
    }
}

/// Wire message type for [`SignalMessage`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SignalType {
    /// Initial channel offer carrying ICE credentials, certificate fingerprint, and initial candidates.
    Offer,
    /// Answer to an offer carrying ICE credentials, certificate fingerprint, and initial candidates.
    Answer,
    /// Trickle or cumulative candidate update (and/or end-of-candidates flag).
    Candidates,
    /// Explicit session rejection or teardown notice over signaling.
    Close,
}

impl SignalType {
    /// Returns the integer wire code used in CBOR signaling messages.
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Offer => 1,
            Self::Answer => 2,
            Self::Candidates => 3,
            Self::Close => 4,
        }
    }

    /// Decodes a CBOR wire code into a [`SignalType`].
    pub fn from_wire_code(code: u8) -> Result<Self> {
        match code {
            1 => Ok(Self::Offer),
            2 => Ok(Self::Answer),
            3 => Ok(Self::Candidates),
            4 => Ok(Self::Close),
            _ => Err(ChannelError::signaling(format!(
                "Unknown SignalType wire code: {code}"
            ))),
        }
    }
}

impl fmt::Display for SignalType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::Offer => "OFFER",
            Self::Answer => "ANSWER",
            Self::Candidates => "CANDIDATES",
            Self::Close => "CLOSE",
        };
        f.write_str(name)
    }
}

/// Compact wire representation of an ICE candidate carried inside a CBOR [`SignalMessage`].
///
/// Binary packing format (13 bytes for IPv4, 25 bytes for IPv6):
/// - byte `0`: `flags = (type_code << 2) | transport_code`
/// - byte `1`: `component_id` (`1..=255`)
/// - bytes `2..6`: `priority` (unsigned 32-bit big-endian)
/// - byte `6`: `ip_len` (`4` or `16`)
/// - bytes `7..`: raw IPv4 or IPv6 bytes (`4` or `16`)
/// - last 2 bytes: `port` (unsigned 16-bit big-endian, `1..=65535`)
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SignalCandidate {
    component_id: u8,
    candidate_type: IceCandidateType,
    transport: IceTransport,
    priority: u32,
    address: SocketAddr,
}

impl SignalCandidate {
    /// Creates a validated compact signaling candidate.
    pub fn new(
        component_id: u8,
        candidate_type: IceCandidateType,
        transport: IceTransport,
        priority: u32,
        address: SocketAddr,
    ) -> Result<Self> {
        if component_id == 0 {
            return Err(ChannelError::invalid_input(
                "component_id must be in 1..=255",
            ));
        }
        if address.port() == 0 {
            return Err(ChannelError::invalid_input("port must be in 1..=65535"));
        }
        Ok(Self {
            component_id,
            candidate_type,
            transport,
            priority,
            address,
        })
    }

    /// Converts a gathered `rice-proto` candidate into a [`SignalCandidate`].
    pub(crate) fn from_rice(candidate: &RiceCandidate) -> Result<Self> {
        let component_id = u8::try_from(candidate.component_id).map_err(|_| {
            ChannelError::invalid_input(format!(
                "ICE candidate component_id out of range: {}",
                candidate.component_id
            ))
        })?;
        Self::new(
            component_id,
            IceCandidateType::from_rice(candidate.candidate_type),
            IceTransport::from_rice(candidate.transport_type),
            candidate.priority,
            candidate.address,
        )
    }

    /// Converts this wire candidate into a `rice-proto` candidate with a deterministic
    /// RFC 8445 foundation (`"c" + hex(sha256(packed)[..6])`).
    pub(crate) fn to_rice(&self) -> RiceCandidate {
        let foundation = self.foundation();
        RiceCandidate::builder(
            usize::from(self.component_id),
            self.candidate_type.to_rice(),
            self.transport.to_rice(),
            &foundation,
            self.address,
        )
        .priority(self.priority)
        .build()
    }

    /// Returns the deterministic RFC 8445 foundation derived from this candidate's packed form.
    pub fn foundation(&self) -> String {
        let packed = self.pack();
        let digest = Sha256::digest(&packed);
        format!("c{}", hex::encode(&digest[..6]))
    }

    /// Packs this candidate into compact binary form (13 bytes IPv4, 25 bytes IPv6).
    pub fn pack(&self) -> Vec<u8> {
        let flags = (self.candidate_type.wire_code() << 2) | self.transport.wire_code();
        match self.address.ip() {
            IpAddr::V4(v4) => {
                let mut out = Vec::with_capacity(13);
                out.push(flags);
                out.push(self.component_id);
                out.extend_from_slice(&self.priority.to_be_bytes());
                out.push(4);
                out.extend_from_slice(&v4.octets());
                out.extend_from_slice(&self.address.port().to_be_bytes());
                out
            }
            IpAddr::V6(v6) => {
                let mut out = Vec::with_capacity(25);
                out.push(flags);
                out.push(self.component_id);
                out.extend_from_slice(&self.priority.to_be_bytes());
                out.push(16);
                out.extend_from_slice(&v6.octets());
                out.extend_from_slice(&self.address.port().to_be_bytes());
                out
            }
        }
    }

    /// Unpacks a compact binary candidate produced by [`Self::pack`].
    pub fn unpack(raw: &[u8]) -> Result<Self> {
        if raw.len() != 13 && raw.len() != 25 {
            return Err(ChannelError::signaling(format!(
                "Invalid packed candidate length: {}",
                raw.len()
            )));
        }
        let flags = raw[0];
        let type_code = (flags >> 2) & 0x03;
        let transport_code = flags & 0x03;
        if (flags & 0xF0) != 0 || transport_code > 1 {
            return Err(ChannelError::signaling(format!(
                "Invalid candidate flags: {flags}"
            )));
        }
        let component_id = raw[1];
        if component_id == 0 {
            return Err(ChannelError::signaling("Invalid candidate component_id: 0"));
        }
        let priority = u32::from_be_bytes([raw[2], raw[3], raw[4], raw[5]]);
        let ip_len = usize::from(raw[6]);
        if (ip_len != 4 && ip_len != 16) || raw.len() != 9 + ip_len {
            return Err(ChannelError::signaling(format!(
                "Invalid candidate IP length: {ip_len}"
            )));
        }
        let port = u16::from_be_bytes([raw[7 + ip_len], raw[8 + ip_len]]);
        if port == 0 {
            return Err(ChannelError::signaling("Invalid candidate port: 0"));
        }
        let ip = if ip_len == 4 {
            IpAddr::V4(Ipv4Addr::new(raw[7], raw[8], raw[9], raw[10]))
        } else {
            let octets: [u8; 16] = raw[7..23].try_into().expect("checked 16-byte IPv6 slice");
            IpAddr::V6(Ipv6Addr::from(octets))
        };

        let candidate_type = IceCandidateType::from_wire_code(type_code)
            .map_err(|e| ChannelError::signaling(e.message()))?;
        let transport = IceTransport::from_wire_code(transport_code)
            .map_err(|e| ChannelError::signaling(e.message()))?;

        Ok(Self {
            component_id,
            candidate_type,
            transport,
            priority,
            address: SocketAddr::new(ip, port),
        })
    }

    /// Returns the 1-based ICE component identifier.
    pub const fn component_id(&self) -> u8 {
        self.component_id
    }

    /// Returns the candidate type.
    pub const fn candidate_type(&self) -> IceCandidateType {
        self.candidate_type
    }

    /// Returns the transport protocol.
    pub const fn transport(&self) -> IceTransport {
        self.transport
    }

    /// Returns the unsigned 32-bit ICE candidate priority.
    pub const fn priority(&self) -> u32 {
        self.priority
    }

    /// Returns the candidate socket address.
    pub const fn address(&self) -> SocketAddr {
        self.address
    }
}

impl fmt::Display for SignalCandidate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "SignalCandidate[comp={}, {}, {}, prio={}, addr={}]",
            self.component_id, self.candidate_type, self.transport, self.priority, self.address
        )
    }
}

/// Plain immutable signaling message exchanged between two Boson peers to negotiate an
/// ICE + QUIC DataChannel.
#[derive(Clone, PartialEq, Eq)]
pub struct SignalMessage {
    version: u32,
    signal_type: SignalType,
    session_id: String,
    ice_ufrag: Option<String>,
    ice_password: Option<String>,
    cert_fingerprint: Option<[u8; FINGERPRINT_BYTES]>,
    candidates: Vec<SignalCandidate>,
    end_of_candidates: bool,
    alpn: Option<String>,
    tie_breaker: u64,
    reason_code: i32,
    created_at: u64,
    app_data: Option<Vec<u8>>,
}

impl fmt::Debug for SignalMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignalMessage")
            .field("version", &self.version)
            .field("type", &self.signal_type)
            .field("session_id", &self.session_id)
            .field("candidates", &self.candidates.len())
            .field("end_of_candidates", &self.end_of_candidates)
            .field("alpn", &self.alpn)
            .field("reason_code", &self.reason_code)
            .finish_non_exhaustive()
    }
}

impl SignalMessage {
    /// Starts building a [`SignalMessage`].
    pub fn builder(signal_type: SignalType, session_id: impl Into<String>) -> SignalMessageBuilder {
        SignalMessageBuilder {
            version: PROTOCOL_VERSION,
            signal_type,
            session_id: session_id.into(),
            ice_ufrag: None,
            ice_password: None,
            cert_fingerprint: None,
            candidates: Vec::new(),
            end_of_candidates: false,
            alpn: None,
            tie_breaker: 0,
            reason_code: 0,
            created_at: 0,
            app_data: None,
        }
    }

    /// Creates a [`SignalMessageBuilder`] pre-populated with all fields from this message.
    pub fn to_builder(&self) -> SignalMessageBuilder {
        SignalMessageBuilder {
            version: self.version,
            signal_type: self.signal_type,
            session_id: self.session_id.clone(),
            ice_ufrag: self.ice_ufrag.clone(),
            ice_password: self.ice_password.clone(),
            cert_fingerprint: self.cert_fingerprint,
            candidates: self.candidates.clone(),
            end_of_candidates: self.end_of_candidates,
            alpn: self.alpn.clone(),
            tie_breaker: self.tie_breaker,
            reason_code: self.reason_code,
            created_at: self.created_at,
            app_data: self.app_data.clone(),
        }
    }

    /// Returns the signaling protocol version.
    pub const fn version(&self) -> u32 {
        self.version
    }

    /// Returns the signaling message type.
    pub const fn signal_type(&self) -> SignalType {
        self.signal_type
    }

    /// Returns the session identifier string.
    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    /// Returns the ICE username fragment (present on `Offer` and `Answer`).
    pub fn ice_ufrag(&self) -> Option<&str> {
        self.ice_ufrag.as_deref()
    }

    /// Returns the ICE password (present on `Offer` and `Answer`).
    pub fn ice_password(&self) -> Option<&str> {
        self.ice_password.as_deref()
    }

    /// Returns the 32-byte SHA-256 leaf certificate fingerprint (present on `Offer` and `Answer`).
    pub const fn cert_fingerprint(&self) -> Option<[u8; FINGERPRINT_BYTES]> {
        self.cert_fingerprint
    }

    /// Returns the list of compact ICE candidates.
    pub fn candidates(&self) -> &[SignalCandidate] {
        &self.candidates
    }

    /// Returns `true` if no further candidates will be sent for this session.
    pub const fn end_of_candidates(&self) -> bool {
        self.end_of_candidates
    }

    /// Returns the requested or selected ALPN protocol string.
    pub fn alpn(&self) -> Option<&str> {
        self.alpn.as_deref()
    }

    /// Returns the 64-bit glare tie-breaker (`0` when omitted).
    pub const fn tie_breaker(&self) -> u64 {
        self.tie_breaker
    }

    /// Returns the close/rejection reason code (`0` when omitted).
    pub const fn reason_code(&self) -> i32 {
        self.reason_code
    }

    /// Returns the optional creation timestamp in Unix epoch seconds (`0` when omitted).
    pub const fn created_at(&self) -> u64 {
        self.created_at
    }

    /// Returns optional opaque application data carried on `Offer`/`Answer`.
    pub fn app_data(&self) -> Option<&[u8]> {
        self.app_data.as_deref()
    }
}

/// Builder for validated [`SignalMessage`] instances.
#[derive(Debug, Clone)]
pub struct SignalMessageBuilder {
    version: u32,
    signal_type: SignalType,
    session_id: String,
    ice_ufrag: Option<String>,
    ice_password: Option<String>,
    cert_fingerprint: Option<[u8; FINGERPRINT_BYTES]>,
    candidates: Vec<SignalCandidate>,
    end_of_candidates: bool,
    alpn: Option<String>,
    tie_breaker: u64,
    reason_code: i32,
    created_at: u64,
    app_data: Option<Vec<u8>>,
}

impl SignalMessageBuilder {
    /// Sets protocol version (defaults to [`PROTOCOL_VERSION`]).
    pub const fn version(mut self, version: u32) -> Self {
        self.version = version;
        self
    }

    /// Sets ICE username fragment and password.
    pub fn ice_credentials(
        mut self,
        ufrag: impl Into<String>,
        password: impl Into<String>,
    ) -> Self {
        self.ice_ufrag = Some(ufrag.into());
        self.ice_password = Some(password.into());
        self
    }

    /// Sets the 32-byte SHA-256 leaf X.509 certificate fingerprint.
    pub const fn cert_fingerprint(mut self, fingerprint: [u8; FINGERPRINT_BYTES]) -> Self {
        self.cert_fingerprint = Some(fingerprint);
        self
    }

    /// Appends a single ICE candidate.
    pub fn add_candidate(mut self, candidate: SignalCandidate) -> Self {
        self.candidates.push(candidate);
        self
    }

    /// Appends multiple ICE candidates.
    pub fn candidates(mut self, candidates: impl IntoIterator<Item = SignalCandidate>) -> Self {
        self.candidates.extend(candidates);
        self
    }

    /// Clears all accumulated ICE candidates.
    pub fn clear_candidates(mut self) -> Self {
        self.candidates.clear();
        self
    }

    /// Sets whether candidate gathering has finished.
    pub const fn end_of_candidates(mut self, end_of_candidates: bool) -> Self {
        self.end_of_candidates = end_of_candidates;
        self
    }

    /// Sets the QUIC ALPN protocol string (`1..=255` UTF-8 bytes when `Some`).
    pub fn alpn(mut self, alpn: impl Into<String>) -> Self {
        self.alpn = Some(alpn.into());
        self
    }

    /// Sets or clears the QUIC ALPN protocol string.
    pub fn alpn_opt(mut self, alpn: Option<String>) -> Self {
        self.alpn = alpn;
        self
    }

    /// Sets the 64-bit glare tie-breaker.
    pub const fn tie_breaker(mut self, tie_breaker: u64) -> Self {
        self.tie_breaker = tie_breaker;
        self
    }

    /// Sets the close/rejection reason code.
    pub const fn reason_code(mut self, reason_code: i32) -> Self {
        self.reason_code = reason_code;
        self
    }

    /// Sets the creation timestamp in Unix epoch seconds (`0` omits it on the wire).
    pub const fn created_at(mut self, created_at: u64) -> Self {
        self.created_at = created_at;
        self
    }

    /// Sets optional opaque application data carried in `Offer` or `Answer` messages
    /// (at most [`MAX_APP_DATA_BYTES`] bytes). An empty slice normalizes to `None`.
    pub fn app_data(mut self, data: impl AsRef<[u8]>) -> Self {
        let slice = data.as_ref();
        if slice.is_empty() {
            self.app_data = None;
        } else {
            self.app_data = Some(slice.to_vec());
        }
        self
    }

    /// Sets or clears optional opaque application data. An empty slice normalizes to `None`.
    pub fn app_data_opt(mut self, data: Option<Vec<u8>>) -> Self {
        self.app_data = data.filter(|v| !v.is_empty());
        self
    }

    /// Validates all fields and builds an immutable [`SignalMessage`].
    pub fn build(self) -> Result<SignalMessage> {
        self.build_with_error_code(ErrorCode::InvalidInput)
    }

    fn build_with_error_code(mut self, err_code: ErrorCode) -> Result<SignalMessage> {
        let mk_err = |msg: String| ChannelError::new(err_code, msg);

        if self.version == 0 {
            return Err(mk_err("version must be positive".to_owned()));
        }
        let sid_len = self.session_id.chars().count();
        if !(MIN_SESSION_ID_LEN..=MAX_SESSION_ID_LEN).contains(&sid_len) {
            return Err(mk_err(format!(
                "session_id length must be between {MIN_SESSION_ID_LEN} and {MAX_SESSION_ID_LEN} characters"
            )));
        }
        if self.ice_ufrag.is_some() != self.ice_password.is_some() {
            return Err(mk_err(
                "Both ice_ufrag and ice_password must be present together".to_owned(),
            ));
        }
        if let (Some(ufrag), Some(pwd)) = (&self.ice_ufrag, &self.ice_password)
            && (ufrag.is_empty() || pwd.is_empty())
        {
            return Err(mk_err(
                "ice_ufrag and ice_password must be non-empty".to_owned(),
            ));
        }
        if let Some(ref alpn) = self.alpn
            && (alpn.is_empty() || alpn.len() > MAX_ALPN_BYTES)
        {
            return Err(mk_err(format!(
                "alpn length must be between 1 and {MAX_ALPN_BYTES} UTF-8 bytes"
            )));
        }
        if let Some(ref data) = self.app_data
            && data.len() > MAX_APP_DATA_BYTES
        {
            return Err(mk_err(format!(
                "app_data length {} exceeds maximum of {MAX_APP_DATA_BYTES} bytes",
                data.len()
            )));
        }
        if self.created_at > i64::MAX as u64 {
            return Err(mk_err(
                "created_at exceeds signed 64-bit Unix timestamp range".to_owned(),
            ));
        }

        match self.signal_type {
            SignalType::Offer | SignalType::Answer => {
                if self.ice_ufrag.is_none() || self.ice_password.is_none() {
                    return Err(mk_err(format!(
                        "{} requires ice_credentials",
                        self.signal_type
                    )));
                }
                if self.cert_fingerprint.is_none() {
                    return Err(mk_err(format!(
                        "{} requires cert_fingerprint",
                        self.signal_type
                    )));
                }
                if self.alpn.is_none() {
                    self.alpn = Some(DEFAULT_ALPN.to_owned());
                }
            }
            SignalType::Candidates | SignalType::Close => {
                if self.app_data.is_some() {
                    return Err(mk_err(format!(
                        "{} does not permit app_data",
                        self.signal_type
                    )));
                }
            }
        }

        Ok(SignalMessage {
            version: self.version,
            signal_type: self.signal_type,
            session_id: self.session_id,
            ice_ufrag: self.ice_ufrag,
            ice_password: self.ice_password,
            cert_fingerprint: self.cert_fingerprint,
            candidates: self.candidates,
            end_of_candidates: self.end_of_candidates,
            alpn: self.alpn,
            tie_breaker: self.tie_breaker,
            reason_code: self.reason_code,
            created_at: self.created_at,
            app_data: self.app_data,
        })
    }
}

/// Compact integer-keyed CBOR wire codec for [`SignalMessage`].
pub struct SignalCodec;

impl SignalCodec {
    /// Encodes a [`SignalMessage`] into compact CBOR bytes compatible with Java `SignalCodec`.
    pub fn encode(message: &SignalMessage) -> Result<Vec<u8>> {
        let mut entries: Vec<(CborValue, CborValue)> = Vec::with_capacity(13);

        entries.push((
            CborValue::Integer(KEY_VERSION.into()),
            CborValue::Integer(message.version.into()),
        ));
        entries.push((
            CborValue::Integer(KEY_TYPE.into()),
            CborValue::Integer(message.signal_type.wire_code().into()),
        ));
        entries.push((
            CborValue::Integer(KEY_SESSION_ID.into()),
            CborValue::Text(message.session_id.clone()),
        ));

        if let Some(ref ufrag) = message.ice_ufrag {
            entries.push((
                CborValue::Integer(KEY_ICE_UFRAG.into()),
                CborValue::Text(ufrag.clone()),
            ));
        }
        if let Some(ref password) = message.ice_password {
            entries.push((
                CborValue::Integer(KEY_ICE_PASSWORD.into()),
                CborValue::Text(password.clone()),
            ));
        }
        if let Some(fp) = message.cert_fingerprint {
            entries.push((
                CborValue::Integer(KEY_CERT_FINGERPRINT.into()),
                CborValue::Bytes(fp.to_vec()),
            ));
        }
        if !message.candidates.is_empty() {
            let packed = message
                .candidates
                .iter()
                .map(|c| CborValue::Bytes(c.pack()))
                .collect();
            entries.push((
                CborValue::Integer(KEY_CANDIDATES.into()),
                CborValue::Array(packed),
            ));
        }
        if message.end_of_candidates {
            entries.push((
                CborValue::Integer(KEY_END_OF_CANDIDATES.into()),
                CborValue::Bool(true),
            ));
        }
        if let Some(ref alpn) = message.alpn
            && alpn != DEFAULT_ALPN
        {
            entries.push((
                CborValue::Integer(KEY_ALPN.into()),
                CborValue::Text(alpn.clone()),
            ));
        }
        if message.tie_breaker != 0 {
            entries.push((
                CborValue::Integer(KEY_TIE_BREAKER.into()),
                CborValue::Integer(message.tie_breaker.into()),
            ));
        }
        if message.reason_code != 0 {
            entries.push((
                CborValue::Integer(KEY_REASON_CODE.into()),
                CborValue::Integer(message.reason_code.into()),
            ));
        }
        if message.created_at != 0 {
            entries.push((
                CborValue::Integer(KEY_CREATED_AT.into()),
                CborValue::Integer(message.created_at.into()),
            ));
        }
        if let Some(ref app_data) = message.app_data {
            entries.push((
                CborValue::Integer(KEY_APP_DATA.into()),
                CborValue::Bytes(app_data.clone()),
            ));
        }

        let mut out = Vec::with_capacity(256);
        ciborium::into_writer(&CborValue::Map(entries), &mut out).map_err(|e| {
            ChannelError::with_source(
                ErrorCode::SignalingError,
                format!("Failed to encode signaling message: {e}"),
                e,
            )
        })?;
        Ok(out)
    }

    /// Decodes a compact CBOR [`SignalMessage`].
    pub fn decode(cbor: &[u8]) -> Result<SignalMessage> {
        if cbor.is_empty() {
            return Err(ChannelError::signaling("Empty signaling payload"));
        }
        let mut cursor = Cursor::new(cbor);
        let root: CborValue = ciborium::from_reader(&mut cursor).map_err(|e| {
            ChannelError::with_source(
                ErrorCode::SignalingError,
                format!("Invalid signaling CBOR payload: {e}"),
                e,
            )
        })?;
        if cursor.position() as usize != cbor.len() {
            return Err(ChannelError::signaling(
                "Unexpected trailing bytes after signaling CBOR map",
            ));
        }
        let CborValue::Map(entries) = root else {
            return Err(ChannelError::signaling(
                "Signaling payload must be a CBOR map",
            ));
        };

        let mut version: u32 = 0;
        let mut signal_type: Option<SignalType> = None;
        let mut session_id: Option<String> = None;
        let mut ice_ufrag: Option<String> = None;
        let mut ice_password: Option<String> = None;
        let mut cert_fingerprint: Option<[u8; FINGERPRINT_BYTES]> = None;
        let mut candidates: Vec<SignalCandidate> = Vec::new();
        let mut end_of_candidates = false;
        let mut alpn: Option<String> = None;
        let mut tie_breaker: u64 = 0;
        let mut reason_code: i32 = 0;
        let mut created_at: u64 = 0;
        let mut app_data: Option<Vec<u8>> = None;

        for (key, value) in entries {
            let CborValue::Integer(int_key) = key else {
                // Unknown non-integer key: skip forward-compatibly.
                continue;
            };
            let Ok(field_key) = u8::try_from(i128::from(int_key)) else {
                // Unknown out-of-range integer key: skip forward-compatibly.
                continue;
            };
            match field_key {
                KEY_VERSION => {
                    let raw = expect_int(value, "version")?;
                    version = u32::try_from(raw).map_err(|_| {
                        ChannelError::signaling(format!(
                            "Unsupported signaling protocol version: {raw}"
                        ))
                    })?;
                }
                KEY_TYPE => {
                    let raw = expect_int(value, "type")?;
                    let code = u8::try_from(raw).map_err(|_| {
                        ChannelError::signaling(format!("Unknown SignalType wire code: {raw}"))
                    })?;
                    signal_type = Some(SignalType::from_wire_code(code)?);
                }
                KEY_SESSION_ID => {
                    session_id = Some(expect_text(value, "sessionId")?);
                }
                KEY_ICE_UFRAG => {
                    ice_ufrag = Some(expect_text(value, "iceUfrag")?);
                }
                KEY_ICE_PASSWORD => {
                    ice_password = Some(expect_text(value, "icePassword")?);
                }
                KEY_CERT_FINGERPRINT => {
                    let bytes = expect_bytes(value, "certFingerprint")?;
                    let fp: [u8; FINGERPRINT_BYTES] = bytes.try_into().map_err(|v: Vec<u8>| {
                        ChannelError::signaling(format!(
                            "certFingerprint must be exactly {FINGERPRINT_BYTES} bytes, got {}",
                            v.len()
                        ))
                    })?;
                    cert_fingerprint = Some(fp);
                }
                KEY_CANDIDATES => {
                    let CborValue::Array(items) = value else {
                        return Err(ChannelError::signaling(
                            "Unexpected CBOR type for candidates: expected array",
                        ));
                    };
                    if items.len() > MAX_CANDIDATES {
                        return Err(ChannelError::signaling(
                            "Too many candidates in signaling message",
                        ));
                    }
                    candidates.clear();
                    for item in items {
                        let raw = expect_bytes(item, "candidate")?;
                        candidates.push(SignalCandidate::unpack(&raw)?);
                    }
                }
                KEY_END_OF_CANDIDATES => {
                    let CborValue::Bool(flag) = value else {
                        return Err(ChannelError::signaling(
                            "Expected boolean for endOfCandidates",
                        ));
                    };
                    end_of_candidates = flag;
                }
                KEY_ALPN => {
                    alpn = Some(expect_text(value, "alpn")?);
                }
                KEY_TIE_BREAKER => {
                    let raw = expect_int(value, "tieBreaker")?;
                    tie_breaker = u64::try_from(raw).map_err(|_| {
                        ChannelError::signaling("tieBreaker must be an unsigned 64-bit integer")
                    })?;
                }
                KEY_REASON_CODE => {
                    let raw = expect_int(value, "reasonCode")?;
                    reason_code = i32::try_from(raw).map_err(|_| {
                        ChannelError::signaling("reasonCode out of 32-bit signed integer range")
                    })?;
                }
                KEY_CREATED_AT => {
                    let raw = expect_int(value, "createdAt")?;
                    if raw < 0 || raw > i128::from(i64::MAX) {
                        return Err(ChannelError::signaling(
                            "createdAt must be a non-negative 64-bit integer",
                        ));
                    }
                    created_at = raw as u64;
                }
                KEY_APP_DATA => {
                    let bytes = expect_bytes(value, "appData")?;
                    if bytes.len() > MAX_APP_DATA_BYTES {
                        return Err(ChannelError::signaling(format!(
                            "appData exceeds maximum length of {MAX_APP_DATA_BYTES} bytes"
                        )));
                    }
                    app_data = if bytes.is_empty() { None } else { Some(bytes) };
                }
                _ => {
                    // Ignore unknown integer keys forward-compatibly.
                }
            }
        }

        if version != PROTOCOL_VERSION {
            return Err(ChannelError::signaling(format!(
                "Unsupported signaling protocol version: {version}"
            )));
        }
        let signal_type = signal_type
            .ok_or_else(|| ChannelError::signaling("Missing required signaling field: type"))?;
        let session_id = session_id.ok_or_else(|| {
            ChannelError::signaling("Missing required signaling field: sessionId")
        })?;

        let mut builder = SignalMessage::builder(signal_type, session_id)
            .version(version)
            .candidates(candidates)
            .end_of_candidates(end_of_candidates)
            .alpn_opt(alpn)
            .tie_breaker(tie_breaker)
            .reason_code(reason_code)
            .created_at(created_at)
            .app_data_opt(app_data);

        match (ice_ufrag, ice_password) {
            (Some(u), Some(p)) => {
                builder = builder.ice_credentials(u, p);
            }
            (None, None) => {}
            _ => {
                return Err(ChannelError::signaling(
                    "Both iceUfrag and icePassword must be present together",
                ));
            }
        }
        if let Some(fp) = cert_fingerprint {
            builder = builder.cert_fingerprint(fp);
        }

        builder.build_with_error_code(ErrorCode::SignalingError)
    }
}

fn expect_int(value: CborValue, field: &str) -> Result<i128> {
    match value {
        CborValue::Integer(int) => Ok(i128::from(int)),
        _ => Err(ChannelError::signaling(format!(
            "Unexpected CBOR type for {field}: expected integer"
        ))),
    }
}

fn expect_text(value: CborValue, field: &str) -> Result<String> {
    match value {
        CborValue::Text(s) => Ok(s),
        _ => Err(ChannelError::signaling(format!(
            "Unexpected CBOR type for {field}: expected text string"
        ))),
    }
}

fn expect_bytes(value: CborValue, field: &str) -> Result<Vec<u8>> {
    match value {
        CborValue::Bytes(b) => Ok(b),
        _ => Err(ChannelError::signaling(format!(
            "Unexpected CBOR type for {field}: expected byte string"
        ))),
    }
}

/// Incoming signaling message paired with its authenticated sender peer ID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IncomingSignal {
    /// Authenticated remote Boson peer ID that sent this signal.
    pub from: Id,
    /// Decoded signaling message.
    pub message: SignalMessage,
}

/// Pluggable signaling transport for exchanging [`SignalMessage`] frames between Boson peers.
pub trait SignalingChannel: Send + Sync {
    /// Sends a signaling message to `remote_peer_id`.
    fn send(&self, remote_peer_id: Id, message: SignalMessage) -> BoxFuture<'_, Result<()>>;

    /// Subscribes to incoming signaling messages.
    ///
    /// Dropping the returned receiver detaches that subscriber automatically.
    fn subscribe_messages(&self) -> mpsc::UnboundedReceiver<IncomingSignal>;
}
