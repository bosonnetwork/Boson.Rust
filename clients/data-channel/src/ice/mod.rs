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

//! STUN/TURN server descriptors and ICE server provider abstractions.

pub mod boson_provider;

use std::collections::HashSet;
use std::fmt;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket as StdUdpSocket};
use std::pin::Pin;
use std::sync::Arc;

use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;
use tracing::debug;

use crate::config::DataChannelConfig;
use crate::error::{ChannelError, Result};
use crate::signal::{IceCandidateType, IceTransport, SignalCandidate};

pub use boson_provider::{BosonIceServerProvider, BosonIceServerProviderBuilder};

/// Boxed `Send` future returned by dyn-compatible async provider traits.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Immutable STUN or TURN server descriptor used during ICE candidate gathering.
///
/// Both [`fmt::Display`] and [`fmt::Debug`] omit TURN credentials so logging an
/// `IceServer` never leaks usernames or passwords.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct IceServer {
    host: String,
    port: u16,
    transport: IceTransport,
    turn: bool,
    username: Option<String>,
    password: Option<String>,
}

impl IceServer {
    /// Default STUN/TURN port (RFC 8489 / RFC 8656).
    pub const DEFAULT_PORT: u16 = 3478;

    fn new_inner(
        host: impl Into<String>,
        port: u16,
        transport: IceTransport,
        turn: bool,
        username: Option<String>,
        password: Option<String>,
    ) -> Result<Self> {
        let host = host.into();
        if host.is_empty() {
            return Err(ChannelError::invalid_input("host must be non-empty"));
        }
        if port == 0 {
            return Err(ChannelError::invalid_input("port must be in 1..=65535"));
        }
        if turn {
            let user = username.filter(|s| !s.is_empty()).ok_or_else(|| {
                ChannelError::invalid_input("TURN server requires non-empty username and password")
            })?;
            let pass = password.filter(|s| !s.is_empty()).ok_or_else(|| {
                ChannelError::invalid_input("TURN server requires non-empty username and password")
            })?;
            Ok(Self {
                host,
                port,
                transport,
                turn: true,
                username: Some(user),
                password: Some(pass),
            })
        } else {
            Ok(Self {
                host,
                port,
                transport,
                turn: false,
                username: None,
                password: None,
            })
        }
    }

    /// Creates a STUN server descriptor over UDP.
    pub fn stun(host: impl Into<String>, port: u16) -> Result<Self> {
        Self::new_inner(host, port, IceTransport::Udp, false, None, None)
    }

    /// Creates a STUN server descriptor with an explicit transport protocol.
    pub fn stun_with_transport(
        host: impl Into<String>,
        port: u16,
        transport: IceTransport,
    ) -> Result<Self> {
        Self::new_inner(host, port, transport, false, None, None)
    }

    /// Creates a TURN server descriptor with long-term credentials.
    pub fn turn(
        host: impl Into<String>,
        port: u16,
        transport: IceTransport,
        username: impl Into<String>,
        password: impl Into<String>,
    ) -> Result<Self> {
        Self::new_inner(
            host,
            port,
            transport,
            true,
            Some(username.into()),
            Some(password.into()),
        )
    }

    /// Parses a standard RFC 7064 / RFC 7065 `stun:` or `turn:` URI into an [`IceServer`].
    ///
    /// Supported forms:
    /// - `stun:host` or `stun:host:port` (IPv6 literals bracketed, e.g. `stun:[::1]:3478`)
    /// - `turn:host[:port][?transport=udp|tcp]`
    pub fn parse_uri(uri: &str, username: Option<&str>, password: Option<&str>) -> Result<Self> {
        let colon = uri.find(':').ok_or_else(|| {
            ChannelError::invalid_input(format!("Missing scheme in ICE server URI: {uri}"))
        })?;
        if colon == 0 {
            return Err(ChannelError::invalid_input(format!(
                "Missing scheme in ICE server URI: {uri}"
            )));
        }
        let scheme = uri[..colon].to_ascii_lowercase();
        let is_turn = match scheme.as_str() {
            "stun" => false,
            "turn" => true,
            _ => {
                return Err(ChannelError::invalid_input(format!(
                    "Unsupported ICE server URI scheme: {scheme}"
                )));
            }
        };

        let remainder = uri[colon + 1..]
            .strip_prefix("//")
            .unwrap_or(&uri[colon + 1..]);
        let (host_port, query) = match remainder.find('?') {
            Some(idx) => (&remainder[..idx], Some(&remainder[idx + 1..])),
            None => (remainder, None),
        };

        let mut transport = IceTransport::Udp;
        if let Some(q) = query
            && !q.is_empty()
        {
            for param in q.split('&') {
                let Some((k, v)) = param.split_once('=') else {
                    continue;
                };
                if k.is_empty() {
                    continue;
                }
                if k.eq_ignore_ascii_case("transport") {
                    if v.eq_ignore_ascii_case("udp") {
                        transport = IceTransport::Udp;
                    } else if v.eq_ignore_ascii_case("tcp") {
                        transport = IceTransport::Tcp;
                    } else {
                        return Err(ChannelError::invalid_input(format!(
                            "Unsupported ICE transport: {v}"
                        )));
                    }
                }
            }
        }

        let (host, port) = if let Some(rest) = host_port.strip_prefix('[') {
            let close_bracket = rest.find(']').ok_or_else(|| {
                ChannelError::invalid_input(format!("Malformed IPv6 host in URI: {uri}"))
            })?;
            if close_bracket == 0 {
                return Err(ChannelError::invalid_input(format!(
                    "Malformed IPv6 host in URI: {uri}"
                )));
            }
            let host = &rest[..close_bracket];
            let after = &rest[close_bracket + 1..];
            let port = if after.is_empty() {
                Self::DEFAULT_PORT
            } else if let Some(port_text) = after.strip_prefix(':') {
                parse_port(port_text, uri)?
            } else {
                return Err(ChannelError::invalid_input(format!(
                    "Unexpected trailing characters in URI: {uri}"
                )));
            };
            (host, port)
        } else {
            let first_colon = host_port.find(':');
            let last_colon = host_port.rfind(':');
            if first_colon != last_colon {
                return Err(ChannelError::invalid_input(format!(
                    "IPv6 host must be enclosed in brackets in URI: {uri}"
                )));
            }
            match last_colon {
                Some(idx) => (&host_port[..idx], parse_port(&host_port[idx + 1..], uri)?),
                None => (host_port, Self::DEFAULT_PORT),
            }
        };

        if host.is_empty() {
            return Err(ChannelError::invalid_input(format!(
                "Empty host in ICE server URI: {uri}"
            )));
        }

        if is_turn {
            Self::turn(
                host,
                port,
                transport,
                username.unwrap_or_default(),
                password.unwrap_or_default(),
            )
        } else {
            Self::stun_with_transport(host, port, transport)
        }
    }

    /// Returns the server hostname or IP address literal (without IPv6 brackets).
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Returns the server port.
    pub const fn port(&self) -> u16 {
        self.port
    }

    /// Returns the transport protocol (UDP or TCP).
    pub const fn transport(&self) -> IceTransport {
        self.transport
    }

    /// Returns `true` for TURN relay servers and `false` for STUN servers.
    pub const fn is_turn(&self) -> bool {
        self.turn
    }

    /// Returns the TURN credential username, or `None` for STUN.
    pub fn username(&self) -> Option<&str> {
        self.username.as_deref()
    }

    /// Returns the TURN credential password, or `None` for STUN.
    pub fn password(&self) -> Option<&str> {
        self.password.as_deref()
    }
}

impl fmt::Display for IceServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let scheme = if self.turn { "turn" } else { "stun" };
        let transport = match self.transport {
            IceTransport::Udp => "udp",
            IceTransport::Tcp => "tcp",
        };
        if self.host.contains(':') && !self.host.starts_with('[') {
            write!(
                f,
                "{scheme}:[{}]:{}?transport={transport}",
                self.host, self.port
            )
        } else {
            write!(
                f,
                "{scheme}:{}:{}?transport={transport}",
                self.host, self.port
            )
        }
    }
}

impl fmt::Debug for IceServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IceServer")
            .field("uri", &self.to_string())
            .field("turn", &self.turn)
            .field("has_credentials", &self.username.is_some())
            .finish()
    }
}

fn parse_port(port_text: &str, uri: &str) -> Result<u16> {
    let port: u16 = port_text
        .parse()
        .map_err(|_| ChannelError::invalid_input(format!("Invalid port in URI: {uri}")))?;
    if port == 0 {
        return Err(ChannelError::invalid_input(format!(
            "Port out of range in URI: {uri}"
        )));
    }
    Ok(port)
}

/// Asynchronous provider of STUN and TURN servers for ICE candidate gathering.
pub trait IceServerProvider: Send + Sync {
    /// Fetches a fresh list of STUN/TURN servers for a channel session.
    fn get_ice_servers(&self) -> BoxFuture<'_, Result<Vec<IceServer>>>;
}

/// Static [`IceServerProvider`] returning a fixed list of preconfigured servers.
#[derive(Debug, Clone, Default)]
pub struct StaticIceServerProvider {
    servers: Vec<IceServer>,
}

impl StaticIceServerProvider {
    /// Creates a provider that returns no STUN or TURN servers (host-only ICE).
    pub const fn empty() -> Self {
        Self {
            servers: Vec::new(),
        }
    }

    /// Creates a provider returning `servers`.
    pub fn new(servers: impl IntoIterator<Item = IceServer>) -> Self {
        Self {
            servers: servers.into_iter().collect(),
        }
    }
}

impl IceServerProvider for StaticIceServerProvider {
    fn get_ice_servers(&self) -> BoxFuture<'_, Result<Vec<IceServer>>> {
        let servers = self.servers.clone();
        Box::pin(async move { Ok(servers) })
    }
}

/// Nominated ICE candidate pair actively carrying DataChannel traffic.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectedPair {
    local: SignalCandidate,
    remote: SignalCandidate,
}

impl SelectedPair {
    /// Creates a new [`SelectedPair`].
    pub const fn new(local: SignalCandidate, remote: SignalCandidate) -> Self {
        Self { local, remote }
    }

    /// Returns the selected local candidate.
    pub const fn local(&self) -> &SignalCandidate {
        &self.local
    }

    /// Returns the selected remote candidate.
    pub const fn remote(&self) -> &SignalCandidate {
        &self.remote
    }

    /// Returns `true` if either endpoint is using a TURN relayed candidate.
    pub const fn is_relayed(&self) -> bool {
        matches!(self.local.candidate_type(), IceCandidateType::Relayed)
            || matches!(self.remote.candidate_type(), IceCandidateType::Relayed)
    }

    /// Returns a concise path classification for diagnostic logs (e.g. `direct (HOST <-> PRFLX)`).
    pub fn describe_path(&self) -> String {
        let kind = if self.is_relayed() {
            "relayed"
        } else {
            "direct"
        };
        format!(
            "{kind} ({} <-> {})",
            self.local.candidate_type(),
            self.remote.candidate_type()
        )
    }
}

impl fmt::Display for SelectedPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "SelectedPair[path={}, local={}, remote={}]",
            self.describe_path(),
            self.local,
            self.remote
        )
    }
}

const UDP_SO_RCVBUF_BYTES: usize = 2 * 1024 * 1024;
const UDP_SO_SNDBUF_BYTES: usize = 1024 * 1024;

/// Discovers usable local non-loopback IP addresses (or returns explicit `config.bind_addresses()`).
pub(crate) fn select_local_bind_addresses(config: &DataChannelConfig) -> Vec<IpAddr> {
    if !config.bind_addresses().is_empty() {
        let mut seen = HashSet::new();
        return config
            .bind_addresses()
            .iter()
            .copied()
            .filter(|ip| seen.insert(*ip))
            .collect();
    }

    let Ok(ifaces) = get_if_addrs::get_if_addrs() else {
        return Vec::new();
    };

    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    let mut fallback_v4 = Vec::new();
    let mut fallback_v6 = Vec::new();
    let mut seen = HashSet::new();
    for iface in ifaces {
        let ip = iface.ip();
        if !is_usable_host_ip(ip) || !seen.insert(ip) {
            continue;
        }
        if is_point_to_point_or_tunnel_interface(&iface) {
            match ip {
                IpAddr::V4(_) => fallback_v4.push(ip),
                IpAddr::V6(_) => fallback_v6.push(ip),
            }
            continue;
        }
        match ip {
            IpAddr::V4(_) => v4.push(ip),
            IpAddr::V6(_) => v6.push(ip),
        }
    }
    v4.extend(v6);
    if !v4.is_empty() {
        return v4;
    }
    fallback_v4.extend(fallback_v6);
    fallback_v4
}

pub(crate) fn is_point_to_point_or_tunnel_interface(iface: &get_if_addrs::Interface) -> bool {
    if let get_if_addrs::IfAddr::V4(ref v4) = iface.addr
        && v4.broadcast.is_none()
    {
        // Point-to-point IPv4 interfaces (e.g. VPN TUN devices like utun/tun/ppp) lack IFF_BROADCAST.
        return true;
    }
    let name = iface.name.to_ascii_lowercase();
    const TUNNEL_PREFIXES: &[&str] = &[
        "utun", "tun", "tap", "ppp", "gif", "stf", "awdl", "llw", "ipsec", "wg",
    ];
    TUNNEL_PREFIXES.iter().any(|p| name.starts_with(p))
}

fn is_usable_host_ip(ip: IpAddr) -> bool {
    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
        return false;
    }
    match ip {
        IpAddr::V4(v4) => !v4.is_link_local() && !v4.is_broadcast(),
        IpAddr::V6(v6) => {
            // Exclude IPv6 link-local fe80::/10.
            let seg0 = v6.segments()[0];
            (seg0 & 0xffc0) != 0xfe80
        }
    }
}

/// Determines the best outbound local IP for reaching `server_addr` (for TURN UDP/TCP).
pub(crate) fn select_outbound_local_ip(
    server_addr: SocketAddr,
    host_ips: &[IpAddr],
) -> Option<IpAddr> {
    let probe_bind = match server_addr {
        SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    };
    if let Ok(sock) = StdUdpSocket::bind(probe_bind)
        && sock.connect(server_addr).is_ok()
        && let Ok(local) = sock.local_addr()
    {
        let ip = local.ip();
        if !ip.is_unspecified() && (!ip.is_loopback() || server_addr.ip().is_loopback()) {
            return Some(ip);
        }
    }

    // Fallback to first matching-family discovered host IP.
    host_ips
        .iter()
        .copied()
        .find(|ip| ip.is_ipv4() == server_addr.is_ipv4())
}

/// Binds a non-blocking Tokio UDP socket on `(ip, 0)` with generous OS socket buffers.
pub(crate) fn bind_udp_socket(ip: IpAddr) -> io::Result<(SocketAddr, Arc<UdpSocket>)> {
    let domain = match ip {
        IpAddr::V4(_) => Domain::IPV4,
        IpAddr::V6(_) => Domain::IPV6,
    };
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    if ip.is_ipv6() {
        let _ = sock.set_only_v6(true);
    }
    if let Err(e) = sock.set_recv_buffer_size(UDP_SO_RCVBUF_BYTES) {
        debug!(bytes = UDP_SO_RCVBUF_BYTES, error = %e, "Could not resize UDP SO_RCVBUF");
    }
    if let Err(e) = sock.set_send_buffer_size(UDP_SO_SNDBUF_BYTES) {
        debug!(bytes = UDP_SO_SNDBUF_BYTES, error = %e, "Could not resize UDP SO_SNDBUF");
    }
    sock.set_nonblocking(true)?;
    sock.bind(&SocketAddr::new(ip, 0).into())?;
    let std_sock: StdUdpSocket = sock.into();
    let local_addr = std_sock.local_addr()?;
    let tokio_sock = UdpSocket::from_std(std_sock)?;
    Ok((local_addr, Arc::new(tokio_sock)))
}
