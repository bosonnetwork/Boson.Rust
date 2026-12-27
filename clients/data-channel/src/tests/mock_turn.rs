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

//! Minimal in-process RFC 8656 TURN-UDP and TURN-TCP relay fixture for E2E tests.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use stun_proto::agent::Transmit;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use turn_client_proto::types::TransportType;
use turn_client_proto::types::attribute::{
    ChannelNumber, Data as TurnData, Lifetime, XorPeerAddress, XorRelayedAddress,
};
use turn_client_proto::types::channel::ChannelData;
use turn_client_proto::types::message::{
    ALLOCATE, CHANNEL_BIND, CREATE_PERMISSION, DATA, REFRESH, SEND,
};
use turn_client_proto::types::stun::attribute::{
    ErrorCode as StunErrorCode, MessageIntegrity, Nonce, Realm, XorMappedAddress,
};
use turn_client_proto::types::stun::message::{
    BINDING, IntegrityAlgorithm, LongTermKeyCredentials, Message, MessageClass,
    MessageIntegrityCredentials, MessageWriteVec,
};
use turn_client_proto::types::stun::prelude::{MessageWrite, MessageWriteExt};
use turn_client_proto::types::tcp::{IncomingTcp, StoredTcp, TurnTcpBuffer};

const REALM: &str = "boson.test";
const NONCE: &str = "bosontestnonce01";

#[derive(Clone)]
enum ClientSink {
    Udp {
        server_sock: Arc<UdpSocket>,
        client_addr: SocketAddr,
    },
    Tcp {
        tx: mpsc::UnboundedSender<Vec<u8>>,
    },
}

impl ClientSink {
    async fn send(&self, bytes: Vec<u8>) {
        match self {
            Self::Udp {
                server_sock,
                client_addr,
            } => {
                let _ = server_sock.send_to(&bytes, *client_addr).await;
            }
            Self::Tcp { tx } => {
                let _ = tx.send(bytes);
            }
        }
    }

    fn is_tcp(&self) -> bool {
        matches!(self, Self::Tcp { .. })
    }
}

struct Allocation {
    relay_sock: Arc<UdpSocket>,
    relay_addr: SocketAddr,
    channels_by_id: HashMap<u16, SocketAddr>,
    channels_by_peer: HashMap<SocketAddr, u16>,
    _relay_task: JoinHandle<()>,
}

struct SharedState {
    host_ip: IpAddr,
    creds: MessageIntegrityCredentials,
    allocs: Mutex<HashMap<SocketAddr, Arc<Mutex<Allocation>>>>,
    delete_count: AtomicUsize,
}

impl SharedState {
    fn new(host_ip: IpAddr, username: &str, password: &str) -> Arc<Self> {
        let lt =
            LongTermKeyCredentials::new(username.to_owned(), password.to_owned(), REALM.to_owned());
        Arc::new(Self {
            host_ip,
            creds: lt.into(),
            allocs: Mutex::new(HashMap::new()),
            delete_count: AtomicUsize::new(0),
        })
    }

    async fn handle_frame(
        self: &Arc<Self>,
        client_addr: SocketAddr,
        sink: &ClientSink,
        data: &[u8],
    ) {
        if data.len() >= 4 && (data[0] & 0xc0) == 0x40 {
            if let Ok(ch) = ChannelData::parse(data) {
                let target = {
                    let alloc = self.allocs.lock().unwrap().get(&client_addr).cloned();
                    alloc.and_then(|a| {
                        let g = a.lock().unwrap();
                        g.channels_by_id
                            .get(&ch.id())
                            .copied()
                            .map(|peer| (g.relay_sock.clone(), peer))
                    })
                };
                if let Some((sock, peer)) = target {
                    let _ = sock.send_to(ch.data(), peer).await;
                }
            }
            return;
        }

        let Ok(msg) = Message::from_bytes(data) else {
            return;
        };

        if msg.has_class(MessageClass::Indication) && msg.method() == SEND {
            if let (Ok(peer_attr), Ok(payload)) = (
                msg.attribute::<XorPeerAddress>(),
                msg.attribute::<TurnData>(),
            ) {
                let peer = peer_attr.addr(msg.transaction_id());
                let sock = self
                    .allocs
                    .lock()
                    .unwrap()
                    .get(&client_addr)
                    .map(|a| a.lock().unwrap().relay_sock.clone());
                if let Some(sock) = sock {
                    let _ = sock.send_to(payload.data(), peer).await;
                }
            }
            return;
        }

        if !msg.has_class(MessageClass::Request) {
            return;
        }

        // Plain STUN Binding request (no long-term auth required).
        if msg.method() == BINDING {
            let mut resp = Message::builder_success(&msg, MessageWriteVec::new());
            let mapped = XorMappedAddress::new(client_addr, msg.transaction_id());
            let _ = resp.add_attribute(&mapped);
            sink.send(resp.finish()).await;
            return;
        }

        // Require Message-Integrity for TURN requests; challenge with 401 first.
        if msg.attribute::<MessageIntegrity>().is_err() {
            let mut err = Message::builder_error(&msg, MessageWriteVec::new());
            let _ = err.add_attribute(
                &StunErrorCode::new(StunErrorCode::UNAUTHORIZED, "Unauthorized").unwrap(),
            );
            let _ = err.add_attribute(&Realm::new(REALM).unwrap());
            let _ = err.add_attribute(&Nonce::new(NONCE).unwrap());
            sink.send(err.finish()).await;
            return;
        }

        match msg.method() {
            ALLOCATE => {
                let existing_addr = self
                    .allocs
                    .lock()
                    .unwrap()
                    .get(&client_addr)
                    .map(|a| a.lock().unwrap().relay_addr);
                let relay_addr = if let Some(addr) = existing_addr {
                    addr
                } else {
                    let Ok(sock) = UdpSocket::bind(SocketAddr::new(self.host_ip, 0)).await else {
                        return;
                    };
                    let Ok(addr) = sock.local_addr() else {
                        return;
                    };
                    let relay_sock = Arc::new(sock);
                    let state_clone = self.clone();
                    let sink_clone = sink.clone();
                    let relay_rx = relay_sock.clone();
                    let task = tokio::spawn(async move {
                        let mut buf = [0u8; 2048];
                        while let Ok((n, peer)) = relay_rx.recv_from(&mut buf).await {
                            let ch_id = state_clone
                                .allocs
                                .lock()
                                .unwrap()
                                .get(&client_addr)
                                .and_then(|a| {
                                    a.lock().unwrap().channels_by_peer.get(&peer).copied()
                                });
                            let frame = if let Some(cid) = ch_id {
                                let cd = ChannelData::new(cid, &buf[..n]);
                                let raw_len = 4 + n;
                                let wire_len = if sink_clone.is_tcp() {
                                    (raw_len + 3) & !3
                                } else {
                                    raw_len
                                };
                                let mut out = vec![0u8; wire_len];
                                let _ = cd.write_into_unchecked(&mut out[..raw_len]);
                                out
                            } else {
                                let mut ind =
                                    Message::builder_indication(DATA, MessageWriteVec::new());
                                let tid = ind.transaction_id();
                                let _ = ind.add_attribute(&XorPeerAddress::new(peer, tid));
                                let _ = ind.add_attribute(&TurnData::new(&buf[..n]));
                                ind.finish()
                            };
                            sink_clone.send(frame).await;
                        }
                    });
                    let alloc = Arc::new(Mutex::new(Allocation {
                        relay_sock,
                        relay_addr: addr,
                        channels_by_id: HashMap::new(),
                        channels_by_peer: HashMap::new(),
                        _relay_task: task,
                    }));
                    self.allocs.lock().unwrap().insert(client_addr, alloc);
                    addr
                };

                let mut resp = Message::builder_success(&msg, MessageWriteVec::new());
                let tid = msg.transaction_id();
                let _ = resp.add_attribute(&XorRelayedAddress::new(relay_addr, tid));
                let _ = resp.add_attribute(&XorMappedAddress::new(client_addr, tid));
                let _ = resp.add_attribute(&Lifetime::new(600));
                let _ = resp.add_message_integrity(&self.creds, IntegrityAlgorithm::Sha1);
                sink.send(resp.finish()).await;
            }
            CREATE_PERMISSION => {
                let mut resp = Message::builder_success(&msg, MessageWriteVec::new());
                let _ = resp.add_message_integrity(&self.creds, IntegrityAlgorithm::Sha1);
                sink.send(resp.finish()).await;
            }
            CHANNEL_BIND => {
                if let (Ok(ch_num), Ok(peer_attr)) = (
                    msg.attribute::<ChannelNumber>(),
                    msg.attribute::<XorPeerAddress>(),
                ) {
                    let peer = peer_attr.addr(msg.transaction_id());
                    if let Some(alloc) = self.allocs.lock().unwrap().get(&client_addr).cloned() {
                        let mut g = alloc.lock().unwrap();
                        g.channels_by_id.insert(ch_num.channel(), peer);
                        g.channels_by_peer.insert(peer, ch_num.channel());
                    }
                }
                let mut resp = Message::builder_success(&msg, MessageWriteVec::new());
                let _ = resp.add_message_integrity(&self.creds, IntegrityAlgorithm::Sha1);
                sink.send(resp.finish()).await;
            }
            REFRESH => {
                let secs = msg
                    .attribute::<Lifetime>()
                    .map(|l| l.seconds())
                    .unwrap_or(600);
                if secs == 0 {
                    self.delete_count.fetch_add(1, Ordering::AcqRel);
                    if let Some(alloc) = self.allocs.lock().unwrap().remove(&client_addr) {
                        alloc.lock().unwrap()._relay_task.abort();
                    }
                }
                let mut resp = Message::builder_success(&msg, MessageWriteVec::new());
                let _ = resp.add_attribute(&Lifetime::new(secs));
                let _ = resp.add_message_integrity(&self.creds, IntegrityAlgorithm::Sha1);
                sink.send(resp.finish()).await;
            }
            _ => {}
        }
    }
}

pub(crate) struct MockTurnServer {
    udp_addr: SocketAddr,
    tcp_addr: SocketAddr,
    state: Arc<SharedState>,
    tasks: Vec<JoinHandle<()>>,
}

impl MockTurnServer {
    pub(crate) async fn start(host_ip: IpAddr, username: &str, password: &str) -> Self {
        let state = SharedState::new(host_ip, username, password);

        let udp_sock = Arc::new(
            UdpSocket::bind(SocketAddr::new(host_ip, 0))
                .await
                .expect("bind mock TURN UDP"),
        );
        let udp_addr = udp_sock.local_addr().unwrap();

        let tcp_listener = TcpListener::bind(SocketAddr::new(host_ip, 0))
            .await
            .expect("bind mock TURN TCP");
        let tcp_addr = tcp_listener.local_addr().unwrap();

        let udp_state = state.clone();
        let udp_sock_task = udp_sock.clone();
        let udp_task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, client_addr)) = udp_sock_task.recv_from(&mut buf).await {
                let sink = ClientSink::Udp {
                    server_sock: udp_sock_task.clone(),
                    client_addr,
                };
                udp_state.handle_frame(client_addr, &sink, &buf[..n]).await;
            }
        });

        let tcp_state = state.clone();
        let tcp_task = tokio::spawn(async move {
            while let Ok((stream, client_addr)) = tcp_listener.accept().await {
                let _ = stream.set_nodelay(true);
                let conn_state = tcp_state.clone();
                let local_addr = tcp_addr;
                tokio::spawn(async move {
                    let (mut reader, mut writer) = stream.into_split();
                    let (tx, mut rx) = mpsc::unbounded_channel::<Vec<u8>>();
                    let write_task = tokio::spawn(async move {
                        while let Some(frame) = rx.recv().await {
                            if writer.write_all(&frame).await.is_err() {
                                break;
                            }
                        }
                    });

                    let sink = ClientSink::Tcp { tx };
                    let mut framer = TurnTcpBuffer::new();
                    let mut buf = [0u8; 4096];
                    while let Ok(n) = reader.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                        let transmit = Transmit::new(
                            buf[..n].to_vec(),
                            TransportType::Tcp,
                            client_addr,
                            local_addr,
                        );
                        if let Some(first) = framer.incoming_tcp(transmit) {
                            let bytes = match &first {
                                IncomingTcp::CompleteMessage(t, r)
                                | IncomingTcp::CompleteChannel(t, r) => t.data[r.clone()].to_vec(),
                                IncomingTcp::StoredMessage(d, _)
                                | IncomingTcp::StoredChannel(d, _) => d.clone(),
                            };
                            conn_state.handle_frame(client_addr, &sink, &bytes).await;
                            while let Some(next) = framer.poll_recv() {
                                let next_bytes = match next {
                                    StoredTcp::Message(d) | StoredTcp::Channel(d) => d,
                                };
                                conn_state
                                    .handle_frame(client_addr, &sink, &next_bytes)
                                    .await;
                            }
                        }
                    }
                    write_task.abort();
                });
            }
        });

        Self {
            udp_addr,
            tcp_addr,
            state,
            tasks: vec![udp_task, tcp_task],
        }
    }

    pub(crate) fn udp_addr(&self) -> SocketAddr {
        self.udp_addr
    }

    pub(crate) fn tcp_addr(&self) -> SocketAddr {
        self.tcp_addr
    }

    pub(crate) fn delete_count(&self) -> usize {
        self.state.delete_count.load(Ordering::Acquire)
    }
}

impl Drop for MockTurnServer {
    fn drop(&mut self) {
        for t in &self.tasks {
            t.abort();
        }
        if let Ok(mut map) = self.state.allocs.lock() {
            for (_, alloc) in map.drain() {
                if let Ok(g) = alloc.lock() {
                    g._relay_task.abort();
                }
            }
        }
    }
}
