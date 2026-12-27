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

//! Opt-in stress and throughput benchmark suite for `boson-datachannel`.
//!
//! Run in release mode for representative throughput numbers:
//! ```text
//! cargo test --release -p boson-datachannel --test stress_and_bench -- --ignored --nocapture
//! ```

use std::collections::{HashMap, HashSet};
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use boson_api::{CryptoIdentity, Id, Identity};
use boson_datachannel::{
    BoxFuture, ChannelStats, CongestionControl, DataChannel, DataChannelConfig, DataChannelManager,
    DataStream, IncomingSignal, Result, SignalMessage, SignalingChannel, Tunnel, TunnelEndpoint,
    TunnelMode, TunnelPolicy,
};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio::time::timeout;

const KIB: usize = 1024;
const MIB: usize = 1024 * KIB;
const WRITE_CHUNK_BYTES: usize = 32 * KIB;

struct InMemoryBus {
    peers: Mutex<HashMap<Id, Vec<mpsc::UnboundedSender<IncomingSignal>>>>,
}

impl InMemoryBus {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            peers: Mutex::new(HashMap::new()),
        })
    }

    fn channel_for(self: &Arc<Self>, local_id: Id) -> Arc<BusEndpoint> {
        Arc::new(BusEndpoint {
            local_id,
            bus: self.clone(),
        })
    }
}

struct BusEndpoint {
    local_id: Id,
    bus: Arc<InMemoryBus>,
}

impl SignalingChannel for BusEndpoint {
    fn send(&self, remote_peer_id: Id, message: SignalMessage) -> BoxFuture<'_, Result<()>> {
        let from = self.local_id;
        let bus = self.bus.clone();
        Box::pin(async move {
            let senders = bus
                .peers
                .lock()
                .unwrap()
                .get(&remote_peer_id)
                .cloned()
                .unwrap_or_default();
            for tx in senders {
                let _ = tx.send(IncomingSignal {
                    from,
                    message: message.clone(),
                });
            }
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

fn bench_config(cc: CongestionControl, max_streams: u64) -> DataChannelConfig {
    DataChannelConfig::builder()
        .connect_timeout(Duration::from_secs(15))
        .congestion_control(cc)
        .max_bidi_streams(max_streams)
        .max_uni_streams(max_streams)
        .require_identity_binding(false)
        .build()
        .unwrap()
}

fn deterministic_block(len: usize, seed: u64) -> Vec<u8> {
    let mut out = vec![0u8; len];
    let mut s = seed ^ 0x5475_6e6e_656c_u64;
    for b in &mut out {
        s = s
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        *b = (s >> 56) as u8;
    }
    out
}

fn repeated_sha256(block: &[u8], total_bytes: u64) -> [u8; 32] {
    let mut hasher = Sha256::new();
    let mut remaining = total_bytes;
    while remaining > 0 {
        let n = (remaining as usize).min(block.len());
        hasher.update(&block[..n]);
        remaining -= n as u64;
    }
    hasher.finalize().into()
}

fn sha256_slice(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().into()
}

/// Raises the soft `RLIMIT_NOFILE` limit on Unix (macOS terminals default to 256,
/// whereas 64 concurrent in-process tunnel connections use ~270 sockets).
#[cfg(unix)]
#[allow(unsafe_code)]
fn ensure_nofile_limit(min_fds: u64) {
    let mut lim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `getrlimit` writes into the valid local `lim` struct.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) } != 0 {
        return;
    }
    let target = (min_fds as libc::rlim_t).min(lim.rlim_max);
    if lim.rlim_cur < target {
        lim.rlim_cur = target;
        // SAFETY: `setrlimit` reads the valid local `lim` struct with `rlim_cur <= rlim_max`.
        let _ = unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &lim) };
    }
}

#[cfg(not(unix))]
fn ensure_nofile_limit(_min_fds: u64) {}

async fn start_echo_server() -> (u16, JoinHandle<()>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = tokio::spawn(async move {
        loop {
            let (mut sock, _) = match listener.accept().await {
                Ok(pair) => pair,
                Err(err) => {
                    eprintln!("[echo_server] transient accept error: {err}");
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    continue;
                }
            };
            let _ = sock.set_nodelay(true);
            tokio::spawn(async move {
                let (mut r, mut w) = sock.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
                let _ = w.shutdown().await;
            });
        }
    });
    (port, handle)
}

async fn verify_tcp_echo_streaming(
    endpoint: &TunnelEndpoint,
    block: Arc<Vec<u8>>,
    total_bytes: u64,
    expected_sha: [u8; 32],
) -> Duration {
    let mut sock = TcpStream::connect((endpoint.host(), endpoint.port()))
        .await
        .expect("connect tcp");
    let _ = sock.set_nodelay(true);

    // Warmup 1 MiB echo to bring QUIC cwnd out of slow start.
    let warmup_sha = sha256_slice(&block);
    verify_socket_echo_round(&mut sock, &block, block.len() as u64, warmup_sha).await;

    let start = Instant::now();
    verify_socket_echo_round(&mut sock, &block, total_bytes, expected_sha).await;
    let elapsed = start.elapsed();
    let _ = sock.shutdown().await;
    elapsed
}

async fn verify_socket_echo_round(
    sock: &mut TcpStream,
    block: &[u8],
    total_bytes: u64,
    expected_sha: [u8; 32],
) {
    let (mut r, mut w) = sock.split();
    let write_fut = async {
        let mut remaining = total_bytes;
        while remaining > 0 {
            let n = (remaining as usize).min(block.len());
            w.write_all(&block[..n]).await.unwrap();
            remaining -= n as u64;
        }
        w.flush().await.unwrap();
    };
    let read_fut = async {
        let mut hasher = Sha256::new();
        let mut buf = vec![0u8; 64 * KIB];
        let mut remaining = total_bytes;
        while remaining > 0 {
            let want = (remaining as usize).min(buf.len());
            let n = r.read(&mut buf[..want]).await.unwrap();
            assert!(n > 0, "unexpected EOF with {remaining} bytes remaining");
            hasher.update(&buf[..n]);
            remaining -= n as u64;
        }
        let digest: [u8; 32] = hasher.finalize().into();
        assert_eq!(digest, expected_sha, "echo SHA-256 mismatch");
    };
    tokio::join!(write_fut, read_fut);
}

async fn verify_stream_echo_round(
    stream: &mut DataStream,
    block: &[u8],
    total_bytes: u64,
    expected_sha: [u8; 32],
) {
    let (mut r, mut w) = tokio::io::split(stream);
    let write_fut = async {
        let mut remaining = total_bytes;
        while remaining > 0 {
            let n = (remaining as usize).min(block.len());
            w.write_all(&block[..n]).await.unwrap();
            remaining -= n as u64;
        }
        w.flush().await.unwrap();
    };
    let read_fut = async {
        let mut hasher = Sha256::new();
        let mut buf = vec![0u8; 64 * KIB];
        let mut remaining = total_bytes;
        while remaining > 0 {
            let want = (remaining as usize).min(buf.len());
            let n = r.read(&mut buf[..want]).await.unwrap();
            assert!(
                n > 0,
                "unexpected stream EOF with {remaining} bytes remaining"
            );
            hasher.update(&buf[..n]);
            remaining -= n as u64;
        }
        let digest: [u8; 32] = hasher.finalize().into();
        assert_eq!(digest, expected_sha, "DataStream echo SHA-256 mismatch");
    };
    tokio::join!(write_fut, read_fut);
}

fn format_stats_delta(
    a0: ChannelStats,
    a1: ChannelStats,
    b0: ChannelStats,
    b1: ChannelStats,
) -> String {
    format!(
        "alice(sent={}, lost={}, retrans={}, rtt={:.2}ms) bob(sent={}, lost={}, retrans={}, rtt={:.2}ms)",
        a1.sent.saturating_sub(a0.sent),
        a1.lost.saturating_sub(a0.lost),
        a1.retrans.saturating_sub(a0.retrans),
        a1.rtt.as_secs_f64() * 1000.0,
        b1.sent.saturating_sub(b0.sent),
        b1.lost.saturating_sub(b0.lost),
        b1.retrans.saturating_sub(b0.retrans),
        b1.rtt.as_secs_f64() * 1000.0,
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "opt-in stress test; run with --release --test stress_and_bench -- --ignored --nocapture"]
async fn stress_4096_concurrent_streams_and_credit_reuse() {
    const BATCHES: usize = 64;
    const STREAMS_PER_TYPE_PER_PEER: usize = 16;
    const STREAMS_PER_PEER: usize = 2 * STREAMS_PER_TYPE_PER_PEER;
    const STREAMS_PER_BATCH: usize = 2 * STREAMS_PER_PEER;
    const TOTAL_STREAMS: usize = BATCHES * STREAMS_PER_BATCH;

    let started = Instant::now();
    println!("[stress_4096_streams] Starting {TOTAL_STREAMS} streams across {BATCHES} batches");

    let user_id = *CryptoIdentity::random().id();
    let alice_id = Arc::new(CryptoIdentity::random());
    let bob_id = Arc::new(CryptoIdentity::random());
    let bus = InMemoryBus::new();

    let cfg = DataChannelConfig::builder()
        .connect_timeout(Duration::from_secs(15))
        .max_bidi_streams(STREAMS_PER_PEER as u64)
        .max_uni_streams(STREAMS_PER_PEER as u64)
        .initial_max_data(512 * KIB as u64)
        .initial_max_stream_data(128 * KIB as u64)
        .stream_read_buffer_bytes(64 * KIB)
        .require_identity_binding(false)
        .build()
        .unwrap();

    let (alice_mgr, _a_in) =
        DataChannelManager::builder(bus.channel_for(*alice_id.id()), user_id, alice_id.clone())
            .config(cfg.clone())
            .build()
            .unwrap();
    let (bob_mgr, mut bob_in) =
        DataChannelManager::builder(bus.channel_for(*bob_id.id()), user_id, bob_id.clone())
            .config(cfg)
            .build()
            .unwrap();

    let bob_accept = tokio::spawn(async move {
        let offer = bob_in.recv().await.unwrap();
        offer.accept().await.unwrap()
    });
    let alice_ch = alice_mgr.open_channel(*bob_id.id()).await.unwrap();
    let bob_ch = bob_accept.await.unwrap();

    // Shared dispatch maps routing accepted streams on each peer by stream ID.
    let alice_waiters: Arc<Mutex<HashMap<u64, oneshot::Sender<DataStream>>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let bob_waiters: Arc<Mutex<HashMap<u64, oneshot::Sender<DataStream>>>> =
        Arc::new(Mutex::new(HashMap::new()));

    let spawn_acceptor =
        |ch: DataChannel, waiters: Arc<Mutex<HashMap<u64, oneshot::Sender<DataStream>>>>| {
            tokio::spawn(async move {
                while let Some(stream) = ch.accept_stream().await {
                    let id = stream.id();
                    let tx = waiters.lock().unwrap().remove(&id);
                    if let Some(tx) = tx {
                        let _ = tx.send(stream);
                    } else {
                        panic!("Unexpected incoming stream id={id}");
                    }
                }
            })
        };
    let _a_acc = spawn_acceptor(alice_ch.clone(), alice_waiters.clone());
    let _b_acc = spawn_acceptor(bob_ch.clone(), bob_waiters.clone());

    let mut seen_ids = HashSet::with_capacity(TOTAL_STREAMS);
    let mut prng: u64 = 0x0042_6f73_6f6e_u64;
    let mut next_u64 = || -> u64 {
        prng = prng
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        prng
    };

    for batch in 0..BATCHES {
        let mut tasks = Vec::with_capacity(STREAMS_PER_BATCH);

        for i in 0..STREAMS_PER_TYPE_PER_PEER {
            let pct = (next_u64() % 100) as usize;
            let len = if pct < 67 {
                1 + (next_u64() as usize % (32 * KIB))
            } else if pct < 95 {
                32 * KIB + 1 + (next_u64() as usize % (224 * KIB))
            } else {
                256 * KIB + 1 + (next_u64() as usize % (768 * KIB))
            };
            let seed = next_u64();

            // 1. Alice -> Bob bidi
            let a_bidi = alice_ch.open_stream().await.unwrap();
            assert!(seen_ids.insert(a_bidi.id()));
            let (tx, rx) = oneshot::channel();
            bob_waiters.lock().unwrap().insert(a_bidi.id(), tx);
            tasks.push(tokio::spawn(run_bidi_stream_pair(a_bidi, rx, len, seed)));

            // 2. Alice -> Bob uni
            let a_uni = alice_ch.open_uni_stream().await.unwrap();
            assert!(seen_ids.insert(a_uni.id()));
            let (tx, rx) = oneshot::channel();
            bob_waiters.lock().unwrap().insert(a_uni.id(), tx);
            tasks.push(tokio::spawn(run_uni_stream_pair(
                a_uni,
                rx,
                len,
                seed ^ (i as u64),
            )));

            // 3. Bob -> Alice bidi
            let b_bidi = bob_ch.open_stream().await.unwrap();
            assert!(seen_ids.insert(b_bidi.id()));
            let (tx, rx) = oneshot::channel();
            alice_waiters.lock().unwrap().insert(b_bidi.id(), tx);
            tasks.push(tokio::spawn(run_bidi_stream_pair(
                b_bidi,
                rx,
                len,
                seed.wrapping_add(17),
            )));

            // 4. Bob -> Alice uni
            let b_uni = bob_ch.open_uni_stream().await.unwrap();
            assert!(seen_ids.insert(b_uni.id()));
            let (tx, rx) = oneshot::channel();
            alice_waiters.lock().unwrap().insert(b_uni.id(), tx);
            tasks.push(tokio::spawn(run_uni_stream_pair(
                b_uni,
                rx,
                len,
                seed.wrapping_add(31),
            )));
        }

        for t in tasks {
            timeout(Duration::from_secs(60), t)
                .await
                .unwrap_or_else(|_| panic!("batch {batch} timed out"))
                .unwrap();
        }

        assert!(alice_waiters.lock().unwrap().is_empty());
        assert!(bob_waiters.lock().unwrap().is_empty());

        // Verify driver stream tables evicted all completed streams in this batch.
        let a_tracked = alice_ch.stats().await.unwrap().tracked_streams;
        let b_tracked = bob_ch.stats().await.unwrap().tracked_streams;
        assert_eq!(a_tracked, 0, "Alice leaked streams after batch {batch}");
        assert_eq!(b_tracked, 0, "Bob leaked streams after batch {batch}");

        if (batch + 1) % 8 == 0 {
            println!(
                "[stress_4096_streams] Verified {}/{TOTAL_STREAMS} streams ({}/{BATCHES} batches, {:.2}s)",
                seen_ids.len(),
                batch + 1,
                started.elapsed().as_secs_f64()
            );
        }
    }

    alice_mgr.close_all().await;
    bob_mgr.close_all().await;
    println!(
        "[stress_4096_streams] Completed {TOTAL_STREAMS} streams in {:.2}s",
        started.elapsed().as_secs_f64()
    );
}

async fn run_bidi_stream_pair(
    local: DataStream,
    remote_rx: oneshot::Receiver<DataStream>,
    len: usize,
    seed: u64,
) {
    let outbound = deterministic_block(len, seed);
    let reply = deterministic_block(len, seed ^ 0xffff);
    let out_sha = sha256_slice(&outbound);
    let rep_sha = sha256_slice(&reply);

    let (mut l_read, mut l_write) = local.into_split();
    let w1 = tokio::spawn(async move {
        for chunk in outbound.chunks(WRITE_CHUNK_BYTES) {
            l_write.write_all(chunk).await.unwrap();
        }
        l_write.shutdown().await.unwrap();
    });

    let remote = remote_rx.await.unwrap();
    let (mut r_read, mut r_write) = remote.into_split();
    let r1 = tokio::spawn(async move {
        let mut h = Sha256::new();
        let mut buf = vec![0u8; 32 * KIB];
        let mut total = 0usize;
        loop {
            let n = r_read.read(&mut buf).await.unwrap();
            if n == 0 {
                break;
            }
            h.update(&buf[..n]);
            total += n;
        }
        assert_eq!(total, len);
        let d: [u8; 32] = h.finalize().into();
        assert_eq!(d, out_sha);
    });
    let w2 = tokio::spawn(async move {
        for chunk in reply.chunks(WRITE_CHUNK_BYTES) {
            r_write.write_all(chunk).await.unwrap();
        }
        r_write.shutdown().await.unwrap();
    });
    let r2 = tokio::spawn(async move {
        let mut h = Sha256::new();
        let mut buf = vec![0u8; 32 * KIB];
        let mut total = 0usize;
        loop {
            let n = l_read.read(&mut buf).await.unwrap();
            if n == 0 {
                break;
            }
            h.update(&buf[..n]);
            total += n;
        }
        assert_eq!(total, len);
        let d: [u8; 32] = h.finalize().into();
        assert_eq!(d, rep_sha);
    });

    w1.await.unwrap();
    w2.await.unwrap();
    r1.await.unwrap();
    r2.await.unwrap();
}

async fn run_uni_stream_pair(
    mut local: boson_datachannel::SendStream,
    remote_rx: oneshot::Receiver<DataStream>,
    len: usize,
    seed: u64,
) {
    let payload = deterministic_block(len, seed);
    let expected = sha256_slice(&payload);
    let w = tokio::spawn(async move {
        for chunk in payload.chunks(WRITE_CHUNK_BYTES) {
            local.write_all(chunk).await.unwrap();
        }
        local.shutdown().await.unwrap();
    });
    let mut remote = remote_rx.await.unwrap();
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 32 * KIB];
    let mut total = 0usize;
    loop {
        let n = remote.read(&mut buf).await.unwrap();
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
        total += n;
    }
    w.await.unwrap();
    assert_eq!(total, len);
    let d: [u8; 32] = h.finalize().into();
    assert_eq!(d, expected);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "opt-in stress test; run with --release --test stress_and_bench -- --ignored --nocapture"]
async fn stress_tunnel_forward_and_reverse_concurrent_connections() {
    ensure_nofile_limit(4096);
    const CONCURRENT: usize = 64;
    const TOTAL: usize = 512;

    for mode in [TunnelMode::Forward, TunnelMode::Reverse] {
        let started = Instant::now();
        let (echo_port, echo_handle) = start_echo_server().await;
        let user_id = *CryptoIdentity::random().id();
        let alice_id = Arc::new(CryptoIdentity::random());
        let bob_id = Arc::new(CryptoIdentity::random());
        let bus = InMemoryBus::new();

        let cfg = DataChannelConfig::builder()
            .connect_timeout(Duration::from_secs(15))
            .max_bidi_streams((2 * CONCURRENT) as u64)
            .initial_max_data(MIB as u64)
            .initial_max_stream_data(128 * KIB as u64)
            .require_identity_binding(false)
            .build()
            .unwrap();

        let (alice_mgr, _a_in) =
            DataChannelManager::builder(bus.channel_for(*alice_id.id()), user_id, alice_id.clone())
                .config(cfg.clone())
                .build()
                .unwrap();
        let (bob_mgr, bob_in) =
            DataChannelManager::builder(bus.channel_for(*bob_id.id()), user_id, bob_id.clone())
                .config(cfg)
                .build()
                .unwrap();

        let target = TunnelEndpoint::localhost(echo_port);
        let bind = TunnelEndpoint::ephemeral_localhost();
        let policy = match mode {
            TunnelMode::Forward => TunnelPolicy::builder()
                .allow_forward_for_peer(*alice_id.id(), target.clone())
                .unwrap()
                .build(),
            TunnelMode::Reverse => TunnelPolicy::builder()
                .allow_reverse_for_peer(*alice_id.id(), bind.clone())
                .build(),
        };
        let mut bob_tunnels = Tunnel::serve_incoming(bob_in, Arc::new(policy));

        let alice_tunnel = match mode {
            TunnelMode::Forward => {
                Tunnel::open_forward(&alice_mgr, *bob_id.id(), bind, Some(target))
                    .await
                    .unwrap()
            }
            TunnelMode::Reverse => {
                Tunnel::open_reverse(&alice_mgr, *bob_id.id(), target, Some(bind))
                    .await
                    .unwrap()
            }
        };
        let bob_tunnel = bob_tunnels.recv().await.unwrap();
        let listener = match mode {
            TunnelMode::Forward => alice_tunnel.local_endpoint().clone(),
            TunnelMode::Reverse => alice_tunnel.remote_endpoint().unwrap().clone(),
        };

        let batches = TOTAL / CONCURRENT;
        let mut total_bytes = 0u64;
        for b in 0..batches {
            let mut handles = Vec::with_capacity(CONCURRENT);
            for i in 0..CONCURRENT {
                let ep = listener.clone();
                let len = (16 + ((b * CONCURRENT + i) % 112)) * KIB;
                total_bytes += len as u64;
                let seed = (b * CONCURRENT + i) as u64;
                handles.push(tokio::spawn(async move {
                    let payload = deterministic_block(len, seed);
                    let expected = sha256_slice(&payload);
                    let mut sock = TcpStream::connect((ep.host(), ep.port())).await.unwrap();
                    let _ = sock.set_nodelay(true);
                    verify_socket_echo_round(&mut sock, &payload, len as u64, expected).await;
                    let _ = sock.shutdown().await;
                }));
            }
            for h in handles {
                timeout(Duration::from_secs(60), h)
                    .await
                    .expect("tunnel stress batch timeout")
                    .unwrap();
            }
        }

        // Wait briefly for active_connection_count to drain to 0.
        let drain_deadline = Instant::now() + Duration::from_secs(5);
        while (alice_tunnel.active_connection_count() > 0
            || bob_tunnel.active_connection_count() > 0)
            && Instant::now() < drain_deadline
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(alice_tunnel.active_connection_count(), 0);
        assert_eq!(bob_tunnel.active_connection_count(), 0);

        let secs = started.elapsed().as_secs_f64();
        let mib = total_bytes as f64 / MIB as f64;
        println!(
            "[stress_tunnel/{mode}] {TOTAL} connections ({CONCURRENT} concurrent), {mib:.2} MiB payload in {secs:.2}s ({:.2} MiB/s RT)",
            (2.0 * mib) / secs
        );

        alice_tunnel.close().await;
        bob_tunnel.when_closed().await;
        alice_mgr.close_all().await;
        bob_mgr.close_all().await;
        echo_handle.abort();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "opt-in benchmark; run with --release --test stress_and_bench -- --ignored --nocapture"]
async fn benchmark_tunnel_connection_latency() {
    const WARMUP: usize = 8;
    const SAMPLES: usize = 128;

    for mode in [TunnelMode::Forward, TunnelMode::Reverse] {
        let (echo_port, echo_handle) = start_echo_server().await;
        let user_id = *CryptoIdentity::random().id();
        let alice_id = Arc::new(CryptoIdentity::random());
        let bob_id = Arc::new(CryptoIdentity::random());
        let bus = InMemoryBus::new();

        let cfg = bench_config(CongestionControl::Cubic, 128);
        let (alice_mgr, _a_in) =
            DataChannelManager::builder(bus.channel_for(*alice_id.id()), user_id, alice_id.clone())
                .config(cfg.clone())
                .build()
                .unwrap();
        let (bob_mgr, bob_in) =
            DataChannelManager::builder(bus.channel_for(*bob_id.id()), user_id, bob_id.clone())
                .config(cfg)
                .build()
                .unwrap();

        let target = TunnelEndpoint::localhost(echo_port);
        let bind = TunnelEndpoint::ephemeral_localhost();
        let policy = match mode {
            TunnelMode::Forward => TunnelPolicy::builder()
                .allow_forward_for_peer(*alice_id.id(), target.clone())
                .unwrap()
                .build(),
            TunnelMode::Reverse => TunnelPolicy::builder()
                .allow_reverse_for_peer(*alice_id.id(), bind.clone())
                .build(),
        };
        let mut bob_tunnels = Tunnel::serve_incoming(bob_in, Arc::new(policy));

        let alice_tunnel = match mode {
            TunnelMode::Forward => {
                Tunnel::open_forward(&alice_mgr, *bob_id.id(), bind, Some(target))
                    .await
                    .unwrap()
            }
            TunnelMode::Reverse => {
                Tunnel::open_reverse(&alice_mgr, *bob_id.id(), target, Some(bind))
                    .await
                    .unwrap()
            }
        };
        let bob_tunnel = bob_tunnels.recv().await.unwrap();
        let listener = match mode {
            TunnelMode::Forward => alice_tunnel.local_endpoint().clone(),
            TunnelMode::Reverse => alice_tunnel.remote_endpoint().unwrap().clone(),
        };

        let mut open_ms = Vec::with_capacity(SAMPLES);
        for i in 0..(WARMUP + SAMPLES) {
            let marker = (i as u32).to_be_bytes();
            let t0 = Instant::now();
            let mut sock = TcpStream::connect((listener.host(), listener.port()))
                .await
                .unwrap();
            let _ = sock.set_nodelay(true);
            sock.write_all(&marker).await.unwrap();
            let mut got = [0u8; 4];
            sock.read_exact(&mut got).await.unwrap();
            assert_eq!(got, marker);
            let elapsed = t0.elapsed().as_secs_f64() * 1000.0;
            drop(sock);
            if i >= WARMUP {
                open_ms.push(elapsed);
            }
        }
        open_ms.sort_by(|a, b| a.total_cmp(b));
        let median = open_ms[SAMPLES / 2];
        println!(
            "[latency/{mode}] TCP connect->first-echo ({SAMPLES} samples): min {:.3} ms, median {:.3} ms, max {:.3} ms",
            open_ms[0],
            median,
            open_ms[SAMPLES - 1]
        );

        alice_tunnel.close().await;
        bob_tunnel.when_closed().await;
        alice_mgr.close_all().await;
        bob_mgr.close_all().await;
        echo_handle.abort();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "opt-in benchmark; run with --release --test stress_and_bench -- --ignored --nocapture"]
async fn benchmark_throughput_short_64mib_workloads() {
    const TOTAL_BYTES: u64 = 64 * MIB as u64;
    let block = Arc::new(deterministic_block(MIB, 0x1234_5678));
    let expected_sha = repeated_sha256(&block, TOTAL_BYTES);
    let payload_mib = TOTAL_BYTES as f64 / MIB as f64;

    println!("=== boson-datachannel Rust Throughput Benchmark (64 MiB echo) ===");

    // 1. Direct TCP baseline.
    {
        let (echo_port, echo_handle) = start_echo_server().await;
        let ep = TunnelEndpoint::localhost(echo_port);
        let dur = verify_tcp_echo_streaming(&ep, block.clone(), TOTAL_BYTES, expected_sha).await;
        let secs = dur.as_secs_f64();
        println!(
            "  [direct-tcp-64MiB]            {payload_mib:.0} MiB in {secs:.3}s -> {:.2} MiB/s payload ({:.2} MiB/s RT)",
            payload_mib / secs,
            (2.0 * payload_mib) / secs
        );
        echo_handle.abort();
    }

    // 2. Bare DataStream echo (Cubic).
    {
        let user_id = *CryptoIdentity::random().id();
        let alice_id = Arc::new(CryptoIdentity::random());
        let bob_id = Arc::new(CryptoIdentity::random());
        let bus = InMemoryBus::new();
        let cfg = bench_config(CongestionControl::Cubic, 128);
        let (alice_mgr, _a_in) =
            DataChannelManager::builder(bus.channel_for(*alice_id.id()), user_id, alice_id.clone())
                .config(cfg.clone())
                .build()
                .unwrap();
        let (bob_mgr, mut bob_in) =
            DataChannelManager::builder(bus.channel_for(*bob_id.id()), user_id, bob_id.clone())
                .config(cfg)
                .build()
                .unwrap();

        let bob_task = tokio::spawn(async move {
            let offer = bob_in.recv().await.unwrap();
            let ch = offer.accept().await.unwrap();
            let ch_echo = ch.clone();
            tokio::spawn(async move {
                while let Some(s) = ch_echo.accept_stream().await {
                    tokio::spawn(async move {
                        let (mut r, mut w) = s.into_split();
                        let _ = tokio::io::copy(&mut r, &mut w).await;
                        let _ = w.shutdown().await;
                    });
                }
            });
            ch
        });
        let alice_ch = alice_mgr.open_channel(*bob_id.id()).await.unwrap();
        let bob_ch = bob_task.await.unwrap();
        let mut stream = alice_ch.open_stream().await.unwrap();

        let warmup_sha = sha256_slice(&block);
        verify_stream_echo_round(&mut stream, &block, block.len() as u64, warmup_sha).await;

        let a0 = alice_ch.stats().await.unwrap();
        let b0 = bob_ch.stats().await.unwrap();
        let t0 = Instant::now();
        verify_stream_echo_round(&mut stream, &block, TOTAL_BYTES, expected_sha).await;
        let secs = t0.elapsed().as_secs_f64();
        let a1 = alice_ch.stats().await.unwrap();
        let b1 = bob_ch.stats().await.unwrap();
        println!(
            "  [bare-stream-64MiB-cubic]     {payload_mib:.0} MiB in {secs:.3}s -> {:.2} MiB/s payload ({:.2} MiB/s RT) | {}",
            payload_mib / secs,
            (2.0 * payload_mib) / secs,
            format_stats_delta(a0, a1, b0, b1)
        );
        alice_mgr.close_all().await;
        bob_mgr.close_all().await;
    }

    // 3. Single-connection Forward Tunnel across Cubic, Reno, and Bbr2.
    for cc in [
        CongestionControl::Cubic,
        CongestionControl::Reno,
        CongestionControl::Bbr2,
    ] {
        let (echo_port, echo_handle) = start_echo_server().await;
        let user_id = *CryptoIdentity::random().id();
        let alice_id = Arc::new(CryptoIdentity::random());
        let bob_id = Arc::new(CryptoIdentity::random());
        let bus = InMemoryBus::new();
        let cfg = bench_config(cc, 128);
        let (alice_mgr, _a_in) =
            DataChannelManager::builder(bus.channel_for(*alice_id.id()), user_id, alice_id.clone())
                .config(cfg.clone())
                .build()
                .unwrap();
        let (bob_mgr, bob_in) =
            DataChannelManager::builder(bus.channel_for(*bob_id.id()), user_id, bob_id.clone())
                .config(cfg)
                .build()
                .unwrap();

        let target = TunnelEndpoint::localhost(echo_port);
        let policy = TunnelPolicy::builder()
            .allow_forward_for_peer(*alice_id.id(), target.clone())
            .unwrap()
            .build();
        let mut bob_tunnels = Tunnel::serve_incoming(bob_in, Arc::new(policy));
        let alice_tunnel = Tunnel::open_forward(
            &alice_mgr,
            *bob_id.id(),
            TunnelEndpoint::ephemeral_localhost(),
            Some(target),
        )
        .await
        .unwrap();
        let bob_tunnel = bob_tunnels.recv().await.unwrap();

        let a0 = alice_tunnel.channel().stats().await.unwrap();
        let b0 = bob_tunnel.channel().stats().await.unwrap();
        let dur = verify_tcp_echo_streaming(
            alice_tunnel.local_endpoint(),
            block.clone(),
            TOTAL_BYTES,
            expected_sha,
        )
        .await;
        let secs = dur.as_secs_f64();
        let a1 = alice_tunnel.channel().stats().await.unwrap();
        let b1 = bob_tunnel.channel().stats().await.unwrap();
        println!(
            "  [tunnel-1conn-64MiB-{cc:<5}]    {payload_mib:.0} MiB in {secs:.3}s -> {:.2} MiB/s payload ({:.2} MiB/s RT) | {}",
            payload_mib / secs,
            (2.0 * payload_mib) / secs,
            format_stats_delta(a0, a1, b0, b1)
        );

        alice_tunnel.close().await;
        bob_tunnel.when_closed().await;
        alice_mgr.close_all().await;
        bob_mgr.close_all().await;
        echo_handle.abort();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "opt-in sustained 512 MiB benchmark; run with --release --test stress_and_bench -- --ignored --nocapture"]
async fn benchmark_sustained_512mib_single_connection_tunnel() {
    const TOTAL_BYTES: u64 = 512 * MIB as u64;
    let block = Arc::new(deterministic_block(MIB, 0xabcd_ef01));
    let expected_sha = repeated_sha256(&block, TOTAL_BYTES);
    let payload_mib = TOTAL_BYTES as f64 / MIB as f64;

    let (echo_port, echo_handle) = start_echo_server().await;
    let user_id = *CryptoIdentity::random().id();
    let alice_id = Arc::new(CryptoIdentity::random());
    let bob_id = Arc::new(CryptoIdentity::random());
    let bus = InMemoryBus::new();
    let cfg = bench_config(CongestionControl::Cubic, 128);
    let (alice_mgr, _a_in) =
        DataChannelManager::builder(bus.channel_for(*alice_id.id()), user_id, alice_id.clone())
            .config(cfg.clone())
            .build()
            .unwrap();
    let (bob_mgr, bob_in) =
        DataChannelManager::builder(bus.channel_for(*bob_id.id()), user_id, bob_id.clone())
            .config(cfg)
            .build()
            .unwrap();

    let target = TunnelEndpoint::localhost(echo_port);
    let policy = TunnelPolicy::builder()
        .allow_forward_for_peer(*alice_id.id(), target.clone())
        .unwrap()
        .build();
    let mut bob_tunnels = Tunnel::serve_incoming(bob_in, Arc::new(policy));
    let alice_tunnel = Tunnel::open_forward(
        &alice_mgr,
        *bob_id.id(),
        TunnelEndpoint::ephemeral_localhost(),
        Some(target),
    )
    .await
    .unwrap();
    let bob_tunnel = bob_tunnels.recv().await.unwrap();

    let a0 = alice_tunnel.channel().stats().await.unwrap();
    let b0 = bob_tunnel.channel().stats().await.unwrap();
    let dur = verify_tcp_echo_streaming(
        alice_tunnel.local_endpoint(),
        block.clone(),
        TOTAL_BYTES,
        expected_sha,
    )
    .await;
    let secs = dur.as_secs_f64();
    let a1 = alice_tunnel.channel().stats().await.unwrap();
    let b1 = bob_tunnel.channel().stats().await.unwrap();
    println!(
        "[tunnel-1conn-512MiB-cubic] {payload_mib:.0} MiB in {secs:.3}s -> {:.2} MiB/s payload ({:.2} MiB/s RT) | {}",
        payload_mib / secs,
        (2.0 * payload_mib) / secs,
        format_stats_delta(a0, a1, b0, b1)
    );

    alice_tunnel.close().await;
    bob_tunnel.when_closed().await;
    alice_mgr.close_all().await;
    bob_mgr.close_all().await;
    echo_handle.abort();
}
