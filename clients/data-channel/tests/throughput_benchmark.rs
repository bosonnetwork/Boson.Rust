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

//! Opt-in throughput benchmark suite mirroring Java's `ThroughputBenchmarkTest`:
//! compares direct TCP echo, bare `DataStream` echo, single-connection `Tunnel`
//! transfers (64 MiB and 512 MiB sustained), and 64-connection concurrent `Tunnel`
//! batches under default and tight flow-control windows, with SHA-256 verification
//! and QUIC transport statistics.
//!
//! Run in release mode for representative numbers:
//! ```text
//! cargo test --release -p boson-datachannel --test throughput_benchmark -- --ignored --nocapture --test-threads=1
//! ```
//!
//! Optional environment variables:
//! - `BOSON_BENCHMARK_TRIALS=3` (trials per short workload)
//! - `BOSON_BENCHMARK_SUSTAINED_TRIALS=1` (trials for the 512 MiB sustained workload)

use std::collections::HashMap;
use std::future::Future;
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use boson_api::{CryptoIdentity, Id, Identity};
use boson_datachannel::{
    BoxFuture, ChannelStats, CongestionControl, DataChannelConfig, DataChannelManager, DataStream,
    IncomingSignal, Result, SignalMessage, SignalingChannel, Tunnel, TunnelEndpoint, TunnelPolicy,
};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::timeout;

const KIB: usize = 1024;
const MIB: usize = KIB * KIB;
const WRITE_CHUNK_BYTES: usize = 32 * KIB;
const BLOCK_BYTES: usize = MIB;
const SHORT_BYTES: u64 = 64 * MIB as u64;
const SUSTAINED_BYTES: u64 = 512 * MIB as u64;
const CONCURRENT_CONNECTIONS: usize = 64;
const SEED: u64 = 0x5475_6E6E_656C;

fn env_trials(name: &str, default: usize) -> usize {
    std::env::var(name)
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(default)
}

/// Raises the soft `RLIMIT_NOFILE` limit on Unix (macOS terminals default to 256,
/// whereas 64 concurrent in-process tunnel connections use ~270 sockets; matches
/// OpenJDK's `MaxFDLimit` startup behavior on macOS).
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

struct TrialResult {
    payload_mib: f64,
    seconds: f64,
    detail: String,
}

impl TrialResult {
    fn payload_rate(&self) -> f64 {
        self.payload_mib / self.seconds
    }

    fn round_trip_rate(&self) -> f64 {
        (2.0 * self.payload_mib) / self.seconds
    }
}

async fn run_trials<F, Fut>(name: &str, trials: usize, mut runner: F)
where
    F: FnMut() -> Fut,
    Fut: Future<Output = TrialResult>,
{
    let mut rt_rates = Vec::with_capacity(trials);
    let mut last_detail = String::new();
    for i in 0..trials {
        let res = runner().await;
        rt_rates.push(res.round_trip_rate());
        last_detail = res.detail.clone();
        let suffix = if res.detail.is_empty() {
            String::new()
        } else {
            format!(" | {}", res.detail)
        };
        println!(
            "  [{name} #{}] {:.2} MiB payload in {:.3}s -> {:.2} MiB/s payload ({:.2} MiB/s RT){suffix}",
            i + 1,
            res.payload_mib,
            res.seconds,
            res.payload_rate(),
            res.round_trip_rate()
        );
    }
    rt_rates.sort_by(|a, b| a.total_cmp(b));
    let median = if trials.is_multiple_of(2) {
        (rt_rates[trials / 2 - 1] + rt_rates[trials / 2]) / 2.0
    } else {
        rt_rates[trials / 2]
    };
    let last_suffix = if last_detail.is_empty() {
        String::new()
    } else {
        format!(" | last: {last_detail}")
    };
    println!(
        "=> [{name}] MEDIAN {:.2} MiB/s RT ({:.2} MiB/s payload), min {:.2}, max {:.2}{last_suffix}",
        median,
        median / 2.0,
        rt_rates[0],
        rt_rates[trials - 1]
    );
}

fn format_stats_diff(
    a0: ChannelStats,
    a1: ChannelStats,
    b0: ChannelStats,
    b1: ChannelStats,
) -> String {
    let sent = a1.sent.saturating_sub(a0.sent) + b1.sent.saturating_sub(b0.sent);
    let sent_bytes =
        a1.sent_bytes.saturating_sub(a0.sent_bytes) + b1.sent_bytes.saturating_sub(b0.sent_bytes);
    let lost = a1.lost.saturating_sub(a0.lost) + b1.lost.saturating_sub(b0.lost);
    let retrans = a1.retrans.saturating_sub(a0.retrans) + b1.retrans.saturating_sub(b0.retrans);
    let data_blk = a1
        .data_blocked_sent_count
        .saturating_sub(a0.data_blocked_sent_count)
        + b1.data_blocked_sent_count
            .saturating_sub(b0.data_blocked_sent_count);
    let stream_blk = a1
        .stream_data_blocked_sent_count
        .saturating_sub(a0.stream_data_blocked_sent_count)
        + b1.stream_data_blocked_sent_count
            .saturating_sub(b0.stream_data_blocked_sent_count);
    let avg_bytes = if sent > 0 {
        sent_bytes as f64 / sent as f64
    } else {
        0.0
    };
    format!(
        "qSent={sent}(avg={avg_bytes:.0}B) lost={lost} retrans={retrans} dataBlk={data_blk} streamBlk={stream_blk}"
    )
}

fn default_config(max_bidi: u64, cc: CongestionControl) -> DataChannelConfig {
    DataChannelConfig::builder()
        .connect_timeout(Duration::from_secs(15))
        .congestion_control(cc)
        .max_bidi_streams(max_bidi)
        .require_identity_binding(false)
        .build()
        .unwrap()
}

fn tight_config() -> DataChannelConfig {
    DataChannelConfig::builder()
        .connect_timeout(Duration::from_secs(15))
        .max_bidi_streams((2 * CONCURRENT_CONNECTIONS) as u64)
        .initial_max_data(MIB as u64)
        .initial_max_stream_data((128 * KIB) as u64)
        .require_identity_binding(false)
        .build()
        .unwrap()
}

struct Lcg(u64);

impl Lcg {
    fn next_u64(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        self.0
    }

    fn fill_bytes(&mut self, buf: &mut [u8]) {
        for chunk in buf.chunks_mut(8) {
            let v = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&v[..chunk.len()]);
        }
    }

    fn range_inclusive(&mut self, min: usize, max: usize) -> usize {
        let span = (max - min + 1) as u64;
        min + (self.next_u64() % span) as usize
    }
}

fn deterministic_block(len: usize, seed: u64) -> Vec<u8> {
    let mut out = vec![0u8; len];
    Lcg(seed).fill_bytes(&mut out);
    out
}

fn sha256_slice(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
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
                let mut buf = vec![0u8; 64 * KIB];
                loop {
                    match r.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if w.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
                let _ = w.shutdown().await;
            });
        }
    });
    (port, handle)
}

async fn verify_tcp_echo(
    sock: &mut TcpStream,
    pattern: &[u8],
    total_bytes: u64,
    expected_sha: [u8; 32],
    label: &str,
) {
    let (mut r, mut w) = sock.split();
    let write_fut = async {
        let mut sent = 0u64;
        while sent < total_bytes {
            let offset = (sent % pattern.len() as u64) as usize;
            let len = WRITE_CHUNK_BYTES
                .min((total_bytes - sent) as usize)
                .min(pattern.len() - offset);
            w.write_all(&pattern[offset..offset + len]).await.unwrap();
            sent += len as u64;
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
                "TCP closed early on {label} with {remaining} bytes remaining"
            );
            hasher.update(&buf[..n]);
            remaining -= n as u64;
        }
        let digest: [u8; 32] = hasher.finalize().into();
        assert_eq!(digest, expected_sha, "SHA-256 mismatch on {label}");
    };
    tokio::join!(write_fut, read_fut);
}

async fn verify_stream_echo(
    stream: &mut DataStream,
    pattern: &[u8],
    total_bytes: u64,
    expected_sha: [u8; 32],
    label: &str,
) {
    let (mut r, mut w) = tokio::io::split(stream);
    let write_fut = async {
        let mut sent = 0u64;
        while sent < total_bytes {
            let offset = (sent % pattern.len() as u64) as usize;
            let len = WRITE_CHUNK_BYTES
                .min((total_bytes - sent) as usize)
                .min(pattern.len() - offset);
            w.write_all(&pattern[offset..offset + len]).await.unwrap();
            sent += len as u64;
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
                "Stream ended early on {label} with {remaining} bytes remaining"
            );
            hasher.update(&buf[..n]);
            remaining -= n as u64;
        }
        let digest: [u8; 32] = hasher.finalize().into();
        assert_eq!(digest, expected_sha, "SHA-256 mismatch on {label}");
    };
    tokio::join!(write_fut, read_fut);
}

async fn measure_direct_tcp(
    block: &[u8],
    warmup_hash: [u8; 32],
    total_bytes: u64,
    expected_hash: [u8; 32],
) -> TrialResult {
    let (port, echo_handle) = start_echo_server().await;
    let mut sock = TcpStream::connect((Ipv4Addr::LOCALHOST, port))
        .await
        .unwrap();
    let _ = sock.set_nodelay(true);
    verify_tcp_echo(
        &mut sock,
        block,
        block.len() as u64,
        warmup_hash,
        "tcp warmup",
    )
    .await;

    let start = Instant::now();
    verify_tcp_echo(&mut sock, block, total_bytes, expected_hash, "tcp bench").await;
    let secs = start.elapsed().as_secs_f64();
    let _ = sock.shutdown().await;
    echo_handle.abort();
    TrialResult {
        payload_mib: total_bytes as f64 / MIB as f64,
        seconds: secs,
        detail: String::new(),
    }
}

async fn measure_bare_data_stream(
    block: &[u8],
    warmup_hash: [u8; 32],
    total_bytes: u64,
    expected_hash: [u8; 32],
) -> TrialResult {
    let user_id = *CryptoIdentity::random().id();
    let alice_id = Arc::new(CryptoIdentity::random());
    let bob_id = Arc::new(CryptoIdentity::random());
    let bus = InMemoryBus::new();
    let cfg = default_config(128, CongestionControl::Cubic);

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
                    let mut buf = vec![0u8; 64 * KIB];
                    loop {
                        match r.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if w.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                    let _ = w.shutdown().await;
                });
            }
        });
        ch
    });

    let alice_ch = alice_mgr.open_channel(*bob_id.id()).await.unwrap();
    let bob_ch = bob_task.await.unwrap();
    let mut stream = alice_ch.open_stream().await.unwrap();

    verify_stream_echo(
        &mut stream,
        block,
        block.len() as u64,
        warmup_hash,
        "stream warmup",
    )
    .await;

    let a0 = alice_ch.stats().await.unwrap();
    let b0 = bob_ch.stats().await.unwrap();
    let start = Instant::now();
    verify_stream_echo(
        &mut stream,
        block,
        total_bytes,
        expected_hash,
        "stream bench",
    )
    .await;
    let secs = start.elapsed().as_secs_f64();
    let a1 = alice_ch.stats().await.unwrap();
    let b1 = bob_ch.stats().await.unwrap();

    let _ = stream.shutdown().await;
    alice_mgr.close_all().await;
    bob_mgr.close_all().await;
    TrialResult {
        payload_mib: total_bytes as f64 / MIB as f64,
        seconds: secs,
        detail: format_stats_diff(a0, a1, b0, b1),
    }
}

async fn measure_single_tunnel(
    block: &[u8],
    warmup_hash: [u8; 32],
    total_bytes: u64,
    expected_hash: [u8; 32],
    cc: CongestionControl,
) -> TrialResult {
    let (echo_port, echo_handle) = start_echo_server().await;
    let user_id = *CryptoIdentity::random().id();
    let alice_id = Arc::new(CryptoIdentity::random());
    let bob_id = Arc::new(CryptoIdentity::random());
    let bus = InMemoryBus::new();
    let cfg = default_config(128, cc);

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

    let initiator = Tunnel::open_forward(
        &alice_mgr,
        *bob_id.id(),
        TunnelEndpoint::ephemeral_localhost(),
        Some(target),
    )
    .await
    .unwrap();
    let acceptor = bob_tunnels.recv().await.unwrap();

    let listener = initiator.local_endpoint();
    let mut sock = TcpStream::connect((listener.host(), listener.port()))
        .await
        .unwrap();
    let _ = sock.set_nodelay(true);
    verify_tcp_echo(
        &mut sock,
        block,
        block.len() as u64,
        warmup_hash,
        "tunnel warmup",
    )
    .await;

    let a0 = initiator.channel().stats().await.unwrap();
    let b0 = acceptor.channel().stats().await.unwrap();
    let start = Instant::now();
    verify_tcp_echo(&mut sock, block, total_bytes, expected_hash, "tunnel bench").await;
    let secs = start.elapsed().as_secs_f64();
    let a1 = initiator.channel().stats().await.unwrap();
    let b1 = acceptor.channel().stats().await.unwrap();

    let _ = sock.shutdown().await;
    initiator.close().await;
    acceptor.when_closed().await;
    alice_mgr.close_all().await;
    bob_mgr.close_all().await;
    echo_handle.abort();

    TrialResult {
        payload_mib: total_bytes as f64 / MIB as f64,
        seconds: secs,
        detail: format_stats_diff(a0, a1, b0, b1),
    }
}

async fn measure_concurrent_tunnel(cfg: DataChannelConfig) -> TrialResult {
    let (echo_port, echo_handle) = start_echo_server().await;
    let user_id = *CryptoIdentity::random().id();
    let alice_id = Arc::new(CryptoIdentity::random());
    let bob_id = Arc::new(CryptoIdentity::random());
    let bus = InMemoryBus::new();

    // Match Java ThroughputBenchmarkTest payload distribution:
    // 64 concurrent connections, 256 KiB..=1 MiB (every 16th is 2..=3 MiB).
    let mut rng = Lcg(SEED);
    let mut payloads = Vec::with_capacity(CONCURRENT_CONNECTIONS);
    let mut hashes = Vec::with_capacity(CONCURRENT_CONNECTIONS);
    let mut total_payload = 0u64;
    for i in 0..CONCURRENT_CONNECTIONS {
        let size = if (i + 1) % 16 == 0 {
            rng.range_inclusive(2 * MIB, 3 * MIB)
        } else {
            rng.range_inclusive(256 * KIB, MIB)
        };
        let mut data = vec![0u8; size];
        rng.fill_bytes(&mut data);
        hashes.push(sha256_slice(&data));
        payloads.push(Arc::new(data));
        total_payload += size as u64;
    }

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

    let initiator = Tunnel::open_forward(
        &alice_mgr,
        *bob_id.id(),
        TunnelEndpoint::ephemeral_localhost(),
        Some(target),
    )
    .await
    .unwrap();
    let acceptor = bob_tunnels.recv().await.unwrap();
    let listener = initiator.local_endpoint().clone();

    let a0 = initiator.channel().stats().await.unwrap();
    let b0 = acceptor.channel().stats().await.unwrap();

    let dial_start = Instant::now();
    let mut connect_tasks = Vec::with_capacity(CONCURRENT_CONNECTIONS);
    for _ in 0..CONCURRENT_CONNECTIONS {
        let ep = listener.clone();
        connect_tasks.push(tokio::spawn(async move {
            let sock = TcpStream::connect((ep.host(), ep.port())).await.unwrap();
            let _ = sock.set_nodelay(true);
            sock
        }));
    }
    let mut sockets = Vec::with_capacity(CONCURRENT_CONNECTIONS);
    for t in connect_tasks {
        sockets.push(
            timeout(Duration::from_secs(15), t)
                .await
                .expect("dial timeout")
                .unwrap(),
        );
    }
    let xfer_start = Instant::now();

    let mut xfer_tasks = Vec::with_capacity(CONCURRENT_CONNECTIONS);
    for (i, mut sock) in sockets.into_iter().enumerate() {
        let payload = payloads[i].clone();
        let expected = hashes[i];
        xfer_tasks.push(tokio::spawn(async move {
            let label = format!("conn-{i}");
            verify_tcp_echo(&mut sock, &payload, payload.len() as u64, expected, &label).await;
            sock
        }));
    }
    let mut done_sockets = Vec::with_capacity(CONCURRENT_CONNECTIONS);
    for t in xfer_tasks {
        done_sockets.push(
            timeout(Duration::from_secs(120), t)
                .await
                .expect("concurrent transfer timeout")
                .unwrap(),
        );
    }
    let xfer_end = Instant::now();
    assert_eq!(initiator.active_connection_count(), CONCURRENT_CONNECTIONS);

    let a1 = initiator.channel().stats().await.unwrap();
    let b1 = acceptor.channel().stats().await.unwrap();

    for mut s in done_sockets {
        let _ = s.shutdown().await;
    }
    let close_end = Instant::now();

    initiator.close().await;
    acceptor.when_closed().await;
    alice_mgr.close_all().await;
    bob_mgr.close_all().await;
    echo_handle.abort();

    let dial_ms = (xfer_start - dial_start).as_secs_f64() * 1000.0;
    let xfer_sec = (xfer_end - xfer_start).as_secs_f64();
    let close_ms = (close_end - xfer_end).as_secs_f64() * 1000.0;
    let detail = format!(
        "dial={dial_ms:.1}ms close={close_ms:.1}ms {}",
        format_stats_diff(a0, a1, b0, b1)
    );
    TrialResult {
        payload_mib: total_payload as f64 / MIB as f64,
        seconds: xfer_sec,
        detail,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "opt-in throughput benchmark; run with --release --test throughput_benchmark -- --ignored --nocapture --test-threads=1"]
async fn benchmark_short_workloads() {
    ensure_nofile_limit(4096);
    let trials = env_trials("BOSON_BENCHMARK_TRIALS", 3);
    let block = deterministic_block(BLOCK_BYTES, SEED);
    let warmup_hash = sha256_slice(&block);
    let short_hash = repeated_sha256(&block, SHORT_BYTES);

    println!("=== Rust DataChannel Throughput Benchmark (short trials={trials}) ===");

    run_trials("direct-tcp-64MiB", trials, || {
        measure_direct_tcp(&block, warmup_hash, SHORT_BYTES, short_hash)
    })
    .await;
    run_trials("bare-stream-64MiB-default", trials, || {
        measure_bare_data_stream(&block, warmup_hash, SHORT_BYTES, short_hash)
    })
    .await;
    run_trials("tunnel-1conn-64MiB-default", trials, || {
        measure_single_tunnel(
            &block,
            warmup_hash,
            SHORT_BYTES,
            short_hash,
            CongestionControl::Cubic,
        )
    })
    .await;
    run_trials("tunnel-1conn-64MiB-bbr2", trials, || {
        measure_single_tunnel(
            &block,
            warmup_hash,
            SHORT_BYTES,
            short_hash,
            CongestionControl::Bbr2,
        )
    })
    .await;
    run_trials("tunnel-64conn-default", trials, || {
        measure_concurrent_tunnel(default_config(
            (2 * CONCURRENT_CONNECTIONS) as u64,
            CongestionControl::Cubic,
        ))
    })
    .await;
    run_trials("tunnel-64conn-tight", trials, || {
        measure_concurrent_tunnel(tight_config())
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "opt-in sustained 512 MiB throughput benchmark; run with --release --test throughput_benchmark -- --ignored --nocapture --test-threads=1"]
async fn benchmark_sustained_single_connection() {
    ensure_nofile_limit(4096);
    let trials = env_trials("BOSON_BENCHMARK_SUSTAINED_TRIALS", 1);
    let block = deterministic_block(BLOCK_BYTES, SEED);
    let warmup_hash = sha256_slice(&block);
    let sustained_hash = repeated_sha256(&block, SUSTAINED_BYTES);

    println!("=== Rust DataChannel Sustained 512 MiB Benchmark (trials={trials}) ===");
    run_trials("tunnel-1conn-512MiB-default", trials, || {
        measure_single_tunnel(
            &block,
            warmup_hash,
            SUSTAINED_BYTES,
            sustained_hash,
            CongestionControl::Cubic,
        )
    })
    .await;
}
