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

//! Opt-in live cross-language Java <-> Rust interoperability tests.
//!
//! Spawns the Java `clients/data-channel` `InteropPeerMain` test peer over a localhost TCP
//! signaling relay and exercises live ICE, TLS 1.3 mutual authentication with
//! `boson:certbind:1` Ed25519 identity bindings, QUIC streams and datagrams, simultaneous-open
//! collapsible glare, and forward/reverse TCP port-forwarding tunnels in both directions.
//!
//! Configuration (via process environment or `.env.test`; see `boson/tests/.env.test.example`):
//! - `BOSON_TEST_JAVA_ROOT`: path to the Boson Java repository root (relative paths resolve
//!   against the `Boson.Rust` workspace root). When unset, Boson Java is treated as unavailable
//!   and these tests log a warning and return early.
//! - `BOSON_JAVA_INTEROP_CP`: optional direct Java classpath override.
//!
//! When `BOSON_TEST_JAVA_ROOT` is set and `clients/data-channel/target/interop-classpath.txt` or
//! compiled test classes are missing (or older than `InteropPeerMain.java`),
//! `resolve_java_classpath()` automatically runs Maven (`-o [test-compile]
//! dependency:build-classpath`) once per test binary invocation.
//!
//! Run:
//! ```sh
//! cargo test -p boson --all-features --test apitests datachannel::java_interop \
//!     -- --ignored --nocapture --test-threads=1
//! ```

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::process::Stdio;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use boson::datachannel::{
    BoxFuture, ChannelError, DataChannel, DataChannelConfig, DataChannelManager, IncomingSignal,
    Result, SignalCodec, SignalMessage, SignalType, SignalingChannel, Tunnel, TunnelAuthorizer,
    TunnelEndpoint, TunnelMode, TunnelPolicy,
};
use boson::{CryptoIdentity, Id, Identity, signature};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::process::{Child, Command};
use tokio::sync::mpsc;
use tokio::time::timeout;

use crate::testenv;

const INTEROP_ALPN: &str = "boson-interop/1";

static JAVA_CLASSPATH: OnceLock<std::result::Result<String, String>> = OnceLock::new();

fn java_runtime_available() -> bool {
    std::process::Command::new("java")
        .arg("-version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

fn needs_recompile(src: &Path, class: &Path) -> bool {
    let Ok(class_meta) = std::fs::metadata(class) else {
        return true;
    };
    let (Ok(src_mtime), Ok(class_mtime)) = (
        std::fs::metadata(src).and_then(|m| m.modified()),
        class_meta.modified(),
    ) else {
        return false;
    };
    src_mtime > class_mtime
}

fn compute_java_classpath() -> std::result::Result<String, String> {
    if !java_runtime_available() {
        return Err("Java runtime ('java') is not available on PATH".to_owned());
    }

    if let Some(cp) = testenv::var("BOSON_JAVA_INTEROP_CP") {
        return Ok(cp);
    }

    let Some(java_root) = testenv::java_root() else {
        return Err(
            "BOSON_TEST_JAVA_ROOT is not set; Boson Java is unavailable".to_owned(),
        );
    };
    let java_module = java_root.join("clients/data-channel");
    let pom = java_module.join("pom.xml");
    if !pom.is_file() {
        return Err(format!(
            "Boson Java data-channel module not found at {} (from BOSON_TEST_JAVA_ROOT={})",
            java_module.display(),
            java_root.display()
        ));
    }

    let interop_src =
        java_module.join("src/test/java/io/bosonnetwork/datachannel/InteropPeerMain.java");
    if !interop_src.is_file() {
        return Err(format!(
            "Java InteropPeerMain source not found at {}",
            interop_src.display()
        ));
    }

    let cp_file = java_module.join("target/interop-classpath.txt");
    let test_classes = java_module.join("target/test-classes");
    let main_classes = java_module.join("target/classes");
    let interop_class = test_classes.join("io/bosonnetwork/datachannel/InteropPeerMain.class");

    let need_compile = !main_classes.is_dir() || needs_recompile(&interop_src, &interop_class);
    let need_cp = !cp_file.is_file();

    if need_compile || need_cp {
        let mvn = if cfg!(windows) { "mvn.cmd" } else { "mvn" };
        let mut cmd = std::process::Command::new(mvn);
        cmd.current_dir(&java_module).arg("-f").arg("pom.xml").arg("-o");
        if need_compile {
            cmd.arg("test-compile");
        }
        cmd.arg("dependency:build-classpath")
            .arg("-Dmdep.outputFile=target/interop-classpath.txt")
            .arg("-DincludeScope=test");

        let output = cmd.output().map_err(|e| {
            format!(
                "Failed to invoke '{mvn}' to prepare Boson Java interop classpath ({e})"
            )
        })?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let stdout = String::from_utf8_lossy(&output.stdout);
            let detail = if !stderr.trim().is_empty() {
                stderr.trim()
            } else {
                stdout.trim()
            };
            let tail: Vec<&str> = detail.lines().rev().take(8).collect();
            let summary: String = tail.into_iter().rev().collect::<Vec<_>>().join("\n");
            return Err(format!(
                "Maven failed to prepare Boson Java interop classpath (exit {}):\n{}",
                output.status, summary
            ));
        }
    }

    let deps = std::fs::read_to_string(&cp_file).map_err(|e| {
        format!(
            "Failed to read generated Java interop classpath file {} ({e})",
            cp_file.display()
        )
    })?;
    if !test_classes.is_dir() || !interop_class.is_file() {
        return Err(format!(
            "Missing compiled Java InteropPeerMain class at {}",
            interop_class.display()
        ));
    }

    let sep = if cfg!(windows) { ";" } else { ":" };
    Ok(format!(
        "{}{sep}{}{sep}{}",
        test_classes.display(),
        main_classes.display(),
        deps.trim()
    ))
}

fn resolve_java_classpath(test_name: &str) -> Option<&'static str> {
    match JAVA_CLASSPATH.get_or_init(compute_java_classpath) {
        Ok(cp) => Some(cp.as_str()),
        Err(reason) => {
            eprintln!("WARNING: skipping {test_name}: {reason}");
            None
        }
    }
}

fn pick_bind_ipv4() -> IpAddr {
    if let Ok(ifaces) = get_if_addrs::get_if_addrs() {
        for iface in ifaces {
            if let IpAddr::V4(v4) = iface.ip()
                && !v4.is_loopback()
                && !v4.is_link_local()
                && !v4.is_unspecified()
                && !v4.is_multicast()
            {
                return IpAddr::V4(v4);
            }
        }
    }
    IpAddr::V4(Ipv4Addr::LOCALHOST)
}

fn deterministic_seed(tag: u8) -> [u8; 32] {
    let mut seed = [0u8; 32];
    for (i, b) in seed.iter_mut().enumerate() {
        *b = tag.wrapping_add((i as u8).wrapping_mul(29));
    }
    seed
}

fn deterministic_bytes(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| seed.wrapping_add((i.wrapping_mul(37) & 0xff) as u8))
        .collect()
}

fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

#[derive(Default)]
struct GlareBarrier {
    enabled: bool,
    released: bool,
    rust_offer: Option<(Id, Vec<u8>)>,
    java_offer: Option<IncomingSignal>,
}

/// Localhost TCP signaling bridge between the Rust peer and the spawned Java `InteropPeerMain`.
#[derive(Clone)]
struct RelaySignalingChannel {
    rust_peer_id: Id,
    to_java: mpsc::UnboundedSender<(Id, Vec<u8>)>,
    rust_subscribers: Arc<Mutex<Vec<mpsc::UnboundedSender<IncomingSignal>>>>,
    glare: Arc<Mutex<GlareBarrier>>,
}

impl RelaySignalingChannel {
    async fn start_for_peers(
        rust_peer_id: Id,
        java_peer_id: Id,
        glare_barrier: bool,
    ) -> (Self, u16, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind relay");
        let port = listener.local_addr().unwrap().port();
        let (to_java_tx, mut to_java_rx) = mpsc::unbounded_channel::<(Id, Vec<u8>)>();
        let rust_subscribers: Arc<Mutex<Vec<mpsc::UnboundedSender<IncomingSignal>>>> =
            Arc::new(Mutex::new(Vec::new()));
        let glare = Arc::new(Mutex::new(GlareBarrier {
            enabled: glare_barrier,
            ..Default::default()
        }));

        let subs_task = rust_subscribers.clone();
        let glare_task = glare.clone();
        let to_java_release = to_java_tx.clone();

        let task = tokio::spawn(async move {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let _ = stream.set_nodelay(true);
            let (mut reader, mut writer) = stream.into_split();

            let writer_handle = tokio::spawn(async move {
                while let Some((from_id, cbor)) = to_java_rx.recv().await {
                    let frame_len = (32 + cbor.len()) as u32;
                    if writer.write_all(&frame_len.to_be_bytes()).await.is_err() {
                        break;
                    }
                    if writer.write_all(from_id.as_bytes()).await.is_err() {
                        break;
                    }
                    if writer.write_all(&cbor).await.is_err() {
                        break;
                    }
                    let _ = writer.flush().await;
                }
            });

            loop {
                let mut len_buf = [0u8; 4];
                if reader.read_exact(&mut len_buf).await.is_err() {
                    break;
                }
                let frame_len = u32::from_be_bytes(len_buf) as usize;
                if !(33..=1024 * 1024).contains(&frame_len) {
                    break;
                }
                let mut target_peer_bytes = [0u8; 32];
                if reader.read_exact(&mut target_peer_bytes).await.is_err() {
                    break;
                }
                let mut cbor = vec![0u8; frame_len - 32];
                if reader.read_exact(&mut cbor).await.is_err() {
                    break;
                }
                let Ok(msg) = SignalCodec::decode(&cbor) else {
                    break;
                };
                let incoming = IncomingSignal {
                    from: java_peer_id,
                    message: msg,
                };

                let (deliver_now, release_rust_offer) = {
                    let mut guard = glare_task.lock().unwrap();
                    if guard.enabled
                        && !guard.released
                        && incoming.message.signal_type() == SignalType::Offer
                    {
                        if let Some(held_rust) = guard.rust_offer.take() {
                            guard.released = true;
                            (Some(incoming), Some(held_rust))
                        } else {
                            guard.java_offer = Some(incoming);
                            (None, None)
                        }
                    } else {
                        (Some(incoming), None)
                    }
                };

                if let Some(rust_frame) = release_rust_offer {
                    let _ = to_java_release.send(rust_frame);
                }
                if let Some(sig) = deliver_now {
                    deliver_to_rust(&subs_task, sig);
                }
            }
            writer_handle.abort();
        });

        let channel = Self {
            rust_peer_id,
            to_java: to_java_tx,
            rust_subscribers,
            glare,
        };
        (channel, port, task)
    }
}

fn deliver_to_rust(
    subs: &Arc<Mutex<Vec<mpsc::UnboundedSender<IncomingSignal>>>>,
    signal: IncomingSignal,
) {
    let guard = subs.lock().unwrap();
    for tx in guard.iter() {
        let _ = tx.send(signal.clone());
    }
}

impl SignalingChannel for RelaySignalingChannel {
    fn send(&self, _remote_peer_id: Id, message: SignalMessage) -> BoxFuture<'_, Result<()>> {
        let rust_peer_id = self.rust_peer_id;
        let to_java = self.to_java.clone();
        let subs = self.rust_subscribers.clone();
        let glare = self.glare.clone();
        Box::pin(async move {
            let cbor = SignalCodec::encode(&message)?;
            let frame = (rust_peer_id, cbor);
            let (send_now, release_java_offer) = {
                let mut guard = glare.lock().unwrap();
                if guard.enabled && !guard.released && message.signal_type() == SignalType::Offer {
                    if let Some(held_java) = guard.java_offer.take() {
                        guard.released = true;
                        (Some(frame), Some(held_java))
                    } else {
                        guard.rust_offer = Some(frame);
                        (None, None)
                    }
                } else {
                    (Some(frame), None)
                }
            };

            if let Some(f) = send_now {
                to_java
                    .send(f)
                    .map_err(|_| ChannelError::closed("Java signaling relay closed"))?;
            }
            if let Some(sig) = release_java_offer {
                deliver_to_rust(&subs, sig);
            }
            Ok(())
        })
    }

    fn subscribe_messages(&self) -> mpsc::UnboundedReceiver<IncomingSignal> {
        let (tx, rx) = mpsc::unbounded_channel();
        self.rust_subscribers.lock().unwrap().push(tx);
        rx
    }
}

struct JavaPeerHandle {
    child: Child,
    stdout: BufReader<tokio::process::ChildStdout>,
    stderr_task: Option<tokio::task::JoinHandle<String>>,
}

impl JavaPeerHandle {
    fn spawn(
        cp: &str,
        signal_port: u16,
        bind_ip: IpAddr,
        java_seed: &[u8; 32],
        rust_peer_id: &Id,
        scenario: &str,
        extra_args: &[String],
    ) -> Self {
        let mut cmd = Command::new("java");
        cmd.arg("-Xcheck:jni")
            .arg("-cp")
            .arg(cp)
            .arg("io.bosonnetwork.datachannel.InteropPeerMain")
            .arg(signal_port.to_string())
            .arg(bind_ip.to_string())
            .arg(hex::encode(java_seed))
            .arg(rust_peer_id.to_base58())
            .arg(scenario);
        for a in extra_args {
            cmd.arg(a);
        }
        cmd.stdout(Stdio::piped()).stderr(Stdio::piped());

        let mut child = cmd.spawn().expect("spawn Java InteropPeerMain");
        let stdout = BufReader::new(child.stdout.take().expect("java stdout"));
        let mut stderr = child.stderr.take().expect("java stderr");
        let stderr_task = tokio::spawn(async move {
            let mut buf = String::new();
            let _ = stderr.read_to_string(&mut buf).await;
            buf
        });
        Self {
            child,
            stdout,
            stderr_task: Some(stderr_task),
        }
    }

    async fn expect_line(&mut self, prefix: &str) -> String {
        let deadline = Duration::from_secs(30);
        let res = timeout(deadline, async {
            loop {
                let mut line = String::new();
                let n = self
                    .stdout
                    .read_line(&mut line)
                    .await
                    .expect("read java stdout");
                if n == 0 {
                    return None;
                }
                let trimmed = line.trim().to_string();
                if trimmed.starts_with(prefix) {
                    return Some(trimmed);
                }
            }
        })
        .await;

        match res {
            Ok(Some(line)) => line,
            other => {
                let _ = self.child.kill().await;
                let stderr = match self.stderr_task.take() {
                    Some(task) => task.await.unwrap_or_default(),
                    None => String::new(),
                };
                panic!(
                    "Failed waiting for Java stdout line starting with '{prefix}' ({other:?}).\nJava stderr:\n{stderr}"
                );
            }
        }
    }

    async fn wait_ok(mut self) {
        let status = timeout(Duration::from_secs(30), self.child.wait())
            .await
            .expect("Java process exit timeout")
            .expect("wait Java process");
        let stderr = match self.stderr_task.take() {
            Some(task) => task.await.unwrap_or_default(),
            None => String::new(),
        };
        assert!(
            status.success(),
            "Java InteropPeerMain exited with {status}.\nJava stderr:\n{stderr}"
        );
    }
}

fn rust_base_config(bind_ip: IpAddr) -> DataChannelConfig {
    DataChannelConfig::builder()
        .connect_timeout(Duration::from_secs(20))
        .idle_timeout(Duration::from_secs(30))
        .keepalive_interval(Duration::from_secs(5))
        .require_identity_binding(true)
        .bind_addresses(vec![bind_ip])
        .build()
        .expect("rust config")
}

async fn start_rust_echo_server() -> (u16, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind echo server");
    let port = listener.local_addr().unwrap().port();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let (mut r, mut w) = sock.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });
    (port, handle)
}

async fn verify_rust_concurrent_tcp_echo(
    addr: SocketAddr,
    connections: usize,
    bytes_per_conn: usize,
) {
    let mut tasks = Vec::with_capacity(connections);
    for i in 0..connections {
        let payload = deterministic_bytes(bytes_per_conn, 0x20u8.wrapping_add(i as u8));
        tasks.push(tokio::spawn(async move {
            let sock = TcpStream::connect(addr).await.expect("connect tunnel");
            let _ = sock.set_nodelay(true);
            let expected_hash = sha256_hex(&payload);
            let writer_payload = payload.clone();
            let (mut r, mut w) = sock.into_split();
            let write_task = tokio::spawn(async move {
                w.write_all(&writer_payload).await.expect("write tcp");
                w.flush().await.expect("flush tcp");
                w
            });
            let mut echoed = vec![0u8; bytes_per_conn];
            r.read_exact(&mut echoed).await.expect("read echoed tcp");
            let mut w = write_task.await.unwrap();
            let _ = w.shutdown().await;
            assert_eq!(
                sha256_hex(&echoed),
                expected_hash,
                "TCP echo SHA-256 mismatch on conn {i}"
            );
        }));
    }
    for t in tasks {
        timeout(Duration::from_secs(25), t)
            .await
            .expect("tcp echo timeout")
            .expect("tcp echo join");
    }
}

#[tokio::test]
#[ignore = "live Java <-> Rust interop test; requires compiled Boson/clients/data-channel test classpath"]
async fn interop_rust_offerer_to_java_answerer_datachannel() {
    let Some(cp) = resolve_java_classpath("interop_rust_offerer_to_java_answerer_datachannel") else {
        return;
    };
    let bind_ip = pick_bind_ipv4();
    let rust_id = Arc::new(CryptoIdentity::from(
        signature::KeyPair::try_from_seed(&deterministic_seed(1)).unwrap(),
    ));
    let java_seed = deterministic_seed(2);
    let java_id = CryptoIdentity::from(signature::KeyPair::try_from_seed(&java_seed).unwrap());

    let (relay, signal_port, relay_task) =
        RelaySignalingChannel::start_for_peers(*rust_id.id(), *java_id.id(), false).await;

    let mut java = JavaPeerHandle::spawn(
        cp,
        signal_port,
        bind_ip,
        &java_seed,
        rust_id.id(),
        "answer-dc",
        &[],
    );
    java.expect_line("READY").await;

    let cfg = rust_base_config(bind_ip);
    let (mgr, _offers) =
        DataChannelManager::builder(Arc::new(relay), *rust_id.id(), rust_id.clone())
            .config(cfg.clone())
            .build()
            .expect("rust manager");

    let custom_cfg = cfg.to_builder().alpn(INTEROP_ALPN).build().unwrap();
    let ch = mgr
        .open_channel(*java_id.id())
        .config(custom_cfg)
        .app_data(b"rust->java-offer")
        .await
        .expect("open Rust -> Java DataChannel");

    assert_eq!(ch.negotiated_alpn(), INTEROP_ALPN);
    assert_eq!(
        ch.remote_app_data().as_deref(),
        Some(b"java->rust-answer".as_slice())
    );
    java.expect_line("CONNECTED").await;

    // 1. 256 KiB bidi echo
    let bidi_payload = deterministic_bytes(256 * 1024, 0x33);
    let bidi = ch.open_stream().await.expect("open bidi");
    let expected_bidi_hash = sha256_hex(&bidi_payload);
    let (mut rx, mut tx) = bidi.into_split();
    let send_task = tokio::spawn(async move {
        tx.write_all(&bidi_payload).await.expect("write bidi");
        tx.shutdown().await.expect("fin bidi");
    });
    let mut echoed = Vec::new();
    rx.read_to_end(&mut echoed).await.expect("read bidi");
    send_task.await.unwrap();
    assert_eq!(echoed.len(), 256 * 1024);
    assert_eq!(sha256_hex(&echoed), expected_bidi_hash);

    // 2. 32 KiB uni stream Rust -> Java, then verify Java -> Rust uni stream reply
    let uni_payload = deterministic_bytes(32 * 1024, 0x55);
    let expected_uni_reply = format!("java-uni:{}", sha256_hex(&uni_payload));
    let mut uni_tx = ch.open_uni_stream().await.expect("open uni");
    uni_tx.write_all(&uni_payload).await.expect("write uni");
    uni_tx.shutdown().await.expect("fin uni");

    let mut java_uni = timeout(Duration::from_secs(15), ch.accept_stream())
        .await
        .expect("accept java uni timeout")
        .expect("accept java uni");
    assert!(!java_uni.is_bidirectional());
    let mut uni_reply = Vec::new();
    java_uni
        .read_to_end(&mut uni_reply)
        .await
        .expect("read java uni");
    assert_eq!(String::from_utf8(uni_reply).unwrap(), expected_uni_reply);

    // 3. Datagram echo
    ch.send_datagram(b"hello-from-rust-dgram")
        .await
        .expect("send dgram");
    let dgram_reply = timeout(Duration::from_secs(10), ch.recv_datagram())
        .await
        .expect("recv dgram timeout")
        .expect("recv dgram");
    assert_eq!(dgram_reply.as_ref(), b"dgram-ack:hello-from-rust-dgram");

    ch.close(0, "interop-done").await.unwrap();
    java.expect_line("DONE").await;
    java.wait_ok().await;
    mgr.close_all().await;
    relay_task.abort();
}

#[tokio::test]
#[ignore = "live Java <-> Rust interop test; requires compiled Boson/clients/data-channel test classpath"]
async fn interop_java_offerer_to_rust_answerer_datachannel() {
    let Some(cp) = resolve_java_classpath("interop_java_offerer_to_rust_answerer_datachannel") else {
        return;
    };
    let bind_ip = pick_bind_ipv4();
    let rust_id = Arc::new(CryptoIdentity::from(
        signature::KeyPair::try_from_seed(&deterministic_seed(3)).unwrap(),
    ));
    let java_seed = deterministic_seed(4);
    let java_id = CryptoIdentity::from(signature::KeyPair::try_from_seed(&java_seed).unwrap());

    let (relay, signal_port, relay_task) =
        RelaySignalingChannel::start_for_peers(*rust_id.id(), *java_id.id(), false).await;

    let cfg = rust_base_config(bind_ip);
    let (mgr, mut offers) =
        DataChannelManager::builder(Arc::new(relay), *rust_id.id(), rust_id.clone())
            .config(cfg.clone())
            .build()
            .expect("rust manager");

    let mut java = JavaPeerHandle::spawn(
        cp,
        signal_port,
        bind_ip,
        &java_seed,
        rust_id.id(),
        "offer-dc",
        &[],
    );
    java.expect_line("READY").await;

    let offer = timeout(Duration::from_secs(20), offers.recv())
        .await
        .expect("recv offer timeout")
        .expect("incoming offer");
    assert_eq!(offer.remote_peer_id(), *java_id.id());
    assert_eq!(offer.alpn(), INTEROP_ALPN);
    assert_eq!(offer.app_data(), Some(b"java->rust-offer".as_slice()));

    let custom_cfg = cfg.to_builder().alpn(INTEROP_ALPN).build().unwrap();
    let ch = offer
        .accept()
        .config(custom_cfg)
        .answer_app_data(b"rust->java-answer")
        .await
        .expect("accept Java -> Rust DataChannel");

    java.expect_line("CONNECTED").await;

    let ch_streams = ch.clone();
    let stream_loop = tokio::spawn(async move {
        while let Some(mut stream) = ch_streams.accept_stream().await {
            let ch_inner = ch_streams.clone();
            tokio::spawn(async move {
                if stream.is_bidirectional() {
                    let (mut r, mut w) = stream.into_split();
                    let mut data = Vec::new();
                    if r.read_to_end(&mut data).await.is_ok() {
                        let _ = w.write_all(&data).await;
                        let _ = w.shutdown().await;
                    }
                } else {
                    let mut data = Vec::new();
                    if stream.read_to_end(&mut data).await.is_ok() {
                        let reply = format!("rust-uni:{}", sha256_hex(&data));
                        if let Ok(mut uni) = ch_inner.open_uni_stream().await {
                            let _ = uni.write_all(reply.as_bytes()).await;
                            let _ = uni.shutdown().await;
                        }
                    }
                }
            });
        }
    });

    let ch_dgrams = ch.clone();
    let dgram_loop = tokio::spawn(async move {
        while let Some(payload) = ch_dgrams.recv_datagram().await {
            let mut reply = b"dgram-ack:".to_vec();
            reply.extend_from_slice(&payload);
            let _ = ch_dgrams.send_datagram(&reply).await;
        }
    });

    java.expect_line("DONE").await;
    java.wait_ok().await;
    timeout(Duration::from_secs(10), ch.when_closed())
        .await
        .expect("rust channel close wait");
    stream_loop.abort();
    dgram_loop.abort();
    mgr.close_all().await;
    relay_task.abort();
}

#[tokio::test]
#[ignore = "live Java <-> Rust interop test; requires compiled Boson/clients/data-channel test classpath"]
async fn interop_live_cross_language_collapsible_glare() {
    let Some(cp) = resolve_java_classpath("interop_live_cross_language_collapsible_glare") else {
        return;
    };
    let bind_ip = pick_bind_ipv4();
    let rust_id = Arc::new(CryptoIdentity::from(
        signature::KeyPair::try_from_seed(&deterministic_seed(5)).unwrap(),
    ));
    let java_seed = deterministic_seed(6);
    let java_id = CryptoIdentity::from(signature::KeyPair::try_from_seed(&java_seed).unwrap());

    let (relay, signal_port, relay_task) =
        RelaySignalingChannel::start_for_peers(*rust_id.id(), *java_id.id(), true).await;

    let cfg = rust_base_config(bind_ip);
    let (mgr, _offers) =
        DataChannelManager::builder(Arc::new(relay), *rust_id.id(), rust_id.clone())
            .config(cfg)
            .build()
            .expect("rust manager");

    let mut java = JavaPeerHandle::spawn(
        cp,
        signal_port,
        bind_ip,
        &java_seed,
        rust_id.id(),
        "glare-dc",
        &[],
    );
    java.expect_line("READY").await;

    let rust_ch: DataChannel = mgr
        .open_channel(*java_id.id())
        .await
        .expect("glare open_channel on Rust");
    let connected_line = java.expect_line("CONNECTED ").await;
    let parts: Vec<&str> = connected_line.split_whitespace().collect();
    assert_eq!(
        parts.len(),
        3,
        "unexpected CONNECTED line: {connected_line}"
    );
    let java_session_id = parts[1];
    let java_is_offerer: bool = parts[2].parse().expect("parse java offerer bool");

    assert_eq!(
        rust_ch.session_id(),
        java_session_id,
        "glare must converge on a single session ID across Java and Rust"
    );
    assert_ne!(
        rust_ch.is_offerer(),
        java_is_offerer,
        "exactly one side must win glare and become offerer"
    );

    if rust_ch.is_offerer() {
        let mut bidi = rust_ch.open_stream().await.expect("open glare bidi");
        bidi.write_all(b"glare-ping-from-offerer").await.unwrap();
        bidi.shutdown().await.unwrap();
        let mut reply = Vec::new();
        bidi.read_to_end(&mut reply).await.unwrap();
        assert_eq!(reply, b"glare-pong-from-answerer");
        rust_ch.close(0, "glare-done").await.unwrap();
    } else {
        let bidi = timeout(Duration::from_secs(15), rust_ch.accept_stream())
            .await
            .expect("accept glare stream timeout")
            .expect("accept glare stream");
        let (mut r, mut w) = bidi.into_split();
        let mut req = Vec::new();
        r.read_to_end(&mut req).await.unwrap();
        assert_eq!(req, b"glare-ping-from-offerer");
        w.write_all(b"glare-pong-from-answerer").await.unwrap();
        w.shutdown().await.unwrap();
        timeout(Duration::from_secs(15), rust_ch.when_closed())
            .await
            .expect("rust glare close wait");
    }

    java.expect_line("DONE").await;
    java.wait_ok().await;
    mgr.close_all().await;
    relay_task.abort();
}

#[tokio::test]
#[ignore = "live Java <-> Rust interop test; requires compiled Boson/clients/data-channel test classpath"]
async fn interop_forward_tunnel_both_directions() {
    let Some(cp) = resolve_java_classpath("interop_forward_tunnel_both_directions") else {
        return;
    };
    let bind_ip = pick_bind_ipv4();

    // Direction 1: Rust initiator (-L) -> Java acceptor (TCP echo backend)
    {
        let rust_id = Arc::new(CryptoIdentity::from(
            signature::KeyPair::try_from_seed(&deterministic_seed(7)).unwrap(),
        ));
        let java_seed = deterministic_seed(8);
        let java_id = CryptoIdentity::from(signature::KeyPair::try_from_seed(&java_seed).unwrap());
        let (relay, signal_port, relay_task) =
            RelaySignalingChannel::start_for_peers(*rust_id.id(), *java_id.id(), false).await;

        let mut java = JavaPeerHandle::spawn(
            cp,
            signal_port,
            bind_ip,
            &java_seed,
            rust_id.id(),
            "answer-forward-tunnel",
            &[],
        );
        let ready = java.expect_line("READY ").await;
        let backend_port: u16 = ready.split_whitespace().nth(1).unwrap().parse().unwrap();

        let (mgr, _offers) =
            DataChannelManager::builder(Arc::new(relay), *rust_id.id(), rust_id.clone())
                .config(rust_base_config(bind_ip))
                .build()
                .unwrap();

        let tunnel = Tunnel::open_forward(
            &mgr,
            *java_id.id(),
            TunnelEndpoint::ephemeral_localhost(),
            Some(TunnelEndpoint::localhost(backend_port)),
        )
        .await
        .expect("open Rust -> Java forward tunnel");
        assert_eq!(tunnel.mode(), TunnelMode::Forward);
        java.expect_line("TUNNEL_READY ").await;

        let local_addr: SocketAddr = format!(
            "{}:{}",
            tunnel.local_endpoint().host(),
            tunnel.local_endpoint().port()
        )
        .parse()
        .unwrap();
        verify_rust_concurrent_tcp_echo(local_addr, 4, 64 * 1024).await;

        tunnel.close().await;
        java.expect_line("DONE").await;
        java.wait_ok().await;
        mgr.close_all().await;
        relay_task.abort();
    }

    // Direction 2: Java initiator (-L) -> Rust acceptor (TCP echo backend)
    {
        let rust_id = Arc::new(CryptoIdentity::from(
            signature::KeyPair::try_from_seed(&deterministic_seed(9)).unwrap(),
        ));
        let java_seed = deterministic_seed(10);
        let java_id = CryptoIdentity::from(signature::KeyPair::try_from_seed(&java_seed).unwrap());
        let (relay, signal_port, relay_task) =
            RelaySignalingChannel::start_for_peers(*rust_id.id(), *java_id.id(), false).await;

        let (backend_port, echo_task) = start_rust_echo_server().await;
        let backend_ep = TunnelEndpoint::localhost(backend_port);
        let policy: Arc<dyn TunnelAuthorizer> = Arc::new(
            TunnelPolicy::builder()
                .allow_forward_for_peer(*java_id.id(), backend_ep)
                .unwrap()
                .channel_config(rust_base_config(bind_ip))
                .build(),
        );

        let (mgr, mut offers) =
            DataChannelManager::builder(Arc::new(relay), *rust_id.id(), rust_id.clone())
                .config(rust_base_config(bind_ip))
                .build()
                .unwrap();

        let mut java = JavaPeerHandle::spawn(
            cp,
            signal_port,
            bind_ip,
            &java_seed,
            rust_id.id(),
            "offer-forward-tunnel",
            &[backend_port.to_string()],
        );
        java.expect_line("READY").await;

        let offer = timeout(Duration::from_secs(20), offers.recv())
            .await
            .expect("recv forward offer timeout")
            .expect("forward offer");
        let rust_tunnel = Tunnel::handle_incoming_offer(offer, policy)
            .await
            .expect("accept Java -> Rust forward tunnel");
        assert_eq!(rust_tunnel.mode(), TunnelMode::Forward);
        java.expect_line("TUNNEL_READY ").await;
        java.expect_line("DONE").await;
        java.wait_ok().await;

        timeout(Duration::from_secs(10), rust_tunnel.when_closed())
            .await
            .expect("rust forward tunnel close wait");
        mgr.close_all().await;
        echo_task.abort();
        relay_task.abort();
    }
}

#[tokio::test]
#[ignore = "live Java <-> Rust interop test; requires compiled Boson/clients/data-channel test classpath"]
async fn interop_reverse_tunnel_both_directions() {
    let Some(cp) = resolve_java_classpath("interop_reverse_tunnel_both_directions") else {
        return;
    };
    let bind_ip = pick_bind_ipv4();

    // Direction 1: Rust initiator (-R, ephemeral port 0) -> Java acceptor (binds TCP listener)
    {
        let rust_id = Arc::new(CryptoIdentity::from(
            signature::KeyPair::try_from_seed(&deterministic_seed(11)).unwrap(),
        ));
        let java_seed = deterministic_seed(12);
        let java_id = CryptoIdentity::from(signature::KeyPair::try_from_seed(&java_seed).unwrap());
        let (relay, signal_port, relay_task) =
            RelaySignalingChannel::start_for_peers(*rust_id.id(), *java_id.id(), false).await;

        let (rust_target_port, echo_task) = start_rust_echo_server().await;

        let mut java = JavaPeerHandle::spawn(
            cp,
            signal_port,
            bind_ip,
            &java_seed,
            rust_id.id(),
            "answer-reverse-tunnel",
            &[],
        );
        java.expect_line("READY").await;

        let (mgr, _offers) =
            DataChannelManager::builder(Arc::new(relay), *rust_id.id(), rust_id.clone())
                .config(rust_base_config(bind_ip))
                .build()
                .unwrap();

        let tunnel = Tunnel::open_reverse(
            &mgr,
            *java_id.id(),
            TunnelEndpoint::localhost(rust_target_port),
            Some(TunnelEndpoint::ephemeral_localhost()),
        )
        .await
        .expect("open Rust -> Java reverse tunnel");
        assert_eq!(tunnel.mode(), TunnelMode::Reverse);
        let remote_ep = tunnel
            .remote_endpoint()
            .expect("reverse ANSWER must carry concrete bound endpoint");
        assert!(remote_ep.port() > 0);

        let ready = java.expect_line("TUNNEL_READY ").await;
        let java_bound_port: u16 = ready.split_whitespace().nth(1).unwrap().parse().unwrap();
        assert_eq!(remote_ep.port(), java_bound_port);

        // Java drives 4 concurrent 64 KiB TCP echo connections into its bound listener -> Rust target.
        java.expect_line("DONE").await;
        java.wait_ok().await;

        timeout(Duration::from_secs(10), tunnel.when_closed())
            .await
            .expect("rust reverse tunnel close wait");
        mgr.close_all().await;
        echo_task.abort();
        relay_task.abort();
    }

    // Direction 2: Java initiator (-R, ephemeral port 0) -> Rust acceptor (binds TCP listener)
    {
        let rust_id = Arc::new(CryptoIdentity::from(
            signature::KeyPair::try_from_seed(&deterministic_seed(13)).unwrap(),
        ));
        let java_seed = deterministic_seed(14);
        let java_id = CryptoIdentity::from(signature::KeyPair::try_from_seed(&java_seed).unwrap());
        let (relay, signal_port, relay_task) =
            RelaySignalingChannel::start_for_peers(*rust_id.id(), *java_id.id(), false).await;

        let policy: Arc<dyn TunnelAuthorizer> = Arc::new(
            TunnelPolicy::builder()
                .allow_reverse_for_peer(*java_id.id(), TunnelEndpoint::ephemeral_localhost())
                .channel_config(rust_base_config(bind_ip))
                .build(),
        );

        let (mgr, mut offers) =
            DataChannelManager::builder(Arc::new(relay), *rust_id.id(), rust_id.clone())
                .config(rust_base_config(bind_ip))
                .build()
                .unwrap();

        let mut java = JavaPeerHandle::spawn(
            cp,
            signal_port,
            bind_ip,
            &java_seed,
            rust_id.id(),
            "offer-reverse-tunnel",
            &[],
        );
        java.expect_line("READY ").await;

        let offer = timeout(Duration::from_secs(20), offers.recv())
            .await
            .expect("recv reverse offer timeout")
            .expect("reverse offer");
        let rust_tunnel = Tunnel::handle_incoming_offer(offer, policy)
            .await
            .expect("accept Java -> Rust reverse tunnel");
        assert_eq!(rust_tunnel.mode(), TunnelMode::Reverse);
        let rust_bound_port = rust_tunnel.local_endpoint().port();
        assert!(rust_bound_port > 0);

        let ready = java.expect_line("TUNNEL_READY ").await;
        let java_observed_remote_port: u16 =
            ready.split_whitespace().nth(2).unwrap().parse().unwrap();
        assert_eq!(java_observed_remote_port, rust_bound_port);

        let bound_addr: SocketAddr = format!(
            "{}:{}",
            rust_tunnel.local_endpoint().host(),
            rust_bound_port
        )
        .parse()
        .unwrap();
        verify_rust_concurrent_tcp_echo(bound_addr, 4, 64 * 1024).await;

        rust_tunnel.close().await;
        java.expect_line("DONE").await;
        java.wait_ok().await;
        mgr.close_all().await;
        relay_task.abort();
    }
}
