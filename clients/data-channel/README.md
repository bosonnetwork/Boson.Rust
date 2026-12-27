# boson-datachannel

End-to-end encrypted peer-to-peer QUIC-over-ICE data channel and built-in TCP port-forwarding
tunnel for the Boson Network, wire-compatible with the Java `io.bosonnetwork.datachannel`
implementation.

## Overview

- **Transport:** QUIC v1 (`quiche 0.30.1`) running over ICE (`rice-proto 0.4.3`, Boson patched)
  with STUN, TURN-UDP, and TURN-TCP NAT traversal, trickle ICE, and QUIC `SendInfo.at` software
  pacing (`Cubic`, `Reno`, and `Bbr2`).
- **Authentication:** Ephemeral ECDSA P-256 mutual TLS 1.3 certificates pinned to 32-byte
  SHA-256 fingerprints exchanged in signaling, plus optional `boson:certbind:1` Ed25519
  `issuerAltName` identity binding verification (`require_identity_binding`, enabled by default).
- **Signaling:** Compact integer-keyed CBOR `SignalMessage` and packed binary `SignalCandidate`
  records, with built-in `DhtSignalingChannel` (directional DH slot keypair derivation,
  cumulative candidate snapshots, and 816-byte encrypted DHT budget trimming) or any custom
  `SignalingChannel`.
- **TURN Credentials:** `BosonIceServerProvider` fetches ephemeral credentials from a Boson
  super node's `GET /v1/credentials` endpoint using self-issued CWT bearer tokens, HTTPS
  peer-ID pinning (`boson-http`), and automatic HTTP 401 clock-skew retry.
- **Concurrency Model:** Single-owner `Send` Tokio actor tasks on the caller's existing Tokio
  runtime (zero private OS threads, zero `unsafe` code). `DataStream`, `RecvStream`, and
  `SendStream` implement `tokio::io::AsyncRead` / `AsyncWrite` with bounded flow-control rings.
- **Built-in P2P Tunnel (`boson-tunnel/1`):** Forward (`-L`) and reverse (`-R`) TCP port
  forwarding with preset `TunnelPolicy` allowlists or async interactive `TunnelAuthorizer`
  consent before ICE/TURN/QUIC begins.

## Usage

### 1. DataChannelManager, Streams, and Datagrams

```rust,no_run
use std::sync::Arc;
use boson_api::{CryptoIdentity, Id};
use boson_datachannel::{
    DataChannelConfig, DataChannelManager, DhtSignalingChannel,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

async fn run_example(
    node: Arc<dyn boson_api::Node>,
    user_id: Id,
    device_identity: Arc<CryptoIdentity>,
    remote_peer_id: Id,
    ice_service_peer_id: Id,
    ice_service_url: String,
) -> boson_datachannel::Result<()> {
    let signaling = Arc::new(DhtSignalingChannel::with_identity(
        node,
        device_identity.clone(),
    ));
    let (manager, mut incoming) =
        DataChannelManager::builder(signaling, user_id, device_identity)
            .ice_server(ice_service_peer_id, ice_service_url)
            .config(DataChannelConfig::default())
            .build()?;

    // Inbound offer admission task (async consent before ICE/TURN/QUIC starts).
    tokio::spawn(async move {
        while let Some(offer) = incoming.recv().await {
            if offer.alpn() != "boson-sync/1" {
                let _ = offer.reject(1).await;
                continue;
            }
            tokio::spawn(async move {
                if let Ok(ch) = offer.accept().answer_app_data(b"ok").await {
                    while let Some(mut stream) = ch.accept_stream().await {
                        tokio::spawn(async move {
                            let mut buf = Vec::new();
                            if stream.read_to_end(&mut buf).await.is_ok() {
                                let _ = stream.write_all(&buf).await;
                                let _ = stream.shutdown().await;
                            }
                        });
                    }
                }
            });
        }
    });

    // Outbound channel open + stream + datagram.
    let ch = manager
        .open_channel(remote_peer_id)
        .alpn("boson-sync/1")
        .app_data(b"sync-v1")
        .await?;

    let mut stream = ch.open_stream().await?;
    stream.write_all(b"hello boson").await?;
    stream.shutdown().await?;

    let mut reply = Vec::new();
    stream.read_to_end(&mut reply).await?;

    ch.send_datagram(b"ping").await?;
    ch.close(0, "done").await?;
    manager.close_all().await;
    Ok(())
}
```

### 2. Peer-to-Peer TCP Port-Forwarding Tunnel

```rust,no_run
use std::sync::Arc;
use boson_api::Id;
use boson_datachannel::{
    DataChannelManager, IncomingOffers, Tunnel, TunnelEndpoint, TunnelPolicy,
};

async fn run_tunnel_example(
    manager: DataChannelManager,
    incoming: IncomingOffers,
    remote_peer_id: Id,
) -> boson_datachannel::Result<()> {
    // Answering side: authorize incoming forward/reverse tunnels with a preset allowlist.
    let policy = Arc::new(
        TunnelPolicy::builder()
            .allow_forward_for_peer(remote_peer_id, TunnelEndpoint::localhost(8080))?
            .allow_reverse_for_peer(remote_peer_id, TunnelEndpoint::ephemeral_localhost())
            .build(),
    );
    let _accepted = Tunnel::serve_incoming(incoming, policy);

    // Initiating side: forward local port -> remote 127.0.0.1:8080 (-L).
    let forward = Tunnel::open_forward(
        &manager,
        remote_peer_id,
        TunnelEndpoint::ephemeral_localhost(),
        Some(TunnelEndpoint::localhost(8080)),
    )
    .await?;
    println!("Forward tunnel listening on {}", forward.local_endpoint());

    // Initiating side: expose local 127.0.0.1:3000 on remote ephemeral port (-R).
    let reverse = Tunnel::open_reverse(
        &manager,
        remote_peer_id,
        TunnelEndpoint::localhost(3000),
        Some(TunnelEndpoint::ephemeral_localhost()),
    )
    .await?;
    println!(
        "Reverse tunnel listening remotely on {}",
        reverse.remote_endpoint().unwrap()
    );

    forward.close().await;
    reverse.close().await;
    Ok(())
}
```

## Facade Feature

In the `boson` facade crate, enable the optional `datachannel` feature:

```toml
boson = { version = "0.1", features = ["datachannel"] }
```

This re-exports this crate as `boson::datachannel`.

## Build Prerequisites

Building `quiche` + `boring-sys` requires:

- Rust 1.92+
- `cmake`, `perl`, and `libclang` (`libclang-dev` on Debian/Ubuntu; Xcode Command Line Tools on macOS)

## Running Tests and Benchmarks

```bash
# Unit and end-to-end tests (streams, datagrams, TURN-UDP/TCP, manager glare, tunnels)
cargo test -p boson-datachannel

# Throughput benchmark mirroring Java's ThroughputBenchmarkTest (release mode recommended)
# Optional env vars: BOSON_BENCHMARK_TRIALS=3, BOSON_BENCHMARK_SUSTAINED_TRIALS=1
cargo test --release -p boson-datachannel --test throughput_benchmark -- --ignored --nocapture --test-threads=1

# Opt-in stress and connection latency tests (release mode recommended)
cargo test --release -p boson-datachannel --test stress_and_bench -- --ignored --nocapture --test-threads=1
```
