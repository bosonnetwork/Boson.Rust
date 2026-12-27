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

use std::io::{BufRead, BufReader, Read, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use boson_api::{CryptoIdentity, Id, Identity, signature};
use ciborium::Value as CborValue;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde_json::json;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader as TokioBufReader};
use tokio::net::TcpListener;

use crate::{
    BosonIceServerProvider, ChannelCertificate, ErrorCode, IceServer, IceServerProvider,
    IceTransport, StaticIceServerProvider,
};

#[test]
fn ice_server_uri_parsing_ipv6_formatting_and_redaction() {
    let stun = IceServer::parse_uri("stun:stun.example.com", None, None).unwrap();
    assert!(!stun.is_turn());
    assert_eq!(stun.host(), "stun.example.com");
    assert_eq!(stun.port(), IceServer::DEFAULT_PORT);
    assert_eq!(stun.transport(), IceTransport::Udp);
    assert_eq!(stun.to_string(), "stun:stun.example.com:3478?transport=udp");

    let v6_stun = IceServer::parse_uri("stun:[2001:db8::1]:3478", None, None).unwrap();
    assert_eq!(v6_stun.host(), "2001:db8::1");
    assert_eq!(v6_stun.to_string(), "stun:[2001:db8::1]:3478?transport=udp");

    let v6_turn = IceServer::parse_uri(
        "turn:[2001:db8::1]:3479?transport=tcp",
        Some("secret-user"),
        Some("secret-pass"),
    )
    .unwrap();
    assert!(v6_turn.is_turn());
    assert_eq!(v6_turn.transport(), IceTransport::Tcp);
    assert_eq!(v6_turn.port(), 3479);
    assert_eq!(v6_turn.username(), Some("secret-user"));
    assert_eq!(v6_turn.password(), Some("secret-pass"));

    let display = v6_turn.to_string();
    let debug = format!("{v6_turn:?}");
    assert_eq!(display, "turn:[2001:db8::1]:3479?transport=tcp");
    assert!(!display.contains("secret-user"));
    assert!(!display.contains("secret-pass"));
    assert!(!debug.contains("secret-user"));
    assert!(!debug.contains("secret-pass"));

    // Reject unbracketed IPv6, unsupported scheme, bad transport, port 0, missing creds.
    assert_eq!(
        IceServer::parse_uri("stun:2001:db8::1", None, None)
            .unwrap_err()
            .code(),
        ErrorCode::InvalidInput
    );
    assert_eq!(
        IceServer::parse_uri("turn:2001:db8::1?transport=udp", Some("u"), Some("p"))
            .unwrap_err()
            .code(),
        ErrorCode::InvalidInput
    );
    assert_eq!(
        IceServer::parse_uri(
            "turns:relay.example.com:5349?transport=tcp",
            Some("u"),
            Some("p")
        )
        .unwrap_err()
        .code(),
        ErrorCode::InvalidInput
    );
    assert_eq!(
        IceServer::parse_uri(
            "turn:relay.example.com:3478?transport=tls",
            Some("u"),
            Some("p")
        )
        .unwrap_err()
        .code(),
        ErrorCode::InvalidInput
    );
    assert_eq!(
        IceServer::parse_uri("stun:relay.example.com:0", None, None)
            .unwrap_err()
            .code(),
        ErrorCode::InvalidInput
    );
    assert_eq!(
        IceServer::parse_uri("turn:relay.example.com:3478", None, None)
            .unwrap_err()
            .code(),
        ErrorCode::InvalidInput
    );
}

#[tokio::test]
async fn static_ice_server_provider_returns_configured_list() {
    let empty = StaticIceServerProvider::empty();
    assert!(empty.get_ice_servers().await.unwrap().is_empty());

    let stun = IceServer::stun("198.51.100.1", 3478).unwrap();
    let provider = StaticIceServerProvider::new([stun.clone()]);
    assert_eq!(provider.get_ice_servers().await.unwrap(), vec![stun]);
}

async fn read_http_request(stream: &mut tokio::net::TcpStream) -> (String, Vec<(String, String)>) {
    let mut reader = TokioBufReader::new(stream);
    let mut request_line = String::new();
    reader.read_line(&mut request_line).await.unwrap();
    let mut headers = Vec::new();
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            headers.push((k.trim().to_ascii_lowercase(), v.trim().to_owned()));
        }
    }
    (request_line.trim().to_owned(), headers)
}

fn verify_cwt_bearer(
    token: &str,
    expected_user: &Id,
    expected_device: &Id,
    expected_aud: &Id,
) -> (i64, i64) {
    let raw = URL_SAFE_NO_PAD.decode(token).unwrap();
    assert_eq!(
        raw[0], 0xd2,
        "COSE_Sign1 must start with CBOR tag 18 (0xd2)"
    );
    let value: CborValue = ciborium::from_reader(raw.as_slice()).unwrap();
    let CborValue::Tag(18, inner) = value else {
        panic!("expected CBOR tag 18");
    };
    let CborValue::Array(items) = *inner else {
        panic!("expected COSE_Sign1 array");
    };
    assert_eq!(items.len(), 4);
    let CborValue::Bytes(protected) = &items[0] else {
        panic!("expected protected bytes");
    };
    let CborValue::Bytes(payload) = &items[2] else {
        panic!("expected payload bytes");
    };
    let CborValue::Bytes(sig) = &items[3] else {
        panic!("expected signature bytes");
    };

    // Verify protected header { 1: -8 } (EdDSA)
    let prot_val: CborValue = ciborium::from_reader(protected.as_slice()).unwrap();
    let CborValue::Map(prot_entries) = prot_val else {
        panic!("expected protected map");
    };
    assert_eq!(prot_entries.len(), 1);
    assert_eq!(prot_entries[0].0, CborValue::Integer(1u8.into()));
    assert_eq!(prot_entries[0].1, CborValue::Integer((-8i8).into()));

    // Verify signature over Sig_structure
    let mut sig_input = Vec::new();
    ciborium::into_writer(
        &CborValue::Array(vec![
            CborValue::Text("Signature1".to_owned()),
            CborValue::Bytes(protected.clone()),
            CborValue::Bytes(Vec::new()),
            CborValue::Bytes(payload.clone()),
        ]),
        &mut sig_input,
    )
    .unwrap();
    let pub_key = signature::PublicKey::try_from(expected_device.as_bytes()).unwrap();
    assert!(
        pub_key.verify(&sig_input, sig),
        "CWT Ed25519 signature must verify"
    );

    // Verify claims
    let claims_val: CborValue = ciborium::from_reader(payload.as_slice()).unwrap();
    let CborValue::Map(claims) = claims_val else {
        panic!("expected claims map");
    };
    let find = |key: u8| -> &CborValue {
        &claims
            .iter()
            .find(|(k, _)| *k == CborValue::Integer(key.into()))
            .unwrap()
            .1
    };
    assert_eq!(
        find(1),
        &CborValue::Bytes(expected_device.as_bytes().to_vec())
    );
    assert_eq!(
        find(2),
        &CborValue::Bytes(expected_user.as_bytes().to_vec())
    );
    assert_eq!(find(3), &CborValue::Bytes(expected_aud.as_bytes().to_vec()));
    assert_eq!(find(9), &CborValue::Text("api:client".to_owned()));
    assert_eq!(
        find(12),
        &CborValue::Bytes(expected_device.as_bytes().to_vec())
    );

    let CborValue::Integer(exp) = find(4) else {
        panic!("expected exp");
    };
    let CborValue::Integer(iat) = find(6) else {
        panic!("expected iat");
    };
    (i128::from(*iat) as i64, i128::from(*exp) as i64)
}

#[tokio::test]
async fn boson_provider_fetches_fresh_credentials_with_valid_cwt_and_skips_unsupported_uris() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let user_id = Id::random();
    let device = Arc::new(CryptoIdentity::random());
    let turn_peer_id = Id::random();
    let calls = Arc::new(AtomicUsize::new(0));

    let srv_device_id = *device.id();
    let srv_calls = calls.clone();
    let server_task = tokio::spawn(async move {
        for _ in 0..2 {
            let (mut stream, _) = listener.accept().await.unwrap();
            let (req_line, headers) = read_http_request(&mut stream).await;
            assert_eq!(req_line, "GET /turn/v1/credentials HTTP/1.1");
            let auth = headers
                .iter()
                .find(|(k, _)| k == "authorization")
                .map(|(_, v)| v.as_str())
                .unwrap();
            let token = auth.strip_prefix("Bearer ").unwrap();
            verify_cwt_bearer(token, &user_id, &srv_device_id, &turn_peer_id);

            let n = srv_calls.fetch_add(1, Ordering::SeqCst) + 1;
            let body = json!({
                "username": format!("170000000{n}:peer"),
                "password": format!("secret-{n}"),
                "ttl": 43200,
                "uris": [
                    "stun:turn.example.com:3478",
                    "turn:turn.example.com:3478?transport=udp",
                    "turn:[2001:db8::1]:3479?transport=tcp",
                    "turns:turn.example.com:5349?transport=tcp"
                ]
            })
            .to_string();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            stream.write_all(resp.as_bytes()).await.unwrap();
        }
    });

    let provider = BosonIceServerProvider::builder()
        .user_id(user_id)
        .device_identity(device)
        .turn_service_peer_id(turn_peer_id)
        .turn_service_url(format!("http://{addr}/turn/"))
        .build()
        .unwrap();

    let first = provider.get_ice_servers().await.unwrap();
    assert_eq!(first.len(), 3);
    assert!(!first[0].is_turn());
    assert_eq!(first[0].host(), "turn.example.com");
    assert!(first[1].is_turn());
    assert_eq!(first[1].transport(), IceTransport::Udp);
    assert_eq!(first[1].username(), Some("1700000001:peer"));
    assert_eq!(first[1].password(), Some("secret-1"));
    assert!(first[2].is_turn());
    assert_eq!(first[2].host(), "2001:db8::1");
    assert_eq!(first[2].port(), 3479);
    assert_eq!(first[2].transport(), IceTransport::Tcp);

    // Second call must hit the server again (never cached across sessions).
    let second = provider.get_ice_servers().await.unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert_eq!(second[1].password(), Some("secret-2"));

    server_task.await.unwrap();
}

#[tokio::test]
async fn boson_provider_retries_once_on_401_clock_skew() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let user_id = Id::random();
    let device = Arc::new(CryptoIdentity::random());
    let turn_peer_id = Id::random();
    let srv_device_id = *device.id();

    let server_task = tokio::spawn(async move {
        let skewed_date = httpdate::fmt_http_date(SystemTime::now() + Duration::from_secs(3600));

        // Attempt 1: reject with 401 + future Date header.
        let (mut s1, _) = listener.accept().await.unwrap();
        let (_, h1) = read_http_request(&mut s1).await;
        let t1 = h1
            .iter()
            .find(|(k, _)| k == "authorization")
            .unwrap()
            .1
            .strip_prefix("Bearer ")
            .unwrap()
            .to_owned();
        let (iat1, _) = verify_cwt_bearer(&t1, &user_id, &srv_device_id, &turn_peer_id);
        let resp1 = format!(
            "HTTP/1.1 401 Unauthorized\r\nDate: {skewed_date}\r\nContent-Length: 13\r\nConnection: close\r\n\r\ntoken expired"
        );
        s1.write_all(resp1.as_bytes()).await.unwrap();

        // Attempt 2: must carry a fresh token shifted ~+3600s forward.
        let (mut s2, _) = listener.accept().await.unwrap();
        let (_, h2) = read_http_request(&mut s2).await;
        let t2 = h2
            .iter()
            .find(|(k, _)| k == "authorization")
            .unwrap()
            .1
            .strip_prefix("Bearer ")
            .unwrap()
            .to_owned();
        assert_ne!(t1, t2);
        let (iat2, _) = verify_cwt_bearer(&t2, &user_id, &srv_device_id, &turn_peer_id);
        assert!(
            iat2 - iat1 >= 3500,
            "expected clock-adjusted iat jump >= 3500s, got {}",
            iat2 - iat1
        );

        let body = json!({
            "username": "u-skew",
            "password": "p-skew",
            "uris": ["turn:relay.example.com:3478?transport=udp"]
        })
        .to_string();
        let resp2 = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        s2.write_all(resp2.as_bytes()).await.unwrap();
    });

    let provider = BosonIceServerProvider::builder()
        .user_id(user_id)
        .device_identity(device)
        .turn_service_peer_id(turn_peer_id)
        .turn_service_url(format!("http://{addr}"))
        .build()
        .unwrap();

    let servers = provider.get_ice_servers().await.unwrap();
    assert_eq!(servers.len(), 1);
    assert_eq!(servers[0].username(), Some("u-skew"));
    server_task.await.unwrap();
}

#[tokio::test]
async fn boson_provider_enforces_size_limit_maps_errors_and_handles_close() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server_task = tokio::spawn(async move {
        // Call 1: HTTP 500 error.
        let (mut s1, _) = listener.accept().await.unwrap();
        let _ = read_http_request(&mut s1).await;
        s1.write_all(
            b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 11\r\nConnection: close\r\n\r\nserver-boom",
        )
        .await
        .unwrap();

        // Call 2: oversized Content-Length (> 64 KiB).
        let (mut s2, _) = listener.accept().await.unwrap();
        let _ = read_http_request(&mut s2).await;
        let _ = s2
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100000\r\nConnection: close\r\n\r\n")
            .await;

        // Call 3: streaming oversized chunked body without Content-Length (> 64 KiB).
        let (mut s3, _) = listener.accept().await.unwrap();
        let _ = read_http_request(&mut s3).await;
        let _ = s3
            .write_all(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
            )
            .await;
        let chunk = vec![b'x'; 20_000];
        let chunk_hdr = format!("{:x}\r\n", chunk.len());
        for _ in 0..4 {
            if s3.write_all(chunk_hdr.as_bytes()).await.is_err()
                || s3.write_all(&chunk).await.is_err()
                || s3.write_all(b"\r\n").await.is_err()
            {
                break;
            }
        }
    });

    let provider = BosonIceServerProvider::builder()
        .user_id(Id::random())
        .device_identity(Arc::new(CryptoIdentity::random()))
        .turn_service_peer_id(Id::random())
        .turn_service_url(format!("http://{addr}"))
        .build()
        .unwrap();

    let err1 = provider.get_ice_servers().await.unwrap_err();
    assert_eq!(err1.code(), ErrorCode::TurnError);
    assert!(
        err1.message().contains("HTTP 500"),
        "expected HTTP 500 TurnError, got: {}",
        err1.message()
    );

    let err2 = provider.get_ice_servers().await.unwrap_err();
    assert_eq!(err2.code(), ErrorCode::TurnError);
    assert!(
        err2.message().contains("maximum size"),
        "expected size-cap TurnError, got: {}",
        err2.message()
    );

    let err3 = provider.get_ice_servers().await.unwrap_err();
    assert_eq!(err3.code(), ErrorCode::TurnError);
    assert!(
        err3.message().contains("maximum size"),
        "expected streaming size-cap TurnError, got: {}",
        err3.message()
    );

    provider.close();
    assert!(provider.is_closed());
    let closed_err = provider.get_ice_servers().await.unwrap_err();
    assert_eq!(closed_err.code(), ErrorCode::Closed);

    tokio::time::timeout(Duration::from_secs(5), server_task)
        .await
        .expect("server_task timed out")
        .unwrap();
}

#[tokio::test]
async fn boson_provider_pins_https_via_hybrid_trust_manager_and_resolve_override() {
    let turn_service = CryptoIdentity::random();
    let wrong_peer_id = Id::random();
    let srv_cert =
        ChannelCertificate::generate_with_identity(turn_service.signature_key().private_key())
            .unwrap();

    let der_cert = CertificateDer::from(srv_cert.cert_der().to_vec());
    let key_der = {
        let pkey = boring::pkey::PKey::private_key_from_pem(srv_cert.private_key_pem().as_bytes())
            .unwrap();
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            pkey.private_key_to_der_pkcs8().unwrap(),
        ))
    };

    let server_tls = Arc::new(
        rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![der_cert], key_der)
        .unwrap(),
    );

    let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = std_listener.local_addr().unwrap();

    let tls_server = tokio::task::spawn_blocking(move || {
        // Handle 2 connections: first valid pin succeeds, second wrong pin fails TLS handshake.
        for _ in 0..2 {
            let Ok((tcp, _)) = std_listener.accept() else {
                break;
            };
            let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
            let _ = tcp.set_write_timeout(Some(Duration::from_secs(5)));
            let conn = rustls::ServerConnection::new(server_tls.clone()).unwrap();
            let mut tls_stream = rustls::StreamOwned::new(conn, tcp);
            let mut reader = BufReader::new(&mut tls_stream);
            let mut line = String::new();
            if reader.read_line(&mut line).is_err() || line.is_empty() {
                continue;
            }
            loop {
                line.clear();
                if reader.read_line(&mut line).is_err() || line.trim().is_empty() {
                    break;
                }
            }
            let _ = reader.into_inner();
            let body = json!({
                "username": "u-tls",
                "password": "p-tls",
                "uris": ["turn:turn.boson.test:3478?transport=udp"]
            })
            .to_string();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = tls_stream.write_all(resp.as_bytes());
            let _ = tls_stream.flush();
            let mut drain = [0u8; 64];
            let _ = tls_stream.read(&mut drain);
        }
    });

    // Valid pinned peer ID with hostname + resolve_to_address override succeeds.
    let ok_provider = BosonIceServerProvider::builder()
        .user_id(Id::random())
        .device_identity(Arc::new(CryptoIdentity::random()))
        .turn_service_peer_id(*turn_service.id())
        .turn_service_url(format!("https://turn.boson.test:{}", addr.port()))
        .resolve_to_address(addr)
        .build()
        .unwrap();

    let servers = ok_provider.get_ice_servers().await.unwrap();
    assert_eq!(servers.len(), 1);
    assert_eq!(servers[0].username(), Some("u-tls"));

    // Wrong peer ID pin fails TLS verification and maps to TurnError.
    let bad_provider = BosonIceServerProvider::builder()
        .user_id(Id::random())
        .device_identity(Arc::new(CryptoIdentity::random()))
        .turn_service_peer_id(wrong_peer_id)
        .turn_service_url(format!("https://turn.boson.test:{}", addr.port()))
        .resolve_to_address(addr)
        .build()
        .unwrap();

    let err = bad_provider.get_ice_servers().await.unwrap_err();
    assert_eq!(err.code(), ErrorCode::TurnError);

    tokio::time::timeout(Duration::from_secs(5), tls_server)
        .await
        .expect("tls_server timed out")
        .unwrap();
}

#[test]
fn host_interface_filter_excludes_point_to_point_and_tunnel_interfaces() {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use get_if_addrs::{IfAddr, Ifv4Addr, Ifv6Addr, Interface};

    use crate::ice::is_point_to_point_or_tunnel_interface;

    let en0 = Interface {
        name: "en0".to_owned(),
        addr: IfAddr::V4(Ifv4Addr {
            ip: Ipv4Addr::new(192, 168, 1, 10),
            netmask: Ipv4Addr::new(255, 255, 255, 0),
            broadcast: Some(Ipv4Addr::new(192, 168, 1, 255)),
        }),
    };
    assert!(!is_point_to_point_or_tunnel_interface(&en0));

    let utun_p2p = Interface {
        name: "utun7".to_owned(),
        addr: IfAddr::V4(Ifv4Addr {
            ip: Ipv4Addr::new(172, 19, 0, 1),
            netmask: Ipv4Addr::new(255, 255, 255, 252),
            broadcast: None,
        }),
    };
    assert!(is_point_to_point_or_tunnel_interface(&utun_p2p));

    // Even if a point-to-point interface has a generic name, missing IPv4 broadcast excludes it.
    let unnamed_p2p = Interface {
        name: "eth1".to_owned(),
        addr: IfAddr::V4(Ifv4Addr {
            ip: Ipv4Addr::new(10, 0, 0, 1),
            netmask: Ipv4Addr::new(255, 255, 255, 255),
            broadcast: None,
        }),
    };
    assert!(is_point_to_point_or_tunnel_interface(&unnamed_p2p));

    let en0_v6 = Interface {
        name: "en0".to_owned(),
        addr: IfAddr::V6(Ifv6Addr {
            ip: Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1),
            netmask: Ipv6Addr::new(0xffff, 0xffff, 0xffff, 0xffff, 0, 0, 0, 0),
            broadcast: None,
        }),
    };
    assert!(!is_point_to_point_or_tunnel_interface(&en0_v6));

    let utun_v6 = Interface {
        name: "utun3".to_owned(),
        addr: IfAddr::V6(Ifv6Addr {
            ip: Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2),
            netmask: Ipv6Addr::new(0xffff, 0xffff, 0xffff, 0xffff, 0, 0, 0, 0),
            broadcast: None,
        }),
    };
    assert!(is_point_to_point_or_tunnel_interface(&utun_v6));
}
