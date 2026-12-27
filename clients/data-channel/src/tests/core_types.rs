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

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use boring::asn1::Asn1Time;
use boring::bn::BigNum;
use boring::ec::{EcGroup, EcKey};
use boring::hash::MessageDigest;
use boring::nid::Nid;
use boring::pkey::PKey;
use boring::x509::{X509Builder, X509Extension, X509NameBuilder};
use boson_api::{CryptoIdentity, EncryptedBuilder, Id, Identity, Value, signature};
use boson_http::tls::{CERT_BINDING_LABEL, HybridTrustManager, cert_binding_message};
use ciborium::Value as CborValue;
use rice_proto::agent::{Agent, AgentPoll};
use rice_proto::stream::Credentials;
use static_assertions::assert_impl_all;
use stun_proto::Instant as IceInstant;

use crate::{
    ChannelCertificate, ChannelError, ChannelState, CongestionControl, DEFAULT_ALPN,
    DataChannelConfig, ErrorCode, FINGERPRINT_BYTES, IceCandidateType, IceTransport,
    MAX_ALPN_BYTES, MAX_APP_DATA_BYTES, MAX_CANDIDATES, MAX_SESSION_ID_LEN, PROTOCOL_VERSION,
    SignalCandidate, SignalCodec, SignalMessage, SignalType,
};

assert_impl_all!(Agent: Send);
assert_impl_all!(quiche::Config: Send);
assert_impl_all!(quiche::Connection: Send);
assert_impl_all!(ChannelCertificate: Send, Sync);
assert_impl_all!(ChannelError: Send, Sync, std::error::Error);
assert_impl_all!(DataChannelConfig: Send, Sync);
assert_impl_all!(SignalMessage: Send, Sync);

fn fill_bytes(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| seed.wrapping_add((i as u8).wrapping_mul(31)))
        .collect()
}

fn fill_fp(seed: u8) -> [u8; FINGERPRINT_BYTES] {
    fill_bytes(FINGERPRINT_BYTES, seed).try_into().unwrap()
}

fn custom_ecdsa_cert_der(
    not_before_offset: i64,
    not_after_offset: i64,
    uris: &[String],
) -> Vec<u8> {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
    let ec_key = EcKey::generate(&group).unwrap();
    let pkey = PKey::from_ec_key(ec_key).unwrap();

    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", "localhost").unwrap();
    let name = name.build();

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let serial = BigNum::from_u32(1).unwrap().to_asn1_integer().unwrap();
    let not_before = Asn1Time::from_unix(now + not_before_offset).unwrap();
    let not_after = Asn1Time::from_unix(now + not_after_offset).unwrap();

    let mut builder = X509Builder::new().unwrap();
    builder.set_version(2).unwrap();
    builder.set_serial_number(&serial).unwrap();
    builder.set_subject_name(&name).unwrap();
    builder.set_issuer_name(&name).unwrap();
    builder.set_pubkey(&pkey).unwrap();
    builder.set_not_before(&not_before).unwrap();
    builder.set_not_after(&not_after).unwrap();

    if !uris.is_empty() {
        let joined = uris
            .iter()
            .map(|u| format!("URI:{u}"))
            .collect::<Vec<_>>()
            .join(", ");
        let ctx = builder.x509v3_context(None, None);
        let ian = X509Extension::new_nid(None, Some(&ctx), Nid::ISSUER_ALT_NAME, &joined).unwrap();
        builder.append_extension(&ian).unwrap();
    }

    builder.sign(&pkey, MessageDigest::sha256()).unwrap();
    builder.build().to_der().unwrap()
}

fn custom_ecdsa_cert_with_bindings(make_uris: impl FnOnce(&[u8]) -> Vec<String>) -> Vec<u8> {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
    let ec_key = EcKey::generate(&group).unwrap();
    let pkey = PKey::from_ec_key(ec_key).unwrap();
    let spki = pkey.public_key_to_der().unwrap();
    let uris = make_uris(&spki);

    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", "localhost").unwrap();
    let name = name.build();

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let serial = BigNum::from_u32(1).unwrap().to_asn1_integer().unwrap();
    let not_before = Asn1Time::from_unix(now - 60).unwrap();
    let not_after = Asn1Time::from_unix(now + 3600).unwrap();

    let mut builder = X509Builder::new().unwrap();
    builder.set_version(2).unwrap();
    builder.set_serial_number(&serial).unwrap();
    builder.set_subject_name(&name).unwrap();
    builder.set_issuer_name(&name).unwrap();
    builder.set_pubkey(&pkey).unwrap();
    builder.set_not_before(&not_before).unwrap();
    builder.set_not_after(&not_after).unwrap();

    if !uris.is_empty() {
        let joined = uris
            .iter()
            .map(|u| format!("URI:{u}"))
            .collect::<Vec<_>>()
            .join(", ");
        let ctx = builder.x509v3_context(None, None);
        let ian = X509Extension::new_nid(None, Some(&ctx), Nid::ISSUER_ALT_NAME, &joined).unwrap();
        builder.append_extension(&ian).unwrap();
    }

    builder.sign(&pkey, MessageDigest::sha256()).unwrap();
    builder.build().to_der().unwrap()
}

fn format_current_binding(identity: &signature::KeyPair, spki: &[u8]) -> String {
    let sig = identity
        .private_key()
        .sign(&cert_binding_message(spki))
        .unwrap();
    format!(
        "{CERT_BINDING_LABEL}:{}:{}",
        identity.public_key().to_base58(),
        URL_SAFE_NO_PAD.encode(sig)
    )
}

fn format_legacy_binding(identity: &signature::KeyPair, spki: &[u8]) -> String {
    let sig = identity.private_key().sign(spki).unwrap();
    format!(
        "boson:ed25519:{}:{}",
        identity.public_key().to_base58(),
        URL_SAFE_NO_PAD.encode(sig)
    )
}

// ---- Runtime coexistence, mTLS QUIC handshake & Send verification ----

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn boring_quiche_aws_lc_and_rice_proto_coexist_and_run_send() {
    let peer_id = Id::random();
    let rustls_cfg = boson_http::tls::client_config(&peer_id).unwrap();
    assert_eq!(rustls_cfg.alpn_protocols.len(), 2);

    let ice_task = tokio::spawn(async move {
        let mut agent = Agent::builder().controlling(true).trickle_ice(true).build();
        let stream_id = agent.add_stream();
        let _comp_id = agent
            .mut_stream(stream_id)
            .unwrap()
            .add_component()
            .unwrap();
        let creds = Credentials::new("ufrag123".into(), "password1234567890123456".into());
        agent
            .mut_stream(stream_id)
            .unwrap()
            .set_local_credentials(creds);
        let now = IceInstant::from_nanos(0);
        assert!(matches!(agent.poll(now), AgentPoll::WaitUntil(_)));
        agent.close(now);
        assert!(matches!(agent.poll(now), AgentPoll::Closed));
    });
    ice_task.await.unwrap();

    let quic_task = tokio::spawn(async move {
        let alice = CryptoIdentity::random();
        let bob = CryptoIdentity::random();
        let srv_cert =
            ChannelCertificate::generate_with_identity(alice.signature_key().private_key())
                .unwrap();
        let cli_cert =
            ChannelCertificate::generate_with_identity(bob.signature_key().private_key()).unwrap();

        let mut srv_cfg = srv_cert
            .build_quiche_tls_config(cli_cert.sha256_fingerprint())
            .unwrap();
        let mut cli_cfg = cli_cert
            .build_quiche_tls_config(srv_cert.sha256_fingerprint())
            .unwrap();

        for cfg in [&mut srv_cfg, &mut cli_cfg] {
            cfg.set_application_protos(&[DEFAULT_ALPN.as_bytes()])
                .unwrap();
            cfg.set_cc_algorithm(CongestionControl::Bbr2.to_quiche());
            cfg.set_max_send_udp_payload_size(1200);
            cfg.set_max_recv_udp_payload_size(1350);
            cfg.discover_pmtu(false);
            cfg.set_max_idle_timeout(30_000);
            cfg.set_initial_max_data(DataChannelConfig::DEFAULT_INITIAL_MAX_DATA);
            cfg.set_initial_max_stream_data_bidi_local(
                DataChannelConfig::DEFAULT_INITIAL_MAX_STREAM_DATA,
            );
            cfg.set_initial_max_stream_data_bidi_remote(
                DataChannelConfig::DEFAULT_INITIAL_MAX_STREAM_DATA,
            );
            cfg.set_initial_max_stream_data_uni(DataChannelConfig::DEFAULT_INITIAL_MAX_STREAM_DATA);
            cfg.set_initial_max_streams_bidi(DataChannelConfig::DEFAULT_MAX_BIDI_STREAMS);
            cfg.set_initial_max_streams_uni(DataChannelConfig::DEFAULT_MAX_UNI_STREAMS);
            cfg.enable_dgram(true, 128, 128);
        }

        let srv_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 10000);
        let cli_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 20000);
        let scid_cli = quiche::ConnectionId::from_ref(&[0x11; 16]);
        let scid_srv = quiche::ConnectionId::from_ref(&[0x22; 16]);

        let mut client =
            quiche::connect(None, &scid_cli, cli_addr, srv_addr, &mut cli_cfg).unwrap();
        let mut server = quiche::accept(&scid_srv, None, srv_addr, cli_addr, &mut srv_cfg).unwrap();

        let mut buf = vec![0u8; 2048];
        for _ in 0..32 {
            let mut progressed = false;
            while let Ok((len, send_info)) = client.send(&mut buf) {
                let recv_info = quiche::RecvInfo {
                    from: send_info.from,
                    to: send_info.to,
                };
                server.recv(&mut buf[..len], recv_info).unwrap();
                progressed = true;
            }
            while let Ok((len, send_info)) = server.send(&mut buf) {
                let recv_info = quiche::RecvInfo {
                    from: send_info.from,
                    to: send_info.to,
                };
                client.recv(&mut buf[..len], recv_info).unwrap();
                progressed = true;
            }
            if client.is_established() && server.is_established() {
                break;
            }
            assert!(progressed, "handshake stalled before establishment");
        }

        assert!(client.is_established());
        assert!(server.is_established());
        assert_eq!(client.application_proto(), DEFAULT_ALPN.as_bytes());
        assert_eq!(server.application_proto(), DEFAULT_ALPN.as_bytes());
        ChannelCertificate::verify_peer_identity_binding(client.peer_cert().unwrap(), alice.id())
            .unwrap();
        ChannelCertificate::verify_peer_identity_binding(server.peer_cert().unwrap(), bob.id())
            .unwrap();
    });
    quic_task.await.unwrap();
}

#[test]
fn quiche_verify_fingerprint_rejects_mismatched_peer_cert() {
    let srv_cert = ChannelCertificate::generate().unwrap();
    let cli_cert = ChannelCertificate::generate().unwrap();
    let mut wrong_fp = srv_cert.sha256_fingerprint();
    wrong_fp[0] ^= 0xFF;

    let mut srv_cfg = srv_cert
        .build_quiche_tls_config(cli_cert.sha256_fingerprint())
        .unwrap();
    let mut cli_cfg = cli_cert.build_quiche_tls_config(wrong_fp).unwrap();
    srv_cfg
        .set_application_protos(&[DEFAULT_ALPN.as_bytes()])
        .unwrap();
    cli_cfg
        .set_application_protos(&[DEFAULT_ALPN.as_bytes()])
        .unwrap();

    let srv_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 10000);
    let cli_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 20000);
    let mut client = quiche::connect(
        None,
        &quiche::ConnectionId::from_ref(&[0x33; 16]),
        cli_addr,
        srv_addr,
        &mut cli_cfg,
    )
    .unwrap();
    let mut server = quiche::accept(
        &quiche::ConnectionId::from_ref(&[0x44; 16]),
        None,
        srv_addr,
        cli_addr,
        &mut srv_cfg,
    )
    .unwrap();

    let mut buf = vec![0u8; 2048];
    let mut tls_failed = false;
    for _ in 0..16 {
        while let Ok((len, send_info)) = client.send(&mut buf) {
            if server
                .recv(
                    &mut buf[..len],
                    quiche::RecvInfo {
                        from: send_info.from,
                        to: send_info.to,
                    },
                )
                .is_err()
            {
                tls_failed = true;
            }
        }
        while let Ok((len, send_info)) = server.send(&mut buf) {
            if client
                .recv(
                    &mut buf[..len],
                    quiche::RecvInfo {
                        from: send_info.from,
                        to: send_info.to,
                    },
                )
                .is_err()
            {
                tls_failed = true;
            }
        }
        if tls_failed || client.is_closed() || server.is_closed() {
            break;
        }
    }
    assert!(!client.is_established());
    assert!(tls_failed || client.is_closed() || server.is_closed());
}

// ---- DataChannelConfig & ChannelState tests ----

#[test]
fn config_defaults_to_builder_and_validation() {
    let cfg = DataChannelConfig::default();
    assert_eq!(cfg.alpn(), "boson-dc/1");
    assert_eq!(cfg.congestion_control(), CongestionControl::Cubic);
    assert_eq!(cfg.connect_timeout(), Duration::from_secs(30));
    assert_eq!(cfg.idle_timeout(), Duration::from_secs(30));
    assert_eq!(cfg.keepalive_interval(), Duration::from_secs(15));
    assert_eq!(cfg.max_offer_age(), Duration::from_secs(300));
    assert_eq!(cfg.offer_admission_timeout(), Duration::from_secs(30));
    assert_eq!(cfg.max_bidi_streams(), 128);
    assert_eq!(cfg.max_uni_streams(), 128);
    assert_eq!(cfg.initial_max_data(), 4 * 1024 * 1024);
    assert_eq!(cfg.initial_max_stream_data(), 1024 * 1024);
    assert_eq!(cfg.datagram_queue_capacity(), 128);
    assert_eq!(cfg.stream_read_buffer_bytes(), 256 * 1024);
    assert!(!cfg.require_identity_binding());
    assert!(cfg.trickle_ice());
    assert!(cfg.enable_host_candidates());
    assert!(cfg.bind_addresses().is_empty());

    let custom = cfg
        .to_builder()
        .alpn("boson-tunnel/1")
        .congestion_control(CongestionControl::Bbr2)
        .connect_timeout(Duration::from_secs(45))
        .idle_timeout(Duration::ZERO)
        .keepalive_interval(Duration::ZERO)
        .max_offer_age(Duration::ZERO)
        .offer_admission_timeout(Duration::from_secs(60))
        .max_bidi_streams(0)
        .max_uni_streams(0)
        .initial_max_data(512 * 1024)
        .initial_max_stream_data(64 * 1024)
        .datagram_queue_capacity(0)
        .stream_read_buffer_bytes(16 * 1024)
        .require_identity_binding(true)
        .trickle_ice(false)
        .enable_host_candidates(false)
        .bind_addresses([IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))])
        .build()
        .unwrap();
    assert_eq!(custom, custom.to_builder().build().unwrap());
    assert_eq!(custom.alpn(), "boson-tunnel/1");
    assert_eq!(custom.congestion_control(), CongestionControl::Bbr2);

    assert_eq!(
        DataChannelConfig::builder()
            .alpn("")
            .build()
            .unwrap_err()
            .code(),
        ErrorCode::InvalidInput
    );
    assert_eq!(
        DataChannelConfig::builder()
            .alpn("a".repeat(MAX_ALPN_BYTES + 1))
            .build()
            .unwrap_err()
            .code(),
        ErrorCode::InvalidInput
    );
    assert_eq!(
        DataChannelConfig::builder()
            .connect_timeout(Duration::ZERO)
            .build()
            .unwrap_err()
            .code(),
        ErrorCode::InvalidInput
    );
    assert_eq!(
        DataChannelConfig::builder()
            .initial_max_data(0)
            .build()
            .unwrap_err()
            .code(),
        ErrorCode::InvalidInput
    );
    assert_eq!(
        DataChannelConfig::builder()
            .initial_max_stream_data(0)
            .build()
            .unwrap_err()
            .code(),
        ErrorCode::InvalidInput
    );
    assert_eq!(
        DataChannelConfig::builder()
            .stream_read_buffer_bytes(0)
            .build()
            .unwrap_err()
            .code(),
        ErrorCode::InvalidInput
    );
    assert_eq!(
        DataChannelConfig::builder()
            .bind_addresses([IpAddr::V4(Ipv4Addr::UNSPECIFIED)])
            .build()
            .unwrap_err()
            .code(),
        ErrorCode::InvalidInput
    );
    assert_eq!(
        DataChannelConfig::builder()
            .bind_addresses([IpAddr::V6(Ipv6Addr::UNSPECIFIED)])
            .build()
            .unwrap_err()
            .code(),
        ErrorCode::InvalidInput
    );

    assert!(!ChannelState::Connected.is_terminal());
    assert!(ChannelState::Closed.is_terminal());
    assert!(ChannelState::Failed.is_terminal());
}

// ---- ChannelCertificate tests ----

#[test]
fn generates_compact_cert_round_trips_pem_and_verifies_hybrid_trust() {
    let cert = ChannelCertificate::generate().unwrap();
    assert_eq!(
        cert.sha256_fingerprint(),
        ChannelCertificate::sha256(cert.cert_der())
    );
    assert!(
        cert.cert_der().len() < 1024,
        "ECDSA P-256 cert should be < 1024 bytes, got {}",
        cert.cert_der().len()
    );

    let reloaded = ChannelCertificate::from_pem(cert.cert_pem(), cert.private_key_pem()).unwrap();
    assert_eq!(reloaded.sha256_fingerprint(), cert.sha256_fingerprint());
    assert_eq!(reloaded.cert_der(), cert.cert_der());

    // Mismatched cert/key PEM rejected.
    let other = ChannelCertificate::generate().unwrap();
    let mismatch = ChannelCertificate::from_pem(cert.cert_pem(), other.private_key_pem());
    assert_eq!(mismatch.unwrap_err().code(), ErrorCode::AuthFailed);

    // Cert with Ed25519 identity binding verifies under both ChannelCertificate and boson-http HybridTrustManager.
    let identity = signature::KeyPair::random();
    let peer_id = Id::from(identity.public_key());
    let bound = ChannelCertificate::generate_with_identity(identity.private_key()).unwrap();
    assert!(bound.cert_der().len() < 1024);
    ChannelCertificate::verify_peer_identity_binding(bound.cert_der(), &peer_id).unwrap();

    // Also verify with HybridTrustManager (ensuring BoringSSL-generated X.509 DER matches rustls/Java expectations).
    let manager = HybridTrustManager::new(
        &peer_id,
        std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
    )
    .unwrap();
    let server_name = rustls::pki_types::ServerName::try_from("boson-datachannel.local").unwrap();
    let der = rustls::pki_types::CertificateDer::from(bound.cert_der().to_vec());
    rustls::client::danger::ServerCertVerifier::verify_server_cert(
        &manager,
        &der,
        &[],
        &server_name,
        &[],
        rustls::pki_types::UnixTime::now(),
    )
    .unwrap();
}

#[test]
fn verify_peer_identity_binding_rejects_mismatches_expired_and_legacy_only() {
    let alice = signature::KeyPair::random();
    let bob = signature::KeyPair::random();
    let alice_id = Id::from(alice.public_key());
    let bob_id = Id::from(bob.public_key());

    let bound = ChannelCertificate::generate_with_identity(alice.private_key()).unwrap();
    assert_eq!(
        ChannelCertificate::verify_peer_identity_binding(bound.cert_der(), &bob_id)
            .unwrap_err()
            .code(),
        ErrorCode::AuthFailed
    );

    let unbound = ChannelCertificate::generate().unwrap();
    assert_eq!(
        ChannelCertificate::verify_peer_identity_binding(unbound.cert_der(), &alice_id)
            .unwrap_err()
            .code(),
        ErrorCode::AuthFailed
    );

    assert_eq!(
        ChannelCertificate::verify_peer_identity_binding(&[], &alice_id)
            .unwrap_err()
            .code(),
        ErrorCode::AuthFailed
    );

    // Expired certificate rejected.
    let expired_der = custom_ecdsa_cert_der(-7200, -3600, &[]);
    assert_eq!(
        ChannelCertificate::verify_peer_identity_binding(&expired_der, &alice_id)
            .unwrap_err()
            .code(),
        ErrorCode::AuthFailed
    );

    // Legacy-only binding rejected.
    let legacy_only =
        custom_ecdsa_cert_with_bindings(|spki| vec![format_legacy_binding(&alice, spki)]);
    assert_eq!(
        ChannelCertificate::verify_peer_identity_binding(&legacy_only, &alice_id)
            .unwrap_err()
            .code(),
        ErrorCode::AuthFailed
    );

    // Malformed certbind alongside legacy binding rejected.
    let malformed = custom_ecdsa_cert_with_bindings(|spki| {
        vec![
            format_legacy_binding(&alice, spki),
            "boson:certbind:1:not-enough-fields".to_owned(),
        ]
    });
    assert_eq!(
        ChannelCertificate::verify_peer_identity_binding(&malformed, &alice_id)
            .unwrap_err()
            .code(),
        ErrorCode::AuthFailed
    );

    // Valid certbind alongside legacy binding accepted in either order.
    let current_first = custom_ecdsa_cert_with_bindings(|spki| {
        vec![
            format_current_binding(&alice, spki),
            format_legacy_binding(&alice, spki),
        ]
    });
    let legacy_first = custom_ecdsa_cert_with_bindings(|spki| {
        vec![
            format_legacy_binding(&alice, spki),
            format_current_binding(&alice, spki),
        ]
    });
    ChannelCertificate::verify_peer_identity_binding(&current_first, &alice_id).unwrap();
    ChannelCertificate::verify_peer_identity_binding(&legacy_first, &alice_id).unwrap();
}

// ---- SignalCandidate, SignalMessage & SignalCodec tests ----

#[test]
fn offer_answer_candidates_and_close_round_trip() {
    let session_id = "sess-0123456789ab";
    let fp = fill_fp(7);

    let cands = vec![
        SignalCandidate::new(
            1,
            IceCandidateType::Host,
            IceTransport::Udp,
            2_130_706_431,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 42)), 51234),
        )
        .unwrap(),
        SignalCandidate::new(
            1,
            IceCandidateType::ServerReflexive,
            IceTransport::Udp,
            1_694_498_815,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 99)), 60001),
        )
        .unwrap(),
        SignalCandidate::new(
            1,
            IceCandidateType::Relayed,
            IceTransport::Udp,
            16_777_215,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)), 49152),
        )
        .unwrap(),
        SignalCandidate::new(
            1,
            IceCandidateType::Host,
            IceTransport::Udp,
            2_130_706_175,
            SocketAddr::new(
                IpAddr::V6("2001:db8::42".parse::<Ipv6Addr>().unwrap()),
                51235,
            ),
        )
        .unwrap(),
    ];

    assert_eq!(cands[0].pack().len(), 13);
    assert_eq!(cands[3].pack().len(), 25);

    let offer = SignalMessage::builder(SignalType::Offer, session_id)
        .ice_credentials("ufrag1234", "password1234567890123456")
        .cert_fingerprint(fp)
        .candidates(cands)
        .end_of_candidates(true)
        .alpn(DEFAULT_ALPN)
        .tie_breaker(0x0102_0304_0506_0708)
        .build()
        .unwrap();

    let encoded = SignalCodec::encode(&offer).unwrap();
    assert!(
        encoded.len() < 300,
        "Compact CBOR OFFER with 4 candidates should be < 300B, got {}",
        encoded.len()
    );
    assert_eq!(SignalCodec::decode(&encoded).unwrap(), offer);

    let answer = SignalMessage::builder(SignalType::Answer, session_id)
        .ice_credentials("ansUfrag", "ansPassword01234567890123")
        .cert_fingerprint(fill_fp(22))
        .build()
        .unwrap();
    assert_eq!(answer.alpn(), Some(DEFAULT_ALPN));
    assert_eq!(
        SignalCodec::decode(&SignalCodec::encode(&answer).unwrap()).unwrap(),
        answer
    );

    let trickle = SignalMessage::builder(SignalType::Candidates, session_id)
        .add_candidate(
            SignalCandidate::new(
                1,
                IceCandidateType::PeerReflexive,
                IceTransport::Tcp,
                1_853_824_767,
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)), 443),
            )
            .unwrap(),
        )
        .end_of_candidates(false)
        .build()
        .unwrap();
    assert_eq!(
        SignalCodec::decode(&SignalCodec::encode(&trickle).unwrap()).unwrap(),
        trickle
    );

    let close = SignalMessage::builder(SignalType::Close, session_id)
        .reason_code(42)
        .build()
        .unwrap();
    assert_eq!(
        SignalCodec::decode(&SignalCodec::encode(&close).unwrap()).unwrap(),
        close
    );
}

#[test]
fn signal_candidate_bridges_rice_proto_and_rejects_invalid_inputs() {
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)), 41234);
    let sc = SignalCandidate::new(
        1,
        IceCandidateType::ServerReflexive,
        IceTransport::Udp,
        1_694_498_815,
        addr,
    )
    .unwrap();
    let foundation = sc.foundation();
    assert_eq!(foundation.len(), 13);
    assert!(foundation.starts_with('c'));

    let rice = sc.to_rice();
    assert_eq!(rice.foundation, foundation);
    assert_eq!(SignalCandidate::from_rice(&rice).unwrap(), sc);

    // Reject port 0 and component 0.
    assert_eq!(
        SignalCandidate::new(
            1,
            IceCandidateType::Host,
            IceTransport::Udp,
            100,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 5)), 0),
        )
        .unwrap_err()
        .code(),
        ErrorCode::InvalidInput
    );
    assert_eq!(
        SignalCandidate::new(0, IceCandidateType::Host, IceTransport::Udp, 100, addr)
            .unwrap_err()
            .code(),
        ErrorCode::InvalidInput
    );

    let mut packed = sc.pack();
    let len = packed.len();
    packed[len - 2] = 0;
    packed[len - 1] = 0;
    assert_eq!(
        SignalCandidate::unpack(&packed).unwrap_err().code(),
        ErrorCode::SignalingError
    );

    // Bad upper flag bits and invalid transport code.
    let mut bad_flags = sc.pack();
    bad_flags[0] = 0x10;
    assert_eq!(
        SignalCandidate::unpack(&bad_flags).unwrap_err().code(),
        ErrorCode::SignalingError
    );
    let mut bad_transport = sc.pack();
    bad_transport[0] = 0x02;
    assert_eq!(
        SignalCandidate::unpack(&bad_transport).unwrap_err().code(),
        ErrorCode::SignalingError
    );
}

#[test]
fn raw_cbor_tie_breaker_app_data_unknown_keys_and_limits() {
    let session_id = "0123456789abcdef";
    let fp = fill_fp(32);
    let ufrag = b"ufrag1234";
    let pwd = b"password1234567890123456";

    // Full unsigned 64-bit tie_breaker = u64::MAX decodes cleanly (exact Java raw CBOR vector).
    let mut raw_max_u64 = Vec::new();
    raw_max_u64.push(0xA7); // map(7)
    raw_max_u64.extend_from_slice(&[0x00, 0x01]); // 0: 1
    raw_max_u64.extend_from_slice(&[0x01, 0x01]); // 1: OFFER
    raw_max_u64.push(0x02);
    raw_max_u64.push(0x60 + session_id.len() as u8);
    raw_max_u64.extend_from_slice(session_id.as_bytes());
    raw_max_u64.push(0x03);
    raw_max_u64.push(0x60 + ufrag.len() as u8);
    raw_max_u64.extend_from_slice(ufrag);
    raw_max_u64.extend_from_slice(&[0x04, 0x78, pwd.len() as u8]);
    raw_max_u64.extend_from_slice(pwd);
    raw_max_u64.extend_from_slice(&[0x05, 0x58, fp.len() as u8]);
    raw_max_u64.extend_from_slice(&fp);
    raw_max_u64.extend_from_slice(&[0x09, 0x1B, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]);

    let decoded = SignalCodec::decode(&raw_max_u64).unwrap();
    assert_eq!(decoded.tie_breaker(), u64::MAX);
    assert_eq!(decoded.alpn(), Some(DEFAULT_ALPN));

    // Negative CBOR Major Type 1 tie_breaker (-1 = 0x20) rejected.
    let mut raw_neg = raw_max_u64[..raw_max_u64.len() - 9].to_vec();
    raw_neg.push(0x20);
    assert_eq!(
        SignalCodec::decode(&raw_neg).unwrap_err().code(),
        ErrorCode::SignalingError
    );

    // Trailing bytes rejected.
    let mut with_trailing = raw_max_u64.clone();
    with_trailing.push(0x00);
    assert_eq!(
        SignalCodec::decode(&with_trailing).unwrap_err().code(),
        ErrorCode::SignalingError
    );

    // Malformed CBOR rejected.
    assert_eq!(
        SignalCodec::decode(&[0xFF, 0x01, 0x02]).unwrap_err().code(),
        ErrorCode::SignalingError
    );
    assert_eq!(
        SignalCodec::decode(&[]).unwrap_err().code(),
        ErrorCode::SignalingError
    );

    // Unknown integer and non-integer keys skipped forward-compatibly.
    let mut map_with_unknowns = Vec::new();
    let cbor_map = CborValue::Map(vec![
        (
            CborValue::Integer(0.into()),
            CborValue::Integer(PROTOCOL_VERSION.into()),
        ),
        (CborValue::Integer(1.into()), CborValue::Integer(4.into())),
        (
            CborValue::Integer(2.into()),
            CborValue::Text(session_id.to_owned()),
        ),
        (
            CborValue::Integer(99.into()),
            CborValue::Array(vec![CborValue::Bool(true)]),
        ),
        (
            CborValue::Text("future".to_owned()),
            CborValue::Text("ignored".to_owned()),
        ),
    ]);
    ciborium::into_writer(&cbor_map, &mut map_with_unknowns).unwrap();
    let decoded_close = SignalCodec::decode(&map_with_unknowns).unwrap();
    assert_eq!(decoded_close.signal_type(), SignalType::Close);
    assert_eq!(decoded_close.session_id(), session_id);

    // > MAX_CANDIDATES rejected on decode.
    let cand = SignalCandidate::new(
        1,
        IceCandidateType::Host,
        IceTransport::Udp,
        100,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 5000),
    )
    .unwrap();
    let too_many = SignalMessage::builder(SignalType::Candidates, session_id)
        .candidates(std::iter::repeat_n(cand, MAX_CANDIDATES + 1))
        .build()
        .unwrap();
    let too_many_cbor = SignalCodec::encode(&too_many).unwrap();
    assert_eq!(
        SignalCodec::decode(&too_many_cbor).unwrap_err().code(),
        ErrorCode::SignalingError
    );
}

#[test]
fn app_data_created_at_alpn_and_to_builder_invariants() {
    let session_id = "sess-appdata-001";
    let fp = fill_fp(51);
    let max_app = fill_bytes(MAX_APP_DATA_BYTES, 73);

    let offer = SignalMessage::builder(SignalType::Offer, session_id)
        .ice_credentials("ufragApp", "passwordApp1234567890123")
        .cert_fingerprint(fp)
        .alpn("boson-tunnel/1")
        .tie_breaker(777)
        .created_at(1_760_000_555)
        .app_data(&max_app)
        .build()
        .unwrap();
    let decoded = SignalCodec::decode(&SignalCodec::encode(&offer).unwrap()).unwrap();
    assert_eq!(decoded, offer);
    assert_eq!(decoded.app_data(), Some(max_app.as_slice()));

    // Empty app_data normalizes to None with zero wire overhead.
    let empty_app = SignalMessage::builder(SignalType::Offer, session_id)
        .ice_credentials("ufragApp", "passwordApp1234567890123")
        .cert_fingerprint(fp)
        .app_data([])
        .build()
        .unwrap();
    let none_app = SignalMessage::builder(SignalType::Offer, session_id)
        .ice_credentials("ufragApp", "passwordApp1234567890123")
        .cert_fingerprint(fp)
        .build()
        .unwrap();
    assert_eq!(empty_app.app_data(), None);
    assert_eq!(empty_app, none_app);
    assert_eq!(
        SignalCodec::encode(&empty_app).unwrap().len(),
        SignalCodec::encode(&none_app).unwrap().len()
    );

    // Oversized app_data, app_data on CANDIDATES/CLOSE, bad session_id lengths rejected.
    assert_eq!(
        SignalMessage::builder(SignalType::Offer, session_id)
            .ice_credentials("ufragApp", "passwordApp1234567890123")
            .cert_fingerprint(fp)
            .app_data(vec![0u8; MAX_APP_DATA_BYTES + 1])
            .build()
            .unwrap_err()
            .code(),
        ErrorCode::InvalidInput
    );
    assert_eq!(
        SignalMessage::builder(SignalType::Candidates, session_id)
            .app_data([1, 2, 3])
            .build()
            .unwrap_err()
            .code(),
        ErrorCode::InvalidInput
    );
    assert_eq!(
        SignalMessage::builder(SignalType::Close, session_id)
            .app_data([1, 2, 3])
            .build()
            .unwrap_err()
            .code(),
        ErrorCode::InvalidInput
    );
    assert_eq!(
        SignalMessage::builder(SignalType::Close, "short7")
            .build()
            .unwrap_err()
            .code(),
        ErrorCode::InvalidInput
    );
    assert_eq!(
        SignalMessage::builder(SignalType::Close, "a".repeat(MAX_SESSION_ID_LEN + 1))
            .build()
            .unwrap_err()
            .code(),
        ErrorCode::InvalidInput
    );

    // to_builder + clear_candidates preserves all fields.
    let c1 = SignalCandidate::new(
        1,
        IceCandidateType::Host,
        IceTransport::Udp,
        2_130_706_431,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)), 5000),
    )
    .unwrap();
    let c2 = SignalCandidate::new(
        1,
        IceCandidateType::ServerReflexive,
        IceTransport::Udp,
        1_694_498_815,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)), 6000),
    )
    .unwrap();
    let with_c1 = offer
        .to_builder()
        .add_candidate(c1.clone())
        .build()
        .unwrap();
    let replaced = with_c1
        .to_builder()
        .clear_candidates()
        .add_candidate(c2.clone())
        .build()
        .unwrap();
    assert_eq!(with_c1.candidates(), &[c1]);
    assert_eq!(replaced.candidates(), &[c2]);
    assert_eq!(replaced.alpn(), with_c1.alpn());
    assert_eq!(replaced.tie_breaker(), with_c1.tie_breaker());
    assert_eq!(replaced.created_at(), with_c1.created_at());
    assert_eq!(replaced.app_data(), with_c1.app_data());
}

#[test]
fn value_decrypt_data_with_dyn_identity_matches_crypto_identity() {
    let sender_kp = signature::KeyPair::random();
    let recipient = CryptoIdentity::random();
    let payload = b"hello-boson-datachannel-signal";
    let value: Value = EncryptedBuilder::new(payload, recipient.id())
        .with_keypair(&sender_kp)
        .with_sequence_number(1)
        .build()
        .unwrap();

    let recipient_dyn: &dyn Identity = &recipient;
    let decrypted = value.decrypt_data_with_identity(recipient_dyn).unwrap();
    assert_eq!(decrypted, payload);
    assert_eq!(value.decrypt_data(&recipient).unwrap(), payload);
}
