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

//! Cross-language Java/Rust Known-Answer Tests (KAT) for Boson DataChannel wire formats:
//! `SignalCandidate`, `SignalCodec`, `tunnel::app_data`, `DhtSignalingChannel` directional
//! DH slot derivation and encrypted DHT values, and `ChannelCertificate` `boson:certbind:1`
//! Ed25519 identity bindings.

use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;

use boson::datachannel::tunnel::app_data::{
    decode_answer, decode_offer, encode_answer, encode_offer,
};
use boson::datachannel::{
    ChannelCertificate, DhtSignalingChannel, ErrorCode, IceCandidateType, IceTransport,
    SignalCandidate, SignalCodec, SignalType, TunnelEndpoint, TunnelMode,
};
use boson::{CryptoIdentity, EncryptedBuilder, Id, Identity, Value, cryptobox, signature};
use serde::Deserialize;
use sha2::{Digest, Sha256};

const KAT_VECTORS_JSON: &str = include_str!("../vectors/datachannel-kat.json");

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct KatFile {
    format_version: u32,
    signal_candidates: Vec<CandidateVector>,
    signal_messages: Vec<SignalMessageVector>,
    tunnel_offers: Vec<TunnelOfferVector>,
    tunnel_answers: Vec<TunnelAnswerVector>,
    dht_slot_derivation: DhtSlotVector,
    java_channel_certificate: CertVector,
    rust_channel_certificate: Option<CertVector>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CandidateVector {
    #[serde(rename = "type")]
    candidate_type: String,
    transport: String,
    component_id: u8,
    priority: u32,
    ip: String,
    port: u16,
    packed_hex: String,
    foundation: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SignalMessageVector {
    #[serde(rename = "type")]
    signal_type: String,
    session_id: String,
    alpn: Option<String>,
    tie_breaker: u64,
    created_at: u64,
    end_of_candidates: bool,
    reason_code: i32,
    app_data_hex: Option<String>,
    cbor_hex: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct TunnelOfferVector {
    mode: String,
    host: Option<String>,
    port: Option<u16>,
    cbor_hex: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct TunnelAnswerVector {
    bound_host: Option<String>,
    bound_port: Option<u16>,
    cbor_hex: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DhtSlotVector {
    alice_seed_hex: String,
    bob_seed_hex: String,
    alice_id: String,
    bob_id: String,
    alice_to_bob_slot_pub_hex: String,
    alice_to_bob_slot_id: String,
    bob_to_alice_slot_pub_hex: String,
    bob_to_alice_slot_id: String,
    value_public_key_hex: String,
    value_recipient_hex: String,
    value_nonce_hex: String,
    value_sequence_number: i32,
    value_signature_hex: String,
    value_encrypted_data_hex: String,
    expected_plaintext_cbor_hex: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CertVector {
    peer_id: String,
    fingerprint_hex: String,
    cert_der_hex: String,
}

fn load_kat() -> KatFile {
    let kat: KatFile = serde_json::from_str(KAT_VECTORS_JSON).expect("parse datachannel-kat.json");
    assert_eq!(kat.format_version, 1, "unexpected KAT format version");
    kat
}

fn parse_candidate_type(s: &str) -> IceCandidateType {
    match s {
        "HOST" => IceCandidateType::Host,
        "SERVER_REFLEXIVE" => IceCandidateType::ServerReflexive,
        "PEER_REFLEXIVE" => IceCandidateType::PeerReflexive,
        "RELAYED" => IceCandidateType::Relayed,
        other => panic!("unexpected candidate type: {other}"),
    }
}

fn parse_transport(s: &str) -> IceTransport {
    match s {
        "UDP" => IceTransport::Udp,
        "TCP" => IceTransport::Tcp,
        other => panic!("unexpected transport: {other}"),
    }
}

fn parse_signal_type(s: &str) -> SignalType {
    match s {
        "OFFER" => SignalType::Offer,
        "ANSWER" => SignalType::Answer,
        "CANDIDATES" => SignalType::Candidates,
        "CLOSE" => SignalType::Close,
        other => panic!("unexpected signal type: {other}"),
    }
}

fn parse_tunnel_mode(s: &str) -> TunnelMode {
    match s {
        "FORWARD" => TunnelMode::Forward,
        "REVERSE" => TunnelMode::Reverse,
        other => panic!("unexpected tunnel mode: {other}"),
    }
}

#[test]
fn signal_candidates_match_java_kat() {
    let kat = load_kat();
    assert!(kat.signal_candidates.len() >= 6);
    for vec in &kat.signal_candidates {
        let packed = hex::decode(&vec.packed_hex).expect("hex packed");
        let unpacked = SignalCandidate::unpack(&packed).expect("unpack Java SignalCandidate");
        assert_eq!(
            unpacked.candidate_type(),
            parse_candidate_type(&vec.candidate_type)
        );
        assert_eq!(unpacked.transport(), parse_transport(&vec.transport));
        assert_eq!(unpacked.component_id(), vec.component_id);
        assert_eq!(unpacked.priority(), vec.priority);
        let expected_ip = IpAddr::from_str(&vec.ip).expect("parse IP");
        assert_eq!(unpacked.address(), SocketAddr::new(expected_ip, vec.port));
        assert_eq!(
            unpacked.pack(),
            packed,
            "packed bytes must match Java byte-for-byte"
        );
        assert_eq!(
            unpacked.foundation(),
            vec.foundation,
            "deterministic foundation must match Java"
        );
    }
}

#[test]
fn signal_messages_match_java_kat() {
    let kat = load_kat();
    assert!(kat.signal_messages.len() >= 6);
    for vec in &kat.signal_messages {
        let cbor = hex::decode(&vec.cbor_hex).expect("hex cbor");
        let decoded = SignalCodec::decode(&cbor).expect("decode Java SignalMessage CBOR");
        assert_eq!(decoded.signal_type(), parse_signal_type(&vec.signal_type));
        assert_eq!(decoded.session_id(), vec.session_id);
        assert_eq!(decoded.alpn(), vec.alpn.as_deref());
        assert_eq!(decoded.tie_breaker(), vec.tie_breaker);
        assert_eq!(decoded.created_at(), vec.created_at);
        assert_eq!(decoded.end_of_candidates(), vec.end_of_candidates);
        assert_eq!(decoded.reason_code(), vec.reason_code);
        let expected_app = vec
            .app_data_hex
            .as_deref()
            .map(|h| hex::decode(h).expect("hex appData"));
        assert_eq!(decoded.app_data(), expected_app.as_deref());

        let reencoded = SignalCodec::encode(&decoded).expect("re-encode SignalMessage");
        assert_eq!(
            reencoded, cbor,
            "Rust CBOR encoding for session {} must match Java byte-for-byte",
            vec.session_id
        );
    }
}

#[test]
fn tunnel_app_data_matches_java_kat() {
    let kat = load_kat();
    assert!(!kat.tunnel_offers.is_empty());
    for vec in &kat.tunnel_offers {
        let cbor = hex::decode(&vec.cbor_hex).expect("hex offer cbor");
        let decoded = decode_offer(&cbor).expect("decode Java TunnelOfferAppData");
        assert_eq!(decoded.mode, parse_tunnel_mode(&vec.mode));
        let expected = match (&vec.host, vec.port) {
            (Some(host), Some(port)) => Some(TunnelEndpoint::new(host.clone(), port).unwrap()),
            (None, None) => None,
            _ => panic!("inconsistent offer endpoint vector"),
        };
        assert_eq!(decoded.requested_endpoint, expected);
        let reencoded = encode_offer(decoded.mode, decoded.requested_endpoint.as_ref())
            .expect("re-encode offer appData");
        assert_eq!(
            reencoded, cbor,
            "Rust TunnelOfferAppData CBOR must match Java byte-for-byte"
        );
    }

    assert!(!kat.tunnel_answers.is_empty());
    for vec in &kat.tunnel_answers {
        let cbor = hex::decode(&vec.cbor_hex).expect("hex answer cbor");
        let decoded = decode_answer(&cbor).expect("decode Java TunnelAnswerAppData");
        let expected = match (&vec.bound_host, vec.bound_port) {
            (Some(host), Some(port)) => Some(TunnelEndpoint::new(host.clone(), port).unwrap()),
            (None, None) => None,
            _ => panic!("inconsistent answer endpoint vector"),
        };
        assert_eq!(decoded.bound_endpoint, expected);
        let reencoded =
            encode_answer(decoded.bound_endpoint.as_ref()).expect("re-encode answer appData");
        assert_eq!(
            reencoded, cbor,
            "Rust TunnelAnswerAppData CBOR must match Java byte-for-byte"
        );
    }
}

#[test]
fn dht_slot_derivation_and_encrypted_value_match_java_kat() {
    let kat = load_kat();
    let dht = &kat.dht_slot_derivation;

    let alice_seed = hex::decode(&dht.alice_seed_hex).expect("alice seed hex");
    let bob_seed = hex::decode(&dht.bob_seed_hex).expect("bob seed hex");
    let alice = CryptoIdentity::from(
        signature::KeyPair::try_from_seed(&alice_seed).expect("alice keypair"),
    );
    let bob =
        CryptoIdentity::from(signature::KeyPair::try_from_seed(&bob_seed).expect("bob keypair"));
    assert_eq!(alice.id().to_base58(), dht.alice_id);
    assert_eq!(bob.id().to_base58(), dht.bob_id);

    let a2b_from_alice =
        DhtSignalingChannel::derive_slot_keypair(&alice, bob.id(), alice.id(), bob.id())
            .expect("derive a2b from alice");
    let a2b_from_bob =
        DhtSignalingChannel::derive_slot_keypair(&bob, alice.id(), alice.id(), bob.id())
            .expect("derive a2b from bob");
    assert_eq!(
        a2b_from_alice.public_key().as_bytes(),
        a2b_from_bob.public_key().as_bytes()
    );
    assert_eq!(
        hex::encode(a2b_from_alice.public_key().as_bytes()),
        dht.alice_to_bob_slot_pub_hex
    );
    assert_eq!(
        Id::from(a2b_from_alice.public_key()).to_base58(),
        dht.alice_to_bob_slot_id
    );

    let b2a_from_alice =
        DhtSignalingChannel::derive_slot_keypair(&alice, bob.id(), bob.id(), alice.id())
            .expect("derive b2a from alice");
    let b2a_from_bob =
        DhtSignalingChannel::derive_slot_keypair(&bob, alice.id(), bob.id(), alice.id())
            .expect("derive b2a from bob");
    assert_eq!(
        b2a_from_alice.public_key().as_bytes(),
        b2a_from_bob.public_key().as_bytes()
    );
    assert_eq!(
        hex::encode(b2a_from_alice.public_key().as_bytes()),
        dht.bob_to_alice_slot_pub_hex
    );
    assert_eq!(
        Id::from(b2a_from_alice.public_key()).to_base58(),
        dht.bob_to_alice_slot_id
    );

    // Reconstruct Java's encrypted DHT Value, verify signature, and decrypt using Bob's Identity.
    let pk = Id::try_from(hex::decode(&dht.value_public_key_hex).unwrap().as_slice()).unwrap();
    let recipient =
        Id::try_from(hex::decode(&dht.value_recipient_hex).unwrap().as_slice()).unwrap();
    let nonce =
        cryptobox::Nonce::try_from(hex::decode(&dht.value_nonce_hex).unwrap().as_slice()).unwrap();
    let sig = hex::decode(&dht.value_signature_hex).unwrap();
    let encrypted_data = hex::decode(&dht.value_encrypted_data_hex).unwrap();
    let expected_plaintext = hex::decode(&dht.expected_plaintext_cbor_hex).unwrap();

    let java_value = Value::packed(
        Some(pk),
        Some(recipient),
        Some(nonce.clone()),
        Some(sig.clone()),
        encrypted_data.clone(),
        dht.value_sequence_number,
    );
    assert!(
        java_value.is_valid(),
        "Java encrypted DHT Value must verify"
    );

    let decrypted = java_value
        .decrypt_data_with_identity(&bob)
        .expect("decrypt Java DHT Value with Bob identity");
    assert_eq!(decrypted, expected_plaintext);
    let msg = SignalCodec::decode(&decrypted).expect("decode decrypted SignalMessage");
    assert_eq!(msg.signal_type(), SignalType::Offer);
    assert_eq!(msg.session_id(), "kat-offer-tunnel");

    // Re-encrypt the same plaintext with the same slot keypair and nonce in Rust and assert
    // byte-for-byte identical ciphertext and signature.
    let rust_value = EncryptedBuilder::new(&expected_plaintext, bob.id())
        .with_keypair(&a2b_from_alice)
        .with_nonce(&nonce)
        .with_sequence_number(dht.value_sequence_number)
        .build()
        .expect("build Rust encrypted DHT Value");
    assert!(rust_value.is_valid());
    assert_eq!(rust_value.data(), encrypted_data.as_slice());
    assert_eq!(rust_value.signature(), Some(sig.as_slice()));
}

#[test]
fn channel_certificate_identity_binding_matches_java_kat() {
    let kat = load_kat();
    verify_cert_vector(&kat.java_channel_certificate, "javaChannelCertificate");
    let rust_cert = kat
        .rust_channel_certificate
        .as_ref()
        .expect("rustChannelCertificate must be present in datachannel-kat.json");
    verify_cert_vector(rust_cert, "rustChannelCertificate");
}

fn verify_cert_vector(cert: &CertVector, label: &str) {
    let der = hex::decode(&cert.cert_der_hex).expect("cert DER hex");
    let expected_fp = hex::decode(&cert.fingerprint_hex).expect("fingerprint hex");
    let peer_id = Id::from_str(&cert.peer_id).expect("peer id");

    let actual_fp = Sha256::digest(&der);
    assert_eq!(
        actual_fp.as_slice(),
        expected_fp.as_slice(),
        "{label}: SHA-256 fingerprint mismatch"
    );

    ChannelCertificate::verify_peer_identity_binding(&der, &peer_id)
        .unwrap_or_else(|e| panic!("{label}: identity binding verification failed: {e}"));

    // Wrong peer ID must be rejected with AuthFailed.
    let wrong_peer = *CryptoIdentity::new().id();
    let err = ChannelCertificate::verify_peer_identity_binding(&der, &wrong_peer)
        .expect_err("mismatched peer ID must fail");
    assert_eq!(err.code(), ErrorCode::AuthFailed);
}

/// Helper to emit a fresh `rustChannelCertificate` JSON snippet signed with the KAT Alice
/// identity so it can be embedded into both copies of `kat-vectors.json` for Java verification.
#[test]
#[ignore = "helper to generate rustChannelCertificate KAT entry"]
fn emit_rust_channel_certificate_kat() {
    let kat = load_kat();
    let alice_seed = hex::decode(&kat.dht_slot_derivation.alice_seed_hex).unwrap();
    let alice_kp = signature::KeyPair::try_from_seed(&alice_seed).unwrap();
    let alice = CryptoIdentity::from(alice_kp.clone());
    let cert = ChannelCertificate::generate_with_identity(alice_kp.private_key())
        .expect("generate rust cert");
    ChannelCertificate::verify_peer_identity_binding(cert.cert_der(), alice.id())
        .expect("self-verify rust cert");
    println!(
        "\"rustChannelCertificate\" : {{\n  \"peerId\" : \"{}\",\n  \"fingerprintHex\" : \"{}\",\n  \"certDerHex\" : \"{}\"\n}}",
        alice.id().to_base58(),
        hex::encode(cert.sha256_fingerprint()),
        hex::encode(cert.cert_der()),
    );
}
