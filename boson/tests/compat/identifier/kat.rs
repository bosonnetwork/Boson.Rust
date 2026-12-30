// Copyright (c) 2023 -      bosonnetwork.io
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

//! Cross-language Known-Answer Tests (KAT) for Boson identifier objects.
//!
//! Verifies that JSON, Java CBOR (indefinite-length maps), and Rust CBOR
//! (definite-length maps) representations of `Card`, `Credential`, `Vouch`,
//! `DIDDocument`, `VerifiableCredential`, and `VerifiablePresentation` parse
//! identically, verify deterministically against the shared UTF-8 JSON sign data,
//! and produce byte-for-byte identical canonical JSON and Ed25519 signatures.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use boson::{
    CryptoIdentity, Identity,
    did::{
        Card, Credential, Vouch,
        w3c::{DIDDocument, VerifiableCredential, VerifiablePresentation},
    },
    signature,
};
use serde::Deserialize;

const KAT_VECTORS_JSON: &str = include_str!("../vectors/identifier-kat.json");

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct KatFile {
    version: u32,
    vectors: Vec<KatVector>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct KatVector {
    name: String,
    kind: String,
    signer_seed_hex: String,
    signer_id: String,
    signed_at_millis: u64,
    sign_data_json: String,
    signature_base64_url: String,
    json: String,
    java_cbor_hex: String,
    rust_cbor_hex: String,
    compact_json: Option<String>,
}

fn load_vectors(kind: &str) -> Vec<KatVector> {
    let kat: KatFile = serde_json::from_str(KAT_VECTORS_JSON).expect("parse identifier-kat.json");
    assert_eq!(kat.version, 1, "unexpected KAT fixture version");
    let matching: Vec<KatVector> = kat.vectors.into_iter().filter(|v| v.kind == kind).collect();
    assert!(
        !matching.is_empty(),
        "no KAT vectors found for kind '{kind}'"
    );
    matching
}

fn expected_signed_at(millis: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_millis(millis)
}

fn verify_signer_and_signature(vector: &KatVector) -> Vec<u8> {
    assert!(
        !vector.java_cbor_hex.is_empty(),
        "[{}] javaCborHex must not be empty",
        vector.name
    );
    assert!(
        !vector.rust_cbor_hex.is_empty(),
        "[{}] rustCborHex must not be empty",
        vector.name
    );

    let seed = hex::decode(&vector.signer_seed_hex)
        .unwrap_or_else(|e| panic!("[{}] invalid signerSeedHex: {e}", vector.name));
    let keypair = signature::KeyPair::try_from_seed(&seed)
        .unwrap_or_else(|e| panic!("[{}] invalid seed: {e}", vector.name));
    let identity = CryptoIdentity::from(keypair);

    assert_eq!(
        identity.id().to_base58(),
        vector.signer_id,
        "[{}] derived signer Id mismatch",
        vector.name
    );

    let expected_sig = URL_SAFE_NO_PAD
        .decode(&vector.signature_base64_url)
        .unwrap_or_else(|e| panic!("[{}] invalid signatureBase64Url: {e}", vector.name));
    let computed_sig = identity
        .sign(vector.sign_data_json.as_bytes())
        .unwrap_or_else(|e| panic!("[{}] signing failed: {e}", vector.name));
    assert_eq!(
        computed_sig, expected_sig,
        "[{}] Ed25519 signature over signDataJson diverged from KAT",
        vector.name
    );
    assert!(
        signature::verify(
            vector.sign_data_json.as_bytes(),
            &expected_sig,
            &identity.id().to_signature_key()
        ),
        "[{}] Ed25519 verify over signDataJson failed",
        vector.name
    );

    expected_sig
}

fn tamper_signature_in_json(vector: &KatVector) -> String {
    let mut chars: Vec<char> = vector.signature_base64_url.chars().collect();
    let idx = chars.len() / 2;
    chars[idx] = if chars[idx] == 'A' { 'B' } else { 'A' };
    let tampered_sig: String = chars.into_iter().collect();
    assert_ne!(tampered_sig, vector.signature_base64_url);
    assert!(
        vector.json.contains(&vector.signature_base64_url),
        "[{}] expected json to contain signature",
        vector.name
    );
    vector
        .json
        .replacen(&vector.signature_base64_url, &tampered_sig, 1)
}

#[test]
fn card_kat_vectors_match_json_and_cbor() {
    for vector in load_vectors("card") {
        let expected_sig = verify_signer_and_signature(&vector);
        let from_json = Card::parse(&vector.json)
            .unwrap_or_else(|e| panic!("[{}] Card::parse(json) failed: {e}", vector.name));
        let from_java_cbor = Card::parse_bytes(&hex::decode(&vector.java_cbor_hex).unwrap())
            .unwrap_or_else(|e| {
                panic!("[{}] Card::parse_bytes(javaCbor) failed: {e}", vector.name)
            });
        let from_rust_cbor = Card::parse_bytes(&hex::decode(&vector.rust_cbor_hex).unwrap())
            .unwrap_or_else(|e| {
                panic!("[{}] Card::parse_bytes(rustCbor) failed: {e}", vector.name)
            });

        assert_eq!(
            from_json, from_java_cbor,
            "[{}] JSON vs Java CBOR mismatch",
            vector.name
        );
        assert_eq!(
            from_json, from_rust_cbor,
            "[{}] JSON vs Rust CBOR mismatch",
            vector.name
        );

        for (label, card) in [
            ("json", &from_json),
            ("javaCbor", &from_java_cbor),
            ("rustCbor", &from_rust_cbor),
        ] {
            assert!(
                card.is_genuine(),
                "[{}] ({label}) Card::is_genuine failed",
                vector.name
            );
            assert_eq!(
                card.id().to_base58(),
                vector.signer_id,
                "[{}] ({label}) id mismatch",
                vector.name
            );
            assert_eq!(
                card.signature(),
                expected_sig.as_slice(),
                "[{}] ({label}) sig mismatch",
                vector.name
            );
            assert_eq!(
                card.signed_at(),
                Some(expected_signed_at(vector.signed_at_millis)),
                "[{}] ({label}) sat mismatch",
                vector.name
            );
            assert_eq!(
                card.to_string(),
                vector.json,
                "[{}] ({label}) JSON mismatch",
                vector.name
            );
            assert_eq!(
                hex::encode(card.to_bytes().expect("encode Card CBOR")),
                vector.rust_cbor_hex,
                "[{}] ({label}) rustCborHex mismatch",
                vector.name
            );
            for cred in card.credentials() {
                assert!(
                    cred.is_genuine(),
                    "[{}] ({label}) embedded credential not genuine",
                    vector.name
                );
            }
        }

        let tampered =
            Card::parse(&tamper_signature_in_json(&vector)).expect("parse tampered Card");
        assert!(
            !tampered.is_genuine(),
            "[{}] tampered Card should fail verification",
            vector.name
        );
    }
}

#[test]
fn credential_kat_vectors_match_json_and_cbor() {
    for vector in load_vectors("credential") {
        let expected_sig = verify_signer_and_signature(&vector);
        let from_json = Credential::parse(&vector.json)
            .unwrap_or_else(|e| panic!("[{}] Credential::parse(json) failed: {e}", vector.name));
        let from_java_cbor = Credential::parse_bytes(&hex::decode(&vector.java_cbor_hex).unwrap())
            .unwrap_or_else(|e| {
                panic!(
                    "[{}] Credential::parse_bytes(javaCbor) failed: {e}",
                    vector.name
                )
            });
        let from_rust_cbor = Credential::parse_bytes(&hex::decode(&vector.rust_cbor_hex).unwrap())
            .unwrap_or_else(|e| {
                panic!(
                    "[{}] Credential::parse_bytes(rustCbor) failed: {e}",
                    vector.name
                )
            });

        assert_eq!(
            from_json, from_java_cbor,
            "[{}] JSON vs Java CBOR mismatch",
            vector.name
        );
        assert_eq!(
            from_json, from_rust_cbor,
            "[{}] JSON vs Rust CBOR mismatch",
            vector.name
        );

        for (label, cred) in [
            ("json", &from_json),
            ("javaCbor", &from_java_cbor),
            ("rustCbor", &from_rust_cbor),
        ] {
            assert!(
                cred.is_genuine(),
                "[{}] ({label}) Credential::is_genuine failed",
                vector.name
            );
            assert_eq!(
                cred.issuer().to_base58(),
                vector.signer_id,
                "[{}] ({label}) issuer mismatch",
                vector.name
            );
            assert_eq!(
                cred.signature(),
                expected_sig.as_slice(),
                "[{}] ({label}) sig mismatch",
                vector.name
            );
            assert_eq!(
                cred.signed_at(),
                Some(expected_signed_at(vector.signed_at_millis)),
                "[{}] ({label}) sat mismatch",
                vector.name
            );
            assert_eq!(
                cred.to_string(),
                vector.json,
                "[{}] ({label}) JSON mismatch",
                vector.name
            );
            assert_eq!(
                hex::encode(cred.to_bytes().expect("encode Credential CBOR")),
                vector.rust_cbor_hex,
                "[{}] ({label}) rustCborHex mismatch",
                vector.name
            );
        }

        let tampered = Credential::parse(&tamper_signature_in_json(&vector))
            .expect("parse tampered Credential");
        assert!(
            !tampered.is_genuine(),
            "[{}] tampered Credential should fail verification",
            vector.name
        );
    }
}

#[test]
fn vouch_kat_vectors_match_json_and_cbor() {
    for vector in load_vectors("vouch") {
        let expected_sig = verify_signer_and_signature(&vector);
        let from_json = Vouch::parse(&vector.json)
            .unwrap_or_else(|e| panic!("[{}] Vouch::parse(json) failed: {e}", vector.name));
        let from_java_cbor = Vouch::parse_bytes(&hex::decode(&vector.java_cbor_hex).unwrap())
            .unwrap_or_else(|e| {
                panic!("[{}] Vouch::parse_bytes(javaCbor) failed: {e}", vector.name)
            });
        let from_rust_cbor = Vouch::parse_bytes(&hex::decode(&vector.rust_cbor_hex).unwrap())
            .unwrap_or_else(|e| {
                panic!("[{}] Vouch::parse_bytes(rustCbor) failed: {e}", vector.name)
            });

        assert_eq!(
            from_json, from_java_cbor,
            "[{}] JSON vs Java CBOR mismatch",
            vector.name
        );
        assert_eq!(
            from_json, from_rust_cbor,
            "[{}] JSON vs Rust CBOR mismatch",
            vector.name
        );

        for (label, vouch) in [
            ("json", &from_json),
            ("javaCbor", &from_java_cbor),
            ("rustCbor", &from_rust_cbor),
        ] {
            assert!(
                vouch.is_genuine(),
                "[{}] ({label}) Vouch::is_genuine failed",
                vector.name
            );
            assert_eq!(
                vouch.holder().to_base58(),
                vector.signer_id,
                "[{}] ({label}) holder mismatch",
                vector.name
            );
            assert_eq!(
                vouch.signature(),
                expected_sig.as_slice(),
                "[{}] ({label}) sig mismatch",
                vector.name
            );
            assert_eq!(
                vouch.signed_at(),
                Some(expected_signed_at(vector.signed_at_millis)),
                "[{}] ({label}) sat mismatch",
                vector.name
            );
            assert_eq!(
                vouch.to_string(),
                vector.json,
                "[{}] ({label}) JSON mismatch",
                vector.name
            );
            assert_eq!(
                hex::encode(vouch.to_bytes().expect("encode Vouch CBOR")),
                vector.rust_cbor_hex,
                "[{}] ({label}) rustCborHex mismatch",
                vector.name
            );
        }

        let tampered =
            Vouch::parse(&tamper_signature_in_json(&vector)).expect("parse tampered Vouch");
        assert!(
            !tampered.is_genuine(),
            "[{}] tampered Vouch should fail verification",
            vector.name
        );
    }
}

#[test]
fn did_document_kat_vectors_match_json_and_cbor() {
    for vector in load_vectors("didDocument") {
        let expected_sig = verify_signer_and_signature(&vector);
        let from_json = DIDDocument::parse(&vector.json)
            .unwrap_or_else(|e| panic!("[{}] DIDDocument::parse(json) failed: {e}", vector.name));
        let from_java_cbor = DIDDocument::parse_bytes(&hex::decode(&vector.java_cbor_hex).unwrap())
            .unwrap_or_else(|e| {
                panic!(
                    "[{}] DIDDocument::parse_bytes(javaCbor) failed: {e}",
                    vector.name
                )
            });
        let from_rust_cbor = DIDDocument::parse_bytes(&hex::decode(&vector.rust_cbor_hex).unwrap())
            .unwrap_or_else(|e| {
                panic!(
                    "[{}] DIDDocument::parse_bytes(rustCbor) failed: {e}",
                    vector.name
                )
            });

        assert_eq!(
            from_json, from_java_cbor,
            "[{}] JSON vs Java CBOR mismatch",
            vector.name
        );
        assert_eq!(
            from_json, from_rust_cbor,
            "[{}] JSON vs Rust CBOR mismatch",
            vector.name
        );

        let compact_json = vector
            .compact_json
            .as_deref()
            .expect("didDocument vector must include compactJson");

        for (label, doc) in [
            ("json", &from_json),
            ("javaCbor", &from_java_cbor),
            ("rustCbor", &from_rust_cbor),
        ] {
            assert!(
                doc.is_genuine(),
                "[{}] ({label}) DIDDocument::is_genuine failed",
                vector.name
            );
            assert_eq!(
                doc.id().to_base58(),
                vector.signer_id,
                "[{}] ({label}) id mismatch",
                vector.name
            );
            assert_eq!(
                doc.proof().proof_value(),
                expected_sig.as_slice(),
                "[{}] ({label}) proofValue mismatch",
                vector.name
            );
            assert_eq!(
                doc.proof().created(),
                expected_signed_at(vector.signed_at_millis),
                "[{}] ({label}) created mismatch",
                vector.name
            );
            assert_eq!(
                doc.to_string(),
                vector.json,
                "[{}] ({label}) JSON mismatch",
                vector.name
            );
            assert_eq!(
                hex::encode(doc.to_bytes().expect("encode DIDDocument CBOR")),
                vector.rust_cbor_hex,
                "[{}] ({label}) rustCborHex mismatch",
                vector.name
            );

            let card = doc.to_card();
            assert!(
                card.is_genuine(),
                "[{}] ({label}) doc.to_card() not genuine",
                vector.name
            );
            assert_eq!(
                card.to_string(),
                compact_json,
                "[{}] ({label}) doc.to_card() JSON mismatch",
                vector.name
            );
        }

        let tampered = DIDDocument::parse(&tamper_signature_in_json(&vector))
            .expect("parse tampered DIDDocument");
        assert!(
            !tampered.is_genuine(),
            "[{}] tampered DIDDocument should fail verification",
            vector.name
        );
    }
}

#[test]
fn verifiable_credential_kat_vectors_match_json_and_cbor() {
    for vector in load_vectors("verifiableCredential") {
        let expected_sig = verify_signer_and_signature(&vector);
        let from_json = VerifiableCredential::parse(&vector.json).unwrap_or_else(|e| {
            panic!(
                "[{}] VerifiableCredential::parse(json) failed: {e}",
                vector.name
            )
        });
        let from_java_cbor =
            VerifiableCredential::parse_bytes(&hex::decode(&vector.java_cbor_hex).unwrap())
                .unwrap_or_else(|e| {
                    panic!(
                        "[{}] VerifiableCredential::parse_bytes(javaCbor) failed: {e}",
                        vector.name
                    )
                });
        let from_rust_cbor =
            VerifiableCredential::parse_bytes(&hex::decode(&vector.rust_cbor_hex).unwrap())
                .unwrap_or_else(|e| {
                    panic!(
                        "[{}] VerifiableCredential::parse_bytes(rustCbor) failed: {e}",
                        vector.name
                    )
                });

        assert_eq!(
            from_json, from_java_cbor,
            "[{}] JSON vs Java CBOR mismatch",
            vector.name
        );
        assert_eq!(
            from_json, from_rust_cbor,
            "[{}] JSON vs Rust CBOR mismatch",
            vector.name
        );

        let compact_json = vector
            .compact_json
            .as_deref()
            .expect("verifiableCredential vector must include compactJson");

        for (label, vc) in [
            ("json", &from_json),
            ("javaCbor", &from_java_cbor),
            ("rustCbor", &from_rust_cbor),
        ] {
            assert!(
                vc.is_genuine(),
                "[{}] ({label}) VerifiableCredential::is_genuine failed",
                vector.name
            );
            assert_eq!(
                vc.issuer().to_base58(),
                vector.signer_id,
                "[{}] ({label}) issuer mismatch",
                vector.name
            );
            assert_eq!(
                vc.proof().proof_value(),
                expected_sig.as_slice(),
                "[{}] ({label}) proofValue mismatch",
                vector.name
            );
            assert_eq!(
                vc.proof().created(),
                expected_signed_at(vector.signed_at_millis),
                "[{}] ({label}) created mismatch",
                vector.name
            );
            assert_eq!(
                vc.to_string(),
                vector.json,
                "[{}] ({label}) JSON mismatch",
                vector.name
            );
            assert_eq!(
                hex::encode(vc.to_bytes().expect("encode VerifiableCredential CBOR")),
                vector.rust_cbor_hex,
                "[{}] ({label}) rustCborHex mismatch",
                vector.name
            );

            let cred = vc.to_credential();
            assert!(
                cred.is_genuine(),
                "[{}] ({label}) vc.to_credential() not genuine",
                vector.name
            );
            assert_eq!(
                cred.to_string(),
                compact_json,
                "[{}] ({label}) vc.to_credential() JSON mismatch",
                vector.name
            );
        }

        let tampered = VerifiableCredential::parse(&tamper_signature_in_json(&vector))
            .expect("parse tampered VerifiableCredential");
        assert!(
            !tampered.is_genuine(),
            "[{}] tampered VC should fail verification",
            vector.name
        );
    }
}

#[test]
fn verifiable_presentation_kat_vectors_match_json_and_cbor() {
    for vector in load_vectors("verifiablePresentation") {
        let expected_sig = verify_signer_and_signature(&vector);
        let from_json = VerifiablePresentation::parse(&vector.json).unwrap_or_else(|e| {
            panic!(
                "[{}] VerifiablePresentation::parse(json) failed: {e}",
                vector.name
            )
        });
        let from_java_cbor =
            VerifiablePresentation::parse_bytes(&hex::decode(&vector.java_cbor_hex).unwrap())
                .unwrap_or_else(|e| {
                    panic!(
                        "[{}] VerifiablePresentation::parse_bytes(javaCbor) failed: {e}",
                        vector.name
                    )
                });
        let from_rust_cbor =
            VerifiablePresentation::parse_bytes(&hex::decode(&vector.rust_cbor_hex).unwrap())
                .unwrap_or_else(|e| {
                    panic!(
                        "[{}] VerifiablePresentation::parse_bytes(rustCbor) failed: {e}",
                        vector.name
                    )
                });

        assert_eq!(
            from_json, from_java_cbor,
            "[{}] JSON vs Java CBOR mismatch",
            vector.name
        );
        assert_eq!(
            from_json, from_rust_cbor,
            "[{}] JSON vs Rust CBOR mismatch",
            vector.name
        );

        let compact_json = vector
            .compact_json
            .as_deref()
            .expect("verifiablePresentation vector must include compactJson");

        for (label, vp) in [
            ("json", &from_json),
            ("javaCbor", &from_java_cbor),
            ("rustCbor", &from_rust_cbor),
        ] {
            assert!(
                vp.is_genuine(),
                "[{}] ({label}) VerifiablePresentation::is_genuine failed",
                vector.name
            );
            assert_eq!(
                vp.holder().to_base58(),
                vector.signer_id,
                "[{}] ({label}) holder mismatch",
                vector.name
            );
            let proof = vp.proof().expect("VP must have proof");
            assert_eq!(
                proof.proof_value(),
                expected_sig.as_slice(),
                "[{}] ({label}) proofValue mismatch",
                vector.name
            );
            assert_eq!(
                proof.created(),
                expected_signed_at(vector.signed_at_millis),
                "[{}] ({label}) created mismatch",
                vector.name
            );
            assert_eq!(
                vp.to_string(),
                vector.json,
                "[{}] ({label}) JSON mismatch",
                vector.name
            );
            assert_eq!(
                hex::encode(vp.to_bytes().expect("encode VerifiablePresentation CBOR")),
                vector.rust_cbor_hex,
                "[{}] ({label}) rustCborHex mismatch",
                vector.name
            );

            let vouch = vp.to_vouch();
            assert!(
                vouch.is_genuine(),
                "[{}] ({label}) vp.to_vouch() not genuine",
                vector.name
            );
            assert_eq!(
                vouch.to_string(),
                compact_json,
                "[{}] ({label}) vp.to_vouch() JSON mismatch",
                vector.name
            );
        }

        let tampered = VerifiablePresentation::parse(&tamper_signature_in_json(&vector))
            .expect("parse tampered VerifiablePresentation");
        assert!(
            !tampered.is_genuine(),
            "[{}] tampered VP should fail verification",
            vector.name
        );
    }
}
