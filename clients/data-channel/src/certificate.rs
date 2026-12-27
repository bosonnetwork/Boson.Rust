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

//! Ephemeral ECDSA P-256 TLS certificates, SHA-256 fingerprint pinning, and
//! Boson Ed25519 identity binding verification for DataChannel mutual TLS 1.3.

use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use boring::asn1::Asn1Time;
use boring::bn::BigNum;
use boring::ec::{EcGroup, EcKey};
use boring::hash::MessageDigest;
use boring::nid::Nid;
use boring::pkey::{PKey, Private};
use boring::ssl::{
    SslAlert, SslContextBuilder, SslMethod, SslOptions, SslVerifyError, SslVerifyMode,
};
use boring::x509::extension::{
    BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectAlternativeName, SubjectKeyIdentifier,
};
use boring::x509::{X509, X509Builder, X509Extension, X509NameBuilder};
use boson_api::{Id, signature};
use boson_http::tls::{
    CERT_BINDING_LABEL, IdentityBinding, cert_binding_message, parse_identity_binding,
};
use rand::Rng;
use sha2::{Digest, Sha256};
use x509_parser::certificate::X509Certificate;
use x509_parser::extensions::{GeneralName, ParsedExtension};
use x509_parser::prelude::FromDer;

use crate::error::{ChannelError, ErrorCode, Result};

const DEFAULT_IP_SAN: &str = "127.0.0.1";
const DEFAULT_HOST_SAN: &str = "boson-datachannel.local";
const VALIDITY_BACKDATE_SECS: i64 = 10 * 60;
const VALIDITY_FORWARD_SECS: i64 = 3650 * 24 * 60 * 60;

/// Ephemeral self-signed ECDSA P-256 TLS certificate and private key for
/// DataChannel mutual TLS 1.3 handshakes.
#[derive(Clone)]
pub struct ChannelCertificate {
    cert: X509,
    private_key: PKey<Private>,
    cert_pem: String,
    private_key_pem: String,
    cert_der: Vec<u8>,
    sha256_fingerprint: [u8; 32],
}

impl fmt::Debug for ChannelCertificate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChannelCertificate")
            .field("cert_der_len", &self.cert_der.len())
            .field("sha256_fingerprint", &hex::encode(self.sha256_fingerprint))
            .finish_non_exhaustive()
    }
}

impl ChannelCertificate {
    /// Generates a fresh ephemeral self-signed ECDSA P-256 certificate without a
    /// Boson Ed25519 identity binding.
    pub fn generate() -> Result<Self> {
        Self::generate_inner(None)
    }

    /// Generates a fresh ephemeral self-signed ECDSA P-256 certificate carrying a
    /// `boson:certbind:1` Ed25519 identity binding signed by `identity_key`.
    pub fn generate_with_identity(identity_key: &signature::PrivateKey) -> Result<Self> {
        Self::generate_inner(Some(identity_key))
    }

    fn generate_inner(identity_key: Option<&signature::PrivateKey>) -> Result<Self> {
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).map_err(|e| {
            ChannelError::with_source(
                ErrorCode::AuthFailed,
                "Failed to initialize P-256 EC group",
                e,
            )
        })?;
        let ec_key = EcKey::generate(&group).map_err(|e| {
            ChannelError::with_source(
                ErrorCode::AuthFailed,
                "Failed to generate ephemeral P-256 key pair",
                e,
            )
        })?;
        let pkey = PKey::from_ec_key(ec_key).map_err(|e| {
            ChannelError::with_source(ErrorCode::AuthFailed, "Failed to wrap EC private key", e)
        })?;

        let mut name_builder = X509NameBuilder::new().map_err(|e| {
            ChannelError::with_source(ErrorCode::AuthFailed, "Failed to create X.509 name", e)
        })?;
        name_builder
            .append_entry_by_text("CN", DEFAULT_HOST_SAN)
            .map_err(|e| {
                ChannelError::with_source(ErrorCode::AuthFailed, "Failed to set certificate CN", e)
            })?;
        let name = name_builder.build();

        let mut serial_bytes = [0u8; 16];
        rand::rng().fill_bytes(&mut serial_bytes);
        serial_bytes[0] &= 0x7F; // keep serial positive
        if serial_bytes.iter().all(|&b| b == 0) {
            serial_bytes[15] = 1;
        }
        let serial = BigNum::from_slice(&serial_bytes)
            .and_then(|bn| bn.to_asn1_integer())
            .map_err(|e| {
                ChannelError::with_source(
                    ErrorCode::AuthFailed,
                    "Failed to build certificate serial number",
                    e,
                )
            })?;

        let now_secs = unix_now_secs()?;
        let not_before = Asn1Time::from_unix(now_secs.saturating_sub(VALIDITY_BACKDATE_SECS))
            .map_err(|e| {
                ChannelError::with_source(
                    ErrorCode::AuthFailed,
                    "Failed to construct certificate notBefore",
                    e,
                )
            })?;
        let not_after = Asn1Time::from_unix(now_secs.saturating_add(VALIDITY_FORWARD_SECS))
            .map_err(|e| {
                ChannelError::with_source(
                    ErrorCode::AuthFailed,
                    "Failed to construct certificate notAfter",
                    e,
                )
            })?;

        let mut builder = X509Builder::new().map_err(|e| {
            ChannelError::with_source(ErrorCode::AuthFailed, "Failed to create X.509 builder", e)
        })?;
        builder.set_version(2).map_err(auth_err)?;
        builder.set_serial_number(&serial).map_err(auth_err)?;
        builder.set_subject_name(&name).map_err(auth_err)?;
        builder.set_issuer_name(&name).map_err(auth_err)?;
        builder.set_pubkey(&pkey).map_err(auth_err)?;
        builder.set_not_before(&not_before).map_err(auth_err)?;
        builder.set_not_after(&not_after).map_err(auth_err)?;

        let basic_constraints = BasicConstraints::new()
            .critical()
            .build()
            .map_err(auth_err)?;
        builder
            .append_extension(&basic_constraints)
            .map_err(auth_err)?;

        let key_usage = KeyUsage::new()
            .critical()
            .digital_signature()
            .build()
            .map_err(auth_err)?;
        builder.append_extension(&key_usage).map_err(auth_err)?;

        let ext_key_usage = ExtendedKeyUsage::new()
            .server_auth()
            .client_auth()
            .build()
            .map_err(auth_err)?;
        builder.append_extension(&ext_key_usage).map_err(auth_err)?;

        let ski = SubjectKeyIdentifier::new()
            .build(&builder.x509v3_context(None, None))
            .map_err(auth_err)?;
        builder.append_extension(&ski).map_err(auth_err)?;

        let san = SubjectAlternativeName::new()
            .dns(DEFAULT_HOST_SAN)
            .ip(DEFAULT_IP_SAN)
            .build(&builder.x509v3_context(None, None))
            .map_err(auth_err)?;
        builder.append_extension(&san).map_err(auth_err)?;

        if let Some(id_key) = identity_key {
            let spki = pkey.public_key_to_der().map_err(auth_err)?;
            let sig = id_key.sign(&cert_binding_message(&spki)).map_err(|e| {
                ChannelError::with_source(
                    ErrorCode::AuthFailed,
                    "Failed to sign Boson certificate identity binding",
                    e,
                )
            })?;
            let id_pub = signature::KeyPair::from(id_key.clone())
                .public_key()
                .to_base58();
            let binding_uri = format!(
                "{CERT_BINDING_LABEL}:{id_pub}:{}",
                URL_SAFE_NO_PAD.encode(sig)
            );
            let ian_value = format!("URI:{binding_uri}");
            let ctx = builder.x509v3_context(None, None);
            let ian = X509Extension::new_nid(None, Some(&ctx), Nid::ISSUER_ALT_NAME, &ian_value)
                .map_err(auth_err)?;
            builder.append_extension(&ian).map_err(auth_err)?;
        }

        builder
            .sign(&pkey, MessageDigest::sha256())
            .map_err(auth_err)?;
        let cert = builder.build();
        Self::from_parts(cert, pkey)
    }

    /// Parses an existing PEM-encoded certificate and private key, verifying that
    /// they match and computing the 32-byte SHA-256 DER fingerprint.
    pub fn from_pem(cert_pem: &str, private_key_pem: &str) -> Result<Self> {
        let cert = X509::from_pem(cert_pem.as_bytes()).map_err(|e| {
            ChannelError::with_source(
                ErrorCode::AuthFailed,
                "Failed to parse X.509 certificate PEM",
                e,
            )
        })?;
        let private_key = PKey::private_key_from_pem(private_key_pem.as_bytes()).map_err(|e| {
            ChannelError::with_source(ErrorCode::AuthFailed, "Failed to parse private key PEM", e)
        })?;
        let pub_key = cert.public_key().map_err(auth_err)?;
        if !pub_key.public_eq(&private_key) {
            return Err(ChannelError::auth(
                "Certificate public key does not match private key",
            ));
        }

        let cert_der = cert.to_der().map_err(auth_err)?;
        let sha256_fingerprint = Self::sha256(&cert_der);
        Ok(Self {
            cert,
            private_key,
            cert_pem: cert_pem.to_owned(),
            private_key_pem: private_key_pem.to_owned(),
            cert_der,
            sha256_fingerprint,
        })
    }

    fn from_parts(cert: X509, private_key: PKey<Private>) -> Result<Self> {
        let cert_der = cert.to_der().map_err(auth_err)?;
        let cert_pem = String::from_utf8(cert.to_pem().map_err(auth_err)?).map_err(|e| {
            ChannelError::with_source(ErrorCode::AuthFailed, "Non-UTF-8 certificate PEM", e)
        })?;
        let private_key_pem = String::from_utf8(
            private_key.private_key_to_pem_pkcs8().map_err(auth_err)?,
        )
        .map_err(|e| ChannelError::with_source(ErrorCode::AuthFailed, "Non-UTF-8 key PEM", e))?;
        let sha256_fingerprint = Self::sha256(&cert_der);
        Ok(Self {
            cert,
            private_key,
            cert_pem,
            private_key_pem,
            cert_der,
            sha256_fingerprint,
        })
    }

    /// Returns the PEM-encoded X.509 certificate.
    pub fn cert_pem(&self) -> &str {
        &self.cert_pem
    }

    /// Returns the PEM-encoded PKCS#8 private key.
    pub fn private_key_pem(&self) -> &str {
        &self.private_key_pem
    }

    /// Returns the DER-encoded leaf X.509 certificate bytes.
    pub fn cert_der(&self) -> &[u8] {
        &self.cert_der
    }

    /// Returns the 32-byte SHA-256 digest of the DER-encoded leaf certificate.
    pub const fn sha256_fingerprint(&self) -> [u8; 32] {
        self.sha256_fingerprint
    }

    /// Computes the 32-byte SHA-256 digest of a DER-encoded X.509 certificate.
    pub fn sha256(cert_der: &[u8]) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(cert_der);
        hasher.finalize().into()
    }

    /// Verifies that `peer_cert_der` is currently valid and carries a cryptographically valid
    /// `boson:certbind:1` Ed25519 identity binding endorsing its SubjectPublicKeyInfo for
    /// `expected_peer_id`.
    pub fn verify_peer_identity_binding(peer_cert_der: &[u8], expected_peer_id: &Id) -> Result<()> {
        if peer_cert_der.is_empty() {
            return Err(ChannelError::auth("Peer did not present a TLS certificate"));
        }

        let (_, cert) = X509Certificate::from_der(peer_cert_der).map_err(|e| {
            ChannelError::auth(format!("Failed to parse peer X.509 certificate: {e}"))
        })?;

        let now = unix_now_secs()?;
        let validity = cert.validity();
        if now < validity.not_before.timestamp() || now > validity.not_after.timestamp() {
            return Err(ChannelError::auth(
                "Peer certificate is not currently valid",
            ));
        }

        let binding = extract_identity_binding(&cert)?.ok_or_else(|| {
            ChannelError::auth("Peer certificate does not carry a Boson Ed25519 identity binding")
        })?;

        if binding.public_key.as_slice() != expected_peer_id.as_bytes() {
            return Err(ChannelError::auth(format!(
                "Peer certificate identity binding does not match expected peer ID {expected_peer_id}"
            )));
        }

        let spki = cert.public_key().raw;
        if spki.is_empty() {
            return Err(ChannelError::auth(
                "Peer certificate has no encoded SubjectPublicKeyInfo",
            ));
        }

        let message = binding.signed_message(spki);
        let pub_key =
            signature::PublicKey::try_from(binding.public_key.as_slice()).map_err(|e| {
                ChannelError::with_source(
                    ErrorCode::AuthFailed,
                    "Invalid peer certificate identity binding public key",
                    e,
                )
            })?;
        if !pub_key.verify(&message, &binding.signature) {
            return Err(ChannelError::auth(
                "Peer certificate identity binding signature verification failed",
            ));
        }
        Ok(())
    }

    /// Builds a `quiche::Config` configured for mutual TLS 1.3 pinned to
    /// `expected_peer_fingerprint` (`VERIFY_FINGERPRINT` mode).
    pub(crate) fn build_quiche_tls_config(
        &self,
        expected_peer_fingerprint: [u8; 32],
    ) -> Result<quiche::Config> {
        let mut builder = SslContextBuilder::new(SslMethod::tls()).map_err(auth_err)?;
        builder.set_certificate(&self.cert).map_err(auth_err)?;
        builder
            .set_private_key(&self.private_key)
            .map_err(auth_err)?;
        builder.check_private_key().map_err(auth_err)?;

        // Disable TLS session tickets so resumption cannot bypass the pinned fingerprint callback.
        builder.set_options(SslOptions::NO_TICKET);

        let mode = SslVerifyMode::PEER | SslVerifyMode::FAIL_IF_NO_PEER_CERT;
        builder.set_custom_verify_callback(mode, move |ssl| {
            let peer = ssl
                .peer_certificate()
                .ok_or(SslVerifyError::Invalid(SslAlert::BAD_CERTIFICATE))?;
            let digest = peer
                .digest(MessageDigest::sha256())
                .map_err(|_| SslVerifyError::Invalid(SslAlert::INTERNAL_ERROR))?;
            let actual = digest.as_ref();
            if actual.len() != 32 {
                return Err(SslVerifyError::Invalid(SslAlert::INTERNAL_ERROR));
            }
            let mut diff: u8 = 0;
            for (a, b) in actual.iter().zip(expected_peer_fingerprint.iter()) {
                diff |= a ^ b;
            }
            if diff == 0 {
                Ok(())
            } else {
                Err(SslVerifyError::Invalid(SslAlert::BAD_CERTIFICATE))
            }
        });

        // Bind session ID context to this peer-verification policy (mirrors BosonQuiche).
        let sid_ctx = policy_session_id_context(&expected_peer_fingerprint);
        builder.set_session_id_context(&sid_ctx).map_err(auth_err)?;

        quiche::Config::with_boring_ssl_ctx_builder(quiche::PROTOCOL_VERSION, builder).map_err(
            |e| {
                ChannelError::with_source(
                    ErrorCode::QuicError,
                    "Failed to build QUIC TLS configuration",
                    e,
                )
            },
        )
    }
}

fn extract_identity_binding(cert: &X509Certificate<'_>) -> Result<Option<IdentityBinding>> {
    for extension in cert.extensions() {
        let ParsedExtension::IssuerAlternativeName(names) = extension.parsed_extension() else {
            continue;
        };
        for name in &names.general_names {
            let GeneralName::URI(uri) = name else {
                continue;
            };
            let parsed = parse_identity_binding(uri).map_err(|e| {
                ChannelError::auth(format!("Malformed Boson identity binding URI: {e}"))
            })?;
            if let Some(binding) = parsed {
                return Ok(Some(binding));
            }
        }
    }
    Ok(None)
}

fn policy_session_id_context(expected_fingerprint: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"boson-quiche-sid-ctx-v1\0");
    hasher.update(2i32.to_be_bytes()); // VERIFY_MODE_FINGERPRINT
    hasher.update([1u8, 0u8]); // require_peer_cert=true, use_system_verify_paths=false
    hasher.update(0u64.to_be_bytes()); // verify_ders.len() = 0
    hasher.update([1u8]);
    hasher.update(32u64.to_be_bytes());
    hasher.update(expected_fingerprint);
    hasher.finalize().into()
}

fn unix_now_secs() -> Result<i64> {
    let duration = SystemTime::now().duration_since(UNIX_EPOCH).map_err(|e| {
        ChannelError::with_source(ErrorCode::AuthFailed, "System clock before UNIX_EPOCH", e)
    })?;
    i64::try_from(duration.as_secs())
        .map_err(|_| ChannelError::auth("System clock timestamp out of range"))
}

fn auth_err(err: impl std::error::Error + Send + Sync + 'static) -> ChannelError {
    ChannelError::with_source(
        ErrorCode::AuthFailed,
        format!("Certificate operation failed: {err}"),
        err,
    )
}
