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

//! TLS certificate verification shared by the Boson clients, as in the Java SDK's
//! `HybridTrustManager`.
//!
//! A super node may serve a certificate signed by a public CA, or a self-signed one. A CA-signed
//! chain is verified by the platform's verifier. A self-signed certificate is trusted only when it
//! proves the expected Boson identity:
//!
//! - **Identity binding**: a browser-compatible certificate (typically ECDSA P-256) whose
//!   `issuerAltName` carries `boson:certbind:1:<base58 public key>:<base64url signature>`, an Ed25519
//!   signature by the expected identity over `boson:certbind:1` followed by the certificate's
//!   SubjectPublicKeyInfo.
//! - **Ed25519 certificate** (legacy, no binding): its Common Name must be the expected id in Base58
//!   and its raw public key the expected key.
//!
//! [`client_config`] gives a protocol-neutral `rustls::ClientConfig` (no ALPN) suitable for
//! non-HTTP TLS transports such as MQTT, while [`http_client_config`] configures HTTP/2 and
//! HTTP/1.1 ALPN for HTTP clients such as reqwest.

mod tls;

pub use tls::{
    CERT_BINDING_LABEL, HybridTrustManager, IdentityBinding, cert_binding_message, client_config,
    http_client_config, parse_identity_binding,
};
