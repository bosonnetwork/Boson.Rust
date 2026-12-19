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

//! HiggsNode: a Boson light node that implements `Node` over a super node's web gateway.
//!
//! The phone runs no DHT node, so reads and writes go through the home super node's web
//! gateway (`/v1`). Requests are authenticated with a short-lived device-key CWT pinned to the
//! gateway peer id, matching the Java Higgs client and the Rust mobile clients.

#![allow(missing_docs)]

use std::{
    collections::BTreeMap,
    fmt,
    sync::atomic::{AtomicBool, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use reqwest::{header::HeaderMap, Method, StatusCode};
use serde_json::{json, Map, Value as JsonValue};
use sha2::{Digest, Sha256};
use url::Url;

use boson_api::{
    cryptobox::Nonce,
    errors::{ArgumentError, NetworkError, Result},
    signature::{self, KeyPair},
    Id,
};

const GATEWAY_TOKEN_LIFETIME_SECS: i128 = 600;
const GATEWAY_TOKEN_BACKDATE_SECS: i128 = 60;
const MAX_MUTABLE_DATA_BYTES: usize = 896;

#[derive(Debug, Clone)]
pub struct HiggsError {
    status: u16,
    code: &'static str,
    message: String,
    retry_after: Option<u64>,
}

impl HiggsError {
    fn new(status: u16, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
            retry_after: None,
        }
    }

    pub fn status(&self) -> u16 {
        self.status
    }

    pub fn code(&self) -> &'static str {
        self.code
    }

    pub fn message(&self) -> &str {
        &self.message
    }

    pub fn retry_after(&self) -> Option<u64> {
        self.retry_after
    }
}

impl fmt::Display for HiggsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for HiggsError {}

fn err(status: u16, code: &'static str, message: impl Into<String>) -> boson_api::Error {
    Box::new(HiggsError::new(status, code, message))
}

pub struct Options {
    gateway_url: String,
    gateway_peer_id: Id,
    user_id: Id,
    device_key: KeyPair,
}

impl fmt::Debug for Options {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Options")
            .field("gateway_url", &self.gateway_url)
            .field("gateway_peer_id", &self.gateway_peer_id)
            .field("user_id", &self.user_id)
            .finish()
    }
}

impl Options {
    pub fn new(
        gateway_url: impl Into<String>,
        gateway_peer_id: Id,
        user_id: Id,
        device_key: KeyPair,
    ) -> Self {
        Self {
            gateway_url: gateway_url.into(),
            gateway_peer_id,
            user_id,
            device_key,
        }
    }

    pub fn gateway_url(&self) -> &str {
        &self.gateway_url
    }

    pub fn gateway_peer_id(&self) -> &Id {
        &self.gateway_peer_id
    }

    pub fn user_id(&self) -> &Id {
        &self.user_id
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GatewayInfo {
    node_id: Option<Id>,
    peer_id: Id,
    version: Option<String>,
}

impl GatewayInfo {
    pub fn node_id(&self) -> Option<&Id> {
        self.node_id.as_ref()
    }

    pub fn peer_id(&self) -> &Id {
        &self.peer_id
    }

    pub fn version(&self) -> Option<&str> {
        self.version.as_deref()
    }
}

/// A Boson DHT value in the exact JSON shape used by the Java web gateway and Android/iOS
/// interop. The signing digest follows the Boson wire format (big-endian sequence number), which
/// is what Java nodes verify.
#[derive(Clone, Debug)]
pub struct HiggsValue {
    public_key: Option<Id>,
    recipient: Option<Id>,
    nonce: Option<Nonce>,
    signature: Option<Vec<u8>>,
    data: Vec<u8>,
    sequence_number: i32,
}

impl HiggsValue {
    pub fn signed(data: &[u8], keypair: &KeyPair, sequence_number: i32) -> Result<Self> {
        if data.is_empty() || data.len() > MAX_MUTABLE_DATA_BYTES {
            return Err(ArgumentError::new("invalid DHT value data length"));
        }
        if sequence_number < 0 {
            return Err(ArgumentError::new("invalid DHT value sequence number"));
        }
        let public_key = Id::from(keypair.public_key());
        let mut value = Self {
            public_key: Some(public_key),
            recipient: None,
            nonce: None,
            signature: None,
            data: data.to_vec(),
            sequence_number,
        };
        let digest = value.signing_digest();
        let prepared = signature::sign_into(&digest, keypair.private_key())?;
        value.signature = Some(prepared);
        Ok(value)
    }

    pub fn data(&self) -> &[u8] {
        &self.data
    }

    pub fn sequence_number(&self) -> i32 {
        self.sequence_number
    }

    pub fn public_key(&self) -> Option<&Id> {
        self.public_key.as_ref()
    }

    pub fn recipient(&self) -> Option<&Id> {
        self.recipient.as_ref()
    }

    pub fn nonce(&self) -> Option<&Nonce> {
        self.nonce.as_ref()
    }

    pub fn signature(&self) -> Option<&[u8]> {
        self.signature.as_deref()
    }

    pub fn id(&self) -> Id {
        if let Some(public_key) = self.public_key.as_ref() {
            return *public_key;
        }
        let digest = Sha256::digest(self.data.as_slice());
        Id::try_from_bytes(digest.as_slice()).expect("SHA-256 is 32 bytes")
    }

    fn signing_digest(&self) -> Vec<u8> {
        let mut sha256 = Sha256::new();
        if let Some(public_key) = self.public_key.as_ref() {
            sha256.update(public_key.as_bytes());
            if let Some(recipient) = self.recipient.as_ref() {
                sha256.update(recipient.as_bytes());
                if let Some(nonce) = self.nonce.as_ref() {
                    sha256.update(nonce.as_bytes());
                }
            }
            sha256.update(self.sequence_number.to_be_bytes());
        }
        sha256.update(self.data.as_slice());
        sha256.finalize().to_vec()
    }

    pub fn is_valid(&self) -> bool {
        if self.data.is_empty() || self.data.len() > MAX_MUTABLE_DATA_BYTES {
            return false;
        }
        let Some(public_key) = self.public_key.as_ref() else {
            if self.recipient.is_some()
                || self.nonce.is_some()
                || self.signature.is_some()
                || self.sequence_number != 0
            {
                return false;
            }
            let digest = Sha256::digest(self.data.as_slice());
            let expected = Id::try_from_bytes(digest.as_slice()).expect("SHA-256 is 32 bytes");
            return self.id() == expected;
        };
        let Some(prepared) = self.signature.as_ref() else {
            return false;
        };
        if prepared.len() != signature::Signature::BYTES || self.sequence_number < 0 {
            return false;
        }
        if self.recipient.is_some() != self.nonce.is_some() {
            return false;
        }
        if self.recipient.is_some() && self.data.len() < 16 {
            return false;
        }
        let digest = self.signing_digest();
        signature::verify(&digest, prepared, &public_key.to_signature_key()).unwrap_or(false)
    }

    pub fn to_json(&self) -> JsonValue {
        let mut object = Map::new();
        if let Some(public_key) = self.public_key.as_ref() {
            object.insert("k".to_owned(), json!(public_key.to_base58()));
            if let Some(recipient) = self.recipient.as_ref() {
                object.insert("rec".to_owned(), json!(recipient.to_base58()));
            }
            if let Some(nonce) = self.nonce.as_ref() {
                object.insert(
                    "n".to_owned(),
                    json!(URL_SAFE_NO_PAD.encode(nonce.as_bytes())),
                );
            }
            if self.sequence_number > 0 {
                object.insert("seq".to_owned(), json!(self.sequence_number));
            }
            if let Some(prepared) = self.signature.as_ref() {
                object.insert(
                    "sig".to_owned(),
                    json!(URL_SAFE_NO_PAD.encode(prepared)),
                );
            }
        }
        object.insert(
            "v".to_owned(),
            json!(URL_SAFE_NO_PAD.encode(self.data.as_slice())),
        );
        JsonValue::Object(object)
    }

    pub fn from_json(value: &JsonValue) -> Result<Self> {
        let object = value
            .as_object()
            .ok_or_else(|| ArgumentError::new("gateway value must be a JSON object"))?;
        let public_key = opt_id(object, "k")?;
        let recipient = opt_id(object, "rec")?;
        let nonce = match opt_str(object, "n")? {
            Some(text) => {
                let bytes = URL_SAFE_NO_PAD
                    .decode(text)
                    .map_err(|error| ArgumentError::new(format!("invalid value nonce: {error}")))?;
                Some(
                    Nonce::try_from(bytes.as_slice())
                        .map_err(|error| ArgumentError::new(error.to_string()))?,
                )
            }
            None => None,
        };
        let sequence_number = match object.get("seq") {
            None | Some(JsonValue::Null) => 0,
            Some(value) => value
                .as_i64()
                .and_then(|value| i32::try_from(value).ok())
                .ok_or_else(|| ArgumentError::new("gateway value sequence number is out of range"))?,
        };
        let signature = match opt_str(object, "sig")? {
            Some(text) => Some(
                URL_SAFE_NO_PAD
                    .decode(text)
                    .map_err(|error| ArgumentError::new(format!("invalid value signature: {error}")))?,
            ),
            None => None,
        };
        let data_text = opt_str(object, "v")?
            .ok_or_else(|| ArgumentError::new("gateway value is missing 'v'"))?;
        let data = URL_SAFE_NO_PAD
            .decode(data_text)
            .map_err(|error| ArgumentError::new(format!("invalid value data: {error}")))?;
        let decoded = Self {
            public_key,
            recipient,
            nonce,
            signature,
            data,
            sequence_number,
        };
        if !decoded.is_valid() {
            return Err(ArgumentError::new("gateway returned an invalid value"));
        }
        Ok(decoded)
    }
}

fn opt_str<'a>(object: &'a Map<String, JsonValue>, key: &str) -> Result<Option<&'a str>> {
    match object.get(key) {
        None | Some(JsonValue::Null) => Ok(None),
        Some(JsonValue::String(value)) => Ok(Some(value.as_str())),
        Some(_) => Err(ArgumentError::new(format!("'{key}' must be a string or null"))),
    }
}

fn opt_id(object: &Map<String, JsonValue>, key: &str) -> Result<Option<Id>> {
    match opt_str(object, key)? {
        None => Ok(None),
        Some(value) if value.trim().is_empty() => Ok(None),
        Some(value) => Ok(Some(
            Id::try_from_base58(value.trim())
                .map_err(|error| ArgumentError::new(format!("invalid '{key}': {error}")))?,
        )),
    }
}

fn gateway_base_url(raw: &str) -> Result<Url> {
    let mut url = Url::parse(raw.trim())
        .map_err(|error| ArgumentError::new(format!("invalid gateway URL: {error}")))?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(ArgumentError::new("gateway URL must use http or https"));
    }
    url.set_query(None);
    url.set_fragment(None);
    let path = format!("{}/v1", url.path().trim_end_matches('/'));
    url.set_path(&path);
    Ok(url)
}

fn gateway_url(base: &Url, path: &str, query: &[(String, String)]) -> Url {
    let mut url = base.clone();
    let base_path = base.path().trim_end_matches('/');
    url.set_path(&format!("{}/{}", base_path, path.trim_start_matches('/')));
    if !query.is_empty() {
        let mut pairs = url.query_pairs_mut();
        for (key, value) in query {
            pairs.append_pair(key, value);
        }
    }
    url
}

fn sign_cwt(
    issuer_key: &KeyPair,
    subject: &Id,
    audience: &Id,
    client_id: &Id,
) -> Result<String> {
    use serde_cbor::Value as Cbor;

    let issuer = Id::from(issuer_key.public_key());
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i128)
        .map_err(|error| ArgumentError::new(format!("system clock error: {error}")))?;
    let issued_at = now - GATEWAY_TOKEN_BACKDATE_SECS;
    let expiration = issued_at + GATEWAY_TOKEN_LIFETIME_SECS;

    let protected = serde_cbor::to_vec(&BTreeMap::from([(1, -8i64)]))
        .map_err(|error| ArgumentError::new(format!("CWT header encoding failed: {error}")))?;
    let claims = BTreeMap::from([
        (1i64, Cbor::Bytes(issuer.as_bytes().to_vec())),
        (2i64, Cbor::Bytes(subject.as_bytes().to_vec())),
        (3i64, Cbor::Bytes(audience.as_bytes().to_vec())),
        (4i64, Cbor::Integer(expiration)),
        (5i64, Cbor::Integer(issued_at)),
        (6i64, Cbor::Integer(issued_at)),
        (9i64, Cbor::Text("api:client".to_owned())),
        (12i64, Cbor::Bytes(client_id.as_bytes().to_vec())),
    ]);
    let payload = serde_cbor::to_vec(&claims)
        .map_err(|error| ArgumentError::new(format!("CWT claims encoding failed: {error}")))?;
    let signing_data = serde_cbor::to_vec(&Cbor::Array(vec![
        Cbor::Text("Signature1".to_owned()),
        Cbor::Bytes(protected.clone()),
        Cbor::Bytes(Vec::new()),
        Cbor::Bytes(payload.clone()),
    ]))
    .map_err(|error| ArgumentError::new(format!("CWT signing input failed: {error}")))?;
    let signature = issuer_key.private_key().sign_into(&signing_data)?;

    let mut token = vec![0xd2];
    token.extend(
        serde_cbor::to_vec(&Cbor::Array(vec![
            Cbor::Bytes(protected),
            Cbor::Map(BTreeMap::new()),
            Cbor::Bytes(payload),
            Cbor::Bytes(signature),
        ]))
        .map_err(|error| ArgumentError::new(format!("CWT encoding failed: {error}")))?,
    );
    Ok(URL_SAFE_NO_PAD.encode(token))
}

pub struct HiggsNode {
    base: Url,
    http: reqwest::Client,
    token: String,
    gateway_peer_id: Id,
    closed: AtomicBool,
}

impl fmt::Debug for HiggsNode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HiggsNode")
            .field("base", &self.base)
            .field("gateway_peer_id", &self.gateway_peer_id)
            .field("closed", &self.is_closed())
            .finish()
    }
}

impl HiggsNode {
    pub fn new(options: Options) -> Result<Self> {
        let base = gateway_base_url(&options.gateway_url)?;
        let device_id = Id::from(options.device_key.public_key());
        let token = sign_cwt(
            &options.device_key,
            &options.user_id,
            &options.gateway_peer_id,
            &device_id,
        )?;
        let mut builder = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none());
        if base.scheme() == "https" {
            let tls = boson_http::tls::client_config(&options.gateway_peer_id)
                .map_err(|error| NetworkError::new(format!("TLS setup failed: {error}")))?;
            builder = builder.tls_backend_preconfigured(tls);
        }
        let http = builder
            .build()
            .map_err(|error| NetworkError::new(error.to_string()))?;
        Ok(Self {
            base,
            http,
            token,
            gateway_peer_id: options.gateway_peer_id,
            closed: AtomicBool::new(false),
        })
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    pub fn close(&self) {
        self.closed.store(true, Ordering::Release);
    }

    fn check_open(&self) -> Result<()> {
        if self.is_closed() {
            Err(ArgumentError::new("Higgs node is closed"))
        } else {
            Ok(())
        }
    }

    async fn request(
        &self,
        method: Method,
        path: &str,
        query: &[(String, String)],
        body: Option<JsonValue>,
    ) -> Result<HttpResponse> {
        self.check_open()?;
        let url = gateway_url(&self.base, path, query);
        let mut request = self.http.request(method, url).bearer_auth(&self.token);
        if let Some(body) = body {
            request = request.json(&body);
        }
        let response = request
            .send()
            .await
            .map_err(|error| NetworkError::new(error.to_string()))?;
        let status = response.status();
        let headers = response.headers().clone();
        let bytes = response
            .bytes()
            .await
            .map_err(|error| NetworkError::new(error.to_string()))?
            .to_vec();
        if status.is_success() {
            Ok(HttpResponse {
                status,
                headers,
                bytes,
            })
        } else {
            Err(response_error(status, &headers, &bytes))
        }
    }

    pub async fn info(&self) -> Result<GatewayInfo> {
        let response = self.request(Method::GET, "info", &[], None).await?;
        let value: JsonValue = serde_json::from_slice(&response.bytes)
            .map_err(|error| ArgumentError::new(format!("invalid gateway info response: {error}")))?;
        let peer_id = value
            .get("peerId")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| ArgumentError::new("gateway info response is missing 'peerId'"))?
            .parse::<Id>()
            .map_err(|error| ArgumentError::new(format!("invalid gateway peer id: {error}")))?;
        if peer_id != self.gateway_peer_id {
            return Err(err(409, "conflict", "The gateway reports a different peer id"));
        }
        let node_id = value
            .get("nodeId")
            .and_then(JsonValue::as_str)
            .and_then(|text| text.parse::<Id>().ok());
        let version = value
            .get("version")
            .and_then(JsonValue::as_str)
            .map(str::to_owned);
        Ok(GatewayInfo {
            node_id,
            peer_id,
            version,
        })
    }

    pub async fn get_user_value(&self, id: &Id) -> Result<Option<HiggsValue>> {
        let path = format!("user/values/{}", id.to_base58());
        match self.request(Method::GET, &path, &[], None).await {
            Ok(response) => {
                let value: JsonValue = serde_json::from_slice(&response.bytes).map_err(|error| {
                    ArgumentError::new(format!("invalid gateway value response: {error}"))
                })?;
                Ok(Some(HiggsValue::from_json(&value)?))
            }
            Err(error) if is_not_found(&error) => Ok(None),
            Err(error) => Err(error),
        }
    }

    pub async fn find_value(&self, id: &Id) -> Result<Option<HiggsValue>> {
        let path = format!("values/{}", id.to_base58());
        let query = vec![("mode".to_owned(), "arbitrary".to_owned())];
        match self.request(Method::GET, &path, &query, None).await {
            Ok(response) => {
                let value: JsonValue = serde_json::from_slice(&response.bytes).map_err(|error| {
                    ArgumentError::new(format!("invalid gateway value response: {error}"))
                })?;
                Ok(Some(HiggsValue::from_json(&value)?))
            }
            Err(error) if is_not_found(&error) => Ok(None),
            Err(error) => Err(error),
        }
    }

    pub async fn store_value(&self, value: &HiggsValue, persistent: bool) -> Result<()> {
        let body = json!({
            "persistent": persistent,
            "value": value.to_json(),
        });
        self.request(Method::POST, "values", &[], Some(body)).await?;
        Ok(())
    }

    pub async fn remove_user_value(&self, id: &Id) -> Result<bool> {
        let path = format!("user/values/{}", id.to_base58());
        match self.request(Method::DELETE, &path, &[], None).await {
            Ok(_) => Ok(true),
            Err(error) if is_not_found(&error) => Ok(false),
            Err(error) => Err(error),
        }
    }
}

struct HttpResponse {
    #[allow(dead_code)]
    status: StatusCode,
    #[allow(dead_code)]
    headers: HeaderMap,
    bytes: Vec<u8>,
}

fn is_not_found(error: &boson_api::Error) -> bool {
    error
        .downcast_ref::<HiggsError>()
        .map(|error| error.status == 404)
        .unwrap_or(false)
}

fn response_error(status: StatusCode, headers: &HeaderMap, bytes: &[u8]) -> boson_api::Error {
    let text = String::from_utf8_lossy(bytes);
    let trimmed = text.trim();
    let message = serde_json::from_str::<JsonValue>(trimmed)
        .ok()
        .and_then(|value| {
            value
                .get("message")
                .or_else(|| value.get("error"))
                .and_then(JsonValue::as_str)
                .map(str::to_owned)
        })
        .unwrap_or_else(|| {
            if trimmed.is_empty() {
                "the gateway returned an empty error response".to_owned()
            } else {
                trimmed.to_owned()
            }
        });
    let retry_after = headers
        .get(reqwest::header::RETRY_AFTER)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<u64>().ok());
    let (code, status_code) = match status.as_u16() {
        400 => ("invalidInput", status.as_u16()),
        401 => ("unauthorized", status.as_u16()),
        403 => ("forbidden", status.as_u16()),
        404 => ("notFound", status.as_u16()),
        409 => ("conflict", status.as_u16()),
        412 => ("profileChanged", status.as_u16()),
        429 => ("rateLimited", status.as_u16()),
        503 => ("serviceUnavailable", status.as_u16()),
        _ => ("serverError", status.as_u16()),
    };
    let mut error = HiggsError::new(status_code, code, message);
    error.retry_after = retry_after;
    Box::new(error)
}
