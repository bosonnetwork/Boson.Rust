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

//! Boson TURN REST credential provider (`GET /v1/credentials`).

use std::fmt;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use boson_api::{Id, Identity};
use ciborium::Value as CborValue;
use reqwest::header::{ACCEPT, CONTENT_LENGTH, DATE};
use reqwest::{Client, Response, StatusCode};
use serde::Deserialize;
use tokio::time::{Instant, timeout};
use tracing::debug;
use url::Url;

use crate::error::{ChannelError, ErrorCode, Result};
use crate::ice::{BoxFuture, IceServer, IceServerProvider};

const CREDENTIALS_PATH: &str = "v1/credentials";
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_RESPONSE_BYTES: usize = 64 * 1024;
const MAX_ERROR_SNIPPET_CHARS: usize = 256;

const TOKEN_LIFETIME: Duration = Duration::from_secs(600);
const REFRESH_MARGIN: Duration = Duration::from_secs(60);
const BACKDATE_SECS: i64 = 60;
const MAX_CLOCK_SKEW_SECS: u64 = 30;
const COSE_SIGN1_TAG: u64 = 18;

/// [`IceServerProvider`] that fetches ephemeral STUN/TURN credentials from a Boson
/// super node's TURN REST endpoint (`GET /v1/credentials`).
///
/// Authentication uses short-lived CWT bearer tokens self-issued by `device_identity`
/// on behalf of `user_id` for audience `turn_service_peer_id`, automatically retrying
/// once on HTTP 401 clock skew using the response `Date` header. HTTPS connections pin
/// self-signed certificates to `turn_service_peer_id` via `boson_http::tls::client_config`.
/// Credentials are fetched fresh on every call and never cached across sessions.
pub struct BosonIceServerProvider {
    client: Client,
    endpoint_url: Url,
    log_endpoint: String,
    tokens: TokenSource,
    closed: AtomicBool,
}

impl fmt::Debug for BosonIceServerProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BosonIceServerProvider")
            .field("endpoint", &self.log_endpoint)
            .field("closed", &self.closed.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl BosonIceServerProvider {
    /// Starts building a [`BosonIceServerProvider`].
    pub fn builder() -> BosonIceServerProviderBuilder {
        BosonIceServerProviderBuilder::default()
    }

    /// Marks this provider closed so future [`IceServerProvider::get_ice_servers`] calls fail
    /// with [`ErrorCode::Closed`].
    pub fn close(&self) {
        self.closed.store(true, Ordering::Release);
    }

    /// Returns `true` if [`Self::close`] has been called.
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    async fn fetch_ice_servers(&self) -> Result<Vec<IceServer>> {
        if self.is_closed() {
            return Err(ChannelError::closed("BosonIceServerProvider is closed"));
        }

        let fut = async {
            let token = self.tokens.token()?;
            let response = self.send_request(&token).await?;
            if response.status() == StatusCode::UNAUTHORIZED {
                let server_date = response
                    .headers()
                    .get(DATE)
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| httpdate::parse_http_date(s).ok());
                if self.tokens.rejected(&token, server_date) {
                    drop(response);
                    if self.is_closed() {
                        return Err(ChannelError::closed("BosonIceServerProvider is closed"));
                    }
                    let fresh = self.tokens.token()?;
                    let retry_response = self.send_request(&fresh).await?;
                    return self.read_and_parse_response(retry_response).await;
                }
            }
            self.read_and_parse_response(response).await
        };

        timeout(REQUEST_TIMEOUT, fut).await.map_err(|_| {
            ChannelError::new(ErrorCode::TurnError, "TURN credential request timed out")
        })?
    }

    async fn send_request(&self, bearer_token: &str) -> Result<Response> {
        if self.is_closed() {
            return Err(ChannelError::closed("BosonIceServerProvider is closed"));
        }
        self.client
            .get(self.endpoint_url.clone())
            .bearer_auth(bearer_token)
            .header(ACCEPT, "application/json")
            .send()
            .await
            .map_err(|e| {
                ChannelError::with_source(
                    ErrorCode::TurnError,
                    format!("TURN credential request failed: {e}"),
                    e,
                )
            })
    }

    async fn read_and_parse_response(&self, mut response: Response) -> Result<Vec<IceServer>> {
        if let Some(len_header) = response.headers().get(CONTENT_LENGTH)
            && let Ok(text) = len_header.to_str()
            && let Ok(len) = text.trim().parse::<u64>()
            && len > MAX_RESPONSE_BYTES as u64
        {
            return Err(ChannelError::new(
                ErrorCode::TurnError,
                format!(
                    "TURN credential response exceeded maximum size ({MAX_RESPONSE_BYTES} bytes)"
                ),
            ));
        }

        let status = response.status();
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|e| {
            ChannelError::with_source(
                ErrorCode::TurnError,
                format!("Failed reading TURN credential response: {e}"),
                e,
            )
        })? {
            if body.len().saturating_add(chunk.len()) > MAX_RESPONSE_BYTES {
                return Err(ChannelError::new(
                    ErrorCode::TurnError,
                    format!(
                        "TURN credential response exceeded maximum size ({MAX_RESPONSE_BYTES} bytes)"
                    ),
                ));
            }
            body.extend_from_slice(&chunk);
        }

        if !status.is_success() {
            let text = String::from_utf8_lossy(&body);
            let snippet = truncate_chars(text.as_ref(), MAX_ERROR_SNIPPET_CHARS);
            let detail = if snippet.is_empty() {
                format!("TURN credential endpoint returned HTTP {}", status.as_u16())
            } else {
                format!(
                    "TURN credential endpoint returned HTTP {}: {snippet}",
                    status.as_u16()
                )
            };
            return Err(ChannelError::new(ErrorCode::TurnError, detail));
        }

        let parsed: CredentialsResponse = serde_json::from_slice(&body).map_err(|e| {
            ChannelError::with_source(
                ErrorCode::TurnError,
                format!("Malformed TURN credential response: {e}"),
                e,
            )
        })?;

        let Some(uris) = parsed.uris.filter(|u| !u.is_empty()) else {
            return Err(ChannelError::new(
                ErrorCode::TurnError,
                "TURN credential response missing 'uris' array",
            ));
        };

        let mut servers = Vec::with_capacity(uris.len());
        for item in uris {
            let Some(uri) = item.as_str() else {
                continue;
            };
            match IceServer::parse_uri(uri, parsed.username.as_deref(), parsed.password.as_deref())
            {
                Ok(server) => servers.push(server),
                Err(err) => {
                    // Skip unsupported URI schemes (e.g. turns:) while keeping UDP/TCP entries.
                    debug!(uri = %uri, error = %err.message(), "Skipping unsupported ICE server URI");
                }
            }
        }

        if servers.is_empty() {
            return Err(ChannelError::new(
                ErrorCode::TurnError,
                "TURN credential response contained no supported stun/turn URIs",
            ));
        }

        debug!(
            servers = servers.len(),
            endpoint = %self.log_endpoint,
            "Fetched ICE servers from Boson TURN service"
        );
        Ok(servers)
    }
}

impl IceServerProvider for BosonIceServerProvider {
    fn get_ice_servers(&self) -> BoxFuture<'_, Result<Vec<IceServer>>> {
        Box::pin(self.fetch_ice_servers())
    }
}

#[derive(Deserialize)]
struct CredentialsResponse {
    username: Option<String>,
    password: Option<String>,
    uris: Option<Vec<serde_json::Value>>,
}

/// Builder for [`BosonIceServerProvider`].
#[derive(Default)]
pub struct BosonIceServerProviderBuilder {
    user_id: Option<Id>,
    device_identity: Option<Arc<dyn Identity + Send + Sync>>,
    turn_service_peer_id: Option<Id>,
    turn_service_url: Option<String>,
    resolve_to_address: Option<SocketAddr>,
}

impl fmt::Debug for BosonIceServerProviderBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BosonIceServerProviderBuilder")
            .field("user_id", &self.user_id)
            .field("turn_service_peer_id", &self.turn_service_peer_id)
            .field("turn_service_url", &self.turn_service_url)
            .field("resolve_to_address", &self.resolve_to_address)
            .finish_non_exhaustive()
    }
}

impl BosonIceServerProviderBuilder {
    /// Sets the Boson user ID used as the CWT `sub` claim.
    pub const fn user_id(mut self, user_id: Id) -> Self {
        self.user_id = Some(user_id);
        self
    }

    /// Sets the local device identity used to sign self-issued CWT bearer tokens.
    pub fn device_identity(mut self, device_identity: Arc<dyn Identity + Send + Sync>) -> Self {
        self.device_identity = Some(device_identity);
        self
    }

    /// Sets the TURN service peer ID used as the CWT `aud` claim and TLS certificate pin.
    pub const fn turn_service_peer_id(mut self, turn_service_peer_id: Id) -> Self {
        self.turn_service_peer_id = Some(turn_service_peer_id);
        self
    }

    /// Sets the base HTTP or HTTPS URL of the Boson TURN credential service
    /// (for example, `https://node.example.com/turn`).
    pub fn turn_service_url(mut self, turn_service_url: impl Into<String>) -> Self {
        self.turn_service_url = Some(turn_service_url.into());
        self
    }

    /// Connects to an explicit socket address instead of DNS lookup while preserving the
    /// URL host for `Host`, SNI, and certificate verification.
    pub const fn resolve_to_address(mut self, addr: SocketAddr) -> Self {
        self.resolve_to_address = Some(addr);
        self
    }

    /// Validates all parameters and builds a [`BosonIceServerProvider`].
    pub fn build(self) -> Result<BosonIceServerProvider> {
        let user_id = self
            .user_id
            .ok_or_else(|| ChannelError::invalid_input("user_id must be set"))?;
        let device_identity = self
            .device_identity
            .ok_or_else(|| ChannelError::invalid_input("device_identity must be set"))?;
        let turn_service_peer_id = self
            .turn_service_peer_id
            .ok_or_else(|| ChannelError::invalid_input("turn_service_peer_id must be set"))?;
        let raw_url = self
            .turn_service_url
            .ok_or_else(|| ChannelError::invalid_input("turn_service_url must be set"))?;

        let mut base = Url::parse(raw_url.trim()).map_err(|e| {
            ChannelError::with_source(
                ErrorCode::InvalidInput,
                format!("Invalid TURN service URL: {raw_url}"),
                e,
            )
        })?;
        let scheme = base.scheme().to_owned();
        if scheme != "http" && scheme != "https" {
            return Err(ChannelError::invalid_input(format!(
                "TURN service URL must use http or https: {raw_url}"
            )));
        }
        let host = base
            .host_str()
            .filter(|h| !h.is_empty())
            .ok_or_else(|| {
                ChannelError::invalid_input(format!(
                    "TURN service URL must specify a non-empty host: {raw_url}"
                ))
            })?
            .to_owned();
        let port = base
            .port_or_known_default()
            .ok_or_else(|| ChannelError::invalid_input("Invalid TURN service URL port"))?;

        base.set_query(None);
        base.set_fragment(None);
        let trimmed_path = base.path().trim_end_matches('/');
        let full_path = if trimmed_path.is_empty() {
            format!("/{CREDENTIALS_PATH}")
        } else {
            format!("{trimmed_path}/{CREDENTIALS_PATH}")
        };
        base.set_path(&full_path);

        let log_endpoint = match self.resolve_to_address {
            Some(override_addr) => {
                format!("{scheme}://{host}:{port}{full_path} (resolved={override_addr})")
            }
            None => format!("{scheme}://{host}:{port}{full_path}"),
        };

        let mut client_builder = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(CONNECT_TIMEOUT);

        if scheme == "https" {
            let tls_config =
                boson_http::tls::client_config(&turn_service_peer_id).map_err(|e| {
                    ChannelError::with_source(
                        ErrorCode::TurnError,
                        "Failed to configure Boson hybrid TLS for TURN provider",
                        e,
                    )
                })?;
            client_builder = client_builder.tls_backend_preconfigured(tls_config);
        }

        if let Some(override_addr) = self.resolve_to_address {
            let dns_host = host
                .strip_prefix('[')
                .and_then(|s| s.strip_suffix(']'))
                .unwrap_or(&host);
            client_builder = client_builder.resolve(dns_host, override_addr);
        }

        let client = client_builder.build().map_err(|e| {
            ChannelError::with_source(
                ErrorCode::TurnError,
                format!("Failed to build HTTP client for TURN provider: {e}"),
                e,
            )
        })?;

        Ok(BosonIceServerProvider {
            client,
            endpoint_url: base,
            log_endpoint,
            tokens: TokenSource::new(device_identity, user_id, turn_service_peer_id),
            closed: AtomicBool::new(false),
        })
    }
}

#[derive(Default)]
struct TokenState {
    current: Option<(String, Instant)>,
    skewed_token: Option<String>,
    clock_offset_secs: i64,
}

struct TokenSource {
    device: Arc<dyn Identity + Send + Sync>,
    user_id: Id,
    audience_peer_id: Id,
    state: Mutex<TokenState>,
}

impl TokenSource {
    fn new(device: Arc<dyn Identity + Send + Sync>, user_id: Id, audience_peer_id: Id) -> Self {
        Self {
            device,
            user_id,
            audience_peer_id,
            state: Mutex::default(),
        }
    }

    fn token(&self) -> Result<String> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| ChannelError::new(ErrorCode::TurnError, "Token state lock poisoned"))?;
        let now = Instant::now();
        if let Some((token, refresh_at)) = &state.current
            && now < *refresh_at
        {
            return Ok(token.clone());
        }

        let service_now = unix_seconds(SystemTime::now())?.saturating_add(state.clock_offset_secs);
        let token = self.sign(service_now)?;
        state.current = Some((token.clone(), now + TOKEN_LIFETIME - REFRESH_MARGIN));
        Ok(token)
    }

    fn rejected(&self, token: &str, server_date: Option<SystemTime>) -> bool {
        let Ok(mut state) = self.state.lock() else {
            return false;
        };
        if state
            .current
            .as_ref()
            .is_some_and(|(current, _)| current == token)
        {
            state.current = None;
        }

        if let Some(date) = server_date
            && let (Ok(server_secs), Ok(local_secs)) =
                (unix_seconds(date), unix_seconds(SystemTime::now()))
        {
            let offset = server_secs.saturating_sub(local_secs);
            if state.clock_offset_secs.abs_diff(offset) > MAX_CLOCK_SKEW_SECS {
                state.clock_offset_secs = offset;
                state.current = None;
                state.skewed_token = Some(token.to_owned());
                return true;
            }
        }
        state.skewed_token.as_deref() == Some(token)
    }

    fn sign(&self, now_secs: i64) -> Result<String> {
        let device_id = self.device.id();
        let issued_at = now_secs.saturating_sub(BACKDATE_SECS);
        let expiration = now_secs.saturating_add(TOKEN_LIFETIME.as_secs() as i64);

        let protected = encode_cbor(&CborValue::Map(vec![(
            CborValue::Integer(1u8.into()),
            CborValue::Integer((-8i8).into()),
        )]))?;

        let payload = encode_cbor(&CborValue::Map(vec![
            (
                CborValue::Integer(1u8.into()),
                CborValue::Bytes(device_id.as_bytes().to_vec()),
            ),
            (
                CborValue::Integer(2u8.into()),
                CborValue::Bytes(self.user_id.as_bytes().to_vec()),
            ),
            (
                CborValue::Integer(3u8.into()),
                CborValue::Bytes(self.audience_peer_id.as_bytes().to_vec()),
            ),
            (
                CborValue::Integer(4u8.into()),
                CborValue::Integer(expiration.into()),
            ),
            (
                CborValue::Integer(5u8.into()),
                CborValue::Integer(issued_at.into()),
            ),
            (
                CborValue::Integer(6u8.into()),
                CborValue::Integer(issued_at.into()),
            ),
            (
                CborValue::Integer(9u8.into()),
                CborValue::Text("api:client".to_owned()),
            ),
            (
                CborValue::Integer(12u8.into()),
                CborValue::Bytes(device_id.as_bytes().to_vec()),
            ),
        ]))?;

        let sig_structure = encode_cbor(&CborValue::Array(vec![
            CborValue::Text("Signature1".to_owned()),
            CborValue::Bytes(protected.clone()),
            CborValue::Bytes(Vec::new()),
            CborValue::Bytes(payload.clone()),
        ]))?;

        let signature = self.device.sign(&sig_structure).map_err(|e| {
            ChannelError::with_source(
                ErrorCode::TurnError,
                format!("Failed to sign TURN access token: {e}"),
                e,
            )
        })?;

        let cose_sign1 = encode_cbor(&CborValue::Tag(
            COSE_SIGN1_TAG,
            Box::new(CborValue::Array(vec![
                CborValue::Bytes(protected),
                CborValue::Map(Vec::new()),
                CborValue::Bytes(payload),
                CborValue::Bytes(signature),
            ])),
        ))?;

        Ok(URL_SAFE_NO_PAD.encode(cose_sign1))
    }
}

fn encode_cbor(value: &CborValue) -> Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(128);
    ciborium::into_writer(value, &mut buf).map_err(|e| {
        ChannelError::with_source(
            ErrorCode::TurnError,
            format!("Failed to encode CWT CBOR: {e}"),
            e,
        )
    })?;
    Ok(buf)
}

fn unix_seconds(time: SystemTime) -> Result<i64> {
    let dur = time.duration_since(UNIX_EPOCH).map_err(|e| {
        ChannelError::with_source(ErrorCode::TurnError, "System clock before UNIX_EPOCH", e)
    })?;
    i64::try_from(dur.as_secs())
        .map_err(|_| ChannelError::new(ErrorCode::TurnError, "System clock timestamp out of range"))
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
    let mut iter = text.chars();
    let truncated: String = iter.by_ref().take(max_chars).collect();
    if iter.next().is_some() {
        format!("{truncated}...")
    } else {
        truncated
    }
}
