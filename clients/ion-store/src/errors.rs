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

use std::{error::Error, fmt};

use serde_json::Value;

/// Sentinel HTTP status for client-side or transport errors.
pub const NO_HTTP_STATUS: u16 = 0;
/// Sentinel service error code when no service code is available.
pub const NO_ERROR_CODE: i32 = -1;

/// Category of an Ion Store failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorKind {
    InvalidRequest,
    Unauthorized,
    Forbidden,
    ObjectNotFound,
    ObjectTooLarge,
    TtlExceeded,
    QuotaExceeded,
    RateLimited,
    Integrity,
    ServiceBusy,
    PeerNotFound,
    PeerRequest,
    PeerResponse,
    Io,
    Metabase,
    Server,
    Decryption,
    Unknown,
}

impl ErrorKind {
    pub fn default_message(self) -> &'static str {
        match self {
            Self::InvalidRequest => "Invalid request",
            Self::Unauthorized => "Unauthorized",
            Self::Forbidden => "Forbidden",
            Self::ObjectNotFound => "Object not found",
            Self::ObjectTooLarge => "Object size limit exceeded",
            Self::TtlExceeded => "TTL limit exceeded",
            Self::QuotaExceeded => "Quota limit exceeded",
            Self::RateLimited => "Rate limit exceeded",
            Self::Integrity => "Object integrity error",
            Self::ServiceBusy => "Server busy",
            Self::PeerNotFound => "Peer not found",
            Self::PeerRequest => "Peer request error",
            Self::PeerResponse => "Peer response error",
            Self::Io => "IO error",
            Self::Metabase => "Metabase error",
            Self::Server => "Ion Store server error",
            Self::Decryption => "Decryption failed",
            Self::Unknown => "Unknown error",
        }
    }

    fn from_type(name: &str) -> Option<Self> {
        match name.to_ascii_uppercase().as_str() {
            "INVALID_REQUEST" => Some(Self::InvalidRequest),
            "UNAUTHORIZED" => Some(Self::Unauthorized),
            "FORBIDDEN" => Some(Self::Forbidden),
            "OBJECT_NOT_FOUND" => Some(Self::ObjectNotFound),
            "OBJECT_TOO_LARGE" => Some(Self::ObjectTooLarge),
            "TTL_EXCEEDED" => Some(Self::TtlExceeded),
            "QUOTA_EXCEEDED" => Some(Self::QuotaExceeded),
            "RATE_LIMITED" => Some(Self::RateLimited),
            "INTEGRITY_ERROR" => Some(Self::Integrity),
            "SERVICE_BUSY" => Some(Self::ServiceBusy),
            "PEER_NOT_FOUND" => Some(Self::PeerNotFound),
            "PEER_REQUEST_ERROR" => Some(Self::PeerRequest),
            "PEER_RESPONSE_ERROR" => Some(Self::PeerResponse),
            "IO_ERROR" => Some(Self::Io),
            "METABASE_ERROR" => Some(Self::Metabase),
            "SERVER_ERROR" => Some(Self::Server),
            _ => None,
        }
    }

    fn from_code(code: i32) -> Option<Self> {
        match code {
            10 => Some(Self::InvalidRequest),
            11 => Some(Self::Unauthorized),
            12 => Some(Self::Forbidden),
            20 => Some(Self::ObjectNotFound),
            21 => Some(Self::ObjectTooLarge),
            22 => Some(Self::TtlExceeded),
            23 => Some(Self::QuotaExceeded),
            24 => Some(Self::RateLimited),
            25 => Some(Self::Integrity),
            26 => Some(Self::ServiceBusy),
            40 => Some(Self::PeerNotFound),
            41 => Some(Self::PeerRequest),
            42 => Some(Self::PeerResponse),
            50 => Some(Self::Io),
            51 => Some(Self::Metabase),
            99 => Some(Self::Server),
            _ => None,
        }
    }
}

/// Classified Ion Store client error.
#[derive(Debug, Clone)]
pub struct IonStoreError {
    kind: ErrorKind,
    status: u16,
    code: i32,
    message: String,
    nested: Option<String>,
    retry_after: Option<u64>,
}

impl IonStoreError {
    pub fn new(kind: ErrorKind, status: u16, code: i32, message: impl Into<String>) -> Self {
        Self {
            kind,
            status,
            code,
            message: message.into(),
            nested: None,
            retry_after: None,
        }
    }

    pub fn integrity(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::Integrity, NO_HTTP_STATUS, 25, message)
    }

    pub fn decryption(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::Decryption, NO_HTTP_STATUS, NO_ERROR_CODE, message)
    }

    pub fn kind(&self) -> ErrorKind {
        self.kind
    }

    pub fn status(&self) -> u16 {
        self.status
    }

    pub fn error_code(&self) -> i32 {
        self.code
    }

    pub fn nested(&self) -> Option<&str> {
        self.nested.as_deref()
    }

    pub fn retry_after(&self) -> Option<u64> {
        self.retry_after
    }

    pub fn from_response(status: u16, body: &str, retry_after: Option<u64>) -> Self {
        let mut parsed_type = None;
        let mut code = NO_ERROR_CODE;
        let mut message = None;
        let mut nested = None;

        if !body.trim().is_empty() {
            if let Ok(value) = serde_json::from_str::<Value>(body) {
                parsed_type = value.get("type").and_then(Value::as_str).map(str::to_owned);
                code = value
                    .get("code")
                    .and_then(Value::as_i64)
                    .map(|v| v as i32)
                    .unwrap_or(NO_ERROR_CODE);
                message = value.get("message").and_then(Value::as_str).map(str::to_owned);
                if let Some(Value::Object(nested_value)) = value.get("nested") {
                    let nested_status = nested_value
                        .get("statusCode")
                        .and_then(Value::as_i64)
                        .map(|v| v as u16);
                    let peer_message = nested_value
                        .get("message")
                        .and_then(Value::as_str)
                        .or_else(|| {
                            nested_value
                                .get("error")
                                .and_then(Value::as_object)
                                .and_then(|error| error.get("message"))
                                .and_then(Value::as_str)
                        });
                    nested = describe_nested(nested_status, peer_message);
                }
            }
            if message.is_none() {
                message = Some(body.trim().to_owned());
            }
        }

        let kind = parsed_type
            .as_deref()
            .and_then(ErrorKind::from_type)
            .or_else(|| ErrorKind::from_code(code))
            .unwrap_or(ErrorKind::Unknown);
        let message = message
            .filter(|m| !m.is_empty())
            .unwrap_or_else(|| {
                if kind == ErrorKind::Unknown {
                    format!("HTTP {status}")
                } else {
                    kind.default_message().to_owned()
                }
            });
        let display_message = match &nested {
            Some(nested) => format!("{message} ({nested})"),
            None => message,
        };

        Self {
            kind,
            status,
            code,
            message: display_message,
            nested,
            retry_after,
        }
    }
}

fn describe_nested(status: Option<u16>, message: Option<&str>) -> Option<String> {
    if status.is_none() && message.map_or(true, str::is_empty) {
        return None;
    }
    let mut value = String::from("peer responded");
    if let Some(status) = status {
        value.push_str(&format!(" HTTP {status}"));
    }
    if let Some(message) = message.filter(|message| !message.is_empty()) {
        value.push_str(": ");
        value.push_str(message);
    }
    Some(value)
}

impl fmt::Display for IonStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl Error for IonStoreError {}

/// Java-compatible names for Ion Store error categories.
pub type IonStoreException = IonStoreError;
pub type InvalidRequestError = IonStoreError;
pub type UnauthorizedError = IonStoreError;
pub type ForbiddenError = IonStoreError;
pub type ObjectNotFoundError = IonStoreError;
pub type ObjectTooLargeError = IonStoreError;
pub type TtlExceededError = IonStoreError;
pub type QuotaExceededError = IonStoreError;
pub type RateLimitError = IonStoreError;
pub type ObjectIntegrityError = IonStoreError;
pub type ServiceBusyError = IonStoreError;
pub type PeerNotFoundError = IonStoreError;
pub type PeerRequestError = IonStoreError;
pub type PeerResponseError = IonStoreError;
pub type IonStoreIOError = IonStoreError;
pub type MetabaseError = IonStoreError;
pub type IonStoreServerError = IonStoreError;
pub type DecryptionError = IonStoreError;
