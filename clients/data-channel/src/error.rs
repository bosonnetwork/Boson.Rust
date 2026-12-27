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

//! Error types for Boson DataChannel and Tunnel operations.

use std::fmt;
use std::sync::Arc;

/// Result type returned by DataChannel and Tunnel operations.
pub type Result<T> = std::result::Result<T, ChannelError>;

/// Error categories for [`ChannelError`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ErrorCode {
    /// Invalid configuration, argument, or builder input.
    InvalidInput,
    /// Signaling transport or CBOR wire encoding/decoding error.
    SignalingError,
    /// ICE connectivity checks failed to establish a usable candidate pair.
    IceFailed,
    /// QUIC transport or stream error.
    QuicError,
    /// Peer TLS certificate fingerprint or Boson Ed25519 identity binding verification failed.
    AuthFailed,
    /// Handshake, ICE gathering, admission, or connect deadline expired.
    Timeout,
    /// The channel, manager, or stream has been closed.
    Closed,
    /// The remote peer explicitly rejected the channel or tunnel offer.
    Rejected,
    /// A QUIC stream was reset or stopped by the peer.
    StreamReset,
    /// An outgoing QUIC datagram exceeds the current path/peer maximum datagram size.
    DatagramTooLarge,
    /// TURN REST credential fetch failed.
    TurnError,
    /// Local UDP/TCP socket I/O error.
    IoError,
    /// Simultaneous offer glare caused the local offer to yield to the peer's offer.
    GlareYielded,
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::InvalidInput => "INVALID_INPUT",
            Self::SignalingError => "SIGNALING_ERROR",
            Self::IceFailed => "ICE_FAILED",
            Self::QuicError => "QUIC_ERROR",
            Self::AuthFailed => "AUTH_FAILED",
            Self::Timeout => "TIMEOUT",
            Self::Closed => "CLOSED",
            Self::Rejected => "REJECTED",
            Self::StreamReset => "STREAM_RESET",
            Self::DatagramTooLarge => "DATAGRAM_TOO_LARGE",
            Self::TurnError => "TURN_ERROR",
            Self::IoError => "IO_ERROR",
            Self::GlareYielded => "GLARE_YIELDED",
        };
        f.write_str(name)
    }
}

/// Structured error raised when a DataChannel, DataStream, signaling exchange,
/// certificate operation, TURN credential fetch, or Tunnel operation fails.
#[derive(Clone, Debug, thiserror::Error)]
#[error("{code}: {message}")]
pub struct ChannelError {
    code: ErrorCode,
    application_error_code: u64,
    message: String,
    #[source]
    source: Option<Arc<dyn std::error::Error + Send + Sync>>,
}

impl ChannelError {
    /// Creates an error with the given [`ErrorCode`] and message.
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            application_error_code: 0,
            message: message.into(),
            source: None,
        }
    }

    /// Creates an error with an associated QUIC application/stream error or rejection code.
    pub fn with_app_code(
        code: ErrorCode,
        application_error_code: u64,
        message: impl Into<String>,
    ) -> Self {
        Self {
            code,
            application_error_code,
            message: message.into(),
            source: None,
        }
    }

    /// Creates an error wrapping an underlying cause.
    pub fn with_source(
        code: ErrorCode,
        message: impl Into<String>,
        source: impl std::error::Error + Send + Sync + 'static,
    ) -> Self {
        Self {
            code,
            application_error_code: 0,
            message: message.into(),
            source: Some(Arc::new(source)),
        }
    }

    /// Creates an error with both an application error code and an underlying cause.
    pub fn with_app_code_and_source(
        code: ErrorCode,
        application_error_code: u64,
        message: impl Into<String>,
        source: impl std::error::Error + Send + Sync + 'static,
    ) -> Self {
        Self {
            code,
            application_error_code,
            message: message.into(),
            source: Some(Arc::new(source)),
        }
    }

    /// Creates an [`ErrorCode::InvalidInput`] error.
    pub fn invalid_input(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::InvalidInput, message)
    }

    /// Creates an [`ErrorCode::SignalingError`] error.
    pub fn signaling(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::SignalingError, message)
    }

    /// Creates an [`ErrorCode::AuthFailed`] error.
    pub fn auth(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::AuthFailed, message)
    }

    /// Creates an [`ErrorCode::Closed`] error.
    pub fn closed(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::Closed, message)
    }

    /// Creates an [`ErrorCode::Timeout`] error.
    pub fn timeout(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::Timeout, message)
    }

    /// Creates an [`ErrorCode::Rejected`] error with the peer's rejection reason code.
    pub fn rejected(reason_code: i32, message: impl Into<String>) -> Self {
        Self::with_app_code(ErrorCode::Rejected, reason_code as i64 as u64, message)
    }

    /// Creates an [`ErrorCode::StreamReset`] error with the peer's QUIC stream error code.
    pub fn stream_reset(app_error_code: u64, message: impl Into<String>) -> Self {
        Self::with_app_code(ErrorCode::StreamReset, app_error_code, message)
    }

    /// Returns the structured [`ErrorCode`].
    pub const fn code(&self) -> ErrorCode {
        self.code
    }

    /// Returns the associated QUIC application/stream error or rejection code (`0` if none).
    pub const fn application_error_code(&self) -> u64 {
        self.application_error_code
    }

    /// Returns the detail message.
    pub fn message(&self) -> &str {
        &self.message
    }
}

impl From<std::io::Error> for ChannelError {
    fn from(err: std::io::Error) -> Self {
        let message = err.to_string();
        Self::with_source(ErrorCode::IoError, message, err)
    }
}
