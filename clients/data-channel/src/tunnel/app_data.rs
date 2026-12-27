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

//! Compact integer-keyed CBOR codec for tunnel signaling `app_data` carried inside
//! `SignalMessage` `OFFER` and `ANSWER` frames (`boson-tunnel/1`).

use ciborium::Value as CborValue;
use ciborium::value::Integer;

use crate::error::{ChannelError, Result};
use crate::signal::MAX_APP_DATA_BYTES;
use crate::tunnel::{TunnelEndpoint, TunnelMode};

/// Protocol version for `boson-tunnel/1` CBOR signaling `app_data`.
pub const PROTOCOL_VERSION: u8 = 1;

const KEY_VERSION: u8 = 0;

const OFFER_KEY_MODE: u8 = 1;
const OFFER_KEY_HOST: u8 = 2;
const OFFER_KEY_PORT: u8 = 3;

const ANSWER_KEY_BOUND_HOST: u8 = 1;
const ANSWER_KEY_BOUND_PORT: u8 = 2;

/// Decoded tunnel `OFFER` signaling `app_data`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelOfferAppData {
    /// Requested tunnel operating mode.
    pub mode: TunnelMode,
    /// Optional requested target (`Forward`) or bind (`Reverse`) endpoint.
    pub requested_endpoint: Option<TunnelEndpoint>,
}

/// Decoded tunnel `ANSWER` signaling `app_data`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelAnswerAppData {
    /// Concrete bound TCP endpoint returned by a `Reverse` tunnel acceptor.
    pub bound_endpoint: Option<TunnelEndpoint>,
}

/// Encodes a tunnel `OFFER` signaling `app_data` payload to compact integer-keyed CBOR.
pub fn encode_offer(
    mode: TunnelMode,
    requested_endpoint: Option<&TunnelEndpoint>,
) -> Result<Vec<u8>> {
    if mode == TunnelMode::Forward
        && let Some(ep) = requested_endpoint
        && ep.port() == 0
    {
        return Err(ChannelError::signaling(
            "FORWARD tunnel target endpoint must have port 1..=65535",
        ));
    }

    let mut entries: Vec<(CborValue, CborValue)> = Vec::with_capacity(4);
    entries.push((
        int_key(KEY_VERSION),
        CborValue::Integer(Integer::from(PROTOCOL_VERSION)),
    ));
    entries.push((
        int_key(OFFER_KEY_MODE),
        CborValue::Integer(Integer::from(mode.wire_code())),
    ));
    if let Some(ep) = requested_endpoint {
        entries.push((
            int_key(OFFER_KEY_HOST),
            CborValue::Text(ep.host().to_owned()),
        ));
        entries.push((
            int_key(OFFER_KEY_PORT),
            CborValue::Integer(Integer::from(ep.port())),
        ));
    }

    let mut out = Vec::with_capacity(64);
    ciborium::into_writer(&CborValue::Map(entries), &mut out).map_err(|e| {
        ChannelError::with_source(
            crate::ErrorCode::SignalingError,
            format!("Failed to encode tunnel offer app_data: {e}"),
            e,
        )
    })?;
    if out.len() > MAX_APP_DATA_BYTES {
        return Err(ChannelError::signaling(format!(
            "Encoded tunnel offer app_data ({} bytes) exceeds maximum of {MAX_APP_DATA_BYTES} bytes",
            out.len()
        )));
    }
    Ok(out)
}

/// Decodes a compact integer-keyed CBOR tunnel `OFFER` signaling `app_data` payload.
pub fn decode_offer(cbor: &[u8]) -> Result<TunnelOfferAppData> {
    if cbor.is_empty() || cbor.len() > MAX_APP_DATA_BYTES {
        return Err(ChannelError::signaling(format!(
            "Invalid tunnel offer app_data length: {}",
            cbor.len()
        )));
    }
    let val: CborValue = ciborium::from_reader(cbor).map_err(|e| {
        ChannelError::with_source(
            crate::ErrorCode::SignalingError,
            format!("Invalid tunnel offer app_data CBOR: {e}"),
            e,
        )
    })?;
    let CborValue::Map(entries) = val else {
        return Err(ChannelError::signaling(
            "Tunnel offer app_data must be a CBOR map",
        ));
    };

    let mut version: Option<i128> = None;
    let mut mode: Option<TunnelMode> = None;
    let mut host: Option<String> = None;
    let mut port: Option<i128> = None;

    for (k, v) in entries {
        let CborValue::Integer(key_int) = k else {
            continue;
        };
        let key: i128 = key_int.into();
        match key {
            x if x == i128::from(KEY_VERSION) => {
                version = Some(expect_int(&v, "version")?);
            }
            x if x == i128::from(OFFER_KEY_MODE) => {
                let code = expect_int(&v, "mode")?;
                let code_u8 = u8::try_from(code).map_err(|_| {
                    ChannelError::signaling(format!("Unknown TunnelMode wire code: {code}"))
                })?;
                mode = Some(TunnelMode::from_wire_code(code_u8)?);
            }
            x if x == i128::from(OFFER_KEY_HOST) => {
                host = Some(expect_text(v, "host")?);
            }
            x if x == i128::from(OFFER_KEY_PORT) => {
                port = Some(expect_int(&v, "port")?);
            }
            _ => {}
        }
    }

    if version != Some(i128::from(PROTOCOL_VERSION)) {
        return Err(ChannelError::signaling(format!(
            "Unsupported tunnel app_data version: {version:?}"
        )));
    }
    let mode = mode
        .ok_or_else(|| ChannelError::signaling("Missing required tunnel mode in offer app_data"))?;
    if host.is_some() != port.is_some() {
        return Err(ChannelError::signaling(
            "Tunnel offer host and port must be present together",
        ));
    }

    let requested_endpoint = match (host, port) {
        (Some(h), Some(p)) => {
            let port_u16 = u16::try_from(p).map_err(|_| {
                ChannelError::signaling(format!("Tunnel offer port out of range: {p}"))
            })?;
            let ep = TunnelEndpoint::new(h, port_u16).map_err(|e| {
                ChannelError::signaling(format!("Invalid tunnel offer endpoint: {e}"))
            })?;
            if mode == TunnelMode::Forward && ep.port() == 0 {
                return Err(ChannelError::signaling(
                    "FORWARD tunnel target port must be in 1..=65535",
                ));
            }
            Some(ep)
        }
        _ => None,
    };

    Ok(TunnelOfferAppData {
        mode,
        requested_endpoint,
    })
}

/// Encodes a tunnel `ANSWER` signaling `app_data` payload to compact integer-keyed CBOR.
pub fn encode_answer(bound_endpoint: Option<&TunnelEndpoint>) -> Result<Vec<u8>> {
    if let Some(ep) = bound_endpoint
        && ep.port() == 0
    {
        return Err(ChannelError::signaling(
            "Answer bound_endpoint must have concrete port 1..=65535",
        ));
    }

    let mut entries: Vec<(CborValue, CborValue)> = Vec::with_capacity(3);
    entries.push((
        int_key(KEY_VERSION),
        CborValue::Integer(Integer::from(PROTOCOL_VERSION)),
    ));
    if let Some(ep) = bound_endpoint {
        entries.push((
            int_key(ANSWER_KEY_BOUND_HOST),
            CborValue::Text(ep.host().to_owned()),
        ));
        entries.push((
            int_key(ANSWER_KEY_BOUND_PORT),
            CborValue::Integer(Integer::from(ep.port())),
        ));
    }

    let mut out = Vec::with_capacity(64);
    ciborium::into_writer(&CborValue::Map(entries), &mut out).map_err(|e| {
        ChannelError::with_source(
            crate::ErrorCode::SignalingError,
            format!("Failed to encode tunnel answer app_data: {e}"),
            e,
        )
    })?;
    if out.len() > MAX_APP_DATA_BYTES {
        return Err(ChannelError::signaling(format!(
            "Encoded tunnel answer app_data ({} bytes) exceeds maximum of {MAX_APP_DATA_BYTES} bytes",
            out.len()
        )));
    }
    Ok(out)
}

/// Decodes a compact integer-keyed CBOR tunnel `ANSWER` signaling `app_data` payload.
pub fn decode_answer(cbor: &[u8]) -> Result<TunnelAnswerAppData> {
    if cbor.is_empty() || cbor.len() > MAX_APP_DATA_BYTES {
        return Err(ChannelError::signaling(format!(
            "Invalid tunnel answer app_data length: {}",
            cbor.len()
        )));
    }
    let val: CborValue = ciborium::from_reader(cbor).map_err(|e| {
        ChannelError::with_source(
            crate::ErrorCode::SignalingError,
            format!("Invalid tunnel answer app_data CBOR: {e}"),
            e,
        )
    })?;
    let CborValue::Map(entries) = val else {
        return Err(ChannelError::signaling(
            "Tunnel answer app_data must be a CBOR map",
        ));
    };

    let mut version: Option<i128> = None;
    let mut bound_host: Option<String> = None;
    let mut bound_port: Option<i128> = None;

    for (k, v) in entries {
        let CborValue::Integer(key_int) = k else {
            continue;
        };
        let key: i128 = key_int.into();
        match key {
            x if x == i128::from(KEY_VERSION) => {
                version = Some(expect_int(&v, "version")?);
            }
            x if x == i128::from(ANSWER_KEY_BOUND_HOST) => {
                bound_host = Some(expect_text(v, "boundHost")?);
            }
            x if x == i128::from(ANSWER_KEY_BOUND_PORT) => {
                bound_port = Some(expect_int(&v, "boundPort")?);
            }
            _ => {}
        }
    }

    if version != Some(i128::from(PROTOCOL_VERSION)) {
        return Err(ChannelError::signaling(format!(
            "Unsupported tunnel answer app_data version: {version:?}"
        )));
    }
    if bound_host.is_some() != bound_port.is_some() {
        return Err(ChannelError::signaling(
            "Tunnel answer boundHost and boundPort must be present together",
        ));
    }

    let bound_endpoint = match (bound_host, bound_port) {
        (Some(h), Some(p)) => {
            let port_u16 = u16::try_from(p).map_err(|_| {
                ChannelError::signaling(format!("Tunnel answer boundPort out of range: {p}"))
            })?;
            let ep = TunnelEndpoint::new(h, port_u16).map_err(|e| {
                ChannelError::signaling(format!("Invalid tunnel answer endpoint: {e}"))
            })?;
            if ep.port() == 0 {
                return Err(ChannelError::signaling(
                    "Tunnel answer boundPort must be in 1..=65535",
                ));
            }
            Some(ep)
        }
        _ => None,
    };

    Ok(TunnelAnswerAppData { bound_endpoint })
}

fn int_key(k: u8) -> CborValue {
    CborValue::Integer(Integer::from(k))
}

fn expect_int(v: &CborValue, field: &str) -> Result<i128> {
    match v {
        CborValue::Integer(i) => Ok((*i).into()),
        _ => Err(ChannelError::signaling(format!(
            "Unexpected CBOR type for {field}: expected integer"
        ))),
    }
}

fn expect_text(v: CborValue, field: &str) -> Result<String> {
    match v {
        CborValue::Text(s) => Ok(s),
        _ => Err(ChannelError::signaling(format!(
            "Unexpected CBOR type for {field}: expected text string"
        ))),
    }
}
