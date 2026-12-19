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

use base64::{
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD},
    Engine as _,
};
use serde::{Deserialize, Deserializer};
use serde_json::Value;

use boson_api::Id;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingDevice {
    device_id: Id,
    device_name: String,
    app_name: String,
    kind: String,
    wants_user_key: bool,
    nonce: Option<Vec<u8>>,
    requested_from: Option<String>,
    created_at: u64,
    expires_at: u64,
}

fn decode_bytes(value: Option<&str>) -> Result<Option<Vec<u8>>, String> {
    let Some(value) = value else {
        return Ok(None);
    };
    let trimmed = value.trim();
    for engine in [&URL_SAFE_NO_PAD, &STANDARD_NO_PAD, &URL_SAFE, &STANDARD] {
        if let Ok(bytes) = engine.decode(trimmed) {
            return Ok(Some(bytes));
        }
    }
    Err("invalid base64 data".to_owned())
}

impl<'de> Deserialize<'de> for PendingDevice {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = Value::deserialize(deserializer)?;
        let object = value
            .as_object()
            .ok_or_else(|| serde::de::Error::custom("pending device must be a JSON object"))?;
        let device_id = object
            .get("deviceId")
            .and_then(Value::as_str)
            .ok_or_else(|| serde::de::Error::missing_field("deviceId"))?
            .parse::<Id>()
            .map_err(serde::de::Error::custom)?;
        let text = |name: &str| object.get(name).and_then(Value::as_str).map(str::to_owned);
        let number = |name: &str| object.get(name).and_then(Value::as_u64).unwrap_or(0);
        let nonce = decode_bytes(text("nonce").as_deref()).map_err(serde::de::Error::custom)?;
        Ok(Self {
            device_id,
            device_name: text("deviceName").unwrap_or_default(),
            app_name: text("appName").unwrap_or_default(),
            kind: text("kind").unwrap_or_else(|| crate::Device::KIND_APP.to_owned()),
            wants_user_key: object
                .get("wantsUserKey")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            nonce,
            requested_from: text("requestedFrom"),
            created_at: number("createdAt"),
            expires_at: number("expiresAt"),
        })
    }
}

impl PendingDevice {
    pub fn device_id(&self) -> &Id {
        &self.device_id
    }

    pub fn device_name(&self) -> &str {
        &self.device_name
    }

    pub fn app_name(&self) -> &str {
        &self.app_name
    }

    pub fn kind(&self) -> &str {
        &self.kind
    }

    pub fn wants_user_key(&self) -> bool {
        self.wants_user_key
    }

    pub(crate) fn nonce(&self) -> Option<&[u8]> {
        self.nonce.as_deref()
    }

    pub fn requested_from(&self) -> Option<&str> {
        self.requested_from.as_deref()
    }

    pub fn created_at(&self) -> u64 {
        self.created_at
    }

    pub fn expires_at(&self) -> u64 {
        self.expires_at
    }
}
