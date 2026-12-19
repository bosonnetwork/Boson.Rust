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

use serde::Deserialize;

use boson_api::Id;

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Enrollment {
    #[serde(default)]
    request_id: Option<Id>,
    #[serde(default)]
    state: String,
    #[serde(default, rename = "expiresIn")]
    expires_in: u64,
    #[serde(default)]
    tries_left: i32,
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    user_id: Option<Id>,
    #[serde(default)]
    device_id: Option<Id>,
    #[serde(default)]
    device_name: Option<String>,
    #[serde(default)]
    app: Option<String>,
    #[serde(default)]
    member: bool,
    #[serde(default)]
    requested_from: Option<String>,
}

impl Enrollment {
    pub fn request_id(&self) -> Option<&Id> {
        self.request_id.as_ref()
    }

    pub fn state(&self) -> &str {
        &self.state
    }

    pub fn expires_at(&self) -> u64 {
        now_millis().saturating_add(self.expires_in.saturating_mul(1000))
    }

    pub fn tries_left(&self) -> i32 {
        self.tries_left
    }

    pub fn url(&self) -> Option<&str> {
        self.url.as_deref()
    }

    pub fn user_id(&self) -> Option<&Id> {
        self.user_id.as_ref()
    }

    pub fn device_id(&self) -> Option<&Id> {
        self.device_id.as_ref()
    }

    pub fn device_name(&self) -> Option<&str> {
        self.device_name.as_deref()
    }

    pub fn app(&self) -> Option<&str> {
        self.app.as_deref()
    }

    pub fn is_member(&self) -> bool {
        self.member
    }

    pub fn requested_from(&self) -> Option<&str> {
        self.requested_from.as_deref()
    }
}

/// Where an enrollment request is in its life.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EnrollmentState {
    Open,
    Claimed,
    Approved,
    Denied,
    Expired,
}

impl EnrollmentState {
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "open" => Some(Self::Open),
            "claimed" => Some(Self::Claimed),
            "approved" => Some(Self::Approved),
            "denied" => Some(Self::Denied),
            "expired" => Some(Self::Expired),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Claimed => "claimed",
            Self::Approved => "approved",
            Self::Denied => "denied",
            Self::Expired => "expired",
        }
    }

    /// Tells whether the request has ended.
    pub fn is_final(&self) -> bool {
        matches!(self, Self::Approved | Self::Denied | Self::Expired)
    }
}

/// Java-compatible name for [`Enrollment`].

impl Enrollment {
    pub fn state_enum(&self) -> Option<EnrollmentState> {
        EnrollmentState::parse(&self.state)
    }
}

pub type EnrollmentRecord = Enrollment;
fn now_millis() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or_default()
}
