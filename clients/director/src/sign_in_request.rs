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


#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SignInRequest {
    request_id: String,
    app: String,
    #[serde(default)]
    choices: Vec<i32>,
    #[serde(default)]
    requested_from: Option<String>,
    #[serde(default)]
    created_at: u64,
    #[serde(default)]
    expires_at: u64,
}

impl SignInRequest {
    pub const APP_PORTAL: &'static str = "portal";
    pub const APP_ADMIN: &'static str = "admin";
    pub const CODE_NAMESPACE: &'static str = "signin";
    pub const CODE_VERSION: u32 = 1;

    pub fn code(request_id: &str) -> String {
        format!(
            "boson:{}:{}:{}",
            Self::CODE_NAMESPACE,
            Self::CODE_VERSION,
            request_id
        )
    }

    pub fn parse_code(text: &str) -> Option<String> {
        text.trim()
            .strip_prefix("boson:signin:1:")
            .filter(|request_id| !request_id.is_empty() && !request_id.contains(':'))
            .map(str::to_owned)
    }

    pub fn request_id(&self) -> &str {
        &self.request_id
    }

    pub fn app(&self) -> &str {
        &self.app
    }

    pub fn choices(&self) -> &[i32] {
        &self.choices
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
