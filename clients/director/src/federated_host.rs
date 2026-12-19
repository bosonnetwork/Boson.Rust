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
pub struct FederatedHost {
    #[serde(default)]
    host: Option<String>,
    #[serde(default)]
    verified_nodes: i32,
    #[serde(default)]
    failed_nodes: i32,
    #[serde(default)]
    not_federating_nodes: i32,
    #[serde(default)]
    last_checked_at: u64,
}

impl FederatedHost {
    pub fn host(&self) -> Option<&str> {
        self.host.as_deref()
    }

    pub fn verified_nodes(&self) -> i32 {
        self.verified_nodes
    }

    pub fn failed_nodes(&self) -> i32 {
        self.failed_nodes
    }

    pub fn not_federating_nodes(&self) -> i32 {
        self.not_federating_nodes
    }

    pub fn last_checked_at(&self) -> u64 {
        self.last_checked_at
    }
}
