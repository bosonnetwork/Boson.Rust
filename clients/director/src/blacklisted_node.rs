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
pub struct BlacklistedNode {
    #[serde(default)]
    id: u64,
    #[serde(default, rename = "nodeId")]
    node_id: Option<Id>,
    #[serde(default, rename = "nodeHost")]
    node_host: Option<String>,
    #[serde(default)]
    auto: bool,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default, rename = "createdAt")]
    created_at: u64,
    #[serde(default, rename = "updatedAt")]
    updated_at: u64,
}

impl BlacklistedNode {
    pub fn id(&self) -> u64 {
        self.id
    }

    pub fn node_id(&self) -> Option<&Id> {
        self.node_id.as_ref()
    }

    pub fn node_host(&self) -> Option<&str> {
        self.node_host.as_deref()
    }

    pub fn is_auto(&self) -> bool {
        self.auto
    }

    pub fn reason(&self) -> Option<&str> {
        self.reason.as_deref()
    }

    pub fn created_at(&self) -> u64 {
        self.created_at
    }

    pub fn updated_at(&self) -> u64 {
        self.updated_at
    }
}
