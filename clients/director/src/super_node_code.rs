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

use std::{fmt, str::FromStr};
use url::Url;

use boson_api::Id;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SuperNodeCode {
    node_id: Id,
    url: String,
}

impl SuperNodeCode {
    pub const NAMESPACE: &'static str = "supernode";
    pub const VERSION: u32 = 1;

    pub fn of(node_id: Id, url: impl Into<String>) -> Result<Self, String> {
        let url = url.into();
        let normalized = check_supernode_url(&url)?;
        Ok(Self {
            node_id,
            url: normalized,
        })
    }

    pub fn parse(text: &str) -> Option<Self> {
        let rest = text.trim().strip_prefix("boson:supernode:1:")?;
        let (node_id, url) = rest.split_once(':')?;
        let node_id = Id::from_str(node_id).ok()?;
        let url = check_supernode_url(url).ok()?;
        Some(Self { node_id, url })
    }

    pub fn node_id(&self) -> &Id {
        &self.node_id
    }

    pub fn url(&self) -> &str {
        &self.url
    }
}

fn check_supernode_url(url: &str) -> Result<String, String> {
    let parsed = Url::parse(url).map_err(|error| format!("Invalid URL: {error}"))?;
    if !matches!(parsed.scheme(), "http" | "https")
        || parsed.host_str().is_none()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err(format!("Not a Director URL: {url}"));
    }
    Ok(url.trim_end_matches('/').to_owned())
}

impl fmt::Display for SuperNodeCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "boson:{}:{}:{}:{}",
            Self::NAMESPACE,
            Self::VERSION,
            self.node_id,
            self.url
        )
    }
}
