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

use std::fmt;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Avatar {
    pub content_type: String,
    pub data: Vec<u8>,
    pub e_tag: Option<String>,
    pub last_modified: Option<String>,
}

impl Avatar {
    pub fn new(content_type: String, data: Vec<u8>) -> Self {
        Self {
            content_type,
            data,
            e_tag: None,
            last_modified: None,
        }
    }

    /// Restores an avatar together with the validators it was downloaded with.
    pub fn of(
        content_type: impl Into<String>,
        data: Vec<u8>,
        e_tag: Option<String>,
        last_modified: Option<String>,
    ) -> Self {
        Self {
            content_type: content_type.into(),
            data,
            e_tag,
            last_modified,
        }
    }

    pub fn content_type(&self) -> &str {
        self.content_type.as_str()
    }

    pub fn data(&self) -> &[u8] {
        &self.data
    }

    pub fn e_tag(&self) -> Option<&str> {
        self.e_tag.as_deref()
    }

    pub fn get_e_tag(&self) -> Option<&str> {
        self.e_tag.as_deref()
    }

    pub fn last_modified(&self) -> Option<&str> {
        self.last_modified.as_deref()
    }

    pub fn get_last_modified(&self) -> Option<&str> {
        self.last_modified.as_deref()
    }

    pub fn has_validators(&self) -> bool {
        self.e_tag.is_some() || self.last_modified.is_some()
    }
}

impl fmt::Display for Avatar {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Avatar {{ content_type: {}, size: {}, last_modified: {:?} }}",
            self.content_type,
            self.data.len(),
            self.last_modified
        )
    }
}
