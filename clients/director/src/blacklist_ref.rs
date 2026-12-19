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


use boson_api::Id;

#[derive(Clone, Debug)]
pub enum BlacklistRef {
    Id(u64),
    Node(Id),
    Host(String),
}

impl From<u64> for BlacklistRef {
    fn from(id: u64) -> Self {
        Self::Id(id)
    }
}

impl From<Id> for BlacklistRef {
    fn from(id: Id) -> Self {
        Self::Node(id)
    }
}

impl From<&str> for BlacklistRef {
    fn from(host: &str) -> Self {
        Self::Host(host.to_owned())
    }
}

impl BlacklistRef {
    pub(crate) fn path(&self) -> String {
        match self {
            Self::Id(id) => id.to_string(),
            Self::Node(id) => id.to_base58(),
            Self::Host(host) => crate::admin_plan_ref::percent_encode(host),
        }
    }
}
