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


/// Pending sign-in request. Holds the secret needed by `finish_sign_in`.
pub struct PendingSignIn {
    request_id: String,
    number: u32,
    secret: Vec<u8>,
}

impl fmt::Debug for PendingSignIn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingSignIn")
            .field("request_id", &self.request_id)
            .field("number", &self.number)
            .finish()
    }
}

impl PendingSignIn {
    pub(crate) fn new(request_id: String, number: u32, secret: Vec<u8>) -> Self {
        Self {
            request_id,
            number,
            secret,
        }
    }

    pub fn request_id(&self) -> &str {
        &self.request_id
    }

    pub fn code(&self) -> String {
        format!("boson:signin:1:{}", self.request_id)
    }

    pub fn number(&self) -> u32 {
        self.number
    }

    pub(crate) fn secret(&self) -> &[u8] {
        &self.secret
    }
}
