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

use boson_api::{
    signature::KeyPair as SignKeyPair,
    Id,
};

/// Result of `finish_device_registration`.
pub struct DeviceApproval {
    user_id: Id,
    user_key: Option<SignKeyPair>,
}

impl fmt::Debug for DeviceApproval {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceApproval")
            .field("user_id", &self.user_id)
            .field("has_user_key", &self.user_key.is_some())
            .finish()
    }
}

impl DeviceApproval {
    pub(crate) fn new(user_id: Id, user_key: Option<SignKeyPair>) -> Self {
        Self { user_id, user_key }
    }

    pub fn user_id(&self) -> &Id {
        &self.user_id
    }

    pub fn user_key(&self) -> Option<&SignKeyPair> {
        self.user_key.as_ref()
    }
}
