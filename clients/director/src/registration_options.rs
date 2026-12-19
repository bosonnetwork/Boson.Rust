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

use serde::{Deserialize, Serialize};


/// Registration policy returned by `get_registration_options`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RegistrationOptions {
    policy: String,
    #[serde(rename = "proofOfWork")]
    proof_of_work: bool,
    oauth: bool,
}

impl RegistrationOptions {
    pub fn policy(&self) -> &str {
        &self.policy
    }

    pub fn proof_of_work_enabled(&self) -> bool {
        self.proof_of_work
    }

    /// Java-compatible alias for [`RegistrationOptions::proof_of_work_enabled`].
    pub fn is_proof_of_work_enabled(&self) -> bool {
        self.proof_of_work
    }

    pub fn oauth_enabled(&self) -> bool {
        self.oauth
    }

    /// Java-compatible alias for [`RegistrationOptions::oauth_enabled`].
    pub fn is_oauth_enabled(&self) -> bool {
        self.oauth
    }
}
