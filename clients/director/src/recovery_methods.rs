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



#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RecoveryMethods {
    oauth: i32,
    passkeys: i32,
    recovery_codes: i32,
}

impl RecoveryMethods {
    pub fn new(oauth: i32, passkeys: i32, recovery_codes: i32) -> Self {
        Self {
            oauth,
            passkeys,
            recovery_codes,
        }
    }

    pub fn oauth(&self) -> i32 {
        self.oauth
    }

    pub fn passkeys(&self) -> i32 {
        self.passkeys
    }

    pub fn recovery_codes(&self) -> i32 {
        self.recovery_codes
    }

    pub fn any(&self) -> bool {
        self.oauth > 0 || self.passkeys > 0 || self.recovery_codes > 0
    }
}
