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

use crate::*;
use boson_api::{
    cryptobox,
    signature::KeyPair as SignKeyPair,
    Id,
};

/// Stateful result of `request_device_registration`.
///
/// It carries the private device key and sealing key needed to finish pairing. Those fields are
/// intentionally not serialized through the public JSON bridge.
pub struct DeviceRegistration {
    registration_id: String,
    device_id: Id,
    device_key: SignKeyPair,
    sealing_key: cryptobox::KeyPair,
    pairing_code: PairingCode,
    wants_user_key: bool,
}

impl fmt::Debug for DeviceRegistration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceRegistration")
            .field("registration_id", &self.registration_id)
            .field("device_id", &self.device_id)
            .field("pairing_code", &self.pairing_code.to_string())
            .field("wants_user_key", &self.wants_user_key)
            .finish()
    }
}

impl DeviceRegistration {
    pub(crate) fn new(
        registration_id: String,
        device_id: Id,
        device_key: SignKeyPair,
        sealing_key: cryptobox::KeyPair,
        pairing_code: PairingCode,
        wants_user_key: bool,
    ) -> Self {
        Self {
            registration_id,
            device_id,
            device_key,
            sealing_key,
            pairing_code,
            wants_user_key,
        }
    }

    pub fn registration_id(&self) -> &str {
        &self.registration_id
    }

    pub fn device_id(&self) -> &Id {
        &self.device_id
    }

    pub fn pairing_code(&self) -> &PairingCode {
        &self.pairing_code
    }

    pub fn wants_user_key(&self) -> bool {
        self.wants_user_key
    }

    pub(crate) fn device_key(&self) -> &SignKeyPair {
        &self.device_key
    }

    pub(crate) fn sealing_key(&self) -> &cryptobox::KeyPair {
        &self.sealing_key
    }
}
