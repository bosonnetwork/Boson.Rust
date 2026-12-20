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

//! Cryptographic hashing helpers, mirroring the SHA-256 operations of the Java SDK's `Hash`.

use std::fmt;

use sha2::{Digest, Sha256 as InnerSha256};

/// The byte length of a SHA-256 digest.
pub const SHA256_BYTES: usize = 32;

/// Incremental SHA-256 hasher, mirroring Java's `Hash.sha256()` streaming `MessageDigest`.
#[derive(Clone, Default)]
pub struct Sha256(InnerSha256);

impl Sha256 {
    /// Creates a new SHA-256 hasher.
    #[must_use]
    pub fn new() -> Self {
        Self(InnerSha256::new())
    }

    /// Feeds `data` into the digest state and returns `&mut self` for chaining.
    pub fn update(&mut self, data: &[u8]) -> &mut Self {
        self.0.update(data);
        self
    }

    /// Consumes the hasher and returns the 32-byte SHA-256 digest.
    #[must_use]
    pub fn finalize(self) -> [u8; SHA256_BYTES] {
        self.0.finalize().into()
    }

    /// Returns the 32-byte SHA-256 digest and resets the hasher to its initial state.
    #[must_use]
    pub fn finalize_reset(&mut self) -> [u8; SHA256_BYTES] {
        self.0.finalize_reset().into()
    }
}

impl fmt::Debug for Sha256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Sha256 { .. }")
    }
}

/// Computes the SHA-256 digest of `input`.
#[must_use]
pub fn sha256(input: &[u8]) -> [u8; SHA256_BYTES] {
    InnerSha256::digest(input).into()
}

/// Computes the SHA-256 digest of the concatenation of `inputs`.
///
/// Empty slices are skipped, matching the Java SDK's `Hash.sha256(byte[]... inputs)`.
#[must_use]
pub fn sha256_slices(inputs: &[&[u8]]) -> [u8; SHA256_BYTES] {
    let mut hasher = Sha256::new();
    for input in inputs {
        if !input.is_empty() {
            hasher.update(input);
        }
    }
    hasher.finalize()
}

/// Computes the double SHA-256 digest `SHA-256(SHA-256(input))`.
#[must_use]
pub fn sha256_twice(input: &[u8]) -> [u8; SHA256_BYTES] {
    sha256(&sha256(input))
}

/// Computes the double SHA-256 digest of the concatenation of `inputs`.
#[must_use]
pub fn sha256_twice_slices(inputs: &[&[u8]]) -> [u8; SHA256_BYTES] {
    sha256(&sha256_slices(inputs))
}
