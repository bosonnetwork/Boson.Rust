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

//! The registration proof of work, as the Java SDK's `io.bosonnetwork.crypto.pow` (see the
//! Director's RegistrationPoW document): an Equihash puzzle bound to a super node and an identity,
//! plus an effort target on top of it.
//!
//! - [`equihash`]: the memory-hard puzzle (Java `Equihash`).
//! - [`proof_of_work`]: the puzzle seed, effort and signing message (Java `ProofOfWork`).
//! - [`registration`]: what a client solves and signs for a registration request (Java
//!   `RegistrationPowClient`).
//!
//! The challenge token itself (Java `PowChallenge`) is opaque to clients: they echo it back as received.

pub mod equihash;
pub mod proof_of_work;
pub mod registration;
