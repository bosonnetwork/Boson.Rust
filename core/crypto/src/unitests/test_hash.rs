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

use crate::hash;

#[test]
fn sha256_matches_nist_vectors() {
    assert_eq!(
        hex::encode(hash::sha256(b"")),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        hex::encode(hash::sha256(b"abc")),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}

#[test]
fn sha256_slices_matches_concatenated_input() {
    assert_eq!(
        hash::sha256_slices(&[b"a", b"", b"bc"]),
        hash::sha256(b"abc")
    );
    assert_eq!(hash::sha256_slices(&[]), hash::sha256(b""));
}

#[test]
fn sha256_twice_matches_nested_sha256() {
    let once = hash::sha256(b"boson");
    let expected = hash::sha256(&once);
    assert_eq!(hash::sha256_twice(b"boson"), expected);
    assert_eq!(hash::sha256_twice_slices(&[b"bo", b"", b"son"]), expected);
}

#[test]
fn streaming_sha256_matches_one_shot_and_supports_reset_and_clone() {
    let mut hasher = hash::Sha256::new();
    hasher.update(b"a").update(b"").update(b"bc");
    let cloned = hasher.clone();
    assert_eq!(cloned.finalize(), hash::sha256(b"abc"));

    let digest = hasher.finalize_reset();
    assert_eq!(digest, hash::sha256(b"abc"));

    // After finalize_reset, the hasher starts fresh.
    hasher.update(b"boson");
    assert_eq!(hasher.finalize(), hash::sha256(b"boson"));

    let default_hasher = hash::Sha256::default();
    assert_eq!(format!("{default_hasher:?}"), "Sha256 { .. }");
    assert_eq!(default_hasher.finalize(), hash::sha256(b""));
}
