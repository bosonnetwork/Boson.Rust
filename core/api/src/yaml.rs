// Copyright (c) 2026 -      bosonnetwork.io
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

//! YAML encoding and decoding helpers backed by `serde-saphyr`.

use std::{error::Error as StdError, fmt, io::Read};

use serde::{Deserialize, Serialize, de::DeserializeOwned};

/// Error returned by YAML serialization or deserialization.
#[derive(Debug)]
pub struct Error {
    inner: ErrorKind,
}

#[derive(Debug)]
enum ErrorKind {
    Deserialize(serde_saphyr::Error),
    Serialize(serde_saphyr::SerializeError),
}

impl From<serde_saphyr::Error> for Error {
    fn from(error: serde_saphyr::Error) -> Self {
        Self {
            inner: ErrorKind::Deserialize(error),
        }
    }
}

impl From<serde_saphyr::SerializeError> for Error {
    fn from(error: serde_saphyr::SerializeError) -> Self {
        Self {
            inner: ErrorKind::Serialize(error),
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.inner {
            ErrorKind::Deserialize(err) => fmt::Display::fmt(err, f),
            ErrorKind::Serialize(err) => fmt::Display::fmt(err, f),
        }
    }
}

impl StdError for Error {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        match &self.inner {
            ErrorKind::Deserialize(err) => Some(err),
            ErrorKind::Serialize(err) => Some(err),
        }
    }
}

/// Deserializes a value of type `T` from a single YAML document string.
pub fn from_str<'de, T: Deserialize<'de>>(input: &'de str) -> Result<T, Error> {
    Ok(serde_saphyr::from_str(input)?)
}

/// Deserializes a value of type `T` from a UTF-8 YAML byte slice.
pub fn from_slice<'de, T: Deserialize<'de>>(slice: &'de [u8]) -> Result<T, Error> {
    Ok(serde_saphyr::from_slice(slice)?)
}

/// Deserializes a value of type `T` from an I/O reader containing a YAML document.
pub fn from_reader<R: Read, T: DeserializeOwned>(reader: R) -> Result<T, Error> {
    Ok(serde_saphyr::from_reader(reader)?)
}

/// Serializes `value` into a YAML string.
pub fn to_string<T: Serialize>(value: &T) -> Result<String, Error> {
    Ok(serde_saphyr::to_string(value)?)
}

/// Serializes `value` into a UTF-8 YAML byte vector.
pub fn to_vec<T: Serialize>(value: &T) -> Result<Vec<u8>, Error> {
    Ok(serde_saphyr::to_string(value)?.into_bytes())
}

#[cfg(test)]
mod tests {
    use std::error::Error as _;

    use super::*;

    #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
    struct Sample {
        name: String,
        port: u16,
        enabled: bool,
    }

    #[test]
    fn round_trip_str_slice_and_reader() {
        let original = Sample {
            name: "boson".to_string(),
            port: 39001,
            enabled: true,
        };

        let text = to_string(&original).unwrap();
        let from_text: Sample = from_str(&text).unwrap();
        assert_eq!(from_text, original);

        let bytes = to_vec(&original).unwrap();
        let from_bytes: Sample = from_slice(&bytes).unwrap();
        assert_eq!(from_bytes, original);

        let from_io: Sample = from_reader(bytes.as_slice()).unwrap();
        assert_eq!(from_io, original);
    }

    #[test]
    fn rejects_invalid_duplicate_and_multi_document_yaml() {
        let err = from_str::<Sample>("name: [unterminated").unwrap_err();
        assert!(!err.to_string().is_empty());
        assert!(err.source().is_some());

        let dup = from_str::<Sample>("name: a\nname: b\nport: 1\nenabled: true\n");
        assert!(dup.is_err());

        let multi = from_str::<Sample>(
            "name: a\nport: 1\nenabled: true\n---\nname: b\nport: 2\nenabled: false\n",
        );
        assert!(multi.is_err());
    }
}
