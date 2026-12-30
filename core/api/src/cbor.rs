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

//! CBOR encoding, decoding, and dynamic value helpers backed by `ciborium`.

use std::{error::Error as StdError, fmt, io};

use serde::{Serialize, de::DeserializeOwned};

pub use ciborium::value::{Integer, Value};

/// Error returned by CBOR serialization, deserialization, or value conversion.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// Serializing a Rust value into CBOR bytes failed.
    Serialize(ciborium::ser::Error<io::Error>),
    /// Deserializing a Rust value from CBOR bytes failed.
    Deserialize(ciborium::de::Error<io::Error>),
    /// Converting to or from [`Value`] failed.
    Value(ciborium::value::Error),
    /// Input contained unread trailing bytes after the decoded CBOR item.
    TrailingBytes(usize),
}

impl From<ciborium::ser::Error<io::Error>> for Error {
    fn from(error: ciborium::ser::Error<io::Error>) -> Self {
        Self::Serialize(error)
    }
}

impl From<ciborium::de::Error<io::Error>> for Error {
    fn from(error: ciborium::de::Error<io::Error>) -> Self {
        Self::Deserialize(error)
    }
}

impl From<ciborium::value::Error> for Error {
    fn from(error: ciborium::value::Error) -> Self {
        Self::Value(error)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Serialize(err) => fmt::Display::fmt(err, f),
            Self::Deserialize(err) => fmt::Display::fmt(err, f),
            Self::Value(err) => fmt::Display::fmt(err, f),
            Self::TrailingBytes(remaining) => {
                write!(
                    f,
                    "trailing data ({remaining} unread byte(s)) after CBOR item"
                )
            }
        }
    }
}

impl StdError for Error {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        match self {
            Self::Serialize(err) => Some(err),
            Self::Deserialize(err) => Some(err),
            Self::Value(err) => Some(err),
            Self::TrailingBytes(_) => None,
        }
    }
}

/// Serializes `value` into a CBOR byte vector.
pub fn to_vec<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>, Error> {
    let mut buf = Vec::new();
    ciborium::into_writer(value, &mut buf)?;
    Ok(buf)
}

/// Deserializes a value of type `T` from a complete CBOR byte slice.
///
/// Rejects input with unread trailing bytes after the decoded CBOR item.
pub fn from_slice<T: DeserializeOwned>(slice: &[u8]) -> Result<T, Error> {
    let mut cursor = slice;
    let value = ciborium::from_reader(&mut cursor)?;
    if !cursor.is_empty() {
        return Err(Error::TrailingBytes(cursor.len()));
    }
    Ok(value)
}

/// Converts a serializable Rust value into a dynamic CBOR [`Value`].
pub fn to_value<T: Serialize + ?Sized>(value: &T) -> Result<Value, Error> {
    Ok(Value::serialized(value)?)
}

/// Converts a dynamic CBOR [`Value`] into a deserializable Rust value.
pub fn from_value<T: DeserializeOwned>(value: &Value) -> Result<T, Error> {
    Ok(value.deserialized()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_rejects_trailing_bytes() {
        let encoded = to_vec(&vec![1u32, 2, 3]).unwrap();
        let decoded: Vec<u32> = from_slice(&encoded).unwrap();
        assert_eq!(decoded, vec![1, 2, 3]);

        let mut with_trailing = encoded.clone();
        with_trailing.push(0x00);
        let err = from_slice::<Vec<u32>>(&with_trailing).unwrap_err();
        assert!(matches!(err, Error::TrailingBytes(1)));

        let val = to_value(&decoded).unwrap();
        let back: Vec<u32> = from_value(&val).unwrap();
        assert_eq!(back, decoded);
    }
}
