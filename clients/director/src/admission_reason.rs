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


use crate::*;

/// Reason a federation decision was made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdmissionReason {
    Open,
    Active,
    Pending,
    NoRelationship,
    Declined,
    NotFederating,
    Suspended,
    Blocked,
    Disabled,
    UnknownPeer,
    UnverifiedPeer,
}

impl AdmissionReason {
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_uppercase().as_str() {
            "OPEN" => Some(Self::Open),
            "ACTIVE" => Some(Self::Active),
            "PENDING" => Some(Self::Pending),
            "NO_RELATIONSHIP" => Some(Self::NoRelationship),
            "DECLINED" => Some(Self::Declined),
            "NOT_FEDERATING" => Some(Self::NotFederating),
            "SUSPENDED" => Some(Self::Suspended),
            "BLOCKED" => Some(Self::Blocked),
            "DISABLED" => Some(Self::Disabled),
            "UNKNOWN_PEER" => Some(Self::UnknownPeer),
            "UNVERIFIED_PEER" => Some(Self::UnverifiedPeer),
            _ => None,
        }
    }

    pub fn decision(&self) -> AdmissionDecision {
        match self {
            Self::Open | Self::Active => AdmissionDecision::Allow,
            Self::Pending => AdmissionDecision::Pending,
            _ => AdmissionDecision::Deny,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Open => "OPEN",
            Self::Active => "ACTIVE",
            Self::Pending => "PENDING",
            Self::NoRelationship => "NO_RELATIONSHIP",
            Self::Declined => "DECLINED",
            Self::NotFederating => "NOT_FEDERATING",
            Self::Suspended => "SUSPENDED",
            Self::Blocked => "BLOCKED",
            Self::Disabled => "DISABLED",
            Self::UnknownPeer => "UNKNOWN_PEER",
            Self::UnverifiedPeer => "UNVERIFIED_PEER",
        }
    }
}
