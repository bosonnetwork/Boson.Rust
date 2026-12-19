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

use serde::Deserialize;

use crate::*;
use boson_api::Id;

/// Where the relationship with another node stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FederatedNodeState {
    Active,
    Suspended,
    PendingOut,
    PendingIn,
    Declined,
}

impl FederatedNodeState {
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "active" => Some(Self::Active),
            "suspended" => Some(Self::Suspended),
            "pending_out" => Some(Self::PendingOut),
            "pending_in" => Some(Self::PendingIn),
            "declined" => Some(Self::Declined),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Suspended => "suspended",
            Self::PendingOut => "pending_out",
            Self::PendingIn => "pending_in",
            Self::Declined => "declined",
        }
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct FederatedNode {
    #[serde(rename = "nodeId")]
    id: Id,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    origin: Option<String>,
    #[serde(default)]
    note: Option<String>,
    #[serde(default)]
    admission: Option<String>,
    #[serde(default)]
    reach: Option<String>,
    #[serde(default)]
    created_at: u64,
    #[serde(default)]
    updated_at: u64,
    #[serde(default)]
    health: Option<FederatedNodeHealth>,
}

impl FederatedNode {
    pub fn id(&self) -> &Id {
        &self.id
    }

    pub fn state(&self) -> Option<FederatedNodeState> {
        self.state.as_deref().and_then(FederatedNodeState::parse)
    }

    pub fn state_str(&self) -> Option<&str> {
        self.state.as_deref()
    }

    pub fn origin(&self) -> Option<&str> {
        self.origin.as_deref()
    }

    pub fn note(&self) -> Option<&str> {
        self.note.as_deref()
    }

    pub fn admission(&self) -> Option<AdmissionReason> {
        self.admission.as_deref().and_then(AdmissionReason::parse)
    }

    pub fn is_admitted(&self) -> bool {
        self.admission()
            .map(|reason| reason.decision() == AdmissionDecision::Allow)
            .unwrap_or(false)
    }

    pub fn reach(&self) -> Option<AdmissionReason> {
        self.reach.as_deref().and_then(AdmissionReason::parse)
    }

    pub fn created_at(&self) -> u64 {
        self.created_at
    }

    pub fn updated_at(&self) -> u64 {
        self.updated_at
    }

    pub fn health(&self) -> Option<&FederatedNodeHealth> {
        self.health.as_ref()
    }
}
