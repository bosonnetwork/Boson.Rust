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
use std::collections::HashMap;

use crate::*;
use boson_api::Id;

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct FederatedNodeHealth {
    #[serde(rename = "nodeId")]
    node_id: Id,
    #[serde(default)]
    last_seen_at: u64,
    #[serde(default)]
    last_success_at: u64,
    #[serde(default)]
    last_failure_at: u64,
    #[serde(default)]
    last_failure: Option<String>,
    #[serde(default)]
    last_failure_detail: Option<String>,
    #[serde(default)]
    consecutive_failures: i32,
    #[serde(default)]
    last_hour: HashMap<String, i32>,
    #[serde(default)]
    demand: i32,
    #[serde(default)]
    last_demand_at: u64,
    #[serde(default)]
    last_demand_reason: Option<String>,
    #[serde(default)]
    proposable: bool,
}

impl FederatedNodeHealth {
    pub fn node_id(&self) -> &Id {
        &self.node_id
    }

    pub fn last_seen_at(&self) -> u64 {
        self.last_seen_at
    }

    pub fn last_success_at(&self) -> u64 {
        self.last_success_at
    }

    pub fn last_failure_at(&self) -> u64 {
        self.last_failure_at
    }

    pub fn last_failure(&self) -> Option<FederationOutcome> {
        self.last_failure
            .as_deref()
            .and_then(FederationOutcome::parse)
    }

    pub fn last_failure_detail(&self) -> Option<&str> {
        self.last_failure_detail.as_deref()
    }

    pub fn consecutive_failures(&self) -> i32 {
        self.consecutive_failures
    }

    pub fn is_failing(&self) -> bool {
        self.consecutive_failures > 0
    }

    pub fn last_hour(&self) -> &HashMap<String, i32> {
        &self.last_hour
    }

    pub fn demand(&self) -> i32 {
        self.demand
    }

    pub fn last_demand_at(&self) -> u64 {
        self.last_demand_at
    }

    pub fn last_demand_reason(&self) -> Option<AdmissionReason> {
        self.last_demand_reason
            .as_deref()
            .and_then(AdmissionReason::parse)
    }

    pub fn is_proposable(&self) -> bool {
        self.proposable
    }
}
