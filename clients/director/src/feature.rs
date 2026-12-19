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
use serde_json::Value;
use std::collections::HashMap;


#[derive(Clone, Debug, Deserialize)]
pub struct Feature {
    #[serde(default)]
    id: i32,
    #[serde(default, rename = "planId")]
    plan_id: i32,
    #[serde(default, rename = "planName")]
    plan_name: Option<String>,
    #[serde(default, rename = "serviceId")]
    service_id: String,
    #[serde(default)]
    feature: HashMap<String, Value>,
    #[serde(default, rename = "createdAt")]
    created_at: u64,
    #[serde(default, rename = "updatedAt")]
    updated_at: u64,
}

impl Feature {
    pub fn id(&self) -> i32 {
        self.id
    }

    pub fn plan_id(&self) -> i32 {
        self.plan_id
    }

    pub fn plan_name(&self) -> Option<&str> {
        self.plan_name.as_deref()
    }

    pub fn service_id(&self) -> &str {
        &self.service_id
    }

    pub fn feature(&self) -> &HashMap<String, Value> {
        &self.feature
    }

    pub fn created_at(&self) -> u64 {
        self.created_at
    }

    pub fn updated_at(&self) -> u64 {
        self.updated_at
    }
}
