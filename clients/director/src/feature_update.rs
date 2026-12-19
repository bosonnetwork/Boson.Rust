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

use serde_json::{Map, Value};
use std::collections::HashMap;


#[derive(Clone, Debug, Default)]
pub struct FeatureUpdate {
    fields: Map<String, Value>,
}

impl FeatureUpdate {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn service_id(mut self, service_id: impl Into<String>) -> Self {
        self.fields
            .insert("serviceId".into(), Value::String(service_id.into()));
        self
    }

    pub fn feature(mut self, feature: HashMap<String, Value>) -> Self {
        self.fields.insert(
            "feature".into(),
            Value::Object(feature.into_iter().collect()),
        );
        self
    }

    pub fn is_empty(&self) -> bool {
        self.fields.is_empty()
    }

    pub(crate) fn fields(&self) -> Value {
        Value::Object(self.fields.clone())
    }
}
