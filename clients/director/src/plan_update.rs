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


#[derive(Clone, Debug, Default)]
pub struct PlanUpdate {
    fields: Map<String, Value>,
}

impl PlanUpdate {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn name(mut self, name: impl Into<String>) -> Self {
        self.fields
            .insert("name".into(), Value::String(name.into()));
        self
    }

    pub fn description(mut self, description: impl Into<String>) -> Self {
        self.fields
            .insert("description".into(), Value::String(description.into()));
        self
    }

    pub fn detail(mut self, detail: impl Into<String>) -> Self {
        self.fields
            .insert("detail".into(), Value::String(detail.into()));
        self
    }

    pub fn price(mut self, price: f64) -> Self {
        self.fields.insert("price".into(), Value::from(price));
        self
    }

    pub fn annually_discount(mut self, discount: f64) -> Self {
        self.fields
            .insert("annuallyDiscount".into(), Value::from(discount));
        self
    }

    pub fn active(mut self, active: bool) -> Self {
        self.fields.insert("active".into(), Value::Bool(active));
        self
    }

    pub fn is_empty(&self) -> bool {
        self.fields.is_empty()
    }

    pub(crate) fn fields(&self) -> Value {
        Value::Object(self.fields.clone())
    }
}
