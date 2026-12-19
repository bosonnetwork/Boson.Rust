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



#[derive(Clone, Debug, Default)]
pub struct FeatureFilter {
    plan_id: Option<i32>,
    plan_name: Option<String>,
    service_id: Option<String>,
}

impl FeatureFilter {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn plan(mut self, plan_id: i32) -> Self {
        self.plan_id = Some(plan_id);
        self.plan_name = None;
        self
    }

    pub fn plan_name(mut self, plan_name: impl Into<String>) -> Self {
        self.plan_name = Some(plan_name.into());
        self.plan_id = None;
        self
    }

    pub fn service(mut self, service_id: impl Into<String>) -> Self {
        self.service_id = Some(service_id.into());
        self
    }

    pub(crate) fn query(&self) -> Vec<(String, String)> {
        let mut query = Vec::new();
        if let Some(plan_id) = self.plan_id {
            query.push(("plan".into(), plan_id.to_string()));
        }
        if let Some(plan_name) = &self.plan_name {
            query.push(("plan".into(), plan_name.clone()));
        }
        if let Some(service_id) = &self.service_id {
            query.push(("service".into(), service_id.clone()));
        }
        query
    }
}
