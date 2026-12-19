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
pub struct UserUpdate {
    fields: Map<String, Value>,
}

impl UserUpdate {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn name(mut self, name: impl Into<String>) -> Self {
        self.fields
            .insert("userName".into(), Value::String(name.into()));
        self
    }

    pub fn avatar(mut self, avatar: impl Into<String>) -> Self {
        self.fields
            .insert("avatar".into(), Value::String(avatar.into()));
        self
    }

    pub fn email(mut self, email: impl Into<String>) -> Self {
        self.fields
            .insert("email".into(), Value::String(email.into()));
        self
    }

    pub fn bio(mut self, bio: impl Into<String>) -> Self {
        self.fields.insert("bio".into(), Value::String(bio.into()));
        self
    }

    pub fn clear_bio(mut self) -> Self {
        self.fields.insert("bio".into(), Value::Null);
        self
    }

    pub fn clear_email(mut self) -> Self {
        self.fields.insert("email".into(), Value::Null);
        self
    }

    pub fn clear_avatar(mut self) -> Self {
        self.fields.insert("avatar".into(), Value::Null);
        self
    }

    pub fn admin(mut self, admin: bool) -> Self {
        self.fields.insert("admin".into(), Value::Bool(admin));
        self
    }

    pub fn passphrase(mut self, passphrase: impl Into<String>) -> Self {
        self.fields
            .insert("passphrase".into(), Value::String(passphrase.into()));
        self
    }

    pub fn is_empty(&self) -> bool {
        self.fields.is_empty()
    }

    pub(crate) fn fields(&self) -> Value {
        Value::Object(self.fields.clone())
    }
}
