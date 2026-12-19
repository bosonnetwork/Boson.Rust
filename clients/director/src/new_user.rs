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

use boson_api::Id;

#[derive(Clone, Debug)]
pub struct NewUser {
    user_id: Id,
    passphrase: String,
    name: Option<String>,
    email: Option<String>,
    bio: Option<String>,
    admin: bool,
}

impl NewUser {
    pub fn new(user_id: Id, passphrase: impl Into<String>) -> Self {
        Self {
            user_id,
            passphrase: passphrase.into(),
            name: None,
            email: None,
            bio: None,
            admin: false,
        }
    }

    pub fn name(mut self, name: impl Into<String>) -> Self {
        self.name = Some(name.into());
        self
    }

    pub fn email(mut self, email: impl Into<String>) -> Self {
        self.email = Some(email.into());
        self
    }

    pub fn bio(mut self, bio: impl Into<String>) -> Self {
        self.bio = Some(bio.into());
        self
    }

    pub fn admin(mut self, admin: bool) -> Self {
        self.admin = admin;
        self
    }

    pub fn user_id(&self) -> &Id {
        &self.user_id
    }

    pub(crate) fn fields(&self) -> Value {
        let mut body = Map::new();
        body.insert("userId".into(), Value::String(self.user_id.to_base58()));
        body.insert("passphrase".into(), Value::String(self.passphrase.clone()));
        body.insert("admin".into(), Value::Bool(self.admin));
        if let Some(name) = &self.name {
            body.insert("userName".into(), Value::String(name.clone()));
        }
        if let Some(email) = &self.email {
            body.insert("email".into(), Value::String(email.clone()));
        }
        if let Some(bio) = &self.bio {
            body.insert("bio".into(), Value::String(bio.clone()));
        }
        Value::Object(body)
    }
}
