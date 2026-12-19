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

use crate::*;

#[derive(Clone, Debug)]
pub struct PaymentUpdate {
    status: PaymentStatus,
    network: Option<String>,
    token: Option<String>,
    token_amount: Option<f64>,
    wallet_to: Option<String>,
    wallet_from: Option<String>,
    transaction_id: Option<String>,
}

impl PaymentUpdate {
    pub fn new(status: PaymentStatus) -> Self {
        Self {
            status,
            network: None,
            token: None,
            token_amount: None,
            wallet_to: None,
            wallet_from: None,
            transaction_id: None,
        }
    }

    pub fn network(mut self, network: impl Into<String>) -> Self {
        self.network = Some(network.into());
        self
    }

    pub fn token(mut self, token: impl Into<String>) -> Self {
        self.token = Some(token.into());
        self
    }

    pub fn token_amount(mut self, amount: f64) -> Self {
        self.token_amount = Some(amount);
        self
    }

    pub fn wallet_to(mut self, wallet: impl Into<String>) -> Self {
        self.wallet_to = Some(wallet.into());
        self
    }

    pub fn wallet_from(mut self, wallet: impl Into<String>) -> Self {
        self.wallet_from = Some(wallet.into());
        self
    }

    pub fn transaction_id(mut self, id: impl Into<String>) -> Self {
        self.transaction_id = Some(id.into());
        self
    }

    pub(crate) fn fields(&self) -> Value {
        let mut body = Map::new();
        body.insert(
            "status".into(),
            Value::String(self.status.as_str().to_owned()),
        );
        for (key, value) in [
            ("network", self.network.as_ref().map(|v| v.as_str())),
            ("token", self.token.as_ref().map(|v| v.as_str())),
            ("walletTo", self.wallet_to.as_ref().map(|v| v.as_str())),
            ("walletFrom", self.wallet_from.as_ref().map(|v| v.as_str())),
            (
                "transactionId",
                self.transaction_id.as_ref().map(|v| v.as_str()),
            ),
        ] {
            if let Some(value) = value {
                body.insert(key.into(), Value::String(value.to_owned()));
            }
        }
        if let Some(value) = self.token_amount {
            body.insert("tokenAmount".into(), Value::from(value));
        }
        Value::Object(body)
    }
}
