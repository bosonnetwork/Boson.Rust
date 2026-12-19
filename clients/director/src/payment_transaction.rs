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

use serde_json::{json, Value};


#[derive(Clone, Debug, PartialEq)]
pub struct PaymentTransaction {
    network: String,
    token: String,
    token_amount: f64,
    wallet_from: String,
    wallet_to: String,
    transaction_id: String,
}

impl PaymentTransaction {
    pub fn new(
        network: impl Into<String>,
        token: impl Into<String>,
        token_amount: f64,
        wallet_from: impl Into<String>,
        wallet_to: impl Into<String>,
        transaction_id: impl Into<String>,
    ) -> Self {
        Self {
            network: network.into(),
            token: token.into(),
            token_amount,
            wallet_from: wallet_from.into(),
            wallet_to: wallet_to.into(),
            transaction_id: transaction_id.into(),
        }
    }

    pub fn network(&self) -> &str {
        &self.network
    }

    pub fn token(&self) -> &str {
        &self.token
    }

    pub fn token_amount(&self) -> f64 {
        self.token_amount
    }

    pub fn wallet_from(&self) -> &str {
        &self.wallet_from
    }

    pub fn wallet_to(&self) -> &str {
        &self.wallet_to
    }

    pub fn transaction_id(&self) -> &str {
        &self.transaction_id
    }

    pub(crate) fn fields(&self) -> Value {
        json!({
            "network": self.network,
            "token": self.token,
            "tokenAmount": self.token_amount,
            "walletFrom": self.wallet_from,
            "walletTo": self.wallet_to,
            "transactionId": self.transaction_id,
        })
    }
}
