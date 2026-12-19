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
use boson_api::Id;

#[derive(Clone, Debug)]
pub struct NewPayment {
    user_id: Id,
    subscription_id: u64,
    intent: PaymentIntent,
    billing_cycles: i32,
    old_plan_id: i32,
    new_plan_id: i32,
    amount: f64,
    currency: String,
    status: PaymentStatus,
    network: Option<String>,
    token: Option<String>,
    token_amount: Option<f64>,
    wallet_to: Option<String>,
    wallet_from: Option<String>,
    transaction_id: Option<String>,
}

impl NewPayment {
    pub fn subscription(
        user_id: Id,
        subscription_id: u64,
        billing_cycles: i32,
        amount: f64,
        currency: impl Into<String>,
    ) -> Self {
        Self {
            user_id,
            subscription_id,
            intent: PaymentIntent::Subscription,
            billing_cycles,
            old_plan_id: 0,
            new_plan_id: 0,
            amount,
            currency: currency.into(),
            status: PaymentStatus::Unpaid,
            network: None,
            token: None,
            token_amount: None,
            wallet_to: None,
            wallet_from: None,
            transaction_id: None,
        }
    }

    pub fn renewal(
        user_id: Id,
        subscription_id: u64,
        billing_cycles: i32,
        amount: f64,
        currency: impl Into<String>,
    ) -> Self {
        let mut payment =
            Self::subscription(user_id, subscription_id, billing_cycles, amount, currency);
        payment.intent = PaymentIntent::Renewal;
        payment
    }

    pub fn upgrade(
        user_id: Id,
        subscription_id: u64,
        old_plan_id: i32,
        new_plan_id: i32,
        amount: f64,
        currency: impl Into<String>,
    ) -> Self {
        let mut payment = Self::subscription(user_id, subscription_id, 0, amount, currency);
        payment.intent = PaymentIntent::Upgrade;
        payment.old_plan_id = old_plan_id;
        payment.new_plan_id = new_plan_id;
        payment
    }

    pub fn status(mut self, status: PaymentStatus) -> Self {
        self.status = status;
        self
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
        body.insert("userId".into(), Value::String(self.user_id.to_base58()));
        body.insert("subscriptionId".into(), Value::from(self.subscription_id));
        body.insert(
            "intent".into(),
            Value::String(match self.intent {
                PaymentIntent::Subscription => "subscription".into(),
                PaymentIntent::Renewal => "renewal".into(),
                PaymentIntent::Upgrade => "upgrade".into(),
            }),
        );
        body.insert("billingCycles".into(), Value::from(self.billing_cycles));
        body.insert("oldPlanId".into(), Value::from(self.old_plan_id));
        body.insert("newPlanId".into(), Value::from(self.new_plan_id));
        body.insert("amount".into(), Value::from(self.amount));
        body.insert("currency".into(), Value::String(self.currency.clone()));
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
