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

use serde::{Deserialize, Serialize};
use serde_json::Value;

use boson_api::Id;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "UPPERCASE")]
pub enum PaymentIntent {
    Subscription,
    Renewal,
    Upgrade,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "UPPERCASE")]
pub enum PaymentStatus {
    Unpaid,
    Pending,
    Confirmed,
    Failed,
    Canceled,
    Expired,
    Refunded,
}

impl PaymentStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Unpaid => "unpaid",
            Self::Pending => "pending",
            Self::Confirmed => "confirmed",
            Self::Failed => "failed",
            Self::Canceled => "canceled",
            Self::Expired => "expired",
            Self::Refunded => "refunded",
        }
    }
}

#[derive(Clone, Debug)]
pub struct Payment {
    id: u64,
    user_id: Id,
    subscription_id: u64,
    intent: String,
    billing_cycles: i32,
    old_plan_id: i32,
    new_plan_id: i32,
    amount: f64,
    currency: String,
    status: String,
    payment_method: Option<String>,
    gateway: Option<String>,
    gateway_payment_id: Option<String>,
    gateway_status: Option<String>,
    network: Option<String>,
    token: Option<String>,
    token_amount: Option<f64>,
    wallet_to: Option<String>,
    wallet_from: Option<String>,
    transaction_id: Option<String>,
    confirmed_at: u64,
    expired_at: u64,
    created_at: u64,
    updated_at: u64,
}

impl Payment {
    pub fn id(&self) -> u64 {
        self.id
    }

    pub fn user_id(&self) -> &Id {
        &self.user_id
    }

    pub fn subscription_id(&self) -> u64 {
        self.subscription_id
    }

    pub fn intent(&self) -> &str {
        &self.intent
    }

    pub fn intent_enum(&self) -> Option<PaymentIntent> {
        match self.intent.as_str() {
            "subscription" => Some(PaymentIntent::Subscription),
            "renewal" => Some(PaymentIntent::Renewal),
            "upgrade" => Some(PaymentIntent::Upgrade),
            _ => None,
        }
    }

    pub fn billing_cycles(&self) -> i32 {
        self.billing_cycles
    }

    pub fn old_plan_id(&self) -> i32 {
        self.old_plan_id
    }

    pub fn new_plan_id(&self) -> i32 {
        self.new_plan_id
    }

    pub fn amount(&self) -> f64 {
        self.amount
    }

    pub fn currency(&self) -> &str {
        &self.currency
    }

    pub fn status(&self) -> &str {
        &self.status
    }

    pub fn status_enum(&self) -> Option<PaymentStatus> {
        match self.status.as_str() {
            "unpaid" => Some(PaymentStatus::Unpaid),
            "pending" => Some(PaymentStatus::Pending),
            "confirmed" => Some(PaymentStatus::Confirmed),
            "failed" => Some(PaymentStatus::Failed),
            "canceled" => Some(PaymentStatus::Canceled),
            "expired" => Some(PaymentStatus::Expired),
            "refunded" => Some(PaymentStatus::Refunded),
            _ => None,
        }
    }

    pub fn payment_method(&self) -> Option<&str> {
        self.payment_method.as_deref()
    }

    pub fn gateway(&self) -> Option<&str> {
        self.gateway.as_deref()
    }

    pub fn gateway_payment_id(&self) -> Option<&str> {
        self.gateway_payment_id.as_deref()
    }

    pub fn gateway_status(&self) -> Option<&str> {
        self.gateway_status.as_deref()
    }

    pub fn network(&self) -> Option<&str> {
        self.network.as_deref()
    }

    pub fn token(&self) -> Option<&str> {
        self.token.as_deref()
    }

    pub fn token_amount(&self) -> Option<f64> {
        self.token_amount
    }

    pub fn wallet_to(&self) -> Option<&str> {
        self.wallet_to.as_deref()
    }

    pub fn wallet_from(&self) -> Option<&str> {
        self.wallet_from.as_deref()
    }

    pub fn transaction_id(&self) -> Option<&str> {
        self.transaction_id.as_deref()
    }

    pub fn confirmed_at(&self) -> u64 {
        self.confirmed_at
    }

    pub fn expired_at(&self) -> u64 {
        self.expired_at
    }

    pub fn created_at(&self) -> u64 {
        self.created_at
    }

    pub fn updated_at(&self) -> u64 {
        self.updated_at
    }
}

impl<'de> Deserialize<'de> for Payment {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let value = Value::deserialize(deserializer)?;
        let id = value
            .get("id")
            .and_then(Value::as_u64)
            .ok_or_else(|| serde::de::Error::missing_field("id"))?;
        let user_id = value
            .get("userId")
            .and_then(Value::as_str)
            .ok_or_else(|| serde::de::Error::missing_field("userId"))?
            .parse::<Id>()
            .map_err(serde::de::Error::custom)?;
        let number = |name: &str| value.get(name).and_then(Value::as_u64).unwrap_or(0);
        let integer = |name: &str| value.get(name).and_then(Value::as_i64).unwrap_or(0) as i32;
        let text = |name: &str| value.get(name).and_then(Value::as_str).map(str::to_owned);
        let decimal = |name: &str| value.get(name).and_then(Value::as_f64);
        Ok(Self {
            id,
            user_id,
            subscription_id: number("subscriptionId"),
            intent: text("intent").unwrap_or_default().to_ascii_lowercase(),
            billing_cycles: integer("billingCycles"),
            old_plan_id: integer("oldPlanId"),
            new_plan_id: integer("newPlanId"),
            amount: decimal("amount").unwrap_or_default(),
            currency: text("currency").unwrap_or_default(),
            status: text("status").unwrap_or_default().to_ascii_lowercase(),
            payment_method: text("paymentMethod"),
            gateway: text("gateway"),
            gateway_payment_id: text("gatewayPaymentId"),
            gateway_status: text("gatewayStatus"),
            network: text("network"),
            token: text("token"),
            token_amount: decimal("tokenAmount"),
            wallet_to: text("walletTo"),
            wallet_from: text("walletFrom"),
            transaction_id: text("transactionId"),
            confirmed_at: number("confirmedAt"),
            expired_at: number("expiredAt"),
            created_at: number("createdAt"),
            updated_at: number("updatedAt"),
        })
    }
}
