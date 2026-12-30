// Copyright (c) 2026 bosonnetwork.io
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

//! Per-node publish outcome returned by [`crate::Node::store_value`] and
//! [`crate::Node::announce_peer`].

use std::fmt;

use serde::{
    Deserialize, Serialize,
    de::{self, Deserializer, Visitor},
    ser::Serializer,
};

use crate::Id;

/// Overall status of a DHT publish operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AnnounceStatus {
    /// Every target node acknowledged the write.
    Success,
    /// At least one target node acknowledged the write and at least one did not.
    PartialSuccess,
    /// No target nodes were found to write to (not reported as an error).
    NoTargets,
    /// Target nodes were considered and none acknowledged the write.
    Failed,
}

impl fmt::Display for AnnounceStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Success => "SUCCESS",
            Self::PartialSuccess => "PARTIAL_SUCCESS",
            Self::NoTargets => "NO_TARGETS",
            Self::Failed => "FAILED",
        })
    }
}

/// How an individual DHT node answered a publish attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AnnounceOutcome {
    /// The node stored the payload and acknowledged the write.
    Acknowledged,
    /// The node answered with a DHT error.
    Refused,
    /// The node never answered before the RPC timeout.
    TimedOut,
    /// The write was never sent or was cancelled before a reply could arrive.
    NotSent,
}

impl AnnounceOutcome {
    const fn as_wire_str(self) -> &'static str {
        match self {
            Self::Acknowledged => "acknowledged",
            Self::Refused => "refused",
            Self::TimedOut => "timed_out",
            Self::NotSent => "not_sent",
        }
    }

    fn from_wire_str(raw: &str) -> Option<Self> {
        if raw.eq_ignore_ascii_case("acknowledged") {
            Some(Self::Acknowledged)
        } else if raw.eq_ignore_ascii_case("refused") {
            Some(Self::Refused)
        } else if raw.eq_ignore_ascii_case("timed_out") {
            Some(Self::TimedOut)
        } else if raw.eq_ignore_ascii_case("not_sent") {
            Some(Self::NotSent)
        } else {
            None
        }
    }
}

impl fmt::Display for AnnounceOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Acknowledged => "ACKNOWLEDGED",
            Self::Refused => "REFUSED",
            Self::TimedOut => "TIMED_OUT",
            Self::NotSent => "NOT_SENT",
        })
    }
}

impl Serialize for AnnounceOutcome {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.as_wire_str())
    }
}

impl<'de> Deserialize<'de> for AnnounceOutcome {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct OutcomeVisitor;

        impl Visitor<'_> for OutcomeVisitor {
            type Value = AnnounceOutcome;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("one of acknowledged, refused, timed_out, or not_sent")
            }

            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                AnnounceOutcome::from_wire_str(v)
                    .ok_or_else(|| E::custom(format!("unknown outcome {v}")))
            }
        }

        deserializer.deserialize_str(OutcomeVisitor)
    }
}

/// Wire error code and optional detail explaining why a target did not accept a publish.
///
/// For [`AnnounceOutcome::Refused`], this is a remote peer's unverified claim rather than a
/// trusted finding.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct AnnounceCause {
    code: i32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    message: Option<String>,
}

impl AnnounceCause {
    /// Creates a new [`AnnounceCause`].
    pub fn new(code: i32, message: Option<String>) -> Self {
        Self { code, message }
    }

    /// Returns the numeric DHT error code.
    pub const fn code(&self) -> i32 {
        self.code
    }

    /// Returns the optional accompanying error message.
    pub fn message(&self) -> Option<&str> {
        self.message.as_deref()
    }
}

impl fmt::Display for AnnounceCause {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.message {
            Some(msg) => write!(f, "{}: {}", self.code, msg),
            None => write!(f, "{}", self.code),
        }
    }
}

/// One DHT node's answer to a publish attempt.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct AnnounceTarget {
    #[serde(rename = "id")]
    node_id: Id,
    outcome: AnnounceOutcome,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cause: Option<AnnounceCause>,
}

impl AnnounceTarget {
    /// Creates a new [`AnnounceTarget`].
    pub const fn new(node_id: Id, outcome: AnnounceOutcome, cause: Option<AnnounceCause>) -> Self {
        Self {
            node_id,
            outcome,
            cause,
        }
    }

    /// Returns the target node's Boson [`Id`].
    pub const fn node_id(&self) -> &Id {
        &self.node_id
    }

    /// Returns how the target answered.
    pub const fn outcome(&self) -> AnnounceOutcome {
        self.outcome
    }

    /// Returns the optional cause explaining a refusal or local send failure.
    pub const fn cause(&self) -> Option<&AnnounceCause> {
        self.cause.as_ref()
    }

    /// Returns `true` if this node acknowledged storing the payload.
    pub const fn is_acknowledged(&self) -> bool {
        matches!(self.outcome, AnnounceOutcome::Acknowledged)
    }
}

/// Per-node outcome collected when publishing a value or peer record to the DHT.
///
/// The local node copy is never counted here: [`Self::is_announced`] reports whether at least
/// one remote DHT node accepted the payload. A publish that found no nodes to ask yields
/// [`AnnounceStatus::NoTargets`], which is neither [`Self::is_failure`] nor
/// [`Self::is_announced`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnnounceResult {
    targets: Vec<AnnounceTarget>,
    acknowledged: usize,
}

impl AnnounceResult {
    /// Builds an [`AnnounceResult`] from the collected per-node answers.
    pub fn of(targets: impl IntoIterator<Item = AnnounceTarget>) -> Self {
        let targets: Vec<AnnounceTarget> = targets.into_iter().collect();
        let acknowledged = targets.iter().filter(|t| t.is_acknowledged()).count();
        Self {
            targets,
            acknowledged,
        }
    }

    /// Returns an empty [`AnnounceResult`] with status [`AnnounceStatus::NoTargets`].
    pub const fn empty() -> Self {
        Self {
            targets: Vec::new(),
            acknowledged: 0,
        }
    }

    /// Combines the results of publishing across two address families.
    pub fn merge(a: &Self, b: &Self) -> Self {
        let mut combined = Vec::with_capacity(a.targets.len() + b.targets.len());
        combined.extend(a.targets.iter().cloned());
        combined.extend(b.targets.iter().cloned());
        Self::of(combined)
    }

    /// Returns the aggregate [`AnnounceStatus`].
    pub fn status(&self) -> AnnounceStatus {
        if self.targets.is_empty() {
            AnnounceStatus::NoTargets
        } else if self.acknowledged == 0 {
            AnnounceStatus::Failed
        } else if self.acknowledged == self.targets.len() {
            AnnounceStatus::Success
        } else {
            AnnounceStatus::PartialSuccess
        }
    }

    /// Returns `true` only when target nodes were considered and none accepted the write.
    pub fn is_failure(&self) -> bool {
        self.status() == AnnounceStatus::Failed
    }

    /// Returns the per-node answers collected during the publish.
    pub fn targets(&self) -> &[AnnounceTarget] {
        &self.targets
    }

    /// Returns the number of nodes that acknowledged the write.
    pub const fn acknowledged(&self) -> usize {
        self.acknowledged
    }

    /// Returns `true` if at least one remote node acknowledged the write.
    pub const fn is_announced(&self) -> bool {
        self.acknowledged > 0
    }

    /// Returns the shared refusal cause when every refusing node reported the same error code.
    pub fn unanimous_refusal(&self) -> Option<&AnnounceCause> {
        let mut first: Option<&AnnounceCause> = None;
        for target in &self.targets {
            if target.outcome != AnnounceOutcome::Refused {
                continue;
            }
            let cause = target.cause.as_ref()?;
            match first {
                None => first = Some(cause),
                Some(prev) if prev.code != cause.code => return None,
                Some(_) => {}
            }
        }
        first
    }
}

impl fmt::Display for AnnounceResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "AnnounceResult{{{}, {} of {} acknowledged, targets={:?}}}",
            self.status(),
            self.acknowledged,
            self.targets.len(),
            self.targets
        )
    }
}

#[derive(Serialize, Deserialize)]
struct WireAnnounceResult {
    targets: Vec<AnnounceTarget>,
}

impl Serialize for AnnounceResult {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        #[derive(Serialize)]
        struct WireRef<'a> {
            targets: &'a [AnnounceTarget],
        }
        WireRef {
            targets: &self.targets,
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for AnnounceResult {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let wire = WireAnnounceResult::deserialize(deserializer)?;
        Ok(Self::of(wire.targets))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mixed(ack: Id, refused: Id, silent: Id, unsent: Id) -> AnnounceResult {
        AnnounceResult::of([
            AnnounceTarget::new(ack, AnnounceOutcome::Acknowledged, None),
            AnnounceTarget::new(
                refused,
                AnnounceOutcome::Refused,
                Some(AnnounceCause::new(
                    301,
                    Some("Sequence number not expected".to_owned()),
                )),
            ),
            AnnounceTarget::new(silent, AnnounceOutcome::TimedOut, None),
            AnnounceTarget::new(
                unsent,
                AnnounceOutcome::NotSent,
                Some(AnnounceCause::new(1, None)),
            ),
        ])
    }

    #[test]
    fn json_and_cbor_round_trip_match_java_wire_format() {
        let ack = Id::random();
        let refused = Id::random();
        let silent = Id::random();
        let unsent = Id::random();
        let result = mixed(ack, refused, silent, unsent);

        let json_str = serde_json::to_string(&result).unwrap();
        let json_val: serde_json::Value = serde_json::from_str(&json_str).unwrap();
        let targets = json_val["targets"].as_array().unwrap();
        assert_eq!(targets.len(), 4);
        assert_eq!(targets[0]["id"], ack.to_base58());
        assert_eq!(targets[0]["outcome"], "acknowledged");
        assert!(targets[0].get("cause").is_none());
        assert_eq!(targets[1]["outcome"], "refused");
        assert_eq!(targets[1]["cause"]["code"], 301);
        assert_eq!(
            targets[1]["cause"]["message"],
            "Sequence number not expected"
        );
        assert_eq!(targets[2]["outcome"], "timed_out");
        assert!(targets[2].get("cause").is_none());
        assert_eq!(targets[3]["outcome"], "not_sent");
        assert_eq!(targets[3]["cause"]["code"], 1);
        assert!(targets[3]["cause"].get("message").is_none());

        let parsed_json: AnnounceResult = serde_json::from_str(&json_str).unwrap();
        assert_eq!(parsed_json, result);
        assert_eq!(parsed_json.status(), AnnounceStatus::PartialSuccess);
        assert_eq!(parsed_json.acknowledged(), 1);
        assert!(parsed_json.is_announced());
        assert!(!parsed_json.is_failure());

        let cbor = crate::cbor::to_vec(&result).unwrap();
        assert!(cbor.windows(Id::BYTES).any(|w| w == ack.as_ref()));
        assert!(
            !String::from_utf8_lossy(&cbor).contains(&ack.to_base58()),
            "CBOR must encode IDs as raw bytes, not Base58"
        );
        let parsed_cbor: AnnounceResult = crate::cbor::from_slice(&cbor).unwrap();
        assert_eq!(parsed_cbor, result);
    }

    #[test]
    fn status_predicates_merge_and_unanimous_refusal() {
        let a = Id::random();
        let b = Id::random();

        let empty = AnnounceResult::empty();
        assert_eq!(empty.status(), AnnounceStatus::NoTargets);
        assert!(!empty.is_failure());
        assert!(!empty.is_announced());
        assert_eq!(empty.unanimous_refusal(), None);

        let failed = AnnounceResult::of([
            AnnounceTarget::new(
                a,
                AnnounceOutcome::Refused,
                Some(AnnounceCause::new(301, Some("stale".to_owned()))),
            ),
            AnnounceTarget::new(
                b,
                AnnounceOutcome::Refused,
                Some(AnnounceCause::new(301, Some("seq mismatch".to_owned()))),
            ),
        ]);
        assert_eq!(failed.status(), AnnounceStatus::Failed);
        assert!(failed.is_failure());
        assert!(!failed.is_announced());
        assert_eq!(
            failed.unanimous_refusal().map(AnnounceCause::code),
            Some(301)
        );

        let ack = AnnounceResult::of([AnnounceTarget::new(a, AnnounceOutcome::Acknowledged, None)]);
        let merged = AnnounceResult::merge(&ack, &failed);
        assert_eq!(merged.targets().len(), 3);
        assert_eq!(merged.status(), AnnounceStatus::PartialSuccess);
        assert!(merged.is_announced());
        assert!(!merged.is_failure());
    }

    #[test]
    fn rejects_missing_targets_unknown_outcome_and_missing_fields() {
        let id = Id::random().to_base58();
        assert!(serde_json::from_str::<AnnounceResult>("{}").is_err());
        assert!(
            serde_json::from_str::<AnnounceResult>(&format!(
                "{{\"targets\":[{{\"id\":\"{id}\",\"outcome\":\"deferred\"}}]}}"
            ))
            .is_err()
        );
        assert!(
            serde_json::from_str::<AnnounceResult>(&format!(
                "{{\"targets\":[{{\"id\":\"{id}\",\"outcome\":\"refused\",\"cause\":{{\"message\":\"no code\"}}}}]}}"
            ))
            .is_err()
        );
        assert!(
            serde_json::from_str::<AnnounceResult>(&format!(
                "{{\"targets\":[{{\"outcome\":\"refused\"}}]}}"
            ))
            .is_err()
        );
        assert!(
            serde_json::from_str::<AnnounceResult>(&format!(
                "{{\"targets\":[{{\"id\":\"{id}\"}}]}}"
            ))
            .is_err()
        );

        let upper: AnnounceResult = serde_json::from_str(&format!(
            "{{\"status\":\"ignored\",\"targets\":[{{\"id\":\"{id}\",\"outcome\":\"ACKNOWLEDGED\",\"extra\":42}}]}}"
        ))
        .unwrap();
        assert_eq!(upper.status(), AnnounceStatus::Success);
        assert!(upper.is_announced());
    }
}
