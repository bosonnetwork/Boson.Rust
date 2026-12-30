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

//! Boson network for Rust.
//!
//! Re-exports the Boson crates under short paths. The node implementations, the client
//! libraries and shared TLS certificate verification are behind features. The `full` feature enables
//! the standard client stack, and those clients enable the TLS feature when needed.

pub use boson_api as api;
pub use boson_api::cbor;
pub use boson_api::json;
pub use boson_api::yaml;
pub use boson_crypto as crypto;

#[cfg(feature = "identifier")]
pub use boson_identifier as identifier;

#[cfg(feature = "tls")]
pub use boson_tls as tls;

#[cfg(feature = "dht")]
pub use boson_dht as dht;

#[cfg(feature = "higgs")]
pub use boson_higgs as higgs;

#[cfg(feature = "director")]
pub use boson_director_client as director;

#[cfg(feature = "ion-store")]
pub use boson_ion_store_client as ion_store;

#[cfg(feature = "active-proxy")]
pub use boson_active_proxy_client as active_proxy;

#[cfg(feature = "datachannel")]
pub use boson_datachannel as datachannel;

#[cfg(feature = "messaging")]
pub use boson_messaging_client as messaging;

// Common API types are available at the facade root.
pub use boson_api::{
    announce_result::{
        self, AnnounceCause, AnnounceOutcome, AnnounceResult, AnnounceStatus, AnnounceTarget,
    },
    api_error::{self, ApiError, ApiResult},
    connection_status::{self, ConnectionStatus},
    connection_status_listener::{self, ConnectionStatusListener, ListenerRegistration},
    crypto_identity::{self, CryptoIdentity},
    cryptobox::{self, CryptoBox},
    id::{self, DID_PREFIX, Id},
    identity::{self, Identity},
    lookup_option::{self, LookupOption},
    network::{self, Network},
    node::{self, BoxFuture, Node, NodeResult},
    node_error::{self, NodeError, NodeErrorKind},
    node_info::{self, NodeInfo},
    peer_info::{self, PeerBuilder, PeerInfo},
    signature::{self, Signature},
    subscription::{self, Subscription, SubscriptionListener},
    value::{self, EncryptedBuilder, ImmutableBuilder, SignedBuilder, Value},
};
pub use boson_api::{as_ms, as_secs, elapsed_ms, locked, unwrap, unwrap_mut};

#[doc(hidden)]
pub use boson_api as core;

#[cfg(feature = "identifier")]
#[doc(hidden)]
pub use boson_identifier as did;

#[cfg(feature = "identifier")]
pub use boson_identifier::{
    cached_resolver, card, card_builder, credential, credential_builder, dht_registry,
    dht_resolver, didurl, filesystem_resolution_cache, proof, registry, resolution_cache, resolver,
    verification_method, vouch, vouch_builder, w3c,
};

#[cfg(feature = "dht")]
pub use boson_dht::KadNode;

#[cfg(feature = "higgs")]
pub use boson_higgs::HiggsNode;

#[cfg(feature = "active-proxy")]
#[doc(hidden)]
pub use boson_active_proxy_client as activeproxy;

#[cfg(feature = "active-proxy")]
pub use boson_active_proxy_client::{Client, Options};

#[cfg(test)]
mod tests {
    use crate::json::{self, Map, Value, json};

    #[test]
    fn json_reexport_exposes_serde_json_types_and_macro() {
        let value: Value = json!({ "name": "boson", "port": 39001 });
        let mut map = Map::new();
        map.insert("name".to_string(), Value::String("boson".to_string()));
        map.insert("port".to_string(), Value::from(39001));
        assert_eq!(value, Value::Object(map));

        let encoded = json::to_string(&value).unwrap();
        let decoded: Value = json::from_str(&encoded).unwrap();
        assert_eq!(decoded, value);
    }
}
