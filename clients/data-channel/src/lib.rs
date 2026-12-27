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

//! End-to-end encrypted peer-to-peer QUIC-over-ICE data channel and TCP tunnel
//! client for the Boson Network.

pub mod certificate;
pub mod channel;
pub mod config;
pub mod error;
pub mod ice;
pub mod manager;
pub mod signal;
pub mod stream;
pub mod tunnel;

pub use certificate::ChannelCertificate;
pub use channel::{ChannelStats, DataChannel};
pub use config::{ChannelState, CongestionControl, DataChannelConfig, DataChannelConfigBuilder};
pub use error::{ChannelError, ErrorCode, Result};
pub use ice::{
    BosonIceServerProvider, BosonIceServerProviderBuilder, BoxFuture, IceServer, IceServerProvider,
    SelectedPair, StaticIceServerProvider,
};
pub use manager::{
    AcceptOffer, AcceptOfferFuture, DataChannelManager, DataChannelManagerBuilder, IncomingOffer,
    IncomingOffers, OpenChannel, OpenChannelFuture,
};
pub use signal::{
    DEFAULT_ALPN, DhtSignalingChannel, FINGERPRINT_BYTES, IceCandidateType, IceTransport,
    IncomingSignal, MAX_ALPN_BYTES, MAX_APP_DATA_BYTES, MAX_CANDIDATES, MAX_SESSION_ID_LEN,
    MIN_SESSION_ID_LEN, PROTOCOL_VERSION, SignalCandidate, SignalCodec, SignalMessage,
    SignalMessageBuilder, SignalType, SignalingChannel,
};
pub use stream::{DataStream, RecvStream, SendStream};
pub use tunnel::{
    Tunnel, TunnelAuthorizer, TunnelDecision, TunnelEndpoint, TunnelMode, TunnelPolicy,
    TunnelPolicyBuilder, TunnelRequest,
};

#[cfg(test)]
mod tests;
