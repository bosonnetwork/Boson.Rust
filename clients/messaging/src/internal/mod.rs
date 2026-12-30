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

mod dto;
pub(crate) mod rpc;
pub(crate) mod serde;

pub(crate) mod handshake;
pub(crate) mod notification;
pub(crate) mod photon_content;
pub(crate) mod topic;

pub(crate) mod session_context;

pub(crate) mod channel_member;
pub(crate) mod message_builder;
pub(crate) mod message_originated;

pub(crate) mod engine;
pub(crate) mod messaging_repository;
pub(crate) mod verticle;

pub(crate) mod photon_channel;
pub(crate) mod photon_contact;
pub(crate) mod photon_conversation;
pub(crate) mod photon_friend;
pub(crate) mod photon_friend_request;
pub(crate) mod photon_message;

pub(crate) use {
    channel_member::PhotonChannelMember,
    dto::{
        ChannelInfo, ChannelInfoUpdate, ChannelMembersRole, ChannelSessionKeyRotation,
        ContactMutation, ContactSync, MutationData, NewChannelInfo, OpaqueContact, SyncType,
    },
    message_builder::ClientMessageBuilder,
    message_originated::MessageOriginated,
    messaging_repository::MessagingRepository,
    photon_channel::PhotonChannel,
    photon_contact::PhotonContact,
    photon_content::PhotonContent,
    photon_conversation::PhotonConversation,
    photon_friend::PhotonFriend,
    photon_friend_request::PhotonFriendRequest,
    photon_message::PhotonMessage,
    serde as serde_utils,
    session_context::{SessionContext, SessionContextFactory},
    topic::Topic,
};
