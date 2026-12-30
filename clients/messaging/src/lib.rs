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

// Migrated code that is not documented yet. Remove this allow as the crate is brought in line
// with the workspace lints.
#![allow(missing_docs)]

pub(crate) mod database;
pub(crate) mod internal;

pub mod client;
pub(crate) mod client_listeners;
mod error;
pub mod messaging_client;
pub mod options;

pub mod connection_listener;
pub mod session_info;
pub mod session_listener;

pub mod friend_request;

pub mod contact;
pub mod contact_listener;

pub mod channel;
pub mod channel_listener;
pub mod invite_ticket;

pub mod content_disposition;
pub mod content_type;
pub mod conversation;
pub mod message;
pub mod message_listener;

pub use error::{ConnectionRefusal, Error, Result};

pub use {
    channel::{
        Channel, ChannelEditorHandler, ChannelHandler, ChannelMember, ChannelMemberHandler,
        Permission, Role,
    },
    channel_listener::ChannelListener,
    client::Client,
    connection_listener::ConnectionListener,
    contact::{Contact, ContactEditor, ContactEditorHandler, ContactHandler, ContactType},
    contact_listener::ContactListener,
    content_disposition::{
        ContentDisposition, ContentDispositionType, HEADER_NAME as CONTENT_DISPOSITION_HEADER,
    },
    content_type::ContentType,
    conversation::{Conversation, ConversationHandler},
    friend_request::{FriendRequest, FriendRequestHandler, FriendRequestListener},
    invite_ticket::InviteTicket,
    message::{Message, MessageBuilder, MessageContent, MessageType},
    message_listener::MessageListener,
    messaging_client::MessagingClient,
    options::{Options, OptionsBuilder},
    session_info::SessionInfo,
    session_listener::SessionListener,
};

pub use message::{MessageBuilderHandler, MessageContentHandler, MessageHandler};

pub(crate) use internal::MessageOriginated;
