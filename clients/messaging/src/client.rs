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

use std::{
    cell::Cell,
    path::Path,
    sync::Arc,
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
    time::SystemTime,
};

use boson_api::{Id, logger, signature};

use crate::{
    Conversation, Error, FriendRequest, InviteTicket, MessagingClient, Result,
    channel::{Channel, Permission, Role},
    contact::Contact,
    message::{Message, MessageBuilder},
    options::Options,
    session_info::SessionInfo,
};

use crate::client_listeners::ClientListeners;
use crate::internal::{
    ClientMessageBuilder, PhotonContact,
    verticle::{self, VerticleClient, VerticleOptions},
};

pub struct Client {
    options: Arc<Options>,

    running: Arc<AtomicBool>,
    connected: Arc<AtomicBool>,
    ready: Arc<AtomicBool>,
    generation: Arc<AtomicU64>,

    verticle: Cell<Option<VerticleClient>>,
    lifecycle: tokio::sync::Mutex<()>,

    #[cfg(test)]
    test_connector: Option<crate::internal::engine::TestSocketConnector>,
}

struct StartGuard<'a> {
    client: &'a Client,
    committed: bool,
}

impl Drop for StartGuard<'_> {
    fn drop(&mut self) {
        if !self.committed {
            self.client.cancel_pending_start();
        }
    }
}

// ---------------------------------------------------------------------------
// Construction & accessors
// ---------------------------------------------------------------------------

impl Client {
    pub fn new(options: Options) -> Self {
        Self::setup_logging(&options);

        Self {
            options: Arc::new(options),
            running: Arc::new(AtomicBool::new(false)),
            connected: Arc::new(AtomicBool::new(false)),
            ready: Arc::new(AtomicBool::new(false)),
            generation: Arc::new(AtomicU64::new(0)),
            verticle: Cell::new(None),
            lifecycle: tokio::sync::Mutex::new(()),
            #[cfg(test)]
            test_connector: None,
        }
    }

    /// Installs the process-wide logger, but only if nobody else has yet.
    fn setup_logging(options: &Options) {
        if log::max_level() != log::LevelFilter::Off {
            return;
        }
        logger::setup(options.log_level(), options.log_file());
        if options.log_console() {
            logger::enable_console_output();
        } else {
            logger::disable_console_output();
        }
    }

    /// The options this client was built from.
    pub fn options(&self) -> &Options {
        &self.options
    }

    /// The user this client authenticates as.
    pub fn user_id(&self) -> &Id {
        self.options.user_id()
    }

    /// The device this client runs on.
    pub fn device_id(&self) -> &Id {
        self.options.device_id()
    }

    /// The messaging service peer.
    pub fn peer_id(&self) -> &Id {
        self.options.peer_id()
    }

    /// The messaging service endpoint.
    pub fn peer_endpoint(&self) -> &url::Url {
        self.options.peer_endpoint()
    }

    /// Directory holding this client's local state.
    pub fn data_dir(&self) -> &Path {
        self.options.data_dir()
    }
}

// ---------------------------------------------------------------------------
// Lifecycle
// ---------------------------------------------------------------------------
impl Client {
    pub async fn start(&self) -> Result<()> {
        let _lifecycle = self.lifecycle.lock().await;
        if self.is_running() {
            return Ok(());
        }

        // Tear down any previously deployed verticle (for example, after a
        // terminal refusal or a cancelled start()) before deploying a fresh one.
        if let Some(mut previous) = self.take_verticle() {
            self.advance_generation();
            if let Err(stop_error) = previous.stop().await {
                log::error!("Stopping previous messaging verticle failed: {stop_error}");
            }
            self.reset_state();
        }

        let generation = self.advance_generation();
        let mut guard = StartGuard {
            client: self,
            committed: false,
        };

        let verticle = match verticle::deploy(self.verticle_options(generation)).await {
            Ok(verticle) => verticle,
            Err(error) => {
                self.advance_generation();
                self.reset_state();
                guard.committed = true;
                return Err(error);
            }
        };

        // Store immediately so dropping a cancelled `start()` future does not
        // orphan the verticle thread: `StartGuard::drop` signals stop and mutes
        // its generation immediately, while the next `start()` or `stop()` joins it.
        self.verticle.set(Some(verticle));

        let start_result = self
            .verticle_ref()
            .expect("messaging verticle was just stored")
            .start()
            .await;
        if let Err(error) = start_result {
            self.advance_generation();
            if let Some(mut verticle) = self.take_verticle()
                && let Err(stop_error) = verticle.stop().await
            {
                log::error!("Stopping messaging verticle failed: {stop_error}");
            }
            self.reset_state();
            guard.committed = true;
            return Err(error);
        }

        guard.committed = true;
        Ok(())
    }

    pub async fn stop(&self) -> Result<()> {
        let _lifecycle = self.lifecycle.lock().await;
        let result = match self.take_verticle() {
            Some(mut verticle) => verticle.stop().await,
            _ => Ok(()),
        };
        self.advance_generation();
        self.reset_state();
        result
    }

    /// Whether the verticle thread is deployed.
    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::Acquire)
    }

    /// Whether the transport completed the MQTT handshake.
    pub fn is_connected(&self) -> bool {
        self.connected.load(Ordering::Acquire)
    }

    /// Whether topics are subscribed and application traffic may flow.
    pub fn is_ready(&self) -> bool {
        self.ready.load(Ordering::Acquire)
    }
}

// ---------------------------------------------------------------------------
// Conversations
// ---------------------------------------------------------------------------
#[cfg_attr(doc, doc = "Conversations API")]
impl Client {
    pub async fn conversation(&self, id: &Id) -> Result<Option<Conversation>> {
        Ok(self
            .verticle_client()?
            .get_conversation(*id)
            .await?
            .into_iter()
            .next()
            .map(Into::into))
    }

    pub async fn conversations(&self) -> Result<Vec<Conversation>> {
        Ok(self
            .verticle_client()?
            .get_conversation_list()
            .await?
            .into_iter()
            .map(Into::into)
            .collect())
    }

    pub async fn remove_conversation(&self, id: &Id) -> Result<()> {
        self.verticle_client()?.remove_conversation(*id).await
    }

    pub async fn remove_conversations(&self, ids: &[Id]) -> Result<()> {
        self.verticle_client()?
            .remove_conversation_list(ids.to_vec())
            .await
    }
}

// ---------------------------------------------------------------------------
// Messages
// ---------------------------------------------------------------------------

impl Client {
    /// Reads a page of history up to the inclusive `until` timestamp.
    pub async fn get_messages_until(
        &self,
        conversation_id: Id,
        until: Option<SystemTime>,
        limit: i32,
        offset: usize,
    ) -> Result<Vec<Message>> {
        self.verticle_client()?
            .get_messages_until(conversation_id, until, limit, offset)
            .await
    }

    /// Reads every message with a timestamp in `begin..end`.
    pub async fn get_messages_in_range(
        &self,
        conversation_id: Id,
        begin: SystemTime,
        end: SystemTime,
    ) -> Result<Vec<Message>> {
        self.verticle_client()?
            .get_messages_in_range(conversation_id, begin, end)
            .await
    }

    /// Removes several messages by id in one round trip.
    pub async fn remove_messages(&self, message_ids: &[i64]) -> Result<()> {
        self.verticle_client()?
            .remove_messages(message_ids.to_vec())
            .await
    }

    /// Clears the whole history of a conversation.
    pub async fn remove_messages_by_conversation(&self, conversation_id: &Id) -> Result<()> {
        self.verticle_client()?
            .remove_messages_by_conversation(*conversation_id)
            .await
    }

    /// Starts composing an outgoing message.
    ///
    /// The builder captures the verticle sender as it is created, so a builder
    /// obtained while the client is stopped can never be sent later.
    pub fn message(&self, recipient: Option<Id>) -> MessageBuilder {
        let sender = self
            .is_running()
            .then(|| self.verticle_ref().map(|verticle| verticle.sender()))
            .flatten();
        Box::new(ClientMessageBuilder::new(
            recipient,
            sender,
            self.options.message_listener(),
        ))
    }
}

// ---------------------------------------------------------------------------
// Sessions
// ---------------------------------------------------------------------------

impl Client {
    /// Lists the sessions currently authorised for this user.
    pub async fn sessions(&self) -> Result<Vec<SessionInfo>> {
        self.verticle_client()?.get_sessions().await
    }

    /// Revokes another device's session.
    ///
    /// Revoking your own session is rejected: that is what [`Client::stop`] is
    /// for.
    pub async fn revoke_session(&self, device_id: &Id) -> Result<()> {
        if device_id == self.device_id() {
            return Err(Error::invalid_input("Cannot revoke the current session"));
        }
        self.verticle_client()?.revoke_session(*device_id).await
    }
}

// ---------------------------------------------------------------------------
// Friend requests
// ---------------------------------------------------------------------------

impl Client {
    /// Sends a friend request with an optional greeting.
    pub async fn friend_request(
        &self,
        user_id: Id,
        hello: Option<impl Into<String>>,
    ) -> Result<()> {
        if &user_id == self.user_id() {
            return Err(Error::invalid_input(
                "Cannot send friend request to yourself",
            ));
        }

        self.verticle_client()?
            .friend_request(user_id, hello.map(Into::into))
            .await
    }

    /// Accepts a pending friend request.
    pub async fn accept_friend_request(&self, user_id: Id) -> Result<()> {
        if &user_id == self.user_id() {
            return Err(Error::invalid_input(
                "Cannot accept friend request from yourself",
            ));
        }
        self.verticle_client()?.friend_accept(user_id).await
    }

    /// Looks up a single pending friend request.
    pub async fn get_friend_request(&self, user_id: Id) -> Result<Option<FriendRequest>> {
        self.verticle_client()?
            .get_friend_request(user_id)
            .await
            .map(|v| v.map(Into::into))
    }

    /// Lists every pending friend request.
    pub async fn get_friend_requests(&self) -> Result<Vec<FriendRequest>> {
        self.verticle_client()?
            .get_friend_requests()
            .await
            .map(|v| v.into_iter().map(Into::into).collect())
    }

    /// Dismisses a pending friend request without accepting it.
    pub async fn remove_friend_request(&self, user_id: Id) -> Result<()> {
        self.verticle_client()?.remove_friend_request(user_id).await
    }

    /// Dismisses several pending friend requests in one round trip.
    pub async fn remove_friend_requests(&self, user_ids: &[Id]) -> Result<()> {
        if user_ids.is_empty() {
            return Ok(());
        }
        self.verticle_client()?
            .remove_friend_requests(user_ids.to_vec())
            .await
    }

    /// Dismisses every pending friend request.
    pub async fn clear_friend_requests(&self) -> Result<()> {
        self.verticle_client()?.clear_friend_requests().await
    }

    /// Registers an existing friend together with their session key.
    pub async fn add_friend(
        &self,
        user_id: Id,
        session_key: impl Into<signature::KeyPair>,
        remark: Option<impl Into<String>>,
    ) -> Result<()> {
        let key = session_key.into().private_key().as_ref().to_vec();
        self.verticle_client()?
            .add_friend(user_id, key, remark.map(Into::into))
            .await
    }

    /// Blocks a user, which also stops them from messaging you.
    pub async fn block_user(&self, user_id: Id) -> Result<Contact> {
        self.verticle_client()?
            .block_user(user_id)
            .await
            .map(Into::into)
    }
}

// ---------------------------------------------------------------------------
// Contacts
// ---------------------------------------------------------------------------

impl Client {
    /// Looks up a single contact.
    pub async fn contact(&self, id: &Id) -> Result<Option<Contact>> {
        self.verticle_client()?
            .get_contact(id)
            .await
            .map(|v| v.map(Into::into))
    }

    /// Lists every known contact.
    pub async fn contacts(&self) -> Result<Vec<Contact>> {
        self.verticle_client()?
            .get_contacts()
            .await
            .map(|v| v.into_iter().map(Into::into).collect())
    }

    /// Overwrites a contact's locally stored metadata.
    pub async fn update_contact(&self, contact: Contact) -> Result<()> {
        self.verticle_client()?
            .update_contact(PhotonContact::from(contact))
            .await
    }

    /// Removes a single contact; sugar for a one-element [`Client::remove_contacts`].
    pub async fn remove_contact(&self, id: &Id) -> Result<()> {
        self.remove_contacts(&[*id]).await
    }

    /// Removes several contacts in one round trip.
    pub async fn remove_contacts(&self, ids: &[Id]) -> Result<()> {
        if ids.is_empty() {
            return Err(Error::invalid_input("No contact IDs specified"));
        }
        self.verticle_client()?.remove_contacts(ids.to_vec()).await
    }

    /// Removes every contact.
    pub async fn clear_contacts(&self) -> Result<()> {
        self.verticle_client()?.clear_contacts().await
    }
}

// ---------------------------------------------------------------------------
// Channels
// ---------------------------------------------------------------------------

impl Client {
    pub async fn create_channel(
        &self,
        permission: Permission,
        name: impl Into<String>,
        notice: Option<impl Into<String>>,
        announce: bool,
    ) -> Result<Channel> {
        let name = name.into().trim().to_string();
        if name.is_empty() {
            return Err(Error::invalid_input("Channel name is required"));
        }

        self.verticle_client()?
            .create_channel(permission, name, notice.map(Into::into), announce)
            .await
    }

    /// Removes a channel (owner only).
    pub async fn remove_channel(&self, channel_id: &Id) -> Result<()> {
        self.verticle_client()?.remove_channel(*channel_id).await
    }

    /// Joins a channel using an invite ticket.
    pub async fn join_channel(&self, ticket: InviteTicket) -> Result<Channel> {
        if !ticket.is_genuine()
            || ticket.is_expired()
            || ticket.invitee().is_some_and(|id| id != self.user_id())
        {
            return Err(Error::invalid_input(
                "Invalid, expired or incorrectly addressed channel ticket",
            ));
        }

        self.verticle_client()?.join_channel(ticket).await
    }

    /// Leaves a channel.
    pub async fn leave_channel(&self, channel_id: &Id) -> Result<()> {
        self.verticle_client()?.leave_channel(*channel_id).await
    }

    /// Creates an invite ticket for a channel.
    pub async fn create_invite_ticket(
        &self,
        channel_id: &Id,
        invitee: Option<Id>,
    ) -> Result<InviteTicket> {
        self.verticle_client()?
            .create_invite_ticket(*channel_id, invitee)
            .await
    }

    /// Transfers channel ownership to another user.
    pub async fn transfer_channel_ownership(&self, channel_id: &Id, new_owner: Id) -> Result<()> {
        self.verticle_client()?
            .transfer_channel_ownership(*channel_id, new_owner)
            .await
    }

    /// Rotates the channel session key.
    pub async fn rotate_channel_session_key(&self, channel_id: &Id) -> Result<()> {
        self.verticle_client()?
            .rotate_channel_session_key(*channel_id, None)
            .await
    }

    /// Updates channel metadata.
    pub async fn update_channel_info(&self, channel: &Channel) -> Result<()> {
        self.verticle_client()?
            .update_channel_info(channel.into())
            .await
    }

    /// Updates the roles of a set of channel members.
    ///
    /// The role is accepted by name so callers can pass a value read from
    /// config or a UI without depending on [`Role`] itself.
    pub async fn set_channel_members_role(
        &self,
        channel_id: &Id,
        members: &[Id],
        role: Role,
    ) -> Result<()> {
        check_members(members)?;
        check_role(role)?;

        self.verticle_client()?
            .set_channel_members_role(*channel_id, members.to_vec(), role)
            .await
    }

    /// Bans a set of channel members.
    pub async fn ban_channel_members(&self, channel_id: &Id, members: &[Id]) -> Result<()> {
        check_members(members)?;
        self.verticle_client()?
            .ban_channel_members(*channel_id, members.to_vec())
            .await
    }

    /// Unbans a set of channel members.
    pub async fn unban_channel_members(&self, channel_id: &Id, members: &[Id]) -> Result<()> {
        check_members(members)?;
        self.verticle_client()?
            .unban_channel_members(*channel_id, members.to_vec())
            .await
    }

    /// Removes a set of channel members.
    pub async fn remove_channel_members(&self, channel_id: &Id, members: &[Id]) -> Result<()> {
        check_members(members)?;
        self.verticle_client()?
            .remove_channel_members(*channel_id, members.to_vec())
            .await
    }
}

// ---------------------------------------------------------------------------
// Internals
// ---------------------------------------------------------------------------

impl Client {
    fn verticle_client(&self) -> Result<&VerticleClient> {
        if !self.is_connected() {
            return Err(Error::invalid_state("Messaging client is not connected"));
        }
        self.verticle_ref()
            .ok_or_else(|| Error::invalid_state("Messaging verticle is not deployed"))
    }

    #[allow(unsafe_code)]
    fn verticle_ref(&self) -> Option<&VerticleClient> {
        // SAFETY: `Client` is `!Sync` because of `Cell`, and the slot is only
        // replaced by `start`/`stop`, which are serialized by `lifecycle`.
        unsafe { (*self.verticle.as_ptr()).as_ref() }
    }

    fn take_verticle(&self) -> Option<VerticleClient> {
        self.verticle.take()
    }

    fn advance_generation(&self) -> u64 {
        self.generation.fetch_add(1, Ordering::AcqRel) + 1
    }

    fn cancel_pending_start(&self) {
        self.advance_generation();
        if let Some(verticle) = self.verticle_ref() {
            verticle.request_stop();
        }
        self.reset_state();
    }

    fn reset_state(&self) {
        self.running.store(false, Ordering::Release);
        self.connected.store(false, Ordering::Release);
        self.ready.store(false, Ordering::Release);
    }

    fn verticle_options(&self, generation: u64) -> VerticleOptions {
        let listeners = Arc::new(ClientListeners::for_generation(
            self.options.connection_listener(),
            self.options.message_listener(),
            self.options.channel_listener(),
            self.options.contact_listener(),
            self.options.session_listener(),
            self.options.friend_request_listener(),
            self.running.clone(),
            self.connected.clone(),
            self.ready.clone(),
            generation,
            self.generation.clone(),
        ));
        VerticleOptions {
            options: self.options.clone(),
            listeners,
            #[cfg(test)]
            test_connector: self.test_connector.clone(),
        }
    }
}

// ---------------------------------------------------------------------------
// Trait delegation
// ---------------------------------------------------------------------------
impl MessagingClient for Client {
    fn user_id(&self) -> &Id {
        self.user_id()
    }

    fn device_id(&self) -> &Id {
        self.device_id()
    }

    fn peer_id(&self) -> &Id {
        self.peer_id()
    }

    fn peer_endpoint(&self) -> &str {
        self.options.peer_endpoint().as_str()
    }

    fn data_dir(&self) -> &Path {
        self.options.data_dir()
    }

    async fn start(&self) -> Result<()> {
        self.start().await
    }

    async fn stop(&self) -> Result<()> {
        self.stop().await
    }

    fn is_running(&self) -> bool {
        self.is_running()
    }

    fn is_connected(&self) -> bool {
        self.is_connected()
    }

    fn is_ready(&self) -> bool {
        self.is_ready()
    }

    fn message(&self, recipient: Option<Id>) -> MessageBuilder {
        self.message(recipient)
    }

    async fn conversation(&self, id: &Id) -> Result<Option<Conversation>> {
        self.conversation(id).await
    }

    async fn conversations(&self) -> Result<Vec<Conversation>> {
        self.conversations().await
    }

    async fn remove_conversation(&self, id: &Id) -> Result<()> {
        self.remove_conversation(id).await
    }

    async fn remove_conversations(&self, ids: &[Id]) -> Result<()> {
        self.remove_conversations(ids).await
    }

    async fn get_messages_until(
        &self,
        conversation_id: Id,
        until: Option<SystemTime>,
        limit: i32,
        offset: usize,
    ) -> Result<Vec<Message>> {
        self.get_messages_until(conversation_id, until, limit, offset)
            .await
    }

    async fn get_messages_in_range(
        &self,
        conversation_id: Id,
        begin: SystemTime,
        end: SystemTime,
    ) -> Result<Vec<Message>> {
        self.get_messages_in_range(conversation_id, begin, end)
            .await
    }

    async fn remove_message(&self, message_id: i64) -> Result<()> {
        self.remove_messages(&[message_id]).await
    }

    async fn remove_messages(&self, message_ids: &[i64]) -> Result<()> {
        self.remove_messages(message_ids).await
    }

    async fn remove_messages_by_conversation(&self, conversation_id: &Id) -> Result<()> {
        self.remove_messages_by_conversation(conversation_id).await
    }

    async fn sessions(&self) -> Result<Vec<SessionInfo>> {
        self.sessions().await
    }

    async fn revoke_session(&self, device_id: &Id) -> Result<()> {
        self.revoke_session(device_id).await
    }

    async fn friend_request(&self, userid: &Id, hello: Option<String>) -> Result<()> {
        self.friend_request(*userid, hello).await
    }

    async fn accept_friend_request(&self, userid: &Id) -> Result<()> {
        self.accept_friend_request(*userid).await
    }

    async fn get_friend_request(&self, user_id: &Id) -> Result<Option<FriendRequest>> {
        self.get_friend_request(*user_id).await
    }

    async fn get_friend_requests(&self) -> Result<Vec<FriendRequest>> {
        self.get_friend_requests().await
    }

    async fn remove_friend_request(&self, user_id: &Id) -> Result<()> {
        self.remove_friend_request(*user_id).await
    }

    async fn remove_friend_requests(&self, user_ids: &[Id]) -> Result<()> {
        self.remove_friend_requests(user_ids).await
    }

    async fn clear_friend_requests(&self) -> Result<()> {
        self.clear_friend_requests().await
    }

    async fn add_friend(
        &self,
        userid: &Id,
        session_key: signature::KeyPair,
        remark: Option<String>,
    ) -> Result<()> {
        self.add_friend(*userid, session_key, remark).await
    }

    async fn block_user(&self, userid: &Id) -> Result<Contact> {
        self.block_user(*userid).await
    }

    async fn create_channel(
        &self,
        perms: Permission,
        name: String,
        notice: Option<String>,
        announce: bool,
    ) -> Result<Channel> {
        self.create_channel(perms, name, notice, announce).await
    }

    async fn remove_channel(&self, channel_id: &Id) -> Result<()> {
        self.remove_channel(channel_id).await
    }

    async fn join_channel(&self, ticket: InviteTicket) -> Result<Channel> {
        self.join_channel(ticket).await
    }

    async fn leave_channel(&self, channel_id: &Id) -> Result<()> {
        self.leave_channel(channel_id).await
    }

    async fn create_invite_ticket(
        &self,
        channel_id: &Id,
        invitee: Option<Id>,
    ) -> Result<InviteTicket> {
        self.create_invite_ticket(channel_id, invitee).await
    }

    async fn transfer_channel_ownership(&self, channel_id: &Id, new_owner: Id) -> Result<()> {
        self.transfer_channel_ownership(channel_id, new_owner).await
    }

    async fn rotate_channel_session_key(&self, channel_id: &Id) -> Result<()> {
        self.rotate_channel_session_key(channel_id).await
    }

    async fn update_channel_info(&self, channel: &Channel) -> Result<()> {
        self.update_channel_info(channel).await
    }

    async fn set_channel_members_role(
        &self,
        channel_id: &Id,
        members: &[Id],
        role: Role,
    ) -> Result<()> {
        self.set_channel_members_role(channel_id, members, role)
            .await
    }

    async fn ban_channel_members(&self, channel_id: &Id, members: &[Id]) -> Result<()> {
        self.ban_channel_members(channel_id, members).await
    }

    async fn unban_channel_members(&self, channel_id: &Id, members: &[Id]) -> Result<()> {
        self.unban_channel_members(channel_id, members).await
    }

    async fn remove_channel_members(&self, channel_id: &Id, members: &[Id]) -> Result<()> {
        self.remove_channel_members(channel_id, members).await
    }

    async fn contact(&self, id: &Id) -> Result<Option<Contact>> {
        self.contact(id).await
    }

    async fn contacts(&self) -> Result<Vec<Contact>> {
        self.contacts().await
    }

    async fn update_contact(&self, contact: Contact) -> Result<()> {
        self.update_contact(contact).await
    }

    async fn remove_contact(&self, id: &Id) -> Result<()> {
        self.remove_contact(id).await
    }

    async fn remove_contacts(&self, ids: &[Id]) -> Result<()> {
        self.remove_contacts(ids).await
    }

    async fn clear_contacts(&self) -> Result<()> {
        self.clear_contacts().await
    }
}

// Helper functions
fn check_members(members: &[Id]) -> Result<()> {
    if members.is_empty() {
        return Err(Error::invalid_input("No members specified"));
    }
    Ok(())
}

fn check_role(role: Role) -> Result<()> {
    if role == Role::Owner || role == Role::Banned {
        return Err(Error::invalid_input(
            "Owner and Banned roles cannot be assigned with this operation",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ConnectionListener, ConnectionRefusal, options::OptionsBuilder};
    use std::{collections::VecDeque, io, sync::Mutex, time::Duration};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex},
        sync::oneshot,
    };

    struct TempDir(std::path::PathBuf);
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    struct RecordingListener {
        disconnected: Arc<AtomicU64>,
        failures: Arc<Mutex<Vec<Option<ConnectionRefusal>>>>,
    }

    impl ConnectionListener for RecordingListener {
        fn on_ready(&self) {}

        fn on_disconnected(&self) {
            self.disconnected.fetch_add(1, Ordering::AcqRel);
        }

        fn on_connection_failed(&self, error: &Error) {
            self.failures
                .lock()
                .unwrap()
                .push(error.connection_refusal());
        }
    }

    async fn read_packet(stream: &mut DuplexStream) -> (u8, Vec<u8>) {
        let header = stream.read_u8().await.unwrap();
        let mut remaining = 0usize;
        let mut shift = 0u32;
        loop {
            let byte = stream.read_u8().await.unwrap();
            remaining |= usize::from(byte & 0x7F) << shift;
            if byte & 0x80 == 0 {
                break;
            }
            shift += 7;
        }
        let mut body = vec![0; remaining];
        stream.read_exact(&mut body).await.unwrap();
        (header, body)
    }

    fn random_key_id() -> Id {
        Id::from(signature::KeyPair::random().public_key())
    }

    fn duplex_connector(
        sockets: Vec<DuplexStream>,
    ) -> crate::internal::engine::TestSocketConnector {
        let queue = Arc::new(Mutex::new(VecDeque::from(sockets)));
        Arc::new(move || {
            let socket = queue.lock().unwrap().pop_front();
            Box::pin(async move { socket.ok_or_else(|| io::Error::other("unexpected connection")) })
        })
    }

    #[tokio::test]
    async fn cancelled_start_does_not_clobber_successful_retry() {
        let dir =
            TempDir(std::env::temp_dir().join(format!("boson-client-cancel-{}", Id::random())));
        std::fs::create_dir_all(&dir.0).unwrap();

        let (client_sock1, mut broker_sock1) = duplex(2048);
        let (client_sock2, mut broker_sock2) = duplex(2048);

        let (conn1_seen_tx, conn1_seen_rx) = oneshot::channel::<()>();
        let (conn1_release_tx, conn1_release_rx) = oneshot::channel::<()>();
        let (subscribed_tx, subscribed_rx) = oneshot::channel::<()>();

        let server_task = tokio::spawn(async move {
            // Connection 1: receive CONNECT, signal test, wait for release, then attempt
            // to reply with NotAuthorized (0x87).
            let (header, _) = read_packet(&mut broker_sock1).await;
            assert_eq!(header, 0x10);
            let _ = conn1_seen_tx.send(());

            let conn1_task = tokio::spawn(async move {
                let _ = conn1_release_rx.await;
                let _ = broker_sock1.write_all(&[0x20, 3, 0, 0x87, 0]).await;
            });

            // Connection 2 (retry): accept CONNECT + SUBSCRIBE cleanly and stay open.
            let (header, _) = read_packet(&mut broker_sock2).await;
            assert_eq!(header, 0x10);
            broker_sock2.write_all(&[0x20, 3, 0, 0, 0]).await.unwrap();
            let (header, sub_body) = read_packet(&mut broker_sock2).await;
            assert_eq!(header, 0x82);
            broker_sock2
                .write_all(&[0x90, 6, sub_body[0], sub_body[1], 0x00, 0x01, 0x01, 0x01])
                .await
                .unwrap();
            let _ = subscribed_tx.send(());

            conn1_task.await.unwrap();
            broker_sock2
        });

        let disconnected = Arc::new(AtomicU64::new(0));
        let failures = Arc::new(Mutex::new(Vec::new()));
        let options = OptionsBuilder::new()
            .with_peer_id(random_key_id())
            .with_peer_endpoint("mqtt://127.0.0.1:1883")
            .unwrap()
            .with_user_keypair(signature::KeyPair::random())
            .with_device_keypair(signature::KeyPair::random())
            .with_data_dir(&dir.0)
            .with_connection_listener(RecordingListener {
                disconnected: disconnected.clone(),
                failures: failures.clone(),
            })
            .build()
            .unwrap();

        let mut client = Client::new(options);
        client.test_connector = Some(duplex_connector(vec![client_sock1, client_sock2]));

        // Start attempt 1 and cancel it as soon as CONNECT reaches the broker.
        {
            let start_fut = client.start();
            tokio::pin!(start_fut);
            tokio::select! {
                _ = conn1_seen_rx => {}
                res = &mut start_fut => panic!("first start should not finish before CONNACK: {res:?}"),
            }
            // Dropping start_fut here cancels attempt 1.
        }
        assert!(!client.is_running());
        assert!(!client.is_connected());

        // Retry start() immediately: must abort/join attempt 1 promptly (well under
        // rumqttc's 5s connect timeout) and connect on attempt 2.
        tokio::time::timeout(Duration::from_secs(2), client.start())
            .await
            .expect("retry start() should not stall waiting on cancelled attempt 1")
            .unwrap();
        assert!(client.is_running());
        assert!(client.is_connected());
        tokio::time::timeout(Duration::from_secs(2), subscribed_rx)
            .await
            .expect("retry connection should complete SUBSCRIBE/SUBACK")
            .unwrap();

        // Release connection 1 to send NotAuthorized and verify attempt 2 stays healthy.
        let _ = conn1_release_tx.send(());
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(
            client.is_running(),
            "cancelled attempt 1 must not clear active retry's is_running()"
        );
        assert!(
            client.is_connected(),
            "cancelled attempt 1 must not clear active retry's is_connected()"
        );
        assert_eq!(disconnected.load(Ordering::Acquire), 0);
        assert!(failures.lock().unwrap().is_empty());

        client.stop().await.unwrap();
        assert!(!client.is_running());
        let _broker_sock2 = server_task.await.unwrap();
    }

    #[tokio::test]
    async fn initial_terminal_refusal_surfaces_error_and_allows_clean_retry() {
        let dir =
            TempDir(std::env::temp_dir().join(format!("boson-client-refusal-{}", Id::random())));
        std::fs::create_dir_all(&dir.0).unwrap();

        let (client_sock1, mut broker_sock1) = duplex(2048);
        let (client_sock2, mut broker_sock2) = duplex(2048);
        let (subscribed_tx, subscribed_rx) = oneshot::channel::<()>();

        let server_task = tokio::spawn(async move {
            // Attempt 1: terminal NotAuthorized (0x87).
            let (header, _) = read_packet(&mut broker_sock1).await;
            assert_eq!(header, 0x10);
            broker_sock1
                .write_all(&[0x20, 3, 0, 0x87, 0])
                .await
                .unwrap();
            drop(broker_sock1);

            // Attempt 2: Success.
            let (header, _) = read_packet(&mut broker_sock2).await;
            assert_eq!(header, 0x10);
            broker_sock2.write_all(&[0x20, 3, 0, 0, 0]).await.unwrap();
            let (header, sub_body) = read_packet(&mut broker_sock2).await;
            assert_eq!(header, 0x82);
            broker_sock2
                .write_all(&[0x90, 6, sub_body[0], sub_body[1], 0x00, 0x01, 0x01, 0x01])
                .await
                .unwrap();
            let _ = subscribed_tx.send(());
            broker_sock2
        });

        let disconnected = Arc::new(AtomicU64::new(0));
        let failures = Arc::new(Mutex::new(Vec::new()));
        let options = OptionsBuilder::new()
            .with_peer_id(random_key_id())
            .with_peer_endpoint("mqtt://127.0.0.1:1883")
            .unwrap()
            .with_user_keypair(signature::KeyPair::random())
            .with_device_keypair(signature::KeyPair::random())
            .with_data_dir(&dir.0)
            .with_connection_listener(RecordingListener {
                disconnected: disconnected.clone(),
                failures: failures.clone(),
            })
            .build()
            .unwrap();

        let mut client = Client::new(options);
        client.test_connector = Some(duplex_connector(vec![client_sock1, client_sock2]));

        let err = client.start().await.unwrap_err();
        assert_eq!(
            err.connection_refusal(),
            Some(ConnectionRefusal::NotAuthorized)
        );
        assert!(!client.is_running());
        assert!(!client.is_connected());
        assert!(failures.lock().unwrap().is_empty());

        client.start().await.unwrap();
        assert!(client.is_running());
        assert!(client.is_connected());
        tokio::time::timeout(Duration::from_secs(2), subscribed_rx)
            .await
            .expect("retry connection should complete SUBSCRIBE/SUBACK")
            .unwrap();

        client.stop().await.unwrap();
        assert!(!client.is_running());
        let _broker_sock2 = server_task.await.unwrap();
    }
}
