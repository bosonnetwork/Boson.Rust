use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicU64, Ordering},
};
use boson_api::Id;
use crate::{
    connection_listener::ConnectionListener,
    message_listener::MessageListener,
    channel_listener::ChannelListener,
    contact_listener::ContactListener,
    session_listener::SessionListener,
    friend_request::FriendRequestListener,
    message::Message,
    channel::Channel,
    channel::ChannelMember,
    contact::Contact,
    Error,
    SessionInfo
};
use crate::internal::{
    PhotonMessage,
    PhotonChannel,
    PhotonContact,
};

pub(crate) struct ClientListeners {
    connection: Arc<dyn ConnectionListener>,
    pub(crate) message: Arc<dyn MessageListener>,
    channel: Arc<dyn ChannelListener>,
    contact: Arc<dyn ContactListener>,
    session: Arc<dyn SessionListener>,
    friend_request: Arc<dyn FriendRequestListener>,
    running: Arc<AtomicBool>,
    connected: Arc<AtomicBool>,
    ready: Arc<AtomicBool>,
    generation: u64,
    active_generation: Arc<AtomicU64>,
}

fn dispatch<L, F>(listener: Arc<L>, callback: F)
where
    L: ?Sized + Send + Sync + 'static,
    F: FnOnce(&L) + Send + 'static,
{
    tokio::task::spawn(async move {
        callback(listener.as_ref());
    });
}

impl ClientListeners {
    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        connection: Arc<dyn ConnectionListener>,
        message: Arc<dyn MessageListener>,
        channel: Arc<dyn ChannelListener>,
        contact: Arc<dyn ContactListener>,
        session: Arc<dyn SessionListener>,
        friend_request: Arc<dyn FriendRequestListener>,
        running: Arc<AtomicBool>,
        connected: Arc<AtomicBool>,
        ready: Arc<AtomicBool>,
    ) -> Self {
        Self::for_generation(
            connection,
            message,
            channel,
            contact,
            session,
            friend_request,
            running,
            connected,
            ready,
            0,
            Arc::new(AtomicU64::new(0)),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn for_generation(
        connection: Arc<dyn ConnectionListener>,
        message: Arc<dyn MessageListener>,
        channel: Arc<dyn ChannelListener>,
        contact: Arc<dyn ContactListener>,
        session: Arc<dyn SessionListener>,
        friend_request: Arc<dyn FriendRequestListener>,
        running: Arc<AtomicBool>,
        connected: Arc<AtomicBool>,
        ready: Arc<AtomicBool>,
        generation: u64,
        active_generation: Arc<AtomicU64>,
    ) -> Self {
        Self {
            connection,
            message,
            channel,
            contact,
            session,
            friend_request,
            running,
            connected,
            ready,
            generation,
            active_generation,
        }
    }

    pub(crate) fn is_current(&self) -> bool {
        self.active_generation.load(Ordering::Acquire) == self.generation
    }

    pub(crate) fn set_running(&self, running: bool) {
        if self.is_current() {
            self.running.store(running, Ordering::Release);
        }
    }

    fn dispatch_if_current<L, F>(&self, listener: &Arc<L>, callback: F)
    where
        L: ?Sized + Send + Sync + 'static,
        F: FnOnce(&L) + Send + 'static,
    {
        if self.is_current() {
            dispatch(listener.clone(), callback);
        }
    }

    pub(crate) fn on_connecting(&self) {
        if !self.is_current() {
            return;
        }
        self.ready.store(false, Ordering::Release);
        dispatch(
            self.connection.clone(),
            |l| l.on_connecting()
        );
    }

    pub(crate) fn on_connected(&self) {
        if !self.is_current() {
            return;
        }
        self.connected.store(true, Ordering::Release);
        dispatch(
            self.connection.clone(),
            |l| l.on_connected()
        );
    }

    pub(crate) fn on_ready(&self) {
        if !self.is_current() {
            return;
        }
        self.ready.store(true, Ordering::Release);
        dispatch(
            self.connection.clone(),
            |l| l.on_ready()
        );
    }

    pub(crate) fn on_disconnected(&self) {
        if !self.is_current() {
            return;
        }
        self.connected.store(false, Ordering::Release);
        self.ready.store(false, Ordering::Release);
        dispatch(
            self.connection.clone(),
            |l| l.on_disconnected()
        );
    }

    pub(crate) fn on_connection_failed(&self, error: Error) {
        if !self.is_current() {
            return;
        }
        self.running.store(false, Ordering::Release);
        self.connected.store(false, Ordering::Release);
        self.ready.store(false, Ordering::Release);
        dispatch(
            self.connection.clone(),
            move |l| l.on_connection_failed(&error)
        );
    }

    pub(crate) fn on_message(&self, message: PhotonMessage) {
        let message: Message = message.into();
        self.dispatch_if_current(
            &self.message,
            move |l| l.on_message(&message)
        );
    }

    pub(crate) fn on_sent(&self, message: PhotonMessage) {
        let message: Message = message.into();
        self.dispatch_if_current(
            &self.message,
            move |l| l.on_sent(&message)
        );
    }

    pub(crate) fn on_channel_created(&self, channel: PhotonChannel) {
        let channel: Channel = channel.into();
        self.dispatch_if_current(
            &self.channel,
            move |l| l.on_channel_created(&channel)
        );
    }

    pub(crate) fn on_channel_deleted(&self, channel: PhotonChannel) {
        let channel: Channel = channel.into();
        self.dispatch_if_current(
            &self.channel,
            move |l| l.on_channel_deleted(&channel)
        );
    }

    pub(crate) fn on_joined_channel(&self, channel: PhotonChannel) {
        let channel: Channel = channel.into();
        self.dispatch_if_current(
            &self.channel,
            move |l| l.on_joined_channel(&channel)
        );
    }

    pub(crate) fn on_left_channel(&self, channel: PhotonChannel) {
        let channel: Channel = channel.into();
        self.dispatch_if_current(
            &self.channel,
            move |l| l.on_left_channel(&channel)
        );
    }

    pub(crate) fn on_channel_ownership_transferred(&self, channel: PhotonChannel, old_owner: Id, new_owner: Id) {
        let channel: Channel = channel.into();
        self.dispatch_if_current(
            &self.channel,
            move |l| {
                l.on_channel_ownership_transferred(&channel, &old_owner, &new_owner)
            }
        );
    }

    pub(crate) fn on_channel_session_key_rotated(&self, channel: PhotonChannel) {
        let channel: Channel = channel.into();
        self.dispatch_if_current(
            &self.channel,
            move |l| l.on_channel_session_key_rotated(&channel)
        );
    }

    pub(crate) fn on_channel_updated(&self, channel: PhotonChannel) {
        let channel: Channel = channel.into();
        self.dispatch_if_current(
            &self.channel,
            move |l| l.on_channel_updated(&channel)
        );
    }

    pub(crate) fn on_channel_member_joined(&self, channel: PhotonChannel, member: ChannelMember) {
        let channel: Channel = channel.into();
        self.dispatch_if_current(
            &self.channel,
            move |l| l.on_channel_member_joined(&channel, &member)
        );
    }

    pub(crate) fn on_channel_member_left(&self, channel: PhotonChannel, member: ChannelMember) {
        let channel: Channel = channel.into();
        self.dispatch_if_current(
            &self.channel,
            move |l| l.on_channel_member_left(&channel, &member)
        );
    }

    pub(crate) fn on_channel_members_removed(&self, channel: PhotonChannel, members: Vec<ChannelMember>) {
        let channel: Channel = channel.into();
        self.dispatch_if_current(
            &self.channel,
            move |l| {
                l.on_channel_members_removed(&channel, &members)
            }
        );
    }

    pub(crate) fn on_channel_members_banned(&self, channel: PhotonChannel, members: Vec<ChannelMember>) {
        let channel: Channel = channel.into();
        self.dispatch_if_current(
            &self.channel,
            move |l| {
                l.on_channel_members_banned(&channel, &members)
            }
        );
    }

    pub(crate) fn on_channel_members_unbanned(&self, channel: PhotonChannel, members: Vec<ChannelMember>) {
        let channel: Channel = channel.into();
        self.dispatch_if_current(
            &self.channel,
            move |l| {
                l.on_channel_members_unbanned(&channel, &members)
            }
        );
    }

    pub(crate) fn on_channel_members_role_changed(&self, channel: PhotonChannel, members: Vec<ChannelMember>) {
        let channel: Channel = channel.into();
        self.dispatch_if_current(
            &self.channel,
            move |l| {
                l.on_channel_members_role_changed(&channel, &members)
            }
        );
    }

    pub(crate) fn on_contact_added(&self, contact: PhotonContact) {
        let contact: Contact = contact.into();
        self.dispatch_if_current(
            &self.contact,
            move |l| l.on_contact_added(&contact)
        );
    }

    pub(crate) fn on_contacts_updated(&self, contacts: Vec<PhotonContact>) {
        let contacts = contacts
            .into_iter()
            .map(|contact| contact.into())
            .collect::<Vec<_>>();
        self.dispatch_if_current(
            &self.contact,
            move |l| l.on_contacts_updated(&contacts)
        );
    }

    pub(crate) fn on_contacts_removed(&self, contact_ids: Vec<Id>) {
        self.dispatch_if_current(
            &self.contact,
            move |l| l.on_contacts_removed(contact_ids.as_slice())
        );
    }

    pub(crate) fn on_contacts_cleared(&self) {
        self.dispatch_if_current(
            &self.contact,
            |l| l.on_contacts_cleared()
        );
    }

    pub(crate) fn on_new_session(&self, session: SessionInfo) {
        self.dispatch_if_current(
            &self.session,
            move |l| l.on_new_session(&session)
        );
    }

    pub(crate) fn on_friend_request(&self, user_id: Id, hello: Option<String>) {
        self.dispatch_if_current(
            &self.friend_request,
            move |l| {
                l.on_friend_request(&user_id, hello.as_deref())
            }
        );
    }

    pub(crate) fn on_friend_request_accepted(&self, user_id: Id) {
        self.dispatch_if_current(
            &self.friend_request,
            move |l| {
                l.on_friend_request_accepted(&user_id)
            }
        );
    }
}