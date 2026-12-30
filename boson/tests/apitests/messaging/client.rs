use super::setup::{self, TestUser};
use boson::messaging::{
    ChannelListener,
    Client,
    ContactType,
    //ContactHandler,
    Message,
    MessageListener,
    MessageType,
    MessagingClient,
    Options,
    Permission,
    Role,
    // FriendRequest,
    channel::Channel,
};
use boson::{Id, signature::KeyPair};
use serial_test::serial;
use std::time::{Duration, SystemTime};
use tokio::{sync::mpsc, time};

fn build_options(user: TestUser) -> Options {
    setup::build_options(user).unwrap()
}

fn synthetic_options() -> Options {
    let mut builder = Options::builder();
    builder.with_peer_id(Id::random());
    builder.with_peer_endpoint("mqtt://127.0.0.1:1883").unwrap();
    builder.with_user_keypair(KeyPair::random());
    builder.with_device_keypair(KeyPair::random());
    builder.with_data_dir(std::env::temp_dir().join(".testing_messaging_synthetic"));
    builder
        .with_database("jdbc:sqlite:messaging.db", 1)
        .unwrap();
    builder.with_log_level(log::LevelFilter::Debug);
    builder.build().unwrap()
}

// ---------------------------------------------------------------------------
// Fixtures and client helpers
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct CapturedMessage {
    id: Id,
    from: Option<Id>,
    recipient: Id,
    content_type: String,
    body: Option<Vec<u8>>,
    text: Option<String>,
}

struct MessageCapture {
    received: mpsc::UnboundedSender<CapturedMessage>,
}

impl MessageListener for MessageCapture {
    fn on_message(&self, message: &Message) {
        let content = message.payload_as_content();
        let content = content.as_deref();
        let captured = CapturedMessage {
            id: *message.id(),
            from: message.from().copied(),
            recipient: *message.recipient(),
            content_type: content
                .map(|content| content.content_type().to_string())
                .unwrap_or_default(),
            body: content.and_then(|content| content.as_binary().ok()),
            text: content.and_then(|content| content.as_text().ok()),
        };
        self.received
            .send(captured)
            .expect("Message test receiver should remain open");
    }
}

struct ChannelRotationCapture {
    rotated: mpsc::UnboundedSender<Id>,
}

impl ChannelListener for ChannelRotationCapture {
    fn on_channel_session_key_rotated(&self, channel: &Channel) {
        self.rotated
            .send(*channel.id())
            .expect("Channel rotation test receiver should remain open");
    }
}

fn create_client_with_message_capture(
    user: TestUser,
) -> (Client, mpsc::UnboundedReceiver<CapturedMessage>) {
    let (received, receiver) = mpsc::unbounded_channel();
    let mut builder = setup::options_builder(user).unwrap();
    builder.with_message_listener(MessageCapture { received });
    (Client::new(builder.build().unwrap()), receiver)
}

fn create_clients(first: TestUser, second: TestUser) -> (Client, Client) {
    (
        Client::new(build_options(first)),
        Client::new(build_options(second)),
    )
}

fn create_clients_with_recipient_message_capture(
    first_user: TestUser,
    second_user: TestUser,
) -> (Client, Client, mpsc::UnboundedReceiver<CapturedMessage>) {
    let first = Client::new(build_options(first_user));
    let (second, receiver) = create_client_with_message_capture(second_user);
    (first, second, receiver)
}

fn create_clients_with_sender_message_capture(
    first_user: TestUser,
    second_user: TestUser,
) -> (Client, Client, mpsc::UnboundedReceiver<CapturedMessage>) {
    let (first, receiver) = create_client_with_message_capture(first_user);
    let second = Client::new(build_options(second_user));
    (first, second, receiver)
}

fn create_client_with_channel_listener(
    user: TestUser,
    listener: impl ChannelListener + 'static,
) -> Client {
    let mut builder = setup::options_builder(user).unwrap();
    builder.with_channel_listener(listener);
    Client::new(builder.build().unwrap())
}

async fn wait_until_ready(client: &Client) {
    time::timeout(Duration::from_secs(30), async {
        while !client.is_connected() || !client.is_ready() {
            time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("Client should connect and subscribe within 30 seconds");
}

async fn wait_for_friend_request(
    client: &Client,
    user_id: Id,
    created_at: SystemTime,
    accepted: bool,
) -> boson::messaging::FriendRequest {
    time::timeout(Duration::from_secs(15), async {
        loop {
            if let Some(request) = client.get_friend_request(user_id).await.unwrap()
                && request.created() == created_at
                && request.is_accepted() == accepted
            {
                return request;
            }
            time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("The matching friend request should arrive within 15 seconds")
}

async fn wait_for_conversation(client: &Client, id: Id) {
    time::timeout(Duration::from_secs(15), async {
        loop {
            if client.conversation(&id).await.unwrap().is_some() {
                return;
            }
            time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("The conversation should be created within 15 seconds");
}

async fn receive_captured(
    receiver: &mut mpsc::UnboundedReceiver<CapturedMessage>,
) -> CapturedMessage {
    time::timeout(Duration::from_secs(15), receiver.recv())
        .await
        .expect("The test message should arrive within 15 seconds")
        .expect("The message listener should remain open")
}

async fn start_clients(first: &Client, second: &Client) {
    setup::before_all().await;
    assert_ne!(first.user_id(), second.user_id());
    let (first_start, second_start) = tokio::join!(first.start(), second.start());
    assert!(first_start.is_ok());
    assert!(second_start.is_ok());

    tokio::join!(wait_until_ready(first), wait_until_ready(second));
}

fn assert_client_stopped(client: &Client) {
    assert!(!client.is_running());
    assert!(!client.is_connected());
    assert!(!client.is_ready());
}

async fn stop_clients(first: &Client, second: &Client) {
    let (first_stop, second_stop) = tokio::join!(first.stop(), second.stop());
    assert!(first_stop.is_ok());
    assert!(second_stop.is_ok());
    assert_client_stopped(first);
    assert_client_stopped(second);
}

async fn clear_friend_requests(first: &Client, second: &Client) {
    let (first_clear, second_clear) = tokio::join!(
        first.clear_friend_requests(),
        second.clear_friend_requests()
    );
    assert!(first_clear.is_ok());
    assert!(second_clear.is_ok());
}

async fn clear_contacts(first: &Client, second: &Client) {
    let (first_clear, second_clear) = tokio::join!(first.clear_contacts(), second.clear_contacts());
    println!("first_clear: {:?}", first_clear.as_ref().err());
    println!("second_clear: {:?}", second_clear.as_ref().err());
    assert!(first_clear.is_ok());
    assert!(second_clear.is_ok());
}

async fn cleanup_channels(client: &Client) {
    let channels = client
        .contacts()
        .await
        .unwrap_or_default()
        .into_iter()
        .filter(|contact| contact.contact_type() == ContactType::Channel)
        .map(|contact| *contact.id())
        .collect::<Vec<_>>();
    for channel_id in channels {
        // Owned channels are deleted; joined channels are left. Ignore the
        // operation that does not apply to the current role.
        let _ = client.remove_channel(&channel_id).await;
        let _ = client.leave_channel(&channel_id).await;
    }
}

async fn reset_clients(first: &Client, second: &Client) {
    cleanup_channels(first).await;
    cleanup_channels(second).await;
    clear_conversations(first).await;
    clear_conversations(second).await;
    clear_friend_requests(first, second).await;
    clear_contacts(first, second).await;
}

async fn clear_conversations(client: &Client) {
    let conversations = client.conversations().await.unwrap_or_default();
    for conversation in conversations {
        assert!(client.remove_conversation(conversation.id()).await.is_ok());
    }
}

async fn reset_client(client: &Client) {
    cleanup_channels(client).await;
    clear_conversations(client).await;
    assert!(client.clear_friend_requests().await.is_ok());
    assert!(client.clear_contacts().await.is_ok());
}

async fn teardown_client_best_effort(client: &Client) {
    if client.is_ready() {
        cleanup_channels(client).await;
        if let Ok(conversations) = client.conversations().await {
            for conversation in conversations {
                let _ = client.remove_conversation(conversation.id()).await;
            }
        }
        let _ = client.clear_friend_requests().await;
        let _ = client.clear_contacts().await;
    }
    let _ = client.stop().await;
}

async fn with_unstarted_client<F>(client: Client, test: F)
where
    F: AsyncFnOnce(&Client),
{
    setup::before_all().await;
    let outcome = setup::catch_unwind(test(&client)).await;
    match outcome {
        Ok(()) => {
            if client.is_running() {
                assert!(client.stop().await.is_ok());
                assert_client_stopped(&client);
            }
        }
        Err(payload) => {
            teardown_client_best_effort(&client).await;
            std::panic::resume_unwind(payload);
        }
    }
}

async fn with_started_client<F>(client: Client, test: F)
where
    F: AsyncFnOnce(&Client),
{
    setup::before_all().await;
    let outcome = setup::catch_unwind(async {
        assert!(client.start().await.is_ok());
        wait_until_ready(&client).await;
        reset_client(&client).await;
        test(&client).await;
    })
    .await;
    match outcome {
        Ok(()) => {
            reset_client(&client).await;
            assert!(client.stop().await.is_ok());
            assert_client_stopped(&client);
        }
        Err(payload) => {
            teardown_client_best_effort(&client).await;
            std::panic::resume_unwind(payload);
        }
    }
}

async fn with_clients<F>(first: Client, second: Client, test: F)
where
    F: AsyncFnOnce(&Client, &Client),
{
    let outcome = setup::catch_unwind(async {
        start_clients(&first, &second).await;
        reset_clients(&first, &second).await;
        test(&first, &second).await;
    })
    .await;
    match outcome {
        Ok(()) => {
            reset_clients(&first, &second).await;
            stop_clients(&first, &second).await;
        }
        Err(payload) => {
            tokio::join!(
                teardown_client_best_effort(&first),
                teardown_client_best_effort(&second),
            );
            std::panic::resume_unwind(payload);
        }
    }
}

async fn check_friend_requests(client: &Client, user_id: Id, accepted: bool) {
    let requests = client.get_friend_requests().await.unwrap();
    let request = requests
        .iter()
        .find(|request| request.user_id() == &user_id)
        .expect("The friend request should be present in the request list");
    assert_eq!(request.is_accepted(), accepted);
}

async fn check_friend_contact(client: &Client, user_id: &Id) {
    let contact = client
        .contact(user_id)
        .await
        .unwrap()
        .expect("The friend contact should be present");
    assert_eq!(contact.contact_type(), ContactType::Friend);
}

async fn make_friends_by_request(bob: &Client, alice: &Client) {
    let bob_id = *bob.user_id();
    let alice_id = *alice.user_id();

    assert!(bob.friend_request(alice_id, Some("hello")).await.is_ok());

    let outgoing_request = bob
        .get_friend_request(alice_id)
        .await
        .unwrap()
        .expect("The outgoing friend request should be stored locally");
    assert_eq!(outgoing_request.initiator_id(), &bob_id);
    assert_eq!(outgoing_request.hello(), Some("hello"));
    assert!(!outgoing_request.is_accepted());
    check_friend_requests(bob, alice_id, false).await;

    let incoming = wait_for_friend_request(alice, bob_id, outgoing_request.created(), false).await;
    assert_eq!(incoming.hello(), Some("hello"));
    check_friend_requests(alice, bob_id, false).await;

    assert!(alice.accept_friend_request(bob_id).await.is_ok());

    wait_for_friend_request(bob, alice_id, outgoing_request.created(), true).await;
    wait_for_friend_request(alice, bob_id, outgoing_request.created(), true).await;

    check_friend_requests(bob, alice_id, true).await;
    check_friend_requests(alice, bob_id, true).await;
    check_friend_contact(bob, &alice_id).await;
    check_friend_contact(alice, &bob_id).await;
}

async fn make_friends_with_keypair(first: &Client, second: &Client, session_key: KeyPair) {
    let (first_rc, second_rc) = tokio::join!(
        first.add_friend(*second.user_id(), session_key.clone(), Some("hello,alice")),
        second.add_friend(*first.user_id(), session_key.clone(), Some("hello,bob")),
    );
    assert!(first_rc.is_ok());
    assert!(second_rc.is_ok());

    check_friend_contact(first, second.user_id()).await;
    check_friend_contact(second, first.user_id()).await;
}

async fn create_channel(
    client: &Client,
    permission: Permission,
    name: &str,
    notice: Option<&str>,
    announce: bool,
) -> Channel {
    client
        .create_channel(permission, name, notice, announce)
        .await
        .expect("Channel creation should succeed")
}

async fn create_channel_with_member(bob: &Client, alice: &Client, name: &str) -> (Id, Channel) {
    let channel = create_channel(bob, Permission::OwnerInvite, name, None, false).await;
    let channel_id = *channel.id();
    assert!(channel.has_member(bob.user_id()));

    let ticket = bob
        .create_invite_ticket(&channel_id, Some(*alice.user_id()))
        .await
        .unwrap();
    assert!(ticket.is_named_ticket());
    let joined = alice.join_channel(ticket).await.unwrap();
    assert_eq!(joined.id(), &channel_id);
    assert!(joined.has_member(alice.user_id()));
    (channel_id, channel)
}

// ---------------------------------------------------------------------------
// Accessors
// ---------------------------------------------------------------------------

mod accessors {
    use super::*;

    #[test]
    fn test_client_accessories() {
        let options = synthetic_options();
        let user_id = *options.user_id();
        let device_id = *options.device_id();
        let peer_id = *options.peer_id();
        let endpoint = options.peer_endpoint().as_str().to_string();
        let data_dir = options.data_dir().to_path_buf();
        let database_uri = options.database_uri().to_string();
        let database_schema = options.database_schema().to_string();

        let client = Client::new(options);

        assert_eq!(client.user_id(), &user_id);
        assert_eq!(client.device_id(), &device_id);
        assert_eq!(client.peer_id(), &peer_id);
        assert_eq!(client.peer_endpoint().as_str(), endpoint);
        assert_eq!(client.data_dir(), data_dir);
        assert_eq!(client.options().user_id(), &user_id);
        assert_eq!(client.options().device_id(), &device_id);
        assert_eq!(client.options().peer_id(), &peer_id);
        assert_eq!(client.options().peer_endpoint().as_str(), endpoint);
        assert_eq!(client.options().data_dir(), data_dir);
        assert_eq!(client.options().database_uri(), database_uri);
        assert_eq!(client.options().database_schema(), database_schema);

        assert_eq!(MessagingClient::user_id(&client), &user_id);
        assert_eq!(MessagingClient::device_id(&client), &device_id);
        assert_eq!(MessagingClient::peer_id(&client), &peer_id);
        assert_eq!(MessagingClient::peer_endpoint(&client), endpoint);
        assert_eq!(MessagingClient::data_dir(&client), data_dir);

        assert_client_stopped(&client);
    }
}

// ---------------------------------------------------------------------------
// Lifecycle and local validation
// ---------------------------------------------------------------------------

mod lifecycle {
    use super::*;

    #[tokio::test]
    #[ignore = "requires live messaging service"]
    #[serial]
    async fn test_start_and_stop() {
        with_unstarted_client(Client::new(build_options(TestUser::Bob)), async |client| {
            // Stopping a client that was never started is a no-op.
            assert!(client.stop().await.is_ok());
            assert_client_stopped(client);

            assert!(client.start().await.is_ok());
            assert!(client.is_running());

            // Starting an already running client must not deploy a second verticle.
            assert!(client.start().await.is_ok());
            assert!(client.is_running());
            wait_until_ready(client).await;
            assert!(client.is_connected());
            assert!(client.is_ready());

            assert!(client.stop().await.is_ok());
            assert_client_stopped(client);

            // Stopping twice is also a no-op.
            assert!(client.stop().await.is_ok());
            assert_client_stopped(client);

            // A client can be restarted after a full stop.
            assert!(client.start().await.is_ok());
            wait_until_ready(client).await;
            assert!(client.stop().await.is_ok());
            assert_client_stopped(client);
        })
        .await;
    }

    #[tokio::test]
    #[serial]
    async fn test_start_failure() {
        let peer_id = Id::from(KeyPair::random().public_key());
        let user_key = KeyPair::random();
        let device_key = KeyPair::random();

        let mut builder = Options::builder();
        builder.with_peer_id(peer_id);
        builder.with_peer_endpoint("mqtt://127.0.0.1:1883").unwrap();
        builder.with_user_keypair(user_key);
        builder.with_device_keypair(device_key);
        builder.with_data_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml"));

        let client = Client::new(builder.build().unwrap());

        for _ in 0..2 {
            let error = client
                .start()
                .await
                .expect_err("An existing file cannot be used as the data directory");
            assert!(!error.to_string().is_empty());
            assert_client_stopped(&client);
        }

        assert!(client.stop().await.is_ok());
        assert_client_stopped(&client);
    }

    #[tokio::test]
    #[ignore = "requires live messaging service"]
    #[serial]
    async fn test_operations_require_connection() {
        with_unstarted_client(Client::new(build_options(TestUser::Bob)), async |client| {
            let user_id = Id::from(KeyPair::random().public_key());

            // Prepare a real invitation through the public API before stopping the
            // client, so the connection checks below do not depend on internal
            // InviteTicket construction.
            assert!(client.start().await.is_ok());
            wait_until_ready(client).await;
            let channel = create_channel(
                client,
                Permission::OwnerInvite,
                "API connection validation",
                None,
                false,
            )
            .await;
            let channel_id = *channel.id();
            let ticket = client
                .create_invite_ticket(&channel_id, None)
                .await
                .expect("Invite ticket creation should succeed while connected");
            assert!(client.remove_channel(&channel_id).await.is_ok());
            assert!(client.stop().await.is_ok());
            assert_client_stopped(client);

            assert!(client.conversation(&user_id).await.is_err());
            assert!(client.conversations().await.is_err());
            assert!(client.remove_conversation(&user_id).await.is_err());
            assert!(client.remove_conversations(&[user_id]).await.is_err());

            assert!(
                client
                    .get_messages_until(user_id, None, 10, 0)
                    .await
                    .is_err()
            );
            assert!(
                client
                    .get_messages_in_range(
                        user_id,
                        SystemTime::UNIX_EPOCH,
                        SystemTime::UNIX_EPOCH + Duration::from_millis(1)
                    )
                    .await
                    .is_err()
            );
            assert!(client.remove_message(1).await.is_err());
            assert!(client.remove_messages(&[1, 2]).await.is_err());
            assert!(
                client
                    .remove_messages_by_conversation(&user_id)
                    .await
                    .is_err()
            );

            assert!(client.sessions().await.is_err());
            assert!(client.revoke_session(&user_id).await.is_err());

            assert!(client.friend_request(user_id, Some("hello")).await.is_err());
            assert!(client.accept_friend_request(user_id).await.is_err());
            assert!(client.get_friend_request(user_id).await.is_err());
            assert!(client.get_friend_requests().await.is_err());
            assert!(client.remove_friend_request(user_id).await.is_err());
            assert!(client.remove_friend_requests(&[user_id]).await.is_err());
            assert!(client.clear_friend_requests().await.is_err());
            assert!(
                client
                    .add_friend(user_id, KeyPair::random(), Some("remark"))
                    .await
                    .is_err()
            );
            assert!(client.block_user(user_id).await.is_err());

            assert!(
                client
                    .create_channel(Permission::OwnerInvite, "channel", None::<String>, false)
                    .await
                    .is_err()
            );
            assert!(client.remove_channel(&channel_id).await.is_err());
            assert!(client.join_channel(ticket).await.is_err());
            assert!(client.leave_channel(&channel_id).await.is_err());
            assert!(
                client
                    .create_invite_ticket(&channel_id, None)
                    .await
                    .is_err()
            );
            assert!(
                client
                    .transfer_channel_ownership(&channel_id, user_id)
                    .await
                    .is_err()
            );
            assert!(
                client
                    .rotate_channel_session_key(&channel_id)
                    .await
                    .is_err()
            );
            assert!(
                client
                    .set_channel_members_role(&channel_id, &[user_id], Role::Member)
                    .await
                    .is_err()
            );
            assert!(
                client
                    .ban_channel_members(&channel_id, &[user_id])
                    .await
                    .is_err()
            );
            assert!(
                client
                    .unban_channel_members(&channel_id, &[user_id])
                    .await
                    .is_err()
            );
            assert!(
                client
                    .remove_channel_members(&channel_id, &[user_id])
                    .await
                    .is_err()
            );

            assert!(client.contact(&user_id).await.is_err());
            assert!(client.contacts().await.is_err());
            assert!(client.remove_contact(&user_id).await.is_err());
            assert!(client.remove_contacts(&[user_id]).await.is_err());
            assert!(client.clear_contacts().await.is_err());

            let error = client
                .message(Some(user_id))
                .with_content_text("body")
                .send()
                .await
                .err()
                .unwrap()
                .to_string();
            assert!(error.contains("Messaging client is not running"));

            assert!(client.stop().await.is_ok());
            assert_client_stopped(client);
        })
        .await;
    }

    #[tokio::test]
    async fn test_argument_validation() {
        let client = Client::new(synthetic_options());

        let error = client
            .friend_request(*client.user_id(), Some("hello"))
            .await
            .err()
            .unwrap()
            .to_string();
        assert!(error.contains("Cannot send friend request to yourself"));

        let error = client
            .accept_friend_request(*client.user_id())
            .await
            .err()
            .unwrap()
            .to_string();
        assert!(error.contains("Cannot accept friend request from yourself"));

        let error = client
            .revoke_session(client.device_id())
            .await
            .err()
            .unwrap()
            .to_string();
        assert!(error.contains("Cannot revoke the current session"));

        let error = client
            .create_channel(Permission::Public, "   ", None::<String>, false)
            .await
            .err()
            .unwrap()
            .to_string();
        assert!(error.contains("Channel name is required"));

        let error = client.remove_contacts(&[]).await.err().unwrap().to_string();
        assert!(error.contains("No contact IDs specified"));

        // Empty batches short-circuit successfully without a connection.
        assert!(client.remove_friend_requests(&[]).await.is_ok());

        let error = client
            .message(None)
            .with_content_text("body")
            .send()
            .await
            .err()
            .unwrap()
            .to_string();
        assert!(error.contains("Message recipient is required"));

        let recipient = Id::from(KeyPair::random().public_key());
        let error = client
            .message(Some(recipient))
            .send()
            .await
            .err()
            .unwrap()
            .to_string();
        assert!(error.contains("Message content is required"));
    }
}

// ---------------------------------------------------------------------------
// Friend requests and friend contacts
// ---------------------------------------------------------------------------

mod friend_requests {
    use super::*;

    #[tokio::test]
    #[ignore = "requires live messaging service"]
    #[serial]
    async fn test_add_friend_with_session_key() {
        let (bob, alice) = create_clients(TestUser::Bob, TestUser::Alice);
        with_clients(bob, alice, async |bob, alice| {
            let bob_id = *bob.user_id();
            let alice_id = *alice.user_id();

            make_friends_with_keypair(bob, alice, KeyPair::random()).await;

            let bob_contacts = bob.contacts().await.unwrap();
            let bob_friends: Vec<_> = bob_contacts
                .iter()
                .filter(|contact| contact.contact_type() == ContactType::Friend)
                .collect();
            assert_eq!(bob_friends.len(), 1);
            assert_eq!(bob_friends[0].id(), &alice_id);
            assert_eq!(bob_friends[0].remark(), Some("hello,alice"));

            let bob_contact = bob.contact(&alice_id).await.unwrap().unwrap();
            assert_eq!(bob_contact.contact_type(), ContactType::Friend);
            assert_eq!(bob_contact.remark(), Some("hello,alice"));

            let alice_contacts = alice.contacts().await.unwrap();
            let alice_friends: Vec<_> = alice_contacts
                .iter()
                .filter(|contact| contact.contact_type() == ContactType::Friend)
                .collect();
            assert_eq!(alice_friends.len(), 1);
            assert_eq!(alice_friends[0].id(), &bob_id);
            assert_eq!(alice_friends[0].remark(), Some("hello,bob"));

            let alice_contact = alice.contact(&bob_id).await.unwrap().unwrap();
            assert_eq!(alice_contact.contact_type(), ContactType::Friend);
            assert_eq!(alice_contact.remark(), Some("hello,bob"));

            assert!(bob.clear_contacts().await.is_ok());
            assert!(bob.contacts().await.unwrap().is_empty());
            assert!(alice.clear_contacts().await.is_ok());
            assert!(alice.contacts().await.unwrap().is_empty());
        })
        .await;
    }
}

// ---------------------------------------------------------------------------
// Contacts
// ---------------------------------------------------------------------------

mod contacts {
    use super::*;

    #[tokio::test]
    #[ignore = "requires live messaging service"]
    #[serial]
    async fn test_contact_update_and_removal() {
        let (bob, alice) = create_clients(TestUser::Bob, TestUser::Alice);
        with_clients(bob, alice, async |bob, alice| {
            let bob_id = *bob.user_id();
            let alice_id = *alice.user_id();

            make_friends_by_request(bob, alice).await;

            let contact = bob
                .contact(&alice_id)
                .await
                .unwrap()
                .expect("The friend contact should exist");
            assert_eq!(contact.contact_type(), ContactType::Friend);
            assert!(contact.revision() > 0);
            assert!(contact.created() > SystemTime::UNIX_EPOCH);
            assert!(contact.updated() >= contact.created());

            let mut editor = contact.edit();
            editor.set_remark("Alice".to_string());
            editor.set_tags("work,friends".to_string());
            editor.set_muted(true);
            editor.set_blocked(true);
            let updated = editor.build();
            assert!(bob.update_contact(updated).await.is_ok());

            let updated_contact = bob.contact(&alice_id).await.unwrap().unwrap();
            assert_eq!(updated_contact.remark(), Some("Alice"));
            assert_eq!(updated_contact.tags(), Some("work,friends"));
            assert!(updated_contact.is_muted());
            assert!(updated_contact.is_blocked());
            assert!(updated_contact.revision() > contact.revision());
            assert!(updated_contact.updated() >= updated_contact.created());

            // A second update advances the revision again, so the original copy
            // really becomes stale.
            let mut editor = updated_contact.edit();
            editor.set_remark("Alice Updated".to_string());
            let second_update = editor.build();
            assert!(bob.update_contact(second_update).await.is_ok());
            let latest = bob.contact(&alice_id).await.unwrap().unwrap();
            assert_eq!(latest.remark(), Some("Alice Updated"));
            assert!(latest.revision() > updated_contact.revision());

            // A stale copy must not overwrite a newer revision.
            let mut editor = contact.edit();
            editor.set_remark("stale".to_string());
            let stale = editor.build();
            let error = bob.update_contact(stale).await.err().unwrap().to_string();
            assert!(error.contains("older than the current version"));

            // An unchanged edit is rejected as a no-op.
            let no_change = latest.edit().build();
            let error = bob
                .update_contact(no_change)
                .await
                .err()
                .unwrap()
                .to_string();
            assert!(error.contains("No changes detected"));

            let contacts = bob.contacts().await.unwrap();
            assert_eq!(contacts.len(), 1);
            assert_eq!(contacts[0].id(), &alice_id);

            // remove_contact removes a single contact.
            assert!(bob.remove_contact(&alice_id).await.is_ok());
            assert!(bob.contact(&alice_id).await.unwrap().is_none());
            assert!(alice.contact(&bob_id).await.unwrap().is_some());

            // remove_contacts removes a batch on the other side.
            assert!(alice.remove_contacts(&[bob_id]).await.is_ok());
            assert!(alice.contact(&bob_id).await.unwrap().is_none());
        })
        .await;
    }
}

// ---------------------------------------------------------------------------
// Conversations and messages
// ---------------------------------------------------------------------------

mod conversations {
    use super::*;

    #[tokio::test]
    #[ignore = "requires live messaging service"]
    #[serial]
    async fn test_conversation() {
        let (bob, alice, mut received_rx) =
            create_clients_with_recipient_message_capture(TestUser::Bob, TestUser::Alice);
        with_clients(bob, alice, async |bob, alice| {
            let bob_id = *bob.user_id();
            let alice_id = *alice.user_id();

            make_friends_with_keypair(bob, alice, KeyPair::random()).await;

            // Another serial test may have left a late-delivered message which
            // recreated a conversation after the initial reset.
            clear_conversations(bob).await;
            clear_conversations(alice).await;

            assert!(bob.conversation(&alice_id).await.unwrap().is_none());
            assert!(alice.conversation(&bob_id).await.unwrap().is_none());
            assert!(bob.conversations().await.unwrap().is_empty());
            assert!(alice.conversations().await.unwrap().is_empty());

            let body = "conversation API verification";
            let sent = bob
                .message(Some(alice_id))
                .with_content_text(body)
                .send()
                .await
                .unwrap();
            let captured = receive_captured(&mut received_rx).await;
            assert_eq!(captured.id, *sent.id());
            assert_eq!(captured.text.as_deref(), Some(body));

            wait_for_conversation(bob, alice_id).await;
            let bob_conversation = bob
                .conversation(&alice_id)
                .await
                .unwrap()
                .expect("Sending a message should create a conversation");
            assert_eq!(bob_conversation.id(), &alice_id);
            assert_eq!(bob_conversation.contact().id(), &alice_id);
            assert!(!bob_conversation.is_channel());
            assert_eq!(bob_conversation.preview().unwrap(), Some(body));
            assert!(bob_conversation.updated_at().is_some());

            let bob_conversations = bob.conversations().await.unwrap();
            assert_eq!(bob_conversations.len(), 1);
            assert_eq!(bob_conversations[0].id(), &alice_id);

            wait_for_conversation(alice, bob_id).await;
            let alice_conversation = alice
                .conversation(&bob_id)
                .await
                .unwrap()
                .expect("Receiving a message should create a conversation");
            assert_eq!(alice_conversation.id(), &bob_id);
            assert_eq!(alice_conversation.contact().id(), &bob_id);
            assert!(!alice_conversation.is_channel());
            assert_eq!(alice_conversation.preview().unwrap(), Some(body));

            let alice_conversations = alice.conversations().await.unwrap();
            assert_eq!(alice_conversations.len(), 1);
            assert_eq!(alice_conversations[0].id(), &bob_id);

            assert!(bob.remove_conversations(&[]).await.is_ok());
            assert!(bob.remove_conversation(&alice_id).await.is_ok());
            assert!(bob.conversation(&alice_id).await.unwrap().is_none());
            assert!(bob.conversations().await.unwrap().is_empty());

            assert!(alice.remove_conversations(&[bob_id]).await.is_ok());
            assert!(alice.conversation(&bob_id).await.unwrap().is_none());
            assert!(alice.conversations().await.unwrap().is_empty());
        })
        .await;
    }
}

mod messages {
    use super::*;

    #[tokio::test]
    #[ignore = "requires live messaging service"]
    #[serial]
    async fn test_message_delivery() {
        let (bob, alice, mut received_rx) =
            create_clients_with_recipient_message_capture(TestUser::Bob, TestUser::Alice);
        with_clients(bob, alice, async |bob, alice| {
            let bob_id = *bob.user_id();
            let alice_id = *alice.user_id();

            make_friends_by_request(bob, alice).await;

            let text = "message delivery verification";
            let sent = bob
                .message(Some(alice_id))
                .with_content_text(text)
                .send()
                .await
                .unwrap();
            assert_eq!(sent.from(), Some(&bob_id));
            assert_eq!(sent.recipient(), &alice_id);
            assert_eq!(sent.message_type(), MessageType::Content);
            assert!(sent.sent_at().is_some());
            assert!(sent.received_at().is_none());
            assert!(sent.created_at() <= SystemTime::now());

            let content = sent.payload_as_content().unwrap();
            assert_eq!(content.content_type(), "text/plain");
            assert_eq!(content.as_text().unwrap(), text);
            assert_eq!(content.as_binary().unwrap(), text.as_bytes());

            let captured = receive_captured(&mut received_rx).await;
            assert_eq!(captured.id, *sent.id());
            assert_eq!(captured.from, Some(bob_id));
            assert_eq!(captured.recipient, alice_id);
            assert_eq!(captured.content_type, "text/plain");
            assert_eq!(captured.body.as_deref(), Some(text.as_bytes()));
            assert_eq!(captured.text.as_deref(), Some(text));

            let binary = vec![0u8, 1, 2, 3, 255];
            let sent = bob
                .message(Some(alice_id))
                .with_content_binary(binary.clone())
                .send()
                .await
                .unwrap();
            assert_eq!(sent.recipient(), &alice_id);
            let content = sent.payload_as_content().unwrap();
            assert_eq!(content.content_type(), "application/octet-stream");
            assert_eq!(content.as_binary().unwrap(), binary);
            assert_eq!(content.as_text().unwrap(), "\0\u{1}\u{2}\u{3}\u{fffd}");

            let captured = receive_captured(&mut received_rx).await;
            assert_eq!(captured.id, *sent.id());
            assert_eq!(captured.from, Some(bob_id));
            assert_eq!(captured.recipient, alice_id);
            assert_eq!(captured.content_type, "application/octet-stream");
            assert_eq!(captured.body, Some(binary));
        })
        .await;
    }
}

// ---------------------------------------------------------------------------
// Sessions
// ---------------------------------------------------------------------------

mod sessions {
    use super::*;

    #[tokio::test]
    #[ignore = "requires live messaging service"]
    #[serial]
    async fn test_sessions() {
        with_started_client(Client::new(build_options(TestUser::Bob)), async |client| {
            let rc = client.sessions().await;
            assert!(rc.is_ok());

            let sessions = rc.unwrap();
            let current = sessions
                .iter()
                .find(|session| session.device_id() == client.device_id());
            assert!(
                current.is_some(),
                "The current device session should be listed"
            );

            let current = current.unwrap();
            assert!(current.is_online());
            assert!(current.last_active_timestamp() > std::time::UNIX_EPOCH);

            let count = sessions
                .iter()
                .filter(|session| session.device_id() == client.device_id())
                .count();
            assert!(
                count == 1,
                "Expected exactly one session for the current device"
            );

            let rc = client.revoke_session(client.device_id()).await;
            assert!(rc.is_err());
            let error = rc.err().unwrap().to_string();
            assert!(error.contains("Cannot revoke the current session"));

            // Revoking an unrelated device is rejected by the service.
            let unknown_device = Id::from(KeyPair::random().public_key());
            let rc = client.revoke_session(&unknown_device).await;
            assert!(rc.is_err());

            let error = rc.err().unwrap().to_string();
            assert!(error.contains("code=-101"));
            assert!(error.contains("not exists"));
        })
        .await;
    }
}

// ---------------------------------------------------------------------------
// Channels
// ---------------------------------------------------------------------------

mod channels {
    use super::*;

    #[tokio::test]
    #[ignore = "requires live messaging service"]
    #[serial]
    async fn test_channel_creation_metadata_and_tickets() {
        with_started_client(Client::new(build_options(TestUser::Bob)), async |bob| {
            let channel = create_channel(
                bob,
                Permission::MemberInvite,
                "  API channel creation  ",
                Some("initial notice"),
                true,
            )
            .await;
            let channel_id = *channel.id();

            assert_eq!(channel.name(), Some("API channel creation"));
            assert_eq!(channel.contact_type(), ContactType::Channel);
            assert_eq!(channel.permission(), Permission::MemberInvite);
            assert_eq!(channel.notice(), Some("initial notice"));
            assert!(channel.is_announced());
            assert_eq!(channel.size(), 1);
            assert!(channel.has_member(bob.user_id()));
            assert!(channel.member(bob.user_id()).is_some());

            let contact = bob.contact(&channel_id).await.unwrap().unwrap();
            assert_eq!(contact.contact_type(), ContactType::Channel);
            assert_eq!(contact.name(), Some("API channel creation"));
            let contacts = bob.contacts().await.unwrap();
            assert!(contacts.iter().any(|contact| contact.id() == &channel_id));

            let error = bob
                .create_channel(Permission::Public, "   ", None::<String>, false)
                .await
                .err()
                .unwrap()
                .to_string();
            assert!(error.contains("Channel name is required"));

            let bearer = bob.create_invite_ticket(&channel_id, None).await.unwrap();
            assert!(bearer.is_bearer_ticket());
            assert!(!bearer.is_named_ticket());
            assert_eq!(bearer.channel_id(), &channel_id);
            assert_eq!(bearer.inviter(), bob.user_id());
            assert!(bearer.invitee().is_none());
            assert!(bearer.is_genuine());
            assert!(!bearer.is_expired());
            assert!(!bearer.session_key().is_empty());

            let invitee = Id::from(KeyPair::random().public_key());
            let named = bob
                .create_invite_ticket(&channel_id, Some(invitee))
                .await
                .unwrap();
            assert!(named.is_named_ticket());
            assert!(!named.is_bearer_ticket());
            assert_eq!(named.invitee(), Some(&invitee));
            assert_eq!(named.channel_id(), &channel_id);
            assert!(named.is_genuine());
            assert!(!named.is_expired());

            let mut editor = boson::messaging::ChannelHandler::edit(&*channel);
            editor.set_name("API channel creation updated".to_string());
            editor.set_notice(Some("updated notice".to_string()));
            editor.set_announce(false);
            editor.set_permission(Permission::Public);
            let updated = editor.build();
            assert!(bob.update_channel_info(&updated).await.is_ok());

            let updated_contact = bob.contact(&channel_id).await.unwrap().unwrap();
            assert_eq!(updated_contact.name(), Some("API channel creation updated"));
            assert!(updated_contact.updated() >= contact.updated());

            let error = bob
                .update_channel_info(&updated)
                .await
                .err()
                .unwrap()
                .to_string();
            assert!(error.contains("Channel information has not changed"));

            let error = bob
                .leave_channel(&channel_id)
                .await
                .err()
                .unwrap()
                .to_string();
            assert!(error.contains("owner cannot leave"));

            assert!(bob.remove_channel(&channel_id).await.is_ok());
            assert!(bob.contact(&channel_id).await.unwrap().is_none());
            let error = bob
                .remove_channel(&channel_id)
                .await
                .err()
                .unwrap()
                .to_string();
            assert!(error.contains("does not exist"));
        })
        .await;
    }

    #[tokio::test]
    #[ignore = "requires live messaging service"]
    #[serial]
    async fn test_channel_message() {
        let (bob, alice, mut received_rx) =
            create_clients_with_sender_message_capture(TestUser::Bob, TestUser::Alice);
        with_clients(bob, alice, async |bob, alice| {
            let bob_id = *bob.user_id();
            let alice_id = *alice.user_id();

            let channel = create_channel(
                bob,
                Permission::OwnerInvite,
                "API channel membership",
                None,
                false,
            )
            .await;
            let channel_id = *channel.id();

            let ticket = bob
                .create_invite_ticket(&channel_id, Some(alice_id))
                .await
                .unwrap();
            assert!(ticket.is_named_ticket());
            assert_eq!(ticket.invitee(), Some(&alice_id));
            let duplicate_ticket = ticket.clone();

            let joined = alice.join_channel(ticket).await.unwrap();
            assert_eq!(joined.id(), &channel_id);
            assert!(joined.has_member(&bob_id));
            assert!(joined.has_member(&alice_id));
            assert_eq!(joined.name(), channel.name());
            assert_eq!(joined.permission(), Permission::OwnerInvite);

            let error = alice
                .join_channel(duplicate_ticket)
                .await
                .err()
                .unwrap()
                .to_string();
            assert!(error.contains("Already joined"));

            let error = alice
                .create_invite_ticket(&channel_id, None)
                .await
                .err()
                .unwrap()
                .to_string();
            assert!(error.contains("Insufficient permission"));

            let mut editor = boson::messaging::ChannelHandler::edit(&*joined);
            editor.set_name("not allowed".to_string());
            let attempt = editor.build();
            let error = alice
                .update_channel_info(&attempt)
                .await
                .err()
                .unwrap()
                .to_string();
            assert!(error.contains("Only the channel owner"));

            let error = alice
                .remove_channel(&channel_id)
                .await
                .err()
                .unwrap()
                .to_string();
            assert!(error.contains("Only the owner"));

            let body = "Alice channel message to Bob";
            let sent = alice
                .message(Some(channel_id))
                .with_content_text(body)
                .send()
                .await
                .unwrap();
            assert_eq!(sent.from(), Some(&alice_id));
            assert_eq!(sent.recipient(), &channel_id);

            let captured = receive_captured(&mut received_rx).await;
            assert_eq!(captured.id, *sent.id());
            assert_eq!(captured.from, Some(alice_id));
            assert_eq!(captured.recipient, channel_id);
            assert_eq!(captured.content_type, "text/plain");
            assert_eq!(captured.text.as_deref(), Some(body));
            assert_eq!(
                captured.body,
                sent.payload_as_content()
                    .and_then(|content| content.as_binary().ok())
            );

            let conversation = bob
                .conversation(&channel_id)
                .await
                .unwrap()
                .expect("A channel message should create a conversation");
            assert!(conversation.is_channel());
            assert_eq!(conversation.id(), &channel_id);
            assert_eq!(conversation.contact().id(), &channel_id);
            assert_eq!(conversation.contact().contact_type(), ContactType::Channel);
            assert_eq!(conversation.preview().unwrap(), Some(body));
            assert!(
                bob.conversations()
                    .await
                    .unwrap()
                    .iter()
                    .any(|conversation| conversation.id() == &channel_id)
            );

            assert!(alice.leave_channel(&channel_id).await.is_ok());
            assert!(alice.contact(&channel_id).await.unwrap().is_none());
            assert!(alice.leave_channel(&channel_id).await.is_err());

            assert!(bob.remove_channel(&channel_id).await.is_ok());
            assert!(bob.contact(&channel_id).await.unwrap().is_none());
        })
        .await;
    }

    #[tokio::test]
    #[ignore = "requires live messaging service"]
    #[serial]
    async fn test_channel_member() {
        let (bob, alice) = create_clients(TestUser::Bob, TestUser::Alice);
        with_clients(bob, alice, async |bob, alice| {
            let bob_id = *bob.user_id();
            let alice_id = *alice.user_id();

            let (channel_id, _) =
                create_channel_with_member(bob, alice, "API channel member management").await;

            // A regular member cannot manage other members.
            let error = alice
                .set_channel_members_role(&channel_id, &[bob_id], Role::Member)
                .await
                .err()
                .unwrap()
                .to_string();
            assert!(error.contains("Only a channel owner or moderator"));

            let error = alice
                .ban_channel_members(&channel_id, &[bob_id])
                .await
                .err()
                .unwrap()
                .to_string();
            assert!(error.contains("Only a channel owner or moderator"));

            // The owner may promote and demote members.
            assert!(
                bob.set_channel_members_role(&channel_id, &[alice_id], Role::Moderator)
                    .await
                    .is_ok()
            );
            assert!(
                bob.set_channel_members_role(&channel_id, &[alice_id], Role::Member)
                    .await
                    .is_ok()
            );

            // Ownership and banning have dedicated operations.
            let error = bob
                .set_channel_members_role(&channel_id, &[alice_id], Role::Owner)
                .await
                .err()
                .unwrap()
                .to_string();
            assert!(error.contains("Owner and Banned roles cannot be assigned"));

            let error = bob
                .set_channel_members_role(&channel_id, &[alice_id], Role::Banned)
                .await
                .err()
                .unwrap()
                .to_string();
            assert!(error.contains("Owner and Banned roles cannot be assigned"));

            for error in [
                bob.set_channel_members_role(&channel_id, &[], Role::Member)
                    .await
                    .err()
                    .unwrap()
                    .to_string(),
                bob.ban_channel_members(&channel_id, &[])
                    .await
                    .err()
                    .unwrap()
                    .to_string(),
                bob.unban_channel_members(&channel_id, &[])
                    .await
                    .err()
                    .unwrap()
                    .to_string(),
                bob.remove_channel_members(&channel_id, &[])
                    .await
                    .err()
                    .unwrap()
                    .to_string(),
            ] {
                assert!(error.contains("No members specified"));
            }

            assert!(
                bob.ban_channel_members(&channel_id, &[alice_id])
                    .await
                    .is_ok()
            );
            assert!(
                bob.unban_channel_members(&channel_id, &[alice_id])
                    .await
                    .is_ok()
            );
            assert!(
                bob.remove_channel_members(&channel_id, &[alice_id])
                    .await
                    .is_ok()
            );
            assert!(alice.leave_channel(&channel_id).await.is_err());

            assert!(bob.remove_channel(&channel_id).await.is_ok());
        })
        .await;
    }

    #[tokio::test]
    #[ignore = "requires live messaging service"]
    #[serial]
    async fn test_channel_session_key_rotation() {
        let (rotated, _rotated_rx) = mpsc::unbounded_channel();
        let bob =
            create_client_with_channel_listener(TestUser::Bob, ChannelRotationCapture { rotated });
        let alice = Client::new(build_options(TestUser::Alice));

        with_clients(bob, alice, async |bob, alice| {
            let (channel_id, _) =
                create_channel_with_member(bob, alice, "API channel session rotation").await;

            let previous_session_id = *bob
                .create_invite_ticket(&channel_id, None)
                .await
                .unwrap()
                .session_id();

            // Only the channel owner may rotate the session key.
            assert!(alice.rotate_channel_session_key(&channel_id).await.is_err());
            assert!(bob.rotate_channel_session_key(&channel_id).await.is_ok());

            //  let rotated_channel = time::timeout(Duration::from_secs(15), rotated_rx.recv())
            //      .await
            //      .expect("The channel owner should receive the rotation callback")
            //      .expect("The rotation listener should remain open");
            //  assert_eq!(rotated_channel, channel_id);

            let rotated_session_id = *bob
                .create_invite_ticket(&channel_id, None)
                .await
                .unwrap()
                .session_id();
            assert_ne!(previous_session_id, rotated_session_id);

            assert!(bob.remove_channel(&channel_id).await.is_ok());
        })
        .await;
    }
}
