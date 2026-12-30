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

use boson_api::{CryptoContext, CryptoIdentity, Id, Identity, cbor::Value};
use log::warn;
use rumqttc::{AsyncClient, PublishOptions};
use std::{
    cell::RefCell,
    rc::Rc,
    sync::atomic::Ordering,
    time::{Duration, SystemTime},
};

use crate::internal::rpc::{error::RPCError, request::RPCRequest, response};
use crate::internal::{
    PhotonChannel, PhotonContact, PhotonConversation, PhotonFriendRequest, PhotonMessage, Topic,
};
use crate::{ContactHandler, Error, MessageOriginated, MessageType, Result};

use super::ClientEngine;
use super::mqtt::MAX_MESSAGE_SIZE;

const RPC_TIMEOUT: Duration = Duration::from_secs(15);
const PUBLISH_TIMEOUT: Duration = Duration::from_secs(15);

impl ClientEngine {
    pub(super) fn origin_timestamp(&self) -> i64 {
        let now = boson_api::as_ms!(SystemTime::now()) as i64;
        let mut prev = self.origin_timestamp.load(Ordering::SeqCst);
        loop {
            let next = now.max(prev.saturating_add(1));
            match self.origin_timestamp.compare_exchange_weak(
                prev,
                next,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => return next,
                Err(actual) => prev = actual,
            }
        }
    }

    pub(super) fn user_id(&self) -> &Id {
        self.user_identity.id()
    }

    pub(super) fn device_id(&self) -> &Id {
        self.device_identity.id()
    }

    pub(super) fn peer_id(&self) -> &Id {
        self.options.peer_id()
    }

    pub(super) fn advance_contacts_revision(&self, revision: i32) {
        self.contacts_revision.set(revision);
    }

    pub(crate) async fn put_contact(&self, contact: &PhotonContact) -> Result<()> {
        let revision = self.contacts_revision.get();
        self.repository
            .borrow_mut()
            .put_contact(revision, contact, contact.session_key())?;
        self.repository
            .borrow_mut()
            .refresh_conversation(contact.id());
        Ok(())
    }

    pub(crate) fn get_channel(&self, id: &Id) -> Option<PhotonChannel> {
        self.repository.borrow_mut().load_channel(id).ok()?
    }

    pub(crate) fn put_channel(&self, channel: &PhotonChannel) -> Result<()> {
        let revision = self.contacts_revision.get();
        self.repository
            .borrow_mut()
            .put_channel(revision, channel)?;
        self.repository
            .borrow_mut()
            .refresh_conversation(channel.id());
        Ok(())
    }

    pub(crate) async fn remove_contact(&self, contact_id: &Id) {
        let revision = self.contacts_revision.get();
        if let Err(error) = self
            .repository
            .borrow_mut()
            .remove_contact(revision, contact_id)
        {
            warn!("Failed to remove contact {contact_id}: {error}");
        }
        self.repository
            .borrow_mut()
            .remove_channel_locally(contact_id)
            .ok();
        self.repository
            .borrow_mut()
            .remove_conversation_cache(contact_id);
        self.blocked_contacts.borrow_mut().remove(contact_id);
    }

    pub(crate) async fn conversation_or_create(
        &self,
        id: &Id,
    ) -> Result<Rc<RefCell<PhotonConversation>>> {
        if let Ok(Some(conversation)) = self.repository.borrow_mut().load_conversation(id) {
            return Ok(conversation);
        };

        let contact = self
            .get_contact(id)
            .await
            .ok_or_else(|| Error::invalid_state(format!("No contact found for {id}")))?;
        let conversation = Rc::new(RefCell::new(PhotonConversation::new(contact)));
        self.repository
            .borrow_mut()
            .cache_conversation(conversation.clone());

        Ok(conversation)
    }

    pub(crate) fn ensure_session_context<'a>(
        &self,
        conversation: &'a mut PhotonConversation,
    ) -> Result<&'a mut crate::internal::SessionContext> {
        conversation.ensure_session_context(&self.session_context_factory)
    }

    pub(crate) fn put_friend_request(&self, request: &PhotonFriendRequest) -> Result<()> {
        self.repository.borrow_mut().put_friend_request(request)
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn seal_for(
    user_identity: &CryptoIdentity,
    device_id: &Id,
    service_context: &RefCell<CryptoContext>,
    recipient: &Id,
    message_type: i32,
    timestamp: i64,
    body: Vec<u8>,
    inner: Option<&Id>,
    what: &str,
) -> Result<(PhotonMessage, Vec<u8>)> {
    let body = match inner {
        Some(peer) => user_identity
            .encrypt(peer, &body)
            .map_err(|error| Error::authentication(format!("Encrypting {what} failed: {error}")))?,
        None => body,
    };
    if timestamp < 0 {
        return Err(Error::encoding("Message timestamp is negative"));
    }
    let message = PhotonMessage::bytes(
        PhotonMessage::message_id(device_id, timestamp)?,
        *recipient,
        MessageType::from_i32(message_type).unwrap(),
        timestamp,
        Value::Bytes(body),
    );
    let encoded = message.serialize();
    let payload = service_context
        .borrow_mut()
        .encrypt(&encoded)
        .map_err(|error| Error::authentication(format!("Encrypting {what} failed: {error}")))?;
    Ok((message, payload))
}

fn check_outbox_size(payload_len: usize) -> Result<()> {
    // Topic length and bytes, QoS 1 packet identifier, and zero MQTT 5 properties.
    let remaining = payload_len
        .checked_add(2 + Topic::DeviceOutbox.as_str().len() + 2 + 1)
        .ok_or_else(|| Error::invalid_input("MQTT packet size is out of range"))?;
    let mut value = remaining;
    let mut header = 1;
    loop {
        header += 1;
        if value < 128 {
            break;
        }
        value /= 128;
    }
    if remaining > MAX_MESSAGE_SIZE.saturating_sub(header) {
        return Err(Error::invalid_input(
            "Message exceeds the MQTT packet size limit",
        ));
    }
    Ok(())
}

fn enqueue_outbox(
    client: &AsyncClient,
    payload: Vec<u8>,
    what: &str,
) -> Result<rumqttc::PublishNotice> {
    check_outbox_size(payload.len())?;

    // Non-blocking enqueue: a blocked sender waiting for queue space would
    // outlive a disconnect + session reset and transmit on the next connection.
    client
        .try_publish_tracked(
            Topic::DeviceOutbox.as_str(),
            payload,
            PublishOptions::at_least_once(),
        )
        .map_err(|error| Error::invalid_state(format!("Publishing {what} failed: {error}")))
}

async fn publish_outbox_confirmed(
    client: &AsyncClient,
    payload: Vec<u8>,
    what: &str,
) -> Result<()> {
    let notice = enqueue_outbox(client, payload, what)?;
    notice.wait_completion_async().await.map_err(|error| {
        Error::invalid_state(format!("MQTT publish of {what} was not confirmed: {error}"))
    })
}

/// Publishes a sealed outbox message and waits for the broker's PUBACK.
pub(crate) async fn publish_outbox(
    client: &AsyncClient,
    payload: Vec<u8>,
    what: &str,
) -> Result<()> {
    tokio::time::timeout(
        PUBLISH_TIMEOUT,
        publish_outbox_confirmed(client, payload, what),
    )
    .await
    .map_err(|_| {
        Error::invalid_state(format!(
            "Timed out waiting for MQTT acknowledgement of {what}"
        ))
    })?
}

impl ClientEngine {
    async fn prepare_outbox_envelope(&self, mut message: PhotonMessage) -> Result<Vec<u8>> {
        use crate::MessageHandler;

        let payload = message.payload_as_bytes();
        let encrypted = if payload.is_empty() {
            Vec::new()
        } else {
            match message.message_type() {
                MessageType::Content => {
                    let conversation_id = message
                        .conversation_id()
                        .copied()
                        .unwrap_or_else(|| *message.recipient());
                    let conversation = self.conversation_or_create(&conversation_id).await?;
                    let mut conversation = conversation.borrow_mut();
                    let session = self.ensure_session_context(&mut conversation)?;
                    session.tx_crypto_context()?.encrypt(payload)?
                }
                MessageType::Control => {
                    if message.recipient() == self.peer_id() {
                        payload.to_vec()
                    } else {
                        self.user_identity
                            .encrypt(message.recipient(), payload)
                            .map_err(|error| {
                                Error::encoding(format!(
                                    "Encrypting message payload failed: {error}"
                                ))
                            })?
                    }
                }
                MessageType::State => {
                    return Err(Error::invalid_state(
                        "INTERNAL ERROR: messaging client is not supposed to send state messages",
                    ));
                }
                MessageType::Handshake => self
                    .user_identity
                    .encrypt(message.recipient(), payload)
                    .map_err(|error| {
                        Error::encoding(format!("Encrypting message payload failed: {error}"))
                    })?,
            }
        };

        message.set_payload(encrypted);
        let encoded = message.serialize();
        self.service_context
            .borrow_mut()
            .encrypt(&encoded)
            .map_err(|error| Error::authentication(format!("Encrypting message failed: {error}")))
    }

    /// Encrypts `message` for its recipient, publishes it to the device outbox,
    /// and waits for the broker's PUBACK.
    pub(super) async fn send_message_internal(&self, message: PhotonMessage) -> Result<()> {
        self.connected_client()?;
        let envelope = self.prepare_outbox_envelope(message).await?;
        let mqtt = self.connected_client()?;
        publish_outbox(&mqtt, envelope, "message").await
    }

    /// Sends an RPC request to `recipient` and awaits the matching response,
    /// subject to [`RPC_TIMEOUT`].
    pub(super) async fn send_rpccall(
        &self,
        recipient: &Id,
        request: RPCRequest,
    ) -> Result<response::Value> {
        let timestamp = self.origin_timestamp();
        let method = request.method();
        let request = request.with_id(timestamp);
        let payload = request.serialize()?;
        let mut call = self.pending_calls.register(timestamp, method, *recipient)?;

        let message_id = PhotonMessage::message_id(self.device_identity.id(), timestamp)?;
        let message = PhotonMessage::bytes(
            message_id,
            *recipient,
            MessageType::Control,
            timestamp,
            Value::Bytes(payload),
        );

        tokio::time::timeout(RPC_TIMEOUT, async {
            self.connected_client()?;
            let envelope = self.prepare_outbox_envelope(message).await?;
            let mqtt = self.connected_client()?;
            let notice = enqueue_outbox(&mqtt, envelope, "RPC request")?;
            let ack = notice.wait_completion_async();
            tokio::pin!(ack);
            // Settle as soon as a matching RPC reply arrives, even if PUBACK
            // is lost or the transport drops before PUBACK.
            tokio::select! {
                biased;
                response = &mut call => response,
                ack_result = &mut ack => {
                    ack_result.map_err(|error| {
                        Error::invalid_state(format!(
                            "MQTT publish of RPC request was not confirmed: {error}"
                        ))
                    })?;
                    call.await
                }
            }
        })
        .await
        .map_err(|_| {
            warn!(
                "RPC '{method:?}' to {} timed out after {:?}",
                recipient, RPC_TIMEOUT
            );
            RPCError::timeout()
        })?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        FriendRequestHandler, MessageHandler, client_listeners::ClientListeners,
        internal::verticle::VerticleOptions, options::OptionsBuilder,
    };
    use boson_api::cbor;
    use rumqttc::{MqttOptions, SessionMode};
    use std::{
        collections::VecDeque,
        io,
        sync::{Arc, Mutex, atomic::AtomicBool},
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};

    async fn read_packet(stream: &mut DuplexStream, header: u8) -> Vec<u8> {
        assert_eq!(stream.read_u8().await.unwrap(), header);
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
        body
    }

    async fn accept_connection(stream: &mut DuplexStream) {
        let connect = read_packet(stream, 0x10).await;
        assert_eq!(&connect[..6], b"\x00\x04MQTT");
        assert_eq!(connect[6], 5);
        // Photon returns a successful CONNACK with Session Present clear.
        stream.write_all(&[0x20, 3, 0, 0, 0]).await.unwrap();
    }

    struct TempDir(std::path::PathBuf);
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn random_key_id() -> Id {
        Id::from(boson_api::signature::KeyPair::random().public_key())
    }

    fn test_engine() -> (Rc<ClientEngine>, TempDir) {
        let (engine, _service, dir) = test_engine_with_service_identity();
        (engine, dir)
    }

    fn test_engine_with_service_identity() -> (Rc<ClientEngine>, boson_api::CryptoIdentity, TempDir)
    {
        let dir =
            TempDir(std::env::temp_dir().join(format!("boson-publish-test-{}", Id::random())));
        std::fs::create_dir_all(&dir.0).unwrap();
        let service_key = boson_api::signature::KeyPair::random();
        let service_id = Id::from(service_key.public_key());
        let service_identity = boson_api::CryptoIdentity::from(service_key);
        let options = Arc::new(
            OptionsBuilder::new()
                .with_peer_id(service_id)
                .with_peer_endpoint("mqtt://127.0.0.1:1883")
                .unwrap()
                .with_user_keypair(boson_api::signature::KeyPair::random())
                .with_device_keypair(boson_api::signature::KeyPair::random())
                .with_data_dir(&dir.0)
                .build()
                .unwrap(),
        );
        let listeners = Arc::new(ClientListeners::new(
            options.connection_listener(),
            options.message_listener(),
            options.channel_listener(),
            options.contact_listener(),
            options.session_listener(),
            options.friend_request_listener(),
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(false)),
        ));
        let engine = ClientEngine::new(VerticleOptions {
            options,
            listeners,
            test_connector: None,
        })
        .unwrap();
        engine
            .repository
            .borrow_mut()
            .open(engine.options.database_path())
            .unwrap();
        (engine, service_identity, dir)
    }

    fn encode_mqtt5_qos0_publish(topic: &str, payload: &[u8]) -> Vec<u8> {
        let topic_bytes = topic.as_bytes();
        // 2-byte topic length + topic + 1-byte zero properties + payload
        let remaining = 2 + topic_bytes.len() + 1 + payload.len();
        let mut packet = Vec::with_capacity(1 + 4 + remaining);
        packet.push(0x30);
        let mut len = remaining;
        loop {
            let mut byte = (len % 128) as u8;
            len /= 128;
            if len > 0 {
                byte |= 0x80;
            }
            packet.push(byte);
            if len == 0 {
                break;
            }
        }
        packet.extend_from_slice(&(topic_bytes.len() as u16).to_be_bytes());
        packet.extend_from_slice(topic_bytes);
        packet.push(0x00); // zero MQTT 5 properties
        packet.extend_from_slice(payload);
        packet
    }

    fn extract_qos1_publish_payload(body: &[u8]) -> (&[u8], [u8; 2]) {
        let topic_len = usize::from(u16::from_be_bytes([body[0], body[1]]));
        let pkid_offset = 2 + topic_len;
        let pkid = [body[pkid_offset], body[pkid_offset + 1]];
        // Decode MQTT 5 properties length varint after pkid.
        let mut idx = pkid_offset + 2;
        let mut props_len = 0usize;
        let mut shift = 0u32;
        loop {
            let byte = body[idx];
            idx += 1;
            props_len |= usize::from(byte & 0x7F) << shift;
            if byte & 0x80 == 0 {
                break;
            }
            shift += 7;
        }
        (&body[idx + props_len..], pkid)
    }

    #[tokio::test]
    async fn negative_puback_fails_and_no_matching_subscribers_succeeds() {
        let (socket, mut broker) = duplex(1024);
        let sockets = Mutex::new(VecDeque::from([socket]));
        let mut options = MqttOptions::new("photon-test", "localhost");
        options.set_session_mode(SessionMode::Persistent);
        options.set_socket_connector(move |_, _| {
            let socket = sockets.lock().unwrap().pop_front();
            async move { socket.ok_or_else(|| io::Error::other("unexpected connection")) }
        });
        let (client, mut eventloop) = AsyncClient::builder(options).try_build().unwrap();

        let broker_task = async move {
            accept_connection(&mut broker).await;
            let packet_id_offset = 2 + Topic::DeviceOutbox.as_str().len();

            let first = read_packet(&mut broker, 0x32).await;
            assert!(first.ends_with(b"rejected"));
            // PUBACK NotAuthorized (0x87), zero properties.
            broker
                .write_all(&[
                    0x40,
                    4,
                    first[packet_id_offset],
                    first[packet_id_offset + 1],
                    0x87,
                    0x00,
                ])
                .await
                .unwrap();

            let second = read_packet(&mut broker, 0x32).await;
            assert!(second.ends_with(b"accepted"));
            // PUBACK NoMatchingSubscribers (0x10), zero properties.
            broker
                .write_all(&[
                    0x40,
                    4,
                    second[packet_id_offset],
                    second[packet_id_offset + 1],
                    0x10,
                    0x00,
                ])
                .await
                .unwrap();
        };

        let send = async {
            let error = publish_outbox(&client, b"rejected".to_vec(), "first publish")
                .await
                .unwrap_err();
            assert!(error.to_string().contains("NotAuthorized"), "{error}");
            publish_outbox(&client, b"accepted".to_vec(), "second publish")
                .await
                .unwrap();
        };

        tokio::time::timeout(Duration::from_secs(5), async {
            tokio::select! {
                _ = async { tokio::join!(broker_task, send) } => {}
                _ = async {
                    loop {
                        if eventloop.poll().await.is_err() {
                            tokio::task::yield_now().await;
                        }
                    }
                } => unreachable!(),
            }
        })
        .await
        .expect("negative PUBACK should fail and NoMatchingSubscribers should succeed");
    }

    #[tokio::test]
    async fn reconnects_after_disconnect_before_puback() {
        let (first_socket, mut first_broker) = duplex(1024);
        let (second_socket, mut second_broker) = duplex(1024);
        let sockets = Mutex::new(VecDeque::from([first_socket, second_socket]));
        let mut options = MqttOptions::new("photon-test", "localhost");
        options.set_session_mode(SessionMode::Persistent);
        options.set_socket_connector(move |_, _| {
            let socket = sockets.lock().unwrap().pop_front();
            async move { socket.ok_or_else(|| io::Error::other("unexpected connection")) }
        });
        let (client, mut eventloop) = AsyncClient::builder(options).try_build().unwrap();

        let broker = async move {
            accept_connection(&mut first_broker).await;
            let body = read_packet(&mut first_broker, 0x32).await;
            assert!(body.ends_with(b"first"));
            drop(first_broker);

            accept_connection(&mut second_broker).await;
            let body = read_packet(&mut second_broker, 0x32).await;
            assert!(body.ends_with(b"second"));
            let packet_id = 2 + Topic::DeviceOutbox.as_str().len();
            second_broker
                .write_all(&[0x40, 2, body[packet_id], body[packet_id + 1]])
                .await
                .unwrap();
        };

        let send = async {
            let error = publish_outbox(&client, b"first".to_vec(), "first publish")
                .await
                .unwrap_err();
            assert!(error.to_string().contains("session reset"), "{error}");
            publish_outbox(&client, b"second".to_vec(), "second publish")
                .await
                .unwrap();
        };

        tokio::time::timeout(Duration::from_secs(5), async {
            tokio::select! {
                _ = async { tokio::join!(broker, send) } => {}
                _ = async {
                    loop {
                        if eventloop.poll().await.is_err() {
                            tokio::task::yield_now().await;
                        }
                    }
                } => unreachable!(),
            }
        })
        .await
        .expect("client should reconnect and receive a PUBACK for the second publish");
    }

    #[tokio::test]
    async fn send_message_internal_and_rpc_require_connection_and_puback() {
        let (engine, _dir) = test_engine();
        let (socket, mut broker) = duplex(4096);
        let sockets = Mutex::new(VecDeque::from([socket]));
        let mut options = MqttOptions::new("photon-test", "localhost");
        options.set_session_mode(SessionMode::Persistent);
        options.set_socket_connector(move |_, _| {
            let socket = sockets.lock().unwrap().pop_front();
            async move { socket.ok_or_else(|| io::Error::other("unexpected connection")) }
        });
        let (client, mut eventloop) = AsyncClient::builder(options).try_build().unwrap();
        *engine.mqtt_client.borrow_mut() = Some(client);
        engine.set_running(true);

        // Disconnected sends must fail fast without queueing.
        let target = random_key_id();
        let disconnected_err = engine
            .send_friend_request(&target, Some("hi".to_owned()))
            .await
            .unwrap_err();
        assert!(
            disconnected_err.to_string().contains("Not connected"),
            "{disconnected_err}"
        );
        assert!(engine.friend_request(&target).is_none());

        let broker_task = async move {
            accept_connection(&mut broker).await;
            let packet_id_offset = 2 + Topic::DeviceOutbox.as_str().len();

            // 1. Friend request rejected with NotAuthorized.
            let body = read_packet(&mut broker, 0x32).await;
            broker
                .write_all(&[
                    0x40,
                    4,
                    body[packet_id_offset],
                    body[packet_id_offset + 1],
                    0x87,
                    0x00,
                ])
                .await
                .unwrap();

            // 2. RPC request rejected with NotAuthorized (fails fast, does not hit 15s RPC_TIMEOUT).
            let body = read_packet(&mut broker, 0x32).await;
            broker
                .write_all(&[
                    0x40,
                    4,
                    body[packet_id_offset],
                    body[packet_id_offset + 1],
                    0x87,
                    0x00,
                ])
                .await
                .unwrap();

            // 3. Friend request accepted with Success.
            let body = read_packet(&mut broker, 0x32).await;
            broker
                .write_all(&[0x40, 2, body[packet_id_offset], body[packet_id_offset + 1]])
                .await
                .unwrap();
        };

        let send = async {
            engine.connected.set(true);

            let err = engine
                .send_friend_request(&target, Some("rejected".to_owned()))
                .await
                .unwrap_err();
            assert!(err.to_string().contains("NotAuthorized"), "{err}");
            assert!(engine.friend_request(&target).is_none());

            let rpc_err = engine.get_sessions().await.unwrap_err();
            assert!(rpc_err.to_string().contains("NotAuthorized"), "{rpc_err}");

            engine
                .send_friend_request(&target, Some("accepted".to_owned()))
                .await
                .unwrap();
            assert!(engine.friend_request(&target).is_some());
        };

        tokio::time::timeout(Duration::from_secs(5), async {
            tokio::select! {
                _ = async { tokio::join!(broker_task, send) } => {}
                _ = async {
                    loop {
                        if eventloop.poll().await.is_err() {
                            tokio::task::yield_now().await;
                        }
                    }
                } => unreachable!(),
            }
        })
        .await
        .expect("send_message_internal and send_rpccall should observe PUBACK reason codes");
    }

    #[tokio::test]
    async fn rpc_reply_settles_call_even_if_puback_is_lost_and_connection_drops() {
        use crate::internal::PhotonMessage;
        use futures::stream::{FuturesUnordered, StreamExt};

        let (engine, service_identity, _dir) = test_engine_with_service_identity();
        let service_id = *service_identity.id();
        let user_id = *engine.user_id();
        let device_id = *engine.device_id();
        let mut server_ctx = service_identity.create_crypto_context(&device_id).unwrap();

        let (socket, mut broker) = duplex(8192);
        let sockets = Mutex::new(VecDeque::from([socket]));
        let mut options = MqttOptions::new("photon-test", "localhost");
        options.set_session_mode(SessionMode::Persistent);
        options.set_socket_connector(move |_, _| {
            let socket = sockets.lock().unwrap().pop_front();
            async move { socket.ok_or_else(|| io::Error::other("unexpected connection")) }
        });
        let (client, eventloop) = AsyncClient::builder(options).try_build().unwrap();
        *engine.mqtt_client.borrow_mut() = Some(client);
        *engine.mqtt_eventloop.try_lock().unwrap() = Some(eventloop);
        engine.set_running(true);

        let broker_task = tokio::spawn(async move {
            accept_connection(&mut broker).await;

            // Read outgoing RPC request PUBLISH and intentionally DO NOT send PUBACK.
            let body = read_packet(&mut broker, 0x32).await;
            let (encrypted_envelope, _pkid) = extract_qos1_publish_payload(&body);
            let envelope_bytes = server_ctx.decrypt(encrypted_envelope).unwrap();
            let req_msg: PhotonMessage = cbor::from_slice(&envelope_bytes).unwrap();
            let req_cbor: Value = cbor::from_slice(req_msg.payload_as_bytes()).unwrap();
            let req_id = match req_cbor {
                Value::Map(map) => match map
                    .iter()
                    .find(|(key, _)| *key == Value::Text("id".into()))
                    .map(|(_, value)| value)
                {
                    Some(Value::Integer(id)) => i64::try_from(*id).unwrap(),
                    other => panic!("unexpected rpc id: {other:?}"),
                },
                other => panic!("unexpected rpc payload: {other:?}"),
            };

            // Deliver the matching SessionList RPC reply on DEVICE_INBOX, then drop the socket
            // immediately without ever sending PUBACK.
            let resp_map = vec![
                (Value::Text("id".into()), Value::Integer(req_id.into())),
                (Value::Text("m".into()), Value::Text("sl".into())),
                (Value::Text("r".into()), Value::Array(vec![])),
            ];
            let resp_payload = cbor::to_vec(&Value::Map(resp_map)).unwrap();
            let mut resp_msg = PhotonMessage::bytes(
                PhotonMessage::message_id(&service_id, req_id + 1).unwrap(),
                user_id,
                MessageType::Control,
                req_id + 1,
                Value::Bytes(resp_payload),
            );
            resp_msg.set_from(service_id);
            let encrypted_resp = server_ctx.encrypt(&resp_msg.serialize()).unwrap();
            let packet = encode_mqtt5_qos0_publish(Topic::DeviceInbox.as_str(), &encrypted_resp);
            broker.write_all(&packet).await.unwrap();
            drop(broker);
        });

        let local = tokio::task::LocalSet::new();
        local
            .run_until(async move {
                let mut pending = FuturesUnordered::new();

                // Complete initial CONNACK.
                let event = engine.poll_event().await.unwrap();
                assert!(matches!(
                    event,
                    rumqttc::Event::Incoming(rumqttc::Incoming::ConnAck(_))
                ));
                engine.connected.set(true);

                let rpc_engine = engine.clone();
                let rpc_task =
                    tokio::task::spawn_local(async move { rpc_engine.get_sessions().await });
                tokio::task::yield_now().await;

                // Drive transport events until the reply arrives and the socket closes.
                let sessions = tokio::time::timeout(Duration::from_secs(5), async {
                    let mut rpc_task = rpc_task;
                    loop {
                        tokio::select! {
                            res = &mut rpc_task => break res.unwrap(),
                            ev = engine.poll_event() => match ev {
                                Ok(event) => engine.dispatch_event(event, &mut pending),
                                Err(error) => engine.poll_event_error(error),
                            },
                            Some(()) = pending.next(), if !pending.is_empty() => {}
                        }
                    }
                })
                .await
                .expect("RPC reply should settle even without PUBACK")
                .expect("RPC call must succeed when reply arrived before disconnect");
                assert!(sessions.is_empty());
            })
            .await;

        broker_task.await.unwrap();
    }

    #[tokio::test]
    async fn full_publish_queue_fails_fast_and_never_sends_after_reconnect() {
        let (first_socket, mut first_broker) = duplex(2048);
        let (second_socket, mut second_broker) = duplex(2048);
        let sockets = Mutex::new(VecDeque::from([first_socket, second_socket]));
        let mut options = MqttOptions::new("photon-test", "localhost");
        options.set_session_mode(SessionMode::Persistent);
        options.set_socket_connector(move |_, _| {
            let socket = sockets.lock().unwrap().pop_front();
            async move { socket.ok_or_else(|| io::Error::other("unexpected connection")) }
        });
        let (client, mut eventloop) = AsyncClient::builder(options)
            .capacity(1)
            .try_build()
            .unwrap();

        let broker_task = tokio::spawn(async move {
            accept_connection(&mut first_broker).await;
            drop(first_broker);

            accept_connection(&mut second_broker).await;
            let body = read_packet(&mut second_broker, 0x32).await;
            let (payload, pkid) = extract_qos1_publish_payload(&body);
            assert_eq!(payload, b"after-reconnect");
            second_broker
                .write_all(&[0x40, 2, pkid[0], pkid[1]])
                .await
                .unwrap();
        });

        let event = eventloop.poll().await.unwrap();
        assert!(matches!(
            event,
            rumqttc::Event::Incoming(rumqttc::Incoming::ConnAck(_))
        ));

        // Fill the 1-slot bounded queue without polling eventloop.
        let queued_notice = enqueue_outbox(&client, b"queued".to_vec(), "queued").unwrap();

        // A second publish while the queue is full must fail immediately instead of
        // blocking until a later reconnect frees capacity.
        let overflow_err = tokio::time::timeout(
            Duration::from_millis(200),
            publish_outbox(&client, b"overflow".to_vec(), "overflow"),
        )
        .await
        .expect("full queue must fail immediately rather than block")
        .unwrap_err();
        assert!(
            overflow_err
                .to_string()
                .contains("Publishing overflow failed"),
            "{overflow_err}"
        );

        // Simulate disconnect + prepare_reconnect cleanup (clean + reset_session_state).
        eventloop.clean();
        eventloop.reset_session_state();
        assert_eq!(
            queued_notice.wait_completion_async().await.unwrap_err(),
            rumqttc::PublishNoticeError::SessionReset
        );

        // Reconnect and send a fresh publish; neither "queued" nor "overflow" may be sent.
        let event = eventloop.poll().await.unwrap();
        assert!(matches!(
            event,
            rumqttc::Event::Incoming(rumqttc::Incoming::ConnAck(_))
        ));
        let fresh = enqueue_outbox(&client, b"after-reconnect".to_vec(), "fresh").unwrap();
        loop {
            if matches!(
                eventloop.poll().await.unwrap(),
                rumqttc::Event::Incoming(rumqttc::Incoming::PubAck(_))
            ) {
                break;
            }
        }
        fresh.wait_completion_async().await.unwrap();
        broker_task.await.unwrap();
    }

    #[tokio::test]
    async fn accept_friend_request_reuses_deterministic_session_key_on_retry() {
        use crate::internal::{
            PhotonFriendRequest, PhotonMessage,
            engine::operations::derive_friend_session_key_from_seed,
            handshake::{Body as HandshakeBody, Handshake},
        };
        use futures::stream::{FuturesUnordered, StreamExt};

        // Pure derivation properties & cross-language stability check.
        let fixed_seed = [0x11u8; 32];
        let fixed_peer = Id::try_from([0x22u8; 32].as_slice()).unwrap();
        let fixed_created_at = 1_700_000_000_000i64;
        let k1 = derive_friend_session_key_from_seed(&fixed_seed, &fixed_peer, fixed_created_at)
            .unwrap();
        let k2 = derive_friend_session_key_from_seed(&fixed_seed, &fixed_peer, fixed_created_at)
            .unwrap();
        let k_other_time =
            derive_friend_session_key_from_seed(&fixed_seed, &fixed_peer, fixed_created_at + 1)
                .unwrap();
        let k_other_peer = derive_friend_session_key_from_seed(
            &fixed_seed,
            &Id::try_from([0x33u8; 32].as_slice()).unwrap(),
            fixed_created_at,
        )
        .unwrap();
        assert_eq!(k1.private_key().as_bytes(), k2.private_key().as_bytes());
        assert_eq!(
            k1.private_key().seed(),
            [
                0x42, 0xe6, 0x03, 0x09, 0xc9, 0xfc, 0x14, 0x09, 0x69, 0xe1, 0xf8, 0xbc, 0x93, 0x0f,
                0xb7, 0xca, 0x34, 0xcc, 0xf2, 0x15, 0x3f, 0x9e, 0x11, 0xfe, 0x36, 0xf4, 0x62, 0x70,
                0xa7, 0xb2, 0x56, 0xd9,
            ]
        );
        assert_ne!(
            k1.private_key().as_bytes(),
            k_other_time.private_key().as_bytes()
        );
        assert_ne!(
            k1.private_key().as_bytes(),
            k_other_peer.private_key().as_bytes()
        );

        // End-to-end accept retry after rejected PUBACK must send the exact same session key.
        let (engine, service_identity, _dir) = test_engine_with_service_identity();
        let service_id = *service_identity.id();
        let user_id = *engine.user_id();
        let device_id = *engine.device_id();
        let mut server_ctx = service_identity.create_crypto_context(&device_id).unwrap();

        let peer_key = boson_api::signature::KeyPair::random();
        let peer_id = Id::from(peer_key.public_key());
        let peer_identity = boson_api::CryptoIdentity::from(peer_key);

        let created_at = boson_api::as_ms!(std::time::SystemTime::now()) as i64;
        let request =
            PhotonFriendRequest::new(peer_id, peer_id, Some("hi"), created_at, Some(created_at));
        engine
            .repository
            .borrow_mut()
            .put_friend_request(&request)
            .unwrap();

        let (socket, mut broker) = duplex(8192);
        let sockets = Mutex::new(VecDeque::from([socket]));
        let mut options = MqttOptions::new("photon-test", "localhost");
        options.set_session_mode(SessionMode::Persistent);
        options.set_socket_connector(move |_, _| {
            let socket = sockets.lock().unwrap().pop_front();
            async move { socket.ok_or_else(|| io::Error::other("unexpected connection")) }
        });
        let (client, eventloop) = AsyncClient::builder(options).try_build().unwrap();
        *engine.mqtt_client.borrow_mut() = Some(client);
        *engine.mqtt_eventloop.try_lock().unwrap() = Some(eventloop);
        engine.set_running(true);

        let broker_task = tokio::spawn(async move {
            accept_connection(&mut broker).await;

            let extract_accept_key =
                |body: &[u8], server_ctx: &mut boson_api::CryptoContext| -> (Vec<u8>, [u8; 2]) {
                    let (encrypted_envelope, pkid) = extract_qos1_publish_payload(body);
                    let envelope_bytes = server_ctx.decrypt(encrypted_envelope).unwrap();
                    let msg: PhotonMessage = cbor::from_slice(&envelope_bytes).unwrap();
                    let decrypted = peer_identity
                        .decrypt(&user_id, msg.payload_as_bytes())
                        .unwrap();
                    let handshake = Handshake::parse(&decrypted).unwrap();
                    match handshake.body() {
                        HandshakeBody::FriendRequestAccept(key) => (key.clone(), pkid),
                        other => panic!("expected FriendRequestAccept, got {other:?}"),
                    }
                };

            // 1st attempt: broker receives the acceptance but rejects PUBACK (NotAuthorized 0x87).
            let body1 = read_packet(&mut broker, 0x32).await;
            let (first_key, pkid1) = extract_accept_key(&body1, &mut server_ctx);
            broker
                .write_all(&[0x40, 4, pkid1[0], pkid1[1], 0x87, 0x00])
                .await
                .unwrap();

            // 2nd attempt: broker receives the retry acceptance and acknowledges it.
            let body2 = read_packet(&mut broker, 0x32).await;
            let (second_key, pkid2) = extract_accept_key(&body2, &mut server_ctx);
            broker
                .write_all(&[0x40, 2, pkid2[0], pkid2[1]])
                .await
                .unwrap();

            // Then accept_friend_request performs the ContactMutate RPC; acknowledge & reply.
            let rpc_body = read_packet(&mut broker, 0x32).await;
            let (encrypted_rpc, rpc_pkid) = extract_qos1_publish_payload(&rpc_body);
            broker
                .write_all(&[0x40, 2, rpc_pkid[0], rpc_pkid[1]])
                .await
                .unwrap();
            let rpc_envelope = server_ctx.decrypt(encrypted_rpc).unwrap();
            let rpc_msg: PhotonMessage = cbor::from_slice(&rpc_envelope).unwrap();
            let req_id = match cbor::from_slice::<Value>(rpc_msg.payload_as_bytes()).unwrap() {
                Value::Map(map) => match map
                    .iter()
                    .find(|(key, _)| *key == Value::Text("id".into()))
                    .map(|(_, value)| value)
                {
                    Some(Value::Integer(id)) => i64::try_from(*id).unwrap(),
                    other => panic!("unexpected rpc id: {other:?}"),
                },
                other => panic!("unexpected rpc payload: {other:?}"),
            };
            let resp_map = vec![
                (Value::Text("id".into()), Value::Integer(req_id.into())),
                (Value::Text("m".into()), Value::Text("cm".into())),
                (Value::Text("r".into()), Value::Integer(1i32.into())),
            ];
            let resp_payload = cbor::to_vec(&Value::Map(resp_map)).unwrap();
            let mut resp_msg = PhotonMessage::bytes(
                PhotonMessage::message_id(&service_id, req_id + 1).unwrap(),
                user_id,
                MessageType::Control,
                req_id + 1,
                Value::Bytes(resp_payload),
            );
            resp_msg.set_from(service_id);
            let encrypted_resp = server_ctx.encrypt(&resp_msg.serialize()).unwrap();
            let packet = encode_mqtt5_qos0_publish(Topic::DeviceInbox.as_str(), &encrypted_resp);
            broker.write_all(&packet).await.unwrap();

            (first_key, second_key)
        });

        let local = tokio::task::LocalSet::new();
        local
            .run_until(async move {
                let mut pending = FuturesUnordered::new();
                let event = engine.poll_event().await.unwrap();
                assert!(matches!(
                    event,
                    rumqttc::Event::Incoming(rumqttc::Incoming::ConnAck(_))
                ));
                engine.connected.set(true);

                // Attempt 1 fails on negative PUBACK, leaving request unaccepted.
                let accept_engine = engine.clone();
                let mut attempt1 = tokio::task::spawn_local(async move {
                    accept_engine.accept_friend_request(&peer_id).await
                });
                let err1 = tokio::time::timeout(Duration::from_secs(5), async {
                    loop {
                        tokio::select! {
                            res = &mut attempt1 => break res.unwrap().unwrap_err(),
                            ev = engine.poll_event() => match ev {
                                Ok(event) => engine.dispatch_event(event, &mut pending),
                                Err(error) => engine.poll_event_error(error),
                            },
                            Some(()) = pending.next(), if !pending.is_empty() => {}
                        }
                    }
                })
                .await
                .unwrap();
                assert!(err1.to_string().contains("NotAuthorized"), "{err1}");
                assert!(!engine.friend_request(&peer_id).unwrap().is_accepted());

                // Attempt 2 retries and succeeds.
                let accept_engine = engine.clone();
                let mut attempt2 = tokio::task::spawn_local(async move {
                    accept_engine.accept_friend_request(&peer_id).await
                });
                tokio::time::timeout(Duration::from_secs(5), async {
                    loop {
                        tokio::select! {
                            res = &mut attempt2 => break res.unwrap().unwrap(),
                            ev = engine.poll_event() => match ev {
                                Ok(event) => engine.dispatch_event(event, &mut pending),
                                Err(error) => engine.poll_event_error(error),
                            },
                            Some(()) = pending.next(), if !pending.is_empty() => {}
                        }
                    }
                })
                .await
                .unwrap();
                assert!(engine.friend_request(&peer_id).unwrap().is_accepted());
            })
            .await;

        let (first_key, second_key) = broker_task.await.unwrap();
        assert_eq!(first_key, second_key);
        assert_eq!(first_key.len(), boson_api::signature::PrivateKey::BYTES);
    }
}
