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

use futures::{FutureExt, stream::FuturesUnordered};
use log::{debug, error, info, trace, warn};
use rumqttc::{
    AsyncClient, ConnectReturnCode, ConnectionError, Event, Incoming, MqttOptions, Outgoing, QoS,
    SessionMode, StateError, SubscribeFilter, TlsConfiguration, Transport,
};
use std::{
    cell::RefCell, future::Future, pin::Pin, rc::Rc, result::Result as StdResult, sync::Arc,
    time::Duration,
};
use tokio::time::Instant;

use crate::internal::{engine::ClientEngine, topic::Topic};
use crate::{ConnectionRefusal, Error, Result, options::SCHEME_MQTTS};
use boson_api::{Id, Identity};

pub(crate) type Client = AsyncClient;
pub(crate) type ClientHandle = RefCell<Option<AsyncClient>>;

#[cfg(test)]
pub(crate) type TestSocketConnector = Arc<
    dyn Fn() -> Pin<Box<dyn Future<Output = std::io::Result<tokio::io::DuplexStream>> + Send>>
        + Send
        + Sync,
>;

pub(super) const MAX_MESSAGE_SIZE: usize = 256 * 1024;
pub(super) const MAX_INCOMING_PACKET_SIZE: usize = 16 * 1024 * 1024;

fn connect_properties(contacts_revision: i32) -> Vec<(String, String)> {
    let advertised_revision = if contacts_revision == 0 {
        i32::MAX
    } else {
        contacts_revision
    };
    vec![(
        "contactsRevision".to_owned(),
        advertised_revision.to_string(),
    )]
}

fn terminal_connect_refusal(code: ConnectReturnCode) -> Option<ConnectionRefusal> {
    match code {
        ConnectReturnCode::RefusedProtocolVersion
        | ConnectReturnCode::UnsupportedProtocolVersion => {
            Some(ConnectionRefusal::UnacceptableProtocolVersion)
        }
        ConnectReturnCode::BadUserNamePassword => Some(ConnectionRefusal::InvalidCredentials),
        ConnectReturnCode::NotAuthorized => Some(ConnectionRefusal::NotAuthorized),
        ConnectReturnCode::QuotaExceeded => Some(ConnectionRefusal::SessionLimitExceeded),
        _ => None,
    }
}

fn connect_refusal_error(code: ConnectReturnCode) -> Option<Error> {
    let reason = terminal_connect_refusal(code)?;
    let message = match reason {
        ConnectionRefusal::UnacceptableProtocolVersion => {
            "Connection refused: unacceptable protocol version"
        }
        ConnectionRefusal::InvalidCredentials => "Connection refused: invalid client credentials",
        ConnectionRefusal::NotAuthorized => "Connection refused: client not authorized",
        ConnectionRefusal::SessionLimitExceeded => "Connection refused: session limit exceeded",
    };
    Some(Error::connection_refused(reason, message))
}

fn terminal_connect_error(error: &ConnectionError) -> Option<Error> {
    match error {
        ConnectionError::ConnectionRefused(code) => connect_refusal_error(*code),
        _ => None,
    }
}

fn build_mqtt_options(
    client_id: &str,
    user_id: &str,
    password: String,
    host: String,
    port: u16,
    contacts_revision: i32,
) -> MqttOptions {
    let mut opts = MqttOptions::new(client_id, (host, port));
    opts.set_credentials(user_id, password);
    opts.set_user_properties(connect_properties(contacts_revision));
    opts.set_keep_alive(30);
    opts.set_session_mode(SessionMode::Persistent);
    opts.set_max_packet_size(Some(MAX_INCOMING_PACKET_SIZE as u32));
    opts
}

fn uses_tls(endpoint: &url::Url) -> bool {
    endpoint.scheme() == SCHEME_MQTTS
}

fn mqtt_tls_config(peer_id: &Id) -> Result<Arc<rumqttc::tokio_rustls::rustls::ClientConfig>> {
    let client_config = boson_tls::client_config(peer_id)
        .map_err(|error| Error::invalid_state(format!("MQTT TLS setup failed: {error}")))?;
    Ok(Arc::new(client_config))
}

// ---------------------------------------------------------------------------
// Transport state
// ---------------------------------------------------------------------------

impl ClientEngine {
    pub(crate) fn is_open(&self) -> bool {
        self.mqtt_client.borrow().is_some()
    }

    fn client(&self) -> Result<AsyncClient> {
        self.mqtt_client
            .borrow()
            .clone()
            .ok_or_else(|| Error::invalid_state("Messaging client is not running"))
    }

    pub(super) fn connected_client(&self) -> Result<AsyncClient> {
        let client = self.client()?;
        if !self.connected.get() {
            return Err(Error::invalid_state(
                "Not connected to the messaging service",
            ));
        }
        Ok(client)
    }

    pub(super) fn password(&self) -> Result<String> {
        let nonce = boson_api::random_bytes(16);
        let signature = self
            .device_identity
            .sign(&nonce)
            .map_err(|error| Error::authentication(error.to_string()))?;

        let mut proof = Vec::with_capacity(nonce.len() + signature.len());
        proof.extend_from_slice(&nonce);
        proof.extend_from_slice(&signature);

        Ok(bs58::encode(proof).into_string())
    }

    pub(crate) async fn connect(
        &self,
        contacts_revision: i32,
        on_connecting: impl FnOnce(),
    ) -> Result<()> {
        let options = &self.options;

        let endpoint = self.options.peer_endpoint().clone();
        let host = endpoint.host_str().unwrap().to_string();
        let port = endpoint.port().unwrap();

        on_connecting();

        let client_id = self.device_identity.id().to_string();
        let user_id = self.user_identity.id().to_string();

        let mut opts = build_mqtt_options(
            &client_id,
            &user_id,
            self.password()?,
            host,
            port,
            contacts_revision,
        );

        let using_tls = uses_tls(&endpoint);
        if using_tls {
            let tls_config = TlsConfiguration::Rustls(mqtt_tls_config(options.peer_id())?);
            opts.set_transport(Transport::tls_with_config(tls_config));
        }

        #[cfg(test)]
        if let Some(connector) = &self.test_connector {
            let connector = connector.clone();
            opts.set_socket_connector(move |_, _| connector());
        }

        info!(
            "Connecting to messaging server at {} (TLS: {})",
            endpoint, using_tls
        );
        debug!(
            "MQTT client options: clientId={}, username={}, keepAlive=30s, cleanSession=false",
            client_id,
            self.user_identity.id()
        );

        let (client, eventloop) = AsyncClient::builder(opts)
            .capacity(32)
            .try_build()
            .map_err(|error| Error::invalid_state(format!("MQTT client setup failed: {error}")))?;
        *self.mqtt_client.borrow_mut() = Some(client);
        *self.mqtt_eventloop.lock().await = Some(eventloop);
        Ok(())
    }

    pub(crate) async fn disconnect(&self) -> Result<()> {
        let Some(client) = self.mqtt_client.borrow_mut().take() else {
            debug!("Disconnect called but no MQTT client is active");
            return Ok(());
        };

        info!("Disconnecting from messaging server");
        client.disconnect().await.map_err(|error| {
            error!("Failed to disconnect from messaging server: {error}");
            Error::invalid_state(format!(
                "Disconnecting from messaging server error: {error}"
            ))
        })
    }

    /// Drops the client without a disconnect handshake.
    pub(crate) fn close(&self) {
        self.mqtt_client.borrow_mut().take();
    }

    pub(crate) fn clear_eventloop(&self) {
        if let Ok(mut eventloop) = self.mqtt_eventloop.try_lock() {
            eventloop.take();
        }
    }

    pub(crate) async fn poll(&self) -> StdResult<Event, rumqttc::ConnectionError> {
        let mut transport = self.mqtt_eventloop.lock().await;
        match transport.as_mut() {
            Some(eventloop) => eventloop.poll().await,
            None => {
                drop(transport);
                std::future::pending().await
            }
        }
    }

    pub(crate) async fn subscribe_topics(&self) -> Result<()> {
        debug!("Subscribing to MQTT topics: UserInbox, UserOutbox, DeviceInbox");
        let topics = [
            SubscribeFilter::new(Topic::UserInbox.to_string(), QoS::AtLeastOnce),
            SubscribeFilter::new(Topic::UserOutbox.to_string(), QoS::AtLeastOnce),
            SubscribeFilter::new(Topic::DeviceInbox.to_string(), QoS::AtLeastOnce),
        ];
        self.client()?.subscribe_many(topics).await.map_err(|e| {
            error!("Failed to subscribe to MQTT topics: {e}");
            Error::invalid_state(format!("Subscribing topics failed: {e}"))
        })
    }

    fn prepare_reconnect(&self, password: String) {
        debug!("Refreshing MQTT credentials");
        let username = self.user_identity.id().to_string();
        let mut transport = self
            .mqtt_eventloop
            .try_lock()
            .expect("MQTT polling must finish before dispatch");
        if let Some(eventloop) = transport.as_mut() {
            // Drain any requests queued since the socket dropped (including
            // publishes enqueued in the brief window before on_transport_error)
            // and fail all tracked publishes immediately rather than carrying
            // them onto the next connection.
            eventloop.clean();
            eventloop.reset_session_state();
            eventloop.options.set_credentials(username, password);
            eventloop
                .options
                .set_user_properties(connect_properties(self.contacts_revision.get()));
            debug!("MQTT credentials refreshed successfully");
        }
    }

    /// Awaits the initial CONNECT/CONNACK exchange for `ClientEngine::start()`.
    ///
    /// Terminal broker refusals fail `start()` immediately with a classified
    /// [`Error::ConnectionRefused`] and tear down transport + repository state
    /// so the caller can retry later. Recoverable failures (I/O, timeout,
    /// `ServerUnavailable`) schedule the background reconnect loop and return
    /// `Ok(())` so offline startup continues retrying.
    pub(crate) async fn complete_initial_connect(&self) -> Result<()> {
        let mut stop = std::pin::pin!(self.stop_notify.notified());
        stop.as_mut().enable();
        if self.stopping.get() {
            self.close_transport();
            self.repository.borrow_mut().close();
            return Err(Error::invalid_state("Messaging client start cancelled"));
        }

        let poll_result = tokio::select! {
            biased;
            _ = &mut stop => {
                self.close_transport();
                self.repository.borrow_mut().close();
                return Err(Error::invalid_state("Messaging client start cancelled"));
            }
            result = self.poll() => result,
        };

        if self.stopping.get() {
            self.close_transport();
            self.repository.borrow_mut().close();
            return Err(Error::invalid_state("Messaging client start cancelled"));
        }

        match poll_result {
            Ok(Event::Incoming(Incoming::ConnAck(connack))) => {
                debug!(
                    "Received ConnAck from messaging server with code {:?} and session present {}",
                    connack.code, connack.session_present
                );
                if connack.code == ConnectReturnCode::Success {
                    self.ready.set(false);
                    info!(
                        "Connected to messaging server (session_present: {})",
                        connack.session_present
                    );
                    if !self.connected.replace(true) {
                        self.listeners.on_connected();
                    }
                    debug!(
                        "Subscribing to topics: [{}, {}, {}]",
                        Topic::UserInbox,
                        Topic::UserOutbox,
                        Topic::DeviceInbox
                    );
                    if let Err(error) = self.subscribe_topics().await {
                        error!("Failed to subscribe topics: {error}");
                        self.close_transport();
                        self.repository.borrow_mut().close();
                        return Err(error);
                    }
                    if self.stopping.get() {
                        self.close_transport();
                        self.repository.borrow_mut().close();
                        return Err(Error::invalid_state("Messaging client start cancelled"));
                    }
                    self.reconnect_at.set(None);
                    self.set_running(true);
                    Ok(())
                } else if let Some(terminal) = connect_refusal_error(connack.code) {
                    error!("Messaging MQTT connection refused ({:?})", connack.code);
                    self.close_transport();
                    self.repository.borrow_mut().close();
                    Err(terminal)
                } else {
                    warn!(
                        "Messaging MQTT connection was rejected with code {:?}",
                        connack.code
                    );
                    self.schedule_initial_reconnect()
                }
            }
            Ok(_) => {
                self.reconnect_at.set(None);
                self.set_running(true);
                Ok(())
            }
            Err(error) => {
                if let Some(terminal) = terminal_connect_error(&error) {
                    error!("Messaging MQTT connection refused ({error}); aborting start");
                    self.close_transport();
                    self.repository.borrow_mut().close();
                    return Err(terminal);
                }
                warn!("Initial messaging MQTT connection attempt failed: {error}");
                self.schedule_initial_reconnect()
            }
        }
    }

    fn schedule_initial_reconnect(&self) -> Result<()> {
        match self.password() {
            Ok(password) => self.prepare_reconnect(password),
            Err(error) => {
                error!("Failed to refresh MQTT credentials: {error}");
                self.close_transport();
                self.repository.borrow_mut().close();
                return Err(error);
            }
        }
        debug!("Waiting 2s before reconnecting...");
        self.reconnect_at
            .set(Some(Instant::now() + Duration::from_secs(2)));
        self.set_running(true);
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Transport event dispatch
// ---------------------------------------------------------------------------

impl ClientEngine {
    pub(crate) async fn poll_event(&self) -> StdResult<Event, ConnectionError> {
        if let Some(deadline) = self.reconnect_at.get() {
            tokio::time::sleep_until(deadline).await;
            self.reconnect_at.set(None);
        }
        self.poll().await
    }

    pub(crate) fn poll_event_error(&self, error: ConnectionError) {
        self.on_transport_error(error);
    }

    pub(crate) fn dispatch_event(
        self: &Rc<Self>,
        event: Event,
        pending: &mut FuturesUnordered<Pin<Box<dyn Future<Output = ()>>>>,
    ) {
        match event {
            Event::Incoming(Incoming::ConnAck(connack)) => {
                self.on_connection_ack(connack, pending);
            }
            Event::Incoming(Incoming::SubAck(suback)) => {
                self.on_subscription_ack(suback);
            }
            Event::Incoming(Incoming::Publish(publish)) => {
                self.on_publish(publish, pending);
            }
            Event::Incoming(Incoming::PubAck(puback)) => {
                trace!("Received PubAck for packet id {}", puback.pkid);
            }
            Event::Incoming(Incoming::PingResp) => {
                trace!("Received ping response from messaging server.");
            }
            Event::Incoming(_) => {}
            Event::Outgoing(Outgoing::Publish(packet_id)) => {
                trace!("Sent outgoing MQTT publish packet id {}", packet_id);
            }
            Event::Outgoing(_) | Event::Auth(_) => {}
        }
    }

    fn on_connection_ack(
        self: &Rc<Self>,
        conack: rumqttc::ConnAck,
        pending: &mut FuturesUnordered<Pin<Box<dyn Future<Output = ()>>>>,
    ) {
        debug!(
            "Received ConnAck from messaging server with code {:?} and session present {}",
            conack.code, conack.session_present
        );

        if conack.code != rumqttc::ConnectReturnCode::Success {
            if let Some(terminal) = connect_refusal_error(conack.code) {
                error!(
                    "Messaging MQTT connection refused ({:?}); stopping reconnect loop",
                    conack.code
                );
                self.close_transport();
                self.listeners.on_connection_failed(terminal);
            } else {
                warn!(
                    "Messaging MQTT connection was rejected with code {:?}",
                    conack.code
                );
            }
            return;
        }

        self.ready.set(false);
        info!(
            "Connected to messaging server (session_present: {})",
            conack.session_present
        );
        if !self.connected.replace(true) {
            self.listeners.on_connected();
        }

        debug!(
            "Subscribing to topics: [{}, {}, {}]",
            Topic::UserInbox,
            Topic::UserOutbox,
            Topic::DeviceInbox
        );

        let cloned_server = self.clone();
        pending.push(
            async move {
                if !cloned_server.is_open() {
                    error!("MQTT transport disappeared before subscription");
                    cloned_server.close_transport();
                    return;
                }
                if let Err(error) = cloned_server.subscribe_topics().await {
                    error!("Failed to subscribe topics: {error}");
                    cloned_server.close_transport();
                }
            }
            .boxed_local(),
        );
    }

    fn on_subscription_ack(self: &Rc<Self>, suback: rumqttc::SubAck) {
        debug!(
            "Received SubAck for packet {:?}, return codes: {:?}",
            suback.pkid, suback.return_codes
        );

        let accepted = suback.return_codes.len() == 3
            && suback
                .return_codes
                .iter()
                .all(|code| matches!(code, rumqttc::SubscribeReasonCode::Success(_)));

        if !accepted {
            error!("Messaging MQTT topic subscription was rejected");
            self.close_transport();
            self.listeners.on_connection_failed(Error::invalid_state(
                "Messaging MQTT topic subscription was rejected",
            ));
            return;
        }

        if !self.connected.replace(true) {
            self.listeners.on_connected();
        }
    }

    fn on_transport_error(&self, error: ConnectionError) {
        self.ready.set(false);

        let reason = format!("Messaging MQTT connection failed: {error}");
        self.pending_calls.clear(&reason);

        if self.connected.replace(false) {
            self.listeners.on_disconnected();
        }
        if !self.is_running() {
            return;
        }

        if let Some(terminal) = terminal_connect_error(&error) {
            error!("Messaging MQTT connection refused ({error}); stopping reconnect loop");
            self.close_transport();
            self.listeners.on_connection_failed(terminal);
            return;
        }

        match &error {
            ConnectionError::MqttState(StateError::ServerDisconnect {
                reason_code,
                reason_string,
            }) => match reason_string {
                Some(reason_string) => {
                    warn!("Messaging server sent DISCONNECT: {reason_code:?} ({reason_string})")
                }
                None => warn!("Messaging server sent DISCONNECT: {reason_code:?}"),
            },
            _ => {
                warn!("Messaging MQTT connection error: {error}");
            }
        }

        match self.password() {
            Ok(password) => self.prepare_reconnect(password),
            Err(error) => {
                error!("Failed to refresh MQTT credentials: {error}");
                self.close_transport();
                self.listeners.on_connection_failed(error);
                return;
            }
        }
        debug!("Waiting 2s before reconnecting...");
        self.reconnect_at
            .set(Some(Instant::now() + Duration::from_secs(2)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        ConnectionListener, client_listeners::ClientListeners, internal::verticle::VerticleOptions,
        options::OptionsBuilder,
    };
    use std::{
        collections::VecDeque,
        io,
        sync::{
            Mutex,
            atomic::{AtomicBool, Ordering},
        },
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};

    struct TempDir(std::path::PathBuf);
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    struct RecordingConnectionListener {
        failures: Arc<Mutex<Vec<Option<ConnectionRefusal>>>>,
    }

    impl ConnectionListener for RecordingConnectionListener {
        fn on_ready(&self) {}

        fn on_connection_failed(&self, error: &Error) {
            self.failures
                .lock()
                .unwrap()
                .push(error.connection_refusal());
        }
    }

    fn random_key_id() -> Id {
        Id::from(boson_api::signature::KeyPair::random().public_key())
    }

    fn test_engine() -> (Rc<ClientEngine>, TempDir) {
        let (engine, _running, _failures, dir) = test_engine_with_listener();
        (engine, dir)
    }

    type TestEngineFixture = (
        Rc<ClientEngine>,
        Arc<AtomicBool>,
        Arc<Mutex<Vec<Option<ConnectionRefusal>>>>,
        TempDir,
    );

    fn test_engine_with_listener() -> TestEngineFixture {
        let dir = TempDir(std::env::temp_dir().join(format!("boson-mqtt-test-{}", Id::random())));
        std::fs::create_dir_all(&dir.0).unwrap();
        let failures = Arc::new(Mutex::new(Vec::new()));
        let running = Arc::new(AtomicBool::new(false));
        let options = Arc::new(
            OptionsBuilder::new()
                .with_peer_id(random_key_id())
                .with_peer_endpoint("mqtt://127.0.0.1:1883")
                .unwrap()
                .with_user_keypair(boson_api::signature::KeyPair::random())
                .with_device_keypair(boson_api::signature::KeyPair::random())
                .with_data_dir(&dir.0)
                .with_connection_listener(RecordingConnectionListener {
                    failures: failures.clone(),
                })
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
            running.clone(),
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
        (engine, running, failures, dir)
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

    #[test]
    fn uses_tls_depends_only_on_mqtts_scheme() {
        assert!(uses_tls(
            &url::Url::parse("mqtts://example.test:9083").unwrap()
        ));
        assert!(uses_tls(
            &url::Url::parse("mqtts://example.test:8883").unwrap()
        ));
        assert!(!uses_tls(
            &url::Url::parse("mqtt://example.test:9083").unwrap()
        ));
        assert!(!uses_tls(
            &url::Url::parse("mqtt://example.test:1883").unwrap()
        ));
    }

    #[test]
    fn mqtt_tls_config_has_no_alpn_and_builds_rumqttc_transport() {
        let peer_id = Id::random();
        let client_config = mqtt_tls_config(&peer_id).unwrap();
        assert!(client_config.alpn_protocols.is_empty());

        let _transport = Transport::tls_with_config(TlsConfiguration::Rustls(client_config));
    }

    #[tokio::test]
    async fn mqtt5_connect_carries_persistent_session_and_contacts_revision() {
        let (socket, mut broker) = duplex(2048);
        let sockets = Mutex::new(VecDeque::from([socket]));
        let mut opts = build_mqtt_options(
            "device-id",
            "user-id",
            "proof".to_owned(),
            "localhost".to_owned(),
            1883,
            17,
        );
        assert!(!opts.clean_start());
        assert_eq!(opts.session_expiry_interval(), Some(u32::MAX));
        assert_eq!(
            opts.max_packet_size(),
            Some(MAX_INCOMING_PACKET_SIZE as u32)
        );
        assert_eq!(
            opts.user_properties(),
            vec![("contactsRevision".to_owned(), "17".to_owned())]
        );
        assert_eq!(
            connect_properties(0),
            vec![("contactsRevision".to_owned(), i32::MAX.to_string())]
        );

        opts.set_socket_connector(move |_, _| {
            let socket = sockets.lock().unwrap().pop_front();
            async move { socket.ok_or_else(|| io::Error::other("unexpected connection")) }
        });
        let (_client, mut eventloop) = AsyncClient::builder(opts).try_build().unwrap();

        let broker_task = async move {
            let (header, body) = read_packet(&mut broker).await;
            assert_eq!(header, 0x10);
            assert_eq!(&body[..6], b"\x00\x04MQTT");
            assert_eq!(body[6], 5);
            // Connect flags: username (0x80) | password (0x40), clean_start = 0.
            assert_eq!(body[7] & 0x02, 0);
            assert_eq!(u16::from_be_bytes([body[8], body[9]]), 30);
            let props_len = usize::from(body[10]);
            let props = &body[11..11 + props_len];
            // Session Expiry Interval (0x11) = 0xFFFF_FFFF.
            assert!(
                props
                    .windows(5)
                    .any(|w| w == [0x11, 0xFF, 0xFF, 0xFF, 0xFF])
            );
            // User property "contactsRevision" = "17".
            assert!(
                props
                    .windows(b"contactsRevision".len())
                    .any(|w| w == b"contactsRevision")
            );
            assert!(props.windows(2).any(|w| w == b"17"));
            broker.write_all(&[0x20, 3, 0, 0, 0]).await.unwrap();
        };

        let (_, event) = tokio::join!(broker_task, eventloop.poll());
        assert!(matches!(event, Ok(Event::Incoming(Incoming::ConnAck(_)))));
    }

    #[tokio::test]
    async fn terminal_connect_refusals_stop_reconnect_while_server_unavailable_retries() {
        for (code, expected_reason) in [
            (
                ConnectReturnCode::RefusedProtocolVersion,
                ConnectionRefusal::UnacceptableProtocolVersion,
            ),
            (
                ConnectReturnCode::UnsupportedProtocolVersion,
                ConnectionRefusal::UnacceptableProtocolVersion,
            ),
            (
                ConnectReturnCode::BadUserNamePassword,
                ConnectionRefusal::InvalidCredentials,
            ),
            (
                ConnectReturnCode::NotAuthorized,
                ConnectionRefusal::NotAuthorized,
            ),
            (
                ConnectReturnCode::QuotaExceeded,
                ConnectionRefusal::SessionLimitExceeded,
            ),
        ] {
            let (engine, running, failures, _dir) = test_engine_with_listener();
            let opts = build_mqtt_options("d", "u", "p".into(), "localhost".into(), 1883, 5);
            let (client, eventloop) = AsyncClient::builder(opts).try_build().unwrap();
            *engine.mqtt_client.borrow_mut() = Some(client);
            *engine.mqtt_eventloop.try_lock().unwrap() = Some(eventloop);
            engine.set_running(true);

            engine.poll_event_error(ConnectionError::ConnectionRefused(code));
            tokio::task::yield_now().await;
            assert!(
                !engine.is_running(),
                "expected terminal refusal for {code:?}"
            );
            assert!(!running.load(Ordering::Acquire));
            assert!(!engine.is_open());
            assert!(engine.mqtt_eventloop.try_lock().unwrap().is_none());
            assert!(engine.reconnect_at.get().is_none());
            assert_eq!(*failures.lock().unwrap(), vec![Some(expected_reason)]);
        }

        let (engine, running, failures, _dir) = test_engine_with_listener();
        let opts = build_mqtt_options("d", "u", "p".into(), "localhost".into(), 1883, 5);
        let (client, eventloop) = AsyncClient::builder(opts).try_build().unwrap();
        *engine.mqtt_client.borrow_mut() = Some(client);
        *engine.mqtt_eventloop.try_lock().unwrap() = Some(eventloop);
        engine.set_running(true);
        engine.contacts_revision.set(9);

        engine.poll_event_error(ConnectionError::ConnectionRefused(
            ConnectReturnCode::ServerUnavailable,
        ));
        tokio::task::yield_now().await;
        assert!(engine.is_running());
        assert!(running.load(Ordering::Acquire));
        assert!(engine.reconnect_at.get().is_some());
        assert!(failures.lock().unwrap().is_empty());
        let transport = engine.mqtt_eventloop.try_lock().unwrap();
        assert_eq!(
            transport.as_ref().unwrap().options.user_properties(),
            vec![("contactsRevision".to_owned(), "9".to_owned())]
        );
    }

    #[tokio::test]
    async fn initial_connect_surfaces_terminal_refusal_and_keeps_client_stopped() {
        for (reason_byte, expected_reason) in [
            (0x84u8, ConnectionRefusal::UnacceptableProtocolVersion),
            (0x86u8, ConnectionRefusal::InvalidCredentials),
            (0x87u8, ConnectionRefusal::NotAuthorized),
            (0x97u8, ConnectionRefusal::SessionLimitExceeded),
        ] {
            let (engine, running, failures, _dir) = test_engine_with_listener();
            let (socket, mut broker) = duplex(1024);
            let sockets = Mutex::new(VecDeque::from([socket]));
            let mut opts = build_mqtt_options("d", "u", "p".into(), "localhost".into(), 1883, 5);
            opts.set_socket_connector(move |_, _| {
                let socket = sockets.lock().unwrap().pop_front();
                async move { socket.ok_or_else(|| io::Error::other("unexpected connection")) }
            });
            let (client, eventloop) = AsyncClient::builder(opts).try_build().unwrap();
            *engine.mqtt_client.borrow_mut() = Some(client);
            *engine.mqtt_eventloop.try_lock().unwrap() = Some(eventloop);

            let broker_task = tokio::spawn(async move {
                let (header, _) = read_packet(&mut broker).await;
                assert_eq!(header, 0x10);
                broker
                    .write_all(&[0x20, 3, 0, reason_byte, 0])
                    .await
                    .unwrap();
            });

            let err = engine.complete_initial_connect().await.unwrap_err();
            broker_task.await.unwrap();
            tokio::task::yield_now().await;

            assert_eq!(err.connection_refusal(), Some(expected_reason));
            assert!(!engine.is_running());
            assert!(!running.load(Ordering::Acquire));
            assert!(!engine.is_open());
            assert!(engine.mqtt_eventloop.try_lock().unwrap().is_none());
            assert!(!engine.repository.borrow().is_open());
            assert!(
                failures.lock().unwrap().is_empty(),
                "initial start failure is returned directly and must not double-notify listener"
            );
        }
    }

    #[tokio::test]
    async fn initial_connect_retries_recoverable_failure_and_subscribes_on_success() {
        // Recoverable CONNACK ServerUnavailable (0x88) returns Ok(()) and schedules reconnect.
        let (engine, running, failures, _dir) = test_engine_with_listener();
        let (socket, mut broker) = duplex(1024);
        let sockets = Mutex::new(VecDeque::from([socket]));
        let mut opts = build_mqtt_options("d", "u", "p".into(), "localhost".into(), 1883, 5);
        opts.set_socket_connector(move |_, _| {
            let socket = sockets.lock().unwrap().pop_front();
            async move { socket.ok_or_else(|| io::Error::other("unexpected connection")) }
        });
        let (client, eventloop) = AsyncClient::builder(opts).try_build().unwrap();
        *engine.mqtt_client.borrow_mut() = Some(client);
        *engine.mqtt_eventloop.try_lock().unwrap() = Some(eventloop);

        let broker_task = tokio::spawn(async move {
            let (header, _) = read_packet(&mut broker).await;
            assert_eq!(header, 0x10);
            broker.write_all(&[0x20, 3, 0, 0x88, 0]).await.unwrap();
        });

        engine.complete_initial_connect().await.unwrap();
        broker_task.await.unwrap();
        tokio::task::yield_now().await;
        assert!(engine.is_running());
        assert!(running.load(Ordering::Acquire));
        assert!(!engine.connected.get());
        assert!(engine.reconnect_at.get().is_some());
        assert!(failures.lock().unwrap().is_empty());

        // Successful CONNACK marks connected, queues SUBSCRIBE, and sets running.
        let (engine, running, failures, _dir) = test_engine_with_listener();
        let (socket, mut broker) = duplex(2048);
        let sockets = Mutex::new(VecDeque::from([socket]));
        let mut opts = build_mqtt_options("d", "u", "p".into(), "localhost".into(), 1883, 5);
        opts.set_socket_connector(move |_, _| {
            let socket = sockets.lock().unwrap().pop_front();
            async move { socket.ok_or_else(|| io::Error::other("unexpected connection")) }
        });
        let (client, eventloop) = AsyncClient::builder(opts).try_build().unwrap();
        *engine.mqtt_client.borrow_mut() = Some(client);
        *engine.mqtt_eventloop.try_lock().unwrap() = Some(eventloop);

        let broker_task = tokio::spawn(async move {
            let (header, _) = read_packet(&mut broker).await;
            assert_eq!(header, 0x10);
            broker.write_all(&[0x20, 3, 0, 0, 0]).await.unwrap();
            let (header, sub_body) = read_packet(&mut broker).await;
            assert_eq!(header, 0x82);
            broker
                .write_all(&[0x90, 6, sub_body[0], sub_body[1], 0x00, 0x01, 0x01, 0x01])
                .await
                .unwrap();
            broker
        });

        engine.complete_initial_connect().await.unwrap();
        assert!(engine.is_running());
        assert!(running.load(Ordering::Acquire));
        assert!(engine.connected.get());
        assert!(engine.reconnect_at.get().is_none());

        // Drive poll_event until SUBACK arrives so SUBSCRIBE is verified on the wire.
        let suback = loop {
            if let Event::Incoming(Incoming::SubAck(suback)) = engine.poll_event().await.unwrap() {
                break suback;
            }
        };
        assert_eq!(suback.return_codes.len(), 3);
        assert!(failures.lock().unwrap().is_empty());
        let _broker = broker_task.await.unwrap();
    }

    #[tokio::test]
    async fn prepare_reconnect_drains_unpolled_requests_so_they_never_send_on_reconnect() {
        let (engine, _dir) = test_engine();
        let (first_socket, mut first_broker) = duplex(2048);
        let (second_socket, mut second_broker) = duplex(2048);
        let sockets = Mutex::new(VecDeque::from([first_socket, second_socket]));
        let mut opts = build_mqtt_options("d", "u", "p".into(), "localhost".into(), 1883, 12);
        opts.set_socket_connector(move |_, _| {
            let socket = sockets.lock().unwrap().pop_front();
            async move { socket.ok_or_else(|| io::Error::other("unexpected connection")) }
        });
        let (client, eventloop) = AsyncClient::builder(opts).try_build().unwrap();
        *engine.mqtt_client.borrow_mut() = Some(client.clone());
        *engine.mqtt_eventloop.try_lock().unwrap() = Some(eventloop);
        engine.set_running(true);

        let broker_task = tokio::spawn(async move {
            let (header, _) = read_packet(&mut first_broker).await;
            assert_eq!(header, 0x10);
            first_broker.write_all(&[0x20, 3, 0, 0, 0]).await.unwrap();
            drop(first_broker);

            let (header, _) = read_packet(&mut second_broker).await;
            assert_eq!(header, 0x10);
            second_broker.write_all(&[0x20, 3, 0, 0, 0]).await.unwrap();
            let (header, body) = read_packet(&mut second_broker).await;
            assert_eq!(header, 0x32);
            assert!(
                body.ends_with(b"fresh-after-reconnect"),
                "stale publish from previous connection must not be sent after reconnect"
            );
            let packet_id_offset = 2 + Topic::DeviceOutbox.as_str().len();
            second_broker
                .write_all(&[0x40, 2, body[packet_id_offset], body[packet_id_offset + 1]])
                .await
                .unwrap();
            second_broker
        });

        let event = engine.poll_event().await.unwrap();
        assert!(matches!(event, Event::Incoming(Incoming::ConnAck(_))));
        engine.connected.set(true);

        // Observe EOF from first_broker before enqueuing the stale publish (simulating
        // a publish entering requests_rx in the select! window before on_transport_error).
        let err = engine.poll_event().await.unwrap_err();
        let stale_notice = client
            .try_publish_tracked(
                Topic::DeviceOutbox.as_str(),
                b"stale-before-reset".to_vec(),
                rumqttc::PublishOptions::at_least_once(),
            )
            .unwrap();

        engine.poll_event_error(err);
        let stale_err =
            tokio::time::timeout(Duration::from_secs(1), stale_notice.wait_completion_async())
                .await
                .expect("prepare_reconnect must drain and fail unpolled requests immediately")
                .unwrap_err();
        assert_eq!(stale_err, rumqttc::PublishNoticeError::SessionReset);

        // Skip the 2s backoff and reconnect on second_socket.
        engine.reconnect_at.set(None);
        let event = engine.poll_event().await.unwrap();
        assert!(matches!(event, Event::Incoming(Incoming::ConnAck(_))));
        engine.connected.set(true);

        let fresh_notice = client
            .try_publish_tracked(
                Topic::DeviceOutbox.as_str(),
                b"fresh-after-reconnect".to_vec(),
                rumqttc::PublishOptions::at_least_once(),
            )
            .unwrap();
        loop {
            if matches!(
                engine.poll_event().await.unwrap(),
                Event::Incoming(Incoming::PubAck(_))
            ) {
                break;
            }
        }
        fresh_notice.wait_completion_async().await.unwrap();
        let _broker = broker_task.await.unwrap();
    }

    #[tokio::test]
    async fn server_disconnect_fails_inflight_publish_immediately_and_schedules_reconnect() {
        let (engine, _dir) = test_engine();
        let (socket, mut broker) = duplex(2048);
        let sockets = Mutex::new(VecDeque::from([socket]));
        let mut opts = build_mqtt_options("d", "u", "p".into(), "localhost".into(), 1883, 12);
        opts.set_socket_connector(move |_, _| {
            let socket = sockets.lock().unwrap().pop_front();
            async move { socket.ok_or_else(|| io::Error::other("unexpected connection")) }
        });
        let (client, eventloop) = AsyncClient::builder(opts).try_build().unwrap();
        *engine.mqtt_client.borrow_mut() = Some(client.clone());
        *engine.mqtt_eventloop.try_lock().unwrap() = Some(eventloop);
        engine.set_running(true);

        let broker_task = async move {
            let (header, _) = read_packet(&mut broker).await;
            assert_eq!(header, 0x10);
            broker.write_all(&[0x20, 3, 0, 0, 0]).await.unwrap();
            let (header, _) = read_packet(&mut broker).await;
            assert_eq!(header, 0x32);
            // Server-initiated MQTT 5 DISCONNECT with TopicNameInvalid (0x90).
            broker.write_all(&[0xE0, 2, 0x90, 0x00]).await.unwrap();
            broker
        };

        let broker_handle = tokio::spawn(broker_task);
        let event = engine.poll_event().await.unwrap();
        assert!(matches!(event, Event::Incoming(Incoming::ConnAck(_))));
        engine.connected.set(true);

        let notice = client
            .publish_tracked(
                Topic::DeviceOutbox.as_str(),
                b"payload".to_vec(),
                rumqttc::PublishOptions::at_least_once(),
            )
            .await
            .unwrap();

        let err = loop {
            match engine.poll_event().await {
                Ok(_) => {}
                Err(err) => break err,
            }
        };
        assert!(matches!(
            err,
            ConnectionError::MqttState(StateError::ServerDisconnect {
                reason_code: rumqttc::DisconnectReasonCode::TopicNameInvalid,
                ..
            })
        ));

        engine.poll_event_error(err);
        let publish_err =
            tokio::time::timeout(Duration::from_secs(1), notice.wait_completion_async())
                .await
                .expect("disconnect should fail pending publish immediately")
                .unwrap_err();
        assert_eq!(publish_err, rumqttc::PublishNoticeError::SessionReset);
        assert!(engine.is_running());
        assert!(!engine.connected.get());
        assert!(engine.reconnect_at.get().is_some());
        let _broker = broker_handle.await.unwrap();
    }

    #[tokio::test]
    async fn superseded_generation_refusal_or_stop_cannot_clobber_active_retry() {
        use std::sync::atomic::AtomicU64;

        let dir1 = TempDir(std::env::temp_dir().join(format!("boson-gen1-test-{}", Id::random())));
        let dir2 = TempDir(std::env::temp_dir().join(format!("boson-gen2-test-{}", Id::random())));
        std::fs::create_dir_all(&dir1.0).unwrap();
        std::fs::create_dir_all(&dir2.0).unwrap();

        let running = Arc::new(AtomicBool::new(false));
        let connected = Arc::new(AtomicBool::new(false));
        let ready = Arc::new(AtomicBool::new(false));
        let active_generation = Arc::new(AtomicU64::new(1));
        let failures = Arc::new(Mutex::new(Vec::new()));

        let build_engine = |dir: &std::path::Path, generation: u64| {
            let options = Arc::new(
                OptionsBuilder::new()
                    .with_peer_id(random_key_id())
                    .with_peer_endpoint("mqtt://127.0.0.1:1883")
                    .unwrap()
                    .with_user_keypair(boson_api::signature::KeyPair::random())
                    .with_device_keypair(boson_api::signature::KeyPair::random())
                    .with_data_dir(dir)
                    .with_connection_listener(RecordingConnectionListener {
                        failures: failures.clone(),
                    })
                    .build()
                    .unwrap(),
            );
            let listeners = Arc::new(ClientListeners::for_generation(
                options.connection_listener(),
                options.message_listener(),
                options.channel_listener(),
                options.contact_listener(),
                options.session_listener(),
                options.friend_request_listener(),
                running.clone(),
                connected.clone(),
                ready.clone(),
                generation,
                active_generation.clone(),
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
            engine
        };

        let stale_engine = build_engine(&dir1.0, 1);
        let active_engine = build_engine(&dir2.0, 2);

        let (stale_socket, mut stale_broker) = duplex(1024);
        let stale_sockets = Mutex::new(VecDeque::from([stale_socket]));
        let mut stale_opts = build_mqtt_options("d", "u", "p".into(), "localhost".into(), 1883, 0);
        stale_opts.set_socket_connector(move |_, _| {
            let socket = stale_sockets.lock().unwrap().pop_front();
            async move { socket.ok_or_else(|| io::Error::other("unexpected connection")) }
        });
        let (stale_client, stale_eventloop) = AsyncClient::builder(stale_opts).try_build().unwrap();
        *stale_engine.mqtt_client.borrow_mut() = Some(stale_client);
        *stale_engine.mqtt_eventloop.try_lock().unwrap() = Some(stale_eventloop);

        let (active_socket, mut active_broker) = duplex(2048);
        let active_sockets = Mutex::new(VecDeque::from([active_socket]));
        let mut active_opts = build_mqtt_options("d", "u", "p".into(), "localhost".into(), 1883, 0);
        active_opts.set_socket_connector(move |_, _| {
            let socket = active_sockets.lock().unwrap().pop_front();
            async move { socket.ok_or_else(|| io::Error::other("unexpected connection")) }
        });
        let (active_client, active_eventloop) =
            AsyncClient::builder(active_opts).try_build().unwrap();
        *active_engine.mqtt_client.borrow_mut() = Some(active_client);
        *active_engine.mqtt_eventloop.try_lock().unwrap() = Some(active_eventloop);

        // Generation 1 is superseded by generation 2 (e.g. cancelled start + retry).
        active_generation.store(2, Ordering::Release);

        // Generation 2 connects successfully and sets shared running + connected flags.
        let active_broker_task = tokio::spawn(async move {
            let (header, _) = read_packet(&mut active_broker).await;
            assert_eq!(header, 0x10);
            active_broker.write_all(&[0x20, 3, 0, 0, 0]).await.unwrap();
            active_broker
        });
        active_engine.complete_initial_connect().await.unwrap();
        let _active_broker = active_broker_task.await.unwrap();
        assert!(running.load(Ordering::Acquire));
        assert!(connected.load(Ordering::Acquire));

        // Now stale generation 1 receives NotAuthorized and runs stop()/close_transport():
        // it must NOT clear generation 2's shared running/connected flags or notify listeners.
        let stale_broker_task = tokio::spawn(async move {
            let (header, _) = read_packet(&mut stale_broker).await;
            assert_eq!(header, 0x10);
            stale_broker
                .write_all(&[0x20, 3, 0, 0x87, 0])
                .await
                .unwrap();
        });
        let stale_err = stale_engine.complete_initial_connect().await.unwrap_err();
        stale_broker_task.await.unwrap();
        assert_eq!(
            stale_err.connection_refusal(),
            Some(ConnectionRefusal::NotAuthorized)
        );
        stale_engine.stop().await.unwrap();
        tokio::task::yield_now().await;

        assert!(
            running.load(Ordering::Acquire),
            "stale generation must not clear active running flag"
        );
        assert!(
            connected.load(Ordering::Acquire),
            "stale generation must not clear active connected flag"
        );
        assert!(
            failures.lock().unwrap().is_empty(),
            "stale generation must not emit listener failures"
        );
    }
}
