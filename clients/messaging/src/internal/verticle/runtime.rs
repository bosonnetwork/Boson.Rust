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

use futures::stream::StreamExt;
use log::error;
use std::{future::Future, pin::Pin, rc::Rc, result::Result as StdResult};
use tokio::{
    sync::mpsc,
    time::{self, Duration, MissedTickBehavior},
};

use crate::{Result, internal::engine::ClientEngine};

use super::{VerticleOptions, commands, event::Event};

const MAINTENANCE_INTERVAL: Duration = Duration::from_secs(30);

async fn poll_opt<F: Future + Unpin>(future: &mut Option<F>) -> F::Output {
    match future.as_mut() {
        Some(future) => future.await,
        None => std::future::pending().await,
    }
}

pub(super) struct Verticle {
    engine: Rc<ClientEngine>,
    event_rx: mpsc::UnboundedReceiver<Event>,
}

impl Verticle {
    pub(super) fn new(
        options: VerticleOptions,
        event_rx: mpsc::UnboundedReceiver<Event>,
    ) -> Result<Self> {
        Ok(Self {
            engine: ClientEngine::new(options)?,
            event_rx,
        })
    }

    pub(super) async fn run_loop(&mut self) {
        let mut pending = commands::Pending::new();
        let mut quit = false;
        // Periodic local reclamation. This is the verticle's timer source; it
        // runs on the same thread and never blocks the command/transport paths.
        let mut maintenance = time::interval(MAINTENANCE_INTERVAL);
        maintenance.set_missed_tick_behavior(MissedTickBehavior::Skip);

        // `EventLoop::poll` is not cancellation safe: dropping the future while it
        // is mid-read can lose an inbound packet or its acknowledgement. Keep one
        // poll future pinned across select iterations while running, and drop it
        // once the transport stops or shutdown begins so `clear_eventloop` can
        // acquire the mutex and wake any in-flight tracked publishes immediately.
        type PollFuture =
            Pin<Box<dyn Future<Output = StdResult<rumqttc::Event, rumqttc::ConnectionError>>>>;
        let mut poll_event: Option<PollFuture> = None;

        loop {
            // Stop only after every command already accepted has settled.
            if quit && pending.is_empty() {
                break;
            }

            if !quit && self.engine.is_running() {
                if poll_event.is_none() {
                    let engine = self.engine.clone();
                    poll_event = Some(Box::pin(async move { engine.poll_event().await }));
                }
                self.engine.schedule_contact_sync(&mut pending);
            } else if poll_event.take().is_some() && !quit {
                self.engine.clear_eventloop();
            }

            let rpc = self.engine.clone();
            let event_rx = &mut self.event_rx;

            tokio::select! {
                event = event_rx.recv(), if !quit => {
                    match event {
                        Some(event) => {
                            if commands::handle(event, &rpc, &mut pending) {
                                quit = true;
                                poll_event = None;
                                rpc.request_stop();
                            }
                        }
                        // Every client handle is gone: drop the poll future and
                        // eventloop so in-flight publishes settle, drain pending
                        // work, then stop the session once below.
                        None => {
                            quit = true;
                            poll_event = None;
                            rpc.request_stop();
                            rpc.clear_eventloop();
                        }
                    }
                }
                event = poll_opt(&mut poll_event), if !quit && poll_event.is_some() => {
                    poll_event = None;
                    match event {
                        Ok(event) => rpc.dispatch_event(event, &mut pending),
                        Err(error) => rpc.poll_event_error(error),
                    }
                }
                Some(()) = pending.next(), if !pending.is_empty() => {
                }
                _ = maintenance.tick() => {
                    if rpc.is_running() {
                        rpc.maintenance();
                    }
                }
                else => break,
            }
        }

        drop(poll_event);
        if let Err(error) = self.engine.stop().await {
            error!("Stopping messaging session failed: {error}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        client_listeners::ClientListeners,
        internal::verticle::{Body, Promise},
        options::OptionsBuilder,
    };
    use boson_api::Id;
    use rumqttc::{AsyncClient, MqttOptions, SessionMode};
    use std::{
        collections::VecDeque,
        io,
        sync::{Arc, Mutex, atomic::AtomicBool},
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};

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

    struct TempDir(std::path::PathBuf);
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn random_key_id() -> Id {
        Id::from(boson_api::signature::KeyPair::random().public_key())
    }

    #[tokio::test]
    async fn stop_completes_promptly_while_publish_awaits_puback() {
        let dir =
            TempDir(std::env::temp_dir().join(format!("boson-runtime-test-{}", Id::random())));
        std::fs::create_dir_all(&dir.0).unwrap();
        let options = Arc::new(
            OptionsBuilder::new()
                .with_peer_id(random_key_id())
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
        let (event_tx, event_rx) = mpsc::unbounded_channel();
        let mut verticle = Verticle::new(
            VerticleOptions {
                options,
                listeners,
                test_connector: None,
            },
            event_rx,
        )
        .unwrap();

        let (socket, mut broker) = duplex(4096);
        let sockets = Mutex::new(VecDeque::from([socket]));
        let mut mqtt_opts = MqttOptions::new("photon-test", "localhost");
        mqtt_opts.set_session_mode(SessionMode::Persistent);
        mqtt_opts.set_socket_connector(move |_, _| {
            let socket = sockets.lock().unwrap().pop_front();
            async move { socket.ok_or_else(|| io::Error::other("unexpected connection")) }
        });
        let (client, eventloop) = AsyncClient::builder(mqtt_opts).try_build().unwrap();
        verticle.engine.attach_test_transport(client, eventloop);

        let local = tokio::task::LocalSet::new();
        local
            .run_until(async move {
                let run_task = tokio::task::spawn_local(async move {
                    verticle.run_loop().await;
                });

                // Accept CONNECT, then accept SUBSCRIBE, then read PUBLISH without sending PUBACK.
                let (header, _) = read_packet(&mut broker).await;
                assert_eq!(header, 0x10);
                broker.write_all(&[0x20, 3, 0, 0, 0]).await.unwrap();

                let (header, sub_body) = read_packet(&mut broker).await;
                assert_eq!(header, 0x82);
                // SUBACK for 3 topics with QoS 1.
                broker
                    .write_all(&[0x90, 6, sub_body[0], sub_body[1], 0x00, 0x01, 0x01, 0x01])
                    .await
                    .unwrap();

                let (req_promise, req_future) = Promise::pair();
                event_tx
                    .send(Event::FriendRequest(Body(
                        (random_key_id(), Some("pending".to_owned())),
                        req_promise,
                    )))
                    .unwrap();

                // Wait until the broker receives the PUBLISH so it is genuinely awaiting PUBACK.
                let (header, _) = read_packet(&mut broker).await;
                assert_eq!(header, 0x32);

                let (stop_promise, stop_future) = Promise::pair();
                event_tx.send(Event::Stop(Body((), stop_promise))).unwrap();

                tokio::time::timeout(Duration::from_secs(2), async {
                    let req_result = req_future.await;
                    assert!(req_result.is_err(), "in-flight publish should fail on stop");
                    stop_future.await.unwrap();
                    run_task.await.unwrap();
                })
                .await
                .expect("stop() must not hang for PUBLISH_TIMEOUT while awaiting PUBACK");
            })
            .await;
    }

    #[tokio::test]
    async fn verticle_terminal_reconnect_refusal_clears_running_and_notifies_listener() {
        use crate::{ConnectionListener, ConnectionRefusal, Error};
        use std::sync::atomic::Ordering;
        use tokio::sync::oneshot;

        struct RecordingListener {
            tx: Mutex<Option<oneshot::Sender<Option<ConnectionRefusal>>>>,
        }

        impl ConnectionListener for RecordingListener {
            fn on_ready(&self) {}

            fn on_connection_failed(&self, error: &Error) {
                if let Some(tx) = self.tx.lock().unwrap().take() {
                    let _ = tx.send(error.connection_refusal());
                }
            }
        }

        let dir =
            TempDir(std::env::temp_dir().join(format!("boson-runtime-refusal-{}", Id::random())));
        std::fs::create_dir_all(&dir.0).unwrap();
        let (fail_tx, fail_rx) = oneshot::channel();
        let options = Arc::new(
            OptionsBuilder::new()
                .with_peer_id(random_key_id())
                .with_peer_endpoint("mqtt://127.0.0.1:1883")
                .unwrap()
                .with_user_keypair(boson_api::signature::KeyPair::random())
                .with_device_keypair(boson_api::signature::KeyPair::random())
                .with_data_dir(&dir.0)
                .with_connection_listener(RecordingListener {
                    tx: Mutex::new(Some(fail_tx)),
                })
                .build()
                .unwrap(),
        );
        let running = Arc::new(AtomicBool::new(false));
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
        let (event_tx, event_rx) = mpsc::unbounded_channel();
        let mut verticle = Verticle::new(
            VerticleOptions {
                options,
                listeners,
                test_connector: None,
            },
            event_rx,
        )
        .unwrap();

        let (first_socket, mut first_broker) = duplex(4096);
        let (second_socket, mut second_broker) = duplex(4096);
        let sockets = Mutex::new(VecDeque::from([first_socket, second_socket]));
        let mut mqtt_opts = MqttOptions::new("photon-test", "localhost");
        mqtt_opts.set_session_mode(SessionMode::Persistent);
        mqtt_opts.set_socket_connector(move |_, _| {
            let socket = sockets.lock().unwrap().pop_front();
            async move { socket.ok_or_else(|| io::Error::other("unexpected connection")) }
        });
        let (client, eventloop) = AsyncClient::builder(mqtt_opts).try_build().unwrap();
        verticle.engine.attach_test_transport(client, eventloop);
        assert!(running.load(Ordering::Acquire));

        let local = tokio::task::LocalSet::new();
        local
            .run_until(async move {
                let run_task = tokio::task::spawn_local(async move {
                    verticle.run_loop().await;
                });

                // 1st connection succeeds, then broker drops the socket.
                let (header, _) = read_packet(&mut first_broker).await;
                assert_eq!(header, 0x10);
                first_broker.write_all(&[0x20, 3, 0, 0, 0]).await.unwrap();
                let (header, sub_body) = read_packet(&mut first_broker).await;
                assert_eq!(header, 0x82);
                first_broker
                    .write_all(&[0x90, 6, sub_body[0], sub_body[1], 0x00, 0x01, 0x01, 0x01])
                    .await
                    .unwrap();
                drop(first_broker);

                // 2nd connection (after 2s reconnect backoff) is refused with QuotaExceeded (0x97).
                let (header, _) =
                    tokio::time::timeout(Duration::from_secs(5), read_packet(&mut second_broker))
                        .await
                        .expect("reconnect should attempt second connection");
                assert_eq!(header, 0x10);
                second_broker
                    .write_all(&[0x20, 3, 0, 0x97, 0])
                    .await
                    .unwrap();

                let reason = tokio::time::timeout(Duration::from_secs(2), fail_rx)
                    .await
                    .expect("listener must receive on_connection_failed")
                    .unwrap();
                assert_eq!(reason, Some(ConnectionRefusal::SessionLimitExceeded));
                assert!(!running.load(Ordering::Acquire));

                let (stop_promise, stop_future) = Promise::pair();
                event_tx.send(Event::Stop(Body((), stop_promise))).unwrap();
                stop_future.await.unwrap();
                run_task.await.unwrap();
            })
            .await;
    }

    #[tokio::test]
    async fn verticle_stop_aborts_pending_initial_connect_promptly() {
        use std::sync::atomic::Ordering;

        let dir = TempDir(
            std::env::temp_dir().join(format!("boson-runtime-cancel-start-{}", Id::random())),
        );
        std::fs::create_dir_all(&dir.0).unwrap();
        let options = Arc::new(
            OptionsBuilder::new()
                .with_peer_id(random_key_id())
                .with_peer_endpoint("mqtt://127.0.0.1:1883")
                .unwrap()
                .with_user_keypair(boson_api::signature::KeyPair::random())
                .with_device_keypair(boson_api::signature::KeyPair::random())
                .with_data_dir(&dir.0)
                .build()
                .unwrap(),
        );
        let running = Arc::new(AtomicBool::new(false));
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
        let (event_tx, event_rx) = mpsc::unbounded_channel();
        let mut verticle = Verticle::new(
            VerticleOptions {
                options,
                listeners,
                test_connector: None,
            },
            event_rx,
        )
        .unwrap();

        // Broker reads CONNECT and intentionally never sends CONNACK.
        let (socket, mut broker) = duplex(1024);
        let sockets = Mutex::new(VecDeque::from([socket]));
        let mut mqtt_opts = MqttOptions::new("photon-test", "localhost");
        mqtt_opts.set_session_mode(SessionMode::Persistent);
        mqtt_opts.set_socket_connector(move |_, _| {
            let socket = sockets.lock().unwrap().pop_front();
            async move { socket.ok_or_else(|| io::Error::other("unexpected connection")) }
        });
        let (client, eventloop) = AsyncClient::builder(mqtt_opts).try_build().unwrap();
        verticle.engine.attach_test_transport(client, eventloop);
        verticle.engine.set_running(false);

        let local = tokio::task::LocalSet::new();
        local
            .run_until(async move {
                let engine = verticle.engine.clone();
                let run_task = tokio::task::spawn_local(async move {
                    verticle.run_loop().await;
                });

                // Drive initial connect directly (mimicking Event::Start waiting for CONNACK).
                let connect_task =
                    tokio::task::spawn_local(
                        async move { engine.complete_initial_connect().await },
                    );

                let (header, _) = read_packet(&mut broker).await;
                assert_eq!(header, 0x10);

                // Sending Event::Stop must abort complete_initial_connect immediately
                // without waiting for rumqttc's 5s connect timeout.
                let (stop_promise, stop_future) = Promise::pair();
                event_tx.send(Event::Stop(Body((), stop_promise))).unwrap();

                tokio::time::timeout(Duration::from_millis(500), async {
                    let connect_err = connect_task.await.unwrap().unwrap_err();
                    assert!(
                        connect_err.to_string().contains("cancelled"),
                        "{connect_err}"
                    );
                    stop_future.await.unwrap();
                    run_task.await.unwrap();
                })
                .await
                .expect("stop() must abort stalled initial CONNECT promptly");

                assert!(!running.load(Ordering::Acquire));
                drop(broker);
            })
            .await;
    }
}
