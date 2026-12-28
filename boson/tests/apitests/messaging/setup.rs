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
    env, fs,
    future::{poll_fn, Future},
    io::ErrorKind,
    panic::{self, AssertUnwindSafe},
    path::Path,
    str::FromStr,
    task::Poll,
    thread,
};

use tokio::sync::OnceCell;

use boson::{
    messaging::{Options as MessagingOptions, OptionsBuilder as MessagingOptionsBuilder},
    signature::KeyPair,
    Id,
};

use crate::testenv;

const DEFAULT_MESSAGING_PORT: u16 = 9083;

#[derive(Clone, Copy, Debug)]
pub(super) enum TestUser {
    Alice,
    Bob,
}

impl TestUser {
    fn name(self) -> &'static str {
        match self {
            Self::Alice => "Alice",
            Self::Bob => "Bob",
        }
    }

    fn user_key_var(self) -> &'static str {
        match self {
            Self::Alice => "BOSON_TEST_MESSAGING_ALICE_USER_KEY",
            Self::Bob => "BOSON_TEST_MESSAGING_BOB_USER_KEY",
        }
    }

    fn device_key_var(self) -> &'static str {
        match self {
            Self::Alice => "BOSON_TEST_MESSAGING_ALICE_DEVICE_KEY",
            Self::Bob => "BOSON_TEST_MESSAGING_BOB_DEVICE_KEY",
        }
    }

    fn data_dir_name(self) -> &'static str {
        match self {
            Self::Alice => ".testing_alice",
            Self::Bob => ".testing_bob",
        }
    }
}

static SETUP: OnceCell<Result<(), String>> = OnceCell::const_new();

/// One-time setup shared by live messaging API tests.
///
/// Ensures the Alice and Bob test users and their configured devices exist on
/// the target super node (creating them via Director PoW self-registration when
/// missing), and clears their local test data directories before the first live
/// test connects.
pub(super) async fn before_all() {
    if let Err(error) = SETUP.get_or_init(prepare_environment).await {
        panic!("Messaging test setup failed: {error}");
    }
}

fn required_var<T: FromStr>(
    name: &str,
    lookup: &impl Fn(&str) -> Option<String>,
) -> Result<T, String>
where
    T::Err: std::fmt::Display,
{
    let value = lookup(name)
        .ok_or_else(|| format!("Set {name} for the live messaging API tests"))?;
    value
        .parse::<T>()
        .map_err(|error| format!("Invalid {name}: {error}"))
}

fn options_builder_with(
    user: TestUser,
    lookup: impl Fn(&str) -> Option<String>,
) -> Result<MessagingOptionsBuilder, String> {
    let peer_id = required_var::<Id>("BOSON_TEST_MESSAGING_PEER_ID", &lookup)?;
    let host = lookup("BOSON_TEST_SUPER_NODE_HOST")
        .unwrap_or_else(|| testenv::DEFAULT_DIRECTOR_HOST.to_string());
    let port = match lookup("BOSON_TEST_MESSAGING_PORT") {
        Some(value) => value
            .parse::<u16>()
            .map_err(|error| format!("Invalid BOSON_TEST_MESSAGING_PORT '{value}': {error}"))?,
        None => DEFAULT_MESSAGING_PORT,
    };
    let user_key = required_var::<KeyPair>(user.user_key_var(), &lookup)?;
    let device_key = required_var::<KeyPair>(user.device_key_var(), &lookup)?;
    let data_dir = env::temp_dir().join(user.data_dir_name());

    let mut builder = MessagingOptions::builder();
    builder.with_peer_id(peer_id);
    builder
        .with_peer_endpoint(format!("mqtts://{host}:{port}"))
        .map_err(|error| {
            format!("Invalid messaging endpoint 'mqtts://{host}:{port}': {error}")
        })?;
    builder.with_user_keypair(user_key);
    builder.with_device_keypair(device_key);
    builder.with_data_dir(data_dir);
    builder
        .with_database("jdbc:sqlite:messaging.db", 1)
        .map_err(|error| format!("Invalid messaging database configuration: {error}"))?;
    builder.with_log_level(log::LevelFilter::Debug);
    Ok(builder)
}

pub(super) fn options_builder(user: TestUser) -> Result<MessagingOptionsBuilder, String> {
    options_builder_with(user, testenv::var)
}

pub(super) fn build_options(user: TestUser) -> Result<MessagingOptions, String> {
    options_builder(user)?.build().map_err(|error| {
        format!(
            "Failed to build messaging options for {}: {error}",
            user.name()
        )
    })
}

/// Polls `future` while catching panics so async test teardown still runs before
/// the panic is resumed.
pub(super) async fn catch_unwind<F, T>(future: F) -> thread::Result<T>
where
    F: Future<Output = T>,
{
    let mut future = std::pin::pin!(future);
    poll_fn(|cx| {
        match panic::catch_unwind(AssertUnwindSafe(|| future.as_mut().poll(cx))) {
            Ok(Poll::Ready(value)) => Poll::Ready(Ok(value)),
            Ok(Poll::Pending) => Poll::Pending,
            Err(payload) => Poll::Ready(Err(payload)),
        }
    })
    .await
}

fn clean_data_dir(path: &Path) -> Result<(), String> {
    match fs::remove_dir_all(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!(
            "Failed to clean messaging test data directory '{}': {error}",
            path.display()
        )),
    }
}

async fn prepare_environment() -> Result<(), String> {
    let alice_options = build_options(TestUser::Alice)?;
    let bob_options = build_options(TestUser::Bob)?;

    let url = testenv::director_url();
    let node_id = testenv::super_node_id()?;

    for (user, options) in [
        (TestUser::Alice, &alice_options),
        (TestUser::Bob, &bob_options),
    ] {
        testenv::ensure_user_and_device(
            &url,
            node_id,
            user.name(),
            options.user_key(),
            Some(options.device_key()),
        )
        .await?;
    }

    clean_data_dir(alice_options.data_dir())?;
    clean_data_dir(bob_options.data_dir())?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_build_options_from_env_vars() {
        let peer_id = Id::random();
        let alice_user = KeyPair::random();
        let alice_device = KeyPair::random();
        let bob_user = KeyPair::random();
        let bob_device = KeyPair::random();

        let lookup = |name: &str| match name {
            "BOSON_TEST_MESSAGING_PEER_ID" => Some(peer_id.to_base58()),
            "BOSON_TEST_SUPER_NODE_HOST" => Some("messaging.example.test".to_owned()),
            "BOSON_TEST_MESSAGING_PORT" => Some("9443".to_owned()),
            "BOSON_TEST_MESSAGING_ALICE_USER_KEY" => Some(alice_user.private_key().to_base58()),
            "BOSON_TEST_MESSAGING_ALICE_DEVICE_KEY" => {
                Some(alice_device.private_key().to_base58())
            }
            "BOSON_TEST_MESSAGING_BOB_USER_KEY" => Some(bob_user.private_key().to_base58()),
            "BOSON_TEST_MESSAGING_BOB_DEVICE_KEY" => Some(bob_device.private_key().to_base58()),
            _ => None,
        };

        let alice = options_builder_with(TestUser::Alice, lookup)
            .unwrap()
            .build()
            .unwrap();
        assert_eq!(alice.peer_id(), &peer_id);
        assert_eq!(
            alice.peer_endpoint().as_str(),
            "mqtts://messaging.example.test:9443"
        );
        assert_eq!(alice.user_id(), &Id::from(alice_user.public_key()));
        assert_eq!(alice.device_id(), &Id::from(alice_device.public_key()));
        assert_eq!(alice.data_dir(), env::temp_dir().join(".testing_alice"));
        assert_eq!(alice.database_uri(), "jdbc:sqlite:messaging.db");
        assert_eq!(alice.database_pool_size(), 1);
        assert_eq!(alice.log_level(), log::LevelFilter::Debug);

        let bob = options_builder_with(TestUser::Bob, lookup)
            .unwrap()
            .build()
            .unwrap();
        assert_eq!(bob.user_id(), &Id::from(bob_user.public_key()));
        assert_eq!(bob.device_id(), &Id::from(bob_device.public_key()));
        assert_eq!(bob.data_dir(), env::temp_dir().join(".testing_bob"));
    }

    #[test]
    fn test_clean_data_dir_removes_existing_and_tolerates_missing() {
        let dir = std::env::temp_dir().join(format!(
            "boson_messaging_setup_test_{}_{:08x}",
            std::process::id(),
            rand::random::<u32>()
        ));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("messaging.db"), b"stale").unwrap();
        assert!(dir.exists());

        clean_data_dir(&dir).expect("Cleaning existing dir should succeed");
        assert!(!dir.exists());

        clean_data_dir(&dir).expect("Cleaning missing dir should succeed");
    }

    #[tokio::test]
    async fn test_catch_unwind_recovers_from_async_panic() {
        let mut teardown_ran = false;
        let outcome = catch_unwind(async {
            tokio::task::yield_now().await;
            panic!("intentional test panic");
        })
        .await;
        if outcome.is_err() {
            teardown_ran = true;
        }
        assert!(outcome.is_err());
        assert!(teardown_ran);
    }
}
