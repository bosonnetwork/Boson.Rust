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
    fs,
    future::{poll_fn, Future},
    io::ErrorKind,
    panic::{self, AssertUnwindSafe},
    path::Path,
    task::Poll,
    thread,
};

use tokio::sync::OnceCell;

use boson::messaging::Options as MessagingOptions;

use crate::testenv;

pub(super) const BOB_YAML: &str = "tests/apitests/messaging/bob.yaml";
pub(super) const ALICE_YAML: &str = "tests/apitests/messaging/alice.yaml";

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

pub(super) fn load_options(path: impl AsRef<Path>) -> Result<MessagingOptions, String> {
    let path = path.as_ref();
    let content = fs::read_to_string(path)
        .map_err(|error| format!("Failed to read '{}': {error}", path.display()))?;
    let expanded = testenv::expand(&content);
    MessagingOptions::parse(expanded)
        .map_err(|error| format!("Failed to load '{}': {error}", path.display()))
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
    let alice_options = load_options(ALICE_YAML)?;
    let bob_options = load_options(BOB_YAML)?;

    let url = testenv::director_url();
    let node_id = testenv::super_node_id()?;

    for (name, options) in [("Alice", &alice_options), ("Bob", &bob_options)] {
        testenv::ensure_user_and_device(
            &url,
            node_id,
            name,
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
