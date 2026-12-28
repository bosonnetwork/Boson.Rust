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
    collections::HashMap,
    env, fs,
    path::{Path, PathBuf},
    sync::OnceLock,
};

use tokio::sync::OnceCell;

use boson::{
    director::{
        Client as DirectorClient, Error as DirectorError, Options as DirectorOptions,
        UserRegistration,
    },
    signature::KeyPair,
    Id,
};

pub const DEFAULT_DIRECTOR_SCHEME: &str = "https";
pub const DEFAULT_DIRECTOR_HOST: &str = "127.0.0.1";
pub const DEFAULT_DIRECTOR_PORT: u16 = 9000;

pub const TEST_USER_NAME: &str = "BosonRustTestUser";
pub const TEST_DEVICE_NAME: &str = "BosonRustTestDevice";
pub const TEST_APP_NAME: &str = "BosonRustTest";

static FILE_VARS: OnceLock<HashMap<String, String>> = OnceLock::new();
static TEST_ACCOUNT_SETUP: OnceCell<Result<(), String>> = OnceCell::const_new();

fn search_paths(manifest_dir: &Path) -> Vec<PathBuf> {
    let mut paths = vec![
        manifest_dir.join("tests/apitests/.env.test"),
        manifest_dir.join("tests/.env.test"),
        manifest_dir.join(".env.test"),
    ];
    if let Some(workspace_root) = manifest_dir.parent() {
        paths.push(workspace_root.join(".env.test"));
    }
    paths
}

fn parse_value(raw: &str) -> &str {
    let trimmed = raw.trim();
    if trimmed.len() >= 2
        && ((trimmed.starts_with('"') && trimmed.ends_with('"'))
            || (trimmed.starts_with('\'') && trimmed.ends_with('\'')))
    {
        return trimmed[1..trimmed.len() - 1].trim();
    }

    // Strip an inline comment starting with whitespace + '#' on unquoted values.
    let bytes = trimmed.as_bytes();
    for (idx, &byte) in bytes.iter().enumerate() {
        if byte == b'#' && idx > 0 && bytes[idx - 1].is_ascii_whitespace() {
            return trimmed[..idx].trim();
        }
    }
    trimmed
}

fn parse_dotenv(content: &str, vars: &mut HashMap<String, String>) {
    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line
            .strip_prefix("export")
            .filter(|rest| rest.starts_with(char::is_whitespace))
            .map_or(line, str::trim_start);
        let Some((key, raw_value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        if key.is_empty() {
            continue;
        }
        let value = parse_value(raw_value);
        if value.is_empty() {
            continue;
        }
        vars.entry(key.to_owned())
            .or_insert_with(|| value.to_owned());
    }
}

/// Loads local, untracked `.env.test` files into an in-memory map without mutating
/// process environment variables.
///
/// Precedence (highest to lowest):
/// 1. Real process environment variables (`std::env::var`)
/// 2. `boson/tests/apitests/.env.test`
/// 3. `boson/tests/.env.test`
/// 4. `boson/.env.test`
/// 5. `<workspace>/.env.test`
fn file_vars() -> &'static HashMap<String, String> {
    FILE_VARS.get_or_init(|| {
        let mut vars = HashMap::new();
        for path in search_paths(Path::new(env!("CARGO_MANIFEST_DIR"))) {
            let Ok(content) = fs::read_to_string(&path) else {
                continue;
            };
            parse_dotenv(&content, &mut vars);
        }
        vars
    })
}

/// Looks up a non-empty test variable from the process environment first, falling
/// back to the loaded `.env.test` files.
///
/// If a variable is explicitly set to an empty or whitespace-only string in the
/// process environment, `None` is returned rather than falling back to `.env.test`.
pub fn var(name: &str) -> Option<String> {
    match env::var(name) {
        Ok(value) => {
            let trimmed = value.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_owned())
        }
        Err(_) => file_vars().get(name).cloned(),
    }
}

fn expand_with(input: &str, mut lookup: impl FnMut(&str) -> Option<String>) -> String {
    let mut expanded = String::with_capacity(input.len());
    let mut remaining = input;
    while let Some(start) = remaining.find("${") {
        expanded.push_str(&remaining[..start]);
        let after_start = &remaining[start + 2..];
        let Some(end) = after_start.find('}') else {
            expanded.push_str(&remaining[start..]);
            return expanded;
        };
        let name = &after_start[..end];
        if !name.is_empty()
            && let Some(value) = lookup(name)
        {
            expanded.push_str(&value);
            remaining = &after_start[end + 1..];
            continue;
        }
        expanded.push_str(&remaining[start..start + 2 + end + 1]);
        remaining = &after_start[end + 1..];
    }
    expanded.push_str(remaining);
    expanded
}

/// Expands `${VAR}` placeholders using [`var`], leaving unknown or malformed
/// placeholders untouched so downstream parsers can report their standard errors.
pub fn expand(input: &str) -> String {
    expand_with(input, var)
}

pub fn director_url() -> String {
    let host = var("BOSON_TEST_SUPER_NODE_HOST")
        .unwrap_or_else(|| DEFAULT_DIRECTOR_HOST.to_string());
    let port = var("BOSON_TEST_DIRECTOR_PORT")
        .and_then(|value| value.parse::<u16>().ok())
        .unwrap_or(DEFAULT_DIRECTOR_PORT);
    format!("{DEFAULT_DIRECTOR_SCHEME}://{host}:{port}")
}

pub fn super_node_id() -> Result<Option<Id>, String> {
    match var("BOSON_TEST_SUPER_NODE_ID") {
        Some(value) => value
            .parse::<Id>()
            .map(Some)
            .map_err(|error| format!("Invalid BOSON_TEST_SUPER_NODE_ID '{value}': {error}")),
        None => Ok(None),
    }
}

/// Ensures `user_key` (and optionally `device_key`) is registered on Director.
///
/// - Checks whether the user exists on Director and registers it via PoW if
///   missing (including `device_key` as the initial device when provided).
/// - When the user already exists and `device_key` is provided, checks whether
///   the device exists and registers it if missing.
pub async fn ensure_user_and_device(
    director_url: &str,
    node_id: Option<Id>,
    name: &str,
    user_key: &KeyPair,
    device_key: Option<&KeyPair>,
) -> Result<(), String> {
    let mut director_options = DirectorOptions::new(director_url)
        .map_err(|error| format!("Invalid Director URL '{director_url}': {error}"))?
        .with_user_keypair(user_key.clone());

    if let Some(device_key) = device_key {
        director_options = director_options.with_device_keypair(device_key.clone());
    }

    director_options = match node_id {
        Some(node_id) => director_options.with_node_id(node_id),
        None => director_options.with_insecure(true),
    };

    let director = DirectorClient::new(director_options)
        .map_err(|error| format!("Failed to build Director client for {name}: {error}"))?;
    let user_id = Id::from(user_key.public_key());

    let result = match device_key {
        Some(device_key) => {
            let device_id = Id::from(device_key.public_key());
            match director.get_device(&device_id).await {
                Ok(Some(_)) => Ok(()),
                Ok(None) => director
                    .register_device(TEST_DEVICE_NAME, TEST_APP_NAME, None)
                    .await
                    .map_err(|error| {
                        format!(
                            "Failed to register device {device_id} for test user {name} ({user_id}) on {director_url}: {error}"
                        )
                    }),
                Err(DirectorError::Unauthorized(_)) => {
                    let registration = UserRegistration::new()
                        .with_name(name)
                        .with_initial_device(TEST_DEVICE_NAME, TEST_APP_NAME);
                    director.register_user(&registration).await.map_err(|error| {
                        format!(
                            "Failed to register test user {name} ({user_id}) and initial device {device_id} on {director_url}: {error}"
                        )
                    })
                }
                Err(error) => Err(format!(
                    "Failed to check test user {name} ({user_id}) on {director_url}: {error}"
                )),
            }
        }
        None => match director.get_profile().await {
            Ok(_) => Ok(()),
            Err(DirectorError::Unauthorized(_)) => {
                let registration = UserRegistration::new().with_name(name);
                director.register_user(&registration).await.map_err(|error| {
                    format!(
                        "Failed to register test user {name} ({user_id}) on {director_url}: {error}"
                    )
                })
            }
            Err(error) => Err(format!(
                "Failed to check test user {name} ({user_id}) on {director_url}: {error}"
            )),
        },
    };

    director.close();
    result
}

fn parse_keypair_var(name: &str) -> Result<KeyPair, String> {
    let value = var(name).ok_or_else(|| format!("Set {name} for the live API tests"))?;
    value
        .parse::<KeyPair>()
        .map_err(|error| format!("Invalid {name}: {error}"))
}

fn parse_optional_keypair_var(name: &str) -> Result<Option<KeyPair>, String> {
    match var(name) {
        Some(value) => value
            .parse::<KeyPair>()
            .map(Some)
            .map_err(|error| format!("Invalid {name}: {error}")),
        None => Ok(None),
    }
}

async fn ensure_configured_account(
    user_key: &KeyPair,
    device_key: Option<&KeyPair>,
) -> Result<(), String> {
    TEST_ACCOUNT_SETUP
        .get_or_init(|| async {
            let url = director_url();
            let node_id = super_node_id()?;
            ensure_user_and_device(&url, node_id, TEST_USER_NAME, user_key, device_key).await
        })
        .await
        .clone()
}

/// Ensures the configured `BOSON_TEST_USER_KEY` (and `BOSON_TEST_DEVICE_KEY` when
/// also configured) exists on the target super node's Director.
pub async fn ensure_test_user() -> Result<KeyPair, String> {
    let user_key = parse_keypair_var("BOSON_TEST_USER_KEY")?;
    let device_key = parse_optional_keypair_var("BOSON_TEST_DEVICE_KEY")?;
    ensure_configured_account(&user_key, device_key.as_ref()).await?;
    Ok(user_key)
}

/// Ensures both `BOSON_TEST_USER_KEY` and `BOSON_TEST_DEVICE_KEY` exist on the
/// target super node's Director.
pub async fn ensure_test_user_and_device() -> Result<(KeyPair, KeyPair), String> {
    let user_key = parse_keypair_var("BOSON_TEST_USER_KEY")?;
    let device_key = parse_keypair_var("BOSON_TEST_DEVICE_KEY")?;
    ensure_configured_account(&user_key, Some(&device_key)).await?;
    Ok((user_key, device_key))
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::time::Duration;

    use base64::Engine as _;
    use serde_json::{json, Value};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
    };

    async fn read_request(listener: &TcpListener) -> (TcpStream, String) {
        let (mut stream, _) = tokio::time::timeout(Duration::from_secs(10), listener.accept())
            .await
            .expect("Timed out waiting for HTTP request")
            .expect("Failed to accept HTTP connection");
        let mut bytes = Vec::new();
        let mut buf = [0u8; 1024];
        loop {
            let read = stream.read(&mut buf).await.unwrap();
            assert_ne!(read, 0, "Connection closed before complete HTTP request");
            bytes.extend_from_slice(&buf[..read]);
            let Some(headers_end) = bytes.windows(4).position(|window| window == b"\r\n\r\n")
            else {
                continue;
            };
            let headers = std::str::from_utf8(&bytes[..headers_end]).unwrap();
            let content_length = headers
                .lines()
                .find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    name.eq_ignore_ascii_case("content-length")
                        .then(|| value.trim().parse::<usize>().ok())
                        .flatten()
                })
                .unwrap_or(0);
            if bytes.len() >= headers_end + 4 + content_length {
                return (stream, String::from_utf8(bytes).unwrap());
            }
        }
    }

    async fn respond_json(stream: &mut TcpStream, status: &str, body: &Value) {
        let body = serde_json::to_vec(body).unwrap();
        let header = format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        stream.write_all(header.as_bytes()).await.unwrap();
        stream.write_all(&body).await.unwrap();
        stream.flush().await.unwrap();
    }

    async fn respond_empty(stream: &mut TcpStream, status: &str) {
        let header = format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        stream.write_all(header.as_bytes()).await.unwrap();
        stream.flush().await.unwrap();
    }

    #[test]
    fn parse_dotenv_handles_quotes_exports_comments_and_precedence() {
        let mut vars = HashMap::new();
        parse_dotenv(
            r#"
            # comment line
            BOSON_TEST_SUPER_NODE_HOST="first.example.org"
            export BOSON_TEST_DIRECTOR_PORT=9000 # inline comment
            BOSON_TEST_QUOTED_HASH="value # kept"
            BOSON_TEST_SINGLE='single-quoted'
            BOSON_TEST_EMPTY=
            MALFORMED_LINE
            "#,
            &mut vars,
        );
        parse_dotenv(
            r#"
            BOSON_TEST_SUPER_NODE_HOST=second.example.org
            BOSON_TEST_FALLBACK=from-second
            "#,
            &mut vars,
        );

        assert_eq!(
            vars.get("BOSON_TEST_SUPER_NODE_HOST").map(String::as_str),
            Some("first.example.org")
        );
        assert_eq!(
            vars.get("BOSON_TEST_DIRECTOR_PORT").map(String::as_str),
            Some("9000")
        );
        assert_eq!(
            vars.get("BOSON_TEST_QUOTED_HASH").map(String::as_str),
            Some("value # kept")
        );
        assert_eq!(
            vars.get("BOSON_TEST_SINGLE").map(String::as_str),
            Some("single-quoted")
        );
        assert!(!vars.contains_key("BOSON_TEST_EMPTY"));
        assert_eq!(
            vars.get("BOSON_TEST_FALLBACK").map(String::as_str),
            Some("from-second")
        );
    }

    #[test]
    fn search_paths_follow_expected_precedence() {
        let paths = search_paths(Path::new("/repo/boson"));
        assert_eq!(
            paths,
            vec![
                PathBuf::from("/repo/boson/tests/apitests/.env.test"),
                PathBuf::from("/repo/boson/tests/.env.test"),
                PathBuf::from("/repo/boson/.env.test"),
                PathBuf::from("/repo/.env.test"),
            ]
        );
    }

    #[test]
    fn expand_replaces_known_and_preserves_unknown_or_malformed() {
        let input = "mqtts://${HOST}:${PORT}/${MISSING}/${}/${UNTERMINATED";
        let out = expand_with(input, |name| match name {
            "HOST" => Some("whisper.example".to_owned()),
            "PORT" => Some("9083".to_owned()),
            _ => None,
        });
        assert_eq!(
            out,
            "mqtts://whisper.example:9083/${MISSING}/${}/${UNTERMINATED"
        );
    }

    #[tokio::test]
    async fn test_ensure_user_and_device_skips_when_already_registered() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let node_id = Id::random();
        let user_key = KeyPair::random();
        let device_key = KeyPair::random();
        let user_id = Id::from(user_key.public_key());
        let device_id = Id::from(device_key.public_key());

        let server = tokio::spawn(async move {
            let (mut stream, req) = read_request(&listener).await;
            assert!(req.starts_with("GET /api/v1/client/id HTTP/1.1"));
            respond_json(&mut stream, "200 OK", &json!({ "id": node_id.to_base58() })).await;

            let (mut stream, req) = read_request(&listener).await;
            assert!(req.starts_with("POST /api/v1/client/auth HTTP/1.1"));
            respond_json(&mut stream, "201 Created", &json!({ "token": "session-jwt" })).await;

            let (mut stream, req) = read_request(&listener).await;
            assert!(req.starts_with(&format!(
                "GET /api/v1/client/devices/{} HTTP/1.1",
                device_id.to_base58()
            )));
            respond_json(
                &mut stream,
                "200 OK",
                &json!({
                    "id": device_id.to_base58(),
                    "userId": user_id.to_base58(),
                    "name": TEST_DEVICE_NAME,
                    "app": TEST_APP_NAME,
                    "createdAt": 1700000000,
                    "updatedAt": 1700000000,
                    "lastSeen": 1700000000,
                }),
            )
            .await;
        });

        ensure_user_and_device(&url, None, "Alice", &user_key, Some(&device_key))
            .await
            .expect("Existing user and device should succeed");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn test_ensure_user_and_device_registers_missing_device() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let node_id = Id::random();
        let user_key = KeyPair::random();
        let device_key = KeyPair::random();
        let device_id = Id::from(device_key.public_key());

        let server = tokio::spawn(async move {
            let (mut stream, req) = read_request(&listener).await;
            assert!(req.starts_with("GET /api/v1/client/id HTTP/1.1"));
            respond_json(&mut stream, "200 OK", &json!({ "id": node_id.to_base58() })).await;

            let (mut stream, req) = read_request(&listener).await;
            assert!(req.starts_with("POST /api/v1/client/auth HTTP/1.1"));
            respond_json(&mut stream, "201 Created", &json!({ "token": "session-jwt" })).await;

            let (mut stream, req) = read_request(&listener).await;
            assert!(req.starts_with(&format!(
                "GET /api/v1/client/devices/{} HTTP/1.1",
                device_id.to_base58()
            )));
            respond_empty(&mut stream, "404 Not Found").await;

            let (mut stream, req) = read_request(&listener).await;
            assert!(req.starts_with("POST /api/v1/client/devices HTTP/1.1"));
            let body: Value = serde_json::from_str(req.split("\r\n\r\n").nth(1).unwrap()).unwrap();
            assert_eq!(body["deviceId"], device_id.to_base58());
            assert_eq!(body["deviceName"], TEST_DEVICE_NAME);
            assert_eq!(body["appName"], TEST_APP_NAME);
            respond_json(&mut stream, "201 Created", &json!({ "token": "device-jwt" })).await;
        });

        ensure_user_and_device(&url, None, "Alice", &user_key, Some(&device_key))
            .await
            .expect("Missing device should be registered");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn test_ensure_user_and_device_registers_missing_user_and_initial_device() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let node_id = Id::random();
        let user_key = KeyPair::random();
        let device_key = KeyPair::random();
        let user_id = Id::from(user_key.public_key());
        let device_id = Id::from(device_key.public_key());

        let server = tokio::spawn(async move {
            let (mut stream, req) = read_request(&listener).await;
            assert!(req.starts_with("GET /api/v1/client/id HTTP/1.1"));
            respond_json(&mut stream, "200 OK", &json!({ "id": node_id.to_base58() })).await;

            let (mut stream, req) = read_request(&listener).await;
            assert!(req.starts_with("POST /api/v1/client/auth HTTP/1.1"));
            respond_json(
                &mut stream,
                "401 Unauthorized",
                &json!({ "error": "Unauthorized" }),
            )
            .await;

            let (mut stream, req) = read_request(&listener).await;
            assert!(req.starts_with("GET /api/v1/client/id HTTP/1.1"));
            respond_json(&mut stream, "200 OK", &json!({ "id": node_id.to_base58() })).await;

            let (mut stream, req) = read_request(&listener).await;
            assert!(req.starts_with("GET /api/v1/client/users/challenge HTTP/1.1"));
            respond_json(
                &mut stream,
                "200 OK",
                &json!({
                    "challenge": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([1, 2, 3]),
                    "challengeSig": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([4, 5, 6]),
                    "nonce": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([9; 32]),
                    "n": 6,
                    "k": 2,
                    "effort": 0,
                }),
            )
            .await;

            let (mut stream, req) = read_request(&listener).await;
            assert!(req.starts_with("POST /api/v1/client/usersAndInitialDevice HTTP/1.1"));
            let body: Value = serde_json::from_str(req.split("\r\n\r\n").nth(1).unwrap()).unwrap();
            assert_eq!(body["userId"], user_id.to_base58());
            assert_eq!(body["userName"], "Bob");
            assert_eq!(body["deviceId"], device_id.to_base58());
            assert_eq!(body["deviceName"], TEST_DEVICE_NAME);
            assert_eq!(body["appName"], TEST_APP_NAME);
            assert!(body.get("passphrase").is_none());
            respond_json(&mut stream, "200 OK", &json!({ "token": "registered-jwt" })).await;
        });

        ensure_user_and_device(&url, None, "Bob", &user_key, Some(&device_key))
            .await
            .expect("Missing user and initial device should be registered");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn test_ensure_user_without_device_skips_when_already_registered() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let node_id = Id::random();
        let user_key = KeyPair::random();
        let user_id = Id::from(user_key.public_key());

        let server = tokio::spawn(async move {
            let (mut stream, req) = read_request(&listener).await;
            assert!(req.starts_with("GET /api/v1/client/id HTTP/1.1"));
            respond_json(&mut stream, "200 OK", &json!({ "id": node_id.to_base58() })).await;

            let (mut stream, req) = read_request(&listener).await;
            assert!(req.starts_with("POST /api/v1/client/auth HTTP/1.1"));
            respond_json(&mut stream, "201 Created", &json!({ "token": "session-jwt" })).await;

            let (mut stream, req) = read_request(&listener).await;
            assert!(req.starts_with("GET /api/v1/client/profile HTTP/1.1"));
            respond_json(
                &mut stream,
                "200 OK",
                &json!({
                    "id": user_id.to_base58(),
                    "name": TEST_USER_NAME,
                    "admin": false,
                    "createdAt": 1700000000,
                    "updatedAt": 1700000000,
                    "planName": "free",
                    "passphraseProtected": false,
                }),
            )
            .await;
        });

        ensure_user_and_device(&url, None, TEST_USER_NAME, &user_key, None)
            .await
            .expect("Existing user without device should succeed");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn test_ensure_user_without_device_registers_missing_user() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let node_id = Id::random();
        let user_key = KeyPair::random();
        let user_id = Id::from(user_key.public_key());

        let server = tokio::spawn(async move {
            let (mut stream, req) = read_request(&listener).await;
            assert!(req.starts_with("GET /api/v1/client/id HTTP/1.1"));
            respond_json(&mut stream, "200 OK", &json!({ "id": node_id.to_base58() })).await;

            let (mut stream, req) = read_request(&listener).await;
            assert!(req.starts_with("POST /api/v1/client/auth HTTP/1.1"));
            respond_json(
                &mut stream,
                "401 Unauthorized",
                &json!({ "error": "Unauthorized" }),
            )
            .await;

            let (mut stream, req) = read_request(&listener).await;
            assert!(req.starts_with("GET /api/v1/client/id HTTP/1.1"));
            respond_json(&mut stream, "200 OK", &json!({ "id": node_id.to_base58() })).await;

            let (mut stream, req) = read_request(&listener).await;
            assert!(req.starts_with("GET /api/v1/client/users/challenge HTTP/1.1"));
            respond_json(
                &mut stream,
                "200 OK",
                &json!({
                    "challenge": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([1, 2, 3]),
                    "challengeSig": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([4, 5, 6]),
                    "nonce": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([9; 32]),
                    "n": 6,
                    "k": 2,
                    "effort": 0,
                }),
            )
            .await;

            let (mut stream, req) = read_request(&listener).await;
            assert!(req.starts_with("POST /api/v1/client/users HTTP/1.1"));
            let body: Value = serde_json::from_str(req.split("\r\n\r\n").nth(1).unwrap()).unwrap();
            assert_eq!(body["userId"], user_id.to_base58());
            assert_eq!(body["userName"], TEST_USER_NAME);
            assert!(body.get("deviceId").is_none());
            assert!(body.get("passphrase").is_none());
            respond_json(&mut stream, "200 OK", &json!({ "token": "registered-jwt" })).await;
        });

        ensure_user_and_device(&url, None, TEST_USER_NAME, &user_key, None)
            .await
            .expect("Missing user without device should be registered");
        server.await.unwrap();
    }
}
