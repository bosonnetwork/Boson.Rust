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

use base64::Engine as _;

use boson::director::{DirectorGuest, EnrollmentCode, GuestClient, GuestOptions, PairingCode};
use boson::{signature::KeyPair, Id};
use serde_json::Value;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

async fn read_request(stream: &mut TcpStream) -> (String, Vec<u8>) {
    let mut bytes = Vec::new();
    let mut buffer = [0u8; 1024];
    loop {
        let read = stream.read(&mut buffer).await.unwrap();
        assert!(read > 0);
        bytes.extend_from_slice(&buffer[..read]);
        if let Some(index) = bytes.windows(4).position(|window| window == b"\r\n\r\n") {
            let headers_end = index + 4;
            let headers = String::from_utf8_lossy(&bytes[..headers_end]).into_owned();
            let content_length = headers
                .lines()
                .find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    name.eq_ignore_ascii_case("content-length")
                        .then(|| value.trim().parse::<usize>().ok())
                        .flatten()
                })
                .unwrap_or(0);
            while bytes.len() < headers_end + content_length {
                let read = stream.read(&mut buffer).await.unwrap();
                assert!(read > 0);
                bytes.extend_from_slice(&buffer[..read]);
            }
            return (
                headers,
                bytes[headers_end..headers_end + content_length].to_vec(),
            );
        }
    }
}

async fn respond(stream: &mut TcpStream, status: &str, headers: &str, body: &[u8]) {
    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n{headers}\r\n",
        body.len()
    );
    stream.write_all(response.as_bytes()).await.unwrap();
    stream.write_all(body).await.unwrap();
    stream.flush().await.unwrap();
}

#[test]
fn guest_options_build_client_and_derive_authenticated_client() {
    let node_id = Id::random();
    let user_key = KeyPair::random();
    let device_key = KeyPair::random();
    let options = GuestOptions::new("https://director.example")
        .unwrap()
        .with_node_id(node_id)
        .with_insecure(true);
    let guest = GuestClient::new(options).unwrap();
    assert_eq!(
        guest.get_director_url().as_str(),
        "https://director.example/"
    );
    assert_eq!(guest.node_id(), Some(&node_id));
    assert!(!guest.is_closed());
    assert!(guest
        .authorize_url("google", "https://app.example/callback")
        .is_ok());

    let client = guest
        .client(Id::from(user_key.public_key()), device_key)
        .unwrap();
    assert_eq!(client.user_id(), Some(&Id::from(user_key.public_key())));
    assert_eq!(client.options().director_url(), guest.get_director_url());

    let guest = DirectorGuest::new(
        GuestOptions::new("https://director.example")
            .unwrap()
            .with_insecure(true),
    )
    .unwrap();
    guest.close();
    assert!(guest.is_closed());
}

#[test]
fn guest_codes_parse_and_format() {
    let registration_id = Id::random().to_base58();
    let public_key = boson::cryptobox::KeyPair::random()
        .public_key()
        .as_bytes()
        .to_vec();
    use base64::Engine as _;
    let code = format!(
        "boson:pair:1:{}:{}",
        registration_id,
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&public_key)
    );
    let parsed = PairingCode::parse(&code).unwrap();
    assert_eq!(parsed.registration_id(), registration_id);
    assert_eq!(parsed.public_key(), public_key.as_slice());
}

#[tokio::test]
async fn guest_reads_public_director_configuration() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let node_id = Id::random();
    let server = tokio::spawn(async move {
        for (path, body) in [
            (
                "/api/v1/client/registration",
                serde_json::json!({"policy":"pow","proofOfWork":true,"oauth":false}),
            ),
            (
                "/api/v1/auth/providers",
                serde_json::json!([{"id":"google","name":"Google"}]),
            ),
            (
                "/api/v1/client/plans",
                serde_json::json!([{
                    "id": 1,
                    "name": "Free",
                    "price": 0.0,
                    "currency": "USD",
                    "cycle": "monthly",
                    "annuallyDiscount": 0.0,
                    "active": true
                }]),
            ),
            (
                "/api/v1/client/id",
                serde_json::json!({"id": node_id.to_base58()}),
            ),
        ] {
            let (mut stream, _) = listener.accept().await.unwrap();
            let (headers, _) = read_request(&mut stream).await;
            assert!(headers.starts_with(&format!("GET {path} HTTP/1.1")));
            respond(
                &mut stream,
                "200 OK",
                "Content-Type: application/json\r\n",
                body.to_string().as_bytes(),
            )
            .await;
        }
    });

    let guest = GuestClient::new(GuestOptions::new(format!("http://{address}")).unwrap()).unwrap();
    let registration = guest.get_registration_options().await.unwrap();
    assert_eq!(registration.policy(), "pow");
    assert!(registration.proof_of_work_enabled());
    assert!(!registration.oauth_enabled());

    let providers = guest.get_providers().await.unwrap();
    assert_eq!(providers.len(), 1);
    assert_eq!(providers[0].id(), "google");

    let plans = guest.get_plans().await.unwrap();
    assert_eq!(plans.len(), 1);
    assert_eq!(plans[0].name(), "Free");

    assert_eq!(guest.get_node_id().await.unwrap(), node_id);
    server.await.unwrap();
    guest.close();
}

#[tokio::test]
async fn guest_device_registration_and_sign_in() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let user_id = Id::random();
    let request_id = Id::random();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let (headers, body) = read_request(&mut stream).await;
        assert!(headers.starts_with("POST /api/v1/client/devices/registrations HTTP/1.1"));
        let body: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body["deviceName"], "Tablet");
        respond(
            &mut stream,
            "200 OK",
            "Content-Type: application/json\r\n",
            br#"{"registrationId":"reg-1"}"#,
        )
        .await;

        let (mut stream, _) = listener.accept().await.unwrap();
        let (headers, body) = read_request(&mut stream).await;
        assert!(headers.starts_with("POST /api/v1/client/devices/registrations/reg-1 HTTP/1.1"));
        let body: Value = serde_json::from_slice(&body).unwrap();
        assert!(body.get("nonce").is_some());
        respond(
            &mut stream,
            "200 OK",
            "Content-Type: application/json\r\n",
            format!(r#"{{"userId":"{user_id}"}}"#).as_bytes(),
        )
        .await;

        let (mut stream, _) = listener.accept().await.unwrap();
        let (headers, body) = read_request(&mut stream).await;
        assert!(headers.starts_with("POST /api/v1/client/auth/requests HTTP/1.1"));
        let body: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body["app"], "portal");
        respond(
            &mut stream,
            "200 OK",
            "Content-Type: application/json\r\n",
            format!(r#"{{"requestId":"{request_id}","number":42}}"#).as_bytes(),
        )
        .await;

        let (mut stream, _) = listener.accept().await.unwrap();
        let (headers, body) = read_request(&mut stream).await;
        assert!(headers.starts_with(&format!(
            "POST /api/v1/client/auth/requests/{request_id} HTTP/1.1"
        )));
        let body: Value = serde_json::from_slice(&body).unwrap();
        assert!(body.get("secret").is_some());
        respond(
            &mut stream,
            "200 OK",
            "Content-Type: application/json\r\n",
            br#"{"token":"session-token"}"#,
        )
        .await;
    });

    let guest = GuestClient::new(GuestOptions::new(format!("http://{address}")).unwrap()).unwrap();
    let device_key = KeyPair::random();
    let registration = guest
        .request_device_registration(device_key, "Tablet", "Boson")
        .await
        .unwrap();
    assert_eq!(registration.registration_id(), "reg-1");
    assert!(registration
        .pairing_code()
        .to_string()
        .starts_with("boson:pair:1:reg-1:"));
    let approval = guest
        .finish_device_registration(&registration)
        .await
        .unwrap();
    assert_eq!(approval.user_id(), &user_id);
    assert!(approval.user_key().is_none());

    let pending = guest.request_sign_in("portal").await.unwrap();
    assert_eq!(pending.request_id(), &request_id.to_base58());
    assert_eq!(pending.number(), 42);
    assert_eq!(
        guest.finish_sign_in(&pending).await.unwrap(),
        "session-token"
    );
    server.await.unwrap();
    guest.close();
}

#[tokio::test]
async fn guest_recovery_and_enrollment_flows() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let node_id = Id::random();
    let request_id = Id::random();
    let user_key = KeyPair::random();
    let device_key = KeyPair::random();
    let expected_user_id = Id::from(user_key.public_key());
    let expected_device_id = Id::from(device_key.public_key());
    let listener_address = address;
    let server_user_key = user_key.clone();
    let server_device_key = device_key.clone();

    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let (headers, body) = read_request(&mut stream).await;
        assert!(headers.starts_with("POST /api/v1/client/passphrase/reset/code HTTP/1.1"));
        let body: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body["code"], "recovery-code");
        respond(
            &mut stream,
            "200 OK",
            "Content-Type: application/json\r\n",
            br#"{"grant":"reset-grant"}"#,
        )
        .await;

        let (mut stream, _) = listener.accept().await.unwrap();
        let (headers, _) = read_request(&mut stream).await;
        assert!(headers.starts_with("POST /api/v1/client/passphrase/reset HTTP/1.1"));
        respond(&mut stream, "204 No Content", "", b"").await;

        let (mut stream, _) = listener.accept().await.unwrap();
        let (headers, body) = read_request(&mut stream).await;
        assert!(headers.starts_with(&format!(
            "POST /api/v1/client/enrollments/{request_id} HTTP/1.1"
        )));
        let body: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body["userId"], expected_user_id.to_base58());
        assert_eq!(body["deviceId"], expected_device_id.to_base58());
        assert_eq!(body["deviceName"], "Phone");
        assert_eq!(body["app"], "Boson");
        let nonce = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(body["nonce"].as_str().unwrap())
            .unwrap();
        let mut expected_user_message = b"boson:sig:1:enroll-claim".to_vec();
        expected_user_message.extend_from_slice(node_id.as_bytes());
        expected_user_message.extend_from_slice(request_id.as_bytes());
        expected_user_message.extend_from_slice(expected_user_id.as_bytes());
        expected_user_message.extend_from_slice(&nonce);
        assert!(server_user_key
            .public_key()
            .verify(
                &expected_user_message,
                &base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .decode(body["userSig"].as_str().unwrap())
                    .unwrap(),
            )
            .unwrap());
        let mut expected_device_message = b"boson:sig:1:enroll-claim".to_vec();
        expected_device_message.extend_from_slice(node_id.as_bytes());
        expected_device_message.extend_from_slice(request_id.as_bytes());
        expected_device_message.extend_from_slice(expected_device_id.as_bytes());
        expected_device_message.extend_from_slice(&nonce);
        assert!(server_device_key
            .public_key()
            .verify(
                &expected_device_message,
                &base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .decode(body["deviceSig"].as_str().unwrap())
                    .unwrap(),
            )
            .unwrap());
        respond(
            &mut stream,
            "201 Created",
            "Content-Type: application/json\r\n",
            br#"{"number":23,"expiresIn":300}"#,
        )
        .await;

        let (mut stream, _) = listener.accept().await.unwrap();
        let (headers, _) = read_request(&mut stream).await;
        assert!(headers.starts_with(&format!(
            "GET /api/v1/client/enrollments/{request_id}?deviceId={expected_device_id}&wait=50 HTTP/1.1"
        )));
        respond(
            &mut stream,
            "200 OK",
            "Content-Type: application/json\r\n",
            format!(r#"{{"state":"approved","expiresIn":0}}"#).as_bytes(),
        )
        .await;
    });

    let guest =
        GuestClient::new(GuestOptions::new(format!("http://{listener_address}")).unwrap()).unwrap();
    assert_eq!(
        guest
            .redeem_recovery_code(&expected_user_id, "recovery-code")
            .await
            .unwrap(),
        "reset-grant"
    );
    guest
        .reset_passphrase("reset-grant", "new-passphrase")
        .await
        .unwrap();
    let code =
        EnrollmentCode::of(request_id, node_id, format!("http://{listener_address}")).unwrap();
    let pending = guest
        .claim_enrollment(&code, &user_key, &device_key, "Phone", "Boson")
        .await
        .unwrap();
    assert_eq!(pending.number(), 23);
    assert_eq!(pending.device_id(), &expected_device_id);
    guest.finish_enrollment(&pending).await.unwrap();
    server.await.unwrap();
    guest.close();
}
