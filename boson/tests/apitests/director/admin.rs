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

use std::time::Duration;

use boson::director::{AdminClient, AdminOptions, NewUser, Sort, UserUpdate};
use boson::{Id, signature::KeyPair};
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
fn admin_options_and_tokens() {
    let user_key = KeyPair::random();
    let node_id = Id::random();
    let options = AdminOptions::new("https://director.example")
        .unwrap()
        .with_node_id(node_id)
        .with_user_keypair(user_key.clone())
        .with_insecure(true);
    let client = AdminClient::new(options).unwrap();
    assert_eq!(
        client.get_director_url().as_str(),
        "https://director.example/"
    );
    assert_eq!(client.get_user_id(), &Id::from(user_key.public_key()));
    assert!(!client.is_closed());

    let token =
        AdminClient::issue_access_token(&user_key, &node_id, Duration::from_secs(60)).unwrap();
    assert!(!token.is_empty());
    assert!(AdminClient::issue_access_token(&user_key, &node_id, Duration::ZERO).is_err());
    assert!(
        AdminClient::issue_access_token(&user_key, &node_id, Duration::from_secs(3601)).is_err()
    );

    client.close();
    assert!(client.is_closed());
}

#[tokio::test]
async fn admin_users_plans_and_updates() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let node_id = Id::random();
    let user_key = KeyPair::random();
    let target_id = Id::random();
    let plan_id = 7;

    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let (headers, _) = read_request(&mut stream).await;
        assert!(headers.starts_with("GET /api/v1/admin/id HTTP/1.1"));
        respond(
            &mut stream,
            "200 OK",
            "Content-Type: application/json\r\n",
            format!(r#"{{"id":"{node_id}"}}"#).as_bytes(),
        )
        .await;

        let (mut stream, _) = listener.accept().await.unwrap();
        let (headers, body) = read_request(&mut stream).await;
        assert!(headers.starts_with("POST /api/v1/admin/users HTTP/1.1"));
        assert!(
            headers
                .to_ascii_lowercase()
                .contains("authorization: bearer ")
        );
        let body: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body["userId"], target_id.to_base58());
        assert_eq!(body["passphrase"], "secret");
        assert_eq!(body["userName"], "Bob");
        respond(&mut stream, "201 Created", "", b"").await;

        let (mut stream, _) = listener.accept().await.unwrap();
        let (headers, _) = read_request(&mut stream).await;
        assert!(
            headers
                .starts_with("GET /api/v1/admin/users?page=1&pageSize=1&orderBy=name.asc HTTP/1.1")
        );
        let profile = serde_json::json!({
            "id": target_id.to_base58(),
            "admin": false,
            "name": "Bob",
            "createdAt": 1,
            "updatedAt": 2,
            "profileRevision": 1,
            "planName": "Free",
            "passphraseProtected": true
        });
        let page = serde_json::json!({
            "page": 1,
            "pageSize": 1,
            "totalItems": 1,
            "items": [profile]
        });
        respond(
            &mut stream,
            "200 OK",
            "Content-Type: application/json\r\n",
            page.to_string().as_bytes(),
        )
        .await;

        let (mut stream, _) = listener.accept().await.unwrap();
        let (headers, body) = read_request(&mut stream).await;
        assert!(headers.starts_with(&format!("GET /api/v1/admin/users/{target_id} HTTP/1.1")));
        let _ = body;
        let profile = serde_json::json!({
            "id": target_id.to_base58(),
            "admin": false,
            "name": "Bob",
            "createdAt": 1,
            "updatedAt": 2,
            "profileRevision": 1,
            "planName": "Free",
            "passphraseProtected": true
        });
        respond(
            &mut stream,
            "200 OK",
            "Content-Type: application/json\r\n",
            profile.to_string().as_bytes(),
        )
        .await;

        let (mut stream, _) = listener.accept().await.unwrap();
        let (headers, body) = read_request(&mut stream).await;
        assert!(headers.starts_with(&format!("PUT /api/v1/admin/users/{target_id} HTTP/1.1")));
        let body: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body["userName"], "Robert");
        assert_eq!(body["bio"], Value::Null);
        respond(&mut stream, "204 No Content", "", b"").await;

        let (mut stream, _) = listener.accept().await.unwrap();
        let (headers, _) = read_request(&mut stream).await;
        assert!(headers.starts_with("GET /api/v1/admin/plans/Team HTTP/1.1"));
        let plan = serde_json::json!({
            "id": plan_id,
            "name": "Team",
            "price": 12.5,
            "currency": "USD",
            "cycle": "monthly",
            "annuallyDiscount": 10.0,
            "active": true
        });
        respond(
            &mut stream,
            "200 OK",
            "Content-Type: application/json\r\n",
            plan.to_string().as_bytes(),
        )
        .await;

        let (mut stream, _) = listener.accept().await.unwrap();
        let (headers, _) = read_request(&mut stream).await;
        assert!(headers.starts_with("GET /api/v1/admin/plans HTTP/1.1"));
        let plan = serde_json::json!([{
            "id": plan_id,
            "name": "Team",
            "price": 12.5,
            "currency": "USD",
            "cycle": "monthly",
            "annuallyDiscount": 10.0,
            "active": true
        }]);
        respond(
            &mut stream,
            "200 OK",
            "Content-Type: application/json\r\n",
            plan.to_string().as_bytes(),
        )
        .await;
    });

    let options = AdminOptions::new(format!("http://{address}"))
        .unwrap()
        .with_user_keypair(user_key)
        .with_insecure(true);
    let client = AdminClient::new(options).unwrap();
    assert_eq!(client.get_node_id().await.unwrap(), node_id);
    client
        .add_user(&NewUser::new(target_id, "secret").name("Bob"))
        .await
        .unwrap();
    let page = client
        .list_users_page(1, 1, &[Sort::asc("name")])
        .await
        .unwrap();
    assert_eq!(page.total_items(), 1);
    assert_eq!(page.items()[0].id(), target_id);
    assert_eq!(page.items()[0].name().map(String::as_str), Some("Bob"));
    assert_eq!(
        client.get_user(&target_id).await.unwrap().unwrap().id(),
        target_id
    );
    client
        .update_user(&target_id, &UserUpdate::new().name("Robert").clear_bio())
        .await
        .unwrap();
    assert_eq!(
        client.get_plan("Team").await.unwrap().unwrap().id(),
        plan_id
    );
    assert_eq!(client.list_plans().await.unwrap().len(), 1);
    server.await.unwrap();
    client.close();
}
