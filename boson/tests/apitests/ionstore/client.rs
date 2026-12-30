use std::time::{SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha256};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};

use boson::ion_store::{IonStore, Options};
use boson::{Id, signature::KeyPair};

async fn read_request(stream: &mut tokio::net::TcpStream) -> (String, Vec<u8>) {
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

async fn respond(stream: &mut tokio::net::TcpStream, status: &str, headers: &str, body: &[u8]) {
    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n{headers}\r\n",
        body.len()
    );
    stream.write_all(response.as_bytes()).await.unwrap();
    stream.write_all(body).await.unwrap();
    stream.flush().await.unwrap();
}

#[tokio::test]
async fn put_and_get_roundtrip() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let service_peer = Id::random();
    let payload = b"hello ion store";
    let content_id = Id::from_bytes(Sha256::digest(payload).into());
    let object_id = Id::random();
    let peer_for_uri = service_peer;

    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let (headers, body) = read_request(&mut stream).await;
        assert!(headers.starts_with("POST /v1/objects HTTP/1.1"));
        assert_eq!(body, payload);
        let response = serde_json::json!({
            "id": object_id.to_base58(),
            "contentId": content_id.to_base58(),
            "name": "greeting.txt",
            "size": payload.len(),
            "contentType": "text/plain",
            "encrypted": false,
            "expireAt": 0,
            "metadata": {},
            "uri": format!("ions://{peer_for_uri}/{object_id}")
        });
        respond(
            &mut stream,
            "201 Created",
            "Content-Type: application/json\r\n",
            response.to_string().as_bytes(),
        )
        .await;

        let (mut stream, _) = listener.accept().await.unwrap();
        let (headers, _) = read_request(&mut stream).await;
        assert!(headers.starts_with(&format!("GET /v1/objects/{object_id} HTTP/1.1")));
        let response_headers = format!(
            "Content-Type: text/plain\r\nIon-Content-Id: {}\r\nIon-Expire-At: 0\r\n",
            content_id.to_base58()
        );
        respond(&mut stream, "200 OK", &response_headers, payload).await;
    });

    let user = KeyPair::random();
    let device = KeyPair::random();
    let options = Options::new(format!("http://{address}"))
        .unwrap()
        .with_service_peer_id(service_peer)
        .with_user_keypair(user)
        .with_device_keypair(device);
    let client = IonStore::new(options).unwrap();

    let object = client
        .put()
        .name("greeting.txt")
        .content_type("text/plain")
        .content(payload.as_slice())
        .send()
        .await
        .unwrap();
    assert_eq!(object.id(), &object_id);
    assert_eq!(object.content_id(), &content_id);
    assert_eq!(object.name(), Some("greeting.txt"));

    let object = client.get(&object_id).to_bytes().await.unwrap().unwrap();
    assert_eq!(object.content(), payload);
    assert_eq!(object.content_id(), &content_id);
    assert_eq!(object.size(), payload.len() as u64);
    server.await.unwrap();
}

#[test]
fn plain_text_size_handles_encryption_framing() {
    let object = boson_ion_store_client::IonObject::new(
        Id::random(),
        Id::random(),
        None,
        24 + 17,
        None,
        true,
        0,
        std::collections::HashMap::from([(
            "Ion-Encryption".to_string(),
            serde_json::Value::String("secretstream/xchacha20poly1305; chunk=32768".to_string()),
        )]),
        None,
    );
    assert_eq!(object.plain_text_size().unwrap(), 0);
    let _ = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
}
