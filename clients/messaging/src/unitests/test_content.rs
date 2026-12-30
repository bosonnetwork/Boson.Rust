use boson_api::cbor::{self, Value};
use std::collections::HashMap;

use super::{ContentFormat, PhotonContent};
use crate::MessageContentHandler;

fn headers() -> HashMap<String, Value> {
    HashMap::from([("X-Test".to_string(), Value::Text("value".to_string()))])
}

fn content(headers: HashMap<String, Value>, format: ContentFormat, body: Value) -> PhotonContent {
    PhotonContent {
        headers,
        format,
        body,
    }
}

#[test]
fn content_type_and_disposition_use_headers() {
    let plain = content(
        HashMap::new(),
        ContentFormat::Text,
        Value::Text("hello".into()),
    );
    assert_eq!(MessageContentHandler::content_type(&plain), "text/plain");
    assert!(MessageContentHandler::content_disposition(&plain).is_none());

    let headers = HashMap::from([
        (
            "Content-Type".to_string(),
            Value::Text("application/json".to_string()),
        ),
        (
            "Content-Disposition".to_string(),
            Value::Text("attachment; filename=\"report.json\"".to_string()),
        ),
    ]);
    let attached = content(headers, ContentFormat::Text, Value::Text("{}".into()));

    assert_eq!(
        MessageContentHandler::content_type(&attached),
        "application/json"
    );
    let disposition = MessageContentHandler::content_disposition(&attached).unwrap();
    assert!(disposition.is_attachment());
    assert_eq!(disposition.filename(), Some("report.json"));
}

#[test]
fn headers_and_body_are_available_through_trait() {
    let text = content(headers(), ContentFormat::Text, Value::Text("hello".into()));

    let strings: HashMap<String, String> = MessageContentHandler::headers(&text);
    assert_eq!(strings.get("X-Test").map(String::as_str), Some("value"));

    let body: String = MessageContentHandler::body(&text).unwrap();
    assert_eq!(body, "hello");

    let binary = content(
        headers(),
        ContentFormat::Binary,
        Value::Bytes(vec![0, 1, 2]),
    );
    let body: Value = MessageContentHandler::body(&binary).unwrap();
    assert_eq!(body, Value::Bytes(vec![0, 1, 2]));

    let object_body = cbor::to_value(&HashMap::from([("key".to_string(), 7)])).unwrap();
    let object = content(HashMap::new(), ContentFormat::Object, object_body);
    let body: HashMap<String, i32> = MessageContentHandler::body(&object).unwrap();
    assert_eq!(body.get("key"), Some(&7));
}

#[test]
fn as_text_and_as_binary_convert_each_format() {
    let text = content(
        HashMap::new(),
        ContentFormat::Text,
        Value::Text("hello".into()),
    );
    assert_eq!(MessageContentHandler::as_text(&text).unwrap(), "hello");
    assert_eq!(MessageContentHandler::as_binary(&text).unwrap(), b"hello");

    let binary = content(
        HashMap::new(),
        ContentFormat::Binary,
        Value::Bytes(vec![0, 1, 2, 0xff]),
    );
    assert_eq!(
        MessageContentHandler::as_binary(&binary).unwrap(),
        vec![0, 1, 2, 0xff]
    );
    assert_eq!(
        MessageContentHandler::as_text(&binary).unwrap(),
        "\0\u{1}\u{2}\u{fffd}"
    );

    let object = content(
        HashMap::new(),
        ContentFormat::Object,
        cbor::to_value(&vec![1, 2, 3]).unwrap(),
    );
    assert_eq!(MessageContentHandler::as_text(&object).unwrap(), "[1,2,3]");
    assert!(
        !MessageContentHandler::as_binary(&object)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn object_accessors_require_object_content() {
    let object = content(
        HashMap::new(),
        ContentFormat::Object,
        cbor::to_value(&vec![1, 2, 3]).unwrap(),
    );
    assert_eq!(
        MessageContentHandler::as_list::<i32>(&object).unwrap(),
        vec![1, 2, 3]
    );
    assert_eq!(
        MessageContentHandler::as_object::<Vec<i32>>(&object).unwrap(),
        vec![1, 2, 3]
    );

    let text = content(
        HashMap::new(),
        ContentFormat::Text,
        Value::Text("value".into()),
    );
    assert!(MessageContentHandler::as_object::<String>(&text).is_err());
    assert!(MessageContentHandler::as_list::<i32>(&text).is_err());
    assert!(MessageContentHandler::as_map::<String, i32>(&text).is_err());
}

#[test]
fn object_map_and_trait_object_accessors() {
    let map_body = cbor::to_value(&HashMap::from([("key".to_string(), 7)])).unwrap();
    let object = content(HashMap::new(), ContentFormat::Object, map_body);

    assert_eq!(
        MessageContentHandler::as_map::<String, i32>(&object).unwrap(),
        HashMap::from([("key".to_string(), 7)])
    );

    let boxed: Box<dyn MessageContentHandler> = Box::new(object);
    assert_eq!(MessageContentHandler::content_type(&*boxed), "text/plain");
    assert!(MessageContentHandler::content_disposition(&*boxed).is_none());
}

#[test]
fn non_json_headers_are_preserved_in_the_trait_view() {
    let headers = HashMap::from([("X-Bytes".to_string(), Value::Bytes(vec![1, 2]))]);
    let content = content(headers, ContentFormat::Binary, Value::Bytes(vec![3]));

    let converted = MessageContentHandler::headers::<serde_json::Value>(&content);
    assert!(converted.contains_key("X-Bytes"));
}
