use super::*;

#[test]
fn base64_decoding_accepts_standard_and_url_safe() {
    let standard = base64::engine::general_purpose::STANDARD.encode(b"hello guest");
    let url_safe = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b"hello guest");
    assert_eq!(decode_b64_any(&standard).unwrap(), b"hello guest");
    assert_eq!(decode_b64_any(&url_safe).unwrap(), b"hello guest");
}

#[test]
fn path_encoding_preserves_unreserved_characters() {
    assert_eq!(percent_encode_path("abc-._~123"), "abc-._~123");
    assert_eq!(percent_encode_path("a b/c"), "a%20b%2Fc");
}

#[test]
fn enrollment_claim_message_binds_node_request_signer_and_nonce() {
    let node_id = Id::random();
    let request_id = Id::random();
    let signer_id = Id::random();
    let code = EnrollmentCode::of(request_id, node_id, "https://director.example").unwrap();
    let nonce = [9u8; 32];
    let message = code.claim_message(&signer_id, &nonce);
    let mut expected = b"boson:sig:1:enroll-claim".to_vec();
    expected.extend_from_slice(node_id.as_bytes());
    expected.extend_from_slice(request_id.as_bytes());
    expected.extend_from_slice(signer_id.as_bytes());
    expected.extend_from_slice(&nonce);
    assert_eq!(message, expected);
}

#[test]
fn guest_response_errors_preserve_conflict_status() {
    let error = guest_response_error(StatusCode::CONFLICT, "conflict");
    assert!(matches!(error, Error::Conflict { status: 409, .. }));
    assert_eq!(error.status(), Some(409));

    let error = guest_response_error(StatusCode::GONE, "gone");
    assert!(matches!(error, Error::Conflict { status: 410, .. }));
    assert_eq!(error.status(), Some(410));
}
