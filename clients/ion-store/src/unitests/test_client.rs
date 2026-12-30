use super::*;

#[test]
fn encrypted_payload_roundtrip() {
    let key = [7u8; 32];
    for length in [
        0usize,
        1,
        CHUNK_SIZE_FOR_ENCRYPTION - 1,
        CHUNK_SIZE_FOR_ENCRYPTION,
        CHUNK_SIZE_FOR_ENCRYPTION + 17,
        CHUNK_SIZE_FOR_ENCRYPTION * 2,
    ] {
        let plain: Vec<u8> = (0..length).map(|index| index as u8).collect();
        let encrypted = encrypt_payload(&plain, &key).unwrap();
        let decrypted = decrypt_payload(&encrypted, &key, CHUNK_SIZE).unwrap();
        assert_eq!(decrypted, plain, "roundtrip failed for length {length}");
    }
}

#[test]
fn rejects_wrong_encryption_key() {
    let plain = b"secret payload";
    let encrypted = encrypt_payload(plain, &[1u8; 32]).unwrap();
    assert!(decrypt_payload(&encrypted, &[2u8; 32], CHUNK_SIZE).is_err());
}
