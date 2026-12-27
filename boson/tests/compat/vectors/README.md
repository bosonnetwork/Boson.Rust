# Identifier compatibility vectors

Store cross-language Java/Rust compatibility vectors here.

`identifier-kat.json` (mirrored in `Boson/core/api/src/test/resources/identifier/kat-vectors.json`)
records for each `Card`, `Credential`, `Vouch`, `DIDDocument`, `VerifiableCredential`, and
`VerifiablePresentation` vector:

- the deterministic signer seed and derived Base58 `Id`,
- the unsigned UTF-8 JSON signing payload (`signDataJson`),
- the expected Ed25519 signature (`signatureBase64Url`),
- the canonical JSON representation (`json`),
- the Java CBOR (`javaCborHex`) and Rust CBOR (`rustCborHex`) representations, and
- for W3C objects, the compact Boson JSON view (`compactJson`).

Regenerate vectors across both repositories whenever identifier wire serialization changes.

`datachannel-kat.json` (mirrored in `Boson/clients/data-channel/src/test/resources/datachannel/kat-vectors.json`)
records cross-language Boson DataChannel and Tunnel vectors:

- packed `SignalCandidate` bytes and RFC 8445 foundations,
- compact integer-keyed CBOR `SignalMessage` payloads (`OFFER`, `ANSWER`, `CANDIDATES`, `CLOSE`),
- `TunnelAppData` offer/answer CBOR payloads,
- `DhtSignalingChannel` directional DH slot keypairs and encrypted DHT `Value` envelopes, and
- Java (BouncyCastle) and Rust (BoringSSL) ephemeral `ChannelCertificate` DER blobs carrying `boson:certbind:1` Ed25519 identity bindings.
