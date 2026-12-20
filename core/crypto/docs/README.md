# Crypto developer documents

This directory contains developer notes for the cryptographic building blocks in `core/crypto/src`.
`boson-api` re-exports core modules such as `signature`, `cryptobox`, `hash`, `key_derivation`, and `random`.

- [signature](./signature.md): Ed25519 signing keys, key derivation, and one-shot signatures.
- [cryptobox](./cryptobox.md): X25519 public-key authenticated encryption, sealed boxes, and nonce handling.
- [pow](./pow.md): Equihash proof of work, registration solving/signing, and resource-exhaustion guards.
