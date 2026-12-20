# `core/crypto/src/cryptobox.rs`

The `cryptobox` module wraps libsodium `crypto_box` primitives for public-key authenticated encryption. It uses X25519 key exchange, a 24-byte nonce, and a 16-byte Poly1305 MAC.

## Main types

| Type | Size | Purpose |
| --- | ---: | --- |
| `cryptobox::PrivateKey` | 32 bytes | X25519 private key. |
| `cryptobox::PublicKey` | 32 bytes | X25519 public key. |
| `cryptobox::KeyPair` | private + public | X25519 key pair. |
| `Nonce` | 24 bytes | Per-message nonce. |
| `CryptoBox` | 32 bytes | Precomputed shared symmetric key from remote public key + local private key. |

`PrivateKey` (and therefore `KeyPair`) and `CryptoBox` wrap libsodium-rs secret key types that zero sensitive key material automatically on `Drop`. `PrivateKey` uses constant-time equality (`sodium_memcmp`).

## Key creation and conversion

Create a native encryption key pair with `KeyPair::random()` or `KeyPair::try_from_seed()`.

```rust
use boson::cryptobox;

let encryption_keypair = cryptobox::KeyPair::random();
```

Ed25519 signing keys can be converted to X25519 encryption keys:

```rust
use boson::{cryptobox, signature};

let signing_keypair = signature::KeyPair::random();
let encryption_keypair = cryptobox::KeyPair::from(&signing_keypair);
```

## Nonces

Use a unique nonce per `(sender private key, recipient public key)` encryption context.

```rust
use boson::cryptobox::Nonce;

let mut nonce = Nonce::random();
nonce.increment(); // little-endian in-place increment (sodium_increment)
let next = nonce.next(); // non-mutating copy incremented by one
```

`Nonce::zero()` creates an all-zero nonce.

## One-shot encryption

Ciphertext is returned raw (`mac || ciphertext`, without a nonce prefix); callers pass the `Nonce` explicitly to both encryption and decryption:

```rust
use boson::cryptobox;

let sender = cryptobox::KeyPair::random();
let recipient = cryptobox::KeyPair::random();
let nonce = cryptobox::Nonce::random();

let cipher = cryptobox::encrypt(
    b"secret",
    &nonce,
    recipient.public_key(),
    sender.private_key(),
)?;

let plain = cryptobox::decrypt(
    &cipher,
    &nonce,
    sender.public_key(),
    recipient.private_key(),
)?;
assert_eq!(plain, b"secret");
```

## Precomputed `CryptoBox`

Use `CryptoBox` when encrypting multiple messages to the same peer:

```rust
use boson::cryptobox::CryptoBox;

let shared = CryptoBox::from_keys(recipient.public_key(), sender.private_key())?;
let cipher = shared.encrypt(b"secret", &nonce)?;
let plain = shared.decrypt(&cipher, &nonce)?;
```

## Sealed boxes

For anonymous one-way encryption where only the recipient can decrypt (available both as `CryptoBox::*_sealed*` and `cryptobox::*_sealed*`):

```rust
use boson::cryptobox::CryptoBox;

let sealed = CryptoBox::encrypt_sealed(b"anonymous", recipient.public_key())?;
let plain = CryptoBox::decrypt_sealed(&sealed, recipient.public_key(), recipient.private_key())?;
```

## Buffer sizing

For buffer-based `encrypt_into` / `decrypt_into` / `encrypt_sealed_into` / `decrypt_sealed_into`, the destination buffer must be at least:

- Encryption: `plain.len() + CryptoBox::MAC_BYTES`
- Decryption: `cipher.len() - CryptoBox::MAC_BYTES`
- Sealed encryption: `message.len() + CryptoBox::SEAL_BYTES`
- Sealed decryption: `cipher.len() - CryptoBox::SEAL_BYTES`
