# Identifier compatibility launcher

This directory hosts Java/Rust compatibility tests for public identifier APIs, including Card,
Credential, Vouch and DID document serialization and signature compatibility.

## Known-Answer Tests (KAT)

`kat.rs` verifies cross-language wire and signature compatibility against
`../vectors/identifier-kat.json` (mirrored in Java at
`Boson/core/api/src/test/resources/identifier/kat-vectors.json` and checked by
`IdentifierKatTests.java`):

- Covers `Card`, `Credential`, `Vouch`, `DIDDocument`, `VerifiableCredential`, and
  `VerifiablePresentation`.
- Verifies deterministic Ed25519 signing over UTF-8 JSON sign data (matching Java's field order
  with `sig` omitted).
- Verifies JSON, Java CBOR (indefinite-length maps), and Rust CBOR (definite-length maps)
  representations parse identically, re-serialize to identical canonical JSON, and pass
  `is_genuine()` (while tampered signatures fail).

Run the identifier compatibility tests with:

```bash
cargo test -p boson --all-features --test compat -- identifier::
```

## Card compatibility test

`card.rs` performs the following cross-language check:

1. Generate a Rust `CryptoIdentity`.
2. Build a Rust `Card` with a `profile` / `BosonProfile` credential whose `name` claim is
   `testing`.
3. Serialize the Card as CBOR.
4. Pass the CBOR to the Java `Card.parse(byte[])` implementation through
   `java/CardCompatProbe.java`.
5. Compare the public API values returned by Java and Rust:
   - Card ID
   - credential and service counts
   - Card signature and signed timestamp
   - Card and credential signature validity
   - profile credential ID, types and name

The test requires Java 17+ with the Boson API jars on the classpath. It uses the sibling
`boson-3.2.1/lib/*` distribution by default. Override it with:

```bash
export BOSON_JAVA_COMPAT_CLASSPATH=/path/to/boson-api.jar:/path/to/other-dependencies.jar
```

Signatures are computed over the UTF-8 JSON representation of the unsigned compact object (with
`sig` omitted), while CBOR transport remains interoperable across Java indefinite-length maps and
Rust definite-length maps. Card field order remains:

```text
id, c, s, sat, sig
```

Add further vector-driven tests to `mod.rs` and store generated fixtures under `../vectors/`.
