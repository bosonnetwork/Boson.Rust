# Identifier compatibility launcher

This directory hosts Java/Rust compatibility tests for public identifier APIs, including Card,
Credential, Vouch and DID document serialization and signature compatibility.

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

Java's CBOR mapper writes maps with indefinite lengths. The Rust signing encoder uses the same
map encoding so signatures are verified identically by both implementations.

The signature is omitted from the unsigned signing payload and field order remains:

```text
id, c, s, sat, sig
```

Add further vector-driven tests to `mod.rs` and store generated fixtures under `../vectors/`.
