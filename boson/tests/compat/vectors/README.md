# Card compatibility vectors

Store Java-generated Card compatibility vectors here.

A vector should identify:

- the Card input (JSON or CBOR),
- the unsigned CBOR signing payload,
- the expected signature,
- the signer identity/public key.

Vectors should be regenerated from the Java implementation when Card wire serialization changes.
