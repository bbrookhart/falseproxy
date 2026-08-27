# ADR-003: Cryptographic fixture boundary

**Status:** Accepted

Local deterministic fixtures use Ed25519 from the maintained `cryptography` package. Private fixture keys derive from explicit labels and are never production credentials. Cryptographic validity and publisher trust are separate policy inputs.

The deterministic encoding used by v0.1 is an internal fixture format, not A2A JWS/RFC 8785 conformance. A future A2A adapter must use the protocol’s required representation and official compatibility tests.
