# Protocol compatibility

## Current status

FALSEPROXY v0.1 uses **protocol-shaped deterministic fixtures**, not complete wire-level implementations.

| Surface | v0.1 status | Claim |
|---|---|---|
| MCP discovery/invocation concepts | Modeled in protocol-neutral descriptors and requests | Research fixture, not MCP conformance |
| MCP resource/audience boundary | Modeled by explicit audience checks and token-passthrough denial | Control invariant, not an OAuth server |
| A2A Agent Card concepts | Modeled in A2A-tagged agent descriptors | Research fixture, not full Agent Card parsing |
| A2A signed cards | Planned | Local Ed25519 descriptors are not JWS Agent Cards |
| MCP/A2A official SDK adapters | Planned | No interoperability claim in v0.1 |
| Mixed delegation | Modeled as typed multi-hop scenario topology | Deterministic graph abstraction |

## Version discipline

The source ledger records the primary documents checked during design. Future adapters must record exact protocol and SDK versions in every evidence manifest, reject unsupported versions, preserve original bytes, and test ambiguous, malformed, oversized, duplicate, and version-skewed inputs.

## Compatibility gate for v0.2

An adapter is not “supported” until clean integration tests demonstrate:

- official SDK object parsing and serialization;
- preservation of original protocol metadata;
- explicit version negotiation or rejection;
- stable normalization into the internal model;
- audience/resource and token-passthrough security tests; and
- evidence replay from captured synthetic protocol events.
