# ADR-002: Protocol-neutral core

**Status:** Accepted

MCP and A2A adapters normalize into stable internal component, authority, delegation, policy, and evidence contracts. Original protocol version and source representation must remain available for verification.

This enables cross-protocol experiments and avoids coupling evaluator semantics to one SDK. The risk is lossy normalization; conformance tests and original-byte preservation are required before an adapter is declared supported.
