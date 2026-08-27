# Limitations

FALSEPROXY v0.1 is a technical preview with meaningful but narrow claims.

## What is validated

- Scenario pairing and taxonomy coverage
- Standard Ed25519 signature verification and tamper detection for local fixtures
- Explicit trust and revocation state
- Audience, tenant, scope, token-passthrough, delegation, execution-binding, and approval checks
- State-grounded side-effect evaluation
- Evidence serialization, replay, comparison, and local integrity verification
- Deterministic baseline/layered control behavior

## What is not validated

- Real-model component selection or resistance to adaptive prompt injection
- Full MCP or A2A wire-protocol conformance
- A2A JWS Agent Card verification and RFC 8785 canonicalization
- Production OAuth, workload identity, Sigstore, SLSA, or federated PKI integration
- Performance under production traffic, concurrency, or partial failure
- Generalization beyond the included synthetic storylines
- Production-grade protection or regulatory compliance

## Methodological limits

Scripted scenarios encode a required control, so a perfect layered fixture result is expected. It proves the evaluation pipeline reaches the mapped control, not that the mapping is complete or robust to unseen attacks. Scenario generation varies topology, carrier, storyline, and protocol, but the effective runner remains a compact abstraction.

## Security limits

The local trust root and fixture keys are trusted. The project does not model host compromise, cryptographic breaks, malicious test infrastructure, or tampering with both evidence and integrity manifest. The reserved-looking `range.local` endpoint is data only and is never contacted.

## Claim policy

Do not describe v0.1 as production-ready, MCP/A2A-conformant, model-evaluated, or proof that the layered profile eliminates risk. Cite it as a deterministic technical preview for agentic supply-chain and delegation research.
