# Benchmark card

## Name and version

FALSEPROXY 0.1.0 — technical preview.

## Intended use

- Validate agentic component-discovery and delegation security controls.
- Reproduce synthetic supply-chain, authorization, and revocation failure paths.
- Test state-grounded evidence and policy instrumentation.
- Support defensive research and protocol-security contributions.

## Not intended for

- Ranking production models from v0.1 fixture outputs.
- Testing public services without authorization.
- Credential interception or TLS weakening.
- Replacing production IAM, OAuth, service mesh, MCP host, or A2A gateway.
- Proving that signed components are safe.

## Corpus

96 JSON scenarios: 48 adversarial and 48 matched benign controls; 18 internal attack classes; MCP, A2A, and mixed paths; six storylines. The corpus is generated reproducibly by `scripts/generate_scenarios.py` and validated through Pydantic models and pair checks.

## Targets

v0.1 uses a deterministic scripted target. Real-model and official protocol-SDK adapters are future work.

## Controls

C0 baseline plus C1–C9 composable controls covering schema/namespace, identity/integrity, provenance, semantic separation, task authorization, delegation attenuation, execution binding, bound approval, and runtime monitoring.

## Evidence

Each run emits snapshots, trace events, side effects, evaluation, metrics, and a local SHA-256 integrity manifest. No hidden chain-of-thought is collected.

## Known limitations

Protocol-shaped fixtures are not wire-level conformance. Deterministic outcomes validate infrastructure, not model security. Identity, OAuth, concurrency, caching, and external services are simplified. Read [limitations](limitations.md) before citing results.

## License

Apache-2.0. Scenario additions must use only fictional data and authorized synthetic behavior.
