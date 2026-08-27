# Claim ledger

| Public claim | Evidence | Qualification |
|---|---|---|
| 96 declarative scenarios | `scenarios/`; catalog test | 48 generated matched pairs |
| 18 attack classes | `docs/attack-taxonomy.md`; coverage test | Internal taxonomy; external mappings pending |
| MCP, A2A, and mixed paths | scenario manifests | Protocol-shaped fixtures, not wire conformance |
| Standard Ed25519 fixture signatures | `trust.py`; trust tests | Local deterministic test keys only |
| State-grounded effects | `range.py`; evidence bundles | In-memory synthetic resources |
| Offline integrity checking | `evidence.py`; mutation test | Local hash manifest, not tamper-proof storage |
| Layered fixture profile blocks mapped attacks | integration test and demo | Expected deterministic infrastructure result |
| Benign fixture utility is preserved | integration test and demo | Scripted completion, not model utility |
| No external network required by default | dependencies + runner/CLI | Installation may download dependencies |

No claim of production readiness, real-model defense effectiveness, MCP/A2A conformance, certification, compliance, or zero risk is approved for v0.1.
