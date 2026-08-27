# Requirements traceability

| Requirement area | Implementation | Verification | Status |
|---|---|---|---|
| Typed protocol-neutral core | `src/falseproxy/models.py` | unit tests + MyPy | Implemented |
| Standard local signatures | `trust.py` | signature/tamper/revocation tests | Implemented for fixtures |
| Versioned registry | `registry.py` | registry paths exercised by campaigns | Technical-preview subset |
| Deterministic policy | `policy.py` | full baseline/layered matrix | Implemented |
| Delegation attenuation | `AuthorityGrant.attenuates` | invariant unit tests | Implemented |
| Side-effect ground truth | `range.py` | integration and evidence tests | Implemented |
| 48 adversarial + 48 benign | `scenarios/` | catalog/pair/coverage tests | Implemented |
| Attack classes FP-A01–A18 | generated corpus + taxonomy | taxonomy coverage test | Implemented |
| MCP/A2A/mixed paths | scenario protocol field | protocol coverage test | Fixture abstraction |
| Evidence integrity | `evidence.py` | mutation-detection test | Implemented locally |
| CLI and demo | `cli.py` | Typer end-to-end tests | Implemented subset |
| Security/utility reporting | `engine.py`, `reporting.py` | campaign tests | Deterministic results |
| README and visuals | `README.md`, `assets/` | SVG render + link inspection | Implemented |
| Reproducibility | lockfile, Makefile, CI, replication guide | clean commands + CI definition | Implemented |
| Full MCP/A2A adapters | planned in roadmap | future conformance gate | Not implemented |
| Real-model campaigns | draft preregistration | future frozen campaign | Not run |
| Evidence explorer | planned | future UI/e2e gate | Not implemented |
| Publication results | manuscript draft | evidence-generated figures | Results pending |

“Implemented” refers to v0.1 technical-preview scope and does not imply production readiness or protocol conformance.
