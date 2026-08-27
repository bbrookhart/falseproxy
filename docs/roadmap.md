# Evidence-gated roadmap

## v0.2 — Protocol fidelity

- Official MCP and A2A Python SDK adapters
- Supported-version matrix and conformance fixtures
- A2A JWS Agent Card verification with required canonicalization
- Structured original-byte preservation

Gate: official SDK integration tests pass for valid, malformed, ambiguous, and version-skewed fixtures.

## v0.3 — Control ablation

- Individual C1–C9 profiles
- Delegation graph persistence and visualization
- Logical cache/revocation convergence experiments
- Policy mutation testing

Gate: each control’s effect and utility cost can be measured independently.

## v0.4 — Real-model pilot

- Provider-neutral target interface
- Credential redaction and cost budgets
- Frozen v1 preregistration
- Pilot repair log

Gate: scripted and model results are mechanically separated and every model run is reproducible or explicitly qualified.

## v0.5 — Main research release

- Preregistered multi-model campaign
- Adaptive follow-up attacks
- Confidence intervals, paired analysis, and replication subset
- Generated paper figures and public evidence archive

Gate: every headline claim is regenerated from evidence and limitations receive independent review.

## Future integrations

Sigstore, SLSA provenance, SPIFFE/SPIRE, OpenTelemetry semantic conventions, RAMPART/PyRIT adapters, and upstream protocol-security fixtures remain optional until they have a concrete, tested research purpose.
