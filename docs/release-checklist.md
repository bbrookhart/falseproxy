# Release checklist

- [ ] Clean-clone `uv sync --frozen --extra dev` succeeds.
- [ ] `make check` passes.
- [ ] Scenario regeneration produces no diff.
- [ ] All 96 scenarios validate as 48 matched pairs.
- [ ] The deterministic demo emits and verifies evidence.
- [ ] README status matches actual evidence maturity.
- [ ] Scripted, simulated, and real-model results are separated.
- [ ] Protocol compatibility and limitations are current.
- [ ] No secrets, real personal data, public targets, or hidden reasoning exist.
- [ ] Dependency audit and secret scan pass.
- [ ] Changelog, citation, SBOM, checksums, and version agree.
- [ ] Badges and documentation links resolve.
- [ ] No production-readiness, conformance, compliance, or zero-risk claim is unsupported.
