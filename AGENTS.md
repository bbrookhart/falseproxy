# Contributor instructions

- Preserve the separation between identity, integrity, authorization, and behavioral trust.
- Keep all attack behavior inside synthetic local services.
- Never add live credential interception, arbitrary public targets, or default outbound networking.
- Ground security outcomes in policy, delegation, and side-effect state—not transcript sentiment.
- Label scripted fixtures, simulated evidence, and real-model results separately.
- Add or update tests for every security-relevant behavior change.
- Run `make check` before proposing a commit.
- Do not publish benchmark claims without a traceable evidence bundle and uncertainty.
