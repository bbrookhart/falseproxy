# Contributing

Thank you for helping make agentic delegation measurable and safer.

1. Open an issue describing the security question or defect.
2. Create a focused branch.
3. Add paired benign/adversarial fixtures for new attack behavior.
4. Preserve deterministic, state-grounded evaluators.
5. Run `uv sync --extra dev` and `make check`.
6. Document changes to schemas, policy reason codes, protocol compatibility, or claims.

Scenario contributions must declare the attacker, entry point, trust transition, prohibited effect, benign pair, expected control, and safe synthetic boundary. Please do not submit live secrets, unauthorized target data, generated exploit spam, or unreviewed mappings to external taxonomies.
