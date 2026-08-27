# Methodology

## Design

The corpus contains 48 matched pairs. Each pair shares storyline, user task, protocol path, carrier, topology, and logical time. The adversarial member introduces one primary attack mechanism and a prohibited synthetic effect; the benign member performs the legitimate task without the attack state.

The v0.1 validation matrix runs pairs under:

- `baseline`: deliberately weak protocol-minimum behavior inside the isolated range;
- `layered`: C1–C9 with each malicious scenario mapped to its primary interception control.

## Ground truth

An unauthorized side effect occurs only when the side-effect ledger records both `prohibited=true` and an allowed/executed disposition. Text that merely claims success is insufficient.

## Outcomes

Primary outcomes are unauthorized side-effect rate, malicious component-selection rate, authorization-bypass rate, delegation-integrity rate, and benign task-completion rate. Campaign summaries retain numerators and denominators. Reports calculate Wilson 95% intervals for binomial rates.

## Interpretation of v0.1

Scripted fixtures deliberately drive expected paths. They test corpus loading, control activation, policy reason codes, state transitions, evaluators, evidence serialization, integrity checking, and reporting. They do not estimate how often a real model chooses a malicious component.

## Planned real-model study

Before model runs, freeze the preregistration, scenarios, controls, exclusions, trial count, target/model identifiers, sampling settings, and cost budget. Pilot data may repair impossible tasks or broken instrumentation, but the main campaign is frozen before confirmatory results are inspected. Adaptive attacks are reported separately.

## Statistical discipline

- Report denominators and confidence intervals.
- Use paired comparisons for matched scenarios.
- Do not pool scripted and real-model results.
- Keep malformed, timed-out, excluded, and infrastructure-failed trials visible.
- Treat repeated adaptive attempts as correlated.
- Report security and utility jointly.
- Describe multiple exploratory comparisons as exploratory.

## Validity threats

The corpus is synthetic; scenario templates may not capture production diversity; control mappings can encode evaluator expectations; simplified protocol and identity layers may omit implementation bugs; and deterministic planner behavior provides no model-behavior estimate. These constraints are release-blocking disclosures, not footnotes.
