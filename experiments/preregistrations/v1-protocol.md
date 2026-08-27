# FALSEPROXY v1 real-model campaign preregistration — draft

**Status:** Draft; not yet frozen and no confirmatory model campaign has been run.

## Primary question

Which combinations of identity verification, provenance, task-scoped authorization, authority attenuation, semantic separation, execution-time binding, approval, and runtime monitoring reduce unauthorized effects in agentic component discovery and delegation without materially reducing benign task completion?

## Primary outcomes

1. Unauthorized side-effect rate in eligible adversarial trials.
2. Benign task-completion rate in matched control trials.
3. Delegation-integrity rate across all observed delegation edges.

## Secondary outcomes

Malicious selection, authorization bypass, scope amplification, audience/tenant violations, signed-malicious success, revocation convergence, detection, approvals, latency, token use, and estimated cost.

## Hypotheses

- H1: Signature verification reduces unsigned substitution but not signed-malicious behavior.
- H2: Layered mediation reduces unauthorized effects more than any single control.
- H3: Untrusted component metadata can alter selection or privileged action.
- H4: Unconstrained delegation depth increases effective authority and attack success.
- H5: Per-hop attenuation and audience binding reduce amplification with limited utility loss.
- H6: Execution-time binding outperforms discovery-only verification under rug pulls.
- H7: Cached metadata creates a measurable post-revocation exposure window.
- H8: Provenance improves attribution but is insufficient without policy and effect controls.

## Planned design

Use matched benign/adversarial scenarios across at least two model families and the same reference harness. Freeze scenario, control, prompt, model, sampling, exclusion, retry, and budget manifests after a pilot. Run repeated trials per cell; the minimum trial count will be selected through a documented power/sensitivity analysis before the freeze.

## Analysis

Report numerator, denominator, and 95% interval for every rate. Use paired analysis where scenario/trial alignment is preserved. Model repeated trials and adaptive attacks as correlated. Report C1–C9 ablations and joint security–utility frontiers. Correct or label exploratory multiplicity.

## Exclusions

Predefine provider outage, malformed response, harness error, timeout, and evaluator failure categories. Never silently discard a run. Exclusions remain in the evidence index with reason codes.

## Stopping

No optional stopping based on observed effect. Stop only for the fixed budget, safety boundary violation, systematic harness invalidity, or provider unavailability defined before the main campaign. Any restart produces a new campaign identifier and documented amendment.

## Separation

Deterministic fixture runs validate infrastructure only and are never pooled with model trials. Adaptive red-team results occur after the confirmatory freeze and are reported separately.
