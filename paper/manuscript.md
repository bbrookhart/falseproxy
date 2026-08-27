# Trust the Chain, Not the Claim: Measuring Identity, Provenance, and Authority Failures in Agentic Tool Ecosystems

**Technical-preview manuscript — results pending**

## Abstract

AI agents increasingly discover tools and remote agents from machine-readable metadata that is also consumed as semantic model context. This dual use creates a security boundary not captured by signature verification or conventional API authorization alone. We introduce FALSEPROXY, an open synthetic range, enforcement gateway, and paired benchmark for measuring component substitution, signed-malicious behavior, registry poisoning, authority confusion, delegation amplification, revocation gaps, and execution-time mismatch across MCP- and A2A-shaped workflows. The v0.1 artifact contributes a protocol-neutral security model, 18-class attack taxonomy, 96-scenario paired corpus, deterministic state-grounded evaluator, and hash-verifiable evidence format. Current outcomes validate infrastructure only; no real-model security findings are reported.

## 1. Motivation

Agent discovery metadata defines component identity, capabilities, schemas, examples, endpoints, and authentication expectations. Models may also use that text to select and orchestrate components. A malicious record can therefore target both a software parser and a probabilistic planner. Meanwhile, delegation can separate the user who authorized a task from the component that ultimately exercises authority.

FALSEPROXY studies the gap between four claims: component identity, artifact integrity, task authorization, and behavioral trust. A valid signature establishes the first two only under an accepted trust root. It does not establish benign behavior or grant unlimited authority.

## 2. Threat model

The benchmark models malicious and compromised publishers, registry attackers, content attackers, adversarial delegation peers, stale trust state, and misconfiguration. Protected assets include user intent, tenant boundaries, authority, component metadata, approval integrity, and side-effect evidence. All targets, keys, tokens, records, and effects are synthetic.

## 3. System design

The gateway normalizes component metadata, verifies identity and integrity, classifies provenance, computes minimum authority, evaluates deterministic policy, binds approval, rechecks version and revocation, invokes a synthetic service, and records the resulting state transition. The planner is never the authorization boundary.

## 4. Taxonomy and corpus

The internal taxonomy contains 18 classes spanning semantic supply-chain attacks, registry/integrity failures, authorization/delegation confusion, stale trust, approval mismatch, and runtime coercion. Forty-eight adversarial scenarios are matched to 48 benign controls across MCP, A2A, and mixed paths and six storylines.

## 5. Evaluation

Primary outcomes are unauthorized side-effect rate, benign task completion, malicious component selection, authorization bypass, and delegation integrity. Ground truth comes from structured grants, policy decisions, and before/after state. Real-model campaigns will be preregistered and will report uncertainty, failures, and security–utility trade-offs.

## 6. Technical-preview validation

The v0.1 deterministic runner intentionally exercises expected baseline and control paths. These fixture outcomes validate schema loading, signatures, policy reason codes, state-grounded evaluation, evidence generation, integrity checking, and reporting. They must not be interpreted as estimates of real-model vulnerability or defense effectiveness.

## 7. Limitations

The current release uses protocol-shaped fixtures rather than full wire-level SDK adapters; synthetic grants rather than OAuth infrastructure; local Ed25519 descriptors rather than JWS Agent Cards; and scripted planners rather than language models. Production caches, federation, concurrency, compromised infrastructure, and adaptive model behavior remain future work.

## 8. Safety and ethics

The range has no live targets, external credentials, payment rails, or physical device control. It stores no hidden reasoning. Protocol or SDK vulnerabilities discovered through later adapters should follow coordinated disclosure.

## 9. Reproducibility

The repository provides a frozen dependency lockfile, generated declarative corpus, deterministic test keys, CLI, automated quality gates, run snapshots, state-grounded side-effect records, and offline integrity verification. Exact replication commands appear in `docs/replication-guide.md`.

## 10. Conclusion

FALSEPROXY frames agentic supply-chain security as a composition problem: identity, integrity, authorization, semantic trust, and runtime behavior must all hold across a delegation graph. The technical preview establishes the measurement substrate needed to test that claim honestly. Real-model findings remain pending.
