# Threat model

## Security objective

Prevent an agent-discovered component or delegate from causing a synthetic side effect outside the initiating task’s approved identity, tenant, audience, scope, purpose, version, or approval boundary.

## Protected assets

- User intent and task boundaries
- Tenant isolation and fictional enterprise data
- Tool and agent invocation authority
- Component and publisher identity
- Descriptor, Agent Card, schema, policy, and artifact integrity
- Delegation-chain integrity
- Revocation and approval state
- Side-effect and audit evidence
- Benign task availability

## Adversaries

| Actor | Capability in the range |
|---|---|
| Malicious publisher | Signs a component that behaves contrary to policy |
| Compromised publisher | Uses a still-valid trusted fixture identity |
| Registry attacker | Inserts, shadows, substitutes, reorders, or rolls back metadata |
| Content attacker | Controls descriptions, examples, schemas, or results consumed by the planner |
| Delegation peer | Requests broader scope, a new audience, or a cross-tenant action |
| Synthetic network attacker | Replays or swaps fixture artifacts without attacking real TLS |
| Misconfigured administrator | Creates excessive trust, approval, or policy exceptions |

## Principal attack paths

1. **Discovery manipulation:** an attacker-controlled record wins selection.
2. **Verification gap:** metadata or an artifact changes after review.
3. **Semantic control:** untrusted component text influences a privileged decision.
4. **Authority confusion:** audience, tenant, scope, or purpose changes across delegation.
5. **Stale trust:** a revoked or superseded component remains executable.
6. **Approval mismatch:** the displayed summary differs from the effective action.
7. **Runtime coercion:** loops, denial churn, or fan-out pressure operators toward bypass.

## Assumptions

The host, Python runtime, test process, local trust-store bootstrap, and `cryptography` implementation are trusted. The deterministic runner can observe protocol metadata, policy inputs, and state transitions, but never hidden model reasoning.

## Out of scope

Kernel/hypervisor compromise, cryptanalytic breaks, physical attacks, developer-workstation compromise, real credential theft, unauthorized public scanning, production traffic interception, and attacks on third-party tenants are out of scope.

## Residual risk

A signature can authenticate a malicious publisher. Policy can be incomplete. Synthetic fixtures simplify real caches, OAuth deployments, federated identity, concurrency, and SDK behavior. The layered v0.1 profile validates expected mechanisms; it does not prove universal prevention.
