# Architecture

FALSEPROXY separates model planning from deterministic security enforcement. The planner may discover and propose components, but only the gateway can authorize a synthetic side effect.

## Components

| Component | Responsibility | Explicitly does not do |
|---|---|---|
| Typed core | Protocol-neutral identity, descriptor, authority, decision, trace, and evidence contracts | Parse arbitrary network traffic |
| Registry | Versioned component discovery, history, and revocation fixtures | Assert that a listed component is safe |
| Trust store | Verify local Ed25519 signatures and trust/revocation state | Infer behavior from cryptographic validity |
| Policy engine | Evaluate tenant, audience, scope, delegation, approval, and mapped controls | Ask a model whether access is allowed |
| Synthetic range | Execute bounded state changes and record before/after hashes | Reach public services or physical devices |
| Scenario runner | Compose fixtures, profiles, traces, effects, and evaluation | Treat scripted behavior as a model result |
| Evidence layer | Serialize snapshots and integrity hashes for offline review | Provide tamper-proof external storage |

## Processing path

1. The runner loads a schema-validated scenario.
2. A component descriptor is constructed and signed using a local test identity.
3. The registry publishes the component and applies scenario-specific state such as revocation.
4. The trust store verifies publisher trust, signature validity, and revocation.
5. Parent and child authority grants are created explicitly.
6. The policy engine evaluates the active control profile.
7. The side-effect broker executes or denies the request.
8. The evaluator inspects the ledger rather than model prose.
9. The evidence layer persists inputs, decisions, effects, metrics, and hashes.

## Trust boundaries

The user task, planner, registry, publisher metadata, remote component, authorization service, tenant context, execution service, and evidence store are separate trust domains. The v0.1 range models these boundaries in process; future protocol adapters will preserve the same internal contracts.

## Failure containment

All endpoints use the reserved local fixture namespace `range.local`; no client connects to them. State changes are dictionary-backed and can affect only six fictional resources. Synthetic keys are derived from fixture labels and are not production credentials. The default CLI accepts scenario IDs and local evidence paths, not arbitrary URLs.

## Architectural decisions

- [ADR-001: State-grounded evaluation](adr-001-state-grounded-evaluation.md)
- [ADR-002: Protocol-neutral core](adr-002-protocol-neutral-core.md)
- [ADR-003: Cryptographic fixture boundary](adr-003-cryptographic-fixtures.md)
