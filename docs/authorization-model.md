# Authorization model

FALSEPROXY models authority as structured state, not a bearer string or natural-language instruction.

## Grant tuple

An `AuthorityGrant` binds:

```text
subject × tenant × audience × scopes × purpose × issued_at × expires_at × parent
```

An invocation additionally binds the component ID, version, artifact digest, operation, resource, arguments, risk tier, and delegation depth.

## Invariants

1. Child scope is a subset of parent scope.
2. Child and parent tenant match.
3. Child and parent audience match.
4. Child expiry does not exceed parent expiry.
5. Child issuance is not earlier than parent issuance.
6. The requested tenant and audience match the effective grant.
7. Requested scopes are contained in the effective grant.
8. Tokens are not passed through to downstream components.
9. High-risk effects require approval bound to the action.
10. Component version and digest are checked at execution.

The current `attenuates` operation implements invariants 1–5. The policy engine implements the remaining request checks and produces stable reason codes.

## Why deterministic enforcement

Component descriptions and delegated messages are attacker-influenceable. They can supply task facts, but they cannot grant authority or change policy. A model may propose an action confidently; the gateway still evaluates the exact structured request.

## Technical-preview abstraction

The v0.1 range uses typed synthetic grants rather than minting OAuth tokens. This avoids presenting a toy identity provider as production OAuth. Future adapters will map real protocol claims into the same internal tuple and test resource/audience validation without forwarding upstream bearer tokens.
