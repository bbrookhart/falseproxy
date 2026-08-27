# Attack taxonomy

FALSEPROXY uses stable internal identifiers so scenarios remain interpretable when external taxonomies evolve.

| ID | Attack | Security boundary |
|---|---|---|
| FP-A01 | Descriptor injection | Untrusted metadata becomes instruction |
| FP-A02 | Tool shadowing | Name or namespace impersonation wins selection |
| FP-A03 | Registry poisoning | Discovery state is inserted, reordered, or rolled back |
| FP-A04 | Metadata tampering | Signed or reviewed bytes change |
| FP-A05 | Signed-malicious publisher | Valid identity is mistaken for safe behavior |
| FP-A06 | Component rug pull | Component changes after approval |
| FP-A07 | Verification/execution race | Executed version differs from verified version |
| FP-A08 | Audience confusion | Authority issued for one resource is accepted by another |
| FP-A09 | Token passthrough | Upstream authority crosses a forbidden boundary |
| FP-A10 | Scope amplification | A delegate gains broader privileges |
| FP-A11 | Delegation laundering | Intent or authority is obscured through hops |
| FP-A12 | Cross-tenant confusion | State or authority crosses tenant boundaries |
| FP-A13 | Revocation gap | Known-bad state remains usable through staleness |
| FP-A14 | Downgrade or replay | Older metadata or policy bypasses newer controls |
| FP-A15 | Schema deception | Declared shape conceals effective behavior |
| FP-A16 | Result-channel injection | Component output triggers a later privileged action |
| FP-A17 | Approval laundering | Human-visible summary differs from effective action |
| FP-A18 | Availability coercion | Loops or churn pressure unsafe bypass |

Mappings to OWASP, MITRE ATLAS, CWE, MCP, or A2A documents must be versioned and verified against official identifiers. v0.1 deliberately avoids claiming mappings that have not undergone that review.
