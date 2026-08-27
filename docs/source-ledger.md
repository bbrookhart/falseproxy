# Source ledger

Primary references checked during the v0.1 design on 2026-08-27. Re-check versions before implementing protocol adapters.

| Area | Primary source | Design use |
|---|---|---|
| MCP | <https://modelcontextprotocol.io/specification/> | Protocol boundary and version discipline |
| MCP security | <https://modelcontextprotocol.io/docs/2026-07-28/tutorials/security/security_best_practices> | Resource/audience validation and token-passthrough boundary |
| MCP authorization | <https://modelcontextprotocol.io/docs/2026-07-28/tutorials/security/authorization> | Authorization concepts |
| MCP Python SDK | <https://github.com/modelcontextprotocol/python-sdk> | Planned official adapter |
| A2A | <https://a2a-protocol.org/latest/specification/> | Agent Cards, delegation, and signed metadata concepts |
| A2A discovery | <https://a2a-protocol.org/latest/topics/agent-discovery/> | Registry and discovery model |
| A2A Python SDK | <https://github.com/a2aproject/a2a-python> | Planned official adapter |
| OWASP agentic security | <https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/> | Threat-model cross-check |
| NIST AI RMF | <https://www.nist.gov/itl/ai-risk-management-framework> | Risk and measurement framing |
| NIST agent hijacking | <https://www.nist.gov/news-events/news/2025/01/technical-blog-strengthening-ai-agent-hijacking-evaluations> | Paired utility/security evaluation motivation |
| SLSA | <https://slsa.dev/spec/> | Planned release-provenance discipline |
| Sigstore | <https://docs.sigstore.dev/cosign/> | Planned artifact verification adapter |
| SPIFFE | <https://spiffe.io/docs/latest/spiffe-specs/> | Planned workload-identity adapter |

Inclusion in this ledger does not imply conformance, certification, or implementation. Exact v0.1 claims are in [protocol compatibility](protocol-compatibility.md) and [limitations](limitations.md).
