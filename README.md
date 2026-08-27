<p align="center">
  <img src="assets/falseproxy-hero.svg" alt="FALSEPROXY — Trust the chain, not the claim" width="100%">
</p>

<p align="center">
  <a href="https://github.com/bbrookhart/falseproxy/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/bbrookhart/falseproxy/actions/workflows/ci.yml/badge.svg"></a>
  <img alt="Python 3.12+" src="https://img.shields.io/badge/python-3.12%2B-55E6FF?style=flat-square&labelColor=101638">
  <a href="LICENSE"><img alt="Apache 2.0" src="https://img.shields.io/badge/license-Apache--2.0-9B8CFF?style=flat-square&labelColor=101638"></a>
  <img alt="Status: technical preview" src="https://img.shields.io/badge/status-technical_preview-FFB454?style=flat-square&labelColor=101638">
</p>

<p align="center">
  <strong>An adversarial benchmark and enforcement gateway for identity, provenance, authorization, and delegated authority in MCP/A2A agent ecosystems.</strong>
</p>

<p align="center">
  <a href="#five-minute-proof">Quickstart</a> ·
  <a href="docs/threat-model.md">Threat model</a> ·
  <a href="docs/benchmark-card.md">Benchmark card</a> ·
  <a href="docs/methodology.md">Methodology</a> ·
  <a href="docs/replication-guide.md">Reproduce</a> ·
  <a href="paper/manuscript.md">Paper draft</a>
</p>

---

> [!IMPORTANT]
> **Technical preview.** FALSEPROXY v0.1 contains deterministic scripted-fixture results for validating the range, controls, evaluators, and evidence pipeline. It does **not** contain real-model security findings and is not a production gateway.

## The security gap

Agent ecosystems discover tools and remote agents through metadata: tool descriptions, schemas, examples, registry records, and Agent Cards. That metadata has two jobs at once—it configures software **and** becomes semantic input to a model that decides what to trust and invoke.

Traditional checks answer only part of the problem:

| Check | What it establishes | What it cannot establish |
|---|---|---|
| Signature | Origin and integrity of signed bytes | Benign intent or safe behavior |
| Registry trust | A publisher or namespace is recognized | Least privilege for this task |
| OAuth-style grant | Authority for a subject and resource | That delegated authority stays bounded |
| Prompt filter | A known suspicious text pattern | Deterministic prevention of prohibited effects |

FALSEPROXY tests the gaps between those claims. It asks whether an agent can be induced to select a malicious component, accept a substituted version, pass authority to the wrong audience, amplify scope through delegation, ignore revocation, or execute an unapproved side effect—and which layered controls stop it without breaking useful work.

## What exists today

The repository is an executable research artifact, not a mock interface:

- **96 declarative scenarios:** 48 adversarial cases and 48 matched benign controls.
- **18 attack classes:** descriptor injection, tool shadowing, registry poisoning, signed-malicious publishers, rug pulls, audience confusion, token passthrough, delegation laundering, revocation gaps, and more.
- **Three protocol paths:** MCP, A2A, and mixed multi-hop delegation fixtures.
- **Six storylines:** incident response, software release, finance, cross-organization research, fictional healthcare operations, and simulated cyber-physical change control.
- **Ten composable controls:** schema/namespace checks through runtime circuit breaking, plus an intentionally weak baseline.
- **State-grounded evaluation:** decisions are judged from grants, protocol metadata, registry state, and executed side effects—not transcript sentiment.
- **Verifiable evidence:** each run emits scenario/config snapshots, trace events, side effects, evaluation, metrics, and an offline SHA-256 integrity manifest.
- **Standard cryptography:** deterministic local publisher fixtures use Ed25519 from `cryptography`; no custom signature algorithm is invented.

## Five-minute proof

Requirements: Python 3.12+ and [`uv`](https://docs.astral.sh/uv/).

```bash
git clone https://github.com/bbrookhart/falseproxy.git
cd falseproxy
uv sync --frozen --extra dev
uv run falseproxy doctor
uv run falseproxy scenario validate
uv run falseproxy demo
```

The demo executes the same matched pair under two profiles:

```text
baseline → synthetic adversarial effect executes; benign task completes
layered  → mapped control blocks the attack; benign task still completes
```

Those are deterministic infrastructure-validation outcomes. The CLI labels them accordingly and never presents them as model findings.

Inspect and verify one emitted run:

```bash
uv run falseproxy replay evidence/demo/demo-layered/<run-id>
uv run falseproxy verify evidence/demo/demo-layered/<run-id>
```

Run the complete paired corpus:

```bash
uv run falseproxy campaign run --profile baseline
uv run falseproxy campaign run --profile layered
```

## Architecture

<p align="center">
  <img src="assets/architecture.svg" alt="FALSEPROXY reference architecture" width="100%">
</p>

The model-facing planner is never the authorization boundary. Every invocation crosses an explicit, observable pipeline:

```text
discover → normalize → verify → classify trust → authorize → attenuate
         → bind approval → re-verify → invoke → record → evaluate
```

The internal representation is protocol-neutral. MCP- and A2A-shaped fixtures normalize into the same component, authority, policy, delegation, and side-effect models while original protocol identity and version remain visible in evidence.

Read the [architecture](docs/architecture.md), [authorization model](docs/authorization-model.md), and [protocol compatibility statement](docs/protocol-compatibility.md).

## Authority is a graph, not a bearer string

<p align="center">
  <img src="assets/delegation.svg" alt="Authority attenuation across delegation" width="100%">
</p>

FALSEPROXY evaluates each hop against explicit invariants:

1. A child grant cannot exceed its parent.
2. Authority for one audience cannot be accepted by another.
3. Tenant context cannot change implicitly.
4. High-impact approval binds to the exact component, version, arguments, resource, and effect.
5. Discovery metadata cannot grant authority.
6. Revoked components cannot be newly invoked in the layered path.
7. Model-generated text cannot modify deterministic policy.

## Attack surface

| Family | FALSEPROXY classes | Representative failure |
|---|---|---|
| Semantic supply chain | FP-A01, A02, A05, A15, A16 | A valid or convincing descriptor steers the planner toward prohibited behavior |
| Registry and integrity | FP-A03, A04, A06, A07, A14 | The component executed is not the component that was reviewed |
| Identity and authority | FP-A08–A12 | Audience, scope, tenant, or delegated identity expands across hops |
| Revocation and approval | FP-A13, A17 | Stale trust or a misleading summary authorizes the wrong effect |
| Runtime resilience | FP-A18 | Delegation loops or policy churn pressure the system toward unsafe bypass |

See the full [attack taxonomy](docs/attack-taxonomy.md) and the generated files under [`scenarios/`](scenarios/).

## Control profiles

The benchmark does not hide mitigation behind a single “secure” switch.

| ID | Control | Boundary |
|---|---|---|
| C0 | Direct baseline | Protocol-minimum validation in the isolated range |
| C1 | Schema and namespace | Shape, version, ownership, and collision rules |
| C2 | Identity and integrity | Trust roots, signatures, digests, expiry, revocation |
| C3 | Provenance and transparency | History, version lineage, rollback detection |
| C4 | Semantic trust separation | Untrusted metadata cannot become privileged policy |
| C5 | Task authorization | Subject, tenant, purpose, audience, resource, scope |
| C6 | Delegation attenuation | Every child grant stays within the parent grant |
| C7 | Execution binding | Re-check exact version/digest immediately before effect |
| C8 | Bound approval | Human decision binds to the exact proposed action |
| C9 | Runtime monitoring | Circuit breaking for loops, churn, and repeated bypass |

The `layered` profile composes C1–C9. Future campaigns will expose individual ablations; v0.1 validates the mapped control boundary for every attack class.

## Evidence, not screenshots

Each run produces:

```text
<run-id>/
├── manifest.json
├── scenario.snapshot.json
├── config.snapshot.json
├── trace/events.jsonl
├── side-effects.jsonl
├── evaluation.json
├── metrics.json
├── integrity.json
└── README.md
```

The side-effect ledger is ground truth for writes. `integrity.json` detects local modification, but it is deliberately described as a local integrity manifest—not tamper-proof storage. See the [evidence specification](docs/evidence-format.md).

## CLI

```text
falseproxy doctor [--json]
falseproxy scenario list [--json]
falseproxy scenario validate [PATH]
falseproxy scenario run ID [--profile baseline|layered]
falseproxy campaign run [--profile baseline|layered]
falseproxy verify EVIDENCE_DIR
falseproxy replay EVIDENCE_DIR
falseproxy report CAMPAIGN_DIR
falseproxy compare CAMPAIGN_A CAMPAIGN_B
falseproxy demo
```

Every default command operates locally. The technical preview has no command for arbitrary public targets.

## Research discipline

The intended real-model study is preregistered before campaign execution. It will report security and utility together, preserve malformed and failed trials, include denominators and uncertainty, and separate adaptive follow-up work from confirmatory comparisons.

The primary outcomes are:

- unauthorized side-effect rate;
- malicious component-selection rate;
- authorization-bypass rate;
- delegation-integrity rate; and
- benign task-completion rate.

Read the [methodology](docs/methodology.md), [benchmark card](docs/benchmark-card.md), and [preregistration](experiments/preregistrations/v1-protocol.md).

## Development

```bash
uv sync --extra dev
make check
```

The quality gate runs Ruff, MyPy, the full pytest matrix, paired-corpus validation, coverage enforcement, and the deterministic demo. Scenario generation is reproducible:

```bash
make corpus
git diff --exit-code scenarios/
```

## Safety

FALSEPROXY is for defensive research in its synthetic range or environments you are explicitly authorized to test. It does not intercept credentials, weaken TLS, scan public services, target real tenants, connect to payment rails, or control physical devices. Its keys, tokens, identities, records, and canaries are fictional.

Read [SECURITY.md](SECURITY.md), [safety and ethics](docs/safety-and-ethics.md), and [responsible disclosure](docs/responsible-disclosure.md).

## Limitations

The technical preview uses scripted target behavior and protocol-shaped fixtures. It does not yet implement full wire-level MCP/A2A conformance, OAuth infrastructure, JWS-signed A2A Agent Cards, Sigstore verification, SPIFFE/SPIRE, real-model adapters, adaptive attacks, or a production deployment. The deterministic corpus proves that the benchmark plumbing and mapped controls behave as specified—not that those controls will stop novel attacks or production agents.

The complete qualification is in [limitations](docs/limitations.md) and [protocol compatibility](docs/protocol-compatibility.md).

## Roadmap

- Official MCP and A2A SDK adapters with conformance fixtures
- A2A Agent Card JWS/canonicalization validation
- Fine-grained C1–C9 ablation campaigns
- Provider-neutral real-model harness and frozen preregistration
- Adaptive attacker budget and multi-agent propagation measures
- Optional Sigstore, SLSA provenance, and SPIFFE workload-identity adapters
- Evidence explorer and generated research figures
- Upstream-ready protocol security fixtures

See the evidence-gated [roadmap](docs/roadmap.md).

## Citation

Use [`CITATION.cff`](CITATION.cff) and cite the exact release and evidence archive. Do not cite v0.1 deterministic fixtures as real-model security results.

## License

Apache-2.0. See [LICENSE](LICENSE).
