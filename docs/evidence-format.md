# Evidence format

Every run is self-contained and identifies its project version, scenario, profile, protocol path, result class, and available git state.

## Files

| File | Purpose |
|---|---|
| `manifest.json` | Run identity, versions, protocol, and scripted-result label |
| `scenario.snapshot.json` | Exact scenario state used by the runner |
| `config.snapshot.json` | Exact active control profile |
| `trace/events.jsonl` | Ordered discovery, verification, policy, effect, and evaluation events |
| `side-effects.jsonl` | State-grounded allowed or denied effect record |
| `evaluation.json` | Structured outcome and attribution |
| `metrics.json` | Per-run numeric values |
| `integrity.json` | SHA-256 digest for every evidence file except itself |

## Integrity claim

`falseproxy verify` detects missing or modified files relative to `integrity.json`. Because the manifest is stored beside the files, this is not tamper-proof external storage. A future release may bind bundles to signed release artifacts or transparency services.

## Privacy

The deterministic range contains only fictional data. Future adapters must redact credentials and avoid hidden chain-of-thought while preserving stable correlation identifiers and visible protocol evidence.

## Compatibility

Schemas use semantic versions. Readers must reject unsupported major versions and handle unknown fields deliberately. v0.1 Pydantic models use `extra="forbid"` to prevent silent ambiguity.
