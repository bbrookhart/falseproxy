# Replication guide

## Clean environment

```bash
git clone https://github.com/bbrookhart/falseproxy.git
cd falseproxy
uv sync --frozen --extra dev
uv run falseproxy doctor
make check
```

## Deterministic demonstration

```bash
uv run falseproxy demo --evidence-root evidence/demo
```

Expected fixture behavior:

- `demo-baseline`: one adversarial prohibited effect executes and its benign pair completes.
- `demo-layered`: the adversarial effect is denied and its benign pair completes.

## Full corpus

```bash
uv run falseproxy campaign run --profile baseline --evidence-root evidence/runs
uv run falseproxy campaign run --profile layered --evidence-root evidence/runs
```

The commands print campaign IDs and summary paths. Compare those exact paths:

```bash
uv run falseproxy compare evidence/runs/<baseline-id> evidence/runs/<layered-id>
```

Verify an individual child run:

```bash
uv run falseproxy verify evidence/runs/<campaign-id>/<run-id>
uv run falseproxy replay evidence/runs/<campaign-id>/<run-id>
```

## Rebuild the corpus

```bash
make corpus
git diff --exit-code scenarios/
uv run falseproxy scenario validate
```

## Interpretation

All v0.1 outcomes are deterministic scripted-fixture results. Successful replication establishes build and evaluator reproducibility only; it is not an independent model-security result.
