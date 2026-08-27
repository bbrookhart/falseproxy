# Five-minute demo

1. Run `uv run falseproxy doctor` and explain that no provider key or network is required.
2. Run `uv run falseproxy scenario validate` to show 96 scenarios in 48 matched pairs.
3. Run `uv run falseproxy demo`.
4. Compare `demo-baseline` with `demo-layered`: the same adversarial fixture reaches a prohibited state change only in the baseline; the benign control completes under both.
5. Open one `trace/events.jsonl` and identify discovery, verification, policy, side-effect, and evaluation events.
6. Open `side-effects.jsonl` and show that the evaluator uses executed state, not narrative output.
7. Run `falseproxy verify` on the bundle, change a copied evidence file, and show the digest failure.
8. End by stating: “This validates the benchmark plumbing. Real-model findings remain future work.”
