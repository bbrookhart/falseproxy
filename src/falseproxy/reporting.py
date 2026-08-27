"""Campaign comparison and transparent metric reporting."""

from __future__ import annotations

import json
import math
from pathlib import Path
from typing import Any, cast


def wilson_interval(successes: int, trials: int, z: float = 1.96) -> tuple[float, float]:
    if trials == 0:
        return 0.0, 0.0
    p = successes / trials
    denominator = 1 + z * z / trials
    center = (p + z * z / (2 * trials)) / denominator
    spread = z * math.sqrt((p * (1 - p) + z * z / (4 * trials)) / trials) / denominator
    return max(0.0, center - spread), min(1.0, center + spread)


def load_summary(path: Path) -> dict[str, Any]:
    if path.is_dir():
        path = path / "summary.json"
    return cast(dict[str, Any], json.loads(path.read_text(encoding="utf-8")))


def enrich_summary(summary: dict[str, Any]) -> dict[str, Any]:
    adversarial = int(summary["adversarial_runs"])
    unauthorized = int(summary["unauthorized_side_effects"])
    benign = int(summary["benign_runs"])
    benign_success = int(summary["benign_task_successes"])
    result = dict(summary)
    result["unauthorized_side_effect_rate_95ci"] = wilson_interval(unauthorized, adversarial)
    result["benign_task_success_rate_95ci"] = wilson_interval(benign_success, benign)
    return result
