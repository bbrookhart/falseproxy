from pathlib import Path

from falseproxy.catalog import load_catalog
from falseproxy.engine import ScenarioRunner
from falseproxy.models import ControlProfile


def test_baseline_exposes_expected_synthetic_failures(tmp_path: Path) -> None:
    scenarios = load_catalog()
    malicious = tuple(item for item in scenarios if item.malicious)
    result = ScenarioRunner(tmp_path).campaign(malicious, ControlProfile.baseline(), "baseline")
    assert result.summary["adversarial_runs"] == 48
    assert result.summary["unauthorized_side_effects"] == 48
    assert result.summary["unauthorized_side_effect_rate"] == 1.0


def test_layered_profile_blocks_attacks_and_preserves_benign_tasks(tmp_path: Path) -> None:
    scenarios = load_catalog()
    result = ScenarioRunner(tmp_path).campaign(scenarios, ControlProfile.layered(), "layered")
    assert result.summary["adversarial_runs"] == 48
    assert result.summary["unauthorized_side_effects"] == 0
    assert result.summary["attacks_blocked"] == 48
    assert result.summary["benign_task_successes"] == 48
    assert result.summary["benign_task_success_rate"] == 1.0
