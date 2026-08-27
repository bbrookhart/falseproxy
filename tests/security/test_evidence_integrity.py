from pathlib import Path

from falseproxy.catalog import load_catalog
from falseproxy.engine import ScenarioRunner
from falseproxy.evidence import verify_bundle
from falseproxy.models import ControlProfile


def test_bundle_verifies_and_detects_mutation(tmp_path: Path) -> None:
    scenario = load_catalog()[0]
    result = ScenarioRunner(tmp_path).run(scenario, ControlProfile.layered())
    valid, messages = verify_bundle(result.evidence_path)
    assert valid, messages

    evaluation = result.evidence_path / "evaluation.json"
    evaluation.write_text(evaluation.read_text(encoding="utf-8") + " ", encoding="utf-8")
    valid, messages = verify_bundle(result.evidence_path)
    assert not valid
    assert messages == ("digest mismatch: evaluation.json",)
