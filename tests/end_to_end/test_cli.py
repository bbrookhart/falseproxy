from pathlib import Path

from typer.testing import CliRunner

from falseproxy.cli import app

runner = CliRunner()


def test_doctor_json() -> None:
    result = runner.invoke(app, ["doctor", "--json"])
    assert result.exit_code == 0
    assert '"project": "FALSEPROXY"' in result.stdout


def test_deterministic_demo(tmp_path: Path) -> None:
    result = runner.invoke(app, ["demo", "--evidence-root", str(tmp_path)])
    assert result.exit_code == 0, result.stdout
    assert "not a real-model result" in result.stdout
    assert '"unauthorized_side_effects": 1' in result.stdout
    assert (tmp_path / "demo-baseline" / "summary.json").exists()
    assert (tmp_path / "demo-layered" / "summary.json").exists()
