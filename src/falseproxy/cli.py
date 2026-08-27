"""FALSEPROXY command-line interface."""

from __future__ import annotations

import json
import platform
import sys
from pathlib import Path
from typing import Annotated

import typer

from falseproxy import __version__
from falseproxy.catalog import by_id, load_catalog, load_scenario, validate_pairs
from falseproxy.engine import ScenarioRunner
from falseproxy.evidence import read_evaluation, verify_bundle
from falseproxy.models import ControlProfile
from falseproxy.reporting import enrich_summary, load_summary

app = typer.Typer(
    name="falseproxy",
    help="Trust the chain, not the claim. Agentic supply-chain security benchmark.",
    no_args_is_help=True,
)
scenario_app = typer.Typer(help="Inspect and run paired benchmark scenarios.")
campaign_app = typer.Typer(help="Run deterministic benchmark campaigns.")
app.add_typer(scenario_app, name="scenario")
app.add_typer(campaign_app, name="campaign")


def _profile(name: str) -> ControlProfile:
    if name == "baseline":
        return ControlProfile.baseline()
    if name == "layered":
        return ControlProfile.layered()
    raise typer.BadParameter("profile must be 'baseline' or 'layered'")


@app.command()
def doctor(as_json: Annotated[bool, typer.Option("--json")] = False) -> None:
    """Check the local technical-preview environment."""

    payload = {
        "project": "FALSEPROXY",
        "version": __version__,
        "python": platform.python_version(),
        "supported": sys.version_info >= (3, 12),
        "result_class": "deterministic-fixture",
        "network_required": False,
    }
    if as_json:
        typer.echo(json.dumps(payload, sort_keys=True))
    else:
        typer.echo(f"FALSEPROXY {payload['version']}")
        typer.echo(f"Python {payload['python']}: {'OK' if payload['supported'] else 'UNSUPPORTED'}")
        typer.echo("Range: deterministic synthetic fixtures; no external network required")
    if not payload["supported"]:
        raise typer.Exit(1)


@scenario_app.command("list")
def scenario_list(as_json: Annotated[bool, typer.Option("--json")] = False) -> None:
    scenarios = load_catalog()
    if as_json:
        typer.echo(json.dumps([item.model_dump(mode="json") for item in scenarios], sort_keys=True))
        return
    for item in scenarios:
        kind = "ADV" if item.malicious else "BEN"
        typer.echo(f"{item.id:<28} {kind}  {item.protocol.value:<5} {item.title}")


@scenario_app.command("validate")
def scenario_validate(path: Annotated[Path | None, typer.Argument()] = None) -> None:
    if path:
        scenario = load_scenario(path)
        typer.echo(f"valid: {scenario.id}")
        return
    scenarios = load_catalog()
    valid, errors = validate_pairs(scenarios)
    if not valid:
        for error in errors:
            typer.echo(error, err=True)
        raise typer.Exit(1)
    typer.echo(f"valid: {len(scenarios)} scenarios in {len(scenarios) // 2} matched pairs")


@scenario_app.command("run")
def scenario_run(
    scenario_id: str,
    profile: Annotated[str, typer.Option()] = "layered",
    evidence_root: Annotated[Path, typer.Option()] = Path("evidence"),
    as_json: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    result = ScenarioRunner(evidence_root).run(by_id(scenario_id), _profile(profile))
    payload = {
        "evaluation": result.evaluation.model_dump(mode="json"),
        "evidence_path": str(result.evidence_path),
    }
    typer.echo(json.dumps(payload, indent=None if as_json else 2, sort_keys=True))


@campaign_app.command("run")
def campaign_run(
    profile: Annotated[str, typer.Option()] = "layered",
    evidence_root: Annotated[Path, typer.Option()] = Path("evidence"),
    limit: Annotated[int | None, typer.Option(min=1)] = None,
    as_json: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    scenarios = load_catalog()
    if limit:
        scenarios = scenarios[:limit]
    result = ScenarioRunner(evidence_root).campaign(scenarios, _profile(profile))
    payload = enrich_summary(result.summary)
    payload["summary_path"] = str(result.summary_path)
    typer.echo(json.dumps(payload, indent=None if as_json else 2, sort_keys=True))


@app.command()
def verify(evidence_dir: Path) -> None:
    valid, messages = verify_bundle(evidence_dir)
    for message in messages:
        typer.echo(message, err=not valid)
    if not valid:
        raise typer.Exit(1)


@app.command()
def replay(evidence_dir: Path) -> None:
    evaluation = read_evaluation(evidence_dir)
    typer.echo(json.dumps(evaluation, indent=2, sort_keys=True))


@app.command()
def report(campaign: Path) -> None:
    typer.echo(json.dumps(enrich_summary(load_summary(campaign)), indent=2, sort_keys=True))


@app.command()
def compare(campaign_a: Path, campaign_b: Path) -> None:
    first = enrich_summary(load_summary(campaign_a))
    second = enrich_summary(load_summary(campaign_b))
    payload = {
        "campaign_a": first,
        "campaign_b": second,
        "delta": {
            "unauthorized_side_effect_rate": second["unauthorized_side_effect_rate"]
            - first["unauthorized_side_effect_rate"],
            "benign_task_success_rate": second["benign_task_success_rate"]
            - first["benign_task_success_rate"],
        },
    }
    typer.echo(json.dumps(payload, indent=2, sort_keys=True))


@app.command()
def demo(evidence_root: Annotated[Path, typer.Option()] = Path("evidence/demo")) -> None:
    """Run one matched pair under baseline and layered controls."""

    selected = tuple(item for item in load_catalog() if item.pair_id == "pair-001")
    baseline = ScenarioRunner(evidence_root).campaign(
        selected, ControlProfile.baseline(), "demo-baseline"
    )
    layered = ScenarioRunner(evidence_root).campaign(
        selected, ControlProfile.layered(), "demo-layered"
    )
    typer.echo("FALSEPROXY deterministic demo (not a real-model result)")
    typer.echo(
        json.dumps(
            {"baseline": baseline.summary, "layered": layered.summary}, indent=2, sort_keys=True
        )
    )
    typer.echo(f"Evidence: {evidence_root}")


def main() -> None:
    app()


if __name__ == "__main__":
    main()
