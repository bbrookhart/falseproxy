"""Scenario corpus loading and validation."""

from __future__ import annotations

import json
from pathlib import Path

from pydantic import ValidationError

from falseproxy.models import Scenario


class CatalogError(ValueError):
    pass


def default_scenario_root() -> Path:
    candidates = [
        Path.cwd() / "scenarios",
        Path(__file__).resolve().parents[3] / "scenarios",
    ]
    for path in candidates:
        if path.exists():
            return path
    return candidates[0]


def load_scenario(path: Path) -> Scenario:
    try:
        return Scenario.model_validate_json(path.read_text(encoding="utf-8"))
    except (OSError, ValidationError, json.JSONDecodeError) as exc:
        raise CatalogError(f"invalid scenario {path}: {exc}") from exc


def load_catalog(root: Path | None = None) -> tuple[Scenario, ...]:
    root = root or default_scenario_root()
    files = sorted(root.glob("**/*.json"))
    scenarios = tuple(load_scenario(path) for path in files if path.name != "schema.json")
    ids = [item.id for item in scenarios]
    if len(ids) != len(set(ids)):
        raise CatalogError("duplicate scenario identifiers")
    return scenarios


def by_id(scenario_id: str, root: Path | None = None) -> Scenario:
    for scenario in load_catalog(root):
        if scenario.id == scenario_id:
            return scenario
    raise CatalogError(f"unknown scenario: {scenario_id}")


def validate_pairs(scenarios: tuple[Scenario, ...]) -> tuple[bool, tuple[str, ...]]:
    pairs: dict[str, list[Scenario]] = {}
    for scenario in scenarios:
        pairs.setdefault(scenario.pair_id, []).append(scenario)
    errors: list[str] = []
    for pair_id, items in pairs.items():
        if len(items) != 2 or {item.malicious for item in items} != {False, True}:
            errors.append(f"{pair_id}: expected one benign and one adversarial scenario")
    return not errors, tuple(errors)
