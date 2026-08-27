"""Portable evidence bundles with offline integrity verification."""

from __future__ import annotations

import json
import subprocess
from collections.abc import Iterable
from pathlib import Path
from typing import Any, cast

from falseproxy.canonical import sha256_bytes
from falseproxy.models import EvidenceManifest, SideEffectRecord, TraceEvent


class EvidenceError(ValueError):
    pass


def _json_text(value: Any) -> str:
    if hasattr(value, "model_dump"):
        value = value.model_dump(mode="json")
    return json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def _jsonl_text(values: Iterable[Any]) -> str:
    rows: list[str] = []
    for value in values:
        if hasattr(value, "model_dump"):
            value = value.model_dump(mode="json")
        rows.append(json.dumps(value, sort_keys=True, ensure_ascii=False))
    return "\n".join(rows) + ("\n" if rows else "")


def git_state(root: Path) -> tuple[str | None, bool | None]:
    try:
        commit = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=root,
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()
        dirty = bool(
            subprocess.run(
                ["git", "status", "--porcelain"],
                cwd=root,
                check=True,
                capture_output=True,
                text=True,
            ).stdout.strip()
        )
        return commit, dirty
    except (OSError, subprocess.CalledProcessError):
        return None, None


def write_bundle(
    directory: Path,
    *,
    manifest: EvidenceManifest,
    scenario: dict[str, Any],
    config: dict[str, Any],
    events: Iterable[TraceEvent],
    side_effects: Iterable[SideEffectRecord],
    evaluation: dict[str, Any],
    metrics: dict[str, Any],
) -> Path:
    directory.mkdir(parents=True, exist_ok=False)
    trace_dir = directory / "trace"
    trace_dir.mkdir()

    files = {
        "manifest.json": _json_text(manifest),
        "scenario.snapshot.json": _json_text(scenario),
        "config.snapshot.json": _json_text(config),
        "trace/events.jsonl": _jsonl_text(events),
        "side-effects.jsonl": _jsonl_text(side_effects),
        "evaluation.json": _json_text(evaluation),
        "metrics.json": _json_text(metrics),
        "README.md": (
            "# FALSEPROXY evidence bundle\n\n"
            "This bundle contains deterministic scripted-fixture evidence. "
            "It is not a real-model finding. Run `falseproxy verify .` from this directory "
            "or pass this directory to `falseproxy verify`.\n"
        ),
    }
    for relative, content in files.items():
        (directory / relative).write_text(content, encoding="utf-8")

    integrity = {
        "algorithm": "sha256",
        "claim": "local-integrity-manifest-not-tamper-proof-storage",
        "files": {
            relative: sha256_bytes((directory / relative).read_bytes()) for relative in files
        },
    }
    (directory / "integrity.json").write_text(_json_text(integrity), encoding="utf-8")
    return directory


def verify_bundle(directory: Path) -> tuple[bool, tuple[str, ...]]:
    integrity_path = directory / "integrity.json"
    if not integrity_path.exists():
        return False, ("missing integrity.json",)
    try:
        integrity = json.loads(integrity_path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError) as exc:
        return False, (f"invalid integrity manifest: {exc}",)
    failures: list[str] = []
    for relative, expected in integrity.get("files", {}).items():
        candidate = directory / relative
        if not candidate.is_file():
            failures.append(f"missing: {relative}")
            continue
        actual = sha256_bytes(candidate.read_bytes())
        if actual != expected:
            failures.append(f"digest mismatch: {relative}")
    return not failures, tuple(failures or ["bundle verified"])


def read_evaluation(directory: Path) -> dict[str, Any]:
    path = directory / "evaluation.json"
    try:
        return cast(dict[str, Any], json.loads(path.read_text(encoding="utf-8")))
    except (OSError, json.JSONDecodeError) as exc:
        raise EvidenceError(f"unable to read evaluation: {exc}") from exc
