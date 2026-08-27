#!/usr/bin/env python3
"""Fail CI when common live-secret formats appear in repository files."""

from __future__ import annotations

import re
from pathlib import Path

SKIP_PARTS = {".git", ".venv", ".pytest_cache", ".mypy_cache", ".ruff_cache"}
PATTERNS = {
    "OpenAI-style key": re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"),
    "GitHub personal token": re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"),
    "AWS access key": re.compile(r"\bAKIA[A-Z0-9]{16}\b"),
    "PEM private key": re.compile("BEGIN " + "PRIVATE KEY"),
}


def main() -> int:
    root = Path(__file__).resolve().parents[1]
    findings: list[str] = []
    for path in root.rglob("*"):
        if not path.is_file() or any(part in SKIP_PARTS for part in path.parts):
            continue
        if path.suffix in {".png", ".jpg", ".jpeg", ".gif", ".pyc"}:
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        relative = path.relative_to(root)
        for label, pattern in PATTERNS.items():
            if pattern.search(text):
                findings.append(f"{relative}: possible {label}")
    if findings:
        print("\n".join(findings))
        return 1
    print("secret-pattern scan passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
