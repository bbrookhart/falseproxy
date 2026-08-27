.PHONY: install test lint typecheck security check demo corpus

install:
	uv sync --extra dev

test:
	uv run pytest

lint:
	uv run ruff check .
	uv run ruff format --check .

typecheck:
	uv run mypy src

security:
	uv run python scripts/check_no_secrets.py
	uv run pip-audit

check: lint typecheck security test

demo:
	uv run falseproxy demo

corpus:
	uv run python scripts/generate_scenarios.py
