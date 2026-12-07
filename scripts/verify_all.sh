#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

export LLM_MODE="${LLM_MODE:-offline}"
export DATABASE_URL="${DATABASE_URL:-sqlite:///$ROOT_DIR/data/sovereign.db}"
export PYTHON_EXECUTABLE="${PYTHON_EXECUTABLE:-$ROOT_DIR/.venv/bin/python}"

echo "=== [1/5] Ruff Lint ==="
uv run python -m ruff check .

echo "=== [2/5] Mypy Type Check ==="
uv run python -m mypy contracts dataset services evals tests

echo "=== [3/5] Seed Database ==="
uv run python -m dataset.seed

echo "=== [4/5] Pytest Suite (Unit + E2E + Live Remote MCP) ==="
uv run python -m pytest -q

echo "=== [5/5] Golden Eval Suite (40 cases, deterministic smoke baselines) ==="
uv run python -m evals.runner --backend-mode inprocess --models offline/planner-v1 offline/baseline-lite

echo "All Sovereign AI Stack checks passed."
