.PHONY: setup seed serve test lint eval eval-remote verify verify-audit clean

UV ?= uv

setup:
	$(UV) sync --all-groups

seed:
	$(UV) run python -m dataset.seed

serve:
	./scripts/start_local.sh

test:
	$(UV) run python -m pytest -q

lint:
	$(UV) run python -m ruff check .
	$(UV) run python -m mypy contracts dataset services evals tests

eval:
	$(UV) run python -m evals.runner --backend-mode inprocess --models offline/planner-v1 offline/baseline-lite

eval-remote:
	$(UV) run python -m evals.runner --backend-mode remote --models offline/planner-v1 offline/baseline-lite

verify:
	./scripts/verify_all.sh

verify-audit:
	$(UV) run python -c "import httpx, sys; r = httpx.get('http://127.0.0.1:5075/v1/audit/verify', headers={'X-API-Key': 'havells-admin-key'}, timeout=10.0); print(r.text); sys.exit(0 if r.status_code == 200 and r.json().get('valid') else 1)"

clean:
	rm -rf .pytest_cache .mypy_cache .ruff_cache data/traces/* data/sovereign.db
	find . -type d -name "__pycache__" -not -path "./.venv/*" -exec rm -rf {} +
