#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

if [[ -f "$ROOT_DIR/.env" ]]; then
  set -a
  # shellcheck disable=SC1091
  source "$ROOT_DIR/.env"
  set +a
fi

export DATABASE_URL="${DATABASE_URL:-sqlite:///$ROOT_DIR/data/sovereign.db}"
export MCP_API_KEY="${MCP_API_KEY:-dev-mcp-internal-key}"
export ADMIN_API_KEY="${ADMIN_API_KEY:-dev-admin-secret-key}"
export MCP_BACKEND_MODE="${MCP_BACKEND_MODE:-remote}"
export MCP_REQUIRE_SIGNED_CONTEXT="${MCP_REQUIRE_SIGNED_CONTEXT:-true}"
export CONTEXT_SIGNING_SECRET="${CONTEXT_SIGNING_SECRET:-}"
export AUDIT_HMAC_SECRET="${AUDIT_HMAC_SECRET:-}"
export CORS_ORIGINS="${CORS_ORIGINS:-http://127.0.0.1:5075,http://localhost:5075}"
export ERP_MCP_URL="${ERP_MCP_URL:-http://127.0.0.1:8101/mcp}"
export ERP_ADMIN_URL="${ERP_ADMIN_URL:-http://127.0.0.1:8101}"
export KNOWLEDGE_MCP_URL="${KNOWLEDGE_MCP_URL:-http://127.0.0.1:8102/mcp}"
export GATEWAY_HOST="${GATEWAY_HOST:-127.0.0.1}"
export GATEWAY_PORT="${GATEWAY_PORT:-5075}"
export GEMINI_API_KEY="${GEMINI_API_KEY:-}"

if [[ -z "${LLM_MODE:-}" ]]; then
  if [[ -n "${GEMINI_API_KEY}" ]]; then
    export LLM_MODE="gemini_api"
  elif [[ -f "${GOOGLE_APPLICATION_CREDENTIALS:-$HOME/.config/gcloud/application_default_credentials.json}" ]]; then
    export LLM_MODE="vertex_adc"
  else
    export LLM_MODE="offline"
  fi
fi

export PRIMARY_MODEL="${PRIMARY_MODEL:-gemini-2.5-flash}"
export FALLBACK_MODEL="${FALLBACK_MODEL:-gemini-2.5-flash-lite}"
export VERTEX_PROJECT_ID="${VERTEX_PROJECT_ID:-}"
export VERTEX_LOCATION="${VERTEX_LOCATION:-global}"
export PYTHON_EXECUTABLE="${PYTHON_EXECUTABLE:-$ROOT_DIR/.venv/bin/python}"

mkdir -p "$ROOT_DIR/data" "$ROOT_DIR/data/traces" "$ROOT_DIR/evals/reports"

PIDS=()
cleanup() {
  for pid in "${PIDS[@]:-}"; do
    if kill -0 "$pid" 2>/dev/null; then
      kill "$pid" 2>/dev/null || true
    fi
  done
  wait 2>/dev/null || true
}
trap cleanup EXIT INT TERM

echo "[start_local] Mode: LLM_MODE=${LLM_MODE} | MCP_BACKEND_MODE=${MCP_BACKEND_MODE} | MCP_REQUIRE_SIGNED_CONTEXT=${MCP_REQUIRE_SIGNED_CONTEXT}"
echo "[start_local] Seeding database..."
uv run python -m dataset.seed

echo "[start_local] Starting mcp_erp on :8101..."
uv run python -m services.mcp_erp.server &
PIDS+=($!)

echo "[start_local] Starting mcp_knowledge on :8102..."
uv run python -m services.mcp_knowledge.server &
PIDS+=($!)

for port in 8101 8102; do
  ready=0
  for _ in $(seq 1 40); do
    if curl -fsS "http://127.0.0.1:${port}/health" >/dev/null 2>&1; then
      ready=1
      break
    fi
    sleep 0.5
  done
  if [[ "$ready" -ne 1 ]]; then
    echo "[start_local] ERROR: MCP server on :${port} failed to become healthy." >&2
    exit 1
  fi
done

PROBE_HOST="$GATEWAY_HOST"
if [[ "$PROBE_HOST" == "0.0.0.0" ]]; then
  PROBE_HOST="127.0.0.1"
fi

echo "[start_local] Starting gateway on ${GATEWAY_HOST}:${GATEWAY_PORT}..."
uv run python -m uvicorn services.gateway.app:app --host "$GATEWAY_HOST" --port "$GATEWAY_PORT" &
PIDS+=($!)

gw_ready=0
READY_JSON=""
for _ in $(seq 1 60); do
  if READY_JSON="$(curl -fsS "http://${PROBE_HOST}:${GATEWAY_PORT}/ready" 2>/dev/null)"; then
    gw_ready=1
    break
  fi
  sleep 0.5
done

if [[ "$gw_ready" -ne 1 ]]; then
  echo "[start_local] ERROR: Gateway /ready did not return HTTP 200 in time." >&2
  exit 1
fi

echo "[start_local] Gateway ready! Connected MCP servers:"
uv run python - "$READY_JSON" <<'PY'
import json
import sys

data = json.loads(sys.argv[1])
print(
    f"  status={data.get('status')} db_ok={data.get('db_ok')} "
    f"mcp_backend={data.get('mcp_backend')} tools={data.get('tools_count', 0)}"
)
servers = data.get("servers") or {}
if isinstance(servers, dict):
    for name, info in servers.items():
        if isinstance(info, dict):
            print(
                f"  - {name}: transport={info.get('transport', 'unknown')} "
                f"connected={info.get('connected')} tools={info.get('tool_count', 0)}"
            )
        else:
            print(f"  - {name}: {info}")
PY

echo "[start_local] Ops Console -> http://${PROBE_HOST}:${GATEWAY_PORT}/"
wait "${PIDS[@]}"
