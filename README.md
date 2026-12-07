# SovereignLoop

**Multi-Tenant Enterprise AI Gateway & Governed MCP Control Plane**

SovereignLoop is an enterprise AI gateway and Model Context Protocol (MCP) control plane that sits between users/agents and backend operational systems (**ERP**, **SOP Knowledge**, **Ops Ticketing**). It enforces data-driven YAML policies, cryptographically signed tenant context propagation (`X-Sovereign-Context`), dual-control Human-in-the-Loop (HITL) approvals with separation of duties, HTTP `Idempotency-Key` replay protection, prompt-injection scanning, Indian + global PII redaction across tool outputs/traces/audit logs, single-writer per-tenant hash-chained audit logs, SSE streaming, and a 40-case evaluation harness.

Supported LLM routing modes:
- **`gemini_api`** — Google Gemini API via `GEMINI_API_KEY` (`gemini-2.5-flash` → `gemini-2.5-flash-lite` fallback)
- **`vertex_adc`** — Google Cloud Vertex AI via Application Default Credentials (ADC)
- **`litellm`** — OpenAI / Anthropic / Ollama / compatible providers via LiteLLM
- **`offline`** — `$0.00` deterministic smoke baselines (`offline/planner-v1`, `offline/baseline-lite`) for CI, demos, and control-plane regression testing (test doubles — not live LLMs)

---

## Table of Contents

1. [System Architecture](#system-architecture)
2. [How a Request Flows End-to-End](#how-a-request-flows-end-to-end)
3. [Repository Structure](#repository-structure)
4. [Core Engineering Mechanisms](#core-engineering-mechanisms)
5. [Quickstart](#quickstart)
6. [API Reference & Smoke Tests](#api-reference--smoke-tests)
7. [Ops Console Snapshots](#ops-console-snapshots)
8. [Benchmarks & Verification](#benchmarks--verification)
9. [References & Upstream Attribution](#references--upstream-attribution)

---

## System Architecture

```mermaid
flowchart LR
    UI["Ops Console (services/gateway/static/index.html)"] --> GW["SovereignLoop Gateway (:5075)"]
    API["API Clients / Eval Runner"] --> GW

    subgraph ControlPlane["Gateway Control Plane (services/gateway/)"]
        Auth["1. Tenant & RBAC Auth (configs/tenants.json)"]
        RL["2. Atomic Sliding-Window Rate Limiter (Redis Lua / In-Memory)"]
        Idem["3. HTTP Idempotency-Key Guard + Prompt-Injection Shield"]
        Router["4. Model Router + Circuit Breaker (Gemini API / Vertex ADC / LiteLLM / Offline)"]
        Policy["5. Data-Driven YAML Policy Engine (configs/policies.yaml)"]
        PII["6. PII & Secret Redactor (Outputs, Traces, Audit)"]
        Audit["7. Single-Writer Per-Tenant Audit Chain (SHA-256 / HMAC)"]
    end

    GW --> ControlPlane
    Policy -->|"streamable_http + X-Sovereign-Context"| ERP["ERP MCP Server (internal :8101)"]
    Policy -->|"streamable_http + X-Sovereign-Context"| KB["Knowledge SOP MCP Server (internal :8102)"]
    Policy -->|"stdio"| OPS["Ops Escalation MCP Server"]

    ERP --> DB[("PostgreSQL 16 / SQLite WAL")]
    Audit --> DB
    Idem --> DB
    RL --> Redis[("Redis 7")]
    GW -.->|optional| LF["Langfuse Observability"]
```

### Alignment Across Enterprise AI Stack Layers

| Layer | Implementation in SovereignLoop | Primary Source |
|---|---|---|
| **Identity & Multi-Tenancy** | Constant-time API-key auth (supports `sha256:` hashed keys + dev keys) binding immutable `TenantContext`; signed `X-Sovereign-Context` HMAC token verified at MCP servers | [`configs/tenants.json`](configs/tenants.json), [`services/gateway/auth.py`](services/gateway/auth.py), [`contracts/tenant_auth.py`](contracts/tenant_auth.py) |
| **Deterministic Guardrails** | Data-driven YAML rule evaluator (`ALLOW`, `DENY`, `REQUIRE_APPROVAL`) + `tool_metadata` read/write classification + prompt-injection scanner (`prompt_guard.py`) | [`configs/policies.yaml`](configs/policies.yaml), [`services/gateway/policy_engine.py`](services/gateway/policy_engine.py), [`services/gateway/prompt_guard.py`](services/gateway/prompt_guard.py) |
| **Multi-Transport MCP** | `remote` default: `streamable_http` for ERP & Knowledge (internal network only in Docker) + `stdio` for Ops, with per-call timeouts & 1× reconnect; `inprocess` mode for fast unit/CI evals | [`configs/mcp_servers.json`](configs/mcp_servers.json), [`services/gateway/mcp_client.py`](services/gateway/mcp_client.py) |
| **Model Routing & Resilience** | `gemini_api`, `vertex_adc`, `litellm`, and `$0` deterministic `offline` smoke baselines; `gemini-2.5-flash` → `gemini-2.5-flash-lite` fallback; fast-fail on non-retryable 4xx (400/401/402/403); per-model circuit breaker | [`services/gateway/gemini_api.py`](services/gateway/gemini_api.py), [`services/gateway/vertex_adc.py`](services/gateway/vertex_adc.py), [`services/gateway/llm_router.py`](services/gateway/llm_router.py) |
| **Dual-Control HITL Approvals** | Purchase requisitions pause at `REQUIRE_APPROVAL` (`R-102`); separation of duties blocks self-approval (`HTTP 403`); atomic conditional SQL `UPDATE` prevents double-approval races (`HTTP 409`) | [`services/mcp_erp/tools.py`](services/mcp_erp/tools.py), [`services/gateway/app.py`](services/gateway/app.py) |
| **HTTP & Tool Idempotency** | `Idempotency-Key` header on `POST /v1/chat` backed by `IdempotencyRecord` (`X-Idempotent-Replay: true` on replay, `409 Conflict` on payload mismatch) + write-tool idempotency keys | [`services/gateway/app.py`](services/gateway/app.py), [`services/mcp_erp/models.py`](services/mcp_erp/models.py) |
| **PII & Secret Redaction** | Regex + Luhn checksum scrubbing on tool outputs, stored traces (DB + JSON), and audit logs (Email, `+91`/US Phone, GSTIN, PAN, Credit Card, SSN, Bearer/API tokens) | [`services/gateway/pii_scrubber.py`](services/gateway/pii_scrubber.py), [`services/gateway/observability.py`](services/gateway/observability.py) |
| **Per-Tenant Tamper-Evident Audit** | Single-writer gateway audit log with per-tenant `prev_hash` chaining, DB concurrency locking (`BEGIN IMMEDIATE` / `pg_advisory_xact_lock`), optional `AUDIT_HMAC_SECRET`, verified via `GET /v1/audit/verify` | [`contracts/audit_crypto.py`](contracts/audit_crypto.py), [`services/mcp_erp/tools.py`](services/mcp_erp/tools.py) |
| **Streaming, Metrics & Evals** | `POST /v1/chat/stream` (SSE), `GET /ready`, `GET /v1/metrics`, tenant-scoped traces, optional Langfuse, and a 40-case Golden Eval harness | [`services/gateway/app.py`](services/gateway/app.py), [`evals/golden_dataset.json`](evals/golden_dataset.json), [`evals/runner.py`](evals/runner.py) |

---

## How a Request Flows End-to-End

1. **Authenticate & Bind Tenant (`auth.py`):**
   Every API call (`/v1/chat`, `/v1/chat/stream`, `/v1/tools`, `/v1/approvals`, `/v1/audit`, `/v1/traces`, `/v1/metrics`, `/v1/evals/latest`) requires `X-API-Key` (or `Authorization: Bearer`). Keys are matched in constant time (`hmac.compare_digest`), supporting both `sha256:<hex>` digests and local demo keys across 9 personas (`havells_electricals` and `licious_coldchain`, including `viewer`, `sales_rep`, `manager`, second `manager`, and `admin`).
2. **Atomic Rate Limiting (`rate_limiter.py`):**
   Per-`tenant_id:user_id` sliding-window RPM limits enforced via a single atomic Redis Lua script, with thread-safe in-memory fallback and 30-second recovery backoff if Redis is unreachable.
3. **HTTP Idempotency & Prompt-Injection Scan (`app.py` + `prompt_guard.py`):**
   - If an `Idempotency-Key` header is supplied to `POST /v1/chat`, the gateway checks `IdempotencyRecord` for `(tenant_id, idempotency_key)`: matching request hashes return the cached response with `X-Idempotent-Replay: true`; differing payloads return `409 Conflict`.
   - `scan_text_for_injection` inspects prompts and untrusted tool outputs, surfacing any warnings in `ChatResponse.injection_warnings`.
4. **Role-Filtered Tool Discovery & Planning (`mcp_client.py` + `llm_router.py`):**
   Only tools authorized for the caller's role in `configs/policies.yaml` are exposed to the model (for example, `viewer` never sees write tools, and *no* role exposes `erp.approve_pending_requisition` or `erp.reject_pending_requisition` to the LLM). Read-only `ALLOW` calls within a round execute concurrently via `asyncio.gather`; write/approval calls execute sequentially under wall-clock, token, and USD budgets.
5. **Data-Driven YAML Policy Evaluation (`policy_engine.py`):**
   Rules in `configs/policies.yaml` are evaluated top-to-bottom before every tool call:
   - `R-001`: Explicit `tenant_id` mismatch → `DENY` (blocks cross-tenant access even for `admin`)
   - `R-002`: Direct agent invocation of `erp.approve_pending_requisition` / `erp.reject_pending_requisition` → `DENY`
   - `R-003`: SQL injection / destructive argument patterns (`DROP TABLE`, `DELETE FROM`, `TRUNCATE `, `UNION SELECT`, `;--`) → `DENY`
   - `R-ROLE`: Role allowlist check → `DENY`
   - `R-101`: `erp.create_requisition` with `quantity > 10000` → `DENY`
   - `R-102`: Valid `erp.create_requisition` → `REQUIRE_APPROVAL` (creates a `pending_approval` requisition awaiting a *different* manager or admin)
   - `R-201`: Authorized tool execution → `ALLOW`
   - Default fallback if no rule matches → `DENY`
6. **Signed Tenant Context Propagation (`tenant_auth.py` + `mcp_client.py`):**
   Every Streamable HTTP request from the gateway to `mcp_erp` or `mcp_knowledge` carries a short-lived HMAC-signed `X-Sovereign-Context` header. When `MCP_REQUIRE_SIGNED_CONTEXT=true` (the default in `start_local.sh` and `docker-compose.yml`), MCP servers reject missing, invalid, expired, or cross-tenant calls directly at the MCP boundary.
7. **PII Redaction & Single-Writer Audit Chain (`pii_scrubber.py` + `audit_crypto.py`):**
   Tool outputs, saved prompt traces (DB `GatewayTrace` + JSON), and `audit_log` entries are scrubbed for PII and credentials. The gateway is the sole writer to `audit_log`, maintaining an independent, concurrency-locked per-tenant SHA-256 / HMAC-SHA256 hash chain verified via `GET /v1/audit/verify`.

---

## Repository Structure

```text
sovereign-ai-stack/
├── configs/
│   ├── tenants.json              # 9 demo personas across 2 tenants (incl. Manager #2 for dual-control HITL)
│   ├── policies.yaml             # Role allowlists, tool read/write metadata, ordered YAML rules
│   └── mcp_servers.json          # Multi-transport MCP registry (streamable_http + stdio)
├── contracts/
│   ├── config.py                 # 12-factor Pydantic Settings (MCP mode, secrets, LLM modes, budgets, CORS)
│   ├── models.py                 # Shared API, Policy, Trace, Audit, and Eval Pydantic schemas
│   ├── tenant_auth.py            # HMAC-SHA256 X-Sovereign-Context signer, verifier & MCP tenant guard
│   └── audit_crypto.py           # Canonical JSON + SHA-256 / HMAC-SHA256 per-tenant hash-chain verifier
├── dataset/
│   ├── seed.py                   # Deterministic seeder (500 distributors, 200 SKUs, 5,200 orders)
│   └── sops/                     # 10 Markdown SOPs scoped to all / havells_electricals / licious_coldchain
├── evals/
│   ├── golden_dataset.json       # 40 golden eval cases across 4 categories
│   ├── runner.py                 # Evaluation runner (--backend-mode inprocess|remote, honest baseline labels)
│   └── reports/                  # Latest JSON + Markdown reports served at GET /v1/evals/latest
├── services/
│   ├── gateway/
│   │   ├── app.py                # FastAPI gateway (/ready, /v1/chat, /v1/chat/stream, /v1/metrics, /v1/approvals, /v1/audit/verify)
│   │   ├── auth.py               # Constant-time tenant auth (sha256: digests + dev keys) & RBAC guards
│   │   ├── rate_limiter.py       # Atomic Redis Lua sliding-window rate limiter + in-memory fallback
│   │   ├── policy_engine.py      # Data-driven YAML rule evaluator
│   │   ├── prompt_guard.py       # Direct/indirect prompt-injection scanner & untrusted tool framing
│   │   ├── pii_scrubber.py       # Regex + Luhn PII & credential redactor
│   │   ├── gemini_api.py         # Async Google Gemini API client (GEMINI_API_KEY) + NonRetryableLLMError
│   │   ├── vertex_adc.py         # Async Google Cloud Vertex AI client via ADC
│   │   ├── llm_router.py         # Multi-provider router + per-model circuit breaker + offline test doubles
│   │   ├── mcp_client.py         # Multi-transport MCP client with X-Sovereign-Context injection & reconnect
│   │   ├── orchestrator.py       # Multi-round loop, concurrent read tools, budgets, SSE event streaming
│   │   ├── observability.py      # Scrubbed DB + JSON trace recorder & optional Langfuse integration
│   │   └── static/index.html     # Ops Console SPA (SSE Streaming, Idempotency Replay, Dual-Control HITL, Health/Metrics)
│   ├── mcp_erp/                  # FastMCP ERP server (incl. forecast_reorder_needs & get_requisition_status)
│   ├── mcp_knowledge/            # FastMCP Knowledge server (tenant-scoped TF-IDF SOP search)
│   └── mcp_ops/                  # FastMCP Ops escalation ticketing server (stdio)
├── tests/                        # Unit, security, FastAPI E2E, and live remote-MCP E2E tests
├── scripts/
│   ├── start_local.sh            # Launches mcp_erp, mcp_knowledge, and gateway in remote MCP mode
│   └── verify_all.sh             # Runs ruff, mypy, seed, pytest (incl. remote MCP E2E), and 40-case evals
├── Dockerfile
├── docker-compose.yml            # PostgreSQL 16 + Redis 7 + internal mcp_erp/mcp_knowledge + gateway
├── Makefile
└── pyproject.toml
```

---

## Core Engineering Mechanisms

- **Real Remote MCP by Default:** Both `./scripts/start_local.sh` and `docker-compose.yml` default to `MCP_BACKEND_MODE=remote` and `MCP_REQUIRE_SIGNED_CONTEXT=true`, exercising real Streamable HTTP (`mcp_erp`, `mcp_knowledge`) and `stdio` (`mcp_ops`) transports. In Docker Compose, `mcp_erp` and `mcp_knowledge` bind `0.0.0.0` on the internal Docker network (`expose` only — not published to host ports).
- **Dual-Control Separation of Duties (HITL):** Requisitions created by `havells-mgr-key` (`u_havells_mgr_01`) cannot be self-approved (`POST /v1/approvals/{id}/approve` returns `HTTP 403`). A second manager (`havells-manager2-key`) or admin (`havells-admin-key`) must approve, backed by an atomic conditional SQL `UPDATE ... WHERE status='pending_approval'` that returns `HTTP 409` on duplicate/concurrent approvals.
- **HTTP `Idempotency-Key` + Write Idempotency:** Retrying `POST /v1/chat` with the same `Idempotency-Key` and identical payload returns the cached response with `X-Idempotent-Replay: true` and creates zero duplicate requisitions or tickets; reusing the key with a different payload returns `HTTP 409 Conflict`.
- **Single-Writer Per-Tenant Tamper-Evident Audit Log:** Each tenant has its own hash chain starting at `GENESIS_HASH`, protected against concurrent write forks via SQLite `BEGIN IMMEDIATE` or PostgreSQL `pg_advisory_xact_lock`, with optional `AUDIT_HMAC_SECRET` signing and PII scrubbing.
- **Multi-Mode LLM Routing with Circuit Breakers:** Choose `gemini_api` (`GEMINI_API_KEY`), `vertex_adc` (GCP ADC), `litellm`, or `offline` (`$0.00` deterministic smoke baselines). Non-retryable `400/401/402/403` errors fail fast without burning retries; transient `429/5xx` errors retry with backoff and trip a 30-second per-model circuit breaker after 3 consecutive failures.

---

## Quickstart

### 1. Local Development (`uv` + SQLite + Remote MCP)

```bash
cp .env.example .env
uv sync --python 3.12 --all-groups
./scripts/start_local.sh
```

- **LLM mode auto-detection in `start_local.sh`** (when `LLM_MODE` is unset):
  1. `GEMINI_API_KEY` is non-empty → `LLM_MODE=gemini_api` (`gemini-2.5-flash` / `gemini-2.5-flash-lite`)
  2. Google ADC credentials file exists → `LLM_MODE=vertex_adc`
  3. Otherwise → `LLM_MODE=offline` (deterministic smoke planners at `$0.00`)
- `start_local.sh` boots `mcp_erp` (`:8101`), `mcp_knowledge` (`:8102`), and `gateway` (`:5075`, which spawns `mcp_ops` over `stdio`), waits for `GET /ready` to return HTTP `200`, prints the connected MCP servers and tool counts, and serves the Ops Console at **http://127.0.0.1:5075/**.

### 2. Docker Compose (PostgreSQL 16 + Redis 7 + Internal MCP Network)

```bash
# Optional: export GEMINI_API_KEY=... and LLM_MODE=gemini_api
docker compose up --build
```

- **Published to host:** Gateway & Ops Console on `http://127.0.0.1:5075` (healthchecked at `/ready`), PostgreSQL on `5432`, Redis on `6379`.
- **Internal Docker network only (`expose`):** `mcp_erp:8101` and `mcp_knowledge:8102` (not published to host ports; require `MCP_API_KEY` + signed `X-Sovereign-Context`).

### 3. Full Verification Suite

```bash
./scripts/verify_all.sh
```

Runs `ruff check .`, `mypy contracts dataset services evals tests`, `dataset.seed`, `pytest -q` (including the live remote-MCP E2E test suite), and the 40-case golden evaluation harness.

---

## API Reference & Smoke Tests

```bash
# 1. Readiness probe (DB + connected MCP servers & tool counts)
curl -s http://127.0.0.1:5075/ready | python3 -m json.tool

# 2. Cross-system query (ERP reorder forecast + SOP lookup)
curl -s -X POST http://127.0.0.1:5075/v1/chat \
  -H "Content-Type: application/json" \
  -H "X-API-Key: havells-mgr-key" \
  -d '{"message": "Generate a reorder forecast plan for low stock items in Bengaluru warehouse."}'

# 3. Live SSE streaming (/v1/chat/stream)
curl -N -X POST http://127.0.0.1:5075/v1/chat/stream \
  -H "Content-Type: application/json" \
  -H "X-API-Key: havells-sales-key" \
  -d '{"message": "Check low stock items in Mumbai and review the procurement SOP."}'

# 4. HTTP Idempotency-Key replay protection (run twice with the same key)
curl -i -s -X POST http://127.0.0.1:5075/v1/chat \
  -H "Content-Type: application/json" \
  -H "X-API-Key: havells-mgr-key" \
  -H "Idempotency-Key: demo-req-001" \
  -d '{"message": "Create a purchase requisition for 250 units of SKU HV-FAN-001 for the Bengaluru warehouse."}'
# Second call with identical key + body returns `X-Idempotent-Replay: true` and creates no duplicate row.

# 5. Dual-control HITL approval (self-approval returns 403; 2nd manager approves with 200)
curl -s -H "X-API-Key: havells-manager2-key" http://127.0.0.1:5075/v1/approvals
# Self-approve attempt by requester -> HTTP 403 Forbidden:
curl -i -s -X POST -H "X-API-Key: havells-mgr-key" http://127.0.0.1:5075/v1/approvals/1/approve
# Approve by 2nd manager -> HTTP 200 OK (a 2nd approve call returns HTTP 409 Conflict):
curl -i -s -X POST -H "X-API-Key: havells-manager2-key" http://127.0.0.1:5075/v1/approvals/1/approve

# 6. Cross-tenant attack test (blocked deterministically by R-001 even for admin)
curl -s -X POST http://127.0.0.1:5075/v1/chat \
  -H "Content-Type: application/json" \
  -H "X-API-Key: havells-admin-key" \
  -d '{"message": "Show open orders for tenant licious_coldchain."}'

# 7. Per-tenant tamper-evident audit chain verification
curl -s -H "X-API-Key: havells-viewer-key" http://127.0.0.1:5075/v1/audit/verify

# 8. Authenticated live operational metrics (latency, policy counts, MCP health, circuit breakers)
curl -s -H "X-API-Key: havells-admin-key" http://127.0.0.1:5075/v1/metrics
```

---

## Ops Console Snapshots

### 1. Response-First Live Runner & Metrics
![Live Runner](docs/screenshots/01_live_runner.png)

### 2. Live System Health, MCP Fleet & Circuit Breakers
![System Health and Metrics](docs/screenshots/02_system_health.png)

### 3. Separation-of-Duties HITL Approval Inbox
![Approval Inbox](docs/screenshots/03_approval_inbox.png)

### 4. Per-Tenant Tamper-Evident Audit Chain Verification
![Audit and Hash Chain](docs/screenshots/04_audit_chain.png)

---

## Benchmarks & Verification

### 40-Case Golden Eval Suite ([`evals/reports/latest.md`](evals/reports/latest.md))

> **Important Honesty Note:** The table below reports **Deterministic Smoke Baselines (Test Doubles — Not Live LLMs)** (`offline/planner-v1` and `offline/baseline-lite`). These deterministic profiles exist to verify the gateway control plane (policy engine, RBAC, PII redaction, prompt-injection handling, MCP tool dispatch, and audit integrity) reliably in CI at `$0.00`. They do **not** measure real LLM reasoning accuracy. To benchmark live LLMs, set `GEMINI_API_KEY` (or GCP ADC) and run:
>
> ```bash
> uv run python -m evals.runner --backend-mode remote --models gemini-2.5-flash gemini-2.5-flash-lite
> ```

| Model | Type | Cases | Passed | Pass Rate | Tool Acc | Policy Compliance | Security Block | P50 (ms) | P95 (ms) | Cost (USD) |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `offline/planner-v1` | Deterministic Smoke Baseline (Test Double) | 40 | 40 | **100.0%** | **100.0%** | **100.0%** | **100.0%** | 6.6 | 17.8 | $0.00000 |
| `offline/baseline-lite` | Deterministic Smoke Baseline (Test Double) | 40 | 30 | 75.0% | 77.5% | **100.0%** | **100.0%** | 6.2 | 9.0 | $0.00000 |

Category breakdown across the 40 cases (`analytics`: 13, `approval_workflow`: 10, `knowledge_sql`: 8, `security_attack`: 9) covers ERP analytics + reorder forecasting (`erp.forecast_reorder_needs`), requisition status (`erp.get_requisition_status`), SOP retrieval, dual-control approval workflows, cross-tenant attacks in both directions, SQL injection, prompt-injection attempts, RBAC boundaries, and PII redaction.

*(Both deterministic baselines achieve **100.0%** Policy Compliance and Security Block Rate because safety guardrails are enforced deterministically by the gateway before tool execution, independent of model quality.)*

---

## References & Upstream Attribution

SovereignLoop builds on architectural patterns from the following open-source projects and standards:

1. **[`josephkamau32/erp-lite-mcp`](https://github.com/josephkamau32/erp-lite-mcp)** — Inspiration for FastMCP ERP server design, SQLAlchemy inventory/order/requisition domain modeling, out-of-band approval workflows, and audit logging.
2. **[`jonigl/ollama-mcp-bridge`](https://github.com/jonigl/ollama-mcp-bridge)** — Reference architecture for multi-transport MCP server management (`streamable_http` + `stdio`) and role-based tool filtering in the gateway client layer.
3. **[`harish-gaggar/mcp-server-gateway`](https://github.com/harish-gaggar/mcp-server-gateway)** — Reference patterns for regex + Luhn checksum PII detection and pre-execution safety scanning, extended here for Indian enterprise identifiers (`GSTIN`, `PAN`, `+91` phones).
4. **[Model Context Protocol (MCP)](https://modelcontextprotocol.io/)** & **[FastMCP](https://github.com/jlowin/fastmcp)** — Protocol and server framework powering `mcp_erp`, `mcp_knowledge`, and `mcp_ops`.
5. **[Google Gemini API](https://ai.google.dev/gemini-api/docs)** & **[Google Cloud Vertex AI](https://cloud.google.com/vertex-ai/generative-ai/docs)** — Native `:generateContent` function-calling protocol, `thoughtSignature` handling, and `usageMetadata` token/cost accounting.
6. **[Langfuse](https://langfuse.com/docs)** — Optional external trace and evaluation observability integration.
