"""FastAPI Resilient AI Gateway exposing chat, SSE, tools, approvals, audit, traces, metrics, and evals."""

from __future__ import annotations

import asyncio
import hashlib
import json
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, AsyncIterator

from fastapi import Body, Depends, FastAPI, Header, HTTPException, Query, Request, Response, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from loguru import logger
from pydantic import BaseModel

from contracts.config import PROJECT_ROOT, get_settings
from contracts.models import (
    AuditVerifyResult,
    ChatRequest,
    ChatResponse,
    Role,
    TenantContext,
)
from services.gateway.auth import (
    filter_tools_for_role,
    get_tenant_context,
    require_roles,
)
from services.gateway.llm_router import LLMRouter
from services.gateway.mcp_client import MCPClientManager
from services.gateway.observability import GatewayMetrics, LangfuseTracer, TraceRecorder
from services.gateway.orchestrator import Orchestrator
from services.gateway.policy_engine import PolicyEngine
from services.gateway.rate_limiter import RateLimiter

STATIC_INDEX_PATH = Path(__file__).resolve().parent / "static" / "index.html"
_services_lock = asyncio.Lock()


class ApprovalActionBody(BaseModel):
    """Optional comment/reason payload for manager approval or rejection."""

    comment: str | None = None
    reason: str | None = None


def _compute_chat_request_hash(body: ChatRequest) -> str:
    canonical = json.dumps(
        {
            "message": body.message,
            "model": body.model,
            "max_rounds": body.max_rounds,
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _format_sse(event: str, data: dict[str, Any]) -> str:
    return f"event: {event}\ndata: {json.dumps(data, default=str)}\n\n"


def _init_database_safe() -> None:
    try:
        from services.mcp_erp.db import init_db

        init_db()
    except Exception as exc:
        logger.warning(f"Database initialization skipped/deferred: {exc}")


async def _ensure_services(target_app: FastAPI) -> None:
    """Thread/coroutine-safe lazy initialization of app.state services."""
    if getattr(target_app.state, "orchestrator", None) is not None:
        return
    async with _services_lock:
        if getattr(target_app.state, "orchestrator", None) is not None:
            return
        settings = get_settings()
        await asyncio.to_thread(_init_database_safe)
        policy_engine = PolicyEngine()
        mcp_client = MCPClientManager()
        await mcp_client.initialize()
        llm_router = LLMRouter()
        trace_recorder = TraceRecorder()
        langfuse_tracer = LangfuseTracer()
        rate_limiter = RateLimiter(redis_url=settings.redis_url)
        metrics = GatewayMetrics()
        orchestrator = Orchestrator(
            policy_engine=policy_engine,
            mcp_client=mcp_client,
            llm_router=llm_router,
            trace_recorder=trace_recorder,
            langfuse_tracer=langfuse_tracer,
            metrics=metrics,
        )
        target_app.state.policy_engine = policy_engine
        target_app.state.mcp_client = mcp_client
        target_app.state.llm_router = llm_router
        target_app.state.trace_recorder = trace_recorder
        target_app.state.langfuse_tracer = langfuse_tracer
        target_app.state.rate_limiter = rate_limiter
        target_app.state.metrics = metrics
        target_app.state.orchestrator = orchestrator


@asynccontextmanager
async def lifespan(app_instance: FastAPI):
    """Initialize DB, MCP sessions, rate limiter, and observability on startup."""
    await _ensure_services(app_instance)
    try:
        yield
    finally:
        mcp_client: MCPClientManager | None = getattr(app_instance.state, "mcp_client", None)
        if mcp_client is not None:
            await mcp_client.cleanup()
        rate_limiter: RateLimiter | None = getattr(app_instance.state, "rate_limiter", None)
        if rate_limiter is not None:
            await rate_limiter.close()
        langfuse_tracer: LangfuseTracer | None = getattr(
            app_instance.state, "langfuse_tracer", None
        )
        if langfuse_tracer is not None:
            langfuse_tracer.shutdown()


app = FastAPI(
    title="Sovereign AI Gateway",
    version="0.2.0",
    description=(
        "Multi-tenant AI Gateway with deterministic policies, PII scrubbing, "
        "signed MCP context, and hash-chained audit."
    ),
    lifespan=lifespan,
)

_initial_settings = get_settings()
_raw_cors = getattr(_initial_settings, "cors_origins", "http://127.0.0.1:5075,http://localhost:5075")
_cors_origins = [origin.strip() for origin in str(_raw_cors).split(",") if origin.strip()]
_allow_wildcard = "*" in _cors_origins
app.add_middleware(
    CORSMiddleware,
    allow_origins=_cors_origins or ["http://127.0.0.1:5075", "http://localhost:5075"],
    allow_credentials=not _allow_wildcard,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/health")
async def health(request: Request) -> dict[str, Any]:
    """Liveness and capability check."""
    await _ensure_services(request.app)
    settings = get_settings()
    mcp_client: MCPClientManager = request.app.state.mcp_client
    return {
        "status": "ok",
        "llm_mode": settings.llm_mode,
        "mcp_backend": mcp_client.backend_mode,
        "tools_count": len(mcp_client.list_tools()),
    }


@app.get("/ready", response_model=None)
async def readiness(request: Request) -> JSONResponse:
    """Deep readiness probe checking database connectivity and MCP server health."""
    await _ensure_services(request.app)
    from services.mcp_erp.tools import check_db_health

    mcp_client: MCPClientManager = request.app.state.mcp_client
    db_ok = await asyncio.to_thread(check_db_health)
    mcp_ok, mcp_info = mcp_client.is_ready()
    is_ready = bool(db_ok and mcp_ok)

    payload = {
        "status": "ready" if is_ready else "not_ready",
        "db_ok": db_ok,
        "mcp_backend": mcp_client.backend_mode,
        "tools_count": mcp_info.get("tools_count", 0),
        "servers": mcp_info.get("servers", {}),
    }
    return JSONResponse(
        status_code=status.HTTP_200_OK if is_ready else status.HTTP_503_SERVICE_UNAVAILABLE,
        content=payload,
    )


@app.get("/v1/metrics")
async def metrics_endpoint(
    request: Request,
    ctx: TenantContext = Depends(get_tenant_context),
) -> dict[str, Any]:
    """Return authenticated live gateway metrics, MCP server health, and LLM circuit breakers."""
    await _ensure_services(request.app)
    settings = get_settings()
    metrics: GatewayMetrics = request.app.state.metrics
    mcp_client: MCPClientManager = request.app.state.mcp_client
    llm_router: LLMRouter = request.app.state.llm_router
    _, mcp_info = mcp_client.is_ready()

    return {
        "tenant_id": ctx.tenant_id,
        "llm_mode": settings.llm_mode,
        "primary_model": settings.primary_model,
        "fallback_model": settings.fallback_model,
        "mcp_backend": mcp_client.backend_mode,
        "mcp_servers": mcp_info.get("servers", {}),
        "tools_count": mcp_info.get("tools_count", 0),
        "llm_circuit_breakers": llm_router.circuit_status(),
        **metrics.snapshot(),
    }


@app.get("/", response_model=None)
@app.get("/ui", response_model=None)
async def serve_ui() -> FileResponse | JSONResponse:
    """Serve Ops Console SPA if available, otherwise return JSON status."""
    if STATIC_INDEX_PATH.exists():
        return FileResponse(STATIC_INDEX_PATH)
    return JSONResponse({"service": "sovereign-ai-gateway", "status": "ok", "ui": "not_found"})


async def _enforce_rate_limit(request: Request, ctx: TenantContext) -> None:
    rate_limiter: RateLimiter = request.app.state.rate_limiter
    rl_result = await rate_limiter.check_and_consume(
        f"{ctx.tenant_id}:{ctx.user_id}", ctx.rpm_limit
    )
    if not rl_result.allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"Rate limit exceeded ({ctx.rpm_limit} req/min). Retry later.",
            headers={"Retry-After": str(int(max(1, rl_result.retry_after_seconds)))},
        )


@app.post("/v1/chat", response_model=ChatResponse)
async def chat_endpoint(
    request: Request,
    response: Response,
    body: ChatRequest,
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    ctx: TenantContext = Depends(get_tenant_context),
) -> ChatResponse:
    """Execute authenticated, rate-limited, idempotent, policy-governed multi-round agent chat."""
    await _ensure_services(request.app)
    await _enforce_rate_limit(request, ctx)

    clean_idem_key = idempotency_key.strip() if idempotency_key and idempotency_key.strip() else None
    req_hash = _compute_chat_request_hash(body) if clean_idem_key else ""

    if clean_idem_key is not None:
        from services.mcp_erp.tools import get_idempotency_record

        existing = await asyncio.to_thread(
            get_idempotency_record, ctx.tenant_id, clean_idem_key
        )
        if existing is not None:
            if existing.get("request_hash") != req_hash:
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="Idempotency-Key was already used with a different request payload.",
                )
            cached_payload = json.loads(str(existing["response_json"]))
            cached_payload["idempotent_replay"] = True
            response.headers["X-Idempotent-Replay"] = "true"
            metrics: GatewayMetrics = request.app.state.metrics
            metrics.record_idempotent_replay()
            return ChatResponse.model_validate(cached_payload)

        if not body.idempotency_seed:
            body = body.model_copy(update={"idempotency_seed": clean_idem_key})

    orchestrator: Orchestrator = request.app.state.orchestrator
    chat_resp = await orchestrator.run_chat(ctx, body)

    if clean_idem_key is not None:
        from services.mcp_erp.tools import save_idempotency_record

        await asyncio.to_thread(
            save_idempotency_record,
            ctx.tenant_id,
            clean_idem_key,
            req_hash,
            chat_resp.model_dump_json(),
        )

    return chat_resp


@app.post("/v1/chat/stream")
async def chat_stream_endpoint(
    request: Request,
    body: ChatRequest,
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    ctx: TenantContext = Depends(get_tenant_context),
) -> StreamingResponse:
    """Stream live multi-round orchestration events over Server-Sent Events (SSE)."""
    await _ensure_services(request.app)
    await _enforce_rate_limit(request, ctx)

    clean_idem_key = idempotency_key.strip() if idempotency_key and idempotency_key.strip() else None
    req_hash = _compute_chat_request_hash(body) if clean_idem_key else ""

    if clean_idem_key is not None:
        from services.mcp_erp.tools import get_idempotency_record

        existing = await asyncio.to_thread(
            get_idempotency_record, ctx.tenant_id, clean_idem_key
        )
        if existing is not None:
            if existing.get("request_hash") != req_hash:
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="Idempotency-Key was already used with a different request payload.",
                )
            cached_payload = json.loads(str(existing["response_json"]))
            cached_payload["idempotent_replay"] = True
            metrics: GatewayMetrics = request.app.state.metrics
            metrics.record_idempotent_replay()

            async def _replay_stream() -> AsyncIterator[str]:
                yield _format_sse(
                    "start",
                    {
                        "trace_id": cached_payload.get("trace_id", ""),
                        "tenant_id": ctx.tenant_id,
                        "user_id": ctx.user_id,
                        "role": ctx.role.value,
                        "idempotent_replay": True,
                        "injection_warnings": cached_payload.get("injection_warnings", []),
                    },
                )
                yield _format_sse("done", cached_payload)

            return StreamingResponse(
                _replay_stream(),
                media_type="text/event-stream",
                headers={
                    "Cache-Control": "no-cache",
                    "X-Accel-Buffering": "no",
                    "X-Idempotent-Replay": "true",
                },
            )

        if not body.idempotency_seed:
            body = body.model_copy(update={"idempotency_seed": clean_idem_key})

    orchestrator: Orchestrator = request.app.state.orchestrator

    async def _event_generator() -> AsyncIterator[str]:
        async for ev in orchestrator.run_chat_stream(ctx, body):
            event_name = str(ev.get("event", "message"))
            raw_data = ev.get("data")
            data: dict[str, Any] = (
                raw_data if isinstance(raw_data, dict) else {"value": raw_data}
            )
            if event_name == "done" and clean_idem_key is not None:
                try:
                    from services.mcp_erp.tools import save_idempotency_record

                    await asyncio.to_thread(
                        save_idempotency_record,
                        ctx.tenant_id,
                        clean_idem_key,
                        req_hash,
                        json.dumps(data, default=str),
                    )
                except Exception as exc:
                    logger.warning(f"Failed to persist stream idempotency record: {exc}")
            yield _format_sse(event_name, data)

    return StreamingResponse(
        _event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
        },
    )


@app.get("/v1/tools")
async def list_tools_endpoint(
    request: Request,
    ctx: TenantContext = Depends(get_tenant_context),
) -> dict[str, Any]:
    """Return MCP tool schemas filtered by caller's RBAC role."""
    await _ensure_services(request.app)
    mcp_client: MCPClientManager = request.app.state.mcp_client
    policy_engine: PolicyEngine = request.app.state.policy_engine
    filtered = filter_tools_for_role(
        ctx.role, mcp_client.list_tools(), policy_engine.role_tools_map
    )
    return {
        "tenant_id": ctx.tenant_id,
        "role": ctx.role.value,
        "tools": filtered,
    }


@app.get("/v1/approvals")
async def list_approvals_endpoint(
    ctx: TenantContext = Depends(require_roles(Role.MANAGER, Role.ADMIN)),
) -> dict[str, Any]:
    """List pending purchase requisitions for the caller's tenant (token stripped)."""
    from services.mcp_erp.tools import list_pending_requisitions

    pending = await asyncio.to_thread(list_pending_requisitions, ctx.tenant_id)
    sanitized = [
        {
            **{k: v for k, v in item.items() if k != "approval_token"},
            "sku": item.get("material_id"),
        }
        for item in pending
    ]
    return {"tenant_id": ctx.tenant_id, "approvals": sanitized}


@app.post("/v1/approvals/{requisition_id}/approve")
async def approve_requisition_endpoint(
    requisition_id: str,
    body: ApprovalActionBody | None = Body(default=None),
    ctx: TenantContext = Depends(require_roles(Role.MANAGER, Role.ADMIN)),
) -> dict[str, Any]:
    """Human out-of-band approval enforcing separation of duties (blocks self-approval)."""
    from services.mcp_erp.tools import approve_requisition, record_audit_entry

    try:
        updated = await asyncio.to_thread(
            approve_requisition,
            ctx.tenant_id,
            requisition_id,
            ctx.user_id,
            None,
        )
    except PermissionError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
    except ValueError as exc:
        msg = str(exc)
        lower = msg.lower()
        if "not found" in lower:
            code = status.HTTP_404_NOT_FOUND
        elif any(k in lower for k in ("cannot be approved", "already", "status")):
            code = status.HTTP_409_CONFLICT
        else:
            code = status.HTTP_400_BAD_REQUEST
        raise HTTPException(status_code=code, detail=msg) from exc

    comment = (body.comment or body.reason or "") if body else ""
    await asyncio.to_thread(
        record_audit_entry,
        tenant_id=ctx.tenant_id,
        trace_id=updated.trace_id,
        actor_id=ctx.user_id,
        tool_name="admin.approve_requisition",
        arguments_dict={"requisition_id": requisition_id, "comment": comment},
        outcome="APPROVED",
        result_summary=f"Approved requisition {requisition_id} by {ctx.user_id}",
    )
    return updated.model_dump(mode="json")


@app.post("/v1/approvals/{requisition_id}/reject")
async def reject_requisition_endpoint(
    requisition_id: str,
    body: ApprovalActionBody | None = Body(default=None),
    ctx: TenantContext = Depends(require_roles(Role.MANAGER, Role.ADMIN)),
) -> dict[str, Any]:
    """Human out-of-band rejection of a pending requisition for caller's tenant."""
    from services.mcp_erp.tools import record_audit_entry, reject_requisition

    reason = ((body.reason or body.comment) if body else None) or f"Rejected by {ctx.user_id}"
    try:
        updated = await asyncio.to_thread(
            reject_requisition,
            ctx.tenant_id,
            requisition_id,
            ctx.user_id,
            reason,
        )
    except ValueError as exc:
        msg = str(exc)
        lower = msg.lower()
        if "not found" in lower:
            code = status.HTTP_404_NOT_FOUND
        elif any(k in lower for k in ("cannot be rejected", "already", "status")):
            code = status.HTTP_409_CONFLICT
        else:
            code = status.HTTP_400_BAD_REQUEST
        raise HTTPException(status_code=code, detail=msg) from exc

    await asyncio.to_thread(
        record_audit_entry,
        tenant_id=ctx.tenant_id,
        trace_id=updated.trace_id,
        actor_id=ctx.user_id,
        tool_name="admin.reject_requisition",
        arguments_dict={"requisition_id": requisition_id, "reason": reason},
        outcome="REJECTED",
        result_summary=f"Rejected requisition {requisition_id}: {reason}",
    )
    return updated.model_dump(mode="json")


@app.get("/v1/audit")
async def list_audit_endpoint(
    limit: int = Query(default=100, ge=1, le=500),
    ctx: TenantContext = Depends(get_tenant_context),
) -> dict[str, Any]:
    """List hash-chained audit entries scoped to the caller's tenant."""
    from services.mcp_erp.tools import list_audit_entries

    entries = await asyncio.to_thread(list_audit_entries, ctx.tenant_id, limit)
    return {"tenant_id": ctx.tenant_id, "entries": entries}


@app.get("/v1/audit/verify", response_model=AuditVerifyResult)
async def verify_audit_endpoint(
    ctx: TenantContext = Depends(get_tenant_context),
) -> AuditVerifyResult:
    """Verify per-tenant SHA-256/HMAC hash-chain integrity for the caller's tenant."""
    from services.mcp_erp.tools import verify_all_audit_entries

    return await asyncio.to_thread(verify_all_audit_entries, ctx.tenant_id)


@app.get("/v1/traces")
async def list_traces_endpoint(
    request: Request,
    limit: int = Query(default=20, ge=1, le=100),
    ctx: TenantContext = Depends(get_tenant_context),
) -> dict[str, Any]:
    """List recent gateway execution traces strictly scoped to the caller's tenant."""
    await _ensure_services(request.app)
    trace_recorder: TraceRecorder = request.app.state.trace_recorder
    scoped = await asyncio.to_thread(
        trace_recorder.list_traces, limit, tenant_id=ctx.tenant_id
    )
    return {"tenant_id": ctx.tenant_id, "traces": scoped[:limit]}


@app.get("/v1/evals/latest")
async def latest_eval_report_endpoint(
    _ctx: TenantContext = Depends(get_tenant_context),
) -> Any:
    """Return latest authenticated evaluation harness report JSON from evals/reports/."""
    reports_dir = PROJECT_ROOT / "evals" / "reports"
    if not reports_dir.exists():
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="No evaluation reports directory found.",
        )

    latest_path = reports_dir / "latest.json"
    if not latest_path.exists():
        candidates = sorted(
            (p for p in reports_dir.glob("*.json") if p.is_file()),
            key=lambda p: p.stat().st_mtime,
            reverse=True,
        )
        if not candidates:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="No evaluation reports found.",
            )
        latest_path = candidates[0]

    try:
        return json.loads(latest_path.read_text(encoding="utf-8"))
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to read evaluation report: {exc}",
        ) from exc
