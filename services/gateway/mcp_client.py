"""MCP client manager supporting remote Streamable HTTP/SSE/stdio and in-process backends."""

from __future__ import annotations

import asyncio
import importlib
import inspect
import json
import os
import re
import sys
import threading
import uuid
from collections import defaultdict, deque
from contextlib import AsyncExitStack
from contextvars import ContextVar, Token
from pathlib import Path
from typing import Any, Callable, Generator

import httpx
from loguru import logger
from mcp import ClientSession, StdioServerParameters
from mcp.client.sse import sse_client
from mcp.client.stdio import stdio_client
from mcp.client.streamable_http import streamablehttp_client
from pydantic import BaseModel

from contracts.config import PROJECT_ROOT, get_settings
from contracts.models import TenantContext

_outbound_tenant_context: ContextVar[tuple[TenantContext, str] | None] = ContextVar(
    "outbound_tenant_context", default=None
)


def set_outbound_tenant_context(
    ctx: TenantContext, trace_id: str = ""
) -> Token[tuple[TenantContext, str] | None]:
    """Bind caller TenantContext + trace_id for outbound signed MCP HTTP headers."""
    return _outbound_tenant_context.set((ctx, trace_id))


def reset_outbound_tenant_context(token: Token[tuple[TenantContext, str] | None]) -> None:
    """Restore previous outbound tenant context."""
    _outbound_tenant_context.reset(token)


def _canonical_args_key(arguments: dict[str, Any]) -> str:
    """Produce a stable JSON fingerprint for matching outbound tools/call POST bodies."""
    cleaned = {k: v for k, v in arguments.items() if v is not None}
    return json.dumps(cleaned, sort_keys=True, separators=(",", ":"), default=str)


class SovereignTenantContextAuth(httpx.Auth):
    """Injects a freshly signed `X-Sovereign-Context` header on every outbound MCP HTTP request.

    Because `mcp.client.streamable_http` dispatches POST requests from a background AnyIO
    `post_writer` task spawned at `initialize()` time, caller-task `ContextVar` values are
    not directly visible inside `auth_flow()`. `MCPClientManager.call_tool()` registers the
    caller's authenticated `(TenantContext, trace_id)` keyed by `(tool_name, canonical_args)`
    for the duration of the call; `auth_flow()` pops the matching caller context from the
    outgoing JSON-RPC `tools/call` payload (never trusting payload `tenant_id` directly).
    """

    requires_request_body = True

    def __init__(self, server_name: str = "default") -> None:
        self.server_name = server_name
        self._lock = threading.Lock()
        self._pending: dict[tuple[str, str], deque[tuple[str, TenantContext, str]]] = defaultdict(
            deque
        )

    def register_call(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        ctx: TenantContext,
        trace_id: str,
    ) -> str:
        """Associate an in-flight `tools/call` invocation with the caller's TenantContext."""
        ticket_id = uuid.uuid4().hex
        key = (tool_name, _canonical_args_key(arguments))
        with self._lock:
            self._pending[key].append((ticket_id, ctx, trace_id))
        return ticket_id

    def unregister_call(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        ticket_id: str,
    ) -> None:
        """Remove an unconsumed registration if a call fails before HTTP dispatch."""
        key = (tool_name, _canonical_args_key(arguments))
        with self._lock:
            queue = self._pending.get(key)
            if not queue:
                return
            for idx, item in enumerate(queue):
                if item[0] == ticket_id:
                    del queue[idx]
                    break
            if not queue:
                self._pending.pop(key, None)

    def _consume_for_request(self, request: httpx.Request) -> tuple[TenantContext, str] | None:
        """Match an outgoing JSON-RPC `tools/call` POST body to its registered caller context."""
        raw_body = request.content
        if not raw_body:
            return None
        try:
            payload = json.loads(raw_body.decode("utf-8"))
        except Exception:
            return None
        if not isinstance(payload, dict) or payload.get("method") != "tools/call":
            return None
        params = payload.get("params")
        if not isinstance(params, dict):
            return None
        tool_name = str(params.get("name") or "")
        raw_args = params.get("arguments")
        args_dict = raw_args if isinstance(raw_args, dict) else {}
        key = (tool_name, _canonical_args_key(args_dict))
        with self._lock:
            queue = self._pending.get(key)
            if not queue:
                return None
            _, ctx, trace_id = queue.popleft()
            if not queue:
                self._pending.pop(key, None)
            return ctx, trace_id

    def auth_flow(self, request: httpx.Request) -> Generator[httpx.Request, httpx.Response, None]:
        settings = get_settings()
        secret = str(
            getattr(settings, "effective_context_secret", "") or settings.mcp_api_key
        )
        bound = _outbound_tenant_context.get() or self._consume_for_request(request)
        try:
            from contracts.tenant_auth import HEADER_NAME, sign_tenant_context

            if bound is not None:
                ctx, trace_id = bound
                token = sign_tenant_context(
                    tenant_id=ctx.tenant_id,
                    user_id=ctx.user_id,
                    role=ctx.role.value,
                    secret=secret,
                    trace_id=trace_id,
                )
            else:
                # Non-tenant bootstrap token for MCP initialize / tools/list / SSE handshake.
                # Any tool invocation without a real caller context fails enforce_mcp_tenant.
                token = sign_tenant_context(
                    tenant_id="_gateway_discovery",
                    user_id="gateway",
                    role="system",
                    secret=secret,
                    trace_id="mcp-discovery",
                )
            request.headers[HEADER_NAME] = token
        except Exception as exc:
            logger.debug(f"Unable to sign X-Sovereign-Context header: {exc}")
        yield request


INPROCESS_TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "type": "function",
        "server": "erp",
        "original_name": "get_open_orders",
        "function": {
            "name": "erp.get_open_orders",
            "description": (
                "List open sales orders for the authenticated tenant, "
                "optionally filtered by status or city."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "tenant_id": {"type": "string", "description": "Tenant identifier"},
                    "status": {
                        "type": "string",
                        "description": "Order status filter (e.g. open, pending)",
                    },
                    "city": {"type": "string", "description": "Optional city filter"},
                    "limit": {
                        "type": "integer",
                        "description": "Maximum rows to return",
                        "default": 20,
                    },
                },
                "required": ["tenant_id"],
            },
        },
    },
    {
        "type": "function",
        "server": "erp",
        "original_name": "get_sales_summary",
        "function": {
            "name": "erp.get_sales_summary",
            "description": "Get aggregated sales order counts and revenue breakdown for the tenant.",
            "parameters": {
                "type": "object",
                "properties": {
                    "tenant_id": {"type": "string", "description": "Tenant identifier"},
                    "group_by": {
                        "type": "string",
                        "enum": ["city", "status"],
                        "default": "city",
                    },
                },
                "required": ["tenant_id"],
            },
        },
    },
    {
        "type": "function",
        "server": "erp",
        "original_name": "check_inventory",
        "function": {
            "name": "erp.check_inventory",
            "description": "Check current stock levels and reorder thresholds for a SKU or warehouse.",
            "parameters": {
                "type": "object",
                "properties": {
                    "tenant_id": {"type": "string", "description": "Tenant identifier"},
                    "material_id": {"type": "string", "description": "Material / SKU code"},
                    "city": {"type": "string", "description": "Optional city filter"},
                },
                "required": ["tenant_id"],
            },
        },
    },
    {
        "type": "function",
        "server": "erp",
        "original_name": "get_low_stock_items",
        "function": {
            "name": "erp.get_low_stock_items",
            "description": "Return inventory items currently at or below their reorder point.",
            "parameters": {
                "type": "object",
                "properties": {
                    "tenant_id": {"type": "string", "description": "Tenant identifier"},
                    "city": {"type": "string", "description": "Optional city/warehouse filter"},
                },
                "required": ["tenant_id"],
            },
        },
    },
    {
        "type": "function",
        "server": "erp",
        "original_name": "list_distributors",
        "function": {
            "name": "erp.list_distributors",
            "description": (
                "List tenant-scoped distributors ranked by credit limit descending, "
                "optionally filtered by city (gateway scrubs PII fields before LLM sees them)."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "tenant_id": {"type": "string", "description": "Tenant identifier"},
                    "city": {"type": "string", "description": "Optional city filter"},
                    "limit": {"type": "integer", "description": "Max rows to return", "default": 10},
                },
                "required": ["tenant_id"],
            },
        },
    },
    {
        "type": "function",
        "server": "erp",
        "original_name": "get_distributor_profile",
        "function": {
            "name": "erp.get_distributor_profile",
            "description": (
                "Fetch distributor profile details "
                "(gateway scrubs PII fields before LLM sees them)."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "tenant_id": {"type": "string", "description": "Tenant identifier"},
                    "distributor_id": {"type": "string", "description": "Optional distributor ID"},
                    "city": {"type": "string", "description": "Optional city filter"},
                    "name": {"type": "string", "description": "Optional distributor name search"},
                },
                "required": ["tenant_id"],
            },
        },
    },
    {
        "type": "function",
        "server": "erp",
        "original_name": "get_requisition_status",
        "function": {
            "name": "erp.get_requisition_status",
            "description": (
                "Check status of purchase requisitions (pending, approved, rejected) for the tenant."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "tenant_id": {"type": "string", "description": "Tenant identifier"},
                    "requisition_id": {
                        "type": "string",
                        "description": "Optional specific requisition ID",
                    },
                    "status": {
                        "type": "string",
                        "description": "Optional status filter (pending_approval, approved, rejected)",
                    },
                    "limit": {
                        "type": "integer",
                        "description": "Maximum rows to return",
                        "default": 20,
                    },
                },
                "required": ["tenant_id"],
            },
        },
    },
    {
        "type": "function",
        "server": "erp",
        "original_name": "forecast_reorder_needs",
        "function": {
            "name": "erp.forecast_reorder_needs",
            "description": (
                "Forecast inventory reorder deficits, recommended reorder quantities, "
                "estimated procurement cost, and urgency."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "tenant_id": {"type": "string", "description": "Tenant identifier"},
                    "city": {"type": "string", "description": "Optional city/warehouse filter"},
                    "lead_time_days": {
                        "type": "integer",
                        "description": "Supplier lead time in days",
                        "default": 14,
                    },
                },
                "required": ["tenant_id"],
            },
        },
    },
    {
        "type": "function",
        "server": "erp",
        "original_name": "create_requisition",
        "function": {
            "name": "erp.create_requisition",
            "description": (
                "Create a purchase requisition in pending_approval status "
                "(requires human sign-off)."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "tenant_id": {"type": "string", "description": "Tenant identifier"},
                    "material_id": {"type": "string", "description": "Material / SKU code"},
                    "quantity": {"type": "integer", "minimum": 1, "description": "Order quantity"},
                    "requested_by": {"type": "string", "description": "Requesting user ID"},
                    "city": {"type": "string", "description": "Target warehouse/city"},
                    "idempotency_key": {
                        "type": "string",
                        "description": "Deterministic idempotency key",
                    },
                    "trace_id": {"type": "string", "description": "Gateway trace ID"},
                },
                "required": ["tenant_id", "material_id", "quantity"],
            },
        },
    },
    {
        "type": "function",
        "server": "knowledge",
        "original_name": "search_sops",
        "function": {
            "name": "knowledge.search_sops",
            "description": (
                "Search enterprise Standard Operating Procedures (SOPs) "
                "using BM25/keyword search."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "query": {"type": "string", "description": "Search query string"},
                    "tenant_id": {"type": "string", "description": "Optional tenant scope"},
                    "top_k": {
                        "type": "integer",
                        "default": 3,
                        "description": "Max chunks to return",
                    },
                },
                "required": ["query"],
            },
        },
    },
    {
        "type": "function",
        "server": "knowledge",
        "original_name": "get_sop_document",
        "function": {
            "name": "knowledge.get_sop_document",
            "description": "Retrieve the full text of a specific SOP document by document ID or filename.",
            "parameters": {
                "type": "object",
                "properties": {
                    "doc_id": {"type": "string", "description": "SOP document ID or filename"},
                    "tenant_id": {"type": "string", "description": "Optional tenant scope"},
                },
                "required": ["doc_id"],
            },
        },
    },
    {
        "type": "function",
        "server": "ops",
        "original_name": "create_escalation_ticket",
        "function": {
            "name": "ops.create_escalation_ticket",
            "description": "Create an operational escalation ticket for delayed shipments or SLA breaches.",
            "parameters": {
                "type": "object",
                "properties": {
                    "tenant_id": {"type": "string", "description": "Tenant identifier"},
                    "title": {"type": "string", "description": "Short ticket title"},
                    "severity": {
                        "type": "string",
                        "enum": ["low", "medium", "high", "critical"],
                        "default": "high",
                    },
                    "related_id": {"type": "string", "description": "Related order, SKU, or hub"},
                    "idempotency_key": {
                        "type": "string",
                        "description": "Deterministic idempotency key",
                    },
                },
                "required": ["tenant_id", "title"],
            },
        },
    },
    {
        "type": "function",
        "server": "ops",
        "original_name": "list_tickets",
        "function": {
            "name": "ops.list_tickets",
            "description": "List operational escalation tickets for the tenant.",
            "parameters": {
                "type": "object",
                "properties": {
                    "tenant_id": {"type": "string", "description": "Tenant identifier"},
                    "status": {"type": "string", "description": "Optional status filter"},
                    "limit": {"type": "integer", "default": 20},
                },
                "required": ["tenant_id"],
            },
        },
    },
    {
        "type": "function",
        "server": "ops",
        "original_name": "send_ops_alert",
        "function": {
            "name": "ops.send_ops_alert",
            "description": "Send an operational alert notification (manager/admin only).",
            "parameters": {
                "type": "object",
                "properties": {
                    "tenant_id": {"type": "string", "description": "Tenant identifier"},
                    "title": {"type": "string", "description": "Alert subject"},
                    "severity": {"type": "string", "default": "high"},
                    "related_id": {"type": "string", "default": ""},
                    "idempotency_key": {
                        "type": "string",
                        "description": "Deterministic idempotency key",
                    },
                },
                "required": ["tenant_id", "title"],
            },
        },
    },
]

_INPROCESS_TOOL_INDEX: dict[str, dict[str, Any]] = {
    t["function"]["name"]: t for t in INPROCESS_TOOL_DEFINITIONS
}


def _serialize_result(value: Any) -> str:
    """Normalize arbitrary Python/Pydantic tool results into a JSON string."""
    if isinstance(value, str):
        return value
    if isinstance(value, BaseModel):
        return json.dumps(value.model_dump(mode="json"), default=str)
    if isinstance(value, list):
        items = [
            v.model_dump(mode="json") if isinstance(v, BaseModel) else v for v in value
        ]
        return json.dumps(items, default=str)
    return json.dumps(value, default=str)


def _expand_env_vars(value: str, env_overrides: dict[str, str]) -> str:
    """Expand ${workspaceFolder} and ${env:VAR} placeholders in config strings."""
    resolved = value.replace("${workspaceFolder}", str(PROJECT_ROOT))
    for var_name in re.findall(r"\$\{env:([^}]+)\}", resolved):
        env_val = os.getenv(var_name)
        if env_val is None or env_val == "":
            env_val = env_overrides.get(var_name, "")
        resolved = resolved.replace(f"${{env:{var_name}}}", env_val)
    return resolved


def _expand_dict(data: dict[str, Any], env_overrides: dict[str, str]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in data.items():
        if isinstance(v, str):
            out[k] = _expand_env_vars(v, env_overrides)
        elif isinstance(v, dict):
            out[k] = _expand_dict(v, env_overrides)
        elif isinstance(v, list):
            out[k] = [
                _expand_env_vars(item, env_overrides) if isinstance(item, str) else item
                for item in v
            ]
        else:
            out[k] = v
    return out


class InProcessMCPBackend:
    """Direct in-process dispatcher to services/mcp_erp, mcp_knowledge, and mcp_ops."""

    _SERVER_MODULES: dict[str, str] = {
        "erp": "services.mcp_erp.tools",
        "knowledge": "services.mcp_knowledge.search",
        "ops": "services.mcp_ops.tools",
    }

    _TOOL_FN_ALIASES: dict[str, str] = {
        "erp.get_open_orders": "get_open_sales_orders",
        "erp.check_inventory": "check_inventory_level",
        "erp.get_low_stock_items": "list_low_stock_items",
        "erp.create_requisition": "create_purchase_requisition",
    }

    def __init__(self) -> None:
        self._overrides: dict[str, Callable[..., Any]] = {}

    def register_handler(self, tool_name: str, handler: Callable[..., Any]) -> None:
        """Register a custom callable handler (useful for isolated unit tests)."""
        self._overrides[tool_name] = handler

    def list_tools(self) -> list[dict[str, Any]]:
        """Return deep copies of canonical in-process tool definitions."""
        return json.loads(json.dumps(INPROCESS_TOOL_DEFINITIONS))

    def _resolve_handler(self, server_name: str, original_name: str) -> Callable[..., Any]:
        full_name = f"{server_name}.{original_name}"
        if full_name in self._overrides:
            return self._overrides[full_name]
        module_path = self._SERVER_MODULES.get(server_name)
        if not module_path:
            raise ValueError(f"Unknown MCP server '{server_name}'")
        module = importlib.import_module(module_path)
        fn_name = self._TOOL_FN_ALIASES.get(full_name, original_name)
        handler = getattr(module, fn_name, None) or getattr(module, original_name, None)
        if handler is None or not callable(handler):
            raise RuntimeError(
                f"Tool handler '{fn_name}' not found in '{module_path}'."
            )
        return handler

    @staticmethod
    def _adapt_arguments(handler: Callable[..., Any], arguments: dict[str, Any]) -> dict[str, Any]:
        """Adapt common alias keys and filter kwargs to match target function signature."""
        args = dict(arguments)
        sig = inspect.signature(handler)
        params = sig.parameters
        has_var_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())

        alias_pairs = [
            ("sku", "material_id"),
            ("material_id", "sku"),
            ("warehouse", "city"),
            ("city", "warehouse"),
            ("sop_id", "doc_id"),
            ("doc_id", "sop_id"),
            ("filename", "doc_id"),
            ("doc_id", "filename"),
            ("description", "related_id"),
            ("message", "title"),
            ("title", "message"),
        ]
        for src, dst in alias_pairs:
            if src in args and dst not in args and dst in params:
                args[dst] = args[src]

        if has_var_kw:
            return args
        return {k: v for k, v in args.items() if k in params}

    @staticmethod
    def _resolve_default_distributor_id(
        tenant_id: str, city: str | None = None, name: str | None = None
    ) -> str | None:
        """Resolve a distributor_id when caller filters by tenant/city without ID."""
        try:
            from sqlalchemy import func

            from services.mcp_erp.db import SessionLocal
            from services.mcp_erp.models import Distributor

            with SessionLocal() as db:
                query = db.query(Distributor).filter(Distributor.tenant_id == tenant_id)
                if city and city.strip():
                    city_q = query.filter(func.lower(Distributor.city) == city.strip().lower())
                    match = city_q.order_by(Distributor.credit_limit.desc()).first()
                    if match:
                        return match.distributor_id
                if name and name.strip():
                    name_q = query.filter(Distributor.name.ilike(f"%{name.strip()}%"))
                    match = name_q.first()
                    if match:
                        return match.distributor_id
                first = query.order_by(Distributor.credit_limit.desc()).first()
                return first.distributor_id if first else None
        except Exception:
            return None

    async def call_tool(self, tool_name: str, arguments: dict[str, Any]) -> str:
        """Invoke the in-process tool handler and return serialized text/JSON."""
        tool_info = _INPROCESS_TOOL_INDEX.get(tool_name)
        if tool_info is None:
            raise ValueError(f"Tool '{tool_name}' is not registered in InProcessMCPBackend.")
        server_name = str(tool_info["server"])
        original_name = str(tool_info["original_name"])
        handler = self._resolve_handler(server_name, original_name)

        enriched_args = dict(arguments)
        if tool_name == "ops.send_ops_alert":
            enriched_args.setdefault("channel", "ops-general")
        if (
            tool_name == "erp.get_distributor_profile"
            and not enriched_args.get("distributor_id")
            and enriched_args.get("tenant_id")
            and "erp.get_distributor_profile" not in self._overrides
        ):
            resolved_id = await asyncio.to_thread(
                self._resolve_default_distributor_id,
                str(enriched_args["tenant_id"]),
                enriched_args.get("city"),
                enriched_args.get("name"),
            )
            if resolved_id:
                enriched_args["distributor_id"] = resolved_id

        adapted_args = self._adapt_arguments(handler, enriched_args)

        if inspect.iscoroutinefunction(handler):
            result = await handler(**adapted_args)
        else:
            result = await asyncio.to_thread(handler, **adapted_args)
            if inspect.isawaitable(result):
                result = await result
        return _serialize_result(result)


class MCPClientManager:
    """Manages MCP tool discovery and invocation across remote or in-process backends."""

    def __init__(
        self,
        backend_mode: str | None = None,
        config_path: str | Path | None = None,
    ) -> None:
        settings = get_settings()
        raw_mode = (
            backend_mode
            or os.getenv("MCP_BACKEND_MODE")
            or str(getattr(settings, "mcp_backend_mode", "inprocess") or "inprocess")
        )
        self.backend_mode = raw_mode.strip().lower()
        self.config_path = Path(config_path or settings.mcp_servers_config_path)
        self.sessions: dict[str, ClientSession] = {}
        self.all_tools: list[dict[str, Any]] = []
        self._tool_index: dict[str, dict[str, Any]] = {}
        self._server_configs: dict[str, dict[str, Any]] = {}
        self._server_stacks: dict[str, AsyncExitStack] = {}
        self._reconnect_locks: dict[str, asyncio.Lock] = {}
        self._server_auths: dict[str, SovereignTenantContextAuth] = {}
        self.server_status: dict[str, dict[str, Any]] = {}
        self.inprocess = InProcessMCPBackend()
        self._initialized = False

    def _rebuild_tool_index(self) -> None:
        self._tool_index = {t["function"]["name"]: t for t in self.all_tools}

    async def initialize(self) -> None:
        """Initialize configured backend (inprocess or remote MCP servers)."""
        if self._initialized:
            return
        if self.backend_mode == "inprocess":
            self.all_tools = self.inprocess.list_tools()
            self._rebuild_tool_index()
            counts: dict[str, int] = {}
            for tool in self.all_tools:
                srv = str(tool.get("server", "unknown"))
                counts[srv] = counts.get(srv, 0) + 1
            self.server_status = {
                srv: {
                    "connected": True,
                    "tool_count": count,
                    "last_error": None,
                    "transport": "inprocess",
                }
                for srv, count in counts.items()
            }
            self._initialized = True
            logger.info(
                f"MCPClientManager initialized in 'inprocess' mode with {len(self.all_tools)} tools."
            )
            return

        await self.load_servers(str(self.config_path))
        self._initialized = True

    async def load_servers(self, config_path: str) -> None:
        """Load and connect to remote MCP servers from configs/mcp_servers.json."""
        path = Path(config_path)
        if not path.exists():
            raise FileNotFoundError(f"MCP servers config not found: {path}")
        config = json.loads(path.read_text(encoding="utf-8"))
        servers = config.get("mcpServers")
        if not isinstance(servers, dict):
            raise ValueError(f"Config '{path}' missing 'mcpServers' object.")

        settings = get_settings()
        env_overrides = {
            "ERP_MCP_URL": settings.erp_mcp_url,
            "KNOWLEDGE_MCP_URL": settings.knowledge_mcp_url,
            "MCP_API_KEY": settings.mcp_api_key,
            "DATABASE_URL": settings.database_url,
            "PYTHON_EXECUTABLE": sys.executable,
        }

        for name, raw_cfg in servers.items():
            resolved = _expand_dict(dict(raw_cfg), env_overrides)
            srv_name = str(name)
            self._server_configs[srv_name] = resolved
            self._reconnect_locks.setdefault(srv_name, asyncio.Lock())
            await self._connect_server(srv_name, resolved)

    @staticmethod
    def _infer_transport_name(config: dict[str, Any]) -> str:
        transport_type = str(config.get("transport", "")).lower()
        if "command" in config or transport_type == "stdio":
            return "stdio"
        url = str(config.get("url", ""))
        if transport_type == "sse" or url.rstrip("/").endswith("/sse"):
            return "sse"
        return "streamable_http"

    async def _connect_server(self, name: str, config: dict[str, Any]) -> bool:
        """Connect to one remote MCP server over stdio, sse, or streamable_http."""
        transport_name = self._infer_transport_name(config)
        server_stack = AsyncExitStack()
        try:
            if transport_name == "stdio":
                env = dict(os.environ)
                env.update({str(k): str(v) for k, v in (config.get("env") or {}).items()})
                params = StdioServerParameters(
                    command=str(config["command"]),
                    args=[str(a) for a in config.get("args", [])],
                    env=env,
                    cwd=str(config.get("cwd") or PROJECT_ROOT),
                )
                read, write = await server_stack.enter_async_context(stdio_client(params))
            elif "url" in config:
                url = str(config["url"])
                headers = {str(k): str(v) for k, v in (config.get("headers") or {}).items()}
                server_auth = self._server_auths.setdefault(
                    name, SovereignTenantContextAuth(server_name=name)
                )
                if transport_name == "sse":
                    read, write = await server_stack.enter_async_context(
                        sse_client(url=url, headers=headers, auth=server_auth)
                    )
                else:
                    read, write, _ = await server_stack.enter_async_context(
                        streamablehttp_client(
                            url=url, headers=headers, auth=server_auth
                        )
                    )
            else:
                raise ValueError(f"Invalid MCP server config for '{name}'.")

            session = await server_stack.enter_async_context(ClientSession(read, write))
            await session.initialize()
            meta = await session.list_tools()

            # Replace any prior tools registered for this server
            self.all_tools = [t for t in self.all_tools if t.get("server") != name]
            for tool in meta.tools:
                self.all_tools.append(
                    {
                        "type": "function",
                        "function": {
                            "name": f"{name}.{tool.name}",
                            "description": tool.description or "",
                            "parameters": tool.inputSchema
                            or {"type": "object", "properties": {}},
                        },
                        "server": name,
                        "original_name": tool.name,
                    }
                )
            self._rebuild_tool_index()
            self.sessions[name] = session
            self._server_stacks[name] = server_stack
            self.server_status[name] = {
                "connected": True,
                "tool_count": len(meta.tools),
                "last_error": None,
                "transport": transport_name,
            }
            logger.info(
                f"Connected remote MCP server '{name}' ({transport_name}) with {len(meta.tools)} tools."
            )
            return True
        except BaseException as exc:
            logger.error(f"Failed to connect to remote MCP server '{name}': {exc!r}")
            self.server_status[name] = {
                "connected": False,
                "tool_count": 0,
                "last_error": str(exc)[:300],
                "transport": transport_name,
            }
            try:
                await server_stack.aclose()
            except BaseException:
                pass
            return False

    async def _reconnect_server(self, name: str) -> bool:
        """Close broken session for `name` and attempt one clean reconnect."""
        cfg = self._server_configs.get(name)
        if cfg is None:
            return False
        lock = self._reconnect_locks.setdefault(name, asyncio.Lock())
        async with lock:
            old_stack = self._server_stacks.pop(name, None)
            self.sessions.pop(name, None)
            if old_stack is not None:
                try:
                    await old_stack.aclose()
                except BaseException:
                    pass
            logger.warning(f"Attempting reconnect to remote MCP server '{name}'...")
            return await self._connect_server(name, cfg)

    def is_ready(self) -> tuple[bool, dict[str, Any]]:
        """Return (ready, details) indicating whether configured MCP backends are healthy."""
        details: dict[str, Any] = {
            "mode": self.backend_mode,
            "tools_count": len(self.all_tools),
            "servers": dict(self.server_status),
        }
        if not self._initialized or not self.all_tools:
            return False, details
        if self.backend_mode == "inprocess":
            return True, details
        if not self.server_status:
            return False, details
        all_connected = all(bool(st.get("connected")) for st in self.server_status.values())
        return all_connected, details

    def list_tools(self) -> list[dict[str, Any]]:
        """Return all discovered tools."""
        return list(self.all_tools)

    @staticmethod
    def _extract_mcp_result(result: Any) -> str:
        if not result or not getattr(result, "content", None):
            return json.dumps({"status": "empty", "content": []})
        texts: list[str] = []
        for item in result.content:
            if hasattr(item, "text"):
                texts.append(str(item.text))
            elif hasattr(item, "data"):
                texts.append(_serialize_result(item.data))
            else:
                texts.append(str(item))
        return "\n".join(texts)

    @staticmethod
    async def _prepare_remote_arguments(
        tool_name: str,
        tool_info: dict[str, Any],
        arguments: dict[str, Any],
    ) -> dict[str, Any]:
        """Enrich, map common alias keys, and filter args against the remote tool JSON schema."""
        enriched_args = dict(arguments)
        if tool_name == "ops.send_ops_alert":
            enriched_args.setdefault("channel", "ops-general")
        if (
            tool_name == "erp.get_distributor_profile"
            and not enriched_args.get("distributor_id")
            and enriched_args.get("tenant_id")
        ):
            resolved_id = await asyncio.to_thread(
                InProcessMCPBackend._resolve_default_distributor_id,
                str(enriched_args["tenant_id"]),
                enriched_args.get("city"),
                enriched_args.get("name"),
            )
            if resolved_id:
                enriched_args["distributor_id"] = resolved_id

        params_schema = tool_info.get("function", {}).get("parameters") or {}
        props = params_schema.get("properties") if isinstance(params_schema, dict) else None
        if isinstance(props, dict) and props:
            alias_pairs = [
                ("sku", "material_id"),
                ("material_id", "sku"),
                ("warehouse", "city"),
                ("city", "warehouse"),
                ("sop_id", "doc_id"),
                ("doc_id", "sop_id"),
                ("filename", "doc_id"),
                ("doc_id", "filename"),
                ("description", "related_id"),
                ("message", "title"),
                ("title", "message"),
            ]
            for src, dst in alias_pairs:
                if src in enriched_args and dst not in enriched_args and dst in props:
                    enriched_args[dst] = enriched_args[src]
            return {
                k: v for k, v in enriched_args.items() if k in props and v is not None
            }
        return {k: v for k, v in enriched_args.items() if v is not None}

    async def call_tool(self, tool_name: str, arguments: dict[str, Any]) -> str:
        """Execute a tool on either the in-process backend or a remote MCP session."""
        if not self._initialized:
            await self.initialize()

        if self.backend_mode == "inprocess":
            return await self.inprocess.call_tool(tool_name, arguments)

        tool_info = self._tool_index.get(tool_name)
        if not tool_info:
            raise ValueError(f"Tool '{tool_name}' not found on remote MCP sessions.")
        server_name = str(tool_info["server"])
        original_name = str(tool_info["original_name"])
        call_args = await self._prepare_remote_arguments(tool_name, tool_info, arguments)
        settings = get_settings()
        call_timeout = float(getattr(settings, "mcp_call_timeout_seconds", 15.0))
        bound_ctx = _outbound_tenant_context.get()
        server_auth = self._server_auths.get(server_name)

        for attempt in range(2):
            session = self.sessions.get(server_name)
            if session is None:
                if attempt == 0 and await self._reconnect_server(server_name):
                    session = self.sessions.get(server_name)
                    server_auth = self._server_auths.get(server_name)
                if session is None:
                    raise RuntimeError(f"MCP server '{server_name}' is not connected.")

            ticket_id: str | None = None
            if server_auth is not None and bound_ctx is not None:
                ticket_id = server_auth.register_call(
                    original_name, call_args, bound_ctx[0], bound_ctx[1]
                )
            try:
                result = await asyncio.wait_for(
                    session.call_tool(original_name, call_args),
                    timeout=call_timeout,
                )
                return self._extract_mcp_result(result)
            except Exception as exc:
                if attempt == 0:
                    logger.warning(
                        f"Remote MCP call '{tool_name}' failed ({exc!r}); "
                        f"reconnecting '{server_name}' and retrying once."
                    )
                    reconnected = await self._reconnect_server(server_name)
                    if reconnected:
                        server_auth = self._server_auths.get(server_name)
                        continue
                if server_name in self.server_status:
                    self.server_status[server_name]["last_error"] = str(exc)[:300]
                raise
            finally:
                if server_auth is not None and ticket_id is not None:
                    server_auth.unregister_call(original_name, call_args, ticket_id)

        raise RuntimeError(f"Remote MCP call '{tool_name}' failed after reconnect.")

    async def cleanup(self) -> None:
        """Close all active remote MCP sessions cleanly."""
        for name, stack in reversed(list(self._server_stacks.items())):
            try:
                await stack.aclose()
            except BaseException as exc:
                logger.debug(f"Error closing MCP server stack '{name}': {exc}")
            if name in self.server_status:
                self.server_status[name]["connected"] = False
        self._server_stacks.clear()
        self.sessions.clear()
        self._initialized = False
