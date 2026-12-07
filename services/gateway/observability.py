"""Structured JSON + DB trace persistence, live gateway metrics, and optional Langfuse bridge."""

from __future__ import annotations

import json
import math
import threading
import time
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from loguru import logger

from contracts.config import get_settings
from contracts.models import ChatResponse, PolicyOutcome
from services.gateway.pii_scrubber import scrub_payload


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = max(0, min(len(ordered) - 1, math.ceil((pct / 100.0) * len(ordered)) - 1))
    return round(ordered[idx], 2)


class GatewayMetrics:
    """Thread-safe in-memory operational metrics collector for `/v1/metrics`."""

    def __init__(self, latency_window: int = 500) -> None:
        self._lock = threading.Lock()
        self._started_at = time.monotonic()
        self._latencies_ms: deque[float] = deque(maxlen=max(10, latency_window))
        self.total_requests: int = 0
        self.failed_requests: int = 0
        self.idempotent_replays: int = 0
        self.policy_outcomes: dict[str, int] = {
            PolicyOutcome.ALLOW.value: 0,
            PolicyOutcome.DENY.value: 0,
            PolicyOutcome.REQUIRE_APPROVAL.value: 0,
        }
        self.pii_redacted_total: int = 0
        self.injection_warnings_total: int = 0
        self.tokens_used_total: int = 0
        self.cost_usd_total: float = 0.0

    def record_chat(self, response: ChatResponse) -> None:
        with self._lock:
            self.total_requests += 1
            self._latencies_ms.append(float(response.total_latency_ms))
            self.pii_redacted_total += int(response.pii_redacted_count)
            self.injection_warnings_total += len(response.injection_warnings)
            self.tokens_used_total += int(response.tokens_used)
            self.cost_usd_total = round(self.cost_usd_total + float(response.cost_usd), 6)
            for trace in response.tool_traces:
                key = trace.policy_decision.outcome.value
                self.policy_outcomes[key] = self.policy_outcomes.get(key, 0) + 1

    def record_idempotent_replay(self) -> None:
        with self._lock:
            self.total_requests += 1
            self.idempotent_replays += 1

    def record_failure(self) -> None:
        with self._lock:
            self.total_requests += 1
            self.failed_requests += 1

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            latencies = list(self._latencies_ms)
            return {
                "uptime_seconds": round(time.monotonic() - self._started_at, 2),
                "requests": {
                    "total": self.total_requests,
                    "failed": self.failed_requests,
                    "idempotent_replays": self.idempotent_replays,
                },
                "latency_ms": {
                    "p50": _percentile(latencies, 50.0),
                    "p95": _percentile(latencies, 95.0),
                    "samples": len(latencies),
                },
                "policy_outcomes": dict(self.policy_outcomes),
                "pii_redacted_total": self.pii_redacted_total,
                "injection_warnings_total": self.injection_warnings_total,
                "tokens_used_total": self.tokens_used_total,
                "cost_usd_total": round(self.cost_usd_total, 6),
            }


class TraceRecorder:
    """Persists scrubbed execution traces to both `GatewayTrace` DB table and JSON files."""

    def __init__(self, traces_dir: str | Path | None = None) -> None:
        settings = get_settings()
        self.traces_dir = Path(traces_dir or settings.traces_dir)
        self.traces_dir.mkdir(parents=True, exist_ok=True)

    def _trace_path(self, trace_id: str) -> Path:
        safe_id = "".join(c for c in trace_id if c.isalnum() or c in {"-", "_"}) or "unknown"
        return self.traces_dir / f"{safe_id}.json"

    def record_trace(self, trace_data: dict[str, Any]) -> Path:
        """Scrub PII and persist structured JSON trace to disk atomically and to DB."""
        self.traces_dir.mkdir(parents=True, exist_ok=True)
        scrubbed_data, _ = scrub_payload(trace_data)
        payload = {
            **(scrubbed_data if isinstance(scrubbed_data, dict) else trace_data),
            "recorded_at": trace_data.get("recorded_at")
            or datetime.now(timezone.utc).isoformat(),
        }
        trace_id = str(payload.get("trace_id", "unknown"))

        # Persist to DB table (GatewayTrace) for multi-worker durability
        try:
            from services.mcp_erp.tools import save_gateway_trace

            save_gateway_trace(payload)
        except Exception as exc:
            logger.debug(f"DB gateway trace persistence skipped for {trace_id}: {exc}")

        # Persist scrubbed JSON file atomically
        path = self._trace_path(trace_id)
        tmp_path = path.with_suffix(".json.tmp")
        tmp_path.write_text(json.dumps(payload, indent=2, default=str), encoding="utf-8")
        tmp_path.replace(path)
        return path

    def get_trace(self, trace_id: str) -> dict[str, Any] | None:
        """Load a single trace by trace_id if it exists."""
        path = self._trace_path(trace_id)
        if not path.exists():
            return None
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else None
        except Exception as exc:
            logger.warning(f"Failed to parse trace file {path}: {exc}")
            return None

    def list_traces(
        self,
        limit: int = 20,
        *,
        tenant_id: str | None = None,
    ) -> list[dict[str, Any]]:
        """List most recent traces (DB-backed when tenant_id provided, with JSON fallback)."""
        clamped_limit = max(1, int(limit))
        if tenant_id is not None and tenant_id.strip():
            try:
                from services.mcp_erp.tools import list_gateway_traces

                db_rows = list_gateway_traces(tenant_id=tenant_id.strip(), limit=clamped_limit)
                if db_rows:
                    return db_rows
            except Exception as exc:
                logger.debug(f"DB trace lookup fell back to files: {exc}")

        if not self.traces_dir.exists():
            return []
        files = sorted(
            (p for p in self.traces_dir.glob("*.json") if p.is_file()),
            key=lambda p: p.stat().st_mtime,
            reverse=True,
        )
        traces: list[dict[str, Any]] = []
        for path in files:
            if len(traces) >= clamped_limit:
                break
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
                if not isinstance(data, dict):
                    continue
                if tenant_id and data.get("tenant_id") != tenant_id:
                    continue
                traces.append(data)
            except Exception as exc:
                logger.warning(f"Skipping unreadable trace {path}: {exc}")
        return traces


class LangfuseTracer:
    """Optional Langfuse v2/v5-compatible tracer that safely no-ops when disabled."""

    def __init__(self) -> None:
        settings = get_settings()
        self.enabled = bool(
            settings.langfuse_enabled
            and settings.langfuse_public_key.strip()
            and settings.langfuse_secret_key.strip()
        )
        self._client: Any | None = None
        if self.enabled:
            try:
                from langfuse import Langfuse

                self._client = Langfuse(
                    public_key=settings.langfuse_public_key,
                    secret_key=settings.langfuse_secret_key,
                    host=settings.langfuse_host,
                )
            except Exception as exc:
                logger.warning(f"Langfuse initialization failed ({exc}); disabling Langfuse.")
                self.enabled = False
                self._client = None

    def record_gateway_trace(self, trace_data: dict[str, Any]) -> None:
        """Emit a trace and tool spans to Langfuse if enabled; never raises."""
        if not self.enabled or self._client is None:
            return
        try:
            trace_id = str(trace_data.get("trace_id", ""))
            metadata = {
                "tenant_id": trace_data.get("tenant_id"),
                "user_id": trace_data.get("user_id"),
                "role": trace_data.get("role"),
                "model_used": trace_data.get("model_used"),
                "fallback_triggered": trace_data.get("fallback_triggered"),
                "pii_redacted_count": trace_data.get("pii_redacted_count", 0),
                "total_latency_ms": trace_data.get("total_latency_ms", 0.0),
            }
            if hasattr(self._client, "start_observation"):
                root = self._client.start_observation(
                    name="gateway.chat",
                    as_type="span",
                    input={"prompt": trace_data.get("prompt", "")},
                    output={"answer": trace_data.get("answer", "")},
                    metadata={**metadata, "gateway_trace_id": trace_id},
                )
                for tool_trace in trace_data.get("tool_traces", []):
                    child = self._client.start_observation(
                        name=f"tool:{tool_trace.get('tool_name', 'unknown')}",
                        as_type="tool",
                        input=tool_trace.get("arguments", {}),
                        output={"preview": tool_trace.get("result_preview", "")},
                        metadata={
                            "status": tool_trace.get("status"),
                            "policy": tool_trace.get("policy_decision"),
                            "duration_ms": tool_trace.get("duration_ms"),
                        },
                    )
                    if hasattr(child, "end"):
                        child.end()
                if hasattr(root, "end"):
                    root.end()
            elif hasattr(self._client, "trace"):
                lf_trace = self._client.trace(
                    id=trace_id or None,
                    name="gateway.chat",
                    user_id=str(trace_data.get("user_id", "")),
                    input=trace_data.get("prompt", ""),
                    output=trace_data.get("answer", ""),
                    metadata=metadata,
                )
                for tool_trace in trace_data.get("tool_traces", []):
                    lf_trace.span(
                        name=f"tool:{tool_trace.get('tool_name', 'unknown')}",
                        input=tool_trace.get("arguments", {}),
                        output=tool_trace.get("result_preview", ""),
                        metadata={
                            "status": tool_trace.get("status"),
                            "policy": tool_trace.get("policy_decision"),
                        },
                    )
            if hasattr(self._client, "flush"):
                self._client.flush()
        except Exception as exc:
            logger.debug(f"Langfuse trace export skipped due to error: {exc}")

    def shutdown(self) -> None:
        """Flush and close Langfuse client if initialized."""
        if self._client is not None:
            try:
                if hasattr(self._client, "flush"):
                    self._client.flush()
                if hasattr(self._client, "shutdown"):
                    self._client.shutdown()
            except Exception:
                pass
