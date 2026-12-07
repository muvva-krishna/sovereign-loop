"""Live remote-MCP end-to-end and boundary security tests.

Spawns real `services.mcp_erp.server` (Streamable HTTP), `services.mcp_knowledge.server`
(Streamable HTTP), and `services.gateway.app` (connecting to ERP + Knowledge over HTTP
and `services.mcp_ops.server` over stdio) with `MCP_BACKEND_MODE=remote` and
`MCP_REQUIRE_SIGNED_CONTEXT=true`.
"""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator

import httpx
import pytest

from contracts.config import PROJECT_ROOT
from contracts.tenant_auth import HEADER_NAME, sign_tenant_context


@dataclass(frozen=True)
class LiveStack:
    gateway_url: str
    erp_url: str
    knowledge_url: str
    mcp_api_key: str
    context_secret: str


def _pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _wait_for_http_ok(
    url: str,
    procs: list[subprocess.Popen[str]],
    *,
    timeout_seconds: float = 25.0,
) -> dict[str, Any]:
    deadline = time.monotonic() + timeout_seconds
    last_err: str = "no response yet"
    with httpx.Client(timeout=3.0) as client:
        while time.monotonic() < deadline:
            for proc in procs:
                if proc.poll() is not None:
                    out = proc.stdout.read() if proc.stdout else ""
                    raise RuntimeError(
                        f"Child process exited prematurely with code {proc.returncode} "
                        f"while waiting for {url}:\n{out[-1500:]}"
                    )
            try:
                resp = client.get(url)
                if resp.status_code == 200:
                    return dict(resp.json())
                last_err = f"HTTP {resp.status_code}: {resp.text[:250]}"
            except Exception as exc:
                last_err = str(exc)
            time.sleep(0.25)
    raise TimeoutError(f"Timed out waiting for {url}: {last_err}")


def _stop_processes(procs: list[subprocess.Popen[str]]) -> None:
    for proc in reversed(procs):
        if proc.poll() is None:
            proc.terminate()
    deadline = time.monotonic() + 8.0
    for proc in reversed(procs):
        if proc.poll() is None:
            remaining = max(0.1, deadline - time.monotonic())
            try:
                proc.wait(timeout=remaining)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=3.0)


@pytest.fixture(scope="module")
def live_remote_stack(tmp_path_factory: pytest.TempPathFactory) -> Iterator[LiveStack]:
    """Boot real mcp_erp, mcp_knowledge, and gateway (with stdio mcp_ops) on ephemeral ports."""
    work_dir: Path = tmp_path_factory.mktemp("live_remote_mcp")
    db_file = work_dir / "live_remote.db"
    traces_dir = work_dir / "traces"
    traces_dir.mkdir(parents=True, exist_ok=True)

    erp_port = _pick_free_port()
    kb_port = _pick_free_port()
    gw_port = _pick_free_port()

    mcp_api_key = "live-test-mcp-key"
    context_secret = "live-test-context-signing-secret"
    erp_base = f"http://127.0.0.1:{erp_port}"
    kb_base = f"http://127.0.0.1:{kb_port}"
    gw_base = f"http://127.0.0.1:{gw_port}"

    env = dict(os.environ)
    env.update(
        {
            "DATABASE_URL": f"sqlite:///{db_file}",
            "TRACES_DIR": str(traces_dir),
            "MCP_HOST": "127.0.0.1",
            "ERP_MCP_PORT": str(erp_port),
            "KNOWLEDGE_MCP_PORT": str(kb_port),
            "ERP_MCP_URL": f"{erp_base}/mcp",
            "ERP_ADMIN_URL": erp_base,
            "KNOWLEDGE_MCP_URL": f"{kb_base}/mcp",
            "MCP_API_KEY": mcp_api_key,
            "CONTEXT_SIGNING_SECRET": context_secret,
            "AUDIT_HMAC_SECRET": "live-test-audit-hmac-secret",
            "MCP_BACKEND_MODE": "remote",
            "MCP_REQUIRE_SIGNED_CONTEXT": "true",
            "LLM_MODE": "offline",
            "PYTHON_EXECUTABLE": sys.executable,
            "PYTHONUNBUFFERED": "1",
        }
    )

    subprocess.run(
        [sys.executable, "-m", "dataset.seed"],
        cwd=str(PROJECT_ROOT),
        env=env,
        check=True,
        capture_output=True,
        text=True,
    )

    procs: list[subprocess.Popen[str]] = []
    try:
        erp_proc = subprocess.Popen(
            [sys.executable, "-m", "services.mcp_erp.server"],
            cwd=str(PROJECT_ROOT),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        procs.append(erp_proc)

        kb_proc = subprocess.Popen(
            [sys.executable, "-m", "services.mcp_knowledge.server"],
            cwd=str(PROJECT_ROOT),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        procs.append(kb_proc)

        _wait_for_http_ok(f"{erp_base}/health", procs)
        _wait_for_http_ok(f"{kb_base}/health", procs)

        gw_proc = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "uvicorn",
                "services.gateway.app:app",
                "--host",
                "127.0.0.1",
                "--port",
                str(gw_port),
            ],
            cwd=str(PROJECT_ROOT),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        procs.append(gw_proc)

        _wait_for_http_ok(f"{gw_base}/ready", procs, timeout_seconds=30.0)

        yield LiveStack(
            gateway_url=gw_base,
            erp_url=f"{erp_base}/mcp",
            knowledge_url=f"{kb_base}/mcp",
            mcp_api_key=mcp_api_key,
            context_secret=context_secret,
        )
    finally:
        _stop_processes(procs)


def test_live_remote_mcp_readiness_multi_server_chat_and_sse(
    live_remote_stack: LiveStack,
) -> None:
    with httpx.Client(base_url=live_remote_stack.gateway_url, timeout=20.0) as client:
        # 1. Readiness confirms all 3 MCP servers connected in remote mode
        ready = client.get("/ready")
        assert ready.status_code == 200
        r_data = ready.json()
        assert r_data["status"] == "ready"
        assert r_data["db_ok"] is True
        assert r_data["mcp_backend"] == "remote"
        servers = r_data["servers"]
        assert set(servers.keys()) >= {"erp", "knowledge", "ops"}
        assert servers["erp"]["connected"] is True
        assert servers["erp"]["transport"] == "streamable_http"
        assert servers["knowledge"]["connected"] is True
        assert servers["knowledge"]["transport"] == "streamable_http"
        assert servers["ops"]["connected"] is True
        assert servers["ops"]["transport"] == "stdio"

        # 2. Multi-server chat exercising ERP + Knowledge tools over Streamable HTTP
        chat_erp_kb = client.post(
            "/v1/chat",
            headers={"X-API-Key": "havells-sales-key"},
            json={
                "message": (
                    "Check low stock items in Mumbai, generate a reorder forecast for 14 days, "
                    "and retrieve our procurement escalation SOP rules."
                )
            },
        )
        assert chat_erp_kb.status_code == 200
        d_erp_kb = chat_erp_kb.json()
        tools_1 = {t["tool_name"] for t in d_erp_kb["tool_traces"]}
        assert "erp.get_low_stock_items" in tools_1
        assert "erp.forecast_reorder_needs" in tools_1
        assert "knowledge.search_sops" in tools_1
        assert all(t["status"] == "success" for t in d_erp_kb["tool_traces"])

        # 3. Chat exercising Ops stdio MCP server (create + list tickets)
        chat_ops_create = client.post(
            "/v1/chat",
            headers={"X-API-Key": "havells-sales-key"},
            json={
                "message": (
                    "Create a high severity escalation ticket for Mumbai dispatch delay on HV-SWT-026."
                ),
                "idempotency_seed": "live-remote-ops-ticket-1",
            },
        )
        assert chat_ops_create.status_code == 200
        d_ops = chat_ops_create.json()
        assert any(
            t["tool_name"] == "ops.create_escalation_ticket" and t["status"] == "success"
            for t in d_ops["tool_traces"]
        )

        chat_ops_list = client.post(
            "/v1/chat",
            headers={"X-API-Key": "havells-sales-key"},
            json={"message": "List all escalation tickets."},
        )
        assert chat_ops_list.status_code == 200
        assert any(
            t["tool_name"] == "ops.list_tickets" and t["status"] == "success"
            for t in chat_ops_list.json()["tool_traces"]
        )

        # 4. Second tenant works cleanly over the same live remote MCP gateway
        chat_licious = client.post(
            "/v1/chat",
            headers={"X-API-Key": "licious-sales-key"},
            json={"message": "Check inventory for LC-CHICK-001 and search cold chain temperature SLA SOP."},
        )
        assert chat_licious.status_code == 200
        d_lc = chat_licious.json()
        assert d_lc["tenant_id"] == "licious_coldchain"
        assert all(t["status"] == "success" for t in d_lc["tool_traces"])

        # 5. Live SSE streaming endpoint /v1/chat/stream
        with client.stream(
            "POST",
            "/v1/chat/stream",
            headers={"X-API-Key": "havells-sales-key"},
            json={"message": "Check inventory for HV-FAN-001."},
        ) as stream_resp:
            assert stream_resp.status_code == 200
            assert "text/event-stream" in stream_resp.headers["content-type"]
            sse_text = "".join(stream_resp.iter_text())
        assert "event: start" in sse_text
        assert "event: policy" in sse_text
        assert "event: tool_start" in sse_text
        assert "event: tool_result" in sse_text
        assert "event: done" in sse_text


def test_live_remote_mcp_hitl_sod_and_unforked_audit_chain(
    live_remote_stack: LiveStack,
) -> None:
    with httpx.Client(base_url=live_remote_stack.gateway_url, timeout=20.0) as client:
        # 1. Manager #1 creates pending requisition over remote mcp_erp
        create_resp = client.post(
            "/v1/chat",
            headers={
                "X-API-Key": "havells-mgr-key",
                "Idempotency-Key": "live-remote-hitl-req-1",
            },
            json={
                "message": "Raise a purchase requisition for 275 units of HV-SWT-026 for Mumbai warehouse."
            },
        )
        assert create_resp.status_code == 200
        c_data = create_resp.json()
        assert c_data["pending_approvals"]
        req_id = c_data["pending_approvals"][0]["requisition_id"]

        # 2. Self-approval blocked -> 403
        self_approve = client.post(
            f"/v1/approvals/{req_id}/approve",
            headers={"X-API-Key": "havells-mgr-key"},
            json={"comment": "Self-approval attempt"},
        )
        assert self_approve.status_code == 403

        # 3. 2nd Manager approves -> 200
        mgr2_approve = client.post(
            f"/v1/approvals/{req_id}/approve",
            headers={"X-API-Key": "havells-manager2-key"},
            json={"comment": "Approved by Manager #2"},
        )
        assert mgr2_approve.status_code == 200
        approved_body = mgr2_approve.json()
        assert approved_body["status"] == "approved"
        assert approved_body["approved_by"] == "mgr_havells_02"

        # 4. Double-approve rejected -> 409 Conflict
        double_approve = client.post(
            f"/v1/approvals/{req_id}/approve",
            headers={"X-API-Key": "havells-admin-key"},
            json={"comment": "Duplicate approval"},
        )
        assert double_approve.status_code == 409

        # 5. Per-tenant audit chain verification passes with ZERO forks for both tenants
        hv_verify = client.get("/v1/audit/verify", headers={"X-API-Key": "havells-viewer-key"})
        assert hv_verify.status_code == 200
        hv_v = hv_verify.json()
        assert hv_v["valid"] is True
        assert hv_v["checked_entries"] >= 3
        assert hv_v["broken_at_id"] is None

        lc_verify = client.get("/v1/audit/verify", headers={"X-API-Key": "licious-sales-key"})
        assert lc_verify.status_code == 200
        lc_v = lc_verify.json()
        assert lc_v["valid"] is True
        assert lc_v["broken_at_id"] is None


def test_direct_mcp_boundary_rejects_missing_invalid_or_mismatched_signed_context(
    live_remote_stack: LiveStack,
) -> None:
    """Directly hit live mcp_erp /mcp to prove defense-in-depth at the MCP boundary."""
    rpc_call = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "check_inventory",
            "arguments": {
                "tenant_id": "licious_coldchain",
                "material_id": "LC-CHICK-001",
            },
        },
    }
    base_headers = {
        "Authorization": f"Bearer {live_remote_stack.mcp_api_key}",
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
    }

    with httpx.Client(timeout=10.0) as client:
        # 1. Valid MCP_API_KEY but missing X-Sovereign-Context -> 401
        missing_ctx = client.post(live_remote_stack.erp_url, headers=base_headers, json=rpc_call)
        assert missing_ctx.status_code == 401

        # 2. Valid MCP_API_KEY + forged/invalid X-Sovereign-Context -> 401
        bad_ctx = client.post(
            live_remote_stack.erp_url,
            headers={**base_headers, HEADER_NAME: "forged-payload.deadbeef"},
            json=rpc_call,
        )
        assert bad_ctx.status_code == 401

        # 3. Signed havells_electricals context requesting licious_coldchain -> rejected!
        havells_token = sign_tenant_context(
            tenant_id="havells_electricals",
            user_id="u_havells_sales_01",
            role="sales_rep",
            secret=live_remote_stack.context_secret,
            trace_id="direct-boundary-test",
        )
        mismatch_resp = client.post(
            live_remote_stack.erp_url,
            headers={**base_headers, HEADER_NAME: havells_token},
            json=rpc_call,
        )
        # Streamable HTTP MCP returns JSON-RPC result with isError=true (or 4xx) containing Tenant mismatch
        body_text = mismatch_resp.text
        assert "tenant mismatch" in body_text.lower()
        assert "lc-chick-001" not in body_text.lower() or "error" in body_text.lower()
        if "data:" in body_text:
            # Parse SSE payload from Streamable HTTP response
            data_lines = [
                line[len("data:") :].strip()
                for line in body_text.splitlines()
                if line.startswith("data:")
            ]
            parsed = json.loads(data_lines[-1])
            assert parsed.get("result", {}).get("isError") is True or "error" in parsed
        else:
            parsed = mismatch_resp.json()
            assert parsed.get("result", {}).get("isError") is True or "error" in parsed
