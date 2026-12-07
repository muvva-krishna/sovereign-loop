"""Unit tests for cryptographic audit hash-chaining and HMAC signed tenant context."""

from __future__ import annotations

import time

import pytest

from contracts.audit_crypto import GENESIS_HASH, compute_entry_hash, verify_audit_chain
from contracts.tenant_auth import (
    current_signed_context,
    enforce_mcp_tenant,
    sign_tenant_context,
    verify_tenant_context,
)


def _make_row(
    row_id: int,
    prev_hash: str,
    *,
    tenant_id: str = "havells_electricals",
    result: str = "ok",
    hmac_key: str | None = None,
) -> dict[str, object]:
    ts = f"2026-11-17T10:00:0{row_id}+00:00"
    entry_hash = compute_entry_hash(
        prev_hash=prev_hash,
        tenant_id=tenant_id,
        trace_id=f"trc-{row_id}",
        actor_id="sales-1",
        tool_name="erp.check_inventory",
        arguments_json='{"material_id":"HV-FAN-001"}',
        outcome="ALLOW",
        result_summary=result,
        timestamp_iso=ts,
        hmac_key=hmac_key,
    )
    return {
        "id": row_id,
        "prev_hash": prev_hash,
        "entry_hash": entry_hash,
        "tenant_id": tenant_id,
        "trace_id": f"trc-{row_id}",
        "actor_id": "sales-1",
        "tool_name": "erp.check_inventory",
        "arguments": '{"material_id":"HV-FAN-001"}',
        "outcome": "ALLOW",
        "result": result,
        "timestamp_iso": ts,
    }


def test_verify_empty_chain() -> None:
    res = verify_audit_chain([])
    assert res.valid is True
    assert res.total_entries == 0
    assert res.checked_entries == 0


def test_verify_valid_multi_entry_chain() -> None:
    r1 = _make_row(1, GENESIS_HASH)
    r2 = _make_row(2, str(r1["entry_hash"]), result="second-entry")
    r3 = _make_row(3, str(r2["entry_hash"]), tenant_id="licious_coldchain")

    res = verify_audit_chain([r1, r2, r3])
    assert res.valid is True
    assert res.total_entries == 3
    assert res.checked_entries == 3
    assert res.broken_at_id is None


def test_detects_tampered_payload() -> None:
    r1 = _make_row(1, GENESIS_HASH)
    r2 = _make_row(2, str(r1["entry_hash"]), result="original")
    r3 = _make_row(3, str(r2["entry_hash"]))

    r2_tampered = dict(r2)
    r2_tampered["result"] = "tampered-value"

    res = verify_audit_chain([r1, r2_tampered, r3])
    assert res.valid is False
    assert res.broken_at_id == 2
    assert res.checked_entries == 1
    assert "tamper" in res.reason.lower()


def test_detects_broken_prev_hash_link() -> None:
    r1 = _make_row(1, GENESIS_HASH)
    r2 = _make_row(2, "f" * 64)

    res = verify_audit_chain([r1, r2])
    assert res.valid is False
    assert res.broken_at_id == 2
    assert "prev_hash mismatch" in res.reason


def test_hmac_audit_chain_verification_and_wrong_key() -> None:
    secret = "sovereign-audit-hmac-secret-test"
    r1 = _make_row(1, GENESIS_HASH, hmac_key=secret)
    r2 = _make_row(2, str(r1["entry_hash"]), result="signed-2", hmac_key=secret)

    ok = verify_audit_chain([r1, r2], hmac_key=secret)
    assert ok.valid is True
    assert ok.checked_entries == 2

    wrong_key = verify_audit_chain([r1, r2], hmac_key="wrong-secret")
    assert wrong_key.valid is False
    assert wrong_key.broken_at_id == 1

    plain = verify_audit_chain([r1, r2], hmac_key=None)
    assert plain.valid is False


def test_signed_tenant_context_roundtrip_expiry_and_enforcement() -> None:
    secret = "test-context-secret-123"
    token = sign_tenant_context(
        tenant_id="havells_electricals",
        user_id="u_havells_sales_01",
        role="sales_rep",
        secret=secret,
        trace_id="trc-signed-1",
        ttl_seconds=60,
    )
    verified = verify_tenant_context(token, secret)
    assert verified.tenant_id == "havells_electricals"
    assert verified.user_id == "u_havells_sales_01"
    assert verified.role == "sales_rep"
    assert verified.trace_id == "trc-signed-1"

    # Wrong secret rejected
    with pytest.raises(ValueError, match="Invalid signed tenant context signature"):
        verify_tenant_context(token, "wrong-secret")

    # Tampered payload rejected
    payload_b64, sig = token.split(".")
    with pytest.raises(ValueError, match="Invalid signed tenant context signature"):
        verify_tenant_context(f"{payload_b64}x.{sig}", secret)

    # Expired token rejected
    with pytest.raises(ValueError, match="expired"):
        verify_tenant_context(token, secret, now=time.time() + 120)

    # Missing required signed context raises PermissionError
    with pytest.raises(PermissionError, match="Signed tenant context"):
        enforce_mcp_tenant("havells_electricals", require_signed=True)

    # Bound signed context allows matching tenant and blocks foreign tenant
    ctx_tok = current_signed_context.set(verified)
    try:
        assert enforce_mcp_tenant("havells_electricals", require_signed=True) == "havells_electricals"
        with pytest.raises(PermissionError, match="Tenant mismatch"):
            enforce_mcp_tenant("licious_coldchain", require_signed=True)
    finally:
        current_signed_context.reset(ctx_tok)
