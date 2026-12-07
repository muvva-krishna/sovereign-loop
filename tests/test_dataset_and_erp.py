"""Integration tests for seeded dataset invariants, ERP tools, Knowledge SOPs, and Ops tickets."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from dataset.seed import verify_seed_invariants
from services.mcp_erp.tools import (
    approve_requisition,
    check_inventory_level,
    create_purchase_requisition,
    forecast_reorder_needs,
    get_distributor_profile,
    get_open_sales_orders,
    get_requisition_status,
    get_sales_summary,
    list_pending_requisitions,
    record_audit_entry,
    reject_requisition,
    verify_all_audit_entries,
)
from services.mcp_knowledge.search import get_sop_document, search_sops
from services.mcp_ops.tools import create_escalation_ticket, list_tickets


def test_seed_invariants_exact_counts(seeded_db: Path) -> None:
    summary = verify_seed_invariants()
    assert summary["distributors"] == 500
    assert summary["skus"] == 200
    assert summary["sales_orders"] == 5200
    assert summary["purchase_requisitions"] >= 6
    assert summary["ops_tickets"] >= 2
    assert summary["low_stock_skus"]["havells_electricals"] == 25
    assert summary["low_stock_skus"]["licious_coldchain"] == 25
    assert summary["audit_chain_valid"] is True


def test_erp_cross_tenant_isolation_on_inventory_and_distributors(seeded_db: Path) -> None:
    inv = check_inventory_level("havells_electricals", "HV-FAN-001")
    assert inv.tenant_id == "havells_electricals"
    assert inv.material_id == "HV-FAN-001"

    with pytest.raises(ValueError, match="not found for tenant"):
        check_inventory_level("licious_coldchain", "HV-FAN-001")

    with pytest.raises(ValueError, match="not found for tenant"):
        get_distributor_profile("havells_electricals", "LC-DIST-0001")

    orders = get_open_sales_orders("havells_electricals", status="open", limit=5)
    assert orders
    assert all(o.tenant_id == "havells_electricals" for o in orders)

    summary = get_sales_summary("licious_coldchain", group_by="city")
    assert summary.total_orders == 2600


def test_requisition_idempotency_and_out_of_band_token_approval(seeded_db: Path) -> None:
    idem_key = "test-idem-req-001"
    first = create_purchase_requisition(
        tenant_id="havells_electricals",
        material_id="HV-SWT-026",
        quantity=150,
        requested_by="hv-mgr-1",
        idempotency_key=idem_key,
        trace_id="trc-idem-1",
    )
    second = create_purchase_requisition(
        tenant_id="havells_electricals",
        material_id="HV-SWT-026",
        quantity=150,
        requested_by="hv-mgr-1",
        idempotency_key=idem_key,
        trace_id="trc-idem-2",
    )
    assert first.requisition_id == second.requisition_id
    assert first.cached_idempotent is False
    assert second.cached_idempotent is True
    assert second.status == "pending_approval"

    pending = list_pending_requisitions("havells_electricals")
    target = next(r for r in pending if r["requisition_id"] == first.requisition_id)

    # Separation of duties: requester cannot self-approve even with valid token
    with pytest.raises(PermissionError, match="Self-approval forbidden"):
        approve_requisition(
            tenant_id="havells_electricals",
            requisition_id=first.requisition_id,
            approved_by="hv-mgr-1",
            approval_token=str(target["approval_token"]),
        )

    # Wrong approval token rejected for 2nd manager
    with pytest.raises(ValueError, match="Invalid or missing approval token"):
        approve_requisition(
            tenant_id="havells_electricals",
            requisition_id=first.requisition_id,
            approved_by="hv-mgr-2",
            approval_token="wrong-token",
        )

    # 2nd manager approves cleanly
    approved = approve_requisition(
        tenant_id="havells_electricals",
        requisition_id=first.requisition_id,
        approved_by="hv-mgr-2",
        approval_token=str(target["approval_token"]),
    )
    assert approved.status == "approved"
    assert approved.approved_by == "hv-mgr-2"

    # Double-approval rejected atomically
    with pytest.raises(ValueError, match="cannot be approved"):
        approve_requisition(
            tenant_id="havells_electricals",
            requisition_id=first.requisition_id,
            approved_by="hv-admin-1",
        )

    # Reject a separate requisition cleanly
    to_reject = create_purchase_requisition(
        tenant_id="licious_coldchain",
        material_id="LC-CHICK-001",
        quantity=120,
        requested_by="lc-mgr-1",
        idempotency_key="test-idem-reject-001",
        trace_id="trc-rej-1",
    )
    rejected = reject_requisition(
        tenant_id="licious_coldchain",
        requisition_id=to_reject.requisition_id,
        rejected_by="lc-mgr-2",
        reason="Excess stock already in transit",
    )
    assert rejected.status == "rejected"
    assert "transit" in (rejected.rejected_reason or "")


def test_new_erp_tools_forecast_and_requisition_status(seeded_db: Path) -> None:
    forecasts = forecast_reorder_needs("havells_electricals", city="Mumbai", lead_time_days=14)
    assert forecasts
    for item in forecasts:
        assert item["tenant_id"] == "havells_electricals"
        assert item["city"].lower() == "mumbai"
        expected_qty = max(int(item["reorder_point"]) * 2 - int(item["quantity_on_hand"]), 1)
        assert item["recommended_reorder_qty"] == expected_qty
        assert item["deficit"] == int(item["reorder_point"]) - int(item["quantity_on_hand"])
        assert item["estimated_cost"] == round(expected_qty * float(item["unit_price"]), 2)
        assert item["urgency"] in {"critical", "high", "medium"}

    req = create_purchase_requisition(
        tenant_id="havells_electricals",
        material_id="HV-FAN-001",
        quantity=45,
        requested_by="hv-mgr-1",
        idempotency_key="test-status-lookup-1",
        trace_id="trc-status-1",
    )
    by_id = get_requisition_status("havells_electricals", requisition_id=req.requisition_id)
    assert len(by_id) == 1
    assert by_id[0].requisition_id == req.requisition_id
    assert by_id[0].status == "pending_approval"

    # Cross-tenant requisition lookup returns empty
    cross = get_requisition_status("licious_coldchain", requisition_id=req.requisition_id)
    assert cross == []


def test_concurrent_audit_chain_has_zero_forks(seeded_db: Path) -> None:
    tenant = "havells_electricals"

    def _write(idx: int) -> int:
        entry = record_audit_entry(
            tenant_id=tenant,
            trace_id=f"trc-conc-{idx}",
            actor_id=f"worker-{idx}",
            tool_name="erp.check_inventory",
            arguments_dict={"material_id": "HV-FAN-001", "idx": idx},
            outcome="ALLOW",
            result_summary=f"concurrent-ok-{idx}",
        )
        return entry.id

    with ThreadPoolExecutor(max_workers=8) as pool:
        ids = list(pool.map(_write, range(15)))

    assert len(ids) == 15
    assert len(set(ids)) == 15

    tenant_check = verify_all_audit_entries(tenant_id=tenant)
    assert tenant_check.valid is True
    assert tenant_check.checked_entries >= 15

    all_check = verify_all_audit_entries()
    assert all_check.valid is True


def test_knowledge_sop_search_enforces_tenant_scope(seeded_db: Path) -> None:
    hits = search_sops("havells_electricals", "electrical warranty defective batch SLA", top_k=3)
    assert hits
    assert all(h.tenant_scope in {"all", "havells_electricals"} for h in hits)

    lc_hits = search_sops("licious_coldchain", "cold chain temperature SLA perishable", top_k=3)
    assert lc_hits
    assert all(h.tenant_scope in {"all", "licious_coldchain"} for h in lc_hits)

    # Tenant-specific SOPs cannot be read cross-tenant
    with pytest.raises(ValueError, match="not found for tenant"):
        get_sop_document("licious_coldchain", "SOP-007")
    with pytest.raises(ValueError, match="not found for tenant"):
        get_sop_document("havells_electricals", "SOP-009")


def test_ops_ticket_idempotency_and_audit_integrity(seeded_db: Path) -> None:
    t1 = create_escalation_ticket(
        tenant_id="havells_electricals",
        title="Delayed Mumbai dispatch",
        severity="high",
        related_id="ORD-0001",
        idempotency_key="ops-idem-1",
    )
    t2 = create_escalation_ticket(
        tenant_id="havells_electricals",
        title="Delayed Mumbai dispatch",
        severity="high",
        related_id="ORD-0001",
        idempotency_key="ops-idem-1",
    )
    assert t1.ticket_id == t2.ticket_id
    assert t1.cached_idempotent is False
    assert t2.cached_idempotent is True

    open_tickets = list_tickets("havells_electricals", status="open")
    assert any(t.ticket_id == t1.ticket_id for t in open_tickets)

    audit_check = verify_all_audit_entries()
    assert audit_check.valid is True
