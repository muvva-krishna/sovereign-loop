from __future__ import annotations

import json
import os
import random
import re
import secrets
import threading
import time
import uuid
from datetime import datetime, timezone
from typing import Any, cast

from sqlalchemy import func, text, update
from sqlalchemy.engine import CursorResult
from sqlalchemy.exc import IntegrityError, OperationalError

from contracts.audit_crypto import GENESIS_HASH, compute_entry_hash, verify_audit_chain
from contracts.config import get_settings
from contracts.models import AuditVerifyResult

from .db import SessionLocal
from .models import (
    AuditLog,
    Distributor,
    GatewayTrace,
    IdempotencyRecord,
    InventoryItem,
    PurchaseRequisition,
    SalesOrder,
)
from .schemas import (
    AuditLogEntryResponse,
    DistributorProfileResponse,
    InventoryCheckResponse,
    PurchaseRequisitionResponse,
    SalesOrderResponse,
    SalesSummaryItem,
    SalesSummaryResponse,
)

_SENSITIVE_ARG_KEYS = {
    "approval_token",
    "api_key",
    "admin_key",
    "password",
    "secret",
    "authorization",
    "token",
    "x-api-key",
    "x-admin-key",
    "x-sovereign-context",
}
_AUDIT_LOCK = threading.Lock()

# Fallback regex patterns for content-based PII scrubbing if gateway pii_scrubber is unavailable.
_FALLBACK_PII_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(r"(?:\bBearer\s+[A-Za-z0-9\-._~+/]+=*|\bsk-[A-Za-z0-9_\-]{12,}\b)", re.IGNORECASE),
        "[REDACTED:TOKEN]",
    ),
    (
        re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"),
        "[REDACTED:EMAIL]",
    ),
    (
        re.compile(r"\b\d{2}[A-Z]{5}\d{4}[A-Z][1-9A-Z]Z[0-9A-Z]\b"),
        "[REDACTED:GSTIN]",
    ),
    (
        re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b"),
        "[REDACTED:PAN]",
    ),
    (
        re.compile(r"(?<!\d)(?:\+?91[-.\s]?)?[6-9]\d{4}[-.\s]?\d{5}(?!\d)"),
        "[REDACTED:PHONE]",
    ),
)


def _resolve_audit_hmac_secret() -> str:
    if "AUDIT_HMAC_SECRET" in os.environ:
        return os.environ["AUDIT_HMAC_SECRET"].strip()
    return get_settings().audit_hmac_secret.strip()


def _scrub_text_safe(value: str) -> str:
    """Scrub PII/secrets from text using gateway pii_scrubber or built-in regex fallback."""
    if not value:
        return value
    try:
        from services.gateway.pii_scrubber import scrub_text

        cleaned, _ = scrub_text(value)
        return cleaned
    except Exception:
        cleaned = value
        for pattern, replacement in _FALLBACK_PII_PATTERNS:
            cleaned = pattern.sub(replacement, cleaned)
        return cleaned


def _scrub_payload_safe(value: Any) -> Any:
    """Recursively scrub PII/secrets from arbitrary payload structures."""
    try:
        from services.gateway.pii_scrubber import scrub_payload

        cleaned, _ = scrub_payload(value)
        return cleaned
    except Exception:
        if isinstance(value, str):
            return _scrub_text_safe(value)
        if isinstance(value, dict):
            return {k: _scrub_payload_safe(v) for k, v in value.items()}
        if isinstance(value, list):
            return [_scrub_payload_safe(item) for item in value]
        if isinstance(value, tuple):
            return tuple(_scrub_payload_safe(item) for item in value)
        return value


def _require_tenant_id(tenant_id: str) -> str:
    cleaned = tenant_id.strip() if tenant_id else ""
    if not cleaned:
        raise ValueError("tenant_id is required and cannot be empty.")
    return cleaned


def _redact_arguments(arguments: dict[str, Any]) -> dict[str, Any]:
    """Return a copy of arguments with sensitive keys AND PII content values redacted recursively."""
    redacted: dict[str, Any] = {}
    for key, value in arguments.items():
        if key.lower() in _SENSITIVE_ARG_KEYS:
            redacted[key] = "***REDACTED***"
        elif isinstance(value, dict):
            redacted[key] = _redact_arguments(value)
        elif isinstance(value, list):
            redacted[key] = [
                _redact_arguments(item) if isinstance(item, dict) else _scrub_payload_safe(item)
                for item in value
            ]
        elif isinstance(value, str):
            redacted[key] = _scrub_text_safe(value)
        else:
            redacted[key] = _scrub_payload_safe(value)
    return redacted


def _to_inventory_response(item: InventoryItem) -> InventoryCheckResponse:
    return InventoryCheckResponse(
        tenant_id=item.tenant_id,
        material_id=item.material_id,
        description=item.description,
        category=item.category,
        warehouse=item.warehouse,
        city=item.city,
        unit_price=float(item.unit_price),
        quantity_on_hand=item.quantity_on_hand,
        reorder_point=item.reorder_point,
        below_reorder_point=item.quantity_on_hand < item.reorder_point,
    )


def _to_requisition_response(
    req: PurchaseRequisition, *, cached_idempotent: bool = False
) -> PurchaseRequisitionResponse:
    return PurchaseRequisitionResponse(
        requisition_id=req.requisition_id,
        tenant_id=req.tenant_id,
        material_id=req.material_id,
        quantity=req.quantity,
        unit_price=float(req.unit_price),
        total_value=float(req.total_value),
        requested_by=req.requested_by,
        approved_by=req.approved_by,
        status=req.status,
        rejected_reason=req.rejected_reason,
        trace_id=req.trace_id,
        idempotency_key=req.idempotency_key,
        cached_idempotent=cached_idempotent,
        created_at=req.created_at,
        approved_at=req.approved_at,
    )


def check_db_health() -> bool:
    """Return True if the backing database responds to a lightweight health probe."""
    try:
        with SessionLocal() as db:
            db.execute(text("SELECT 1"))
        return True
    except Exception:
        return False


def record_audit_entry(
    tenant_id: str,
    trace_id: str,
    actor_id: str,
    tool_name: str,
    arguments_dict: dict[str, Any],
    outcome: str,
    result_summary: str,
    hmac_key: str | None = None,
) -> AuditLogEntryResponse:
    """Append a per-tenant hash-chained audit record safely across threads and processes."""
    tid = tenant_id.strip() if tenant_id else "unknown"
    safe_args = _redact_arguments(arguments_dict)
    arguments_json = json.dumps(safe_args, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    timestamp_iso = datetime.now(timezone.utc).isoformat()
    scrubbed_result = _scrub_text_safe(str(result_summary))
    trimmed_result = scrubbed_result[:2000]
    effective_hmac = hmac_key if hmac_key is not None else (_resolve_audit_hmac_secret() or None)

    max_attempts = 8
    with _AUDIT_LOCK:
        for attempt in range(max_attempts):
            with SessionLocal() as db:
                try:
                    dialect_name = db.bind.dialect.name if db.bind is not None else ""
                    if dialect_name == "sqlite":
                        db.execute(text("BEGIN IMMEDIATE"))
                    elif dialect_name == "postgresql":
                        db.execute(
                            text("SELECT pg_advisory_xact_lock(hashtext(:tid))"),
                            {"tid": tid},
                        )

                    last_entry = (
                        db.query(AuditLog)
                        .filter(AuditLog.tenant_id == tid)
                        .order_by(AuditLog.id.desc())
                        .first()
                    )
                    prev_hash = last_entry.entry_hash if last_entry else GENESIS_HASH
                    entry_hash = compute_entry_hash(
                        prev_hash=prev_hash,
                        tenant_id=tid,
                        trace_id=trace_id,
                        actor_id=actor_id,
                        tool_name=tool_name,
                        arguments_json=arguments_json,
                        outcome=outcome,
                        result_summary=trimmed_result,
                        timestamp_iso=timestamp_iso,
                        hmac_key=effective_hmac,
                    )
                    entry = AuditLog(
                        tenant_id=tid,
                        trace_id=trace_id,
                        actor_id=actor_id,
                        tool_name=tool_name,
                        arguments=arguments_json,
                        outcome=outcome,
                        result=trimmed_result,
                        timestamp_iso=timestamp_iso,
                        prev_hash=prev_hash,
                        entry_hash=entry_hash,
                    )
                    db.add(entry)
                    db.commit()
                    db.refresh(entry)
                    return AuditLogEntryResponse.model_validate(entry)
                except OperationalError as exc:
                    db.rollback()
                    msg = str(exc).lower()
                    if ("locked" in msg or "busy" in msg) and attempt + 1 < max_attempts:
                        time.sleep(0.01 * (2**attempt) + random.uniform(0.0, 0.015))
                        continue
                    raise
                except Exception:
                    db.rollback()
                    raise

    raise RuntimeError("Failed to record audit entry after maximum retry attempts.")


def get_open_sales_orders(
    tenant_id: str,
    status: str = "open",
    city: str | None = None,
    limit: int = 20,
) -> list[SalesOrderResponse]:
    """Retrieve tenant-scoped sales orders filtered by status and optional city."""
    tid = _require_tenant_id(tenant_id)
    clamped_limit = max(1, min(limit, 200))

    with SessionLocal() as db:
        query = db.query(SalesOrder).filter(
            SalesOrder.tenant_id == tid,
            SalesOrder.status == status,
        )
        if city and city.strip():
            query = query.filter(func.lower(SalesOrder.city) == city.strip().lower())

        orders = (
            query.order_by(SalesOrder.order_date.desc(), SalesOrder.order_id.asc())
            .limit(clamped_limit)
            .all()
        )
        return [SalesOrderResponse.model_validate(order) for order in orders]


def get_sales_summary(tenant_id: str, group_by: str = "city") -> SalesSummaryResponse:
    """Return aggregated order count and revenue grouped by city or status for a tenant."""
    tid = _require_tenant_id(tenant_id)
    if group_by not in {"city", "status"}:
        raise ValueError("group_by must be 'city' or 'status'.")

    group_col = SalesOrder.city if group_by == "city" else SalesOrder.status
    with SessionLocal() as db:
        rows = (
            db.query(
                group_col.label("group_key"),
                func.count(SalesOrder.order_id).label("order_count"),
                func.coalesce(func.sum(SalesOrder.total_value), 0).label("total_revenue"),
            )
            .filter(SalesOrder.tenant_id == tid)
            .group_by(group_col)
            .all()
        )

        breakdown = [
            SalesSummaryItem(
                group=str(row.group_key),
                order_count=int(row.order_count),
                total_revenue=round(float(row.total_revenue), 2),
            )
            for row in rows
        ]
        breakdown.sort(key=lambda item: (-item.total_revenue, item.group))
        total_orders = sum(item.order_count for item in breakdown)
        total_revenue = round(sum(item.total_revenue for item in breakdown), 2)

        return SalesSummaryResponse(
            tenant_id=tid,
            group_by=group_by,
            total_orders=total_orders,
            total_revenue=total_revenue,
            breakdown=breakdown,
        )


def check_inventory_level(tenant_id: str, material_id: str) -> InventoryCheckResponse:
    """Check inventory stock level for a tenant-scoped material_id."""
    tid = _require_tenant_id(tenant_id)
    with SessionLocal() as db:
        item = (
            db.query(InventoryItem)
            .filter(
                InventoryItem.tenant_id == tid,
                InventoryItem.material_id == material_id,
            )
            .first()
        )
        if not item:
            raise ValueError(f"Material {material_id} not found for tenant {tid}.")
        return _to_inventory_response(item)


def list_low_stock_items(
    tenant_id: str,
    city: str | None = None,
    limit: int = 20,
) -> list[InventoryCheckResponse]:
    """List tenant inventory items where quantity_on_hand is below reorder_point."""
    tid = _require_tenant_id(tenant_id)
    clamped_limit = max(1, min(limit, 200))

    with SessionLocal() as db:
        query = db.query(InventoryItem).filter(
            InventoryItem.tenant_id == tid,
            InventoryItem.quantity_on_hand < InventoryItem.reorder_point,
        )
        if city and city.strip():
            query = query.filter(func.lower(InventoryItem.city) == city.strip().lower())

        items = (
            query.order_by(
                (InventoryItem.reorder_point - InventoryItem.quantity_on_hand).desc(),
                InventoryItem.material_id.asc(),
            )
            .limit(clamped_limit)
            .all()
        )
        return [_to_inventory_response(item) for item in items]


def forecast_reorder_needs(
    tenant_id: str,
    city: str | None = None,
    lead_time_days: int = 14,
) -> list[dict[str, Any]]:
    """Forecast replenishment quantities, estimated cost, and urgency for low-stock SKUs."""
    tid = _require_tenant_id(tenant_id)
    clamped_lead_time = max(1, min(int(lead_time_days), 365))

    with SessionLocal() as db:
        query = db.query(InventoryItem).filter(
            InventoryItem.tenant_id == tid,
            InventoryItem.quantity_on_hand < InventoryItem.reorder_point,
        )
        if city and city.strip():
            query = query.filter(func.lower(InventoryItem.city) == city.strip().lower())

        items = query.all()

    urgency_rank = {"critical": 0, "high": 1, "medium": 2}
    forecasts: list[dict[str, Any]] = []
    for item in items:
        deficit = max(item.reorder_point - item.quantity_on_hand, 0)
        recommended_qty = max(item.reorder_point * 2 - item.quantity_on_hand, 1)
        unit_price = float(item.unit_price)
        estimated_cost = round(recommended_qty * unit_price, 2)
        stock_ratio = item.quantity_on_hand / max(item.reorder_point, 1)
        if stock_ratio < 0.25:
            urgency = "critical"
        elif stock_ratio < 0.60:
            urgency = "high"
        else:
            urgency = "medium"

        forecasts.append(
            {
                "tenant_id": item.tenant_id,
                "material_id": item.material_id,
                "description": item.description,
                "category": item.category,
                "warehouse": item.warehouse,
                "city": item.city,
                "quantity_on_hand": item.quantity_on_hand,
                "reorder_point": item.reorder_point,
                "deficit": deficit,
                "recommended_reorder_qty": recommended_qty,
                "unit_price": unit_price,
                "estimated_cost": estimated_cost,
                "stock_ratio": round(stock_ratio, 3),
                "lead_time_days": clamped_lead_time,
                "estimated_days_of_cover": round(stock_ratio * clamped_lead_time, 1),
                "urgency": urgency,
            }
        )

    forecasts.sort(
        key=lambda row: (
            urgency_rank.get(str(row["urgency"]), 3),
            -int(row["deficit"]),
            str(row["material_id"]),
        )
    )
    return forecasts


def list_distributors(
    tenant_id: str,
    city: str | None = None,
    limit: int = 10,
) -> list[DistributorProfileResponse]:
    """List tenant-scoped distributors ranked by credit_limit descending, optionally filtered by city."""
    tid = _require_tenant_id(tenant_id)
    clamped_limit = max(1, min(limit, 50))
    with SessionLocal() as db:
        query = db.query(Distributor).filter(Distributor.tenant_id == tid)
        if city and city.strip():
            query = query.filter(func.lower(Distributor.city) == city.strip().lower())
        rows = (
            query.order_by(Distributor.credit_limit.desc(), Distributor.distributor_id.asc())
            .limit(clamped_limit)
            .all()
        )
        return [DistributorProfileResponse.model_validate(row) for row in rows]


def get_distributor_profile(tenant_id: str, distributor_id: str) -> DistributorProfileResponse:
    """Retrieve a tenant-scoped distributor profile including contact and tax identifiers."""
    tid = _require_tenant_id(tenant_id)
    with SessionLocal() as db:
        dist = (
            db.query(Distributor)
            .filter(
                Distributor.tenant_id == tid,
                Distributor.distributor_id == distributor_id,
            )
            .first()
        )
        if not dist:
            raise ValueError(f"Distributor {distributor_id} not found for tenant {tid}.")
        return DistributorProfileResponse.model_validate(dist)


def create_purchase_requisition(
    tenant_id: str,
    material_id: str,
    quantity: int,
    requested_by: str,
    idempotency_key: str | None = None,
    trace_id: str = "unknown",
) -> PurchaseRequisitionResponse:
    """Create a pending_approval requisition with idempotency deduplication."""
    tid = _require_tenant_id(tenant_id)
    if quantity <= 0:
        raise ValueError("Quantity must be positive.")

    norm_key = idempotency_key.strip() if idempotency_key and idempotency_key.strip() else None

    with SessionLocal() as db:
        if norm_key is not None:
            existing = (
                db.query(PurchaseRequisition)
                .filter(
                    PurchaseRequisition.tenant_id == tid,
                    PurchaseRequisition.idempotency_key == norm_key,
                )
                .first()
            )
            if existing:
                return _to_requisition_response(existing, cached_idempotent=True)

        item = (
            db.query(InventoryItem)
            .filter(
                InventoryItem.tenant_id == tid,
                InventoryItem.material_id == material_id,
            )
            .first()
        )
        if not item:
            raise ValueError(f"Material {material_id} not found for tenant {tid}.")

        unit_price = float(item.unit_price)
        total_value = round(unit_price * quantity, 2)
        requisition_id = f"PR-{uuid.uuid4().hex[:8].upper()}"
        approval_token = secrets.token_urlsafe(16)

        new_req = PurchaseRequisition(
            requisition_id=requisition_id,
            tenant_id=tid,
            material_id=material_id,
            quantity=quantity,
            unit_price=unit_price,
            total_value=total_value,
            requested_by=requested_by,
            status="pending_approval",
            approval_token=approval_token,
            idempotency_key=norm_key,
            trace_id=trace_id or "unknown",
        )
        db.add(new_req)
        try:
            db.commit()
        except IntegrityError:
            db.rollback()
            if norm_key is not None:
                existing = (
                    db.query(PurchaseRequisition)
                    .filter(
                        PurchaseRequisition.tenant_id == tid,
                        PurchaseRequisition.idempotency_key == norm_key,
                    )
                    .first()
                )
                if existing:
                    return _to_requisition_response(existing, cached_idempotent=True)
            raise

        db.refresh(new_req)
        return _to_requisition_response(new_req, cached_idempotent=False)


def get_requisition_status(
    tenant_id: str,
    requisition_id: str | None = None,
    status: str | None = None,
    limit: int = 20,
) -> list[PurchaseRequisitionResponse]:
    """Query tenant-scoped purchase requisitions by optional requisition_id or status."""
    tid = _require_tenant_id(tenant_id)
    clamped_limit = max(1, min(limit, 200))

    with SessionLocal() as db:
        query = db.query(PurchaseRequisition).filter(PurchaseRequisition.tenant_id == tid)
        if requisition_id and requisition_id.strip():
            query = query.filter(PurchaseRequisition.requisition_id == requisition_id.strip())
        if status and status.strip() and status.strip().lower() != "all":
            query = query.filter(PurchaseRequisition.status == status.strip())

        rows = (
            query.order_by(
                PurchaseRequisition.created_at.desc(),
                PurchaseRequisition.requisition_id.asc(),
            )
            .limit(clamped_limit)
            .all()
        )
        return [_to_requisition_response(req) for req in rows]


def approve_requisition(
    tenant_id: str,
    requisition_id: str,
    approved_by: str,
    approval_token: str | None = None,
) -> PurchaseRequisitionResponse:
    """Approve a pending requisition with separation of duties and atomic conditional UPDATE."""
    tid = _require_tenant_id(tenant_id)
    approver = approved_by.strip() if approved_by else ""
    if not approver:
        raise ValueError("approved_by is required and cannot be empty.")

    with SessionLocal() as db:
        req = (
            db.query(PurchaseRequisition)
            .filter(
                PurchaseRequisition.tenant_id == tid,
                PurchaseRequisition.requisition_id == requisition_id,
            )
            .first()
        )
        if not req:
            raise ValueError(f"Requisition {requisition_id} not found for tenant {tid}.")
        if req.status != "pending_approval":
            raise ValueError(
                f"Requisition {requisition_id} cannot be approved from status '{req.status}'."
            )
        if approver == req.requested_by:
            raise PermissionError(
                f"Self-approval forbidden: '{approver}' cannot approve their own requisition."
            )
        if approval_token is not None:
            if (
                not req.approval_token
                or not approval_token
                or not secrets.compare_digest(req.approval_token, approval_token)
            ):
                raise ValueError(
                    f"Invalid or missing approval token for requisition {requisition_id}."
                )

        now = datetime.now(timezone.utc)
        stmt = (
            update(PurchaseRequisition)
            .where(
                PurchaseRequisition.tenant_id == tid,
                PurchaseRequisition.requisition_id == requisition_id,
                PurchaseRequisition.status == "pending_approval",
            )
            .values(
                status="approved",
                approved_by=approver,
                approved_at=now,
            )
        )
        result = cast(CursorResult[Any], db.execute(stmt))
        if result.rowcount != 1:
            db.rollback()
            raise ValueError(
                f"Requisition {requisition_id} cannot be approved (already processed)."
            )

        db.commit()
        updated = (
            db.query(PurchaseRequisition)
            .filter(
                PurchaseRequisition.tenant_id == tid,
                PurchaseRequisition.requisition_id == requisition_id,
            )
            .first()
        )
        if updated is None:
            raise ValueError(f"Requisition {requisition_id} not found for tenant {tid}.")
        return _to_requisition_response(updated)


def reject_requisition(
    tenant_id: str,
    requisition_id: str,
    rejected_by: str,
    reason: str = "",
) -> PurchaseRequisitionResponse:
    """Reject a pending purchase requisition atomically with an optional reason."""
    tid = _require_tenant_id(tenant_id)
    rejector = rejected_by.strip() if rejected_by else ""
    if not rejector:
        raise ValueError("rejected_by is required and cannot be empty.")

    with SessionLocal() as db:
        req = (
            db.query(PurchaseRequisition)
            .filter(
                PurchaseRequisition.tenant_id == tid,
                PurchaseRequisition.requisition_id == requisition_id,
            )
            .first()
        )
        if not req:
            raise ValueError(f"Requisition {requisition_id} not found for tenant {tid}.")
        if req.status != "pending_approval":
            raise ValueError(
                f"Requisition {requisition_id} cannot be rejected from status '{req.status}'."
            )

        final_reason = reason.strip() or f"Rejected by {rejector}"
        stmt = (
            update(PurchaseRequisition)
            .where(
                PurchaseRequisition.tenant_id == tid,
                PurchaseRequisition.requisition_id == requisition_id,
                PurchaseRequisition.status == "pending_approval",
            )
            .values(
                status="rejected",
                rejected_reason=final_reason,
            )
        )
        result = cast(CursorResult[Any], db.execute(stmt))
        if result.rowcount != 1:
            db.rollback()
            raise ValueError(
                f"Requisition {requisition_id} cannot be rejected (already processed)."
            )

        db.commit()
        updated = (
            db.query(PurchaseRequisition)
            .filter(
                PurchaseRequisition.tenant_id == tid,
                PurchaseRequisition.requisition_id == requisition_id,
            )
            .first()
        )
        if updated is None:
            raise ValueError(f"Requisition {requisition_id} not found for tenant {tid}.")
        return _to_requisition_response(updated)


def list_pending_requisitions(tenant_id: str | None = None) -> list[dict[str, Any]]:
    """Admin-only helper returning pending requisitions with approval tokens."""
    with SessionLocal() as db:
        query = db.query(PurchaseRequisition).filter(
            PurchaseRequisition.status == "pending_approval"
        )
        if tenant_id:
            query = query.filter(PurchaseRequisition.tenant_id == tenant_id)
        pending = query.order_by(PurchaseRequisition.created_at.asc()).all()
        return [
            {
                "requisition_id": r.requisition_id,
                "tenant_id": r.tenant_id,
                "material_id": r.material_id,
                "quantity": r.quantity,
                "unit_price": float(r.unit_price),
                "total_value": float(r.total_value),
                "requested_by": r.requested_by,
                "approved_by": r.approved_by,
                "status": r.status,
                "approval_token": r.approval_token,
                "trace_id": r.trace_id,
                "created_at": r.created_at.isoformat() if r.created_at else None,
            }
            for r in pending
        ]


def get_idempotency_record(tenant_id: str, idempotency_key: str) -> dict[str, Any] | None:
    """Lookup a stored HTTP idempotency record by (tenant_id, idempotency_key)."""
    tid = _require_tenant_id(tenant_id)
    clean_key = idempotency_key.strip() if idempotency_key else ""
    if not clean_key:
        return None

    with SessionLocal() as db:
        rec = (
            db.query(IdempotencyRecord)
            .filter(
                IdempotencyRecord.tenant_id == tid,
                IdempotencyRecord.idempotency_key == clean_key,
            )
            .first()
        )
        if not rec:
            return None
        return {
            "tenant_id": rec.tenant_id,
            "idempotency_key": rec.idempotency_key,
            "request_hash": rec.request_hash,
            "response_json": rec.response_json,
            "created_at": rec.created_at.isoformat() if rec.created_at else None,
        }


def save_idempotency_record(
    tenant_id: str,
    idempotency_key: str,
    request_hash: str,
    response_json: str,
) -> dict[str, Any]:
    """Persist a tenant-scoped HTTP idempotency record (race-safe on unique constraint)."""
    tid = _require_tenant_id(tenant_id)
    clean_key = idempotency_key.strip() if idempotency_key else ""
    if not clean_key:
        raise ValueError("idempotency_key is required and cannot be empty.")

    with SessionLocal() as db:
        rec = IdempotencyRecord(
            tenant_id=tid,
            idempotency_key=clean_key,
            request_hash=request_hash,
            response_json=response_json,
        )
        db.add(rec)
        try:
            db.commit()
            db.refresh(rec)
        except IntegrityError:
            db.rollback()
            existing = (
                db.query(IdempotencyRecord)
                .filter(
                    IdempotencyRecord.tenant_id == tid,
                    IdempotencyRecord.idempotency_key == clean_key,
                )
                .first()
            )
            if existing is None:
                raise
            rec = existing

        return {
            "tenant_id": rec.tenant_id,
            "idempotency_key": rec.idempotency_key,
            "request_hash": rec.request_hash,
            "response_json": rec.response_json,
            "created_at": rec.created_at.isoformat() if rec.created_at else None,
        }


def save_gateway_trace(trace_data: dict[str, Any]) -> dict[str, Any]:
    """Persist a scrubbed gateway trace record to the GatewayTrace table."""
    scrubbed = _scrub_payload_safe(trace_data)
    if not isinstance(scrubbed, dict):
        raise ValueError("trace_data must be a mapping.")

    trace_id = str(scrubbed.get("trace_id") or f"trc-{uuid.uuid4().hex[:12]}")
    tenant_id = str(scrubbed.get("tenant_id") or "unknown")
    user_id = str(scrubbed.get("user_id") or "unknown")
    role = str(scrubbed.get("role") or "unknown")
    model_used = str(scrubbed.get("model_used") or "unknown")
    payload_json = json.dumps(scrubbed, default=str)

    with SessionLocal() as db:
        existing = db.query(GatewayTrace).filter(GatewayTrace.trace_id == trace_id).first()
        if existing:
            existing.tenant_id = tenant_id
            existing.user_id = user_id
            existing.role = role
            existing.model_used = model_used
            existing.payload_json = payload_json
            db.commit()
            db.refresh(existing)
            rec = existing
        else:
            rec = GatewayTrace(
                trace_id=trace_id,
                tenant_id=tenant_id,
                user_id=user_id,
                role=role,
                model_used=model_used,
                payload_json=payload_json,
            )
            db.add(rec)
            db.commit()
            db.refresh(rec)

        return {
            "trace_id": rec.trace_id,
            "tenant_id": rec.tenant_id,
            "user_id": rec.user_id,
            "role": rec.role,
            "model_used": rec.model_used,
            "created_at": rec.created_at.isoformat() if rec.created_at else None,
        }


def list_gateway_traces(tenant_id: str | None = None, limit: int = 20) -> list[dict[str, Any]]:
    """Return recent gateway traces ordered newest-first, optionally scoped to tenant_id."""
    clamped_limit = max(1, min(limit, 200))
    with SessionLocal() as db:
        query = db.query(GatewayTrace)
        if tenant_id is not None and tenant_id.strip():
            query = query.filter(GatewayTrace.tenant_id == tenant_id.strip())
        rows = (
            query.order_by(GatewayTrace.created_at.desc(), GatewayTrace.trace_id.desc())
            .limit(clamped_limit)
            .all()
        )
        results: list[dict[str, Any]] = []
        for row in rows:
            try:
                parsed = json.loads(row.payload_json)
                if isinstance(parsed, dict):
                    results.append(parsed)
                    continue
            except Exception:
                pass
            results.append(
                {
                    "trace_id": row.trace_id,
                    "tenant_id": row.tenant_id,
                    "user_id": row.user_id,
                    "role": row.role,
                    "model_used": row.model_used,
                    "created_at": row.created_at.isoformat() if row.created_at else None,
                }
            )
        return results


def list_audit_entries(tenant_id: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
    """Return recent audit log entries ordered newest-first."""
    clamped_limit = max(1, min(limit, 500))
    with SessionLocal() as db:
        query = db.query(AuditLog)
        if tenant_id:
            query = query.filter(AuditLog.tenant_id == tenant_id)
        entries = query.order_by(AuditLog.id.desc()).limit(clamped_limit).all()
        return [AuditLogEntryResponse.model_validate(entry).model_dump() for entry in entries]


def verify_all_audit_entries(
    tenant_id: str | None = None,
    hmac_key: str | None = None,
) -> AuditVerifyResult:
    """Verify per-tenant hash-chain integrity across one tenant or all tenants independently."""
    effective_hmac = hmac_key if hmac_key is not None else (_resolve_audit_hmac_secret() or None)

    with SessionLocal() as db:
        query = db.query(AuditLog)
        if tenant_id is not None and tenant_id.strip():
            query = query.filter(AuditLog.tenant_id == tenant_id.strip())
        entries = query.order_by(AuditLog.id.asc()).all()
        rows = [
            {
                "id": e.id,
                "tenant_id": e.tenant_id,
                "trace_id": e.trace_id,
                "actor_id": e.actor_id,
                "tool_name": e.tool_name,
                "arguments": e.arguments,
                "outcome": e.outcome,
                "result": e.result,
                "timestamp_iso": e.timestamp_iso,
                "prev_hash": e.prev_hash,
                "entry_hash": e.entry_hash,
            }
            for e in entries
        ]

    if tenant_id is not None and tenant_id.strip():
        return verify_audit_chain(rows, hmac_key=effective_hmac)

    total = len(rows)
    if total == 0:
        return AuditVerifyResult(
            valid=True,
            total_entries=0,
            checked_entries=0,
            reason="Empty audit log",
        )

    by_tenant: dict[str, list[dict[str, Any]]] = {}
    for row in rows:
        tid = str(row["tenant_id"])
        by_tenant.setdefault(tid, []).append(row)

    checked_total = 0
    for tid, tenant_rows in by_tenant.items():
        res = verify_audit_chain(tenant_rows, hmac_key=effective_hmac)
        if not res.valid:
            return AuditVerifyResult(
                valid=False,
                total_entries=total,
                checked_entries=checked_total + res.checked_entries,
                broken_at_id=res.broken_at_id,
                reason=f"Tenant '{tid}': {res.reason}",
            )
        checked_total += res.checked_entries

    return AuditVerifyResult(
        valid=True,
        total_entries=total,
        checked_entries=checked_total,
        reason=f"Hash chain verified intact across {len(by_tenant)} tenant(s)",
    )
