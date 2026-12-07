---
doc_id: SOP-001
tenant_scope: all
title: Purchase Requisition Approval Thresholds and Controls
---

# Purchase Requisition Approval Thresholds and Controls

## Mandatory Human-in-the-Loop Approval
All purchase requisitions submitted via `erp.create_requisition` enter the `pending_approval` state regardless of monetary value. AI assistants and automated workflows are strictly prohibited from self-approving or rejecting requisitions (`R-002`). Approvals and rejections must occur out-of-band through the authenticated `/v1/approvals` API with Separation of Duties (`approved_by != requested_by`; self-approval returns HTTP `403`, and concurrent/double approval returns HTTP `409`).

## Quantity Ceilings and Monetary Tiers
- **Hard Quantity Ceiling (`R-101`)**: Any single purchase requisition exceeding **10,000 units** is automatically denied by deterministic gateway policy. Split large replenishment waves or escalate to VP Procurement.
- **Tier 1 (Under INR 250,000)**: Regional Operations Manager approval required via `/v1/approvals`.
- **Tier 2 (INR 250,000 – INR 1,500,000)**: Finance Controller + Category Head dual review before approval.
- **Tier 3 (Above INR 1,500,000)**: CFO sign-off mandatory prior to approval.

## Idempotency and Duplicate Prevention
Callers should supply an `Idempotency-Key` HTTP header on `POST /v1/chat` (or deterministic `idempotency_key` on `erp.create_requisition`) when retrying after transient network timeouts. Reusing an `Idempotency-Key` within the same `tenant_id` replays the original response (`X-Idempotent-Replay: true`) and returns the existing requisition with `cached_idempotent=true` without creating duplicate PO liabilities (reusing the same key with a different payload returns HTTP `409`).
