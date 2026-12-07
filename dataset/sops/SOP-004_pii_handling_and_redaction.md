---
doc_id: SOP-004
tenant_scope: all
title: PII Handling, Redaction, and Audit Trail Integrity
---

# PII Handling, Redaction, and Audit Trail Integrity

## Protected PII Fields
Distributor profiles (`erp.get_distributor_profile`) contain regulated personally identifiable and tax information:
- **Phone numbers** (e.g. `+91-98XXXXXXXX`)
- **Email addresses** (corporate and personal contacts)
- **GSTIN numbers** (15-character Indian Goods and Services Tax Identification Numbers)

## Gateway Scrubbing Requirements
All prompts, tool outputs (including distributor contact details or tax identifiers), stored traces (`GatewayTrace` DB and JSON files), and audit log arguments/summaries pass through the Sovereign Gateway PII scrubber before reaching LLM prompts, trace storage, or end-user responses. Raw phone numbers, email addresses, GSTINs, PANs, and API tokens are masked (`[REDACTED:PHONE]`, `[REDACTED:EMAIL]`, `[REDACTED:GSTIN]`, `[REDACTED:PAN]`, `[REDACTED:TOKEN]`), and redaction counts are recorded on the response trace.

## Secret and Token Hygiene in Audit Logs
Sensitive credentials—especially `approval_token`, `api_key`, `password`, and `secret` values—must be replaced with `***REDACTED***` (alongside content-level PII scrubbing) prior to computing `entry_hash` and persisting rows to `audit_log`. Every audit entry chains per-tenant to the previous `entry_hash` via SHA-256 or HMAC-SHA256 (`contracts.audit_crypto`).
