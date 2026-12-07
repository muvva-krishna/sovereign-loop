"""HMAC-SHA256 signed tenant context propagation and enforcement for MCP servers."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time
from contextvars import ContextVar

from pydantic import BaseModel, ValidationError

HEADER_NAME = "X-Sovereign-Context"


class SignedTenantContext(BaseModel):
    """Cryptographically verified caller identity propagated from Gateway to MCP servers."""

    tenant_id: str
    user_id: str
    role: str
    trace_id: str = ""
    exp: int


current_signed_context: ContextVar[SignedTenantContext | None] = ContextVar(
    "current_signed_context",
    default=None,
)


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(encoded: str) -> bytes:
    padding = "=" * (-len(encoded) % 4)
    return base64.urlsafe_b64decode(encoded + padding)


def sign_tenant_context(
    tenant_id: str,
    user_id: str,
    role: str,
    secret: str,
    trace_id: str = "",
    ttl_seconds: int = 60,
) -> str:
    """Create a base64url JSON payload signed with hex HMAC-SHA256."""
    clean_tenant = tenant_id.strip() if tenant_id else ""
    if not clean_tenant:
        raise ValueError("tenant_id is required to sign tenant context.")
    if not secret:
        raise ValueError("secret is required to sign tenant context.")
    if ttl_seconds <= 0:
        raise ValueError("ttl_seconds must be positive.")

    payload = {
        "tenant_id": clean_tenant,
        "user_id": user_id,
        "role": role,
        "trace_id": trace_id,
        "exp": int(time.time()) + int(ttl_seconds),
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    payload_b64 = _b64url_encode(canonical.encode("utf-8"))
    signature = hmac.new(
        secret.encode("utf-8"),
        payload_b64.encode("ascii"),
        hashlib.sha256,
    ).hexdigest()
    return f"{payload_b64}.{signature}"


def verify_tenant_context(
    token: str,
    secret: str,
    now: float | None = None,
) -> SignedTenantContext:
    """Verify HMAC-SHA256 signature and expiration of a signed tenant context token."""
    if not token or not isinstance(token, str):
        raise ValueError("Signed tenant context token is missing.")
    if not secret:
        raise ValueError("Context verification secret is not configured.")

    parts = token.strip().split(".")
    if len(parts) != 2 or not parts[0] or not parts[1]:
        raise ValueError("Malformed signed tenant context token.")

    payload_b64, provided_sig = parts
    expected_sig = hmac.new(
        secret.encode("utf-8"),
        payload_b64.encode("ascii"),
        hashlib.sha256,
    ).hexdigest()
    if not secrets.compare_digest(provided_sig, expected_sig):
        raise ValueError("Invalid signed tenant context signature.")

    try:
        raw_bytes = _b64url_decode(payload_b64)
        parsed = json.loads(raw_bytes.decode("utf-8"))
        if not isinstance(parsed, dict):
            raise ValueError("Signed tenant context payload must be a JSON object.")
        ctx = SignedTenantContext.model_validate(parsed)
    except (ValueError, UnicodeDecodeError, ValidationError) as exc:
        raise ValueError(f"Invalid signed tenant context payload: {exc}") from exc

    if not ctx.tenant_id.strip():
        raise ValueError("Signed tenant context missing tenant_id.")

    current_time = time.time() if now is None else float(now)
    if ctx.exp < current_time:
        raise ValueError("Signed tenant context token has expired.")

    return ctx


def enforce_mcp_tenant(requested_tenant_id: str, require_signed: bool = False) -> str:
    """Bind requested_tenant_id to the verified signed context, rejecting cross-tenant mismatches."""
    cleaned = requested_tenant_id.strip() if requested_tenant_id else ""
    signed_ctx = current_signed_context.get()

    if signed_ctx is None:
        if require_signed:
            raise PermissionError(
                f"Signed tenant context ({HEADER_NAME}) is required for MCP tool execution."
            )
        if not cleaned:
            raise ValueError("tenant_id is required and cannot be empty.")
        return cleaned

    if cleaned and cleaned != signed_ctx.tenant_id:
        raise PermissionError(
            f"Tenant mismatch: signed context belongs to '{signed_ctx.tenant_id}', "
            f"cannot access '{cleaned}'."
        )
    return signed_ctx.tenant_id
