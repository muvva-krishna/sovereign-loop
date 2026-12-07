"""Async Google Gemini Developer API client (`generativelanguage.googleapis.com`).

Features:
- Authenticates via `x-goog-api-key` header (read from `Settings.gemini_api_key` / `GEMINI_API_KEY`).
- Translates OpenAI-format chat messages & tool schemas <-> Gemini `functionDeclarations`,
  `functionCall`, and `functionResponse`.
- Preserves Gemini `thoughtSignature` per-call (carried on tool-call dicts with a bounded
  LRU fallback) without unbounded dicts or sudden clears.
- Classifies HTTP 400/401/402/403 as `NonRetryableLLMError` (zero retries); retries only
  transient errors (429/500/502/503/504/timeout/connect).
- Computes USD cost directly from Gemini `usageMetadata`.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import uuid
from collections import OrderedDict
from typing import Any

import httpx
from loguru import logger

from contracts.config import get_settings
from services.gateway.prompt_guard import unwrap_untrusted_tool_output

NON_RETRYABLE_STATUS_CODES = frozenset({400, 401, 402, 403})
RETRYABLE_STATUS_CODES = frozenset({408, 425, 429, 500, 502, 503, 504})

# Standard Gemini Developer API pricing (USD per 1M tokens)
GEMINI_API_PRICING_PER_1M: dict[str, dict[str, float]] = {
    "gemini-2.5-flash": {"input": 0.30, "output": 2.50, "cached_input": 0.03},
    "gemini-2.5-flash-lite": {"input": 0.10, "output": 0.40, "cached_input": 0.01},
    "gemini-2.5-pro": {"input": 1.25, "output": 10.00, "cached_input": 0.125},
    "gemini-2.0-flash": {"input": 0.10, "output": 0.40, "cached_input": 0.025},
    "gemini-2.0-flash-lite": {"input": 0.075, "output": 0.30, "cached_input": 0.018},
    "gemini-3.8-flash": {"input": 0.75, "output": 3.75, "cached_input": 0.075},
    "gemini-3.5-flash-lite": {"input": 0.30, "output": 2.50, "cached_input": 0.03},
    "gemini-3.8-pro": {"input": 1.25, "output": 10.00, "cached_input": 0.125},
}

_MAX_SIG_CACHE = 256


class NonRetryableLLMError(RuntimeError):
    """Raised on permanent/non-retryable LLM HTTP errors (400, 401, 402, 403)."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int | None = None,
        provider: str = "",
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.provider = provider


def is_gemini_model(model: str | None) -> bool:
    """Return True if model identifier refers to a Gemini model."""
    if not model:
        return False
    cleaned = model.strip().lower()
    return (
        cleaned.startswith("gemini-")
        or cleaned.startswith("models/gemini-")
        or cleaned.startswith("google/gemini-")
        or cleaned.startswith("gemini/")
    )


def strip_gemini_prefix(model: str) -> str:
    """Normalize optional provider prefix to bare Gemini model ID."""
    cleaned = model.strip()
    for prefix in ("models/", "google/", "gemini/", "vertex_ai/", "vertex/"):
        if cleaned.lower().startswith(prefix):
            return cleaned[len(prefix) :]
    return cleaned


def _to_gemini_tool_name(name: str) -> str:
    return name.replace(".", "__")


def _normalize_model_family(model: str) -> str:
    m = strip_gemini_prefix(model).lower()
    m = re.sub(r"-(?:\d{3}|preview|experimental|latest|exp)$", "", m)
    return m or "gemini-2.5-flash"


def compute_gemini_cost_usd(
    model: str,
    usage_metadata: dict[str, Any],
) -> tuple[int, float]:
    """Compute (total_tokens, usd_cost) from Gemini API `usageMetadata`."""
    prompt_tokens = int(usage_metadata.get("promptTokenCount") or 0)
    cached_tokens = int(usage_metadata.get("cachedContentTokenCount") or 0)
    candidates_tokens = int(usage_metadata.get("candidatesTokenCount") or 0)
    thoughts_tokens = int(usage_metadata.get("thoughtsTokenCount") or 0)
    total_tokens = int(
        usage_metadata.get("totalTokenCount")
        or (prompt_tokens + candidates_tokens + thoughts_tokens)
    )

    family = _normalize_model_family(model)
    rates = GEMINI_API_PRICING_PER_1M.get(family)
    if rates is None:
        if "lite" in family:
            rates = GEMINI_API_PRICING_PER_1M["gemini-2.5-flash-lite"]
        elif "pro" in family:
            rates = GEMINI_API_PRICING_PER_1M["gemini-2.5-pro"]
        else:
            rates = GEMINI_API_PRICING_PER_1M["gemini-2.5-flash"]

    non_cached_input = max(0, prompt_tokens - cached_tokens)
    output_billed = candidates_tokens + thoughts_tokens
    cost = (
        (non_cached_input / 1_000_000.0) * rates["input"]
        + (cached_tokens / 1_000_000.0) * rates["cached_input"]
        + (output_billed / 1_000_000.0) * rates["output"]
    )
    return total_tokens, round(cost, 6)


def sanitize_gemini_schema(schema: Any) -> dict[str, Any]:
    """Normalize JSON Schema dicts for Gemini `functionDeclarations` compatibility."""
    if not isinstance(schema, dict):
        return {"type": "string"}

    if "anyOf" in schema and isinstance(schema["anyOf"], list):
        non_null = [
            s for s in schema["anyOf"] if isinstance(s, dict) and s.get("type") != "null"
        ]
        chosen = sanitize_gemini_schema(non_null[0]) if non_null else {"type": "string"}
        if "description" in schema and "description" not in chosen:
            chosen["description"] = str(schema["description"])
        return chosen

    cleaned: dict[str, Any] = {}
    for key in ("type", "description", "enum", "required"):
        if key in schema:
            cleaned[key] = schema[key]

    if "properties" in schema and isinstance(schema["properties"], dict):
        cleaned["properties"] = {
            str(k): sanitize_gemini_schema(v) for k, v in schema["properties"].items()
        }
        cleaned.setdefault("type", "object")
    if "items" in schema and isinstance(schema["items"], dict):
        cleaned["items"] = sanitize_gemini_schema(schema["items"])

    cleaned.setdefault("type", "object" if "properties" in cleaned else "string")
    return cleaned


class GeminiAPIClient:
    """Async Google Gemini Developer API client using `x-goog-api-key`."""

    DEFAULT_BASE_URL = "https://generativelanguage.googleapis.com/v1beta"

    def __init__(
        self,
        *,
        api_key: str | None = None,
        base_url: str = DEFAULT_BASE_URL,
    ) -> None:
        self._explicit_api_key = api_key
        self.base_url = base_url.rstrip("/")
        self._thought_signatures: OrderedDict[str, str] = OrderedDict()

    def _resolve_api_key(self) -> str:
        if self._explicit_api_key is not None and self._explicit_api_key.strip():
            return self._explicit_api_key.strip()
        settings = get_settings()
        key = (
            getattr(settings, "gemini_api_key", "") or os.getenv("GEMINI_API_KEY", "")
        ).strip()
        if not key:
            raise NonRetryableLLMError(
                "GEMINI_API_KEY is not configured for GeminiAPIClient.",
                status_code=401,
                provider="gemini_api",
            )
        return key

    def _remember_signature(self, call_id: str, signature: str) -> None:
        if not call_id or not signature:
            return
        if call_id in self._thought_signatures:
            self._thought_signatures.move_to_end(call_id)
        self._thought_signatures[call_id] = signature
        while len(self._thought_signatures) > _MAX_SIG_CACHE:
            self._thought_signatures.popitem(last=False)

    def _lookup_signature(self, tc: dict[str, Any], call_id: str) -> str | None:
        direct = tc.get("thought_signature") or tc.get("thoughtSignature")
        if isinstance(direct, str) and direct:
            return direct
        extra = tc.get("extra_content")
        if isinstance(extra, dict):
            google_extra = extra.get("google")
            if isinstance(google_extra, dict):
                sig = google_extra.get("thought_signature")
                if isinstance(sig, str) and sig:
                    return sig
        return self._thought_signatures.get(call_id)

    def _build_request_body(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None,
    ) -> tuple[dict[str, Any], dict[str, str]]:
        """Translate OpenAI chat messages/tools to Gemini `:generateContent` JSON."""
        system_chunks: list[str] = []
        contents: list[dict[str, Any]] = []

        idx = 0
        while idx < len(messages):
            msg = messages[idx]
            role = str(msg.get("role", "user"))
            if role == "system":
                text = str(msg.get("content") or "").strip()
                if text:
                    system_chunks.append(text)
                idx += 1
                continue

            if role == "user":
                contents.append(
                    {"role": "user", "parts": [{"text": str(msg.get("content") or "")}]}
                )
                idx += 1
                continue

            if role == "assistant":
                parts: list[dict[str, Any]] = []
                text = str(msg.get("content") or "").strip()
                if text:
                    parts.append({"text": text})
                for tc in msg.get("tool_calls") or []:
                    fn = tc.get("function") or {}
                    call_id = str(tc.get("id") or "")
                    canon_name = str(fn.get("name") or tc.get("name") or "")
                    raw_args = fn.get("arguments", tc.get("arguments", "{}"))
                    if isinstance(raw_args, str):
                        try:
                            args_obj = json.loads(raw_args) if raw_args.strip() else {}
                        except json.JSONDecodeError:
                            args_obj = {}
                    elif isinstance(raw_args, dict):
                        args_obj = raw_args
                    else:
                        args_obj = {}
                    fc_part: dict[str, Any] = {
                        "functionCall": {
                            "name": _to_gemini_tool_name(canon_name),
                            "args": args_obj,
                        }
                    }
                    sig = self._lookup_signature(tc, call_id)
                    if sig:
                        fc_part["thoughtSignature"] = sig
                    parts.append(fc_part)
                if parts:
                    contents.append({"role": "model", "parts": parts})
                idx += 1
                continue

            if role == "tool":
                resp_parts: list[dict[str, Any]] = []
                while idx < len(messages) and messages[idx].get("role") == "tool":
                    tmsg = messages[idx]
                    tname = _to_gemini_tool_name(str(tmsg.get("name") or "tool"))
                    raw_content = str(tmsg.get("content") or "")
                    unwrapped = unwrap_untrusted_tool_output(raw_content)
                    try:
                        parsed = json.loads(unwrapped)
                        resp_obj = parsed if isinstance(parsed, dict) else {"result": parsed}
                    except json.JSONDecodeError:
                        resp_obj = {"result": unwrapped}
                    resp_parts.append(
                        {"functionResponse": {"name": tname, "response": resp_obj}}
                    )
                    idx += 1
                contents.append({"role": "user", "parts": resp_parts})
                continue

            idx += 1

        body: dict[str, Any] = {
            "contents": contents,
            "generationConfig": {"temperature": 0.1, "maxOutputTokens": 4096},
        }
        if system_chunks:
            body["systemInstruction"] = {"parts": [{"text": "\n\n".join(system_chunks)}]}

        gemini_to_canon: dict[str, str] = {}
        if tools:
            declarations: list[dict[str, Any]] = []
            for tool in tools:
                raw_fn = tool.get("function")
                tool_fn: dict[str, Any] = raw_fn if isinstance(raw_fn, dict) else tool
                canon_name = str(tool_fn.get("name") or "")
                if not canon_name:
                    continue
                gname = _to_gemini_tool_name(canon_name)
                gemini_to_canon[gname] = canon_name
                declarations.append(
                    {
                        "name": gname,
                        "description": str(tool_fn.get("description") or canon_name),
                        "parameters": sanitize_gemini_schema(tool_fn.get("parameters") or {}),
                    }
                )
            if declarations:
                body["tools"] = [{"functionDeclarations": declarations}]
                body["toolConfig"] = {"functionCallingConfig": {"mode": "AUTO"}}

        return body, gemini_to_canon

    async def generate(
        self,
        *,
        model: str,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        timeout: float = 30.0,
        max_retries: int = 2,
    ) -> dict[str, Any]:
        """Execute a Gemini Developer API `:generateContent` call."""
        api_key = self._resolve_api_key()
        bare_model = strip_gemini_prefix(model)
        url = f"{self.base_url}/models/{bare_model}:generateContent"
        body, gemini_to_canon = self._build_request_body(messages, tools)

        last_exc: Exception | None = None
        data: dict[str, Any] = {}
        for attempt in range(max_retries + 1):
            try:
                async with httpx.AsyncClient(timeout=timeout) as client:
                    resp = await client.post(
                        url,
                        json=body,
                        headers={
                            "x-goog-api-key": api_key,
                            "Content-Type": "application/json",
                        },
                    )
                if resp.status_code in NON_RETRYABLE_STATUS_CODES:
                    raise NonRetryableLLMError(
                        f"Gemini API '{bare_model}' HTTP {resp.status_code} (non-retryable): "
                        f"{resp.text[:300]}",
                        status_code=resp.status_code,
                        provider="gemini_api",
                    )
                if resp.status_code in RETRYABLE_STATUS_CODES and attempt < max_retries:
                    delay = min(4.0, 0.5 * (2**attempt))
                    logger.warning(
                        f"Gemini API '{bare_model}' HTTP {resp.status_code}; retrying in {delay:.1f}s"
                    )
                    await asyncio.sleep(delay)
                    continue
                resp.raise_for_status()
                data = resp.json()
                break
            except NonRetryableLLMError:
                raise
            except (httpx.TimeoutException, httpx.ConnectError, httpx.TransportError) as exc:
                last_exc = exc
                if attempt < max_retries:
                    delay = min(4.0, 0.5 * (2**attempt))
                    logger.warning(
                        f"Gemini API '{bare_model}' transient error ({exc}); retrying in {delay:.1f}s"
                    )
                    await asyncio.sleep(delay)
                    continue
                raise
            except httpx.HTTPStatusError as exc:
                code = exc.response.status_code if exc.response is not None else None
                if code in NON_RETRYABLE_STATUS_CODES:
                    raise NonRetryableLLMError(
                        f"Gemini API '{bare_model}' HTTP {code}: {exc}",
                        status_code=code,
                        provider="gemini_api",
                    ) from exc
                last_exc = exc
                if code in RETRYABLE_STATUS_CODES and attempt < max_retries:
                    delay = min(4.0, 0.5 * (2**attempt))
                    await asyncio.sleep(delay)
                    continue
                raise
        else:
            assert last_exc is not None
            raise last_exc

        cand = (data.get("candidates") or [{}])[0]
        parts = (cand.get("content") or {}).get("parts") or []

        text_parts: list[str] = []
        parsed_calls: list[dict[str, Any]] = []
        for part in parts:
            if not isinstance(part, dict):
                continue
            if "functionCall" in part and isinstance(part["functionCall"], dict):
                fc = part["functionCall"]
                gname = str(fc.get("name") or "")
                canon_name = gemini_to_canon.get(gname, gname.replace("__", "."))
                args = fc.get("args") if isinstance(fc.get("args"), dict) else {}
                call_id = str(fc.get("id") or f"call_{uuid.uuid4().hex[:10]}")
                call_entry: dict[str, Any] = {
                    "id": call_id,
                    "name": canon_name,
                    "arguments": args,
                }
                sig = part.get("thoughtSignature")
                if isinstance(sig, str) and sig:
                    self._remember_signature(call_id, sig)
                    call_entry["thought_signature"] = sig
                parsed_calls.append(call_entry)
            elif part.get("text") and not part.get("thought"):
                text_parts.append(str(part["text"]))

        usage_meta = data.get("usageMetadata") or {}
        tokens_used, cost_usd = compute_gemini_cost_usd(bare_model, usage_meta)
        return {
            "content": "".join(text_parts).strip(),
            "tool_calls": parsed_calls,
            "model_used": bare_model,
            "tokens_used": tokens_used,
            "cost_usd": cost_usd,
        }
