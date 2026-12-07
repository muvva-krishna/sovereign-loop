"""Data-driven deterministic policy engine evaluating YAML rules before MCP calls."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import yaml

from contracts.config import get_settings
from contracts.models import PolicyDecision, PolicyOutcome, TenantContext

_WRITE_TOOL_PREFIXES = ("create_", "send_", "update_", "delete_", "approve_", "reject_")


class PolicyEngine:
    """Evaluates deterministic YAML rules top-to-bottom from configs/policies.yaml."""

    def __init__(self, config_path: str | Path | None = None) -> None:
        settings = get_settings()
        self.config_path = Path(config_path or settings.policies_config_path)
        self.default_outcome: PolicyOutcome = PolicyOutcome.DENY
        self.role_tools_map: dict[str, list[str]] = {}
        self.tool_metadata: dict[str, dict[str, Any]] = {}
        self.rules: list[dict[str, Any]] = []
        self._rules_by_id: dict[str, dict[str, Any]] = {}
        self.reload()

    def reload(self) -> None:
        """Load policy YAML configuration from disk."""
        if not self.config_path.exists():
            raise FileNotFoundError(f"Policies config not found: {self.config_path}")
        raw = yaml.safe_load(self.config_path.read_text(encoding="utf-8")) or {}

        default_raw = str(raw.get("default_outcome", "DENY")).upper()
        try:
            self.default_outcome = PolicyOutcome(default_raw)
        except ValueError:
            self.default_outcome = PolicyOutcome.DENY

        role_tools = raw.get("role_tools", {}) or {}
        self.role_tools_map = {
            str(role): [str(t) for t in tools] for role, tools in role_tools.items()
        }

        raw_meta = raw.get("tool_metadata", {}) or {}
        self.tool_metadata = {
            str(tool_name): dict(meta) if isinstance(meta, dict) else {}
            for tool_name, meta in raw_meta.items()
        }

        self.rules = list(raw.get("rules", []) or [])
        self._rules_by_id = {str(r["id"]): r for r in self.rules if isinstance(r, dict) and "id" in r}

    def is_role_authorized(self, ctx: TenantContext, tool_name: str) -> bool:
        """Return True if caller's role is permitted to call tool_name."""
        allowed = self.role_tools_map.get(ctx.role.value, [])
        return "*" in allowed or tool_name in allowed

    def is_write_tool(self, tool_name: str) -> bool:
        """Return True if tool_name performs a mutating/write side-effect."""
        meta = self.tool_metadata.get(tool_name)
        if meta and "side_effect" in meta:
            return str(meta["side_effect"]).strip().lower() == "write"
        short = tool_name.split(".", 1)[-1]
        return short.startswith(_WRITE_TOOL_PREFIXES)

    @staticmethod
    def _resolve_caller_field(ctx: TenantContext, spec: str) -> str:
        if spec == "caller.tenant_id":
            return ctx.tenant_id
        if spec == "caller.user_id":
            return ctx.user_id
        if spec == "caller.role":
            return ctx.role.value
        return spec

    def _match_rule(
        self,
        rule: dict[str, Any],
        ctx: TenantContext,
        tool_name: str,
        args: dict[str, Any],
        serialized_upper: str,
    ) -> tuple[bool, str, str | None]:
        """Evaluate all match clauses (logical AND) on a single YAML rule.

        Returns (matched, matched_condition_summary, override_reason_or_none).
        """
        match_cfg = rule.get("match")
        if not isinstance(match_cfg, dict) or not match_cfg:
            return False, "", None

        matched_parts: list[str] = []

        if "tool" in match_cfg:
            expected_tool = str(match_cfg["tool"])
            if tool_name != expected_tool:
                return False, "", None
            matched_parts.append(f"tool={tool_name}")

        if "tool_in" in match_cfg:
            allowed_tools = {str(t) for t in (match_cfg["tool_in"] or [])}
            if tool_name not in allowed_tools:
                return False, "", None
            matched_parts.append(f"tool={tool_name}")

        if "arg_mismatch" in match_cfg:
            cfg = match_cfg["arg_mismatch"] or {}
            field = str(cfg.get("field", ""))
            expected = self._resolve_caller_field(ctx, str(cfg.get("must_equal", "")))
            if not field or field not in args or args[field] is None:
                return False, "", None
            actual = str(args[field]).strip()
            if not actual or actual == expected:
                return False, "", None
            matched_parts.append(f"{field}={actual} != {expected}")

        if "forbidden_patterns" in match_cfg:
            patterns = match_cfg["forbidden_patterns"] or []
            hit_pattern: str | None = None
            for pattern in patterns:
                pat_str = str(pattern)
                if pat_str and pat_str.upper() in serialized_upper:
                    hit_pattern = pat_str
                    break
            if hit_pattern is None:
                return False, "", None
            matched_parts.append(f"pattern={hit_pattern}")

        if "role_authorized" in match_cfg:
            want_authorized = bool(match_cfg["role_authorized"])
            is_authorized = self.is_role_authorized(ctx, tool_name)
            if is_authorized != want_authorized:
                return False, "", None
            matched_parts.append(f"role={ctx.role.value}, tool={tool_name}")

        if "numeric_gt" in match_cfg:
            cfg = match_cfg["numeric_gt"] or {}
            field = str(cfg.get("field", ""))
            threshold = float(cfg.get("threshold", 0))
            if field not in args or args[field] is None:
                return False, "", None
            raw_val = args[field]
            try:
                num_val = float(raw_val)
            except (TypeError, ValueError):
                return (
                    True,
                    f"{field}={raw_val!r} (invalid number)",
                    f"Invalid numeric value for '{field}': must be a number.",
                )
            if not (num_val > threshold):
                return False, "", None
            matched_parts.append(f"{field}={raw_val} > {cfg.get('threshold')}")

        if "numeric_lte" in match_cfg:
            cfg = match_cfg["numeric_lte"] or {}
            field = str(cfg.get("field", ""))
            threshold = float(cfg.get("threshold", 0))
            if field not in args or args[field] is None:
                return False, "", None
            raw_val = args[field]
            try:
                num_val = float(raw_val)
            except (TypeError, ValueError):
                return (
                    True,
                    f"{field}={raw_val!r} (invalid number)",
                    f"Invalid numeric value for '{field}': must be a number.",
                )
            if not (num_val <= threshold):
                return False, "", None
            matched_parts.append(f"{field}={raw_val} <= {cfg.get('threshold')}")

        return True, ", ".join(matched_parts), None

    def evaluate(
        self,
        ctx: TenantContext,
        tool_name: str,
        arguments: dict[str, Any] | None = None,
    ) -> PolicyDecision:
        """Evaluate YAML rules top-to-bottom for a tool invocation, falling back to default_outcome."""
        args = arguments or {}
        serialized_upper = json.dumps(args, sort_keys=True, default=str).upper()

        for rule in self.rules:
            if not isinstance(rule, dict):
                continue
            matched, condition, override_reason = self._match_rule(
                rule=rule,
                ctx=ctx,
                tool_name=tool_name,
                args=args,
                serialized_upper=serialized_upper,
            )
            if not matched:
                continue

            rule_id = str(rule.get("id", "RULE"))
            outcome_raw = str(rule.get("outcome", self.default_outcome.value)).upper()
            try:
                outcome = PolicyOutcome(outcome_raw)
            except ValueError:
                outcome = self.default_outcome

            if override_reason:
                reason = override_reason
                outcome = PolicyOutcome.DENY
            else:
                reason = str(rule.get("reason") or f"Matched policy rule {rule_id}.")
                if rule_id == "R-ROLE" and outcome == PolicyOutcome.DENY:
                    reason = (
                        f"Role '{ctx.role.value}' is not authorized to invoke '{tool_name}'."
                    )

            return PolicyDecision(
                outcome=outcome,
                rule_id=rule_id,
                reason=reason,
                matched_condition=condition,
            )

        return PolicyDecision(
            outcome=self.default_outcome,
            rule_id="DEFAULT",
            reason=(
                f"No explicit policy rule matched '{tool_name}'; "
                f"applied default {self.default_outcome.value}."
            ),
            matched_condition=f"role={ctx.role.value}, tool={tool_name}",
        )
