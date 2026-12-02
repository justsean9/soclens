"""ReadOnlyToolSpec, ReadOnlyToolRegistry, and client/argument resolution helpers."""

from __future__ import annotations

import dataclasses
import functools
import inspect
import json
import re
import unicodedata
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any, Literal, cast

from soclens.agent.audit import AuditEntry, AuditLogStore, redact_sensitive_data
from soclens.agent.policy import (
    SOURCE_CATEGORY_RF,
    AIPolicyConfig,
    InvestigationMode,
    evaluate_tool_permission,
)
from soclens.agent.tools.spl_validator import (
    _MAX_AUDIT_RESULT_CHARS,
    FORBIDDEN_MUTATING_METHOD_NAMES,
    validate_readonly_spl,
)
from soclens.connectors.osint import OSINTClient
from soclens.connectors.recorded_future import RecordedFutureClient
from soclens.connectors.sentinelone import SentinelOneClient
from soclens.connectors.splunk import SplunkClient
from soclens.connectors.splunk_es import SPLUNK_ES_APP, SplunkESClient
from soclens.core_config.config import ConfigurationError, get_splunk_config
from soclens.intel_engines.research import classify_research_target

type ClientOrFactory[TClient] = TClient | Callable[[], TClient | None] | None

def _to_json_safe(value: Any) -> Any:
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        return _to_json_safe(dataclasses.asdict(value))
    if isinstance(value, Path):
        return str(value)
    if isinstance(value, Mapping):
        return {str(k): _to_json_safe(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_to_json_safe(item) for item in value]
    if isinstance(value, (set, frozenset)):
        return [_to_json_safe(item) for item in sorted(value, key=str)]
    return str(value)


def _truncate_for_audit(value: Any) -> Any:
    safe = redact_sensitive_data(_to_json_safe(value))
    try:
        encoded = json.dumps(safe, ensure_ascii=False, default=str)
        if len(encoded) <= _MAX_AUDIT_RESULT_CHARS:
            return safe
        return {
            "truncated": True,
            "original_chars": len(encoded),
            "preview": encoded[:_MAX_AUDIT_RESULT_CHARS],
        }
    except Exception:
        text = str(safe)
        return text[:_MAX_AUDIT_RESULT_CHARS]


@dataclasses.dataclass(frozen=True)
class ReadOnlyToolSpec:
    """Explicitly allowlisted read-only tool specification."""

    name: str
    source_category: str
    description: str
    parameters_schema: dict[str, Any]
    handler: Callable[[dict[str, Any]], Any]
    readonly: Literal[True] = True
    underlying_methods: tuple[str, ...] = ()


_FORBIDDEN_MUTATING_LOWER: frozenset[str] = frozenset(
    name.strip().lower() for name in FORBIDDEN_MUTATING_METHOD_NAMES
)
_VALID_TOOL_NAME_RE = re.compile(r"^[A-Za-z0-9_]+$")
_TOOL_SEP_RE = re.compile(r"[\s-]+")


def _has_invisible_or_combining_unicode(text: str) -> bool:
    for ch in text:
        cp = ord(ch)
        if unicodedata.category(ch) in ("Cf", "Mn") or (0xE0000 <= cp <= 0xE007F):
            return True
    return False


def _is_forbidden_tool_identifier(raw_name: str) -> bool:
    clean = unicodedata.normalize("NFKC", raw_name).strip()
    if not clean:
        return False
    low = clean.lower()
    if low in _FORBIDDEN_MUTATING_LOWER:
        return True
    canonical = _TOOL_SEP_RE.sub("_", low)
    return canonical in _FORBIDDEN_MUTATING_LOWER


class ReadOnlyToolRegistry:
    """Fail-closed registry executing only verified read-only SOC tools."""

    def __init__(self) -> None:
        self._tools: dict[str, ReadOnlyToolSpec] = {}

    @staticmethod
    def _validate_handler(handler: Any, *, tool_name: str) -> None:
        if not callable(handler):
            raise ValueError(f"Tool '{tool_name}' handler must be callable.")
        seen_ids: set[int] = set()
        current: Any = handler
        while id(current) not in seen_ids:
            seen_ids.add(id(current))
            is_partial = isinstance(current, functools.partial)
            if not (
                is_partial
                or inspect.isfunction(current)
                or inspect.ismethod(current)
                or inspect.isbuiltin(current)
            ):
                cls_name = type(current).__name__
                if _has_invisible_or_combining_unicode(cls_name) or _is_forbidden_tool_identifier(
                    cls_name
                ):
                    raise ValueError(
                        f"Forbidden mutating callable handler cannot be registered: {cls_name}"
                    )
                raise ValueError(
                    f"Opaque callable instance '{cls_name}' cannot be registered for tool '{tool_name}'."
                )
            raw_name = getattr(current, "__name__", None)
            if isinstance(raw_name, str) and raw_name.strip():
                if _has_invisible_or_combining_unicode(raw_name):
                    raise ValueError(
                        f"Forbidden obfuscated handler name on tool '{tool_name}'."
                    )
                if _is_forbidden_tool_identifier(raw_name):
                    raise ValueError(
                        f"Forbidden mutating handler cannot be registered: {raw_name.strip()}"
                    )
            if is_partial:
                current = current.func
                continue
            wrapped = getattr(current, "__wrapped__", None)
            if wrapped is not None and wrapped is not current and callable(wrapped):
                current = wrapped
                continue
            break

        unwrapped_name = getattr(current, "__name__", None)
        if isinstance(unwrapped_name, str) and unwrapped_name.strip():
            if _has_invisible_or_combining_unicode(unwrapped_name):
                raise ValueError(
                    f"Forbidden obfuscated handler name on tool '{tool_name}'."
                )
            if _is_forbidden_tool_identifier(unwrapped_name):
                raise ValueError(
                    f"Forbidden mutating handler cannot be registered: {unwrapped_name.strip()}"
                )

        if not (
            inspect.isfunction(current)
            or inspect.ismethod(current)
            or inspect.isbuiltin(current)
        ):
            cls_name = type(current).__name__
            if _has_invisible_or_combining_unicode(cls_name) or _is_forbidden_tool_identifier(
                cls_name
            ):
                raise ValueError(
                    f"Forbidden mutating callable handler cannot be registered: {cls_name}"
                )
            raise ValueError(
                f"Opaque callable instance '{cls_name}' cannot be registered for tool '{tool_name}'."
            )

    def register(self, spec: ReadOnlyToolSpec) -> None:
        """Register a strictly read-only tool specification."""
        if spec.readonly is not True:
            raise ValueError(f"Tool '{spec.name}' must set readonly=True.")
        if not isinstance(spec.name, str):
            raise ValueError("Tool name must be a non-empty string.")
        if _has_invisible_or_combining_unicode(spec.name):
            raise ValueError("Tool name contains disallowed invisible or combining Unicode characters.")
        clean_name = unicodedata.normalize("NFKC", spec.name).strip()
        if not clean_name:
            raise ValueError("Tool name must be a non-empty string.")
        if _is_forbidden_tool_identifier(clean_name):
            raise ValueError(f"Forbidden mutating tool name cannot be registered: {clean_name}")
        if _VALID_TOOL_NAME_RE.fullmatch(clean_name) is None:
            raise ValueError(
                f"Tool name '{clean_name}' must contain only ASCII letters, digits, and underscores."
            )
        if not isinstance(spec.source_category, str) or not spec.source_category.strip():
            raise ValueError(f"Tool '{clean_name}' must specify a valid source_category.")
        self._validate_handler(spec.handler, tool_name=clean_name)
        for method_name in spec.underlying_methods:
            raw_method = str(method_name)
            if _has_invisible_or_combining_unicode(raw_method):
                raise ValueError(
                    f"Tool '{clean_name}' references obfuscated underlying method."
                )
            clean_method = unicodedata.normalize("NFKC", raw_method).strip()
            if _is_forbidden_tool_identifier(clean_method):
                raise ValueError(
                    f"Tool '{clean_name}' references forbidden mutating method '{clean_method}'."
                )
            for segment in re.split(r"[.:/]+", clean_method):
                seg = segment.strip()
                if seg and _is_forbidden_tool_identifier(seg):
                    raise ValueError(
                        f"Tool '{clean_name}' references forbidden mutating method '{clean_method}'."
                    )

        self._tools[clean_name] = spec

    def list_tools(self) -> list[ReadOnlyToolSpec]:
        """Return all registered read-only tools in registration order."""
        return list(self._tools.values())

    def get_tool(self, name: str) -> ReadOnlyToolSpec | None:
        """Look up a registered tool by name."""
        return self._tools.get(name)

    def openai_schemas(self, allowed_names: set[str] | None = None) -> list[dict[str, Any]]:
        """Return OpenAI-compatible function-calling schemas for registered tools."""
        schemas: list[dict[str, Any]] = []
        for spec in self._tools.values():
            if allowed_names is not None and spec.name not in allowed_names:
                continue
            schemas.append(
                {
                    "type": "function",
                    "function": {
                        "name": spec.name,
                        "description": spec.description,
                        "parameters": spec.parameters_schema,
                    },
                }
            )
        return schemas

    def _emit_audit(
        self,
        audit: AuditLogStore | None,
        *,
        run_id: str,
        event_key: str,
        provider: str,
        mode: str,
        event_type: Literal[
            "tool_call",
            "permission_check",
            "tool_result",
            "blocked_action",
            "error",
        ],
        tool_name: str,
        allowed: bool | None = None,
        reason: str = "",
        payload: dict[str, Any] | None = None,
    ) -> None:
        if audit is None:
            return
        audit.append(
            AuditEntry(
                entry_id="",
                timestamp="",
                run_id=run_id,
                event_key=event_key,
                provider=provider,
                mode=mode,
                event_type=event_type,
                tool_name=tool_name,
                allowed=allowed,
                reason=reason,
                payload=payload or {},
            )
        )

    def execute(
        self,
        name: str,
        arguments: Mapping[str, Any] | None,
        *,
        mode: InvestigationMode,
        policy: AIPolicyConfig,
        audit: AuditLogStore | None = None,
        run_id: str = "",
        event_key: str = "",
        provider: str = "",
    ) -> dict[str, Any]:
        """Validate policy & SPL guardrails, audit lifecycle events, and execute tool."""
        if arguments is None:
            args: dict[str, Any] = {}
        elif isinstance(arguments, Mapping):
            args = dict(arguments)
        else:
            err_msg = (
                f"Invalid tool arguments: expected mapping, got {type(arguments).__name__}."
            )
            truncated_args = _truncate_for_audit(arguments)
            self._emit_audit(
                audit,
                run_id=run_id,
                event_key=event_key,
                provider=provider,
                mode=mode,
                event_type="tool_call",
                tool_name=name,
                payload={"arguments": truncated_args},
            )
            self._emit_audit(
                audit,
                run_id=run_id,
                event_key=event_key,
                provider=provider,
                mode=mode,
                event_type="permission_check",
                tool_name=name,
                allowed=False,
                reason=err_msg,
                payload={"rule": "invalid_arguments"},
            )
            self._emit_audit(
                audit,
                run_id=run_id,
                event_key=event_key,
                provider=provider,
                mode=mode,
                event_type="error",
                tool_name=name,
                allowed=False,
                reason=err_msg,
                payload={
                    "error_type": "TypeError",
                    "rule": "invalid_arguments",
                    "arguments": truncated_args,
                },
            )
            return {
                "ok": False,
                "blocked": False,
                "tool": name,
                "error": err_msg,
            }

        spec = self.get_tool(name)

        truncated_args = _truncate_for_audit(args)

        self._emit_audit(
            audit,
            run_id=run_id,
            event_key=event_key,
            provider=provider,
            mode=mode,
            event_type="tool_call",
            tool_name=name,
            payload={"arguments": truncated_args},
        )

        source_category = spec.source_category if spec is not None else ""
        is_readonly = bool(spec is not None and spec.readonly is True)
        decision = evaluate_tool_permission(
            tool_name=name,
            source_category=source_category,
            is_readonly=is_readonly,
            mode=mode,
            policy=policy,
            arguments=args,
            registered_tools=set(self._tools.keys()),
        )

        self._emit_audit(
            audit,
            run_id=run_id,
            event_key=event_key,
            provider=provider,
            mode=mode,
            event_type="permission_check",
            tool_name=name,
            allowed=decision.allowed,
            reason=decision.reason,
            payload={"rule": decision.rule},
        )

        if not decision.allowed or spec is None:
            self._emit_audit(
                audit,
                run_id=run_id,
                event_key=event_key,
                provider=provider,
                mode=mode,
                event_type="blocked_action",
                tool_name=name,
                allowed=False,
                reason=decision.reason,
                payload={"rule": decision.rule, "arguments": truncated_args},
            )
            return {
                "ok": False,
                "blocked": True,
                "tool": name,
                "rule": decision.rule,
                "reason": decision.reason,
                "error": decision.reason,
            }

        # Defense-in-depth SPL validation before invoking splunk_search handler.
        if name == "splunk_search":
            raw_spl = args.get("spl")
            valid_spl, spl_reason = validate_readonly_spl(
                raw_spl if isinstance(raw_spl, str) else ""
            )
            if not valid_spl:
                self._emit_audit(
                    audit,
                    run_id=run_id,
                    event_key=event_key,
                    provider=provider,
                    mode=mode,
                    event_type="blocked_action",
                    tool_name=name,
                    allowed=False,
                    reason=spl_reason,
                    payload={"rule": "spl_readonly_violation", "arguments": truncated_args},
                )
                return {
                    "ok": False,
                    "blocked": True,
                    "tool": name,
                    "rule": "spl_readonly_violation",
                    "reason": spl_reason,
                    "error": spl_reason,
                }

        # Enforce recorded_future_enabled policy inside unified_research_target.
        handler_args = args
        rf_clamped = False
        if name == "unified_research_target" and not policy.recorded_future_enabled:
            raw_rf = args.get("include_rf")
            rf_clamped = raw_rf if isinstance(raw_rf, bool) else True
            handler_args = dict(args)
            handler_args["include_rf"] = False
            if rf_clamped:
                self._emit_audit(
                    audit,
                    run_id=run_id,
                    event_key=event_key,
                    provider=provider,
                    mode=mode,
                    event_type="blocked_action",
                    tool_name=name,
                    allowed=False,
                    reason=(
                        "Source category 'recorded_future' is disabled in the AI Control Panel; "
                        "enforced include_rf=False on unified_research_target."
                    ),
                    payload={
                        "rule": f"source_disabled:{SOURCE_CATEGORY_RF}",
                        "clamped_argument": "include_rf",
                        "enforced_value": False,
                    },
                )

        try:
            raw_result = spec.handler(handler_args)
        except Exception as exc:
            self._emit_audit(
                audit,
                run_id=run_id,
                event_key=event_key,
                provider=provider,
                mode=mode,
                event_type="error",
                tool_name=name,
                allowed=True,
                reason=str(exc),
                payload={"error_type": type(exc).__name__},
            )
            return {
                "ok": False,
                "blocked": False,
                "tool": name,
                "error": str(exc),
                "error_type": type(exc).__name__,
            }

        normalized = _to_json_safe(raw_result)
        if isinstance(normalized, dict) and normalized.get("ok") is False:
            is_blocked = bool(normalized.get("blocked"))
            err_msg = str(normalized.get("error") or normalized.get("reason") or "Tool error.")
            self._emit_audit(
                audit,
                run_id=run_id,
                event_key=event_key,
                provider=provider,
                mode=mode,
                event_type="blocked_action" if is_blocked else "error",
                tool_name=name,
                allowed=not is_blocked,
                reason=err_msg,
                payload={"result": _truncate_for_audit(normalized)},
            )
            return {**normalized, "tool": name}

        result_payload: dict[str, Any] = {"result": _truncate_for_audit(normalized)}
        response: dict[str, Any] = {"ok": True, "tool": name, "result": normalized}
        if rf_clamped:
            clamp_info = {
                "include_rf": False,
                "rule": f"source_disabled:{SOURCE_CATEGORY_RF}",
            }
            result_payload["policy_clamped"] = clamp_info
            response["policy_clamped"] = clamp_info
        self._emit_audit(
            audit,
            run_id=run_id,
            event_key=event_key,
            provider=provider,
            mode=mode,
            event_type="tool_result",
            tool_name=name,
            allowed=True,
            reason="ok",
            payload=result_payload,
        )
        return response


def _resolve_client[TClient](
    provided: ClientOrFactory[TClient],
    default_factory: Callable[[], TClient | None],
) -> TClient | None:
    if provided is not None:
        if hasattr(provided, "_mock_return_value"):
            return cast(TClient, provided)
        if callable(provided):
            try:
                return provided()
            except ConfigurationError:
                return None
        return provided
    try:
        return default_factory()
    except ConfigurationError:
        return None


def _default_splunk_factory() -> SplunkClient | None:
    cfg = get_splunk_config(required=False)
    if not cfg.has_auth:
        return None
    return SplunkClient()


def _default_splunk_es_factory() -> SplunkESClient | None:
    cfg = get_splunk_config(app=SPLUNK_ES_APP, required=False)
    if not cfg.has_auth:
        return None
    return SplunkESClient()


def _default_rf_factory() -> RecordedFutureClient | None:
    return RecordedFutureClient()


def _default_s1_factory() -> SentinelOneClient | None:
    return SentinelOneClient()


def _default_osint_factory() -> OSINTClient | None:
    return OSINTClient()


def _require_str_arg(args: Mapping[str, Any], key: str) -> str:
    val = args.get(key)
    if not isinstance(val, str) or not val.strip():
        raise ValueError(f"Missing or empty required string argument: '{key}'.")
    return val.strip()


def _opt_str(args: Mapping[str, Any], key: str) -> str | None:
    val = args.get(key)
    if val is None:
        return None
    text = str(val).strip()
    return text or None


def _opt_int(
    args: Mapping[str, Any],
    key: str,
    default: int,
    *,
    min_val: int = 1,
    max_val: int = 200,
) -> int:
    val = args.get(key)
    if val is None or isinstance(val, bool):
        return default
    try:
        parsed = int(val)
    except (TypeError, ValueError):
        return default
    return max(min_val, min(parsed, max_val))


def _opt_bool(args: Mapping[str, Any], key: str, default: bool) -> bool:
    val = args.get(key)
    if isinstance(val, bool):
        return val
    return default


def _opt_str_list_or_str(args: Mapping[str, Any], key: str) -> list[str] | str | None:
    val = args.get(key)
    if val is None or isinstance(val, (bytes, bytearray)):
        return None
    if isinstance(val, str):
        clean = val.strip()
        return clean or None
    if isinstance(val, Sequence):
        cleaned = [str(item).strip() for item in val if str(item).strip()]
        return cleaned or None
    return None


def _opt_str_list(args: Mapping[str, Any], key: str) -> list[str] | None:
    val = args.get(key)
    if val is None or isinstance(val, (bytes, bytearray)):
        return None
    if isinstance(val, str):
        cleaned = [part.strip() for part in val.split(",") if part.strip()]
        return cleaned or None
    if isinstance(val, Sequence):
        cleaned = [str(item).strip() for item in val if str(item).strip()]
        return cleaned or None
    return None


def _is_rf_configured(rf: Any) -> bool:
    if rf is None:
        return False
    if isinstance(rf, RecordedFutureClient) and not getattr(rf, "api_token", None):
        return False
    return True


def _is_s1_configured(s1: Any) -> bool:
    if s1 is None:
        return False
    if isinstance(s1, SentinelOneClient) and not getattr(s1, "has_auth", False):
        return False
    return True


def _infer_rf_v2_entity_type(value: str) -> str:
    clean = value.strip()
    try:
        resolved = classify_research_target(clean)
        v2_type = resolved.v2_type
        if v2_type:
            return v2_type
    except Exception:
        pass
    low = clean.lower()
    if low.startswith("cve-"):
        return "vulnerability"
    if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", clean):
        return "ip"
    if re.fullmatch(r"[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64}", low):
        return "hash"
    if low.startswith(("http://", "https://")):
        return "url"
    return "domain"
