"""Lossless-first TOON tool output compactor with deterministic tail distribution summaries."""

from __future__ import annotations

import json
from collections import Counter
from dataclasses import dataclass
from typing import Any

import toon_format

from soclens.agent.audit import redact_sensitive_data
from soclens.llm_runtime.token_budget import count_tokens

_NOISY_SPLUNK_KEYS: frozenset[str] = frozenset(
    {
        "_bkt",
        "_cd",
        "_indextime",
        "_si",
        "splunk_server",
        "splunk_server_group",
        "linecount",
        "punct",
        "_kv",
        "_subsecond",
        "_confstr",
        "eventtype_dup",
    }
)

_DISTRIBUTION_FIELDS: tuple[str, ...] = (
    "host",
    "user",
    "src",
    "src_ip",
    "dest",
    "dest_ip",
    "action",
    "EventCode",
    "sourcetype",
    "process_name",
    "status",
    "severity",
)

_ROW_CONTAINER_KEYS: tuple[str, ...] = (
    "results",
    "notables",
    "findings",
    "threats",
    "agents",
    "alerts",
    "rows",
    "events",
    "items",
)


@dataclass(slots=True)
class CompactionResult:
    compacted_text: str
    raw_json_redacted: str
    format: str
    raw_tokens: int
    compacted_tokens: int
    savings_pct: float
    total_rows: int
    inline_rows: int
    spilled: bool

    def to_metadata(self) -> dict[str, Any]:
        return {
            "format": self.format,
            "raw_tokens": self.raw_tokens,
            "compacted_tokens": self.compacted_tokens,
            "savings_pct": self.savings_pct,
            "total_rows": self.total_rows,
            "inline_rows": self.inline_rows,
            "spilled": self.spilled,
        }


def _strip_noisy_fields(obj: Any) -> Any:
    if isinstance(obj, dict):
        cleaned: dict[str, Any] = {}
        seen_eventtypes: set[str] = set()
        for k, v in obj.items():
            ks = str(k)
            if ks in _NOISY_SPLUNK_KEYS or ks.startswith("tag::"):
                continue
            if v is None or v == "" or v == [] or v == {}:
                continue
            if ks == "eventtype" and isinstance(v, list):
                deduped = []
                for x in v:
                    xs = str(x)
                    if xs not in seen_eventtypes:
                        seen_eventtypes.add(xs)
                        deduped.append(x)
                if deduped:
                    cleaned[ks] = deduped
                continue
            cleaned[ks] = _strip_noisy_fields(v)
        return cleaned
    if isinstance(obj, list):
        return [_strip_noisy_fields(item) for item in obj]
    return obj


def _find_rows_container(payload: Any) -> tuple[str | None, list[Any]]:
    if isinstance(payload, list):
        return None, payload
    if isinstance(payload, dict):
        for key in _ROW_CONTAINER_KEYS:
            val = payload.get(key)
            if isinstance(val, list) and val:
                return key, val
    return None, []


def _build_tail_distribution(rows: list[Any], *, start_idx: int) -> dict[str, Any]:
    tail = [r for r in rows[start_idx:] if isinstance(r, dict)]
    summary: dict[str, Any] = {
        "omitted_rows": max(0, len(rows) - start_idx),
        "total_rows": len(rows),
        "top_values": {},
    }
    if not tail:
        return summary
    top_values: dict[str, list[dict[str, Any]]] = {}
    for field in _DISTRIBUTION_FIELDS:
        cnt: Counter[str] = Counter()
        for row in tail:
            val = row.get(field)
            if val is not None and val != "":
                if isinstance(val, list):
                    for item in val[:4]:
                        cnt[str(item)[:80]] += 1
                else:
                    cnt[str(val)[:80]] += 1
        if cnt:
            top_values[field] = [{"value": k, "count": v} for k, v in cnt.most_common(5)]
    summary["top_values"] = top_values
    return summary


def compact_tool_result(
    payload: Any,
    *,
    call_id: str = "",
    is_copilot: bool = False,
    max_inline_rows: int | None = None,
    max_tokens: int | None = None,
) -> CompactionResult:
    """Compact a tool output into TOON TSV format with deterministic tail distribution if spilled."""
    redacted_payload = redact_sensitive_data(payload, preserve_env_var_refs=True)
    raw_json_redacted = json.dumps(redacted_payload, ensure_ascii=False, default=str)
    raw_tokens = max(1, count_tokens(raw_json_redacted))

    row_cap = max_inline_rows if max_inline_rows is not None else (15 if is_copilot else 40)
    tok_cap = max_tokens if max_tokens is not None else (900 if is_copilot else 3500)

    cleaned = _strip_noisy_fields(redacted_payload)
    row_key, rows = _find_rows_container(cleaned)
    total_rows = len(rows)

    def _encode_slice(inline_n: int) -> tuple[str, bool]:
        spilled = total_rows > inline_n
        candidate: Any
        if row_key is not None and isinstance(cleaned, dict):
            candidate = dict(cleaned)
            candidate[row_key] = rows[:inline_n]
            if spilled:
                candidate["_tail_distribution"] = _build_tail_distribution(rows, start_idx=inline_n)
                candidate["_expand_hint"] = (
                    f"Call local_expand_tool_result(call_id={call_id!r}, filter_text=..., offset={inline_n}, limit=25) "
                    "to inspect omitted rows."
                )
        elif isinstance(cleaned, list):
            if spilled:
                candidate = {
                    "rows": rows[:inline_n],
                    "_tail_distribution": _build_tail_distribution(rows, start_idx=inline_n),
                    "_expand_hint": (
                        f"Call local_expand_tool_result(call_id={call_id!r}, filter_text=..., offset={inline_n}, limit=25) "
                        "to inspect omitted rows."
                    ),
                }
            else:
                candidate = rows[:inline_n]
        else:
            candidate = cleaned

        try:
            encoded = toon_format.encode(candidate, delimiter="\t")
        except Exception:
            encoded = json.dumps(candidate, ensure_ascii=False, default=str)
        return encoded, spilled

    inline_n = min(total_rows, row_cap) if total_rows else 0
    compacted_text, spilled = _encode_slice(inline_n)
    compacted_tokens = count_tokens(compacted_text)

    # Shrink inline rows deterministically (keeping tail distribution intact) if still above tok_cap
    while total_rows > 0 and inline_n > 3 and compacted_tokens > tok_cap:
        inline_n = max(3, inline_n // 2)
        compacted_text, spilled = _encode_slice(inline_n)
        compacted_tokens = count_tokens(compacted_text)

    fmt = "toon"
    # If TOON didn't save tokens on a tiny scalar payload, keep whichever is smaller
    if compacted_tokens > raw_tokens and not spilled and total_rows <= 1:
        compacted_text = raw_json_redacted
        compacted_tokens = raw_tokens
        fmt = "json"

    savings_pct = round(max(0.0, (1.0 - (compacted_tokens / max(1, raw_tokens))) * 100.0), 1)
    return CompactionResult(
        compacted_text=compacted_text,
        raw_json_redacted=raw_json_redacted,
        format=fmt,
        raw_tokens=raw_tokens,
        compacted_tokens=compacted_tokens,
        savings_pct=savings_pct,
        total_rows=total_rows,
        inline_rows=inline_n,
        spilled=spilled,
    )
