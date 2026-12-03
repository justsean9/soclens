"""Per-run reversible tool spill cache for local_expand_tool_result."""

from __future__ import annotations

import contextvars
import json
import threading
from typing import Any

from soclens.agent.audit import redact_sensitive_data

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


class RunToolSpillCache:
    """In-memory per-investigation cache storing full redacted tool outputs keyed by call_id."""

    def __init__(self, *, max_entries: int = 128) -> None:
        self._lock = threading.RLock()
        self._max_entries = max(8, int(max_entries))
        self._entries: dict[str, dict[str, Any]] = {}
        self._order: list[str] = []

    def store(self, call_id: str, *, tool_name: str, payload: Any) -> None:
        cid = str(call_id or "").strip()
        if not cid:
            return
        safe_payload = redact_sensitive_data(payload, preserve_env_var_refs=True)
        with self._lock:
            if cid not in self._entries:
                self._order.append(cid)
            self._entries[cid] = {
                "call_id": cid,
                "tool_name": str(tool_name or ""),
                "payload": safe_payload,
            }
            while len(self._order) > self._max_entries:
                evict_id = self._order.pop(0)
                self._entries.pop(evict_id, None)

    def expand(
        self,
        call_id: str,
        *,
        filter_text: str = "",
        offset: int = 0,
        limit: int = 25,
    ) -> dict[str, Any]:
        cid = str(call_id or "").strip()
        with self._lock:
            entry = self._entries.get(cid)
        if entry is None:
            return {
                "ok": False,
                "error": f"No spilled tool result found for call_id '{cid}' in the current run.",
            }

        payload = entry["payload"]
        filt = str(filter_text or "").strip().lower()
        eff_offset = max(0, int(offset))
        eff_limit = max(1, min(int(limit), 100))

        rows: list[Any] | None = None
        if isinstance(payload, list):
            rows = payload
        elif isinstance(payload, dict):
            for k in _ROW_CONTAINER_KEYS:
                val = payload.get(k)
                if isinstance(val, list):
                    rows = val
                    break

        if rows is not None:
            matched = rows
            if filt:
                matched = [
                    r
                    for r in rows
                    if filt in json.dumps(r, ensure_ascii=False, default=str).lower()
                ]
            sliced = matched[eff_offset : eff_offset + eff_limit]
            return {
                "ok": True,
                "call_id": cid,
                "tool_name": entry["tool_name"],
                "total_rows": len(rows),
                "matched_rows": len(matched),
                "offset": eff_offset,
                "limit": eff_limit,
                "returned_rows": len(sliced),
                "rows": sliced,
            }

        # Non-list payload: return filtered/paged JSON slice
        raw_txt = json.dumps(payload, ensure_ascii=False, default=str)
        if filt and filt not in raw_txt.lower():
            return {
                "ok": True,
                "call_id": cid,
                "tool_name": entry["tool_name"],
                "matched_rows": 0,
                "rows": [],
            }
        return {
            "ok": True,
            "call_id": cid,
            "tool_name": entry["tool_name"],
            "payload": payload,
        }

    def clear(self) -> None:
        with self._lock:
            self._entries.clear()
            self._order.clear()

    def __len__(self) -> int:
        with self._lock:
            return len(self._entries)


_ACTIVE_SPILL_CACHE: contextvars.ContextVar[RunToolSpillCache | None] = contextvars.ContextVar(
    "soclens_active_spill_cache", default=None
)


def get_active_spill_cache() -> RunToolSpillCache | None:
    return _ACTIVE_SPILL_CACHE.get()


def set_active_spill_cache(cache: RunToolSpillCache | None) -> contextvars.Token[RunToolSpillCache | None]:
    return _ACTIVE_SPILL_CACHE.set(cache)


def reset_active_spill_cache(token: contextvars.Token[RunToolSpillCache | None]) -> None:
    _ACTIVE_SPILL_CACHE.reset(token)
