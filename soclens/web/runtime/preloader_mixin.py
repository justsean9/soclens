"""WebRuntimeState subsystem mixin: RuntimePreloaderMixin."""

from __future__ import annotations

import contextlib
import copy
import logging
import re
import threading
import time
import weakref
from collections.abc import Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from soclens.alert_cache import (
    CACHE_SOURCE_ES,
    CACHE_SOURCE_RF,
    CACHE_SOURCE_RF_PLAYBOOK,
    CACHE_SOURCE_S1,
    FAST_POLL_WINDOW_SECONDS,
    MAX_ALERT_CACHE_DAYS,
    MAX_ALERT_CACHE_SECONDS,
    build_cached_item_current_state,
    build_source_item_states,
    cached_item_id,
    canonical_timeframe_for_seconds,
    compute_delta_changes,
    entry_covered_seconds,
    entry_covered_timeframe,
    entry_covers_timeframe,
    filter_items_within_max_age,
    get_source_fast_poll_seconds,
    get_source_refresh_seconds,
    is_uncacheable_beyond_30d,
    item_state_key,
    merge_covered_range,
    merge_delta_items,
    reconcile_details_with_items,
    timeframe_window_seconds,
)
from soclens.client import RecordedFutureError
from soclens.event_tracker import (
    infer_s1_source_kind,
    normalize_unique_event,
)
from soclens.filters import (
    build_alerts_v3_triggered_param,
    build_playbook_date_range,
    compute_timeframe_bounds,
)
from soclens.note_utils import merge_normalized_notes, summarize_notes
from soclens.settings import (
    is_settings_locked,
)
from soclens.web.runtime.helpers import (
    _PRELOAD_SOURCES_DEFAULT,
    _accepts_kwarg,
    _es_earliest_latest,
    _get_session_override_obj,
    _log_source_fetch_start,
    resolve_queue_timeframe,
)
from soclens.web.runtime.notes_identity_mixin import RuntimeNotesIdentityMixin
from soclens.web.security import (
    redact_web_payload,
)

if TYPE_CHECKING:
    pass

logger = logging.getLogger("soclens.web")

def _state_mod() -> Any:
    import soclens.web.state as _st

    return _st

class RuntimePreloaderMixin(RuntimeNotesIdentityMixin):
    def get_source_errors(self) -> dict[str, dict[str, Any]]:
        """Return redacted per-source preload/fetch errors."""
        with self._preload_lock:
            return {k: dict(v) for k, v in self._preload_errors.items()}

    def _record_source_error(
        self,
        source: str,
        message: str,
        *,
        status_code: int | None = None,
        category: str = "api_error",
    ) -> dict[str, Any]:
        safe_msg = str(redact_web_payload(message))
        err_obj: dict[str, Any] = {
            "source": source,
            "message": safe_msg,
            "status_code": status_code,
            "category": category,
            "updated_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        }
        with self._preload_lock:
            self._preload_errors[source] = err_obj
        return err_obj

    def _clear_source_error(self, source: str) -> None:
        with self._preload_lock:
            self._preload_errors.pop(source, None)

    @staticmethod
    def _classify_source_exception(exc: Exception) -> tuple[int | None, str]:
        raw_sc = getattr(exc, "status_code", None)
        sc: int | None = raw_sc if isinstance(raw_sc, int) else None
        msg = str(exc)
        if sc is None:
            m = re.search(r"(?:http\s+|status[=:\s]+)(\d{3})\b", msg, re.IGNORECASE)
            if m:
                sc = int(m.group(1))
        if sc in (401, 403):
            return sc, "auth"
        if sc == 429:
            return sc, "rate_limit"
        name_low = type(exc).__name__.lower()
        if "timeout" in name_low:
            return sc, "timeout"
        if "connection" in name_low:
            return sc, "connection"
        if "auth" in name_low:
            return sc, "auth"
        return sc, "api_error"

    def _store_transient_live_items(
        self,
        source: str,
        scope_key: str,
        items: Sequence[Mapping[str, Any]],
        meta: Mapping[str, Any] | None = None,
    ) -> None:
        now = time.time()
        clean_items = [dict(x) for x in items if isinstance(x, Mapping)]
        clean_meta = dict(meta) if isinstance(meta, Mapping) else {}
        with self._uncached_live_lock:
            stale_keys = [
                k for k, (ts, _it, _m) in self._uncached_live_results.items() if (now - ts) > 300.0
            ]
            for sk in stale_keys:
                self._uncached_live_results.pop(sk, None)
            self._uncached_live_results[(source, scope_key)] = (now, clean_items, clean_meta)
            while len(self._uncached_live_results) > 32:
                oldest_k = next(iter(self._uncached_live_results))
                self._uncached_live_results.pop(oldest_k, None)

    def get_transient_live_items(
        self,
        source: str,
        scope_key: str,
        *,
        max_age_seconds: float = 120.0,
    ) -> tuple[list[dict[str, Any]], dict[str, Any]] | None:
        """Return recent uncached live items (e.g., >30d queries) without persisting them to DB."""
        now = time.time()
        with self._uncached_live_lock:
            rec = self._uncached_live_results.get((source, scope_key))
            if rec is None:
                return None
            ts, items, meta = rec
            if (now - ts) > float(max_age_seconds):
                self._uncached_live_results.pop((source, scope_key), None)
                return None
            return [dict(x) for x in items], dict(meta)

    @staticmethod
    def _carry_forward_cached_enrichments(
        prev_items: Sequence[Mapping[str, Any]] | None,
        target_items: list[dict[str, Any]],
        *,
        source: str,
        authoritative_note_ids: set[str] | None = None,
    ) -> None:
        """Preserve previously hydrated notes (and S1 local attribution) across summary polls.

        Items whose notes were authoritatively fetched from the end system
        (``authoritative_note_ids``) replace stale cached notes cleanly so note
        edits and deletions synchronize accurately.
        """
        if not prev_items or not target_items:
            return
        prev_by_key: dict[str, Mapping[str, Any]] = {}
        for pit in prev_items:
            if not isinstance(pit, Mapping):
                continue
            pid = cached_item_id(pit)
            if not pid:
                continue
            skey = item_state_key(pid, str(pit.get("_instance_id") or "").strip())
            prev_by_key[skey] = pit
            prev_by_key.setdefault(pid, pit)
        if not prev_by_key:
            return
        auth_ids = authoritative_note_ids or set()
        for item in target_items:
            iid = cached_item_id(item)
            if not iid:
                continue
            skey = item_state_key(iid, str(item.get("_instance_id") or "").strip())
            prev = prev_by_key.get(skey) or prev_by_key.get(iid)
            if prev is None:
                continue
            cur_notes = item.get("notes")
            if iid in auth_ids or skey in auth_ids:
                cur_norm = merge_normalized_notes(cur_notes or [], [], default_source=source)
                item["notes"] = cur_norm
                cnt, latest = summarize_notes(cur_norm)
                item["notes_count"] = cnt
                item["latest_note"] = latest
            else:
                prev_notes = prev.get("notes")
                if (
                    isinstance(prev_notes, Sequence)
                    and not isinstance(prev_notes, (str, bytes, bytearray))
                    and prev_notes
                ):
                    merged = merge_normalized_notes(cur_notes or [], prev_notes, default_source=source)
                    item["notes"] = merged
                    cnt, latest = summarize_notes(merged)
                    item["notes_count"] = cnt
                    item["latest_note"] = latest
            if source == CACHE_SOURCE_S1:
                if not str(item.get("assignedTo") or "").strip() and str(prev.get("assignedTo") or "").strip():
                    item["assignedTo"] = str(prev.get("assignedTo") or "").strip()
            elif source in (CACHE_SOURCE_RF, CACHE_SOURCE_RF_PLAYBOOK):
                if (
                    (iid not in auth_ids and skey not in auth_ids)
                    and not item.get("_detail_loaded")
                    and prev.get("_detail_loaded")
                ):
                    ts_key = "status_date" if source == CACHE_SOURCE_RF else "updated"
                    same_summary = (
                        str(item.get("status") or "").strip() == str(prev.get("status") or "").strip()
                        and (
                            not str(item.get("assignee") or "").strip()
                            or str(item.get("assignee") or "").strip() == str(prev.get("assignee") or "").strip()
                        )
                        and str(item.get("priority") or "").strip() == str(prev.get("priority") or "").strip()
                        and str(item.get(ts_key) or "").strip() == str(prev.get(ts_key) or "").strip()
                    )
                    if same_summary:
                        for det_fk in (
                            "_detail_loaded",
                            "assignee",
                            "owner_name",
                            "raw",
                            "hits",
                            "hits_count",
                            "ai_insights",
                            "screenshot_ids",
                            "image_keys",
                        ):
                            if prev.get(det_fk) not in (None, "", []):
                                item[det_fk] = copy.deepcopy(prev[det_fk])

    def _sync_existing_unique_events_from_items(
        self,
        source: str,
        items: Sequence[Mapping[str, Any]],
        *,
        prev_items: Sequence[Mapping[str, Any]] | None = None,
    ) -> int:
        """Keep existing ``unique_events`` rows synchronized when cached alert state/notes change."""
        if self.storage_error is not None or not items:
            return 0
        prev_sigs: dict[str, str] = {}
        if prev_items:
            for pit in prev_items:
                if not isinstance(pit, Mapping):
                    continue
                pid = cached_item_id(pit)
                if not pid:
                    continue
                pskey = item_state_key(pid, str(pit.get("_instance_id") or "").strip())
                st = build_cached_item_current_state(pit, source=source)
                prev_sigs[pskey] = str(st.get("signature") or "")
                prev_sigs.setdefault(pid, str(st.get("signature") or ""))
        updated = 0
        for item in items:
            if not isinstance(item, Mapping):
                continue
            iid = cached_item_id(item)
            if not iid:
                continue
            skey = item_state_key(iid, str(item.get("_instance_id") or "").strip())
            if prev_items is not None:
                cur_sig = str(build_cached_item_current_state(item, source=source).get("signature") or "")
                old_sig = prev_sigs.get(skey) or prev_sigs.get(iid)
                if old_sig and old_sig == cur_sig:
                    continue
            if source == CACHE_SOURCE_ES:
                sk: Any = "splunk_es"
            elif source == CACHE_SOURCE_RF:
                sk = "rf_alert"
            elif source == CACHE_SOURCE_RF_PLAYBOOK:
                sk = "rf_playbook"
            elif source == CACHE_SOURCE_S1:
                sk = infer_s1_source_kind(item)
            else:
                continue
            try:
                ev = normalize_unique_event(sk, item)
                existing_row = self.storage.get_unique_event(ev.event_key)
                if existing_row is None:
                    continue
                self.storage.upsert_unique_event(ev.to_dict())
                updated += 1
            except Exception as exc:
                logger.debug("UniqueEvent sync skipped for %s/%s: %s", source, iid, exc)
        return updated

    @staticmethod
    def _merge_meta_dicts(
        base_meta: Mapping[str, Any] | None,
        extra_meta: Mapping[str, Any] | None,
    ) -> dict[str, Any]:
        merged_meta = dict(base_meta) if isinstance(base_meta, Mapping) else {}
        if extra_meta:
            for mk, mv in extra_meta.items():
                if (
                    mk == "details"
                    and isinstance(mv, Mapping)
                    and isinstance(merged_meta.get("details"), Mapping)
                ):
                    det = dict(merged_meta["details"])
                    det.update(mv)
                    merged_meta["details"] = det
                else:
                    merged_meta[mk] = mv
        return merged_meta

    def _store_merged_snapshot_items(
        self,
        source: str,
        new_items: Sequence[Mapping[str, Any]],
        *,
        canon_tf: str,
        cache_tf: str,
        date_from: str = "",
        date_to: str = "",
        meta: Mapping[str, Any] | None = None,
        delta_base_entry: Any = None,
        poll_kind: str = "full",
        truncated: bool = False,
        skip_if_unchanged: bool = False,
    ) -> tuple[list[dict[str, Any]], str, bool]:
        """Persist alert updates while preserving up to 30d DB cache across narrower refreshes."""
        now = time.time()
        incoming = [dict(x) for x in new_items if isinstance(x, Mapping)]
        clean_meta = dict(meta) if isinstance(meta, Mapping) else {}
        raw_auth_ids = clean_meta.pop("_authoritative_note_ids", None)
        auth_ids_set: set[str] = (
            {str(x).strip() for x in raw_auth_ids if str(x).strip()}
            if isinstance(raw_auth_ids, (list, set, tuple))
            else set()
        )
        meta = clean_meta or None
        beyond_30d = is_uncacheable_beyond_30d(
            canon_tf, date_from=date_from, date_to=date_to, now=now
        )

        if beyond_30d:
            self._store_transient_live_items(source, cache_tf, incoming, meta)
            cacheable = filter_items_within_max_age(
                incoming, max_age_seconds=MAX_ALERT_CACHE_SECONDS, now=now
            )
            req_start, req_end = compute_timeframe_bounds(
                canon_tf,
                date_from=date_from,
                date_to=date_to,
                now_utc=datetime.fromtimestamp(now, tz=UTC),
            )
            if canon_tf.startswith("older_") or (
                req_end is not None and req_end.timestamp() < (now - MAX_ALERT_CACHE_SECONDS)
            ):
                return incoming, cache_tf, False

            prev_entry = delta_base_entry or self.alert_cache.get(source)
            prev_cov_secs = min(MAX_ALERT_CACHE_SECONDS, entry_covered_seconds(prev_entry))
            if prev_entry is None and not cacheable:
                return incoming, cache_tf, False

            can_promote_30d = (
                canon_tf in ("last_60d", "last_90d", "any")
                and not truncated
            ) or (
                canon_tf == "custom"
                and not truncated
                and (req_end is None or req_end.timestamp() >= (now - 3600.0))
            )
            eff_cov_secs = (
                MAX_ALERT_CACHE_SECONDS
                if can_promote_30d
                else min(MAX_ALERT_CACHE_SECONDS, max(prev_cov_secs, 86400.0 if cacheable else 0.0))
            )
            stored_tf = (
                "last_30d"
                if can_promote_30d
                else (
                    entry_covered_timeframe(prev_entry)
                    if prev_entry is not None
                    else canonical_timeframe_for_seconds(eff_cov_secs)
                )
            )
            prev_items = prev_entry.items if prev_entry is not None else []
            keep_secs = max(eff_cov_secs, MAX_ALERT_CACHE_SECONDS if can_promote_30d else 86400.0)
            merged_items = merge_delta_items(
                prev_items, cacheable, max_age_seconds=keep_secs, now=now
            )
            merged_meta = self._merge_meta_dicts(
                prev_entry.meta if prev_entry is not None else None, meta
            )
            merged_meta["max_cache_days"] = MAX_ALERT_CACHE_DAYS
            if eff_cov_secs > 0:
                merged_meta["covered_seconds"] = eff_cov_secs
                merged_meta["covered_timeframe"] = stored_tf
                prev_since = merged_meta.get("covered_since")
                if prev_since is not None and not can_promote_30d:
                    try:
                        merged_meta["covered_since"] = max(
                            float(prev_since), now - MAX_ALERT_CACHE_SECONDS
                        )
                    except (TypeError, ValueError):
                        merged_meta["covered_since"] = now - eff_cov_secs
                else:
                    merged_meta["covered_since"] = now - eff_cov_secs
            merged_meta["last_24h_refreshed_at"] = now
            if can_promote_30d:
                merged_meta["last_full_refresh_at"] = now
            self.alert_cache.put(
                source, merged_items, timeframe=stored_tf, meta=merged_meta, fetched_at=now
            )
            return incoming, stored_tf, True

        req_secs_raw = timeframe_window_seconds(canon_tf)
        req_secs = (
            min(MAX_ALERT_CACHE_SECONDS, float(req_secs_raw))
            if req_secs_raw is not None
            else None
        )
        prev_entry = delta_base_entry or self.alert_cache.get(source)
        prev_cov_secs = min(MAX_ALERT_CACHE_SECONDS, entry_covered_seconds(prev_entry))
        prev_meta = (
            dict(prev_entry.meta)
            if (prev_entry is not None and isinstance(prev_entry.meta, Mapping))
            else {}
        )

        is_partial_merge = (
            poll_kind in ("15m", "delta", "workbench")
            or delta_base_entry is not None
            or (
                canon_tf != "custom"
                and req_secs is not None
                and prev_entry is not None
                and prev_cov_secs > req_secs
            )
            or (
                canon_tf == "custom"
                and prev_entry is not None
                and (prev_cov_secs >= 86400.0 or bool(prev_meta.get("covered_ranges")))
            )
        )

        if is_partial_merge:
            if skip_if_unchanged and prev_entry is not None:
                diff_incoming = [dict(x) for x in incoming]
                if prev_entry.items and diff_incoming:
                    self._carry_forward_cached_enrichments(
                        prev_entry.items,
                        diff_incoming,
                        source=source,
                        authoritative_note_ids=auth_ids_set,
                    )
                new_cnt, upd_cnt = compute_delta_changes(prev_entry.items, diff_incoming)
                if new_cnt == 0 and upd_cnt == 0:
                    existing_tf = entry_covered_timeframe(prev_entry)
                    return [dict(x) for x in prev_entry.items], existing_tf, False

            req_start, req_end = (
                compute_timeframe_bounds(
                    "custom",
                    date_from=date_from,
                    date_to=date_to,
                    now_utc=datetime.fromtimestamp(now, tz=UTC),
                )
                if canon_tf == "custom"
                else (None, None)
            )
            custom_span_secs = (
                max(0.0, now - req_start.timestamp() + 120.0)
                if req_start is not None
                else 0.0
            )
            if prev_entry is not None:
                keep_secs = min(
                    MAX_ALERT_CACHE_SECONDS,
                    max(prev_cov_secs, float(req_secs or FAST_POLL_WINDOW_SECONDS), custom_span_secs),
                )
            elif poll_kind == "15m":
                keep_secs = float(req_secs or FAST_POLL_WINDOW_SECONDS)
            else:
                keep_secs = min(
                    MAX_ALERT_CACHE_SECONDS,
                    max(float(req_secs or 86400.0), custom_span_secs),
                )

            stored_items = merge_delta_items(
                prev_entry.items if prev_entry is not None else [],
                incoming,
                max_age_seconds=keep_secs,
                now=now,
            )
            eff_cov_secs = (
                min(MAX_ALERT_CACHE_SECONDS, max(prev_cov_secs, float(req_secs or 0.0)))
                if canon_tf != "custom"
                else prev_cov_secs
            )
            if eff_cov_secs <= 0 and canon_tf != "custom":
                eff_cov_secs = float(req_secs or FAST_POLL_WINDOW_SECONDS)

            merged_meta = self._merge_meta_dicts(prev_meta, meta)
            merged_meta["max_cache_days"] = MAX_ALERT_CACHE_DAYS
            if canon_tf == "custom" and req_start is not None:
                start_ep = max(now - MAX_ALERT_CACHE_SECONDS, req_start.timestamp())
                end_ep = min(now, req_end.timestamp()) if req_end is not None else now
                seed_ranges = prev_meta.get("covered_ranges")
                if not seed_ranges and prev_cov_secs > 0:
                    prev_anchor = (
                        min(now, prev_entry.fetched_at)
                        if (prev_entry is not None and prev_entry.fetched_at > 0)
                        else now
                    )
                    seed_ranges = [
                        [max(now - MAX_ALERT_CACHE_SECONDS, prev_anchor - prev_cov_secs), prev_anchor]
                    ]
                coalesced = merge_covered_range(seed_ranges, start_ep, end_ep, now=now)
                merged_meta["covered_ranges"] = coalesced
                for rs, re in coalesced:
                    if re >= (now - 600.0):
                        eff_cov_secs = min(
                            MAX_ALERT_CACHE_SECONDS,
                            max(eff_cov_secs, now - rs),
                        )
                        merged_meta["covered_since"] = rs
                        break

            if prev_entry is not None and str(prev_entry.timeframe or "").startswith("custom:") and eff_cov_secs <= 0:
                stored_tf = str(prev_entry.timeframe)
            elif eff_cov_secs > 0:
                stored_tf = canonical_timeframe_for_seconds(eff_cov_secs)
            else:
                stored_tf = cache_tf

            if eff_cov_secs > 0:
                merged_meta["covered_seconds"] = eff_cov_secs
                merged_meta["covered_timeframe"] = stored_tf
                if canon_tf != "custom" or "covered_since" not in merged_meta:
                    prev_since = prev_meta.get("covered_since")
                    if prev_since is not None:
                        try:
                            merged_meta["covered_since"] = max(
                                float(prev_since), now - keep_secs
                            )
                        except (TypeError, ValueError):
                            merged_meta["covered_since"] = now - eff_cov_secs
                    else:
                        merged_meta["covered_since"] = now - eff_cov_secs
            if prev_entry is not None and prev_entry.items:
                self._carry_forward_cached_enrichments(
                    prev_entry.items,
                    stored_items,
                    source=source,
                    authoritative_note_ids=auth_ids_set,
                )

        else:
            eff_cov_secs = float(req_secs or 0.0)
            prev_details_carry: dict[str, Any] = {}
            if isinstance(prev_meta.get("details"), Mapping):
                prev_details_carry = {"details": dict(prev_meta["details"])}
            if canon_tf == "custom":
                req_start, req_end = compute_timeframe_bounds(
                    "custom",
                    date_from=date_from,
                    date_to=date_to,
                    now_utc=datetime.fromtimestamp(now, tz=UTC),
                )
                stored_items = filter_items_within_max_age(
                    incoming, max_age_seconds=MAX_ALERT_CACHE_SECONDS, now=now
                )
                stored_tf = cache_tf
                merged_meta = self._merge_meta_dicts(prev_details_carry or None, meta)
                merged_meta["max_cache_days"] = MAX_ALERT_CACHE_DAYS
                if req_start is not None:
                    start_ep = max(now - MAX_ALERT_CACHE_SECONDS, req_start.timestamp())
                    end_ep = min(now, req_end.timestamp()) if req_end is not None else now
                    merged_meta["covered_ranges"] = merge_covered_range(
                        None, start_ep, end_ep, now=now
                    )
                merged_meta["covered_seconds"] = 0.0
                merged_meta["covered_timeframe"] = cache_tf
            else:
                eff_cov_secs = min(MAX_ALERT_CACHE_SECONDS, eff_cov_secs or 86400.0)
                stored_items = filter_items_within_max_age(
                    incoming, max_age_seconds=eff_cov_secs, now=now
                )
                stored_tf = canonical_timeframe_for_seconds(eff_cov_secs)
                base_meta_full = dict(prev_details_carry)
                if prev_meta.get("last_15m_poll_at"):
                    base_meta_full["last_15m_poll_at"] = prev_meta.get("last_15m_poll_at")
                merged_meta = self._merge_meta_dicts(
                    base_meta_full or None,
                    meta,
                )
                merged_meta["max_cache_days"] = MAX_ALERT_CACHE_DAYS
                merged_meta["covered_seconds"] = eff_cov_secs
                merged_meta["covered_timeframe"] = stored_tf
                merged_meta["covered_since"] = now - eff_cov_secs
            if prev_entry is not None and prev_entry.items:
                self._carry_forward_cached_enrichments(
                    prev_entry.items,
                    stored_items,
                    source=source,
                    authoritative_note_ids=auth_ids_set,
                )

        if isinstance(merged_meta.get("details"), Mapping):
            merged_meta["details"] = reconcile_details_with_items(
                merged_meta.get("details"),
                stored_items,
                source=source,
                prev_states=prev_meta.get("item_states")
                if isinstance(prev_meta.get("item_states"), Mapping)
                else None,
                authoritative_note_ids=auth_ids_set,
            )
        merged_meta["item_states"] = build_source_item_states(
            source,
            stored_items,
            details=merged_meta.get("details")
            if isinstance(merged_meta.get("details"), Mapping)
            else None,
            prev_states=prev_meta.get("item_states")
            if isinstance(prev_meta.get("item_states"), Mapping)
            else None,
            state_synced_at=now,
            notes_synced_at=now if auth_ids_set else None,
            notes_synced_ids=auth_ids_set or None,
        )

        if poll_kind == "15m":
            merged_meta["last_15m_poll_at"] = now
        elif (req_secs is not None and req_secs >= 86400.0) or canon_tf == "last_24h":
            merged_meta["last_24h_refreshed_at"] = now
            if (req_secs is not None and req_secs > 86400.0):
                merged_meta["last_full_refresh_at"] = now
        elif canon_tf == "custom":
            merged_meta["last_full_refresh_at"] = now

        self.alert_cache.put(
            source, stored_items, timeframe=stored_tf, meta=merged_meta, fetched_at=now
        )
        self._sync_existing_unique_events_from_items(
            source,
            stored_items,
            prev_items=prev_entry.items if prev_entry is not None else None,
        )
        return stored_items, stored_tf, True

    def store_workbench_24h_items(
        self,
        source: str,
        items: Sequence[Mapping[str, Any]],
        *,
        meta: Mapping[str, Any] | None = None,
    ) -> list[dict[str, Any]]:
        """Persist fresh 24h workbench items while preserving any wider multi-day DB cache."""
        stored, _tf, _changed = self._store_merged_snapshot_items(
            source,
            items,
            canon_tf="last_24h",
            cache_tf="last_24h",
            meta=meta,
            poll_kind="workbench",
        )
        return stored

    def _fetch_source_items(
        self,
        source: str,
        *,
        limit: int = 100,
        force_refresh: bool = False,
        query_tf: str = "last_24h",
        query_from: str = "",
        query_to: str = "",
        is_fast_poll: bool = False,
    ) -> tuple[str, list[dict[str, Any]], dict[str, Any], bool, Exception | None]:
        """Fetch raw/normalized alerts for ``source`` with pagination support.

        Returns ``(status, items, meta, truncated, last_exc)``.
        """
        req_secs = timeframe_window_seconds(query_tf)
        multi_day = (
            query_tf in ("custom", "any")
            or query_tf.startswith("older_")
            or (req_secs is not None and req_secs > 86400.0)
        )
        want_paginate = is_fast_poll or multi_day
        max_pages = 20 if is_fast_poll else (30 if multi_day else 1)

        if source == CACHE_SOURCE_RF:
            rf_clients = self.get_rf_clients()
            if not rf_clients:
                return "unconfigured", [], {}, False, None
            core_fp = self.get_service_credential_fp("recorded_future")
            denial = None if force_refresh else self.api_access.get_denial("alerts_v3", credential_fp=core_fp)
            if denial is not None and denial.get("status_code") != 401 and len(rf_clients) == 1:
                reason = str(denial.get("reason") or "Recorded Future alerts_v3 access denied")
                sc = denial.get("status_code") if isinstance(denial.get("status_code"), int) else 403
                self._record_source_error(source, reason, status_code=sc, category="denied")
                return "denied", [], {}, False, None
            if denial is not None and denial.get("status_code") == 401:
                logger.info("Re-probing %s live after prior 401 denial (fp=%s).", source, core_fp)
            _log_source_fetch_start(source, query_tf, len(rf_clients), is_fast_poll=is_fast_poll)
            from soclens.rf_formatters import extract_alerts_v3, normalize_alert_v3

            page_limit = (
                min(1000, max(int(limit or 100), 500))
                if want_paginate
                else int(limit or 100)
            )
            all_items: list[dict[str, Any]] = []
            total_v3 = 0
            truncated = False
            last_exc: Exception | None = None
            any_ok = False
            for inst_id, inst_label, rf in rf_clients:
                try:
                    search_v3 = rf.search_alerts_v3
                    accepts_triggered = _accepts_kwarg(search_v3, "triggered")
                    accepts_offset = _accepts_kwarg(search_v3, "offset")
                    triggered = (
                        build_alerts_v3_triggered_param(
                            query_tf, date_from=query_from, date_to=query_to
                        )
                        if accepts_triggered
                        else None
                    )
                    offset = 0
                    inst_items: list[dict[str, Any]] = []
                    seen_ids: set[str] = set()
                    inst_total = 0
                    for page_idx in range(max_pages):
                        if self.shutdown_event.is_set() or self._cleaned_up:
                            return "cancelled", [], {}, truncated, None
                        call_kw: dict[str, Any] = {"limit": page_limit}
                        if triggered:
                            call_kw["triggered"] = triggered
                        if accepts_offset and offset > 0:
                            call_kw["offset"] = offset
                        raw_resp = search_v3(**call_kw)
                        raw_v3, page_total = extract_alerts_v3(raw_resp)
                        if page_total:
                            inst_total = int(page_total)
                        new_added = 0
                        for x in raw_v3:
                            norm = normalize_alert_v3(x)
                            norm["_instance_id"] = inst_id
                            norm["_instance_label"] = inst_label
                            aid = str(norm.get("id") or "")
                            if aid and aid in seen_ids:
                                continue
                            if aid:
                                seen_ids.add(aid)
                            inst_items.append(norm)
                            new_added += 1
                        if (
                            not want_paginate
                            or not accepts_offset
                            or len(raw_v3) < page_limit
                            or new_added == 0
                            or (inst_total > 0 and len(inst_items) >= inst_total)
                        ):
                            break
                        if page_idx + 1 >= max_pages:
                            truncated = True
                            break
                        offset += len(raw_v3)
                    total_v3 += int(inst_total or len(inst_items))
                    all_items.extend(inst_items)
                    any_ok = True
                except Exception as exc:
                    last_exc = exc
                    logger.warning("Alert fetch %s (%s) failed: %s", source, inst_label, exc)
            if not any_ok:
                return "error", [], {}, False, last_exc
            return "ok", all_items, {"total": total_v3}, truncated, None

        if source == CACHE_SOURCE_RF_PLAYBOOK:
            rf_clients = self.get_rf_clients()
            if not rf_clients:
                return "unconfigured", [], {}, False, None
            core_fp = self.get_service_credential_fp("recorded_future")
            denial = None if force_refresh else self.api_access.get_denial("playbook_alerts", credential_fp=core_fp)
            if denial is not None and denial.get("status_code") != 401 and len(rf_clients) == 1:
                reason = str(denial.get("reason") or "Recorded Future playbook_alerts access denied")
                sc = denial.get("status_code") if isinstance(denial.get("status_code"), int) else 403
                self._record_source_error(source, reason, status_code=sc, category="denied")
                return "denied", [], {}, False, None
            if denial is not None and denial.get("status_code") == 401:
                logger.info("Re-probing %s live after prior 401 denial (fp=%s).", source, core_fp)
            if not any(callable(getattr(cli, "search_playbook_alerts", None)) for _, _, cli in rf_clients):
                return "unavailable", [], {}, False, None
            _log_source_fetch_start(source, query_tf, len(rf_clients), is_fast_poll=is_fast_poll)
            from soclens.rf_formatters import (
                extract_playbook_alerts,
                normalize_playbook_alert,
            )

            page_limit = (
                min(500, max(int(limit or 100), 250))
                if want_paginate
                else int(limit or 100)
            )
            all_pb_items: list[dict[str, Any]] = []
            total_pb = 0
            truncated = False
            last_exc = None
            any_ok = False
            for inst_id, inst_label, rf in rf_clients:
                search_pb = getattr(rf, "search_playbook_alerts", None)
                if not callable(search_pb):
                    continue
                inst_key = str(inst_id or inst_label or "default")
                try:
                    accepts_updated = _accepts_kwarg(search_pb, "updated_range")
                    accepts_offset = _accepts_kwarg(search_pb, "offset")
                    pb_range = (
                        build_playbook_date_range(
                            query_tf, date_from=query_from, date_to=query_to
                        )
                        if accepts_updated and inst_key not in self._pb_updated_range_unsupported
                        else None
                    )
                    next_offset: str | None = None
                    pb_seen_offsets: set[str] = set()
                    pb_seen_ids: set[str] = set()
                    pb_inst_items: list[dict[str, Any]] = []
                    inst_total_pb = 0
                    for page_idx in range(max_pages):
                        if self.shutdown_event.is_set() or self._cleaned_up:
                            return "cancelled", [], {}, truncated, None
                        pb_call_kw: dict[str, Any] = {"limit": page_limit}
                        if pb_range:
                            pb_call_kw["updated_range"] = pb_range
                        if accepts_offset and next_offset:
                            pb_call_kw["offset"] = next_offset
                        try:
                            raw_resp = search_pb(**pb_call_kw)
                        except RecordedFutureError as exc:
                            if exc.status_code not in (400, 422) or "updated_range" not in pb_call_kw:
                                raise
                            logger.info(
                                "Alert fetch %s (%s) retrying without updated_range after HTTP %s.",
                                source,
                                inst_label,
                                exc.status_code,
                            )
                            self._pb_updated_range_unsupported.add(inst_key)
                            pb_range = None
                            fallback_kw: dict[str, Any] = {"limit": page_limit}
                            if accepts_offset and next_offset:
                                fallback_kw["offset"] = next_offset
                            raw_resp = search_pb(**fallback_kw)
                        raw_pb, page_total_pb = extract_playbook_alerts(raw_resp)
                        if page_total_pb:
                            inst_total_pb = int(page_total_pb)
                        new_added = 0
                        for x in raw_pb:
                            norm = normalize_playbook_alert(x)
                            norm["_instance_id"] = inst_id
                            norm["_instance_label"] = inst_label
                            aid = str(norm.get("id") or norm.get("playbook_alert_id") or "")
                            if aid and aid in pb_seen_ids:
                                continue
                            if aid:
                                pb_seen_ids.add(aid)
                            pb_inst_items.append(norm)
                            new_added += 1
                        resp_next = (
                            str(raw_resp.get("next_offset") or "")
                            if isinstance(raw_resp, Mapping)
                            else ""
                        )
                        if (
                            not want_paginate
                            or not accepts_offset
                            or not resp_next
                            or resp_next in pb_seen_offsets
                            or new_added == 0
                        ):
                            break
                        if page_idx + 1 >= max_pages:
                            truncated = True
                            break
                        pb_seen_offsets.add(resp_next)
                        next_offset = resp_next
                    total_pb += int(inst_total_pb or len(pb_inst_items))
                    all_pb_items.extend(pb_inst_items)
                    any_ok = True
                except Exception as exc:
                    last_exc = exc
                    logger.warning("Alert fetch %s (%s) failed: %s", source, inst_label, exc)
            if not any_ok:
                return "error", [], {}, False, last_exc
            return "ok", all_pb_items, {"total": total_pb}, truncated, None

        if source == CACHE_SOURCE_ES:
            es_clients = self.get_splunk_es_clients()
            if not es_clients:
                return "unconfigured", [], {}, False, None
            es_fp = self.get_service_credential_fp("splunk_es")
            denial = None if force_refresh else self.api_access.get_denial("splunk_es", credential_fp=es_fp)
            if denial is not None and denial.get("status_code") != 401 and len(es_clients) == 1:
                reason = str(denial.get("reason") or "Splunk ES access denied")
                sc = denial.get("status_code") if isinstance(denial.get("status_code"), int) else 403
                self._record_source_error(source, reason, status_code=sc, category="denied")
                return "denied", [], {}, False, None
            es_earliest, es_latest = _es_earliest_latest(
                query_tf, date_from=query_from, date_to=query_to
            )
            _log_source_fetch_start(source, query_tf, len(es_clients), is_fast_poll=is_fast_poll)
            page_limit = min(100, max(1, int(limit or 100)))
            all_es_items: list[dict[str, Any]] = []
            truncated = False
            last_exc = None
            any_ok = False
            for inst_id, inst_label, es in es_clients:
                try:
                    es_inst_items: list[dict[str, Any]] = []
                    es_seen_ids: set[str] = set()
                    hybrid_fn = getattr(es, "query_findings_hybrid", None)
                    if callable(hybrid_fn):
                        accepts_earliest = _accepts_kwarg(hybrid_fn, "earliest")
                        accepts_latest = _accepts_kwarg(hybrid_fn, "latest")
                        accepts_item_type = _accepts_kwarg(hybrid_fn, "item_type")
                        accepts_offset = _accepts_kwarg(hybrid_fn, "offset")
                        offset = 0
                        for page_idx in range(max_pages):
                            if self.shutdown_event.is_set() or self._cleaned_up:
                                return "cancelled", [], {}, truncated, None
                            es_kw: dict[str, Any] = {"limit": page_limit}
                            if accepts_earliest:
                                es_kw["earliest"] = es_earliest
                            if accepts_latest:
                                es_kw["latest"] = es_latest
                            if accepts_item_type:
                                es_kw["item_type"] = "all"
                            if accepts_offset and offset > 0:
                                es_kw["offset"] = offset
                            hres = hybrid_fn(**es_kw)
                            if isinstance(hres, dict):
                                batch = [
                                    dict(x) for x in (hres.get("items") or []) if isinstance(x, Mapping)
                                ]
                                total_hint = int(hres.get("total") or 0)
                            elif isinstance(hres, list):
                                batch = [dict(x) for x in hres if isinstance(x, Mapping)]
                                total_hint = 0
                            else:
                                batch = []
                                total_hint = 0
                            new_added = 0
                            for item in batch:
                                item["_instance_id"] = inst_id
                                item["_instance_label"] = inst_label
                                eid = str(item.get("id") or item.get("event_id") or "")
                                if eid and eid in es_seen_ids:
                                    continue
                                if eid:
                                    es_seen_ids.add(eid)
                                es_inst_items.append(item)
                                new_added += 1
                            if (
                                not want_paginate
                                or not accepts_offset
                                or len(batch) < page_limit
                                or new_added == 0
                                or (total_hint > 0 and len(es_inst_items) >= total_hint)
                            ):
                                break
                            if page_idx + 1 >= max_pages:
                                truncated = True
                                break
                            offset += len(batch)
                    else:
                        list_fn = es.list_notables
                        es_kw = {"limit": max(int(limit or 100), 1000) if want_paginate else int(limit or 100)}
                        if _accepts_kwarg(list_fn, "earliest"):
                            es_kw["earliest"] = es_earliest
                        if _accepts_kwarg(list_fn, "latest"):
                            es_kw["latest"] = es_latest
                        for item in list_fn(**es_kw):
                            if isinstance(item, Mapping):
                                row = dict(item)
                                row["_instance_id"] = inst_id
                                row["_instance_label"] = inst_label
                                es_inst_items.append(row)
                    list_notes_bulk_fn = (
                        getattr(es, "_list_notes_bulk_detailed", None)
                        or getattr(es, "list_notes_bulk", None)
                    )
                    list_notes_fn = getattr(es, "list_notes_hybrid", None) or getattr(es, "list_notes", None)
                    if callable(list_notes_bulk_fn) or callable(list_notes_fn):
                        notes_targets: list[tuple[dict[str, Any], str]] = []
                        for item in es_inst_items:
                            raw_item_val = item.get("raw")
                            raw_sub: Mapping[Any, Any] = raw_item_val if isinstance(raw_item_val, Mapping) else {}
                            expect_notes = bool(
                                item.get("has_notes")
                                or raw_sub.get("has_notes")
                                or int(item.get("note_count") or raw_sub.get("note_count") or raw_sub.get("count_notes") or 0) > 0
                            )
                            if not expect_notes or item.get("notes"):
                                continue
                            eid = str(item.get("event_id") or item.get("finding_id") or item.get("id") or "").strip()
                            if eid:
                                notes_targets.append((item, eid))
                        if notes_targets:
                            fetched_map: dict[str, list[Any]] = {}
                            if callable(getattr(es, "_list_notes_bulk_detailed", None)):
                                bulk_res, _bulk_meta = es._list_notes_bulk_detailed(
                                    [it_ref for it_ref, _ in notes_targets]
                                )
                                fetched_map = {
                                    k: list(v.get("items") or [])
                                    for k, v in bulk_res.items()
                                    if isinstance(v, Mapping)
                                }
                            elif callable(getattr(es, "list_notes_bulk", None)):
                                bulk_res = es.list_notes_bulk(
                                    [it_ref for it_ref, _ in notes_targets]
                                )
                                fetched_map = {
                                    k: list(v.get("items") or [])
                                    for k, v in bulk_res.items()
                                    if isinstance(v, Mapping)
                                }
                            elif callable(list_notes_fn):
                                def _fetch_es_notes(eid_val: str, fn: Any = list_notes_fn) -> Any:
                                    res = fn(eid_val)
                                    return res.get("items") if isinstance(res, Mapping) else []

                                fetched_map = self._fetch_notes_batch_concurrent(
                                    [eid for _, eid in notes_targets],
                                    _fetch_es_notes,
                                    thread_prefix="soclens-es-fetch-notes",
                                    max_workers=2,
                                )
                            for it_ref, eid_val in notes_targets:
                                if eid_val not in fetched_map:
                                    continue
                                merged = merge_normalized_notes(
                                    it_ref.get("notes") or [],
                                    fetched_map[eid_val],
                                    default_source="splunk_es",
                                )
                                if merged:
                                    it_ref["notes"] = merged
                                    cnt, latest = summarize_notes(merged)
                                    it_ref["notes_count"] = cnt
                                    it_ref["latest_note"] = latest
                    all_es_items.extend(es_inst_items)
                    any_ok = True
                except Exception as exc:
                    last_exc = exc
                    logger.warning("Alert fetch %s (%s) failed: %s", source, inst_label, exc)
            if not any_ok:
                return "error", [], {}, False, last_exc
            return "ok", all_es_items, {"earliest": es_earliest}, truncated, None

        if source == CACHE_SOURCE_S1:
            s1_clients = self.get_s1_clients()
            if not s1_clients:
                return "unconfigured", [], {}, False, None
            s1_fp = self.get_service_credential_fp("sentinelone")
            denial = None if force_refresh else self.api_access.get_denial("sentinelone", credential_fp=s1_fp)
            if denial is not None and denial.get("status_code") != 401 and len(s1_clients) == 1:
                reason = str(denial.get("reason") or "SentinelOne access denied")
                sc = denial.get("status_code") if isinstance(denial.get("status_code"), int) else 403
                self._record_source_error(source, reason, status_code=sc, category="denied")
                return "denied", [], {}, False, None
            _log_source_fetch_start(source, query_tf, len(s1_clients), is_fast_poll=is_fast_poll)
            s1_limit = (
                max(int(limit or 100), 2000 if is_fast_poll else 1000)
                if want_paginate
                else int(limit or 100)
            )
            all_s1_items: list[dict[str, Any]] = []
            truncated = False
            last_exc = None
            any_ok = False
            for inst_id, inst_label, s1 in s1_clients:
                try:
                    s1_fn = s1.list_unified_alerts
                    s1_kw: dict[str, Any] = {"limit": s1_limit}
                    if _accepts_kwarg(s1_fn, "created_after") or _accepts_kwarg(s1_fn, "created_before"):
                        start_dt, end_dt = compute_timeframe_bounds(
                            query_tf, date_from=query_from, date_to=query_to
                        )
                        if start_dt and _accepts_kwarg(s1_fn, "created_after"):
                            s1_kw["created_after"] = start_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
                        if end_dt and _accepts_kwarg(s1_fn, "created_before"):
                            s1_kw["created_before"] = end_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
                    if want_paginate and _accepts_kwarg(s1_fn, "max_pages"):
                        s1_kw["max_pages"] = max_pages
                    inst_items = [dict(x) for x in s1_fn(**s1_kw) if isinstance(x, Mapping)]
                    if len(inst_items) >= s1_limit:
                        truncated = True
                    for item in inst_items:
                        item["_instance_id"] = inst_id
                        item["_instance_label"] = inst_label
                        all_s1_items.append(item)
                    list_s1_notes = getattr(s1, "list_threat_notes", None)
                    if callable(list_s1_notes):
                        s1_note_targets: list[tuple[dict[str, Any], str]] = []
                        for item in inst_items:
                            if str(item.get("recordType") or "") == "cloud_alert":
                                continue
                            raw_ti_val = item.get("threatInfo")
                            tinfo: Mapping[Any, Any] = raw_ti_val if isinstance(raw_ti_val, Mapping) else {}
                            if not (item.get("noteExists") or tinfo.get("noteExists")):
                                continue
                            tid = str(item.get("id") or "").strip()
                            if tid and not item.get("notes"):
                                s1_note_targets.append((item, tid))
                        if s1_note_targets:
                            def _fetch_s1_notes(tid_val: str, fn: Any = list_s1_notes) -> Any:
                                return fn(tid_val, limit=100, max_pages=3)

                            fetched_s1_map = self._fetch_notes_batch_concurrent(
                                [tid for _, tid in s1_note_targets],
                                _fetch_s1_notes,
                                thread_prefix="soclens-s1-fetch-notes",
                            )
                            for it_ref, tid_val in s1_note_targets:
                                if tid_val not in fetched_s1_map:
                                    continue
                                merged = merge_normalized_notes(
                                    it_ref.get("notes") or [],
                                    fetched_s1_map[tid_val],
                                    default_source="sentinelone",
                                )
                                if merged:
                                    it_ref["notes"] = merged
                                    cnt, latest = summarize_notes(merged)
                                    it_ref["notes_count"] = cnt
                                    it_ref["latest_note"] = latest
                    any_ok = True
                except Exception as exc:
                    last_exc = exc
                    logger.warning("Alert fetch %s (%s) failed: %s", source, inst_label, exc)
            if not any_ok:
                return "error", [], {}, False, last_exc
            return "ok", all_s1_items, {}, truncated, None

        return "unknown_source", [], {}, False, None

    def _preload_single_source(
        self,
        source: str,
        *,
        limit: int = 100,
        force_refresh: bool = False,
        timeframe: str = "last_24h",
        date_from: str = "",
        date_to: str = "",
        delta_only: bool = False,
    ) -> str:
        if self.shutdown_event.is_set() or self._cleaned_up:
            return "cancelled"
        started = time.perf_counter()
        canon_tf, cache_tf, clean_from, clean_to = resolve_queue_timeframe(
            timeframe, date_from=date_from, date_to=date_to
        )
        delta_base_entry: Any = None
        query_tf = canon_tf
        query_from = clean_from
        query_to = clean_to
        if (
            delta_only
            and canon_tf == "last_24h"
            and not clean_from
            and not clean_to
        ):
            cand = self.alert_cache.get(source)
            if (
                cand is not None
                and entry_covered_seconds(cand) >= 86400.0
                and cand.fetched_at > 0
                and (time.time() - cand.fetched_at) < 43200.0
            ):
                delta_base_entry = cand
                delta_since = max(0.0, cand.fetched_at - 60.0)
                query_tf = "custom"
                query_from = datetime.fromtimestamp(delta_since, tz=UTC).strftime(
                    "%Y-%m-%dT%H:%M:%SZ"
                )
                query_to = ""

        status, fetched_items, fetch_meta, truncated, last_exc = self._fetch_source_items(
            source,
            limit=limit,
            force_refresh=force_refresh,
            query_tf=query_tf,
            query_from=query_from,
            query_to=query_to,
            is_fast_poll=False,
        )
        if self.shutdown_event.is_set() or self._cleaned_up:
            return "cancelled"
        if status != "ok":
            if status in ("unconfigured", "denied", "unavailable", "cancelled", "unknown_source"):
                return status
            assert last_exc is not None
            cap_by_source = {
                CACHE_SOURCE_RF: ("recorded_future", "alerts_v3"),
                CACHE_SOURCE_RF_PLAYBOOK: ("recorded_future", "playbook_alerts"),
                CACHE_SOURCE_ES: ("splunk_es", "splunk_es"),
                CACHE_SOURCE_S1: ("sentinelone", "sentinelone"),
            }
            svc_name, cap_name = cap_by_source.get(source, ("", ""))
            denied = (
                self.record_service_access_denial(svc_name, last_exc, capability=cap_name)
                if svc_name
                else False
            )
            sc, cat = self._classify_source_exception(last_exc)
            err_obj = self._record_source_error(
                source, str(last_exc), status_code=sc, category="denied" if denied else cat
            )
            logger.warning("Alert preload %s failed: %s", source, err_obj["message"])
            return "denied" if denied else "error"

        if source == CACHE_SOURCE_S1:
            try:
                fetched_items = self.s1_site_resolver.resolve_items(
                    fetched_items,
                    allow_live_api=True,
                    include_es_assets=False,
                    persist=True,
                )
            except Exception as exc:
                logger.debug("S1 site resolution during preload skipped: %s", exc)

        stored_items, stored_tf, _written = self._store_merged_snapshot_items(
            source,
            fetched_items,
            canon_tf=canon_tf,
            cache_tf=cache_tf,
            date_from=clean_from,
            date_to=clean_to,
            meta=fetch_meta,
            delta_base_entry=delta_base_entry,
            poll_kind="24h" if (canon_tf == "last_24h" and delta_base_entry is None) else ("delta" if delta_base_entry is not None else "full"),
            truncated=truncated,
            skip_if_unchanged=(delta_base_entry is not None),
        )

        self._clear_source_error(source)
        avail_cap = {
            CACHE_SOURCE_RF: ("recorded_future", "alerts_v3"),
            CACHE_SOURCE_RF_PLAYBOOK: ("recorded_future", "playbook_alerts"),
            CACHE_SOURCE_ES: ("splunk_es", "splunk_es"),
            CACHE_SOURCE_S1: ("sentinelone", "sentinelone"),
        }.get(source)
        if avail_cap is not None:
            cred_fp = self.get_service_credential_fp(avail_cap[0])
            self.api_access.record_available(avail_cap[1], credential_fp=cred_fp)

        entry = self.alert_cache.get(source)
        cov_tf = entry_covered_timeframe(entry) if entry is not None else stored_tf
        cov_secs = entry_covered_seconds(entry) if entry is not None else 0.0
        logger.info(
            "Alert preload %s complete: %d fetched (%d stored) in %.2fs (requested=%s, cached=%s, delta=%s).",
            source,
            len(fetched_items),
            len(stored_items),
            time.perf_counter() - started,
            cache_tf,
            cov_tf,
            delta_base_entry is not None,
        )
        if _written and not self.shutdown_event.is_set():
            self.sse_bus.publish(
                "cache_updated",
                {
                    "source": source,
                    "count": len(stored_items),
                    "timeframe": stored_tf,
                    "covered_timeframe": cov_tf,
                    "covered_seconds": cov_secs,
                    "poll": "24h" if canon_tf == "last_24h" else "full",
                },
            )
        if _written and source == CACHE_SOURCE_ES:
            try:
                refresh_res = self.s1_site_resolver.refresh_cached_s1_items(
                    es_items=stored_items,
                    persist=True,
                )
                if refresh_res.get("cache_updated") and not self.shutdown_event.is_set():
                    self.sse_bus.publish(
                        "cache_updated",
                        {
                            "source": CACHE_SOURCE_S1,
                            "count": int(refresh_res.get("cache_count") or 0),
                            "timeframe": str(refresh_res.get("timeframe") or stored_tf),
                        },
                    )
            except Exception as exc:
                logger.debug("S1 site re-enrichment after ES preload skipped: %s", exc)
        return "done"

    def _run_fast_poll_source(self, source: str) -> str:
        """Poll the last 15 minutes (with gap-recovery lookback) under a distributed lease."""
        if self.shutdown_event.is_set() or self._cleaned_up:
            return "cancelled"
        if self.storage_error is not None:
            return "no_storage"

        lease_key = f"alert_15m_poll:{source}"
        ident = self.get_analyst_identity()
        holder_id = str(ident.get("analyst_id") or "").strip()
        workstation_id = str(ident.get("workstation_id") or "").strip()
        try:
            acquired, lease_info = self.storage.try_acquire_sync_lease(
                lease_key,
                scope="alert_15m_poll",
                source=source,
                timeframe="last_15m",
                holder_id=holder_id,
                workstation_id=workstation_id,
                instance_id=self._instance_id,
                ttl_seconds=45.0,
            )
        except Exception as exc:
            logger.debug("15m fast poll lease check failed for %s: %s", source, exc)
            return "error"

        if not acquired:
            return "locked_by_peer"

        now = time.time()
        entry = self.alert_cache.get(source)
        prev_poll_ts = float((lease_info or {}).get("last_fetched_at") or 0.0)
        if prev_poll_ts <= 0.0 and entry is not None and isinstance(entry.meta, Mapping):
            prev_poll_ts = float(
                entry.meta.get("last_15m_poll_at")
                or entry.meta.get("last_24h_refreshed_at")
                or entry.fetched_at
                or 0.0
            )
        lookback_secs = FAST_POLL_WINDOW_SECONDS
        if prev_poll_ts > 0.0:
            elapsed = max(0.0, now - prev_poll_ts)
            if elapsed > (FAST_POLL_WINDOW_SECONDS - 120.0):
                lookback_secs = min(86400.0, elapsed + 120.0)
        query_from = datetime.fromtimestamp(
            max(0.0, now - lookback_secs), tz=UTC
        ).strftime("%Y-%m-%dT%H:%M:%SZ")

        status = "error"
        poll_ok = False
        err_msg = ""
        try:
            fetch_status, fetched_items, fetch_meta, _truncated, last_exc = self._fetch_source_items(
                source,
                limit=100,
                force_refresh=False,
                query_tf="custom",
                query_from=query_from,
                query_to="",
                is_fast_poll=True,
            )
            if self.shutdown_event.is_set() or self._cleaned_up:
                return "cancelled"
            if fetch_status in ("unconfigured", "denied", "unavailable"):
                status = fetch_status
                err_msg = str((self.get_source_errors().get(source) or {}).get("message") or "")
                return status
            if fetch_status != "ok" or last_exc is not None:
                sc, cat = self._classify_source_exception(last_exc) if last_exc else (None, "error")
                err_obj = self._record_source_error(
                    source,
                    str(last_exc or "15m poll failed"),
                    status_code=sc,
                    category=cat,
                )
                err_msg = str(err_obj.get("message") or "")
                failures, _next_at = self._fast_poll_backoff.get(source, (0, 0.0))
                failures += 1
                interval = max(10, get_source_fast_poll_seconds(source))
                delay = min(
                    900.0,
                    max(float(interval) * (2 ** min(failures, 4)), 30.0 * (2 ** min(failures - 1, 4))),
                )
                self._fast_poll_backoff[source] = (failures, time.time() + delay)
                status = "error"
                return status

            self._fast_poll_backoff.pop(source, None)
            self._clear_source_error(source)
            poll_ok = True

            if source == CACHE_SOURCE_S1 and fetched_items:
                try:
                    fetched_items = self.s1_site_resolver.resolve_items(
                        fetched_items,
                        allow_live_api=False,
                        include_es_assets=False,
                        persist=False,
                    )
                except Exception as exc:
                    logger.debug("S1 site resolution during 15m poll skipped: %s", exc)

            # Hydrate latest cluster snapshot and reconcile cached items outside the 15m poll window
            # so upstream state changes (closures, reassignments, verdicts, notes) sync automatically.
            self._sync_hydrate_from_storage([source], emit_sse=False)
            self._reconcile_cached_items_for_poll(
                source,
                fetched_items=fetched_items,
                fetch_meta=fetch_meta,
            )
            stored_items, stored_tf, changed = self._store_merged_snapshot_items(
                source,
                fetched_items,
                canon_tf="last_15m",
                cache_tf="last_15m",
                meta={**fetch_meta, "last_15m_checked_at": now},
                poll_kind="15m",
                skip_if_unchanged=True,
            )
            if changed:
                cur_entry = self.alert_cache.get(source)
                cov_tf = entry_covered_timeframe(cur_entry) if cur_entry is not None else stored_tf
                cov_secs = entry_covered_seconds(cur_entry) if cur_entry is not None else 0.0
                if not self.shutdown_event.is_set():
                    self.sse_bus.publish(
                        "cache_updated",
                        {
                            "source": source,
                            "count": len(stored_items),
                            "timeframe": stored_tf,
                            "covered_timeframe": cov_tf,
                            "covered_seconds": cov_secs,
                            "poll": "15m",
                        },
                    )
                if source == CACHE_SOURCE_ES:
                    try:
                        self.s1_site_resolver.refresh_cached_s1_items(
                            es_items=stored_items, persist=True
                        )
                    except Exception:
                        pass
            status = "done" if changed else "unchanged"
            return status
        finally:
            try:
                self.storage.release_sync_lease(
                    lease_key,
                    instance_id=self._instance_id,
                    status="error" if (not poll_ok and status == "error") else "idle",
                    last_fetched_at=now if poll_ok else None,
                    error_message=err_msg,
                )
            except Exception as exc:
                logger.debug("Failed to release 15m poll lease %s: %s", lease_key, exc)

    def _spawn_fast_poll_refresh(self, source: str) -> bool:
        """Launch a single-flight daemon thread to run a 15m fast poll for ``source``."""
        if self.shutdown_event.is_set() or self._cleaned_up:
            return False
        rt_ref = weakref.ref(self)
        with self._preload_lock:
            if source in self._fast_poll_inflight or source in self._preload_inflight:
                return False
            self._fast_poll_inflight.add(source)

            def _worker(source_name: str = source) -> None:
                try:
                    rt = rt_ref()
                    if rt is not None and not rt.shutdown_event.is_set():
                        rt._run_fast_poll_source(source_name)
                except Exception as exc:
                    logger.warning("Fast poll thread %s error: %s", source_name, exc)
                finally:
                    rt = rt_ref()
                    if rt is not None:
                        with rt._preload_lock:
                            rt._fast_poll_inflight.discard(source_name)
                            rt._fast_poll_threads.pop(source_name, None)

            th = threading.Thread(
                target=_worker,
                name=f"soclens-fast-poll-{source}",
                daemon=True,
            )
            self._fast_poll_threads[source] = th
            th.start()
        return True

    def _maybe_trigger_fast_poll_refresh(
        self,
        snap: Mapping[str, Any],
        *,
        peers: Sequence[Mapping[str, Any]] | None = None,
    ) -> list[str]:
        """Elect one connected peer via round-robin to poll last 15m events safely."""
        if (
            self.shutdown_event.is_set()
            or self._cleaned_up
            or self.storage_error is not None
            or is_settings_locked()
        ):
            return []
        if _get_session_override_obj(self.session_state, "preload_alerts") is False:
            return []
        if peers is None:
            try:
                peers = self.storage.list_active_sync_peers()
            except Exception:
                return []
        if not peers:
            return []

        now = time.time()
        refresh_leases_map = snap.get("sync_leases") or {}
        fast_leases_map = snap.get("fast_poll_leases")
        if fast_leases_map is None:
            try:
                fast_leases_map = {
                    str(r.get("lease_key") or ""): r
                    for r in self.storage.list_sync_leases(scope="alert_15m_poll")
                }
            except Exception:
                fast_leases_map = {}

        busy_refresh = {
            str(v.get("source") or "")
            for v in refresh_leases_map.values()
            if isinstance(v, Mapping)
        }
        busy_fast = {
            str(v.get("source") or "")
            for v in fast_leases_map.values()
            if isinstance(v, Mapping)
            and str(v.get("status") or "") == "running"
            and float(v.get("expires_at") or 0.0) > now
        }

        triggered: list[str] = []
        for src in _PRELOAD_SOURCES_DEFAULT:
            interval = get_source_fast_poll_seconds(src)
            if interval <= 0:
                continue
            if src in busy_refresh or src in busy_fast:
                continue
            with self._preload_lock:
                if src in self._fast_poll_inflight or src in self._preload_inflight:
                    continue
            _failures, next_allowed = self._fast_poll_backoff.get(src, (0, 0.0))
            if now < next_allowed:
                continue

            lease_row = fast_leases_map.get(f"alert_15m_poll:{src}")
            last_polled = (
                float(lease_row.get("last_fetched_at") or 0.0)
                if isinstance(lease_row, Mapping)
                else 0.0
            )
            entry = self.alert_cache.get(src)
            if entry is not None and isinstance(entry.meta, Mapping):
                last_polled = max(
                    last_polled,
                    float(entry.meta.get("last_15m_poll_at") or 0.0),
                )
            age = now - last_polled
            if age < float(interval):
                continue

            bucket = int(now // max(1, interval))
            src_offset = sum(ord(ch) for ch in src) + 1
            owner_idx = (bucket + src_offset) % len(peers)
            is_owner = str(peers[owner_idx].get("instance_id") or "") == self._instance_id
            grace = max(15, min(60, interval // 2))
            is_fallback = age >= float(interval + grace)
            if not (is_owner or is_fallback):
                continue

            if self._spawn_fast_poll_refresh(src):
                triggered.append(src)
        return triggered

    def _maybe_trigger_round_robin_refresh(
        self,
        snap: Mapping[str, Any],
        *,
        peers: Sequence[Mapping[str, Any]] | None = None,
    ) -> list[str]:
        """Elect one connected peer per source via round-robin to refresh the last 24h."""
        if (
            self.shutdown_event.is_set()
            or self._cleaned_up
            or self.storage_error is not None
            or is_settings_locked()
        ):
            return []
        if _get_session_override_obj(self.session_state, "preload_alerts") is False:
            return []
        if peers is None:
            try:
                peers = self.storage.list_active_sync_peers()
            except Exception:
                return []
        if not peers:
            return []

        now = time.time()
        snaps_map = snap.get("alert_snapshots") or {}
        leases_map = snap.get("sync_leases") or {}
        active_sources = {
            str(v.get("source") or "")
            for v in leases_map.values()
            if isinstance(v, Mapping)
        }
        try:
            refresh_leases = {
                str(r.get("source") or ""): r
                for r in self.storage.list_sync_leases(scope="alert_refresh")
            }
        except Exception:
            refresh_leases = {}
        triggered: list[str] = []

        for src in _PRELOAD_SOURCES_DEFAULT:
            interval = get_source_refresh_seconds(src)
            if interval <= 0:
                continue
            if src in active_sources:
                continue
            with self._preload_lock:
                if src in self._preload_inflight or src in self._fast_poll_inflight:
                    continue
            _failures, next_allowed = self._refresh_backoff.get(src, (0, 0.0))
            if now < next_allowed:
                continue

            sig = snaps_map.get(src)
            snap_ts = (
                float(sig[1] or 0.0)
                if isinstance(sig, (list, tuple)) and len(sig) >= 2
                else 0.0
            )
            lease_row = refresh_leases.get(src)
            lease_ts = (
                float(lease_row.get("last_fetched_at") or 0.0)
                if isinstance(lease_row, Mapping)
                else 0.0
            )
            entry = self.alert_cache.get(src)
            meta = entry.meta if (entry is not None and isinstance(entry.meta, Mapping)) else {}
            meta_24h = float(meta.get("last_24h_refreshed_at") or 0.0)
            meta_15m = float(meta.get("last_15m_poll_at") or 0.0)
            explicit_24h = max(meta_24h, lease_ts)
            if meta_15m > 0.0 and meta_15m >= explicit_24h:
                # Ignore snapshot mtimes written solely by the 15m poll so 24h refresh isn't starved.
                last_fetched = explicit_24h
            else:
                last_fetched = max(explicit_24h, snap_ts)

            age = now - last_fetched
            if age < float(interval):
                continue

            bucket = int(now // max(1, interval))
            src_offset = sum(ord(ch) for ch in src)
            owner_idx = (bucket + src_offset) % len(peers)
            is_owner = str(peers[owner_idx].get("instance_id") or "") == self._instance_id
            is_fallback = age >= float(interval + 30)
            if not (is_owner or is_fallback):
                continue

            if self._spawn_background_refresh(src, delta_only=False):
                triggered.append(src)

        try:
            pol = self.ai_policy_store.load()
            if (
                bool(getattr(pol, "auto_env_discovery_enabled", False))
                or bool(getattr(pol, "auto_splunk_learning_enabled", False))
                or bool(getattr(pol, "auto_s1_learning_enabled", False))
            ):
                self.trigger_background_env_discovery(force=False, cooldown_seconds=21600.0)
        except Exception:
            pass
        return triggered

    def _spawn_background_refresh(self, source: str, *, delta_only: bool = False) -> bool:
        """Launch a single-flight background thread to refresh the last 24h for ``source`` under lease."""
        if self.shutdown_event.is_set() or self._cleaned_up:
            return False
        rt_ref = weakref.ref(self)
        with self._preload_lock:
            if source in self._preload_inflight:
                return False
            self._preload_inflight.add(source)
            self._preload_status[source] = "running"
            done_ev = self._preload_done_events.get(source)
            if done_ev is None:
                done_ev = threading.Event()
                self._preload_done_events[source] = done_ev
            done_ev.clear()

            def _worker(source_name: str = source, ev: threading.Event = done_ev) -> None:
                status = "cancelled"
                try:
                    rt = rt_ref()
                    if rt is not None and not rt.shutdown_event.is_set():
                        status = rt._run_with_distributed_lease(
                            source_name,
                            force_refresh=True,
                            timeframe="last_24h",
                            delta_only=delta_only,
                            wait_timeout=0.0,
                        )
                        if status == "error":
                            failures, _ = rt._refresh_backoff.get(source_name, (0, 0.0))
                            failures += 1
                            interval = max(30, get_source_refresh_seconds(source_name))
                            delay = min(1800.0, float(interval) * (2 ** min(failures - 1, 3)))
                            rt._refresh_backoff[source_name] = (failures, time.time() + delay)
                        elif status in ("done", "cached", "cached_shared"):
                            rt._refresh_backoff.pop(source_name, None)
                except Exception as exc:
                    status = "error"
                    logger.warning("Background refresh thread %s error: %s", source_name, exc)
                finally:
                    rt = rt_ref()
                    if rt is not None:
                        with rt._preload_lock:
                            rt._preload_inflight.discard(source_name)
                            rt._preload_status[source_name] = status
                            rt._preload_threads.pop(source_name, None)
                    ev.set()

            th = threading.Thread(
                target=_worker,
                name=f"soclens-auto-refresh-{source}",
                daemon=True,
            )
            self._preload_threads[source] = th
            th.start()
        return True

    def _sync_hydrate_from_storage(
        self,
        sources: Sequence[str] | None = None,
        *,
        emit_sse: bool = True,
    ) -> list[str]:
        """Hydrate newer or wider alert snapshots from backing DB into ``alert_cache``."""
        if (
            self.storage_error is not None
            or self.shutdown_event.is_set()
            or self._cleaned_up
            or self._is_real_db_blocked_for_ai()
        ):
            return []
        try:
            updated = self.alert_cache.refresh_from_storage(sources)
        except Exception as exc:
            logger.debug("Storage snapshot hydration skipped: %s", exc)
            return []
        if emit_sse and updated and not self.shutdown_event.is_set():
            for src in updated:
                entry = self.alert_cache.get(src)
                if entry is not None:
                    self.sse_bus.publish(
                        "cache_updated",
                        {
                            "source": src,
                            "count": len(entry.items),
                            "timeframe": entry.timeframe,
                            "covered_timeframe": entry_covered_timeframe(entry),
                            "covered_seconds": entry_covered_seconds(entry),
                            "sync": "db_sync",
                        },
                    )
        return updated

    def _run_with_distributed_lease(
        self,
        source: str,
        *,
        limit: int = 100,
        force_refresh: bool = False,
        timeframe: str = "last_24h",
        date_from: str = "",
        date_to: str = "",
        wait_timeout: float = 2.0,
        delta_only: bool = True,
    ) -> str:
        """Coordinate alert refresh across multiple workstations via DB sync leases."""
        if self.shutdown_event.is_set() or self._cleaned_up:
            return "cancelled"
        canon_tf, cache_tf, clean_from, clean_to = resolve_queue_timeframe(
            timeframe, date_from=date_from, date_to=date_to
        )
        if self.storage_error is not None:
            return self._preload_single_source(
                source,
                limit=limit,
                force_refresh=force_refresh,
                timeframe=canon_tf,
                date_from=clean_from,
                date_to=clean_to,
                delta_only=delta_only,
            )

        self._sync_hydrate_from_storage([source], emit_sse=False)
        existing = self.alert_cache.get(source)
        if not force_refresh and entry_covers_timeframe(
            existing, canon_tf, date_from=clean_from, date_to=clean_to
        ):
            return "cached"

        lease_key = f"alert_refresh:{source}"
        if (
            force_refresh
            and existing is not None
            and entry_covers_timeframe(
                existing, canon_tf, date_from=clean_from, date_to=clean_to
            )
            and existing.age_seconds() < 10.0
        ):
            try:
                cur_lease = self.storage.get_sync_lease(lease_key)
            except Exception:
                cur_lease = None
            peer_inst = str((cur_lease or {}).get("instance_id") or "").strip()
            lease_tf = str((cur_lease or {}).get("timeframe") or "").strip()
            lease_cov_secs = timeframe_window_seconds(lease_tf)
            req_cov_secs = timeframe_window_seconds(canon_tf)
            peer_last = float((cur_lease or {}).get("last_fetched_at") or 0.0)
            peer_covered_req = (
                lease_tf == cache_tf
                or (
                    lease_cov_secs is not None
                    and req_cov_secs is not None
                    and lease_cov_secs >= req_cov_secs
                )
            )
            if (
                peer_inst
                and peer_inst != self._instance_id
                and peer_covered_req
                and peer_last > 0.0
                and (time.time() - peer_last) < 10.0
            ):
                logger.info(
                    "Alert refresh %s skipped: peer instance (%s) refreshed %s %.1fs ago.",
                    source,
                    cur_lease.get("holder_id") if cur_lease else peer_inst,
                    lease_tf or cache_tf,
                    time.time() - peer_last,
                )
                return "cached_shared"
        try:
            ident = self.get_analyst_identity()
            holder_id = str(ident.get("analyst_id") or "").strip()
            workstation_id = str(ident.get("workstation_id") or "").strip()
            acquired, lease_info = self.storage.try_acquire_sync_lease(
                lease_key,
                scope="alert_refresh",
                source=source,
                timeframe=cache_tf,
                holder_id=holder_id,
                workstation_id=workstation_id,
                instance_id=self._instance_id,
                ttl_seconds=60.0,
            )
        except Exception as exc:
            logger.debug("Distributed sync lease check failed for %s: %s", source, exc)
            return self._preload_single_source(
                source,
                limit=limit,
                force_refresh=force_refresh,
                timeframe=canon_tf,
                date_from=clean_from,
                date_to=clean_to,
                delta_only=delta_only,
            )

        if not acquired:
            holder = str(lease_info.get("holder_id") or "another analyst")
            logger.info(
                "Alert refresh %s blocked: active sync in progress by %s; hydrating from DB.",
                source,
                holder,
            )
            if not self.shutdown_event.is_set():
                try:
                    self.sse_bus.publish(
                        "sync_status",
                        {
                            "leases": self.storage.list_active_sync_leases(scope="alert_refresh"),
                            "source": "db_sync",
                        },
                    )
                except Exception:
                    pass
            still_running = True
            if wait_timeout > 0.0:
                deadline = time.monotonic() + min(2.5, float(wait_timeout))
                while (
                    time.monotonic() < deadline
                    and not self.shutdown_event.is_set()
                    and not self._cleaned_up
                ):
                    self.shutdown_event.wait(timeout=0.35)
                    try:
                        cur_lease = self.storage.get_sync_lease(lease_key)
                    except Exception:
                        break
                    if (
                        cur_lease is None
                        or cur_lease.get("status") != "running"
                        or float(cur_lease.get("expires_at") or 0.0) <= time.time()
                    ):
                        still_running = False
                        break
            self._sync_hydrate_from_storage([source], emit_sse=not still_running)
            return "locked_by_peer" if still_running else "hydrated_from_peer"

        if not self.shutdown_event.is_set():
            try:
                self.sse_bus.publish(
                    "sync_status",
                    {
                        "leases": self.storage.list_active_sync_leases(scope="alert_refresh"),
                        "source": "local",
                    },
                )
            except Exception:
                pass

        status = "error"
        try:
            status = self._preload_single_source(
                source,
                limit=limit,
                force_refresh=force_refresh,
                timeframe=canon_tf,
                date_from=clean_from,
                date_to=clean_to,
                delta_only=delta_only,
            )
            return status
        finally:
            try:
                fetched_entry = self.alert_cache.get(source)
                err_obj = self.get_source_errors().get(source)
                lease_last_ts = (
                    time.time()
                    if status == "done"
                    else (
                        float((fetched_entry.meta or {}).get("last_24h_refreshed_at") or fetched_entry.fetched_at)
                        if fetched_entry is not None
                        else None
                    )
                )
                self.storage.release_sync_lease(
                    lease_key,
                    instance_id=self._instance_id,
                    status="error" if status in ("error", "denied") else "idle",
                    last_fetched_at=lease_last_ts if status not in ("error", "denied") else None,
                    error_message=str(err_obj.get("message") or "") if err_obj else "",
                )
                if not self.shutdown_event.is_set():
                    self.sse_bus.publish(
                        "sync_status",
                        {
                            "leases": self.storage.list_active_sync_leases(scope="alert_refresh"),
                            "source": "local",
                        },
                    )
            except Exception as exc:
                logger.debug("Failed to release sync lease %s: %s", lease_key, exc)

    def start_alert_preloader(
        self,
        *,
        sources: Sequence[str] | None = None,
        force: bool = False,
    ) -> dict[str, str]:
        """Start background single-flight alert preload threads (safe to call on lifespan startup)."""
        if self.shutdown_event.is_set() or self._cleaned_up:
            return {}
        if is_settings_locked():
            logger.info(
                "Alert preloader skipped: settings file is locked (unlock in Settings UI)."
            )
            return {}
        if not force and _get_session_override_obj(self.session_state, "preload_alerts") is False:
            logger.debug("Alert preloader skipped via session_state.preload_alerts=False.")
            return {}

        if self.headless_backend:
            self.ensure_live_sync_started()

        target_sources = tuple(sources) if sources is not None else _PRELOAD_SOURCES_DEFAULT
        if not force:
            hydrated_sources = self._sync_hydrate_from_storage(target_sources, emit_sse=False)
            if hydrated_sources:
                logger.info(
                    "Hydrated %d alert source(s) from database cache: %s.",
                    len(hydrated_sources),
                    ", ".join(hydrated_sources),
                )
            elif self.storage_error is None:
                logger.info(
                    "Database alert cache is empty; checking %d alert source(s) for startup preload...",
                    len(target_sources),
                )
        started_map: dict[str, str] = {}
        rt_ref = weakref.ref(self)

        with self._preload_lock:
            for src in target_sources:
                if src in self._preload_inflight:
                    started_map[src] = "inflight"
                    continue
                if not force and self.alert_cache.get(src) is not None:
                    started_map[src] = "cached"
                    continue
                self._preload_inflight.add(src)
                self._preload_status[src] = "running"
                done_ev = self._preload_done_events.get(src)
                if done_ev is None:
                    done_ev = threading.Event()
                    self._preload_done_events[src] = done_ev
                done_ev.clear()

                def _worker(source_name: str = src, ev: threading.Event = done_ev) -> None:
                    status = "cancelled"
                    try:
                        rt = rt_ref()
                        if rt is not None and not rt.shutdown_event.is_set():
                            status = rt._run_with_distributed_lease(
                                source_name,
                                force_refresh=force,
                            )
                            if status == "unconfigured":
                                logger.info(
                                    "Startup preload %s skipped: integration credentials not configured.",
                                    source_name,
                                )
                            elif status == "unavailable":
                                logger.info(
                                    "Startup preload %s skipped: source endpoint unavailable.",
                                    source_name,
                                )
                            elif status == "cached":
                                logger.info(
                                    "Startup preload %s satisfied from shared cache.",
                                    source_name,
                                )
                    except Exception as exc:
                        status = "error"
                        logger.warning("Alert preloader thread %s error: %s", source_name, exc)
                    finally:
                        rt = rt_ref()
                        if rt is not None:
                            with rt._preload_lock:
                                rt._preload_inflight.discard(source_name)
                                rt._preload_status[source_name] = status
                                rt._preload_threads.pop(source_name, None)
                        ev.set()

                th = threading.Thread(
                    target=_worker,
                    name=f"soclens-web-preload-{src}",
                    daemon=True,
                )
                self._preload_threads[src] = th
                th.start()
                started_map[src] = "started"

        return started_map

    def wait_for_alert_preload(
        self,
        sources: Sequence[str] | None = None,
        *,
        timeout: float = 2.0,
    ) -> bool:
        """Wait up to ``timeout`` seconds for active preload threads to finish."""
        target_sources = tuple(sources) if sources is not None else _PRELOAD_SOURCES_DEFAULT
        deadline = time.monotonic() + max(0.0, float(timeout))
        all_done = True
        for src in target_sources:
            with self._preload_lock:
                ev = self._preload_done_events.get(src)
                inflight = src in self._preload_inflight
            if ev is None or (not inflight and ev.is_set()):
                continue
            rem = max(0.0, deadline - time.monotonic())
            if not ev.wait(timeout=rem):
                all_done = False
        return all_done

    def ensure_source_loaded(
        self,
        source: str,
        *,
        force_refresh: bool = False,
        limit: int = 100,
        timeframe: str = "last_24h",
        date_from: str = "",
        date_to: str = "",
        timeout: float = 10.0,
    ) -> dict[str, Any] | None:
        """Ensure ``source`` is loaded into ``alert_cache`` (or transient live store if >30d)."""
        canon_tf, cache_tf, clean_from, clean_to = resolve_queue_timeframe(
            timeframe, date_from=date_from, date_to=date_to
        )
        if not force_refresh:
            self._sync_hydrate_from_storage([source], emit_sse=False)
        existing_entry = self.alert_cache.get(source)
        if not force_refresh and entry_covers_timeframe(
            existing_entry, canon_tf, date_from=clean_from, date_to=clean_to
        ):
            return self.get_source_errors().get(source)

        wait_ev: threading.Event | None = None
        claimed = False
        with self._preload_lock:
            if source in self._preload_inflight:
                wait_ev = self._preload_done_events.get(source)
            else:
                self._preload_inflight.add(source)
                self._preload_status[source] = "running"
                wait_ev = self._preload_done_events.get(source)
                if wait_ev is None:
                    wait_ev = threading.Event()
                    self._preload_done_events[source] = wait_ev
                wait_ev.clear()
                claimed = True

        if not claimed:
            if wait_ev is not None:
                wait_ev.wait(timeout=max(0.0, float(timeout)))
            return self.get_source_errors().get(source)

        status = "error"
        try:
            status = self._run_with_distributed_lease(
                source,
                limit=limit,
                force_refresh=force_refresh,
                timeframe=canon_tf,
                date_from=clean_from,
                date_to=clean_to,
                wait_timeout=timeout,
            )
        finally:
            with self._preload_lock:
                self._preload_inflight.discard(source)
                self._preload_status[source] = status
            if wait_ev is not None:
                wait_ev.set()
        return self.get_source_errors().get(source)

    @staticmethod
    def _expand_api_sources_to_cache_keys(sources: Sequence[str] | None = None) -> list[str]:
        if not sources:
            return list(_PRELOAD_SOURCES_DEFAULT)
        mapping = {
            "splunk_es": (CACHE_SOURCE_ES,),
            "splunk": (CACHE_SOURCE_ES,),
            "es": (CACHE_SOURCE_ES,),
            CACHE_SOURCE_ES: (CACHE_SOURCE_ES,),
            "sentinelone": (CACHE_SOURCE_S1,),
            "s1": (CACHE_SOURCE_S1,),
            CACHE_SOURCE_S1: (CACHE_SOURCE_S1,),
            "recorded_future": (CACHE_SOURCE_RF, CACHE_SOURCE_RF_PLAYBOOK),
            "rf": (CACHE_SOURCE_RF, CACHE_SOURCE_RF_PLAYBOOK),
            "rf_alert": (CACHE_SOURCE_RF,),
            "rf_playbook": (CACHE_SOURCE_RF_PLAYBOOK,),
            CACHE_SOURCE_RF: (CACHE_SOURCE_RF,),
            CACHE_SOURCE_RF_PLAYBOOK: (CACHE_SOURCE_RF_PLAYBOOK,),
        }
        out: list[str] = []
        seen: set[str] = set()
        for raw in sources:
            key = str(raw or "").strip().lower()
            for cache_key in mapping.get(key, ()):
                if cache_key not in seen:
                    seen.add(cache_key)
                    out.append(cache_key)
        return out or list(_PRELOAD_SOURCES_DEFAULT)

    @staticmethod
    def _build_progressive_time_slices(
        canon_tf: str,
        *,
        date_from: str = "",
        date_to: str = "",
        force_refresh: bool = False,
        existing_entry: Any = None,
        now: float | None = None,
    ) -> list[tuple[str, str, str, str, bool]]:
        """Build newest-first, then reverse-chronological older slices for progressive live load.

        Returns tuples ``(stage_label, slice_tf, slice_from, slice_to, delta_only)``.
        """
        ref_now = time.time() if now is None else float(now)
        beyond_30d = is_uncacheable_beyond_30d(
            canon_tf, date_from=date_from, date_to=date_to, now=ref_now
        )
        req_secs = timeframe_window_seconds(canon_tf)

        def _fmt_ep(ep: float) -> str:
            return datetime.fromtimestamp(ep, tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ")

        def _covers_window(win_tf: str, win_from: str = "", win_to: str = "") -> bool:
            if existing_entry is None:
                return False
            return entry_covers_timeframe(
                existing_entry, win_tf, date_from=win_from, date_to=win_to, now=ref_now
            )

        slices: list[tuple[str, str, str, str, bool]] = []

        # Case A: Custom bounded range
        if canon_tf == "custom":
            req_start, req_end = compute_timeframe_bounds(
                "custom",
                date_from=date_from,
                date_to=date_to,
                now_utc=datetime.fromtimestamp(ref_now, tz=UTC),
            )
            if req_start is None:
                return [("custom", "custom", date_from, date_to, False)]
            end_ep = min(ref_now, req_end.timestamp()) if req_end is not None else ref_now
            start_ep = req_start.timestamp()
            span = max(1.0, end_ep - start_ep)
            if span <= 86400.0 * 2.0 or beyond_30d:
                return [("custom", "custom", date_from, date_to, False)]
            # Split wide custom window into newest 24h chunk first, then progressive older steps.
            cur_end = end_ep
            step_secs = [86400.0, 2 * 86400.0, 4 * 86400.0, 7 * 86400.0, 16 * 86400.0]
            for s_secs in step_secs:
                if cur_end <= start_ep + 1.0:
                    break
                cur_start = max(start_ep, cur_end - s_secs)
                sf = _fmt_ep(cur_start)
                st = _fmt_ep(cur_end)
                if force_refresh or not _covers_window("custom", sf, st):
                    lbl = "newest" if cur_end == end_ep else f"backfill {max(1, int(round((end_ep - cur_start) / 86400.0)))}d"
                    slices.append((lbl, "custom", sf, st, False))
                cur_end = cur_start
            if cur_end > start_ep + 1.0:
                sf = _fmt_ep(start_ep)
                st = _fmt_ep(cur_end)
                if force_refresh or not _covers_window("custom", sf, st):
                    slices.append(("backfill range", "custom", sf, st, False))
            return slices

        # Case B: Relative window <= 24h (last_5m .. last_24h)
        if not beyond_30d and req_secs is not None and req_secs <= 86400.0:
            has_recent = (
                existing_entry is not None
                and entry_covered_seconds(existing_entry) >= 86400.0
                and getattr(existing_entry, "fetched_at", 0.0) > 0
                and (ref_now - float(existing_entry.fetched_at)) < 43200.0
            )
            if force_refresh:
                slices.append(
                    ("newest", canon_tf, "", "", bool(has_recent and canon_tf == "last_24h"))
                )
            elif not _covers_window(canon_tf):
                slices.append(("newest", canon_tf, "", "", False))
            return slices

        # Case C: Multi-day (>24h) up to 30d or beyond (>30d / any)
        # Step 1: Always make sure the newest 24h (or delta if fresh) loads FIRST!
        has_24h_fresh = (
            existing_entry is not None
            and entry_covered_seconds(existing_entry) >= 86400.0
            and getattr(existing_entry, "fetched_at", 0.0) > 0
            and (ref_now - float(existing_entry.fetched_at)) < 43200.0
        )
        if force_refresh:
            slices.append(("newest 24h", "last_24h", "", "", bool(has_24h_fresh)))
        elif not _covers_window("last_24h") or (
            existing_entry is not None and existing_entry.age_seconds(now=ref_now) >= 45.0
        ):
            slices.append(("newest 24h", "last_24h", "", "", bool(has_24h_fresh)))

        # Step 2: Walk backward through 30d cacheable milestones (3d, 7d, 14d, 30d)
        target_cache_secs = (
            MAX_ALERT_CACHE_SECONDS
            if beyond_30d or req_secs is None
            else min(MAX_ALERT_CACHE_SECONDS, float(req_secs))
        )
        checkpoints = (86400.0, 3 * 86400.0, 7 * 86400.0, 14 * 86400.0, MAX_ALERT_CACHE_SECONDS)
        prev_offset = 86400.0
        for cp in checkpoints[1:]:
            if prev_offset >= target_cache_secs - 1.0:
                break
            upper_offset = min(target_cache_secs, cp)
            chunk_start_ep = ref_now - upper_offset
            chunk_end_ep = ref_now - prev_offset + 60.0
            sf = _fmt_ep(chunk_start_ep)
            st = _fmt_ep(chunk_end_ep)
            if force_refresh or not _covers_window("custom", sf, st):
                days_lbl = max(1, int(round(upper_offset / 86400.0)))
                slices.append((f"last {days_lbl}d", "custom", sf, st, False))
            prev_offset = upper_offset

        # Step 3: If requested window goes >30d (60d / 90d / any), backfill transient window after 30d cache
        if beyond_30d:
            slices.append((f"{canon_tf}", canon_tf, date_from, date_to, False))

        return slices

    def get_live_refresh_status(self) -> dict[str, Any]:
        """Return a thread-safe snapshot of progressive queue live-refresh state."""
        with self._live_refresh_lock:
            snap = dict(self._live_refresh_state)
            snap["sources"] = {k: dict(v) for k, v in (self._live_refresh_state.get("sources") or {}).items()}
            return snap

    def _publish_live_refresh_progress(self) -> None:
        if self.shutdown_event.is_set() or self._cleaned_up:
            return
        self.sse_bus.publish("live_refresh_progress", self.get_live_refresh_status())

    def start_progressive_queue_refresh(
        self,
        *,
        sources: Sequence[str] | None = None,
        timeframe: str = "last_24h",
        date_from: str = "",
        date_to: str = "",
        force_refresh: bool = False,
        limit: int = 200,
    ) -> dict[str, Any]:
        """Run newest-first, older-later progressive background refresh across queue sources."""
        if self.shutdown_event.is_set() or self._cleaned_up or is_settings_locked():
            return self.get_live_refresh_status()

        canon_tf, cache_tf, clean_from, clean_to = resolve_queue_timeframe(
            timeframe, date_from=date_from, date_to=date_to
        )
        target_cache_keys = self._expand_api_sources_to_cache_keys(sources)
        if not target_cache_keys:
            return self.get_live_refresh_status()

        with self._live_refresh_lock:
            self._live_refresh_gen += 1
            job_id = self._live_refresh_gen
            src_states = {
                ck: {
                    "source": ck,
                    "status": "pending",
                    "stage": "newest",
                    "slices_done": 0,
                    "slices_total": 0,
                    "error": "",
                }
                for ck in target_cache_keys
            }
            self._live_refresh_state = {
                "active": True,
                "job_id": job_id,
                "timeframe": cache_tf,
                "stage": "newest",
                "stage_label": "Loading newest alerts first…",
                "total_sources": len(target_cache_keys),
                "completed_sources": 0,
                "recent_ready_sources": 0,
                "sources": src_states,
            }
        self._publish_live_refresh_progress()
        rt_ref = weakref.ref(self)

        def _is_stale_job(rt: Any) -> bool:
            if rt.shutdown_event.is_set() or rt._cleaned_up:
                return True
            with rt._live_refresh_lock:
                return bool(rt._live_refresh_gen != job_id)

        def _run_source_progressive(rt: Any, cache_key: str) -> None:
            try:
                rt._sync_hydrate_from_storage([cache_key], emit_sse=False)
                existing_entry = rt.alert_cache.get(cache_key)
                slices = rt._build_progressive_time_slices(
                    canon_tf,
                    date_from=clean_from,
                    date_to=clean_to,
                    force_refresh=force_refresh,
                    existing_entry=existing_entry,
                )
                with rt._live_refresh_lock:
                    if rt._live_refresh_gen != job_id:
                        return
                    st = rt._live_refresh_state["sources"].setdefault(cache_key, {})
                    st["slices_total"] = len(slices)
                    st["status"] = "running" if slices else "done"
                    if not slices:
                        rt._live_refresh_state["recent_ready_sources"] += 1
                        rt._live_refresh_state["completed_sources"] += 1

                if not slices:
                    rt._publish_live_refresh_progress()
                    return

                rt._publish_live_refresh_progress()
                recent_marked = False
                last_status = ""
                for idx, (lbl, s_tf, s_from, s_to, s_delta) in enumerate(slices):
                    if _is_stale_job(rt):
                        return
                    if (
                        not force_refresh
                        and is_uncacheable_beyond_30d(s_tf, date_from=s_from, date_to=s_to)
                        and rt.get_transient_live_items(cache_key, cache_tf, max_age_seconds=120.0) is not None
                    ):
                        with rt._live_refresh_lock:
                            if rt._live_refresh_gen != job_id:
                                return
                            rt._live_refresh_state["sources"][cache_key]["slices_done"] = idx + 1
                        continue
                    with rt._live_refresh_lock:
                        if rt._live_refresh_gen != job_id:
                            return
                        st = rt._live_refresh_state["sources"][cache_key]
                        st["stage"] = lbl
                        if idx > 0:
                            rt._live_refresh_state["stage"] = "backfill"
                            rt._live_refresh_state["stage_label"] = f"Live loading older alerts ({lbl})…"
                    rt._publish_live_refresh_progress()

                    src_limit = max(limit, 500) if s_tf == "custom" else limit
                    status = rt._run_with_distributed_lease(
                        cache_key,
                        limit=src_limit,
                        force_refresh=True if (force_refresh or s_tf == "custom" or s_delta) else False,
                        timeframe=s_tf,
                        date_from=s_from,
                        date_to=s_to,
                        wait_timeout=2.0,
                        delta_only=s_delta,
                    )
                    with rt._live_refresh_lock:
                        if rt._live_refresh_gen != job_id:
                            return
                        st = rt._live_refresh_state["sources"][cache_key]
                        st["slices_done"] = idx + 1
                        if status in ("error", "denied"):
                            err_obj = rt.get_source_errors().get(cache_key) or {}
                            st["error"] = str(err_obj.get("message") or status)
                        if not recent_marked:
                            recent_marked = True
                            rt._live_refresh_state["recent_ready_sources"] += 1
                    rt._publish_live_refresh_progress()
                    last_status = status
                    if status in ("unconfigured", "denied", "unavailable", "cancelled"):
                        break

                if last_status not in ("unconfigured", "denied", "unavailable", "cancelled") and not rt.shutdown_event.is_set():
                    with contextlib.suppress(Exception):
                        rt.hydrate_queue_notes(
                            sources=[cache_key],
                            sync_state=True,
                            force_all_notes=False,
                            min_interval_seconds=15.0,
                        )

                with rt._live_refresh_lock:
                    if rt._live_refresh_gen != job_id:
                        return
                    st = rt._live_refresh_state["sources"][cache_key]
                    if st.get("status") != "error":
                        st["status"] = "done"
                    rt._live_refresh_state["completed_sources"] += 1
                    if not recent_marked:
                        rt._live_refresh_state["recent_ready_sources"] += 1
                rt._publish_live_refresh_progress()
            except Exception as exc:
                logger.warning("Progressive refresh %s failed: %s", cache_key, exc)
                with rt._live_refresh_lock:
                    if rt._live_refresh_gen == job_id:
                        st = rt._live_refresh_state["sources"].setdefault(cache_key, {})
                        st["status"] = "error"
                        st["error"] = str(exc)
                        rt._live_refresh_state["completed_sources"] += 1
                rt._publish_live_refresh_progress()

        def _coordinator() -> None:
            rt = rt_ref()
            if rt is None or _is_stale_job(rt):
                return
            try:
                with ThreadPoolExecutor(
                    max_workers=min(4, max(1, len(target_cache_keys))),
                    thread_name_prefix="soclens-live-refresh",
                ) as pool:
                    futs = [pool.submit(_run_source_progressive, rt, ck) for ck in target_cache_keys]
                    for fut in futs:
                        with contextlib.suppress(Exception):
                            fut.result()
            finally:
                rt2 = rt_ref()
                if rt2 is not None:
                    with rt2._live_refresh_lock:
                        if rt2._live_refresh_gen == job_id:
                            rt2._live_refresh_state["active"] = False
                            rt2._live_refresh_state["stage"] = "done"
                            rt2._live_refresh_state["stage_label"] = ""
                    rt2._publish_live_refresh_progress()

        threading.Thread(
            target=_coordinator,
            name=f"soclens-live-refresh-coord-{job_id}",
            daemon=True,
        ).start()
        return self.get_live_refresh_status()

