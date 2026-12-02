"""WebRuntimeState preloader subsystem mixin: SnapshotPersistenceMixin."""

from __future__ import annotations

import copy
import logging
import re
import time
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from soclens.events import UniqueEvent

from soclens.events import (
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
    filter_items_within_max_age,
    infer_s1_source_kind,
    is_uncacheable_beyond_30d,
    item_state_key,
    merge_covered_range,
    merge_delta_items,
    normalize_unique_event,
    reconcile_details_with_items,
    timeframe_window_seconds,
)
from soclens.events.filters import (
    compute_timeframe_bounds,
)
from soclens.events.note_utils import merge_normalized_notes, summarize_notes
from soclens.web.runtime.helpers import _accepts_kwarg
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



class SnapshotPersistenceMixin(RuntimeNotesIdentityMixin):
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
        candidates: list[tuple[str, UniqueEvent]] = []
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
                candidates.append((iid, ev))
            except Exception as exc:
                logger.debug("UniqueEvent normalize skipped for %s/%s: %s", source, iid, exc)

        if not candidates:
            return 0

        existing_keys: set[str] = set()
        if hasattr(self.storage, "get_existing_unique_event_keys"):
            try:
                existing_keys = self.storage.get_existing_unique_event_keys(
                    [ev.event_key for _, ev in candidates]
                )
            except Exception:
                existing_keys = set()
        else:
            for _, ev in candidates:
                try:
                    if self.storage.get_unique_event(ev.event_key) is not None:
                        existing_keys.add(ev.event_key)
                except Exception:
                    pass

        updated = 0
        for iid, ev in candidates:
            if ev.event_key not in existing_keys:
                continue
            try:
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

        merged_meta["last_collected_at"] = now
        if poll_kind == "15m":
            merged_meta["last_15m_poll_at"] = now
        elif (req_secs is not None and req_secs >= 86400.0) or canon_tf == "last_24h":
            merged_meta["last_24h_refreshed_at"] = now
            if poll_kind in ("24h", "full") and delta_base_entry is None:
                merged_meta["last_full_24h_sweep_at"] = now
            if (req_secs is not None and req_secs > 86400.0):
                merged_meta["last_full_refresh_at"] = now
        elif canon_tf == "custom":
            merged_meta["last_full_refresh_at"] = now

        changed_ids_arg: set[str] | None = (
            {cid for cid in (cached_item_id(x) for x in incoming) if cid}
            if is_partial_merge
            else None
        )
        put_kw: dict[str, Any] = {
            "timeframe": stored_tf,
            "meta": merged_meta,
            "fetched_at": now,
        }
        if _accepts_kwarg(self.alert_cache.put, "changed_ids"):
            put_kw["changed_ids"] = changed_ids_arg
        self.alert_cache.put(
            source, stored_items, **put_kw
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
