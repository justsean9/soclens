"""WebRuntimeState preloader subsystem mixin: SourceFetchersMixin."""

from __future__ import annotations

import logging
import time
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from soclens.connectors.recorded_future import RecordedFutureError
from soclens.events import (
    CACHE_SOURCE_ES,
    CACHE_SOURCE_RF,
    CACHE_SOURCE_RF_PLAYBOOK,
    CACHE_SOURCE_S1,
    cached_item_id,
    entry_covered_seconds,
    entry_covered_timeframe,
    item_state_key,
    timeframe_window_seconds,
)
from soclens.events.filters import (
    build_alerts_v3_triggered_param,
    build_playbook_date_range,
    compute_timeframe_bounds,
)
from soclens.events.note_utils import merge_normalized_notes, summarize_notes
from soclens.web.runtime.helpers import (
    _accepts_kwarg,
    _es_earliest_latest,
    _log_source_fetch_start,
    resolve_queue_timeframe,
)
from soclens.web.runtime.hydration_helpers import carry_forward_unchanged_item_notes
from soclens.web.runtime.snapshot_persistence_mixin import SnapshotPersistenceMixin

if TYPE_CHECKING:
    pass

logger = logging.getLogger("soclens.web")

def _state_mod() -> Any:
    import soclens.web.state as _st

    return _st



class SourceFetchersMixin(SnapshotPersistenceMixin):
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
            from soclens.connectors.recorded_future.formatters import (
                extract_alerts_v3,
                normalize_alert_v3,
            )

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
            from soclens.connectors.recorded_future.formatters import (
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
            page_limit = min(250 if want_paginate else 100, max(1, int(limit or 100)))
            all_es_items: list[dict[str, Any]] = []
            es_det_updates: dict[str, dict[str, Any]] = {}
            es_auth_note_ids: set[str] = set()
            prev_es_entry = self.alert_cache.get(source)
            prev_es_by_key: dict[str, Mapping[str, Any]] = {}
            if prev_es_entry is not None and prev_es_entry.items:
                for pit in prev_es_entry.items:
                    if not isinstance(pit, Mapping):
                        continue
                    pid = cached_item_id(pit)
                    if not pid:
                        continue
                    prev_es_by_key[item_state_key(pid, str(pit.get("_instance_id") or "").strip())] = pit
                    prev_es_by_key.setdefault(pid, pit)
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
                            if carry_forward_unchanged_item_notes(
                                item, prev_es_by_key, source=CACHE_SOURCE_ES
                            ):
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
                                raw_note_rows = fetched_map[eid_val]
                                merged = merge_normalized_notes(
                                    it_ref.get("notes") or [],
                                    raw_note_rows,
                                    default_source="splunk_es",
                                )
                                if merged:
                                    it_ref["notes"] = merged
                                    cnt, latest = summarize_notes(merged)
                                    it_ref["notes_count"] = cnt
                                    it_ref["latest_note"] = latest
                                es_det_updates[eid_val] = {
                                    "notes": list(merged),
                                    "items": list(raw_note_rows),
                                }
                                es_auth_note_ids.add(eid_val)
                                es_auth_note_ids.add(item_state_key(eid_val, inst_id))
                    all_es_items.extend(es_inst_items)
                    any_ok = True
                except Exception as exc:
                    last_exc = exc
                    logger.warning("Alert fetch %s (%s) failed: %s", source, inst_label, exc)
            if not any_ok:
                return "error", [], {}, False, last_exc
            es_ret_meta: dict[str, Any] = {"earliest": es_earliest}
            if es_det_updates:
                es_ret_meta["details"] = es_det_updates
            if es_auth_note_ids:
                es_ret_meta["_authoritative_note_ids"] = sorted(es_auth_note_ids)
            return "ok", all_es_items, es_ret_meta, truncated, None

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
            s1_det_updates: dict[str, dict[str, Any]] = {}
            s1_auth_note_ids: set[str] = set()
            prev_s1_entry = self.alert_cache.get(source)
            prev_s1_by_key: dict[str, Mapping[str, Any]] = {}
            if prev_s1_entry is not None and prev_s1_entry.items:
                for pit in prev_s1_entry.items:
                    if not isinstance(pit, Mapping):
                        continue
                    pid = cached_item_id(pit)
                    if not pid:
                        continue
                    prev_s1_by_key[item_state_key(pid, str(pit.get("_instance_id") or "").strip())] = pit
                    prev_s1_by_key.setdefault(pid, pit)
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
                            if carry_forward_unchanged_item_notes(
                                item, prev_s1_by_key, source=CACHE_SOURCE_S1
                            ):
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
                                raw_s1_notes = fetched_s1_map[tid_val]
                                merged = merge_normalized_notes(
                                    it_ref.get("notes") or [],
                                    raw_s1_notes,
                                    default_source="sentinelone",
                                )
                                if merged:
                                    it_ref["notes"] = merged
                                    cnt, latest = summarize_notes(merged)
                                    it_ref["notes_count"] = cnt
                                    it_ref["latest_note"] = latest
                                s1_det_updates[tid_val] = {
                                    "notes": list(merged),
                                    "data": list(raw_s1_notes),
                                }
                                s1_auth_note_ids.add(tid_val)
                                s1_auth_note_ids.add(item_state_key(tid_val, inst_id))
                    any_ok = True
                except Exception as exc:
                    last_exc = exc
                    logger.warning("Alert fetch %s (%s) failed: %s", source, inst_label, exc)
            if not any_ok:
                return "error", [], {}, False, last_exc
            s1_ret_meta: dict[str, Any] = {}
            if s1_det_updates:
                s1_ret_meta["details"] = s1_det_updates
            if s1_auth_note_ids:
                s1_ret_meta["_authoritative_note_ids"] = sorted(s1_auth_note_ids)
            return "ok", all_s1_items, s1_ret_meta, truncated, None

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
