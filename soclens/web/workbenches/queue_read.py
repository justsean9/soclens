"""Unified Queue list, detail inspection, and local IOC history routes."""

from __future__ import annotations

import contextlib
import inspect
from collections.abc import Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from typing import Any

import anyio
from starlette.requests import Request

from soclens.connectors.recorded_future import RecordedFutureError
from soclens.connectors.recorded_future.formatters import (
    is_alert_v3_detail_stale,
    is_playbook_detail_stale,
    normalize_alert_v3,
    normalize_playbook_alert,
)
from soclens.connectors.sentinelone.site_mapper import extract_s1_record_identifiers
from soclens.connectors.splunk_es import (
    compute_es_earliest_for_items,
    extract_es_finding_rows,
    extract_es_finding_time,
    extract_finding_tenant,
)
from soclens.core_config.settings import is_settings_locked
from soclens.events import (
    CACHE_SOURCE_ES,
    CACHE_SOURCE_RF,
    CACHE_SOURCE_RF_PLAYBOOK,
    CACHE_SOURCE_S1,
    MAX_ALERT_CACHE_DAYS,
    EventSourceKind,
    UniqueEvent,
    build_cached_item_current_state,
    entry_covered_timeframe,
    entry_covers_timeframe,
    infer_s1_source_kind,
    is_uncacheable_beyond_30d,
    normalize_unique_event,
)
from soclens.events.filters import (
    timestamp_matches_timeframe,
)
from soclens.events.note_utils import extract_item_notes, merge_normalized_notes, summarize_notes
from soclens.llm_runtime import infer_ai_verdict, normalize_concise_ticket_note
from soclens.platform.identity import analyst_ids_match
from soclens.platform.perf import fast_json_dumps
from soclens.web.fast_json import FastJSONResponse as JSONResponse
from soclens.web.security import (
    get_request_user_context,
    parse_strict_bool,
    redact_web_payload,
)
from soclens.web.state import WebRuntimeState, resolve_queue_timeframe
from soclens.web.workbenches.common import (
    _CACHE_SOURCE_TO_GROUP,
    _as_map,
    _build_cache_status,
    _cache_source_for_kind,
    _extract_image_keys_for_id,
    _extract_rf_org_name,
    _find_queue_item,
    _infer_ai_verdict,
    _publish_queue_cache_update,
    _resolve_actor_labels,
    _safe_web_image_key,
    logger,
)
from soclens.web.workbenches.queue_helpers import (
    _build_queue_detail_sections,
    _build_queue_summary_fields,
    _merge_rf_playbook_detail_into_item,
    _merge_rf_v3_detail_into_item,
    _parse_queue_sources,
    _resolve_queue_source_items,
)


async def queue_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    qp = request.query_params
    has_sources_param = "sources" in qp
    selected_sources = _parse_queue_sources(
        str(qp.get("sources") or ""), explicit_param=has_sources_param
    )
    tenant_filter = str(qp.get("tenant") or "").strip().lower()
    severity_filter = str(qp.get("severity") or "").strip().lower()
    status_filter = str(qp.get("status") or "").strip().lower()
    verdict_filter = str(qp.get("verdict") or "").strip().lower()
    q_filter = str(qp.get("q") or "").strip().lower()
    refresh = str(qp.get("refresh") or "").strip().lower() in ("1", "true", "yes")
    cached_only = parse_strict_bool(qp.get("cached_only"), default=False)
    hydrate_notes = parse_strict_bool(qp.get("hydrate_notes"), default=False)
    raw_tf = str(qp.get("timeframe") or "").strip()
    raw_from = str(qp.get("date_from") or "").strip()
    raw_to = str(qp.get("date_to") or "").strip()
    canon_tf, cache_tf, clean_from, clean_to = resolve_queue_timeframe(
        raw_tf or "last_24h", date_from=raw_from, date_to=raw_to
    )
    try:
        limit = max(1, min(int(qp.get("limit") or 200), 500))
    except ValueError:
        limit = 200

    def _run() -> dict[str, Any]:
        sess_uid, _u_ok, _u_dek = get_request_user_context(request)
        ident = runtime.get_analyst_identity()
        q_aid = str(sess_uid or ident.get("analyst_id") or "").strip() or "soc_analyst"
        alias_bundle: dict[str, Any] | None = None
        if runtime.storage_error is None and callable(getattr(runtime.storage, "get_queue_alias_bundle", None)):
            with contextlib.suppress(Exception):
                prof_name = (
                    str(getattr(runtime.storage.config, "profile_name", "default") or "default").strip()
                    or "default"
                )
                alias_bundle = runtime.storage.get_queue_alias_bundle(profile_name=prof_name)
        if alias_bundle is not None:
            q_actor_label = q_aid
            for prof in alias_bundle.get("user_profiles") or ():
                if analyst_ids_match(str(prof.get("analyst_id") or ""), q_aid):
                    disp = str(prof.get("display_name") or "").strip()
                    if disp:
                        q_actor_label = disp
                    break
            q_alias_map = runtime.build_platform_user_alias_map(
                analyst_id=q_aid,
                display_name=q_actor_label,
                alias_bundle=alias_bundle,
            )
        else:
            q_aid, q_actor_label = _resolve_actor_labels(runtime, request)
            q_alias_map = runtime.build_platform_user_alias_map(
                analyst_id=q_aid,
                display_name=q_actor_label,
            )

        def _q_author_resolver(
            label: str,
            *,
            raw_author: Any = None,
            aliases: list[str] | None = None,
        ) -> str:
            return runtime.resolve_soclens_user_label(
                label,
                raw_author_obj=raw_author,
                aliases=aliases,
                alias_map=q_alias_map,
            )

        cache_ages: dict[str, str] = {}
        counts_by_source: dict[str, int] = {
            "splunk_es": 0,
            "sentinelone": 0,
            "recorded_future": 0,
        }
        unified_rows: list[dict[str, Any]] = []
        pending_norm: list[
            tuple[
                UniqueEvent,
                dict[str, Any],
                EventSourceKind,
                str,
                str | None,
                list[str] | None,
                Mapping[str, Any] | None,
            ]
        ] = []

        def _append_normalized(
            raw_item: dict[str, Any],
            source_kind: EventSourceKind,
            source_group: str,
            *,
            tenant_override: str | None = None,
            image_keys: list[str] | None = None,
            cached_detail: Mapping[str, Any] | None = None,
        ) -> None:
            try:
                ev = normalize_unique_event(source_kind, raw_item)
            except Exception as exc:
                logger.debug("Skipping unnormalizable %s item: %s", source_kind, exc)
                return
            pending_norm.append(
                (
                    ev,
                    raw_item,
                    source_kind,
                    source_group,
                    tenant_override,
                    image_keys,
                    cached_detail,
                )
            )

        def _hydrate_rows_with_panels(rows: list[dict[str, Any]]) -> None:
            if not rows:
                return
            row_keys = [str(r.get("event_key") or "") for r in rows if r.get("event_key")]
            if not row_keys:
                return
            if callable(getattr(runtime.event_ai_store, "get_panels_map", None)):
                panels_by_key = runtime.event_ai_store.get_panels_map(row_keys)
            else:
                panels_by_key = {k: runtime.event_ai_store.get_panels(k) for k in set(row_keys)}
            for r in rows:
                panels = panels_by_key.get(str(r.get("event_key") or "")) or []
                r["panel_count"] = len(panels)
                if panels:
                    latest_panel = panels[-1]
                    if latest_panel.answer_markdown:
                        r["short_note"] = normalize_concise_ticket_note(latest_panel.answer_markdown)
                        inferred = _infer_ai_verdict(latest_panel.answer_markdown)
                        if inferred != "untriaged":
                            r["ai_verdict"] = inferred
                            r["verdict"] = inferred

        def _finalize_normalized_rows() -> None:
            if not pending_norm:
                return
            for (
                ev,
                raw_item,
                source_kind,
                source_group,
                tenant_override,
                image_keys,
                cached_detail,
            ) in pending_norm:
                meta = ev.metadata if isinstance(ev.metadata, dict) else {}
                agent_rt = _as_map(raw_item.get("agentRealtimeInfo"))
                agent_det = _as_map(raw_item.get("agentDetectionInfo"))
                threat_info = _as_map(raw_item.get("threatInfo"))
                cloud_info = _as_map(raw_item.get("cloudAlertInfo"))
                tenant = (
                    tenant_override
                    or str(raw_item.get("tenant") or raw_item.get("tenant_id") or "").strip()
                    or str(meta.get("site_name") or meta.get("site_id") or "").strip()
                    or ev.scope
                    or "default"
                )
                short_note = ""
                ai_verdict = str(raw_item.get("ai_verdict") or "").strip().lower() or "untriaged"

                entities: list[str] = []
                seen_ents: set[str] = set()
                for candidate in (
                    raw_item.get("host"),
                    raw_item.get("computerName"),
                    agent_rt.get("agentComputerName"),
                    agent_det.get("agentComputerName"),
                    raw_item.get("src"),
                    raw_item.get("src_ip"),
                    raw_item.get("dest"),
                    raw_item.get("dest_ip"),
                    raw_item.get("user"),
                    meta.get("host"),
                    meta.get("hostname"),
                    meta.get("ip"),
                    meta.get("user"),
                    meta.get("risk_object"),
                ):
                    s_val = str(candidate or "").strip()
                    if s_val and s_val not in ("—", "-") and s_val not in seen_ents:
                        seen_ents.add(s_val)
                        entities.append(s_val)
                raw_ents = raw_item.get("entities")
                if isinstance(raw_ents, list):
                    for e in raw_ents:
                        s_val = (
                            str(e.get("name") or e.get("value") or e.get("id") or "").strip()
                            if isinstance(e, dict)
                            else str(e or "").strip()
                        )
                        if s_val and s_val not in seen_ents:
                            seen_ents.add(s_val)
                            entities.append(s_val)

                severity_val = (
                    str(
                        ev.severity
                        or raw_item.get("urgency")
                        or raw_item.get("severity")
                        or threat_info.get("severity")
                        or cloud_info.get("severity")
                        or "medium"
                    )
                    .strip()
                    .lower()
                    or "medium"
                )
                status_val = (
                    str(
                        ev.status
                        or raw_item.get("status")
                        or threat_info.get("incidentStatus")
                        or cloud_info.get("incidentStatus")
                        or "Open"
                    ).strip()
                    or "Open"
                )
                site_id_val = str(
                    raw_item.get("siteId")
                    or meta.get("site_id")
                    or agent_rt.get("siteId")
                    or agent_det.get("siteId")
                    or ""
                ).strip()
                raw_sname_val = str(
                    raw_item.get("siteName")
                    or meta.get("site_name")
                    or agent_rt.get("siteName")
                    or agent_det.get("siteName")
                    or ""
                ).strip()
                site_name_val = (
                    raw_sname_val
                    if raw_sname_val
                    and (not site_id_val or raw_sname_val.casefold() != site_id_val.casefold())
                    else ""
                )
                site_code_val = str(
                    raw_item.get("siteCode")
                    or meta.get("site_code")
                    or meta.get("siteCode")
                    or site_name_val
                    or tenant
                    or ""
                ).strip()
                raw_site_mapping = raw_item.get("_site_mapping")
                meta_site_mapping = meta.get("site_mapping")
                site_mapping_val = (
                    dict(raw_site_mapping)
                    if isinstance(raw_site_mapping, Mapping)
                    else (
                        dict(meta_site_mapping)
                        if isinstance(meta_site_mapping, Mapping)
                        else None
                    )
                )
                platform_notes = extract_item_notes(
                    raw_item,
                    source_kind=source_kind,
                    cached_detail=cached_detail,
                    author_resolver=_q_author_resolver,
                )
                notes_count, latest_note = summarize_notes(platform_notes)
                summary_fields = _build_queue_summary_fields(
                    source_kind,
                    raw_item,
                    meta,
                    author_resolver=_q_author_resolver,
                    precomputed_notes=platform_notes,
                )
                if notes_count > 0:
                    summary_fields["notes_count"] = notes_count
                    summary_fields["latest_note"] = latest_note
                raw_assignee = ""
                if source_kind == "splunk_es":
                    raw_assignee = str(
                        raw_item.get("owner") or summary_fields.get("owner") or ""
                    ).strip()
                elif source_kind in ("s1_threat", "s1_cloud_alert"):
                    raw_assignee = str(
                        raw_item.get("assignedTo")
                        or raw_item.get("assignee")
                        or threat_info.get("assignedTo")
                        or summary_fields.get("assigned_to")
                        or ""
                    ).strip()
                else:
                    raw_assignee = str(
                        raw_item.get("assignee") or summary_fields.get("assignee") or ""
                    ).strip()
                if raw_assignee.casefold() in {"unassigned", "-", "—", "none"}:
                    raw_assignee = ""
                assignee_display = (
                    runtime.resolve_soclens_user_label(raw_assignee, alias_map=q_alias_map)
                    if raw_assignee
                    else ""
                )

                unified_rows.append(
                    {
                        "event_key": ev.event_key,
                        "source_kind": ev.source_kind,
                        "source_group": source_group,
                        "native_id": ev.native_id,
                        "scope": ev.scope,
                        "tenant": tenant,
                        "site_id": site_id_val,
                        "site_name": site_name_val,
                        "site_code": site_code_val,
                        "site_mapping": site_mapping_val,
                        "title": ev.title or ev.native_id,
                        "rule": ev.title or raw_item.get("rule_name") or raw_item.get("rule") or ev.native_id,
                        "severity": severity_val,
                        "status": status_val,
                        "status_label": str(raw_item.get("status_label") or status_val or "Open"),
                        "platformStatus": str(raw_item.get("status_label") or status_val or "Open"),
                        "assignee": raw_assignee,
                        "assignee_display": assignee_display,
                        "timestamp": ev.timestamp,
                        "summary": ev.summary,
                        "entities": entities[:8],
                        "ai_verdict": ai_verdict,
                        "verdict": ai_verdict,
                        "short_note": short_note,
                        "notes": platform_notes,
                        "notes_count": notes_count,
                        "latest_note": latest_note,
                        "panel_count": 0,
                        "image_keys": list(image_keys or raw_item.get("image_keys") or []),
                        "summary_fields": summary_fields,
                        "detail_loaded": bool(raw_item.get("_detail_loaded")),
                        "instance_id": str(raw_item.get("_instance_id") or "").strip() or None,
                        "instance_label": str(raw_item.get("_instance_label") or "").strip() or None,
                        "metadata": dict(ev.metadata),
                        "raw": dict(raw_item),
                    }
                )

        target_cache_keys: list[str] = []
        if "splunk_es" in selected_sources:
            target_cache_keys.append(CACHE_SOURCE_ES)
        if "sentinelone" in selected_sources:
            target_cache_keys.append(CACHE_SOURCE_S1)
        if "recorded_future" in selected_sources:
            target_cache_keys.extend([CACHE_SOURCE_RF, CACHE_SOURCE_RF_PLAYBOOK])

        if not refresh and target_cache_keys:
            runtime._sync_hydrate_from_storage(target_cache_keys, emit_sse=False)
            if (not cached_only) and any(runtime.alert_cache.peek(k) is None for k in target_cache_keys):
                runtime.wait_for_alert_preload(target_cache_keys, timeout=2.0)

        pre_errors = runtime.get_source_errors()
        locked = is_settings_locked()
        configured_map: dict[str, bool] = {}

        beyond_req = is_uncacheable_beyond_30d(canon_tf, date_from=clean_from, date_to=clean_to)

        def _need_client(keys: tuple[str, ...]) -> bool:
            if refresh or hydrate_notes:
                return True
            for ck in keys:
                cur_ent = runtime.alert_cache.peek(ck)
                if cur_ent is None:
                    return True
                if not cached_only and (
                    beyond_req or not entry_covers_timeframe(cur_ent, canon_tf, date_from=clean_from, date_to=clean_to)
                ):
                    return True
            return False

        # Resolve upstream clients only when cache miss/expansion/refresh needs live access.
        es_cli = runtime.get_splunk_es_client() if ("splunk_es" in selected_sources and _need_client((CACHE_SOURCE_ES,))) else None
        s1_cli = runtime.get_s1_client() if ("sentinelone" in selected_sources and _need_client((CACHE_SOURCE_S1,))) else None
        rf_cli = (
            runtime.get_rf_client()
            if ("recorded_future" in selected_sources and _need_client((CACHE_SOURCE_RF, CACHE_SOURCE_RF_PLAYBOOK)))
            else None
        )
        client_avail_by_cache = {
            CACHE_SOURCE_ES: (es_cli is not None) if "splunk_es" in selected_sources else False,
            CACHE_SOURCE_S1: (s1_cli is not None) if "sentinelone" in selected_sources else False,
            CACHE_SOURCE_RF: (rf_cli is not None) if "recorded_future" in selected_sources else False,
            CACHE_SOURCE_RF_PLAYBOOK: (rf_cli is not None) if "recorded_future" in selected_sources else False,
        }
        limit_by_cache = {
            CACHE_SOURCE_ES: min(limit, 100),
            CACHE_SOURCE_S1: limit,
            CACHE_SOURCE_RF: min(limit, 100),
            CACHE_SOURCE_RF_PLAYBOOK: min(limit, 100),
        }
        prewarmed_keys: set[str] = set()
        if not cached_only and (refresh or not locked):
            keys_to_warm: list[str] = []
            for ck in target_cache_keys:
                if not client_avail_by_cache.get(ck, False):
                    continue
                if not refresh and ck in pre_errors:
                    continue
                cur_ent = runtime.alert_cache.get(ck)
                if refresh or beyond_req or cur_ent is None or not entry_covers_timeframe(
                    cur_ent, canon_tf, date_from=clean_from, date_to=clean_to
                ):
                    keys_to_warm.append(ck)
            if len(keys_to_warm) > 1:
                with ThreadPoolExecutor(
                    max_workers=len(keys_to_warm),
                    thread_name_prefix="soclens-queue-warm",
                ) as warm_pool:
                    warm_futs = [
                        warm_pool.submit(
                            runtime.ensure_source_loaded,
                            ck,
                            force_refresh=bool(refresh),
                            limit=limit_by_cache.get(ck, limit),
                            timeframe=canon_tf,
                            date_from=clean_from,
                            date_to=clean_to,
                        )
                        for ck in keys_to_warm
                    ]
                    for wf in warm_futs:
                        with contextlib.suppress(Exception):
                            wf.result()
                pre_errors = runtime.get_source_errors()
                prewarmed_keys.update(keys_to_warm)

        # 1. Splunk ES
        if "splunk_es" in selected_sources:
            es = es_cli
            es_limit = limit_by_cache[CACHE_SOURCE_ES]
            configured_map[CACHE_SOURCE_ES] = es is not None
            es_entry, es_items, es_meta, filter_es_ts = _resolve_queue_source_items(
                runtime,
                CACHE_SOURCE_ES,
                client_available=es is not None,
                refresh=refresh,
                locked=locked,
                cached_only=cached_only,
                already_loaded=(CACHE_SOURCE_ES in prewarmed_keys),
                limit=es_limit,
                canon_tf=canon_tf,
                cache_tf=cache_tf,
                clean_from=clean_from,
                clean_to=clean_to,
                pre_errors=pre_errors,
            )
            if hydrate_notes and not locked and es is not None:
                runtime.hydrate_queue_notes(sources=[CACHE_SOURCE_ES])
                es_entry = runtime.alert_cache.get(CACHE_SOURCE_ES) or es_entry
                if es_entry is not None:
                    es_items = [dict(x) for x in es_entry.items]
                    es_meta = dict(es_entry.meta or {})
            es_details = es_meta.get("details", {}) if isinstance(es_meta, Mapping) else {}
            cache_ages[CACHE_SOURCE_ES] = (
                es_entry.age_label() if es_entry is not None else "not cached"
            )
            for item in es_items:
                if filter_es_ts:
                    ts_val = (
                        item.get("_time")
                        or item.get("time")
                        or item.get("timestamp")
                        or item.get("created")
                    )
                    if ts_val and not timestamp_matches_timeframe(
                        ts_val, canon_tf, date_from=clean_from, date_to=clean_to
                    ):
                        continue
                eid = str(item.get("event_id") or item.get("finding_id") or item.get("id") or "").strip()
                es_det = es_details.get(eid) if isinstance(es_details, Mapping) and eid else None
                ten = (
                    extract_finding_tenant(item)
                    or str(item.get("tenant_id") or "").strip()
                    or None
                )
                _append_normalized(
                    item,
                    "splunk_es",
                    "splunk_es",
                    tenant_override=ten,
                    cached_detail=es_det if isinstance(es_det, Mapping) else None,
                )

        unmapped_s1_sites: list[dict[str, Any]] = []

        # 2. SentinelOne (Threats + Cloud Alerts)
        if "sentinelone" in selected_sources:
            s1 = s1_cli
            configured_map[CACHE_SOURCE_S1] = s1 is not None
            s1_entry, s1_items, s1_meta, filter_s1_ts = _resolve_queue_source_items(
                runtime,
                CACHE_SOURCE_S1,
                client_available=s1 is not None,
                refresh=refresh,
                locked=locked,
                cached_only=cached_only,
                already_loaded=(CACHE_SOURCE_S1 in prewarmed_keys),
                limit=limit,
                canon_tf=canon_tf,
                cache_tf=cache_tf,
                clean_from=clean_from,
                clean_to=clean_to,
                pre_errors=pre_errors,
            )
            if hydrate_notes and not locked and s1 is not None:
                runtime.hydrate_queue_notes(sources=[CACHE_SOURCE_S1])
                s1_entry = runtime.alert_cache.get(CACHE_SOURCE_S1) or s1_entry
                if s1_entry is not None:
                    s1_items = [dict(x) for x in s1_entry.items]
                    s1_meta = dict(s1_entry.meta or {})
            s1_details = s1_meta.get("details", {}) if isinstance(s1_meta, Mapping) else {}
            if s1_items:
                try:
                    s1_items = runtime.s1_site_resolver.resolve_items(
                        s1_items,
                        allow_live_api=False,
                        persist=False,
                    )
                except Exception as exc:
                    logger.debug("S1 queue site resolution skipped: %s", exc)
            unmapped_buckets: dict[tuple[str, str], dict[str, Any]] = {}
            cache_ages[CACHE_SOURCE_S1] = (
                s1_entry.age_label() if s1_entry is not None else "not cached"
            )
            for item in s1_items:
                s1_kind = infer_s1_source_kind(item)
                threat_info = _as_map(item.get("threatInfo"))
                ainfo = _as_map(item.get("alertInfo"))
                if filter_s1_ts:
                    ts_val = (
                        item.get("createdAt")
                        or threat_info.get("createdAt")
                        or ainfo.get("createdAt")
                        or ainfo.get("reportedAt")
                        or item.get("updatedAt")
                        or threat_info.get("updatedAt")
                    )
                    if ts_val and not timestamp_matches_timeframe(
                        ts_val, canon_tf, date_from=clean_from, date_to=clean_to
                    ):
                        continue
                s1_ident = extract_s1_record_identifiers(item)
                if s1_ident.site_id and not s1_ident.site_name and not s1_ident.tenant_id:
                    ukey = (s1_ident.instance_id, s1_ident.site_id)
                    ubucket = unmapped_buckets.get(ukey)
                    if ubucket is None:
                        ubucket = {
                            "instance_id": s1_ident.instance_id,
                            "site_id": s1_ident.site_id,
                            "tenant_id": s1_ident.tenant_id,
                            "alert_count": 0,
                        }
                        unmapped_buckets[ukey] = ubucket
                    ubucket["alert_count"] += 1
                ten = (
                    s1_ident.tenant_id
                    or s1_ident.site_name
                    or s1_ident.site_id
                    or s1_ident.account_name
                    or None
                )
                tid = str(item.get("id") or "").strip()
                s1_det = s1_details.get(tid) if isinstance(s1_details, Mapping) and tid else None
                _append_normalized(
                    item,
                    s1_kind,
                    "sentinelone",
                    tenant_override=ten,
                    cached_detail=s1_det if isinstance(s1_det, Mapping) else None,
                )
            unmapped_s1_sites = sorted(
                unmapped_buckets.values(),
                key=lambda x: (-int(x.get("alert_count") or 0), str(x.get("site_id") or "")),
            )

        # 3. Recorded Future (Classic + Playbook)
        if "recorded_future" in selected_sources:
            rf = rf_cli
            rf_limit = limit_by_cache[CACHE_SOURCE_RF]
            for rf_key in (CACHE_SOURCE_RF, CACHE_SOURCE_RF_PLAYBOOK):
                configured_map[rf_key] = rf is not None

            rf_entry, rf_items, rf_meta, filter_rf_ts = _resolve_queue_source_items(
                runtime,
                CACHE_SOURCE_RF,
                client_available=rf is not None,
                refresh=refresh,
                locked=locked,
                cached_only=cached_only,
                already_loaded=(CACHE_SOURCE_RF in prewarmed_keys),
                limit=rf_limit,
                canon_tf=canon_tf,
                cache_tf=cache_tf,
                clean_from=clean_from,
                clean_to=clean_to,
                pre_errors=pre_errors,
            )
            if hydrate_notes and not locked and rf is not None:
                runtime.hydrate_queue_notes(sources=[CACHE_SOURCE_RF, CACHE_SOURCE_RF_PLAYBOOK])
                rf_entry = runtime.alert_cache.get(CACHE_SOURCE_RF) or rf_entry
                if rf_entry is not None:
                    rf_items = [dict(x) for x in rf_entry.items]
                    rf_meta = dict(rf_entry.meta or {})
            rf_details = rf_meta.get("details", {}) if isinstance(rf_meta, Mapping) else {}
            cache_ages[CACHE_SOURCE_RF] = (
                rf_entry.age_label() if rf_entry is not None else "not cached"
            )
            for item in rf_items:
                nid = str(item.get("id") or "").strip()
                det = rf_details.get(nid) if isinstance(rf_details, Mapping) and nid else None
                merged_item = _merge_rf_v3_detail_into_item(
                    item, det if isinstance(det, Mapping) else None
                )
                if filter_rf_ts:
                    ts_val = merged_item.get("triggered") or merged_item.get("status_date")
                    if ts_val and not timestamp_matches_timeframe(
                        ts_val, canon_tf, date_from=clean_from, date_to=clean_to
                    ):
                        continue
                ten = _extract_rf_org_name(merged_item)
                _append_normalized(
                    merged_item, "rf_alert", "recorded_future", tenant_override=ten
                )

            pb_entry, pb_items, pb_meta, filter_pb_ts = _resolve_queue_source_items(
                runtime,
                CACHE_SOURCE_RF_PLAYBOOK,
                client_available=rf is not None,
                refresh=refresh,
                locked=locked,
                cached_only=cached_only,
                already_loaded=(CACHE_SOURCE_RF_PLAYBOOK in prewarmed_keys),
                limit=rf_limit,
                canon_tf=canon_tf,
                cache_tf=cache_tf,
                clean_from=clean_from,
                clean_to=clean_to,
                pre_errors=pre_errors,
            )
            if hydrate_notes and not locked and rf is not None:
                pb_entry = runtime.alert_cache.get(CACHE_SOURCE_RF_PLAYBOOK) or pb_entry
                if pb_entry is not None:
                    pb_items = [dict(x) for x in pb_entry.items]
                    pb_meta = dict(pb_entry.meta or {})
            pb_details = pb_meta.get("details", {}) if isinstance(pb_meta, Mapping) else {}
            cache_ages[CACHE_SOURCE_RF_PLAYBOOK] = (
                pb_entry.age_label() if pb_entry is not None else "not cached"
            )
            img_map = pb_meta.get("image_keys", {}) if isinstance(pb_meta, Mapping) else {}
            for item in pb_items:
                nid = str(item.get("id") or item.get("playbook_alert_id") or "").strip()
                det = pb_details.get(nid) if isinstance(pb_details, Mapping) and nid else None
                merged_item = _merge_rf_playbook_detail_into_item(
                    item, det if isinstance(det, Mapping) else None
                )
                if filter_pb_ts:
                    ts_val = merged_item.get("updated") or merged_item.get("created")
                    if ts_val and not timestamp_matches_timeframe(
                        ts_val, canon_tf, date_from=clean_from, date_to=clean_to
                    ):
                        continue
                item_imgs = _extract_image_keys_for_id(img_map, nid)
                ten = _extract_rf_org_name(merged_item)
                _append_normalized(
                    merged_item,
                    "rf_playbook",
                    "recorded_future",
                    tenant_override=ten,
                    image_keys=item_imgs,
                )

        try:
            from soclens.integrations import list_connectors

            builtin_cids = {"splunk_es", "sentinelone", "recorded_future"}
            for ext_conn in list_connectors():
                if ext_conn.connector_id in builtin_cids or not ext_conn.is_configured():
                    continue
                if (
                    has_sources_param
                    and ext_conn.connector_id not in selected_sources
                    and ext_conn.source_group not in selected_sources
                ):
                    continue
                try:
                    ext_findings = ext_conn.fetch_findings(timeframe=canon_tf, limit=limit)
                    for finding in ext_findings:
                        unified_rows.append(finding.to_queue_row())
                except Exception as exc:
                    logger.warning("Connector '%s' fetch_findings failed: %s", ext_conn.connector_id, exc)
        except Exception:
            pass

        _finalize_normalized_rows()
        need_verdict_filter = bool(verdict_filter and verdict_filter != "all")
        pre_filtered: list[dict[str, Any]] = []
        for row in unified_rows:
            if tenant_filter and tenant_filter != "all" and tenant_filter not in str(row["tenant"]).lower():
                continue
            if severity_filter and severity_filter != "all" and severity_filter != str(row["severity"]).lower():
                continue
            if status_filter and status_filter != "all" and status_filter not in str(row["status"]).lower():
                continue
            if q_filter:
                blob = fast_json_dumps(row).lower()
                if q_filter not in blob:
                    continue
            pre_filtered.append(row)

        if need_verdict_filter:
            _hydrate_rows_with_panels(pre_filtered)
            filtered: list[dict[str, Any]] = []
            for row in pre_filtered:
                if verdict_filter != str(row["ai_verdict"]).lower():
                    continue
                counts_by_source[row["source_group"]] = counts_by_source.get(row["source_group"], 0) + 1
                filtered.append(row)
            filtered.sort(key=lambda r: str(r.get("timestamp") or ""), reverse=True)
            sliced = filtered[:limit]
        else:
            for row in pre_filtered:
                counts_by_source[row["source_group"]] = counts_by_source.get(row["source_group"], 0) + 1
            filtered = pre_filtered
            filtered.sort(key=lambda r: str(r.get("timestamp") or ""), reverse=True)
            sliced = filtered[:limit]
            _hydrate_rows_with_panels(sliced)

        all_errors = runtime.get_source_errors()
        source_errors: dict[str, dict[str, Any]] = {}
        for k in target_cache_keys:
            if k in all_errors:
                err_copy = dict(all_errors[k])
                err_copy["group"] = _CACHE_SOURCE_TO_GROUP.get(k, k)
                source_errors[k] = err_copy

        cache_status = _build_cache_status(
            runtime,
            target_cache_keys,
            configured_map=configured_map,
            source_errors=source_errors,
            locked=locked,
        )
        warnings: list[str] = []
        if locked and any(v == "locked" for v in cache_status.values()):
            warnings.append("Settings vault is locked; unlock in Settings (Alt+3) to fetch live alerts.")
        for err_key, err_val in source_errors.items():
            sc_txt = f"HTTP {err_val['status_code']}: " if err_val.get("status_code") else ""
            warnings.append(f"{err_key}: {sc_txt}{err_val.get('message') or 'fetch failed'}")

        if source_errors:
            logger.warning(
                "Queue loaded %d item(s) with %d source error(s): %s (refresh=%s).",
                len(sliced),
                len(source_errors),
                ", ".join(sorted(source_errors.keys())),
                refresh,
            )
        else:
            logger.info(
                "Queue loaded %d/%d item(s) (counts=%s, refresh=%s).",
                len(sliced),
                len(filtered),
                counts_by_source,
                refresh,
            )

        active_leases: list[dict[str, Any]] = []
        if runtime.storage_error is None:
            try:
                active_leases = runtime.storage.list_active_sync_leases(scope="alert_refresh")
            except Exception:
                active_leases = []

        cache_coverage = {
            k: (
                entry_covered_timeframe(ent)
                if (ent := runtime.alert_cache.peek(k)) is not None
                else ""
            )
            for k in target_cache_keys
        }

        return dict(
            redact_web_payload(
                {
                    "ok": True,
                    "items": sliced,
                    "total": len(filtered),
                    "timeframe": canon_tf,
                    "cache_timeframe": cache_tf,
                    "cache_coverage": cache_coverage,
                    "max_cache_days": MAX_ALERT_CACHE_DAYS,
                    "date_from": clean_from,
                    "date_to": clean_to,
                    "selected_sources": sorted(selected_sources),
                    "counts_by_source": counts_by_source,
                    "source_counts": dict(counts_by_source),
                    "cache_ages": cache_ages,
                    "cache_status": cache_status,
                    "source_errors": source_errors,
                    "sync_leases": active_leases,
                    "live_refresh": runtime.get_live_refresh_status(),
                    "warnings": warnings,
                    "unmapped_s1_sites": unmapped_s1_sites,
                }
            )
        )

    return JSONResponse(await anyio.to_thread.run_sync(_run))


async def local_iocs_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    qp = request.query_params
    ioc = str(qp.get("ioc") or qp.get("q") or "").strip()
    try:
        limit = max(1, min(int(qp.get("limit") or 50), 200))
    except ValueError:
        limit = 50

    def _run() -> dict[str, Any]:
        sightings = (
            runtime.storage.lookup_ioc_sightings(ioc, limit=limit)
            if ioc
            else []
        )
        alerts = (
            runtime.storage.search_alerts_history(ioc, limit=limit)
            if ioc
            else []
        )
        return {
            "ok": True,
            "query": ioc,
            "sightings": redact_web_payload(sightings),
            "alerts_history": redact_web_payload(alerts),
        }

    return JSONResponse(await anyio.to_thread.run_sync(_run))


async def queue_detail_endpoint(request: Request) -> JSONResponse:
    """Return structured alert details and on-demand RF/S1/ES detail + notes."""
    runtime: WebRuntimeState = request.app.state.runtime
    qp = request.query_params
    event_key = str(qp.get("event_key") or "").strip()
    source_kind_param = str(qp.get("source_kind") or "").strip()
    native_id_param = str(qp.get("native_id") or "").strip()
    refresh = str(qp.get("refresh") or "").strip().lower() in ("1", "true", "yes")
    if not event_key and not (source_kind_param and native_id_param):
        return JSONResponse(
            {"ok": False, "error": "Provide 'event_key' (or 'source_kind' and 'native_id')."},
            status_code=400,
        )

    def _run() -> tuple[dict[str, Any], int]:
        det_aid, det_actor_label = _resolve_actor_labels(runtime, request)
        det_author_resolver = runtime.make_note_author_resolver(
            analyst_id=det_aid,
            display_name=det_actor_label,
        )
        matched_cache_key, matched_kind, matched_item, matched_ev, matched_entry = (
            _find_queue_item(
                runtime,
                event_key=event_key,
                source_kind=source_kind_param,
                native_id=native_id_param,
            )
        )

        eff_event_key = (
            matched_ev.event_key
            if matched_ev is not None
            else (event_key or f"{source_kind_param}::{native_id_param}")
        )

        if matched_item is None or matched_kind is None:
            stored_ev = runtime.event_ai_store.get_event(eff_event_key)
            if stored_ev is None:
                return {"ok": False, "error": f"Finding not found in queue cache: {eff_event_key}"}, 404
            matched_kind = stored_ev.source_kind
            matched_cache_key = _cache_source_for_kind(matched_kind)
            matched_item = {
                "id": stored_ev.native_id,
                "title": stored_ev.title,
                "severity": stored_ev.severity,
                "status": stored_ev.status,
                "timestamp": stored_ev.timestamp,
                "summary": stored_ev.summary,
                **dict(stored_ev.metadata or {}),
            }

        eff_native_id = str(
            (matched_ev.native_id if matched_ev is not None else "")
            or matched_item.get("id")
            or matched_item.get("playbook_alert_id")
            or matched_item.get("event_id")
            or native_id_param
        ).strip()

        detail_source = "summary"
        detail_loaded = False
        fetch_error: str | None = None
        image_keys: list[str] = []

        if matched_entry is not None and isinstance(matched_entry.meta, Mapping):
            img_map = matched_entry.meta.get("image_keys")
            image_keys = _extract_image_keys_for_id(img_map, eff_native_id)
            details_map = matched_entry.meta.get("details")
            cached_det = (
                details_map.get(eff_native_id)
                if isinstance(details_map, Mapping) and eff_native_id
                else None
            )
        else:
            cached_det = None

        if matched_kind == "rf_alert":
            if isinstance(cached_det, Mapping) and cached_det and not refresh and not is_alert_v3_detail_stale(matched_item, cached_det):
                matched_item = _merge_rf_v3_detail_into_item(matched_item, cached_det)
                detail_source = "cache"
                detail_loaded = True
            else:
                _det_inst = str(matched_item.get("_instance_id") or "").strip() or None
                rf = (
                    runtime.get_rf_client(instance_id=_det_inst)
                    if (_det_inst and _det_inst != "primary")
                    else runtime.get_rf_client()
                )
                locked = is_settings_locked()
                core_fp = runtime.get_service_credential_fp("recorded_future")
                denial = None if refresh else runtime.api_access.get_denial("alerts_v3", credential_fp=core_fp)
                if (
                    rf is not None
                    and not locked
                    and denial is None
                    and callable(getattr(rf, "get_alert_v3", None))
                    and eff_native_id
                ):
                    try:
                        prev_snap = [dict(matched_item)]
                        resp = rf.get_alert_v3(eff_native_id)
                        det_payload = resp.get("data") if isinstance(resp, Mapping) and isinstance(resp.get("data"), Mapping) else resp
                        if isinstance(det_payload, Mapping) and det_payload:
                            matched_item = _merge_rf_v3_detail_into_item(
                                matched_item, det_payload, prefer_detail=True
                            )
                            det_notes_rf = extract_item_notes(
                                matched_item,
                                source_kind="rf_alert",
                                cached_detail=det_payload,
                                author_resolver=det_author_resolver,
                            )
                            rf_cnt, rf_latest = summarize_notes(det_notes_rf)
                            matched_item["notes"] = det_notes_rf
                            matched_item["notes_count"] = rf_cnt
                            matched_item["latest_note"] = rf_latest
                            cached_det = dict(det_payload)
                            detail_source = "live"
                            detail_loaded = True
                            norm_v3 = normalize_alert_v3(dict(det_payload))
                            updates: dict[str, Any] = {
                                k: norm_v3[k]
                                for k in (
                                    "status", "review_status", "priority", "hits", "hits_count",
                                    "ai_insights", "primary_entity", "rule_name", "org_name",
                                    "portal_url", "status_date",
                                )
                                if norm_v3.get(k) not in ("", None, "-", [], 0)
                            }
                            if "assignee" in norm_v3:
                                updates["assignee"] = norm_v3["assignee"]
                            if "note" in norm_v3:
                                updates["note"] = norm_v3["note"]
                            updates["notes"] = det_notes_rf
                            updates["notes_count"] = rf_cnt
                            updates["latest_note"] = rf_latest
                            updates["_detail_loaded"] = True
                            if isinstance(norm_v3.get("raw"), Mapping):
                                updates["raw"] = dict(norm_v3["raw"])
                            runtime.alert_cache.update_cached_item(
                                CACHE_SOURCE_RF,
                                eff_native_id,
                                item_updates=updates,
                                detail=dict(det_payload),
                                instance_id=_det_inst,
                            )
                            runtime._sync_existing_unique_events_from_items(
                                CACHE_SOURCE_RF, [matched_item], prev_items=prev_snap
                            )
                            _publish_queue_cache_update(
                                runtime, CACHE_SOURCE_RF, poll="detail", updated_id=eff_native_id
                            )
                            runtime.api_access.record_available("alerts_v3", credential_fp=core_fp)
                    except Exception as exc:
                        fetch_error = str(redact_web_payload(str(exc)))
                        runtime.record_service_access_denial(
                            "recorded_future", exc, capability="alerts_v3"
                        )
                        logger.warning(
                            "Queue detail fetch failed for rf_alert %s: %s",
                            eff_native_id,
                            fetch_error,
                        )
                elif isinstance(cached_det, Mapping) and cached_det:
                    matched_item = _merge_rf_v3_detail_into_item(matched_item, cached_det)
                    detail_source = "cache"
                    detail_loaded = True

        elif matched_kind == "rf_playbook":
            if isinstance(cached_det, Mapping) and cached_det and not refresh and not is_playbook_detail_stale(matched_item, cached_det):
                matched_item = _merge_rf_playbook_detail_into_item(matched_item, cached_det)
                detail_source = "cache"
                detail_loaded = True
            else:
                _det_inst = str(matched_item.get("_instance_id") or "").strip() or None
                rf = (
                    runtime.get_rf_client(instance_id=_det_inst)
                    if (_det_inst and _det_inst != "primary")
                    else runtime.get_rf_client()
                )
                locked = is_settings_locked()
                core_fp = runtime.get_service_credential_fp("recorded_future")
                denial = None if refresh else runtime.api_access.get_denial("playbook_alerts", credential_fp=core_fp)
                if (
                    rf is not None
                    and not locked
                    and denial is None
                    and (callable(getattr(rf, "get_playbook_alert", None)) or callable(getattr(rf, "get_playbook_alert_preview", None)))
                    and eff_native_id
                ):
                    try:
                        prev_snap = [dict(matched_item)]
                        cat_hint = str(matched_item.get("category") or "domain_abuse").strip() or "domain_abuse"
                        pb_resp: Any = None
                        if callable(getattr(rf, "get_playbook_alert", None)) and cat_hint != "-":
                            try:
                                pb_resp = rf.get_playbook_alert(cat_hint, eff_native_id)
                            except ValueError:
                                pb_resp = None
                            except RecordedFutureError as exc:
                                if exc.status_code != 404:
                                    raise
                                pb_resp = None
                        if pb_resp is None and callable(getattr(rf, "get_playbook_alert_preview", None)):
                            pb_resp = rf.get_playbook_alert_preview(eff_native_id)
                        det_payload = pb_resp.get("data") if isinstance(pb_resp, Mapping) and isinstance(pb_resp.get("data"), Mapping) else pb_resp
                        if isinstance(det_payload, Mapping) and det_payload:
                            det_dict = dict(det_payload)
                            if not det_dict.get("category") and cat_hint and cat_hint != "-":
                                det_dict["category"] = cat_hint
                            matched_item = _merge_rf_playbook_detail_into_item(
                                matched_item, det_dict, prefer_detail=True
                            )
                            det_notes_pb = extract_item_notes(
                                matched_item,
                                source_kind="rf_playbook",
                                cached_detail=det_dict,
                                author_resolver=det_author_resolver,
                            )
                            pb_cnt, pb_latest = summarize_notes(det_notes_pb)
                            matched_item["notes"] = det_notes_pb
                            matched_item["notes_count"] = pb_cnt
                            matched_item["latest_note"] = pb_latest
                            cached_det = dict(det_dict)
                            detail_source = "live"
                            detail_loaded = True
                            pb_norm = normalize_playbook_alert(det_dict)
                            pb_updates = {
                                k: v
                                for k, v in pb_norm.items()
                                if v not in ("", None, "-", [], 0) or k == "raw"
                            }
                            if "assignee" in pb_norm and isinstance(det_dict.get("panel_status"), Mapping):
                                pb_updates["assignee"] = "" if pb_norm.get("assignee") in ("", None, "-") else pb_norm["assignee"]
                            pb_updates["notes"] = det_notes_pb
                            pb_updates["notes_count"] = pb_cnt
                            pb_updates["latest_note"] = pb_latest
                            pb_updates["_detail_loaded"] = True
                            runtime.alert_cache.update_cached_item(
                                CACHE_SOURCE_RF_PLAYBOOK,
                                eff_native_id,
                                item_updates=pb_updates,
                                detail=det_dict,
                                instance_id=_det_inst,
                            )
                            runtime._sync_existing_unique_events_from_items(
                                CACHE_SOURCE_RF_PLAYBOOK, [matched_item], prev_items=prev_snap
                            )
                            _publish_queue_cache_update(
                                runtime, CACHE_SOURCE_RF_PLAYBOOK, poll="detail", updated_id=eff_native_id
                            )
                            runtime.api_access.record_available("playbook_alerts", credential_fp=core_fp)

                            eff_cat = str(
                                pb_norm.get("category")
                                if pb_norm.get("category") and pb_norm.get("category") != "-"
                                else (cat_hint if cat_hint != "-" else "domain_abuse")
                            )
                            sc_ids = [str(s) for s in (pb_norm.get("screenshot_ids") or []) if s][:4]
                            if sc_ids and callable(getattr(rf, "get_playbook_alert_image", None)):
                                fetched_keys: list[str] = list(image_keys)
                                for sid in sc_ids:
                                    raw_key = f"{eff_cat}__{eff_native_id}__{sid}"
                                    safe_key = _safe_web_image_key(eff_cat, eff_native_id, sid)
                                    has_bytes = runtime.alert_cache.get_image_bytes(raw_key) or runtime.alert_cache.get_image_bytes(safe_key)
                                    if has_bytes and not refresh:
                                        chosen = safe_key if runtime.alert_cache.get_image_bytes(safe_key) else raw_key
                                        if chosen not in fetched_keys:
                                            fetched_keys.append(chosen)
                                        continue
                                    try:
                                        img_bytes = rf.get_playbook_alert_image(eff_cat, eff_native_id, sid)
                                        if isinstance(img_bytes, (bytes, bytearray)) and len(img_bytes) > 8:
                                            runtime.alert_cache.put_image_bytes(safe_key, bytes(img_bytes))
                                            if safe_key not in fetched_keys:
                                                fetched_keys.append(safe_key)
                                    except Exception as img_exc:
                                        logger.debug(
                                            "Playbook image download skipped for %s/%s: %s",
                                            eff_native_id,
                                            sid,
                                            img_exc,
                                        )
                                image_keys = fetched_keys
                                pb_cur = runtime.alert_cache.get(CACHE_SOURCE_RF_PLAYBOOK)
                                if pb_cur is not None and fetched_keys:
                                    new_meta = dict(pb_cur.meta)
                                    cur_img_map = dict(new_meta.get("image_keys") or {}) if isinstance(new_meta.get("image_keys"), Mapping) else {}
                                    cur_img_map[eff_native_id] = fetched_keys
                                    new_meta["image_keys"] = cur_img_map
                                    runtime.alert_cache.put(
                                        CACHE_SOURCE_RF_PLAYBOOK,
                                        [dict(x) for x in pb_cur.items],
                                        timeframe=pb_cur.timeframe,
                                        meta=new_meta,
                                    )
                    except Exception as exc:
                        fetch_error = str(redact_web_payload(str(exc)))
                        runtime.record_service_access_denial(
                            "recorded_future", exc, capability="playbook_alerts"
                        )
                        logger.warning(
                            "Queue detail fetch failed for rf_playbook %s: %s",
                            eff_native_id,
                            fetch_error,
                        )
                elif isinstance(cached_det, Mapping) and cached_det:
                    matched_item = _merge_rf_playbook_detail_into_item(matched_item, cached_det)
                    detail_source = "cache"
                    detail_loaded = True
        elif matched_kind in ("s1_threat", "s1_cloud_alert"):
            det_notes_len = len(cached_det.get("notes") or []) if isinstance(cached_det, Mapping) and isinstance(cached_det.get("notes"), list) else None
            try:
                item_notes_cnt = int(matched_item.get("notes_count") or 0)
            except (TypeError, ValueError):
                item_notes_cnt = 0
            s1_det_stale = bool(
                isinstance(cached_det, Mapping)
                and (
                    cached_det.get("_stale")
                    or (det_notes_len is not None and item_notes_cnt != det_notes_len)
                )
            )
            if isinstance(cached_det, Mapping) and cached_det and not refresh and not s1_det_stale:
                merged_notes = extract_item_notes(
                    matched_item,
                    source_kind=matched_kind,
                    cached_detail=cached_det,
                    author_resolver=det_author_resolver,
                )
                cnt, latest = summarize_notes(merged_notes)
                matched_item["notes"] = merged_notes
                matched_item["notes_count"] = cnt
                matched_item["latest_note"] = latest
                detail_source = "cache"
                detail_loaded = True
            else:
                _det_inst = str(matched_item.get("_instance_id") or "").strip() or None
                s1 = (
                    runtime.get_s1_client(instance_id=_det_inst)
                    if (_det_inst and _det_inst != "primary")
                    else runtime.get_s1_client()
                )
                locked = is_settings_locked()
                list_s1_notes = (
                    getattr(s1, "list_threat_notes", None)
                    if (s1 is not None and matched_kind == "s1_threat")
                    else None
                )
                if s1 is not None and not locked and eff_native_id:
                    prev_snap = [dict(matched_item)]
                    live_touched = False
                    s1_item_updates: dict[str, Any] = {}
                    need_state_s1 = bool(
                        refresh or matched_entry is None or matched_entry.age_seconds() >= 45.0
                    )
                    state_fn = (
                        getattr(s1, "list_cloud_alerts", None)
                        if matched_kind == "s1_cloud_alert"
                        else getattr(s1, "list_threats", None)
                    )
                    can_state_s1 = False
                    if need_state_s1 and callable(state_fn):
                        with contextlib.suppress(TypeError, ValueError):
                            can_state_s1 = "ids" in inspect.signature(state_fn).parameters

                    def _fetch_s1_state() -> Any:
                        return state_fn(ids=[eff_native_id], limit=5)  # type: ignore[misc]

                    def _fetch_s1_notes() -> Any:
                        return list_s1_notes(eff_native_id, limit=100, max_pages=3)  # type: ignore[misc]

                    live_rows_s1: Any = None
                    raw_notes_s1: Any = None
                    s1_state_ok = False
                    s1_notes_ok = False
                    if can_state_s1 and callable(list_s1_notes):
                        with ThreadPoolExecutor(max_workers=2, thread_name_prefix="soclens-s1-det") as det_pool:
                            st_fut = det_pool.submit(_fetch_s1_state)
                            nt_fut = det_pool.submit(_fetch_s1_notes)
                            try:
                                live_rows_s1 = st_fut.result()
                                s1_state_ok = True
                            except Exception as st_exc:
                                logger.debug("S1 live state lookup skipped for %s: %s", eff_native_id, st_exc)
                            try:
                                raw_notes_s1 = nt_fut.result()
                                s1_notes_ok = True
                            except Exception as exc:
                                logger.debug("S1 threat notes lookup skipped for %s: %s", eff_native_id, exc)
                    else:
                        if can_state_s1:
                            try:
                                live_rows_s1 = _fetch_s1_state()
                                s1_state_ok = True
                            except Exception as st_exc:
                                logger.debug("S1 live state lookup skipped for %s: %s", eff_native_id, st_exc)
                        if callable(list_s1_notes):
                            try:
                                raw_notes_s1 = _fetch_s1_notes()
                                s1_notes_ok = True
                            except Exception as exc:
                                logger.debug("S1 threat notes lookup skipped for %s: %s", eff_native_id, exc)

                    if s1_state_ok and isinstance(live_rows_s1, Sequence) and live_rows_s1:
                        raw_row = dict(live_rows_s1[0])
                        norm_fn = getattr(s1, "normalize_alert", None)
                        fresh_s1 = (
                            norm_fn(raw_row, source_kind=matched_kind)
                            if callable(norm_fn)
                            else raw_row
                        )
                        prev_assigned = str(matched_item.get("assignedTo") or "").strip()
                        prev_notes = matched_item.get("notes")
                        matched_item.update(fresh_s1)
                        fr_val = fresh_s1.get("raw")
                        fresh_raw: Mapping[str, Any] = fr_val if isinstance(fr_val, Mapping) else raw_row
                        for sub_k in ("threatInfo", "alertInfo"):
                            fr_sub = fresh_raw.get(sub_k)
                            if isinstance(fr_sub, Mapping):
                                matched_item[sub_k] = dict(fr_sub)
                            elif isinstance(matched_item.get(sub_k), Mapping):
                                sub_copy = dict(matched_item[sub_k])
                                for fk in ("incidentStatus", "analystVerdict", "mitigationStatus", "updatedAt", "noteExists"):
                                    if fk in fresh_s1 and fresh_s1.get(fk) not in (None, ""):
                                        sub_copy[fk] = fresh_s1[fk]
                                matched_item[sub_k] = sub_copy
                        if _det_inst:
                            matched_item["_instance_id"] = _det_inst
                        if not str(fresh_s1.get("assignedTo") or "").strip() and prev_assigned:
                            matched_item["assignedTo"] = prev_assigned
                        if not fresh_s1.get("notes") and isinstance(prev_notes, list):
                            matched_item["notes"] = prev_notes
                        s1_item_updates.update(matched_item)
                        live_touched = True

                    new_det_s1: dict[str, Any] | None = None
                    if s1_notes_ok:
                        merged_notes = merge_normalized_notes(
                            raw_notes_s1 or [],
                            [],
                            default_source="sentinelone",
                            author_resolver=det_author_resolver,
                        )
                        cnt, latest = summarize_notes(merged_notes)
                        matched_item["notes"] = merged_notes
                        matched_item["notes_count"] = cnt
                        matched_item["latest_note"] = latest
                        matched_item["noteExists"] = bool(cnt > 0)
                        s1_item_updates["notes"] = merged_notes
                        s1_item_updates["notes_count"] = cnt
                        s1_item_updates["latest_note"] = latest
                        s1_item_updates["noteExists"] = bool(cnt > 0)
                        new_det_s1 = {"notes": merged_notes, "data": list(raw_notes_s1 or [])}
                        cached_det = new_det_s1
                        live_touched = True
                    if live_touched:
                        detail_source = "live"
                        detail_loaded = True
                        runtime.alert_cache.update_cached_item(
                            CACHE_SOURCE_S1,
                            eff_native_id,
                            item_updates=s1_item_updates or None,
                            detail=new_det_s1,
                            instance_id=_det_inst,
                        )
                        runtime._sync_existing_unique_events_from_items(
                            CACHE_SOURCE_S1, [matched_item], prev_items=prev_snap
                        )
                        _publish_queue_cache_update(
                            runtime, CACHE_SOURCE_S1, poll="detail", updated_id=eff_native_id
                        )
                    else:
                        detail_source = "cache"
                        detail_loaded = True
                else:
                    detail_source = "cache"
                    detail_loaded = True
        elif matched_kind == "splunk_es":
            det_notes_len = len(cached_det.get("notes") or []) if isinstance(cached_det, Mapping) and isinstance(cached_det.get("notes"), list) else None
            try:
                item_notes_cnt = int(matched_item.get("notes_count") or 0)
            except (TypeError, ValueError):
                item_notes_cnt = 0
            es_det_stale = bool(
                isinstance(cached_det, Mapping)
                and (
                    cached_det.get("_stale")
                    or (det_notes_len is not None and item_notes_cnt != det_notes_len)
                )
            )
            if isinstance(cached_det, Mapping) and cached_det and not refresh and not es_det_stale:
                merged_notes = extract_item_notes(
                    matched_item,
                    source_kind="splunk_es",
                    cached_detail=cached_det,
                    author_resolver=det_author_resolver,
                )
                cnt, latest = summarize_notes(merged_notes)
                matched_item["notes"] = merged_notes
                matched_item["notes_count"] = cnt
                matched_item["latest_note"] = latest
                detail_source = "cache"
                detail_loaded = True
            else:
                _det_inst = str(matched_item.get("_instance_id") or "").strip() or None
                es = (
                    runtime.get_splunk_es_client(instance_id=_det_inst)
                    if (_det_inst and _det_inst != "primary")
                    else runtime.get_splunk_es_client()
                )
                locked = is_settings_locked()
                list_es_notes = (
                    getattr(es, "list_notes_hybrid", None) or getattr(es, "list_notes", None)
                    if es is not None
                    else None
                )
                if es is not None and not locked and eff_native_id:
                    prev_snap = [dict(matched_item)]
                    live_touched = False
                    es_item_updates: dict[str, Any] = {}
                    need_state_es = bool(
                        refresh or matched_entry is None or matched_entry.age_seconds() >= 45.0
                    )
                    is_inv = (
                        str(matched_item.get("record_type") or "").strip().lower() == "investigation"
                        or bool(matched_item.get("is_investigation"))
                    )
                    state_fn = (
                        getattr(es, "list_investigations", None)
                        if is_inv
                        else getattr(es, "list_findings", None)
                    )
                    id_param = "ids" if is_inv else "finding_ids"
                    kw_es: dict[str, Any] = {}
                    can_state_es = False
                    if need_state_es and callable(state_fn):
                        with contextlib.suppress(TypeError, ValueError):
                            sig = inspect.signature(state_fn)
                            if id_param in sig.parameters:
                                can_state_es = True
                                kw_es = {id_param: [eff_native_id], "limit": 5}
                                if not is_inv and "earliest" in sig.parameters:
                                    kw_es["earliest"] = compute_es_earliest_for_items([matched_item])
                                if not is_inv and "latest" in sig.parameters:
                                    kw_es["latest"] = "now"

                    es_ft = extract_es_finding_time(matched_item)
                    notes_accepts_ft = False
                    if callable(list_es_notes):
                        with contextlib.suppress(TypeError, ValueError):
                            notes_sig = inspect.signature(list_es_notes)
                            notes_accepts_ft = (
                                "finding_time" in notes_sig.parameters
                                or any(
                                    p.kind == inspect.Parameter.VAR_KEYWORD
                                    for p in notes_sig.parameters.values()
                                )
                            )

                    def _fetch_es_state() -> Any:
                        return state_fn(**kw_es)  # type: ignore[misc]

                    def _fetch_es_notes_one() -> Any:
                        if notes_accepts_ft and es_ft:
                            return list_es_notes(eff_native_id, finding_time=es_ft)  # type: ignore[misc]
                        return list_es_notes(eff_native_id)  # type: ignore[misc]

                    live_es: Any = None
                    res_notes_es: Any = None
                    es_state_ok = False
                    es_notes_ok = False
                    if can_state_es and callable(list_es_notes):
                        with ThreadPoolExecutor(max_workers=2, thread_name_prefix="soclens-es-det") as det_pool:
                            st_fut = det_pool.submit(_fetch_es_state)
                            nt_fut = det_pool.submit(_fetch_es_notes_one)
                            try:
                                live_es = st_fut.result()
                                es_state_ok = True
                            except Exception as es_st_exc:
                                logger.debug("ES live state lookup skipped for %s: %s", eff_native_id, es_st_exc)
                            try:
                                res_notes_es = nt_fut.result()
                                es_notes_ok = True
                            except Exception as exc:
                                logger.debug("ES notes lookup skipped for %s: %s", eff_native_id, exc)
                    else:
                        if can_state_es:
                            try:
                                live_es = _fetch_es_state()
                                es_state_ok = True
                            except Exception as es_st_exc:
                                logger.debug("ES live state lookup skipped for %s: %s", eff_native_id, es_st_exc)
                        if callable(list_es_notes):
                            try:
                                res_notes_es = _fetch_es_notes_one()
                                es_notes_ok = True
                            except Exception as exc:
                                logger.debug("ES notes lookup skipped for %s: %s", eff_native_id, exc)

                    if es_state_ok:
                        live_es_rows = extract_es_finding_rows(live_es)
                        if live_es_rows:
                            fresh_es = dict(live_es_rows[0])
                            prev_notes = matched_item.get("notes")
                            matched_item.update(fresh_es)
                            if _det_inst:
                                matched_item["_instance_id"] = _det_inst
                            if not fresh_es.get("notes") and isinstance(prev_notes, list):
                                matched_item["notes"] = prev_notes
                            es_item_updates.update(matched_item)
                            live_touched = True

                    new_det_es: dict[str, Any] | None = None
                    if es_notes_ok:
                        raw_notes = res_notes_es.get("items") if isinstance(res_notes_es, Mapping) else []
                        prior_es_notes = (
                            cached_det.get("notes")
                            if isinstance(cached_det, Mapping) and isinstance(cached_det.get("notes"), list)
                            else matched_item.get("notes")
                        )
                        merged_notes = merge_normalized_notes(
                            raw_notes or [],
                            prior_es_notes if isinstance(prior_es_notes, list) else [],
                            default_source="splunk_es",
                            author_resolver=det_author_resolver,
                        )
                        cnt, latest = summarize_notes(merged_notes)
                        matched_item["notes"] = merged_notes
                        matched_item["notes_count"] = cnt
                        matched_item["latest_note"] = latest
                        matched_item["has_notes"] = bool(cnt > 0)
                        matched_item["note_count"] = cnt
                        es_item_updates["notes"] = merged_notes
                        es_item_updates["notes_count"] = cnt
                        es_item_updates["latest_note"] = latest
                        es_item_updates["has_notes"] = bool(cnt > 0)
                        es_item_updates["note_count"] = cnt
                        new_det_es = {"notes": merged_notes, "items": list(raw_notes or [])}
                        cached_det = new_det_es
                        live_touched = True
                    if live_touched:
                        detail_source = "live"
                        detail_loaded = True
                        runtime.alert_cache.update_cached_item(
                            CACHE_SOURCE_ES,
                            eff_native_id,
                            item_updates=es_item_updates or None,
                            detail=new_det_es,
                            instance_id=_det_inst,
                        )
                        runtime._sync_existing_unique_events_from_items(
                            CACHE_SOURCE_ES, [matched_item], prev_items=prev_snap
                        )
                        _publish_queue_cache_update(
                            runtime, CACHE_SOURCE_ES, poll="detail", updated_id=eff_native_id
                        )
                    else:
                        detail_source = "cache"
                        detail_loaded = True
                else:
                    detail_source = "cache"
                    detail_loaded = True
        else:
            detail_source = "cache"
            detail_loaded = True

        def _has_img(key: str) -> bool:
            return bool(
                runtime.alert_cache.get_image_bytes(key)
                or runtime.alert_cache.get_prepared_image(key)
            )

        if matched_kind in ("s1_threat", "s1_cloud_alert"):
            try:
                resolved_list = runtime.s1_site_resolver.resolve_items(
                    [matched_item],
                    allow_live_api=False,
                    persist=False,
                )
                if resolved_list:
                    matched_item = resolved_list[0]
            except Exception as exc:
                logger.debug("S1 detail site enrichment skipped: %s", exc)

        sections, screenshots = _build_queue_detail_sections(
            matched_kind,
            matched_item,
            image_keys=image_keys,
            cached_check_fn=_has_img,
            author_resolver=det_author_resolver,
        )

        panels = runtime.event_ai_store.get_panels(eff_event_key)
        panel_dicts = [p.to_dict() for p in panels]
        chats: list[dict[str, Any]] = []
        try:
            if getattr(runtime, "storage_error", None) is None and callable(
                getattr(runtime.storage, "list_queue_item_chats", None)
            ):
                chats = runtime.storage.list_queue_item_chats(eff_event_key)
        except Exception:
            chats = []
        if not chats and panel_dicts:
            seen_cids: dict[str, dict[str, Any]] = {}
            for p_d in panel_dicts:
                raw_cid = str(p_d.get("chat_id") or "").strip()
                norm_cid = raw_cid or "default"
                entry_chat = seen_cids.get(norm_cid)
                if entry_chat is None:
                    title_str = str(p_d.get("chat_title") or "").strip() or (
                        "Main Triage Chat" if norm_cid == "default" else f"Chat {norm_cid[:8]}"
                    )
                    entry_chat = {
                        "chat_id": norm_cid,
                        "event_key": eff_event_key,
                        "title": title_str,
                        "created_by": str(p_d.get("analyst_id") or ""),
                        "created_at": "",
                        "updated_at": str(p_d.get("timestamp") or ""),
                        "panel_count": 0,
                    }
                    seen_cids[norm_cid] = entry_chat
                entry_chat["panel_count"] = int(entry_chat["panel_count"]) + 1
                if str(p_d.get("timestamp") or "") > str(entry_chat["updated_at"] or ""):
                    entry_chat["updated_at"] = str(p_d.get("timestamp") or "")
            chats = list(seen_cids.values())
        short_note = ""
        ai_verdict = "untriaged"
        if panels and panels[-1].answer_markdown:
            short_note = normalize_concise_ticket_note(panels[-1].answer_markdown)
            inferred = infer_ai_verdict(panels[-1].answer_markdown)
            if inferred != "untriaged":
                ai_verdict = inferred

        det_notes = extract_item_notes(
            matched_item,
            source_kind=matched_kind,
            cached_detail=cached_det if isinstance(cached_det, Mapping) else None,
            author_resolver=det_author_resolver,
        )
        det_notes_count, det_latest_note = summarize_notes(det_notes)
        det_assignee = str(
            matched_item.get("owner")
            or matched_item.get("assignedTo")
            or matched_item.get("assignee")
            or ""
        ).strip()
        if det_assignee.casefold() in {"unassigned", "-", "—", "none"}:
            det_assignee = ""
        det_assignee_display = (
            str(det_author_resolver(det_assignee) or det_assignee).strip()
            if det_assignee
            else ""
        )

        det_state = build_cached_item_current_state(
            matched_item,
            source=matched_cache_key or "",
            detail=cached_det if isinstance(cached_det, Mapping) else None,
        )

        resp_payload = redact_web_payload(
            {
                "ok": True,
                "event_key": eff_event_key,
                "source_kind": matched_kind,
                "cache_source": matched_cache_key,
                "native_id": eff_native_id,
                "detail_source": detail_source,
                "detail_loaded": detail_loaded,
                "fetch_error": fetch_error,
                "status": det_state.get("status", ""),
                "status_label": det_state.get("status_label", ""),
                "is_closed": bool(det_state.get("is_closed")),
                "lifecycle_state": det_state.get("lifecycle_state", "open"),
                "platform_verdict": det_state.get("verdict", ""),
                "priority": det_state.get("priority", ""),
                "updated_at": det_state.get("updated_at", ""),
                "sections": sections,
                "screenshots": screenshots,
                "image_keys": image_keys,
                "panels": panel_dicts,
                "chats": chats,
                "short_note": short_note,
                "ai_verdict": ai_verdict,
                "assignee": det_assignee,
                "assignee_display": det_assignee_display,
                "notes": det_notes,
                "notes_count": det_notes_count,
                "latest_note": det_latest_note,
                "raw": matched_item,
            }
        )
        return dict(resp_payload), 200

    payload, status = await anyio.to_thread.run_sync(_run)
    return JSONResponse(payload, status_code=status)

