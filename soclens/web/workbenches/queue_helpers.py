"""Normalization, detail section builders, and target resolution for Unified Queue."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any
from urllib.parse import quote

from soclens.connectors.recorded_future.formatters import (
    _build_whois_rows,
    _collect_playbook_dns_rows,
    _format_playbook_log_entry,
    extract_playbook_screenshots,
    normalize_alert_v3,
    normalize_playbook_alert,
    strip_rf_prefix,
)
from soclens.connectors.recorded_future.formatters import (
    format_timestamp as rf_format_timestamp,
)
from soclens.connectors.sentinelone.formatters import (
    format_s1_value,
    pretty_s1_label,
    summarize_mitigation_status,
)
from soclens.connectors.sentinelone.site_mapper import extract_s1_record_identifiers
from soclens.connectors.splunk_es import (
    extract_finding_tenant,
)
from soclens.events import (
    CACHE_SOURCE_ES,
    CACHE_SOURCE_RF,
    CACHE_SOURCE_RF_PLAYBOOK,
    CACHE_SOURCE_S1,
    EventSourceKind,
    entry_covered_timeframe,
    entry_covers_timeframe,
    is_uncacheable_beyond_30d,
)
from soclens.events.note_utils import extract_item_notes, summarize_notes
from soclens.web.state import WebRuntimeState
from soclens.web.workbenches.common import (
    _as_map,
    _cache_source_for_kind,
    _find_queue_item,
    _iso_epoch,
    _kv_section,
    _plain_detail_str,
    _safe_web_image_key,
)


def _merge_rf_v3_detail_into_item(
    base_item: Mapping[str, Any],
    detail_obj: Mapping[str, Any] | None,
    *,
    prefer_detail: bool = False,
) -> dict[str, Any]:
    merged = dict(base_item)
    if not isinstance(detail_obj, Mapping) or not detail_obj:
        return merged
    norm_det = dict(normalize_alert_v3(dict(detail_obj)))
    base_ts = _iso_epoch(merged.get("status_date") or merged.get("triggered"))
    det_ts = _iso_epoch(norm_det.get("status_date") or norm_det.get("triggered"))
    detail_wins_state = bool(prefer_detail or det_ts > base_ts)
    has_review = isinstance(detail_obj.get("review"), Mapping)

    for field in ("assignee", "status", "review_status", "priority", "note", "status_date"):
        val = norm_det.get(field)
        cur_val = merged.get(field)
        if detail_wins_state:
            if field in ("assignee", "note") and has_review:
                merged[field] = val if val not in (None, "-") else ""
            elif val not in ("", None, "-", [], 0) or not cur_val:
                merged[field] = val
        elif cur_val in ("", None, "-", [], 0) and val not in ("", None, "-", [], 0):
            merged[field] = val

    for field in (
        "hits",
        "hits_count",
        "ai_insights",
        "primary_entity",
        "rule_name",
        "org_name",
        "portal_url",
        "title",
        "type",
        "triggered",
    ):
        val = norm_det.get(field)
        if val not in ("", None, "-", [], 0) or not merged.get(field):
            merged[field] = val

    base_raw = _as_map(merged.get("raw"))
    det_raw = _as_map(norm_det.get("raw")) or dict(detail_obj)
    if detail_wins_state:
        base_raw.update(det_raw)
    else:
        saved_rev = base_raw.get("review")
        saved_log = base_raw.get("log")
        base_raw.update(det_raw)
        if isinstance(saved_rev, Mapping) and base_ts > det_ts:
            base_raw["review"] = dict(saved_rev)
        if isinstance(saved_log, Mapping) and base_ts > det_ts:
            base_raw["log"] = dict(saved_log)
    merged["raw"] = base_raw

    det_notes_arg = detail_obj if detail_wins_state or not isinstance(merged.get("notes"), list) else None
    notes_probe = dict(merged)
    if detail_wins_state and has_review:
        notes_probe.pop("notes", None)
    merged_notes = extract_item_notes(notes_probe, source_kind="rf_alert", cached_detail=det_notes_arg)
    cnt, latest = summarize_notes(merged_notes)
    if merged_notes or (detail_wins_state and has_review):
        merged["notes"] = merged_notes
        merged["notes_count"] = cnt
        merged["latest_note"] = latest
    merged["_detail_loaded"] = True
    return merged


def _merge_rf_playbook_detail_into_item(
    base_item: Mapping[str, Any],
    detail_obj: Mapping[str, Any] | None,
    *,
    prefer_detail: bool = False,
) -> dict[str, Any]:
    merged = dict(base_item)
    if not isinstance(detail_obj, Mapping) or not detail_obj:
        return merged
    norm_det = dict(normalize_playbook_alert(dict(detail_obj)))
    if norm_det.get("category") == "-" and merged.get("category") not in ("", None, "-"):
        norm_det["category"] = merged["category"]
    if not detail_obj.get("title") and merged.get("title"):
        norm_det["title"] = merged["title"]

    base_ts = _iso_epoch(merged.get("updated") or merged.get("created"))
    det_ts = _iso_epoch(norm_det.get("updated") or norm_det.get("created"))
    detail_wins_state = bool(prefer_detail or det_ts > base_ts)
    has_panel_status = isinstance(detail_obj.get("panel_status"), Mapping)

    for state_k in ("status", "priority", "updated", "assignee"):
        det_v = norm_det.get(state_k)
        base_v = merged.get(state_k)
        if detail_wins_state:
            if det_v in ("", None, "-") and not (state_k == "assignee" and has_panel_status):
                if base_v not in ("", None, "-"):
                    norm_det[state_k] = base_v
        elif base_v not in ("", None, "-"):
            norm_det[state_k] = base_v
    if norm_det.get("created") in ("", None, "-") and merged.get("created") not in ("", None, "-"):
        norm_det["created"] = merged["created"]

    base_raw = _as_map(merged.get("raw"))
    det_raw = _as_map(norm_det.get("raw")) or dict(detail_obj)
    if detail_wins_state:
        base_raw.update(det_raw)
    else:
        saved_pstat = base_raw.get("panel_status")
        base_raw.update(det_raw)
        if isinstance(saved_pstat, Mapping) and base_ts > det_ts:
            base_raw["panel_status"] = dict(saved_pstat)
    merged.update(norm_det)
    merged["raw"] = base_raw

    det_notes_arg = (
        detail_obj
        if detail_wins_state or "panel_log_v2" in detail_obj or not isinstance(merged.get("notes"), list)
        else None
    )
    has_auth_logs = isinstance(detail_obj.get("panel_log_v2"), list) or isinstance(detail_obj.get("panel_log"), list)
    notes_probe = dict(merged)
    if detail_wins_state and has_auth_logs:
        notes_probe.pop("notes", None)
    merged_notes = extract_item_notes(notes_probe, source_kind="rf_playbook", cached_detail=det_notes_arg)
    cnt, latest = summarize_notes(merged_notes)
    if merged_notes or (detail_wins_state and has_auth_logs):
        merged["notes"] = merged_notes
        merged["notes_count"] = cnt
        merged["latest_note"] = latest
    merged["_detail_loaded"] = True
    return merged


def _build_queue_summary_fields(
    source_kind: EventSourceKind,
    raw_item: Mapping[str, Any],
    ev_meta: Mapping[str, Any],
    *,
    author_resolver: Any = None,
    precomputed_notes: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    summary: dict[str, Any] = {}
    if source_kind == "rf_alert":
        raw_inner = _as_map(raw_item.get("raw")) or dict(raw_item)
        raw_hits = raw_item.get("hits")
        hits: list[Any] = list(raw_hits) if isinstance(raw_hits, list) else []
        summary = {
            "rule": _plain_detail_str(raw_item.get("rule_name") or ev_meta.get("rule")),
            "type": _plain_detail_str(raw_item.get("type")),
            "assignee": _plain_detail_str(raw_item.get("assignee")) or "Unassigned",
            "hits_count": int(raw_item.get("hits_count") or len(hits) or 0),
            "portal_url": _plain_detail_str(raw_item.get("portal_url")),
            "triggered": _plain_detail_str(raw_item.get("triggered")),
            "ai_insights": _plain_detail_str(raw_item.get("ai_insights"), max_len=240),
            "detail_loaded": bool(raw_item.get("_detail_loaded") or hits or raw_inner.get("enriched_entities")),
        }
    elif source_kind == "rf_playbook":
        raw_inner = _as_map(raw_item.get("raw")) or dict(raw_item)
        ev_sum = _as_map(raw_inner.get("panel_evidence_summary"))
        pstatus = _as_map(raw_inner.get("panel_status"))
        triage = _as_map(raw_inner.get("panel_triage"))
        assess = _as_map(triage.get("assessment"))
        raw_targets = raw_item.get("targets")
        targets: list[Any] = list(raw_targets) if isinstance(raw_targets, list) else []
        summary = {
            "category": _plain_detail_str(raw_item.get("category") or pstatus.get("category")),
            "rule": _plain_detail_str(raw_item.get("rule_name") or raw_item.get("title")),
            "assignee": _plain_detail_str(raw_item.get("assignee")) or "Unassigned",
            "risk_score": raw_item.get("risk_score") if raw_item.get("risk_score") is not None else pstatus.get("risk_score"),
            "targets": [strip_rf_prefix(t) for t in targets[:4] if t],
            "matched_url": _plain_detail_str(ev_sum.get("url")),
            "assessment": _plain_detail_str(assess.get("name")),
            "detail_loaded": bool(
                raw_item.get("_detail_loaded")
                or ev_sum
                or raw_inner.get("panel_evidence_dns")
                or raw_inner.get("panel_evidence_whois")
            ),
        }
    elif source_kind in ("s1_threat", "s1_cloud_alert"):
        tinfo = _as_map(raw_item.get("threatInfo"))
        rinfo = _as_map(raw_item.get("ruleInfo"))
        sproc = _as_map(raw_item.get("sourceProcessInfo"))
        rt = _as_map(raw_item.get("agentRealtimeInfo"))
        det = _as_map(raw_item.get("agentDetectionInfo"))
        mit = summarize_mitigation_status(raw_item, tinfo)
        verdict = raw_item.get("analystVerdict") or tinfo.get("analystVerdict")
        ident = extract_s1_record_identifiers(raw_item)
        site_code_val = _plain_detail_str(raw_item.get("siteCode") or ev_meta.get("site_code"))
        summary = {
            "classification": _plain_detail_str(tinfo.get("classification") or rinfo.get("description")),
            "mitigation_status": _plain_detail_str(mit),
            "analyst_verdict": _plain_detail_str(verdict),
            "file_path": _plain_detail_str(tinfo.get("filePath") or sproc.get("filePath"), max_len=240),
            "sha256": _plain_detail_str(raw_item.get("sha256") or tinfo.get("sha256") or sproc.get("fileHashSha256")),
            "sha1": _plain_detail_str(raw_item.get("sha1") or tinfo.get("sha1") or sproc.get("fileHashSha1")),
            "os_name": _plain_detail_str(rt.get("agentOsName") or det.get("agentOsName")),
            "command_line": _plain_detail_str(tinfo.get("commandLine") or sproc.get("commandline"), max_len=200),
            "site_id": ident.site_id,
            "site_name": ident.site_name,
            "site_code": site_code_val,
            "tenant_id": ident.tenant_id,
            "assigned_to": _plain_detail_str(raw_item.get("assignedTo") or raw_item.get("assignee") or tinfo.get("assignedTo")),
            "detail_loaded": True,
        }
        mapping_meta = raw_item.get("_site_mapping") or ev_meta.get("site_mapping")
        if isinstance(mapping_meta, Mapping):
            summary["site_mapping"] = dict(mapping_meta)
    else:
        raw_inner = _as_map(raw_item.get("raw"))
        summary = {
            "urgency": _plain_detail_str(raw_item.get("urgency") or raw_inner.get("urgency")),
            "disposition": _plain_detail_str(raw_item.get("disposition") or raw_inner.get("disposition")),
            "owner": _plain_detail_str(raw_item.get("owner") or raw_inner.get("owner")),
            "risk_score": raw_item.get("risk_score") if raw_item.get("risk_score") is not None else raw_inner.get("risk_score"),
            "security_domain": _plain_detail_str(raw_item.get("security_domain") or raw_inner.get("security_domain")),
            "rule_description": _plain_detail_str(raw_item.get("rule_description") or raw_inner.get("rule_description"), max_len=240),
            "detail_loaded": True,
        }
    extracted_notes = (
        precomputed_notes
        if precomputed_notes is not None
        else extract_item_notes(
            raw_item,
            source_kind=source_kind,
            author_resolver=author_resolver,
        )
    )
    notes_cnt, latest_note = summarize_notes(extracted_notes, max_len=200)
    if notes_cnt > 0:
        summary["notes_count"] = notes_cnt
        summary["latest_note"] = latest_note
    if author_resolver is not None:
        for ok in ("owner", "assignee", "assigned_to"):
            val = str(summary.get(ok) or "").strip()
            if val and val.casefold() not in {"unassigned", "-", "—", "none"}:
                resolved = str(author_resolver(val) or "").strip()
                if resolved:
                    summary[ok] = resolved
    return {k: v for k, v in summary.items() if v not in ("", None, [], {})}


def _append_notes_section(
    sections: list[dict[str, Any]],
    notes: list[dict[str, Any]],
    *,
    section_id: str,
    title: str = "Analyst Notes & Comments",
) -> None:
    if not notes:
        return
    rows = [
        [
            _plain_detail_str(n.get("created_at") or "-") or "-",
            _plain_detail_str(n.get("author") or "-") or "-",
            _plain_detail_str(
                (f"[{n['title']}] {n.get('text')}" if n.get("title") else n.get("text")) or "-",
                max_len=500,
            )
            or "-",
        ]
        for n in notes[:30]
    ]
    sections.append(
        {
            "id": section_id,
            "title": f"{title} ({len(notes)})",
            "kind": "table",
            "columns": ["Timestamp", "Author", "Note / Comment"],
            "rows": rows,
            "notes": notes,
        }
    )


def _build_queue_detail_sections(
    source_kind: EventSourceKind,
    item: Mapping[str, Any],
    *,
    image_keys: list[str] | None = None,
    cached_check_fn: Any = None,
    author_resolver: Any = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Build structured detail sections and screenshot descriptors."""
    sections: list[dict[str, Any]] = []
    screenshots_out: list[dict[str, Any]] = []

    def _map_actor(raw_val: Any) -> str:
        text = str(raw_val or "").strip()
        if not text or author_resolver is None:
            return text
        return str(author_resolver(text) or text).strip() or text

    if source_kind == "rf_alert":
        raw_inner = _as_map(item.get("raw"))
        norm = normalize_alert_v3(dict(raw_inner) if raw_inner else dict(item))
        for k in ("id", "title", "status", "priority", "assignee", "note", "rule_name", "type", "triggered", "status_date", "portal_url", "org_name", "primary_entity", "ai_insights"):
            if not norm.get(k) and item.get(k) not in ("", None, "-"):
                norm[k] = item.get(k)
        if not norm.get("hits") and isinstance(item.get("hits"), list):
            norm["hits"] = list(item.get("hits") or [])
        raw_norm_raw = norm.get("raw")
        raw: Mapping[Any, Any] = raw_norm_raw if isinstance(raw_norm_raw, Mapping) else (raw_inner or item)
        log_obj = _as_map(raw.get("log"))
        status_by = _map_actor(log_obj.get("status_change_by"))
        status_upd = " ".join(
            p
            for p in (
                rf_format_timestamp(norm.get("status_date")),
                f"by {status_by}" if status_by else "",
            )
            if p and p != "-"
        )
        ov = _kv_section(
            "rf_v3_overview",
            "Recorded Future Alert v3 Overview",
            [
                ("Alert ID", norm.get("id")),
                ("Title", norm.get("title")),
                ("Status", norm.get("status")),
                ("Priority", norm.get("priority")),
                ("Rule", norm.get("rule_name")),
                ("Type", norm.get("type")),
                ("Assignee", _map_actor(norm.get("assignee")) or "Unassigned"),
                ("Organization", norm.get("org_name")),
                ("Triggered", rf_format_timestamp(norm.get("triggered"))),
                ("Status Updated", status_upd),
                ("Primary Entity", strip_rf_prefix(norm.get("primary_entity") or "")),
                ("Portal URL", norm.get("portal_url")),
                ("Review Note", norm.get("note")),
            ],
        )
        if ov:
            sections.append(ov)
        if norm.get("ai_insights"):
            sections.append(
                {
                    "id": "rf_v3_ai_insights",
                    "title": "Recorded Future AI Insights",
                    "kind": "text",
                    "text": str(norm["ai_insights"]),
                }
            )
        rf3_notes = extract_item_notes(
            item, source_kind="rf_alert", author_resolver=author_resolver
        )
        _append_notes_section(sections, rf3_notes, section_id="rf_v3_notes", title="Recorded Future Notes")
        hits = norm.get("hits") if isinstance(norm.get("hits"), list) else []
        if hits:
            hit_rows: list[list[str]] = []
            for h in hits[:25]:
                if not isinstance(h, Mapping):
                    continue
                doc = _as_map(h.get("document"))
                src = _as_map(doc.get("source"))
                doc_label = str(doc.get("title") or src.get("name") or doc.get("url") or h.get("id") or "-")
                if doc.get("url") and doc.get("title"):
                    doc_label = f"{doc['title']} ({doc['url']})"
                ents: list[str] = []
                for e in h.get("entities") or []:
                    if isinstance(e, Mapping):
                        lbl = strip_rf_prefix(e.get("name") or e.get("id"))
                        if lbl and lbl not in ents:
                            ents.append(lbl)
                hit_rows.append(
                    [
                        _plain_detail_str(doc_label, max_len=140) or "-",
                        ", ".join(ents[:6]) or "-",
                        _plain_detail_str(h.get("fragment"), max_len=280) or "-",
                    ]
                )
            if hit_rows:
                sections.append(
                    {
                        "id": "rf_v3_hits",
                        "title": f"Triggering Hits ({len(hits)})",
                        "kind": "table",
                        "columns": ["Source / Document", "Entities", "Fragment"],
                        "rows": hit_rows,
                    }
                )
        else:
            raw_trig_by = raw.get("triggered_by")
            trig_by = raw_trig_by if isinstance(raw_trig_by, list) else []
            if trig_by:
                refs = [
                    str(t.get("reference_id") or "")
                    for t in trig_by[:12]
                    if isinstance(t, Mapping) and t.get("reference_id")
                ]
                if refs:
                    sections.append(
                        {
                            "id": "rf_v3_refs",
                            "title": "Triggered References",
                            "kind": "text",
                            "text": "References: " + ", ".join(refs),
                        }
                    )
        raw_enriched = raw.get("enriched_entities")
        enriched = raw_enriched if isinstance(raw_enriched, list) else []
        if enriched:
            enr_rows: list[list[str]] = []
            for ent_item in enriched[:15]:
                if not isinstance(ent_item, Mapping):
                    continue
                ent = _as_map(ent_item.get("entity"))
                ent_name = strip_rf_prefix(ent.get("name") or ent.get("id") or "")
                ent_type = str(ent.get("type") or "-")
                ev_list = [e for e in (ent_item.get("evidence") or []) if isinstance(e, Mapping)]
                ent_refs = [r for r in (ent_item.get("references") or []) if isinstance(r, Mapping)]
                parts: list[str] = []
                if ev_list:
                    parts.append(", ".join(str(e.get("rule") or _plain_detail_str(e)) for e in ev_list[:3]))
                if ent_refs:
                    ref_ents: list[str] = []
                    for r in ent_refs[:3]:
                        for re_it in (r.get("entities") or [])[:4]:
                            if isinstance(re_it, Mapping):
                                rn = strip_rf_prefix(re_it.get("name") or re_it.get("id"))
                                if rn and rn not in ref_ents:
                                    ref_ents.append(rn)
                    if ref_ents:
                        parts.append("Related: " + ", ".join(ref_ents[:6]))
                enr_rows.append([ent_name or "Document Entities", ent_type, " | ".join(parts) or "-"])
            if enr_rows:
                sections.append(
                    {
                        "id": "rf_v3_enriched",
                        "title": f"Enriched Entities ({len(enriched)})",
                        "kind": "table",
                        "columns": ["Entity", "Type", "Evidence / References"],
                        "rows": enr_rows,
                    }
                )
        return sections, screenshots_out

    if source_kind == "rf_playbook":
        raw_inner = _as_map(item.get("raw"))
        norm = normalize_playbook_alert(dict(raw_inner) if raw_inner else dict(item))
        for k in ("id", "category", "status", "priority", "title", "rule_name", "assignee", "created", "updated", "risk_score", "entity_name", "targets", "attackers", "actions_taken", "logo_hashes", "logotypes", "screenshot_ids", "screenshots_meta"):
            if (not norm.get(k) or norm.get(k) == "-") and item.get(k) not in ("", None, "-", []):
                norm[k] = item.get(k)
        raw_pb_norm = norm.get("raw")
        raw = raw_pb_norm if isinstance(raw_pb_norm, Mapping) else (raw_inner or item)
        pstatus = _as_map(raw.get("panel_status"))
        ev = _as_map(raw.get("panel_evidence_summary"))
        dns = _as_map(raw.get("panel_evidence_dns"))
        whois = _as_map(raw.get("panel_evidence_whois"))
        triage = _as_map(raw.get("panel_triage"))
        cached_content = _as_map(raw.get("panel_cached_content"))

        ctx_tags = [str(c) for c in (pstatus.get("context_list") or raw.get("context_list") or []) if c]
        ov = _kv_section(
            "rf_pb_overview",
            f"Playbook Alert [{norm.get('category') or '-'}]",
            [
                ("Playbook ID", norm.get("id")),
                ("Category", norm.get("category")),
                ("Status", norm.get("status")),
                ("Priority", norm.get("priority")),
                ("Risk Score", f"{norm['risk_score']}/99" if norm.get("risk_score") is not None else ""),
                ("Rule", norm.get("rule_name")),
                ("Assignee", _map_actor(norm.get("assignee")) or "Unassigned"),
                ("Organization", raw.get("org_name") or item.get("org_name")),
                ("Created", rf_format_timestamp(norm.get("created"))),
                ("Updated", rf_format_timestamp(norm.get("updated"))),
                ("Entity", strip_rf_prefix(norm.get("entity_name") or "")),
                ("Target(s)", [strip_rf_prefix(t) for t in norm.get("targets") or []]),
                ("Attacker(s)", [strip_rf_prefix(a) for a in norm.get("attackers") or []]),
                ("Context Tags", ctx_tags),
                ("Actions Taken", norm.get("actions_taken")),
            ],
        )
        if ov:
            sections.append(ov)

        assessments = [a for a in (ev.get("assessments") or []) if isinstance(a, Mapping)]
        matched_assets = [m for m in (ev.get("matched_assets") or []) if isinstance(m, Mapping)]
        if triage or assessments or matched_assets:
            t_pairs: list[tuple[str, Any]] = []
            t_assess = _as_map(triage.get("assessment"))
            first_a: Mapping[Any, Any] = t_assess or (assessments[0] if assessments else {})
            if first_a:
                aname = str(first_a.get("name") or "").strip()
                acrit = str(first_a.get("criticality") or "").strip()
                t_pairs.append(("Assessment", f"{aname} ({acrit})" if acrit else aname))
            if triage.get("rationale"):
                t_pairs.append(("Rationale", triage.get("rationale")))
            if matched_assets:
                labels = [
                    f"{m.get('type') or 'asset'}: {m.get('name') or m.get('entity_id')}"
                    for m in matched_assets[:8]
                ]
                t_pairs.append(("Matched Assets", ", ".join(labels)))
            tsec = _kv_section("rf_pb_triage", "Triage & Matched Assets", t_pairs)
            if tsec:
                sections.append(tsec)

        ev_pairs: list[tuple[str, Any]] = [
            ("Explanation", ev.get("explanation")),
            ("Cause", ev.get("cause")),
            ("Matched URL", ev.get("url")),
            ("Brands", ev.get("brands")),
            ("Logo Hashes", [strip_rf_prefix(h) for h in norm.get("logo_hashes") or []]),
            ("Logotypes", norm.get("logotypes")),
        ]
        ev_details = _as_map(ev.get("details"))
        for dk, dv in list(ev_details.items())[:8]:
            ev_pairs.append((pretty_s1_label(str(dk)), dv))
        evsec = _kv_section("rf_pb_evidence", "Evidence & Brand Logo Matches", ev_pairs)
        if evsec:
            sections.append(evsec)

        if cached_content:
            cc_body = str(cached_content.get("content") or "").strip()
            cc_preview = (
                f"{cc_body[:1000]}... ({len(cc_body)} chars total; see Raw JSON)"
                if len(cc_body) > 1000
                else cc_body
            )
            csec = _kv_section(
                "rf_pb_cached",
                "Cached Content",
                [
                    ("Title", cached_content.get("title")),
                    ("Source URL", cached_content.get("original_url")),
                    ("Downloaded", rf_format_timestamp(cached_content.get("downloaded"))),
                    ("Content", cc_preview),
                ],
            )
            if csec:
                sections.append(csec)

        dns_rows = _collect_playbook_dns_rows(dict(ev), dict(dns))
        if dns_rows:
            sections.append(
                {
                    "id": "rf_pb_dns",
                    "title": f"DNS & Resolved Infrastructure ({len(dns_rows)})",
                    "kind": "table",
                    "columns": ["Type", "Host / IP", "Risk", "Criticality", "Context"],
                    "rows": [
                        [
                            str(rtype),
                            str(host),
                            f"{r_score}/99" if r_score is not None else "-",
                            str(crit),
                            str(ctx_str),
                        ]
                        for rtype, host, r_score, crit, ctx_str in dns_rows[:25]
                    ],
                }
            )

        whois_body = [dict(w) for w in (whois.get("body") or []) if isinstance(w, Mapping)]
        if whois_body:
            wrows = _build_whois_rows(whois_body)
            wsec = _kv_section("rf_pb_whois", "WHOIS Registration", wrows)
            if wsec:
                sections.append(wsec)

        sc_meta = norm.get("screenshots_meta") or extract_playbook_screenshots(dict(ev))
        pb_cat = str(norm.get("category") or "domain_abuse")
        pb_id = str(norm.get("id") or "")
        provided_keys = list(image_keys or [])
        seen_sc_keys: set[str] = set()
        for sc in sc_meta:
            img_id = str(sc.get("image_id") or "").strip()
            if not img_id:
                continue
            cand_raw = f"{pb_cat}__{pb_id}__{img_id}"
            cand_safe = _safe_web_image_key(pb_cat, pb_id, img_id)
            chosen_key = ""
            for cand in [*provided_keys, cand_raw, cand_safe]:
                if img_id in cand or cand.endswith(img_id) or _safe_web_image_key(pb_cat, pb_id, img_id) == cand:
                    if callable(cached_check_fn) and cached_check_fn(cand):
                        chosen_key = cand
                        break
            if not chosen_key and provided_keys:
                chosen_key = cand_safe if callable(cached_check_fn) and cached_check_fn(cand_safe) else cand_raw
            image_key_val = chosen_key or cand_safe
            entry = {
                "image_id": img_id,
                "image_key": image_key_val,
                "description": str(sc.get("description") or ""),
                "created": rf_format_timestamp(sc.get("created")),
                "availability": str(sc.get("availability") or ""),
                "tag": str(sc.get("tag") or ""),
                "available_in_cache": bool(chosen_key),
                "url": f"/api/alerts/image/{quote(chosen_key, safe='')}" if chosen_key else "",
            }
            seen_sc_keys.add(image_key_val)
            screenshots_out.append(entry)
        for pk in provided_keys:
            if pk not in seen_sc_keys:
                screenshots_out.append(
                    {
                        "image_id": pk,
                        "image_key": pk,
                        "description": "",
                        "created": "",
                        "availability": "",
                        "tag": "",
                        "available_in_cache": True,
                        "url": f"/api/alerts/image/{quote(pk, safe='')}",
                    }
                )
        if screenshots_out:
            sections.append(
                {
                    "id": "rf_pb_screenshots",
                    "title": f"Evidence Screenshots ({len(screenshots_out)})",
                    "kind": "screenshots",
                    "items": screenshots_out,
                }
            )

        pb_notes = extract_item_notes(
            item, source_kind="rf_playbook", author_resolver=author_resolver
        )
        _append_notes_section(sections, pb_notes, section_id="rf_pb_notes", title="Recorded Future Playbook Notes")

        logs_src = raw.get("panel_log_v2") or raw.get("panel_log") or []
        logs = [dict(x) for x in logs_src if isinstance(x, Mapping)]
        if logs:
            pb_rows: list[list[str]] = []
            for lg in logs[:15]:
                row_vals = list(_format_playbook_log_entry(lg))
                if len(row_vals) >= 2 and author_resolver is not None:
                    raw_actor_pb = str(
                        lg.get("author_name") or lg.get("actor_name") or lg.get("author") or ""
                    ).strip()
                    if raw_actor_pb:
                        mapped_actor_pb = _map_actor(raw_actor_pb)
                        if mapped_actor_pb and mapped_actor_pb != raw_actor_pb:
                            row_vals[1] = row_vals[1].replace(raw_actor_pb, mapped_actor_pb, 1)
                pb_rows.append(row_vals)
            sections.append(
                {
                    "id": "rf_pb_activity",
                    "title": f"Activity Log ({len(logs)})",
                    "kind": "table",
                    "columns": ["Timestamp", "Actor / Priority", "Event Summary"],
                    "rows": pb_rows,
                }
            )
        return sections, screenshots_out

    if source_kind in ("s1_threat", "s1_cloud_alert"):
        tinfo = _as_map(item.get("threatInfo"))
        rt = _as_map(item.get("agentRealtimeInfo"))
        det = _as_map(item.get("agentDetectionInfo"))
        ainfo = _as_map(item.get("alertInfo"))
        rinfo = _as_map(item.get("ruleInfo"))
        sproc = _as_map(item.get("sourceProcessInfo"))
        tproc = _as_map(item.get("targetProcessInfo"))
        k8s = _as_map(item.get("kubernetesInfo"))
        container = _as_map(item.get("containerInfo"))
        is_cloud = bool(source_kind == "s1_cloud_alert" or item.get("recordType") == "cloud_alert" or ainfo)

        ident = extract_s1_record_identifiers(item)
        mapping_meta = item.get("_site_mapping") if isinstance(item.get("_site_mapping"), Mapping) else None
        mapping_summary = ""
        if mapping_meta:
            ev_obj = mapping_meta.get("evidence")
            ev_sum = ev_obj.get("summary") if isinstance(ev_obj, Mapping) else ""
            conf_pct = int(round(float(mapping_meta.get("confidence") or 0.0) * 100))
            pin_tag = " [LOCKED]" if mapping_meta.get("locked") else ""
            mapping_summary = f"{mapping_meta.get('source') or 'auto'} ({conf_pct}%){pin_tag}" + (
                f" — {ev_sum}" if ev_sum else ""
            )

        ov = _kv_section(
            "s1_overview",
            "SentinelOne Alert Overview",
            [
                ("Alert ID", item.get("id") or ainfo.get("alertId")),
                ("Threat / Rule", item.get("title") or tinfo.get("threatName") or rinfo.get("name") or ainfo.get("alertName") or item.get("threatName")),
                ("Alert Type", "Cloud / STAR Alert" if is_cloud else "Endpoint Threat"),
                ("Tenant", item.get("tenantName") or item.get("tenantId") or ident.tenant_id),
                ("Site Name", ident.site_name or item.get("siteName") or rt.get("siteName") or det.get("siteName")),
                ("Site ID", ident.site_id or item.get("siteId") or rt.get("siteId") or det.get("siteId")),
                ("Site Code", item.get("siteCode")),
                ("Site Mapping", mapping_summary or None),
                ("Confidence / Severity", item.get("severity") or rinfo.get("severity") or tinfo.get("confidenceLevel") or tinfo.get("severity")),
                ("Analyst Verdict", item.get("analystVerdict") or tinfo.get("analystVerdict") or ainfo.get("analystVerdict")),
                ("Incident Status", item.get("incidentStatus") or tinfo.get("incidentStatus") or ainfo.get("incidentStatus")),
                ("Mitigation Status", summarize_mitigation_status(item, tinfo)),
                ("Classification", tinfo.get("classification") or rinfo.get("description")),
                ("Detection Source", tinfo.get("classificationSource")),
                ("Detection Engines", format_s1_value(tinfo.get("engines") or tinfo.get("detectionEngines"))),
                ("Created", format_s1_value(item.get("createdAt") or tinfo.get("createdAt") or ainfo.get("createdAt"))),
                ("Updated", format_s1_value(item.get("updatedAt") or tinfo.get("updatedAt") or ainfo.get("updatedAt"))),
            ],
        )
        if ov:
            sections.append(ov)

        ep = _kv_section(
            "s1_endpoint_process",
            "Endpoint, Process & Hash Context",
            [
                ("Hostname", item.get("computerName") or rt.get("agentComputerName") or det.get("agentComputerName") or item.get("agentComputerName")),
                ("Operating System", rt.get("agentOsName") or det.get("agentOsName") or rt.get("agentOsType")),
                ("Domain", det.get("agentDomain")),
                ("IP Address", det.get("agentIpV4") or det.get("externalIp") or item.get("lastIpToMgmt")),
                ("Network Status", rt.get("agentNetworkStatus")),
                ("User", det.get("agentLastLoggedInUserName") or tinfo.get("processUser") or sproc.get("user")),
                ("File Path", tinfo.get("filePath") or sproc.get("filePath")),
                ("File Size", tinfo.get("fileSize")),
                ("Process", tinfo.get("originatorProcess") or sproc.get("name")),
                ("Command Line", tinfo.get("commandLine") or sproc.get("commandline") or sproc.get("commandLine") or tproc.get("commandline")),
                ("SHA-1", item.get("sha1") or tinfo.get("sha1") or sproc.get("fileHashSha1")),
                ("SHA-256", item.get("sha256") or tinfo.get("sha256") or sproc.get("fileHashSha256")),
                ("MD5", item.get("md5") or tinfo.get("md5") or sproc.get("fileHashMd5")),
                ("Publisher", tinfo.get("publisherName") or sproc.get("publisherName")),
                ("Storyline ID", tinfo.get("storyline") or sproc.get("storyline")),
            ],
        )
        if ep:
            sections.append(ep)

        mit_list = [m for m in (item.get("mitigationStatus") or []) if isinstance(m, Mapping)]
        if mit_list:
            m_rows: list[list[str]] = []
            for m in mit_list[:15]:
                counters = _as_map(m.get("actionsCounters"))
                c_parts: list[str] = []
                if counters.get("success") is not None and counters.get("total") is not None:
                    c_parts.append(f"{counters['success']}/{counters['total']} succeeded")
                elif counters.get("total") is not None:
                    c_parts.append(f"{counters['total']} total")
                if counters.get("failed"):
                    c_parts.append(f"{counters['failed']} failed")
                m_rows.append(
                    [
                        str(m.get("action") or "-").replace("_", " ").title(),
                        str(m.get("status") or "-"),
                        ", ".join(c_parts) or "-",
                        str(format_s1_value(m.get("lastUpdate") or m.get("mitigationEndedAt") or m.get("mitigationStartedAt")) or "-"),
                    ]
                )
            sections.append(
                {
                    "id": "s1_mitigations",
                    "title": f"Mitigation Actions ({len(mit_list)})",
                    "kind": "table",
                    "columns": ["Action", "Status", "Counters", "Last Updated"],
                    "rows": m_rows,
                }
            )

        inds = item.get("indicators") if isinstance(item.get("indicators"), list) else []
        if inds:
            ind_rows: list[list[str]] = []
            for ind in inds[:15]:
                if isinstance(ind, Mapping):
                    ind_rows.append(
                        [
                            str(ind.get("category") or ind.get("tactics") or "-"),
                            str(ind.get("description") or ind.get("name") or "-"),
                            str(format_s1_value(ind.get("tactics") or ind.get("ids")) or "-"),
                        ]
                    )
                else:
                    ind_rows.append(["-", str(ind), "-"])
            sections.append(
                {
                    "id": "s1_indicators",
                    "title": f"Behavioral Indicators ({len(inds)})",
                    "kind": "table",
                    "columns": ["Category", "Description", "MITRE / Tactics"],
                    "rows": ind_rows,
                }
            )

        cloud_pairs: list[tuple[str, Any]] = []
        for k, v in k8s.items():
            cloud_pairs.append((f"K8s {pretty_s1_label(str(k))}", v))
        for k, v in container.items():
            cloud_pairs.append((f"Container {pretty_s1_label(str(k))}", v))
        csec = _kv_section("s1_cloud", "Cloud / Kubernetes / Container Metadata", cloud_pairs)
        if csec:
            sections.append(csec)
        s1_notes = extract_item_notes(
            item, source_kind=source_kind, author_resolver=author_resolver
        )
        _append_notes_section(sections, s1_notes, section_id="s1_notes", title="SentinelOne Threat Notes")
        return sections, screenshots_out

    # Splunk ES Notable / Finding
    raw_sub = _as_map(item.get("raw"))
    merged_es = {**raw_sub, **item}
    ov = _kv_section(
        "es_overview",
        "Splunk ES Finding Overview",
        [
            ("Tenant", extract_finding_tenant(dict(merged_es)) or merged_es.get("tenant_id") or merged_es.get("tenant")),
            ("Event ID", merged_es.get("event_id") or merged_es.get("id")),
            ("Rule Title", merged_es.get("rule_title")),
            ("Rule Name", merged_es.get("rule_name")),
            ("Title", merged_es.get("title")),
            ("Urgency", merged_es.get("urgency")),
            ("Severity", merged_es.get("severity")),
            ("Status", merged_es.get("status_label") or merged_es.get("status")),
            ("Disposition", merged_es.get("disposition")),
            ("Owner", _map_actor(merged_es.get("owner"))),
            ("Entity", merged_es.get("entity")),
            ("Risk Score", merged_es.get("risk_score")),
            ("Security Domain", merged_es.get("security_domain")),
            ("Time", merged_es.get("_time") or merged_es.get("timestamp")),
            ("Rule Description", merged_es.get("rule_description") or merged_es.get("description")),
        ],
    )
    if ov:
        sections.append(ov)

    sd = _kv_section(
        "es_srcdest",
        "Source, Destination & Entities",
        [
            ("src", merged_es.get("src")),
            ("src_ip", merged_es.get("src_ip")),
            ("src_host", merged_es.get("src_host")),
            ("src_user", merged_es.get("src_user")),
            ("dest", merged_es.get("dest")),
            ("dest_ip", merged_es.get("dest_ip")),
            ("dest_host", merged_es.get("dest_host")),
            ("user", merged_es.get("user")),
            ("host", merged_es.get("host")),
            ("domain", merged_es.get("domain")),
            ("dvc", merged_es.get("dvc")),
            ("risk_object", merged_es.get("risk_object")),
            ("risk_object_type", merged_es.get("risk_object_type")),
        ],
    )
    if sd:
        sections.append(sd)

    raw_rf_obs = merged_es.get("rf_observables")
    rf_obs: list[Any] = list(raw_rf_obs) if isinstance(raw_rf_obs, list) else []
    if rf_obs or merged_es.get("rf_max_risk_score") is not None:
        obs_rows = [
            [
                str(o.get("source_field") or "-"),
                str(o.get("value") or "-"),
                str(o.get("risk_score") if o.get("risk_score") is not None else "-"),
                str(o.get("criticality_label") or "-"),
            ]
            for o in rf_obs[:15]
            if isinstance(o, Mapping)
        ]
        if obs_rows:
            sections.append(
                {
                    "id": "es_rf_enrichment",
                    "title": f"Recorded Future Observable Enrichment (Max Risk: {merged_es.get('rf_max_risk_score', '-')})",
                    "kind": "table",
                    "columns": ["Field", "Value", "Risk Score", "Criticality"],
                    "rows": obs_rows,
                }
            )

    skip_es_keys = {
        "raw", "custom_fields", "selected", "tenant_id", "tenant", "event_id", "id",
        "rule_title", "rule_name", "title", "urgency", "severity", "status_label", "status",
        "disposition", "owner", "entity", "risk_score", "security_domain", "_time", "timestamp",
        "rule_description", "description", "src", "src_ip", "src_host", "src_user",
        "dest", "dest_ip", "dest_host", "user", "host", "domain", "dvc", "risk_object",
        "risk_object_type", "rf_observables", "rf_max_risk_score",
        "notes", "notes_count", "latest_note", "comment", "comments",
    }
    extra_pairs: list[tuple[str, Any]] = []
    for k, v in list(merged_es.items()):
        if k in skip_es_keys or str(k).startswith("_"):
            continue
        if v not in (None, "", [], {}):
            extra_pairs.append((pretty_s1_label(str(k)), v))
            if len(extra_pairs) >= 24:
                break
    exsec = _kv_section("es_extra", "Additional Finding Fields", extra_pairs)
    if exsec:
        sections.append(exsec)

    es_notes = extract_item_notes(
        item, source_kind="splunk_es", author_resolver=author_resolver
    )
    _append_notes_section(sections, es_notes, section_id="es_notes", title="Splunk ES Notes & Comments")

    return sections, screenshots_out


def _parse_queue_sources(raw_sources: str, *, explicit_param: bool = False) -> set[str]:
    cleaned = raw_sources.strip()
    if not cleaned:
        return set() if explicit_param else {"splunk_es", "sentinelone", "recorded_future"}
    if cleaned.lower() in ("none", "off", "empty"):
        return set()
    selected: set[str] = set()
    for token in cleaned.split(","):
        t = token.strip().lower()
        if t in ("splunk_es", "es", "splunk"):
            selected.add("splunk_es")
        elif t in ("sentinelone", "s1", "s1_threat", "s1_cloud_alert"):
            selected.add("sentinelone")
        elif t in ("recorded_future", "rf", "rf_alert", "rf_playbook", "rf_classic"):
            selected.add("recorded_future")
    return selected


def _resolve_queue_source_items(
    runtime: WebRuntimeState,
    source_key: str,
    *,
    client_available: bool,
    refresh: bool,
    locked: bool,
    cached_only: bool = False,
    already_loaded: bool = False,
    limit: int,
    canon_tf: str,
    cache_tf: str,
    clean_from: str,
    clean_to: str,
    pre_errors: Mapping[str, Any],
) -> tuple[Any, list[dict[str, Any]], dict[str, Any], bool]:
    """Resolve alerts for ``source_key`` using 30d DB cache coverage and live >30d bypass."""
    cur_entry = runtime.alert_cache.get(source_key)
    beyond_30d = is_uncacheable_beyond_30d(
        canon_tf, date_from=clean_from, date_to=clean_to
    )
    need_tf = bool(
        beyond_30d
        or cur_entry is None
        or not entry_covers_timeframe(
            cur_entry, canon_tf, date_from=clean_from, date_to=clean_to
        )
    )
    if (
        (not cached_only)
        and (not already_loaded)
        and (refresh or need_tf)
        and client_available
        and (refresh or not locked)
    ):
        if refresh or source_key not in pre_errors:
            runtime.ensure_source_loaded(
                source_key,
                force_refresh=bool(refresh),
                limit=limit,
                timeframe=canon_tf,
                date_from=clean_from,
                date_to=clean_to,
            )

    entry = runtime.alert_cache.get(source_key)
    entry_meta = (
        dict(entry.meta)
        if (entry is not None and isinstance(entry.meta, Mapping))
        else {}
    )
    if beyond_30d:
        transient = runtime.get_transient_live_items(source_key, cache_tf)
        if transient is not None:
            raw_items, tr_meta = transient
            for mk, mv in tr_meta.items():
                entry_meta.setdefault(mk, mv)
            return entry, raw_items, entry_meta, canon_tf != "any"

    raw_items = (
        [dict(x) for x in entry.items if isinstance(x, dict)]
        if entry is not None
        else []
    )
    has_ranges = bool(entry_meta.get("covered_ranges"))
    cov_tf = entry_covered_timeframe(entry) if entry is not None else ""
    should_filter = bool(
        canon_tf != "any"
        and entry is not None
        and (has_ranges or (entry.timeframe != cache_tf and cov_tf != cache_tf))
    )
    return entry, raw_items, entry_meta, should_filter


def _resolve_target_for_queue_mutation(
    runtime: WebRuntimeState,
    body: Mapping[str, Any],
) -> tuple[str | None, EventSourceKind | None, dict[str, Any], str, str, str]:
    """Resolve target queue item, source_kind, cache_source, native_id, category, and instance_id."""
    event_key = str(body.get("event_key") or "").strip()
    source_kind_in = str(body.get("source_kind") or "").strip()
    native_id_in = str(body.get("native_id") or body.get("id") or "").strip()
    hint_cache_key = _cache_source_for_kind(source_kind_in) if source_kind_in else None
    hydrate_sources = (
        [hint_cache_key]
        if hint_cache_key
        else [CACHE_SOURCE_ES, CACHE_SOURCE_S1, CACHE_SOURCE_RF, CACHE_SOURCE_RF_PLAYBOOK]
    )
    missing_sources = [s for s in hydrate_sources if runtime.alert_cache.get(s) is None]
    if missing_sources:
        runtime._sync_hydrate_from_storage(missing_sources, emit_sse=False)
    c_key, f_kind, matched_item, matched_ev, _entry = _find_queue_item(
        runtime,
        event_key=event_key,
        source_kind=source_kind_in,
        native_id=native_id_in,
    )
    eff_kind: EventSourceKind | None = f_kind or (
        source_kind_in
        if source_kind_in in ("splunk_es", "s1_threat", "s1_cloud_alert", "rf_alert", "rf_playbook")
        else None  # type: ignore[assignment]
    )
    item = dict(matched_item) if isinstance(matched_item, Mapping) else {}
    eff_c_key = c_key or (_cache_source_for_kind(str(eff_kind or "")) if eff_kind else None)
    eff_nid = str(
        (matched_ev.native_id if matched_ev is not None else "")
        or item.get("id")
        or item.get("playbook_alert_id")
        or item.get("event_id")
        or native_id_in
    ).strip()
    inst_id = str(body.get("instance_id") or item.get("_instance_id") or "").strip() or None
    return eff_c_key, eff_kind, item, eff_nid, inst_id or "", str(
        body.get("category") or item.get("category") or ""
    ).strip()

