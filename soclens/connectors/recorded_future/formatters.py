"""Schema-resilient normalizers and extractors for Recorded Future alerts, cases, and intel."""

from __future__ import annotations

import re
from collections.abc import Collection, Mapping
from typing import Any

from soclens.events.note_utils import extract_item_notes, summarize_notes


def _as_dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _as_list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _as_str(value: Any, default: str = "") -> str:
    if value is None:
        return default
    if isinstance(value, str):
        return value
    return str(value)


def _as_int(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value)
    if isinstance(value, str):
        stripped = value.strip()
        if stripped and (stripped.isdigit() or (stripped.startswith("-") and stripped[1:].isdigit())):
            return int(stripped)
    return None


def _extract_person(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        return value.strip()
    if isinstance(value, dict):
        for key in ("name", "email", "username", "id"):
            cand = value.get(key)
            if isinstance(cand, str) and cand.strip():
                return cand.strip()
    return str(value).strip()


_STRIP_PREFIXES: tuple[str, ...] = ("ip:", "idn:", "hash:", "url:", "uuid:")
_CAMEL_RE = re.compile(r"([a-z0-9])([A-Z])")
_ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}")


def strip_rf_prefix(value: Any) -> str:
    """Strip Recorded Future type prefixes (``ip:``, ``idn:``, ``hash:``) for display."""
    text = _as_str(value).strip()
    lower = text.lower()
    for prefix in _STRIP_PREFIXES:
        if lower.startswith(prefix):
            return text[len(prefix) :].strip()
    return text


def _pretty_label(raw_key: str) -> str:
    spaced = _CAMEL_RE.sub(r"\1 \2", raw_key.replace("_", " "))
    return " ".join(w.capitalize() for w in spaced.split())


def format_timestamp(ts: Any) -> str:
    """Format an ISO-8601 timestamp compactly in the active timezone for tables and cards."""
    from soclens.platform.timezone import format_iso_timestamp

    return format_iso_timestamp(ts)


def format_date_or_ts(ts: Any) -> str:
    """Format midnight ISO dates as ``YYYY-MM-DD`` and timestamps in the active timezone."""
    from soclens.platform.timezone import format_iso_date_or_timestamp

    return format_iso_date_or_timestamp(ts)


def format_kv_summary(value: Any, *, max_items: int = 6) -> str:
    """Format arbitrary nested dict/list values cleanly without Python dict reprs."""
    if value is None:
        return "-"
    if isinstance(value, bool):
        return "Yes" if value else "No"
    if isinstance(value, (int, float)):
        return str(value)
    if isinstance(value, str):
        clean = strip_rf_prefix(value)
        if not clean:
            return "-"
        if _ISO_DATE_RE.match(clean):
            return format_date_or_ts(clean)
        return clean
    if isinstance(value, list):
        items = [
            format_kv_summary(v, max_items=max_items)
            for v in value
            if v not in (None, "", [], {})
        ]
        items = [it for it in items if it and it != "-"]
        if not items:
            return "-"
        shown = items[:max_items]
        suffix = f" (+{len(items) - max_items} more)" if len(items) > max_items else ""
        return ", ".join(shown) + suffix
    if isinstance(value, dict):
        parts: list[str] = []
        for k, v in value.items():
            if v in (None, "", [], {}):
                continue
            val_str = format_kv_summary(v, max_items=max_items)
            if val_str and val_str != "-":
                parts.append(f"{_pretty_label(str(k))}: {val_str}")
            if len(parts) >= max_items:
                break
        return " | ".join(parts) if parts else "-"
    return str(value)


def truncate_text(value: Any, max_len: int = 60) -> str:
    """Collapse whitespace and truncate text cleanly with an ASCII ellipsis."""
    text = " ".join(_as_str(value).split())
    if len(text) <= max_len:
        return text
    if max_len <= 3:
        return text[:max_len]
    return text[: max_len - 3] + "..."


STATUS_FILTER_CHOICES: tuple[tuple[str, str], ...] = (
    ("New", "New"),
    ("InProg", "InProgress"),
    ("Pending", "Pending"),
    ("Assigned", "Assigned"),
    ("Open", "Open"),
    ("Actionable", "Actionable"),
    ("Resolved", "Resolved"),
    ("Dismissed", "Dismissed"),
    ("Closed", "Closed"),
)

PLAYBOOK_API_STATUS_MAP: dict[str, str] = {
    "new": "New",
    "inprogress": "InProgress",
    "pending": "Pending",
    "dismissed": "Dismissed",
    "resolved": "Resolved",
}


def normalize_status_key(value: Any) -> str:
    """Normalize alert/case status names across casing, spaces, underscores, and hyphens."""
    raw = _as_str(value).strip().lower()
    return re.sub(r"[\s_-]+", "", raw)


def status_matches_filter(item_status: Any, selected_statuses: Collection[str]) -> bool:
    """Return True if ``item_status`` matches any status in ``selected_statuses`` (empty = all)."""
    if not selected_statuses:
        return True
    normalized_selected = {
        normalize_status_key(st) for st in selected_statuses if normalize_status_key(st)
    }
    if not normalized_selected:
        return True
    return normalize_status_key(item_status) in normalized_selected


def extract_alerts_v3(payload: Any) -> tuple[list[dict[str, Any]], int | None]:
    """Extract classic Alerts v3 items and optional total count."""
    if isinstance(payload, list):
        items = [x for x in payload if isinstance(x, dict)]
        return items, len(items)
    if not isinstance(payload, dict):
        return [], None
    data = payload.get("data")
    extracted: list[dict[str, Any]] = []
    if isinstance(data, list):
        extracted = [x for x in data if isinstance(x, dict)]
    elif isinstance(data, dict):
        res = data.get("results")
        if isinstance(res, list):
            extracted = [x for x in res if isinstance(x, dict)]
    counts = _as_dict(payload.get("counts"))
    total = _as_int(counts.get("total"))
    return extracted, total


def extract_playbook_alerts(payload: Any) -> tuple[list[dict[str, Any]], int | None]:
    """Extract Playbook Alert search rows and optional total count."""
    if isinstance(payload, list):
        items = [x for x in payload if isinstance(x, dict)]
        return items, len(items)
    if not isinstance(payload, dict):
        return [], None
    raw_data = payload.get("data")
    items = [x for x in raw_data if isinstance(x, dict)] if isinstance(raw_data, list) else []
    counts = _as_dict(payload.get("counts"))
    total = _as_int(counts.get("total"))
    return items, total


def extract_cases(payload: Any) -> tuple[list[dict[str, Any]], int | None]:
    """Extract Case search rows and optional total count."""
    if isinstance(payload, list):
        items = [x for x in payload if isinstance(x, dict)]
        return items, len(items)
    if not isinstance(payload, dict):
        return [], None
    raw_data = payload.get("data")
    items = [x for x in raw_data if isinstance(x, dict)] if isinstance(raw_data, list) else []
    counts = _as_dict(payload.get("counts"))
    total = _as_int(payload.get("total_count"))
    if total is None:
        total = _as_int(counts.get("total"))
    return items, total


def extract_soar_results(payload: Any) -> list[dict[str, Any]]:
    """Extract SOAR v3 enrichment/triage results."""
    if isinstance(payload, list):
        return [x for x in payload if isinstance(x, dict)]
    if not isinstance(payload, dict):
        return []
    data = payload.get("data")
    if isinstance(data, dict):
        results = data.get("results")
        if isinstance(results, list):
            return [x for x in results if isinstance(x, dict)]
        if "triage" in data and isinstance(data["triage"], dict):
            return [data["triage"]]
    elif isinstance(data, list):
        return [x for x in data if isinstance(x, dict)]
    results = payload.get("results")
    if isinstance(results, list):
        return [x for x in results if isinstance(x, dict)]
    return []


def extract_sandbox_samples(payload: Any) -> list[dict[str, Any]]:
    """Extract Sandbox v0 search sample records from either ``samples`` or ``data``."""
    if isinstance(payload, list):
        return [x for x in payload if isinstance(x, dict)]
    if not isinstance(payload, dict):
        return []
    for key in ("samples", "data"):
        val = payload.get(key)
        if isinstance(val, list):
            return [x for x in val if isinstance(x, dict)]
    return []


def _first_entity_label(item: dict[str, Any]) -> str:
    for hit in _as_list(item.get("hits")):
        hit_d = _as_dict(hit)
        prim = _as_dict(hit_d.get("primary_entity"))
        if prim.get("name") or prim.get("id"):
            return _as_str(prim.get("name") or prim.get("id"))
        for ent in _as_list(hit_d.get("entities")):
            ent_d = _as_dict(ent)
            if ent_d.get("name") or ent_d.get("id"):
                return _as_str(ent_d.get("name") or ent_d.get("id"))
    for ent in _as_list(item.get("enriched_entities")):
        ent_d = _as_dict(ent)
        entity_inner = _as_dict(ent_d.get("entity")) or ent_d
        if entity_inner.get("name") or entity_inner.get("id"):
            return _as_str(entity_inner.get("name") or entity_inner.get("id"))
    for trig in _as_list(item.get("triggered_by")):
        trig_d = _as_dict(trig)
        ref = _as_str(trig_d.get("reference_id"))
        if ref:
            return ref
    return ""


def normalize_alert_v3(item: dict[str, Any]) -> dict[str, Any]:
    """Normalize a classic Alert v3 record across live & mock schemas."""
    review = _as_dict(item.get("review"))
    rule = _as_dict(item.get("rule")) or _as_dict(item.get("alertRule"))
    log = _as_dict(item.get("log"))
    url_obj = _as_dict(item.get("url"))
    ai = _as_dict(item.get("ai_insights"))
    org_obj = _as_dict(item.get("owner_organisation_details"))

    status = _as_str(
        review.get("status_in_portal")
        or item.get("statusInPortal")
        or review.get("status")
        or item.get("status")
        or "New"
    )
    priority = _as_str(review.get("priority") or item.get("priority") or "-")
    assignee = _extract_person(review.get("assignee") if "assignee" in review else item.get("assignee"))
    note = _as_str(review.get("note") or item.get("note"))
    rule_name = _as_str(rule.get("name") or rule.get("label") or "-")
    rule_id = _as_str(rule.get("id"))
    triggered = _as_str(log.get("triggered") or item.get("triggered"))
    status_date = _as_str(log.get("status_date"))
    portal_url = _as_str(url_obj.get("portal") or item.get("portalUrl"))
    hits = [h for h in _as_list(item.get("hits")) if isinstance(h, dict)]
    ai_text = _as_str(ai.get("text") or ai.get("comment")).strip()
    org_name = _as_str(org_obj.get("enterprise_name") or item.get("organisation_name"))

    return {
        "kind": "alerts_v3",
        "id": _as_str(item.get("id")),
        "title": _as_str(item.get("title") or rule_name or item.get("id")),
        "type": _as_str(item.get("type") or "-"),
        "status": status,
        "priority": priority,
        "assignee": assignee,
        "note": note,
        "notes": (notes_list := extract_item_notes(item, source_kind="rf_alert")),
        "notes_count": len(notes_list),
        "latest_note": summarize_notes(notes_list)[1],
        "rule_name": rule_name,
        "rule_id": rule_id,
        "triggered": triggered,
        "status_date": status_date,
        "portal_url": portal_url,
        "hits": hits,
        "hits_count": len(hits),
        "ai_insights": ai_text,
        "org_name": org_name,
        "primary_entity": _first_entity_label(item),
        "raw": item,
    }


def extract_playbook_screenshots(ev: dict[str, Any]) -> list[dict[str, Any]]:
    """Extract normalized, deduplicated screenshot metadata entries from Playbook evidence."""
    entries: list[dict[str, Any]] = []
    seen_ids: set[str] = set()

    for key in ("screenshots", "screenshot_ids", "screenshot_mentions"):
        for sc in _as_list(ev.get(key)):
            if isinstance(sc, str) and sc.strip():
                img_id = sc.strip()
                if img_id in seen_ids:
                    continue
                seen_ids.add(img_id)
                entries.append(
                    {
                        "image_id": img_id,
                        "description": "",
                        "created": "",
                        "availability": "",
                        "tag": "",
                    }
                )
            elif isinstance(sc, dict):
                raw_id = sc.get("image_id") or sc.get("id") or sc.get("screenshot_id")
                img_id = _as_str(raw_id).strip()
                if not img_id or img_id in seen_ids:
                    continue
                seen_ids.add(img_id)
                entries.append(
                    {
                        "image_id": img_id,
                        "description": _as_str(sc.get("description")).strip(),
                        "created": _as_str(sc.get("created")).strip(),
                        "availability": _as_str(sc.get("availability")).strip(),
                        "tag": _as_str(sc.get("tag")).strip(),
                    }
                )
    return entries


def _extract_pb_logo_and_screenshots(
    ev: dict[str, Any],
) -> tuple[list[str], list[str], list[str], list[dict[str, Any]]]:
    logo_hashes: list[str] = []
    logotypes: list[str] = []

    for asset in _as_list(ev.get("assets")):
        if not isinstance(asset, dict):
            continue
        atype = _as_str(asset.get("type")).lower()
        if atype == "image_hash" and asset.get("hash_id"):
            logo_hashes.append(_as_str(asset["hash_id"]))
        elif atype == "logotype" and asset.get("logotype_id"):
            logotypes.append(_as_str(asset["logotype_id"]))

    for h in _as_list(ev.get("hashes")):
        hs = _as_str(h).strip()
        if hs and hs not in logo_hashes:
            logo_hashes.append(hs)

    screenshots_meta = extract_playbook_screenshots(ev)
    screenshot_ids = [
        sc["image_id"]
        for sc in screenshots_meta
        if sc.get("availability", "").lower() != "unavailable"
    ]

    return logo_hashes, logotypes, screenshot_ids, screenshots_meta


def normalize_playbook_alert(item: dict[str, Any]) -> dict[str, Any]:
    """Normalize a Playbook Alert from search summary or category detail."""
    pstatus = _as_dict(item.get("panel_status"))
    ev = _as_dict(item.get("panel_evidence_summary"))
    alert_rule = _as_dict(item.get("alert_rule")) or _as_dict(pstatus.get("alert_rule"))

    aid = _as_str(item.get("playbook_alert_id") or item.get("id"))
    category = _as_str(item.get("category") or pstatus.get("category") or "-")
    status = _as_str(item.get("status") or pstatus.get("status") or "New")
    priority = _as_str(item.get("priority") or pstatus.get("priority") or "-")
    rule_name = _as_str(
        alert_rule.get("label")
        or alert_rule.get("name")
        or pstatus.get("case_rule_label")
        or item.get("rule_id")
        or "-"
    )
    title = _as_str(item.get("title") or pstatus.get("entity_name") or rule_name or aid)
    assignee = _extract_person(
        item.get("assignee")
        if item.get("assignee") is not None
        else (pstatus.get("assignee_name") or pstatus.get("assignee"))
    )
    created = _as_str(item.get("created") or pstatus.get("created"))
    updated = _as_str(item.get("updated") or pstatus.get("updated") or created)
    risk_score = _as_int(pstatus.get("risk_score") if "risk_score" in pstatus else item.get("risk_score"))
    entity_name = _as_str(pstatus.get("entity_name") or item.get("entity_name"))

    targets_raw = pstatus.get("targets") if pstatus.get("targets") else ev.get("targets")
    targets = [_as_str(t) for t in _as_list(targets_raw) if t]
    attackers = [_as_str(a) for a in _as_list(pstatus.get("attackers")) if a]
    actions_taken = [
        _as_str(a) for a in _as_list(item.get("actions_taken") or pstatus.get("actions_taken")) if a
    ]
    logo_hashes, logotypes, screenshot_ids, screenshots_meta = _extract_pb_logo_and_screenshots(ev)
    pb_notes = extract_item_notes(item, source_kind="rf_playbook")
    pb_notes_cnt, pb_latest_note = summarize_notes(pb_notes)

    return {
        "kind": "playbook",
        "id": aid,
        "category": category,
        "status": status,
        "priority": priority,
        "title": title,
        "rule_name": rule_name,
        "assignee": assignee,
        "created": created,
        "updated": updated,
        "risk_score": risk_score,
        "entity_name": entity_name,
        "targets": targets,
        "attackers": attackers,
        "actions_taken": actions_taken,
        "logo_hashes": logo_hashes,
        "logotypes": logotypes,
        "screenshot_ids": screenshot_ids,
        "screenshots_meta": screenshots_meta,
        "notes": pb_notes,
        "notes_count": pb_notes_cnt,
        "latest_note": pb_latest_note,
        "raw": item,
    }


def is_alert_v3_detail_stale(
    search_item: Mapping[str, Any], cached_detail: Mapping[str, Any] | None
) -> bool:
    """Return True if a cached Alert v3 detail payload is stale relative to a fresh search row."""
    if not isinstance(cached_detail, Mapping) or not cached_detail:
        return True
    cached_norm = normalize_alert_v3(dict(cached_detail))
    if str(search_item.get("status_date") or "").strip() != str(
        cached_norm.get("status_date") or ""
    ).strip():
        return True
    s_st = normalize_status_key(search_item.get("status"))
    c_st = normalize_status_key(cached_norm.get("status"))
    if s_st and c_st and s_st != c_st:
        return True
    s_pr = str(search_item.get("priority") or "").strip().lower()
    if s_pr not in ("", "-") and s_pr != str(cached_norm.get("priority") or "").strip().lower():
        return True
    s_as = str(search_item.get("assignee") or "").strip()
    if s_as not in ("", "-") and s_as != str(cached_norm.get("assignee") or "").strip():
        return True
    s_note = str(search_item.get("note") or "").strip()
    if s_note and s_note != str(cached_norm.get("note") or "").strip():
        return True
    s_hits = int(search_item.get("hits_count") or 0)
    return s_hits > 0 and s_hits != int(cached_norm.get("hits_count") or 0)


def is_playbook_detail_stale(
    search_item: Mapping[str, Any], cached_detail: Mapping[str, Any] | None
) -> bool:
    """Return True if a cached Playbook Alert detail payload is stale relative to a fresh search row."""
    if not isinstance(cached_detail, Mapping) or not cached_detail:
        return True
    cached_norm = normalize_playbook_alert(dict(cached_detail))
    s_upd = str(search_item.get("updated") or "").strip()
    if s_upd and s_upd != str(cached_norm.get("updated") or "").strip():
        return True
    s_st = normalize_status_key(search_item.get("status"))
    c_st = normalize_status_key(cached_norm.get("status"))
    if s_st and c_st and s_st != c_st:
        return True
    s_pr = str(search_item.get("priority") or "").strip().lower()
    if s_pr not in ("", "-") and s_pr != str(cached_norm.get("priority") or "").strip().lower():
        return True
    s_as = str(search_item.get("assignee") or "").strip()
    return s_as not in ("", "-") and s_as != str(cached_norm.get("assignee") or "").strip()


def normalize_case(item: dict[str, Any]) -> dict[str, Any]:
    """Normalize a Case record from ``/case/search`` or ``/case/lookup``."""
    summary = _as_dict(item.get("summary"))
    details = _as_dict(item.get("details"))
    cid = _as_str(item.get("id") or summary.get("id"))
    title = _as_str(item.get("title") or item.get("name") or summary.get("title") or cid)
    status = _as_str(item.get("status") or summary.get("status") or "Open")
    priority = _as_str(item.get("priority") or summary.get("priority") or "-")
    assignee = _extract_person(
        item.get("assignee") if "assignee" in item else summary.get("assignee")
    )
    created = _as_str(item.get("created") or summary.get("created"))
    updated = _as_str(
        item.get("updated") or item.get("modified") or summary.get("modified") or created
    )
    description = _as_str(
        item.get("description") or details.get("description") or summary.get("description")
    )
    log_entries = [x for x in _as_list(item.get("log")) if isinstance(x, dict)]

    return {
        "kind": "cases",
        "id": cid,
        "title": title,
        "status": status,
        "priority": priority,
        "assignee": assignee,
        "created": created,
        "updated": updated,
        "description": description,
        "log": log_entries,
        "raw": item,
    }


def normalize_v2_record(
    entity_type: str, query_value: str, payload: dict[str, Any]
) -> dict[str, Any]:
    """Normalize a Connect v2 lookup or company-by-domain payload."""
    data = _as_dict(payload.get("data")) if isinstance(payload.get("data"), dict) else payload
    ent = _as_dict(data.get("entity"))
    risk = _as_dict(data.get("risk"))
    timestamps = _as_dict(data.get("timestamps"))
    evidence = [e for e in _as_list(risk.get("evidenceDetails")) if isinstance(e, dict)]
    threat_lists = [t for t in _as_list(data.get("threatLists")) if isinstance(t, dict)]
    counts = [c for c in _as_list(data.get("counts")) if isinstance(c, dict)]
    related = [r for r in _as_list(data.get("relatedEntities")) if isinstance(r, dict)]

    score = _as_int(risk.get("score"))
    rules_count = _as_int(risk.get("rules"))
    if rules_count is None and evidence:
        rules_count = len(evidence)

    ent_id = _as_str(ent.get("id") or query_value)
    ent_name = _as_str(ent.get("name") or query_value)
    rf_type = _as_str(ent.get("type") or entity_type)

    return {
        "kind": "intel_v2",
        "id": ent_id,
        "entity_type": entity_type,
        "query_value": query_value,
        "name": ent_name,
        "rf_type": rf_type,
        "risk_score": score,
        "risk_level": _as_int(risk.get("criticality") if "criticality" in risk else risk.get("level")),
        "risk_string": _as_str(risk.get("riskString")),
        "risk_summary": _as_str(risk.get("riskSummary")),
        "criticality_label": _as_str(risk.get("criticalityLabel") or "-"),
        "rules_count": rules_count if rules_count is not None else 0,
        "evidence_details": evidence,
        "threat_lists": threat_lists,
        "timestamps": timestamps,
        "intel_card": _as_str(data.get("intelCard")),
        "location": _as_dict(data.get("location")),
        "hash_algorithm": _as_str(data.get("hashAlgorithm")),
        "cvss": _as_dict(data.get("cvss")),
        "nvd_description": _as_str(data.get("nvdDescription")),
        "lifecycle_stage": _as_str(data.get("lifecycleStage")),
        "counts": counts,
        "related_entities": related,
        "raw": payload,
    }


def normalize_soar_item(
    item: dict[str, Any], *, mode: str = "enrich", context: str = ""
) -> dict[str, Any]:
    """Normalize a single SOAR v3 enrichment or triage result item."""
    ent = _as_dict(item.get("entity"))
    risk = _as_dict(item.get("risk"))
    rule_obj = _as_dict(risk.get("rule"))
    risk_contexts = _as_dict(risk.get("context"))

    evidence_raw = rule_obj.get("evidence") if rule_obj.get("evidence") else risk.get("evidenceDetails")
    evidence = [e for e in _as_list(evidence_raw) if isinstance(e, dict)]

    score = _as_int(risk.get("score") if "score" in risk else item.get("score"))
    level = _as_int(risk.get("level") if "level" in risk else item.get("level"))
    verdict_val = item.get("verdict")
    if isinstance(verdict_val, bool):
        verdict = "MALICIOUS" if verdict_val else "BENIGN"
    elif isinstance(verdict_val, dict):
        verdict = _as_str(verdict_val.get("label") or verdict_val.get("verdict") or "-")
    elif verdict_val is not None:
        verdict = _as_str(verdict_val)
    else:
        verdict = "-"

    top_rule = ""
    if evidence:
        first_ev = evidence[0]
        top_rule = _as_str(first_ev.get("rule") or first_ev.get("name") or "")

    return {
        "kind": "soar",
        "mode": mode,
        "id": _as_str(ent.get("id") or item.get("id")),
        "type": _as_str(ent.get("type") or item.get("type") or "-"),
        "name": _as_str(ent.get("name") or ent.get("id") or "-"),
        "score": score,
        "level": level,
        "verdict": verdict,
        "context": _as_str(context or item.get("context") or "-"),
        "risk_contexts": risk_contexts,
        "evidence": evidence,
        "top_rule": top_rule,
        "raw": item,
    }


def normalize_entity_match(item: dict[str, Any]) -> dict[str, Any]:
    """Normalize an Entity Match candidate."""
    aliases = [_as_str(a) for a in _as_list(item.get("aliases")) if a]
    return {
        "kind": "entity_match",
        "id": _as_str(item.get("id")),
        "type": _as_str(item.get("type") or "-"),
        "name": _as_str(item.get("name") or item.get("id")),
        "aliases": aliases,
        "raw": item,
    }


def normalize_sandbox_sample(item: dict[str, Any]) -> dict[str, Any]:
    """Normalize a Sandbox v0 search sample or overview payload."""
    sample_block = _as_dict(item.get("sample"))
    analysis_block = _as_dict(item.get("analysis"))
    src = sample_block or item

    score = _as_int(
        src.get("score") if "score" in src else analysis_block.get("score")
    )
    family_raw = src.get("family") or analysis_block.get("family") or []
    if isinstance(family_raw, list):
        families = [_as_str(f) for f in family_raw if f]
    elif family_raw:
        families = [_as_str(family_raw)]
    else:
        families = []

    tags_raw = src.get("tags") or analysis_block.get("tags") or []
    tags = [_as_str(t) for t in _as_list(tags_raw) if t]

    return {
        "kind": "sandbox",
        "id": _as_str(src.get("id") or item.get("id")),
        "score": score,
        "status": _as_str(src.get("status") or "-"),
        "target": _as_str(src.get("target") or src.get("filename") or src.get("url") or "-"),
        "sample_kind": _as_str(src.get("kind") or "-"),
        "sha256": _as_str(src.get("sha256")),
        "md5": _as_str(src.get("md5")),
        "submitted": _as_str(src.get("submitted") or src.get("created")),
        "completed": _as_str(src.get("completed")),
        "families": families,
        "tags": tags,
        "raw": item,
    }


_DNS_LIST_KEYS: tuple[tuple[str, str], ...] = (
    ("ip_list", "A"),
    ("aaaa_list", "AAAA"),
    ("mx_list", "MX"),
    ("ns_list", "NS"),
    ("cname_list", "CNAME"),
    ("txt_list", "TXT"),
)

_WHOIS_CONTACT_ROLES: dict[str, tuple[str, str]] = {
    "registrant": ("Registrant", "Registrant"),
    "technicalcontact": ("Technical Contact", "Technical"),
    "administrativecontact": ("Admin Contact", "Administrative"),
    "billingcontact": ("Billing Contact", "Billing"),
}


def _collect_playbook_dns_rows(
    ev: dict[str, Any], dns: dict[str, Any]
) -> list[tuple[str, str, int | None, str, str]]:
    rows: list[tuple[str, str, int | None, str, str]] = []
    seen: set[tuple[str, str]] = set()

    def _add(rec: Any, default_type: str) -> None:
        if isinstance(rec, dict):
            rtype = _as_str(rec.get("record_type") or rec.get("type") or default_type).upper()
            host = strip_rf_prefix(
                rec.get("entity") or rec.get("ip") or rec.get("name") or rec.get("value") or ""
            )
            risk = _as_int(rec.get("risk_score"))
            crit = _as_str(rec.get("criticality") or "-").strip() or "-"
            ctx_list = [_as_str(c) for c in _as_list(rec.get("context_list")) if c]
            ctx = ", ".join(ctx_list) if ctx_list else "-"
        else:
            rtype = default_type.upper()
            host = strip_rf_prefix(rec)
            risk = None
            crit = "-"
            ctx = "-"
        if not host:
            return
        dedup_key = (rtype, host.lower())
        if dedup_key in seen:
            return
        seen.add(dedup_key)
        rows.append((rtype, host, risk, crit, ctx))

    for rec in _as_list(ev.get("resolved_record_list")):
        _add(rec, "RECORD")
    for key, rtype in _DNS_LIST_KEYS:
        for rec in _as_list(dns.get(key)):
            _add(rec, rtype)

    return rows


def _is_redacted(val: Any) -> bool:
    s = _as_str(val).strip().upper()
    return s in {"DATA REDACTED", "REDACTED FOR PRIVACY", "REDACTED"} or "DATA REDACTED" in s


def _build_whois_rows(whois_body: list[dict[str, Any]]) -> list[tuple[str, str]]:
    """Build plain-text WHOIS label/value rows from Playbook Alert WHOIS blocks."""
    rows: list[tuple[str, str]] = []
    empty_contacts: list[str] = []

    for entry in whois_body[:16]:
        attr = _as_str(entry.get("attribute")).lower()
        val = entry.get("value")

        if isinstance(val, dict):
            is_reg = attr == "attr:whois" or any(
                k in val for k in ("registrarName", "registrar_name", "nameServers", "expiresDate")
            )
            is_contact = attr == "attr:whoiscontacts" or ("type" in val and not is_reg)
            if is_reg:
                reg = _as_str(val.get("registrarName") or val.get("registrar_name"))
                if reg:
                    rows.append(("Registrar", reg))
                if val.get("createdDate") or val.get("created"):
                    rows.append(
                        ("Created", format_date_or_ts(val.get("createdDate") or val.get("created")))
                    )
                if val.get("updatedDate") or val.get("updated"):
                    rows.append(
                        ("Updated", format_date_or_ts(val.get("updatedDate") or val.get("updated")))
                    )
                if val.get("expiresDate") or val.get("expires"):
                    rows.append(
                        ("Expires", format_date_or_ts(val.get("expiresDate") or val.get("expires")))
                    )
                if "privateRegistration" in val or "private_registration" in val:
                    priv = val.get("privateRegistration", val.get("private_registration"))
                    rows.append(("Private Reg", "Yes" if priv else "No"))
                status_raw = val.get("status")
                if isinstance(status_raw, list):
                    rows.append(("Status", ", ".join(_as_str(s) for s in status_raw if s) or "-"))
                elif isinstance(status_raw, str) and status_raw.strip():
                    rows.append(("Status", ", ".join(status_raw.split())))
                ns_list = val.get("nameServers") or val.get("name_servers")
                if isinstance(ns_list, list) and ns_list:
                    ns_clean = [strip_rf_prefix(ns) for ns in ns_list if ns]
                    rows.append(("Name Servers", ", ".join(ns_clean) if ns_clean else "-"))
                continue

            if is_contact:
                raw_role = _as_str(val.get("type") or "contact")
                role_label, short_role = _WHOIS_CONTACT_ROLES.get(
                    raw_role.lower(), (_pretty_label(raw_role), _pretty_label(raw_role))
                )
                shown_parts: list[str] = []
                redacted_fields: list[str] = []
                field_order = (
                    ("name", "Name"),
                    ("organization", "Org"),
                    ("org", "Org"),
                    ("email", "Email"),
                    ("telephone", "Tel"),
                    ("street1", "Street"),
                    ("city", "City"),
                    ("state", "State"),
                    ("postalCode", "Postal"),
                    ("postal_code", "Postal"),
                    ("country", "Country"),
                    ("countryCode", "CC"),
                )
                seen_labels: set[str] = set()
                for fkey, flabel in field_order:
                    fval = val.get(fkey)
                    if fval in (None, "") or flabel in seen_labels:
                        continue
                    seen_labels.add(flabel)
                    if _is_redacted(fval):
                        redacted_fields.append(flabel)
                    else:
                        shown_parts.append(f"{flabel}: {_as_str(fval)}")

                if not shown_parts and not redacted_fields:
                    if short_role not in empty_contacts:
                        empty_contacts.append(short_role)
                else:
                    summary = " | ".join(shown_parts)
                    if redacted_fields:
                        red_note = f"(Redacted: {', '.join(redacted_fields)})"
                        summary = f"{summary}  {red_note}" if summary else red_note
                    rows.append((role_label, summary))
                continue

            rows.append((_pretty_label(attr or "WHOIS"), format_kv_summary(val)))
        elif "key" in entry or "label" in entry:
            label = _as_str(entry.get("key") or entry.get("label") or "Field")
            rows.append((label, format_kv_summary(val)))
        else:
            rows.append(("Record", format_kv_summary(entry)))

    if empty_contacts:
        rows.append(("Empty Contacts", ", ".join(empty_contacts) + " (no details)"))
    return rows


def _format_single_playbook_change(chg: dict[str, Any]) -> str:
    ctype = _as_str(chg.get("type")).lower()
    if ctype == "whois_change":
        dom = strip_rf_prefix(chg.get("domain") or "")
        new_rec = _as_dict(chg.get("new_record"))
        parts: list[str] = []
        if new_rec.get("registrar_name") or new_rec.get("registrarName"):
            parts.append(f"Registrar: {new_rec.get('registrar_name') or new_rec.get('registrarName')}")
        ns = new_rec.get("name_servers") or new_rec.get("nameServers")
        if isinstance(ns, list) and ns:
            parts.append(f"NS: {', '.join(strip_rf_prefix(x) for x in ns[:3])}")
        added_c = _as_list(chg.get("added_contacts"))
        if added_c:
            parts.append(f"+{len(added_c)} contact(s)")
        removed_c = _as_list(chg.get("removed_contacts"))
        if removed_c:
            parts.append(f"-{len(removed_c)} contact(s)")
        detail = "; ".join(parts)
        prefix = f"WHOIS updated for {dom}" if dom else "WHOIS updated"
        return f"{prefix} ({detail})" if detail else prefix

    if ctype == "attacker_added_change":
        att = strip_rf_prefix(chg.get("attacker") or "")
        cause = _as_str(chg.get("cause") or "").replace("_", " ")
        kws = [_as_str(k) for k in _as_list(chg.get("similar_domains_keywords")) if k]
        extras = [p for p in (f"cause: {cause}" if cause else "", f"keywords: {', '.join(kws)}" if kws else "") if p]
        head = f"Attacker added: {att}" if att else "Attacker added"
        return f"{head} ({'; '.join(extras)})" if extras else head

    if ctype == "status_change":
        old_v = _as_str(chg.get("old") or "-")
        new_v = _as_str(chg.get("new") or "-")
        acts = [_as_str(a) for a in _as_list(chg.get("actions_taken")) if a]
        msg = f"Status: {old_v} -> {new_v}"
        if acts:
            msg += f" (actions: {', '.join(acts)})"
        return msg

    if ctype == "priority_change":
        return f"Priority: {_as_str(chg.get('old') or '-')} -> {_as_str(chg.get('new') or '-')}"

    if ctype == "assignee_change":
        return f"Assignee: {_as_str(chg.get('old') or 'Unassigned')} -> {_as_str(chg.get('new') or 'Unassigned')}"

    if ctype in {"dns_change", "ip_change", "ns_change", "mx_change", "screenshot_added", "logo_hash_change"}:
        label = _pretty_label(ctype)
        rest = {k: v for k, v in chg.items() if k != "type"}
        summary = format_kv_summary(rest, max_items=4)
        return f"{label}: {summary}" if summary != "-" else label

    return format_kv_summary(chg, max_items=5)


def _format_playbook_log_entry(entry: dict[str, Any]) -> tuple[str, str, str]:
    ts = format_timestamp(entry.get("created") or entry.get("modified"))
    actor = _as_str(
        entry.get("author_name") or entry.get("actor_name") or entry.get("action_priority") or "-"
    )

    changes_list = [c for c in _as_list(entry.get("changes")) if isinstance(c, dict)]
    if not changes_list and isinstance(entry.get("changes"), dict):
        changes_dict = _as_dict(entry.get("changes"))
        changes_list = [v for v in changes_dict.values() if isinstance(v, dict)]
    if not changes_list:
        ctx = _as_dict(entry.get("context"))
        changes_list = [c for c in _as_list(ctx.get("changes")) if isinstance(c, dict)]

    if changes_list:
        summaries = [_format_single_playbook_change(c) for c in changes_list[:4]]
        if len(changes_list) > 4:
            summaries.append(f"+{len(changes_list) - 4} more change(s)")
        return ts, actor, "; ".join(summaries)

    ctx = _as_dict(entry.get("context"))
    note = _as_str(
        entry.get("log_entry")
        or entry.get("note")
        or entry.get("comment")
        or entry.get("message")
        or ctx.get("log_entry")
        or ctx.get("note")
        or ctx.get("message")
        or entry.get("action")
        or ""
    )
    if note:
        return ts, actor, note

    if ctx:
        return ts, actor, format_kv_summary(ctx, max_items=5)

    rest = {
        k: v
        for k, v in entry.items()
        if k not in {"id", "created", "modified", "author_name", "author_id", "actor_name", "actor_id", "action_priority"}
    }
    return ts, actor, format_kv_summary(rest, max_items=4)
