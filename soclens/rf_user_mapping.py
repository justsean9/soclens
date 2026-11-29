"""Recorded Future user discovery and analyst-to-RF-user mapping helpers."""

from __future__ import annotations

import logging
import re
from collections.abc import Mapping, Sequence
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from soclens.web.state import WebRuntimeState

logger = logging.getLogger("soclens.rf_user_mapping")

_TOKEN_SPLIT_RE = re.compile(r"[^a-z0-9]+")


def _norm_tokens(value: str) -> str:
    return " ".join(tok for tok in _TOKEN_SPLIT_RE.split(str(value or "").strip().lower()) if tok)


def _rf_user_candidates(rf_user: Mapping[str, Any]) -> dict[str, str]:
    uid = str(rf_user.get("id") or rf_user.get("uhash") or "").strip()
    email = str(rf_user.get("email") or "").strip()
    username = str(rf_user.get("username") or "").strip()
    name = str(rf_user.get("name") or rf_user.get("display_name") or "").strip()
    local_part = email.split("@", 1)[0].strip() if "@" in email else username
    return {
        "id": uid,
        "email": email,
        "username": username or local_part,
        "name": name,
        "local_part": local_part,
    }


def match_analyst_to_rf_user(
    profile: Mapping[str, Any],
    rf_users: Sequence[Mapping[str, Any]],
) -> tuple[dict[str, str], float, str] | None:
    """Find the best Recorded Future user match for a SOCLens analyst profile."""
    analyst_id = str(profile.get("analyst_id") or "").strip()
    display_name = str(profile.get("display_name") or "").strip()
    es_user = str(profile.get("splunk_es_user") or "").strip()
    explicit_rf = str(profile.get("rf_user") or "").strip()

    if not any((analyst_id, display_name, es_user, explicit_rf)) or not rf_users:
        return None

    best_entry: dict[str, str] | None = None
    best_score = 0.0
    best_reason = ""

    analyst_cf = analyst_id.casefold()
    analyst_local = analyst_id.split("@", 1)[0].strip().casefold() if "@" in analyst_id else analyst_cf
    analyst_toks = _norm_tokens(analyst_local)
    display_cf = display_name.casefold()
    display_toks = _norm_tokens(display_name)
    es_cf = es_user.casefold()
    es_local = es_user.split("@", 1)[0].strip().casefold() if "@" in es_user else es_cf
    explicit_cf = explicit_rf.casefold()

    for raw_u in rf_users:
        if not isinstance(raw_u, Mapping):
            continue
        cands = _rf_user_candidates(raw_u)
        if not cands["id"] and not cands["email"] and not cands["username"] and not cands["name"]:
            continue

        score = 0.0
        reason = ""

        if explicit_cf and explicit_cf in {
            cands["id"].casefold(),
            cands["email"].casefold(),
            cands["username"].casefold(),
            cands["name"].casefold(),
        }:
            score, reason = 1.0, "explicit_rf_user"
        elif analyst_cf and (
            analyst_cf == cands["id"].casefold()
            or analyst_cf == cands["email"].casefold()
            or analyst_cf == cands["username"].casefold()
            or (analyst_local and analyst_local == cands["local_part"].casefold())
        ):
            score, reason = 0.95, "analyst_id_match"
        elif display_cf and (
            display_cf == cands["name"].casefold()
            or (display_toks and display_toks == _norm_tokens(cands["name"]))
        ):
            score, reason = 0.90, "display_name_match"
        elif es_cf and (
            es_cf == cands["email"].casefold()
            or es_cf == cands["username"].casefold()
            or (es_local and es_local == cands["local_part"].casefold())
        ):
            score, reason = 0.85, "splunk_es_user_match"
        elif analyst_toks and (
            analyst_toks == _norm_tokens(cands["name"])
            or analyst_toks == _norm_tokens(cands["local_part"])
        ):
            score, reason = 0.80, "normalized_token_match"

        if score > best_score:
            best_score = score
            best_reason = reason
            best_entry = {
                "id": cands["id"] or cands["email"] or cands["username"] or cands["name"],
                "username": cands["username"],
                "email": cands["email"],
                "name": cands["name"],
            }

    if best_entry is None or best_score <= 0.0:
        return None
    return best_entry, best_score, best_reason


def _collect_cached_rf_items(runtime: WebRuntimeState) -> list[dict[str, Any]]:
    from soclens.alert_cache import CACHE_SOURCE_RF, CACHE_SOURCE_RF_PLAYBOOK

    observed: list[dict[str, Any]] = []
    for src in (CACHE_SOURCE_RF, CACHE_SOURCE_RF_PLAYBOOK):
        entry = runtime.alert_cache.get(src)
        if entry is None:
            continue
        observed.extend(dict(it) for it in entry.items if isinstance(it, Mapping))
    return observed


def discover_rf_portal_users(
    runtime: WebRuntimeState,
    *,
    instance_id: str | None = None,
) -> tuple[list[dict[str, str]], list[dict[str, Any]]]:
    """Discover RF portal users using configured RF clients and cached alerts."""
    clients = runtime.get_rf_clients(scope="global")
    if not clients:
        clients = runtime.get_rf_clients(scope="personal")
    rf_override = getattr(runtime, "rf_client", None)
    if not clients and rf_override is not None:
        clients = [("primary", "Injected RF Client", rf_override)]
    observed = _collect_cached_rf_items(runtime)

    by_id: dict[str, dict[str, str]] = {}
    client_reports: list[dict[str, Any]] = []
    target_inst = str(instance_id or "").strip()

    for cid, clabel, rf in clients:
        if target_inst and cid != target_inst:
            continue
        inst_observed = [
            it for it in observed if str(it.get("_instance_id") or "primary") in (cid, "primary", "")
        ]
        users: list[dict[str, str]] = []
        err_msg = ""
        try:
            discover_fn = getattr(rf, "discover_rf_users", None)
            if callable(discover_fn):
                users = list(discover_fn(observed_alerts=inst_observed))
            elif callable(getattr(rf, "get_playbook_alert_assignees", None)):
                users = list(rf.get_playbook_alert_assignees())
        except Exception as exc:
            err_msg = str(exc)
            logger.debug("RF user discovery failed for %s (%s): %s", cid, clabel, exc)
        for u in users:
            uid = str(u.get("id") or "").strip()
            if not uid:
                continue
            cur = by_id.get(uid)
            if cur is None:
                by_id[uid] = {**dict(u), "instance_id": cid}
            else:
                for fld in ("name", "username", "email"):
                    if not cur.get(fld) and u.get(fld):
                        cur[fld] = u[fld]
        client_reports.append(
            {
                "instance_id": cid,
                "label": clabel,
                "count": len(users),
                "error": err_msg,
            }
        )

    # Fallback: include assignees visible in cached alerts even if RF client lacks assignees endpoint
    if not by_id and observed:
        from soclens.client import RecordedFutureClient

        for al in observed:
            raw_val = al.get("raw")
            raw_obj: Mapping[Any, Any] = raw_val if isinstance(raw_val, Mapping) else al
            raw_review = raw_obj.get("review")
            review: Mapping[Any, Any] = raw_review if isinstance(raw_review, Mapping) else {}
            raw_pstatus = raw_obj.get("panel_status")
            pstatus: Mapping[Any, Any] = raw_pstatus if isinstance(raw_pstatus, Mapping) else {}
            for cand in (
                al.get("assignee"),
                review.get("assignee"),
                pstatus.get("assignee_id") or pstatus.get("assignee") or pstatus.get("assignee_name"),
            ):
                if isinstance(cand, str) and cand.strip().lower() in {"", "-", "unassigned", "none"}:
                    continue
                norm = RecordedFutureClient._normalize_rf_user_entry(cand)
                if norm and norm["id"] not in by_id:
                    by_id[norm["id"]] = {**norm, "instance_id": str(al.get("_instance_id") or "primary")}

    users_out = sorted(by_id.values(), key=lambda x: (x.get("name", "").casefold(), x.get("id", "")))
    return users_out, client_reports


def auto_map_rf_users(
    runtime: WebRuntimeState,
    *,
    instance_id: str | None = None,
    analyst_id: str | None = None,
    respect_locked: bool = True,
) -> dict[str, Any]:
    """Auto-match SOCLens analysts to discovered Recorded Future users and persist mappings."""
    clean_inst = str(instance_id or "").strip() or "primary"
    rf_users, client_reports = discover_rf_portal_users(runtime, instance_id=instance_id)

    profiles: list[dict[str, Any]] = []
    if runtime.storage_error is None:
        profiles = list(runtime.storage.list_user_profiles())
    active_ident = runtime.get_analyst_identity()
    active_aid = str(active_ident.get("analyst_id") or "").strip()
    if active_aid and not any(str(p.get("analyst_id") or "") == active_aid for p in profiles):
        profiles.append(
            {
                "analyst_id": active_aid,
                "display_name": str(active_ident.get("display_name") or active_aid),
                "splunk_es_user": "",
                "rf_user": "",
            }
        )
    if analyst_id:
        clean_target = str(analyst_id).strip().lower()
        profiles = [p for p in profiles if str(p.get("analyst_id") or "").strip().lower() == clean_target]

    matched: list[dict[str, Any]] = []
    unmatched: list[str] = []

    for prof in profiles:
        aid = str(prof.get("analyst_id") or "").strip()
        if not aid:
            continue
        hit = match_analyst_to_rf_user(prof, rf_users)
        if hit is None:
            unmatched.append(aid)
            continue
        rf_u, conf, _reason = hit
        if runtime.storage_error is None:
            saved = runtime.storage.upsert_rf_user_mapping(
                aid,
                instance_id=clean_inst,
                rf_user_id=rf_u.get("id", ""),
                rf_username=rf_u.get("username", ""),
                rf_email=rf_u.get("email", ""),
                rf_display_name=rf_u.get("name", ""),
                source="auto",
                confidence=conf,
                locked=False,
                respect_locked=respect_locked,
            )
            matched.append(saved)

    all_mappings = (
        runtime.storage.list_rf_user_mappings(instance_id=instance_id)
        if runtime.storage_error is None
        else matched
    )
    return {
        "discovered_users": rf_users,
        "instances": client_reports,
        "mappings": all_mappings,
        "matched_count": len(matched),
        "unmatched_analysts": unmatched,
    }
