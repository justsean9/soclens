"""Brand logo extraction, delta sync, and SSRF-guarded preview proxy endpoints."""

from __future__ import annotations

import ipaddress
import json
import math
import os
import socket
import sys
import time
from dataclasses import replace
from pathlib import Path
from typing import Any
from urllib.parse import (
    urljoin,
    urlparse,
)

import anyio
from starlette.requests import Request
from starlette.responses import (
    JSONResponse,
    Response,
)

from soclens.core_config.config import (
    ConfiguredSession,
    suppress_insecure_ssl_warnings,
)
from soclens.logos.brand_sync import (
    BRAND_HASH_FETCH_TYPES,
    _extract_entry_domains,
    analyze_brand_sync_issues,
    calculate_brand_sync_delta,
    execute_domain_brand_sync,
    extract_domains_and_skipped_from_entities,
    filter_brand_hash_lists,
    filter_domain_watchlists,
    load_brand_sync_state,
    resolve_state_path,
    validate_domain_brand_sync,
)
from soclens.logos.extractor import (
    ExtractorConfig,
    _read_response_bytes,
    decode_data_uri,
    load_domain_overrides,
    parse_image_info,
)
from soclens.logos.hashing import (
    _parse_ignored_hash_line,
    compute_image_hashes,
    load_ignored_hashes,
)
from soclens.platform.api_access import credential_fingerprint
from soclens.web.security import (
    parse_strict_bool,
    redact_web_payload,
)
from soclens.web.state import WebRuntimeState

from .common import (
    _ANNOTATION_URL_RE,
    _BRAND_PREVIEW_CACHE,
    _PREVIEW_CACHE_LOCK,
    _PREVIEW_CACHE_MAX,
    _PREVIEW_CACHE_TTL_S,
    _PREVIEW_FORMAT_MEDIA_TYPES,
    _PREVIEW_MAX_BYTES,
    _atomic_write_text,
    _parse_json_body,
    _require_tier2,
    logger,
)


def _mp_resolve(attr: str, default: object) -> Any:
    mod = sys.modules.get('soclens.web.api_admin')
    if mod is not None and hasattr(mod, attr):
        return getattr(mod, attr)
    return default


def _brand_workspace_paths(runtime: WebRuntimeState) -> tuple[Path, Path, Path, Path, Path]:
    ws_root = runtime.workspace_dir.resolve()
    state_path = resolve_state_path(None, ws_root)
    discovered_path = ws_root / "discovered_images.json"
    overrides_path = ws_root / "logo_overrides.json"
    ignored_path = ws_root / "ignored_hashes.txt"
    return ws_root, state_path, discovered_path, overrides_path, ignored_path


def _validate_brand_overrides(raw_ovr: dict[str, Any]) -> str | None:
    for list_key in ("ignored_domains", "allow_urls", "allow_domains"):
        if list_key in raw_ovr:
            val = raw_ovr[list_key]
            if not isinstance(val, list) or not all(isinstance(item, str) for item in val):
                return f"Invalid overrides: '{list_key}' must be a JSON array of strings."
    for map_key in ("force_urls", "brand_aliases"):
        if map_key in raw_ovr:
            val = raw_ovr[map_key]
            if not isinstance(val, dict):
                return f"Invalid overrides: '{map_key}' must be a JSON object."
            for dom_key, urls_val in val.items():
                if not isinstance(dom_key, str):
                    return f"Invalid overrides: '{map_key}' keys must be strings."
                if isinstance(urls_val, str):
                    continue
                if not isinstance(urls_val, list) or not all(isinstance(u, str) for u in urls_val):
                    return f"Invalid overrides: '{map_key}[{dom_key!r}]' must be a string or array of strings."
    try:
        ExtractorConfig.from_overrides(raw_ovr)
    except (TypeError, ValueError) as exc:
        return f"Invalid overrides configuration: {exc}"
    return None


def _load_brand_extractor_config(
    overrides_path: Path,
    *,
    verify_ssl: bool | str | None = None,
) -> tuple[dict[str, Any], ExtractorConfig | None]:
    if not overrides_path.is_file():
        return {}, None
    overrides = load_domain_overrides(overrides_path)
    if not overrides:
        return {}, None
    try:
        cfg = ExtractorConfig.from_overrides(overrides)
        if verify_ssl is False or (isinstance(verify_ssl, str) and verify_ssl):
            cfg = replace(cfg, verify_ssl=verify_ssl)
        return overrides, cfg
    except (TypeError, ValueError) as exc:
        logger.warning("Ignoring invalid brand logo overrides in %s: %s", overrides_path, exc)
        return {}, None


def _build_state_hash_owners(domain_states: dict[str, Any]) -> dict[str, set[str]]:
    owners: dict[str, set[str]] = {}
    for raw_dom, dom_info in domain_states.items():
        dom_clean = str(raw_dom).strip().lower()
        if not dom_clean or not isinstance(dom_info, dict):
            continue
        for raw_h in dom_info.get("hashes") or []:
            clean_h = str(raw_h).strip().lower()
            if clean_h:
                owners.setdefault(clean_h, set()).add(dom_clean)
    return owners


def _parse_rf_target_entries(
    existing_entries: list[dict[str, Any]],
    state_hash_owners: dict[str, set[str]],
) -> tuple[
    list[dict[str, Any]],
    dict[str, set[str]],
    dict[str, list[dict[str, Any]]],
    set[str],
]:
    rf_existing_hashes: list[dict[str, Any]] = []
    rf_hashes_by_domain: dict[str, set[str]] = {}
    rf_entries_by_domain: dict[str, list[dict[str, Any]]] = {}
    target_list_domains: set[str] = set()

    for entry in existing_entries:
        if not isinstance(entry, dict):
            continue
        ent = entry.get("entity") or {}
        if not isinstance(ent, dict):
            ent = {}
        ctx = entry.get("context") or {}
        if not isinstance(ctx, dict):
            ctx = {}

        ent_id = str(ent.get("id") or "").strip()
        ent_name = str(ent.get("name") or ent_id or "").strip()
        ent_type = str(ent.get("type") or "").strip()
        ent_type_lower = ent_type.lower()

        if ent_type_lower == "internetdomainname":
            dom_clean = ent_name.lower()
            ann = str(ctx.get("annotation") or "").lower()
            if dom_clean and "noninternet" not in ann:
                target_list_domains.add(dom_clean)
            continue

        if ent_type_lower and ent_type_lower != "hash":
            continue

        sha = (ent_name[5:] if ent_name.lower().startswith("hash:") else ent_name).strip().lower()
        if not sha:
            continue

        owners = sorted(d for d in _extract_entry_domains(entry, sha, state_hash_owners) if d)
        annotation = str(ctx.get("annotation") or "").strip()
        image_url = str(ctx.get("image_url") or "").strip()
        if not image_url and annotation:
            url_match = _ANNOTATION_URL_RE.search(annotation)
            if url_match:
                image_url = url_match.group(1).strip()
        sync_time = str(ctx.get("sync_time") or entry.get("added") or "").strip()
        source = str(ctx.get("source") or "").strip()
        status = str(entry.get("status") or ent_type or "ready").strip()

        item = {
            "sha256": sha,
            "entity_id": ent_id,
            "entity_type": ent_type or "Hash",
            "status": status,
            "domain": owners[0] if len(owners) == 1 else "",
            "domains": owners,
            "image_url": image_url,
            "annotation": annotation,
            "source": source,
            "sync_time": sync_time,
        }
        rf_existing_hashes.append(item)
        for owner in owners:
            rf_hashes_by_domain.setdefault(owner, set()).add(sha)
            rf_entries_by_domain.setdefault(owner, []).append(item)

    return rf_existing_hashes, rf_hashes_by_domain, rf_entries_by_domain, target_list_domains


def _fetch_rf_brand_sync_context(
    runtime: WebRuntimeState,
    rf: Any,
    *,
    requested_list_id: str,
    requested_source_list_id: str,
    has_source_param: bool,
    state: dict[str, Any],
) -> dict[str, Any]:
    state_list_id = str(state.get("list_id") or "").strip()
    ctx: dict[str, Any] = {
        "rf_configured": rf is not None,
        "rf_watchlists_loaded": False,
        "rf_target_loaded": False,
        "rf_source_loaded": False,
        "rf_error": None,
        "resolved_list_id": requested_list_id or state_list_id,
        "resolved_list_name": "",
        "resolved_source_list_id": requested_source_list_id if has_source_param else "",
        "resolved_source_list_name": "",
        "brand_lists": [],
        "domain_lists": [],
        "existing_entries": None,
        "existing_hashes": [],
        "rf_hashes_by_domain": {},
        "rf_entries_by_domain": {},
        "watchlist_domains": [],
        "skipped_noninternet_count": 0,
    }
    if rf is None:
        return ctx

    rf_fp = credential_fingerprint(getattr(rf, "api_token", None))
    raw_lists: list[dict[str, Any]] = []
    try:
        try:
            fetched_lists = rf.get_watchlists(list_types=BRAND_HASH_FETCH_TYPES)
        except TypeError:
            fetched_lists = rf.get_watchlists()
        if isinstance(fetched_lists, list):
            raw_lists = [x for x in fetched_lists if isinstance(x, dict)]
        ctx["rf_watchlists_loaded"] = True
        runtime.api_access.record_available("watchlists", credential_fp=rf_fp)
    except Exception as exc:
        logger.warning("Failed to fetch RF watchlists for brand logo sync: %s", exc)
        runtime.record_service_access_denial("recorded_future", exc, capability="watchlists")
        ctx["rf_error"] = str(redact_web_payload(str(exc)))
        return ctx

    rf_lists_by_id: dict[str, dict[str, Any]] = {}
    for item in raw_lists:
        lid = str(item.get("id") or "").strip()
        if lid:
            rf_lists_by_id[lid] = item

    brand_lists = filter_brand_hash_lists(raw_lists)
    brand_list_ids = {str(item.get("id") or "").strip() for item in brand_lists}
    extra_brand_lists = [
        dict(item)
        for item in raw_lists
        if str(item.get("id") or "").strip() not in brand_list_ids
        and str(item.get("type") or "").strip().lower() in ("hash", "brand")
    ]
    dropdown_brand_lists = brand_lists + extra_brand_lists
    domain_lists = filter_domain_watchlists(raw_lists)
    ctx["brand_lists"] = dropdown_brand_lists
    ctx["domain_lists"] = domain_lists

    resolved_list_id = requested_list_id
    if not resolved_list_id:
        if state_list_id and (not rf_lists_by_id or state_list_id in rf_lists_by_id):
            resolved_list_id = state_list_id
        elif brand_lists:
            resolved_list_id = str(brand_lists[0].get("id") or "").strip()
        elif dropdown_brand_lists:
            resolved_list_id = str(dropdown_brand_lists[0].get("id") or "").strip()
        else:
            resolved_list_id = state_list_id

    if has_source_param:
        resolved_source_list_id = requested_source_list_id
    elif domain_lists:
        resolved_source_list_id = str(domain_lists[0].get("id") or "").strip()
    else:
        resolved_source_list_id = ""

    ctx["resolved_list_id"] = resolved_list_id
    ctx["resolved_list_name"] = str(
        (rf_lists_by_id.get(resolved_list_id) or {}).get("name") or ""
    ).strip()
    ctx["resolved_source_list_id"] = resolved_source_list_id
    ctx["resolved_source_list_name"] = str(
        (rf_lists_by_id.get(resolved_source_list_id) or {}).get("name") or ""
    ).strip()

    domain_states = state.get("domains", {}) if isinstance(state.get("domains"), dict) else {}
    state_hash_owners = _build_state_hash_owners(domain_states)
    target_list_domains: set[str] = set()

    if resolved_list_id:
        try:
            raw_target = rf.get_watchlist_entities(resolved_list_id)
            target_entries = [x for x in raw_target if isinstance(x, dict)] if isinstance(raw_target, list) else []
            ctx["existing_entries"] = target_entries
            (
                rf_existing_hashes,
                rf_hashes_by_domain,
                rf_entries_by_domain,
                target_list_domains,
            ) = _parse_rf_target_entries(target_entries, state_hash_owners)
            ctx["existing_hashes"] = rf_existing_hashes
            ctx["rf_hashes_by_domain"] = rf_hashes_by_domain
            ctx["rf_entries_by_domain"] = rf_entries_by_domain
            ctx["rf_target_loaded"] = True
        except Exception as exc:
            logger.warning(
                "Failed to load RF brand hash entities for list '%s': %s",
                resolved_list_id,
                exc,
            )
            runtime.record_service_access_denial("recorded_future", exc, capability="watchlists")
            ctx["rf_error"] = str(redact_web_payload(str(exc)))

    if resolved_source_list_id:
        try:
            if resolved_source_list_id == resolved_list_id and ctx["existing_entries"] is not None:
                src_entries = ctx["existing_entries"]
            else:
                raw_src = rf.get_watchlist_entities(resolved_source_list_id)
                src_entries = [x for x in raw_src if isinstance(x, dict)] if isinstance(raw_src, list) else []
            raw_doms, skipped = extract_domains_and_skipped_from_entities(src_entries)
            ctx["watchlist_domains"] = sorted({d.strip().lower() for d in raw_doms if d.strip()})
            ctx["skipped_noninternet_count"] = skipped
            ctx["rf_source_loaded"] = True
        except Exception as exc:
            logger.warning(
                "Failed to load RF domain watchlist '%s': %s",
                resolved_source_list_id,
                exc,
            )
            runtime.record_service_access_denial("recorded_future", exc, capability="watchlists")
            if not ctx["rf_error"]:
                ctx["rf_error"] = str(redact_web_payload(str(exc)))
    elif target_list_domains:
        ctx["watchlist_domains"] = sorted(target_list_domains)

    logger.info(
        "Brand Logo Sync loaded RF data: list_id=%s hashes=%d domains_attributed=%d source_list_id=%s watchlist_domains=%d skipped_noninternet=%d",
        resolved_list_id or "-",
        len(ctx["existing_hashes"]),
        len(ctx["rf_hashes_by_domain"]),
        resolved_source_list_id or "-",
        len(ctx["watchlist_domains"]),
        ctx["skipped_noninternet_count"],
    )
    return ctx


async def admin_brand_logos_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    denied = _require_tier2(request)
    if denied is not None:
        return denied

    ws_root, state_path, discovered_path, overrides_path, ignored_path = _brand_workspace_paths(runtime)

    if request.method.upper() == "GET":
        req_list_id = str(request.query_params.get("list_id") or "").strip()
        has_source_param = "source_list_id" in request.query_params
        req_source_list_id = str(request.query_params.get("source_list_id") or "").strip()

        def _get() -> dict[str, Any]:
            state = load_brand_sync_state(state_path) if state_path.is_file() else {}
            rf = runtime.get_rf_client()
            rf_ctx = _fetch_rf_brand_sync_context(
                runtime,
                rf,
                requested_list_id=req_list_id,
                requested_source_list_id=req_source_list_id,
                has_source_param=has_source_param,
                state=state,
            )
            report = analyze_brand_sync_issues(
                state=state,
                watchlist_domains=rf_ctx["watchlist_domains"] or None,
                existing_entries=rf_ctx["existing_entries"] if rf_ctx["rf_target_loaded"] else None,
            )

            disc_read_path = discovered_path
            if not disc_read_path.is_file():
                legacy_disc = ws_root / ".soclens_cache" / "logos" / "discovered_images.json"
                if legacy_disc.is_file():
                    disc_read_path = legacy_disc

            discovered_list: list[dict[str, Any]] = []
            if disc_read_path.is_file():
                try:
                    raw_disc = json.loads(disc_read_path.read_text(encoding="utf-8-sig"))
                    if isinstance(raw_disc, list):
                        discovered_list = [x for x in raw_disc if isinstance(x, dict)]
                except Exception:
                    discovered_list = []

            discovered_by_domain: dict[str, list[dict[str, Any]]] = {}
            for loc in discovered_list:
                dom = str(loc.get("domain") or "").strip().lower()
                if dom:
                    discovered_by_domain.setdefault(dom, []).append(loc)

            overrides, _ = _load_brand_extractor_config(overrides_path)
            ignored_hashes_text = ""
            if ignored_path.is_file():
                try:
                    ignored_hashes_text = ignored_path.read_text(encoding="utf-8-sig")
                except Exception:
                    ignored_hashes_text = ""
            ignored_hashes_map = load_ignored_hashes(
                file_path=ignored_path,
                workspace_dir=ws_root,
            )

            issues_dict = report.to_dict() if hasattr(report, "to_dict") else {}
            issues_list = issues_dict.get("issues", []) if isinstance(issues_dict, dict) else []
            issues_by_domain: dict[str, list[dict[str, Any]]] = {}
            shared_domains: set[str] = set()
            for iss in issues_list:
                if not isinstance(iss, dict):
                    continue
                dom = str(iss.get("domain") or "").strip().lower()
                cat = str(iss.get("category") or "").strip().lower()
                if dom and cat != "duplicate_hashes":
                    issues_by_domain.setdefault(dom, []).append(iss)
                status_lower = str(iss.get("status") or "").lower()
                code_lower = str(iss.get("code") or iss.get("kind") or "").lower()
                if cat == "duplicate_hashes" or "shared" in status_lower or "shared" in code_lower:
                    for sd in iss.get("domains") or ([dom] if dom else []):
                        shared_domains.add(str(sd).strip().lower())

            force_urls = overrides.get("force_urls", {}) if isinstance(overrides.get("force_urls"), dict) else {}
            force_url_keys = {str(k).strip().lower() for k in force_urls}
            domain_states = state.get("domains", {}) if isinstance(state.get("domains"), dict) else {}
            domain_states_cf: dict[str, dict[str, Any]] = {
                str(k).strip().lower(): v
                for k, v in domain_states.items()
                if str(k).strip() and isinstance(v, dict)
            }
            watchlist_domain_set = set(rf_ctx["watchlist_domains"])
            rf_hashes_by_domain = rf_ctx["rf_hashes_by_domain"]
            rf_entries_by_domain = rf_ctx["rf_entries_by_domain"]
            rf_target_loaded = bool(rf_ctx["rf_target_loaded"])

            all_domains = sorted(
                set(domain_states_cf.keys())
                | set(discovered_by_domain.keys())
                | watchlist_domain_set
                | set(rf_hashes_by_domain.keys())
            )
            sites: list[dict[str, Any]] = []
            for dom in all_domains:
                d_info = domain_states_cf.get(dom, {})
                cands = discovered_by_domain.get(dom, [])
                consec = int(d_info.get("consecutive_failures") or 0)
                dom_issues = issues_by_domain.get(dom, [])
                has_ovr = dom in force_url_keys
                rf_dom_hashes = sorted(rf_hashes_by_domain.get(dom, set()))
                state_hashes = list(d_info.get("hashes") or [])
                active_hashes = rf_dom_hashes if rf_target_loaded else state_hashes
                rf_dom_entries = list(rf_entries_by_domain.get(dom, []))
                rf_sync_times = [
                    str(item.get("sync_time") or "")
                    for item in rf_dom_entries
                    if item.get("sync_time")
                ]
                latest_rf_sync = max(rf_sync_times) if rf_sync_times else ""
                default_status = dom_issues[0].get("status") if dom_issues else ("SYNCED" if active_hashes else "ISSUE")
                status_label = str(d_info.get("status") or default_status)
                sites.append(
                    {
                        "domain": dom,
                        "status": status_label,
                        "active_hashes": active_hashes,
                        "rf_hashes": rf_dom_hashes,
                        "state_hashes": state_hashes,
                        "rf_entries": rf_dom_entries,
                        "in_watchlist": dom in watchlist_domain_set,
                        "candidate_locations": cands,
                        "consecutive_empty_runs": consec,
                        "has_override": has_ovr,
                        "shared_hash_collision": dom in shared_domains,
                        "last_checked": (
                            d_info.get("last_checked")
                            or d_info.get("last_attempt")
                            or d_info.get("updated_at")
                            or latest_rf_sync
                        ),
                        "last_error": d_info.get("last_error") or "",
                        "issues": dom_issues,
                    }
                )

            return redact_web_payload(
                {
                    "ok": True,
                    "state": state,
                    "issues": issues_dict,
                    "sites": sites,
                    "discovered_images": discovered_list,
                    "overrides": overrides,
                    "ignored_hashes_text": ignored_hashes_text,
                    "ignored_hashes_count": len(ignored_hashes_map),
                    "continuous_watch_running": runtime.is_brand_watch_running(),
                    "watch_status": runtime.get_brand_watch_status(),
                    "rf_configured": rf_ctx["rf_configured"],
                    "rf_loaded": bool(
                        rf_ctx["rf_watchlists_loaded"]
                        or rf_ctx["rf_target_loaded"]
                        or rf_ctx["rf_source_loaded"]
                    ),
                    "rf_target_loaded": rf_target_loaded,
                    "rf_source_loaded": bool(rf_ctx["rf_source_loaded"]),
                    "rf_error": rf_ctx["rf_error"],
                    "resolved_list_id": rf_ctx["resolved_list_id"],
                    "resolved_list_name": rf_ctx["resolved_list_name"],
                    "resolved_source_list_id": rf_ctx["resolved_source_list_id"],
                    "resolved_source_list_name": rf_ctx["resolved_source_list_name"],
                    "brand_lists": rf_ctx["brand_lists"],
                    "domain_lists": rf_ctx["domain_lists"],
                    "existing_hashes": rf_ctx["existing_hashes"],
                    "rf_hash_count": len(rf_ctx["existing_hashes"]),
                    "rf_attributed_domains_count": len(rf_hashes_by_domain),
                    "watchlist_domains": rf_ctx["watchlist_domains"],
                    "watchlist_domains_count": len(rf_ctx["watchlist_domains"]),
                    "skipped_noninternet_count": rf_ctx["skipped_noninternet_count"],
                }
            )

        return JSONResponse(await anyio.to_thread.run_sync(_get))

    try:
        body = await _parse_json_body(request)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    action = str(body.get("action") or "validate").strip()
    list_id = str(body.get("list_id") or "").strip()
    raw_domains = body.get("domains")
    if raw_domains is None and body.get("domain"):
        raw_domains = [body.get("domain")]
    raw_domains = raw_domains or []
    domains = (
        [str(d).strip() for d in raw_domains if str(d).strip()]
        if isinstance(raw_domains, list)
        else [d.strip() for d in str(raw_domains).splitlines() if d.strip()]
    )
    raw_scoped = body.get("scoped_domains")
    scoped_domains: list[str] | None = None
    if isinstance(raw_scoped, list):
        scoped_domains = [str(d).strip() for d in raw_scoped if str(d).strip()]
    elif isinstance(raw_scoped, str) and raw_scoped.strip():
        scoped_domains = [d.strip() for d in raw_scoped.splitlines() if d.strip()]
    if action in ("sync_scoped", "sync_single", "preview_delta") and not domains and scoped_domains:
        domains = list(scoped_domains)

    try:
        body_dry_run = parse_strict_bool(body.get("dry_run"), field_name="dry_run", default=False)
        double_confirmed = parse_strict_bool(
            body.get("double_confirmed"), field_name="double_confirmed", default=False
        )
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)
    effective_dry_run = runtime.dry_run or body_dry_run

    if action == "watch_stop":
        res = await anyio.to_thread.run_sync(runtime.stop_brand_watch)
        return JSONResponse(redact_web_payload(res))

    if action == "save_overrides":
        raw_ovr = body.get("overrides")
        if raw_ovr is None and "content" in body:
            try:
                raw_ovr = json.loads(str(body.get("content") or "{}"))
            except ValueError as exc:
                return JSONResponse({"ok": False, "error": f"Invalid overrides JSON: {exc}"}, status_code=400)
        if not isinstance(raw_ovr, dict):
            return JSONResponse({"ok": False, "error": "overrides must be a JSON object."}, status_code=400)
        ovr_err = _validate_brand_overrides(raw_ovr)
        if ovr_err is not None:
            return JSONResponse({"ok": False, "error": ovr_err}, status_code=400)
        if not effective_dry_run and not double_confirmed:
            return JSONResponse({"ok": False, "error": "Double confirmation required to save overrides."}, status_code=400)
        if effective_dry_run:
            return JSONResponse(
                redact_web_payload(
                    {
                        "ok": True,
                        "dry_run": True,
                        "action": action,
                        "path": str(overrides_path),
                        "overrides": raw_ovr,
                    }
                )
            )
        serialized = json.dumps(raw_ovr, indent=2, ensure_ascii=False) + "\n"
        await anyio.to_thread.run_sync(
            lambda: _atomic_write_text(overrides_path, serialized, prefix=".logo_overrides.")
        )
        return JSONResponse(redact_web_payload({"ok": True, "action": action, "path": str(overrides_path)}))

    if action == "save_ignored_hashes":
        if not effective_dry_run and not double_confirmed:
            return JSONResponse({"ok": False, "error": "Double confirmation required to save ignored hashes."}, status_code=400)
        if "content" in body and isinstance(body.get("content"), str):
            raw_text = str(body["content"])
        elif isinstance(body.get("hashes"), list):
            raw_text = "\n".join(str(h) for h in body["hashes"])
        else:
            return JSONResponse({"ok": False, "error": "content string or hashes list is required."}, status_code=400)

        invalid_lines: list[str] = []
        valid_count = 0
        for line in raw_text.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#") or stripped.startswith("//"):
                continue
            parsed_h, _comment = _parse_ignored_hash_line(stripped)
            if parsed_h is None:
                invalid_lines.append(stripped)
            else:
                valid_count += 1
        if invalid_lines:
            return JSONResponse(
                {
                    "ok": False,
                    "error": f"Invalid hash line(s) in ignored_hashes: {', '.join(invalid_lines[:5])}",
                },
                status_code=400,
            )
        if effective_dry_run:
            return JSONResponse(
                {
                    "ok": True,
                    "dry_run": True,
                    "action": action,
                    "path": str(ignored_path),
                    "valid_count": valid_count,
                }
            )
        normalized_text = raw_text if (not raw_text or raw_text.endswith("\n")) else (raw_text + "\n")
        await anyio.to_thread.run_sync(
            lambda: _atomic_write_text(ignored_path, normalized_text, prefix=".ignored_hashes.")
        )
        return JSONResponse({"ok": True, "action": action, "path": str(ignored_path), "valid_count": valid_count})

    if action == "watch_start":
        if not list_id:
            return JSONResponse({"ok": False, "error": "list_id is required to start continuous watch."}, status_code=400)
        if not effective_dry_run and not double_confirmed:
            return JSONResponse({"ok": False, "error": "Double confirmation required to start continuous brand watch."}, status_code=400)
        raw_interval = body.get("interval_seconds")
        if raw_interval is not None:
            if isinstance(raw_interval, bool):
                return JSONResponse(
                    {"ok": False, "error": "interval_seconds must be a positive finite number."},
                    status_code=400,
                )
            try:
                parsed_interval = float(raw_interval)
            except (TypeError, ValueError):
                return JSONResponse(
                    {"ok": False, "error": "interval_seconds must be a positive finite number."},
                    status_code=400,
                )
            if not math.isfinite(parsed_interval) or parsed_interval <= 0:
                return JSONResponse(
                    {"ok": False, "error": "interval_seconds must be a positive finite number."},
                    status_code=400,
                )
            interval_s = max(10.0, min(parsed_interval, 86400.0 * 30))
        else:
            interval_s = 3600.0
        source_list_id = str(body.get("source_list_id") or "").strip() or None

        def _start_watch() -> tuple[dict[str, Any], int]:
            _, ext_cfg = _load_brand_extractor_config(
                overrides_path,
                verify_ssl=runtime._resolve_runtime_verify_ssl_override(),
            )
            try:
                res = runtime.start_brand_watch(
                    list_id,
                    domains=(domains or (list(scoped_domains) if scoped_domains else [])) or None,
                    source_list_id=source_list_id,
                    interval_seconds=interval_s,
                    dry_run=effective_dry_run,
                    ignore_hashes_file=ignored_path,
                    extractor_config=ext_cfg,
                )
                return redact_web_payload(res), 200
            except Exception as exc:
                runtime.record_service_access_denial(
                    "recorded_future", exc, capability="watchlists"
                )
                return {"ok": False, "error": str(redact_web_payload(str(exc)))}, 400

        payload, status = await anyio.to_thread.run_sync(_start_watch)
        return JSONResponse(payload, status_code=status)

    if action in ("sync", "sync_all", "sync_scoped", "sync_single"):
        if not effective_dry_run and not double_confirmed:
            return JSONResponse(
                {"ok": False, "error": "Double confirmation required for brand logo sync."},
                status_code=400,
            )
        if action in ("sync_scoped", "sync_single"):
            if scoped_domains is None and domains:
                scoped_domains = list(domains)
            elif not domains and scoped_domains:
                domains = list(scoped_domains)

    def _run() -> tuple[dict[str, Any], int]:
        is_mutating = action in ("sync", "sync_all", "sync_scoped", "sync_single")
        rf = runtime.get_personal_rf_client() if is_mutating else runtime.get_rf_client()
        if rf is None:
            if is_mutating:
                return runtime.describe_missing_personal_credential_payload(
                    "Recorded Future", service="recorded_future"
                ), 400
            return {"ok": False, "error": "Recorded Future token is not configured."}, 400
        _, ext_cfg = _load_brand_extractor_config(
            overrides_path,
            verify_ssl=runtime._resolve_runtime_verify_ssl_override(),
        )
        source_list_id = str(body.get("source_list_id") or "").strip()
        effective_domains = list(domains)
        try:
            if not effective_domains and not scoped_domains and source_list_id and action in (
                "preview_delta",
                "sync",
                "sync_all",
                "validate",
            ):
                src_entries = rf.get_watchlist_entities(source_list_id)
                effective_domains, _ = extract_domains_and_skipped_from_entities(
                    src_entries if isinstance(src_entries, list) else []
                )
            if action == "preview_delta":
                (
                    target_hashes,
                    existing_map,
                    to_add,
                    to_remove,
                    domain_errors,
                    image_errors,
                ) = _mp_resolve('calculate_brand_sync_delta', calculate_brand_sync_delta)(
                    rf,
                    list_id,
                    effective_domains,
                    output_locations_file=discovered_path,
                    ignore_hashes_file=ignored_path,
                    scoped_domains=scoped_domains,
                    workspace_dir=ws_root,
                    extractor_config=ext_cfg,
                )
                return redact_web_payload(
                    {
                        "ok": True,
                        "dry_run": True,
                        "action": action,
                        "target_hashes": target_hashes,
                        "existing_count": len(existing_map),
                        "hashes_to_add": to_add,
                        "hashes_to_remove": to_remove,
                        "domain_errors": domain_errors,
                        "image_errors": image_errors,
                    }
                ), 200
            if action in ("sync", "sync_all", "sync_scoped", "sync_single"):
                ok = _mp_resolve('execute_domain_brand_sync', execute_domain_brand_sync)(
                    rf,
                    list_id,
                    effective_domains,
                    dry_run=effective_dry_run,
                    output_locations_file=discovered_path,
                    ignore_hashes_file=ignored_path,
                    scoped_domains=scoped_domains,
                    workspace_dir=ws_root,
                    extractor_config=ext_cfg,
                )
                return {
                    "ok": bool(ok),
                    "action": action,
                    "dry_run": effective_dry_run,
                    "scoped_domains": scoped_domains,
                }, 200
            if action == "validate":
                ok = _mp_resolve('validate_domain_brand_sync', validate_domain_brand_sync)(
                    rf,
                    list_id,
                    effective_domains,
                    output_locations_file=discovered_path,
                    ignore_hashes_file=ignored_path,
                    workspace_dir=ws_root,
                    extractor_config=ext_cfg,
                )
                return {"ok": bool(ok), "action": "validate"}, 200
            return {"ok": False, "error": f"Unknown brand-logos action: {action}"}, 400
        except Exception as exc:
            return {"ok": False, "error": str(redact_web_payload(str(exc)))}, 400

    payload, status = await anyio.to_thread.run_sync(_run)
    return JSONResponse(payload, status_code=status)


def _is_disallowed_preview_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return not getattr(ip_obj, "is_global", False)


def _has_active_proxy(session: Any) -> bool:
    if bool(getattr(session, "proxies", None)):
        return True
    return any(
        bool(os.environ.get(var, "").strip())
        for var in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy")
    )


def _validate_preview_url(
    raw_url: str,
    *,
    allow_proxy_host: bool = False,
) -> tuple[str | None, str | None]:
    cleaned = str(raw_url or "").strip()
    if not cleaned:
        return None, "url query parameter is required."
    if cleaned.lower().startswith("data:"):
        return cleaned, None

    parsed = urlparse(cleaned)
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        return None, "Only http:// or https:// URLs are supported for logo preview."
    if parsed.username or parsed.password:
        return None, "Credentials in preview URL are not allowed."

    hostname = (parsed.hostname or "").strip()
    if not hostname:
        return None, "Preview URL must include a hostname."
    host_low = hostname.lower()
    if host_low == "localhost" or host_low.endswith(".localhost") or host_low.endswith(".local"):
        return None, f"Blocked local host '{hostname}' for logo preview."

    try:
        port = parsed.port
    except ValueError:
        return None, "Invalid port in preview URL."

    literal_ip: ipaddress.IPv4Address | ipaddress.IPv6Address | None = None
    try:
        literal_ip = ipaddress.ip_address(hostname)
    except ValueError:
        literal_ip = None

    if literal_ip is not None:
        if _is_disallowed_preview_ip(literal_ip):
            return None, f"Blocked non-public IP '{hostname}' for logo preview."
        return cleaned, None

    if not allow_proxy_host:
        try:
            addr_infos = socket.getaddrinfo(
                hostname,
                port or (443 if scheme == "https" else 80),
                type=socket.SOCK_STREAM,
            )
        except socket.gaierror as exc:
            return None, f"Failed to resolve preview hostname '{hostname}': {exc}"
        if not addr_infos:
            return None, f"No address resolved for preview hostname '{hostname}'."
        for info in addr_infos:
            raw_addr = str(info[4][0]).split("%", 1)[0]
            try:
                resolved_ip = ipaddress.ip_address(raw_addr)
            except ValueError:
                continue
            if _is_disallowed_preview_ip(resolved_ip):
                return None, f"Blocked non-public resolved address for '{hostname}'."

    return cleaned, None


def _fetch_brand_logo_preview_bytes(
    raw_url: str,
    *,
    verify_ssl: bool | str,
) -> tuple[bytes | None, str, dict[str, str], str, int]:
    cleaned = str(raw_url or "").strip()
    if not cleaned:
        return None, "", {}, "url query parameter is required.", 400

    cache_key = (cleaned, str(verify_ssl))
    now = time.monotonic()
    with _PREVIEW_CACHE_LOCK:
        cached = _BRAND_PREVIEW_CACHE.get(cache_key)
        if cached is not None and (now - cached[0]) <= _PREVIEW_CACHE_TTL_S:
            _BRAND_PREVIEW_CACHE.move_to_end(cache_key)
            return cached[1], cached[2], dict(cached[3]), "", 200
        if cached is not None:
            _BRAND_PREVIEW_CACHE.pop(cache_key, None)

    if cleaned.lower().startswith("data:"):
        decoded = decode_data_uri(cleaned, max_bytes=_PREVIEW_MAX_BYTES)
        if decoded is None:
            return None, "", {}, "Invalid or unsupported data URI.", 400
        data, _decl_ct = decoded
        info = parse_image_info(data)
        if info is None or info.format not in _PREVIEW_FORMAT_MEDIA_TYPES:
            return None, "", {}, "Decoded payload is not a supported image format.", 400
        media_type = _PREVIEW_FORMAT_MEDIA_TYPES[info.format]
        hashes = compute_image_hashes(data)
        meta = {
            "X-Image-Sha256": hashes["sha256"],
            "X-Image-Format": info.format,
        }
        if info.width and info.height:
            meta["X-Image-Dimensions"] = f"{info.width}x{info.height}"
        return data, media_type, meta, "", 200

    session = _mp_resolve('ConfiguredSession', ConfiguredSession)()
    try:
        proxy_active = _has_active_proxy(session)
        valid_url, val_err = _validate_preview_url(cleaned, allow_proxy_host=proxy_active)
        if valid_url is None:
            return None, "", {}, val_err or "Invalid preview URL.", 400

        session.verify = verify_ssl
        if verify_ssl is False:
            suppress_insecure_ssl_warnings()
        headers = {
            "User-Agent": (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                "AppleWebKit/537.36 (KHTML, like Gecko) SOCLens-BrandPreview/1.0"
            ),
            "Accept": "image/avif,image/webp,image/png,image/svg+xml,image/*,*/*;q=0.8",
        }

        current_url = valid_url
        resp: Any = None
        for _hop in range(4):
            resp = session.get(
                current_url,
                headers=headers,
                timeout=8.0,
                verify=verify_ssl,
                stream=True,
                allow_redirects=False,
            )
            status = int(getattr(resp, "status_code", 200) or 200)
            if status in (301, 302, 303, 307, 308):
                loc = str(getattr(resp, "headers", {}).get("Location") or getattr(resp, "headers", {}).get("location") or "").strip()
                try:
                    resp.close()
                except Exception:
                    pass
                if not loc:
                    return None, "", {}, "Upstream returned empty redirect location.", 502
                next_url = urljoin(current_url, loc)
                validated_next, next_err = _validate_preview_url(
                    next_url,
                    allow_proxy_host=proxy_active,
                )
                if validated_next is None:
                    return None, "", {}, next_err or "Redirect target blocked.", 400
                current_url = validated_next
                continue
            break
        else:
            return None, "", {}, "Too many redirects while fetching brand logo preview.", 502

        if resp is None:
            return None, "", {}, "Failed to fetch brand logo preview.", 502

        try:
            status = int(getattr(resp, "status_code", 200) or 200)
            if status >= 400:
                return None, "", {}, f"Upstream returned HTTP {status} for logo preview.", 502

            fetched_bytes, read_err = _read_response_bytes(resp, _PREVIEW_MAX_BYTES)
        finally:
            try:
                resp.close()
            except Exception:
                pass

        if fetched_bytes is None:
            return None, "", {}, read_err or "Empty response while reading logo preview.", 502

        info = parse_image_info(fetched_bytes)
        if info is None or info.format not in _PREVIEW_FORMAT_MEDIA_TYPES:
            return None, "", {}, "Target file did not validate as a supported image format.", 415

        media_type = _PREVIEW_FORMAT_MEDIA_TYPES[info.format]
        hashes = compute_image_hashes(fetched_bytes)
        meta = {
            "X-Image-Sha256": hashes["sha256"],
            "X-Image-Format": info.format,
        }
        if info.width and info.height:
            meta["X-Image-Dimensions"] = f"{info.width}x{info.height}"

        with _PREVIEW_CACHE_LOCK:
            _BRAND_PREVIEW_CACHE[cache_key] = (time.monotonic(), fetched_bytes, media_type, meta)
            while len(_BRAND_PREVIEW_CACHE) > _PREVIEW_CACHE_MAX:
                _BRAND_PREVIEW_CACHE.popitem(last=False)

        return fetched_bytes, media_type, meta, "", 200
    except Exception as exc:
        logger.debug("Brand logo preview fetch failed for %s: %s", cleaned, exc)
        return None, "", {}, str(redact_web_payload(str(exc))), 502
    finally:
        try:
            session.close()
        except Exception:
            pass


async def admin_brand_logo_preview_endpoint(request: Request) -> Response:
    runtime: WebRuntimeState = request.app.state.runtime
    denied = _require_tier2(request)
    if denied is not None:
        return denied

    target_url = str(request.query_params.get("url") or "").strip()
    if not target_url:
        return JSONResponse({"ok": False, "error": "url query parameter is required."}, status_code=400)

    def _run() -> tuple[bytes | None, str, dict[str, str], str, int]:
        return _fetch_brand_logo_preview_bytes(
            target_url,
            verify_ssl=runtime.get_effective_verify_ssl(),
        )

    img_bytes, media_type, meta, err_msg, status_code = await anyio.to_thread.run_sync(_run)
    if img_bytes is None:
        return JSONResponse({"ok": False, "error": err_msg}, status_code=status_code)

    headers = {
        "Cache-Control": "private, max-age=300",
        "X-Content-Type-Options": "nosniff",
        "Content-Security-Policy": "default-src 'none'; sandbox",
        **meta,
    }
    return Response(content=img_bytes, status_code=200, media_type=media_type, headers=headers)
