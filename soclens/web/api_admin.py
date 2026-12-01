"""Admin-only (--admin) web endpoints for Dashboard, Watchlists, Brand Logos, Sigma, and Bundle."""

from __future__ import annotations

import glob
import ipaddress
import json
import logging
import math
import os
import platform
import re
import socket
import tempfile
import threading
import time
from collections import OrderedDict
from dataclasses import asdict, replace
from pathlib import Path
from typing import Any
from urllib.parse import quote, urljoin, urlparse

import anyio
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

from soclens.agent_tools import READONLY_TOOL_NAMES
from soclens.alert_cache import (
    ALL_CACHE_SOURCES,
    FAST_POLL_WINDOW_SECONDS,
    MAX_ALERT_CACHE_DAYS,
    entry_covered_seconds,
    entry_covered_timeframe,
    format_cache_age,
    get_source_fast_poll_seconds,
    get_source_refresh_seconds,
)
from soclens.api_access import credential_fingerprint
from soclens.bundler import create_bundle
from soclens.client import (
    LIST_TYPES,
    MAX_ENTITY_TAGS,
    RF_AVAILABLE_ENTITY_TAGS,
    RF_ID_PREFIXES,
    _is_rf_entity_id,
)
from soclens.config import (
    ConfiguredSession,
    format_ssl_verify_status,
    get_local_llm_config,
    get_proxy_summary,
    get_rf_token,
    get_sentinelone_config,
    get_splunk_config,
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
from soclens.research import classify_research_target
from soclens.settings import (
    SETTING_SPECS,
    SETTING_SPECS_BY_KEY,
    get_profile_settings,
    get_settings_storage_info,
)
from soclens.sigma import (
    SIGMA_PIPELINES,
    convert_sigma_rule,
    export_rules_to_splunk,
    load_rules,
    search_rules,
)
from soclens.splunk import SplunkValidator, parse_savedsearches_files
from soclens.splunk_es import (
    SPLUNK_ES_APP,
    SplunkESClient,
    validate_backfill_window,
)
from soclens.web.security import (
    is_request_admin,
    is_request_tier2,
    parse_strict_bool,
    redact_web_payload,
)
from soclens.web.state import WebRuntimeState

logger = logging.getLogger("soclens.web")
_RF_AVAILABLE_TAGS_SET: frozenset[str] = frozenset(RF_AVAILABLE_ENTITY_TAGS)
_SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_ANNOTATION_URL_RE = re.compile(r"\(URL:\s*(https?://[^\s)]+)\)", re.IGNORECASE)
_PREVIEW_FORMAT_MEDIA_TYPES: dict[str, str] = {
    "PNG": "image/png",
    "JPEG": "image/jpeg",
    "GIF": "image/gif",
    "WEBP": "image/webp",
    "ICO": "image/x-icon",
    "BMP": "image/bmp",
    "SVG": "image/svg+xml",
}
_PREVIEW_MAX_BYTES = 5 * 1024 * 1024
_PREVIEW_CACHE_MAX = 64
_PREVIEW_CACHE_TTL_S = 300.0
_PREVIEW_CACHE_LOCK = threading.Lock()
_BRAND_PREVIEW_CACHE: OrderedDict[tuple[str, str], tuple[float, bytes, str, dict[str, str]]] = (
    OrderedDict()
)
_API_SURFACES: tuple[tuple[str, str, str, str], ...] = (
    ("Lists & Watchlists", "/list/*", "X-RFToken", "Watchlists / watchlist CLI"),
    ("Entity Match & Lookup", "/entity-match/*", "X-RFToken", "Threat Research / rf entity-match"),
    ("Connect API v2 & Extensions", "/v2/{type}/*", "X-RFToken", "Threat Research / rf lookup,extension"),
    ("SOAR API v3", "/soar/v3/*", "X-RFToken", "Queue & Research / rf enrich,triage"),
    ("Detection Rules", "/detection-rule/*", "X-RFToken", "Admin Sigma & Research / research rules"),
    ("Playbook Alerts", "/playbook-alert/*", "X-RFToken", "Unified Queue / rf playbook-alerts"),
    ("Alerts v3 & v2", "/alert/{v3,v2/rule,v2/update}", "X-RFToken", "Unified Queue / rf alerts"),
    ("Cases", "/case/*", "X-RFToken", "Threat Research / rf cases"),
    ("Sandbox v0", "sandbox.recordedfuture.com/api/v0", "Authorization: Bearer", "Threat Research / research sandbox"),
    ("Links Graph", "/links/*", "X-RFToken", "Threat Research / research links"),
    ("Analyst Notes", "/analyst-note/*", "X-RFToken", "Threat Research / research notes"),
    ("Threat Maps & Actors", "/threat/*", "X-RFToken", "Threat Research / research actors"),
    ("Malware Intelligence", "/malware-intelligence/v1/*", "X-RFToken", "Threat Research / research malware"),
    ("Risk History & Active Rules", "/risk/*", "X-RFToken", "Threat Research / research risk"),
    ("Identity Intelligence", "/identity/*", "X-RFToken", "Threat Research / research identity"),
    ("Collective Insights", "/collective-insights/*", "X-RFToken", "Threat Research / research collective-insights"),
    ("Fusion v3", "/fusion/v3/*", "X-RFToken", "Threat Research / research fusion"),
    ("Autonomous Threat Ops (ATO)", "/autonomous-threat-operations/v1/*", "X-RFToken", "Threat Research / research ato"),
    ("STIX / TAXII 2.1", "/taxii2/*", "Basic :token", "Threat Research / research taxii2"),
    ("Attack Surface Intel (ASI)", "api.securitytrails.com/v2/*", "apikey", "Threat Research / research asi"),
    ("Payment Fraud Intel (PFI)", "pfi.regemini.com/api/v1/*", "X-RFToken", "Threat Research / research pfi"),
    ("RiskRecon", "api.riskrecon.com/v1/*", "Authorization: Bearer", "Threat Research / research riskrecon"),
)
_ES_DETECTION_SENSITIVE_KEYS: frozenset[str] = frozenset(
    {
        "disabled",
        "is_scheduled",
        "action.notable",
        "action.risk",
        "action.test_notable",
        "action.test_risk",
        "action.correlationsearch.enabled",
    }
)


def _validate_brand_hash_inputs(
    entity: str,
    entity_id: str,
    entity_type: str,
) -> str | None:
    clean_type = str(entity_type or "").strip()
    if clean_type and clean_type.lower() != "hash":
        return "Recorded Future 'brand' watchlists accept Hash entities only."
    candidates = [v.strip() for v in (entity, entity_id) if str(v or "").strip()]
    if not candidates:
        return "Recorded Future 'brand' watchlists accept valid SHA-256 Hash entities only."
    for raw_val in candidates:
        digest = raw_val[5:].strip() if raw_val.lower().startswith("hash:") else raw_val
        if not _SHA256_HEX_RE.fullmatch(digest):
            return "Recorded Future 'brand' watchlists accept valid SHA-256 Hash entities only."
    return None


def _validate_company_watchlist_tags(
    raw_tags: Any,
    *,
    list_type: str,
) -> tuple[list[str] | None, str | None]:
    if raw_tags is None:
        return None, None
    if list_type != "company":
        return None, "Entity tag replacement is supported exclusively on 'company' watchlists."
    if not isinstance(raw_tags, list):
        return None, "tags must be a JSON array of tag slugs."
    clean_tags: list[str] = []
    for raw_tag in raw_tags:
        if not isinstance(raw_tag, str) or not raw_tag.strip():
            return None, "Each Recorded Future company entity tag must be a non-empty string."
        clean_tags.append(raw_tag.strip())
    if len(clean_tags) > MAX_ENTITY_TAGS:
        return (
            None,
            f"Recorded Future allows at most {MAX_ENTITY_TAGS} tags per entity (got {len(clean_tags)}).",
        )
    invalid_tags = [t for t in clean_tags if t not in _RF_AVAILABLE_TAGS_SET]
    if invalid_tags:
        return (
            None,
            f"Unsupported Recorded Future company entity tag(s): {', '.join(invalid_tags)}",
        )
    return clean_tags, None


def _resolve_safe_admin_output_path(
    base_dir: Path,
    raw_output: Any,
    *,
    default_name: str,
    workspace_dir: Path | None = None,
) -> Path:
    if raw_output is None or raw_output == "":
        out_name = default_name
    else:
        raw_str = str(raw_output).strip()
        if not raw_str:
            raise ValueError("Invalid output_path: must not be blank.")
        if "\x00" in raw_str:
            raise ValueError("Invalid output_path: null byte is not permitted.")
        if raw_str in (".", "..") or "/" in raw_str or "\\" in raw_str:
            raise ValueError("Invalid output_path: must be a filename within the target directory.")
        candidate_path = Path(raw_str)
        if candidate_path.is_absolute() or candidate_path.name in ("", ".", ".."):
            raise ValueError("Invalid output_path: must be a filename within the target directory.")
        out_name = candidate_path.name

    if base_dir.is_symlink():
        raise ValueError("Invalid output_path: target directory cannot be a symlink.")
    resolved_base = base_dir.resolve()
    if workspace_dir is not None:
        ws_root = workspace_dir.resolve()
        if not resolved_base.is_relative_to(ws_root):
            raise ValueError("Invalid output_path: target directory escapes workspace directory.")
    raw_out = resolved_base / out_name
    if raw_out.is_symlink():
        raise ValueError("Invalid output_path: symlinks are not permitted.")
    resolved_out = raw_out.resolve()
    if resolved_out == resolved_base or resolved_out.parent != resolved_base:
        raise ValueError("Invalid output_path: path escapes target directory.")
    return resolved_out


def _atomic_write_text(path: Path, text: str, *, prefix: str) -> None:
    target = path.resolve()
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        prefix=prefix,
        suffix=".tmp",
        dir=str(target.parent),
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as fh:
            fh.write(text)
            fh.flush()
        os.replace(tmp_name, target)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


async def _parse_json_body(request: Request) -> dict[str, Any]:
    raw = await request.body()
    if not raw or not raw.strip():
        return {}
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise ValueError(f"Invalid JSON payload: {exc}") from exc
    if not isinstance(parsed, dict):
        raise ValueError("JSON request body must be an object.")
    return parsed


def _require_admin(request: Request) -> JSONResponse | None:
    if not is_request_admin(request):
        return JSONResponse(
            {"ok": False, "error": "Admin mode (--admin or admin password unlock) is required for this endpoint."},
            status_code=403,
        )
    return None


def _require_tier2(request: Request) -> JSONResponse | None:
    if not is_request_tier2(request):
        return JSONResponse(
            {"ok": False, "error": "Tier 2 or Admin mode is required for this endpoint."},
            status_code=403,
        )
    return None


async def admin_dashboard_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    denied = _require_admin(request)
    if denied is not None:
        return denied

    if request.method.upper() == "POST":
        try:
            body = await _parse_json_body(request)
        except ValueError as exc:
            return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)
        action = str(body.get("action") or "").strip()
        try:
            body_dry_run = parse_strict_bool(body.get("dry_run"), field_name="dry_run", default=False)
        except ValueError as exc:
            return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)
        effective_dry_run = runtime.dry_run or body_dry_run

        if action == "toggle_ssl":
            try:
                confirmed = parse_strict_bool(
                    body.get("double_confirmed"), field_name="double_confirmed", default=False
                )
                insecure = parse_strict_bool(body.get("insecure"), field_name="insecure", default=False)
            except ValueError as exc:
                return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)
            if not confirmed:
                return JSONResponse({"ok": False, "error": "Double confirmation required."}, status_code=400)
            resolved = runtime.set_insecure_ssl(insecure)
            return JSONResponse({"ok": True, "verify_ssl": resolved})
        if action == "check_splunk":
            def _check_sp() -> dict[str, Any]:
                cfg = get_splunk_config(
                    verify_ssl=runtime._resolve_runtime_verify_ssl_override(force_insecure_only=True),
                    required=False,
                )
                if not cfg.has_auth:
                    return {"ok": False, "error": "Splunk is not configured."}
                ok = SplunkValidator(
                    host=cfg.host,
                    token=cfg.token,
                    username=cfg.username,
                    password=cfg.password,
                    app=cfg.app,
                    verify_ssl=cfg.verify_ssl,
                ).check_connection()
                return {"ok": bool(ok)}
            return JSONResponse(await anyio.to_thread.run_sync(_check_sp))
        if action == "set_dry_run":
            raw_enabled = (
                body["enabled"]
                if ("enabled" in body and body.get("enabled") is not None)
                else body.get("dry_run")
            )
            try:
                enabled = parse_strict_bool(raw_enabled, field_name="enabled", default=False)
            except ValueError as exc:
                return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)
            new_state = await anyio.to_thread.run_sync(lambda: runtime.set_dry_run(enabled))
            return JSONResponse({"ok": True, "action": "set_dry_run", "dry_run": new_state})
        if action == "prune_expired":
            raw_days = body.get("retention_days")
            retention_days: int | None = None
            if raw_days is not None and str(raw_days).strip() != "":
                try:
                    if isinstance(raw_days, bool):
                        raise ValueError("Boolean is not valid")
                    retention_days = max(1, int(raw_days))
                except (TypeError, ValueError):
                    return JSONResponse({"ok": False, "error": "retention_days must be a positive integer."}, status_code=400)
            if effective_dry_run:
                return JSONResponse(
                    {
                        "ok": True,
                        "dry_run": True,
                        "action": "prune_expired",
                        "retention_days": retention_days,
                    }
                )

            def _prune() -> dict[str, Any]:
                pruned = runtime.storage.prune_expired(retention_days=retention_days)
                return {"ok": True, "action": "prune_expired", "pruned": pruned}

            return JSONResponse(await anyio.to_thread.run_sync(_prune))
        if action == "clear_cache":
            source = str(body.get("source") or "").strip() or None
            if effective_dry_run:
                return JSONResponse(
                    {
                        "ok": True,
                        "dry_run": True,
                        "action": "clear_cache",
                        "source": source or "all",
                    }
                )

            def _clear() -> dict[str, Any]:
                runtime.alert_cache.clear(source=source)
                return {"ok": True, "action": "clear_cache", "source": source or "all"}

            return JSONResponse(await anyio.to_thread.run_sync(_clear))
        return JSONResponse({"ok": False, "error": f"Unknown dashboard action: {action}"}, status_code=400)

    def _collect() -> dict[str, Any]:
        err_log_path = runtime.workspace_dir / "logs" / "rf_api_errors.jsonl"
        errors: list[dict[str, Any]] = []
        if err_log_path.is_file():
            try:
                for line in err_log_path.read_text(encoding="utf-8").splitlines()[-200:]:
                    if line.strip():
                        errors.append(json.loads(line))
            except Exception:
                pass
        wh_dir = runtime.workspace_dir / "wheelhouse"
        wheel_count = len(list(wh_dir.glob("*.whl"))) if wh_dir.is_dir() else 0
        s1_cfg = get_sentinelone_config(required=False)
        sp_cfg = get_splunk_config(required=False)
        llm_cfg = get_local_llm_config()
        st_info = get_settings_storage_info()
        api_snap = runtime.api_access.snapshot()
        api_denials = {k: v for k, v in api_snap.items() if isinstance(v, dict) and v.get("status") == "denied"}
        cache_ages: dict[str, str] = {}
        for src_name in ALL_CACHE_SOURCES:
            cache_entry = runtime.alert_cache.get(src_name)
            if cache_entry is not None:
                cache_ages[src_name] = cache_entry.age_label()
        try:
            count_fn = getattr(runtime.ai_audit_store, "count", None)
            audit_count = (
                int(count_fn(limit=500))
                if callable(count_fn)
                else len(runtime.ai_audit_store.query(limit=500))
            )
        except Exception:
            audit_count = 0
        return redact_web_payload(
            {
                "ok": True,
                "dry_run": runtime.dry_run,
                "diagnostics": {
                    "python_version": platform.python_version(),
                    "platform": platform.platform(),
                    "workspace_dir": str(runtime.workspace_dir),
                    "storage_dialect": runtime.storage.dialect,
                    "storage_ok": runtime.storage_error is None,
                    "storage_error": runtime.storage_error,
                    "rf_configured": bool(get_rf_token(required=False)),
                    "splunk_configured": bool(sp_cfg.has_auth),
                    "sentinelone_configured": bool(s1_cfg.has_auth),
                    "llm_provider": llm_cfg.provider,
                    "llm_model": llm_cfg.model,
                    "ssl_status": format_ssl_verify_status(runtime.get_effective_verify_ssl()),
                    "proxy_summary": get_proxy_summary(),
                    "settings_path": str(st_info.get("path") or ""),
                    "wheelhouse_wheels": wheel_count,
                },
                "api_surfaces": [
                    {"family": f, "endpoint": e, "auth": a, "surface": s}
                    for f, e, a, s in _API_SURFACES
                ],
                "api_errors": list(reversed(errors)),
                "api_access_denials": api_denials,
                "alert_cache_ages": cache_ages,
                "audit_count": audit_count,
                "cluster_status": _collect_cluster_status(runtime),
            }
        )

    return JSONResponse(await anyio.to_thread.run_sync(_collect))


def _resolve_watchlist_entity_ref(
    entity: str,
    entity_type: str,
    *,
    entity_id: str = "",
) -> tuple[str | None, str, bool | None]:
    if entity_id:
        return entity_type or None, entity_id, True
    resolved_type: str | None = entity_type or None
    use_id: bool | None = None
    if resolved_type is None:
        low_ent = entity.lower()
        if not low_ent.startswith(("http://", "https://")) and low_ent.startswith(RF_ID_PREFIXES):
            use_id = True
        else:
            target_info = classify_research_target(entity)
            if target_info.rf_type:
                resolved_type = target_info.rf_type
                use_id = False
            elif _is_rf_entity_id("", entity):
                use_id = True
            else:
                resolved_type = "InternetDomainName"
    return resolved_type, entity, use_id


def _extract_watchlist_type(obj: Any) -> str:
    if not isinstance(obj, dict):
        return ""
    raw_type = obj.get("type")
    if not raw_type and isinstance(obj.get("data"), dict):
        raw_type = obj["data"].get("type")
    return str(raw_type or "").strip().lower()


def _resolve_watchlist_type(
    rf: Any,
    body: dict[str, Any],
    list_id: str,
    *,
    runtime: WebRuntimeState | None = None,
) -> str:
    explicit = str(body.get("list_type") or "").strip().lower()
    authoritative = ""
    last_exc: Exception | None = None
    if list_id:
        try:
            info = rf.get_list_info(list_id)
            authoritative = _extract_watchlist_type(info)
        except Exception as exc:
            last_exc = exc
            authoritative = ""

        if not authoritative:
            try:
                try:
                    all_lists = rf.get_watchlists(include_all_types=True)
                except TypeError:
                    all_lists = rf.get_watchlists()
                if isinstance(all_lists, list):
                    for entry in all_lists:
                        if not isinstance(entry, dict):
                            continue
                        entry_id = str(entry.get("id") or "").strip()
                        if not entry_id and isinstance(entry.get("data"), dict):
                            entry_id = str(entry["data"].get("id") or "").strip()
                        if entry_id == list_id:
                            authoritative = _extract_watchlist_type(entry)
                            if authoritative:
                                break
            except Exception as exc:
                last_exc = exc
                authoritative = ""

    if authoritative:
        if explicit and explicit != authoritative:
            raise ValueError(
                f"Provided list_type '{explicit}' conflicts with authoritative watchlist type '{authoritative}'."
            )
        return authoritative

    if last_exc is not None and runtime is not None:
        runtime.record_service_access_denial(
            "recorded_future", last_exc, capability="watchlists"
        )
    return ""


async def admin_watchlists_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    denied = _require_tier2(request)
    if denied is not None:
        return denied

    if request.method.upper() == "GET":
        list_id = str(request.query_params.get("list_id") or "").strip()
        req_list_type = str(request.query_params.get("list_type") or "").strip().lower()

        def _get() -> tuple[dict[str, Any], int]:
            rf = runtime.get_rf_client()
            if rf is None:
                return {
                    "ok": True,
                    "configured": False,
                    "lists": [],
                    "entities": [],
                    "text_entries": [],
                    "list_types": list(LIST_TYPES),
                    "available_company_tags": list(RF_AVAILABLE_ENTITY_TAGS),
                    "max_entity_tags": MAX_ENTITY_TAGS,
                }, 200
            try:
                if list_id:
                    info: dict[str, Any] = {}
                    status_obj: dict[str, Any] = {}
                    try:
                        raw_info = rf.get_list_info(list_id)
                        if isinstance(raw_info, dict):
                            info = raw_info
                    except Exception as info_exc:
                        runtime.record_service_access_denial(
                            "recorded_future", info_exc, capability="watchlists"
                        )
                        info = {}
                    try:
                        raw_status = rf.get_list_status(list_id)
                        if isinstance(raw_status, dict):
                            status_obj = raw_status
                    except Exception as status_exc:
                        runtime.record_service_access_denial(
                            "recorded_future", status_exc, capability="watchlists"
                        )
                        status_obj = {}

                    raw_info_type = info.get("type")
                    if not raw_info_type and isinstance(info.get("data"), dict):
                        raw_info_type = info["data"].get("type")
                    info_type = str(raw_info_type or "").strip().lower()
                    list_type = info_type or req_list_type
                    entities: list[dict[str, Any]] = []
                    text_entries: list[str] = []
                    if list_type == "text":
                        text_entries = rf.get_text_entries(list_id)
                    elif list_type == "company":
                        try:
                            entities = rf.get_entities_with_tags(list_id)
                        except Exception:
                            entities = rf.get_watchlist_entities(list_id)
                    else:
                        entities = rf.get_watchlist_entities(list_id)

                    return {
                        "ok": True,
                        "configured": True,
                        "list_id": list_id,
                        "list_type": list_type,
                        "info": redact_web_payload(info),
                        "status": redact_web_payload(status_obj),
                        "entities": redact_web_payload(entities),
                        "text_entries": redact_web_payload(text_entries),
                        "read_only": list_type == "text",
                        "available_company_tags": list(RF_AVAILABLE_ENTITY_TAGS),
                        "max_entity_tags": MAX_ENTITY_TAGS,
                    }, 200
                lists = rf.get_watchlists(include_all_types=True)
                return {
                    "ok": True,
                    "configured": True,
                    "lists": redact_web_payload(lists),
                    "list_types": list(LIST_TYPES),
                    "available_company_tags": list(RF_AVAILABLE_ENTITY_TAGS),
                    "max_entity_tags": MAX_ENTITY_TAGS,
                }, 200
            except Exception as exc:
                runtime.record_service_access_denial(
                    "recorded_future", exc, capability="watchlists"
                )
                return {"ok": False, "error": str(redact_web_payload(str(exc)))}, 400

        payload, status = await anyio.to_thread.run_sync(_get)
        return JSONResponse(payload, status_code=status)

    try:
        body = await _parse_json_body(request)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    action = str(body.get("action") or "").strip()
    try:
        body_dry_run = parse_strict_bool(body.get("dry_run"), field_name="dry_run", default=False)
        double_confirmed = parse_strict_bool(
            body.get("double_confirmed"), field_name="double_confirmed", default=False
        )
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)
    effective_dry_run = runtime.dry_run or body_dry_run

    def _post() -> tuple[dict[str, Any], int]:
        is_mutating = action in (
            "create_list",
            "add_entity",
            "bulk_annotate",
            "remove_entity",
            "bulk_remove",
            "replace_tags",
        )
        rf = runtime.get_personal_rf_client() if is_mutating else runtime.get_rf_client()
        if rf is None:
            if is_mutating:
                return runtime.describe_missing_personal_credential_payload(
                    "Recorded Future", service="recorded_future"
                ), 400
            return {"ok": False, "error": "Recorded Future token is not configured."}, 400
        try:
            if action == "match_entity":
                name = str(body.get("name") or body.get("query") or "").strip()
                if not name:
                    return {"ok": False, "error": "Entity search name is required."}, 400
                raw_types = body.get("entity_types") or body.get("types")
                entity_types = (
                    [str(t).strip() for t in raw_types if str(t).strip()]
                    if isinstance(raw_types, list)
                    else None
                )
                try:
                    limit_val = max(1, min(int(body.get("limit") or 10), 50))
                except (TypeError, ValueError):
                    limit_val = 10
                matches = rf.entity_match(name, entity_types=entity_types, limit=limit_val)
                return {"ok": True, "matches": redact_web_payload(matches)}, 200

            if action == "dns_check":
                list_id = str(body.get("list_id") or "").strip()
                if not list_id:
                    return {"ok": False, "error": "list_id is required for dns_check."}, 400
                include_tagged = parse_strict_bool(
                    body.get("include_tagged"), field_name="include_tagged", default=False
                )
                entities = rf.get_watchlist_entities(list_id)
                live_domains: list[dict[str, Any]] = []
                non_resolving: list[dict[str, Any]] = []
                skipped = 0
                for entry in entities:
                    if not isinstance(entry, dict):
                        continue
                    ent = entry.get("entity") or {}
                    if not isinstance(ent, dict):
                        continue
                    ent_type = str(ent.get("type") or "").strip()
                    if ent_type and ent_type.lower() != "internetdomainname":
                        continue
                    dom_name = str(ent.get("name") or "").strip()
                    ent_id = str(ent.get("id") or "").strip()
                    if not dom_name and ent_id.lower().startswith("idn:"):
                        dom_name = ent_id[4:]
                    if not dom_name:
                        continue
                    ctx = entry.get("context") or {}
                    ann = str(ctx.get("annotation") or "") if isinstance(ctx, dict) else ""
                    if not include_tagged and "[noninternet]" in ann.lower():
                        skipped += 1
                        continue
                    try:
                        ip_addr = socket.gethostbyname(dom_name)
                        if ip_addr in ("127.0.0.1", "0.0.0.0") or ip_addr.startswith("127."):
                            non_resolving.append(
                                {"id": ent_id, "name": dom_name, "reason": f"sinkhole:{ip_addr}"}
                            )
                        else:
                            live_domains.append({"id": ent_id, "name": dom_name, "ip": ip_addr})
                    except socket.gaierror as exc:
                        non_resolving.append({"id": ent_id, "name": dom_name, "reason": str(exc)})
                return {
                    "ok": True,
                    "list_id": list_id,
                    "live": redact_web_payload(live_domains),
                    "non_resolving": redact_web_payload(non_resolving),
                    "skipped_already_tagged": skipped,
                    "candidates_for_noninternet_annotation": [d["name"] for d in non_resolving],
                }, 200

            if action == "create_list":
                name = str(body.get("name") or "").strip()
                list_type_arg = str(body.get("list_type") or "entity").strip() or "entity"
                if not name:
                    return {"ok": False, "error": "Watchlist name is required."}, 400
                if not effective_dry_run and not double_confirmed:
                    return {"ok": False, "error": "Double confirmation is required for watchlist mutations."}, 400
                if effective_dry_run:
                    return {
                        "ok": True,
                        "dry_run": True,
                        "action": action,
                        "planned": {"name": name, "type": list_type_arg},
                        "message": "Dry-run: watchlist mutation skipped.",
                    }, 200
                res = rf.create_list(name, list_type_arg)
                return {"ok": True, "result": redact_web_payload(res)}, 200

            list_id = str(body.get("list_id") or "").strip()
            if not list_id:
                return {"ok": False, "error": "list_id is required."}, 400

            if action not in (
                "add_entity",
                "bulk_annotate",
                "remove_entity",
                "bulk_remove",
                "replace_tags",
            ):
                return {"ok": False, "error": f"Unknown watchlist action: {action}"}, 400

            list_type = _resolve_watchlist_type(rf, body, list_id, runtime=runtime)
            if not list_type:
                return {
                    "ok": False,
                    "error": (
                        f"Unable to determine authoritative watchlist type for '{list_id}'; "
                        "refusing mutating watchlist action."
                    ),
                }, 400
            if list_type == "text":
                return {
                    "ok": False,
                    "error": "Recorded Future 'text' watchlists are read-only via API.",
                }, 400

            if action == "add_entity":
                entity = str(body.get("entity") or "").strip()
                entity_id = str(body.get("entity_id") or "").strip()
                entity_type = str(body.get("entity_type") or "").strip()
                if not entity and not entity_id:
                    return {"ok": False, "error": "list_id and entity are required."}, 400
                if list_type == "brand":
                    brand_err = _validate_brand_hash_inputs(entity, entity_id, entity_type)
                    if brand_err:
                        return {"ok": False, "error": brand_err}, 400
                add_ctx: dict[str, Any] | None = None
                if isinstance(body.get("context"), dict):
                    add_ctx = dict(body["context"])
                elif "annotation" in body and body.get("annotation") is not None:
                    add_ctx = {"annotation": str(body["annotation"])}
                raw_body_tags = body.get("tags")
                raw_ctx_tags = add_ctx.get("tags") if isinstance(add_ctx, dict) else None
                valid_tags: list[str] | None = None
                for candidate_tags in (raw_body_tags, raw_ctx_tags):
                    if candidate_tags is not None:
                        parsed_tags, tag_err = _validate_company_watchlist_tags(
                            candidate_tags, list_type=list_type
                        )
                        if tag_err:
                            return {"ok": False, "error": tag_err}, 400
                        valid_tags = parsed_tags
                if not effective_dry_run and not double_confirmed:
                    return {"ok": False, "error": "Double confirmation is required for watchlist mutations."}, 400
                resolved_type, target_val, use_id = _resolve_watchlist_entity_ref(
                    entity, entity_type, entity_id=entity_id
                )
                if effective_dry_run:
                    planned_payload: dict[str, Any] = {
                        "list_id": list_id,
                        "entity": target_val,
                        "entity_type": resolved_type,
                        "is_id": use_id,
                        "context": add_ctx,
                    }
                    if valid_tags is not None:
                        planned_payload["tags"] = valid_tags
                    return {
                        "ok": True,
                        "dry_run": True,
                        "action": action,
                        "planned": planned_payload,
                        "message": "Dry-run: watchlist mutation skipped.",
                    }, 200
                res = rf.add_entity(
                    list_id,
                    resolved_type or "",
                    target_val,
                    context=add_ctx,
                    is_id=use_id,
                    resolve=parse_strict_bool(body.get("resolve"), field_name="resolve", default=False),
                )
                if valid_tags is not None:
                    rf.replace_entity_tags(
                        list_id,
                        entity_id or target_val,
                        valid_tags,
                        entity_type=resolved_type,
                        validate_tags=True,
                    )
                return {"ok": True, "result": redact_web_payload(res)}, 200

            if action == "bulk_annotate":
                raw_items = body.get("items")
                if not isinstance(raw_items, list) or not raw_items:
                    return {"ok": False, "error": "items list is required for bulk_annotate."}, 400
                _, top_tag_err = _validate_company_watchlist_tags(
                    body.get("tags"), list_type=list_type
                )
                if top_tag_err:
                    return {"ok": False, "error": top_tag_err}, 400
                item_tags_by_idx: dict[int, list[str]] = {}
                for idx, item in enumerate(raw_items):
                    if not isinstance(item, dict):
                        continue
                    ent_id = str(item.get("entity_id") or "").strip()
                    ent_val = str(item.get("entity") or "").strip()
                    ent_type = str(item.get("entity_type") or "").strip()
                    if list_type == "brand" and (ent_id or ent_val or ent_type):
                        brand_err = _validate_brand_hash_inputs(ent_val, ent_id, ent_type)
                        if brand_err:
                            return {"ok": False, "error": brand_err}, 400
                    raw_item_ctx = item.get("context")
                    for candidate_tags in (
                        item.get("tags"),
                        raw_item_ctx.get("tags") if isinstance(raw_item_ctx, dict) else None,
                    ):
                        if candidate_tags is not None:
                            parsed_tags, tag_err = _validate_company_watchlist_tags(
                                candidate_tags, list_type=list_type
                            )
                            if tag_err:
                                return {"ok": False, "error": tag_err}, 400
                            if parsed_tags is not None:
                                item_tags_by_idx[idx] = parsed_tags
                if not effective_dry_run and not double_confirmed:
                    return {"ok": False, "error": "Double confirmation is required for watchlist mutations."}, 400
                if effective_dry_run:
                    return {
                        "ok": True,
                        "dry_run": True,
                        "action": action,
                        "planned": {"list_id": list_id, "count": len(raw_items)},
                        "message": "Dry-run: bulk annotation skipped.",
                    }, 200
                updated_cnt = 0
                errors: list[dict[str, Any]] = []
                for idx, item in enumerate(raw_items):
                    if not isinstance(item, dict):
                        continue
                    ent_id = str(item.get("entity_id") or "").strip()
                    ent_val = str(item.get("entity") or "").strip()
                    ent_type = str(item.get("entity_type") or "").strip()
                    if not ent_id and not ent_val:
                        errors.append({"index": idx, "error": "Missing entity or entity_id."})
                        continue
                    ctx_obj = (
                        dict(item["context"])
                        if isinstance(item.get("context"), dict)
                        else {"annotation": str(item.get("annotation") or "")}
                    )
                    r_type, t_val, u_id = _resolve_watchlist_entity_ref(
                        ent_val, ent_type, entity_id=ent_id
                    )
                    try:
                        rf.add_entity(list_id, r_type or "", t_val, context=ctx_obj, is_id=u_id)
                        if idx in item_tags_by_idx:
                            rf.replace_entity_tags(
                                list_id,
                                ent_id or t_val,
                                item_tags_by_idx[idx],
                                entity_type=r_type,
                                validate_tags=True,
                            )
                        updated_cnt += 1
                    except Exception as exc:
                        errors.append({"index": idx, "entity": t_val, "error": str(redact_web_payload(str(exc)))})
                return {"ok": len(errors) == 0, "updated": updated_cnt, "errors": errors}, 200

            if action == "remove_entity":
                entity = str(body.get("entity") or "").strip()
                entity_id = str(body.get("entity_id") or "").strip()
                entity_type = str(body.get("entity_type") or "").strip()
                if not entity and not entity_id:
                    return {"ok": False, "error": "list_id and entity are required."}, 400
                if not effective_dry_run and not double_confirmed:
                    return {"ok": False, "error": "Double confirmation is required for watchlist mutations."}, 400
                resolved_type, target_val, use_id = _resolve_watchlist_entity_ref(
                    entity, entity_type, entity_id=entity_id
                )
                if effective_dry_run:
                    return {
                        "ok": True,
                        "dry_run": True,
                        "action": action,
                        "planned": {
                            "list_id": list_id,
                            "entity": target_val,
                            "entity_type": resolved_type,
                            "is_id": use_id,
                        },
                        "message": "Dry-run: watchlist mutation skipped.",
                    }, 200
                res = rf.remove_entity(list_id, target_val, resolved_type, is_id=use_id)
                return {"ok": True, "result": redact_web_payload(res)}, 200

            if action == "bulk_remove":
                raw_entities = body.get("entities")
                if not isinstance(raw_entities, list) or not raw_entities:
                    return {"ok": False, "error": "entities list is required for bulk_remove."}, 400
                if not effective_dry_run and not double_confirmed:
                    return {"ok": False, "error": "Double confirmation is required for watchlist mutations."}, 400
                if effective_dry_run:
                    return {
                        "ok": True,
                        "dry_run": True,
                        "action": action,
                        "planned": {"list_id": list_id, "count": len(raw_entities)},
                        "message": "Dry-run: bulk remove skipped.",
                    }, 200
                removed_cnt = 0
                errors = []
                for idx, item in enumerate(raw_entities):
                    if isinstance(item, dict):
                        ent_id = str(item.get("entity_id") or "").strip()
                        ent_val = str(item.get("entity") or "").strip()
                        ent_type = str(item.get("entity_type") or "").strip()
                    else:
                        ent_id = ""
                        ent_val = str(item or "").strip()
                        ent_type = ""
                    if not ent_id and not ent_val:
                        continue
                    r_type, t_val, u_id = _resolve_watchlist_entity_ref(
                        ent_val, ent_type, entity_id=ent_id
                    )
                    try:
                        rf.remove_entity(list_id, t_val, r_type, is_id=u_id)
                        removed_cnt += 1
                    except Exception as exc:
                        errors.append({"index": idx, "entity": t_val, "error": str(redact_web_payload(str(exc)))})
                return {"ok": len(errors) == 0, "removed": removed_cnt, "errors": errors}, 200

            if action == "replace_tags":
                if list_type != "company":
                    return {
                        "ok": False,
                        "error": "Entity tag replacement is supported exclusively on 'company' watchlists.",
                    }, 400
                replace_entity_id = str(body.get("entity_id") or body.get("entity") or "").strip()
                replace_entity_type: str | None = str(body.get("entity_type") or "").strip() or None
                if not replace_entity_id:
                    return {"ok": False, "error": "entity_id is required for replace_tags."}, 400
                raw_tags = body.get("tags")
                if not isinstance(raw_tags, list):
                    return {"ok": False, "error": "tags must be a JSON array of tag slugs."}, 400
                clean_tags = [str(t).strip() for t in raw_tags if str(t).strip()]
                if len(clean_tags) > MAX_ENTITY_TAGS:
                    return {
                        "ok": False,
                        "error": f"Recorded Future allows at most {MAX_ENTITY_TAGS} tags per entity (got {len(clean_tags)}).",
                    }, 400
                invalid_tags = [t for t in clean_tags if t not in _RF_AVAILABLE_TAGS_SET]
                if invalid_tags:
                    return {
                        "ok": False,
                        "error": f"Unsupported Recorded Future company entity tag(s): {', '.join(invalid_tags)}",
                    }, 400
                if not effective_dry_run and not double_confirmed:
                    return {"ok": False, "error": "Double confirmation is required for watchlist mutations."}, 400
                if effective_dry_run:
                    return {
                        "ok": True,
                        "dry_run": True,
                        "action": action,
                        "planned": {"list_id": list_id, "entity": replace_entity_id, "tags": clean_tags},
                        "message": "Dry-run: replace_tags skipped.",
                    }, 200
                res = rf.replace_entity_tags(
                    list_id,
                    replace_entity_id,
                    clean_tags,
                    entity_type=replace_entity_type,
                    validate_tags=True,
                )
                return {"ok": True, "result": redact_web_payload(res)}, 200

            return {"ok": False, "error": f"Unknown watchlist action: {action}"}, 400
        except Exception as exc:
            runtime.record_service_access_denial(
                "recorded_future",
                exc,
                capability="watchlists",
                scope="personal" if is_mutating else "global",
            )
            return {"ok": False, "error": str(redact_web_payload(str(exc)))}, 400

    payload, status = await anyio.to_thread.run_sync(_post)
    return JSONResponse(payload, status_code=status)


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
                ) = calculate_brand_sync_delta(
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
                ok = execute_domain_brand_sync(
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
                ok = validate_domain_brand_sync(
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

    session = ConfiguredSession()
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


async def admin_sigma_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    denied = _require_admin(request)
    if denied is not None:
        return denied

    if request.method.upper() == "GET":
        q = str(request.query_params.get("q") or "").strip()
        refresh = str(request.query_params.get("refresh") or "").lower() in ("1", "true", "yes")

        def _get() -> tuple[dict[str, Any], int]:
            try:
                rf = runtime.get_rf_client() if refresh else None
                rules = load_rules(rf, refresh=refresh, cache_dir=runtime.workspace_dir)
                if q:
                    rules = search_rules(rules, q)
                return {
                    "ok": True,
                    "rules": redact_web_payload(rules[:200]),
                    "total": len(rules),
                    "pipelines": list(SIGMA_PIPELINES),
                }, 200
            except Exception as exc:
                return {"ok": False, "error": str(redact_web_payload(str(exc)))}, 400

        payload, status = await anyio.to_thread.run_sync(_get)
        return JSONResponse(payload, status_code=status)

    try:
        body = await _parse_json_body(request)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    action = str(body.get("action") or "convert").strip()

    def _post() -> tuple[dict[str, Any], int]:
        try:
            if action == "convert":
                rule = body.get("rule")
                if not rule:
                    return {"ok": False, "error": "Rule payload is required."}, 400
                converted = convert_sigma_rule(
                    rule,
                    pipeline=str(body.get("pipeline") or "").strip() or None,
                    default_index=str(body.get("default_index") or "").strip() or None,
                )
                return {"ok": True, "converted": redact_web_payload(converted)}, 200
            if action == "export":
                out_path = _resolve_safe_admin_output_path(
                    runtime.workspace_dir / "reports",
                    body.get("output_path"),
                    default_name="sigma_savedsearches.conf",
                    workspace_dir=runtime.workspace_dir,
                )
                if not parse_strict_bool(
                    body.get("double_confirmed"), field_name="double_confirmed", default=False
                ):
                    return {"ok": False, "error": "Double confirmation required to export Sigma rules."}, 400
                raw_rules = body.get("rules")
                rules: list[dict[str, Any]] = (
                    [r for r in raw_rules if isinstance(r, dict)]
                    if isinstance(raw_rules, list)
                    else []
                )
                if out_path.parent.is_dir():
                    for existing_file in out_path.parent.iterdir():
                        if existing_file.is_symlink() and existing_file.name.startswith(out_path.stem):
                            return {
                                "ok": False,
                                "error": "Invalid output_path: target report directory contains a symlinked output file.",
                            }, 400
                out_path.parent.mkdir(parents=True, exist_ok=True)
                res = export_rules_to_splunk(rules, out_path)
                return {"ok": True, "output_path": str(out_path), "result": redact_web_payload(res)}, 200
            return {"ok": False, "error": f"Unknown sigma action: {action}"}, 400
        except Exception as exc:
            return {"ok": False, "error": str(redact_web_payload(str(exc)))}, 400

    payload, status = await anyio.to_thread.run_sync(_post)
    return JSONResponse(payload, status_code=status)


async def admin_splunk_bundle_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    denied = _require_admin(request)
    if denied is not None:
        return denied

    if request.method.upper() == "GET":
        wh_dir = runtime.workspace_dir / "wheelhouse"
        has_wh = wh_dir.is_dir() and any(wh_dir.glob("*.whl"))
        return JSONResponse(
            {
                "ok": True,
                "workspace_dir": str(runtime.workspace_dir),
                "has_local_wheelhouse": has_wh,
                "platforms": ["current", "all", "pure", "win_amd64", "manylinux2014_x86_64", "macosx_arm64"],
            }
        )

    try:
        body = await _parse_json_body(request)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    action = str(body.get("action") or "validate").strip()

    def _run() -> tuple[dict[str, Any], int]:
        try:
            if action == "build":
                out_path = _resolve_safe_admin_output_path(
                    runtime.workspace_dir / "bundles",
                    body.get("output_path"),
                    default_name="soclens-bundle.zip",
                    workspace_dir=runtime.workspace_dir,
                )
                if not parse_strict_bool(
                    body.get("double_confirmed"), field_name="double_confirmed", default=False
                ):
                    return {"ok": False, "error": "Double confirmation required to build deployment bundle."}, 400
                target_plat = str(body.get("target_platform") or "current").strip()
                plat_arg = None if target_plat == "current" else target_plat
                wheelhouse = parse_strict_bool(
                    body.get("wheelhouse"), field_name="wheelhouse", default=False
                )
                created = create_bundle(
                    runtime.workspace_dir,
                    output_path=out_path,
                    wheelhouse=wheelhouse,
                    target_platform=plat_arg,
                )
                return {"ok": True, "bundle_path": str(created), "size_bytes": created.stat().st_size}, 200

            raw_conf_path = body.get("conf_path")
            conf_pattern = (
                "savedsearches.conf"
                if raw_conf_path is None or raw_conf_path == ""
                else str(raw_conf_path).strip()
            )
            if not conf_pattern or "\x00" in conf_pattern:
                return {"ok": False, "error": "conf_path must stay within workspace directory."}, 400
            if glob.has_magic(conf_pattern):
                return {
                    "ok": False,
                    "error": "conf_path must not contain glob wildcards and must stay within workspace directory.",
                }, 400
            ws_root = runtime.workspace_dir.resolve()
            conf_rel = Path(conf_pattern)
            if conf_rel.is_absolute():
                return {"ok": False, "error": "conf_path must stay within workspace directory."}, 400
            cur_path = ws_root
            for part in conf_rel.parts:
                if part in ("", "."):
                    continue
                cur_path = cur_path / part
                if cur_path.is_symlink():
                    return {
                        "ok": False,
                        "error": "conf_path must stay within workspace directory (symlinks are not permitted).",
                    }, 400
            candidate_conf = (ws_root / conf_rel).resolve()
            if not candidate_conf.is_relative_to(ws_root):
                return {"ok": False, "error": "conf_path must stay within workspace directory."}, 400
            if candidate_conf.is_dir():
                for child_conf in sorted(candidate_conf.glob("*.conf")):
                    if child_conf.is_symlink() or not child_conf.resolve().is_relative_to(ws_root):
                        return {
                            "ok": False,
                            "error": "conf_path must stay within workspace directory (symlinks are not permitted).",
                        }, 400
            searches = parse_savedsearches_files(str(candidate_conf))
            dry_run = (
                parse_strict_bool(body.get("dry_run"), field_name="dry_run", default=True)
                or runtime.dry_run
            )
            if dry_run:
                return {"ok": True, "dry_run": True, "searches": redact_web_payload(searches)}, 200
            cfg = get_splunk_config(
                verify_ssl=runtime._resolve_runtime_verify_ssl_override(force_insecure_only=True),
                required=False,
            )
            if not cfg.has_auth:
                return {"ok": False, "error": "Splunk credentials are not configured."}, 400
            validator = SplunkValidator(
                host=cfg.host,
                token=cfg.token,
                username=cfg.username,
                password=cfg.password,
                app=cfg.app,
                verify_ssl=cfg.verify_ssl,
            )
            earliest = str(body.get("earliest") or "-7d").strip()
            latest = str(body.get("latest") or "now").strip()
            results = [validator.run_single_search(s, earliest, latest) for s in searches]
            return {"ok": True, "results": redact_web_payload(results)}, 200
        except Exception as exc:
            return {"ok": False, "error": str(redact_web_payload(str(exc)))}, 400

    payload, status = await anyio.to_thread.run_sync(_run)
    return JSONResponse(payload, status_code=status)


async def admin_es_detections_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    denied = _require_admin(request)
    if denied is not None:
        return denied

    if request.method.upper() == "GET":
        qp = request.query_params
        app_name = str(qp.get("app") or "-").strip() or "-"
        owner_name = str(qp.get("owner") or "-").strip() or "-"
        q_filter = str(qp.get("q") or "").strip() or None
        target_name = str(qp.get("name") or "").strip() or None
        try:
            count_val = max(1, min(int(qp.get("count") or 250), 1000))
        except ValueError:
            count_val = 250

        def _get() -> tuple[dict[str, Any], int]:
            es = runtime.get_splunk_es_client()
            if es is None:
                return {"ok": True, "configured": False, "detections": []}, 200
            try:
                detections = es.list_es_detections(
                    app=app_name,
                    owner=owner_name,
                    search_filter=q_filter,
                    count=count_val,
                )
                matched_one = None
                if target_name:
                    matched_one = next(
                        (d for d in detections if str(d.get("name") or "") == target_name),
                        None,
                    )
                return {
                    "ok": True,
                    "configured": True,
                    "detections": redact_web_payload(detections),
                    "detection": redact_web_payload(matched_one) if matched_one is not None else None,
                    "total": len(detections),
                }, 200
            except Exception as exc:
                runtime.record_service_access_denial(
                    "splunk_es", exc, capability="splunk_es"
                )
                return {"ok": False, "error": str(redact_web_payload(str(exc)))}, 400

        payload, status = await anyio.to_thread.run_sync(_get)
        return JSONResponse(payload, status_code=status)

    try:
        body = await _parse_json_body(request)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    action = str(body.get("action") or "").strip()
    name = str(body.get("name") or "").strip()
    app_name = str(body.get("app") or SPLUNK_ES_APP).strip() or SPLUNK_ES_APP
    owner_name = str(body.get("owner") or "nobody").strip() or "nobody"
    try:
        body_dry_run = parse_strict_bool(body.get("dry_run"), field_name="dry_run", default=False)
        double_confirmed = parse_strict_bool(
            body.get("double_confirmed"), field_name="double_confirmed", default=False
        )
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)
    effective_dry_run = runtime.dry_run or body_dry_run

    if not action:
        return JSONResponse({"ok": False, "error": "ES detections action is required."}, status_code=400)
    if not name:
        return JSONResponse({"ok": False, "error": "Detection name is required."}, status_code=400)
    if app_name == "-" or owner_name == "-":
        return JSONResponse(
            {
                "ok": False,
                "error": "Concrete Splunk app and owner (e.g. 'nobody') are required for detection mutations.",
            },
            status_code=400,
        )

    q_owner = quote(owner_name, safe="")
    q_app = quote(app_name, safe="")
    q_name = quote(name, safe="")

    if action == "set_mode":
        mode = str(body.get("mode") or "").strip()
        if mode not in ("On", "Testing", "Off"):
            return JSONResponse(
                {"ok": False, "error": f"Invalid operational mode {mode!r}; expected On, Testing, or Off."},
                status_code=400,
            )
        if mode in ("On", "Off") and not effective_dry_run and not double_confirmed:
            return JSONResponse(
                {
                    "ok": False,
                    "error": f"Double confirmation is required to set detection mode to {mode!r}.",
                },
                status_code=400,
            )
        endpoint = f"/servicesNS/{q_owner}/{q_app}/saved/searches/{q_name}?output_mode=json"
        if effective_dry_run:
            return JSONResponse(
                redact_web_payload(
                    {
                        "ok": True,
                        "dry_run": True,
                        "action": action,
                        "method": "POST",
                        "endpoint": endpoint,
                        "name": name,
                        "mode": mode,
                        "app": app_name,
                        "owner": owner_name,
                    }
                )
            )
    elif action == "update":
        raw_fields = body.get("fields")
        if not isinstance(raw_fields, dict) or not raw_fields:
            return JSONResponse({"ok": False, "error": "fields object is required for update."}, status_code=400)
        try:
            form_data = SplunkESClient._normalize_detection_fields(raw_fields)
        except ValueError as exc:
            return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)
        if not form_data:
            return JSONResponse({"ok": False, "error": "No valid fields provided to update."}, status_code=400)
        sensitive_hit = any(
            k.strip().lower() in _ES_DETECTION_SENSITIVE_KEYS for k in form_data
        )
        if sensitive_hit and not effective_dry_run and not double_confirmed:
            return JSONResponse(
                {
                    "ok": False,
                    "error": "double_confirmed: true is required to modify detection operational mode or notable/risk action flags.",
                },
                status_code=400,
            )
        endpoint = f"/servicesNS/{q_owner}/{q_app}/saved/searches/{q_name}?output_mode=json"
        if effective_dry_run:
            return JSONResponse(
                redact_web_payload(
                    {
                        "ok": True,
                        "dry_run": True,
                        "action": action,
                        "method": "POST",
                        "endpoint": endpoint,
                        "name": name,
                        "payload": form_data,
                    }
                )
            )
    elif action == "create":
        raw_fields = body.get("fields")
        fields_dict = dict(raw_fields) if isinstance(raw_fields, dict) else {}
        if "search" not in fields_dict and body.get("search"):
            fields_dict["search"] = body["search"]
        if not fields_dict.get("search"):
            return JSONResponse({"ok": False, "error": "Detection SPL 'search' is required to create."}, status_code=400)
        try:
            form_data = SplunkESClient._normalize_detection_fields(fields_dict)
        except ValueError as exc:
            return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)
        raw_corr_enabled = form_data.get("action.correlationsearch.enabled")
        is_testing_stage = (
            app_name == "SA-TestModeControl"
            and form_data.get("action.notable", "0") == "0"
            and form_data.get("action.risk", "0") == "0"
            and (
                form_data.get("action.test_notable") == "1"
                or form_data.get("action.test_risk") == "1"
            )
            and form_data.get("disabled") != "0"
            and form_data.get("is_scheduled") != "1"
            and raw_corr_enabled != "1"
        )
        form_data["name"] = name
        form_data.setdefault("action.correlationsearch.enabled", "1")
        create_requires_confirm = (
            form_data.get("disabled") == "0"
            or form_data.get("is_scheduled") == "1"
            or form_data.get("action.notable") == "1"
            or form_data.get("action.risk") == "1"
            or raw_corr_enabled == "1"
            or (
                form_data.get("action.correlationsearch.enabled") == "1"
                and form_data.get("disabled") != "1"
                and not is_testing_stage
            )
        )
        if create_requires_confirm and not effective_dry_run and not double_confirmed:
            return JSONResponse(
                {
                    "ok": False,
                    "error": "double_confirmed: true is required to create an enabled, scheduled, notable, risk, or correlationsearch-enabled ES detection.",
                },
                status_code=400,
            )
        endpoint = f"/servicesNS/{q_owner}/{q_app}/saved/searches?output_mode=json"
        if effective_dry_run:
            return JSONResponse(
                redact_web_payload(
                    {
                        "ok": True,
                        "dry_run": True,
                        "action": action,
                        "method": "POST",
                        "endpoint": endpoint,
                        "name": name,
                        "payload": form_data,
                    }
                )
            )
    elif action == "clone_version":
        new_ver = str(body.get("new_version_label") or "").strip()
        if not new_ver:
            return JSONResponse({"ok": False, "error": "new_version_label is required for clone_version."}, status_code=400)
        raw_overrides = body.get("overrides")
        overrides_dict = dict(raw_overrides) if isinstance(raw_overrides, dict) else {}
        if overrides_dict:
            try:
                SplunkESClient._normalize_detection_fields(overrides_dict)
            except ValueError as exc:
                return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)
        endpoint = f"/servicesNS/{q_owner}/{q_app}/saved/searches?output_mode=json"
        if effective_dry_run:
            return JSONResponse(
                redact_web_payload(
                    {
                        "ok": True,
                        "dry_run": True,
                        "action": action,
                        "method": "POST",
                        "endpoint": endpoint,
                        "name": name,
                        "new_version_label": new_ver,
                        "operational_mode": "Testing",
                        "overrides": overrides_dict,
                    }
                )
            )
    elif action == "dispatch_backfill":
        earliest_time = str(body.get("earliest_time") or "").strip()
        latest_time = str(body.get("latest_time") or "now").strip()
        try:
            earliest_dt, latest_dt = validate_backfill_window(earliest_time, latest_time)
        except ValueError as exc:
            return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)
        if not effective_dry_run and not double_confirmed:
            return JSONResponse(
                {"ok": False, "error": "Double confirmation is required for backfill dispatch."},
                status_code=400,
            )
        try:
            trigger_actions = parse_strict_bool(
                body.get("trigger_actions"), field_name="trigger_actions", default=True
            )
        except ValueError as exc:
            return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)
        endpoint = f"/servicesNS/{q_owner}/{q_app}/saved/searches/{q_name}/dispatch?output_mode=json"
        payload_data = {
            "dispatch.earliest_time": earliest_time,
            "dispatch.latest_time": latest_time,
            "trigger_actions": "1" if trigger_actions else "0",
            "force_dispatch": "1",
        }
        if effective_dry_run:
            return JSONResponse(
                redact_web_payload(
                    {
                        "ok": True,
                        "dry_run": True,
                        "action": action,
                        "method": "POST",
                        "endpoint": endpoint,
                        "name": name,
                        "window_seconds": round((latest_dt - earliest_dt).total_seconds(), 3),
                        "payload": payload_data,
                    }
                )
            )
    else:
        return JSONResponse({"ok": False, "error": f"Unknown es-detections action: {action}"}, status_code=400)

    def _post() -> tuple[dict[str, Any], int]:
        es = runtime.get_personal_splunk_es_client()
        if es is None:
            return runtime.describe_missing_personal_credential_payload(
                "Splunk ES", service="splunk"
            ), 400
        try:
            if action == "set_mode":
                mode_val = str(body.get("mode") or "").strip()
                res = es.set_detection_operational_mode(
                    name,
                    mode_val,  # type: ignore[arg-type]
                    app=app_name,
                    owner=owner_name,
                )
                return {"ok": True, "action": action, "result": redact_web_payload(res)}, 200
            if action == "update":
                res = es.update_es_detection(
                    name,
                    dict(body.get("fields") or {}),
                    app=app_name,
                    owner=owner_name,
                )
                return {"ok": True, "action": action, "result": redact_web_payload(res)}, 200
            if action == "create":
                raw_fields = dict(body.get("fields") or {})
                if "search" not in raw_fields and body.get("search"):
                    raw_fields["search"] = body["search"]
                create_data = SplunkESClient._normalize_detection_fields(raw_fields)
                create_data["name"] = name
                create_data.setdefault("action.correlationsearch.enabled", "1")
                create_endpoint = f"/servicesNS/{q_owner}/{q_app}/saved/searches?output_mode=json"
                resp = es.client._request("POST", create_endpoint, data=create_data)
                if getattr(resp, "status_code", 200) not in (200, 201):
                    return {
                        "ok": False,
                        "error": f"Failed to create ES detection (HTTP {getattr(resp, 'status_code', '?')}).",
                    }, 400
                try:
                    resp_body = resp.json()
                except Exception:
                    resp_body = {}
                return {
                    "ok": True,
                    "action": action,
                    "result": redact_web_payload({"name": name, "app": app_name, "owner": owner_name, "response": resp_body}),
                }, 200
            if action == "clone_version":
                res = es.clone_es_detection_version(
                    name,
                    str(body.get("new_version_label") or "").strip(),
                    overrides=dict(body.get("overrides") or {}) if isinstance(body.get("overrides"), dict) else None,
                    app=app_name,
                    owner=owner_name,
                )
                return {"ok": True, "action": action, "result": redact_web_payload(res)}, 200
            res = es.dispatch_es_detection_backfill(
                name,
                str(body.get("earliest_time") or "").strip(),
                str(body.get("latest_time") or "now").strip(),
                app=app_name,
                owner=owner_name,
                trigger_actions=trigger_actions,
            )
            return {"ok": True, "action": action, "result": redact_web_payload(res)}, 200
        except Exception as exc:
            return {"ok": False, "error": str(redact_web_payload(str(exc)))}, 400

    payload, status = await anyio.to_thread.run_sync(_post)
    return JSONResponse(payload, status_code=status)


def _collect_cluster_status(runtime: WebRuntimeState) -> dict[str, Any]:
    """Collect live connected peers, active sync leases, per-source schedules, and live activity."""
    self_inst = str(getattr(runtime, "_instance_id", "") or "")
    if runtime.storage_error is not None:
        return {
            "ok": False,
            "self_instance_id": self_inst,
            "storage_dialect": runtime.storage.dialect if getattr(runtime, "storage", None) is not None else "sqlite",
            "max_cache_days": MAX_ALERT_CACHE_DAYS,
            "peers": [],
            "sync_leases": [],
            "fast_poll_leases": [],
            "sources": [],
            "live_activity": [],
        }
    now = time.time()
    snap_fn = getattr(runtime.storage, "get_cluster_status_snapshot", None)
    cluster_snap: dict[str, Any] | None = None
    if callable(snap_fn):
        try:
            cluster_snap = snap_fn()
        except Exception:
            cluster_snap = None

    if cluster_snap is not None:
        raw_peers = list(cluster_snap.get("peers") or [])
        all_leases = list(cluster_snap.get("all_leases") or [])
        active_leases = [
            lease
            for lease in all_leases
            if lease.get("scope") == "alert_refresh"
            and lease.get("status") == "running"
            and float(lease.get("expires_at") or 0.0) > now
        ]
        fast_active_leases = [
            lease
            for lease in all_leases
            if lease.get("scope") == "alert_15m_poll"
            and lease.get("status") == "running"
            and float(lease.get("expires_at") or 0.0) > now
        ]
        snaps_map = dict(cluster_snap.get("alert_snapshots") or {})
        refresh_by_src = {
            str(lease.get("source") or ""): lease
            for lease in all_leases
            if lease.get("scope") == "alert_refresh" and lease.get("source")
        }
        fast_by_src = {
            str(lease.get("source") or ""): lease
            for lease in all_leases
            if lease.get("scope") == "alert_15m_poll" and lease.get("source")
        }
        raw_live = list(cluster_snap.get("live_states") or [])
    else:
        try:
            raw_peers = runtime.storage.list_active_sync_peers()
        except Exception:
            raw_peers = []
        try:
            active_leases = runtime.storage.list_active_sync_leases(scope="alert_refresh")
        except Exception:
            active_leases = []
        try:
            fast_active_leases = runtime.storage.list_active_sync_leases(scope="alert_15m_poll")
        except Exception:
            fast_active_leases = []
        try:
            wm = runtime.storage.get_live_sync_watermark()
            snaps_map = wm.get("alert_snapshots") or {}
            fast_leases_map = wm.get("fast_poll_leases") or {}
        except Exception:
            snaps_map = {}
            fast_leases_map = {}
        fast_by_src = {}
        for lease in fast_leases_map.values():
            if isinstance(lease, dict) and lease.get("source"):
                fast_by_src[str(lease["source"])] = lease
        if not fast_by_src:
            try:
                for lease in runtime.storage.list_sync_leases(scope="alert_15m_poll"):
                    if lease.get("source"):
                        fast_by_src[str(lease["source"])] = lease
            except Exception:
                pass
        refresh_by_src = {}
        try:
            raw_live = runtime.storage.list_live_chat_states()
        except Exception:
            raw_live = []

    peers = [
        {
            "instance_id": str(p.get("instance_id") or ""),
            "analyst_id": str(p.get("holder_id") or ""),
            "workstation_id": str(p.get("workstation_id") or ""),
            "started_at": float(p.get("started_at") or 0.0),
            "updated_at": float(p.get("updated_at") or 0.0),
            "expires_at": float(p.get("expires_at") or 0.0),
            "is_self": str(p.get("instance_id") or "") == self_inst,
        }
        for p in raw_peers
    ]
    active_by_src = {str(lease.get("source") or ""): lease for lease in active_leases}

    sources_info: list[dict[str, Any]] = []
    for src_name in ALL_CACHE_SOURCES:
        interval = get_source_refresh_seconds(src_name)
        fast_interval = get_source_fast_poll_seconds(src_name)
        sig = snaps_map.get(src_name)
        tf = str(sig[0] or "last_24h") if isinstance(sig, (list, tuple)) and len(sig) >= 2 else "last_24h"
        fetched_at = float(sig[1] or 0.0) if isinstance(sig, (list, tuple)) and len(sig) >= 2 else 0.0
        age_label = format_cache_age(fetched_at, now=now) if fetched_at > 0 else "never"
        cache_entry = runtime.alert_cache.get(src_name)
        covered_tf = entry_covered_timeframe(cache_entry) if cache_entry is not None else tf
        covered_secs = entry_covered_seconds(cache_entry) if cache_entry is not None else 0.0
        active_lease = active_by_src.get(src_name)
        last_lease = None
        if active_lease is None:
            if cluster_snap is not None:
                last_lease = refresh_by_src.get(src_name)
            else:
                try:
                    last_lease = runtime.storage.get_sync_lease(f"alert_refresh:{src_name}")
                except Exception:
                    last_lease = None

        next_owner = ""
        if peers and interval > 0:
            bucket = int(now // max(1, interval))
            src_offset = sum(ord(c) for c in src_name)
            owner_peer = peers[(bucket + src_offset) % len(peers)]
            next_owner = str(owner_peer.get("analyst_id") or owner_peer.get("instance_id") or "")

        fast_next_owner = ""
        if peers and fast_interval > 0:
            fast_bucket = int(now // max(1, fast_interval))
            fast_offset = sum(ord(c) for c in src_name) + 1
            fast_peer = peers[(fast_bucket + fast_offset) % len(peers)]
            fast_next_owner = str(fast_peer.get("analyst_id") or fast_peer.get("instance_id") or "")

        lease_obj = active_lease or last_lease or {}
        fast_lease_obj = fast_by_src.get(src_name) or {}
        fast_last_at = float(fast_lease_obj.get("last_fetched_at") or 0.0)
        fast_age_label = format_cache_age(fast_last_at, now=now) if fast_last_at > 0 else "never"
        fast_is_running = (
            str(fast_lease_obj.get("status") or "") == "running"
            and float(fast_lease_obj.get("expires_at") or 0.0) > now
        )
        sources_info.append(
            {
                "source": src_name,
                "interval_seconds": interval,
                "timeframe": tf,
                "covered_timeframe": covered_tf,
                "covered_seconds": covered_secs,
                "max_cache_days": MAX_ALERT_CACHE_DAYS,
                "fetched_at": fetched_at,
                "age_label": age_label,
                "status": "running" if active_lease else str(lease_obj.get("status") or "idle"),
                "holder_id": str(lease_obj.get("holder_id") or ""),
                "workstation_id": str(lease_obj.get("workstation_id") or ""),
                "error_message": str(lease_obj.get("error_message") or ""),
                "next_owner": next_owner,
                "fast_poll_interval_seconds": fast_interval,
                "fast_poll_window_seconds": int(FAST_POLL_WINDOW_SECONDS),
                "fast_poll_last_at": fast_last_at,
                "fast_poll_age_label": fast_age_label,
                "fast_poll_status": "running"
                if fast_is_running
                else str(fast_lease_obj.get("status") or "idle"),
                "fast_poll_holder_id": str(fast_lease_obj.get("holder_id") or ""),
                "fast_poll_error_message": str(fast_lease_obj.get("error_message") or ""),
                "fast_poll_next_owner": fast_next_owner,
            }
        )

    live_activity = [
        {
            "actor_id": str(st.get("actor_id") or ""),
            "scope_type": str(st.get("scope_type") or ""),
            "scope_id": str(st.get("scope_id") or ""),
            "sub_id": str(st.get("sub_id") or ""),
            "kind": str(st.get("kind") or "typing"),
            "updated_at": float(st.get("updated_at") or 0.0),
        }
        for st in raw_live
    ]

    return {
        "ok": True,
        "self_instance_id": self_inst,
        "storage_dialect": runtime.storage.dialect,
        "max_cache_days": MAX_ALERT_CACHE_DAYS,
        "peers": peers,
        "sync_leases": active_leases,
        "fast_poll_leases": fast_active_leases,
        "sources": sources_info,
        "live_activity": live_activity,
    }


async def admin_cluster_status_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    denied = _require_admin(request)
    if denied is not None:
        return denied
    data = await anyio.to_thread.run_sync(lambda: redact_web_payload(_collect_cluster_status(runtime)))
    return JSONResponse(data)


async def admin_branding_endpoint(request: Request) -> JSONResponse:
    """Read, update, or reset DB-backed interface branding settings (--admin)."""
    from soclens.storage import DEFAULT_UI_BRANDING, validate_ui_branding_input

    runtime: WebRuntimeState = request.app.state.runtime
    denied = _require_admin(request)
    if denied is not None:
        return denied

    if request.method.upper() == "GET":
        def _get() -> dict[str, Any]:
            if runtime.storage_error is not None:
                return {
                    "ok": False,
                    "error": f"Database unavailable: {runtime.storage_error}",
                    "branding": dict(DEFAULT_UI_BRANDING),
                    "defaults": dict(DEFAULT_UI_BRANDING),
                    "profile_name": runtime.storage.config.profile_name,
                    "storage_dialect": runtime.storage.dialect,
                }
            return {
                "ok": True,
                "branding": runtime.storage.get_ui_branding(),
                "defaults": dict(DEFAULT_UI_BRANDING),
                "profile_name": runtime.storage.config.profile_name,
                "storage_dialect": runtime.storage.dialect,
            }

        res = await anyio.to_thread.run_sync(_get)
        return JSONResponse(res, status_code=200 if res.get("ok") else 503)

    try:
        body = await _parse_json_body(request)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    if runtime.storage_error is not None:
        return JSONResponse(
            {"ok": False, "error": f"Database unavailable: {runtime.storage_error}"},
            status_code=503,
        )

    action = str(body.get("action") or "save").strip().lower()
    try:
        body_dry_run = parse_strict_bool(body.get("dry_run"), field_name="dry_run", default=False)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)
    effective_dry_run = runtime.dry_run or body_dry_run

    if action == "reset":
        if effective_dry_run:
            return JSONResponse(
                {
                    "ok": True,
                    "dry_run": True,
                    "action": "reset",
                    "branding": dict(DEFAULT_UI_BRANDING),
                }
            )

        def _reset() -> dict[str, Any]:
            branding = runtime.storage.reset_ui_branding()
            runtime.sse_bus.publish("status", runtime.get_status_payload())
            return {"ok": True, "action": "reset", "branding": branding}

        return JSONResponse(await anyio.to_thread.run_sync(_reset))

    if action == "save":
        raw_branding = body.get("branding") if isinstance(body.get("branding"), dict) else body
        try:
            validated = validate_ui_branding_input(raw_branding)
        except ValueError as exc:
            return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

        if effective_dry_run:
            return JSONResponse(
                {
                    "ok": True,
                    "dry_run": True,
                    "action": "save",
                    "branding": validated,
                }
            )

        def _save() -> dict[str, Any]:
            actor = str(runtime.get_analyst_identity().get("analyst_id") or "")
            saved = runtime.storage.save_ui_branding(validated, updated_by=actor)
            runtime.sse_bus.publish("status", runtime.get_status_payload())
            return {"ok": True, "action": "save", "branding": saved}

        return JSONResponse(await anyio.to_thread.run_sync(_save))

    return JSONResponse({"ok": False, "error": f"Unsupported branding action: {action}"}, status_code=400)


async def admin_auth_status_endpoint(request: Request) -> JSONResponse:
    """Return Admin unlock status and whether a DB Admin password is configured."""
    runtime: WebRuntimeState = request.app.state.runtime

    def _run() -> dict[str, Any]:
        pw_configured = False
        tier2_pw_configured = False
        if runtime.storage_error is None:
            try:
                pw_configured = runtime.storage.has_admin_password()
                tier2_pw_configured = runtime.storage.has_tier2_password()
            except Exception:
                pw_configured = False
                tier2_pw_configured = False
        return {
            "ok": True,
            "admin_enabled": is_request_admin(request),
            "tier2_enabled": is_request_tier2(request),
            "cli_admin_flag": bool(runtime.admin_enabled),
            "password_configured": pw_configured,
            "tier2_password_configured": tier2_pw_configured,
            "storage_ok": runtime.storage_error is None,
            "storage_dialect": runtime.storage.dialect,
        }

    return JSONResponse(
        await anyio.to_thread.run_sync(_run),
        headers={"Cache-Control": "no-store"},
    )


async def admin_auth_unlock_endpoint(request: Request) -> JSONResponse:
    """Verify the DB-stored Admin password and unlock Admin Mode for the current session."""
    runtime: WebRuntimeState = request.app.state.runtime
    session = getattr(request.state, "web_session", None)
    rl_key = getattr(session, "session_id", None) or "local"
    allowed_rl, retry_after = runtime.auth_manager.rate_limiter.check("admin_unlock", rl_key)
    if not allowed_rl:
        wait_int = max(1, int(retry_after + 0.999))
        return JSONResponse(
            {"ok": False, "error": f"Too many failed Admin unlock attempts. Retry in {wait_int}s.", "retry_after": wait_int},
            status_code=429,
            headers={"Cache-Control": "no-store", "Retry-After": str(wait_int)},
        )
    try:
        body = await _parse_json_body(request)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    if runtime.storage_error is not None:
        return JSONResponse(
            {"ok": False, "error": f"Database unavailable: {runtime.storage_error}"},
            status_code=503,
        )

    password = str(body.get("password") or "")
    if not password:
        return JSONResponse({"ok": False, "error": "Admin password is required."}, status_code=400)

    def _verify() -> tuple[bool, bool]:
        has_pw = runtime.storage.has_admin_password()
        if not has_pw:
            return False, False
        return True, runtime.storage.verify_admin_password(password)

    has_pw, ok = await anyio.to_thread.run_sync(_verify)
    if not has_pw:
        return JSONResponse(
            {
                "ok": False,
                "error": "No Admin password is configured in the database. Run 'soclens db setup' or 'soclens db set-admin-password' first.",
            },
            status_code=403,
        )
    if not ok:
        _fails, lock_s = runtime.auth_manager.rate_limiter.record_failure("admin_unlock", rl_key)
        if lock_s > 0:
            wait_int = max(1, int(lock_s + 0.999))
            return JSONResponse(
                {"ok": False, "error": f"Too many failed Admin unlock attempts. Retry in {wait_int}s.", "retry_after": wait_int},
                status_code=429,
                headers={"Cache-Control": "no-store", "Retry-After": str(wait_int)},
            )
        return JSONResponse(
            {"ok": False, "error": "Invalid Admin password."},
            status_code=401,
            headers={"Cache-Control": "no-store"},
        )

    runtime.auth_manager.rate_limiter.record_success("admin_unlock", rl_key)
    if session is not None:
        runtime.auth_manager.set_session_admin_unlocked(session.session_id, True)
    return JSONResponse(
        {
            "ok": True,
            "admin_enabled": is_request_admin(request),
            "cli_admin_flag": bool(runtime.admin_enabled),
        },
        headers={"Cache-Control": "no-store"},
    )


async def admin_auth_lock_endpoint(request: Request) -> JSONResponse:
    """Lock session-level Admin Mode (no-op if launched with --admin)."""
    runtime: WebRuntimeState = request.app.state.runtime
    session = getattr(request.state, "web_session", None)
    if session is not None:
        runtime.auth_manager.set_session_admin_unlocked(session.session_id, False)
    return JSONResponse(
        {
            "ok": True,
            "admin_enabled": is_request_admin(request),
            "cli_admin_flag": bool(runtime.admin_enabled),
        },
        headers={"Cache-Control": "no-store"},
    )


async def admin_auth_set_password_endpoint(request: Request) -> JSONResponse:
    """Set or rotate the DB-backed Admin password (requires active Admin Mode)."""
    runtime: WebRuntimeState = request.app.state.runtime
    denied = _require_admin(request)
    if denied is not None:
        return denied

    try:
        body = await _parse_json_body(request)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    if runtime.storage_error is not None:
        return JSONResponse(
            {"ok": False, "error": f"Database unavailable: {runtime.storage_error}"},
            status_code=503,
        )

    password = str(body.get("password") or "")
    confirm = body.get("confirm_password")
    if confirm is not None and password != str(confirm):
        return JSONResponse({"ok": False, "error": "Passwords do not match."}, status_code=400)
    if len(password.strip()) < runtime.storage.MIN_ADMIN_PASSWORD_LENGTH:
        return JSONResponse(
            {"ok": False, "error": f"Admin password must be at least {runtime.storage.MIN_ADMIN_PASSWORD_LENGTH} characters."},
            status_code=400,
        )

    def _set() -> dict[str, Any]:
        actor = str(runtime.get_analyst_identity().get("analyst_id") or "")
        return runtime.storage.set_admin_password(password, updated_by=actor)

    res = await anyio.to_thread.run_sync(_set)
    return JSONResponse({"ok": True, **res}, headers={"Cache-Control": "no-store"})


async def admin_auth_unlock_tier2_endpoint(request: Request) -> JSONResponse:
    """Verify the DB-stored Tier 2 shared password and unlock Tier 2 Mode for the current session."""
    runtime: WebRuntimeState = request.app.state.runtime
    session = getattr(request.state, "web_session", None)
    rl_key = getattr(session, "session_id", None) or "local"
    allowed_rl, retry_after = runtime.auth_manager.rate_limiter.check("tier2_unlock", rl_key)
    if not allowed_rl:
        wait_int = max(1, int(retry_after + 0.999))
        return JSONResponse(
            {"ok": False, "error": f"Too many failed Tier 2 unlock attempts. Retry in {wait_int}s.", "retry_after": wait_int},
            status_code=429,
            headers={"Cache-Control": "no-store", "Retry-After": str(wait_int)},
        )
    try:
        body = await _parse_json_body(request)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    if runtime.storage_error is not None:
        return JSONResponse(
            {"ok": False, "error": f"Database unavailable: {runtime.storage_error}"},
            status_code=503,
        )

    password = str(body.get("password") or "")
    if not password:
        return JSONResponse({"ok": False, "error": "Tier 2 password is required."}, status_code=400)

    def _verify() -> tuple[bool, bool]:
        has_pw = runtime.storage.has_tier2_password()
        if not has_pw:
            return False, False
        return True, runtime.storage.verify_tier2_password(password)

    has_pw, ok = await anyio.to_thread.run_sync(_verify)
    if not has_pw:
        return JSONResponse(
            {
                "ok": False,
                "error": "No Tier 2 password is configured in the database. An Admin must set one first.",
            },
            status_code=403,
        )
    if not ok:
        _fails, lock_s = runtime.auth_manager.rate_limiter.record_failure("tier2_unlock", rl_key)
        if lock_s > 0:
            wait_int = max(1, int(lock_s + 0.999))
            return JSONResponse(
                {"ok": False, "error": f"Too many failed Tier 2 unlock attempts. Retry in {wait_int}s.", "retry_after": wait_int},
                status_code=429,
                headers={"Cache-Control": "no-store", "Retry-After": str(wait_int)},
            )
        return JSONResponse(
            {"ok": False, "error": "Invalid Tier 2 password."},
            status_code=401,
            headers={"Cache-Control": "no-store"},
        )

    runtime.auth_manager.rate_limiter.record_success("tier2_unlock", rl_key)
    if session is not None:
        runtime.auth_manager.set_session_tier2_unlocked(session.session_id, True)
    return JSONResponse(
        {
            "ok": True,
            "admin_enabled": is_request_admin(request),
            "tier2_enabled": is_request_tier2(request),
        },
        headers={"Cache-Control": "no-store"},
    )


async def admin_auth_lock_tier2_endpoint(request: Request) -> JSONResponse:
    """Lock session-level Tier 2 Mode."""
    runtime: WebRuntimeState = request.app.state.runtime
    session = getattr(request.state, "web_session", None)
    if session is not None:
        runtime.auth_manager.set_session_tier2_unlocked(session.session_id, False)
    return JSONResponse(
        {
            "ok": True,
            "admin_enabled": is_request_admin(request),
            "tier2_enabled": is_request_tier2(request),
        },
        headers={"Cache-Control": "no-store"},
    )


async def admin_auth_set_tier2_password_endpoint(request: Request) -> JSONResponse:
    """Set or rotate the DB-backed Tier 2 shared password (requires active Admin Mode)."""
    runtime: WebRuntimeState = request.app.state.runtime
    denied = _require_admin(request)
    if denied is not None:
        return denied

    try:
        body = await _parse_json_body(request)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    if runtime.storage_error is not None:
        return JSONResponse(
            {"ok": False, "error": f"Database unavailable: {runtime.storage_error}"},
            status_code=503,
        )

    password = str(body.get("password") or "")
    confirm = body.get("confirm_password")
    if confirm is not None and password != str(confirm):
        return JSONResponse({"ok": False, "error": "Passwords do not match."}, status_code=400)
    if len(password.strip()) < runtime.storage.MIN_TIER2_PASSWORD_LENGTH:
        return JSONResponse(
            {
                "ok": False,
                "error": f"Tier 2 password must be at least {runtime.storage.MIN_TIER2_PASSWORD_LENGTH} characters.",
            },
            status_code=400,
        )

    def _set() -> dict[str, Any]:
        actor = str(runtime.get_analyst_identity().get("analyst_id") or "")
        return runtime.storage.set_tier2_password(password, updated_by=actor)

    res = await anyio.to_thread.run_sync(_set)
    return JSONResponse(
        {"ok": True, "tier2_password_configured": True, **res},
        headers={"Cache-Control": "no-store"},
    )


_AI_POLICY_ALLOWED_FIELDS: frozenset[str] = frozenset(
    {
        "background_triage_enabled",
        "auto_env_discovery_enabled",
        "auto_splunk_learning_enabled",
        "auto_s1_learning_enabled",
        "env_tenant_fields",
        "cross_search_enabled",
        "splunk_search_enabled",
        "splunk_es_enabled",
        "sentinelone_enabled",
        "recorded_future_enabled",
        "watchlists_osint_enabled",
        "local_db_enabled",
        "disabled_tools",
        "max_tool_steps",
        "max_identical_tool_calls",
        "max_same_tool_failures",
        "ai_kill_switch_active",
        "kill_switch_visible",
        "kill_switch_confirm_engage",
        "kill_switch_confirm_resume",
        "kill_switch_persist_across_restarts",
        "kill_switch_label",
        "kill_switch_hotkey",
        "learning_mode",
    }
)
_AI_POLICY_BOOL_FIELDS: frozenset[str] = frozenset(
    {
        "background_triage_enabled",
        "auto_env_discovery_enabled",
        "auto_splunk_learning_enabled",
        "auto_s1_learning_enabled",
        "cross_search_enabled",
        "splunk_search_enabled",
        "splunk_es_enabled",
        "sentinelone_enabled",
        "recorded_future_enabled",
        "watchlists_osint_enabled",
        "local_db_enabled",
        "ai_kill_switch_active",
        "kill_switch_visible",
        "kill_switch_confirm_engage",
        "kill_switch_confirm_resume",
        "kill_switch_persist_across_restarts",
    }
)


async def admin_ai_policy_endpoint(request: Request) -> JSONResponse:
    """Admin-only AI Policy & 32-Tool allowlist backed by the DB as source of record."""
    runtime: WebRuntimeState = request.app.state.runtime
    denied = _require_admin(request)
    if denied is not None:
        return denied

    if request.method.upper() == "GET":
        def _get() -> dict[str, Any]:
            pol = runtime.ai_policy_store.load()
            meta = (
                runtime.storage.load_ai_policy_meta()
                if runtime.storage_error is None
                else {"exists": False, "source_of_record": "local_fallback", "updated_at": 0.0}
            )
            return {
                "ok": True,
                "policy": asdict(pol),
                "readonly_tools": sorted(READONLY_TOOL_NAMES),
                "meta": meta,
                "storage_dialect": runtime.storage.dialect,
                "profile_name": runtime.storage.config.profile_name,
            }

        return JSONResponse(await anyio.to_thread.run_sync(_get))

    try:
        body = await _parse_json_body(request)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    if runtime.storage_error is not None:
        return JSONResponse(
            {"ok": False, "error": f"Database unavailable: {runtime.storage_error}"},
            status_code=503,
        )

    def _post() -> tuple[dict[str, Any], int]:
        from soclens.agent_policy import AIPolicyConfig, _normalize_env_tenant_fields

        updates = {k: v for k, v in body.items() if k in _AI_POLICY_ALLOWED_FIELDS}
        action = str(body.get("action") or "save").strip().lower()
        if not updates and action != "push":
            return {"ok": False, "error": "No valid policy fields supplied."}, 400
        if "env_tenant_fields" in updates:
            updates["env_tenant_fields"] = _normalize_env_tenant_fields(updates["env_tenant_fields"])
        try:
            for bfield in _AI_POLICY_BOOL_FIELDS:
                if bfield in updates:
                    updates[bfield] = parse_strict_bool(
                        updates[bfield], field_name=bfield, default=False
                    )
        except ValueError as exc:
            return {"ok": False, "error": str(exc)}, 400

        if "ai_kill_switch_active" in updates:
            runtime.set_ai_kill_switch(bool(updates.pop("ai_kill_switch_active")))

        current = runtime.ai_policy_store.load()
        prev_auto_env = bool(getattr(current, "auto_env_discovery_enabled", False))
        prev_auto_sp = bool(getattr(current, "auto_splunk_learning_enabled", False))
        prev_auto_s1 = bool(getattr(current, "auto_s1_learning_enabled", False))
        merged = asdict(current)
        merged.update(updates)
        normalized = AIPolicyConfig.from_dict(merged)
        meta = runtime.storage.save_admin_ai_policy(normalized.to_dict())
        runtime.ai_policy_store.save(normalized)
        flipped_env = bool(getattr(normalized, "auto_env_discovery_enabled", False)) and not prev_auto_env
        flipped_sp = bool(getattr(normalized, "auto_splunk_learning_enabled", False)) and not prev_auto_sp
        flipped_s1 = bool(getattr(normalized, "auto_s1_learning_enabled", False)) and not prev_auto_s1
        env_scan_started = False
        if flipped_env or flipped_sp or flipped_s1:
            env_scan_started = bool(
                runtime.trigger_background_env_discovery(force=True, actor="policy_auto_env_discovery")
            )
        runtime.sse_bus.publish(
            "ai_policy_updated",
            {
                "ai_kill_switch_active": normalized.ai_kill_switch_active,
                "learning_mode": normalized.learning_mode,
                "auto_env_discovery_enabled": normalized.auto_env_discovery_enabled,
                "auto_splunk_learning_enabled": normalized.auto_splunk_learning_enabled,
                "auto_s1_learning_enabled": normalized.auto_s1_learning_enabled,
                "env_tenant_fields": list(normalized.env_tenant_fields),
                "source_of_record": "database",
            },
        )
        return {
            "ok": True,
            "policy": asdict(normalized),
            "env_scan_started": env_scan_started,
            "readonly_tools": sorted(READONLY_TOOL_NAMES),
            "meta": meta,
            "storage_dialect": runtime.storage.dialect,
            "profile_name": runtime.storage.config.profile_name,
        }, 200

    payload, status = await anyio.to_thread.run_sync(_post)
    return JSONResponse(payload, status_code=status)


_CONTROLLED_AI_SETTING_KEYS: tuple[str, ...] = (
    "rf_llm_provider",
    "rf_llm_model",
    "rf_llm_base_url",
    "rf_llm_api_key",
    "gemini_api_key",
    "rf_llm_timeout_seconds",
    "rf_llm_max_tokens",
    "rf_llm_temperature",
    "rf_llm_verify_ssl",
    "llm_visible_providers",
    "ms_copilot_auth_mode",
    "ms_copilot_tenant_id",
    "ms_copilot_client_id",
    "ms_copilot_client_secret",
    "ms_copilot_client_cert_path",
    "ms_copilot_account",
    "ms_copilot_oauth_scope",
    "ms_copilot_authority_host",
    "ms_copilot_bearer_token",
    "ms_copilot_graph_base_url",
    "ms_copilot_web_grounding",
    "ms_copilot_d2e_url",
    "ms_copilot_environment_id",
    "ms_copilot_agent_schema",
    "ms_copilot_directline_url",
    "ms_copilot_token_endpoint",
    "ms_copilot_directline_secret",
    "ms_copilot_directline_user_id",
    "ms_copilot_agents_json",
    "ms_security_copilot_workspace",
    "ms_security_copilot_poll_interval",
    "ms_security_copilot_endpoint",
)


async def admin_controlled_settings_endpoint(request: Request) -> JSONResponse:
    """Manage sensitive/AI Control settings pushed to the DB controlled store (--admin)."""
    runtime: WebRuntimeState = request.app.state.runtime
    denied = _require_admin(request)
    if denied is not None:
        return denied

    if runtime.storage_error is not None:
        return JSONResponse(
            {"ok": False, "error": f"Database unavailable: {runtime.storage_error}"},
            status_code=503,
        )

    if request.method.upper() == "GET":
        def _get() -> dict[str, Any]:
            items = runtime.storage.get_admin_controlled_settings(include_secrets=False)
            forbidden = runtime.storage._FORBIDDEN_DB_CONTROLLED_KEYS
            eligible = []
            for spec in SETTING_SPECS:
                if spec.key in forbidden:
                    continue
                eligible.append(
                    {
                        "key": spec.key,
                        "label": spec.label,
                        "category": spec.category,
                        "is_secret": bool(spec.secret),
                        "value_type": spec.value_type,
                        "choices": list(spec.choices),
                    }
                )
            return {
                "ok": True,
                "items": items,
                "eligible_ai_keys": eligible,
                "eligible_keys": eligible,
                "storage_dialect": runtime.storage.dialect,
                "profile_name": runtime.storage.config.profile_name,
            }

        return JSONResponse(await anyio.to_thread.run_sync(_get))

    try:
        body = await _parse_json_body(request)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    action = str(body.get("action") or "push").strip().lower()

    if action == "rehydrate":
        def _rehydrate() -> dict[str, Any]:
            count = runtime.rehydrate_controlled_settings_from_db()
            items = runtime.storage.get_admin_controlled_settings(include_secrets=False)
            return {"ok": True, "rehydrated_count": count, "items": items}

        return JSONResponse(await anyio.to_thread.run_sync(_rehydrate))

    if action == "delete":
        key = str(body.get("key") or "").strip()
        if not key:
            return JSONResponse({"ok": False, "error": "Setting key is required."}, status_code=400)

        def _del() -> dict[str, Any]:
            deleted = runtime.storage.delete_admin_controlled_setting(key)
            items = runtime.storage.get_admin_controlled_settings(include_secrets=False)
            return {"ok": True, "deleted": deleted, "items": items}

        return JSONResponse(await anyio.to_thread.run_sync(_del))

    if action in ("push_from_local", "push_all_local"):
        def _push_local() -> tuple[dict[str, Any], int]:
            actor = str(runtime.get_analyst_identity().get("analyst_id") or "")
            prof_name = runtime.storage.config.profile_name
            prof_data = get_profile_settings(prof_name)
            if not isinstance(prof_data, dict):
                prof_data = {}
            forbidden = runtime.storage._FORBIDDEN_DB_CONTROLLED_KEYS
            to_push: dict[str, Any] = {}
            sens_keys: list[str] = []
            scope_keys = (
                [s.key for s in SETTING_SPECS if s.key not in forbidden]
                if action == "push_all_local"
                else list(_CONTROLLED_AI_SETTING_KEYS)
            )
            for key in scope_keys:
                if key in prof_data and prof_data[key] not in (None, ""):
                    spec = SETTING_SPECS_BY_KEY.get(key)
                    to_push[key] = {
                        "value": prof_data[key],
                        "category": spec.category if spec else "ai_control",
                        "locked_for_analysts": True,
                    }
                    if spec and spec.secret:
                        sens_keys.append(key)
            if not to_push:
                return {
                    "ok": False,
                    "error": "No configured local settings found in the active profile.",
                }, 400
            items = runtime.storage.push_admin_controlled_settings(
                to_push,
                updated_by=actor,
                category="admin_controlled",
                locked_for_analysts=True,
                sensitive_keys=sens_keys,
            )
            rehydrated = runtime.rehydrate_controlled_settings_from_db()
            return {"ok": True, "pushed_count": len(to_push), "rehydrated_count": rehydrated, "items": items}, 200

        payload, status = await anyio.to_thread.run_sync(_push_local)
        return JSONResponse(payload, status_code=status)

    if action == "push":
        raw_items = body.get("items")
        if not isinstance(raw_items, dict) or not raw_items:
            return JSONResponse(
                {"ok": False, "error": "items object with one or more settings is required."},
                status_code=400,
            )
        sens_keys = [
            spec.key for spec in SETTING_SPECS if spec.secret
        ]

        def _push() -> tuple[dict[str, Any], int]:
            actor = str(runtime.get_analyst_identity().get("analyst_id") or "")
            try:
                items = runtime.storage.push_admin_controlled_settings(
                    raw_items,
                    updated_by=actor,
                    category=str(body.get("category") or "admin_controlled"),
                    locked_for_analysts=bool(body.get("locked_for_analysts", True)),
                    sensitive_keys=sens_keys,
                )
            except ValueError as exc:
                return {"ok": False, "error": str(exc)}, 400
            rehydrated = runtime.rehydrate_controlled_settings_from_db()
            return {"ok": True, "rehydrated_count": rehydrated, "items": items}, 200

        payload, status = await anyio.to_thread.run_sync(_push)
        return JSONResponse(payload, status_code=status)

    return JSONResponse({"ok": False, "error": f"Unsupported action: {action}"}, status_code=400)


async def onboarding_status_endpoint(request: Request) -> JSONResponse:
    """Return initial onboarding status (0 settings on disk, DB setup, Admin password state)."""
    runtime: WebRuntimeState = request.app.state.runtime

    def _run() -> dict[str, Any]:
        storage_info = get_settings_storage_info()
        prof_name = runtime.storage.config.profile_name
        prof_settings = get_profile_settings(prof_name)
        has_disk_settings = bool(storage_info.get("exists")) and len(prof_settings) > 0
        pw_configured = False
        user_pw_configured = False
        ctrl_count = 0
        profiles: list[str] = ["default"]
        if runtime.storage_error is None:
            try:
                pw_configured = runtime.storage.has_admin_password()
                user_pw_configured = runtime.storage.has_user_profile()
                ctrl_count = len(runtime.storage.get_admin_controlled_settings(include_secrets=False))
                profiles = sorted(set(profiles) | set(runtime.storage.list_controlled_profiles()))
            except Exception:
                pass
        needs_onboarding = (not has_disk_settings) and (not runtime.onboarding_completed)
        return {
            "ok": True,
            "needs_onboarding": needs_onboarding,
            "has_disk_settings": has_disk_settings,
            "onboarding_completed": bool(runtime.onboarding_completed),
            "storage_ok": runtime.storage_error is None,
            "storage_error": runtime.storage_error,
            "storage_dialect": runtime.storage.dialect,
            "profile_name": prof_name,
            "profiles": profiles,
            "db_password_configured": pw_configured,
            "user_password_configured": user_pw_configured,
            "min_user_password_length": getattr(runtime.storage, "MIN_USER_PASSWORD_LENGTH", 12),
            "admin_enabled": is_request_admin(request),
            "controlled_settings_count": ctrl_count,
        }

    return JSONResponse(
        await anyio.to_thread.run_sync(_run),
        headers={"Cache-Control": "no-store"},
    )


async def onboarding_configure_db_endpoint(request: Request) -> JSONResponse:
    """Configure Local vs Hosted DB during onboarding, initialize schema, and report Admin password state."""
    from soclens.settings import save_profile_settings

    runtime: WebRuntimeState = request.app.state.runtime
    try:
        body = await _parse_json_body(request)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    mode = str(body.get("mode") or "local").strip().lower()
    backend = str(body.get("db_backend") or ("sqlite" if mode == "local" else "postgresql")).strip().lower()
    if backend not in ("sqlite", "postgresql", "mysql", "custom"):
        return JSONResponse({"ok": False, "error": f"Unsupported DB backend: {backend}"}, status_code=400)

    updates: dict[str, Any] = {"db_backend": backend}
    db_keys = (
        "db_sqlite_path",
        "db_host",
        "db_port",
        "db_name",
        "db_user",
        "db_password",
        "db_dsn",
        "db_ssl_mode",
        "db_ssl_ca",
        "db_ssl_cert",
        "db_ssl_key",
    )
    for k in db_keys:
        if k in body and body[k] is not None and str(body[k]).strip() != "":
            updates[k] = str(body[k]).strip()

    def _apply() -> tuple[dict[str, Any], int]:
        prof_name = runtime.storage.config.profile_name
        save_profile_settings(updates, profile=prof_name)
        try:
            runtime.rebind_storage_from_settings()
        except Exception as exc:
            return {
                "ok": False,
                "error": f"Failed to connect/initialize database: {exc}",
                "storage_ok": False,
            }, 400
        pw_configured = runtime.storage.has_admin_password()
        return {
            "ok": True,
            "storage_ok": True,
            "storage_dialect": runtime.storage.dialect,
            "db_password_configured": pw_configured,
        }, 200

    payload, status = await anyio.to_thread.run_sync(_apply)
    local_db_admin = False
    if status == 200 and backend == "sqlite":
        session = getattr(request.state, "web_session", None)
        if session is not None:
            runtime.auth_manager.set_session_admin_unlocked(session.session_id, True)
        runtime.onboarding_completed = True
        local_db_admin = True
        payload["admin_enabled"] = is_request_admin(request)
        payload["local_db_admin"] = True
    else:
        payload["local_db_admin"] = local_db_admin
    return JSONResponse(payload, status_code=status, headers={"Cache-Control": "no-store"})


async def onboarding_setup_admin_endpoint(request: Request) -> JSONResponse:
    """Initial Admin setup when DB has no Admin password yet (requires min 20-char password)."""
    runtime: WebRuntimeState = request.app.state.runtime
    try:
        body = await _parse_json_body(request)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    if runtime.storage_error is not None:
        return JSONResponse(
            {"ok": False, "error": f"Database unavailable: {runtime.storage_error}"},
            status_code=503,
        )

    password = str(body.get("password") or "")
    confirm = body.get("confirm_password")
    if confirm is not None and password != str(confirm):
        return JSONResponse({"ok": False, "error": "Passwords do not match."}, status_code=400)
    if len(password.strip()) < runtime.storage.MIN_ADMIN_PASSWORD_LENGTH:
        return JSONResponse(
            {"ok": False, "error": f"Admin password must be at least {runtime.storage.MIN_ADMIN_PASSWORD_LENGTH} characters."},
            status_code=400,
        )

    def _setup() -> tuple[dict[str, Any], int]:
        if runtime.storage.has_admin_password():
            return {
                "ok": False,
                "error": "Admin password is already configured in this database. Use unlock instead.",
            }, 409
        actor = str(runtime.get_analyst_identity().get("analyst_id") or "onboarding")
        runtime.storage.set_admin_password(password, updated_by=actor)
        rehydrated = runtime.rehydrate_controlled_settings_from_db()
        return {"ok": True, "rehydrated_count": rehydrated}, 200

    payload, status = await anyio.to_thread.run_sync(_setup)
    if status != 200:
        return JSONResponse(payload, status_code=status)

    session = getattr(request.state, "web_session", None)
    if session is not None:
        runtime.auth_manager.set_session_admin_unlocked(session.session_id, True)
    runtime.onboarding_completed = True
    return JSONResponse(
        {
            "ok": True,
            "admin_enabled": is_request_admin(request),
            "db_password_configured": True,
            "rehydrated_count": payload["rehydrated_count"],
        },
        headers={"Cache-Control": "no-store"},
    )


async def onboarding_complete_endpoint(request: Request) -> JSONResponse:
    """Complete onboarding against an existing DB (optional Admin password unlock + settings rehydration)."""
    runtime: WebRuntimeState = request.app.state.runtime
    try:
        body = await _parse_json_body(request)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    if runtime.storage_error is not None:
        return JSONResponse(
            {"ok": False, "error": f"Database unavailable: {runtime.storage_error}"},
            status_code=503,
        )

    is_admin = bool(body.get("is_admin", False))
    password = str(body.get("password") or "")

    def _complete() -> tuple[dict[str, Any], int]:
        if is_admin:
            if not runtime.storage.has_admin_password():
                return {"ok": False, "error": "No Admin password configured in database."}, 403
            if not runtime.storage.verify_admin_password(password):
                return {"ok": False, "error": "Invalid Admin password."}, 401
        rehydrated = runtime.rehydrate_controlled_settings_from_db()
        return {"ok": True, "rehydrated_count": rehydrated}, 200

    payload, status = await anyio.to_thread.run_sync(_complete)
    if status != 200:
        return JSONResponse(payload, status_code=status, headers={"Cache-Control": "no-store"})

    session = getattr(request.state, "web_session", None)
    if is_admin and session is not None:
        runtime.auth_manager.set_session_admin_unlocked(session.session_id, True)
    runtime.onboarding_completed = True
    return JSONResponse(
        {
            "ok": True,
            "admin_enabled": is_request_admin(request),
            "rehydrated_count": payload["rehydrated_count"],
        },
        headers={"Cache-Control": "no-store"},
    )


async def onboarding_setup_user_endpoint(request: Request) -> JSONResponse:
    """Create or unlock an individual user profile & password during initial setup."""
    runtime: WebRuntimeState = request.app.state.runtime
    try:
        body = await _parse_json_body(request)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)
    if runtime.storage_error is not None:
        return JSONResponse(
            {"ok": False, "error": f"Database unavailable: {runtime.storage_error}"},
            status_code=503,
        )

    analyst_id = str(
        body.get("analyst_id") or runtime.get_analyst_identity().get("analyst_id") or ""
    ).strip()
    password = str(body.get("password") or "")
    confirm = body.get("confirm_password")
    display_name = body.get("display_name")
    splunk_es_user = body.get("splunk_es_user")
    warn_days_raw = body.get("token_expiry_warn_days")
    warn_days: int | None = None
    if warn_days_raw is not None and str(warn_days_raw).strip() != "":
        try:
            warn_days = max(1, min(365, int(warn_days_raw)))
        except (TypeError, ValueError):
            return JSONResponse(
                {"ok": False, "error": "token_expiry_warn_days must be a positive integer."},
                status_code=400,
            )
    tz_val = str(body.get("soclens_timezone") or "").strip() or None
    active_profile = str(body.get("active_profile") or "").strip() or None

    if not analyst_id:
        return JSONResponse({"ok": False, "error": "Username / Analyst ID is required."}, status_code=400)
    if not password:
        return JSONResponse({"ok": False, "error": "User password is required."}, status_code=400)

    def _run() -> tuple[dict[str, Any], int]:
        from soclens.settings import list_profiles, save_profile_settings, set_active_profile

        if active_profile:
            known_profs = set(list_profiles()) | set(runtime.storage.list_controlled_profiles()) | {"default"}
            if active_profile in known_profs:
                prev_prof = str(
                    getattr(getattr(runtime.storage, "config", None), "profile_name", "default")
                    or "default"
                ).strip()
                try:
                    set_active_profile(active_profile, create=True)
                    runtime.rebind_storage_from_settings()
                    cur_prof = str(
                        getattr(getattr(runtime.storage, "config", None), "profile_name", "default")
                        or "default"
                    ).strip()
                    if cur_prof != prev_prof:
                        runtime.sse_bus.publish(
                            "settings_updated",
                            {
                                "kind": "profile_switched",
                                "previous_profile": prev_prof,
                                "profile_name": cur_prof,
                                "active_profile": cur_prof,
                                "mock_isolation_active": runtime.is_mock_isolation_active(),
                                "is_db_isolated": runtime.is_mock_db_isolated(),
                            },
                        )
                except Exception:
                    pass

        existing = runtime.storage.get_user_profile(analyst_id)
        dek: bytes | None = None
        if existing and existing.get("password_configured"):
            verified = runtime.storage.verify_and_unlock_user(analyst_id, password)
            if verified is None:
                return {"ok": False, "error": "Invalid password for existing user profile."}, 401
            prof, dek = verified
            if display_name is not None or splunk_es_user is not None or warn_days is not None:
                prof, _ = runtime.storage.create_or_update_user_profile(
                    prof["analyst_id"],
                    display_name=str(display_name) if display_name is not None else None,
                    splunk_es_user=str(splunk_es_user) if splunk_es_user is not None else None,
                    token_expiry_warn_days=warn_days,
                )
            rehydrated_new = False
        else:
            if confirm is not None and password != str(confirm):
                return {"ok": False, "error": "Passwords do not match."}, 400
            try:
                prof, dek = runtime.storage.create_or_update_user_profile(
                    analyst_id,
                    password=password,
                    display_name=str(display_name) if display_name is not None else None,
                    splunk_es_user=str(splunk_es_user) if splunk_es_user is not None else None,
                    token_expiry_warn_days=warn_days,
                )
            except ValueError as exc:
                return {"ok": False, "error": str(exc)}, 400
            rehydrated_new = True
        assert dek is not None
        local_updates: dict[str, str | None] = {"analyst_id": prof["analyst_id"]}
        if prof.get("splunk_es_user"):
            local_updates["splunk_es_default_owner"] = str(prof["splunk_es_user"])
        if warn_days is not None:
            local_updates["token_expiry_warn_days"] = str(prof["token_expiry_warn_days"])
        if tz_val:
            local_updates["soclens_timezone"] = tz_val
            try:
                from soclens.timezone import set_active_timezone

                set_active_timezone(tz_val)
            except Exception:
                pass
        try:
            save_profile_settings(local_updates, replace=False)
        except Exception:
            pass
        creds = runtime.storage.get_user_credentials(
            prof["analyst_id"],
            profile_name=runtime.storage.config.profile_name,
            dek=dek,
        )
        try:
            runtime.set_analyst_identity(prof["analyst_id"], persist=True)
        except Exception:
            pass
        return {
            "prof": prof,
            "dek": dek,
            "creds": creds,
            "created": rehydrated_new,
        }, 200

    res, status = await anyio.to_thread.run_sync(_run)
    if status != 200:
        return JSONResponse(res, status_code=status, headers={"Cache-Control": "no-store"})

    prof = res["prof"]
    dek = res["dek"]
    creds = res["creds"]
    session = getattr(request.state, "web_session", None)
    if session is not None:
        runtime.auth_manager.set_session_user_unlocked(
            session.session_id, analyst_id=prof["analyst_id"], dek=dek, unlocked=True
        )
    await anyio.to_thread.run_sync(lambda: runtime.set_active_user_session(prof["analyst_id"], creds))
    runtime.onboarding_completed = True
    return JSONResponse(
        {
            "ok": True,
            "analyst_id": prof["analyst_id"],
            "user_unlocked": True,
            "created": res["created"],
            "rehydrated_credentials": len(creds),
            "admin_enabled": is_request_admin(request),
        },
        headers={"Cache-Control": "no-store"},
    )


ADMIN_ROUTES: list[Route] = [
    Route("/api/onboarding/status", onboarding_status_endpoint, methods=["GET"]),
    Route("/api/onboarding/configure-db", onboarding_configure_db_endpoint, methods=["POST"]),
    Route("/api/onboarding/setup-admin", onboarding_setup_admin_endpoint, methods=["POST"]),
    Route("/api/onboarding/setup-user", onboarding_setup_user_endpoint, methods=["POST"]),
    Route("/api/onboarding/complete", onboarding_complete_endpoint, methods=["POST"]),
    Route("/api/admin/auth/status", admin_auth_status_endpoint, methods=["GET"]),
    Route("/api/admin/auth/unlock", admin_auth_unlock_endpoint, methods=["POST"]),
    Route("/api/admin/auth/lock", admin_auth_lock_endpoint, methods=["POST"]),
    Route("/api/admin/auth/set-password", admin_auth_set_password_endpoint, methods=["POST"]),
    Route("/api/admin/auth/unlock-tier2", admin_auth_unlock_tier2_endpoint, methods=["POST"]),
    Route("/api/admin/auth/lock-tier2", admin_auth_lock_tier2_endpoint, methods=["POST"]),
    Route("/api/admin/auth/set-tier2-password", admin_auth_set_tier2_password_endpoint, methods=["POST"]),
    Route("/api/admin/ai-policy", admin_ai_policy_endpoint, methods=["GET", "POST", "PATCH"]),
    Route("/api/admin/controlled-settings", admin_controlled_settings_endpoint, methods=["GET", "POST"]),
    Route("/api/admin/dashboard", admin_dashboard_endpoint, methods=["GET", "POST"]),
    Route("/api/admin/cluster-status", admin_cluster_status_endpoint, methods=["GET"]),
    Route("/api/admin/branding", admin_branding_endpoint, methods=["GET", "POST"]),
    Route("/api/admin/watchlists", admin_watchlists_endpoint, methods=["GET", "POST"]),
    Route("/api/admin/brand-logos", admin_brand_logos_endpoint, methods=["GET", "POST"]),
    Route("/api/admin/brand-logos/preview", admin_brand_logo_preview_endpoint, methods=["GET"]),
    Route("/api/admin/sigma", admin_sigma_endpoint, methods=["GET", "POST"]),
    Route("/api/admin/splunk-bundle", admin_splunk_bundle_endpoint, methods=["GET", "POST"]),
    Route("/api/admin/es-detections", admin_es_detections_endpoint, methods=["GET", "POST"]),
]
