"""Sigma rule conversion, Splunk bundle export, ES detections, cluster status, and UI branding endpoints."""

from __future__ import annotations

import glob
import sys
import time
from pathlib import Path
from typing import Any
from urllib.parse import quote

import anyio
from starlette.requests import Request

from soclens.connectors.splunk import (
    SplunkValidator,
    parse_savedsearches_files,
)
from soclens.connectors.splunk_es import (
    SPLUNK_ES_APP,
    SplunkESClient,
    validate_backfill_window,
)
from soclens.core_config.config import get_splunk_config
from soclens.events import (
    ALL_CACHE_SOURCES,
    FAST_POLL_WINDOW_SECONDS,
    MAX_ALERT_CACHE_DAYS,
    entry_covered_seconds,
    entry_covered_timeframe,
    format_cache_age,
    get_source_fast_poll_seconds,
    get_source_refresh_seconds,
)
from soclens.intel_engines.sigma import (
    SIGMA_PIPELINES,
    convert_sigma_rule,
    export_rules_to_splunk,
    load_rules,
    search_rules,
)
from soclens.ops.bundler import create_bundle
from soclens.web.fast_json import FastJSONResponse as JSONResponse
from soclens.web.security import (
    parse_strict_bool,
    redact_web_payload,
)
from soclens.web.state import WebRuntimeState

from .common import (
    _ES_DETECTION_SENSITIVE_KEYS,
    _parse_json_body,
    _require_admin,
    _resolve_safe_admin_output_path,
)


def _mp_resolve(attr: str, default: object) -> Any:
    mod = sys.modules.get('soclens.web.api_admin')
    if mod is not None and hasattr(mod, attr):
        return getattr(mod, attr)
    return default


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
            validator = _mp_resolve('SplunkValidator', SplunkValidator)(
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
    from soclens.storage_repos import DEFAULT_UI_BRANDING, validate_ui_branding_input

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
