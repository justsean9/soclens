"""Admin diagnostics dashboard and Recorded Future watchlist management endpoints."""

from __future__ import annotations

import json
import platform
import socket
import sys
from typing import Any

import anyio
from starlette.requests import Request

from soclens.connectors.recorded_future import (
    LIST_TYPES,
    MAX_ENTITY_TAGS,
    RF_AVAILABLE_ENTITY_TAGS,
    RF_ID_PREFIXES,
    _is_rf_entity_id,
)
from soclens.connectors.splunk import SplunkValidator
from soclens.core_config.config import (
    format_ssl_verify_status,
    get_local_llm_config,
    get_proxy_summary,
    get_rf_token,
    get_sentinelone_config,
    get_splunk_config,
)
from soclens.core_config.settings import get_settings_storage_info
from soclens.events import ALL_CACHE_SOURCES
from soclens.intel_engines.research import classify_research_target
from soclens.web.fast_json import FastJSONResponse as JSONResponse
from soclens.web.security import (
    parse_strict_bool,
    redact_web_payload,
)
from soclens.web.state import WebRuntimeState

from .common import (
    _API_SURFACES,
    _RF_AVAILABLE_TAGS_SET,
    _parse_json_body,
    _require_admin,
    _require_tier2,
    _validate_brand_hash_inputs,
    _validate_company_watchlist_tags,
)
from .detections_cluster import _collect_cluster_status


def _mp_resolve(attr: str, default: object) -> Any:
    mod = sys.modules.get('soclens.web.api_admin')
    if mod is not None and hasattr(mod, attr):
        return getattr(mod, attr)
    return default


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
                ok = _mp_resolve('SplunkValidator', SplunkValidator)(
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
