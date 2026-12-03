"""Query Telemetry Scorecard, On-Demand Curator, Read-Only Benchmark Sandbox & Strategy Lock routes."""

from __future__ import annotations

import time
from typing import Any

import anyio
from starlette.requests import Request

from soclens.agent.learning.query_curator import (
    QueryCurator,
    spawn_ephemeral_reflection_client,
)
from soclens.agent.learning.query_telemetry import record_tool_query_telemetry
from soclens.agent.tools.spl_validator import validate_readonly_spl
from soclens.connectors.splunk import SplunkClient
from soclens.connectors.splunk.windowed_slicer import run_windowed_splunk_search
from soclens.core_config.config import get_local_llm_config, get_splunk_config
from soclens.llm_runtime import LocalLLMClient
from soclens.web.fast_json import FastJSONResponse as JSONResponse
from soclens.web.security import (
    is_request_admin,
    is_request_tier2,
    parse_strict_bool,
    redact_web_payload,
)
from soclens.web.state import WebRuntimeState

from .common import _parse_json_body


def _can_mutate_strategies(request: Request) -> bool:
    return bool(is_request_admin(request) or is_request_tier2(request))


async def knowledge_query_scorecard_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    qp = request.query_params
    tenant_id = (qp.get("tenant_id") or "").strip() or None
    try:
        limit = max(1, min(int(qp.get("limit") or 500), 2000))
    except ValueError:
        limit = 500

    def _run() -> dict[str, Any]:
        scorecard = runtime.storage.get_query_scorecard(tenant_id=tenant_id, limit=limit)
        strategies = runtime.storage.list_learnings(
            category="query_strategy",
            tenant_id=tenant_id,
            limit=200,
        )
        return {
            "ok": True,
            "scorecard": redact_web_payload(scorecard),
            "strategies": redact_web_payload(strategies),
        }

    return JSONResponse(await anyio.to_thread.run_sync(_run))


async def knowledge_query_telemetry_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    qp = request.query_params
    connector = (qp.get("connector") or "").strip() or None
    tenant_id = (qp.get("tenant_id") or "").strip() or None
    outcome = (qp.get("outcome") or "").strip() or None
    try:
        limit = max(1, min(int(qp.get("limit") or 100), 500))
    except ValueError:
        limit = 100

    def _run() -> dict[str, Any]:
        rows = runtime.storage.list_query_telemetry(
            connector=connector,
            tenant_id=tenant_id,
            limit=limit,
        )
        if outcome == "timeout":
            rows = [r for r in rows if r.get("timed_out")]
        elif outcome == "error":
            rows = [r for r in rows if not r.get("ok")]
        return {"ok": True, "telemetry": redact_web_payload(rows)}

    return JSONResponse(await anyio.to_thread.run_sync(_run))


async def knowledge_query_optimize_endpoint(request: Request) -> JSONResponse:
    if not _can_mutate_strategies(request):
        return JSONResponse(
            {"ok": False, "error": "Admin or Tier-2 unlock is required to run query optimization."},
            status_code=403,
        )
    runtime: WebRuntimeState = request.app.state.runtime
    try:
        body = await _parse_json_body(request)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    tenant_id = str(body.get("tenant_id") or "").strip()

    def _run() -> tuple[dict[str, Any], int]:
        policy = runtime.ai_policy_store.load()
        if getattr(policy, "ai_kill_switch_active", False):
            return {"ok": False, "error": "AI Kill Switch is active; query optimization aborted."}, 409

        llm_cfg = get_local_llm_config()
        base_client = LocalLLMClient(llm_cfg)
        eph_client, owns_eph = spawn_ephemeral_reflection_client(base_client)
        try:
            curator = QueryCurator(runtime.storage, learning_manager=runtime.learning_manager)
            res = curator.curate_from_telemetry(
                llm_client=eph_client if eph_client is not None else base_client,
                learning_mode=getattr(policy, "learning_mode", "manual"),
                tenant_id=tenant_id,
                kill_switch_fn=lambda: bool(
                    getattr(runtime.ai_policy_store.load(), "ai_kill_switch_active", False)
                ),
            )
            return {"ok": True, "saved_count": len(res), "strategies": redact_web_payload(res)}, 200
        finally:
            if owns_eph and eph_client is not None and callable(getattr(eph_client, "close", None)):
                try:
                    eph_client.close()
                except Exception:
                    pass

    payload, status = await anyio.to_thread.run_sync(_run)
    return JSONResponse(payload, status_code=status)


async def knowledge_query_benchmark_endpoint(request: Request) -> JSONResponse:
    """Read-only Splunk SPL Benchmark Sandbox (available to any authenticated analyst)."""
    runtime: WebRuntimeState = request.app.state.runtime
    try:
        body = await _parse_json_body(request)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    spl = str(body.get("spl") or "").strip()
    if not spl:
        return JSONResponse({"ok": False, "error": "spl is required."}, status_code=400)

    valid, reason = validate_readonly_spl(spl)
    if not valid:
        return JSONResponse({"ok": False, "error": f"Read-only SPL validation failed: {reason}"}, status_code=400)

    earliest_time = str(body.get("earliest_time") or "-24h").strip() or "-24h"
    latest_time = str(body.get("latest_time") or "now").strip() or "now"
    execution_strategy = str(body.get("execution_strategy") or "auto").strip().lower()
    if execution_strategy not in ("auto", "monolithic", "windowed"):
        execution_strategy = "auto"
    tenant_id = str(body.get("tenant_id") or "").strip()
    try:
        raw_ss = body.get("slice_seconds")
        slice_seconds = int(raw_ss) if raw_ss is not None else None
    except (TypeError, ValueError):
        slice_seconds = None

    def _run() -> tuple[dict[str, Any], int]:
        policy = runtime.ai_policy_store.load()
        if getattr(policy, "ai_kill_switch_active", False):
            return {"ok": False, "error": "AI Kill Switch is active; benchmark aborted."}, 409
        if not getattr(policy, "splunk_search_enabled", True):
            return {"ok": False, "error": "Splunk search is disabled by AI Policy."}, 403

        t0 = time.monotonic()
        try:
            cfg = get_splunk_config()
            client = SplunkClient(
                cfg.host,
                token=cfg.token,
                username=cfg.username,
                password=cfg.password,
                app=cfg.app,
                verify_ssl=cfg.verify_ssl,
            )
            if execution_strategy == "monolithic":
                res = client.run_search(
                    spl,
                    earliest=earliest_time,
                    latest=latest_time,
                    count=50,
                )
            else:
                res = run_windowed_splunk_search(
                    client,
                    spl,
                    earliest=earliest_time,
                    latest=latest_time,
                    count=50,
                    slice_seconds=slice_seconds,
                    max_slices=5,
                    max_concurrency=2,
                    is_killed_fn=lambda: bool(
                        getattr(runtime.ai_policy_store.load(), "ai_kill_switch_active", False)
                    ),
                )
            elapsed_ms = int((time.monotonic() - t0) * 1000)
            rows = list(res.get("results") or [])
            slice_meta = {
                "strategy": res.get("strategy", execution_strategy),
                "slice_count": res.get("slice_count"),
                "completed_slices": res.get("completed_slices"),
                "slice_seconds": res.get("slice_seconds"),
            }
            record_tool_query_telemetry(
                runtime.storage,
                run_id="benchmark_sandbox",
                event_key="benchmark_sandbox",
                tool_name="splunk_search",
                tool_args={
                    "spl": spl,
                    "earliest": earliest_time,
                    "latest": latest_time,
                    "execution_strategy": execution_strategy,
                    "tenant": tenant_id,
                },
                tool_output={"ok": True, "count": len(rows), "results": rows, "slice_telemetry": slice_meta},
                duration_ms=float(elapsed_ms),
            )
            return {
                "ok": True,
                "elapsed_ms": elapsed_ms,
                "result_count": len(rows),
                "truncated": bool(res.get("truncated")),
                "execution_strategy": res.get("strategy", execution_strategy),
                "slice_telemetry": redact_web_payload(slice_meta),
                "sample_rows": redact_web_payload(rows[:10]),
            }, 200
        except Exception as exc:
            elapsed_ms = int((time.monotonic() - t0) * 1000)
            record_tool_query_telemetry(
                runtime.storage,
                run_id="benchmark_sandbox",
                event_key="benchmark_sandbox",
                tool_name="splunk_search",
                tool_args={"spl": spl, "earliest": earliest_time, "latest": latest_time, "tenant": tenant_id},
                tool_output={"ok": False, "error": str(exc)},
                duration_ms=float(elapsed_ms),
            )
            return {"ok": False, "error": str(exc), "elapsed_ms": elapsed_ms}, 500

    payload, status = await anyio.to_thread.run_sync(_run)
    return JSONResponse(payload, status_code=status)


async def knowledge_query_strategy_lock_endpoint(request: Request) -> JSONResponse:
    if not _can_mutate_strategies(request):
        return JSONResponse(
            {"ok": False, "error": "Admin or Tier-2 unlock is required to lock or approve query strategies."},
            status_code=403,
        )
    runtime: WebRuntimeState = request.app.state.runtime
    entry_id = str(request.path_params.get("entry_id") or "").strip()
    if not entry_id:
        return JSONResponse({"ok": False, "error": "entry_id is required."}, status_code=400)
    try:
        body = await _parse_json_body(request)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    def _run() -> tuple[dict[str, Any], int]:
        existing = runtime.storage.get_learning(entry_id)
        if not existing:
            return {"ok": False, "error": f"Query strategy '{entry_id}' not found."}, 404
        locked = existing.get("locked", False)
        if "locked" in body:
            try:
                locked = parse_strict_bool(body["locked"], field_name="locked", default=bool(locked))
            except ValueError as exc:
                return {"ok": False, "error": str(exc)}, 400
        status_val = str(body.get("status") or existing.get("status") or "active").strip().lower()
        if status_val not in ("active", "pending", "archived"):
            status_val = "active"
        saved = runtime.storage.upsert_learning(
            entry_id=entry_id,
            category=existing.get("category") or "query_strategy",
            title=existing.get("title") or entry_id,
            content=existing.get("content") or "",
            tags=existing.get("tags") or [],
            source=existing.get("source") or "query_curator",
            status=status_val,
            confidence=float(existing.get("confidence") or 0.8),
            tenant_id=existing.get("tenant_id") or "",
            metadata=existing.get("metadata") or {},
            locked=bool(locked),
        )
        return {"ok": True, "entry": redact_web_payload(saved)}, 200

    payload, status = await anyio.to_thread.run_sync(_run)
    return JSONResponse(payload, status_code=status)
