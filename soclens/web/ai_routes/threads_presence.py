"""Free-Form thread history, Queue item chat tabs, and real-time analyst presence endpoints."""

from __future__ import annotations

import sqlite3
from typing import Any

import anyio
from sqlalchemy.exc import IntegrityError
from starlette.requests import Request

from soclens.web.fast_json import FastJSONResponse as JSONResponse
from soclens.web.security import (
    parse_strict_bool,
    redact_web_payload,
)
from soclens.web.state import WebRuntimeState

from .common import (
    _active_analyst,
    _filter_supported_kwargs,
    _normalize_optional_provider,
    _normalize_request_model,
    _parse_json_body,
    _publish_live_states,
    _sanitize_thread_dict,
)


async def ai_threads_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    viewer_id, owner_ws = _active_analyst(runtime, request)
    active_profile = (
        str(
            getattr(
                getattr(getattr(runtime, "storage", None), "config", None),
                "profile_name",
                "default",
            )
            or "default"
        ).strip()
        or "default"
    )
    if request.method.upper() == "GET":
        qp = request.query_params
        profile_name = str(qp.get("profile_name") or "").strip() or active_profile
        raw_scope = str(qp.get("scope") or "all").strip().lower()
        scope = raw_scope if raw_scope in ("all", "mine", "shared") else "all"
        try:
            limit = max(1, min(int(qp.get("limit") or 200), 500))
        except ValueError:
            limit = 200

        def _list() -> dict[str, Any]:
            list_kw = _filter_supported_kwargs(
                runtime.storage.list_freeform_threads,
                viewer_id=viewer_id,
                scope=scope,
            )
            threads = runtime.storage.list_freeform_threads(
                profile_name=profile_name,
                limit=limit,
                **list_kw,
            )
            share_users: list[dict[str, str]] = []
            try:
                share_fn = getattr(runtime.storage, "list_profile_share_users", None)
                if callable(share_fn):
                    share_users = share_fn(profile_name)
            except Exception:
                share_users = []
            return {
                "ok": True,
                "profile_name": profile_name,
                "analyst_id": viewer_id,
                "scope": scope,
                "share_users": share_users,
                "threads": redact_web_payload(_sanitize_thread_dict(threads)),
            }

        return JSONResponse(await anyio.to_thread.run_sync(_list))

    try:
        body = await _parse_json_body(request)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    title = str(body.get("title") or "New Hunt").strip() or "New Hunt"
    thread_id = str(body.get("thread_id") or "").strip() or None
    profile_name = str(body.get("profile_name") or "").strip() or active_profile
    try:
        pinned = parse_strict_bool(body.get("pinned"), field_name="pinned", default=False)
        is_shared = parse_strict_bool(body.get("is_shared"), field_name="is_shared", default=False)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)
    raw_shared_with = body.get("shared_with")
    shared_with: list[str] | None = (
        [str(x).strip() for x in raw_shared_with if str(x).strip()]
        if isinstance(raw_shared_with, list)
        else None
    )
    if shared_with:
        is_shared = True
    provider = _normalize_optional_provider(body.get("provider")) or ""
    persona_id = str(body.get("persona_id") or "").strip()[:128]
    model = (
        _normalize_request_model(
            body.get("model"),
            endpoint="/api/ai/threads",
            provider=provider or None,
        )
        or ""
    )

    def _create() -> tuple[dict[str, Any], int]:
        if thread_id is not None:
            chk_kw = _filter_supported_kwargs(
                runtime.storage.get_freeform_thread,
                profile_name="*",
            )
            existing = runtime.storage.get_freeform_thread(thread_id[:128], **chk_kw)
            if existing is not None:
                return {"ok": False, "error": f"Thread already exists: {thread_id}"}, 409
        try:
            create_kw = _filter_supported_kwargs(
                runtime.storage.create_freeform_thread,
                owner_id=viewer_id,
                owner_workstation=owner_ws,
                is_shared=is_shared,
                shared_with=shared_with,
                persona_id=persona_id,
            )
            created = runtime.storage.create_freeform_thread(
                thread_id=thread_id,
                title=title,
                profile_name=profile_name,
                pinned=pinned,
                provider=provider,
                model=model,
                **create_kw,
            )
        except (sqlite3.IntegrityError, IntegrityError):
            return {"ok": False, "error": f"Thread already exists: {thread_id}"}, 409
        if is_shared:
            runtime.sse_bus.publish(
                "freeform_thread_updated",
                {"thread_id": created.get("id", ""), "action": "shared", "actor_id": viewer_id},
            )
        return {"ok": True, "thread": redact_web_payload(_sanitize_thread_dict(created))}, 200

    payload, status = await anyio.to_thread.run_sync(_create)
    return JSONResponse(payload, status_code=status)


async def ai_thread_detail_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    thread_id = str(request.path_params.get("thread_id") or "").strip()
    if not thread_id:
        return JSONResponse({"ok": False, "error": "thread_id is required."}, status_code=400)

    viewer_id, _ = _active_analyst(runtime, request)
    method = request.method.upper()
    if method == "GET":
        def _get() -> tuple[dict[str, Any], int]:
            try:
                get_kw = _filter_supported_kwargs(
                    runtime.storage.get_freeform_thread,
                    viewer_id=viewer_id,
                    enforce_access=True,
                )
                thread = runtime.storage.get_freeform_thread(thread_id, **get_kw)
            except PermissionError as exc:
                return {"ok": False, "error": str(exc)}, 403
            if thread is None:
                return {"ok": False, "error": f"Thread not found: {thread_id}"}, 404
            return {"ok": True, "thread": redact_web_payload(_sanitize_thread_dict(thread))}, 200

        payload, status = await anyio.to_thread.run_sync(_get)
        return JSONResponse(payload, status_code=status)

    if method == "DELETE":
        def _del() -> tuple[dict[str, Any], int]:
            try:
                del_kw = _filter_supported_kwargs(
                    runtime.storage.delete_freeform_thread,
                    actor_id=viewer_id,
                    enforce_ownership=True,
                )
                deleted = runtime.storage.delete_freeform_thread(thread_id, **del_kw)
            except PermissionError as exc:
                return {"ok": False, "error": str(exc)}, 403
            if not deleted:
                return {"ok": False, "error": f"Thread not found: {thread_id}"}, 404
            clear_cp = getattr(runtime, "clear_copilot_conversations", None)
            if callable(clear_cp):
                clear_cp(f"freeform::{thread_id}::")
            try:
                list_runs_fn = getattr(runtime.storage, "list_ai_runs", None)
                if callable(list_runs_fn) and getattr(runtime, "storage_error", None) is None:
                    for active_r in list_runs_fn(
                        scope_type="freeform", scope_id=thread_id, active_only=True
                    ):
                        runtime.stop_active_ai_run(str(active_r.get("run_id") or ""))
                del_runs_fn = getattr(runtime.storage, "delete_ai_runs_for_scope", None)
                if callable(del_runs_fn) and getattr(runtime, "storage_error", None) is None:
                    del_runs_fn(scope_type="freeform", scope_id=thread_id)
                clear_fn = getattr(runtime.storage, "clear_live_chat_state", None)
                if callable(clear_fn) and getattr(runtime, "storage_error", None) is None:
                    clear_kw = _filter_supported_kwargs(clear_fn, all_actors=True)
                    if clear_fn(scope_type="freeform", scope_id=thread_id, **clear_kw):
                        _publish_live_states(runtime, scope_type="freeform", scope_id=thread_id)
            except Exception:
                pass
            runtime.sse_bus.publish(
                "freeform_thread_updated",
                {"thread_id": thread_id, "action": "deleted", "actor_id": viewer_id},
            )
            runtime.sse_bus.publish(
                "ai_run_updated",
                {"scope_type": "freeform", "scope_id": thread_id, "action": "deleted"},
            )
            return {"ok": True, "deleted": True, "thread_id": thread_id}, 200

        payload, status = await anyio.to_thread.run_sync(_del)
        return JSONResponse(payload, status_code=status)

    try:
        body = await _parse_json_body(request)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    title = str(body["title"]).strip() if "title" in body and body.get("title") is not None else None
    if "pinned" in body and body.get("pinned") is not None:
        try:
            pinned: bool | None = parse_strict_bool(body["pinned"], field_name="pinned", default=False)
        except ValueError as exc:
            return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)
    else:
        pinned = None
    if "is_shared" in body and body.get("is_shared") is not None:
        try:
            is_shared: bool | None = parse_strict_bool(body["is_shared"], field_name="is_shared", default=False)
        except ValueError as exc:
            return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)
    else:
        is_shared = None
    shared_with: list[str] | None = None
    if "shared_with" in body and body.get("shared_with") is not None:
        if not isinstance(body.get("shared_with"), list):
            return JSONResponse({"ok": False, "error": "shared_with must be a list of user IDs."}, status_code=400)
        shared_with = [str(x).strip() for x in body["shared_with"] if str(x).strip()]
        if shared_with and is_shared is None:
            is_shared = True
    provider = (
        (_normalize_optional_provider(body.get("provider")) or "")
        if "provider" in body and body.get("provider") is not None
        else None
    )
    persona_id = (
        str(body.get("persona_id") or "").strip()[:128]
        if "persona_id" in body and body.get("persona_id") is not None
        else None
    )
    model = (
        (
            _normalize_request_model(
                body.get("model"),
                endpoint=f"/api/ai/threads/{thread_id}",
                provider=provider,
            )
            or ""
        )
        if "model" in body and body.get("model") is not None
        else None
    )

    def _patch() -> tuple[dict[str, Any], int]:
        try:
            upd_kw = _filter_supported_kwargs(
                runtime.storage.update_freeform_thread,
                is_shared=is_shared,
                shared_with=shared_with,
                persona_id=persona_id,
                actor_id=viewer_id,
                enforce_ownership=True,
            )
            updated = runtime.storage.update_freeform_thread(
                thread_id,
                title=title,
                pinned=pinned,
                provider=provider,
                model=model,
                **upd_kw,
            )
        except PermissionError as exc:
            return {"ok": False, "error": str(exc)}, 403
        if updated is None:
            return {"ok": False, "error": f"Thread not found: {thread_id}"}, 404
        runtime.sse_bus.publish(
            "freeform_thread_updated",
            {
                "thread_id": thread_id,
                "action": "updated",
                "is_shared": bool(updated.get("is_shared")),
                "owner_id": str(updated.get("owner_id") or ""),
                "actor_id": viewer_id,
            },
        )
        return {"ok": True, "thread": redact_web_payload(_sanitize_thread_dict(updated))}, 200

    payload, status = await anyio.to_thread.run_sync(_patch)
    return JSONResponse(payload, status_code=status)


async def queue_chats_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    if request.method.upper() == "GET":
        event_key = str(request.query_params.get("event_key") or "").strip()
        if not event_key:
            return JSONResponse({"ok": False, "error": "event_key query param is required."}, status_code=400)

        def _list() -> dict[str, Any]:
            chats = runtime.storage.list_queue_item_chats(event_key)
            return {"ok": True, "event_key": event_key, "chats": redact_web_payload(chats)}

        return JSONResponse(await anyio.to_thread.run_sync(_list))

    try:
        body = await _parse_json_body(request)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    event_key = str(body.get("event_key") or "").strip()
    if not event_key:
        return JSONResponse({"ok": False, "error": "event_key is required."}, status_code=400)
    title = str(body.get("title") or "").strip()[:160]
    chat_id = str(body.get("chat_id") or "").strip()[:128] or None
    persona_id = str(body.get("persona_id") or "").strip()[:128]
    analyst_id, _ = _active_analyst(runtime, request)

    def _create() -> tuple[dict[str, Any], int]:
        try:
            qchat_kw = _filter_supported_kwargs(
                runtime.storage.create_queue_item_chat,
                persona_id=persona_id,
            )
            chat = runtime.storage.create_queue_item_chat(
                event_key,
                chat_id=chat_id,
                title=title,
                created_by=analyst_id,
                **qchat_kw,
            )
        except (sqlite3.IntegrityError, IntegrityError):
            return {"ok": False, "error": f"Chat already exists: {chat_id}"}, 409
        chats = runtime.storage.list_queue_item_chats(event_key)
        runtime.sse_bus.publish(
            "queue_chat_updated",
            {
                "action": "created",
                "event_key": event_key,
                "chat": redact_web_payload(chat),
                "analyst_id": analyst_id,
            },
        )
        return {
            "ok": True,
            "event_key": event_key,
            "chat": redact_web_payload(chat),
            "chats": redact_web_payload(chats),
        }, 200

    payload, status = await anyio.to_thread.run_sync(_create)
    return JSONResponse(payload, status_code=status)


async def queue_chat_detail_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    chat_id = str(request.path_params.get("chat_id") or "").strip()
    if not chat_id:
        return JSONResponse({"ok": False, "error": "chat_id is required."}, status_code=400)

    analyst_id, _ = _active_analyst(runtime, request)
    method = request.method.upper()
    if method == "DELETE":
        event_key = str(request.query_params.get("event_key") or "").strip() or None
        if event_key is None:
            try:
                body = await _parse_json_body(request)
                event_key = str(body.get("event_key") or "").strip() or None
            except ValueError:
                pass

        def _delete() -> tuple[dict[str, Any], int]:
            deleted = runtime.storage.delete_queue_item_chat(chat_id, event_key=event_key)
            if not deleted:
                return {"ok": False, "error": f"Queue chat not found: {chat_id}"}, 404
            clear_cp = getattr(runtime, "clear_copilot_conversations", None)
            if callable(clear_cp) and event_key:
                clear_cp(f"queue::{event_key}::{chat_id}::")
            try:
                list_runs_fn = getattr(runtime.storage, "list_ai_runs", None)
                if callable(list_runs_fn) and event_key and getattr(runtime, "storage_error", None) is None:
                    for active_r in list_runs_fn(
                        scope_type="queue", scope_id=event_key, sub_id=chat_id, active_only=True
                    ):
                        runtime.stop_active_ai_run(str(active_r.get("run_id") or ""))
                del_runs_fn = getattr(runtime.storage, "delete_ai_runs_for_scope", None)
                if callable(del_runs_fn) and event_key and getattr(runtime, "storage_error", None) is None:
                    del_runs_fn(scope_type="queue", scope_id=event_key, sub_id=chat_id)
                clear_fn = getattr(runtime.storage, "clear_live_chat_state", None)
                if callable(clear_fn) and event_key and getattr(runtime, "storage_error", None) is None:
                    clear_kw = _filter_supported_kwargs(clear_fn, all_actors=True)
                    if clear_fn(
                        scope_type="queue",
                        scope_id=event_key,
                        sub_id=chat_id,
                        **clear_kw,
                    ):
                        _publish_live_states(
                            runtime, scope_type="queue", scope_id=event_key, sub_id=chat_id
                        )
            except Exception:
                pass
            runtime.sse_bus.publish(
                "queue_chat_updated",
                {
                    "action": "deleted",
                    "chat_id": chat_id,
                    "event_key": event_key or "",
                    "analyst_id": analyst_id,
                },
            )
            if event_key:
                runtime.sse_bus.publish(
                    "ai_run_updated",
                    {"scope_type": "queue", "scope_id": event_key, "sub_id": chat_id, "action": "deleted"},
                )
            return {"ok": True, "deleted": True, "chat_id": chat_id}, 200

        payload, status = await anyio.to_thread.run_sync(_delete)
        return JSONResponse(payload, status_code=status)

    try:
        body = await _parse_json_body(request)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    title = str(body.get("title") or "").strip()[:160]
    persona_id = (
        str(body.get("persona_id") or "").strip()[:128]
        if "persona_id" in body and body.get("persona_id") is not None
        else None
    )
    event_key_body = str(body.get("event_key") or "").strip()
    if not title and persona_id is None:
        return JSONResponse({"ok": False, "error": "title or persona_id is required."}, status_code=400)

    def _rename() -> tuple[dict[str, Any], int]:
        ren_kw = _filter_supported_kwargs(
            runtime.storage.rename_queue_item_chat,
            event_key=event_key_body or None,
            persona_id=persona_id,
        )
        updated = runtime.storage.rename_queue_item_chat(chat_id, title=title or None, **ren_kw)
        if updated is None and chat_id == "default" and event_key_body:
            qchat_kw = _filter_supported_kwargs(
                runtime.storage.create_queue_item_chat,
                persona_id=persona_id or "",
            )
            runtime.storage.create_queue_item_chat(
                event_key_body,
                chat_id="default",
                title=title or "Main Triage Chat",
                created_by=analyst_id,
                **qchat_kw,
            )
            updated = runtime.storage.rename_queue_item_chat(chat_id, title=title or None, **ren_kw)
        if updated is None:
            return {"ok": False, "error": f"Queue chat not found: {chat_id}"}, 404
        runtime.sse_bus.publish(
            "queue_chat_updated",
            {
                "action": "renamed",
                "event_key": str(updated.get("event_key") or event_key_body),
                "chat": redact_web_payload(updated),
                "analyst_id": analyst_id,
            },
        )
        return {"ok": True, "chat": redact_web_payload(updated)}, 200

    payload, status = await anyio.to_thread.run_sync(_rename)
    return JSONResponse(payload, status_code=status)

async def chat_presence_endpoint(request: Request) -> JSONResponse:
    """Get or update live typing/streaming presence across shared chats."""
    runtime: WebRuntimeState = request.app.state.runtime
    if request.method.upper() == "GET":
        qp = request.query_params
        scope_type = str(qp.get("scope_type") or "").strip().lower() or None
        scope_id = str(qp.get("scope_id") or "").strip() or None
        sub_id = str(qp.get("sub_id") or "").strip() if "sub_id" in qp else None
        viewer_id, _ = _active_analyst(runtime, request)

        def _get() -> tuple[dict[str, Any], int]:
            if scope_type == "freeform" and scope_id:
                try:
                    get_kw = _filter_supported_kwargs(
                        runtime.storage.get_freeform_thread,
                        viewer_id=viewer_id,
                        enforce_access=True,
                        include_messages=False,
                    )
                    t = runtime.storage.get_freeform_thread(scope_id, **get_kw)
                except PermissionError as exc:
                    return {"ok": False, "error": str(exc)}, 403
                if t is None:
                    return {"ok": False, "error": f"Thread not found: {scope_id}"}, 404
            states: list[dict[str, Any]] = []
            try:
                if getattr(runtime, "storage_error", None) is None:
                    states = runtime.storage.list_live_chat_states(
                        scope_type=scope_type, scope_id=scope_id, sub_id=sub_id
                    )
            except Exception:
                states = []
            return {"ok": True, "states": list(redact_web_payload(states))}, 200

        payload, status = await anyio.to_thread.run_sync(_get)
        return JSONResponse(payload, status_code=status, headers={"Cache-Control": "no-store"})

    try:
        body = await _parse_json_body(request)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    scope_type = str(body.get("scope_type") or "freeform").strip().lower()
    if scope_type not in ("freeform", "queue"):
        return JSONResponse({"ok": False, "error": "scope_type must be 'freeform' or 'queue'."}, status_code=400)
    scope_id = str(body.get("scope_id") or "").strip()[:255]
    if not scope_id:
        return JSONResponse({"ok": False, "error": "scope_id is required."}, status_code=400)
    sub_id = str(body.get("sub_id") or "").strip()[:128]
    client_id = str(body.get("client_id") or "").strip()[:64]
    raw_kind = str(body.get("kind") or "typing").strip().lower()
    if raw_kind not in ("typing", "stream"):
        return JSONResponse({"ok": False, "error": "kind must be 'typing' or 'stream'."}, status_code=400)
    try:
        typing = parse_strict_bool(body.get("typing"), field_name="typing", default=True)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    actor_id, _ = _active_analyst(runtime, request)

    def _update() -> tuple[dict[str, Any], int]:
        if scope_type == "freeform":
            try:
                get_kw = _filter_supported_kwargs(
                    runtime.storage.get_freeform_thread,
                    viewer_id=actor_id,
                    enforce_access=True,
                    include_messages=False,
                )
                thread = runtime.storage.get_freeform_thread(scope_id, **get_kw)
            except PermissionError as exc:
                return {"ok": False, "error": str(exc)}, 403
            if thread is None:
                return {"ok": False, "error": f"Thread not found: {scope_id}"}, 404

        if getattr(runtime, "storage_error", None) is None:
            if typing:
                if raw_kind == "stream":
                    live_payload: dict[str, Any] = {
                        "question": str(body.get("question") or "").strip()[:4000],
                        "mode": str(body.get("mode") or "full_investigation").strip()[:64],
                        "content": str(body.get("content") or "").strip()[:4000],
                        "tool_calls": [],
                        "status": "running",
                    }
                    ttl = 90.0
                else:
                    live_payload = {"status": "typing"}
                    if body.get("persona_id") is not None:
                        live_payload["persona_id"] = str(body.get("persona_id") or "").strip()[:128]
                    ttl = 14.0
                runtime.storage.upsert_live_chat_state(
                    scope_type=scope_type,
                    scope_id=scope_id,
                    sub_id=sub_id,
                    actor_id=actor_id,
                    client_id=client_id,
                    kind=raw_kind,
                    payload=live_payload,
                    ttl_seconds=ttl,
                )
            else:
                runtime.storage.clear_live_chat_state(
                    scope_type=scope_type,
                    scope_id=scope_id,
                    sub_id=sub_id,
                    actor_id=actor_id,
                    client_id=client_id,
                    kind=raw_kind,
                )
        states = _publish_live_states(
            runtime, scope_type=scope_type, scope_id=scope_id, sub_id=sub_id
        )
        return {"ok": True, "states": states}, 200

    payload, status = await anyio.to_thread.run_sync(_update)
    return JSONResponse(payload, status_code=status, headers={"Cache-Control": "no-store"})
