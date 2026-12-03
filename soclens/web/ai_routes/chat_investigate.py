"""Streaming Free-Form AI Threat Hunt and Queue Triage investigation endpoints."""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import AsyncIterator
from typing import Any

import anyio
from starlette.requests import Request
from starlette.responses import (
    JSONResponse,
    StreamingResponse,
)

from soclens.agent.policy import InvestigationMode
from soclens.events import UniqueEvent
from soclens.llm_runtime import (
    SOC_PROMPT_TEMPLATES,
    infer_ai_verdict,
    normalize_concise_ticket_note,
)
from soclens.web.security import (
    parse_strict_bool,
    redact_web_payload,
)
from soclens.web.sse import format_sse
from soclens.web.state import WebRuntimeState

from .common import (
    _accepts_kwarg,
    _active_analyst,
    _entry_to_dict,
    _extract_chat_tabs_fallback,
    _filter_supported_kwargs,
    _normalize_optional_provider,
    _normalize_request_model,
    _optional_runtime_llm_factory,
    _parse_json_body,
    _parse_learn_tags,
    _sentinel_model_fallback_reason,
    logger,
)
from .run_tracker import (
    _LiveAIRunTracker,
    _start_worker_thread,
)


async def ai_chat_stream_endpoint(request: Request) -> Any:
    runtime: WebRuntimeState = request.app.state.runtime

    if request.method.upper() != "POST":
        return JSONResponse(
            {"ok": False, "error": "Method not allowed; use POST with X-SOCLens-Token."},
            status_code=405,
        )

    try:
        body = await _parse_json_body(request)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    user_prompt = str(body.get("prompt") or body.get("user_prompt") or "").strip()
    attached_context = str(body.get("attached_context") or "").strip() or None
    attached_title = str(body.get("attached_title") or "").strip() or None
    thread_id = str(body.get("thread_id") or "").strip() or None
    session_id = str(body.get("session_id") or thread_id or "chat-1").strip() or "chat-1"
    persona_id = str(body.get("persona_id") or "").strip()[:128] or None
    provider = _normalize_optional_provider(body.get("provider"))
    raw_model = body.get("model")
    model = _normalize_request_model(
        raw_model,
        endpoint="/api/ai/chat/stream",
        provider=provider,
    )
    sentinel_reason = _sentinel_model_fallback_reason(raw_model, model)
    mode_raw = str(body.get("mode") or "").strip().lower()
    try:
        if "enable_tools" in body and body.get("enable_tools") is not None:
            enable_tools = parse_strict_bool(
                body.get("enable_tools"), field_name="enable_tools", default=True
            )
        else:
            enable_tools = mode_raw != "ask_only"
        confirm_learn = parse_strict_bool(
            body.get("confirm_learn"), field_name="confirm_learn", default=False
        )
        include_short_note = parse_strict_bool(
            body.get("include_short_note"), field_name="include_short_note", default=False
        )
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)
    history_raw = body.get("history")
    history = [h for h in history_raw if isinstance(h, dict)] if isinstance(history_raw, list) else []

    if not user_prompt and not attached_context:
        return JSONResponse(
            {"ok": False, "error": "Enter a prompt or attach context before sending."},
            status_code=400,
        )

    lower_prompt = user_prompt.lower()
    if lower_prompt == "/learn":
        return JSONResponse(
            {"ok": False, "error": "Usage: /learn <lesson text>"},
            status_code=400,
        )

    if lower_prompt.startswith("/learn") and len(user_prompt) > 6 and user_prompt[6].isspace():
        lesson = user_prompt[6:].strip()
        if not lesson:
            return JSONResponse(
                {"ok": False, "error": "Usage: /learn <lesson text>"},
                status_code=400,
            )
        try:
            learn_tags = _parse_learn_tags(body.get("tags"))
            ai_enrich = parse_strict_bool(body.get("ai_enrich"), field_name="ai_enrich", default=False)
        except ValueError as exc:
            return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)
        first_line = lesson.splitlines()[0].strip()[:80] or "Manual SOC Learning"
        explicit_title = str(body.get("title") or "").strip()
        explicit_content = str(body.get("content") or "").strip()
        explicit_category = str(body.get("category") or "").strip()
        disposition = str(body.get("disposition") or "").strip()
        refinement = str(body.get("refinement") or "").strip()
        previous_draft = body.get("previous_draft") if isinstance(body.get("previous_draft"), dict) else None
        analyst_id, _ = _active_analyst(runtime, request)
        actor = analyst_id or "web-analyst"
        llm_factory = _optional_runtime_llm_factory(runtime)
        if thread_id is not None and getattr(runtime, "storage_error", None) is None:
            def _check_learn_thread_access() -> str | None:
                try:
                    get_kw = _filter_supported_kwargs(
                        runtime.storage.get_freeform_thread,
                        viewer_id=analyst_id,
                        enforce_access=True,
                        include_messages=False,
                    )
                    runtime.storage.get_freeform_thread(thread_id, **get_kw)
                    return None
                except PermissionError as exc:
                    return str(exc)

            access_err = await anyio.to_thread.run_sync(_check_learn_thread_access)
            if access_err is not None:
                return JSONResponse({"ok": False, "error": access_err}, status_code=403)

        async def _learn_stream() -> AsyncIterator[str]:
            if confirm_learn:
                try:
                    final_title = explicit_title
                    final_content = explicit_content or lesson
                    final_category = explicit_category or "environment_fact"
                    final_tags = learn_tags
                    if ai_enrich and not final_title:
                        drafted = await anyio.to_thread.run_sync(
                            lambda: runtime.learning_manager.draft_lesson_with_ai(
                                note=final_content,
                                disposition=disposition,
                                context=attached_context or "",
                                category_hint=explicit_category,
                                refinement=refinement,
                                previous_draft=previous_draft,
                                llm_client_factory=llm_factory,
                                provider=provider,
                                model=model,
                            )
                        )
                        draft_obj = drafted.get("draft") or {}
                        final_title = str(draft_obj.get("title") or "").strip() or first_line
                        final_content = str(draft_obj.get("content") or "").strip() or final_content
                        final_category = str(draft_obj.get("category") or final_category)
                        if not final_tags:
                            final_tags = tuple(draft_obj.get("tags") or ())
                    if not final_title:
                        final_title = first_line
                    created = await anyio.to_thread.run_sync(
                        lambda: runtime.learning_manager.submit_manual_learn(
                            title=final_title,
                            content=final_content,
                            category=final_category,  # type: ignore[arg-type]
                            tags=final_tags,
                            actor=actor,
                            llm_client_factory=llm_factory,
                        )
                    )
                    entry_dict = _entry_to_dict(created)
                    saved_ev: dict[str, Any] = {
                        "ok": True,
                        "entry": entry_dict,
                        "session_id": session_id,
                    }
                    done_ev: dict[str, Any] = {
                        "ok": True,
                        "status": "completed",
                        "session_id": session_id,
                        "content": f"Saved learning: {entry_dict.get('title', final_title)}",
                    }
                    if thread_id is not None:
                        saved_ev["thread_id"] = thread_id
                        done_ev["thread_id"] = thread_id
                    yield format_sse("learn_saved", saved_ev)
                    yield format_sse("done", dict(redact_web_payload(done_ev)))
                except (ValueError, TypeError) as exc:
                    yield format_sse("error", {"ok": False, "error": str(redact_web_payload(str(exc)))})
            else:
                try:
                    drafted = await anyio.to_thread.run_sync(
                        lambda: runtime.learning_manager.draft_lesson_with_ai(
                            note=lesson,
                            disposition=disposition,
                            context=attached_context or "",
                            category_hint=explicit_category,
                            refinement=refinement,
                            previous_draft=previous_draft,
                            llm_client_factory=llm_factory,
                            provider=provider,
                            model=model,
                        )
                    )
                    draft_obj = dict(drafted.get("draft") or {})
                    preview_payload: dict[str, Any] = {
                        "title": explicit_title or str(draft_obj.get("title") or first_line),
                        "content": explicit_content or str(draft_obj.get("content") or lesson),
                        "category": explicit_category or str(draft_obj.get("category") or "environment_fact"),
                        "tags": list(learn_tags) if learn_tags else list(draft_obj.get("tags") or []),
                        "disposition": str(draft_obj.get("disposition") or disposition or ""),
                        "note": lesson,
                        "ai_generated": bool(draft_obj.get("ai_generated", False)),
                        "guard": drafted.get("guard") or {},
                        "session_id": session_id,
                    }
                    done_preview_ev: dict[str, Any] = {
                        "ok": True,
                        "status": "learn_preview",
                        "session_id": session_id,
                        "content": f"Ready to teach: {preview_payload['title']}",
                    }
                    if thread_id is not None:
                        preview_payload["thread_id"] = thread_id
                        done_preview_ev["thread_id"] = thread_id
                    yield format_sse(
                        "learn_preview",
                        dict(redact_web_payload(preview_payload)),
                    )
                    yield format_sse(
                        "done",
                        dict(redact_web_payload(done_preview_ev)),
                    )
                except (ValueError, TypeError) as exc:
                    yield format_sse("error", {"ok": False, "error": str(redact_web_payload(str(exc)))})

        return StreamingResponse(
            _learn_stream(),
            status_code=200,
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache, no-store", "X-Accel-Buffering": "no"},
        )

    template_key = str(body.get("template") or "").strip().lower()
    analyst_actions = str(body.get("analyst_actions") or "").strip()
    regenerate_reason = str(body.get("regenerate_reason") or "").strip()
    effective_prompt = user_prompt
    if regenerate_reason:
        logger.info(
            "AI chat/note generation requested with regenerate_reason (template=%s, session=%s).",
            template_key or "freeform",
            session_id,
        )
    extra_analyst_parts: list[str] = []
    if analyst_actions:
        extra_analyst_parts.append(
            "<analyst_actions_reported>\n"
            f"{analyst_actions}\n"
            "</analyst_actions_reported>"
        )
    if regenerate_reason:
        extra_analyst_parts.append(
            "<regenerate_reason>\n"
            f"{regenerate_reason}\n"
            "</regenerate_reason>"
        )
    if extra_analyst_parts:
        extra_block = "\n\n".join(extra_analyst_parts)
        effective_prompt = (
            f"{effective_prompt}\n\n{extra_block}"
            if effective_prompt
            else extra_block
        )
    template_system_prompt: str | None = None
    if template_key and template_key in SOC_PROMPT_TEMPLATES and template_key != "freeform":
        tmpl = SOC_PROMPT_TEMPLATES[template_key]
        if isinstance(tmpl, dict):
            user_prefix = str(tmpl.get("user_prefix") or "")
            if user_prefix:
                effective_prompt = (
                    f"{user_prefix}{effective_prompt}"
                    if effective_prompt
                    else user_prefix.strip()
                )
            sys_override = str(tmpl.get("system_prompt") or "").strip()
            if sys_override:
                template_system_prompt = sys_override

    client_id = str(body.get("client_id") or "").strip()[:64]
    viewer_id, _ = _active_analyst(runtime, request)
    start_profile = (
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
    thread_is_shared = False
    if thread_id is not None:
        def _prepare_thread() -> tuple[dict[str, Any] | None, str | None, int]:
            try:
                get_kw = _filter_supported_kwargs(
                    runtime.storage.get_freeform_thread,
                    viewer_id=viewer_id,
                    enforce_access=True,
                )
                thread = runtime.storage.get_freeform_thread(thread_id, **get_kw)
            except PermissionError as exc:
                return None, str(exc), 403
            if thread is None:
                return None, f"Thread not found: {thread_id}", 404
            seeded_history = list(history)
            if not seeded_history:
                for msg in thread.get("messages") or []:
                    if isinstance(msg, dict) and msg.get("role") in ("user", "assistant"):
                        seeded_history.append(
                            {
                                "role": str(msg["role"]),
                                "content": str(msg.get("content") or ""),
                            }
                        )
            append_kw = _filter_supported_kwargs(
                runtime.storage.append_freeform_message,
                author_id=viewer_id,
            )
            prompt_saved = user_prompt or (attached_title or "Attached context")
            runtime.storage.append_freeform_message(
                thread_id,
                role="user",
                content=prompt_saved,
                **append_kw,
            )
            is_shared = bool(thread.get("is_shared"))
            try:
                clear_fn = getattr(runtime.storage, "clear_live_chat_state", None)
                if callable(clear_fn):
                    clear_fn(
                        scope_type="freeform",
                        scope_id=thread_id,
                        actor_id=viewer_id,
                        client_id=client_id,
                        kind="typing",
                    )
            except Exception:
                pass
            runtime.sse_bus.publish(
                "freeform_thread_updated",
                {
                    "thread_id": thread_id,
                    "action": "user_message",
                    "actor_id": viewer_id,
                    "client_id": client_id,
                    "is_shared": is_shared,
                },
            )
            return {"history": seeded_history, "is_shared": is_shared}, None, 200

        prep_res, prep_err, prep_status = await anyio.to_thread.run_sync(_prepare_thread)
        if prep_err is not None:
            return JSONResponse({"ok": False, "error": prep_err}, status_code=prep_status)
        if prep_res is not None:
            history = prep_res["history"]
            thread_is_shared = bool(prep_res.get("is_shared"))

    safe_session_id = str(redact_web_payload(session_id))
    run_id = uuid.uuid4().hex
    tracker = _LiveAIRunTracker(
        runtime,
        run_id=run_id,
        scope_type="freeform",
        scope_id=thread_id or safe_session_id,
        live_scope_id=thread_id or "",
        sub_id="default",
        actor_id=viewer_id,
        client_id=client_id,
        provider=provider or "",
        model=model or "",
        mode="full_investigation" if enable_tools else "ask_only",
        question=user_prompt or (attached_title or ""),
        initial_phase="Starting AI Threat Hunt…",
        safe_session_id=safe_session_id,
    )

    def _run_chat() -> None:
        final_status = "completed"
        final_content = ""
        final_thinking: list[str] = []
        final_tools: list[dict[str, Any]] = []
        resolved_provider = provider or ""
        resolved_model = model or ""
        final_error = ""
        try:
            copilot_scope = f"freeform::{thread_id or safe_session_id}::{provider or 'default'}"
            if bool(body.get("reset_copilot_session")):
                clear_cp = getattr(runtime, "clear_copilot_conversations", None)
                if callable(clear_cp):
                    clear_cp(copilot_scope)
            get_cp = getattr(runtime, "get_copilot_conversation", None)
            saved_cp = get_cp(copilot_scope) if callable(get_cp) else {}
            explicit_cid = str(body.get("conversation_id") or "").strip() or None
            chat_kwargs: dict[str, Any] = {
                "user_prompt": effective_prompt,
                "history": history,
                "attached_context": attached_context,
                "attached_title": attached_title,
                "session_id": session_id,
                "provider": provider,
                "model": model,
                "enable_tools": enable_tools,
                "stop_event": tracker.stop_event,
                "stream_callback": tracker.on_token,
                "tool_event_callback": tracker.on_tool,
            }
            if _accepts_kwarg(runtime.ai_orchestrator.chat, "run_id"):
                chat_kwargs["run_id"] = run_id
            if _accepts_kwarg(runtime.ai_orchestrator.chat, "status_callback"):
                chat_kwargs["status_callback"] = tracker.on_phase
            if _accepts_kwarg(runtime.ai_orchestrator.chat, "system_prompt_override"):
                chat_kwargs["system_prompt_override"] = template_system_prompt
            if _accepts_kwarg(runtime.ai_orchestrator.chat, "thinking_callback"):
                chat_kwargs["thinking_callback"] = tracker.on_thinking
            if persona_id and _accepts_kwarg(runtime.ai_orchestrator.chat, "persona_id"):
                chat_kwargs["persona_id"] = persona_id
            if sentinel_reason is not None and _accepts_kwarg(
                runtime.ai_orchestrator.chat, "model_fallback_reason"
            ):
                chat_kwargs["model_fallback_reason"] = sentinel_reason
            if _accepts_kwarg(runtime.ai_orchestrator.chat, "conversation_id"):
                cid_val = explicit_cid or saved_cp.get("conversation_id")
                if cid_val:
                    chat_kwargs["conversation_id"] = cid_val
            if _accepts_kwarg(runtime.ai_orchestrator.chat, "conversation_token"):
                ctok_val = saved_cp.get("conversation_token")
                if ctok_val:
                    chat_kwargs["conversation_token"] = ctok_val
            if _accepts_kwarg(runtime.ai_orchestrator.chat, "watermark"):
                wm_val = saved_cp.get("watermark")
                if wm_val:
                    chat_kwargs["watermark"] = wm_val

            res = runtime.ai_orchestrator.chat(**chat_kwargs)
            tracker.flush_redactors()

            if res.status != "error":
                set_cp = getattr(runtime, "set_copilot_conversation", None)
                if callable(set_cp):
                    set_cp(
                        copilot_scope,
                        conversation_id=getattr(res, "conversation_id", None),
                        conversation_token=getattr(res, "conversation_token", None),
                        watermark=getattr(res, "watermark", None),
                    )

            resolved_provider = getattr(res, "provider", None) or provider or ""
            resolved_model = getattr(res, "model", None) or model or ""
            final_status = str(getattr(res, "status", None) or "completed")
            if tracker.stop_event.is_set() and final_status not in ("completed", "error"):
                final_status = "cancelled"
            final_error = str(getattr(res, "error", "") or "")
            if final_status == "error":
                logger.warning(
                    "AI chat stream completed with error (session=%s, provider=%s, model=%s): %s",
                    safe_session_id,
                    resolved_provider or "<default>",
                    resolved_model or "<unset>",
                    redact_web_payload(final_error or "unknown error"),
                )
            else:
                logger.info(
                    "AI chat stream completed (session=%s, provider=%s, model=%s, status=%s).",
                    safe_session_id,
                    resolved_provider or "<default>",
                    resolved_model or "<unset>",
                    final_status,
                )

            done_payload = _entry_to_dict(res)
            done_payload.pop("conversation_token", None)
            done_payload["server_run_id"] = run_id
            done_payload["run_id"] = done_payload.get("run_id") or run_id
            done_payload["ok"] = final_status != "error"
            raw_matched = getattr(res, "matched_findings", None) or []
            matched_findings = list(redact_web_payload(raw_matched)) if isinstance(raw_matched, list) else []
            done_payload["matched_findings"] = matched_findings

            final_thinking = tracker.joined_thinking_list(getattr(res, "thinking_steps", None))
            done_payload["thinking_steps"] = final_thinking
            final_tools = list(getattr(res, "tool_calls", []) or []) or list(tracker.tools)
            done_payload["tool_calls"] = final_tools

            raw_res_content = str(getattr(res, "content", "") or "")
            partial_streamed = tracker.partial_content_text().strip()
            if final_status == "cancelled" and raw_res_content.strip() in (
                "",
                "Investigation cancelled.",
            ):
                if partial_streamed:
                    final_content = (
                        partial_streamed + "\n\n> *[Stopped by analyst — partial progress saved]*"
                    )
                elif final_thinking or final_tools:
                    final_content = "*[Stopped by analyst — partial reasoning/tool progress saved]*"
                else:
                    final_content = "Investigation cancelled."
                done_payload["content"] = final_content
                done_payload["status"] = "cancelled"
            else:
                final_content = raw_res_content

            short_note = ""
            if (
                template_key in ("concise_ticket_note", "draft_closing_note")
                or include_short_note
            ) and bool(final_content):
                short_note = str(
                    redact_web_payload(normalize_concise_ticket_note(final_content))
                )
            done_payload["short_note"] = short_note
            if thread_id is not None:
                done_payload["thread_id"] = thread_id

            should_persist = thread_id is not None and (
                final_status != "error"
                or bool(partial_streamed or final_thinking or final_tools)
            )
            if should_persist and thread_id is not None:
                persist_text = final_content
                if final_status == "error" and not persist_text.strip():
                    persist_text = f"Error: {redact_web_payload(final_error or 'Run failed')} (partial progress preserved)"
                try:
                    append_kw = _filter_supported_kwargs(
                        runtime.storage.append_freeform_message,
                        author_id=viewer_id,
                        profile_name=start_profile,
                    )
                    runtime.storage.append_freeform_message(
                        thread_id,
                        role="assistant",
                        content=persist_text,
                        thinking_steps=final_thinking,
                        tool_calls=final_tools,
                        matched_findings=matched_findings,
                        short_note=short_note,
                        **append_kw,
                    )
                    runtime.sse_bus.publish(
                        "freeform_thread_updated",
                        {
                            "thread_id": thread_id,
                            "profile_name": start_profile,
                            "action": "message",
                            "actor_id": viewer_id,
                            "client_id": client_id,
                            "is_shared": thread_is_shared,
                            "run_id": run_id,
                            "status": final_status,
                        },
                    )
                except Exception as exc:
                    logger.warning(
                        "Failed to persist assistant freeform message to thread %s: %s",
                        thread_id,
                        redact_web_payload(str(exc)),
                    )

            if final_status == "error" and final_error:
                tracker.push_sse(
                    "error",
                    {**done_payload, "ok": False, "error": str(redact_web_payload(final_error))},
                )
            else:
                tracker.push_sse("done", done_payload)
        except Exception as exc:
            final_status = "error"
            final_error = str(exc)
            logger.error(
                "AI chat stream exception (session=%s, provider=%s, model=%s): %s",
                safe_session_id,
                provider or "<default>",
                model or "<unset>",
                redact_web_payload(str(exc)),
                exc_info=True,
            )
            tracker.flush_redactors()
            final_thinking = tracker.joined_thinking_list()
            final_tools = list(tracker.tools)
            final_content = tracker.partial_content_text()
            tracker.push_sse(
                "error",
                {
                    "ok": False,
                    "error": str(redact_web_payload(str(exc))),
                    "session_id": safe_session_id,
                    "run_id": run_id,
                },
            )
        finally:
            tracker.clear_live()
            tracker.finish(
                status=final_status,
                final_content=final_content,
                thinking_steps=final_thinking,
                tool_calls=final_tools,
                provider=resolved_provider,
                model=resolved_model,
                error=final_error,
            )

    async def _chat_event_generator() -> AsyncIterator[str]:
        loop = asyncio.get_running_loop()
        queue: asyncio.Queue[tuple[str, Any] | None] = asyncio.Queue()
        tracker.add_subscriber(loop, queue)
        await anyio.to_thread.run_sync(tracker.start)
        _start_worker_thread(_run_chat, name=f"soclens-ff-{run_id[:8]}")
        yield format_sse(
            "run_started",
            {
                "ok": True,
                "run_id": run_id,
                "server_run_id": run_id,
                "thread_id": thread_id,
                "session_id": safe_session_id,
                "phase": tracker.phase,
                "provider": tracker.provider,
                "model": tracker.model,
                "started_at": tracker.started_at,
            },
        )
        try:
            while True:
                item = await queue.get()
                if item is None:
                    break
                ev_type, ev_data = item
                yield format_sse(ev_type, ev_data)
        finally:
            tracker.remove_subscriber(loop, queue)

    return StreamingResponse(
        _chat_event_generator(),
        status_code=200,
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache, no-store",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


async def ai_investigate_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    try:
        body = await _parse_json_body(request)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    event_key = str(body.get("event_key") or "").strip()
    event_context = str(body.get("event_context") or "").strip()
    if not event_key:
        event_key = "web_ad_hoc::manual"
    if not event_context and not body.get("question"):
        return JSONResponse(
            {"ok": False, "error": "Provide 'event_context' or 'question' for investigation."},
            status_code=400,
        )

    raw_mode = str(body.get("mode") or "ask_only").strip()
    mode: InvestigationMode = (
        "full_investigation" if raw_mode == "full_investigation" else "ask_only"
    )
    template_key = str(body.get("template") or "").strip().lower()
    template_system_prompt: str | None = None
    question = str(body.get("question") or "").strip()
    if template_key and template_key in SOC_PROMPT_TEMPLATES and template_key != "freeform":
        tmpl = SOC_PROMPT_TEMPLATES[template_key]
        if isinstance(tmpl, dict):
            user_prefix = str(tmpl.get("user_prefix") or "")
            if user_prefix and not question.startswith(user_prefix.strip()):
                question = f"{user_prefix}{question}" if question else user_prefix.strip()
            sys_override = str(tmpl.get("system_prompt") or "").strip()
            if sys_override:
                template_system_prompt = sys_override
    analyst_actions = str(body.get("analyst_actions") or "").strip()
    if analyst_actions:
        question = (
            f"{question}\n\n<analyst_actions_reported>\n{analyst_actions}\n</analyst_actions_reported>"
            if question
            else f"<analyst_actions_reported>\n{analyst_actions}\n</analyst_actions_reported>"
        )
    provider = _normalize_optional_provider(body.get("provider"))
    raw_model = body.get("model")
    model = _normalize_request_model(
        raw_model,
        endpoint="/api/ai/investigate",
        provider=provider,
    )
    sentinel_reason = _sentinel_model_fallback_reason(raw_model, model)
    raw_chat_id = str(body.get("chat_id") or "").strip()[:128]
    effective_chat_id = raw_chat_id or "default"
    raw_chat_title = str(body.get("chat_title") or "").strip()[:160]
    client_id = str(body.get("client_id") or "").strip()[:64]
    analyst_id, _ = _active_analyst(runtime, request)
    start_profile = (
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

    lower_question = question.lower()
    persona_id = str(body.get("persona_id") or "").strip()[:128] or None
    if lower_question == "/learn":
        return JSONResponse(
            {"ok": False, "error": "Usage: /learn <what is good/bad or institutional takeaway>"},
            status_code=400,
        )
    if lower_question.startswith("/learn") and len(question) > 6 and question[6].isspace():
        learn_note = question[6:].strip()
        if not learn_note:
            return JSONResponse(
                {"ok": False, "error": "Usage: /learn <what is good/bad or institutional takeaway>"},
                status_code=400,
            )
        try:
            confirm_learn = parse_strict_bool(
                body.get("confirm_learn"), field_name="confirm_learn", default=False
            )
            ai_enrich = parse_strict_bool(
                body.get("ai_enrich"), field_name="ai_enrich", default=False
            )
            learn_tags = _parse_learn_tags(body.get("tags"))
        except ValueError as exc:
            return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

        explicit_title = str(body.get("title") or "").strip()
        explicit_content = str(body.get("content") or "").strip()
        explicit_category = str(body.get("category") or "").strip()
        disposition = str(body.get("disposition") or "").strip()
        refinement = str(body.get("refinement") or "").strip()
        previous_draft = body.get("previous_draft") if isinstance(body.get("previous_draft"), dict) else None
        actor = analyst_id or "web-analyst"
        llm_factory = _optional_runtime_llm_factory(runtime)

        def _run_queue_learn() -> tuple[dict[str, Any], int]:
            enriched_context = event_context
            if not runtime._is_real_db_blocked_for_ai():
                try:
                    get_p_kw = _filter_supported_kwargs(
                        runtime.event_ai_store.get_panels, chat_id=effective_chat_id
                    )
                    panels = runtime.event_ai_store.get_panels(event_key, **get_p_kw)
                    if not get_p_kw:
                        panels = [
                            p
                            for p in panels
                            if (str(getattr(p, "chat_id", "") or "").strip() or "default")
                            == effective_chat_id
                        ]
                    valid_panels = [
                        p
                        for p in panels
                        if getattr(p, "status", "") != "error"
                        and str(getattr(p, "answer_markdown", "") or "").strip()
                    ]
                    if valid_panels:
                        latest_ans = str(getattr(valid_panels[-1], "answer_markdown", "") or "").strip()[:1500]
                        enriched_context = (
                            f"{event_context}\n\nLatest Investigation Summary:\n{latest_ans}".strip()
                        )
                except Exception:
                    pass

            if confirm_learn:
                try:
                    final_title = explicit_title
                    final_content = explicit_content or learn_note
                    final_category = explicit_category or "environment_fact"
                    final_tags = learn_tags
                    if ai_enrich and not final_title:
                        drafted = runtime.learning_manager.draft_lesson_with_ai(
                            note=final_content,
                            disposition=disposition,
                            context=enriched_context,
                            category_hint=explicit_category,
                            refinement=refinement,
                            previous_draft=previous_draft,
                            llm_client_factory=llm_factory,
                            provider=provider,
                            model=model,
                        )
                        draft_obj = drafted.get("draft") or {}
                        final_title = str(draft_obj.get("title") or "").strip()
                        final_content = str(draft_obj.get("content") or "").strip() or final_content
                        final_category = str(draft_obj.get("category") or final_category)
                        if not final_tags:
                            final_tags = tuple(draft_obj.get("tags") or ())
                    created = runtime.learning_manager.submit_manual_learn(
                        title=final_title,
                        content=final_content,
                        category=final_category,  # type: ignore[arg-type]
                        tags=final_tags,
                        actor=actor,
                        llm_client_factory=llm_factory,
                    )
                    entry_dict = _entry_to_dict(created)
                    return {
                        "ok": True,
                        "saved_learning": True,
                        "entry": entry_dict,
                        "event_key": event_key,
                        "chat_id": effective_chat_id,
                    }, 200
                except (ValueError, TypeError) as exc:
                    return {"ok": False, "error": str(redact_web_payload(str(exc)))}, 400

            try:
                drafted = runtime.learning_manager.draft_lesson_with_ai(
                    note=learn_note,
                    disposition=disposition,
                    context=enriched_context,
                    category_hint=explicit_category,
                    refinement=refinement,
                    previous_draft=previous_draft,
                    llm_client_factory=llm_factory,
                    provider=provider,
                    model=model,
                )
            except (ValueError, TypeError) as exc:
                return {"ok": False, "error": str(redact_web_payload(str(exc)))}, 400
            draft_obj = dict(drafted.get("draft") or {})
            preview = redact_web_payload(
                {
                    "title": explicit_title or str(draft_obj.get("title") or ""),
                    "content": explicit_content or str(draft_obj.get("content") or learn_note),
                    "category": explicit_category or str(draft_obj.get("category") or "environment_fact"),
                    "tags": list(learn_tags) if learn_tags else list(draft_obj.get("tags") or []),
                    "disposition": str(draft_obj.get("disposition") or disposition or ""),
                    "note": learn_note,
                    "ai_generated": bool(draft_obj.get("ai_generated", False)),
                    "guard": drafted.get("guard") or {},
                    "event_key": event_key,
                    "chat_id": effective_chat_id,
                }
            )
            return {
                "ok": True,
                "status": "learn_preview",
                "learn_preview": dict(preview) if isinstance(preview, dict) else preview,
            }, 200

        q_payload, q_status = await anyio.to_thread.run_sync(_run_queue_learn)
        return JSONResponse(q_payload, status_code=q_status)

    detach = parse_strict_bool(body.get("detach") or body.get("async"), default=False)
    enable_live_stream = bool(
        parse_strict_bool(body.get("live_stream"), default=False)
        or parse_strict_bool(body.get("stream"), default=False)
        or client_id
        or detach
    )
    run_id = uuid.uuid4().hex
    tracker = _LiveAIRunTracker(
        runtime,
        run_id=run_id,
        scope_type="queue",
        scope_id=event_key,
        live_scope_id=event_key,
        sub_id=effective_chat_id,
        actor_id=analyst_id,
        client_id=client_id,
        provider=provider or "",
        model=model or "",
        mode=mode,
        question=question,
        initial_phase="Preparing Queue Triage…",
        safe_session_id=f"{event_key}::{effective_chat_id}",
    )

    def _run_inv_worker() -> None:
        final_status = "completed"
        final_content = ""
        final_thinking: list[str] = []
        final_tools: list[dict[str, Any]] = []
        resolved_provider = provider or ""
        resolved_model = model or ""
        final_error = ""
        try:
            resolved_chat_title = raw_chat_title
            if not resolved_chat_title and effective_chat_id != "default":
                try:
                    if getattr(runtime, "storage_error", None) is None and hasattr(runtime, "storage"):
                        for c_row in runtime.storage.list_queue_item_chats(event_key):
                            if str(c_row.get("chat_id") or "") == effective_chat_id:
                                resolved_chat_title = str(c_row.get("title") or "").strip()
                                break
                except Exception:
                    pass
            if not resolved_chat_title:
                resolved_chat_title = (
                    "Main Triage Chat"
                    if effective_chat_id == "default"
                    else f"Chat {effective_chat_id[:8]}"
                )

            prior_history: list[dict[str, str]] = []
            if not runtime._is_real_db_blocked_for_ai():
                try:
                    get_p_kw = _filter_supported_kwargs(
                        runtime.event_ai_store.get_panels, chat_id=effective_chat_id
                    )
                    prior_panels = runtime.event_ai_store.get_panels(event_key, **get_p_kw)
                    if not get_p_kw:
                        prior_panels = [
                            p
                            for p in prior_panels
                            if (str(getattr(p, "chat_id", "") or "").strip() or "default")
                            == effective_chat_id
                        ]
                    for prev_p in prior_panels[-8:]:
                        if getattr(prev_p, "status", "") == "error":
                            continue
                        prev_ans = str(getattr(prev_p, "answer_markdown", "") or "").strip()
                        if not prev_ans:
                            continue
                        prev_q = str(getattr(prev_p, "question", "") or "").strip()
                        if not prev_q:
                            prev_q = f"Run AI triage ({getattr(prev_p, 'mode', 'ask_only')})"
                        prior_history.append({"role": "user", "content": prev_q[:4000]})
                        prior_history.append({"role": "assistant", "content": prev_ans[:6000]})
                except Exception:
                    prior_history = []

            copilot_scope = f"queue::{event_key}::{effective_chat_id}::{provider or 'default'}"
            if bool(body.get("reset_copilot_session")):
                clear_cp = getattr(runtime, "clear_copilot_conversations", None)
                if callable(clear_cp):
                    clear_cp(copilot_scope)
            get_cp = getattr(runtime, "get_copilot_conversation", None)
            saved_cp = get_cp(copilot_scope) if callable(get_cp) else {}
            explicit_cid = str(body.get("conversation_id") or "").strip() or None
            investigate_kwargs: dict[str, Any] = {
                "event_key": event_key,
                "event_context": event_context,
                "mode": mode,
                "question": question,
                "provider": provider,
                "model": model,
                "stop_event": tracker.stop_event,
                "tool_event_callback": tracker.on_tool,
            }
            if _accepts_kwarg(runtime.ai_orchestrator.investigate, "run_id"):
                investigate_kwargs["run_id"] = run_id
            if _accepts_kwarg(runtime.ai_orchestrator.investigate, "status_callback"):
                investigate_kwargs["status_callback"] = tracker.on_phase
            if enable_live_stream and _accepts_kwarg(
                runtime.ai_orchestrator.investigate, "stream_callback"
            ):
                investigate_kwargs["stream_callback"] = tracker.on_token
            if _accepts_kwarg(runtime.ai_orchestrator.investigate, "thinking_callback"):
                investigate_kwargs["thinking_callback"] = tracker.on_thinking
            if persona_id and _accepts_kwarg(runtime.ai_orchestrator.investigate, "persona_id"):
                investigate_kwargs["persona_id"] = persona_id
            if prior_history and _accepts_kwarg(runtime.ai_orchestrator.investigate, "history"):
                investigate_kwargs["history"] = prior_history
            if sentinel_reason is not None and _accepts_kwarg(
                runtime.ai_orchestrator.investigate, "model_fallback_reason"
            ):
                investigate_kwargs["model_fallback_reason"] = sentinel_reason
            if template_system_prompt is not None and _accepts_kwarg(
                runtime.ai_orchestrator.investigate, "system_prompt_override"
            ):
                investigate_kwargs["system_prompt_override"] = template_system_prompt
            if _accepts_kwarg(runtime.ai_orchestrator.investigate, "conversation_id"):
                cid_val = explicit_cid or saved_cp.get("conversation_id")
                if cid_val:
                    investigate_kwargs["conversation_id"] = cid_val
            if _accepts_kwarg(runtime.ai_orchestrator.investigate, "conversation_token"):
                ctok_val = saved_cp.get("conversation_token")
                if ctok_val:
                    investigate_kwargs["conversation_token"] = ctok_val
            if _accepts_kwarg(runtime.ai_orchestrator.investigate, "watermark"):
                wm_val = saved_cp.get("watermark")
                if wm_val:
                    investigate_kwargs["watermark"] = wm_val

            try:
                clear_fn = getattr(getattr(runtime, "storage", None), "clear_live_chat_state", None)
                if callable(clear_fn) and getattr(runtime, "storage_error", None) is None:
                    clear_fn(
                        scope_type="queue",
                        scope_id=event_key,
                        sub_id=effective_chat_id,
                        actor_id=analyst_id,
                        client_id=client_id,
                        kind="typing",
                    )
            except Exception:
                pass
            res = runtime.ai_orchestrator.investigate(**investigate_kwargs)
            tracker.flush_redactors()
            if res.status != "error":
                set_cp = getattr(runtime, "set_copilot_conversation", None)
                if callable(set_cp):
                    set_cp(
                        copilot_scope,
                        conversation_id=getattr(res, "conversation_id", None),
                        conversation_token=getattr(res, "conversation_token", None),
                        watermark=getattr(res, "watermark", None),
                    )
            safe_event_key_log = str(redact_web_payload(event_key))
            resolved_provider = getattr(res, "provider", None) or provider or ""
            resolved_model = getattr(res, "model", None) or model or ""
            final_status = str(getattr(res, "status", None) or "completed")
            if tracker.stop_event.is_set() and final_status not in ("completed", "error"):
                final_status = "cancelled"
            final_error = str(getattr(res, "error", "") or "")
            if final_status == "error":
                logger.warning(
                    "AI investigate error (event_key=%s, provider=%s, model=%s): %s",
                    safe_event_key_log,
                    resolved_provider or "<default>",
                    resolved_model or "<unset>",
                    redact_web_payload(final_error or "unknown error"),
                )
            else:
                logger.info(
                    "AI investigate completed (event_key=%s, provider=%s, model=%s, status=%s).",
                    safe_event_key_log,
                    resolved_provider or "<default>",
                    resolved_model or "<unset>",
                    final_status,
                )

            final_thinking = tracker.joined_thinking_list(getattr(res, "thinking_steps", None))
            final_tools = list(getattr(res, "tool_calls", []) or []) or list(tracker.tools)
            raw_ans = str(getattr(res, "answer_markdown", "") or "")
            partial_streamed = tracker.partial_content_text().strip()
            if final_status == "cancelled" and raw_ans.strip() in ("", "Investigation cancelled."):
                if partial_streamed:
                    final_content = (
                        partial_streamed + "\n\n> *[Stopped by analyst — partial progress saved]*"
                    )
                elif final_thinking or final_tools:
                    final_content = "*[Stopped by analyst — partial reasoning/tool progress saved]*"
                else:
                    final_content = "Investigation cancelled."
            else:
                final_content = raw_ans

            if final_thinking and hasattr(res, "thinking_steps"):
                try:
                    res.thinking_steps = final_thinking
                except Exception:
                    pass
            if final_content and final_status == "cancelled" and hasattr(res, "answer_markdown"):
                try:
                    res.answer_markdown = final_content
                    res.status = "cancelled"
                except Exception:
                    pass

            raw_meta = body.get("metadata")
            metadata_dict: dict[str, Any] = dict(raw_meta) if isinstance(raw_meta, dict) else {}
            ev_obj = UniqueEvent(
                event_key=event_key,
                source_kind=str(body.get("source_kind") or "splunk_es"),  # type: ignore[arg-type]
                native_id=str(body.get("native_id") or event_key),
                scope=str(body.get("scope") or "default"),
                title=str(body.get("title") or event_key),
                severity=str(body.get("severity") or ""),
                status=str(body.get("status") or ""),
                timestamp=res.timestamp,
                summary=event_context[:500],
                metadata=metadata_dict,
            )
            should_attach = final_status != "error" or bool(
                partial_streamed or final_thinking or final_tools
            )
            attached_entry = None
            if should_attach:
                try:
                    attach_kw = _filter_supported_kwargs(
                        runtime.event_ai_store.attach_ai_response,
                        chat_id=effective_chat_id,
                        chat_title=resolved_chat_title,
                        analyst_id=analyst_id,
                        profile_name=start_profile,
                    )
                    attached_entry = runtime.event_ai_store.attach_ai_response(
                        ev_obj, res, **attach_kw
                    )
                except Exception as exc:
                    logger.warning(
                        "Failed to attach AI response for %s: %s",
                        safe_event_key_log,
                        redact_web_payload(str(exc)),
                    )

            res_dict = _entry_to_dict(res)
            res_dict.pop("conversation_token", None)
            if attached_entry is not None and getattr(attached_entry, "entry_id", None):
                res_dict["entry_id"] = str(attached_entry.entry_id)
            res_dict["profile_name"] = start_profile
            res_dict["server_run_id"] = run_id
            res_dict["run_id"] = res_dict.get("run_id") or run_id
            res_dict["chat_id"] = effective_chat_id
            res_dict["chat_title"] = resolved_chat_title
            res_dict["analyst_id"] = analyst_id
            if template_key and template_key != "freeform":
                res_dict["template"] = template_key
            res_dict["question"] = str(redact_web_payload(question)) if question else ""
            res_dict["status"] = final_status
            if final_content:
                res_dict["answer_markdown"] = str(redact_web_payload(final_content))
            if final_thinking:
                res_dict["thinking_steps"] = final_thinking
            if final_tools and not res_dict.get("tool_calls"):
                res_dict["tool_calls"] = final_tools
            if final_content:
                res_dict["short_note"] = str(
                    redact_web_payload(normalize_concise_ticket_note(final_content))
                )
                res_dict["ai_verdict"] = infer_ai_verdict(final_content)

            triage_payload = redact_web_payload(
                {
                    "event_key": event_key,
                    "profile_name": start_profile,
                    "chat_id": effective_chat_id,
                    "chat_title": resolved_chat_title,
                    "analyst_id": analyst_id,
                    "entry_id": res_dict.get("entry_id") or "",
                    "run_id": res_dict["run_id"],
                    "server_run_id": run_id,
                    "status": final_status,
                    "mode": res.mode,
                    "provider": res.provider,
                    "model": res.model,
                }
            )
            runtime.sse_bus.publish(
                "triage_update",
                dict(triage_payload) if isinstance(triage_payload, dict) else {},
            )
            tracker._payload_result = {
                "ok": final_status != "error",
                "run_id": run_id,
                "result": res_dict,
            }
        except Exception as exc:
            final_status = "error"
            final_error = str(exc)
            logger.error(
                "AI investigate exception (event_key=%s): %s",
                redact_web_payload(event_key),
                redact_web_payload(str(exc)),
                exc_info=True,
            )
            tracker.flush_redactors()
            final_thinking = tracker.joined_thinking_list()
            final_tools = list(tracker.tools)
            final_content = tracker.partial_content_text()
            tracker._payload_result = {
                "ok": False,
                "run_id": run_id,
                "error": str(redact_web_payload(str(exc))),
            }
        finally:
            tracker.clear_live()
            tracker.finish(
                status=final_status,
                final_content=final_content,
                thinking_steps=final_thinking,
                tool_calls=final_tools,
                provider=resolved_provider,
                model=resolved_model,
                error=final_error,
                result_payload=tracker._payload_result,
            )

    await anyio.to_thread.run_sync(tracker.start)
    _start_worker_thread(_run_inv_worker, name=f"soclens-inv-{run_id[:8]}")
    if detach:
        return JSONResponse(
            {"ok": True, "detached": True, "run_id": run_id, "run": tracker.snapshot()},
            status_code=202,
        )
    await anyio.to_thread.run_sync(tracker.done_event.wait)
    return JSONResponse(
        tracker._payload_result or {"ok": False, "run_id": run_id, "error": "Investigation ended unexpectedly"}
    )


async def ai_panels_endpoint(request: Request) -> JSONResponse:
    runtime: WebRuntimeState = request.app.state.runtime
    event_key = str(request.query_params.get("event_key") or "").strip() or None
    chat_id = str(request.query_params.get("chat_id") or "").strip() or None
    investigated_only = str(request.query_params.get("investigated_only") or "").strip().lower() in (
        "1",
        "true",
        "yes",
    )

    def _run() -> dict[str, Any]:
        if event_key:
            all_panels = runtime.event_ai_store.get_panels(event_key)
            if chat_id is not None:
                get_kw = _filter_supported_kwargs(runtime.event_ai_store.get_panels, chat_id=chat_id)
                if get_kw:
                    panels = runtime.event_ai_store.get_panels(event_key, **get_kw)
                else:
                    norm_cid = "default" if chat_id in ("", "default") else chat_id
                    panels = [
                        p
                        for p in all_panels
                        if (str(getattr(p, "chat_id", "") or "").strip() or "default") == norm_cid
                    ]
            else:
                panels = all_panels
            panel_dicts = [_entry_to_dict(p) for p in panels]
            ev = runtime.event_ai_store.get_event(event_key)
            chats: list[dict[str, Any]] = []
            try:
                if getattr(runtime, "storage_error", None) is None and hasattr(runtime, "storage"):
                    chats = list(runtime.storage.list_queue_item_chats(event_key))
            except Exception:
                chats = []
            existing_cids = {str(c.get("chat_id") or "") for c in chats}
            for fallback_chat in _extract_chat_tabs_fallback(event_key, all_panels):
                if fallback_chat["chat_id"] not in existing_cids:
                    if fallback_chat["chat_id"] == "default":
                        chats.insert(0, fallback_chat)
                    else:
                        chats.append(fallback_chat)
            return {
                "ok": True,
                "event_key": event_key,
                "chat_id": chat_id,
                "chats": list(redact_web_payload(chats)),
                "event": _entry_to_dict(ev) if ev is not None else None,
                "panels": panel_dicts,
            }

        events = runtime.event_ai_store.list_events(investigated_only=investigated_only)
        all_panel_dicts: list[dict[str, Any]] = []
        event_rows: list[dict[str, Any]] = []
        for ev in events:
            ev_dict = _entry_to_dict(ev)
            panels = runtime.event_ai_store.get_panels(ev.event_key)
            p_dicts = [_entry_to_dict(p) for p in panels]
            ev_dict["panels"] = p_dicts
            event_rows.append(ev_dict)
            all_panel_dicts.extend(p_dicts)
        return {
            "ok": True,
            "events": event_rows,
            "panels": all_panel_dicts,
        }

    return JSONResponse(await anyio.to_thread.run_sync(_run))
