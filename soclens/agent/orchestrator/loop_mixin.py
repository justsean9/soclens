"""Core bounded, read-only multi-turn agent loop for ``SocAgentOrchestrator``."""

from __future__ import annotations

import json
import threading
from collections.abc import Callable, Mapping, Sequence
from typing import TYPE_CHECKING, Any, Literal

from soclens.agent.audit import orchestrator_transcript_scope, redact_sensitive_data
from soclens.agent.policy import (
    MAX_TOOL_STEPS,
    MIN_TOOL_STEPS,
    AIPolicyConfig,
    AIPolicyStore,
    InvestigationMode,
)
from soclens.agent.tools import ReadOnlyToolRegistry, ReadOnlyToolSpec
from soclens.copilot_runtime import needs_thinking_step_separator
from soclens.core_config.config import (
    COPILOT_LLM_PROVIDERS,
    DEFAULT_GEMINI_MODEL,
    LocalLLMConfig,
    normalize_llm_model_name,
)
from soclens.llm_runtime import LocalLLMClient

from .models_findings import (
    _MAX_MATCHED_FINDINGS,
    _AgentLoopOutcome,
    _client_accepts_kwarg,
    _extract_matched_findings,
)
from .parsing import (
    _ANY_TOOL_CALL_TAG_RE,
    _IDENTICAL_RESULT_STUB_MIN_CHARS,
    _MAX_COPILOT_CONTINUATIONS,
    _MAX_MALFORMED_JSON_RETRIES,
    _MAX_TOOL_RESULT_LLM_CHARS,
    _TOOL_RESULT_CLOSE_RE,
    _CombinedStopEvent,
    _detect_repeating_cycle,
    _extract_tool_calls,
    _hash_signature,
    _hash_text,
    _looks_like_incomplete_copilot_response,
    _now_utc_iso,
    _str_or_none,
    _summarize_tool_step_result,
    _TagStripStreamFilter,
    _ThinkingSecretRedactor,
    _truncate_for_llm,
    logger,
)
from .prompts_precheck import OrchestratorPromptsMixin


class OrchestratorLoopMixin(OrchestratorPromptsMixin):
    """Mixin implementing ``_execute_agent_loop`` across local, cloud, and Copilot providers."""

    if TYPE_CHECKING:
        _registry: ReadOnlyToolRegistry
        _policy_store: AIPolicyStore
        _audit_store: Any
        _active_clients_lock: threading.Lock
        _active_client_ids: dict[int, int]
        _active_runs_lock: threading.Lock
        _active_run_stops: dict[str, threading.Event]

        @staticmethod
        def _unwrap_base_stop_event(ev: Any) -> threading.Event | None: ...
        @staticmethod
        def _combine_stop_events(
            primary: threading.Event | None, secondary: threading.Event | None
        ) -> threading.Event | None: ...
        def _permitted_tools(self, policy: AIPolicyConfig) -> list[ReadOnlyToolSpec]: ...
        def _resolve_learning_manager(self) -> Any: ...
        def _audit(
            self,
            *,
            run_id: str,
            event_key: str,
            provider: str,
            mode: str,
            event_type: Literal[
                "prompt",
                "llm_response",
                "tool_call",
                "permission_check",
                "tool_result",
                "decision",
                "blocked_action",
                "policy_change",
                "error",
            ],
            tool_name: str = ...,
            allowed: bool | None = ...,
            reason: str = ...,
            payload: dict[str, Any] | None = ...,
            full_payload: dict[str, Any] | None = ...,
        ) -> None: ...
        def _resolve_client(
            self,
            *,
            target_provider: str | None,
            model: str | None,
            stop_event: threading.Event | None,
        ) -> tuple[LocalLLMClient, bool, tuple[Any, Any] | None, int | None]: ...
        @staticmethod
        def _is_cancelled(
            stop_event: threading.Event | None,
            client: Any,
            exc: Exception | None = ...,
        ) -> bool: ...
        def _validate_provider(
            self,
            *,
            run_id: str,
            event_key: str,
            mode: str,
            provider: str | None,
        ) -> tuple[str | None, str | None]: ...
        def _audit_prestart_cancelled(
            self,
            *,
            run_id: str,
            event_key: str,
            mode: str,
            target_provider: str | None,
            auto_triggered: bool,
        ) -> str: ...
        def _audit_kill_switch_cancelled(
            self,
            *,
            run_id: str,
            event_key: str,
            mode: str,
            target_provider: str | None,
            auto_triggered: bool,
            reason: str = ...,
        ) -> str: ...

    def _execute_agent_loop(
        self,
        *,
        run_id: str,
        ts: str,
        event_key: str,
        mode: InvestigationMode,
        target_provider: str | None,
        model: str | None,
        stop_event: threading.Event | None,
        auto_triggered: bool,
        stream_callback: Callable[[str], None] | None,
        thinking_callback: Callable[[str], None] | None = None,
        supplied_client: LocalLLMClient | None,
        prompt_builder: Callable[
            [bool, Sequence[ReadOnlyToolSpec], AIPolicyConfig],
            tuple[str, list[dict[str, Any]], dict[str, Any]],
        ],
        pass_initial_conversation_id: bool = False,
        initial_conversation_id: str | None = None,
        initial_conversation_token: str | None = None,
        initial_watermark: str | None = None,
        status_callback: Callable[[str], None] | None = None,
        tool_event_callback: Callable[[dict[str, Any]], None] | None = None,
        max_tool_steps_override: int | None = None,
        persona: Any | None = None,
        _raw_model: str | None = None,
        model_fallback_reason: str | None = None,
    ) -> _AgentLoopOutcome:
        """Execute a bounded, policy-gated read-only LLM + tool loop."""
        def _emit_status(phase_text: str) -> None:
            if status_callback is None or not phase_text:
                return
            try:
                safe_phase = str(redact_sensitive_data(str(phase_text))).strip()
                if safe_phase:
                    status_callback(safe_phase)
            except Exception:
                pass

        def _emit_tool_event(ev: dict[str, Any]) -> None:
            if tool_event_callback is None:
                return
            try:
                redacted_ev = redact_sensitive_data(ev)
                if isinstance(redacted_ev, dict):
                    tool_event_callback(redacted_ev)
            except Exception:
                pass

        collected_thinking_parts: list[str] = []

        def _record_thinking_chunk(chunk: str) -> None:
            if not chunk:
                return
            if collected_thinking_parts and needs_thinking_step_separator(
                collected_thinking_parts[-1], chunk
            ):
                collected_thinking_parts.append("\n")
            collected_thinking_parts.append(chunk)

        def _dispatch_thinking(chunk: str) -> None:
            if not chunk:
                return
            _record_thinking_chunk(chunk)
            if thinking_callback is not None:
                try:
                    thinking_callback(chunk)
                except Exception:
                    pass

        thinking_redactor = _ThinkingSecretRedactor(_dispatch_thinking)

        def _emit_thinking(text: str) -> None:
            if not text:
                return
            thinking_redactor.flush()
            try:
                redacted_text = str(redact_sensitive_data(text))
                if redacted_text:
                    _dispatch_thinking(redacted_text)
            except Exception:
                pass

        clamped_override: int | None = (
            max(MIN_TOOL_STEPS, min(int(max_tool_steps_override), MAX_TOOL_STEPS))
            if max_tool_steps_override is not None
            else None
        )
        run_kill_stop = threading.Event()
        with self._active_runs_lock:
            self._active_run_stops[run_id] = run_kill_stop
        eff_stop = self._combine_stop_events(stop_event, run_kill_stop)

        client: LocalLLMClient | None = None
        owns_client = False
        stop_restore: tuple[Any, Any] | None = None
        active_client_id: int | None = None
        try:
            norm_model = normalize_llm_model_name(model)
            raw_source = _raw_model if _raw_model is not None else model
            if supplied_client is not None:
                client = supplied_client
                is_real_or_stop = isinstance(
                    getattr(client, "config", None), LocalLLMConfig
                ) or isinstance(getattr(client, "_stop_event", None), threading.Event)
                if is_real_or_stop and eff_stop is not None:
                    owns_stop_event = bool(getattr(client, "_owns_stop_event", False))
                    base_stop = (
                        None
                        if owns_stop_event
                        else self._unwrap_base_stop_event(getattr(client, "_stop_event", None))
                    )
                    combined_client_stop = self._combine_stop_events(base_stop, eff_stop)
                    transport = getattr(client, "_copilot_transport", None)
                    prev_client_stop = (
                        getattr(client, "_stop_event", None) if owns_stop_event else base_stop
                    )
                    prev_transport_stop = (
                        getattr(transport, "_stop_event", None)
                        if transport is not None
                        else None
                    )
                    if not owns_stop_event and isinstance(prev_transport_stop, _CombinedStopEvent):
                        prev_transport_stop = self._unwrap_base_stop_event(prev_transport_stop)
                    stop_restore = (prev_client_stop, prev_transport_stop)
                    if combined_client_stop is not None:
                        client._stop_event = combined_client_stop
                        if transport is not None:
                            transport._stop_event = combined_client_stop
            else:
                try:
                    client, owns_client, stop_restore, active_client_id = self._resolve_client(
                        target_provider=target_provider,
                        model=norm_model,
                        stop_event=eff_stop,
                    )
                except Exception as exc:
                    prov_label = target_provider or "unknown"
                    err_msg = str(exc)
                    self._audit(
                        run_id=run_id,
                        event_key=event_key,
                        provider=prov_label,
                        mode=mode,
                        event_type="error",
                        allowed=False,
                        reason=err_msg,
                        payload={"error_type": type(exc).__name__},
                    )
                    return _AgentLoopOutcome(
                        run_id=run_id,
                        provider=prov_label,
                        model=norm_model or "",
                        answer_markdown="",
                        tool_calls=[],
                        blocked_actions=[],
                        status="error",
                        error=err_msg,
                        timestamp=ts,
                    )

            provider_name = (
                target_provider
                or _str_or_none(getattr(client, "provider", None))
                or "unknown"
            )
            client_model = normalize_llm_model_name(getattr(client, "model", None))
            resolved_model = str(
                norm_model
                or client_model
                or (DEFAULT_GEMINI_MODEL if provider_name == "gemini" else "")
            )
            raw_clean = str(raw_source).strip() if raw_source is not None else ""
            override_reason = str(model_fallback_reason).strip() if model_fallback_reason else ""
            if raw_clean and norm_model is None:
                fallback_reason = f"sentinel_model:{raw_clean}"
            elif override_reason and norm_model is None:
                fallback_reason = override_reason
            elif (
                norm_model is None
                and not client_model
                and provider_name == "gemini"
                and resolved_model
            ):
                fallback_reason = "gemini_default_fallback"
            elif override_reason:
                fallback_reason = override_reason
            else:
                fallback_reason = ""
            raw_is_copilot = getattr(client, "is_copilot_provider", False)
            is_copilot = (provider_name in COPILOT_LLM_PROVIDERS) or (
                isinstance(raw_is_copilot, bool) and raw_is_copilot
            )
            eff_init_cid = _str_or_none(initial_conversation_id)
            eff_init_tok = _str_or_none(initial_conversation_token)
            eff_init_wm = _str_or_none(initial_watermark)
            if isinstance(client, LocalLLMClient):
                existing_tr = getattr(client, "_copilot_transport", None)
                if eff_init_cid is not None:
                    client._initial_conversation_id = eff_init_cid
                    if existing_tr is not None:
                        existing_tr.conversation_id = eff_init_cid
                if eff_init_tok is not None:
                    client._initial_conversation_token = eff_init_tok
                    if existing_tr is not None and hasattr(existing_tr, "conversation_token"):
                        existing_tr.conversation_token = eff_init_tok
                if eff_init_wm is not None:
                    client._initial_watermark = eff_init_wm
                    if existing_tr is not None and hasattr(existing_tr, "watermark"):
                        existing_tr.watermark = eff_init_wm
            latest_conv_id = eff_init_cid or _str_or_none(getattr(client, "conversation_id", None))
            latest_conv_token = eff_init_tok or _str_or_none(getattr(client, "conversation_token", None))
            latest_watermark = eff_init_wm or _str_or_none(getattr(client, "watermark", None))
            latest_done = True

            from soclens.agent.orchestrator.context_folding import (
                DirectLineFolder,
                apply_observation_masking,
            )
            from soclens.agent.orchestrator.spill_cache import (
                RunToolSpillCache,
                reset_active_spill_cache,
                set_active_spill_cache,
            )
            from soclens.llm_runtime.toon_compactor import compact_tool_result

            spill_cache = RunToolSpillCache()
            spill_token = set_active_spill_cache(spill_cache)
            dl_folder = DirectLineFolder(fold_threshold_tokens=7000)

            policy = self._policy_store.load()
            permitted_initial = (
                self._permitted_tools(policy) if mode == "full_investigation" else []
            )
            raw_persona_tools = getattr(persona, "allowed_tools", None) if persona is not None else None
            persona_allowed_set: set[str] | None = (
                {str(t).strip() for t in raw_persona_tools if str(t).strip()}
                if isinstance(raw_persona_tools, Sequence)
                and not isinstance(raw_persona_tools, (str, bytes))
                and len(raw_persona_tools) > 0
                else None
            )
            if persona_allowed_set is not None:
                permitted_initial = [
                    spec for spec in permitted_initial if spec.name in persona_allowed_set
                ]
            sys_prompt, messages, prompt_audit_payload = prompt_builder(
                is_copilot, permitted_initial, policy
            )
            prompt_payload = {
                **prompt_audit_payload,
                "model": resolved_model,
                "fallback_reason": fallback_reason,
            }
            logger.info(
                "Agent loop starting run_id=%s provider=%s model=%s fallback_reason=%s",
                run_id,
                provider_name,
                resolved_model or "<unset>",
                fallback_reason or "none",
            )

            self._audit(
                run_id=run_id,
                event_key=event_key,
                provider=provider_name,
                mode=mode,
                event_type="prompt",
                allowed=True,
                reason="Investigation started.",
                payload=prompt_payload,
                full_payload={
                    **prompt_payload,
                    "system_prompt": sys_prompt,
                    "messages": messages,
                },
            )

            precheck_stats = prompt_audit_payload.get("local_db_precheck")
            if isinstance(precheck_stats, Mapping):
                precheck_parts: list[str] = []
                for stat_key, singular, plural in (
                    ("prior_panels", "prior triage panel", "prior triage panels"),
                    ("ioc_sightings", "IOC sighting", "IOC sightings"),
                    ("alerts_history", "historical alert", "historical alerts"),
                    ("knowledge_hits", "SOC knowledge entry", "SOC knowledge entries"),
                    ("entity_graph_hits", "entity graph node", "entity graph nodes"),
                ):
                    stat_val = int(precheck_stats.get(stat_key) or 0)
                    if stat_val > 0:
                        label = singular if stat_val == 1 else plural
                        precheck_parts.append(f"{stat_val} {label}")
                if precheck_parts:
                    _emit_thinking(f"Local DB precheck: {', '.join(precheck_parts)}.")

            copilot_turn_messages: list[dict[str, Any]] = messages

            executed_tool_calls: list[dict[str, Any]] = []
            blocked_actions: list[dict[str, Any]] = []
            collected_observations: list[str] = []
            collected_matched_findings: list[dict[str, Any]] = []
            seen_finding_keys: set[tuple[str, str]] = set()

            def _outcome(
                *,
                status: Literal["completed", "cancelled", "error"],
                answer_markdown: str = "",
                error: str = "",
                timestamp: str | None = None,
            ) -> _AgentLoopOutcome:
                thinking_redactor.flush()
                joined_thinking = "".join(collected_thinking_parts).strip()
                return _AgentLoopOutcome(
                    run_id=run_id,
                    provider=provider_name,
                    model=resolved_model,
                    answer_markdown=answer_markdown,
                    tool_calls=executed_tool_calls,
                    blocked_actions=blocked_actions,
                    status=status,
                    error=error,
                    timestamp=timestamp if timestamp is not None else _now_utc_iso(),
                    conversation_id=latest_conv_id,
                    conversation_token=latest_conv_token,
                    watermark=latest_watermark,
                    done=latest_done,
                    matched_findings=collected_matched_findings,
                    thinking_steps=[joined_thinking] if joined_thinking else [],
                )

            executed_steps = 0
            sig_counts: dict[tuple[str, str], int] = {}
            blocked_sig_counts: dict[tuple[str, str], int] = {}
            call_history: list[tuple[tuple[str, str], str]] = []
            exact_failure_counts: dict[tuple[str, str], int] = {}
            same_tool_failure_counts: dict[str, int] = {}
            same_tool_blocked_counts: dict[str, int] = {}
            seen_large_results: dict[str, str] = {}
            malformed_json_turns = 0
            copilot_continuations = 0
            synthesis_requested = False
            ask_only_followup_done = False

            initial_max_steps = (
                min(policy.max_tool_steps, clamped_override)
                if clamped_override is not None
                else policy.max_tool_steps
            )
            max_turns = 2 if mode == "ask_only" else max(initial_max_steps + 4, 6)
            turn_idx = 0

            while turn_idx < max_turns:
                turn_idx += 1
                if self._is_cancelled(eff_stop, client):
                    self._audit(
                        run_id=run_id,
                        event_key=event_key,
                        provider=provider_name,
                        mode=mode,
                        event_type="decision",
                        allowed=False,
                        reason="Investigation cancelled.",
                        payload={"status": "cancelled", "auto_triggered": auto_triggered},
                    )
                    return _outcome(status="cancelled", answer_markdown="Investigation cancelled.")

                policy = self._policy_store.load()
                if policy.ai_kill_switch_active:
                    self._audit_kill_switch_cancelled(
                        run_id=run_id,
                        event_key=event_key,
                        mode=mode,
                        target_provider=provider_name,
                        auto_triggered=auto_triggered,
                    )
                    return _outcome(status="cancelled", answer_markdown="Halted by AI Kill Switch.")

                effective_max_steps = (
                    min(policy.max_tool_steps, clamped_override)
                    if clamped_override is not None
                    else policy.max_tool_steps
                )
                if mode == "full_investigation":
                    max_turns = max(max_turns, effective_max_steps + 4)

                tools_param: list[dict[str, Any]] | None = None
                allowed_tool_names: set[str] = set()
                if (
                    mode == "full_investigation"
                    and not synthesis_requested
                    and executed_steps < effective_max_steps
                ):
                    permitted_now = self._permitted_tools(policy)
                    if persona_allowed_set is not None:
                        permitted_now = [
                            spec for spec in permitted_now if spec.name in persona_allowed_set
                        ]
                    allowed_tool_names = {spec.name for spec in permitted_now}
                    if not is_copilot:
                        schemas = self._registry.openai_schemas(allowed_names=allowed_tool_names)
                        if schemas:
                            tools_param = schemas

                stream_filter = (
                    _TagStripStreamFilter(stream_callback)
                    if stream_callback is not None
                    else None
                )
                chat_kwargs: dict[str, Any] = {
                    "model": norm_model,
                    "stream_callback": (
                        stream_filter.feed if stream_filter is not None else stream_callback
                    ),
                }
                if thinking_redactor is not None:
                    thinking_redactor.reset_turn_seen()
                    if _client_accepts_kwarg(client, "thinking_callback"):
                        chat_kwargs["thinking_callback"] = thinking_redactor.feed
                if status_callback is not None and _client_accepts_kwarg(client, "status_callback"):
                    chat_kwargs["status_callback"] = _emit_status
                persona_temp = getattr(persona, "temperature", None) if persona is not None else None
                if persona_temp is not None and _client_accepts_kwarg(client, "temperature"):
                    chat_kwargs["temperature"] = float(persona_temp)
                if synthesis_requested:
                    _emit_status("Synthesizing final response…")
                elif is_copilot:
                    _emit_status(f"Waiting on {provider_name} ({resolved_model or 'Copilot'})…")
                else:
                    _emit_status(
                        f"Waiting on {provider_name} ({resolved_model or 'default'}) turn {turn_idx}…"
                    )
                if is_copilot:
                    if turn_idx == 1:
                        chat_kwargs["system_prompt"] = sys_prompt
                        if pass_initial_conversation_id and latest_conv_id:
                            chat_kwargs["conversation_id"] = latest_conv_id
                        send_messages = messages
                    else:
                        masked_msgs = apply_observation_masking(
                            copilot_turn_messages,
                            keep_recent_tool_turns=3,
                            is_copilot=True,
                        )
                        if dl_folder.should_fold():
                            folded_text = dl_folder.build_folded_state(
                                question=str(prompt_audit_payload.get("question") or ""),
                                persona_name=getattr(persona, "name", "") if persona is not None else "",
                                observations=collected_observations,
                                executed_tool_calls=executed_tool_calls,
                            )
                            latest_conv_id = None
                            if isinstance(client, LocalLLMClient):
                                client._initial_conversation_id = None
                                tr_fold = getattr(client, "_copilot_transport", None)
                                if tr_fold is not None:
                                    tr_fold.conversation_id = None
                            chat_kwargs["system_prompt"] = sys_prompt
                            chat_kwargs.pop("conversation_id", None)
                            send_messages = [{"role": "user", "content": folded_text}, *masked_msgs]
                        else:
                            chat_kwargs["system_prompt"] = None
                            if latest_conv_id:
                                chat_kwargs["conversation_id"] = latest_conv_id
                            send_messages = masked_msgs
                else:
                    chat_kwargs["system_prompt"] = sys_prompt
                    send_messages = (
                        apply_observation_masking(messages, keep_recent_tool_turns=3, is_copilot=False)
                        if turn_idx > 1
                        else messages
                    )
                    if tools_param:
                        chat_kwargs["tools"] = tools_param

                try:
                    with orchestrator_transcript_scope():
                        resp = client.chat(send_messages, **chat_kwargs)
                except Exception as exc:
                    if thinking_redactor is not None:
                        thinking_redactor.flush()
                    if self._is_cancelled(eff_stop, client, exc):
                        self._audit(
                            run_id=run_id,
                            event_key=event_key,
                            provider=provider_name,
                            mode=mode,
                            event_type="decision",
                            allowed=False,
                            reason="Investigation cancelled during LLM call.",
                            payload={"status": "cancelled", "auto_triggered": auto_triggered},
                        )
                        return _outcome(status="cancelled", answer_markdown="Investigation cancelled.")
                    err_msg = str(exc)
                    self._audit(
                        run_id=run_id,
                        event_key=event_key,
                        provider=provider_name,
                        mode=mode,
                        event_type="error",
                        allowed=False,
                        reason=err_msg,
                        payload={
                            "error_type": type(exc).__name__,
                            "status_code": getattr(exc, "status_code", None),
                            "turn": turn_idx,
                        },
                    )
                    return _outcome(status="error", error=err_msg)
                finally:
                    if thinking_redactor is not None:
                        thinking_redactor.flush()
                    if stream_filter is not None:
                        stream_filter.flush()

                if thinking_redactor is not None and not thinking_redactor.saw_turn_input:
                    raw_resp_thinking = (
                        resp.get("thinking") if isinstance(resp, Mapping) else None
                    )
                    if isinstance(raw_resp_thinking, str) and raw_resp_thinking:
                        _emit_thinking(raw_resp_thinking)

                if self._is_cancelled(eff_stop, client):
                    self._audit(
                        run_id=run_id,
                        event_key=event_key,
                        provider=provider_name,
                        mode=mode,
                        event_type="decision",
                        allowed=False,
                        reason="Investigation cancelled during LLM call.",
                        payload={"status": "cancelled", "auto_triggered": auto_triggered},
                    )
                    return _outcome(status="cancelled", answer_markdown="Investigation cancelled.")

                if self._policy_store.load().ai_kill_switch_active:
                    self._audit_kill_switch_cancelled(
                        run_id=run_id,
                        event_key=event_key,
                        mode=mode,
                        target_provider=provider_name,
                        auto_triggered=auto_triggered,
                        reason="Halted by AI Kill Switch during LLM call.",
                    )
                    return _outcome(status="cancelled", answer_markdown="Halted by AI Kill Switch.")

                resp_model_str = _str_or_none(resp.get("model"))
                if resp_model_str is not None:
                    resolved_model = resp_model_str
                if is_copilot:
                    dl_folder.record_turn_tokens(
                        send_messages,
                        system_prompt=chat_kwargs.get("system_prompt"),
                        response_text=str(resp.get("content") or ""),
                    )
                latest_conv_id = (
                    _str_or_none(resp.get("conversation_id"))
                    or _str_or_none(getattr(client, "conversation_id", None))
                    or latest_conv_id
                )
                latest_conv_token = (
                    _str_or_none(resp.get("conversation_token"))
                    or _str_or_none(getattr(client, "conversation_token", None))
                    or latest_conv_token
                )
                latest_watermark = (
                    _str_or_none(resp.get("watermark"))
                    or _str_or_none(getattr(client, "watermark", None))
                    or latest_watermark
                )
                if isinstance(resp.get("done"), bool):
                    latest_done = bool(resp.get("done"))

                raw_content = str(resp.get("content") or "")
                native_tcs = resp.get("tool_calls")

                self._audit(
                    run_id=run_id,
                    event_key=event_key,
                    provider=provider_name,
                    mode=mode,
                    event_type="llm_response",
                    allowed=True,
                    reason=f"Turn {turn_idx} response received.",
                    payload={
                        "turn": turn_idx,
                        "content_preview": raw_content[:2000],
                        "native_tool_calls_count": (
                            len(native_tcs) if isinstance(native_tcs, list) else 0
                        ),
                        "done": bool(resp.get("done", True)),
                    },
                    full_payload={
                        "turn": turn_idx,
                        "model": resolved_model,
                        "conversation_id": latest_conv_id or "",
                        "content": raw_content,
                        "thinking": resp.get("thinking") or "",
                        "tool_calls": native_tcs,
                        "activity_summary": resp.get("activity_summary") or [],
                        "usage": resp.get("usage"),
                        "done": bool(resp.get("done", True)),
                    },
                )

                parsed_calls, parse_errors, clean_content = _extract_tool_calls(
                    raw_content,
                    native_tcs,
                    turn_idx=turn_idx,
                    allowed_tool_names=allowed_tool_names if mode == "full_investigation" else None,
                )

                def _continue_incomplete_turn(
                    reason_code: str, prompt_text: str, intermediate_text: str
                ) -> None:
                    nonlocal copilot_continuations, copilot_turn_messages
                    copilot_continuations += 1
                    provider_label = "Copilot" if is_copilot else provider_name
                    if intermediate_text:
                        _emit_thinking(f"{provider_label} intermediate step: {intermediate_text}")
                    _emit_status(f"{provider_label} paused mid-step — continuing investigation…")
                    self._audit(
                        run_id=run_id,
                        event_key=event_key,
                        provider=provider_name,
                        mode=mode,
                        event_type="decision",
                        allowed=True,
                        reason=f"Auto-continuing {provider_label} turn ({reason_code}).",
                        payload={
                            "turn": turn_idx,
                            "continuation": copilot_continuations,
                            "reason_code": reason_code,
                        },
                    )
                    if raw_content.strip():
                        messages.append({"role": "assistant", "content": raw_content})
                    cont_msg = {"role": "user", "content": prompt_text}
                    messages.append(cont_msg)
                    copilot_turn_messages = [cont_msg]

                saw_turn_thinking = bool(resp.get("thinking")) or (
                    thinking_redactor is not None and thinking_redactor.saw_turn_input
                ) or bool(resp.get("thinking_only"))
                resp_incomplete = (resp.get("done") is False) or bool(resp.get("transitional_only"))

                # --- Mode: ask_only ---
                if mode == "ask_only":
                    if parse_errors:
                        self._audit(
                            run_id=run_id,
                            event_key=event_key,
                            provider=provider_name,
                            mode=mode,
                            event_type="error",
                            allowed=False,
                            reason="; ".join(parse_errors),
                            payload={"turn": turn_idx},
                        )
                    for call in parsed_calls:
                        policy = self._policy_store.load()
                        raw_call_args = call["arguments"]
                        safe_ask_args: dict[str, Any] = (
                            dict(raw_call_args)
                            if isinstance(raw_call_args, Mapping)
                            else {"_raw_arguments": raw_call_args}
                        )
                        exec_res = self._registry.execute(
                            call["name"],
                            safe_ask_args,
                            mode="ask_only",
                            policy=policy,
                            audit=self._audit_store,
                            run_id=run_id,
                            event_key=event_key,
                            provider=provider_name,
                        )
                        blocked_rule = exec_res.get("rule", "ask_only_no_tools")
                        blocked_reason = exec_res.get("reason", exec_res.get("error", ""))
                        blocked_actions.append(
                            {
                                "tool_name": call["name"],
                                "rule": blocked_rule,
                                "reason": blocked_reason,
                                "arguments": redact_sensitive_data(raw_call_args),
                            }
                        )
                        _emit_tool_event(
                            {
                                "kind": "tool_blocked",
                                "tool_name": call["name"],
                                "rule": blocked_rule,
                                "reason": blocked_reason,
                            }
                        )

                    if (parsed_calls or parse_errors) and not clean_content and not ask_only_followup_done:
                        ask_only_followup_done = True
                        messages.append({"role": "assistant", "content": raw_content})
                        followup_msg = {
                            "role": "user",
                            "content": (
                                "[System Notice] External tools are disabled in ask_only mode. "
                                "Do not emit <tool_call> tags. Answer strictly using the context."
                            ),
                        }
                        messages.append(followup_msg)
                        copilot_turn_messages = [followup_msg]
                        continue

                    if self._is_cancelled(eff_stop, client):
                        self._audit(
                            run_id=run_id,
                            event_key=event_key,
                            provider=provider_name,
                            mode=mode,
                            event_type="decision",
                            allowed=False,
                            reason="Investigation cancelled.",
                            payload={"status": "cancelled", "auto_triggered": auto_triggered},
                        )
                        return _outcome(status="cancelled", answer_markdown="Investigation cancelled.")

                    sanitized_ask_text = _ANY_TOOL_CALL_TAG_RE.sub("", clean_content).strip()
                    if (
                        not sanitized_ask_text
                        and (saw_turn_thinking or resp_incomplete)
                        and copilot_continuations < _MAX_COPILOT_CONTINUATIONS
                        and turn_idx < max_turns
                    ):
                        ask_continue_prompt = (
                            "[System Continue] Your previous message only emitted reasoning/status updates. "
                            "Provide the final answer strictly using the supplied context (no <tool_call> tags)."
                            if is_copilot
                            else "[System Continue] Your previous message only emitted reasoning/status updates. "
                            "Provide the final answer strictly using the supplied context."
                        )
                        _continue_incomplete_turn(
                            "ask_only_thinking_only",
                            ask_continue_prompt,
                            "",
                        )
                        continue
                    has_think_only = bool(
                        isinstance(resp.get("thinking"), str) and resp["thinking"].strip()
                    )
                    final_text = sanitized_ask_text or (
                        "Agent returned only intermediate reasoning/progress steps without a final answer. "
                        "Please retry or simplify the prompt."
                        if has_think_only
                        else "External tools are disabled in ask_only mode; no additional context available."
                    )
                    self._record_takeaway_safe(
                        event_key=event_key,
                        mode=mode,
                        answer_markdown=final_text,
                        tool_calls=(),
                        policy=self._policy_store.load(),
                        provider_name=provider_name,
                        resolved_model=resolved_model,
                        event_context=str(prompt_audit_payload.get("event_context_preview") or ""),
                        observations=(),
                        llm_client=client,
                        is_copilot=is_copilot,
                        user_question=str(prompt_audit_payload.get("question") or ""),
                    )
                    self._audit(
                        run_id=run_id,
                        event_key=event_key,
                        provider=provider_name,
                        mode=mode,
                        event_type="decision",
                        allowed=True,
                        reason="ask_only investigation completed.",
                        payload={
                            "status": "completed",
                            "blocked_actions_count": len(blocked_actions),
                            "auto_triggered": auto_triggered,
                        },
                    )
                    return _outcome(status="completed", answer_markdown=final_text)

                # --- Mode: full_investigation ---
                if synthesis_requested:
                    if self._is_cancelled(eff_stop, client):
                        self._audit(
                            run_id=run_id,
                            event_key=event_key,
                            provider=provider_name,
                            mode=mode,
                            event_type="decision",
                            allowed=False,
                            reason="Investigation cancelled.",
                            payload={"status": "cancelled", "auto_triggered": auto_triggered},
                        )
                        return _outcome(status="cancelled", answer_markdown="Investigation cancelled.")
                    final_text = clean_content or self._build_halt_fallback_summary(
                        halt_reason="tool_loop_guardrail",
                        observations=collected_observations,
                        blocked_actions=blocked_actions,
                    )
                    self._audit(
                        run_id=run_id,
                        event_key=event_key,
                        provider=provider_name,
                        mode=mode,
                        event_type="decision",
                        allowed=True,
                        reason="Investigation completed after guardrail synthesis.",
                        payload={
                            "status": "completed",
                            "tool_calls_count": len(executed_tool_calls),
                            "blocked_actions_count": len(blocked_actions),
                            "auto_triggered": auto_triggered,
                        },
                    )
                    return _outcome(status="completed", answer_markdown=final_text)

                if parse_errors and not parsed_calls:
                    err_summary = "; ".join(parse_errors)
                    self._audit(
                        run_id=run_id,
                        event_key=event_key,
                        provider=provider_name,
                        mode=mode,
                        event_type="error",
                        allowed=False,
                        reason=err_summary,
                        payload={"turn": turn_idx, "error_type": "MalformedToolCallJSON"},
                    )
                    malformed_json_turns += 1
                    if malformed_json_turns <= _MAX_MALFORMED_JSON_RETRIES and turn_idx < max_turns:
                        messages.append({"role": "assistant", "content": raw_content})
                        safe_err_summary = _TOOL_RESULT_CLOSE_RE.sub(
                            "[escaped:/tool_result]", err_summary
                        )
                        parser_feedback = {
                            "role": "user",
                            "content": (
                                '<tool_result name="parser" ok="false">'
                                f"Invalid tool call JSON ({safe_err_summary}). "
                                "Provide valid JSON inside <tool_call> or respond with your final markdown answer."
                                "</tool_result>"
                            ),
                        }
                        messages.append(parser_feedback)
                        copilot_turn_messages = [parser_feedback]
                        continue

                    if self._is_cancelled(eff_stop, client):
                        self._audit(
                            run_id=run_id,
                            event_key=event_key,
                            provider=provider_name,
                            mode=mode,
                            event_type="decision",
                            allowed=False,
                            reason="Investigation cancelled.",
                            payload={"status": "cancelled", "auto_triggered": auto_triggered},
                        )
                        return _outcome(status="cancelled", answer_markdown="Investigation cancelled.")
                    fallback_answer = clean_content or (
                        "Tool call JSON could not be parsed cleanly; returning available assessment."
                    )
                    self._audit(
                        run_id=run_id,
                        event_key=event_key,
                        provider=provider_name,
                        mode=mode,
                        event_type="decision",
                        allowed=True,
                        reason="Completed after malformed tool call JSON cap.",
                        payload={
                            "status": "completed",
                            "tool_calls_count": len(executed_tool_calls),
                            "blocked_actions_count": len(blocked_actions),
                            "auto_triggered": auto_triggered,
                        },
                    )
                    return _outcome(status="completed", answer_markdown=fallback_answer)

                if not parsed_calls:
                    if self._is_cancelled(eff_stop, client):
                        self._audit(
                            run_id=run_id,
                            event_key=event_key,
                            provider=provider_name,
                            mode=mode,
                            event_type="decision",
                            allowed=False,
                            reason="Investigation cancelled.",
                            payload={"status": "cancelled", "auto_triggered": auto_triggered},
                        )
                        return _outcome(status="cancelled", answer_markdown="Investigation cancelled.")
                    final_answer_text = (
                        clean_content or _ANY_TOOL_CALL_TAG_RE.sub("", raw_content).strip()
                    )
                    if (
                        copilot_continuations < _MAX_COPILOT_CONTINUATIONS
                        and turn_idx < max_turns
                    ):
                        if not final_answer_text.strip() and (saw_turn_thinking or resp_incomplete):
                            thinking_cont_prompt = (
                                (
                                    "[System Continue] Your previous message only emitted thinking/status "
                                    "updates without completing the investigation. If you still need to run "
                                    "searches (such as Splunk notables/risk events, SPL, SentinelOne, or "
                                    "Recorded Future), emit exact <tool_call>{\"name\": \"...\", \"arguments\": {...}}</tool_call> "
                                    "blocks now; otherwise provide your complete verified final assessment."
                                )
                                if is_copilot
                                else (
                                    "[System Continue] Your previous message only emitted thinking/status "
                                    "updates without calling a tool or finishing the response. If you still need "
                                    "to run read-only searches, invoke the appropriate tool(s) now; otherwise "
                                    "provide your complete verified final assessment."
                                )
                            )
                            _continue_incomplete_turn(
                                "thinking_only_or_empty",
                                thinking_cont_prompt,
                                "",
                            )
                            continue
                        if (
                            mode == "full_investigation"
                            and not synthesis_requested
                            and executed_steps < effective_max_steps
                            and (
                                resp_incomplete
                                or _looks_like_incomplete_copilot_response(final_answer_text)
                            )
                        ):
                            narration_cont_prompt = (
                                (
                                    "[System Continue] You stopped after narrating an investigation step without "
                                    "completing your remaining searches or emitting <tool_call> tags. Do NOT stop "
                                    "with a draft close note yet. Emit exact <tool_call>{\"name\": \"...\", \"arguments\": {...}}</tool_call> "
                                    "blocks for the searches you still need (e.g. notables, risk events, SPL, S1, or RF), "
                                    "or confirm all checks are complete and provide the full final markdown assessment."
                                )
                                if is_copilot
                                else (
                                    "[System Continue] You stopped after narrating an investigation step without "
                                    "calling the next read-only tool or completing the final report. Invoke any "
                                    "remaining tools now, or provide your complete verified final markdown assessment."
                                )
                            )
                            _continue_incomplete_turn(
                                "incomplete_narration",
                                narration_cont_prompt,
                                final_answer_text,
                            )
                            continue
                    if not final_answer_text.strip():
                        if collected_observations:
                            final_answer_text = self._build_halt_fallback_summary(
                                halt_reason="incomplete_model_response",
                                observations=collected_observations,
                                blocked_actions=blocked_actions,
                            )
                        else:
                            final_answer_text = (
                                "Agent returned only intermediate reasoning/progress steps without a final answer. "
                                "Please retry or simplify the prompt."
                            )
                    self._record_takeaway_safe(
                        event_key=event_key,
                        mode=mode,
                        answer_markdown=final_answer_text,
                        tool_calls=executed_tool_calls,
                        policy=policy,
                        provider_name=provider_name,
                        resolved_model=resolved_model,
                        event_context=str(prompt_audit_payload.get("event_context_preview") or ""),
                        observations=collected_observations,
                        llm_client=client,
                        is_copilot=is_copilot,
                        user_question=str(prompt_audit_payload.get("question") or ""),
                    )
                    self._audit(
                        run_id=run_id,
                        event_key=event_key,
                        provider=provider_name,
                        mode=mode,
                        event_type="decision",
                        allowed=True,
                        reason="Investigation completed.",
                        payload={
                            "status": "completed",
                            "tool_calls_count": len(executed_tool_calls),
                            "blocked_actions_count": len(blocked_actions),
                            "auto_triggered": auto_triggered,
                        },
                    )
                    return _outcome(
                        status="completed",
                        answer_markdown=final_answer_text,
                    )

                if parse_errors:
                    self._audit(
                        run_id=run_id,
                        event_key=event_key,
                        provider=provider_name,
                        mode=mode,
                        event_type="error",
                        allowed=False,
                        reason="; ".join(parse_errors),
                        payload={"turn": turn_idx, "error_type": "PartialMalformedToolCallJSON"},
                    )

                assistant_msg: dict[str, Any] = {"role": "assistant", "content": raw_content}
                messages.append(assistant_msg)

                turn_tool_messages: list[dict[str, Any]] = []
                guardrail_halt_reason: str | None = None
                if parsed_calls:
                    pre_tool_prose = clean_content.strip()
                    if pre_tool_prose:
                        _emit_thinking(f"Step {turn_idx} plan: {pre_tool_prose}")
                        _emit_status("Executing tools — continuing investigation…")
                    preview_names = ", ".join(str(c["name"]) for c in parsed_calls[:5])
                    extra_cnt = len(parsed_calls) - 5
                    suffix = f" (+{extra_cnt} more)" if extra_cnt > 0 else ""
                    _emit_thinking(f"Step {turn_idx}: executing {preview_names}{suffix}.")

                for call in parsed_calls:
                    if self._is_cancelled(eff_stop, client):
                        self._audit(
                            run_id=run_id,
                            event_key=event_key,
                            provider=provider_name,
                            mode=mode,
                            event_type="decision",
                            allowed=False,
                            reason="Investigation cancelled during tool execution.",
                            payload={"status": "cancelled", "auto_triggered": auto_triggered},
                        )
                        return _outcome(status="cancelled", answer_markdown="Investigation cancelled.")

                    policy = self._policy_store.load()
                    tool_name = str(call["name"])
                    tool_args = call["arguments"]
                    call_source = str(call.get("source") or "native")
                    sig = _hash_signature(tool_name, tool_args)

                    if policy.ai_kill_switch_active:
                        kill_reason = "AI Kill Switch is active; halted tool execution."
                        _emit_tool_event(
                            {
                                "kind": "tool_blocked",
                                "tool_name": tool_name,
                                "rule": "ai_kill_switch",
                                "reason": kill_reason,
                            }
                        )
                        self._audit_kill_switch_cancelled(
                            run_id=run_id,
                            event_key=event_key,
                            mode=mode,
                            target_provider=provider_name,
                            auto_triggered=auto_triggered,
                            reason=kill_reason,
                        )
                        return _outcome(status="cancelled", answer_markdown="Halted by AI Kill Switch.")

                    effective_max_steps = (
                        clamped_override if clamped_override is not None else policy.max_tool_steps
                    )
                    if executed_steps >= effective_max_steps:
                        reason = (
                            f"Maximum tool steps ({effective_max_steps}) reached; "
                            f"blocked '{tool_name}'."
                        )
                        self._audit(
                            run_id=run_id,
                            event_key=event_key,
                            provider=provider_name,
                            mode=mode,
                            event_type="blocked_action",
                            tool_name=tool_name,
                            allowed=False,
                            reason=reason,
                            payload={"rule": "max_tool_steps", "max_tool_steps": effective_max_steps},
                        )
                        blocked_actions.append(
                            {
                                "tool_name": tool_name,
                                "rule": "max_tool_steps",
                                "reason": reason,
                                "arguments": redact_sensitive_data(tool_args),
                            }
                        )
                        _emit_tool_event(
                            {
                                "kind": "tool_blocked",
                                "tool_name": tool_name,
                                "rule": "max_tool_steps",
                                "reason": reason,
                            }
                        )
                        guardrail_halt_reason = f"max_tool_steps ({effective_max_steps}) reached"
                        err_json = json.dumps(
                            {"ok": False, "blocked": True, "rule": "max_tool_steps", "reason": reason},
                            ensure_ascii=False,
                        )
                        turn_tool_messages.append(
                            self._format_tool_feedback_message(
                                call_id=call["id"],
                                tool_name=tool_name,
                                ok=False,
                                body=err_json,
                                is_copilot=is_copilot,
                                source=call_source,
                            )
                        )
                        break

                    if (
                        sig_counts.get(sig, 0) >= policy.max_identical_tool_calls
                        or blocked_sig_counts.get(sig, 0) >= policy.max_identical_tool_calls
                    ):
                        reason = (
                            f"Identical tool call cap ({policy.max_identical_tool_calls}) reached "
                            f"for '{tool_name}'."
                        )
                        self._audit(
                            run_id=run_id,
                            event_key=event_key,
                            provider=provider_name,
                            mode=mode,
                            event_type="blocked_action",
                            tool_name=tool_name,
                            allowed=False,
                            reason=reason,
                            payload={
                                "rule": "max_identical_tool_calls",
                                "max_identical_tool_calls": policy.max_identical_tool_calls,
                            },
                        )
                        blocked_actions.append(
                            {
                                "tool_name": tool_name,
                                "rule": "max_identical_tool_calls",
                                "reason": reason,
                                "arguments": redact_sensitive_data(tool_args),
                            }
                        )
                        _emit_tool_event(
                            {
                                "kind": "tool_blocked",
                                "tool_name": tool_name,
                                "rule": "max_identical_tool_calls",
                                "reason": reason,
                            }
                        )
                        guardrail_halt_reason = (
                            f"max_identical_tool_calls ({policy.max_identical_tool_calls}) reached"
                        )
                        err_json = json.dumps(
                            {
                                "ok": False,
                                "blocked": True,
                                "rule": "max_identical_tool_calls",
                                "reason": reason,
                            },
                            ensure_ascii=False,
                        )
                        turn_tool_messages.append(
                            self._format_tool_feedback_message(
                                call_id=call["id"],
                                tool_name=tool_name,
                                ok=False,
                                body=err_json,
                                is_copilot=is_copilot,
                                source=call_source,
                            )
                        )
                        break

                    if (
                        exact_failure_counts.get(sig, 0) >= policy.max_identical_tool_calls
                        or same_tool_failure_counts.get(tool_name, 0) >= policy.max_same_tool_failures
                        or same_tool_blocked_counts.get(tool_name, 0) >= policy.max_same_tool_failures
                    ):
                        reason = f"Per-tool failure cap reached for '{tool_name}'."
                        self._audit(
                            run_id=run_id,
                            event_key=event_key,
                            provider=provider_name,
                            mode=mode,
                            event_type="blocked_action",
                            tool_name=tool_name,
                            allowed=False,
                            reason=reason,
                            payload={"rule": "per_tool_failure_cap"},
                        )
                        blocked_actions.append(
                            {
                                "tool_name": tool_name,
                                "rule": "per_tool_failure_cap",
                                "reason": reason,
                                "arguments": redact_sensitive_data(tool_args),
                            }
                        )
                        _emit_tool_event(
                            {
                                "kind": "tool_blocked",
                                "tool_name": tool_name,
                                "rule": "per_tool_failure_cap",
                                "reason": reason,
                            }
                        )
                        guardrail_halt_reason = f"per_tool_failure_cap reached for {tool_name}"
                        err_json = json.dumps(
                            {
                                "ok": False,
                                "blocked": True,
                                "rule": "per_tool_failure_cap",
                                "reason": reason,
                            },
                            ensure_ascii=False,
                        )
                        turn_tool_messages.append(
                            self._format_tool_feedback_message(
                                call_id=call["id"],
                                tool_name=tool_name,
                                ok=False,
                                body=err_json,
                                is_copilot=is_copilot,
                                source=call_source,
                            )
                        )
                        break

                    if persona_allowed_set is not None and tool_name not in persona_allowed_set:
                        reason = f"Tool '{tool_name}' is outside active persona tool scope."
                        self._audit(
                            run_id=run_id,
                            event_key=event_key,
                            provider=provider_name,
                            mode=mode,
                            event_type="blocked_action",
                            tool_name=tool_name,
                            allowed=False,
                            reason=reason,
                            payload={"rule": "persona_tool_scope"},
                        )
                        blocked_actions.append(
                            {
                                "tool_name": tool_name,
                                "rule": "persona_tool_scope",
                                "reason": reason,
                                "arguments": redact_sensitive_data(tool_args),
                            }
                        )
                        _emit_tool_event(
                            {
                                "kind": "tool_blocked",
                                "tool_name": tool_name,
                                "rule": "persona_tool_scope",
                                "reason": reason,
                            }
                        )
                        turn_tool_messages.append(
                            self._format_tool_feedback_message(
                                call_id=call["id"],
                                tool_name=tool_name,
                                ok=False,
                                body=json.dumps(
                                    {
                                        "ok": False,
                                        "blocked": True,
                                        "rule": "persona_tool_scope",
                                        "reason": reason,
                                    },
                                    ensure_ascii=False,
                                ),
                                is_copilot=is_copilot,
                                source=call_source,
                            )
                        )
                        continue

                    _emit_status(
                        f"Executing read-only tool: {tool_name} (step {executed_steps + 1}/{effective_max_steps})…"
                    )
                    _emit_tool_event(
                        {
                            "kind": "tool_start",
                            "tool_name": tool_name,
                            "arguments": tool_args,
                            "step": executed_steps + 1,
                        }
                    )
                    import time as _time_mod

                    _tool_t0 = _time_mod.monotonic()
                    exec_res = self._registry.execute(
                        tool_name,
                        tool_args,
                        mode="full_investigation",
                        policy=policy,
                        audit=self._audit_store,
                        run_id=run_id,
                        event_key=event_key,
                        provider=provider_name,
                    )
                    _tool_dur_ms = (_time_mod.monotonic() - _tool_t0) * 1000.0
                    try:
                        from soclens.agent.learning.query_telemetry import (
                            record_tool_query_telemetry,
                        )

                        stor_ref = getattr(self, "_resolve_storage", lambda: None)()
                        if stor_ref is not None:
                            record_tool_query_telemetry(
                                stor_ref,
                                run_id=run_id,
                                event_key=event_key,
                                tool_name=tool_name,
                                tool_args=tool_args,
                                tool_output=exec_res.get("result") if isinstance(exec_res, Mapping) else exec_res,
                                duration_ms=_tool_dur_ms,
                                tenant_fields=getattr(policy, "env_tenant_fields", ()),
                            )
                    except Exception:
                        pass

                    if exec_res.get("blocked"):
                        blocked_sig_counts[sig] = blocked_sig_counts.get(sig, 0) + 1
                        same_tool_blocked_counts[tool_name] = (
                            same_tool_blocked_counts.get(tool_name, 0) + 1
                        )
                        blocked_rule = exec_res.get("rule", "blocked")
                        blocked_reason = exec_res.get("reason", exec_res.get("error", ""))
                        blocked_actions.append(
                            {
                                "tool_name": tool_name,
                                "rule": blocked_rule,
                                "reason": blocked_reason,
                                "arguments": redact_sensitive_data(tool_args),
                            }
                        )
                        _emit_tool_event(
                            {
                                "kind": "tool_blocked",
                                "tool_name": tool_name,
                                "rule": blocked_rule,
                                "reason": blocked_reason,
                            }
                        )
                        _emit_thinking(
                            f"Blocked {tool_name} ({blocked_rule}): {blocked_reason[:140]}"
                        )
                        tool_text = json.dumps(
                            {
                                "ok": False,
                                "blocked": True,
                                "rule": blocked_rule,
                                "reason": blocked_reason,
                            },
                            ensure_ascii=False,
                        )
                        turn_tool_messages.append(
                            self._format_tool_feedback_message(
                                call_id=call["id"],
                                tool_name=tool_name,
                                ok=False,
                                body=tool_text,
                                is_copilot=is_copilot,
                                source=call_source,
                            )
                        )
                        res_hash = _hash_text(tool_text)
                        call_history.append((sig, res_hash))
                        if _detect_repeating_cycle(call_history, min_laps=2):
                            reason = (
                                f"Repeating blocked-tool cycle detected involving '{tool_name}'; "
                                "halting tool loop."
                            )
                            self._audit(
                                run_id=run_id,
                                event_key=event_key,
                                provider=provider_name,
                                mode=mode,
                                event_type="blocked_action",
                                tool_name=tool_name,
                                allowed=False,
                                reason=reason,
                                payload={"rule": "identical_cycle_halt"},
                            )
                            blocked_actions.append(
                                {
                                    "tool_name": tool_name,
                                    "rule": "identical_cycle_halt",
                                    "reason": reason,
                                    "arguments": redact_sensitive_data(tool_args),
                                }
                            )
                            guardrail_halt_reason = "repeating_tool_cycle_detected"
                            break
                        continue

                    executed_steps += 1
                    sig_counts[sig] = sig_counts.get(sig, 0) + 1

                    if exec_res.get("ok"):
                        redacted_obj = redact_sensitive_data(exec_res.get("result"))
                        spill_cache.store(call["id"], tool_name=tool_name, payload=redacted_obj)
                        comp = compact_tool_result(
                            redacted_obj,
                            call_id=call["id"],
                            is_copilot=is_copilot,
                        )
                        serialized = comp.raw_json_redacted
                        res_hash = _hash_text(serialized)
                        if (
                            len(serialized) >= _IDENTICAL_RESULT_STUB_MIN_CHARS
                            and res_hash in seen_large_results
                        ):
                            prev_tool = seen_large_results[res_hash]
                            tool_text = (
                                f"[Duplicate result identical to earlier '{prev_tool}' call "
                                f"({len(serialized)} chars, sha256:{res_hash[:12]})]"
                            )
                        else:
                            if len(serialized) >= _IDENTICAL_RESULT_STUB_MIN_CHARS:
                                seen_large_results[res_hash] = tool_name
                            if is_copilot or comp.spilled or comp.savings_pct >= 15.0:
                                tool_text = comp.compacted_text
                            else:
                                tool_text = _truncate_for_llm(serialized, _MAX_TOOL_RESULT_LLM_CHARS)

                        executed_tool_calls.append(
                            {
                                "tool_name": tool_name,
                                "arguments": redact_sensitive_data(tool_args),
                                "ok": True,
                                "summary": tool_text[:300],
                                "compaction": comp.to_metadata(),
                                "toon_output": comp.compacted_text if comp.format == "toon" else "",
                            }
                        )
                        if len(collected_matched_findings) < _MAX_MATCHED_FINDINGS:
                            for finding_ref in _extract_matched_findings(
                                tool_name, exec_res.get("result")
                            ):
                                dedup_key = (
                                    str(finding_ref.get("source_kind") or ""),
                                    str(finding_ref.get("native_id") or ""),
                                )
                                if dedup_key in seen_finding_keys:
                                    continue
                                seen_finding_keys.add(dedup_key)
                                collected_matched_findings.append(finding_ref)
                                if len(collected_matched_findings) >= _MAX_MATCHED_FINDINGS:
                                    break
                        lm = self._resolve_learning_manager()
                        if lm is not None and callable(
                            getattr(lm, "record_passive_discovery", None)
                        ):
                            try:
                                lm.record_passive_discovery(
                                    tool_name=tool_name,
                                    tool_args=tool_args,
                                    tool_output=exec_res.get("result"),
                                    learning_mode=getattr(policy, "learning_mode", "manual"),
                                    actor=f"passive_discovery:{provider_name}",
                                    tenant_fields=getattr(policy, "env_tenant_fields", None),
                                )
                            except Exception:
                                pass
                        _emit_tool_event(
                            {
                                "kind": "tool_result",
                                "tool_name": tool_name,
                                "ok": True,
                                "summary": tool_text[:300],
                                "step": executed_steps,
                                "compaction": comp.to_metadata(),
                                "toon_output": comp.compacted_text if comp.format == "toon" else "",
                            }
                        )
                        _emit_thinking(
                            _summarize_tool_step_result(
                                tool_name,
                                redacted_obj,
                                step=executed_steps,
                                max_steps=effective_max_steps,
                            )
                        )
                        collected_observations.append(f"- {tool_name}: {tool_text[:400]}")
                        turn_tool_messages.append(
                            self._format_tool_feedback_message(
                                call_id=call["id"],
                                tool_name=tool_name,
                                ok=True,
                                body=tool_text,
                                is_copilot=is_copilot,
                                source=call_source,
                            )
                        )
                    else:
                        err_msg = str(exec_res.get("error") or "Tool execution failed.")
                        res_hash = _hash_text(err_msg)
                        exact_failure_counts[sig] = exact_failure_counts.get(sig, 0) + 1
                        same_tool_failure_counts[tool_name] = (
                            same_tool_failure_counts.get(tool_name, 0) + 1
                        )
                        executed_tool_calls.append(
                            {
                                "tool_name": tool_name,
                                "arguments": redact_sensitive_data(tool_args),
                                "ok": False,
                                "error": err_msg[:300],
                            }
                        )
                        _emit_tool_event(
                            {
                                "kind": "tool_result",
                                "tool_name": tool_name,
                                "ok": False,
                                "error": err_msg[:300],
                                "step": executed_steps,
                            }
                        )
                        _emit_thinking(f"Tool {tool_name} failed: {err_msg[:140]}")
                        collected_observations.append(f"- {tool_name} (error): {err_msg[:300]}")
                        tool_text = json.dumps(
                            {"ok": False, "error": err_msg[:1000]},
                            ensure_ascii=False,
                        )
                        turn_tool_messages.append(
                            self._format_tool_feedback_message(
                                call_id=call["id"],
                                tool_name=tool_name,
                                ok=False,
                                body=tool_text,
                                is_copilot=is_copilot,
                                source=call_source,
                            )
                        )

                    call_history.append((sig, res_hash))
                    if _detect_repeating_cycle(call_history, min_laps=2):
                        reason = (
                            f"Repeating multi-tool cycle detected involving '{tool_name}'; "
                            "halting tool loop."
                        )
                        self._audit(
                            run_id=run_id,
                            event_key=event_key,
                            provider=provider_name,
                            mode=mode,
                            event_type="blocked_action",
                            tool_name=tool_name,
                            allowed=False,
                            reason=reason,
                            payload={"rule": "identical_cycle_halt"},
                        )
                        blocked_actions.append(
                            {
                                "tool_name": tool_name,
                                "rule": "identical_cycle_halt",
                                "reason": reason,
                                "arguments": redact_sensitive_data(tool_args),
                            }
                        )
                        guardrail_halt_reason = "repeating_tool_cycle_detected"
                        break

                native_tool_messages = [
                    msg for msg in turn_tool_messages if msg.get("role") == "tool"
                ]
                user_feedback_messages = [
                    msg for msg in turn_tool_messages if msg.get("role") != "tool"
                ]
                if len(user_feedback_messages) > 1:
                    user_feedback_messages = [
                        {
                            "role": "user",
                            "content": "\n\n".join(
                                str(m.get("content") or "") for m in user_feedback_messages
                            ),
                        }
                    ]
                ordered_turn_messages = [*native_tool_messages, *user_feedback_messages]

                responded_id_counts: dict[str, int] = {}
                for msg in native_tool_messages:
                    if msg.get("tool_call_id"):
                        tid = str(msg["tool_call_id"])
                        responded_id_counts[tid] = responded_id_counts.get(tid, 0) + 1
                kept_native_tcs: list[dict[str, Any]] = []
                for call in parsed_calls:
                    if call.get("source") == "native":
                        cid = str(call["id"])
                        if responded_id_counts.get(cid, 0) > 0:
                            responded_id_counts[cid] -= 1
                            kept_native_tcs.append(call["native_tc"])
                if kept_native_tcs:
                    assistant_msg["tool_calls"] = kept_native_tcs

                messages.extend(ordered_turn_messages)
                copilot_turn_messages = list(ordered_turn_messages)

                if guardrail_halt_reason is not None:
                    synthesis_requested = True
                    _emit_thinking(
                        f"Guardrail reached ({guardrail_halt_reason}); synthesizing final assessment."
                    )
                    _emit_status(
                        f"Guardrail reached ({guardrail_halt_reason}) — synthesizing final response…"
                    )
                    if is_copilot and copilot_turn_messages:
                        copilot_turn_messages.append(
                            {
                                "role": "tool",
                                "name": "guardrail",
                                "content": (
                                    f"[Guardrail Notice: {guardrail_halt_reason}. "
                                    "Do not call any more tools; provide your final markdown summary now.]"
                                ),
                            }
                        )
                elif is_copilot and copilot_turn_messages and executed_steps < effective_max_steps:
                    copilot_turn_messages.append(
                        {
                            "role": "tool",
                            "name": "orchestrator_guidance",
                            "content": (
                                "[Next Step Rule] Review the tool outputs above. If more searches or corroboration "
                                "(such as Splunk notables/risk events, indexes/SPL, SentinelOne, or Recorded Future) "
                                "are needed, respond ONLY with <tool_call>{\"name\": \"...\", \"arguments\": {...}}</tool_call> now. "
                                "Do NOT pause with status narration or write a preliminary ticket close note while searches remain."
                            ),
                        }
                    )

            # Fallback if loop reached max_turns without a final non-tool answer
            if self._is_cancelled(eff_stop, client):
                self._audit(
                    run_id=run_id,
                    event_key=event_key,
                    provider=provider_name,
                    mode=mode,
                    event_type="decision",
                    allowed=False,
                    reason="Investigation cancelled.",
                    payload={"status": "cancelled", "auto_triggered": auto_triggered},
                )
                return _outcome(status="cancelled", answer_markdown="Investigation cancelled.")
            summary = self._build_halt_fallback_summary(
                halt_reason=f"max_turns ({max_turns}) reached",
                observations=collected_observations,
                blocked_actions=blocked_actions,
            )
            self._audit(
                run_id=run_id,
                event_key=event_key,
                provider=provider_name,
                mode=mode,
                event_type="decision",
                allowed=True,
                reason="Investigation stopped at turn limit.",
                payload={
                    "status": "completed",
                    "tool_calls_count": len(executed_tool_calls),
                    "blocked_actions_count": len(blocked_actions),
                    "auto_triggered": auto_triggered,
                },
            )
            return _outcome(status="completed", answer_markdown=summary)
        finally:
            with self._active_runs_lock:
                self._active_run_stops.pop(run_id, None)
            if stop_restore is not None and client is not None:
                prev_client_stop, prev_transport_stop = stop_restore
                if getattr(client, "_owns_stop_event", False):
                    restored_client_stop = (
                        prev_client_stop
                        if isinstance(prev_client_stop, threading.Event)
                        and not prev_client_stop.is_set()
                        else threading.Event()
                    )
                    client._stop_event = restored_client_stop
                    cur_transport = getattr(client, "_copilot_transport", None)
                    if cur_transport is not None:
                        restored_transport_stop = (
                            prev_transport_stop
                            if isinstance(prev_transport_stop, threading.Event)
                            and not prev_transport_stop.is_set()
                            else restored_client_stop
                        )
                        cur_transport._stop_event = restored_transport_stop
                else:
                    restored_client_stop = prev_client_stop
                    if isinstance(restored_client_stop, threading.Event):
                        client._stop_event = restored_client_stop
                    cur_transport = getattr(client, "_copilot_transport", None)
                    if cur_transport is not None:
                        restored_transport_stop = (
                            prev_transport_stop
                            if isinstance(prev_transport_stop, threading.Event)
                            else restored_client_stop
                        )
                        if isinstance(restored_transport_stop, threading.Event):
                            cur_transport._stop_event = restored_transport_stop
            try:
                spill_cache.clear()
                reset_active_spill_cache(spill_token)
            except Exception:
                pass
            if active_client_id is not None:
                with self._active_clients_lock:
                    rem = self._active_client_ids.get(active_client_id, 0) - 1
                    if rem <= 0:
                        self._active_client_ids.pop(active_client_id, None)
                    else:
                        self._active_client_ids[active_client_id] = rem
            if owns_client and client is not None:
                try:
                    client.close()
                except Exception:
                    pass
