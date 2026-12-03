"""Top-level ``SocAgentOrchestrator`` entrypoints, client lifecycle, and run cancellation."""

from __future__ import annotations

import threading
import uuid
from collections.abc import Callable, Mapping, Sequence
from typing import Any, Literal

from soclens.agent.audit import AuditEntry, AuditLogStore
from soclens.agent.policy import (
    VALID_INVESTIGATION_MODES,
    AIPolicyConfig,
    AIPolicyStore,
    InvestigationMode,
    evaluate_tool_permission,
)
from soclens.agent.tools import ReadOnlyToolRegistry, ReadOnlyToolSpec
from soclens.core_config.config import (
    COPILOT_LLM_PROVIDERS,
    DEFAULT_COPILOT_DIRECTLINE_URL,
    DEFAULT_M365_COPILOT_GRAPH_URL,
    ConfigurationError,
    LocalLLMConfig,
    _normalize_llm_provider,
    get_local_llm_config,
    normalize_llm_model_name,
)
from soclens.llm_runtime import LocalLLMClient, LocalLLMError

from .loop_mixin import OrchestratorLoopMixin
from .models_findings import ChatTurnResult, InvestigationResult
from .parsing import (
    _MAX_EVENT_CONTEXT_CHARS,
    _CombinedStopEvent,
    _now_utc_iso,
    _str_or_none,
)


class SocAgentOrchestrator(OrchestratorLoopMixin):
    """Bounded, read-only LLM-controlled agentic SOC investigator across all providers."""

    def __init__(
        self,
        *,
        registry: ReadOnlyToolRegistry,
        policy_store: AIPolicyStore,
        audit_store: AuditLogStore,
        llm_client_factory: Callable[[], LocalLLMClient] | None = None,
        storage: Any | Callable[[], Any | None] | None = None,
        learning_manager: Any | Callable[[], Any | None] | None = None,
        persona_manager: Any | Callable[[], Any | None] | None = None,
        local_db_isolated: Callable[[], bool] | bool = False,
    ) -> None:
        self._registry = registry
        self._policy_store = policy_store
        self._audit_store = audit_store
        self._llm_client_factory = llm_client_factory
        self._storage = storage
        self._learning_manager = learning_manager
        self._persona_manager = persona_manager
        self._local_db_isolated = local_db_isolated
        self._fallback_learning_manager: Any | None = None
        self._fallback_persona_manager: Any | None = None
        self._active_clients_lock = threading.Lock()
        self._active_client_ids: dict[int, int] = {}
        self._active_runs_lock = threading.Lock()
        self._active_run_stops: dict[str, threading.Event] = {}


    def _is_local_db_isolated(self) -> bool:
        val = self._local_db_isolated
        if callable(val):
            try:
                return bool(val())
            except Exception:
                return False
        return bool(val)


    def _resolve_storage(self) -> Any | None:
        raw = self._storage
        if raw is None:
            return None
        if hasattr(raw, "_mock_return_value"):
            return raw
        if callable(raw):
            try:
                return raw()
            except Exception:
                return None
        return raw


    def _resolve_learning_manager(self) -> Any | None:
        raw = self._learning_manager
        if raw is not None:
            if hasattr(raw, "_mock_return_value"):
                return raw
            if callable(raw):
                try:
                    return raw()
                except Exception:
                    return None
            return raw
        stor = self._resolve_storage()
        if stor is not None and callable(getattr(stor, "list_learnings", None)):
            if self._fallback_learning_manager is None:
                from soclens.agent.learning import SOCLearningManager

                self._fallback_learning_manager = SOCLearningManager(
                    storage=stor,
                    policy_store=self._policy_store,
                    audit_store=self._audit_store,
                )
            return self._fallback_learning_manager
        return None

    def _resolve_persona_manager(self) -> Any | None:
        raw = self._persona_manager
        if raw is not None:
            if hasattr(raw, "_mock_return_value"):
                return raw
            if callable(raw):
                try:
                    return raw()
                except Exception:
                    return None
            return raw
        stor = self._resolve_storage()
        if stor is not None and callable(getattr(stor, "list_personas", None)):
            if self._fallback_persona_manager is None:
                from soclens.agent.personas import PersonaManager

                self._fallback_persona_manager = PersonaManager(storage=stor)
            return self._fallback_persona_manager
        return None

    def _resolve_active_persona(self, persona_id: str | None) -> Any | None:
        pm = self._resolve_persona_manager()
        if pm is None:
            return None
        try:
            if persona_id and str(persona_id).strip():
                found = pm.get_persona(str(persona_id).strip())
                if found is not None and getattr(found, "enabled", True):
                    return found
            return pm.get_default_persona()
        except Exception:
            return None


    def stop_run(self, run_id: str) -> bool:
        """Signal a specific active orchestrator run to stop cleanly."""
        clean_run = str(run_id or "").strip()
        if not clean_run:
            return False
        with self._active_runs_lock:
            ev = self._active_run_stops.get(clean_run)
        if ev is not None:
            ev.set()
            return True
        return False


    def halt_all_active_runs(self) -> int:
        """Signal all currently active orchestrator runs to stop immediately."""
        with self._active_runs_lock:
            stops = list(self._active_run_stops.values())
        for ev in stops:
            ev.set()
        return len(stops)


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
        tool_name: str = "",
        allowed: bool | None = None,
        reason: str = "",
        payload: dict[str, Any] | None = None,
        full_payload: dict[str, Any] | None = None,
    ) -> None:
        entry = AuditEntry(
            entry_id="",
            timestamp="",
            run_id=run_id,
            event_key=event_key,
            provider=provider,
            mode=mode,
            event_type=event_type,
            tool_name=tool_name,
            allowed=allowed,
            reason=reason,
            payload=payload or {},
        )
        self._audit_store.append(entry)
        append_full = getattr(self._audit_store, "append_full_llm", None)
        if callable(append_full):
            full_entry = (
                entry
                if full_payload is None
                else AuditEntry(
                    entry_id=entry.entry_id,
                    timestamp=entry.timestamp,
                    run_id=run_id,
                    event_key=event_key,
                    provider=provider,
                    mode=mode,
                    event_type=event_type,
                    tool_name=tool_name,
                    allowed=allowed,
                    reason=reason,
                    payload=full_payload,
                )
            )
            append_full(full_entry)


    def _permitted_tools(self, policy: AIPolicyConfig) -> list[ReadOnlyToolSpec]:
        all_specs = self._registry.list_tools()
        registered_names = {spec.name for spec in all_specs}
        permitted: list[ReadOnlyToolSpec] = []
        for spec in all_specs:
            decision = evaluate_tool_permission(
                tool_name=spec.name,
                source_category=spec.source_category,
                is_readonly=spec.readonly,
                mode="full_investigation",
                policy=policy,
                registered_tools=registered_names,
            )
            if decision.allowed:
                permitted.append(spec)
        return permitted


    @staticmethod
    def _unwrap_base_stop_event(ev: Any) -> threading.Event | None:
        while isinstance(ev, _CombinedStopEvent):
            ev = ev.primary
        return ev if isinstance(ev, threading.Event) else None


    @staticmethod
    def _combine_stop_events(
        base_stop: threading.Event | None,
        run_stop: threading.Event | None,
    ) -> threading.Event | None:
        if base_stop is None:
            return run_stop
        if run_stop is None or run_stop is base_stop:
            return base_stop
        return _CombinedStopEvent(base_stop, run_stop)


    def _resolve_client(
        self,
        *,
        target_provider: str | None,
        model: str | None,
        stop_event: threading.Event | None,
    ) -> tuple[LocalLLMClient, bool, tuple[Any, Any] | None, int | None]:
        norm_model = normalize_llm_model_name(model)
        if self._llm_client_factory is None:
            cfg = get_local_llm_config(provider=target_provider, model=norm_model)
            return LocalLLMClient(cfg, stop_event=stop_event), True, None, None

        client = self._llm_client_factory()
        owns_client = False
        stop_restore: tuple[Any, Any] | None = None
        active_client_id: int | None = None
        is_real_client = isinstance(getattr(client, "config", None), LocalLLMConfig)
        is_ephemeral = getattr(client, "_ephemeral_for_orchestrator", False) is True
        if is_real_client:
            owns_stop_event = bool(getattr(client, "_owns_stop_event", False))
            base_stop = (
                None
                if owns_stop_event
                else self._unwrap_base_stop_event(getattr(client, "_stop_event", None))
            )
            eff_stop = self._combine_stop_events(base_stop, stop_event)

            if target_provider is not None and client.provider != target_provider:
                orig_client = client
                old = client.config
                override_cfg = get_local_llm_config(
                    provider=target_provider,
                    model=norm_model,
                    timeout=old.timeout,
                    verify_ssl=old.verify_ssl,
                    temperature=old.temperature,
                    max_tokens=old.max_tokens,
                    api_key=None if old.provider != target_provider else old.api_key,
                    ms_auth_mode=(
                        old.ms_auth_mode
                        if old.provider in COPILOT_LLM_PROVIDERS or old.ms_auth_mode != "token"
                        else None
                    ),
                    ms_bearer_token=old.ms_bearer_token,
                    ms_graph_base_url=(
                        old.ms_graph_base_url
                        if old.ms_graph_base_url != DEFAULT_M365_COPILOT_GRAPH_URL
                        else None
                    ),
                    ms_web_grounding=(
                        old.ms_web_grounding
                        if old.provider in COPILOT_LLM_PROVIDERS
                        else None
                    ),
                    ms_directline_url=(
                        old.ms_directline_url
                        if old.ms_directline_url != DEFAULT_COPILOT_DIRECTLINE_URL
                        else None
                    ),
                    ms_token_endpoint=old.ms_token_endpoint,
                    ms_directline_secret=old.ms_directline_secret,
                    ms_security_workspace=(
                        old.ms_security_workspace
                        if old.ms_security_workspace != "default"
                        else None
                    ),
                    ms_security_poll_interval=(
                        old.ms_security_poll_interval
                        if old.provider in COPILOT_LLM_PROVIDERS
                        or old.ms_security_poll_interval != 2.0
                        else None
                    ),
                    ms_tenant_id=old.ms_tenant_id or None,
                    ms_client_id=old.ms_client_id or None,
                    ms_client_secret=old.ms_client_secret or None,
                    ms_client_cert_path=old.ms_client_cert_path or None,
                    ms_account=old.ms_account or None,
                    ms_oauth_scope=old.ms_oauth_scope or None,
                    ms_authority_host=old.ms_authority_host or None,
                    ms_d2e_url=old.ms_d2e_url or None,
                    ms_environment_id=old.ms_environment_id or None,
                    ms_agent_schema=old.ms_agent_schema or None,
                    ms_directline_user_id=old.ms_directline_user_id or None,
                    agent_presets=old.agent_presets,
                )
                preserved_session = None if client._owns_session else client.session
                max_retries = client.max_retries
                backoff_base = client.backoff_base
                if is_ephemeral:
                    try:
                        client.close()
                    except Exception:
                        pass
                client = LocalLLMClient(
                    override_cfg,
                    stop_event=eff_stop,
                    max_retries=max_retries,
                    backoff_base=backoff_base,
                    session=preserved_session,
                )
                attach_wire = getattr(orig_client, "_soclens_wire_attach", None)
                if callable(attach_wire):
                    client = attach_wire(client)
                owns_client = preserved_session is None
            else:
                transport = getattr(client, "_copilot_transport", None)
                if is_ephemeral:
                    owns_client = True
                    if eff_stop is not None and eff_stop is not getattr(client, "_stop_event", None):
                        prev_client_stop = (
                            getattr(client, "_stop_event", None)
                            if owns_stop_event
                            else base_stop
                        )
                        prev_transport_stop = (
                            getattr(transport, "_stop_event", None)
                            if transport is not None
                            else None
                        )
                        if not owns_stop_event and isinstance(
                            prev_transport_stop, _CombinedStopEvent
                        ):
                            prev_transport_stop = self._unwrap_base_stop_event(prev_transport_stop)
                        stop_restore = (prev_client_stop, prev_transport_stop)
                        client._stop_event = eff_stop
                        if transport is not None:
                            transport._stop_event = eff_stop
                    if transport is not None:
                        client.reset_conversation()
                else:
                    factory_id = id(client)
                    has_existing_conv = transport is not None and bool(
                        getattr(transport, "conversation_id", None)
                    )
                    with self._active_clients_lock:
                        in_use = self._active_client_ids.get(factory_id, 0) > 0
                        self._active_client_ids[factory_id] = (
                            self._active_client_ids.get(factory_id, 0) + 1
                        )
                    active_client_id = factory_id
                    if in_use or has_existing_conv:
                        orig_client = client
                        try:
                            client = LocalLLMClient(
                                client.config,
                                stop_event=eff_stop,
                                max_retries=client.max_retries,
                                backoff_base=client.backoff_base,
                                session=client.session,
                            )
                            attach_wire = getattr(orig_client, "_soclens_wire_attach", None)
                            if callable(attach_wire):
                                client = attach_wire(client)
                        except Exception:
                            with self._active_clients_lock:
                                rem = self._active_client_ids.get(factory_id, 0) - 1
                                if rem <= 0:
                                    self._active_client_ids.pop(factory_id, None)
                                else:
                                    self._active_client_ids[factory_id] = rem
                            raise
                        owns_client = False
                    else:
                        if eff_stop is not None and eff_stop is not getattr(
                            client, "_stop_event", None
                        ):
                            prev_client_stop = (
                                getattr(client, "_stop_event", None)
                                if owns_stop_event
                                else base_stop
                            )
                            prev_transport_stop = (
                                getattr(transport, "_stop_event", None)
                                if transport is not None
                                else None
                            )
                            if not owns_stop_event and isinstance(
                                prev_transport_stop, _CombinedStopEvent
                            ):
                                prev_transport_stop = self._unwrap_base_stop_event(
                                    prev_transport_stop
                                )
                            stop_restore = (prev_client_stop, prev_transport_stop)
                            client._stop_event = eff_stop
                            if transport is not None:
                                transport._stop_event = eff_stop

        return client, owns_client, stop_restore, active_client_id


    @staticmethod
    def _is_cancelled(
        stop_event: threading.Event | None,
        client: Any,
        exc: Exception | None = None,
    ) -> bool:
        if stop_event is not None and stop_event.is_set():
            return True
        client_stop = getattr(client, "_stop_event", None)
        if isinstance(client_stop, threading.Event) and client_stop.is_set():
            return True
        if exc is not None and isinstance(exc, LocalLLMError):
            if "cancelled" in str(exc).lower():
                return True
        return False


    def _validate_provider(
        self,
        *,
        run_id: str,
        event_key: str,
        mode: str,
        provider: str | None,
    ) -> tuple[str | None, str | None]:
        """Normalize an optional provider string, auditing and returning an error string if invalid."""
        if provider is None or not provider.strip():
            return None, None
        try:
            return _normalize_llm_provider(provider), None
        except ConfigurationError as exc:
            err_msg = str(exc)
            self._audit(
                run_id=run_id,
                event_key=event_key,
                provider=provider.strip(),
                mode=mode,
                event_type="error",
                allowed=False,
                reason=err_msg,
                payload={"error_type": type(exc).__name__},
            )
            return None, err_msg


    def _audit_prestart_cancelled(
        self,
        *,
        run_id: str,
        event_key: str,
        mode: str,
        target_provider: str | None,
        auto_triggered: bool,
    ) -> str:
        prov_label = target_provider or ""
        if not prov_label:
            try:
                prov_label = get_local_llm_config().provider
            except Exception:
                prov_label = "unknown"
        self._audit(
            run_id=run_id,
            event_key=event_key,
            provider=prov_label,
            mode=mode,
            event_type="decision",
            allowed=False,
            reason="Investigation cancelled before start.",
            payload={"status": "cancelled", "auto_triggered": auto_triggered},
        )
        return prov_label


    def _audit_kill_switch_cancelled(
        self,
        *,
        run_id: str,
        event_key: str,
        mode: str,
        target_provider: str | None,
        auto_triggered: bool,
        reason: str = "Halted by AI Kill Switch.",
    ) -> str:
        prov_label = target_provider or ""
        if not prov_label:
            try:
                prov_label = get_local_llm_config().provider
            except Exception:
                prov_label = "unknown"
        self._audit(
            run_id=run_id,
            event_key=event_key,
            provider=prov_label,
            mode=mode,
            event_type="decision",
            allowed=False,
            reason=reason,
            payload={
                "status": "cancelled",
                "rule": "ai_kill_switch",
                "auto_triggered": auto_triggered,
            },
        )
        return prov_label


    def investigate(
        self,
        *,
        event_key: str,
        event_context: str,
        mode: InvestigationMode,
        question: str = "",
        history: Sequence[Mapping[str, Any]] | None = None,
        provider: str | None = None,
        stop_event: threading.Event | None = None,
        auto_triggered: bool = False,
        model: str | None = None,
        run_id: str | None = None,
        stream_callback: Callable[[str], None] | None = None,
        thinking_callback: Callable[[str], None] | None = None,
        status_callback: Callable[[str], None] | None = None,
        tool_event_callback: Callable[[dict[str, Any]], None] | None = None,
        max_tool_steps_override: int | None = None,
        model_fallback_reason: str | None = None,
        system_prompt_override: str | None = None,
        persona_id: str | None = None,
        conversation_id: str | None = None,
        conversation_token: str | None = None,
        watermark: str | None = None,
    ) -> InvestigationResult:
        """Run a bounded, policy-gated read-only SOC investigation."""
        run_id = str(run_id or "").strip() or uuid.uuid4().hex
        ts = _now_utc_iso()
        raw_model = model
        norm_model = normalize_llm_model_name(model)

        target_provider, prov_err = self._validate_provider(
            run_id=run_id,
            event_key=event_key,
            mode=str(mode),
            provider=provider,
        )
        if prov_err is not None:
            return InvestigationResult(
                run_id=run_id,
                event_key=event_key,
                mode=mode,
                provider=(provider or "").strip(),
                model=norm_model or "",
                question=question,
                answer_markdown="",
                tool_calls=[],
                blocked_actions=[],
                status="error",
                error=prov_err,
                timestamp=ts,
            )

        if mode not in VALID_INVESTIGATION_MODES:
            err_msg = f"Unsupported investigation mode: {mode!r}."
            prov_label = target_provider or "unknown"
            self._audit(
                run_id=run_id,
                event_key=event_key,
                provider=prov_label,
                mode=str(mode),
                event_type="error",
                allowed=False,
                reason=err_msg,
                payload={"error_type": "ValueError"},
            )
            return InvestigationResult(
                run_id=run_id,
                event_key=event_key,
                mode=mode,
                provider=prov_label,
                model=norm_model or "",
                question=question,
                answer_markdown="",
                tool_calls=[],
                blocked_actions=[],
                status="error",
                error=err_msg,
                timestamp=ts,
            )

        if self._policy_store.load().ai_kill_switch_active:
            prov_label = self._audit_kill_switch_cancelled(
                run_id=run_id,
                event_key=event_key,
                mode=mode,
                target_provider=target_provider,
                auto_triggered=auto_triggered,
            )
            return InvestigationResult(
                run_id=run_id,
                event_key=event_key,
                mode=mode,
                provider=prov_label,
                model=norm_model or "",
                question=question,
                answer_markdown="Halted by AI Kill Switch.",
                tool_calls=[],
                blocked_actions=[],
                status="cancelled",
                timestamp=ts,
            )

        if stop_event is not None and stop_event.is_set():
            prov_label = self._audit_prestart_cancelled(
                run_id=run_id,
                event_key=event_key,
                mode=mode,
                target_provider=target_provider,
                auto_triggered=auto_triggered,
            )
            return InvestigationResult(
                run_id=run_id,
                event_key=event_key,
                mode=mode,
                provider=prov_label,
                model=norm_model or "",
                question=question,
                answer_markdown="Investigation cancelled.",
                tool_calls=[],
                blocked_actions=[],
                status="cancelled",
                timestamp=ts,
            )

        def _build_prompts(
            is_copilot: bool,
            permitted_initial: Sequence[ReadOnlyToolSpec],
            policy: AIPolicyConfig,
        ) -> tuple[str, list[dict[str, Any]], dict[str, Any]]:
            raw_ctx = (event_context or "").strip()
            if len(raw_ctx) > _MAX_EVENT_CONTEXT_CHARS:
                bounded_ctx = (
                    raw_ctx[:_MAX_EVENT_CONTEXT_CHARS]
                    + f"\n... [truncated {len(raw_ctx) - _MAX_EVENT_CONTEXT_CHARS} chars]"
                )
            else:
                bounded_ctx = raw_ctx or "(no event context provided)"
            local_db_context, precheck_stats = self._gather_local_db_precheck(
                event_key=event_key,
                context_text=bounded_ctx,
                query_text=question,
                policy=policy,
            )
            knowledge_ctx = self._build_knowledge_system_block(
                policy=policy,
                query_text=f"{question}\n{bounded_ctx[:1000]}",
            )
            active_persona = self._resolve_active_persona(persona_id)
            sys_prompt = self._build_system_prompt(
                mode=mode,
                is_copilot=is_copilot,
                permitted_tools=permitted_initial,
                local_db_enabled=getattr(policy, "local_db_enabled", True),
                knowledge_context=knowledge_ctx,
                tenant_fields=getattr(policy, "env_tenant_fields", None),
                system_prompt_override=system_prompt_override,
                persona_identity=str(getattr(active_persona, "identity_prompt", "") or ""),
                persona_rules=str(getattr(active_persona, "investigation_rules", "") or ""),
                untrusted_strict_mode=bool(getattr(active_persona, "untrusted_strict_mode", False)),
            )
            initial_user_prompt = self._build_initial_user_prompt(
                event_key=event_key,
                bounded_context=bounded_ctx,
                question=question,
                local_db_context=local_db_context,
            )
            messages_out: list[dict[str, Any]] = []
            if history:
                for h_msg in list(history)[-16:]:
                    if not isinstance(h_msg, Mapping):
                        continue
                    h_role = str(h_msg.get("role") or "").strip().lower()
                    h_content = h_msg.get("content")
                    if h_role in {"user", "assistant"} and isinstance(h_content, str) and h_content.strip():
                        messages_out.append({"role": h_role, "content": h_content})
            messages_out.append({"role": "user", "content": initial_user_prompt})
            audit_payload = {
                "question": question,
                "event_context_preview": bounded_ctx[:1000],
                "auto_triggered": auto_triggered,
                "history_turns": max(0, len(messages_out) - 1),
                "permitted_tools_count": len(permitted_initial),
                "local_db_precheck": precheck_stats,
            }
            return sys_prompt, messages_out, audit_payload

        investigate_persona = self._resolve_active_persona(persona_id)
        eff_steps_override = max_tool_steps_override
        if eff_steps_override is None and investigate_persona is not None and investigate_persona.max_tool_steps is not None:
            eff_steps_override = int(investigate_persona.max_tool_steps)

        outcome = self._execute_agent_loop(
            run_id=run_id,
            ts=ts,
            event_key=event_key,
            mode=mode,
            target_provider=target_provider,
            model=norm_model,
            _raw_model=raw_model,
            model_fallback_reason=model_fallback_reason,
            stop_event=stop_event,
            auto_triggered=auto_triggered,
            stream_callback=stream_callback,
            thinking_callback=thinking_callback,
            supplied_client=None,
            prompt_builder=_build_prompts,
            pass_initial_conversation_id=bool(_str_or_none(conversation_id)),
            initial_conversation_id=_str_or_none(conversation_id),
            initial_conversation_token=_str_or_none(conversation_token),
            initial_watermark=_str_or_none(watermark),
            status_callback=status_callback,
            tool_event_callback=tool_event_callback,
            max_tool_steps_override=eff_steps_override,
            persona=investigate_persona,
        )
        return InvestigationResult(
            run_id=outcome.run_id,
            event_key=event_key,
            mode=mode,
            provider=outcome.provider,
            model=outcome.model,
            question=question,
            answer_markdown=outcome.answer_markdown,
            tool_calls=outcome.tool_calls,
            blocked_actions=outcome.blocked_actions,
            status=outcome.status,
            error=outcome.error,
            timestamp=outcome.timestamp,
            conversation_id=outcome.conversation_id,
            conversation_token=outcome.conversation_token,
            watermark=outcome.watermark,
            matched_findings=outcome.matched_findings,
            thinking_steps=outcome.thinking_steps,
        )


    def chat(
        self,
        *,
        user_prompt: str,
        history: Sequence[Mapping[str, Any]] | None = None,
        attached_context: str | None = None,
        attached_title: str | None = None,
        session_id: str = "chat-1",
        client: LocalLLMClient | None = None,
        provider: str | None = None,
        model: str | None = None,
        system_prompt_override: str | None = None,
        enable_tools: bool = True,
        stop_event: threading.Event | None = None,
        run_id: str | None = None,
        stream_callback: Callable[[str], None] | None = None,
        thinking_callback: Callable[[str], None] | None = None,
        status_callback: Callable[[str], None] | None = None,
        tool_event_callback: Callable[[dict[str, Any]], None] | None = None,
        max_tool_steps_override: int | None = None,
        model_fallback_reason: str | None = None,
        persona_id: str | None = None,
        conversation_id: str | None = None,
        conversation_token: str | None = None,
        watermark: str | None = None,
    ) -> ChatTurnResult:
        """Run a freeform chat turn with optional read-only SOC tool orchestration."""
        run_id = str(run_id or "").strip() or uuid.uuid4().hex
        ts = _now_utc_iso()
        raw_model = model
        norm_model = normalize_llm_model_name(model)
        clean_session = (session_id or "chat-1").strip() or "chat-1"
        event_key = f"freeform_chat::{clean_session}"
        mode: InvestigationMode = "full_investigation" if enable_tools else "ask_only"

        target_provider, prov_err = self._validate_provider(
            run_id=run_id,
            event_key=event_key,
            mode=mode,
            provider=provider,
        )
        if prov_err is not None:
            return ChatTurnResult(
                run_id=run_id,
                session_id=clean_session,
                provider=(provider or "").strip(),
                model=norm_model or "",
                content="",
                tool_calls=[],
                blocked_actions=[],
                status="error",
                error=prov_err,
                timestamp=ts,
            )

        if not (user_prompt or "").strip() and not (attached_context or "").strip():
            err_msg = "Enter a prompt or attach context before sending."
            prov_label = target_provider or _str_or_none(getattr(client, "provider", None)) or "unknown"
            self._audit(
                run_id=run_id,
                event_key=event_key,
                provider=prov_label,
                mode=mode,
                event_type="error",
                allowed=False,
                reason=err_msg,
                payload={"error_type": "ValueError"},
            )
            return ChatTurnResult(
                run_id=run_id,
                session_id=clean_session,
                provider=prov_label,
                model=norm_model or "",
                content="",
                tool_calls=[],
                blocked_actions=[],
                status="error",
                error=err_msg,
                timestamp=ts,
            )

        if self._policy_store.load().ai_kill_switch_active:
            prov_label = self._audit_kill_switch_cancelled(
                run_id=run_id,
                event_key=event_key,
                mode=mode,
                target_provider=target_provider or _str_or_none(getattr(client, "provider", None)),
                auto_triggered=False,
            )
            return ChatTurnResult(
                run_id=run_id,
                session_id=clean_session,
                provider=prov_label,
                model=norm_model or "",
                content="Halted by AI Kill Switch.",
                tool_calls=[],
                blocked_actions=[],
                status="cancelled",
                timestamp=ts,
            )

        if stop_event is not None and stop_event.is_set():
            prov_label = self._audit_prestart_cancelled(
                run_id=run_id,
                event_key=event_key,
                mode=mode,
                target_provider=target_provider or _str_or_none(getattr(client, "provider", None)),
                auto_triggered=False,
            )
            return ChatTurnResult(
                run_id=run_id,
                session_id=clean_session,
                provider=prov_label,
                model=norm_model or "",
                content="Investigation cancelled.",
                tool_calls=[],
                blocked_actions=[],
                status="cancelled",
                timestamp=ts,
            )

        def _build_prompts(
            is_copilot: bool,
            permitted_initial: Sequence[ReadOnlyToolSpec],
            policy: AIPolicyConfig,
        ) -> tuple[str, list[dict[str, Any]], dict[str, Any]]:
            local_db_context, precheck_stats = self._gather_local_db_precheck(
                event_key=event_key,
                context_text=(attached_context or "").strip(),
                query_text=(user_prompt or "").strip(),
                policy=policy,
            )
            knowledge_ctx = self._build_knowledge_system_block(
                policy=policy,
                query_text=f"{user_prompt or ''}\n{(attached_context or '')[:1000]}",
            )
            active_persona = self._resolve_active_persona(persona_id)
            sys_prompt = self._build_chat_system_prompt(
                enable_tools=enable_tools,
                is_copilot=is_copilot,
                permitted_tools=permitted_initial,
                system_prompt_override=system_prompt_override,
                local_db_enabled=getattr(policy, "local_db_enabled", True),
                knowledge_context=knowledge_ctx,
                tenant_fields=getattr(policy, "env_tenant_fields", None),
                persona_identity=str(getattr(active_persona, "identity_prompt", "") or ""),
                persona_rules=str(getattr(active_persona, "investigation_rules", "") or ""),
                untrusted_strict_mode=bool(getattr(active_persona, "untrusted_strict_mode", False)),
            )
            chat_messages = self._build_chat_messages(
                user_prompt=user_prompt,
                history=history,
                attached_context=attached_context,
                attached_title=attached_title,
                local_db_context=local_db_context,
            )
            audit_payload = {
                "question": (user_prompt or "")[:1000],
                "event_context_preview": (attached_context or "")[:1000],
                "auto_triggered": False,
                "enable_tools": enable_tools,
                "history_turns": max(0, len(chat_messages) - 1),
                "permitted_tools_count": len(permitted_initial),
                "local_db_precheck": precheck_stats,
            }
            return sys_prompt, chat_messages, audit_payload

        chat_persona = self._resolve_active_persona(persona_id)
        eff_chat_steps = max_tool_steps_override
        if eff_chat_steps is None and chat_persona is not None and chat_persona.max_tool_steps is not None:
            eff_chat_steps = int(chat_persona.max_tool_steps)

        outcome = self._execute_agent_loop(
            run_id=run_id,
            ts=ts,
            event_key=event_key,
            mode=mode,
            target_provider=target_provider,
            model=norm_model,
            _raw_model=raw_model,
            model_fallback_reason=model_fallback_reason,
            stop_event=stop_event,
            auto_triggered=False,
            stream_callback=stream_callback,
            thinking_callback=thinking_callback,
            supplied_client=client,
            prompt_builder=_build_prompts,
            pass_initial_conversation_id=True,
            initial_conversation_id=_str_or_none(conversation_id),
            initial_conversation_token=_str_or_none(conversation_token),
            initial_watermark=_str_or_none(watermark),
            status_callback=status_callback,
            tool_event_callback=tool_event_callback,
            max_tool_steps_override=eff_chat_steps,
            persona=chat_persona,
        )
        return ChatTurnResult(
            run_id=outcome.run_id,
            session_id=clean_session,
            provider=outcome.provider,
            model=outcome.model,
            content=outcome.answer_markdown,
            tool_calls=outcome.tool_calls,
            blocked_actions=outcome.blocked_actions,
            status=outcome.status,
            error=outcome.error,
            timestamp=outcome.timestamp,
            conversation_id=outcome.conversation_id,
            conversation_token=outcome.conversation_token,
            watermark=outcome.watermark,
            done=outcome.done,
            matched_findings=outcome.matched_findings,
            thinking_steps=outcome.thinking_steps,
        )
