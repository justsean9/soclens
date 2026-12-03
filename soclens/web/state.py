"""Process-scoped runtime state container for the SOCLens Web backend."""

from __future__ import annotations

import logging
import os
import threading
import time
import weakref
from collections import deque
from pathlib import Path
from typing import Any

from soclens.agent.audit import AuditLogStore
from soclens.agent.learning import SOCLearningManager
from soclens.agent.orchestrator import InvestigationResult, SocAgentOrchestrator
from soclens.agent.policy import AIPolicyConfig, AIPolicyStore
from soclens.agent.tools import ReadOnlyToolRegistry, build_default_readonly_registry
from soclens.connectors.osint import OSINTClient
from soclens.connectors.recorded_future import RecordedFutureClient
from soclens.connectors.sentinelone import SentinelOneClient
from soclens.connectors.sentinelone.site_mapper import S1SiteResolver
from soclens.connectors.splunk import SplunkClient
from soclens.connectors.splunk_es import (
    SPLUNK_ES_APP,
    SplunkESClient,
)
from soclens.core_config.config import (
    get_database_config,
    get_local_llm_config,
    get_splunk_config,
)
from soclens.events import (
    MAX_ALERT_CACHE_DAYS,
    AlertCacheStore,
    BackgroundTriageQueue,
    EventAIStore,
    UniqueEvent,
)
from soclens.llm_runtime import LocalLLMClient
from soclens.mock_lab import MockAPIManager
from soclens.platform.api_access import (
    ApiAccessRegistry,
)
from soclens.platform.logging_bridge import AppLogHandler, AppLogStore, LogEntry
from soclens.storage_repos import DatabaseConfig, StorageManager, _sanitize_db_error
from soclens.web.runtime.helpers import (
    _bounded_wire_preview,
    _describe_db_target,
    _detach_runtime_log_handler,
    _get_session_override_obj,
    _poll_live_sync_step,
    _rehydrate_startup_settings,
    _release_runtime_resources,
    _resolve_or_create_instance_id,
    resolve_queue_timeframe,
)
from soclens.web.runtime.lifecycle_mixin import RuntimeLifecycleMixin
from soclens.web.security import (
    WebAuthManager,
    redact_web_payload,
)
from soclens.web.sse import SSEEventBus

logger = logging.getLogger("soclens.web")


class WebRuntimeState(RuntimeLifecycleMixin):
    """Thread-safe runtime container mirroring ``SocLensApp`` backend stores for ASGI."""

    def __init__(
        self,
        *,
        workspace_dir: Path | str | None = None,
        admin_enabled: bool = False,
        headless_backend: bool | None = None,
        bootstrap_token: str | None = None,
        dry_run: bool = False,
        session_state: Any = None,
    ) -> None:
        self.workspace_dir = (
            Path(workspace_dir).expanduser().resolve()
            if workspace_dir is not None
            else Path.cwd().resolve()
        )
        self.admin_enabled = bool(admin_enabled)
        if headless_backend is None:
            env_hl = str(os.environ.get("SOCLENS_HEADLESS_BACKEND") or "").strip().lower()
            self.headless_backend = env_hl in ("1", "true", "yes", "on")
        else:
            self.headless_backend = bool(headless_backend)
        self.onboarding_completed = False
        self.dry_run = bool(dry_run)
        self.session_state = session_state
        self.auth_manager = WebAuthManager(bootstrap_token=bootstrap_token)
        self._instance_id = _resolve_or_create_instance_id(self.workspace_dir)
        _rehydrate_startup_settings(self.workspace_dir)
        self._live_sync_lock = threading.Lock()
        self._live_sync_stop_event = threading.Event()
        self._live_sync_thread: threading.Thread | None = None
        self._live_sync_threads: list[threading.Thread] = []
        rt_init_ref = weakref.ref(self)

        def _on_sse_subscribe() -> None:
            rt = rt_init_ref()
            if rt is not None:
                rt.ensure_live_sync_started()

        def _on_sse_empty() -> None:
            rt = rt_init_ref()
            if rt is not None:
                rt.stop_live_sync_if_idle(join_timeout=0.15)

        self.sse_bus = SSEEventBus(on_subscribe=_on_sse_subscribe, on_empty=_on_sse_empty)
        self.shutdown_event = threading.Event()
        self._resources_released = threading.Event()
        self.server_ref: Any = None
        self._lock = threading.RLock()
        self._verify_ssl_override: bool | str | None = None
        self._cleaned_up = False
        self._wire_lock = threading.Lock()
        self.http_wire_buffer: deque[dict[str, Any]] = deque(maxlen=500)
        self._ai_models_cache_lock = threading.Lock()
        self._ai_models_cache: dict[str, dict[str, Any]] = {}
        self._preload_lock = threading.Lock()
        self._preload_inflight: set[str] = set()
        self._preload_status: dict[str, str] = {}
        self._preload_errors: dict[str, dict[str, Any]] = {}
        self._preload_threads: dict[str, threading.Thread] = {}
        self._preload_done_events: dict[str, threading.Event] = {}
        self._live_refresh_lock = threading.Lock()
        self._live_refresh_gen: int = 0
        self._live_refresh_state: dict[str, Any] = {
            "active": False,
            "job_id": 0,
            "timeframe": "last_24h",
            "stage": "idle",
            "stage_label": "",
            "total_sources": 0,
            "completed_sources": 0,
            "recent_ready_sources": 0,
            "sources": {},
        }
        self._fast_poll_inflight: set[str] = set()
        self._fast_poll_threads: dict[str, threading.Thread] = {}
        self._fast_poll_backoff: dict[str, tuple[int, float]] = {}
        self._refresh_backoff: dict[str, tuple[int, float]] = {}
        self._notes_hydrate_lock = threading.Lock()
        self._notes_hydrate_inflight: dict[str, threading.Event] = {}
        self._notes_hydrate_last_at: dict[str, float] = {}
        self._notes_sync_backoff_until: dict[str, float] = {}
        self._pb_updated_range_unsupported: set[str] = set()
        self._uncached_live_lock = threading.Lock()
        self._uncached_live_results: dict[tuple[str, str], tuple[float, list[dict[str, Any]], dict[str, Any]]] = {}
        self._es_closing_schema_lock = threading.Lock()
        self._es_closing_schema_cache: dict[str, tuple[float, dict[str, Any]]] = {}
        self._user_cred_lock = threading.RLock()
        self._active_user_analyst_id: str = ""
        self._active_user_creds: dict[tuple[str, str], dict[str, Any]] = {}
        self._user_pam_creds: dict[tuple[str, str], dict[str, Any]] = {}
        self._user_creds_by_analyst: dict[str, dict[tuple[str, str], dict[str, Any]]] = {}
        self._user_pam_creds_by_analyst: dict[str, dict[tuple[str, str], dict[str, Any]]] = {}
        self._user_pam_last_error: str = ""
        self._platform_alias_lock = threading.Lock()
        self._learned_platform_aliases: dict[str, str] = {}
        self._recent_note_claims_lock = threading.Lock()
        self._recent_note_claims: dict[str, float] = {}
        self._db_controlled_override_keys: set[str] = set()
        self._brand_watch_lock = threading.Lock()
        self._brand_watch_stop_event = threading.Event()
        self._brand_watch_thread: threading.Thread | None = None
        self._brand_watch_status: dict[str, Any] = {
            "running": False,
            "list_id": "",
            "runs": 0,
            "last_run": None,
            "last_error": None,
        }
        self._env_scan_lock = threading.Lock()
        self._env_scan_inflight = False
        self._env_scan_last_ts = 0.0
        self._copilot_conv_lock = threading.Lock()
        self._copilot_conversations: dict[str, dict[str, str | None]] = {}
        self._active_ai_runs_lock = threading.Lock()
        self._active_ai_runs: dict[str, dict[str, Any]] = {}
        self._async_http_pool: Any = None

        self.rf_client: RecordedFutureClient | None = _get_session_override_obj(
            session_state, "rf_client"
        )
        self.s1_client: SentinelOneClient | None = _get_session_override_obj(
            session_state, "s1_client"
        )
        self.splunk_client: SplunkClient | None = _get_session_override_obj(
            session_state, "splunk_client"
        )
        self.splunk_es_client: SplunkESClient | None = _get_session_override_obj(
            session_state, "splunk_es_client"
        )
        self.osint_client: OSINTClient | None = _get_session_override_obj(
            session_state, "osint_client"
        )
        self.llm_client: LocalLLMClient | None = _get_session_override_obj(
            session_state, "llm_client"
        )
        self._injected_clients: set[str] = {
            slot
            for slot in (
                "rf_client",
                "s1_client",
                "splunk_client",
                "splunk_es_client",
                "osint_client",
                "llm_client",
            )
            if getattr(self, slot) is not None
        }

        init_t0 = time.perf_counter()
        runtime_ref = weakref.ref(self)

        def _on_log_entry_cb(entry: LogEntry) -> None:
            rt = runtime_ref()
            if rt is not None:
                rt._on_log_entry(entry)

        injected_logs = _get_session_override_obj(session_state, "log_store")
        self.log_store = injected_logs if isinstance(injected_logs, AppLogStore) else AppLogStore()
        clear_file_sink = False
        if getattr(self.log_store, "_file_sink_path", None) is None:
            try:
                self.log_store.set_file_sink(self.workspace_dir / "logs" / "soclens_debug.log")
                clear_file_sink = True
            except Exception:
                clear_file_sink = False
        self._clear_file_sink_on_cleanup = clear_file_sink
        self.log_store.set_on_entry(_on_log_entry_cb)
        self._log_handler = AppLogHandler(self.log_store, weak_store=True)
        self._attached_logger = logging.getLogger("soclens")
        self._saved_logger_level: int | None = None
        prev_level = self._attached_logger.level
        if prev_level == logging.NOTSET or prev_level > logging.DEBUG:
            self._saved_logger_level = prev_level
            self._attached_logger.setLevel(logging.DEBUG)
        self._attached_logger.addHandler(self._log_handler)

        try:
            ai_cache_root = self.workspace_dir / ".soclens_cache"
            injected_mock_mgr = _get_session_override_obj(session_state, "mock_api_manager")
            self.mock_api_manager: MockAPIManager = (
                injected_mock_mgr
                if isinstance(injected_mock_mgr, MockAPIManager)
                else MockAPIManager(self.workspace_dir)
            )
            self.storage_error: str | None = None
            injected_storage = _get_session_override_obj(session_state, "storage")
            if isinstance(injected_storage, StorageManager):
                self.storage = injected_storage
                logger.info(
                    "Using injected %s storage backend (profile=%s).",
                    _describe_db_target(self.storage.config),
                    self.storage.config.profile_name,
                )
            else:
                db_cfg: DatabaseConfig | None = None
                try:
                    db_cfg = get_database_config(workspace_dir=self.workspace_dir)
                    logger.info(
                        "Connecting to %s database (profile=%s)...",
                        _describe_db_target(db_cfg),
                        db_cfg.profile_name,
                    )
                    self.storage = StorageManager(db_cfg)
                except Exception as exc:
                    self.storage_error = str(redact_web_payload(_sanitize_db_error(exc)))
                    logger.warning("Database config warning: %s", self.storage_error)
                    self.storage = StorageManager(
                        DatabaseConfig(sqlite_path=ai_cache_root / "soclens.db")
                    )
                else:
                    db_existed_before = (
                        db_cfg.effective_dialect() == "sqlite"
                        and db_cfg.sqlite_path is not None
                        and str(db_cfg.sqlite_path) != ":memory:"
                        and Path(db_cfg.sqlite_path).is_file()
                    )
                    try:
                        self.storage.ensure_schema()
                        if db_cfg.effective_dialect() == "sqlite" and not db_existed_before:
                            logger.info(
                                "Initialized empty %s database schema.",
                                _describe_db_target(db_cfg),
                            )
                        else:
                            logger.info(
                                "Database schema verified (%s).",
                                _describe_db_target(db_cfg),
                            )
                        migrated_any = False
                        legacy_root = self._profile_cache_dir(db_cfg.profile_name)
                        if legacy_root.is_dir():
                            mig_counts = self.storage.migrate_legacy_files(legacy_root)
                            migrated_any = any(v > 0 for v in mig_counts.values())
                            if migrated_any:
                                summary = ", ".join(
                                    f"{k}={v}" for k, v in mig_counts.items() if v > 0
                                )
                                logger.info("Migrated legacy cache records into DB: %s.", summary)
                        if db_existed_before or migrated_any or db_cfg.effective_dialect() != "sqlite":
                            prune_counts = self.storage.prune_expired(
                                retention_days=db_cfg.retention_days,
                                alert_max_days=MAX_ALERT_CACHE_DAYS,
                            )
                            total_pruned = sum(
                                int(v) for v in prune_counts.values() if isinstance(v, int)
                            )
                            if total_pruned > 0:
                                logger.info(
                                    "Pruned %d expired DB record(s) (retention=%dd, alert_max=%dd).",
                                    total_pruned,
                                    db_cfg.retention_days,
                                    MAX_ALERT_CACHE_DAYS,
                                )
                    except Exception as exc:
                        self.storage_error = str(
                            redact_web_payload(_sanitize_db_error(exc, db_cfg))
                        )
                        logger.warning("Storage initialization warning: %s", self.storage_error)

            active_storage: StorageManager | None = (
                None if self.storage_error is not None else self.storage
            )

            prof_cache_root = (
                self.mock_api_manager.mock_dir
                if self.is_mock_db_isolated()
                else self._profile_cache_dir(
                    getattr(getattr(active_storage, "config", None), "profile_name", "default")
                )
            )
            injected_alert_cache = _get_session_override_obj(session_state, "alert_cache")
            if isinstance(injected_alert_cache, AlertCacheStore):
                self.alert_cache = injected_alert_cache
            else:
                cache_dir = (
                    (self.mock_api_manager.mock_dir / "alert_cache")
                    if self.is_mock_db_isolated()
                    else (prof_cache_root / "alerts")
                )
                cache_stor = None if self._is_real_db_blocked_for_ai() else active_storage
                self.alert_cache = AlertCacheStore(
                    cache_dir=cache_dir,
                    load_on_init=False,
                    storage=cache_stor,
                )
                try:
                    disk_sources = self.alert_cache.load_from_disk_sources()
                    if disk_sources:
                        logger.info(
                            "Loaded %d alert source(s) from local disk cache: %s.",
                            len(disk_sources),
                            ", ".join(disk_sources),
                        )
                    else:
                        logger.info("Local alert disk cache is empty.")
                except Exception:
                    pass

            self.api_access = ApiAccessRegistry(state_path=ai_cache_root / "api_access.json")
            self._seed_api_access_from_error_log()
            self.ai_policy_store = AIPolicyStore(
                path=prof_cache_root / "ai_policy.json",
                storage=active_storage,
            )
            self.ai_audit_store = AuditLogStore(
                path=prof_cache_root / "ai_audit.jsonl",
                storage=active_storage,
            )
            self.event_ai_store = EventAIStore(
                path=prof_cache_root / "event_ai_panels.json",
                storage=active_storage,
            )

            def _get_s1_clients_for_resolver() -> list[tuple[str, str, SentinelOneClient]]:
                rt = runtime_ref()
                return rt.get_s1_clients() if rt is not None else []

            def _get_es_clients_for_resolver() -> list[tuple[str, str, SplunkESClient]]:
                rt = runtime_ref()
                return rt.get_splunk_es_clients() if rt is not None else []

            def _is_resolver_isolated() -> bool:
                rt = runtime_ref()
                return bool(rt is not None and rt._is_real_db_blocked_for_ai())

            self.s1_site_resolver = S1SiteResolver(
                storage=active_storage,
                alert_cache=self.alert_cache,
                s1_clients_fn=_get_s1_clients_for_resolver,
                es_clients_fn=_get_es_clients_for_resolver,
                isolation_check_fn=_is_resolver_isolated,
            )

            self._ai_kill_event = threading.Event()
            try:
                initial_policy = self.ai_policy_store.load()
            except Exception as exc:
                self.storage_error = self.storage_error or str(
                    redact_web_payload(_sanitize_db_error(exc, self.storage.config))
                )
                self.ai_policy_store.rebind_storage(None)
                try:
                    initial_policy = self.ai_policy_store.load()
                except Exception:
                    initial_policy = AIPolicyConfig()
            if initial_policy.ai_kill_switch_active:
                if initial_policy.kill_switch_persist_across_restarts:
                    self._ai_kill_event.set()
                else:
                    try:
                        self.ai_policy_store.update(ai_kill_switch_active=False)
                    except Exception:
                        pass

            rehydrated_cnt = self.rehydrate_controlled_settings_from_db()
            logger.info(
                "Loaded AI policy (learning=%s, kill_switch=%s) and %d admin-controlled DB setting(s).",
                initial_policy.learning_mode,
                "active" if self._ai_kill_event.is_set() else "off",
                rehydrated_cnt,
            )
            if (
                injected_mock_mgr is None
                and self.mock_api_manager.auto_start
                and self.is_mock_isolation_active()
            ):
                try:
                    self.mock_api_manager.start_if_configured(storage=active_storage)
                except Exception as exc:
                    logger.warning("Failed to auto-start mock API endpoints: %s", exc)

            def _get_storage() -> StorageManager | None:
                rt = runtime_ref()
                return rt.storage if rt is not None else None

            def _get_learning_manager() -> SOCLearningManager | None:
                rt = runtime_ref()
                return rt.learning_manager if rt is not None else None

            def _get_rf_client() -> RecordedFutureClient | None:
                rt = runtime_ref()
                return rt.get_rf_client() if rt is not None else None

            def _get_s1_client() -> SentinelOneClient | None:
                rt = runtime_ref()
                return rt.get_s1_client() if rt is not None else None

            def _get_splunk_client() -> SplunkClient | None:
                rt = runtime_ref()
                if rt is None:
                    return None
                cli = rt.get_splunk_client()
                if cli is not None and rt.is_mock_isolation_active() and rt.splunk_client is None:
                    if not rt._is_loopback_url(
                        getattr(cli.config, "host", None) or get_splunk_config(required=False).host
                    ):
                        return None
                return cli

            def _get_splunk_es_client() -> SplunkESClient | None:
                rt = runtime_ref()
                if rt is None:
                    return None
                cli = rt.get_splunk_es_client()
                if cli is not None and rt.is_mock_isolation_active() and rt.splunk_es_client is None:
                    es_host = (
                        getattr(cli, "host", None)
                        or getattr(getattr(cli, "config", None), "host", None)
                        or getattr(getattr(getattr(cli, "client", None), "config", None), "host", None)
                        or get_splunk_config(app=SPLUNK_ES_APP, required=False).host
                    )
                    if not rt._is_loopback_url(es_host):
                        return None
                return cli

            def _get_osint_client() -> OSINTClient | None:
                rt = runtime_ref()
                return rt.get_osint_client() if rt is not None else None

            def _get_llm_client() -> LocalLLMClient:
                rt = runtime_ref()
                if rt is not None:
                    return rt.get_llm_client()
                return LocalLLMClient(get_local_llm_config())

            def _on_bg_triage_complete(
                event: UniqueEvent,
                result: InvestigationResult,
            ) -> None:
                rt = runtime_ref()
                if rt is not None:
                    rt._on_background_triage_complete(event, result)

            injected_lm = _get_session_override_obj(session_state, "learning_manager")
            if isinstance(injected_lm, SOCLearningManager):
                self.learning_manager = injected_lm
            else:
                self.learning_manager = SOCLearningManager(
                    storage=_get_storage,
                    workspace_dir=self.workspace_dir,
                    policy_store=self.ai_policy_store,
                    audit_store=self.ai_audit_store,
                )
            if self.storage_error is None:
                try:
                    base_entries = self.learning_manager.load_base_knowledge(self.workspace_dir)
                    if base_entries:
                        logger.info("Loaded %d base knowledge entry(ies).", len(base_entries))
                except Exception:
                    pass

            def _is_ai_mock_isolated() -> bool:
                rt = runtime_ref()
                return bool(rt is not None and rt._is_real_db_blocked_for_ai())

            def _mock_local_alerts(
                query: str, *, source: str | None = None, limit: int = 25
            ) -> list[dict[str, Any]]:
                rt = runtime_ref()
                if rt is None:
                    return []
                return rt.mock_api_manager.lookup_isolated_local_alerts(
                    query, source=source, limit=limit
                )

            def _mock_local_iocs(indicator: str, *, limit: int = 50) -> list[dict[str, Any]]:
                rt = runtime_ref()
                if rt is None:
                    return []
                return rt.mock_api_manager.lookup_isolated_local_iocs(indicator, limit=limit)

            self.ai_tool_registry: ReadOnlyToolRegistry = build_default_readonly_registry(
                rf_client=_get_rf_client,
                s1_client=_get_s1_client,
                splunk_client=_get_splunk_client,
                splunk_es_client=_get_splunk_es_client,
                osint_client=_get_osint_client,
                storage=_get_storage,
                learning_manager=_get_learning_manager,
                is_mock_isolated=_is_ai_mock_isolated,
                mock_local_alerts_fn=_mock_local_alerts,
                mock_local_iocs_fn=_mock_local_iocs,
            )

            from soclens.agent.personas import PersonaManager

            self.persona_manager = PersonaManager(storage=_get_storage)

            def _get_persona_manager() -> PersonaManager | None:
                rt = runtime_ref()
                return rt.persona_manager if rt is not None else None

            injected_orch = _get_session_override_obj(session_state, "ai_orchestrator")
            if isinstance(injected_orch, SocAgentOrchestrator):
                self.ai_orchestrator = injected_orch
            else:
                llm_factory = _get_session_override_obj(session_state, "llm_client_factory")
                self.ai_orchestrator = SocAgentOrchestrator(
                    registry=self.ai_tool_registry,
                    policy_store=self.ai_policy_store,
                    audit_store=self.ai_audit_store,
                    llm_client_factory=llm_factory if callable(llm_factory) else _get_llm_client,
                    storage=_get_storage,
                    learning_manager=_get_learning_manager,
                    persona_manager=_get_persona_manager,
                    local_db_isolated=_is_ai_mock_isolated,
                )

            self.background_triage_queue = BackgroundTriageQueue(
                orchestrator=self.ai_orchestrator,
                policy_store=self.ai_policy_store,
                event_store=self.event_ai_store,
                on_complete=_on_bg_triage_complete,
            )

            self._finalizer = weakref.finalize(
                self,
                _release_runtime_resources,
                self.shutdown_event,
                self._brand_watch_stop_event,
                self.sse_bus,
                self.log_store,
                self._attached_logger,
                self._log_handler,
                self.background_triage_queue,
                self.auth_manager,
                self.storage,
                saved_logger_level=self._saved_logger_level,
                clear_file_sink=self._clear_file_sink_on_cleanup,
                preload_lock=self._preload_lock,
                preload_threads=self._preload_threads,
                fast_poll_threads=self._fast_poll_threads,
                live_sync_lock=self._live_sync_lock,
                live_sync_threads=self._live_sync_threads,
                live_sync_stop_event=self._live_sync_stop_event,
                mock_api_manager=self.mock_api_manager,
                audit_store=self.ai_audit_store,
                resources_released_event=self._resources_released,
            )
            logger.info(
                "SOCLens runtime initialized in %.2fs (storage=%s).",
                time.perf_counter() - init_t0,
                "ok" if self.storage_error is None else "degraded",
            )
        except BaseException:
            _detach_runtime_log_handler(
                self.log_store,
                self._attached_logger,
                self._log_handler,
                saved_logger_level=self._saved_logger_level,
                clear_file_sink=self._clear_file_sink_on_cleanup,
            )
            raise



__all__ = [
    "RecordedFutureClient",
    "SentinelOneClient",
    "SplunkESClient",
    "WebRuntimeState",
    "_bounded_wire_preview",
    "_poll_live_sync_step",
    "resolve_queue_timeframe",
]
