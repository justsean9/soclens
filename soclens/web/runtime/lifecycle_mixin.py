"""WebRuntimeState subsystem mixin: RuntimeLifecycleMixin."""

from __future__ import annotations

import contextlib
import hashlib
import json
import logging
import math
import os
import re
import threading
import time
import weakref
from collections.abc import Mapping
from pathlib import Path
from typing import TYPE_CHECKING, Any

from soclens import __version__
from soclens.agent.orchestrator import InvestigationResult
from soclens.core_config.config import (
    get_database_config,
)
from soclens.core_config.settings import (
    clear_session_overrides,
    clear_unlocked_keys,
    is_settings_locked,
)
from soclens.events import UniqueEvent
from soclens.llm_runtime import LocalLLMClient
from soclens.platform.logging_bridge import LogEntry
from soclens.storage_repos import StorageManager, _sanitize_db_error
from soclens.web.runtime.helpers import (
    _UI_THEME_ID_RE,
    _poll_live_sync_step,
    _release_runtime_resources,
    _sync_watch_iteration_sleep,
)
from soclens.web.runtime.preloader_mixin import RuntimePreloaderMixin
from soclens.web.security import (
    parse_strict_bool,
    redact_web_payload,
)

if TYPE_CHECKING:
    pass

logger = logging.getLogger("soclens.web")

def _state_mod() -> Any:
    import soclens.web.state as _st

    return _st

class RuntimeLifecycleMixin(RuntimePreloaderMixin):
    def is_ai_killed(self) -> bool:
        """Return True when the AI kill switch is engaged."""
        if self._ai_kill_event.is_set():
            return True
        try:
            return bool(self.ai_policy_store.load().ai_kill_switch_active)
        except Exception:
            return False

    def set_ai_kill_switch(self, active: bool) -> dict[str, Any]:
        """Engage or resume the AI kill switch and publish SSE policy update."""
        active_bool = bool(active)
        if active_bool:
            self._ai_kill_event.set()
            halted_runs = self.ai_orchestrator.halt_all_active_runs()
            drained = self.background_triage_queue.halt_and_drain()
            env_scan_aborted = bool(self._env_scan_inflight)
        else:
            self._ai_kill_event.clear()
            halted_runs = 0
            drained = 0
            env_scan_aborted = False
        updated = self.ai_policy_store.update(ai_kill_switch_active=active_bool)
        self.sse_bus.publish(
            "ai_policy_updated",
            {"ai_kill_switch_active": updated.ai_kill_switch_active, "learning_mode": updated.learning_mode},
        )
        if env_scan_aborted:
            self.sse_bus.publish(
                "env_discovery_updated",
                {"status": "cancelled", "cancelled": True},
            )
        self.sse_bus.publish("status", self.get_status_payload())
        return {
            "ai_kill_switch_active": updated.ai_kill_switch_active,
            "halted_runs": halted_runs,
            "drained_queue": drained,
            "env_scan_aborted": env_scan_aborted,
        }

    def _profile_cache_dir(self, profile_name: str | None = None) -> Path:
        """Return isolated local cache directory for ``profile_name`` (compatible with ``default``)."""
        raw = (
            profile_name
            if profile_name is not None
            else getattr(getattr(getattr(self, "storage", None), "config", None), "profile_name", "default")
        )
        clean = str(raw or "").strip()[:128] or "default"
        base = self.workspace_dir / ".soclens_cache"
        if clean == "default":
            return base
        safe = re.sub(r"[^a-zA-Z0-9._-]+", "_", clean).strip("._-") or "profile"
        digest = hashlib.sha256(clean.encode("utf-8")).hexdigest()[:8]
        return base / "profiles" / f"{safe}-{digest}"

    def rebind_storage_from_settings(self) -> StorageManager:
        """Reload ``DatabaseConfig`` from active settings and rebind stores."""
        with self._lock:
            prev_cfg = getattr(self.storage, "config", None)
            prev_profile = str(getattr(prev_cfg, "profile_name", "default") or "default").strip() or "default"
            prev_dsn = str(getattr(prev_cfg, "dsn", "") or "")
            db_cfg = get_database_config(workspace_dir=self.workspace_dir)
            next_profile = str(getattr(db_cfg, "profile_name", "default") or "default").strip() or "default"
            profile_changed = prev_profile != next_profile
            dsn_changed = prev_dsn != str(getattr(db_cfg, "dsn", "") or "")
            self.storage.rebind_config(db_cfg)
            try:
                self.storage.ensure_schema()
                self.storage.prune_expired(retention_days=db_cfg.retention_days)
                self.storage_error = None
            except Exception as exc:
                self.storage_error = str(
                    redact_web_payload(_sanitize_db_error(exc, db_cfg))
                )
                self.alert_cache.rebind_storage(None)
                self.ai_policy_store.rebind_storage(None)
                self.ai_audit_store.rebind_storage(None)
                self.event_ai_store.rebind_storage(None)
                self.s1_site_resolver.rebind(storage=None)
                self.sse_bus.publish("status", self.get_status_payload())
                raise
            prof_cache_root = (
                self.mock_api_manager.mock_dir
                if self.is_mock_db_isolated()
                else self._profile_cache_dir(next_profile)
            )
            cache_dir = (
                (self.mock_api_manager.mock_dir / "alert_cache")
                if self.is_mock_db_isolated()
                else (prof_cache_root / "alerts")
            )
            self.ai_policy_store.rebind_path(prof_cache_root / "ai_policy.json")
            self.ai_audit_store.rebind_path(prof_cache_root / "ai_audit.jsonl")
            self.event_ai_store.rebind_path(prof_cache_root / "event_ai_panels.json")
            self.alert_cache.rebind_cache_dir(cache_dir)
            self.alert_cache.rebind_storage(
                None if self._is_real_db_blocked_for_ai() else self.storage
            )
            self.ai_policy_store.rebind_storage(self.storage)
            self.ai_audit_store.rebind_storage(self.storage)
            self.event_ai_store.rebind_storage(self.storage)
            self.s1_site_resolver.rebind(storage=self.storage, alert_cache=self.alert_cache)
            self.s1_site_resolver.invalidate_live_caches()
            if profile_changed or dsn_changed:
                self._es_closing_schema_cache.clear()
                self.clear_ai_models_cache()
                if profile_changed:
                    self._active_user_creds.clear()
                    self._user_creds_by_analyst.clear()
                    self._user_pam_creds.clear()
            try:
                self.learning_manager.load_base_knowledge(self.workspace_dir)
            except Exception:
                pass
            self.rehydrate_controlled_settings_from_db()
            self.sse_bus.publish("status", self.get_status_payload())
            return self.storage

    def rehydrate_controlled_settings_from_db(self) -> int:
        """Hydrate DB-stored admin_controlled_settings into runtime session overrides.

        Preserves any secret-managed settings currently hydrated from a secret
        manager (``is_vault_hydrated_setting``) so DB sync/rebind operations never
        clobber in-memory PAM/Vault credentials with stale DB copies.
        """
        if self.storage_error is not None:
            return 0
        try:
            from soclens.core_config.settings import (
                clear_session_overrides,
                is_vault_hydrated_setting,
                set_session_overrides,
            )

            if self._db_controlled_override_keys:
                keys_to_clear = [
                    k
                    for k in sorted(self._db_controlled_override_keys)
                    if not is_vault_hydrated_setting(k)
                ]
                if keys_to_clear:
                    clear_session_overrides(keys_to_clear)
                self._db_controlled_override_keys.clear()
            db_map = self.storage.get_admin_controlled_setting_map(
                profile_name=self.storage.config.profile_name
            )
            filtered_db_map = {
                k: v
                for k, v in db_map.items()
                if not is_vault_hydrated_setting(k)
            }
            if filtered_db_map:
                set_session_overrides(filtered_db_map)
                self._db_controlled_override_keys = set(filtered_db_map.keys())
            if hasattr(self, "background_triage_queue"):
                try:
                    self.reload_clients()
                except Exception:
                    pass
            return len(filtered_db_map)
        except Exception as exc:
            logger.debug("Unable to rehydrate DB controlled settings: %s", exc)
            return 0

    def _on_log_entry(self, entry: LogEntry) -> None:
        if self.shutdown_event.is_set() or self.sse_bus.subscriber_count() == 0:
            return
        safe_payload = redact_web_payload(
            {
                "timestamp": entry.timestamp,
                "level": entry.level,
                "source": entry.source,
                "logger_name": entry.logger_name,
                "message": entry.message,
                "created_utc": entry.created_utc.isoformat() if entry.created_utc else None,
            }
        )
        self.sse_bus.publish(
            "log",
            dict(safe_payload) if isinstance(safe_payload, dict) else {"message": str(safe_payload)},
        )

    def _on_background_triage_complete(
        self,
        event: UniqueEvent,
        result: InvestigationResult,
    ) -> None:
        if self.shutdown_event.is_set():
            return
        safe_payload = redact_web_payload(
            {
                "event_key": event.event_key,
                "source_kind": event.source_kind,
                "title": event.title,
                "run_id": result.run_id,
                "status": result.status,
                "provider": result.provider,
                "model": result.model,
                "timestamp": result.timestamp,
            }
        )
        self.sse_bus.publish(
            "triage_update",
            dict(safe_payload) if isinstance(safe_payload, dict) else {},
        )

    def is_brand_watch_running(self) -> bool:
        """Return True if the continuous brand-watch daemon thread is alive."""
        with self._brand_watch_lock:
            thread = self._brand_watch_thread
            return thread is not None and thread.is_alive()

    def get_brand_watch_status(self) -> dict[str, Any]:
        """Return a safe copy of the continuous brand-watch worker status."""
        with self._brand_watch_lock:
            thread = self._brand_watch_thread
            running = thread is not None and thread.is_alive()
            status = dict(self._brand_watch_status)
            status["running"] = running
            raw_iv = status.get("interval_seconds")
            if raw_iv is not None:
                try:
                    if isinstance(raw_iv, bool):
                        raise ValueError("bool")
                    iv = float(raw_iv)
                    if not math.isfinite(iv) or iv <= 0:
                        raise ValueError("non-finite")
                    status["interval_seconds"] = iv
                except (TypeError, ValueError):
                    status["interval_seconds"] = 3600.0
            return status

    def start_brand_watch(
        self,
        list_id: str,
        *,
        domains: list[str] | None = None,
        source_list_id: str | None = None,
        interval_seconds: float = 3600.0,
        dry_run: bool | None = None,
        ignore_hashes_file: Path | None = None,
        extractor_config: Any | None = None,
    ) -> dict[str, Any]:
        """Start the background daemon thread for continuous brand logo monitoring."""
        clean_list_id = str(list_id or "").strip()
        if not clean_list_id:
            raise ValueError("list_id is required to start brand logo watch.")
        if isinstance(interval_seconds, bool):
            raise ValueError("interval_seconds must be a positive finite number.")
        try:
            interval_val = float(interval_seconds)
        except (TypeError, ValueError) as exc:
            raise ValueError("interval_seconds must be a positive finite number.") from exc
        if not math.isfinite(interval_val) or interval_val <= 0:
            raise ValueError("interval_seconds must be a positive finite number.")
        eff_interval = max(10.0, min(interval_val, 86400.0 * 30))

        rf = self.get_rf_client()
        if rf is None:
            raise ValueError("Recorded Future token is not configured.")

        with self._brand_watch_lock:
            if self._brand_watch_thread is not None and self._brand_watch_thread.is_alive():
                st = dict(self._brand_watch_status)
                st["running"] = True
                return {"ok": True, "already_running": True, "status": st}

            self._brand_watch_stop_event.clear()
            stop_ev = self._brand_watch_stop_event
            ws_dir = self.workspace_dir
            eff_dry = self.dry_run if dry_run is None else bool(dry_run)
            self._brand_watch_status = {
                "running": True,
                "list_id": clean_list_id,
                "runs": 0,
                "last_run": None,
                "last_error": None,
                "interval_seconds": eff_interval,
                "dry_run": eff_dry,
            }
            rt_ref = weakref.ref(self)

            def _on_run_complete(summary: dict[str, Any]) -> None:
                rt = rt_ref()
                if rt is None or rt.shutdown_event.is_set():
                    return
                safe_summary = redact_web_payload(summary)
                summary_dict = dict(safe_summary) if isinstance(safe_summary, dict) else {}
                with rt._brand_watch_lock:
                    rt._brand_watch_status["runs"] = int(summary_dict.get("run") or 0)
                    rt._brand_watch_status["last_run"] = summary_dict.get("timestamp")
                    rt._brand_watch_status["last_error"] = summary_dict.get("error")
                rt.sse_bus.publish(
                    "brand_sync_progress",
                    {"event": "run_complete", "list_id": clean_list_id, **summary_dict},
                )

            def _worker() -> None:
                from soclens.logos.brand_sync import run_continuous_brand_sync

                try:
                    run_continuous_brand_sync(
                        rf,
                        clean_list_id,
                        domains=domains,
                        source_list_id=source_list_id,
                        dry_run=eff_dry,
                        output_locations_file=ws_dir / "discovered_images.json",
                        ignore_hashes_file=ignore_hashes_file,
                        interval_seconds=eff_interval,
                        stop_event=stop_ev,
                        workspace_dir=ws_dir,
                        on_run_complete=_on_run_complete,
                        extractor_config=extractor_config,
                    )
                except Exception as exc:
                    rt = rt_ref()
                    if rt is not None:
                        with rt._brand_watch_lock:
                            rt._brand_watch_status["last_error"] = str(redact_web_payload(str(exc)))
                        rt.sse_bus.publish(
                            "brand_sync_progress",
                            {
                                "event": "error",
                                "list_id": clean_list_id,
                                "error": str(redact_web_payload(str(exc))),
                            },
                        )
                finally:
                    rt = rt_ref()
                    if rt is not None:
                        with rt._brand_watch_lock:
                            rt._brand_watch_status["running"] = False
                            rt._brand_watch_thread = None
                        if not rt.shutdown_event.is_set():
                            rt.sse_bus.publish(
                                "brand_sync_progress",
                                {"event": "stopped", "list_id": clean_list_id},
                            )
                            rt.sse_bus.publish("status", rt.get_status_payload())

            thread = threading.Thread(
                target=_worker,
                name="soclens-brand-watch",
                daemon=True,
            )
            self._brand_watch_thread = thread
            thread.start()

        self.sse_bus.publish(
            "brand_sync_progress",
            {"event": "started", "list_id": clean_list_id, "dry_run": eff_dry},
        )
        self.sse_bus.publish("status", self.get_status_payload())
        return {"ok": True, "started": True, "status": self.get_brand_watch_status()}

    def stop_brand_watch(self, *, timeout: float = 2.0) -> dict[str, Any]:
        """Signal the continuous brand-watch daemon thread to stop."""
        with self._brand_watch_lock:
            self._brand_watch_stop_event.set()
            thread = self._brand_watch_thread
        if thread is not None and thread.is_alive():
            thread.join(timeout=timeout)
        with self._brand_watch_lock:
            still_alive = self._brand_watch_thread is not None and self._brand_watch_thread.is_alive()
            self._brand_watch_status["running"] = still_alive
            if not still_alive:
                self._brand_watch_thread = None
        if not self.shutdown_event.is_set():
            self.sse_bus.publish("status", self.get_status_payload())
        return {"ok": True, "stopped": not still_alive, "status": self.get_brand_watch_status()}

    def set_dry_run(self, enabled: bool) -> bool:
        """Update runtime dry-run state and emit status SSE update."""
        with self._lock:
            self.dry_run = bool(enabled)
        self.sse_bus.publish("status", self.get_status_payload())
        return self.dry_run

    def reload_clients(self, *, reset_ssl_override: bool = False) -> dict[str, Any]:
        """Clear non-injected client references and cached schemas after settings/profile changes."""
        with self._lock:
            for slot in (
                "rf_client",
                "s1_client",
                "splunk_client",
                "splunk_es_client",
                "osint_client",
                "llm_client",
            ):
                if slot in self._injected_clients:
                    continue
                existing = getattr(self, slot, None)
                if existing is not None:
                    close_fn = getattr(existing, "close", None)
                    if callable(close_fn):
                        try:
                            close_fn()
                        except Exception:
                            pass
                setattr(self, slot, None)
            if reset_ssl_override:
                self._verify_ssl_override = None
        with self._es_closing_schema_lock:
            self._es_closing_schema_cache.clear()
        self.clear_ai_models_cache()
        self.invalidate_cached_clients()
        self.s1_site_resolver.invalidate_live_caches()
        if not self.shutdown_event.is_set():
            self.sse_bus.publish("status", self.get_status_payload())
        return {"ok": True, "reloaded": True}

    def run_environment_discovery_scan(
        self,
        *,
        earliest: str = "-7d",
        max_indexes: int = 25,
        sample_fields: bool = True,
        actor: str = "env_auto_discovery",
        include_splunk: bool = True,
        include_s1: bool = True,
        include_tickets: bool = True,
    ) -> dict[str, Any]:
        """Run a full read-only Splunk/ES/S1/ticket scan mapping indexes, apps, tenants & FP baselines."""
        if self.is_ai_killed():
            return {"ok": False, "error": "Blocked: AI Kill Switch is engaged."}
        with self._env_scan_lock:
            if self._env_scan_inflight:
                return {"ok": True, "already_running": True, "report": self.learning_manager.get_environment_scan_report()}
            self._env_scan_inflight = True
        try:
            sp_clients = self.get_splunk_clients(scope="global") if include_splunk else []
            es_clients = self.get_splunk_es_clients(scope="global") if include_splunk else []
            s1_clients = self.get_s1_clients(scope="global") if include_s1 else []
            pol = self.ai_policy_store.load()
            tenant_fields = list(getattr(pol, "env_tenant_fields", ()) or ())

            def _optional_llm_factory() -> LocalLLMClient | None:
                if self.is_ai_killed() or self.shutdown_event.is_set():
                    return None
                try:
                    return self.get_llm_client()
                except Exception:
                    return None

            report = self.learning_manager.run_environment_scan(
                splunk_clients=sp_clients,
                splunk_es_clients=es_clients,
                s1_clients=s1_clients,
                llm_client_factory=_optional_llm_factory,
                earliest=earliest,
                max_indexes=max_indexes,
                sample_fields=sample_fields,
                actor=actor,
                tenant_fields=tenant_fields,
                storage=None if self.storage_error else self.storage,
                include_splunk=include_splunk,
                include_s1=include_s1,
                include_tickets=include_tickets,
                cancel_check=lambda: self.is_ai_killed() or self.shutdown_event.is_set(),
            )
            self._env_scan_last_ts = time.time()
            if not self.shutdown_event.is_set():
                self.sse_bus.publish("env_discovery_updated", redact_web_payload(report))
                self.sse_bus.publish("status", self.get_status_payload())
            if report.get("cancelled"):
                return {
                    "ok": False,
                    "cancelled": True,
                    "error": "Aborted: AI Kill Switch engaged.",
                    "report": report,
                }
            return {"ok": True, "report": report}
        finally:
            with self._env_scan_lock:
                self._env_scan_inflight = False

    def trigger_background_env_discovery(
        self,
        *,
        force: bool = False,
        cooldown_seconds: float = 21600.0,
        actor: str = "auto_triage_env_scan",
        include_splunk: bool | None = None,
        include_s1: bool | None = None,
    ) -> bool:
        """Launch a non-blocking single-flight environment scan when enabled and non-killed."""
        if self.shutdown_event.is_set() or self._cleaned_up or self.is_ai_killed():
            return False
        if not force and (time.time() - self._env_scan_last_ts) < cooldown_seconds:
            return False
        pol = self.ai_policy_store.load()
        auto_env = bool(getattr(pol, "auto_env_discovery_enabled", False))
        eff_splunk = (
            bool(include_splunk)
            if include_splunk is not None
            else (bool(getattr(pol, "auto_splunk_learning_enabled", False)) or auto_env)
        )
        eff_s1 = (
            bool(include_s1)
            if include_s1 is not None
            else (bool(getattr(pol, "auto_s1_learning_enabled", False)) or auto_env)
        )
        if not eff_splunk and not eff_s1:
            return False
        has_splunk = bool(
            eff_splunk
            and (
                self.get_splunk_clients(scope="global")
                or self.get_splunk_es_clients(scope="global")
            )
        )
        has_s1 = bool(eff_s1 and self.get_s1_clients(scope="global"))
        if not has_splunk and not has_s1:
            return False
        with self._env_scan_lock:
            if self._env_scan_inflight:
                return False

        rt_ref = weakref.ref(self)

        def _worker() -> None:
            rt = rt_ref()
            if rt is None or rt.shutdown_event.is_set() or rt._cleaned_up:
                return
            try:
                rt.run_environment_discovery_scan(
                    actor=actor,
                    include_splunk=eff_splunk,
                    include_s1=eff_s1,
                )
            except Exception as exc:
                logger.warning("Background environment discovery scan failed: %s", exc)

        t = threading.Thread(target=_worker, name="soclens-env-discovery", daemon=True)
        t.start()
        return True

    def get_status_payload(
        self,
        *,
        request_analyst_id: str | None = None,
        user_unlocked_override: bool | None = None,
    ) -> dict[str, Any]:
        """Return non-sensitive runtime status metadata."""
        total_logs, warn_logs, err_logs = self.log_store.counts()
        try:
            pol = self.ai_policy_store.load()
            learning_mode = getattr(pol, "learning_mode", "manual")
            auto_env_discovery_enabled = bool(getattr(pol, "auto_env_discovery_enabled", False))
            auto_splunk_learning_enabled = bool(getattr(pol, "auto_splunk_learning_enabled", False))
            auto_s1_learning_enabled = bool(getattr(pol, "auto_s1_learning_enabled", False))
            env_tenant_fields = list(getattr(pol, "env_tenant_fields", ()) or ())
        except Exception:
            learning_mode = "manual"
            auto_env_discovery_enabled = False
            auto_splunk_learning_enabled = False
            auto_s1_learning_enabled = False
            env_tenant_fields = []
        from soclens.platform.identity import normalize_analyst_id
        from soclens.platform.timezone import describe_timezone_for_web
        from soclens.storage_repos import normalize_ui_branding

        tz_info = describe_timezone_for_web()
        id_info = self.get_analyst_identity()
        runtime_uid = self.get_active_user_analyst_id()
        runtime_unlocked = bool(runtime_uid)
        eff_req_uid = str(request_analyst_id or "").strip()
        if eff_req_uid and user_unlocked_override is True:
            eff_analyst_id = eff_req_uid
            eff_canonical_id = normalize_analyst_id(eff_req_uid)
            eff_source = "web_session"
        else:
            eff_analyst_id = str(id_info["analyst_id"])
            eff_canonical_id = str(id_info["canonical_id"])
            eff_source = str(id_info["source"])
        lookup_uid = eff_req_uid or runtime_uid or str(id_info.get("analyst_id") or "").strip()
        prof_name = str(getattr(self.storage.config, "profile_name", "default") or "default").strip() or "default"

        pending_knowledge_count = 0
        knowledge_overview: dict[str, Any] = {
            "total_entries": 0,
            "active_entries": 0,
            "pending_entries": 0,
            "tenant_mapped_entries": 0,
            "global_entries": 0,
            "unmapped_entries": 0,
            "mapped_pct": 100.0,
            "discovered_tenants_count": 0,
        }
        branding: dict[str, Any] = normalize_ui_branding(None)
        any_user_pw = False
        known_profiles: list[dict[str, Any]] = []
        user_cred_db_count = 0

        if self.storage_error is None:
            meta_fn = getattr(self.storage, "get_runtime_status_metadata", None)
            meta_snap: dict[str, Any] | None = None
            if callable(meta_fn):
                with contextlib.suppress(Exception):
                    meta_snap = meta_fn(lookup_uid, profile_name=prof_name)
            try:
                counts_fn = getattr(self.storage, "get_learnings_counts", None)
                if callable(counts_fn):
                    k_counts = counts_fn()
                    tot_k = int(k_counts.get("total") or 0)
                    pending_knowledge_count = int(k_counts.get("pending") or 0)
                    active_k = int(k_counts.get("active") or 0)
                    tm_k = int(k_counts.get("tenant") or 0)
                    gl_k = int(k_counts.get("global") or 0)
                    un_k = int(k_counts.get("unassigned") or 0)
                else:
                    all_k = self.learning_manager.list_entries(limit=1000)
                    pending_knowledge_count = sum(1 for e in all_k if e.status == "pending")
                    active_k = sum(1 for e in all_k if e.status == "active")
                    tm_k = sum(1 for e in all_k if e.tenant_scope == "tenant" and e.tenant_id)
                    gl_k = sum(1 for e in all_k if e.tenant_scope == "global")
                    un_k = max(0, len(all_k) - tm_k - gl_k)
                    tot_k = len(all_k)
                mapped_pct = round(((tm_k + gl_k) / tot_k) * 100.0, 1) if tot_k > 0 else 100.0
                if meta_snap is not None:
                    tenants_cnt = int(meta_snap.get("discovered_tenants_count") or 0)
                elif hasattr(self.storage, "list_discovered_tenants"):
                    tenants_cnt = len(self.storage.list_discovered_tenants(limit=500))
                else:
                    tenants_cnt = 0
                knowledge_overview = {
                    "total_entries": tot_k,
                    "active_entries": active_k,
                    "pending_entries": pending_knowledge_count,
                    "tenant_mapped_entries": tm_k,
                    "global_entries": gl_k,
                    "unmapped_entries": un_k,
                    "mapped_pct": mapped_pct,
                    "discovered_tenants_count": tenants_cnt,
                }
            except Exception:
                pending_knowledge_count = 0

            if meta_snap is not None:
                raw_branding = meta_snap.get("branding")
                if isinstance(raw_branding, dict):
                    branding = raw_branding
                any_user_pw = bool(meta_snap.get("any_user_password_configured"))
                known_profiles = list(meta_snap.get("known_user_profiles") or [])
                user_cred_db_count = int(meta_snap.get("user_cred_db_count") or 0)
            else:
                with contextlib.suppress(Exception):
                    branding = self.storage.get_ui_branding()
                with contextlib.suppress(Exception):
                    any_user_pw = self.storage.has_user_profile()
                    known_profiles = [
                        {
                            "analyst_id": str(p.get("analyst_id") or ""),
                            "display_name": str(p.get("display_name") or ""),
                            "password_configured": bool(p.get("password_configured")),
                        }
                        for p in self.storage.list_user_profiles()
                        if p.get("analyst_id")
                    ]
                    if lookup_uid:
                        user_cred_db_count = sum(
                            1
                            for c in self.storage.get_user_credentials(
                                lookup_uid,
                                profile_name=prof_name,
                                dek=None,
                            )
                            if c.get("cred_configured")
                        )
        personal_active = self.get_personal_credentials_summary()
        return {
            "ok": True,
            "admin_enabled": self.admin_enabled,
            "dry_run": self.dry_run,
            "version": __version__,
            "instance_id": self._instance_id,
            "workstation_id": self.storage.config.workstation_id,
            "profile_name": self.storage.config.profile_name,
            "branding": branding,
            "ui_prefs": self.get_local_ui_prefs(),
            "analyst_id": eff_analyst_id,
            "analyst_canonical_id": eff_canonical_id,
            "analyst_source": eff_source,
            "is_windows_ad": bool(id_info["is_windows_ad"]),
            "analyst_auto_id": id_info["auto_detected_id"],
            "analyst_auto_source": id_info["auto_source"],
            "analyst_needs_setup": bool(id_info["needs_manual_config"]),
            "runtime_user_unlocked": runtime_unlocked,
            "runtime_user_analyst_id": runtime_uid,
            "any_user_password_configured": any_user_pw,
            "known_user_profiles": known_profiles,
            "user_cred_db_count": user_cred_db_count,
            "personal_credentials_active": personal_active,
            "web_layout_profile": self.web_layout_profile,
            "dialect": self.storage.dialect,
            "storage_ok": self.storage_error is None,
            "storage_error": self.storage_error,
            "ai_kill_switch_active": self.is_ai_killed(),
            "learning_mode": learning_mode,
            "auto_env_discovery_enabled": auto_env_discovery_enabled,
            "auto_splunk_learning_enabled": auto_splunk_learning_enabled,
            "auto_s1_learning_enabled": auto_s1_learning_enabled,
            "env_tenant_fields": env_tenant_fields,
            "env_scan_running": bool(self._env_scan_inflight),
            "pending_knowledge_count": pending_knowledge_count,
            "knowledge_overview": knowledge_overview,
            "brand_watch_running": self.is_brand_watch_running(),
            "settings_locked": is_settings_locked(),
            "verify_ssl": self.get_effective_verify_ssl(),
            "headless_backend": self.headless_backend,
            "credential_execution_scope": "global_sync_personal_actions",
            "sync_credential_scope": "global",
            "action_credential_scope": "personal",
            "background_triage_pending": self.background_triage_queue.pending_count(),
            "mock_isolation_active": self.is_mock_isolation_active(),
            "mock_api": {
                "rf_running": self.mock_api_manager.rf_server.is_running,
                "s1_running": self.mock_api_manager.s1_server.is_running,
                "rf_base_url": self.mock_api_manager.rf_server.base_url if self.mock_api_manager.rf_server.is_running else "",
                "s1_console_url": self.mock_api_manager.s1_server.base_url if self.mock_api_manager.s1_server.is_running else "",
                "is_db_isolated": self.is_mock_db_isolated(),
            },
            **tz_info,
            "log_counts": {
                "total": total_logs,
                "warning": warn_logs,
                "error": err_logs,
            },
        }

    _CHAT_VISIBILITY_PREF_KEYS: tuple[str, ...] = (
        "chat_show_thinking",
        "chat_show_tools",
        "chat_show_matched_findings",
    )

    @staticmethod
    def _coerce_ui_pref_bool(raw: Any, *, field_name: str, default: bool) -> bool:
        if raw is None:
            return default
        try:
            return parse_strict_bool(raw, field_name=field_name, default=default)
        except ValueError:
            return default

    def get_local_ui_prefs(self) -> dict[str, Any]:
        """Load per-system local UI preferences (theme, nav layout, chat visibility) from workspace_dir."""
        prefs_file = self.workspace_dir / ".soclens_cache" / "ui_prefs.json"
        out: dict[str, Any] = {
            "analyst_theme": "default",
            "nav_layout": "horizontal",
            "nav_vertical_open": False,
            "chat_show_thinking": True,
            "chat_show_tools": True,
            "chat_show_matched_findings": True,
        }
        if not prefs_file.is_file():
            return out
        try:
            raw = json.loads(prefs_file.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return out
        if not isinstance(raw, dict):
            return out
        theme = str(raw.get("analyst_theme") or "default").strip().lower()
        if _UI_THEME_ID_RE.fullmatch(theme):
            out["analyst_theme"] = theme
        nav = str(raw.get("nav_layout") or "horizontal").strip().lower()
        out["nav_layout"] = "vertical" if nav == "vertical" else "horizontal"
        out["nav_vertical_open"] = self._coerce_ui_pref_bool(
            raw.get("nav_vertical_open"),
            field_name="nav_vertical_open",
            default=False,
        )
        for pref_key in self._CHAT_VISIBILITY_PREF_KEYS:
            if pref_key in raw:
                out[pref_key] = self._coerce_ui_pref_bool(
                    raw.get(pref_key),
                    field_name=pref_key,
                    default=True,
                )
        return out

    def save_local_ui_prefs(self, updates: Mapping[str, Any]) -> dict[str, Any]:
        """Persist per-system local UI preferences to workspace_dir/.soclens_cache/ui_prefs.json."""
        with self._lock:
            cur = self.get_local_ui_prefs()
            if "analyst_theme" in updates and updates.get("analyst_theme") is not None:
                theme = str(updates.get("analyst_theme") or "default").strip().lower()
                if _UI_THEME_ID_RE.fullmatch(theme):
                    cur["analyst_theme"] = theme
            if "nav_layout" in updates and updates.get("nav_layout") is not None:
                nav = str(updates.get("nav_layout") or "horizontal").strip().lower()
                cur["nav_layout"] = "vertical" if nav == "vertical" else "horizontal"
            if "nav_vertical_open" in updates and updates.get("nav_vertical_open") is not None:
                cur["nav_vertical_open"] = self._coerce_ui_pref_bool(
                    updates.get("nav_vertical_open"),
                    field_name="nav_vertical_open",
                    default=bool(cur.get("nav_vertical_open", False)),
                )
            for pref_key in self._CHAT_VISIBILITY_PREF_KEYS:
                if pref_key in updates and updates.get(pref_key) is not None:
                    cur[pref_key] = self._coerce_ui_pref_bool(
                        updates.get(pref_key),
                        field_name=pref_key,
                        default=bool(cur.get(pref_key, True)),
                    )

            cache_dir = self.workspace_dir / ".soclens_cache"
            prefs_file = cache_dir / "ui_prefs.json"
            try:
                cache_dir.mkdir(parents=True, exist_ok=True)
                prefs_file.write_text(json.dumps(cur, indent=2) + "\n", encoding="utf-8")
                with contextlib.suppress(OSError):
                    os.chmod(prefs_file, 0o600)
            except OSError:
                pass
            return cur

    def get_analyst_identity(self) -> dict[str, Any]:
        """Return resolved analyst identity metadata for this runtime instance."""
        from soclens.platform.identity import normalize_analyst_id, resolve_analyst_identity

        resolved = resolve_analyst_identity()
        source = str(resolved.get("source") or "")
        storage_cfg = getattr(getattr(self, "storage", None), "config", None)
        storage_analyst = str(getattr(storage_cfg, "analyst_id", "") or "").strip()
        auto_id = str(resolved.get("auto_detected_id") or "").strip()

        if source in ("session", "settings") or source.startswith("env:"):
            chosen = str(resolved.get("analyst_id") or "").strip()
        elif storage_analyst and storage_analyst != auto_id:
            chosen = storage_analyst
            source = "storage_config"
        else:
            chosen = str(resolved.get("analyst_id") or "").strip()

        if not chosen:
            chosen = str(getattr(storage_cfg, "workstation_id", "") or "analyst").strip()

        out = dict(resolved)
        out["analyst_id"] = chosen
        out["canonical_id"] = normalize_analyst_id(chosen)
        out["source"] = source or "os_user"
        out["needs_manual_config"] = bool(
            not out.get("is_windows_ad")
            and source not in ("session", "settings", "storage_config")
            and not source.startswith("env:")
        )
        return out

    def set_analyst_identity(
        self,
        analyst_id: str | None,
        *,
        persist: bool = True,
        broadcast_status: bool = True,
    ) -> dict[str, Any]:
        """Apply, optionally persist, and broadcast the instance analyst identity."""
        from soclens.core_config.settings import save_profile_settings, set_session_overrides

        cleaned = "" if analyst_id is None else str(analyst_id).strip()[:128]
        persisted = False
        if persist and not is_settings_locked():
            try:
                save_profile_settings({"analyst_id": cleaned or None}, replace=False)
                # Clear stale session override so profile change takes effect cleanly
                set_session_overrides({"analyst_id": None}, vault_hydrated=False)
                persisted = True
            except Exception as exc:
                logger.warning("Could not persist analyst identity to settings store: %s", exc)
        if not persisted:
            set_session_overrides({"analyst_id": cleaned or None}, vault_hydrated=False)

        with self._lock:
            storage_cfg = getattr(getattr(self, "storage", None), "config", None)
            if storage_cfg is not None:
                if cleaned:
                    storage_cfg.analyst_id = cleaned
                else:
                    from soclens.platform.identity import detect_system_analyst_identity

                    auto_id, _is_ad, _auto_src = detect_system_analyst_identity()
                    storage_cfg.analyst_id = auto_id

        info = self.get_analyst_identity()
        if not self.shutdown_event.is_set():
            if broadcast_status:
                self.sse_bus.publish("status", self.get_status_payload())
            self.sse_bus.publish("broadcast", {"kind": "identity_updated", **info})
        return {**info, "persisted": persisted}

    def set_display_timezone(self, tz_name: str, *, persist: bool = True) -> dict[str, Any]:
        """Validate, apply, optionally persist, and broadcast the active display timezone."""
        from soclens.core_config.settings import save_profile_settings, set_session_overrides
        from soclens.platform.timezone import (
            describe_timezone_for_web,
            resolve_timezone,
            set_active_timezone,
        )

        canonical, _tz = resolve_timezone(tz_name)
        set_active_timezone(canonical)
        persisted = False
        if persist and not is_settings_locked():
            try:
                save_profile_settings({"soclens_timezone": canonical}, replace=False)
                persisted = True
            except Exception as exc:
                logger.warning("Could not persist display timezone to settings store: %s", exc)
        if not persisted:
            set_session_overrides({"soclens_timezone": canonical}, vault_hydrated=False)
        info = describe_timezone_for_web(canonical)
        if not self.shutdown_event.is_set():
            self.sse_bus.publish("status", self.get_status_payload())
        return {**info, "persisted": persisted}

    def stop_live_sync_if_idle(self, *, join_timeout: float = 0.0) -> None:
        """Stop the DB sync watcher when no SSE subscribers remain outside headless mode."""
        if self.headless_backend and not self.shutdown_event.is_set():
            return
        with self._live_sync_lock:
            self._live_sync_stop_event.set()
            th = self._live_sync_thread
        if (
            join_timeout > 0.0
            and th is not None
            and th.is_alive()
            and th is not threading.current_thread()
        ):
            th.join(timeout=join_timeout)

    def ensure_live_sync_started(self) -> None:
        """Start the lightweight DB change watcher while SSE subscribers or headless mode are active."""
        with self._live_sync_lock:
            if self.shutdown_event.is_set() or (
                self.sse_bus.subscriber_count() <= 0 and not self.headless_backend
            ):
                return
            if self._live_sync_thread is not None and self._live_sync_thread.is_alive():
                return
            self._live_sync_stop_event.clear()
            rt_ref = weakref.ref(self)
            stop_evt = self._live_sync_stop_event

            def _worker() -> None:
                watch_state: dict[str, Any] = {"prev_snap": None, "prev_viewer": ""}
                # Brief grace delay avoids unnecessary DB polling on transient SSE health checks
                if _sync_watch_iteration_sleep(stop_evt, 0.05):
                    return
                while not stop_evt.is_set():
                    should_exit, wait_s = _poll_live_sync_step(rt_ref, watch_state)
                    if should_exit:
                        break
                    rt_cur = rt_ref()
                    sync_listener = (
                        rt_cur.storage.get_sync_listener()
                        if (rt_cur is not None and rt_cur.storage_error is None)
                        else None
                    )
                    if sync_listener is not None:
                        if sync_listener.wait_for_change(stop_evt, wait_s):
                            break
                    elif _sync_watch_iteration_sleep(stop_evt, wait_s):
                        break
                rt_done = rt_ref()
                if rt_done is not None:
                    cur_th = threading.current_thread()
                    with rt_done._live_sync_lock:
                        if rt_done._live_sync_thread is cur_th:
                            rt_done._live_sync_thread = None
                        rt_done._live_sync_threads[:] = [
                            th for th in rt_done._live_sync_threads if th is not cur_th and th.is_alive()
                        ]

            t = threading.Thread(target=_worker, name="soclens-live-sync", daemon=True)
            self._live_sync_thread = t
            self._live_sync_threads[:] = [th for th in self._live_sync_threads if th.is_alive()]
            self._live_sync_threads.append(t)
            t.start()

    def get_async_http_pool(self) -> Any:
        """Return or lazily initialize the shared ``AsyncHTTPPool`` instance."""
        with self._lock:
            if self._async_http_pool is None:
                from soclens.platform.http_async import AsyncHTTPPool

                self._async_http_pool = AsyncHTTPPool(
                    shutdown_event=self.shutdown_event,
                    wire_logger=lambda item: self._record_http_wire(item) if hasattr(self, "_record_http_wire") else None,
                )
            return self._async_http_pool

    def register_active_ai_run(
        self,
        run_id: str,
        *,
        stop_event: threading.Event,
        done_event: threading.Event,
        scope_type: str,
        scope_id: str,
        sub_id: str = "default",
        actor_id: str = "",
    ) -> dict[str, Any]:
        entry = {
            "run_id": str(run_id),
            "stop_event": stop_event,
            "done_event": done_event,
            "scope_type": str(scope_type or "freeform"),
            "scope_id": str(scope_id or ""),
            "sub_id": str(sub_id or "default") or "default",
            "actor_id": str(actor_id or ""),
        }
        with self._active_ai_runs_lock:
            self._active_ai_runs[str(run_id)] = entry
        return entry

    def unregister_active_ai_run(self, run_id: str) -> None:
        with self._active_ai_runs_lock:
            self._active_ai_runs.pop(str(run_id or ""), None)

    def is_local_active_run_id(self, run_id: str) -> bool:
        """Return True if ``run_id`` is actively tracked in this runtime instance."""
        clean_run = str(run_id or "").strip()
        if not clean_run:
            return False
        with self._active_ai_runs_lock:
            return clean_run in self._active_ai_runs

    def stop_active_ai_run(self, run_id: str) -> bool:
        clean_run = str(run_id or "").strip()
        if not clean_run:
            return False
        stopped = False
        with self._active_ai_runs_lock:
            entry = self._active_ai_runs.get(clean_run)
        if entry is not None:
            ev = entry.get("stop_event")
            if isinstance(ev, threading.Event):
                ev.set()
                stopped = True
        try:
            stop_fn = getattr(self.ai_orchestrator, "stop_run", None)
            if callable(stop_fn) and stop_fn(clean_run):
                stopped = True
        except Exception:
            pass
        return stopped

    def request_shutdown(self) -> None:
        """Signal server shutdown, stop workers, and emit SSE shutdown."""
        if self.shutdown_event.is_set():
            return
        self.shutdown_event.set()
        self._brand_watch_stop_event.set()
        self._live_sync_stop_event.set()
        with self._live_refresh_lock:
            self._live_refresh_gen += 1
            self._live_refresh_state["active"] = False
        with self._active_ai_runs_lock:
            active_run_entries = list(self._active_ai_runs.values())
        for r_entry in active_run_entries:
            ev = r_entry.get("stop_event")
            if isinstance(ev, threading.Event):
                ev.set()
        if self.storage_error is None:
            try:
                self.storage.remove_sync_peer_heartbeat(self._instance_id)
            except Exception:
                pass
        try:
            self.ai_orchestrator.halt_all_active_runs()
        except Exception:
            pass
        try:
            self.background_triage_queue.stop(timeout=2.0)
        except Exception:
            pass
        self.sse_bus.close_all()
        if self.server_ref is not None:
            try:
                self.server_ref.should_exit = True
            except Exception:
                pass
        self.cleanup()

    def cleanup(self) -> None:
        """Release resources, detach handlers, and purge process-memory secrets."""
        with self._lock:
            if self._cleaned_up:
                return
            self._cleaned_up = True
            self.server_ref = None
            self._brand_watch_stop_event.set()
            self._live_sync_stop_event.set()
            with self._active_ai_runs_lock:
                run_entries = list(self._active_ai_runs.values())
                self._active_ai_runs.clear()
            for r_entry in run_entries:
                ev = r_entry.get("stop_event")
                if isinstance(ev, threading.Event):
                    ev.set()
            if self._async_http_pool is not None:
                try:
                    self._async_http_pool.close_sync()
                except Exception:
                    pass
                self._async_http_pool = None
            try:
                self.invalidate_cached_clients()
            except Exception:
                pass
            try:
                audit_store = getattr(self, "ai_audit_store", None)
                if audit_store is not None and callable(getattr(audit_store, "close", None)):
                    audit_store.close()
            except Exception:
                pass
            try:
                log_store = getattr(self, "log_store", None)
                if log_store is not None and callable(getattr(log_store, "close", None)):
                    log_store.close()
            except Exception:
                pass
            try:
                self.mock_api_manager.cleanup()
            except Exception:
                pass
            finalizer = getattr(self, "_finalizer", None)
            if finalizer is not None:
                finalizer()
            else:
                _release_runtime_resources(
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
                    audit_store=self.ai_audit_store,
                )
            try:
                clear_session_overrides()
                clear_unlocked_keys()
            except Exception:
                pass
