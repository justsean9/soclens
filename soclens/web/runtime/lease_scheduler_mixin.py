"""WebRuntimeState preloader subsystem mixin: LeaseSchedulerMixin."""

from __future__ import annotations

import logging
import threading
import time
import weakref
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from soclens.core_config.settings import (
    is_settings_locked,
)
from soclens.events import (
    CACHE_SOURCE_ES,
    CACHE_SOURCE_S1,
    FAST_POLL_WINDOW_SECONDS,
    cached_item_id,
    entry_covered_seconds,
    entry_covered_timeframe,
    entry_covers_timeframe,
    get_source_fast_poll_seconds,
    get_source_refresh_seconds,
    timeframe_window_seconds,
)
from soclens.web.runtime.helpers import (
    _PRELOAD_SOURCES_DEFAULT,
    _get_session_override_obj,
    resolve_queue_timeframe,
)
from soclens.web.runtime.hydration_helpers import (
    compute_incremental_poll_window,
    should_run_full_24h_sweep,
)

if TYPE_CHECKING:
    pass

from soclens.web.runtime.source_fetchers_mixin import SourceFetchersMixin

logger = logging.getLogger("soclens.web")

def _state_mod() -> Any:
    import soclens.web.state as _st

    return _st



class LeaseSchedulerMixin(SourceFetchersMixin):
    def _run_fast_poll_source(self, source: str) -> str:
        """Poll the last 15 minutes (with gap-recovery lookback) under a distributed lease."""
        if self.shutdown_event.is_set() or self._cleaned_up:
            return "cancelled"
        if self.storage_error is not None:
            return "no_storage"

        lease_key = f"alert_15m_poll:{source}"
        ident = self.get_analyst_identity()
        holder_id = str(ident.get("analyst_id") or "").strip()
        workstation_id = str(ident.get("workstation_id") or "").strip()
        try:
            acquired, lease_info = self.storage.try_acquire_sync_lease(
                lease_key,
                scope="alert_15m_poll",
                source=source,
                timeframe="last_15m",
                holder_id=holder_id,
                workstation_id=workstation_id,
                instance_id=self._instance_id,
                ttl_seconds=45.0,
            )
        except Exception as exc:
            logger.debug("15m fast poll lease check failed for %s: %s", source, exc)
            return "error"

        if not acquired:
            return "locked_by_peer"

        now = time.time()
        poll_started_at = now
        entry = self.alert_cache.get(source)
        prev_poll_ts = float((lease_info or {}).get("last_fetched_at") or 0.0)
        if prev_poll_ts <= 0.0 and entry is not None and isinstance(entry.meta, Mapping):
            prev_poll_ts = float(
                entry.meta.get("last_15m_poll_at")
                or entry.meta.get("last_collected_at")
                or entry.meta.get("last_24h_refreshed_at")
                or entry.fetched_at
                or 0.0
            )
        lookback_secs = compute_incremental_poll_window(
            poll_started_at,
            prev_poll_ts,
            has_warm_cache=(entry is not None and bool(entry.items)),
            default_window_seconds=FAST_POLL_WINDOW_SECONDS,
        )
        query_from = datetime.fromtimestamp(
            max(0.0, poll_started_at - lookback_secs), tz=UTC
        ).strftime("%Y-%m-%dT%H:%M:%SZ")

        status = "error"
        poll_ok = False
        err_msg = ""
        try:
            fetch_status, fetched_items, fetch_meta, _truncated, last_exc = self._fetch_source_items(
                source,
                limit=100,
                force_refresh=False,
                query_tf="custom",
                query_from=query_from,
                query_to="",
                is_fast_poll=True,
            )
            if self.shutdown_event.is_set() or self._cleaned_up:
                return "cancelled"
            if fetch_status in ("unconfigured", "denied", "unavailable"):
                status = fetch_status
                err_msg = str((self.get_source_errors().get(source) or {}).get("message") or "")
                return status
            if fetch_status != "ok" or last_exc is not None:
                sc, cat = self._classify_source_exception(last_exc) if last_exc else (None, "error")
                err_obj = self._record_source_error(
                    source,
                    str(last_exc or "15m poll failed"),
                    status_code=sc,
                    category=cat,
                )
                err_msg = str(err_obj.get("message") or "")
                failures, _next_at = self._fast_poll_backoff.get(source, (0, 0.0))
                failures += 1
                interval = max(10, get_source_fast_poll_seconds(source))
                delay = min(
                    900.0,
                    max(float(interval) * (2 ** min(failures, 4)), 30.0 * (2 ** min(failures - 1, 4))),
                )
                self._fast_poll_backoff[source] = (failures, time.time() + delay)
                status = "error"
                return status

            self._fast_poll_backoff.pop(source, None)
            self._clear_source_error(source)
            poll_ok = True

            if source == CACHE_SOURCE_S1 and fetched_items:
                try:
                    fetched_items = self.s1_site_resolver.resolve_items(
                        fetched_items,
                        allow_live_api=False,
                        include_es_assets=False,
                        persist=False,
                    )
                except Exception as exc:
                    logger.debug("S1 site resolution during 15m poll skipped: %s", exc)

            # Hydrate latest cluster snapshot and reconcile cached items outside the 15m poll window
            # so upstream state changes (closures, reassignments, verdicts, notes) sync automatically.
            self._sync_hydrate_from_storage([source], emit_sse=False)
            self._reconcile_cached_items_for_poll(
                source,
                fetched_items=fetched_items,
                fetch_meta=fetch_meta,
            )
            stored_items, stored_tf, changed = self._store_merged_snapshot_items(
                source,
                fetched_items,
                canon_tf="last_15m",
                cache_tf="last_15m",
                meta={
                    **fetch_meta,
                    "last_15m_checked_at": poll_started_at,
                    "last_collected_at": poll_started_at,
                },
                poll_kind="15m",
                skip_if_unchanged=True,
            )
            if changed:
                cur_entry = self.alert_cache.get(source)
                cov_tf = entry_covered_timeframe(cur_entry) if cur_entry is not None else stored_tf
                cov_secs = entry_covered_seconds(cur_entry) if cur_entry is not None else 0.0
                changed_ids_list = [
                    cid for cid in (cached_item_id(x) for x in fetched_items[:100]) if cid
                ]
                if not self.shutdown_event.is_set():
                    self.sse_bus.publish(
                        "cache_updated",
                        {
                            "source": source,
                            "count": len(stored_items),
                            "timeframe": stored_tf,
                            "covered_timeframe": cov_tf,
                            "covered_seconds": cov_secs,
                            "poll": "15m",
                            "changed_ids": changed_ids_list,
                        },
                    )
                if source == CACHE_SOURCE_ES:
                    try:
                        self.s1_site_resolver.refresh_cached_s1_items(
                            es_items=stored_items, persist=True
                        )
                    except Exception:
                        pass
            status = "done" if changed else "unchanged"
            return status
        finally:
            try:
                self.storage.release_sync_lease(
                    lease_key,
                    instance_id=self._instance_id,
                    status="error" if (not poll_ok and status == "error") else "idle",
                    last_fetched_at=poll_started_at if poll_ok else None,
                    error_message=err_msg,
                )
            except Exception as exc:
                logger.debug("Failed to release 15m poll lease %s: %s", lease_key, exc)

    def _spawn_fast_poll_refresh(self, source: str) -> bool:
        """Launch a single-flight daemon thread to run a 15m fast poll for ``source``."""
        if self.shutdown_event.is_set() or self._cleaned_up:
            return False
        rt_ref = weakref.ref(self)
        with self._preload_lock:
            if source in self._fast_poll_inflight or source in self._preload_inflight:
                return False
            self._fast_poll_inflight.add(source)

            def _worker(source_name: str = source) -> None:
                try:
                    rt = rt_ref()
                    if rt is not None and not rt.shutdown_event.is_set():
                        rt._run_fast_poll_source(source_name)
                except Exception as exc:
                    logger.warning("Fast poll thread %s error: %s", source_name, exc)
                finally:
                    rt = rt_ref()
                    if rt is not None:
                        with rt._preload_lock:
                            rt._fast_poll_inflight.discard(source_name)
                            rt._fast_poll_threads.pop(source_name, None)

            th = threading.Thread(
                target=_worker,
                name=f"soclens-fast-poll-{source}",
                daemon=True,
            )
            self._fast_poll_threads[source] = th
            th.start()
        return True

    def _maybe_trigger_fast_poll_refresh(
        self,
        snap: Mapping[str, Any],
        *,
        peers: Sequence[Mapping[str, Any]] | None = None,
    ) -> list[str]:
        """Elect one connected peer via round-robin to poll last 15m events safely."""
        if (
            self.shutdown_event.is_set()
            or self._cleaned_up
            or self.storage_error is not None
            or is_settings_locked()
        ):
            return []
        if _get_session_override_obj(self.session_state, "preload_alerts") is False:
            return []
        if peers is None:
            try:
                peers = self.storage.list_active_sync_peers()
            except Exception:
                return []
        if not peers:
            return []

        now = time.time()
        refresh_leases_map = snap.get("sync_leases") or {}
        fast_leases_map = snap.get("fast_poll_leases")
        if fast_leases_map is None:
            try:
                fast_leases_map = {
                    str(r.get("lease_key") or ""): r
                    for r in self.storage.list_sync_leases(scope="alert_15m_poll")
                }
            except Exception:
                fast_leases_map = {}

        busy_refresh = {
            str(v.get("source") or "")
            for v in refresh_leases_map.values()
            if isinstance(v, Mapping)
        }
        busy_fast = {
            str(v.get("source") or "")
            for v in fast_leases_map.values()
            if isinstance(v, Mapping)
            and str(v.get("status") or "") == "running"
            and float(v.get("expires_at") or 0.0) > now
        }

        triggered: list[str] = []
        for src in _PRELOAD_SOURCES_DEFAULT:
            interval = get_source_fast_poll_seconds(src)
            if interval <= 0:
                continue
            if src in busy_refresh or src in busy_fast:
                continue
            with self._preload_lock:
                if src in self._fast_poll_inflight or src in self._preload_inflight:
                    continue
            _failures, next_allowed = self._fast_poll_backoff.get(src, (0, 0.0))
            if now < next_allowed:
                continue

            lease_row = fast_leases_map.get(f"alert_15m_poll:{src}")
            last_polled = (
                float(lease_row.get("last_fetched_at") or 0.0)
                if isinstance(lease_row, Mapping)
                else 0.0
            )
            entry = self.alert_cache.get(src)
            if entry is not None and isinstance(entry.meta, Mapping):
                last_polled = max(
                    last_polled,
                    float(entry.meta.get("last_15m_poll_at") or 0.0),
                )
            age = now - last_polled
            if age < float(interval):
                continue

            bucket = int(now // max(1, interval))
            src_offset = sum(ord(ch) for ch in src) + 1
            owner_idx = (bucket + src_offset) % len(peers)
            is_owner = str(peers[owner_idx].get("instance_id") or "") == self._instance_id
            grace = max(15, min(60, interval // 2))
            is_fallback = age >= float(interval + grace)
            if not (is_owner or is_fallback):
                continue

            if self._spawn_fast_poll_refresh(src):
                triggered.append(src)
        return triggered

    def _maybe_trigger_round_robin_refresh(
        self,
        snap: Mapping[str, Any],
        *,
        peers: Sequence[Mapping[str, Any]] | None = None,
    ) -> list[str]:
        """Elect one connected peer per source via round-robin to refresh the last 24h."""
        if (
            self.shutdown_event.is_set()
            or self._cleaned_up
            or self.storage_error is not None
            or is_settings_locked()
        ):
            return []
        if _get_session_override_obj(self.session_state, "preload_alerts") is False:
            return []
        if peers is None:
            try:
                peers = self.storage.list_active_sync_peers()
            except Exception:
                return []
        if not peers:
            return []

        now = time.time()
        snaps_map = snap.get("alert_snapshots") or {}
        leases_map = snap.get("sync_leases") or {}
        active_sources = {
            str(v.get("source") or "")
            for v in leases_map.values()
            if isinstance(v, Mapping)
        }
        try:
            refresh_leases = {
                str(r.get("source") or ""): r
                for r in self.storage.list_sync_leases(scope="alert_refresh")
            }
        except Exception:
            refresh_leases = {}
        triggered: list[str] = []

        for src in _PRELOAD_SOURCES_DEFAULT:
            interval = get_source_refresh_seconds(src)
            if interval <= 0:
                continue
            if src in active_sources:
                continue
            with self._preload_lock:
                if src in self._preload_inflight or src in self._fast_poll_inflight:
                    continue
            _failures, next_allowed = self._refresh_backoff.get(src, (0, 0.0))
            if now < next_allowed:
                continue

            sig = snaps_map.get(src)
            snap_ts = (
                float(sig[1] or 0.0)
                if isinstance(sig, (list, tuple)) and len(sig) >= 2
                else 0.0
            )
            lease_row = refresh_leases.get(src)
            lease_ts = (
                float(lease_row.get("last_fetched_at") or 0.0)
                if isinstance(lease_row, Mapping)
                else 0.0
            )
            entry = self.alert_cache.get(src)
            meta = entry.meta if (entry is not None and isinstance(entry.meta, Mapping)) else {}
            meta_24h = float(meta.get("last_24h_refreshed_at") or 0.0)
            meta_15m = float(meta.get("last_15m_poll_at") or 0.0)
            explicit_24h = max(meta_24h, lease_ts)
            if meta_15m > 0.0 and meta_15m >= explicit_24h:
                # Ignore snapshot mtimes written solely by the 15m poll so 24h refresh isn't starved.
                last_fetched = explicit_24h
            else:
                last_fetched = max(explicit_24h, snap_ts)

            age = now - last_fetched
            if age < float(interval):
                continue

            bucket = int(now // max(1, interval))
            src_offset = sum(ord(ch) for ch in src)
            owner_idx = (bucket + src_offset) % len(peers)
            is_owner = str(peers[owner_idx].get("instance_id") or "") == self._instance_id
            is_fallback = age >= float(interval + 30)
            if not (is_owner or is_fallback):
                continue

            use_delta = not should_run_full_24h_sweep(entry, now=now)
            if self._spawn_background_refresh(src, delta_only=use_delta):
                triggered.append(src)

        try:
            pol = self.ai_policy_store.load()
            if (
                bool(getattr(pol, "auto_env_discovery_enabled", False))
                or bool(getattr(pol, "auto_splunk_learning_enabled", False))
                or bool(getattr(pol, "auto_s1_learning_enabled", False))
            ):
                self.trigger_background_env_discovery(force=False, cooldown_seconds=21600.0)
        except Exception:
            pass
        return triggered

    def _spawn_background_refresh(self, source: str, *, delta_only: bool = False) -> bool:
        """Launch a single-flight background thread to refresh the last 24h for ``source`` under lease."""
        if self.shutdown_event.is_set() or self._cleaned_up:
            return False
        rt_ref = weakref.ref(self)
        with self._preload_lock:
            if source in self._preload_inflight:
                return False
            self._preload_inflight.add(source)
            self._preload_status[source] = "running"
            done_ev = self._preload_done_events.get(source)
            if done_ev is None:
                done_ev = threading.Event()
                self._preload_done_events[source] = done_ev
            done_ev.clear()

            def _worker(source_name: str = source, ev: threading.Event = done_ev) -> None:
                status = "cancelled"
                try:
                    rt = rt_ref()
                    if rt is not None and not rt.shutdown_event.is_set():
                        status = rt._run_with_distributed_lease(
                            source_name,
                            force_refresh=True,
                            timeframe="last_24h",
                            delta_only=delta_only,
                            wait_timeout=0.0,
                        )
                        if status == "error":
                            failures, _ = rt._refresh_backoff.get(source_name, (0, 0.0))
                            failures += 1
                            interval = max(30, get_source_refresh_seconds(source_name))
                            delay = min(1800.0, float(interval) * (2 ** min(failures - 1, 3)))
                            rt._refresh_backoff[source_name] = (failures, time.time() + delay)
                        elif status in ("done", "cached", "cached_shared"):
                            rt._refresh_backoff.pop(source_name, None)
                except Exception as exc:
                    status = "error"
                    logger.warning("Background refresh thread %s error: %s", source_name, exc)
                finally:
                    rt = rt_ref()
                    if rt is not None:
                        with rt._preload_lock:
                            rt._preload_inflight.discard(source_name)
                            rt._preload_status[source_name] = status
                            rt._preload_threads.pop(source_name, None)
                    ev.set()

            th = threading.Thread(
                target=_worker,
                name=f"soclens-auto-refresh-{source}",
                daemon=True,
            )
            self._preload_threads[source] = th
            th.start()
        return True

    def _sync_hydrate_from_storage(
        self,
        sources: Sequence[str] | None = None,
        *,
        emit_sse: bool = True,
    ) -> list[str]:
        """Hydrate newer or wider alert snapshots from backing DB into ``alert_cache``."""
        if (
            self.storage_error is not None
            or self.shutdown_event.is_set()
            or self._cleaned_up
            or self._is_real_db_blocked_for_ai()
        ):
            return []
        try:
            updated = self.alert_cache.refresh_from_storage(sources)
        except Exception as exc:
            logger.debug("Storage snapshot hydration skipped: %s", exc)
            return []
        if emit_sse and updated and not self.shutdown_event.is_set():
            for src in updated:
                entry = self.alert_cache.get(src)
                if entry is not None:
                    self.sse_bus.publish(
                        "cache_updated",
                        {
                            "source": src,
                            "count": len(entry.items),
                            "timeframe": entry.timeframe,
                            "covered_timeframe": entry_covered_timeframe(entry),
                            "covered_seconds": entry_covered_seconds(entry),
                            "sync": "db_sync",
                        },
                    )
        return updated

    def _run_with_distributed_lease(
        self,
        source: str,
        *,
        limit: int = 100,
        force_refresh: bool = False,
        timeframe: str = "last_24h",
        date_from: str = "",
        date_to: str = "",
        wait_timeout: float = 2.0,
        delta_only: bool = True,
    ) -> str:
        """Coordinate alert refresh across multiple workstations via DB sync leases."""
        if self.shutdown_event.is_set() or self._cleaned_up:
            return "cancelled"
        canon_tf, cache_tf, clean_from, clean_to = resolve_queue_timeframe(
            timeframe, date_from=date_from, date_to=date_to
        )
        if self.storage_error is not None:
            return self._preload_single_source(
                source,
                limit=limit,
                force_refresh=force_refresh,
                timeframe=canon_tf,
                date_from=clean_from,
                date_to=clean_to,
                delta_only=delta_only,
            )

        self._sync_hydrate_from_storage([source], emit_sse=False)
        existing = self.alert_cache.get(source)
        if not force_refresh and entry_covers_timeframe(
            existing, canon_tf, date_from=clean_from, date_to=clean_to
        ):
            return "cached"

        lease_key = f"alert_refresh:{source}"
        if (
            force_refresh
            and existing is not None
            and entry_covers_timeframe(
                existing, canon_tf, date_from=clean_from, date_to=clean_to
            )
            and existing.age_seconds() < 10.0
        ):
            try:
                cur_lease = self.storage.get_sync_lease(lease_key)
            except Exception:
                cur_lease = None
            peer_inst = str((cur_lease or {}).get("instance_id") or "").strip()
            lease_tf = str((cur_lease or {}).get("timeframe") or "").strip()
            lease_cov_secs = timeframe_window_seconds(lease_tf)
            req_cov_secs = timeframe_window_seconds(canon_tf)
            peer_last = float((cur_lease or {}).get("last_fetched_at") or 0.0)
            peer_covered_req = (
                lease_tf == cache_tf
                or (
                    lease_cov_secs is not None
                    and req_cov_secs is not None
                    and lease_cov_secs >= req_cov_secs
                )
            )
            if (
                peer_inst
                and peer_inst != self._instance_id
                and peer_covered_req
                and peer_last > 0.0
                and (time.time() - peer_last) < 10.0
            ):
                logger.info(
                    "Alert refresh %s skipped: peer instance (%s) refreshed %s %.1fs ago.",
                    source,
                    cur_lease.get("holder_id") if cur_lease else peer_inst,
                    lease_tf or cache_tf,
                    time.time() - peer_last,
                )
                return "cached_shared"
        try:
            ident = self.get_analyst_identity()
            holder_id = str(ident.get("analyst_id") or "").strip()
            workstation_id = str(ident.get("workstation_id") or "").strip()
            acquired, lease_info = self.storage.try_acquire_sync_lease(
                lease_key,
                scope="alert_refresh",
                source=source,
                timeframe=cache_tf,
                holder_id=holder_id,
                workstation_id=workstation_id,
                instance_id=self._instance_id,
                ttl_seconds=60.0,
            )
        except Exception as exc:
            logger.debug("Distributed sync lease check failed for %s: %s", source, exc)
            return self._preload_single_source(
                source,
                limit=limit,
                force_refresh=force_refresh,
                timeframe=canon_tf,
                date_from=clean_from,
                date_to=clean_to,
                delta_only=delta_only,
            )

        if not acquired:
            holder = str(lease_info.get("holder_id") or "another analyst")
            logger.info(
                "Alert refresh %s blocked: active sync in progress by %s; hydrating from DB.",
                source,
                holder,
            )
            if not self.shutdown_event.is_set():
                try:
                    self.sse_bus.publish(
                        "sync_status",
                        {
                            "leases": self.storage.list_active_sync_leases(scope="alert_refresh"),
                            "source": "db_sync",
                        },
                    )
                except Exception:
                    pass
            still_running = True
            if wait_timeout > 0.0:
                deadline = time.monotonic() + min(2.5, float(wait_timeout))
                while (
                    time.monotonic() < deadline
                    and not self.shutdown_event.is_set()
                    and not self._cleaned_up
                ):
                    self.shutdown_event.wait(timeout=0.35)
                    try:
                        cur_lease = self.storage.get_sync_lease(lease_key)
                    except Exception:
                        break
                    if (
                        cur_lease is None
                        or cur_lease.get("status") != "running"
                        or float(cur_lease.get("expires_at") or 0.0) <= time.time()
                    ):
                        still_running = False
                        break
            self._sync_hydrate_from_storage([source], emit_sse=not still_running)
            return "locked_by_peer" if still_running else "hydrated_from_peer"

        if not self.shutdown_event.is_set():
            try:
                self.sse_bus.publish(
                    "sync_status",
                    {
                        "leases": self.storage.list_active_sync_leases(scope="alert_refresh"),
                        "source": "local",
                    },
                )
            except Exception:
                pass

        status = "error"
        try:
            status = self._preload_single_source(
                source,
                limit=limit,
                force_refresh=force_refresh,
                timeframe=canon_tf,
                date_from=clean_from,
                date_to=clean_to,
                delta_only=delta_only,
            )
            return status
        finally:
            try:
                fetched_entry = self.alert_cache.get(source)
                err_obj = self.get_source_errors().get(source)
                lease_last_ts = (
                    time.time()
                    if status == "done"
                    else (
                        float((fetched_entry.meta or {}).get("last_24h_refreshed_at") or fetched_entry.fetched_at)
                        if fetched_entry is not None
                        else None
                    )
                )
                self.storage.release_sync_lease(
                    lease_key,
                    instance_id=self._instance_id,
                    status="error" if status in ("error", "denied") else "idle",
                    last_fetched_at=lease_last_ts if status not in ("error", "denied") else None,
                    error_message=str(err_obj.get("message") or "") if err_obj else "",
                )
                if not self.shutdown_event.is_set():
                    self.sse_bus.publish(
                        "sync_status",
                        {
                            "leases": self.storage.list_active_sync_leases(scope="alert_refresh"),
                            "source": "local",
                        },
                    )
            except Exception as exc:
                logger.debug("Failed to release sync lease %s: %s", lease_key, exc)

    def start_alert_preloader(
        self,
        *,
        sources: Sequence[str] | None = None,
        force: bool = False,
    ) -> dict[str, str]:
        """Start background single-flight alert preload threads (safe to call on lifespan startup)."""
        if self.shutdown_event.is_set() or self._cleaned_up:
            return {}
        if is_settings_locked():
            logger.info(
                "Alert preloader skipped: settings file is locked (unlock in Settings UI)."
            )
            return {}
        if not force and _get_session_override_obj(self.session_state, "preload_alerts") is False:
            logger.debug("Alert preloader skipped via session_state.preload_alerts=False.")
            return {}

        if self.headless_backend:
            self.ensure_live_sync_started()

        target_sources = tuple(sources) if sources is not None else _PRELOAD_SOURCES_DEFAULT
        if not force:
            hydrated_sources = self._sync_hydrate_from_storage(target_sources, emit_sse=False)
            if hydrated_sources:
                logger.info(
                    "Hydrated %d alert source(s) from database cache: %s.",
                    len(hydrated_sources),
                    ", ".join(hydrated_sources),
                )
            elif self.storage_error is None:
                logger.info(
                    "Database alert cache is empty; checking %d alert source(s) for startup preload...",
                    len(target_sources),
                )
        started_map: dict[str, str] = {}
        rt_ref = weakref.ref(self)

        with self._preload_lock:
            for src in target_sources:
                if src in self._preload_inflight:
                    started_map[src] = "inflight"
                    continue
                if not force and self.alert_cache.get(src) is not None:
                    started_map[src] = "cached"
                    continue
                self._preload_inflight.add(src)
                self._preload_status[src] = "running"
                done_ev = self._preload_done_events.get(src)
                if done_ev is None:
                    done_ev = threading.Event()
                    self._preload_done_events[src] = done_ev
                done_ev.clear()

                def _worker(source_name: str = src, ev: threading.Event = done_ev) -> None:
                    status = "cancelled"
                    try:
                        rt = rt_ref()
                        if rt is not None and not rt.shutdown_event.is_set():
                            status = rt._run_with_distributed_lease(
                                source_name,
                                force_refresh=force,
                            )
                            if status == "unconfigured":
                                logger.info(
                                    "Startup preload %s skipped: integration credentials not configured.",
                                    source_name,
                                )
                            elif status == "unavailable":
                                logger.info(
                                    "Startup preload %s skipped: source endpoint unavailable.",
                                    source_name,
                                )
                            elif status == "cached":
                                logger.info(
                                    "Startup preload %s satisfied from shared cache.",
                                    source_name,
                                )
                    except Exception as exc:
                        status = "error"
                        logger.warning("Alert preloader thread %s error: %s", source_name, exc)
                    finally:
                        rt = rt_ref()
                        if rt is not None:
                            with rt._preload_lock:
                                rt._preload_inflight.discard(source_name)
                                rt._preload_status[source_name] = status
                                rt._preload_threads.pop(source_name, None)
                        ev.set()

                th = threading.Thread(
                    target=_worker,
                    name=f"soclens-web-preload-{src}",
                    daemon=True,
                )
                self._preload_threads[src] = th
                th.start()
                started_map[src] = "started"

        return started_map

    def wait_for_alert_preload(
        self,
        sources: Sequence[str] | None = None,
        *,
        timeout: float = 2.0,
    ) -> bool:
        """Wait up to ``timeout`` seconds for active preload threads to finish."""
        target_sources = tuple(sources) if sources is not None else _PRELOAD_SOURCES_DEFAULT
        deadline = time.monotonic() + max(0.0, float(timeout))
        all_done = True
        for src in target_sources:
            with self._preload_lock:
                ev = self._preload_done_events.get(src)
                inflight = src in self._preload_inflight
            if ev is None or (not inflight and ev.is_set()):
                continue
            rem = max(0.0, deadline - time.monotonic())
            if not ev.wait(timeout=rem):
                all_done = False
        return all_done

    def ensure_source_loaded(
        self,
        source: str,
        *,
        force_refresh: bool = False,
        limit: int = 100,
        timeframe: str = "last_24h",
        date_from: str = "",
        date_to: str = "",
        timeout: float = 10.0,
    ) -> dict[str, Any] | None:
        """Ensure ``source`` is loaded into ``alert_cache`` (or transient live store if >30d)."""
        canon_tf, cache_tf, clean_from, clean_to = resolve_queue_timeframe(
            timeframe, date_from=date_from, date_to=date_to
        )
        if not force_refresh:
            self._sync_hydrate_from_storage([source], emit_sse=False)
        existing_entry = self.alert_cache.get(source)
        if not force_refresh and entry_covers_timeframe(
            existing_entry, canon_tf, date_from=clean_from, date_to=clean_to
        ):
            return self.get_source_errors().get(source)

        wait_ev: threading.Event | None = None
        claimed = False
        with self._preload_lock:
            if source in self._preload_inflight:
                wait_ev = self._preload_done_events.get(source)
            else:
                self._preload_inflight.add(source)
                self._preload_status[source] = "running"
                wait_ev = self._preload_done_events.get(source)
                if wait_ev is None:
                    wait_ev = threading.Event()
                    self._preload_done_events[source] = wait_ev
                wait_ev.clear()
                claimed = True

        if not claimed:
            if wait_ev is not None:
                wait_ev.wait(timeout=max(0.0, float(timeout)))
            return self.get_source_errors().get(source)

        status = "error"
        try:
            status = self._run_with_distributed_lease(
                source,
                limit=limit,
                force_refresh=force_refresh,
                timeframe=canon_tf,
                date_from=clean_from,
                date_to=clean_to,
                wait_timeout=timeout,
            )
        finally:
            with self._preload_lock:
                self._preload_inflight.discard(source)
                self._preload_status[source] = status
            if wait_ev is not None:
                wait_ev.set()
        return self.get_source_errors().get(source)
