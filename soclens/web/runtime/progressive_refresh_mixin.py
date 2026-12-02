"""WebRuntimeState preloader subsystem mixin: ProgressiveRefreshMixin."""

from __future__ import annotations

import contextlib
import logging
import threading
import time
import weakref
from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from soclens.core_config.settings import (
    is_settings_locked,
)
from soclens.events import (
    CACHE_SOURCE_ES,
    CACHE_SOURCE_RF,
    CACHE_SOURCE_RF_PLAYBOOK,
    CACHE_SOURCE_S1,
    MAX_ALERT_CACHE_SECONDS,
    entry_covered_seconds,
    entry_covers_timeframe,
    is_uncacheable_beyond_30d,
    timeframe_window_seconds,
)
from soclens.events.filters import (
    compute_timeframe_bounds,
)
from soclens.web.runtime.helpers import (
    _PRELOAD_SOURCES_DEFAULT,
    resolve_queue_timeframe,
)
from soclens.web.runtime.lease_scheduler_mixin import LeaseSchedulerMixin

if TYPE_CHECKING:
    pass

logger = logging.getLogger("soclens.web")

def _state_mod() -> Any:
    import soclens.web.state as _st

    return _st



class ProgressiveRefreshMixin(LeaseSchedulerMixin):
    @staticmethod
    def _expand_api_sources_to_cache_keys(sources: Sequence[str] | None = None) -> list[str]:
        if not sources:
            return list(_PRELOAD_SOURCES_DEFAULT)
        mapping = {
            "splunk_es": (CACHE_SOURCE_ES,),
            "splunk": (CACHE_SOURCE_ES,),
            "es": (CACHE_SOURCE_ES,),
            CACHE_SOURCE_ES: (CACHE_SOURCE_ES,),
            "sentinelone": (CACHE_SOURCE_S1,),
            "s1": (CACHE_SOURCE_S1,),
            CACHE_SOURCE_S1: (CACHE_SOURCE_S1,),
            "recorded_future": (CACHE_SOURCE_RF, CACHE_SOURCE_RF_PLAYBOOK),
            "rf": (CACHE_SOURCE_RF, CACHE_SOURCE_RF_PLAYBOOK),
            "rf_alert": (CACHE_SOURCE_RF,),
            "rf_playbook": (CACHE_SOURCE_RF_PLAYBOOK,),
            CACHE_SOURCE_RF: (CACHE_SOURCE_RF,),
            CACHE_SOURCE_RF_PLAYBOOK: (CACHE_SOURCE_RF_PLAYBOOK,),
        }
        out: list[str] = []
        seen: set[str] = set()
        for raw in sources:
            key = str(raw or "").strip().lower()
            for cache_key in mapping.get(key, ()):
                if cache_key not in seen:
                    seen.add(cache_key)
                    out.append(cache_key)
        return out or list(_PRELOAD_SOURCES_DEFAULT)

    @staticmethod
    def _build_progressive_time_slices(
        canon_tf: str,
        *,
        date_from: str = "",
        date_to: str = "",
        force_refresh: bool = False,
        existing_entry: Any = None,
        now: float | None = None,
    ) -> list[tuple[str, str, str, str, bool]]:
        """Build newest-first, then reverse-chronological older slices for progressive live load.

        Returns tuples ``(stage_label, slice_tf, slice_from, slice_to, delta_only)``.
        """
        ref_now = time.time() if now is None else float(now)
        beyond_30d = is_uncacheable_beyond_30d(
            canon_tf, date_from=date_from, date_to=date_to, now=ref_now
        )
        req_secs = timeframe_window_seconds(canon_tf)

        def _fmt_ep(ep: float) -> str:
            return datetime.fromtimestamp(ep, tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ")

        def _covers_window(win_tf: str, win_from: str = "", win_to: str = "") -> bool:
            if existing_entry is None:
                return False
            return entry_covers_timeframe(
                existing_entry, win_tf, date_from=win_from, date_to=win_to, now=ref_now
            )

        slices: list[tuple[str, str, str, str, bool]] = []

        # Case A: Custom bounded range
        if canon_tf == "custom":
            req_start, req_end = compute_timeframe_bounds(
                "custom",
                date_from=date_from,
                date_to=date_to,
                now_utc=datetime.fromtimestamp(ref_now, tz=UTC),
            )
            if req_start is None:
                return [("custom", "custom", date_from, date_to, False)]
            end_ep = min(ref_now, req_end.timestamp()) if req_end is not None else ref_now
            start_ep = req_start.timestamp()
            span = max(1.0, end_ep - start_ep)
            if span <= 86400.0 * 2.0 or beyond_30d:
                return [("custom", "custom", date_from, date_to, False)]
            # Split wide custom window into newest 24h chunk first, then progressive older steps.
            cur_end = end_ep
            step_secs = [86400.0, 2 * 86400.0, 4 * 86400.0, 7 * 86400.0, 16 * 86400.0]
            for s_secs in step_secs:
                if cur_end <= start_ep + 1.0:
                    break
                cur_start = max(start_ep, cur_end - s_secs)
                sf = _fmt_ep(cur_start)
                st = _fmt_ep(cur_end)
                if force_refresh or not _covers_window("custom", sf, st):
                    lbl = "newest" if cur_end == end_ep else f"backfill {max(1, int(round((end_ep - cur_start) / 86400.0)))}d"
                    slices.append((lbl, "custom", sf, st, False))
                cur_end = cur_start
            if cur_end > start_ep + 1.0:
                sf = _fmt_ep(start_ep)
                st = _fmt_ep(cur_end)
                if force_refresh or not _covers_window("custom", sf, st):
                    slices.append(("backfill range", "custom", sf, st, False))
            return slices

        # Case B: Relative window <= 24h (last_5m .. last_24h)
        if not beyond_30d and req_secs is not None and req_secs <= 86400.0:
            has_recent = (
                existing_entry is not None
                and entry_covered_seconds(existing_entry) >= 86400.0
                and getattr(existing_entry, "fetched_at", 0.0) > 0
                and (ref_now - float(existing_entry.fetched_at)) < 43200.0
            )
            if force_refresh:
                slices.append(
                    ("newest", canon_tf, "", "", bool(has_recent and canon_tf == "last_24h"))
                )
            elif not _covers_window(canon_tf):
                slices.append(("newest", canon_tf, "", "", False))
            return slices

        # Case C: Multi-day (>24h) up to 30d or beyond (>30d / any)
        # Step 1: Always make sure the newest 24h (or delta if fresh) loads FIRST!
        has_24h_fresh = (
            existing_entry is not None
            and entry_covered_seconds(existing_entry) >= 86400.0
            and getattr(existing_entry, "fetched_at", 0.0) > 0
            and (ref_now - float(existing_entry.fetched_at)) < 43200.0
        )
        if force_refresh:
            slices.append(("newest 24h", "last_24h", "", "", bool(has_24h_fresh)))
        elif not _covers_window("last_24h") or (
            existing_entry is not None and existing_entry.age_seconds(now=ref_now) >= 45.0
        ):
            slices.append(("newest 24h", "last_24h", "", "", bool(has_24h_fresh)))

        # Step 2: Walk backward through 30d cacheable milestones (3d, 7d, 14d, 30d)
        target_cache_secs = (
            MAX_ALERT_CACHE_SECONDS
            if beyond_30d or req_secs is None
            else min(MAX_ALERT_CACHE_SECONDS, float(req_secs))
        )
        checkpoints = (86400.0, 3 * 86400.0, 7 * 86400.0, 14 * 86400.0, MAX_ALERT_CACHE_SECONDS)
        prev_offset = 86400.0
        for cp in checkpoints[1:]:
            if prev_offset >= target_cache_secs - 1.0:
                break
            upper_offset = min(target_cache_secs, cp)
            chunk_start_ep = ref_now - upper_offset
            chunk_end_ep = ref_now - prev_offset + 60.0
            sf = _fmt_ep(chunk_start_ep)
            st = _fmt_ep(chunk_end_ep)
            if force_refresh or not _covers_window("custom", sf, st):
                days_lbl = max(1, int(round(upper_offset / 86400.0)))
                slices.append((f"last {days_lbl}d", "custom", sf, st, False))
            prev_offset = upper_offset

        # Step 3: If requested window goes >30d (60d / 90d / any), backfill transient window after 30d cache
        if beyond_30d:
            slices.append((f"{canon_tf}", canon_tf, date_from, date_to, False))

        return slices

    def get_live_refresh_status(self) -> dict[str, Any]:
        """Return a thread-safe snapshot of progressive queue live-refresh state."""
        with self._live_refresh_lock:
            snap = dict(self._live_refresh_state)
            snap["sources"] = {k: dict(v) for k, v in (self._live_refresh_state.get("sources") or {}).items()}
            return snap

    def _publish_live_refresh_progress(self) -> None:
        if self.shutdown_event.is_set() or self._cleaned_up:
            return
        self.sse_bus.publish("live_refresh_progress", self.get_live_refresh_status())

    def start_progressive_queue_refresh(
        self,
        *,
        sources: Sequence[str] | None = None,
        timeframe: str = "last_24h",
        date_from: str = "",
        date_to: str = "",
        force_refresh: bool = False,
        limit: int = 200,
    ) -> dict[str, Any]:
        """Run newest-first, older-later progressive background refresh across queue sources."""
        if self.shutdown_event.is_set() or self._cleaned_up or is_settings_locked():
            return self.get_live_refresh_status()

        canon_tf, cache_tf, clean_from, clean_to = resolve_queue_timeframe(
            timeframe, date_from=date_from, date_to=date_to
        )
        target_cache_keys = self._expand_api_sources_to_cache_keys(sources)
        if not target_cache_keys:
            return self.get_live_refresh_status()

        with self._live_refresh_lock:
            self._live_refresh_gen += 1
            job_id = self._live_refresh_gen
            src_states = {
                ck: {
                    "source": ck,
                    "status": "pending",
                    "stage": "newest",
                    "slices_done": 0,
                    "slices_total": 0,
                    "error": "",
                }
                for ck in target_cache_keys
            }
            self._live_refresh_state = {
                "active": True,
                "job_id": job_id,
                "timeframe": cache_tf,
                "stage": "newest",
                "stage_label": "Loading newest alerts first…",
                "total_sources": len(target_cache_keys),
                "completed_sources": 0,
                "recent_ready_sources": 0,
                "sources": src_states,
            }
        self._publish_live_refresh_progress()
        rt_ref = weakref.ref(self)

        def _is_stale_job(rt: Any) -> bool:
            if rt.shutdown_event.is_set() or rt._cleaned_up:
                return True
            with rt._live_refresh_lock:
                return bool(rt._live_refresh_gen != job_id)

        def _run_source_progressive(rt: Any, cache_key: str) -> None:
            try:
                rt._sync_hydrate_from_storage([cache_key], emit_sse=False)
                existing_entry = rt.alert_cache.get(cache_key)
                slices = rt._build_progressive_time_slices(
                    canon_tf,
                    date_from=clean_from,
                    date_to=clean_to,
                    force_refresh=force_refresh,
                    existing_entry=existing_entry,
                )
                with rt._live_refresh_lock:
                    if rt._live_refresh_gen != job_id:
                        return
                    st = rt._live_refresh_state["sources"].setdefault(cache_key, {})
                    st["slices_total"] = len(slices)
                    st["status"] = "running" if slices else "done"
                    if not slices:
                        rt._live_refresh_state["recent_ready_sources"] += 1
                        rt._live_refresh_state["completed_sources"] += 1

                if not slices:
                    rt._publish_live_refresh_progress()
                    return

                rt._publish_live_refresh_progress()
                recent_marked = False
                last_status = ""
                for idx, (lbl, s_tf, s_from, s_to, s_delta) in enumerate(slices):
                    if _is_stale_job(rt):
                        return
                    if (
                        not force_refresh
                        and is_uncacheable_beyond_30d(s_tf, date_from=s_from, date_to=s_to)
                        and rt.get_transient_live_items(cache_key, cache_tf, max_age_seconds=120.0) is not None
                    ):
                        with rt._live_refresh_lock:
                            if rt._live_refresh_gen != job_id:
                                return
                            rt._live_refresh_state["sources"][cache_key]["slices_done"] = idx + 1
                        continue
                    with rt._live_refresh_lock:
                        if rt._live_refresh_gen != job_id:
                            return
                        st = rt._live_refresh_state["sources"][cache_key]
                        st["stage"] = lbl
                        if idx > 0:
                            rt._live_refresh_state["stage"] = "backfill"
                            rt._live_refresh_state["stage_label"] = f"Live loading older alerts ({lbl})…"
                    rt._publish_live_refresh_progress()

                    src_limit = max(limit, 500) if s_tf == "custom" else limit
                    status = rt._run_with_distributed_lease(
                        cache_key,
                        limit=src_limit,
                        force_refresh=True if (force_refresh or s_tf == "custom" or s_delta) else False,
                        timeframe=s_tf,
                        date_from=s_from,
                        date_to=s_to,
                        wait_timeout=2.0,
                        delta_only=s_delta,
                    )
                    with rt._live_refresh_lock:
                        if rt._live_refresh_gen != job_id:
                            return
                        st = rt._live_refresh_state["sources"][cache_key]
                        st["slices_done"] = idx + 1
                        if status in ("error", "denied"):
                            err_obj = rt.get_source_errors().get(cache_key) or {}
                            st["error"] = str(err_obj.get("message") or status)
                        if not recent_marked:
                            recent_marked = True
                            rt._live_refresh_state["recent_ready_sources"] += 1
                    rt._publish_live_refresh_progress()
                    last_status = status
                    if status in ("unconfigured", "denied", "unavailable", "cancelled"):
                        break

                if last_status not in ("unconfigured", "denied", "unavailable", "cancelled") and not rt.shutdown_event.is_set():
                    with contextlib.suppress(Exception):
                        rt.hydrate_queue_notes(
                            sources=[cache_key],
                            sync_state=True,
                            force_all_notes=False,
                            min_interval_seconds=15.0,
                        )

                with rt._live_refresh_lock:
                    if rt._live_refresh_gen != job_id:
                        return
                    st = rt._live_refresh_state["sources"][cache_key]
                    if st.get("status") != "error":
                        st["status"] = "done"
                    rt._live_refresh_state["completed_sources"] += 1
                    if not recent_marked:
                        rt._live_refresh_state["recent_ready_sources"] += 1
                rt._publish_live_refresh_progress()
            except Exception as exc:
                logger.warning("Progressive refresh %s failed: %s", cache_key, exc)
                with rt._live_refresh_lock:
                    if rt._live_refresh_gen == job_id:
                        st = rt._live_refresh_state["sources"].setdefault(cache_key, {})
                        st["status"] = "error"
                        st["error"] = str(exc)
                        rt._live_refresh_state["completed_sources"] += 1
                rt._publish_live_refresh_progress()

        def _coordinator() -> None:
            rt = rt_ref()
            if rt is None or _is_stale_job(rt):
                return
            try:
                with ThreadPoolExecutor(
                    max_workers=min(4, max(1, len(target_cache_keys))),
                    thread_name_prefix="soclens-live-refresh",
                ) as pool:
                    futs = [pool.submit(_run_source_progressive, rt, ck) for ck in target_cache_keys]
                    for fut in futs:
                        with contextlib.suppress(Exception):
                            fut.result()
            finally:
                rt2 = rt_ref()
                if rt2 is not None:
                    with rt2._live_refresh_lock:
                        if rt2._live_refresh_gen == job_id:
                            rt2._live_refresh_state["active"] = False
                            rt2._live_refresh_state["stage"] = "done"
                            rt2._live_refresh_state["stage_label"] = ""
                    rt2._publish_live_refresh_progress()

        threading.Thread(
            target=_coordinator,
            name=f"soclens-live-refresh-coord-{job_id}",
            daemon=True,
        ).start()
        return self.get_live_refresh_status()

