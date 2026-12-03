"""Adaptive windowed search slicer for Splunk SPL and SentinelOne Deep Visibility."""

from __future__ import annotations

import threading
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import UTC, datetime
from typing import Any

from tenacity import retry, retry_if_exception_type, stop_after_attempt, wait_exponential_jitter

MAX_ALLOWED_SLICES: int = 40
DEFAULT_SLICE_CONCURRENCY: int = 3
_REL_TIME_RE_UNITS = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}


def parse_relative_or_epoch(raw: str | float | int | None, *, now_epoch: float | None = None) -> float:
    """Convert Splunk relative time (e.g. ``-60m``, ``now``) or ISO/epoch into UTC epoch seconds."""
    now = now_epoch if now_epoch is not None else time.time()
    if raw is None:
        return now
    if isinstance(raw, (int, float)) and not isinstance(raw, bool):
        return float(raw)
    clean = str(raw).strip().lower()
    if not clean or clean == "now":
        return now
    if clean.startswith("-") and len(clean) >= 3 and clean[-1] in _REL_TIME_RE_UNITS and clean[1:-1].isdigit():
        return now - int(clean[1:-1]) * _REL_TIME_RE_UNITS[clean[-1]]
    try:
        return float(clean)
    except ValueError:
        pass
    try:
        iso = clean[:-1] + "+00:00" if clean.endswith("z") else clean
        dt = datetime.fromisoformat(iso)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=UTC)
        return dt.timestamp()
    except ValueError:
        return now


def compute_time_slices(
    earliest_epoch: float,
    latest_epoch: float,
    *,
    slice_seconds: int | None = None,
    max_slices: int = MAX_ALLOWED_SLICES,
) -> list[tuple[float, float]]:
    """Partition ``[earliest_epoch, latest_epoch]`` into bounded sub-windows."""
    cap = max(1, min(int(max_slices or MAX_ALLOWED_SLICES), MAX_ALLOWED_SLICES))
    span = max(1.0, float(latest_epoch) - float(earliest_epoch))
    step = float(slice_seconds) if slice_seconds and slice_seconds > 0 else max(30.0, span / min(cap, 12))
    slices: list[tuple[float, float]] = []
    cur = float(earliest_epoch)
    while cur < float(latest_epoch) and len(slices) < cap:
        nxt = min(float(latest_epoch), cur + step)
        slices.append((cur, nxt))
        cur = nxt
    if not slices:
        slices.append((float(earliest_epoch), float(latest_epoch)))
    return slices


class _TransientSearchError(RuntimeError):
    """Transient HTTP 429/503 error eligible for jittered tenacity retry."""


def run_windowed_splunk_search(
    client: Any,
    spl: str,
    *,
    earliest: str = "-24h",
    latest: str = "now",
    app: str | None = None,
    count: int = 50,
    timeout: int = 120,
    slice_seconds: int | None = None,
    max_slices: int = MAX_ALLOWED_SLICES,
    max_concurrency: int = DEFAULT_SLICE_CONCURRENCY,
    stop_on_first_results: int | None = None,
    stop_event: threading.Event | None = None,
    is_killed_fn: Callable[[], bool] | None = None,
    progress_callback: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    """Execute a Splunk SPL search across bounded time slices with kill-switch & SID abort."""
    now = time.time()
    e_ep = parse_relative_or_epoch(earliest, now_epoch=now)
    l_ep = parse_relative_or_epoch(latest, now_epoch=now)
    if l_ep <= e_ep:
        e_ep = l_ep - 3600.0
    slices = compute_time_slices(e_ep, l_ep, slice_seconds=slice_seconds, max_slices=max_slices)
    eff_slice_sec = round((l_ep - e_ep) / max(1, len(slices)), 2)

    active_sids_lock = threading.Lock()
    active_sids: set[str] = set()
    abort_event = threading.Event()

    def _is_aborted() -> bool:
        if abort_event.is_set():
            return True
        if stop_event is not None and stop_event.is_set():
            return True
        if is_killed_fn is not None and is_killed_fn():
            return True
        return False

    def _cancel_active_sids() -> None:
        with active_sids_lock:
            sids = list(active_sids)
        cancel_fn = getattr(client, "cancel_job", None)
        if callable(cancel_fn):
            for sid in sids:
                try:
                    cancel_fn(sid)
                except Exception:
                    pass

    @retry(
        retry=retry_if_exception_type(_TransientSearchError),
        wait=wait_exponential_jitter(initial=0.25, max=2.0),
        stop=stop_after_attempt(3),
        reraise=True,
    )
    def _exec_one_slice(idx: int, s_start: float, s_end: float) -> dict[str, Any]:
        if _is_aborted():
            return {"status": "cancelled", "results": [], "scan_count": 0, "event_count": 0}
        res = client.run_search(
            spl,
            earliest=str(int(s_start)),
            latest=str(int(s_end)),
            app=app,
            count=count,
            timeout=min(timeout, 60),
        )
        if isinstance(res, dict):
            sid = str(res.get("sid") or "").strip()
            if sid:
                with active_sids_lock:
                    active_sids.add(sid)
            err_txt = str(res.get("error") or "")
            if res.get("status") == "error" and ("429" in err_txt or "503" in err_txt):
                raise _TransientSearchError(err_txt)
        return res if isinstance(res, dict) else {"status": "success", "results": []}

    merged_results: list[dict[str, Any]] = []
    total_scan = 0
    total_events = 0
    completed = 0
    t0 = time.monotonic()

    with ThreadPoolExecutor(max_workers=max(1, min(int(max_concurrency), 4))) as pool:
        futures = {
            pool.submit(_exec_one_slice, idx, s0, s1): idx
            for idx, (s0, s1) in enumerate(slices, 1)
        }
        for fut in as_completed(futures):
            if _is_aborted():
                abort_event.set()
                _cancel_active_sids()
                break
            try:
                part = fut.result()
            except Exception as exc:
                part = {"status": "error", "error": str(exc), "results": []}
            completed += 1
            if progress_callback is not None:
                try:
                    progress_callback(f"Windowed Splunk slice {completed}/{len(slices)} completed…")
                except Exception:
                    pass
            rows = part.get("results") or []
            if isinstance(rows, list):
                merged_results.extend(r for r in rows if isinstance(r, dict))
            total_scan += int(part.get("scan_count") or 0)
            total_events += int(part.get("event_count") or len(rows))
            if stop_on_first_results is not None and len(merged_results) >= int(stop_on_first_results):
                abort_event.set()
                _cancel_active_sids()
                break

    if (stop_event is not None and stop_event.is_set()) or (is_killed_fn is not None and is_killed_fn()):
        _cancel_active_sids()
        return {
            "ok": False,
            "status": "cancelled",
            "strategy": "windowed_slices",
            "slice_count": completed,
            "slice_seconds": eff_slice_sec,
            "window_seconds": l_ep - e_ep,
            "results": merged_results[:count],
            "error": "Windowed search cancelled by stop_event or AI kill switch.",
        }

    return {
        "ok": True,
        "status": "success",
        "strategy": "windowed_slices",
        "slice_count": len(slices),
        "completed_slices": completed,
        "slice_seconds": eff_slice_sec,
        "window_seconds": l_ep - e_ep,
        "duration_ms": round((time.monotonic() - t0) * 1000.0, 2),
        "scan_count": total_scan,
        "event_count": total_events,
        "result_count": len(merged_results[:count]),
        "results": merged_results[:count],
    }


def run_chunked_s1_dv_query(
    client: Any,
    query: str,
    *,
    from_iso: str | None = None,
    to_iso: str | None = None,
    limit: int = 100,
    slice_seconds: int = 3600,
    stop_event: threading.Event | None = None,
) -> dict[str, Any]:
    """Chunk SentinelOne Deep Visibility queries across bounded time slices with tenacity."""
    now = time.time()
    e_ep = parse_relative_or_epoch(from_iso, now_epoch=now) if from_iso else (now - 86400.0)
    l_ep = parse_relative_or_epoch(to_iso, now_epoch=now) if to_iso else now
    slices = compute_time_slices(e_ep, l_ep, slice_seconds=slice_seconds, max_slices=24)

    @retry(
        retry=retry_if_exception_type(_TransientSearchError),
        wait=wait_exponential_jitter(initial=0.25, max=2.0),
        stop=stop_after_attempt(3),
        reraise=True,
    )
    def _run_chunk(c0: float, c1: float) -> Any:
        f_str = datetime.fromtimestamp(c0, tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        t_str = datetime.fromtimestamp(c1, tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        return client.run_deep_visibility_query(query, from_date=f_str, to_date=t_str, limit=limit)

    all_events: list[Any] = []
    for c0, c1 in slices:
        if stop_event is not None and stop_event.is_set():
            break
        res = _run_chunk(c0, c1)
        if isinstance(res, dict):
            all_events.extend(res.get("events") or res.get("results") or res.get("data") or [])
        elif isinstance(res, list):
            all_events.extend(res)
        if len(all_events) >= limit:
            break
    return {"ok": True, "strategy": "windowed_slices", "slice_count": len(slices), "events": all_events[:limit]}
