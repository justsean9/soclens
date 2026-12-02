"""Thread-safe local disk, memory, and DB-backed AlertCacheStore."""

from __future__ import annotations

import json
import logging
import os
import tempfile
import threading
import time
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import TYPE_CHECKING, Any

from soclens.agent.audit import redact_sensitive_data
from soclens.events.cache_item_state import (
    build_cached_item_current_state,
    build_source_item_states,
    cached_item_id,
    item_state_key,
)
from soclens.events.cache_timeframes import (
    _SOURCE_REFRESH_ALIASES,
    ALL_CACHE_SOURCES,
    CACHE_SOURCE_RF_PLAYBOOK,
    MAX_ALERT_CACHE_SECONDS,
    AlertCacheEntry,
    _build_item_search_blob,
    canonical_timeframe_for_seconds,
    entry_covered_seconds,
    filter_items_within_max_age,
    normalize_covered_ranges,
    timeframe_window_seconds,
)
from soclens.platform.perf import fast_json_dumps, fast_json_loads

if TYPE_CHECKING:
    from soclens.storage_repos import StorageManager

logger = logging.getLogger("soclens.events")

def _atomic_write_text(path: Path, text: str, *, prefix: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        prefix=prefix,
        suffix=".tmp",
        dir=str(path.parent),
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _atomic_write_bytes(path: Path, data: bytes, *, prefix: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        prefix=prefix,
        suffix=".tmp",
        dir=str(path.parent),
    )
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


class AlertCacheStore:
    """Thread-safe local disk + memory cache for last-24h RF, Splunk ES, and S1 alerts."""

    def __init__(
        self,
        cache_dir: Path | str | None = None,
        *,
        load_on_init: bool = True,
        storage: StorageManager | None = None,
    ) -> None:
        # _lock protects only fast O(1) in-memory map/set accesses so UI reads never block on disk I/O.
        self._lock = threading.RLock()
        self._io_lock = threading.Lock()
        self._entries: dict[str, AlertCacheEntry] = {}
        self._images: dict[str, bytes] = {}
        self._prepared_images: dict[str, dict[str, Any]] = {}
        self._unavailable_images: set[str] = set()
        self._cache_dir: Path | None = Path(cache_dir) if cache_dir is not None else None
        self._storage: StorageManager | None = storage
        if load_on_init:
            if self._cache_dir is not None:
                self.load_from_disk()
            if self._storage is not None:
                self._load_from_storage_sources()

    @property
    def cache_dir(self) -> Path | None:
        return self._cache_dir

    @property
    def storage(self) -> StorageManager | None:
        return self._storage

    @staticmethod
    def _storage_scope_key(storage: StorageManager | None) -> tuple[str, str] | None:
        if storage is None:
            return None
        cfg = getattr(storage, "config", None)
        return (
            str(getattr(cfg, "dsn", "") or ""),
            str(getattr(cfg, "profile_name", "default") or "default").strip() or "default",
        )

    def rebind_storage(self, storage: StorageManager | None) -> None:
        """Thread-safely rebind the backing ``StorageManager`` and warm missing snapshots."""
        next_key = self._storage_scope_key(storage)
        with self._io_lock:
            with self._lock:
                prev_key = getattr(self, "_bound_storage_key", self._storage_scope_key(self._storage))
                self._storage = storage
                self._bound_storage_key = next_key
                if storage is not None and prev_key != next_key:
                    self._entries.clear()
                    self._images.clear()
                    self._prepared_images.clear()
                    self._unavailable_images.clear()
        if storage is not None:
            self._load_from_storage_sources()

    def _load_from_storage_sources(
        self,
        sources: Sequence[str] | None = None,
    ) -> list[str]:
        stor = self._storage
        if stor is None:
            return []
        target_sources = tuple(sources) if sources is not None else ALL_CACHE_SOURCES
        list_versions_fn = getattr(stor, "list_alert_snapshot_versions", None)
        get_multi_fn = getattr(stor, "get_alerts_snapshots", None)
        stale_sources: list[str] = list(target_sources)
        if callable(list_versions_fn):
            try:
                versions = list_versions_fn(target_sources)
                if isinstance(versions, Mapping):
                    need_fetch: list[str] = []
                    with self._lock:
                        for src in target_sources:
                            ver = versions.get(src)
                            if not isinstance(ver, Mapping):
                                continue
                            db_fetched = float(ver.get("fetched_at") or 0.0)
                            db_tf = str(ver.get("timeframe") or "last_24h").strip() or "last_24h"
                            existing = self._entries.get(src)
                            if (
                                existing is None
                                or db_fetched > (existing.fetched_at + 1e-6)
                                or (db_tf != existing.timeframe and db_fetched >= existing.fetched_at)
                            ):
                                need_fetch.append(src)
                    stale_sources = need_fetch
                    if not stale_sources:
                        return []
            except Exception as exc:
                logger.debug("Snapshot version check fell back to full read: %s", exc)

        snaps_by_source: dict[str, dict[str, Any]] = {}
        if callable(get_multi_fn):
            try:
                fetched_map = get_multi_fn(stale_sources)
                if isinstance(fetched_map, Mapping):
                    snaps_by_source = {
                        str(k): dict(v)
                        for k, v in fetched_map.items()
                        if isinstance(v, Mapping)
                    }
            except Exception as exc:
                logger.debug("Batch snapshot read fell back to per-source reads: %s", exc)
                snaps_by_source = {}

        loaded: list[str] = []
        for source in stale_sources:
            snap = snaps_by_source.get(source)
            if snap is None and not snaps_by_source:
                try:
                    snap = stor.get_alerts_snapshot(source)
                except Exception as exc:
                    logger.debug("Skipping unreadable storage alert snapshot %s: %s", source, exc)
                    continue
            if not isinstance(snap, Mapping):
                continue
            entry = AlertCacheEntry.from_payload(snap, fallback_source=source)
            if entry is None:
                continue
            updated = False
            with self._lock:
                existing = self._entries.get(source)
                if (
                    existing is None
                    or entry.fetched_at > (existing.fetched_at + 1e-6)
                    or (entry.timeframe != existing.timeframe and entry.fetched_at >= existing.fetched_at)
                    or (entry_covered_seconds(entry) > entry_covered_seconds(existing) and entry.fetched_at >= existing.fetched_at)
                ):
                    self._entries[source] = entry
                    loaded.append(source)
                    updated = True
            if updated:
                path = self._entry_path(entry.source)
                if path is not None:
                    try:
                        safe_payload = redact_sensitive_data(entry.to_payload())
                        serialized = json.dumps(safe_payload, ensure_ascii=False, default=str)
                        with self._io_lock:
                            _atomic_write_text(path, serialized, prefix=f".{entry.source}.")
                    except Exception as exc:
                        logger.debug("Failed to persist hydrated alert cache %s: %s", entry.source, exc)
        return loaded

    def refresh_from_storage(self, sources: Sequence[str] | None = None) -> list[str]:
        """Hydrate newer alert snapshots from the backing ``StorageManager``."""
        return self._load_from_storage_sources(sources)

    def rebind_cache_dir(self, cache_dir: Path | str | None) -> None:
        """Thread-safely rebind cache directory and reset stale in-memory entries."""
        new_dir = Path(cache_dir) if cache_dir is not None else None
        with self._io_lock:
            with self._lock:
                self._cache_dir = new_dir
                self._entries.clear()
                self._images.clear()
                self._prepared_images.clear()
                self._unavailable_images.clear()
        if new_dir is not None and new_dir.is_dir():
            self.load_from_disk_sources()
        if self._storage is not None:
            self._load_from_storage_sources()

    def _entry_path(self, source: str) -> Path | None:
        if self._cache_dir is None:
            return None
        safe_name = "".join(ch if ch.isalnum() or ch in ("_", "-") else "_" for ch in source)
        return self._cache_dir / f"{safe_name}.json"

    def _unavailable_images_path(self) -> Path | None:
        if self._cache_dir is None:
            return None
        return self._cache_dir / "unavailable_images.json"

    def load_from_disk_sources(self) -> list[str]:
        """Warm in-memory entries from disk without holding the memory lock during I/O."""
        if self._cache_dir is None or not self._cache_dir.is_dir():
            return []

        unavail_path = self._unavailable_images_path()
        if unavail_path is not None and unavail_path.is_file():
            try:
                raw_unavail = json.loads(unavail_path.read_text(encoding="utf-8"))
                if isinstance(raw_unavail, list):
                    loaded_unavail = {str(x) for x in raw_unavail if str(x).strip()}
                    if loaded_unavail:
                        with self._lock:
                            self._unavailable_images.update(loaded_unavail)
            except Exception as exc:
                logger.debug("Skipping unreadable unavailable_images cache %s: %s", unavail_path, exc)

        loaded_sources: list[str] = []
        for source in ALL_CACHE_SOURCES:
            path = self._entry_path(source)
            if path is None or not path.is_file():
                continue
            try:
                raw = fast_json_loads(path.read_bytes())
                if not isinstance(raw, Mapping):
                    continue
                entry = AlertCacheEntry.from_payload(raw, fallback_source=source)
                if entry is not None:
                    with self._lock:
                        existing = self._entries.get(source)
                        if existing is None or entry.fetched_at > existing.fetched_at:
                            self._entries[source] = entry
                            loaded_sources.append(source)
            except Exception as exc:
                logger.debug("Skipping unreadable alert cache file %s: %s", path, exc)
        return loaded_sources

    def load_from_disk(self) -> int:
        """Warm in-memory entries from any existing local cache files."""
        return len(self.load_from_disk_sources())

    def peek(
        self,
        source: str,
        *,
        max_age_seconds: float | None = None,
    ) -> AlertCacheEntry | None:
        """Return a read-only reference to the cached entry for ``source`` without cloning items."""
        with self._lock:
            entry = self._entries.get(source)
        if entry is None:
            return None
        if max_age_seconds is not None and entry.age_seconds() > max_age_seconds:
            return None
        return entry

    def get_meta(self, source: str) -> dict[str, Any]:
        """Return a shallow copy of ``entry.meta`` for ``source`` without cloning items."""
        with self._lock:
            entry = self._entries.get(source)
            return dict(entry.meta) if entry is not None else {}

    def get(
        self,
        source: str,
        *,
        max_age_seconds: float | None = None,
    ) -> AlertCacheEntry | None:
        """Return a shallow copy of the cached entry for ``source`` if present and fresh."""
        with self._lock:
            entry = self._entries.get(source)
        if entry is None:
            return None
        if max_age_seconds is not None and entry.age_seconds() > max_age_seconds:
            return None
        return AlertCacheEntry(
            source=entry.source,
            items=[dict(it) for it in entry.items],
            fetched_at=entry.fetched_at,
            timeframe=entry.timeframe,
            meta=dict(entry.meta),
            _precomputed_blobs=entry.search_blobs,
        )

    def put(
        self,
        source: str,
        items: Sequence[Mapping[str, Any]],
        *,
        timeframe: str = "last_24h",
        meta: Mapping[str, Any] | None = None,
        fetched_at: float | None = None,
        changed_ids: Sequence[str] | set[str] | None = None,
    ) -> AlertCacheEntry:
        """Store ``items`` (capped at 30d max age) in memory and persist to disk/DB."""
        ts = time.time() if fetched_at is None else float(fetched_at)
        bounded_items = filter_items_within_max_age(
            items, max_age_seconds=MAX_ALERT_CACHE_SECONDS, now=ts
        )
        eff_meta: dict[str, Any] = dict(meta) if meta else {}
        if "covered_seconds" in eff_meta and eff_meta["covered_seconds"] is not None:
            try:
                cov = min(float(eff_meta["covered_seconds"]), MAX_ALERT_CACHE_SECONDS)
                if cov > 0:
                    eff_meta["covered_seconds"] = cov
                    eff_meta.setdefault("covered_timeframe", canonical_timeframe_for_seconds(cov))
            except (TypeError, ValueError):
                pass
        else:
            tf_secs = timeframe_window_seconds(timeframe)
            if tf_secs is not None and tf_secs > 0:
                cov = min(tf_secs, MAX_ALERT_CACHE_SECONDS)
                eff_meta["covered_seconds"] = cov
                eff_meta.setdefault("covered_timeframe", canonical_timeframe_for_seconds(cov))
        if "covered_ranges" in eff_meta:
            eff_meta["covered_ranges"] = normalize_covered_ranges(
                eff_meta["covered_ranges"],
                min_epoch=ts - MAX_ALERT_CACHE_SECONDS,
                max_epoch=ts,
            )
        eff_timeframe = str(eff_meta.get("covered_timeframe") or timeframe or "last_24h").strip() or "last_24h"
        eff_tf_secs = timeframe_window_seconds(eff_timeframe)
        if eff_tf_secs is not None and eff_tf_secs > MAX_ALERT_CACHE_SECONDS:
            eff_timeframe = "last_30d"
        entry = AlertCacheEntry(
            source=source,
            items=bounded_items,
            fetched_at=ts,
            timeframe=eff_timeframe,
            meta=eff_meta,
        )
        with self._lock:
            self._entries[source] = entry
        self._persist_entry(entry, changed_ids=changed_ids)
        return entry

    @staticmethod
    def _item_matches_id(item: Mapping[str, Any], clean_id: str) -> bool:
        if any(
            str(item.get(k) or "").strip() == clean_id
            for k in ("id", "event_id", "playbook_alert_id", "alert_id", "finding_id")
        ):
            return True
        for sub_key, nested_id_key in (("alertInfo", "alertId"), ("threatInfo", "threatId")):
            sub = item.get(sub_key)
            if isinstance(sub, Mapping) and str(sub.get(nested_id_key) or "").strip() == clean_id:
                return True
        return False

    @classmethod
    def _matching_item_indices(
        cls,
        items: Sequence[Mapping[str, Any]],
        clean_id: str,
        clean_inst: str,
    ) -> set[int]:
        """Return matching item indices honoring optional ``instance_id`` disambiguation."""
        has_exact = False
        if clean_inst:
            for it in items:
                if not cls._item_matches_id(it, clean_id):
                    continue
                it_inst = str(it.get("_instance_id") or "").strip()
                if it_inst == clean_inst or (clean_inst == "primary" and not it_inst):
                    has_exact = True
                    break
        matched: set[int] = set()
        for idx, it in enumerate(items):
            if not cls._item_matches_id(it, clean_id):
                continue
            if clean_inst:
                it_inst = str(it.get("_instance_id") or "").strip()
                if it_inst:
                    if it_inst != clean_inst:
                        continue
                elif has_exact and clean_inst != "primary":
                    continue
            matched.add(idx)
        return matched

    def _serialize_entry_for_disk(self, updated_entry: AlertCacheEntry) -> tuple[Path | None, dict[str, Any] | None]:
        """Serialize a cache entry payload inside ``_lock`` before disk/DB persistence."""
        path = self._entry_path(updated_entry.source)
        if path is None:
            return None, None
        raw_payload = redact_sensitive_data(updated_entry.to_payload())
        payload = (
            dict(raw_payload)
            if isinstance(raw_payload, Mapping)
            else updated_entry.to_payload()
        )
        return path, payload

    def _write_entry_to_disk_and_storage(
        self,
        updated_entry: AlertCacheEntry,
        *,
        path: Path | None,
        payload: Mapping[str, Any] | None,
        changed_ids: Sequence[str] | set[str] | None = None,
    ) -> None:
        """Persist serialized cache entry to disk and SQLite/Postgres storage outside ``_lock``."""
        if path is not None and payload is not None:
            try:
                serialized = fast_json_dumps(payload)
                with self._io_lock:
                    _atomic_write_text(path, serialized, prefix=f".{updated_entry.source}.")
            except Exception as exc:
                logger.debug("Failed to persist alert cache %s: %s", updated_entry.source, exc)
        stor = self._storage
        if stor is not None:
            try:
                try:
                    stor.upsert_alerts_snapshot(
                        updated_entry.source,
                        updated_entry.items,
                        timeframe=updated_entry.timeframe,
                        meta=updated_entry.meta,
                        fetched_at=updated_entry.fetched_at,
                        changed_ids=changed_ids,
                    )
                except TypeError:
                    stor.upsert_alerts_snapshot(
                        updated_entry.source,
                        updated_entry.items,
                        timeframe=updated_entry.timeframe,
                        meta=updated_entry.meta,
                        fetched_at=updated_entry.fetched_at,
                    )
            except Exception as exc:
                logger.debug("Failed to persist alert cache %s to storage: %s", updated_entry.source, exc)

    def update_cached_item(
        self,
        source: str,
        item_id: str,
        *,
        item_updates: Mapping[str, Any] | None = None,
        detail: dict[str, Any] | None = None,
        instance_id: str | None = None,
    ) -> bool:
        """Update a single cached item and/or its detail record in memory and on disk."""
        clean_id = str(item_id or "").strip()
        if not clean_id:
            return False
        clean_inst = str(instance_id or "").strip()
        updated_entry: AlertCacheEntry | None = None
        with self._lock:
            entry = self._entries.get(source)
            if entry is None:
                return False
            matched_idxs = self._matching_item_indices(entry.items, clean_id, clean_inst)
            updated_items = [dict(it) for it in entry.items]
            if not matched_idxs and detail is None:
                return False
            for idx in matched_idxs:
                if item_updates:
                    updated_items[idx].update(item_updates)
            updated_meta = dict(entry.meta)
            if detail is not None:
                raw_details = updated_meta.get("details")
                details_map = dict(raw_details) if isinstance(raw_details, Mapping) else {}
                details_map[clean_id] = dict(detail)
                updated_meta["details"] = details_map
            now_ts = time.time()
            raw_states = updated_meta.get("item_states")
            states_map = dict(raw_states) if isinstance(raw_states, Mapping) else {}
            dc_val = updated_meta.get("details")
            details_cur: Mapping[str, Any] = dc_val if isinstance(dc_val, Mapping) else {}
            notes_updated = detail is not None or (
                isinstance(item_updates, Mapping) and "notes" in item_updates
            )
            for idx in matched_idxs:
                it = updated_items[idx]
                it_inst = str(it.get("_instance_id") or "").strip() or "primary"
                skey = item_state_key(cached_item_id(it) or clean_id, it_inst)
                item_det = details_cur.get(clean_id)
                states_map[skey] = build_cached_item_current_state(
                    it,
                    source=source,
                    detail=item_det if isinstance(item_det, Mapping) else None,
                    state_synced_at=now_ts,
                    notes_synced_at=now_ts if notes_updated else None,
                    prev_state=states_map.get(skey) if isinstance(states_map.get(skey), Mapping) else None,
                )
            if states_map:
                updated_meta["item_states"] = states_map
            next_blobs: tuple[str, ...] | None = None
            if len(entry.search_blobs) == len(updated_items):
                blob_list = list(entry.search_blobs)
                for idx in matched_idxs:
                    blob_list[idx] = _build_item_search_blob(updated_items[idx])
                next_blobs = tuple(blob_list)
            updated_entry = AlertCacheEntry(
                source=entry.source,
                items=updated_items,
                fetched_at=max(entry.fetched_at, now_ts),
                timeframe=entry.timeframe,
                meta=updated_meta,
                _precomputed_blobs=next_blobs,
            )
            self._entries[source] = updated_entry
        path, payload = self._serialize_entry_for_disk(updated_entry)
        self._write_entry_to_disk_and_storage(
            updated_entry, path=path, payload=payload, changed_ids={clean_id}
        )
        return True

    def get_item_current_states(self, source: str) -> dict[str, dict[str, Any]]:
        """Return current normalized states keyed by instance-aware ID for ``source``."""
        with self._lock:
            entry = self._entries.get(source)
            if entry is None:
                return {}
            details = entry.meta.get("details") if isinstance(entry.meta, Mapping) else {}
            prev_states = entry.meta.get("item_states") if isinstance(entry.meta, Mapping) else {}
            return build_source_item_states(
                source,
                entry.items,
                details=details if isinstance(details, Mapping) else None,
                prev_states=prev_states if isinstance(prev_states, Mapping) else None,
            )

    def update_cached_items_batch(
        self,
        source: str,
        updates: Sequence[Mapping[str, Any]],
        *,
        extra_meta: Mapping[str, Any] | None = None,
        touch_fetched_at: bool = True,
    ) -> int:
        """Apply multiple item/detail updates atomically in one persistence cycle."""
        if not updates and not extra_meta:
            return 0
        updated_count = 0
        dirty_idxs: set[int] = set()
        touched_ids: set[str] = set()
        updated_entry: AlertCacheEntry | None = None
        with self._lock:
            entry = self._entries.get(source)
            if entry is None:
                return 0
            now_ts = time.time()
            updated_items = [dict(it) for it in entry.items]
            updated_meta = dict(entry.meta)
            raw_det_b = updated_meta.get("details")
            details_map: dict[str, Any] = dict(raw_det_b) if isinstance(raw_det_b, Mapping) else {}
            raw_st_b = updated_meta.get("item_states")
            states_map: dict[str, Any] = dict(raw_st_b) if isinstance(raw_st_b, Mapping) else {}
            for upd in updates:
                clean_id = str(upd.get("item_id") or "").strip()
                if not clean_id:
                    continue
                clean_inst = str(upd.get("instance_id") or "").strip()
                item_updates = upd.get("item_updates")
                detail = upd.get("detail")
                clear_detail = bool(upd.get("clear_detail"))
                matched_idxs = self._matching_item_indices(updated_items, clean_id, clean_inst)
                for idx in matched_idxs:
                    copy_it = dict(updated_items[idx])
                    if isinstance(item_updates, Mapping) and item_updates:
                        copy_it.update(item_updates)
                    updated_items[idx] = copy_it
                    dirty_idxs.add(idx)
                    it_inst = str(copy_it.get("_instance_id") or "").strip() or "primary"
                    skey = item_state_key(cached_item_id(copy_it) or clean_id, it_inst)
                    if clear_detail:
                        details_map.pop(clean_id, None)
                    elif isinstance(detail, Mapping):
                        details_map[clean_id] = dict(detail)
                    item_det = details_map.get(clean_id)
                    notes_touched = bool(upd.get("notes_synced")) or (
                        isinstance(item_updates, Mapping) and "notes" in item_updates
                    )
                    states_map[skey] = build_cached_item_current_state(
                        copy_it,
                        source=source,
                        detail=item_det if isinstance(item_det, Mapping) else None,
                        state_synced_at=now_ts,
                        notes_synced_at=now_ts if notes_touched else None,
                        prev_state=(
                            states_map.get(skey)
                            if isinstance(states_map.get(skey), Mapping)
                            else None
                        ),
                    )
                if matched_idxs:
                    updated_count += 1
                    touched_ids.add(clean_id)
                elif isinstance(detail, Mapping):
                    details_map[clean_id] = dict(detail)
                    updated_count += 1
                    touched_ids.add(clean_id)

            if updated_count == 0 and not extra_meta:
                return 0
            if details_map:
                updated_meta["details"] = details_map
            if states_map:
                updated_meta["item_states"] = states_map
            if isinstance(extra_meta, Mapping) and extra_meta:
                for mk, mv in extra_meta.items():
                    if mk in ("details", "item_states"):
                        continue
                    updated_meta[mk] = mv
            next_blobs: tuple[str, ...] | None = None
            if len(entry.search_blobs) == len(updated_items):
                blob_list = list(entry.search_blobs)
                for idx in dirty_idxs:
                    blob_list[idx] = _build_item_search_blob(updated_items[idx])
                next_blobs = tuple(blob_list)
            updated_entry = AlertCacheEntry(
                source=entry.source,
                items=updated_items,
                fetched_at=max(entry.fetched_at, now_ts) if touch_fetched_at else entry.fetched_at,
                timeframe=entry.timeframe,
                meta=updated_meta,
                _precomputed_blobs=next_blobs,
            )
            self._entries[source] = updated_entry
        path, payload = self._serialize_entry_for_disk(updated_entry)
        self._write_entry_to_disk_and_storage(
            updated_entry, path=path, payload=payload, changed_ids=touched_ids
        )
        return updated_count

    def _persist_entry(
        self,
        entry: AlertCacheEntry,
        *,
        changed_ids: Sequence[str] | set[str] | None = None,
    ) -> None:
        path = self._entry_path(entry.source)
        if path is not None:
            try:
                safe_payload = redact_sensitive_data(entry.to_payload())
                serialized = json.dumps(safe_payload, ensure_ascii=False, default=str)
                with self._io_lock:
                    _atomic_write_text(path, serialized, prefix=f".{entry.source}.")
            except Exception as exc:
                logger.debug("Failed to persist alert cache %s: %s", entry.source, exc)
        stor = self._storage
        if stor is not None:
            try:
                try:
                    stor.upsert_alerts_snapshot(
                        entry.source,
                        entry.items,
                        timeframe=entry.timeframe,
                        meta=entry.meta,
                        fetched_at=entry.fetched_at,
                        changed_ids=changed_ids,
                    )
                except TypeError:
                    stor.upsert_alerts_snapshot(
                        entry.source,
                        entry.items,
                        timeframe=entry.timeframe,
                        meta=entry.meta,
                        fetched_at=entry.fetched_at,
                    )
            except Exception as exc:
                logger.debug("Failed to persist alert cache %s to storage: %s", entry.source, exc)

    def is_stale(self, source: str, max_age_seconds: float) -> bool:
        """Return True if ``source`` is absent or older than ``max_age_seconds``."""
        with self._lock:
            entry = self._entries.get(source)
        if entry is None:
            return True
        return entry.age_seconds() >= max_age_seconds

    def _image_path(self, image_key: str) -> Path | None:
        if self._cache_dir is None:
            return None
        safe_name = "".join(ch if ch.isalnum() or ch in ("_", "-") else "_" for ch in image_key)
        return self._cache_dir / "images" / f"{safe_name[:120]}.bin"

    def put_image_bytes(self, image_key: str, data: bytes) -> None:
        """Cache raw screenshot bytes in memory and on disk."""
        if not image_key or not data:
            return
        payload = bytes(data)
        with self._lock:
            self._images[image_key] = payload
            was_unavail = image_key in self._unavailable_images
            if was_unavail:
                self._unavailable_images.discard(image_key)
                unavail_snapshot = sorted(self._unavailable_images)
            else:
                unavail_snapshot = None
        path = self._image_path(image_key)
        if path is not None:
            try:
                with self._io_lock:
                    _atomic_write_bytes(path, payload, prefix=".img.")
            except Exception as exc:
                logger.debug("Failed to persist cached image %s: %s", image_key, exc)
        if unavail_snapshot is not None:
            self._persist_unavailable_images(unavail_snapshot)

    def get_image_bytes(self, image_key: str) -> bytes | None:
        """Return cached screenshot bytes from memory or disk if available."""
        if not image_key:
            return None
        with self._lock:
            mem = self._images.get(image_key)
        if mem is not None:
            return mem
        path = self._image_path(image_key)
        if path is not None and path.is_file():
            try:
                data = path.read_bytes()
                if data:
                    with self._lock:
                        self._images.setdefault(image_key, data)
                    return data
            except OSError:
                pass
        return None

    def put_prepared_image(self, image_key: str, prepared: Mapping[str, Any]) -> None:
        """Store pre-decoded/cropped/blurred screenshot data in memory for instant UI hydration."""
        if not image_key or not prepared:
            return
        entry = dict(prepared)
        with self._lock:
            self._prepared_images[image_key] = entry

    def get_prepared_image(self, image_key: str) -> dict[str, Any] | None:
        """Return memory-only prepared screenshot dict (O(1), never touches disk)."""
        if not image_key:
            return None
        with self._lock:
            entry = self._prepared_images.get(image_key)
        return dict(entry) if entry is not None else None

    def _persist_unavailable_images(self, keys: list[str]) -> None:
        path = self._unavailable_images_path()
        if path is None:
            return
        try:
            serialized = json.dumps(keys, ensure_ascii=False)
            with self._io_lock:
                _atomic_write_text(path, serialized, prefix=".unavail_imgs.")
        except Exception as exc:
            logger.debug("Failed to persist unavailable images cache: %s", exc)

    def mark_image_unavailable(self, image_key: str) -> None:
        """Record an image key that returned HTTP 404 so background preload skips retrying it."""
        if not image_key:
            return
        with self._lock:
            if image_key in self._unavailable_images:
                return
            self._unavailable_images.add(image_key)
            snapshot = sorted(self._unavailable_images)
        self._persist_unavailable_images(snapshot)

    def is_image_unavailable(self, image_key: str) -> bool:
        """Return True if ``image_key`` was previously recorded as unavailable (404)."""
        if not image_key:
            return False
        with self._lock:
            return image_key in self._unavailable_images

    def clear(self, source: str | None = None) -> None:
        """Clear one source (or UI alias such as ``splunk_es``, ``s1``, ``rf``) or all sources."""
        resolved_targets: list[str] | None = None
        if source is not None:
            norm = str(source).strip().lower()
            matched = [
                canonical
                for canonical, aliases in _SOURCE_REFRESH_ALIASES.items()
                if norm == canonical.lower() or norm in aliases
            ]
            resolved_targets = matched if matched else [source]
        with self._lock:
            targets = resolved_targets if resolved_targets is not None else list(self._entries.keys())
            for key in targets:
                self._entries.pop(key, None)
            clear_images = source is None or CACHE_SOURCE_RF_PLAYBOOK in targets
            if clear_images:
                self._prepared_images.clear()
                self._images.clear()
                self._unavailable_images.clear()
        with self._io_lock:
            for key in targets:
                path = self._entry_path(key)
                if path is not None and path.is_file():
                    try:
                        path.unlink()
                    except OSError:
                        pass
            if clear_images:
                unavail_path = self._unavailable_images_path()
                if unavail_path is not None and unavail_path.is_file():
                    try:
                        unavail_path.unlink()
                    except OSError:
                        pass
        stor = self._storage
        if stor is not None:
            try:
                if resolved_targets is None:
                    stor.delete_alerts_snapshot(None)
                else:
                    for key in resolved_targets:
                        stor.delete_alerts_snapshot(key)
            except Exception as exc:
                logger.debug("Failed to clear alert snapshot %s from storage: %s", source, exc)
