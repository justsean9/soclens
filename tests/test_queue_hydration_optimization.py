"""Regression tests for incremental watermark polling, ES detail speedups, and cache/DB write reduction."""

from __future__ import annotations

import asyncio
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from soclens.connectors.splunk_es import SplunkESClient, extract_es_finding_time
from soclens.events import (
    CACHE_SOURCE_ES,
    CACHE_SOURCE_S1,
    AlertCacheStore,
)
from soclens.storage_repos import DatabaseConfig, StorageManager
from soclens.web import create_app
from soclens.web.runtime.hydration_helpers import (
    carry_forward_unchanged_item_notes,
    compute_incremental_poll_window,
    select_poll_reconcile_keys,
    should_run_full_24h_sweep,
)
from tests.test_web_server import _auth_headers, _call_asgi


def _iso_ago(seconds: float) -> str:
    return (datetime.now(UTC) - timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%SZ")


def test_incremental_poll_window_and_24h_sweep_helpers(monkeypatch: Any) -> None:
    now = 1_760_000_000.0
    assert compute_incremental_poll_window(now, 0.0, has_warm_cache=False) == 900.0
    assert compute_incremental_poll_window(now, now - 60.0, has_warm_cache=False) == 900.0

    # Warm cache with 60s elapsed -> 150s window (60 + 90 overlap), not 900s!
    assert compute_incremental_poll_window(now, now - 60.0, has_warm_cache=True) == 150.0
    # Very short 5s elapsed -> floored at 120s
    assert compute_incremental_poll_window(now, now - 5.0, has_warm_cache=True) == 120.0
    # 40-minute outage -> widens automatically beyond 2400s
    assert compute_incremental_poll_window(now, now - 2400.0, has_warm_cache=True) == 2490.0

    monkeypatch.setenv("SOCLENS_POLL_OVERLAP_SECONDS", "30")
    assert compute_incremental_poll_window(now, now - 100.0, has_warm_cache=True) == 130.0

    # 24h sweep check
    assert should_run_full_24h_sweep(None, now=now) is True

    class _FakeEntry:
        def __init__(self, cov: float, meta: dict[str, Any]) -> None:
            self.timeframe = "last_24h"
            self.meta = meta
            self._cov = cov

    warm_recent = _FakeEntry(
        86400.0,
        {"covered_seconds": 86400.0, "last_full_24h_sweep_at": now - 600.0},
    )
    assert should_run_full_24h_sweep(warm_recent, now=now) is False

    warm_due = _FakeEntry(
        86400.0,
        {"covered_seconds": 86400.0, "last_full_24h_sweep_at": now - 22000.0},
    )
    assert should_run_full_24h_sweep(warm_due, now=now) is True


def test_select_poll_reconcile_keys_skips_closed_hydrated_items() -> None:
    now = 1_760_000_000.0
    entry = type(
        "E",
        (),
        {
            "source": CACHE_SOURCE_ES,
            "items": [
                {"id": "es-open", "_time": _iso_ago(3600)},
                {"id": "es-closed-fresh", "_time": _iso_ago(7200)},
                {"id": "es-closed-stale", "_time": _iso_ago(10800)},
                {"id": "es-unhydrated", "_time": _iso_ago(7200)},
                {"id": "es-in-window", "_time": _iso_ago(60)},
            ],
            "meta": {
                "item_states": {
                    "es-open": {"is_closed": False, "notes_hydrated": True, "state_synced_at": now - 120.0},
                    "es-closed-fresh": {"is_closed": True, "notes_hydrated": True, "state_synced_at": now - 300.0},
                    "es-closed-stale": {"is_closed": True, "notes_hydrated": True, "state_synced_at": now - 4000.0},
                    "es-unhydrated": {"is_closed": True, "notes_hydrated": False, "state_synced_at": now - 60.0},
                }
            },
        },
    )()

    selected = select_poll_reconcile_keys(
        entry,
        fetched_keys={"es-in-window"},
        now=now,
        closed_recheck_ttl_seconds=3600.0,
    )
    assert "es-open" in selected
    assert "es-unhydrated" in selected
    assert "es-closed-stale" in selected
    assert "es-closed-fresh" not in selected
    assert "es-in-window" not in selected


def test_carry_forward_unchanged_item_notes_skips_redundant_note_fetches() -> None:
    prev_by_key = {
        "es-1": {
            "id": "es-1",
            "status": "1",
            "owner": "alice",
            "disposition": "",
            "has_notes": True,
            "note_count": 1,
            "notes": [{"id": "n1", "text": "Existing ES note", "author": "alice"}],
        },
        "s1-1": {
            "id": "s1-1",
            "threatInfo": {
                "incidentStatus": "unresolved",
                "analystVerdict": "undefined",
                "updatedAt": "2026-12-01T10:00:00Z",
                "noteExists": True,
            },
            "notes": [{"id": "sn1", "text": "Existing S1 note", "author": "bob"}],
        },
    }

    es_same = {
        "id": "es-1",
        "status": "1",
        "owner": "alice",
        "disposition": "",
        "has_notes": True,
        "note_count": 1,
    }
    assert carry_forward_unchanged_item_notes(es_same, prev_by_key, source=CACHE_SOURCE_ES) is True
    assert es_same["notes_count"] == 1
    assert "Existing ES note" in es_same["latest_note"]

    es_changed = {
        "id": "es-1",
        "status": "4",
        "owner": "alice",
        "disposition": "",
        "has_notes": True,
        "note_count": 1,
    }
    assert carry_forward_unchanged_item_notes(es_changed, prev_by_key, source=CACHE_SOURCE_ES) is False

    s1_same = {
        "id": "s1-1",
        "threatInfo": {
            "incidentStatus": "unresolved",
            "analystVerdict": "undefined",
            "updatedAt": "2026-12-01T10:00:00Z",
            "noteExists": True,
        },
    }
    assert carry_forward_unchanged_item_notes(s1_same, prev_by_key, source=CACHE_SOURCE_S1) is True
    assert s1_same["notes_count"] == 1


def test_splunk_es_capability_memoization_and_batched_spl_fallback() -> None:
    class _FakeSplunkClient:
        def __init__(self) -> None:
            self.host = "https://splunk.example.test:8089"
            self.app = "SplunkEnterpriseSecuritySuite"
            self.requests: list[tuple[str, str]] = []
            self.searches: list[str] = []

        def _request(self, method: str, endpoint: str, **_kwargs: Any) -> Any:
            self.requests.append((method, endpoint))
            return type(
                "Resp",
                (),
                {"status_code": 404, "text": "Not Found", "json": lambda self: {"message": "404"}},
            )()

        def run_search(self, spl: str, **_kwargs: Any) -> dict[str, Any]:
            self.searches.append(spl)
            if "incident_review" in spl:
                return {
                    "status": "success",
                    "results": [
                        {"rule_id": "es-a", "comment": "Comment A", "user": "alice", "_time": "1760000000"},
                        {"rule_id": "es-b", "comment": "Comment B", "user": "bob", "_time": "1760000001"},
                    ],
                }
            return {
                "status": "success",
                "results": [{"event_id": "es-a", "rule_name": "Test Notable", "_time": "1760000000"}],
            }

    fake_sp = _FakeSplunkClient()
    es = SplunkESClient(splunk_client=fake_sp)  # type: ignore[arg-type]

    # 1. First query_findings_hybrid hits MC v2 404 once and memoizes mc_v2_findings=False
    r1 = es.query_findings_hybrid(earliest="-1h")
    assert r1["source_backend"] == "spl_fallback"
    mc_calls_1 = [ep for _m, ep in fake_sp.requests if "/public/v2/findings" in ep]
    assert len(mc_calls_1) == 1

    # Second query_findings_hybrid skips MC v2 completely!
    r2 = es.query_findings_hybrid(earliest="-1h")
    assert r2["source_backend"] == "spl_fallback"
    mc_calls_2 = [ep for _m, ep in fake_sp.requests if "/public/v2/findings" in ep]
    assert len(mc_calls_2) == 1

    # 2. First list_notes_hybrid hits MC v2 404 once and memoizes mc_v2_notes=False
    n1 = es.list_notes_hybrid("es-a", finding_time="1760000000")
    assert n1["backend"] == "spl_fallback"
    # Subsequent bulk call with mc_v2_notes=False and kv_mc_notes=404 uses ONE batched SPL search
    fake_sp.searches.clear()
    bulk_res, _meta = es._list_notes_bulk_detailed(
        [
            {"event_id": "es-a", "_time": "1760000000"},
            {"event_id": "es-b", "_time": "1760000001"},
        ]
    )
    assert len(fake_sp.searches) == 1
    assert "es-a" in fake_sp.searches[0] and "es-b" in fake_sp.searches[0]
    assert bulk_res["es-a"]["items"][0]["content"] == "Comment A"
    assert bulk_res["es-b"]["items"][0]["content"] == "Comment B"

    # extract_es_finding_time helper
    assert extract_es_finding_time({"_time": "2026-12-01T10:00:00Z"}) is not None
    assert extract_es_finding_time({}) is None


def test_alert_cache_reuses_search_blobs_and_storage_incremental_history(tmp_path: Path) -> None:
    db_cfg = DatabaseConfig(backend="sqlite", sqlite_path=str(tmp_path / "inc_hist.db"))
    storage = StorageManager(db_cfg)
    cache = AlertCacheStore(cache_dir=tmp_path / "ac", storage=storage)
    try:
        items = [
            {"id": "a-1", "title": "Alpha Alert", "severity": "high", "_time": _iso_ago(600)},
            {"id": "a-2", "title": "Beta Alert", "severity": "low", "_time": _iso_ago(1200)},
        ]
        entry1 = cache.put(CACHE_SOURCE_ES, items, timeframe="last_24h")
        blob_2_before = entry1.search_blobs[1]

        # Single item update reuses unchanged search_blobs[1]
        assert cache.update_cached_item(
            CACHE_SOURCE_ES,
            "a-1",
            item_updates={"status_label": "Closed"},
            detail={"notes": []},
        )
        with cache._lock:
            entry2 = cache._entries[CACHE_SOURCE_ES]
        assert entry2.search_blobs[1] is blob_2_before

        # StorageManager.upsert_alerts_snapshot(..., changed_ids={"a-1"}) only touches a-1 in alerts_history
        from sqlalchemy import select

        from soclens.storage_repos.tables import alerts_history_table

        storage.upsert_alerts_snapshot(
            CACHE_SOURCE_ES,
            [
                {"id": "a-1", "title": "Alpha Updated", "severity": "high", "_time": _iso_ago(600)},
                {"id": "a-2", "title": "Beta Should Not Rewrite", "severity": "low", "_time": _iso_ago(1200)},
            ],
            changed_ids={"a-1"},
        )
        with storage.session() as sess:
            rows = {
                r[0]: r[1]
                for r in sess.execute(
                    select(alerts_history_table.c.alert_id, alerts_history_table.c.title)
                ).all()
            }
        assert rows["a-1"] == "Alpha Updated"
        assert rows["a-2"] == "Beta Alert"
    finally:
        storage.dispose()


def test_queue_detail_skips_state_when_cache_fresh_and_passes_finding_time(tmp_path: Path) -> None:
    calls: list[tuple[str, Any]] = []

    class _DetailES:
        def list_findings(self, *, finding_ids: Any = None, **_kw: Any) -> dict[str, Any]:
            calls.append(("list_findings", list(finding_ids or [])))
            return {"items": [], "total": 0}

        def list_notes_hybrid(self, record_id: str, *, finding_time: str | None = None, **_kw: Any) -> dict[str, Any]:
            calls.append(("list_notes_hybrid", (record_id, finding_time)))
            return {"items": [{"id": "n1", "content": "Fast ES note", "author": "alice", "create_time": _iso_ago(60)}]}

    app = create_app(
        workspace_dir=tmp_path,
        bootstrap_token="tok-es-det",
        session_state={"splunk_es_client": _DetailES(), "preload_alerts": False},
    )
    rt = app.state.runtime
    hdrs = _auth_headers(app, "tok-es-det")
    try:
        # Fresh cache (< 45s old) -> refresh=0 should skip list_findings and pass finding_time to list_notes_hybrid
        recent_ep = str(int(time.time() - 600))
        rt.alert_cache.put(
            CACHE_SOURCE_ES,
            [{"event_id": "es-fast-1", "rule_name": "Fast Rule", "status": "1", "_time": recent_ep}],
            timeframe="last_24h",
            fetched_at=time.time(),
        )
        r1 = asyncio.run(
            _call_asgi(
                app,
                "GET",
                "/api/queue/detail",
                query_string="source_kind=splunk_es&native_id=es-fast-1&refresh=0",
                headers=hdrs,
            )
        )
        assert r1.status == 200
        assert ("list_findings", ["es-fast-1"]) not in calls
        assert ("list_notes_hybrid", ("es-fast-1", recent_ep)) in calls

        # Explicit refresh=1 ALWAYS runs both list_findings and list_notes_hybrid
        calls.clear()
        r2 = asyncio.run(
            _call_asgi(
                app,
                "GET",
                "/api/queue/detail",
                query_string="source_kind=splunk_es&native_id=es-fast-1&refresh=1",
                headers=hdrs,
            )
        )
        assert r2.status == 200
        assert ("list_findings", ["es-fast-1"]) in calls
        assert ("list_notes_hybrid", ("es-fast-1", recent_ep)) in calls
    finally:
        rt.cleanup()
