"""Regression tests for shared multi-day alert DB cache, 30d cap, and 15m fast poll."""

from __future__ import annotations

import asyncio
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from soclens.connectors.recorded_future import RecordedFutureError
from soclens.events import (
    CACHE_SOURCE_ES,
    CACHE_SOURCE_RF,
    CACHE_SOURCE_RF_PLAYBOOK,
    CACHE_SOURCE_S1,
    MAX_ALERT_CACHE_DAYS,
    MAX_ALERT_CACHE_SECONDS,
    compute_delta_changes,
    entry_covered_seconds,
    entry_covered_timeframe,
    entry_covers_timeframe,
)
from soclens.storage_repos import DatabaseConfig, StorageManager, alerts_history_table
from soclens.web import create_app
from tests.test_web_server import _auth_headers, _call_asgi


def _iso_ago(seconds: float) -> str:
    return datetime.fromtimestamp(time.time() - seconds, tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def test_multiday_14d_shared_in_db_across_peers_until_explicit_update(
    tmp_path: Path, monkeypatch: Any
) -> None:
    """User A requesting 14d shares it in DB for everyone; narrower windows, workbenches, and 24h auto-refresh preserve 14d."""
    monkeypatch.setenv("SOCLENS_SESSION_FILE", str(tmp_path / "sess_shared_14d.json"))
    shared_db = tmp_path / "shared_14d.db"
    db_cfg = DatabaseConfig(backend="sqlite", sqlite_path=str(shared_db))

    deleted_old_es = False
    added_recent_es = False

    class _FakeES:
        def __init__(self) -> None:
            self.calls: list[dict[str, Any]] = []

        def query_findings_hybrid(self, **kwargs: Any) -> dict[str, Any]:
            self.calls.append(dict(kwargs))
            items: list[dict[str, Any]] = [
                {
                    "id": "es-2h",
                    "rule_name": "ES Recent 2h",
                    "urgency": "high",
                    "status_label": "New",
                    "_time": _iso_ago(2 * 3600),
                },
            ]
            if added_recent_es:
                items.append(
                    {
                        "id": "es-10m",
                        "rule_name": "ES Auto 10m",
                        "urgency": "critical",
                        "status_label": "New",
                        "_time": _iso_ago(600),
                    }
                )
            earliest = str(kwargs.get("earliest") or "-24h")
            if earliest in ("-14d", "-7d", "-30d", "0"):
                if not deleted_old_es:
                    items.append(
                        {
                            "id": "es-12d",
                            "rule_name": "ES Historical 12d",
                            "urgency": "medium",
                            "status_label": "New",
                            "_time": _iso_ago(12 * 86400),
                        }
                    )
                items.append(
                    {
                        "id": "es-3d",
                        "rule_name": "ES Mid 3d",
                        "urgency": "high",
                        "status_label": "New",
                        "_time": _iso_ago(3 * 86400),
                    }
                )
            return {"items": items, "total": len(items), "offset": 0, "limit": int(kwargs.get("limit") or 100)}

    class _FakeS1:
        def __init__(self) -> None:
            self.calls: list[dict[str, Any]] = []

        def list_unified_alerts(self, **kwargs: Any) -> list[dict[str, Any]]:
            self.calls.append(dict(kwargs))
            out = [
                {
                    "id": "s1-4h",
                    "recordType": "threat",
                    "siteName": "AcmeSite",
                    "threatInfo": {
                        "threatName": "S1 Recent 4h",
                        "severity": "high",
                        "incidentStatus": "unresolved",
                        "createdAt": _iso_ago(4 * 3600),
                    },
                    "agentRealtimeInfo": {"agentComputerName": "HOST-1"},
                }
            ]
            created_after = str(kwargs.get("created_after") or "")
            if created_after:
                dt = datetime.fromisoformat(created_after.replace("Z", "+00:00"))
                if (datetime.now(UTC) - dt).total_seconds() > 2 * 86400:
                    out.append(
                        {
                            "id": "s1-10d",
                            "recordType": "threat",
                            "siteName": "AcmeSite",
                            "threatInfo": {
                                "threatName": "S1 Historical 10d",
                                "severity": "medium",
                                "incidentStatus": "unresolved",
                                "createdAt": _iso_ago(10 * 86400),
                            },
                            "agentRealtimeInfo": {"agentComputerName": "HOST-2"},
                        }
                    )
            return out

    fake_es = _FakeES()
    fake_s1 = _FakeS1()

    ws_a = tmp_path / "ws_a"
    ws_b = tmp_path / "ws_b"
    ws_a.mkdir()
    ws_b.mkdir()

    app_a = create_app(
        workspace_dir=ws_a,
        bootstrap_token="tok-a",
        dry_run=True,
        session_state={"splunk_es_client": fake_es, "s1_client": fake_s1, "preload_alerts": False},
    )
    app_b = create_app(
        workspace_dir=ws_b,
        bootstrap_token="tok-b",
        dry_run=True,
        session_state={"splunk_es_client": fake_es, "s1_client": fake_s1, "preload_alerts": False},
    )
    rt_a = app_a.state.runtime
    rt_b = app_b.state.runtime

    try:
        st_a = StorageManager(db_cfg)
        st_b = StorageManager(db_cfg)
        rt_a.storage = st_a
        rt_b.storage = st_b
        rt_a.alert_cache.rebind_storage(st_a)
        rt_b.alert_cache.rebind_storage(st_b)
        rt_a.set_analyst_identity("alice", persist=False)
        rt_b.set_analyst_identity("bob", persist=False)

        hdr_a = _auth_headers(app_a, "tok-a")
        hdr_b = _auth_headers(app_b, "tok-b")

        # 1. User A requests 14 days -> fetches upstream once and persists 14d snapshot to shared DB
        r_a = asyncio.run(
            _call_asgi(
                app_a,
                "GET",
                "/api/queue",
                query_string="sources=splunk_es,sentinelone&timeframe=last_14d&refresh=0",
                headers=hdr_a,
            )
        )
        assert r_a.status == 200
        ja = r_a.json()
        assert len(fake_es.calls) == 1
        assert fake_es.calls[0]["earliest"] == "-14d"
        assert len(fake_s1.calls) == 1
        assert {it["native_id"] for it in ja["items"]} == {"es-2h", "es-3d", "es-12d", "s1-4h", "s1-10d"}
        assert ja["cache_coverage"][CACHE_SOURCE_ES] == "last_14d"
        assert ja["cache_coverage"][CACHE_SOURCE_S1] == "last_14d"
        assert ja["max_cache_days"] == 30

        # 2. User B on separate workstation requests 14d, 7d, and 24h (refresh=0) -> ZERO upstream calls!
        r_b14 = asyncio.run(
            _call_asgi(
                app_b,
                "GET",
                "/api/queue",
                query_string="sources=splunk_es,sentinelone&timeframe=last_14d&refresh=0",
                headers=hdr_b,
            )
        )
        assert r_b14.status == 200
        assert len(fake_es.calls) == 1
        assert len(fake_s1.calls) == 1
        assert {it["native_id"] for it in r_b14.json()["items"]} == {
            "es-2h",
            "es-3d",
            "es-12d",
            "s1-4h",
            "s1-10d",
        }

        r_b7 = asyncio.run(
            _call_asgi(
                app_b,
                "GET",
                "/api/queue",
                query_string="sources=splunk_es,sentinelone&timeframe=last_7d&refresh=0",
                headers=hdr_b,
            )
        )
        assert r_b7.status == 200
        assert len(fake_es.calls) == 1
        assert len(fake_s1.calls) == 1
        assert {it["native_id"] for it in r_b7.json()["items"]} == {"es-2h", "es-3d", "s1-4h"}

        r_b24 = asyncio.run(
            _call_asgi(
                app_b,
                "GET",
                "/api/queue",
                query_string="sources=splunk_es&timeframe=last_24h&refresh=0",
                headers=hdr_b,
            )
        )
        assert r_b24.status == 200
        assert len(fake_es.calls) == 1
        assert {it["native_id"] for it in r_b24.json()["items"]} == {"es-2h"}
        assert r_b24.json()["cache_coverage"][CACHE_SOURCE_ES] == "last_14d"

        # 3. ES workbench GET (cached) returns only last 24h; ?live=1 refreshes 24h without wiping 14d DB cache
        wb_cached = asyncio.run(
            _call_asgi(
                app_b,
                "GET",
                "/api/splunk-es/notables",
                query_string="view=notables&live=0",
                headers=hdr_b,
            )
        )
        assert wb_cached.status == 200
        assert len(fake_es.calls) == 1
        assert {it["id"] for it in wb_cached.json()["items"]} == {"es-2h"}

        added_recent_es = True
        wb_live = asyncio.run(
            _call_asgi(
                app_b,
                "GET",
                "/api/splunk-es/notables",
                query_string="view=notables&live=1",
                headers=hdr_b,
            )
        )
        assert wb_live.status == 200
        assert len(fake_es.calls) == 2
        assert fake_es.calls[1]["earliest"] == "-24h"
        es_entry_after_wb = rt_b.alert_cache.get(CACHE_SOURCE_ES)
        assert entry_covered_timeframe(es_entry_after_wb) == "last_14d"
        assert {it["id"] for it in es_entry_after_wb.items} == {"es-2h", "es-10m", "es-3d", "es-12d"}

        # 4. Scheduled 24h auto-refresh refreshes last 24h and still keeps 3d & 12d cached in DB
        res_24h = rt_a._run_with_distributed_lease(
            CACHE_SOURCE_ES,
            force_refresh=True,
            timeframe="last_24h",
            delta_only=False,
        )
        assert res_24h == "done"
        assert len(fake_es.calls) == 3
        assert fake_es.calls[2]["earliest"] == "-24h"
        rt_b._sync_hydrate_from_storage([CACHE_SOURCE_ES], emit_sse=False)
        es_b_entry = rt_b.alert_cache.get(CACHE_SOURCE_ES)
        assert entry_covered_timeframe(es_b_entry) == "last_14d"
        assert {it["id"] for it in es_b_entry.items} == {"es-2h", "es-10m", "es-3d", "es-12d"}

        # 5. Explicit user update on 14d (refresh=1) re-fetches full 14d and removes stale historical items
        deleted_old_es = True
        r_upd = asyncio.run(
            _call_asgi(
                app_b,
                "GET",
                "/api/queue",
                query_string="sources=splunk_es&timeframe=last_14d&refresh=1",
                headers=hdr_b,
            )
        )
        assert r_upd.status == 200
        assert len(fake_es.calls) == 4
        assert fake_es.calls[3]["earliest"] == "-14d"
        assert {it["native_id"] for it in r_upd.json()["items"]} == {"es-2h", "es-10m", "es-3d"}
    finally:
        rt_a.cleanup()
        rt_b.cleanup()


def test_max_30_day_db_cache_cap_and_prune(tmp_path: Path, monkeypatch: Any) -> None:
    """Queries >30d return full live results transiently but never save >30d alerts in DB."""
    monkeypatch.setenv("SOCLENS_SESSION_FILE", str(tmp_path / "sess_30d_cap.json"))

    class _FakeES:
        def __init__(self) -> None:
            self.calls: list[dict[str, Any]] = []

        def query_findings_hybrid(self, **kwargs: Any) -> dict[str, Any]:
            self.calls.append(dict(kwargs))
            items = [
                {
                    "id": "es-5d",
                    "rule_name": "Within 5d",
                    "urgency": "high",
                    "status_label": "New",
                    "_time": _iso_ago(5 * 86400),
                },
                {
                    "id": "es-25d",
                    "rule_name": "Within 25d",
                    "urgency": "medium",
                    "status_label": "New",
                    "_time": _iso_ago(25 * 86400),
                },
                {
                    "id": "es-45d",
                    "rule_name": "Beyond 30d (45d)",
                    "urgency": "low",
                    "status_label": "New",
                    "_time": _iso_ago(45 * 86400),
                },
                {
                    "id": "es-75d",
                    "rule_name": "Beyond 30d (75d)",
                    "urgency": "low",
                    "status_label": "New",
                    "_time": _iso_ago(75 * 86400),
                },
            ]
            return {"items": items, "total": len(items), "offset": 0, "limit": 100}

    fake_es = _FakeES()
    app = create_app(
        workspace_dir=tmp_path,
        bootstrap_token="tok-30d",
        dry_run=True,
        session_state={"splunk_es_client": fake_es, "preload_alerts": False},
    )
    rt = app.state.runtime
    try:
        hdrs = _auth_headers(app, "tok-30d")

        # 1. Request last_90d -> caller gets all 4 live items (including 45d and 75d)
        r1 = asyncio.run(
            _call_asgi(
                app,
                "GET",
                "/api/queue",
                query_string="sources=splunk_es&timeframe=last_90d&refresh=0",
                headers=hdrs,
            )
        )
        assert r1.status == 200
        j1 = r1.json()
        assert len(fake_es.calls) == 1
        assert j1["max_cache_days"] == MAX_ALERT_CACHE_DAYS == 30
        assert {it["native_id"] for it in j1["items"]} == {"es-5d", "es-25d", "es-45d", "es-75d"}

        # Verify DB alert_snapshots & alerts_history strictly hold ONLY <= 30d items
        snap_entry = rt.alert_cache.get(CACHE_SOURCE_ES)
        assert snap_entry is not None
        assert {it["id"] for it in snap_entry.items} == {"es-5d", "es-25d"}
        assert entry_covered_seconds(snap_entry) <= MAX_ALERT_CACHE_SECONDS
        assert not entry_covers_timeframe(snap_entry, "last_90d")

        persisted_rows = rt.storage.get_alerts_snapshot(CACHE_SOURCE_ES)
        assert persisted_rows is not None
        assert {it["id"] for it in persisted_rows["items"]} == {"es-5d", "es-25d"}

        with rt.storage.session() as sess:
            hist_ids = {
                row[0]
                for row in sess.execute(
                    alerts_history_table.select().with_only_columns(alerts_history_table.c.alert_id)
                ).all()
            }
        assert "es-45d" not in hist_ids
        assert "es-75d" not in hist_ids
        assert {"es-5d", "es-25d"}.issubset(hist_ids)

        # 2. Requesting last_30d (refresh=0) can now serve from 30d DB cache without upstream call
        r_30d = asyncio.run(
            _call_asgi(
                app,
                "GET",
                "/api/queue",
                query_string="sources=splunk_es&timeframe=last_30d&refresh=0",
                headers=hdrs,
            )
        )
        assert r_30d.status == 200
        assert len(fake_es.calls) == 1
        assert {it["native_id"] for it in r_30d.json()["items"]} == {"es-5d", "es-25d"}

        # 3. Requesting last_60d / last_90d (refresh=0) does NOT treat >30d as cached
        r_60d = asyncio.run(
            _call_asgi(
                app,
                "GET",
                "/api/queue",
                query_string="sources=splunk_es&timeframe=last_60d&refresh=0",
                headers=hdrs,
            )
        )
        assert r_60d.status == 200
        assert len(fake_es.calls) == 2

        # 4. Explicit prune_expired(alert_max_days=30) trims legacy >30d snapshot & history rows
        now = time.time()
        rt.storage.upsert_alerts_snapshot(
            CACHE_SOURCE_S1,
            [
                {"id": "s1-fresh", "createdAt": _iso_ago(5 * 86400)},
                {"id": "s1-old-35d", "createdAt": _iso_ago(35 * 86400)},
            ],
            timeframe="last_60d",
            fetched_at=now,
        )
        rt.storage.upsert_alerts_snapshot(
            "legacy_test_old_src",
            [{"id": "s1-old-hist-40d", "createdAt": _iso_ago(40 * 86400)}],
            timeframe="last_60d",
            fetched_at=now - (40 * 86400),
        )
        pruned = rt.storage.prune_expired(retention_days=90, alert_max_days=30)
        assert pruned["alerts_history"] >= 1
        assert pruned["alert_snapshots_items_pruned"] >= 1
        s1_snap = rt.storage.get_alerts_snapshot(CACHE_SOURCE_S1)
        assert s1_snap is not None
        assert [it["id"] for it in s1_snap["items"]] == ["s1-fresh"]
        assert s1_snap["timeframe"] == "last_30d"
    finally:
        rt.cleanup()


def test_15m_fast_poll_pagination_noop_gap_recovery_and_backoff(
    tmp_path: Path, monkeypatch: Any
) -> None:
    """15m fast poll paginates bursts, skips DB/SSE on no-op, recovers outage gaps, and backs off on errors."""
    monkeypatch.setenv("SOCLENS_SESSION_FILE", str(tmp_path / "sess_15m.json"))
    monkeypatch.setenv("SOCLENS_FAST_POLL_SECONDS_ES", "60")
    monkeypatch.setenv("SOCLENS_REFRESH_SECONDS_ES", "300")

    mode = {"step": "burst", "fail_es": False}
    fixed_base = time.time()

    def _fixed_iso(offset_secs: float) -> str:
        return datetime.fromtimestamp(fixed_base - offset_secs, tz=UTC).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        )

    class _FakeES:
        def __init__(self) -> None:
            self.calls: list[dict[str, Any]] = []

        def query_findings_hybrid(self, **kwargs: Any) -> dict[str, Any]:
            self.calls.append(dict(kwargs))
            if mode["fail_es"]:
                raise RuntimeError("HTTP 429 rate limited")
            limit = int(kwargs.get("limit") or 100)
            offset = int(kwargs.get("offset") or 0)
            if mode["step"] == "burst":
                all_130 = [
                    {
                        "id": f"es-burst-{i}",
                        "rule_name": f"Burst Notable {i}",
                        "urgency": "high",
                        "status_label": "New",
                        "_time": _fixed_iso(60 + i),
                    }
                    for i in range(130)
                ]
                return {
                    "items": all_130[offset : offset + limit],
                    "total": len(all_130),
                    "offset": offset,
                    "limit": limit,
                }
            if mode["step"] == "gap":
                return {
                    "items": [
                        {
                            "id": "es-gap-recovered",
                            "rule_name": "Recovered Outage Event",
                            "urgency": "critical",
                            "status_label": "New",
                            "_time": _fixed_iso(1800),
                        }
                    ],
                    "total": 1,
                    "offset": 0,
                    "limit": limit,
                }
            return {"items": [], "total": 0, "offset": 0, "limit": limit}

    class _FakeRF:
        def __init__(self) -> None:
            self.v3_calls: list[dict[str, Any]] = []
            self.pb_calls: list[dict[str, Any]] = []

        def search_alerts_v3(self, **kwargs: Any) -> dict[str, Any]:
            self.v3_calls.append(dict(kwargs))
            return {"data": [], "counts": {"total": 0}}

        def search_playbook_alerts(self, **kwargs: Any) -> dict[str, Any]:
            self.pb_calls.append(dict(kwargs))
            if "updated_range" in kwargs:
                raise RecordedFutureError(400, "updated_range invalid")
            offset = kwargs.get("offset")
            if not offset:
                return {
                    "data": [
                        {
                            "playbook_alert_id": "task:pb-1",
                            "title": "pb-page-1.example",
                            "category": "domain_abuse",
                            "status": "New",
                            "priority": "High",
                            "created": _fixed_iso(120),
                            "updated": _fixed_iso(60),
                        }
                    ],
                    "next_offset": "cursor-2",
                    "counts": {"total": 2},
                }
            return {
                "data": [
                    {
                        "playbook_alert_id": "task:pb-2",
                        "title": "pb-page-2.example",
                        "category": "domain_abuse",
                        "status": "New",
                        "priority": "High",
                        "created": _fixed_iso(90),
                        "updated": _fixed_iso(30),
                    }
                ],
                "counts": {"total": 2},
            }

    fake_es = _FakeES()
    fake_rf = _FakeRF()
    app = create_app(
        workspace_dir=tmp_path,
        bootstrap_token="tok-15m",
        dry_run=True,
        session_state={"splunk_es_client": fake_es, "rf_client": fake_rf, "preload_alerts": False},
    )
    rt = app.state.runtime
    try:
        # Seed existing 14d ES snapshot (refreshed 600s ago -> overdue for 300s 24h auto-refresh too)
        old_24h_ts = time.time() - 600.0
        rt.alert_cache.put(
            CACHE_SOURCE_ES,
            [
                {
                    "id": "es-hist-10d",
                    "rule_name": "Existing 10d Notable",
                    "_time": _iso_ago(10 * 86400),
                }
            ],
            timeframe="last_14d",
            fetched_at=old_24h_ts,
            meta={
                "covered_seconds": 14 * 86400.0,
                "covered_timeframe": "last_14d",
                "covered_since": time.time() - 14 * 86400.0,
                "last_24h_refreshed_at": old_24h_ts,
            },
        )
        rt.storage.upsert_sync_peer_heartbeat(rt._instance_id, holder_id="alice", ttl_seconds=45.0)

        published_sse: list[tuple[str, Any]] = []
        orig_publish = rt.sse_bus.publish

        def _capture_publish(event_type: str, data: Any) -> int:
            published_sse.append((event_type, data))
            return orig_publish(event_type, data)

        monkeypatch.setattr(rt.sse_bus, "publish", _capture_publish)

        # 1. Burst >100 events in last 15m -> paginates 2 pages (100 + 30) and preserves 14d item!
        st_burst = rt._run_fast_poll_source(CACHE_SOURCE_ES)
        assert st_burst == "done"
        assert len(fake_es.calls) == 2
        assert fake_es.calls[0].get("offset") is None
        assert fake_es.calls[1].get("offset") == 100
        es_entry = rt.alert_cache.get(CACHE_SOURCE_ES)
        assert es_entry is not None
        assert entry_covered_timeframe(es_entry) == "last_14d"
        ids_after_burst = {it["id"] for it in es_entry.items}
        assert "es-hist-10d" in ids_after_burst
        assert "es-burst-0" in ids_after_burst
        assert "es-burst-129" in ids_after_burst

        events_1 = list(published_sse)
        published_sse.clear()
        assert any(
            ev == "cache_updated" and isinstance(pl, dict) and pl.get("poll") == "15m"
            for ev, pl in events_1
        )

        # 2. Second immediate poll returning exact same 130 events -> zero-change no-op skip!
        snap_before = rt.storage.get_live_sync_watermark()["alert_snapshots"].get(CACHE_SOURCE_ES)
        assert snap_before is not None
        st_noop = rt._run_fast_poll_source(CACHE_SOURCE_ES)
        assert st_noop == "unchanged"
        snap_after = rt.storage.get_live_sync_watermark()["alert_snapshots"].get(CACHE_SOURCE_ES)
        assert snap_after is not None
        assert snap_after[2] == snap_before[2]
        assert not any(ev == "cache_updated" for ev, _ in published_sse)
        published_sse.clear()

        # 3. 24h auto-refresh is NOT starved even though 15m poll just updated alert_snapshots!
        rt.alert_cache.put(
            CACHE_SOURCE_RF,
            [],
            timeframe="last_24h",
            fetched_at=time.time(),
            meta={"last_24h_refreshed_at": time.time(), "covered_seconds": 86400.0},
        )
        rt.alert_cache.put(
            CACHE_SOURCE_RF_PLAYBOOK,
            [],
            timeframe="last_24h",
            fetched_at=time.time(),
            meta={"last_24h_refreshed_at": time.time(), "covered_seconds": 86400.0},
        )
        rt.session_state["preload_alerts"] = True
        snap_wm = rt.storage.get_live_sync_watermark()
        triggered_24h = rt._maybe_trigger_round_robin_refresh(snap_wm)
        assert CACHE_SOURCE_ES in triggered_24h
        rt.wait_for_alert_preload([CACHE_SOURCE_ES], timeout=3.0)

        # 4. Simulated 40-minute outage -> gap recovery widens lookback beyond 15m (900s)
        outage_ts = time.time() - 2400.0
        rt.storage.try_acquire_sync_lease(
            f"alert_15m_poll:{CACHE_SOURCE_ES}",
            scope="alert_15m_poll",
            source=CACHE_SOURCE_ES,
            instance_id=rt._instance_id,
            ttl_seconds=30.0,
        )
        rt.storage.release_sync_lease(
            f"alert_15m_poll:{CACHE_SOURCE_ES}",
            instance_id=rt._instance_id,
            status="idle",
            last_fetched_at=outage_ts,
        )
        mode["step"] = "gap"
        calls_before_gap = len(fake_es.calls)
        st_gap = rt._run_fast_poll_source(CACHE_SOURCE_ES)
        assert st_gap == "done"
        gap_call = fake_es.calls[calls_before_gap]
        gap_earliest_ep = int(gap_call["earliest"])
        assert (time.time() - gap_earliest_ep) >= 2400.0

        # 5. Playbook 400 on updated_range is remembered and paginated via next_offset cleanly
        st_pb1 = rt._run_fast_poll_source(CACHE_SOURCE_RF_PLAYBOOK)
        assert st_pb1 == "done"
        pb_entry = rt.alert_cache.get(CACHE_SOURCE_RF_PLAYBOOK)
        assert pb_entry is not None
        assert {it.get("id") or it.get("playbook_alert_id") for it in pb_entry.items} == {"task:pb-1", "task:pb-2"}
        pb_calls_after_first = len(fake_rf.pb_calls)
        st_pb2 = rt._run_fast_poll_source(CACHE_SOURCE_RF_PLAYBOOK)
        assert st_pb2 == "unchanged"
        # On second poll, updated_range was NOT re-sent (cached in _pb_updated_range_unsupported)
        for c in fake_rf.pb_calls[pb_calls_after_first:]:
            assert "updated_range" not in c

        # 6. Adaptive backoff on error preserves last successful poll timestamp & throttles scheduler
        mode["fail_es"] = True
        lease_before_err = rt.storage.get_sync_lease(f"alert_15m_poll:{CACHE_SOURCE_ES}")
        assert lease_before_err is not None
        good_ts = float(lease_before_err["last_fetched_at"])
        st_err = rt._run_fast_poll_source(CACHE_SOURCE_ES)
        assert st_err == "error"
        lease_after_err = rt.storage.get_sync_lease(f"alert_15m_poll:{CACHE_SOURCE_ES}")
        assert lease_after_err is not None
        assert lease_after_err["status"] == "error"
        assert float(lease_after_err["last_fetched_at"]) == good_ts
        assert rt._fast_poll_backoff[CACHE_SOURCE_ES][0] == 1
        snap_wm2 = rt.storage.get_live_sync_watermark()
        assert CACHE_SOURCE_ES not in rt._maybe_trigger_fast_poll_refresh(snap_wm2)
        rt.wait_for_alert_preload(timeout=2.0)
    finally:
        rt.cleanup()


def test_admin_cluster_status_surfaces_30d_coverage_and_15m_schedule(
    tmp_path: Path, monkeypatch: Any
) -> None:
    """Verify /api/admin/cluster-status exposes covered_timeframe, max_cache_days=30, and 15m poll metrics."""
    monkeypatch.setenv("SOCLENS_SESSION_FILE", str(tmp_path / "sess_admin_dual.json"))
    app = create_app(
        workspace_dir=tmp_path,
        admin_enabled=True,
        bootstrap_token="admin-dual-tok",
        dry_run=True,
    )
    rt = app.state.runtime
    try:
        now = time.time()
        rt.storage.upsert_sync_peer_heartbeat(
            rt._instance_id, holder_id="alice", workstation_id="ws-1", ttl_seconds=45.0
        )
        rt.alert_cache.put(
            CACHE_SOURCE_ES,
            [{"id": "es-1", "_time": _iso_ago(200)}],
            timeframe="last_14d",
            fetched_at=now - 20.0,
            meta={"covered_seconds": 14 * 86400.0, "covered_timeframe": "last_14d"},
        )
        rt.storage.try_acquire_sync_lease(
            f"alert_15m_poll:{CACHE_SOURCE_ES}",
            scope="alert_15m_poll",
            source=CACHE_SOURCE_ES,
            holder_id="alice",
            instance_id=rt._instance_id,
            ttl_seconds=30.0,
        )
        rt.storage.release_sync_lease(
            f"alert_15m_poll:{CACHE_SOURCE_ES}",
            instance_id=rt._instance_id,
            status="idle",
            last_fetched_at=now - 12.0,
        )

        hdrs = _auth_headers(app, "admin-dual-tok")
        res = asyncio.run(_call_asgi(app, "GET", "/api/admin/cluster-status", headers=hdrs))
        assert res.status == 200
        body = res.json()
        assert body["max_cache_days"] == 30
        es_row = next(s for s in body["sources"] if s["source"] == CACHE_SOURCE_ES)
        assert es_row["covered_timeframe"] == "last_14d"
        assert es_row["covered_seconds"] >= 14 * 86400.0
        assert es_row["max_cache_days"] == 30
        assert es_row["fast_poll_interval_seconds"] == 60
        assert es_row["fast_poll_window_seconds"] == 900
        assert es_row["fast_poll_last_at"] > 0
        assert es_row["fast_poll_age_label"] != "never"
        assert es_row["fast_poll_next_owner"]
    finally:
        rt.cleanup()


def test_compute_delta_changes_detects_new_and_updated() -> None:
    now = time.time()
    a = [{"id": "1", "status": "New", "updated": now - 100}]
    assert compute_delta_changes(a, [{"id": "1", "status": "New", "updated": now - 100}]) == (0, 0)
    assert compute_delta_changes(a, [{"id": "1", "status": "Resolved", "updated": now - 10}]) == (0, 1)
    assert compute_delta_changes(a, [{"id": "2", "status": "New", "updated": now - 5}]) == (1, 0)
    assert CACHE_SOURCE_RF and timedelta(days=30).total_seconds() == MAX_ALERT_CACHE_SECONDS


def test_preload_delta_unchanged_skips_redundant_snapshot_rewrite(
    tmp_path: Path, monkeypatch: Any
) -> None:
    """Delta 24h refresh with 0 changes should advance lease timestamp without rewriting snapshot."""

    class _NoChangeES:
        def query_findings_hybrid(self, **_kwargs: Any) -> dict[str, Any]:
            return {"items": [], "total": 0, "offset": 0, "limit": 100}

    app = create_app(
        workspace_dir=tmp_path,
        bootstrap_token="tok-delta-noop",
        dry_run=True,
        session_state={"splunk_es_client": _NoChangeES(), "preload_alerts": False},
    )
    rt = app.state.runtime
    try:
        prev_ts = time.time() - 400.0
        rt.alert_cache.put(
            CACHE_SOURCE_ES,
            [{"id": "es-existing", "rule_name": "Existing", "_time": _iso_ago(600)}],
            timeframe="last_24h",
            fetched_at=prev_ts,
            meta={"covered_seconds": 86400.0, "covered_timeframe": "last_24h", "last_24h_refreshed_at": prev_ts},
        )
        upsert_calls = 0
        orig_upsert = rt.storage.upsert_alerts_snapshot

        def _counting_upsert(*args: Any, **kwargs: Any) -> int:
            nonlocal upsert_calls
            upsert_calls += 1
            return orig_upsert(*args, **kwargs)

        monkeypatch.setattr(rt.storage, "upsert_alerts_snapshot", _counting_upsert)
        st = rt._run_with_distributed_lease(
            CACHE_SOURCE_ES, force_refresh=True, timeframe="last_24h", delta_only=True
        )
        assert st == "done"
        assert upsert_calls == 0
        lease = rt.storage.get_sync_lease(f"alert_refresh:{CACHE_SOURCE_ES}")
        assert lease is not None
        assert float(lease["last_fetched_at"]) > prev_ts
    finally:
        rt.cleanup()


def test_progressive_time_slices_newest_first_then_older_and_merge(
    tmp_path: Path,
) -> None:
    """Progressive slicer puts newest 24h first then older milestones, and merges older chunks cleanly."""
    app = create_app(
        workspace_dir=tmp_path,
        bootstrap_token="tok-prog-slices",
        dry_run=True,
        session_state={"preload_alerts": False},
    )
    rt = app.state.runtime
    try:
        now = time.time()
        cold_slices = rt._build_progressive_time_slices(
            "last_14d", force_refresh=True, existing_entry=None, now=now
        )
        assert cold_slices
        assert cold_slices[0][1] == "last_24h"
        assert [s[0] for s in cold_slices[1:]] == ["last 3d", "last 7d", "last 14d"]
        assert all(s[1] == "custom" for s in cold_slices[1:])

        # Seed fresh 24h snapshot, then merge a bounded 5d..23h custom older chunk
        rt._store_merged_snapshot_items(
            CACHE_SOURCE_ES,
            [{"id": "es-new", "rule_name": "Newest", "_time": _iso_ago(1200)}],
            canon_tf="last_24h",
            cache_tf="last_24h",
            poll_kind="24h",
        )
        fresh_entry = rt.alert_cache.get(CACHE_SOURCE_ES)
        assert fresh_entry is not None
        expand_slices = rt._build_progressive_time_slices(
            "last_14d", force_refresh=False, existing_entry=fresh_entry
        )
        assert all(s[1] == "custom" for s in expand_slices)

        five_days_iso = _iso_ago(5 * 86400.0)
        one_day_iso = _iso_ago(23 * 3600.0)
        stored_items, stored_tf, written = rt._store_merged_snapshot_items(
            CACHE_SOURCE_ES,
            [{"id": "es-old-5d", "rule_name": "Older 5d", "_time": _iso_ago(4 * 86400.0)}],
            canon_tf="custom",
            cache_tf=f"custom:{five_days_iso}:{one_day_iso}",
            date_from=five_days_iso,
            date_to=one_day_iso,
            poll_kind="full",
        )
        assert written is True
        ids = {it["id"] for it in stored_items}
        assert {"es-new", "es-old-5d"}.issubset(ids)
        merged_entry = rt.alert_cache.get(CACHE_SOURCE_ES)
        assert merged_entry is not None
        assert entry_covered_seconds(merged_entry) >= 4.5 * 86400.0
        assert entry_covered_timeframe(merged_entry) in ("last_7d", "last_14d")
        assert stored_tf == entry_covered_timeframe(merged_entry)
    finally:
        rt.cleanup()


def test_queue_cached_only_and_live_refresh_endpoint(tmp_path: Path) -> None:
    """GET /api/queue?cached_only=1 returns immediately and POST /api/queue/live-refresh streams newest then older."""
    seen_queries: list[tuple[str, str]] = []

    class _ProgressiveES:
        def query_findings_hybrid(
            self, *, earliest: str = "-24h", latest: str = "now", **_kwargs: Any
        ) -> dict[str, Any]:
            seen_queries.append((str(earliest), str(latest)))
            if str(earliest) == "-24h":
                return {
                    "items": [{"id": "es-recent-1", "rule_name": "Recent Alert", "_time": _iso_ago(300)}],
                    "total": 1,
                }
            return {
                "items": [{"id": "es-older-1", "rule_name": "Older 5d Alert", "_time": _iso_ago(5 * 86400.0)}],
                "total": 1,
            }

    app = create_app(
        workspace_dir=tmp_path,
        bootstrap_token="tok-live-refresh",
        dry_run=True,
        session_state={"splunk_es_client": _ProgressiveES(), "preload_alerts": False},
    )
    rt = app.state.runtime
    hdrs = _auth_headers(app, "tok-live-refresh")
    try:
        # Cached-only response returns instantly with 0 live API calls even when cache is empty
        r_cached = asyncio.run(
            _call_asgi(
                app,
                "GET",
                "/api/queue",
                query_string="sources=splunk_es&timeframe=last_14d&cached_only=1",
                headers=hdrs,
            )
        )
        assert r_cached.status == 200
        assert seen_queries == []
        assert "live_refresh" in r_cached.json()

        # Trigger non-blocking progressive live refresh
        r_start = asyncio.run(
            _call_asgi(
                app,
                "POST",
                "/api/queue/live-refresh",
                headers=hdrs,
                json_body={"sources": ["splunk_es"], "timeframe": "last_14d", "force_refresh": True},
            )
        )
        assert r_start.status == 200
        assert r_start.json()["ok"] is True

        deadline = time.monotonic() + 8.0
        while time.monotonic() < deadline:
            r_st = asyncio.run(_call_asgi(app, "GET", "/api/queue/live-refresh", headers=hdrs))
            if not r_st.json().get("active"):
                break
            time.sleep(0.05)

        assert seen_queries, "Expected progressive live refresh queries to run"
        assert seen_queries[0] == ("-24h", "now")
        assert len(seen_queries) >= 2

        r_after = asyncio.run(
            _call_asgi(
                app,
                "GET",
                "/api/queue",
                query_string="sources=splunk_es&timeframe=last_14d&cached_only=1",
                headers=hdrs,
            )
        )
        assert r_after.status == 200
        nids = {it["native_id"] for it in r_after.json()["items"]}
        assert {"es-recent-1", "es-older-1"}.issubset(nids)
    finally:
        rt.cleanup()
