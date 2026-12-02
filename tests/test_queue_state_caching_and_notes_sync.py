"""Tests for current-state caching and full-coverage end-system state/notes synchronization."""

from __future__ import annotations

import asyncio
import copy
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from soclens.connectors.recorded_future import RecordedFutureClient
from soclens.connectors.sentinelone import SentinelOneClient
from soclens.core_config.settings import save_profile_settings
from soclens.events import (
    CACHE_SOURCE_ES,
    CACHE_SOURCE_RF,
    CACHE_SOURCE_RF_PLAYBOOK,
    CACHE_SOURCE_S1,
    AlertCacheStore,
    build_cached_item_current_state,
)
from soclens.web.api_workbenches import (
    _merge_rf_playbook_detail_into_item,
    _merge_rf_v3_detail_into_item,
)
from soclens.web.app import create_app
from tests.test_web_server import _auth_headers, _call_asgi


def _iso_ago(*, hours: float = 1.0) -> str:
    return (datetime.now(UTC) - timedelta(hours=hours)).strftime("%Y-%m-%dT%H:%M:%SZ")


def test_alert_cache_tracks_current_state_across_sources_and_instances(tmp_path: Path) -> None:
    cache_dir = tmp_path / "alert_cache"
    store = AlertCacheStore(cache_dir=cache_dir)

    store.put(
        CACHE_SOURCE_ES,
        [
            {
                "event_id": "es-1",
                "status": "1",
                "status_label": "New",
                "owner": "alice",
                "urgency": "high",
                "_time": _iso_ago(hours=1),
                "_instance_id": "primary",
            },
            {
                "event_id": "es-1",
                "status": "4",
                "status_label": "Resolved",
                "owner": "bob",
                "urgency": "medium",
                "_time": _iso_ago(hours=2),
                "_instance_id": "eu",
            },
        ],
    )
    states = store.get_item_current_states(CACHE_SOURCE_ES)
    assert states["es-1"]["status_label"] == "New"
    assert states["es-1"]["is_closed"] is False
    assert states["es-1"]["assignee"] == "alice"
    assert states["eu::es-1"]["status_label"] == "Resolved"
    assert states["eu::es-1"]["is_closed"] is True
    assert states["eu::es-1"]["assignee"] == "bob"

    updated_cnt = store.update_cached_items_batch(
        CACHE_SOURCE_ES,
        [
            {
                "item_id": "es-1",
                "instance_id": "eu",
                "item_updates": {
                    "status": "5",
                    "status_label": "Closed",
                    "notes": [{"id": "n1", "text": "Closed in EU", "author": "bob"}],
                    "notes_count": 1,
                    "latest_note": "bob: Closed in EU",
                },
                "notes_synced": True,
            }
        ],
    )
    assert updated_cnt == 1
    reloaded = AlertCacheStore(cache_dir=cache_dir)
    states_after = reloaded.get_item_current_states(CACHE_SOURCE_ES)
    assert states_after["es-1"]["status_label"] == "New"
    assert states_after["eu::es-1"]["status_label"] == "Closed"
    assert states_after["eu::es-1"]["notes_count"] == 1
    assert states_after["eu::es-1"]["notes_hydrated"] is True


def test_notes_and_state_sync_loads_all_items_open_and_closed_beyond_25_and_handles_deletions(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify /api/queue/notes/sync loads notes & current state across >25 open+closed alerts for ALL 4 sources."""
    monkeypatch.setenv("SOCLENS_WORKSPACE_DIR", str(tmp_path / "ws"))
    monkeypatch.setattr("soclens.core_config.settings._DEFAULT_SETTINGS_PATH_OVERRIDE", tmp_path / "settings.json")
    save_profile_settings(
        {
            "s1_console_url": "https://s1.example.test",
            "s1_api_token": "s1-sync-tok",
            "splunk_host": "https://splunk.example.test:8089",
            "splunk_token": "es-sync-tok",
            "rf_api_token": "rf-sync-tok",
        }
    )

    recent_ts = _iso_ago(hours=2)

    # Seed 30 items per source: indices 0..19 open, 20..29 closed/resolved
    es_findings: dict[str, dict[str, Any]] = {}
    es_notes: dict[str, list[dict[str, Any]]] = {}
    for i in range(30):
        eid = f"es-all-{i}"
        closed = i >= 20
        es_findings[eid] = {
            "event_id": eid,
            "finding_id": eid,
            "rule_name": f"ES Rule {i}",
            "urgency": "high",
            "status": "4" if closed else "1",
            "status_label": "Resolved" if closed else "New",
            "owner": "es_owner" if closed else "unassigned",
            "_time": recent_ts,
            "has_notes": False,  # Intentionally stale flag; notes exist on ES server
            "notes": [],
        }
        es_notes[eid] = [
            {"id": f"es-n-{i}", "content": f"ES upstream note {i}", "author": "es_op", "create_time": recent_ts}
        ]

    s1_threats: dict[str, dict[str, Any]] = {}
    s1_notes: dict[str, list[dict[str, Any]]] = {}
    for i in range(30):
        tid = f"s1-all-{i}"
        closed = i >= 20
        s1_threats[tid] = {
            "id": tid,
            "threatInfo": {
                "threatId": tid,
                "threatName": f"S1 Threat {i}",
                "createdAt": recent_ts,
                "updatedAt": recent_ts,
                "incidentStatus": "resolved" if closed else "unresolved",
                "analystVerdict": "false_positive" if closed else "undefined",
                "noteExists": False,  # Intentionally stale initially
            },
        }
        s1_notes[tid] = [
            {"id": f"s1-n-{i}", "text": f"S1 upstream note {i}", "creator": "s1_op", "createdAt": recent_ts}
        ]

    rf_v3_alerts: dict[str, dict[str, Any]] = {}
    for i in range(28):
        aid = f"rf-all-{i}"
        closed = i >= 18
        rf_v3_alerts[aid] = {
            "id": aid,
            "title": f"RF Alert {i}",
            "log": {"triggered": recent_ts, "status_date": recent_ts},
            "review": {
                "status_in_portal": "Resolved" if closed else "New",
                "status": "Resolved" if closed else "Unassigned",
                "priority": "High",
                "assignee": "rf_owner" if closed else "",
                "note": f"RF classic note {i}",
            },
            "rule": {"name": "RF Rule", "id": f"rule-{i}"},
            "hits": [],
        }

    rf_pb_alerts: dict[str, dict[str, Any]] = {}
    for i in range(28):
        pid = f"task:pb-all-{i}"
        closed = i >= 18
        rf_pb_alerts[pid] = {
            "playbook_alert_id": pid,
            "category": "domain_abuse",
            "title": f"PB Alert {i}",
            "created": recent_ts,
            "updated": recent_ts,
            "status": "Dismissed" if closed else "New",
            "priority": "High",
            "panel_status": {
                "status": "Dismissed" if closed else "New",
                "priority": "High",
                "assignee_name": "pb_owner" if closed else "",
                "updated": recent_ts,
            },
            "panel_log_v2": [
                {"author_name": "pb_op", "created": recent_ts, "log_entry": f"PB upstream note {i}"}
            ],
        }

    class _MockES:
        def __init__(self, **_kw: Any) -> None:
            pass

        def query_findings_hybrid(self, **_kw: Any) -> dict[str, Any]:
            # Initial summary omits notes
            return {"items": [copy.deepcopy(v) for v in es_findings.values()], "total": len(es_findings)}

        def list_findings(self, *, finding_ids: Any = None, **_kw: Any) -> list[dict[str, Any]]:
            ids = list(finding_ids or es_findings.keys())
            return [copy.deepcopy(es_findings[i]) for i in ids if i in es_findings]

        def list_notes_hybrid(self, record_id: str) -> dict[str, Any]:
            return {"items": copy.deepcopy(es_notes.get(record_id, []))}

    class _MockS1(SentinelOneClient):
        def __init__(self, **_kw: Any) -> None:
            super().__init__(console_url="https://s1.example.test", api_token="s1-sync-tok")

        def list_unified_alerts(self, **_kw: Any) -> list[dict[str, Any]]:
            return [self.normalize_alert(copy.deepcopy(v), source_kind="s1_threat") for v in s1_threats.values()]

        def list_threats(self, *, ids: Any = None, **_kw: Any) -> list[dict[str, Any]]:
            if ids is None:
                return [copy.deepcopy(v) for v in s1_threats.values()]
            return [copy.deepcopy(s1_threats[i]) for i in ids if i in s1_threats]

        def list_threat_notes(self, threat_id: str, **_kw: Any) -> list[dict[str, Any]]:
            return copy.deepcopy(s1_notes.get(threat_id, []))

    class _MockRF(RecordedFutureClient):
        def __init__(self, **_kw: Any) -> None:
            super().__init__(api_token="rf-sync-tok")

        def search_alerts_v3(self, **_kw: Any) -> dict[str, Any]:
            # Initial search omits review.note to force get_alert_v3 sync coverage check
            rows = []
            for v in rf_v3_alerts.values():
                c = copy.deepcopy(v)
                c["review"]["note"] = ""
                rows.append(c)
            return {"data": {"results": rows}, "counts": {"total": len(rows)}}

        def get_alert_v3(self, alert_id: str) -> dict[str, Any]:
            return {"data": copy.deepcopy(rf_v3_alerts[alert_id])}

        def search_playbook_alerts(self, **_kw: Any) -> dict[str, Any]:
            return {
                "data": [
                    {
                        "playbook_alert_id": v["playbook_alert_id"],
                        "category": v["category"],
                        "title": v["title"],
                        "created": v["created"],
                        "updated": v["updated"],
                        "status": v["status"],
                        "priority": v["priority"],
                    }
                    for v in rf_pb_alerts.values()
                ],
                "counts": {"total": len(rf_pb_alerts)},
            }

        def get_playbook_alert(self, category: str, alert_id: str) -> dict[str, Any]:
            return {"data": copy.deepcopy(rf_pb_alerts[alert_id])}

    monkeypatch.setattr("soclens.web.state.SplunkESClient", lambda **kw: _MockES())
    monkeypatch.setattr("soclens.web.state.SentinelOneClient", lambda **kw: _MockS1())
    monkeypatch.setattr("soclens.web.state.RecordedFutureClient", lambda **kw: _MockRF())

    app = create_app(
        workspace_dir=tmp_path,
        bootstrap_token="sync-all-tok",
        session_state={"preload_alerts": False},
    )
    try:
        rt = app.state.runtime
        hdrs = _auth_headers(app, "sync-all-tok")

        # Seed caches via normal preload (notes are incomplete and some closed details stale)
        for ck in (CACHE_SOURCE_ES, CACHE_SOURCE_S1, CACHE_SOURCE_RF, CACHE_SOURCE_RF_PLAYBOOK):
            assert rt._preload_single_source(ck, force_refresh=True, limit=100) == "done"

        # Pre-seed stale detail records in meta["details"] (previously permanently skipped by hydrate_queue_notes!)
        rt.alert_cache.update_cached_item(CACHE_SOURCE_ES, "es-all-28", detail={"notes": [], "items": []})
        rt.alert_cache.update_cached_item(CACHE_SOURCE_S1, "s1-all-28", detail={"notes": [], "data": []})
        rt.alert_cache.update_cached_item(
            CACHE_SOURCE_RF_PLAYBOOK,
            "task:pb-all-26",
            detail={"playbook_alert_id": "task:pb-all-26", "panel_status": {"status": "New", "updated": _iso_ago(hours=5)}},
        )

        # Mutate upstream states BEFORE /api/queue/notes/sync to confirm state + notes BOTH synchronize
        es_findings["es-all-5"]["status"] = "4"
        es_findings["es-all-5"]["status_label"] = "Resolved"
        es_findings["es-all-5"]["owner"] = "upstream_es_analyst"
        s1_threats["s1-all-5"]["threatInfo"]["incidentStatus"] = "resolved"
        s1_threats["s1-all-5"]["threatInfo"]["analystVerdict"] = "true_positive"
        s1_threats["s1-all-5"]["threatInfo"]["updatedAt"] = _iso_ago(hours=0.1)
        rf_v3_alerts["rf-all-5"]["review"]["status_in_portal"] = "Resolved"
        rf_v3_alerts["rf-all-5"]["review"]["status"] = "Resolved"
        rf_v3_alerts["rf-all-5"]["review"]["assignee"] = "upstream_rf_analyst"
        rf_pb_alerts["task:pb-all-26"]["status"] = "Resolved"
        rf_pb_alerts["task:pb-all-26"]["panel_status"]["status"] = "Resolved"
        rf_pb_alerts["task:pb-all-26"]["panel_status"]["assignee_name"] = "upstream_pb_analyst"
        rf_pb_alerts["task:pb-all-26"]["panel_status"]["updated"] = _iso_ago(hours=0.1)

        sync_res = asyncio.run(
            _call_asgi(app, "POST", "/api/queue/notes/sync", headers=hdrs, json_body={})
        )
        assert sync_res.status == 200
        assert sync_res.json()["updated"] >= 110

        # Verify ALL items (including closed & items >= 25 & pre-cached details) now have notes & current state!
        q_res = asyncio.run(
            _call_asgi(app, "GET", "/api/queue", query_string="timeframe=last_24h&limit=200", headers=hdrs)
        )
        assert q_res.status == 200
        by_nid = {r["native_id"]: r for r in q_res.json()["items"]}

        for i in range(30):
            assert f"ES upstream note {i}" in by_nid[f"es-all-{i}"]["latest_note"]
            assert f"S1 upstream note {i}" in by_nid[f"s1-all-{i}"]["latest_note"]
        for i in range(28):
            assert f"RF classic note {i}" in by_nid[f"rf-all-{i}"]["latest_note"]
            assert f"PB upstream note {i}" in by_nid[f"task:pb-all-{i}"]["latest_note"]

        assert by_nid["es-all-5"]["status"] == "Resolved"
        assert by_nid["es-all-5"]["assignee"] == "upstream_es_analyst"
        assert by_nid["s1-all-5"]["status"].lower() == "resolved"
        assert by_nid["s1-all-5"]["summary_fields"]["analyst_verdict"] == "true_positive"
        assert by_nid["rf-all-5"]["status"] == "Resolved"
        assert by_nid["rf-all-5"]["assignee"] == "upstream_rf_analyst"
        assert by_nid["task:pb-all-26"]["status"] == "Resolved"
        assert by_nid["task:pb-all-26"]["assignee"] == "upstream_pb_analyst"

        # Verify persisted item_states reflect closed lifecycle + hydrated notes
        s1_states = rt.alert_cache.get_item_current_states(CACHE_SOURCE_S1)
        assert s1_states["s1-all-29"]["is_closed"] is True
        assert s1_states["s1-all-29"]["notes_count"] == 1
        assert s1_states["s1-all-29"]["notes_hydrated"] is True

        # Now delete notes directly on end systems (must not be resurrected by stale cache!)
        es_notes["es-all-0"] = []
        s1_notes["s1-all-0"] = []
        rf_v3_alerts["rf-all-0"]["review"]["note"] = ""
        rf_pb_alerts["task:pb-all-0"]["panel_log_v2"] = []

        sync_del = asyncio.run(
            _call_asgi(app, "POST", "/api/queue/notes/sync", headers=hdrs, json_body={})
        )
        assert sync_del.status == 200
        assert sync_del.json()["updated"] >= 4

        q_after_del = asyncio.run(
            _call_asgi(app, "GET", "/api/queue", query_string="timeframe=last_24h&limit=200", headers=hdrs)
        )
        by_nid_del = {r["native_id"]: r for r in q_after_del.json()["items"]}
        assert by_nid_del["es-all-0"]["notes_count"] == 0
        assert by_nid_del["s1-all-0"]["notes_count"] == 0
        assert by_nid_del["rf-all-0"]["notes_count"] == 0
        assert by_nid_del["task:pb-all-0"]["notes_count"] == 0

        # Idempotent re-sync when nothing changed reports updated == 0
        sync_noop = asyncio.run(
            _call_asgi(app, "POST", "/api/queue/notes/sync", headers=hdrs, json_body={})
        )
        assert sync_noop.status == 200
        assert sync_noop.json()["updated"] == 0
    finally:
        app.state.runtime.cleanup()


def test_fast_poll_reconciles_older_cached_alerts_and_preserves_noop_detection(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """15m fast poll must pick up upstream state & note changes on older >15m/>24h cached alerts."""
    monkeypatch.setenv("SOCLENS_WORKSPACE_DIR", str(tmp_path / "ws"))
    old_3d = _iso_ago(hours=72)
    old_2h = _iso_ago(hours=2)

    es_db = {
        "es-3d": {
            "event_id": "es-3d",
            "rule_name": "Old ES",
            "urgency": "medium",
            "status": "1",
            "status_label": "New",
            "owner": "unassigned",
            "_time": old_3d,
            "has_notes": False,
        }
    }
    es_notes: dict[str, list[dict[str, Any]]] = {"es-3d": []}

    s1_db = {
        "s1-3d": {
            "id": "s1-3d",
            "threatInfo": {
                "threatId": "s1-3d",
                "threatName": "Old S1",
                "createdAt": old_3d,
                "updatedAt": old_3d,
                "incidentStatus": "unresolved",
                "analystVerdict": "undefined",
                "noteExists": False,
            },
        }
    }
    s1_notes: dict[str, list[dict[str, Any]]] = {"s1-3d": []}

    rf_db = {
        "rf-2h": {
            "id": "rf-2h",
            "title": "Old RF",
            "log": {"triggered": old_2h, "status_date": old_2h},
            "review": {"status_in_portal": "New", "status": "Unassigned", "assignee": "", "note": ""},
            "rule": {"name": "RF Old Rule", "id": "r1"},
            "hits": [],
        }
    }

    pb_db = {
        "task:pb-3d": {
            "playbook_alert_id": "task:pb-3d",
            "category": "domain_abuse",
            "title": "Old PB",
            "created": old_3d,
            "updated": old_3d,
            "status": "New",
            "priority": "High",
            "panel_status": {"status": "New", "priority": "High", "assignee_name": "", "updated": old_3d},
            "panel_log_v2": [],
        }
    }

    class _PollES:
        def query_findings_hybrid(self, **_kw: Any) -> dict[str, Any]:
            # Only return recently created findings (none, since es-3d is 3d old)
            return {"items": [], "total": 0}

        def list_findings(self, *, finding_ids: Any = None, **_kw: Any) -> list[dict[str, Any]]:
            return [copy.deepcopy(es_db[i]) for i in (finding_ids or []) if i in es_db]

        def list_notes_hybrid(self, record_id: str) -> dict[str, Any]:
            return {"items": copy.deepcopy(es_notes.get(record_id, []))}

    class _PollS1(SentinelOneClient):
        def __init__(self) -> None:
            super().__init__(console_url="https://s1.example.test", api_token="s1-poll-tok")

        def list_unified_alerts(self, **_kw: Any) -> list[dict[str, Any]]:
            return []  # Created 3d ago -> outside 15m created_after

        def list_threats(self, *, ids: Any = None, **_kw: Any) -> list[dict[str, Any]]:
            return [copy.deepcopy(s1_db[i]) for i in (ids or []) if i in s1_db]

        def list_threat_notes(self, threat_id: str, **_kw: Any) -> list[dict[str, Any]]:
            return copy.deepcopy(s1_notes.get(threat_id, []))

    class _PollRF(RecordedFutureClient):
        def __init__(self) -> None:
            super().__init__(api_token="rf-poll-tok")

        def search_alerts_v3(self, **_kw: Any) -> dict[str, Any]:
            return {"data": {"results": []}, "counts": {"total": 0}}

        def get_alert_v3(self, alert_id: str) -> dict[str, Any]:
            return {"data": copy.deepcopy(rf_db[alert_id])}

        def search_playbook_alerts(self, *, updated_range: Any = None, **_kw: Any) -> dict[str, Any]:
            # Playbook uses updated_range -> returns task:pb-3d ONLY after updated timestamp advances
            rows = [
                {
                    "playbook_alert_id": v["playbook_alert_id"],
                    "category": v["category"],
                    "title": v["title"],
                    "created": v["created"],
                    "updated": v["updated"],
                    "status": v["status"],
                    "priority": v["priority"],
                }
                for v in pb_db.values()
                if v["updated"] != old_3d
            ]
            return {"data": rows, "counts": {"total": len(rows)}}

        def get_playbook_alert(self, category: str, alert_id: str) -> dict[str, Any]:
            return {"data": copy.deepcopy(pb_db[alert_id])}

    app = create_app(
        workspace_dir=tmp_path,
        bootstrap_token="poll-sync-tok",
        session_state={
            "splunk_es_client": _PollES(),
            "s1_client": _PollS1(),
            "rf_client": _PollRF(),
            "preload_alerts": False,
        },
    )
    try:
        rt = app.state.runtime
        hdrs = _auth_headers(app, "poll-sync-tok")

        # Seed initial 7d cached state for all 4 items
        rt._store_merged_snapshot_items(
            CACHE_SOURCE_ES, [copy.deepcopy(es_db["es-3d"])], canon_tf="last_7d", cache_tf="last_7d"
        )
        s1_norm = _PollS1().normalize_alert(copy.deepcopy(s1_db["s1-3d"]), source_kind="s1_threat")
        rt._store_merged_snapshot_items(CACHE_SOURCE_S1, [s1_norm], canon_tf="last_7d", cache_tf="last_7d")
        rt.alert_cache.put(
            CACHE_SOURCE_RF,
            [
                {
                    "id": "rf-2h",
                    "title": "Old RF",
                    "status": "New",
                    "assignee": "",
                    "note": "",
                    "triggered": old_2h,
                    "status_date": old_2h,
                }
            ],
            timeframe="last_7d",
        )
        rt.alert_cache.put(
            CACHE_SOURCE_RF_PLAYBOOK,
            [
                {
                    "id": "task:pb-3d",
                    "playbook_alert_id": "task:pb-3d",
                    "category": "domain_abuse",
                    "title": "Old PB",
                    "created": old_3d,
                    "updated": old_3d,
                    "status": "New",
                    "priority": "High",
                }
            ],
            timeframe="last_7d",
        )

        # Hydrate initial empty notes once
        rt.hydrate_queue_notes()
        for ck in (CACHE_SOURCE_ES, CACHE_SOURCE_S1, CACHE_SOURCE_RF, CACHE_SOURCE_RF_PLAYBOOK):
            assert rt._run_fast_poll_source(ck) == "unchanged"

        # Now update ALL 4 old alerts directly on end systems!
        now_iso = _iso_ago(hours=0.01)
        es_db["es-3d"].update({"status": "4", "status_label": "Resolved", "owner": "es_close_bot", "has_notes": True})
        es_notes["es-3d"] = [{"id": "n-es-live", "content": "Closed in ES directly", "author": "es_close_bot", "create_time": now_iso}]

        s1_db["s1-3d"]["threatInfo"].update(
            {"incidentStatus": "resolved", "analystVerdict": "false_positive", "updatedAt": now_iso, "noteExists": True}
        )
        s1_notes["s1-3d"] = [{"id": "n-s1-live", "text": "Closed in S1 directly", "creator": "s1_bot", "createdAt": now_iso}]

        rf_db["rf-2h"]["log"]["status_date"] = now_iso
        rf_db["rf-2h"]["review"].update({"status_in_portal": "Resolved", "status": "Resolved", "assignee": "rf_bot", "note": "Closed in RF directly"})

        pb_db["task:pb-3d"].update({"status": "Dismissed", "updated": now_iso})
        pb_db["task:pb-3d"]["panel_status"].update({"status": "Dismissed", "assignee_name": "pb_bot", "updated": now_iso})
        pb_db["task:pb-3d"]["panel_log_v2"] = [{"author_name": "pb_bot", "created": now_iso, "log_entry": "Closed in PB directly"}]

        for ck in (CACHE_SOURCE_ES, CACHE_SOURCE_S1, CACHE_SOURCE_RF, CACHE_SOURCE_RF_PLAYBOOK):
            assert rt._run_fast_poll_source(ck) == "done"
            assert rt._run_fast_poll_source(ck) == "unchanged"

        q_res = asyncio.run(
            _call_asgi(app, "GET", "/api/queue", query_string="timeframe=last_7d&cached_only=1", headers=hdrs)
        )
        assert q_res.status == 200
        by_nid = {r["native_id"]: r for r in q_res.json()["items"]}

        assert by_nid["es-3d"]["status"] == "Resolved"
        assert by_nid["es-3d"]["assignee"] == "es_close_bot"
        assert "Closed in ES directly" in by_nid["es-3d"]["latest_note"]

        assert by_nid["s1-3d"]["status"].lower() == "resolved"
        assert by_nid["s1-3d"]["summary_fields"]["analyst_verdict"] == "false_positive"
        assert "Closed in S1 directly" in by_nid["s1-3d"]["latest_note"]

        assert by_nid["rf-2h"]["status"] == "Resolved"
        assert by_nid["rf-2h"]["assignee"] == "rf_bot"
        assert "Closed in RF directly" in by_nid["rf-2h"]["latest_note"]

        assert by_nid["task:pb-3d"]["status"] == "Dismissed"
        assert by_nid["task:pb-3d"]["assignee"] == "pb_bot"
        assert "Closed in PB directly" in by_nid["task:pb-3d"]["latest_note"]
    finally:
        app.state.runtime.cleanup()


def test_rf_detail_merge_and_s1_es_detail_refresh_never_revert_to_stale_cache(
    tmp_path: Path,
) -> None:
    """Verify stale detail blobs never overwrite newer queue state, and detail refresh updates state+notes."""
    older_ts = _iso_ago(hours=6)
    newer_ts = _iso_ago(hours=1)

    # Unit check 1: _merge_rf_v3_detail_into_item with older cached detail must NOT downgrade newer base_item
    fresh_rf = {
        "id": "rf-m1",
        "status": "Resolved",
        "assignee": "alice@org.example",
        "priority": "Low",
        "note": "Live note",
        "status_date": newer_ts,
        "notes": [{"id": "n-new", "text": "Live note", "author": "alice"}],
    }
    stale_det = {
        "id": "rf-m1",
        "log": {"triggered": older_ts, "status_date": older_ts},
        "review": {"statusInPortal": "New", "assignee": "old@org.example", "priority": "High", "note": "Old note"},
        "hits": [{"id": "h1"}],
    }
    merged_cached = _merge_rf_v3_detail_into_item(fresh_rf, stale_det, prefer_detail=False)
    assert merged_cached["status"] == "Resolved"
    assert merged_cached["assignee"] == "alice@org.example"
    assert merged_cached["hits_count"] == 1

    # Unit check 2: _merge_rf_playbook_detail_into_item(prefer_detail=True) MUST take live detail state over stale base_item
    stale_pb = {
        "id": "task:pb-m1",
        "playbook_alert_id": "task:pb-m1",
        "category": "domain_abuse",
        "status": "New",
        "priority": "High",
        "assignee": "old@org.example",
        "updated": older_ts,
    }
    live_pb_det = {
        "playbook_alert_id": "task:pb-m1",
        "category": "domain_abuse",
        "status": "Dismissed",
        "panel_status": {"status": "Dismissed", "priority": "Low", "assignee_name": "alice@org.example", "updated": newer_ts},
        "panel_log_v2": [{"author_name": "alice@org.example", "created": newer_ts, "log_entry": "Live close log"}],
    }
    merged_live = _merge_rf_playbook_detail_into_item(stale_pb, live_pb_det, prefer_detail=True)
    assert merged_live["status"] == "Dismissed"
    assert merged_live["assignee"] == "alice@org.example"
    assert "Live close log" in merged_live["latest_note"]

    # End-to-end detail refresh check for S1 & ES
    class _DetS1(SentinelOneClient):
        def __init__(self) -> None:
            super().__init__(console_url="https://s1.example.test", api_token="s1-det-tok")

        def list_threats(self, *, ids: Any = None, **_kw: Any) -> list[dict[str, Any]]:
            return [
                {
                    "id": "s1-det-live",
                    "threatInfo": {
                        "threatId": "s1-det-live",
                        "threatName": "S1 Det Live",
                        "createdAt": older_ts,
                        "updatedAt": newer_ts,
                        "incidentStatus": "resolved",
                        "analystVerdict": "true_positive",
                        "noteExists": True,
                    },
                }
            ]

        def list_threat_notes(self, threat_id: str, **_kw: Any) -> list[dict[str, Any]]:
            return [{"id": "n-live", "text": "Fresh live S1 note", "creator": "soc_op", "createdAt": newer_ts}]

    class _DetES:
        def list_findings(self, *, finding_ids: Any = None, **_kw: Any) -> list[dict[str, Any]]:
            return [
                {
                    "event_id": "es-det-live",
                    "finding_id": "es-det-live",
                    "rule_name": "ES Det Live",
                    "status": "5",
                    "status_label": "Closed",
                    "owner": "live_es_user",
                    "_time": older_ts,
                }
            ]

        def list_notes_hybrid(self, record_id: str) -> dict[str, Any]:
            return {"items": [{"id": "es-n-live", "content": "Fresh live ES note", "author": "live_es_user", "create_time": newer_ts}]}

    app = create_app(
        workspace_dir=tmp_path,
        bootstrap_token="det-sync-tok",
        session_state={
            "s1_client": _DetS1(),
            "splunk_es_client": _DetES(),
            "preload_alerts": False,
        },
    )
    try:
        rt = app.state.runtime
        hdrs = _auth_headers(app, "det-sync-tok")
        rt.alert_cache.put(
            CACHE_SOURCE_S1,
            [
                {
                    "id": "s1-det-live",
                    "threatInfo": {
                        "threatId": "s1-det-live",
                        "threatName": "S1 Det Live",
                        "createdAt": older_ts,
                        "incidentStatus": "unresolved",
                        "analystVerdict": "undefined",
                    },
                }
            ],
            timeframe="last_24h",
            meta={"details": {"s1-det-live": {"notes": [{"id": "stale", "text": "Deleted old note"}], "data": []}}},
        )
        rt.alert_cache.put(
            CACHE_SOURCE_ES,
            [{"event_id": "es-det-live", "status": "1", "status_label": "New", "owner": "unassigned", "_time": older_ts}],
            timeframe="last_24h",
            meta={"details": {"es-det-live": {"notes": [], "items": []}}},
        )

        s1_det_res = asyncio.run(
            _call_asgi(
                app,
                "GET",
                "/api/queue/detail",
                query_string="source_kind=s1_threat&native_id=s1-det-live&refresh=1",
                headers=hdrs,
            )
        )
        assert s1_det_res.status == 200
        s1_j = s1_det_res.json()
        assert s1_j["detail_source"] == "live"
        assert s1_j["status_label"] == "Resolved"
        assert s1_j["is_closed"] is True
        assert s1_j["platform_verdict"] == "true_positive"
        assert len(s1_j["notes"]) == 1 and s1_j["notes"][0]["text"] == "Fresh live S1 note"

        es_det_res = asyncio.run(
            _call_asgi(
                app,
                "GET",
                "/api/queue/detail",
                query_string="source_kind=splunk_es&native_id=es-det-live&refresh=1",
                headers=hdrs,
            )
        )
        assert es_det_res.status == 200
        es_j = es_det_res.json()
        assert es_j["detail_source"] == "live"
        assert es_j["status_label"] == "Closed"
        assert es_j["is_closed"] is True
        assert es_j["assignee"] == "live_es_user"
        assert len(es_j["notes"]) == 1 and es_j["notes"][0]["text"] == "Fresh live ES note"

        # Build state assertion helper smoke test
        s1_cur = build_cached_item_current_state(rt.alert_cache.get(CACHE_SOURCE_S1).items[0], source=CACHE_SOURCE_S1)  # type: ignore[union-attr]
        assert s1_cur["is_closed"] is True
        assert s1_cur["notes_count"] == 1
    finally:
        app.state.runtime.cleanup()


def test_queue_closeout_js_detail_invalidation_and_state_sync_contracts() -> None:
    js_src = (Path(__file__).resolve().parent.parent / "soclens" / "web" / "static" / "views" / "queue_closeout.js").read_text(encoding="utf-8")
    assert "function invalidateDetailsCacheForSource(" in js_src
    assert 'pollKind === "sync"' in js_src
    assert "sync_state: true" in js_src
    assert "if (res.status_label)" in js_src
    assert "lastBackgroundNotesSyncAt" in js_src
    assert "backgroundNotesSynced = true" in js_src
    assert "background: true" in js_src


def test_es_notes_sync_uses_list_notes_bulk_dict_findings_and_non_zero_earliest(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = tmp_path / "settings.json"
    monkeypatch.setenv("SOCLENS_WORKSPACE_DIR", str(tmp_path / "ws"))
    monkeypatch.setenv("SOCLENS_SETTINGS_FILE", str(cfg))
    save_profile_settings(
        {
            "db_backend": "sqlite",
            "db_sqlite_path": str((tmp_path / "es_bulk_sync.db").resolve()),
            "splunk_host": "https://es.example.invalid:8089",
            "splunk_token": "tok-global-es",
        },
        settings_path=cfg,
    )

    recent_ts = _iso_ago(hours=2)
    earliest_seen: list[str | None] = []
    bulk_calls: list[list[str]] = []
    per_item_calls: list[str] = []

    class _BulkSyncES:
        def __init__(self, **_kw: Any) -> None:
            self.host = "https://es.example.invalid:8089"

        def query_findings_hybrid(self, **_kw: Any) -> dict[str, Any]:
            return {
                "items": [
                    {
                        "event_id": f"es-b-{i}",
                        "finding_id": f"es-b-{i}",
                        "rule_title": f"Finding {i}",
                        "urgency": "high",
                        "status": 1,
                        "status_label": "New",
                        "owner": "unassigned",
                        "notes": [],
                        "_time": recent_ts,
                    }
                    for i in range(4)
                ],
                "total": 4,
            }

        def list_findings(
            self,
            *,
            finding_ids: list[str] | None = None,
            earliest: str | None = None,
            **_kw: Any,
        ) -> dict[str, Any]:
            earliest_seen.append(earliest)
            want = set(finding_ids or [])
            return {
                "items": [
                    {
                        "finding_id": fid,
                        "event_id": fid,
                        "status": "2",
                        "status_label": "In Progress",
                        "owner": "tier2_alice",
                        "_time": recent_ts,
                    }
                    for fid in sorted(want)
                ],
                "total": len(want),
            }

        def _list_notes_bulk_detailed(
            self,
            records: list[Any],
            **_kw: Any,
        ) -> tuple[dict[str, dict[str, Any]], dict[str, Any]]:
            ids = [str(r.get("finding_id") if isinstance(r, dict) else r) for r in records]
            bulk_calls.append(ids)
            return (
                {
                    "es-b-0": {
                        "items": [
                            {
                                "id": "kv-n0",
                                "content": "Bulk KV note 0",
                                "author": "alice",
                                "create_time": recent_ts,
                            }
                        ],
                        "total": 1,
                        "backend": "kvstore_bulk",
                    }
                },
                {
                    "kv_mc_notes_ok": True,
                    "kv_incident_review_ok": True,
                    "rate_limited": False,
                    "fallback_count": 0,
                },
            )

        def list_notes_hybrid(self, record_id: str) -> dict[str, Any]:
            per_item_calls.append(record_id)
            if record_id == "es-b-0":
                return {
                    "items": [
                        {
                            "id": "kv-n0",
                            "content": "Bulk KV note 0",
                            "author": "alice",
                            "create_time": recent_ts,
                        }
                    ],
                    "total": 1,
                }
            return {"items": [], "total": 0}

    monkeypatch.setattr("soclens.web.state.SplunkESClient", lambda **_kw: _BulkSyncES())
    app = create_app(workspace_dir=tmp_path / "ws", bootstrap_token="tok-bulk", admin_enabled=True)
    try:
        hdrs = _auth_headers(app, "tok-bulk")
        rq = asyncio.run(_call_asgi(app, "GET", "/api/queue", query_string="refresh=1", headers=hdrs))
        assert rq.status == 200
        assert len(rq.json()["items"]) == 4

        per_item_calls.clear()
        rs = asyncio.run(
            _call_asgi(
                app,
                "POST",
                "/api/queue/notes/sync",
                headers=hdrs,
                json_body={"sync_state": True},
            )
        )
        assert rs.status == 200
        assert len(bulk_calls) == 1
        assert sorted(bulk_calls[0]) == ["es-b-0", "es-b-1", "es-b-2", "es-b-3"]
        # Zero per-item /public/v2 calls!
        assert per_item_calls == []
        # Never sends earliest="0" to MC v2 list_findings!
        assert earliest_seen and all(e != "0" and e for e in earliest_seen)

        # Background duplicate sync immediately after is throttled by min_interval_seconds=30.0
        rs_bg = asyncio.run(
            _call_asgi(
                app,
                "POST",
                "/api/queue/notes/sync",
                headers=hdrs,
                json_body={"sync_state": True, "background": True},
            )
        )
        assert rs_bg.status == 200
        assert len(bulk_calls) == 1

        # Queue detail live refresh handles dict-returning list_findings with non-"0" earliest
        earliest_seen.clear()
        rd = asyncio.run(
            _call_asgi(
                app,
                "GET",
                "/api/queue/detail",
                query_string="source_kind=splunk_es&native_id=es-b-0&refresh=1",
                headers=hdrs,
            )
        )
        assert rd.status == 200
        dj = rd.json()
        assert dj["status_label"] == "In Progress"
        assert dj["assignee"] == "tier2_alice"
        assert len(dj["notes"]) == 1 and dj["notes"][0]["text"] == "Bulk KV note 0"
        assert earliest_seen and all(e != "0" for e in earliest_seen)
    finally:
        app.state.runtime.cleanup()


def test_es_notes_sync_aborts_on_429_and_engages_cooldown_backoff(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from soclens.connectors.splunk_es import SplunkESError

    cfg = tmp_path / "settings.json"
    monkeypatch.setenv("SOCLENS_WORKSPACE_DIR", str(tmp_path / "ws"))
    monkeypatch.setenv("SOCLENS_SETTINGS_FILE", str(cfg))
    save_profile_settings(
        {
            "db_backend": "sqlite",
            "db_sqlite_path": str((tmp_path / "es_429_backoff.db").resolve()),
            "splunk_host": "https://es.example.invalid:8089",
            "splunk_token": "tok-global-es",
        },
        settings_path=cfg,
    )

    recent_ts = _iso_ago(hours=1)
    per_item_calls: list[str] = []

    class _RateLimitedES:
        def __init__(self, **_kw: Any) -> None:
            self.host = "https://es.example.invalid:8089"

        def query_findings_hybrid(self, **_kw: Any) -> dict[str, Any]:
            return {
                "items": [
                    {
                        "event_id": f"es-rl-{i}",
                        "finding_id": f"es-rl-{i}",
                        "rule_title": f"RL Finding {i}",
                        "urgency": "high",
                        "status": 1,
                        "status_label": "New",
                        "owner": "unassigned",
                        "notes": [],
                        "_time": recent_ts,
                    }
                    for i in range(8)
                ],
                "total": 8,
            }

        def list_notes_hybrid(self, record_id: str) -> dict[str, Any]:
            per_item_calls.append(record_id)
            raise SplunkESError("MC_0017: rate limit exceeded", status_code=429)

    monkeypatch.setattr("soclens.web.state.SplunkESClient", lambda **_kw: _RateLimitedES())
    app = create_app(workspace_dir=tmp_path / "ws", bootstrap_token="tok-rl", admin_enabled=True)
    try:
        rt = app.state.runtime
        hdrs = _auth_headers(app, "tok-rl")
        rq = asyncio.run(_call_asgi(app, "GET", "/api/queue", query_string="refresh=1", headers=hdrs))
        assert rq.status == 200
        assert len(rq.json()["items"]) == 8

        per_item_calls.clear()
        rs = asyncio.run(
            _call_asgi(
                app,
                "POST",
                "/api/queue/notes/sync",
                headers=hdrs,
                json_body={"sync_state": False},
            )
        )
        assert rs.status == 200
        # Aborted after first wave (<= 2 workers) rather than flooding all 8 items!
        assert 1 <= len(per_item_calls) <= 2
        assert rt._notes_sync_backoff_until.get(CACHE_SOURCE_ES, 0.0) > 0.0

        # Subsequent hydration attempt skips immediately while 429 cooldown is active
        count_before = len(per_item_calls)
        res = rt.hydrate_queue_notes(sources=(CACHE_SOURCE_ES,), force_all_notes=True, sync_state=False)
        assert res == {"checked": 0, "updated": 0}
        assert len(per_item_calls) == count_before
    finally:
        app.state.runtime.cleanup()
