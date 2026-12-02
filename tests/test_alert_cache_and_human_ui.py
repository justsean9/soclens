"""Tests for alert caching, SentinelOne defaults, API access registry, and log sink redaction."""

from __future__ import annotations

import json
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import MagicMock

from soclens.connectors.recorded_future import RecordedFutureAPIError, RecordedFutureAuthError
from soclens.connectors.sentinelone import SentinelOneClient
from soclens.events import (
    CACHE_SOURCE_RF,
    CACHE_SOURCE_RF_PLAYBOOK,
    CACHE_SOURCE_S1,
    AlertCacheStore,
    format_cache_age,
)
from soclens.intel_engines.research import probe_api_capabilities, research_target
from soclens.platform.api_access import (
    ApiAccessRegistry,
    credential_fingerprint,
    is_permanent_access_denial,
)
from soclens.platform.logging_bridge import AppLogStore, LogEntry


def _recent_iso(hours_ago: int = 1) -> str:
    return (datetime.now(UTC) - timedelta(hours=hours_ago)).strftime("%Y-%m-%dT%H:%M:%SZ")


def test_alert_cache_store_persists_and_reloads(tmp_path: Path) -> None:
    cache_dir = tmp_path / "alert_cache"
    store = AlertCacheStore(cache_dir=cache_dir)
    assert store.get(CACHE_SOURCE_S1) is None
    assert store.is_stale(CACHE_SOURCE_S1, 300) is True

    items = [{"id": "th-1", "title": "Beacon"}]
    entry = store.put(CACHE_SOURCE_S1, items, meta={"sites": [{"id": "s1", "name": "MDR-100"}]})
    assert entry.source == CACHE_SOURCE_S1
    assert len(entry.items) == 1
    assert store.is_stale(CACHE_SOURCE_S1, 300) is False

    store2 = AlertCacheStore(cache_dir=cache_dir)
    loaded = store2.get(CACHE_SOURCE_S1)
    assert loaded is not None
    assert loaded.items == items
    assert loaded.meta["sites"][0]["name"] == "MDR-100"

    assert store2.get(CACHE_SOURCE_S1, max_age_seconds=600) is not None
    assert store2.get(CACHE_SOURCE_S1, max_age_seconds=0.0) is None

    store2.clear(CACHE_SOURCE_S1)
    assert store2.get(CACHE_SOURCE_S1) is None
    assert not (cache_dir / f"{CACHE_SOURCE_S1}.json").exists()


def test_format_cache_age_labels() -> None:
    now = time.time()
    assert format_cache_age(now - 10, now=now) == "just now"
    assert format_cache_age(now - 180, now=now) == "3m ago"
    assert format_cache_age(now - 3660, now=now) == "1h 1m ago"
    assert format_cache_age(now - 90000, now=now) == "1d ago"


def test_sentinelone_client_list_threats_sends_created_at_bounds() -> None:
    client = SentinelOneClient(console_url="https://s1.example.test", api_token="tok")
    captured: list[dict[str, object]] = []

    def _fake_paginate(path: str, *, params=None, **kwargs):
        captured.append({"path": path, "params": dict(params or {})})
        return []

    client._paginate = _fake_paginate  # type: ignore[method-assign]
    client.list_threats(
        created_after="2026-11-24T00:00:00Z",
        created_before="2026-11-25T00:00:00Z",
    )
    assert len(captured) == 1
    assert captured[0]["path"] == "threats"
    assert captured[0]["params"]["createdAt__gte"] == "2026-11-24T00:00:00Z"  # type: ignore[index]
    assert captured[0]["params"]["createdAt__lte"] == "2026-11-25T00:00:00Z"  # type: ignore[index]


def test_alert_cache_store_nonblocking_load_prepared_images_and_404_negative_cache(
    tmp_path: Path,
) -> None:
    cache_dir = tmp_path / "alert_cache"
    seed = AlertCacheStore(cache_dir=cache_dir)
    seed.put(CACHE_SOURCE_RF, [{"id": "old-1"}], fetched_at=100.0)
    seed.put(CACHE_SOURCE_RF_PLAYBOOK, [{"id": "pb-1"}], fetched_at=100.0)
    seed.mark_image_unavailable("domain_abuse__pb-1__missing-img")

    store = AlertCacheStore(cache_dir=cache_dir, load_on_init=False)
    assert store.get(CACHE_SOURCE_RF) is None
    assert store.is_image_unavailable("domain_abuse__pb-1__missing-img") is False

    store.put(CACHE_SOURCE_RF, [{"id": "newer-in-mem"}], fetched_at=500.0)
    loaded = store.load_from_disk_sources()
    assert CACHE_SOURCE_RF_PLAYBOOK in loaded
    assert CACHE_SOURCE_RF not in loaded
    assert store.get(CACHE_SOURCE_RF).items == [{"id": "newer-in-mem"}]  # type: ignore[union-attr]
    assert store.is_image_unavailable("domain_abuse__pb-1__missing-img") is True

    store.put_prepared_image("k1", {"bytes": b"abc", "crop_checked": True})
    got = store.get_prepared_image("k1")
    assert got is not None and got["crop_checked"] is True

    store.put_image_bytes("domain_abuse__pb-1__missing-img", b"\x89PNG\r\n\x1a\n123456")
    assert store.is_image_unavailable("domain_abuse__pb-1__missing-img") is False


def test_api_access_registry_and_research_skips_denied_apis(tmp_path: Path) -> None:
    assert is_permanent_access_denial(401, message="Bad authorization token") is True
    assert is_permanent_access_denial(403, permission_type="missing_api_privileges") is True
    assert is_permanent_access_denial(403, permission_type="proxy_blocked") is False
    assert is_permanent_access_denial(429, message="Rate limit") is False
    assert is_permanent_access_denial(400, message="Bad arg") is False

    err_log = tmp_path / "logs" / "rf_api_errors.jsonl"
    err_log.parent.mkdir(parents=True, exist_ok=True)
    now_iso = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    err_log.write_text(
        "\n".join(
            [
                json.dumps(
                    {
                        "timestamp": now_iso,
                        "endpoint": "/risk/history",
                        "method": "POST",
                        "status_code": 403,
                        "message": "Access requires Risk Api privilege",
                        "category": "core_flat",
                    }
                ),
                json.dumps(
                    {
                        "timestamp": now_iso,
                        "endpoint": "/search",
                        "method": "GET",
                        "status_code": 401,
                        "message": "Bad authorization token.",
                        "category": "sandbox_v0",
                    }
                ),
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    reg = ApiAccessRegistry(state_path=tmp_path / ".soclens_cache" / "api_access.json")
    fp1 = credential_fingerprint("token-one")
    assert fp1 != "unconfigured"
    assert len(fp1) == 12
    assert all(ch in "0123456789abcdef" for ch in fp1)
    assert credential_fingerprint(None, "   ") == "unconfigured"
    assert credential_fingerprint(" token-one ") == fp1
    sb_fp1 = credential_fingerprint("bad-sandbox")
    seeded = reg.seed_from_error_log(err_log, rf_core_fp=fp1, rf_sandbox_fp=sb_fp1)
    assert seeded == 2
    assert reg.is_denied("risk_history", credential_fp=fp1) is True
    assert reg.is_denied("sandbox_v0", credential_fp=sb_fp1) is True

    fp2 = credential_fingerprint("token-two")
    assert reg.is_denied("risk_history", credential_fp=fp2) is False

    reg2 = ApiAccessRegistry(state_path=tmp_path / ".soclens_cache" / "api_access_2.json")
    client = MagicMock()
    client._stop_event = None
    client.api_token = "tok-a"
    client.sandbox_token = "tok-sb"
    client.asi_api_key = None
    client.riskrecon_token = None
    client.entity_match.return_value = [{"id": "idn:evil.example", "name": "evil.example", "type": "InternetDomainName"}]
    client.entity_lookup.return_value = {"name": "evil.example"}
    client.v2_lookup.return_value = {"data": {"entity": {"id": "idn:evil.example", "name": "evil.example"}, "risk": {"score": 50}}}
    client.v2_company_by_domain.side_effect = RecordedFutureAuthError(
        403, "Missing Data permissions", permission_type="missing_data_permissions"
    )
    client.search_collective_insights.side_effect = RecordedFutureAuthError(
        403, "Not enough privileges", permission_type="missing_api_privileges"
    )
    client.search_risk_history.side_effect = RecordedFutureAuthError(
        403, "Access requires Risk Api privilege", permission_type="missing_api_privileges"
    )
    client.identity_search.side_effect = RecordedFutureAuthError(
        403, "User does not have access", permission_type="missing_api_privileges"
    )
    client.sandbox_search.side_effect = RecordedFutureAuthError(
        401, "Bad authorization token", permission_type="unauthorized"
    )
    client.soar_enrich.return_value = {"data": []}
    client.links_search.return_value = {"data": []}
    client.search_analyst_notes.return_value = {"data": []}
    client.search_detection_rules.return_value = []
    client.malware_intel_query_iocs.side_effect = RecordedFutureAPIError(500, "Transient")
    client.search_alerts_v3.return_value = {"data": []}
    client.search_playbook_alerts.return_value = {"data": []}

    d1 = research_target(
        client,
        "evil.example",
        include_osint=False,
        access_registry=reg2,
    )
    assert d1.sections["collective_insights"].status == "not_entitled"
    assert d1.sections["risk_history"].status == "not_entitled"
    assert d1.sections["identity"].status == "not_entitled"
    assert d1.sections["sandbox"].status == "not_entitled"
    assert "Missing Data permissions" in str(d1.sections["v2_intel"].data["company_by_domain_note"])

    d2 = research_target(
        client,
        "evil2.example",
        include_osint=False,
        access_registry=reg2,
    )
    assert d2.sections["collective_insights"].status == "not_entitled"
    assert "Skipped (no API access cached" in d2.sections["collective_insights"].message
    assert client.search_collective_insights.call_count == 1
    assert client.search_risk_history.call_count == 1
    assert client.identity_search.call_count == 1
    assert client.sandbox_search.call_count == 1
    assert client.v2_company_by_domain.call_count == 1
    assert client.malware_intel_query_iocs.call_count == 2

    probe_api_capabilities(client, access_registry=reg2)
    assert reg2.is_denied("v2_company", credential_fp=credential_fingerprint("tok-a")) is True


def test_debug_log_file_sink_redaction(tmp_path: Path) -> None:
    log_file = tmp_path / "logs" / "soclens_debug.log"
    store = AppLogStore()
    store.set_file_sink(log_file, max_bytes=10_000)
    store.append(
        LogEntry(
            timestamp="12:00:00",
            level="DEBUG",
            source="cache",
            logger_name="AlertPreloader",
            message="Loaded cache with X-RFToken: secret-tok-123 and Bearer abcdefgh12345",
        )
    )
    content = log_file.read_text(encoding="utf-8")
    assert "secret-tok-123" not in content
    assert "abcdefgh12345" not in content
    assert "<REDACTED>" in content
    assert "[DEBUG] [cache|AlertPreloader]" in content


def test_manual_detail_fetch_updates_alert_cache(tmp_path: Path) -> None:
    cache_dir = tmp_path / ".soclens_cache" / "alerts"
    store = AlertCacheStore(cache_dir=cache_dir)
    store.put(
        CACHE_SOURCE_RF,
        [{"id": "rf-1", "title": "Alert 1", "status": "New"}],
        timeframe="last_24h",
        meta={"total": 1, "details": {"rf-1": {"id": "rf-1", "review": {"status_in_portal": "New"}}}},
    )

    fresh_detail = {
        "id": "rf-1",
        "review": {"status_in_portal": "Resolved", "assignee": "analyst@org.example"},
        "log": {"status_date": "2026-11-25T18:00:00Z"},
    }
    ok = store.update_cached_item(
        CACHE_SOURCE_RF,
        "rf-1",
        item_updates={"status": "Resolved", "assignee": "analyst@org.example"},
        detail=fresh_detail,
    )
    assert ok is True

    reloaded = AlertCacheStore(cache_dir=cache_dir)
    entry = reloaded.get(CACHE_SOURCE_RF)
    assert entry is not None
    assert entry.items[0]["status"] == "Resolved"
    assert entry.items[0]["assignee"] == "analyst@org.example"
    assert entry.meta["details"]["rf-1"]["review"]["status_in_portal"] == "Resolved"
