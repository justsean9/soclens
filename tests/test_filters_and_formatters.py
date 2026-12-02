"""Unit tests for extracted filter, formatter, logging, and TUI-removal guards."""

from __future__ import annotations

import logging
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from soclens import cli
from soclens.connectors.recorded_future.formatters import (
    _build_whois_rows,
    _collect_playbook_dns_rows,
    _format_playbook_log_entry,
    extract_alerts_v3,
    is_alert_v3_detail_stale,
    is_playbook_detail_stale,
    normalize_alert_v3,
    normalize_playbook_alert,
    normalize_status_key,
    normalize_v2_record,
    status_matches_filter,
)
from soclens.connectors.sentinelone.formatters import (
    format_s1_value,
    pretty_s1_label,
    summarize_mitigation_status,
)
from soclens.core_config.config import configure_logging
from soclens.events.filters import (
    assignee_matches_filter,
    build_alerts_v3_triggered_param,
    build_case_date_range,
    build_playbook_date_range,
    compute_timeframe_bounds,
    extract_item_timestamp,
    map_priority_for_cases,
    map_priority_for_playbook,
    priority_matches_filter,
    sort_rf_items,
    timeframe_label,
    timestamp_matches_timeframe,
)
from soclens.platform.logging_bridge import (
    LOG_SOURCE_OPTIONS,
    AppLogHandler,
    AppLogStore,
    LogEntry,
    classify_log_source,
    infer_print_level,
    source_matches_filter,
)


def test_status_normalization_and_multi_status_matching() -> None:
    assert normalize_status_key("InProgress") == "inprogress"
    assert normalize_status_key("In Progress") == "inprogress"
    assert normalize_status_key("in_progress") == "inprogress"
    assert normalize_status_key("in-progress") == "inprogress"

    assert status_matches_filter("New", []) is True
    assert status_matches_filter("In Progress", ["InProgress"]) is True
    assert status_matches_filter("in_progress", ["InProgress", "Pending"]) is True
    assert status_matches_filter("Pending", ["New", "InProgress"]) is False
    assert status_matches_filter("Resolved", ["New", "Resolved"]) is True


def test_compute_timeframe_bounds_and_matching() -> None:
    fixed_now = datetime(2026, 11, 24, 18, 0, 0, tzinfo=UTC)
    assert compute_timeframe_bounds("any", now_utc=fixed_now) == (None, None)

    start_24h, end_24h = compute_timeframe_bounds("last_24h", now_utc=fixed_now)
    assert start_24h == fixed_now - timedelta(hours=24)
    assert end_24h is None

    start_old7, end_old7 = compute_timeframe_bounds("older_7d", now_utc=fixed_now)
    assert start_old7 is None
    assert end_old7 == fixed_now - timedelta(days=7)

    assert timestamp_matches_timeframe("2026-11-24T12:00:00Z", "last_24h", now_utc=fixed_now) is True
    assert timestamp_matches_timeframe("2026-11-22T12:00:00Z", "last_24h", now_utc=fixed_now) is False
    assert timestamp_matches_timeframe("2026-11-20T12:00:00Z", "last_7d", now_utc=fixed_now) is True
    assert timestamp_matches_timeframe("2026-11-10T12:00:00Z", "last_7d", now_utc=fixed_now) is False

    assert timestamp_matches_timeframe("2026-11-10T12:00:00Z", "older_7d", now_utc=fixed_now) is True
    assert timestamp_matches_timeframe("2026-11-20T12:00:00Z", "older_7d", now_utc=fixed_now) is False
    assert timestamp_matches_timeframe("2026-10-01T12:00:00Z", "older_30d", now_utc=fixed_now) is True
    assert timestamp_matches_timeframe("2026-11-10T12:00:00Z", "older_30d", now_utc=fixed_now) is False

    assert (
        timestamp_matches_timeframe(
            "2026-11-15T23:30:00Z",
            "custom",
            date_from="2026-11-10",
            date_to="2026-11-15",
            now_utc=fixed_now,
        )
        is True
    )
    assert (
        timestamp_matches_timeframe(
            "2026-11-22T12:00:00Z",
            "custom",
            date_from="-3d",
            date_to="-1d",
            now_utc=fixed_now,
        )
        is True
    )
    assert timestamp_matches_timeframe("not-a-timestamp", "last_7d", now_utc=fixed_now) is False
    assert timestamp_matches_timeframe("", "any", now_utc=fixed_now) is True
    assert timeframe_label("older_7d") == "Older > 7d"


def test_priority_assignee_sorting_and_server_builders() -> None:
    assert priority_matches_filter("Critical", "high_crit") is True
    assert priority_matches_filter("High", "high_crit") is True
    assert priority_matches_filter("Moderate", "high_crit") is False
    assert priority_matches_filter("Medium", "moderate") is True
    assert priority_matches_filter("Informational", "low_info") is True
    assert priority_matches_filter("Critical", "critical") is True

    assert assignee_matches_filter("Unassigned", "unassigned") is True
    assert assignee_matches_filter("", "unassigned") is True
    assert assignee_matches_filter("alice@corp.local", "unassigned") is False
    assert assignee_matches_filter("alice@corp.local", "assigned") is True
    assert assignee_matches_filter("alice@corp.local", "ALICE@corp.local") is True

    items = [
        {"id": "1", "priority": "Low", "status": "Resolved", "triggered": "2026-11-24T08:00:00Z"},
        {"id": "2", "priority": "Critical", "status": "New", "triggered": "2026-11-22T08:00:00Z"},
        {"id": "3", "priority": "High", "status": "InProgress", "triggered": "2026-11-24T12:00:00Z"},
    ]
    assert [it["id"] for it in sort_rf_items(items, "alerts_v3", "newest")] == ["3", "1", "2"]
    assert [it["id"] for it in sort_rf_items(items, "alerts_v3", "oldest")] == ["2", "1", "3"]
    assert [it["id"] for it in sort_rf_items(items, "alerts_v3", "priority_desc")] == ["2", "3", "1"]
    assert [it["id"] for it in sort_rf_items(items, "alerts_v3", "status")] == ["2", "3", "1"]
    assert extract_item_timestamp(items[0], "alerts_v3", "created") == "2026-11-24T08:00:00Z"

    fixed_now = datetime(2026, 11, 24, 18, 0, 0, tzinfo=UTC)
    assert build_alerts_v3_triggered_param("any", now_utc=fixed_now) is None
    assert (
        build_alerts_v3_triggered_param("last_24h", now_utc=fixed_now)
        == "[2026-11-23T18:00:00Z,]"
    )
    assert (
        build_alerts_v3_triggered_param("older_7d", now_utc=fixed_now)
        == "[,2026-11-17T18:00:00Z]"
    )
    assert build_playbook_date_range("last_7d", now_utc=fixed_now) == {
        "from": "2026-11-17T18:00:00Z"
    }
    assert build_case_date_range("older_30d", now_utc=fixed_now) == {
        "before": "2026-10-25T18:00:00Z"
    }
    assert map_priority_for_playbook("high_crit") == ["High"]
    assert map_priority_for_cases("high_crit") == ["Critical", "High"]
    assert map_priority_for_cases("any") is None


def test_rf_formatters_live_and_mock_schemas() -> None:
    live_alerts_payload = {
        "data": [
            {
                "id": "al-live-1",
                "title": "Lookalike [APT29] on hxxp://evil[.]test/login",
                "type": "ENTITY_MATCH",
                "review": {
                    "priority": "High",
                    "status_in_portal": "New",
                    "assignee": "analyst@soc.local",
                    "note": "Check [!] tags",
                },
                "rule": {"id": "rule-1", "name": "Brand [Abuse] Rule"},
                "log": {"triggered": "2026-11-24T12:00:00Z", "status_date": "2026-11-24T12:00:00Z"},
                "ai_insights": {"text": "Suspicious activity [confirmed]"},
                "hits": [
                    {
                        "id": "hit-1",
                        "document": {"title": "Pastebin [Leak]", "url": "https://evil.test/[1]"},
                        "entities": [{"id": "idn:evil.test", "name": "evil.test"}],
                        "fragment": "Found token [secret] on hxxp://evil[.]test",
                    }
                ],
            }
        ],
        "counts": {"returned": 1, "total": 42},
    }

    live_items, live_total = extract_alerts_v3(live_alerts_payload)
    assert len(live_items) == 1 and live_total == 42
    norm_live = normalize_alert_v3(live_items[0])
    assert norm_live["status"] == "New"
    assert norm_live["priority"] == "High"
    assert norm_live["rule_name"] == "Brand [Abuse] Rule"
    assert norm_live["hits_count"] == 1
    assert not is_alert_v3_detail_stale(norm_live, live_items[0])

    pb_detail_item = {
        "playbook_alert_id": "pb-101",
        "category": "malicious_sites",
        "panel_status": {
            "status": "InProgress",
            "priority": "High",
            "risk_score": 88,
            "entity_name": "lookalike[.]invalid",
            "targets": ["brand.com"],
            "updated": "2026-11-24T12:00:00Z",
        },
        "panel_evidence_summary": {
            "assets": [{"type": "image_hash", "hash_id": "hash:" + ("a" * 64)}],
            "hashes": ["hash:" + ("b" * 64)],
            "screenshots": ["shot-1"],
        },
        "panel_evidence_dns": {"ip_list": ["198.51.100.5"]},
        "panel_evidence_whois": {
            "body": [
                {
                    "attribute": "attr:whois",
                    "value": {
                        "registrarName": "ExampleReg",
                        "nameServers": ["idn:ns1.example.test"],
                    },
                },
                {"attribute": "attr:whoisContacts", "value": {"type": "technicalContact"}},
            ]
        },
        "panel_log_v2": [
            {
                "created": "2026-11-24T15:04:33.750Z",
                "changes": [{"type": "status_change", "old": "New", "new": "InProgress"}],
            }
        ],
    }
    norm_pb = normalize_playbook_alert(pb_detail_item)
    assert len(norm_pb["logo_hashes"]) == 2
    assert norm_pb["screenshot_ids"] == ["shot-1"]
    assert not is_playbook_detail_stale(norm_pb, pb_detail_item)

    dns_rows = _collect_playbook_dns_rows(
        pb_detail_item["panel_evidence_summary"], pb_detail_item["panel_evidence_dns"]
    )
    assert dns_rows[0][:2] == ("A", "198.51.100.5")

    whois_rows = dict(_build_whois_rows(pb_detail_item["panel_evidence_whois"]["body"]))
    assert whois_rows["Registrar"] == "ExampleReg"
    assert whois_rows["Name Servers"] == "ns1.example.test"
    assert whois_rows["Empty Contacts"] == "Technical (no details)"

    _ts, _actor, summary = _format_playbook_log_entry(pb_detail_item["panel_log_v2"][0])
    assert summary == "Status: New -> InProgress"

    v2_norm = normalize_v2_record(
        "ip",
        "198.51.100.10",
        {
            "data": {
                "entity": {"id": "ip:198.51.100.10", "name": "198.51.100.10", "type": "IpAddress"},
                "risk": {"score": 82, "criticalityLabel": "High", "riskString": "4/10"},
            }
        },
    )
    assert v2_norm["risk_score"] == 82


def test_s1_formatters_helpers() -> None:
    assert pretty_s1_label("mitigationStatus") == "Mitigation Status"
    assert pretty_s1_label("custom_api_id") == "Custom API ID"
    assert format_s1_value(True) == "Yes"
    assert summarize_mitigation_status(
        {"mitigationStatus": [{"action": "kill", "status": "success"}]}
    ) == "Kill (Success)"


def test_logging_bridge_store_and_configure_logging(tmp_path: Path) -> None:
    pkg_logger = logging.getLogger("soclens")
    log_file = tmp_path / "logs" / "file_only.log"
    try:
        configure_logging(level="INFO", log_file=log_file, enable_console=False)
        console_handlers = [
            h
            for h in pkg_logger.handlers
            if isinstance(h, logging.StreamHandler) and not isinstance(h, logging.FileHandler)
        ]
        file_handlers = [h for h in pkg_logger.handlers if isinstance(h, logging.FileHandler)]
        assert console_handlers == []
        assert len(file_handlers) == 1

        store = AppLogStore()
        handler = AppLogHandler(store, weak_store=False)
        pkg_logger.addHandler(handler)
        try:
            pkg_logger.info("Bearer super-secret-token-value-123456")
            entries = store.snapshot()
            assert entries and "<REDACTED>" in entries[-1].message
            assert "super-secret-token" not in entries[-1].message
        finally:
            pkg_logger.removeHandler(handler)
            handler.close()
    finally:
        for h in list(pkg_logger.handlers):
            if getattr(h, "_soclens_managed", False):
                pkg_logger.removeHandler(h)
                h.close()

    assert ("Web UI", "web") in LOG_SOURCE_OPTIONS
    assert ("Application", "app") in LOG_SOURCE_OPTIONS
    assert classify_log_source("soclens.web") == "web"
    assert classify_log_source("soclens.custom") == "app"
    assert source_matches_filter("settings", "secrets") is True
    assert infer_print_level("[-] failed") == "ERROR"
    assert infer_print_level("[!] warn") == "WARNING"
    assert isinstance(LogEntry("12:00:00", "INFO", "app", "soclens", "ok"), LogEntry)


def test_tui_completely_removed_from_package_and_cli() -> None:
    parser = cli.build_parser()
    for legacy_args in (
        ["tui"],
        ["--tui"],
        ["-t"],
        ["--view", "admin"],
        ["--image-viewer", "os"],
        ["--os-image-viewer"],
        ["watchlist", "interactive"],
    ):
        with pytest.raises(SystemExit):
            parser.parse_args(legacy_args)

    proc = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "import importlib, sys\n"
                "import soclens.cli, soclens.core_config.config, soclens.web.app, soclens.events.filters, soclens.platform.logging_bridge\n"
                "assert not any(m == 'textual' or m.startswith('textual.') for m in sys.modules)\n"
                "assert not any(m == 'rich' or m.startswith('rich.') for m in sys.modules)\n"
                "try:\n"
                "    importlib.import_module('soclens.tui')\n"
                "except ModuleNotFoundError:\n"
                "    pass\n"
                "else:\n"
                "    raise AssertionError('soclens.tui still importable')\n"
            ),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr or proc.stdout
