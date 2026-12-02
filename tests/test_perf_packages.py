"""Unit tests for package-backed performance primitives (`soclens.platform.perf`) and system integrations."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock

from soclens.connectors.osint import OSINTClient
from soclens.core_config.config import ConfiguredSession
from soclens.ops.doctor import run_doctor_checks
from soclens.platform.perf import (
    HAS_DATEUTIL,
    HAS_DISKCACHE,
    HAS_JQ,
    HAS_RE2,
    TTLDiskCache,
    cached_user_regex,
    compile_fast_regex,
    compute_retry_delay,
    describe_perf_backends,
    eval_jq_query,
    fast_json_dumps,
    fast_json_dumps_bytes,
    fast_json_loads,
    parse_flexible_datetime,
    parse_http_retry_after,
)
from soclens.platform.timezone import parse_iso_datetime


def test_fast_json_compact_roundtrip_and_types(tmp_path: Path) -> None:
    payload = {
        "b": 2,
        "a": [1, 2, 3],
        "path": tmp_path / "sample.json",
        "tags": {"edr", "siem"},
    }
    encoded_bytes = fast_json_dumps_bytes(payload, sort_keys=True)
    assert isinstance(encoded_bytes, bytes)
    decoded = fast_json_loads(encoded_bytes)
    assert decoded["b"] == 2
    assert decoded["a"] == [1, 2, 3]
    assert sorted(decoded["tags"]) == ["edr", "siem"]

    compact_str = fast_json_dumps({"x": 1, "y": "ok"})
    assert ": " not in compact_str
    assert fast_json_loads(compact_str) == {"x": 1, "y": "ok"}


def test_compile_fast_regex_re2_and_pcre_fallback() -> None:
    # Linear-time RE2-compatible pattern
    rx = compile_fast_regex(r"ignore\s+all\s+previous\s+instructions")
    assert rx is not None
    # Case-insensitive cached user regex
    user_rx = cached_user_regex(r"powershell.*-enc", ignore_case=True)
    assert user_rx.search("cmd /c PowerShell.exe -Enc AAA") is not None
    # PCRE lookbehind pattern falls back cleanly to stdlib re without raising
    lookbehind_rx = compile_fast_regex(r"(?<!not )allowed")
    assert lookbehind_rx.search("is allowed") is not None
    assert lookbehind_rx.search("is not allowed") is None


def test_ttl_disk_cache_and_osint_get_caching(tmp_path: Path) -> None:
    cache = TTLDiskCache(tmp_path / "dc_test", size_limit_bytes=4 * 1024 * 1024)
    try:
        assert cache.get("missing") is None
        cache.set("ip:1.1.1.1", {"verdict": "benign"}, ttl_seconds=60.0)
        assert cache.get("ip:1.1.1.1") == {"verdict": "benign"}
        cache.clear()
        assert cache.get("ip:1.1.1.1") is None
    finally:
        cache.close()

    # Verify OSINTClient caches GET responses when _http_cache is attached
    mock_sess = MagicMock()
    fake_resp = MagicMock()
    fake_resp.status_code = 200
    fake_resp.headers = {"Content-Type": "application/json"}
    fake_resp.content = b'{"ip":"8.8.8.8","ports":[53,443]}'
    mock_sess.request.return_value = fake_resp

    osint = OSINTClient(session=mock_sess, workspace_dir=tmp_path)
    osint._http_cache = TTLDiskCache(tmp_path / "osint_cache")
    try:
        c1, d1, e1 = osint._request_json("GET", "https://internetdb.shodan.io/8.8.8.8")
        c2, d2, e2 = osint._request_json("GET", "https://internetdb.shodan.io/8.8.8.8")
        assert (c1, e1) == (200, None)
        assert d1 == d2 == {"ip": "8.8.8.8", "ports": [53, 443]}
        assert mock_sess.request.call_count == 1
    finally:
        osint._http_cache.close()


def test_flexible_datetime_and_retry_after_parsing() -> None:
    # Standard ISO & date-only
    dt_only = parse_iso_datetime("2026-12-01")
    assert dt_only is not None and dt_only[1] is False
    dt_iso = parse_iso_datetime("2026-12-01T15:30:00Z")
    assert dt_iso is not None and dt_iso[1] is True
    assert parse_flexible_datetime("2026-12-01T15:30:00Z") == dt_iso

    if HAS_DATEUTIL:
        # Non-strict Splunk / RFC style timestamp supported via python-dateutil
        splunk_dt = parse_iso_datetime("2026-12-01 15:30:00 -0500")
        assert splunk_dt is not None and splunk_dt[1] is True

    assert parse_http_retry_after({"Retry-After": "4.5"}) == 4.5
    assert parse_http_retry_after({"X-Rate-Limit-Reset-After": "120"}, max_wait=30.0) == 30.0
    assert compute_retry_delay(0.5, 2, headers={"Retry-After": "3"}) == 3.0
    jittered = compute_retry_delay(1.0, 1, jitter=True)
    assert 1.5 <= jittered <= 2.5


def test_configured_session_pool_sizing_jq_and_doctor(tmp_path: Path) -> None:
    sess = ConfiguredSession()
    try:
        https_adapter = sess.get_adapter("https://api.recordedfuture.com")
        assert getattr(https_adapter, "_pool_connections", 0) >= 32
        assert getattr(https_adapter, "_pool_maxsize", 0) >= 64
    finally:
        sess.close()

    if HAS_JQ:
        res = eval_jq_query(".events[] | select(.sev == \"high\") | .host", {
            "events": [{"host": "h1", "sev": "low"}, {"host": "h2", "sev": "high"}]
        })
        assert res == ["h2"]

    backends = describe_perf_backends()
    assert isinstance(backends["google_re2"], bool)
    assert backends["google_re2"] is HAS_RE2
    assert backends["diskcache"] is HAS_DISKCACHE

    report = run_doctor_checks(workspace_dir=tmp_path)
    perf_chk = next(c for c in report["checks"] if c["name"] == "performance_packages")
    assert perf_chk["ok"] is True
    assert "Active accelerators" in perf_chk["summary"]
