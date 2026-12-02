"""Unit and CLI tests for configurable display timezones."""

from __future__ import annotations

from datetime import UTC, datetime
from unittest.mock import patch
from zoneinfo import ZoneInfoNotFoundError

import pytest

from soclens.cli import build_parser, main
from soclens.connectors.recorded_future.formatters import format_date_or_ts, format_timestamp
from soclens.core_config.config import ConfigurationError
from soclens.platform.timezone import (
    format_datetime_in_tz,
    format_iso_date_or_timestamp,
    format_iso_timestamp,
    format_timezone_label,
    get_active_timezone,
    reset_active_timezone,
    resolve_timezone,
    set_active_timezone,
)


@pytest.fixture(autouse=True)
def _reset_timezone_after_test() -> object:
    reset_active_timezone()
    yield
    reset_active_timezone()


def test_timezone_resolution_offsets_env_and_fallback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert get_active_timezone() == "America/New_York"

    canon_utc, _ = resolve_timezone("UTC")
    assert canon_utc == "UTC"

    canon_et, _ = resolve_timezone("ET")
    assert canon_et == "America/New_York"

    canon_etc, _ = resolve_timezone("ETC")
    assert canon_etc == "America/New_York"

    canon_ny, _ = resolve_timezone("america/new_york")
    assert canon_ny == "America/New_York"

    canon_off, _ = resolve_timezone("+0200")
    assert canon_off == "UTC+02:00"

    canon_neg, _ = resolve_timezone("UTC-5")
    assert canon_neg == "UTC-05:00"

    canon_local, _ = resolve_timezone("local")
    assert canon_local == "local"

    with pytest.raises(ConfigurationError):
        resolve_timezone("Mars/Olympus_Mons")
    with pytest.raises(ConfigurationError):
        resolve_timezone("UTC+25:00")

    monkeypatch.setenv("SOCLENS_TIMEZONE", "Asia/Tokyo")
    assert get_active_timezone() == "Asia/Tokyo"

    with patch("soclens.platform.timezone.ZoneInfo", side_effect=ZoneInfoNotFoundError("no tzdata")):
        fb_name, _ = resolve_timezone("America/New_York")
        assert fb_name == "America/New_York"
        assert format_iso_timestamp("2026-11-24T15:30:00Z", tz_name=fb_name) == "2026-11-24 10:30 EST"


def test_timezone_formatting_utc_and_converted() -> None:
    ts = "2026-11-24T20:30:00Z"
    assert format_iso_timestamp(ts, tz_name="UTC") == "2026-11-24 20:30Z"
    assert format_iso_timestamp(ts, tz_name="America/New_York") == "2026-11-24 15:30 EST"
    assert format_iso_timestamp(ts, tz_name="Asia/Tokyo") == "2026-11-25 05:30 JST"
    assert format_iso_timestamp("2026-11-24T10:00:00Z", tz_name="UTC+05:30") == (
        "2026-11-24 15:30 UTC+05:30"
    )
    assert format_iso_timestamp("2026-11-24") == "2026-11-24"
    assert format_iso_date_or_timestamp("2026-11-24T00:00:00Z", tz_name="America/New_York") == (
        "2026-11-24"
    )

    set_active_timezone("UTC+02:00")
    assert format_timestamp("2026-11-24T10:00:00Z") == "2026-11-24 12:00 UTC+02:00"
    assert format_date_or_ts("2026-11-24T10:00:00Z") == "2026-11-24 12:00 UTC+02:00"
    assert format_timezone_label() == "UTC+02:00"
    dt = datetime(2026, 11, 24, 10, 15, 30, tzinfo=UTC)
    assert format_datetime_in_tz(dt, fmt="%H:%M:%S") == "12:15:30"


def test_cli_timezone_flag_sets_active_timezone_and_rejects_invalid() -> None:
    parser = build_parser()
    parsed = parser.parse_args(["--tz", "America/New_York", "rf", "apis"])
    assert parsed.timezone == "America/New_York"

    with patch("soclens.cli.RecordedFutureClient"):
        with patch("sys.argv", ["soclens", "--timezone", "America/New_York", "rf", "apis", "--json"]):
            main()
    assert get_active_timezone() == "America/New_York"

    with patch("sys.argv", ["soclens", "--timezone", "Invalid/Zone", "rf", "apis"]):
        with pytest.raises(SystemExit) as exc_info:
            main()
        assert exc_info.value.code == 2
