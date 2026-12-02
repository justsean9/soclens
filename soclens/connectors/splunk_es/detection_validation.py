"""Splunk Enterprise Security detection SPL and backfill window validation."""

from __future__ import annotations

import copy
import json
import re
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import quote

from soclens.platform.timezone import parse_iso_datetime

_CLOSING_SCHEMA_TTL_SECONDS = 300.0
_MAX_BACKFILL_SECONDS = 7 * 86400
_DETECTION_FORBIDDEN_SPL_COMMANDS: frozenset[str] = frozenset(
    {
        "delete",
        "script",
        "runshellscript",
        "run",
        "dump",
        "curl",
        "http",
        "webhook",
        "dbxoutput",
        "sendemail",
        "outputlookup",
        "outputcsv",
        "outputtext",
        "outputtelemetry",
        "crawl",
        "put",
        "post",
        "patch",
        "rest",
    }
)
_DETECTION_COLLECT_COMMANDS: frozenset[str] = frozenset(
    {"collect", "tscollect", "mcollect", "meventcollect"}
)
_BACKFILL_REL_RE = re.compile(
    r"^\s*([+-]?\d+)\s*(s|sec|secs|second|seconds|m|min|mins|minute|minutes|h|hr|hrs|hour|hours|d|day|days|w|wk|wks|week|weeks|mon|month|months|q|qtr|quarter|y|yr|yrs|year|years)\s*(?:@([a-z0-9]+))?\s*$",
    re.IGNORECASE,
)
_BACKFILL_SNAP_RE = re.compile(r"^\s*@([a-z0-9]+)\s*$", re.IGNORECASE)
_BACKFILL_NUM_RE = re.compile(r"^\s*\d+(?:\.\d+)?\s*$")
_DETECTION_FIELD_ALIASES: dict[str, str] = {
    "spl": "search",
    "rba_modifiers": "action.risk.param._risk",
    "annotations": "action.correlationsearch.annotations",
    "drilldown_searches": "action.notable.param.drilldown_searches",
    "earliest_time": "dispatch.earliest_time",
    "latest_time": "dispatch.latest_time",
    "label": "action.correlationsearch.label",
    "version": "action.correlationsearch.version",
    "suppress": "alert.suppress",
    "suppress_fields": "alert.suppress.fields",
    "suppress_period": "alert.suppress.period",
    "rule_title": "action.notable.param.rule_title",
    "rule_description": "action.notable.param.rule_description",
    "severity": "action.notable.param.severity",
    "security_domain": "action.notable.param.security_domain",
    "next_steps": "action.notable.param.next_steps",
    "recommended_actions": "action.notable.param.recommended_actions",
    "drilldown_name": "action.notable.param.drilldown_name",
    "drilldown_search": "action.notable.param.drilldown_search",
    "risk_message": "action.risk.param._risk_message",
    "risk_score": "action.risk.param._risk_score",
}
_DETECTION_JSON_FIELDS: frozenset[str] = frozenset(
    {
        "action.risk.param._risk",
        "action.correlationsearch.annotations",
        "action.notable.param.drilldown_searches",
    }
)
_DETECTION_BOOL_FIELDS: frozenset[str] = frozenset(
    {
        "disabled",
        "is_scheduled",
        "realtime_schedule",
        "alert.suppress",
        "alert.digest_mode",
        "action.correlationsearch.enabled",
        "action.notable",
        "action.risk",
        "action.test_notable",
        "action.test_risk",
    }
)


def _encode_ns_segment(value: str, *, default: str) -> str:
    clean = str(value or "").strip() or default
    return "-" if clean == "-" else quote(clean, safe="")


def _parse_json_field(raw: Any, default: Any) -> Any:
    if raw is None:
        return copy.deepcopy(default)
    if isinstance(raw, (list, dict)):
        return copy.deepcopy(raw)
    if isinstance(raw, str):
        stripped = raw.strip()
        if not stripped:
            return copy.deepcopy(default)
        try:
            parsed = json.loads(stripped)
        except ValueError:
            return copy.deepcopy(default)
        if type(parsed) is type(default):
            return parsed
    return copy.deepcopy(default)


def _validate_detection_spl(spl: str, *, allow_collect: bool = True) -> None:
    """Validate Splunk ES detection SPL without blocking ES macros or ``| collect``."""
    if not isinstance(spl, str):
        raise ValueError("Detection SPL must be a string.")
    if "\x00" in spl:
        raise ValueError("Detection SPL cannot contain null bytes.")
    stripped = spl.strip()
    if not stripped:
        raise ValueError("Detection SPL cannot be empty.")

    n = len(stripped)
    i = 0
    in_quote: str | None = None
    in_macro = False
    in_triple_comment = False
    bracket_depth = 0
    at_cmd_start = True

    while i < n:
        ch = stripped[i]

        if in_triple_comment:
            if stripped.startswith("```", i):
                in_triple_comment = False
                i += 3
                continue
            i += 1
            continue

        if in_macro:
            if ch == "`":
                in_macro = False
                at_cmd_start = False
            i += 1
            continue

        if in_quote is not None:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == in_quote:
                in_quote = None
            i += 1
            continue

        if stripped.startswith("```", i):
            in_triple_comment = True
            i += 3
            continue

        if ch == "`":
            in_macro = True
            i += 1
            continue

        if ch in ('"', "'"):
            in_quote = ch
            at_cmd_start = False
            i += 1
            continue

        if ch == ";":
            raise ValueError("Semicolons are not permitted in detection SPL.")

        if ch == "[":
            bracket_depth += 1
            at_cmd_start = True
            i += 1
            continue

        if ch == "]":
            if bracket_depth <= 0:
                raise ValueError("Unbalanced ']' in detection SPL.")
            bracket_depth -= 1
            at_cmd_start = False
            i += 1
            continue

        if ch == "|":
            at_cmd_start = True
            i += 1
            continue

        if ch.isspace():
            i += 1
            continue

        if at_cmd_start:
            j = i
            while j < n and (stripped[j].isalnum() or stripped[j] == "_"):
                j += 1
            token = stripped[i:j]
            # Look ahead past whitespace for '=' (implicit field=value search filter)
            k = j
            while k < n and stripped[k].isspace():
                k += 1
            if token and (k >= n or stripped[k] != "="):
                cmd = token.lower()
                if cmd in _DETECTION_FORBIDDEN_SPL_COMMANDS:
                    raise ValueError(
                        f"Destructive or restricted SPL command '{cmd}' is not permitted in ES detections."
                    )
                if not allow_collect and cmd in _DETECTION_COLLECT_COMMANDS:
                    raise ValueError(f"SPL command '{cmd}' is not permitted here.")
            at_cmd_start = False
            i = j if j > i else i + 1
            continue

        i += 1

    if in_quote is not None:
        raise ValueError("Unclosed string literal in detection SPL.")
    if in_macro:
        raise ValueError("Unclosed macro backtick in detection SPL.")
    if in_triple_comment:
        raise ValueError("Unclosed triple-backtick comment in detection SPL.")
    if bracket_depth != 0:
        raise ValueError("Unbalanced subsearch brackets '[' / ']' in detection SPL.")


def _apply_backfill_snap(dt: datetime, snap_unit: str) -> datetime:
    unit = snap_unit.strip().lower()
    if unit in ("s", "sec", "second"):
        return dt.replace(microsecond=0)
    if unit in ("m", "min", "minute"):
        return dt.replace(second=0, microsecond=0)
    if unit in ("h", "hr", "hour"):
        return dt.replace(minute=0, second=0, microsecond=0)
    if unit in ("d", "day"):
        return dt.replace(hour=0, minute=0, second=0, microsecond=0)
    if unit == "w" or (len(unit) == 2 and unit[0] == "w" and unit[1] in "0123456"):
        target_dow = 0 if unit == "w" else int(unit[1])  # Splunk 0=Sun..6=Sat
        cur_dow = (dt.weekday() + 1) % 7
        delta_days = (cur_dow - target_dow) % 7
        snapped = dt - timedelta(days=delta_days)
        return snapped.replace(hour=0, minute=0, second=0, microsecond=0)
    if unit in ("mon", "month", "q", "qtr", "quarter", "y", "yr", "year"):
        raise ValueError(
            f"Unsupported backfill snap unit '@{unit}': month/quarter/year spans are disallowed."
        )
    raise ValueError(f"Unrecognized Splunk snap unit '@{snap_unit}'.")


def _parse_backfill_time(raw: str, *, now_ref: datetime) -> datetime:
    cleaned = str(raw or "").strip()
    if not cleaned:
        raise ValueError("Backfill time expression cannot be empty.")

    low = cleaned.lower()
    if low == "now":
        return now_ref

    snap_match = _BACKFILL_SNAP_RE.fullmatch(cleaned)
    if snap_match:
        return _apply_backfill_snap(now_ref, snap_match.group(1))

    rel_match = _BACKFILL_REL_RE.fullmatch(cleaned)
    if rel_match:
        amount = int(rel_match.group(1))
        unit_raw = rel_match.group(2).lower()
        snap_raw = rel_match.group(3)

        try:
            if unit_raw in ("s", "sec", "secs", "second", "seconds"):
                delta = timedelta(seconds=amount)
            elif unit_raw in ("m", "min", "mins", "minute", "minutes"):
                delta = timedelta(minutes=amount)
            elif unit_raw in ("h", "hr", "hrs", "hour", "hours"):
                delta = timedelta(hours=amount)
            elif unit_raw in ("d", "day", "days"):
                delta = timedelta(days=amount)
            elif unit_raw in ("w", "wk", "wks", "week", "weeks"):
                delta = timedelta(weeks=amount)
            else:
                raise ValueError(
                    f"Backfill unit '{unit_raw}' is not permitted; maximum backfill window is 7 days."
                )
            dt = now_ref + delta
        except OverflowError as exc:
            raise ValueError(f"Backfill relative time out of range: {raw!r}") from exc
        if snap_raw:
            dt = _apply_backfill_snap(dt, snap_raw)
        return dt

    if _BACKFILL_NUM_RE.fullmatch(cleaned):
        epoch_val = float(cleaned)
        try:
            return datetime.fromtimestamp(epoch_val, tz=UTC)
        except (OverflowError, OSError, ValueError) as exc:
            raise ValueError(f"Backfill time epoch out of range: {raw!r}") from exc

    parsed_iso = parse_iso_datetime(cleaned)
    if parsed_iso is not None:
        dt_iso, _has_time = parsed_iso
        return dt_iso.astimezone(UTC)
    raise ValueError(f"Unparseable Splunk backfill time expression: {raw!r}")


def validate_backfill_window(
    earliest_time: str,
    latest_time: str,
    *,
    now_ref: datetime | None = None,
) -> tuple[datetime, datetime]:
    """Parse and validate a bounded (<= 7 day) ES detection backfill window."""
    ref = now_ref or datetime.now(UTC)
    earliest_dt = _parse_backfill_time(earliest_time, now_ref=ref)
    latest_dt = _parse_backfill_time(latest_time, now_ref=ref)
    if latest_dt <= earliest_dt:
        raise ValueError(
            f"Backfill latest_time ({latest_time!r}) must be strictly after earliest_time ({earliest_time!r})."
        )
    span_seconds = (latest_dt - earliest_dt).total_seconds()
    if span_seconds > _MAX_BACKFILL_SECONDS:
        raise ValueError(
            f"Backfill window ({span_seconds / 86400:.2f} days) exceeds the 7-day maximum."
        )
    return earliest_dt, latest_dt
