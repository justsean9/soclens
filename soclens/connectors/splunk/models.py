"""Splunk Search Head REST API client, validator, and savedsearches.conf parser."""

from __future__ import annotations

import configparser
import csv
import glob
import json
import logging
import math
import re
import threading
from collections import deque
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from pathlib import Path
from typing import Any

import urllib3

logger = logging.getLogger("soclens.connectors.splunk")

_SSL_WARNING_LOCK = threading.Lock()
_SSL_WARNINGS_SUPPRESSED = False

_RETRYABLE_STATUS_CODES = frozenset({429, 500, 502, 503, 504})
_SPL_PREFIX_RE = re.compile(r"^(?:search(?:\s|$)|\|)", re.IGNORECASE)

_MC_V2_GET_WINDOW_LIMIT = 40
_MC_V2_WRITE_WINDOW_LIMIT = 24
_MC_V2_WINDOW_SECONDS = 10.2
_SPLUNK_RATE_BUCKETS_LOCK = threading.Lock()


class _SplunkRateLimitBucket:
    """Thread-safe sliding-window pacer and shared 429 cooldown state."""

    def __init__(self, max_requests: int, window_seconds: float) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self.lock = threading.Lock()
        self.timestamps: deque[float] = deque()
        self.cooldown_until: float = 0.0


_SPLUNK_RATE_BUCKETS: dict[tuple[str, str, str], _SplunkRateLimitBucket] = {}


def _get_splunk_rate_bucket(
    host: str, auth_key: str, bucket_name: str
) -> _SplunkRateLimitBucket:
    key = (host.rstrip("/").lower(), auth_key, bucket_name)
    with _SPLUNK_RATE_BUCKETS_LOCK:
        bucket = _SPLUNK_RATE_BUCKETS.get(key)
        if bucket is None:
            if bucket_name == "mc_v2_get":
                bucket = _SplunkRateLimitBucket(_MC_V2_GET_WINDOW_LIMIT, _MC_V2_WINDOW_SECONDS)
            elif bucket_name == "mc_v2_write":
                bucket = _SplunkRateLimitBucket(_MC_V2_WRITE_WINDOW_LIMIT, _MC_V2_WINDOW_SECONDS)
            else:
                bucket = _SplunkRateLimitBucket(0, 0.0)
            _SPLUNK_RATE_BUCKETS[key] = bucket
        return bucket


def _suppress_insecure_ssl_warnings() -> None:
    """Suppress urllib3 InsecureRequestWarning once in a thread-safe manner."""
    global _SSL_WARNINGS_SUPPRESSED
    if _SSL_WARNINGS_SUPPRESSED:
        return
    with _SSL_WARNING_LOCK:
        if not _SSL_WARNINGS_SUPPRESSED:
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
            _SSL_WARNINGS_SUPPRESSED = True


def _normalize_spl_query(raw_query: str) -> str:
    """Normalize an SPL search string without corrupting leading pipes or search keywords."""
    stripped = raw_query.strip()
    if not stripped:
        return ""
    if _SPL_PREFIX_RE.match(stripped):
        return stripped
    return f"search {stripped}"


def _escape_spl_literal(value: str) -> str:
    """Escape backslashes and double quotes for safe quoted SPL string literals."""
    return str(value).replace("\\", "\\\\").replace('"', '\\"')


def _parse_retry_after(header_value: str | None) -> float | None:
    """Parse numeric or HTTP-date Retry-After header, clamped to [0, 30] seconds."""
    if not header_value:
        return None
    raw = header_value.strip()
    if not raw:
        return None
    try:
        seconds = float(raw)
    except ValueError:
        try:
            dt = parsedate_to_datetime(raw)
        except (TypeError, ValueError, IndexError):
            return None
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=UTC)
        seconds = (dt - datetime.now(UTC)).total_seconds()
    if not math.isfinite(seconds):
        return None
    return min(max(seconds, 0.0), 30.0)


def _ends_with_single_backslash(line: str) -> bool:
    """Return True if a line ends with an odd number of trailing backslashes."""
    stripped = line.rstrip("\r\n")
    trailing = len(stripped) - len(stripped.rstrip("\\"))
    return trailing % 2 == 1


def _unfold_splunk_continuations(text: str) -> str:
    """Unfold Splunk savedsearches.conf trailing-backslash line continuations for ConfigParser."""
    lines = text.splitlines()
    unfolded: list[str] = []
    buffer: str | None = None

    for line in lines:
        if buffer is not None:
            cont = line.lstrip()
            if _ends_with_single_backslash(cont):
                part = cont[:-1].rstrip()
                buffer = f"{buffer} {part}".strip() if part else buffer
            else:
                joined = f"{buffer} {cont}".strip() if cont else buffer
                unfolded.append(joined)
                buffer = None
            continue

        stripped_left = line.lstrip()
        if not stripped_left.startswith(("#", ";")) and _ends_with_single_backslash(line):
            buffer = line[:-1].rstrip()
        else:
            unfolded.append(line)

    if buffer is not None:
        unfolded.append(buffer)

    return "\n".join(unfolded)


def _safe_int(value: Any, default: int = 0) -> int:
    if value is None or value == "":
        return default
    try:
        return int(value)
    except (TypeError, ValueError):
        try:
            return int(float(value))
        except (TypeError, ValueError):
            return default


def _safe_float(value: Any, default: float = 0.0) -> float:
    if value is None or value == "":
        return default
    try:
        parsed = float(value)
    except (TypeError, ValueError):
        return default
    return parsed if math.isfinite(parsed) else default


def _extract_first_entry_content(payload: Any) -> dict[str, Any]:
    if not isinstance(payload, dict):
        return {}
    entries = payload.get("entry")
    if not isinstance(entries, list) or not entries:
        return {}
    first = entries[0]
    if not isinstance(first, dict):
        return {}
    content = first.get("content")
    return content if isinstance(content, dict) else {}


def _extract_splunk_message_list(payload: Any) -> list[str]:
    if not isinstance(payload, dict):
        return []
    messages = payload.get("messages")
    if not isinstance(messages, list):
        return []
    texts: list[str] = []
    for msg in messages:
        if isinstance(msg, dict):
            text = msg.get("text")
            if text:
                texts.append(str(text))
        elif isinstance(msg, str) and msg.strip():
            texts.append(msg.strip())
    return texts


def _extract_splunk_messages(payload: Any) -> str:
    return "; ".join(_extract_splunk_message_list(payload))


def _normalize_result_fields(raw_fields: Any, results: list[dict[str, Any]]) -> list[str]:
    """Extract ordered field names from Splunk results payload or result rows."""
    names: list[str] = []
    seen: set[str] = set()
    if isinstance(raw_fields, list):
        for item in raw_fields:
            name: str | None = None
            if isinstance(item, dict):
                raw_name = item.get("name")
                if raw_name is not None and str(raw_name).strip():
                    name = str(raw_name)
            elif isinstance(item, str) and item.strip():
                name = item
            if name and name not in seen:
                seen.add(name)
                names.append(name)
    if not names:
        for row in results:
            if not isinstance(row, dict):
                continue
            for key in row:
                key_str = str(key)
                if key_str not in seen:
                    seen.add(key_str)
                    names.append(key_str)
    return names


def _safe_bool(value: Any, default: bool = False) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered in {"1", "true", "yes", "on"}:
            return True
        if lowered in {"0", "false", "no", "off", ""}:
            return False
    return default


def _format_csv_cell(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, list):
        return "; ".join(str(v) for v in value)
    if isinstance(value, dict):
        return json.dumps(value, ensure_ascii=False, sort_keys=True)
    return str(value)


def export_results_json(
    results: list[dict[str, Any]],
    output_path: Path | str,
) -> Path:
    """Export Splunk search result rows to a UTF-8 JSON file."""
    path = Path(output_path).expanduser()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(results, indent=2, ensure_ascii=False), encoding="utf-8")
    return path


def export_results_csv(
    results: list[dict[str, Any]],
    output_path: Path | str,
    fields: list[str] | None = None,
) -> Path:
    """Export Splunk search result rows to a UTF-8 CSV file."""
    path = Path(output_path).expanduser()
    path.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = list(fields) if fields else _normalize_result_fields(None, results)
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames, extrasaction="ignore")
        if fieldnames:
            writer.writeheader()
            for row in results:
                if isinstance(row, dict):
                    writer.writerow({k: _format_csv_cell(row.get(k)) for k in fieldnames})
    return path




def _resolve_conf_files(input_pattern: str | Path) -> list[Path]:
    pattern_str = str(input_pattern).strip()
    if not pattern_str:
        return []

    if not glob.has_magic(pattern_str):
        candidate = Path(pattern_str).expanduser()
        if candidate.is_file():
            return [candidate]
        if candidate.is_dir():
            return sorted(p for p in candidate.glob("*.conf") if p.is_file())

    matched = glob.glob(pattern_str, recursive="**" in pattern_str)
    return sorted({Path(p) for p in matched if Path(p).is_file()})


def parse_savedsearches_files(input_pattern: str | Path) -> list[dict[str, Any]]:
    """Parses configuration files matching a pattern/path and extracts saved searches."""
    logger.info("Searching for configuration files matching: %s", input_pattern)
    files = _resolve_conf_files(input_pattern)
    if not files:
        logger.info("No files found matching pattern: %s", input_pattern)
        return []

    searches: list[dict[str, Any]] = []
    for filepath in files:
        logger.info("Parsing savedsearches configuration: %s", filepath)
        config = configparser.ConfigParser(
            interpolation=None,
            strict=False,
            allow_no_value=True,
        )
        try:
            raw_text = filepath.read_text(encoding="utf-8-sig")
            unfolded_text = _unfold_splunk_continuations(raw_text)
            config.read_string(unfolded_text, source=str(filepath))
        except (configparser.Error, OSError, UnicodeDecodeError) as e:
            logger.error("Failed to parse file %s: %s", filepath, e)
            continue

        for section in config.sections():
            section_data = config[section]
            if "search" not in section_data:
                continue

            raw_search = section_data.get("search")
            if not isinstance(raw_search, str) or not raw_search.strip():
                logger.warning(
                    "Skipping stanza '%s' in %s with empty or null search key.",
                    section,
                    filepath.name,
                )
                continue

            raw_description = section_data.get("description")
            description = (
                raw_description.strip()
                if isinstance(raw_description, str) and raw_description.strip()
                else "No description provided."
            )

            searches.append(
                {
                    "stanza": section,
                    "search": raw_search.strip(),
                    "description": description,
                    "file": filepath.name,
                }
            )

    logger.info("Successfully loaded %d search stanzas from %d file(s).", len(searches), len(files))
    return searches
