"""Sigma conversion configuration, constants, regexes, and SplunkBackend subclass."""

from __future__ import annotations

import json
import logging
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml
from sigma.backends.splunk import SplunkBackend

from soclens.core_config.config import ConfigurationError, get_rf_token, get_sigma_setting

logger = logging.getLogger("soclens.intel_engines.sigma")

CACHE_FILE_NAME = "sigma_rules_cache.json"
SIGMA_PIPELINES: tuple[str, ...] = (
    "splunk_windows",
    "splunk_windows_sysmon",
    "splunk_cim",
    "none",
)
SIGMA_OUTPUT_FORMATS: tuple[str, ...] = ("default", "data_model")

_CONTROL_CHARS_RE = re.compile(r"[ \t]*[\r\n\x00-\x1f\x7f]+[ \t]*")
_SPL_SEARCH_PREFIX_RE = re.compile(r"^search(?:\s|$)", re.IGNORECASE)
_SPL_EXISTING_INDEX_RE = re.compile(r"(?:^|\s|\()index\s*(?:=|IN\b)", re.IGNORECASE)
_SPL_TABLE_RE = re.compile(r"\|\s*table\b", re.IGNORECASE)
_SPL_TRAILING_TABLE_RE = re.compile(r"\s*\|\s*table\s+([^|]+?)\s*$", re.IGNORECASE)
_SPL_QUOTED_SIMPLE_INDEX_RE = re.compile(r'\bindex="([A-Za-z0-9_*.-]+)"')
_SPL_DEFERRED_MULTI_INDEX_RE = re.compile(
    r"^(?P<prefix>\|\s*rex\b.*?\|\s*search\s+)(?P<idx>\(index\s+IN\s*\([^)]+\)\))\s*",
    re.IGNORECASE | re.DOTALL,
)
_SIMPLE_INDEX_TOKEN_RE = re.compile(r"^[A-Za-z0-9_*.-]+$")
_KV_SPLIT_RE = re.compile(r"(?:;|,(?=\s*[A-Za-z0-9_.*:/-]+\s*=))")
_FIELD_SPLIT_RE = re.compile(r"[\s,]+")
_SPLIT_FILENAME_SANITIZE_RE = re.compile(r"[^a-z0-9._-]+")

_DEFAULT_STANZA_PREFIX = "Recorded Future Sigma (Automated) - "


class SigmaConfigurationError(ConfigurationError, RuntimeError):
    """Raised when Sigma operations require Recorded Future API credentials or config."""


class NoPipelineSplunkBackend(SplunkBackend):
    """Splunk backend allowing optional or dynamic processing pipelines."""

    requires_pipeline = False


def _clean_env_str(name: str) -> str | None:
    """Read an optional Sigma setting from session/env/saved user configuration."""
    return get_sigma_setting(name)


def _sanitize_ini_value(value: Any, default: str = "") -> str:
    """Flatten newlines and ASCII control characters into single spaces for Splunk INI files."""
    if value is None:
        return default
    text = str(value)
    cleaned = _CONTROL_CHARS_RE.sub(" ", text).strip()
    return cleaned if cleaned else default


def _resolve_client_token(client: Any) -> str | None:
    """Extract an API token from a client instance or fall back to environment config."""
    if client is not None:
        token = getattr(client, "api_token", None)
        if isinstance(token, str):
            stripped = token.strip()
            return stripped if stripped else None
        return token if token else None
    return get_rf_token(required=False)


def _dedupe_preserve_order(items: Iterable[str]) -> list[str]:
    """Deduplicate non-empty strings while preserving original insertion order."""
    seen: set[str] = set()
    result: list[str] = []
    for item in items:
        cleaned = item.strip()
        if cleaned and cleaned not in seen:
            seen.add(cleaned)
            result.append(cleaned)
    return result


def parse_field_list(raw: str | Iterable[str] | None) -> list[str]:
    """Parse comma- and/or whitespace-separated Splunk field names into an ordered unique list."""
    if raw is None:
        return []

    tokens: list[str] = []
    if isinstance(raw, str):
        sanitized = _sanitize_ini_value(raw)
        if sanitized:
            tokens.extend(part for part in _FIELD_SPLIT_RE.split(sanitized) if part)
    else:
        for item in raw:
            if item is None:
                continue
            sanitized = _sanitize_ini_value(str(item))
            if sanitized:
                tokens.extend(part for part in _FIELD_SPLIT_RE.split(sanitized) if part)

    return _dedupe_preserve_order(tokens)


def parse_key_value_mapping(
    raw: str | list[str] | tuple[str, ...] | Mapping[str, Any] | None,
    *,
    lowercase_keys: bool = True,
) -> dict[str, str | list[str]]:
    """Parse key=value strings, repeatable flag lists, JSON text, or dicts into a clean mapping."""
    if raw is None:
        return {}

    result: dict[str, str | list[str]] = {}

    def _normalize_key(key: Any) -> str:
        text = str(key).strip()
        return text.lower() if lowercase_keys else text

    def _normalize_val(val: Any) -> str | list[str] | None:
        if val is None:
            return None
        if isinstance(val, (list, tuple)):
            cleaned_list = [_sanitize_ini_value(item) for item in val if _sanitize_ini_value(item)]
            return cleaned_list if cleaned_list else None
        cleaned = _sanitize_ini_value(val)
        return cleaned if cleaned else None

    if isinstance(raw, Mapping):
        for k, v in raw.items():
            nk = _normalize_key(k)
            nv = _normalize_val(v)
            if nk and nv is not None:
                result[nk] = nv
        return result

    if isinstance(raw, str):
        text = raw.strip()
        if not text:
            return {}
        if text.startswith("{"):
            try:
                loaded = json.loads(text)
            except ValueError as exc:
                raise ValueError(f"Invalid JSON mapping '{raw}': {exc}") from exc
            if not isinstance(loaded, Mapping):
                raise ValueError(f"Expected JSON object mapping, got {type(loaded).__name__}.")
            return parse_key_value_mapping(loaded, lowercase_keys=lowercase_keys)
        segments = _KV_SPLIT_RE.split(text)
    elif isinstance(raw, (list, tuple)):
        segments = []
        for entry in raw:
            if not entry:
                continue
            entry_str = str(entry).strip()
            if entry_str.startswith("{"):
                result.update(parse_key_value_mapping(entry_str, lowercase_keys=lowercase_keys))
            else:
                segments.extend(_KV_SPLIT_RE.split(entry_str))
    else:
        raise ValueError(f"Unsupported mapping type: {type(raw).__name__}")

    for segment in segments:
        part = segment.strip()
        if not part:
            continue
        if "=" not in part:
            raise ValueError(f"Invalid mapping entry '{part}'; expected key=value format.")
        key_raw, val_raw = part.split("=", 1)
        nk = _normalize_key(key_raw)
        nv = _normalize_val(val_raw)
        if not nk or nv is None:
            raise ValueError(f"Invalid mapping entry '{part}'; key and value must be non-empty.")
        result[nk] = nv

    return result


def _parse_bool_flag(raw: Any, default: bool = True) -> bool:
    if isinstance(raw, bool):
        return raw
    if raw is None:
        return default
    text = str(raw).strip().lower()
    if text in ("1", "true", "yes", "on"):
        return True
    if text in ("0", "false", "no", "off"):
        return False
    return default


@dataclass
class SigmaConversionConfig:
    """Configuration profile controlling Sigma-to-Splunk index, field, and pipeline conversion."""

    index_map: dict[str, str | list[str]] = field(default_factory=dict)
    default_index: str | None = None
    index_override: str | None = None
    sourcetype_map: dict[str, str | list[str]] = field(default_factory=dict)
    field_map: dict[str, str | list[str]] = field(default_factory=dict)
    table_fields: str | None = None
    custom_table_fields: list[str] = field(default_factory=list)
    table_fields_map: dict[str, str | list[str]] = field(default_factory=dict)
    include_rule_fields: bool = True
    suppress_fields: str | None = None
    custom_suppress_fields: list[str] = field(default_factory=list)
    suppress_fields_map: dict[str, str | list[str]] = field(default_factory=dict)
    pipeline: str = "splunk_windows"
    pipeline_path: str | None = None
    output_format: str = "default"
    cron_schedule: str = "0 * * * *"
    earliest_time: str = "-70m"
    latest_time: str = "-10m"
    suppress_period: str = "86400s"
    stanza_prefix: str = _DEFAULT_STANZA_PREFIX
    security_domain: str = "threat"
    split_by_index: bool = True
    write_mode: str = "overwrite"

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SigmaConversionConfig:
        """Build a ``SigmaConversionConfig`` from a JSON/YAML mapping."""
        if not isinstance(data, Mapping):
            raise ValueError("Sigma configuration must be a mapping/object.")

        pipeline_val = _sanitize_ini_value(data.get("pipeline"), default="splunk_windows")
        output_fmt = _sanitize_ini_value(
            data.get("output_format"),
            default="data_model" if pipeline_val.lower() == "splunk_cim" else "default",
        ).lower()
        if output_fmt not in SIGMA_OUTPUT_FORMATS:
            raise ValueError(
                f"Unsupported Sigma output_format '{output_fmt}'. "
                f"Expected one of: {', '.join(SIGMA_OUTPUT_FORMATS)}."
            )

        raw_default_index = data.get("default_index")
        raw_index_override = data.get("index_override", data.get("index"))
        raw_table_fields = data.get("table_fields", data.get("default_table_fields"))
        raw_suppress_fields = data.get("suppress_fields", data.get("default_suppress_fields"))
        raw_pipeline_path = data.get("pipeline_path")

        if "stanza_prefix" in data and data.get("stanza_prefix") is not None:
            raw_prefix = data.get("stanza_prefix")
            resolved_prefix = _sanitize_ini_value(raw_prefix, default="")
            if (
                isinstance(raw_prefix, str)
                and raw_prefix.endswith(" ")
                and resolved_prefix
                and not resolved_prefix.endswith(" ")
            ):
                resolved_prefix = f"{resolved_prefix} "
        else:
            resolved_prefix = _DEFAULT_STANZA_PREFIX

        return cls(
            index_map=parse_key_value_mapping(data.get("index_map"), lowercase_keys=True),
            default_index=(
                _sanitize_ini_value(raw_default_index)
                if raw_default_index is not None and _sanitize_ini_value(raw_default_index)
                else None
            ),
            index_override=(
                _sanitize_ini_value(raw_index_override)
                if raw_index_override is not None and _sanitize_ini_value(raw_index_override)
                else None
            ),
            sourcetype_map=parse_key_value_mapping(
                data.get("sourcetype_map"), lowercase_keys=True
            ),
            field_map=parse_key_value_mapping(data.get("field_map"), lowercase_keys=False),
            table_fields=(
                _sanitize_ini_value(raw_table_fields) if raw_table_fields is not None else None
            ),
            custom_table_fields=parse_field_list(
                data.get("custom_table_fields", data.get("extra_table_fields"))
            ),
            table_fields_map=parse_key_value_mapping(
                data.get("table_fields_map"), lowercase_keys=True
            ),
            include_rule_fields=_parse_bool_flag(data.get("include_rule_fields"), default=True),
            suppress_fields=(
                _sanitize_ini_value(raw_suppress_fields)
                if raw_suppress_fields is not None
                else None
            ),
            custom_suppress_fields=parse_field_list(data.get("custom_suppress_fields")),
            suppress_fields_map=parse_key_value_mapping(
                data.get("suppress_fields_map"), lowercase_keys=True
            ),
            pipeline=pipeline_val,
            pipeline_path=(
                str(raw_pipeline_path).strip()
                if raw_pipeline_path is not None and str(raw_pipeline_path).strip()
                else None
            ),
            output_format=output_fmt,
            cron_schedule=_sanitize_ini_value(data.get("cron_schedule"), default="0 * * * *"),
            earliest_time=_sanitize_ini_value(data.get("earliest_time"), default="-70m"),
            latest_time=_sanitize_ini_value(data.get("latest_time"), default="-10m"),
            suppress_period=_sanitize_ini_value(data.get("suppress_period"), default="86400s"),
            stanza_prefix=resolved_prefix,
            security_domain=_sanitize_ini_value(data.get("security_domain"), default="threat"),
            split_by_index=_parse_bool_flag(data.get("split_by_index"), default=True),
            write_mode=_sanitize_ini_value(data.get("write_mode"), default="overwrite").lower(),
        )

    @classmethod
    def from_file(cls, path: str | Path) -> SigmaConversionConfig:
        """Load a ``SigmaConversionConfig`` from a JSON or YAML file."""
        file_path = Path(path).expanduser()
        if not file_path.is_file():
            raise FileNotFoundError(f"Sigma config file not found: {file_path}")
        raw_text = file_path.read_text(encoding="utf-8")
        suffix = file_path.suffix.lower()
        if suffix == ".json":
            loaded = json.loads(raw_text)
        else:
            loaded = yaml.safe_load(raw_text)
        if loaded is None:
            loaded = {}
        if not isinstance(loaded, Mapping):
            raise ValueError(
                f"Invalid Sigma config in '{file_path}': expected a mapping/object."
            )
        return cls.from_dict(loaded)

    @classmethod
    def from_env(cls) -> SigmaConversionConfig:
        """Build a ``SigmaConversionConfig`` from ``SOCLENS_*`` environment variables."""
        cfg = cls()
        return _apply_env_to_sigma_config(cfg)

    def to_dict(self) -> dict[str, Any]:
        """Serialize configuration values to a JSON-friendly dictionary."""
        return {
            "index_map": dict(self.index_map),
            "default_index": self.default_index,
            "index_override": self.index_override,
            "sourcetype_map": dict(self.sourcetype_map),
            "field_map": dict(self.field_map),
            "table_fields": self.table_fields,
            "custom_table_fields": list(self.custom_table_fields),
            "table_fields_map": dict(self.table_fields_map),
            "include_rule_fields": self.include_rule_fields,
            "suppress_fields": self.suppress_fields,
            "custom_suppress_fields": list(self.custom_suppress_fields),
            "suppress_fields_map": dict(self.suppress_fields_map),
            "pipeline": self.pipeline,
            "pipeline_path": self.pipeline_path,
            "output_format": self.output_format,
            "cron_schedule": self.cron_schedule,
            "earliest_time": self.earliest_time,
            "latest_time": self.latest_time,
            "suppress_period": self.suppress_period,
            "stanza_prefix": self.stanza_prefix,
            "security_domain": self.security_domain,
            "split_by_index": self.split_by_index,
            "write_mode": self.write_mode,
        }


def _apply_env_to_sigma_config(cfg: SigmaConversionConfig) -> SigmaConversionConfig:
    """Overlay ``SOCLENS_*`` environment variables onto a ``SigmaConversionConfig``."""
    env_index = _clean_env_str("SOCLENS_INDEX")
    if env_index is not None:
        cfg.index_override = env_index

    env_index_map = _clean_env_str("SOCLENS_INDEX_MAP")
    if env_index_map is not None:
        merged_idx = dict(cfg.index_map)
        merged_idx.update(parse_key_value_mapping(env_index_map, lowercase_keys=True))
        cfg.index_map = merged_idx

    env_default_idx = _clean_env_str("SOCLENS_DEFAULT_INDEX")
    if env_default_idx is not None:
        cfg.default_index = env_default_idx

    env_st_map = _clean_env_str("SOCLENS_SOURCETYPE_MAP")
    if env_st_map is not None:
        merged_st = dict(cfg.sourcetype_map)
        merged_st.update(parse_key_value_mapping(env_st_map, lowercase_keys=True))
        cfg.sourcetype_map = merged_st

    env_field_map = _clean_env_str("SOCLENS_FIELD_MAP")
    if env_field_map is not None:
        merged_fm = dict(cfg.field_map)
        merged_fm.update(parse_key_value_mapping(env_field_map, lowercase_keys=False))
        cfg.field_map = merged_fm

    env_table_fields = _clean_env_str("SOCLENS_DEFAULT_TABLE_FIELDS")
    if env_table_fields is not None:
        cfg.table_fields = env_table_fields

    env_custom_table = _clean_env_str("SOCLENS_CUSTOM_TABLE_FIELDS")
    if env_custom_table is not None:
        cfg.custom_table_fields = _dedupe_preserve_order(
            cfg.custom_table_fields + parse_field_list(env_custom_table)
        )

    env_table_map = _clean_env_str("SOCLENS_TABLE_FIELDS_MAP")
    if env_table_map is not None:
        merged_tm = dict(cfg.table_fields_map)
        merged_tm.update(parse_key_value_mapping(env_table_map, lowercase_keys=True))
        cfg.table_fields_map = merged_tm

    env_suppress = _clean_env_str("SOCLENS_DEFAULT_SUPPRESS_FIELDS")
    if env_suppress is not None:
        cfg.suppress_fields = env_suppress

    env_custom_suppress = _clean_env_str("SOCLENS_CUSTOM_SUPPRESS_FIELDS")
    if env_custom_suppress is not None:
        cfg.custom_suppress_fields = _dedupe_preserve_order(
            cfg.custom_suppress_fields + parse_field_list(env_custom_suppress)
        )

    env_suppress_map = _clean_env_str("SOCLENS_SUPPRESS_FIELDS_MAP")
    if env_suppress_map is not None:
        merged_sm = dict(cfg.suppress_fields_map)
        merged_sm.update(parse_key_value_mapping(env_suppress_map, lowercase_keys=True))
        cfg.suppress_fields_map = merged_sm

    env_pipeline = _clean_env_str("SOCLENS_SIGMA_PIPELINE")
    if env_pipeline is not None:
        cfg.pipeline = env_pipeline

    env_pipeline_path = _clean_env_str("SOCLENS_SIGMA_PIPELINE_PATH")
    if env_pipeline_path is not None:
        cfg.pipeline_path = env_pipeline_path

    env_output_fmt = _clean_env_str("SOCLENS_SIGMA_OUTPUT_FORMAT")
    if env_output_fmt is not None:
        cfg.output_format = env_output_fmt.lower()
    elif cfg.pipeline.lower().strip() == "splunk_cim" and cfg.output_format == "default":
        cfg.output_format = "data_model"

    return cfg


def load_sigma_config(config_path: str | Path | None = None) -> SigmaConversionConfig:
    """Load Sigma conversion config from file (or ``SOCLENS_SIGMA_CONFIG``) plus env overrides."""
    resolved_path: str | Path | None = config_path
    if resolved_path is None:
        resolved_path = _clean_env_str("SOCLENS_SIGMA_CONFIG")

    if resolved_path is not None:
        cfg = SigmaConversionConfig.from_file(resolved_path)
    else:
        cfg = SigmaConversionConfig()

    return _apply_env_to_sigma_config(cfg)
