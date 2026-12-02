"""Setting value validators, secret-map/tier parsers, and display masking."""

from __future__ import annotations

import json
import math
import re
from collections.abc import Mapping, Sequence
from typing import Any
from urllib.parse import urlsplit

from soclens.core_config.settings.specs_catalog import (
    _FALSY_VALUES,
    _TRUTHY_VALUES,
    COPILOT_SECRET_MANAGED_SETTING_KEYS,
    DB_SECRET_MANAGED_SETTING_KEYS,
    SECRET_MANAGED_SETTING_KEYS,
    SETTING_SPECS_BY_KEY,
    _clean_str,
    resolve_setting_key,
)


def _validate_url(value: str, *, require_scheme: bool) -> str | None:
    if require_scheme and not value.lower().startswith(("http://", "https://")):
        return "Must start with http:// or https://."
    candidate = value if "://" in value else f"https://{value}"
    if "://" in value and not candidate.lower().startswith(("http://", "https://")):
        return "Scheme must be http:// or https://."
    try:
        parsed = urlsplit(candidate)
        _ = parsed.port
    except ValueError as exc:
        return f"Invalid URL ({exc})."
    if not parsed.hostname:
        return "URL must include a valid hostname."
    return None


def parse_vault_ref_map(
    raw: str | Mapping[str, Any] | None,
    *,
    strict: bool = True,
) -> dict[str, str]:
    """Parse ``vault_secret_map`` JSON/mapping into ``{setting_key: canonical_ref}``."""
    if raw is None:
        return {}
    if isinstance(raw, str):
        stripped = raw.strip()
        if not stripped:
            return {}
        try:
            loaded: Any = json.loads(stripped)
        except ValueError as exc:
            raise ValueError(f"vault_secret_map must be valid JSON: {exc}") from exc
    elif isinstance(raw, Mapping):
        loaded = raw
    else:
        raise ValueError("vault_secret_map must be a JSON object or mapping.")

    if not isinstance(loaded, Mapping):
        raise ValueError("vault_secret_map must be a JSON object.")

    parsed: dict[str, str] = {}
    for raw_k, raw_v in loaded.items():
        if not isinstance(raw_k, str) or not raw_k.strip():
            raise ValueError("vault_secret_map keys must be non-empty strings.")
        canon = resolve_setting_key(raw_k) or raw_k.strip()
        if (
            canon not in SECRET_MANAGED_SETTING_KEYS
            and canon not in DB_SECRET_MANAGED_SETTING_KEYS
            and canon not in COPILOT_SECRET_MANAGED_SETTING_KEYS
        ):
            raise ValueError(f"Unsupported secret-managed setting key: {raw_k!r}.")
        if raw_v is None:
            if strict:
                raise ValueError(f"Vault reference for {canon!r} must be a non-empty string.")
            continue
        if not isinstance(raw_v, str):
            raise ValueError(f"Vault reference for {canon!r} must be a string.")
        if "\n" in raw_v or "\r" in raw_v:
            raise ValueError(f"Vault reference for {canon!r} cannot contain newlines.")
        cleaned = raw_v.strip()
        if not cleaned:
            if strict:
                raise ValueError(f"Vault reference for {canon!r} cannot be empty.")
            continue
        parsed[canon] = cleaned
    return parsed


def parse_vault_secret_map(
    raw: str | Mapping[str, Any] | None,
    *,
    strict: bool = True,
) -> dict[str, str]:
    """Parse ``vault_secret_map`` JSON/mapping into ``{setting_key: canonical_ref}``."""
    return parse_vault_ref_map(raw, strict=strict)


def serialize_vault_secret_map(mapping: Mapping[str, str | None]) -> str:
    """Serialize ``{setting_key: canonical_ref}`` into compact single-line JSON."""
    cleaned: dict[str, str] = {}
    for raw_k, raw_v in mapping.items():
        if not isinstance(raw_k, str) or not raw_k.strip():
            raise ValueError("vault_secret_map keys must be non-empty strings.")
        canon = resolve_setting_key(raw_k) or raw_k.strip()
        if (
            canon not in SECRET_MANAGED_SETTING_KEYS
            and canon not in DB_SECRET_MANAGED_SETTING_KEYS
            and canon not in COPILOT_SECRET_MANAGED_SETTING_KEYS
        ):
            raise ValueError(f"Unsupported secret-managed setting key: {raw_k!r}.")
        if raw_v is None:
            continue
        if not isinstance(raw_v, str):
            raise ValueError(f"Vault reference for {canon!r} must be a string.")
        if "\n" in raw_v or "\r" in raw_v:
            raise ValueError(f"Vault reference for {canon!r} cannot contain newlines.")
        val = raw_v.strip()
        if val:
            cleaned[canon] = val
    if not cleaned:
        return ""
    return json.dumps(cleaned, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def parse_s1_tier_rules(
    raw: str | Sequence[Any] | Mapping[str, Any] | None,
) -> list[tuple[str, re.Pattern[str]]]:
    """Parse ``s1_tier_rules`` into ordered ``[(tier_name, compiled_regex), ...]``."""
    if raw is None:
        return []
    if isinstance(raw, str):
        stripped = raw.strip()
        if not stripped:
            return []
        try:
            loaded: Any = json.loads(stripped)
        except ValueError as exc:
            raise ValueError(f"s1_tier_rules must be valid JSON: {exc}") from exc
    else:
        loaded = raw

    pairs: list[tuple[str, str]] = []
    if isinstance(loaded, Mapping):
        for tier_k, pat_v in loaded.items():
            if not isinstance(tier_k, str):
                raise ValueError("s1_tier_rules tier names must be non-empty strings.")
            if "\n" in tier_k or "\r" in tier_k:
                raise ValueError(f"s1_tier_rules tier name {tier_k!r} cannot contain newlines.")
            if not tier_k.strip():
                raise ValueError("s1_tier_rules tier names must be non-empty strings.")
            if not isinstance(pat_v, str):
                raise ValueError(f"s1_tier_rules pattern for {tier_k!r} must be a non-empty string.")
            if "\n" in pat_v or "\r" in pat_v:
                raise ValueError(
                    f"s1_tier_rules pattern for {tier_k.strip()!r} cannot contain newlines."
                )
            if not pat_v.strip():
                raise ValueError(f"s1_tier_rules pattern for {tier_k!r} must be a non-empty string.")
            pairs.append((tier_k.strip(), pat_v.strip()))
    elif isinstance(loaded, Sequence) and not isinstance(loaded, (str, bytes, bytearray)):
        for item in loaded:
            if isinstance(item, Mapping):
                tier_val = item.get("tier")
                pat_val = item.get("pattern") if item.get("pattern") is not None else item.get("regex")
            elif isinstance(item, Sequence) and not isinstance(item, (str, bytes, bytearray)) and len(item) == 2:
                tier_val, pat_val = item[0], item[1]
            else:
                raise ValueError(
                    "s1_tier_rules list entries must be {'tier': ..., 'pattern': ...} or [tier, pattern]."
                )
            if not isinstance(tier_val, str):
                raise ValueError("s1_tier_rules entry 'tier' must be a non-empty string.")
            if "\n" in tier_val or "\r" in tier_val:
                raise ValueError(f"s1_tier_rules entry 'tier' {tier_val!r} cannot contain newlines.")
            if not tier_val.strip():
                raise ValueError("s1_tier_rules entry 'tier' must be a non-empty string.")
            if not isinstance(pat_val, str):
                raise ValueError(
                    f"s1_tier_rules entry pattern for {tier_val!r} must be a non-empty string."
                )
            if "\n" in pat_val or "\r" in pat_val:
                raise ValueError(
                    f"s1_tier_rules pattern for {tier_val.strip()!r} cannot contain newlines."
                )
            if not pat_val.strip():
                raise ValueError(
                    f"s1_tier_rules entry pattern for {tier_val!r} must be a non-empty string."
                )
            pairs.append((tier_val.strip(), pat_val.strip()))
    else:
        raise ValueError("s1_tier_rules must be a JSON object or array.")

    compiled: list[tuple[str, re.Pattern[str]]] = []
    for tier_name, pattern_str in pairs:
        if "\n" in tier_name or "\r" in tier_name:
            raise ValueError(f"s1_tier_rules tier name {tier_name!r} cannot contain newlines.")
        if "\n" in pattern_str or "\r" in pattern_str:
            raise ValueError(f"s1_tier_rules pattern for {tier_name!r} cannot contain newlines.")
        try:
            regex = re.compile(pattern_str)
        except re.error as exc:
            raise ValueError(
                f"s1_tier_rules invalid regex for {tier_name!r}: {exc}"
            ) from exc
        compiled.append((tier_name, regex))
    return compiled


def parse_s1_site_tenant_map(
    raw: str | Mapping[str, Any] | None,
) -> dict[str, str]:
    """Parse ``s1_site_tenant_map`` JSON/mapping into ``{site_or_code: tenant_id}``."""
    if raw is None:
        return {}
    if isinstance(raw, str):
        stripped = raw.strip()
        if not stripped:
            return {}
        try:
            loaded: Any = json.loads(stripped)
        except ValueError as exc:
            raise ValueError(f"s1_site_tenant_map must be valid JSON: {exc}") from exc
    elif isinstance(raw, Mapping):
        loaded = raw
    else:
        raise ValueError("s1_site_tenant_map must be a JSON object or mapping.")

    if not isinstance(loaded, Mapping):
        raise ValueError("s1_site_tenant_map must be a JSON object.")

    result: dict[str, str] = {}
    for raw_k, raw_v in loaded.items():
        if isinstance(raw_k, (dict, list, bool)) or raw_k is None:
            raise ValueError("s1_site_tenant_map keys must be non-empty strings.")
        key_str = str(raw_k).strip()
        if not key_str:
            raise ValueError("s1_site_tenant_map keys must be non-empty strings.")
        if not isinstance(raw_v, str) or not raw_v.strip():
            raise ValueError(f"s1_site_tenant_map value for {key_str!r} must be a non-empty string.")
        if "\n" in raw_v or "\r" in raw_v:
            raise ValueError(f"s1_site_tenant_map value for {key_str!r} cannot contain newlines.")
        result[key_str] = raw_v.strip()
    return result


def validate_settings_values(values: Mapping[str, str | None]) -> list[tuple[str, str]]:
    """Validate candidate setting values, returning ``[(key, error_message), ...]``."""
    errors: list[tuple[str, str]] = []
    for raw_key, raw_val in values.items():
        if raw_val is None:
            continue
        raw_str = str(raw_val)
        canon = resolve_setting_key(raw_key) or raw_key.strip()
        spec = SETTING_SPECS_BY_KEY.get(canon)
        label = spec.label if spec is not None else canon

        if "\n" in raw_str or "\r" in raw_str:
            errors.append((canon, f"{label}: newline characters are not permitted."))
            continue

        cleaned = raw_str.strip()
        if not cleaned:
            continue

        if spec is None:
            continue

        if spec.choices and cleaned.lower() not in {c.lower() for c in spec.choices}:
            valid_choices = ", ".join(spec.choices)
            errors.append((canon, f"{label}: must be one of {valid_choices}."))
            continue

        if spec.value_type == "url":
            err = _validate_url(cleaned, require_scheme=True)
            if err:
                errors.append((canon, f"{label}: {err}"))
        elif spec.value_type == "host_url":
            err = _validate_url(cleaned, require_scheme=False)
            if err:
                errors.append((canon, f"{label}: {err}"))
        elif spec.value_type == "float":
            try:
                num = float(cleaned)
            except ValueError:
                errors.append((canon, f"{label}: must be a positive number."))
                continue
            if not math.isfinite(num) or num <= 0:
                errors.append((canon, f"{label}: must be greater than 0."))
        elif spec.value_type == "bool":
            if cleaned.lower() not in (_TRUTHY_VALUES | _FALSY_VALUES):
                errors.append((canon, f"{label}: must be true or false."))
        elif spec.value_type == "int":
            try:
                int_val = int(cleaned)
            except ValueError:
                errors.append((canon, f"{label}: must be a whole integer."))
                continue
            if canon == "db_port" and not (1 <= int_val <= 65535):
                errors.append((canon, f"{label}: must be between 1 and 65535."))
            elif canon == "db_pool_size" and int_val < 1:
                errors.append((canon, f"{label}: must be at least 1."))
            elif canon in {"db_max_overflow", "db_retention_days"} and int_val < 0:
                errors.append((canon, f"{label}: must be 0 or greater."))
        elif canon == "db_dsn":
            if "://" not in cleaned:
                errors.append((canon, f"{label}: must be a valid SQLAlchemy DSN URL."))
        elif canon == "vault_secret_map":
            try:
                parse_vault_secret_map(cleaned, strict=True)
            except ValueError as exc:
                errors.append((canon, f"{label}: {exc}"))
        elif canon == "soclens_timezone":
            try:
                from soclens.platform.timezone import resolve_timezone

                resolve_timezone(cleaned)
            except Exception as exc:
                errors.append((canon, f"{label}: {exc}"))
        elif canon == "s1_tier_rules":
            try:
                parse_s1_tier_rules(cleaned)
            except ValueError as exc:
                errors.append((canon, f"{label}: {exc}"))
        elif canon == "s1_site_tenant_map":
            try:
                parse_s1_site_tenant_map(cleaned)
            except ValueError as exc:
                errors.append((canon, f"{label}: {exc}"))
        elif canon == "splunk_es_saved_views":
            try:
                loaded_views: Any = json.loads(cleaned)
            except ValueError as exc:
                errors.append((canon, f"{label}: must be valid JSON ({exc})."))
                continue
            if isinstance(loaded_views, list):
                if not all(isinstance(item, dict) for item in loaded_views):
                    errors.append((canon, f"{label}: JSON list entries must be objects."))
            elif not isinstance(loaded_views, dict):
                errors.append((canon, f"{label}: must be a JSON object or list of objects."))
        elif canon == "splunk_es_tenant_field":
            if any(ch.isspace() for ch in cleaned):
                errors.append((canon, f"{label}: must be a single field name without whitespace."))
        elif canon in {"splunk_es_tenant_aliases", "splunk_es_custom_fields"}:
            if cleaned.startswith("["):
                try:
                    loaded_list: Any = json.loads(cleaned)
                except ValueError as exc:
                    errors.append((canon, f"{label}: invalid JSON list ({exc})."))
                    continue
                if not isinstance(loaded_list, list) or not all(
                    isinstance(item, str) and item.strip() for item in loaded_list
                ):
                    errors.append((canon, f"{label}: JSON list must contain non-empty strings."))
        elif canon == "ms_copilot_environment_id":
            low_env = cleaned.lower()
            if low_env in ("default", "~default") or low_env.startswith("default-"):
                errors.append(
                    (
                        canon,
                        f"{label}: use the Power Platform Environment GUID from Copilot Studio "
                        "(Settings -> Advanced -> Metadata), not 'default'.",
                    )
                )
            else:
                hex_only = re.sub(r"[^0-9a-f]", "", low_env)
                if len(hex_only) != 32 or not re.fullmatch(r"[0-9a-f-]+", low_env):
                    errors.append(
                        (
                            canon,
                            f"{label}: must be a 32-hex/36-char Power Platform Environment GUID.",
                        )
                    )
        elif canon in {"rf_additional_tokens", "s1_instances", "splunk_instances"}:
            try:
                loaded_insts: Any = json.loads(cleaned)
            except ValueError as exc:
                errors.append((canon, f"{label}: must be valid JSON ({exc})."))
                continue
            if not isinstance(loaded_insts, list) or not all(
                isinstance(item, dict) for item in loaded_insts
            ):
                errors.append((canon, f"{label}: must be a JSON array of objects."))
                continue
            for idx, item in enumerate(loaded_insts):
                if canon == "rf_additional_tokens":
                    b_url = str(item.get("base_url") or "").strip()
                    if b_url:
                        err = _validate_url(b_url, require_scheme=True)
                        if err:
                            errors.append((canon, f"{label} #{idx + 1} base_url: {err}"))
                elif canon == "s1_instances":
                    c_url = str(item.get("console_url") or "").strip()
                    if c_url:
                        err = _validate_url(c_url, require_scheme=False)
                        if err:
                            errors.append((canon, f"{label} #{idx + 1} console_url: {err}"))
                    t_raw = str(item.get("timeout") or "").strip()
                    if t_raw:
                        try:
                            t_num = float(t_raw)
                            if not math.isfinite(t_num) or t_num <= 0:
                                errors.append((canon, f"{label} #{idx + 1} timeout: must be > 0."))
                        except ValueError:
                            errors.append((canon, f"{label} #{idx + 1} timeout: must be a positive number."))
                elif canon == "splunk_instances":
                    h_url = str(item.get("host") or "").strip()
                    if h_url:
                        err = _validate_url(h_url, require_scheme=False)
                        if err:
                            errors.append((canon, f"{label} #{idx + 1} host: {err}"))

    return errors


def redact_display_value(value: str | None) -> str:
    """Mask sensitive tokens and credentials for safe terminal/UI display."""
    cleaned = _clean_str(value)
    if not cleaned:
        return ""
    if len(cleaned) <= 4:
        return "*" * len(cleaned)
    if len(cleaned) <= 10:
        return f"{cleaned[:2]}{'*' * (len(cleaned) - 4)}{cleaned[-2:]}"
    return f"{cleaned[:4]}...{cleaned[-4:]}"


def mask_secret(value: str | None) -> str:
    """Mask secret tokens and passwords for safe terminal/UI display."""
    return redact_display_value(value)


def _mask_proxy_userinfo(raw_url: str) -> str:
    cleaned = raw_url.strip()
    has_scheme = "://" in cleaned
    try:
        parsed = urlsplit(cleaned if has_scheme else f"//{cleaned}")
        if parsed.username is None and parsed.password is None:
            return cleaned
        host = parsed.hostname or ""
        if ":" in host:
            host = f"[{host}]"
        port_suffix = f":{parsed.port}" if parsed.port is not None else ""
        scheme_prefix = f"{parsed.scheme}://" if has_scheme and parsed.scheme else ""
        return f"{scheme_prefix}***@{host}{port_suffix}{parsed.path}"
    except ValueError:
        return "***"


def format_setting_display(
    key: str,
    value: str | None,
    *,
    reveal: bool = False,
) -> str:
    """Format a setting value for display, masking secrets unless ``reveal=True``."""
    cleaned = _clean_str(value)
    if cleaned is None:
        return ""
    if reveal:
        return cleaned
    spec = SETTING_SPECS_BY_KEY.get(key)
    if spec is not None and spec.secret:
        return redact_display_value(cleaned)
    if spec is not None and spec.mask_url_credentials:
        return _mask_proxy_userinfo(cleaned)
    return cleaned
