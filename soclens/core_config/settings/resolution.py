"""Effective setting resolution precedence (session > saved > env > default)."""

from __future__ import annotations

import os
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from soclens.core_config.settings.specs_catalog import (
    _FALSY_VALUES,
    _SESSION_LOCK,
    _SESSION_OVERRIDES,
    _TRUTHY_VALUES,
    _VAULT_HYDRATED_KEYS,
    SETTING_SPECS,
    SETTING_SPECS_BY_KEY,
    _clean_str,
    resolve_setting_key,
)
from soclens.core_config.settings.store_profiles import (
    get_profile_settings,
)
from soclens.core_config.settings.validators_parsers import format_setting_display


def set_session_overrides(
    overrides: Mapping[str, str | None],
    *,
    vault_hydrated: bool = False,
) -> None:
    """Update process-local session overrides without mutating ``os.environ``."""
    with _SESSION_LOCK:
        for key, val in overrides.items():
            canon = resolve_setting_key(key) or key.strip()
            cleaned = _clean_str(val)
            if cleaned is None:
                _SESSION_OVERRIDES.pop(canon, None)
                _VAULT_HYDRATED_KEYS.discard(canon)
            else:
                _SESSION_OVERRIDES[canon] = cleaned
                if vault_hydrated:
                    _VAULT_HYDRATED_KEYS.add(canon)
                else:
                    _VAULT_HYDRATED_KEYS.discard(canon)


def clear_session_overrides(keys: tuple[str, ...] | list[str] | None = None) -> None:
    """Clear all or selected process-local session overrides."""
    with _SESSION_LOCK:
        if keys is None:
            _SESSION_OVERRIDES.clear()
            _VAULT_HYDRATED_KEYS.clear()
        else:
            for key in keys:
                canon = resolve_setting_key(key) or key.strip()
                _SESSION_OVERRIDES.pop(canon, None)
                _VAULT_HYDRATED_KEYS.discard(canon)


def is_vault_hydrated_setting(key: str) -> bool:
    """Return True if ``key`` currently holds a vault-hydrated session override."""
    canon = resolve_setting_key(key) or key.strip()
    with _SESSION_LOCK:
        return canon in _VAULT_HYDRATED_KEYS and _SESSION_OVERRIDES.get(canon) is not None


def get_session_override(key: str) -> tuple[bool, str | None]:
    """Return ``(is_present, value)`` for a process-local session override."""
    canon = resolve_setting_key(key) or key.strip()
    with _SESSION_LOCK:
        if canon in _SESSION_OVERRIDES:
            return True, _SESSION_OVERRIDES[canon]
    return False, None


def get_saved_setting(
    key: str,
    *,
    profile: str | None = None,
    settings_path: Path | str | None = None,
) -> str | None:
    """Return a single saved setting from ``profile`` (or the active profile)."""
    canon = resolve_setting_key(key) or key.strip()
    prof = get_profile_settings(profile=profile, settings_path=settings_path)
    return _clean_str(prof.get(canon))


def get_env_override_for_setting(key: str) -> tuple[str, str] | None:
    """Return ``(env_var_name, normalized_value)`` if an env var is set for ``key``."""
    canon = resolve_setting_key(key) or key.strip()
    spec = SETTING_SPECS_BY_KEY.get(canon)
    if spec is None:
        return None

    if canon == "rf_verify_ssl":
        raw_verify = _clean_str(os.environ.get("RF_VERIFY_SSL"))
        if raw_verify is not None:
            return ("RF_VERIFY_SSL", raw_verify)
        for insecure_var in ("RF_INSECURE_SSL", "SOCLENS_INSECURE_SSL"):
            raw_insec = _clean_str(os.environ.get(insecure_var))
            if raw_insec is not None:
                low = raw_insec.lower()
                if low in _TRUTHY_VALUES:
                    return (insecure_var, "false")
                if low in _FALSY_VALUES:
                    return (insecure_var, "true")
                return (insecure_var, raw_insec)
        return None

    for env_name in spec.env_vars:
        raw_val = _clean_str(os.environ.get(env_name))
        if raw_val is not None:
            return (env_name, raw_val)
    return None


def get_setting_with_source(
    key: str,
    *,
    profile: str | None = None,
    settings_path: Path | str | None = None,
) -> tuple[str | None, str]:
    """Resolve ``(value, source)`` for ``key``.

    ``source`` is one of ``"session"``, ``"env:<VAR>"``, ``"settings"``,
    ``"default"``, or ``"unset"``.
    """
    canon = resolve_setting_key(key) or key.strip()
    spec = SETTING_SPECS_BY_KEY.get(canon)

    if profile is None:
        has_sess, sess_val = get_session_override(canon)
        if has_sess:
            return (sess_val, "session") if sess_val is not None else (None, "unset")

    env_hit = get_env_override_for_setting(canon)
    if env_hit is not None:
        return env_hit[1], f"env:{env_hit[0]}"

    saved = get_saved_setting(canon, profile=profile, settings_path=settings_path)
    if saved is not None:
        return saved, "settings"

    if spec is not None and spec.default is not None:
        return spec.default, "default"

    return None, "unset"


def get_effective_setting(
    key: str,
    *,
    include_default: bool = False,
    settings_path: Path | str | None = None,
) -> str | None:
    """Resolve a setting value checking session override, environment, and saved settings."""
    val, source = get_setting_with_source(key, settings_path=settings_path)
    if source == "default" and not include_default:
        return None
    return val


def collect_env_importable_settings() -> dict[str, str]:
    """Collect all recognized settings currently populated in ``os.environ``."""
    imported: dict[str, str] = {}
    for spec in SETTING_SPECS:
        hit = get_env_override_for_setting(spec.key)
        if hit is not None:
            imported[spec.key] = hit[1]
    return imported


def describe_all_settings(
    *,
    reveal: bool = False,
    profile: str | None = None,
    settings_path: Path | str | None = None,
) -> list[dict[str, Any]]:
    """Build a structured summary of every registered setting, its value, and source."""
    saved_map = get_profile_settings(profile=profile, settings_path=settings_path)
    items: list[dict[str, Any]] = []
    for spec in SETTING_SPECS:
        val, source = get_setting_with_source(
            spec.key,
            profile=profile,
            settings_path=settings_path,
        )
        saved_val = _clean_str(saved_map.get(spec.key))
        env_hit = get_env_override_for_setting(spec.key)
        items.append(
            {
                "key": spec.key,
                "category": spec.category,
                "label": spec.label,
                "env_vars": list(spec.env_vars),
                "secret": spec.secret,
                "value": format_setting_display(spec.key, val, reveal=reveal),
                "saved_value": format_setting_display(spec.key, saved_val, reveal=reveal),
                "has_saved": saved_val is not None,
                "env_override": env_hit[0] if env_hit is not None else None,
                "source": source,
                "default": spec.default,
                "description": spec.description,
            }
        )
    return items
