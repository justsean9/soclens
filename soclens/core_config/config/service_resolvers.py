"""Service configuration resolvers for RF, Splunk, SentinelOne, OSINT, and Sigma."""

from __future__ import annotations

import json
import math
import os
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from soclens.core_config.config.http_transport import (
    _FALSY_VALUES,
    _TRUTHY_VALUES,
    get_rf_verify_ssl,
    is_global_insecure_ssl,
    parse_ssl_verify,
)
from soclens.core_config.config.models import (
    ConfigurationError,
    OSINTConfig,
    RFTokenInstance,
    SentinelOneConfig,
    SentinelOneInstance,
    SplunkConfig,
    SplunkInstance,
    _clean_optional_str,
    _eff_setting,
)
from soclens.core_config.settings import SETTING_SPECS_BY_KEY


def get_workspace_dir(explicit: Path | str | None = None) -> Path:
    """Resolve the active SOC workspace directory cross-platform.

    Resolution order:
    1. ``explicit`` path argument (if non-empty)
    2. Session override / ``SOCLENS_HOME`` env var / saved user setting
    3. Current working directory (``Path.cwd()``)

    Never resolves relative to ``__file__`` or ``site-packages``.
    """
    if explicit is not None:
        explicit_str = str(explicit).strip()
        if explicit_str:
            return Path(explicit_str).expanduser().resolve()

    configured_home = _eff_setting("soclens_home")
    if configured_home:
        return Path(configured_home).expanduser().resolve()

    return Path.cwd().resolve()


def get_rf_token(required: bool = True, explicit: str | None = None) -> str | None:
    """Resolve the Recorded Future Core API token.

    Checks ``explicit``, session override, ``RF_API_TOKEN`` /
    ``RECORDED_FUTURE_API_KEY``, and saved user settings.
    Raises ``ConfigurationError`` when ``required=True`` and no token is available.
    """
    token = _clean_optional_str(explicit) or _eff_setting("rf_api_token")
    if not token and required:
        raise ConfigurationError(
            "Recorded Future API token is required. Configure it in the Settings menu "
            "(Settings tab or 'soclens settings') or set RF_API_TOKEN / RECORDED_FUTURE_API_KEY."
        )
    return token


def get_rf_sandbox_token(
    required: bool = False,
    explicit: str | None = None,
    default_core_token: str | None = None,
) -> str | None:
    """Resolve the Recorded Future Sandbox API token.

    Checks ``explicit``, session/env ``RF_SANDBOX_TOKEN`` / saved setting,
    ``default_core_token``, then ``get_rf_token(required=False)``.
    Raises ``ConfigurationError`` when ``required=True`` and no token is available.
    """
    token = (
        _clean_optional_str(explicit)
        or _eff_setting("rf_sandbox_token")
        or _clean_optional_str(default_core_token)
        or get_rf_token(required=False)
    )
    if not token and required:
        raise ConfigurationError(
            "Recorded Future Sandbox API token is required. Configure it in the Settings menu "
            "or set RF_SANDBOX_TOKEN / RF_API_TOKEN."
        )
    return token


def get_rf_asi_key(required: bool = False, explicit: str | None = None) -> str | None:
    """Resolve the Recorded Future Attack Surface Intelligence (ASI) API key.

    Checks ``explicit``, session override, ``RF_ASI_API_KEY`` /
    ``SECURITYTRAILS_API_KEY``, and saved user settings.
    Raises ``ConfigurationError`` when ``required=True`` and no key is available.
    """
    key = _clean_optional_str(explicit) or _eff_setting("rf_asi_api_key")
    if not key and required:
        raise ConfigurationError(
            "Recorded Future ASI API key is required. Configure it in the Settings menu "
            "or set RF_ASI_API_KEY / SECURITYTRAILS_API_KEY."
        )
    return key


def get_rf_pfi_token(
    required: bool = False,
    explicit: str | None = None,
    default_core_token: str | None = None,
) -> str | None:
    """Resolve the Recorded Future Payment Fraud Intelligence (PFI) API token.

    Checks ``explicit``, session/env ``RF_PFI_TOKEN`` / saved setting,
    ``default_core_token``, then ``get_rf_token(required=False)``.
    Raises ``ConfigurationError`` when ``required=True`` and no token is available.
    """
    token = (
        _clean_optional_str(explicit)
        or _eff_setting("rf_pfi_token")
        or _clean_optional_str(default_core_token)
        or get_rf_token(required=False)
    )
    if not token and required:
        raise ConfigurationError(
            "Recorded Future PFI API token is required. Configure it in the Settings menu "
            "or set RF_PFI_TOKEN / RF_API_TOKEN."
        )
    return token


def get_rf_riskrecon_token(required: bool = False, explicit: str | None = None) -> str | None:
    """Resolve the Recorded Future RiskRecon API bearer token.

    Checks ``explicit``, session override, ``RF_RISKRECON_TOKEN`` /
    ``RISKRECON_API_TOKEN``, and saved user settings.
    Raises ``ConfigurationError`` when ``required=True`` and no token is available.
    """
    token = _clean_optional_str(explicit) or _eff_setting("rf_riskrecon_token")
    if not token and required:
        raise ConfigurationError(
            "Recorded Future RiskRecon token is required. Configure it in the Settings menu "
            "or set RF_RISKRECON_TOKEN / RISKRECON_API_TOKEN."
        )
    return token

_RF_SERVICE_BASE_URL_KEYS: dict[str, str] = {
    "core": "rf_base_url",
    "sandbox": "rf_sandbox_base_url",
    "asi": "rf_asi_base_url",
    "pfi": "rf_pfi_base_url",
    "riskrecon": "rf_riskrecon_base_url",
}


def get_rf_base_url(service: str = "core", explicit: str | None = None) -> str:
    """Resolve the Recorded Future base URL for ``service``."""
    clean_service = service.strip().lower()
    key = _RF_SERVICE_BASE_URL_KEYS.get(clean_service)
    if key is None:
        raise ConfigurationError(f"Unknown Recorded Future service: {service!r}")
    resolved = _clean_optional_str(explicit) or _eff_setting(key, include_default=True)
    if not resolved:
        spec = SETTING_SPECS_BY_KEY[key]
        resolved = spec.default or ""
    return resolved.rstrip("/")


def get_auto_approve() -> bool:
    """Return True when ``SOCLENS_AUTO_APPROVE`` or saved setting allows auto-approve."""
    raw = _eff_setting("soclens_auto_approve")
    if raw is None:
        return False
    return raw.strip().lower() in _TRUTHY_VALUES


def get_osint_config(
    *,
    enabled: bool | None = None,
    timeout: float | None = None,
    verify_ssl: bool | str | Path | None = None,
) -> OSINTConfig:
    """Resolve passive OSINT enrichment settings (explicit > session > env > saved > defaults)."""
    if enabled is not None:
        resolved_enabled = bool(enabled)
    else:
        raw_enabled = _eff_setting("osint_enabled", include_default=True)
        resolved_enabled = (
            raw_enabled.strip().lower() not in _FALSY_VALUES
            if raw_enabled is not None
            else True
        )

    if timeout is not None:
        resolved_timeout = max(1.0, float(timeout))
    else:
        raw_timeout = _eff_setting("osint_timeout", include_default=True)
        try:
            parsed_timeout = float(raw_timeout) if raw_timeout is not None else 8.0
            resolved_timeout = (
                parsed_timeout
                if math.isfinite(parsed_timeout) and parsed_timeout > 0
                else 8.0
            )
        except ValueError:
            resolved_timeout = 8.0

    if verify_ssl is not None:
        resolved_verify: bool | str = parse_ssl_verify(verify_ssl, default=True)
    elif is_global_insecure_ssl():
        resolved_verify = False
    else:
        resolved_verify = get_rf_verify_ssl()

    return OSINTConfig(
        enabled=resolved_enabled,
        timeout=resolved_timeout,
        verify_ssl=resolved_verify,
        vt_api_key=_clean_optional_str(_eff_setting("osint_vt_api_key")),
        abuseipdb_api_key=_clean_optional_str(_eff_setting("osint_abuseipdb_api_key")),
        abusech_api_key=_clean_optional_str(_eff_setting("osint_abusech_api_key")),
        otx_api_key=_clean_optional_str(_eff_setting("osint_otx_api_key")),
        urlscan_api_key=_clean_optional_str(_eff_setting("osint_urlscan_api_key")),
        greynoise_api_key=_clean_optional_str(_eff_setting("osint_greynoise_api_key")),
    )


def get_sigma_setting(key: str) -> str | None:
    """Resolve an optional Sigma configuration setting (session > env > saved)."""
    val = _eff_setting(key)
    if val is not None:
        return val
    return _clean_optional_str(os.environ.get(key))


def get_logo_overrides_file() -> str | None:
    """Resolve optional brand logo overrides file path (session > env > saved)."""
    return _eff_setting("rf_logo_overrides_file")


def get_ignored_hashes_file() -> str | None:
    """Resolve optional ignored logo hashes file path (session > env > saved)."""
    return _eff_setting("rf_ignored_hashes_file")


def get_ignored_hashes() -> str | None:
    """Resolve optional comma-separated ignored logo hashes (session > env > saved)."""
    return _eff_setting("rf_ignored_hashes")


def _parse_verify_ssl(raw_value: bool | str | Path | None) -> bool | str:
    """Normalize SPLUNK_VERIFY_SSL into bool or CA bundle path string."""
    return parse_ssl_verify(raw_value, default=False)


def get_splunk_config(
    host: str | None = None,
    token: str | None = None,
    username: str | None = None,
    password: str | None = None,
    app: str | None = None,
    verify_ssl: bool | str | Path | None = None,
    required: bool = False,
) -> SplunkConfig:
    """Load Splunk configuration from explicit args, environment, or saved user settings.

    Reads ``SPLUNK_HOST``, ``SPLUNK_TOKEN``, ``SPLUNK_USERNAME``, ``SPLUNK_PASSWORD``,
    ``SPLUNK_APP`` (default ``SplunkEnterpriseSecuritySuite``), and ``SPLUNK_VERIFY_SSL``.
    """
    raw_host = (
        _clean_optional_str(host)
        or _eff_setting("splunk_host")
        or "https://127.0.0.1:8089"
    )
    if not raw_host.lower().startswith(("http://", "https://")):
        raw_host = f"https://{raw_host}"
    normalized_host = raw_host.rstrip("/")

    resolved_token = (
        _clean_optional_str(token)
        if token is not None
        else _eff_setting("splunk_token")
    )
    resolved_username = (
        _clean_optional_str(username)
        if username is not None
        else _eff_setting("splunk_username")
    )
    resolved_password = (
        _clean_optional_str(password)
        if password is not None
        else _eff_setting("splunk_password")
    )
    resolved_app = (
        _clean_optional_str(app)
        if app is not None
        else _eff_setting("splunk_app")
    ) or "SplunkEnterpriseSecuritySuite"
    if verify_ssl is not None:
        resolved_verify = _parse_verify_ssl(verify_ssl)
    elif is_global_insecure_ssl():
        resolved_verify = False
    else:
        resolved_verify = _parse_verify_ssl(_eff_setting("splunk_verify_ssl"))

    config = SplunkConfig(
        host=normalized_host,
        token=resolved_token,
        username=resolved_username,
        password=resolved_password,
        app=resolved_app,
        verify_ssl=resolved_verify,
    )
    if required and not config.has_auth:
        raise ConfigurationError(
            "Splunk credentials are required. Configure them in the Settings menu "
            "or set SPLUNK_TOKEN or SPLUNK_USERNAME/SPLUNK_PASSWORD."
        )
    return config


def get_sentinelone_config(
    console_url: str | None = None,
    api_token: str | None = None,
    account_id: str | None = None,
    site_id: str | None = None,
    verify_ssl: bool | str | Path | None = None,
    timeout: float | None = None,
    required: bool = False,
) -> SentinelOneConfig:
    """Load SentinelOne Management API v2.1 config from args, env, or saved settings.

    Reads ``S1_CONSOLE_URL`` / ``SENTINELONE_URL``, ``S1_API_TOKEN`` /
    ``SENTINELONE_API_TOKEN``, ``S1_ACCOUNT_ID``, ``S1_SITE_ID``,
    ``S1_VERIFY_SSL`` (falling back to ``get_rf_verify_ssl()``), and ``S1_TIMEOUT``.
    """
    raw_url = _clean_optional_str(console_url) or _eff_setting("s1_console_url") or ""
    if raw_url and not raw_url.lower().startswith(("http://", "https://")):
        raw_url = f"https://{raw_url}"
    normalized_url = raw_url.rstrip("/")

    resolved_token = (
        _clean_optional_str(api_token)
        if api_token is not None
        else _eff_setting("s1_api_token")
    )
    resolved_account_id = (
        _clean_optional_str(account_id)
        if account_id is not None
        else _eff_setting("s1_account_id")
    )
    resolved_site_id = (
        _clean_optional_str(site_id)
        if site_id is not None
        else _eff_setting("s1_site_id")
    )

    if verify_ssl is not None:
        resolved_verify: bool | str = parse_ssl_verify(verify_ssl, default=True)
    elif is_global_insecure_ssl():
        resolved_verify = False
    else:
        configured_verify = _eff_setting("s1_verify_ssl")
        if configured_verify is not None:
            resolved_verify = parse_ssl_verify(configured_verify, default=True)
        else:
            resolved_verify = get_rf_verify_ssl()

    resolved_timeout = 30.0
    if timeout is not None:
        resolved_timeout = float(timeout)
    else:
        configured_timeout = _eff_setting("s1_timeout")
        if configured_timeout is not None:
            try:
                resolved_timeout = float(configured_timeout)
            except ValueError as exc:
                raise ConfigurationError(
                    f"Invalid S1_TIMEOUT value: {configured_timeout!r}"
                ) from exc
    if resolved_timeout <= 0:
        raise ConfigurationError(f"SentinelOne timeout must be positive, got {resolved_timeout!r}")

    config = SentinelOneConfig(
        console_url=normalized_url,
        api_token=resolved_token,
        account_id=resolved_account_id,
        site_id=resolved_site_id,
        verify_ssl=resolved_verify,
        timeout=resolved_timeout,
    )
    if required and not config.has_auth:
        raise ConfigurationError(
            "SentinelOne credentials are required. Configure them in the Settings menu "
            "or set S1_CONSOLE_URL (or SENTINELONE_URL) and "
            "S1_API_TOKEN (or SENTINELONE_API_TOKEN)."
        )
    return config


def _parse_instance_enabled(raw: Any, default: bool = True) -> bool:
    if raw is None:
        return default
    if isinstance(raw, bool):
        return raw
    s = str(raw).strip().lower()
    if not s:
        return default
    return s in {"1", "true", "yes", "on"}


def _parse_json_instance_list(raw: str | None) -> list[dict[str, Any]]:
    cleaned = _clean_optional_str(raw)
    if not cleaned:
        return []
    try:
        parsed = json.loads(cleaned)
    except ValueError:
        return []
    if not isinstance(parsed, list):
        return []
    return [dict(item) for item in parsed if isinstance(item, Mapping)]

def get_rf_token_instances(
    *, include_disabled: bool = False, include_unauthenticated: bool = False
) -> list[RFTokenInstance]:
    """Return all configured Recorded Future token instances (primary + additional)."""
    instances: list[RFTokenInstance] = []
    primary_tok = get_rf_token(required=False)
    primary_url = get_rf_base_url("core")
    if primary_tok or include_unauthenticated:
        instances.append(
            RFTokenInstance(
                instance_id="primary",
                label="Primary RF Token",
                api_token=primary_tok or "",
                base_url=primary_url,
                enabled=True,
                is_primary=True,
            )
        )

    seen_ids = {"primary"}
    for idx, item in enumerate(_parse_json_instance_list(_eff_setting("rf_additional_tokens"))):
        tok = _clean_optional_str(item.get("api_token"))
        if not tok and not include_unauthenticated:
            continue
        enabled = _parse_instance_enabled(item.get("enabled"), default=True)
        if not include_disabled and not enabled:
            continue
        inst_id = _clean_optional_str(item.get("id")) or f"rf-{idx + 2}"
        while inst_id in seen_ids:
            inst_id = f"{inst_id}-{idx + 2}"
        seen_ids.add(inst_id)
        label = _clean_optional_str(item.get("label")) or f"RF Token {idx + 2}"
        raw_url = _clean_optional_str(item.get("base_url")) or primary_url
        if raw_url and not raw_url.lower().startswith(("http://", "https://")):
            raw_url = f"https://{raw_url}"
        instances.append(
            RFTokenInstance(
                instance_id=inst_id,
                label=label,
                api_token=tok or "",
                base_url=raw_url.rstrip("/"),
                enabled=enabled,
                is_primary=False,
            )
        )
    return instances


def get_sentinelone_instances(
    *,
    verify_ssl: bool | str | Path | None = None,
    include_disabled: bool = False,
    include_unauthenticated: bool = False,
) -> list[SentinelOneInstance]:
    """Return all configured SentinelOne instances (primary + additional)."""
    instances: list[SentinelOneInstance] = []
    primary_cfg = get_sentinelone_config(verify_ssl=verify_ssl, required=False)
    if primary_cfg.has_auth or (include_unauthenticated and primary_cfg.console_url):
        instances.append(
            SentinelOneInstance(
                instance_id="primary",
                label="Primary SentinelOne",
                config=primary_cfg,
                enabled=True,
                is_primary=True,
            )
        )

    seen_ids = {"primary"}
    for idx, item in enumerate(_parse_json_instance_list(_eff_setting("s1_instances"))):
        raw_url = _clean_optional_str(item.get("console_url")) or ""
        tok = _clean_optional_str(item.get("api_token"))
        if not raw_url or (not tok and not include_unauthenticated):
            continue
        enabled = _parse_instance_enabled(item.get("enabled"), default=True)
        if not include_disabled and not enabled:
            continue
        if not raw_url.lower().startswith(("http://", "https://")):
            raw_url = f"https://{raw_url}"
        normalized_url = raw_url.rstrip("/")

        if verify_ssl is not None:
            resolved_verify: bool | str = parse_ssl_verify(verify_ssl, default=True)
        elif is_global_insecure_ssl():
            resolved_verify = False
        else:
            raw_item_verify = _clean_optional_str(item.get("verify_ssl"))
            if raw_item_verify is not None:
                resolved_verify = parse_ssl_verify(raw_item_verify, default=True)
            else:
                resolved_verify = primary_cfg.verify_ssl

        resolved_timeout = 30.0
        raw_timeout = _clean_optional_str(item.get("timeout"))
        if raw_timeout is not None:
            try:
                parsed_t = float(raw_timeout)
                if math.isfinite(parsed_t) and parsed_t > 0:
                    resolved_timeout = parsed_t
            except ValueError:
                pass

        cfg = SentinelOneConfig(
            console_url=normalized_url,
            api_token=tok,
            account_id=_clean_optional_str(item.get("account_id")),
            site_id=_clean_optional_str(item.get("site_id")),
            verify_ssl=resolved_verify,
            timeout=resolved_timeout,
        )
        inst_id = _clean_optional_str(item.get("id")) or f"s1-{idx + 2}"
        while inst_id in seen_ids:
            inst_id = f"{inst_id}-{idx + 2}"
        seen_ids.add(inst_id)
        label = _clean_optional_str(item.get("label")) or f"SentinelOne {idx + 2}"
        instances.append(
            SentinelOneInstance(
                instance_id=inst_id,
                label=label,
                config=cfg,
                enabled=enabled,
                is_primary=False,
            )
        )
    return instances


def get_splunk_instances(
    *,
    app: str | None = None,
    verify_ssl: bool | str | Path | None = None,
    include_disabled: bool = False,
    include_unauthenticated: bool = False,
) -> list[SplunkInstance]:
    """Return all configured Splunk / Splunk ES instances (primary + additional)."""
    instances: list[SplunkInstance] = []
    primary_cfg = get_splunk_config(app=app, verify_ssl=verify_ssl, required=False)
    if primary_cfg.has_auth or (include_unauthenticated and primary_cfg.host):
        instances.append(
            SplunkInstance(
                instance_id="primary",
                label="Primary Splunk",
                config=primary_cfg,
                enabled=True,
                is_primary=True,
            )
        )

    seen_ids = {"primary"}
    for idx, item in enumerate(_parse_json_instance_list(_eff_setting("splunk_instances"))):
        raw_host = _clean_optional_str(item.get("host")) or ""
        tok = _clean_optional_str(item.get("token"))
        user = _clean_optional_str(item.get("username"))
        pwd = _clean_optional_str(item.get("password"))
        if not raw_host or (not tok and not (user and pwd) and not include_unauthenticated):
            continue
        enabled = _parse_instance_enabled(item.get("enabled"), default=True)
        if not include_disabled and not enabled:
            continue
        if not raw_host.lower().startswith(("http://", "https://")):
            raw_host = f"https://{raw_host}"
        resolved_app = _clean_optional_str(app) or _clean_optional_str(item.get("app")) or "SplunkEnterpriseSecuritySuite"
        if verify_ssl is not None:
            resolved_verify = _parse_verify_ssl(verify_ssl)
        elif is_global_insecure_ssl():
            resolved_verify = False
        else:
            resolved_verify = _parse_verify_ssl(_clean_optional_str(item.get("verify_ssl")))
        cfg = SplunkConfig(
            host=raw_host.rstrip("/"),
            token=tok,
            username=user,
            password=pwd,
            app=resolved_app,
            verify_ssl=resolved_verify,
        )
        inst_id = _clean_optional_str(item.get("id")) or f"splunk-{idx + 2}"
        while inst_id in seen_ids:
            inst_id = f"{inst_id}-{idx + 2}"
        seen_ids.add(inst_id)
        label = _clean_optional_str(item.get("label")) or f"Splunk {idx + 2}"
        instances.append(
            SplunkInstance(
                instance_id=inst_id,
                label=label,
                config=cfg,
                enabled=enabled,
                is_primary=False,
            )
        )
    return instances
