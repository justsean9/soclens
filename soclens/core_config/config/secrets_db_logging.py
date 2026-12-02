"""Secret store hydration, Splunk ES / S1 tier helpers, logging, and database config."""

from __future__ import annotations

import json
import logging
import os
import sys
import threading
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

from soclens.core_config.config.ai_resolvers import _parse_positive_float
from soclens.core_config.config.http_transport import (
    get_rf_verify_ssl,
    is_global_insecure_ssl,
    parse_ssl_verify,
)
from soclens.core_config.config.models import (
    _COMPILED_DEFAULT_S1_TIER_RULES,
    _ERROR_LOG_LOCK,
    _LOG_FORMAT,
    ConfigurationError,
    S1TierConfig,
    SecretStoreConfig,
    SplunkESTenantConfig,
    _clean_optional_str,
    _eff_setting,
)
from soclens.core_config.config.service_resolvers import get_workspace_dir
from soclens.core_config.settings import (
    AKEYLESS_AUTH_MODES,
    COPILOT_SECRET_MANAGED_SETTING_KEYS,
    DB_SECRET_MANAGED_SETTING_KEYS,
    SECRET_MANAGED_SETTING_KEYS,
    SUPPORTED_SECRET_PROVIDERS,
    TSS_AUTH_MODES,
    VAULT_AUTH_MODES,
    get_active_profile_name,
    get_env_override_for_setting,
    get_session_override,
    parse_s1_site_tenant_map,
    parse_s1_tier_rules,
    parse_vault_ref_map,
    redact_display_value,
    set_session_overrides,
)

if TYPE_CHECKING:
    from soclens.storage_repos import DatabaseConfig

def _normalize_optional_url(value: str | None, *, default: str = "") -> str:
    cleaned = _clean_optional_str(value)
    if cleaned is None:
        return default
    return cleaned.rstrip("/")


def get_secret_store_config(
    *,
    provider: str | None = None,
    verify_ssl: bool | str | Path | None = None,
    timeout: float | str | None = None,
    secret_map: str | Mapping[str, str] | None = None,
    tss_base_url: str | None = None,
    tss_auth_mode: str | None = None,
    tss_username: str | None = None,
    tss_password: str | None = None,
    tss_domain: str | None = None,
    tss_client_id: str | None = None,
    tss_client_secret: str | None = None,
    tss_access_token: str | None = None,
    tss_platform_url: str | None = None,
    tss_folder_id: str | None = None,
    tss_api_version: str | None = None,
    tss_auto_comment: str | None = None,
    vault_addr: str | None = None,
    vault_auth_mode: str | None = None,
    vault_token: str | None = None,
    vault_role_id: str | None = None,
    vault_secret_id: str | None = None,
    vault_auth_mount: str | None = None,
    vault_kv_mount: str | None = None,
    vault_namespace: str | None = None,
    vault_prefix: str | None = None,
    op_connect_url: str | None = None,
    op_connect_token: str | None = None,
    op_vault_id: str | None = None,
    bw_serve_url: str | None = None,
    bw_master_password: str | None = None,
    bw_folder_id: str | None = None,
    bw_collection_id: str | None = None,
    bw_organization_id: str | None = None,
    akeyless_api_url: str | None = None,
    akeyless_auth_mode: str | None = None,
    akeyless_access_id: str | None = None,
    akeyless_access_key: str | None = None,
    akeyless_token: str | None = None,
    akeyless_prefix: str | None = None,
) -> SecretStoreConfig:
    """Resolve Secret Manager / PAM configuration from args, session, env, or saved settings."""
    raw_provider = (
        _clean_optional_str(provider)
        if provider is not None
        else _eff_setting("secret_provider", include_default=True)
    )
    resolved_provider = (raw_provider or "none").strip().lower()
    if resolved_provider not in SUPPORTED_SECRET_PROVIDERS:
        valid = ", ".join(SUPPORTED_SECRET_PROVIDERS)
        raise ConfigurationError(
            f"Unsupported secret store provider {raw_provider!r}. Expected one of: {valid}."
        )

    if verify_ssl is not None:
        resolved_verify: bool | str = parse_ssl_verify(verify_ssl, default=True)
    elif is_global_insecure_ssl():
        resolved_verify = False
    else:
        configured_verify = _eff_setting("secret_store_verify_ssl")
        if configured_verify is not None:
            resolved_verify = parse_ssl_verify(configured_verify, default=True)
        else:
            resolved_verify = get_rf_verify_ssl()

    raw_timeout: float | str | None = (
        timeout
        if timeout is not None
        else _eff_setting("secret_store_timeout", include_default=True)
    )
    resolved_timeout = _parse_positive_float(
        raw_timeout,
        default=15.0,
        name="SOCLENS_SECRET_STORE_TIMEOUT",
    )

    raw_secret_map: str | Mapping[str, str] | None = (
        secret_map if secret_map is not None else _eff_setting("vault_secret_map")
    )
    try:
        resolved_secret_map = parse_vault_ref_map(raw_secret_map, strict=False)
    except ValueError as exc:
        raise ConfigurationError(f"Invalid vault_secret_map: {exc}") from exc

    raw_tss_auth_mode = (
        _clean_optional_str(tss_auth_mode)
        if tss_auth_mode is not None
        else _eff_setting("tss_auth_mode", include_default=True)
    )
    resolved_tss_auth_mode = (raw_tss_auth_mode or "password").strip().lower()
    if resolved_tss_auth_mode not in TSS_AUTH_MODES:
        valid = ", ".join(TSS_AUTH_MODES)
        raise ConfigurationError(
            f"Invalid Secret Server auth mode {raw_tss_auth_mode!r}. Expected one of: {valid}."
        )

    raw_tss_api_ver = (
        _clean_optional_str(tss_api_version)
        if tss_api_version is not None
        else _clean_optional_str(os.environ.get("TSS_API_VERSION"))
    )
    resolved_tss_api_ver = (raw_tss_api_ver or "v1").strip().lower()
    if resolved_tss_api_ver not in {"v1", "v2"}:
        raise ConfigurationError(
            f"Invalid Secret Server API version {raw_tss_api_ver!r}. Expected 'v1' or 'v2'."
        )

    resolved_tss_auto_comment = (
        _clean_optional_str(tss_auto_comment)
        if tss_auto_comment is not None
        else _clean_optional_str(os.environ.get("TSS_AUTO_COMMENT"))
    )

    raw_vault_auth_mode = (
        _clean_optional_str(vault_auth_mode)
        if vault_auth_mode is not None
        else _eff_setting("vault_auth_mode", include_default=True)
    )
    resolved_vault_auth_mode = (raw_vault_auth_mode or "token").strip().lower()
    if resolved_vault_auth_mode not in VAULT_AUTH_MODES:
        valid = ", ".join(VAULT_AUTH_MODES)
        raise ConfigurationError(
            f"Invalid Vault auth mode {raw_vault_auth_mode!r}. Expected one of: {valid}."
        )

    raw_akeyless_auth_mode = (
        _clean_optional_str(akeyless_auth_mode)
        if akeyless_auth_mode is not None
        else _eff_setting("akeyless_auth_mode", include_default=True)
    )
    resolved_akeyless_auth_mode = (raw_akeyless_auth_mode or "access_key").strip().lower()
    if resolved_akeyless_auth_mode not in AKEYLESS_AUTH_MODES:
        valid = ", ".join(AKEYLESS_AUTH_MODES)
        raise ConfigurationError(
            f"Invalid Akeyless auth mode {raw_akeyless_auth_mode!r}. Expected one of: {valid}."
        )

    def _opt(explicit_val: str | None, key: str, *, include_default: bool = False) -> str | None:
        if explicit_val is not None:
            return _clean_optional_str(explicit_val)
        return _eff_setting(key, include_default=include_default)

    return SecretStoreConfig(
        provider=resolved_provider,
        verify_ssl=resolved_verify,
        timeout=resolved_timeout,
        secret_map=resolved_secret_map,
        tss_base_url=_normalize_optional_url(_opt(tss_base_url, "tss_base_url")),
        tss_auth_mode=resolved_tss_auth_mode,
        tss_username=_opt(tss_username, "tss_username"),
        tss_password=_opt(tss_password, "tss_password"),
        tss_domain=_opt(tss_domain, "tss_domain"),
        tss_client_id=_opt(tss_client_id, "tss_client_id"),
        tss_client_secret=_opt(tss_client_secret, "tss_client_secret"),
        tss_access_token=_opt(tss_access_token, "tss_access_token"),
        tss_platform_url=_normalize_optional_url(_opt(tss_platform_url, "tss_platform_url")),
        tss_folder_id=_opt(tss_folder_id, "tss_folder_id"),
        tss_api_version=resolved_tss_api_ver,
        tss_auto_comment=resolved_tss_auto_comment,
        vault_addr=_normalize_optional_url(_opt(vault_addr, "vault_addr")),
        vault_auth_mode=resolved_vault_auth_mode,
        vault_token=_opt(vault_token, "vault_token"),
        vault_role_id=_opt(vault_role_id, "vault_role_id"),
        vault_secret_id=_opt(vault_secret_id, "vault_secret_id"),
        vault_auth_mount=(_opt(vault_auth_mount, "vault_auth_mount", include_default=True) or "approle").strip("/"),
        vault_kv_mount=(_opt(vault_kv_mount, "vault_kv_mount", include_default=True) or "secret").strip("/"),
        vault_namespace=_opt(vault_namespace, "vault_namespace"),
        vault_prefix=_opt(vault_prefix, "vault_prefix"),
        op_connect_url=_normalize_optional_url(_opt(op_connect_url, "op_connect_url")),
        op_connect_token=_opt(op_connect_token, "op_connect_token"),
        op_vault_id=_opt(op_vault_id, "op_vault_id"),
        bw_serve_url=_normalize_optional_url(
            _opt(bw_serve_url, "bw_serve_url", include_default=True),
            default="http://127.0.0.1:8087",
        ),
        bw_master_password=_opt(bw_master_password, "bw_master_password"),
        bw_folder_id=_opt(bw_folder_id, "bw_folder_id"),
        bw_collection_id=_opt(bw_collection_id, "bw_collection_id"),
        bw_organization_id=_opt(bw_organization_id, "bw_organization_id"),
        akeyless_api_url=_normalize_optional_url(
            _opt(akeyless_api_url, "akeyless_api_url", include_default=True),
            default="https://api.akeyless.io",
        ),
        akeyless_auth_mode=resolved_akeyless_auth_mode,
        akeyless_access_id=_opt(akeyless_access_id, "akeyless_access_id"),
        akeyless_access_key=_opt(akeyless_access_key, "akeyless_access_key"),
        akeyless_token=_opt(akeyless_token, "akeyless_token"),
        akeyless_prefix=_opt(akeyless_prefix, "akeyless_prefix"),
    )


def hydrate_secrets_from_store(
    *,
    force: bool = False,
    overwrite_existing: bool = False,
    verify_ssl: bool | str | Path | None = None,
    stop_event: threading.Event | None = None,
) -> dict[str, str]:
    """Pull mapped secrets into process-local session overrides without writing to disk.

    Preserves environment variable precedence when ``overwrite_existing=False``.
    Returns ``{setting_key: masked_secret_value}``.
    """
    cfg = get_secret_store_config(verify_ssl=verify_ssl)
    if not cfg.is_enabled or not cfg.secret_map:
        return {}
    if stop_event is not None and stop_event.is_set():
        return {}

    allowed_secret_keys = (
        set(SECRET_MANAGED_SETTING_KEYS)
        | set(DB_SECRET_MANAGED_SETTING_KEYS)
        | set(COPILOT_SECRET_MANAGED_SETTING_KEYS)
    )
    target_map: dict[str, str] = {}
    for setting_key, ref in cfg.secret_map.items():
        if setting_key not in allowed_secret_keys:
            continue
        if not overwrite_existing and get_env_override_for_setting(setting_key) is not None:
            continue
        if not force:
            has_sess, sess_val = get_session_override(setting_key)
            if has_sess and sess_val is not None:
                continue
        target_map[setting_key] = ref

    if not target_map:
        return {}
    if stop_event is not None and stop_event.is_set():
        return {}

    from soclens.secret_stores import build_secret_store_provider

    with build_secret_store_provider(cfg, stop_event=stop_event) as provider:
        resolved = provider.resolve_mapped_settings(target_map)

    to_apply: dict[str, str] = {}
    for setting_key, resolved_val in resolved.items():
        if setting_key not in allowed_secret_keys:
            continue
        cleaned = _clean_optional_str(resolved_val)
        if cleaned is None:
            continue
        if not overwrite_existing and get_env_override_for_setting(setting_key) is not None:
            continue
        to_apply[setting_key] = cleaned

    if to_apply:
        set_session_overrides(to_apply, vault_hydrated=True)

    return {k: redact_display_value(v) for k, v in to_apply.items()}


def _parse_field_list(raw: str | Sequence[str] | None) -> tuple[str, ...]:
    if raw is None:
        return ()
    if isinstance(raw, str):
        stripped = raw.strip()
        if not stripped:
            return ()
        if stripped.startswith("["):
            try:
                loaded: Any = json.loads(stripped)
            except ValueError:
                loaded = None
            if isinstance(loaded, list):
                return tuple(str(item).strip() for item in loaded if str(item).strip())
        return tuple(part.strip() for part in stripped.split(",") if part.strip())
    return tuple(str(item).strip() for item in raw if str(item).strip())


def get_splunk_es_tenant_settings(
    *,
    tenant_field: str | None = None,
    tenant_aliases: str | Sequence[str] | None = None,
    custom_fields: str | Sequence[str] | None = None,
) -> SplunkESTenantConfig:
    """Resolve Splunk ES tenant extraction and pinned custom-field settings."""
    resolved_field = (
        _clean_optional_str(tenant_field)
        or _eff_setting("splunk_es_tenant_field")
        or _eff_setting("soclens_tenant_field")
        or "tenant_id"
    )
    resolved_aliases = (
        _parse_field_list(tenant_aliases)
        if tenant_aliases is not None
        else _parse_field_list(
            _eff_setting("splunk_es_tenant_aliases", include_default=True)
        )
    )
    if not resolved_aliases and tenant_aliases is None:
        resolved_aliases = ("org_id", "client_code", "customer_id")

    resolved_custom = (
        _parse_field_list(custom_fields)
        if custom_fields is not None
        else _parse_field_list(_eff_setting("splunk_es_custom_fields"))
    )

    return SplunkESTenantConfig(
        tenant_field=resolved_field,
        tenant_aliases=resolved_aliases,
        custom_fields=resolved_custom,
    )


def get_s1_tier_config(
    *,
    tier_rules: str | Sequence[Any] | Mapping[str, Any] | None = None,
    site_tenant_map: str | Mapping[str, Any] | None = None,
) -> S1TierConfig:
    """Resolve SentinelOne site tier rules and site-to-tenant override mapping."""
    raw_rules: str | Sequence[Any] | Mapping[str, Any] | None = (
        tier_rules if tier_rules is not None else _eff_setting("s1_tier_rules")
    )
    try:
        parsed_rules = parse_s1_tier_rules(raw_rules)
    except ValueError as exc:
        raise ConfigurationError(f"Invalid s1_tier_rules: {exc}") from exc

    compiled_rules = tuple(parsed_rules) if parsed_rules else _COMPILED_DEFAULT_S1_TIER_RULES

    raw_map: str | Mapping[str, Any] | None = (
        site_tenant_map
        if site_tenant_map is not None
        else _eff_setting("s1_site_tenant_map")
    )
    try:
        parsed_map = parse_s1_site_tenant_map(raw_map)
    except ValueError as exc:
        raise ConfigurationError(f"Invalid s1_site_tenant_map: {exc}") from exc

    return S1TierConfig(rules=compiled_rules, site_tenant_map=parsed_map)


def classify_site_tier(
    site_name: str,
    *,
    site_id: str | None = None,
    tier_rules: str | Sequence[Any] | Mapping[str, Any] | None = None,
    site_tenant_map: str | Mapping[str, Any] | None = None,
) -> tuple[str, str | None]:
    """Classify an S1 ``siteName`` into ``(tier, tenant_id)``."""
    cfg = get_s1_tier_config(tier_rules=tier_rules, site_tenant_map=site_tenant_map)
    tier, _site_code, tenant_id = cfg.classify_site(site_name, site_id=site_id)
    return tier, tenant_id


def extract_tenant_from_site_name(
    site_name: str,
    *,
    site_id: str | None = None,
    tier_rules: str | Sequence[Any] | Mapping[str, Any] | None = None,
    site_tenant_map: str | Mapping[str, Any] | None = None,
) -> str | None:
    """Return the mapped or regex-extracted ``tenant_id`` for an S1 site name."""
    _tier, tenant_id = classify_site_tier(
        site_name,
        site_id=site_id,
        tier_rules=tier_rules,
        site_tenant_map=site_tenant_map,
    )
    return tenant_id


def ensure_utf8_console() -> None:
    """Safely configure ``sys.stdout`` and ``sys.stderr`` for UTF-8 output.

    Prevents Windows ``cp1252`` ``UnicodeEncodeError`` while remaining safe on
    captured, redirected, ``StringIO``, ``None``, or mocked streams.
    """
    for stream in (sys.stdout, sys.stderr):
        if stream is None:
            continue
        reconfigure = getattr(stream, "reconfigure", None)
        if not callable(reconfigure):
            continue
        encoding = getattr(stream, "encoding", None)
        should_reconfigure = os.name == "nt" or not (
            isinstance(encoding, str) and encoding.lower() in ("utf-8", "utf8")
        )
        if not should_reconfigure:
            continue
        try:
            reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError, OSError, TypeError, LookupError):
            pass


def get_clean_subprocess_env(base_env: Mapping[str, str] | None = None) -> dict[str, str]:
    """Return environment with frozen library-path overrides restored for host binaries.

    PyInstaller frozen executables prepend ``_internal`` to ``LD_LIBRARY_PATH`` /
    ``DYLD_LIBRARY_PATH`` / ``DYLD_FRAMEWORK_PATH``. Spawning external host tools
    (browsers, Flatpak wrappers, ``secret-tool``, ``security``, ``az``, ``xdg-open``)
    with that override can crash them with shared-library symbol mismatches.
    """
    env = dict(os.environ if base_env is None else base_env)
    if getattr(sys, "frozen", False):
        for var in ("LD_LIBRARY_PATH", "DYLD_LIBRARY_PATH", "DYLD_FRAMEWORK_PATH"):
            orig_key = f"{var}_ORIG"
            if orig_key in env:
                orig_val = env[orig_key]
                if orig_val:
                    env[var] = orig_val
                else:
                    env.pop(var, None)
            else:
                env.pop(var, None)
    return env


def _resolve_level(level: int | str) -> int:
    """Convert a logging level name or integer to a numeric logging level."""
    if isinstance(level, int) and not isinstance(level, bool):
        return level
    if not isinstance(level, str):
        raise ConfigurationError(f"Invalid log level: {level!r}")
    name = level.strip().upper()
    resolved = logging.getLevelName(name)
    if isinstance(resolved, int):
        return resolved
    raise ConfigurationError(f"Invalid log level: {level!r}")


def configure_logging(
    level: int | str = logging.INFO,
    log_file: Path | str | None = None,
    workspace_dir: Path | str | None = None,
    stream: Any = None,
    *,
    enable_console: bool = True,
) -> logging.Logger:
    """Configure the ``soclens`` package logger idempotently across platforms."""
    ensure_utf8_console()
    numeric_level = _resolve_level(level)

    pkg_logger = logging.getLogger("soclens")
    pkg_logger.setLevel(numeric_level)
    formatter = logging.Formatter(_LOG_FORMAT)

    # Remove previously managed handlers to keep repeated calls idempotent.
    for existing in list(pkg_logger.handlers):
        if getattr(existing, "_soclens_managed", False):
            pkg_logger.removeHandler(existing)
            try:
                existing.close()
            except OSError:
                pass

    if enable_console or stream is not None:
        target_stream = stream if stream is not None else sys.stderr
        stream_handler = logging.StreamHandler(target_stream)
        stream_handler.setLevel(numeric_level)
        stream_handler.setFormatter(formatter)
        setattr(stream_handler, "_soclens_managed", True)
        pkg_logger.addHandler(stream_handler)

    if log_file is not None:
        log_path = Path(log_file).expanduser()
        if not log_path.is_absolute():
            log_path = get_workspace_dir(workspace_dir) / log_path
        log_path.parent.mkdir(parents=True, exist_ok=True)
        file_handler = logging.FileHandler(log_path, encoding="utf-8")
        file_handler.setLevel(numeric_level)
        file_handler.setFormatter(formatter)
        setattr(file_handler, "_soclens_managed", True)
        pkg_logger.addHandler(file_handler)

    return pkg_logger


def record_api_error(
    entry: dict[str, Any],
    log_dir: Path | str | None = None,
    workspace_dir: Path | str | None = None,
) -> Path:
    """Append a structured API error record as JSONL to ``logs/rf_api_errors.jsonl``.

    Creates parent directories if missing and uses a module-level lock for
    thread-safe concurrent writes.
    """
    target_dir = (
        Path(log_dir).expanduser().resolve()
        if log_dir is not None
        else get_workspace_dir(workspace_dir) / "logs"
    )
    target_dir.mkdir(parents=True, exist_ok=True)
    target_file = target_dir / "rf_api_errors.jsonl"

    trace_id = entry.get("trace_id") or entry.get("traceId")
    record: dict[str, Any] = {
        "timestamp": entry.get("timestamp")
        or datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "endpoint": entry.get("endpoint"),
        "method": entry.get("method"),
        "status_code": entry.get("status_code"),
        "trace_id": trace_id,
        "message": entry.get("message"),
        "reason": entry.get("reason"),
        "category": entry.get("category"),
    }
    for key, val in entry.items():
        if key not in record and key != "traceId":
            record[key] = val

    line = json.dumps(record, ensure_ascii=False, default=str) + "\n"
    with _ERROR_LOG_LOCK:
        with target_file.open("a", encoding="utf-8") as fh:
            fh.write(line)

    return target_file


def get_database_config(
    *,
    workspace_dir: Path | str | None = None,
    backend: str | None = None,
    sqlite_path: Path | str | None = None,
    dsn: str | None = None,
    host: str | None = None,
    port: int | str | None = None,
    database: str | None = None,
    username: str | None = None,
    password: str | None = None,
    ssl_mode: str | None = None,
    ssl_ca: str | None = None,
    ssl_cert: str | None = None,
    ssl_key: str | None = None,
    pool_size: int | str | None = None,
    max_overflow: int | str | None = None,
    retention_days: int | str | None = None,
    workstation_id: str | None = None,
    profile_name: str | None = None,
    analyst_id: str | None = None,
) -> DatabaseConfig:
    """Resolve unified SQLAlchemy database settings from args, session, env, or settings."""
    from soclens.storage_repos import DatabaseConfig

    def _opt_str(explicit: str | None, key: str, *, include_default: bool = False) -> str | None:
        if explicit is not None:
            return _clean_optional_str(explicit)
        return _eff_setting(key, include_default=include_default)

    def _opt_int(
        explicit: int | str | None,
        key: str,
        default: int | None = None,
    ) -> int | None:
        raw: Any = explicit if explicit is not None else _eff_setting(key, include_default=True)
        if raw is None or not str(raw).strip():
            return default
        try:
            return int(str(raw).strip())
        except ValueError as exc:
            raise ConfigurationError(f"Invalid integer for {key}: {raw!r}") from exc

    explicit_backend = _opt_str(backend, "db_backend", include_default=False)
    resolved_dsn = _opt_str(dsn, "db_dsn")
    if explicit_backend is not None:
        resolved_backend = explicit_backend
    elif resolved_dsn:
        low_dsn = resolved_dsn.strip().lower()
        if low_dsn.startswith(("postgresql", "postgres")):
            resolved_backend = "postgres"
        elif low_dsn.startswith(("mysql", "mariadb")):
            resolved_backend = "mysql"
        elif low_dsn.startswith("sqlite"):
            resolved_backend = "sqlite"
        else:
            resolved_backend = "custom"
    else:
        resolved_backend = _opt_str(None, "db_backend", include_default=True) or "sqlite"
    if sqlite_path is not None and str(sqlite_path).strip():
        resolved_sqlite: Path | str | None = sqlite_path
    else:
        raw_sq = _eff_setting("db_sqlite_path")
        if raw_sq:
            resolved_sqlite = raw_sq
        else:
            resolved_sqlite = get_workspace_dir(workspace_dir) / ".soclens_cache" / "soclens.db"

    return DatabaseConfig(
        backend=resolved_backend,
        sqlite_path=resolved_sqlite,
        dsn=resolved_dsn,
        host=_opt_str(host, "db_host") or "",
        port=_opt_int(port, "db_port", None),
        database=_opt_str(database, "db_name") or "",
        username=_opt_str(username, "db_user") or "",
        password=_opt_str(password, "db_password") or "",
        ssl_mode=_opt_str(ssl_mode, "db_ssl_mode") or "",
        ssl_ca=_opt_str(ssl_ca, "db_ssl_ca"),
        ssl_cert=_opt_str(ssl_cert, "db_ssl_cert"),
        ssl_key=_opt_str(ssl_key, "db_ssl_key"),
        pool_size=_opt_int(pool_size, "db_pool_size", 5) or 5,
        max_overflow=_opt_int(max_overflow, "db_max_overflow", 10) or 0,
        retention_days=(
            val if (val := _opt_int(retention_days, "db_retention_days", 90)) is not None else 90
        ),
        workstation_id=_opt_str(workstation_id, "workstation_id") or "",
        profile_name=_opt_str(profile_name, "soclens_profile") or get_active_profile_name(),
        analyst_id=_opt_str(analyst_id, "analyst_id") or "",
    )
