"""Encrypted settings catalog, profile store, validators, and resolution subpackage."""

from __future__ import annotations

from soclens.core_config.crypto import (
    ENCRYPTED_SETTINGS_CIPHER,
    ENCRYPTED_SETTINGS_SCHEMA_VERSION,
    ENCRYPTION_MODE_OS_KEYSTORE,
    ENCRYPTION_MODE_PASSPHRASE,
    MIN_PASSPHRASE_LENGTH,
    SUPPORTED_ENCRYPTION_MODES,
    SettingsCryptoError,
    SettingsDecryptionError,
    SettingsKeystoreError,
    SettingsLockedError,
    clear_unlocked_keys,
)
from soclens.core_config.settings.resolution import (
    _SESSION_LOCK as _SESSION_LOCK,
)
from soclens.core_config.settings.resolution import (
    _SESSION_OVERRIDES as _SESSION_OVERRIDES,
)
from soclens.core_config.settings.resolution import (
    _VAULT_HYDRATED_KEYS as _VAULT_HYDRATED_KEYS,
)
from soclens.core_config.settings.resolution import (
    clear_session_overrides,
    collect_env_importable_settings,
    describe_all_settings,
    get_effective_setting,
    get_env_override_for_setting,
    get_saved_setting,
    get_setting_with_source,
    is_vault_hydrated_setting,
    set_session_overrides,
)
from soclens.core_config.settings.resolution import (
    get_session_override as get_session_override,
)
from soclens.core_config.settings.specs_catalog import (
    _ALIAS_TO_KEY as _ALIAS_TO_KEY,
)
from soclens.core_config.settings.specs_catalog import (
    _DEFAULT_SETTINGS_PATH_OVERRIDE as _DEFAULT_SETTINGS_PATH_OVERRIDE,
)
from soclens.core_config.settings.specs_catalog import (
    _FALSY_VALUES as _FALSY_VALUES,
)
from soclens.core_config.settings.specs_catalog import (
    _PROFILE_NAME_RE as _PROFILE_NAME_RE,
)
from soclens.core_config.settings.specs_catalog import (
    _TRUTHY_VALUES as _TRUTHY_VALUES,
)
from soclens.core_config.settings.specs_catalog import (
    AKEYLESS_AUTH_MODES,
    APP_CONFIG_DIR_NAME,
    COPILOT_SECRET_MANAGED_SETTING_KEYS,
    DB_BACKEND_CHOICES,
    DB_SECRET_MANAGED_SETTING_KEYS,
    DB_SSL_MODE_CHOICES,
    DEFAULT_PROFILE,
    SECRET_MANAGED_SETTING_KEYS,
    SETTING_CATEGORIES,
    SETTING_SPECS,
    SETTING_SPECS_BY_KEY,
    SETTINGS_FILENAME,
    SETTINGS_SCHEMA_VERSION,
    SUPPORTED_SECRET_PROVIDERS,
    TSS_AUTH_MODES,
    VAULT_AUTH_MODES,
    SettingSpec,
    resolve_setting_key,
    validate_profile_name,
)
from soclens.core_config.settings.specs_catalog import (
    LLM_PROVIDER_CHOICES as LLM_PROVIDER_CHOICES,
)
from soclens.core_config.settings.specs_catalog import (
    MS_COPILOT_AUTH_MODES as MS_COPILOT_AUTH_MODES,
)
from soclens.core_config.settings.specs_catalog import (
    _clean_str as _clean_str,
)
from soclens.core_config.settings.specs_catalog import (
    register_setting_specs as register_setting_specs,
)
from soclens.core_config.settings.store_profiles import (
    _CACHE as _CACHE,
)
from soclens.core_config.settings.store_profiles import (
    _LAST_ERRORS as _LAST_ERRORS,
)
from soclens.core_config.settings.store_profiles import (
    _STORE_LOCK as _STORE_LOCK,
)
from soclens.core_config.settings.store_profiles import (
    _cache_key as _cache_key,
)
from soclens.core_config.settings.store_profiles import (
    _default_store as _default_store,
)
from soclens.core_config.settings.store_profiles import (
    _load_store_for_mutation as _load_store_for_mutation,
)
from soclens.core_config.settings.store_profiles import (
    _normalize_store as _normalize_store,
)
from soclens.core_config.settings.store_profiles import (
    _read_raw_settings_json as _read_raw_settings_json,
)
from soclens.core_config.settings.store_profiles import (
    _stat_signature as _stat_signature,
)
from soclens.core_config.settings.store_profiles import (
    _write_store_atomic as _write_store_atomic,
)
from soclens.core_config.settings.store_profiles import (
    clear_profile_settings,
    delete_profile,
    encrypt_settings_store,
    get_active_profile_name,
    get_last_load_error,
    get_profile_settings,
    get_settings_path,
    get_settings_storage_info,
    inspect_settings_encryption,
    invalidate_settings_cache,
    is_settings_locked,
    list_profiles,
    load_settings_store,
    lock_settings,
    rotate_settings_key,
    save_profile_settings,
    set_active_profile,
    unlock_settings,
)
from soclens.core_config.settings.validators_parsers import (
    _mask_proxy_userinfo as _mask_proxy_userinfo,
)
from soclens.core_config.settings.validators_parsers import (
    _validate_url as _validate_url,
)
from soclens.core_config.settings.validators_parsers import (
    format_setting_display,
    mask_secret,
    parse_s1_site_tenant_map,
    parse_s1_tier_rules,
    parse_vault_ref_map,
    parse_vault_secret_map,
    redact_display_value,
    serialize_vault_secret_map,
    validate_settings_values,
)

__all__ = [
    "APP_CONFIG_DIR_NAME",
    "COPILOT_SECRET_MANAGED_SETTING_KEYS",
    "DB_BACKEND_CHOICES",
    "DB_SECRET_MANAGED_SETTING_KEYS",
    "DB_SSL_MODE_CHOICES",
    "DEFAULT_PROFILE",
    "ENCRYPTED_SETTINGS_CIPHER",
    "ENCRYPTED_SETTINGS_SCHEMA_VERSION",
    "ENCRYPTION_MODE_OS_KEYSTORE",
    "ENCRYPTION_MODE_PASSPHRASE",
    "MIN_PASSPHRASE_LENGTH",
    "SECRET_MANAGED_SETTING_KEYS",
    "SETTING_CATEGORIES",
    "SETTING_SPECS",
    "SETTING_SPECS_BY_KEY",
    "SETTINGS_FILENAME",
    "SETTINGS_SCHEMA_VERSION",
    "SUPPORTED_ENCRYPTION_MODES",
    "SUPPORTED_SECRET_PROVIDERS",
    "SettingSpec",
    "SettingsCryptoError",
    "SettingsDecryptionError",
    "SettingsKeystoreError",
    "SettingsLockedError",
    "AKEYLESS_AUTH_MODES",
    "TSS_AUTH_MODES",
    "VAULT_AUTH_MODES",
    "clear_profile_settings",
    "clear_session_overrides",
    "clear_unlocked_keys",
    "collect_env_importable_settings",
    "delete_profile",
    "describe_all_settings",
    "encrypt_settings_store",
    "format_setting_display",
    "get_active_profile_name",
    "get_effective_setting",
    "get_env_override_for_setting",
    "get_last_load_error",
    "get_profile_settings",
    "get_saved_setting",
    "get_setting_with_source",
    "get_settings_path",
    "get_settings_storage_info",
    "inspect_settings_encryption",
    "invalidate_settings_cache",
    "is_settings_locked",
    "is_vault_hydrated_setting",
    "list_profiles",
    "load_settings_store",
    "lock_settings",
    "mask_secret",
    "parse_s1_site_tenant_map",
    "parse_s1_tier_rules",
    "parse_vault_ref_map",
    "parse_vault_secret_map",
    "redact_display_value",
    "resolve_setting_key",
    "rotate_settings_key",
    "save_profile_settings",
    "serialize_vault_secret_map",
    "set_active_profile",
    "set_session_overrides",
    "unlock_settings",
    "validate_profile_name",
    "validate_settings_values",
]
