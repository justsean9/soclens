"""Hybrid AES-256-GCM settings encryption & OS keystore subpackage."""

from __future__ import annotations

from soclens.core_config.crypto.envelope import (
    _CRYPTO_LOCK as _CRYPTO_LOCK,
)
from soclens.core_config.crypto.envelope import (
    _MANUALLY_LOCKED_PATHS as _MANUALLY_LOCKED_PATHS,
)
from soclens.core_config.crypto.envelope import (
    _UNLOCKED_KEYS as _UNLOCKED_KEYS,
)
from soclens.core_config.crypto.envelope import (
    _remember_unlocked_key as _remember_unlocked_key,
)
from soclens.core_config.crypto.envelope import (
    _UnlockedKeyState as _UnlockedKeyState,
)
from soclens.core_config.crypto.envelope import (
    _unwrap_dek as _unwrap_dek,
)
from soclens.core_config.crypto.envelope import (
    _wrap_dek_os_keystore as _wrap_dek_os_keystore,
)
from soclens.core_config.crypto.envelope import (
    _wrap_dek_passphrase as _wrap_dek_passphrase,
)
from soclens.core_config.crypto.envelope import (
    clear_unlocked_keys,
    decrypt_settings_envelope,
    encrypt_settings_payload,
    get_unlocked_key_state,
    inspect_settings_file_encryption,
)
from soclens.core_config.crypto.os_keystores import (
    _DEFAULT_KEYFILE_PATH_OVERRIDE as _DEFAULT_KEYFILE_PATH_OVERRIDE,
)
from soclens.core_config.crypto.os_keystores import (
    DEFAULT_ARGON2_HASH_LEN,
    DEFAULT_ARGON2_MEMORY_COST,
    DEFAULT_ARGON2_PARALLELISM,
    DEFAULT_ARGON2_TIME_COST,
    DEFAULT_KEYCHAIN_ACCOUNT,
    DEFAULT_SCRYPT_N,
    DEFAULT_SCRYPT_P,
    DEFAULT_SCRYPT_R,
    ENCRYPTED_SETTINGS_CIPHER,
    ENCRYPTED_SETTINGS_FORMAT,
    ENCRYPTED_SETTINGS_SCHEMA_VERSION,
    ENCRYPTION_MODE_OS_KEYSTORE,
    ENCRYPTION_MODE_PASSPHRASE,
    KEY_BACKEND_LABELS,
    KEY_LENGTH_BYTES,
    KEY_PROTECTION_ARGON2ID_PASSPHRASE,
    KEY_PROTECTION_LINUX_SECRET_SERVICE,
    KEY_PROTECTION_LOCAL_KEYFILE,
    KEY_PROTECTION_MACOS_KEYCHAIN,
    KEY_PROTECTION_SCRYPT_PASSPHRASE,
    KEY_PROTECTION_WINDOWS_DPAPI,
    KEYCHAIN_SERVICE_NAME,
    KEYFILE_FILENAME,
    LEGACY_ENCRYPTED_SETTINGS_CIPHER,
    LEGACY_SALT_LENGTH_BYTES,
    MIN_PASSPHRASE_LENGTH,
    NONCE_LENGTH_BYTES,
    SALT_LENGTH_BYTES,
    SUPPORTED_ENCRYPTED_SETTINGS_CIPHERS,
    SUPPORTED_ENCRYPTION_MODES,
    SettingsCryptoError,
    SettingsDecryptionError,
    SettingsKeystoreError,
    SettingsLockedError,
    detect_default_os_keystore_backend,
    get_env_passphrase,
    get_local_keyfile_path,
    get_preferred_encryption_mode,
    is_encrypted_envelope,
)
from soclens.core_config.crypto.os_keystores import (
    MAX_SCRYPT_N as MAX_SCRYPT_N,
)
from soclens.core_config.crypto.os_keystores import (
    MIN_SCRYPT_N as MIN_SCRYPT_N,
)
from soclens.core_config.crypto.os_keystores import (
    _b64d as _b64d,
)
from soclens.core_config.crypto.os_keystores import (
    _b64e as _b64e,
)
from soclens.core_config.crypto.os_keystores import (
    _build_payload_aad as _build_payload_aad,
)
from soclens.core_config.crypto.os_keystores import (
    _canonical_json_bytes as _canonical_json_bytes,
)
from soclens.core_config.crypto.os_keystores import (
    _clean_subprocess_env as _clean_subprocess_env,
)
from soclens.core_config.crypto.os_keystores import (
    _derive_scrypt_kek as _derive_scrypt_kek,
)
from soclens.core_config.crypto.os_keystores import (
    _dpapi_available as _dpapi_available,
)
from soclens.core_config.crypto.os_keystores import (
    _dpapi_protect as _dpapi_protect,
)
from soclens.core_config.crypto.os_keystores import (
    _dpapi_unprotect as _dpapi_unprotect,
)
from soclens.core_config.crypto.os_keystores import (
    _find_linux_secret_tool as _find_linux_secret_tool,
)
from soclens.core_config.crypto.os_keystores import (
    _find_macos_security_bin as _find_macos_security_bin,
)
from soclens.core_config.crypto.os_keystores import (
    _key_fingerprint as _key_fingerprint,
)
from soclens.core_config.crypto.os_keystores import (
    _linux_secret_service_get_kek as _linux_secret_service_get_kek,
)
from soclens.core_config.crypto.os_keystores import (
    _linux_secret_service_store_kek as _linux_secret_service_store_kek,
)
from soclens.core_config.crypto.os_keystores import (
    _load_keyfile_store as _load_keyfile_store,
)
from soclens.core_config.crypto.os_keystores import (
    _local_keyfile_get_kek as _local_keyfile_get_kek,
)
from soclens.core_config.crypto.os_keystores import (
    _local_keyfile_get_or_create_kek as _local_keyfile_get_or_create_kek,
)
from soclens.core_config.crypto.os_keystores import (
    _macos_keychain_get_kek as _macos_keychain_get_kek,
)
from soclens.core_config.crypto.os_keystores import (
    _macos_keychain_store_kek as _macos_keychain_store_kek,
)
from soclens.core_config.crypto.os_keystores import (
    _resolve_path_key as _resolve_path_key,
)
from soclens.core_config.crypto.os_keystores import (
    _unwrap_dek_with_kek as _unwrap_dek_with_kek,
)
from soclens.core_config.crypto.os_keystores import (
    _validate_safe_token as _validate_safe_token,
)
from soclens.core_config.crypto.os_keystores import (
    _wrap_dek_with_kek as _wrap_dek_with_kek,
)
from soclens.core_config.crypto.os_keystores import (
    _write_keyfile_store_atomic as _write_keyfile_store_atomic,
)

__all__ = [
    "DEFAULT_ARGON2_HASH_LEN",
    "DEFAULT_ARGON2_MEMORY_COST",
    "DEFAULT_ARGON2_PARALLELISM",
    "DEFAULT_ARGON2_TIME_COST",
    "DEFAULT_KEYCHAIN_ACCOUNT",
    "DEFAULT_SCRYPT_N",
    "DEFAULT_SCRYPT_P",
    "DEFAULT_SCRYPT_R",
    "ENCRYPTED_SETTINGS_CIPHER",
    "ENCRYPTED_SETTINGS_FORMAT",
    "ENCRYPTED_SETTINGS_SCHEMA_VERSION",
    "ENCRYPTION_MODE_OS_KEYSTORE",
    "ENCRYPTION_MODE_PASSPHRASE",
    "KEY_BACKEND_LABELS",
    "KEY_LENGTH_BYTES",
    "KEY_PROTECTION_ARGON2ID_PASSPHRASE",
    "KEY_PROTECTION_LINUX_SECRET_SERVICE",
    "KEY_PROTECTION_LOCAL_KEYFILE",
    "KEY_PROTECTION_MACOS_KEYCHAIN",
    "KEY_PROTECTION_SCRYPT_PASSPHRASE",
    "KEY_PROTECTION_WINDOWS_DPAPI",
    "KEYCHAIN_SERVICE_NAME",
    "KEYFILE_FILENAME",
    "LEGACY_ENCRYPTED_SETTINGS_CIPHER",
    "LEGACY_SALT_LENGTH_BYTES",
    "MIN_PASSPHRASE_LENGTH",
    "NONCE_LENGTH_BYTES",
    "SALT_LENGTH_BYTES",
    "SUPPORTED_ENCRYPTED_SETTINGS_CIPHERS",
    "SUPPORTED_ENCRYPTION_MODES",
    "SettingsCryptoError",
    "SettingsDecryptionError",
    "SettingsKeystoreError",
    "SettingsLockedError",
    "clear_unlocked_keys",
    "decrypt_settings_envelope",
    "detect_default_os_keystore_backend",
    "encrypt_settings_payload",
    "get_env_passphrase",
    "get_local_keyfile_path",
    "get_preferred_encryption_mode",
    "get_unlocked_key_state",
    "inspect_settings_file_encryption",
    "is_encrypted_envelope",
]
