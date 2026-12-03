"""Authenticated AES-256-GCM settings envelope encryption, decryption, and session key cache."""

from __future__ import annotations

import copy
import json
import logging
import os
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidTag

from soclens.core_config.crypto.os_keystores import (
    DEFAULT_ARGON2_MEMORY_COST,
    DEFAULT_ARGON2_PARALLELISM,
    DEFAULT_ARGON2_TIME_COST,
    DEFAULT_KEYCHAIN_ACCOUNT,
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
    _b64d,
    _b64e,
    _build_payload_aad,
    _derive_argon2id_kek,
    _derive_scrypt_kek,
    _dpapi_protect,
    _dpapi_unprotect,
    _facade_attr,
    _linux_secret_service_get_kek,
    _linux_secret_service_store_kek,
    _local_keyfile_get_kek,
    _local_keyfile_get_or_create_kek,
    _macos_keychain_get_kek,
    _macos_keychain_store_kek,
    _make_aead,
    _resolve_path_key,
    _unwrap_dek_with_kek,
    _validate_safe_token,
    _wrap_dek_with_kek,
    detect_default_os_keystore_backend,
    get_env_passphrase,
    get_preferred_encryption_mode,
    is_encrypted_envelope,
)

logger = logging.getLogger("soclens.core_config.crypto")

_CRYPTO_LOCK = threading.RLock()


@dataclass
class _UnlockedKeyState:
    """In-memory unlocked DEK and envelope key-protection header for a single settings file."""

    mode: str
    dek: bytes
    key_protection: dict[str, Any]


_UNLOCKED_KEYS: dict[Path, _UnlockedKeyState] = {}
_MANUALLY_LOCKED_PATHS: set[Path] = set()


def _wrap_dek_os_keystore(
    dek: bytes,
    *,
    rotate_kek: bool = False,
) -> dict[str, Any]:
    """Wrap ``dek`` using the active OS keystore (with headless Linux keyfile fallback)."""
    backend = _facade_attr("detect_default_os_keystore_backend", detect_default_os_keystore_backend)()
    explicit_override = bool((os.environ.get("SOCLENS_SETTINGS_KEYSTORE") or "").strip())

    if backend == KEY_PROTECTION_WINDOWS_DPAPI:
        entropy_salt = os.urandom(SALT_LENGTH_BYTES)
        entropy = b"soclens-settings-dpapi-v1:" + entropy_salt
        wrapped = _facade_attr("_dpapi_protect", _dpapi_protect)(dek, entropy=entropy)
        return {
            "type": KEY_PROTECTION_WINDOWS_DPAPI,
            "entropy_salt": _b64e(entropy_salt),
            "wrapped_dek": _b64e(wrapped),
        }

    if backend == KEY_PROTECTION_MACOS_KEYCHAIN:
        account = (
            f"master-kek-{os.urandom(4).hex()}" if rotate_kek else DEFAULT_KEYCHAIN_ACCOUNT
        )
        try:
            kek = None if rotate_kek else _facade_attr("_macos_keychain_get_kek", _macos_keychain_get_kek)(KEYCHAIN_SERVICE_NAME, account)
            if kek is None:
                kek = os.urandom(KEY_LENGTH_BYTES)
                _facade_attr("_macos_keychain_store_kek", _macos_keychain_store_kek)(KEYCHAIN_SERVICE_NAME, account, kek)
            meta = {
                "type": KEY_PROTECTION_MACOS_KEYCHAIN,
                "service": KEYCHAIN_SERVICE_NAME,
                "account": account,
                "wrap_cipher": ENCRYPTED_SETTINGS_CIPHER,
            }
            wrap_nonce, wrapped = _wrap_dek_with_kek(dek, kek, meta=meta, cipher=ENCRYPTED_SETTINGS_CIPHER)
            return {
                **meta,
                "wrap_nonce": _b64e(wrap_nonce),
                "wrapped_dek": _b64e(wrapped),
            }
        except SettingsKeystoreError as exc:
            if explicit_override:
                raise
            logger.warning(
                "macOS Keychain unavailable (%s); falling back to local keyfile.",
                exc,
            )

    if backend == KEY_PROTECTION_LINUX_SECRET_SERVICE:
        account = (
            f"master-kek-{os.urandom(4).hex()}" if rotate_kek else DEFAULT_KEYCHAIN_ACCOUNT
        )
        try:
            kek = (
                None
                if rotate_kek
                else _facade_attr("_linux_secret_service_get_kek", _linux_secret_service_get_kek)(KEYCHAIN_SERVICE_NAME, account)
            )
            if kek is None:
                kek = os.urandom(KEY_LENGTH_BYTES)
                _facade_attr("_linux_secret_service_store_kek", _linux_secret_service_store_kek)(KEYCHAIN_SERVICE_NAME, account, kek)
            meta = {
                "type": KEY_PROTECTION_LINUX_SECRET_SERVICE,
                "service": KEYCHAIN_SERVICE_NAME,
                "account": account,
                "wrap_cipher": ENCRYPTED_SETTINGS_CIPHER,
            }
            wrap_nonce, wrapped = _wrap_dek_with_kek(dek, kek, meta=meta, cipher=ENCRYPTED_SETTINGS_CIPHER)
            return {
                **meta,
                "wrap_nonce": _b64e(wrap_nonce),
                "wrapped_dek": _b64e(wrapped),
            }
        except SettingsKeystoreError as exc:
            if explicit_override:
                raise
            logger.warning(
                "Linux Secret Service unavailable (%s); falling back to local keyfile.",
                exc,
            )

    key_id, kek = _facade_attr("_local_keyfile_get_or_create_kek", _local_keyfile_get_or_create_kek)(rotate=rotate_kek)
    meta = {
        "type": KEY_PROTECTION_LOCAL_KEYFILE,
        "key_id": key_id,
        "wrap_cipher": ENCRYPTED_SETTINGS_CIPHER,
    }
    wrap_nonce, wrapped = _wrap_dek_with_kek(dek, kek, meta=meta, cipher=ENCRYPTED_SETTINGS_CIPHER)
    return {
        **meta,
        "wrap_nonce": _b64e(wrap_nonce),
        "wrapped_dek": _b64e(wrapped),
    }


def _wrap_dek_passphrase(dek: bytes, passphrase: str) -> dict[str, Any]:
    if not isinstance(passphrase, str) or len(passphrase) < MIN_PASSPHRASE_LENGTH:
        raise ValueError(
            f"Master passphrase must be at least {MIN_PASSPHRASE_LENGTH} characters long."
        )
    time_cost = int(_facade_attr("DEFAULT_ARGON2_TIME_COST", DEFAULT_ARGON2_TIME_COST))
    memory_cost = int(_facade_attr("DEFAULT_ARGON2_MEMORY_COST", DEFAULT_ARGON2_MEMORY_COST))
    parallelism = int(_facade_attr("DEFAULT_ARGON2_PARALLELISM", DEFAULT_ARGON2_PARALLELISM))
    salt = os.urandom(SALT_LENGTH_BYTES)
    kek = _derive_argon2id_kek(
        passphrase,
        salt=salt,
        time_cost=time_cost,
        memory_cost=memory_cost,
        parallelism=parallelism,
    )
    meta: dict[str, Any] = {
        "type": KEY_PROTECTION_ARGON2ID_PASSPHRASE,
        "kdf": "argon2id",
        "salt": _b64e(salt),
        "time_cost": time_cost,
        "memory_cost": memory_cost,
        "parallelism": parallelism,
        "dklen": KEY_LENGTH_BYTES,
        "wrap_cipher": ENCRYPTED_SETTINGS_CIPHER,
    }
    wrap_nonce, wrapped = _wrap_dek_with_kek(dek, kek, meta=meta, cipher=ENCRYPTED_SETTINGS_CIPHER)
    return {
        **meta,
        "wrap_nonce": _b64e(wrap_nonce),
        "wrapped_dek": _b64e(wrapped),
    }


def _unwrap_dek(
    key_protection: dict[str, Any],
    *,
    passphrase: str | None = None,
) -> bytes:
    kp_type = key_protection.get("type")
    has_wrap_cipher = "wrap_cipher" in key_protection
    wrap_cipher = str(key_protection.get("wrap_cipher") or LEGACY_ENCRYPTED_SETTINGS_CIPHER)
    if kp_type == KEY_PROTECTION_WINDOWS_DPAPI:
        entropy_salt = _b64d(
            key_protection.get("entropy_salt"),
            field_name="key_protection.entropy_salt",
            expected_len=(LEGACY_SALT_LENGTH_BYTES, SALT_LENGTH_BYTES),
        )
        wrapped = _b64d(key_protection.get("wrapped_dek"), field_name="key_protection.wrapped_dek")
        dek = _facade_attr("_dpapi_unprotect", _dpapi_unprotect)(wrapped, entropy=b"soclens-settings-dpapi-v1:" + entropy_salt)
        if len(dek) != KEY_LENGTH_BYTES:
            raise SettingsDecryptionError("Unwrapped DPAPI settings key has unexpected length.")
        return dek

    if kp_type == KEY_PROTECTION_MACOS_KEYCHAIN:
        service = _validate_safe_token(key_protection.get("service"), field_name="key_protection.service")
        account = _validate_safe_token(key_protection.get("account"), field_name="key_protection.account")
        wrap_nonce = _b64d(
            key_protection.get("wrap_nonce"),
            field_name="key_protection.wrap_nonce",
            expected_len=NONCE_LENGTH_BYTES,
        )
        wrapped = _b64d(key_protection.get("wrapped_dek"), field_name="key_protection.wrapped_dek")
        kek = _facade_attr("_macos_keychain_get_kek", _macos_keychain_get_kek)(service, account)
        if kek is None:
            raise SettingsDecryptionError(
                f"macOS Keychain key '{service}/{account}' not found; cannot decrypt settings.json."
            )
        meta: dict[str, Any] = {"type": kp_type, "service": service, "account": account}
        if has_wrap_cipher:
            meta["wrap_cipher"] = wrap_cipher
        return _unwrap_dek_with_kek(
            wrapped,
            wrap_nonce,
            kek,
            meta=meta,
            error_message="Failed to unwrap settings key with macOS Keychain master key.",
            cipher=wrap_cipher,
        )

    if kp_type == KEY_PROTECTION_LINUX_SECRET_SERVICE:
        service = _validate_safe_token(key_protection.get("service"), field_name="key_protection.service")
        account = _validate_safe_token(key_protection.get("account"), field_name="key_protection.account")
        wrap_nonce = _b64d(
            key_protection.get("wrap_nonce"),
            field_name="key_protection.wrap_nonce",
            expected_len=NONCE_LENGTH_BYTES,
        )
        wrapped = _b64d(key_protection.get("wrapped_dek"), field_name="key_protection.wrapped_dek")
        kek = _facade_attr("_linux_secret_service_get_kek", _linux_secret_service_get_kek)(service, account)
        if kek is None:
            raise SettingsDecryptionError(
                f"Linux Secret Service key '{service}/{account}' not found; cannot decrypt settings.json."
            )
        meta = {"type": kp_type, "service": service, "account": account}
        if has_wrap_cipher:
            meta["wrap_cipher"] = wrap_cipher
        return _unwrap_dek_with_kek(
            wrapped,
            wrap_nonce,
            kek,
            meta=meta,
            error_message="Failed to unwrap settings key with Linux Secret Service master key.",
            cipher=wrap_cipher,
        )

    if kp_type == KEY_PROTECTION_LOCAL_KEYFILE:
        key_id = _validate_safe_token(key_protection.get("key_id"), field_name="key_protection.key_id")
        wrap_nonce = _b64d(
            key_protection.get("wrap_nonce"),
            field_name="key_protection.wrap_nonce",
            expected_len=NONCE_LENGTH_BYTES,
        )
        wrapped = _b64d(key_protection.get("wrapped_dek"), field_name="key_protection.wrapped_dek")
        kek = _facade_attr("_local_keyfile_get_kek", _local_keyfile_get_kek)(key_id)
        meta = {"type": kp_type, "key_id": key_id}
        if has_wrap_cipher:
            meta["wrap_cipher"] = wrap_cipher
        return _unwrap_dek_with_kek(
            wrapped,
            wrap_nonce,
            kek,
            meta=meta,
            error_message="Failed to unwrap settings key with local keyfile.",
            cipher=wrap_cipher,
        )

    if kp_type == KEY_PROTECTION_ARGON2ID_PASSPHRASE:
        if not passphrase:
            raise SettingsLockedError(
                "Settings file is protected by a master passphrase and is currently locked."
            )
        if key_protection.get("kdf") != "argon2id":
            raise SettingsDecryptionError(
                f"Unsupported settings KDF: {key_protection.get('kdf')!r}."
            )
        salt = _b64d(
            key_protection.get("salt"),
            field_name="key_protection.salt",
            expected_len=(LEGACY_SALT_LENGTH_BYTES, SALT_LENGTH_BYTES),
        )
        try:
            time_cost = int(key_protection["time_cost"])
            memory_cost = int(key_protection["memory_cost"])
            parallelism = int(key_protection["parallelism"])
            dklen = int(key_protection.get("dklen", KEY_LENGTH_BYTES))
        except (KeyError, TypeError, ValueError) as exc:
            raise SettingsDecryptionError("Invalid Argon2id parameters in encrypted settings file.") from exc
        wrap_nonce = _b64d(
            key_protection.get("wrap_nonce"),
            field_name="key_protection.wrap_nonce",
            expected_len=NONCE_LENGTH_BYTES,
        )
        wrapped = _b64d(key_protection.get("wrapped_dek"), field_name="key_protection.wrapped_dek")
        kek = _derive_argon2id_kek(
            passphrase,
            salt=salt,
            time_cost=time_cost,
            memory_cost=memory_cost,
            parallelism=parallelism,
            dklen=dklen,
        )
        meta = {
            "type": kp_type,
            "kdf": "argon2id",
            "salt": key_protection["salt"],
            "time_cost": time_cost,
            "memory_cost": memory_cost,
            "parallelism": parallelism,
            "dklen": dklen,
        }
        if has_wrap_cipher:
            meta["wrap_cipher"] = wrap_cipher
        return _unwrap_dek_with_kek(
            wrapped,
            wrap_nonce,
            kek,
            meta=meta,
            error_message="Incorrect master passphrase or tampered settings file.",
            cipher=wrap_cipher,
        )

    if kp_type == KEY_PROTECTION_SCRYPT_PASSPHRASE:
        if not passphrase:
            raise SettingsLockedError(
                "Settings file is protected by a master passphrase and is currently locked."
            )
        if key_protection.get("kdf") != "scrypt":
            raise SettingsDecryptionError(
                f"Unsupported settings KDF: {key_protection.get('kdf')!r}."
            )
        salt = _b64d(
            key_protection.get("salt"),
            field_name="key_protection.salt",
            expected_len=(LEGACY_SALT_LENGTH_BYTES, SALT_LENGTH_BYTES),
        )
        try:
            n = int(key_protection["n"])
            r = int(key_protection["r"])
            p = int(key_protection["p"])
            dklen = int(key_protection.get("dklen", KEY_LENGTH_BYTES))
        except (KeyError, TypeError, ValueError) as exc:
            raise SettingsDecryptionError("Invalid scrypt parameters in encrypted settings file.") from exc
        wrap_nonce = _b64d(
            key_protection.get("wrap_nonce"),
            field_name="key_protection.wrap_nonce",
            expected_len=NONCE_LENGTH_BYTES,
        )
        wrapped = _b64d(key_protection.get("wrapped_dek"), field_name="key_protection.wrapped_dek")
        kek = _derive_scrypt_kek(passphrase, salt=salt, n=n, r=r, p=p, dklen=dklen)
        meta = {
            "type": kp_type,
            "kdf": "scrypt",
            "salt": key_protection["salt"],
            "n": n,
            "r": r,
            "p": p,
            "dklen": dklen,
        }
        if has_wrap_cipher:
            meta["wrap_cipher"] = wrap_cipher
        return _unwrap_dek_with_kek(
            wrapped,
            wrap_nonce,
            kek,
            meta=meta,
            error_message="Incorrect master passphrase or corrupted settings file.",
            cipher=wrap_cipher,
        )

    raise SettingsDecryptionError(f"Unsupported key protection backend: {kp_type!r}.")


# ---------------------------------------------------------------------------
# Public Envelope Encrypt / Decrypt & Session Key Cache API
# ---------------------------------------------------------------------------


def clear_unlocked_keys(settings_path: Path | str | None = None, *, mark_locked: bool = False) -> None:
    """Clear in-memory unlocked encryption keys (all paths or a single path)."""
    with _CRYPTO_LOCK:
        if settings_path is None:
            if mark_locked:
                _MANUALLY_LOCKED_PATHS.update(_UNLOCKED_KEYS.keys())
            else:
                _MANUALLY_LOCKED_PATHS.clear()
            _UNLOCKED_KEYS.clear()
        else:
            key = _resolve_path_key(settings_path)
            _UNLOCKED_KEYS.pop(key, None)
            if mark_locked:
                _MANUALLY_LOCKED_PATHS.add(key)
            else:
                _MANUALLY_LOCKED_PATHS.discard(key)


def get_unlocked_key_state(settings_path: Path | str) -> tuple[str, bytes, dict[str, Any]] | None:
    """Return ``(mode, dek, key_protection)`` if ``settings_path`` is currently unlocked in memory."""
    key = _resolve_path_key(settings_path)
    with _CRYPTO_LOCK:
        state = _UNLOCKED_KEYS.get(key)
        if state is None:
            return None
        return state.mode, state.dek, copy.deepcopy(state.key_protection)


def _remember_unlocked_key(
    settings_path: Path | str,
    *,
    mode: str,
    dek: bytes,
    key_protection: dict[str, Any],
) -> None:
    key = _resolve_path_key(settings_path)
    with _CRYPTO_LOCK:
        _MANUALLY_LOCKED_PATHS.discard(key)
        _UNLOCKED_KEYS[key] = _UnlockedKeyState(
            mode=mode,
            dek=dek,
            key_protection=copy.deepcopy(key_protection),
        )


def encrypt_settings_payload(
    payload: dict[str, Any],
    *,
    settings_path: Path | str,
    mode: str | None = None,
    passphrase: str | None = None,
    reuse_existing_dek: bool = True,
    rotate_kek: bool = False,
) -> dict[str, Any]:
    """Encrypt a normalized settings store dict into an authenticated v2 JSON envelope.

    A fresh 96-bit random AES-GCM nonce is generated on every single write. When
    ``reuse_existing_dek=True`` and an unlocked key state for the target mode already
    exists in memory, the existing DEK + ``key_protection`` header is reused so saving
    in passphrase mode is instant and does not require re-prompting.
    """
    target_key = _resolve_path_key(settings_path)
    cached_state = get_unlocked_key_state(target_key) if reuse_existing_dek else None

    if mode is None:
        if cached_state is not None:
            resolved_mode = cached_state[0]
        else:
            resolved_mode = get_preferred_encryption_mode()
    else:
        resolved_mode = mode.strip().lower()
    if resolved_mode not in SUPPORTED_ENCRYPTION_MODES:
        raise ValueError(
            f"Unsupported encryption mode {resolved_mode!r}; expected one of {SUPPORTED_ENCRYPTION_MODES}."
        )

    dek: bytes
    key_protection: dict[str, Any]

    if (
        cached_state is not None
        and cached_state[0] == resolved_mode
        and not rotate_kek
        and passphrase is None
    ):
        dek = cached_state[1]
        key_protection = cached_state[2]
    else:
        dek = os.urandom(KEY_LENGTH_BYTES)
        if resolved_mode == ENCRYPTION_MODE_PASSPHRASE:
            eff_pass = passphrase if passphrase is not None else get_env_passphrase()
            if not eff_pass:
                raise SettingsLockedError(
                    "A master passphrase is required to encrypt settings in passphrase mode."
                )
            key_protection = _wrap_dek_passphrase(dek, eff_pass)
        else:
            key_protection = _wrap_dek_os_keystore(dek, rotate_kek=rotate_kek)

    envelope_header: dict[str, Any] = {
        "schema_version": ENCRYPTED_SETTINGS_SCHEMA_VERSION,
        "encrypted": True,
        "format": ENCRYPTED_SETTINGS_FORMAT,
        "mode": resolved_mode,
        "cipher": ENCRYPTED_SETTINGS_CIPHER,
        "key_protection": key_protection,
    }
    aad = _build_payload_aad(envelope_header)
    nonce = os.urandom(NONCE_LENGTH_BYTES)
    plaintext = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )
    ciphertext = _make_aead(ENCRYPTED_SETTINGS_CIPHER, dek).encrypt(nonce, plaintext, aad)

    envelope: dict[str, Any] = {
        **envelope_header,
        "nonce": _b64e(nonce),
        "ciphertext": _b64e(ciphertext),
    }
    _remember_unlocked_key(
        target_key,
        mode=resolved_mode,
        dek=dek,
        key_protection=key_protection,
    )
    return envelope


def decrypt_settings_envelope(
    envelope: dict[str, Any],
    *,
    settings_path: Path | str,
    passphrase: str | None = None,
    allow_env_passphrase: bool = True,
) -> dict[str, Any]:
    """Authenticate and decrypt a v2 encrypted settings envelope into a Python dict."""
    if not is_encrypted_envelope(envelope):
        raise SettingsDecryptionError("Input is not a valid SOCLens encrypted settings envelope.")

    cipher = envelope.get("cipher")
    if cipher not in SUPPORTED_ENCRYPTED_SETTINGS_CIPHERS:
        raise SettingsDecryptionError(f"Unsupported cipher: {cipher!r}.")
    if envelope.get("schema_version") != ENCRYPTED_SETTINGS_SCHEMA_VERSION:
        raise SettingsDecryptionError(
            f"Unsupported encrypted settings schema_version: {envelope.get('schema_version')!r}."
        )
    mode = envelope.get("mode")
    if mode not in SUPPORTED_ENCRYPTION_MODES:
        raise SettingsDecryptionError(f"Unsupported encryption mode: {mode!r}.")

    key_protection = envelope.get("key_protection")
    if not isinstance(key_protection, dict):
        raise SettingsDecryptionError("Encrypted settings envelope is missing key_protection metadata.")

    nonce = _b64d(envelope.get("nonce"), field_name="nonce", expected_len=NONCE_LENGTH_BYTES)
    ciphertext = _b64d(envelope.get("ciphertext"), field_name="ciphertext")
    aad = _build_payload_aad(envelope)

    target_key = _resolve_path_key(settings_path)
    dek: bytes | None = None

    with _CRYPTO_LOCK:
        cached = _UNLOCKED_KEYS.get(target_key)
        manually_locked = target_key in _MANUALLY_LOCKED_PATHS
        if (
            cached is not None
            and cached.mode == mode
            and cached.key_protection == key_protection
            and passphrase is None
        ):
            dek = cached.dek

    if dek is None:
        eff_pass = passphrase
        if (
            eff_pass is None
            and mode == ENCRYPTION_MODE_PASSPHRASE
            and allow_env_passphrase
            and not manually_locked
        ):
            eff_pass = get_env_passphrase()
        dek = _unwrap_dek(key_protection, passphrase=eff_pass)

    try:
        plaintext_bytes = _make_aead(str(cipher), dek).decrypt(nonce, ciphertext, aad)
    except InvalidTag as exc:
        raise SettingsDecryptionError(
            "Settings file authentication failed (file was tampered with or key mismatch)."
        ) from exc

    try:
        decoded = json.loads(plaintext_bytes.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise SettingsDecryptionError(f"Decrypted settings payload is not valid JSON: {exc}") from exc

    if not isinstance(decoded, dict):
        raise SettingsDecryptionError("Decrypted settings payload root must be a JSON object.")

    _remember_unlocked_key(
        target_key,
        mode=mode,
        dek=dek,
        key_protection=key_protection,
    )
    return decoded


def inspect_settings_file_encryption(settings_path: Path | str) -> dict[str, Any]:
    """Inspect a settings file's encryption state without decrypting or mutating it."""
    target = Path(settings_path).expanduser()
    resolved = _resolve_path_key(target)
    exists = target.is_file()

    if not exists:
        default_backend = _facade_attr("detect_default_os_keystore_backend", detect_default_os_keystore_backend)()
        default_mode = get_preferred_encryption_mode()
        pending_backend = (
            KEY_PROTECTION_ARGON2ID_PASSPHRASE
            if default_mode == ENCRYPTION_MODE_PASSPHRASE
            else default_backend
        )
        return {
            "exists": False,
            "encrypted": False,
            "schema_version": ENCRYPTED_SETTINGS_SCHEMA_VERSION,
            "cipher": ENCRYPTED_SETTINGS_CIPHER,
            "encryption_mode": default_mode,
            "key_backend": pending_backend,
            "key_backend_label": KEY_BACKEND_LABELS.get(pending_backend, pending_backend),
            "locked": False,
            "legacy_plaintext": False,
            "corrupt": False,
            "encryption_summary": (
                f"Not created yet (will encrypt with {ENCRYPTED_SETTINGS_CIPHER} / "
                f"{KEY_BACKEND_LABELS.get(pending_backend, pending_backend)} on first save)"
            ),
        }

    try:
        raw_text = target.read_text(encoding="utf-8")
        parsed = json.loads(raw_text) if raw_text.strip() else {}
    except Exception as exc:
        return {
            "exists": True,
            "encrypted": False,
            "schema_version": None,
            "cipher": None,
            "encryption_mode": "corrupt",
            "key_backend": "none",
            "key_backend_label": "Unreadable / Corrupt JSON",
            "locked": False,
            "legacy_plaintext": False,
            "corrupt": True,
            "error": str(exc),
            "encryption_summary": f"Corrupt settings file ({exc})",
        }

    if is_encrypted_envelope(parsed):
        mode = str(parsed.get("mode") or ENCRYPTION_MODE_OS_KEYSTORE)
        kp = parsed.get("key_protection")
        kp_type = str(kp.get("type") if isinstance(kp, dict) else "unknown")
        label = KEY_BACKEND_LABELS.get(kp_type, kp_type)
        with _CRYPTO_LOCK:
            cached = _UNLOCKED_KEYS.get(resolved)
            is_unlocked_in_mem = (
                cached is not None
                and cached.mode == mode
                and isinstance(kp, dict)
                and cached.key_protection == kp
            )
            manually_locked = resolved in _MANUALLY_LOCKED_PATHS

        cipher_name = str(parsed.get("cipher") or ENCRYPTED_SETTINGS_CIPHER)
        if mode == ENCRYPTION_MODE_PASSPHRASE:
            has_env_pw = False
            if not is_unlocked_in_mem and not manually_locked:
                try:
                    has_env_pw = get_env_passphrase() is not None
                except SettingsCryptoError:
                    has_env_pw = False
            locked = not is_unlocked_in_mem and not has_env_pw
            lock_state = "Locked" if locked else "Unlocked"
            summary = f"Encrypted ({cipher_name} | {label} — {lock_state})"
        else:
            locked = False
            summary = f"Encrypted ({cipher_name} | {label})"

        return {
            "exists": True,
            "encrypted": True,
            "schema_version": int(parsed.get("schema_version") or ENCRYPTED_SETTINGS_SCHEMA_VERSION),
            "cipher": cipher_name,
            "encryption_mode": mode,
            "key_backend": kp_type,
            "key_backend_label": label,
            "locked": locked,
            "legacy_plaintext": False,
            "corrupt": False,
            "encryption_summary": summary,
        }

    return {
        "exists": True,
        "encrypted": False,
        "schema_version": int(parsed.get("schema_version") or 1) if isinstance(parsed, dict) else 1,
        "cipher": None,
        "encryption_mode": "plaintext",
        "key_backend": "plaintext",
        "key_backend_label": KEY_BACKEND_LABELS["plaintext"],
        "locked": False,
        "legacy_plaintext": True,
        "corrupt": False,
        "encryption_summary": KEY_BACKEND_LABELS["plaintext"],
    }
