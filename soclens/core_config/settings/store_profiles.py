"""Settings file store loading, atomic encrypted persistence, locking, and profile CRUD."""

from __future__ import annotations

import copy
import json
import logging
import os
import stat
import sys
import tempfile
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from soclens.core_config.crypto import (
    ENCRYPTED_SETTINGS_CIPHER,
    ENCRYPTION_MODE_OS_KEYSTORE,
    ENCRYPTION_MODE_PASSPHRASE,
    MIN_PASSPHRASE_LENGTH,
    SUPPORTED_ENCRYPTION_MODES,
    SettingsCryptoError,
    SettingsLockedError,
    clear_unlocked_keys,
    decrypt_settings_envelope,
    encrypt_settings_payload,
    get_env_passphrase,
    inspect_settings_file_encryption,
    is_encrypted_envelope,
)
from soclens.core_config.settings.specs_catalog import (
    _DEFAULT_SETTINGS_PATH_OVERRIDE,
    _SESSION_LOCK,
    _SESSION_OVERRIDES,
    _STORE_LOCK,
    _VAULT_HYDRATED_KEYS,
    APP_CONFIG_DIR_NAME,
    COPILOT_SECRET_MANAGED_SETTING_KEYS,
    DB_SECRET_MANAGED_SETTING_KEYS,
    DEFAULT_PROFILE,
    SECRET_MANAGED_SETTING_KEYS,
    SETTINGS_FILENAME,
    SETTINGS_SCHEMA_VERSION,
    _clean_str,
    resolve_setting_key,
    validate_profile_name,
)

logger = logging.getLogger("soclens.core_config.settings")


def _facade_attr(name: str, default: Any) -> Any:
    facade = sys.modules.get("soclens.core_config.settings")
    if facade is not None and hasattr(facade, name):
        return getattr(facade, name)
    return default


_CACHE: dict[Path, tuple[tuple[int, int] | None, dict[str, Any], str | None]] = {}
_LAST_ERRORS: dict[Path, str] = {}


def get_settings_path(explicit: Path | str | None = None) -> Path:
    """Resolve the per-user settings JSON file path cross-platform.

    Resolution order:
    1. ``explicit`` path argument (if non-empty)
    2. ``SOCLENS_SETTINGS_FILE`` environment variable (if non-empty)
    3. Internal test override ``_DEFAULT_SETTINGS_PATH_OVERRIDE`` (if set)
    4. Platform per-user configuration directory:
       - Windows: ``%APPDATA%\\soclens\\settings.json``
       - macOS: ``~/Library/Application Support/soclens/settings.json``
       - Linux/POSIX: ``$XDG_CONFIG_HOME/soclens/settings.json``
         (fallback ``~/.config/soclens/settings.json``)
    """
    if explicit is not None:
        raw_explicit = str(explicit).strip()
        if raw_explicit:
            candidate = Path(raw_explicit).expanduser()
            return candidate if candidate.is_absolute() else candidate.resolve()

    env_file = _clean_str(os.environ.get("SOCLENS_SETTINGS_FILE"))
    if env_file:
        candidate = Path(env_file).expanduser()
        return candidate if candidate.is_absolute() else candidate.resolve()

    override = _facade_attr("_DEFAULT_SETTINGS_PATH_OVERRIDE", _DEFAULT_SETTINGS_PATH_OVERRIDE)
    if override is not None:
        return override

    if os.name == "nt" or sys.platform == "win32":
        appdata = _clean_str(os.environ.get("APPDATA"))
        base_dir = (
            Path(appdata).expanduser()
            if appdata
            else Path.home() / "AppData" / "Roaming"
        )
        return base_dir / APP_CONFIG_DIR_NAME / SETTINGS_FILENAME

    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / APP_CONFIG_DIR_NAME / SETTINGS_FILENAME

    xdg_home = _clean_str(os.environ.get("XDG_CONFIG_HOME"))
    base_dir = Path(xdg_home).expanduser() if xdg_home else Path.home() / ".config"
    return base_dir / APP_CONFIG_DIR_NAME / SETTINGS_FILENAME


def _cache_key(path: Path) -> Path:
    try:
        return path.resolve()
    except OSError:
        return path


def invalidate_settings_cache() -> None:
    """Clear the cached per-user settings store across all paths."""
    with _STORE_LOCK:
        _CACHE.clear()
        _LAST_ERRORS.clear()


def get_last_load_error(settings_path: Path | str | None = None) -> str | None:
    """Return the most recent load error for ``settings_path``, if any."""
    resolved = _cache_key(_facade_attr("get_settings_path", get_settings_path)(settings_path))
    with _STORE_LOCK:
        if resolved in _LAST_ERRORS:
            return _LAST_ERRORS[resolved]
        entry = _CACHE.get(resolved)
        return entry[2] if entry is not None else None


def _default_store() -> dict[str, Any]:
    return {
        "schema_version": SETTINGS_SCHEMA_VERSION,
        "active_profile": DEFAULT_PROFILE,
        "profiles": {DEFAULT_PROFILE: {}},
    }


def _normalize_store(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise ValueError("Settings file root must be a JSON object.")

    store: dict[str, Any] = copy.deepcopy(raw)
    store.setdefault("schema_version", SETTINGS_SCHEMA_VERSION)

    raw_profiles = store.get("profiles")
    profiles: dict[str, dict[str, str]] = {}
    if isinstance(raw_profiles, dict):
        for prof_name, prof_data in raw_profiles.items():
            if not isinstance(prof_name, str) or not isinstance(prof_data, dict):
                continue
            try:
                clean_prof = validate_profile_name(prof_name)
            except ValueError:
                continue
            cleaned_entries: dict[str, str] = {}
            for k, v in prof_data.items():
                if not isinstance(k, str) or v is None:
                    continue
                val_str = str(v).strip()
                if val_str:
                    cleaned_entries[k.strip()] = val_str
            profiles[clean_prof] = cleaned_entries

    if DEFAULT_PROFILE not in profiles:
        profiles[DEFAULT_PROFILE] = {}
    store["profiles"] = profiles

    raw_active = store.get("active_profile")
    active = DEFAULT_PROFILE
    if isinstance(raw_active, str):
        try:
            candidate = validate_profile_name(raw_active)
            if candidate in profiles:
                active = candidate
        except ValueError:
            active = DEFAULT_PROFILE
    store["active_profile"] = active
    return store


def _stat_signature(path: Path) -> tuple[int, int] | None:
    try:
        st = path.stat()
        return (st.st_mtime_ns, st.st_size)
    except OSError:
        return None


def _read_raw_settings_json(target: Path) -> Any:
    raw_text = target.read_text(encoding="utf-8")
    return json.loads(raw_text) if raw_text.strip() else {}


def _load_store_for_mutation(
    target: Path,
    *,
    passphrase: str | None = None,
) -> dict[str, Any]:
    """Load the store for mutation, refusing to overwrite locked or undecryptable files."""
    if not target.is_file():
        return _default_store()

    try:
        parsed = _read_raw_settings_json(target)
    except Exception as exc:
        logger.warning("Failed to parse non-encrypted settings file '%s' before save: %s", target, exc)
        return _default_store()

    if is_encrypted_envelope(parsed):
        decrypted = decrypt_settings_envelope(
            parsed,
            settings_path=target,
            passphrase=passphrase,
        )
        return _normalize_store(decrypted)

    return _normalize_store(parsed)


def load_settings_store(settings_path: Path | str | None = None) -> dict[str, Any]:
    """Load the per-user settings store (with mtime caching, decryption, and resilience)."""
    target = _facade_attr("get_settings_path", get_settings_path)(settings_path)
    key = _cache_key(target)

    with _STORE_LOCK:
        sig = _stat_signature(target)
        cached = _CACHE.get(key)
        if cached is not None and cached[0] == sig and cached[2] is None:
            return copy.deepcopy(cached[1])

        if sig is None:
            default_data = _default_store()
            _LAST_ERRORS.pop(key, None)
            _CACHE[key] = (None, copy.deepcopy(default_data), None)
            return default_data

        load_error: str | None = None
        cache_result = True
        try:
            parsed = _read_raw_settings_json(target)
            if is_encrypted_envelope(parsed):
                decrypted = decrypt_settings_envelope(parsed, settings_path=target)
                normalized = _normalize_store(decrypted)
            else:
                normalized = _normalize_store(parsed)
        except SettingsLockedError as exc:
            load_error = str(exc)
            cache_result = False
            normalized = _default_store()
        except SettingsCryptoError as exc:
            load_error = f"Failed to decrypt settings file '{target}': {exc}"
            logger.warning("%s", load_error)
            cache_result = False
            normalized = _default_store()
        except Exception as exc:
            load_error = f"Failed to parse settings file '{target}': {exc}"
            logger.warning("%s", load_error)
            normalized = _default_store()

        if load_error is not None:
            _LAST_ERRORS[key] = load_error
        else:
            _LAST_ERRORS.pop(key, None)
        if cache_result:
            _CACHE[key] = (sig, copy.deepcopy(normalized), load_error)
        else:
            _CACHE.pop(key, None)
        return normalized


def _write_store_atomic(
    target: Path,
    store: dict[str, Any],
    *,
    mode: str | None = None,
    passphrase: str | None = None,
    reuse_existing_dek: bool = True,
    rotate_kek: bool = False,
) -> None:
    """Encrypt and write ``store`` atomically with owner-only file permissions where supported."""
    parent = target.parent
    parent.mkdir(parents=True, exist_ok=True)
    if os.name != "nt":
        try:
            os.chmod(parent, 0o700)
        except OSError:
            pass

    store_to_encrypt = copy.deepcopy(store)
    store_to_encrypt["schema_version"] = SETTINGS_SCHEMA_VERSION
    envelope = encrypt_settings_payload(
        store_to_encrypt,
        settings_path=target,
        mode=mode,
        passphrase=passphrase,
        reuse_existing_dek=reuse_existing_dek,
        rotate_kek=rotate_kek,
    )

    serialized = json.dumps(envelope, indent=2, ensure_ascii=False) + "\n"
    fd, tmp_name = tempfile.mkstemp(prefix=".settings.", suffix=".tmp", dir=str(parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(serialized)
            fh.flush()
            try:
                os.fsync(fh.fileno())
            except OSError:
                pass
        if os.name != "nt":
            try:
                os.chmod(tmp_path, 0o600)
            except OSError:
                pass
        os.replace(tmp_path, target)
        if os.name != "nt":
            try:
                os.chmod(target, 0o600)
            except OSError:
                pass
    except BaseException:
        try:
            if tmp_path.exists():
                tmp_path.unlink()
        except OSError:
            pass
        raise

    key = _cache_key(target)
    sig = _stat_signature(target)
    with _STORE_LOCK:
        _LAST_ERRORS.pop(key, None)
        _CACHE[key] = (sig, copy.deepcopy(store_to_encrypt), None)


def inspect_settings_encryption(settings_path: Path | str | None = None) -> dict[str, Any]:
    """Inspect encryption mode, backend, and lock state for ``settings_path`` without unlocking."""
    target = _facade_attr("get_settings_path", get_settings_path)(settings_path)
    return inspect_settings_file_encryption(target)


def is_settings_locked(settings_path: Path | str | None = None) -> bool:
    """Return True if ``settings_path`` is passphrase-encrypted and currently locked."""
    info = inspect_settings_encryption(settings_path)
    return bool(info.get("locked", False))


def unlock_settings(
    passphrase: str | None = None,
    *,
    settings_path: Path | str | None = None,
) -> dict[str, Any]:
    """Unlock a passphrase-protected settings file into process-local memory."""
    target = _facade_attr("get_settings_path", get_settings_path)(settings_path)
    key = _cache_key(target)
    with _STORE_LOCK:
        if not target.is_file():
            default_data = _default_store()
            _LAST_ERRORS.pop(key, None)
            _CACHE[key] = (None, copy.deepcopy(default_data), None)
            return default_data

        parsed = _read_raw_settings_json(target)
        if is_encrypted_envelope(parsed):
            eff_passphrase = passphrase if passphrase is not None else get_env_passphrase()
            decrypted = decrypt_settings_envelope(
                parsed,
                settings_path=target,
                passphrase=eff_passphrase,
                allow_env_passphrase=False,
            )
            normalized = _normalize_store(decrypted)
        else:
            normalized = _normalize_store(parsed)

        sig = _stat_signature(target)
        _LAST_ERRORS.pop(key, None)
        _CACHE[key] = (sig, copy.deepcopy(normalized), None)
        return normalized


def lock_settings(settings_path: Path | str | None = None) -> bool:
    """Clear in-memory decrypted settings and encryption keys for ``settings_path`` (or all paths)."""
    with _STORE_LOCK:
        if settings_path is None:
            clear_unlocked_keys(None, mark_locked=True)
            _CACHE.clear()
            _LAST_ERRORS.clear()
            return is_settings_locked()

        target = _facade_attr("get_settings_path", get_settings_path)(settings_path)
        key = _cache_key(target)
        clear_unlocked_keys(target, mark_locked=True)
        _CACHE.pop(key, None)
        _LAST_ERRORS.pop(key, None)
        return is_settings_locked(target)


def encrypt_settings_store(
    *,
    mode: str = ENCRYPTION_MODE_OS_KEYSTORE,
    passphrase: str | None = None,
    current_passphrase: str | None = None,
    settings_path: Path | str | None = None,
) -> dict[str, Any]:
    """Encrypt legacy plaintext settings or switch between ``os_keystore`` and ``passphrase`` mode."""
    target_mode = mode.strip().lower()
    if target_mode not in SUPPORTED_ENCRYPTION_MODES:
        raise ValueError(
            f"Unsupported encryption mode {mode!r}. Expected one of: {', '.join(SUPPORTED_ENCRYPTION_MODES)}."
        )
    if target_mode == ENCRYPTION_MODE_PASSPHRASE:
        eff_pass = passphrase if passphrase is not None else get_env_passphrase()
        if not eff_pass or len(eff_pass) < MIN_PASSPHRASE_LENGTH:
            raise ValueError(
                f"Master passphrase must be at least {MIN_PASSPHRASE_LENGTH} characters long."
            )
    else:
        eff_pass = None

    target = _facade_attr("get_settings_path", get_settings_path)(settings_path)
    with _STORE_LOCK:
        store = _load_store_for_mutation(target, passphrase=current_passphrase)
        _write_store_atomic(
            target,
            store,
            mode=target_mode,
            passphrase=eff_pass,
            reuse_existing_dek=False,
        )
    return get_settings_storage_info(target)


def rotate_settings_key(
    *,
    passphrase: str | None = None,
    new_passphrase: str | None = None,
    rotate_kek: bool = False,
    settings_path: Path | str | None = None,
) -> dict[str, Any]:
    """Rotate the per-file AES-256-GCM DEK (and optionally passphrase or OS master KEK)."""
    target = _facade_attr("get_settings_path", get_settings_path)(settings_path)
    with _STORE_LOCK:
        enc_info = inspect_settings_file_encryption(target)
        store = _load_store_for_mutation(target, passphrase=passphrase)

        if new_passphrase is not None:
            target_mode = ENCRYPTION_MODE_PASSPHRASE
            eff_new_pass: str | None = new_passphrase
        elif enc_info.get("encryption_mode") == ENCRYPTION_MODE_PASSPHRASE:
            target_mode = ENCRYPTION_MODE_PASSPHRASE
            eff_new_pass = passphrase if passphrase is not None else get_env_passphrase()
            if not eff_new_pass:
                raise ValueError(
                    "Current or new master passphrase is required to rotate key in passphrase mode."
                )
        else:
            target_mode = ENCRYPTION_MODE_OS_KEYSTORE
            eff_new_pass = None

        _write_store_atomic(
            target,
            store,
            mode=target_mode,
            passphrase=eff_new_pass,
            reuse_existing_dek=False,
            rotate_kek=rotate_kek,
        )
    return get_settings_storage_info(target)


def get_active_profile_name(settings_path: Path | str | None = None) -> str:
    """Return the active profile name, honoring ``SOCLENS_PROFILE`` if set."""
    env_profile = _clean_str(os.environ.get("SOCLENS_PROFILE"))
    if env_profile:
        try:
            return validate_profile_name(env_profile)
        except ValueError:
            logger.warning("Ignoring invalid SOCLENS_PROFILE value: %r", env_profile)
    store = load_settings_store(settings_path)
    return str(store.get("active_profile") or DEFAULT_PROFILE)


def list_profiles(settings_path: Path | str | None = None) -> list[str]:
    """Return sorted profile names from the settings store (always includes ``default``)."""
    store = load_settings_store(settings_path)
    profiles = store.get("profiles", {})
    names = sorted(str(k) for k in profiles.keys())
    if DEFAULT_PROFILE in names:
        names.remove(DEFAULT_PROFILE)
        names.insert(0, DEFAULT_PROFILE)
    return names


def get_profile_settings(
    profile: str | None = None,
    settings_path: Path | str | None = None,
) -> dict[str, str]:
    """Return a copy of the saved settings dictionary for ``profile``."""
    store = load_settings_store(settings_path)
    prof_name = (
        validate_profile_name(profile)
        if profile is not None
        else get_active_profile_name(settings_path)
    )
    prof_map = store.get("profiles", {}).get(prof_name, {})
    return dict(prof_map) if isinstance(prof_map, dict) else {}


def save_profile_settings(
    values: Mapping[str, str | None],
    *,
    profile: str | None = None,
    replace: bool = False,
    settings_path: Path | str | None = None,
) -> Path:
    """Merge or replace settings for ``profile`` and persist atomically."""
    target = _facade_attr("get_settings_path", get_settings_path)(settings_path)
    with _STORE_LOCK:
        store = _load_store_for_mutation(target)
        env_profile = _clean_str(os.environ.get("SOCLENS_PROFILE"))
        if profile is not None:
            prof_name = validate_profile_name(profile)
        elif env_profile:
            try:
                prof_name = validate_profile_name(env_profile)
            except ValueError:
                prof_name = str(store.get("active_profile") or DEFAULT_PROFILE)
        else:
            prof_name = str(store.get("active_profile") or DEFAULT_PROFILE)
        profiles: dict[str, dict[str, str]] = store.setdefault("profiles", {})
        if DEFAULT_PROFILE not in profiles:
            profiles[DEFAULT_PROFILE] = {}

        existing = {} if replace else dict(profiles.get(prof_name, {}))
        for raw_key, raw_val in values.items():
            canon = resolve_setting_key(raw_key) or raw_key.strip()
            if not canon:
                continue
            cleaned = _clean_str(raw_val)
            if cleaned is None:
                existing.pop(canon, None)
            else:
                with _SESSION_LOCK:
                    skip_vault = (
                        (
                            canon in SECRET_MANAGED_SETTING_KEYS
                            or canon in DB_SECRET_MANAGED_SETTING_KEYS
                            or canon in COPILOT_SECRET_MANAGED_SETTING_KEYS
                        )
                        and canon in _VAULT_HYDRATED_KEYS
                        and cleaned == _SESSION_OVERRIDES.get(canon)
                    )
                if not skip_vault:
                    existing[canon] = cleaned

        profiles[prof_name] = existing
        _write_store_atomic(target, store)
    return target


def set_active_profile(
    profile: str,
    *,
    create: bool = True,
    settings_path: Path | str | None = None,
) -> Path:
    """Switch the persisted ``active_profile`` to ``profile``."""
    prof_name = validate_profile_name(profile)
    target = _facade_attr("get_settings_path", get_settings_path)(settings_path)
    with _STORE_LOCK:
        store = _load_store_for_mutation(target)
        profiles: dict[str, dict[str, str]] = store.setdefault("profiles", {})
        if prof_name not in profiles:
            if not create:
                raise KeyError(f"Profile '{prof_name}' does not exist.")
            profiles[prof_name] = {}
        store["active_profile"] = prof_name
        _write_store_atomic(target, store)
    return target


def delete_profile(
    profile: str,
    *,
    settings_path: Path | str | None = None,
) -> Path:
    """Delete a non-default profile from the settings store."""
    prof_name = validate_profile_name(profile)
    if prof_name == DEFAULT_PROFILE:
        raise ValueError("Cannot delete the built-in 'default' profile.")
    target = _facade_attr("get_settings_path", get_settings_path)(settings_path)
    with _STORE_LOCK:
        store = _load_store_for_mutation(target)
        profiles: dict[str, dict[str, str]] = store.setdefault("profiles", {})
        if prof_name not in profiles:
            raise KeyError(f"Profile '{prof_name}' does not exist.")
        profiles.pop(prof_name, None)
        if store.get("active_profile") == prof_name:
            store["active_profile"] = DEFAULT_PROFILE
        _write_store_atomic(target, store)
    return target


def clear_profile_settings(
    profile: str | None = None,
    *,
    settings_path: Path | str | None = None,
) -> Path:
    """Remove all saved values in ``profile`` (keeping the profile entry itself)."""
    return save_profile_settings({}, profile=profile, replace=True, settings_path=settings_path)


def get_settings_storage_info(settings_path: Path | str | None = None) -> dict[str, Any]:
    """Return path, existence, permission posture, encryption metadata, and profile info."""
    target = _facade_attr("get_settings_path", get_settings_path)(settings_path)
    active = get_active_profile_name(target)
    profiles = list_profiles(target)
    enc = inspect_settings_file_encryption(target)
    load_error = get_last_load_error(target)
    exists = target.is_file()
    is_locked = bool(enc.get("locked", False)) or (
        enc.get("encryption_mode") == ENCRYPTION_MODE_PASSPHRASE
        and load_error is not None
        and "decrypt" in load_error.lower()
    )

    if exists:
        if os.name == "nt":
            perms = "user profile private (Windows ACL)"
        else:
            try:
                mode = stat.S_IMODE(target.stat().st_mode)
                perms = (
                    f"{mode:04o} (owner-only)"
                    if (mode & 0o077) == 0
                    else f"{mode:04o} (warning: group/world accessible)"
                )
            except OSError:
                perms = "unknown"
    else:
        perms = "not created yet (0600 owner-only on first save)" if os.name != "nt" else "not created yet"

    return {
        "path": str(target),
        "exists": exists,
        "permissions": perms,
        "active_profile": active,
        "profiles": profiles,
        "profile_count": len(profiles),
        "env_override_profile": _clean_str(os.environ.get("SOCLENS_PROFILE")),
        "load_error": load_error,
        "encrypted": bool(enc.get("encrypted", False)),
        "schema_version": enc.get("schema_version"),
        "cipher": enc.get("cipher") or (ENCRYPTED_SETTINGS_CIPHER if enc.get("encrypted") else None),
        "encryption_mode": str(enc.get("encryption_mode") or ENCRYPTION_MODE_OS_KEYSTORE),
        "key_backend": str(enc.get("key_backend") or "none"),
        "key_backend_label": str(enc.get("key_backend_label") or ""),
        "locked": is_locked,
        "legacy_plaintext": bool(enc.get("legacy_plaintext", False)),
        "encryption_summary": str(enc.get("encryption_summary") or ""),
    }
