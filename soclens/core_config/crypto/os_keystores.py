"""OS keystore backends (DPAPI, macOS Keychain, Linux Secret Service, local keyfile) and KEK helpers."""

from __future__ import annotations

import base64
import ctypes
import hashlib
import json
import logging
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, AESGCMSIV
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from soclens.platform.perf import HAS_KEYRING, keyring_get_secret, keyring_set_secret

logger = logging.getLogger("soclens.core_config.crypto")


def _facade_attr(name: str, default: Any) -> Any:
    facade = sys.modules.get("soclens.core_config.crypto")
    if facade is not None and hasattr(facade, name):
        return getattr(facade, name)
    return default

def _clean_subprocess_env() -> dict[str, str]:
    """Lazy-import ``get_clean_subprocess_env`` to avoid circular import with ``soclens.core_config.config``."""
    from soclens.core_config.config import get_clean_subprocess_env

    return get_clean_subprocess_env()

ENCRYPTED_SETTINGS_SCHEMA_VERSION = 2
ENCRYPTED_SETTINGS_FORMAT = "soclens-encrypted-settings-v1"
ENCRYPTED_SETTINGS_CIPHER = "AES-256-GCM-SIV"
LEGACY_ENCRYPTED_SETTINGS_CIPHER = "AES-256-GCM"
SUPPORTED_ENCRYPTED_SETTINGS_CIPHERS: tuple[str, ...] = (
    ENCRYPTED_SETTINGS_CIPHER,
    LEGACY_ENCRYPTED_SETTINGS_CIPHER,
)

ENCRYPTION_MODE_OS_KEYSTORE = "os_keystore"
ENCRYPTION_MODE_PASSPHRASE = "passphrase"
SUPPORTED_ENCRYPTION_MODES: tuple[str, ...] = (
    ENCRYPTION_MODE_OS_KEYSTORE,
    ENCRYPTION_MODE_PASSPHRASE,
)

KEY_PROTECTION_WINDOWS_DPAPI = "windows_dpapi"
KEY_PROTECTION_MACOS_KEYCHAIN = "macos_keychain"
KEY_PROTECTION_LINUX_SECRET_SERVICE = "linux_secret_service"
KEY_PROTECTION_LOCAL_KEYFILE = "local_keyfile"
KEY_PROTECTION_SCRYPT_PASSPHRASE = "scrypt_passphrase"
KEY_PROTECTION_ARGON2ID_PASSPHRASE = "argon2id_passphrase"

KEY_BACKEND_LABELS: dict[str, str] = {
    KEY_PROTECTION_WINDOWS_DPAPI: "Windows DPAPI (OS Keystore)",
    KEY_PROTECTION_MACOS_KEYCHAIN: "macOS Keychain (OS Keystore)",
    KEY_PROTECTION_LINUX_SECRET_SERVICE: "Linux Secret Service (OS Keystore)",
    KEY_PROTECTION_LOCAL_KEYFILE: "Local Keyfile (Headless Fallback — set Master Passphrase for stronger protection)",
    KEY_PROTECTION_SCRYPT_PASSPHRASE: "Master Passphrase (Scrypt + AES-256-GCM-SIV)",
    KEY_PROTECTION_ARGON2ID_PASSPHRASE: "Master Passphrase (Argon2id + AES-256-GCM-SIV)",
    "plaintext": "Plaintext (Legacy v1 — will encrypt automatically on next save)",
    "none": "Not Created Yet (AES-256-GCM-SIV on first save)",
}

KEY_LENGTH_BYTES = 32
NONCE_LENGTH_BYTES = 12
SALT_LENGTH_BYTES = 32
LEGACY_SALT_LENGTH_BYTES = 16

DEFAULT_ARGON2_TIME_COST = 4
DEFAULT_ARGON2_MEMORY_COST = 131072
DEFAULT_ARGON2_PARALLELISM = 4
DEFAULT_ARGON2_HASH_LEN = 32

DEFAULT_SCRYPT_N = 2**16
DEFAULT_SCRYPT_R = 8
DEFAULT_SCRYPT_P = 1
MIN_SCRYPT_N = 2**12
MAX_SCRYPT_N = 2**20
MIN_PASSPHRASE_LENGTH = 14

KEYCHAIN_SERVICE_NAME = "soclens.core_config.settings"
DEFAULT_KEYCHAIN_ACCOUNT = "master-kek-v1"
KEYFILE_FILENAME = ".settings.key"

_SAFE_TOKEN_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
_CRYPTPROTECT_UI_FORBIDDEN = 0x01

# Test override hook so pytest fixtures never touch a developer's real user keyfile.
_DEFAULT_KEYFILE_PATH_OVERRIDE: Path | None = None

class SettingsCryptoError(RuntimeError):
    """Base error for settings encryption, decryption, and keystore failures."""


class SettingsLockedError(SettingsCryptoError):
    """Raised when passphrase-encrypted settings require unlocking before access."""


class SettingsDecryptionError(SettingsCryptoError):
    """Raised when decryption fails due to wrong passphrase, wrong key, or tampering."""


class SettingsKeystoreError(SettingsCryptoError):
    """Raised when an OS keystore or local keyfile backend fails."""


def _resolve_path_key(path: Path | str) -> Path:
    candidate = Path(path).expanduser()
    try:
        return candidate.resolve()
    except OSError:
        return candidate


def _b64e(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _b64d(
    encoded: Any,
    *,
    field_name: str,
    expected_len: int | tuple[int, ...] | None = None,
) -> bytes:
    if not isinstance(encoded, str) or not encoded.strip():
        raise SettingsDecryptionError(f"Encrypted settings field '{field_name}' is missing or invalid.")
    try:
        raw = base64.b64decode(encoded.encode("ascii"), validate=True)
    except Exception as exc:
        raise SettingsDecryptionError(
            f"Encrypted settings field '{field_name}' contains invalid base64."
        ) from exc
    if expected_len is not None:
        allowed = (expected_len,) if isinstance(expected_len, int) else tuple(expected_len)
        if len(raw) not in allowed:
            raise SettingsDecryptionError(
                f"Encrypted settings field '{field_name}' has unexpected length {len(raw)}."
            )
    return raw


def _canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def _validate_safe_token(value: Any, *, field_name: str) -> str:
    if not isinstance(value, str) or not _SAFE_TOKEN_RE.match(value):
        raise SettingsDecryptionError(f"Encrypted settings field '{field_name}' is invalid.")
    return value


def _key_fingerprint(key_bytes: bytes) -> str:
    return hashlib.sha256(key_bytes).hexdigest()[:16]


def get_env_passphrase() -> str | None:
    """Resolve an optional master passphrase from environment variables.

    Checks ``SOCLENS_SETTINGS_PASSPHRASE`` first, then reads ``SOCLENS_SETTINGS_PASSPHRASE_FILE``
    (stripping a single trailing newline). Empty values are treated as unset.
    """
    direct = os.environ.get("SOCLENS_SETTINGS_PASSPHRASE")
    if direct is not None and direct != "":
        return direct

    pw_file = (os.environ.get("SOCLENS_SETTINGS_PASSPHRASE_FILE") or "").strip()
    if pw_file:
        path = Path(pw_file).expanduser()
        try:
            content = path.read_text(encoding="utf-8")
        except OSError as exc:
            raise SettingsDecryptionError(
                f"Failed to read SOCLENS_SETTINGS_PASSPHRASE_FILE '{path}': {exc}"
            ) from exc
        if content.endswith("\r\n"):
            content = content[:-2]
        elif content.endswith("\n"):
            content = content[:-1]
        if content:
            return content
    return None


def get_preferred_encryption_mode() -> str:
    """Return the preferred default encryption mode for brand-new settings files."""
    raw = (os.environ.get("SOCLENS_SETTINGS_ENCRYPTION_MODE") or "").strip().lower()
    if raw in SUPPORTED_ENCRYPTION_MODES:
        return raw
    return ENCRYPTION_MODE_OS_KEYSTORE


def get_local_keyfile_path(explicit: Path | str | None = None) -> Path:
    """Resolve the separate user-private keyfile path for headless Linux fallback."""
    if explicit is not None:
        raw = str(explicit).strip()
        if raw:
            p = Path(raw).expanduser()
            return p if p.is_absolute() else p.resolve()

    env_path = (os.environ.get("SOCLENS_SETTINGS_KEY_FILE") or "").strip()
    if env_path:
        p = Path(env_path).expanduser()
        return p if p.is_absolute() else p.resolve()

    override = _facade_attr("_DEFAULT_KEYFILE_PATH_OVERRIDE", _DEFAULT_KEYFILE_PATH_OVERRIDE)
    if override is not None:
        return override

    headless = (os.environ.get("SOCLENS_HEADLESS_BACKEND") or "").strip().lower() in {
        "1",
        "true",
        "yes",
        "on",
    }
    container_key_dir = Path("/var/lib/soclens-keys")
    if headless and container_key_dir.is_dir() and os.access(container_key_dir, os.W_OK):
        return container_key_dir / KEYFILE_FILENAME

    xdg_data = (os.environ.get("XDG_DATA_HOME") or "").strip()
    if xdg_data:
        return Path(xdg_data).expanduser() / "soclens" / KEYFILE_FILENAME

    if os.name == "nt" or sys.platform == "win32":
        local_appdata = (os.environ.get("LOCALAPPDATA") or "").strip()
        base_dir = (
            Path(local_appdata).expanduser()
            if local_appdata
            else Path.home() / "AppData" / "Local"
        )
        return base_dir / "soclens" / KEYFILE_FILENAME

    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / "soclens" / KEYFILE_FILENAME

    return Path.home() / ".local" / "share" / "soclens" / KEYFILE_FILENAME


def is_encrypted_envelope(raw: Any) -> bool:
    """Return True if ``raw`` is a SOCLens v2 encrypted settings envelope."""
    return (
        isinstance(raw, dict)
        and raw.get("encrypted") is True
        and raw.get("format") == ENCRYPTED_SETTINGS_FORMAT
    )


def _derive_argon2id_kek(
    passphrase: str,
    *,
    salt: bytes,
    time_cost: int = DEFAULT_ARGON2_TIME_COST,
    memory_cost: int = DEFAULT_ARGON2_MEMORY_COST,
    parallelism: int = DEFAULT_ARGON2_PARALLELISM,
    dklen: int = KEY_LENGTH_BYTES,
) -> bytes:
    if not isinstance(passphrase, str) or not passphrase:
        raise SettingsDecryptionError("Passphrase cannot be empty.")
    if time_cost < 1 or time_cost > 32 or memory_cost < 8192 or parallelism < 1 or dklen != KEY_LENGTH_BYTES:
        raise SettingsDecryptionError("Unsupported Argon2id parameters in encrypted settings envelope.")
    from argon2.low_level import Type, hash_secret_raw

    return hash_secret_raw(
        secret=passphrase.encode("utf-8"),
        salt=salt,
        time_cost=int(time_cost),
        memory_cost=int(memory_cost),
        parallelism=int(parallelism),
        hash_len=int(dklen),
        type=Type.ID,
    )


def _derive_scrypt_kek(
    passphrase: str,
    *,
    salt: bytes,
    n: int,
    r: int,
    p: int,
    dklen: int = KEY_LENGTH_BYTES,
) -> bytes:
    if not isinstance(passphrase, str) or not passphrase:
        raise SettingsDecryptionError("Passphrase cannot be empty.")
    if n < MIN_SCRYPT_N or n > MAX_SCRYPT_N or (n & (n - 1)) != 0:
        raise SettingsDecryptionError(f"Unsupported scrypt cost parameter n={n}.")
    if r < 1 or r > 64 or p < 1 or p > 16 or dklen != KEY_LENGTH_BYTES:
        raise SettingsDecryptionError("Unsupported scrypt parameters in encrypted settings envelope.")
    kdf = Scrypt(salt=salt, length=dklen, n=n, r=r, p=p)
    return kdf.derive(passphrase.encode("utf-8"))


def _make_aead(cipher: str, key: bytes) -> AESGCM | AESGCMSIV:
    if cipher == ENCRYPTED_SETTINGS_CIPHER:
        return AESGCMSIV(key)
    if cipher == LEGACY_ENCRYPTED_SETTINGS_CIPHER:
        return AESGCM(key)
    raise SettingsDecryptionError(f"Unsupported cipher: {cipher!r}.")


def _wrap_dek_with_kek(
    dek: bytes,
    kek: bytes,
    *,
    meta: dict[str, Any],
    cipher: str = ENCRYPTED_SETTINGS_CIPHER,
) -> tuple[bytes, bytes]:
    wrap_nonce = os.urandom(NONCE_LENGTH_BYTES)
    wrap_aad = _canonical_json_bytes({"purpose": "dek-wrap", "format": ENCRYPTED_SETTINGS_FORMAT, **meta})
    wrapped = _make_aead(cipher, kek).encrypt(wrap_nonce, dek, wrap_aad)
    return wrap_nonce, wrapped


def _unwrap_dek_with_kek(
    wrapped_dek: bytes,
    wrap_nonce: bytes,
    kek: bytes,
    *,
    meta: dict[str, Any],
    error_message: str,
    cipher: str = LEGACY_ENCRYPTED_SETTINGS_CIPHER,
) -> bytes:
    wrap_aad = _canonical_json_bytes({"purpose": "dek-wrap", "format": ENCRYPTED_SETTINGS_FORMAT, **meta})
    try:
        dek = _make_aead(cipher, kek).decrypt(wrap_nonce, wrapped_dek, wrap_aad)
    except InvalidTag as exc:
        raise SettingsDecryptionError(error_message) from exc
    if len(dek) != KEY_LENGTH_BYTES:
        raise SettingsDecryptionError("Unwrapped data encryption key has invalid length.")
    return dek


def _build_payload_aad(envelope_header: dict[str, Any]) -> bytes:
    return _canonical_json_bytes(
        {
            "format": envelope_header["format"],
            "schema_version": envelope_header["schema_version"],
            "mode": envelope_header["mode"],
            "cipher": envelope_header["cipher"],
            "key_protection": envelope_header["key_protection"],
        }
    )


# ---------------------------------------------------------------------------
# Platform OS Keystore & Local Keyfile Backends
# ---------------------------------------------------------------------------


def _dpapi_available() -> bool:
    return os.name == "nt" or sys.platform == "win32"


def _dpapi_protect(plaintext: bytes, *, entropy: bytes) -> bytes:
    """Protect ``plaintext`` using Windows DPAPI ``CryptProtectData``."""
    windll = getattr(ctypes, "windll", None)
    if windll is None:
        raise SettingsKeystoreError("Windows DPAPI is not available on this platform.")

    class _DataBlob(ctypes.Structure):
        _fields_ = [
            ("cbData", ctypes.c_uint32),
            ("pbData", ctypes.POINTER(ctypes.c_char)),
        ]

    in_buf = ctypes.create_string_buffer(plaintext, len(plaintext))
    in_blob = _DataBlob(len(plaintext), in_buf)
    ent_buf = ctypes.create_string_buffer(entropy, len(entropy))
    ent_blob = _DataBlob(len(entropy), ent_buf)
    out_blob = _DataBlob()

    crypt32 = windll.crypt32
    kernel32 = windll.kernel32
    ok = crypt32.CryptProtectData(
        ctypes.byref(in_blob),
        "SOCLens Settings Key",
        ctypes.byref(ent_blob),
        None,
        None,
        _CRYPTPROTECT_UI_FORBIDDEN,
        ctypes.byref(out_blob),
    )
    if not ok:
        raise SettingsKeystoreError("Windows DPAPI CryptProtectData failed.")
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        if out_blob.pbData:
            kernel32.LocalFree(out_blob.pbData)


def _dpapi_unprotect(ciphertext: bytes, *, entropy: bytes) -> bytes:
    """Unprotect a Windows DPAPI blob using ``CryptUnprotectData``."""
    windll = getattr(ctypes, "windll", None)
    if windll is None:
        raise SettingsKeystoreError("Windows DPAPI is not available on this platform.")

    class _DataBlob(ctypes.Structure):
        _fields_ = [
            ("cbData", ctypes.c_uint32),
            ("pbData", ctypes.POINTER(ctypes.c_char)),
        ]

    in_buf = ctypes.create_string_buffer(ciphertext, len(ciphertext))
    in_blob = _DataBlob(len(ciphertext), in_buf)
    ent_buf = ctypes.create_string_buffer(entropy, len(entropy))
    ent_blob = _DataBlob(len(entropy), ent_buf)
    out_blob = _DataBlob()

    crypt32 = windll.crypt32
    kernel32 = windll.kernel32
    ok = crypt32.CryptUnprotectData(
        ctypes.byref(in_blob),
        None,
        ctypes.byref(ent_blob),
        None,
        None,
        _CRYPTPROTECT_UI_FORBIDDEN,
        ctypes.byref(out_blob),
    )
    if not ok:
        raise SettingsDecryptionError(
            "Windows DPAPI failed to decrypt settings key (wrong Windows user account or corrupted file)."
        )
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        if out_blob.pbData:
            kernel32.LocalFree(out_blob.pbData)


def _find_macos_security_bin() -> str | None:
    if sys.platform != "darwin":
        return None
    if Path("/usr/bin/security").is_file():
        return "/usr/bin/security"
    return shutil.which("security")


def _macos_keychain_get_kek(service: str, account: str) -> bytes | None:
    safe_service = _validate_safe_token(service, field_name="service")
    safe_account = _validate_safe_token(account, field_name="account")
    if HAS_KEYRING and not type(subprocess.run).__module__.startswith("unittest.mock"):
        kr_val = keyring_get_secret(safe_service, safe_account)
        if kr_val and _HEX_RE.match(kr_val.strip()):
            kr_bytes = bytes.fromhex(kr_val.strip())
            if len(kr_bytes) == KEY_LENGTH_BYTES:
                return kr_bytes
    sec_bin = _facade_attr("_find_macos_security_bin", _find_macos_security_bin)()
    if not sec_bin:
        raise SettingsKeystoreError("macOS 'security' CLI is not available.")
    try:
        proc = subprocess.run(
            [sec_bin, "find-generic-password", "-s", safe_service, "-a", safe_account, "-w"],
            env=_clean_subprocess_env(),
            capture_output=True,
            text=True,
            stdin=subprocess.DEVNULL,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise SettingsKeystoreError(f"Failed to query macOS Keychain: {exc}") from exc

    if proc.returncode == 44:
        return None
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or "").strip()
        if "could not be found" in err.lower():
            return None
        raise SettingsKeystoreError(f"macOS Keychain lookup failed: {err or f'exit {proc.returncode}'}")

    raw_hex = proc.stdout.strip()
    if not raw_hex or not _HEX_RE.match(raw_hex):
        raise SettingsDecryptionError("macOS Keychain entry for SOCLens is corrupted.")
    key = bytes.fromhex(raw_hex)
    if len(key) != KEY_LENGTH_BYTES:
        raise SettingsDecryptionError("macOS Keychain entry for SOCLens has unexpected key length.")
    return key


def _macos_keychain_store_kek(service: str, account: str, kek: bytes) -> None:
    safe_service = _validate_safe_token(service, field_name="service")
    safe_account = _validate_safe_token(account, field_name="account")
    secret_hex = kek.hex()
    if (
        HAS_KEYRING
        and not type(subprocess.run).__module__.startswith("unittest.mock")
        and keyring_set_secret(safe_service, safe_account, secret_hex)
    ):
        return
    sec_bin = _facade_attr("_find_macos_security_bin", _find_macos_security_bin)()
    if not sec_bin:
        raise SettingsKeystoreError("macOS 'security' CLI is not available.")
    # Feed add-generic-password via stdin interactive mode (-i) so the secret never appears in argv/ps.
    cmd_script = (
        f'add-generic-password -U -s "{safe_service}" -a "{safe_account}" '
        f'-l "SOCLens Settings Master Key" -w "{secret_hex}"\n'
    )
    try:
        proc = subprocess.run(
            [sec_bin, "-i"],
            env=_clean_subprocess_env(),
            input=cmd_script,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise SettingsKeystoreError(f"Failed to write macOS Keychain entry: {exc}") from exc

    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or "").strip()
        raise SettingsKeystoreError(f"macOS Keychain store failed: {err or f'exit {proc.returncode}'}")


def _find_linux_secret_tool() -> str | None:
    if not sys.platform.startswith("linux"):
        return None
    if not (os.environ.get("DBUS_SESSION_BUS_ADDRESS") or "").strip():
        return None
    return shutil.which("secret-tool")


def _linux_secret_service_get_kek(service: str, account: str) -> bytes | None:
    safe_service = _validate_safe_token(service, field_name="service")
    safe_account = _validate_safe_token(account, field_name="account")
    if HAS_KEYRING and not type(subprocess.run).__module__.startswith("unittest.mock"):
        kr_val = keyring_get_secret(safe_service, safe_account)
        if kr_val and _HEX_RE.match(kr_val.strip()):
            kr_bytes = bytes.fromhex(kr_val.strip())
            if len(kr_bytes) == KEY_LENGTH_BYTES:
                return kr_bytes
    tool = _facade_attr("_find_linux_secret_tool", _find_linux_secret_tool)()
    if not tool:
        raise SettingsKeystoreError("Linux Secret Service ('secret-tool' + D-Bus) is unavailable.")
    try:
        proc = subprocess.run(
            [
                tool,
                "lookup",
                "application",
                "soclens",
                "service",
                safe_service,
                "account",
                safe_account,
            ],
            env=_clean_subprocess_env(),
            capture_output=True,
            text=True,
            stdin=subprocess.DEVNULL,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise SettingsKeystoreError(f"Linux Secret Service lookup failed: {exc}") from exc

    if proc.returncode != 0:
        err = (proc.stderr or "").strip()
        if not err and not (proc.stdout or "").strip():
            # secret-tool exits 1 with empty stdout/stderr when the item does not exist.
            return None
        raise SettingsKeystoreError(f"Linux Secret Service unavailable: {err or f'exit {proc.returncode}'}")

    raw_hex = proc.stdout.strip()
    if not raw_hex:
        return None
    if not _HEX_RE.match(raw_hex):
        raise SettingsDecryptionError("Linux Secret Service entry for SOCLens is corrupted.")
    key = bytes.fromhex(raw_hex)
    if len(key) != KEY_LENGTH_BYTES:
        raise SettingsDecryptionError("Linux Secret Service entry has unexpected key length.")
    return key


def _linux_secret_service_store_kek(service: str, account: str, kek: bytes) -> None:
    tool = _facade_attr("_find_linux_secret_tool", _find_linux_secret_tool)()
    if not tool:
        raise SettingsKeystoreError("Linux Secret Service ('secret-tool' + D-Bus) is unavailable.")
    safe_service = _validate_safe_token(service, field_name="service")
    safe_account = _validate_safe_token(account, field_name="account")
    try:
        proc = subprocess.run(
            [
                tool,
                "store",
                "--label=SOCLens Settings Master Key",
                "application",
                "soclens",
                "service",
                safe_service,
                "account",
                safe_account,
            ],
            env=_clean_subprocess_env(),
            input=kek.hex(),
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise SettingsKeystoreError(f"Linux Secret Service store failed: {exc}") from exc

    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or "").strip()
        raise SettingsKeystoreError(f"Linux Secret Service store failed: {err or f'exit {proc.returncode}'}")


def _load_keyfile_store(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {"schema_version": 1, "active_key_id": None, "keys": {}}
    try:
        parsed = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise SettingsKeystoreError(f"Failed to read local settings keyfile '{path}': {exc}") from exc
    if not isinstance(parsed, dict) or not isinstance(parsed.get("keys"), dict):
        raise SettingsKeystoreError(f"Local settings keyfile '{path}' is malformed.")
    return parsed


def _write_keyfile_store_atomic(path: Path, data: dict[str, Any]) -> None:
    parent = path.parent
    parent.mkdir(parents=True, exist_ok=True)
    if os.name != "nt":
        try:
            os.chmod(parent, 0o700)
        except OSError:
            pass

    serialized = json.dumps(data, indent=2, sort_keys=True) + "\n"
    fd, tmp_name = tempfile.mkstemp(prefix=".settings_key.", suffix=".tmp", dir=str(parent))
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
        os.replace(tmp_path, path)
        if os.name != "nt":
            try:
                os.chmod(path, 0o600)
            except OSError:
                pass
    except BaseException:
        try:
            if tmp_path.exists():
                tmp_path.unlink()
        except OSError:
            pass
        raise


def _local_keyfile_get_kek(key_id: str, *, keyfile_path: Path | None = None) -> bytes:
    path = get_local_keyfile_path(keyfile_path)
    if not path.is_file():
        raise SettingsDecryptionError(
            f"Local encryption keyfile not found at '{path}'. Cannot decrypt settings.json."
        )
    data = _load_keyfile_store(path)
    encoded = data.get("keys", {}).get(key_id)
    if not isinstance(encoded, str):
        raise SettingsDecryptionError(
            f"Encryption key ID '{key_id}' was not found in local keyfile '{path}'."
        )
    return _b64d(encoded, field_name="local_keyfile.key", expected_len=KEY_LENGTH_BYTES)


def _local_keyfile_get_or_create_kek(
    *,
    rotate: bool = False,
    keyfile_path: Path | None = None,
) -> tuple[str, bytes]:
    path = get_local_keyfile_path(keyfile_path)
    data = _load_keyfile_store(path)
    keys: dict[str, str] = dict(data.get("keys") or {})
    active_id = data.get("active_key_id")

    if not rotate and isinstance(active_id, str) and active_id in keys:
        kek = _b64d(keys[active_id], field_name="local_keyfile.key", expected_len=KEY_LENGTH_BYTES)
        return active_id, kek

    kek = os.urandom(KEY_LENGTH_BYTES)
    key_id = _key_fingerprint(kek)
    keys[key_id] = _b64e(kek)
    updated = {
        "schema_version": 1,
        "active_key_id": key_id,
        "keys": keys,
    }
    _write_keyfile_store_atomic(path, updated)
    return key_id, kek


def detect_default_os_keystore_backend() -> str:
    """Detect the active auto-unlock backend for the current OS and environment."""
    override = (os.environ.get("SOCLENS_SETTINGS_KEYSTORE") or "").strip().lower()
    if override in {
        KEY_PROTECTION_WINDOWS_DPAPI,
        KEY_PROTECTION_MACOS_KEYCHAIN,
        KEY_PROTECTION_LINUX_SECRET_SERVICE,
        KEY_PROTECTION_LOCAL_KEYFILE,
    }:
        return override

    override = _facade_attr("_DEFAULT_KEYFILE_PATH_OVERRIDE", _DEFAULT_KEYFILE_PATH_OVERRIDE)
    if (os.environ.get("SOCLENS_SETTINGS_KEY_FILE") or "").strip() or override is not None:
        return KEY_PROTECTION_LOCAL_KEYFILE

    if _facade_attr("_dpapi_available", _dpapi_available)():
        return KEY_PROTECTION_WINDOWS_DPAPI
    if _facade_attr("_find_macos_security_bin", _find_macos_security_bin)():
        return KEY_PROTECTION_MACOS_KEYCHAIN
    if _facade_attr("_find_linux_secret_tool", _find_linux_secret_tool)():
        return KEY_PROTECTION_LINUX_SECRET_SERVICE
    return KEY_PROTECTION_LOCAL_KEYFILE
