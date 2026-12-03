"""StorageManager domain repository mixin: UsersAuthMixin."""

from __future__ import annotations

import base64
import contextlib
import hashlib
import json
import logging
import os
import secrets
import time
from collections.abc import Collection, Mapping, Sequence
from typing import Any, TypeVar, cast

from sqlalchemy import (
    and_,
    delete,
    insert,
    select,
    update,
)
from sqlalchemy.engine import CursorResult
from sqlalchemy.orm import Session

from soclens.platform.identity import normalize_analyst_id
from soclens.storage_repos.engine_base import (
    StorageEngineBase,
    _dialect_insert,
    _upsert_chunk_size,
)
from soclens.storage_repos.tables import (
    admin_auth_table,
    admin_controlled_settings_table,
    rf_user_mappings_table,
    user_credentials_table,
    user_profiles_table,
)

_PyList = list
_T = TypeVar("_T")
logger = logging.getLogger("soclens.storage_repos")

class UsersAuthMixin(StorageEngineBase):
    # ------------------------------------------------------------------
    # Admin Password Auth & Controlled DB Settings (Source of Record)
    # ------------------------------------------------------------------

    _SCRYPT_N = 65536
    _SCRYPT_R = 8
    _SCRYPT_P = 1
    _SCRYPT_DKLEN = 32
    _ARGON2_TIME_COST = 4
    _ARGON2_MEMORY_COST = 131072
    _ARGON2_PARALLELISM = 4
    _ARGON2_HASH_LEN = 32
    _ARGON2_SALT_LEN = 32
    MIN_ADMIN_PASSWORD_LENGTH = 20

    @classmethod
    def _effective_scrypt_n(cls) -> int:
        raw_env = (os.environ.get("SOCLENS_SCRYPT_N") or "").strip()
        if raw_env:
            try:
                val = int(raw_env)
                if 4096 <= val <= 1048576 and (val & (val - 1)) == 0:
                    return val
            except ValueError:
                pass
        return int(cls._SCRYPT_N)

    @staticmethod
    def _scrypt_maxmem(n_val: int, r_val: int, p_val: int) -> int:
        return max(134_217_728, 256 * n_val * r_val * p_val)

    @classmethod
    def _derive_user_auth_and_kek_v2(
        cls,
        password: str,
        salt: bytes,
        *,
        n_val: int | None = None,
        r_val: int | None = None,
        p_val: int | None = None,
    ) -> tuple[bytes, bytes]:
        """Single-pass Scrypt + HKDF-SHA256 derivation yielding ``(auth_verifier, kek)``."""
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.kdf.hkdf import HKDF

        eff_n = cls._effective_scrypt_n() if n_val is None else int(n_val)
        eff_r = cls._SCRYPT_R if r_val is None else int(r_val)
        eff_p = cls._SCRYPT_P if p_val is None else int(p_val)
        master = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=eff_n,
            r=eff_r,
            p=eff_p,
            maxmem=cls._scrypt_maxmem(eff_n, eff_r, eff_p),
            dklen=32,
        )
        expanded = HKDF(
            algorithm=hashes.SHA256(),
            length=64,
            salt=salt,
            info=b"soclens-user-kdf-v2",
        ).derive(master)
        return expanded[:32], expanded[32:64]

    @classmethod
    def _derive_user_auth_and_kek_argon2id(
        cls,
        password: str,
        salt: bytes,
        *,
        time_cost: int | None = None,
        memory_cost: int | None = None,
        parallelism: int | None = None,
    ) -> tuple[bytes, bytes]:
        """Single-pass Argon2id + HKDF-SHA256 derivation yielding ``(auth_verifier, kek)``."""
        from argon2.low_level import Type, hash_secret_raw
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.kdf.hkdf import HKDF

        eff_t = cls._ARGON2_TIME_COST if time_cost is None else int(time_cost)
        eff_m = cls._ARGON2_MEMORY_COST if memory_cost is None else int(memory_cost)
        eff_p = cls._ARGON2_PARALLELISM if parallelism is None else int(parallelism)
        master = hash_secret_raw(
            secret=password.encode("utf-8"),
            salt=salt,
            time_cost=eff_t,
            memory_cost=eff_m,
            parallelism=eff_p,
            hash_len=cls._ARGON2_HASH_LEN,
            type=Type.ID,
        )
        expanded = HKDF(
            algorithm=hashes.SHA256(),
            length=64,
            salt=salt,
            info=b"soclens-user-kdf-v3",
        ).derive(master)
        return expanded[:32], expanded[32:64]

    @classmethod
    def _derive_user_auth_and_kek_argon2id_v4(
        cls,
        password: str,
        salt: bytes,
        *,
        time_cost: int | None = None,
        memory_cost: int | None = None,
        parallelism: int | None = None,
    ) -> tuple[bytes, bytes]:
        """Single-pass Argon2id + HKDF-SHA512 derivation yielding ``(auth_verifier, kek)``."""
        from argon2.low_level import Type, hash_secret_raw
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.kdf.hkdf import HKDF

        eff_t = cls._ARGON2_TIME_COST if time_cost is None else int(time_cost)
        eff_m = cls._ARGON2_MEMORY_COST if memory_cost is None else int(memory_cost)
        eff_p = cls._ARGON2_PARALLELISM if parallelism is None else int(parallelism)
        master = hash_secret_raw(
            secret=password.encode("utf-8"),
            salt=salt,
            time_cost=eff_t,
            memory_cost=eff_m,
            parallelism=eff_p,
            hash_len=cls._ARGON2_HASH_LEN,
            type=Type.ID,
        )
        expanded = HKDF(
            algorithm=hashes.SHA512(),
            length=64,
            salt=salt,
            info=b"soclens-user-kdf-v4",
        ).derive(master)
        return expanded[:32], expanded[32:64]

    @classmethod
    def _build_user_kdf_v2(cls, password: str) -> tuple[str, str, bytes]:
        """Generate ``(password_hash_v4, salt_b64, kek)`` using Argon2id + HKDF-SHA512."""
        salt = os.urandom(cls._ARGON2_SALT_LEN)
        verifier, kek = cls._derive_user_auth_and_kek_argon2id_v4(
            password,
            salt,
            time_cost=cls._ARGON2_TIME_COST,
            memory_cost=cls._ARGON2_MEMORY_COST,
            parallelism=cls._ARGON2_PARALLELISM,
        )
        salt_b64 = base64.b64encode(salt).decode("ascii")
        ver_b64 = base64.b64encode(verifier).decode("ascii")
        pw_hash = (
            f"argon2id_hkdf512${cls._ARGON2_TIME_COST}${cls._ARGON2_MEMORY_COST}"
            f"${cls._ARGON2_PARALLELISM}${salt_b64}${ver_b64}"
        )
        return pw_hash, salt_b64, kek

    @classmethod
    def _verify_and_derive_user_kek_v2(cls, password: str, stored_hash: str) -> tuple[bool, bytes | None, int]:
        """Verify ``argon2id_hkdf512$...``, ``argon2id_hkdf$...``, or legacy ``scrypt_hkdf$...``."""
        parts = stored_hash.split("$")
        if len(parts) != 6 or parts[0] not in ("argon2id_hkdf512", "argon2id_hkdf", "scrypt_hkdf"):
            return False, None, 0
        try:
            p1 = int(parts[1])
            p2 = int(parts[2])
            p3 = int(parts[3])
            salt = base64.b64decode(parts[4].encode("ascii"))
            expected = base64.b64decode(parts[5].encode("ascii"))
        except Exception:
            return False, None, 0
        if not salt or len(expected) != 32:
            return False, None, 0
        try:
            if parts[0] == "argon2id_hkdf512":
                verifier, kek = cls._derive_user_auth_and_kek_argon2id_v4(
                    password,
                    salt,
                    time_cost=p1,
                    memory_cost=p2,
                    parallelism=p3,
                )
            elif parts[0] == "argon2id_hkdf":
                verifier, kek = cls._derive_user_auth_and_kek_argon2id(
                    password,
                    salt,
                    time_cost=p1,
                    memory_cost=p2,
                    parallelism=p3,
                )
            else:
                verifier, kek = cls._derive_user_auth_and_kek_v2(
                    password,
                    salt,
                    n_val=p1,
                    r_val=p2,
                    p_val=p3,
                )
        except Exception:
            return False, None, 0
        if not secrets.compare_digest(verifier, expected):
            return False, None, 0
        return True, kek, p1

    @classmethod
    def _admin_argon2_hasher(cls) -> Any:
        from argon2 import PasswordHasher

        return PasswordHasher(
            time_cost=cls._ARGON2_TIME_COST,
            memory_cost=cls._ARGON2_MEMORY_COST,
            parallelism=cls._ARGON2_PARALLELISM,
            hash_len=cls._ARGON2_HASH_LEN,
            salt_len=cls._ARGON2_SALT_LEN,
        )

    @classmethod
    def _hash_admin_password(cls, password: str) -> str:
        return str(cls._admin_argon2_hasher().hash(password))

    @classmethod
    def _verify_admin_password_hash(cls, password: str, stored_hash: str) -> bool:
        if not password or not stored_hash:
            return False
        if stored_hash.startswith("$argon2"):
            from argon2.exceptions import VerifyMismatchError

            try:
                return bool(cls._admin_argon2_hasher().verify(stored_hash, password))
            except (VerifyMismatchError, Exception):
                return False
        if stored_hash.startswith(("scrypt_hkdf$", "argon2id_hkdf$", "argon2id_hkdf512$")):
            ok, _kek, _n = cls._verify_and_derive_user_kek_v2(password, stored_hash)
            return ok
        parts = stored_hash.split("$")
        if len(parts) != 6 or parts[0] != "scrypt":
            return False
        try:
            n_val = int(parts[1])
            r_val = int(parts[2])
            p_val = int(parts[3])
            salt = base64.b64decode(parts[4].encode("ascii"))
            expected = base64.b64decode(parts[5].encode("ascii"))
        except Exception:
            return False
        if not salt or not expected:
            return False
        try:
            candidate = hashlib.scrypt(
                password.encode("utf-8"),
                salt=salt,
                n=n_val,
                r=r_val,
                p=p_val,
                maxmem=cls._scrypt_maxmem(n_val, r_val, p_val),
                dklen=len(expected),
            )
        except Exception:
            return False
        return secrets.compare_digest(candidate, expected)

    def has_admin_password(self, *, scope: str = "global") -> bool:
        """Return ``True`` if an Admin password hash is configured in the DB."""
        self._ensure_ready()
        clean_scope = (scope or "global").strip() or "global"
        with self.session() as sess:
            row = sess.execute(
                select(admin_auth_table.c.password_hash).where(
                    admin_auth_table.c.scope == clean_scope
                )
            ).first()
        return bool(row is not None and str(row[0] or "").strip())

    def set_admin_password(
        self,
        password: str,
        *,
        updated_by: str = "",
        scope: str = "global",
        min_length: int | None = None,
    ) -> dict[str, Any]:
        """Set or rotate the DB-backed Admin or Tier 2 password using Scrypt."""
        self._ensure_ready()
        raw_pw = str(password or "")
        req_len = self.MIN_ADMIN_PASSWORD_LENGTH if min_length is None else int(min_length)
        if len(raw_pw.strip()) < req_len:
            label = "Tier 2 password" if scope == "tier2" else "Admin password"
            raise ValueError(
                f"{label} must be at least {req_len} characters."
            )
        clean_scope = (scope or "global").strip() or "global"
        actor = str(updated_by or "").strip()[:128]
        pw_hash = self._hash_admin_password(raw_pw)
        now = time.time()

        def _tx(sess: Session) -> None:
            existing = sess.execute(
                select(admin_auth_table.c.id).where(
                    admin_auth_table.c.scope == clean_scope
                )
            ).first()
            if existing is None:
                sess.execute(
                    insert(admin_auth_table).values(
                        scope=clean_scope,
                        password_hash=pw_hash,
                        updated_by=actor,
                        updated_at=now,
                    )
                )
            else:
                sess.execute(
                    update(admin_auth_table)
                    .where(admin_auth_table.c.id == existing[0])
                    .values(
                        password_hash=pw_hash,
                        updated_by=actor,
                        updated_at=now,
                    )
                )

        self._run_write_tx(_tx)
        return {
            "scope": clean_scope,
            "password_configured": True,
            "updated_by": actor,
            "updated_at": now,
        }

    def verify_admin_password(self, password: str, *, scope: str = "global") -> bool:
        """Verify ``password`` against the DB-stored Argon2id or legacy Scrypt hash (auto-rehashing on login)."""
        self._ensure_ready()
        clean_scope = (scope or "global").strip() or "global"
        with self.session() as sess:
            row = sess.execute(
                select(admin_auth_table.c.password_hash).where(
                    admin_auth_table.c.scope == clean_scope
                )
            ).first()
        if row is None or not row[0]:
            return False
        stored_hash = str(row[0])
        raw_pw = str(password or "")
        if not self._verify_admin_password_hash(raw_pw, stored_hash):
            return False
        needs_upgrade = not stored_hash.startswith("$argon2id$")
        if not needs_upgrade:
            with contextlib.suppress(Exception):
                needs_upgrade = bool(self._admin_argon2_hasher().check_needs_rehash(stored_hash))
        if needs_upgrade:
            new_hash = self._hash_admin_password(raw_pw)
            self._run_write_tx(
                lambda s: s.execute(
                    update(admin_auth_table)
                    .where(admin_auth_table.c.scope == clean_scope)
                    .values(password_hash=new_hash, updated_at=time.time())
                )
            )
        return True

    def clear_admin_password(self, *, scope: str = "global") -> bool:
        """Remove the configured Admin password from the DB."""
        self._ensure_ready()
        clean_scope = (scope or "global").strip() or "global"
        deleted = False

        def _tx(sess: Session) -> None:
            nonlocal deleted
            res = cast(
                CursorResult[Any],
                sess.execute(
                    delete(admin_auth_table).where(admin_auth_table.c.scope == clean_scope)
                ),
            )
            deleted = bool(res.rowcount)

        self._run_write_tx(_tx)
        return deleted

    MIN_TIER2_PASSWORD_LENGTH = 20

    def has_tier2_password(self) -> bool:
        """Return ``True`` if a Tier 2 shared password is configured in the DB."""
        return self.has_admin_password(scope="tier2")

    def set_tier2_password(self, password: str, *, updated_by: str = "") -> dict[str, Any]:
        """Set or rotate the DB-backed Tier 2 shared password (min 20 chars)."""
        return self.set_admin_password(
            password,
            updated_by=updated_by,
            scope="tier2",
            min_length=self.MIN_TIER2_PASSWORD_LENGTH,
        )

    def verify_tier2_password(self, password: str) -> bool:
        """Verify ``password`` against the DB-stored Tier 2 Scrypt hash."""
        return self.verify_admin_password(password, scope="tier2")

    MIN_USER_PASSWORD_LENGTH = 12

    @classmethod
    def _derive_user_kek(cls, password: str, salt_b64: str, *, n_val: int = 16384) -> bytes:
        salt = base64.b64decode(salt_b64.encode("ascii"))
        return hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=n_val,
            r=8,
            p=1,
            maxmem=cls._scrypt_maxmem(n_val, 8, 1),
            dklen=32,
        )

    @staticmethod
    def _user_dek_v2_aad(analyst_id: str) -> bytes:
        clean = str(analyst_id or "").strip()
        return f"soclens-user-dek-v2:{clean}".encode() if clean else b"soclens-user-dek-v2"

    @staticmethod
    def _user_cred_v2_aad(
        *,
        analyst_id: str,
        profile_name: str,
        service: str,
        instance_id: str,
    ) -> bytes:
        return json.dumps(
            {
                "purpose": "user-cred-v2",
                "analyst_id": str(analyst_id or "").strip(),
                "profile_name": str(profile_name or "").strip(),
                "service": str(service or "").strip().lower(),
                "instance_id": str(instance_id or "").strip(),
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")

    @classmethod
    def _wrap_user_dek(cls, dek: bytes, kek: bytes, *, analyst_id: str = "") -> str:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCMSIV

        nonce = os.urandom(12)
        ct = AESGCMSIV(kek).encrypt(nonce, dek, cls._user_dek_v2_aad(analyst_id))
        return "v2:" + base64.b64encode(nonce + ct).decode("ascii")

    @classmethod
    def _unwrap_user_dek(cls, wrapped: str, kek: bytes, *, analyst_id: str = "") -> bytes:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM, AESGCMSIV

        raw = str(wrapped or "").strip()
        if raw.startswith("v2:"):
            blob = base64.b64decode(raw[3:].encode("ascii"))
            if len(blob) < 13:
                raise ValueError("Corrupted wrapped DEK.")
            return AESGCMSIV(kek).decrypt(blob[:12], blob[12:], cls._user_dek_v2_aad(analyst_id))
        if raw.startswith("v1:"):
            blob = base64.b64decode(raw[3:].encode("ascii"))
            if len(blob) < 13:
                raise ValueError("Corrupted wrapped DEK.")
            return AESGCM(kek).decrypt(blob[:12], blob[12:], b"soclens-user-dek-v1")
        raise ValueError("Unsupported wrapped DEK format.")

    @classmethod
    def _encrypt_user_secret(
        cls,
        secrets_dict: dict[str, str],
        dek: bytes,
        *,
        analyst_id: str = "",
        profile_name: str = "",
        service: str = "",
        instance_id: str = "",
    ) -> str:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCMSIV

        clean = {str(k): str(v) for k, v in secrets_dict.items() if v is not None and str(v).strip()}
        if not clean:
            return ""
        nonce = os.urandom(12)
        plaintext = json.dumps(clean, separators=(",", ":")).encode("utf-8")
        aad = cls._user_cred_v2_aad(
            analyst_id=analyst_id,
            profile_name=profile_name,
            service=service,
            instance_id=instance_id,
        )
        ct = AESGCMSIV(dek).encrypt(nonce, plaintext, aad)
        return "v2:" + base64.b64encode(nonce + ct).decode("ascii")

    @classmethod
    def _decrypt_user_secret(
        cls,
        secret_enc: str,
        dek: bytes,
        *,
        analyst_id: str = "",
        profile_name: str = "",
        service: str = "",
        instance_id: str = "",
    ) -> dict[str, str]:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM, AESGCMSIV

        raw = str(secret_enc or "").strip()
        if not raw:
            return {}
        if raw.startswith("v2:"):
            blob = base64.b64decode(raw[3:].encode("ascii"))
            if len(blob) < 13:
                return {}
            aad = cls._user_cred_v2_aad(
                analyst_id=analyst_id,
                profile_name=profile_name,
                service=service,
                instance_id=instance_id,
            )
            plaintext = AESGCMSIV(dek).decrypt(blob[:12], blob[12:], aad)
        elif raw.startswith("v1:"):
            blob = base64.b64decode(raw[3:].encode("ascii"))
            if len(blob) < 13:
                return {}
            plaintext = AESGCM(dek).decrypt(blob[:12], blob[12:], b"soclens-user-cred-v1")
        else:
            return {}
        parsed = json.loads(plaintext.decode("utf-8"))
        return {str(k): str(v) for k, v in parsed.items() if isinstance(v, str)} if isinstance(parsed, dict) else {}

    def has_user_profile(self, analyst_id: str | None = None) -> bool:
        """Return ``True`` if the specified (or any) user profile has a password configured."""
        self._ensure_ready()
        with self.session() as sess:
            q = select(user_profiles_table.c.id).where(user_profiles_table.c.password_hash != "")
            if analyst_id is not None:
                clean_id = normalize_analyst_id(analyst_id)
                q = q.where(user_profiles_table.c.analyst_id == clean_id)
            row = sess.execute(q.limit(1)).first()
        return row is not None

    def get_user_profile(self, analyst_id: str) -> dict[str, Any] | None:
        """Return non-secret user profile metadata for ``analyst_id``."""
        self._ensure_ready()
        clean_id = normalize_analyst_id(analyst_id)
        if not clean_id:
            return None
        with self.session() as sess:
            row = sess.execute(
                select(
                    user_profiles_table.c.analyst_id,
                    user_profiles_table.c.display_name,
                    user_profiles_table.c.password_hash,
                    user_profiles_table.c.splunk_es_user,
                    user_profiles_table.c.rf_user,
                    user_profiles_table.c.token_expiry_warn_days,
                    user_profiles_table.c.created_at,
                    user_profiles_table.c.updated_at,
                ).where(user_profiles_table.c.analyst_id == clean_id)
            ).first()
        if row is None:
            return None
        return {
            "analyst_id": str(row[0]),
            "display_name": str(row[1] or ""),
            "password_configured": bool(str(row[2] or "").strip()),
            "splunk_es_user": str(row[3] or ""),
            "rf_user": str(row[4] or ""),
            "token_expiry_warn_days": int(row[5] if row[5] is not None else 14),
            "created_at": float(row[6] or 0.0),
            "updated_at": float(row[7] or 0.0),
        }

    def list_user_profiles(self) -> list[dict[str, Any]]:
        """List all non-secret user profiles stored in the DB."""
        self._ensure_ready()
        with self.session() as sess:
            rows = sess.execute(
                select(
                    user_profiles_table.c.analyst_id,
                    user_profiles_table.c.display_name,
                    user_profiles_table.c.password_hash,
                    user_profiles_table.c.splunk_es_user,
                    user_profiles_table.c.rf_user,
                    user_profiles_table.c.token_expiry_warn_days,
                    user_profiles_table.c.updated_at,
                ).order_by(user_profiles_table.c.analyst_id)
            ).all()
        return [
            {
                "analyst_id": str(r[0]),
                "display_name": str(r[1] or ""),
                "password_configured": bool(str(r[2] or "").strip()),
                "splunk_es_user": str(r[3] or ""),
                "rf_user": str(r[4] or ""),
                "token_expiry_warn_days": int(r[5] if r[5] is not None else 14),
                "updated_at": float(r[6] or 0.0),
            }
            for r in rows
        ]

    def get_queue_alias_bundle(
        self,
        *,
        profile_name: str | None = None,
    ) -> dict[str, Any]:
        """Load user profiles, RF mappings, and credential usernames in a single session."""
        self._ensure_ready()
        clean_prof = str(profile_name or "").strip()
        cred_stmt = select(
            user_credentials_table.c.analyst_id,
            user_credentials_table.c.profile_name,
            user_credentials_table.c.service,
            user_credentials_table.c.instance_id,
            user_credentials_table.c.username,
        )
        if clean_prof:
            cred_stmt = cred_stmt.where(user_credentials_table.c.profile_name == clean_prof)
        with self.session() as sess:
            prof_rows = sess.execute(
                select(
                    user_profiles_table.c.analyst_id,
                    user_profiles_table.c.display_name,
                    user_profiles_table.c.password_hash,
                    user_profiles_table.c.splunk_es_user,
                    user_profiles_table.c.rf_user,
                    user_profiles_table.c.token_expiry_warn_days,
                    user_profiles_table.c.updated_at,
                ).order_by(user_profiles_table.c.analyst_id)
            ).all()
            rf_rows = list(
                sess.execute(
                    select(rf_user_mappings_table).order_by(
                        rf_user_mappings_table.c.analyst_id.asc(),
                        rf_user_mappings_table.c.instance_id.asc(),
                    )
                )
                .mappings()
                .all()
            )
            cred_rows = sess.execute(cred_stmt).all()

        profiles = [
            {
                "analyst_id": str(r[0]),
                "display_name": str(r[1] or ""),
                "password_configured": bool(str(r[2] or "").strip()),
                "splunk_es_user": str(r[3] or ""),
                "rf_user": str(r[4] or ""),
                "token_expiry_warn_days": int(r[5] if r[5] is not None else 14),
                "updated_at": float(r[6] or 0.0),
            }
            for r in prof_rows
        ]
        cred_usernames: list[dict[str, str]] = []
        for r in cred_rows:
            uname = str(r[4] or "").strip()
            if not uname or uname.lower() in {"__token__", "token"}:
                continue
            cred_usernames.append(
                {
                    "analyst_id": str(r[0] or "").strip(),
                    "profile_name": str(r[1] or "default").strip() or "default",
                    "service": str(r[2] or "").strip(),
                    "instance_id": str(r[3] or "primary").strip() or "primary",
                    "username": uname,
                }
            )
        return {
            "user_profiles": profiles,
            "rf_user_mappings": [self._row_to_rf_user_mapping(r) for r in rf_rows],
            "user_credential_usernames": cred_usernames,
        }

    def create_or_update_user_profile(
        self,
        analyst_id: str,
        *,
        password: str | None = None,
        display_name: str | None = None,
        splunk_es_user: str | None = None,
        rf_user: str | None = None,
        token_expiry_warn_days: int | None = None,
    ) -> tuple[dict[str, Any], bytes | None]:
        """Create or update a user profile in DB, optionally setting an initial password & DEK."""
        self._ensure_ready()
        clean_id = normalize_analyst_id(analyst_id)
        if not clean_id:
            raise ValueError("analyst_id is required.")
        now = time.time()
        dek_out: bytes | None = None

        pw_hash: str | None = None
        kek_salt: str | None = None
        wrapped_dek: str | None = None
        if password is not None:
            raw_pw = str(password)
            if len(raw_pw.strip()) < self.MIN_USER_PASSWORD_LENGTH:
                raise ValueError(
                    f"User password must be at least {self.MIN_USER_PASSWORD_LENGTH} characters."
                )
            pw_hash, kek_salt, kek = self._build_user_kdf_v2(raw_pw)
            dek_out = os.urandom(32)
            wrapped_dek = self._wrap_user_dek(dek_out, kek, analyst_id=clean_id)

        def _tx(sess: Session) -> None:
            existing = sess.execute(
                select(user_profiles_table.c.id, user_profiles_table.c.password_hash).where(
                    user_profiles_table.c.analyst_id == clean_id
                )
            ).first()
            if existing is None:
                sess.execute(
                    insert(user_profiles_table).values(
                        analyst_id=clean_id,
                        display_name=str(display_name or "").strip()[:128],
                        password_hash=pw_hash or "",
                        kek_salt=kek_salt or "",
                        wrapped_dek=wrapped_dek or "",
                        splunk_es_user=str(splunk_es_user or "").strip()[:128],
                        rf_user=str(rf_user or "").strip()[:255],
                        token_expiry_warn_days=max(1, int(token_expiry_warn_days))
                        if token_expiry_warn_days is not None
                        else 14,
                        created_at=now,
                        updated_at=now,
                    )
                )
            else:
                vals: dict[str, Any] = {"updated_at": now}
                if display_name is not None:
                    vals["display_name"] = str(display_name).strip()[:128]
                if splunk_es_user is not None:
                    vals["splunk_es_user"] = str(splunk_es_user).strip()[:128]
                if rf_user is not None:
                    vals["rf_user"] = str(rf_user).strip()[:255]
                if token_expiry_warn_days is not None:
                    vals["token_expiry_warn_days"] = max(1, int(token_expiry_warn_days))
                if pw_hash is not None:
                    if str(existing[1] or "").strip():
                        raise ValueError("User password is already set; use password rotation.")
                    vals["password_hash"] = pw_hash
                    vals["kek_salt"] = kek_salt
                    vals["wrapped_dek"] = wrapped_dek
                sess.execute(
                    update(user_profiles_table)
                    .where(user_profiles_table.c.id == existing[0])
                    .values(**vals)
                )

        self._run_write_tx(_tx)
        prof = self.get_user_profile(clean_id)
        assert prof is not None
        return prof, dek_out

    def verify_and_unlock_user(
        self, analyst_id: str, password: str
    ) -> tuple[dict[str, Any], bytes] | None:
        """Verify user password and unwrap their per-user DEK."""
        self._ensure_ready()
        clean_id = normalize_analyst_id(analyst_id)
        if not clean_id or not password:
            return None
        with self.session() as sess:
            row = sess.execute(
                select(
                    user_profiles_table.c.id,
                    user_profiles_table.c.password_hash,
                    user_profiles_table.c.kek_salt,
                    user_profiles_table.c.wrapped_dek,
                    user_profiles_table.c.analyst_id,
                    user_profiles_table.c.display_name,
                    user_profiles_table.c.splunk_es_user,
                    user_profiles_table.c.rf_user,
                    user_profiles_table.c.token_expiry_warn_days,
                    user_profiles_table.c.created_at,
                    user_profiles_table.c.updated_at,
                ).where(user_profiles_table.c.analyst_id == clean_id)
            ).first()
        if row is None or not row[1]:
            return None
        stored_hash = str(row[1])
        kek_salt = str(row[2] or "")
        wrapped_dek = str(row[3] or "")
        updated_at_val = float(row[10] or 0.0)

        if stored_hash.startswith(("argon2id_hkdf512$", "argon2id_hkdf$", "scrypt_hkdf$")):
            ok, derived_kek, _stored_cost = self._verify_and_derive_user_kek_v2(str(password), stored_hash)
            if not ok or derived_kek is None:
                return None
            if not wrapped_dek:
                dek = os.urandom(32)
                new_wrapped = self._wrap_user_dek(dek, derived_kek, analyst_id=clean_id)
                updated_at_val = time.time()
                self._run_write_tx(
                    lambda s: s.execute(
                        update(user_profiles_table)
                        .where(user_profiles_table.c.id == row[0])
                        .values(wrapped_dek=new_wrapped, updated_at=updated_at_val)
                    )
                )
            else:
                dek = self._unwrap_user_dek(wrapped_dek, derived_kek, analyst_id=clean_id)
                needs_kdf_upgrade = not stored_hash.startswith("argon2id_hkdf512$")
                if not needs_kdf_upgrade:
                    parts = stored_hash.split("$")
                    try:
                        needs_kdf_upgrade = (
                            int(parts[1]) < self._ARGON2_TIME_COST
                            or int(parts[2]) < self._ARGON2_MEMORY_COST
                            or int(parts[3]) < self._ARGON2_PARALLELISM
                        )
                    except (IndexError, ValueError):
                        needs_kdf_upgrade = True
                needs_dek_upgrade = not wrapped_dek.startswith("v2:")
                if needs_kdf_upgrade or needs_dek_upgrade:
                    upg_hash, upg_salt, upg_kek = self._build_user_kdf_v2(str(password))
                    upg_wrapped = self._wrap_user_dek(dek, upg_kek, analyst_id=clean_id)
                    updated_at_val = time.time()
                    self._run_write_tx(
                        lambda s: s.execute(
                            update(user_profiles_table)
                            .where(user_profiles_table.c.id == row[0])
                            .values(
                                password_hash=upg_hash,
                                kek_salt=upg_salt,
                                wrapped_dek=upg_wrapped,
                                updated_at=updated_at_val,
                            )
                        )
                    )
        else:
            if not self._verify_admin_password_hash(str(password), stored_hash):
                return None
            if not kek_salt or not wrapped_dek:
                dek = os.urandom(32)
            else:
                legacy_kek = self._derive_user_kek(str(password), kek_salt)
                dek = self._unwrap_user_dek(wrapped_dek, legacy_kek, analyst_id=clean_id)
            # Transparently upgrade legacy v1 double-Scrypt row to single-pass v4 on login
            upg_hash, upg_salt, upg_kek = self._build_user_kdf_v2(str(password))
            upg_wrapped = self._wrap_user_dek(dek, upg_kek, analyst_id=clean_id)
            updated_at_val = time.time()
            self._run_write_tx(
                lambda s: s.execute(
                    update(user_profiles_table)
                    .where(user_profiles_table.c.id == row[0])
                    .values(
                        password_hash=upg_hash,
                        kek_salt=upg_salt,
                        wrapped_dek=upg_wrapped,
                        updated_at=updated_at_val,
                    )
                )
            )

        prof = {
            "analyst_id": str(row[4]),
            "display_name": str(row[5] or ""),
            "password_configured": True,
            "splunk_es_user": str(row[6] or ""),
            "rf_user": str(row[7] or ""),
            "token_expiry_warn_days": int(row[8] if row[8] is not None else 14),
            "created_at": float(row[9] or 0.0),
            "updated_at": updated_at_val,
        }
        return prof, dek

    def rotate_user_password(
        self,
        analyst_id: str,
        current_password: str | None,
        new_password: str,
    ) -> tuple[dict[str, Any], bytes]:
        """Set or rotate a user's password while preserving their wrapped DEK."""
        self._ensure_ready()
        clean_id = normalize_analyst_id(analyst_id)
        if not clean_id:
            raise ValueError("analyst_id is required.")
        raw_new = str(new_password or "")
        if len(raw_new.strip()) < self.MIN_USER_PASSWORD_LENGTH:
            raise ValueError(
                f"User password must be at least {self.MIN_USER_PASSWORD_LENGTH} characters."
            )
        with self.session() as sess:
            row = sess.execute(
                select(
                    user_profiles_table.c.id,
                    user_profiles_table.c.password_hash,
                    user_profiles_table.c.kek_salt,
                    user_profiles_table.c.wrapped_dek,
                ).where(user_profiles_table.c.analyst_id == clean_id)
            ).first()
        if row is None:
            created_prof, new_dek = self.create_or_update_user_profile(clean_id, password=raw_new)
            assert new_dek is not None
            return created_prof, new_dek
        existing_hash = str(row[1] or "").strip()
        if existing_hash:
            if not current_password:
                raise ValueError("Current user password is incorrect.")
            if existing_hash.startswith(("argon2id_hkdf512$", "argon2id_hkdf$", "scrypt_hkdf$")):
                ok, old_kek, _old_n = self._verify_and_derive_user_kek_v2(str(current_password), existing_hash)
                if not ok or old_kek is None:
                    raise ValueError("Current user password is incorrect.")
            else:
                if not self._verify_admin_password_hash(str(current_password), existing_hash):
                    raise ValueError("Current user password is incorrect.")
                old_kek = self._derive_user_kek(str(current_password), str(row[2] or ""))
            dek = self._unwrap_user_dek(str(row[3] or ""), old_kek, analyst_id=clean_id) if row[3] else os.urandom(32)
        else:
            dek = os.urandom(32)
        new_hash, new_salt, new_kek = self._build_user_kdf_v2(raw_new)
        new_wrapped = self._wrap_user_dek(dek, new_kek, analyst_id=clean_id)
        self._run_write_tx(
            lambda s: s.execute(
                update(user_profiles_table)
                .where(user_profiles_table.c.id == row[0])
                .values(
                    password_hash=new_hash,
                    kek_salt=new_salt,
                    wrapped_dek=new_wrapped,
                    updated_at=time.time(),
                )
            )
        )
        prof = self.get_user_profile(clean_id)
        assert prof is not None
        return prof, dek

    def list_controlled_profiles(self) -> list[str]:
        """Return distinct profile names present in ``admin_controlled_settings``."""
        self._ensure_ready()
        with self.session() as sess:
            rows = sess.execute(
                select(admin_controlled_settings_table.c.profile_name).distinct()
            ).all()
        names = {str(r[0]).strip() for r in rows if r[0] and str(r[0]).strip()}
        names.add("default")
        return sorted(names)

    def set_user_credential(
        self,
        analyst_id: str,
        *,
        profile_name: str | None = None,
        service: str,
        instance_id: str = "primary",
        username: str | None = None,
        secrets_dict: dict[str, str] | None = None,
        dek: bytes | None = None,
        expires_at: float | None = None,
        clear_expires_at: bool = False,
        clear_fields: Sequence[str] | None = None,
    ) -> dict[str, Any]:
        """Upsert a personal service credential (encrypted with ``dek``) for ``analyst_id`` and ``profile_name``."""
        self._ensure_ready()
        clean_id = normalize_analyst_id(analyst_id)
        clean_prof = str(profile_name or self.config.profile_name or "default").strip() or "default"
        clean_svc = str(service or "").strip().lower()
        clean_inst = str(instance_id or "").strip() or "primary"
        if not clean_id or clean_svc not in {"sentinelone", "splunk", "recorded_future"}:
            raise ValueError("Invalid analyst_id or service for user credential.")
        clear_set = {str(f).strip() for f in (clear_fields or ()) if str(f).strip()}
        if "username" in clear_set and username is None:
            username = ""
        if "expires_at" in clear_set:
            clear_expires_at = True
        secret_clear = clear_set & {"api_token", "token", "password", "sandbox_token"}
        now = time.time()

        def _tx(sess: Session) -> None:
            existing = sess.execute(
                select(
                    user_credentials_table.c.id,
                    user_credentials_table.c.username,
                    user_credentials_table.c.secret_enc,
                    user_credentials_table.c.input_at,
                    user_credentials_table.c.expires_at,
                ).where(
                    and_(
                        user_credentials_table.c.analyst_id == clean_id,
                        user_credentials_table.c.profile_name == clean_prof,
                        user_credentials_table.c.service == clean_svc,
                        user_credentials_table.c.instance_id == clean_inst,
                    )
                )
            ).first()

            new_secret_enc = str(existing[2] or "") if existing else ""
            new_input_at = float(existing[3] or 0.0) if existing else 0.0
            new_username = (
                str(username).strip()[:256]
                if username is not None
                else (str(existing[1] or "") if existing else "")
            )
            if secrets_dict is not None or secret_clear:
                clean_secrets = {
                    str(k): str(v).strip()
                    for k, v in (secrets_dict or {}).items()
                    if v is not None and str(v).strip()
                }
                if clean_secrets:
                    if dek is None:
                        raise ValueError("User session must be unlocked to store encrypted secrets.")
                    merged_secrets = (
                        self._decrypt_user_secret(
                            new_secret_enc,
                            dek,
                            analyst_id=clean_id,
                            profile_name=clean_prof,
                            service=clean_svc,
                            instance_id=clean_inst,
                        )
                        if new_secret_enc
                        else {}
                    )
                    for cf in secret_clear:
                        merged_secrets.pop(cf, None)
                    merged_secrets.update(clean_secrets)
                    new_secret_enc = self._encrypt_user_secret(
                        merged_secrets,
                        dek,
                        analyst_id=clean_id,
                        profile_name=clean_prof,
                        service=clean_svc,
                        instance_id=clean_inst,
                    )
                    new_input_at = now
                elif secret_clear and new_secret_enc:
                    if dek is None:
                        raise ValueError("User session must be unlocked to update encrypted secrets.")
                    merged_secrets = self._decrypt_user_secret(
                        new_secret_enc,
                        dek,
                        analyst_id=clean_id,
                        profile_name=clean_prof,
                        service=clean_svc,
                        instance_id=clean_inst,
                    )
                    for cf in secret_clear:
                        merged_secrets.pop(cf, None)
                    if merged_secrets:
                        new_secret_enc = self._encrypt_user_secret(
                            merged_secrets,
                            dek,
                            analyst_id=clean_id,
                            profile_name=clean_prof,
                            service=clean_svc,
                            instance_id=clean_inst,
                        )
                        new_input_at = now
                    else:
                        new_secret_enc = ""
                        new_input_at = now if new_username else 0.0
                else:
                    new_secret_enc = ""
                    new_input_at = now if new_username else 0.0
            elif username is not None and username.strip() and new_input_at == 0.0:
                new_input_at = now

            if clear_expires_at:
                new_expires: float | None = None
            elif expires_at is not None:
                new_expires = float(expires_at)
            else:
                new_expires = existing[4] if existing else None

            if existing is None:
                if new_username or new_secret_enc or new_expires is not None:
                    sess.execute(
                        insert(user_credentials_table).values(
                            analyst_id=clean_id,
                            profile_name=clean_prof,
                            service=clean_svc,
                            instance_id=clean_inst,
                            username=new_username,
                            secret_enc=new_secret_enc,
                            input_at=new_input_at,
                            expires_at=new_expires,
                            updated_at=now,
                        )
                    )
            else:
                if not new_username and not new_secret_enc and new_expires is None:
                    sess.execute(
                        delete(user_credentials_table).where(user_credentials_table.c.id == existing[0])
                    )
                else:
                    sess.execute(
                        update(user_credentials_table)
                        .where(user_credentials_table.c.id == existing[0])
                        .values(
                            username=new_username,
                            secret_enc=new_secret_enc,
                            input_at=new_input_at,
                            expires_at=new_expires,
                            updated_at=now,
                        )
                    )

        self._run_write_tx(_tx)
        creds = self.get_user_credentials(clean_id, profile_name=clean_prof, dek=None)
        for c in creds:
            if c["service"] == clean_svc and c["instance_id"] == clean_inst:
                return c
        return {"profile_name": clean_prof, "service": clean_svc, "instance_id": clean_inst}

    def clear_user_credential_field(
        self,
        analyst_id: str,
        *,
        profile_name: str | None = None,
        service: str,
        instance_id: str = "primary",
        field: str,
        dek: bytes | None = None,
    ) -> bool:
        """Clear a single field (token, password, username, expires_at) on a personal credential."""
        self._ensure_ready()
        clean_id = normalize_analyst_id(analyst_id)
        clean_prof = str(profile_name or self.config.profile_name or "default").strip() or "default"
        clean_svc = str(service or "").strip().lower()
        clean_inst = str(instance_id or "").strip() or "primary"
        clean_field = str(field or "").strip()
        allowed_fields = {"api_token", "token", "password", "sandbox_token", "username", "expires_at"}
        if not clean_id or clean_svc not in {"sentinelone", "splunk", "recorded_future"}:
            raise ValueError("Invalid analyst_id or service for user credential.")
        if clean_field not in allowed_fields:
            raise ValueError(f"Unsupported user credential field: {field!r}")
        changed = False
        now = time.time()

        def _tx(sess: Session) -> None:
            nonlocal changed
            existing = sess.execute(
                select(
                    user_credentials_table.c.id,
                    user_credentials_table.c.username,
                    user_credentials_table.c.secret_enc,
                    user_credentials_table.c.input_at,
                    user_credentials_table.c.expires_at,
                ).where(
                    and_(
                        user_credentials_table.c.analyst_id == clean_id,
                        user_credentials_table.c.profile_name == clean_prof,
                        user_credentials_table.c.service == clean_svc,
                        user_credentials_table.c.instance_id == clean_inst,
                    )
                )
            ).first()
            if existing is None:
                return

            new_username = str(existing[1] or "")
            new_secret_enc = str(existing[2] or "")
            new_input_at = float(existing[3] or 0.0)
            new_expires = existing[4]

            if clean_field == "username":
                if new_username:
                    changed = True
                new_username = ""
            elif clean_field == "expires_at":
                if new_expires is not None:
                    changed = True
                new_expires = None
            else:
                if new_secret_enc:
                    if dek is None:
                        raise ValueError("User session must be unlocked to update encrypted secrets.")
                    merged = self._decrypt_user_secret(
                        new_secret_enc,
                        dek,
                        analyst_id=clean_id,
                        profile_name=clean_prof,
                        service=clean_svc,
                        instance_id=clean_inst,
                    )
                    if clean_field in merged:
                        merged.pop(clean_field, None)
                        changed = True
                    if merged:
                        new_secret_enc = self._encrypt_user_secret(
                            merged,
                            dek,
                            analyst_id=clean_id,
                            profile_name=clean_prof,
                            service=clean_svc,
                            instance_id=clean_inst,
                        )
                    else:
                        new_secret_enc = ""
                        if not new_username:
                            new_input_at = 0.0

            if not new_username and not new_secret_enc and new_expires is None:
                sess.execute(
                    delete(user_credentials_table).where(user_credentials_table.c.id == existing[0])
                )
                changed = True
            elif changed:
                sess.execute(
                    update(user_credentials_table)
                    .where(user_credentials_table.c.id == existing[0])
                    .values(
                        username=new_username,
                        secret_enc=new_secret_enc,
                        input_at=new_input_at,
                        expires_at=new_expires,
                        updated_at=now,
                    )
                )

        self._run_write_tx(_tx)
        return changed

    def delete_user_credential(
        self,
        analyst_id: str,
        *,
        profile_name: str | None = None,
        service: str,
        instance_id: str = "primary",
    ) -> bool:
        """Delete a personal credential entry for ``analyst_id`` and ``profile_name``."""
        self._ensure_ready()
        clean_id = normalize_analyst_id(analyst_id)
        clean_prof = str(profile_name or self.config.profile_name or "default").strip() or "default"
        clean_svc = str(service or "").strip().lower()
        clean_inst = str(instance_id or "").strip() or "primary"
        deleted = False

        def _tx(sess: Session) -> None:
            nonlocal deleted
            res = cast(
                CursorResult[Any],
                sess.execute(
                    delete(user_credentials_table).where(
                        and_(
                            user_credentials_table.c.analyst_id == clean_id,
                            user_credentials_table.c.profile_name == clean_prof,
                            user_credentials_table.c.service == clean_svc,
                            user_credentials_table.c.instance_id == clean_inst,
                        )
                    )
                ),
            )
            deleted = bool(res.rowcount)

        self._run_write_tx(_tx)
        return deleted

    def get_user_credentials(
        self,
        analyst_id: str,
        *,
        profile_name: str | None = None,
        dek: bytes | None = None,
    ) -> list[dict[str, Any]]:
        """List personal credentials for ``analyst_id`` and ``profile_name``."""
        self._ensure_ready()
        clean_id = normalize_analyst_id(analyst_id)
        clean_prof = str(profile_name or self.config.profile_name or "default").strip() or "default"
        if not clean_id:
            return []
        with self.session() as sess:
            rows = sess.execute(
                select(
                    user_credentials_table.c.service,
                    user_credentials_table.c.instance_id,
                    user_credentials_table.c.username,
                    user_credentials_table.c.secret_enc,
                    user_credentials_table.c.input_at,
                    user_credentials_table.c.expires_at,
                    user_credentials_table.c.updated_at,
                )
                .where(
                    and_(
                        user_credentials_table.c.analyst_id == clean_id,
                        user_credentials_table.c.profile_name == clean_prof,
                    )
                )
                .order_by(user_credentials_table.c.service, user_credentials_table.c.instance_id)
            ).all()
        out: list[dict[str, Any]] = []
        for r in rows:
            enc = str(r[3] or "")
            item: dict[str, Any] = {
                "profile_name": clean_prof,
                "service": str(r[0]),
                "instance_id": str(r[1]),
                "username": str(r[2] or ""),
                "cred_configured": bool(enc),
                "api_token_configured": False,
                "sandbox_token_configured": False,
                "token_configured": False,
                "password_configured": False,
                "input_at": float(r[4] or 0.0),
                "expires_at": float(r[5]) if r[5] is not None else None,
                "updated_at": float(r[6] or 0.0),
            }
            if dek is not None and enc:
                try:
                    dec = self._decrypt_user_secret(
                        enc,
                        dek,
                        analyst_id=clean_id,
                        profile_name=clean_prof,
                        service=str(r[0]),
                        instance_id=str(r[1]),
                    )
                    item["secrets"] = dec
                    item["api_token_configured"] = bool(dec.get("api_token"))
                    item["sandbox_token_configured"] = bool(dec.get("sandbox_token"))
                    item["token_configured"] = bool(dec.get("token"))
                    item["password_configured"] = bool(dec.get("password"))
                except Exception:
                    item["secrets"] = {}
            out.append(item)
        return out

    def list_user_credential_profiles(self, analyst_id: str) -> list[dict[str, Any]]:
        """List profile names where ``analyst_id`` has stored encrypted personal credentials."""
        self._ensure_ready()
        clean_id = normalize_analyst_id(analyst_id)
        if not clean_id:
            return []
        with self.session() as sess:
            rows = sess.execute(
                select(
                    user_credentials_table.c.profile_name,
                    user_credentials_table.c.service,
                    user_credentials_table.c.instance_id,
                    user_credentials_table.c.secret_enc,
                )
                .where(user_credentials_table.c.analyst_id == clean_id)
                .order_by(user_credentials_table.c.profile_name, user_credentials_table.c.service)
            ).all()
        by_prof: dict[str, dict[str, Any]] = {}
        for r in rows:
            if not str(r[3] or "").strip():
                continue
            pname = str(r[0] or "default").strip() or "default"
            rec = by_prof.setdefault(
                pname,
                {"profile_name": pname, "count": 0, "services": []},
            )
            rec["count"] = int(rec["count"]) + 1
            svc = str(r[1] or "").strip()
            if svc and svc not in rec["services"]:
                rec["services"].append(svc)
        return list(by_prof.values())

    def list_user_credential_usernames(
        self,
        *,
        profile_name: str | None = None,
    ) -> list[dict[str, str]]:
        """List non-secret ``(analyst_id, profile_name, service, instance_id, username)`` rows."""
        self._ensure_ready()
        clean_prof = str(profile_name or "").strip()
        stmt = select(
            user_credentials_table.c.analyst_id,
            user_credentials_table.c.profile_name,
            user_credentials_table.c.service,
            user_credentials_table.c.instance_id,
            user_credentials_table.c.username,
        )
        if clean_prof:
            stmt = stmt.where(user_credentials_table.c.profile_name == clean_prof)
        with self.session() as sess:
            rows = sess.execute(stmt).all()
        out: list[dict[str, str]] = []
        for r in rows:
            uname = str(r[4] or "").strip()
            if not uname or uname.lower() in {"__token__", "token"}:
                continue
            out.append(
                {
                    "analyst_id": str(r[0] or "").strip(),
                    "profile_name": str(r[1] or "default").strip() or "default",
                    "service": str(r[2] or "").strip(),
                    "instance_id": str(r[3] or "primary").strip() or "primary",
                    "username": uname,
                }
            )
        return out

    _FORBIDDEN_DB_CONTROLLED_KEYS: frozenset[str] = frozenset(
        {
            "db_password",
            "db_dsn",
            "vault_secret_map",
            "secret_store_password",
            "secret_store_token",
        }
    )

    def get_admin_controlled_settings(
        self,
        *,
        profile_name: str | None = None,
        include_secrets: bool = False,
    ) -> list[dict[str, Any]]:
        """Return Admin-controlled settings pushed to the DB, masking sensitive values by default."""
        self._ensure_ready()
        prof = (profile_name or self._config.profile_name).strip() or "default"
        with self.session() as sess:
            rows = sess.execute(
                select(
                    admin_controlled_settings_table.c.setting_key,
                    admin_controlled_settings_table.c.category,
                    admin_controlled_settings_table.c.value_text,
                    admin_controlled_settings_table.c.is_sensitive,
                    admin_controlled_settings_table.c.locked_for_analysts,
                    admin_controlled_settings_table.c.updated_by,
                    admin_controlled_settings_table.c.updated_at,
                )
                .where(admin_controlled_settings_table.c.profile_name == prof)
                .order_by(
                    admin_controlled_settings_table.c.category,
                    admin_controlled_settings_table.c.setting_key,
                )
            ).all()
        out: list[dict[str, Any]] = []
        for row in rows:
            key = str(row[0] or "")
            cat = str(row[1] or "ai_control")
            raw_val = str(row[2] or "")
            is_sens = bool(row[3])
            locked = bool(row[4])
            configured = bool(raw_val.strip())
            display_val = "********" if (is_sens and configured and not include_secrets) else raw_val
            item: dict[str, Any] = {
                "key": key,
                "category": cat,
                "value_display": display_val,
                "is_sensitive": is_sens,
                "locked_for_analysts": locked,
                "configured": configured,
                "updated_by": str(row[5] or ""),
                "updated_at": float(row[6] or 0.0),
            }
            if include_secrets:
                item["value"] = raw_val
            out.append(item)
        return out

    def get_admin_controlled_setting_map(
        self,
        *,
        profile_name: str | None = None,
    ) -> dict[str, str]:
        """Return raw key -> value mapping for runtime hydration from DB."""
        self._ensure_ready()
        prof = (profile_name or self._config.profile_name).strip() or "default"
        with self.session() as sess:
            rows = sess.execute(
                select(
                    admin_controlled_settings_table.c.setting_key,
                    admin_controlled_settings_table.c.value_text,
                ).where(admin_controlled_settings_table.c.profile_name == prof)
            ).all()
        return {str(r[0]): str(r[1] or "") for r in rows if r[0]}

    def push_admin_controlled_settings(
        self,
        items: Mapping[str, Any],
        *,
        profile_name: str | None = None,
        updated_by: str = "",
        category: str = "ai_control",
        locked_for_analysts: bool = True,
        sensitive_keys: Collection[str] = (),
    ) -> list[dict[str, Any]]:
        """Push controlled settings (e.g. AI control) to the DB source of record."""
        self._ensure_ready()
        prof = (profile_name or self._config.profile_name).strip() or "default"
        actor = str(updated_by or "").strip()[:128]
        cat = str(category or "ai_control").strip()[:64] or "ai_control"
        sens_set = {str(k).strip() for k in sensitive_keys if str(k).strip()}
        now = time.time()

        cleaned: list[tuple[str, str, str, bool, bool]] = []
        for raw_key, raw_entry in items.items():
            key = str(raw_key or "").strip()
            if not key:
                continue
            if key in self._FORBIDDEN_DB_CONTROLLED_KEYS:
                raise ValueError(
                    f"Setting {key!r} is forbidden in the database controlled store."
                )
            item_cat = cat
            item_locked = bool(locked_for_analysts)
            item_sens = key in sens_set or any(
                tok in key.lower() for tok in ("secret", "token", "password", "passphrase", "api_key")
            )
            if isinstance(raw_entry, Mapping):
                val_str = "" if raw_entry.get("value") is None else str(raw_entry.get("value"))
                if raw_entry.get("category"):
                    item_cat = str(raw_entry["category"]).strip()[:64] or cat
                if "locked_for_analysts" in raw_entry:
                    item_locked = bool(raw_entry["locked_for_analysts"])
                if "is_sensitive" in raw_entry:
                    item_sens = bool(raw_entry["is_sensitive"]) or item_sens
            else:
                val_str = "" if raw_entry is None else str(raw_entry)
            cleaned.append((key, item_cat, val_str, item_sens, item_locked))

        if not cleaned:
            return self.get_admin_controlled_settings(profile_name=prof, include_secrets=False)

        def _tx(sess: Session) -> None:
            dedup_map = {
                key: {
                    "profile_name": prof,
                    "setting_key": key,
                    "category": item_cat,
                    "value_text": val_str,
                    "is_sensitive": item_sens,
                    "locked_for_analysts": item_locked,
                    "updated_by": actor,
                    "updated_at": now,
                }
                for key, item_cat, val_str, item_sens, item_locked in cleaned
            }
            payloads = list(dedup_map.values())
            ins_factory = _dialect_insert(self._dialect, admin_controlled_settings_table)
            if ins_factory is not None:
                chunk_sz = _upsert_chunk_size(8)
                for start in range(0, len(payloads), chunk_sz):
                    chunk = payloads[start : start + chunk_sz]
                    stmt = ins_factory.values(chunk)
                    sess.execute(
                        stmt.on_conflict_do_update(
                            index_elements=["profile_name", "setting_key"],
                            set_={
                                "category": stmt.excluded.category,
                                "value_text": stmt.excluded.value_text,
                                "is_sensitive": stmt.excluded.is_sensitive,
                                "locked_for_analysts": stmt.excluded.locked_for_analysts,
                                "updated_by": stmt.excluded.updated_by,
                                "updated_at": stmt.excluded.updated_at,
                            },
                        )
                    )
                return

            for vals in payloads:
                existing = sess.execute(
                    select(admin_controlled_settings_table.c.id).where(
                        and_(
                            admin_controlled_settings_table.c.profile_name == prof,
                            admin_controlled_settings_table.c.setting_key == vals["setting_key"],
                        )
                    )
                ).first()
                if existing is None:
                    sess.execute(insert(admin_controlled_settings_table).values(**vals))
                else:
                    sess.execute(
                        update(admin_controlled_settings_table)
                        .where(admin_controlled_settings_table.c.id == existing[0])
                        .values(
                            category=vals["category"],
                            value_text=vals["value_text"],
                            is_sensitive=vals["is_sensitive"],
                            locked_for_analysts=vals["locked_for_analysts"],
                            updated_by=actor,
                            updated_at=now,
                        )
                    )

        self._run_write_tx(_tx)
        return self.get_admin_controlled_settings(profile_name=prof, include_secrets=False)

    def delete_admin_controlled_setting(
        self,
        setting_key: str,
        *,
        profile_name: str | None = None,
    ) -> bool:
        """Delete an Admin-controlled setting override from the DB."""
        self._ensure_ready()
        prof = (profile_name or self._config.profile_name).strip() or "default"
        key = str(setting_key or "").strip()
        if not key:
            return False
        deleted = False

        def _tx(sess: Session) -> None:
            nonlocal deleted
            res = cast(
                CursorResult[Any],
                sess.execute(
                    delete(admin_controlled_settings_table).where(
                        and_(
                            admin_controlled_settings_table.c.profile_name == prof,
                            admin_controlled_settings_table.c.setting_key == key,
                        )
                    )
                ),
            )
            deleted = bool(res.rowcount)

        self._run_write_tx(_tx)
        return deleted

