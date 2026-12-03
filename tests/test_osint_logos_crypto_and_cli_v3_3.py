"""Tests for Slice E: offline PSL/IOC utils, Pillow/lxml logos, pickle-free cache, Argon2id/keyring, and Rich/structlog."""

from __future__ import annotations

import io
import json
import pickle
import sqlite3
from pathlib import Path

import pytest
from PIL import Image

from soclens.cli_commands.console import is_rich_tty, render_kv_panel, render_table
from soclens.cli_commands.parser import build_parser
from soclens.connectors.osint.catalog_helpers import extract_registrable_domain
from soclens.core_config.crypto import (
    KEY_PROTECTION_ARGON2ID_PASSPHRASE,
    KEY_PROTECTION_SCRYPT_PASSPHRASE,
    decrypt_settings_envelope,
    encrypt_settings_payload,
)
from soclens.events.ocsf import runtime_log_to_ocsf
from soclens.logos.hashing import (
    compute_perceptual_hashes,
    hamming_distance_hex,
    load_ignored_hashes,
    match_ignored_hash,
)
from soclens.logos.image_validator import parse_image_info
from soclens.platform.ioc_utils import defang_ioc, fang_ioc, normalize_ioc_input
from soclens.platform.logging_bridge import (
    AppLogStore,
    LogEntry,
    bind_log_context,
    clear_log_context,
    get_bound_log_context,
)
from soclens.platform.perf import TTLDiskCache
from soclens.storage_repos import DatabaseConfig, StorageManager


def test_offline_psl_and_ioc_fanger() -> None:
    # ICANN multi-part TLDs & private cloud suffixes resolved offline
    assert extract_registrable_domain("login.example.gov.uk") == "example.gov.uk"
    assert extract_registrable_domain("mail.example.co.jp") == "example.co.jp"
    assert extract_registrable_domain("sub.example.com") == "example.com"

    from soclens.platform.ioc_utils import extract_registrable_domain as psl_extract

    assert psl_extract("d111111abcdef8.cloudfront.net", include_private=True) == "d111111abcdef8.cloudfront.net"
    assert psl_extract("my-site.github.io", include_private=True) == "my-site.github.io"
    assert psl_extract("portal.azurewebsites.net", include_private=True) == "portal.azurewebsites.net"

    assert fang_ioc("hxxps://evil[.]example[.]com/path") == "https://evil.example.com/path"
    assert fang_ioc("198[.]51[.]100[.]42") == "198.51.100.42"
    assert normalize_ioc_input("  hxxp://198[.]51[.]100[.]9/a  ") == "http://198.51.100.9/a"
    defanged = defang_ioc("https://evil.example.com")
    assert "hxxps" in defanged or "[.]" in defanged


def test_pillow_image_validation_perceptual_hashing_and_hardened_lxml_svg() -> None:
    # 1. Valid PNG image via Pillow
    buf = io.BytesIO()
    img = Image.new("RGBA", (64, 32), (20, 90, 200, 255))
    for x in range(32):
        img.putpixel((x, x % 32), (255, 255, 255, 255))
    img.save(buf, format="PNG")
    png_bytes = buf.getvalue()

    info = parse_image_info(png_bytes)
    assert info is not None
    assert info.format == "PNG"
    assert (info.width, info.height) == (64, 32)

    # 2. Perceptual dhash / ahash catches resized variant within Hamming distance <= 4
    phashes = compute_perceptual_hashes(png_bytes)
    assert len(phashes["dhash"]) == 16
    assert len(phashes["ahash"]) == 16

    buf_resized = io.BytesIO()
    img.resize((48, 24), Image.Resampling.BILINEAR).save(buf_resized, format="PNG")
    phashes_resized = compute_perceptual_hashes(buf_resized.getvalue())
    assert hamming_distance_hex(phashes["dhash"], phashes_resized["dhash"]) <= 4

    ignored = load_ignored_hashes(extra_hashes=[f"dhash:{phashes['dhash']}"])
    matched, reason = match_ignored_hash(phashes_resized, ignored, max_hamming_distance=4)
    assert matched == f"dhash:{phashes['dhash']}"
    assert reason is not None

    # 3. Hardened lxml rejects XXE / ENTITY SVG payloads
    xxe_svg = b"""<?xml version="1.0"?>
    <!DOCTYPE svg [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
    <svg xmlns="http://www.w3.org/2000/svg" width="100" height="40"><rect width="10" height="10"/><text>&xxe;</text></svg>"""
    assert parse_image_info(xxe_svg) is None

    clean_svg = b'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 120 40"><path d="M0 0 L10 10"/></svg>'
    svg_info = parse_image_info(clean_svg)
    assert svg_info is not None
    assert svg_info.format == "SVG"
    assert (svg_info.width, svg_info.height) == (120, 40)


def test_ttl_disk_cache_is_pickle_free(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cache_dir = tmp_path / "disk_cache"
    cache = TTLDiskCache(cache_dir)
    try:
        # Poison pickle.loads so any pickle deserialization fails loudly
        def _forbid_pickle(*_a: object, **_kw: object) -> object:
            raise AssertionError("pickle.loads must NEVER be called by TTLDiskCache")

        monkeypatch.setattr(pickle, "loads", _forbid_pickle)
        cache.set("k1", {"items": [1, 2, 3], "nested": {"ok": True}}, ttl_seconds=60.0)
        assert cache.get("k1") == {"items": [1, 2, 3], "nested": {"ok": True}}
        cache.set("k2", "plain-string", ttl_seconds=60.0)
        assert cache.get("k2") == "plain-string"

        # Inject a MODE_PICKLE row directly into diskcache SQLite DB and verify safe rejection
        db_file = cache_dir / "cache.db"
        assert db_file.is_file()
        conn = sqlite3.connect(db_file)
        try:
            conn.execute(
                "INSERT OR REPLACE INTO Cache (key, raw, store_time, expire_time, access_time, access_count, tag, size, mode, filename, value) "
                "VALUES ('poison', 1, 0, NULL, 0, 0, NULL, 10, 4, NULL, ?)",
                (b"cos\nsystem\n(S'echo pwned'\ntR.",),
            )
            conn.commit()
        finally:
            conn.close()

        assert cache.get("poison", default="SAFE_MISS") == "SAFE_MISS"
    finally:
        cache.close()


def test_argon2id_envelope_and_users_auth_auto_rehash(tmp_path: Path) -> None:
    # 1. Settings envelope defaults to Argon2id
    env = encrypt_settings_payload(
        {"rf_api_token": "tok-123"},
        settings_path=tmp_path / "settings.json",
        mode="passphrase",
        passphrase="very-strong-passphrase",
    )
    assert env["key_protection"]["type"] == KEY_PROTECTION_ARGON2ID_PASSPHRASE
    assert env["key_protection"]["kdf"] == "argon2id"
    dec = decrypt_settings_envelope(
        env,
        settings_path=tmp_path / "settings.json",
        passphrase="very-strong-passphrase",
    )
    assert dec["rf_api_token"] == "tok-123"
    assert KEY_PROTECTION_SCRYPT_PASSPHRASE != KEY_PROTECTION_ARGON2ID_PASSPHRASE

    # 2. StorageManager Admin + User auth defaults to Argon2id & auto-rehashes legacy Scrypt on login
    stor = StorageManager(DatabaseConfig(sqlite_path=tmp_path / "auth.db"))
    try:
        stor.ensure_schema()
        admin_pw = "Admin-Super-Secret-Pass-2026!"
        stor.set_admin_password(admin_pw, updated_by="test")
        assert stor.verify_admin_password(admin_pw) is True

        # Downgrade stored admin hash to legacy scrypt$ and verify auto-rehash to $argon2id$
        legacy_admin_hash = stor._hash_admin_password.__func__ if False else None  # type: ignore[attr-defined]
        del legacy_admin_hash
        import base64
        import hashlib
        import os

        salt = os.urandom(16)
        dig = hashlib.scrypt(admin_pw.encode("utf-8"), salt=salt, n=4096, r=8, p=1, dklen=32)
        scrypt_hash = f"scrypt$4096$8$1${base64.b64encode(salt).decode()}${base64.b64encode(dig).decode()}"
        from sqlalchemy import select, update

        from soclens.storage_repos.tables import admin_auth_table, user_profiles_table

        stor._run_write_tx(
            lambda s: s.execute(
                update(admin_auth_table)
                .where(admin_auth_table.c.scope == "global")
                .values(password_hash=scrypt_hash)
            )
        )
        assert stor.verify_admin_password(admin_pw) is True
        with stor.session() as sess:
            upgraded_hash = sess.execute(
                select(admin_auth_table.c.password_hash).where(admin_auth_table.c.scope == "global")
            ).scalar_one()
        assert str(upgraded_hash).startswith("$argon2id$")

        # User profile creation uses argon2id_hkdf$ and preserves DEK across legacy scrypt_hkdf$ auto-rehash
        user_pw = "Analyst-Strong-Pass-2026!"
        created_prof, _created_dek = stor.create_or_update_user_profile("alice", password=user_pw)
        assert created_prof["analyst_id"] == "alice"
        with stor.session() as sess:
            row = sess.execute(
                select(user_profiles_table.c.password_hash).where(user_profiles_table.c.analyst_id == "alice")
            ).first()
        assert row is not None and str(row[0]).startswith("argon2id_hkdf512$")

        # Simulate legacy scrypt_hkdf$ user row with wrapped DEK and verify login upgrades to argon2id_hkdf$ + preserves DEK
        v1_salt = os.urandom(16)
        ver, old_kek = stor._derive_user_auth_and_kek_v2(user_pw, v1_salt, n_val=4096, r_val=8, p_val=1)
        old_hash = (
            f"scrypt_hkdf$4096$8$1${base64.b64encode(v1_salt).decode()}${base64.b64encode(ver).decode()}"
        )
        orig_dek = os.urandom(32)
        orig_wrapped = stor._wrap_user_dek(orig_dek, old_kek, analyst_id="alice")
        stor._run_write_tx(
            lambda s: s.execute(
                update(user_profiles_table)
                .where(user_profiles_table.c.analyst_id == "alice")
                .values(password_hash=old_hash, wrapped_dek=orig_wrapped)
            )
        )
        unlocked_prof, unlocked_dek = stor.verify_and_unlock_user("alice", password=user_pw)
        assert unlocked_prof["analyst_id"] == "alice"
        assert unlocked_dek == orig_dek
        with stor.session() as sess:
            row_after = sess.execute(
                select(user_profiles_table.c.password_hash).where(user_profiles_table.c.analyst_id == "alice")
            ).first()
        assert row_after is not None and str(row_after[0]).startswith("argon2id_hkdf512$")

        # v2 user vault uses AES-256-GCM-SIV with context-bound AAD rejecting cross-row swaps
        enc_v2 = stor._encrypt_user_secret(
            {"api_token": "tok-splunk-prod"},
            unlocked_dek,
            analyst_id="alice",
            profile_name="default",
            service="splunk",
            instance_id="primary",
        )
        assert enc_v2.startswith("v2:")
        dec_ok = stor._decrypt_user_secret(
            enc_v2,
            unlocked_dek,
            analyst_id="alice",
            profile_name="default",
            service="splunk",
            instance_id="primary",
        )
        assert dec_ok == {"api_token": "tok-splunk-prod"}

        from cryptography.exceptions import InvalidTag

        with pytest.raises(InvalidTag):
            stor._decrypt_user_secret(
                enc_v2,
                unlocked_dek,
                analyst_id="alice",
                profile_name="default",
                service="sentinelone",
                instance_id="primary",
            )
    finally:
        stor.dispose()


def test_rich_cli_tty_gating_and_structlog_ocsf_contextvars(capsys: pytest.CaptureFixture[str]) -> None:
    parser = build_parser()
    assert parser.formatter_class.__name__ == "RichHelpFormatter"

    assert is_rich_tty(use_json=True) is False
    render_kv_panel("Status", [("Dialect", "sqlite")], use_json=False)
    render_table("Migrations", ["Rev", "Status"], [("0004", "head")], use_json=False)
    out = capsys.readouterr().out
    assert "Dialect: sqlite" in out
    assert "0004" in out

    clear_log_context()
    try:
        bind_log_context(
            request_id="req-42",
            analyst_id="alice",
            run_id="run-99",
            connector="splunk",
            event_key="ev-7",
            api_token="secret-token-should-redact",
        )
        ctx = get_bound_log_context()
        assert ctx["request_id"] == "req-42"
        assert "secret-token-should-redact" not in json.dumps(ctx)

        store = AppLogStore()
        entry = store.append(
            LogEntry(
                timestamp="12:00:00",
                level="INFO",
                source="splunk",
                logger_name="soclens.connectors.splunk",
                message="Search completed",
            )
        )
        assert entry.context.get("request_id") == "req-42"
        ocsf_ev = runtime_log_to_ocsf(entry, idx=0)
        assert ocsf_ev["unmapped"]["context"]["request_id"] == "req-42"
        assert ocsf_ev["unmapped"]["context"]["connector"] == "splunk"
    finally:
        clear_log_context()
