"""Shared pytest isolation fixtures for unit, CLI, and Web UI tests."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest

import soclens.core_config.crypto as _settings_crypto
import soclens.core_config.settings as _settings
from soclens.platform.timezone import reset_active_timezone as _reset_active_timezone


@pytest.fixture(autouse=True)
def _isolate_user_settings(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> Iterator[None]:
    """Ensure tests never read or write a user's real settings file or OS keychain."""
    isolated_path = tmp_path / "soclens_cfg" / "settings.json"
    isolated_keyfile = tmp_path / "soclens_cfg" / ".test_settings.key"
    monkeypatch.setattr(_settings, "_DEFAULT_SETTINGS_PATH_OVERRIDE", isolated_path)
    monkeypatch.setattr(_settings_crypto, "_DEFAULT_KEYFILE_PATH_OVERRIDE", isolated_keyfile)
    monkeypatch.setenv("SOCLENS_SETTINGS_FILE", str(isolated_path))
    monkeypatch.setenv("SOCLENS_SETTINGS_KEY_FILE", str(isolated_keyfile))
    monkeypatch.setenv("SOCLENS_SETTINGS_KEYSTORE", _settings_crypto.KEY_PROTECTION_LOCAL_KEYFILE)
    monkeypatch.delenv("SOCLENS_SETTINGS_PASSPHRASE", raising=False)
    monkeypatch.delenv("SOCLENS_SETTINGS_PASSPHRASE_FILE", raising=False)
    monkeypatch.delenv("SOCLENS_SETTINGS_ENCRYPTION_MODE", raising=False)
    # Keep legacy RF-only unit/E2E tests deterministic and offline by default;
    # OSINT tests explicitly enable SOCLENS_OSINT_ENABLED or pass an OSINTClient.
    monkeypatch.setenv("SOCLENS_OSINT_ENABLED", "false")
    _reset_active_timezone()
    _settings.clear_session_overrides()
    _settings_crypto.clear_unlocked_keys(mark_locked=False)
    _settings.invalidate_settings_cache()
    try:
        yield
    finally:
        _reset_active_timezone()
        _settings.clear_session_overrides()
        _settings_crypto.clear_unlocked_keys(mark_locked=False)
        _settings.invalidate_settings_cache()
