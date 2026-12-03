"""Settings, PAM Secret Stores, Database, and Mock API CLI command handlers."""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys
from pathlib import Path
from typing import Any

from soclens.cli_commands.common import (
    _emit_json,
    _stdin_is_tty,
    is_auto_approved,
)
from soclens.cli_commands.llm_splunk import (
    _print_cli_table,
)
from soclens.core_config.config import (
    ConfigurationError,
    SecretStoreConfig,
    get_secret_store_config,
    get_workspace_dir,
)
from soclens.core_config.crypto import get_env_passphrase
from soclens.core_config.settings import (
    DB_SECRET_MANAGED_SETTING_KEYS,
    ENCRYPTION_MODE_OS_KEYSTORE,
    ENCRYPTION_MODE_PASSPHRASE,
    MIN_PASSPHRASE_LENGTH,
    SECRET_MANAGED_SETTING_KEYS,
    SETTING_CATEGORIES,
    SETTING_SPECS,
    SETTING_SPECS_BY_KEY,
    SettingsLockedError,
    clear_profile_settings,
    clear_session_overrides,
    collect_env_importable_settings,
    delete_profile,
    describe_all_settings,
    encrypt_settings_store,
    format_setting_display,
    get_active_profile_name,
    get_env_override_for_setting,
    get_saved_setting,
    get_session_override,
    get_settings_storage_info,
    inspect_settings_encryption,
    is_settings_locked,
    list_profiles,
    lock_settings,
    parse_vault_ref_map,
    redact_display_value,
    resolve_setting_key,
    rotate_settings_key,
    save_profile_settings,
    serialize_vault_secret_map,
    set_active_profile,
    set_session_overrides,
    unlock_settings,
    validate_profile_name,
    validate_settings_values,
)
from soclens.secret_stores import (
    SecretStoreError,
    parse_secret_ref,
)

logger = logging.getLogger("soclens.cli")

def _cli_mod() -> Any:
    import soclens.cli as _c

    return _c

def _read_cli_passphrase(
    prompt: str,
    *,
    env_var: str | None = None,
    allow_default_env: bool = True,
    confirm: bool = False,
) -> str:
    """Resolve a master passphrase securely via env var or interactive TTY ``getpass``."""
    if env_var:
        val = os.environ.get(env_var)
        if not val:
            raise ValueError(f"Environment variable '{env_var}' is unset or empty.")
        return val

    if allow_default_env:
        env_val = get_env_passphrase()
        if env_val:
            return env_val

    if not _stdin_is_tty():
        raise SettingsLockedError(
            "Master passphrase is required in non-interactive mode. "
            "Set SOCLENS_SETTINGS_PASSPHRASE (or SOCLENS_SETTINGS_PASSPHRASE_FILE) or pass --passphrase-env."
        )

    entered = _cli_mod().getpass.getpass(prompt, stream=sys.stderr)
    if not entered:
        raise ValueError("Master passphrase cannot be empty.")
    if confirm:
        if len(entered) < MIN_PASSPHRASE_LENGTH:
            raise ValueError(
                f"Master passphrase must be at least {MIN_PASSPHRASE_LENGTH} characters long."
            )
        again = _cli_mod().getpass.getpass("Confirm master passphrase: ", stream=sys.stderr)
        if entered != again:
            raise ValueError("Passphrases do not match.")
    return entered


def _ensure_cli_settings_unlocked(args: argparse.Namespace) -> None:
    """Unlock passphrase-protected settings via env var or interactive TTY prompt when needed."""
    cmd = getattr(args, "command", None)
    if cmd == "bundle":
        return
    if cmd == "settings":
        subcmd = getattr(args, "settings_command", None)
        if subcmd in (None, "path", "lock", "encrypt", "unlock", "rekey"):
            return

    if not is_settings_locked():
        return

    try:
        unlock_settings()
        return
    except SettingsLockedError:
        pass

    if _stdin_is_tty():
        pw = _read_cli_passphrase("Enter SOCLens settings master passphrase: ", allow_default_env=False)
        unlock_settings(passphrase=pw)
        return

    if cmd in ("settings", "secrets"):
        raise SettingsLockedError(
            "Settings file is encrypted with a master passphrase and is locked. "
            "Set SOCLENS_SETTINGS_PASSPHRASE (or SOCLENS_SETTINGS_PASSPHRASE_FILE) or run interactively."
        )


def _handle_settings(
    args: argparse.Namespace,
    *,
    global_dry_run: bool,
    use_json: bool,
) -> int:
    subcmd = getattr(args, "settings_command", None)
    if not subcmd:
        msg = (
            "Usage: soclens settings "
            "{path,show,set,unset,import-env,profiles,use,delete-profile,reset,encrypt,unlock,lock,rekey}"
        )
        if use_json:
            print(json.dumps({"error": msg}, indent=2), file=sys.stderr)
        else:
            print(msg, file=sys.stderr)
        return 1

    is_dry = bool(global_dry_run or getattr(args, "dry_run", False))

    if subcmd == "path":
        info = get_settings_storage_info()
        if use_json:
            _emit_json(info)
        else:
            print(f"Settings File : {info['path']}")
            print(f"Exists        : {'Yes' if info['exists'] else 'No'}")
            print(f"Permissions   : {info['permissions']}")
            print(f"Encryption    : {info.get('encryption_summary') or 'Unknown'}")
            print(f"Active Profile: {info['active_profile']} ({info['profile_count']} total)")
            if info.get("load_error"):
                print(f"Load Warning  : {info['load_error']}")
        return 0

    if subcmd == "show":
        target_profile = getattr(args, "profile", None)
        if target_profile is not None:
            target_profile = validate_profile_name(target_profile)
        else:
            target_profile = get_active_profile_name()
        reveal = bool(getattr(args, "reveal", False))
        items = describe_all_settings(reveal=reveal, profile=target_profile)
        storage = get_settings_storage_info()
        if use_json:
            _emit_json({"storage": storage, "profile": target_profile, "settings": items})
        else:
            print(f"Active Profile: {target_profile} | File: {storage['path']}")
            print("-" * 108)
            print(f"{'Key':<32} | {'Value':<32} | {'Source':<22} | {'Env Alias'}")
            print("-" * 108)
            for item in items:
                val_disp = item["value"] or "<unset>"
                env_disp = ", ".join(item["env_vars"])
                print(
                    f"{item['key']:<32} | {val_disp[:32]:<32} | "
                    f"{item['source'][:22]:<22} | {env_disp}"
                )
        return 0

    if subcmd == "set":
        canon = resolve_setting_key(args.key)
        if canon is None:
            raise ValueError(
                f"Unknown setting key: {args.key!r}. Run 'soclens settings show' to list valid keys."
            )
        target_profile = getattr(args, "profile", None)
        if target_profile is not None:
            target_profile = validate_profile_name(target_profile)
        else:
            target_profile = get_active_profile_name()

        errors = validate_settings_values({canon: args.value})
        if errors:
            raise ValueError(errors[0][1])

        spec = SETTING_SPECS_BY_KEY[canon]
        masked_preview = format_setting_display(canon, args.value, reveal=False)
        if is_dry:
            payload = {
                "dry_run": True,
                "action": "set",
                "key": canon,
                "profile": target_profile,
                "value": masked_preview,
            }
            if use_json:
                _emit_json(payload)
            else:
                print(
                    f"[DRY-RUN] Would save '{canon}' in profile '{target_profile}' "
                    f"(value={masked_preview})."
                )
            return 0

        path = save_profile_settings({canon: args.value}, profile=target_profile)
        is_secret_setting = True if spec.secret else False
        result_payload = {
            "saved": True,
            "key": canon,
            "profile": target_profile,
            "value": masked_preview,
            "path": str(path),
            "secret": is_secret_setting,
        }
        if use_json:
            _emit_json(result_payload)
        else:
            if spec.secret:
                print(
                    f"[+] Saved secret '{canon}' ({masked_preview}) to profile '{target_profile}' "
                    f"at {path}."
                )
            else:
                print(
                    f"[+] Saved '{canon}' = {masked_preview!r} to profile '{target_profile}' "
                    f"at {path}."
                )
        return 0

    if subcmd == "unset":
        canon = resolve_setting_key(args.key)
        if canon is None:
            raise ValueError(
                f"Unknown setting key: {args.key!r}. Run 'soclens settings show' to list valid keys."
            )
        target_profile = getattr(args, "profile", None)
        if target_profile is not None:
            target_profile = validate_profile_name(target_profile)
        else:
            target_profile = get_active_profile_name()

        if is_dry:
            payload = {
                "dry_run": True,
                "action": "unset",
                "key": canon,
                "profile": target_profile,
            }
            if use_json:
                _emit_json(payload)
            else:
                print(f"[DRY-RUN] Would remove '{canon}' from profile '{target_profile}'.")
            return 0

        path = save_profile_settings({canon: None}, profile=target_profile)
        if use_json:
            _emit_json({"unset": True, "key": canon, "profile": target_profile, "path": str(path)})
        else:
            print(f"[+] Removed '{canon}' from profile '{target_profile}' ({path}).")
        return 0

    if subcmd == "import-env":
        target_profile = getattr(args, "profile", None)
        if target_profile is not None:
            target_profile = validate_profile_name(target_profile)
        else:
            target_profile = get_active_profile_name()
        imported = collect_env_importable_settings()
        if not imported:
            if use_json:
                _emit_json({"imported": [], "count": 0, "profile": target_profile})
            else:
                print("[*] No recognized environment variables are currently set.")
            return 0
        errors = validate_settings_values(imported)
        if errors:
            raise ValueError(errors[0][1])

        imported_keys = sorted(imported.keys())
        if is_dry:
            if use_json:
                _emit_json(
                    {
                        "dry_run": True,
                        "action": "import-env",
                        "profile": target_profile,
                        "keys": imported_keys,
                        "count": len(imported_keys),
                    }
                )
            else:
                print(
                    f"[DRY-RUN] Would import {len(imported_keys)} setting(s) into profile "
                    f"'{target_profile}': {', '.join(imported_keys)}"
                )
            return 0

        path = save_profile_settings(imported, profile=target_profile)
        if use_json:
            _emit_json(
                {
                    "imported": imported_keys,
                    "count": len(imported_keys),
                    "profile": target_profile,
                    "path": str(path),
                }
            )
        else:
            print(
                f"[+] Imported {len(imported_keys)} setting(s) into profile '{target_profile}' "
                f"({path}): {', '.join(imported_keys)}"
            )
        return 0

    if subcmd == "profiles":
        profiles = list_profiles()
        active = get_active_profile_name()
        if use_json:
            _emit_json({"active_profile": active, "profiles": profiles})
        else:
            print("Settings Profiles:")
            for name in profiles:
                marker = "*" if name == active else " "
                print(f"  {marker} {name}")
        return 0

    if subcmd == "use":
        target_profile = validate_profile_name(args.profile)
        create = not bool(getattr(args, "no_create", False))
        if is_dry:
            if use_json:
                _emit_json({"dry_run": True, "action": "use", "profile": target_profile})
            else:
                print(f"[DRY-RUN] Would switch active profile to '{target_profile}'.")
            return 0
        try:
            path = set_active_profile(target_profile, create=create)
        except KeyError as exc:
            raise ValueError(str(exc)) from exc
        if use_json:
            _emit_json({"active_profile": target_profile, "path": str(path)})
        else:
            print(f"[+] Active profile set to '{target_profile}' ({path}).")
        return 0

    if subcmd == "delete-profile":
        target_profile = validate_profile_name(args.profile)
        if is_dry:
            if use_json:
                _emit_json({"dry_run": True, "action": "delete-profile", "profile": target_profile})
            else:
                print(f"[DRY-RUN] Would delete profile '{target_profile}'.")
            return 0
        try:
            path = delete_profile(target_profile)
        except KeyError as exc:
            raise ValueError(str(exc)) from exc
        active = get_active_profile_name()
        if use_json:
            _emit_json({"deleted": target_profile, "active_profile": active, "path": str(path)})
        else:
            print(f"[+] Deleted profile '{target_profile}' (active: '{active}').")
        return 0

    if subcmd == "reset":
        target_profile = getattr(args, "profile", None)
        if target_profile is not None:
            target_profile = validate_profile_name(target_profile)
        else:
            target_profile = get_active_profile_name()
        raw_reset_keys = list(getattr(args, "key", None) or [])
        raw_reset_cat = str(getattr(args, "category", None) or "").strip()
        scoped_keys: list[str] = []
        seen_reset: set[str] = set()
        for rk in raw_reset_keys:
            canon = resolve_setting_key(str(rk))
            if canon is None:
                raise ValueError(f"Unknown setting key: {rk!r}")
            if canon not in seen_reset:
                seen_reset.add(canon)
                scoped_keys.append(canon)
        if raw_reset_cat:
            valid_cats = {cid for cid, _clbl in SETTING_CATEGORIES}
            if raw_reset_cat not in valid_cats:
                raise ValueError(f"Unknown setting category: {raw_reset_cat!r}")
            for spec in SETTING_SPECS:
                if spec.category == raw_reset_cat and spec.key not in seen_reset:
                    seen_reset.add(spec.key)
                    scoped_keys.append(spec.key)

        is_scoped = bool(raw_reset_keys or raw_reset_cat)
        if is_dry:
            if use_json:
                payload = {
                    "dry_run": True,
                    "action": "reset",
                    "profile": target_profile,
                }
                if is_scoped:
                    payload["keys"] = scoped_keys
                    if raw_reset_cat:
                        payload["category"] = raw_reset_cat
                _emit_json(payload)
            else:
                if is_scoped:
                    print(
                        f"[DRY-RUN] Would reset {len(scoped_keys)} setting(s) in profile "
                        f"'{target_profile}': {', '.join(scoped_keys)}"
                    )
                else:
                    print(f"[DRY-RUN] Would clear all saved settings in profile '{target_profile}'.")
            return 0
        if not (bool(getattr(args, "yes", False)) or is_auto_approved()):
            scope_desc = (
                f"{len(scoped_keys)} setting(s) in profile '{target_profile}'"
                if is_scoped
                else f"saved settings in profile '{target_profile}'"
            )
            msg = (
                f"Approval required to clear {scope_desc}. "
                "Pass --yes or set SOCLENS_AUTO_APPROVE=true (or use --dry-run to preview)."
            )
            if use_json:
                print(
                    json.dumps(
                        {"error": msg, "action": "reset", "approval_required": True},
                        indent=2,
                    ),
                    file=sys.stderr,
                )
            else:
                print(f"[-] {msg}", file=sys.stderr)
            return 1
        if is_scoped:
            path = save_profile_settings({k: None for k in scoped_keys}, profile=target_profile)
            if target_profile == get_active_profile_name():
                clear_session_overrides(scoped_keys)
            if use_json:
                _emit_json(
                    {
                        "reset": True,
                        "profile": target_profile,
                        "keys": scoped_keys,
                        "category": raw_reset_cat or None,
                        "path": str(path),
                    }
                )
            else:
                print(
                    f"[+] Reset {len(scoped_keys)} setting(s) in profile '{target_profile}' "
                    f"({path}): {', '.join(scoped_keys)}"
                )
            return 0
        path = clear_profile_settings(profile=target_profile)
        if use_json:
            _emit_json({"reset": True, "profile": target_profile, "path": str(path)})
        else:
            print(f"[+] Cleared all saved settings in profile '{target_profile}' ({path}).")
        return 0

    if subcmd == "encrypt":
        raw_mode = getattr(args, "mode", None)
        if bool(getattr(args, "passphrase", False)):
            if raw_mode and raw_mode != ENCRYPTION_MODE_PASSPHRASE:
                raise ValueError("Cannot combine --passphrase with --mode os_keystore.")
            target_mode = ENCRYPTION_MODE_PASSPHRASE
        else:
            target_mode = raw_mode or ENCRYPTION_MODE_OS_KEYSTORE

        enc_before = inspect_settings_encryption()
        if is_dry:
            payload = {
                "dry_run": True,
                "action": "encrypt",
                "target_mode": target_mode,
                "current_mode": enc_before.get("encryption_mode"),
                "encrypted": bool(enc_before.get("encrypted", False)),
            }
            if use_json:
                _emit_json(payload)
            else:
                print(
                    f"[DRY-RUN] Would encrypt settings store with AES-256-GCM "
                    f"(mode={target_mode}, current={enc_before.get('encryption_mode')})."
                )
            return 0

        current_pw: str | None = None
        cur_env: str | None = getattr(args, "current_passphrase_env", None)
        if enc_before.get("locked"):
            current_pw = _read_cli_passphrase(
                "Enter current SOCLens settings master passphrase: ",
                env_var=cur_env,
                allow_default_env=True,
                confirm=False,
            )

        enc_new_pw: str | None = None
        if target_mode == ENCRYPTION_MODE_PASSPHRASE:
            pw_env = getattr(args, "passphrase_env", None)
            enc_new_pw = _read_cli_passphrase(
                "Enter new SOCLens settings master passphrase: ",
                env_var=pw_env,
                allow_default_env=not bool(enc_before.get("locked")),
                confirm=True,
            )

        info = encrypt_settings_store(
            mode=target_mode,
            passphrase=enc_new_pw,
            current_passphrase=current_pw,
        )
        if use_json:
            _emit_json({"encrypted": True, "storage": info})
        else:
            print(f"[+] Settings encrypted ({info['encryption_summary']}) at {info['path']}.")
        return 0

    if subcmd == "unlock":
        enc_before = inspect_settings_encryption()
        pw_env = getattr(args, "passphrase_env", None)
        passphrase: str | None = None
        if enc_before.get("encryption_mode") == ENCRYPTION_MODE_PASSPHRASE:
            if pw_env:
                passphrase = _read_cli_passphrase(
                    "Enter SOCLens settings master passphrase: ",
                    env_var=pw_env,
                    allow_default_env=False,
                )
            elif enc_before.get("locked"):
                passphrase = _read_cli_passphrase(
                    "Enter SOCLens settings master passphrase: ",
                    allow_default_env=True,
                )
        unlock_settings(passphrase=passphrase)
        info = get_settings_storage_info()
        if use_json:
            _emit_json({"unlocked": True, "storage": info})
        else:
            print(
                f"[+] Settings unlocked ({info['encryption_summary']}) — "
                f"active profile '{info['active_profile']}' ({info['profile_count']} profile(s))."
            )
        return 0

    if subcmd == "lock":
        locked = lock_settings()
        info = get_settings_storage_info()
        if use_json:
            _emit_json({"locked": locked, "storage": info})
        else:
            if locked:
                print(f"[+] Settings locked ({info['path']}).")
            else:
                print(
                    f"[*] Cleared in-memory settings cache. Note: '{info['path']}' uses "
                    f"{info['key_backend_label']} (auto-unlock). Run 'soclens settings encrypt --passphrase' "
                    "to require a master passphrase."
                )
        return 0

    if subcmd == "rekey":
        enc_before = inspect_settings_encryption()
        want_new_pw = bool(getattr(args, "new_passphrase", False) or getattr(args, "new_passphrase_env", None))
        rotate_kek = bool(getattr(args, "rotate_kek", False))
        if is_dry:
            payload = {
                "dry_run": True,
                "action": "rekey",
                "current_mode": enc_before.get("encryption_mode"),
                "new_passphrase": want_new_pw,
                "rotate_kek": rotate_kek,
            }
            if use_json:
                _emit_json(payload)
            else:
                print(
                    f"[DRY-RUN] Would rotate settings AES-256-GCM encryption key "
                    f"(mode={enc_before.get('encryption_mode')}, rotate_kek={rotate_kek}, "
                    f"new_passphrase={want_new_pw})."
                )
            return 0

        cur_pw: str | None = None
        if enc_before.get("encryption_mode") == ENCRYPTION_MODE_PASSPHRASE:
            pw_env = getattr(args, "passphrase_env", None)
            if enc_before.get("locked") or not want_new_pw or pw_env:
                cur_pw = _read_cli_passphrase(
                    "Enter current SOCLens settings master passphrase: ",
                    env_var=pw_env,
                    allow_default_env=True,
                )

        new_pw: str | None = None
        if want_new_pw:
            new_pw_env = getattr(args, "new_passphrase_env", None)
            new_pw = _read_cli_passphrase(
                "Enter new SOCLens settings master passphrase: ",
                env_var=new_pw_env,
                allow_default_env=False,
                confirm=True,
            )

        info = rotate_settings_key(
            passphrase=cur_pw,
            new_passphrase=new_pw,
            rotate_kek=rotate_kek,
        )
        if use_json:
            _emit_json({"rekeyed": True, "rotate_kek": rotate_kek, "storage": info})
        else:
            print(f"[+] Rotated settings encryption key ({info['encryption_summary']}) at {info['path']}.")
        return 0

    return 1


def _build_secret_store_config_from_args(args: argparse.Namespace) -> SecretStoreConfig:
    """Resolve ``SecretStoreConfig`` applying CLI provider and SSL overrides when set."""
    verify_ssl: bool | str | None = None
    if bool(getattr(args, "insecure", False)):
        verify_ssl = False
    else:
        ca_bundle = getattr(args, "ca_bundle", None)
        if isinstance(ca_bundle, str) and ca_bundle.strip():
            verify_ssl = ca_bundle.strip()
    return get_secret_store_config(
        provider=getattr(args, "provider", None),
        verify_ssl=verify_ssl,
    )


def _require_enabled_secret_store(cfg: SecretStoreConfig) -> SecretStoreConfig:
    """Ensure a secret store provider is configured before executing live vault commands."""
    if not cfg.is_enabled:
        raise ConfigurationError(
            "Secret store provider is disabled ('none'). "
            "Configure 'secret_provider' via 'soclens settings set secret_provider <provider>'."
        )
    return cfg


def _maybe_hydrate_startup_secrets(args: argparse.Namespace) -> None:
    """Gracefully hydrate mapped secrets before service commands."""
    if bool(getattr(args, "no_secret_store", False)):
        return
    try:
        cfg = get_secret_store_config()
        if not cfg.is_enabled or not cfg.secret_map:
            return
        logger.info("Hydrating mapped secrets from %s secret store...", cfg.provider)
        hydrated = _cli_mod().hydrate_secrets_from_store(overwrite_existing=False)
        logger.info(
            "Secret store startup hydration complete (%d secret(s) loaded).",
            len(hydrated),
        )
    except (SecretStoreError, ConfigurationError, OSError) as exc:
        logger.warning("Secret store startup hydration skipped: %s", exc)


def _handle_secrets(
    args: argparse.Namespace,
    *,
    global_dry_run: bool,
    use_json: bool,
) -> int:
    subcmd = getattr(args, "secrets_command", None)
    if not subcmd:
        msg = "Usage: soclens secrets {test,list,fields,map,unmap,pull}"
        if use_json:
            print(json.dumps({"error": msg}, indent=2), file=sys.stderr)
        else:
            print(msg, file=sys.stderr)
        return 1

    is_dry = bool(global_dry_run or getattr(args, "dry_run", False))

    if subcmd == "test":
        cfg = _require_enabled_secret_store(_build_secret_store_config_from_args(args))
        with _cli_mod().build_secret_store_provider(cfg) as provider:
            info = provider.test_connection()
        if use_json:
            _emit_json(info)
        else:
            print(f"[+] Secret store connection OK: provider={cfg.provider}")
        return 0

    if subcmd == "list":
        cfg = _require_enabled_secret_store(_build_secret_store_config_from_args(args))
        limit = int(args.limit)
        if limit < 1:
            raise ValueError("--limit must be at least 1.")
        with _cli_mod().build_secret_store_provider(cfg) as provider:
            entries = provider.list_secrets(query=args.search or "", limit=limit)
        serialized_entries = [
            {
                "ref": e.ref,
                "display_label": e.display_label,
                "provider": e.provider,
                "item_id": e.item_id,
                "field_key": e.field_key,
                "item_title": e.item_title,
                "path": e.path,
                "is_secret": e.is_secret,
            }
            for e in entries
        ]
        if use_json:
            _emit_json(
                {
                    "provider": cfg.provider,
                    "count": len(serialized_entries),
                    "entries": serialized_entries,
                }
            )
            return 0
        if not serialized_entries:
            print("(No secrets found)")
            return 0
        _print_cli_table(serialized_entries, ["ref", "item_title", "field_key", "path"])
        return 0

    if subcmd == "fields":
        cfg = _require_enabled_secret_store(_build_secret_store_config_from_args(args))
        reveal = bool(getattr(args, "reveal", False))
        item_id = str(args.item_id)
        with _cli_mod().build_secret_store_provider(cfg) as provider:
            entries = provider.list_secret_fields(item_id)
            revealed_map: dict[str, str] = {}
            if reveal and entries:
                revealed_map = provider.resolve_mapped_settings({e.ref: e.ref for e in entries})
        rows: list[dict[str, Any]] = []
        for entry in entries:
            if reveal:
                val_disp = revealed_map.get(entry.ref, "")
                masked = False
            else:
                val_disp = "***" if entry.is_secret else ""
                masked = True
            rows.append(
                {
                    "ref": entry.ref,
                    "field_key": entry.field_key,
                    "item_id": entry.item_id,
                    "item_title": entry.item_title,
                    "is_secret": entry.is_secret,
                    "masked": masked,
                    "value": val_disp,
                }
            )
        if use_json:
            _emit_json(
                {
                    "provider": cfg.provider,
                    "secret_id": item_id,
                    "count": len(rows),
                    "revealed": reveal,
                    "fields": rows,
                }
            )
            return 0
        if not rows:
            print("(No fields found)")
            return 0
        disp_rows = [
            {
                "field_key": r["field_key"],
                "ref": r["ref"],
                "value": r["value"] if reveal else ("[MASKED]" if r["is_secret"] else ""),
            }
            for r in rows
        ]
        _print_cli_table(disp_rows, ["field_key", "ref", "value"])
        return 0

    all_secret_managed_keys = (*SECRET_MANAGED_SETTING_KEYS, *DB_SECRET_MANAGED_SETTING_KEYS)

    if subcmd == "map":
        canon = resolve_setting_key(args.setting_key)
        if canon is None or canon not in all_secret_managed_keys:
            valid = ", ".join(all_secret_managed_keys)
            raise ValueError(
                f"Setting {args.setting_key!r} is not a secret-managed credential key. "
                f"Supported keys: {valid}."
            )
        parse_secret_ref(args.vault_ref)
        target_profile = getattr(args, "profile", None)
        if target_profile is not None:
            target_profile = validate_profile_name(target_profile)
        else:
            target_profile = get_active_profile_name()

        current_map = parse_vault_ref_map(
            get_saved_setting("vault_secret_map", profile=target_profile),
            strict=False,
        )
        cleaned_ref = args.vault_ref.strip()
        current_map[canon] = cleaned_ref
        serialized_map = serialize_vault_secret_map(current_map)
        errors = validate_settings_values({"vault_secret_map": serialized_map})
        if errors:
            raise ValueError(errors[0][1])

        if is_dry:
            payload = {
                "dry_run": True,
                "action": "map",
                "key": canon,
                "ref": cleaned_ref,
                "profile": target_profile,
                "vault_secret_map": current_map,
            }
            if use_json:
                _emit_json(payload)
            else:
                print(f"[DRY-RUN] Would map '{canon}' -> '{cleaned_ref}' in profile '{target_profile}'.")
            return 0

        path = save_profile_settings({"vault_secret_map": serialized_map}, profile=target_profile)
        if use_json:
            _emit_json(
                {
                    "mapped": True,
                    "key": canon,
                    "ref": cleaned_ref,
                    "profile": target_profile,
                    "path": str(path),
                    "vault_secret_map": current_map,
                }
            )
        else:
            print(f"[+] Mapped '{canon}' -> '{cleaned_ref}' in profile '{target_profile}' ({path}).")
        return 0

    if subcmd == "unmap":
        canon = resolve_setting_key(args.setting_key)
        if canon is None or canon not in all_secret_managed_keys:
            valid = ", ".join(all_secret_managed_keys)
            raise ValueError(
                f"Setting {args.setting_key!r} is not a secret-managed credential key. "
                f"Supported keys: {valid}."
            )
        target_profile = getattr(args, "profile", None)
        if target_profile is not None:
            target_profile = validate_profile_name(target_profile)
        else:
            target_profile = get_active_profile_name()

        current_map = parse_vault_ref_map(
            get_saved_setting("vault_secret_map", profile=target_profile),
            strict=False,
        )
        previous_ref = current_map.pop(canon, None)
        unmap_serialized = serialize_vault_secret_map(current_map)

        if is_dry:
            payload = {
                "dry_run": True,
                "action": "unmap",
                "key": canon,
                "was_mapped": previous_ref is not None,
                "previous_ref": previous_ref,
                "profile": target_profile,
                "vault_secret_map": current_map,
            }
            if use_json:
                _emit_json(payload)
            else:
                print(f"[DRY-RUN] Would unmap '{canon}' from profile '{target_profile}'.")
            return 0

        path = save_profile_settings(
            {"vault_secret_map": unmap_serialized or None},
            profile=target_profile,
        )
        if use_json:
            _emit_json(
                {
                    "unmapped": True,
                    "key": canon,
                    "was_mapped": previous_ref is not None,
                    "previous_ref": previous_ref,
                    "profile": target_profile,
                    "path": str(path),
                    "vault_secret_map": current_map,
                }
            )
        else:
            print(f"[+] Unmapped '{canon}' in profile '{target_profile}' ({path}).")
        return 0

    if subcmd == "pull":
        cfg = _require_enabled_secret_store(_build_secret_store_config_from_args(args))
        if not cfg.secret_map:
            if use_json:
                _emit_json(
                    {
                        "provider": cfg.provider,
                        "count": 0,
                        "pulled": {},
                        "persisted_to_disk": False,
                    }
                )
            else:
                print("[*] No vault_secret_map entries configured.")
            return 0

        force_flag = bool(getattr(args, "force", False))
        overwrite_flag = bool(getattr(args, "overwrite_existing", False))
        target_map: dict[str, str] = {}
        for setting_key, ref in cfg.secret_map.items():
            if setting_key not in all_secret_managed_keys:
                continue
            if not overwrite_flag and get_env_override_for_setting(setting_key) is not None:
                continue
            if not force_flag:
                has_sess, sess_val = get_session_override(setting_key)
                if has_sess and sess_val is not None:
                    continue
            target_map[setting_key] = ref

        if is_dry:
            dry_keys = sorted(target_map.keys())
            if use_json:
                _emit_json(
                    {
                        "dry_run": True,
                        "action": "pull",
                        "provider": cfg.provider,
                        "count": len(dry_keys),
                        "keys": dry_keys,
                        "mappings": {k: target_map[k] for k in dry_keys},
                        "persisted_to_disk": False,
                    }
                )
            else:
                print(
                    f"[DRY-RUN] Would hydrate {len(dry_keys)} secret(s) from '{cfg.provider}' "
                    f"into memory: {', '.join(dry_keys) or '(none)'}"
                )
            return 0

        has_cli_override = bool(
            getattr(args, "provider", None) is not None
            or bool(getattr(args, "insecure", False))
            or (
                isinstance(getattr(args, "ca_bundle", None), str)
                and str(getattr(args, "ca_bundle", "")).strip()
            )
        )
        if has_cli_override:
            to_apply: dict[str, str] = {}
            if target_map:
                with _cli_mod().build_secret_store_provider(cfg) as provider:
                    resolved = provider.resolve_mapped_settings(target_map)
                for setting_key, resolved_val in resolved.items():
                    if setting_key not in all_secret_managed_keys:
                        continue
                    cleaned = str(resolved_val or "").strip()
                    if not cleaned:
                        continue
                    if not overwrite_flag and get_env_override_for_setting(setting_key) is not None:
                        continue
                    to_apply[setting_key] = cleaned
                if to_apply:
                    set_session_overrides(to_apply, vault_hydrated=True)
            pulled_masked = {k: redact_display_value(v) for k, v in to_apply.items()}
        else:
            pulled_masked = _cli_mod().hydrate_secrets_from_store(
                force=force_flag,
                overwrite_existing=overwrite_flag,
            )

        if use_json:
            _emit_json(
                {
                    "provider": cfg.provider,
                    "count": len(pulled_masked),
                    "pulled": pulled_masked,
                    "persisted_to_disk": False,
                }
            )
        else:
            if not pulled_masked:
                print("[*] No secrets hydrated (all mapped keys skipped by env/session precedence).")
            else:
                print(f"[+] Hydrated {len(pulled_masked)} secret(s) into process memory from '{cfg.provider}':")
                for k, mval in sorted(pulled_masked.items()):
                    print(f"  - {k}: {mval}")
        return 0

    return 1


def _handle_db(args: argparse.Namespace, *, use_json: bool = False) -> int:
    """Handle `soclens db ...` commands for schema setup and Admin password config."""
    from pathlib import Path

    from soclens.agent.policy import AIPolicyStore
    from soclens.core_config.config import get_database_config
    from soclens.storage_repos import StorageManager

    sub = getattr(args, "db_command", None)
    if not sub:
        print("Specify a db subcommand: setup, set-admin-password, status, or push-ai-policy.", file=sys.stderr)
        return 1

    ws_arg = getattr(args, "workspace", None)
    ws_dir = Path(ws_arg).expanduser() if ws_arg else get_workspace_dir()
    db_cfg = get_database_config(workspace_dir=ws_dir)
    storage = StorageManager(db_cfg)

    try:
        storage.ensure_schema()

        if sub == "setup":
            pw = getattr(args, "admin_password", None)
            pw_set = False
            if pw is None and _stdin_is_tty():
                entered = _cli_mod().getpass.getpass("Configure Admin Password (leave blank to skip): ")
                if entered.strip():
                    confirm = _cli_mod().getpass.getpass("Confirm Admin Password: ")
                    if entered != confirm:
                        raise ValueError("Admin passwords do not match.")
                    pw = entered
            if pw is not None and str(pw).strip():
                storage.set_admin_password(str(pw), updated_by="cli")
                pw_set = True
            has_pw = storage.has_admin_password()
            payload = {
                "ok": True,
                "dialect": storage.dialect,
                "profile_name": db_cfg.profile_name,
                "password_configured": has_pw,
                "password_updated": pw_set,
            }
            if use_json:
                print(json.dumps(payload, indent=2))
            else:
                print(f"[+] Database schema initialized ({storage.dialect}, profile={db_cfg.profile_name}).")
                print(f"[+] Admin password configured: {'YES' if has_pw else 'NO'}")
            return 0

        if sub == "set-admin-password":
            pw = getattr(args, "password", None)
            if pw is None:
                if not _stdin_is_tty():
                    raise ValueError("--password is required in non-interactive mode.")
                pw = _cli_mod().getpass.getpass("New Admin Password (min 20 chars): ")
                confirm = _cli_mod().getpass.getpass("Confirm Admin Password: ")
                if pw != confirm:
                    raise ValueError("Admin passwords do not match.")
            res = storage.set_admin_password(str(pw), updated_by="cli")
            payload = {"ok": True, "dialect": storage.dialect, **res}
            if use_json:
                print(json.dumps(payload, indent=2))
            else:
                print(f"[+] Admin password configured in {storage.dialect} database.")
            return 0

        if sub == "status":
            has_pw = storage.has_admin_password()
            pol_meta = storage.load_ai_policy_meta()
            ctrl_items = storage.get_admin_controlled_settings(include_secrets=False)
            payload = {
                "ok": True,
                "dialect": storage.dialect,
                "profile_name": db_cfg.profile_name,
                "password_configured": has_pw,
                "ai_policy_meta": pol_meta,
                "controlled_settings_count": len(ctrl_items),
            }
            if use_json:
                print(json.dumps(payload, indent=2))
            else:
                print(f"Database dialect : {storage.dialect}")
                print(f"Profile          : {db_cfg.profile_name}")
                print(f"Admin password   : {'CONFIGURED' if has_pw else 'NOT SET'}")
                print(f"AI Policy source : {pol_meta.get('source_of_record')} ({pol_meta.get('scope')})")
                print(f"Controlled items : {len(ctrl_items)}")
            return 0

        if sub == "push-ai-policy":
            pol_store = AIPolicyStore(path=ws_dir / ".soclens_cache" / "ai_policy.json", storage=None)
            local_pol = pol_store.load()
            meta = storage.save_admin_ai_policy(local_pol.to_dict())
            payload = {"ok": True, "dialect": storage.dialect, "meta": meta}
            if use_json:
                print(json.dumps(payload, indent=2))
            else:
                print(f"[+] Pushed AI Policy to {storage.dialect} DB as Admin source of record (profile={db_cfg.profile_name}).")
            return 0

        if sub == "migrate":
            target = str(getattr(args, "target", "head") or "head")
            res = storage.run_alembic_upgrade(target=target)
            payload = {"ok": True, "dialect": storage.dialect, **res}
            if use_json:
                print(json.dumps(payload, indent=2))
            else:
                print(
                    f"[+] Alembic migration complete ({storage.dialect}): "
                    f"{res.get('previous_revision') or 'none'} -> {res.get('current_revision')}"
                )
            return 0

        if sub == "current":
            status = storage.get_alembic_status()
            payload = {"ok": True, "dialect": storage.dialect, **status}
            if use_json:
                print(json.dumps(payload, indent=2))
            else:
                print(f"Dialect          : {storage.dialect}")
                print(f"Current revision : {status.get('current_revision') or 'none'}")
                print(f"Head revision    : {status.get('head_revision')}")
                print(f"Up to date       : {'YES' if status.get('up_to_date') else 'NO'}")
            return 0

        if sub == "history":
            history = storage.get_alembic_history()
            payload = {"ok": True, "dialect": storage.dialect, "revisions": history}
            if use_json:
                print(json.dumps(payload, indent=2))
            else:
                for rev in history:
                    marker = "*" if rev.get("is_current") else " "
                    print(f" {marker} {rev.get('revision')} <- {rev.get('down_revision') or 'base'} : {rev.get('doc')}")
            return 0

        print(f"Unknown db subcommand: {sub}", file=sys.stderr)
        return 1
    finally:
        storage.dispose()


def _handle_mock_api(args: argparse.Namespace, *, use_json: bool = False) -> int:
    """Handle `soclens mock-api ...` commands for generating, configuring, and serving fake RF/S1 APIs."""
    import threading

    from soclens.core_config.config import get_database_config
    from soclens.mock_lab import MockAPIManager
    from soclens.storage_repos import StorageManager

    sub = getattr(args, "mock_command", None)
    if not sub:
        print(
            "Specify a mock-api subcommand: generate, status, serve, apply-profile, or restore-profile.",
            file=sys.stderr,
        )
        return 1

    ws_arg = getattr(args, "workspace", None)
    ws_dir = Path(ws_arg).expanduser().resolve() if ws_arg else get_workspace_dir()
    mgr = MockAPIManager(ws_dir)

    def _open_active_storage() -> StorageManager | None:
        try:
            cfg = get_database_config(workspace_dir=ws_dir)
            return StorageManager(cfg)
        except Exception:
            return None

    try:
        if sub == "status":
            st = mgr.get_status(include_tokens=True)
            if use_json:
                print(json.dumps(st, indent=2))
            else:
                meta = st.get("meta") or {}
                audit = meta.get("audit") or {}
                print(f"Mock Dir          : {mgr.mock_dir}")
                print(f"Active Profile    : {st.get('active_profile')} (isolation={st.get('mock_ai_real_data_isolation')})")
                print(f"RF Configured     : {st['rf']['host']}:{st['rf']['configured_port']} (auth={st['rf']['require_auth']})")
                print(f"S1 Configured     : {st['s1']['host']}:{st['s1']['configured_port']} (auth={st['s1']['require_auth']})")
                print(f"Leak Audit Clean  : {audit.get('verified_clean', False)} (leaks={audit.get('leaks_detected', 'n/a')})")
            return 0

        if sub == "generate":
            stor = _open_active_storage()
            try:
                st = mgr.generate_from_db(
                    storage=stor,
                    source_profile=getattr(args, "source_profile", None),
                    shift_timestamps_to_now=bool(getattr(args, "live_shift", True)),
                    force_open_statuses=bool(getattr(args, "force_open", False)),
                    include_baseline_if_empty=True,
                )
            finally:
                if stor is not None:
                    stor.dispose()
            if use_json:
                print(json.dumps(st, indent=2))
            else:
                meta = st.get("meta") or {}
                audit = meta.get("audit") or {}
                san = meta.get("sanitized_counts") or {}
                print(
                    f"[+] Generated sanitized RF/S1 dataset ({meta.get('source_mode')}): "
                    f"RF v3={san.get('rf_alerts_v3', 0)}, Playbook={san.get('rf_playbook_alerts', 0)}, "
                    f"S1 Threats={san.get('s1_threats', 0)}, Leaks={audit.get('leaks_detected', 0)}"
                )
            return 0

        if sub == "apply-profile":
            prof = str(getattr(args, "profile", "mock-lab") or "mock-lab").strip() or "mock-lab"
            rf_port = int(getattr(args, "rf_port", 18443) or 18443)
            s1_port = int(getattr(args, "s1_port", 18444) or 18444)
            rf_upd: dict[str, Any] = {"port": rf_port}
            s1_upd: dict[str, Any] = {"port": s1_port}
            if getattr(args, "rf_token", None):
                rf_upd["api_token"] = str(args.rf_token).strip()
            if getattr(args, "s1_token", None):
                s1_upd["api_token"] = str(args.s1_token).strip()
            pg_db = str(getattr(args, "pg_db", None) or "").strip()
            pg_cfg: dict[str, Any] | None = None
            if pg_db:
                pg_cfg = {"database": pg_db}
                if getattr(args, "pg_host", None):
                    pg_cfg["host"] = str(args.pg_host).strip()
                if getattr(args, "pg_port", None) is not None:
                    pg_cfg["port"] = int(args.pg_port)
                if getattr(args, "pg_user", None):
                    pg_cfg["username"] = str(args.pg_user).strip()
                if getattr(args, "pg_password", None) is not None:
                    pg_cfg["password"] = str(args.pg_password)
                if getattr(args, "pg_ssl_mode", None):
                    pg_cfg["ssl_mode"] = str(args.pg_ssl_mode).strip()
            isolate_db = bool(pg_cfg) or not bool(getattr(args, "no_isolate_db", False))
            switch_prof = not bool(getattr(args, "no_switch", False))
            rf_url_override = f"http://{mgr.rf_config.host}:{rf_port}"
            s1_url_override = f"http://{mgr.s1_config.host}:{s1_port}"
            mgr.configure_endpoints(rf=rf_upd, s1=s1_upd)
            payload = mgr.apply_to_profile(
                None,
                profile_name=prof,
                isolate_db=isolate_db,
                postgres_config=pg_cfg,
                switch_profile=switch_prof,
                start_servers=False,
                auto_start=getattr(args, "auto_start", None),
                rf_url_override=rf_url_override,
                s1_url_override=s1_url_override,
                include_tokens=False,
            )
            isolated_mode = "postgres" if pg_db else ("sqlite" if isolate_db else "shared")
            safe_out = {
                "ok": bool(payload.get("ok")),
                "profile_name": prof,
                "previous_profile_name": str(payload.get("previous_profile_name") or ""),
                "isolated_db": isolate_db,
                "isolated_db_mode": isolated_mode,
                "isolated_db_path": str(mgr.isolated_db_path) if (isolate_db and not pg_db) else None,
                "isolated_pg_db_name": pg_db or None,
                "auto_start": bool(payload.get("auto_start")),
                "rf_base_url": rf_url_override,
                "s1_console_url": s1_url_override,
                "rf_token_configured": bool(payload.get("rf_token_configured")),
                "s1_token_configured": bool(payload.get("s1_token_configured")),
            }
            if use_json:
                print(json.dumps(safe_out, indent=2))
            else:
                print(
                    f"[+] Configured isolated profile '{prof}' -> "
                    f"RF={rf_url_override}, S1={s1_url_override} "
                    f"(db_mode={isolated_mode}, auto_start={safe_out['auto_start']})"
                )
            return 0

        if sub == "restore-profile":
            res = mgr.restore_previous_profile(None, target_profile=getattr(args, "target", None))
            if use_json:
                print(json.dumps(res, indent=2))
            else:
                print(f"[+] Active SOCLens profile restored to '{res['profile_name']}'.")
            return 0

        if sub == "serve":
            serve_rf_upd: dict[str, Any] = {}
            serve_s1_upd: dict[str, Any] = {}
            if getattr(args, "rf_port", None) is not None:
                serve_rf_upd["port"] = int(args.rf_port)
            elif mgr.rf_config.port == 0:
                serve_rf_upd["port"] = 18443
            if getattr(args, "s1_port", None) is not None:
                serve_s1_upd["port"] = int(args.s1_port)
            elif mgr.s1_config.port == 0:
                serve_s1_upd["port"] = 18444
            if getattr(args, "rf_token", None):
                serve_rf_upd["api_token"] = str(args.rf_token).strip()
            if getattr(args, "s1_token", None):
                serve_s1_upd["api_token"] = str(args.s1_token).strip()
            if bool(getattr(args, "no_auth", False)):
                serve_rf_upd["require_auth"] = False
                serve_s1_upd["require_auth"] = False
            if getattr(args, "latency_ms", None) is not None:
                serve_rf_upd["latency_ms"] = int(args.latency_ms)
                serve_s1_upd["latency_ms"] = int(args.latency_ms)
            mgr.configure_endpoints(
                rf=serve_rf_upd or None,
                s1=serve_s1_upd or None,
                shift_timestamps_to_now=getattr(args, "live_shift", None),
                force_open_statuses=getattr(args, "force_open", None),
            )
            stor = _open_active_storage()
            try:
                if bool(getattr(args, "from_db", False)) or not mgr.bundle.get("meta"):
                    mgr.generate_from_db(
                        storage=stor,
                        source_profile=getattr(args, "source_profile", None),
                        include_baseline_if_empty=True,
                    )
            finally:
                if stor is not None:
                    stor.dispose()
            st = mgr.start(service="both", include_tokens=False)
            apply_prof = str(getattr(args, "apply_profile", None) or "").strip()
            if apply_prof:
                mgr.apply_to_profile(
                    None,
                    profile_name=apply_prof,
                    isolate_db=True,
                    switch_profile=True,
                    include_tokens=False,
                )

            if use_json:
                print(json.dumps(st, indent=2), flush=True)
            else:
                meta = st.get("meta") or {}
                audit = meta.get("audit") or {}
                rf_tok_state = "configured" if st["rf"].get("token_configured") else "unset"
                s1_tok_state = "configured" if st["s1"].get("token_configured") else "unset"
                print(f"RF Fake API     : {st['rf']['base_url']} (token={rf_tok_state}, auth={st['rf']['require_auth']})")
                print(f"S1 Fake API v2.1: {st['s1']['api_v21_url']} (token={s1_tok_state}, auth={st['s1']['require_auth']})")
                print(f"Leak Check      : clean={audit.get('verified_clean')} (leaks={audit.get('leaks_detected')})")
                print("Press Ctrl+C to stop mock endpoints.", flush=True)

            stop_evt = threading.Event()
            try:
                while not stop_evt.is_set():
                    stop_evt.wait(0.5)
            except KeyboardInterrupt:
                pass
            return 0

        print(f"Unknown mock-api subcommand: {sub}", file=sys.stderr)
        return 1
    finally:
        mgr.cleanup()

