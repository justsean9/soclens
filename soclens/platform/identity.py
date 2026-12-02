"""Multi-user analyst identity resolution (Windows AD auto-detection + settable fallback)."""

from __future__ import annotations

import getpass
import os
import socket
import sys
from typing import Any


def _detect_win32_sam_name() -> str:
    """Best-effort native Win32 ``GetUserNameExW(NameSamCompatible)`` lookup (``DOMAIN\\user``)."""
    if os.name != "nt" and not sys.platform.startswith("win"):
        return ""
    try:
        import ctypes

        secur32 = getattr(getattr(ctypes, "windll", None), "secur32", None)
        if secur32 is None:
            return ""
        # NameSamCompatible = 2 (returns DOMAIN\AccountName on AD-joined Windows)
        size = ctypes.c_ulong(0)
        secur32.GetUserNameExW(2, None, ctypes.byref(size))
        if size.value <= 1 or size.value > 512:
            return ""
        buf = ctypes.create_unicode_buffer(size.value)
        if secur32.GetUserNameExW(2, buf, ctypes.byref(size)):
            return str(buf.value or "").strip()
    except Exception:
        return ""
    return ""


def _safe_os_user() -> str:
    env_user = (os.environ.get("USERNAME") or os.environ.get("USER") or "").strip()
    try:
        gu = (getpass.getuser() or "").strip()
        if gu:
            return gu
    except Exception:
        pass
    return env_user or "analyst"


def _safe_workstation() -> str:
    try:
        host = (socket.gethostname() or "").strip()
        if host:
            return host
    except Exception:
        pass
    return (os.environ.get("COMPUTERNAME") or os.environ.get("HOSTNAME") or "").strip() or "default-workstation"


def detect_system_analyst_identity() -> tuple[str, bool, str]:
    """Detect the OS / enterprise Active Directory identity.

    Returns ``(display_id, is_windows_ad, detection_source)``.
    On Windows AD systems, returns ``DOMAIN\\username`` cleanly.
    """
    is_win = os.name == "nt" or sys.platform.startswith("win")
    if is_win:
        win32_sam = _detect_win32_sam_name()
        if win32_sam:
            comp = (os.environ.get("COMPUTERNAME") or "").strip().upper()
            dom_part = win32_sam.split("\\", 1)[0].strip().upper() if "\\" in win32_sam else ""
            has_dns_dom = bool((os.environ.get("USERDNSDOMAIN") or "").strip())
            is_ad = bool(dom_part and (has_dns_dom or (comp and dom_part != comp)))
            return win32_sam[:128], is_ad, ("windows_ad" if is_ad else "windows_local")

        user = (os.environ.get("USERNAME") or "").strip() or _safe_os_user()
        dom = (os.environ.get("USERDOMAIN") or "").strip()
        dns_dom = (os.environ.get("USERDNSDOMAIN") or "").strip()
        comp = (os.environ.get("COMPUTERNAME") or "").strip().upper()
        if dom and user and (dns_dom or (comp and dom.upper() != comp)):
            return f"{dom}\\{user}"[:128], True, "windows_ad"
        if dom and user:
            return f"{dom}\\{user}"[:128], False, "windows_local"
        return user[:128], False, "windows_local"

    return _safe_os_user()[:128], False, "os_user"


def normalize_analyst_id(value: str | None) -> str:
    """Return canonical lowercase lookup key for analyst ownership checks."""
    return str(value or "").strip().lower()


def analyst_ids_match(a: str | None, b: str | None) -> bool:
    """Case-insensitive match between two non-empty analyst identities."""
    na = normalize_analyst_id(a)
    nb = normalize_analyst_id(b)
    return bool(na and nb and na == nb)


def resolve_analyst_identity(explicit: str | None = None) -> dict[str, Any]:
    """Resolve active analyst identity from explicit arg, settings/env, or OS/Windows AD."""
    auto_id, is_win_ad, auto_source = detect_system_analyst_identity()

    cleaned_explicit = str(explicit or "").strip()
    source = ""
    chosen = ""
    if cleaned_explicit:
        chosen = cleaned_explicit[:128]
        source = "explicit"
    else:
        try:
            from soclens.core_config.settings import get_setting_with_source

            val, setting_src = get_setting_with_source("analyst_id")
            if val and str(val).strip() and setting_src not in ("default", "unset"):
                chosen = str(val).strip()[:128]
                source = setting_src
        except Exception:
            env_val = (os.environ.get("SOCLENS_ANALYST_ID") or "").strip()
            if env_val:
                chosen = env_val[:128]
                source = "env"

    if not chosen:
        chosen = auto_id
        source = auto_source

    try:
        from soclens.core_config.settings import get_effective_setting

        ws = (get_effective_setting("workstation_id") or "").strip() or _safe_workstation()
    except Exception:
        ws = (os.environ.get("SOCLENS_WORKSTATION_ID") or "").strip() or _safe_workstation()

    return {
        "analyst_id": chosen,
        "canonical_id": normalize_analyst_id(chosen),
        "source": source,
        "is_windows_ad": bool(is_win_ad and source == "windows_ad"),
        "auto_detected_id": auto_id,
        "auto_source": auto_source,
        "needs_manual_config": bool(source == "os_user" and not is_win_ad),
        "workstation_id": ws[:128],
    }


__all__ = [
    "analyst_ids_match",
    "detect_system_analyst_identity",
    "normalize_analyst_id",
    "resolve_analyst_identity",
]
