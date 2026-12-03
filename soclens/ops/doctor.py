"""Self-diagnostic health and readiness inspector (``soclens doctor`` & ``/api/doctor``)."""

from __future__ import annotations

import platform
import sys
import time
from pathlib import Path
from typing import Any

from soclens import __version__
from soclens.agent.audit import redact_sensitive_data
from soclens.core_config.config import get_database_config, get_rf_verify_ssl, get_workspace_dir
from soclens.core_config.settings import (
    describe_all_settings,
    get_settings_path,
    inspect_settings_encryption,
)
from soclens.platform.perf import describe_perf_backends
from soclens.storage_repos import DatabaseConfig, StorageManager
from soclens.storage_repos.migrations import SCHEMA_VERSION


def _check_static_assets() -> dict[str, Any]:
    static_dir = Path(__file__).resolve().parent / "web" / "static"
    required = ("index.html", "styles.css", "api.js", "app.js", "chat_common.js")
    present = [name for name in required if (static_dir / name).is_file()]
    missing = [name for name in required if name not in present]
    return {
        "name": "web_static_assets",
        "ok": len(missing) == 0,
        "status": "ok" if not missing else "warn",
        "summary": f"{len(present)}/{len(required)} core web assets present",
        "missing": missing,
    }


def _check_settings_encryption() -> dict[str, Any]:
    try:
        settings_path = get_settings_path()
        enc = inspect_settings_encryption(settings_path)
        locked = bool(enc.get("locked", False))
        corrupt = bool(enc.get("corrupt", False))
        mode = str(enc.get("encryption_mode") or "os_keystore")
        backend_lbl = str(enc.get("key_backend_label") or enc.get("key_backend") or "unknown")
        ok = (not corrupt) and (not locked)
        status = "fail" if corrupt else ("warn" if locked else "ok")
        return {
            "name": "settings_encryption",
            "ok": ok,
            "status": status,
            "path": str(settings_path),
            "mode": mode,
            "key_backend": backend_lbl,
            "locked": locked,
            "summary": str(enc.get("encryption_summary") or backend_lbl),
        }
    except Exception as exc:
        return {
            "name": "settings_encryption",
            "ok": False,
            "status": "fail",
            "summary": str(redact_sensitive_data(str(exc))),
        }


def _check_database(storage: StorageManager | None, workspace: Path) -> dict[str, Any]:
    owns_storage = False
    mgr = storage
    t0 = time.perf_counter()
    try:
        if mgr is None:
            try:
                cfg = get_database_config(workspace_dir=workspace)
            except Exception:
                cfg = DatabaseConfig(sqlite_path=workspace / ".soclens_cache" / "soclens.db")
            mgr = StorageManager(cfg)
            owns_storage = True
        mgr.ensure_schema()
        migrations = mgr.get_applied_migrations()
        alembic_status = mgr.get_alembic_status()
        latest_ver = max((int(m["version"]) for m in migrations), default=0)
        admin_pw = mgr.has_admin_password()
        latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        db_ok = latest_ver >= SCHEMA_VERSION and bool(alembic_status.get("up_to_date"))
        return {
            "name": "database",
            "ok": db_ok,
            "status": "ok" if db_ok else "warn",
            "dialect": mgr.dialect,
            "schema_version": latest_ver,
            "expected_schema_version": SCHEMA_VERSION,
            "alembic_current": alembic_status.get("current_revision"),
            "alembic_head": alembic_status.get("head_revision"),
            "alembic_up_to_date": bool(alembic_status.get("up_to_date")),
            "applied_migrations": migrations,
            "admin_password_configured": admin_pw,
            "latency_ms": latency_ms,
            "summary": (
                f"{mgr.dialect} ready (schema v{latest_ver}, "
                f"alembic={alembic_status.get('current_revision')}, {latency_ms} ms)"
            ),
        }
    except Exception as exc:
        return {
            "name": "database",
            "ok": False,
            "status": "fail",
            "summary": f"Database check failed: {redact_sensitive_data(str(exc))}",
        }
    finally:
        if owns_storage and mgr is not None:
            try:
                mgr.dispose()
            except Exception:
                pass


def _check_integrations() -> dict[str, Any]:
    try:
        from soclens.ai_providers import list_ai_providers
        from soclens.integrations import list_connectors

        items = describe_all_settings()
        by_key = {str(it.get("key") or ""): it for it in items}
        flat_vals = {k: it.get("value") for k, it in by_key.items()}
        connectors = list_connectors()
        ai_providers = list_ai_providers()
        services: dict[str, Any] = {
            c.connector_id: bool(c.is_configured(flat_vals)) for c in connectors
        }
        services["llm_provider"] = (
            str(by_key.get("rf_llm_provider", {}).get("value") or "ollama").strip() or "ollama"
        )
        configured_count = sum(1 for c in connectors if services.get(c.connector_id))
        ssl_verify = get_rf_verify_ssl()
        tls_label = (
            f"custom CA ({ssl_verify})"
            if isinstance(ssl_verify, str)
            else ("verified" if ssl_verify else "INSECURE (SSL verification disabled)")
        )
        return {
            "name": "integrations_and_tls",
            "ok": bool(ssl_verify),
            "status": "ok" if ssl_verify else "warn",
            "configured_platforms": configured_count,
            "registered_connectors": [c.connector_id for c in connectors],
            "registered_ai_providers": [p.provider_id for p in ai_providers],
            "services": services,
            "tls_verification": tls_label,
            "summary": (
                f"{configured_count}/{len(connectors)} connectors configured, "
                f"{len(ai_providers)} AI providers registered; TLS: {tls_label}"
            ),
        }
    except Exception as exc:
        return {
            "name": "integrations_and_tls",
            "ok": False,
            "status": "warn",
            "summary": str(redact_sensitive_data(str(exc))),
        }


def _check_performance_packages() -> dict[str, Any]:
    backends = describe_perf_backends()
    active = [name for name, enabled in backends.items() if enabled]
    return {
        "name": "performance_packages",
        "ok": True,
        "status": "ok",
        "backends": backends,
        "summary": f"Active accelerators ({len(active)}/{len(backends)}): {', '.join(active)}",
    }


def run_doctor_checks(
    *,
    workspace_dir: Path | str | None = None,
    storage: StorageManager | None = None,
    runtime: Any = None,
) -> dict[str, Any]:
    """Run non-destructive environment, crypto, DB schema, TLS, and cache checks."""
    ws = Path(workspace_dir).expanduser().resolve() if workspace_dir else get_workspace_dir()
    ws_writable = False
    try:
        ws.mkdir(parents=True, exist_ok=True)
        probe = ws / ".doctor_write_probe"
        probe.write_text("ok", encoding="utf-8")
        probe.unlink(missing_ok=True)
        ws_writable = True
    except OSError:
        ws_writable = False

    checks: list[dict[str, Any]] = [
        {
            "name": "python_runtime",
            "ok": sys.version_info >= (3, 12),
            "status": "ok" if sys.version_info >= (3, 12) else "fail",
            "python_version": platform.python_version(),
            "platform": platform.platform(),
            "summary": f"Python {platform.python_version()} on {platform.system()} ({platform.machine()})",
        },
        {
            "name": "workspace_directory",
            "ok": ws_writable,
            "status": "ok" if ws_writable else "fail",
            "workspace_dir": str(ws),
            "summary": f"Workspace {'writable' if ws_writable else 'NOT writable'} at {ws}",
        },
        _check_settings_encryption(),
        _check_database(storage, ws),
        _check_integrations(),
        _check_performance_packages(),
        _check_static_assets(),
    ]

    if runtime is not None:
        sse_subs = runtime.sse_bus.subscriber_count() if hasattr(runtime, "sse_bus") else 0
        checks.append(
            {
                "name": "web_runtime",
                "ok": not runtime.shutdown_event.is_set() and runtime.storage_error is None,
                "status": "ok" if runtime.storage_error is None else "fail",
                "sse_subscribers": sse_subs,
                "headless_backend": bool(getattr(runtime, "headless_backend", False)),
                "summary": f"WebRuntime active (SSE subscribers={sse_subs})",
            }
        )

    overall_ok = all(c.get("status") != "fail" for c in checks)
    warnings_count = sum(1 for c in checks if c.get("status") == "warn")
    failures_count = sum(1 for c in checks if c.get("status") == "fail")
    return {
        "ok": overall_ok,
        "version": __version__,
        "schema_version": SCHEMA_VERSION,
        "warnings": warnings_count,
        "failures": failures_count,
        "checks": checks,
    }


def format_doctor_report(report: dict[str, Any]) -> str:
    """Render a concise terminal summary for ``soclens doctor``."""
    lines = [
        f"SOCLens v{report.get('version', __version__)} Self-Diagnostic Report",
        "=" * 60,
    ]
    badge_map = {"ok": "[PASS]", "warn": "[WARN]", "fail": "[FAIL]"}
    for chk in report.get("checks", []):
        st = str(chk.get("status") or ("ok" if chk.get("ok") else "fail"))
        badge = badge_map.get(st, "[INFO]")
        lines.append(f"{badge:6s} {chk.get('name', 'check'):24s} {chk.get('summary', '')}")
    lines.append("-" * 60)
    lines.append(
        f"Overall: {'HEALTHY' if report.get('ok') else 'DEGRADED'} "
        f"(failures={report.get('failures', 0)}, warnings={report.get('warnings', 0)})"
    )
    return "\n".join(lines)


__all__ = ["format_doctor_report", "run_doctor_checks"]
