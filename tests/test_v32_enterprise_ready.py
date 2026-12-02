"""Enterprise-readiness, performance, modularity, and Dual-Chat UX/a11y verification suite (v3.2)."""

from __future__ import annotations

import asyncio
import importlib
import json
import subprocess
import sys
import threading
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from soclens.agent.audit import AuditEntry, AuditLogStore
from soclens.core_config.config import cancellable_http_call
from soclens.events import CACHE_SOURCE_ES
from soclens.platform.logging_bridge import AppLogStore, LogEntry
from soclens.storage_repos import DatabaseConfig, StorageManager
from soclens.web import create_app
from soclens.web.fast_json import FastJSONResponse
from soclens.web.security import WebAuthManager, redact_web_payload
from tests.test_web_server import _auth_headers, _call_asgi


def test_core_perf_packages_and_fast_json_response() -> None:
    orjson_mod = importlib.import_module("orjson")
    h2_mod = importlib.import_module("h2")
    assert orjson_mod is not None
    assert h2_mod is not None

    payload = {"ok": True, "items": [{"id": "a1", "score": 95}], "tags": ["sec", "soc"]}
    resp = FastJSONResponse(payload, status_code=201)
    assert resp.status_code == 201
    assert resp.media_type == "application/json"
    assert json.loads(resp.body.decode("utf-8")) == payload


def test_cow_redaction_and_sha256_session_lookup() -> None:
    clean_payload = {
        "ok": True,
        "items": [{"id": "ev-1", "title": "Benign login", "severity": "low"}],
        "counts": {"total": 1},
    }
    redacted_clean = redact_web_payload(clean_payload)
    assert redacted_clean is clean_payload

    dirty_payload = {
        "ok": True,
        "api_token": "rf-secret-token-value-12345",
        "headers": {"Cookie": "soclens_session=secret-cookie-val", "Accept": "application/json"},
    }
    redacted_dirty = redact_web_payload(dirty_payload)
    assert redacted_dirty is not dirty_payload
    dumped = json.dumps(redacted_dirty)
    assert "rf-secret-token-value-12345" not in dumped
    assert "secret-cookie-val" not in dumped
    assert redacted_dirty["headers"]["Cookie"] == "<REDACTED>"

    auth = WebAuthManager(bootstrap_token="boot-tok-123", session_ttl_seconds=3600)
    sess = auth.exchange_token("boot-tok-123")
    assert sess is not None
    assert all(isinstance(k, bytes) and len(k) == 32 for k in auth._sessions)
    found = auth.get_session_from_cookie_header(f"foo=bar; soclens_session={sess.session_id}; theme=dark")
    assert found is not None
    assert found.session_id == sess.session_id
    assert auth.get_session_from_cookie_header("soclens_session=wrong-id") is None


def test_persistent_client_pool_reuse_and_invalidation(tmp_path: Path) -> None:
    app = create_app(
        workspace_dir=tmp_path,
        bootstrap_token="pool-tok",
        session_state={"preload_alerts": False},
    )
    try:
        rt = app.state.runtime
        created_count = {"n": 0}
        closed_count = {"n": 0}

        class _DummyClient:
            def __init__(self) -> None:
                created_count["n"] += 1

            def close(self) -> None:
                closed_count["n"] += 1

        c1 = rt._get_or_create_pooled_client(("dummy", "k1"), _DummyClient)
        c2 = rt._get_or_create_pooled_client(("dummy", "k1"), _DummyClient)
        assert c1 is c2
        assert created_count["n"] == 1

        rt.invalidate_cached_clients()
        assert closed_count["n"] == 1
        c3 = rt._get_or_create_pooled_client(("dummy", "k1"), _DummyClient)
        assert c3 is not c1
        assert created_count["n"] == 2
    finally:
        app.state.runtime.cleanup()


def test_global_http_abort_watcher_multiplexed_cancellation() -> None:
    from soclens.core_config.config import http_transport

    stop_ev = threading.Event()
    aborted = threading.Event()

    class _DummyConn:
        def close(self) -> None:
            aborted.set()

    with cancellable_http_call(stop_ev) as scope:
        assert scope is not None
        scope.register(conn=_DummyConn())
        stop_ev.set()
        assert aborted.wait(timeout=2.0)
    assert http_transport._GLOBAL_HTTP_ABORT_WATCHER._thread is not None


def test_queue_hot_path_1000_alerts_peek_and_post_slice_panel_hydration(tmp_path: Path) -> None:
    app = create_app(
        workspace_dir=tmp_path,
        bootstrap_token="q-perf-tok",
        session_state={"preload_alerts": False},
    )
    try:
        rt = app.state.runtime
        hdrs = _auth_headers(app, "q-perf-tok")
        now_iso = (datetime.now(UTC) - timedelta(minutes=10)).strftime("%Y-%m-%dT%H:%M:%SZ")
        synthetic_items = [
            {
                "event_id": f"es-perf-{i:04d}",
                "rule_name": f"Perf Detection {i}",
                "urgency": "high" if i % 5 == 0 else "medium",
                "status_label": "New",
                "owner": "unassigned",
                "_time": now_iso,
            }
            for i in range(1000)
        ]
        rt.alert_cache.put(
            CACHE_SOURCE_ES,
            synthetic_items,
            timeframe="last_24h",
            meta={"covered_timeframe": "last_24h", "covered_seconds": 86400.0},
        )
        peeked = rt.alert_cache.peek(CACHE_SOURCE_ES)
        assert peeked is not None
        assert len(peeked.items) == 1000

        seen_panel_keys: list[int] = []
        orig_get_panels_map = rt.event_ai_store.get_panels_map

        def _spy_get_panels_map(keys: Any, *args: Any, **kwargs: Any) -> Any:
            key_list = list(keys)
            seen_panel_keys.append(len(key_list))
            return orig_get_panels_map(key_list, *args, **kwargs)

        rt.event_ai_store.get_panels_map = _spy_get_panels_map  # type: ignore[method-assign]

        # Warm-up ASGI dispatch, then measure best of two warm calls under parallel load
        warm0 = asyncio.run(
            _call_asgi(
                app,
                "GET",
                "/api/queue",
                query_string="sources=splunk_es&limit=50&refresh=0",
                headers=hdrs,
            )
        )
        assert warm0.status == 200
        timings_ms: list[float] = []
        body: dict[str, Any] = {}
        for _ in range(2):
            t0 = time.perf_counter()
            res = asyncio.run(
                _call_asgi(
                    app,
                    "GET",
                    "/api/queue",
                    query_string="sources=splunk_es&limit=50&refresh=0",
                    headers=hdrs,
                )
            )
            timings_ms.append((time.perf_counter() - t0) * 1000.0)
            assert res.status == 200
            body = res.json()
        elapsed_ms = min(timings_ms)
        assert body["total"] == 1000
        assert len(body["items"]) == 50
        assert seen_panel_keys and max(seen_panel_keys) <= 50
        assert elapsed_ms < 2500.0, f"GET /api/queue warm latency too high: {elapsed_ms:.1f}ms"
    finally:
        app.state.runtime.cleanup()


def test_sqlite_watermark_indexes_learnings_counts_and_async_audit_log_store(tmp_path: Path) -> None:
    db_path = tmp_path / "perf_storage.db"
    stor = StorageManager(DatabaseConfig(sqlite_path=db_path))
    try:
        stor.ensure_schema()
        tok1 = stor._get_sqlite_change_token()
        tok2 = stor._get_sqlite_change_token()
        assert tok1 is not None and tok1 == tok2

        with stor.get_engine().connect() as conn:
            idx_rows = conn.exec_driver_sql(
                "SELECT name FROM sqlite_master WHERE type='index'"
            ).fetchall()
            idx_names = {str(r[0]) for r in idx_rows}
        assert "ix_event_ai_panels_profile_created" in idx_names
        assert "ix_ai_runs_profile_scope_updated" in idx_names

        counts = stor.get_learnings_counts()
        assert isinstance(counts, dict)

        audit_store = AuditLogStore(storage=stor)
        try:
            for idx in range(5):
                audit_store.enqueue_async(
                    AuditEntry(
                        entry_id=f"async-aud-{idx}",
                        timestamp="2026-12-01T12:00:00Z",
                        run_id="run-async-1",
                        event_key="splunk_es:default:es-1",
                        provider="ollama",
                        mode="full_investigation",
                        event_type="decision",
                        reason=f"Batched entry {idx}",
                    )
                )
            assert audit_store.count() == 5
            entries = audit_store.query(run_id="run-async-1")
            assert len(entries) == 5
        finally:
            audit_store.close()
    finally:
        stor.dispose()

    log_file = tmp_path / "debug.log"
    log_store = AppLogStore(maxlen=100)
    log_store.set_file_sink(log_file, max_bytes=12_000)
    try:
        for i in range(40):
            log_store.append(
                LogEntry(
                    timestamp="12:00:00",
                    level="INFO",
                    source="soclens.test",
                    logger_name="soclens.test",
                    message=f"Line {i}: " + ("x" * 200),
                )
            )
        assert log_file.is_file()
        assert log_store._file_fh is not None
    finally:
        log_store.close()
    assert log_store._file_fh is None


def test_lazy_cli_cold_import_does_not_load_web_app() -> None:
    repo = Path(__file__).resolve().parent.parent
    code = (
        "import sys, time; "
        "t0 = time.perf_counter(); "
        "import soclens.cli; "
        "dt = (time.perf_counter() - t0) * 1000.0; "
        "assert 'soclens.web.app' not in sys.modules, 'soclens.web.app eagerly imported'; "
        "print(f'{dt:.1f}')"
    )
    proc = subprocess.run(
        [sys.executable, "-c", code],
        cwd=str(repo),
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr or proc.stdout


def test_static_etag_304_and_dual_chat_ux_a11y_contracts(tmp_path: Path) -> None:
    app = create_app(
        workspace_dir=tmp_path,
        bootstrap_token="etag-tok",
        session_state={"preload_alerts": False},
    )
    try:
        for path in ("/static/app.js", "/static/styles.css"):
            r1 = asyncio.run(_call_asgi(app, "GET", path))
            assert r1.status == 200
            etag = r1.headers.get("etag")
            assert etag and etag.startswith('"')
            r2 = asyncio.run(_call_asgi(app, "GET", path, headers={"If-None-Match": etag}))
            assert r2.status == 304
    finally:
        app.state.runtime.cleanup()

    static_dir = Path(__file__).resolve().parent.parent / "soclens" / "web" / "static"
    index_html = (static_dir / "index.html").read_text(encoding="utf-8")
    styles_css = (static_dir / "styles.css").read_text(encoding="utf-8")
    free_chat_js = (static_dir / "views" / "free_chat.js").read_text(encoding="utf-8")
    queue_js = (static_dir / "views" / "queue_closeout.js").read_text(encoding="utf-8")
    settings_js = (static_dir / "views" / "settings_policy.js").read_text(encoding="utf-8")

    scroll_js = (static_dir / "views" / "chat" / "scroll_controller.js").read_text(encoding="utf-8")
    dock_js = (static_dir / "views" / "queue" / "triage_chat_dock.js").read_text(encoding="utf-8")
    dirty_js = (static_dir / "views" / "settings" / "dirty_state_guard.js").read_text(encoding="utf-8")
    combined_ui = "\n".join(
        [index_html, free_chat_js, queue_js, settings_js, scroll_js, dock_js, dirty_js]
    )

    # Dual-Chat Parity + Dockable Queue Chat + Bulk Bar + Settings Guard + A11y
    for token in (
        "chat-scroll-pill",
        "soclens_queue_dock_prefs_v1",
        "qBulkActionBar",
        "settingsSearch",
        "SOCLensSettingsDirtyGuard",
        "getSelectedProvider",
        "getDefaultModelForProvider",
    ):
        assert token in combined_ui, f"Missing {token} in modular frontend assets"

    assert ":focus-visible" in styles_css
    assert "prefers-reduced-motion" in styles_css
    assert "SOCLensChatScroll" in free_chat_js
    assert "SOCLensChatScroll" in queue_js
    assert "SOCLensQueueDock" in queue_js
    assert "SOCLensQueueBulk" in queue_js
    assert "SOCLensSettingsDirtyGuard" in settings_js
