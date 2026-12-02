"""Tests for granular UI/API audit logging, DB persistence, and OCSF v1.3.0 conversion."""

from __future__ import annotations

import asyncio
import json
import logging
from pathlib import Path
from typing import Any

from sqlalchemy import create_engine, inspect, text

from soclens.agent.audit import UI_AUDIT_EVENT_TYPES, AuditEntry, AuditLogStore
from soclens.events.ocsf import (
    OCSF_SCHEMA_VERSION,
    api_error_to_ocsf,
    audit_entry_to_ocsf,
    http_wire_to_ocsf,
    runtime_log_to_ocsf,
)
from soclens.platform.logging_bridge import LogEntry
from soclens.storage_repos import DatabaseConfig, StorageManager, audit_logs_table
from soclens.web.app import create_app


async def _call_asgi(
    app: Any,
    method: str,
    path: str,
    *,
    query_string: str = "",
    headers: dict[str, str] | None = None,
    body: bytes = b"",
) -> tuple[int, dict[str, str], bytes]:
    raw_headers: list[tuple[bytes, bytes]] = [(b"host", b"127.0.0.1:8765")]
    if headers:
        for k, v in headers.items():
            raw_headers.append((k.lower().encode("latin-1"), v.encode("latin-1")))
    scope: dict[str, Any] = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method.upper(),
        "scheme": "http",
        "path": path,
        "raw_path": path.encode("ascii"),
        "query_string": query_string.encode("latin-1"),
        "headers": raw_headers,
        "client": ("127.0.0.1", 55000),
        "server": ("127.0.0.1", 8765),
    }
    sent_body = False
    status_code = 500
    resp_headers: dict[str, str] = {}
    chunks: list[bytes] = []

    async def _receive() -> dict[str, Any]:
        nonlocal sent_body
        if not sent_body:
            sent_body = True
            return {"type": "http.request", "body": body, "more_body": False}
        return {"type": "http.disconnect"}

    async def _send(msg: dict[str, Any]) -> None:
        nonlocal status_code, resp_headers
        if msg["type"] == "http.response.start":
            status_code = int(msg["status"])
            resp_headers = {
                k.decode("latin-1").lower(): v.decode("latin-1")
                for k, v in msg.get("headers", [])
            }
        elif msg["type"] == "http.response.body":
            chunks.append(msg.get("body", b""))

    await app(scope, _receive, _send)
    return status_code, resp_headers, b"".join(chunks)


def _auth_headers(app: Any, bootstrap_token: str) -> dict[str, str]:
    status, hdrs, raw = asyncio.run(
        _call_asgi(
            app,
            "POST",
            "/api/auth/exchange",
            headers={"content-type": "application/json"},
            body=json.dumps({"token": bootstrap_token}).encode("utf-8"),
        )
    )
    assert status == 200
    data = json.loads(raw.decode("utf-8"))
    cookie_hdr = hdrs.get("set-cookie", "").split(";", 1)[0]
    return {
        "cookie": cookie_hdr,
        "x-soclens-token": str(data["csrf_token"]),
    }


def _assert_valid_ocsf(ev: dict[str, Any]) -> None:
    assert isinstance(ev["time"], int) and ev["time"] > 0
    assert isinstance(ev["category_uid"], int)
    assert isinstance(ev["category_name"], str) and ev["category_name"]
    assert isinstance(ev["class_uid"], int)
    assert isinstance(ev["class_name"], str) and ev["class_name"]
    assert isinstance(ev["activity_id"], int)
    assert isinstance(ev["activity_name"], str) and ev["activity_name"]
    assert ev["type_uid"] == ev["class_uid"] * 100 + ev["activity_id"]
    assert isinstance(ev["type_name"], str) and ev["type_name"]
    assert 0 <= int(ev["severity_id"]) <= 6
    assert ev["status_id"] in (0, 1, 2, 99)
    meta = ev["metadata"]
    assert meta["version"] == OCSF_SCHEMA_VERSION
    assert meta["product"]["name"] == "SOCLens"


def test_ocsf_conversions_for_all_log_streams() -> None:
    ai_entry = AuditEntry(
        entry_id="ai-1",
        timestamp="2026-11-28T17:00:00Z",
        run_id="run-1",
        event_key="splunk_es::default::n-1",
        provider="ollama",
        mode="full_investigation",
        event_type="tool_call",
        tool_name="splunk_search",
        allowed=True,
        reason="Querying Splunk",
        analyst_id="analyst-1",
        workstation_id="ws-01",
    )
    ai_ocsf = audit_entry_to_ocsf(ai_entry)
    _assert_valid_ocsf(ai_ocsf)
    assert ai_ocsf["class_uid"] == 6003
    assert ai_ocsf["actor"]["user"]["uid"] == "analyst-1"
    assert ai_ocsf["device"]["hostname"] == "ws-01"

    ui_click = AuditEntry(
        entry_id="ui-1",
        timestamp="2026-11-28T17:00:01Z",
        run_id="",
        event_key="rf::alert-1",
        provider="web_ui",
        mode="analyst",
        event_type="ui_click",
        tool_name="qRefreshBtn",
        allowed=True,
        reason="[queue-chat] click: Refresh Queue",
        payload={"view": "queue-chat", "element_id": "qRefreshBtn"},
        analyst_id="analyst-1",
        workstation_id="ws-01",
    )
    ui_ocsf = ui_click.to_ocsf()
    _assert_valid_ocsf(ui_ocsf)
    assert ui_ocsf["class_uid"] == 6001
    assert ui_ocsf["web_resources"][0]["name"] == "qRefreshBtn"

    auth_ev = AuditEntry(
        entry_id="auth-1",
        timestamp="2026-11-28T17:00:02Z",
        run_id="",
        event_key="",
        provider="web_api",
        mode="analyst",
        event_type="auth_event",
        tool_name="POST /api/settings/unlock",
        allowed=True,
        reason="Unlocked encrypted settings",
    )
    auth_ocsf = auth_ev.to_ocsf()
    _assert_valid_ocsf(auth_ocsf)
    assert auth_ocsf["class_uid"] == 3002
    assert auth_ocsf["activity_id"] == 1

    rt_ocsf = runtime_log_to_ocsf(
        LogEntry(
            timestamp="17:00:03",
            level="WARNING",
            source="web",
            logger_name="soclens.web",
            message="Test runtime warning",
        ),
        idx=0,
    )
    _assert_valid_ocsf(rt_ocsf)
    assert rt_ocsf["class_uid"] == 6002
    assert rt_ocsf["severity_id"] == 3

    err_ocsf = api_error_to_ocsf(
        {
            "id": "cap-rf",
            "timestamp": "2026-11-28T17:00:04Z",
            "level": "ERROR",
            "event_type": "api_access_denied",
            "service": "recorded_future",
            "module": "watchlists",
            "summary": "403 Forbidden",
            "detail": {"status_code": 403},
            "blocked": True,
        }
    )
    _assert_valid_ocsf(err_ocsf)
    assert err_ocsf["class_uid"] == 6003
    assert err_ocsf["status_id"] == 2

    wire_ocsf = http_wire_to_ocsf(
        {
            "id": "wire-1",
            "timestamp": "2026-11-28T17:00:05Z",
            "service": "splunk_es",
            "method": "POST",
            "path": "/services/notable_update",
            "status_code": 200,
            "duration_ms": 42.5,
        }
    )
    _assert_valid_ocsf(wire_ocsf)
    assert wire_ocsf["class_uid"] == 6003
    assert wire_ocsf["http_request"]["http_method"] == "POST"
    assert wire_ocsf["http_response"]["code"] == 200


def test_storage_migrates_legacy_audit_logs_and_persists_ui_audit_ocsf(tmp_path: Path) -> None:
    db_path = tmp_path / "legacy.db"
    engine = create_engine(f"sqlite:///{db_path}")
    with engine.begin() as conn:
        conn.execute(
            text(
                "CREATE TABLE audit_logs ("
                "entry_id VARCHAR(128) PRIMARY KEY, "
                "timestamp VARCHAR(64) NOT NULL, "
                "created_at FLOAT NOT NULL, "
                "run_id VARCHAR(128) NOT NULL DEFAULT '', "
                "event_key VARCHAR(512) NOT NULL DEFAULT '', "
                "provider VARCHAR(64) NOT NULL DEFAULT '', "
                "mode VARCHAR(64) NOT NULL DEFAULT '', "
                "event_type VARCHAR(64) NOT NULL, "
                "tool_name VARCHAR(128) NOT NULL DEFAULT '', "
                "allowed BOOLEAN, "
                "reason TEXT NOT NULL DEFAULT '', "
                "payload_json TEXT NOT NULL DEFAULT '{}', "
                "analyst_id VARCHAR(128) NOT NULL DEFAULT '', "
                "workstation_id VARCHAR(128) NOT NULL DEFAULT '')"
            )
        )
    engine.dispose()

    mgr = StorageManager(
        DatabaseConfig(
            backend="sqlite",
            sqlite_path=db_path,
            analyst_id="alice",
            workstation_id="soc-ws-1",
        )
    )
    mgr.ensure_schema()
    cols = {c["name"] for c in inspect(mgr.get_engine()).get_columns("audit_logs")}
    assert "ocsf_json" in cols

    store = AuditLogStore(tmp_path / "ai_audit.jsonl", storage=mgr)
    store.append(
        AuditEntry(
            entry_id="ui-db-1",
            timestamp="2026-11-28T17:10:00Z",
            run_id="",
            event_key="s1::threat-9",
            provider="web_ui",
            mode="analyst",
            event_type="ui_click",
            tool_name="cmSubmitBtn",
            allowed=True,
            reason="[closeModalBackdrop] click: Confirm Close",
            payload={"view": "queue-chat", "element_id": "cmSubmitBtn"},
        )
    )
    store.append(
        AuditEntry(
            entry_id="ai-db-1",
            timestamp="2026-11-28T17:10:01Z",
            run_id="run-9",
            event_key="s1::threat-9",
            provider="ollama",
            mode="ask_only",
            event_type="prompt",
            tool_name="",
            allowed=True,
            reason="Check threat",
        )
    )

    with mgr.session() as sess:
        row = sess.execute(
            audit_logs_table.select().where(audit_logs_table.c.entry_id == "ui-db-1")
        ).mappings().first()
        assert row is not None
        assert row["analyst_id"] == "alice"
        assert row["workstation_id"] == "soc-ws-1"
        ocsf_loaded = json.loads(row["ocsf_json"])
        _assert_valid_ocsf(ocsf_loaded)
        assert ocsf_loaded["class_uid"] == 6001

    ui_only = store.query(event_types=UI_AUDIT_EVENT_TYPES, limit=50)
    assert [e.entry_id for e in ui_only] == ["ui-db-1"]
    ai_only = store.query(exclude_event_types=UI_AUDIT_EVENT_TYPES, limit=50)
    assert [e.entry_id for e in ai_only] == ["ai-db-1"]
    mgr.dispose()


def test_web_ui_audit_ingestion_middleware_redaction_and_ocsf_endpoints(tmp_path: Path) -> None:
    app = create_app(workspace_dir=tmp_path, admin_enabled=True, bootstrap_token="ui-audit-tok")
    try:
        hdrs = _auth_headers(app, "ui-audit-tok")

        # 1. Batch UI click + navigation + filter ingestion with secret canary
        batch_payload = {
            "events": [
                {
                    "event_type": "ui_click",
                    "action": "click",
                    "view": "queue-chat",
                    "section": "Unified Security Queue",
                    "element_id": "qRefreshBtn",
                    "button_text": "Refresh Queue",
                    "details": {"Authorization": "Bearer super-secret-ui-canary-999"},
                },
                {
                    "event_type": "ui_navigation",
                    "action": "switch_view",
                    "view": "admin",
                    "element_id": "navAdmin",
                    "button_text": "Admin",
                },
                {
                    "event_type": "ui_filter",
                    "action": "filter_change",
                    "view": "logs",
                    "element_id": "logLevelSelect",
                    "value": "WARNING",
                },
            ]
        }
        st, _h, raw = asyncio.run(
            _call_asgi(
                app,
                "POST",
                "/api/audit/ui",
                headers={**hdrs, "content-type": "application/json"},
                body=json.dumps(batch_payload).encode("utf-8"),
            )
        )
        assert st == 200
        res = json.loads(raw.decode("utf-8"))
        assert res["ok"] is True
        assert res["recorded"] == 3

        # 2. Mutating API action audited automatically by UIAuditMiddleware
        st_ks, _h, _raw = asyncio.run(
            _call_asgi(
                app,
                "POST",
                "/api/ai/kill-switch",
                headers={**hdrs, "content-type": "application/json"},
                body=json.dumps({"active": True}).encode("utf-8"),
            )
        )
        assert st_ks == 200

        # 3. APP_RUNTIME log
        logging.getLogger("soclens.web").info("ui-audit-ocsf-probe")

        # 4. Query forensic logs UI_AUDIT stream + OCSF fields + redaction
        st_f, _h, raw_f = asyncio.run(
            _call_asgi(
                app,
                "GET",
                "/api/logs/forensic",
                query_string="streams=UI_AUDIT&limit=50",
                headers=hdrs,
            )
        )
        assert st_f == 200
        assert "super-secret-ui-canary-999" not in raw_f.decode("utf-8")
        fj = json.loads(raw_f.decode("utf-8"))
        assert fj["stream_counts"]["UI_AUDIT"] >= 4
        for rec in fj["entries"]:
            assert rec["stream"] == "UI_AUDIT"
            _assert_valid_ocsf(rec["ocsf"])
            assert rec["class_uid"] == rec["ocsf"]["class_uid"]

        tool_names = {r["module"] for r in fj["entries"]}
        assert "qRefreshBtn" in tool_names
        assert "navAdmin" in tool_names
        assert "POST /api/ai/kill-switch" in tool_names

        # 5. Export OCSF NDJSON from /api/logs/forensic?format=ocsf
        st_o, hdrs_o, raw_o = asyncio.run(
            _call_asgi(
                app,
                "GET",
                "/api/logs/forensic",
                query_string="format=ocsf&streams=UI_AUDIT,APP_RUNTIME",
                headers=hdrs,
            )
        )
        assert st_o == 200
        assert "application/x-ndjson" in hdrs_o.get("content-type", "")
        ocsf_lines = [json.loads(ln) for ln in raw_o.decode("utf-8").splitlines() if ln.strip()]
        assert len(ocsf_lines) >= 2
        for ocsf_ev in ocsf_lines:
            _assert_valid_ocsf(ocsf_ev)

        # 6. /api/audit?format=ocsf and /api/logs?format=ocsf
        st_a, _h, raw_a = asyncio.run(
            _call_asgi(app, "GET", "/api/audit", query_string="format=ocsf", headers=hdrs)
        )
        assert st_a == 200
        aj = json.loads(raw_a.decode("utf-8"))
        assert aj["ok"] is True and aj["entries"]
        for ev in aj["entries"]:
            _assert_valid_ocsf(ev)

        st_l, _h, raw_l = asyncio.run(
            _call_asgi(app, "GET", "/api/logs", query_string="format=ocsf", headers=hdrs)
        )
        assert st_l == 200
        lj = json.loads(raw_l.decode("utf-8"))
        assert lj["ok"] is True and lj["entries"]
        for ev in lj["entries"]:
            _assert_valid_ocsf(ev)
    finally:
        app.state.runtime.cleanup()


def test_full_llm_audit_written_uncapped_to_local_disk_while_db_keeps_preview(tmp_path: Path) -> None:
    db_path = tmp_path / ".soclens_cache" / "soclens.db"
    mgr = StorageManager(DatabaseConfig(backend="sqlite", sqlite_path=db_path))
    mgr.ensure_schema()

    store = AuditLogStore(tmp_path / ".soclens_cache" / "ai_audit.jsonl", storage=mgr)
    long_content = ("A" * 2500) + " Bearer secret-full-llm-canary-777 " + ("B" * 500)

    store.append(
        AuditEntry(
            entry_id="db-llm-1",
            timestamp="2026-11-28T18:40:00Z",
            run_id="run-full-1",
            event_key="freeform_chat::t-1",
            provider="gemini",
            mode="full_investigation",
            event_type="llm_response",
            allowed=True,
            reason="Turn 1 response received.",
            payload={"turn": 1, "content_preview": long_content[:2000], "done": True},
        )
    )
    store.append_full_llm(
        AuditEntry(
            entry_id="full-llm-1",
            timestamp="2026-11-28T18:40:00Z",
            run_id="run-full-1",
            event_key="freeform_chat::t-1",
            provider="gemini",
            mode="full_investigation",
            event_type="llm_response",
            allowed=True,
            reason="Turn 1 response received.",
            payload={"turn": 1, "content": long_content, "done": True},
        )
    )

    # DB keeps standard 2000-char preview
    db_entries = store.query(run_id="run-full-1", limit=10)
    assert len(db_entries) == 1
    assert len(db_entries[0].payload["content_preview"]) == 2000

    # Local disk full LLM audit has uncapped response + OCSF + secret redaction
    full_path = store.full_llm_path
    assert full_path == tmp_path / "logs" / "llm_full_audit.jsonl"
    assert full_path.is_file()
    raw_disk = full_path.read_text(encoding="utf-8")
    assert "secret-full-llm-canary-777" not in raw_disk
    rec = json.loads(raw_disk.splitlines()[-1])
    assert len(rec["payload"]["content"]) > 2900
    assert "B" * 500 in rec["payload"]["content"]
    _assert_valid_ocsf(rec["ocsf"])
    mgr.dispose()


def test_readable_markdown_ai_response_logs_written_without_db_writes(tmp_path: Path) -> None:
    from soclens.agent.audit import append_standalone_llm_transcript
    from soclens.storage_repos import DatabaseConfig, StorageManager

    db_path = tmp_path / "soclens_readable.db"
    mgr = StorageManager(DatabaseConfig(backend="sqlite", sqlite_path=db_path))
    mgr.ensure_schema()
    store = AuditLogStore(path=tmp_path / ".soclens_cache" / "ai_audit.jsonl", storage=mgr)

    store.append_full_llm(
        AuditEntry(
            entry_id="",
            timestamp="2026-12-01T15:00:00Z",
            run_id="run-md-1",
            event_key="notable-md-1",
            provider="copilot_directline",
            mode="full_investigation",
            event_type="prompt",
            allowed=True,
            reason="Turn 1 prompt",
            payload={
                "turn": 1,
                "model": "Copilot Studio Agent",
                "system_prompt": "Follow SOC rules.",
                "messages": [{"role": "user", "content": "Authorization: Bearer secret-md-tok-999\nAnalyze host01"}],
            },
        )
    )
    store.append_full_llm(
        AuditEntry(
            entry_id="",
            timestamp="2026-12-01T15:00:02Z",
            run_id="run-md-1",
            event_key="notable-md-1",
            provider="copilot_directline",
            mode="full_investigation",
            event_type="llm_response",
            allowed=True,
            reason="Turn 1 response",
            payload={
                "turn": 1,
                "model": "Copilot Studio Agent",
                "conversation_id": "conv-md-1",
                "thinking": "Write the script to a file instead.",
                "activity_summary": ["typing:informative", "message:final"],
                "content": "### Verdict\nTrue Positive on `host01`.\nAuthorization: Bearer secret-md-tok-999",
                "done": True,
            },
        )
    )

    # Zero DB rows written when calling append_full_llm
    assert store.query(run_id="run-md-1", limit=10) == []

    latest_md = store.latest_response_path
    daily_md = store.readable_llm_dir / "2026-12-01.md"
    assert latest_md == tmp_path / "logs" / "ai_responses" / "latest.md"
    assert latest_md.is_file()
    assert daily_md.is_file()

    latest_text = latest_md.read_text(encoding="utf-8")
    assert "# Latest SOCLens AI Response" in latest_text
    assert "### Thinking / Sandbox Intermediate Steps" in latest_text
    assert "### Final Response" in latest_text
    assert "### Verdict\nTrue Positive on `host01`." in latest_text
    assert "secret-md-tok-999" not in latest_text

    standalone_latest = append_standalone_llm_transcript(
        provider="copilot_directline",
        model="Copilot Studio Agent",
        system_prompt="Be concise.",
        messages=[{"role": "user", "content": "Ping"}],
        response={"content": "Pong", "conversation_id": "c-standalone", "done": True},
        log_dir=tmp_path / "logs" / "ai_responses",
    )
    assert standalone_latest == latest_md
    assert "Pong" in latest_md.read_text(encoding="utf-8")
    mgr.dispose()

