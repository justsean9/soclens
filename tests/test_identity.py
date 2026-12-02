"""Tests for multi-user analyst identity, Free-Form isolation/sharing, and Queue multi-chat."""

from __future__ import annotations

import asyncio
import json
import shutil
import sqlite3
import subprocess
import time
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy.dialects import mysql, postgresql, sqlite
from sqlalchemy.schema import CreateTable

import soclens.platform.identity as identity_mod
from soclens.agent.orchestrator import ChatTurnResult, InvestigationResult
from soclens.core_config.settings import get_profile_settings, set_session_overrides
from soclens.platform.identity import (
    analyst_ids_match,
    detect_system_analyst_identity,
    normalize_analyst_id,
    resolve_analyst_identity,
)
from soclens.storage_repos import (
    DatabaseConfig,
    StorageManager,
    alert_snapshots_table,
    audit_logs_table,
    chat_live_states_table,
    event_ai_panels_table,
    freeform_messages_table,
    freeform_threads_table,
    queue_item_chats_table,
    user_profiles_table,
)
from soclens.web import create_app
from tests.test_web_server import _auth_headers, _call_asgi

STATIC_DIR = Path(__file__).resolve().parent.parent / "soclens" / "web" / "static"


def test_identity_windows_ad_detection_non_windows_fallback_and_overrides(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("SOCLENS_ANALYST_ID", raising=False)
    monkeypatch.setenv("USERDNSDOMAIN", "corp.example.com")
    monkeypatch.setenv("USERDOMAIN", "CORP")
    monkeypatch.setenv("USERNAME", "jsmith")
    monkeypatch.setenv("COMPUTERNAME", "SOC-WS01")
    monkeypatch.setattr(identity_mod.sys, "platform", "win32")

    # 1. Windows AD SAM name detected via Win32 API
    monkeypatch.setattr(identity_mod, "_detect_win32_sam_name", lambda: r"CORP\JSmith")
    disp_ad, is_ad, src_ad = detect_system_analyst_identity()
    assert disp_ad == r"CORP\JSmith"
    assert is_ad is True
    assert src_ad == "windows_ad"

    resolved_ad = resolve_analyst_identity()
    assert resolved_ad["analyst_id"] == r"CORP\JSmith"
    assert resolved_ad["canonical_id"] == r"corp\jsmith"
    assert resolved_ad["is_windows_ad"] is True
    assert resolved_ad["needs_manual_config"] is False

    # 2. Windows AD fallback via env vars when Win32 call unavailable
    monkeypatch.setattr(identity_mod, "_detect_win32_sam_name", lambda: None)
    disp_env, is_env_ad, src_env = detect_system_analyst_identity()
    assert disp_env == r"CORP\jsmith"
    assert is_env_ad is True
    assert src_env == "windows_ad"

    # 3. Standalone Windows workstation (USERDOMAIN == COMPUTERNAME, no USERDNSDOMAIN)
    monkeypatch.setenv("USERDNSDOMAIN", "")
    monkeypatch.setenv("USERDOMAIN", "SOC-WS01")
    disp_loc, is_loc_ad, src_loc = detect_system_analyst_identity()
    assert disp_loc == r"SOC-WS01\jsmith"
    assert is_loc_ad is False
    assert src_loc == "windows_local"

    # 4. Non-Windows (Linux/macOS) falls back to OS user and flags manual config
    monkeypatch.setattr(identity_mod.sys, "platform", "linux")
    monkeypatch.setattr(identity_mod, "_safe_os_user", lambda: "devuser")
    disp_nix, is_nix_ad, src_nix = detect_system_analyst_identity()
    assert disp_nix == "devuser"
    assert is_nix_ad is False
    assert src_nix == "os_user"

    resolved_nix = resolve_analyst_identity()
    assert resolved_nix["analyst_id"] == "devuser"
    assert resolved_nix["needs_manual_config"] is True

    # 5. Explicit SOCLENS_ANALYST_ID / settings override marks manual setup complete
    monkeypatch.setenv("SOCLENS_ANALYST_ID", "jane.analyst")
    resolved_set = resolve_analyst_identity()
    assert resolved_set["analyst_id"] == "jane.analyst"
    assert resolved_set["needs_manual_config"] is False

    assert normalize_analyst_id(r" CORP\JSmith ") == r"corp\jsmith"
    assert analyst_ids_match(r"CORP\JSmith", r"corp\jsmith") is True
    assert analyst_ids_match(r"CORP\JSmith", r"CORP\other") is False


def test_storage_multiuser_freeform_isolation_share_and_owner_only_unshare(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "shared_postgres_sim.db"
    st_alice = StorageManager(
        DatabaseConfig(sqlite_path=db_path, analyst_id=r"CORP\Alice", workstation_id="ws-a")
    )
    st_bob = StorageManager(
        DatabaseConfig(sqlite_path=db_path, analyst_id=r"CORP\Bob", workstation_id="ws-b")
    )
    st_alice.ensure_schema()

    priv = st_alice.create_freeform_thread(
        title="Alice Private Hunt",
        owner_id=r"CORP\Alice",
        owner_workstation="ws-a",
        is_shared=False,
    )
    st_alice.append_freeform_message(
        priv["id"], role="user", author_id=r"CORP\Alice", content="Check 198.51.100.7"
    )
    assert priv["owner_id"] == r"CORP\Alice"
    assert priv["is_shared"] is False

    # Bob cannot list, read, edit, share, or delete Alice's private thread
    assert st_bob.list_freeform_threads(viewer_id=r"CORP\Bob") == []
    with pytest.raises(PermissionError):
        st_bob.get_freeform_thread(priv["id"], viewer_id=r"CORP\Bob", enforce_access=True)
    with pytest.raises(PermissionError):
        st_bob.update_freeform_thread(
            priv["id"], is_shared=True, actor_id=r"CORP\Bob", enforce_ownership=True
        )
    with pytest.raises(PermissionError):
        st_bob.delete_freeform_thread(priv["id"], actor_id=r"CORP\Bob", enforce_ownership=True)

    # Original owner Alice (case-insensitive AD match) shares thread with everyone
    shared = st_alice.update_freeform_thread(
        priv["id"], is_shared=True, actor_id=r"corp\alice", enforce_ownership=True
    )
    assert shared is not None
    assert shared["is_shared"] is True
    assert shared["shared_at"]

    # Bob now sees the shared thread, can read it, can collaborate, but CANNOT unshare or delete it
    bob_list = st_bob.list_freeform_threads(viewer_id=r"CORP\Bob")
    assert len(bob_list) == 1
    assert bob_list[0]["id"] == priv["id"]
    assert bob_list[0]["is_owner"] is False
    assert bob_list[0]["can_unshare"] is False
    assert bob_list[0]["can_delete"] is False

    assert st_bob.list_freeform_threads(viewer_id=r"CORP\Bob", scope="mine") == []
    assert len(st_bob.list_freeform_threads(viewer_id=r"CORP\Bob", scope="shared")) == 1

    bob_read = st_bob.get_freeform_thread(priv["id"], viewer_id=r"CORP\Bob", enforce_access=True)
    assert bob_read is not None
    assert bob_read["is_owner"] is False
    assert bob_read["can_unshare"] is False

    st_bob.append_freeform_message(
        priv["id"], role="user", author_id=r"CORP\Bob", content="Checked DNS too"
    )
    bob_after = st_bob.get_freeform_thread(priv["id"], viewer_id=r"CORP\Bob", enforce_access=True)
    assert bob_after is not None
    assert [m["author_id"] for m in bob_after["messages"]] == [r"CORP\Alice", r"CORP\Bob"]

    with pytest.raises(PermissionError):
        st_bob.update_freeform_thread(
            priv["id"], is_shared=False, actor_id=r"CORP\Bob", enforce_ownership=True
        )
    with pytest.raises(PermissionError):
        st_bob.delete_freeform_thread(priv["id"], actor_id=r"CORP\Bob", enforce_ownership=True)

    # Alice still retains capability to unshare it
    unshared = st_alice.update_freeform_thread(
        priv["id"], is_shared=False, actor_id=r"CORP\Alice", enforce_ownership=True
    )
    assert unshared is not None
    assert unshared["is_shared"] is False
    assert st_bob.list_freeform_threads(viewer_id=r"CORP\Bob") == []


def test_web_multiuser_freeform_isolation_identity_api_and_queue_multichat(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "team_shared.db"
    st_a = StorageManager(
        DatabaseConfig(sqlite_path=db_path, analyst_id="alice", workstation_id="ws-alice")
    )
    st_b = StorageManager(
        DatabaseConfig(sqlite_path=db_path, analyst_id="bob", workstation_id="ws-bob")
    )
    st_a.ensure_schema()

    ws_a = tmp_path / "ws_a"
    ws_b = tmp_path / "ws_b"
    ws_a.mkdir()
    ws_b.mkdir()

    app_a = create_app(workspace_dir=ws_a, bootstrap_token="tok-a", session_state={"storage": st_a})
    app_b = create_app(workspace_dir=ws_b, bootstrap_token="tok-b", session_state={"storage": st_b})

    investigate_history_log: list[dict[str, Any]] = []

    def _make_fake_investigate(who: str):
        def _fake_investigate(
            *,
            event_key: str,
            event_context: str,
            mode: str,
            question: str = "",
            history: Any = None,
            **kwargs: Any,
        ) -> InvestigationResult:
            investigate_history_log.append(
                {
                    "who": who,
                    "event_key": event_key,
                    "question": question,
                    "history": list(history or []),
                }
            )
            return InvestigationResult(
                run_id=f"run-{who}-{len(investigate_history_log)}",
                event_key=event_key,
                mode=mode,
                provider="gemini",
                model="gemini-3-flash-preview",
                question=question,
                answer_markdown=f"Verified by {who}: **Suspicious** — {question or 'auto triage'}.",
                tool_calls=[],
                blocked_actions=[],
                status="completed",
                error=None,
                timestamp="2026-11-28T15:00:00Z",
                matched_findings=[],
            )

        return _fake_investigate

    def _fake_chat_a(**kwargs: Any) -> ChatTurnResult:
        return ChatTurnResult(
            run_id="chat-run-a",
            session_id=str(kwargs.get("session_id") or "s-1"),
            provider="gemini",
            model="gemini-3-flash-preview",
            content="Alice hunt summary",
            tool_calls=[],
            blocked_actions=[],
            status="completed",
            error=None,
            timestamp="2026-11-28T15:01:00Z",
            done=True,
        )

    app_a.state.runtime.ai_orchestrator.investigate = _make_fake_investigate("alice")  # type: ignore[method-assign]
    app_b.state.runtime.ai_orchestrator.investigate = _make_fake_investigate("bob")  # type: ignore[method-assign]
    app_a.state.runtime.ai_orchestrator.chat = _fake_chat_a  # type: ignore[method-assign]

    try:
        hdr_a = _auth_headers(app_a, "tok-a")
        hdr_b = _auth_headers(app_b, "tok-b")

        # 1. Identity reported in /api/status and /api/identity
        st_res = asyncio.run(_call_asgi(app_a, "GET", "/api/status", headers=hdr_a))
        assert st_res.status == 200
        assert st_res.json()["analyst_id"] == "alice"

        id_b = asyncio.run(_call_asgi(app_b, "GET", "/api/identity", headers=hdr_b))
        assert id_b.status == 200
        assert id_b.json()["analyst_id"] == "bob"

        # 2. Alice creates private Free-Form chat & streams message
        c_res = asyncio.run(
            _call_asgi(
                app_a,
                "POST",
                "/api/ai/threads",
                json_body={"title": "Alice Secret Threat Hunt"},
                headers=hdr_a,
            )
        )
        assert c_res.status == 200
        thread = c_res.json()["thread"]
        tid = thread["id"]
        assert thread["owner_id"] == "alice"
        assert thread["is_shared"] is False

        stream_a = asyncio.run(
            _call_asgi(
                app_a,
                "POST",
                "/api/ai/chat/stream",
                json_body={"prompt": "Sweep 203.0.113.42", "thread_id": tid, "session_id": tid},
                headers=hdr_a,
            )
        )
        assert stream_a.status == 200

        # Bob is completely isolated from Alice's private thread
        list_b = asyncio.run(_call_asgi(app_b, "GET", "/api/ai/threads", headers=hdr_b))
        assert list_b.status == 200
        assert list_b.json()["threads"] == []

        assert (
            asyncio.run(_call_asgi(app_b, "GET", f"/api/ai/threads/{tid}", headers=hdr_b)).status
            == 403
        )
        assert (
            asyncio.run(
                _call_asgi(
                    app_b,
                    "POST",
                    "/api/ai/chat/stream",
                    json_body={"prompt": "Hijack?", "thread_id": tid},
                    headers=hdr_b,
                )
            ).status
            == 403
        )
        assert (
            asyncio.run(_call_asgi(app_b, "DELETE", f"/api/ai/threads/{tid}", headers=hdr_b)).status
            == 403
        )

        # 3. Alice shares thread -> Bob can see & read it, cannot unshare or delete it
        sh_res = asyncio.run(
            _call_asgi(
                app_a,
                "PATCH",
                f"/api/ai/threads/{tid}",
                json_body={"is_shared": True},
                headers=hdr_a,
            )
        )
        assert sh_res.status == 200
        assert sh_res.json()["thread"]["is_shared"] is True

        list_b2 = asyncio.run(_call_asgi(app_b, "GET", "/api/ai/threads", headers=hdr_b))
        assert len(list_b2.json()["threads"]) == 1
        assert list_b2.json()["threads"][0]["is_owner"] is False
        assert list_b2.json()["threads"][0]["can_unshare"] is False

        bob_unshare = asyncio.run(
            _call_asgi(
                app_b,
                "PATCH",
                f"/api/ai/threads/{tid}",
                json_body={"is_shared": False},
                headers=hdr_b,
            )
        )
        assert bob_unshare.status == 403

        # Owner Alice unshares -> hidden from Bob again
        un_res = asyncio.run(
            _call_asgi(
                app_a,
                "PATCH",
                f"/api/ai/threads/{tid}",
                json_body={"is_shared": False},
                headers=hdr_a,
            )
        )
        assert un_res.status == 200
        assert un_res.json()["thread"]["is_shared"] is False
        assert (
            asyncio.run(_call_asgi(app_b, "GET", f"/api/ai/threads/{tid}", headers=hdr_b)).status
            == 403
        )

        # 4. Unified Shared Queue Chat with MULTIPLE chats per queue item
        ev_key = "splunk_es::default::notable-777"
        inv_def = asyncio.run(
            _call_asgi(
                app_a,
                "POST",
                "/api/ai/investigate",
                json_body={
                    "event_key": ev_key,
                    "event_context": "Notable 777 context",
                    "mode": "full_investigation",
                    "question": "Initial triage in default chat",
                },
                headers=hdr_a,
            )
        )
        assert inv_def.status == 200
        assert inv_def.json()["result"]["chat_id"] == "default"
        assert inv_def.json()["result"]["analyst_id"] == "alice"

        # Alice creates a 2nd chat tab on the SAME queue item
        new_chat = asyncio.run(
            _call_asgi(
                app_a,
                "POST",
                "/api/queue/chats",
                json_body={"event_key": ev_key, "title": "Malware Forensics"},
                headers=hdr_a,
            )
        )
        assert new_chat.status == 200
        chat2_id = new_chat.json()["chat"]["chat_id"]
        assert new_chat.json()["chat"]["title"] == "Malware Forensics"

        # Bob asks a question in Chat #2, then asks a follow-up (gets Chat #2 history only)
        inv_c2_1 = asyncio.run(
            _call_asgi(
                app_b,
                "POST",
                "/api/ai/investigate",
                json_body={
                    "event_key": ev_key,
                    "chat_id": chat2_id,
                    "event_context": "Notable 777 context",
                    "mode": "full_investigation",
                    "question": "Check child processes",
                },
                headers=hdr_b,
            )
        )
        assert inv_c2_1.status == 200
        assert inv_c2_1.json()["result"]["chat_id"] == chat2_id
        assert inv_c2_1.json()["result"]["analyst_id"] == "bob"
        assert investigate_history_log[-1]["history"] == []  # Isolated from Main Triage Chat!

        inv_c2_2 = asyncio.run(
            _call_asgi(
                app_a,
                "POST",
                "/api/ai/investigate",
                json_body={
                    "event_key": ev_key,
                    "chat_id": chat2_id,
                    "event_context": "Notable 777 context",
                    "mode": "ask_only",
                    "question": "Summarize parent-child tree",
                },
                headers=hdr_a,
            )
        )
        assert inv_c2_2.status == 200
        last_hist = investigate_history_log[-1]["history"]
        assert len(last_hist) == 2
        assert last_hist[0]["content"] == "Check child processes"
        assert "Verified by bob" in last_hist[1]["content"]

        # Both analysts see unified chat tabs & panels on the queue item
        panels_b = asyncio.run(
            _call_asgi(
                app_b,
                "GET",
                "/api/ai/panels",
                query_string=f"event_key={ev_key}",
                headers=hdr_b,
            )
        )
        assert panels_b.status == 200
        pb = panels_b.json()
        assert len(pb["panels"]) == 3
        chat_titles = {c["title"] for c in pb["chats"]}
        assert {"Main Triage Chat", "Malware Forensics"}.issubset(chat_titles)

        # Rename & delete secondary chat tab
        ren_res = asyncio.run(
            _call_asgi(
                app_b,
                "PATCH",
                f"/api/queue/chats/{chat2_id}",
                json_body={"event_key": ev_key, "title": "Process Tree Deep Dive"},
                headers=hdr_b,
            )
        )
        assert ren_res.status == 200
        assert ren_res.json()["chat"]["title"] == "Process Tree Deep Dive"

        del_chat = asyncio.run(
            _call_asgi(
                app_a,
                "DELETE",
                f"/api/queue/chats/{chat2_id}",
                query_string=f"event_key={ev_key}",
                headers=hdr_a,
            )
        )
        assert del_chat.status == 200
        panels_after = asyncio.run(
            _call_asgi(
                app_b,
                "GET",
                "/api/ai/panels",
                query_string=f"event_key={ev_key}",
                headers=hdr_b,
            )
        ).json()
        assert len(panels_after["panels"]) == 1
        assert panels_after["panels"][0]["chat_id"] in ("", "default")

        # 5. Analyst identity update via POST /api/identity persists and supports reset
        upd_id = asyncio.run(
            _call_asgi(
                app_b,
                "POST",
                "/api/identity",
                json_body={"analyst_id": "charlie.soc", "persist": True},
                headers=hdr_b,
            )
        )
        assert upd_id.status == 200
        assert upd_id.json()["analyst_id"] == "charlie.soc"
        assert get_profile_settings().get("analyst_id") == "charlie.soc"

        rst_id = asyncio.run(
            _call_asgi(
                app_b,
                "POST",
                "/api/identity",
                json_body={"reset": True, "persist": True},
                headers=hdr_b,
            )
        )
        assert rst_id.status == 200
        assert not get_profile_settings().get("analyst_id")
    finally:
        set_session_overrides({"analyst_id": None}, vault_hydrated=False)
        app_a.state.runtime.cleanup()
        app_b.state.runtime.cleanup()


def test_multiuser_ddl_postgresql_mysql_sqlite_and_legacy_column_migration(
    tmp_path: Path,
) -> None:
    for tbl in (
        alert_snapshots_table,
        audit_logs_table,
        queue_item_chats_table,
        chat_live_states_table,
        event_ai_panels_table,
        freeform_threads_table,
        freeform_messages_table,
        user_profiles_table,
    ):
        for dl in (sqlite.dialect(), postgresql.dialect(), mysql.dialect()):
            compiled = str(CreateTable(tbl).compile(dialect=dl))
            assert "CREATE TABLE" in compiled
            if tbl is user_profiles_table:
                assert "rf_user VARCHAR(255) DEFAULT '' NOT NULL" in compiled or (
                    "rf_user" in compiled and "DEFAULT ''" in compiled
                )

    # Build a legacy SQLite schema lacking multi-user, profile_name & queue-chat columns/tables
    legacy_db = tmp_path / "legacy_pre_multiuser.db"
    conn = sqlite3.connect(legacy_db)
    conn.executescript(
        """
        CREATE TABLE alert_snapshots (
            source VARCHAR(64) PRIMARY KEY,
            timeframe VARCHAR(64) NOT NULL DEFAULT 'last_24h',
            fetched_at FLOAT NOT NULL,
            meta_json TEXT NOT NULL DEFAULT '{}',
            items_json TEXT NOT NULL DEFAULT '[]',
            updated_at FLOAT NOT NULL
        );
        CREATE TABLE event_ai_panels (
            entry_id TEXT PRIMARY KEY,
            event_key TEXT NOT NULL,
            run_id TEXT NOT NULL,
            panel_timestamp TEXT NOT NULL,
            mode TEXT NOT NULL,
            provider TEXT NOT NULL,
            model TEXT NOT NULL,
            question TEXT NOT NULL,
            answer_markdown TEXT NOT NULL,
            tool_calls_json TEXT NOT NULL,
            blocked_actions_json TEXT NOT NULL,
            status TEXT NOT NULL,
            auto_triggered BOOLEAN NOT NULL,
            error TEXT,
            created_at TEXT NOT NULL
        );
        CREATE TABLE freeform_threads (
            id TEXT PRIMARY KEY,
            title TEXT NOT NULL,
            subtitle TEXT NOT NULL,
            profile_name TEXT NOT NULL,
            pinned BOOLEAN NOT NULL,
            provider TEXT NOT NULL,
            model TEXT NOT NULL,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );
        CREATE TABLE freeform_messages (
            id TEXT PRIMARY KEY,
            thread_id TEXT NOT NULL,
            role TEXT NOT NULL,
            content TEXT NOT NULL,
            thinking_steps_json TEXT NOT NULL,
            tool_calls_json TEXT NOT NULL,
            matched_findings_json TEXT NOT NULL,
            short_note TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        INSERT INTO freeform_threads
        VALUES ('t-old', 'Legacy Thread', '', 'default', 0, '', '', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z');
        """
    )
    conn.commit()
    conn.close()

    migrated = StorageManager(
        DatabaseConfig(sqlite_path=legacy_db, analyst_id="local.analyst")
    )
    migrated.ensure_schema()

    threads = migrated.list_freeform_threads(viewer_id="local.analyst")
    assert len(threads) == 1
    assert threads[0]["owner_id"] == "local.analyst"
    assert threads[0]["is_shared"] is False

    c = migrated.create_queue_item_chat("ev-old", title="Second Opinion", created_by="local.analyst")
    assert c["title"] == "Second Opinion"
    assert len(migrated.list_queue_item_chats("ev-old")) == 1

    verify_conn = sqlite3.connect(legacy_db)
    snap_pk = {
        row[1]
        for row in verify_conn.execute("PRAGMA table_info(alert_snapshots)").fetchall()
        if int(row[5] or 0) > 0
    }
    ep_cols = {
        row[1] for row in verify_conn.execute("PRAGMA table_info(event_ai_panels)").fetchall()
    }
    verify_conn.close()
    assert snap_pk == {"profile_name", "source"}
    assert "profile_name" in ep_cols
    migrated.dispose()


def test_live_collaborative_presence_streaming_and_cross_instance_db_sync(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "live_collab.db"
    st_a = StorageManager(
        DatabaseConfig(sqlite_path=db_path, analyst_id="alice", workstation_id="ws-alice")
    )
    st_b = StorageManager(
        DatabaseConfig(sqlite_path=db_path, analyst_id="bob", workstation_id="ws-bob")
    )
    st_a.ensure_schema()

    ws_a = tmp_path / "ws_live_a"
    ws_b = tmp_path / "ws_live_b"
    ws_a.mkdir()
    ws_b.mkdir()

    app_a = create_app(workspace_dir=ws_a, bootstrap_token="tok-la", session_state={"storage": st_a})
    app_b = create_app(workspace_dir=ws_b, bootstrap_token="tok-lb", session_state={"storage": st_b})

    midflight_ff_states: list[dict[str, Any]] = []
    midflight_q_states: list[dict[str, Any]] = []

    def _fake_stream_chat(**kwargs: Any) -> ChatTurnResult:
        th_cb = kwargs.get("thinking_callback")
        if callable(th_cb):
            th_cb("Analyzing shared ")
            first_think_snap = st_b.list_live_chat_states(
                scope_type="freeform", scope_id=str(kwargs.get("session_id") or "")
            )
            assert any(
                s["kind"] == "stream"
                and s["payload"].get("thinking") == ["Analyzing shared"]
                for s in first_think_snap
            )
            th_cb("IOC indicators ")
        cb = kwargs.get("stream_callback")
        if callable(cb):
            cb("Inspecting shared IOC ")
        # Instance B reads Instance A's live streaming thinking + tokens directly from shared DB mid-flight!
        midflight_ff_states.extend(
            st_b.list_live_chat_states(scope_type="freeform", scope_id=str(kwargs.get("session_id") or ""))
        )
        return ChatTurnResult(
            run_id="live-chat-1",
            session_id=str(kwargs.get("session_id") or "s-1"),
            provider="gemini",
            model="gemini-3-flash-preview",
            content="Inspecting shared IOC complete.",
            tool_calls=[],
            blocked_actions=[],
            status="completed",
            error=None,
            timestamp="2026-11-28T18:30:00Z",
            done=True,
        )

    def _fake_live_investigate(**kwargs: Any) -> InvestigationResult:
        th_cb = kwargs.get("thinking_callback")
        if callable(th_cb):
            th_cb("Correlating queue IOC ")
        cb = kwargs.get("stream_callback")
        if callable(cb):
            cb("Running live triage step ")
        midflight_q_states.extend(
            st_b.list_live_chat_states(scope_type="queue", scope_id=str(kwargs.get("event_key") or ""), sub_id="default")
        )
        return InvestigationResult(
            run_id="live-q-1",
            event_key=str(kwargs.get("event_key") or ""),
            mode=str(kwargs.get("mode") or "full_investigation"),
            provider="gemini",
            model="gemini-3-flash-preview",
            question=str(kwargs.get("question") or ""),
            answer_markdown="Live queue triage complete.",
            tool_calls=[],
            blocked_actions=[],
            status="completed",
            error=None,
            timestamp="2026-11-28T18:31:00Z",
            matched_findings=[],
        )

    app_a.state.runtime.ai_orchestrator.chat = _fake_stream_chat  # type: ignore[method-assign]
    app_a.state.runtime.ai_orchestrator.investigate = _fake_live_investigate  # type: ignore[method-assign]

    try:
        hdr_a = _auth_headers(app_a, "tok-la")
        hdr_b = _auth_headers(app_b, "tok-lb")

        # 1. Alice creates a shared chat & private chat
        priv_tid = asyncio.run(
            _call_asgi(
                app_a,
                "POST",
                "/api/ai/threads",
                json_body={"title": "Alice Private"},
                headers=hdr_a,
            )
        ).json()["thread"]["id"]
        shared_tid = asyncio.run(
            _call_asgi(
                app_a,
                "POST",
                "/api/ai/threads",
                json_body={"title": "Live Shared Threat Hunt", "is_shared": True},
                headers=hdr_a,
            )
        ).json()["thread"]["id"]

        # Bob cannot view or emit presence on Alice's private thread
        assert (
            asyncio.run(
                _call_asgi(
                    app_b,
                    "POST",
                    "/api/chat/presence",
                    json_body={"scope_type": "freeform", "scope_id": priv_tid, "typing": True},
                    headers=hdr_b,
                )
            ).status
            == 403
        )

        # 2. Alice emits live typing presence on shared thread -> Bob fetches it via GET /api/chat/presence
        pres_on = asyncio.run(
            _call_asgi(
                app_a,
                "POST",
                "/api/chat/presence",
                json_body={
                    "scope_type": "freeform",
                    "scope_id": shared_tid,
                    "client_id": "tab-alice-1",
                    "typing": True,
                },
                headers=hdr_a,
            )
        )
        assert pres_on.status == 200
        assert len(pres_on.json()["states"]) == 1

        pres_b = asyncio.run(
            _call_asgi(
                app_b,
                "GET",
                "/api/chat/presence",
                query_string=f"scope_type=freeform&scope_id={shared_tid}",
                headers=hdr_b,
            )
        )
        assert pres_b.status == 200
        assert len(pres_b.json()["states"]) == 1
        assert pres_b.json()["states"][0]["actor_id"] == "alice"
        assert pres_b.json()["states"][0]["kind"] == "typing"

        # 3. Watermark privacy: Bob sees shared_tid, not priv_tid
        wm_b = st_b.get_live_sync_watermark(viewer_id="bob")
        assert shared_tid in wm_b["threads"]
        assert priv_tid not in wm_b["threads"]

        # 4. Streaming chat & Queue investigate publish live mid-flight tokens to shared DB, then clear cleanly
        s_res = asyncio.run(
            _call_asgi(
                app_a,
                "POST",
                "/api/ai/chat/stream",
                json_body={
                    "prompt": "Check IOC",
                    "thread_id": shared_tid,
                    "session_id": shared_tid,
                    "client_id": "tab-alice-1",
                },
                headers=hdr_a,
            )
        )
        assert s_res.status == 200
        assert any(
            s["kind"] == "stream"
            and "Inspecting shared IOC" in s["payload"].get("content", "")
            and s["payload"].get("thinking") == ["Analyzing shared IOC indicators"]
            for s in midflight_ff_states
        )
        assert st_b.list_live_chat_states(scope_type="freeform", scope_id=shared_tid) == []
        synced_thread = st_b.get_freeform_thread(shared_tid, viewer_id="bob")
        assert synced_thread is not None
        assert synced_thread["messages"][-1]["thinking_steps"] == [
            "Analyzing shared IOC indicators"
        ]

        ev_key = "splunk_es::default::live-900"
        q_res = asyncio.run(
            _call_asgi(
                app_a,
                "POST",
                "/api/ai/investigate",
                json_body={
                    "event_key": ev_key,
                    "chat_id": "default",
                    "client_id": "tab-alice-1",
                    "event_context": "ctx",
                    "mode": "full_investigation",
                    "question": "Live test",
                },
                headers=hdr_a,
            )
        )
        assert q_res.status == 200
        assert any(
            s["kind"] == "stream"
            and "Running live triage step" in s["payload"].get("content", "")
            and any("Correlating queue IOC" in t for t in s["payload"].get("thinking", []))
            for s in midflight_q_states
        )
        assert st_b.list_live_chat_states(scope_type="queue", scope_id=ev_key) == []

        # Queue initial presence stream start & cross-instance Queue triage watcher sync
        q_pres = asyncio.run(
            _call_asgi(
                app_a,
                "POST",
                "/api/chat/presence",
                json_body={
                    "scope_type": "queue",
                    "scope_id": ev_key,
                    "sub_id": "default",
                    "client_id": "tab-alice-1",
                    "kind": "stream",
                    "typing": True,
                    "question": "Follow up question in queue chat",
                    "mode": "full_investigation",
                },
                headers=hdr_a,
            )
        )
        assert q_pres.status == 200
        q_states_b = asyncio.run(
            _call_asgi(
                app_b,
                "GET",
                "/api/chat/presence",
                query_string=f"scope_type=queue&scope_id={ev_key}&sub_id=default",
                headers=hdr_b,
            )
        )
        assert q_states_b.status == 200
        assert len(q_states_b.json()["states"]) == 1
        assert q_states_b.json()["states"][0]["kind"] == "stream"
        assert (
            q_states_b.json()["states"][0]["payload"]["question"]
            == "Follow up question in queue chat"
        )
        # Clear before watcher step
        st_a.clear_live_chat_state(scope_type="queue", scope_id=ev_key, sub_id="default")

        # 5. Cross-instance DB change watcher automatically pushes SSE events to App B when App A writes to DB
        async def _verify_cross_instance_sse() -> None:
            rt_b = app_b.state.runtime
            sub = rt_b.sse_bus.subscribe()
            try:
                # Let watcher establish baseline snapshot first
                await asyncio.sleep(1.2)
                while not sub.queue.empty():
                    sub.queue.get_nowait()

                # Instance A writes message + typing directly to shared DB (simulating another laptop!)
                st_a.append_freeform_message(
                    shared_tid, role="user", author_id="alice", content="Hello from Laptop A!"
                )
                st_a.upsert_live_chat_state(
                    scope_type="freeform",
                    scope_id=shared_tid,
                    actor_id="alice",
                    client_id="laptop-a",
                    kind="typing",
                    payload={"status": "typing"},
                    ttl_seconds=15.0,
                )

                seen_types: set[str] = set()
                deadline = asyncio.get_running_loop().time() + 4.5
                while asyncio.get_running_loop().time() < deadline and not {
                    "freeform_thread_updated",
                    "chat_live_state",
                }.issubset(seen_types):
                    rem = max(0.1, deadline - asyncio.get_running_loop().time())
                    item = await asyncio.wait_for(sub.queue.get(), timeout=rem)
                    if item is None:
                        break
                    ev_type, ev_data = item
                    if ev_type == "freeform_thread_updated" and ev_data.get("thread_id") == shared_tid:
                        seen_types.add(ev_type)
                    elif ev_type == "chat_live_state" and ev_data.get("scope_id") == shared_tid:
                        if any(x.get("actor_id") == "alice" for x in ev_data.get("states", [])):
                            seen_types.add(ev_type)

                assert "freeform_thread_updated" in seen_types
                assert "chat_live_state" in seen_types
            finally:
                rt_b.sse_bus.unsubscribe(sub)

        asyncio.run(_verify_cross_instance_sse())
    finally:
        app_a.state.runtime.cleanup()
        app_b.state.runtime.cleanup()


def test_multiuser_and_queue_multichat_frontend_contracts() -> None:
    html_src = (STATIC_DIR / "index.html").read_text(encoding="utf-8")
    styles_src = (STATIC_DIR / "styles.css").read_text(encoding="utf-8")
    api_js = (STATIC_DIR / "api.js").read_text(encoding="utf-8")
    app_js = (STATIC_DIR / "app.js").read_text(encoding="utf-8")
    free_js = (STATIC_DIR / "views" / "free_chat.js").read_text(encoding="utf-8")
    q_js = (STATIC_DIR / "views" / "queue_closeout.js").read_text(encoding="utf-8")

    for frag in (
        'id="topbarAnalystWrap"',
        'id="topbarAnalystBtn"',
        'id="topbarAnalystPopover"',
        'id="analystPopInput"',
        'id="ffScopeTabs"',
        'id="ffOwnershipBadge"',
        'id="ffShareToggleBtn"',
        'id="ffLivePresenceBar"',
        'id="queueChatTabsBar"',
        'id="queueChatLiveBar"',
    ):
        assert frag in html_src, frag

    for css_tok in (
        ".topbar-analyst-btn",
        ".topbar-analyst-popover",
        ".ff-scope-tabs",
        ".ff-vis-badge",
        ".queue-chat-tabs-bar",
        ".q-chat-tab",
        ".live-presence-bar",
        ".ff-msg.live-preview",
    ):
        assert css_tok in styles_src, css_tok

    for sse_name in ("freeform_thread_updated", "queue_chat_updated", "chat_live_state"):
        assert sse_name in api_js, sse_name

    assert "/api/identity" in app_js
    assert "onIdentityChange" in app_js
    assert "freeform_thread_updated" in app_js
    assert "queue_chat_updated" in app_js
    assert "chat_live_state" in app_js
    assert "getTabClientId" in app_js

    assert "is_shared" in free_js
    assert "can_unshare" in free_js
    assert "toggleShareThread" in free_js
    assert "onIdentityChange" in free_js
    assert "emitFreeformTyping" in free_js
    assert "syncActiveThreadLive" in free_js
    assert "/api/chat/presence" in free_js
    assert "Live Reasoning (" in free_js
    assert "_thinkingBuffer" in free_js

    assert "/api/queue/chats" in q_js
    assert "renderQueueChatTabsBar" in q_js
    assert "queueChatsByEventKey" in q_js
    assert "emitQueueTyping" in q_js
    assert "/api/chat/presence" in q_js
    assert "refreshBackgroundQueueItemPanels" in q_js
    assert "thinking_steps" in q_js
    assert "Live Reasoning (" in q_js

    # Option A closing note grounding + Full Investigation Detailed Report across both surfaces
    assert "runCloseModalDetailedInvestigation" in q_js
    assert 'template: "detailed_incident_report"' in q_js
    assert "No prior AI investigation or cross-tool log query has been run" in q_js
    assert "Verified Prior AI Triage Output" in q_js
    assert "Draft 3–4 Line Note" in q_js
    assert "Re-Run Investigation" in q_js
    assert 'sendMessage(promptText, "detailed_incident_report", { forceTools: true })' in free_js
    assert "opts.forceTools" in free_js
    assert "cm-detailed-report-box" in html_src and ".cm-detailed-report-box" in styles_src

    repo_root = Path(__file__).resolve().parents[1]
    agents_md = (repo_root / "AGENTS.md").read_text(encoding="utf-8")
    skill_md = (repo_root / ".agents" / "skills" / "dual-chat-parity" / "SKILL.md").read_text(
        encoding="utf-8"
    )
    assert "free_chat.js" in agents_md and "queue_closeout.js" in agents_md
    assert "/api/ai/chat/stream" in skill_md and "/api/ai/investigate" in skill_md

    # Issue #35 persistent AI session tracking, live progress banners, and dual-chat Stop parity
    for frag35 in (
        'id="topbarActiveAiWrap"',
        'id="topbarActiveAiBtn"',
        'id="topbarActiveAiPopover"',
        'id="ffBackgroundRunsBar"',
        'id="ffActiveRunBanner"',
        'id="queueActiveRunBanner"',
        'id="queueChatStopBtn"',
    ):
        assert frag35 in html_src, frag35

    for css35 in (
        ".ai-active-run-banner",
        ".ai-run-pulse-dot",
        ".ai-run-badge",
        ".ai-done-badge",
        ".topbar-active-ai-btn",
    ):
        assert css35 in styles_src, css35

    assert "ai_run_updated" in api_js
    assert "ai_run_updated" in app_js
    assert "stopAiRun" in app_js and "jumpToAiRun" in app_js
    assert "loadFreeformAiRuns" in free_js and "stopThreadRun" in free_js
    assert "renderActiveRunBanner" in free_js and "renderBackgroundRunsBar" in free_js
    assert "Reconnected Live AI Stream" in free_js
    assert "loadQueueAiRuns" in q_js and "stopQueueChatRun" in q_js
    assert "renderQueueActiveRunBanner" in q_js and "queueChatStopBtn" in q_js
    assert "Reconnected Live AI Triage" in q_js


def test_dual_chat_visibility_checkboxes_and_matched_findings_toggle() -> None:
    """Verify Free-Form + Queue chat visibility checkboxes hide matched findings & traces and persist."""
    html_src = (STATIC_DIR / "index.html").read_text(encoding="utf-8")
    styles_src = (STATIC_DIR / "styles.css").read_text(encoding="utf-8")
    app_js = (STATIC_DIR / "app.js").read_text(encoding="utf-8")
    free_js = (STATIC_DIR / "views" / "free_chat.js").read_text(encoding="utf-8")
    q_js = (STATIC_DIR / "views" / "queue_closeout.js").read_text(encoding="utf-8")

    for frag in (
        'id="chkShowThinking"',
        'id="chkShowTools"',
        'id="chkShowMatchedFindings"',
        'id="qChatVisibilityBtn"',
        'id="qChatVisibilityPopover"',
        'id="qChkShowThinking"',
        'id="qChkShowTools"',
        'id="qChkShowMatchedFindings"',
    ):
        assert frag in html_src, frag

    for css_tok in (".q-chat-vis-popover", ".q-chat-vis-item", "#qChatVisibilityBtn.active"):
        assert css_tok in styles_src, css_tok

    for app_tok in (
        "getChatVisibilityPrefs",
        "setChatVisibilityPrefs",
        "chat_show_matched_findings",
        "chat_visibility_updated",
        "onChatVisibilityChange",
    ):
        assert app_tok in app_js, app_tok

    assert "chkShowMatchedFindings" in free_js
    assert "showMatchedFindings" in free_js
    assert "onChatVisibilityChange" in free_js

    assert "qChkShowMatchedFindings" in q_js
    assert "qChatVisibilityBtn" in q_js
    assert "onChatVisibilityChange" in q_js

    node_bin = shutil.which("node")
    if not node_bin:
        pytest.skip("node binary unavailable for DOM/VM chat visibility check")

    node_script = """
const fs = require("fs");
const vm = require("vm");

function makeNode(tag, id) {
  const classes = new Set();
  const listeners = new Map();
  const attrs = new Map();
  const node = {
    tagName: String(tag || "div").toUpperCase(),
    id: id || "",
    className: "",
    textContent: "",
    _innerHTML: "",
    value: "",
    checked: true,
    disabled: false,
    open: false,
    title: "",
    scrollTop: 0,
    scrollHeight: 100,
    clientHeight: 100,
    style: {},
    dataset: {},
    children: [],
    parentNode: null,
    classList: {
      add: (c) => classes.add(c),
      remove: (c) => classes.delete(c),
      toggle: (c, force) => {
        if (force === undefined) {
          if (classes.has(c)) classes.delete(c);
          else classes.add(c);
        } else if (force) {
          classes.add(c);
        } else {
          classes.delete(c);
        }
      },
      contains: (c) => classes.has(c),
    },
    setAttribute: (k, v) => {
      attrs.set(k, String(v));
      if (k === "id") node.id = String(v);
    },
    getAttribute: (k) => attrs.has(k) ? attrs.get(k) : null,
    addEventListener: (ev, fn) => {
      if (!listeners.has(ev)) listeners.set(ev, []);
      listeners.get(ev).push(fn);
    },
    dispatchEvent: (ev) => {
      const evObj = typeof ev === "string"
        ? { type: ev, preventDefault: () => {}, stopPropagation: () => {} }
        : Object.assign({ preventDefault: () => {}, stopPropagation: () => {} }, ev || {});
      const list = listeners.get(evObj.type) || [];
      for (const fn of list) fn(evObj);
    },
    appendChild: (ch) => {
      if (!ch) return ch;
      ch.parentNode = node;
      node.children.push(ch);
      return ch;
    },
    removeChild: (ch) => {
      node.children = node.children.filter((x) => x !== ch);
      return ch;
    },
    insertBefore: (ch) => node.appendChild(ch),
    closest: () => null,
    querySelector: () => null,
    querySelectorAll: () => [],
    focus: () => {},
    select: () => {},
    getBoundingClientRect: () => ({ left: 0, top: 0, right: 600, bottom: 500, width: 600, height: 500 }),
  };
  Object.defineProperty(node, "innerHTML", {
    get: () => node._innerHTML,
    set: (val) => {
      node._innerHTML = String(val || "");
      if (node._innerHTML === "") node.children = [];
    },
  });
  return node;
}

function walkHasClass(root, cls) {
  if (!root) return false;
  const parts = String(root.className || "").split(/\\s+/).filter(Boolean);
  if (parts.includes(cls) || root.classList.contains(cls)) return true;
  for (const ch of (root.children || [])) {
    if (walkHasClass(ch, cls)) return true;
  }
  return false;
}

function walkText(root) {
  if (!root) return "";
  let out = root.textContent || "";
  for (const ch of (root.children || [])) {
    out += "\\n" + walkText(ch);
  }
  return out;
}

const elements = {};
for (const [id, tag] of [
  ["chkShowThinking", "input"],
  ["chkShowTools", "input"],
  ["chkShowMatchedFindings", "input"],
  ["chkEnableTools", "input"],
  ["ffStream", "div"],
  ["ffThreadList", "div"],
  ["ffActiveTitle", "strong"],
  ["ffOwnershipBadge", "span"],
  ["ffShareToggleBtn", "button"],
  ["ffLivePresenceBar", "div"],
  ["ffEnabledToolsBadge", "span"],
  ["qChatVisibilityBtn", "button"],
  ["qChatVisibilityPopover", "div"],
  ["qChkShowThinking", "input"],
  ["qChkShowTools", "input"],
  ["qChkShowMatchedFindings", "input"],
  ["qOpenChatPopoutBtn", "button"],
  ["queueChatPopoutBackdrop", "div"],
  ["queueChatWindow", "div"],
  ["queueChatStream", "div"],
  ["queueChatTabsBar", "div"],
  ["queueChatLiveBar", "div"],
  ["boundTicketBadge", "span"],
  ["queueTableBody", "tbody"],
  ["queueCountBadge", "span"],
  ["qFetchScopeNote", "span"],
]) {
  elements[id] = makeNode(tag, id);
}
elements.qChatVisibilityPopover.classList.add("sl-hidden");

const localStore = new Map();
const postedUiPrefs = [];

const sampleThread = {
  id: "ff-vis-1",
  title: "Visibility Test Hunt",
  is_shared: false,
  owner_id: "alice",
  messages: [
    {
      id: "m-u-1",
      role: "user",
      author_id: "alice",
      created_at: "2026-11-28T12:00:00Z",
      content: "Find open findings",
    },
    {
      id: "m-a-1",
      role: "assistant",
      author_id: "alice",
      created_at: "2026-11-28T12:00:05Z",
      model: "test-model",
      content: "Found one open RF task.",
      thinking_steps: ["Checking RF playbook alerts"],
      tool_calls: [{ id: "tc-1", name: "rf_search_playbook_alerts", arguments: {}, summary: "1 hit", output: "[]" }],
      matched_findings: [
        {
          event_key: "rf_playbook::default::task:abc-1",
          native_id: "task:abc-1",
          source_kind: "rf_playbook",
          title: "Lookalike Domain",
          severity: "Low",
          status: "New",
          scope: "TENANT_A",
        },
      ],
    },
  ],
};

const sampleQueueItem = {
  id: "q-1",
  event_key: "splunk_es::default::es-1",
  source_kind: "splunk_es",
  source: "SPLUNK",
  native_id: "es-1",
  tenant: "TENANT_A",
  rule: "Suspicious Login",
  severity: "High",
  status: "New",
  timestamp: "2026-11-28T12:00:00Z",
};

const samplePanel = {
  entry_id: "p-1",
  run_id: "r-1",
  chat_id: "default",
  analyst_id: "alice",
  mode: "full_investigation",
  provider: "ollama",
  model: "llama3.2",
  question: "Triage es-1",
  answer_markdown: "Investigated login event.",
  thinking_steps: ["Reviewing auth logs"],
  tool_calls: [{ tool: "splunk_search", status: "ok" }],
  timestamp: "2026-11-28T12:00:05Z",
};

const apiStub = {
  generateId: (p) => String(p || "id") + "-vm",
  broadcastSync: () => {},
  onStreamEvent: () => () => {},
  onBroadcastSync: () => {},
  connectEventStream: () => {},
  initAuth: async () => ({ ok: true }),
  apiFetch: async (path, opts) => {
    if (path === "/api/ui-prefs" && opts && opts.method === "POST") {
      postedUiPrefs.push(typeof opts.body === "string" ? JSON.parse(opts.body) : opts.body);
      return { ok: true };
    }
    if (path === "/api/ai/threads" || path.startsWith("/api/ai/threads?")) return { ok: true, threads: [sampleThread] };
    if (path.startsWith("/api/ai/threads/")) return { ok: true, thread: sampleThread };
    if (path.startsWith("/api/chat/presence")) {
      if (path.includes("scope_type=queue")) {
        return {
          ok: true,
          states: [
            {
              scope_type: "queue",
              scope_id: sampleQueueItem.event_key,
              sub_id: "default",
              actor_id: "bob",
              client_id: "other-tab",
              kind: "stream",
              payload: {
                status: "running",
                question: "Peer check",
                content: "Checking...",
                thinking: ["Peer reasoning step"],
                tool_calls: [{ tool: "rf_lookup_ioc_or_cve" }],
              },
            },
          ],
        };
      }
      return { ok: true, states: [] };
    }
    if (path === "/api/ai/policy") return { ok: true, policy: { disabled_tools: [] }, readonly_tools: [] };
    if (path.startsWith("/api/ai/models")) return { ok: true, providers: [], templates: [], discovered: [] };
    if (path.startsWith("/api/queue/detail")) return { ok: true, sections: [], panels: [samplePanel] };
    if (path.startsWith("/api/ai/panels")) return { ok: true, chats: [{ chat_id: "default", title: "Main Triage Chat", panel_count: 1 }], panels: [samplePanel] };
    if (path.startsWith("/api/queue")) return { ok: true, items: [sampleQueueItem], source_errors: {}, cache_status: {} };
    if (path === "/api/status") return { ok: true, ui_prefs: {} };
    return { ok: true };
  },
};

const documentStub = {
  documentElement: { setAttribute: () => {}, removeAttribute: () => {} },
  body: { style: {}, appendChild: () => {}, removeChild: () => {} },
  getElementById: (id) => elements[id] || null,
  querySelector: () => null,
  querySelectorAll: () => [],
  addEventListener: () => {},
  createElement: (tag) => makeNode(tag, ""),
  createTextNode: (txt) => makeNode("#text", ""),
};

const windowStub = {
  SOCLensAPI: apiStub,
  SOCLensCtxMenu: { escapeHtml: (s) => String(s || ""), attachContextTrigger: () => {}, createParityButton: () => makeNode("button", "") },
  localStorage: {
    getItem: (k) => (localStore.has(k) ? localStore.get(k) : null),
    setItem: (k, v) => { localStore.set(k, String(v)); },
  },
  dispatchEvent: () => {},
  addEventListener: () => {},
  innerWidth: 1440,
  innerHeight: 900,
};

const ctx = {
  window: windowStub,
  document: documentStub,
  CustomEvent: function (name, opts) { return { type: name, detail: (opts || {}).detail }; },
  AbortController,
  AbortSignal,
  URLSearchParams,
  Intl,
  Map,
  Set,
  Date,
  Math,
  Number,
  String,
  Boolean,
  Object,
  Array,
  JSON,
  Promise,
  console,
  setTimeout,
  clearTimeout,
};
ctx.globalThis = ctx;

(async () => {
  const pathMod = require("path");
  vm.runInNewContext(fs.readFileSync(process.argv[1], "utf8"), ctx);
  vm.runInNewContext(fs.readFileSync(process.argv[2], "utf8"), ctx);
  vm.runInNewContext(fs.readFileSync(pathMod.join(pathMod.dirname(process.argv[3]), "queue", "models_and_normalizers.js"), "utf8"), ctx);
  vm.runInNewContext(fs.readFileSync(process.argv[3], "utf8"), ctx);

  const shell = windowStub.SOCLensShell;
  const views = windowStub.SOCLensViews;
  const freeView = views.get("free-chat");
  const queueView = views.get("queue-chat");
  if (!shell || !freeView || !queueView) throw new Error("Missing shell/views");

  freeView.init(shell);
  queueView.init(shell);
  await new Promise((r) => setTimeout(r, 40));

  // 1. Default state: matched findings, thinking, and tools are shown
  if (!elements.chkShowMatchedFindings.checked) throw new Error("chkShowMatchedFindings should default to true");
  if (!walkHasClass(elements.ffStream, "matched-findings-strip")) {
    throw new Error("Expected matched-findings-strip when chkShowMatchedFindings is checked");
  }
  if (!walkHasClass(elements.ffStream, "thinking-box")) {
    throw new Error("Expected thinking-box when chkShowThinking is checked");
  }
  if (!walkHasClass(elements.ffStream, "tools-trace-box")) {
    throw new Error("Expected tools-trace-box when chkShowTools is checked");
  }

  // 2. Uncheck chkShowMatchedFindings -> matched findings hidden in chat, persisted, and synced to Queue popover
  elements.chkShowMatchedFindings.checked = false;
  elements.chkShowMatchedFindings.dispatchEvent("change");
  if (walkHasClass(elements.ffStream, "matched-findings-strip")) {
    throw new Error("Expected matched-findings-strip to hide when chkShowMatchedFindings is unchecked");
  }
  if (localStore.get("soclens.chatShowMatchedFindings") !== "false") {
    throw new Error("Expected localStorage to persist chatShowMatchedFindings=false");
  }
  if (!postedUiPrefs.some((p) => p.chat_show_matched_findings === false)) {
    throw new Error("Expected /api/ui-prefs POST with chat_show_matched_findings=false");
  }
  if (elements.qChkShowMatchedFindings.checked !== false) {
    throw new Error("Expected Queue qChkShowMatchedFindings to sync to false");
  }
  if (elements.qChatVisibilityBtn.textContent !== "Display (2/3) ▾") {
    throw new Error("Expected Display (2/3) badge, got: " + elements.qChatVisibilityBtn.textContent);
  }

  // 3. Open Queue popout and verify thinking + tools render by default, then hide via Queue checkboxes
  queueView.onShow({ focusKey: sampleQueueItem.event_key });
  await new Promise((r) => setTimeout(r, 40));
  elements.qOpenChatPopoutBtn.dispatchEvent("click");
  await new Promise((r) => setTimeout(r, 40));
  const qTxtShown = walkText(elements.queueChatStream);
  if (!qTxtShown.includes("Reasoning (") || !qTxtShown.includes("Tools queried (") || !qTxtShown.includes("Live Reasoning (") || !qTxtShown.includes("Live tools (")) {
    throw new Error("Expected Queue stream to show persisted & live reasoning and tools by default: " + qTxtShown);
  }
  elements.qChatVisibilityBtn.dispatchEvent("click");
  if (elements.qChatVisibilityPopover.classList.contains("sl-hidden")) {
    throw new Error("Expected qChatVisibilityPopover to open on click");
  }
  elements.qChkShowThinking.checked = false;
  elements.qChkShowThinking.dispatchEvent("change");
  elements.qChkShowTools.checked = false;
  elements.qChkShowTools.dispatchEvent("change");
  if (elements.chkShowThinking.checked !== false || elements.chkShowTools.checked !== false) {
    throw new Error("Expected Free-Form checkboxes to sync from Queue visibility checkboxes");
  }
  if (walkHasClass(elements.ffStream, "thinking-box") || walkHasClass(elements.ffStream, "tools-trace-box")) {
    throw new Error("Expected Free-Form stream to hide thinking and tools when synced off");
  }
  const qTxtHidden = walkText(elements.queueChatStream);
  if (qTxtHidden.includes("Reasoning (") || qTxtHidden.includes("Tools queried (") || qTxtHidden.includes("Live Reasoning (") || qTxtHidden.includes("Live tools (")) {
    throw new Error("Expected Queue stream to hide thinking and tools when toggled off: " + qTxtHidden);
  }

  // 4. Re-enable all and verify matched findings & Queue traces return
  elements.chkShowMatchedFindings.checked = true;
  elements.chkShowMatchedFindings.dispatchEvent("change");
  elements.chkShowThinking.checked = true;
  elements.chkShowThinking.dispatchEvent("change");
  elements.chkShowTools.checked = true;
  elements.chkShowTools.dispatchEvent("change");
  if (!walkHasClass(elements.ffStream, "matched-findings-strip")) {
    throw new Error("Expected matched-findings-strip to reappear when re-checked");
  }

  // 5. Status ui_prefs hydration hides matched findings on startup/reload
  shell.applyStatusPayload({
    ui_prefs: {
      chat_show_matched_findings: false,
      chat_show_thinking: true,
      chat_show_tools: true,
    },
  });
  if (elements.chkShowMatchedFindings.checked !== false) {
    throw new Error("Expected status ui_prefs hydration to uncheck chkShowMatchedFindings");
  }
  if (walkHasClass(elements.ffStream, "matched-findings-strip")) {
    throw new Error("Expected matched-findings-strip hidden after ui_prefs hydration");
  }
})().catch((err) => {
  console.error(err && err.stack ? err.stack : String(err));
  process.exit(1);
});
"""
    proc = subprocess.run(
        [
            node_bin,
            "-e",
            node_script,
            str(STATIC_DIR / "app.js"),
            str(STATIC_DIR / "views" / "free_chat.js"),
            str(STATIC_DIR / "views" / "queue_closeout.js"),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"Node VM chat visibility check failed: {proc.stderr or proc.stdout}"


def test_legacy_queue_chat_pk_migration_and_per_chat_backend_isolation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify composite (chat_id, event_key) PK migration and per-chat backend isolation."""
    # 1. Legacy SQLite table with single-column PK (chat_id) migrates cleanly to composite (chat_id, event_key)
    legacy_db = tmp_path / "legacy_queue_chats.db"
    conn = sqlite3.connect(str(legacy_db))
    conn.execute(
        """
        CREATE TABLE queue_item_chats (
            chat_id VARCHAR(128) PRIMARY KEY,
            event_key VARCHAR(512) NOT NULL,
            title VARCHAR(256) NOT NULL DEFAULT 'Main Triage Chat',
            created_by VARCHAR(128) NOT NULL DEFAULT '',
            created_at VARCHAR(64) NOT NULL DEFAULT '',
            updated_at VARCHAR(64) NOT NULL DEFAULT ''
        )
        """
    )
    conn.execute(
        """
        INSERT INTO queue_item_chats (chat_id, event_key, title, created_by, created_at, updated_at)
        VALUES ('default', 'splunk_es::default::ev-1', 'Alpha Default', 'alice', '2026-11-28T00:00:00Z', '2026-11-28T00:00:00Z')
        """
    )
    conn.commit()
    conn.close()

    st_a = StorageManager(
        DatabaseConfig(sqlite_path=legacy_db, analyst_id="alice", workstation_id="ws-a")
    )
    st_b = StorageManager(
        DatabaseConfig(sqlite_path=legacy_db, analyst_id="bob", workstation_id="ws-b")
    )
    st_a.ensure_schema()

    conn = sqlite3.connect(str(legacy_db))
    pk_cols = [
        (row[1], row[5])
        for row in conn.execute("PRAGMA table_info(queue_item_chats)").fetchall()
        if int(row[5] or 0) > 0
    ]
    conn.close()
    assert {name for name, _ in pk_cols} == {"profile_name", "chat_id", "event_key"}

    # Creating chat_id='default' for ev-2 must succeed alongside ev-1 without PK collision
    ev2_default = st_a.create_queue_item_chat(
        "splunk_es::default::ev-2",
        chat_id="default",
        title="Beta Default",
        created_by="alice",
    )
    assert ev2_default["chat_id"] == "default"
    assert ev2_default["title"] == "Beta Default"

    st_a.add_event_panel(
        "splunk_es::default::ev-1",
        {
            "entry_id": "p-ev1-1",
            "chat_id": "default",
            "chat_title": "Alpha Default",
            "question": "Check ev-1",
            "answer_markdown": "Alpha triage",
            "analyst_id": "alice",
        },
    )
    st_a.add_event_panel(
        "splunk_es::default::ev-2",
        {
            "entry_id": "p-ev2-1",
            "chat_id": "default",
            "chat_title": "Beta Default",
            "question": "Check ev-2",
            "answer_markdown": "Beta triage",
            "analyst_id": "alice",
        },
    )

    renamed = st_a.rename_queue_item_chat(
        "default",
        title="Beta Renamed Tab",
        event_key="splunk_es::default::ev-2",
    )
    assert renamed is not None
    assert renamed["title"] == "Beta Renamed Tab"

    ev1_chats = st_a.list_queue_item_chats("splunk_es::default::ev-1")
    ev2_chats = st_a.list_queue_item_chats("splunk_es::default::ev-2")
    assert [c["title"] for c in ev1_chats if c["chat_id"] == "default"] == ["Alpha Default"]
    assert [c["title"] for c in ev2_chats if c["chat_id"] == "default"] == ["Beta Renamed Tab"]

    ev1_panels = st_a.get_event_panels("splunk_es::default::ev-1")
    ev2_panels = st_a.get_event_panels("splunk_es::default::ev-2")
    assert ev1_panels[0]["chat_title"] == "Alpha Default"
    assert ev2_panels[0]["chat_title"] == "Beta Renamed Tab"

    watermark = st_a.get_live_sync_watermark()
    qmap = watermark["queue_chats"]
    assert "splunk_es::default::ev-1::default" in qmap
    assert "splunk_es::default::ev-2::default" in qmap
    assert qmap["splunk_es::default::ev-1::default"][2] == "Alpha Default"
    assert qmap["splunk_es::default::ev-2::default"][2] == "Beta Renamed Tab"

    # Multi-actor clear_live_chat_state with all_actors=True clears all analysts for that chat only
    st_a.upsert_live_chat_state(
        scope_type="freeform",
        scope_id="t-shared",
        sub_id="",
        actor_id="alice",
        client_id="ws-a",
        payload={"status": "running"},
    )
    st_b.upsert_live_chat_state(
        scope_type="freeform",
        scope_id="t-shared",
        sub_id="",
        actor_id="bob",
        client_id="ws-b",
        payload={"status": "running"},
    )
    st_a.upsert_live_chat_state(
        scope_type="freeform",
        scope_id="t-other",
        sub_id="",
        actor_id="alice",
        client_id="ws-a",
        payload={"status": "running"},
    )
    st_a.clear_live_chat_state(scope_type="freeform", scope_id="t-shared", sub_id="", all_actors=True)
    assert st_a.list_live_chat_states(scope_type="freeform", scope_id="t-shared") == []
    assert len(st_a.list_live_chat_states(scope_type="freeform", scope_id="t-other")) == 1

    # 2. HTTP API isolation: PATCH /api/queue/chats/default, /learn thread_id tagging & auth, DELETE clears live states
    app_a = create_app(
        workspace_dir=tmp_path / "ws_iso_a",
        bootstrap_token="tok-iso-a",
        session_state={"storage": st_a, "preload_alerts": False},
    )
    app_b = create_app(
        workspace_dir=tmp_path / "ws_iso_b",
        bootstrap_token="tok-iso-b",
        session_state={"storage": st_b, "preload_alerts": False},
    )
    try:
        monkeypatch.setattr(
            app_a.state.runtime,
            "get_analyst_identity",
            lambda: {"analyst_id": "alice", "workstation_id": "ws-a"},
        )
        monkeypatch.setattr(
            app_b.state.runtime,
            "get_analyst_identity",
            lambda: {"analyst_id": "bob", "workstation_id": "ws-b"},
        )
        hdr_a = _auth_headers(app_a, "tok-iso-a")
        hdr_b = _auth_headers(app_b, "tok-iso-b")

        patch_ev2 = asyncio.run(
            _call_asgi(
                app_a,
                "PATCH",
                "/api/queue/chats/default",
                headers=hdr_a,
                json_body={"event_key": "splunk_es::default::ev-2", "title": "Isolated Ev2 Title"},
            )
        )
        assert patch_ev2.status == 200
        assert patch_ev2.json()["chat"]["title"] == "Isolated Ev2 Title"

        ev1_http = asyncio.run(
            _call_asgi(
                app_a,
                "GET",
                "/api/queue/chats",
                query_string="event_key=splunk_es::default::ev-1",
                headers=hdr_a,
            )
        ).json()
        ev2_http = asyncio.run(
            _call_asgi(
                app_a,
                "GET",
                "/api/queue/chats",
                query_string="event_key=splunk_es::default::ev-2",
                headers=hdr_a,
            )
        ).json()
        assert [c["title"] for c in ev1_http["chats"] if c["chat_id"] == "default"] == ["Alpha Default"]
        assert [c["title"] for c in ev2_http["chats"] if c["chat_id"] == "default"] == ["Isolated Ev2 Title"]

        # Create Alice's private thread and test /api/ai/chat/stream with /learn + thread_id (no session_id passed)
        priv_thread = st_a.create_freeform_thread(
            title="Alice Private Learn Thread",
            owner_id="alice",
            is_shared=False,
        )
        tid = priv_thread["id"]

        learn_sse = asyncio.run(
            _call_asgi(
                app_a,
                "POST",
                "/api/ai/chat/stream",
                headers=hdr_a,
                json_body={
                    "prompt": "/learn scanner 10.20.30.40 is scheduled internal vulnerability scan",
                    "thread_id": tid,
                },
            )
        )
        assert learn_sse.status == 200
        sse_events: list[tuple[str, dict[str, Any]]] = []
        cur_ev = ""
        for raw_line in learn_sse.text.splitlines():
            line = raw_line.strip()
            if line.startswith("event:"):
                cur_ev = line.split(":", 1)[1].strip()
            elif line.startswith("data:"):
                sse_events.append((cur_ev, json.loads(line.split(":", 1)[1].strip())))
        preview_evs = [p for ev, p in sse_events if ev == "learn_preview"]
        done_evs = [p for ev, p in sse_events if ev == "done"]
        assert preview_evs and preview_evs[0].get("thread_id") == tid
        assert done_evs and done_evs[0].get("thread_id") == tid

        # Bob must receive 403 when attempting /learn against Alice's private thread_id
        bob_learn = asyncio.run(
            _call_asgi(
                app_b,
                "POST",
                "/api/ai/chat/stream",
                headers=hdr_b,
                json_body={
                    "prompt": "/learn unauthorized overwrite attempt",
                    "thread_id": tid,
                },
            )
        )
        assert bob_learn.status == 403

        # DELETE thread and queue chat clear live states across all actors
        st_a.upsert_live_chat_state(
            scope_type="freeform",
            scope_id=tid,
            sub_id="",
            actor_id="alice",
            client_id="ws-a",
            payload={"status": "running"},
        )
        st_b.upsert_live_chat_state(
            scope_type="freeform",
            scope_id=tid,
            sub_id="",
            actor_id="bob",
            client_id="ws-b",
            payload={"status": "running"},
        )
        del_t = asyncio.run(
            _call_asgi(app_a, "DELETE", f"/api/ai/threads/{tid}", headers=hdr_a)
        )
        assert del_t.status == 200
        assert st_a.list_live_chat_states(scope_type="freeform", scope_id=tid) == []

        sub_chat = st_a.create_queue_item_chat(
            "splunk_es::default::ev-2",
            chat_id="qchat-del",
            title="Ephemeral Tab",
            created_by="alice",
        )
        st_a.upsert_live_chat_state(
            scope_type="queue",
            scope_id="splunk_es::default::ev-2",
            sub_id=sub_chat["chat_id"],
            actor_id="alice",
            client_id="ws-a",
            payload={"status": "running"},
        )
        st_b.upsert_live_chat_state(
            scope_type="queue",
            scope_id="splunk_es::default::ev-2",
            sub_id=sub_chat["chat_id"],
            actor_id="bob",
            client_id="ws-b",
            payload={"status": "running"},
        )
        del_qc = asyncio.run(
            _call_asgi(
                app_a,
                "DELETE",
                f"/api/queue/chats/{sub_chat['chat_id']}",
                query_string="event_key=splunk_es::default::ev-2",
                headers=hdr_a,
            )
        )
        assert del_qc.status == 200
        assert (
            st_a.list_live_chat_states(
                scope_type="queue",
                scope_id="splunk_es::default::ev-2",
                sub_id=sub_chat["chat_id"],
            )
            == []
        )
    finally:
        app_a.state.runtime.cleanup()
        app_b.state.runtime.cleanup()


def test_dual_chat_per_chat_isolation_node_vm() -> None:
    """Verify Free-Form threads and Queue (event_key, chat_id) tabs never leak /learn, drafts, streams, or UI state."""
    node_bin = shutil.which("node")
    if not node_bin:
        pytest.skip("node not installed")

    node_script = r"""
const fs = require("fs");
const vm = require("vm");

function matchesSimple(node, sel) {
  if (!node || !sel) return false;
  if (sel.startsWith("#")) return node.id === sel.slice(1);
  if (sel.startsWith(".")) return node.classList.contains(sel.slice(1));
  const attrMatch = sel.match(/^([a-z0-9*_-]*)\[([^\]=]+)(?:=['"]?([^'"\]]+)['"]?)?\]$/i);
  if (attrMatch) {
    const [, tag, attr, val] = attrMatch;
    if (tag && tag !== "*" && node.tagName.toLowerCase() !== tag.toLowerCase()) return false;
    const actual = node.getAttribute(attr);
    if (actual == null) return false;
    return val === undefined ? true : String(actual) === String(val);
  }
  return node.tagName && node.tagName.toLowerCase() === sel.toLowerCase();
}

function makeNode(tag, id) {
  const listeners = new Map();
  const classes = new Set();
  const attrs = new Map();
  if (id) attrs.set("id", id);
  const node = {
    tagName: (tag || "div").toUpperCase(),
    id: id || "",
    _innerHTML: "",
    textContent: "",
    value: "",
    checked: false,
    disabled: false,
    scrollTop: 0,
    scrollHeight: 400,
    style: {},
    dataset: {},
    parentNode: null,
    children: [],
    selectedIndex: 0,
    classList: {
      add: (...cls) => cls.forEach((c) => c && classes.add(c)),
      remove: (...cls) => cls.forEach((c) => classes.delete(c)),
      toggle: (c, force) => {
        if (force === undefined) {
          if (classes.has(c)) classes.delete(c);
          else classes.add(c);
        } else if (force) classes.add(c);
        else classes.delete(c);
      },
      contains: (c) => classes.has(c),
    },
    setAttribute: (k, v) => {
      attrs.set(k, String(v));
      if (String(k).startsWith("data-")) {
        const camel = String(k).slice(5).replace(/-([a-z])/g, (_, ch) => ch.toUpperCase());
        node.dataset[camel] = String(v);
      }
      if (k === "id") node.id = String(v);
    },
    getAttribute: (k) => {
      if (k === "id" && node.id) return node.id;
      if (String(k).startsWith("data-")) {
        const camel = String(k).slice(5).replace(/-([a-z])/g, (_, ch) => ch.toUpperCase());
        if (node.dataset && camel in node.dataset) return String(node.dataset[camel]);
      }
      return attrs.has(k) ? attrs.get(k) : null;
    },
    removeAttribute: (k) => {
      attrs.delete(k);
      if (k === "disabled") node.disabled = false;
    },
    addEventListener: (ev, fn) => {
      if (!listeners.has(ev)) listeners.set(ev, []);
      listeners.get(ev).push(fn);
    },
    dispatchEvent: (ev) => {
      const evObj = typeof ev === "string"
        ? { type: ev, preventDefault: () => {}, stopPropagation: () => {}, target: node }
        : Object.assign({ preventDefault: () => {}, stopPropagation: () => {}, target: node }, ev || {});
      for (const fn of (listeners.get(evObj.type) || [])) fn(evObj);
    },
    click: () => node.dispatchEvent("click"),
    appendChild: (ch) => {
      if (!ch) return ch;
      ch.parentNode = node;
      node.children.push(ch);
      if (node.tagName === "SELECT" && (ch.selected || (node.children.length === 1 && !node.value))) {
        node.value = ch.value || "";
      }
      return ch;
    },
    removeChild: (ch) => {
      node.children = node.children.filter((x) => x !== ch);
      return ch;
    },
    insertBefore: (ch) => node.appendChild(ch),
    contains: (other) => {
      let cur = other;
      while (cur) {
        if (cur === node) return true;
        cur = cur.parentNode;
      }
      return false;
    },
    closest: (sel) => {
      let cur = node;
      while (cur) {
        if (matchesSimple(cur, sel)) return cur;
        cur = cur.parentNode;
      }
      return null;
    },
    querySelectorAll: (sel) => {
      const out = [];
      const walk = (cur) => {
        for (const ch of (cur.children || [])) {
          if (matchesSimple(ch, sel)) out.push(ch);
          walk(ch);
        }
      };
      walk(node);
      return out;
    },
    querySelector: (sel) => node.querySelectorAll(sel)[0] || null,
    focus: () => {},
    select: () => {},
    getBoundingClientRect: () => ({ left: 0, top: 0, right: 600, bottom: 500, width: 600, height: 500 }),
  };
  Object.defineProperty(node, "className", {
    get: () => Array.from(classes).join(" "),
    set: (val) => {
      classes.clear();
      String(val || "").split(/\s+/).filter(Boolean).forEach((c) => classes.add(c));
    },
  });
  if ((tag || "").toLowerCase() === "select") {
    Object.defineProperty(node, "options", { get: () => node.children });
  }
  Object.defineProperty(node, "innerHTML", {
    get: () => node._innerHTML,
    set: (val) => {
      node._innerHTML = String(val || "");
      if (node._innerHTML === "") node.children = [];
    },
  });
  return node;
}

function findNodeById(root, targetId) {
  if (!root) return null;
  if (root.id === targetId) return root;
  for (const ch of (root.children || [])) {
    const found = findNodeById(ch, targetId);
    if (found) return found;
  }
  return null;
}

function walkText(root) {
  if (!root) return "";
  let out = root.textContent || "";
  for (const ch of (root.children || [])) out += "\n" + walkText(ch);
  return out;
}

const elements = {};
for (const [id, tag] of [
  ["chkShowThinking", "input"],
  ["chkShowTools", "input"],
  ["chkShowMatchedFindings", "input"],
  ["chkEnableTools", "input"],
  ["ffStream", "div"],
  ["ffThreadList", "div"],
  ["ffActiveTitle", "strong"],
  ["ffOwnershipBadge", "span"],
  ["ffShareToggleBtn", "button"],
  ["ffLivePresenceBar", "div"],
  ["ffLearnConfirmBar", "div"],
  ["ffInput", "textarea"],
  ["ffSendBtn", "button"],
  ["ffStopBtn", "button"],
  ["ffNewThreadBtn", "button"],
  ["ffScopeTabs", "div"],
  ["ffThreadSearch", "input"],
  ["ffProviderSelect", "select"],
  ["ffModelSelect", "select"],
  ["ffManualModelInput", "input"],
  ["ffTemplateSelect", "select"],
  ["ffLookback", "select"],
  ["ffEnabledToolsBadge", "span"],
  ["ffModelStatusBadge", "span"],
  ["ffRefreshModelsBtn", "button"],
  ["qChatVisibilityBtn", "button"],
  ["qChatVisibilityPopover", "div"],
  ["qChkShowThinking", "input"],
  ["qChkShowTools", "input"],
  ["qChkShowMatchedFindings", "input"],
  ["qOpenChatPopoutBtn", "button"],
  ["queueChatPopoutBackdrop", "div"],
  ["queueChatWindow", "div"],
  ["queueChatStream", "div"],
  ["queueChatTabsBar", "div"],
  ["queueChatLiveBar", "div"],
  ["queueLearnConfirmBar", "div"],
  ["queueChatInput", "textarea"],
  ["queueChatSendBtn", "button"],
  ["queueChatModeSelect", "select"],
  ["boundTicketBadge", "span"],
  ["queueTableBody", "tbody"],
  ["queueCountBadge", "span"],
  ["qFetchScopeNote", "span"],
  ["closeModalBackdrop", "div"],
  ["cmTicketNote", "textarea"],
  ["cmLineCountBadge", "span"],
  ["cmRegenNoteBtn", "button"],
]) {
  elements[id] = makeNode(tag, id);
}
elements.ffStopBtn.classList.add("sl-hidden");
elements.ffLearnConfirmBar.classList.add("sl-hidden");
elements.queueLearnConfirmBar.classList.add("sl-hidden");
elements.qChatVisibilityPopover.classList.add("sl-hidden");
elements.queueChatPopoutBackdrop.classList.add("sl-hidden");
elements.closeModalBackdrop.classList.add("sl-hidden");
for (const lbVal of ["24h", "7d", "168"]) {
  const opt = makeNode("option", "");
  opt.value = lbVal;
  opt.textContent = lbVal;
  if (lbVal === "7d") opt.selected = true;
  elements.ffLookback.appendChild(opt);
}
for (const modeVal of ["full_investigation", "quick_followup"]) {
  const opt = makeNode("option", "");
  opt.value = modeVal;
  opt.textContent = modeVal;
  if (modeVal === "full_investigation") opt.selected = true;
  elements.queueChatModeSelect.appendChild(opt);
}

const localStore = new Map();
const threadsDb = [
  {
    id: "t-1",
    title: "Thread One",
    owner_id: "alice",
    is_shared: false,
    provider: "ollama",
    model: "llama3.2",
    messages: [{ id: "m1", role: "user", author_id: "alice", created_at: "2026-11-28T10:00:00Z", content: "Alpha ping" }],
  },
  {
    id: "t-2",
    title: "Thread Two",
    owner_id: "alice",
    is_shared: false,
    provider: "openai",
    model: "gpt-4o",
    messages: [{ id: "m2", role: "user", author_id: "alice", created_at: "2026-11-28T10:05:00Z", content: "Beta ping" }],
  },
];

const queueItems = [
  {
    id: "q-1",
    event_key: "splunk_es::default::es-1",
    source_kind: "splunk_es",
    source: "SPLUNK",
    native_id: "es-1",
    tenant: "TENANT_A",
    rule: "Alert One",
    severity: "High",
    status: "New",
    timestamp: "2026-11-28T10:00:00Z",
  },
  {
    id: "q-2",
    event_key: "splunk_es::default::es-2",
    source_kind: "splunk_es",
    source: "SPLUNK",
    native_id: "es-2",
    tenant: "TENANT_B",
    rule: "Alert Two",
    severity: "Medium",
    status: "New",
    timestamp: "2026-11-28T10:01:00Z",
  },
];

const panelsByEvent = {
  "splunk_es::default::es-1": [
    { entry_id: "p1", chat_id: "default", mode: "full_investigation", question: "Triage Alert One", answer_markdown: "Alert 1 default reply", timestamp: "2026-11-28T10:01:00Z" },
    { entry_id: "p2", chat_id: "qchat-2", mode: "quick_followup", question: "Follow up tab 2", answer_markdown: "Alert 1 tab 2 reply", timestamp: "2026-11-28T10:02:00Z" },
  ],
  "splunk_es::default::es-2": [
    { entry_id: "p3", chat_id: "default", mode: "full_investigation", question: "Triage Alert Two", answer_markdown: "Alert 2 default reply", timestamp: "2026-11-28T10:03:00Z" },
  ],
};
const chatsByEvent = {
  "splunk_es::default::es-1": [
    { chat_id: "default", title: "Main Triage Chat", panel_count: 1 },
    { chat_id: "qchat-2", title: "Forensics Tab", panel_count: 1 },
  ],
  "splunk_es::default::es-2": [
    { chat_id: "default", title: "Main Triage Chat", panel_count: 1 },
  ],
};

// Controllable deferred handles for mid-flight thread/tab switching tests
const streamControls = new Map();
const abortedThreads = [];
const postedLearnRequests = [];
let resolveDeferredQueueLearn = null;

function makeDeferred() {
  let resolve;
  const promise = new Promise((r) => { resolve = r; });
  return { promise, resolve };
}

const apiStub = {
  generateId: (p) => String(p || "id") + "-" + Math.random().toString(36).slice(2, 7),
  broadcastSync: () => {},
  onStreamEvent: () => () => {},
  onBroadcastSync: () => {},
  connectEventStream: () => {},
  initAuth: async () => ({ ok: true }),
  streamSSEPost: (path, body, handlers) => {
    const tid = String((body && body.thread_id) || "");
    const ctl = (() => {
      let resolve, reject;
      const promise = new Promise((res, rej) => { resolve = res; reject = rej; });
      return { promise, resolve, reject };
    })();
    if (handlers && handlers.signal) {
      handlers.signal.addEventListener("abort", () => {
        abortedThreads.push(tid);
        const err = new Error("The operation was aborted.");
        err.name = "AbortError";
        ctl.reject(err);
      });
    }
    streamControls.set(tid, { body, handlers, resolve: ctl.resolve, reject: ctl.reject });
    return ctl.promise;
  },
  apiFetch: async (path, opts) => {
    const method = (opts && opts.method) || "GET";
    const body = opts && opts.body ? (typeof opts.body === "string" ? JSON.parse(opts.body) : opts.body) : {};
    if (path === "/api/ai/threads" && method === "GET") return { ok: true, threads: threadsDb };
    if (path.startsWith("/api/ai/threads?")) return { ok: true, threads: threadsDb };
    if (path.startsWith("/api/ai/threads/") && method === "GET") {
      const tid = path.split("/api/ai/threads/")[1].split("?")[0];
      const t = threadsDb.find((x) => x.id === tid);
      return { ok: true, thread: t };
    }
    if (path.startsWith("/api/ai/threads/") && method === "PATCH") {
      const tid = path.split("/api/ai/threads/")[1];
      const t = threadsDb.find((x) => x.id === tid);
      if (t) Object.assign(t, body);
      return { ok: true, thread: t };
    }
    if (path === "/api/ai/models" || path.startsWith("/api/ai/models?")) {
      return {
        ok: true,
        default_provider: "ollama",
        default_model: "llama3.2",
        provider_defaults: { ollama: "llama3.2", openai: "gpt-4o" },
        providers: ["ollama", "openai"],
        templates: [
          { id: "freeform", label: "Free-Form Hunt" },
          { id: "threat_hunt", label: "Threat Hunt" },
        ],
        discovered: [
          { provider: "ollama", ok: true, models: ["llama3.2", "qwen2.5"] },
          { provider: "openai", ok: true, models: ["gpt-4o", "gpt-4.1"] },
        ],
      };
    }
    if (path === "/api/ai/policy") return { ok: true, policy: { disabled_tools: [] }, readonly_tools: [] };
    if (path.startsWith("/api/chat/presence")) return { ok: true, states: [] };
    if (path === "/api/queue" || path.startsWith("/api/queue?")) return { ok: true, items: queueItems, source_errors: {}, cache_status: {} };
    if (path.startsWith("/api/ai/panels?")) {
      const ev = new URLSearchParams(path.split("?")[1]).get("event_key");
      return { ok: true, chats: chatsByEvent[ev] || [], panels: panelsByEvent[ev] || [] };
    }
    if (path.startsWith("/api/queue/detail?")) {
      const ev = new URLSearchParams(path.split("?")[1]).get("event_key");
      return { ok: true, sections: [], panels: panelsByEvent[ev] || [] };
    }
    if (path === "/api/ai/investigate") {
      postedLearnRequests.push(body);
      if (body.confirm_learn) {
        return {
          ok: true,
          saved_learning: true,
          knowledge_entry: { id: "k-q-1", title: body.title, category: body.category || "false_positive", tags: body.tags || [] },
          result: {
            entry_id: "pq-saved-" + postedLearnRequests.length,
            chat_id: body.chat_id || "default",
            mode: "knowledge_learn",
            question: body.question,
            answer_markdown: "Saved rule for " + body.event_key + " / " + (body.chat_id || "default"),
          },
        };
      }
      if (String(body.question || "").startsWith("/learn ")) {
        const preview = {
          ok: true,
          learn_preview: {
            title: "Rule for " + body.chat_id,
            content: body.question.slice(7),
            category: "false_positive",
            tags: ["queue"],
          },
        };
        if (String(body.question).includes("ASYNC_SWITCH")) {
          return await new Promise((resolve) => {
            resolveDeferredQueueLearn = () => resolve(preview);
          });
        }
        return preview;
      }
    }
    if (path.startsWith("/api/queue/chats/") && method === "PATCH") {
      const cid = path.split("/api/queue/chats/")[1];
      const list = chatsByEvent[body.event_key] || [];
      const hit = list.find((c) => c.chat_id === cid);
      if (hit) hit.title = body.title;
      return { ok: true, chat: hit };
    }
    if (path === "/api/status") return { ok: true, ui_prefs: {} };
    return { ok: true };
  },
};

const documentStub = {
  documentElement: { setAttribute: () => {}, removeAttribute: () => {} },
  body: { style: {}, appendChild: () => {}, removeChild: () => {} },
  getElementById: (id) => elements[id] || null,
  querySelector: () => null,
  querySelectorAll: () => [],
  addEventListener: () => {},
  createElement: (tag) => makeNode(tag, ""),
  createTextNode: (txt) => {
    const n = makeNode("#text", "");
    n.textContent = String(txt || "");
    return n;
  },
};

const windowStub = {
  SOCLensAPI: apiStub,
  SOCLensCtxMenu: { escapeHtml: (s) => String(s || ""), attachContextTrigger: () => {}, createParityButton: () => makeNode("button", "") },
  localStorage: {
    getItem: (k) => (localStore.has(k) ? localStore.get(k) : null),
    setItem: (k, v) => { localStore.set(k, String(v)); },
  },
  dispatchEvent: () => {},
  addEventListener: () => {},
  innerWidth: 1440,
  innerHeight: 900,
};

const ctx = {
  window: windowStub,
  document: documentStub,
  CustomEvent: function (name, opts) { return { type: name, detail: (opts || {}).detail }; },
  AbortController,
  AbortSignal,
  URLSearchParams,
  Intl,
  Map,
  Set,
  Date,
  Math,
  Number,
  String,
  Boolean,
  Object,
  Array,
  JSON,
  Promise,
  console,
  setTimeout,
  clearTimeout,
};
ctx.globalThis = ctx;

(async () => {
  const pathMod = require("path");
  vm.runInNewContext(fs.readFileSync(process.argv[1], "utf8"), ctx);
  vm.runInNewContext(fs.readFileSync(process.argv[2], "utf8"), ctx);
  vm.runInNewContext(fs.readFileSync(pathMod.join(pathMod.dirname(process.argv[3]), "queue", "models_and_normalizers.js"), "utf8"), ctx);
  vm.runInNewContext(fs.readFileSync(process.argv[3], "utf8"), ctx);

  const shell = windowStub.SOCLensShell;
  const views = windowStub.SOCLensViews;
  const freeView = views.get("free-chat");
  const queueView = views.get("queue-chat");

  freeView.init(shell);
  queueView.init(shell);
  await new Promise((r) => setTimeout(r, 40));

  // === PART A: FREE-FORM PER-THREAD ISOLATION ===
  const getThreadRow = (titleSub) =>
    elements.ffThreadList.querySelectorAll(".ff-thread-item").find((n) => walkText(n).includes(titleSub));

  // 1. Start in Thread One: verify per-thread composer draft, template, lookback, provider isolation
  elements.ffInput.value = "Draft only for Thread One";
  elements.ffTemplateSelect.value = "threat_hunt";
  elements.ffTemplateSelect.dispatchEvent("change");
  elements.ffLookback.value = "168";
  elements.ffLookback.dispatchEvent("change");

  // Switch to Thread Two: must NOT carry Thread One's draft/template/lookback
  const row2 = getThreadRow("Thread Two");
  if (!row2) throw new Error("Missing Thread Two in sidebar");
  row2.click();
  await new Promise((r) => setTimeout(r, 25));

  if (elements.ffInput.value !== "") {
    throw new Error("Expected Thread Two draft to be empty, got: " + elements.ffInput.value);
  }
  if (elements.ffTemplateSelect.value !== "freeform") {
    throw new Error("Expected Thread Two template to stay freeform, got: " + elements.ffTemplateSelect.value);
  }
  if (elements.ffProviderSelect.value !== "openai" || elements.ffModelSelect.value !== "gpt-4o") {
    throw new Error("Expected Thread Two provider/model openai/gpt-4o, got: " + elements.ffProviderSelect.value + "/" + elements.ffModelSelect.value);
  }

  // Switch back to Thread One -> restores Thread One draft, template, lookback, provider
  getThreadRow("Thread One").click();
  await new Promise((r) => setTimeout(r, 25));
  if (elements.ffInput.value !== "Draft only for Thread One") {
    throw new Error("Expected Thread One draft restored, got: " + elements.ffInput.value);
  }
  if (elements.ffTemplateSelect.value !== "threat_hunt") {
    throw new Error("Expected Thread One template restored");
  }

  // 2. Run /learn in Thread One, switch to Thread Two BEFORE learn_preview resolves, verify zero bleed!
  elements.ffInput.value = "/learn benign nightly curl from monitor-01";
  elements.ffSendBtn.click();
  await new Promise((r) => setTimeout(r, 15));

  // Switch to Thread Two while Thread One's /learn SSE request is still in-flight!
  getThreadRow("Thread Two").click();
  await new Promise((r) => setTimeout(r, 20));

  // Thread Two must NOT show Stop button or Thread One's streaming banner
  if (!elements.ffStopBtn.classList.contains("sl-hidden")) {
    throw new Error("Expected Stop button hidden when switching to idle Thread Two");
  }
  if (elements.ffSendBtn.disabled) {
    throw new Error("Expected Send button enabled in idle Thread Two");
  }

  // Now Thread One's SSE returns learn_preview + done while viewing Thread Two!
  const ctl1 = streamControls.get("t-1");
  ctl1.handlers.on_learn_preview({
    thread_id: "t-1",
    title: "Monitor-01 Nightly Curl",
    content: "Benign curl from monitor-01",
    category: "false_positive",
    tags: ["monitor"],
  });
  ctl1.handlers.on_done({ thread_id: "t-1", status: "learn_preview" });
  ctl1.resolve();
  await new Promise((r) => setTimeout(r, 20));

  // CRITICAL CHECK: Viewing Thread Two MUST keep #ffLearnConfirmBar hidden!
  if (!elements.ffLearnConfirmBar.classList.contains("sl-hidden")) {
    throw new Error("BUG REGRESSION: /learn bar from Thread One popped up while viewing Thread Two!");
  }

  // Switch back to Thread One -> #ffLearnConfirmBar now appears ONLY in Thread One!
  getThreadRow("Thread One").click();
  await new Promise((r) => setTimeout(r, 20));
  if (elements.ffLearnConfirmBar.classList.contains("sl-hidden")) {
    throw new Error("Expected #ffLearnConfirmBar visible when returning to Thread One");
  }
  const titleInp = (elements.ffLearnConfirmBar._learnInputs && elements.ffLearnConfirmBar._learnInputs.titleInp) || elements.ffLearnConfirmBar.querySelectorAll("input")[0];
  if (!titleInp || titleInp.value !== "Monitor-01 Nightly Curl") {
    throw new Error("Expected Thread One learn title preserved");
  }
  titleInp.value = "Edited Title In Thread One";
  titleInp.dispatchEvent("input");

  // Switch away to Thread Two and back -> edited learn title still isolated to Thread One!
  getThreadRow("Thread Two").click();
  await new Promise((r) => setTimeout(r, 15));
  if (!elements.ffLearnConfirmBar.classList.contains("sl-hidden")) {
    throw new Error("Expected #ffLearnConfirmBar hidden in Thread Two after edit in Thread One");
  }
  getThreadRow("Thread One").click();
  await new Promise((r) => setTimeout(r, 15));
  const titleInpAgain = (elements.ffLearnConfirmBar._learnInputs && elements.ffLearnConfirmBar._learnInputs.titleInp) || elements.ffLearnConfirmBar.querySelectorAll("input")[0];
  if (!titleInpAgain || titleInpAgain.value !== "Edited Title In Thread One") {
    throw new Error("Expected edited /learn bar title preserved in Thread One");
  }

  // 3. Concurrent independent streams in Thread One & Thread Two + per-thread Stop button
  elements.ffInput.value = "Investigate host A";
  elements.ffSendBtn.click();
  await new Promise((r) => setTimeout(r, 10));

  getThreadRow("Thread Two").click();
  await new Promise((r) => setTimeout(r, 15));
  elements.ffInput.value = "Investigate host B";
  elements.ffSendBtn.click();
  await new Promise((r) => setTimeout(r, 10));

  if (abortedThreads.length !== 0) {
    throw new Error("Expected concurrent Thread Two send NOT to abort Thread One; aborted=" + JSON.stringify(abortedThreads));
  }
  // Clicking Stop in Thread Two aborts ONLY t-2, not t-1
  elements.ffStopBtn.click();
  await new Promise((r) => setTimeout(r, 15));
  if (JSON.stringify(abortedThreads) !== JSON.stringify(["t-2"])) {
    throw new Error("Expected Stop in Thread Two to abort only t-2, got: " + JSON.stringify(abortedThreads));
  }
  // Finish t-1 cleanly
  const ctl1b = streamControls.get("t-1");
  ctl1b.handlers.on_done({ thread_id: "t-1", content: "Host A benign" });
  ctl1b.resolve();
  await new Promise((r) => setTimeout(r, 15));

  // === PART B: QUEUE TRIAGE PER-(event_key, chat_id) ISOLATION ===
  queueView.onShow({ focusKey: "splunk_es::default::es-1" });
  await new Promise((r) => setTimeout(r, 40));
  elements.qOpenChatPopoutBtn.click();
  await new Promise((r) => setTimeout(r, 40));

  // Put a draft in (es-1, default) and switch to tab qchat-2 -> draft must clear
  elements.queueChatInput.value = "Alert 1 default draft";
  elements.queueChatInput.dispatchEvent("input");
  const getTabByName = (name) =>
    elements.queueChatTabsBar.querySelectorAll(".q-chat-tab").find((b) => walkText(b).includes(name));
  const qchat2Tab = getTabByName("Forensics Tab");
  if (!qchat2Tab) throw new Error("Missing Forensics Tab (qchat-2) button");
  qchat2Tab.click();
  await new Promise((r) => setTimeout(r, 20));
  if (elements.queueChatInput.value !== "") {
    throw new Error("Expected qchat-2 draft empty, got: " + elements.queueChatInput.value);
  }

  // Trigger ASYNC_SWITCH /learn in (es-1, qchat-2), then immediately switch back to (es-1, default) BEFORE response!
  elements.queueChatInput.value = "/learn ASYNC_SWITCH internal lab rule";
  elements.queueChatSendBtn.click();
  await new Promise((r) => setTimeout(r, 15));

  const defaultTab1 = getTabByName("Main Triage Chat");
  if (!defaultTab1) throw new Error("Missing Main Triage Chat tab button");
  defaultTab1.click();
  await new Promise((r) => setTimeout(r, 15));
  if (elements.queueChatInput.value !== "Alert 1 default draft") {
    throw new Error("Expected Alert 1 default draft restored, got: " + elements.queueChatInput.value);
  }

  // Resolve qchat-2's /learn preview AFTER user already switched to default tab!
  resolveDeferredQueueLearn();
  await new Promise((r) => setTimeout(r, 25));

  // CRITICAL CHECK: viewing (es-1, default) MUST NOT show qchat-2's /learn bar!
  if (!elements.queueLearnConfirmBar.classList.contains("sl-hidden")) {
    throw new Error("BUG REGRESSION: Queue /learn bar from qchat-2 popped up in default tab!");
  }

  // Switch to qchat-2 -> /learn bar appears!
  getTabByName("Forensics Tab").click();
  await new Promise((r) => setTimeout(r, 20));
  if (elements.queueLearnConfirmBar.classList.contains("sl-hidden")) {
    throw new Error("Expected Queue /learn bar visible when returning to qchat-2");
  }

  // Switch to Alert Two (es-2, default) -> /learn bar MUST hide!
  const rowEv2 = findNodeById(elements.queueTableBody, "qrow-splunk_es__default__es-2");
  if (!rowEv2) throw new Error("Missing queue row for es-2");
  rowEv2.click();
  await new Promise((r) => setTimeout(r, 35));
  if (!elements.queueLearnConfirmBar.classList.contains("sl-hidden")) {
    throw new Error("BUG REGRESSION: Queue /learn bar from es-1 popped up on es-2!");
  }

  // Run synchronous /learn on (es-2, default) -> shows ONLY on (es-2, default), confirming saves with es-2 & default
  elements.queueChatInput.value = "/learn es-2 benign service account";
  elements.queueChatSendBtn.click();
  await new Promise((r) => setTimeout(r, 25));
  if (elements.queueLearnConfirmBar.classList.contains("sl-hidden")) {
    throw new Error("Expected Queue /learn bar visible on es-2 default");
  }
  const qConfirmBtn = elements.queueLearnConfirmBar.querySelectorAll("button").find((b) => /save|confirm/i.test(b.textContent || ""));
  if (!qConfirmBtn) throw new Error("Missing Queue Save/Confirm Learn button");
  qConfirmBtn.click();
  await new Promise((r) => setTimeout(r, 25));
  const saveCall = postedLearnRequests.find((r) => r.confirm_learn === true);
  if (!saveCall || saveCall.event_key !== "splunk_es::default::es-2" || saveCall.chat_id !== "default") {
    throw new Error("Expected confirm_learn for es-2 default, got: " + JSON.stringify(saveCall));
  }

  // Switch back to es-1 -> restores es-1's last active tab (qchat-2) with its own /learn bar, while default tab stays clean!
  findNodeById(elements.queueTableBody, "qrow-splunk_es__default__es-1").click();
  await new Promise((r) => setTimeout(r, 35));
  if (elements.queueLearnConfirmBar.classList.contains("sl-hidden")) {
    throw new Error("Expected es-1 last active tab (qchat-2) to restore its own /learn bar");
  }
  const restoredQTitle = elements.queueLearnConfirmBar._learnInputs && elements.queueLearnConfirmBar._learnInputs.titleInp
    ? elements.queueLearnConfirmBar._learnInputs.titleInp.value
    : "";
  if (restoredQTitle !== "Rule for qchat-2") {
    throw new Error("Expected qchat-2 learn rule title on es-1, got: " + restoredQTitle);
  }
  getTabByName("Main Triage Chat").click();
  await new Promise((r) => setTimeout(r, 20));
  if (!elements.queueLearnConfirmBar.classList.contains("sl-hidden")) {
    throw new Error("Expected es-1 default tab to have no /learn bar");
  }
  getTabByName("Forensics Tab").click();
  await new Promise((r) => setTimeout(r, 20));
  if (elements.queueLearnConfirmBar.classList.contains("sl-hidden")) {
    throw new Error("Expected es-1 qchat-2 to still retain its own /learn bar");
  }

  console.log("DUAL_CHAT_ISOLATION_VM_OK");
})().catch((err) => {
  console.error(err && err.stack ? err.stack : String(err));
  process.exit(1);
});
"""
    proc = subprocess.run(
        [
            node_bin,
            "-e",
            node_script,
            str(STATIC_DIR / "app.js"),
            str(STATIC_DIR / "views" / "free_chat.js"),
            str(STATIC_DIR / "views" / "queue_closeout.js"),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"Node VM dual-chat isolation check failed:\n{proc.stdout}\n{proc.stderr}"
    assert "DUAL_CHAT_ISOLATION_VM_OK" in proc.stdout


def test_multi_instance_alert_snapshot_hydration_and_distributed_lease(
    tmp_path: Path, monkeypatch: Any
) -> None:
    """Verify cross-instance alert_snapshots hydration, SSE cache_updated, and sync_leases."""
    shared_db = tmp_path / "shared_sync_cases.db"
    db_cfg = DatabaseConfig(backend="sqlite", sqlite_path=str(shared_db))

    ws_a = tmp_path / "ws_a"
    ws_b = tmp_path / "ws_b"
    ws_a.mkdir()
    ws_b.mkdir()

    monkeypatch.setenv("SOCLENS_SESSION_FILE", str(tmp_path / "session_shared.json"))
    app_a = create_app(workspace_dir=ws_a, dry_run=True)
    app_b = create_app(workspace_dir=ws_b, dry_run=True)
    rt_a = app_a.state.runtime
    rt_b = app_b.state.runtime

    try:
        st_a = StorageManager(db_cfg)
        st_b = StorageManager(db_cfg)
        rt_a.storage = st_a
        rt_b.storage = st_b
        rt_a.alert_cache.rebind_storage(st_a)
        rt_b.alert_cache.rebind_storage(st_b)
        rt_a.set_analyst_identity("alice", persist=False)
        rt_b.set_analyst_identity("bob", persist=False)

        # 1. Distributed lease: Instance A acquires; Instance B is blocked until A releases
        acq_a, info_a = st_a.try_acquire_sync_lease(
            "alert_refresh:splunk_es",
            scope="alert_refresh",
            source="splunk_es",
            timeframe="last_24h",
            holder_id="alice",
            instance_id=rt_a._instance_id,
            ttl_seconds=30.0,
        )
        assert acq_a is True
        assert info_a["holder_id"] == "alice"

        acq_b, info_b = st_b.try_acquire_sync_lease(
            "alert_refresh:splunk_es",
            scope="alert_refresh",
            source="splunk_es",
            timeframe="last_24h",
            holder_id="bob",
            instance_id=rt_b._instance_id,
            ttl_seconds=30.0,
        )
        assert acq_b is False
        assert info_b["holder_id"] == "alice"

        # 2. Instance B's _run_with_distributed_lease skips upstream API when A holds lease or DB is fresh
        b_preload_calls: list[str] = []

        def _fake_b_preload(source: str, **kwargs: Any) -> str:
            b_preload_calls.append(source)
            return "done"

        monkeypatch.setattr(rt_b, "_preload_single_source", _fake_b_preload)

        # Release A's lease after writing a fresh snapshot to shared DB
        fetched_ts = time.time()
        st_a.upsert_alerts_snapshot(
            "splunk_es",
            [{"id": "notable-101", "rule_name": "Shared Notable", "urgency": "high"}],
            timeframe="last_24h",
            fetched_at=fetched_ts,
        )
        st_a.release_sync_lease(
            "alert_refresh:splunk_es",
            instance_id=rt_a._instance_id,
            status="idle",
            last_fetched_at=fetched_ts,
        )

        # Instance B should hydrate from DB without calling _preload_single_source
        res_b = rt_b._run_with_distributed_lease(
            "splunk_es",
            force_refresh=True,
            timeframe="last_24h",
        )
        assert res_b in ("cached", "cached_shared")
        assert b_preload_calls == []
        cached_b = rt_b.alert_cache.get("splunk_es")
        assert cached_b is not None
        assert len(cached_b.items) == 1
        assert cached_b.items[0]["id"] == "notable-101"

        # 3. Continuous live-sync watcher on Instance B hydrates new DB snapshots & emits cache_updated
        async def _verify_live_snapshot_hydration() -> None:
            sub = rt_b.sse_bus.subscribe()
            try:
                await asyncio.sleep(1.2)
                while not sub.queue.empty():
                    sub.queue.get_nowait()

                newer_ts = time.time() + 10.0
                st_a.upsert_alerts_snapshot(
                    "splunk_es",
                    [
                        {"id": "notable-101", "rule_name": "Shared Notable", "urgency": "high"},
                        {"id": "notable-102", "rule_name": "Newer Notable", "urgency": "critical"},
                    ],
                    timeframe="last_24h",
                    fetched_at=newer_ts,
                )

                deadline = asyncio.get_running_loop().time() + 4.5
                got_cache_updated = False
                while asyncio.get_running_loop().time() < deadline:
                    rem = max(0.1, deadline - asyncio.get_running_loop().time())
                    item = await asyncio.wait_for(sub.queue.get(), timeout=rem)
                    if item is None:
                        break
                    ev_type, ev_data = item
                    if (
                        ev_type == "cache_updated"
                        and ev_data.get("source") == "splunk_es"
                        and ev_data.get("count") == 2
                    ):
                        got_cache_updated = True
                        break

                assert got_cache_updated is True
                updated_entry = rt_b.alert_cache.get("splunk_es")
                assert updated_entry is not None
                assert len(updated_entry.items) == 2
            finally:
                rt_b.sse_bus.unsubscribe(sub)

        asyncio.run(_verify_live_snapshot_hydration())
    finally:
        rt_a.cleanup()
        rt_b.cleanup()


def test_per_source_refresh_intervals_and_delta_merge(monkeypatch: Any) -> None:
    """Verify per-source default intervals (ES/S1=5m, RF=60m), overrides, and delta merge."""
    from soclens.events import (
        CACHE_SOURCE_ES,
        CACHE_SOURCE_RF,
        CACHE_SOURCE_RF_PLAYBOOK,
        CACHE_SOURCE_S1,
        get_source_refresh_seconds,
        merge_delta_items,
    )

    assert get_source_refresh_seconds(CACHE_SOURCE_ES) == 300
    assert get_source_refresh_seconds(CACHE_SOURCE_S1) == 300
    assert get_source_refresh_seconds(CACHE_SOURCE_RF) == 3600
    assert get_source_refresh_seconds(CACHE_SOURCE_RF_PLAYBOOK) == 3600

    monkeypatch.setenv("SOCLENS_REFRESH_SECONDS_SPLUNK_ES", "120")
    assert get_source_refresh_seconds(CACHE_SOURCE_ES) == 120

    now = time.time()
    existing = [
        {"id": "n-1", "title": "Old title", "timestamp": now - 100.0},
        {"id": "n-expired", "title": "Expired", "timestamp": now - 90000.0},
    ]
    new_delta = [
        {"id": "n-1", "title": "Updated title", "timestamp": now - 10.0},
        {"id": "n-2", "title": "Brand new", "timestamp": now - 5.0},
    ]
    merged = merge_delta_items(existing, new_delta, max_age_seconds=86400.0, now=now)
    ids = [m["id"] for m in merged]
    assert ids == ["n-1", "n-2"]
    assert merged[0]["title"] == "Updated title"


def test_round_robin_peer_election_hard_block_and_delta_refresh(
    tmp_path: Path, monkeypatch: Any
) -> None:
    """Verify round-robin peer election, hard sync block + UI lease payload, and delta fetch."""
    shared_db = tmp_path / "shared_rr.db"
    db_cfg = DatabaseConfig(backend="sqlite", sqlite_path=str(shared_db))

    ws_a = tmp_path / "ws_rr_a"
    ws_b = tmp_path / "ws_rr_b"
    ws_a.mkdir()
    ws_b.mkdir()
    monkeypatch.setenv("SOCLENS_SESSION_FILE", str(tmp_path / "session_rr.json"))

    class _FakeES:
        def __init__(self) -> None:
            self.calls: list[dict[str, Any]] = []

        def list_notables(self, **kwargs: Any) -> list[dict[str, Any]]:
            self.calls.append(dict(kwargs))
            return [{"id": "es-delta-2", "rule_name": "Delta Notable", "_time": time.time()}]

    fake_es = _FakeES()
    app_a = create_app(
        workspace_dir=ws_a,
        bootstrap_token="rr-tok-a",
        dry_run=True,
        session_state={"splunk_es_client": fake_es, "preload_alerts": False},
    )
    app_b = create_app(
        workspace_dir=ws_b,
        bootstrap_token="rr-tok-b",
        dry_run=True,
        session_state={"splunk_es_client": fake_es, "preload_alerts": False},
    )
    rt_a = app_a.state.runtime
    rt_b = app_b.state.runtime

    try:
        st_a = StorageManager(db_cfg)
        st_b = StorageManager(db_cfg)
        rt_a.storage = st_a
        rt_b.storage = st_b
        rt_a.alert_cache.rebind_storage(st_a)
        rt_b.alert_cache.rebind_storage(st_b)
        rt_a.set_analyst_identity("alice", persist=False)
        rt_b.set_analyst_identity("bob", persist=False)

        # 1. Peer heartbeat registration + deterministic round-robin
        st_a.upsert_sync_peer_heartbeat(rt_a._instance_id, holder_id="alice", ttl_seconds=45.0)
        st_b.upsert_sync_peer_heartbeat(rt_b._instance_id, holder_id="bob", ttl_seconds=45.0)
        peers = st_a.list_active_sync_peers()
        assert len(peers) == 2

        # 2. Hard block: when A holds active lease, B returns locked_by_peer without calling ES
        from soclens.events import CACHE_SOURCE_ES

        acq_a, _ = st_a.try_acquire_sync_lease(
            f"alert_refresh:{CACHE_SOURCE_ES}",
            scope="alert_refresh",
            source=CACHE_SOURCE_ES,
            holder_id="alice",
            instance_id=rt_a._instance_id,
            ttl_seconds=30.0,
        )
        assert acq_a is True
        res_b = rt_b._run_with_distributed_lease(
            CACHE_SOURCE_ES, force_refresh=True, wait_timeout=0.0
        )
        assert res_b == "locked_by_peer"
        assert fake_es.calls == []

        # /api/queue surfaces active sync_leases to the UI
        hdr_b = _auth_headers(app_b, "rr-tok-b")
        q_resp = asyncio.run(
            _call_asgi(
                app_b,
                "GET",
                "/api/queue",
                query_string="sources=splunk_es&refresh=0",
                headers=hdr_b,
            )
        )
        assert q_resp.status == 200
        qj = q_resp.json()
        assert len(qj["sync_leases"]) == 1
        assert qj["sync_leases"][0]["holder_id"] == "alice"

        st_a.release_sync_lease(f"alert_refresh:{CACHE_SOURCE_ES}", instance_id=rt_a._instance_id)

        # 3. Delta-only refresh uses earliest >= fetched_at - 60s and merges into existing cache
        base_ts = time.time() - 180.0
        rt_a.alert_cache.put(
            CACHE_SOURCE_ES,
            [{"id": "es-old-1", "rule_name": "Existing Notable", "_time": base_ts}],
            timeframe="last_24h",
            fetched_at=base_ts,
        )
        res_a = rt_a._run_with_distributed_lease(
            CACHE_SOURCE_ES, force_refresh=True, delta_only=True
        )
        assert res_a == "done"
        assert len(fake_es.calls) == 1
        assert fake_es.calls[0].get("earliest") not in (None, "-24h@h")
        merged_entry = rt_a.alert_cache.get(CACHE_SOURCE_ES)
        assert merged_entry is not None
        assert {it["id"] for it in merged_entry.items} == {"es-old-1", "es-delta-2"}

        # 4. Clean heartbeat removal
        assert st_b.remove_sync_peer_heartbeat(rt_b._instance_id) is True
        assert [p["instance_id"] for p in st_a.list_active_sync_peers()] == [rt_a._instance_id]
    finally:
        rt_a.cleanup()
        rt_b.cleanup()


def test_admin_cluster_status_endpoint_and_ui_contract(tmp_path: Path, monkeypatch: Any) -> None:
    """Verify /api/admin/cluster-status returns peers, sync leases, schedules, and live activity."""
    monkeypatch.setenv("SOCLENS_SESSION_FILE", str(tmp_path / "session_admin_cs.json"))
    app = create_app(
        workspace_dir=tmp_path,
        admin_enabled=True,
        bootstrap_token="admin-cs-tok",
        dry_run=True,
    )
    rt = app.state.runtime
    try:
        rt.storage.upsert_sync_peer_heartbeat(
            rt._instance_id, holder_id="alice", workstation_id="ws-alice", ttl_seconds=45.0
        )
        rt.storage.try_acquire_sync_lease(
            "alert_refresh:es_notables_24h",
            scope="alert_refresh",
            source="es_notables_24h",
            holder_id="alice",
            instance_id=rt._instance_id,
            ttl_seconds=30.0,
        )
        rt.storage.upsert_live_chat_state(
            scope_type="queue",
            scope_id="splunk_es::default::n-1",
            actor_id="alice",
            client_id="tab-1",
            kind="typing",
            payload={"status": "typing"},
            ttl_seconds=15.0,
        )
        hdrs = _auth_headers(app, "admin-cs-tok")
        res = asyncio.run(_call_asgi(app, "GET", "/api/admin/cluster-status", headers=hdrs))
        assert res.status == 200
        body = res.json()
        assert body["ok"] is True
        assert any(p["analyst_id"] == "alice" and p["is_self"] for p in body["peers"])
        assert any(
            s["source"] == "es_notables_24h" and s["status"] == "running" and s["holder_id"] == "alice"
            for s in body["sources"]
        )
        assert any(
            a["actor_id"] == "alice" and a["scope_id"] == "splunk_es::default::n-1"
            for a in body["live_activity"]
        )

        admin_js = (STATIC_DIR / "views" / "admin_workbench.js").read_text(encoding="utf-8")
        assert "/api/admin/cluster-status" in admin_js
        assert "Live Cluster, Sync & Activity" in admin_js
        assert "cs.max_cache_days" in admin_js
        assert "data.max_cache_days" not in admin_js
    finally:
        rt.cleanup()


def test_admin_dashboard_renders_cluster_status_without_reference_error(
    tmp_path: Path, monkeypatch: Any
) -> None:
    """Verify Diagnostics & DB renders real /api/admin/dashboard data and error states cleanly in JS."""
    monkeypatch.setenv("SOCLENS_SESSION_FILE", str(tmp_path / "session_admin_dash_vm.json"))
    app = create_app(
        workspace_dir=tmp_path,
        admin_enabled=True,
        bootstrap_token="admin-dash-vm-tok",
        dry_run=True,
    )
    rt = app.state.runtime
    try:
        rt.storage.upsert_sync_peer_heartbeat(
            rt._instance_id, holder_id="alice", workstation_id="ws-alice", ttl_seconds=45.0
        )
        hdrs = _auth_headers(app, "admin-dash-vm-tok")
        dash_res = asyncio.run(_call_asgi(app, "GET", "/api/admin/dashboard", headers=hdrs))
        assert dash_res.status == 200
        dash_payload = dash_res.json()
    finally:
        rt.cleanup()

    node_bin = shutil.which("node")
    if not node_bin:
        pytest.skip("node binary unavailable for Admin Diagnostics & DB DOM/VM check")

    node_script = """
const fs = require("fs");
const vm = require("vm");

function makeEl(tag) {
  const attrs = {};
  const classes = new Set();
  const node = {
    tagName: String(tag || "div").toUpperCase(),
    id: "",
    className: "",
    textContent: "",
    value: "",
    checked: false,
    disabled: false,
    selected: false,
    title: "",
    scrollTop: 0,
    style: {},
    children: [],
    parentNode: null,
    classList: {
      add: (c) => classes.add(c),
      remove: (c) => classes.delete(c),
      toggle: (c, f) => {
        if (f === undefined) { if (classes.has(c)) classes.delete(c); else classes.add(c); }
        else if (f) classes.add(c);
        else classes.delete(c);
      },
      contains: (c) => classes.has(c),
    },
    setAttribute: (k, v) => {
      attrs[k] = String(v);
      if (k === "id") node.id = String(v);
    },
    getAttribute: (k) => (Object.prototype.hasOwnProperty.call(attrs, k) ? attrs[k] : null),
    addEventListener: () => {},
    querySelectorAll: () => [],
    appendChild: (child) => {
      if (child && typeof child === "object") {
        child.parentNode = node;
        node.children.push(child);
      }
      return child;
    },
    removeChild: (child) => {
      node.children = node.children.filter((c) => c !== child);
      return child;
    },
  };
  Object.defineProperty(node, "innerHTML", {
    get: () => node.textContent,
    set: (v) => {
      if (v === "") node.children = [];
      node.textContent = String(v || "");
    },
  });
  return node;
}

function findById(root, id) {
  if (!root || typeof root !== "object") return null;
  if (root.id === id) return root;
  for (const ch of root.children || []) {
    const found = findById(ch, id);
    if (found) return found;
  }
  return null;
}

function collectText(root) {
  if (!root || typeof root !== "object") return "";
  const parts = [];
  if (root.textContent) parts.push(root.textContent);
  for (const ch of root.children || []) {
    const t = collectText(ch);
    if (t) parts.push(t);
  }
  return parts.join("\\n");
}

const adminRoot = makeEl("section");
adminRoot.id = "view-admin";

const views = new Map();
const toasts = [];
let shouldFail = false;
const dashPayload = JSON.parse(process.argv[2]);

const sandbox = {
  console,
  setTimeout,
  clearTimeout,
  document: {
    body: makeEl("body"),
    createElement: (tag) => makeEl(tag),
    getElementById: (id) => {
      if (id === "view-admin") return adminRoot;
      return findById(adminRoot, id);
    },
  },
  window: {
    SOCLensViews: { register: (id, def) => views.set(id, def) },
    SOCLensAPI: {
      apiFetch: async (path) => {
        if (path === "/api/admin/dashboard") {
          if (shouldFail) throw new Error("simulated backend failure");
          return dashPayload;
        }
        if (path === "/api/admin/cluster-status") return dashPayload.cluster_status;
        return { ok: true };
      },
      formatTs: (s) => String(s || ""),
    },
    SOCLensCtxMenu: null,
  },
};
sandbox.window.window = sandbox.window;
sandbox.window.document = sandbox.document;
vm.createContext(sandbox);
vm.runInContext(fs.readFileSync(require("path").join(require("path").dirname(process.argv[1]), "admin", "helpers.js"), "utf8"), sandbox);
vm.runInContext(fs.readFileSync(process.argv[1], "utf8"), sandbox);

(async () => {
  const adminView = views.get("admin");
  if (!adminView) throw new Error("admin view not registered");
  const shellApi = {
    isAdminEnabled: () => true,
    isDryRun: () => false,
    getState: () => ({ adminEnabled: true, tier2Enabled: true, dryRun: false }),
    showToast: (msg) => toasts.push(String(msg || "")),
    consumePendingPivot: () => null,
    applyStatusPayload: () => {},
    confirmDouble: async () => true,
    copyText: () => {},
  };
  adminView.init(shellApi);
  await adminView.onShow();
  await new Promise((r) => setTimeout(r, 25));

  const bodyEl = findById(adminRoot, "adminBodyContainer");
  const okText = collectText(bodyEl);
  if (toasts.length) {
    throw new Error("Unexpected toast errors: " + JSON.stringify(toasts));
  }
  if (!okText.includes("1. Process & Storage")) {
    throw new Error("Missing diagnostics summary card in rendered DOM");
  }
  if (!okText.includes("Data Source Sync Schedule & Leases (DB Cache Max 30d)")) {
    throw new Error("Missing cluster max cache days heading in rendered DOM");
  }
  if (!okText.includes("SOCLens API Surfaces & Authentication Matrix")) {
    throw new Error("Missing API surfaces table in rendered DOM");
  }

  shouldFail = true;
  await adminView.onShow();
  await new Promise((r) => setTimeout(r, 25));
  const errText = collectText(findById(adminRoot, "adminBodyContainer"));
  if (!errText.includes("Dashboard load failed:") || !errText.includes("simulated backend failure")) {
    throw new Error("Missing inline error banner on failed dashboard load");
  }
  console.log("ADMIN_DASHBOARD_VM_OK");
})().catch((err) => {
  console.error(err && err.stack ? err.stack : String(err));
  process.exit(1);
});
"""
    admin_js_path = STATIC_DIR / "views" / "admin_workbench.js"
    proc = subprocess.run(
        [node_bin, "-e", node_script, str(admin_js_path), json.dumps(dash_payload)],
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert proc.returncode == 0, f"Node VM check failed:\n{proc.stdout}\n{proc.stderr}"
    assert "ADMIN_DASHBOARD_VM_OK" in proc.stdout


def test_dual_chat_active_run_banners_stop_and_reload_reconnect_vm() -> None:
    """Issue #35: verify Free-Form + Queue banners, RUNNING/DONE badges, Stop buttons, and reload reconnect."""
    node_bin = shutil.which("node")
    if not node_bin:
        pytest.skip("node binary required for JS VM dual-chat active run checks")

    node_script = r"""
const fs = require("fs");
const vm = require("vm");

function makeClassList(initial = []) {
  const set = new Set(initial);
  return {
    add: (...c) => c.forEach((x) => x && set.add(String(x))),
    remove: (...c) => c.forEach((x) => set.delete(String(x))),
    contains: (c) => set.has(String(c)),
    toggle: (c, force) => {
      const k = String(c);
      if (force === undefined) {
        if (set.has(k)) { set.delete(k); return false; }
        set.add(k); return true;
      }
      if (force) set.add(k); else set.delete(k);
      return Boolean(force);
    },
    _dump: () => Array.from(set),
  };
}

function collectText(n) {
  if (!n) return "";
  const parts = [];
  if (n.textContent) parts.push(String(n.textContent));
  if (Array.isArray(n.children)) {
    for (const ch of n.children) parts.push(collectText(ch));
  }
  return parts.join(" ");
}

function makeNode(tagName, id = "") {
  const listeners = new Map();
  const attrs = new Map();
  const node = {
    tagName: String(tagName || "div").toUpperCase(),
    id: String(id || ""),
    children: [],
    parentNode: null,
    style: {},
    dataset: {},
    classList: makeClassList(),
    _className: "",
    _innerHTML: "",
    _textContent: "",
    value: "",
    disabled: false,
    title: "",
    scrollTop: 0,
    scrollHeight: 120,
    clientHeight: 100,
    get className() { return this._className; },
    set className(v) {
      this._className = String(v || "");
      this.classList = makeClassList(this._className.split(/\s+/).filter(Boolean));
    },
    get textContent() { return this._textContent; },
    set textContent(v) { this._textContent = v == null ? "" : String(v); },
    get innerHTML() { return this._innerHTML; },
    set innerHTML(v) {
      this._innerHTML = String(v || "");
      if (this._innerHTML === "") this.children = [];
    },
    appendChild(child) {
      if (child) {
        child.parentNode = this;
        this.children.push(child);
      }
      return child;
    },
    setAttribute(k, v) { attrs.set(String(k), String(v)); },
    getAttribute(k) { return attrs.has(String(k)) ? attrs.get(String(k)) : null; },
    addEventListener(ev, fn) {
      const k = String(ev);
      if (!listeners.has(k)) listeners.set(k, []);
      listeners.get(k).push(fn);
    },
    click() {
      if (this.disabled) return;
      const ev = { target: this, preventDefault: () => {}, stopPropagation: () => {} };
      for (const fn of listeners.get("click") || []) fn(ev);
    },
    focus() {},
    select() {},
    scrollIntoView() {},
    getBoundingClientRect() { return { left: 40, top: 40, width: 520, height: 600, right: 560, bottom: 640 }; },
    closest() { return null; },
    querySelectorAll(sel) {
      const out = [];
      const walk = (cur) => {
        for (const ch of cur.children || []) {
          if (
            (sel.startsWith(".") && ch.classList && ch.classList.contains(sel.slice(1)))
            || (sel.toLowerCase() === "button" && ch.tagName === "BUTTON")
          ) {
            out.push(ch);
          }
          walk(ch);
        }
      };
      walk(this);
      return out;
    },
  };
  return node;
}

const elements = {};
for (const [id, tag] of [
  ["ffThreadList", "div"],
  ["ffStream", "div"],
  ["ffChatTitle", "div"],
  ["ffOwnershipBadge", "span"],
  ["ffShareToggleBtn", "button"],
  ["ffLivePresenceBar", "div"],
  ["ffActiveRunBanner", "div"],
  ["ffBackgroundRunsBar", "div"],
  ["ffLearnConfirmBar", "div"],
  ["ffInput", "textarea"],
  ["ffSendBtn", "button"],
  ["ffStopBtn", "button"],
  ["ffNewThreadBtn", "button"],
  ["ffScopeTabs", "div"],
  ["ffThreadSearch", "input"],
  ["ffProviderSelect", "select"],
  ["ffModelSelect", "select"],
  ["ffManualModelInput", "input"],
  ["ffTemplateSelect", "select"],
  ["ffLookback", "select"],
  ["ffEnabledToolsBadge", "span"],
  ["ffModelStatusBadge", "span"],
  ["ffRefreshModelsBtn", "button"],
  ["qOpenChatPopoutBtn", "button"],
  ["queueChatPopoutBackdrop", "div"],
  ["queueChatWindow", "div"],
  ["queueActiveRunBanner", "div"],
  ["queueChatStream", "div"],
  ["queueChatTabsBar", "div"],
  ["queueChatLiveBar", "div"],
  ["queueLearnConfirmBar", "div"],
  ["queueChatInput", "textarea"],
  ["queueChatStopBtn", "button"],
  ["queueChatSendBtn", "button"],
  ["queueChatModeSelect", "select"],
  ["boundTicketBadge", "span"],
  ["queueTableBody", "tbody"],
  ["queueCountBadge", "span"],
  ["qFetchScopeNote", "span"],
  ["queueInspectorBody", "div"],
  ["queueDetailsDrawer", "div"],
  ["qdTitle", "span"],
  ["qdCloseBtn", "button"],
  ["closeModalBackdrop", "div"],
]) {
  elements[id] = makeNode(tag, id);
}
elements.ffActiveRunBanner.classList.add("sl-hidden");
elements.ffBackgroundRunsBar.classList.add("sl-hidden");
elements.ffStopBtn.classList.add("sl-hidden");
elements.queueActiveRunBanner.classList.add("sl-hidden");
elements.queueChatStopBtn.classList.add("sl-hidden");
elements.queueLearnConfirmBar.classList.add("sl-hidden");

const localStore = new Map();
localStore.set("soclens.clientId", "reloaded-tab-cid");
const nowSec = Math.floor(Date.now() / 1000) - 12;

const ffRuns = [
  {
    run_id: "run-ff-reconn",
    scope_type: "freeform",
    scope_id: "t-1",
    sub_id: "default",
    actor_id: "alice",
    client_id: "reloaded-tab-cid",
    provider: "copilot_directline",
    model: "Copilot Bot",
    status: "running",
    is_active: true,
    phase: "Waiting on Copilot Studio reply (12s)",
    active_tool: "splunk_search",
    started_at: nowSec,
    step_count: 2,
    partial_content: "Correlating host telemetry…",
  },
];
const qRuns = [
  {
    run_id: "run-q-reconn",
    scope_type: "queue",
    scope_id: "splunk_es::default::es-1",
    sub_id: "qchat-2",
    actor_id: "alice",
    client_id: "reloaded-tab-cid",
    provider: "m365_copilot",
    model: "M365 Chat",
    status: "running",
    is_active: true,
    phase: "Correlating Entra & Defender signals…",
    active_tool: "defender_hunt",
    started_at: nowSec,
    step_count: 3,
    partial_content: "Checking alert entities…",
  },
];
const stoppedRunIds = [];
let aiRunsFetchCount = 0;
const threadsDb = [
  { id: "t-1", title: "Thread One", owner_id: "alice", is_shared: false, messages: [{ id: "m1", role: "user", content: "Investigate host" }] },
  { id: "t-2", title: "Thread Two", owner_id: "alice", is_shared: false, messages: [{ id: "m2", role: "user", content: "Other hunt" }] },
];
const queueItems = [
  { id: "q-1", event_key: "splunk_es::default::es-1", source_kind: "splunk_es", source: "SPLUNK", native_id: "es-1", tenant: "TENANT_A", rule: "Suspicious Script", severity: "High", status: "New", timestamp: "2026-11-28T10:00:00Z" },
];
const chatsByEvent = {
  "splunk_es::default::es-1": [
    { chat_id: "default", title: "Main Triage Chat", panel_count: 0 },
    { chat_id: "qchat-2", title: "Forensics Tab", panel_count: 0 },
  ],
};

const apiStub = {
  generateId: (p) => String(p || "id") + "-1",
  broadcastSync: () => {},
  onStreamEvent: () => () => {},
  onBroadcastSync: () => {},
  streamSSEPost: () => Promise.resolve(),
  apiFetch: async (path, opts) => {
    const method = (opts && opts.method) || "GET";
    if (path.startsWith("/api/ai/runs/") && path.endsWith("/stop") && method === "POST") {
      const rid = decodeURIComponent(path.split("/api/ai/runs/")[1].split("/")[0]);
      stoppedRunIds.push(rid);
      return { ok: true, status: "cancelling", run_id: rid };
    }
    if (path.startsWith("/api/ai/runs")) {
      aiRunsFetchCount += 1;
      if (path.includes("scope_type=freeform")) return { ok: true, runs: ffRuns };
      if (path.includes("scope_type=queue")) return { ok: true, runs: qRuns };
      return { ok: true, runs: ffRuns.concat(qRuns) };
    }
    if (path.startsWith("/api/chat/presence")) {
      if (path.includes("scope_id=t-1")) {
        return {
          ok: true,
          states: [{
            scope_type: "freeform",
            scope_id: "t-1",
            sub_id: "default",
            actor_id: "alice",
            client_id: "reloaded-tab-cid",
            kind: "stream",
            payload: { status: "running", run_id: "run-ff-reconn", phase: "Waiting on Copilot Studio reply (12s)", content: "Live partial freeform token" },
          }],
        };
      }
      if (path.includes("scope_id=splunk_es")) {
        if (!qRuns[0].is_active) return { ok: true, states: [] };
        return {
          ok: true,
          states: [{
            scope_type: "queue",
            scope_id: "splunk_es::default::es-1",
            sub_id: "qchat-2",
            actor_id: "alice",
            client_id: "reloaded-tab-cid",
            kind: "stream",
            payload: { status: "running", run_id: "run-q-reconn", phase: "Correlating Entra & Defender signals…", content: "Live partial queue token" },
          }],
        };
      }
      return { ok: true, states: [] };
    }
    if (path.startsWith("/api/ai/threads") && method === "GET") {
      if (path.includes("/api/ai/threads/t-")) {
        const tid = path.split("/api/ai/threads/")[1].split("?")[0];
        return { ok: true, thread: threadsDb.find((x) => x.id === tid) };
      }
      return { ok: true, threads: threadsDb };
    }
    if (path.startsWith("/api/ai/models")) {
      return { ok: true, default_provider: "ollama", default_model: "llama3.2", providers: ["ollama"], templates: [] };
    }
    if (path === "/api/queue" || path.startsWith("/api/queue?")) {
      return { ok: true, items: queueItems, total: 1, warning_messages: [] };
    }
    if (path.startsWith("/api/ai/panels")) {
      return { ok: true, chats: chatsByEvent["splunk_es::default::es-1"], panels: [] };
    }
    if (path.startsWith("/api/queue/detail")) {
      return { ok: true, detail: { raw: {}, sections: [] } };
    }
    if (path.startsWith("/api/knowledge")) return { ok: true, items: [] };
    return { ok: true };
  },
};

const views = new Map();
const documentStub = {
  documentElement: { setAttribute: () => {}, removeAttribute: () => {} },
  body: { style: {}, appendChild: () => {}, removeChild: () => {} },
  getElementById: (id) => elements[id] || null,
  querySelector: () => null,
  querySelectorAll: () => [],
  addEventListener: () => {},
  createElement: (tag) => makeNode(tag, ""),
  createTextNode: (txt) => {
    const n = makeNode("#text", "");
    n.textContent = String(txt || "");
    return n;
  },
};
const windowStub = {
  SOCLensAPI: apiStub,
  SOCLensCtxMenu: { escapeHtml: (s) => String(s || ""), attachContextTrigger: () => {}, createParityButton: () => makeNode("button", "") },
  SOCLensViews: { register: (id, def) => views.set(id, def) },
  localStorage: { getItem: (k) => (localStore.has(k) ? localStore.get(k) : null), setItem: (k, v) => localStore.set(k, String(v)) },
  addEventListener: () => {},
  dispatchEvent: () => {},
  innerWidth: 1440,
  innerHeight: 900,
};
const ctx = {
  window: windowStub,
  document: documentStub,
  CustomEvent: function (name, opts) { return { type: name, detail: (opts || {}).detail }; },
  AbortController,
  AbortSignal,
  URLSearchParams,
  Intl,
  Map,
  Set,
  Date,
  Math,
  Number,
  String,
  Boolean,
  Object,
  Array,
  JSON,
  Promise,
  Error,
  console,
  setTimeout,
  clearTimeout,
  setInterval,
  clearInterval,
  encodeURIComponent,
  decodeURIComponent,
};
vm.createContext(ctx);
vm.runInContext(fs.readFileSync(process.argv[1], "utf8"), ctx);
vm.runInContext(fs.readFileSync(require("path").join(require("path").dirname(process.argv[2]), "queue", "models_and_normalizers.js"), "utf8"), ctx);
vm.runInContext(fs.readFileSync(process.argv[2], "utf8"), ctx);

let shellQueueItems = [];
const shellApi = {
  getState: () => ({ activeView: "free-chat", actorId: "alice", timezone: "UTC", chatVisibility: { showThinking: true, showTools: true } }),
  getActorId: () => "alice",
  getTabClientId: () => "reloaded-tab-cid",
  onTimezoneChange: () => {},
  onIdentityChange: () => {},
  onChatVisibilityChange: () => {},
  consumePendingPivot: () => null,
  registerCloseModalHandler: () => {},
  getChatVisibilityPrefs: () => ({ showThinking: true, showTools: true, showMatchedFindings: true }),
  saveChatVisibilityPrefs: () => {},
  setChatVisibilityPrefs: () => {},
  setQueueItems: (arr) => { shellQueueItems = Array.isArray(arr) ? arr : []; },
  countLines: (s) => String(s || "").split("\n").length,
  escapeHtml: (s) => String(s || ""),
  getAnalystIdentity: () => ({ actor_id: "alice", unlocked: true }),
  isDryRun: () => false,
  isKillSwitchActive: () => false,
  promptUserUnlock: async () => false,
  renderSafeMarkdown: (s) => String(s || ""),
  formatTimeOnly: () => "10:00",
  formatChatTimestamp: () => "10:00",
  formatTimestamp: () => "10:00",
  formatElapsedClock: () => "00:12",
  refreshAiRuns: () => {},
  showToast: () => {},
  switchView: () => {},
  findQueueItem: (k) => shellQueueItems.find((x) => x.event_key === k || x.id === k) || queueItems.find((x) => x.event_key === k) || null,
  copyText: () => {},
};

(async () => {
  const ff = views.get("free-chat");
  const qc = views.get("queue-chat");
  ff.init(shellApi);
  await ff.onShow();
  await new Promise((r) => setTimeout(r, 35));

  // 1. Free-Form: reloaded active run banner + Stop + sidebar badge + same-tab reconnect
  if (elements.ffActiveRunBanner.classList.contains("sl-hidden")) {
    throw new Error("Expected #ffActiveRunBanner visible after Free-Form reload");
  }
  if (!collectText(elements.ffActiveRunBanner).includes("Waiting on Copilot Studio reply")) {
    throw new Error("Expected Free-Form phase in banner: " + collectText(elements.ffActiveRunBanner));
  }
  if (!collectText(elements.ffThreadList).includes("RUNNING")) {
    throw new Error("Expected RUNNING badge in Free-Form sidebar: " + collectText(elements.ffThreadList));
  }
  if (!collectText(elements.ffStream).includes("Reconnected Live AI Stream")) {
    throw new Error("Expected same-tab reconnect preview in Free-Form stream: " + collectText(elements.ffStream));
  }
  const ffStopBannerBtn = elements.ffActiveRunBanner.querySelectorAll(".ff-banner-stop-btn")[0];
  if (!ffStopBannerBtn) throw new Error("Missing Stop AI button in Free-Form banner");
  ffStopBannerBtn.click();
  await new Promise((r) => setTimeout(r, 20));
  if (!stoppedRunIds.includes("run-ff-reconn")) {
    throw new Error("Expected Free-Form Stop AI click to stop run-ff-reconn, got: " + JSON.stringify(stoppedRunIds));
  }

  // 2. Queue: focus finding on qchat-2 -> banner, #queueChatStopBtn, row & tab badges, same-tab reload reconnect
  qc.init(shellApi);
  await new Promise((r) => setTimeout(r, 35));
  await qc.onShow({ focusKey: "splunk_es::default::es-1", chatId: "qchat-2", openPopout: true });
  await new Promise((r) => setTimeout(r, 35));

  if (elements.queueActiveRunBanner.classList.contains("sl-hidden")) {
    throw new Error("Expected #queueActiveRunBanner visible for active Queue run");
  }
  if (!collectText(elements.queueActiveRunBanner).includes("Correlating Entra & Defender signals")) {
    throw new Error("Expected Queue phase in banner: " + collectText(elements.queueActiveRunBanner));
  }
  if (elements.queueChatStopBtn.classList.contains("sl-hidden")) {
    throw new Error("Expected #queueChatStopBtn visible during active Queue triage");
  }
  if (!collectText(elements.queueTableBody).includes("RUNNING")) {
    throw new Error("Expected RUNNING badge on Queue table row: " + collectText(elements.queueTableBody));
  }
  if (!collectText(elements.queueChatTabsBar).includes("RUNNING")) {
    throw new Error("Expected RUNNING badge on active Queue chat tab: " + collectText(elements.queueChatTabsBar));
  }
  if (!collectText(elements.queueChatStream).includes("Reconnected Live AI Triage")) {
    throw new Error("Expected same-tab reconnect card in Queue stream (NOT filtered by client_id): " + collectText(elements.queueChatStream));
  }
  elements.queueChatStopBtn.click();
  await new Promise((r) => setTimeout(r, 20));
  if (!stoppedRunIds.includes("run-q-reconn")) {
    throw new Error("Expected Queue Stop button click to stop run-q-reconn, got: " + JSON.stringify(stoppedRunIds));
  }

  // 3. Background completion via SSE ai_run_updated updates in-memory without /api/ai/runs fetch storms
  elements.queueChatTabsBar.querySelectorAll(".q-chat-tab")[0].click(); // switch to Main Triage Chat
  await new Promise((r) => setTimeout(r, 20));
  const fetchesBeforeEvents = aiRunsFetchCount;
  ff.onStreamEvent("ai_run_updated", Object.assign({}, ffRuns[0], { status: "running", is_active: true, phase: "In-memory phase bump", step_count: 4 }));
  ff.onStreamEvent("ai_run_updated", Object.assign({}, ffRuns[0], { status: "cancelled", is_active: false, phase: "Stopped by analyst" }));
  qRuns[0] = Object.assign({}, qRuns[0], { is_active: false, status: "completed", phase: "Completed" });
  qc.onStreamEvent("ai_run_updated", qRuns[0]);
  await new Promise((r) => setTimeout(r, 35));
  if (aiRunsFetchCount !== fetchesBeforeEvents) {
    throw new Error("Expected zero /api/ai/runs HTTP refetches on ai_run_updated SSE events, got delta=" + (aiRunsFetchCount - fetchesBeforeEvents));
  }
  if (!elements.ffActiveRunBanner.classList.contains("sl-hidden")) {
    throw new Error("Expected #ffActiveRunBanner hidden after cancelled SSE ai_run_updated");
  }
  if (!collectText(elements.queueChatTabsBar).includes("DONE")) {
    throw new Error("Expected DONE badge on backgrounded Queue tab after completion, got: " + collectText(elements.queueChatTabsBar));
  }

  console.log("ISSUE_35_DUAL_CHAT_VM_OK");
})().catch((err) => {
  console.error(err && err.stack ? err.stack : String(err));
  process.exit(1);
});
"""
    proc = subprocess.run(
        [
            node_bin,
            "-e",
            node_script,
            str(STATIC_DIR / "views" / "free_chat.js"),
            str(STATIC_DIR / "views" / "queue_closeout.js"),
        ],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert proc.returncode == 0, f"Issue #35 Node VM check failed:\n{proc.stdout}\n{proc.stderr}"
    assert "ISSUE_35_DUAL_CHAT_VM_OK" in proc.stdout


def test_multiprofile_storage_isolation_and_live_watermark(tmp_path: Path) -> None:
    """Verify full profile isolation on shared DB across threads, triage panels/chats, runs, presence, audit logs, and snapshots."""
    from soclens.agent.audit import AuditEntry

    db_path = tmp_path / "shared_profiles.db"
    st_def = StorageManager(
        DatabaseConfig(sqlite_path=db_path, profile_name="default", analyst_id="alice", workstation_id="ws-1")
    )
    st_prod = StorageManager(
        DatabaseConfig(sqlite_path=db_path, profile_name="prod", analyst_id="alice", workstation_id="ws-1")
    )
    try:
        st_def.ensure_schema()

        # 1. Free-form threads: default (omitted) filters strictly to active profile; "*" spans all
        t_def = st_def.create_freeform_thread(title="Default Hunt", owner_id="alice")
        t_prod = st_prod.create_freeform_thread(title="Prod Hunt", owner_id="alice")
        assert [t["id"] for t in st_def.list_freeform_threads()] == [t_def["id"]]
        assert [t["id"] for t in st_prod.list_freeform_threads()] == [t_prod["id"]]
        assert {t["id"] for t in st_def.list_freeform_threads(profile_name="*")} == {
            t_def["id"],
            t_prod["id"],
        }
        assert st_prod.get_freeform_thread(t_def["id"]) is None
        assert st_prod.update_freeform_thread(t_def["id"], title="Tamper", actor_id="alice") is None
        assert st_prod.delete_freeform_thread(t_def["id"], actor_id="alice") is False
        with pytest.raises(KeyError):
            st_prod.append_freeform_message(t_def["id"], role="user", content="Wrong profile msg")

        # 2. Queue chats & panels: identical (chat_id="default", event_key) coexists across profiles cleanly
        shared_ek = "splunk_es::default::ev-shared"
        st_def.create_queue_item_chat(shared_ek, chat_id="default", title="Default Triage", created_by="alice")
        st_prod.create_queue_item_chat(shared_ek, chat_id="default", title="Prod Triage", created_by="alice")
        st_def.create_queue_item_chat(shared_ek, chat_id="qchat-sec", title="Default Second", created_by="alice")
        st_def.add_event_panel(
            shared_ek,
            {
                "entry_id": "ep-def-1",
                "run_id": "r-def-1",
                "mode": "full_investigation",
                "question": "Check default",
                "answer_markdown": "VERDICT: False Positive\nDefault clean.",
                "chat_id": "default",
                "chat_title": "Default Triage",
            },
            event_dict={"event_key": shared_ek, "source_kind": "splunk_es", "native_id": "ev-shared", "title": "Shared Alert"},
        )
        prod_ek_only = "splunk_es::default::ev-prod-only"
        st_prod.add_event_panel(
            prod_ek_only,
            {
                "entry_id": "ep-prod-1",
                "run_id": "r-prod-1",
                "mode": "full_investigation",
                "question": "Check prod",
                "answer_markdown": "VERDICT: True Positive\nProd bad.",
                "chat_id": "default",
                "chat_title": "Prod Triage",
            },
            event_dict={"event_key": prod_ek_only, "source_kind": "splunk_es", "native_id": "ev-prod-only", "title": "Prod Alert"},
        )

        assert [c["title"] for c in st_def.list_queue_item_chats(shared_ek)] == [
            "Default Triage",
            "Default Second",
        ]
        assert [c["title"] for c in st_prod.list_queue_item_chats(shared_ek)] == ["Prod Triage"]
        assert [p["entry_id"] for p in st_def.get_event_panels(shared_ek)] == ["ep-def-1"]
        assert st_prod.get_event_panels(shared_ek) == []
        assert st_def.has_investigation(shared_ek) is True
        assert st_prod.has_investigation(shared_ek) is False
        assert st_def.query_investigated_keys() == [shared_ek]
        assert st_prod.query_investigated_keys() == [prod_ek_only]

        # Rename / delete in prod does not affect default
        st_prod.rename_queue_item_chat("default", title="Prod Renamed", event_key=shared_ek)
        assert [c["title"] for c in st_def.list_queue_item_chats(shared_ek) if c["chat_id"] == "default"] == ["Default Triage"]
        assert st_prod.delete_queue_item_chat("default", event_key=shared_ek) is True
        assert len(st_def.get_event_panels(shared_ek)) == 1

        # 3. Live presence states, AI runs, audit logs, alert snapshots, and watermarks
        st_def.upsert_live_chat_state(scope_type="queue", scope_id=shared_ek, sub_id="default", actor_id="alice", client_id="tab1", kind="stream", payload={"status": "running"})
        st_prod.upsert_live_chat_state(scope_type="queue", scope_id=shared_ek, sub_id="default", actor_id="alice", client_id="tab1", kind="stream", payload={"status": "running"})
        assert len(st_def.list_live_chat_states(scope_type="queue", scope_id=shared_ek)) == 1
        st_prod.clear_live_chat_state(scope_type="queue", scope_id=shared_ek, sub_id="default", actor_id="alice", client_id="tab1")
        assert len(st_def.list_live_chat_states(scope_type="queue", scope_id=shared_ek)) == 1
        assert st_prod.list_live_chat_states(scope_type="queue", scope_id=shared_ek) == []

        st_def.upsert_ai_run(run_id="run-iso-def", scope_type="freeform", scope_id=t_def["id"], actor_id="alice", status="running")
        assert st_def.get_ai_run("run-iso-def") is not None
        assert st_prod.get_ai_run("run-iso-def") is None
        assert st_prod.delete_ai_runs_for_scope(scope_type="freeform", scope_id=t_def["id"]) == 0
        assert st_def.get_ai_run("run-iso-def") is not None

        st_def.append_audit_entry(
            AuditEntry(entry_id="aud-def-1", timestamp="2026-11-30T10:00:00Z", run_id="r1", event_key=shared_ek, provider="ollama", mode="ask_only", event_type="decision", reason="Default aud")
        )
        st_prod.append_audit_entry(
            AuditEntry(entry_id="aud-prod-1", timestamp="2026-11-30T10:00:01Z", run_id="r2", event_key=prod_ek_only, provider="ollama", mode="ask_only", event_type="decision", reason="Prod aud")
        )
        assert [e.entry_id for e in st_def.query_audit_entries()] == ["aud-def-1"]
        assert [e.entry_id for e in st_prod.query_audit_entries()] == ["aud-prod-1"]

        st_def.upsert_alerts_snapshot("es_notables_24h", [{"finding_id": "def-1", "title": "Default Notable"}], fetched_at=time.time())
        st_prod.upsert_alerts_snapshot("es_notables_24h", [{"finding_id": "prod-1", "title": "Prod Notable"}], fetched_at=time.time())
        assert st_def.get_alerts_snapshot("es_notables_24h")["items"][0]["finding_id"] == "def-1"
        assert st_prod.get_alerts_snapshot("es_notables_24h")["items"][0]["finding_id"] == "prod-1"

        wm_def = st_def.get_live_sync_watermark(viewer_id="alice")
        wm_prod = st_prod.get_live_sync_watermark(viewer_id="alice")
        assert set(wm_def["threads"].keys()) == {t_def["id"]}
        assert set(wm_prod["threads"].keys()) == {t_prod["id"]}
        assert set(wm_def["panels"].keys()) == {shared_ek}
        assert set(wm_prod["panels"].keys()) == {prod_ek_only}
    finally:
        st_def.dispose()
        st_prod.dispose()


def test_multiprofile_ui_reset_and_queue_detail_race_node_vm() -> None:
    """Verify slow /api/queue/detail + notes/sync never wipes completed Queue Triage panels and both chats reset cleanly on profile switch."""
    node_bin = shutil.which("node")
    if not node_bin:
        pytest.skip("node binary not available")

    node_script = r"""
const fs = require("fs");
const vm = require("vm");

function makeNode(tag, id) {
  const listeners = new Map();
  const children = [];
  const classSet = new Set();
  const node = {
    tagName: String(tag || "div").toUpperCase(),
    id: id || "",
    children,
    value: "",
    textContent: "",
    _innerHTML: "",
    set innerHTML(val) {
      node._innerHTML = String(val || "");
      if (!val) children.length = 0;
    },
    get innerHTML() { return node._innerHTML; },
    checked: true,
    disabled: false,
    scrollTop: 0,
    scrollHeight: 100,
    style: {},
    dataset: {},
    parentNode: null,
    classList: {
      add: (...cls) => cls.forEach((c) => classSet.add(c)),
      remove: (...cls) => cls.forEach((c) => classSet.delete(c)),
      toggle: (c, force) => {
        if (force === undefined) {
          if (classSet.has(c)) classSet.delete(c);
          else classSet.add(c);
          return classSet.has(c);
        }
        if (force) classSet.add(c);
        else classSet.delete(c);
        return Boolean(force);
      },
      contains: (c) => classSet.has(c),
    },
    set className(val) {
      classSet.clear();
      String(val || "").split(/\s+/).filter(Boolean).forEach((c) => classSet.add(c));
    },
    get className() { return Array.from(classSet).join(" "); },
    addEventListener: (ev, fn) => {
      if (!listeners.has(ev)) listeners.set(ev, []);
      listeners.get(ev).push(fn);
    },
    click: () => {
      for (const fn of listeners.get("click") || []) fn({ preventDefault: () => {}, stopPropagation: () => {}, target: node });
    },
    appendChild: (ch) => {
      if (!ch) return ch;
      ch.parentNode = node;
      children.push(ch);
      return ch;
    },
    removeChild: (ch) => {
      const idx = children.indexOf(ch);
      if (idx >= 0) children.splice(idx, 1);
      return ch;
    },
    setAttribute: () => {},
    getAttribute: () => "",
    closest: () => null,
    focus: () => {},
    select: () => {},
    getBoundingClientRect: () => ({ left: 20, top: 20, width: 600, height: 500, right: 620, bottom: 520 }),
    querySelectorAll: (sel) => {
      const want = String(sel || "");
      const out = [];
      const walk = (n) => {
        if (!n) return;
        for (const ch of n.children || []) {
          if (want.startsWith(".")) {
            const cls = want.slice(1);
            if (ch.classList && ch.classList.contains(cls)) out.push(ch);
          } else if (want.startsWith("#")) {
            if (ch.id === want.slice(1)) out.push(ch);
          }
          walk(ch);
        }
      };
      walk(node);
      return out;
    },
    querySelector: (sel) => node.querySelectorAll(sel)[0] || null,
  };
  return node;
}

function collectText(node) {
  if (!node) return "";
  let txt = node.textContent ? String(node.textContent) : "";
  for (const ch of node.children || []) txt += " " + collectText(ch);
  return txt;
}

const elementIds = [
  "ffThreadList", "ffStream", "ffInput", "ffSendBtn", "ffStopBtn",
  "ffActiveRunBanner", "ffBgRunsBar", "ffLivePresenceBar", "ffMockIsolationBadge",
  "queueTableBody", "queueChatStream", "queueChatPopoutBackdrop", "queueChatWindow",
  "queueChatTabsBar", "queueChatInput", "queueChatLiveBar", "boundTicketBadge",
  "queueChatSendBtn", "queueChatStopBtn", "queueActiveRunBanner", "queueChatPopout",
  "queueChatPopoutTitle", "queueStatusBanner", "queueInspector", "qMockIsolationBadge",
  "queueLivePresenceBar", "queueLearnConfirmBar",
];
const elements = {};
for (const id of elementIds) elements[id] = makeNode("div", id);

let curProfile = "default";
let resolveSlowDetail = null;
const apiCalls = [];
const threadsByProfile = {
  "default": [{ id: "t-def", profile_name: "default", title: "Default Hunt", owner_id: "alice", is_shared: false, messages: [{ id: "m1", role: "user", content: "Default thread prompt" }] }],
  "client-b": [{ id: "t-b", profile_name: "client-b", title: "Client B Hunt", owner_id: "alice", is_shared: false, messages: [{ id: "m2", role: "user", content: "Client B prompt" }] }],
};
const itemsByProfile = {
  "default": [{ id: "q-def-1", event_key: "splunk_es::default::ev-1", source_kind: "splunk_es", source: "SPLUNK", native_id: "ev-1", tenant: "TENANT_A", rule: "Default Script Alert", severity: "High", status: "New", timestamp: "2026-11-30T10:00:00Z" }],
  "client-b": [{ id: "q-b-1", event_key: "splunk_es::default::ev-b1", source_kind: "splunk_es", source: "SPLUNK", native_id: "ev-b1", tenant: "TENANT_B", rule: "Client B Alert", severity: "Medium", status: "New", timestamp: "2026-11-30T11:00:00Z" }],
};
const triagePanel = {
  entry_id: "ep-new-99",
  run_id: "run-new-99",
  chat_id: "qchat-2",
  chat_title: "Second Opinion",
  analyst_id: "alice",
  question: "Investigate custom tab",
  mode: "full_investigation",
  status: "completed",
  timestamp: "2026-11-30T10:05:00Z",
  answer_markdown: "VERDICT: False Positive\nVerified triage completed in qchat-2.",
  tool_calls: [],
  blocked_actions: [],
};
let detailCallCount = 0;

const apiStub = {
  generateId: (p) => String(p || "id") + "-vm",
  broadcastSync: () => {},
  onStreamEvent: () => () => {},
  onBroadcastSync: () => {},
  streamSSEPost: () => Promise.resolve(),
  apiFetch: async (path, opts) => {
    apiCalls.push(path);
    const method = (opts && opts.method) || "GET";
    if (path.startsWith("/api/ai/threads/") && method === "GET") {
      const tid = path.split("/api/ai/threads/")[1].split("?")[0];
      const all = threadsByProfile["default"].concat(threadsByProfile["client-b"]);
      return { ok: true, thread: all.find((x) => x.id === tid) };
    }
    if (path.startsWith("/api/ai/threads") && method === "GET") {
      const qs = new URLSearchParams(path.split("?")[1] || "");
      const prof = qs.get("profile_name") || curProfile;
      return { ok: true, profile_name: prof, threads: threadsByProfile[prof] || [] };
    }
    if (path.startsWith("/api/queue/detail")) {
      detailCallCount += 1;
      if (detailCallCount === 1) {
        return await new Promise((r) => { resolveSlowDetail = r; });
      }
      return {
        ok: true,
        event_key: "splunk_es::default::ev-1",
        chats: [
          { chat_id: "default", title: "Main Triage Chat", panel_count: 0 },
          { chat_id: "qchat-2", title: "Second Opinion", panel_count: 1 },
        ],
        panels: [triagePanel],
      };
    }
    if (path.startsWith("/api/queue/notes/sync")) {
      return { ok: true, updated: 0 };
    }
    if (path.startsWith("/api/queue") && method === "GET") {
      return { ok: true, items: itemsByProfile[curProfile] || [], total: 1, warning_messages: [] };
    }
    if (path.startsWith("/api/ai/investigate") && method === "POST") {
      return { ok: true, run_id: "run-new-99", result: triagePanel };
    }
    if (path.startsWith("/api/ai/panels")) {
      if (curProfile === "client-b") return { ok: true, chats: [], panels: [] };
      return {
        ok: true,
        chats: [
          { chat_id: "default", title: "Main Triage Chat", panel_count: 0 },
          { chat_id: "qchat-2", title: "Second Opinion", panel_count: 1 },
        ],
        panels: [triagePanel],
      };
    }
    if (path.startsWith("/api/ai/runs")) return { ok: true, runs: [] };
    if (path.startsWith("/api/chat/presence")) return { ok: true, states: [] };
    if (path.startsWith("/api/ai/models")) return { ok: true, default_provider: "ollama", default_model: "llama3.2", providers: ["ollama"], templates: [] };
    return { ok: true };
  },
};

const localStore = new Map();
const views = new Map();
const ctx = {
  window: {
    SOCLensAPI: apiStub,
    SOCLensCtxMenu: { escapeHtml: (s) => String(s || ""), attachContextTrigger: () => {}, createParityButton: () => makeNode("button", "") },
    SOCLensViews: { register: (id, def) => views.set(id, def) },
    localStorage: { getItem: (k) => (localStore.has(k) ? localStore.get(k) : null), setItem: (k, v) => localStore.set(k, String(v)) },
    addEventListener: () => {},
    dispatchEvent: () => {},
    innerWidth: 1440,
    innerHeight: 900,
  },
  document: {
    documentElement: { setAttribute: () => {}, removeAttribute: () => {} },
    body: { style: {}, appendChild: () => {}, removeChild: () => {} },
    getElementById: (id) => elements[id] || null,
    querySelector: () => null,
    querySelectorAll: () => [],
    addEventListener: () => {},
    createElement: (tag) => makeNode(tag, ""),
    createTextNode: (txt) => { const n = makeNode("#text", ""); n.textContent = String(txt || ""); return n; },
  },
  CustomEvent: function (name, opts) { return { type: name, detail: (opts || {}).detail }; },
  AbortController, AbortSignal, URLSearchParams, Intl, Map, Set, Date, Math, Number, String, Boolean, Object, Array, JSON, Promise, Error, console, setTimeout, clearTimeout, setInterval, clearInterval, encodeURIComponent, decodeURIComponent,
};
vm.createContext(ctx);
vm.runInContext(fs.readFileSync(process.argv[1], "utf8"), ctx);
vm.runInContext(fs.readFileSync(require("path").join(require("path").dirname(process.argv[2]), "queue", "models_and_normalizers.js"), "utf8"), ctx);
vm.runInContext(fs.readFileSync(process.argv[2], "utf8"), ctx);

let activeView = "queue-chat";
let shellQueueItems = [];
const shellApi = {
  getState: () => ({ activeView, profileName: curProfile, actorId: "alice", timezone: "UTC", chatVisibility: { showThinking: true, showTools: true } }),
  getActorId: () => "alice",
  getTabClientId: () => "vm-tab-1",
  consumePendingPivot: () => null,
  registerCloseModalHandler: () => {},
  getChatVisibilityPrefs: () => ({ showThinking: true, showTools: true, showMatchedFindings: true }),
  saveChatVisibilityPrefs: () => {},
  setChatVisibilityPrefs: () => {},
  setQueueItems: (arr) => { shellQueueItems = Array.isArray(arr) ? arr : []; },
  countLines: (s) => String(s || "").split("\n").length,
  escapeHtml: (s) => String(s || ""),
  getAnalystIdentity: () => ({ actor_id: "alice", unlocked: true }),
  isDryRun: () => false,
  isKillSwitchActive: () => false,
  promptUserUnlock: async () => false,
  renderSafeMarkdown: (s) => String(s || ""),
  formatTimeOnly: () => "10:00",
  formatChatTimestamp: () => "10:00",
  formatTimestamp: () => "10:00",
  formatElapsedClock: () => "00:05",
  refreshAiRuns: () => {},
  showToast: () => {},
  switchView: () => {},
  findQueueItem: (k) => shellQueueItems.find((x) => x.event_key === k || x.id === k) || null,
  copyText: () => {},
};

(async () => {
  const ff = views.get("free-chat");
  const qc = views.get("queue-chat");
  ff.init(shellApi);
  qc.init(shellApi);
  await new Promise((r) => setTimeout(r, 30));

  // 1. Focus ev-1 on custom tab qchat-2 -> starts slow detail call #1 returning [] panels
  await qc.onShow({ focusKey: "splunk_es::default::ev-1", chatId: "qchat-2", openPopout: true });
  await new Promise((r) => setTimeout(r, 15));

  // 2. Run triage while slow detail call #1 is STILL in-flight
  elements.queueChatInput.value = "Investigate custom tab";
  elements.queueChatSendBtn.click();
  await new Promise((r) => setTimeout(r, 25));

  // Slow pre-triage detail resolves now with empty panels!
  if (resolveSlowDetail) {
    resolveSlowDetail({ ok: true, event_key: "splunk_es::default::ev-1", chats: [{ chat_id: "default", title: "Main Triage Chat", panel_count: 0 }], panels: [] });
  }
  await new Promise((r) => setTimeout(r, 25));

  const msgAfterSlow = collectText(elements.queueChatStream);
  if (!msgAfterSlow.includes("Verified triage completed in qchat-2.")) {
    throw new Error("Completed triage disappeared after slow pre-triage /api/queue/detail! Got: " + msgAfterSlow);
  }

  // Detail call #2 (after refresh) preserves qchat-2 + triage panel
  await qc.onRefresh({ force: true });
  await new Promise((r) => setTimeout(r, 25));
  const msgAfterRefresh = collectText(elements.queueChatStream);
  if (!msgAfterRefresh.includes("Verified triage completed in qchat-2.")) {
    throw new Error("Completed triage disappeared after refresh! Got: " + msgAfterRefresh);
  }

  // 3. Switch Settings Profile from "default" -> "client-b": BOTH Free-Form and Queue must reset & reload
  curProfile = "client-b";
  const nextStatus = { profile_name: "client-b", mock_isolation_active: false };
  ff.onProfileChange("client-b", nextStatus);
  qc.onProfileChange("client-b", nextStatus);
  await new Promise((r) => setTimeout(r, 35));

  if (!collectText(elements.ffThreadList).includes("Client B Hunt")) {
    throw new Error("Free-Form did not reload Client B Hunt on profile switch: " + collectText(elements.ffThreadList));
  }
  if (collectText(elements.ffStream).includes("Default thread prompt")) {
    throw new Error("Default Free-Form messages leaked after profile switch: " + collectText(elements.ffStream));
  }
  if (!apiCalls.some((p) => p.includes("/api/ai/threads") && p.includes("profile_name=client-b"))) {
    throw new Error("Free-Form did not pass profile_name=client-b: " + JSON.stringify(apiCalls));
  }
  if (!collectText(elements.queueTableBody).includes("Client B Alert") || collectText(elements.queueTableBody).includes("Default Script Alert")) {
    throw new Error("Queue table did not switch cleanly to Client B: " + collectText(elements.queueTableBody));
  }
  if (collectText(elements.queueChatStream).includes("Verified triage completed")) {
    throw new Error("Default Queue triage leaked into Client B after switch: " + collectText(elements.queueChatStream));
  }

  console.log("MULTIPROFILE_DUAL_CHAT_RACE_VM_OK");
})().catch((err) => {
  console.error(err && err.stack ? err.stack : String(err));
  process.exit(1);
});
"""
    proc = subprocess.run(
        [
            node_bin,
            "-e",
            node_script,
            str(STATIC_DIR / "views" / "free_chat.js"),
            str(STATIC_DIR / "views" / "queue_closeout.js"),
        ],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert proc.returncode == 0, f"Multi-profile VM check failed:\n{proc.stdout}\n{proc.stderr}"
    assert "MULTIPROFILE_DUAL_CHAT_RACE_VM_OK" in proc.stdout


