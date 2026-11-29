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

import soclens.identity as identity_mod
from soclens.agent_orchestrator import ChatTurnResult, InvestigationResult
from soclens.identity import (
    analyst_ids_match,
    detect_system_analyst_identity,
    normalize_analyst_id,
    resolve_analyst_identity,
)
from soclens.settings import get_profile_settings, set_session_overrides
from soclens.storage import (
    DatabaseConfig,
    StorageManager,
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

    # Build a legacy SQLite schema lacking multi-user & queue-chat columns/tables
    legacy_db = tmp_path / "legacy_pre_multiuser.db"
    conn = sqlite3.connect(legacy_db)
    conn.executescript(
        """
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
  vm.runInNewContext(fs.readFileSync(process.argv[1], "utf8"), ctx);
  vm.runInNewContext(fs.readFileSync(process.argv[2], "utf8"), ctx);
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
    from soclens.alert_cache import (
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
        from soclens.alert_cache import CACHE_SOURCE_ES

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
