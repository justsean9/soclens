"""Tests for Slice E: TOON Compactor, Spill Cache (#35), Context Folding, Docs <8k, & Direct Line WS."""

from __future__ import annotations

import json
import threading
import time
from pathlib import Path
from typing import Any

from websockets.sync.server import serve as ws_serve

from soclens.agent.orchestrator.context_folding import (
    DirectLineFolder,
    apply_observation_masking,
)
from soclens.agent.orchestrator.spill_cache import (
    RunToolSpillCache,
    reset_active_spill_cache,
    set_active_spill_cache,
)
from soclens.agent.tools.builtin_local_db import register_local_db_tools
from soclens.agent.tools.registry import ReadOnlyToolRegistry
from soclens.copilot_runtime.directline_ws import DirectLineWebSocketConsumer
from soclens.llm_runtime.toon_compactor import compact_tool_result


def test_toon_compactor_savings_tail_distribution_and_spill_cache() -> None:
    rows = [
        {
            "_bkt": f"main~{i}",
            "_cd": f"1:{i}",
            "_indextime": "1700000000",
            "splunk_server": "idx-01",
            "linecount": "1",
            "host": "WKSTN-042" if i % 2 == 0 else "DC-01",
            "user": "jsmith" if i < 20 else "adm_jsmith",
            "src_ip": f"10.20.1.{(i % 5) + 10}",
            "EventCode": "4625" if i % 3 == 0 else "4624",
            "action": "failure" if i % 3 == 0 else "success",
        }
        for i in range(45)
    ]
    payload = {"ok": True, "results": rows}

    cache = RunToolSpillCache()
    tok = set_active_spill_cache(cache)
    try:
        cache.store("call-1", tool_name="splunk_search", payload=payload)
        comp = compact_tool_result(payload, call_id="call-1", is_copilot=True)

        assert comp.format == "toon"
        assert comp.total_rows == 45
        assert comp.inline_rows <= 15
        assert comp.spilled is True
        assert comp.compacted_tokens <= 900
        assert comp.savings_pct >= 30.0
        assert "_tail_distribution" in comp.compacted_text
        assert "local_expand_tool_result" in comp.compacted_text
        assert "_bkt" not in comp.compacted_text
        assert "splunk_server" not in comp.compacted_text

        # Tool #35 local_expand_tool_result expands & filters omitted rows cleanly
        reg = ReadOnlyToolRegistry()
        register_local_db_tools(reg, get_storage=lambda: None, get_learning_manager=lambda: None)
        exp_spec = reg.get_tool("local_expand_tool_result")
        assert exp_spec is not None
        expanded = exp_spec.handler(
            {"call_id": "call-1", "filter_text": "adm_jsmith", "offset": 0, "limit": 10}
        )
        assert expanded["ok"] is True
        assert expanded["matched_rows"] == 25
        assert len(expanded["rows"]) == 10
        assert all(r["user"] == "adm_jsmith" for r in expanded["rows"])
    finally:
        cache.clear()
        reset_active_spill_cache(tok)

    assert len(cache) == 0


def test_observation_masking_and_directline_folder_rollover() -> None:
    msgs: list[dict[str, Any]] = [{"role": "user", "content": "Investigate host WKSTN-042"}]
    for i in range(5):
        msgs.append({"role": "assistant", "content": f"Running step {i}"})
        msgs.append(
            {
                "role": "tool",
                "tool_call_id": f"c-{i}",
                "name": "splunk_search",
                "content": f"<tool_result call_id='c-{i}'>\nrow {i} data payload\n</tool_result>",
            }
        )

    masked = apply_observation_masking(msgs, keep_recent_tool_turns=3, is_copilot=True)
    tool_msgs = [m for m in masked if m["role"] == "tool"]
    assert len(tool_msgs) == 5
    # First 2 masked, last 3 kept in full
    assert tool_msgs[0]["content"].startswith("[Masked earlier ")
    assert tool_msgs[1]["content"].startswith("[Masked earlier ")
    assert "<tool_result" in tool_msgs[2]["content"]
    assert "<tool_result" in tool_msgs[3]["content"]
    assert "<tool_result" in tool_msgs[4]["content"]

    folder = DirectLineFolder(fold_threshold_tokens=7000)
    big_msg = [{"role": "user", "content": "x " * 7500}]
    folder.record_turn_tokens(big_msg, system_prompt="sys", response_text="ok")
    assert folder.should_fold() is True
    folded = folder.build_folded_state(
        question="Check WKSTN-042",
        persona_name="balanced_investigator",
        observations=["Found 4625 brute force"],
        executed_tool_calls=[{"tool_name": "splunk_search", "ok": True, "summary": "10 hits"}],
    )
    assert "[Folded Investigation State #1]" in folded
    assert folder.should_fold() is False


def test_copilot_studio_instructions_under_8000_chars() -> None:
    doc = Path("docs/COPILOT_STUDIO_AGENT_INSTRUCTIONS.md").read_text(encoding="utf-8")
    assert len(doc) < 8000


def test_directline_websocket_consumer_delivery_cancel_and_fallback() -> None:
    # 1. Normal delivery + watermark sync
    def _handler_ok(ws: Any) -> None:
        ws.send(
            json.dumps(
                {
                    "watermark": "42",
                    "activities": [
                        {
                            "type": "message",
                            "from": {"id": "bot"},
                            "text": "Analysis complete for WKSTN-042.",
                        }
                    ],
                }
            )
        )
        time.sleep(0.05)

    with ws_serve(_handler_ok, "127.0.0.1", 0) as server:
        port = server.socket.getsockname()[1]
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        try:
            consumer = DirectLineWebSocketConsumer(recv_poll_seconds=0.1)
            res = consumer.consume_turn(
                f"ws://127.0.0.1:{port}",
                initial_watermark="10",
                timeout_seconds=5.0,
                is_turn_complete_fn=lambda batch: any(a.get("type") == "message" for a in batch),
            )
            assert res.completed is True
            assert res.watermark == "42"
            assert len(res.activities) == 1
        finally:
            server.shutdown()

    # 2. Fast <= 250ms stop_event cancellation
    def _handler_slow(ws: Any) -> None:
        time.sleep(2.0)

    with ws_serve(_handler_slow, "127.0.0.1", 0) as server2:
        port2 = server2.socket.getsockname()[1]
        t2 = threading.Thread(target=server2.serve_forever, daemon=True)
        t2.start()
        try:
            stop_ev = threading.Event()
            threading.Timer(0.1, stop_ev.set).start()
            t0 = time.monotonic()
            consumer2 = DirectLineWebSocketConsumer(recv_poll_seconds=0.15)
            res2 = consumer2.consume_turn(
                f"ws://127.0.0.1:{port2}",
                timeout_seconds=5.0,
                stop_event=stop_ev,
            )
            elapsed = time.monotonic() - t0
            assert res2.cancelled is True
            assert elapsed < 0.6
        finally:
            server2.shutdown()

    # 3. Watermark-synced fallback when WS closes early after sending partial watermark
    def _handler_drop(ws: Any) -> None:
        ws.send(json.dumps({"watermark": "77", "activities": [{"type": "typing", "from": {"id": "bot"}}]}))
        ws.close()

    with ws_serve(_handler_drop, "127.0.0.1", 0) as server3:
        port3 = server3.socket.getsockname()[1]
        t3 = threading.Thread(target=server3.serve_forever, daemon=True)
        t3.start()
        try:
            consumer3 = DirectLineWebSocketConsumer(recv_poll_seconds=0.1)
            res3 = consumer3.consume_turn(
                f"ws://127.0.0.1:{port3}",
                initial_watermark="10",
                timeout_seconds=5.0,
                is_turn_complete_fn=lambda batch: any(a.get("type") == "message" for a in batch),
            )
            assert res3.completed is False
            assert res3.watermark == "77"
            assert "ws_recv_closed" in res3.fallback_reason or "ws_connect_failed" in res3.fallback_reason
        finally:
            server3.shutdown()
