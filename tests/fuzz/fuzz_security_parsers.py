#!/usr/bin/env python3
"""Atheris fuzz target for SOCLens prompt guards, secret redaction, and OCSF normalization."""

from __future__ import annotations

import json
import sys
import types
from pathlib import Path
from typing import Any

import atheris


def _ensure_config_stub() -> None:
    """Provide a minimal config stub when fuzzing outside the full Python 3.12 runtime."""
    try:
        import soclens.core_config.config  # noqa: F401
    except ModuleNotFoundError:
        pkg_stub = types.ModuleType("soclens.core_config")
        pkg_stub.__path__ = []
        stub = types.ModuleType("soclens.core_config.config")
        stub.get_workspace_dir = lambda: Path.cwd()  # type: ignore[attr-defined]
        pkg_stub.config = stub  # type: ignore[attr-defined]
        sys.modules.setdefault("soclens.core_config", pkg_stub)
        sys.modules["soclens.core_config.config"] = stub


_ensure_config_stub()

with atheris.instrument_imports():
    from soclens.agent.audit import redact_sensitive_data
    from soclens.agent.guards import mask_negated_injection_verbs, scan_candidate
    from soclens.events.ocsf import (
        api_error_to_ocsf,
        audit_entry_to_ocsf,
        http_wire_to_ocsf,
        parse_timestamp_ms,
    )


def _fuzz_one_payload(data: bytes) -> None:
    fdp = atheris.FuzzedDataProvider(data)

    # 1. Prompt-injection, invisible-Unicode, and credential-redaction fuzzing
    raw_text = fdp.ConsumeUnicodeNoSurrogates(fdp.ConsumeIntInRange(0, 2048))
    mask_negated_injection_verbs(raw_text)
    result = scan_candidate(raw_text)
    assert isinstance(result.allowed, bool)
    redact_sensitive_data(raw_text)

    # 2. Timestamp normalization fuzzing (must never crash on malformed ISO/epoch strings)
    ts_text = fdp.ConsumeUnicodeNoSurrogates(fdp.ConsumeIntInRange(0, 64))
    parse_timestamp_ms(ts_text, fallback_ms=0)

    # 3. Structured OCSF normalization fuzzing
    method = fdp.PickValueInList(["GET", "POST", "PUT", "PATCH", "DELETE", raw_text[:12]])
    event_type = fdp.PickValueInList(
        [
            "ui_action",
            "ui_navigation",
            "ui_filter",
            "auth_event",
            "blocked_action",
            "policy_change",
            "tool_call",
            raw_text[:24],
        ]
    )
    status_code = fdp.ConsumeIntInRange(100, 599)
    duration_ms = fdp.ConsumeIntInRange(0, 60_000)

    audit_entry_to_ocsf(
        {
            "entry_id": raw_text[:32],
            "timestamp": ts_text,
            "run_id": raw_text[32:64],
            "event_key": raw_text[:48],
            "provider": raw_text[:24],
            "event_type": event_type,
            "tool_name": raw_text[:40],
            "allowed": fdp.PickValueInList([True, False, None]),
            "reason": raw_text[:256],
            "analyst_id": raw_text[:48],
            "workstation_id": raw_text[:48],
            "payload": {
                "method": method,
                "path": f"/{raw_text[:64]}",
                "status_code": status_code,
            },
        }
    )

    http_wire_to_ocsf(
        {
            "id": raw_text[:32],
            "timestamp": ts_text,
            "service": raw_text[:24],
            "method": method,
            "path": f"/{raw_text[:64]}",
            "status_code": status_code,
            "duration_ms": duration_ms,
            "error": raw_text[:128],
            "request_preview": raw_text[:256],
            "response_preview": raw_text[256:512],
        }
    )

    api_error_to_ocsf(
        {
            "id": raw_text[:32],
            "timestamp": ts_text,
            "level": fdp.PickValueInList(["INFO", "WARNING", "ERROR", "CRITICAL", raw_text[:12]]),
            "event_type": event_type,
            "service": raw_text[:24],
            "module": raw_text[:32],
            "summary": raw_text[:256],
            "blocked": fdp.ConsumeBool(),
            "trace_id": raw_text[:32],
            "detail": {"method": method, "status_code": status_code, "raw": raw_text[:256]},
        }
    )

    # 4. Nested JSON redaction fuzzing
    try:
        parsed: Any = json.loads(raw_text)
    except Exception:
        parsed = None
    if parsed is not None:
        redact_sensitive_data(parsed)


def TestOneInput(data: bytes) -> None:
    """Atheris entry point."""
    _fuzz_one_payload(data)


def main() -> None:
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
