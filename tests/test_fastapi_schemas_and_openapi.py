"""Tests for Slice C FastAPI application, offline OpenAPI, Pydantic v2 schemas, and RBAC dependencies."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

from fastapi import FastAPI

from soclens.web import create_app
from soclens.web.schemas import (
    AlertsQueryRequest,
    AuthExchangeRequest,
    LogsQueryRequest,
    PasswordUnlockRequest,
    SchemaValidationError,
    UserUnlockRequest,
    WorkspaceLayoutUpdateRequest,
)
from soclens.web.security import CSRF_HEADER_NAME
from tests.test_web_server import _call_asgi


def test_fastapi_app_openapi_offline_and_protected(tmp_path: Path) -> None:
    app = create_app(workspace_dir=tmp_path, bootstrap_token="fastapi-tok-123456", bound_port=8765)
    try:
        assert isinstance(app, FastAPI)

        # Unauthenticated /api/openapi.json is blocked by SecurityMiddleware
        unauth = asyncio.run(_call_asgi(app, "GET", "/api/openapi.json"))
        assert unauth.status == 401

        ex = asyncio.run(
            _call_asgi(app, "POST", "/api/auth/exchange", json_body={"token": "fastapi-tok-123456"})
        )
        assert ex.status == 200
        csrf = ex.json()["csrf_token"]
        cookie_hdr = ex.set_cookies[0].split(";", 1)[0]
        hdrs = {"Cookie": cookie_hdr, CSRF_HEADER_NAME: csrf}

        # Authenticated /api/openapi.json returns valid offline OpenAPI schema
        openapi_res = asyncio.run(_call_asgi(app, "GET", "/api/openapi.json", headers=hdrs))
        assert openapi_res.status == 200
        schema_doc = openapi_res.json()
        assert schema_doc["info"]["title"] == "SOCLens API"
        assert "/api/healthz" in schema_doc["paths"]
        assert "/api/workspace/layout" in schema_doc["paths"]
        assert "cdn.jsdelivr.net" not in json.dumps(schema_doc)

        # Remote docs endpoints disabled
        assert asyncio.run(_call_asgi(app, "GET", "/docs", headers=hdrs)).status == 404
        assert asyncio.run(_call_asgi(app, "GET", "/redoc", headers=hdrs)).status == 404

        # RequestValidationError returns HTTP 400 with {ok: false, error, field}
        bad_layout = asyncio.run(
            _call_asgi(
                app,
                "POST",
                "/api/workspace/layout",
                headers=hdrs,
                json_body={"mode": "invalid_mode", "state": {}},
            )
        )
        assert bad_layout.status == 400
        bad_json = bad_layout.json()
        assert bad_json["ok"] is False
        assert bad_json["field"] == "mode"

        # Depends(require_admin) returns HTTP 403 for non-admin sessions
        logs_res = asyncio.run(_call_asgi(app, "GET", "/api/logs", headers=hdrs))
        assert logs_res.status == 403
        assert logs_res.json()["ok"] is False
    finally:
        app.state.runtime.cleanup()


def test_pydantic_v2_schemas_preserve_contracts() -> None:
    ex = AuthExchangeRequest.from_payload({"token": "  abc123  "})
    assert ex.token == "abc123"

    # Passwords must NOT strip leading/trailing whitespace
    pw = PasswordUnlockRequest.from_payload({"password": "  pass with spaces  "})
    assert pw.password == "  pass with spaces  "

    try:
        PasswordUnlockRequest.from_payload({}, label="Admin password")
        raise AssertionError("Expected SchemaValidationError")
    except SchemaValidationError as exc:
        assert exc.field == "password"
        assert "Admin password is required" in str(exc)

    u = UserUnlockRequest.from_payload({"password": " secret "}, fallback_analyst_id="alice")
    assert u.analyst_id == "alice"
    assert u.password == " secret "

    wl = WorkspaceLayoutUpdateRequest.from_payload({"mode": "tiling", "state": {"tab": 1}})
    assert wl.mode == "tiling"
    assert wl.state == {"tab": 1}

    aq = AlertsQueryRequest.from_query({})
    assert aq.source == "rf_alerts_24h"
    assert aq.q == ""

    lq = LogsQueryRequest.from_query({"format": "ocsf", "limit": "9999", "blocked_only": "true"})
    assert lq.out_format == "ocsf"
    assert lq.limit == 2000
    assert lq.blocked_only is True
