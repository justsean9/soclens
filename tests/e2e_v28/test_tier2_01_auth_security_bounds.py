"""Tier 2 boundary & rejection E2E tests for Auth Bootstrap, CSRF & SecurityMiddleware (Area 1)."""

from __future__ import annotations

import json
from typing import Any

import pytest

from soclens.core_config.settings import save_profile_settings
from tests.e2e_v28.conftest import V28ClientBundle
from tests.e2e_v28.mocks import exchange_web_auth

pytestmark = [pytest.mark.e2e, pytest.mark.tier2]


@pytest.mark.feature("F1")
@pytest.mark.parametrize(
    "bad_token",
    [
        "",
        "   ",
        "definitely-wrong-bootstrap-token",
        "tampered",
    ],
)
def test_auth_exchange_rejects_invalid_empty_and_tampered_tokens(
    make_v28_client: Any,
    bad_token: str,
) -> None:
    """Verify POST /api/auth/exchange returns 401 on empty, whitespace, wrong, or tampered tokens."""
    client, _app, valid_token = make_v28_client()
    candidate = f"{valid_token[:-4]}XXXX" if bad_token == "tampered" else bad_token

    resp = client.post("/api/auth/exchange", json={"token": candidate})
    assert resp.status_code == 401
    body = resp.json()
    assert body["ok"] is False
    assert "error" in body
    assert "soclens_session" not in client.cookies


@pytest.mark.feature("F1")
def test_token_confusion_and_cleared_session_replay_rejected(
    make_v28_client: Any,
) -> None:
    """Reject bootstrap #token used as cookie/CSRF and reject session cookies after clear_sessions()."""
    client, app, bootstrap_token = make_v28_client()

    # Using bootstrap #token directly as soclens_session cookie must fail with 401
    cookie_confusion = client.get(
        "/api/status",
        headers={"Cookie": f"soclens_session={bootstrap_token}"},
    )
    assert cookie_confusion.status_code == 401
    assert cookie_confusion.json()["ok"] is False

    # Exchange validly, then try using bootstrap #token as X-SOCLens-Token CSRF header -> 403
    csrf_headers = exchange_web_auth(client, bootstrap_token)
    assert csrf_headers["X-SOCLens-Token"] != bootstrap_token

    csrf_confusion = client.post(
        "/api/workspace/layout",
        json={"mode": "v28", "state": {}},
        headers={"X-SOCLens-Token": bootstrap_token},
    )
    assert csrf_confusion.status_code == 403
    assert csrf_confusion.json()["ok"] is False

    # Valid session works prior to revocation
    assert client.get("/api/status").status_code == 200
    saved_cookie = client.cookies["soclens_session"]

    # Revoke all sessions and replay the previously valid cookie -> 401
    app.state.runtime.auth_manager.clear_sessions()
    replayed = client.get(
        "/api/status",
        headers={"Cookie": f"soclens_session={saved_cookie}"},
    )
    assert replayed.status_code == 401
    assert replayed.json()["ok"] is False


@pytest.mark.feature("F1")
def test_missing_or_forged_session_cookie_rejected_on_api_routes(
    make_v28_client: Any,
) -> None:
    """Verify missing, empty, or forged soclens_session cookies fail with 401 on /api/*."""
    client, _app, _tok = make_v28_client()

    for path in ("/api/status", "/api/auth/session", "/api/settings", "/api/ai/policy"):
        no_cookie = client.get(path)
        assert no_cookie.status_code == 401
        assert no_cookie.json()["ok"] is False

        empty_cookie = client.get(path, headers={"Cookie": "soclens_session="})
        assert empty_cookie.status_code == 401

        forged_cookie = client.get(
            path,
            headers={"Cookie": "soclens_session=forged.invalid.session.id"},
        )
        assert forged_cookie.status_code == 401
        assert forged_cookie.json()["ok"] is False

    # Unauthenticated POST with arbitrary CSRF header still fails 401 at session check first
    post_no_cookie = client.post(
        "/api/workspace/layout",
        json={"mode": "v28"},
        headers={"X-SOCLens-Token": "arbitrary-token"},
    )
    assert post_no_cookie.status_code == 401


@pytest.mark.feature("F1")
@pytest.mark.parametrize(
    ("method", "path", "payload", "expected_valid_status"),
    [
        ("POST", "/api/workspace/layout", {"mode": "tabbed", "state": {}}, 200),
        ("PUT", "/api/workspace/layout", {"mode": "tabbed", "state": {}}, 405),
        ("PATCH", "/api/ai/policy", {"learning_mode": "manual"}, 200),
        ("DELETE", "/api/knowledge/nonexistent-entry-id", None, 404),
    ],
)
def test_csrf_header_enforced_across_all_state_changing_methods(
    authed_admin_client: V28ClientBundle,
    method: str,
    path: str,
    payload: dict[str, Any] | None,
    expected_valid_status: int,
) -> None:
    """Verify missing, empty, and mismatched X-SOCLens-Token returns 403 for POST/PUT/PATCH/DELETE."""
    # Missing CSRF header -> 403
    missing = authed_admin_client.client.request(method, path, json=payload)
    assert missing.status_code == 403
    assert missing.json()["ok"] is False

    # Empty CSRF header -> 403
    empty = authed_admin_client.client.request(
        method,
        path,
        json=payload,
        headers={"X-SOCLens-Token": "   "},
    )
    assert empty.status_code == 403
    assert empty.json()["ok"] is False

    # Mismatched CSRF header -> 403
    wrong = authed_admin_client.client.request(
        method,
        path,
        json=payload,
        headers={"X-SOCLens-Token": "wrong-csrf-token-value"},
    )
    assert wrong.status_code == 403
    assert wrong.json()["ok"] is False

    # Valid CSRF header passes SecurityMiddleware CSRF gate and reaches Starlette routing
    valid = authed_admin_client.client.request(
        method,
        path,
        json=payload,
        headers=authed_admin_client.headers,
    )
    assert valid.status_code == expected_valid_status


@pytest.mark.feature("F1")
def test_invalid_host_headers_rejected_by_security_middleware(
    make_v28_client: Any,
) -> None:
    """Reject external, portless, port-mismatched, missing, empty, and duplicate Host headers."""
    client, _app, _tok = make_v28_client(bound_port=8765)

    for forbidden_host in (
        "evil.example:8765",
        "127.0.0.1.evil.example:8765",
        "192.168.1.50:8765",
        "127.0.0.1",
        "localhost",
        "[::1]",
        "127.0.0.1:9999",
        "localhost:9999",
        "[::1]:9999",
        "127.0.0.1:8765/evil",
        "127.0.0.1:8765@attacker",
    ):
        resp = client.get("/", headers={"Host": forbidden_host})
        assert resp.status_code == 403, f"Expected 403 for Host={forbidden_host!r}, got {resp.status_code}"
        assert resp.json()["ok"] is False

    for bad_syntax_host in ("", "   ", "127.0.0.1:0", "127.0.0.1:70000"):
        resp = client.get("/", headers={"Host": bad_syntax_host})
        assert resp.status_code == 400, f"Expected 400 for Host={bad_syntax_host!r}, got {resp.status_code}"
        assert resp.json()["ok"] is False

    missing_host = client.get("/", include_default_host=False)
    assert missing_host.status_code == 400
    assert missing_host.json()["ok"] is False

    duplicate_host = client.get(
        "/",
        headers=[("Host", "127.0.0.1:8765"), ("Host", "127.0.0.1:8765")],
    )
    assert duplicate_host.status_code == 400
    assert duplicate_host.json()["ok"] is False


@pytest.mark.feature("F1")
def test_untrusted_origin_and_sec_fetch_site_rejected(
    authed_v28_client: V28ClientBundle,
) -> None:
    """Reject untrusted/null Origin headers and cross-site/same-site Sec-Fetch-Site headers."""
    for bad_origin in (
        "https://evil.example",
        "http://evil.example:8765",
        "http://127.0.0.1:9999",
        "http://127.0.0.1",
        "null",
        "",
        "https://127.0.0.1:8765",
        "http://user:pass@127.0.0.1:8765",
    ):
        resp = authed_v28_client.client.get(
            "/api/status",
            headers={"Origin": bad_origin},
        )
        assert resp.status_code == 403, f"Expected 403 for Origin={bad_origin!r}, got {resp.status_code}"
        assert resp.json()["ok"] is False

    for bad_sfs in ("cross-site", "same-site", "unexpected-value"):
        resp = authed_v28_client.client.get(
            "/api/status",
            headers={"Sec-Fetch-Site": bad_sfs},
        )
        assert resp.status_code == 403, f"Expected 403 for Sec-Fetch-Site={bad_sfs!r}"
        assert resp.json()["ok"] is False

    # Trusted loopback Origin + same-origin Sec-Fetch-Site succeeds
    ok_resp = authed_v28_client.client.get(
        "/api/status",
        headers={"Origin": "http://127.0.0.1:8765", "Sec-Fetch-Site": "same-origin"},
    )
    assert ok_resp.status_code == 200
    assert ok_resp.json()["ok"] is True


@pytest.mark.feature("F1")
def test_malformed_and_non_dict_json_bodies_return_400(
    authed_v28_client: V28ClientBundle,
) -> None:
    """Verify malformed JSON and non-object JSON arrays/scalars return HTTP 400 cleanly."""
    # Unauthenticated /api/auth/exchange
    bad_auth = authed_v28_client.client.post(
        "/api/auth/exchange",
        data="{not-json",
        headers={"Content-Type": "application/json"},
    )
    assert bad_auth.status_code == 400
    assert bad_auth.json()["ok"] is False

    array_auth = authed_v28_client.client.post(
        "/api/auth/exchange",
        data="[]",
        headers={"Content-Type": "application/json"},
    )
    assert array_auth.status_code == 400
    assert array_auth.json()["ok"] is False

    # Authenticated state-changing endpoints
    for endpoint in ("/api/workspace/layout", "/api/settings", "/api/splunk/search"):
        hdrs = {**authed_v28_client.headers, "Content-Type": "application/json"}
        malformed = authed_v28_client.client.post(endpoint, data="{not-json", headers=hdrs)
        assert malformed.status_code == 400, f"Malformed JSON on {endpoint} returned {malformed.status_code}"
        assert malformed.json()["ok"] is False

        non_dict = authed_v28_client.client.post(endpoint, data="[]", headers=hdrs)
        assert non_dict.status_code == 400, f"Array JSON on {endpoint} returned {non_dict.status_code}"
        assert non_dict.json()["ok"] is False


@pytest.mark.feature("F1")
def test_zero_secret_leakage_in_settings_and_error_payloads(
    make_v28_client: Any,
) -> None:
    """Verify GET /api/settings masks secrets as ******** with default=None and test-db redacts DSNs."""
    rf_secret = "rf-tier2-ultra-secret-token-918273"
    splunk_pass = "SplunkPass!Tier2Secret"
    s1_secret = "s1-tier2-api-secret-654321"
    db_pass = "DbSecretPass!Tier2#99"
    dsn_secret = f"postgresql+pg8000://socuser:{db_pass}@db.internal:5432/soclens"
    vault_ref = "vault://kv/soclens/tier2/rf_api_token"

    save_profile_settings(
        {
            "rf_api_token": rf_secret,
            "splunk_password": splunk_pass,
            "s1_api_token": s1_secret,
            "db_password": db_pass,
            "db_dsn": dsn_secret,
            "vault_secret_map": json.dumps({"rf_api_token": vault_ref}),
        }
    )

    client, _app, token = make_v28_client(admin_enabled=True, wire_http_mocks=False)
    headers = exchange_web_auth(client, token)

    settings_resp = client.get("/api/settings")
    assert settings_resp.status_code == 200
    raw_settings_text = settings_resp.text
    for leaked_fragment in (
        rf_secret,
        "rf-tier2",
        "918273",
        splunk_pass,
        s1_secret,
        db_pass,
        dsn_secret,
        vault_ref,
        "vault://",
    ):
        assert leaked_fragment not in raw_settings_text

    by_key = {item["key"]: item for item in settings_resp.json()["settings"]}
    for secret_key in ("rf_api_token", "splunk_password", "s1_api_token", "db_password", "db_dsn", "vault_secret_map"):
        entry = by_key[secret_key]
        assert entry["secret"] is True
        assert entry["value"] == "********"
        assert entry["configured"] is True
        assert entry["default"] is None

    # Password-bearing invalid DSN in POST /api/settings/test-db must never leak password in error
    inline_pw = "InlineDsnSecretPass!77"
    db_test_resp = client.post(
        "/api/settings/test-db",
        json={
            "backend": "oracle",
            "dsn": f"postgresql+pg8000://soc:{inline_pw}@127.0.0.1:5432/soclens",
            "password": inline_pw,
        },
        headers=headers,
    )
    assert db_test_resp.status_code == 200
    db_body = db_test_resp.json()
    assert db_body["ok"] is False
    assert inline_pw not in db_test_resp.text
