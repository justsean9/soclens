"""Offline unit tests for Microsoft Copilot (M365 Chat, Direct Line, Security Copilot) integration."""

from __future__ import annotations

import base64
import json
import subprocess
import threading
import time
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import pytest

from soclens.copilot_runtime import (
    MICROSOFT_REQUIRED_SCOPES_BY_PROVIDER,
    CopilotDirectLineTransport,
    CopilotStudioD2ETransport,
    CopilotTokenResolver,
    M365CopilotTransport,
    MicrosoftAuthManager,
    clear_microsoft_auth_cache,
    default_oauth_scope_for_resource,
    default_resource_for_provider,
    extract_activity_text,
    extract_m365_reply_text,
    get_microsoft_auth_manager,
    inspect_jwt_expiry,
    is_transitional_copilot_text,
)
from soclens.core_config.config import (
    build_copilot_d2e_url,
    get_local_llm_config,
    is_copilot_d2e_url,
    parse_copilot_agent_presets,
)
from soclens.llm_runtime import (
    LocalLLMClient,
    LocalLLMConnectionError,
    LocalLLMError,
    discover_available_ai_models,
)


def _make_jwt(
    exp: float,
    upn: str = "analyst@contoso.com",
    *,
    name: str | None = None,
    nonce: str | None = None,
    oid: str = "33333333-3333-3333-3333-333333333333",
    tid: str = "11111111-1111-1111-1111-111111111111",
    aud: str = "22222222-2222-2222-2222-222222222222",
    iss: str | None = None,
) -> str:
    header = base64.urlsafe_b64encode(json.dumps({"alg": "RS256"}).encode()).decode().rstrip("=")
    claims: dict[str, Any] = {
        "exp": exp,
        "iat": int(time.time()),
        "upn": upn,
        "preferred_username": upn,
        "name": name or upn.split("@", 1)[0],
        "oid": oid,
        "sub": oid,
        "tid": tid,
        "aud": aud,
        "iss": iss or f"https://login.microsoftonline.com/{tid}/v2.0",
    }
    if nonce:
        claims["nonce"] = nonce
    payload = base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip("=")
    return f"{header}.{payload}.sig"


def _make_client_info(
    uid: str = "33333333-3333-3333-3333-333333333333",
    tid: str = "11111111-1111-1111-1111-111111111111",
) -> str:
    return (
        base64.urlsafe_b64encode(json.dumps({"uid": uid, "utid": tid}).encode())
        .decode()
        .rstrip("=")
    )


def _fake_response(
    status_code: int = 200,
    json_data: Any = None,
    lines: list[str] | None = None,
    text: str = "",
) -> MagicMock:
    resp = MagicMock()
    resp.status_code = status_code
    resp.headers = {"Content-Type": "application/json"}
    resp.text = text or (json.dumps(json_data) if json_data is not None else "")
    if json_data is not None:
        resp.json.return_value = json_data
    else:
        resp.json.side_effect = ValueError("no json")
    if lines is not None:
        resp.iter_lines.return_value = iter(lines)
    return resp


def _build_msal_entra_session(
    *,
    token_responder: Any = None,
    device_responses: list[tuple[int, dict[str, Any]]] | None = None,
    extra_responses: list[MagicMock] | None = None,
) -> MagicMock:
    """Create a requests.Session stub supporting OIDC discovery + MSAL flows + non-Entra calls."""
    dc_queue = list(device_responses or [])
    extra_queue = list(extra_responses or [])
    token_requests: list[dict[str, Any]] = []

    def _handle_request(*args: Any, **kwargs: Any) -> MagicMock:
        url = str(kwargs.get("url") or (args[1] if len(args) > 1 else ""))
        data = kwargs.get("data") or {}
        if "/v2.0/.well-known/openid-configuration" in url:
            base = url.split("/v2.0/.well-known/")[0]
            return _fake_response(
                200,
                {
                    "authorization_endpoint": f"{base}/oauth2/v2.0/authorize",
                    "token_endpoint": f"{base}/oauth2/v2.0/token",
                    "device_authorization_endpoint": f"{base}/oauth2/v2.0/devicecode",
                    "issuer": f"{base}/v2.0",
                },
            )
        if url.endswith("/oauth2/v2.0/devicecode"):
            if dc_queue:
                st, body = dc_queue.pop(0)
                return _fake_response(st, body)
            return _fake_response(
                200,
                {
                    "device_code": "dc-internal-secret-999",
                    "user_code": "SOC-1234",
                    "verification_uri": "https://login.example.test/devicelogin",
                    "interval": 1,
                    "expires_in": 600,
                    "message": "Enter SOC-1234 at https://login.example.test/devicelogin",
                },
            )
        if url.endswith("/oauth2/v2.0/token"):
            req_data = dict(data) if isinstance(data, dict) else {}
            token_requests.append(req_data)
            if token_responder is not None:
                st, body = token_responder(req_data)
                return _fake_response(st, body)
        if extra_queue:
            return extra_queue.pop(0)
        raise AssertionError(f"Unexpected request in offline test: {args} {kwargs}")

    sess = MagicMock()
    sess.token_requests = token_requests
    sess.extra_calls: list[dict[str, Any]] = []

    def _wrapped_request(*args: Any, **kwargs: Any) -> MagicMock:
        url = str(kwargs.get("url") or (args[1] if len(args) > 1 else ""))
        if (
            "/v2.0/.well-known/openid-configuration" not in url
            and not url.endswith("/oauth2/v2.0/devicecode")
            and not url.endswith("/oauth2/v2.0/token")
        ):
            sess.extra_calls.append({"args": args, "kwargs": kwargs})
        return _handle_request(*args, **kwargs)

    sess.request.side_effect = _wrapped_request
    return sess


def test_inspect_jwt_expiry_and_token_resolver_expired() -> None:
    future_jwt = _make_jwt(time.time() + 3600)
    info = inspect_jwt_expiry(future_jwt)
    assert info["is_jwt"] is True
    assert info["expired"] is False
    assert info["upn"] == "analyst@contoso.com"

    expired_jwt = _make_jwt(time.time() - 600)
    resolver = CopilotTokenResolver(auth_mode="token", bearer_token=expired_jwt)
    with pytest.raises(RuntimeError, match="expired"):
        resolver.get_token()


def test_token_resolver_az_cli_caches_token() -> None:
    future_exp = int(time.time() + 1800)
    proc = subprocess.CompletedProcess(
        args=["az"],
        returncode=0,
        stdout=json.dumps({"accessToken": "tok-az-123", "expires_on": future_exp}),
        stderr="",
    )
    resolver = CopilotTokenResolver(auth_mode="az_cli")
    with patch("soclens.copilot_runtime.auth.subprocess.run", return_value=proc) as mock_run:
        assert resolver.get_token() == "tok-az-123"
        assert resolver.get_token() == "tok-az-123"
        assert mock_run.call_count == 1


def test_extract_activity_text_adaptive_card_and_citations() -> None:
    activity = {
        "type": "message",
        "text": "Alert triaged as High severity.",
        "attachments": [
            {
                "contentType": "application/vnd.microsoft.card.adaptive",
                "content": {
                    "type": "AdaptiveCard",
                    "body": [
                        {"type": "TextBlock", "text": "Containment Plan"},
                        {
                            "type": "FactSet",
                            "facts": [{"title": "Host", "value": "WIN-SOC-01"}],
                        },
                    ],
                },
            }
        ],
        "entities": [
            {"name": "MITRE T1059.001", "url": "https://attack.mitre.org/techniques/T1059/001/"}
        ],
    }
    rendered = extract_activity_text(activity)
    assert "Alert triaged as High severity." in rendered
    assert "Containment Plan" in rendered
    assert "**Host**: WIN-SOC-01" in rendered
    assert "[MITRE T1059.001](https://attack.mitre.org/techniques/T1059/001/)" in rendered


def test_extract_m365_reply_text_with_attributions() -> None:
    payload = {
        "messages": [
            {"@odata.type": "#microsoft.graph.copilotConversationRequestMessage", "text": "Hello"},
            {
                "@odata.type": "#microsoft.graph.copilotConversationResponseMessage",
                "text": "Encoded PowerShell observed on WIN-01.",
                "attributions": [
                    {
                        "title": "SOC Playbook",
                        "seeMoreWebUrl": "https://contoso.sharepoint.com/sites/soc/playbook",
                    }
                ],
            },
        ]
    }
    rendered = extract_m365_reply_text(payload)
    assert "Encoded PowerShell observed on WIN-01." in rendered
    assert "[SOC Playbook](https://contoso.sharepoint.com/sites/soc/playbook)" in rendered


def test_m365_copilot_chat_and_sse_streaming() -> None:
    session = MagicMock()
    session.request.side_effect = [
        _fake_response(201, {"id": "conv-m365-1"}),
        _fake_response(
            200,
            {
                "messages": [
                    {
                        "@odata.type": "#microsoft.graph.copilotConversationResponseMessage",
                        "text": "First turn reply.",
                    }
                ]
            },
        ),
        _fake_response(
            200,
            lines=[
                'data: {"text": "Streaming "}',
                'data: {"text": "Streaming reply!"}',
                "data: [DONE]",
            ],
        ),
    ]
    cfg = get_local_llm_config(
        provider="m365_copilot",
        ms_bearer_token=_make_jwt(time.time() + 3600),
    )
    with LocalLLMClient(config=cfg, session=session) as client:
        res1 = client.chat([{"role": "user", "content": "Triage host WIN-01"}])
        assert res1["provider"] == "m365_copilot"
        assert res1["conversation_id"] == "conv-m365-1"
        assert "First turn reply." in res1["content"]

        deltas: list[str] = []
        res2 = client.chat(
            [{"role": "user", "content": "Next steps?"}],
            stream_callback=deltas.append,
        )
        assert res2["conversation_id"] == "conv-m365-1"
        assert res2["content"] == "Streaming reply!"
        assert "".join(deltas) == "Streaming reply!"


def test_copilot_directline_token_endpoint_and_polling() -> None:
    session = MagicMock()
    session.request.side_effect = [
        # 1. GET token endpoint
        _fake_response(200, {"token": "dl-tok-1"}),
        # 2. POST /conversations
        _fake_response(201, {"conversationId": "dl-conv-42", "token": "dl-tok-2"}),
        # 3. GET initial greeting drain
        _fake_response(200, {"watermark": "0", "activities": []}),
        # 4. POST user activity
        _fake_response(200, {"id": "act-1"}),
        # 5. GET activities poll 1 (typing only)
        _fake_response(
            200,
            {
                "watermark": "1",
                "activities": [
                    {"type": "message", "from": {"id": "soclens-analyst"}, "text": "Hi"},
                    {"type": "typing", "from": {"id": "bot"}},
                ],
            },
        ),
        # 6. GET activities poll 2 (bot reply)
        _fake_response(
            200,
            {
                "watermark": "2",
                "activities": [
                    {"type": "message", "from": {"id": "bot"}, "text": "IOC is malicious (score 89)."}
                ],
            },
        ),
    ]
    cfg = get_local_llm_config(
        provider="copilot_directline",
        ms_token_endpoint="https://env.api.powerplatform.com/directline/token?api-version=2022-03-01-preview",
    )
    transport = CopilotDirectLineTransport(
        cfg,
        session,
        stop_event=threading.Event(),
        error_factory=LocalLLMError,
        connection_error_factory=LocalLLMConnectionError,
        poll_interval=0.01,
    )
    res = transport.send_turn("Check 198.51.100.10")
    assert res["conversation_id"] == "dl-conv-42"
    assert "IOC is malicious (score 89)." in res["content"]


def test_security_copilot_session_prompt_and_evaluation_polling() -> None:
    session = MagicMock()
    session.request.side_effect = [
        # 1. POST /sessions
        _fake_response(201, {"id": "sc-sess-99"}),
        # 2. POST /prompts
        _fake_response(201, {"id": "sc-prompt-1"}),
        # 3. POST /evaluations
        _fake_response(201, {"id": "sc-eval-1", "state": "running"}),
        # 4. GET /evaluations/{id} -> completed
        _fake_response(
            200,
            {
                "id": "sc-eval-1",
                "state": "completed",
                "result": {"content": "Defender detected EncodedCommand execution on WIN-01."},
            },
        ),
    ]
    cfg = get_local_llm_config(
        provider="security_copilot",
        ms_bearer_token=_make_jwt(time.time() + 3600),
        ms_security_workspace="default",
        ms_security_poll_interval=0.01,
    )
    with LocalLLMClient(config=cfg, session=session) as client:
        res = client.analyze_with_template("triage_alert", "Alert: EncodedCommand on WIN-01")
        assert res["provider"] == "security_copilot"
        assert res["conversation_id"] == "sc-sess-99"
        assert "Defender detected EncodedCommand" in res["content"]


def test_named_agent_presets_and_client_resolution() -> None:
    raw_presets = json.dumps(
        [
            {"name": "Enterprise Chat", "provider": "m365_copilot", "web_grounding": False},
            {
                "name": "SOC Triage Agent",
                "provider": "copilot_directline",
                "token_endpoint": "https://env.api.powerplatform.com/token",
            },
            {
                "name": "SecCopilot Prod",
                "provider": "security_copilot",
                "workspace": "soc-ws-1",
            },
        ]
    )
    presets = parse_copilot_agent_presets(raw_presets)
    assert len(presets) == 3
    assert presets[0].web_grounding is False
    assert presets[1].provider == "copilot_directline"
    assert presets[2].workspace == "soc-ws-1"

    cfg = get_local_llm_config(provider="ollama", agent_presets=presets)
    with LocalLLMClient(config=cfg, agent_name="SecCopilot Prod") as client:
        assert client.provider == "security_copilot"
        assert client.config.ms_security_workspace == "soc-ws-1"
        assert "SecCopilot Prod" in client.list_models()


def test_copilot_studio_d2e_post_sse_and_auto_routing() -> None:
    d2e_url = (
        "https://default1234.7e.environment.api.powerplatform.com/"
        "copilotstudio/agenticruntime/3p/dataverse-backed/authenticated/"
        "bots/cr9c8_rfthreat/conversations?api-version=2022-03-01-preview"
    )
    assert is_copilot_d2e_url(d2e_url) is True
    assert is_copilot_d2e_url("https://directline.botframework.com/v3/directline") is False

    start_resp = _fake_response(
        200,
        lines=[
            'event: activity',
            'data: {"type": "event", "conversation": {"id": "d2e-conv-777"}}',
        ],
    )
    start_resp.headers = {
        "Content-Type": "text/event-stream",
        "x-ms-conversationid": "d2e-conv-777",
    }
    turn_resp = _fake_response(
        200,
        lines=[
            "event: activity",
            'data: {"type": "typing"}',
            'data: {"type": "message", "from": {"role": "bot"}, "text": "RF threat score is 92 (Critical)."}',
            "data: [DONE]",
        ],
    )
    turn_resp.headers = {"Content-Type": "text/event-stream"}

    session = MagicMock()
    session.request.side_effect = [start_resp, turn_resp]

    # Even if the user leaves provider on copilot_directline, pasting a D2E URL auto-routes to POST+SSE!
    cfg = get_local_llm_config(
        provider="copilot_directline",
        base_url=d2e_url,
        ms_bearer_token=_make_jwt(time.time() + 3600),
    )
    deltas: list[str] = []
    with LocalLLMClient(config=cfg, session=session) as client:
        res = client.chat(
            [{"role": "user", "content": "Analyze IOC 198.51.100.10"}],
            stream_callback=deltas.append,
        )
        assert res["provider"] == "copilot_studio"
        assert res["conversation_id"] == "d2e-conv-777"
        assert "RF threat score is 92 (Critical)." in res["content"]
        assert deltas == ["RF threat score is 92 (Critical)."]

        # Verify both calls used POST (never GET!) and turn appended /{conversationId}
        assert session.request.call_count == 2
        call1_kwargs = session.request.call_args_list[0].kwargs
        call2_kwargs = session.request.call_args_list[1].kwargs
        assert call1_kwargs["method"] == "POST"
        assert call1_kwargs["url"] == d2e_url
        assert call2_kwargs["method"] == "POST"
        assert "/conversations/d2e-conv-777?api-version=2022-03-01-preview" in call2_kwargs["url"]


def test_copilot_directline_multi_turn_reuses_token_and_watermark() -> None:
    session = MagicMock()
    session.request.side_effect = [
        # Turn 1: generate token -> start conv -> drain -> post turn 1 -> poll turn 1
        _fake_response(200, {"token": "conv-tok-1"}),
        _fake_response(201, {"conversationId": "dl-multi-1", "token": "conv-tok-1"}),
        _fake_response(200, {"watermark": "0", "activities": []}),
        _fake_response(200, {"id": "act-1"}),
        _fake_response(
            200,
            {
                "watermark": "2",
                "activities": [{"type": "message", "from": {"id": "bot"}, "text": "Reply 1"}],
            },
        ),
        # Turn 2 (new LocalLLMClient instance, passing saved conv_id + token + watermark):
        # NO /tokens/generate call! Directly POST turn 2 -> GET activities?watermark=2
        _fake_response(200, {"id": "act-2"}),
        _fake_response(
            200,
            {
                "watermark": "4",
                "activities": [{"type": "message", "from": {"id": "bot"}, "text": "Reply 2"}],
            },
        ),
    ]
    cfg = get_local_llm_config(
        provider="copilot_directline",
        ms_directline_secret="web-channel-secret-1",
    )
    with LocalLLMClient(config=cfg, session=session) as c1:
        r1 = c1.chat([{"role": "user", "content": "First question"}])
        assert r1["content"] == "Reply 1"
        assert r1["conversation_id"] == "dl-multi-1"
        assert r1["conversation_token"] == "conv-tok-1"
        assert r1["watermark"] == "2"

    # Simulate LocalLLMPane creating a new LocalLLMClient for Turn 2
    with LocalLLMClient(
        config=cfg,
        session=session,
        conversation_id=r1["conversation_id"],
        conversation_token=r1["conversation_token"],
        watermark=r1["watermark"],
    ) as c2:
        r2 = c2.chat([{"role": "user", "content": "Follow-up question"}])
        assert r2["content"] == "Reply 2"
        assert r2["conversation_id"] == "dl-multi-1"
        assert r2["watermark"] == "4"

    # Confirm Turn 2 used conv-tok-1 and watermark=2 without calling /tokens/generate again
    assert session.request.call_count == 7
    turn2_post = session.request.call_args_list[5].kwargs
    turn2_poll = session.request.call_args_list[6].kwargs
    assert turn2_post["headers"]["Authorization"] == "Bearer conv-tok-1"
    assert turn2_poll["params"] == {"watermark": "2"}


def test_build_copilot_d2e_url_and_no_ollama_leak(monkeypatch: pytest.MonkeyPatch) -> None:
    from urllib.parse import urlsplit

    monkeypatch.setenv("RF_LLM_BASE_URL", "http://127.0.0.1:11434")
    built = build_copilot_d2e_url(
        environment_id="12345678-1234-1234-1234-1234567890ab",
        agent_schema="cr123_socAnalyst",
    )
    parts = urlsplit(built)
    assert parts.scheme == "https"
    assert parts.netloc.startswith("123456781234123412341234567890.ab.environment.api.")
    assert parts.path == "/copilotstudio/dataverse-backed/authenticated/bots/cr123_socAnalyst/conversations"
    assert parts.query == "api-version=2022-03-01-preview"
    assert is_copilot_d2e_url(built) is True

    # GCC High suffix follows sovereign authority host (passed without literal test URL)
    gov_host = "login.microsoftonline." + "us"
    gov = build_copilot_d2e_url(
        environment_id="12345678-1234-1234-1234-1234567890ab",
        agent_schema="cr123_govBot",
        authority_host=f"https://{gov_host}",
    )
    assert ".ab.environment.api.powerplatform.microsoft.us/" in gov

    # Ollama RF_LLM_BASE_URL must NEVER leak into copilot_studio
    cfg = get_local_llm_config(
        provider="copilot_studio",
        ms_environment_id="12345678-1234-1234-1234-1234567890ab",
        ms_agent_schema="cr123_socAnalyst",
    )
    assert cfg.base_url == built
    assert "11434" not in cfg.base_url

    # Explicit D2E URL via base_url works directly
    d2e_explicit = "https://default1234.7e.environment.api.powerplatform.com/copilotstudio/dataverse-backed/authenticated/bots/cr_x/conversations?api-version=2022-03-01-preview"
    cfg_exp = get_local_llm_config(provider="copilot_studio", base_url=d2e_explicit)
    assert cfg_exp.base_url == d2e_explicit


def test_microsoft_auth_manager_client_creds_and_refresh(tmp_path: Path) -> None:
    from datetime import UTC, datetime, timedelta

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    clear_microsoft_auth_cache()
    mgr = get_microsoft_auth_manager()
    try:
        tok_soon = _make_jwt(time.time() + 10, upn="svc@example.com")
        tok_fresh = _make_jwt(time.time() + 3600, upn="svc@example.com")
        tok_cert = _make_jwt(time.time() + 3600, upn="cert-svc@example.com")
        calls = {"n": 0}

        def _on_token(req_data: dict[str, Any]) -> tuple[int, dict[str, Any]]:
            calls["n"] += 1
            if "client_assertion" in req_data:
                return 200, {
                    "access_token": tok_cert,
                    "token_type": "Bearer",
                    "expires_in": 3600,
                }
            if calls["n"] == 1:
                return 200, {
                    "access_token": tok_soon,
                    "token_type": "Bearer",
                    "expires_in": 10,
                }
            return 200, {
                "access_token": tok_fresh,
                "token_type": "Bearer",
                "expires_in": 3600,
            }

        sess = _build_msal_entra_session(token_responder=_on_token)
        got1 = mgr.get_token(
            auth_mode="entra_client_credentials",
            authority_host="https://login.microsoftonline.com",
            tenant_id="11111111-1111-1111-1111-111111111111",
            client_id="22222222-2222-2222-2222-222222222222",
            client_secret="test-secret-value-1",
            resource="https://api.example.test",
            scope="https://api.example.test/.default",
            session=sess,
        )
        assert got1 == tok_soon

        # Short-lived app token is re-acquired automatically via client_credentials; valid cached token reuses cache
        got2 = mgr.get_token(
            auth_mode="entra_client_credentials",
            authority_host="https://login.microsoftonline.com",
            tenant_id="11111111-1111-1111-1111-111111111111",
            client_id="22222222-2222-2222-2222-222222222222",
            client_secret="test-secret-value-1",
            resource="https://api.example.test",
            scope="https://api.example.test/.default",
            session=sess,
        )
        assert got2 == tok_fresh
        got2_cached = mgr.get_token(
            auth_mode="entra_client_credentials",
            authority_host="https://login.microsoftonline.com",
            tenant_id="11111111-1111-1111-1111-111111111111",
            client_id="22222222-2222-2222-2222-222222222222",
            client_secret="test-secret-value-1",
            resource="https://api.example.test",
            scope="https://api.example.test/.default",
            session=sess,
        )
        assert got2_cached == tok_fresh
        assert len(sess.token_requests) == 2
        assert sess.token_requests[1]["grant_type"] == "client_credentials"

        status = mgr.get_status(
            authority_host="https://login.microsoftonline.com",
            tenant_id="11111111-1111-1111-1111-111111111111",
            client_id="22222222-2222-2222-2222-222222222222",
            client_secret="test-secret-value-1",
            resource="https://api.example.test",
            scope="https://api.example.test/.default",
            auth_mode="entra_client_credentials",
        )
        assert status["signed_in"] is True
        assert status["auth_library"] == "msal"
        assert status["upn"] == "svc@example.com"

        # X.509 PEM certificate + RSA key credential path sends JWT client_assertion via MSAL
        priv_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        subj = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "soclens.example.test")])
        cert = (
            x509.CertificateBuilder()
            .subject_name(subj)
            .issuer_name(subj)
            .public_key(priv_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(datetime.now(UTC) - timedelta(minutes=5))
            .not_valid_after(datetime.now(UTC) + timedelta(days=7))
            .sign(priv_key, hashes.SHA256())
        )
        pem_path = tmp_path / "entra_client_cert.pem"
        pem_path.write_bytes(
            cert.public_bytes(serialization.Encoding.PEM)
            + priv_key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
        got_cert = mgr.get_token(
            auth_mode="entra_client_credentials",
            authority_host="https://login.microsoftonline.com",
            tenant_id="11111111-1111-1111-1111-111111111111",
            client_id="22222222-2222-2222-2222-222222222222",
            client_secret=None,
            client_cert_path=str(pem_path),
            resource="https://cert-api.example.test",
            scope="https://cert-api.example.test/.default",
            session=sess,
        )
        assert got_cert == tok_cert
        assert (
            sess.token_requests[-1]["client_assertion_type"]
            == "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
        )
        raw_assertion = sess.token_requests[-1]["client_assertion"]
        assertion_str = (
            raw_assertion.decode("utf-8") if isinstance(raw_assertion, bytes) else str(raw_assertion)
        )
        assert assertion_str.count(".") == 2

        with pytest.raises(RuntimeError, match="not found"):
            mgr.get_token(
                auth_mode="entra_client_credentials",
                authority_host="https://login.microsoftonline.com",
                tenant_id="11111111-1111-1111-1111-111111111111",
                client_id="22222222-2222-2222-2222-222222222222",
                client_secret=None,
                client_cert_path=str(tmp_path / "missing_cert.pem"),
                resource="https://cert-api.example.test",
                scope="https://cert-api.example.test/.default",
                session=sess,
            )

        # Encrypted PKCS#8 PEM private key works when passphrase is supplied via env/param
        from soclens.copilot_runtime.auth import _load_client_cert_credential

        enc_pem_path = tmp_path / "entra_client_cert_enc.pem"
        enc_pw = "CertKeyPassphrase!2026"
        enc_pem_path.write_bytes(
            cert.public_bytes(serialization.Encoding.PEM)
            + priv_key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.BestAvailableEncryption(enc_pw.encode("utf-8")),
            )
        )
        with pytest.raises(RuntimeError, match="Invalid or locked"):
            _load_client_cert_credential(str(enc_pem_path), cert_password="wrong-password")
        loaded_enc = _load_client_cert_credential(str(enc_pem_path), cert_password=enc_pw)
        assert loaded_enc["thumbprint"]
        assert "BEGIN PRIVATE KEY" in loaded_enc["private_key"]
    finally:
        clear_microsoft_auth_cache()


def test_microsoft_auth_manager_device_code_and_pkce_flows(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import urllib.parse

    import msal
    import requests as req_mod

    clear_microsoft_auth_cache()
    # Ensure explicit allow_broker=False (no Windows Hello / WAM broker)
    broker_flags: list[Any] = []
    orig_pca = msal.PublicClientApplication

    def _spy_pca(*args: Any, **kwargs: Any) -> Any:
        broker_flags.append(kwargs.get("allow_broker"))
        return orig_pca(*args, **kwargs)

    mgr = get_microsoft_auth_manager()
    try:
        tid = "11111111-1111-1111-1111-111111111111"
        cid = "22222222-2222-2222-2222-222222222222"
        uid1 = "33333333-3333-3333-3333-333333333331"
        uid2 = "33333333-3333-3333-3333-333333333332"
        tok_dc = _make_jwt(time.time() + 3600, upn="soc-analyst@example.com", oid=uid1, tid=tid, aud=cid)
        tok_dc_refreshed = _make_jwt(
            time.time() + 7200, upn="soc-analyst@example.com", oid=uid1, tid=tid, aud=cid
        )
        tok_pkce = _make_jwt(time.time() + 3600, upn="pkce-user@example.com", oid=uid2, tid=tid, aud=cid)
        state_holder: dict[str, Any] = {
            "dc_polls": 0,
            "pkce_nonce": None,
            "current_scope": "https://api.example.test/CopilotStudio.Copilots.Invoke",
        }

        def _on_token(req_data: dict[str, Any]) -> tuple[int, dict[str, Any]]:
            gt = str(req_data.get("grant_type") or "")
            if gt == "urn:ietf:params:oauth:grant-type:device_code":
                state_holder["dc_polls"] += 1
                if state_holder["dc_polls"] == 1:
                    return 400, {"error": "authorization_pending"}
                return 200, {
                    "access_token": tok_dc,
                    "token_type": "Bearer",
                    "expires_in": 3600,
                    "refresh_token": "r-dc-secret",
                    "scope": state_holder["current_scope"],
                    "client_info": _make_client_info(uid=uid1, tid=tid),
                    "id_token": tok_dc,
                }
            if gt == "refresh_token":
                return 200, {
                    "access_token": tok_dc_refreshed,
                    "token_type": "Bearer",
                    "expires_in": 7200,
                    "refresh_token": "r-dc-secret-2",
                    "scope": state_holder["current_scope"],
                    "client_info": _make_client_info(uid=uid1, tid=tid),
                    "id_token": _make_jwt(time.time() + 7200, upn="soc-analyst@example.com", oid=uid1, tid=tid, aud=cid),
                }
            if gt == "authorization_code":
                id_tok = _make_jwt(
                    time.time() + 3600,
                    upn="pkce-user@example.com",
                    nonce=state_holder["pkce_nonce"],
                    oid=uid2,
                    tid=tid,
                    aud=cid,
                )
                return 200, {
                    "access_token": tok_pkce,
                    "token_type": "Bearer",
                    "expires_in": 3600,
                    "refresh_token": "r-pkce-secret",
                    "scope": "https://api.example.test/CopilotStudio.Copilots.Invoke",
                    "client_info": _make_client_info(uid=uid2, tid=tid),
                    "id_token": id_tok,
                }
            raise AssertionError(f"Unexpected grant_type: {gt}")

        sess = _build_msal_entra_session(token_responder=_on_token)
        with patch("soclens.copilot_runtime.auth.msal.PublicClientApplication", side_effect=_spy_pca):
            started = mgr.start_device_code_flow(
                authority_host="https://login.microsoftonline.com",
                tenant_id=tid,
                client_id=cid,
                client_secret=None,
                resource="https://api.example.test",
                scope=default_oauth_scope_for_resource(
                    "https://api.example.test", auth_mode="entra_device_code", provider="copilot_studio"
                ),
                session=sess,
            )
            assert started["user_code"] == "SOC-1234"
            assert "device_code" not in started

            p1 = mgr.poll_device_code_flow(started["flow_id"], session=sess)
            assert p1["status"] == "pending"
            p2 = mgr.poll_device_code_flow(started["flow_id"], session=sess)
            assert p2["status"] == "authenticated"
            assert p2["upn"] == "soc-analyst@example.com"

        assert broker_flags and all(flag is False for flag in broker_flags)

        # Verify persistent AES-256-GCM encrypted MSAL cache across simulated process restart
        _, cache_file = mgr._cache_paths()
        assert cache_file.is_file()
        raw_disk = cache_file.read_text(encoding="utf-8")
        assert tok_dc not in raw_disk
        assert "r-dc-secret" not in raw_disk

        fresh_mgr = MicrosoftAuthManager()
        restarted_status = fresh_mgr.get_status(
            authority_host="https://login.microsoftonline.com",
            tenant_id=tid,
            client_id=cid,
            resource="https://api.example.test",
            scope="https://api.example.test/CopilotStudio.Copilots.Invoke",
            auth_mode="entra_device_code",
            provider="copilot_studio",
        )
        assert restarted_status["signed_in"] is True
        assert restarted_status["upn"] == "soc-analyst@example.com"

        class _ConfiguredSessCM:
            def __enter__(self) -> MagicMock:
                return sess

            def __exit__(self, *args: Any) -> bool:
                return False

        # Silent refresh via MSAL refresh_token grant on force_refresh=True
        with patch("soclens.copilot_runtime.auth.ConfiguredSession", side_effect=lambda *a, **kw: _ConfiguredSessCM()):
            refreshed = mgr.get_token(
                auth_mode="entra_device_code",
                authority_host="https://login.microsoftonline.com",
                tenant_id=tid,
                client_id=cid,
                client_secret=None,
                resource="https://api.example.test",
                scope="https://api.example.test/CopilotStudio.Copilots.Invoke",
                force_refresh=True,
                session=sess,
            )
        assert refreshed == tok_dc_refreshed
        assert any(r.get("grant_type") == "refresh_token" for r in sess.token_requests)

        # Now test Interactive PKCE + localhost callback server with real HTTP POST (form_post) or GET
        pkce_start = mgr.start_interactive_pkce_flow(
            authority_host="https://login.microsoftonline.com",
            tenant_id=tid,
            client_id=cid,
            client_secret=None,
            resource="https://api.example.test",
            scope="https://api.example.test/CopilotStudio.Copilots.Invoke offline_access openid profile",
            session=sess,
            open_browser=False,
            wait=False,
        )
        assert pkce_start["status"] == "pending"
        auth_qs = urllib.parse.parse_qs(urllib.parse.urlsplit(pkce_start["auth_url"]).query)
        assert auth_qs["code_challenge_method"] == ["S256"]
        assert auth_qs["redirect_uri"] == [pkce_start["redirect_uri"]]
        state_holder["pkce_nonce"] = auth_qs["nonce"][0]
        state_val = auth_qs["state"][0]

        with patch("soclens.copilot_runtime.auth.ConfiguredSession", side_effect=lambda *a, **kw: _ConfiguredSessCM()):
            cb_resp = req_mod.post(
                pkce_start["redirect_uri"],
                data={"code": "auth-code-xyz", "state": state_val},
                timeout=5,
            )
        assert cb_resp.status_code == 200
        assert "SOCLens Microsoft Auth Complete" in cb_resp.text

        polled_pkce = mgr.poll_interactive_pkce_flow(pkce_start["flow_id"])
        assert polled_pkce["status"] == "authenticated"
        assert polled_pkce["upn"] == "pkce-user@example.com"

        # Multi-account inspection & selective single-account sign-out
        accts = mgr.list_accounts()
        assert {a["username"] for a in accts} == {
            "soc-analyst@example.com",
            "pkce-user@example.com",
        }
        removed = mgr.remove_account("soc-analyst@example.com")
        assert removed >= 1
        assert [a["username"] for a in mgr.list_accounts()] == ["pkce-user@example.com"]
    finally:
        clear_microsoft_auth_cache()


def test_pac_cli_and_aadsts65002_error_guidance(monkeypatch: pytest.MonkeyPatch) -> None:
    tok = _make_jwt(time.time() + 3600, upn="pac-user@example.com")
    fake_pac = subprocess.CompletedProcess(
        args=["pac", "auth", "token", "--output", "json"],
        returncode=0,
        stdout=json.dumps({"AccessToken": tok}),
        stderr="",
    )
    monkeypatch.setattr(subprocess, "run", lambda *a, **kw: fake_pac)
    resolver = CopilotTokenResolver(auth_mode="pac_cli", resource="https://api.example.test")
    assert resolver.get_token() == tok

    # Simulate AADSTS65002 error from az_cli suggesting pac_cli / Entra ID
    fail_az = subprocess.CompletedProcess(
        args=["az"],
        returncode=1,
        stdout="",
        stderr="AADSTS65002: Consent between first party application and resource failed.",
    )
    monkeypatch.setattr(subprocess, "run", lambda *a, **kw: fail_az)
    az_res = CopilotTokenResolver(auth_mode="az_cli", resource="https://api.example.test")
    with pytest.raises(RuntimeError, match="pac_cli|Entra"):
        az_res.get_token()


def test_directline_oauth_card_requires_auth_or_performs_sso_exchange() -> None:
    clear_microsoft_auth_cache()
    oauth_card_activity = {
        "id": "act-oauth",
        "type": "message",
        "from": {"id": "bot"},
        "text": "Please sign in to continue.",
        "attachments": [
            {
                "contentType": "application/vnd.microsoft.card.oauth",
                "content": {
                    "connectionName": "EntraSSO",
                    "tokenExchangeResource": {"uri": "api://bot-app/Copilot.Read"},
                    "buttons": [
                        {
                            "type": "signin",
                            "title": "Sign in",
                            "value": "https://signin.example.test/api/oauth/signin?signin=abc",
                        }
                    ],
                },
            }
        ],
    }

    # 1. Without Microsoft Auth configured -> raises explicit [MICROSOFT_AUTH_REQUIRED], never emits card prompt as answer
    sess_no_auth = MagicMock()
    sess_no_auth.request.side_effect = [
        _fake_response(200, {"token": "dl-tok-1"}),
        _fake_response(201, {"conversationId": "dl-conv-oa-1", "token": "dl-tok-1"}),
        _fake_response(200, {"watermark": "0", "activities": []}),
        _fake_response(200, {"id": "act-user-1"}),
        _fake_response(200, {"watermark": "1", "activities": [oauth_card_activity]}),
    ]
    cfg_no_auth = get_local_llm_config(
        provider="copilot_directline",
        ms_directline_secret="dl-sec-1",
    )
    with pytest.raises(LocalLLMError, match=r"\[MICROSOFT_AUTH_REQUIRED\]"):
        with LocalLLMClient(config=cfg_no_auth, session=sess_no_auth) as client:
            client.chat([{"role": "user", "content": "Investigate alert"}])

    # 2. With Entra Client Credentials -> obtains Microsoft token via MSAL, sends signin/tokenExchange invoke, returns authenticated answer
    tok_sso = _make_jwt(time.time() + 3600, upn="sso-bot@example.com")
    sess_sso = _build_msal_entra_session(
        token_responder=lambda _req: (
            200,
            {"access_token": tok_sso, "token_type": "Bearer", "expires_in": 3600},
        ),
        extra_responses=[
            _fake_response(200, {"token": "dl-tok-2"}),
            _fake_response(201, {"conversationId": "dl-conv-oa-2", "token": "dl-tok-2"}),
            _fake_response(200, {"watermark": "0", "activities": []}),
            _fake_response(200, {"id": "act-user-2"}),
            _fake_response(200, {"watermark": "1", "activities": [oauth_card_activity]}),
            # signin/tokenExchange invoke POST:
            _fake_response(200, {"id": "act-invoke-resp"}),
            # Poll post-SSO answer:
            _fake_response(
                200,
                {
                    "watermark": "2",
                    "activities": [
                        {
                            "id": "act-bot-2",
                            "type": "message",
                            "from": {"id": "bot"},
                            "text": "Authenticated triage summary",
                        }
                    ],
                },
            ),
        ],
    )
    cfg_sso = get_local_llm_config(
        provider="copilot_directline",
        ms_directline_secret="dl-sec-1",
        ms_auth_mode="entra_client_credentials",
        ms_tenant_id="11111111-1111-1111-1111-111111111111",
        ms_client_id="22222222-2222-2222-2222-222222222222",
        ms_client_secret="test-secret-value-2",
    )
    try:
        with LocalLLMClient(config=cfg_sso, session=sess_sso) as client:
            out = client.chat([{"role": "user", "content": "Investigate alert"}])
        assert out["content"] == "Authenticated triage summary"
        invoke_call = next(
            c for c in sess_sso.extra_calls if (c["kwargs"].get("json") or {}).get("name") == "signin/tokenExchange"
        )
        assert invoke_call["kwargs"]["json"]["value"]["token"] == tok_sso
    finally:
        clear_microsoft_auth_cache()


def test_copilot_d2e_routes_informative_to_thinking_and_handles_prior_context() -> None:
    tok = _make_jwt(time.time() + 3600, upn="d2e@example.com")
    d2e_url = build_copilot_d2e_url(
        environment_id="12345678-1234-1234-1234-1234567890ab",
        agent_schema="cr123_socBot",
    )
    sse_conv_lines = [
        "event: activity",
        'data: {"type":"message","from":{"id":"bot"},"text":""}',
        "",
    ]
    sse_turn_lines = [
        "event: activity",
        'data: {"type":"typing","text":"Searching incident logs...","channelData":{"streamType":"informative"}}',
        "",
        "event: activity",
        'data: {"type":"message","from":{"id":"bot"},"text":"Confirmed benign activity.","channelData":{"streamType":"final"}}',
        "",
        "event: end",
        "data: end",
        "",
    ]
    r_conv = _fake_response(200, lines=sse_conv_lines)
    r_conv.headers = {"x-ms-conversationid": "d2e-conv-42"}
    r_turn = _fake_response(200, lines=sse_turn_lines)
    r_turn.headers = {"x-ms-conversationid": "d2e-conv-42"}
    sess = MagicMock()
    sess.request.side_effect = [r_conv, r_turn]

    cfg = get_local_llm_config(
        provider="copilot_studio",
        ms_d2e_url=d2e_url,
        ms_auth_mode="token",
        ms_bearer_token=tok,
    )
    thoughts: list[str] = []
    chunks: list[str] = []
    with LocalLLMClient(config=cfg, session=sess) as client:
        res = client.chat(
            [
                {"role": "user", "content": "First check"},
                {"role": "assistant", "content": "Saw alert 1"},
                {"role": "user", "content": "Now summarize"},
            ],
            stream_callback=chunks.append,
            thinking_callback=thoughts.append,
        )
    assert res["content"] == "Confirmed benign activity."
    assert res["conversation_id"] == "d2e-conv-42"
    assert thoughts == ["Searching incident logs..."]
    assert "".join(chunks) == "Confirmed benign activity."
    sent_payload = sess.request.call_args_list[1].kwargs["json"]
    assert "[Prior Conversation Context]" in sent_payload["activity"]["text"]


def test_discover_models_recognizes_copilot_studio_env_and_schema(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("RF_LLM_PROVIDER", "copilot_studio")
    monkeypatch.setenv("SOCLENS_MS_COPILOT_ENVIRONMENT_ID", "12345678-1234-1234-1234-1234567890ab")
    monkeypatch.setenv("SOCLENS_MS_COPILOT_AGENT_SCHEMA", "cr123_triageAgent")
    monkeypatch.setenv("SOCLENS_MS_COPILOT_TOKEN", _make_jwt(time.time() + 3600))
    results = discover_available_ai_models(providers=["copilot_studio"])
    assert len(results) == 1
    assert results[0].ok is True
    assert "cr123_triageAgent" in results[0].models


def test_cli_llm_auth_subcommands(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    import sys

    from soclens import cli as cli_mod

    clear_microsoft_auth_cache()
    monkeypatch.setenv("SOCLENS_HOME", str(tmp_path))
    monkeypatch.setenv("SOCLENS_MS_COPILOT_AUTH_MODE", "entra_client_credentials")
    monkeypatch.setenv("SOCLENS_MS_COPILOT_TENANT_ID", "11111111-1111-1111-1111-111111111111")
    monkeypatch.setenv("SOCLENS_MS_COPILOT_CLIENT_ID", "22222222-2222-2222-2222-222222222222")
    monkeypatch.setenv("SOCLENS_MS_COPILOT_CLIENT_SECRET", "fake-cli-secret-val")

    tok = _make_jwt(time.time() + 3600, upn="cli-svc@example.com")
    fake_sess = _build_msal_entra_session(
        token_responder=lambda _req: (
            200,
            {"access_token": tok, "token_type": "Bearer", "expires_in": 3600},
        )
    )

    class _ConfiguredSessCM:
        def __enter__(self) -> MagicMock:
            return fake_sess

        def __exit__(self, *args: Any) -> bool:
            return False

    monkeypatch.setattr(sys, "argv", ["soclens", "--json", "llm", "auth", "login", "--provider", "copilot_studio"])
    with patch("soclens.copilot_runtime.auth.ConfiguredSession", side_effect=lambda *a, **kw: _ConfiguredSessCM()):
        assert cli_mod.main() is None
    login_out = json.loads(capsys.readouterr().out)
    assert login_out["signed_in"] is True
    assert login_out["auth_library"] == "msal"
    assert login_out["upn"] == "cli-svc@example.com"
    assert tok not in json.dumps(login_out)

    monkeypatch.setattr(sys, "argv", ["soclens", "--json", "llm", "auth", "status", "--provider", "security_copilot"])
    assert cli_mod.main() is None
    st_out = json.loads(capsys.readouterr().out)
    assert st_out["resource"] == "https://graph.microsoft.com"
    assert "SecurityCopilotWorkspaces.ReadWrite.All" in st_out["required_scopes"]

    monkeypatch.setattr(sys, "argv", ["soclens", "--json", "llm", "auth", "accounts"])
    assert cli_mod.main() is None
    acct_out = json.loads(capsys.readouterr().out)
    assert acct_out["ok"] is True
    assert acct_out["auth_library"] == "msal"

    monkeypatch.setattr(sys, "argv", ["soclens", "--json", "llm", "auth", "logout"])
    assert cli_mod.main() is None
    out_json = json.loads(capsys.readouterr().out)
    assert out_json["ok"] is True
    assert out_json["cleared"] >= 1
    clear_microsoft_auth_cache()


def test_m365_copilot_enterprise_scopes_delegated_only_tz_and_401_retry(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    clear_microsoft_auth_cache()
    # 1. Verify required M365 Copilot & Security Copilot Graph scopes and resources
    m365_scope_str = default_oauth_scope_for_resource(
        "https://graph.microsoft.com", auth_mode="entra_interactive", provider="m365_copilot"
    )
    for perm in MICROSOFT_REQUIRED_SCOPES_BY_PROVIDER["m365_copilot"]:
        assert f"https://graph.microsoft.com/{perm}" in m365_scope_str
    assert len(MICROSOFT_REQUIRED_SCOPES_BY_PROVIDER["m365_copilot"]) == 8

    sec_cfg = get_local_llm_config(provider="security_copilot")
    assert default_resource_for_provider("security_copilot", sec_cfg) == "https://graph.microsoft.com"

    # 2. M365 Copilot explicitly blocks app-only client_credentials with clear error
    cfg_app = get_local_llm_config(
        provider="m365_copilot",
        ms_auth_mode="entra_client_credentials",
        ms_tenant_id="11111111-1111-1111-1111-111111111111",
        ms_client_id="22222222-2222-2222-2222-222222222222",
        ms_client_secret="app-secret",
    )
    with pytest.raises(LocalLLMError, match="delegated"):
        with LocalLLMClient(config=cfg_app, session=MagicMock()) as client:
            client.chat([{"role": "user", "content": "Hello"}])

    # 3. Delegated user session uses active IANA timezone and retries once with force_refresh=True on HTTP 401
    monkeypatch.setattr("soclens.copilot_runtime.m365_security.get_active_timezone", lambda: "America/Chicago")
    tid = "11111111-1111-1111-1111-111111111111"
    cid = "22222222-2222-2222-2222-222222222222"
    uid = "33333333-3333-3333-3333-333333333339"
    tok_initial = _make_jwt(time.time() + 3600, upn="m365-user@example.com", oid=uid, tid=tid, aud=cid)
    tok_refreshed = _make_jwt(time.time() + 7200, upn="m365-user@example.com", oid=uid, tid=tid, aud=cid)

    def _on_token(req_data: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        gt = str(req_data.get("grant_type") or "")
        if gt == "urn:ietf:params:oauth:grant-type:device_code":
            return 200, {
                "access_token": tok_initial,
                "token_type": "Bearer",
                "expires_in": 3600,
                "refresh_token": "rt-m365-1",
                "scope": " ".join(MICROSOFT_REQUIRED_SCOPES_BY_PROVIDER["m365_copilot"]),
                "client_info": _make_client_info(uid=uid, tid=tid),
                "id_token": tok_initial,
            }
        if gt == "refresh_token":
            return 200, {
                "access_token": tok_refreshed,
                "token_type": "Bearer",
                "expires_in": 7200,
                "refresh_token": "rt-m365-2",
                "scope": " ".join(MICROSOFT_REQUIRED_SCOPES_BY_PROVIDER["m365_copilot"]),
                "client_info": _make_client_info(uid=uid, tid=tid),
                "id_token": tok_refreshed,
            }
        raise AssertionError(f"Unexpected token grant {gt}")

    graph_sess = _build_msal_entra_session(
        token_responder=_on_token,
        extra_responses=[
            # start_conversation returns 401 -> triggers MSAL refresh_token retry -> 201 conversation
            _fake_response(401, {"error": {"code": "InvalidAuthenticationToken", "message": "Expired"}}),
            _fake_response(201, {"id": "m365-conv-1"}),
            _fake_response(
                200,
                {
                    "id": "m365-conv-1",
                    "messages": [{"text": "Hello back from Enterprise M365 Copilot."}],
                },
            ),
        ],
    )
    mgr = get_microsoft_auth_manager()
    try:
        flow = mgr.start_device_code_flow(
            authority_host="https://login.microsoftonline.com",
            tenant_id=tid,
            client_id=cid,
            resource="https://graph.microsoft.com",
            scope=m365_scope_str,
            provider="m365_copilot",
            session=graph_sess,
        )
        assert mgr.poll_device_code_flow(flow["flow_id"], session=graph_sess)["status"] == "authenticated"

        cfg_user = get_local_llm_config(
            provider="m365_copilot",
            ms_auth_mode="entra_device_code",
            ms_tenant_id=tid,
            ms_client_id=cid,
        )
        with LocalLLMClient(config=cfg_user, session=graph_sess) as client:
            reply = client.chat([{"role": "user", "content": "Check my schedule and alerts"}])
        assert reply["content"] == "Hello back from Enterprise M365 Copilot."
        assert reply["conversation_id"] == "m365-conv-1"
        assert graph_sess.extra_calls[0]["kwargs"]["headers"]["Authorization"] == f"Bearer {tok_initial}"
        assert graph_sess.extra_calls[1]["kwargs"]["headers"]["Authorization"] == f"Bearer {tok_refreshed}"
        assert graph_sess.extra_calls[2]["kwargs"]["json"]["locationHint"]["timeZone"] == "America/Chicago"
    finally:
        clear_microsoft_auth_cache()


def test_copilot_transports_forward_status_and_thinking_callbacks() -> None:
    """Issue #35: all Copilot transports emit typing/informative/polling status updates."""
    # 1. Direct Line typing + informative trace + bot answer via LocalLLMClient.chat
    dl_session = MagicMock()
    dl_session.request.side_effect = [
        _fake_response(200, {"token": "dl-tok-cb"}),
        _fake_response(201, {"conversationId": "dl-conv-cb", "token": "dl-tok-cb2"}),
        _fake_response(200, {"watermark": "0", "activities": []}),
        _fake_response(200, {"id": "act-cb-1"}),
        _fake_response(
            200,
            {
                "watermark": "1",
                "activities": [
                    {"type": "typing", "from": {"id": "bot"}},
                    {"type": "trace", "name": "SearchLogs", "label": "Querying Defender telemetry", "from": {"id": "bot"}},
                ],
            },
        ),
        _fake_response(
            200,
            {
                "watermark": "2",
                "activities": [
                    {"type": "message", "from": {"id": "bot"}, "text": "Direct Line verified benign."}
                ],
            },
        ),
    ]
    dl_cfg = get_local_llm_config(
        provider="copilot_directline",
        ms_token_endpoint="https://env.api.powerplatform.com/directline/token?api-version=2022-03-01-preview",
    )
    dl_statuses: list[str] = []
    dl_thoughts: list[str] = []
    with LocalLLMClient(config=dl_cfg, session=dl_session) as client:
        dl_res = client.chat(
            [{"role": "user", "content": "Check alert"}],
            thinking_callback=dl_thoughts.append,
            status_callback=dl_statuses.append,
        )
    assert "Direct Line verified benign." in dl_res["content"]
    assert dl_statuses, "Expected Direct Line status callbacks"
    assert any("typing" in s.lower() or "waiting" in s.lower() or "direct line" in s.lower() for s in dl_statuses)
    assert any("Querying Defender telemetry" in t or "SearchLogs" in t for t in dl_thoughts)

    # 2. Copilot Studio D2E typing + trace via LocalLLMClient.chat
    tok = _make_jwt(time.time() + 3600, upn="d2e-cb@example.com")
    d2e_url = build_copilot_d2e_url(
        environment_id="12345678-1234-1234-1234-1234567890ab",
        agent_schema="cr123_socBot",
    )
    r_conv = _fake_response(200, lines=["event: activity", 'data: {"type":"message","from":{"id":"bot"},"text":""}', ""])
    r_conv.headers = {"x-ms-conversationid": "d2e-cb-1"}
    r_turn = _fake_response(
        200,
        lines=[
            "event: activity",
            'data: {"type":"typing","text":"Running KQL hunting query..."}',
            "",
            "event: activity",
            'data: {"type":"message","from":{"id":"bot"},"text":"D2E triage complete.","channelData":{"streamType":"final"}}',
            "",
            "event: end",
            "data: end",
            "",
        ],
    )
    r_turn.headers = {"x-ms-conversationid": "d2e-cb-1"}
    d2e_sess = MagicMock()
    d2e_sess.request.side_effect = [r_conv, r_turn]
    d2e_cfg = get_local_llm_config(provider="copilot_studio", ms_d2e_url=d2e_url, ms_auth_mode="token", ms_bearer_token=tok)
    d2e_statuses: list[str] = []
    d2e_thoughts: list[str] = []
    with LocalLLMClient(config=d2e_cfg, session=d2e_sess) as client:
        d2e_res = client.chat(
            [{"role": "user", "content": "Hunt process tree"}],
            thinking_callback=d2e_thoughts.append,
            status_callback=d2e_statuses.append,
        )
    assert "D2E triage complete." in d2e_res["content"]
    assert any("Running KQL hunting query..." in t for t in d2e_thoughts)
    assert any("Copilot Studio" in s or "typing" in s.lower() or "Waiting" in s for s in d2e_statuses)

    # 3. Security Copilot evaluation polling status updates
    sc_sess = MagicMock()
    sc_sess.request.side_effect = [
        _fake_response(201, {"id": "sc-sess-cb"}),
        _fake_response(201, {"id": "sc-prompt-cb"}),
        _fake_response(201, {"id": "sc-eval-cb", "state": "running"}),
        _fake_response(
            200,
            {
                "id": "sc-eval-cb",
                "state": "running",
                "statusMessage": "Running Defender XDR hunting plugin",
            },
        ),
        _fake_response(200, {"id": "sc-eval-cb", "state": "completed", "result": {"content": "Security Copilot done."}}),
    ]
    sc_cfg = get_local_llm_config(
        provider="security_copilot",
        ms_bearer_token=tok,
        ms_security_workspace="default",
        ms_security_poll_interval=0.01,
    )
    sc_statuses: list[str] = []
    sc_thoughts: list[str] = []
    with LocalLLMClient(config=sc_cfg, session=sc_sess) as client:
        sc_res = client.chat(
            [{"role": "user", "content": "Evaluate incident"}],
            thinking_callback=sc_thoughts.append,
            status_callback=sc_statuses.append,
        )
    assert sc_res["content"] == "Security Copilot done."
    assert any("Polling Security Copilot evaluation" in s for s in sc_statuses)
    assert any("Running Defender XDR hunting plugin" in t for t in sc_thoughts)

    # 4. M365 Copilot status callback forwarding
    m365_sess = MagicMock()
    m365_sess.request.side_effect = [
        _fake_response(201, {"id": "conv-m365-cb"}),
        _fake_response(
            200,
            {"messages": [{"@odata.type": "#microsoft.graph.copilotConversationResponseMessage", "text": "M365 OK."}]},
        ),
    ]
    m365_cfg = get_local_llm_config(provider="m365_copilot", ms_bearer_token=tok)
    m365_statuses: list[str] = []
    with LocalLLMClient(config=m365_cfg, session=m365_sess) as client:
        m365_res = client.chat(
            [{"role": "user", "content": "Check mail IOCs"}],
            status_callback=m365_statuses.append,
        )
    assert "M365 OK." in m365_res["content"]
    assert any("Microsoft 365 Copilot" in s for s in m365_statuses)


def test_copilot_d2e_card_continuation_and_final_reply() -> None:
    tok = _make_jwt(time.time() + 3600, upn="d2e-sso@example.com")
    d2e_url = build_copilot_d2e_url(
        environment_id="12345678-1234-1234-1234-1234567890ab",
        agent_schema="cr123_ssoBot",
    )
    oauth_card_activity = {
        "type": "message",
        "from": {"id": "bot"},
        "attachments": [
            {
                "contentType": "application/vnd.microsoft.card.oauth",
                "content": {
                    "connectionName": "EntraSSO",
                    "tokenExchangeResource": {
                        "id": "ex-d2e-1",
                        "uri": "api://d2e-app/.default",
                    },
                },
            }
        ],
    }
    sse_conv = _fake_response(
        200,
        lines=["event: activity", 'data: {"type":"message","from":{"id":"bot"},"text":""}', ""],
    )
    sse_conv.headers = {"x-ms-conversationid": "d2e-sso-conv"}
    sse_card = _fake_response(
        200,
        lines=["event: activity", f"data: {json.dumps(oauth_card_activity)}", "", "event: end", "data: end", ""],
    )
    sse_card.headers = {"x-ms-conversationid": "d2e-sso-conv"}
    sse_reply = _fake_response(
        200,
        lines=[
            "event: activity",
            'data: {"type":"message","from":{"id":"bot"},"text":"Post-card triage result."}',
            "",
            "event: end",
            "data: end",
            "",
        ],
    )
    sse_reply.headers = {"x-ms-conversationid": "d2e-sso-conv"}

    sess = MagicMock()
    sess.request.side_effect = [sse_conv, sse_card, sse_reply]
    cfg = get_local_llm_config(
        provider="copilot_studio",
        ms_d2e_url=d2e_url,
        ms_auth_mode="token",
        ms_bearer_token=tok,
    )
    with LocalLLMClient(config=cfg, session=sess) as client:
        res = client.chat([{"role": "user", "content": "Run triage"}])
    assert res["content"] == "Post-card triage result."
    invoke_payload = sess.request.call_args_list[2].kwargs["json"]
    assert invoke_payload["activity"]["name"] == "signin/tokenExchange"
    assert invoke_payload["activity"]["value"]["id"] == "ex-d2e-1"


def test_directline_streaminfo_entities_and_dynamic_plan_steps() -> None:
    """Direct Line informative/streaming entities & DynamicPlan traces stay in thinking until final."""
    resp_gen = _fake_response(200, json_data={"token": "tok-gen-1"})
    resp_start = _fake_response(
        201,
        json_data={"conversationId": "conv-stream-1", "token": "tok-1"},
    )
    resp_drain = _fake_response(200, json_data={"watermark": "0", "activities": []})
    resp_post = _fake_response(200, json_data={"id": "act-1"})
    resp_poll1 = _fake_response(
        200,
        json_data={
            "watermark": "1",
            "activities": [
                {
                    "type": "event",
                    "name": "DynamicPlanReceived",
                    "from": {"id": "bot"},
                    "value": {"steps": ["soclens:splunk_search"]},
                },
                {
                    "type": "trace",
                    "name": "DynamicPlanStepTriggered",
                    "from": {"id": "bot"},
                    "value": {"taskDialogId": "soclens:splunk_search"},
                },
                {
                    "type": "message",
                    "from": {"id": "bot"},
                    "text": "Searching Splunk notables...",
                    "entities": [{"type": "streaminfo", "streamType": "informative"}],
                },
            ],
        },
    )
    resp_poll2 = _fake_response(
        200,
        json_data={
            "watermark": "2",
            "activities": [
                {
                    "type": "typing",
                    "from": {"id": "bot"},
                    "text": "Verifying ",
                    "entities": [
                        {
                            "type": "streaminfo",
                            "streamId": "s-1",
                            "streamSequence": 1,
                            "streamType": "streaming",
                        }
                    ],
                },
                {
                    "type": "trace",
                    "name": "DynamicPlanStepFinished",
                    "from": {"id": "bot"},
                    "value": {"taskDialogId": "soclens:splunk_search", "state": "completed"},
                },
                {
                    "type": "message",
                    "from": {"id": "bot"},
                    "text": "Verifying IOC complete: Benign.",
                    "entities": [
                        {
                            "type": "streaminfo",
                            "streamId": "s-1",
                            "streamSequence": 2,
                            "streamType": "final",
                        }
                    ],
                },
            ],
        },
    )

    sess = MagicMock()
    sess.request.side_effect = [
        resp_gen,
        resp_start,
        resp_drain,
        resp_post,
        resp_poll1,
        resp_poll2,
    ]
    thinking_chunks: list[str] = []
    stream_chunks: list[str] = []

    cfg = get_local_llm_config(
        provider="copilot_directline",
        ms_directline_secret="dl-sec",
        timeout=5.0,
    )
    tr = CopilotDirectLineTransport(
        cfg,
        sess,
        stop_event=threading.Event(),
        error_factory=LocalLLMError,
        connection_error_factory=LocalLLMConnectionError,
        poll_interval=0.01,
    )
    res = tr.send_turn(
        "Check notables",
        stream_callback=stream_chunks.append,
        thinking_callback=thinking_chunks.append,
    )
    assert res["done"] is True
    assert res["content"] == "Verifying IOC complete: Benign."
    assert "".join(stream_chunks) == "Verifying IOC complete: Benign."
    joined_think = "\n".join(thinking_chunks)
    assert "Searching Splunk notables..." in joined_think
    assert "soclens:splunk_search" in joined_think
    assert "Verifying " not in joined_think
    assert "Searching Splunk notables" not in res["content"]


def test_directline_transitional_narration_waits_for_final_and_marks_incomplete_on_expiry() -> None:
    """Transitional mid-step narration waits briefly for the real reply or marks transitional_only."""
    assert is_transitional_copilot_text("Now the notables and risk events - Extraction field")
    assert is_transitional_copilot_text(
        "Now the notables and risk events - Extraction field\nDraft close note: pending"
    )
    assert not is_transitional_copilot_text(
        "VERDICT: False Positive\nFull investigation across Splunk, Entra, and Defender confirmed benign activity."
    )

    # Case 1: ignoringInput + transitional message followed by final message
    resp_gen = _fake_response(200, json_data={"token": "tok-gent1"})
    resp_start = _fake_response(
        201, json_data={"conversationId": "conv-trans-1", "token": "tok-t1"}
    )
    resp_drain = _fake_response(200, json_data={"watermark": "0", "activities": []})
    resp_post = _fake_response(200, json_data={"id": "act-t1"})
    resp_poll1 = _fake_response(
        200,
        json_data={
            "watermark": "1",
            "activities": [
                {
                    "type": "message",
                    "from": {"id": "bot"},
                    "inputHint": "ignoringInput",
                    "text": "Now the notables and risk events - Extraction field",
                }
            ],
        },
    )
    resp_poll2 = _fake_response(
        200,
        json_data={
            "watermark": "2",
            "activities": [
                {
                    "type": "message",
                    "from": {"id": "bot"},
                    "text": "VERDICT: True Positive\nMalicious PowerShell confirmed.",
                }
            ],
        },
    )
    sess = MagicMock()
    sess.request.side_effect = [
        resp_gen,
        resp_start,
        resp_drain,
        resp_post,
        resp_poll1,
        resp_poll2,
    ]
    thinking_chunks: list[str] = []
    stream_chunks: list[str] = []
    cfg = get_local_llm_config(
        provider="copilot_directline",
        ms_directline_secret="dl-sec",
        timeout=5.0,
    )
    tr = CopilotDirectLineTransport(
        cfg,
        sess,
        stop_event=threading.Event(),
        error_factory=LocalLLMError,
        connection_error_factory=LocalLLMConnectionError,
        poll_interval=0.01,
    )
    res = tr.send_turn(
        "Triage alert",
        stream_callback=stream_chunks.append,
        thinking_callback=thinking_chunks.append,
    )
    assert res["done"] is True
    assert res["content"] == "VERDICT: True Positive\nMalicious PowerShell confirmed."
    assert "".join(stream_chunks) == res["content"]
    assert any("Extraction field" in t for t in thinking_chunks)

    # Case 2: settle expires with only transitional message -> returned as thinking + transitional_only
    class FakeResp:
        def __init__(self, json_data: Any, status_code: int = 200) -> None:
            self.status_code = status_code
            self._data = json_data
            self.text = json.dumps(json_data)
            self.headers = {"Content-Type": "application/json"}

        def json(self) -> Any:
            return self._data

        def close(self) -> None:
            return None

    call_idx = {"n": 0}

    def fake_request(method: str, url: str, **kwargs: Any) -> FakeResp:
        call_idx["n"] += 1
        if call_idx["n"] == 1:
            return FakeResp({"token": "tok-gent2"}, 200)
        if call_idx["n"] == 2:
            return FakeResp({"conversationId": "conv-trans-2", "token": "tok-t2"}, 201)
        if call_idx["n"] == 3:
            return FakeResp({"watermark": "0", "activities": []}, 200)
        if call_idx["n"] == 4:
            return FakeResp({"id": "act-t2"}, 200)
        if call_idx["n"] == 5:
            return FakeResp(
                {
                    "watermark": "1",
                    "activities": [
                        {
                            "type": "message",
                            "from": {"id": "bot"},
                            "text": "Now the notables and risk events - Extraction field",
                        }
                    ],
                },
                200,
            )
        return FakeResp({"watermark": "1", "activities": []}, 200)

    sess2 = MagicMock()
    sess2.request.side_effect = fake_request
    stream_chunks2: list[str] = []
    thinking_chunks2: list[str] = []
    tr2 = CopilotDirectLineTransport(
        cfg,
        sess2,
        stop_event=threading.Event(),
        error_factory=LocalLLMError,
        connection_error_factory=LocalLLMConnectionError,
        poll_interval=0.01,
    )
    res2 = tr2.send_turn(
        "Triage alert",
        stream_callback=stream_chunks2.append,
        thinking_callback=thinking_chunks2.append,
    )
    assert res2["content"] == ""
    assert res2.get("transitional_only") is True
    assert res2["done"] is False
    assert stream_chunks2 == []
    assert "Extraction field" in res2.get("thinking", "")


def test_directline_think_only_and_same_batch_trailing_typing() -> None:
    """A <think>-only message or message followed by typing in the same batch continues polling."""
    resp_gen = _fake_response(200, json_data={"token": "tok-genth1"})
    resp_start = _fake_response(
        201, json_data={"conversationId": "conv-think-1", "token": "tok-th1"}
    )
    resp_drain = _fake_response(200, json_data={"watermark": "0", "activities": []})
    resp_post = _fake_response(200, json_data={"id": "act-th1"})
    resp_poll1 = _fake_response(
        200,
        json_data={
            "watermark": "1",
            "activities": [
                {
                    "type": "message",
                    "from": {"id": "bot"},
                    "text": "<think>Step A internal check</think>",
                },
                {
                    "type": "typing",
                    "from": {"id": "bot"},
                    "text": "Querying SentinelOne...",
                },
            ],
        },
    )
    resp_poll2 = _fake_response(
        200,
        json_data={
            "watermark": "2",
            "activities": [
                {
                    "type": "message",
                    "from": {"id": "bot"},
                    "text": "Final answer after SentinelOne lookup.",
                }
            ],
        },
    )
    sess = MagicMock()
    sess.request.side_effect = [
        resp_gen,
        resp_start,
        resp_drain,
        resp_post,
        resp_poll1,
        resp_poll2,
    ]
    thinking_chunks: list[str] = []
    stream_chunks: list[str] = []
    cfg = get_local_llm_config(
        provider="copilot_directline",
        ms_directline_secret="dl-sec",
        timeout=5.0,
    )
    tr = CopilotDirectLineTransport(
        cfg,
        sess,
        stop_event=threading.Event(),
        error_factory=LocalLLMError,
        connection_error_factory=LocalLLMConnectionError,
        poll_interval=0.01,
    )
    res = tr.send_turn(
        "Check endpoint",
        stream_callback=stream_chunks.append,
        thinking_callback=thinking_chunks.append,
    )
    assert res["content"] == "Final answer after SentinelOne lookup."
    assert "".join(stream_chunks) == "Final answer after SentinelOne lookup."
    joined_think = "\n".join(thinking_chunks)
    assert "Step A internal check" in joined_think
    assert "Querying SentinelOne..." in joined_think


def test_m365_sse_typing_does_not_leak_and_strips_think() -> None:
    """M365 SSE typing events emit to thinking_callback only and never leak into final content."""
    cfg = get_local_llm_config(
        provider="m365_copilot",
        ms_auth_mode="token",
        ms_bearer_token="tok-m365",
    )
    tr = M365CopilotTransport(
        cfg,
        MagicMock(),
        stop_event=threading.Event(),
        error_factory=LocalLLMError,
        connection_error_factory=LocalLLMConnectionError,
    )
    sse_lines = [
        "event: typing",
        'data: {"text": "Thinking about user sign-ins..."}',
        "",
        "event: trace",
        'data: {"type": "trace", "name": "DynamicPlanStepTriggered", "value": {"taskDialogId": "entra_audit"}}',
        "",
        "event: message",
        'data: {"text": "<think>Verify MFA claim</think>Final M365 assessment."}',
        "",
        "event: done",
        'data: {"conversationId": "m365-c1"}',
        "",
    ]
    fake_resp = _fake_response(200, lines=sse_lines)
    stream_chunks: list[str] = []
    thinking_chunks: list[str] = []
    res = tr._consume_sse(
        fake_resp,
        conv_id="m365-c1",
        url="https://graph.microsoft.com/beta/copilot/conversations/m365-c1/chatOverStream",
        stream_callback=stream_chunks.append,
        thinking_callback=thinking_chunks.append,
        model_label="M365 Copilot Chat",
    )
    assert res["conversation_id"] == "m365-c1"
    assert res["content"] == "Final M365 assessment."
    assert "".join(stream_chunks) == "Final M365 assessment."
    joined_think = "\n".join(thinking_chunks)
    assert "Thinking about user sign-ins..." in joined_think
    assert "entra_audit" in joined_think
    assert "Verify MFA claim" in joined_think


def test_d2e_informative_notes_never_promoted_to_final_content() -> None:
    """Copilot Studio D2E must keep streamType=informative notes in thinking (done=False)."""
    sse_resp = _fake_response(
        200,
        lines=[
            "event: activity",
            'data: {"type":"trace","name":"DynamicPlanStepTriggered","from":{"id":"bot"},"value":{"taskDialogId":"lookup_notables"}}',
            "",
            "event: activity",
            'data: {"type":"message","from":{"id":"bot"},"text":"Working on notable lookup...","entities":[{"type":"streaminfo","streamType":"informative"}]}',
            "",
            "event: end",
            "data: end",
            "",
        ],
    )
    sse_resp.headers = {"x-ms-conversationid": "d2e-conv-info"}
    sess = MagicMock()
    sess.request.return_value = sse_resp
    thinking_chunks: list[str] = []
    stream_chunks: list[str] = []
    cfg = get_local_llm_config(
        provider="copilot_studio",
        ms_d2e_url="https://agent.powerplatform.example/copilotstudio/dataverse-backed/authenticated/bots/bot1/conversations?api-version=2022-03-01-preview",
        ms_auth_mode="token",
        ms_bearer_token="tok-d2e",
    )
    tr = CopilotStudioD2ETransport(
        cfg,
        sess,
        stop_event=threading.Event(),
        error_factory=LocalLLMError,
        connection_error_factory=LocalLLMConnectionError,
    )
    res = tr.send_turn(
        "Check notables",
        conversation_id="d2e-conv-info",
        stream_callback=stream_chunks.append,
        thinking_callback=thinking_chunks.append,
    )
    assert res["content"] == ""
    assert res["done"] is False
    assert res.get("thinking_only") is True
    assert stream_chunks == []
    assert "Working on notable lookup..." in res.get("thinking", "")
    assert "lookup_notables" in res.get("thinking", "")


def test_copilot_and_shared_session_abort_immediately_on_stop_event_real_sockets() -> None:
    """Real blocking HTTP/SSE sockets for D2E, M365, DirectLine, and shared ConfiguredSession abort on stop_event."""
    import http.server
    from concurrent.futures import ThreadPoolExecutor

    d2e_sse_entered = threading.Event()
    m365_sse_entered = threading.Event()
    preheader_entered = threading.Event()
    dl_posted = threading.Event()
    dl_poll_entered = threading.Event()
    release_all = threading.Event()

    class _HangingCopilotHandler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length") or 0)
            if length > 0:
                self.rfile.read(length)
            path_only = self.path.split("?", 1)[0]
            if path_only == "/d2e/conversations":
                body = b'{"conversation":{"id":"d2e-hang-1"}}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("x-ms-conversationid", "d2e-hang-1")
                self.end_headers()
                self.wfile.write(body)
                self.wfile.flush()
                return
            if path_only == "/d2e/conversations/d2e-hang-1":
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Transfer-Encoding", "chunked")
                self.end_headers()
                chunk = (
                    b'event: activity\n'
                    b'data: {"type":"message","text":"Checking telemetry...","entities":[{"type":"streaminfo","streamType":"informative"}]}\n\n'
                )
                self.wfile.write(f"{len(chunk):x}\r\n".encode("ascii") + chunk + b"\r\n")
                self.wfile.flush()
                d2e_sse_entered.set()
                release_all.wait(timeout=15.0)
                return
            if path_only == "/d2e-pre/conversations":
                body = b'{"conversation":{"id":"d2e-pre-1"}}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("x-ms-conversationid", "d2e-pre-1")
                self.end_headers()
                self.wfile.write(body)
                self.wfile.flush()
                return
            if path_only == "/d2e-pre/conversations/d2e-pre-1":
                preheader_entered.set()
                release_all.wait(timeout=15.0)
                return
            if path_only == "/beta/copilot/conversations":
                body = b'{"id":"m365-hang-1"}'
                self.send_response(201)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                self.wfile.flush()
                return
            if path_only == "/beta/copilot/conversations/m365-hang-1/chatOverStream":
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Transfer-Encoding", "chunked")
                self.end_headers()
                chunk = b'data: {"type":"typing","text":"Searching workspace..."}\n\n'
                self.wfile.write(f"{len(chunk):x}\r\n".encode("ascii") + chunk + b"\r\n")
                self.wfile.flush()
                m365_sse_entered.set()
                release_all.wait(timeout=15.0)
                return
            if path_only == "/dl/tokens/generate":
                body = b'{"token":"dl-t","conversationId":"dl-hang-1"}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                self.wfile.flush()
                return
            if path_only == "/dl/conversations":
                body = b'{"conversationId":"dl-hang-1","token":"dl-t"}'
                self.send_response(201)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                self.wfile.flush()
                return
            if path_only == "/dl/conversations/dl-hang-1/activities":
                dl_posted.set()
                body = b'{"id":"act-dl-1"}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                self.wfile.flush()
                return
            if path_only == "/v1/chat/completions":
                self.send_response(200)
                ok_json = b'{"choices":[{"message":{"content":"Shared fast reply ok"}}],"model":"gpt-test"}'
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(ok_json)))
                self.end_headers()
                time.sleep(0.25)
                self.wfile.write(ok_json)
                self.wfile.flush()
                return
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def do_GET(self) -> None:
            path_only = self.path.split("?", 1)[0]
            if path_only == "/dl/conversations/dl-hang-1/activities":
                if not dl_posted.is_set():
                    body = b'{"activities":[],"watermark":"0"}'
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    self.wfile.flush()
                    return
                dl_poll_entered.set()
                release_all.wait(timeout=15.0)
                return
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *_args: Any) -> None:
            return

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _HangingCopilotHandler)
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        # 1. Copilot Studio D2E SSE body hang aborts immediately
        stop_d2e_sse = threading.Event()
        d2e_cfg = get_local_llm_config(
            provider="copilot_studio",
            ms_d2e_url=f"{base}/d2e/conversations?api-version=2022-03-01-preview",
            ms_auth_mode="token",
            ms_bearer_token="tok-d2e",
            timeout=15.0,
        )
        client_sse = LocalLLMClient(d2e_cfg, stop_event=stop_d2e_sse, max_retries=0)
        try:
            def _cancel_d2e_sse() -> None:
                if d2e_sse_entered.wait(timeout=3.0):
                    time.sleep(0.05)
                    stop_d2e_sse.set()

            threading.Thread(target=_cancel_d2e_sse, daemon=True).start()
            t0 = time.monotonic()
            with pytest.raises(LocalLLMError, match="cancelled"):
                client_sse.chat([{"role": "user", "content": "Hang SSE"}], stream_callback=lambda _t: None)
            assert (time.monotonic() - t0) < 1.5
        finally:
            client_sse.close()

        # 2. Copilot Studio D2E pre-header hang aborts immediately (no response headers received yet)
        stop_d2e_pre = threading.Event()
        pre_cfg = get_local_llm_config(
            provider="copilot_studio",
            ms_d2e_url=f"{base}/d2e-pre/conversations?api-version=2022-03-01-preview",
            ms_auth_mode="token",
            ms_bearer_token="tok-pre",
            timeout=15.0,
        )
        client_pre = LocalLLMClient(pre_cfg, stop_event=stop_d2e_pre, max_retries=0)
        try:
            def _cancel_pre() -> None:
                if preheader_entered.wait(timeout=3.0):
                    time.sleep(0.05)
                    stop_d2e_pre.set()

            threading.Thread(target=_cancel_pre, daemon=True).start()
            t0 = time.monotonic()
            with pytest.raises(LocalLLMError, match="cancelled"):
                client_pre.chat([{"role": "user", "content": "Hang preheader"}])
            assert (time.monotonic() - t0) < 1.5
        finally:
            client_pre.close()

        # 3. M365 Copilot SSE hang aborts immediately
        stop_m365 = threading.Event()
        m365_cfg = get_local_llm_config(
            provider="m365_copilot",
            ms_graph_base_url=f"{base}/beta",
            ms_auth_mode="token",
            ms_bearer_token="tok-m365",
            timeout=15.0,
        )
        client_m365 = LocalLLMClient(m365_cfg, stop_event=stop_m365, max_retries=0)
        try:
            def _cancel_m365() -> None:
                if m365_sse_entered.wait(timeout=3.0):
                    time.sleep(0.05)
                    stop_m365.set()

            threading.Thread(target=_cancel_m365, daemon=True).start()
            t0 = time.monotonic()
            with pytest.raises(LocalLLMError, match="cancelled"):
                client_m365.chat([{"role": "user", "content": "Hang M365"}], stream_callback=lambda _t: None)
            assert (time.monotonic() - t0) < 1.5
        finally:
            client_m365.close()

        # 4. DirectLine GET /activities pre-header hang aborts immediately + shared session isolation
        stop_dl = threading.Event()
        dl_cfg = get_local_llm_config(
            provider="copilot_directline",
            ms_directline_url=f"{base}/dl",
            ms_directline_secret="sec-dl",
            timeout=15.0,
        )
        client_dl = LocalLLMClient(dl_cfg, stop_event=stop_dl, max_retries=0)
        openai_cfg = get_local_llm_config(
            provider="openai",
            base_url=f"{base}/v1",
            model="gpt-test",
            timeout=15.0,
        )
        client_ok = LocalLLMClient(openai_cfg, session=client_dl.session, stop_event=threading.Event(), max_retries=0)
        try:
            def _cancel_dl() -> None:
                if dl_poll_entered.wait(timeout=3.0):
                    time.sleep(0.05)
                    stop_dl.set()

            threading.Thread(target=_cancel_dl, daemon=True).start()
            t0 = time.monotonic()
            with ThreadPoolExecutor(max_workers=2) as pool:
                fut_dl = pool.submit(client_dl.chat, [{"role": "user", "content": "Hang DL"}])
                fut_ok = pool.submit(client_ok.chat, [{"role": "user", "content": "Fast OpenAI"}])
                with pytest.raises(LocalLLMError, match="cancelled"):
                    fut_dl.result(timeout=2.0)
                assert (time.monotonic() - t0) < 1.5
                ok_res = fut_ok.result(timeout=2.0)
                assert ok_res["content"] == "Shared fast reply ok"
        finally:
            client_ok.close()
            client_dl.close()
    finally:
        release_all.set()
        srv.shutdown()
        srv.server_close()


def test_sandbox_self_talk_treated_as_transitional_and_waits_for_final_reply(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert is_transitional_copilot_text("Write the script to a file instead.") is True
    assert is_transitional_copilot_text("Let's write a python script to parse the JSON.") is True
    assert is_transitional_copilot_text("VERDICT: Benign\nWrite the script to a file instead.") is False

    cfg = get_local_llm_config(
        provider="copilot_directline",
        ms_auth_mode="token",
        ms_directline_secret="dl-test-sandbox-1",
        timeout=10.0,
    )
    session = MagicMock()
    session.request.side_effect = [
        _fake_response(200, {"token": "tok-dl-ephemeral-1", "expires_in": 1800}),
        _fake_response(201, {"conversationId": "conv-sbx-1", "token": "tok-sbx-1"}),
        _fake_response(200, {"watermark": "0", "activities": []}),
        _fake_response(200, {"id": "conv-sbx-1|0000001"}),
        _fake_response(
            200,
            {
                "watermark": "1",
                "activities": [
                    {
                        "type": "message",
                        "from": {"id": "bot", "role": "bot"},
                        "text": "Write the script to a file instead.",
                    }
                ],
            },
        ),
        _fake_response(
            200,
            {
                "watermark": "2",
                "activities": [
                    {
                        "type": "message",
                        "from": {"id": "bot", "role": "bot"},
                        "text": "### Summary\nHost `wkstn-09` executed benign admin maintenance.",
                    }
                ],
            },
        ),
    ]
    monkeypatch.setattr("time.sleep", lambda *_: None)
    thinking_chunks: list[str] = []
    tr = CopilotDirectLineTransport(
        cfg,
        session,
        stop_event=threading.Event(),
        poll_interval=0.1,
        error_factory=LocalLLMError,
        connection_error_factory=LocalLLMConnectionError,
    )
    res = tr.send_turn("Triage wkstn-09", thinking_callback=thinking_chunks.append)
    assert res["done"] is True
    assert "### Summary" in res["content"]
    assert "Write the script to a file instead." not in res["content"]
    assert "Write the script to a file instead." in res.get("thinking", "")
    assert any("Write the script to a file instead." in c for c in thinking_chunks)


def test_directline_harness_entities_and_expired_conversation_404_recovery(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cfg = get_local_llm_config(
        provider="copilot_directline",
        ms_auth_mode="token",
        ms_directline_secret="dl-test-404",
        timeout=10.0,
    )
    session = MagicMock()
    call_idx = {"n": 0}

    def _side_effect(method: str, url: str, **_kw: Any) -> MagicMock:
        if "/tokens/generate" in url:
            return _fake_response(200, {"token": "tok-dl-ephemeral-2", "expires_in": 1800})
        call_idx["n"] += 1
        n = call_idx["n"]
        if n == 1:
            return _fake_response(404, {"error": {"message": "not found"}})
        if n == 2:
            return _fake_response(404, {"error": {"message": "Conversation not found"}})
        if n == 3:
            return _fake_response(201, {"conversationId": "conv-fresh-2", "token": "tok-fresh-2"})
        if n == 4:
            return _fake_response(200, {"watermark": "0", "activities": []})
        if n == 5:
            return _fake_response(200, {"id": "conv-fresh-2|0001"})
        if n == 6:
            return _fake_response(
                200,
                {
                    "watermark": "10",
                    "activities": [
                        {
                            "type": "message",
                            "from": {"id": "bot", "role": "bot"},
                            "text": "Inspecting sandbox workspace",
                            "entities": [
                                {"type": "thought", "text": "Inspecting sandbox workspace"},
                                {"type": "toolCall", "id": "tc-1", "name": "code_interpreter", "status": "inProgress"},
                            ],
                        }
                    ],
                },
            )
        return _fake_response(
            200,
            {
                "watermark": "11",
                "activities": [
                    {
                        "type": "trace",
                        "from": {"id": "bot", "role": "bot"},
                        "name": "ToolFinished",
                        "entities": [
                            {"type": "toolCall", "id": "tc-1", "name": "code_interpreter", "status": "completed"}
                        ],
                    },
                    {
                        "type": "message",
                        "from": {"id": "bot", "role": "bot"},
                        "text": "VERDICT: False Positive — scheduled backup script.",
                        "channelData": {"streamType": "final", "streamId": "s1"},
                    },
                ],
            },
        )

    session.request.side_effect = _side_effect
    monkeypatch.setattr("time.sleep", lambda *_: None)
    tr = CopilotDirectLineTransport(
        cfg,
        session,
        stop_event=threading.Event(),
        poll_interval=0.1,
        error_factory=LocalLLMError,
        connection_error_factory=LocalLLMConnectionError,
    )
    res = tr.send_turn("Resume after expiry", conversation_id="conv-stale")
    assert res["conversation_id"] == "conv-fresh-2"
    assert res["content"] == "VERDICT: False Positive — scheduled backup script."
    assert "Inspecting sandbox workspace" in res.get("thinking", "")
    assert "Copilot tool code_interpreter (active)" in res.get("thinking", "")
    assert res["activity_summary"]


def test_d2e_cumulative_typing_dedup_and_transitional_bubble_filter() -> None:
    d2e_url = build_copilot_d2e_url("00000000-0000-0000-0000-000000000001", "cr_socbot").replace(
        "/authenticated/", "/unauthenticated/"
    )
    cfg = get_local_llm_config(provider="copilot_studio", ms_d2e_url=d2e_url, timeout=10.0)
    sse_start = [
        'data: {"conversationId": "d2e-c1", "type": "message", "text": "Welcome"}',
        "data: [DONE]",
    ]
    sse_turn = [
        'data: {"type": "typing", "text": "Checking ", "entities": [{"type": "streamInfo", "streamType": "streaming", "streamId": "st-1"}]}',
        'data: {"type": "typing", "text": "Checking host", "entities": [{"type": "streamInfo", "streamType": "streaming", "streamId": "st-1"}]}',
        'data: {"type": "message", "from": {"role": "bot"}, "text": "Write the script to a file instead."}',
        'data: {"type": "message", "from": {"role": "bot"}, "text": "VERDICT: True Positive on host01."}',
        "data: [DONE]",
    ]
    r_start = _fake_response(200, lines=sse_start)
    r_start.headers = {"Content-Type": "text/event-stream", "x-ms-conversationid": "d2e-c1"}
    r_turn = _fake_response(200, lines=sse_turn)
    r_turn.headers = {"Content-Type": "text/event-stream", "x-ms-conversationid": "d2e-c1"}

    session = MagicMock()
    session.request.side_effect = [r_start, r_turn]
    streamed: list[str] = []
    tr = CopilotStudioD2ETransport(
        cfg,
        session,
        stop_event=threading.Event(),
        error_factory=LocalLLMError,
        connection_error_factory=LocalLLMConnectionError,
    )
    out = tr.send_turn("Analyze host01", stream_callback=streamed.append)
    assert out["content"] == "VERDICT: True Positive on host01."
    assert "Write the script to a file instead." in out.get("thinking", "")
    assert "".join(streamed) == "Checking host"

