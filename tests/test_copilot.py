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

from soclens.config import build_copilot_d2e_url, get_local_llm_config, parse_copilot_agent_presets
from soclens.copilot import (
    CopilotDirectLineTransport,
    CopilotTokenResolver,
    clear_microsoft_auth_cache,
    default_oauth_scope_for_resource,
    extract_activity_text,
    extract_m365_reply_text,
    get_microsoft_auth_manager,
    inspect_jwt_expiry,
    is_copilot_d2e_url,
)
from soclens.llm import (
    LocalLLMClient,
    LocalLLMConnectionError,
    LocalLLMError,
    discover_available_ai_models,
)


def _make_jwt(exp: float, upn: str = "analyst@contoso.com") -> str:
    header = base64.urlsafe_b64encode(json.dumps({"alg": "RS256"}).encode()).decode().rstrip("=")
    payload = (
        base64.urlsafe_b64encode(json.dumps({"exp": exp, "upn": upn}).encode())
        .decode()
        .rstrip("=")
    )
    return f"{header}.{payload}.sig"


def _fake_response(
    status_code: int = 200,
    json_data: Any = None,
    lines: list[str] | None = None,
    text: str = "",
) -> MagicMock:
    resp = MagicMock()
    resp.status_code = status_code
    resp.text = text or (json.dumps(json_data) if json_data is not None else "")
    if json_data is not None:
        resp.json.return_value = json_data
    else:
        resp.json.side_effect = ValueError("no json")
    if lines is not None:
        resp.iter_lines.return_value = iter(lines)
    return resp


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
    with patch("soclens.copilot.subprocess.run", return_value=proc) as mock_run:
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


def test_microsoft_auth_manager_client_creds_and_refresh() -> None:
    clear_microsoft_auth_cache()
    mgr = get_microsoft_auth_manager()
    try:
        tok_soon = _make_jwt(time.time() + 10, upn="svc@example.com")
        tok_fresh = _make_jwt(time.time() + 3600, upn="svc@example.com")
        sess = MagicMock()
        sess.request.side_effect = [
            _fake_response(
                200,
                {
                    "access_token": tok_soon,
                    "refresh_token": "rf-tok-1",
                    "expires_in": 10,
                },
            ),
            _fake_response(
                200,
                {
                    "access_token": tok_fresh,
                    "refresh_token": "rf-tok-2",
                    "expires_in": 3600,
                },
            ),
        ]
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

        # Second call sees expiring token (<60s remaining) and uses refresh_token automatically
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
        assert sess.request.call_count == 2
        assert sess.request.call_args_list[1].kwargs["data"]["grant_type"] == "refresh_token"
        assert sess.request.call_args_list[1].kwargs["data"]["refresh_token"] == "rf-tok-1"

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
        assert status["upn"] == "svc@example.com"
    finally:
        clear_microsoft_auth_cache()


def test_microsoft_auth_manager_device_code_and_pkce_flows() -> None:
    clear_microsoft_auth_cache()
    mgr = get_microsoft_auth_manager()
    try:
        tok = _make_jwt(time.time() + 3600, upn="soc-analyst@example.com")
        sess = MagicMock()
        sess.request.side_effect = [
            _fake_response(
                200,
                {
                    "device_code": "dc-internal-secret-999",
                    "user_code": "SOC-1234",
                    "verification_uri": "https://login.example.test/devicelogin",
                    "interval": 2,
                    "expires_in": 600,
                    "message": "Enter SOC-1234",
                },
            ),
            _fake_response(400, {"error": "authorization_pending"}),
            _fake_response(200, {"access_token": tok, "expires_in": 3600, "refresh_token": "r-dc"}),
        ]
        started = mgr.start_device_code_flow(
            authority_host="https://login.microsoftonline.com",
            tenant_id="organizations",
            client_id="22222222-2222-2222-2222-222222222222",
            client_secret=None,
            resource="https://api.example.test",
            scope=default_oauth_scope_for_resource(
                "https://api.example.test", auth_mode="entra_device_code"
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

        # Now test Interactive PKCE + localhost callback server with real HTTP GET to redirect_uri
        import urllib.parse

        import requests as req_mod

        pkce_start = mgr.start_interactive_pkce_flow(
            authority_host="https://login.microsoftonline.com",
            tenant_id="organizations",
            client_id="22222222-2222-2222-2222-222222222222",
            client_secret=None,
            resource="https://api.example.test",
            scope="https://api.example.test/CopilotStudio.Copilots.Invoke offline_access openid profile",
            open_browser=False,
            wait=False,
        )
        assert pkce_start["status"] == "pending"
        auth_qs = urllib.parse.parse_qs(urllib.parse.urlsplit(pkce_start["auth_url"]).query)
        assert auth_qs["code_challenge_method"] == ["S256"]
        assert auth_qs["redirect_uri"] == [pkce_start["redirect_uri"]]
        state_val = auth_qs["state"][0]

        tok_pkce = _make_jwt(time.time() + 3600, upn="pkce-user@example.com")
        with patch.object(
            mgr,
            "_post_oauth_form",
            return_value=(200, {"access_token": tok_pkce, "refresh_token": "r-pkce", "expires_in": 3600}),
        ):
            cb_resp = req_mod.get(
                pkce_start["redirect_uri"],
                params={"code": "auth-code-xyz", "state": state_val},
                timeout=5,
            )
            assert cb_resp.status_code == 200
            assert "SOCLens Microsoft Auth Complete" in cb_resp.text

        polled_pkce = mgr.poll_interactive_pkce_flow(pkce_start["flow_id"])
        assert polled_pkce["status"] == "authenticated"
        assert polled_pkce["upn"] == "pkce-user@example.com"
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

    # 2. With Entra Client Credentials -> obtains Microsoft token, sends signin/tokenExchange invoke, returns authenticated answer
    tok_sso = _make_jwt(time.time() + 3600, upn="sso-bot@example.com")
    sess_sso = MagicMock()
    sess_sso.request.side_effect = [
        _fake_response(200, {"token": "dl-tok-2"}),
        _fake_response(201, {"conversationId": "dl-conv-oa-2", "token": "dl-tok-2"}),
        _fake_response(200, {"watermark": "0", "activities": []}),
        _fake_response(200, {"id": "act-user-2"}),
        _fake_response(200, {"watermark": "1", "activities": [oauth_card_activity]}),
        # _acquire_token_for_oauth_card triggers _post_oauth_form -> POST /oauth2/v2.0/token
        _fake_response(200, {"access_token": tok_sso, "expires_in": 3600}),
        # signin/tokenExchange invoke POST:
        _fake_response(200, {"id": "act-invoke-resp"}),
        # Poll post-SSO answer:
        _fake_response(
            200,
            {
                "watermark": "2",
                "activities": [
                    {"id": "act-bot-2", "type": "message", "from": {"id": "bot"}, "text": "Authenticated triage summary"}
                ],
            },
        ),
    ]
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
        assert sess_sso.request.call_args_list[6].kwargs["json"]["name"] == "signin/tokenExchange"
        assert sess_sso.request.call_args_list[6].kwargs["json"]["value"]["token"] == tok_sso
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
    monkeypatch.setattr(sys, "argv", ["soclens", "--json", "llm", "auth", "login", "--provider", "copilot_studio"])
    with patch(
        "soclens.copilot.MicrosoftAuthManager._post_oauth_form",
        return_value=(200, {"access_token": tok, "expires_in": 3600}),
    ):
        assert cli_mod.main() is None
    login_out = json.loads(capsys.readouterr().out)
    assert login_out["signed_in"] is True
    assert login_out["upn"] == "cli-svc@example.com"
    assert tok not in json.dumps(login_out)

    monkeypatch.setattr(sys, "argv", ["soclens", "--json", "llm", "auth", "status", "--provider", "copilot_studio"])
    assert cli_mod.main() is None
    st_out = json.loads(capsys.readouterr().out)
    assert st_out["signed_in"] is True

    monkeypatch.setattr(sys, "argv", ["soclens", "--json", "llm", "auth", "logout"])
    assert cli_mod.main() is None
    out_json = json.loads(capsys.readouterr().out)
    assert out_json["ok"] is True
    assert out_json["cleared"] >= 1
    clear_microsoft_auth_cache()
