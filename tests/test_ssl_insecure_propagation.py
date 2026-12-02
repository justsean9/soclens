"""Regression tests ensuring global/runtime insecure SSL propagates to ALL connections including AI."""

from __future__ import annotations

import asyncio
import json
import os
import sys
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import pytest

from soclens import cli
from soclens.agent.orchestrator import SocAgentOrchestrator
from soclens.connectors.osint import OSINTClient
from soclens.connectors.recorded_future import RecordedFutureClient
from soclens.connectors.sentinelone import SentinelOneClient
from soclens.connectors.splunk import SplunkClient
from soclens.connectors.splunk_es import SplunkESClient
from soclens.core_config.config import (
    get_local_llm_config,
    get_osint_config,
    get_secret_store_config,
    get_sentinelone_config,
    get_sentinelone_instances,
    get_splunk_config,
    get_splunk_instances,
)
from soclens.core_config.settings import clear_profile_settings, save_profile_settings
from soclens.llm_runtime import LocalLLMClient, discover_available_ai_models
from soclens.logos.brand_sync import _resolve_extractor_config
from soclens.logos.extractor import ExtractorConfig
from soclens.web import create_app


class _ASGIResult:
    def __init__(self, status: int, headers: list[tuple[bytes, bytes]], body: bytes) -> None:
        self.status = status
        self.raw_headers = headers
        self.body = body

    @property
    def set_cookies(self) -> list[str]:
        return [
            v.decode("latin-1")
            for k, v in self.raw_headers
            if k.decode("latin-1").lower() == "set-cookie"
        ]

    def json(self) -> Any:
        return json.loads(self.body.decode("utf-8"))


async def _call_asgi(
    app: Any,
    method: str,
    path: str,
    *,
    headers: dict[str, str] | None = None,
    json_body: Any = None,
    query_string: str = "",
) -> _ASGIResult:
    req_headers: list[tuple[bytes, bytes]] = [(b"host", b"127.0.0.1:8765")]
    if headers:
        req_headers = []
        has_host = False
        for k, v in headers.items():
            if k.lower() == "host":
                has_host = True
            req_headers.append((k.lower().encode("latin-1"), v.encode("latin-1")))
        if not has_host:
            req_headers.insert(0, (b"host", b"127.0.0.1:8765"))

    body_bytes = b""
    if json_body is not None:
        body_bytes = json.dumps(json_body).encode("utf-8")
        req_headers.append((b"content-type", b"application/json"))
        req_headers.append((b"content-length", str(len(body_bytes)).encode("ascii")))

    scope = {
        "type": "http",
        "asgi": {"version": "3.0", "spec_version": "2.3"},
        "http_version": "1.1",
        "method": method.upper(),
        "scheme": "http",
        "path": path,
        "raw_path": path.encode("ascii"),
        "query_string": query_string.encode("ascii"),
        "root_path": "",
        "headers": req_headers,
        "client": ("127.0.0.1", 54321),
        "server": ("127.0.0.1", 8765),
    }

    sent_once = False
    disconnect_waiter = asyncio.Event()

    async def receive() -> dict[str, Any]:
        nonlocal sent_once
        if not sent_once:
            sent_once = True
            return {"type": "http.request", "body": body_bytes, "more_body": False}
        await disconnect_waiter.wait()
        return {"type": "http.disconnect"}

    status_code = 500
    resp_headers: list[tuple[bytes, bytes]] = []
    chunks: list[bytes] = []

    async def send(message: dict[str, Any]) -> None:
        nonlocal status_code, resp_headers
        if message["type"] == "http.response.start":
            status_code = int(message["status"])
            resp_headers = list(message.get("headers") or [])
        elif message["type"] == "http.response.body":
            chunks.append(bytes(message.get("body") or b""))

    await app(scope, receive, send)
    return _ASGIResult(status_code, resp_headers, b"".join(chunks))


def _auth_headers(app: Any, token: str) -> dict[str, str]:
    res = asyncio.run(_call_asgi(app, "POST", "/api/auth/exchange", json_body={"token": token}))
    assert res.status == 200
    data = res.json()
    cookie_pair = res.set_cookies[0].split(";", 1)[0]
    return {
        "Host": "127.0.0.1:8765",
        "Cookie": cookie_pair,
        "X-SOCLens-Token": data["csrf_token"],
    }


def _clear_ssl_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for var in (
        "SOCLENS_INSECURE_SSL",
        "RF_INSECURE_SSL",
        "RF_VERIFY_SSL",
        "RF_CA_BUNDLE",
        "RF_LLM_VERIFY_SSL",
        "SOCLENS_LLM_VERIFY_SSL",
        "S1_VERIFY_SSL",
        "SPLUNK_VERIFY_SSL",
        "SOCLENS_SECRET_STORE_VERIFY_SSL",
    ):
        monkeypatch.delenv(var, raising=False)


def test_local_llm_config_inherits_rf_verify_ssl_and_global_insecure(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    _clear_ssl_env(monkeypatch)
    save_profile_settings({"rf_verify_ssl": "false"})

    for prov in (
        "ollama",
        "openai",
        "gemini",
        "m365_copilot",
        "copilot_studio",
        "copilot_directline",
        "security_copilot",
    ):
        cfg = get_local_llm_config(provider=prov)
        assert cfg.verify_ssl is False, f"{prov} failed to inherit saved rf_verify_ssl=false"

    # Per-service AI SSL override works when global -k / SOCLENS_INSECURE_SSL is not active
    save_profile_settings({"rf_verify_ssl": "false", "rf_llm_verify_ssl": "true"})
    assert get_local_llm_config(provider="gemini").verify_ssl is True

    # Global SOCLENS_INSECURE_SSL (-k / --insecure) overrides every saved per-service SSL setting
    save_profile_settings(
        {
            "rf_verify_ssl": "true",
            "rf_llm_verify_ssl": "true",
            "s1_console_url": "https://s1.example.test",
            "s1_verify_ssl": "true",
            "s1_instances": json.dumps(
                [{"id": "s2", "console_url": "https://s2.example.test", "api_token": "tok2", "verify_ssl": "true"}]
            ),
            "splunk_host": "https://splunk.example.test:8089",
            "splunk_verify_ssl": "true",
            "splunk_instances": json.dumps(
                [{"id": "sp2", "host": "https://sp2.example.test:8089", "token": "tok2", "verify_ssl": "true"}]
            ),
            "secret_store_provider": "hashicorp_vault",
            "secret_store_verify_ssl": "true",
            "vault_addr": "https://vault.example.test:8200",
            "vault_token": "hvs.dummy-test-token-0000",
        }
    )
    monkeypatch.setenv("SOCLENS_INSECURE_SSL", "1")

    assert get_local_llm_config(provider="gemini").verify_ssl is False
    assert get_local_llm_config(provider="m365_copilot").verify_ssl is False
    assert get_osint_config().verify_ssl is False
    assert get_sentinelone_config(required=False).verify_ssl is False
    assert all(inst.config.verify_ssl is False for inst in get_sentinelone_instances(include_unauthenticated=True))
    assert get_splunk_config(required=False).verify_ssl is False
    assert all(inst.config.verify_ssl is False for inst in get_splunk_instances(include_unauthenticated=True))
    assert get_secret_store_config().verify_ssl is False

    # Explicit Python argument still overrides everything
    assert get_local_llm_config(provider="gemini", verify_ssl=True).verify_ssl is True

    # RF_CA_BUNDLE flows into AI when SOCLENS_INSECURE_SSL is not set
    monkeypatch.delenv("SOCLENS_INSECURE_SSL", raising=False)
    clear_profile_settings()
    ca_path = str(tmp_path / "corp-ca.pem")
    monkeypatch.setenv("RF_CA_BUNDLE", ca_path)
    assert get_local_llm_config(provider="openai").verify_ssl == ca_path


def test_llm_client_and_copilot_transports_apply_verify_ssl(monkeypatch: pytest.MonkeyPatch) -> None:
    _clear_ssl_env(monkeypatch)
    monkeypatch.setenv("SOCLENS_INSECURE_SSL", "1")
    seen_verify: list[Any] = []

    class _FakeResp:
        status_code = 200
        text = '{"tags": []}'
        headers = {"Content-Type": "application/json"}

        def json(self) -> dict[str, Any]:
            return {
                "models": [{"name": "llama3.1"}],
                "data": [{"id": "gpt-4o-mini"}],
                "id": "conv-123",
                "token": "dl-tok-123",
                "messages": [{"role": "assistant", "text": "ok"}],
            }

        def close(self) -> None:
            return None

    def _fake_request(self: Any, method: str, url: str, **kwargs: Any) -> _FakeResp:
        seen_verify.append((url, kwargs.get("verify")))
        return _FakeResp()

    with patch("requests.Session.request", new=_fake_request):
        with LocalLLMClient(provider="ollama") as ollama_cli:
            assert ollama_cli.config.verify_ssl is False
            assert ollama_cli.session.verify is False
            ollama_cli.list_models()

        with LocalLLMClient(
            provider="copilot_directline",
            ms_directline_secret="dl-secret-placeholder",
            ms_directline_url="https://dl.example.test/v3/directline",
        ) as dl_cli:
            assert dl_cli.config.verify_ssl is False
            transport = dl_cli._get_copilot_transport()
            assert transport.config.verify_ssl is False
            dl_cli.list_models()

        with LocalLLMClient(
            provider="m365_copilot",
            ms_bearer_token="graph-bearer-placeholder",
            ms_graph_base_url="https://graph.example.test/beta",
        ) as m365_cli:
            m365_transport = m365_cli._get_copilot_transport()
            assert m365_transport.config.verify_ssl is False
            m365_cli.set_verify_ssl(True)
            assert m365_cli.config.verify_ssl is True
            assert m365_cli.session.verify is True
            assert m365_transport.config.verify_ssl is True
            m365_cli.set_verify_ssl(False)
            assert m365_transport.config.verify_ssl is False

    assert seen_verify
    assert all(v is False for _, v in seen_verify)

    # discover_available_ai_models also respects global insecure SSL
    with patch("requests.Session.request", new=_fake_request):
        res = discover_available_ai_models(providers=["ollama"])
    assert len(res) == 1 and res[0].ok is True


def test_cli_k_flag_sets_and_restores_insecure_ssl_across_handlers(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _clear_ssl_env(monkeypatch)
    save_profile_settings(
        {
            "rf_llm_provider": "ollama",
            "rf_llm_verify_ssl": "true",
            "s1_console_url": "https://s1.example.test",
            "s1_verify_ssl": "true",
            "splunk_host": "https://splunk.example.test:8089",
            "splunk_verify_ssl": "true",
        }
    )
    observed: dict[str, Any] = {}

    def _fake_handle_llm(args: Any, *, use_json: bool = False) -> int:
        observed["env"] = os.environ.get("SOCLENS_INSECURE_SSL")
        observed["llm"] = get_local_llm_config().verify_ssl
        observed["osint"] = get_osint_config().verify_ssl
        observed["s1"] = get_sentinelone_config(required=False).verify_ssl
        observed["splunk"] = get_splunk_config(required=False).verify_ssl
        return 0

    with patch.object(cli, "_maybe_hydrate_startup_secrets", side_effect=lambda _a: observed.setdefault("hydrate_env", os.environ.get("SOCLENS_INSECURE_SSL"))):
        with patch.object(cli, "_handle_llm", side_effect=_fake_handle_llm):
            monkeypatch.setattr(sys, "argv", ["soclens", "-k", "llm", "models"])
            cli.main()

    assert observed["hydrate_env"] == "1"
    assert observed["env"] == "1"
    assert observed["llm"] is False
    assert observed["osint"] is False
    assert observed["s1"] is False
    assert observed["splunk"] is False
    # In-process env var is restored cleanly after cli.main finishes
    assert "SOCLENS_INSECURE_SSL" not in os.environ


def test_brand_sync_resolve_extractor_config_respects_insecure_client() -> None:
    rf_insecure = RecordedFutureClient(api_token="rf-dummy-token-0000", verify_ssl=False)
    try:
        ovr_cfg = ExtractorConfig(verify_ssl=True)
        resolved = _resolve_extractor_config(rf_insecure, ovr_cfg)
        assert resolved is not None
        assert resolved.verify_ssl is False
    finally:
        rf_insecure.session.close()


def test_web_runtime_and_endpoints_propagate_toggle_ssl_everywhere(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    _clear_ssl_env(monkeypatch)
    ovr_file = tmp_path / "logo_overrides.json"
    ovr_file.write_text(json.dumps({"domains": {"example.com": {"verify_ssl": True}}}), encoding="utf-8")
    save_profile_settings(
        {
            "rf_api_token": "rf-dummy-token-0000",
            "rf_verify_ssl": "true",
            "rf_llm_provider": "ollama",
            "rf_llm_model": "llama3.1",
            "rf_llm_verify_ssl": "true",
            "s1_console_url": "https://s1.example.test",
            "s1_api_token": "s1-dummy-token-0000",
            "s1_verify_ssl": "false",
            "splunk_host": "https://splunk.example.test:8089",
            "splunk_token": "splunk-dummy-token-0000",
            "splunk_verify_ssl": "true",
            "rf_logo_overrides_file": str(ovr_file),
            "secret_store_provider": "hashicorp_vault",
            "secret_store_verify_ssl": "true",
            "vault_addr": "https://vault.example.test:8200",
            "vault_token": "hvs.dummy-test-token-0000",
        }
    )

    app = create_app(workspace_dir=tmp_path, bootstrap_token="boot-tok-123", admin_enabled=True)
    runtime = app.state.runtime
    try:
        # Before toggle_ssl: s1_verify_ssl="false" is preserved rather than clobbered with True
        s1_before = runtime.get_s1_clients()
        assert s1_before and s1_before[0][2].verify_ssl is False
        assert runtime.get_llm_client().config.verify_ssl is True

        # Cached/injected Copilot LLM client also updates when toggle_ssl runs
        copilot_cli = LocalLLMClient(
            provider="m365_copilot",
            ms_bearer_token="graph-bearer-placeholder",
            verify_ssl=True,
        )
        copilot_cli._get_copilot_transport()
        runtime.llm_client = copilot_cli

        hdrs = _auth_headers(app, "boot-tok-123")
        toggle_res = asyncio.run(
            _call_asgi(
                app,
                "POST",
                "/api/admin/dashboard",
                headers=hdrs,
                json_body={"action": "toggle_ssl", "insecure": True, "double_confirmed": True},
            )
        )
        assert toggle_res.status == 200
        assert toggle_res.json()["verify_ssl"] is False

        # Injected client + transport immediately flipped to verify_ssl=False
        assert copilot_cli.config.verify_ssl is False
        assert copilot_cli.session.verify is False
        assert copilot_cli._get_copilot_transport().config.verify_ssl is False

        # Freshly built clients after clearing llm_client also inherit False over rf_llm_verify_ssl="true"
        runtime.llm_client = None
        fresh_llm = runtime.get_llm_client()
        assert fresh_llm.config.verify_ssl is False
        assert fresh_llm.session.verify is False
        fresh_llm.close()

        # Orchestrator resolves client with verify_ssl=False (powers Free-Form & Queue Triage chats)
        orch: SocAgentOrchestrator = runtime.ai_orchestrator
        resolved_cli, owns, _, _ = orch._resolve_client(target_provider="gemini", model="gemini-2.5-flash", stop_event=None)
        try:
            assert resolved_cli.config.verify_ssl is False
        finally:
            if owns:
                resolved_cli.close()

        osint_cli: OSINTClient | None = runtime.get_osint_client()
        assert osint_cli is not None
        assert osint_cli.config.verify_ssl is False
        assert runtime.get_splunk_clients()[0][2].verify_ssl is False
        assert runtime.get_splunk_es_clients()[0][2].client.verify_ssl is False
        assert runtime.get_s1_clients()[0][2].verify_ssl is False

        # AI model discovery probe propagates verify_ssl=False
        captured_probe_kwargs: dict[str, Any] = {}

        def _fake_discover(**kwargs: Any) -> list[dict[str, Any]]:
            captured_probe_kwargs.update(kwargs)
            return [{"provider": "ollama", "ok": True, "models": ["llama3.1"], "base_url": ""}]

        with patch("soclens.web.api_ai.discover_available_ai_models", side_effect=_fake_discover):
            models_res = asyncio.run(
                _call_asgi(app, "GET", "/api/ai/models", headers=hdrs, query_string="probe=1")
            )
        assert models_res.status == 200
        assert captured_probe_kwargs.get("verify_ssl") is False

        # /api/settings/test-connections propagates verify_ssl=False to AI + Splunk + S1 + OSINT
        seen_validator_verify: list[Any] = []
        seen_llm_verify: list[Any] = []

        class _FakeValidator:
            def __init__(self, **kwargs: Any) -> None:
                seen_validator_verify.append(kwargs.get("verify_ssl"))

            def check_connection(self) -> bool:
                return True

        class _FakeLLM:
            def __init__(self, cfg: Any) -> None:
                seen_llm_verify.append(cfg.verify_ssl)

            def check_connection(self) -> dict[str, Any]:
                return {"ok": True}

        with (
            patch("soclens.web.api_settings.SplunkValidator", new=_FakeValidator),
            patch("soclens.web.api_settings.LocalLLMClient", new=_FakeLLM),
            patch.object(RecordedFutureClient, "check_connection", return_value=True),
            patch.object(SentinelOneClient, "check_connection", return_value={"ok": True}),
            patch("soclens.web.api_settings.test_db_connection", return_value={"ok": True}),
        ):
            tc_res = asyncio.run(_call_asgi(app, "POST", "/api/settings/test-connections", headers=hdrs))
        assert tc_res.status == 200
        assert seen_validator_verify == [False]
        assert seen_llm_verify == [False]

        # /api/settings/hydrate-secrets passes verify_ssl=False
        seen_hydrate_kw: dict[str, Any] = {}

        def _fake_hydrate(**kwargs: Any) -> dict[str, str]:
            seen_hydrate_kw.update(kwargs)
            return {}

        with patch("soclens.web.api_settings.hydrate_secrets_from_store", side_effect=_fake_hydrate):
            hyd_res = asyncio.run(
                _call_asgi(app, "POST", "/api/settings/hydrate-secrets", headers=hdrs, json_body={})
            )
        assert hyd_res.status == 200
        assert seen_hydrate_kw.get("verify_ssl") is False

        # /api/user/hydrate-secrets passes verify_ssl=False into get_secret_store_config
        seen_user_cfg_verify: list[Any] = []

        def _fake_user_store_cfg(**kwargs: Any) -> Any:
            seen_user_cfg_verify.append(kwargs.get("verify_ssl"))
            return get_secret_store_config(verify_ssl=kwargs.get("verify_ssl"))

        fake_provider = MagicMock()
        fake_provider.fetch_secrets.return_value = {}
        with (
            patch("soclens.web.api_settings.get_secret_store_config", side_effect=_fake_user_store_cfg),
            patch("soclens.secret_stores.build_secret_store_provider", return_value=fake_provider),
        ):
            user_hyd_res = asyncio.run(
                _call_asgi(app, "POST", "/api/user/hydrate-secrets", headers=hdrs, json_body={})
            )
        assert user_hyd_res.status in (200, 400)
        assert seen_user_cfg_verify == [False]

        # /api/admin/dashboard check_splunk propagates verify_ssl=False even with splunk_verify_ssl="true"
        admin_validator_verify: list[Any] = []

        class _AdminFakeValidator:
            def __init__(self, **kwargs: Any) -> None:
                admin_validator_verify.append(kwargs.get("verify_ssl"))

            def check_connection(self) -> bool:
                return True

        with patch("soclens.web.api_admin.SplunkValidator", new=_AdminFakeValidator):
            chk_sp_res = asyncio.run(
                _call_asgi(
                    app,
                    "POST",
                    "/api/admin/dashboard",
                    headers=hdrs,
                    json_body={"action": "check_splunk"},
                )
            )
        assert chk_sp_res.status == 200
        assert admin_validator_verify == [False]

        # /api/admin/brand-logos validates with extractor_config.verify_ssl=False despite overrides file
        seen_ext_verify: list[Any] = []

        def _fake_validate_sync(client: Any, list_id: str, domains_arg: Any, **kwargs: Any) -> bool:
            ext_cfg = kwargs.get("extractor_config")
            seen_ext_verify.append(getattr(ext_cfg, "verify_ssl", None))
            return True

        with patch("soclens.web.api_admin.validate_domain_brand_sync", side_effect=_fake_validate_sync):
            logos_res = asyncio.run(
                _call_asgi(
                    app,
                    "POST",
                    "/api/admin/brand-logos",
                    headers=hdrs,
                    json_body={"action": "validate", "list_id": "report:abc"},
                )
            )
        assert logos_res.status == 200
        assert seen_ext_verify == [False]

        # /api/admin/splunk-bundle also passes verify_ssl=False despite splunk_verify_ssl="true"
        bundle_validator_verify: list[Any] = []

        class _BundleFakeValidator:
            def __init__(self, **kwargs: Any) -> None:
                bundle_validator_verify.append(kwargs.get("verify_ssl"))

            def run_single_search(self, search: Any, earliest: str, latest: str) -> dict[str, Any]:
                return {"ok": True, "search": search}

        bundle_dir = tmp_path / "splunk_bundle"
        bundle_dir.mkdir(exist_ok=True)
        conf_file = bundle_dir / "savedsearches.conf"
        conf_file.write_text("[Demo Search]\nsearch = index=main | head 1\n", encoding="utf-8")
        with patch("soclens.web.api_admin.SplunkValidator", new=_BundleFakeValidator):
            bnd_res = asyncio.run(
                _call_asgi(
                    app,
                    "POST",
                    "/api/admin/splunk-bundle",
                    headers=hdrs,
                    json_body={
                        "action": "validate",
                        "conf_path": "splunk_bundle/savedsearches.conf",
                        "dry_run": False,
                    },
                )
            )
        assert bnd_res.status == 200
        assert bundle_validator_verify == [False]

        # /api/settings accepts rf_llm_verify_ssl and preserves active toggle_ssl override
        save_res = asyncio.run(
            _call_asgi(
                app,
                "POST",
                "/api/settings",
                headers=hdrs,
                json_body={"settings": {"rf_llm_verify_ssl": "false"}},
            )
        )
        assert save_res.status == 200 and save_res.json()["ok"] is True
        assert runtime.get_effective_verify_ssl() is False

        # Ensure type-level imports exercised cleanly
        _ = (SplunkClient, SplunkESClient, MagicMock)
    finally:
        runtime.cleanup()
