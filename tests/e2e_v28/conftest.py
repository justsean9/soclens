"""Pytest fixtures and isolated runtime harness for SOCLens Web UI v2.8 E2E tests."""

from __future__ import annotations

import os
import secrets
import weakref
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

from soclens.connectors.recorded_future import RecordedFutureClient
from soclens.connectors.sentinelone import SentinelOneClient
from soclens.connectors.splunk import SplunkClient
from soclens.connectors.splunk_es import SplunkESClient
from soclens.core_config.settings import clear_session_overrides, invalidate_settings_cache
from soclens.llm_runtime import LocalLLMClient
from soclens.web import create_app
from tests.e2e_v28.mocks import (
    ASGIWebTestClient,
    MockLLMHTTPServer,
    MockRFHTTPServer,
    MockS1HTTPServer,
    MockSplunkHTTPServer,
    exchange_web_auth,
)

_ENV_SCRUB_KEYS: tuple[str, ...] = (
    "DATABASE_URL",
    "RF_API_TOKEN",
    "RECORDED_FUTURE_API_KEY",
    "RF_SANDBOX_TOKEN",
    "RF_BASE_URL",
    "RF_SANDBOX_BASE_URL",
    "RF_VERIFY_SSL",
    "SPLUNK_HOST",
    "SPLUNK_TOKEN",
    "SPLUNK_USERNAME",
    "SPLUNK_PASSWORD",
    "SPLUNK_APP",
    "SPLUNK_VERIFY_SSL",
    "S1_CONSOLE_URL",
    "SENTINELONE_URL",
    "S1_API_TOKEN",
    "SENTINELONE_API_TOKEN",
    "S1_VERIFY_SSL",
    "RF_LLM_PROVIDER",
    "RF_LLM_BASE_URL",
    "RF_LLM_MODEL",
    "RF_LLM_API_KEY",
    "RF_LLM_VERIFY_SSL",
)


@dataclass
class V28ClientBundle:
    """Ergonomic bundle returned by ``authed_*_client`` fixtures.

    Supports both attribute access (``.client``, ``.app``, ``.headers``,
    ``.csrf_headers``, ``.runtime``, ``.token``, ``.mocks``) and 3-tuple
    unpacking (``client, app, headers = authed_v28_client``).
    """

    client: ASGIWebTestClient
    app: Any
    headers: dict[str, str]
    csrf_headers: dict[str, str]
    runtime: Any
    token: str
    mocks: dict[str, Any]

    def __iter__(self) -> Iterator[Any]:
        yield self.client
        yield self.app
        yield self.headers

    def __getitem__(self, index: int) -> Any:
        return (self.client, self.app, self.headers)[index]


@pytest.fixture
def v28_workspace(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    """Isolated ``tmp_path`` workspace, ``SOCLENS_HOME``, and scrubbed client env vars."""
    ws = tmp_path / "workspace"
    ws.mkdir(parents=True, exist_ok=True)
    home_dir = tmp_path / "home"
    home_dir.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("SOCLENS_HOME", str(home_dir))
    for key in _ENV_SCRUB_KEYS:
        monkeypatch.delenv(key, raising=False)
    clear_session_overrides()
    invalidate_settings_cache()
    try:
        yield ws
    finally:
        clear_session_overrides()
        invalidate_settings_cache()


@pytest.fixture
def mock_rf_http(
    v28_workspace: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> Iterator[MockRFHTTPServer]:
    """Start a local Recorded Future HTTP mock server and bind RF env config to it."""
    server = MockRFHTTPServer()
    monkeypatch.setenv("RF_BASE_URL", server.base_url)
    monkeypatch.setenv("RF_SANDBOX_BASE_URL", f"{server.base_url}/api/v0")
    monkeypatch.setenv("RF_API_TOKEN", "test-rf-token")
    monkeypatch.setenv("RF_SANDBOX_TOKEN", "test-rf-token")
    monkeypatch.setenv("RF_VERIFY_SSL", "false")
    invalidate_settings_cache()
    try:
        yield server
    finally:
        server.close()


@pytest.fixture
def mock_splunk_http(
    v28_workspace: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> Iterator[MockSplunkHTTPServer]:
    """Start a local Splunk Core & ES 8.5–8.8 HTTP mock server and bind Splunk env config."""
    server = MockSplunkHTTPServer()
    monkeypatch.setenv("SPLUNK_HOST", server.base_url)
    monkeypatch.setenv("SPLUNK_TOKEN", "test-splunk-token")
    monkeypatch.setenv("SPLUNK_APP", "SplunkEnterpriseSecuritySuite")
    monkeypatch.setenv("SPLUNK_VERIFY_SSL", "false")
    invalidate_settings_cache()
    try:
        yield server
    finally:
        server.close()


@pytest.fixture
def mock_s1_http(
    v28_workspace: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> Iterator[MockS1HTTPServer]:
    """Start a local SentinelOne v2.1 HTTP mock server and bind S1 env config."""
    server = MockS1HTTPServer()
    monkeypatch.setenv("S1_CONSOLE_URL", server.base_url)
    monkeypatch.setenv("S1_API_TOKEN", "test-s1-token")
    monkeypatch.setenv("S1_VERIFY_SSL", "false")
    invalidate_settings_cache()
    try:
        yield server
    finally:
        server.close()


@pytest.fixture
def mock_llm_http(
    v28_workspace: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> Iterator[MockLLMHTTPServer]:
    """Start a local OpenAI + Ollama HTTP mock server and bind LLM env config (OpenAI default)."""
    server = MockLLMHTTPServer()
    monkeypatch.setenv("RF_LLM_PROVIDER", "openai")
    monkeypatch.setenv("RF_LLM_BASE_URL", server.openai_base_url)
    monkeypatch.setenv("RF_LLM_MODEL", "qwen2.5-coder:7b")
    monkeypatch.setenv("RF_LLM_API_KEY", "test-llm-key")
    monkeypatch.setenv("RF_LLM_VERIFY_SSL", "false")
    invalidate_settings_cache()
    try:
        yield server
    finally:
        server.close()


@pytest.fixture
def make_v28_client(
    v28_workspace: Path,
    request: pytest.FixtureRequest,
) -> Iterator[Any]:
    """Factory creating isolated ``ASGIWebTestClient`` instances with guaranteed cleanup."""
    created_apps: list[weakref.ref[Any]] = []

    def _factory(
        *,
        admin_enabled: bool = False,
        dry_run: bool = False,
        bootstrap_token: str | None = None,
        session_state: dict[str, Any] | None = None,
        bound_port: int | None = 8765,
        host: str = "127.0.0.1:8765",
        wire_http_mocks: bool = False,
        inject_real_clients: bool = False,
    ) -> tuple[ASGIWebTestClient, Any, str]:
        effective_session_state: dict[str, Any] | None = (
            dict(session_state) if session_state is not None else None
        )
        if wire_http_mocks:
            rf_srv: MockRFHTTPServer = request.getfixturevalue("mock_rf_http")
            sp_srv: MockSplunkHTTPServer = request.getfixturevalue("mock_splunk_http")
            s1_srv: MockS1HTTPServer = request.getfixturevalue("mock_s1_http")
            llm_srv: MockLLMHTTPServer = request.getfixturevalue("mock_llm_http")
            os.environ["RF_BASE_URL"] = rf_srv.base_url
            os.environ["RF_SANDBOX_BASE_URL"] = f"{rf_srv.base_url}/api/v0"
            os.environ["RF_API_TOKEN"] = "test-rf-token"
            os.environ["RF_VERIFY_SSL"] = "false"
            os.environ["SPLUNK_HOST"] = sp_srv.base_url
            os.environ["SPLUNK_TOKEN"] = "test-splunk-token"
            os.environ["SPLUNK_APP"] = "SplunkEnterpriseSecuritySuite"
            os.environ["SPLUNK_VERIFY_SSL"] = "false"
            os.environ["S1_CONSOLE_URL"] = s1_srv.base_url
            os.environ["S1_API_TOKEN"] = "test-s1-token"
            os.environ["S1_VERIFY_SSL"] = "false"
            os.environ["RF_LLM_PROVIDER"] = "openai"
            os.environ["RF_LLM_BASE_URL"] = llm_srv.openai_base_url
            os.environ["RF_LLM_MODEL"] = "qwen2.5-coder:7b"
            os.environ["RF_LLM_API_KEY"] = "test-llm-key"
            os.environ["RF_LLM_VERIFY_SSL"] = "false"
            invalidate_settings_cache()

            if inject_real_clients:
                state_map = dict(effective_session_state or {})
                state_map.setdefault(
                    "rf_client",
                    RecordedFutureClient(
                        api_token="test-rf-token",
                        base_url=rf_srv.base_url,
                        verify_ssl=False,
                        retry_backoff=0.0,
                    ),
                )
                state_map.setdefault(
                    "splunk_client",
                    SplunkClient(
                        host=sp_srv.base_url,
                        token="test-splunk-token",
                        verify_ssl=False,
                        backoff_base=0.0,
                    ),
                )
                state_map.setdefault(
                    "splunk_es_client",
                    SplunkESClient(
                        host=sp_srv.base_url,
                        token="test-splunk-token",
                        verify_ssl=False,
                        backoff_base=0.0,
                    ),
                )
                state_map.setdefault(
                    "s1_client",
                    SentinelOneClient(
                        console_url=s1_srv.base_url,
                        api_token="test-s1-token",
                        verify_ssl=False,
                        backoff_base=0.01,
                    ),
                )
                state_map.setdefault(
                    "llm_client",
                    LocalLLMClient(
                        provider="openai",
                        base_url=llm_srv.openai_base_url,
                        model="qwen2.5-coder:7b",
                        api_key="test-llm-key",
                        verify_ssl=False,
                        backoff_base=0.0,
                    ),
                )
                effective_session_state = state_map

        token = bootstrap_token or secrets.token_urlsafe(32)
        app = create_app(
            workspace_dir=v28_workspace,
            admin_enabled=admin_enabled,
            bootstrap_token=token,
            session_state=effective_session_state,
            dry_run=dry_run,
            bound_port=bound_port,
        )
        created_apps.append(weakref.ref(app))
        client = ASGIWebTestClient(app, host=host)
        return client, app, token

    try:
        yield _factory
    finally:
        for ref in created_apps:
            app = ref()
            if app is not None:
                rt = getattr(getattr(app, "state", None), "runtime", None)
                if rt is not None:
                    rt.cleanup()


def _build_authed_bundle(
    make_v28_client: Any,
    mock_rf_http: MockRFHTTPServer,
    mock_splunk_http: MockSplunkHTTPServer,
    mock_s1_http: MockS1HTTPServer,
    mock_llm_http: MockLLMHTTPServer,
    *,
    admin_enabled: bool = False,
    dry_run: bool = False,
) -> V28ClientBundle:
    client, app, token = make_v28_client(
        admin_enabled=admin_enabled,
        dry_run=dry_run,
        wire_http_mocks=True,
    )
    headers = exchange_web_auth(client, token)
    runtime = app.state.runtime
    auth_mgr = getattr(runtime, "auth_manager", None)
    sid = client.cookies.get("soclens_session") if hasattr(client, "cookies") else None
    analyst_id = runtime.get_active_user_analyst_id() or "v28_analyst"
    personal_creds = {
        ("recorded_future", "primary"): {"secrets": {"api_token": "test-rf-token"}},
        ("sentinelone", "primary"): {"secrets": {"api_token": "test-s1-token"}},
        ("splunk", "primary"): {"secrets": {"token": "test-splunk-token"}},
        ("splunk_es", "primary"): {"secrets": {"token": "test-splunk-token"}},
    }
    if auth_mgr is not None and sid:
        auth_mgr.set_session_user_unlocked(sid, analyst_id=analyst_id, dek=b"0" * 32, unlocked=True)
    with runtime._user_cred_lock:
        runtime._active_user_analyst_id = analyst_id
        runtime._active_user_creds = {k: dict(v) for k, v in personal_creds.items()}
        runtime._user_creds_by_analyst[analyst_id.lower()] = {k: dict(v) for k, v in personal_creds.items()}
    return V28ClientBundle(
        client=client,
        app=app,
        headers=headers,
        csrf_headers=dict(headers),
        runtime=runtime,
        token=token,
        mocks={
            "rf": mock_rf_http,
            "splunk": mock_splunk_http,
            "s1": mock_s1_http,
            "llm": mock_llm_http,
        },
    )


@pytest.fixture
def authed_v28_client(
    make_v28_client: Any,
    mock_rf_http: MockRFHTTPServer,
    mock_splunk_http: MockSplunkHTTPServer,
    mock_s1_http: MockS1HTTPServer,
    mock_llm_http: MockLLMHTTPServer,
) -> V28ClientBundle:
    """Authenticated standard (non-admin) v2.8 client wired to all 4 local HTTP mocks."""
    return _build_authed_bundle(
        make_v28_client,
        mock_rf_http,
        mock_splunk_http,
        mock_s1_http,
        mock_llm_http,
        admin_enabled=False,
        dry_run=False,
    )


@pytest.fixture
def authed_admin_client(
    make_v28_client: Any,
    mock_rf_http: MockRFHTTPServer,
    mock_splunk_http: MockSplunkHTTPServer,
    mock_s1_http: MockS1HTTPServer,
    mock_llm_http: MockLLMHTTPServer,
) -> V28ClientBundle:
    """Authenticated admin (``--admin``) v2.8 client wired to all 4 local HTTP mocks."""
    return _build_authed_bundle(
        make_v28_client,
        mock_rf_http,
        mock_splunk_http,
        mock_s1_http,
        mock_llm_http,
        admin_enabled=True,
        dry_run=False,
    )


@pytest.fixture
def authed_dry_run_client(
    make_v28_client: Any,
    mock_rf_http: MockRFHTTPServer,
    mock_splunk_http: MockSplunkHTTPServer,
    mock_s1_http: MockS1HTTPServer,
    mock_llm_http: MockLLMHTTPServer,
) -> V28ClientBundle:
    """Authenticated admin + dry-run (``--admin --dry-run``) v2.8 client wired to mocks."""
    return _build_authed_bundle(
        make_v28_client,
        mock_rf_http,
        mock_splunk_http,
        mock_s1_http,
        mock_llm_http,
        admin_enabled=True,
        dry_run=True,
    )
