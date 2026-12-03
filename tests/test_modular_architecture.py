"""Verification tests for SOCLens modular architecture, pluggable EDR/SIEM connectors, and AI providers."""

from __future__ import annotations

import ast
import asyncio
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest

from soclens.agent.tools import ReadOnlyToolSpec, build_default_readonly_registry
from soclens.ai_providers import (
    DEFAULT_AI_PROVIDER_REGISTRY,
    AIProviderCapabilities,
    BaseAIProvider,
    get_ai_provider,
    list_ai_providers,
)
from soclens.core_config.config import get_local_llm_config
from soclens.core_config.settings import SETTING_SPECS_BY_KEY, SettingSpec
from soclens.integrations import (
    DEFAULT_CONNECTOR_REGISTRY,
    BaseSecurityConnector,
    CloseoutFieldOption,
    ConnectorCloseoutSchema,
    ConnectorHealthStatus,
    NormalizedQueueFinding,
    get_connector,
    list_connectors,
)
from soclens.llm_runtime import LocalLLMClient
from soclens.ops.doctor import run_doctor_checks
from soclens.web import create_app
from soclens.web.security import CSRF_HEADER_NAME
from tests.test_web_server import _call_asgi


def test_split_backend_facades_are_compact_and_importable() -> None:
    import soclens
    from soclens import agent, mock_lab
    from soclens.web import admin_routes, ai_routes, settings_routes

    assert soclens.__version__ == "3.2.0"
    assert agent.SocAgentOrchestrator is not None
    assert agent.audit.redact_sensitive_data is not None
    assert mock_lab.MockAPIManager is not None
    assert len(ai_routes.AI_ROUTES) > 10
    assert len(settings_routes.SETTINGS_ROUTES) > 10
    assert len(admin_routes.ADMIN_ROUTES) > 10

    repo = Path(__file__).resolve().parent.parent
    root_py_files = {p.name for p in (repo / "soclens").glob("*.py")}
    assert root_py_files == {"__init__.py", "__main__.py", "cli.py", "app_entry.py"}, (
        f"soclens/ root must only contain the 4 entrypoints; found: {sorted(root_py_files)}"
    )

    size_caps = {
        "soclens/cli.py": 700,
        "soclens/app_entry.py": 450,
        "soclens/web/state.py": 700,
        "soclens/web/api_workbenches.py": 150,
        "soclens/web/api_ai.py": 200,
        "soclens/web/api_settings.py": 250,
        "soclens/web/api_admin.py": 200,
        "soclens/cli_commands/parser.py": 200,
        "soclens/logos/extractor.py": 200,
        "soclens/web/runtime/preloader_mixin.py": 200,
        "soclens/storage_repos/chats_runs_sync.py": 200,
        "soclens/storage_repos/manager.py": 250,
    }
    for rel, max_lines in size_caps.items():
        line_count = len((repo / rel).read_text(encoding="utf-8").splitlines())
        assert line_count <= max_lines, f"{rel} has {line_count} lines (expected <= {max_lines})"

    strict_subpackages = (
        repo / "soclens" / "connectors" / "splunk",
        repo / "soclens" / "connectors" / "splunk_es",
        repo / "soclens" / "connectors" / "recorded_future",
        repo / "soclens" / "connectors" / "sentinelone",
        repo / "soclens" / "connectors" / "osint",
        repo / "soclens" / "core_config" / "config",
        repo / "soclens" / "core_config" / "settings",
        repo / "soclens" / "core_config" / "crypto",
        repo / "soclens" / "knowledge",
        repo / "soclens" / "events",
        repo / "soclens" / "intel_engines" / "research",
        repo / "soclens" / "intel_engines" / "sigma",
        repo / "soclens" / "agent" / "learning",
        repo / "soclens" / "agent" / "tools",
        repo / "soclens" / "cli_commands" / "parsers",
        repo / "soclens" / "platform",
        repo / "soclens" / "ops",
    )
    for sub_dir in (
        *strict_subpackages,
        repo / "soclens" / "cli_commands",
        repo / "soclens" / "storage_repos",
        repo / "soclens" / "copilot_runtime",
        repo / "soclens" / "llm_runtime",
        repo / "soclens" / "agent",
        repo / "soclens" / "agent" / "audit",
        repo / "soclens" / "agent" / "orchestrator",
        repo / "soclens" / "mock_lab",
        repo / "soclens" / "web" / "runtime",
        repo / "soclens" / "web" / "workbenches",
        repo / "soclens" / "web" / "ai_routes",
        repo / "soclens" / "web" / "settings_routes",
        repo / "soclens" / "web" / "admin_routes",
        repo / "soclens" / "integrations",
        repo / "soclens" / "ai_providers",
        repo / "soclens" / "logos",
    ):
        py_files = list(sub_dir.glob("*.py"))
        assert len(py_files) >= 3, f"Expected modular files in {sub_dir}"
        if sub_dir in strict_subpackages:
            for pf in py_files:
                loc = len(pf.read_text(encoding="utf-8").splitlines())
                assert loc <= 1100, f"{pf} has {loc} lines (expected <= 1100)"

    for split_mod in (
        "soclens/web/runtime/snapshot_persistence_mixin.py",
        "soclens/web/runtime/source_fetchers_mixin.py",
        "soclens/web/runtime/lease_scheduler_mixin.py",
        "soclens/web/runtime/progressive_refresh_mixin.py",
        "soclens/storage_repos/freeform_chats_repo.py",
        "soclens/storage_repos/ai_runs_repo.py",
        "soclens/storage_repos/cluster_sync_leases_repo.py",
    ):
        loc = len((repo / split_mod).read_text(encoding="utf-8").splitlines())
        assert loc <= 1100, f"{split_mod} has {loc} lines (expected <= 1100)"

    assert (repo / "scripts" / "launch_postgres_mock_lab.sh").is_file()
    assert not (repo / "launch_postgres_mock_lab.sh").exists()
    for js_mod in (
        repo / "soclens/web/static/shell/view_loader.js",
        repo / "soclens/web/static/shell/toast_tray.js",
        repo / "soclens/web/static/shell/a11y_focus_trap.js",
        repo / "soclens/web/static/shell/virtual_table.js",
        repo / "soclens/web/static/shell/onboarding_wizard.js",
        repo / "soclens/web/static/views/chat/stream_renderer.js",
        repo / "soclens/web/static/views/chat/tools_trace_card.js",
        repo / "soclens/web/static/views/chat/scroll_controller.js",
        repo / "soclens/web/static/views/queue/models_and_normalizers.js",
        repo / "soclens/web/static/views/queue/inspector_pane.js",
        repo / "soclens/web/static/views/queue/triage_chat_dock.js",
        repo / "soclens/web/static/views/queue/bulk_actions.js",
        repo / "soclens/web/static/views/queue/closeout_modal.js",
        repo / "soclens/web/static/views/settings/schemas_and_helpers.js",
        repo / "soclens/web/static/views/settings/user_profile_panel.js",
        repo / "soclens/web/static/views/settings/appearance_panel.js",
        repo / "soclens/web/static/views/settings/mappings_multi_panel.js",
        repo / "soclens/web/static/views/settings/dirty_state_guard.js",
        repo / "soclens/web/static/views/settings/field_validators.js",
        repo / "soclens/web/static/views/admin/helpers.js",
        repo / "soclens/web/static/views/knowledge/knowledge_table_drawer.js",
        repo / "soclens/web/static/styles/tokens_base.css",
        repo / "soclens/web/static/styles/a11y_skeletons.css",
    ):
        assert js_mod.is_file(), f"Missing modular frontend asset {js_mod}"


def test_pluggable_edr_connector_end_to_end_queue_tools_and_actions(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    closed_records: list[dict[str, Any]] = []
    notes_added: list[tuple[str, str]] = []

    class DummyFalconEDRConnector(BaseSecurityConnector):
        connector_id = "dummy_falcon_edr"
        display_name = "Dummy Falcon EDR"
        category = "edr"
        source_group = "dummy_falcon_edr"
        policy_source_category = "dummy_falcon_edr"
        description = "Test pluggable EDR connector."

        def setting_specs(self) -> Sequence[SettingSpec]:
            return (
                SettingSpec(
                    key="dummy_falcon_api_token",
                    category="dummy_falcon_edr",
                    label="Dummy Falcon Token",
                    env_vars=("DUMMY_FALCON_API_TOKEN",),
                    secret=True,
                ),
            )

        def closeout_schema(self) -> ConnectorCloseoutSchema:
            return ConnectorCloseoutSchema(
                statuses=(
                    CloseoutFieldOption("new", "New"),
                    CloseoutFieldOption("closed", "Closed", closes_finding=True),
                ),
                verdicts=(
                    CloseoutFieldOption("false_positive", "False Positive", closes_finding=True),
                ),
            )

        def is_configured(self, settings: Mapping[str, Any] | None = None) -> bool:
            if settings is not None:
                return bool(settings.get("dummy_falcon_api_token"))
            return bool(os.environ.get("DUMMY_FALCON_API_TOKEN"))

        def health_check(self) -> ConnectorHealthStatus:
            return ConnectorHealthStatus(
                connector_id=self.connector_id,
                configured=True,
                ok=True,
                detail="Dummy Falcon API healthy",
            )

        def fetch_findings(
            self,
            *,
            timeframe: str = "last_24h",
            limit: int = 100,
            instance_id: str = "primary",
        ) -> list[NormalizedQueueFinding]:
            return [
                NormalizedQueueFinding(
                    connector_id=self.connector_id,
                    source_kind="dummy_falcon_edr",
                    source_group=self.source_group,
                    native_id="det-9001",
                    title="Suspicious PowerShell telemetry on WKSTN-42",
                    severity="High",
                    status="New",
                    tenant="acme",
                    timestamp="2026-11-30T12:00:00Z",
                    entities=("198.51.100.88",),
                )
            ]

        def add_note(
            self,
            native_id: str,
            note: str,
            *,
            title: str = "",
            instance_id: str = "primary",
            dry_run: bool = False,
        ) -> dict[str, Any]:
            notes_added.append((native_id, note))
            return {"native_id": native_id, "saved": not dry_run}

        def close_finding(
            self,
            native_id: str,
            *,
            status: str,
            verdict: str = "",
            note: str = "",
            extra: Mapping[str, Any] | None = None,
            instance_id: str = "primary",
            dry_run: bool = False,
        ) -> dict[str, Any]:
            rec = {"native_id": native_id, "status": status, "verdict": verdict, "note": note}
            closed_records.append(rec)
            return rec

        def readonly_tools(
            self,
            client_factory: Callable[[], Any] | None = None,
        ) -> Sequence[ReadOnlyToolSpec]:
            def _query_host(args: dict[str, Any]) -> dict[str, Any]:
                return {"hostname": args.get("hostname", "WKSTN-42"), "isolated": False}

            return (
                ReadOnlyToolSpec(
                    name="dummy_falcon_get_host",
                    source_category=self.policy_source_category,
                    description="Fetch read-only host summary from Dummy Falcon EDR.",
                    parameters_schema={
                        "type": "object",
                        "properties": {"hostname": {"type": "string"}},
                    },
                    handler=_query_host,
                ),
            )

    import os

    monkeypatch.setenv("DUMMY_FALCON_API_TOKEN", "tok-falcon-test")
    DEFAULT_CONNECTOR_REGISTRY.register(DummyFalconEDRConnector(), replace=True)
    try:
        # 1. Dynamic settings registration
        assert "dummy_falcon_api_token" in SETTING_SPECS_BY_KEY
        assert SETTING_SPECS_BY_KEY["dummy_falcon_api_token"].secret is True
        assert get_connector("dummy_falcon_edr") is not None
        assert any(c.connector_id == "dummy_falcon_edr" for c in list_connectors(category="edr"))

        # 2. Dynamic read-only AI tool registration
        ro_reg = build_default_readonly_registry()
        assert "dummy_falcon_get_host" in ro_reg._tools

        # 3. Doctor includes custom connector
        doc = run_doctor_checks(workspace_dir=tmp_path / "doc_ws")
        integ_chk = next(c for c in doc["checks"] if c["name"] == "integrations_and_tls")
        assert "dummy_falcon_edr" in integ_chk["registered_connectors"]

        # 4. Web API: /api/integrations, /api/queue auto-merge, and /api/integrations/{id}/action
        app = create_app(workspace_dir=tmp_path, bootstrap_token="mod-test-token-123456", bound_port=8765)
        try:
            ex = asyncio.run(
                _call_asgi(app, "POST", "/api/auth/exchange", json_body={"token": "mod-test-token-123456"})
            )
            assert ex.status == 200
            csrf = ex.json()["csrf_token"]
            cookie_hdr = ex.set_cookies[0].split(";", 1)[0]
            hdrs = {"Cookie": cookie_hdr, CSRF_HEADER_NAME: csrf}

            cat = asyncio.run(_call_asgi(app, "GET", "/api/integrations", headers=hdrs)).json()
            assert cat["ok"] is True
            assert any(c["connector_id"] == "dummy_falcon_edr" for c in cat["connectors"])

            q_res = asyncio.run(
                _call_asgi(app, "GET", "/api/queue", query_string="timeframe=any", headers=hdrs)
            ).json()
            assert any(it["native_id"] == "det-9001" for it in q_res["items"])

            hc_res = asyncio.run(
                _call_asgi(
                    app,
                    "POST",
                    "/api/integrations/dummy_falcon_edr/action",
                    headers=hdrs,
                    json_body={"action": "health_check"},
                )
            )
            assert hc_res.status == 200
            assert hc_res.json()["ok"] is True

            close_res = asyncio.run(
                _call_asgi(
                    app,
                    "POST",
                    "/api/integrations/dummy_falcon_edr/action",
                    headers=hdrs,
                    json_body={
                        "action": "close",
                        "native_id": "det-9001",
                        "status": "closed",
                        "verdict": "false_positive",
                        "note": "Verified benign admin script.",
                    },
                )
            )
            assert close_res.status == 200
            assert len(closed_records) == 1
            assert closed_records[0]["status"] == "closed"
        finally:
            app.state.runtime.cleanup()
    finally:
        DEFAULT_CONNECTOR_REGISTRY.unregister("dummy_falcon_edr")


def test_pluggable_ai_provider_and_builtin_anthropic_plugin(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Built-in Anthropic plugin is registered out of the box
    anth = get_ai_provider("claude")  # resolves via alias -> "anthropic"
    assert anth is not None
    assert anth.provider_id == "anthropic"
    assert "anthropic_api_key" in SETTING_SPECS_BY_KEY
    assert any(p.provider_id == "anthropic" for p in list_ai_providers())

    # Register a brand-new custom AI provider and run LocalLLMClient through it
    class DummyBedrockProvider(BaseAIProvider):
        provider_id = "dummy_bedrock"
        aliases = ("bedrock_test",)
        display_name = "Dummy AWS Bedrock"
        default_base_url = "https://bedrock.example.test"
        default_model = "anthropic.claude-sonnet-v1"
        capabilities = AIProviderCapabilities(
            supports_streaming=True,
            supports_native_tools=True,
            supports_thinking=True,
            auth_kind="api_key",
        )

        def resolve_api_key(self, explicit: str | None = None) -> str | None:
            return explicit or "dummy-bedrock-key"

        def list_models(self, client: Any) -> list[str]:
            return [self.default_model, "amazon.nova-pro-v1"]

        def chat_turn(
            self,
            client: Any,
            messages: Sequence[Mapping[str, Any]],
            *,
            model: str | None = None,
            system_prompt: str | None = None,
            temperature: float | None = None,
            max_tokens: int | None = None,
            tools: Sequence[Mapping[str, Any]] | None = None,
            tool_choice: str | Mapping[str, Any] | None = None,
            stream_callback: Callable[[str], None] | None = None,
            thinking_callback: Callable[[str], None] | None = None,
            status_callback: Callable[[str], None] | None = None,
            conversation_id: str | None = None,
        ) -> dict[str, Any]:
            if thinking_callback is not None:
                thinking_callback("Evaluating host telemetry...")
            text = f"Bedrock triaged {len(messages)} message(s)"
            if stream_callback is not None:
                stream_callback(text)
            return {
                "content": text,
                "thinking": "Evaluating host telemetry...",
                "model": model or self.default_model,
                "provider": self.provider_id,
                "done": True,
            }

    DEFAULT_AI_PROVIDER_REGISTRY.register(DummyBedrockProvider(), replace=True)
    try:
        cfg = get_local_llm_config(provider="bedrock_test")
        assert cfg.provider == "dummy_bedrock"
        assert cfg.model == "anthropic.claude-sonnet-v1"
        assert cfg.base_url == "https://bedrock.example.test"

        streamed: list[str] = []
        thoughts: list[str] = []
        llm = LocalLLMClient(provider="dummy_bedrock")
        try:
            assert llm.list_models() == ["anthropic.claude-sonnet-v1", "amazon.nova-pro-v1"]
            turn = llm.chat(
                [{"role": "user", "content": "Triage alert det-9001"}],
                stream_callback=streamed.append,
                thinking_callback=thoughts.append,
            )
            assert turn["provider"] == "dummy_bedrock"
            assert "Bedrock triaged 1 message(s)" in turn["content"]
            assert streamed == ["Bedrock triaged 1 message(s)"]
            assert thoughts == ["Evaluating host telemetry..."]
        finally:
            llm.close()

        # Also verify AnthropicClaudeAIProvider request/response translation with a mocked HTTP response
        monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-unit-test")
        anth_client = LocalLLMClient(provider="anthropic")
        try:
            fake_resp = MagicMock()
            fake_resp.status_code = 200
            fake_resp.json.return_value = {
                "model": "claude-sonnet-4-20250514",
                "content": [
                    {"type": "thinking", "thinking": "Checking IOC reputation"},
                    {
                        "type": "tool_use",
                        "id": "toolu_01",
                        "name": "rf_lookup_ioc_or_cve",
                        "input": {"indicator": "198.51.100.88"},
                    },
                    {"type": "text", "text": "Looking up indicator."},
                ],
            }
            monkeypatch.setattr(anth_client, "_request", lambda *a, **kw: fake_resp)
            anth_turn = anth_client.chat(
                [{"role": "user", "content": "Check 198.51.100.88"}],
                tools=[
                    {
                        "type": "function",
                        "function": {
                            "name": "rf_lookup_ioc_or_cve",
                            "description": "Lookup IOC",
                            "parameters": {"type": "object", "properties": {"indicator": {"type": "string"}}},
                        },
                    }
                ],
            )
            assert anth_turn["provider"] == "anthropic"
            assert anth_turn["thinking"] == "Checking IOC reputation"
            assert anth_turn["tool_calls"] == [
                {
                    "id": "toolu_01",
                    "name": "rf_lookup_ioc_or_cve",
                    "arguments": {"indicator": "198.51.100.88"},
                }
            ]
        finally:
            anth_client.close()
    finally:
        DEFAULT_AI_PROVIDER_REGISTRY.unregister("dummy_bedrock")


def test_architecture_layer_boundaries_no_web_imports_in_domain_layers() -> None:
    """Lower domain/storage/connector/platform layers must never import presentation layer ``soclens.web``."""
    repo = Path(__file__).resolve().parent.parent
    protected_layers = (
        repo / "soclens" / "connectors",
        repo / "soclens" / "core_config",
        repo / "soclens" / "platform",
        repo / "soclens" / "events",
        repo / "soclens" / "intel_engines",
        repo / "soclens" / "storage_repos",
    )
    violations: list[str] = []
    for layer_dir in protected_layers:
        for py_file in sorted(layer_dir.rglob("*.py")):
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        if alias.name == "soclens.web" or alias.name.startswith("soclens.web."):
                            violations.append(f"{py_file.relative_to(repo)}:{node.lineno}: import {alias.name}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    if node.module == "soclens.web" or node.module.startswith("soclens.web."):
                        violations.append(f"{py_file.relative_to(repo)}:{node.lineno}: from {node.module}")
    assert not violations, "Domain/storage/connector layers must not import soclens.web:\n" + "\n".join(violations)


def test_architecture_canonical_imports_only() -> None:
    """Forbid importing deleted legacy root-level modules anywhere in soclens/ or tests/."""
    repo = Path(__file__).resolve().parent.parent
    deleted_roots = frozenset(
        {
            "agent_audit",
            "agent_guards",
            "agent_learning",
            "agent_orchestrator",
            "agent_policy",
            "agent_tools",
            "alert_cache",
            "api_access",
            "bundler",
            "client",
            "config",
            "copilot",
            "doctor",
            "event_tracker",
            "filters",
            "http_async",
            "identity",
            "knowledge_ai",
            "llm",
            "logging_bridge",
            "mock_api",
            "note_utils",
            "ocsf",
            "osint",
            "perf",
            "research",
            "rf_formatters",
            "rf_user_mapping",
            "s1_formatters",
            "s1_site_mapper",
            "settings",
            "settings_crypto",
            "sigma",
            "splunk",
            "splunk_es",
            "splunk_rf_enrichment",
            "storage",
            "storage_migrations",
            "timezone",
            "utils",
            "watchlist",
        }
    )
    violations: list[str] = []
    for root_dir in (repo / "soclens", repo / "tests"):
        for py_file in sorted(root_dir.rglob("*.py")):
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        parts = alias.name.split(".")
                        if len(parts) >= 2 and parts[0] == "soclens" and parts[1] in deleted_roots:
                            violations.append(f"{py_file.relative_to(repo)}:{node.lineno}: import {alias.name}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    if node.module == "soclens":
                        for alias in node.names:
                            if alias.name in deleted_roots:
                                violations.append(
                                    f"{py_file.relative_to(repo)}:{node.lineno}: from soclens import {alias.name}"
                                )
                    else:
                        parts = node.module.split(".")
                        if len(parts) >= 2 and parts[0] == "soclens" and parts[1] in deleted_roots:
                            violations.append(f"{py_file.relative_to(repo)}:{node.lineno}: from {node.module}")
    assert not violations, "Deleted root-level module imports found:\n" + "\n".join(violations)
