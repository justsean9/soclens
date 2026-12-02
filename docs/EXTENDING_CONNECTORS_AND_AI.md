# Extending SOCLens: Pluggable EDR/SIEM Connectors & AI Providers

SOCLens separates core orchestration from vendor-specific integrations so adding a new **EDR**, **SIEM**, **Threat Intelligence** feed, or **AI / LLM** provider takes **a single self-contained Python module** with zero edits to core routing, settings encryption, or AI orchestrator code.

## Modular Repository Map

| Package / Directory | Responsibility |
| :--- | :--- |
| `soclens/integrations/` | Pluggable security connectors (`BaseSecurityConnector`, `ConnectorRegistry`, built-in Splunk ES, SentinelOne, Recorded Future adapters, and `template_connector.py`). |
| `soclens/ai_providers/` | Pluggable AI / LLM backends (`BaseAIProvider`, `AIProviderRegistry`, built-in Ollama/OpenAI/Gemini/Copilot descriptors, native `AnthropicClaudeAIProvider`, and `template_provider.py`). |
| `soclens/cli.py` + `soclens/cli_commands/` | Thin CLI entrypoint + domain command handlers (`parsers/`, `rf_research.py`, `llm_splunk.py`, `sentinelone.py`, `settings_secrets_db.py`, `common.py`). |
| `soclens/storage_repos/` | Domain SQLAlchemy 2.0 repositories (`manager.py`, `tables.py`, `migrations.py`, `engine_base.py`, `users_auth.py`, `alerts_mappings.py`, `events_audit_policy.py`, `knowledge_maintenance.py`, `chats_runs_sync.py`, `freeform_chats_repo.py`, `ai_runs_repo.py`, `cluster_sync_leases_repo.py`). |
| `soclens/web/state.py` + `soclens/web/runtime/` | Thin `WebRuntimeState` coordinator + runtime subsystems (`helpers.py`, `clients_mixin.py`, `notes_identity_mixin.py`, `preloader_mixin.py`, `lifecycle_mixin.py`). |
| `soclens/web/api_workbenches.py` + `soclens/web/workbenches/` | Workbench route aggregator + domain endpoints (`common.py`, `queue_helpers.py`, `queue_read.py`, `queue_mutations.py`, `splunk_research.py`, `sentinelone.py`, `recorded_future.py`). |
| `soclens/web/static/integrations_client.js` & `views/queue_ux.js` | Frontend plugin catalog client (`window.SOCLens.Integrations`) and extracted Queue UX controls (`window.SOCLens.QueueUX`). |

## 1. Adding a New EDR or SIEM Connector

Create a single file under `soclens/integrations/` (start from `soclens/integrations/template_connector.py`) and decorate your subclass with `@register_connector`:

```python
from collections.abc import Callable, Mapping, Sequence
from typing import Any

from soclens.agent.tools import ReadOnlyToolSpec
from soclens.core_config.config import get_effective_setting
from soclens.integrations import (
    BaseSecurityConnector,
    CloseoutFieldOption,
    ConnectorCloseoutSchema,
    NormalizedQueueFinding,
    register_connector,
)
from soclens.core_config.settings import SettingSpec


@register_connector
class CrowdStrikeFalconConnector(BaseSecurityConnector):
    connector_id = "crowdstrike_falcon"
    display_name = "CrowdStrike Falcon"
    category = "edr"
    source_group = "crowdstrike_falcon"
    policy_source_category = "crowdstrike_falcon"
    description = "CrowdStrike Falcon alerts, host telemetry, and case closeout."

    def setting_specs(self) -> Sequence[SettingSpec]:
        return (
            SettingSpec(
                key="falcon_base_url",
                category="crowdstrike",
                label="Falcon API Base URL",
                env_vars=("FALCON_BASE_URL",),
                value_type="url",
                default="https://api.crowdstrike.com",
            ),
            SettingSpec(
                key="falcon_bearer_token",
                category="crowdstrike",
                label="Falcon API Bearer Token",
                env_vars=("FALCON_BEARER_TOKEN",),
                secret=True,
            ),
        )

    def is_configured(self, settings: Mapping[str, Any] | None = None) -> bool:
        if settings is not None:
            return bool(settings.get("falcon_bearer_token"))
        return bool(get_effective_setting("falcon_bearer_token"))

    def closeout_schema(self) -> ConnectorCloseoutSchema:
        return ConnectorCloseoutSchema(
            statuses=(
                CloseoutFieldOption("new", "New"),
                CloseoutFieldOption("in_progress", "In Progress"),
                CloseoutFieldOption("closed", "Closed", closes_finding=True),
            ),
            verdicts=(
                CloseoutFieldOption("true_positive", "True Positive", closes_finding=True),
                CloseoutFieldOption("false_positive", "False Positive", closes_finding=True),
            ),
        )

    def fetch_findings(
        self,
        *,
        timeframe: str = "last_24h",
        limit: int = 100,
        instance_id: str = "primary",
    ) -> list[NormalizedQueueFinding]:
        # Call Falcon Alerts API and return NormalizedQueueFinding items
        return []

    def readonly_tools(
        self,
        client_factory: Callable[[], Any] | None = None,
    ) -> Sequence[ReadOnlyToolSpec]:
        def _search_detections(args: dict[str, Any]) -> dict[str, Any]:
            return {"ok": True, "detections": []}

        return (
            ReadOnlyToolSpec(
                name="falcon_search_detections",
                source_category=self.policy_source_category,
                description="Search recent CrowdStrike Falcon endpoint detections (read-only).",
                parameters_schema={"type": "object", "properties": {"hostname": {"type": "string"}}},
                handler=_search_detections,
            ),
        )
```

### What Automatically Wires Up
1. **Encrypted Settings & Env Vars**: `setting_specs()` registers into `soclens.core_config.settings` so `soclens settings`, AES-256-GCM `settings.json`, and PAM secret stores support your keys immediately.
2. **Unified Queue (`GET /api/queue`)**: Configured connectors automatically feed `NormalizedQueueFinding` items into the Queue.
3. **AI Read-Only Tools**: `readonly_tools()` passes fail-closed mutating-name validation and registers onto `ReadOnlyToolRegistry` for AI Threat Hunt and Queue Triage.
4. **Unified REST Dispatch**: `GET /api/integrations` advertises your `closeout_schema`, and `POST /api/integrations/<connector_id>/action` dispatches `health_check`, `fetch_findings`, `fetch_detail`, `add_note`, `assign`, and `close`.
5. **Diagnostics**: `soclens doctor` and `GET /api/doctor` include your connector automatically.

## 2. Adding a New AI / LLM Provider

See `soclens/ai_providers/builtins.py` (`AnthropicClaudeAIProvider`) or `soclens/ai_providers/template_provider.py`. Subclass `BaseAIProvider` and decorate with `@register_ai_provider`:

```python
from collections.abc import Callable, Mapping, Sequence
from typing import Any

from soclens.ai_providers import AIProviderCapabilities, BaseAIProvider, register_ai_provider
from soclens.core_config.config import get_effective_setting
from soclens.core_config.settings import SettingSpec


@register_ai_provider
class MistralAIProvider(BaseAIProvider):
    provider_id = "mistral"
    display_name = "Mistral AI"
    default_base_url = "https://api.mistral.ai"
    default_model = "mistral-large-latest"
    capabilities = AIProviderCapabilities(supports_native_tools=True, auth_kind="api_key")

    def setting_specs(self) -> Sequence[SettingSpec]:
        return (
            SettingSpec(
                key="mistral_api_key",
                category="ai",
                label="Mistral API Key",
                env_vars=("MISTRAL_API_KEY",),
                secret=True,
            ),
        )

    def resolve_api_key(self, explicit: str | None = None) -> str | None:
        return explicit or get_effective_setting("mistral_api_key")

    def list_models(self, client: Any) -> list[str]:
        return [self.default_model]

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
        # Call provider endpoint via client._request(...) to inherit TLS/CA/proxy/cancellation
        ...
```

## 3. Packaging External Plugins (Zero Repo Edits)

External Python wheels can register connectors or AI providers without modifying the SOCLens repository by declaring entry points in their own `pyproject.toml`:

```toml
[project.entry-points."soclens.connectors"]
crowdstrike_falcon = "my_soclens_plugins.falcon:CrowdStrikeFalconConnector"

[project.entry-points."soclens.ai_providers"]
mistral = "my_soclens_plugins.mistral:MistralAIProvider"
```
