"""Configuration dataclasses, constants, and facade-aware resolution helpers."""

from __future__ import annotations

import re
import sys
import threading
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

import urllib3

from soclens.core_config.settings import (
    get_effective_setting,
)

_ERROR_LOG_LOCK = threading.Lock()
_SSL_WARNING_LOCK = threading.Lock()
_SSL_WARNINGS_SUPPRESSED = False
_LOG_FORMAT = "%(asctime)s [%(levelname)s] %(name)s: %(message)s"


def _facade_attr(name: str, default: Any) -> Any:
    facade = sys.modules.get("soclens.core_config.config")
    if facade is not None and hasattr(facade, name):
        return getattr(facade, name)
    return default


def _eff_setting(key: str, *args: Any, **kwargs: Any) -> str | None:
    fn = _facade_attr("get_effective_setting", get_effective_setting)
    return fn(key, *args, **kwargs)


def suppress_insecure_ssl_warnings() -> None:
    """Suppress urllib3 InsecureRequestWarning once in a thread-safe manner."""
    global _SSL_WARNINGS_SUPPRESSED
    facade = sys.modules.get("soclens.core_config.config")
    already = getattr(facade, "_SSL_WARNINGS_SUPPRESSED", _SSL_WARNINGS_SUPPRESSED) if facade is not None else _SSL_WARNINGS_SUPPRESSED
    if already:
        return
    with _SSL_WARNING_LOCK:
        already = getattr(facade, "_SSL_WARNINGS_SUPPRESSED", _SSL_WARNINGS_SUPPRESSED) if facade is not None else _SSL_WARNINGS_SUPPRESSED
        if not already:
            _facade_attr("urllib3", urllib3).disable_warnings(urllib3.exceptions.InsecureRequestWarning)
            _SSL_WARNINGS_SUPPRESSED = True
            if facade is not None:
                setattr(facade, "_SSL_WARNINGS_SUPPRESSED", True)

class ConfigurationError(ValueError):
    """Raised when required configuration or credentials are missing or invalid."""


@dataclass(frozen=True)
class SplunkConfig:
    """Resolved Splunk connection and Splunk ES app configuration."""

    host: str
    token: str | None = field(default=None, repr=False)
    username: str | None = None
    password: str | None = field(default=None, repr=False)
    app: str = "SplunkEnterpriseSecuritySuite"
    verify_ssl: bool | str = False

    @property
    def has_auth(self) -> bool:
        """Return True if either token auth or username/password auth is configured."""
        return bool(self.token) or bool(self.username and self.password)


@dataclass(frozen=True)
class SentinelOneConfig:
    """Resolved SentinelOne Management API v2.1 connection and scope configuration."""

    console_url: str
    api_token: str | None = field(default=None, repr=False)
    account_id: str | None = None
    site_id: str | None = None
    verify_ssl: bool | str = True
    timeout: float = 30.0

    @property
    def has_auth(self) -> bool:
        """Return True if both console URL and API token are configured."""
        return bool(self.console_url and self.api_token)


DEFAULT_OLLAMA_BASE_URL = "http://127.0.0.1:11434"
DEFAULT_OPENAI_BASE_URL = "http://127.0.0.1:1234/v1"
DEFAULT_GEMINI_BASE_URL = "https://generativelanguage.googleapis.com/v1beta"
DEFAULT_GEMINI_MODEL = "gemini-2.5-flash"
DEFAULT_M365_COPILOT_GRAPH_URL = "https://graph.microsoft.com/beta"
DEFAULT_COPILOT_DIRECTLINE_URL = "https://directline.botframework.com/v3/directline"
DEFAULT_MS_AUTHORITY_HOST = "https://login.microsoftonline.com"
COPILOT_LLM_PROVIDERS: frozenset[str] = frozenset(
    {"m365_copilot", "copilot_studio", "copilot_directline", "security_copilot"}
)
SUPPORTED_LLM_PROVIDERS: frozenset[str] = frozenset(
    {
        "ollama",
        "openai",
        "gemini",
        "m365_copilot",
        "copilot_studio",
        "copilot_directline",
        "security_copilot",
    }
)


def is_copilot_d2e_url(url: str | None) -> bool:
    """Return True if ``url`` is a Copilot Studio Direct-to-Engine (D2E) connection URL."""
    raw = (url or "").strip().lower()
    if not raw.startswith(("http://", "https://")):
        return False
    return "/copilotstudio/" in raw and ("/bots/" in raw or "/conversations" in raw)


def _powerplatform_env_suffix_for_authority(authority_host: str | None) -> str:
    host = (urlsplit((authority_host or "").strip()).hostname or (authority_host or "").strip()).lower()
    if "microsoftonline.us" in host:
        return "environment.api.powerplatform.microsoft.us"
    if "chinacloudapi" in host:
        return "environment.api.powerplatform.partner.microsoftonline.cn"
    return "environment.api.powerplatform.com"


def build_copilot_d2e_url(
    environment_id: str,
    agent_schema: str,
    *,
    authority_host: str | None = None,
    authenticated: bool = True,
    api_version: str = "2022-03-01-preview",
) -> str:
    """Build a Copilot Studio Direct-to-Engine URL from Environment ID and Agent Schema."""
    env_clean = (environment_id or "").strip()
    schema_clean = (agent_schema or "").strip()
    if not env_clean or not schema_clean:
        raise ConfigurationError(
            "Both ms_copilot_environment_id and ms_copilot_agent_schema are required to build a Copilot Studio Direct URL."
        )
    low_env = env_clean.lower()
    if low_env in ("default", "~default") or low_env.startswith("default-"):
        raise ConfigurationError(
            "Copilot Studio Environment ID cannot be 'default'. Copy the Environment GUID from "
            "Copilot Studio -> Settings -> Advanced -> Metadata."
        )
    hex_only = re.sub(r"[^0-9a-f]", "", low_env)
    if len(hex_only) != 32 or not re.fullmatch(r"[0-9a-f-]+", low_env):
        raise ConfigurationError(
            f"Invalid Copilot Studio Environment ID {environment_id!r}; expected a 32-hex/36-char GUID."
        )
    if any(ch.isspace() or ch in "/?#" for ch in schema_clean):
        raise ConfigurationError(
            f"Invalid Copilot Studio Agent Schema Name {agent_schema!r}."
        )
    env_host_prefix = f"{hex_only[:-2]}.{hex_only[-2:]}"
    pp_suffix = _powerplatform_env_suffix_for_authority(authority_host)
    auth_seg = "authenticated" if authenticated else "unauthenticated"
    return (
        f"https://{env_host_prefix}.{pp_suffix}/copilotstudio/"
        f"dataverse-backed/{auth_seg}/bots/{schema_clean}/conversations?api-version={api_version}"
    )


@dataclass(frozen=True)
class CopilotAgentPreset:
    """Named Microsoft Copilot or LLM agent preset for multi-agent workflows."""

    name: str
    provider: str = "m365_copilot"
    model: str | None = None
    base_url: str | None = None
    token_endpoint: str | None = field(default=None, repr=False)
    directline_secret: str | None = field(default=None, repr=False)
    bearer_token: str | None = field(default=None, repr=False)
    workspace: str | None = None
    web_grounding: bool | None = None
    auth_mode: str | None = None
    tenant_id: str | None = None
    client_id: str | None = None
    client_secret: str | None = field(default=None, repr=False)
    client_cert_path: str | None = None
    account: str | None = None
    oauth_scope: str | None = None
    authority_host: str | None = None
    d2e_url: str | None = None
    environment_id: str | None = None
    agent_schema: str | None = None
    directline_user_id: str | None = None


@dataclass(frozen=True)
class LocalLLMConfig:
    """Resolved AI analyst configuration for local LLMs and Microsoft Copilot agents."""

    provider: str = "ollama"
    base_url: str = DEFAULT_OLLAMA_BASE_URL
    model: str | None = None
    api_key: str | None = field(default=None, repr=False)
    timeout: float = 120.0
    verify_ssl: bool | str = True
    temperature: float = 0.2
    max_tokens: int | None = None
    # Microsoft Copilot & Security Copilot settings
    ms_auth_mode: str = "token"
    ms_bearer_token: str | None = field(default=None, repr=False)
    ms_graph_base_url: str = DEFAULT_M365_COPILOT_GRAPH_URL
    ms_web_grounding: bool = True
    ms_directline_url: str = DEFAULT_COPILOT_DIRECTLINE_URL
    ms_token_endpoint: str | None = field(default=None, repr=False)
    ms_directline_secret: str | None = field(default=None, repr=False)
    ms_security_workspace: str = "default"
    ms_security_poll_interval: float = 2.0
    ms_tenant_id: str = ""
    ms_client_id: str = ""
    ms_client_secret: str | None = field(default=None, repr=False)
    ms_client_cert_path: str | None = None
    ms_client_cert_password: str | None = field(default=None, repr=False)
    ms_account: str | None = None
    ms_oauth_scope: str | None = None
    ms_authority_host: str = DEFAULT_MS_AUTHORITY_HOST
    ms_d2e_url: str | None = None
    ms_environment_id: str | None = None
    ms_agent_schema: str | None = None
    ms_directline_user_id: str | None = None
    agent_presets: tuple[CopilotAgentPreset, ...] = ()
    visible_providers: tuple[str, ...] = ()


@dataclass(frozen=True)
class OSINTConfig:
    """Resolved free passive OSINT enrichment configuration (secrets hidden from repr)."""

    enabled: bool = True
    timeout: float = 8.0
    verify_ssl: bool | str = True
    vt_api_key: str | None = field(default=None, repr=False)
    abuseipdb_api_key: str | None = field(default=None, repr=False)
    abusech_api_key: str | None = field(default=None, repr=False)
    otx_api_key: str | None = field(default=None, repr=False)
    urlscan_api_key: str | None = field(default=None, repr=False)
    greynoise_api_key: str | None = field(default=None, repr=False)

    def configured_key_count(self) -> int:
        """Return count of configured optional free-tier OSINT API keys."""
        return sum(
            1
            for val in (
                self.vt_api_key,
                self.abuseipdb_api_key,
                self.abusech_api_key,
                self.otx_api_key,
                self.urlscan_api_key,
                self.greynoise_api_key,
            )
            if val
        )


@dataclass(frozen=True)
class SecretStoreConfig:
    """Resolved secret manager / PAM configuration (secret fields excluded from repr)."""

    provider: str = "none"
    verify_ssl: bool | str = True
    timeout: float = 15.0
    secret_map: dict[str, str] = field(default_factory=dict)

    # Thycotic / Delinea Secret Server
    tss_base_url: str = ""
    tss_auth_mode: str = "password"
    tss_username: str | None = None
    tss_password: str | None = field(default=None, repr=False)
    tss_domain: str | None = None
    tss_client_id: str | None = None
    tss_client_secret: str | None = field(default=None, repr=False)
    tss_access_token: str | None = field(default=None, repr=False)
    tss_platform_url: str = ""
    tss_folder_id: str | None = None
    tss_api_version: str = "v1"
    tss_auto_comment: str | None = None

    # HashiCorp Vault (KV v2)
    vault_addr: str = ""
    vault_auth_mode: str = "token"
    vault_token: str | None = field(default=None, repr=False)
    vault_role_id: str | None = None
    vault_secret_id: str | None = field(default=None, repr=False)
    vault_auth_mount: str = "approle"
    vault_kv_mount: str = "secret"
    vault_namespace: str | None = None
    vault_prefix: str | None = None

    # 1Password Connect Server
    op_connect_url: str = ""
    op_connect_token: str | None = field(default=None, repr=False)
    op_vault_id: str | None = None

    # Bitwarden (bw serve)
    bw_serve_url: str = "http://127.0.0.1:8087"
    bw_master_password: str | None = field(default=None, repr=False)
    bw_folder_id: str | None = None
    bw_collection_id: str | None = None
    bw_organization_id: str | None = None

    # Akeyless Vault
    akeyless_api_url: str = "https://api.akeyless.io"
    akeyless_auth_mode: str = "access_key"
    akeyless_access_id: str | None = None
    akeyless_access_key: str | None = field(default=None, repr=False)
    akeyless_token: str | None = field(default=None, repr=False)
    akeyless_prefix: str | None = None

    @property
    def enabled(self) -> bool:
        """Return True when an active secret store provider is selected."""
        return self.provider.strip().lower() not in ("", "none")

    @property
    def is_enabled(self) -> bool:
        """Return True when an active secret store provider is selected."""
        return self.enabled

    @property
    def vault_mount(self) -> str:
        """Compatibility alias for ``vault_kv_mount``."""
        return self.vault_kv_mount

    @property
    def vault_path_prefix(self) -> str:
        """Compatibility alias for ``vault_prefix``."""
        return self.vault_prefix or ""

    @property
    def bw_api_url(self) -> str:
        """Compatibility alias for ``bw_serve_url``."""
        return self.bw_serve_url


@dataclass(frozen=True)
class PivotPayload:
    """Typed cross-workbench pivot message passed across SOC workbenches."""

    source_tab: str = ""
    target_tab: str = ""
    tenant_id: str | None = None
    site_id: str | None = None
    site_name: str | None = None
    tier: str | None = None
    entity: str | None = None
    entity_type: str | None = None
    src_ip: str | None = None
    dest_ip: str | None = None
    sha1: str | None = None
    sha256: str | None = None
    hostname: str | None = None
    username: str | None = None
    orig_sid: str | None = None
    earliest: str | None = None
    latest: str | None = None
    spl_query: str | None = None
    auto_run: bool = False
    es_finding: dict[str, Any] | None = None
    s1_threat: dict[str, Any] | None = None
    rf_enrichment: dict[str, Any] | None = None
    summary: str | None = None

    def primary_ioc(self) -> tuple[str, str] | None:
        """Return the highest-priority ``(entity_type, value)`` tuple for RF/Research pivots."""
        if self.entity and self.entity.strip() and self.entity.strip() != "-":
            return (self.entity_type or "auto", self.entity.strip())
        for kind, val in (
            ("hash", self.sha256),
            ("hash", self.sha1),
            ("ip", self.src_ip),
            ("ip", self.dest_ip),
            ("host", self.hostname),
            ("user", self.username),
        ):
            if val and val.strip() and val.strip() != "-":
                return (kind, val.strip())
        return None


def _extract_scalar_tenant(val: Any) -> str | None:
    if isinstance(val, bool) or val is None:
        return None
    if isinstance(val, (list, tuple)):
        for item in val:
            extracted = _extract_scalar_tenant(item)
            if extracted is not None:
                return extracted
        return None
    if isinstance(val, (dict, set)):
        return None
    cleaned = str(val).strip()
    return cleaned if cleaned else None


@dataclass(frozen=True)
class SplunkESTenantConfig:
    """Resolved Splunk ES tenant extraction and custom-field configuration."""

    tenant_field: str = "tenant_id"
    tenant_aliases: tuple[str, ...] = ("org_id", "client_code", "customer_id")
    custom_fields: tuple[str, ...] = ()

    @property
    def all_tenant_keys(self) -> tuple[str, ...]:
        """Ordered candidate field names starting with ``tenant_field``."""
        seen: set[str] = {self.tenant_field.casefold()}
        keys: list[str] = [self.tenant_field]
        for alias in self.tenant_aliases:
            low = alias.casefold()
            if low not in seen:
                seen.add(low)
                keys.append(alias)
        return tuple(keys)

    def extract_tenant(self, record: Mapping[str, Any]) -> str | None:
        """Extract tenant identifier case-insensitively across primary field and aliases."""
        containers: list[Mapping[str, Any]] = [record]
        for nested_key in ("fields", "event"):
            nested = record.get(nested_key)
            if isinstance(nested, Mapping):
                containers.append(nested)

        for candidate_key in self.all_tenant_keys:
            target = candidate_key.casefold()
            for container in containers:
                if candidate_key in container:
                    val = _extract_scalar_tenant(container[candidate_key])
                    if val is not None:
                        return val
                for rec_k, rec_v in container.items():
                    if isinstance(rec_k, str) and rec_k.casefold() == target:
                        val = _extract_scalar_tenant(rec_v)
                        if val is not None:
                            return val
        return None


DEFAULT_S1_TIER_RULES: tuple[tuple[str, str], ...] = (
    ("MDR", r"(?i)^mdr[-_]?([a-z0-9]+)"),
    ("MSSP", r"(?i)^mssp[-_]?([a-z0-9]+)"),
)
_COMPILED_DEFAULT_S1_TIER_RULES: tuple[tuple[str, re.Pattern[str]], ...] = tuple(
    (tier, re.compile(pattern)) for tier, pattern in DEFAULT_S1_TIER_RULES
)


@dataclass(frozen=True)
class S1TierConfig:
    """Resolved SentinelOne site tier classification and site-to-tenant mapping."""

    rules: tuple[tuple[str, re.Pattern[str]], ...] = _COMPILED_DEFAULT_S1_TIER_RULES
    site_tenant_map: dict[str, str] = field(default_factory=dict)
    default_tier: str = "Other"

    def classify_site(
        self,
        site_name: str,
        site_id: str | None = None,
    ) -> tuple[str, str | None, str | None]:
        """Classify ``site_name`` into ``(tier, site_code, tenant_id)``."""
        cleaned_name = site_name.strip()
        tier = self.default_tier
        site_code: str | None = None

        for rule_tier, pattern in self.rules:
            match = pattern.search(cleaned_name)
            if match is not None:
                tier = rule_tier
                if match.lastindex and match.lastindex >= 1:
                    raw_code = match.group(1)
                    if isinstance(raw_code, str) and raw_code.strip():
                        site_code = raw_code.strip()
                break

        lowered_map = {k.casefold(): v for k, v in self.site_tenant_map.items()}
        mapped_tenant: str | None = None
        candidates: list[str] = []
        if cleaned_name:
            candidates.append(cleaned_name)
        if site_id and site_id.strip():
            candidates.append(site_id.strip())
        if site_code:
            candidates.append(site_code)

        for cand in candidates:
            if cand in self.site_tenant_map:
                mapped_tenant = self.site_tenant_map[cand]
                break
            low = cand.casefold()
            if low in lowered_map:
                mapped_tenant = lowered_map[low]
                break

        tenant_id = mapped_tenant if mapped_tenant is not None else site_code
        return tier, site_code, tenant_id


def _clean_optional_str(value: str | None) -> str | None:
    """Strip whitespace from optional strings and normalize empty strings to None."""
    if value is None:
        return None
    stripped = value.strip()
    return stripped if stripped else None


LLM_MODEL_SENTINELS: frozenset[str] = frozenset(
    {"default", "models/default", "auto", "none", "null"}
)


def normalize_llm_model_name(value: Any) -> str | None:
    """Normalize an optional LLM model name, treating sentinel placeholders as unset."""
    if value is None:
        return None
    cleaned = str(value).strip()
    if not cleaned or cleaned.lower() in LLM_MODEL_SENTINELS:
        return None
    return cleaned

@dataclass(frozen=True)
class RFTokenInstance:
    """Named Recorded Future API token configuration."""

    instance_id: str
    label: str
    api_token: str = field(repr=False)
    base_url: str = "https://api.recordedfuture.com"
    enabled: bool = True
    is_primary: bool = False


@dataclass(frozen=True)
class SentinelOneInstance:
    """Named SentinelOne console configuration."""

    instance_id: str
    label: str
    config: SentinelOneConfig
    enabled: bool = True
    is_primary: bool = False


@dataclass(frozen=True)
class SplunkInstance:
    """Named Splunk / Splunk ES instance configuration."""

    instance_id: str
    label: str
    config: SplunkConfig
    enabled: bool = True
    is_primary: bool = False
