"""Setting specifications, aliases, categories, and profile-name helpers."""

from __future__ import annotations

import logging
import re
import threading
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from soclens.core_config.crypto import ENCRYPTED_SETTINGS_SCHEMA_VERSION

logger = logging.getLogger("soclens.core_config.settings")
_STORE_LOCK = threading.RLock()
_SESSION_LOCK = threading.RLock()
_SESSION_OVERRIDES: dict[str, str | None] = {}
_VAULT_HYDRATED_KEYS: set[str] = set()

APP_CONFIG_DIR_NAME = "soclens"
SETTINGS_FILENAME = "settings.json"
SETTINGS_SCHEMA_VERSION = ENCRYPTED_SETTINGS_SCHEMA_VERSION
DEFAULT_PROFILE = "default"

_PROFILE_NAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_TRUTHY_VALUES: frozenset[str] = frozenset({"1", "true", "yes", "on"})
_FALSY_VALUES: frozenset[str] = frozenset({"0", "false", "no", "off"})

# Test hook allowing pytest fixtures to redirect default user settings cleanly even
# when os.environ is cleared by patch.dict(os.environ, {}, clear=True).
_DEFAULT_SETTINGS_PATH_OVERRIDE: Path | None = None


@dataclass(frozen=True)
class SettingSpec:
    """Metadata describing a configurable user setting and its env var aliases."""

    key: str
    category: str
    label: str
    env_vars: tuple[str, ...]
    secret: bool = False
    value_type: str = "str"
    default: str | None = None
    mask_url_credentials: bool = False
    description: str = ""
    choices: tuple[str, ...] = ()


SUPPORTED_SECRET_PROVIDERS: tuple[str, ...] = (
    "none",
    "secret_server",
    "hashicorp_vault",
    "onepassword_connect",
    "bitwarden",
    "akeyless",
)
TSS_AUTH_MODES: tuple[str, ...] = ("password", "platform", "token")
VAULT_AUTH_MODES: tuple[str, ...] = ("token", "approle")
AKEYLESS_AUTH_MODES: tuple[str, ...] = ("access_key", "token")
MS_COPILOT_AUTH_MODES: tuple[str, ...] = (
    "token",
    "az_cli",
    "pac_cli",
    "entra_interactive",
    "entra_device_code",
    "entra_client_credentials",
)
LLM_PROVIDER_CHOICES: tuple[str, ...] = (
    "ollama",
    "openai",
    "gemini",
    "m365_copilot",
    "copilot_studio",
    "copilot_directline",
    "security_copilot",
)
SECRET_MANAGED_SETTING_KEYS: tuple[str, ...] = (
    "rf_api_token",
    "rf_sandbox_token",
    "rf_asi_api_key",
    "rf_pfi_token",
    "rf_riskrecon_token",
    "splunk_token",
    "splunk_username",
    "splunk_password",
    "s1_api_token",
    "rf_llm_api_key",
    "gemini_api_key",
    "ms_copilot_bearer_token",
    "ms_copilot_token_endpoint",
    "ms_copilot_directline_secret",
)
DB_SECRET_MANAGED_SETTING_KEYS: tuple[str, ...] = (
    "db_password",
    "db_dsn",
)
COPILOT_SECRET_MANAGED_SETTING_KEYS: tuple[str, ...] = (
    "ms_copilot_client_secret",
)
DB_BACKEND_CHOICES: tuple[str, ...] = (
    "sqlite",
    "postgres",
    "mysql",
    "custom",
)
DB_SSL_MODE_CHOICES: tuple[str, ...] = (
    "disable",
    "allow",
    "prefer",
    "require",
    "verify-ca",
    "verify-full",
)


SETTING_CATEGORIES: tuple[tuple[str, str], ...] = (
    ("recorded_future", "Recorded Future API"),
    ("splunk", "Splunk & Splunk ES"),
    ("sentinelone", "SentinelOne EDR"),
    ("network", "Network, SSL & Proxy"),
    ("workspace", "Workspace & Tool Defaults"),
    ("secret_manager", "Secret Manager (PAM / Vault)"),
    ("osint", "OSINT Enrichment APIs"),
    ("ai", "AI & LLM Settings"),
    ("database", "Database & Storage"),
)


SETTING_SPECS: tuple[SettingSpec, ...] = (
    SettingSpec(
        key='rf_api_token',  category='recorded_future',  label='RF Core API Token',
        env_vars=('RF_API_TOKEN', 'RECORDED_FUTURE_API_KEY'),  secret=True,
        description='Primary Recorded Future API token (X-RFToken).',
    ),
    SettingSpec(
        key='rf_sandbox_token',  category='recorded_future',  label='RF Sandbox Token',
        env_vars=('RF_SANDBOX_TOKEN',),  secret=True,
        description='Optional Recorded Future Sandbox token (falls back to Core token).',
    ),
    SettingSpec(
        key='rf_asi_api_key',  category='recorded_future',  label='RF ASI / SecurityTrails API Key',
        env_vars=('RF_ASI_API_KEY', 'SECURITYTRAILS_API_KEY'),  secret=True,
        description='Optional Attack Surface Intelligence API key.',
    ),
    SettingSpec(
        key='rf_pfi_token',  category='recorded_future',  label='RF Payment Fraud (PFI) Token',
        env_vars=('RF_PFI_TOKEN',),  secret=True,
        description='Optional Payment Fraud Intelligence token (falls back to Core token).',
    ),
    SettingSpec(
        key='rf_riskrecon_token',  category='recorded_future',  label='RF RiskRecon API Token',
        env_vars=('RF_RISKRECON_TOKEN', 'RISKRECON_API_TOKEN'),  secret=True,
        description='Optional RiskRecon third-party posture API bearer token.',
    ),
    SettingSpec(
        key='rf_base_url',  category='recorded_future',  label='RF Core Base URL',
        env_vars=('RF_BASE_URL',),  value_type='url',  default='https://api.recordedfuture.com',
        description='Base URL for Recorded Future Core REST APIs.',
    ),
    SettingSpec(
        key='rf_sandbox_base_url',  category='recorded_future',  label='RF Sandbox Base URL',
        env_vars=('RF_SANDBOX_BASE_URL',),  value_type='url',
        default='https://sandbox.recordedfuture.com/api/v0',
        description='Base URL for Recorded Future Sandbox v0 API.',
    ),
    SettingSpec(
        key='rf_asi_base_url',  category='recorded_future',  label='RF ASI Base URL',
        env_vars=('RF_ASI_BASE_URL',),  value_type='url',  default='https://api.securitytrails.com/v2',
        description='Base URL for Attack Surface Intelligence API.',
    ),
    SettingSpec(
        key='rf_pfi_base_url',  category='recorded_future',  label='RF PFI Base URL',
        env_vars=('RF_PFI_BASE_URL',),  value_type='url',  default='https://pfi.regemini.com/api/v1',
        description='Base URL for Payment Fraud Intelligence API.',
    ),
    SettingSpec(
        key='rf_riskrecon_base_url',  category='recorded_future',  label='RF RiskRecon Base URL',
        env_vars=('RF_RISKRECON_BASE_URL',),  value_type='url',  default='https://api.riskrecon.com/v1',
        description='Base URL for RiskRecon API.',
    ),
    SettingSpec(
        key='rf_additional_tokens',  category='recorded_future',  label='Additional RF Tokens',
        env_vars=('RF_ADDITIONAL_TOKENS',),  secret=True,
        description='Optional JSON array of additional Recorded Future token profiles for multi-org queue sync.',
    ),
    SettingSpec(
        key='splunk_host',  category='splunk',  label='Splunk Management Host',  env_vars=('SPLUNK_HOST',),
        value_type='host_url',  default='https://127.0.0.1:8089',
        description='Splunk management API URL (default port 8089).',
    ),
    SettingSpec(
        key='splunk_token',  category='splunk',  label='Splunk Bearer Token',  env_vars=('SPLUNK_TOKEN',),
        secret=True,  description='Preferred Splunk REST authentication token.',
    ),
    SettingSpec(
        key='splunk_username',  category='splunk',  label='Splunk Username',
        env_vars=('SPLUNK_USERNAME',),  description='Splunk username (used when Bearer token is not set).',
    ),
    SettingSpec(
        key='splunk_password',  category='splunk',  label='Splunk Password',
        env_vars=('SPLUNK_PASSWORD',),  secret=True,
        description='Splunk password paired with Splunk Username.',
    ),
    SettingSpec(
        key='splunk_app',  category='splunk',  label='Splunk App Namespace',  env_vars=('SPLUNK_APP',),
        default='SplunkEnterpriseSecuritySuite',
        description='Target Splunk app context for saved searches.',
    ),
    SettingSpec(
        key='splunk_verify_ssl',  category='splunk',  label='Splunk SSL Verification',
        env_vars=('SPLUNK_VERIFY_SSL',),  value_type='ssl_verify',  default='false',
        description='true, false, or path to a custom CA bundle PEM file.',
    ),
    SettingSpec(
        key='splunk_es_tenant_field',  category='splunk',  label='Splunk ES Tenant Field',
        env_vars=('SPLUNK_ES_TENANT_FIELD',),  default='tenant_id',
        description='Primary field name for tenant extraction on ES notables (inherits soclens_tenant_field).',
    ),
    SettingSpec(
        key='splunk_es_tenant_aliases',  category='splunk',  label='Splunk ES Tenant Aliases',
        env_vars=('SPLUNK_ES_TENANT_ALIASES',),  default='org_id,client_code,customer_id',
        description='Fallback tenant field aliases (CSV or JSON list) checked case-insensitively.',
    ),
    SettingSpec(
        key='splunk_es_custom_fields',  category='splunk',  label='Splunk ES Custom Fields',
        env_vars=('SPLUNK_ES_CUSTOM_FIELDS',),
        description='Optional CSV or JSON list of pinned custom ES notable fields.',
    ),
    SettingSpec(
        key='splunk_es_saved_views',  category='splunk',  label='Splunk ES Saved Views',
        env_vars=('SPLUNK_ES_SAVED_VIEWS',),
        description='Single-line JSON array or object storing custom Splunk ES queue views.',
    ),
    SettingSpec(
        key='splunk_instances',  category='splunk',  label='Additional Splunk Instances',
        env_vars=('SPLUNK_INSTANCES',),  secret=True,
        description='Optional JSON array of additional Splunk / Splunk ES instances for multi-instance queue sync.',
    ),
    SettingSpec(
        key='s1_console_url',  category='sentinelone',  label='SentinelOne Console URL',
        env_vars=('S1_CONSOLE_URL', 'SENTINELONE_URL'),  value_type='host_url',
        description='SentinelOne management console URL (e.g. https://tenant.sentinelone.net).',
    ),
    SettingSpec(
        key='s1_api_token',  category='sentinelone',  label='SentinelOne API Token',
        env_vars=('S1_API_TOKEN', 'SENTINELONE_API_TOKEN'),  secret=True,
        description='SentinelOne Management API v2.1 API token.',
    ),
    SettingSpec(
        key='s1_account_id',  category='sentinelone',  label='SentinelOne Account ID',
        env_vars=('S1_ACCOUNT_ID',),  description='Optional default SentinelOne account ID filter.',
    ),
    SettingSpec(
        key='s1_site_id',  category='sentinelone',  label='SentinelOne Site ID',  env_vars=('S1_SITE_ID',),
        description='Optional default SentinelOne site ID filter.',
    ),
    SettingSpec(
        key='s1_verify_ssl',  category='sentinelone',  label='SentinelOne SSL Verification',
        env_vars=('S1_VERIFY_SSL',),  value_type='ssl_verify',
        description='true, false, CA bundle path, or leave blank to inherit RF SSL setting.',
    ),
    SettingSpec(
        key='s1_timeout',  category='sentinelone',  label='SentinelOne Timeout (sec)',
        env_vars=('S1_TIMEOUT',),  value_type='float',  default='30.0',
        description='Request timeout in seconds for SentinelOne API calls.',
    ),
    SettingSpec(
        key='s1_tier_rules',  category='sentinelone',  label='SentinelOne Site Tier Rules',
        env_vars=('S1_TIER_RULES',),
        description='Optional single-line JSON mapping/list of tier regex rules (default MDR-*, MSSP-*).',
    ),
    SettingSpec(
        key='s1_site_tenant_map',  category='sentinelone',  label='SentinelOne Site-Tenant Map',
        env_vars=('S1_SITE_TENANT_MAP',),
        description='Optional single-line JSON mapping of site name/code/ID to tenant_id.',
    ),
    SettingSpec(
        key='s1_instances',  category='sentinelone',  label='Additional SentinelOne Instances',
        env_vars=('S1_INSTANCES',),  secret=True,
        description='Optional JSON array of additional SentinelOne consoles for multi-instance queue sync.',
    ),
    SettingSpec(
        key='rf_verify_ssl',  category='network',  label='RF & Web SSL Verification',
        env_vars=('RF_VERIFY_SSL', 'RF_INSECURE_SSL', 'SOCLENS_INSECURE_SSL'),  value_type='ssl_verify',
        default='true',  description='true (verify certificates), false (insecure proxy mode), or CA path.',
    ),
    SettingSpec(
        key='rf_ca_bundle',  category='network',  label='Custom CA Bundle Path',
        env_vars=('RF_CA_BUNDLE',),  value_type='path',
        description='Path to PEM CA certificate bundle for corporate SSL inspection.',
    ),
    SettingSpec(
        key='tls_min_version',  category='network',  label='Minimum TLS Version',
        env_vars=('SOCLENS_TLS_MIN_VERSION',),  choices=('1.3', '1.2'),  default='1.3',
        description='Minimum TLS protocol version for outbound HTTPS and database TLS connections (default 1.3; set 1.2 only for legacy appliances).',
    ),
    SettingSpec(
        key='https_proxy',  category='network',  label='HTTPS Proxy URL',
        env_vars=('HTTPS_PROXY', 'https_proxy'),  value_type='url',  mask_url_credentials=True,
        description='HTTPS proxy URL (e.g. http://proxy.corp:8080).',
    ),
    SettingSpec(
        key='http_proxy',  category='network',  label='HTTP Proxy URL',
        env_vars=('HTTP_PROXY', 'http_proxy'),  value_type='url',  mask_url_credentials=True,
        description='HTTP proxy URL (e.g. http://proxy.corp:8080).',
    ),
    SettingSpec(
        key='no_proxy',  category='network',  label='No-Proxy Hosts / CIDRs',
        env_vars=('NO_PROXY', 'no_proxy'),
        description='Comma-separated hosts/domains bypassing proxy (e.g. localhost,127.0.0.1).',
    ),
    SettingSpec(
        key='soclens_timezone',  category='workspace',  label='Display Timezone',
        env_vars=('SOCLENS_TIMEZONE',),  default='America/New_York',
        description="Display timezone for topbar clock, alerts, chats, and logs (default: America/New_York / ET). Supports IANA zones, 'local', or offsets (e.g. UTC-05:00).",
    ),
    SettingSpec(
        key='soclens_home',  category='workspace',  label='SOC Workspace Directory',
        env_vars=('SOCLENS_HOME',),  value_type='path',
        description='Default workspace directory for caches, state, and logs (blank = CWD).',
    ),
    SettingSpec(
        key='soclens_default_table_fields',  category='workspace',  label='Sigma Default Table Fields',
        env_vars=('SOCLENS_DEFAULT_TABLE_FIELDS',),
        description='Default Splunk | table fields injected during Sigma conversion.',
    ),
    SettingSpec(
        key='soclens_default_suppress_fields',  category='workspace',
        label='Sigma Default Suppress Fields',  env_vars=('SOCLENS_DEFAULT_SUPPRESS_FIELDS',),
        description='Default alert.suppress.fields for Splunk ES saved searches.',
    ),
    SettingSpec(
        key='soclens_tenant_field',  category='workspace',  label='Sigma Tenant Field',
        env_vars=('SOCLENS_TENANT_FIELD',),
        description='Optional tenant field appended to Splunk Sigma output/suppress fields.',
    ),
    SettingSpec(
        key='rf_logo_overrides_file',  category='workspace',  label='Logo Overrides JSON File',
        env_vars=('RF_LOGO_OVERRIDES_FILE',),  value_type='path',
        description='Path to optional brand logo domain/URL override JSON file.',
    ),
    SettingSpec(
        key='rf_ignored_hashes_file',  category='workspace',  label='Ignored Hashes File',
        env_vars=('RF_IGNORED_HASHES_FILE',),  value_type='path',
        description='Path to ignored logo hashes text file.',
    ),
    SettingSpec(
        key='rf_ignored_hashes',  category='workspace',  label='Ignored Hashes (CSV)',
        env_vars=('RF_IGNORED_HASHES',),
        description='Comma-separated SHA-256 logo hashes to ignore during sync.',
    ),
    SettingSpec(
        key='soclens_auto_approve',  category='workspace',  label='Auto-Approve CLI Writes',
        env_vars=('SOCLENS_AUTO_APPROVE',),  value_type='bool',  default='false',
        description='Permit non-interactive CLI mutations without --yes (true/false).',
    ),
    SettingSpec(
        key='rf_llm_provider',  category='ai',  label='Default AI Provider',
        env_vars=('RF_LLM_PROVIDER',),  default='',  choices=LLM_PROVIDER_CHOICES,
        description='Default AI provider for Ask AI, Full Investigate, Background Triage, and CLI (blank = auto from visible providers / ollama).',
    ),
    SettingSpec(
        key='rf_llm_model',  category='ai',  label='Default AI / LLM Model',  env_vars=('RF_LLM_MODEL',),
        default='',
        description='Default model for Ask AI, Full Investigate, Background Triage, and AI Analyst (e.g. gemini-2.5-flash, llama3.2, gpt-4o-mini). Gemini defaults to gemini-2.5-flash when blank.',
    ),
    SettingSpec(
        key='rf_llm_base_url',  category='ai',  label='Custom LLM Base URL',
        env_vars=('RF_LLM_BASE_URL',),  value_type='url',  default='',
        description='Optional custom base URL for Ollama, OpenAI-compatible, or Gemini API endpoints.',
    ),
    SettingSpec(
        key='rf_llm_api_key',  category='ai',  label='Local LLM API Key',  env_vars=('RF_LLM_API_KEY',),
        secret=True,  description='Optional API key for OpenAI-compatible local LLM endpoints.',
    ),
    SettingSpec(
        key='rf_llm_verify_ssl',  category='ai',  label='AI / LLM SSL Verification',
        env_vars=('RF_LLM_VERIFY_SSL', 'SOCLENS_LLM_VERIFY_SSL'),  value_type='ssl_verify',
        description='true, false, CA bundle path, or leave blank to inherit global RF/Web SSL setting.',
    ),
    SettingSpec(
        key='gemini_api_key',  category='ai',  label='Google Gemini API Key',
        env_vars=('GEMINI_API_KEY', 'GOOGLE_API_KEY', 'SOCLENS_GEMINI_API_KEY'),  secret=True,
        description='Google AI Studio / Gemini Developer API key (sent via x-goog-api-key header).',
    ),
    SettingSpec(
        key='llm_visible_providers',  category='ai',  label='Visible AI Analyst Providers',
        env_vars=('SOCLENS_LLM_VISIBLE_PROVIDERS',),  default='',
        description='Comma-separated AI providers to show in the AI Analyst tab (blank = all; e.g. copilot_directline).',
    ),
    SettingSpec(
        key='ms_copilot_auth_mode',  category='ai',  label='MS Copilot Auth Mode',
        env_vars=('SOCLENS_MS_COPILOT_AUTH_MODE',),  default='token',  choices=MS_COPILOT_AUTH_MODES,
        description='Microsoft Auth mode for Copilot Studio Direct (D2E), Direct Line SSO, M365 Copilot, and Security Copilot: token, az_cli, pac_cli, entra_interactive (browser PKCE), entra_device_code, or entra_client_credentials.',
    ),
    SettingSpec(
        key='ms_copilot_tenant_id',  category='ai',  label='MS Entra ID Tenant ID',
        env_vars=('SOCLENS_MS_COPILOT_TENANT_ID', 'AZURE_TENANT_ID'),  default='',
        description="Microsoft Entra ID Tenant GUID or domain (e.g. contoso.onmicrosoft.com, or blank/'organizations' for multi-tenant).",
    ),
    SettingSpec(
        key='ms_copilot_client_id',  category='ai',  label='MS Entra ID App (Client) ID',
        env_vars=('SOCLENS_MS_COPILOT_CLIENT_ID', 'AZURE_CLIENT_ID'),
        description='Microsoft Entra ID App Registration Client ID (grant Power Platform API CopilotStudio.Copilots.Invoke or Graph permissions).',
    ),
    SettingSpec(
        key='ms_copilot_client_secret',  category='ai',  label='MS Entra ID Client Secret',
        env_vars=('SOCLENS_MS_COPILOT_CLIENT_SECRET', 'AZURE_CLIENT_SECRET'),  secret=True,
        description='Optional Entra ID Client Secret (required for entra_client_credentials unless using a client certificate; leave blank for public-client PKCE / Device Code).',
    ),
    SettingSpec(
        key='ms_copilot_client_cert_path',  category='ai',  label='MS Entra Client Cert (PEM Path)',
        env_vars=('SOCLENS_MS_COPILOT_CLIENT_CERT_PATH', 'AZURE_CLIENT_CERTIFICATE_PATH'),
        value_type='path',
        description='Optional path to a PEM X.509 certificate + private key for Entra ID Service Principal certificate auth (replaces static client secret).',
    ),
    SettingSpec(
        key='ms_copilot_client_cert_password',  category='ai',  label='MS Entra Client Cert Password',
        env_vars=('SOCLENS_MS_COPILOT_CLIENT_CERT_PASSWORD', 'AZURE_CLIENT_CERTIFICATE_PASSWORD'),  secret=True,
        description='Optional passphrase for decrypting a password-protected PKCS#8 PEM private key in ms_copilot_client_cert_path.',
    ),
    SettingSpec(
        key='ms_copilot_account',  category='ai',  label='Preferred MS Entra Account (UPN)',
        env_vars=('SOCLENS_MS_COPILOT_ACCOUNT',),
        description='Optional Microsoft Entra UPN / email login hint and preferred cached account when multiple M365 accounts are signed in.',
    ),
    SettingSpec(
        key='ms_copilot_oauth_scope',  category='ai',  label='MS Entra ID OAuth Scope',
        env_vars=('SOCLENS_MS_COPILOT_OAUTH_SCOPE',),
        description='Optional custom Entra OAuth2 scope (blank = auto per provider, e.g. https://api.powerplatform.com/CopilotStudio.Copilots.Invoke or api://<app-id>/access_as_user).',
    ),
    SettingSpec(
        key='ms_copilot_authority_host',  category='ai',  label='MS Entra Authority Host',
        env_vars=('SOCLENS_MS_COPILOT_AUTHORITY_HOST',),  value_type='url',
        default='https://login.microsoftonline.com',
        description='Microsoft Entra ID login authority (use https://login.microsoftonline.us for GCC-High / DoD).',
    ),
    SettingSpec(
        key='ms_copilot_bearer_token',  category='ai',  label='MS Copilot / Graph Bearer Token',
        env_vars=('SOCLENS_MS_COPILOT_TOKEN', 'MS_COPILOT_BEARER_TOKEN'),  secret=True,
        description="Optional manual Microsoft Bearer token (used when MS Copilot Auth Mode is 'token').",
    ),
    SettingSpec(
        key='ms_copilot_graph_base_url',  category='ai',  label='MS Graph Base URL',
        env_vars=('SOCLENS_MS_COPILOT_GRAPH_URL',),  value_type='url',
        default='https://graph.microsoft.com/beta',
        description='Microsoft Graph beta endpoint (use https://graph.microsoft.us/beta for GCC-High/DoD).',
    ),
    SettingSpec(
        key='ms_copilot_web_grounding',  category='ai',  label='M365 Copilot Web Grounding',
        env_vars=('SOCLENS_MS_COPILOT_WEB_GROUNDING',),  value_type='bool',  default='true',
        description='Enable web search grounding on M365 Copilot Chat turns (true/false).',
    ),
    SettingSpec(
        key='ms_copilot_d2e_url',  category='ai',  label='Copilot Studio Direct (D2E) URL',
        env_vars=('SOCLENS_MS_COPILOT_D2E_URL',),  value_type='url',
        description="Copilot Studio Direct-to-Engine Connection String URL (Channels -> Native/Mobile App -> Connection String; supports 'Authenticate with Microsoft').",
    ),
    SettingSpec(
        key='ms_copilot_environment_id',  category='ai',  label='Copilot Studio Environment ID',
        env_vars=('SOCLENS_MS_COPILOT_ENVIRONMENT_ID',),
        description='Power Platform Environment GUID (Settings -> Advanced -> Metadata) used with Agent Schema to auto-build the Direct-to-Engine URL.',
    ),
    SettingSpec(
        key='ms_copilot_agent_schema',  category='ai',  label='Copilot Studio Agent Schema',
        env_vars=('SOCLENS_MS_COPILOT_AGENT_SCHEMA',),
        description='Copilot Studio Agent Schema Name (Settings -> Advanced -> Metadata, e.g. cr123_socAnalyst) used with Environment ID.',
    ),
    SettingSpec(
        key='ms_copilot_directline_url',  category='ai',  label='Copilot Studio Direct Line URL',
        env_vars=('SOCLENS_MS_COPILOT_DIRECTLINE_URL',),  value_type='url',
        default='https://directline.botframework.com/v3/directline',
        description='Bot Framework Direct Line v3 base URL for Copilot Studio agents.',
    ),
    SettingSpec(
        key='ms_copilot_token_endpoint',  category='ai',  label='Copilot Studio Token Endpoint',
        env_vars=('SOCLENS_MS_COPILOT_TOKEN_ENDPOINT',),  secret=True,
        description='Copilot Studio Mobile/Web Channel Token Endpoint URL (or Direct-to-Engine Connection String URL).',
    ),
    SettingSpec(
        key='ms_copilot_directline_secret',  category='ai',  label='Copilot Studio Direct Line Secret',
        env_vars=('SOCLENS_MS_COPILOT_DIRECTLINE_SECRET',),  secret=True,
        description="Copilot Studio Direct Line channel secret (combine with Microsoft Entra Auth for 'Authenticate manually' OAuthCard SSO).",
    ),
    SettingSpec(
        key='ms_copilot_directline_user_id',  category='ai',  label='Direct Line User ID',
        env_vars=('SOCLENS_MS_COPILOT_DIRECTLINE_USER_ID',),
        description='Optional Direct Line user ID (auto-prefixed with dl_ during OAuth token binding; blank = auto from signed-in Microsoft user or analyst_id).',
    ),
    SettingSpec(
        key='ms_security_copilot_workspace',  category='ai',  label='Security Copilot Workspace ID',
        env_vars=('SOCLENS_MS_SECURITY_COPILOT_WORKSPACE',),  default='default',
        description="Microsoft Security Copilot workspace identifier (usually 'default').",
    ),
    SettingSpec(
        key='ms_security_copilot_poll_interval',  category='ai',
        label='Security Copilot Poll Interval (s)',
        env_vars=('SOCLENS_MS_SECURITY_COPILOT_POLL_INTERVAL',),  value_type='float',  default='2.0',
        description='Polling interval in seconds while waiting for Security Copilot evaluations.',
    ),
    SettingSpec(
        key='ms_copilot_agents_json',  category='ai',  label='MS Copilot Named Agents (JSON)',
        env_vars=('SOCLENS_MS_COPILOT_AGENTS',),
        description='Optional JSON array of named Copilot/LLM agents: [{"name":"SOC Agent","provider":"copilot_directline","token_endpoint":"https://..."}].',
    ),
    SettingSpec(
        key='mock_ai_real_data_isolation',  category='ai',  label='Mock Endpoint AI Isolation Mode',
        env_vars=('SOCLENS_MOCK_AI_REAL_DATA_ISOLATION',),  value_type='bool',  default='false',
        description='Block the AI from reading real historical alerts, IOC sightings, SOC knowledge, or fallback RF credentials while testing Mock RF/S1 endpoints.',
    ),
    SettingSpec(
        key='secret_provider',  category='secret_manager',  label='Secret Manager Provider',
        env_vars=('SOCLENS_SECRET_PROVIDER',),  default='none',  choices=SUPPORTED_SECRET_PROVIDERS,
        description='Active PAM / Secret Manager backend (none, secret_server, hashicorp_vault, onepassword_connect, bitwarden, akeyless).',
    ),
    SettingSpec(
        key='secret_store_verify_ssl',  category='secret_manager',  label='Secret Store SSL Verification',
        env_vars=('SOCLENS_SECRET_STORE_VERIFY_SSL', 'SOCLENS_SECRET_VERIFY_SSL'),
        value_type='ssl_verify',
        description='true, false, CA bundle path, or leave blank to inherit RF SSL setting.',
    ),
    SettingSpec(
        key='secret_store_timeout',  category='secret_manager',  label='Secret Store Timeout (sec)',
        env_vars=('SOCLENS_SECRET_STORE_TIMEOUT', 'SOCLENS_SECRET_TIMEOUT'),  value_type='float',
        default='15.0',  description='HTTP timeout in seconds for secret manager API calls.',
    ),
    SettingSpec(
        key='vault_secret_map',  category='secret_manager',  label='Vault Secret Map (JSON)',
        env_vars=('SOCLENS_VAULT_SECRET_MAP',),
        description='Single-line JSON mapping of SOCLens setting keys to canonical vault references.',
    ),
    SettingSpec(
        key='user_secret_map',  category='secret_manager',  label='User Credential PAM Map (JSON)',
        env_vars=('SOCLENS_USER_SECRET_MAP',),
        description="JSON mapping of personal credential slots (e.g. 'sentinelone:primary', 'splunk:primary:token', 'recorded_future:primary') to PAM refs (supports {analyst_id}).",
    ),
    SettingSpec(
        key='tss_base_url',  category='secret_manager',  label='Secret Server Base URL',
        env_vars=('TSS_BASE_URL', 'SOCLENS_TSS_BASE_URL'),  value_type='url',
        description='Thycotic / Delinea Secret Server base URL.',
    ),
    SettingSpec(
        key='tss_auth_mode',  category='secret_manager',  label='Secret Server Auth Mode',
        env_vars=('TSS_AUTH_MODE', 'SOCLENS_TSS_AUTH_MODE'),  default='password',  choices=TSS_AUTH_MODES,
        description='Secret Server authentication mode: password, platform, or token.',
    ),
    SettingSpec(
        key='tss_username',  category='secret_manager',  label='Secret Server Username',
        env_vars=('TSS_USERNAME', 'SOCLENS_TSS_USERNAME'),
        description='Secret Server username for OAuth2 password grant.',
    ),
    SettingSpec(
        key='tss_password',  category='secret_manager',  label='Secret Server Password',
        env_vars=('TSS_PASSWORD', 'SOCLENS_TSS_PASSWORD'),  secret=True,
        description='Secret Server bootstrap password.',
    ),
    SettingSpec(
        key='tss_domain',  category='secret_manager',  label='Secret Server Domain',
        env_vars=('TSS_DOMAIN', 'SOCLENS_TSS_DOMAIN'),
        description='Optional Active Directory domain for Secret Server authentication.',
    ),
    SettingSpec(
        key='tss_client_id',  category='secret_manager',  label='Secret Server Platform Client ID',
        env_vars=('TSS_CLIENT_ID', 'SOCLENS_TSS_CLIENT_ID'),
        description='Delinea Platform OAuth2 client ID.',
    ),
    SettingSpec(
        key='tss_client_secret',  category='secret_manager',  label='Secret Server Platform Client Secret',
        env_vars=('TSS_CLIENT_SECRET', 'SOCLENS_TSS_CLIENT_SECRET'),  secret=True,
        description='Delinea Platform OAuth2 client secret.',
    ),
    SettingSpec(
        key='tss_access_token',  category='secret_manager',  label='Secret Server Access Token',
        env_vars=('TSS_ACCESS_TOKEN', 'SOCLENS_TSS_ACCESS_TOKEN'),  secret=True,
        description='Pre-issued Secret Server Bearer token.',
    ),
    SettingSpec(
        key='tss_platform_url',  category='secret_manager',  label='Secret Server Platform URL',
        env_vars=('TSS_PLATFORM_URL', 'SOCLENS_TSS_PLATFORM_URL'),  value_type='url',
        description='Delinea Platform identity URL.',
    ),
    SettingSpec(
        key='tss_folder_id',  category='secret_manager',  label='Secret Server Folder ID',
        env_vars=('TSS_FOLDER_ID', 'SOCLENS_TSS_FOLDER_ID'),
        description='Optional Secret Server folder ID filter.',
    ),
    SettingSpec(
        key='vault_addr',  category='secret_manager',  label='HashiCorp Vault Address',
        env_vars=('VAULT_ADDR', 'SOCLENS_VAULT_ADDR'),  value_type='url',
        description='HashiCorp Vault or OpenBao server URL.',
    ),
    SettingSpec(
        key='vault_auth_mode',  category='secret_manager',  label='Vault Auth Mode',
        env_vars=('VAULT_AUTH_MODE', 'SOCLENS_VAULT_AUTH_MODE'),  default='token',
        choices=VAULT_AUTH_MODES,  description='HashiCorp Vault authentication mode: token or approle.',
    ),
    SettingSpec(
        key='vault_token',  category='secret_manager',  label='Vault Token',
        env_vars=('VAULT_TOKEN', 'SOCLENS_VAULT_TOKEN'),  secret=True,
        description='HashiCorp Vault authentication token.',
    ),
    SettingSpec(
        key='vault_role_id',  category='secret_manager',  label='Vault AppRole Role ID',
        env_vars=('VAULT_ROLE_ID', 'SOCLENS_VAULT_ROLE_ID'),
        description='HashiCorp Vault AppRole role_id.',
    ),
    SettingSpec(
        key='vault_secret_id',  category='secret_manager',  label='Vault AppRole Secret ID',
        env_vars=('VAULT_SECRET_ID', 'SOCLENS_VAULT_SECRET_ID'),  secret=True,
        description='HashiCorp Vault AppRole secret_id.',
    ),
    SettingSpec(
        key='vault_auth_mount',  category='secret_manager',  label='Vault AppRole Auth Mount',
        env_vars=('VAULT_AUTH_MOUNT', 'SOCLENS_VAULT_AUTH_MOUNT'),  default='approle',
        description='HashiCorp Vault AppRole auth mount path (default approle).',
    ),
    SettingSpec(
        key='vault_kv_mount',  category='secret_manager',  label='Vault KV v2 Mount',
        env_vars=('VAULT_KV_MOUNT', 'VAULT_MOUNT', 'SOCLENS_VAULT_KV_MOUNT'),  default='secret',
        description='HashiCorp Vault KV v2 secrets engine mount path (default secret).',
    ),
    SettingSpec(
        key='vault_namespace',  category='secret_manager',  label='Vault Namespace',
        env_vars=('VAULT_NAMESPACE', 'SOCLENS_VAULT_NAMESPACE'),
        description='Optional HashiCorp Vault Enterprise namespace header.',
    ),
    SettingSpec(
        key='vault_prefix',  category='secret_manager',  label='Vault Path Prefix',
        env_vars=('VAULT_PREFIX', 'VAULT_PATH_PREFIX', 'SOCLENS_VAULT_PREFIX'),
        description='Optional KV v2 subpath prefix for catalog discovery.',
    ),
    SettingSpec(
        key='op_connect_url',  category='secret_manager',  label='1Password Connect URL',
        env_vars=('OP_CONNECT_HOST', 'OP_CONNECT_URL', 'SOCLENS_OP_CONNECT_URL'),  value_type='url',
        description='1Password Connect Server base URL.',
    ),
    SettingSpec(
        key='op_connect_token',  category='secret_manager',  label='1Password Connect Token',
        env_vars=('OP_CONNECT_TOKEN', 'SOCLENS_OP_CONNECT_TOKEN'),  secret=True,
        description='1Password Connect Server Bearer token.',
    ),
    SettingSpec(
        key='op_vault_id',  category='secret_manager',  label='1Password Vault UUID',
        env_vars=('OP_VAULT_ID', 'SOCLENS_OP_VAULT_ID'),
        description='Optional 1Password Vault UUID scope.',
    ),
    SettingSpec(
        key='bw_serve_url',  category='secret_manager',  label='Bitwarden bw serve URL',
        env_vars=('BW_SERVE_URL', 'BW_API_URL', 'SOCLENS_BW_SERVE_URL'),  value_type='url',
        default='http://127.0.0.1:8087',  description="Local Bitwarden CLI 'bw serve' REST URL.",
    ),
    SettingSpec(
        key='bw_master_password',  category='secret_manager',  label='Bitwarden Master Password',
        env_vars=('BW_MASTER_PASSWORD', 'SOCLENS_BW_MASTER_PASSWORD'),  secret=True,
        description='Optional Bitwarden vault unlock password (blank by default; session/env preferred).',
    ),
    SettingSpec(
        key='bw_folder_id',  category='secret_manager',  label='Bitwarden Folder ID',
        env_vars=('BW_FOLDER_ID', 'SOCLENS_BW_FOLDER_ID'),
        description='Optional Bitwarden folder UUID filter.',
    ),
    SettingSpec(
        key='bw_collection_id',  category='secret_manager',  label='Bitwarden Collection ID',
        env_vars=('BW_COLLECTION_ID', 'SOCLENS_BW_COLLECTION_ID'),
        description='Optional Bitwarden collection UUID filter.',
    ),
    SettingSpec(
        key='bw_organization_id',  category='secret_manager',  label='Bitwarden Organization ID',
        env_vars=('BW_ORGANIZATION_ID', 'SOCLENS_BW_ORGANIZATION_ID'),
        description='Optional Bitwarden organization UUID filter.',
    ),
    SettingSpec(
        key='akeyless_api_url',  category='secret_manager',  label='Akeyless API / Gateway URL',
        env_vars=('AKEYLESS_API_URL', 'AKEYLESS_GATEWAY_URL', 'SOCLENS_AKEYLESS_API_URL'),
        value_type='url',  default='https://api.akeyless.io',
        description='Akeyless SaaS API or self-hosted Gateway base URL.',
    ),
    SettingSpec(
        key='akeyless_auth_mode',  category='secret_manager',  label='Akeyless Auth Mode',
        env_vars=('AKEYLESS_AUTH_MODE', 'SOCLENS_AKEYLESS_AUTH_MODE'),  default='access_key',
        choices=AKEYLESS_AUTH_MODES,  description='Akeyless authentication mode: access_key or token.',
    ),
    SettingSpec(
        key='akeyless_access_id',  category='secret_manager',  label='Akeyless Access ID',
        env_vars=('AKEYLESS_ACCESS_ID', 'SOCLENS_AKEYLESS_ACCESS_ID'),
        description='Akeyless API Key access_id (e.g. p-...).',
    ),
    SettingSpec(
        key='akeyless_access_key',  category='secret_manager',  label='Akeyless Access Key',
        env_vars=('AKEYLESS_ACCESS_KEY', 'SOCLENS_AKEYLESS_ACCESS_KEY'),  secret=True,
        description='Akeyless API Key access_key.',
    ),
    SettingSpec(
        key='akeyless_token',  category='secret_manager',  label='Akeyless Auth Token',
        env_vars=('AKEYLESS_TOKEN', 'SOCLENS_AKEYLESS_TOKEN'),  secret=True,
        description='Pre-issued Akeyless authentication token.',
    ),
    SettingSpec(
        key='akeyless_prefix',  category='secret_manager',  label='Akeyless Path Prefix',
        env_vars=('AKEYLESS_PREFIX', 'SOCLENS_AKEYLESS_PREFIX'),
        description='Optional Akeyless folder path prefix for catalog discovery (e.g. /soclens).',
    ),
    SettingSpec(
        key='osint_enabled',  category='osint',  label='Enable Free OSINT Enrichment',
        env_vars=('SOCLENS_OSINT_ENABLED',),  value_type='bool',  default='true',
        description='Include passive free OSINT feeds alongside Recorded Future in Threat Research.',
    ),
    SettingSpec(
        key='osint_timeout',  category='osint',  label='OSINT Per-Source Timeout (sec)',
        env_vars=('SOCLENS_OSINT_TIMEOUT',),  value_type='float',  default='8.0',
        description='HTTP timeout in seconds per passive OSINT provider (default 8.0).',
    ),
    SettingSpec(
        key='osint_vt_api_key',  category='osint',  label='VirusTotal v3 Free API Key',
        env_vars=('VT_API_KEY', 'VIRUSTOTAL_API_KEY', 'SOCLENS_VT_API_KEY'),  secret=True,
        description='Optional free VirusTotal v3 API key (4 req/min, 500/day; virustotal.com).',
    ),
    SettingSpec(
        key='osint_abuseipdb_api_key',  category='osint',  label='AbuseIPDB v2 Free API Key',
        env_vars=('ABUSEIPDB_API_KEY', 'SOCLENS_ABUSEIPDB_API_KEY'),  secret=True,
        description='Optional free AbuseIPDB v2 API key (1,000 checks/day; abuseipdb.com).',
    ),
    SettingSpec(
        key='osint_abusech_api_key',  category='osint',  label='abuse.ch Free Auth-Key',
        env_vars=('ABUSECH_AUTH_KEY', 'ABUSECH_API_KEY', 'SOCLENS_ABUSECH_API_KEY'),  secret=True,
        description='Optional free abuse.ch Auth-Key unlocking ThreatFox, URLhaus & MalwareBazaar (auth.abuse.ch).',
    ),
    SettingSpec(
        key='osint_otx_api_key',  category='osint',  label='AlienVault OTX Free API Key',
        env_vars=('OTX_API_KEY', 'ALIENVAULT_OTX_API_KEY', 'SOCLENS_OTX_API_KEY'),  secret=True,
        description='Optional free LevelBlue/AlienVault OTX API key for higher rate limits (otx.alienvault.com).',
    ),
    SettingSpec(
        key='osint_urlscan_api_key',  category='osint',  label='URLScan.io Free API Key',
        env_vars=('URLSCAN_API_KEY', 'SOCLENS_URLSCAN_API_KEY'),  secret=True,
        description='Optional free URLScan.io API key for higher search quotas (urlscan.io).',
    ),
    SettingSpec(
        key='osint_greynoise_api_key',  category='osint',  label='GreyNoise Community Free Key',
        env_vars=('GREYNOISE_API_KEY', 'SOCLENS_GREYNOISE_API_KEY'),  secret=True,
        description='Optional free GreyNoise Community API key (viz.greynoise.io).',
    ),
    SettingSpec(
        key='db_backend',  category='database',  label='Database Backend',
        env_vars=('SOCLENS_DB_BACKEND',),  default='sqlite',  choices=DB_BACKEND_CHOICES,
        description='Storage backend: sqlite (local default), postgres (pg8000), mysql (PyMySQL), or custom DSN.',
    ),
    SettingSpec(
        key='db_sqlite_path',  category='database',  label='SQLite Database Path',
        env_vars=('SOCLENS_DB_SQLITE_PATH',),
        description='Optional override path for local SQLite DB (default <workspace>/.soclens_cache/soclens.db).',
    ),
    SettingSpec(
        key='db_dsn',  category='database',  label='Database DSN / Connection URL',
        env_vars=('SOCLENS_DB_DSN', 'DATABASE_URL'),  secret=True,  mask_url_credentials=True,
        description='Full SQLAlchemy DSN (optional for sqlite/postgres/mysql, required for custom).',
    ),
    SettingSpec(
        key='db_host',  category='database',  label='Database Host',
        env_vars=('SOCLENS_DB_HOST', 'PGHOST', 'MYSQL_HOST'),
        description='Hostname or IP of external PostgreSQL/MySQL server.',
    ),
    SettingSpec(
        key='db_port',  category='database',  label='Database Port',
        env_vars=('SOCLENS_DB_PORT', 'PGPORT', 'MYSQL_PORT'),  value_type='int',
        description='TCP port for external database (5432 for Postgres, 3306 for MySQL).',
    ),
    SettingSpec(
        key='db_name',  category='database',  label='Database Name',
        env_vars=('SOCLENS_DB_NAME', 'PGDATABASE', 'MYSQL_DATABASE'),
        description='Target database/schema name on external server.',
    ),
    SettingSpec(
        key='db_user',  category='database',  label='Database Username',
        env_vars=('SOCLENS_DB_USER', 'PGUSER', 'MYSQL_USER'),
        description='Database authentication username.',
    ),
    SettingSpec(
        key='db_password',  category='database',  label='Database Password',
        env_vars=('SOCLENS_DB_PASSWORD', 'PGPASSWORD', 'MYSQL_PASSWORD'),  secret=True,
        description='Database password (never written to DB tables; Vault/env preferred).',
    ),
    SettingSpec(
        key='db_ssl_mode',  category='database',  label='Database TLS/SSL Mode',
        env_vars=('SOCLENS_DB_SSL_MODE',),  choices=DB_SSL_MODE_CHOICES,
        description='TLS verification mode: disable, allow, prefer, require, verify-ca, or verify-full.',
    ),
    SettingSpec(
        key='db_ssl_ca',  category='database',  label='Database TLS CA Bundle (PEM)',
        env_vars=('SOCLENS_DB_SSL_CA', 'PGSSLROOTCERT'),
        description='Optional path to CA certificate PEM bundle for external DB TLS.',
    ),
    SettingSpec(
        key='db_ssl_cert',  category='database',  label='Database TLS Client Cert (PEM)',
        env_vars=('SOCLENS_DB_SSL_CERT', 'PGSSLCERT'),
        description='Optional path to client TLS certificate PEM for mutual TLS.',
    ),
    SettingSpec(
        key='db_ssl_key',  category='database',  label='Database TLS Client Key (PEM)',
        env_vars=('SOCLENS_DB_SSL_KEY', 'PGSSLKEY'),
        description='Optional path to client TLS private key PEM for mutual TLS.',
    ),
    SettingSpec(
        key='db_pool_size',  category='database',  label='DB Connection Pool Size',
        env_vars=('SOCLENS_DB_POOL_SIZE',),  value_type='int',  default='5',
        description='SQLAlchemy base connection pool size (default 5).',
    ),
    SettingSpec(
        key='db_max_overflow',  category='database',  label='DB Pool Max Overflow',
        env_vars=('SOCLENS_DB_MAX_OVERFLOW',),  value_type='int',  default='10',
        description='SQLAlchemy max overflow connections above pool size (default 10).',
    ),
    SettingSpec(
        key='db_retention_days',  category='database',  label='History Retention Window (Days)',
        env_vars=('SOCLENS_DB_RETENTION_DAYS',),  value_type='int',  default='90',
        description='Rolling retention days for historical alerts, IOCs, panels & audit logs (default 90; 0 disables).',
    ),
    SettingSpec(
        key='workstation_id',  category='database',  label='Workstation ID',
        env_vars=('SOCLENS_WORKSTATION_ID',),
        description='Optional workstation identifier scoping AI policy and workspace layouts.',
    ),
    SettingSpec(
        key='analyst_id',  category='database',  label='Analyst ID',  env_vars=('SOCLENS_ANALYST_ID',),
        description='Analyst identity for private Free-Form chats, queue attribution & audit logs. Blank auto-detects Windows AD (DOMAIN\\user); set manually on macOS/Linux/non-enterprise hosts.',
    ),
    SettingSpec(
        key='splunk_es_default_owner',  category='workspace',  label='Splunk ES User Profile',
        env_vars=('SOCLENS_SPLUNK_ES_USER',),
        description='Your Splunk ES username/profile used as default Owner in ES alert triage and closeout.',
    ),
    SettingSpec(
        key='token_expiry_warn_days',  category='workspace',  label='Token Expiry Warning (Days)',
        env_vars=('SOCLENS_TOKEN_EXPIRY_WARN_DAYS',),  value_type='int',  default='14',
        description='Prompt when personal API tokens expire within this many days (default 14).',
    ),
)

SETTING_SPECS_BY_KEY: dict[str, SettingSpec] = {spec.key: spec for spec in SETTING_SPECS}

_ALIAS_TO_KEY: dict[str, str] = {}
for _spec in SETTING_SPECS:
    _ALIAS_TO_KEY[_spec.key.lower()] = _spec.key
    for _env_name in _spec.env_vars:
        _ALIAS_TO_KEY[_env_name.lower()] = _spec.key
_ALIAS_TO_KEY["display_timezone"] = "soclens_timezone"
_ALIAS_TO_KEY["timezone"] = "soclens_timezone"


def register_setting_specs(specs: Sequence[SettingSpec]) -> None:
    """Dynamically register ``SettingSpec`` entries from connector or AI provider plugins."""
    global SETTING_SPECS
    with _STORE_LOCK:
        appended: list[SettingSpec] = []
        for spec in specs:
            if not isinstance(spec, SettingSpec) or not spec.key:
                continue
            if spec.key not in SETTING_SPECS_BY_KEY:
                appended.append(spec)
            SETTING_SPECS_BY_KEY[spec.key] = spec
            _ALIAS_TO_KEY[spec.key.lower()] = spec.key
            for env_name in spec.env_vars:
                _ALIAS_TO_KEY[env_name.lower()] = spec.key
        if appended:
            SETTING_SPECS = (*SETTING_SPECS, *appended)


def _clean_str(value: str | None) -> str | None:
    if value is None:
        return None
    stripped = str(value).strip()
    return stripped if stripped else None


def resolve_setting_key(name: str) -> str | None:
    """Resolve a canonical setting key or environment variable alias to a canonical key."""
    cleaned = _clean_str(name)
    if not cleaned:
        return None
    return _ALIAS_TO_KEY.get(cleaned.lower())


def validate_profile_name(name: str) -> str:
    """Validate and normalize a settings profile name."""
    cleaned = str(name).strip()
    if not cleaned or cleaned in {".", ".."} or not _PROFILE_NAME_RE.match(cleaned):
        raise ValueError(
            "Profile name must be 1-64 characters using letters, numbers, '.', '_', or '-'."
        )
    return cleaned
