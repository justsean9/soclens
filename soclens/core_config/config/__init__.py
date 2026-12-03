"""Core configuration models, HTTP transport, service/AI resolvers, and DB/logging subpackage."""

from __future__ import annotations

import urllib3 as urllib3

from soclens.core_config.config.ai_resolvers import (
    _normalize_llm_provider as _normalize_llm_provider,
)
from soclens.core_config.config.ai_resolvers import (
    _parse_optional_positive_int as _parse_optional_positive_int,
)
from soclens.core_config.config.ai_resolvers import (
    _parse_positive_float as _parse_positive_float,
)
from soclens.core_config.config.ai_resolvers import (
    _parse_temperature as _parse_temperature,
)
from soclens.core_config.config.ai_resolvers import (
    get_local_llm_config as get_local_llm_config,
)
from soclens.core_config.config.ai_resolvers import (
    parse_copilot_agent_presets as parse_copilot_agent_presets,
)
from soclens.core_config.config.ai_resolvers import (
    parse_visible_llm_providers as parse_visible_llm_providers,
)
from soclens.core_config.config.http_transport import (
    _FALSY_VALUES as _FALSY_VALUES,
)
from soclens.core_config.config.http_transport import (
    _GLOBAL_HTTP_ABORT_WATCHER as _GLOBAL_HTTP_ABORT_WATCHER,
)
from soclens.core_config.config.http_transport import (
    _HTTP_CANCEL_TLS as _HTTP_CANCEL_TLS,
)
from soclens.core_config.config.http_transport import (
    _TRUTHY_VALUES as _TRUTHY_VALUES,
)
from soclens.core_config.config.http_transport import (
    DEFAULT_HTTP_POOL_CONNECTIONS as DEFAULT_HTTP_POOL_CONNECTIONS,
)
from soclens.core_config.config.http_transport import (
    DEFAULT_HTTP_POOL_MAXSIZE as DEFAULT_HTTP_POOL_MAXSIZE,
)
from soclens.core_config.config.http_transport import (
    AbortableHTTPAdapter as AbortableHTTPAdapter,
)
from soclens.core_config.config.http_transport import (
    ConfiguredSession as ConfiguredSession,
)
from soclens.core_config.config.http_transport import (
    HTTPCancelScope as HTTPCancelScope,
)
from soclens.core_config.config.http_transport import (
    _abort_socket_safely as _abort_socket_safely,
)
from soclens.core_config.config.http_transport import (
    _AbortableHTTPConnection as _AbortableHTTPConnection,
)
from soclens.core_config.config.http_transport import (
    _AbortableHTTPConnectionPool as _AbortableHTTPConnectionPool,
)
from soclens.core_config.config.http_transport import (
    _AbortableHTTPSConnection as _AbortableHTTPSConnection,
)
from soclens.core_config.config.http_transport import (
    _AbortableHTTPSConnectionPool as _AbortableHTTPSConnectionPool,
)
from soclens.core_config.config.http_transport import (
    _extract_response_socket as _extract_response_socket,
)
from soclens.core_config.config.http_transport import (
    _GlobalHTTPAbortWatcher as _GlobalHTTPAbortWatcher,
)
from soclens.core_config.config.http_transport import (
    _mask_proxy_url as _mask_proxy_url,
)
from soclens.core_config.config.http_transport import (
    _register_http_abort_target as _register_http_abort_target,
)
from soclens.core_config.config.http_transport import (
    cancellable_http_call as cancellable_http_call,
)
from soclens.core_config.config.http_transport import (
    format_ssl_verify_status as format_ssl_verify_status,
)
from soclens.core_config.config.http_transport import (
    get_proxy_settings as get_proxy_settings,
)
from soclens.core_config.config.http_transport import (
    get_proxy_summary as get_proxy_summary,
)
from soclens.core_config.config.http_transport import (
    get_rf_verify_ssl as get_rf_verify_ssl,
)
from soclens.core_config.config.http_transport import (
    get_saved_proxies_for_url as get_saved_proxies_for_url,
)
from soclens.core_config.config.http_transport import (
    get_tls_min_version as get_tls_min_version,
)
from soclens.core_config.config.http_transport import (
    has_rf_ssl_config_override as has_rf_ssl_config_override,
)
from soclens.core_config.config.http_transport import (
    has_rf_ssl_env_override as has_rf_ssl_env_override,
)
from soclens.core_config.config.http_transport import (
    is_global_insecure_ssl as is_global_insecure_ssl,
)
from soclens.core_config.config.http_transport import (
    iter_cancellable_lines as iter_cancellable_lines,
)
from soclens.core_config.config.http_transport import (
    parse_ssl_verify as parse_ssl_verify,
)
from soclens.core_config.config.models import (
    _COMPILED_DEFAULT_S1_TIER_RULES as _COMPILED_DEFAULT_S1_TIER_RULES,
)
from soclens.core_config.config.models import (
    _ERROR_LOG_LOCK as _ERROR_LOG_LOCK,
)
from soclens.core_config.config.models import (
    _LOG_FORMAT as _LOG_FORMAT,
)
from soclens.core_config.config.models import (
    _SSL_WARNING_LOCK as _SSL_WARNING_LOCK,
)
from soclens.core_config.config.models import (
    _SSL_WARNINGS_SUPPRESSED as _SSL_WARNINGS_SUPPRESSED,
)
from soclens.core_config.config.models import (
    COPILOT_LLM_PROVIDERS as COPILOT_LLM_PROVIDERS,
)
from soclens.core_config.config.models import (
    DEFAULT_COPILOT_DIRECTLINE_URL as DEFAULT_COPILOT_DIRECTLINE_URL,
)
from soclens.core_config.config.models import (
    DEFAULT_GEMINI_BASE_URL as DEFAULT_GEMINI_BASE_URL,
)
from soclens.core_config.config.models import (
    DEFAULT_GEMINI_MODEL as DEFAULT_GEMINI_MODEL,
)
from soclens.core_config.config.models import (
    DEFAULT_M365_COPILOT_GRAPH_URL as DEFAULT_M365_COPILOT_GRAPH_URL,
)
from soclens.core_config.config.models import (
    DEFAULT_MS_AUTHORITY_HOST as DEFAULT_MS_AUTHORITY_HOST,
)
from soclens.core_config.config.models import (
    DEFAULT_OLLAMA_BASE_URL as DEFAULT_OLLAMA_BASE_URL,
)
from soclens.core_config.config.models import (
    DEFAULT_OPENAI_BASE_URL as DEFAULT_OPENAI_BASE_URL,
)
from soclens.core_config.config.models import (
    DEFAULT_S1_TIER_RULES as DEFAULT_S1_TIER_RULES,
)
from soclens.core_config.config.models import (
    LLM_MODEL_SENTINELS as LLM_MODEL_SENTINELS,
)
from soclens.core_config.config.models import (
    SUPPORTED_LLM_PROVIDERS as SUPPORTED_LLM_PROVIDERS,
)
from soclens.core_config.config.models import (
    ConfigurationError as ConfigurationError,
)
from soclens.core_config.config.models import (
    CopilotAgentPreset as CopilotAgentPreset,
)
from soclens.core_config.config.models import (
    LocalLLMConfig as LocalLLMConfig,
)
from soclens.core_config.config.models import (
    OSINTConfig as OSINTConfig,
)
from soclens.core_config.config.models import (
    PivotPayload as PivotPayload,
)
from soclens.core_config.config.models import (
    RFTokenInstance as RFTokenInstance,
)
from soclens.core_config.config.models import (
    S1TierConfig as S1TierConfig,
)
from soclens.core_config.config.models import (
    SecretStoreConfig as SecretStoreConfig,
)
from soclens.core_config.config.models import (
    SentinelOneConfig as SentinelOneConfig,
)
from soclens.core_config.config.models import (
    SentinelOneInstance as SentinelOneInstance,
)
from soclens.core_config.config.models import (
    SplunkConfig as SplunkConfig,
)
from soclens.core_config.config.models import (
    SplunkESTenantConfig as SplunkESTenantConfig,
)
from soclens.core_config.config.models import (
    SplunkInstance as SplunkInstance,
)
from soclens.core_config.config.models import (
    _clean_optional_str as _clean_optional_str,
)
from soclens.core_config.config.models import (
    _extract_scalar_tenant as _extract_scalar_tenant,
)
from soclens.core_config.config.models import (
    _powerplatform_env_suffix_for_authority as _powerplatform_env_suffix_for_authority,
)
from soclens.core_config.config.models import (
    build_copilot_d2e_url as build_copilot_d2e_url,
)
from soclens.core_config.config.models import (
    is_copilot_d2e_url as is_copilot_d2e_url,
)
from soclens.core_config.config.models import (
    normalize_llm_model_name as normalize_llm_model_name,
)
from soclens.core_config.config.models import (
    suppress_insecure_ssl_warnings as suppress_insecure_ssl_warnings,
)
from soclens.core_config.config.secrets_db_logging import (
    _normalize_optional_url as _normalize_optional_url,
)
from soclens.core_config.config.secrets_db_logging import (
    _parse_field_list as _parse_field_list,
)
from soclens.core_config.config.secrets_db_logging import (
    _resolve_level as _resolve_level,
)
from soclens.core_config.config.secrets_db_logging import (
    classify_site_tier as classify_site_tier,
)
from soclens.core_config.config.secrets_db_logging import (
    configure_logging as configure_logging,
)
from soclens.core_config.config.secrets_db_logging import (
    ensure_utf8_console as ensure_utf8_console,
)
from soclens.core_config.config.secrets_db_logging import (
    extract_tenant_from_site_name as extract_tenant_from_site_name,
)
from soclens.core_config.config.secrets_db_logging import (
    get_clean_subprocess_env as get_clean_subprocess_env,
)
from soclens.core_config.config.secrets_db_logging import (
    get_database_config as get_database_config,
)
from soclens.core_config.config.secrets_db_logging import (
    get_s1_tier_config as get_s1_tier_config,
)
from soclens.core_config.config.secrets_db_logging import (
    get_secret_store_config as get_secret_store_config,
)
from soclens.core_config.config.secrets_db_logging import (
    get_splunk_es_tenant_settings as get_splunk_es_tenant_settings,
)
from soclens.core_config.config.secrets_db_logging import (
    hydrate_secrets_from_store as hydrate_secrets_from_store,
)
from soclens.core_config.config.secrets_db_logging import (
    record_api_error as record_api_error,
)
from soclens.core_config.config.service_resolvers import (
    _RF_SERVICE_BASE_URL_KEYS as _RF_SERVICE_BASE_URL_KEYS,
)
from soclens.core_config.config.service_resolvers import (
    _parse_instance_enabled as _parse_instance_enabled,
)
from soclens.core_config.config.service_resolvers import (
    _parse_json_instance_list as _parse_json_instance_list,
)
from soclens.core_config.config.service_resolvers import (
    _parse_verify_ssl as _parse_verify_ssl,
)
from soclens.core_config.config.service_resolvers import (
    get_auto_approve as get_auto_approve,
)
from soclens.core_config.config.service_resolvers import (
    get_ignored_hashes as get_ignored_hashes,
)
from soclens.core_config.config.service_resolvers import (
    get_ignored_hashes_file as get_ignored_hashes_file,
)
from soclens.core_config.config.service_resolvers import (
    get_logo_overrides_file as get_logo_overrides_file,
)
from soclens.core_config.config.service_resolvers import (
    get_osint_config as get_osint_config,
)
from soclens.core_config.config.service_resolvers import (
    get_rf_asi_key as get_rf_asi_key,
)
from soclens.core_config.config.service_resolvers import (
    get_rf_base_url as get_rf_base_url,
)
from soclens.core_config.config.service_resolvers import (
    get_rf_pfi_token as get_rf_pfi_token,
)
from soclens.core_config.config.service_resolvers import (
    get_rf_riskrecon_token as get_rf_riskrecon_token,
)
from soclens.core_config.config.service_resolvers import (
    get_rf_sandbox_token as get_rf_sandbox_token,
)
from soclens.core_config.config.service_resolvers import (
    get_rf_token as get_rf_token,
)
from soclens.core_config.config.service_resolvers import (
    get_rf_token_instances as get_rf_token_instances,
)
from soclens.core_config.config.service_resolvers import (
    get_sentinelone_config as get_sentinelone_config,
)
from soclens.core_config.config.service_resolvers import (
    get_sentinelone_instances as get_sentinelone_instances,
)
from soclens.core_config.config.service_resolvers import (
    get_sigma_setting as get_sigma_setting,
)
from soclens.core_config.config.service_resolvers import (
    get_splunk_config as get_splunk_config,
)
from soclens.core_config.config.service_resolvers import (
    get_splunk_instances as get_splunk_instances,
)
from soclens.core_config.config.service_resolvers import (
    get_workspace_dir as get_workspace_dir,
)
from soclens.core_config.settings import get_effective_setting as get_effective_setting
