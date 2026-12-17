import { DEFAULT_BUILT_IN_PROVIDERS } from "../lib/alertProviderCatalog";
import type {
  ConnectorHealthCard,
  GrafanaConnectionTestReport,
  GrafanaInstanceInput,
  GrafanaInstanceSecretInput,
  GrafanaInstanceSummary,
  SanitizedSettingItem,
  ServiceNowAccountOption,
  ServiceNowAssigneeOption,
  ServiceNowCatalogItemDetailResult,
  ServiceNowCatalogItemOption,
  ServiceNowChoiceOption,
  ServiceNowCiOption,
  ServiceNowContactOption,
  ServiceNowEscalateAndCloseResult,
  ServiceNowEscalationResult,
  ServiceNowGroupOption,
  ServiceNowHydrateOptionsResult,
  ServiceNowProductOption,
  SettingCategoryInfo,
  SlackChannelInfo,
  SlackChannelListResult,
  SlackEscalateResult,
  XMattersOnCallResult,
  XMattersPageResult,
} from "../types";

export const DEV_PREVIEW_SETTINGS_CATEGORIES: SettingCategoryInfo[] = [
  { id: "recorded_future", label: "Recorded Future API" },
  { id: "splunk", label: "Splunk & Splunk ES" },
  { id: "sentinelone", label: "SentinelOne EDR" },
  { id: "checkpoint_email", label: "Check Point Harmony Email" },
  { id: "knowbe4", label: "KnowBe4 PhishER / KMSAT" },
  { id: "servicenow", label: "ServiceNow ITSM / SecOps SIR" },
  { id: "salesforce", label: "Salesforce Service Cloud" },
  { id: "xmatters", label: "Everbridge xMatters" },
  { id: "webhooks", label: "Outbound Webhooks & Notifications" },
  { id: "slack", label: "Slack (Outbound Web API)" },
  { id: "teams", label: "Microsoft Teams (Outbound Notifications)" },
  { id: "wazuh", label: "Wazuh SIEM / XDR" },
  { id: "elastic_security", label: "Elastic Security" },
  { id: "opensearch_siem", label: "OpenSearch Security Analytics" },
  { id: "misp", label: "MISP Threat Sharing" },
  { id: "opencti", label: "OpenCTI Threat Intelligence" },
  { id: "dfir_iris", label: "DFIR-IRIS Incident Response" },
  { id: "jira_cloud", label: "Jira Cloud" },
  { id: "okta", label: "Okta Identity" },
  { id: "cloudflare", label: "Cloudflare WAF / Edge" },
  { id: "github_security", label: "GitHub Security (GHAS)" },
  { id: "grafana", label: "Grafana (Alerting, Loki & Prometheus)" },
  { id: "crowdstrike", label: "CrowdStrike Falcon" },
  { id: "ms_defender_xdr", label: "Microsoft Defender XDR" },
  { id: "ms_sentinel", label: "Microsoft Sentinel" },
  { id: "cortex_xdr", label: "Palo Alto Cortex XDR" },
  { id: "wiz", label: "Wiz CNAPP" },
  { id: "tenable_vm", label: "Tenable Vulnerability Management" },
  { id: "proofpoint_tap", label: "Proofpoint TAP" },
  { id: "ai", label: "AI & LLM Settings" },
  { id: "secret_manager", label: "Secret Manager (PAM / Vault)" },
  { id: "osint", label: "OSINT Enrichment APIs" },
  { id: "database", label: "Database & Storage" },
  { id: "network", label: "Network, SSL & Proxy" },
  { id: "workspace", label: "Workspace & Tool Defaults" },
];

type PreviewSpecTuple = readonly [string, string, string, boolean, string, string, boolean, string, string, string[], string, boolean?];
const PREVIEW_SPECS: readonly PreviewSpecTuple[] = [
  ["splunk_host", "splunk", "Splunk Management Host", false, "url", "splunk.example.com:8089", true, "local", "Splunk REST API endpoint", [], "admin"],
  ["splunk_token", "splunk", "Splunk Bearer Token", true, "secret", "********", true, "local_vault", "Splunk REST API bearer token", [], "personal"],
  ["splunk_es_user", "splunk", "Splunk ES User Profile (Default Owner)", false, "str", "daniel.brooks", true, "local", "Default Splunk ES owner", [], "personal"],
  ["splunk_verify_ssl", "splunk", "Verify SSL", false, "bool", "true", true, "default", "Verify TLS certificates for outbound HTTPS calls (controlled globally via Network -> Allow Insecure TLS Certificates; defaults to verified).", ["true", "false"], "admin"],
  ["s1_console_url", "sentinelone", "SentinelOne Console URL", false, "url", "s1.example.com", true, "local", "SentinelOne management URL", [], "admin"],
  ["s1_api_token", "sentinelone", "SentinelOne API Token", true, "secret", "", false, "unset", "SentinelOne API token", [], "personal"],
  ["rf_base_url", "recorded_future", "RF Core Base URL", false, "url", "api.recordedfuture.example.com", true, "local", "Recorded Future API origin", [], "admin"],
  ["rf_api_token", "recorded_future", "Recorded Future API Token", true, "secret", "********", true, "local_vault", "Recorded Future X-RFToken", [], "personal"],
  ["rf_llm_provider", "ai", "Default AI Provider", false, "choice", "openai", true, "local", "Active LLM provider", ["", "openai", "anthropic", "gemini", "ollama", "copilot"], "admin", true],
  ["rf_llm_model", "ai", "Default AI / LLM Model", false, "str", "gpt-4o", true, "local", "Default model identifier", [], "admin", true],
  ["rf_llm_reasoning_effort", "ai", "AI Reasoning Effort", false, "choice", "medium", true, "local", "Reasoning effort level", ["", "low", "medium", "high"], "admin", true],
  ["ollama_base_url", "ai", "Local LLM Base URL", false, "url", "", false, "unset", "Local or LAN endpoint for Ollama, LM Studio, vLLM, or llama.cpp", [], "admin", true],
  ["ollama_api_key", "ai", "Local LLM API Key (Optional)", true, "secret", "", false, "unset", "Optional bearer token for authenticated local or LAN gateways", [], "admin", true],
  ["openai_base_url", "ai", "OpenAI Gateway Base URL (Optional)", false, "url", "", false, "unset", "Optional HTTPS OpenAI gateway URL", [], "admin", true],
  ["openai_api_key", "ai", "OpenAI API Key", true, "secret", "********", true, "local_vault", "OpenAI API key", [], "admin", true],
  ["anthropic_base_url", "ai", "Anthropic Gateway Base URL (Optional)", false, "url", "", false, "unset", "Optional HTTPS Anthropic gateway URL", [], "admin", true],
  ["gemini_base_url", "ai", "Gemini Gateway Base URL (Optional)", false, "url", "", false, "unset", "Optional HTTPS Gemini gateway URL", [], "admin", true],
  ["db_backend", "database", "Database Backend", false, "choice", "sqlite", true, "local", "Active database engine", ["sqlite", "postgres"], "admin", true],
  ["db_dsn", "database", "PostgreSQL DSN", true, "secret", "", false, "unset", "Shared PostgreSQL connection URI", [], "admin", true],
  ["allow_insecure_certs", "network", "Allow Insecure TLS Certificates", false, "bool", "false", true, "default", "Globally bypass TLS certificate verification for all outbound HTTPS connectors, AI providers, OSINT feeds, PAM vaults, and PostgreSQL connections. Default: false (strict TLS 1.2+ verification). Prefer Custom CA Bundle for internal PKI when possible.", ["false", "true"], "admin", true],
  ["https_proxy", "network", "Outbound HTTPS Proxy", false, "url", "", false, "unset", "Optional corporate proxy host:port", [], "admin", true],
  ["ca_bundle_path", "network", "Custom PEM CA Bundle Path", false, "str", "", false, "unset", "Path to internal root CA PEM file", [], "admin", true],
  ["secret_provider", "secret_manager", "Active Secret Provider", false, "choice", "none", true, "default", "Enterprise PAM / Vault backend", ["none", "hashicorp_vault", "onepassword_connect", "bitwarden", "secret_server", "akeyless"], "admin", true],
  ["vault_url", "secret_manager", "Vault URL", false, "url", "", false, "unset", "HashiCorp Vault origin", [], "admin", true],
  ["vault_token", "secret_manager", "Vault Token", true, "secret", "", false, "unset", "HashiCorp Vault token", [], "admin", true],
  ["vault_mount", "secret_manager", "Vault Mount", false, "str", "secret", true, "default", "KV secrets engine mount", [], "admin", true],
  ["vault_secret_map", "secret_manager", "Vault Secret Map", false, "str", "splunk_token=pam://secret/soc/splunk", true, "local", "Key-to-PAM path mappings", [], "admin", true],
  ["soclens_timezone", "workspace", "Display Timezone", false, "str", "UTC", true, "default", "Default analyst display timezone", [], "personal"],
  ["token_expiry_warning_days", "workspace", "Token Expiry Warning (Days)", false, "str", "14", true, "default", "Warn before token expiration", [], "personal"],
  // OSINT API keys
  ["virustotal_api_key", "osint", "VirusTotal API Key", true, "secret", "", false, "unset", "VirusTotal v3 API key.", [], "admin"],
  ["abuseipdb_api_key", "osint", "AbuseIPDB API Key", true, "secret", "", false, "unset", "AbuseIPDB v2 API key.", [], "admin"],
  ["greynoise_api_key", "osint", "GreyNoise API Key", true, "secret", "", false, "unset", "GreyNoise API key.", [], "admin"],
  ["urlscan_api_key", "osint", "URLScan.io API Key", true, "secret", "", false, "unset", "URLScan.io API key.", [], "admin"],
  ["alienvault_otx_api_key", "osint", "AlienVault OTX API Key", true, "secret", "", false, "unset", "AlienVault OTX API key.", [], "admin"],
  ["pulsedive_api_key", "osint", "Pulsedive API Key", true, "secret", "", false, "unset", "Pulsedive API key.", [], "admin"],
  ["abusech_auth_key", "osint", "abuse.ch Auth-Key", true, "secret", "", false, "unset", "Shared abuse.ch Auth-Key header.", [], "admin"],
  // Representative settings for all remaining integrations
  ["checkpoint_email_api_url", "checkpoint_email", "Check Point Harmony Email API URL", false, "url", "", false, "unset", "Check Point Harmony Email API base URL.", [], "admin"],
  ["knowbe4_phisher_api_url", "knowbe4", "KnowBe4 PhishER GraphQL URL", false, "url", "", false, "unset", "KnowBe4 PhishER GraphQL endpoint.", [], "admin"],
  ["servicenow_instance_url", "servicenow", "ServiceNow Instance URL", false, "url", "", false, "unset", "ServiceNow instance base URL.", [], "admin"],
  ["salesforce_api_url", "salesforce", "Salesforce API Base URL", false, "url", "", false, "unset", "Salesforce REST API base URL.", [], "admin"],
  ["xmatters_base_url", "xmatters", "xMatters Base URL", false, "url", "", false, "unset", "xMatters tenant URL.", [], "admin"],
  ["slack_webhook_url", "slack", "Slack Incoming Webhook URL", true, "secret", "", false, "unset", "Primary Incoming Webhook URL.", [], "admin"],
  ["teams_webhook_url", "teams", "Microsoft Teams Webhook URL", true, "secret", "", false, "unset", "Teams Workflow HTTP trigger URL.", [], "admin"],
  ["webhook_targets_json", "webhooks", "Outbound Webhook Targets (JSON Metadata)", false, "str", "", false, "unset", "Configured outbound webhook targets.", [], "admin"],
  ["wazuh_manager_url", "wazuh", "Wazuh Manager API URL", false, "url", "", false, "unset", "Wazuh Manager REST API URL.", [], "admin"],
  ["elastic_es_url", "elastic_security", "Elasticsearch URL", false, "url", "", false, "unset", "Elasticsearch REST API base URL.", [], "admin"],
  ["opensearch_url", "opensearch_siem", "OpenSearch URL", false, "url", "", false, "unset", "OpenSearch REST API base URL.", [], "admin"],
  ["misp_base_url", "misp", "MISP Base URL", false, "url", "", false, "unset", "MISP instance base URL.", [], "admin"],
  ["opencti_base_url", "opencti", "OpenCTI Base URL", false, "url", "", false, "unset", "OpenCTI platform base URL.", [], "admin"],
  ["dfir_iris_base_url", "dfir_iris", "DFIR-IRIS Base URL", false, "url", "", false, "unset", "DFIR-IRIS server base URL.", [], "admin"],
  ["jira_base_url", "jira_cloud", "Jira Cloud Site URL", false, "url", "", false, "unset", "Jira Cloud base URL.", [], "admin"],
  ["okta_domain_url", "okta", "Okta Org URL", false, "url", "", false, "unset", "Okta organization base URL.", [], "admin"],
  ["cloudflare_api_base_url", "cloudflare", "Cloudflare API Base URL", false, "url", "cloudflare-api.example.invalid/client/v4", true, "default", "Cloudflare REST/GraphQL v4 API base URL.", [], "admin"],
  ["github_api_base_url", "github_security", "GitHub API Base URL", false, "url", "github-api.example.invalid", true, "default", "GitHub REST API base URL.", [], "admin"],
  ["grafana_base_url", "grafana", "Grafana Base URL", false, "url", "", false, "unset", "Primary Grafana instance base URL.", [], "admin"],
  ["crowdstrike_base_url", "crowdstrike", "CrowdStrike Cloud Base URL", false, "url", "crowdstrike.example.invalid", true, "default", "Regional Falcon API base URL.", [], "admin"],
  ["ms_defender_graph_base_url", "ms_defender_xdr", "Microsoft Graph Base URL", false, "url", "graph.example.invalid", true, "default", "Graph Security API base URL.", [], "admin"],
  ["ms_sentinel_arm_base_url", "ms_sentinel", "Azure ARM Base URL", false, "url", "management.example.invalid", true, "default", "Azure Resource Manager endpoint.", [], "admin"],
  ["cortex_xdr_base_url", "cortex_xdr", "Cortex XDR API Base URL", false, "url", "", false, "unset", "Tenant API base URL.", [], "admin"],
  ["wiz_api_url", "wiz", "Wiz GraphQL API URL", false, "url", "", false, "unset", "Regional Wiz GraphQL endpoint.", [], "admin"],
  ["tenable_base_url", "tenable_vm", "Tenable VM Base URL", false, "url", "tenable.example.invalid", true, "default", "Tenable VM API base URL.", [], "admin"],
  ["proofpoint_tap_base_url", "proofpoint_tap", "Proofpoint TAP Base URL", false, "url", "tap-api.example.invalid", true, "default", "Proofpoint TAP v2 API base URL.", [], "admin"],
  // All 30 integration *_enabled flags
  ["splunk_enabled", "splunk", "Enable Splunk & Splunk ES Integration", false, "bool", "true", true, "local", "Enable this integration.", ["true", "false"], "admin", true],
  ["sentinelone_enabled", "sentinelone", "Enable SentinelOne Integration", false, "bool", "true", true, "local", "Enable this integration.", ["true", "false"], "admin", true],
  ["recorded_future_enabled", "recorded_future", "Enable Recorded Future Integration", false, "bool", "true", true, "local", "Enable this integration.", ["true", "false"], "admin", true],
  ["osint_enabled", "osint", "Enable Passive OSINT Feeds", false, "bool", "false", true, "default", "Enable this integration.", ["true", "false"], "admin", true],
  ["checkpoint_email_enabled", "checkpoint_email", "Enable Check Point Email Polling", false, "bool", "false", true, "default", "Enable this integration.", ["true", "false"], "admin", true],
  ["knowbe4_enabled", "knowbe4", "Enable KnowBe4 Polling", false, "bool", "false", true, "default", "Enable this integration.", ["true", "false"], "admin", true],
  ["servicenow_enabled", "servicenow", "Enable ServiceNow Connector", false, "bool", "false", true, "default", "Enable this integration.", ["true", "false"], "admin", true],
  ["salesforce_enabled", "salesforce", "Enable Salesforce Connector", false, "bool", "false", true, "default", "Enable this integration.", ["true", "false"], "admin", true],
  ["xmatters_enabled", "xmatters", "Enable xMatters Connector", false, "bool", "false", true, "default", "Enable this integration.", ["true", "false"], "admin", true],
  ["webhooks_enabled", "webhooks", "Enable Outbound Webhooks", false, "bool", "false", true, "default", "Enable this integration.", ["true", "false"], "admin", true],
  ["slack_enabled", "slack", "Enable Slack Connector", false, "bool", "false", true, "default", "Enable this integration.", ["true", "false"], "admin", true],
  ["teams_enabled", "teams", "Enable Microsoft Teams Notifications", false, "bool", "false", true, "default", "Enable this integration.", ["true", "false"], "admin", true],
  ["wazuh_enabled", "wazuh", "Enable Wazuh Connector", false, "bool", "false", true, "default", "Enable this integration.", ["true", "false"], "admin", true],
  ["elastic_enabled", "elastic_security", "Enable Elastic Security Connector", false, "bool", "false", true, "default", "Enable this integration.", ["true", "false"], "admin", true],
  ["opensearch_enabled", "opensearch_siem", "Enable OpenSearch Connector", false, "bool", "false", true, "default", "Enable this integration.", ["true", "false"], "admin", true],
  ["misp_enabled", "misp", "Enable MISP Connector", false, "bool", "false", true, "default", "Enable this integration.", ["true", "false"], "admin", true],
  ["opencti_enabled", "opencti", "Enable OpenCTI Connector", false, "bool", "false", true, "default", "Enable this integration.", ["true", "false"], "admin", true],
  ["dfir_iris_enabled", "dfir_iris", "Enable DFIR-IRIS Connector", false, "bool", "false", true, "default", "Enable this integration.", ["true", "false"], "admin", true],
  ["jira_enabled", "jira_cloud", "Enable Jira Cloud Connector", false, "bool", "false", true, "default", "Enable this integration.", ["true", "false"], "admin", true],
  ["okta_enabled", "okta", "Enable Okta Connector", false, "bool", "false", true, "default", "Enable this integration.", ["true", "false"], "admin", true],
  ["cloudflare_enabled", "cloudflare", "Enable Cloudflare Connector", false, "bool", "false", true, "default", "Enable this integration.", ["true", "false"], "admin", true],
  ["github_enabled", "github_security", "Enable GitHub Security Connector", false, "bool", "false", true, "default", "Enable this integration.", ["true", "false"], "admin", true],
  ["grafana_enabled", "grafana", "Enable Grafana Connector", false, "bool", "false", true, "default", "Enable this integration.", ["true", "false"], "admin", true],
  ["crowdstrike_enabled", "crowdstrike", "Enable CrowdStrike Connector", false, "bool", "false", true, "default", "Enable this integration.", ["true", "false"], "admin", true],
  ["ms_defender_enabled", "ms_defender_xdr", "Enable Defender XDR Connector", false, "bool", "false", true, "default", "Enable this integration.", ["true", "false"], "admin", true],
  ["ms_sentinel_enabled", "ms_sentinel", "Enable Microsoft Sentinel Connector", false, "bool", "false", true, "default", "Enable this integration.", ["true", "false"], "admin", true],
  ["cortex_xdr_enabled", "cortex_xdr", "Enable Cortex XDR Connector", false, "bool", "false", true, "default", "Enable this integration.", ["true", "false"], "admin", true],
  ["wiz_enabled", "wiz", "Enable Wiz Connector", false, "bool", "false", true, "default", "Enable this integration.", ["true", "false"], "admin", true],
  ["tenable_enabled", "tenable_vm", "Enable Tenable VM Connector", false, "bool", "false", true, "default", "Enable this integration.", ["true", "false"], "admin", true],
  ["proofpoint_tap_enabled", "proofpoint_tap", "Enable Proofpoint TAP Connector", false, "bool", "false", true, "default", "Enable this integration.", ["true", "false"], "admin", true],
];

export const DEV_PREVIEW_SETTINGS_ITEMS: SanitizedSettingItem[] = PREVIEW_SPECS.map(
  ([key, category, label, secret, value_type, value, configured, source, description, choices, scope, privileged]) => ({
    key, category, label, secret, value_type, value, configured, source, description, choices,
    scope: scope as SanitizedSettingItem["scope"],
    ...(privileged ? { privileged: true } : {}),
  }),
);

export const DEV_PREVIEW_HEALTH_CARDS: ConnectorHealthCard[] = [
  { id: "splunk_es", label: "Splunk ES", status: "healthy", ok: true, detail: "splunk.example.com:8089", configured: true, latency_ms: 42 },
  { id: "sentinel_one", label: "SentinelOne", status: "healthy", ok: true, detail: "s1.example.com", configured: true, latency_ms: 61 },
  { id: "recorded_future", label: "Recorded Future", status: "healthy", ok: true, detail: "api.recordedfuture.example.com", configured: true, latency_ms: 78 },
  { id: "checkpoint_harmony_email", label: "Check Point Harmony Email", status: "healthy", ok: true, detail: "smart-api.example.com", configured: true, latency_ms: 55 },
  { id: "knowbe4_phisher", label: "KnowBe4 PhishER", status: "healthy", ok: true, detail: "phisher.example.com/graphql", configured: true, latency_ms: 64 },
  { id: "servicenow", label: "ServiceNow", status: "healthy", ok: true, detail: "instance.service-now.example", configured: true, latency_ms: 49 },
  { id: "xmatters", label: "xMatters", status: "healthy", ok: true, detail: "soc-org.xmatters.example", configured: true, latency_ms: 53 },
  { id: "slack", label: "Slack", status: "healthy", ok: true, detail: "slack-api.example", configured: true, latency_ms: 38 },
  { id: "grafana", label: "Grafana", status: "healthy", ok: true, detail: "grafana.example.invalid", configured: true, latency_ms: 44 },
];

const MOCK_ACCOUNTS: ServiceNowAccountOption[] = [
  { sys_id: "acct_acme", name: "Acme Corporation", number: "ACCT0001042", source_table: "customer_account" },
  { sys_id: "acct_globex", name: "Globex Europe Ltd", number: "ACCT0002088", source_table: "customer_account" },
  { sys_id: "acct_fabrikam", name: "Fabrikam Financial", number: "ACCT0003015", source_table: "core_company" },
];

const MOCK_CONTACTS: ServiceNowContactOption[] = [
  { sys_id: "cnt_jdoe", name: "Jordan Doe", email: "j.doe@acme.example", title: "Security Manager", phone: "+1-555-0101", account_sys_id: "acct_acme", account_name: "Acme Corporation", source_table: "customer_contact" },
  { sys_id: "cnt_mchen", name: "Marcus Chen", email: "m.chen@acme.example", title: "SecOps Engineer", phone: "+1-555-0102", account_sys_id: "acct_acme", account_name: "Acme Corporation", source_table: "customer_contact" },
  { sys_id: "cnt_hlind", name: "Hanna Lindholm", email: "h.lindholm@globex.example", title: "IT Infrastructure Lead", phone: "+46-555-0190", account_sys_id: "acct_globex", account_name: "Globex Europe Ltd", source_table: "customer_contact" },
  { sys_id: "cnt_rsilva", name: "Rafael Silva", email: "r.silva@fabrikam.example", title: "SOC Liaison", phone: "+1-555-0144", account_sys_id: "acct_fabrikam", account_name: "Fabrikam Financial", source_table: "sys_user" },
];

const MOCK_PRODUCTS: ServiceNowProductOption[] = [
  { sys_id: "prod_s1", name: "Managed EDR — SentinelOne", model_number: "MDR-S1-ENT", manufacturer: "SentinelOne", class_name: "cmdb_software_product_model" },
  { sys_id: "prod_splunk", name: "Managed SIEM — Splunk ES", model_number: "MSIEM-SPL-ES", manufacturer: "Splunk", class_name: "cmdb_software_product_model" },
  { sys_id: "prod_email", name: "Email Defense — Harmony", model_number: "MED-CP-HEC", manufacturer: "Check Point", class_name: "cmdb_software_product_model" },
];

const MOCK_GROUPS: ServiceNowGroupOption[] = [
  { sys_id: "grp_soc_t2", name: "SOC Tier-2 Escalations", description: "Managed SOC escalation queue" },
  { sys_id: "grp_ir", name: "Incident Response", description: "Major incident containment & forensics" },
  { sys_id: "grp_iam", name: "Identity & Access Operations", description: "Account lockout & credential rotation" },
];

const MOCK_ASSIGNEES: ServiceNowAssigneeOption[] = [
  { sys_id: "usr_elena", name: "Elena Vance", email: "evance@soc.example", title: "Senior IR Analyst" },
  { sys_id: "usr_marcus", name: "Marcus Chen", email: "mchen@soc.example", title: "Tier-2 SOC Lead" },
  { sys_id: "usr_priya", name: "Priya Patel", email: "ppatel@soc.example", title: "CSM Technical Lead" },
];

const MOCK_CIS: ServiceNowCiOption[] = [
  { sys_id: "ci_ws_fin_042", name: "WS-FIN-042.example", fqdn: "ws-fin-042.acme.example", ip_address: "198.51.100.10", class_name: "cmdb_ci_computer" },
  { sys_id: "ci_srv_app_19", name: "SRV-APP-19.example", fqdn: "srv-app-19.globex.example", ip_address: "198.51.100.19", class_name: "cmdb_ci_win_server" },
];

const MOCK_CATALOG_ITEMS: ServiceNowCatalogItemOption[] = [
  { sys_id: "cat_host_iso", name: "Endpoint Containment & Remediation", short_description: "Isolate compromised endpoint and collect triage package.", category: "Security Operations" },
  { sys_id: "cat_cred_rot", name: "Emergency Credential Rotation", short_description: "Revoke active sessions and rotate compromised account credentials.", category: "Identity & Access" },
  { sys_id: "cat_fw_block", name: "Perimeter Firewall IOC Block", short_description: "Add malicious C2 IP/domain to egress block list.", category: "Network Security" },
];

const MOCK_CHOICES: Record<string, ServiceNowChoiceOption[]> = {
  category: [
    { value: "security", label: "Security", dependent_value: "" },
    { value: "product", label: "Product", dependent_value: "" },
    { value: "technical", label: "Technical", dependent_value: "" },
    { value: "inquiry", label: "Inquiry", dependent_value: "" },
  ],
  subcategory: [
    { value: "malware_c2", label: "Malware / C2", dependent_value: "security" },
    { value: "phishing", label: "Phishing / BEC", dependent_value: "security" },
    { value: "credential_access", label: "Credential Access", dependent_value: "security" },
    { value: "agent_health", label: "Agent / Sensor Issue", dependent_value: "product" },
    { value: "tuning_request", label: "Detection Tuning", dependent_value: "technical" },
    { value: "general_question", label: "General Inquiry", dependent_value: "inquiry" },
  ],
  contact_type: [
    { value: "alert", label: "Alert / SIEM", dependent_value: "" },
    { value: "email", label: "Email", dependent_value: "" },
    { value: "phone", label: "Phone", dependent_value: "" },
    { value: "self-service", label: "Self-Service Portal", dependent_value: "" },
  ],
  urgency: [
    { value: "1", label: "1 - Critical", dependent_value: "" },
    { value: "2", label: "2 - High", dependent_value: "" },
    { value: "3", label: "3 - Medium", dependent_value: "" },
    { value: "4", label: "4 - Low", dependent_value: "" },
    { value: "5", label: "5 - Planning", dependent_value: "" },
  ],
  impact: [
    { value: "1", label: "1 - Enterprise", dependent_value: "" },
    { value: "2", label: "2 - Site / Department", dependent_value: "" },
    { value: "3", label: "3 - Single User / Host", dependent_value: "" },
    { value: "4", label: "4 - Minor", dependent_value: "" },
    { value: "5", label: "5 - Informational", dependent_value: "" },
  ],
};

function sanitizeSlackSlug(raw: string): string {
  const cleaned = raw
    .toLowerCase()
    .replace(/[^a-z0-9-_]+/g, "-")
    .replace(/^-+|-+$/g, "");
  return (cleaned || "inc-soc-alert").slice(0, 80);
}

function matchesQuery(q: string, fields: string[]): boolean {
  if (!q) return true;
  return fields.some((f) => f.toLowerCase().includes(q));
}

function inferSourceForPreview(alertId: string, explicitSource?: string): string {
  const s = (explicitSource ?? "").trim().toLowerCase();
  if (s) return s;
  const id = alertId.trim().toLowerCase();
  if (id.startsWith("cp-email") || id.startsWith("alert_cp")) return "checkpoint_harmony_email";
  if (id.startsWith("misp") || id.startsWith("alert_misp")) return "misp";
  if (id.startsWith("wiz") || id.startsWith("alert_wiz")) return "wiz";
  if (id.startsWith("kb4") || id.startsWith("alert_kb4")) return "knowbe4_phisher";
  return "";
}

function previewSourceRequiresConfirm(
  source: string,
  actionId: string,
  status: string,
  disposition: string,
): boolean {
  const src = source.trim().toLowerCase();
  const actId = actionId.trim().toLowerCase();
  const st = status.trim().toLowerCase();
  const disp = disposition.trim().toLowerCase();
  if (src === "misp" && disp === "false_positive") return true;
  if (src === "wiz" && st === "rejected") return true;
  if (src === "checkpoint_harmony_email" && disp === "false_positive") return true;
  const prov = src ? DEFAULT_BUILT_IN_PROVIDERS.find((p) => p.id === src) : undefined;
  if (prov) {
    const spec = prov.actions.find((x) => x.id === actId);
    return Boolean(spec?.requires_confirmation || spec?.risk_level === "destructive");
  }
  return Boolean(
    actId &&
      DEFAULT_BUILT_IN_PROVIDERS.some((p) =>
        p.actions.some((x) => x.id === actId && (x.requires_confirmation || x.risk_level === "destructive")),
      ),
  );
}

export interface TrioDevPreviewOptions {
  getAlertSource?: (alertId: string) => string | undefined;
  closeSourceAlert?: (args: {
    alertId: string;
    actionId: string;
    status: string;
    disposition: string;
    comment: string;
    confirmedSource: boolean;
  }) => { closed: boolean; synced: boolean; message: string };
}

export function buildTrioDevPreviewHandlers(
  options?: TrioDevPreviewOptions,
): Record<string, (args: Record<string, unknown>) => unknown> {
  let snowCounter = 4100;
  let xmCounter = 810;
  const slackChannels: SlackChannelInfo[] = [
    { id: "C01SOCALERT", name: "soc-alerts", is_private: false },
    { id: "C02IRESC", name: "ir-escalations", is_private: true },
    { id: "C03THREATHUNT", name: "threat-hunting", is_private: false },
  ];
  let grafanaInstances: GrafanaInstanceSummary[] = [
    {
      id: "default",
      name: "Primary SOC Grafana",
      base_url: "grafana.example.invalid",
      auth_mode: "bearer",
      username: "",
      org_id: "1",
      default_loki_uid: "loki-prod",
      default_prom_uid: "prom-prod",
      loki_direct_url: "",
      enabled: true,
      has_token: true,
      has_password: false,
      secret_source: "local_vault",
    },
  ];

  return {
    hydrate_servicenow_options: (a): ServiceNowHydrateOptionsResult => {
      const table = String(a.table || "sn_customerservice_case");
      const q = String(a.query || "").trim().toLowerCase();
      const accountSysId = String(a.accountSysId || "").trim();
      const limit = typeof a.limit === "number" && a.limit > 0 ? a.limit : 50;

      const accounts = MOCK_ACCOUNTS.filter((x) => matchesQuery(q, [x.name, x.number])).slice(0, limit);
      const contacts = MOCK_CONTACTS.filter(
        (x) =>
          (!accountSysId || x.account_sys_id === accountSysId) &&
          matchesQuery(q, [x.name, x.email, x.title, x.account_name]),
      ).slice(0, limit);
      const products = MOCK_PRODUCTS.filter((x) =>
        matchesQuery(q, [x.name, x.model_number, x.manufacturer]),
      ).slice(0, limit);
      const groups = MOCK_GROUPS.filter((x) => matchesQuery(q, [x.name, x.description])).slice(0, limit);
      const assignees = MOCK_ASSIGNEES.filter((x) => matchesQuery(q, [x.name, x.email, x.title])).slice(0, limit);
      const cis = MOCK_CIS.filter((x) => matchesQuery(q, [x.name, x.fqdn, x.ip_address])).slice(0, limit);
      const catalog_items = MOCK_CATALOG_ITEMS.filter((x) =>
        matchesQuery(q, [x.name, x.short_description, x.category]),
      ).slice(0, limit);

      return {
        ok: true,
        table,
        accounts,
        contacts,
        products,
        groups,
        assignees,
        cis,
        catalog_items,
        choices: MOCK_CHOICES,
        warnings: [],
        message: `Hydrated ${accounts.length} account(s), ${contacts.length} contact(s), ${products.length} product(s), ${catalog_items.length} catalog item(s) for ${table}.`,
      };
    },
    get_servicenow_catalog_item: (a): ServiceNowCatalogItemDetailResult => {
      const catItemSysId = String(a.catItemSysId || "");
      const item = MOCK_CATALOG_ITEMS.find((c) => c.sys_id === catItemSysId);
      if (!item) {
        return {
          ok: false,
          sys_id: catItemSysId,
          name: "",
          short_description: "",
          variables: [],
          message: `Catalog item '${catItemSysId}' not found.`,
        };
      }
      if (catItemSysId === "cat_cred_rot") {
        return {
          ok: true,
          sys_id: item.sys_id,
          name: item.name,
          short_description: item.short_description,
          variables: [
            { name: "affected_account", label: "Affected User / Service Account", field_type: "single_line_text", mandatory: true, default_value: "", reference: "sys_user", choices: [] },
            { name: "revoke_mfa", label: "Revoke Active MFA Sessions", field_type: "select_box", mandatory: true, default_value: "yes", reference: "", choices: [{ value: "yes", label: "Yes — Immediate Revoke" }, { value: "no", label: "No — Password Only" }] },
            { name: "justification", label: "SOC Escalation Context", field_type: "multi_line_text", mandatory: false, default_value: "", reference: "", choices: [] },
          ],
          message: `Loaded 3 variable(s) for ${item.name}.`,
        };
      }
      return {
        ok: true,
        sys_id: item.sys_id,
        name: item.name,
        short_description: item.short_description,
        variables: [
          { name: "target_host", label: "Target Hostname / IP", field_type: "single_line_text", mandatory: true, default_value: "", reference: "cmdb_ci", choices: [] },
          { name: "containment_action", label: "Containment Mode", field_type: "select_box", mandatory: true, default_value: "network_isolate", reference: "", choices: [{ value: "network_isolate", label: "Network Isolate Host" }, { value: "triage_only", label: "Collect Forensic Triage Only" }] },
          { name: "notify_owner", label: "Notify Asset Owner", field_type: "checkbox", mandatory: false, default_value: "true", reference: "", choices: [] },
        ],
        message: `Loaded 3 variable(s) for ${item.name}.`,
      };
    },
    escalate_to_servicenow_and_close_source: (a): ServiceNowEscalateAndCloseResult => {
      const inp = (a.input && typeof a.input === "object" ? a.input : a) as Record<string, unknown>;
      const table = String(inp.table || "sn_customerservice_case");
      const deny = (message: string): ServiceNowEscalateAndCloseResult => ({
        ok: false, snow_ok: false, snow_table: table, snow_sys_id: "", snow_number: "",
        snow_request_number: "", snow_url: "", closing_note: "", source_closed: false,
        source_synced: false, source_message: "", message,
      });
      if (table === "sn_si_incident" && (inp.confirmed_snow ?? inp.confirmedSnow) !== true) {
        return deny("Explicit confirmation is required before escalating to ServiceNow SecOps SIR (sn_si_incident).");
      }
      const alertId = String(inp.alert_id ?? inp.alertId ?? "");
      const sourceActionId = String(inp.source_action_id ?? inp.sourceActionId ?? "close_true_positive");
      const sourceStatus = String(inp.source_status ?? inp.sourceStatus ?? "closed");
      const sourceDisposition = String(inp.source_disposition ?? inp.sourceDisposition ?? "true_positive");
      if ((inp.close_source ?? inp.closeSource) === true) {
        const src = inferSourceForPreview(alertId, options?.getAlertSource?.(alertId) ?? String(inp.source ?? ""));
        if (previewSourceRequiresConfirm(src, sourceActionId, sourceStatus, sourceDisposition) && (inp.confirmed_source ?? inp.confirmedSource) !== true) {
          return deny(`Explicit confirmation is required before closing source alert '${alertId}' (${src || sourceActionId}).`);
        }
      }
      snowCounter += 1;
      const prefix =
        table === "sn_customerservice_case"
          ? "CS"
          : table === "sc_req_item"
            ? "RITM"
            : table === "sn_si_incident"
              ? "SIR"
              : "INC";
      const number = `${prefix}00${snowCounter}`;
      const reqNumber = table === "sc_req_item" ? `REQ00${snowCounter}` : "";
      const sysId = `sys_${table}_${snowCounter}`;
      const rawAi = String(inp.ai_description ?? inp.aiDescription ?? inp.short_description ?? inp.shortDescription ?? "").trim().replace(/\.+$/, "");
      const closingNote = rawAi ? `${rawAi}. Escalated via ${number}` : `Escalated via ${number}`;

      const closeSource = (inp.close_source ?? inp.closeSource) === true;
      let sourceClosed = false;
      let sourceSynced = false;
      let sourceMessage = "Source alert left open (closeSource=false).";
      if (closeSource) {
        if (options?.closeSourceAlert) {
          const closedRes = options.closeSourceAlert({
            alertId,
            actionId: sourceActionId,
            status: sourceStatus,
            disposition: sourceDisposition,
            comment: closingNote,
            confirmedSource: (inp.confirmed_source ?? inp.confirmedSource) === true,
          });
          sourceClosed = closedRes.closed;
          sourceSynced = closedRes.synced;
          sourceMessage = closedRes.message;
        } else {
          sourceClosed = true;
          sourceSynced = true;
          sourceMessage = `Closed alert ${alertId} (${sourceStatus}) with SNOW reference ${number}.`;
        }
      }

      return {
        ok: closeSource ? sourceClosed : true,
        snow_ok: true,
        snow_table: table,
        snow_sys_id: sysId,
        snow_number: number,
        snow_request_number: reqNumber,
        snow_url: `instance.service-now.example/nav_to.do?uri=${table}.do?sys_id=${sysId}`,
        closing_note: closingNote,
        source_closed: sourceClosed,
        source_synced: sourceSynced,
        source_message: sourceMessage,
        message: reqNumber
          ? `Created ServiceNow ${table} ${number} (Parent ${reqNumber}).`
          : `Created ServiceNow ${table} ${number}.`,
      };
    },
    escalate_alert_to_servicenow: (a): ServiceNowEscalationResult => {
      const table = String(a.table || "incident");
      if (table === "sn_si_incident" && a.confirmed !== true) {
        return {
          ok: false,
          sys_id: "",
          number: "",
          url: "",
          message: "Explicit confirmation is required before escalating to ServiceNow SecOps SIR (sn_si_incident).",
        };
      }
      snowCounter += 1;
      const prefix = table === "sn_si_incident" ? "SIR" : "INC";
      const number = `${prefix}00${snowCounter}`;
      const sysId = `sys_${table}_${snowCounter}`;
      return {
        ok: true,
        sys_id: sysId,
        number,
        url: `instance.service-now.example/nav_to.do?uri=${table}.do?sys_id=${sysId}`,
        message: `Created ServiceNow ${table} ticket ${number} (urgency=${String(a.urgency || "2")}, impact=${String(a.impact || "2")}).`,
      };
    },
    get_xmatters_on_call: (a): XMattersOnCallResult => {
      const group = String(a.group || "SOC Tier-2 On-Call");
      return {
        ok: true,
        group,
        responders: [
          { name: "Elena Vance", target_name: "evance", shift: "Primary 24x7 Shift", escalation_order: 1 },
          { name: "Marcus Chen", target_name: "mchen", shift: "Secondary Escalation", escalation_order: 2 },
        ],
        message: `Loaded 2 active on-call responder(s) for ${group}.`,
      };
    },
    page_on_call_xmatters: (a): XMattersPageResult => {
      if (a.confirmed !== true) {
        return {
          ok: false,
          id: "",
          status: "DENIED",
          on_call_summary: "",
          message: "Explicit confirmation is required before paging xMatters on-call responders.",
        };
      }
      xmCounter += 1;
      const group = String(a.targetGroup || "SOC Tier-2 On-Call");
      const createInc = Boolean(a.createIncident);
      const id = createInc ? `XM-INC-${xmCounter}` : `XM-EVT-${xmCounter}`;
      return {
        ok: true,
        id,
        status: "ACTIVE",
        on_call_summary: `${group}: Elena Vance (Primary), Marcus Chen (Secondary)`,
        message: `Paged ${group} via xMatters (${id}, priority=${String(a.priority || "high")}).`,
      };
    },
    list_slack_channels: (): SlackChannelListResult => ({
      ok: true,
      channels: slackChannels.map((c) => ({ ...c })),
      message: `Loaded ${slackChannels.length} Slack channel(s).`,
    }),
    slack_escalate_or_war_room: (a): SlackEscalateResult => {
      const mode = String(a.mode || "post_alert");
      const ts = `${Math.floor(Date.now() / 1000)}.001400`;
      if (mode === "create_war_room") {
        if (a.confirmed !== true) {
          return {
            ok: false,
            channel_id: "",
            channel_name: "",
            ts: "",
            message: "Explicit confirmation is required before creating a private Slack war room.",
          };
        }
        const slug = sanitizeSlackSlug(String(a.warRoomSlug || `inc-${String(a.alertId || "alert")}`));
        const channelId = `C99WR${String(Date.now()).slice(-4)}`;
        const created: SlackChannelInfo = { id: channelId, name: slug, is_private: true };
        slackChannels.unshift(created);
        return {
          ok: true,
          channel_id: channelId,
          channel_name: slug,
          ts,
          message: `Created private Slack war room #${slug} (${channelId}) and posted initial incident briefing.`,
        };
      }
      const targetId = String(a.channelId || slackChannels[0]?.id || "C01SOCALERT");
      const target = slackChannels.find((c) => c.id === targetId) ?? slackChannels[0];
      return {
        ok: true,
        channel_id: target.id,
        channel_name: target.name,
        ts,
        message: `Posted Block Kit alert escalation to #${target.name}.`,
      };
    },
    list_grafana_instances: (): GrafanaInstanceSummary[] =>
      grafanaInstances.map((g) => ({ ...g })),
    save_grafana_instances: (a) => {
      const incoming = (a.instances as GrafanaInstanceInput[] | undefined) ?? [];
      const secretsMap = (a.instanceSecrets as Record<string, GrafanaInstanceSecretInput> | undefined) ?? {};
      const prevById = new Map(grafanaInstances.map((g) => [g.id, g]));
      grafanaInstances = incoming.map((inst) => {
        const prev = prevById.get(inst.id);
        const sec = secretsMap[inst.id];
        const hasToken = sec?.clear_token ? false : Boolean(sec?.api_token || prev?.has_token);
        const hasPassword = sec?.clear_password ? false : Boolean(sec?.password || prev?.has_password);
        return {
          ...inst,
          has_token: hasToken,
          has_password: hasPassword,
          secret_source: hasToken || hasPassword ? "local_vault" : "unset",
        };
      });
      return null;
    },
    test_grafana_connection: (a): GrafanaConnectionTestReport => {
      const targetId = String(a.instanceId ?? "").trim();
      const targets = targetId
        ? grafanaInstances.filter((g) => g.id === targetId)
        : grafanaInstances;
      const results = targets.map((g) => ({
        instance_id: g.id,
        name: g.name,
        base_url: g.base_url,
        ok: Boolean(g.base_url),
        detail: g.base_url ? `Org #${g.org_id || "1"} reachable (preview)` : "Base URL unset",
        error: g.base_url ? null : "Base URL is required",
        loki_datasources: 1,
        prom_datasources: 1,
        total_datasources: 2,
      }));
      return { ok: results.length > 0 && results.every((r) => r.ok), results };
    },
    query_grafana_loki: (a) => ({
      instance_id: String(a.instanceId ?? "default"),
      query: String(a.query ?? ""),
      entries: [],
      explore_url: "grafana.example.invalid/explore",
    }),
    query_grafana_promql: (a) => ({
      instance_id: String(a.instanceId ?? "default"),
      query: String(a.query ?? ""),
      series: [],
      explore_url: "grafana.example.invalid/explore",
    }),
    search_grafana_dashboards: () => [
      { uid: "soc-auth-overview", title: "SOC Auth & Ingress Telemetry", folder_title: "Security", tags: ["soc"] },
    ],
    get_grafana_dashboard: (a) => ({
      uid: String(a.uid ?? "soc-auth-overview"),
      title: "SOC Auth & Ingress Telemetry",
      panels: [],
      variables: [],
      url: `grafana.example.invalid/d/${encodeURIComponent(String(a.uid ?? "soc-auth-overview"))}`,
    }),
    build_grafana_deep_link: (a) => {
      const uid = encodeURIComponent(String(a.targetUid ?? "soc-auth-overview"));
      return a.kind === "explore"
        ? `grafana.example.invalid/explore?left=${uid}`
        : `grafana.example.invalid/d/${uid}`;
    },
  };
}
