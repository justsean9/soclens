use super::{
    choice, enabled_flag, flag, instances_json, secret, text, url, verify_ssl, SettingSpec,
    SETTING_SCOPE_PERSONAL,
};

/// Core 5 SOC connectors + OSINT + Database + Network + Workspace setting specs.
pub(super) const CORE_SETTING_SPECS: &[SettingSpec] = &[
    // Recorded Future
    secret(
        "rf_api_token",
        "recorded_future",
        "RF Core API Token",
        "Primary Recorded Future API token (X-RFToken).",
    )
    .with_scope(SETTING_SCOPE_PERSONAL),
    url(
        "rf_base_url",
        "recorded_future",
        "RF Core Base URL",
        "https://api.recordedfuture.com",
        "Base URL for Recorded Future Core REST APIs.",
    ),
    verify_ssl("rf_verify_ssl", "recorded_future", "RF SSL Verification"),
    secret(
        "rf_sandbox_token",
        "recorded_future",
        "RF Sandbox Token",
        "Optional Recorded Future Sandbox token.",
    ),
    url(
        "rf_sandbox_base_url",
        "recorded_future",
        "RF Sandbox Base URL",
        "",
        "Optional Recorded Future Sandbox API base URL.",
    ),
    url(
        "rf_asi_base_url",
        "recorded_future",
        "RF Attack Surface Base URL",
        "",
        "Optional Recorded Future Attack Surface Intelligence base URL.",
    ),
    url(
        "rf_pfi_base_url",
        "recorded_future",
        "RF Payment Fraud Base URL",
        "",
        "Optional Recorded Future Payment Fraud Intelligence base URL.",
    ),
    url(
        "rf_riskrecon_base_url",
        "recorded_future",
        "RF RiskRecon Base URL",
        "",
        "Optional Recorded Future RiskRecon API base URL.",
    ),
    instances_json(
        "recorded_future_instances_json",
        "recorded_future",
        "Additional Recorded Future Instances (JSON Metadata)",
    ),
    enabled_flag(
        "recorded_future_enabled",
        "recorded_future",
        "Enable Recorded Future Integration",
    ),
    // Splunk & Splunk ES
    url(
        "splunk_host",
        "splunk",
        "Splunk Management Host",
        "",
        "Splunk management API URL (default port 8089).",
    ),
    url(
        "splunk_web_url",
        "splunk",
        "Splunk Web UI URL",
        "",
        "Optional Splunk Web UI base URL for event deep-links (defaults to splunk_host with port 8000).",
    ),
    secret(
        "splunk_token",
        "splunk",
        "Splunk Bearer Token",
        "Preferred Splunk REST authentication token.",
    )
    .with_scope(SETTING_SCOPE_PERSONAL),
    text(
        "splunk_username",
        "splunk",
        "Splunk Username",
        "",
        "Splunk username (used when Bearer token is not set).",
    ),
    text(
        "splunk_es_user",
        "splunk",
        "Splunk ES User Profile (Default Owner)",
        "",
        "Splunk ES username used as owner when assigning or closing notables as self.",
    )
    .with_scope(SETTING_SCOPE_PERSONAL),
    secret(
        "splunk_password",
        "splunk",
        "Splunk Password",
        "Splunk password paired with Splunk Username.",
    ),
    text(
        "splunk_app",
        "splunk",
        "Splunk App Namespace",
        "SplunkEnterpriseSecuritySuite",
        "Target Splunk app context for saved searches.",
    ),
    verify_ssl("splunk_verify_ssl", "splunk", "Splunk SSL Verification"),
    text(
        "splunk_es_tenant_field",
        "splunk",
        "Splunk ES Tenant Field",
        "tenant_id",
        "Primary field name for tenant extraction on ES notables.",
    ),
    text(
        "splunk_es_tenant_aliases",
        "splunk",
        "Splunk ES Tenant Aliases",
        "org_id,client_code,customer_id",
        "Fallback tenant field aliases (CSV).",
    ),
    instances_json(
        "splunk_instances_json",
        "splunk",
        "Additional Splunk Instances (JSON Metadata)",
    ),
    enabled_flag(
        "splunk_enabled",
        "splunk",
        "Enable Splunk & Splunk ES Integration",
    ),
    // SentinelOne
    url(
        "s1_console_url",
        "sentinelone",
        "SentinelOne Console URL",
        "",
        "SentinelOne management console URL.",
    ),
    secret(
        "s1_api_token",
        "sentinelone",
        "SentinelOne API Token",
        "SentinelOne API token.",
    )
    .with_scope(SETTING_SCOPE_PERSONAL),
    verify_ssl("s1_verify_ssl", "sentinelone", "SentinelOne SSL Verification"),
    instances_json(
        "sentinelone_instances_json",
        "sentinelone",
        "Additional SentinelOne Instances (JSON Metadata)",
    ),
    enabled_flag(
        "sentinelone_enabled",
        "sentinelone",
        "Enable SentinelOne Integration",
    ),
    // Check Point Harmony Email
    url(
        "checkpoint_email_api_url",
        "checkpoint_email",
        "Check Point Harmony Email API URL",
        "",
        "Check Point Infinity Portal / Harmony Email API base URL.",
    ),
    text(
        "checkpoint_email_client_id",
        "checkpoint_email",
        "Check Point API Client ID",
        "",
        "Check Point Infinity Portal OAuth2 Client ID.",
    ),
    secret(
        "checkpoint_email_client_secret",
        "checkpoint_email",
        "Check Point API Client Secret",
        "Check Point Infinity Portal OAuth2 Client Secret.",
    ),
    choice(
        "checkpoint_email_region",
        "checkpoint_email",
        "Check Point Cloud Region",
        "us",
        "Check Point Harmony Email regional API gateway.",
        &["us", "eu", "au", "ca", "uk", "ae", "in"],
    ),
    instances_json(
        "checkpoint_email_instances_json",
        "checkpoint_email",
        "Additional Check Point Email Instances (JSON Metadata)",
    ),
    flag(
        "checkpoint_email_enabled",
        "checkpoint_email",
        "Enable Check Point Email Polling",
        "false",
        "Enable outbound alert polling and closeout writeback for Check Point Harmony Email.",
    ),
    // KnowBe4 PhishER / KMSAT
    url(
        "knowbe4_phisher_api_url",
        "knowbe4",
        "KnowBe4 PhishER GraphQL URL",
        "",
        "KnowBe4 PhishER GraphQL API endpoint URL.",
    ),
    secret(
        "knowbe4_phisher_api_token",
        "knowbe4",
        "KnowBe4 PhishER API Token",
        "KnowBe4 PhishER API bearer token.",
    ),
    url(
        "knowbe4_kmsat_api_url",
        "knowbe4",
        "KnowBe4 KMSAT Reporting URL",
        "",
        "KnowBe4 KMSAT Reporting API base URL.",
    ),
    secret(
        "knowbe4_kmsat_api_token",
        "knowbe4",
        "KnowBe4 KMSAT API Token",
        "KnowBe4 KMSAT Reporting API bearer token.",
    ),
    instances_json(
        "knowbe4_instances_json",
        "knowbe4",
        "Additional KnowBe4 Instances (JSON Metadata)",
    ),
    flag(
        "knowbe4_enabled",
        "knowbe4",
        "Enable KnowBe4 Polling",
        "false",
        "Enable outbound alert polling and closeout writeback for KnowBe4 PhishER / KMSAT.",
    ),
    // OSINT
    secret(
        "virustotal_api_key",
        "osint",
        "VirusTotal API Key",
        "VirusTotal v3 API key.",
    ),
    secret(
        "abuseipdb_api_key",
        "osint",
        "AbuseIPDB API Key",
        "AbuseIPDB v2 API key.",
    ),
    secret(
        "greynoise_api_key",
        "osint",
        "GreyNoise API Key",
        "GreyNoise API key.",
    ),
    secret(
        "urlscan_api_key",
        "osint",
        "URLScan.io API Key",
        "URLScan.io API key.",
    ),
    secret(
        "alienvault_otx_api_key",
        "osint",
        "AlienVault OTX API Key",
        "AlienVault OTX API key.",
    ),
    secret(
        "pulsedive_api_key",
        "osint",
        "Pulsedive API Key",
        "Pulsedive API key.",
    ),
    secret(
        "abusech_auth_key",
        "osint",
        "abuse.ch Auth-Key",
        "Shared abuse.ch Auth-Key header for ThreatFox, MalwareBazaar, URLhaus, and Feodo Tracker.",
    ),
    enabled_flag(
        "osint_enabled",
        "osint",
        "Enable Passive OSINT Feeds",
    ),
    // Database & Storage
    choice(
        "db_backend",
        "database",
        "Database Backend",
        "sqlite",
        "Local SQLite or shared Team PostgreSQL (LISTEN/NOTIFY).",
        &["sqlite", "postgres"],
    )
    .with_scope(SETTING_SCOPE_PERSONAL),
    secret(
        "db_dsn",
        "database",
        "PostgreSQL DSN",
        "PostgreSQL connection URI when db_backend=postgres.",
    )
    .with_scope(SETTING_SCOPE_PERSONAL),
    // Network
    flag(
        "allow_insecure_certs",
        "network",
        "Allow Insecure TLS Certificates",
        "false",
        "Globally bypass TLS certificate verification for all outbound HTTPS connectors, AI providers, OSINT feeds, PAM clients, and PostgreSQL connections. Default: false (strict TLS 1.2+ verification). Prefer Custom CA Bundle for internal PKI when possible.",
    ),
    verify_ssl("verify_ssl", "network", "Global SSL Verification"),
    text(
        "ca_bundle",
        "network",
        "Custom CA Bundle Path",
        "",
        "Path to enterprise PEM CA bundle.",
    ),
    url(
        "https_proxy",
        "network",
        "HTTPS Proxy URL",
        "",
        "Optional outbound HTTPS proxy.",
    ),
    // Workspace
    text(
        "soclens_timezone",
        "workspace",
        "Display Timezone",
        "America/New_York",
        "IANA timezone (e.g. America/New_York, UTC, local).",
    )
    .with_scope(SETTING_SCOPE_PERSONAL),
    text(
        "soclens_analyst_id",
        "workspace",
        "Manual Analyst ID",
        "",
        "Optional analyst identity override (blank = OS auto-detect).",
    )
    .with_scope(SETTING_SCOPE_PERSONAL),
    text(
        "soclens_default_table_fields",
        "workspace",
        "Sigma Default Table Fields",
        "_time,host,user,Image,CommandLine",
        "Default SPL | table fields for Sigma conversion.",
    )
    .with_scope(SETTING_SCOPE_PERSONAL),
    text(
        "soclens_default_suppress_fields",
        "workspace",
        "Sigma Default Suppress Fields",
        "host,user",
        "Default ES notable suppression fields.",
    )
    .with_scope(SETTING_SCOPE_PERSONAL),
    text(
        "soclens_tenant_field",
        "workspace",
        "Default Tenant Field",
        "",
        "Optional tenant field appended to Sigma SPL outputs.",
    ),
    text(
        "protected_blocklist_cidrs",
        "workspace",
        "Protected Blocklist CIDRs / IPs",
        "",
        "Comma/newline-separated protected IPv4/IPv6 addresses or CIDRs excluded from automated IP blocking.",
    ),
    text(
        "protected_email_domains",
        "workspace",
        "Protected Email Domains",
        "",
        "Comma/newline-separated protected domains (and subdomains) excluded from automated email sender/domain blocking. Internationalized domain names (IDNs) require ASCII punycode (xn--...).",
    ),
    text(
        "max_ip_block_duration_days",
        "workspace",
        "Max IP Block Duration (Days)",
        "30",
        "Maximum containment block TTL in days (1-365; default 30).",
    ),
    text(
        "idle_auto_lock_minutes",
        "workspace",
        "Idle Auto-Lock Timeout (Minutes)",
        "15",
        "Minutes of inactivity before elevated role sessions automatically lock (0 disables; valid range 0-480, up to 8 hours).",
    ),
    text(
        "token_expiry_warning_days",
        "workspace",
        "Token Expiration Warning (Days)",
        "14",
        "Days before credential or API token expiration to show a renewal warning.",
    )
    .with_scope(SETTING_SCOPE_PERSONAL),
];
