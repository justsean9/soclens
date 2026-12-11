use super::{auto_learn, choice, enabled_flag, secret, text, url, verify_ssl, SettingSpec};

const SALESFORCE_AUTH_MODES: &[&str] = &[
    "oauth2_client_credentials",
    "oauth2_refresh_token",
    "oauth2_password",
    "bearer_token",
];

/// Salesforce Service Cloud (Cases, Accounts, Contacts, Queues & Ticketing) settings.
pub(super) const SALESFORCE_SETTING_SPECS: &[SettingSpec] = &[
    text(
        "salesforce_name",
        "salesforce",
        "Salesforce Display Name",
        "",
        "Friendly display name for the Primary Salesforce instance.",
    ),
    url(
        "salesforce_api_url",
        "salesforce",
        "Salesforce API Base URL",
        "",
        "Primary Salesforce My Domain REST API base URL (e.g. https://sim-org.my.salesforce.example.com).",
    ),
    url(
        "salesforce_login_url",
        "salesforce",
        "Salesforce OAuth Login URL",
        "",
        "Optional OAuth2 token endpoint host (defaults to API URL or https://login.salesforce.example.com).",
    ),
    url(
        "salesforce_web_base_url",
        "salesforce",
        "Salesforce Lightning Web Base URL",
        "",
        "Separated Lightning Web Portal base URL for clickable Case deep-links (e.g. https://sim-org.lightning.force.example.com).",
    ),
    text(
        "salesforce_api_version",
        "salesforce",
        "Salesforce API Version",
        "v60.0",
        "Salesforce REST API version (e.g. v60.0).",
    ),
    choice(
        "salesforce_auth_mode",
        "salesforce",
        "Salesforce Auth Mode",
        "oauth2_client_credentials",
        "Authentication flow for Salesforce Service Cloud REST & SOQL APIs.",
        SALESFORCE_AUTH_MODES,
    ),
    text(
        "salesforce_client_id",
        "salesforce",
        "Salesforce OAuth Client ID",
        "",
        "Connected App / External Client App Consumer Key.",
    ),
    secret(
        "salesforce_client_secret",
        "salesforce",
        "Salesforce OAuth Client Secret",
        "Connected App Consumer Secret stored in the encrypted secret vault or PAM.",
    ),
    text(
        "salesforce_username",
        "salesforce",
        "Salesforce Username",
        "",
        "Integration user login for OAuth2 password grant.",
    ),
    secret(
        "salesforce_password",
        "salesforce",
        "Salesforce Password",
        "Integration user password for OAuth2 password grant.",
    ),
    secret(
        "salesforce_security_token",
        "salesforce",
        "Salesforce Security Token",
        "Optional Salesforce user security token appended for OAuth2 password grant.",
    ),
    secret(
        "salesforce_refresh_token",
        "salesforce",
        "Salesforce OAuth Refresh Token",
        "OAuth2 refresh token for refresh_token grant mode.",
    ),
    secret(
        "salesforce_access_token",
        "salesforce",
        "Salesforce Bearer Access Token",
        "Pre-provisioned Bearer access token for bearer_token auth mode.",
    ),
    text(
        "salesforce_instances_json",
        "salesforce",
        "Additional Salesforce Instances (JSON Metadata)",
        "",
        "Non-secret JSON array of additional Salesforce instance metadata; secrets are stored separately under salesforce_instance_<id>_*.",
    ),
    text(
        "salesforce_sync_interval_mins",
        "salesforce",
        "Reference Hydration Interval (Minutes)",
        "60",
        "Periodic refresh interval in minutes for hydrated Users, Queues, Accounts, Contacts, and Case picklists.",
    ),
    verify_ssl(
        "salesforce_verify_ssl",
        "salesforce",
        "Salesforce SSL Verification",
    ),
    enabled_flag(
        "salesforce_enabled",
        "salesforce",
        "Enable Salesforce Connector",
    ),
    auto_learn(
        "auto_salesforce_learning_enabled",
        "salesforce",
        "Auto-Learn from Salesforce",
    ),
];
