use crate::http_client::{
    build_http_client_with_options, ensure_no_redirect_status, read_bounded_json,
    read_bounded_text, validate_outbound_url, HttpClientOptions, MAX_ERROR_BODY_BYTES,
    MAX_PAYLOAD_BYTES,
};
use crate::splunk::SplunkConnector;
use crate::ConnectorError;
use serde_json::Value;
use soclens_core::redaction::redact_secrets;
use soclens_core::SplunkEsUser;
use soclens_guards::is_forbidden_invisible_char;
use std::collections::HashMap;

pub const MAX_SPLUNK_OWNER_LEN: usize = 128;

fn is_forbidden_owner_delimiter(c: char) -> bool {
    matches!(
        c,
        '|' | ';'
            | '`'
            | '"'
            | '\''
            | '$'
            | '<'
            | '>'
            | '('
            | ')'
            | '['
            | ']'
            | '{'
            | '}'
            | '*'
            | '?'
            | '&'
            | '='
            | '/'
    )
}

/// Strictly validate a Splunk ES / Recorded Future owner identifier (1..=128 bytes,
/// non-"unassigned", zero control chars, whitespace, path traversal `..`, invisible Unicode,
/// or SPL/shell/HTML delimiters).
pub fn validate_splunk_owner(raw: &str) -> Result<String, ConnectorError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("unassigned") {
        return Err(ConnectorError::GuardBlocked(
            "Splunk ES owner cannot be empty or 'unassigned'.".into(),
        ));
    }
    if trimmed.len() > MAX_SPLUNK_OWNER_LEN {
        return Err(ConnectorError::GuardBlocked(format!(
            "Splunk ES owner exceeds {MAX_SPLUNK_OWNER_LEN} bytes."
        )));
    }
    if trimmed.contains("..") {
        return Err(ConnectorError::GuardBlocked(
            "Splunk ES owner cannot contain path traversal sequences ('..').".into(),
        ));
    }
    if trimmed.chars().any(|c| {
        c.is_control()
            || c.is_whitespace()
            || is_forbidden_invisible_char(c)
            || is_forbidden_owner_delimiter(c)
    }) {
        return Err(ConnectorError::GuardBlocked(
            "Splunk ES owner contains disallowed whitespace, control, invisible, or delimiter characters."
                .into(),
        ));
    }
    Ok(trimmed.to_string())
}

fn is_truthy(val: Option<&Value>) -> bool {
    match val {
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_i64().unwrap_or(0) != 0,
        Some(Value::String(s)) => matches!(
            s.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        ),
        _ => false,
    }
}

fn clean_field(content: &Value, keys: &[&str]) -> String {
    keys.iter()
        .find_map(|k| {
            content
                .get(*k)
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
        .map(redact_secrets)
        .unwrap_or_default()
}

fn clean_roles(val: Option<&Value>) -> Vec<String> {
    let mut out = Vec::new();
    match val {
        Some(Value::Array(arr)) => {
            for item in arr {
                if let Some(s) = item.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                    let clean = redact_secrets(s);
                    if !out.iter().any(|r: &String| r.eq_ignore_ascii_case(&clean)) {
                        out.push(clean);
                    }
                }
            }
        }
        Some(Value::String(s)) => {
            for part in s.split([',', ' ']) {
                let p = part.trim();
                if !p.is_empty() {
                    let clean = redact_secrets(p);
                    if !out.iter().any(|r: &String| r.eq_ignore_ascii_case(&clean)) {
                        out.push(clean);
                    }
                }
            }
        }
        _ => {}
    }
    out
}

fn merge_and_sort_users(raw: Vec<SplunkEsUser>) -> Vec<SplunkEsUser> {
    let mut by_key: HashMap<String, SplunkEsUser> = HashMap::new();
    for user in raw {
        let Ok(clean_username) = validate_splunk_owner(&user.username) else {
            continue;
        };
        let key = clean_username.to_ascii_lowercase();
        let entry = SplunkEsUser {
            username: clean_username,
            realname: redact_secrets(user.realname.trim()),
            email: redact_secrets(user.email.trim()),
            roles: user
                .roles
                .into_iter()
                .map(|r| redact_secrets(r.trim()))
                .filter(|r| !r.is_empty())
                .collect(),
        };
        match by_key.get_mut(&key) {
            Some(existing) => {
                if existing.realname.is_empty() && !entry.realname.is_empty() {
                    existing.realname = entry.realname;
                }
                if existing.email.is_empty() && !entry.email.is_empty() {
                    existing.email = entry.email;
                }
                for role in entry.roles {
                    if !existing.roles.iter().any(|r| r.eq_ignore_ascii_case(&role)) {
                        existing.roles.push(role);
                    }
                }
            }
            None => {
                by_key.insert(key, entry);
            }
        }
    }
    let mut users: Vec<SplunkEsUser> = by_key.into_values().collect();
    users.sort_by(|a, b| {
        a.username
            .to_ascii_lowercase()
            .cmp(&b.username.to_ascii_lowercase())
            .then_with(|| a.username.cmp(&b.username))
    });
    users
}

/// Parse `/services/authentication/users?output_mode=json&count=0` entries,
/// excluding disabled/locked-out/empty/`unassigned` accounts, redacting tokens,
/// deduplicating, and sorting alphabetically by username.
pub fn parse_splunk_users_payload(json: &Value) -> Vec<SplunkEsUser> {
    let Some(entries) = json.get("entry").and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries {
        let Some(username) = entry
            .get("name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let content = entry.get("content").unwrap_or(&Value::Null);
        if is_truthy(content.get("disabled")) || is_truthy(content.get("locked-out")) {
            continue;
        }
        out.push(SplunkEsUser {
            username: username.to_string(),
            realname: clean_field(content, &["realname"]),
            email: clean_field(content, &["email"]),
            roles: clean_roles(content.get("roles")),
        });
    }
    merge_and_sort_users(out)
}

/// Parse `/services/authentication/current-context?output_mode=json` fallback for restricted tokens.
pub fn parse_splunk_current_context_payload(json: &Value) -> Option<SplunkEsUser> {
    let content = json.pointer("/entry/0/content")?;
    let username = content
        .get("username")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    let clean_username = validate_splunk_owner(username).ok()?;
    Some(SplunkEsUser {
        username: clean_username,
        realname: clean_field(content, &["realname"]),
        email: clean_field(content, &["email"]),
        roles: clean_roles(content.get("roles")),
    })
}

/// Parse `| inputlookup es_notable_events_owners` fallback rows.
pub fn parse_splunk_owners_lookup_rows(rows: &[Value]) -> Vec<SplunkEsUser> {
    let mut out = Vec::new();
    for row in rows {
        let username = clean_field(row, &["owner", "username", "user", "title"]);
        if username.is_empty() {
            continue;
        }
        out.push(SplunkEsUser {
            username,
            realname: clean_field(row, &["realname", "owner_realname", "name"]),
            email: clean_field(row, &["email"]),
            roles: clean_roles(row.get("roles")),
        });
    }
    merge_and_sort_users(out)
}

impl SplunkConnector {
    /// Fetch the authenticated Splunk user from `/services/authentication/current-context?output_mode=json`.
    /// Fails closed on missing config, redirects, HTTP errors, or missing/malformed username.
    pub async fn fetch_current_context_user_with_http_options(
        &self,
        ca_bundle: Option<&str>,
        https_proxy: Option<&str>,
    ) -> Result<SplunkEsUser, ConnectorError> {
        if self.base_url.trim().is_empty() || !self.has_auth() {
            return Err(ConnectorError::NotConfigured(
                "Splunk URL or credentials not configured.".into(),
            ));
        }
        validate_outbound_url(&self.base_url)?;
        let client = build_http_client_with_options(&HttpClientOptions {
            verify_ssl: self.verify_ssl,
            ca_bundle_path: ca_bundle.or(self.ca_bundle.as_deref()),
            https_proxy,
            timeout_secs: 10,
            connect_timeout_secs: 6,
        })?;
        let base = self.base_url.trim_end_matches('/');
        let ctx_url = format!("{base}/services/authentication/current-context?output_mode=json");
        let tok_opt = (!self.token.trim().is_empty()).then_some(self.token.trim());
        let res = self
            .apply_auth(client.get(&ctx_url))
            .send()
            .await
            .map_err(|e| {
                ConnectorError::Http(crate::osint::scrub_secret(&e.to_string(), tok_opt))
            })?;
        let status = res.status().as_u16();
        ensure_no_redirect_status(status, "Splunk current-context")?;
        if !(200..300).contains(&status) {
            let detail = crate::osint::scrub_secret(
                &read_bounded_text(res, MAX_ERROR_BODY_BYTES)
                    .await
                    .unwrap_or_default(),
                tok_opt,
            );
            return Err(ConnectorError::Upstream { status, detail });
        }
        let json = read_bounded_json(res, MAX_PAYLOAD_BYTES).await?;
        parse_splunk_current_context_payload(&json).ok_or_else(|| ConnectorError::Upstream {
            status: 200,
            detail: "Splunk /services/authentication/current-context did not return a valid authenticated username.".into(),
        })
    }

    /// Hydrate active Splunk ES users via `/services/authentication/users?output_mode=json&count=0`,
    /// falling back to `es_notable_events_owners` lookup + `current-context` if HTTP 403 or empty.
    pub async fn fetch_es_users_with_http_options(
        &self,
        ca_bundle: Option<&str>,
        https_proxy: Option<&str>,
    ) -> Result<Vec<SplunkEsUser>, ConnectorError> {
        if self.base_url.trim().is_empty() || !self.has_auth() {
            return Err(ConnectorError::NotConfigured(
                "Splunk URL or credentials not configured.".into(),
            ));
        }
        validate_outbound_url(&self.base_url)?;
        let client = build_http_client_with_options(&HttpClientOptions {
            verify_ssl: self.verify_ssl,
            ca_bundle_path: ca_bundle.or(self.ca_bundle.as_deref()),
            https_proxy,
            timeout_secs: 10,
            connect_timeout_secs: 6,
        })?;
        let base = self.base_url.trim_end_matches('/');
        let users_url = format!("{base}/services/authentication/users?output_mode=json&count=0");
        let res = self
            .apply_auth(client.get(&users_url))
            .send()
            .await
            .map_err(|e| ConnectorError::Http(redact_secrets(&e.to_string())))?;
        let status = res.status().as_u16();
        let mut primary_err: Option<ConnectorError> = None;
        if (200..300).contains(&status) {
            let body = read_bounded_text(res, MAX_PAYLOAD_BYTES).await?;
            if let Ok(json) = serde_json::from_str::<Value>(&body) {
                let parsed = parse_splunk_users_payload(&json);
                if !parsed.is_empty() {
                    return Ok(parsed);
                }
            }
        } else if status == 403 {
            let detail = redact_secrets(
                &read_bounded_text(res, MAX_ERROR_BODY_BYTES)
                    .await
                    .unwrap_or_default(),
            );
            primary_err = Some(ConnectorError::Upstream { status, detail });
        } else {
            let detail = redact_secrets(
                &read_bounded_text(res, MAX_ERROR_BODY_BYTES)
                    .await
                    .unwrap_or_default(),
            );
            return Err(ConnectorError::Upstream { status, detail });
        }

        // Fallback when 403 or empty: ES notable owners lookup + current-context self user.
        let mut fallback_users = Vec::new();
        let app = self
            .effective_app()
            .unwrap_or("SplunkEnterpriseSecuritySuite");
        if let Ok(lookup_res) = self
            .oneshot_search_with_http_options(
                "| inputlookup es_notable_events_owners | head 500",
                "-1h",
                "now",
                500,
                Some(app),
                10,
                https_proxy,
            )
            .await
        {
            fallback_users.extend(parse_splunk_owners_lookup_rows(&lookup_res.results));
        }

        let ctx_url = format!("{base}/services/authentication/current-context?output_mode=json");
        if let Ok(ctx_res) = self.apply_auth(client.get(&ctx_url)).send().await {
            if ctx_res.status().is_success() {
                if let Ok(body) = read_bounded_text(ctx_res, MAX_PAYLOAD_BYTES).await {
                    if let Ok(json) = serde_json::from_str::<Value>(&body) {
                        if let Some(self_user) = parse_splunk_current_context_payload(&json) {
                            fallback_users.push(self_user);
                        }
                    }
                }
            }
        }

        let merged = merge_and_sort_users(fallback_users);
        if !merged.is_empty() {
            return Ok(merged);
        }
        if let Some(err) = primary_err {
            return Err(err);
        }
        Ok(Vec::new())
    }

    /// Assign a Splunk ES notable event strictly to `owner` (validating owner fail-closed).
    pub async fn assign_notable_owner_with_http_options(
        &self,
        event_id: &str,
        owner: &str,
        https_proxy: Option<&str>,
    ) -> Result<(), ConnectorError> {
        self.assign_notable_owner_with_ca_and_proxy(
            event_id,
            owner,
            self.ca_bundle.as_deref(),
            https_proxy,
        )
        .await
    }

    /// Assign a Splunk ES notable event strictly to `owner` with explicit CA bundle & proxy.
    pub async fn assign_notable_owner_with_ca_and_proxy(
        &self,
        event_id: &str,
        owner: &str,
        ca_bundle: Option<&str>,
        https_proxy: Option<&str>,
    ) -> Result<(), ConnectorError> {
        let clean_owner = validate_splunk_owner(owner)?;
        let mut conn = self.clone();
        if ca_bundle.is_some() {
            conn.ca_bundle = ca_bundle.map(str::to_string);
        }
        conn.update_notable_with_http_options(
            event_id,
            "",
            "",
            "",
            Some(&clean_owner),
            None,
            https_proxy,
        )
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::splunk::{build_mc_bulk_update_payload, validate_mc_bulk_update_response};

    #[test]
    fn parses_splunk_users_filters_disabled_dedupes_sorts_and_redacts() {
        let secret = ["sk-proj-", "abcdefghijklmnopqrstuvwxyz1234"].concat();
        let payload = serde_json::json!({
            "entry": [
                {
                    "name": "sophia.patel",
                    "content": {
                        "realname": format!("Sophia Patel {secret}"),
                        "email": "sophia@example.com",
                        "roles": ["ess_analyst", "user"]
                    }
                },
                {
                    "name": "disabled.user",
                    "content": { "realname": "Disabled", "disabled": true }
                },
                {
                    "name": "disabled.str",
                    "content": { "realname": "Disabled String", "disabled": "1" }
                },
                {
                    "name": "locked.user",
                    "content": { "realname": "Locked Out", "locked-out": "true" }
                },
                {
                    "name": "unassigned",
                    "content": { "realname": "Unassigned" }
                },
                {
                    "name": "   ",
                    "content": { "realname": "Blank" }
                },
                {
                    "name": "daniel.brooks",
                    "content": {
                        "realname": "Daniel Brooks (Tier 3)",
                        "email": "daniel@example.com",
                        "roles": ["ess_admin", "user"]
                    }
                },
                {
                    "name": "DANIEL.BROOKS",
                    "content": {
                        "realname": "",
                        "email": "",
                        "roles": ["power"]
                    }
                },
                {
                    "name": "admin",
                    "content": {
                        "realname": "Administrator",
                        "email": "admin@example.com",
                        "roles": ["admin"]
                    }
                }
            ]
        });

        let users = parse_splunk_users_payload(&payload);
        let names: Vec<&str> = users.iter().map(|u| u.username.as_str()).collect();
        assert_eq!(names, vec!["admin", "daniel.brooks", "sophia.patel"]);

        let daniel = users
            .iter()
            .find(|u| u.username == "daniel.brooks")
            .unwrap();
        assert_eq!(daniel.realname, "Daniel Brooks (Tier 3)");
        assert!(daniel.roles.contains(&"ess_admin".to_string()));
        assert!(daniel.roles.contains(&"power".to_string()));

        let sophia = users.iter().find(|u| u.username == "sophia.patel").unwrap();
        assert!(!sophia.realname.contains(&secret));
        assert!(sophia.realname.contains("[REDACTED_API_KEY]"));

        let ctx = parse_splunk_current_context_payload(&serde_json::json!({
            "entry": [{
                "content": {
                    "username": "emily.carter",
                    "realname": "Emily Carter",
                    "email": "emily@example.com",
                    "roles": ["ess_analyst"]
                }
            }]
        }))
        .expect("current context user");
        assert_eq!(ctx.username, "emily.carter");

        let lookup = parse_splunk_owners_lookup_rows(&[
            serde_json::json!({"owner": "unassigned", "realname": "Unassigned"}),
            serde_json::json!({"owner": "rachel.kim", "realname": "Rachel Kim"}),
        ]);
        assert_eq!(lookup.len(), 1);
        assert_eq!(lookup[0].username, "rachel.kim");
    }

    #[test]
    fn validates_splunk_owner_and_blocks_control_chars_and_unassigned() {
        for valid in [
            "  daniel.brooks  ",
            "jdoe@example.com",
            r"CORP\jdoe",
            "uhash:abc-123_45",
            "svc+soc@example.com",
        ] {
            assert_eq!(validate_splunk_owner(valid).unwrap(), valid.trim());
        }
        for bad in [
            "",
            "   ",
            "unassigned",
            "UNASSIGNED",
            "alice bob",
            "daniel.brooks\" | delete",
            "admin`macro`",
            "alice; evil",
            "../admin",
            "alice..bob",
            "alice/admin",
            "alice' OR '1'='1",
            "$(whoami)",
            "<script>x</script>",
            "alice(1)",
            "alice[0]",
            "{alice}",
            "alice*",
            "alice?x=1",
            "alice&bob=1",
            "alice\nbob",
            "alice\r\nnewOwner=evil",
            "alice\0null",
            "alice\tindent",
            "alice\u{200B}zwsp",
            "alice\u{202E}bidi",
            &"a".repeat(129),
        ] {
            assert!(
                validate_splunk_owner(bad).is_err(),
                "expected invalid owner rejected: {bad:?}"
            );
        }
    }

    #[test]
    fn builds_owner_only_and_closeout_payloads_and_rejects_mc_failures() {
        let mc_assign =
            build_mc_bulk_update_payload("evt-1@@notable@@1", "", "", "", Some("daniel.brooks"));
        assert_eq!(
            mc_assign["record_ids"],
            serde_json::json!(["evt-1@@notable@@1"])
        );
        assert_eq!(mc_assign["owner"], "daniel.brooks");
        assert!(mc_assign.get("status").is_none());
        assert!(mc_assign.get("disposition").is_none());
        assert!(mc_assign.get("investigation_note").is_none());

        let mc_close = build_mc_bulk_update_payload(
            "evt-1@@notable@@1",
            "Closed",
            "disposition:1",
            "Confirmed benign",
            Some("daniel.brooks"),
        );
        assert_eq!(mc_close["status"], "Closed");
        assert_eq!(mc_close["disposition"], "disposition:1");
        assert_eq!(mc_close["owner"], "daniel.brooks");
        assert_eq!(
            mc_close["investigation_note"]["content"],
            "Confirmed benign"
        );

        for failing_mc in [
            r#"{"message":"Failure","results":["Invalid owner 'ghost'"]}"#,
            r#"{"message":"Partial failure","results":[{"error":"User lacks can_own_notable_events"}]}"#,
            r#"{"success":false,"message":"Update rejected"}"#,
            r#"{"errors":["Invalid assignee"]}"#,
        ] {
            assert!(
                validate_mc_bulk_update_response(failing_mc).is_err(),
                "expected MC bulk_update failure rejected: {failing_mc}"
            );
        }
    }

    #[tokio::test]
    async fn fetch_current_context_user_handles_valid_401_redirect_and_malformed_payloads() {
        use wiremock::matchers::{header, method, path, query_param};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        let conn = SplunkConnector {
            base_url: server.uri(),
            token: "tok-personal-daniel".into(),
            verify_ssl: false,
            ..Default::default()
        };

        Mock::given(method("GET"))
            .and(path("/services/authentication/current-context"))
            .and(query_param("output_mode", "json"))
            .and(header("authorization", "Bearer tok-personal-daniel"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "entry": [{
                    "content": {
                        "username": "daniel.brooks",
                        "realname": "Daniel Brooks",
                        "email": "daniel.brooks@example.test",
                        "roles": ["ess_analyst"]
                    }
                }]
            })))
            .mount(&server)
            .await;

        let user = conn
            .fetch_current_context_user_with_http_options(None, None)
            .await
            .expect("valid current-context");
        assert_eq!(user.username, "daniel.brooks");

        // 401 fails closed and scrubs both prefixed and unprefixed opaque tokens if echoed.
        let s401 = MockServer::start().await;
        let opaque_tok = ["opaque_splunk_", "tok_987654321"].concat();
        Mock::given(method("GET"))
            .and(path("/services/authentication/current-context"))
            .respond_with(ResponseTemplate::new(401).set_body_string(format!(
                "Unauthorized Bearer tok-personal-daniel invalid {opaque_tok}"
            )))
            .mount(&s401)
            .await;
        let err_401 = SplunkConnector {
            base_url: s401.uri(),
            token: opaque_tok.clone(),
            verify_ssl: false,
            ..Default::default()
        }
        .fetch_current_context_user_with_http_options(None, None)
        .await
        .unwrap_err();
        assert!(!err_401.to_string().contains(&opaque_tok));
        assert!(!err_401.to_string().contains("tok-personal-daniel"));

        // 302 redirect fails closed.
        let s302 = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/services/authentication/current-context"))
            .respond_with(ResponseTemplate::new(302).insert_header("location", "https://evil.test"))
            .mount(&s302)
            .await;
        assert!(SplunkConnector {
            base_url: s302.uri(),
            token: "tok-personal-daniel".into(),
            verify_ssl: false,
            ..Default::default()
        }
        .fetch_current_context_user_with_http_options(None, None)
        .await
        .is_err());

        // 200 with empty/malformed username fails closed.
        let s_bad = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/services/authentication/current-context"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "entry": [{ "content": { "username": "unassigned" } }]
            })))
            .mount(&s_bad)
            .await;
        assert!(SplunkConnector {
            base_url: s_bad.uri(),
            token: "tok-personal-daniel".into(),
            verify_ssl: false,
            ..Default::default()
        }
        .fetch_current_context_user_with_http_options(None, None)
        .await
        .is_err());
    }
}
