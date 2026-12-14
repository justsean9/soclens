//! Integration user directory types, capability registry, and normalization helpers.

use serde::{Deserialize, Serialize};
use soclens_core::redaction::redact_secrets;
use std::collections::HashSet;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IntegrationUserOption {
    pub id: String,
    pub username: String,
    pub display_name: String,
    pub email: Option<String>,
    pub source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IntegrationUsersResponse {
    pub integration_id: String,
    pub users: Vec<IntegrationUserOption>,
    pub hydrated: bool,
    pub source: String,
    pub error: Option<String>,
}

pub const DIRECTORY_CAPABLE_INTEGRATIONS: &[&str] = &[
    "splunk",
    "dfir_iris",
    "opencti",
    "salesforce",
    "servicenow",
    "elastic_security",
    "misp",
    "slack",
    "jira_cloud",
    "okta",
    "sentinelone",
    "recorded_future",
    "grafana",
];

pub fn is_directory_capable_integration(id: &str) -> bool {
    let trimmed = id.trim();
    DIRECTORY_CAPABLE_INTEGRATIONS
        .iter()
        .any(|&capable| capable.eq_ignore_ascii_case(trimmed))
}

pub fn normalize_and_dedup_users(
    users: Vec<IntegrationUserOption>,
    max_items: usize,
) -> Vec<IntegrationUserOption> {
    if max_items == 0 {
        return Vec::new();
    }
    let mut seen: HashSet<String> = HashSet::new();
    let mut out: Vec<IntegrationUserOption> = Vec::with_capacity(users.len().min(max_items));
    for user in users {
        let email = user
            .email
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(redact_secrets);
        let raw_id = redact_secrets(user.id.trim());
        let raw_username = redact_secrets(user.username.trim());
        let raw_display = redact_secrets(user.display_name.trim());
        let source = user.source.trim().to_string();
        let id = if !raw_id.is_empty() {
            raw_id
        } else if !raw_username.is_empty() {
            raw_username.clone()
        } else if let Some(ref em) = email {
            em.clone()
        } else {
            continue;
        };
        let username = if !raw_username.is_empty() {
            raw_username
        } else {
            id.clone()
        };
        let display_name = if !raw_display.is_empty() {
            raw_display
        } else {
            username.clone()
        };
        let dedup_key = format!(
            "{}:{}",
            source.to_ascii_lowercase(),
            id.to_ascii_lowercase()
        );
        if !seen.insert(dedup_key) {
            continue;
        }
        out.push(IntegrationUserOption {
            id,
            username,
            display_name,
            email,
            source,
        });
    }
    out.sort_by(|a, b| {
        a.display_name
            .to_ascii_lowercase()
            .cmp(&b.display_name.to_ascii_lowercase())
            .then_with(|| {
                a.username
                    .to_ascii_lowercase()
                    .cmp(&b.username.to_ascii_lowercase())
            })
            .then_with(|| a.id.to_ascii_lowercase().cmp(&b.id.to_ascii_lowercase()))
    });
    out.truncate(max_items);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::elastic_security::{ElasticSecurityConfig, ElasticSecurityConnector};
    use crate::grafana::{GrafanaAuthMode, GrafanaClient, GrafanaConfig};
    use crate::jira::{JiraCloudConfig, JiraCloudConnector};
    use crate::misp::{MispConfig, MispConnector};
    use crate::okta::{OktaConfig, OktaConnector};
    use crate::recorded_future::RecordedFutureConnector;
    use crate::sentinelone::SentinelOneConnector;
    use crate::slack::{SlackConfig, SlackConnector};
    use crate::transport::{
        BoxFuture, HttpJsonTransport, TransportRequest, TransportResponse, TransportResult,
    };
    use crate::ConnectorError;
    use serde_json::json;
    use std::collections::HashMap;
    use std::sync::Mutex;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    struct MockTx(Mutex<Vec<(String, u16, serde_json::Value)>>);

    impl MockTx {
        fn new(routes: Vec<(&str, u16, serde_json::Value)>) -> Self {
            Self(Mutex::new(
                routes
                    .into_iter()
                    .map(|(p, s, v)| (p.to_string(), s, v))
                    .collect(),
            ))
        }
    }

    impl HttpJsonTransport for MockTx {
        fn execute<'a>(&'a self, req: TransportRequest) -> BoxFuture<'a, TransportResult> {
            Box::pin(async move {
                let routes = self.0.lock().unwrap();
                let (status, body) = routes
                    .iter()
                    .find(|(p, _, _)| req.url.contains(p))
                    .map(|(_, s, v)| (*s, v.clone()))
                    .unwrap_or((404, json!({"error": "not found"})));
                Ok(TransportResponse {
                    status,
                    headers: HashMap::new(),
                    body: body.to_string(),
                })
            })
        }
    }

    fn tx(p: &str, s: u16, v: serde_json::Value) -> MockTx {
        MockTx::new(vec![(p, s, v)])
    }

    fn opt(id: &str, uname: &str, dname: &str, email: Option<&str>) -> IntegrationUserOption {
        IntegrationUserOption {
            id: id.into(),
            username: uname.into(),
            display_name: dname.into(),
            email: email.map(str::to_string),
            source: "slack".into(),
        }
    }

    #[test]
    fn capability_and_normalize_dedup_cap_500() {
        assert!(is_directory_capable_integration("Slack"));
        assert!(is_directory_capable_integration(" recorded_future "));
        assert!(!is_directory_capable_integration("unknown_tool"));
        assert!(normalize_and_dedup_users(vec![], 0).is_empty());
        let mut raw: Vec<IntegrationUserOption> = (0..550)
            .map(|i| {
                opt(
                    &format!("u{i:03}"),
                    &format!("user{i}"),
                    &format!("User {i}"),
                    Some(&format!("u{i}@example.com")),
                )
            })
            .collect();
        raw.push(opt("U001", "dup", "Dup", None));
        let out = normalize_and_dedup_users(raw, 500);
        assert_eq!(out.len(), 500);
        assert_eq!(
            out.iter()
                .filter(|u| u.id.eq_ignore_ascii_case("u001"))
                .count(),
            1
        );
    }

    #[tokio::test]
    async fn slack_jira_okta_s1_grafana_user_directory_parsing() {
        let mut sc = SlackConfig::default();
        sc.bot_token = "slack-bot-EXAMPLE-token".into();
        let stx = tx(
            "users.list",
            200,
            json!({"ok": true, "members": [
                {"id": "U1", "name": "alice", "real_name": "Alice A", "profile": {"email": "alice@example.com"}},
                {"id": "U2", "name": "bot", "is_bot": true},
                {"id": "U3", "name": "old", "deleted": true},
                {"id": "USLACKBOT", "name": "slackbot"}
            ]}),
        );
        let su = SlackConnector::new(sc).list_users_with(&stx).await.unwrap();
        assert_eq!((su.len(), su[0].id.as_str()), (1, "U1"));

        let mut jc = JiraCloudConfig::default();
        jc.base_url = "https://soc.example.com".into();
        jc.email = "soc@example.com".into();
        jc.api_token = "jira-EXAMPLE-tok".into();
        let jtx = tx(
            "/rest/api/3/users/search",
            200,
            json!([
                {"accountId": "acc-1", "emailAddress": "a@example.com", "displayName": "Alice", "active": true, "accountType": "atlassian"},
                {"accountId": "app-1", "displayName": "Bot", "active": true, "accountType": "app"},
                {"accountId": "acc-2", "displayName": "Inactive", "active": false, "accountType": "atlassian"}
            ]),
        );
        let ju = JiraCloudConnector::new(jc)
            .list_users_with_transport(&jtx)
            .await
            .unwrap();
        assert_eq!((ju.len(), ju[0].id.as_str()), (1, "acc-1"));

        let mut oc = OktaConfig::default();
        oc.domain_url = "https://idp.example.com".into();
        oc.api_token = "okta-EXAMPLE-1234".into();
        let okta = OktaConnector::new(oc);
        let otx = tx(
            "/api/v1/users",
            200,
            json!([{"id": "00u1", "profile": {"login": "bob@example.com", "email": "bob@example.com", "firstName": "Bob", "lastName": "Jones"}}]),
        );
        let ou = okta.list_users_with_transport(&otx).await.unwrap();
        assert_eq!(ou[0].display_name, "Bob Jones");
        let err_tx = tx(
            "/api/v1/users",
            401,
            json!({"errorSummary": "bad okta-EXAMPLE-1234"}),
        );
        let oerr = okta.list_users_with_transport(&err_tx).await.unwrap_err();
        assert!(!oerr.to_string().contains("okta-EXAMPLE-1234"));

        let s1 = SentinelOneConnector {
            base_url: "https://s1.example.com".into(),
            api_token: "s1-EXAMPLE-tok".into(),
            ..Default::default()
        };
        let s1tx = tx(
            "/web/api/v2.1/users",
            200,
            json!({"data": [{"id": "10", "email": "carol@example.com", "fullName": "Carol Danvers"}]}),
        );
        let s1u = s1.list_users_with_transport(&s1tx).await.unwrap();
        assert_eq!(s1u[0].id, "carol@example.com");

        let mut gc = GrafanaConfig::default();
        gc.base_url = "https://grafana.example.com".into();
        gc.auth_mode = GrafanaAuthMode::Bearer;
        gc.api_token = "gf-EXAMPLE-tok".into();
        let gtx = tx(
            "/api/org/users",
            200,
            json!([{"login": "dave", "email": "dave@example.com", "name": "Dave"}]),
        );
        let gu = GrafanaClient::new(gc)
            .list_org_users_with_transport(&gtx)
            .await
            .unwrap();
        assert_eq!(gu[0].username, "dave");
    }

    #[tokio::test]
    async fn elastic_and_misp_403_fallback_to_current_user() {
        let mut ec = ElasticSecurityConfig::default();
        ec.es_url = "https://es.example.com".into();
        ec.kibana_url = "https://kbn.example.com".into();
        ec.api_key = "es-EXAMPLE-1234".into();
        let etx = MockTx::new(vec![
            ("/_security/user", 403, json!({"error": "forbidden"})),
            (
                "/api/security/v1/me",
                200,
                json!({"username": "analyst", "full_name": "SOC Analyst", "email": "analyst@example.com"}),
            ),
        ]);
        let eu = ElasticSecurityConnector::new(ec)
            .list_users_with_transport(&etx)
            .await
            .unwrap();
        assert_eq!((eu.len(), eu[0].username.as_str()), (1, "analyst"));

        let mut mc = MispConfig::default();
        mc.base_url = "https://misp.example.com".into();
        mc.api_key = "misp-EXAMPLE-1234".into();
        let mtx = MockTx::new(vec![
            (
                "/admin/users/index",
                403,
                json!({"message": "Admin required"}),
            ),
            (
                "/users/view/me",
                200,
                json!({"User": {"id": "7", "email": "misp@example.com"}, "Role": {"name": "User"}}),
            ),
        ]);
        let mu = MispConnector::new(mc)
            .list_users_with_transport(&mtx)
            .await
            .unwrap();
        assert_eq!((mu.len(), mu[0].id.as_str()), (1, "misp@example.com"));
    }

    #[tokio::test]
    async fn recorded_future_parses_rejects_redirect_and_scrubs_errors() {
        let server = MockServer::start().await;
        let tok = "rf-EXAMPLE-canary-9999";
        let rf = RecordedFutureConnector {
            base_url: server.uri(),
            api_token: tok.into(),
            verify_ssl: true,
        };
        let mount_rf = |resp: ResponseTemplate| async {
            server.reset().await;
            Mock::given(method("GET"))
                .and(path("/gw/enterprise-users/v1/users"))
                .respond_with(resp)
                .mount(&server)
                .await;
        };

        mount_rf(ResponseTemplate::new(200).set_body_json(
            json!({"data": [{"id": "rf1", "email": "rf@example.com", "name": "RF Analyst"}]}),
        ))
        .await;
        let users = rf.list_users_with_http_options(None, None).await.unwrap();
        assert_eq!(users[0].display_name, "RF Analyst");

        mount_rf(ResponseTemplate::new(302).insert_header("location", "https://evil.example.com"))
            .await;
        let redir = rf
            .list_users_with_http_options(None, None)
            .await
            .unwrap_err();
        assert!(matches!(redir, ConnectorError::GuardBlocked(_)));

        mount_rf(ResponseTemplate::new(401).set_body_string(format!("denied token={tok}"))).await;
        let auth_err = rf
            .list_users_with_http_options(None, None)
            .await
            .unwrap_err();
        assert!(!auth_err.to_string().contains(tok));
    }
}
