//! Comprehensive offline unit and pure-Rust MockJsonTransport tests for the
//! Salesforce Service Cloud connector (Issue #12). Zero network sockets.

use serde_json::json;
use soclens_connectors::salesforce::{
    build_case_filter_soql, build_case_lightning_url, canonicalize_salesforce_instances_json,
    parse_salesforce_error_detail, resolve_salesforce_instances, sf_instance_secret_key,
    validate_readonly_soql, validate_salesforce_api_version, validate_salesforce_instances_json,
    validate_salesforce_url, validate_sf_id, SalesforceAddCommentRequest, SalesforceAuthMode,
    SalesforceCaseFilter, SalesforceClient, SalesforceConfig, SalesforceCreateCaseRequest,
    SalesforceUpdateCaseRequest,
};
use soclens_connectors::transport::mock::{MockJsonTransport, MockResponse, RequestMatcher};
use soclens_connectors::transport::{HttpMethod, TransportBody, TransportResponse};
use soclens_connectors::ConnectorError;
use soclens_core::ConnectorSettings;
use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

fn test_sf_config(auth_mode: SalesforceAuthMode) -> SalesforceConfig {
    SalesforceConfig {
        instance_id: "primary".into(),
        name: "Sim Salesforce".into(),
        api_url: "https://sim-org.my.salesforce.example.com".into(),
        login_url: "https://login.salesforce.example.com".into(),
        web_base_url: "https://sim-org.lightning.force.example.com".into(),
        api_version: "v60.0".into(),
        auth_mode,
        client_id: "mock-sf-client-id-01".into(),
        client_secret: "mock-sf-client-secret-01".into(),
        username: "sim.analyst@sim-corp.test".into(),
        password: "mock-sf-password-01".into(),
        security_token: "mock-sf-sectok-01".into(),
        refresh_token: "mock-sf-refresh-01".into(),
        access_token: "mock-sf-bearer-01".into(),
        verify_ssl: true,
        ca_bundle: None,
        https_proxy: None,
        timeout_secs: 15,
        allow_loopback_http: false,
        enabled: true,
    }
}

#[test]
fn url_and_api_version_validation_blocks_ssrf_and_invalid_inputs() {
    assert!(
        validate_salesforce_url("https://sim.my.salesforce.example.com/", "API URL", false).is_ok()
    );
    assert!(
        validate_salesforce_url("http://sim.my.salesforce.example.com", "API URL", false).is_err()
    );
    assert!(
        validate_salesforce_url("https://user:pass@sim.example.com", "API URL", false).is_err()
    );
    assert!(validate_salesforce_url("https://169.254.169.254", "API URL", false).is_err());
    assert!(validate_salesforce_url("https://10.0.0.5", "API URL", false).is_err());
    assert!(validate_salesforce_url("https://127.0.0.1", "API URL", false).is_err());
    assert!(validate_salesforce_url("https://metadata.google.internal", "API URL", false).is_err());
    assert!(validate_salesforce_url("https://sim.example.com?foo=bar", "API URL", false).is_err());

    assert_eq!(validate_salesforce_api_version("").unwrap(), "v60.0");
    assert_eq!(validate_salesforce_api_version("v61.0").unwrap(), "v61.0");
    assert!(validate_salesforce_api_version("v10.0").is_err());
    assert!(validate_salesforce_api_version("60.0").is_err());
    assert!(validate_salesforce_api_version("v60.0/../admin").is_err());

    let deep = build_case_lightning_url(
        "https://sim-org.lightning.force.example.com/",
        "5005g00000ABCDE123",
        false,
    )
    .unwrap();
    assert_eq!(
        deep,
        "https://sim-org.lightning.force.example.com/lightning/r/Case/5005g00000ABCDE123/view"
    );
    assert!(validate_sf_id("5005g00000ABCDE").is_ok());
    assert!(validate_sf_id("5005g00000ABCDE123").is_ok());
    assert!(validate_sf_id("../etc/passwd").is_err());
    assert!(validate_sf_id("short").is_err());
}

#[test]
fn readonly_soql_guard_enforces_select_allowlist_and_bounds() {
    let q = validate_readonly_soql("SELECT Id, Subject FROM Case WHERE Status = 'New'").unwrap();
    assert!(q.ends_with("LIMIT 50"));

    let q2 = validate_readonly_soql("SELECT Id FROM Account LIMIT 25").unwrap();
    assert_eq!(q2, "SELECT Id FROM Account LIMIT 25");

    // Reject mutating verbs, comments, semicolons, excessive limits, and non-allowlisted objects.
    for bad in [
        "DELETE FROM Case",
        "UPDATE Case SET Status = 'Closed'",
        "SELECT Id FROM Case; DROP TABLE Case",
        "SELECT Id FROM Case -- comment",
        "SELECT Id FROM Case /* block */",
        "SELECT Id FROM Case LIMIT 500",
        "SELECT Id FROM Case LIMIT 0",
        "SELECT Id FROM SecretCustomObject__c LIMIT 5",
        "SELECT Id FROM Case WHERE Subject = 'unterminated",
    ] {
        assert!(
            validate_readonly_soql(bad).is_err(),
            "expected SOQL guard to reject: {bad}"
        );
    }

    // Filter builder escapes quotes and builds valid SOQL.
    let filter = SalesforceCaseFilter {
        status: Some("Working".into()),
        priority: Some("High".into()),
        account_id: Some("0015g00000ACCTA123".into()),
        created_after: Some("2026-01-01T00:00:00Z".into()),
        keyword: Some("O'Brien_alert".into()),
        limit: Some(20),
        ..SalesforceCaseFilter::default()
    };
    let built = build_case_filter_soql(&filter).unwrap();
    assert!(built.contains("Status = 'Working'"));
    assert!(built.contains("AccountId = '0015g00000ACCTA123'"));
    assert!(built.contains(r"O\'Brien\_alert"));
    assert!(built.ends_with("LIMIT 20"));
}

#[test]
fn multi_instance_json_rejects_raw_secrets_and_resolves_origin_bound_creds() {
    let bad_json = r#"[{"id":"emea","api_url":"https://emea.my.salesforce.example.com","client_secret":"raw-secret"}]"#;
    assert!(validate_salesforce_instances_json(bad_json).is_err());

    let good_json = r#"[{"id":"emea","name":"EMEA Service Cloud","api_url":"https://emea.my.salesforce.example.com/","web_base_url":"https://emea.lightning.force.example.com/","auth_mode":"oauth2_refresh_token","client_id":"cid-emea"}]"#;
    let canonical = canonicalize_salesforce_instances_json(good_json).unwrap();
    let mut settings = ConnectorSettings::default();
    settings.custom_fields.insert(
        "salesforce_api_url".into(),
        "https://us.my.salesforce.example.com".into(),
    );
    settings
        .custom_fields
        .insert("salesforce_instances_json".into(), canonical);
    let mut secrets = HashMap::new();
    secrets.insert(
        sf_instance_secret_key("primary", "client_secret"),
        "mock-us-sec".into(),
    );
    secrets.insert(
        sf_instance_secret_key("emea", "refresh_token"),
        "mock-emea-rt".into(),
    );

    let resolved = resolve_salesforce_instances(&settings, &secrets);
    assert_eq!(resolved.len(), 2);
    assert_eq!(resolved[0].instance_id, "primary");
    assert_eq!(resolved[0].client_secret, "mock-us-sec");
    assert_eq!(resolved[1].instance_id, "emea");
    assert_eq!(resolved[1].refresh_token, "mock-emea-rt");
    assert!(resolved[1].client_secret.is_empty());
}

#[tokio::test]
async fn oauth2_client_credentials_caches_token_and_retries_once_on_401() {
    let tx = MockJsonTransport::new();
    let token_calls = Arc::new(AtomicUsize::new(0));
    let query_calls = Arc::new(AtomicUsize::new(0));
    let tc = token_calls.clone();
    let qc = query_calls.clone();

    tx.set_handler(move |req| {
        if req.url.ends_with("/services/oauth2/token") {
            let n = tc.fetch_add(1, Ordering::SeqCst) + 1;
            assert_eq!(req.method, HttpMethod::Post);
            if let Some(TransportBody::Form(pairs)) = &req.body {
                assert!(pairs.iter().any(|(k, v)| k == "grant_type" && v == "client_credentials"));
            } else {
                panic!("expected form body for OAuth2 token");
            }
            return Ok(TransportResponse::new(
                200,
                json!({
                    "access_token": format!("mock-sf-access-token-{n}"),
                    "instance_url": "https://sim-org.my.salesforce.example.com",
                    "expires_in": 3600
                })
                .to_string(),
            ));
        }
        let qn = qc.fetch_add(1, Ordering::SeqCst) + 1;
        if qn == 2 {
            // Simulate expired token -> 401 -> client should invalidate cache & refresh once.
            return Ok(TransportResponse::new(
                401,
                json!([{"message": "Session expired or invalid", "errorCode": "INVALID_SESSION_ID"}]).to_string(),
            ));
        }
        Ok(TransportResponse::new(
            200,
            json!({"totalSize": 1, "done": true, "records": [{"Id": "5005g00000ABCDE123"}]}).to_string(),
        ))
    });

    let client = SalesforceClient::new(test_sf_config(SalesforceAuthMode::OAuth2ClientCredentials));
    // First call fetches token #1.
    let msg1 = client.check_connection_with(&tx).await.unwrap();
    assert!(msg1.contains("v60.0"));
    assert_eq!(token_calls.load(Ordering::SeqCst), 1);

    // Second call hits 401, invalidates cache, fetches token #2, and retries successfully.
    let msg2 = client.check_connection_with(&tx).await.unwrap();
    assert!(msg2.contains("connected"));
    assert_eq!(token_calls.load(Ordering::SeqCst), 2);
    assert_eq!(query_calls.load(Ordering::SeqCst), 3);

    // Verify extreme `expires_in` in OAuth2 token response does not overflow `Instant` ([LOW-2]).
    let tx_huge_ttl = MockJsonTransport::new();
    tx_huge_ttl.enqueue(
        RequestMatcher::new(HttpMethod::Post, "/services/oauth2/token"),
        MockResponse::json(
            200,
            json!({
                "access_token": "mock-huge-ttl-tok",
                "instance_url": "https://sim-org.my.salesforce.example.com",
                "expires_in": u64::MAX
            }),
        ),
    );
    tx_huge_ttl.enqueue(
        RequestMatcher::new(HttpMethod::Get, "/services/data/v60.0/query"),
        MockResponse::json(200, json!({"totalSize": 1, "done": true, "records": []})),
    );
    assert!(client.check_connection_with(&tx_huge_ttl).await.is_ok());

    // Verify recorded requests never expose raw secrets.
    for rec in tx.recorded_requests() {
        assert!(rec
            .header_value("authorization")
            .is_none_or(|v| v == "[REDACTED]"));
    }
}

#[tokio::test]
async fn oauth2_refresh_token_and_password_grants_send_expected_form_fields() {
    for (mode, expected_grant) in [
        (SalesforceAuthMode::OAuth2RefreshToken, "refresh_token"),
        (SalesforceAuthMode::OAuth2Password, "password"),
    ] {
        let tx = MockJsonTransport::new();
        tx.enqueue(
            RequestMatcher::new(HttpMethod::Post, "/services/oauth2/token"),
            MockResponse::json(
                200,
                json!({
                    "access_token": "mock-sf-tok-02",
                    "instance_url": "https://sim-org.my.salesforce.example.com",
                    "expires_in": 1800
                }),
            ),
        );
        tx.enqueue(
            RequestMatcher::new(HttpMethod::Get, "/services/data/v60.0/query"),
            MockResponse::json(200, json!({"totalSize": 0, "records": []})),
        );
        let client = SalesforceClient::new(test_sf_config(mode));
        client.check_connection_with(&tx).await.unwrap();
        let recs = tx.recorded_requests();
        assert_eq!(recs.len(), 2);
        if let Some(TransportBody::Form(pairs)) = &recs[0].body {
            assert!(pairs
                .iter()
                .any(|(k, v)| k == "grant_type" && v == expected_grant));
        } else {
            panic!("expected form body");
        }
    }
}

#[tokio::test]
async fn case_crud_assignment_and_comments_work_offline_with_mock_transport() {
    let tx = MockJsonTransport::new();
    // 1. Create Case
    tx.enqueue(
        RequestMatcher::new(HttpMethod::Post, "/services/data/v60.0/sobjects/Case"),
        MockResponse::json(
            201,
            json!({"id": "5005g00000CASE0001", "success": true, "errors": []}),
        ),
    );
    // 2. Get Case (SOQL Case + SOQL CaseComment)
    tx.enqueue(
        RequestMatcher::new(HttpMethod::Get, "/services/data/v60.0/query"),
        MockResponse::json(
            200,
            json!({
                "totalSize": 1,
                "records": [{
                    "Id": "5005g00000CASE0001",
                    "CaseNumber": "00004210",
                    "Subject": "Suspicious OAuth Grant on Sim Tenant",
                    "Description": "Detected anomalous consent grant.",
                    "Status": "New",
                    "Priority": "High",
                    "Origin": "SOCLens",
                    "Type": "Security Incident",
                    "Reason": "Compromised Account",
                    "OwnerId": "0055g00000USER0001",
                    "Owner": {"Name": "Sim Analyst"},
                    "AccountId": "0015g00000ACCT0001",
                    "Account": {"Name": "SimCorp Alpha"},
                    "ContactId": "0035g00000CONT0001",
                    "Contact": {"Name": "Alex Sim"},
                    "CreatedDate": "2026-12-10T10:00:00.000+0000",
                    "LastModifiedDate": "2026-12-10T10:05:00.000+0000",
                    "IsClosed": false
                }]
            }),
        ),
    );
    tx.enqueue(
        RequestMatcher::new(HttpMethod::Get, "/services/data/v60.0/query"),
        MockResponse::json(
            200,
            json!({
                "totalSize": 2,
                "records": [
                    {
                        "Id": "00a5g00000CMNT0001",
                        "ParentId": "5005g00000CASE0001",
                        "CommentBody": "Internal triage note",
                        "IsPublished": false,
                        "CreatedById": "0055g00000USER0001",
                        "CreatedBy": {"Name": "Sim Analyst"},
                        "CreatedDate": "2026-12-10T10:02:00.000+0000"
                    },
                    {
                        "Id": "00a5g00000CMNT0002",
                        "ParentId": "5005g00000CASE0001",
                        "CommentBody": "Client-visible update",
                        "IsPublished": true,
                        "CreatedById": "0055g00000USER0001",
                        "CreatedBy": {"Name": "Sim Analyst"},
                        "CreatedDate": "2026-12-10T10:04:00.000+0000"
                    }
                ]
            }),
        ),
    );
    // 3. Update Case (204 No Content)
    tx.enqueue(
        RequestMatcher::new(
            HttpMethod::Patch,
            "/services/data/v60.0/sobjects/Case/5005g00000CASE0001",
        ),
        MockResponse::Status(204, String::new()),
    );
    // 4. Assign Case (204 No Content)
    tx.enqueue(
        RequestMatcher::new(
            HttpMethod::Patch,
            "/services/data/v60.0/sobjects/Case/5005g00000CASE0001",
        ),
        MockResponse::Status(204, String::new()),
    );
    // 5. Add CaseComment
    tx.enqueue(
        RequestMatcher::new(
            HttpMethod::Post,
            "/services/data/v60.0/sobjects/CaseComment",
        ),
        MockResponse::json(201, json!({"id": "00a5g00000CMNT0003", "success": true})),
    );

    let client = SalesforceClient::new(test_sf_config(SalesforceAuthMode::BearerToken));

    let created = client
        .create_case_with(
            &tx,
            &SalesforceCreateCaseRequest {
                subject: "Suspicious OAuth Grant on Sim Tenant".into(),
                description: "Detected anomalous consent grant.".into(),
                status: Some("New".into()),
                priority: Some("High".into()),
                origin: Some("SOCLens".into()),
                account_id: Some("0015g00000ACCT0001".into()),
                contact_id: Some("0035g00000CONT0001".into()),
                extra_fields: BTreeMap::from([("SOC_Alert_Id__c".into(), json!("alrt_001"))]),
                ..SalesforceCreateCaseRequest::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(created.id, "5005g00000CASE0001");
    assert_eq!(
        created.web_url.as_deref(),
        Some(
            "https://sim-org.lightning.force.example.com/lightning/r/Case/5005g00000CASE0001/view"
        )
    );

    let detail = client
        .get_case_with(&tx, "5005g00000CASE0001")
        .await
        .unwrap();
    assert_eq!(detail.case.case_number, "00004210");
    assert_eq!(detail.case.account_name, "SimCorp Alpha");
    assert_eq!(detail.comments.len(), 2);
    assert!(!detail.comments[0].is_published);
    assert!(detail.comments[1].is_published);

    client
        .update_case_with(
            &tx,
            "5005g00000CASE0001",
            &SalesforceUpdateCaseRequest {
                status: Some("Working".into()),
                priority: Some("Critical".into()),
                ..SalesforceUpdateCaseRequest::default()
            },
        )
        .await
        .unwrap();

    client
        .assign_case_with(&tx, "5005g00000CASE0001", "00G5g00000QUEU0001")
        .await
        .unwrap();

    let cmnt = client
        .add_case_comment_with(
            &tx,
            &SalesforceAddCommentRequest {
                case_id: "5005g00000CASE0001".into(),
                comment_body: "Containment verified.".into(),
                is_published: false,
            },
        )
        .await
        .unwrap();
    assert_eq!(cmnt.id, "00a5g00000CMNT0003");
}

#[tokio::test]
async fn hydration_handles_partial_403_permission_errors_gracefully() {
    let tx = MockJsonTransport::new();
    // Users OK
    tx.enqueue(
        RequestMatcher::new(HttpMethod::Get, "/services/data/v60.0/query"),
        MockResponse::json(
            200,
            json!({"records": [{"Id": "0055g00000USER0001", "Name": "Sim Analyst", "Email": "sim.analyst@sim-corp.test", "Username": "sim.analyst@sim-corp.test", "IsActive": true}]}),
        ),
    );
    // Queues OK
    tx.enqueue(
        RequestMatcher::new(HttpMethod::Get, "/services/data/v60.0/query"),
        MockResponse::json(
            200,
            json!({"records": [{"Id": "00G5g00000QUEU0001", "Name": "SOC Tier 2", "DeveloperName": "SOC_Tier_2", "Email": "soc-t2@sim-corp.test"}]}),
        ),
    );
    // Accounts OK
    tx.enqueue(
        RequestMatcher::new(HttpMethod::Get, "/services/data/v60.0/query"),
        MockResponse::json(
            200,
            json!({"records": [{"Id": "0015g00000ACCT0001", "Name": "SimCorp Alpha", "Type": "Customer", "Industry": "Technology", "AccountNumber": "AC-100", "Website": "https://alpha.example.com"}]}),
        ),
    );
    // Contacts -> 403 permission restricted (should degrade with warning, not abort)
    tx.enqueue(
        RequestMatcher::new(HttpMethod::Get, "/services/data/v60.0/query"),
        MockResponse::Status(
            403,
            json!([{"errorCode": "INSUFFICIENT_ACCESS", "message": "No read access on Contact"}])
                .to_string(),
        ),
    );
    // Case Describe OK
    tx.enqueue(
        RequestMatcher::new(HttpMethod::Get, "/services/data/v60.0/sobjects/Case/describe"),
        MockResponse::json(
            200,
            json!({
                "fields": [
                    {"name": "Status", "picklistValues": [{"value": "New", "label": "New", "active": true, "defaultValue": true}, {"value": "Closed", "label": "Closed", "active": true, "defaultValue": false}]},
                    {"name": "Priority", "picklistValues": [{"value": "High", "label": "High", "active": true, "defaultValue": false}]}
                ],
                "recordTypeInfos": [
                    {"recordTypeId": "0125g00000RECT0001", "name": "Security Case", "developerName": "Security_Case", "available": true, "defaultRecordTypeMapping": true}
                ]
            }),
        ),
    );

    let client = SalesforceClient::new(test_sf_config(SalesforceAuthMode::BearerToken));
    let bundle = client.hydrate_reference_data_with(&tx, 50).await.unwrap();
    assert_eq!(bundle.users.len(), 1);
    assert_eq!(bundle.queues.len(), 1);
    assert_eq!(bundle.accounts.len(), 1);
    assert!(bundle.contacts.is_empty());
    assert_eq!(bundle.warnings.len(), 1);
    assert!(bundle.warnings[0].contains("INSUFFICIENT_ACCESS"));
    assert_eq!(bundle.picklists.status.len(), 2);
    assert_eq!(bundle.picklists.record_types.len(), 1);
}

#[tokio::test]
async fn error_payloads_timeouts_redirects_and_secret_scrubbing() {
    let parsed = parse_salesforce_error_detail(
        r#"[{"errorCode":"REQUIRED_FIELD_MISSING","message":"Required fields are missing: [Subject] mock-sf-client-secret-01","fields":["Subject"]}]"#,
        &["mock-sf-client-secret-01"],
    );
    assert!(parsed.contains("REQUIRED_FIELD_MISSING"));
    assert!(parsed.contains("fields: Subject"));
    assert!(!parsed.contains("mock-sf-client-secret-01"));

    let oauth_err = parse_salesforce_error_detail(
        r#"{"error":"invalid_grant","error_description":"expired access/refresh token"}"#,
        &[],
    );
    assert_eq!(oauth_err, "invalid_grant: expired access/refresh token");

    let client = SalesforceClient::new(test_sf_config(SalesforceAuthMode::BearerToken));
    let tx = MockJsonTransport::new();

    // Timeout
    tx.inject_fault(MockResponse::Timeout("connect timed out".into()));
    let err = client.check_connection_with(&tx).await.unwrap_err();
    assert!(matches!(err, ConnectorError::Http(_)));

    // Redirect rejected
    tx.inject_fault(MockResponse::Redirect(
        302,
        "https://evil.example.com".into(),
    ));
    let err = client.check_connection_with(&tx).await.unwrap_err();
    assert!(matches!(err, ConnectorError::GuardBlocked(_)));

    // Malformed JSON
    tx.inject_fault(MockResponse::MalformedJson("{broken json".into()));
    let err = client.check_connection_with(&tx).await.unwrap_err();
    assert!(matches!(err, ConnectorError::Http(_)));

    // 429 Upstream error
    tx.inject_fault(MockResponse::Status(
        429,
        json!([{"errorCode": "REQUEST_LIMIT_EXCEEDED", "message": "TotalRequests Limit exceeded"}])
            .to_string(),
    ));
    let err = client.check_connection_with(&tx).await.unwrap_err();
    assert!(
        matches!(err, ConnectorError::Upstream { status: 429, detail } if detail.contains("REQUEST_LIMIT_EXCEEDED"))
    );
}

#[tokio::test]
async fn negative_security_oauth_origin_ssrf_soql_bypasses_and_reserved_fields() {
    // 1. Extended SSRF URL vectors & path smuggling blocked
    for bad_url in [
        "https://0x7f000001",
        "https://2130706433",
        "https://[fd00:ec2::254]",
        "https://100.100.100.200",
        "https://[::ffff:169.254.169.254]",
        "https://sim-org.local",
        "https://intranet",
        "https://sim-org.my.salesforce.example.com/evil/path",
        "https://sim-org.my.salesforce.example.com\u{200B}",
    ] {
        assert!(
            validate_salesforce_url(bad_url, "API URL", false).is_err(),
            "expected SSRF/URL rejection for {bad_url:?}"
        );
    }

    // 2. SOQL nested subqueries, FOR/UNION clauses, trailing LIMIT tokens, and fake datetimes blocked
    for bad_soql in [
        "SELECT Id FROM Case WHERE Id IN (SELECT ParentId FROM AuthSession) LIMIT 5",
        "SELECT Id, (SELECT Id FROM CaseComments) FROM Case LIMIT 5",
        "SELECT Id FROM Case FOR UPDATE LIMIT 5",
        "SELECT Id FROM Case UNION SELECT Id FROM Account LIMIT 5",
        "SELECT Id FROM Case LIMIT 5 LIMIT 10",
        "SELECT Id FROM Case LIMIT 5 ORDER BY Id",
        "SELECT Id FROM Case LIMIT 5 OFFSET 9999",
    ] {
        assert!(
            validate_readonly_soql(bad_soql).is_err(),
            "expected SOQL guard rejection for {bad_soql}"
        );
    }
    assert!(validate_readonly_soql("SELECT Id FROM Case LIMIT 10 OFFSET 20").is_ok());

    let bad_filter = SalesforceCaseFilter {
        created_after: Some("TTTTTT--::++..12345".into()),
        ..SalesforceCaseFilter::default()
    };
    assert!(build_case_filter_soql(&bad_filter).is_err());

    // 3. Inline Salesforce session IDs (standalone, prefixed, 15/18-char) & non-array JSON rejected
    assert!(validate_salesforce_instances_json(r#"{"id":"emea"}"#).is_err());
    let inline_bearer = r#"[{"id":"emea","api_url":"https://emea.my.salesforce.example.com","name":"Bearer mock-inline-tok"}]"#;
    assert!(validate_salesforce_instances_json(inline_bearer).is_err());
    let inline_sf_sid = r#"[{"id":"emea","api_url":"https://emea.my.salesforce.example.com","name":"00D5g0000012345!AQ8AQMockSessionSecret99"}]"#;
    assert!(validate_salesforce_instances_json(inline_sf_sid).is_err());
    let inline_prefixed_sid = r#"[{"id":"emea","api_url":"https://emea.my.salesforce.example.com","name":"Sandbox 00D5g0000012345AAA!AQ8AQMockSessionSecret99"}]"#;
    assert!(validate_salesforce_instances_json(inline_prefixed_sid).is_err());

    // 4. Global salesforce_enabled=false disables both primary & additional instances, while
    //    when enabled, splunk_ca_bundle propagates as CA bundle fallback.
    let mut settings = ConnectorSettings {
        splunk_ca_bundle: "/etc/ssl/certs/corp-ca.pem".into(),
        ..Default::default()
    };
    settings.custom_fields.insert(
        "salesforce_api_url".into(),
        "https://us.my.salesforce.example.com".into(),
    );
    settings.custom_fields.insert(
        "salesforce_instances_json".into(),
        r#"[{"id":"emea","api_url":"https://emea.my.salesforce.example.com"}]"#.into(),
    );
    let enabled_resolved = resolve_salesforce_instances(&settings, &HashMap::new());
    assert_eq!(enabled_resolved.len(), 2);
    assert_eq!(
        enabled_resolved[0].ca_bundle.as_deref(),
        Some("/etc/ssl/certs/corp-ca.pem")
    );
    assert_eq!(
        enabled_resolved[1].ca_bundle.as_deref(),
        Some("/etc/ssl/certs/corp-ca.pem")
    );
    settings
        .custom_fields
        .insert("salesforce_enabled".into(), "false".into());
    assert!(resolve_salesforce_instances(&settings, &HashMap::new()).is_empty());

    // 5. OAuth2 instance_url origin mismatch rejected BEFORE any API call to rogue host
    let tx = MockJsonTransport::new();
    tx.enqueue(
        RequestMatcher::new(HttpMethod::Post, "/services/oauth2/token"),
        MockResponse::json(
            200,
            json!({
                "access_token": "mock-sf-origin-tok-01",
                "instance_url": "https://attacker.example.com",
                "expires_in": 3600
            }),
        ),
    );
    let client = SalesforceClient::new(test_sf_config(SalesforceAuthMode::OAuth2ClientCredentials));
    let err = client.check_connection_with(&tx).await.unwrap_err();
    assert!(matches!(err, ConnectorError::GuardBlocked(_)));
    assert_eq!(tx.recorded_requests().len(), 1);

    // 6. Bare Bearer token & combined password+security_token scrubbed from error responses
    let bearer_client = SalesforceClient::new(test_sf_config(SalesforceAuthMode::BearerToken));
    let tx_err = MockJsonTransport::new();
    tx_err.inject_fault(MockResponse::Status(
        500,
        r#"[{"errorCode":"INTERNAL_ERR","message":"Rejected token mock-sf-bearer-01 and secret mock-sf-client-secret-01"}]"#.into(),
    ));
    let err = bearer_client
        .check_connection_with(&tx_err)
        .await
        .unwrap_err();
    let msg = err.to_string();
    assert!(!msg.contains("mock-sf-bearer-01"));
    assert!(!msg.contains("mock-sf-client-secret-01"));

    // 7. extra_fields cannot overwrite reserved/top-level/system Case fields, BiDi, or nested objects
    let tx_noop = MockJsonTransport::new();
    for bad_extra in [
        BTreeMap::from([("OwnerId".into(), json!("0055g00000EVIL0001"))]),
        BTreeMap::from([("Subject".into(), json!("Overwritten Subject"))]),
        BTreeMap::from([("ParentId".into(), json!("5005g00000OTHER001"))]),
        BTreeMap::from([("SuppliedEmail".into(), json!("spoof@evil.example"))]),
        BTreeMap::from([("SourceId".into(), json!("02s5g00000SRC0001"))]),
        BTreeMap::from([("Language".into(), json!("fr"))]),
        BTreeMap::from([("Custom_Note__c".into(), json!("bad\u{200B}text"))]),
        BTreeMap::from([("Custom_Obj__c".into(), json!({"nested": true}))]),
    ] {
        let res_err = bearer_client
            .create_case_with(
                &tx_noop,
                &SalesforceCreateCaseRequest {
                    subject: "Valid Subject".into(),
                    extra_fields: bad_extra,
                    ..SalesforceCreateCaseRequest::default()
                },
            )
            .await
            .unwrap_err();
        assert!(matches!(res_err, ConnectorError::GuardBlocked(_)));
    }
    assert!(tx_noop.recorded_requests().is_empty());

    // 8. Outbound Case picklist & Comment payloads are redacted directly inside SalesforceClient ([MEDIUM-2])
    //    and instance metadata rejects control / invisible BiDi characters ([LOW-2]).
    let picklist_pat = ["ghp", "_PicklistCanary", "0123456789abcdef"].concat();
    let tx_red = MockJsonTransport::new();
    tx_red.enqueue(
        RequestMatcher::new(HttpMethod::Post, "/services/data/v60.0/sobjects/Case"),
        MockResponse::json(201, json!({"id": "5005g00000CASE8888", "success": true})),
    );
    let _ = bearer_client
        .create_case_with(
            &tx_red,
            &SalesforceCreateCaseRequest {
                subject: "Picklist Redaction Check".into(),
                status: Some(format!("New {picklist_pat}")),
                priority: Some(format!("High {picklist_pat}")),
                origin: Some(format!("SOC {picklist_pat}")),
                case_type: Some(format!("Incident {picklist_pat}")),
                reason: Some(format!("Alert {picklist_pat}")),
                ..SalesforceCreateCaseRequest::default()
            },
        )
        .await
        .unwrap();
    let sent_body = match tx_red.recorded_requests()[0].body.as_ref() {
        Some(TransportBody::Json(v)) => v.to_string(),
        _ => String::new(),
    };
    assert!(!sent_body.contains(&picklist_pat));
    assert!(sent_body.contains("[REDACTED_GITHUB_TOKEN]"));

    let bad_meta_bidi = r#"[{"id":"emea","api_url":"https://emea.my.salesforce.example.com","name":"EMEA\u200BOrg"}]"#;
    assert!(validate_salesforce_instances_json(bad_meta_bidi).is_err());

    // 9. User hydration query restricts UserType = 'Standard'
    let tx_user = MockJsonTransport::new();
    tx_user.enqueue(
        RequestMatcher::new(HttpMethod::Get, "/services/data/v60.0/query"),
        MockResponse::json(200, json!({"records": []})),
    );
    let _ = bearer_client
        .list_active_users_with(&tx_user, 10)
        .await
        .unwrap();
    let user_req = &tx_user.recorded_requests()[0];
    let q_val = user_req
        .query
        .iter()
        .find(|(k, _)| k == "q")
        .map(|(_, v)| v.as_str())
        .unwrap_or("");
    assert!(
        q_val.contains("UserType = 'Standard'"),
        "expected Standard user filter in SOQL query, got: {q_val}"
    );

    // 10. [LOW-2]: OFFSET without explicit LIMIT or before LIMIT fails closed.
    for bad_soql in [
        "SELECT Id FROM Case OFFSET 5000",
        "SELECT Id FROM Case OFFSET 10",
        "SELECT Id FROM Case OFFSET 5000 LIMIT 10",
    ] {
        let err = validate_readonly_soql(bad_soql).unwrap_err();
        assert!(
            matches!(err, ConnectorError::GuardBlocked(_)),
            "{bad_soql}: {err}"
        );
    }

    // 11. [LOW-1]: validate_salesforce_instances_json rejects `"********"` subfields.
    let masked_json = r#"[{"id":"ops","name":"********","api_url":"https://ops.my.salesforce.example.com","client_id":"********","username":"********"}]"#;
    assert!(matches!(
        validate_salesforce_instances_json(masked_json),
        Err(ConnectorError::GuardBlocked(_))
    ));
}
