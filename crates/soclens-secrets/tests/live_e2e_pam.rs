//! Opt-in live E2E tests for PAM backends against the local `labs/e2e-free-soc` OpenBao profile.
//!
//! Run manually after starting OpenBao (`docker compose -f labs/e2e-free-soc/docker-compose.yml --profile openbao up -d`):
//! ```bash
//! OPENBAO_DEV_ROOT_TOKEN="<your-lab-token>" \
//!   cargo test -p soclens-secrets --test live_e2e_pam -- --ignored --nocapture
//! ```

use serde_json::json;
use soclens_secrets::http::{build_hardened_http_client, HardenedHttpConfig};
use soclens_secrets::pam::{fetch_pam_secrets, PamFetchRequest, PamProviderKind};

fn env_opt(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

#[tokio::test]
#[ignore = "opt-in live E2E test"]
async fn live_e2e_openbao_kv2_write_and_fetch() {
    let Some(root_token) = env_opt("OPENBAO_DEV_ROOT_TOKEN") else {
        eprintln!("[skip] live_e2e_openbao_kv2_write_and_fetch: set OPENBAO_DEV_ROOT_TOKEN");
        return;
    };
    let base_url = env_opt("OPENBAO_URL").unwrap_or_else(|| "http://127.0.0.1:18200".to_string());
    let base_trimmed = base_url.trim_end_matches('/');

    let client = build_hardened_http_client(&HardenedHttpConfig {
        verify_ssl: false,
        ..Default::default()
    })
    .expect("hardened HTTP client must build");

    // 1. Confirm OpenBao dev server health endpoint is reachable.
    let health_resp = client
        .get(format!("{base_trimmed}/v1/sys/health"))
        .send()
        .await
        .expect("OpenBao /v1/sys/health request failed — is the openbao profile running?");
    assert!(
        matches!(health_resp.status().as_u16(), 200 | 429 | 472 | 473),
        "unexpected OpenBao health status: {}",
        health_resp.status()
    );

    // 2. Seed synthetic RFC-2606 KV v2 secret data.
    let secret_path = "secret/data/soclens-e2e/smoke";
    let seed_url = format!("{base_trimmed}/v1/{secret_path}");
    let seed_payload = json!({
        "data": {
            "connector_token": "synthetic-openbao-val-01",
            "tenant_domain": "soc-lab.example.com",
            "api_host": "siem.example.test"
        }
    });

    let write_resp = client
        .post(&seed_url)
        .header("X-Vault-Token", &root_token)
        .json(&seed_payload)
        .send()
        .await
        .expect("OpenBao KV v2 write request failed");
    assert!(
        write_resp.status().is_success(),
        "OpenBao KV v2 write failed with HTTP {}",
        write_resp.status()
    );

    // 3. Read back via SOCLens PAM client (`HashicorpVault` wire-compatible with OpenBao).
    let req = PamFetchRequest {
        provider: PamProviderKind::HashicorpVault,
        base_url: base_trimmed.to_string(),
        auth_token: root_token.clone(),
        secret_path: secret_path.to_string(),
        verify_ssl: false,
    };
    let fetched = fetch_pam_secrets(&req)
        .await
        .expect("fetch_pam_secrets must read back seeded OpenBao KV v2 secret");

    assert_eq!(
        fetched.get("connector_token").map(String::as_str),
        Some("synthetic-openbao-val-01")
    );
    assert_eq!(
        fetched.get("tenant_domain").map(String::as_str),
        Some("soc-lab.example.com")
    );
    assert_eq!(
        fetched.get("api_host").map(String::as_str),
        Some("siem.example.test")
    );

    // 4. Negative security check: bad token must fail closed without leaking the real root token.
    let bad_req = PamFetchRequest {
        provider: PamProviderKind::HashicorpVault,
        base_url: base_trimmed.to_string(),
        auth_token: "invalid-e2e-token-value".to_string(),
        secret_path: secret_path.to_string(),
        verify_ssl: false,
    };
    let err = fetch_pam_secrets(&bad_req)
        .await
        .expect_err("invalid OpenBao token must fail closed");
    let err_msg = err.to_string();
    assert!(
        !err_msg.contains("invalid-e2e-token-value") && !err_msg.contains(&root_token),
        "PAM error output must never leak tokens: {err_msg}"
    );
    eprintln!(
        "[ok] live_e2e_openbao_kv2_write_and_fetch: verified {} KV v2 keys + fail-closed auth",
        fetched.len()
    );
}
