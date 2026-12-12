#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use soclens_core::redaction::redact_secrets;
use soclens_core::settings_specs::redact_url_userinfo;

fn format_bootstrap_summary(bs: &soclens_core::BootstrapState) -> String {
    let backend = match bs.active_workspace.backend {
        soclens_core::DbBackendKind::Postgres => "postgres",
        soclens_core::DbBackendKind::Sqlite => "sqlite",
    };
    // Count configured entries without emitting secret key names or values to stdout.
    let mut configured_count = 0usize;
    for _ in &bs.configured_secrets {
        configured_count += 1;
    }
    format!(
        "BOOTSTRAP_OK backend={} channels={} queue_items={} tenants={} db_controlled={} configured_secrets_count={} analyst={}",
        backend,
        bs.channels.len(),
        bs.queue_items.len(),
        bs.discovered_tenants.len(),
        bs.db_controlled_count,
        configured_count,
        bs.identity.analyst_id
    )
}

fn format_endpoints_summary(bs: &soclens_core::BootstrapState) -> String {
    format!(
        "ENDPOINTS splunk={} s1={} rf={} llm={}/{} branding={}",
        redact_url_userinfo(&bs.settings.splunk_base_url),
        redact_url_userinfo(&bs.settings.s1_base_url),
        redact_url_userinfo(&bs.settings.rf_base_url),
        bs.settings.llm_provider,
        bs.settings.llm_model,
        bs.branding.app_title
    )
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--check-bootstrap") {
        let live_mode = args.iter().any(|a| a == "--live");
        let sync_mode = args.iter().any(|a| a == "--sync");
        match soclens_app::verify_embedded_frontend_assets() {
            Ok((asset_count, index_bytes)) => {
                println!(
                    "FRONTEND_ASSETS_OK mode=custom_protocol assets={asset_count} index_bytes={index_bytes}"
                );
            }
            Err(e) => {
                eprintln!("FRONTEND_ASSETS_ERR: {}", redact_secrets(&e));
                std::process::exit(1);
            }
        }
        let code = tauri::async_runtime::block_on(async {
            let st = match soclens_app::state::AppState::init().await {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("BOOTSTRAP_ERR init: {}", redact_secrets(&e));
                    return 1;
                }
            };
            let bs = match soclens_app::commands::get_bootstrap_state_inner(&st).await {
                Ok(bs) => bs,
                Err(e) => {
                    eprintln!("BOOTSTRAP_ERR bootstrap: {}", redact_secrets(&e));
                    return 1;
                }
            };
            println!("{}", format_bootstrap_summary(&bs));
            println!("{}", format_endpoints_summary(&bs));

            if live_mode {
                match soclens_app::commands::connectors::test_connector_health_mode_inner(&st, true)
                    .await
                {
                    Ok(cards) => {
                        for card in cards {
                            println!(
                                "HEALTH id={} ok={} status={} source={} detail={}",
                                card["id"].as_str().unwrap_or(""),
                                card["ok"].as_bool().unwrap_or(false),
                                card["status"].as_str().unwrap_or(""),
                                card["source"].as_str().unwrap_or(""),
                                redact_secrets(card["detail"].as_str().unwrap_or(""))
                            );
                        }
                    }
                    Err(e) => {
                        eprintln!("HEALTH_ERR: {}", redact_secrets(&e));
                        return 1;
                    }
                }
            }

            if sync_mode {
                match soclens_app::commands::connectors::sync_connectors_detailed_inner(&st).await {
                    Ok(report) => {
                        println!(
                            "SYNC_OK total_synced={} tenants_discovered={}",
                            report.total_synced, report.tenants_discovered
                        );
                        for s in report.sources {
                            println!(
                                "SYNC_SOURCE source={} ok={} synced={} error={}",
                                s.source,
                                s.ok,
                                s.synced,
                                s.error.as_deref().map(redact_secrets).unwrap_or_default()
                            );
                        }
                    }
                    Err(e) => {
                        eprintln!("SYNC_ERR: {}", redact_secrets(&e));
                        return 1;
                    }
                }
            }
            0
        });
        std::process::exit(code);
    }
    if let Some(code) = soclens_cli::try_run_cli_from_args() {
        std::process::exit(code);
    }
    soclens_app::run();
}

#[cfg(test)]
mod tests {
    use super::{format_bootstrap_summary, format_endpoints_summary};
    use chrono::Utc;
    use soclens_core::identity::AnalystIdentity;
    use soclens_core::{
        AIPolicyConfig, AppPreferences, BootstrapState, ConnectorSettings, DbBackendKind,
        UiBranding, WorkspaceProfile,
    };
    use std::collections::HashMap;

    fn sample_bootstrap_state() -> BootstrapState {
        let active_workspace = WorkspaceProfile {
            id: "ws_test".into(),
            name: "Test".into(),
            slug: "test".into(),
            backend: DbBackendKind::Sqlite,
            postgres_url: None,
            description: String::new(),
            created_at: Utc::now(),
        };
        BootstrapState {
            workspaces: vec![active_workspace.clone()],
            active_workspace,
            channels: Vec::new(),
            chat_groups: Vec::new(),
            queue_items: Vec::new(),
            identity: AnalystIdentity {
                analyst_id: "analyst-1".into(),
                display_name: "Analyst One".into(),
                source: "manual".into(),
            },
            policy: AIPolicyConfig::default(),
            preferences: AppPreferences::default(),
            branding: UiBranding::default(),
            settings: ConnectorSettings::default(),
            active_runs: Vec::new(),
            configured_secrets: Vec::new(),
            secret_sources: HashMap::new(),
            db_controlled_count: 0,
            discovered_tenants: Vec::new(),
            enabled_integrations: Vec::new(),
            is_admin: false,
            caller_role: "analyst".into(),
        }
    }

    #[test]
    fn bootstrap_summary_logs_count_without_cleartext_secret_names() {
        let mut bs = sample_bootstrap_state();
        bs.configured_secrets = vec!["splunk_token".into(), "jira_api_token".into()];
        let line = format_bootstrap_summary(&bs);
        assert!(line.contains("configured_secrets_count=2"));
        assert!(!line.contains("splunk_token"));
        assert!(!line.contains("jira_api_token"));
    }

    #[test]
    fn endpoints_summary_redacts_embedded_url_userinfo() {
        let mut bs = sample_bootstrap_state();
        let canary = ["P@ss", "WordCanary99"].concat();
        bs.settings.splunk_base_url = format!("https://svc_acct:{canary}@splunk.example.com:8089");
        let line = format_endpoints_summary(&bs);
        assert!(line.contains("splunk=https://[REDACTED]@splunk.example.com:8089"));
        assert!(!line.contains(&canary));
        assert!(!line.contains("svc_acct"));
    }
}
