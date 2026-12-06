#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--check-bootstrap") {
        let live_mode = args.iter().any(|a| a == "--live");
        let sync_mode = args.iter().any(|a| a == "--sync");
        let code = tauri::async_runtime::block_on(async {
            let st = match soclens_app::state::AppState::init().await {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("BOOTSTRAP_ERR init: {e}");
                    return 1;
                }
            };
            let bs = match soclens_app::commands::get_bootstrap_state_inner(&st).await {
                Ok(bs) => bs,
                Err(e) => {
                    eprintln!("BOOTSTRAP_ERR bootstrap: {e}");
                    return 1;
                }
            };
            let backend = match bs.active_workspace.backend {
                soclens_core::DbBackendKind::Postgres => "postgres",
                soclens_core::DbBackendKind::Sqlite => "sqlite",
            };
            println!(
                "BOOTSTRAP_OK backend={} channels={} queue_items={} tenants={} db_controlled={} secrets={} analyst={}",
                backend,
                bs.channels.len(),
                bs.queue_items.len(),
                bs.discovered_tenants.len(),
                bs.db_controlled_count,
                bs.configured_secrets.join(","),
                bs.identity.analyst_id
            );
            println!(
                "ENDPOINTS splunk={} s1={} rf={} llm={}/{} branding={}",
                bs.settings.splunk_base_url,
                bs.settings.s1_base_url,
                bs.settings.rf_base_url,
                bs.settings.llm_provider,
                bs.settings.llm_model,
                bs.branding.app_title
            );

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
                                card["detail"].as_str().unwrap_or("")
                            );
                        }
                    }
                    Err(e) => {
                        eprintln!("HEALTH_ERR: {e}");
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
                                s.error.unwrap_or_default()
                            );
                        }
                    }
                    Err(e) => {
                        eprintln!("SYNC_ERR: {e}");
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
