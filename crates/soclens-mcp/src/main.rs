use clap::Parser;
use soclens_mcp::{build_default_mcp_registry, serve_stdio, McpConfig, McpServer};
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Debug, Parser)]
#[command(
    name = "soclens-mcp",
    version,
    about = "Standalone fail-closed read-only SOC Model Context Protocol (MCP) server"
)]
struct Cli {
    /// Optional JSON configuration file path (or set SOCLENS_MCP_CONFIG; env vars override file values).
    #[arg(long)]
    config: Option<PathBuf>,

    /// Print the registered read-only tools as JSON and exit.
    #[arg(long)]
    list_tools: bool,
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    let registry = match build_default_mcp_registry() {
        Ok(reg) => reg,
        Err(err) => {
            eprintln!("soclens-mcp: failed to initialize fail-closed tool registry: {err}");
            return ExitCode::FAILURE;
        }
    };

    if cli.list_tools {
        match serde_json::to_string_pretty(&registry.list_tools()) {
            Ok(json) => {
                println!("{json}");
                return ExitCode::SUCCESS;
            }
            Err(err) => {
                eprintln!("soclens-mcp: failed to serialize tool catalog: {err}");
                return ExitCode::FAILURE;
            }
        }
    }

    let config_result = match cli.config.as_deref() {
        Some(path) => McpConfig::from_file_and_env(Some(path)),
        None => McpConfig::from_env(),
    };
    let config = match config_result {
        Ok(cfg) => cfg,
        Err(err) => {
            let scrubber = soclens_mcp::SecretScrubber::new();
            eprintln!("soclens-mcp: {}", err.redacted_message(&scrubber));
            return ExitCode::FAILURE;
        }
    };

    let mut server = McpServer::new(registry, config);
    if let Err(err) = serve_stdio(&mut server).await {
        eprintln!("soclens-mcp: {}", err.redacted_message(server.scrubber()));
        return ExitCode::FAILURE;
    }

    ExitCode::SUCCESS
}
