use clap::Parser;
use soclens_mcp::build_default_mcp_registry;
use std::process::ExitCode;

#[derive(Debug, Parser)]
#[command(
    name = "soclens-mcp",
    version,
    about = "Standalone fail-closed read-only SOC MCP server"
)]
struct Cli {
    /// Print the registered read-only tools as JSON and exit.
    #[arg(long)]
    list_tools: bool,
}

fn main() -> ExitCode {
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

    eprintln!(
        "soclens-mcp v{} scaffold ready ({} fail-closed read-only tools registered).",
        env!("CARGO_PKG_VERSION"),
        registry.len()
    );
    ExitCode::SUCCESS
}
