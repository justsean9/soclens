"""CLI subparser definitions for bundle, web, and llm commands."""

from __future__ import annotations

import argparse
from typing import Any

from soclens.llm_runtime import SOC_PROMPT_TEMPLATES


def register_llm_web_bundle_parsers(subparsers: Any) -> None:
    bundle_parser = subparsers.add_parser("bundle", help="Build an air-gapped deployment ZIP bundle")
    bundle_parser.add_argument("--workspace", default=None, help="Workspace directory (default: SOCLENS_HOME or CWD)")
    bundle_parser.add_argument("-o", "--output", default=None, help="Output ZIP file path or directory")
    bundle_parser.add_argument(
        "--wheelhouse",
        action="store_true",
        default=False,
        help=(
            "Include an offline wheelhouse inside the ZIP (reuses local wheelhouse/ offline "
            "when present, or downloads/stages dependencies)"
        ),
    )
    bundle_parser.add_argument(
        "--target-platform",
        default=None,
        help="Target platform tag (e.g. 'all', 'pure', 'win_amd64', 'manylinux2014_x86_64')",
    )
    bundle_parser.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    # 6. Standalone Zero-EXE Web UI subcommand
    web_parser = subparsers.add_parser(
        "web",
        help="Launch the zero-EXE standalone tiling Web UI (Edge --app / localhost)",
    )
    web_parser.add_argument(
        "--port",
        type=int,
        default=0,
        help="Localhost TCP port to bind (default: 0 for ephemeral port)",
    )
    web_parser.add_argument(
        "--no-browser",
        action="store_true",
        default=False,
        help="Start the localhost web server without auto-opening a browser window",
    )
    web_parser.add_argument(
        "--admin",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Enable Admin views and endpoints in the Web UI",
    )
    web_parser.add_argument(
        "--workspace",
        default=None,
        help="Workspace directory override",
    )
    web_parser.add_argument(
        "--dry-run",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Read-only dry-run mode",
    )
    web_parser.add_argument(
        "--headless",
        "--headless-backend",
        dest="headless_backend",
        action="store_true",
        default=False,
        help="Run as a headless automated backend (allows global/admin tokens; never for interactive user space)",
    )

    # 7. SentinelOne Management API v2.1 subcommands
    llm_parser = subparsers.add_parser(
        "llm",
        help="Interact with Local LLMs (Ollama/OpenAI), Google Gemini API, or Microsoft Copilot agents",
    )
    llm_subparsers = llm_parser.add_subparsers(dest="llm_subcommand", metavar="SUBCOMMAND")

    def _add_llm_conn_args(p: argparse.ArgumentParser) -> None:
        p.add_argument(
            "--provider",
            choices=[
                "ollama",
                "openai",
                "gemini",
                "m365_copilot",
                "copilot_studio",
                "copilot_directline",
                "security_copilot",
            ],
            default=None,
            help="AI provider (default: RF_LLM_PROVIDER or ollama)",
        )
        p.add_argument(
            "--base-url",
            default=None,
            help="Provider base URL or Copilot Studio Token Endpoint",
        )
        p.add_argument(
            "--api-key",
            default=None,
            help="Optional API key (OpenAI/Gemini), MS Graph Bearer token, or Direct Line secret",
        )
        p.add_argument(
            "--agent",
            default=None,
            help="Named Copilot/LLM agent preset from ms_copilot_agents_json",
        )
        p.add_argument(
            "--auth-mode",
            default=None,
            choices=[
                "token",
                "az_cli",
                "pac_cli",
                "entra_interactive",
                "entra_device_code",
                "entra_client_credentials",
            ],
            help="Microsoft Copilot auth mode override",
        )
        p.add_argument("--tenant-id", default=None, help="Microsoft Entra ID tenant ID or domain")
        p.add_argument("--client-id", default=None, help="Microsoft Entra ID application (client) ID")
        p.add_argument("--d2e-url", default=None, help="Copilot Studio Direct-to-Engine URL")
        p.add_argument("--env-id", default=None, help="Power Platform Environment ID for Copilot Studio D2E")
        p.add_argument("--schema", default=None, help="Copilot Studio Agent schema name for D2E")
        p.add_argument("--timeout", type=float, default=None, help="HTTP timeout in seconds")
        p.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    llm_status = llm_subparsers.add_parser("status", help="Check LLM or Microsoft Copilot connectivity")
    _add_llm_conn_args(llm_status)

    llm_models = llm_subparsers.add_parser("models", help="List available models or Copilot agents")
    _add_llm_conn_args(llm_models)

    llm_agents = llm_subparsers.add_parser(
        "agents", help="List configured named Microsoft Copilot / LLM agent presets"
    )
    llm_agents.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    llm_chat = llm_subparsers.add_parser("chat", help="Send a prompt or file to the LLM or Copilot agent")
    _add_llm_conn_args(llm_chat)
    llm_chat.add_argument("--prompt", default=None, help="User prompt text")
    llm_chat.add_argument("--system", default=None, help="Optional system prompt override")
    llm_chat.add_argument("--model", default=None, help="Model or agent name (default: RF_LLM_MODEL)")
    llm_chat.add_argument(
        "--conversation-id",
        default=None,
        help="Optional existing Copilot / Security Copilot conversation or session ID to continue",
    )
    llm_chat.add_argument(
        "--template",
        choices=list(SOC_PROMPT_TEMPLATES.keys()),
        default="freeform",
        help="SOC prompt template (default: freeform)",
    )
    llm_chat.add_argument("--file", default=None, help="Optional file path to include as analysis content")
    llm_chat.add_argument("--temperature", type=float, default=None, help="Sampling temperature (0.0-2.0)")
    llm_chat.add_argument("--max-tokens", type=int, default=None, help="Optional max output tokens")
    llm_chat.add_argument(
        "--tools",
        action="store_true",
        default=False,
        help="Enable read-only SOC tools (Splunk, Splunk ES, SentinelOne, Recorded Future, OSINT) governed by AI Control Panel policy and audit log",
    )
    llm_chat.add_argument(
        "--max-tool-steps",
        type=int,
        default=None,
        help="Override maximum read-only tool steps for this chat run (1-500)",
    )
    llm_chat.add_argument(
        "--workspace",
        default=None,
        help="Workspace directory for AI policy and audit log storage",
    )

    llm_sigma = llm_subparsers.add_parser(
        "explain-sigma",
        help="Explain a Sigma rule from a YAML file or cached RF rule ID using the local LLM",
    )
    _add_llm_conn_args(llm_sigma)
    llm_sigma.add_argument("--file", default=None, help="Path to a Sigma YAML or SPL rule file")
    llm_sigma.add_argument("--rule-id", default=None, help="Cached Sigma rule ID to look up and explain")
    llm_sigma.add_argument("--model", default=None, help="Model name (default: RF_LLM_MODEL)")
    llm_sigma.add_argument("--workspace", default=None, help="Workspace directory for cached Sigma rules")

    llm_kill = llm_subparsers.add_parser(
        "kill",
        help="Engage, resume, or inspect the global AI Kill Switch",
    )
    kill_grp = llm_kill.add_mutually_exclusive_group()
    kill_grp.add_argument(
        "--on",
        action="store_true",
        help="Engage AI Kill Switch (halt all AI actions)",
    )
    kill_grp.add_argument(
        "--off",
        "--resume",
        dest="off",
        action="store_true",
        help="Disengage AI Kill Switch (resume AI actions)",
    )
    kill_grp.add_argument(
        "--status",
        action="store_true",
        help="Show current AI Kill Switch status",
    )
    llm_kill.add_argument(
        "--workspace",
        default=None,
        help="Workspace directory for AI policy and audit log storage",
    )
    llm_kill.add_argument(
        "--json",
        action="store_true",
        default=argparse.SUPPRESS,
        help="JSON output",
    )

    llm_policy = llm_subparsers.add_parser(
        "policy",
        help="View or configure AI tool limits and global kill button settings",
    )
    llm_policy.add_argument(
        "--max-tool-steps",
        type=int,
        default=None,
        help="Max read-only tool steps per run (1-500)",
    )
    llm_policy.add_argument(
        "--max-identical-calls",
        type=int,
        default=None,
        help="Max identical tool call retries (1-50)",
    )
    llm_policy.add_argument(
        "--max-tool-failures",
        type=int,
        default=None,
        help="Max failures per tool before halting (1-100)",
    )
    llm_policy.add_argument(
        "--kill-visible",
        choices=("true", "false"),
        default=None,
        help="Show global kill button in every dashboard",
    )
    llm_policy.add_argument(
        "--kill-hotkey",
        choices=("f12", "f11", "ctrl+backslash", "none"),
        default=None,
        help="Global kill switch hotkey",
    )
    llm_policy.add_argument(
        "--kill-label",
        default=None,
        help="Global kill switch button label (max 20 chars)",
    )
    llm_policy.add_argument(
        "--kill-confirm-engage",
        choices=("true", "false"),
        default=None,
        help="Require confirmation before halting AI",
    )
    llm_policy.add_argument(
        "--kill-confirm-resume",
        choices=("true", "false"),
        default=None,
        help="Require confirmation before resuming AI",
    )
    llm_policy.add_argument(
        "--kill-persist",
        choices=("true", "false"),
        default=None,
        help="Keep AI halted across app restarts",
    )
    llm_policy.add_argument(
        "--workspace",
        default=None,
        help="Workspace directory for AI policy and audit log storage",
    )
    llm_policy.add_argument(
        "--json",
        action="store_true",
        default=argparse.SUPPRESS,
        help="JSON output",
    )

    llm_auth = llm_subparsers.add_parser(
        "auth",
        help="Sign in or inspect Microsoft Entra ID auth for Copilot Studio / M365 / Security Copilot",
    )
    llm_auth_sub = llm_auth.add_subparsers(dest="llm_auth_action", metavar="ACTION")

    def _add_ms_auth_args(p: argparse.ArgumentParser) -> None:
        p.add_argument(
            "--provider",
            choices=["copilot_studio", "copilot_directline", "m365_copilot", "security_copilot"],
            default="copilot_studio",
            help="Target Microsoft Copilot provider (default: copilot_studio)",
        )
        p.add_argument(
            "--auth-mode",
            choices=[
                "token",
                "az_cli",
                "pac_cli",
                "entra_interactive",
                "entra_device_code",
                "entra_client_credentials",
            ],
            default=None,
            help="Microsoft auth mode override (default: configured ms_copilot_auth_mode)",
        )
        p.add_argument("--tenant-id", default=None, help="Microsoft Entra ID tenant ID (or organizations/common)")
        p.add_argument("--client-id", default=None, help="Microsoft Entra ID application (client) ID")
        p.add_argument("--client-secret", default=None, help="Entra ID confidential client secret")
        p.add_argument(
            "--client-cert",
            default=None,
            help="Path to X.509 PEM certificate + private key file for confidential client auth",
        )
        p.add_argument(
            "--account",
            default=None,
            help="Preferred Entra account (UPN) to select from cache or hint on interactive sign-in",
        )
        p.add_argument("--scope", default=None, help="Explicit OAuth2 scope(s) to request")
        p.add_argument("--authority-host", default=None, help="Entra authority host (default: https://login.microsoftonline.com)")
        p.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    llm_auth_status = llm_auth_sub.add_parser("status", help="Inspect current Microsoft Entra ID auth status")
    _add_ms_auth_args(llm_auth_status)

    llm_auth_login = llm_auth_sub.add_parser("login", help="Sign in via Entra PKCE, device code, client credentials, az, or pac CLI")
    _add_ms_auth_args(llm_auth_login)
    llm_auth_login.add_argument(
        "--no-browser",
        action="store_true",
        default=False,
        help="Print the Entra authorization URL without launching a local browser window",
    )

    llm_auth_accounts = llm_auth_sub.add_parser("accounts", help="List cached Microsoft Entra ID accounts")
    llm_auth_accounts.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    llm_auth_logout = llm_auth_sub.add_parser("logout", help="Clear cached Microsoft Entra ID tokens")
    llm_auth_logout.add_argument(
        "--account",
        default=None,
        help="Remove only this Entra account UPN from cache (default: sign out all accounts)",
    )
    llm_auth_logout.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    # 8. Per-user settings & profile management subcommands
