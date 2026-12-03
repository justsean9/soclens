"""AI LLM, Splunk Core, Splunk ES, and air-gapped bundle CLI command handlers."""

from __future__ import annotations

import argparse
import csv
import io
import json
import logging
import sys
from pathlib import Path
from typing import Any

from soclens.cli_commands.common import (
    _emit_json,
    _run_quiet_if_json,
    _split_csv_arg,
    _stdin_is_tty,
    is_auto_approved,
)
from soclens.connectors.osint import OSINTClient
from soclens.connectors.sentinelone import (
    SentinelOneClient,
)
from soclens.connectors.splunk import (
    SplunkClient,
    export_results_csv,
    export_results_json,
)
from soclens.connectors.splunk.rf_enrichment import (
    load_splunk_rf_field_map,
    write_enrichment_to_notable,
)
from soclens.connectors.splunk_es import (
    SPLUNK_ES_APP,
    SplunkESClient,
    SplunkESError,
    extract_finding_tenant,
)
from soclens.core_config.config import (
    ConfigurationError,
    get_sentinelone_config,
    get_splunk_config,
    get_splunk_es_tenant_settings,
    get_workspace_dir,
)
from soclens.intel_engines.sigma import (
    load_rules,
)
from soclens.llm_runtime import SOC_PROMPT_TEMPLATES, LocalLLMError

logger = logging.getLogger("soclens.cli")

def _cli_mod() -> Any:
    import soclens.cli as _c

    return _c

def _build_llm_client(args: argparse.Namespace) -> Any:
    """Instantiate ``_cli_mod().LocalLLMClient`` applying CLI connection and SSL overrides."""
    verify_ssl: bool | str | None = None
    if bool(getattr(args, "insecure", False)):
        verify_ssl = False
    else:
        ca_bundle = getattr(args, "ca_bundle", None)
        if isinstance(ca_bundle, str) and ca_bundle.strip():
            verify_ssl = ca_bundle.strip()
    return _cli_mod().LocalLLMClient(
        provider=getattr(args, "provider", None),
        base_url=getattr(args, "base_url", None),
        model=getattr(args, "model", None),
        api_key=getattr(args, "api_key", None),
        agent_name=getattr(args, "agent", None),
        conversation_id=getattr(args, "conversation_id", None),
        timeout=getattr(args, "timeout", None),
        verify_ssl=verify_ssl,
        temperature=getattr(args, "temperature", None),
        max_tokens=getattr(args, "max_tokens", None),
        ms_auth_mode=getattr(args, "auth_mode", None),
        ms_tenant_id=getattr(args, "tenant_id", None),
        ms_client_id=getattr(args, "client_id", None),
        ms_d2e_url=getattr(args, "d2e_url", None),
        ms_environment_id=getattr(args, "env_id", None),
        ms_agent_schema=getattr(args, "schema", None),
    )


def _handle_llm(args: argparse.Namespace, *, use_json: bool) -> int:
    subcmd = getattr(args, "llm_subcommand", None)
    if not subcmd:
        print(
            "[-] Missing llm subcommand. Use: status, models, agents, auth, chat, explain-sigma, kill, policy",
            file=sys.stderr,
        )
        return 1

    if subcmd == "auth":
        import time as _time

        from soclens.copilot_runtime import (
            MICROSOFT_REQUIRED_SCOPES_BY_PROVIDER,
            CopilotTokenResolver,
            clear_microsoft_auth_cache,
            default_resource_for_provider,
            default_scope_for_resource,
            get_microsoft_auth_manager,
        )
        from soclens.core_config.config import get_local_llm_config
        from soclens.core_config.settings import get_effective_setting

        action = getattr(args, "llm_auth_action", None) or "status"
        mgr = get_microsoft_auth_manager()
        if action == "logout":
            target_account = str(getattr(args, "account", None) or "").strip()
            if target_account:
                cleared = mgr.remove_account(target_account)
            else:
                cleared = clear_microsoft_auth_cache()
            if use_json:
                _emit_json({"ok": True, "cleared": cleared, "account": target_account or None})
            else:
                if target_account:
                    print(f"[+] Removed cached Entra session entries for {target_account} ({cleared}).")
                else:
                    print(f"[+] Cleared {cleared} cached Microsoft Entra ID token(s).")
            return 0

        if action == "accounts":
            accounts = mgr.list_accounts()
            if use_json:
                _emit_json({"ok": True, "auth_library": "msal", "accounts": accounts})
            elif not accounts:
                print("No cached Microsoft Entra ID accounts.")
            else:
                for acct in accounts:
                    uname = acct.get("username") or ""
                    tid = acct.get("tenant_id") or ""
                    print(f"- {uname} (tenant={tid})" if tid else f"- {uname}")
            return 0

        target_prov = getattr(args, "provider", "copilot_studio") or "copilot_studio"
        explicit_scope = (getattr(args, "scope", None) or "").strip()
        cfg = get_local_llm_config(
            provider=target_prov,
            ms_auth_mode=getattr(args, "auth_mode", None),
            ms_tenant_id=getattr(args, "tenant_id", None),
            ms_client_id=getattr(args, "client_id", None),
            ms_client_secret=getattr(args, "client_secret", None),
            ms_client_cert_path=getattr(args, "client_cert", None),
            ms_oauth_scope=explicit_scope or None,
            ms_authority_host=getattr(args, "authority_host", None),
            ms_account=getattr(args, "account", None),
        )
        resource = default_resource_for_provider(target_prov, cfg)
        eff_mode = cfg.ms_auth_mode or "token"
        eff_scope = (
            explicit_scope
            or (get_effective_setting("ms_copilot_oauth_scope") or "").strip()
            or default_scope_for_resource(resource, auth_mode=eff_mode, provider=target_prov)
        )

        if action == "status":
            status = mgr.get_status(
                authority_host=cfg.ms_authority_host,
                tenant_id=cfg.ms_tenant_id,
                client_id=cfg.ms_client_id,
                client_secret=cfg.ms_client_secret,
                client_cert_path=cfg.ms_client_cert_path,
                resource=resource,
                scope=eff_scope,
                auth_mode=eff_mode,
                account=cfg.ms_account,
                provider=target_prov,
            )
            status["provider"] = target_prov
            status["required_scopes"] = list(
                MICROSOFT_REQUIRED_SCOPES_BY_PROVIDER.get(target_prov, ())
            )
            if use_json:
                _emit_json(status)
            else:
                print(
                    f"Microsoft Auth Mode: {status.get('auth_mode')} "
                    f"({status.get('auth_library', 'msal')} {status.get('msal_version') or ''})".strip()
                )
                print(f"Provider / Resource: {target_prov} ({status.get('resource')})")
                print(f"Authority / Tenant: {status.get('authority_host')} / {status.get('tenant_id') or '<unset>'}")
                print(f"Client ID: {status.get('client_id') or '<unset>'}")
                print(f"Signed In: {bool(status.get('signed_in'))}")
                if status.get("upn"):
                    print(f"Account: {status.get('upn')}")
                if status.get("expires_at"):
                    print(f"Expires In: {status.get('expires_in_seconds')}s")
                accounts = status.get("accounts") or []
                if len(accounts) > 1:
                    print(
                        "Cached Accounts: "
                        + ", ".join(str(a.get("username") or "") for a in accounts if a.get("username"))
                    )
            return 0

        if action == "login":
            if eff_mode == "entra_interactive":
                started = mgr.start_interactive_pkce_flow(
                    authority_host=cfg.ms_authority_host,
                    tenant_id=cfg.ms_tenant_id,
                    client_id=cfg.ms_client_id,
                    client_secret=cfg.ms_client_secret,
                    client_cert_path=cfg.ms_client_cert_path,
                    resource=resource,
                    scope=eff_scope,
                    account_hint=cfg.ms_account,
                    provider=target_prov,
                    verify_ssl=cfg.verify_ssl,
                    open_browser=not bool(getattr(args, "no_browser", False)),
                    wait=False,
                )
                flow_id = str(started["flow_id"])
                if not use_json:
                    print(
                        f"Sign in to Microsoft Entra ID in your browser:\n"
                        f"  {started.get('auth_url')}"
                    )
                deadline = _time.monotonic() + float(started.get("expires_in") or 300)
                while _time.monotonic() < deadline:
                    polled = mgr.poll_interactive_pkce_flow(flow_id)
                    pstatus = polled.get("status")
                    if pstatus == "authenticated":
                        break
                    if pstatus in ("error", "expired", "not_found"):
                        msg = str(polled.get("error") or "Interactive browser sign-in did not complete.")
                        print(f"[-] {msg}", file=sys.stderr)
                        return 1
                    _time.sleep(0.5)
                else:
                    print("[-] Timed out waiting for Microsoft interactive browser sign-in.", file=sys.stderr)
                    return 1
            elif eff_mode == "entra_device_code":
                flow = mgr.start_device_code_flow(
                    authority_host=cfg.ms_authority_host,
                    tenant_id=cfg.ms_tenant_id,
                    client_id=cfg.ms_client_id,
                    client_secret=cfg.ms_client_secret,
                    client_cert_path=cfg.ms_client_cert_path,
                    resource=resource,
                    scope=eff_scope,
                    provider=target_prov,
                    verify_ssl=cfg.verify_ssl,
                )
                print(
                    flow.get("message")
                    or f"Open {flow.get('verification_uri')} and enter code: {flow.get('user_code')}"
                )
                deadline = _time.monotonic() + float(flow.get("expires_in") or 900)
                interval = max(2.0, float(flow.get("interval") or 5))
                while _time.monotonic() < deadline:
                    polled = mgr.poll_device_code_flow(str(flow["flow_id"]))
                    pstatus = polled.get("status")
                    if pstatus == "authenticated":
                        break
                    if pstatus in ("error", "expired", "not_found"):
                        print(f"[-] {polled.get('error') or 'Device-code sign-in failed.'}", file=sys.stderr)
                        return 1
                    _time.sleep(interval)
                else:
                    print("[-] Timed out waiting for Entra ID device-code sign-in.", file=sys.stderr)
                    return 1
            else:
                resolver = CopilotTokenResolver.from_config(
                    cfg, resource=resource, provider=target_prov
                )
                resolver.get_token()

            final_status = mgr.get_status(
                authority_host=cfg.ms_authority_host,
                tenant_id=cfg.ms_tenant_id,
                client_id=cfg.ms_client_id,
                client_secret=cfg.ms_client_secret,
                client_cert_path=cfg.ms_client_cert_path,
                resource=resource,
                scope=eff_scope,
                auth_mode=eff_mode,
                account=cfg.ms_account,
                provider=target_prov,
            )
            final_status["ok"] = True
            final_status["provider"] = target_prov
            if use_json:
                _emit_json(final_status)
            else:
                signed_acct = final_status.get("upn") or final_status.get("auth_mode")
                print(f"[+] Microsoft authentication succeeded ({signed_acct}).")
            return 0

        print(f"[-] Unsupported auth action: {action}", file=sys.stderr)
        return 1

    if subcmd == "kill":
        from soclens.agent.audit import AuditEntry, AuditLogStore
        from soclens.agent.policy import AIPolicyStore
        from soclens.core_config.config import get_database_config
        from soclens.storage_repos import StorageManager

        ws_dir = get_workspace_dir(getattr(args, "workspace", None))
        cache_root = ws_dir / ".soclens_cache"
        storage: StorageManager | None = None
        try:
            storage = StorageManager(get_database_config(workspace_dir=ws_dir))
            storage.ensure_schema()
            storage.migrate_legacy_files(cache_root)
        except Exception:
            storage = None
        policy_store = AIPolicyStore(path=cache_root / "ai_policy.json", storage=storage)
        audit_store = AuditLogStore(path=cache_root / "ai_audit.jsonl", storage=storage)
        try:
            if getattr(args, "status", False):
                policy = policy_store.load()
                if use_json:
                    _emit_json(
                        {
                            "ai_kill_switch_active": policy.ai_kill_switch_active,
                            "kill_switch_visible": policy.kill_switch_visible,
                            "kill_switch_hotkey": policy.kill_switch_hotkey,
                            "kill_switch_label": policy.kill_switch_label,
                        }
                    )
                else:
                    state = "HALTED (ACTIVE)" if policy.ai_kill_switch_active else "DISENGAGED (AI ACTIVE)"
                    print(f"AI Kill Switch: {state}")
                    print(
                        f"Button Label: {policy.kill_switch_label} | Hotkey: {policy.kill_switch_hotkey} | "
                        f"Visible: {policy.kill_switch_visible}"
                    )
                return 0

            engage = not bool(getattr(args, "off", False))
            updated = policy_store.update(ai_kill_switch_active=engage)
            audit_store.append(
                AuditEntry(
                    entry_id="",
                    timestamp="",
                    run_id="cli-kill",
                    event_key="",
                    provider="cli",
                    mode="policy",
                    event_type="policy_change",
                    tool_name="ai_kill_switch",
                    allowed=not engage,
                    reason=(
                        "CLI engaged AI Kill Switch"
                        if engage
                        else "CLI disengaged AI Kill Switch"
                    ),
                    payload={"ai_kill_switch_active": updated.ai_kill_switch_active},
                )
            )
            if use_json:
                _emit_json(
                    {
                        "ai_kill_switch_active": updated.ai_kill_switch_active,
                        "policy": updated.to_dict(),
                    }
                )
            else:
                if updated.ai_kill_switch_active:
                    print("[!] AI Kill Switch ENGAGED — all AI actions are halted.")
                else:
                    print("[+] AI Kill Switch DISENGAGED — AI actions resumed.")
            return 0
        finally:
            if storage is not None:
                storage.dispose()

    if subcmd == "policy":
        from soclens.agent.audit import AuditEntry, AuditLogStore
        from soclens.agent.policy import AIPolicyStore
        from soclens.core_config.config import get_database_config
        from soclens.storage_repos import StorageManager

        ws_dir = get_workspace_dir(getattr(args, "workspace", None))
        cache_root = ws_dir / ".soclens_cache"
        storage_pol: StorageManager | None = None
        try:
            storage_pol = StorageManager(get_database_config(workspace_dir=ws_dir))
            storage_pol.ensure_schema()
            storage_pol.migrate_legacy_files(cache_root)
        except Exception:
            storage_pol = None
        policy_store = AIPolicyStore(path=cache_root / "ai_policy.json", storage=storage_pol)
        audit_store = AuditLogStore(path=cache_root / "ai_audit.jsonl", storage=storage_pol)

        try:
            updates: dict[str, Any] = {}
            if getattr(args, "max_tool_steps", None) is not None:
                updates["max_tool_steps"] = int(args.max_tool_steps)
            if getattr(args, "max_identical_calls", None) is not None:
                updates["max_identical_tool_calls"] = int(args.max_identical_calls)
            if getattr(args, "max_tool_failures", None) is not None:
                updates["max_same_tool_failures"] = int(args.max_tool_failures)
            if getattr(args, "kill_visible", None) is not None:
                updates["kill_switch_visible"] = args.kill_visible == "true"
            if getattr(args, "kill_hotkey", None) is not None:
                updates["kill_switch_hotkey"] = args.kill_hotkey
            if getattr(args, "kill_label", None) is not None:
                updates["kill_switch_label"] = args.kill_label
            if getattr(args, "kill_confirm_engage", None) is not None:
                updates["kill_switch_confirm_engage"] = args.kill_confirm_engage == "true"
            if getattr(args, "kill_confirm_resume", None) is not None:
                updates["kill_switch_confirm_resume"] = args.kill_confirm_resume == "true"
            if getattr(args, "kill_persist", None) is not None:
                updates["kill_switch_persist_across_restarts"] = args.kill_persist == "true"

            if updates:
                policy = policy_store.update(**updates)
                audit_store.append(
                    AuditEntry(
                        entry_id="",
                        timestamp="",
                        run_id="cli-policy",
                        event_key="",
                        provider="cli",
                        mode="policy",
                        event_type="policy_change",
                        tool_name="ai_policy",
                        allowed=None,
                        reason=f"CLI updated AI policy fields: {', '.join(sorted(updates))}",
                        payload=updates,
                    )
                )
            else:
                policy = policy_store.load()

            if use_json:
                _emit_json(policy.to_dict())
            else:
                print(json.dumps(policy.to_dict(), indent=2, ensure_ascii=False))
            return 0
        finally:
            if storage_pol is not None:
                storage_pol.dispose()

    if subcmd == "agents":
        from soclens.core_config.config import get_local_llm_config

        cfg = get_local_llm_config()
        payload_agents = [
            {
                "name": p.name,
                "provider": p.provider,
                "model": p.model,
                "workspace": p.workspace,
                "has_token_endpoint": bool(p.token_endpoint),
                "has_directline_secret": bool(p.directline_secret),
            }
            for p in cfg.agent_presets
        ]
        if use_json:
            _emit_json({"agents": payload_agents})
        elif not payload_agents:
            print(
                "No named Copilot/LLM agents configured. Set 'ms_copilot_agents_json' in "
                "Settings or SOCLENS_MS_COPILOT_AGENTS (see docs/MICROSOFT_COPILOT_GUIDE.md)."
            )
        else:
            for item in payload_agents:
                extra = f" (workspace={item['workspace']})" if item["workspace"] else ""
                print(f"- {item['name']} [{item['provider']}]{extra}")
        return 0

    with _cli_mod()._build_llm_client(args) as llm:
        if subcmd == "status":
            status = llm.check_connection()
            if use_json:
                _emit_json(status)
            else:
                state = "OK" if status["ok"] else "UNREACHABLE"
                print(f"Local LLM Status: {state}")
                print(f"Provider: {status['provider']}")
                print(f"Base URL: {status['base_url']}")
                print(f"Models ({len(status['models'])}): {', '.join(status['models']) or 'None'}")
                if status.get("error"):
                    print(f"Error: {status['error']}", file=sys.stderr)
            return 0 if status["ok"] else 1

        if subcmd == "models":
            models = llm.list_models()
            if use_json:
                _emit_json(
                    {
                        "provider": llm.provider,
                        "base_url": llm.base_url,
                        "models": models,
                    }
                )
            else:
                if not models:
                    print(f"No models reported by {llm.provider} at {llm.base_url}.")
                else:
                    for name in models:
                        print(name)
            return 0

        if subcmd == "chat":
            from soclens.agent.policy import AIPolicyStore

            cache_root = get_workspace_dir(getattr(args, "workspace", None)) / ".soclens_cache"
            policy_store = AIPolicyStore(path=cache_root / "ai_policy.json")
            if policy_store.load().ai_kill_switch_active:
                raise LocalLLMError(
                    "AI Kill Switch is active; all AI actions are halted. "
                    "Run 'soclens llm kill --off' to resume.",
                    provider=llm.provider,
                )

            prompt_text = (getattr(args, "prompt", None) or "").strip()
            file_arg = getattr(args, "file", None)
            file_content = ""
            if file_arg:
                file_path = Path(file_arg).expanduser()
                if not file_path.is_file():
                    raise FileNotFoundError(f"Input file not found: {file_path}")
                file_content = file_path.read_text(encoding="utf-8")

            if not prompt_text and not file_content:
                raise ValueError("Provide --prompt and/or --file for 'llm chat'.")

            template_key = getattr(args, "template", "freeform") or "freeform"
            system_override = getattr(args, "system", None)
            use_tools = bool(getattr(args, "tools", False))

            if use_tools and template_key == "freeform":
                from soclens.agent.audit import AuditLogStore
                from soclens.agent.orchestrator import SocAgentOrchestrator
                from soclens.agent.policy import AIPolicyStore
                from soclens.agent.tools import build_default_readonly_registry
                from soclens.connectors.splunk import SplunkClient
                from soclens.connectors.splunk_es import SPLUNK_ES_APP, SplunkESClient
                from soclens.core_config.config import get_database_config
                from soclens.storage_repos import StorageManager

                ws_dir = get_workspace_dir(getattr(args, "workspace", None))
                cache_root = ws_dir / ".soclens_cache"
                cli_storage: StorageManager | None = None
                try:
                    cli_storage = StorageManager(get_database_config(workspace_dir=ws_dir))
                    cli_storage.ensure_schema()
                    cli_storage.migrate_legacy_files(cache_root)
                except Exception:
                    cli_storage = None
                try:
                    from soclens.agent.learning import SOCLearningManager

                    policy_store = AIPolicyStore(path=cache_root / "ai_policy.json", storage=cli_storage)
                    audit_store = AuditLogStore(path=cache_root / "ai_audit.jsonl", storage=cli_storage)
                    cli_learning_mgr = SOCLearningManager(
                        storage=cli_storage,
                        workspace_dir=ws_dir,
                        policy_store=policy_store,
                        audit_store=audit_store,
                    )
                    try:
                        cli_learning_mgr.load_base_knowledge(ws_dir)
                    except Exception:
                        pass

                    def _cli_rf() -> Any:
                        try:
                            return _cli_mod()._build_rf_client(args)
                        except ConfigurationError:
                            return None

                    def _cli_s1() -> SentinelOneClient | None:
                        try:
                            cfg = get_sentinelone_config(required=False)
                            return SentinelOneClient(config=cfg) if cfg.has_auth else None
                        except ConfigurationError:
                            return None

                    def _cli_splunk() -> SplunkClient | None:
                        try:
                            cfg = get_splunk_config(required=False)
                            return SplunkClient() if cfg.has_auth else None
                        except ConfigurationError:
                            return None

                    def _cli_splunk_es() -> SplunkESClient | None:
                        try:
                            cfg = get_splunk_config(app=SPLUNK_ES_APP, required=False)
                            return SplunkESClient() if cfg.has_auth else None
                        except ConfigurationError:
                            return None

                    registry = build_default_readonly_registry(
                        rf_client=_cli_rf,
                        s1_client=_cli_s1,
                        splunk_client=_cli_splunk,
                        splunk_es_client=_cli_splunk_es,
                        osint_client=lambda: OSINTClient(),
                        storage=cli_storage,
                        learning_manager=cli_learning_mgr,
                    )
                    orchestrator = SocAgentOrchestrator(
                        registry=registry,
                        policy_store=policy_store,
                        audit_store=audit_store,
                        storage=cli_storage,
                        learning_manager=cli_learning_mgr,
                    )

                    def _cli_tool_cb(ev: dict[str, Any]) -> None:
                        if use_json:
                            return
                        kind = str(ev.get("kind") or "")
                        if kind == "tool_result":
                            state = "OK" if ev.get("ok") else f"ERROR: {ev.get('error', '')}"
                            print(
                                f"[Tool {ev.get('step', '?')}] {ev.get('tool_name', '')} -> {state}",
                                file=sys.stderr,
                            )
                        elif kind == "tool_blocked":
                            print(
                                f"[Tool Blocked] {ev.get('tool_name', '')} "
                                f"({ev.get('rule', 'blocked')}): {ev.get('reason', '')}",
                                file=sys.stderr,
                            )

                    chat_res = orchestrator.chat(
                        user_prompt=prompt_text,
                        attached_context=file_content or None,
                        attached_title=Path(file_arg).name if file_arg else None,
                        session_id="cli-chat",
                        client=llm,
                        provider=llm.provider,
                        model=getattr(args, "model", None),
                        system_prompt_override=system_override,
                        enable_tools=True,
                        tool_event_callback=_cli_tool_cb,
                        max_tool_steps_override=getattr(args, "max_tool_steps", None),
                    )
                    if chat_res.status == "error":
                        raise LocalLLMError(chat_res.error or "CLI agentic chat failed.", provider=llm.provider)
                    result = {
                        "provider": chat_res.provider,
                        "model": chat_res.model,
                        "done": chat_res.done,
                        "content": chat_res.content,
                        "conversation_id": chat_res.conversation_id,
                        "run_id": chat_res.run_id,
                        "tool_calls": chat_res.tool_calls,
                        "blocked_actions": chat_res.blocked_actions,
                    }
                finally:
                    if cli_storage is not None:
                        cli_storage.dispose()
            elif system_override:
                combined = (
                    f"{file_content.strip()}\n\n{prompt_text}".strip()
                    if file_content and prompt_text
                    else (file_content.strip() or prompt_text)
                )
                result = llm.chat(
                    [{"role": "user", "content": combined}],
                    model=getattr(args, "model", None),
                    system_prompt=system_override,
                )
            elif file_content:
                result = llm.analyze_with_template(
                    template_key,
                    file_content,
                    extra_instruction=prompt_text,
                    model=getattr(args, "model", None),
                )
            elif template_key != "freeform":
                result = llm.analyze_with_template(
                    template_key,
                    prompt_text,
                    model=getattr(args, "model", None),
                )
            else:
                result = llm.chat(
                    [{"role": "user", "content": prompt_text}],
                    model=getattr(args, "model", None),
                    system_prompt=SOC_PROMPT_TEMPLATES["freeform"]["system_prompt"],
                )

            if use_json:
                out_payload: dict[str, Any] = {
                    "provider": result["provider"],
                    "model": result["model"],
                    "done": result["done"],
                    "content": result["content"],
                }
                if result.get("conversation_id"):
                    out_payload["conversation_id"] = result["conversation_id"]
                if "tool_calls" in result:
                    out_payload["run_id"] = result.get("run_id", "")
                    out_payload["tool_calls"] = result.get("tool_calls", [])
                    out_payload["blocked_actions"] = result.get("blocked_actions", [])
                _emit_json(out_payload)
            else:
                print(result["content"])
            return 0

        if subcmd == "explain-sigma":
            from soclens.agent.policy import AIPolicyStore
            from soclens.core_config.config import get_database_config
            from soclens.storage_repos import StorageManager

            ws_dir = get_workspace_dir(getattr(args, "workspace", None))
            cache_root = ws_dir / ".soclens_cache"
            explain_storage: StorageManager | None = None
            try:
                explain_storage = StorageManager(get_database_config(workspace_dir=ws_dir))
                explain_storage.ensure_schema()
                explain_storage.migrate_legacy_files(cache_root)
            except Exception:
                explain_storage = None
            try:
                kill_active = AIPolicyStore(
                    path=cache_root / "ai_policy.json",
                    storage=explain_storage,
                ).load().ai_kill_switch_active
            finally:
                if explain_storage is not None:
                    explain_storage.dispose()
            if kill_active:
                raise LocalLLMError(
                    "AI Kill Switch is active; all AI actions are halted. "
                    "Run 'soclens llm kill --off' to resume.",
                    provider=llm.provider,
                )

            file_arg = getattr(args, "file", None)
            rule_id = getattr(args, "rule_id", None)
            if not file_arg and not rule_id:
                raise ValueError("Specify either --file or --rule-id for 'llm explain-sigma'.")

            rule_title = ""
            rule_content = ""
            if file_arg:
                file_path = Path(file_arg).expanduser()
                if not file_path.is_file():
                    raise FileNotFoundError(f"Sigma rule file not found: {file_path}")
                rule_title = file_path.name
                rule_content = file_path.read_text(encoding="utf-8")
            else:
                workspace = get_workspace_dir(getattr(args, "workspace", None))
                rf_client = _cli_mod()._build_rf_client(args)
                _load_rules = getattr(_cli_mod(), "load_rules", load_rules)
                rules = _run_quiet_if_json(
                    use_json,
                    _load_rules,
                    rf_client,
                    refresh=False,
                    cache_dir=workspace,
                )
                target_id = str(rule_id).strip().lower()
                match = next(
                    (
                        r
                        for r in rules
                        if str(r.get("rule_id") or "").strip().lower() == target_id
                    ),
                    None,
                )
                if match is None:
                    match = next(
                        (
                            r
                            for r in rules
                            if target_id in str(r.get("rule_id") or "").strip().lower()
                        ),
                        None,
                    )
                if match is None:
                    raise ValueError(f"No cached Sigma rule matching rule ID '{rule_id}'.")
                rule_title = str(match.get("title") or rule_id)
                rule_content = str(match.get("content") or "").strip()
                if not rule_content:
                    rule_content = f"Rule ID: {match.get('rule_id')}\nTitle: {rule_title}"

            result = llm.analyze_with_template(
                "explain_sigma",
                rule_content,
                model=getattr(args, "model", None),
            )
            if use_json:
                _emit_json(
                    {
                        "rule_title": rule_title,
                        "provider": result["provider"],
                        "model": result["model"],
                        "done": result["done"],
                        "content": result["content"],
                    }
                )
            else:
                print(result["content"])
            return 0

    return 1


def _build_splunk_client_from_args(args: argparse.Namespace) -> SplunkClient:
    raw_ca = getattr(args, "ca_bundle", None)
    clean_ca = raw_ca.strip() if isinstance(raw_ca, str) and raw_ca.strip() else None
    splunk_verify: bool | str | None
    if bool(getattr(args, "insecure", False)):
        splunk_verify = False
    elif clean_ca is not None:
        splunk_verify = clean_ca
    elif bool(getattr(args, "verify_ssl", False)):
        splunk_verify = True
    else:
        splunk_verify = None

    resolved_cfg = _cli_mod().get_splunk_config(
        host=getattr(args, "host", None),
        token=getattr(args, "token", None),
        username=getattr(args, "username", None),
        password=getattr(args, "password", None),
        app=getattr(args, "app", None),
        verify_ssl=splunk_verify,
        required=True,
    )
    return _cli_mod().SplunkClient(
        host=resolved_cfg.host,
        token=resolved_cfg.token,
        username=resolved_cfg.username,
        password=resolved_cfg.password,
        app=resolved_cfg.app,
        verify_ssl=resolved_cfg.verify_ssl,
    )


def _format_splunk_cell_cli(value: Any, max_len: int = 60) -> str:
    if value is None:
        return ""
    if isinstance(value, list):
        text = ", ".join(str(v) for v in value)
    elif isinstance(value, dict):
        text = json.dumps(value, ensure_ascii=False, sort_keys=True)
    else:
        text = str(value)
    text = " ".join(text.splitlines()).strip()
    if len(text) > max_len:
        return f"{text[: max_len - 1]}..."
    return text


def _emit_splunk_results_output(
    result: dict[str, Any],
    *,
    fmt: str,
    output_path: str | None,
    use_json: bool,
) -> int:
    rows: list[dict[str, Any]] = list(result.get("results") or [])
    fields: list[str] = list(result.get("fields") or [])

    if result.get("status") != "success":
        if use_json or fmt == "json":
            _emit_json(result)
        else:
            print(f"[ERROR] Splunk search failed: {result.get('error_message')}", file=sys.stderr)
        return 1

    if output_path:
        out_p = Path(output_path)
        if fmt == "csv" or (fmt != "json" and out_p.suffix.lower() == ".csv"):
            written = export_results_csv(rows, out_p, fields=fields)
        else:
            written = export_results_json(rows, out_p)
        if not use_json and fmt != "json":
            print(f"Exported {len(rows)} result(s) to {written}", file=sys.stderr)

    if use_json or fmt == "json":
        _emit_json(result)
        return 0

    if fmt == "csv":
        fieldnames = fields or (list(rows[0].keys()) if rows else [])
        buf = io.StringIO()
        writer = csv.DictWriter(buf, fieldnames=fieldnames, extrasaction="ignore")
        if fieldnames:
            writer.writeheader()
            for row in rows:
                formatted_row: dict[str, str] = {}
                for k in fieldnames:
                    val = row.get(k)
                    if isinstance(val, list):
                        formatted_row[k] = "; ".join(str(v) for v in val)
                    elif isinstance(val, dict):
                        formatted_row[k] = json.dumps(val, ensure_ascii=False, sort_keys=True)
                    elif val is None:
                        formatted_row[k] = ""
                    else:
                        formatted_row[k] = str(val)
                writer.writerow(formatted_row)
        sys.stdout.write(buf.getvalue())
        return 0

    # Default: human-readable table
    print(
        f"SID: {result.get('sid')} | Results: {result.get('result_count', len(rows))} | "
        f"Events: {result.get('event_count', 0)} | Duration: {result.get('duration', 0.0):.2f}s"
    )
    if not rows:
        print("(No results returned)")
        return 0

    cols = (fields or list(rows[0].keys()))[:10]
    widths = [
        min(60, max(len(c), *(len(_format_splunk_cell_cli(r.get(c))) for r in rows)))
        for c in cols
    ]
    header = " | ".join(c.ljust(w) for c, w in zip(cols, widths, strict=False))
    sep = "-+-".join("-" * w for w in widths)
    print(header)
    print(sep)
    for row in rows:
        print(
            " | ".join(
                _format_splunk_cell_cli(row.get(c)).ljust(w)
                for c, w in zip(cols, widths, strict=False)
            )
        )
    return 0


def _build_splunk_es_client_from_args(args: argparse.Namespace) -> SplunkESClient:
    splunk_client = _build_splunk_client_from_args(args)
    target_app = getattr(args, "app", None) or SPLUNK_ES_APP
    es_client = SplunkESClient(splunk_client=splunk_client, app=target_app)
    es_client._owns_client = True
    return es_client


def _print_cli_table(rows: list[dict[str, Any]], cols: list[str]) -> None:
    if not rows:
        print("(No results returned)")
        return
    selected_cols = cols[:10]
    widths = [
        min(60, max(len(c), *(len(_format_splunk_cell_cli(r.get(c))) for r in rows)))
        for c in selected_cols
    ]
    header = " | ".join(c.ljust(w) for c, w in zip(selected_cols, widths, strict=False))
    sep = "-+-".join("-" * w for w in widths)
    print(header)
    print(sep)
    for row in rows:
        print(
            " | ".join(
                _format_splunk_cell_cli(row.get(c)).ljust(w)
                for c, w in zip(selected_cols, widths, strict=False)
            )
        )


def _parse_json_mapping_arg(raw: str | None, *, flag_name: str) -> dict[str, Any] | None:
    """Parse a CLI JSON object string or file path into a ``dict``."""
    if raw is None:
        return None
    cleaned = raw.strip()
    if not cleaned:
        return None
    text = cleaned
    if not cleaned.startswith("{"):
        path = Path(cleaned[1:] if cleaned.startswith("@") else cleaned).expanduser()
        if path.is_file():
            text = path.read_text(encoding="utf-8")
    try:
        loaded: Any = json.loads(text)
    except ValueError as exc:
        raise ValueError(f"Invalid JSON for {flag_name}: {exc}") from exc
    if not isinstance(loaded, dict):
        raise ValueError(f"{flag_name} must decode to a JSON object.")
    return loaded


def _parse_json_list_arg(raw: str | None, *, flag_name: str) -> list[dict[str, Any]] | None:
    """Parse a CLI JSON array of objects into ``list[dict[str, Any]]``."""
    if raw is None:
        return None
    cleaned = raw.strip()
    if not cleaned:
        return None
    try:
        loaded: Any = json.loads(cleaned)
    except ValueError as exc:
        raise ValueError(f"Invalid JSON for {flag_name}: {exc}") from exc
    if not isinstance(loaded, list) or not all(isinstance(item, dict) for item in loaded):
        raise ValueError(f"{flag_name} must decode to a JSON array of objects.")
    return loaded


def _parse_kv_params(
    param_items: list[str] | None,
    params_json: str | None,
) -> dict[str, Any]:
    """Combine ``--params-json`` and repeatable ``--param key=value`` options."""
    merged: dict[str, Any] = {}
    parsed_json = _parse_json_mapping_arg(params_json, flag_name="--params-json")
    if parsed_json:
        merged.update(parsed_json)
    for item in param_items or ():
        if "=" not in item:
            raise ValueError(f"Invalid --param {item!r}. Expected 'key=value' format.")
        key, val = item.split("=", 1)
        clean_k = key.strip()
        if not clean_k:
            raise ValueError(f"Invalid --param {item!r}. Key must be non-empty.")
        merged[clean_k] = val
    return merged


def _check_es_write_guard(
    args: argparse.Namespace,
    *,
    global_dry_run: bool,
    emit_json: bool,
    action: str,
    target: dict[str, Any],
) -> tuple[bool, int]:
    """Enforce ``--dry-run`` and ``--yes`` / ``SOCLENS_AUTO_APPROVE`` for ES v2.1 writes."""
    is_dry = bool(global_dry_run or getattr(args, "dry_run", False))
    if is_dry:
        payload = {"dry_run": True, "action": action, **target}
        if emit_json:
            _emit_json(payload)
        else:
            print(f"[DRY-RUN] Would execute Splunk ES action '{action}': {json.dumps(target, default=str)}")
        return False, 0

    if not (bool(getattr(args, "yes", False)) or is_auto_approved()):
        msg = (
            f"Approval required for Splunk ES write action '{action}'. "
            "Pass --yes or set SOCLENS_AUTO_APPROVE=true (or use --dry-run to preview)."
        )
        if emit_json:
            print(json.dumps({"error": msg, "action": action, "approval_required": True}, indent=2), file=sys.stderr)
        else:
            print(f"[-] {msg}", file=sys.stderr)
        return False, 1

    return True, 0


def _handle_splunk_es(
    args: argparse.Namespace,
    *,
    global_dry_run: bool,
    use_json: bool,
) -> int:
    es_sub = args.es_subcommand
    effective_dry_run = bool(global_dry_run or getattr(args, "dry_run", False))
    emit_json = bool(use_json or getattr(args, "format", None) == "json")

    if es_sub == "update-notable" and effective_dry_run:
        preview: dict[str, Any] = {
            "dry_run": True,
            "event_id": args.event_id,
            "status": args.status,
            "urgency": args.urgency,
            "owner": args.owner,
            "disposition": args.disposition,
            "comment": args.comment,
        }
        if bool(getattr(args, "use_v2", False)):
            preview["use_v2"] = True
        if getattr(args, "sensitivity", None) is not None:
            preview["sensitivity"] = args.sensitivity
        if getattr(args, "queue_id", None) is not None:
            preview["queue_id"] = args.queue_id
        if emit_json:
            _emit_json(preview)
        else:
            print(f"[DRY-RUN] Would update Splunk ES notable '{args.event_id}': {preview}")
        return 0

    if es_sub == "toggle-correlation":
        target_enabled = bool(args.enable)
        action_verb = "enable" if target_enabled else "disable"
        if effective_dry_run:
            preview = {
                "dry_run": True,
                "name": args.name,
                "enabled": target_enabled,
            }
            if emit_json:
                _emit_json(preview)
            else:
                print(
                    f"[DRY-RUN] Would {action_verb} Splunk ES correlation search '{args.name}'."
                )
            return 0
        if not bool(getattr(args, "yes", False)):
            if _stdin_is_tty():
                answer = input(
                    f"Confirm {action_verb} correlation search '{args.name}'? [y/N]: "
                ).strip().lower()
                if answer not in ("y", "yes"):
                    print("Cancelled.")
                    return 1
            else:
                print(
                    f"[-] Refusing to {action_verb} correlation search '{args.name}' without --yes in non-interactive mode.",
                    file=sys.stderr,
                )
                return 1

    if es_sub == "custom-fields" and bool(getattr(args, "offline", False)):
        tenant_cfg = get_splunk_es_tenant_settings()
        payload_cf: dict[str, Any] = {
            "tenant_field": tenant_cfg.tenant_field,
            "tenant_aliases": list(tenant_cfg.tenant_aliases),
            "pinned_custom_fields": list(tenant_cfg.custom_fields),
            "discovered_fields": [],
            "offline": True,
        }
        if emit_json:
            _emit_json(payload_cf)
        else:
            print(f"Tenant Field  : {tenant_cfg.tenant_field}")
            print(f"Tenant Aliases: {', '.join(tenant_cfg.tenant_aliases)}")
            print(f"Pinned Fields : {', '.join(tenant_cfg.custom_fields) or '(none)'}")
        return 0

    if es_sub == "investigations":
        inv_act = getattr(args, "inv_action", None) or "list"
        if inv_act == "create":
            fids = _split_csv_arg(getattr(args, "finding_ids", None))
            ftimes = _split_csv_arg(getattr(args, "finding_times", None))
            proceed, rc = _check_es_write_guard(
                args,
                global_dry_run=global_dry_run,
                emit_json=emit_json,
                action="create-investigation",
                target={"name": args.name, "finding_ids": fids},
            )
            if not proceed:
                return rc
            with _cli_mod()._build_splunk_es_client_from_args(args) as es:
                created_inv = es.create_investigation(
                    args.name,
                    description=args.description,
                    investigation_type=args.investigation_type,
                    status=args.status,
                    disposition=args.disposition,
                    owner=args.owner,
                    urgency=args.urgency,
                    sensitivity=args.sensitivity,
                    finding_ids=fids or None,
                    finding_times=ftimes or None,
                    queue_id=args.queue_id,
                    ensure_enriched=args.ensure_enriched,
                )
            if emit_json:
                _emit_json(created_inv)
            else:
                print(
                    f"[+] Created Splunk ES investigation '{created_inv.get('name', args.name)}' "
                    f"(id={created_inv.get('investigation_guid') or created_inv.get('id', '-')})."
                )
            return 0

        if inv_act == "update":
            proceed, rc = _check_es_write_guard(
                args,
                global_dry_run=global_dry_run,
                emit_json=emit_json,
                action="update-investigation",
                target={"investigation_id": args.investigation_id},
            )
            if not proceed:
                return rc
            with _cli_mod()._build_splunk_es_client_from_args(args) as es:
                updated_inv = es.update_investigation(
                    args.investigation_id,
                    finding_time=args.finding_time,
                    name=args.name,
                    description=args.description,
                    status=args.status,
                    owner=args.owner,
                    urgency=args.urgency,
                    sensitivity=args.sensitivity,
                    investigation_type=args.investigation_type,
                    queue_id=args.queue_id,
                    investigation_note=args.note,
                )
            if emit_json:
                _emit_json(updated_inv)
            else:
                print(f"[+] Updated Splunk ES investigation '{args.investigation_id}'.")
            return 0

        if inv_act in ("add-findings", "attach"):
            fids = _split_csv_arg(args.finding_ids)
            ftimes = _split_csv_arg(getattr(args, "finding_times", None))
            proceed, rc = _check_es_write_guard(
                args,
                global_dry_run=global_dry_run,
                emit_json=emit_json,
                action="add-findings-to-investigation",
                target={"investigation_id": args.investigation_id, "finding_ids": fids},
            )
            if not proceed:
                return rc
            with _cli_mod()._build_splunk_es_client_from_args(args) as es:
                attached = es.add_findings_to_investigation(
                    args.investigation_id,
                    fids,
                    finding_times=ftimes or None,
                    ensure_enriched=args.ensure_enriched,
                )
            if emit_json:
                _emit_json(attached)
            else:
                print(f"[+] Attached {len(fids)} finding(s) to investigation '{args.investigation_id}'.")
            return 0

    if es_sub == "notes":
        notes_act = getattr(args, "notes_action", None) or "list"
        if notes_act == "create":
            proceed, rc = _check_es_write_guard(
                args,
                global_dry_run=global_dry_run,
                emit_json=emit_json,
                action="create-note",
                target={"record_id": args.record_id, "title": args.title},
            )
            if not proceed:
                return rc
            with _cli_mod()._build_splunk_es_client_from_args(args) as es:
                note_res = es.create_note(
                    args.record_id,
                    args.content,
                    title=args.title,
                    finding_time=args.finding_time,
                )
            if emit_json:
                _emit_json(note_res)
            else:
                print(f"[+] Created note on '{args.record_id}'.")
            return 0

        if notes_act == "update":
            proceed, rc = _check_es_write_guard(
                args,
                global_dry_run=global_dry_run,
                emit_json=emit_json,
                action="update-note",
                target={"record_id": args.record_id, "note_id": args.note_id},
            )
            if not proceed:
                return rc
            with _cli_mod()._build_splunk_es_client_from_args(args) as es:
                note_res = es.update_note(
                    args.record_id,
                    args.note_id,
                    title=args.title,
                    content=args.content,
                    finding_time=args.finding_time,
                )
            if emit_json:
                _emit_json(note_res)
            else:
                print(f"[+] Updated note '{args.note_id}' on '{args.record_id}'.")
            return 0

        if notes_act == "delete":
            proceed, rc = _check_es_write_guard(
                args,
                global_dry_run=global_dry_run,
                emit_json=emit_json,
                action="delete-note",
                target={"record_id": args.record_id, "note_id": args.note_id},
            )
            if not proceed:
                return rc
            with _cli_mod()._build_splunk_es_client_from_args(args) as es:
                del_res = es.delete_note(
                    args.record_id,
                    args.note_id,
                    finding_time=args.finding_time,
                )
            if emit_json:
                _emit_json(del_res)
            else:
                print(f"[+] Deleted note '{args.note_id}' from '{args.record_id}'.")
            return 0

    if es_sub == "ar-dispatch" and not bool(getattr(args, "list", False)):
        action_name = str(getattr(args, "action", None) or "").strip()
        sid_val = str(getattr(args, "sid", None) or "").strip()
        rid_val = str(getattr(args, "rid", None) or "").strip()
        if not action_name or not sid_val or not rid_val:
            raise ValueError(
                "Specify --list to browse actions, or provide --action, --sid, and --rid to dispatch."
            )
        ar_params = _parse_kv_params(getattr(args, "param", None), getattr(args, "params_json", None))
        proceed, rc = _check_es_write_guard(
            args,
            global_dry_run=global_dry_run,
            emit_json=emit_json,
            action="ar-dispatch",
            target={
                "action_name": action_name,
                "sid": sid_val,
                "rid": rid_val,
                "params": ar_params,
                "index": getattr(args, "index", None),
            },
        )
        if not proceed:
            return rc
        with _cli_mod()._build_splunk_es_client_from_args(args) as es:
            disp_res = es.dispatch_adaptive_response(
                action_name,
                sid=sid_val,
                rid=rid_val,
                params=ar_params or None,
                index=getattr(args, "index", None),
            )
        if emit_json:
            _emit_json(disp_res)
        else:
            print(f"[+] Dispatched Adaptive Response action '{action_name}' (sid={sid_val}, rid={rid_val}).")
        return 0

    with _cli_mod()._build_splunk_es_client_from_args(args) as es:
        if es_sub == "notables":
            use_hybrid = any(
                [
                    bool(getattr(args, "use_v2", False)),
                    bool(getattr(args, "tenant", None)),
                    bool(getattr(args, "disposition", None)),
                    getattr(args, "item_type", "all") != "all",
                    bool(getattr(args, "security_domain", None)),
                    bool(getattr(args, "severity", None)),
                    bool(getattr(args, "entity", None)),
                    bool(getattr(args, "src", None)),
                    bool(getattr(args, "dest", None)),
                    bool(getattr(args, "user", None)),
                    bool(getattr(args, "file_hash", None)),
                    getattr(args, "min_risk_score", None) is not None,
                    bool(getattr(args, "orig_sid", None)),
                    bool(getattr(args, "raw_query", None)),
                    bool(getattr(args, "include_investigations", False)),
                    int(getattr(args, "offset", 0) or 0) != 0,
                    bool(getattr(args, "sort", None)),
                    bool(getattr(args, "use_spl", False)),
                ]
            )
            if use_hybrid:
                hybrid_res = es.query_findings_hybrid(
                    earliest=args.earliest,
                    latest=args.latest,
                    urgency=args.urgency,
                    status=args.status,
                    owner=args.owner,
                    disposition=getattr(args, "disposition", None),
                    rule_name=args.rule_name,
                    search_text=args.search_text,
                    tenant_id=getattr(args, "tenant", None),
                    security_domain=getattr(args, "security_domain", None),
                    severity=getattr(args, "severity", None),
                    entity=getattr(args, "entity", None),
                    src=getattr(args, "src", None),
                    dest=getattr(args, "dest", None),
                    user=getattr(args, "user", None),
                    file_hash=getattr(args, "file_hash", None),
                    min_risk_score=getattr(args, "min_risk_score", None),
                    orig_sid=getattr(args, "orig_sid", None),
                    raw_query=getattr(args, "raw_query", None),
                    item_type=getattr(args, "item_type", "all"),
                    limit=args.limit,
                    offset=int(getattr(args, "offset", 0) or 0),
                    sort=getattr(args, "sort", None),
                    use_spl=bool(getattr(args, "use_spl", False)),
                    include_investigations=bool(getattr(args, "include_investigations", False)),
                )
                notables = list(hybrid_res.get("items") or [])
                if emit_json:
                    _emit_json(
                        {
                            "count": len(notables),
                            "total": hybrid_res.get("total", len(notables)),
                            "offset": hybrid_res.get("offset", 0),
                            "limit": hybrid_res.get("limit", args.limit),
                            "source_backend": hybrid_res.get("source_backend", "mc_v2"),
                            "notables": notables,
                        }
                    )
                    return 0
                _print_cli_table(
                    notables,
                    [
                        "_time",
                        "event_id",
                        "tenant_id",
                        "urgency",
                        "status_label",
                        "rule_name",
                        "owner",
                        "src",
                        "dest",
                    ],
                )
                return 0

            notables = es.list_notables(
                earliest=args.earliest,
                latest=args.latest,
                urgency=args.urgency,
                status=args.status,
                owner=args.owner,
                rule_name=args.rule_name,
                search_text=args.search_text,
                limit=args.limit,
            )
            if emit_json:
                _emit_json({"count": len(notables), "notables": notables})
                return 0
            _print_cli_table(
                notables,
                ["_time", "event_id", "urgency", "status_label", "rule_name", "owner", "src", "dest"],
            )
            return 0

        if es_sub == "update-notable":
            use_v2_triage = bool(
                getattr(args, "use_v2", False)
                or getattr(args, "sensitivity", None) is not None
                or getattr(args, "queue_id", None) is not None
            )
            if use_v2_triage:
                resp = es.triage_findings_hybrid(
                    [args.event_id],
                    status=args.status,
                    urgency=args.urgency,
                    owner=args.owner,
                    disposition=args.disposition,
                    sensitivity=getattr(args, "sensitivity", None),
                    queue_id=getattr(args, "queue_id", None),
                    note=args.comment,
                    earliest=getattr(args, "earliest", None),
                    latest=getattr(args, "latest", None),
                )
            else:
                resp = es.update_notable(
                    [args.event_id],
                    status=args.status,
                    urgency=args.urgency,
                    owner=args.owner,
                    disposition=args.disposition,
                    comment=args.comment,
                )
            if emit_json:
                _emit_json({"event_id": args.event_id, "result": resp})
            else:
                print(f"[+] Updated Splunk ES notable '{args.event_id}'.")
            return 0

        if es_sub == "investigations":
            tenant_filter = str(getattr(args, "tenant", None) or "").strip()
            raw_inv_limit = getattr(args, "limit", 100)
            raw_inv_offset = getattr(args, "offset", 0)
            invs = es.list_investigations(
                ids=_split_csv_arg(getattr(args, "ids", None)) or None,
                limit=100 if raw_inv_limit is None else int(raw_inv_limit),
                offset=0 if raw_inv_offset is None else int(raw_inv_offset),
                sort=getattr(args, "sort", None),
                disposition=getattr(args, "disposition", None),
                status=getattr(args, "status", None),
                owner=getattr(args, "owner", None),
                urgency=getattr(args, "urgency", None),
            )
            if tenant_filter:
                tenant_cfg = get_splunk_es_tenant_settings()
                want_low = tenant_filter.casefold()
                invs = [
                    inv
                    for inv in invs
                    if (
                        str(extract_finding_tenant(inv, tenant_cfg) or inv.get("tenant_id") or "")
                        .strip()
                        .casefold()
                        == want_low
                    )
                ]
            if emit_json:
                _emit_json({"count": len(invs), "investigations": invs})
                return 0
            _print_cli_table(
                invs,
                [
                    "event_id",
                    "tenant_id",
                    "name",
                    "status_label",
                    "urgency",
                    "owner",
                    "disposition_label",
                ],
            )
            return 0

        if es_sub == "notes":
            record_id = str(getattr(args, "record_id", None) or "").strip()
            if not record_id:
                raise ValueError("--record-id is required (or use 'notes list <record_id>').")
            raw_notes_limit = getattr(args, "limit", 50)
            raw_notes_offset = getattr(args, "offset", 0)
            notes_res = es.list_notes(
                record_id,
                finding_time=getattr(args, "finding_time", None),
                search=getattr(args, "search", None),
                note_type=getattr(args, "note_type", None),
                limit=50 if raw_notes_limit is None else int(raw_notes_limit),
                offset=0 if raw_notes_offset is None else int(raw_notes_offset),
                sort=getattr(args, "sort", None),
            )
            if emit_json:
                _emit_json({"record_id": record_id, **notes_res})
                return 0
            _print_cli_table(
                list(notes_res.get("items") or []),
                ["id", "title", "author", "create_time", "content"],
            )
            return 0

        if es_sub == "history":
            hist = es.get_history(
                args.record_id,
                finding_time=args.finding_time,
                limit=args.limit,
                offset=args.offset,
                exclude_sources=_split_csv_arg(args.exclude_sources) or None,
                include_findings=args.include_findings,
            )
            if emit_json:
                _emit_json({"record_id": args.record_id, **hist})
                return 0
            _print_cli_table(
                list(hist.get("items") or []),
                ["time", "author", "action", "field", "old_value", "new_value", "source"],
            )
            return 0

        if es_sub == "ar-invocations":
            invs_ar = es.list_modaction_invocations(args.sid, args.rid)
            if emit_json:
                _emit_json(
                    {
                        "sid": args.sid,
                        "rid": args.rid,
                        "count": len(invs_ar),
                        "invocations": invs_ar,
                    }
                )
                return 0
            cols = list(invs_ar[0].keys()) if invs_ar else ["action_name", "status", "sid", "rid"]
            _print_cli_table(invs_ar, cols)
            return 0

        if es_sub == "ar-dispatch":
            actions = es.list_adaptive_response_actions(
                adhoc_only=not bool(getattr(args, "all_actions", False)),
            )
            if emit_json:
                _emit_json({"count": len(actions), "actions": actions})
                return 0
            _print_cli_table(
                actions,
                ["name", "label", "supports_adhoc", "required_params", "description"],
            )
            return 0

        if es_sub == "custom-fields":
            tenant_cfg = get_splunk_es_tenant_settings()
            discovered = es.discover_custom_fields(force_refresh=bool(getattr(args, "refresh", False)))
            if emit_json:
                _emit_json(
                    {
                        "tenant_field": tenant_cfg.tenant_field,
                        "tenant_aliases": list(tenant_cfg.tenant_aliases),
                        "pinned_custom_fields": list(tenant_cfg.custom_fields),
                        "discovered_fields": discovered,
                        "offline": False,
                    }
                )
                return 0
            print(f"Tenant Field  : {tenant_cfg.tenant_field}")
            print(f"Tenant Aliases: {', '.join(tenant_cfg.tenant_aliases)}")
            print(f"Pinned Fields : {', '.join(tenant_cfg.custom_fields) or '(none)'}")
            _print_cli_table(discovered, ["field", "label"])
            return 0

        if es_sub == "correlations":
            items = es.list_correlation_searches(
                search_filter=args.filter,
                count=args.count,
            )
            if emit_json:
                _emit_json({"count": len(items), "correlations": items})
                return 0
            _print_cli_table(
                items,
                ["name", "enabled", "severity", "security_domain", "cron_schedule", "action_notable", "action_risk"],
            )
            return 0

        if es_sub == "toggle-correlation":
            target_enabled = bool(args.enable)
            result = es.set_correlation_search_enabled(args.name, target_enabled)
            if emit_json:
                _emit_json(result)
            else:
                state = "enabled" if target_enabled else "disabled"
                print(f"[+] Correlation search '{args.name}' is now {state}.")
            return 0

        if es_sub == "threat-intel":
            entries = es.query_threat_intel(args.collection, limit=args.limit)
            if emit_json:
                _emit_json({"collection": args.collection, "count": len(entries), "entries": entries})
                return 0
            cols = list(entries[0].keys()) if entries else []
            _print_cli_table(entries, cols)
            return 0

        if es_sub == "assets":
            assets = es.lookup_asset(query=args.query, limit=args.limit)
            if emit_json:
                _emit_json({"count": len(assets), "assets": assets})
                return 0
            cols = list(assets[0].keys()) if assets else []
            _print_cli_table(assets, cols)
            return 0

        if es_sub == "identities":
            identities = es.lookup_identity(query=args.query, limit=args.limit)
            if emit_json:
                _emit_json({"count": len(identities), "identities": identities})
                return 0
            cols = list(identities[0].keys()) if identities else []
            _print_cli_table(identities, cols)
            return 0

        if es_sub == "risk":
            events = es.list_risk_events(
                risk_object=args.risk_object,
                earliest=args.earliest,
                latest=args.latest,
                limit=args.limit,
            )
            if emit_json:
                _emit_json({"count": len(events), "risk_events": events})
                return 0
            cols = list(events[0].keys()) if events else []
            _print_cli_table(events, cols)
            return 0

        if es_sub == "enrich":
            field_map = load_splunk_rf_field_map(getattr(args, "field_map", None))
            custom_spl = str(getattr(args, "spl", None) or "").strip()
            if custom_spl:
                res = es.client.run_search(
                    custom_spl,
                    earliest=args.earliest,
                    latest=args.latest,
                    app=es.app,
                    count=max(1, int(args.limit)),
                )
                if res.get("status") != "success":
                    raise SplunkESError(
                        str(res.get("error_message") or "Failed to run Splunk SPL query for enrichment."),
                        messages=list(res.get("messages") or []),
                    )
                raw_events = [r for r in (res.get("results") or []) if isinstance(r, dict)]
            elif getattr(args, "tenant", None) or bool(getattr(args, "use_v2", False)):
                hybrid_res = es.query_findings_hybrid(
                    earliest=args.earliest,
                    latest=args.latest,
                    urgency=args.urgency,
                    status=args.status,
                    tenant_id=getattr(args, "tenant", None),
                    limit=args.limit,
                )
                raw_events = list(hybrid_res.get("items") or [])
            else:
                raw_events = es.list_notables(
                    earliest=args.earliest,
                    latest=args.latest,
                    urgency=args.urgency,
                    status=args.status,
                    limit=args.limit,
                )

            rf_client = _cli_mod()._build_rf_client(args)
            enricher = _cli_mod().SplunkRFEnricher(
                rf_client,
                field_map=field_map,
                include_private_ips=bool(args.include_private_ips),
            )
            enriched = enricher.enrich_events(raw_events)

            comment_results: list[dict[str, Any]] = []
            if bool(args.write_comments):
                for ev in enriched:
                    event_id = str(ev.get("event_id") or "").strip()
                    if not event_id or not ev.get("rf_observables"):
                        continue
                    comment_results.append(
                        write_enrichment_to_notable(
                            es,
                            event_id,
                            ev,
                            dry_run=effective_dry_run,
                        )
                    )

            fmt = str(getattr(args, "format", "table") or "table")
            output_path = getattr(args, "output", None)
            export_cols = [
                "_time",
                "event_id",
                "urgency",
                "rule_name",
                "src",
                "dest",
                "rf_max_risk_score",
                "rf_criticality_label",
                "rf_top_field",
                "rf_rules_triggered",
                "rf_evidence_summary",
            ]
            if output_path:
                out_p = Path(output_path)
                if fmt == "csv" or (fmt != "json" and out_p.suffix.lower() == ".csv"):
                    csv_cols = [c for c in export_cols if any(c in r for r in enriched)]
                    if not csv_cols and enriched:
                        csv_cols = [k for k in enriched[0] if k not in ("raw", "rf_observables")]
                    written = export_results_csv(enriched, out_p, fields=csv_cols)
                else:
                    written = export_results_json(enriched, out_p)
                if not emit_json and fmt != "csv":
                    print(f"[+] Exported {len(enriched)} enriched event(s) to {written}", file=sys.stderr)

            enriched_count = sum(1 for ev in enriched if ev.get("rf_observables"))
            if emit_json:
                payload: dict[str, Any] = {
                    "count": len(enriched),
                    "enriched_count": enriched_count,
                    "events": enriched,
                }
                if bool(args.write_comments):
                    payload["comments"] = comment_results
                _emit_json(payload)
                return 0

            if fmt == "csv":
                csv_cols = [c for c in export_cols if any(c in r for r in enriched)]
                if not csv_cols and enriched:
                    csv_cols = [k for k in enriched[0] if k not in ("raw", "rf_observables")]
                buf = io.StringIO()
                writer = csv.DictWriter(buf, fieldnames=csv_cols, extrasaction="ignore")
                if csv_cols:
                    writer.writeheader()
                    for row in enriched:
                        formatted_row: dict[str, str] = {}
                        for col in csv_cols:
                            val = row.get(col)
                            formatted_row[col] = "" if val is None else str(val)
                        writer.writerow(formatted_row)
                sys.stdout.write(buf.getvalue())
                return 0

            table_cols = [
                c
                for c in (
                    "_time",
                    "event_id",
                    "urgency",
                    "rule_name",
                    "rf_max_risk_score",
                    "rf_criticality_label",
                    "rf_top_field",
                    "rf_evidence_summary",
                )
                if any(c in r for r in enriched)
            ]
            if not table_cols and enriched:
                table_cols = [k for k in enriched[0] if k not in ("raw", "rf_observables")][:8]
            _print_cli_table(enriched, table_cols)
            if bool(args.write_comments):
                prefix = "[DRY-RUN] Previewed" if effective_dry_run else "[+] Posted"
                print(f"{prefix} RF enrichment comment(s) for {len(comment_results)} notable(s).")
            return 0

    return 1


def _handle_splunk(
    args: argparse.Namespace,
    *,
    global_dry_run: bool = False,
    use_json: bool,
) -> int:
    sub = args.subcommand
    if sub == "es":
        return _handle_splunk_es(args, global_dry_run=global_dry_run, use_json=use_json)
    with _cli_mod()._build_splunk_client_from_args(args) as splunk:
        if sub == "check":
            ok = splunk.check_connection()
            if use_json:
                _emit_json({"connected": ok, "host": splunk.host, "app": splunk.app})
            elif ok:
                print(f"[+] Connected to Splunk REST API: {splunk.host} (app={splunk.app})")
            else:
                print(f"[-] Failed to connect to Splunk REST API: {splunk.host}", file=sys.stderr)
            return 0 if ok else 1

        if sub == "search":
            result = splunk.run_search(
                args.spl,
                earliest=args.earliest,
                latest=args.latest,
                app=args.app,
                count=args.count,
                offset=args.offset,
                timeout=args.timeout,
            )
            return _emit_splunk_results_output(
                result,
                fmt=args.format,
                output_path=args.output,
                use_json=use_json,
            )

        if sub == "indexes":
            indexes = splunk.list_indexes()
            if use_json:
                _emit_json({"count": len(indexes), "indexes": indexes})
                return 0
            if not indexes:
                print("(No indexes found)")
                return 0
            print(f"{'NAME':<28} {'EVENTS':>12} {'SIZE_MB':>10} {'TYPE':<10} {'DISABLED'}")
            print("-" * 74)
            for idx in indexes:
                print(
                    f"{str(idx.get('name', '')):<28} "
                    f"{int(idx.get('total_event_count', 0)):>12} "
                    f"{float(idx.get('current_db_size_mb', 0.0)):>10.2f} "
                    f"{str(idx.get('datatype', '')):<10} "
                    f"{idx.get('disabled', False)}"
                )
            return 0

        if sub == "saved-searches":
            saved = splunk.list_saved_searches(
                app=args.app,
                search_filter=args.filter,
                count=args.count,
            )
            if use_json:
                _emit_json({"count": len(saved), "saved_searches": saved})
                return 0
            if not saved:
                print("(No saved searches found)")
                return 0
            print(f"{'NAME':<40} {'APP':<28} {'CRON':<16} {'DISABLED'}")
            print("-" * 96)
            for item in saved:
                print(
                    f"{_format_splunk_cell_cli(item.get('name', ''), 40):<40} "
                    f"{_format_splunk_cell_cli(item.get('app', ''), 28):<28} "
                    f"{_format_splunk_cell_cli(item.get('cron_schedule', ''), 16):<16} "
                    f"{item.get('disabled', False)}"
                )
            return 0

        if sub == "dispatch":
            result = splunk.dispatch_saved_search(
                args.name,
                app=args.app,
                earliest=args.earliest,
                latest=args.latest,
                count=args.count,
                timeout=args.timeout,
            )
            return _emit_splunk_results_output(
                result,
                fmt=args.format,
                output_path=args.output,
                use_json=use_json,
            )

    return 1


def _handle_bundle(args: argparse.Namespace, *, use_json: bool) -> int:
    workspace = get_workspace_dir(args.workspace)
    bundle_path = _run_quiet_if_json(
        use_json,
        _cli_mod().create_bundle,
        workspace,
        output_path=args.output,
        wheelhouse=args.wheelhouse,
        target_platform=args.target_platform,
    )
    if use_json:
        _emit_json(
            {
                "status": "ok",
                "output_path": str(bundle_path),
                "workspace": str(workspace),
                "wheelhouse": bool(args.wheelhouse),
                "target_platform": args.target_platform or "current",
            }
        )
    else:
        print(f"[+] Bundle created successfully: {bundle_path}")
    return 0

