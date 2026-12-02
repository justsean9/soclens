"""SentinelOne Singularity CLI command handlers and RBAC/scope guards."""

from __future__ import annotations

import argparse
import json
import logging
import math
import sys
from collections.abc import Mapping
from typing import Any

from soclens.cli_commands.common import (
    _emit_json,
    _split_csv_arg,
    is_auto_approved,
)
from soclens.cli_commands.llm_splunk import (
    _parse_json_list_arg,
    _parse_json_mapping_arg,
)
from soclens.connectors.sentinelone import (
    SentinelOneClient,
)
from soclens.core_config.config import (
    get_sentinelone_config,
)

logger = logging.getLogger("soclens.cli")

def _cli_mod() -> Any:
    import soclens.cli as _c

    return _c

def _build_s1_client(args: argparse.Namespace) -> SentinelOneClient:
    """Instantiate ``SentinelOneClient`` from CLI overrides and environment config."""
    verify_ssl: bool | str | None = None
    if bool(getattr(args, "insecure", False)):
        verify_ssl = False
    else:
        ca_bundle = getattr(args, "ca_bundle", None)
        if isinstance(ca_bundle, str) and ca_bundle.strip():
            verify_ssl = ca_bundle.strip()

    cfg = get_sentinelone_config(
        console_url=getattr(args, "s1_url", None),
        api_token=getattr(args, "s1_token", None),
        account_id=getattr(args, "s1_account_id", None),
        site_id=getattr(args, "s1_site_id", None),
        verify_ssl=verify_ssl,
        required=True,
    )
    return SentinelOneClient(config=cfg)


def _normalize_s1_limit(raw_limit: int | None) -> int | None:
    """Normalize SentinelOne CLI ``--limit`` (``None`` or ``0`` means fetch all pages)."""
    if raw_limit is None or raw_limit == 0:
        return None
    if raw_limit < 0:
        raise ValueError("--limit must be 0 (all) or a positive integer.")
    return int(raw_limit)


def _check_s1_write_guard(
    args: argparse.Namespace,
    *,
    global_dry_run: bool,
    use_json: bool,
    action: str,
    target: dict[str, Any],
) -> tuple[bool, int]:
    """Enforce ``--dry-run`` and ``--yes`` / ``SOCLENS_AUTO_APPROVE`` for S1 write actions.

    Returns ``(proceed, exit_code)``.
    """
    is_dry = bool(global_dry_run or getattr(args, "dry_run", False))
    if is_dry:
        payload = {"dry_run": True, "action": action, **target}
        if use_json:
            _emit_json(payload)
        else:
            print(f"[DRY-RUN] Would execute SentinelOne action '{action}': {json.dumps(target, default=str)}")
        return False, 0

    if not (bool(getattr(args, "yes", False)) or is_auto_approved()):
        msg = (
            f"Approval required for SentinelOne active/destructive action '{action}'. "
            "Pass --yes or set SOCLENS_AUTO_APPROVE=true (or use --dry-run to preview)."
        )
        if use_json:
            print(json.dumps({"error": msg, "action": action, "approval_required": True}, indent=2), file=sys.stderr)
        else:
            print(f"[-] {msg}", file=sys.stderr)
        return False, 1

    return True, 0


def _check_s1_admin_guard(
    args: argparse.Namespace,
    *,
    use_json: bool,
    action: str,
) -> tuple[bool, int]:
    """Enforce ``--admin`` for SentinelOne administrative mutations."""
    if bool(getattr(args, "admin", False)):
        return True, 0
    msg = (
        f"Admin mode required for SentinelOne administrative action '{action}'. "
        "Pass --admin to authorize administrative mutations."
    )
    if use_json:
        print(
            json.dumps(
                {"error": msg, "action": action, "admin_required": True},
                indent=2,
            ),
            file=sys.stderr,
        )
    else:
        print(f"[-] {msg}", file=sys.stderr)
    return False, 1


def _resolve_s1_scope_and_roles(
    args: argparse.Namespace,
    *,
    client: SentinelOneClient | None = None,
    default_scope: str | None = None,
) -> tuple[str, list[dict[str, Any]] | None]:
    """Resolve ``(scope, scopeRoles)`` from CLI flags or ``--clone-from``."""
    raw_scope = getattr(args, "scope", None)
    site_ids = _split_csv_arg(getattr(args, "site_id", None) or getattr(args, "s1_site_id", None))
    account_ids = _split_csv_arg(
        getattr(args, "account_id", None) or getattr(args, "s1_account_id", None)
    )
    if raw_scope:
        scope = str(raw_scope).strip().lower()
    elif site_ids:
        scope = "site"
    elif account_ids:
        scope = "account"
    else:
        scope = (default_scope or "tenant").strip().lower()

    scope_roles_json = getattr(args, "scope_roles_json", None)
    if scope_roles_json:
        parsed_roles = _parse_json_list_arg(scope_roles_json, flag_name="--scope-roles-json")
        return scope, parsed_roles

    clone_from = getattr(args, "clone_from", None)
    if clone_from and client is not None:
        cloned = client.clone_user_permissions(
            str(clone_from),
            target_site_ids=site_ids or None,
        )
        resolved_scope = str(raw_scope or cloned.get("scope") or scope).strip().lower()
        raw_cloned_roles = cloned.get("scopeRoles")
        roles_list = (
            [dict(r) for r in raw_cloned_roles if isinstance(r, dict)]
            if isinstance(raw_cloned_roles, list)
            else None
        )
        return resolved_scope, roles_list

    role_id = getattr(args, "role_id", None)
    role_name = getattr(args, "role_name", None)
    if role_id or role_name:
        template: dict[str, Any] = {}
        if role_id:
            template["roleId"] = str(role_id).strip()
        elif role_name:
            template["roleName"] = str(role_name).strip()
        if scope == "site" and site_ids:
            return scope, [{"id": sid, **template} for sid in site_ids]
        if scope == "account" and account_ids:
            return scope, [{"id": aid, **template} for aid in account_ids]
        return scope, [template]

    return scope, None


def _handle_s1(
    args: argparse.Namespace,
    *,
    global_dry_run: bool,
    use_json: bool,
) -> int:
    subcmd = getattr(args, "s1_command", None)
    if not subcmd:
        print(
            "Usage: soclens s1 {status,agents,isolate,reconnect,scan,reboot,threats,triage,mitigate,exclusions,blocklist,sites,users,service-users,roles,cloud-alerts,activities}",
            file=sys.stderr,
        )
        return 1

    # Ops active response commands (no --admin required, --yes/--dry-run enforced)
    if subcmd in ("isolate", "reconnect", "reboot"):
        ids = _split_csv_arg(args.agent_ids)
        proceed, rc = _check_s1_write_guard(
            args,
            global_dry_run=global_dry_run,
            use_json=use_json,
            action=subcmd,
            target={"agent_ids": ids},
        )
        if not proceed:
            return rc
        with _cli_mod()._build_s1_client(args) as client:
            if subcmd == "isolate":
                res = client.disconnect_agent(ids)
            elif subcmd == "reconnect":
                res = client.connect_agent(ids)
            else:
                res = client.reboot_agent(ids)
        if use_json:
            _emit_json(res)
        else:
            affected = res.get("data", {}).get("affected") if isinstance(res.get("data"), dict) else len(ids)
            print(f"[+] SentinelOne '{subcmd}' executed on {len(ids)} agent(s) (affected={affected}).")
        return 0

    if subcmd == "scan":
        ids = _split_csv_arg(args.agent_ids)
        action = "abort-scan" if args.abort else "initiate-scan"
        proceed, rc = _check_s1_write_guard(
            args,
            global_dry_run=global_dry_run,
            use_json=use_json,
            action=action,
            target={"agent_ids": ids},
        )
        if not proceed:
            return rc
        with _cli_mod()._build_s1_client(args) as client:
            res = client.abort_scan(ids) if args.abort else client.initiate_scan(ids)
        if use_json:
            _emit_json(res)
        else:
            affected = res.get("data", {}).get("affected") if isinstance(res.get("data"), dict) else len(ids)
            print(f"[+] SentinelOne '{action}' executed on {len(ids)} agent(s) (affected={affected}).")
        return 0

    if subcmd == "triage":
        ids = _split_csv_arg(args.threat_ids)
        if not any((args.verdict, args.status, args.note)):
            raise ValueError("Provide at least one of --verdict, --status, or --note for triage.")
        proceed, rc = _check_s1_write_guard(
            args,
            global_dry_run=global_dry_run,
            use_json=use_json,
            action="triage",
            target={
                "threat_ids": ids,
                "verdict": args.verdict,
                "status": args.status,
                "note": args.note,
            },
        )
        if not proceed:
            return rc
        results: dict[str, Any] = {"threat_ids": ids}
        with _cli_mod()._build_s1_client(args) as client:
            if args.verdict:
                results["verdict"] = client.update_threat_verdict(ids, args.verdict)
            if args.status:
                results["status"] = client.update_threat_incident_status(ids, args.status)
            if args.note:
                results["notes"] = [client.add_threat_note(tid, args.note) for tid in ids]
        if use_json:
            _emit_json(results)
        else:
            print(f"[+] Triaged {len(ids)} SentinelOne threat(s).")
        return 0

    if subcmd == "mitigate":
        ids = _split_csv_arg(args.threat_ids)
        proceed, rc = _check_s1_write_guard(
            args,
            global_dry_run=global_dry_run,
            use_json=use_json,
            action=f"mitigate:{args.action}",
            target={"threat_ids": ids, "mitigation_action": args.action},
        )
        if not proceed:
            return rc
        with _cli_mod()._build_s1_client(args) as client:
            res = client.mitigate_threat(ids, args.action)
        if use_json:
            _emit_json(res)
        else:
            affected = res.get("data", {}).get("affected") if isinstance(res.get("data"), dict) else len(ids)
            print(f"[+] SentinelOne mitigation '{args.action}' executed (affected={affected}).")
        return 0

    if subcmd == "agents":
        ag_action = getattr(args, "agents_action", None)
        flag_ids = _split_csv_arg(getattr(args, "ids", None))
        if ag_action is None and (
            getattr(args, "move_to_site", None)
            or bool(getattr(args, "decommission", False))
            or bool(getattr(args, "fetch_logs", False))
        ):
            if not flag_ids:
                raise ValueError("--ids is required with --move-to-site, --decommission, or --fetch-logs.")
            if getattr(args, "move_to_site", None):
                ok_admin, rc = _check_s1_admin_guard(args, use_json=use_json, action="agents-move-to-site")
                if not ok_admin:
                    return rc
                proceed, rc = _check_s1_write_guard(
                    args,
                    global_dry_run=global_dry_run,
                    use_json=use_json,
                    action="agents-move-to-site",
                    target={"agent_ids": flag_ids, "target_site_id": args.move_to_site},
                )
                if not proceed:
                    return rc
                with _cli_mod()._build_s1_client(args) as client:
                    res = client.move_agents_to_site(flag_ids, args.move_to_site)
                if use_json:
                    _emit_json(res)
                else:
                    print(f"[+] Moved {len(flag_ids)} SentinelOne agent(s) to site '{args.move_to_site}'.")
                return 0

            if bool(getattr(args, "decommission", False)):
                ok_admin, rc = _check_s1_admin_guard(args, use_json=use_json, action="agents-decommission")
                if not ok_admin:
                    return rc
                proceed, rc = _check_s1_write_guard(
                    args,
                    global_dry_run=global_dry_run,
                    use_json=use_json,
                    action="agents-decommission",
                    target={"agent_ids": flag_ids},
                )
                if not proceed:
                    return rc
                with _cli_mod()._build_s1_client(args) as client:
                    res = client.decommission_agents(flag_ids)
                if use_json:
                    _emit_json(res)
                else:
                    print(f"[+] Decommissioned {len(flag_ids)} SentinelOne agent(s).")
                return 0

            if bool(getattr(args, "fetch_logs", False)):
                proceed, rc = _check_s1_write_guard(
                    args,
                    global_dry_run=global_dry_run,
                    use_json=use_json,
                    action="agents-fetch-logs",
                    target={"agent_ids": flag_ids},
                )
                if not proceed:
                    return rc
                with _cli_mod()._build_s1_client(args) as client:
                    res = client.fetch_agent_logs(flag_ids)
                if use_json:
                    _emit_json(res)
                else:
                    print(f"[+] Requested diagnostic logs for {len(flag_ids)} SentinelOne agent(s).")
                return 0

        if ag_action == "fetch-logs":
            ids = _split_csv_arg(args.agent_ids)
            proceed, rc = _check_s1_write_guard(
                args,
                global_dry_run=global_dry_run,
                use_json=use_json,
                action="agents-fetch-logs",
                target={"agent_ids": ids},
            )
            if not proceed:
                return rc
            with _cli_mod()._build_s1_client(args) as client:
                res = client.fetch_agent_logs(
                    ids,
                    agent_logs=not bool(args.no_agent_logs),
                    customer_facing_logs=not bool(args.no_customer_logs),
                    platform_logs=bool(args.platform_logs),
                )
            if use_json:
                _emit_json(res)
            else:
                print(f"[+] Requested diagnostic logs for {len(ids)} SentinelOne agent(s).")
            return 0

        if ag_action == "decommission":
            ids = _split_csv_arg(args.agent_ids)
            ok_admin, rc = _check_s1_admin_guard(args, use_json=use_json, action="agents-decommission")
            if not ok_admin:
                return rc
            proceed, rc = _check_s1_write_guard(
                args,
                global_dry_run=global_dry_run,
                use_json=use_json,
                action="agents-decommission",
                target={"agent_ids": ids},
            )
            if not proceed:
                return rc
            with _cli_mod()._build_s1_client(args) as client:
                res = client.decommission_agents(ids)
            if use_json:
                _emit_json(res)
            else:
                print(f"[+] Decommissioned {len(ids)} SentinelOne agent(s).")
            return 0

        if ag_action == "move-to-site":
            ids = _split_csv_arg(args.agent_ids)
            ok_admin, rc = _check_s1_admin_guard(args, use_json=use_json, action="agents-move-to-site")
            if not ok_admin:
                return rc
            proceed, rc = _check_s1_write_guard(
                args,
                global_dry_run=global_dry_run,
                use_json=use_json,
                action="agents-move-to-site",
                target={"agent_ids": ids, "target_site_id": args.target_site},
            )
            if not proceed:
                return rc
            with _cli_mod()._build_s1_client(args) as client:
                res = client.move_agents_to_site(ids, args.target_site)
            if use_json:
                _emit_json(res)
            else:
                print(f"[+] Moved {len(ids)} SentinelOne agent(s) to site '{args.target_site}'.")
            return 0

        # Read-only list (legacy `s1 agents` or `s1 agents list`)
        with _cli_mod()._build_s1_client(args) as client:
            list_kwargs: dict[str, Any] = {
                "query": getattr(args, "query", None),
                "computer_name": getattr(args, "computer_name", None),
                "infected": getattr(args, "infected", None),
                "is_active": getattr(args, "active", None),
                "network_status": getattr(args, "network_status", None),
                "os_types": getattr(args, "os_type", None),
                "limit": _normalize_s1_limit(getattr(args, "limit", None)),
            }
            if getattr(args, "account_id", None):
                list_kwargs["account_ids"] = _split_csv_arg(args.account_id)
            if getattr(args, "site_id", None):
                list_kwargs["site_ids"] = _split_csv_arg(args.site_id)
            if getattr(args, "group_id", None):
                list_kwargs["group_ids"] = _split_csv_arg(args.group_id)
            agents = client.list_agents(**list_kwargs)
        if use_json:
            _emit_json(agents)
        else:
            print(f"[+] SentinelOne agents ({len(agents)}):")
            for ag in agents:
                print(
                    f"  - {ag.get('id')} | {ag.get('computerName')} | {ag.get('osType')} | "
                    f"net={ag.get('networkStatus')} | infected={ag.get('infected')}"
                )
        return 0

    if subcmd == "cloud-alerts":
        ca_act = getattr(args, "cloud_alerts_action", None) or "list"
        if ca_act == "verdict":
            ids = _split_csv_arg(args.alert_ids)
            proceed, rc = _check_s1_write_guard(
                args,
                global_dry_run=global_dry_run,
                use_json=use_json,
                action="cloud-alert-verdict",
                target={"alert_ids": ids, "verdict": args.verdict},
            )
            if not proceed:
                return rc
            with _cli_mod()._build_s1_client(args) as client:
                res = client.update_cloud_alert_verdict(ids, args.verdict)
            if use_json:
                _emit_json(res)
            else:
                print(f"[+] Updated verdict to '{args.verdict}' on {len(ids)} Cloud alert(s).")
            return 0

        if ca_act == "incident-status":
            ids = _split_csv_arg(args.alert_ids)
            proceed, rc = _check_s1_write_guard(
                args,
                global_dry_run=global_dry_run,
                use_json=use_json,
                action="cloud-alert-incident-status",
                target={"alert_ids": ids, "status": args.status},
            )
            if not proceed:
                return rc
            with _cli_mod()._build_s1_client(args) as client:
                res = client.update_cloud_alert_incident_status(ids, args.status)
            if use_json:
                _emit_json(res)
            else:
                print(f"[+] Updated incident status to '{args.status}' on {len(ids)} Cloud alert(s).")
            return 0

        with _cli_mod()._build_s1_client(args) as client:
            alerts = client.list_cloud_alerts(
                query=getattr(args, "query", None),
                incident_statuses=_split_csv_arg(getattr(args, "status", None)) or None,
                analyst_verdicts=_split_csv_arg(getattr(args, "verdict", None)) or None,
                severities=_split_csv_arg(getattr(args, "severity", None)) or None,
                scopes=_split_csv_arg(getattr(args, "scope", None)) or None,
                os_types=_split_csv_arg(getattr(args, "os_type", None)) or None,
                rule_name=getattr(args, "rule_name", None),
                computer_name=getattr(args, "computer_name", None),
                sha1=getattr(args, "sha1", None),
                account_ids=_split_csv_arg(getattr(args, "account_id", None)) or None,
                site_ids=_split_csv_arg(getattr(args, "site_id", None)) or None,
                group_ids=_split_csv_arg(getattr(args, "group_id", None)) or None,
                limit=_normalize_s1_limit(getattr(args, "limit", None)),
            )
        if use_json:
            _emit_json(alerts)
        else:
            print(f"[+] SentinelOne Cloud/STAR alerts ({len(alerts)}):")
            for al in alerts:
                print(
                    f"  - {al.get('id')} | {al.get('ruleName', '-')} | "
                    f"sev={al.get('severity', '-')} | status={al.get('incidentStatus', '-')}"
                )
        return 0

    if subcmd == "exclusions":
        excl_act = getattr(args, "exclusions_action", None)
        if excl_act == "clone":
            ok_admin, rc = _check_s1_admin_guard(args, use_json=use_json, action="clone-exclusions")
            if not ok_admin:
                return rc
            rps = float(args.rate_limit)
            if not math.isfinite(rps) or rps <= 0:
                raise ValueError("--rate-limit must be a finite positive number.")
            is_dry = bool(global_dry_run or getattr(args, "dry_run", False))
            if is_dry:
                with _cli_mod()._build_s1_client(args) as client:
                    plan = client.clone_exclusions(
                        args.from_site,
                        args.to_site,
                        source_site_name=args.source_site_name,
                        dry_run=True,
                        requests_per_second=rps,
                        include_source_parents=bool(args.include_source_parents),
                        continue_on_error=not bool(args.stop_on_error),
                        limit=_normalize_s1_limit(getattr(args, "limit", None)),
                    )
                if use_json:
                    _emit_json(plan)
                else:
                    counts = plan.get("counts", {})
                    print(
                        f"[DRY-RUN] Exclusion clone {args.from_site} -> {args.to_site}: "
                        f"will_create={counts.get('will_create', 0)}, "
                        f"skipped_duplicate={counts.get('skipped_duplicate', 0)}, "
                        f"inherited_from_account={counts.get('inherited_from_account', 0)}"
                    )
                return 0

            proceed, rc = _check_s1_write_guard(
                args,
                global_dry_run=False,
                use_json=use_json,
                action="clone-exclusions",
                target={"from_site": args.from_site, "to_site": args.to_site, "rate_limit": rps},
            )
            if not proceed:
                return rc
            with _cli_mod()._build_s1_client(args) as client:
                res = client.clone_exclusions(
                    args.from_site,
                    args.to_site,
                    source_site_name=args.source_site_name,
                    dry_run=False,
                    requests_per_second=rps,
                    include_source_parents=bool(args.include_source_parents),
                    continue_on_error=not bool(args.stop_on_error),
                    limit=_normalize_s1_limit(getattr(args, "limit", None)),
                )
            if use_json:
                _emit_json(res)
            else:
                counts = res.get("counts", {})
                print(
                    f"[+] Cloned exclusions {args.from_site} -> {args.to_site}: "
                    f"created={counts.get('created', 0)}, failed={counts.get('failed', 0)}"
                )
            return 0

        if excl_act == "validate":
            with _cli_mod()._build_s1_client(args) as client:
                val_res = client.validate_exclusion(
                    exclusion_type=args.exclusion_type,
                    os_type=args.os_type,
                    value=args.value,
                )
            if use_json:
                _emit_json(val_res)
            else:
                print(f"[+] Exclusion validation result: {val_res}")
            return 0

        if excl_act == "create" or (excl_act is None and bool(getattr(args, "create", False))):
            if not args.exclusion_type or not args.value:
                raise ValueError("--create / create requires --type and --value.")
            ok_admin, rc = _check_s1_admin_guard(args, use_json=use_json, action="create-exclusion")
            if not ok_admin:
                return rc
            site_scopes = _split_csv_arg(getattr(args, "site_id", None) or getattr(args, "s1_site_id", None))
            acc_scopes = _split_csv_arg(getattr(args, "account_id", None) or getattr(args, "s1_account_id", None))
            grp_scopes = _split_csv_arg(getattr(args, "group_id", None))
            proceed, rc = _check_s1_write_guard(
                args,
                global_dry_run=global_dry_run,
                use_json=use_json,
                action="create-exclusion",
                target={
                    "type": args.exclusion_type,
                    "os_type": args.os_type,
                    "value": args.value,
                    "mode": args.mode,
                    "description": args.description,
                    "site_ids": site_scopes,
                    "account_ids": acc_scopes,
                    "group_ids": grp_scopes,
                },
            )
            if not proceed:
                return rc
            with _cli_mod()._build_s1_client(args) as client:
                res = client.create_exclusion(
                    exclusion_type=args.exclusion_type,
                    os_type=args.os_type,
                    value=args.value,
                    description=args.description,
                    mode=args.mode,
                    path_exclusion_type=getattr(args, "path_exclusion_type", None),
                    actions=_split_csv_arg(getattr(args, "actions", None)) or None,
                    account_ids=acc_scopes or None,
                    site_ids=site_scopes or None,
                    group_ids=grp_scopes or None,
                )
            if use_json:
                _emit_json(res)
            else:
                print(f"[+] Created SentinelOne {args.exclusion_type} exclusion: {args.value}")
            return 0

        if excl_act == "update":
            ok_admin, rc = _check_s1_admin_guard(args, use_json=use_json, action="update-exclusion")
            if not ok_admin:
                return rc
            proceed, rc = _check_s1_write_guard(
                args,
                global_dry_run=global_dry_run,
                use_json=use_json,
                action="update-exclusion",
                target={"exclusion_id": args.exclusion_id, "type": args.exclusion_type},
            )
            if not proceed:
                return rc
            with _cli_mod()._build_s1_client(args) as client:
                res = client.update_exclusion(
                    args.exclusion_id,
                    exclusion_type=args.exclusion_type,
                    os_type=args.os_type,
                    value=args.value,
                    description=args.description,
                    mode=args.mode,
                    path_exclusion_type=args.path_exclusion_type,
                    actions=_split_csv_arg(args.actions) or None,
                )
            if use_json:
                _emit_json(res)
            else:
                print(f"[+] Updated SentinelOne exclusion '{args.exclusion_id}'.")
            return 0

        if excl_act == "delete" or (excl_act is None and bool(getattr(args, "delete", None))):
            del_ids = _split_csv_arg(args.ids if excl_act == "delete" else args.delete)
            ok_admin, rc = _check_s1_admin_guard(args, use_json=use_json, action="delete-exclusions")
            if not ok_admin:
                return rc
            proceed, rc = _check_s1_write_guard(
                args,
                global_dry_run=global_dry_run,
                use_json=use_json,
                action="delete-exclusions",
                target={"ids": del_ids, "type": args.exclusion_type},
            )
            if not proceed:
                return rc
            with _cli_mod()._build_s1_client(args) as client:
                res = client.delete_exclusions(del_ids, exclusion_type=args.exclusion_type)
            if use_json:
                _emit_json(res)
            else:
                print(f"[+] Deleted {len(del_ids)} SentinelOne exclusion(s).")
            return 0

        # Read-only exclusions list (`s1 exclusions` or `s1 exclusions list`)
        with _cli_mod()._build_s1_client(args) as client:
            excl_kwargs: dict[str, Any] = {
                "exclusion_type": getattr(args, "exclusion_type", None),
                "query": getattr(args, "query", None),
                "limit": _normalize_s1_limit(getattr(args, "limit", None)),
            }
            if getattr(args, "filter_os_type", None):
                excl_kwargs["os_types"] = _split_csv_arg(args.filter_os_type)
            if getattr(args, "account_id", None):
                excl_kwargs["account_ids"] = _split_csv_arg(args.account_id)
            if getattr(args, "site_id", None):
                excl_kwargs["site_ids"] = _split_csv_arg(args.site_id)
            if getattr(args, "group_id", None):
                excl_kwargs["group_ids"] = _split_csv_arg(args.group_id)
            if getattr(args, "include_parents", None) is not None:
                excl_kwargs["include_parents"] = args.include_parents
            if getattr(args, "include_children", None) is not None:
                excl_kwargs["include_children"] = args.include_children
            if getattr(args, "modes", None):
                excl_kwargs["modes"] = _split_csv_arg(args.modes)
            if getattr(args, "scopes", None):
                excl_kwargs["scopes"] = _split_csv_arg(args.scopes)
            items = client.list_exclusions(**excl_kwargs)
        if use_json:
            _emit_json(items)
        else:
            print(f"[+] SentinelOne exclusions ({len(items)}):")
            for item in items:
                print(
                    f"  - {item.get('id')} | {item.get('type')} | {item.get('osType')} | "
                    f"{item.get('value')} | {item.get('description', '')}"
                )
        return 0

    if subcmd == "blocklist":
        blk_act = getattr(args, "blocklist_action", None)
        if blk_act == "add" or (blk_act is None and bool(getattr(args, "add_hash", None))):
            ok_admin, rc = _check_s1_admin_guard(args, use_json=use_json, action="add-blocklist")
            if not ok_admin:
                return rc
            sha1_val = args.sha1_hash if blk_act == "add" else args.add_hash
            site_scopes = _split_csv_arg(getattr(args, "site_id", None) or getattr(args, "s1_site_id", None))
            acc_scopes = _split_csv_arg(getattr(args, "account_id", None) or getattr(args, "s1_account_id", None))
            grp_scopes = _split_csv_arg(getattr(args, "group_id", None))
            proceed, rc = _check_s1_write_guard(
                args,
                global_dry_run=global_dry_run,
                use_json=use_json,
                action="add-blocklist",
                target={
                    "sha1_hash": sha1_val,
                    "os_type": args.os_type,
                    "description": args.description,
                },
            )
            if not proceed:
                return rc
            with _cli_mod()._build_s1_client(args) as client:
                res = client.add_to_blocklist(
                    sha1_val,
                    os_type=args.os_type,
                    description=args.description,
                    source=getattr(args, "source", "soclens"),
                    account_ids=acc_scopes or None,
                    site_ids=site_scopes or None,
                    group_ids=grp_scopes or None,
                )
            if use_json:
                _emit_json(res)
            else:
                print(f"[+] Added SHA-1 {sha1_val} to SentinelOne blocklist.")
            return 0

        if blk_act == "update":
            ok_admin, rc = _check_s1_admin_guard(args, use_json=use_json, action="update-blocklist")
            if not ok_admin:
                return rc
            site_scopes = _split_csv_arg(getattr(args, "site_id", None) or getattr(args, "s1_site_id", None))
            acc_scopes = _split_csv_arg(getattr(args, "account_id", None) or getattr(args, "s1_account_id", None))
            grp_scopes = _split_csv_arg(getattr(args, "group_id", None))
            proceed, rc = _check_s1_write_guard(
                args,
                global_dry_run=global_dry_run,
                use_json=use_json,
                action="update-blocklist",
                target={"entry_id": args.entry_id, "sha1_hash": args.sha1},
            )
            if not proceed:
                return rc
            with _cli_mod()._build_s1_client(args) as client:
                res = client.update_blocklist(
                    args.entry_id,
                    sha1_hash=args.sha1,
                    os_type=args.os_type,
                    description=args.description,
                    source=args.source,
                    account_ids=acc_scopes or None,
                    site_ids=site_scopes or None,
                    group_ids=grp_scopes or None,
                )
            if use_json:
                _emit_json(res)
            else:
                print(f"[+] Updated SentinelOne blocklist entry '{args.entry_id}'.")
            return 0

        if blk_act == "remove" or (blk_act is None and bool(getattr(args, "remove", None))):
            ok_admin, rc = _check_s1_admin_guard(args, use_json=use_json, action="remove-blocklist")
            if not ok_admin:
                return rc
            rem_ids = _split_csv_arg(args.ids if blk_act == "remove" else args.remove)
            proceed, rc = _check_s1_write_guard(
                args,
                global_dry_run=global_dry_run,
                use_json=use_json,
                action="remove-blocklist",
                target={"ids": rem_ids},
            )
            if not proceed:
                return rc
            with _cli_mod()._build_s1_client(args) as client:
                res = client.remove_from_blocklist(rem_ids)
            if use_json:
                _emit_json(res)
            else:
                print(f"[+] Removed {len(rem_ids)} SentinelOne blocklist entry(ies).")
            return 0

        with _cli_mod()._build_s1_client(args) as client:
            blk_kwargs: dict[str, Any] = {
                "query": getattr(args, "query", None),
                "limit": _normalize_s1_limit(getattr(args, "limit", None)),
            }
            if getattr(args, "filter_os_type", None):
                blk_kwargs["os_types"] = _split_csv_arg(args.filter_os_type)
            if getattr(args, "account_id", None):
                blk_kwargs["account_ids"] = _split_csv_arg(args.account_id)
            if getattr(args, "site_id", None):
                blk_kwargs["site_ids"] = _split_csv_arg(args.site_id)
            items = client.list_blocklist(**blk_kwargs)
        if use_json:
            _emit_json(items)
        else:
            print(f"[+] SentinelOne blocklist entries ({len(items)}):")
            for item in items:
                print(
                    f"  - {item.get('id')} | {item.get('value')} | {item.get('osType')} | "
                    f"{item.get('description', '')}"
                )
        return 0

    if subcmd == "sites":
        site_act = getattr(args, "sites_action", None)
        if site_act == "create":
            ok_admin, rc = _check_s1_admin_guard(args, use_json=use_json, action="create-site")
            if not ok_admin:
                return rc
            policy_dict = _parse_json_mapping_arg(args.policy_json, flag_name="--policy-json")
            proceed, rc = _check_s1_write_guard(
                args,
                global_dry_run=global_dry_run,
                use_json=use_json,
                action="create-site",
                target={
                    "name": args.name,
                    "account_id": args.account_id or getattr(args, "s1_account_id", None),
                    "site_type": args.site_type,
                    "total_licenses": args.total_licenses,
                    "copy_policy_from": args.copy_policy_from,
                    "clone_exclusions_from": args.clone_exclusions_from,
                },
            )
            if not proceed:
                return rc
            with _cli_mod()._build_s1_client(args) as client:
                created_site = client.create_site(
                    name=args.name,
                    account_id=args.account_id or getattr(args, "s1_account_id", None),
                    site_type=args.site_type,
                    total_licenses=args.total_licenses,
                    unlimited_licenses=args.unlimited_licenses,
                    unlimited_expiration=not bool(args.no_unlimited_expiration),
                    expiration=args.expiration,
                    inherit_account_expiration=args.inherit_account_expiration,
                    sku=args.sku,
                    suite=args.suite,
                    description=args.description,
                    inherits=not bool(args.no_inherits),
                    usage_type=args.usage_type,
                    external_id=args.external_id,
                    policy=policy_dict,
                    copy_policy_from_site_id=args.copy_policy_from,
                    clone_exclusions_from_site_id=args.clone_exclusions_from,
                )
            if use_json:
                _emit_json(created_site)
            else:
                print(
                    f"[+] Created SentinelOne site '{created_site.get('name', args.name)}' "
                    f"(id={created_site.get('id', '-')})."
                )
            return 0

        if site_act == "edit":
            ok_admin, rc = _check_s1_admin_guard(args, use_json=use_json, action="edit-site")
            if not ok_admin:
                return rc
            policy_dict = _parse_json_mapping_arg(args.policy_json, flag_name="--policy-json")
            edit_fields: dict[str, Any] = {
                "name": args.name,
                "site_type": args.site_type,
                "total_licenses": args.total_licenses,
                "unlimited_licenses": args.unlimited_licenses,
                "unlimited_expiration": args.unlimited_expiration,
                "expiration": args.expiration,
                "inherit_account_expiration": args.inherit_account_expiration,
                "sku": args.sku,
                "description": args.description,
                "usage_type": args.usage_type,
                "external_id": args.external_id,
                "policy": policy_dict,
            }
            if not any(v is not None for v in edit_fields.values()):
                raise ValueError("Provide at least one field to edit on the site.")
            proceed, rc = _check_s1_write_guard(
                args,
                global_dry_run=global_dry_run,
                use_json=use_json,
                action="edit-site",
                target={"site_id": args.site_id},
            )
            if not proceed:
                return rc
            with _cli_mod()._build_s1_client(args) as client:
                updated_site = client.update_site(args.site_id, **edit_fields)
            if use_json:
                _emit_json(updated_site)
            else:
                print(f"[+] Updated SentinelOne site '{args.site_id}'.")
            return 0

        if site_act == "duplicate":
            ok_admin, rc = _check_s1_admin_guard(args, use_json=use_json, action="duplicate-site")
            if not ok_admin:
                return rc
            policy_dict = _parse_json_mapping_arg(args.policy_json, flag_name="--policy-json")
            proceed, rc = _check_s1_write_guard(
                args,
                global_dry_run=global_dry_run,
                use_json=use_json,
                action="duplicate-site",
                target={"source_site_id": args.source_site_id, "name": args.name},
            )
            if not proceed:
                return rc
            with _cli_mod()._build_s1_client(args) as client:
                dup_site = client.duplicate_site(
                    args.source_site_id,
                    args.name,
                    policy_source=args.policy_source,
                    copy_users=bool(args.copy_users),
                    total_licenses=args.total_licenses,
                    unlimited_licenses=args.unlimited_licenses,
                    policy=policy_dict,
                )
            if use_json:
                _emit_json(dup_site)
            else:
                print(
                    f"[+] Duplicated SentinelOne site '{args.source_site_id}' -> "
                    f"'{dup_site.get('name', args.name)}' (id={dup_site.get('id', '-')})."
                )
            return 0

        if site_act == "expire":
            ok_admin, rc = _check_s1_admin_guard(args, use_json=use_json, action="expire-site")
            if not ok_admin:
                return rc
            proceed, rc = _check_s1_write_guard(
                args,
                global_dry_run=global_dry_run,
                use_json=use_json,
                action="expire-site",
                target={"site_id": args.site_id},
            )
            if not proceed:
                return rc
            with _cli_mod()._build_s1_client(args) as client:
                res = client.expire_site(args.site_id)
            if use_json:
                _emit_json(res)
            else:
                print(f"[+] Expired SentinelOne site '{args.site_id}'.")
            return 0

        if site_act == "reactivate":
            ok_admin, rc = _check_s1_admin_guard(args, use_json=use_json, action="reactivate-site")
            if not ok_admin:
                return rc
            proceed, rc = _check_s1_write_guard(
                args,
                global_dry_run=global_dry_run,
                use_json=use_json,
                action="reactivate-site",
                target={"site_id": args.site_id, "unlimited": bool(args.unlimited)},
            )
            if not proceed:
                return rc
            with _cli_mod()._build_s1_client(args) as client:
                res = client.reactivate_site(
                    args.site_id,
                    unlimited=bool(args.unlimited),
                    expiration=args.expiration,
                )
            if use_json:
                _emit_json(res)
            else:
                print(f"[+] Reactivated SentinelOne site '{args.site_id}'.")
            return 0

        if site_act in ("rotate-token", "regenerate-key"):
            ok_admin, rc = _check_s1_admin_guard(args, use_json=use_json, action=site_act)
            if not ok_admin:
                return rc
            proceed, rc = _check_s1_write_guard(
                args,
                global_dry_run=global_dry_run,
                use_json=use_json,
                action=site_act,
                target={"site_id": args.site_id},
            )
            if not proceed:
                return rc
            with _cli_mod()._build_s1_client(args) as client:
                res = (
                    client.rotate_site_token(args.site_id)
                    if site_act == "rotate-token"
                    else client.regenerate_site_key(args.site_id)
                )
            if use_json:
                _emit_json(res)
            else:
                print(f"[+] Executed '{site_act}' for SentinelOne site '{args.site_id}'.")
            return 0

        if site_act == "policy":
            pol_act = getattr(args, "policy_action", None)
            if not pol_act:
                print("Usage: soclens s1 sites policy {get,update,revert} <site_id>", file=sys.stderr)
                return 1
            if pol_act == "get":
                with _cli_mod()._build_s1_client(args) as client:
                    pol = client.get_site_policy(args.site_id)
                if use_json:
                    _emit_json(pol)
                else:
                    print(f"[+] Policy for SentinelOne site '{args.site_id}':")
                    _emit_json(pol)
                return 0
            if pol_act == "update":
                ok_admin, rc = _check_s1_admin_guard(args, use_json=use_json, action="update-site-policy")
                if not ok_admin:
                    return rc
                pol_payload = _parse_json_mapping_arg(args.policy_json, flag_name="--policy-json")
                if not pol_payload:
                    raise ValueError("--policy-json must be a non-empty JSON object.")
                proceed, rc = _check_s1_write_guard(
                    args,
                    global_dry_run=global_dry_run,
                    use_json=use_json,
                    action="update-site-policy",
                    target={"site_id": args.site_id},
                )
                if not proceed:
                    return rc
                with _cli_mod()._build_s1_client(args) as client:
                    res = client.update_site_policy(args.site_id, pol_payload)
                if use_json:
                    _emit_json(res)
                else:
                    print(f"[+] Updated policy for SentinelOne site '{args.site_id}'.")
                return 0
            if pol_act == "revert":
                ok_admin, rc = _check_s1_admin_guard(args, use_json=use_json, action="revert-site-policy")
                if not ok_admin:
                    return rc
                proceed, rc = _check_s1_write_guard(
                    args,
                    global_dry_run=global_dry_run,
                    use_json=use_json,
                    action="revert-site-policy",
                    target={"site_id": args.site_id},
                )
                if not proceed:
                    return rc
                with _cli_mod()._build_s1_client(args) as client:
                    res = client.revert_site_policy(args.site_id)
                if use_json:
                    _emit_json(res)
                else:
                    print(f"[+] Reverted policy for SentinelOne site '{args.site_id}'.")
                return 0

        if site_act == "delete":
            ok_admin, rc = _check_s1_admin_guard(args, use_json=use_json, action="delete-site")
            if not ok_admin:
                return rc
            proceed, rc = _check_s1_write_guard(
                args,
                global_dry_run=global_dry_run,
                use_json=use_json,
                action="delete-site",
                target={"site_id": args.site_id, "confirm_name": args.confirm_name},
            )
            if not proceed:
                return rc
            confirm_name = getattr(args, "confirm_name", None)
            if not isinstance(confirm_name, str) or not confirm_name.strip():
                raise ValueError(
                    "Site deletion requires --confirm-name matching the exact SentinelOne site name."
                )
            with _cli_mod()._build_s1_client(args) as client:
                site = client.get_site(args.site_id)
                raw_name = site.get("name") if isinstance(site, Mapping) else None
                expected_name = str(raw_name) if raw_name is not None else ""
                if (expected_name or (isinstance(site, Mapping) and "name" in site)) and confirm_name != expected_name:
                    raise ValueError(
                        f"Site deletion confirmation name mismatch: expected {expected_name!r}, "
                        f"got {confirm_name!r}."
                    )
                res = client.delete_site(
                    args.site_id,
                    confirm_site_name=confirm_name,
                    expected_site_name=expected_name,
                )
            if use_json:
                _emit_json(res)
            else:
                print(f"[+] Deleted SentinelOne site '{expected_name}' (id={args.site_id}).")
            return 0

        # Read-only list (`s1 sites` or `s1 sites list`)
        resolved_limit = _normalize_s1_limit(getattr(args, "limit", None))
        with _cli_mod()._build_s1_client(args) as client:
            if bool(getattr(args, "accounts", False)):
                items = client.list_accounts(query=args.query, limit=resolved_limit)
                kind = "accounts"
            elif bool(getattr(args, "groups", False)):
                grp_kwargs: dict[str, Any] = {"query": args.query, "limit": resolved_limit}
                if getattr(args, "account_id", None):
                    grp_kwargs["account_ids"] = _split_csv_arg(args.account_id)
                if getattr(args, "site_id", None):
                    grp_kwargs["site_ids"] = _split_csv_arg(args.site_id)
                items = client.list_groups(**grp_kwargs)
                kind = "groups"
            else:
                site_kwargs: dict[str, Any] = {"query": args.query, "limit": resolved_limit}
                if getattr(args, "account_id", None):
                    site_kwargs["account_ids"] = _split_csv_arg(args.account_id)
                items = client.list_sites(**site_kwargs)
                tier_filter = getattr(args, "tier", None)
                if tier_filter:
                    items = client.enrich_sites_with_tiers(items)
                    want_tier = str(tier_filter).strip().casefold()
                    items = [
                        it
                        for it in items
                        if str(it.get("tier") or "").strip().casefold() == want_tier
                    ]
                kind = "sites"
        if use_json:
            _emit_json(items)
        else:
            print(f"[+] SentinelOne {kind} ({len(items)}):")
            for item in items:
                print(f"  - {item.get('id')} | {item.get('name')} | {item.get('state', '')}")
        return 0

    if subcmd == "users":
        usr_act = getattr(args, "users_action", None) or "list"
        if usr_act == "create":
            ok_admin, rc = _check_s1_admin_guard(args, use_json=use_json, action="create-user")
            if not ok_admin:
                return rc
            proceed, rc = _check_s1_write_guard(
                args,
                global_dry_run=global_dry_run,
                use_json=use_json,
                action="create-user",
                target={
                    "email": args.email,
                    "full_name": args.full_name,
                    "scope": args.scope,
                    "site_id": args.site_id,
                    "clone_from": args.clone_from,
                },
            )
            if not proceed:
                return rc
            with _cli_mod()._build_s1_client(args) as client:
                scope, scope_roles = _resolve_s1_scope_and_roles(args, client=client)
                created_usr = client.create_user(
                    email=args.email,
                    full_name=args.full_name,
                    scope=scope,
                    scope_roles=scope_roles,
                    password=args.password,
                    two_fa_enabled=args.two_fa,
                    allow_remote_shell=args.allow_remote_shell,
                )
            if use_json:
                _emit_json(created_usr)
            else:
                print(
                    f"[+] Created SentinelOne user '{created_usr.get('email', args.email)}' "
                    f"(id={created_usr.get('id', '-')})."
                )
            return 0

        if usr_act == "edit":
            ok_admin, rc = _check_s1_admin_guard(args, use_json=use_json, action="edit-user")
            if not ok_admin:
                return rc
            proceed, rc = _check_s1_write_guard(
                args,
                global_dry_run=global_dry_run,
                use_json=use_json,
                action="edit-user",
                target={"user_id": args.user_id, "scope": args.scope},
            )
            if not proceed:
                return rc
            with _cli_mod()._build_s1_client(args) as client:
                existing: Mapping[str, Any] | None = None
                default_scope: str | None = None
                if not args.scope and not args.site_id and not args.account_id:
                    fetched = client.get_user(args.user_id)
                    if isinstance(fetched, Mapping):
                        existing = fetched
                        raw_existing_scope = fetched.get("scope")
                        if isinstance(raw_existing_scope, str) and raw_existing_scope.strip():
                            default_scope = raw_existing_scope.strip().lower()
                scope, scope_roles = _resolve_s1_scope_and_roles(
                    args, client=client, default_scope=default_scope
                )
                if scope_roles is None:
                    if existing is None:
                        fetched = client.get_user(args.user_id)
                        if isinstance(fetched, Mapping):
                            existing = fetched
                    if isinstance(existing, Mapping):
                        raw_existing_scope = existing.get("scope")
                        existing_scope = (
                            raw_existing_scope.strip().lower()
                            if isinstance(raw_existing_scope, str) and raw_existing_scope.strip()
                            else ""
                        )
                        if not args.scope and not args.site_id and not args.account_id and existing_scope:
                            scope = existing_scope
                        existing_roles = existing.get("scopeRoles")
                        changing_to_tenant = bool(
                            args.scope and scope == "tenant" and existing_scope != "tenant"
                        )
                        if isinstance(existing_roles, list) and not changing_to_tenant:
                            scope_roles = [
                                dict(r) for r in existing_roles if isinstance(r, Mapping)
                            ]
                updated_usr = client.update_user(
                    args.user_id,
                    scope=scope,
                    scope_roles=scope_roles,
                    full_name=args.full_name,
                    email=args.email,
                    two_fa_enabled=args.two_fa,
                    can_generate_api_token=args.can_generate_token,
                )
            if use_json:
                _emit_json(updated_usr)
            else:
                print(f"[+] Updated SentinelOne user '{args.user_id}'.")
            return 0

        if usr_act == "clone":
            ok_admin, rc = _check_s1_admin_guard(args, use_json=use_json, action="clone-user")
            if not ok_admin:
                return rc
            if not args.target_user and not (args.email and args.full_name):
                raise ValueError(
                    "Specify --target-user <id> or both --email and --name to clone user permissions."
                )
            target_sites = _split_csv_arg(args.to_site) or None
            proceed, rc = _check_s1_write_guard(
                args,
                global_dry_run=global_dry_run,
                use_json=use_json,
                action="clone-user",
                target={
                    "source_user_id": args.source_user_id,
                    "target_user": args.target_user,
                    "email": args.email,
                    "target_sites": target_sites,
                },
            )
            if not proceed:
                return rc
            with _cli_mod()._build_s1_client(args) as client:
                cloned = client.clone_user_permissions(
                    args.source_user_id,
                    target_site_ids=target_sites,
                    service_user=bool(args.service_user),
                )
                if args.target_user:
                    res = client.update_user(
                        args.target_user,
                        scope=cloned["scope"],
                        scope_roles=cloned["scopeRoles"],
                    )
                else:
                    res = client.create_user(
                        email=args.email,
                        full_name=args.full_name,
                        scope=cloned["scope"],
                        scope_roles=cloned["scopeRoles"],
                    )
            if use_json:
                _emit_json(res)
            else:
                print(f"[+] Cloned RBAC permissions from '{args.source_user_id}'.")
            return 0

        if usr_act == "reset-password":
            ok_admin, rc = _check_s1_admin_guard(args, use_json=use_json, action="reset-password")
            if not ok_admin:
                return rc
            ids = _split_csv_arg(args.user_ids)
            proceed, rc = _check_s1_write_guard(
                args,
                global_dry_run=global_dry_run,
                use_json=use_json,
                action="reset-password",
                target={"user_ids": ids},
            )
            if not proceed:
                return rc
            with _cli_mod()._build_s1_client(args) as client:
                res = client.send_reset_password_email(ids)
            if use_json:
                _emit_json(res)
            else:
                print(f"[+] Sent password reset email(s) to {len(ids)} user(s).")
            return 0

        if usr_act == "reset-2fa":
            ok_admin, rc = _check_s1_admin_guard(args, use_json=use_json, action="reset-2fa")
            if not ok_admin:
                return rc
            ids = _split_csv_arg(args.user_ids)
            proceed, rc = _check_s1_write_guard(
                args,
                global_dry_run=global_dry_run,
                use_json=use_json,
                action="delete-2fa" if args.delete_2fa else "reset-2fa",
                target={"user_ids": ids, "enroll": bool(args.enroll)},
            )
            if not proceed:
                return rc
            with _cli_mod()._build_s1_client(args) as client:
                res = (
                    client.delete_2fa(ids)
                    if bool(args.delete_2fa)
                    else client.reset_2fa(ids, enroll=bool(args.enroll))
                )
            if use_json:
                _emit_json(res)
            else:
                print(f"[+] Updated 2FA for {len(ids)} SentinelOne user(s).")
            return 0

        if usr_act == "logout":
            ok_admin, rc = _check_s1_admin_guard(args, use_json=use_json, action="logout-user")
            if not ok_admin:
                return rc
            proceed, rc = _check_s1_write_guard(
                args,
                global_dry_run=global_dry_run,
                use_json=use_json,
                action="logout-user",
                target={},
            )
            if not proceed:
                return rc
            with _cli_mod()._build_s1_client(args) as client:
                res = client.logout_user()
            if use_json:
                _emit_json(res)
            else:
                print("[+] Logged out current SentinelOne API user session.")
            return 0

        if usr_act == "delete":
            ok_admin, rc = _check_s1_admin_guard(args, use_json=use_json, action="delete-users")
            if not ok_admin:
                return rc
            ids = _split_csv_arg(args.user_ids)
            proceed, rc = _check_s1_write_guard(
                args,
                global_dry_run=global_dry_run,
                use_json=use_json,
                action="delete-users",
                target={"user_ids": ids},
            )
            if not proceed:
                return rc
            with _cli_mod()._build_s1_client(args) as client:
                res = client.delete_user(ids[0]) if len(ids) == 1 else client.delete_users(ids)
            if use_json:
                _emit_json(res)
            else:
                print(f"[+] Deleted {len(ids)} SentinelOne user(s).")
            return 0

        with _cli_mod()._build_s1_client(args) as client:
            users = client.list_users(
                query=getattr(args, "query", None),
                email=getattr(args, "email", None),
                full_name=getattr(args, "full_name", None),
                account_ids=_split_csv_arg(getattr(args, "account_id", None)) or None,
                site_ids=_split_csv_arg(getattr(args, "site_id", None)) or None,
                role_ids=_split_csv_arg(getattr(args, "role_id", None)) or None,
                limit=_normalize_s1_limit(getattr(args, "limit", None)),
            )
        if use_json:
            _emit_json(users)
        else:
            print(f"[+] SentinelOne console users ({len(users)}):")
            for usr in users:
                print(
                    f"  - {usr.get('id')} | {usr.get('email', '-')} | "
                    f"{usr.get('fullName', '-')} | scope={usr.get('scope', '-')}"
                )
        return 0

    if subcmd == "service-users":
        su_act = getattr(args, "service_users_action", None) or "list"
        if su_act == "create":
            ok_admin, rc = _check_s1_admin_guard(args, use_json=use_json, action="create-service-user")
            if not ok_admin:
                return rc
            proceed, rc = _check_s1_write_guard(
                args,
                global_dry_run=global_dry_run,
                use_json=use_json,
                action="create-service-user",
                target={
                    "name": args.name,
                    "expiration_date": args.expiration_date,
                    "scope": args.scope,
                },
            )
            if not proceed:
                return rc
            scope, scope_roles = _resolve_s1_scope_and_roles(args)
            with _cli_mod()._build_s1_client(args) as client:
                created_su = client.create_service_user(
                    name=args.name,
                    scope=scope,
                    expiration_date=args.expiration_date,
                    description=args.description,
                    scope_roles=scope_roles,
                    force_legacy=args.force_legacy,
                )
            if use_json:
                _emit_json(created_su)
            else:
                print(
                    f"[+] Created SentinelOne service user '{created_su.get('name', args.name)}' "
                    f"(id={created_su.get('id', '-')})."
                )
            return 0

        if su_act == "edit":
            ok_admin, rc = _check_s1_admin_guard(args, use_json=use_json, action="edit-service-user")
            if not ok_admin:
                return rc
            proceed, rc = _check_s1_write_guard(
                args,
                global_dry_run=global_dry_run,
                use_json=use_json,
                action="edit-service-user",
                target={"service_user_id": args.service_user_id},
            )
            if not proceed:
                return rc
            scope_val: str | None = args.scope
            scope_roles_val: list[dict[str, Any]] | None = None
            if (
                args.scope is not None
                or args.scope_roles_json is not None
                or args.role_id is not None
                or args.role_name is not None
            ):
                resolved_scope, scope_roles_val = _resolve_s1_scope_and_roles(args)
                scope_val = resolved_scope
            with _cli_mod()._build_s1_client(args) as client:
                updated_su = client.update_service_user(
                    args.service_user_id,
                    description=args.description,
                    scope=scope_val,
                    scope_roles=scope_roles_val,
                )
            if use_json:
                _emit_json(updated_su)
            else:
                print(f"[+] Updated SentinelOne service user '{args.service_user_id}'.")
            return 0

        if su_act == "delete":
            ok_admin, rc = _check_s1_admin_guard(args, use_json=use_json, action="delete-service-users")
            if not ok_admin:
                return rc
            ids = _split_csv_arg(args.service_user_ids)
            proceed, rc = _check_s1_write_guard(
                args,
                global_dry_run=global_dry_run,
                use_json=use_json,
                action="delete-service-users",
                target={"service_user_ids": ids},
            )
            if not proceed:
                return rc
            with _cli_mod()._build_s1_client(args) as client:
                res = (
                    client.delete_service_user(ids[0])
                    if len(ids) == 1
                    else client.delete_service_users(ids)
                )
            if use_json:
                _emit_json(res)
            else:
                print(f"[+] Deleted {len(ids)} SentinelOne service user(s).")
            return 0

        if su_act == "token":
            ok_admin, rc = _check_s1_admin_guard(args, use_json=use_json, action="generate-service-user-token")
            if not ok_admin:
                return rc
            proceed, rc = _check_s1_write_guard(
                args,
                global_dry_run=global_dry_run,
                use_json=use_json,
                action="generate-service-user-token",
                target={
                    "service_user_id": args.service_user_id,
                    "expiration_date": args.expiration_date,
                },
            )
            if not proceed:
                return rc
            with _cli_mod()._build_s1_client(args) as client:
                res = client.generate_service_user_token(
                    args.service_user_id,
                    expiration_date=args.expiration_date,
                )
            if use_json:
                _emit_json(res)
            else:
                print(f"[+] Generated API token for service user '{args.service_user_id}'.")
            return 0

        with _cli_mod()._build_s1_client(args) as client:
            sus = client.list_service_users(
                query=getattr(args, "query", None),
                account_ids=_split_csv_arg(getattr(args, "account_id", None)) or None,
                site_ids=_split_csv_arg(getattr(args, "site_id", None)) or None,
                role_ids=_split_csv_arg(getattr(args, "role_id", None)) or None,
                limit=_normalize_s1_limit(getattr(args, "limit", None)),
            )
        if use_json:
            _emit_json(sus)
        else:
            print(f"[+] SentinelOne service users ({len(sus)}):")
            for su in sus:
                print(
                    f"  - {su.get('id')} | {su.get('name', '-')} | "
                    f"scope={su.get('scope', '-')} | expires={su.get('expirationDate', '-')}"
                )
        return 0

    # Read-only commands
    with _cli_mod()._build_s1_client(args) as client:
        if subcmd == "status":
            info = client.check_connection()
            if use_json:
                _emit_json({"console_url": client.console_url, "status": "connected", "info": info})
            else:
                print(f"[+] SentinelOne connected: {client.console_url} (build={info.get('build', '-')})")
            return 0

        if subcmd == "roles":
            roles = client.list_rbac_roles(
                account_ids=_split_csv_arg(getattr(args, "account_id", None)) or None,
                site_ids=_split_csv_arg(getattr(args, "site_id", None)) or None,
                group_ids=_split_csv_arg(getattr(args, "group_id", None)) or None,
                include_parents=getattr(args, "include_parents", None),
                include_children=getattr(args, "include_children", None),
                predefined_role=getattr(args, "predefined_role", None),
                name=getattr(args, "name", None),
                query=getattr(args, "query", None),
                limit=_normalize_s1_limit(getattr(args, "limit", None)),
            )
            if use_json:
                _emit_json(roles)
            else:
                print(f"[+] SentinelOne RBAC roles ({len(roles)}):")
                for role in roles:
                    print(f"  - {role.get('id')} | {role.get('name')} | predefined={role.get('predefinedRole', False)}")
            return 0

        if subcmd == "threats":
            resolved_limit = _normalize_s1_limit(getattr(args, "limit", None))
            if args.timeline:
                events = client.get_threat_timeline(args.timeline, limit=resolved_limit)
                if use_json:
                    _emit_json(events)
                else:
                    print(f"[+] Threat {args.timeline} timeline ({len(events)} event(s)):")
                    for ev in events:
                        print(f"  - {ev.get('createdAt')} | {ev.get('primaryDescription', '')}")
                return 0
            threats = client.list_threats(
                query=args.query,
                incident_statuses=args.status,
                analyst_verdicts=args.verdict,
                computer_name=args.computer_name,
                limit=resolved_limit,
            )
            if use_json:
                _emit_json(threats)
            else:
                print(f"[+] SentinelOne threats ({len(threats)}):")
                for th in threats:
                    raw_tinfo = th.get("threatInfo")
                    tinfo: dict[str, Any] = raw_tinfo if isinstance(raw_tinfo, dict) else {}
                    print(
                        f"  - {th.get('id')} | {tinfo.get('threatName', th.get('threatName', '-'))} | "
                        f"verdict={tinfo.get('analystVerdict', '-')} | status={tinfo.get('incidentStatus', '-')}"
                    )
            return 0

        if subcmd == "activities":
            acts = client.list_activities(
                agent_ids=args.agent_id,
                threat_ids=args.threat_id,
                query=args.query,
                limit=_normalize_s1_limit(getattr(args, "limit", None)),
            )
            if use_json:
                _emit_json(acts)
            else:
                print(f"[+] SentinelOne activities ({len(acts)}):")
                for act in acts:
                    print(f"  - {act.get('createdAt')} | {act.get('primaryDescription', '')}")
            return 0

    return 1

