"""SentinelOne fleet discovery, ticket mining, and entity distillation mixin."""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from typing import TYPE_CHECKING, Any

from soclens.agent_guards import PromptAndSecretGuard
from soclens.knowledge.synthesis import _call_llm_json, _classify_asset_role, _normalize_category
from soclens.knowledge.tenant_hygiene import (
    _HOST_RE,
    _IP_RE,
    _SVC_OR_ADMIN_RE,
    detect_unmapped_fields,
    extract_tenant_info,
    sanitize_knowledge_tags,
    strip_speculative_recommendations,
)

if TYPE_CHECKING:
    from soclens.agent_learning import SOCLearningManager


class _S1TicketsScannerMixin:
    """Mixin providing SentinelOne fleet discovery, ticket mining, and entity distillation."""

    _lm: SOCLearningManager

    @staticmethod
    def _unpack_client(raw: Any) -> tuple[str, str, Any]:
        raise NotImplementedError

    def _scan_sentinelone_fleet(
        self,
        *,
        s1_clients: Sequence[Any],
        cfg_tenant_fields: Sequence[str],
        add_entity: Callable[..., None],
        record_tenant: Callable[..., None],
        eff_mode: str,
        actor: str,
        saved_entries: list[dict[str, Any]],
        cancel_check: Callable[[], bool] | None = None,
        errors: list[str],
    ) -> dict[str, Any]:
        """Deep read-only SentinelOne discovery across sites, agents, installed apps, exclusions & threats."""
        summary: dict[str, Any] = {
            "sites_count": 0,
            "agents_count": 0,
            "applications_count": 0,
            "exclusions_count": 0,
            "benign_threats_reviewed": 0,
        }
        for raw_s1 in s1_clients:
            if cancel_check and cancel_check():
                return summary
            _s1_id, s1_label, s1_client = self._unpack_client(raw_s1)
            if s1_client is None:
                continue

            # Fetch independent read-only S1 endpoints concurrently per client.
            def _make_s1_call(fn: Any, lim_val: int) -> Callable[[], Any]:
                def _call() -> Any:
                    return fn(limit=lim_val) or []

                return _call

            endpoint_specs: list[tuple[str, Callable[[], Any]]] = []
            for method_name, lim in (
                ("list_sites", 100),
                ("list_agents", 150),
                ("list_installed_applications", 200),
                ("list_exclusions", 150),
                ("list_service_users", 100),
                ("list_threats", 100),
            ):
                fn_attr = getattr(s1_client, method_name, None)
                if callable(fn_attr):
                    endpoint_specs.append((method_name, _make_s1_call(fn_attr, lim)))

            fetched: dict[str, Any] = {}
            if endpoint_specs:
                with ThreadPoolExecutor(max_workers=4) as pool:
                    futures = {name: pool.submit(fn) for name, fn in endpoint_specs}
                    for name, fut in futures.items():
                        if cancel_check and cancel_check():
                            return summary
                        try:
                            fetched[name] = fut.result()
                        except Exception as exc:
                            errors.append(f"[{s1_label}] {name}: {exc}")

            if "list_sites" in fetched:
                sites = fetched["list_sites"] or []
                summary["sites_count"] += len(sites)
                for site in sites:
                    if not isinstance(site, Mapping):
                        continue
                    s_name = str(site.get("name") or "").strip()
                    tf, tv = extract_tenant_info(site, cfg_tenant_fields)
                    if tf and tv:
                        record_tenant(tf, tv, f"s1_site:{s_name}", s1_site=s_name, alias_name=s_name)
                    elif s_name:
                        record_tenant("s1_site", s_name, "sentinelone", s1_site=s_name)

            if "list_agents" in fetched and not (cancel_check and cancel_check()):
                agents = fetched["list_agents"] or []
                summary["agents_count"] += len(agents)
                if agents:
                    created = self._lm.record_passive_discovery(
                        tool_name="s1_list_agents",
                        tool_args={"limit": 150},
                        tool_output={"ok": True, "agents": agents, "confidence": 0.85},
                        learning_mode=eff_mode,
                        actor=actor,
                    )
                    for e in created:
                        saved_entries.append(e.to_dict())
                for ag in agents:
                    if not isinstance(ag, Mapping):
                        continue
                    tf, tv = extract_tenant_info(ag, cfg_tenant_fields)
                    if tf and tv:
                        record_tenant(tf, tv, f"s1_agent:{ag.get('siteName') or ag.get('computerName') or ''}")

            if "list_installed_applications" in fetched and not (cancel_check and cancel_check()):
                apps = fetched["list_installed_applications"] or []
                summary["applications_count"] += len(apps)
                for app in apps:
                    if not isinstance(app, Mapping):
                        continue
                    app_name = str(app.get("applicationName") or app.get("name") or "").strip()
                    if not app_name:
                        continue
                    cls_res = _classify_asset_role(app)
                    if not cls_res:
                        continue
                    role, r_lbl = cls_res
                    pub = str(app.get("publisher") or app.get("applicationVendor") or "").strip()
                    cnt = app.get("endpointsCount") or app.get("count") or 0
                    tf, tv = extract_tenant_info(app, cfg_tenant_fields)
                    add_entity(
                        role,
                        f"S1 Application ({r_lbl})",
                        app_name,
                        f"SentinelOne fleet software '{app_name}'"
                        + (f" by {pub}" if pub else "")
                        + (f" installed on {cnt} endpoint(s)" if cnt else "")
                        + "; expected authorized IT/security tooling when matching signed binary.",
                        0.82,
                        ["sentinelone", "installed_app", role, app_name],
                        tenant_field=tf,
                        tenant_value=tv,
                    )

            if "list_exclusions" in fetched and not (cancel_check and cancel_check()):
                excls = fetched["list_exclusions"] or []
                summary["exclusions_count"] += len(excls)
                excl_vals: list[str] = []
                for ex in excls[:30]:
                    if not isinstance(ex, Mapping):
                        continue
                    val = str(ex.get("value") or "").strip()
                    ex_type = str(ex.get("type") or "").strip()
                    os_t = str(ex.get("osType") or "").strip()
                    if val:
                        excl_vals.append(f"{ex_type}/{os_t}: {val}" if ex_type else val)
                if excl_vals:
                    entry = self._lm.upsert_discovery_lesson(
                        fingerprint_key=f"s1_exclusions:{s1_label}",
                        category="benign_tool",
                        title=f"SentinelOne Approved Exclusions Baseline ({s1_label})",
                        content=(
                            f"SentinelOne instance '{s1_label}' maintains {len(excls)} approved exclusion(s) "
                            "reflecting explicitly accepted software/paths: "
                            + "; ".join(excl_vals[:10])
                        ),
                        tags=["sentinelone", "exclusions", "benign_baseline"],
                        confidence=0.86,
                        learning_mode=eff_mode,
                        actor=actor,
                    )
                    if entry is not None:
                        saved_entries.append(entry.to_dict())

            if "list_service_users" in fetched and not (cancel_check and cancel_check()):
                susers = fetched["list_service_users"] or []
                for su in susers:
                    if not isinstance(su, Mapping):
                        continue
                    su_name = str(su.get("name") or "").strip()
                    if su_name:
                        add_entity(
                            "service_account",
                            "SentinelOne API Service User",
                            su_name,
                            f"Authorized SentinelOne automation service user '{su_name}' (role={su.get('role') or su.get('scope') or 'api'}).",
                            0.85,
                            ["sentinelone", "service_account", su_name],
                        )

            if "list_threats" in fetched and not (cancel_check and cancel_check()):
                threats = fetched["list_threats"] or []
                benign_rows = []
                for th in threats:
                    if not isinstance(th, Mapping):
                        continue
                    raw_ti = th.get("threatInfo")
                    ti: Mapping[Any, Any] = raw_ti if isinstance(raw_ti, Mapping) else {}
                    verdict = str(ti.get("analystVerdict") or "").strip().lower()
                    if verdict in {"false_positive", "benign", "undefined"} or ti.get("incidentStatus") == "resolved":
                        benign_rows.append(th)
                summary["benign_threats_reviewed"] += len(benign_rows)
                if threats:
                    created = self._lm.record_passive_discovery(
                        tool_name="s1_list_threats",
                        tool_args={"limit": 100},
                        tool_output={"ok": True, "threats": threats[:30], "confidence": 0.78},
                        learning_mode=eff_mode,
                        actor=actor,
                    )
                    for e in created:
                        saved_entries.append(e.to_dict())
        return summary

    def _mine_ticket_history(
        self,
        *,
        storage: Any,
        cfg_tenant_fields: Sequence[str],
        documented_blob: str,
        add_entity: Callable[..., None],
        record_tenant: Callable[..., None],
        unmapped_data: list[dict[str, Any]],
        cancel_check: Callable[[], bool] | None = None,
        errors: list[str],
    ) -> dict[str, Any]:
        """Mine historical tickets/alerts in local storage for alert-fatigue FP rules & tenant patterns."""
        summary: dict[str, Any] = {
            "alerts_reviewed": 0,
            "fp_patterns_found": 0,
            "top_noisy_rules": [],
        }
        if cancel_check and cancel_check():
            return summary
        try:
            alerts_fn = getattr(storage, "list_recent_alerts_history", None)
            alerts = alerts_fn(limit=400) if callable(alerts_fn) else []
        except Exception as exc:
            errors.append(f"ticket history load failed: {exc}")
            return summary

        summary["alerts_reviewed"] = len(alerts or [])
        rule_counts: dict[tuple[str, str, str], int] = {}
        seen_unmapped: set[str] = set()
        for row in alerts or []:
            if not isinstance(row, Mapping):
                continue
            src = str(row.get("source") or "ticket").strip()
            title = str(row.get("title") or "").strip()
            status = str(row.get("status") or "").strip().lower()
            raw_obj = row.get("raw") if isinstance(row.get("raw"), Mapping) else {}
            tf, tv = extract_tenant_info(raw_obj or row, cfg_tenant_fields)
            if not (tf and tv):
                tf, tv = extract_tenant_info(f"{title} {row.get('summary') or ''}", cfg_tenant_fields)
            if tf and tv:
                record_tenant(tf, tv, f"ticket:{src}")

            if isinstance(raw_obj, Mapping) and raw_obj:
                cls_f = detect_unmapped_fields(
                    [str(k) for k in raw_obj.keys()],
                    configured_fields=cfg_tenant_fields,
                    already_documented_text=documented_blob,
                )
                for uf in cls_f["unmapped_candidates"]:
                    ukey = f"{src}:{uf.lower()}"
                    if ukey not in seen_unmapped:
                        seen_unmapped.add(ukey)
                        unmapped_data.append(
                            {
                                "source": f"ticket:{src}",
                                "unmapped_candidate_fields": [uf],
                                "reason": "Observed unmapped tenant/grouping field in ticket payload",
                            }
                        )

            if title:
                ten_label = f"{tf}={tv}" if tf and tv else ""
                rk = (src, ten_label, title)
                rule_counts[rk] = rule_counts.get(rk, 0) + 1

            if any(w in status for w in ("closed", "resolved", "benign", "false", "dismissed")):
                blob = f"{title} {row.get('summary') or ''}"
                cls_res = _classify_asset_role({"notes": blob})
                if cls_res:
                    role, r_lbl = cls_res
                    ent_match = _SVC_OR_ADMIN_RE.search(blob) or _HOST_RE.search(blob) or _IP_RE.search(blob)
                    ent_name = ent_match.group(0) if ent_match else title[:48]
                    add_entity(
                        role,
                        f"Ticket Baseline ({r_lbl})",
                        ent_name,
                        f"Recurring closed/resolved {src} ticket '{title}'"
                        + (f" ({tf}={tv})" if tf and tv else "")
                        + " matches expected operational baseline.",
                        0.78,
                        ["ticket_history", src.lower(), role],
                        tenant_field=tf,
                        tenant_value=tv,
                    )

        top_rules = sorted(rule_counts.items(), key=lambda kv: -kv[1])[:8]
        for (src, ten_label, title), cnt in top_rules:
            summary["top_noisy_rules"].append({"source": src, "tenant": ten_label, "rule": title, "count": cnt})
            if cnt >= 3:
                summary["fp_patterns_found"] += 1
                tf_part, tv_part = ten_label.split("=", 1) if "=" in ten_label else ("", "")
                add_entity(
                    "fp_pattern",
                    "High-Volume Alert-Fatigue Candidate",
                    title,
                    f"Rule '{title}' triggered {cnt} times in {src} history"
                    + (f" for {ten_label}" if ten_label else "")
                    + "; candidate for precision scoping (specific host, service account, or schedule window).",
                    0.75,
                    ["alert_fatigue", src.lower(), "tuning"],
                    tenant_field=tf_part,
                    tenant_value=tv_part,
                )
        return summary

    def _distill_entity_entries(
        self,
        *,
        index_sourcetype_map: Mapping[str, Mapping[str, Any]],
        discovered_entities: Sequence[Mapping[str, Any]],
        llm_client: Any,
        llm_client_factory: Callable[[], Any] | None,
        guard: PromptAndSecretGuard,
    ) -> list[dict[str, Any]]:
        """Synthesize human-readable entity, tenant & alert-fatigue lessons from scan results."""
        if not discovered_entities:
            return []

        if llm_client is not None or llm_client_factory is not None:
            idx_summary = [
                {
                    "index": k,
                    "sourcetypes": [s.get("sourcetype") for s in (v.get("sourcetypes") or [])[:12]],
                    "tenant_fields": v.get("tenant_fields_detected") or [],
                }
                for k, v in list(index_sourcetype_map.items())[:15]
            ]
            sys_prompt = (
                "You are a Senior SOC Architect turning Splunk, ES, SentinelOne, and ticket discovery findings "
                "into concise, pure factual SOC institutional knowledge.\n"
                "Group findings cleanly by operational role AND tenant identifier (e.g. tenant=ACME) when present:\n"
                "- Observed Scanners / Port-Fanout Sources & schedules (e.g. Fridays ~15:00)\n"
                "- Observed RMM / IT Management & Backup tools (SCCM, ConnectWise, Rubrik, Veeam, etc.)\n"
                "- Observed Privileged Admin Accounts & Service Accounts with observed origins\n"
                "- Observed Jump Hosts, Gateways & High-Volume Alert Rules\n"
                "Record ONLY what was observed and which tenant/index/host it belongs to. NEVER write 'Verification Check:', "
                "'If unapproved...', 'Cross-reference...', or speculative recommendations. NEVER write raw tool names or index=*.\n"
                'Respond ONLY with JSON: {"lessons": [{"fingerprint_key": "stable_key", '
                '"category": "environment_fact|benign_tool|escalation_rule|playbook", '
                '"tenant_id": "optional_tenant_id", "tenant_field": "optional_field", '
                '"title": "...", "content": "...", "tags": ["..."], "confidence": 0.85}]}'
            )
            usr_prompt = json.dumps(
                {
                    "indexes": idx_summary,
                    "discovered_entities": list(discovered_entities)[:45],
                },
                ensure_ascii=False,
            )
            parsed, _p, _m = _call_llm_json(
                system_prompt=sys_prompt,
                user_prompt=usr_prompt,
                llm_client=llm_client,
                llm_client_factory=llm_client_factory,
            )
            if isinstance(parsed, dict) and isinstance(parsed.get("lessons"), list):
                ai_entries: list[dict[str, Any]] = []
                for idx_num, raw_l in enumerate(parsed["lessons"][:25]):
                    if not isinstance(raw_l, Mapping):
                        continue
                    title = str(guard.redact_text(str(raw_l.get("title") or ""))).strip()
                    cat = _normalize_category(raw_l.get("category"), default="environment_fact")
                    content = strip_speculative_recommendations(
                        str(guard.redact_text(str(raw_l.get("content") or ""))).strip(),
                        preserve_playbook=(cat in ("playbook", "escalation_rule")),
                    )
                    if not title or not content:
                        continue
                    fp_key = str(raw_l.get("fingerprint_key") or f"env_scan:{idx_num}:{title.lower()}").strip()
                    tags = sanitize_knowledge_tags(raw_l.get("tags")) or [cat]
                    try:
                        conf = max(0.5, min(0.95, float(raw_l.get("confidence", 0.84))))
                    except (TypeError, ValueError):
                        conf = 0.84
                    ai_entries.append(
                        {
                            "fingerprint_key": fp_key,
                            "category": cat,
                            "title": title[:120],
                            "content": content[:1200],
                            "tags": tags,
                            "confidence": conf,
                            "tenant_id": str(raw_l.get("tenant_id") or "").strip(),
                            "tenant_field": str(raw_l.get("tenant_field") or "").strip(),
                        }
                    )
                if ai_entries:
                    return ai_entries

        # Deterministic human-readable grouping per (SOC role, tenant).
        by_role_tenant: dict[tuple[str, str, str], list[Mapping[str, Any]]] = {}
        for ent in discovered_entities:
            role = str(ent.get("role") or "environment_fact")
            tf = str(ent.get("tenant_field") or "")
            tv = str(ent.get("tenant_value") or "")
            by_role_tenant.setdefault((role, tf, tv), []).append(ent)

        role_specs = {
            "scanner": (
                "environment_fact",
                "Observed Port-Fanout & Scanner Sources",
                "Observed port-fanout / scanner sources: ",
                0.76,
            ),
            "rmm_automation": (
                "benign_tool",
                "Observed RMM & IT Automation Tooling",
                "Observed RMM / IT management tooling: ",
                0.79,
            ),
            "backup_tool": (
                "benign_tool",
                "Observed Backup & Recovery Software",
                "Observed backup and recovery tooling: ",
                0.80,
            ),
            "admin_account": (
                "environment_fact",
                "Observed Privileged & Administrator Accounts",
                "Observed privileged / administrator accounts: ",
                0.84,
            ),
            "service_account": (
                "environment_fact",
                "Observed Service & Automation Accounts",
                "Observed non-human service accounts: ",
                0.82,
            ),
            "jump_host": (
                "environment_fact",
                "Observed Jump Hosts & Management Bastions",
                "Observed jump hosts / management bastions: ",
                0.84,
            ),
            "proxy_egress": (
                "environment_fact",
                "Observed Outbound Proxies, NAT & VPN Gateways",
                "Observed outbound proxy / gateway infrastructure: ",
                0.84,
            ),
            "crown_jewel": (
                "environment_fact",
                "Observed Critical & Crown-Jewel Assets",
                "Observed high-criticality assets: ",
                0.86,
            ),
            "fp_pattern": (
                "environment_fact",
                "High-Frequency Recurring Alert Rules",
                "Observed high-frequency recurring alert rules: ",
                0.76,
            ),
        }

        out: list[dict[str, Any]] = []
        for (role, tf, tv), items in by_role_tenant.items():
            cat, base_title, prefix, base_conf = role_specs.get(
                role,
                ("environment_fact", f"Discovered {role} Entities", "Observed SOC entities: ", 0.78),
            )
            title = f"{tf} {tv} — {base_title}" if (tf and tv) else base_title
            names = [str(it.get("name") or "") for it in items[:15] if it.get("name")]
            details = "; ".join(str(it.get("summary") or "") for it in items[:6] if it.get("summary"))
            avg_conf = max(
                base_conf,
                max((float(it.get("confidence", base_conf)) for it in items), default=base_conf),
            )
            is_non_alert = any(bool(it.get("non_alert_observation")) for it in items)
            content = strip_speculative_recommendations(f"{prefix}{', '.join(names)}. Details: {details}")
            extra_tags = [tf.lower(), tv.lower(), f"{tf.lower()}_{tv.lower()}"] if (tf and tv) else []
            if is_non_alert:
                extra_tags.extend(["non_alert_observation", "needs_review"])
            tags = sanitize_knowledge_tags([role, *extra_tags, *[n.lower() for n in names[:5]]], max_tags=8) or [role]
            fp_key = f"env_role:{role}:{tf.lower()}:{tv.lower()}" if tv else f"env_role:{role}"
            out.append(
                {
                    "fingerprint_key": fp_key,
                    "category": cat,
                    "title": title[:120],
                    "content": content[:1400],
                    "tags": tags,
                    "confidence": avg_conf,
                    "tenant_id": tv,
                    "tenant_field": tf,
                    "non_alert_observation": is_non_alert,
                }
            )
        return out
