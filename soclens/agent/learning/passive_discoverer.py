"""Passive read-only environment discovery from tool outputs."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import TYPE_CHECKING, Any

from soclens.agent.policy import (
    _normalize_env_tenant_fields,
)
from soclens.knowledge import (
    detect_unmapped_fields,
    extract_tenant_info,
    infer_concrete_index_from_spl,
    is_concrete_splunk_index,
    sanitize_knowledge_tags,
)

if TYPE_CHECKING:
    pass


from soclens.agent.learning.models import (
    _clamp_confidence,
    _compute_fingerprint,
    _flatten_strings,
)


class PassiveEnvironmentDiscoverer:
    """Zero-API-call structured fact extractor over read-only SOC tool outputs."""

    def extract(
        self,
        *,
        tool_name: str,
        tool_args: Mapping[str, Any] | None,
        tool_output: Any,
        tenant_fields: Sequence[str] | None = None,
    ) -> list[dict[str, Any]]:
        """Extract structured environment learning candidates from ``tool_output``."""
        if tool_output is None:
            return []
        if isinstance(tool_output, Mapping):
            if tool_output.get("ok") is False or tool_output.get("blocked") is True:
                return []
            if not tool_output:
                return []
        elif isinstance(tool_output, Sequence) and not isinstance(tool_output, (str, bytes)):
            if not tool_output:
                return []
        else:
            return []

        clean_tool = str(tool_name or "").strip().lower()
        outer_conf = (
            tool_output.get("confidence") if isinstance(tool_output, Mapping) else None
        )

        base: list[dict[str, Any]] = []
        if clean_tool == "splunk_list_indexes":
            base = self._extract_splunk_indexes(tool_output, outer_conf)
        elif clean_tool == "splunk_search":
            base = self._extract_splunk_search(tool_output, tool_args, outer_conf)
        elif clean_tool == "splunk_list_saved_searches":
            base = self._extract_splunk_saved_searches(tool_output, outer_conf)
        elif clean_tool in {"splunk_es_list_notables", "splunk_es_get_finding"}:
            base = self._extract_es_notables(tool_output, outer_conf)
        elif clean_tool in {"splunk_es_lookup_asset", "splunk_es_lookup_identity"}:
            base = self._extract_es_assets_identities(clean_tool, tool_output, outer_conf)
        elif clean_tool in {"s1_list_agents", "s1_get_agent", "s1_get_agent_details"}:
            base = self._extract_s1_agents(tool_output, outer_conf)
        elif clean_tool in {"s1_list_threats", "s1_get_threat_details"}:
            base = self._extract_s1_threats(tool_output, outer_conf)
        elif clean_tool == "rf_get_watchlists":
            base = self._extract_rf_watchlists(tool_output, outer_conf)
        elif clean_tool in {"rf_search_alerts", "rf_search_playbook_alerts"}:
            base = self._extract_rf_alerts(clean_tool, tool_output, outer_conf)

        extra = self._extract_tenant_and_fp_candidates(
            clean_tool=clean_tool,
            tool_output=tool_output,
            outer_conf=outer_conf,
            tenant_fields=tenant_fields,
        )
        if not extra:
            return base
        seen_fps = {str(item.get("fingerprint") or "") for item in base}
        merged = list(base)
        for cand in extra:
            fp = str(cand.get("fingerprint") or "")
            if fp and fp not in seen_fps:
                seen_fps.add(fp)
                merged.append(cand)
        return merged

    def extract_entity_graph(
        self,
        *,
        tool_name: str,
        tool_output: Any,
        storage: Any,
        tenant_fields: Sequence[str] | None = None,
    ) -> dict[str, int]:
        """Extract CIM/ES/S1/RF entities and edges from ``tool_output`` into ``storage``."""
        if storage is None or tool_output is None or not callable(getattr(storage, "upsert_entity", None)):
            return {"entities": 0, "edges": 0}
        if isinstance(tool_output, Mapping) and (tool_output.get("ok") is False or tool_output.get("blocked") is True):
            return {"entities": 0, "edges": 0}

        rows: list[Mapping[str, Any]] = []
        if isinstance(tool_output, Mapping):
            for key in ("results", "notables", "findings", "threats", "agents", "activities", "alerts", "entities", "assets", "identities", "items", "events"):
                val = tool_output.get(key)
                if isinstance(val, Sequence) and not isinstance(val, (str, bytes)):
                    rows.extend(r for r in val if isinstance(r, Mapping))
            if not rows:
                rows.append(tool_output)
        elif isinstance(tool_output, Sequence) and not isinstance(tool_output, (str, bytes)):
            rows.extend(r for r in tool_output if isinstance(r, Mapping))
        if not rows:
            return {"entities": 0, "edges": 0}

        from soclens.agent.learning.entity_extractors import (
            GraphExtractionBatch,
            extract_rf_entities,
            extract_s1_entities,
            extract_splunk_cim_entities,
            extract_splunk_es_entities,
        )

        batch = GraphExtractionBatch(tenant_fields=_normalize_env_tenant_fields(tenant_fields))
        clean_tool = str(tool_name or "").strip().lower()
        if clean_tool.startswith("splunk_es_"):
            extract_splunk_es_entities(rows, batch, source_tool=clean_tool)
            extract_splunk_cim_entities(rows, batch, source_tool=clean_tool)
        elif clean_tool.startswith("splunk_"):
            extract_splunk_cim_entities(rows, batch, source_tool=clean_tool)
            extract_splunk_es_entities(rows, batch, source_tool=clean_tool)
        elif clean_tool.startswith("s1_"):
            extract_s1_entities(rows, batch, source_tool=clean_tool)
        elif clean_tool.startswith("rf_"):
            extract_rf_entities(rows, batch, source_tool=clean_tool)
        return batch.persist(storage)

    def _extract_tenant_and_fp_candidates(
        self,
        *,
        clean_tool: str,
        tool_output: Any,
        outer_conf: Any,
        tenant_fields: Sequence[str] | None,
    ) -> list[dict[str, Any]]:
        """Passively extract configured tenant facts, FP baselines, and unmapped grouping fields."""
        rows = self._unwrap_items(
            tool_output,
            "results",
            "notables",
            "findings",
            "items",
            "data",
            "threats",
            "agents",
            "assets",
            "identities",
            "alerts",
            "history",
        )
        if not rows:
            return []

        eff_tenants = _normalize_env_tenant_fields(tenant_fields) if tenant_fields is not None else None
        by_tenant: dict[tuple[str, str], dict[str, set[str]]] = {}
        observed_keys: list[str] = []
        closed_rule_counts: dict[tuple[str, str], int] = {}

        scanner_cues = ("nessus", "tenable", "qualys", "rapid7", "nexpose", "openvas", "scanner")
        rmm_cues = ("sccm", "intune", "mecm", "connectwise", "automate", "datto", "ninja", "kaseya", "bigfix", "ansible", "pdq")
        backup_cues = ("rubrik", "veeam", "commvault", "cohesity", "acronis", "datto")
        admin_cues = ("admin", "privileged", "domain admin", "itops", "secops", "jump")
        benign_verdicts = {"benign", "false_positive", "false positive", "closed", "resolved", "benign_positive"}

        for row in rows[:60]:
            for k in row.keys():
                ks = str(k).strip()
                if ks and ks not in observed_keys:
                    observed_keys.append(ks)
            t_field, t_val = extract_tenant_info(row, configured_fields=eff_tenants)
            row_blob = _flatten_strings(row, limit=800).lower()

            if t_field and t_val:
                bucket = by_tenant.setdefault(
                    (t_field, t_val),
                    {"indexes": set(), "hosts": set(), "users": set(), "roles": set(), "rules": set()},
                )
                idx = str(row.get("index") or row.get("orig_index") or "").strip()
                if is_concrete_splunk_index(idx):
                    bucket["indexes"].add(idx)
                host = str(row.get("host") or row.get("dest") or row.get("src") or row.get("computerName") or row.get("nt_host") or "").strip()
                if host:
                    bucket["hosts"].add(host)
                user = str(row.get("user") or row.get("identity") or row.get("username") or "").strip()
                if user:
                    bucket["users"].add(user)
                rule = str(row.get("rule_name") or row.get("orig_rule_title") or row.get("title") or row.get("search_name") or "").strip()
                if rule:
                    bucket["rules"].add(rule)
                if any(c in row_blob for c in scanner_cues):
                    bucket["roles"].add("Vulnerability Scanner")
                if any(c in row_blob for c in rmm_cues):
                    bucket["roles"].add("RMM / Patch Management")
                if any(c in row_blob for c in backup_cues):
                    bucket["roles"].add("Backup Infrastructure")
                if any(c in row_blob for c in admin_cues):
                    bucket["roles"].add("Privileged / Admin Activity")

            if clean_tool in {"local_search_alerts_history", "splunk_es_list_notables", "splunk_es_get_finding"}:
                verdict = str(
                    row.get("status_label")
                    or row.get("disposition_label")
                    or row.get("status")
                    or row.get("verdict")
                    or row.get("analyst_verdict")
                    or ""
                ).strip().lower()
                rule_title = str(
                    row.get("title") or row.get("rule_name") or row.get("orig_rule_title") or ""
                ).strip()
                if rule_title and any(v in verdict for v in benign_verdicts):
                    tenant_label = f"{t_field}={t_val}" if t_field and t_val else "global"
                    closed_rule_counts[(rule_title, tenant_label)] = (
                        closed_rule_counts.get((rule_title, tenant_label), 0) + 1
                    )

        candidates: list[dict[str, Any]] = []
        for (t_field, t_val), info in list(by_tenant.items())[:10]:
            facts: list[str] = []
            if info["roles"]:
                facts.append("Observed roles/baseline: " + ", ".join(sorted(info["roles"])))
            if info["indexes"]:
                facts.append("Concrete Splunk index(es): " + ", ".join(sorted(info["indexes"])[:6]))
            if info["hosts"]:
                facts.append("Key hosts/endpoints: " + ", ".join(sorted(info["hosts"])[:6]))
            if info["users"]:
                facts.append("Observed accounts/identities: " + ", ".join(sorted(info["users"])[:6]))
            if info["rules"]:
                facts.append("Related detection rules: " + ", ".join(sorted(info["rules"])[:4]))
            if not facts:
                continue
            candidates.append(
                {
                    "fingerprint": _compute_fingerprint("environment_fact", f"tenant_env:{t_field.lower()}:{t_val.lower()}"),
                    "category": "environment_fact",
                    "title": f"Tenant Context ({t_field} {t_val})",
                    "content": f"Observed telemetry for {t_field}={t_val}. " + " | ".join(facts),
                    "tags": sanitize_knowledge_tags(["tenant", t_field, t_val, clean_tool], max_tags=8),
                    "tenant_id": t_val,
                    "tenant_field": t_field,
                    "tenant_scope": "tenant",
                    "tenant_indexes": sorted(info["indexes"])[:20],
                    "tenant_hosts": sorted(info["hosts"])[:20],
                    "tenant_users": sorted(info["users"])[:20],
                    "confidence": _clamp_confidence(outer_conf, 0.80),
                    "entity_tokens": [t_field.lower(), t_val.lower()],
                    "raw_blob": _flatten_strings(rows[:10], limit=1200),
                }
            )

        for (rule_title, tenant_label), count in list(closed_rule_counts.items())[:5]:
            if count < 2:
                continue
            candidates.append(
                {
                    "fingerprint": _compute_fingerprint("benign_tool", f"fp_rule:{tenant_label}:{rule_title.lower()}"),
                    "category": "benign_tool",
                    "title": f"Recurring Benign Rule: {rule_title[:70]} ({tenant_label})",
                    "content": (
                        f"Rule '{rule_title}' has {count} recent closed/benign occurrences "
                        f"(scope: {tenant_label}). Validate matching approved activity before escalating."
                    ),
                    "tags": sanitize_knowledge_tags(["false_positive", "alert_fatigue", tenant_label], max_tags=8),
                    "confidence": 0.78,
                    "entity_tokens": [rule_title.lower()[:40], tenant_label.lower()],
                    "raw_blob": f"{rule_title} ({tenant_label}) x{count}",
                }
            )

        unmapped_res = detect_unmapped_fields(observed_keys, configured_fields=eff_tenants)
        unmapped_fields = unmapped_res.get("unmapped_candidates") or []
        if unmapped_fields:
            field_list = ", ".join(unmapped_fields[:8])
            candidates.append(
                {
                    "fingerprint": _compute_fingerprint("environment_fact", f"unmapped_fields:{clean_tool}:{field_list}"),
                    "category": "environment_fact",
                    "title": f"Unmapped Grouping Fields Detected ({clean_tool})",
                    "content": (
                        f"Telemetry from {clean_tool} contains potential tenant/grouping fields not in the active "
                        f"tenant field list: {field_list}. Consider mapping or adding relevant keys to Tenant Fields."
                    ),
                    "tags": sanitize_knowledge_tags(["unmapped_data", "tenant_fields", *unmapped_fields[:4]], max_tags=8),
                    "confidence": 0.70,
                    "entity_tokens": [f.lower() for f in unmapped_fields[:6]],
                    "raw_blob": field_list,
                }
            )
        return candidates

    @staticmethod
    def _unwrap_items(tool_output: Any, *keys: str) -> list[Mapping[str, Any]]:
        single_object_keys = (
            "name",
            "rule_name",
            "orig_rule_title",
            "siteName",
            "siteId",
            "osType",
            "osName",
            "processName",
            "threatInfo",
            "computerName",
        )
        if isinstance(tool_output, Sequence) and not isinstance(tool_output, (str, bytes)):
            return [item for item in tool_output if isinstance(item, Mapping)]
        if isinstance(tool_output, Mapping):
            for key in keys:
                val = tool_output.get(key)
                if isinstance(val, Sequence) and not isinstance(val, (str, bytes)):
                    return [item for item in val if isinstance(item, Mapping)]
                if isinstance(val, Mapping):
                    nested = val.get("results") or val.get("items") or val.get("data")
                    if isinstance(nested, Sequence) and not isinstance(nested, (str, bytes)):
                        return [item for item in nested if isinstance(item, Mapping)]
                    if any(k in val for k in single_object_keys):
                        return [val]
            if any(k in tool_output for k in single_object_keys):
                return [tool_output]
        return []

    @staticmethod
    def _format_sourcetype_bullet(
        index_name: str,
        sourcetype: str,
        *,
        event_count: Any = None,
        fields: Sequence[str] = (),
    ) -> str:
        meta_parts: list[str] = []
        if event_count is not None and str(event_count) != "":
            try:
                meta_parts.append(f"events={int(event_count)}")
            except (TypeError, ValueError):
                pass
        clean_fields = [
            str(f).strip()
            for f in fields
            if str(f).strip() and str(f).strip() not in {"_raw", "_time", "index", "sourcetype"}
        ]
        if clean_fields:
            meta_parts.append("fields: " + ", ".join(clean_fields[:10]))
        meta_parts.append(f'query: index={index_name} sourcetype="{sourcetype}"')
        return f"- {sourcetype} | " + " | ".join(meta_parts)

    def _extract_splunk_indexes(self, tool_output: Any, outer_conf: Any) -> list[dict[str, Any]]:
        items = self._unwrap_items(tool_output, "indexes", "results", "data")
        raw_st_val = tool_output.get("index_sourcetype_map") if isinstance(tool_output, Mapping) else None
        raw_st_map: Mapping[Any, Any] = raw_st_val if isinstance(raw_st_val, Mapping) else {}
        candidates: list[dict[str, Any]] = []
        seen_names: set[str] = set()
        for idx in items[:30]:
            name = str(idx.get("name") or idx.get("title") or "").strip()
            if not is_concrete_splunk_index(name) or name in seen_names:
                continue
            seen_names.add(name)
            raw_count = idx.get("totalEventCount", idx.get("total_event_count"))
            count_str = ""
            state = "active"
            if raw_count is not None:
                try:
                    cnt = int(raw_count)
                    state = "active" if cnt > 0 else "empty"
                    count_str = f" (events={cnt})"
                except (TypeError, ValueError):
                    pass
            if idx.get("disabled") is True:
                state = "disabled"
            extra_notes: list[str] = []
            for extra_k in ("description", "note", "datatype"):
                extra_v = idx.get(extra_k)
                if isinstance(extra_v, str) and extra_v.strip():
                    extra_notes.append(f"{extra_k}: {extra_v.strip()}")
            note_suffix = f" — {'; '.join(extra_notes)}" if extra_notes else ""

            mapped_sts: list[str] = []
            st_bullets: list[str] = []
            raw_sts = idx.get("sourcetypes") or raw_st_map.get(name) or []
            if isinstance(raw_sts, Sequence) and not isinstance(raw_sts, (str, bytes)):
                for st_entry in raw_sts[:30]:
                    if isinstance(st_entry, Mapping):
                        st_name = str(st_entry.get("sourcetype") or st_entry.get("name") or "").strip()
                        st_cnt = st_entry.get("event_count", st_entry.get("count"))
                        st_fields = st_entry.get("fields") or ()
                    else:
                        st_name = str(st_entry or "").strip()
                        st_cnt = None
                        st_fields = ()
                    if not st_name or st_name == "*" or st_name in mapped_sts:
                        continue
                    mapped_sts.append(st_name)
                    st_bullets.append(
                        self._format_sourcetype_bullet(
                            name,
                            st_name,
                            event_count=st_cnt,
                            fields=st_fields if isinstance(st_fields, Sequence) and not isinstance(st_fields, (str, bytes)) else (),
                        )
                    )

            header = (
                f"Splunk index '{name}' is {state}{count_str}{note_suffix}. "
                f"Always target index={name} directly (avoid wildcard index scans)."
            )
            if st_bullets:
                content = f"{header}\nMapped Sourcetypes:\n" + "\n".join(st_bullets)
            else:
                content = f"{header}\nMapped Sourcetypes: (discover sourcetypes under index={name})"

            conf = _clamp_confidence(
                idx.get("confidence", outer_conf),
                0.85 if st_bullets else (0.75 if state == "active" else 0.65),
            )
            candidates.append(
                {
                    "fingerprint": _compute_fingerprint("environment_fact", f"splunk_index:{name}"),
                    "category": "environment_fact",
                    "title": f"Splunk Index Map: {name}",
                    "content": content,
                    "tags": sanitize_knowledge_tags(["splunk", "index_map", name, *mapped_sts[:5]], max_tags=8),
                    "confidence": conf,
                    "entity_tokens": [name.lower(), *[s.lower() for s in mapped_sts[:5]]],
                    "raw_blob": _flatten_strings({"idx": idx, "sourcetypes": list(raw_sts[:20]) if isinstance(raw_sts, Sequence) and not isinstance(raw_sts, (str, bytes)) else []}),
                    "merge_mode": "index_map",
                }
            )
        return candidates

    def _extract_splunk_search(
        self,
        tool_output: Any,
        tool_args: Mapping[str, Any] | None,
        outer_conf: Any,
    ) -> list[dict[str, Any]]:
        if not isinstance(tool_output, Mapping):
            return []
        rows = tool_output.get("results")
        if not isinstance(rows, Sequence) or isinstance(rows, (str, bytes)):
            return []

        spl_query = str((tool_args or {}).get("spl") or tool_output.get("query") or "")
        inferred_idx = infer_concrete_index_from_spl(spl_query)

        # Group discovered sourcetypes strictly under concrete non-wildcard indexes.
        by_index: dict[str, dict[str, dict[str, Any]]] = {}
        raw_blobs: dict[str, list[str]] = {}
        for row in rows[:50]:
            if not isinstance(row, Mapping):
                continue
            row_idx = str(row.get("index") or row.get("orig_index") or "").strip()
            index_name = row_idx if is_concrete_splunk_index(row_idx) else inferred_idx
            if not is_concrete_splunk_index(index_name):
                # Never emit orphan index=* sourcetype learnings.
                continue
            sourcetype = str(row.get("sourcetype") or "").strip()
            if not sourcetype or sourcetype == "*":
                continue
            st_bucket = by_index.setdefault(index_name, {})
            st_info = st_bucket.setdefault(sourcetype, {"fields": [], "count": row.get("count")})
            for k in list(row.keys())[:15]:
                ks = str(k).strip()
                if ks and ks not in st_info["fields"] and ks not in {"_raw", "_time", "index", "sourcetype"}:
                    st_info["fields"].append(ks)
            if st_info.get("count") is None and row.get("count") is not None:
                st_info["count"] = row.get("count")
            raw_blobs.setdefault(index_name, []).append(_flatten_strings(row, limit=800))

        candidates: list[dict[str, Any]] = []
        for index_name, st_map in by_index.items():
            st_names = list(st_map.keys())
            bullets = [
                self._format_sourcetype_bullet(
                    index_name,
                    st_name,
                    event_count=st_info.get("count"),
                    fields=st_info.get("fields") or (),
                )
                for st_name, st_info in list(st_map.items())[:30]
            ]
            content = (
                f"Splunk index '{index_name}' is active. Always target index={index_name} directly (avoid wildcard index scans).\n"
                "Mapped Sourcetypes:\n" + "\n".join(bullets)
            )
            candidates.append(
                {
                    "fingerprint": _compute_fingerprint("environment_fact", f"splunk_index:{index_name}"),
                    "category": "environment_fact",
                    "title": f"Splunk Index Map: {index_name}",
                    "content": content,
                    "tags": sanitize_knowledge_tags(["splunk", "index_map", index_name, *st_names[:5]], max_tags=8),
                    "confidence": _clamp_confidence(outer_conf, 0.78),
                    "entity_tokens": [index_name.lower(), *[s.lower() for s in st_names[:5]]],
                    "raw_blob": "\n".join(raw_blobs.get(index_name) or [])[:3000],
                    "merge_mode": "index_map",
                }
            )
        return candidates

    def _extract_splunk_saved_searches(
        self, tool_output: Any, outer_conf: Any
    ) -> list[dict[str, Any]]:
        items = self._unwrap_items(tool_output, "saved_searches", "results", "data")
        candidates: list[dict[str, Any]] = []
        for item in items[:20]:
            name = str(item.get("name") or "").strip()
            if not name:
                continue
            app = str(item.get("app") or "").strip()
            candidates.append(
                {
                    "fingerprint": _compute_fingerprint("environment_fact", f"splunk_saved:{name}"),
                    "category": "environment_fact",
                    "title": f"Splunk Saved Search: {name}",
                    "content": f"Splunk saved search '{name}' configured (app={app or 'default'}).",
                    "tags": ["splunk", "saved_search", *(t for t in (app,) if t)],
                    "confidence": _clamp_confidence(item.get("confidence", outer_conf), 0.75),
                    "entity_tokens": [name.lower()],
                    "raw_blob": _flatten_strings(item),
                }
            )
        return candidates

    def _extract_es_notables(self, tool_output: Any, outer_conf: Any) -> list[dict[str, Any]]:
        items = self._unwrap_items(tool_output, "notables", "findings", "results", "data")
        seen_rules: set[str] = set()
        candidates: list[dict[str, Any]] = []
        for item in items[:20]:
            rule = str(
                item.get("rule_name") or item.get("orig_rule_title") or item.get("title") or ""
            ).strip()
            if not rule or rule.lower() in seen_rules:
                continue
            seen_rules.add(rule.lower())
            domain = str(item.get("security_domain") or "threat").strip()
            urgency = str(item.get("urgency") or item.get("severity") or "medium").strip()
            candidates.append(
                {
                    "fingerprint": _compute_fingerprint("environment_fact", f"es_rule:{rule}"),
                    "category": "environment_fact",
                    "title": f"Splunk ES Correlation Rule: {rule}",
                    "content": (
                        f"Splunk ES correlation rule '{rule}' active "
                        f"(security_domain={domain}, urgency={urgency})."
                    ),
                    "tags": ["splunk_es", "correlation_rule", domain],
                    "confidence": _clamp_confidence(item.get("confidence", outer_conf), 0.75),
                    "entity_tokens": [rule.lower()],
                    "raw_blob": _flatten_strings(item),
                }
            )
        return candidates

    def _extract_es_assets_identities(
        self, clean_tool: str, tool_output: Any, outer_conf: Any
    ) -> list[dict[str, Any]]:
        items = self._unwrap_items(tool_output, "assets", "identities", "results", "data")
        candidates: list[dict[str, Any]] = []
        kind = "asset" if "asset" in clean_tool else "identity"
        for item in items[:15]:
            ident = str(
                item.get("nt_host")
                or item.get("dns")
                or item.get("ip")
                or item.get("identity")
                or item.get("email")
                or ""
            ).strip()
            if not ident:
                continue
            bunit = str(item.get("bunit") or item.get("owner") or "").strip()
            prio = str(item.get("priority") or "").strip()
            candidates.append(
                {
                    "fingerprint": _compute_fingerprint(
                        "environment_fact", f"es_{kind}:{ident}"
                    ),
                    "category": "environment_fact",
                    "title": f"Splunk ES {kind.title()}: {ident}",
                    "content": (
                        f"Splunk ES {kind} '{ident}' observed "
                        f"(priority={prio or 'normal'}, owner/bunit={bunit or 'unspecified'})."
                    ),
                    "tags": ["splunk_es", kind],
                    "confidence": _clamp_confidence(item.get("confidence", outer_conf), 0.75),
                    "entity_tokens": [ident.lower()],
                    "raw_blob": _flatten_strings(item),
                }
            )
        return candidates

    def _extract_s1_agents(self, tool_output: Any, outer_conf: Any) -> list[dict[str, Any]]:
        items = self._unwrap_items(tool_output, "agents", "data", "results")
        seen_site_os: set[tuple[str, str]] = set()
        candidates: list[dict[str, Any]] = []
        for agent in items[:30]:
            site = str(agent.get("siteName") or agent.get("siteId") or "").strip()
            os_type = str(agent.get("osType") or agent.get("osName") or "").strip()
            if not site and not os_type:
                continue
            key = (site or "Default", os_type or "unknown")
            if key in seen_site_os:
                continue
            seen_site_os.add(key)
            candidates.append(
                {
                    "fingerprint": _compute_fingerprint(
                        "environment_fact", f"s1_site_os:{key[0]}:{key[1]}"
                    ),
                    "category": "environment_fact",
                    "title": f"SentinelOne Site & OS: {key[0]} ({key[1]})",
                    "content": (
                        f"SentinelOne site '{key[0]}' hosts endpoints running '{key[1]}'."
                    ),
                    "tags": ["sentinelone", "site", key[0], key[1]],
                    "confidence": _clamp_confidence(agent.get("confidence", outer_conf), 0.75),
                    "entity_tokens": [key[0].lower(), key[1].lower()],
                    "raw_blob": _flatten_strings(agent),
                }
            )
        return candidates

    def _extract_s1_threats(self, tool_output: Any, outer_conf: Any) -> list[dict[str, Any]]:
        items = self._unwrap_items(tool_output, "threats", "data", "results")
        candidates: list[dict[str, Any]] = []
        for item in items[:20]:
            threat_info = item.get("threatInfo")
            ti = threat_info if isinstance(threat_info, Mapping) else {}
            agent_info = item.get("agentDetectionInfo")
            ai = agent_info if isinstance(agent_info, Mapping) else {}

            proc = str(
                item.get("processName")
                or ti.get("processName")
                or item.get("threatName")
                or ti.get("threatName")
                or ""
            ).strip()
            if not proc:
                continue
            classification = str(
                item.get("classification") or ti.get("classification") or ""
            ).strip()
            signer = str(
                item.get("signerIdentity")
                or ti.get("signerIdentity")
                or item.get("publisherName")
                or ti.get("publisherName")
                or ""
            ).strip()
            site = str(item.get("siteName") or ai.get("siteName") or "").strip()
            raw_conf = item.get("confidence", outer_conf)
            if raw_conf is None:
                lvl = str(ti.get("confidenceLevel") or "").strip().lower()
                if lvl in {"malicious", "high"}:
                    raw_conf = 0.85
                elif lvl in {"suspicious", "medium"}:
                    raw_conf = 0.65
            conf = _clamp_confidence(raw_conf, 0.70)
            is_benign_signed = bool(signer) and "benign" in classification.lower()
            category = "benign_tool" if is_benign_signed else "environment_fact"
            details = [p for p in (classification, f"signer={signer}" if signer else "", f"site={site}" if site else "") if p]
            detail_str = f" ({', '.join(details)})" if details else ""
            candidates.append(
                {
                    "fingerprint": _compute_fingerprint(category, f"s1_process:{proc}"),
                    "category": category,
                    "title": f"SentinelOne Observed Process: {proc}",
                    "content": f"SentinelOne telemetry observed '{proc}'{detail_str}.",
                    "tags": ["sentinelone", "process", proc],
                    "confidence": conf,
                    "entity_tokens": [proc.lower()],
                    "raw_blob": _flatten_strings(item),
                }
            )
        return candidates

    def _extract_rf_watchlists(self, tool_output: Any, outer_conf: Any) -> list[dict[str, Any]]:
        items = self._unwrap_items(tool_output, "watchlists", "data", "results")
        candidates: list[dict[str, Any]] = []
        for wl in items[:25]:
            name = str(wl.get("name") or wl.get("title") or "").strip()
            if not name:
                continue
            wl_id = str(wl.get("id") or "").strip()
            wl_type = str(wl.get("type") or "watchlist").strip()
            conf = _clamp_confidence(wl.get("confidence", outer_conf), 0.75)
            candidates.append(
                {
                    "fingerprint": _compute_fingerprint("watchlist", f"rf_watchlist:{name}"),
                    "category": "watchlist",
                    "title": f"Recorded Future Watchlist: {name}",
                    "content": (
                        f"Recorded Future watchlist '{name}' "
                        f"(id={wl_id or 'unknown'}, type={wl_type}) is configured."
                    ),
                    "tags": ["recorded_future", "watchlist", name],
                    "confidence": conf,
                    "entity_tokens": [name.lower()],
                    "raw_blob": _flatten_strings(wl),
                }
            )
        return candidates

    def _extract_rf_alerts(
        self, clean_tool: str, tool_output: Any, outer_conf: Any
    ) -> list[dict[str, Any]]:
        items = self._unwrap_items(tool_output, "data", "results", "alerts")
        seen_rules: set[str] = set()
        candidates: list[dict[str, Any]] = []
        for item in items[:20]:
            rule_obj = item.get("rule")
            rule_name = (
                str(rule_obj.get("name") or "").strip()
                if isinstance(rule_obj, Mapping)
                else str(item.get("rule_name") or item.get("category") or item.get("title") or "").strip()
            )
            if not rule_name or rule_name.lower() in seen_rules:
                continue
            seen_rules.add(rule_name.lower())
            candidates.append(
                {
                    "fingerprint": _compute_fingerprint("environment_fact", f"rf_rule:{rule_name}"),
                    "category": "environment_fact",
                    "title": f"Recorded Future Alert Rule: {rule_name}",
                    "content": (
                        f"Recorded Future alert rule '{rule_name}' observed via {clean_tool}."
                    ),
                    "tags": ["recorded_future", "alert_rule"],
                    "confidence": _clamp_confidence(item.get("confidence", outer_conf), 0.75),
                    "entity_tokens": [rule_name.lower()],
                    "raw_blob": _flatten_strings(item),
                }
            )
        return candidates
