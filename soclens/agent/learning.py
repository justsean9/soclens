"""Hermes-inspired SOC self-learning, base-knowledge seeding, and passive discovery."""

from __future__ import annotations

import hashlib
import re
import threading
import time
import uuid
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal

from soclens.agent_audit import AuditEntry, AuditLogStore, redact_sensitive_data
from soclens.agent_guards import (
    LearningGuardResult,
    PromptAndSecretGuard,
    scan_candidate,
)
from soclens.agent_policy import (
    AIPolicyStore,
    LearningMode,
    _normalize_env_tenant_fields,
    _normalize_learning_mode,
)
from soclens.config import get_workspace_dir
from soclens.knowledge_ai import (
    SplunkEnvironmentScanner,
    detect_unmapped_fields,
    draft_lesson_with_ai,
    extract_tenant_info,
    infer_concrete_index_from_spl,
    is_concrete_splunk_index,
    resolve_tenant_binding,
    sanitize_knowledge_tags,
    strip_speculative_recommendations,
    synthesize_chat_turn_lesson,
    synthesize_takeaway_lesson,
)

if TYPE_CHECKING:
    from soclens.storage import StorageManager

VALID_LEARNING_CATEGORIES: tuple[str, ...] = (
    "environment_fact",
    "playbook",
    "escalation_rule",
    "benign_tool",
    "watchlist",
    "takeaway",
)
VALID_LEARNING_SOURCES: tuple[str, ...] = (
    "base_seed",
    "passive_discovery",
    "manual_learn",
    "ai_takeaway",
)
VALID_LEARNING_STATUSES: tuple[str, ...] = (
    "pending",
    "active",
    "rolled_back",
    "blocked",
)

_QUERY_TOKEN_RE = re.compile(r"[a-z0-9_.-]{2,}")
_MD_HEADING_RE = re.compile(r"^\s{0,3}#+\s+(.+?)\s*$")


@dataclass
class SOCLearningEntry:
    """Single persisted SOC knowledge, playbook, or passively learned fact."""

    id: str
    fingerprint: str
    category: str
    title: str
    content: str
    source: str
    status: str
    confidence: float = 1.0
    seen_count: int = 1
    use_count: int = 0
    pinned: bool = False
    tags: list[str] = field(default_factory=list)
    tenant_id: str = ""
    tenant_field: str = ""
    tenant_scope: str = "unmapped"
    created_by: str = ""
    created_at: float = 0.0
    updated_at: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        """Serialize entry into a JSON-safe dictionary."""
        return {
            "id": self.id,
            "fingerprint": self.fingerprint,
            "category": self.category,
            "title": self.title,
            "content": self.content,
            "source": self.source,
            "status": self.status,
            "confidence": float(self.confidence),
            "seen_count": int(self.seen_count),
            "use_count": int(self.use_count),
            "pinned": bool(self.pinned),
            "tags": list(self.tags),
            "tenant_id": self.tenant_id,
            "tenant_field": self.tenant_field,
            "tenant_scope": self.tenant_scope,
            "created_by": self.created_by,
            "created_at": float(self.created_at),
            "updated_at": float(self.updated_at),
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> SOCLearningEntry:
        """Construct ``SOCLearningEntry`` from a storage mapping."""
        raw_tags = raw.get("tags")
        tags = [str(t) for t in raw_tags] if isinstance(raw_tags, Sequence) and not isinstance(raw_tags, (str, bytes)) else []
        raw_tid = str(raw.get("tenant_id") or "").strip()
        raw_tfield = str(raw.get("tenant_field") or "").strip()
        raw_tscope = str(raw.get("tenant_scope") or "").strip().lower()
        if raw_tid:
            eff_scope = "tenant"
        elif raw_tscope in ("global", "tenant", "unmapped"):
            eff_scope = raw_tscope
        else:
            eff_scope = "unmapped"
        return cls(
            id=str(raw.get("id") or ""),
            fingerprint=str(raw.get("fingerprint") or ""),
            category=str(raw.get("category") or "environment_fact"),
            title=str(raw.get("title") or ""),
            content=str(raw.get("content") or ""),
            source=str(raw.get("source") or "manual_learn"),
            status=str(raw.get("status") or "active"),
            confidence=float(raw.get("confidence", 1.0)),
            seen_count=int(raw.get("seen_count", 1)),
            use_count=int(raw.get("use_count", 0)),
            pinned=bool(raw.get("pinned", False)),
            tags=tags,
            tenant_id=raw_tid,
            tenant_field=raw_tfield,
            tenant_scope=eff_scope,
            created_by=str(raw.get("created_by") or ""),
            created_at=float(raw.get("created_at", 0.0)),
            updated_at=float(raw.get("updated_at", 0.0)),
        )


def _compute_fingerprint(category: str, key: str) -> str:
    return hashlib.sha256(f"{category}:{key.strip().lower()}".encode()).hexdigest()[:32]


def _normalize_category(category: str | None) -> str:
    clean = str(category or "environment_fact").strip().lower()
    if clean in VALID_LEARNING_CATEGORIES:
        return clean
    return "environment_fact"


def _clamp_confidence(value: Any, default: float = 0.75) -> float:
    if isinstance(value, bool):
        return default
    try:
        num = float(value)
    except (TypeError, ValueError):
        return default
    return max(0.0, min(1.0, num))


def _flatten_strings(obj: Any, *, limit: int = 4000) -> str:
    parts: list[str] = []

    def _walk(val: Any) -> None:
        if sum(len(p) for p in parts) >= limit:
            return
        if isinstance(val, str):
            clean = val.strip()
            if clean:
                parts.append(clean)
        elif isinstance(val, Mapping):
            for v in val.values():
                _walk(v)
        elif isinstance(val, Sequence) and not isinstance(val, (bytes, bytearray)):
            for item in val:
                _walk(item)

    _walk(obj)
    return "\n".join(parts)[:limit]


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


class SOCLearningManager:
    """Manages SOCLens base knowledge, frozen prompt snapshots, discovery, and lifecycle."""

    def __init__(
        self,
        storage: StorageManager | Callable[[], Any | None] | None = None,
        *,
        workspace_dir: Path | str | None = None,
        policy_store: AIPolicyStore | None = None,
        audit_store: AuditLogStore | None = None,
    ) -> None:
        self._storage_ref = storage
        self._workspace_dir = (
            Path(workspace_dir).expanduser() if workspace_dir is not None else get_workspace_dir()
        )
        self._policy_store = policy_store
        self._audit_store = audit_store
        self._fallback_storage: StorageManager | None = None
        self._fallback_policy_store: AIPolicyStore | None = None
        self._fallback_audit_store: AuditLogStore | None = None
        self._guard = PromptAndSecretGuard()
        self._discoverer = PassiveEnvironmentDiscoverer()
        self._env_scanner = SplunkEnvironmentScanner(self)
        self._lock = threading.RLock()
        self._frozen_entries: list[SOCLearningEntry] | None = None

    @property
    def workspace_dir(self) -> Path:
        return self._workspace_dir

    def rebind_workspace(self, workspace_dir: Path | str) -> None:
        """Update the workspace root for Base Info loading and reset the frozen snapshot."""
        with self._lock:
            self._workspace_dir = Path(workspace_dir).expanduser()
            self._frozen_entries = None

    def _resolve_storage(self) -> Any:
        raw = self._storage_ref
        if raw is not None:
            if hasattr(raw, "_mock_return_value"):
                return raw
            if callable(raw):
                try:
                    resolved = raw()
                    if resolved is not None:
                        return resolved
                except Exception:
                    pass
            else:
                return raw
        if self._fallback_storage is None:
            from soclens.storage import DatabaseConfig, StorageManager

            db_path = self._workspace_dir / ".soclens_cache" / "soclens.db"
            stor = StorageManager(DatabaseConfig(sqlite_path=db_path))
            stor.ensure_schema()
            self._fallback_storage = stor
        return self._fallback_storage

    def _resolve_policy_store(self) -> AIPolicyStore:
        if self._policy_store is not None:
            return self._policy_store
        if self._fallback_policy_store is None:
            stor = self._resolve_storage()
            self._fallback_policy_store = AIPolicyStore(storage=stor)
        return self._fallback_policy_store

    def _resolve_audit_store(self) -> AuditLogStore:
        if self._audit_store is not None:
            return self._audit_store
        if self._fallback_audit_store is None:
            stor = self._resolve_storage()
            self._fallback_audit_store = AuditLogStore(storage=stor)
        return self._fallback_audit_store

    def _audit(
        self,
        *,
        event_type: Literal["decision", "policy_change", "blocked_action"],
        reason: str,
        allowed: bool | None = True,
        tool_name: str = "learning_manager",
        event_key: str = "",
        actor: str = "",
        payload: dict[str, Any] | None = None,
    ) -> None:
        audit_store = self._resolve_audit_store()
        safe_payload = dict(payload or {})
        if actor:
            safe_payload["actor"] = actor
        audit_store.append(
            AuditEntry(
                entry_id="",
                timestamp="",
                run_id="learning",
                event_key=event_key,
                provider="soclens",
                mode="learning",
                event_type=event_type,
                tool_name=tool_name,
                allowed=allowed,
                reason=str(redact_sensitive_data(reason)),
                payload=safe_payload,
                analyst_id=actor,
            )
        )

    def get_learning_mode(self) -> LearningMode:
        """Return the active learning mode (``'manual'`` default or ``'auto'``)."""
        try:
            policy = self._resolve_policy_store().load()
            return _normalize_learning_mode(getattr(policy, "learning_mode", "manual"))
        except Exception:
            return "manual"

    def set_learning_mode(self, mode: str, *, actor: str = "analyst") -> LearningMode:
        """Persist ``learning_mode`` (``'manual'`` or ``'auto'``) and record an audit event."""
        raw_clean = str(mode or "").strip().lower()
        if raw_clean not in {"manual", "auto"}:
            raise ValueError(f"Invalid learning_mode {mode!r}; expected 'manual' or 'auto'.")
        normalized: LearningMode = "auto" if raw_clean == "auto" else "manual"
        self._resolve_policy_store().update(learning_mode=normalized)
        self._audit(
            event_type="policy_change",
            tool_name="learning_mode",
            allowed=None,
            reason=f"Learning mode set to {normalized!r}",
            actor=actor,
            payload={"field": "learning_mode", "value": normalized},
        )
        return normalized

    def scan_candidate(self, text: str) -> LearningGuardResult:
        """Run invisible-Unicode, prompt-injection, and credential redaction guards."""
        return self._guard.scan_candidate(text)

    def reset_frozen_snapshot(self) -> None:
        """Clear the session-cached frozen snapshot so the next call rebuilds it."""
        with self._lock:
            self._frozen_entries = None

    def load_base_knowledge(
        self, workspace_dir: Path | str | None = None
    ) -> list[SOCLearningEntry]:
        """Load ``BASE_ENVIRONMENT.md`` and ``playbooks/*.md`` into ``source='base_seed'``."""
        root = Path(workspace_dir).expanduser() if workspace_dir is not None else self._workspace_dir
        knowledge_dir = root / ".soclens_cache" / "knowledge"
        with self._lock:
            self._workspace_dir = root
            self._frozen_entries = None
            if not knowledge_dir.is_dir():
                return []

            files_to_read: list[tuple[Path, str, str]] = []
            base_file = knowledge_dir / "BASE_ENVIRONMENT.md"
            if base_file.is_file():
                files_to_read.append((base_file, "BASE_ENVIRONMENT.md", "environment_fact"))
            playbooks_dir = knowledge_dir / "playbooks"
            if playbooks_dir.is_dir():
                for pb_path in sorted(playbooks_dir.glob("*.md")):
                    if pb_path.is_file():
                        files_to_read.append(
                            (pb_path, f"playbooks/{pb_path.name}", "playbook")
                        )

            if not files_to_read:
                return []

            stor = self._resolve_storage()
            loaded_entries: list[SOCLearningEntry] = []

            for file_path, rel_name, category in files_to_read:
                try:
                    raw_text = file_path.read_text(encoding="utf-8-sig").lstrip("\ufeff").strip()
                except OSError:
                    continue
                if not raw_text:
                    continue

                lines = raw_text.splitlines()
                first_heading = ""
                for line in lines:
                    m = _MD_HEADING_RE.match(line)
                    if m:
                        first_heading = m.group(1).strip()
                        break
                title = first_heading or file_path.stem.replace("_", " ").replace("-", " ").title()

                guard = self.scan_candidate(f"{title}\n{raw_text}")
                if not guard.allowed:
                    self._audit(
                        event_type="blocked_action",
                        allowed=False,
                        tool_name="load_base_knowledge",
                        event_key=f"base_seed:{rel_name}",
                        reason=(
                            f"Quarantined poisoned base knowledge file {rel_name}: "
                            + "; ".join(guard.blocked_reasons)
                        ),
                        actor="base_knowledge_loader",
                        payload={
                            "action": "quarantine_base_seed",
                            "file": rel_name,
                            "reasons": guard.blocked_reasons,
                        },
                    )
                    continue

                clean_title = str(self._guard.redact_text(title)).strip()
                clean_content = str(self._guard.redact_text(raw_text)).strip()
                fp = _compute_fingerprint("base_seed", rel_name)
                existing = stor.get_learning_by_fingerprint(fp)
                if existing is not None:
                    # Never mutate pinned or non-base_seed entries.
                    if existing.get("pinned") or existing.get("source") != "base_seed":
                        loaded_entries.append(SOCLearningEntry.from_dict(existing))
                        continue
                    if (
                        existing.get("title") == clean_title
                        and existing.get("content") == clean_content
                        and existing.get("status") == "active"
                    ):
                        loaded_entries.append(SOCLearningEntry.from_dict(existing))
                        continue
                    saved = stor.upsert_learning(
                        entry_id=str(existing["id"]),
                        fingerprint=fp,
                        category=category,
                        title=clean_title,
                        content=clean_content,
                        source="base_seed",
                        status="active",
                        confidence=1.0,
                        seen_count=int(existing.get("seen_count", 1)),
                        use_count=int(existing.get("use_count", 0)),
                        pinned=False,
                        tags=["base_seed", rel_name],
                        tenant_id="",
                        tenant_field="",
                        tenant_scope="global",
                        created_by="base_seed",
                        created_at=float(existing.get("created_at") or time.time()),
                    )
                    stor.record_learning_revision(
                        learning_id=str(saved["id"]),
                        action="base_sync",
                        actor="base_seed",
                        previous_content=str(existing.get("content") or ""),
                        new_content=clean_content,
                        previous_status=str(existing.get("status") or ""),
                        new_status="active",
                        snapshot=saved,
                    )
                else:
                    saved = stor.upsert_learning(
                        fingerprint=fp,
                        category=category,
                        title=clean_title,
                        content=clean_content,
                        source="base_seed",
                        status="active",
                        confidence=1.0,
                        seen_count=1,
                        use_count=0,
                        pinned=False,
                        tags=["base_seed", rel_name],
                        tenant_id="",
                        tenant_field="",
                        tenant_scope="global",
                        created_by="base_seed",
                        dedupe_by_fingerprint=True,
                    )
                    stor.record_learning_revision(
                        learning_id=str(saved["id"]),
                        action="base_seed",
                        actor="base_seed",
                        previous_content="",
                        new_content=clean_content,
                        previous_status="",
                        new_status="active",
                        snapshot=saved,
                    )
                loaded_entries.append(SOCLearningEntry.from_dict(saved))

            if loaded_entries:
                self._audit(
                    event_type="decision",
                    allowed=True,
                    tool_name="load_base_knowledge",
                    reason=f"Loaded {len(loaded_entries)} base knowledge entries from {knowledge_dir}",
                    actor="base_knowledge_loader",
                    payload={
                        "action": "load_base_knowledge",
                        "count": len(loaded_entries),
                        "titles": [e.title for e in loaded_entries[:10]],
                    },
                )
            return loaded_entries

    def build_frozen_snapshot(
        self,
        max_chars: int = 2500,
        *,
        tenant_id: str | None = None,
    ) -> str:
        """Build a session-frozen, prefix-stable, character-bounded active knowledge snapshot."""
        if max_chars <= 0:
            return ""
        clean_tid = str(tenant_id or "").strip().lower()
        with self._lock:
            if self._frozen_entries is None:
                stor = self._resolve_storage()
                rows = stor.list_learnings(status="active", limit=200)
                entries = [SOCLearningEntry.from_dict(r) for r in rows]
                # Stable deterministic ordering: base_seed first, then pinned, confidence, id
                entries.sort(
                    key=lambda e: (
                        0 if e.source == "base_seed" else 1,
                        0 if e.pinned else 1,
                        -float(e.confidence),
                        e.id,
                    )
                )
                self._frozen_entries = entries
            raw_frozen = list(self._frozen_entries)

        if clean_tid:
            frozen = [
                e
                for e in raw_frozen
                if e.source == "base_seed"
                or e.tenant_scope == "global"
                or (e.tenant_id and e.tenant_id.lower() == clean_tid)
                or (e.pinned and e.tenant_scope != "tenant")
            ]
        else:
            # Exclude unpinned single-tenant baselines from the global prefix so Tenant A never leaks into Tenant B.
            frozen = [
                e
                for e in raw_frozen
                if e.source == "base_seed"
                or e.tenant_scope != "tenant"
                or e.pinned
            ]

        if not frozen:
            return ""

        parts: list[str] = []
        total_len = 0
        for entry in frozen:
            scope_lbl = f":{entry.tenant_id}" if entry.tenant_id else ""
            block = f"[{entry.category}:{entry.source}{scope_lbl}] {entry.title}\n{entry.content}".strip()
            sep_len = 2 if parts else 0
            if total_len + sep_len + len(block) <= max_chars:
                parts.append(block)
                total_len += sep_len + len(block)
            else:
                remaining = max_chars - total_len - sep_len
                if remaining > 12:
                    clipped = block[: max(1, remaining - 3)].rstrip() + "..."
                    parts.append(clipped[:remaining])
                elif not parts:
                    parts.append(block[:max_chars])
                break

        result = "\n\n".join(parts)
        if len(result) > max_chars:
            result = result[:max_chars]
        return result

    def match_relevant_entries(
        self,
        query: str,
        max_chars: int = 2000,
        *,
        limit: int = 10,
        tenant_id: str | None = None,
    ) -> list[SOCLearningEntry]:
        """Search active SOC learnings and return entries strictly within ``max_chars``.

        When ``tenant_id`` is provided, strictly isolates results to that tenant plus
        ``global`` / ``base_seed`` entries (never returning another tenant's baselines).
        """
        clean_q = str(query or "").strip()
        if max_chars <= 0 or not clean_q:
            return []

        clean_tid = str(tenant_id or "").strip().lower()
        stor = self._resolve_storage()
        seen_ids: set[str] = set()
        candidates: list[SOCLearningEntry] = []

        def _is_allowed_for_tenant(entry: SOCLearningEntry) -> bool:
            if not clean_tid:
                return True
            if entry.tenant_id:
                return entry.tenant_id.lower() == clean_tid
            return entry.tenant_scope == "global" or entry.source == "base_seed"

        try:
            search_kwargs: dict[str, Any] = {"status": "active", "limit": max(limit * 3, 25)}
            if clean_tid:
                search_kwargs["tenant_id"] = clean_tid
                search_kwargs["include_global"] = True
            fts_rows = stor.search_learnings(clean_q, **search_kwargs)
        except Exception:
            fts_rows = []
        for row in fts_rows:
            entry = SOCLearningEntry.from_dict(row)
            if entry.id and entry.id not in seen_ids and _is_allowed_for_tenant(entry):
                seen_ids.add(entry.id)
                candidates.append(entry)

        # Keyword-overlap fallback so partial multi-term queries (e.g. "PsExec lateral movement 7045")
        # still retrieve matching playbooks even when SQLite FTS5 AND misses one token.
        q_tokens = [tok for tok in _QUERY_TOKEN_RE.findall(clean_q.lower()) if len(tok) >= 2]
        if q_tokens:
            try:
                all_active = stor.list_learnings(status="active", limit=200)
            except Exception:
                all_active = []
            scored: list[tuple[int, int, float, SOCLearningEntry]] = []
            for row in all_active:
                entry = SOCLearningEntry.from_dict(row)
                if not entry.id or entry.id in seen_ids or not _is_allowed_for_tenant(entry):
                    continue
                haystack = f"{entry.title} {entry.content} {' '.join(entry.tags)} {entry.tenant_id}".lower()
                hits = sum(1 for tok in set(q_tokens) if tok in haystack)
                if hits > 0:
                    tenant_prio = 1 if (clean_tid and entry.tenant_id.lower() == clean_tid) else 0
                    scored.append((tenant_prio, hits, float(entry.confidence), entry))
            scored.sort(key=lambda item: (-item[0], -item[1], -item[2], item[3].id))
            for _prio, _hits, _conf, entry in scored:
                seen_ids.add(entry.id)
                candidates.append(entry)

        if clean_tid:
            # Ensure exact-tenant entries rank ahead of global entries from FTS5 as well.
            candidates.sort(
                key=lambda e: (
                    0 if e.tenant_id.lower() == clean_tid else 1,
                    0 if e.pinned else 1,
                    -float(e.confidence),
                )
            )

        matched: list[SOCLearningEntry] = []
        used_chars = 0
        for entry in candidates:
            entry_cost = len(entry.title) + len(entry.content)
            if used_chars + entry_cost > max_chars:
                continue
            matched.append(entry)
            used_chars += entry_cost
            if len(matched) >= limit:
                break

        for entry in matched:
            try:
                if callable(getattr(stor, "increment_learning_use", None)):
                    stor.increment_learning_use(entry.id, delta=1)
            except Exception:
                pass
        return matched

    def _matches_protected_entry(
        self, stor: Any, entity_tokens: Sequence[str]
    ) -> bool:
        if not entity_tokens:
            return False
        try:
            active_rows = stor.list_learnings(limit=200)
        except Exception:
            return False
        for row in active_rows:
            if not (row.get("pinned") or row.get("source") == "base_seed"):
                continue
            haystack = f"{row.get('title', '')} {row.get('content', '')}".lower()
            if any(tok in haystack for tok in entity_tokens if len(tok) >= 4):
                # Only treat as protected conflict if it's a pinned/base_seed rule for the same tool/entity
                if row.get("pinned") and row.get("category") in {"benign_tool", "escalation_rule", "watchlist"}:
                    return True
        return False

    @staticmethod
    def _merge_index_map_content(existing_content: str, new_content: str) -> str:
        """Merge newly discovered sourcetypes/fields into an existing Splunk Index Map entry."""
        def _split_index_block(text: str) -> tuple[str, dict[str, dict[str, Any]]]:
            lines = [ln.rstrip() for ln in str(text or "").splitlines()]
            header_lines: list[str] = []
            st_map: dict[str, dict[str, Any]] = {}
            in_mapped = False
            for ln in lines:
                stripped = ln.strip()
                if stripped.lower().startswith("mapped sourcetypes:"):
                    in_mapped = True
                    continue
                if not in_mapped:
                    if stripped:
                        header_lines.append(stripped)
                    continue
                if stripped.startswith("- "):
                    body = stripped[2:].strip()
                    parts = [p.strip() for p in body.split("|")]
                    st_name = parts[0].strip()
                    if not st_name or st_name == "*":
                        continue
                    rec = st_map.setdefault(st_name, {"events": "", "fields": [], "query": ""})
                    for part in parts[1:]:
                        low_p = part.lower()
                        if low_p.startswith("events="):
                            rec["events"] = part
                        elif low_p.startswith("fields:"):
                            raw_f = part[7:].strip()
                            for fld in raw_f.split(","):
                                fclean = fld.strip()
                                if fclean and fclean not in rec["fields"]:
                                    rec["fields"].append(fclean)
                        elif low_p.startswith("query:"):
                            rec["query"] = part[6:].strip()
            return " ".join(header_lines).strip(), st_map

        old_header, old_map = _split_index_block(existing_content)
        new_header, new_map = _split_index_block(new_content)
        # Prefer richer header (e.g. one with event count/datatype) when available.
        eff_header = new_header
        if old_header and ("events=" in old_header or "datatype=" in old_header) and "events=" not in new_header:
            eff_header = old_header
        elif not eff_header:
            eff_header = old_header

        merged_map: dict[str, dict[str, Any]] = dict(old_map)
        for st_name, new_rec in new_map.items():
            cur = merged_map.setdefault(st_name, {"events": "", "fields": [], "query": ""})
            if new_rec.get("events"):
                cur["events"] = new_rec["events"]
            for fld in new_rec.get("fields") or []:
                if fld not in cur["fields"]:
                    cur["fields"].append(fld)
            if new_rec.get("query"):
                cur["query"] = new_rec["query"]

        if not merged_map:
            return new_content
        bullets: list[str] = []
        for st_name, rec in list(merged_map.items())[:40]:
            segs = [st_name]
            if rec.get("events"):
                segs.append(rec["events"])
            if rec.get("fields"):
                segs.append("fields: " + ", ".join(rec["fields"][:12]))
            if rec.get("query"):
                segs.append("query: " + rec["query"])
            bullets.append("- " + " | ".join(segs))
        return f"{eff_header}\nMapped Sourcetypes:\n" + "\n".join(bullets)

    def record_passive_discovery(
        self,
        *,
        tool_name: str,
        tool_args: Mapping[str, Any] | None = None,
        tool_output: Any = None,
        learning_mode: str | None = None,
        actor: str = "passive_discovery",
        tenant_fields: Sequence[str] | None = None,
    ) -> list[SOCLearningEntry]:
        """Extract environment facts from read-only tool outputs with zero extra API calls."""
        eff_tenants = tenant_fields
        if eff_tenants is None:
            try:
                eff_tenants = list(getattr(self._resolve_policy_store().load(), "env_tenant_fields", ()))
            except Exception:
                eff_tenants = None
        candidates = self._discoverer.extract(
            tool_name=tool_name,
            tool_args=tool_args,
            tool_output=tool_output,
            tenant_fields=eff_tenants,
        )
        if not candidates:
            return []

        eff_mode = _normalize_learning_mode(
            learning_mode if learning_mode is not None else self.get_learning_mode()
        )
        stor = self._resolve_storage()
        results: list[SOCLearningEntry] = []

        with self._lock:
            for cand in candidates:
                raw_blob = str(cand.get("raw_blob") or "")
                candidate_text = f"{cand['title']}\n{cand['content']}\n{raw_blob}"
                guard = self.scan_candidate(candidate_text)
                if not guard.allowed:
                    self._audit(
                        event_type="blocked_action",
                        allowed=False,
                        tool_name=tool_name,
                        event_key=str(cand["fingerprint"]),
                        reason=(
                            f"Blocked poisoned passive discovery from {tool_name}: "
                            + "; ".join(guard.blocked_reasons)
                        ),
                        actor=actor,
                        payload={
                            "action": "blocked_passive_discovery",
                            "tool_name": tool_name,
                            "reasons": guard.blocked_reasons,
                            "redacted_preview": guard.redacted_content[:300],
                        },
                    )
                    continue

                clean_title = str(self._guard.redact_text(str(cand["title"]))).strip()
                clean_content = str(self._guard.redact_text(str(cand["content"]))).strip()
                fp = str(cand["fingerprint"])
                conf = float(cand["confidence"])
                category = _normalize_category(cand["category"])
                tags = sanitize_knowledge_tags([str(t) for t in cand.get("tags") or []], max_tags=8)
                entity_tokens = [str(t).lower() for t in cand.get("entity_tokens") or []]
                merge_mode = str(cand.get("merge_mode") or "")
                res_tid, res_tfield, res_tscope = self._resolve_tenant_for_entry(
                    stor=stor,
                    explicit_tenant_id=str(cand.get("tenant_id") or ""),
                    explicit_tenant_field=str(cand.get("tenant_field") or ""),
                    explicit_scope=str(cand.get("tenant_scope") or ""),
                    text=f"{clean_title}\n{clean_content}",
                    tags=tags,
                    source="passive_discovery",
                    category=category,
                    tenant_fields=eff_tenants,
                    indexes=cand.get("tenant_indexes") or (),
                    hosts=cand.get("tenant_hosts") or (),
                    users=cand.get("tenant_users") or (),
                )

                existing = stor.get_learning_by_fingerprint(fp)
                if existing is not None:
                    # Immutable protection for base_seed and user-pinned entries.
                    if existing.get("pinned") or existing.get("source") == "base_seed":
                        results.append(SOCLearningEntry.from_dict(existing))
                        continue

                    if merge_mode == "index_map":
                        clean_content = self._merge_index_map_content(
                            str(existing.get("content") or ""),
                            clean_content,
                        )
                        merged_tags = sanitize_knowledge_tags(
                            [*(existing.get("tags") or []), *tags],
                            max_tags=12,
                        )
                        if merged_tags:
                            tags = merged_tags

                    prev_status = str(existing.get("status") or "pending")
                    new_seen = int(existing.get("seen_count", 1)) + 1
                    new_conf = max(float(existing.get("confidence", 0.0)), conf)
                    new_status = prev_status
                    if prev_status == "pending" and eff_mode == "auto":
                        if new_conf >= 0.80 or new_seen >= 2:
                            new_status = "active"

                    saved = stor.upsert_learning(
                        entry_id=str(existing["id"]),
                        fingerprint=fp,
                        category=category,
                        title=clean_title,
                        content=clean_content,
                        source=str(existing.get("source") or "passive_discovery"),
                        status=new_status,
                        confidence=new_conf,
                        seen_count=new_seen,
                        use_count=int(existing.get("use_count", 0)),
                        pinned=False,
                        tags=tags,
                        tenant_id=res_tid,
                        tenant_field=res_tfield,
                        tenant_scope=res_tscope,
                        created_by=str(existing.get("created_by") or actor),
                        created_at=float(existing.get("created_at") or time.time()),
                    )
                    action_name = (
                        "auto_promote"
                        if prev_status != "active" and new_status == "active"
                        else "passive_refresh"
                    )
                    stor.record_learning_revision(
                        learning_id=str(saved["id"]),
                        action=action_name,
                        actor=actor,
                        previous_content=str(existing.get("content") or ""),
                        new_content=clean_content,
                        previous_status=prev_status,
                        new_status=new_status,
                        snapshot=saved,
                    )
                    self._audit(
                        event_type="decision",
                        allowed=True,
                        tool_name="learning_manager",
                        event_key=str(saved["id"]),
                        reason=f"Passive discovery {action_name}: {clean_title} (status={new_status}, seen={new_seen})",
                        actor=actor,
                        payload={
                            "action": action_name,
                            "learning_id": saved["id"],
                            "source_tool": tool_name,
                            "status": new_status,
                            "seen_count": new_seen,
                            "confidence": new_conf,
                        },
                    )
                    results.append(SOCLearningEntry.from_dict(saved))
                    continue

                if self._matches_protected_entry(stor, entity_tokens):
                    self._audit(
                        event_type="decision",
                        allowed=True,
                        tool_name="learning_manager",
                        event_key=fp,
                        reason=f"Skipped passive discovery '{clean_title}' due to pinned/base protection.",
                        actor=actor,
                        payload={"action": "protected_skip", "tool_name": tool_name},
                    )
                    continue

                initial_status = (
                    "active" if (eff_mode == "auto" and conf >= 0.80) else "pending"
                )
                saved = stor.upsert_learning(
                    fingerprint=fp,
                    category=category,
                    title=clean_title,
                    content=clean_content,
                    source="passive_discovery",
                    status=initial_status,
                    confidence=conf,
                    seen_count=1,
                    use_count=0,
                    pinned=False,
                    tags=tags,
                    tenant_id=res_tid,
                    tenant_field=res_tfield,
                    tenant_scope=res_tscope,
                    created_by=actor,
                    dedupe_by_fingerprint=True,
                )
                action_name = "auto_promote" if initial_status == "active" else "stage_pending"
                stor.record_learning_revision(
                    learning_id=str(saved["id"]),
                    action=action_name,
                    actor=actor,
                    previous_content="",
                    new_content=clean_content,
                    previous_status="",
                    new_status=initial_status,
                    snapshot=saved,
                )
                self._audit(
                    event_type="decision",
                    allowed=True,
                    tool_name="learning_manager",
                    event_key=str(saved["id"]),
                    reason=f"Passive discovery {action_name}: {clean_title} (status={initial_status})",
                    actor=actor,
                    payload={
                        "action": action_name,
                        "learning_id": saved["id"],
                        "source_tool": tool_name,
                        "status": initial_status,
                        "confidence": conf,
                    },
                )
                results.append(SOCLearningEntry.from_dict(saved))

        return results

    def upsert_discovery_lesson(
        self,
        *,
        fingerprint_key: str,
        category: str,
        title: str,
        content: str,
        tags: Sequence[str] = (),
        confidence: float = 0.82,
        learning_mode: str | None = None,
        actor: str = "env_auto_discovery",
        source: str = "passive_discovery",
        tenant_id: str | None = None,
        tenant_field: str | None = None,
        tenant_scope: str | None = None,
        force_pending: bool = False,
    ) -> SOCLearningEntry | None:
        """Persist a guard-checked human-readable discovery lesson (respecting learning_mode)."""
        clean_title = str(self._guard.redact_text(str(title or ""))).strip()
        clean_content = str(self._guard.redact_text(str(content or ""))).strip()
        if not clean_title or not clean_content:
            return None
        guard = self.scan_candidate(f"{clean_title}\n{clean_content}")
        if not guard.allowed:
            self._audit(
                event_type="blocked_action",
                allowed=False,
                tool_name="env_auto_discovery",
                event_key=fingerprint_key,
                reason="Blocked unsafe environment discovery lesson: " + "; ".join(guard.blocked_reasons),
                actor=actor,
                payload={"action": "blocked_env_discovery", "reasons": guard.blocked_reasons},
            )
            return None

        eff_cat = _normalize_category(category)
        eff_source = source if source in VALID_LEARNING_SOURCES else "passive_discovery"
        eff_mode = _normalize_learning_mode(
            learning_mode if learning_mode is not None else self.get_learning_mode()
        )
        eff_conf = _clamp_confidence(confidence, 0.82)
        clean_tags = sanitize_knowledge_tags(tags, max_tags=8) or [eff_cat]
        fp = _compute_fingerprint(eff_cat, fingerprint_key)
        stor = self._resolve_storage()

        res_tid, res_tfield, res_tscope = self._resolve_tenant_for_entry(
            stor=stor,
            explicit_tenant_id=str(tenant_id or ""),
            explicit_tenant_field=str(tenant_field or ""),
            explicit_scope=str(tenant_scope or ""),
            text=f"{clean_title}\n{clean_content}",
            tags=clean_tags,
            source=eff_source,
            category=eff_cat,
        )

        with self._lock:
            existing = stor.get_learning_by_fingerprint(fp)
            if existing is not None:
                if existing.get("pinned") or existing.get("source") == "base_seed":
                    return SOCLearningEntry.from_dict(existing)
                prev_status = str(existing.get("status") or "pending")
                new_seen = int(existing.get("seen_count", 1)) + 1
                new_conf = max(float(existing.get("confidence", 0.0)), eff_conf)
                new_status = (
                    "active"
                    if (not force_pending and prev_status == "pending" and eff_mode == "auto" and (new_conf >= 0.80 or new_seen >= 2))
                    else prev_status
                )
                saved = stor.upsert_learning(
                    entry_id=str(existing["id"]),
                    fingerprint=fp,
                    category=eff_cat,
                    title=clean_title,
                    content=clean_content,
                    source=eff_source,
                    status=new_status,
                    confidence=new_conf,
                    seen_count=new_seen,
                    use_count=int(existing.get("use_count", 0)),
                    pinned=False,
                    tags=clean_tags,
                    tenant_id=res_tid or str(existing.get("tenant_id") or ""),
                    tenant_field=res_tfield or str(existing.get("tenant_field") or ""),
                    tenant_scope=res_tscope if (res_tid or res_tscope == "global") else str(existing.get("tenant_scope") or "unmapped"),
                    created_by=str(existing.get("created_by") or actor),
                    created_at=float(existing.get("created_at") or time.time()),
                )
                action_name = (
                    "auto_promote"
                    if prev_status != "active" and new_status == "active"
                    else "passive_refresh"
                )
            else:
                initial_status = "pending" if force_pending else ("active" if (eff_mode == "auto" and eff_conf >= 0.80) else "pending")
                saved = stor.upsert_learning(
                    fingerprint=fp,
                    category=eff_cat,
                    title=clean_title,
                    content=clean_content,
                    source=eff_source,
                    status=initial_status,
                    confidence=eff_conf,
                    seen_count=1,
                    use_count=0,
                    pinned=False,
                    tags=clean_tags,
                    tenant_id=res_tid,
                    tenant_field=res_tfield,
                    tenant_scope=res_tscope,
                    created_by=actor,
                    dedupe_by_fingerprint=True,
                )
                action_name = "auto_promote" if initial_status == "active" else "stage_pending"

            stor.record_learning_revision(
                learning_id=str(saved["id"]),
                action=action_name,
                actor=actor,
                previous_content=str(existing.get("content") or "") if existing else "",
                new_content=clean_content,
                previous_status=str(existing.get("status") or "") if existing else "",
                new_status=str(saved["status"]),
                snapshot=saved,
            )
        return SOCLearningEntry.from_dict(saved)

    def draft_lesson_with_ai(
        self,
        *,
        note: str,
        disposition: str = "",
        context: str = "",
        category_hint: str = "",
        refinement: str = "",
        previous_draft: Mapping[str, Any] | None = None,
        tenant_fields: Sequence[str] | None = None,
        llm_client: Any = None,
        llm_client_factory: Callable[[], Any] | None = None,
        provider: str | None = None,
        model: str | None = None,
    ) -> dict[str, Any]:
        """Generate an AI-authored title, tags, category, and lesson body for analyst review."""
        eff_tenants = tenant_fields
        if eff_tenants is None:
            try:
                eff_tenants = list(getattr(self._resolve_policy_store().load(), "env_tenant_fields", ()))
            except Exception:
                eff_tenants = None
        return draft_lesson_with_ai(
            note=note,
            disposition=disposition,
            context=context,
            category_hint=category_hint,
            refinement=refinement,
            previous_draft=previous_draft,
            tenant_fields=eff_tenants,
            llm_client=llm_client,
            llm_client_factory=llm_client_factory,
            provider=provider,
            model=model,
        )

    def run_environment_scan(
        self,
        *,
        splunk_clients: Sequence[tuple[str, str, Any]] = (),
        splunk_es_clients: Sequence[tuple[str, str, Any]] = (),
        s1_clients: Sequence[tuple[str, str, Any]] = (),
        llm_client: Any = None,
        llm_client_factory: Callable[[], Any] | None = None,
        earliest: str = "-7d",
        max_indexes: int = 25,
        sample_fields: bool = True,
        learning_mode: str | None = None,
        actor: str = "env_auto_discovery",
        tenant_fields: Sequence[str] | None = None,
        storage: Any = None,
        include_splunk: bool = True,
        include_s1: bool = True,
        include_tickets: bool = True,
        cancel_check: Callable[[], bool] | None = None,
    ) -> dict[str, Any]:
        """Run a full read-only Splunk/ES/S1/ticket scan mapping indexes, apps, tenants & FP baselines."""
        eff_tenants = tenant_fields
        if eff_tenants is None:
            try:
                eff_tenants = list(getattr(self._resolve_policy_store().load(), "env_tenant_fields", ()))
            except Exception:
                eff_tenants = None
        eff_storage = storage if storage is not None else self._resolve_storage()
        report = self._env_scanner.scan(
            splunk_clients=splunk_clients,
            splunk_es_clients=splunk_es_clients,
            s1_clients=s1_clients,
            llm_client=llm_client,
            llm_client_factory=llm_client_factory,
            earliest=earliest,
            max_indexes=max_indexes,
            sample_fields=sample_fields,
            learning_mode=learning_mode,
            actor=actor,
            tenant_fields=eff_tenants,
            storage=eff_storage,
            include_splunk=include_splunk,
            include_s1=include_s1,
            include_tickets=include_tickets,
            cancel_check=cancel_check,
        )
        self._audit(
            event_type="decision",
            allowed=True,
            tool_name="env_auto_discovery",
            reason=(
                f"Environment scan complete: {report.get('indexes_discovered', 0)} index(es), "
                f"{report.get('sourcetypes_mapped', 0)} sourcetype(s), "
                f"{report.get('entities_profiled', 0)} entity profile(s), "
                f"{len(report.get('discovered_tenants') or ())} tenant(s)."
            ),
            actor=actor,
            payload={
                "action": "env_auto_discovery",
                "indexes_discovered": report.get("indexes_discovered", 0),
                "sourcetypes_mapped": report.get("sourcetypes_mapped", 0),
                "entities_profiled": report.get("entities_profiled", 0),
                "entries_saved": report.get("entries_saved", 0),
                "include_splunk": bool(include_splunk),
                "include_s1": bool(include_s1),
                "tenants_count": len(report.get("discovered_tenants") or ()),
                "unmapped_count": len(report.get("unmapped_data") or ()),
            },
        )
        return report

    def get_environment_scan_report(self) -> dict[str, Any]:
        """Return the latest environment scan report plus live index->sourcetype map from DB."""
        report = self._env_scanner.get_last_report()
        report["persisted_index_map"] = self.get_index_sourcetype_map()
        return report

    def get_index_sourcetype_map(self) -> list[dict[str, Any]]:
        """Build a structured index -> sourcetypes catalog from persisted knowledge entries."""
        entries = self.list_entries(limit=400)
        index_rows: list[dict[str, Any]] = []
        for entry in entries:
            if entry.status in {"rolled_back", "blocked"}:
                continue
            if not (
                entry.title.startswith("Splunk Index Map:")
                or entry.title.startswith("Splunk Index:")
            ):
                continue
            idx_name = (
                entry.title.split(":", 1)[1].split("(", 1)[0].strip()
                if ":" in entry.title
                else ""
            )
            if not is_concrete_splunk_index(idx_name):
                continue
            sourcetypes: list[dict[str, Any]] = []
            for line in entry.content.splitlines():
                stripped = line.strip()
                if not stripped.startswith("- "):
                    continue
                parts = [p.strip() for p in stripped[2:].split("|")]
                st_name = parts[0].strip()
                if not st_name or st_name == "*":
                    continue
                ev_cnt: int | None = None
                fields_list: list[str] = []
                query_str = f'index={idx_name} sourcetype="{st_name}"'
                for part in parts[1:]:
                    low_p = part.lower()
                    if low_p.startswith("events="):
                        try:
                            ev_cnt = int(part.split("=", 1)[1].strip())
                        except ValueError:
                            pass
                    elif low_p.startswith("fields:"):
                        fields_list = [f.strip() for f in part[7:].split(",") if f.strip()]
                    elif low_p.startswith("query:"):
                        query_str = part[6:].strip()
                sourcetypes.append(
                    {
                        "sourcetype": st_name,
                        "event_count": ev_cnt,
                        "fields": fields_list,
                        "query": query_str,
                    }
                )
            index_rows.append(
                {
                    "entry_id": entry.id,
                    "index": idx_name,
                    "title": entry.title,
                    "status": entry.status,
                    "pinned": entry.pinned,
                    "confidence": entry.confidence,
                    "sourcetypes": sourcetypes,
                    "updated_at": entry.updated_at,
                }
            )
        index_rows.sort(key=lambda r: (0 if r["status"] == "active" else 1, r["index"]))
        return index_rows

    def cleanup_legacy_unhelpful_entries(self, *, actor: str = "analyst") -> dict[str, Any]:
        """Remove legacy uninformative tool-list takeaways and ``index=*`` sourcetype entries."""
        removed_ids: list[str] = []
        stor = self._resolve_storage()
        with self._lock:
            all_entries = [SOCLearningEntry.from_dict(r) for r in stor.list_learnings(limit=500)]
            for entry in all_entries:
                if entry.pinned or entry.source == "base_seed":
                    continue
                body = str(entry.content or "")
                title = str(entry.title or "")
                is_legacy_corrob = (
                    entry.source == "ai_takeaway"
                    and "[corroborated via:" in body.lower()
                )
                is_wildcard_st = (
                    entry.source == "passive_discovery"
                    and ("index=* sourcetype=" in body.lower() or "index=* sourcetype=" in title.lower())
                )
                if is_legacy_corrob or is_wildcard_st:
                    if stor.delete_learning(entry.id):
                        removed_ids.append(entry.id)
            if removed_ids:
                self._frozen_entries = None
                self._audit(
                    event_type="decision",
                    allowed=True,
                    tool_name="learning_manager",
                    reason=f"Cleaned {len(removed_ids)} legacy unhelpful knowledge entry/entries.",
                    actor=actor,
                    payload={"action": "cleanup_legacy_knowledge", "removed_ids": removed_ids},
                )
        return {
            "ok": True,
            "removed_count": len(removed_ids),
            "deleted": len(removed_ids),
            "removed_ids": removed_ids,
        }

    def record_post_investigation_takeaway(
        self,
        *,
        event_key: str,
        mode: str,
        answer_markdown: str,
        tool_calls: Sequence[Mapping[str, Any]],
        learning_mode: str | None = None,
        actor: str = "ai_takeaway",
        event_context: str = "",
        observations: Sequence[str] = (),
        tenant_id: str | None = None,
        tenant_field: str | None = None,
        tenant_fields: Sequence[str] | None = None,
        llm_client: Any = None,
        llm_client_factory: Callable[[], Any] | None = None,
        provider: str | None = None,
        model: str | None = None,
    ) -> SOCLearningEntry | None:
        """Distill a human-readable AI institutional knowledge takeaway from an investigation."""
        if mode != "full_investigation":
            return None
        if not event_key or event_key.startswith("freeform_chat::"):
            return None
        clean_answer = str(answer_markdown or "").strip()
        if not clean_answer:
            return None
        ok_tools = [
            str(tc.get("tool_name") or "").strip()
            for tc in tool_calls
            if isinstance(tc, Mapping) and tc.get("ok") is True and tc.get("tool_name")
        ]
        if not ok_tools:
            return None

        synthesized = synthesize_takeaway_lesson(
            event_key=event_key,
            answer_markdown=clean_answer,
            event_context=event_context,
            observations=observations,
            llm_client=llm_client,
            llm_client_factory=llm_client_factory,
            provider=provider,
            model=model,
        )
        if not synthesized:
            return None

        title = str(synthesized["title"]).strip()
        content = str(synthesized["content"]).strip()
        category = _normalize_category(synthesized.get("category") or "takeaway")
        tags = sanitize_knowledge_tags(synthesized.get("tags"), max_tags=8) or [category]
        conf = _clamp_confidence(synthesized.get("confidence"), 0.82)
        fp_key = str(synthesized.get("fingerprint_key") or title).strip()

        guard = self.scan_candidate(f"{title}\n{content}")
        if not guard.allowed:
            self._audit(
                event_type="blocked_action",
                allowed=False,
                tool_name="record_post_investigation_takeaway",
                event_key=event_key,
                reason="Blocked unsafe post-investigation takeaway: " + "; ".join(guard.blocked_reasons),
                actor=actor,
                payload={"action": "blocked_takeaway", "reasons": guard.blocked_reasons},
            )
            return None

        eff_mode = _normalize_learning_mode(
            learning_mode if learning_mode is not None else self.get_learning_mode()
        )
        clean_title = str(self._guard.redact_text(title)).strip()
        clean_content = str(self._guard.redact_text(content)).strip()
        fp = _compute_fingerprint(category, f"takeaway:{fp_key}")
        stor = self._resolve_storage()
        res_tid, res_tfield, res_tscope = self._resolve_tenant_for_entry(
            stor=stor,
            explicit_tenant_id=str(tenant_id or ""),
            explicit_tenant_field=str(tenant_field or ""),
            text=f"{clean_title}\n{clean_content}\n{event_context}",
            tags=tags,
            source="ai_takeaway",
            category=category,
            tenant_fields=tenant_fields,
        )

        with self._lock:
            existing = stor.get_learning_by_fingerprint(fp)
            if existing is not None:
                if existing.get("pinned") or existing.get("source") == "base_seed":
                    return SOCLearningEntry.from_dict(existing)
                prev_status = str(existing.get("status") or "pending")
                new_seen = int(existing.get("seen_count", 1)) + 1
                new_conf = max(float(existing.get("confidence", 0.80)), conf)
                new_status = "active" if (eff_mode == "auto" and prev_status == "pending") else prev_status
                saved = stor.upsert_learning(
                    entry_id=str(existing["id"]),
                    fingerprint=fp,
                    category=category,
                    title=clean_title,
                    content=clean_content,
                    source="ai_takeaway",
                    status=new_status,
                    confidence=new_conf,
                    seen_count=new_seen,
                    use_count=int(existing.get("use_count", 0)),
                    pinned=False,
                    tags=tags,
                    tenant_id=res_tid or str(existing.get("tenant_id") or ""),
                    tenant_field=res_tfield or str(existing.get("tenant_field") or ""),
                    tenant_scope=res_tscope if (res_tid or res_tscope == "global") else str(existing.get("tenant_scope") or "unmapped"),
                    created_by=actor,
                    created_at=float(existing.get("created_at") or time.time()),
                )
            else:
                initial_status = "active" if eff_mode == "auto" else "pending"
                saved = stor.upsert_learning(
                    fingerprint=fp,
                    category=category,
                    title=clean_title,
                    content=clean_content,
                    source="ai_takeaway",
                    status=initial_status,
                    confidence=conf,
                    seen_count=1,
                    use_count=0,
                    pinned=False,
                    tags=tags,
                    tenant_id=res_tid,
                    tenant_field=res_tfield,
                    tenant_scope=res_tscope,
                    created_by=actor,
                    dedupe_by_fingerprint=True,
                )
            stor.record_learning_revision(
                learning_id=str(saved["id"]),
                action="takeaway",
                actor=actor,
                previous_content=str(existing.get("content") or "") if existing else "",
                new_content=clean_content,
                previous_status=str(existing.get("status") or "") if existing else "",
                new_status=str(saved["status"]),
                snapshot=saved,
            )
            self._audit(
                event_type="decision",
                allowed=True,
                tool_name="learning_manager",
                event_key=str(saved["id"]),
                reason=f"Post-investigation takeaway saved: {clean_title} (status={saved['status']})",
                actor=actor,
                payload={
                    "action": "post_investigation_takeaway",
                    "learning_id": saved["id"],
                    "status": saved["status"],
                    "ai_generated": bool(synthesized.get("ai_generated")),
                },
            )
        return SOCLearningEntry.from_dict(saved)

    def record_chat_turn_learning(
        self,
        *,
        user_prompt: str,
        answer_markdown: str,
        history: Sequence[Mapping[str, Any]] | None = None,
        attached_context: str = "",
        tenant_id: str | None = None,
        tenant_field: str | None = None,
        tenant_fields: Sequence[str] | None = None,
        learning_mode: str | None = None,
        actor: str = "ai_chat_learning",
        llm_client: Any = None,
        llm_client_factory: Callable[[], Any] | None = None,
        provider: str | None = None,
        model: str | None = None,
    ) -> SOCLearningEntry | None:
        """Optimistically capture reusable institutional SOC knowledge from chat Q&A turns."""
        eff_tenants = tenant_fields
        if eff_tenants is None:
            try:
                eff_tenants = list(getattr(self._resolve_policy_store().load(), "env_tenant_fields", ()))
            except Exception:
                eff_tenants = None
        synthesized = synthesize_chat_turn_lesson(
            user_prompt=user_prompt,
            answer_markdown=answer_markdown,
            history=history,
            attached_context=attached_context,
            tenant_fields=eff_tenants,
            llm_client=llm_client,
            llm_client_factory=llm_client_factory,
            provider=provider,
            model=model,
        )
        if not synthesized:
            return None
        saved = self.upsert_discovery_lesson(
            fingerprint_key=f"chat_turn:{synthesized.get('fingerprint_key') or synthesized['title']}",
            category=str(synthesized.get("category") or "environment_fact"),
            title=str(synthesized["title"]),
            content=str(synthesized["content"]),
            tags=synthesized.get("tags") or (),
            confidence=_clamp_confidence(synthesized.get("confidence"), 0.80),
            learning_mode=learning_mode,
            actor=actor,
            source="ai_takeaway",
            tenant_id=str(tenant_id or synthesized.get("tenant_id") or ""),
            tenant_field=str(tenant_field or synthesized.get("tenant_field") or ""),
        )
        return saved

    def submit_manual_learn(
        self,
        *,
        title: str,
        content: str,
        category: str = "environment_fact",
        tags: Sequence[str] = (),
        tenant_id: str | None = None,
        tenant_field: str | None = None,
        tenant_scope: str | None = None,
        actor: str = "analyst",
        llm_client: Any = None,
        llm_client_factory: Callable[[], Any] | None = None,
    ) -> SOCLearningEntry:
        """Validate, guard-scan, redact, and persist an analyst-taught ``status='active'`` entry."""
        raw_content = str(content or "").strip()
        raw_title = str(title or "").strip()
        if not raw_content:
            raise ValueError("Learning content must not be empty.")

        guard = self.scan_candidate(f"{raw_title}\n{raw_content}" if raw_title else raw_content)
        if not guard.allowed:
            self._audit(
                event_type="blocked_action",
                allowed=False,
                tool_name="submit_manual_learn",
                reason="Blocked unsafe manual learning input: " + "; ".join(guard.blocked_reasons),
                actor=actor,
                payload={
                    "action": "blocked_manual_learn",
                    "title": str(self._guard.redact_text(raw_title or raw_content[:80]))[:120],
                    "reasons": guard.blocked_reasons,
                },
            )
            raise ValueError("; ".join(guard.blocked_reasons))

        raw_tags = [str(t).strip() for t in tags if str(t).strip()]
        if not raw_title or not raw_tags:
            try:
                drafted = draft_lesson_with_ai(
                    note=raw_content,
                    category_hint=category,
                    llm_client=llm_client,
                    llm_client_factory=llm_client_factory,
                )["draft"]
                if not raw_title:
                    raw_title = str(drafted.get("title") or "").strip()
                if not raw_tags:
                    raw_tags = list(drafted.get("tags") or [])
            except Exception:
                pass

        if not raw_title:
            first_line = raw_content.splitlines()[0].strip()
            raw_title = first_line[:80] if first_line else "Analyst Lesson"

        clean_title = str(self._guard.redact_text(raw_title)).strip()
        clean_content = str(self._guard.redact_text(raw_content)).strip()
        eff_cat = _normalize_category(category)
        clean_tags = sanitize_knowledge_tags(
            [str(self._guard.redact_text(str(t))).strip() for t in raw_tags],
            max_tags=8,
        )
        fp = _compute_fingerprint(eff_cat, f"{clean_title}:{clean_content}")
        stor = self._resolve_storage()
        res_tid, res_tfield, res_tscope = self._resolve_tenant_for_entry(
            stor=stor,
            explicit_tenant_id=str(tenant_id or ""),
            explicit_tenant_field=str(tenant_field or ""),
            explicit_scope=str(tenant_scope or ""),
            text=f"{clean_title}\n{clean_content}",
            tags=clean_tags,
            source="manual_learn",
            category=eff_cat,
        )

        with self._lock:
            existing = stor.get_learning_by_fingerprint(fp)
            if existing is not None and not existing.get("pinned") and existing.get("source") != "base_seed":
                saved = stor.upsert_learning(
                    entry_id=str(existing["id"]),
                    fingerprint=fp,
                    category=eff_cat,
                    title=clean_title,
                    content=clean_content,
                    source="manual_learn",
                    status="active",
                    confidence=1.0,
                    seen_count=int(existing.get("seen_count", 1)) + 1,
                    use_count=int(existing.get("use_count", 0)),
                    pinned=bool(existing.get("pinned", False)),
                    tags=clean_tags,
                    tenant_id=res_tid,
                    tenant_field=res_tfield,
                    tenant_scope=res_tscope,
                    created_by=actor or "analyst",
                    created_at=float(existing.get("created_at") or time.time()),
                )
            else:
                saved = stor.upsert_learning(
                    entry_id=uuid.uuid4().hex[:16] if existing is not None else None,
                    fingerprint=fp,
                    category=eff_cat,
                    title=clean_title,
                    content=clean_content,
                    source="manual_learn",
                    status="active",
                    confidence=1.0,
                    seen_count=1,
                    use_count=0,
                    pinned=False,
                    tags=clean_tags,
                    tenant_id=res_tid,
                    tenant_field=res_tfield,
                    tenant_scope=res_tscope,
                    created_by=actor or "analyst",
                )
            stor.record_learning_revision(
                learning_id=str(saved["id"]),
                action="manual_learn",
                actor=actor or "analyst",
                previous_content=str(existing.get("content") or "") if existing else "",
                new_content=clean_content,
                previous_status=str(existing.get("status") or "") if existing else "",
                new_status="active",
                snapshot=saved,
            )
            self._audit(
                event_type="decision",
                allowed=True,
                tool_name="learning_manager",
                event_key=str(saved["id"]),
                reason=f"Manual learning saved active: {clean_title}",
                actor=actor or "analyst",
                payload={
                    "action": "manual_learn",
                    "learning_id": saved["id"],
                    "title": clean_title,
                    "category": eff_cat,
                },
            )
        return SOCLearningEntry.from_dict(saved)

    def list_entries(
        self,
        *,
        status: str | None = None,
        category: str | None = None,
        source: str | None = None,
        tenant_id: str | None = None,
        tenant_scope: str | None = None,
        limit: int = 200,
    ) -> list[SOCLearningEntry]:
        """List persisted learning entries with optional status/category/source/tenant filters."""
        stor = self._resolve_storage()
        rows = stor.list_learnings(
            status=status,
            category=category,
            source=source,
            tenant_id=tenant_id,
            tenant_scope=tenant_scope,
            limit=limit,
        )
        return [SOCLearningEntry.from_dict(r) for r in rows]

    def get_entry(self, entry_id: str) -> SOCLearningEntry | None:
        """Fetch a single learning entry by ID, or ``None`` if not found."""
        stor = self._resolve_storage()
        row = stor.get_learning(entry_id)
        return SOCLearningEntry.from_dict(row) if row is not None else None

    def get_revisions(self, entry_id: str) -> list[dict[str, Any]]:
        """Return ordered revision history for ``entry_id`` (newest first)."""
        stor = self._resolve_storage()
        return list(stor.get_learning_revisions(entry_id))

    def approve_entry(self, entry_id: str, *, actor: str = "analyst") -> SOCLearningEntry:
        """Promote a pending/rolled-back learning entry to ``status='active'``."""
        stor = self._resolve_storage()
        with self._lock:
            existing = stor.get_learning(entry_id)
            if existing is None:
                raise KeyError(f"Learning entry not found: {entry_id!r}")
            prev_status = str(existing.get("status") or "")
            saved = stor.upsert_learning(
                entry_id=str(existing["id"]),
                fingerprint=str(existing["fingerprint"]),
                category=str(existing["category"]),
                title=str(existing["title"]),
                content=str(existing["content"]),
                source=str(existing["source"]),
                status="active",
                confidence=float(existing.get("confidence", 1.0)),
                seen_count=int(existing.get("seen_count", 1)),
                use_count=int(existing.get("use_count", 0)),
                pinned=bool(existing.get("pinned", False)),
                tags=list(existing.get("tags") or []),
                created_by=str(existing.get("created_by") or actor),
                created_at=float(existing.get("created_at") or time.time()),
            )
            stor.record_learning_revision(
                learning_id=str(saved["id"]),
                action="approve",
                actor=actor,
                previous_content=str(existing.get("content") or ""),
                new_content=str(saved["content"]),
                previous_status=prev_status,
                new_status="active",
                snapshot=saved,
            )
            self._audit(
                event_type="decision",
                allowed=True,
                tool_name="learning_manager",
                event_key=str(saved["id"]),
                reason=f"Approved learning entry {saved['id']}: {saved['title']}",
                actor=actor,
                payload={
                    "action": "approve",
                    "learning_id": saved["id"],
                    "previous_status": prev_status,
                    "new_status": "active",
                },
            )
        return SOCLearningEntry.from_dict(saved)

    def edit_entry(
        self,
        entry_id: str,
        *,
        title: str | None = None,
        content: str | None = None,
        category: str | None = None,
        tags: Sequence[str] | None = None,
        tenant_id: str | None = None,
        tenant_field: str | None = None,
        tenant_scope: str | None = None,
        actor: str = "analyst",
    ) -> SOCLearningEntry:
        """Edit an entry after guard scanning & redaction, recording a revision snapshot."""
        stor = self._resolve_storage()
        with self._lock:
            existing = stor.get_learning(entry_id)
            if existing is None:
                raise KeyError(f"Learning entry not found: {entry_id!r}")
            new_title = str(existing["title"]) if title is None else str(title).strip()
            new_content = str(existing["content"]) if content is None else str(content).strip()
            if not new_title or not new_content:
                raise ValueError("Edited learning title and content must not be empty.")
            guard = self.scan_candidate(f"{new_title}\n{new_content}")
            if not guard.allowed:
                self._audit(
                    event_type="blocked_action",
                    allowed=False,
                    tool_name="edit_entry",
                    event_key=str(existing["id"]),
                    reason="Blocked unsafe learning edit: " + "; ".join(guard.blocked_reasons),
                    actor=actor,
                    payload={"action": "blocked_edit", "learning_id": existing["id"], "reasons": guard.blocked_reasons},
                )
                raise ValueError("; ".join(guard.blocked_reasons))

            clean_title = str(self._guard.redact_text(new_title)).strip()
            clean_content = str(self._guard.redact_text(new_content)).strip()
            eff_cat = _normalize_category(category) if category is not None else str(existing["category"])
            eff_tags = (
                [str(self._guard.redact_text(str(t))).strip() for t in tags if str(t).strip()]
                if tags is not None
                else list(existing.get("tags") or [])
            )
            if tenant_id is not None or tenant_scope is not None:
                res_tid, res_tfield, res_tscope = self._resolve_tenant_for_entry(
                    stor=stor,
                    explicit_tenant_id=str(tenant_id if tenant_id is not None else existing.get("tenant_id") or ""),
                    explicit_tenant_field=str(tenant_field if tenant_field is not None else existing.get("tenant_field") or ""),
                    explicit_scope=str(tenant_scope if tenant_scope is not None else existing.get("tenant_scope") or ""),
                    text=f"{clean_title}\n{clean_content}",
                    tags=eff_tags,
                    source=str(existing["source"]),
                    category=eff_cat,
                )
            else:
                res_tid = str(existing.get("tenant_id") or "")
                res_tfield = str(existing.get("tenant_field") or "")
                res_tscope = str(existing.get("tenant_scope") or "unmapped")
            saved = stor.upsert_learning(
                entry_id=str(existing["id"]),
                fingerprint=str(existing["fingerprint"]),
                category=eff_cat,
                title=clean_title,
                content=clean_content,
                source=str(existing["source"]),
                status=str(existing["status"]),
                confidence=float(existing.get("confidence", 1.0)),
                seen_count=int(existing.get("seen_count", 1)),
                use_count=int(existing.get("use_count", 0)),
                pinned=bool(existing.get("pinned", False)),
                tags=eff_tags,
                tenant_id=res_tid,
                tenant_field=res_tfield,
                tenant_scope=res_tscope,
                created_by=str(existing.get("created_by") or actor),
                created_at=float(existing.get("created_at") or time.time()),
            )
            stor.record_learning_revision(
                learning_id=str(saved["id"]),
                action="edit",
                actor=actor,
                previous_content=str(existing.get("content") or ""),
                new_content=clean_content,
                previous_status=str(existing.get("status") or ""),
                new_status=str(saved["status"]),
                snapshot=saved,
            )
            self._audit(
                event_type="decision",
                allowed=True,
                tool_name="learning_manager",
                event_key=str(saved["id"]),
                reason=f"Edited learning entry {saved['id']}: {clean_title}",
                actor=actor,
                payload={"action": "edit", "learning_id": saved["id"], "title": clean_title},
            )
        return SOCLearningEntry.from_dict(saved)

    def pin_entry(
        self,
        entry_id: str,
        pinned: bool = True,
        *,
        actor: str = "analyst",
    ) -> SOCLearningEntry:
        """Pin or unpin a learning entry to protect it from automatic updates."""
        stor = self._resolve_storage()
        with self._lock:
            existing = stor.get_learning(entry_id)
            if existing is None:
                raise KeyError(f"Learning entry not found: {entry_id!r}")
            new_pinned = bool(pinned)
            saved = stor.upsert_learning(
                entry_id=str(existing["id"]),
                fingerprint=str(existing["fingerprint"]),
                category=str(existing["category"]),
                title=str(existing["title"]),
                content=str(existing["content"]),
                source=str(existing["source"]),
                status=str(existing["status"]),
                confidence=float(existing.get("confidence", 1.0)),
                seen_count=int(existing.get("seen_count", 1)),
                use_count=int(existing.get("use_count", 0)),
                pinned=new_pinned,
                tags=list(existing.get("tags") or []),
                created_by=str(existing.get("created_by") or actor),
                created_at=float(existing.get("created_at") or time.time()),
            )
            stor.record_learning_revision(
                learning_id=str(saved["id"]),
                action="pin" if new_pinned else "unpin",
                actor=actor,
                previous_content=str(existing.get("content") or ""),
                new_content=str(saved["content"]),
                previous_status=str(existing.get("status") or ""),
                new_status=str(saved["status"]),
                snapshot=saved,
            )
            self._audit(
                event_type="decision",
                allowed=True,
                tool_name="learning_manager",
                event_key=str(saved["id"]),
                reason=f"{'Pinned' if new_pinned else 'Unpinned'} learning entry {saved['id']}",
                actor=actor,
                payload={"action": "pin" if new_pinned else "unpin", "learning_id": saved["id"], "pinned": new_pinned},
            )
        return SOCLearningEntry.from_dict(saved)

    def rollback_entry(self, entry_id: str, *, actor: str = "analyst") -> SOCLearningEntry:
        """Roll back an entry (restoring prior revision content when present & setting ``rolled_back``)."""
        stor = self._resolve_storage()
        with self._lock:
            existing = stor.get_learning(entry_id)
            if existing is None:
                raise KeyError(f"Learning entry not found: {entry_id!r}")
            revisions = stor.get_learning_revisions(str(existing["id"]))

            cur_content = str(existing.get("content") or "")
            restored_content = cur_content
            restored_title = str(existing.get("title") or "")
            restored_category = str(existing.get("category") or "environment_fact")
            restored_tags = list(existing.get("tags") or [])

            for rev in revisions:
                prev_c = str(rev.get("previous_content") or "").strip()
                if prev_c and prev_c != cur_content:
                    restored_content = prev_c
                    break
                snap = rev.get("snapshot")
                if isinstance(snap, Mapping):
                    snap_c = str(snap.get("content") or "").strip()
                    if snap_c and snap_c != cur_content:
                        restored_content = snap_c
                        if snap.get("title"):
                            restored_title = str(snap["title"])
                        if snap.get("category"):
                            restored_category = str(snap["category"])
                        if isinstance(snap.get("tags"), list):
                            restored_tags = [str(t) for t in snap["tags"]]
                        break

            prev_status = str(existing.get("status") or "")
            saved = stor.upsert_learning(
                entry_id=str(existing["id"]),
                fingerprint=str(existing["fingerprint"]),
                category=restored_category,
                title=restored_title,
                content=restored_content,
                source=str(existing["source"]),
                status="rolled_back",
                confidence=float(existing.get("confidence", 1.0)),
                seen_count=int(existing.get("seen_count", 1)),
                use_count=int(existing.get("use_count", 0)),
                pinned=bool(existing.get("pinned", False)),
                tags=restored_tags,
                created_by=str(existing.get("created_by") or actor),
                created_at=float(existing.get("created_at") or time.time()),
            )
            stor.record_learning_revision(
                learning_id=str(saved["id"]),
                action="rollback",
                actor=actor,
                previous_content=cur_content,
                new_content=restored_content,
                previous_status=prev_status,
                new_status="rolled_back",
                snapshot=saved,
            )
            self._audit(
                event_type="decision",
                allowed=True,
                tool_name="learning_manager",
                event_key=str(saved["id"]),
                reason=f"Rolled back learning entry {saved['id']}: {restored_title}",
                actor=actor,
                payload={
                    "action": "rollback",
                    "learning_id": saved["id"],
                    "previous_status": prev_status,
                    "new_status": "rolled_back",
                },
            )
        return SOCLearningEntry.from_dict(saved)

    def delete_entry(self, entry_id: str, *, actor: str = "analyst") -> bool:
        """Delete a learning entry by ID and record an audit log entry."""
        stor = self._resolve_storage()
        with self._lock:
            existing = stor.get_learning(entry_id)
            if existing is None:
                return False
            deleted = bool(stor.delete_learning(str(existing["id"])))
            if deleted:
                self._audit(
                    event_type="decision",
                    allowed=True,
                    tool_name="learning_manager",
                    event_key=str(existing["id"]),
                    reason=f"Deleted learning entry {existing['id']}: {existing.get('title', '')}",
                    actor=actor,
                    payload={
                        "action": "delete",
                        "learning_id": existing["id"],
                        "title": existing.get("title", ""),
                    },
                )
            return deleted

    def _resolve_tenant_for_entry(
        self,
        *,
        stor: Any,
        explicit_tenant_id: str = "",
        explicit_tenant_field: str = "",
        explicit_scope: str = "",
        data: Mapping[str, Any] | None = None,
        text: str = "",
        tags: Sequence[str] = (),
        source: str = "",
        category: str = "",
        tenant_fields: Sequence[str] | None = None,
        indexes: Sequence[str] = (),
        hosts: Sequence[str] = (),
        users: Sequence[str] = (),
    ) -> tuple[str, str, str]:
        """Resolve and register a tenant binding for a knowledge entry."""
        eff_fields = tenant_fields
        if eff_fields is None:
            try:
                eff_fields = list(getattr(self._resolve_policy_store().load(), "env_tenant_fields", ()))
            except Exception:
                eff_fields = None

        try:
            known_tenants = stor.list_discovered_tenants(limit=500) if hasattr(stor, "list_discovered_tenants") else []
        except Exception:
            known_tenants = []
        try:
            s1_maps = stor.list_s1_site_mappings(limit=500) if hasattr(stor, "list_s1_site_mappings") else []
        except Exception:
            s1_maps = []

        tid, tfield, tscope = resolve_tenant_binding(
            explicit_tenant_id=explicit_tenant_id,
            explicit_tenant_field=explicit_tenant_field,
            explicit_scope=explicit_scope,
            data=data,
            text=text,
            tags=tags,
            source=source,
            category=category,
            configured_fields=eff_fields,
            known_tenants=known_tenants,
            s1_site_mappings=s1_maps,
        )
        if tid and hasattr(stor, "upsert_discovered_tenant"):
            try:
                stor.upsert_discovered_tenant(
                    tenant_id=tid,
                    display_name=tid,
                    tenant_field=tfield or "tenant",
                    sources=[source] if source else (),
                    indexes=indexes,
                    hosts=hosts,
                    users=users,
                )
            except Exception:
                pass
        return tid, tfield, tscope

    def sync_discovered_tenants_from_sources(
        self,
        *,
        tenant_fields: Sequence[str] | None = None,
    ) -> list[dict[str, Any]]:
        """Aggregate and persist discovered tenants from S1 site mappings, env scan, alerts, and learnings."""
        stor = self._resolve_storage()
        if not hasattr(stor, "upsert_discovered_tenant"):
            return []
        eff_fields = tenant_fields
        if eff_fields is None:
            try:
                eff_fields = list(getattr(self._resolve_policy_store().load(), "env_tenant_fields", ()))
            except Exception:
                eff_fields = None

        # 1. SentinelOne site mappings
        try:
            s1_maps = stor.list_s1_site_mappings(limit=500) if hasattr(stor, "list_s1_site_mappings") else []
        except Exception:
            s1_maps = []
        for sm in s1_maps:
            if not isinstance(sm, Mapping):
                continue
            tid = str(sm.get("tenant_id") or "").strip()
            if not tid:
                continue
            sname = str(sm.get("site_name") or "").strip()
            sid = str(sm.get("site_id") or "").strip()
            stor.upsert_discovered_tenant(
                tenant_id=tid,
                display_name=tid,
                tenant_field="s1_site",
                aliases=[x for x in (sname,) if x],
                sources=["s1_site_mapping"],
                s1_sites=[x for x in (sname, sid) if x],
            )

        # 2. Last environment scan report
        report = self.get_environment_scan_report() or {}
        for ten in report.get("discovered_tenants") or ():
            if not isinstance(ten, Mapping):
                continue
            tval = str(ten.get("value") or "").strip()
            if not tval:
                continue
            stor.upsert_discovered_tenant(
                tenant_id=tval,
                display_name=tval,
                tenant_field=str(ten.get("field") or "tenant"),
                aliases=ten.get("aliases") or (),
                sources=ten.get("sources") or ("env_scan",),
                indexes=ten.get("indexes") or (),
                s1_sites=ten.get("s1_sites") or (),
                hosts=ten.get("hosts") or (),
                users=ten.get("users") or (),
                roles=ten.get("roles") or (),
            )

        # 3. Historical alerts
        try:
            alerts = stor.list_recent_alerts_history(limit=400) if hasattr(stor, "list_recent_alerts_history") else []
        except Exception:
            alerts = []
        for al in alerts:
            if not isinstance(al, Mapping):
                continue
            raw_obj = al.get("raw") if isinstance(al.get("raw"), Mapping) else al
            tf, tv = extract_tenant_info(raw_obj, eff_fields)
            if not (tf and tv):
                tf, tv = extract_tenant_info(f"{al.get('title') or ''} {al.get('summary') or ''}", eff_fields)
            if tf and tv:
                src = str(al.get("source") or "alert").strip()
                stor.upsert_discovered_tenant(
                    tenant_id=tv,
                    display_name=tv,
                    tenant_field=tf,
                    sources=[f"alert:{src}"],
                )

        # 4. Existing soc_learnings entries
        try:
            rows = stor.list_learnings(limit=1000)
        except Exception:
            rows = []
        for row in rows:
            tid = str(row.get("tenant_id") or "").strip()
            tfield = str(row.get("tenant_field") or "tenant").strip()
            if tid:
                stor.upsert_discovered_tenant(
                    tenant_id=tid,
                    display_name=tid,
                    tenant_field=tfield,
                    sources=[f"knowledge:{row.get('source') or 'entry'}"],
                )

        return list(stor.list_discovered_tenants(limit=500))

    def reconcile_tenant_knowledge(
        self,
        *,
        actor: str = "tenant_mapper",
        tenant_fields: Sequence[str] | None = None,
        force_recheck: bool = False,
        strip_speculation: bool = True,
    ) -> dict[str, Any]:
        """Map all knowledge entries back to discovered tenants (or global) and strip legacy speculation."""
        stor = self._resolve_storage()
        known_tenants = self.sync_discovered_tenants_from_sources(tenant_fields=tenant_fields)
        try:
            s1_maps = stor.list_s1_site_mappings(limit=500) if hasattr(stor, "list_s1_site_mappings") else []
        except Exception:
            s1_maps = []
        eff_fields = tenant_fields
        if eff_fields is None:
            try:
                eff_fields = list(getattr(self._resolve_policy_store().load(), "env_tenant_fields", ()))
            except Exception:
                eff_fields = None

        rows = stor.list_learnings(limit=1000)
        updated = 0
        mapped_to_tenant = 0
        marked_global = 0
        still_unmapped = 0
        stripped_spec = 0
        changes: list[dict[str, Any]] = []

        with self._lock:
            for row in rows:
                eid = str(row.get("id") or "")
                cur_tid = str(row.get("tenant_id") or "").strip()
                cur_tfield = str(row.get("tenant_field") or "").strip()
                cur_scope = str(row.get("tenant_scope") or "unmapped").strip().lower()
                cur_content = str(row.get("content") or "")
                cur_cat = str(row.get("category") or "environment_fact")
                cur_src = str(row.get("source") or "manual_learn")
                is_pinned = bool(row.get("pinned"))

                new_tid, new_tfield, new_scope = cur_tid, cur_tfield, cur_scope
                if cur_scope == "unmapped" or force_recheck or (cur_src == "base_seed" and cur_scope != "global"):
                    if not (is_pinned and cur_tid and not force_recheck):
                        new_tid, new_tfield, new_scope = resolve_tenant_binding(
                            explicit_tenant_id=cur_tid if is_pinned else "",
                            explicit_tenant_field=cur_tfield if is_pinned else "",
                            text=f"{row.get('title') or ''}\n{cur_content}",
                            tags=row.get("tags") or (),
                            source=cur_src,
                            category=cur_cat,
                            configured_fields=eff_fields,
                            known_tenants=known_tenants,
                            s1_site_mappings=s1_maps,
                        )
                        if not new_tid and cur_tid and is_pinned:
                            new_tid, new_tfield, new_scope = cur_tid, cur_tfield, "tenant"

                new_content = cur_content
                if strip_speculation and not is_pinned and cur_src != "base_seed":
                    cleaned = strip_speculative_recommendations(
                        cur_content,
                        preserve_playbook=(cur_cat in ("playbook", "escalation_rule")),
                    )
                    if cleaned and cleaned != cur_content:
                        new_content = cleaned
                        stripped_spec += 1

                if new_scope == "tenant" and new_tid:
                    mapped_to_tenant += 1
                elif new_scope == "global":
                    marked_global += 1
                else:
                    still_unmapped += 1

                changed = (
                    new_tid != cur_tid
                    or new_tfield != cur_tfield
                    or new_scope != cur_scope
                    or new_content != cur_content
                )
                if not changed:
                    continue

                saved = stor.upsert_learning(
                    entry_id=eid,
                    fingerprint=str(row["fingerprint"]),
                    category=cur_cat,
                    title=str(row["title"]),
                    content=new_content,
                    source=cur_src,
                    status=str(row["status"]),
                    confidence=float(row.get("confidence", 1.0)),
                    seen_count=int(row.get("seen_count", 1)),
                    use_count=int(row.get("use_count", 0)),
                    pinned=is_pinned,
                    tags=list(row.get("tags") or []),
                    tenant_id=new_tid,
                    tenant_field=new_tfield,
                    tenant_scope=new_scope,
                    created_by=str(row.get("created_by") or actor),
                    created_at=float(row.get("created_at") or time.time()),
                )
                stor.record_learning_revision(
                    learning_id=eid,
                    action="tenant_map",
                    actor=actor,
                    previous_content=cur_content,
                    new_content=new_content,
                    previous_status=str(row["status"]),
                    new_status=str(saved["status"]),
                    snapshot=saved,
                )
                updated += 1
                if len(changes) < 50:
                    changes.append(
                        {
                            "id": eid,
                            "title": str(row.get("title") or ""),
                            "previous_scope": cur_scope,
                            "previous_tenant_id": cur_tid,
                            "new_scope": new_scope,
                            "new_tenant_id": new_tid,
                        }
                    )
            self._frozen_entries = None

        self._audit(
            event_type="decision",
            allowed=True,
            tool_name="reconcile_tenant_knowledge",
            reason=(
                f"Tenant knowledge reconciliation complete: {updated}/{len(rows)} updated "
                f"({mapped_to_tenant} tenant-mapped, {marked_global} global, {still_unmapped} unmapped)."
            ),
            actor=actor,
            payload={
                "action": "reconcile_tenant_knowledge",
                "scanned": len(rows),
                "updated": updated,
                "mapped_to_tenant": mapped_to_tenant,
                "marked_global": marked_global,
                "still_unmapped": still_unmapped,
                "stripped_speculation": stripped_spec,
                "tenants_discovered": len(known_tenants),
            },
        )
        return {
            "ok": True,
            "scanned": len(rows),
            "updated": updated,
            "mapped_to_tenant": mapped_to_tenant,
            "marked_global": marked_global,
            "still_unmapped": still_unmapped,
            "stripped_speculation": stripped_spec,
            "tenants_discovered": len(known_tenants),
            "changes": changes,
        }

    def get_tenant_knowledge_overview(
        self,
        *,
        tenant_fields: Sequence[str] | None = None,
        stale_days: int = 90,
    ) -> dict[str, Any]:
        """Return macro + per-tenant knowledge overview across discovered tenants."""
        stor = self._resolve_storage()
        known_tenants = list(stor.list_discovered_tenants(limit=500)) if hasattr(stor, "list_discovered_tenants") else []
        rows = stor.list_learnings(limit=1000)
        now = time.time()
        stale_cutoff = now - (max(1, int(stale_days)) * 86400.0)

        tenant_buckets: dict[str, dict[str, Any]] = {}
        for t in known_tenants:
            tid = str(t.get("tenant_id") or "").strip()
            if not tid:
                continue
            tenant_buckets[tid.lower()] = {
                **t,
                "knowledge": {
                    "total": 0,
                    "active": 0,
                    "pending": 0,
                    "stale": 0,
                    "by_category": {},
                    "entries_preview": [],
                },
            }

        global_stats: dict[str, Any] = {"total": 0, "active": 0, "pending": 0, "by_category": {}}
        unmapped_stats: dict[str, Any] = {"total": 0, "active": 0, "pending": 0, "by_category": {}}
        active_cnt = 0
        pending_cnt = 0
        pinned_cnt = 0
        tenant_mapped_cnt = 0
        global_cnt = 0
        unmapped_cnt = 0
        stale_cnt = 0

        for r in rows:
            st = str(r.get("status") or "pending")
            cat = str(r.get("category") or "environment_fact")
            tid = str(r.get("tenant_id") or "").strip()
            scope = str(r.get("tenant_scope") or ("tenant" if tid else "unmapped")).lower()
            is_stale = float(r.get("updated_at") or 0.0) > 0 and float(r.get("updated_at") or 0.0) < stale_cutoff

            if st == "active":
                active_cnt += 1
            elif st == "pending":
                pending_cnt += 1
            if r.get("pinned"):
                pinned_cnt += 1
            if is_stale:
                stale_cnt += 1

            if scope == "tenant" and tid:
                tenant_mapped_cnt += 1
                key = tid.lower()
                if key not in tenant_buckets:
                    tenant_buckets[key] = {
                        "tenant_id": tid,
                        "display_name": tid,
                        "tenant_field": str(r.get("tenant_field") or "tenant"),
                        "aliases": [],
                        "sources": [f"knowledge:{r.get('source') or 'entry'}"],
                        "indexes": [],
                        "s1_sites": [],
                        "hosts": [],
                        "users": [],
                        "roles": [],
                        "first_seen_at": float(r.get("created_at") or now),
                        "last_seen_at": float(r.get("updated_at") or now),
                        "updated_at": float(r.get("updated_at") or now),
                        "knowledge": {
                            "total": 0,
                            "active": 0,
                            "pending": 0,
                            "stale": 0,
                            "by_category": {},
                            "entries_preview": [],
                        },
                    }
                kn = tenant_buckets[key]["knowledge"]
                kn["total"] += 1
                if st == "active":
                    kn["active"] += 1
                elif st == "pending":
                    kn["pending"] += 1
                if is_stale:
                    kn["stale"] += 1
                kn["by_category"][cat] = kn["by_category"].get(cat, 0) + 1
                if len(kn["entries_preview"]) < 8:
                    kn["entries_preview"].append(
                        {
                            "id": r.get("id"),
                            "title": r.get("title"),
                            "category": cat,
                            "status": st,
                            "confidence": r.get("confidence"),
                            "updated_at": r.get("updated_at"),
                        }
                    )
            elif scope == "global":
                global_cnt += 1
                global_stats["total"] += 1
                if st == "active":
                    global_stats["active"] += 1
                elif st == "pending":
                    global_stats["pending"] += 1
                global_stats["by_category"][cat] = global_stats["by_category"].get(cat, 0) + 1
            else:
                unmapped_cnt += 1
                unmapped_stats["total"] += 1
                if st == "active":
                    unmapped_stats["active"] += 1
                elif st == "pending":
                    unmapped_stats["pending"] += 1
                unmapped_stats["by_category"][cat] = unmapped_stats["by_category"].get(cat, 0) + 1

        tenants_sorted = sorted(
            tenant_buckets.values(),
            key=lambda x: (-int(x["knowledge"]["total"]), -float(x.get("last_seen_at") or 0.0), str(x.get("tenant_id") or "")),
        )
        total_entries = len(rows)
        mapped_pct = round(((tenant_mapped_cnt + global_cnt) / total_entries) * 100.0, 1) if total_entries > 0 else 100.0
        report = self.get_environment_scan_report() or {}
        try:
            s1_sites_mapped = len(stor.list_s1_site_mappings(limit=500)) if hasattr(stor, "list_s1_site_mappings") else 0
        except Exception:
            s1_sites_mapped = 0

        return {
            "ok": True,
            "summary": {
                "total_entries": total_entries,
                "active_entries": active_cnt,
                "pending_entries": pending_cnt,
                "pinned_entries": pinned_cnt,
                "tenant_mapped_entries": tenant_mapped_cnt,
                "global_entries": global_cnt,
                "unmapped_entries": unmapped_cnt,
                "mapped_pct": mapped_pct,
                "stale_entries": stale_cnt,
                "discovered_tenants_count": len(tenants_sorted),
                "s1_sites_mapped": s1_sites_mapped,
                "concrete_indexes_count": len(self.get_index_sourcetype_map()),
                "last_scan_at": float(report.get("last_scan_at") or 0.0),
            },
            "tenants": tenants_sorted,
            "global_knowledge": global_stats,
            "unmapped_knowledge": unmapped_stats,
        }

    def get_tenant_detail(self, tenant_id: str) -> dict[str, Any] | None:
        """Return full discovered profile and all mapped knowledge entries for ``tenant_id``."""
        clean_tid = str(tenant_id or "").strip()
        if not clean_tid:
            return None
        stor = self._resolve_storage()
        tenant = stor.get_discovered_tenant(clean_tid) if hasattr(stor, "get_discovered_tenant") else None
        entries = [e.to_dict() for e in self.list_entries(tenant_id=clean_tid, limit=500)]
        if tenant is None and not entries:
            return None
        if tenant is None:
            tenant = {
                "tenant_id": clean_tid,
                "display_name": clean_tid,
                "tenant_field": entries[0].get("tenant_field") or "tenant",
                "aliases": [],
                "sources": [],
                "indexes": [],
                "s1_sites": [],
                "hosts": [],
                "users": [],
                "roles": [],
            }
        return {
            "ok": True,
            "tenant": tenant,
            "entries": entries,
            "count": len(entries),
        }

    def clear_all_knowledge(self, *, actor: str = "admin") -> dict[str, Any]:
        """Wipe all persisted knowledge, revisions, discovered tenants, and in-memory scan report."""
        stor = self._resolve_storage()
        with self._lock:
            cleared = (
                stor.clear_all_knowledge()
                if hasattr(stor, "clear_all_knowledge")
                else {"soc_learning_revisions": 0, "soc_learnings": 0, "discovered_tenants": 0}
            )
            self._frozen_entries = None
            if hasattr(self._env_scanner, "reset_report"):
                self._env_scanner.reset_report()
        self._audit(
            event_type="decision",
            allowed=True,
            tool_name="clear_all_knowledge",
            reason=(
                f"Cleared all SOC knowledge ({cleared.get('soc_learnings', 0)} entries, "
                f"{cleared.get('soc_learning_revisions', 0)} revisions, "
                f"{cleared.get('discovered_tenants', 0)} discovered tenants)."
            ),
            actor=actor,
            payload={"action": "clear_all_knowledge", "cleared": cleared},
        )
        return {"ok": True, "cleared": cleared}


__all__ = [
    "LearningGuardResult",
    "PassiveEnvironmentDiscoverer",
    "PromptAndSecretGuard",
    "SOCLearningEntry",
    "SOCLearningManager",
    "VALID_LEARNING_CATEGORIES",
    "VALID_LEARNING_SOURCES",
    "VALID_LEARNING_STATUSES",
    "scan_candidate",
]
