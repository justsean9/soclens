"""Shared Pydantic schemas, RFC 1918 zone scoping, and tenant-aware helpers for entity extractors."""

from __future__ import annotations

import ipaddress
import re
import time
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel, Field

from soclens.agent.audit import redact_sensitive_data
from soclens.knowledge import detect_unmapped_fields, extract_tenant_info

_MAC_RE = re.compile(r"^(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}$")


class EntityAttributes(BaseModel):
    """Validated attributes stored in ``soc_entities.attributes_json``."""

    os: str = ""
    priority: str = ""
    bunit: str = ""
    categories: list[str] = Field(default_factory=list)
    pci_domain: str = ""
    watchlist: bool = False
    is_expected: bool | None = None
    should_timesync: bool | None = None
    should_update: bool | None = None
    requires_av: bool | None = None
    start_date: str = ""
    end_date: str = ""
    terminated: bool = False
    work_city: str = ""
    work_country: str = ""
    lat: float | None = None
    long: float | None = None
    risk_score: float | None = None
    mitre_techniques: list[str] = Field(default_factory=list)
    original_file_name: str = ""
    masqueraded: bool = False
    signer: str = ""
    extra: dict[str, Any] = Field(default_factory=dict)


def split_mv(value: Any) -> list[str]:
    """Split Splunk ES pipe-delimited or list multivalue fields into clean strings."""
    if value is None:
        return []
    if isinstance(value, (list, tuple, set)):
        out: list[str] = []
        for item in value:
            out.extend(split_mv(item))
        return list(dict.fromkeys(out))
    raw = str(value).strip()
    if not raw or raw in ("-", "null", "None", "unknown"):
        return []
    parts = [p.strip() for p in raw.split("|") if p.strip() and p.strip() not in ("-", "null", "None")]
    return list(dict.fromkeys(parts))


def is_private_ip_or_mac(entity_type: str, key: str) -> bool:
    clean = str(key or "").strip()
    if entity_type == "mac" or _MAC_RE.fullmatch(clean):
        return True
    if entity_type == "ip":
        try:
            addr = ipaddress.ip_address(clean)
            return bool(addr.is_private or addr.is_link_local or addr.is_loopback)
        except ValueError:
            return False
    return False


def make_entity_id(
    entity_type: str,
    key: str,
    *,
    cim_entity_zone: str = "",
    tenant_id: str = "",
) -> str:
    """Build deterministic ``<entity_type>:<zone_or_tenant_scope>:<normalized_key>`` ID."""
    etype = str(entity_type or "unknown").strip().lower()[:64]
    norm_key = str(key or "").strip().lower()
    if is_private_ip_or_mac(etype, norm_key):
        scope = (cim_entity_zone or tenant_id or "global").strip().lower()
    else:
        scope = (tenant_id or cim_entity_zone or "global").strip().lower()
    scope_clean = re.sub(r"[^a-z0-9._-]+", "_", scope)[:64] or "global"
    key_clean = re.sub(r"\s+", "_", norm_key)[:150]
    return f"{etype}:{scope_clean}:{key_clean}"[:256]


def parse_event_epoch(row: Mapping[str, Any]) -> float:
    for key in ("_time", "event_time", "timestamp", "created_at", "occurred_at"):
        val = row.get(key)
        if val is None or val == "":
            continue
        if isinstance(val, (int, float)) and not isinstance(val, bool):
            num = float(val)
            return num / 1000.0 if num > 1e12 else num
        try:
            num = float(str(val).strip())
            return num / 1000.0 if num > 1e12 else num
        except ValueError:
            pass
        try:
            iso = str(val).strip()
            if iso.endswith("Z"):
                iso = iso[:-1] + "+00:00"
            dt = datetime.fromisoformat(iso)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=UTC)
            return dt.timestamp()
        except ValueError:
            continue
    return time.time()


def is_terminated_date(end_date_raw: str, *, now_epoch: float | None = None) -> bool:
    clean = str(end_date_raw or "").strip()
    if not clean:
        return False
    now = now_epoch if (now_epoch is not None and now_epoch > 1e8) else time.time()
    try:
        num = float(clean)
        if num > 1e12:
            num /= 1000.0
        return 0 < num < now
    except ValueError:
        pass
    for fmt in ("%Y-%m-%d", "%Y/%m/%d", "%m/%d/%Y"):
        try:
            dt = datetime.strptime(clean[:10], fmt).replace(tzinfo=UTC)
            return dt.timestamp() < now
        except ValueError:
            continue
    return False


class GraphExtractionBatch:
    """Accumulator for entities, edges, and unmapped fields before storage persistence."""

    def __init__(self, *, tenant_fields: Sequence[str] | None = None) -> None:
        self.tenant_fields = list(tenant_fields or ("tenant", "customer", "client", "fi", "org", "bunit"))
        self.entities: dict[str, dict[str, Any]] = {}
        self.edges: list[dict[str, Any]] = []
        self.unmapped_fields: list[str] = []

    def resolve_row_tenant(self, row: Mapping[str, Any]) -> tuple[str, str]:
        tfield, tid = extract_tenant_info(row, self.tenant_fields)
        row_lines = [f"{k}={v}" for k, v in row.items() if v is not None]
        unmapped = detect_unmapped_fields(row_lines, configured_fields=self.tenant_fields)
        for u in unmapped:
            u_str = str(u.get("field") if isinstance(u, Mapping) else u)
            if u_str and u_str not in self.unmapped_fields:
                self.unmapped_fields.append(u_str)
        return str(tfield or ""), str(tid or "")

    def add_entity(
        self,
        entity_type: str,
        key: str,
        *,
        display_name: str = "",
        cim_entity_zone: str = "",
        tenant_id: str = "",
        tenant_field: str = "",
        aliases: Sequence[str] = (),
        attributes: Mapping[str, Any] | None = None,
        source: str = "passive_discovery",
        confidence: float = 0.75,
        event_epoch: float | None = None,
    ) -> str:
        clean_key = str(redact_sensitive_data(str(key or "").strip(), preserve_env_var_refs=True))
        if not clean_key:
            return ""
        eid = make_entity_id(
            entity_type,
            clean_key,
            cim_entity_zone=cim_entity_zone,
            tenant_id=tenant_id,
        )
        attrs_obj = EntityAttributes.model_validate(dict(attributes or {})).model_dump(exclude_none=True)
        existing = self.entities.get(eid)
        if existing is None:
            self.entities[eid] = {
                "entity_id": eid,
                "entity_type": entity_type,
                "canonical_name": clean_key,
                "display_name": str(display_name or clean_key),
                "cim_entity_zone": cim_entity_zone,
                "aliases": [str(a) for a in aliases if str(a).strip()],
                "attributes": attrs_obj,
                "tenant_id": tenant_id,
                "tenant_field": tenant_field,
                "source": source,
                "confidence": confidence,
                "event_epoch": event_epoch or time.time(),
            }
        else:
            existing["aliases"] = list(dict.fromkeys([*existing["aliases"], *[str(a) for a in aliases if str(a).strip()]]))
            for k, v in attrs_obj.items():
                if v not in (None, "", [], False):
                    existing["attributes"][k] = v
            if tenant_id and not existing["tenant_id"]:
                existing["tenant_id"] = tenant_id
                existing["tenant_field"] = tenant_field
        return eid

    def add_edge(
        self,
        src_entity_id: str,
        rel_type: str,
        dst_entity_id: str,
        *,
        tenant_id: str = "",
        cim_entity_zone: str = "",
        source_tool: str = "",
        evidence_event_key: str = "",
        evidence: Mapping[str, Any] | None = None,
        confidence: float = 0.75,
        event_epoch: float | None = None,
    ) -> None:
        if not src_entity_id or not dst_entity_id or src_entity_id == dst_entity_id:
            return
        self.edges.append(
            {
                "src_entity_id": src_entity_id,
                "rel_type": rel_type,
                "dst_entity_id": dst_entity_id,
                "tenant_id": tenant_id,
                "cim_entity_zone": cim_entity_zone,
                "source_tool": source_tool,
                "evidence_event_key": evidence_event_key,
                "evidence": dict(evidence or {}),
                "confidence": confidence,
                "event_epoch": event_epoch or time.time(),
            }
        )

    def persist(self, storage: Any) -> dict[str, int]:
        if storage is None:
            return {"entities": 0, "edges": 0}
        ent_cnt = 0
        edge_cnt = 0
        for ent in self.entities.values():
            storage.upsert_entity(ent)
            ent_cnt += 1
        for edge in self.edges:
            storage.upsert_edge(edge)
            edge_cnt += 1
        return {"entities": ent_cnt, "edges": edge_cnt}
