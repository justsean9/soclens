"""Automatic SentinelOne site-to-tenant and missing siteName resolution engine."""

from __future__ import annotations

import logging
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from typing import TYPE_CHECKING, Any

from soclens.connectors.sentinelone.site_mapper_models import (
    _API_CACHE_TTL_SECONDS,
    _API_NEGATIVE_TTL_SECONDS,
    _SOURCE_PRIORITY,
    _UNSET,
    S1RecordIdentifiers,
    _apply_resolution_to_record,
    _apply_tier_classification,
    _first_clean,
    _is_real_site_name,
    _is_real_tenant,
    build_es_correlation_index,
    build_s1_self_index,
    extract_s1_record_identifiers,
)
from soclens.core_config.config import (
    S1TierConfig,
    SplunkESTenantConfig,
    get_s1_tier_config,
    get_splunk_es_tenant_settings,
)
from soclens.events import CACHE_SOURCE_ES, CACHE_SOURCE_S1

if TYPE_CHECKING:
    from soclens.events import AlertCacheStore
    from soclens.storage_repos import StorageManager

logger = logging.getLogger("soclens.connectors.sentinelone.site_mapper")


class S1SiteResolver:
    """Thread-safe coordinator resolving missing S1 site names & tenants across SOC data."""

    def __init__(
        self,
        *,
        storage: StorageManager | None = None,
        alert_cache: AlertCacheStore | None = None,
        s1_clients_fn: Callable[[], list[tuple[str, str, Any]]] | None = None,
        es_clients_fn: Callable[[], list[tuple[str, str, Any]]] | None = None,
        isolation_check_fn: Callable[[], bool] | None = None,
    ) -> None:
        self._storage = storage
        self._alert_cache = alert_cache
        self._s1_clients_fn = s1_clients_fn
        self._es_clients_fn = es_clients_fn
        self._isolation_check_fn = isolation_check_fn
        self._lock = threading.RLock()
        # Cached per-instance live API lookup state with TTL & negative cache
        self._live_sites_by_inst: dict[str, tuple[float, list[dict[str, Any]]]] = {}
        self._sites_blocked_until: dict[str, float] = {}
        self._live_agents_by_key: dict[tuple[str, str], tuple[float, dict[str, Any] | None]] = {}
        self._live_site_by_key: dict[tuple[str, str], tuple[float, dict[str, Any] | None]] = {}
        self._es_asset_by_host: dict[str, tuple[float, list[dict[str, Any]]]] = {}
        self._es_assets_blocked_until: float = 0.0

    def _is_isolated(self) -> bool:
        fn = self._isolation_check_fn
        if not callable(fn):
            return False
        try:
            return bool(fn())
        except Exception:
            return False

    def rebind(
        self,
        *,
        storage: StorageManager | None = _UNSET,
        alert_cache: AlertCacheStore | None = _UNSET,
        isolation_check_fn: Callable[[], bool] | None = _UNSET,  # type: ignore[assignment]
    ) -> None:
        with self._lock:
            if storage is not _UNSET:
                self._storage = storage
            if alert_cache is not _UNSET:
                self._alert_cache = alert_cache
            if isolation_check_fn is not _UNSET:
                self._isolation_check_fn = isolation_check_fn

    def invalidate_live_caches(self) -> None:
        """Clear in-memory live S1/ES lookup caches (e.g. after manual override or credential update)."""
        with self._lock:
            self._live_sites_by_inst.clear()
            self._sites_blocked_until.clear()
            self._live_agents_by_key.clear()
            self._live_site_by_key.clear()
            self._es_asset_by_host.clear()
            self._es_assets_blocked_until = 0.0

    def _load_db_mappings(self) -> tuple[dict[tuple[str, str], dict[str, Any]], dict[str, dict[str, Any]]]:
        if self._is_isolated():
            return {}, {}
        stor = self._storage
        if stor is None:
            return {}, {}
        try:
            rows = stor.list_s1_site_mappings()
        except Exception as exc:
            logger.debug("Unable to read s1_site_mappings from DB: %s", exc)
            return {}, {}
        by_inst_site: dict[tuple[str, str], dict[str, Any]] = {}
        by_site_candidates: dict[str, list[dict[str, Any]]] = {}
        for row in rows:
            sid = str(row.get("site_id") or "").strip()
            inst = str(row.get("instance_id") or "primary").strip() or "primary"
            if not sid:
                continue
            by_inst_site[(inst, sid)] = row
            by_site_candidates.setdefault(sid, []).append(row)
        by_site_unique: dict[str, dict[str, Any]] = {}
        for sid, cands in by_site_candidates.items():
            if len(cands) == 1:
                by_site_unique[sid] = cands[0]
            else:
                # Prefer primary if present
                prim = next((c for c in cands if c.get("instance_id") == "primary"), None)
                if prim is not None:
                    by_site_unique[sid] = prim
        return by_inst_site, by_site_unique

    def _gather_cached_and_historical_records(
        self,
        *,
        include_history: bool = True,
    ) -> tuple[list[Mapping[str, Any]], list[Mapping[str, Any]], list[Mapping[str, Any]]]:
        s1_records: list[Mapping[str, Any]] = []
        s1_sites_meta: list[Mapping[str, Any]] = []
        es_records: list[Mapping[str, Any]] = []

        cache = self._alert_cache
        if cache is not None:
            s1_entry = cache.get(CACHE_SOURCE_S1)
            if s1_entry is not None:
                s1_records.extend(s1_entry.items)
                raw_sites = s1_entry.meta.get("sites")
                if isinstance(raw_sites, list):
                    s1_sites_meta.extend(s for s in raw_sites if isinstance(s, Mapping))
            es_entry = cache.get(CACHE_SOURCE_ES)
            if es_entry is not None:
                es_records.extend(es_entry.items)

        stor = self._storage
        if include_history and stor is not None and not self._is_isolated():
            try:
                hist_s1 = stor.list_recent_alerts_history(source=CACHE_SOURCE_S1, limit=400)
                s1_records.extend(hist_s1)
            except Exception as exc:
                logger.debug("Skipping S1 history scan in site mapper: %s", exc)
            try:
                hist_es = stor.list_recent_alerts_history(source=CACHE_SOURCE_ES, limit=400)
                es_records.extend(hist_es)
            except Exception as exc:
                logger.debug("Skipping ES history scan in site mapper: %s", exc)

        return s1_records, s1_sites_meta, es_records

    def _fetch_live_s1_sites(self, instance_id: str, client: Any) -> list[dict[str, Any]]:
        now = time.time()
        with self._lock:
            blocked_until = self._sites_blocked_until.get(instance_id, 0.0)
            if now < blocked_until:
                return []
            cached = self._live_sites_by_inst.get(instance_id)
            if cached is not None and (now - cached[0]) < _API_CACHE_TTL_SECONDS:
                return [dict(s) for s in cached[1]]

        list_fn = getattr(client, "list_sites", None)
        if not callable(list_fn):
            return []
        try:
            sites = [dict(s) for s in (list_fn(limit=100) or []) if isinstance(s, Mapping)]
        except Exception as exc:
            sc = getattr(exc, "status_code", None)
            if sc in (401, 403, 404):
                with self._lock:
                    self._sites_blocked_until[instance_id] = time.time() + _API_NEGATIVE_TTL_SECONDS
            logger.debug("Live S1 list_sites skipped/failed for %s: %s", instance_id, exc)
            return []

        with self._lock:
            self._live_sites_by_inst[instance_id] = (time.time(), sites)
        return [dict(s) for s in sites]

    def _fetch_live_s1_site_by_id(self, instance_id: str, client: Any, site_id: str) -> dict[str, Any] | None:
        key = (instance_id, site_id)
        now = time.time()
        with self._lock:
            if now < self._sites_blocked_until.get(instance_id, 0.0):
                return None
            cached = self._live_site_by_key.get(key)
            if cached is not None and (now - cached[0]) < _API_CACHE_TTL_SECONDS:
                return dict(cached[1]) if cached[1] is not None else None

        get_fn = getattr(client, "get_site", None)
        if not callable(get_fn):
            return None
        try:
            site = get_fn(site_id)
            out = dict(site) if isinstance(site, Mapping) else None
        except Exception as exc:
            sc = getattr(exc, "status_code", None)
            if sc in (401, 403, 404):
                with self._lock:
                    if sc in (401, 403):
                        self._sites_blocked_until[instance_id] = time.time() + _API_NEGATIVE_TTL_SECONDS
                    self._live_site_by_key[key] = (time.time(), None)
            return None
        with self._lock:
            self._live_site_by_key[key] = (time.time(), out)
        return dict(out) if out is not None else None

    def _fetch_live_s1_agent_info(
        self,
        instance_id: str,
        client: Any,
        *,
        agent_id: str = "",
        site_id: str = "",
        hostname: str = "",
    ) -> dict[str, Any] | None:
        lookup_key = agent_id or (f"site:{site_id}" if site_id else f"host:{hostname}")
        if not lookup_key:
            return None
        cache_key = (instance_id, lookup_key)
        now = time.time()
        with self._lock:
            cached = self._live_agents_by_key.get(cache_key)
            if cached is not None and (now - cached[0]) < _API_CACHE_TTL_SECONDS:
                return dict(cached[1]) if cached[1] is not None else None

        result: dict[str, Any] | None = None
        if agent_id and callable(getattr(client, "get_agent", None)):
            try:
                ag = client.get_agent(agent_id)
                if isinstance(ag, Mapping):
                    result = dict(ag)
                    result["_s1_kind"] = "agent"
                    result.setdefault("agentId", agent_id)
            except Exception as exc:
                logger.debug("Live S1 get_agent(%s) failed: %s", agent_id, exc)

        if result is None and callable(getattr(client, "list_agents", None)):
            try:
                if site_id:
                    ags = client.list_agents(site_ids=[site_id], limit=10)
                elif hostname:
                    ags = client.list_agents(computer_name=hostname, limit=10)
                else:
                    ags = []
                for cand in ags or ():
                    if isinstance(cand, Mapping):
                        c_ident = extract_s1_record_identifiers(cand)
                        if c_ident.site_name or c_ident.site_id:
                            result = dict(cand)
                            result["_s1_kind"] = "agent"
                            if agent_id:
                                result.setdefault("agentId", agent_id)
                            break
            except Exception as exc:
                logger.debug("Live S1 list_agents lookup failed (%s): %s", lookup_key, exc)

        with self._lock:
            self._live_agents_by_key[cache_key] = (time.time(), result)
        return dict(result) if result is not None else None

    def _fetch_es_asset_records(self, host_queries: Sequence[str]) -> list[dict[str, Any]]:
        if not host_queries or not callable(self._es_clients_fn):
            return []
        now = time.time()
        with self._lock:
            if now < self._es_assets_blocked_until:
                return []

        es_clients = self._es_clients_fn()
        if not es_clients:
            return []

        collected: list[dict[str, Any]] = []
        for q in list(dict.fromkeys(h.strip() for h in host_queries if h and h.strip()))[:10]:
            q_low = q.lower()
            with self._lock:
                cached = self._es_asset_by_host.get(q_low)
                if cached is not None and (now - cached[0]) < _API_CACHE_TTL_SECONDS:
                    collected.extend(dict(r) for r in cached[1])
                    continue

            q_rows: list[dict[str, Any]] = []
            for _inst_id, _label, es in es_clients:
                lookup_fn = getattr(es, "lookup_asset", None)
                if not callable(lookup_fn):
                    continue
                try:
                    res = lookup_fn(query=q, limit=10)
                    for r in res or ():
                        if isinstance(r, Mapping):
                            q_rows.append(dict(r))
                except Exception as exc:
                    sc = getattr(exc, "status_code", None)
                    if sc in (401, 403, 404):
                        with self._lock:
                            self._es_assets_blocked_until = time.time() + _API_NEGATIVE_TTL_SECONDS
                        return collected
                    logger.debug("Splunk ES lookup_asset(%r) failed: %s", q, exc)
            with self._lock:
                self._es_asset_by_host[q_low] = (time.time(), q_rows)
            collected.extend(q_rows)
        return collected

    def resolve_items(
        self,
        items: Sequence[Mapping[str, Any]],
        *,
        allow_live_api: bool = False,
        include_es_assets: bool = False,
        persist: bool = True,
        sites: Sequence[Mapping[str, Any]] | None = None,
        es_items: Sequence[Mapping[str, Any]] | None = None,
        tier_cfg: S1TierConfig | None = None,
        tenant_cfg: SplunkESTenantConfig | None = None,
    ) -> list[dict[str, Any]]:
        """Enrich S1 records by auto-mapping missing ``siteName`` and ``tenant_id``.

        Never calls upstream S1 or ES APIs unless ``allow_live_api=True`` AND at
        least one record is still missing ``siteName`` or ``tenant_id`` after
        config, DB, S1 self-inference, and local Splunk ES correlation.
        """
        raw_items = [dict(it) for it in items if isinstance(it, Mapping)]
        if not raw_items:
            return []

        isolated = self._is_isolated()
        eff_tier_cfg = S1TierConfig() if isolated else (tier_cfg or get_s1_tier_config())
        eff_tenant_cfg = SplunkESTenantConfig() if isolated else (tenant_cfg or get_splunk_es_tenant_settings())
        eff_persist = bool(persist and not isolated)
        db_by_inst_site, db_by_site = self._load_db_mappings()
        hist_s1, hist_sites_meta, hist_es = self._gather_cached_and_historical_records(
            include_history=False
        )

        combined_s1_records: list[Mapping[str, Any]] = [*raw_items, *hist_s1]
        combined_sites: list[Mapping[str, Any]] = [*(sites or ()), *hist_sites_meta]
        combined_es: list[Mapping[str, Any]] = [*(es_items or ()), *hist_es]

        def _scan_missing(
            s1_pool: Sequence[Mapping[str, Any]],
            site_pool: Sequence[Mapping[str, Any]],
            es_pool: Sequence[Mapping[str, Any]],
        ) -> tuple[list[S1RecordIdentifiers], list[str]]:
            prelim_s1_idx = build_s1_self_index(s1_pool, sites=site_pool)
            prelim_es_idx = build_es_correlation_index(es_pool, tenant_cfg=eff_tenant_cfg)
            miss_s1: list[S1RecordIdentifiers] = []
            miss_hosts: list[str] = []
            for rec in raw_items:
                ident = extract_s1_record_identifiers(rec)
                db_row = (
                    db_by_inst_site.get((ident.instance_id, ident.site_id))
                    or db_by_site.get(ident.site_id)
                )
                has_sname = bool(
                    ident.site_name
                    or (db_row and _is_real_site_name(db_row.get("site_name", ""), ident.site_id))
                    or (ident.site_id and ident.site_id in prelim_s1_idx["by_site_id"])
                    or (
                        ident.agent_id
                        and prelim_s1_idx["by_agent_id"].get(ident.agent_id, {}).get("site_name")
                    )
                    or (
                        ident.site_id
                        and prelim_es_idx["by_site_id"].get(ident.site_id, {}).get("site_name")
                    )
                )
                has_tenant = bool(
                    ident.tenant_id
                    or (db_row and _is_real_tenant(db_row.get("tenant_id", ""), ident.site_id))
                    or (ident.site_id and ident.site_id in prelim_es_idx["by_site_id"])
                    or (ident.fqdn and ident.fqdn in prelim_es_idx["by_fqdn"])
                    or (ident.short_host and ident.short_host in prelim_es_idx["by_short_host"])
                )
                if not has_sname:
                    miss_s1.append(ident)
                if not has_tenant and (ident.fqdn or ident.short_host):
                    miss_hosts.append(ident.fqdn or ident.short_host)
            return miss_s1, miss_hosts

        need_s1_live, need_es_hosts = _scan_missing(
            combined_s1_records, combined_sites, combined_es
        )
        # Only fetch up to 800 historical rows from DB when local cache + DB site mappings leave gaps.
        if (not isolated) and (need_s1_live or need_es_hosts):
            full_s1, full_sites_meta, full_es = self._gather_cached_and_historical_records(
                include_history=True
            )
            combined_s1_records = [*raw_items, *full_s1]
            combined_sites = [*(sites or ()), *full_sites_meta]
            combined_es = [*(es_items or ()), *full_es]
            if allow_live_api:
                need_s1_live, need_es_hosts = _scan_missing(
                    combined_s1_records, combined_sites, combined_es
                )

        # Live API enrichment only if needed
        if allow_live_api:

            if need_s1_live and callable(self._s1_clients_fn):
                s1_clients = dict((cid, cli) for cid, _lbl, cli in self._s1_clients_fn())
                fetched_sites_for_inst: set[str] = set()
                for ident in need_s1_live:
                    cli = s1_clients.get(ident.instance_id) or s1_clients.get("primary")
                    if cli is None and s1_clients:
                        cli = next(iter(s1_clients.values()))
                    if cli is None:
                        continue
                    # 1. Try agent API first (allowed in all S1 policy modes)
                    if ident.agent_id or ident.site_id or ident.hostname:
                        ag = self._fetch_live_s1_agent_info(
                            ident.instance_id,
                            cli,
                            agent_id=ident.agent_id,
                            site_id=ident.site_id,
                            hostname=ident.hostname,
                        )
                        if ag is not None:
                            combined_s1_records.append(ag)
                            ag_ident = extract_s1_record_identifiers(ag)
                            if ag_ident.site_name:
                                continue
                    # 2. Try /sites or /sites/{id} when still missing siteName
                    if ident.instance_id not in fetched_sites_for_inst:
                        fetched_sites_for_inst.add(ident.instance_id)
                        live_sites = self._fetch_live_s1_sites(ident.instance_id, cli)
                        if live_sites:
                            combined_sites.extend(live_sites)
                    if ident.site_id and not any(
                        _first_clean(s.get("id"), s.get("siteId")) == ident.site_id
                        for s in combined_sites
                    ):
                        one_site = self._fetch_live_s1_site_by_id(ident.instance_id, cli, ident.site_id)
                        if one_site is not None:
                            combined_sites.append(one_site)

            if include_es_assets and need_es_hosts:
                asset_rows = self._fetch_es_asset_records(need_es_hosts)
                if asset_rows:
                    combined_es.extend(asset_rows)

        s1_idx = build_s1_self_index(combined_s1_records, sites=combined_sites)
        es_idx = build_es_correlation_index(combined_es, tenant_cfg=eff_tenant_cfg)

        # Pass 1: resolve per-record and propagate unambiguous site_id -> tenant/site_name across batch
        site_propagated_tenant: dict[tuple[str, str], list[dict[str, Any]]] = {}
        site_propagated_name: dict[tuple[str, str], dict[str, Any]] = {}
        per_record_idents = [extract_s1_record_identifiers(rec) for rec in raw_items]

        for ident in per_record_idents:
            eff_sid = ident.site_id
            eff_sname = ident.site_name
            if not eff_sid and ident.agent_id and ident.agent_id in s1_idx["by_agent_id"]:
                eff_sid = s1_idx["by_agent_id"][ident.agent_id].get("site_id", "")
            if not eff_sname and eff_sid and eff_sid in s1_idx["by_site_id"]:
                s_info = s1_idx["by_site_id"][eff_sid]
                eff_sname = s_info.get("site_name", "")
                if eff_sid and eff_sname:
                    site_propagated_name[(ident.instance_id, eff_sid)] = s_info
            if not eff_sname and ident.agent_id and ident.agent_id in s1_idx["by_agent_id"]:
                ag_info = s1_idx["by_agent_id"][ident.agent_id]
                if ag_info.get("site_name"):
                    eff_sname = ag_info["site_name"]
                    if eff_sid:
                        site_propagated_name.setdefault((ident.instance_id, eff_sid), ag_info)

            if eff_sid:
                es_hit = self._match_es_for_ident(ident, eff_sid, es_idx)
                if es_hit is not None:
                    site_propagated_tenant.setdefault((ident.instance_id, eff_sid), []).append(es_hit)

        # Collapse unambiguous site-level ES tenant propagation
        propagated_es_by_site: dict[tuple[str, str], dict[str, Any]] = {}
        for inst_site, hits in site_propagated_tenant.items():
            distinct_tenants = {
                str(h.get("tenant_id") or "").strip().casefold()
                for h in hits
                if str(h.get("tenant_id") or "").strip()
            }
            if len(distinct_tenants) == 1:
                propagated_es_by_site[inst_site] = max(
                    hits, key=lambda h: float(h.get("confidence", 0.0))
                )

        # Pass 2: finalize enriched items & collect DB upserts
        enriched_items: list[dict[str, Any]] = []
        to_persist: dict[tuple[str, str], dict[str, Any]] = {}

        for rec, ident in zip(raw_items, per_record_idents):
            eff_sid = ident.site_id
            eff_sname = ident.site_name
            eff_acc_id = ident.account_id
            eff_acc_name = ident.account_name
            map_source = ""
            map_conf = 0.0
            map_evidence: dict[str, Any] = {}
            is_locked = False
            was_auto_mapped = False

            # Step A: Agent / Host self-inference for missing site_id
            if not eff_sid and ident.agent_id and ident.agent_id in s1_idx["by_agent_id"]:
                ag_info = s1_idx["by_agent_id"][ident.agent_id]
                eff_sid = ag_info.get("site_id", "")
                if ag_info.get("site_name"):
                    eff_sname = eff_sname or ag_info["site_name"]
                    map_source = ag_info.get("source", "s1_alert_self")
                    map_conf = float(ag_info.get("confidence", 0.90))
                    map_evidence = dict(ag_info.get("evidence") or {})
                    was_auto_mapped = True
            if not eff_sid and ident.fqdn and ident.fqdn in s1_idx["by_fqdn"]:
                h_info = s1_idx["by_fqdn"][ident.fqdn]
                eff_sid = h_info.get("site_id", "")
                eff_sname = eff_sname or h_info.get("site_name", "")
                map_source = h_info.get("source", "s1_alert_self")
                map_conf = float(h_info.get("confidence", 0.88))
                map_evidence = dict(h_info.get("evidence") or {})
                was_auto_mapped = True

            # Check DB persisted mapping (manual locked overrides take top priority)
            db_row = (
                db_by_inst_site.get((ident.instance_id, eff_sid))
                or db_by_site.get(eff_sid)
                if eff_sid
                else None
            )

            if db_row and db_row.get("locked"):
                is_locked = True
                if db_row.get("site_name"):
                    eff_sname = str(db_row["site_name"])
                if not eff_acc_id and db_row.get("account_id"):
                    eff_acc_id = str(db_row["account_id"])
                if not eff_acc_name and db_row.get("account_name"):
                    eff_acc_name = str(db_row["account_name"])
                map_source = str(db_row.get("source") or "manual_override")
                map_conf = float(db_row.get("confidence") or 1.0)
                map_evidence = dict(db_row.get("evidence") or {})
                was_auto_mapped = not bool(ident.site_name and ident.tenant_id)
            else:
                # Step B: Resolve missing siteName from S1 self-index, ES site_name, or DB
                if not eff_sname and eff_sid:
                    if eff_sid in s1_idx["by_site_id"]:
                        s_info = s1_idx["by_site_id"][eff_sid]
                        eff_sname = s_info.get("site_name", "")
                        eff_acc_id = eff_acc_id or s_info.get("account_id", "")
                        eff_acc_name = eff_acc_name or s_info.get("account_name", "")
                        map_source = s_info.get("source", "s1_alert_self")
                        map_conf = float(s_info.get("confidence", 0.92))
                        map_evidence = dict(s_info.get("evidence") or {})
                        was_auto_mapped = True
                    elif (ident.instance_id, eff_sid) in site_propagated_name:
                        p_info = site_propagated_name[(ident.instance_id, eff_sid)]
                        eff_sname = p_info.get("site_name", "")
                        eff_acc_id = eff_acc_id or p_info.get("account_id", "")
                        eff_acc_name = eff_acc_name or p_info.get("account_name", "")
                        map_source = p_info.get("source", "s1_alert_self")
                        map_conf = float(p_info.get("confidence", 0.90))
                        map_evidence = dict(p_info.get("evidence") or {})
                        was_auto_mapped = True
                    elif ident.agent_id and ident.agent_id in s1_idx["by_agent_id"]:
                        ag_info = s1_idx["by_agent_id"][ident.agent_id]
                        if ag_info.get("site_name"):
                            eff_sname = ag_info["site_name"]
                            map_source = ag_info.get("source", "s1_agent_api")
                            map_conf = float(ag_info.get("confidence", 0.90))
                            map_evidence = dict(ag_info.get("evidence") or {})
                            was_auto_mapped = True
                    elif eff_sid in es_idx["by_site_id"] and es_idx["by_site_id"][eff_sid].get("site_name"):
                        es_s = es_idx["by_site_id"][eff_sid]
                        eff_sname = str(es_s["site_name"])
                        map_source = str(es_s.get("source") or "splunk_es_site_id")
                        map_conf = float(es_s.get("confidence", 0.90))
                        map_evidence = dict(es_s.get("evidence") or {})
                        was_auto_mapped = True
                    elif db_row and _is_real_site_name(db_row.get("site_name", ""), eff_sid):
                        eff_sname = str(db_row["site_name"])
                        eff_acc_id = eff_acc_id or str(db_row.get("account_id") or "")
                        eff_acc_name = eff_acc_name or str(db_row.get("account_name") or "")
                        map_source = str(db_row.get("source") or "auto")
                        map_conf = float(db_row.get("confidence") or 0.85)
                        map_evidence = dict(db_row.get("evidence") or {})
                        was_auto_mapped = True

            # Step C: Tier classification + s1_site_tenant_map
            tier, site_code, cfg_tenant = _apply_tier_classification(
                site_name=eff_sname,
                site_id=eff_sid,
                tier_cfg=eff_tier_cfg,
                existing_tenant=ident.tenant_id,
            )

            # Check if tenant came from explicit settings map
            in_settings_map = False
            if eff_tier_cfg.site_tenant_map:
                low_keys = {k.casefold() for k in eff_tier_cfg.site_tenant_map}
                for cand in (eff_sname, eff_sid, site_code):
                    if cand and cand.casefold() in low_keys:
                        in_settings_map = True
                        break

            eff_tenant = ""
            if is_locked and db_row and _is_real_tenant(db_row.get("tenant_id", ""), eff_sid):
                eff_tenant = str(db_row["tenant_id"])
            elif in_settings_map and cfg_tenant:
                eff_tenant = cfg_tenant
                if not ident.tenant_id:
                    map_source = map_source or "settings_map"
                    map_conf = max(map_conf, 0.98)
                    map_evidence = map_evidence or {
                        "summary": f"Matched s1_site_tenant_map override -> {eff_tenant}"
                    }
                    was_auto_mapped = was_auto_mapped or not bool(ident.site_name)
            elif cfg_tenant and _is_real_tenant(cfg_tenant, eff_sid):
                eff_tenant = cfg_tenant

            # Step D: If tenant is still missing (or site_name had no code/mapping), correlate via DB + ES
            if not eff_tenant:
                if db_row and _is_real_tenant(db_row.get("tenant_id", ""), eff_sid):
                    eff_tenant = str(db_row["tenant_id"])
                    if not map_source:
                        map_source = str(db_row.get("source") or "auto")
                        map_conf = float(db_row.get("confidence") or 0.80)
                        map_evidence = dict(db_row.get("evidence") or {})
                    was_auto_mapped = True
                else:
                    es_match = self._match_es_for_ident(ident, eff_sid, es_idx)
                    if es_match is None and eff_sid:
                        es_match = propagated_es_by_site.get((ident.instance_id, eff_sid))
                    if es_match is not None and _is_real_tenant(es_match.get("tenant_id", ""), eff_sid):
                        eff_tenant = str(es_match["tenant_id"])
                        if not map_source or _SOURCE_PRIORITY.get(str(es_match.get("source") or ""), 0) >= _SOURCE_PRIORITY.get(map_source, 0):
                            map_source = str(es_match.get("source") or "splunk_es_host")
                            map_conf = max(map_conf, float(es_match.get("confidence") or 0.80))
                            map_evidence = {**map_evidence, **dict(es_match.get("evidence") or {})}
                        elif not map_evidence.get("tenant_evidence"):
                            map_evidence["tenant_evidence"] = dict(es_match.get("evidence") or {})
                        was_auto_mapped = True

            # Record DB persistence when we saw a real site_id with resolved info (or unmapped seen site_id)
            if eff_persist and eff_sid and (eff_sname or eff_tenant) and not (is_locked and db_row):
                persisted_src = map_source or (
                    "s1_sites_api"
                    if eff_sid in s1_idx["by_site_id"] and s1_idx["by_site_id"][eff_sid].get("source") == "s1_sites_api"
                    else ("settings_map" if in_settings_map else "s1_alert_self")
                )
                persisted_conf = map_conf or (0.98 if in_settings_map else (0.92 if eff_sname else 0.75))
                cand_key = (ident.instance_id, eff_sid)
                prev_p = to_persist.get(cand_key)
                if prev_p is None or _SOURCE_PRIORITY.get(persisted_src, 0) >= _SOURCE_PRIORITY.get(str(prev_p.get("source") or ""), 0):
                    to_persist[cand_key] = {
                        "instance_id": ident.instance_id,
                        "site_id": eff_sid,
                        "site_name": eff_sname,
                        "tenant_id": eff_tenant,
                        "account_id": eff_acc_id,
                        "account_name": eff_acc_name,
                        "tier": tier,
                        "site_code": site_code or "",
                        "source": persisted_src,
                        "confidence": persisted_conf,
                        "evidence": map_evidence,
                        "locked": False,
                    }

            mapping_meta: dict[str, Any] | None = None
            if was_auto_mapped or is_locked or map_source:
                mapping_meta = {
                    "auto_mapped": bool(was_auto_mapped),
                    "locked": bool(is_locked),
                    "source": map_source or "s1_alert_self",
                    "confidence": round(float(map_conf or 0.0), 2),
                    "site_id": eff_sid,
                    "site_name": eff_sname,
                    "tenant_id": eff_tenant,
                    "evidence": str(map_evidence.get("summary") or ""),
                }
            elif eff_sid and not eff_sname and not eff_tenant:
                mapping_meta = {
                    "auto_mapped": False,
                    "locked": False,
                    "unmapped": True,
                    "source": "unmapped",
                    "confidence": 0.0,
                    "site_id": eff_sid,
                    "site_name": "",
                    "tenant_id": "",
                    "evidence": f"No siteName or tenant match found yet for siteId {eff_sid}.",
                }

            enriched_items.append(
                _apply_resolution_to_record(
                    rec,
                    site_id=eff_sid,
                    site_name=eff_sname,
                    tenant_id=eff_tenant,
                    account_id=eff_acc_id,
                    account_name=eff_acc_name,
                    tier=tier,
                    site_code=site_code,
                    mapping_meta=mapping_meta,
                )
            )

        if persist and to_persist and self._storage is not None:
            try:
                self._storage.upsert_s1_site_mappings_batch(list(to_persist.values()))
            except Exception as exc:
                logger.debug("Failed to persist learned S1 site mappings: %s", exc)

        return enriched_items

    @staticmethod
    def _match_es_for_ident(
        ident: S1RecordIdentifiers,
        eff_site_id: str,
        es_idx: Mapping[str, Mapping[str, dict[str, Any]]],
    ) -> dict[str, Any] | None:
        if eff_site_id and eff_site_id in es_idx["by_site_id"]:
            return es_idx["by_site_id"][eff_site_id]
        if ident.fqdn and ident.fqdn in es_idx["by_fqdn"]:
            return es_idx["by_fqdn"][ident.fqdn]
        if ident.short_host and ident.short_host in es_idx["by_short_host"]:
            return es_idx["by_short_host"][ident.short_host]
        for ip_val in ident.ips:
            if ip_val.lower() in es_idx["by_ip"]:
                return es_idx["by_ip"][ip_val.lower()]
        if ident.domain and ident.domain in es_idx["by_domain"]:
            return es_idx["by_domain"][ident.domain]
        return None

    def refresh_cached_s1_items(
        self,
        *,
        es_items: Sequence[Mapping[str, Any]] | None = None,
        sites: Sequence[Mapping[str, Any]] | None = None,
        persist: bool = True,
    ) -> dict[str, Any]:
        """Re-resolve cached S1 items against newly available ES/site data without live API calls."""
        cache = self._alert_cache
        if cache is None:
            return {"cache_updated": False, "cache_count": 0, "timeframe": "last_24h"}
        cur_s1 = cache.get(CACHE_SOURCE_S1)
        if cur_s1 is None or not cur_s1.items:
            return {
                "cache_updated": False,
                "cache_count": 0,
                "timeframe": cur_s1.timeframe if cur_s1 is not None else "last_24h",
            }
        site_list = [dict(s) for s in sites[:500]] if sites else None
        enriched_cache = self.resolve_items(
            cur_s1.items,
            allow_live_api=False,
            persist=persist,
            sites=site_list,
            es_items=es_items,
        )
        cache_updated = False
        if enriched_cache != cur_s1.items:
            new_meta = dict(cur_s1.meta)
            if site_list:
                new_meta["sites"] = site_list
            cache.put(
                CACHE_SOURCE_S1,
                enriched_cache,
                timeframe=cur_s1.timeframe,
                meta=new_meta,
                fetched_at=cur_s1.fetched_at,
            )
            cache_updated = True
        return {
            "cache_updated": cache_updated,
            "cache_count": len(enriched_cache),
            "timeframe": cur_s1.timeframe,
        }

    def collect_unmapped_sites(self) -> list[dict[str, Any]]:
        """List any S1 ``site_id``s seen in cache/history that still lack a ``site_name`` or ``tenant_id``."""
        s1_records, s1_sites_meta, _es = self._gather_cached_and_historical_records(
            include_history=True
        )
        enriched = self.resolve_items(
            s1_records,
            allow_live_api=False,
            persist=False,
            sites=s1_sites_meta,
        )
        unmapped_by_key: dict[tuple[str, str], dict[str, Any]] = {}
        for rec in enriched:
            ident = extract_s1_record_identifiers(rec)
            if not ident.site_id:
                continue
            if ident.site_name and ident.tenant_id:
                continue
            if ident.site_name and not ident.tenant_id:
                # Only surface as partially unmapped if site_name has no tenant code
                tier, site_code, ten = get_s1_tier_config().classify_site(
                    ident.site_name, site_id=ident.site_id
                )
                if ten:
                    continue
            key = (ident.instance_id, ident.site_id)
            bucket = unmapped_by_key.get(key)
            if bucket is None:
                bucket = {
                    "instance_id": ident.instance_id,
                    "site_id": ident.site_id,
                    "site_name": ident.site_name,
                    "tenant_id": ident.tenant_id,
                    "account_id": ident.account_id,
                    "account_name": ident.account_name,
                    "sample_hosts": [],
                    "sample_domains": [],
                    "alert_count": 0,
                }
                unmapped_by_key[key] = bucket
            bucket["alert_count"] += 1
            if ident.hostname and ident.hostname not in bucket["sample_hosts"] and len(bucket["sample_hosts"]) < 5:
                bucket["sample_hosts"].append(ident.hostname)
            if ident.domain and ident.domain not in bucket["sample_domains"] and len(bucket["sample_domains"]) < 3:
                bucket["sample_domains"].append(ident.domain)
        return sorted(unmapped_by_key.values(), key=lambda x: (-x["alert_count"], x["site_id"]))

    def run_auto_map_sweep(
        self,
        *,
        allow_live_api: bool = True,
        include_es_assets: bool = True,
        force_live_refresh: bool = False,
    ) -> dict[str, Any]:
        """Run a full cross-source auto-mapping sweep and update cached S1 alerts."""
        if force_live_refresh:
            self.invalidate_live_caches()

        before_mappings = (
            {
                (m["instance_id"], m["site_id"]): m
                for m in self._storage.list_s1_site_mappings()
            }
            if self._storage is not None
            else {}
        )
        s1_records, s1_sites_meta, _es = self._gather_cached_and_historical_records(
            include_history=True
        )

        # Also proactively pull S1 sites/agents if live API enabled
        live_sites_collected: list[dict[str, Any]] = [dict(st) for st in s1_sites_meta]
        if allow_live_api and callable(self._s1_clients_fn):
            for inst_id, _lbl, cli in self._s1_clients_fn():
                fetched = self._fetch_live_s1_sites(inst_id, cli)
                for st in fetched:
                    st_copy = dict(st)
                    st_copy.setdefault("_instance_id", inst_id)
                    live_sites_collected.append(st_copy)

        enriched_all = self.resolve_items(
            [*s1_records, *live_sites_collected],
            allow_live_api=allow_live_api,
            include_es_assets=include_es_assets,
            persist=True,
            sites=live_sites_collected,
        )

        # Update cached S1 alert entry in place so Queue & S1 view reflect mapped sites immediately
        refresh_res = self.refresh_cached_s1_items(
            sites=live_sites_collected,
            persist=True,
        )
        cache_updated = bool(refresh_res.get("cache_updated"))
        cache_count = int(refresh_res.get("cache_count") or 0)

        after_mappings = (
            self._storage.list_s1_site_mappings()
            if self._storage is not None
            else []
        )
        newly_mapped = 0
        updated_mapped = 0
        for row in after_mappings:
            k = (row["instance_id"], row["site_id"])
            prev = before_mappings.get(k)
            if prev is None:
                newly_mapped += 1
            elif (
                prev.get("site_name") != row.get("site_name")
                or prev.get("tenant_id") != row.get("tenant_id")
            ):
                updated_mapped += 1

        unmapped = self.collect_unmapped_sites()
        return {
            "ok": True,
            "scanned_s1_records": len(enriched_all),
            "live_sites_fetched": len(live_sites_collected),
            "newly_mapped_count": newly_mapped,
            "updated_mapping_count": updated_mapped,
            "total_mappings": len(after_mappings),
            "unmapped_count": len(unmapped),
            "cache_updated": cache_updated,
            "cache_count": cache_count,
            "mappings": after_mappings,
            "unmapped_sites": unmapped,
        }


__all__ = [
    "S1RecordIdentifiers",
    "S1SiteResolver",
    "build_es_correlation_index",
    "build_s1_self_index",
    "extract_s1_record_identifiers",
]
