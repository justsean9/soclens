"""Cross-API research orchestrator and capability probing."""

from __future__ import annotations

import concurrent.futures
import logging
import sys
import threading
import time
from collections.abc import Callable, Iterable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from soclens.connectors.osint import OSINTClient, OSINTSectionOutcome, resolve_osint_source_key
from soclens.connectors.recorded_future import (
    V2_EXTENSION_CATALOG,
    RecordedFutureAuthError,
    RecordedFutureClient,
    RecordedFutureError,
)
from soclens.core_config.config import ConfigurationError, get_osint_config
from soclens.intel_engines.research.models_constants import (
    _DEFAULT_EXTENSIONS,
    _DEFAULT_MODULES,
    _SECTION_TITLES,
    _V2_FALLBACK_FIELDS,
    _V2_RICH_FIELDS,
    ALL_RESEARCH_MODULES,
    RESEARCH_MODULES,
    ResearchDossier,
    ResearchPivot,
    ResearchSectionResult,
)
from soclens.intel_engines.research.pivots_verdict import (
    _deduplicate_pivots,
    _extract_links_pivots,
    _extract_note_pivots,
    _extract_v2_pivots,
    _osint_outcome_to_section,
    _safe_run_section,
    _skipped_section,
    compute_unified_verdict,
)
from soclens.intel_engines.research.target_resolution import (
    _infer_pivot_kind,
    _strip_prefix,
    classify_research_target,
    resolve_research_target,
)
from soclens.platform.api_access import (
    ApiAccessRegistry,
    classify_rf_endpoint_capability,
    credential_fingerprint,
    is_permanent_access_denial,
)

logger = logging.getLogger("soclens.intel_engines.research")


def _facade_attr(name: str, default: Any) -> Any:
    facade = sys.modules.get("soclens.intel_engines.research")
    if facade is not None and hasattr(facade, name):
        return getattr(facade, name)
    return default


_MODULE_CAPABILITY_MAP: dict[str, str] = {
    "v2_intel": "v2_intel",
    "soar": "soar_v3",
    "links": "links",
    "analyst_notes": "analyst_notes",
    "threat_actors": "threat_maps",
    "threat_map": "threat_maps",
    "detection_rules": "detection_rules",
    "malware_intel": "malware_intel",
    "risk_history": "risk_history",
    "identity": "identity",
    "alerts": "alerts_v3",
    "playbook_alerts": "playbook_alerts",
    "collective_insights": "collective_insights",
    "sandbox": "sandbox_v0",
    "extensions": "v2_extensions",
    "asi": "asi",
    "riskrecon": "riskrecon",
}


def _client_capability_fp(client: Any, capability: str) -> str:
    if client is None:
        return "unconfigured"
    if capability == "sandbox_v0":
        tok = getattr(client, "sandbox_token", None) or getattr(client, "api_token", None)
    elif capability == "asi":
        tok = getattr(client, "asi_api_key", None)
    elif capability == "pfi":
        tok = getattr(client, "pfi_token", None) or getattr(client, "api_token", None)
    elif capability == "riskrecon":
        tok = getattr(client, "riskrecon_token", None)
    else:
        tok = getattr(client, "api_token", None)
    if isinstance(tok, str):
        return credential_fingerprint(tok)
    return credential_fingerprint("default-client")


def research_target(
    client: RecordedFutureClient | None,
    raw_query: str,
    *,
    explicit_type: str | None = None,
    modules: Iterable[str] | None = None,
    deep: bool = False,
    extensions: Iterable[str] | None = None,
    links_scope: str = "medium",
    links_timeframe: str = "-30d",
    limit: int = 20,
    include_rf: bool = True,
    include_osint: bool = True,
    osint_sources: Iterable[str] | None = None,
    osint_client: OSINTClient | None = None,
    workspace_dir: Path | str | None = None,
    access_registry: ApiAccessRegistry | None = None,
) -> ResearchDossier:
    """Execute a unified Recorded Future + Passive OSINT threat research dossier."""
    rf_modules_requested: list[str] = []
    osint_modules_requested: list[str] | None = None

    if modules is not None:
        parsed_mods = [m.strip().lower() for m in modules if m and m.strip()]
        osint_from_mods: list[str] = []
        for mod in parsed_mods:
            if mod in RESEARCH_MODULES:
                rf_modules_requested.append(mod)
            else:
                resolved_osint = resolve_osint_source_key(mod)
                if resolved_osint:
                    osint_from_mods.append(resolved_osint)
        if osint_from_mods:
            osint_modules_requested = osint_from_mods
        elif osint_sources is None:
            # Explicit RF-only --modules list should not unexpectedly trigger OSINT unless requested
            include_osint = False
        if not rf_modules_requested and osint_from_mods:
            include_rf = False
    else:
        rf_modules_requested = list(
            RESEARCH_MODULES if (deep or extensions is not None) else _DEFAULT_MODULES
        )

    if osint_sources is not None:
        resolved_src_list = [
            rk for s in osint_sources if (rk := resolve_osint_source_key(s)) is not None
        ]
        osint_modules_requested = resolved_src_list

    # Resolve target (gracefully fall back to offline classification when RF is disabled or unconfigured)
    rf_configured = include_rf and client is not None
    if rf_configured and isinstance(client, RecordedFutureClient) and not client.api_token:
        rf_configured = False

    if rf_configured and client is not None:
        try:
            target = resolve_research_target(client, raw_query, explicit_type=explicit_type)
        except (ConfigurationError, RecordedFutureAuthError) as exc:
            logger.debug("RF target resolution skipped (%s); falling back to local classification.", exc)
            target = classify_research_target(raw_query, explicit_type=explicit_type)
            rf_configured = False
    else:
        target = classify_research_target(raw_query, explicit_type=explicit_type)

    clean_val = _strip_prefix(target.canonical_name)
    ext_list = [e.strip() for e in extensions if e and e.strip()] if extensions else []
    raw_stop = getattr(client, "_stop_event", None) if client is not None else None
    stop_ev = raw_stop if isinstance(raw_stop, threading.Event) else None

    # Determine whether OSINT should run
    active_osint_client: OSINTClient | None = None
    if include_osint:
        if osint_client is not None:
            active_osint_client = osint_client
        else:
            osint_cfg = get_osint_config()
            explicit_osint_request = (not include_rf) or (osint_modules_requested is not None)
            if osint_cfg.enabled or explicit_osint_request:
                active_osint_client = _facade_attr("OSINTClient", OSINTClient)(
                    osint_cfg,
                    workspace_dir=workspace_dir,
                    stop_event=stop_ev,
                )

    sections: dict[str, ResearchSectionResult] = {}
    tasks: list[tuple[str, Callable[[], tuple[Any, int, list[ResearchPivot], str]]]] = []

    if rf_configured and client is not None:
        def _run_v2() -> tuple[Any, int, list[ResearchPivot], str]:
            if not target.v2_type or not target.v2_lookup_id:
                return None, 0, [], f"No Connect v2 lookup type for {target.detected_kind}."
            fields = _V2_RICH_FIELDS.get(target.v2_type)
            try:
                payload = client.v2_lookup(
                    target.v2_type, target.v2_lookup_id, fields=fields
                )
            except RecordedFutureError as exc:
                if exc.status_code == 400:
                    fallback = _V2_FALLBACK_FIELDS.get(target.v2_type)
                    payload = client.v2_lookup(
                        target.v2_type, target.v2_lookup_id, fields=fallback
                    )
                else:
                    raise
            data_block = payload.get("data") if isinstance(payload.get("data"), dict) else payload
            result_obj: dict[str, Any] = {"lookup": payload}
            pivots = _extract_v2_pivots(data_block) if isinstance(data_block, dict) else []

            dom = target.extracted_domain
            if dom and target.v2_type in ("domain", "url"):
                comp_fp = _client_capability_fp(client, "v2_company")
                comp_denial = (
                    access_registry.get_denial("v2_company", credential_fp=comp_fp)
                    if access_registry is not None
                    else None
                )
                if comp_denial is not None:
                    result_obj["company_by_domain_note"] = (
                        f"Skipped (no API access cached: {comp_denial.get('reason') or 'Missing Data permissions'})"
                    )
                else:
                    try:
                        comp = client.v2_company_by_domain(dom)
                        result_obj["company_by_domain"] = comp
                        if access_registry is not None:
                            access_registry.record_available("v2_company", credential_fp=comp_fp)
                    except RecordedFutureAuthError as comp_exc:
                        if access_registry is not None and is_permanent_access_denial(
                            comp_exc.status_code,
                            permission_type=comp_exc.permission_type,
                            message=str(comp_exc),
                        ):
                            access_registry.record_denial(
                                "v2_company",
                                credential_fp=comp_fp,
                                status_code=comp_exc.status_code,
                                reason=str(comp_exc),
                                permission_type=comp_exc.permission_type,
                            )
                        result_obj["company_by_domain_note"] = str(comp_exc)
                    except RecordedFutureError as comp_exc:
                        result_obj["company_by_domain_note"] = str(comp_exc)
            count = 1 if data_block else 0
            return result_obj, count, pivots, f"Connect v2 {target.v2_type} lookup retrieved."

        def _run_soar() -> tuple[Any, int, list[ResearchPivot], str]:
            if target.v2_type not in ("ip", "domain", "hash", "url", "vulnerability"):
                return None, 0, [], f"SOAR v3 does not enrich {target.detected_kind}."
            ioc_val = target.canonical_name if target.v2_type == "vulnerability" else clean_val
            res = client.soar_enrich({target.v2_type: [ioc_val]})
            data_obj = res.get("data")
            if isinstance(data_obj, list):
                items = data_obj
            elif isinstance(data_obj, dict):
                items = data_obj.get("results") or []
            else:
                items = res.get("results") or []
            return res, len(items), [], f"SOAR v3 returned {len(items)} record(s)."

        def _run_links() -> tuple[Any, int, list[ResearchPivot], str]:
            if not target.entity_id:
                return None, 0, [], "No resolved RF entity ID for Links search."
            res = client.links_search(
                [target.entity_id],
                search_scope=links_scope,
                timeframe=links_timeframe,
                per_entity_type=max(5, limit),
            )
            flat_links, pivots = _extract_links_pivots(res)
            return res, len(flat_links), pivots, f"Found {len(flat_links)} validated link(s)."

        def _run_notes() -> tuple[Any, int, list[ResearchPivot], str]:
            if target.entity_id:
                res = client.search_analyst_notes(
                    entity=target.entity_id, limit=limit, serialization="full"
                )
                notes = res.get("data") or []
                if not notes and target.detected_kind in ("text", "actor", "malware", "company"):
                    res = client.search_analyst_notes(
                        title=target.canonical_name, limit=limit, serialization="full"
                    )
            else:
                res = client.search_analyst_notes(
                    title=target.raw_query, limit=limit, serialization="full"
                )
            notes = res.get("data") or []
            pivots = _extract_note_pivots(notes) if isinstance(notes, list) else []
            return res, len(notes), pivots, f"Found {len(notes)} Analyst Note(s)."

        def _run_actors() -> tuple[Any, int, list[ResearchPivot], str]:
            if target.detected_kind not in ("actor", "text") and target.rf_type != "Organization":
                return None, 0, [], f"Threat Actor search skipped for {target.detected_kind}."
            res = client.search_threat_actors(name=target.raw_query, limit=limit)
            items = res.get("data") or []
            pivots: list[ResearchPivot] = []
            for item in items:
                if not isinstance(item, dict):
                    continue
                eid = str(item.get("id") or "")
                attrs = item.get("attributes") or {}
                name = str(attrs.get("name") or eid)
                if eid:
                    pivots.append(
                        ResearchPivot(
                            entity_id=eid,
                            name=name,
                            entity_type=str(item.get("type") or "Organization"),
                            source_section="threat_actors",
                            relationship="Threat Actor Match",
                            pivot_kind="actor",
                        )
                    )
            return res, len(items), pivots, f"Matched {len(items)} Threat Actor(s)."

        def _run_threat_map() -> tuple[Any, int, list[ResearchPivot], str]:
            if target.detected_kind == "actor" or target.rf_type == "Organization":
                actors_arg = [target.entity_id] if target.entity_id else None
                res = client.get_threat_actor_map(actors=actors_arg)
                tmap = (res.get("data") or {}).get("threat_map") or []
                return res, len(tmap), [], f"Actor Threat Map returned {len(tmap)} entry/entries."
            if target.detected_kind == "malware" or target.rf_type == "Malware":
                mal_arg = [target.entity_id] if target.entity_id else None
                res = client.get_malware_threat_map(malware=mal_arg)
                tmap = (res.get("data") or {}).get("threat_map") or []
                return res, len(tmap), [], f"Malware Threat Map returned {len(tmap)} entry/entries."
            return None, 0, [], f"Threat Map is scoped to actors/malware (target is {target.detected_kind})."

        def _run_detection_rules() -> tuple[Any, int, list[ResearchPivot], str]:
            rules: list[dict[str, Any]] = []
            rule_limit = min(limit, 50)
            if target.entity_id:
                rules = client.search_detection_rules(
                    rule_types=["sigma", "yara", "snort"],
                    entities=[target.entity_id],
                    limit=rule_limit,
                    paginate=False,
                )
            if not rules and target.detected_kind in (
                "malware",
                "actor",
                "vulnerability",
                "mitre",
                "text",
            ):
                rules = client.search_detection_rules(
                    rule_types=["sigma", "yara", "snort"],
                    title=target.canonical_name,
                    limit=rule_limit,
                    paginate=False,
                )
            return rules, len(rules), [], f"Found {len(rules)} detection rule(s)."

        def _run_malware_intel() -> tuple[Any, int, list[ResearchPivot], str]:
            if target.detected_kind == "hash" and len(clean_val) == 64:
                res = client.malware_intel_query_iocs(sha256_list=[clean_val], field="sha256")
            elif target.detected_kind == "ip":
                res = client.malware_intel_query_iocs(ip_list=[clean_val], field="sha256")
            elif target.detected_kind == "domain":
                res = client.malware_intel_query_iocs(domain_list=[clean_val], field="sha256")
            elif target.detected_kind == "url":
                res = client.malware_intel_query_iocs(url_list=[clean_val], field="sha256")
            elif target.detected_kind in ("malware", "actor", "mitre", "text"):
                res = client.malware_intel_query_nl(target.canonical_name, field="sha256")
            else:
                return None, 0, [], f"Malware Intelligence skipped for {target.detected_kind}."
            items = res.get("data") or []
            pivots: list[ResearchPivot] = []
            for item in items:
                if not isinstance(item, dict):
                    continue
                sha = str(item.get("name") or "").strip()
                if sha and len(sha) == 64:
                    pivots.append(
                        ResearchPivot(
                            entity_id=f"hash:{sha}",
                            name=sha,
                            entity_type="Hash",
                            source_section="malware_intel",
                            risk_score=item.get("risk_score") if isinstance(item.get("risk_score"), int) else None,
                            relationship="Malware Intel Sample",
                            pivot_kind="hash",
                        )
                    )
            return res, len(items), pivots, f"Malware Intelligence returned {len(items)} artifact(s)."

        def _run_risk_history() -> tuple[Any, int, list[ResearchPivot], str]:
            if not target.entity_id:
                return None, 0, [], "No resolved RF entity ID for Risk History."
            res = client.search_risk_history([target.entity_id])
            items = res.get("data") or []
            return res, len(items), [], f"Risk History returned {len(items)} timeline(s)."

        def _run_identity() -> tuple[Any, int, list[ResearchPivot], str]:
            dom = target.extracted_domain
            if target.detected_kind == "domain" or (target.detected_kind == "url" and dom):
                res = client.identity_search(domains=[dom or clean_val], limit=limit)
                items = res.get("identities") or []
            elif target.detected_kind == "email":
                res = client.identity_lookup(subjects=[clean_val], limit=limit)
                items = res.get("identities") or []
            elif target.detected_kind == "ip":
                res = client.identity_ip_lookup(ip=clean_val, limit=limit)
                items = res.get("identities") or []
            else:
                return None, 0, [], f"Identity Intelligence skipped for {target.detected_kind}."
            return res, len(items), [], f"Identity Intelligence returned {len(items)} exposure(s)."

        def _run_alerts() -> tuple[Any, int, list[ResearchPivot], str]:
            res = client.search_alerts_v3(
                freetext=target.canonical_name or target.raw_query, limit=min(limit, 20)
            )
            data_obj = res.get("data")
            if isinstance(data_obj, list):
                items = data_obj
            elif isinstance(data_obj, dict):
                items = data_obj.get("results") or []
            else:
                items = []
            return res, len(items), [], f"Found {len(items)} Alert v3 hit(s)."

        def _run_playbook_alerts() -> tuple[Any, int, list[ResearchPivot], str]:
            if not target.entity_id:
                return None, 0, [], "No resolved RF entity ID for Playbook Alerts."
            res = client.search_playbook_alerts(
                entities=[target.entity_id], limit=min(limit, 20)
            )
            items = res.get("data") or []
            return res, len(items), [], f"Found {len(items)} Playbook Alert(s)."

        def _run_collective_insights() -> tuple[Any, int, list[ResearchPivot], str]:
            filters: dict[str, Any] | None = None
            if target.detected_kind == "malware":
                filters = {"associated_threats": {"malware": {"name": target.canonical_name}}}
            elif target.detected_kind == "actor":
                filters = {"associated_threats": {"threat_actor": {"name": target.canonical_name}}}
            elif target.detected_kind == "mitre":
                filters = {"associated_threats": {"mitre_code": {"name": target.canonical_name}}}
            res = client.search_collective_insights(filters=filters, limit=min(limit, 20))
            items = res.get("data") or []
            return res, len(items), [], f"Collective Insights returned {len(items)} event(s)."

        def _run_sandbox() -> tuple[Any, int, list[ResearchPivot], str]:
            if target.detected_kind == "hash":
                if len(clean_val) == 32:
                    sb_q = f"md5:{clean_val}"
                elif len(clean_val) == 40:
                    sb_q = f"sha1:{clean_val}"
                else:
                    sb_q = f"sha256:{clean_val}"
            elif target.detected_kind == "ip":
                sb_q = f"ip:{clean_val}"
            elif target.detected_kind == "domain":
                sb_q = f"domain:{clean_val}"
            elif target.detected_kind == "url":
                sb_q = f'url:"{clean_val}"'
            elif target.detected_kind == "malware":
                sb_q = f"family:{target.canonical_name.lower()}"
            else:
                sb_q = target.canonical_name
            res = client.sandbox_search(sb_q, limit=min(limit, 20))
            samples = res.get("samples") or res.get("data") or []
            return res, len(samples), [], f"Sandbox returned {len(samples)} sample(s)."

        def _run_extensions() -> tuple[Any, int, list[ResearchPivot], str]:
            if not target.v2_type or not target.v2_lookup_id or target.v2_type not in V2_EXTENSION_CATALOG:
                return None, 0, [], f"Connect v2 extensions unavailable for {target.detected_kind}."
            chosen = ext_list or list(_DEFAULT_EXTENSIONS.get(target.v2_type, ()))
            if not chosen:
                return None, 0, [], "No extensions configured."
            out: dict[str, Any] = {}
            auth_err: RecordedFutureAuthError | None = None
            for ext_name in chosen:
                try:
                    out[ext_name] = client.v2_lookup_extension(
                        target.v2_type, target.v2_lookup_id, ext_name
                    )
                except RecordedFutureAuthError as exc:
                    auth_err = exc
                    out[ext_name] = {"error": str(exc), "status_code": exc.status_code}
                except RecordedFutureError as exc:
                    out[ext_name] = {"error": str(exc), "status_code": exc.status_code}
            ok_count = sum(1 for v in out.values() if isinstance(v, dict) and "error" not in v)
            if ok_count == 0 and auth_err is not None:
                raise auth_err
            return out, ok_count, [], f"Queried {len(chosen)} extension(s); {ok_count} succeeded."

        def _run_asi() -> tuple[Any, int, list[ResearchPivot], str]:
            if not client.asi_api_key:
                raise ConfigurationError("RF_ASI_API_KEY / SECURITYTRAILS_API_KEY not set.")
            if target.detected_kind not in ("ip", "domain", "url", "vulnerability"):
                return None, 0, [], f"ASI skipped for {target.detected_kind}."
            proj_res = client.asi_list_projects()
            projects = proj_res.get("data") or []
            if not projects:
                return {"projects": []}, 0, [], "No ASI projects accessible."
            proj_id = str(projects[0].get("id") or "")
            if target.detected_kind == "ip":
                res = client.asi_find_assets(proj_id, referenced_ip=clean_val, limit=limit)
            elif target.detected_kind in ("domain", "url"):
                dom = target.extracted_domain or clean_val
                res = client.asi_find_assets(proj_id, apex=dom, limit=limit)
            else:
                res = client.asi_list_exposures(proj_id, filter_cve_id=target.canonical_name, limit=limit)
            rows = res.get("data") or []
            return res, len(rows), [], f"ASI project '{proj_id}' returned {len(rows)} record(s)."

        def _run_riskrecon() -> tuple[Any, int, list[ResearchPivot], str]:
            if not client.riskrecon_token:
                raise ConfigurationError("RF_RISKRECON_TOKEN / RISKRECON_API_TOKEN not set.")
            if target.detected_kind in ("domain", "url"):
                dom = target.extracted_domain or clean_val
                res = client.riskrecon_lookup_by_domain(dom)
            elif target.detected_kind == "vulnerability":
                res = client.riskrecon_lookup_by_cve(target.canonical_name)
            else:
                return None, 0, [], f"RiskRecon skipped for {target.detected_kind}."
            return res, len(res), [], f"RiskRecon returned {len(res)} TOE(s)."

        handlers: dict[str, Callable[[], tuple[Any, int, list[ResearchPivot], str]]] = {
            "v2_intel": _run_v2,
            "soar": _run_soar,
            "links": _run_links,
            "analyst_notes": _run_notes,
            "threat_actors": _run_actors,
            "threat_map": _run_threat_map,
            "detection_rules": _run_detection_rules,
            "malware_intel": _run_malware_intel,
            "risk_history": _run_risk_history,
            "identity": _run_identity,
            "alerts": _run_alerts,
            "playbook_alerts": _run_playbook_alerts,
            "collective_insights": _run_collective_insights,
            "sandbox": _run_sandbox,
            "extensions": _run_extensions,
            "asi": _run_asi,
            "riskrecon": _run_riskrecon,
        }

        for mod_key in rf_modules_requested:
            if mod_key not in handlers:
                continue
            if mod_key == "asi" and not client.asi_api_key and modules is None:
                sections[mod_key] = _skipped_section(
                    mod_key, "ASI not configured (set RF_ASI_API_KEY to enable)."
                )
                continue
            if mod_key == "riskrecon" and not client.riskrecon_token and modules is None:
                sections[mod_key] = _skipped_section(
                    mod_key, "RiskRecon not configured (set RF_RISKRECON_TOKEN to enable)."
                )
                continue
            if access_registry is not None and modules is None:
                cap = _MODULE_CAPABILITY_MAP.get(mod_key)
                if cap:
                    fp = _client_capability_fp(client, cap)
                    denial = access_registry.get_denial(cap, credential_fp=fp)
                    if denial is not None:
                        sections[mod_key] = ResearchSectionResult(
                            key=mod_key,
                            title=_SECTION_TITLES.get(mod_key, mod_key),
                            status="not_entitled",
                            status_code=denial.get("status_code"),
                            permission_type=str(denial.get("permission_type") or ""),
                            message=(
                                "Skipped (no API access cached: "
                                f"{denial.get('reason') or 'entitlement required'})"
                            ),
                            source_group="rf",
                        )
                        continue
            tasks.append((mod_key, handlers[mod_key]))
    elif include_rf:
        sections["v2_intel"] = ResearchSectionResult(
            key="v2_intel",
            title=_SECTION_TITLES["v2_intel"],
            status="not_configured",
            message="Recorded Future API token not configured (showing free OSINT results).",
            source_group="rf",
        )

    def _run_osint_batch() -> dict[str, OSINTSectionOutcome]:
        if active_osint_client is None:
            return {}
        return active_osint_client.enrich_target(
            clean_val,
            target.detected_kind,
            extracted_domain=target.extracted_domain,
            sources=osint_modules_requested,
        )

    # Execute Recorded Future modules and Passive OSINT suite concurrently
    with concurrent.futures.ThreadPoolExecutor(max_workers=7) as executor:
        osint_fut = (
            executor.submit(_run_osint_batch)
            if active_osint_client is not None
            else None
        )
        future_map = {
            executor.submit(_safe_run_section, key, fn): key for key, fn in tasks
        }
        for fut in concurrent.futures.as_completed(future_map):
            key = future_map[fut]
            if stop_ev is not None and stop_ev.is_set():
                break
            res = fut.result()
            sections[key] = res
            if access_registry is not None:
                cap = _MODULE_CAPABILITY_MAP.get(key)
                if cap:
                    fp = _client_capability_fp(client, cap)
                    if res.status == "not_entitled" and is_permanent_access_denial(
                        res.status_code,
                        permission_type=res.permission_type or "",
                        message=res.message,
                    ):
                        access_registry.record_denial(
                            cap,
                            credential_fp=fp,
                            status_code=res.status_code,
                            reason=res.message,
                            permission_type=res.permission_type or "",
                        )
                    elif res.status == "ok":
                        access_registry.record_available(cap, credential_fp=fp)

        if osint_fut is not None and not (stop_ev is not None and stop_ev.is_set()):
            try:
                osint_outcomes = osint_fut.result()
                for ok_key, outcome in osint_outcomes.items():
                    sections[ok_key] = _osint_outcome_to_section(outcome)
            except Exception as exc:
                logger.debug("OSINT enrichment batch failed: %s", exc)

    # Preserve canonical section order (RF first, then OSINT)
    ordered_sections: dict[str, ResearchSectionResult] = {}
    for key in ALL_RESEARCH_MODULES:
        if key in sections:
            ordered_sections[key] = sections[key]

    risk_score: int | None = None
    risk_string = ""
    criticality_label = ""
    ai_summary = ""

    v2_sec = ordered_sections.get("v2_intel")
    if v2_sec and isinstance(v2_sec.data, dict):
        lookup = v2_sec.data.get("lookup")
        if isinstance(lookup, dict):
            d = lookup.get("data") if isinstance(lookup.get("data"), dict) else lookup
            if isinstance(d, dict):
                raw_risk = d.get("risk")
                risk_obj: dict[str, Any] = raw_risk if isinstance(raw_risk, dict) else {}
                if isinstance(risk_obj.get("score"), int):
                    risk_score = risk_obj["score"]
                risk_string = str(risk_obj.get("riskString") or "")
                criticality_label = str(risk_obj.get("criticalityLabel") or "")
                raw_ai = d.get("aiInsights")
                ai_obj: dict[str, Any] = raw_ai if isinstance(raw_ai, dict) else {}
                ai_summary = str(ai_obj.get("text") or risk_obj.get("riskSummary") or "")

    if risk_score is None:
        soar_sec = ordered_sections.get("soar")
        if soar_sec and isinstance(soar_sec.data, dict):
            s_data = soar_sec.data.get("data")
            if isinstance(s_data, list):
                res_list = s_data
            elif isinstance(s_data, dict):
                res_list = s_data.get("results") or []
            else:
                res_list = soar_sec.data.get("results") or []
            if res_list and isinstance(res_list[0], dict):
                r_obj = res_list[0].get("risk") or {}
                if isinstance(r_obj.get("score"), int):
                    risk_score = r_obj["score"]
                if not risk_string and r_obj.get("riskString"):
                    risk_string = str(r_obj["riskString"])

    all_pivots: list[ResearchPivot] = []
    for sec in ordered_sections.values():
        all_pivots.extend(sec.pivots)
    for cand in target.candidates:
        if not isinstance(cand, dict):
            continue
        cid = str(cand.get("id") or "").strip()
        if not cid:
            continue
        cname = str(cand.get("name") or cid).strip()
        ctype = str(cand.get("type") or "Entity").strip()
        all_pivots.append(
            ResearchPivot(
                entity_id=cid,
                name=cname,
                entity_type=ctype,
                source_section="entity_match",
                relationship="Matching Entity",
                pivot_kind=_infer_pivot_kind(ctype, cid),
            )
        )
    deduped_pivots = _deduplicate_pivots(
        all_pivots, exclude_entity_id=target.entity_id
    )

    dossier = ResearchDossier(
        target=target,
        generated_at=datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        risk_score=risk_score,
        risk_string=risk_string,
        criticality_label=criticality_label,
        ai_summary=ai_summary,
        sections=ordered_sections,
        pivots=deduped_pivots,
    )
    dossier.unified_verdict = compute_unified_verdict(dossier)
    return dossier


_PROBE_HOST_CAPABILITY_MAP: dict[str, str] = {
    "sandbox.recordedfuture.com": "sandbox_v0",
    "api.securitytrails.com": "asi",
    "pfi.regemini.com": "pfi",
    "api.riskrecon.com": "riskrecon",
}


def _classify_probe_capability(endpoint: str) -> str | None:
    """Resolve an API capability key using parsed URL hostnames rather than substring checks."""
    ep_clean = endpoint.strip().lower()
    host = ""
    if "://" in ep_clean:
        host = urlparse(ep_clean).hostname or ""
    elif not ep_clean.startswith("/"):
        host = urlparse(f"https://{ep_clean}").hostname or ""
    if host in _PROBE_HOST_CAPABILITY_MAP:
        return _PROBE_HOST_CAPABILITY_MAP[host]
    return classify_rf_endpoint_capability(endpoint)


def probe_api_capabilities(
    client: RecordedFutureClient,
    *,
    access_registry: ApiAccessRegistry | None = None,
) -> list[dict[str, Any]]:
    """Safely probe read-only Recorded Future API surfaces to inspect token entitlements."""
    probes: list[tuple[str, str, Callable[[], Any]]] = [
        (
            "Lists & Watchlists",
            "/list/search",
            lambda: client.get_watchlists(list_types=["domain"], limit=1),
        ),
        (
            "Entity Match",
            "/entity-match/match",
            lambda: client.entity_match("APT29", limit=1),
        ),
        (
            "Connect v2 (IP/Domain/Hash/URL)",
            "/v2/ip/8.8.8.8",
            lambda: client.v2_lookup("ip", "8.8.8.8", fields=["entity", "risk"]),
        ),
        (
            "Connect v2 (Vulnerability)",
            "/v2/vulnerability/search",
            lambda: client.v2_search("vulnerability", freetext="CVE-2021-44228", limit=1),
        ),
        (
            "Connect v2 (Company by Domain)",
            "/v2/company/by_domain",
            lambda: client.v2_company_by_domain("google.com"),
        ),
        (
            "SOAR API v3",
            "/soar/v3/triage/contexts",
            lambda: client.soar_get_contexts(),
        ),
        (
            "Links Graph",
            "/links/metadata/entities",
            lambda: client.links_metadata_entities(),
        ),
        (
            "Analyst Notes",
            "/analyst-note/search",
            lambda: client.search_analyst_notes(limit=1, serialization="min"),
        ),
        (
            "Threat Maps & Actors",
            "/threat/maps",
            lambda: client.get_threat_maps(),
        ),
        (
            "Detection Rules (Sigma/YARA/Snort)",
            "/detection-rule/search",
            lambda: client.search_detection_rules(
                rule_types=["sigma"], limit=1, paginate=False
            ),
        ),
        (
            "Malware Intelligence",
            "/malware-intelligence/v1/query",
            lambda: client.malware_intel_query(
                "dynamic.network.flows.dst_port == 443", field="sha256"
            ),
        ),
        (
            "Alerts v3",
            "/alert/v3",
            lambda: client.search_alerts_v3(limit=1),
        ),
        (
            "Alert Rules v2",
            "/alert/v2/rule",
            lambda: client.search_alert_rules(limit=1),
        ),
        (
            "Playbook Alerts",
            "/playbook-alert/metadata/common",
            lambda: client.get_playbook_alert_metadata(),
        ),
        (
            "Cases",
            "/case/search",
            lambda: client.search_cases(limit=1),
        ),
        (
            "Risk History",
            "/risk/history",
            lambda: client.search_risk_history(["ip:8.8.8.8"]),
        ),
        (
            "Identity Intelligence",
            "/identity/metadata/dump/search",
            lambda: client.identity_dump_metadata(names=["linkedin"], limit=1),
        ),
        (
            "Collective Insights",
            "/collective-insights/search",
            lambda: client.search_collective_insights(limit=1),
        ),
        (
            "Fusion v3",
            "/fusion/v3/files/directory/%2Fpublic",
            lambda: client.fusion_list_directory("/public"),
        ),
        (
            "Autonomous Threat Operations",
            "/autonomous-threat-operations/v1/sources",
            lambda: client.ato_list_sources(),
        ),
        (
            "STIX / TAXII 2.1",
            "/taxii2/",
            lambda: client.taxii2_discover(),
        ),
        (
            "Sandbox v0",
            "sandbox.recordedfuture.com/api/v0/samples",
            lambda: client.sandbox_list_samples(limit=1),
        ),
        (
            "Attack Surface Intelligence (ASI)",
            "api.securitytrails.com/v2/projects",
            lambda: client.asi_list_projects(),
        ),
        (
            "Payment Fraud Intelligence (PFI)",
            "pfi.regemini.com/api/v1/task/list",
            lambda: client.pfi_list_tasks(),
        ),
        (
            "RiskRecon",
            "api.riskrecon.com/v1/toes",
            lambda: client.riskrecon_list_toes(),
        ),
    ]

    def _run_probe(idx: int, family: str, endpoint: str, fn: Callable[[], Any]) -> tuple[int, dict[str, Any]]:
        started = time.perf_counter()
        try:
            fn()
            return idx, {
                "family": family,
                "endpoint": endpoint,
                "status": "available",
                "status_code": 200,
                "detail": "Accessible with current credentials.",
                "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 2),
            }
        except ConfigurationError as exc:
            return idx, {
                "family": family,
                "endpoint": endpoint,
                "status": "not_configured",
                "status_code": None,
                "detail": str(exc),
                "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 2),
            }
        except RecordedFutureAuthError as exc:
            return idx, {
                "family": family,
                "endpoint": endpoint,
                "status": "not_entitled",
                "status_code": exc.status_code,
                "detail": f"{exc.permission_type}: {exc.message}",
                "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 2),
            }
        except RecordedFutureError as exc:
            return idx, {
                "family": family,
                "endpoint": endpoint,
                "status": "error",
                "status_code": exc.status_code,
                "detail": str(exc),
                "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 2),
            }
        except Exception as exc:
            return idx, {
                "family": family,
                "endpoint": endpoint,
                "status": "error",
                "status_code": None,
                "detail": str(exc),
                "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 2),
            }

    results: dict[int, dict[str, Any]] = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as executor:
        futs = [
            executor.submit(_run_probe, idx, fam, ep, fn)
            for idx, (fam, ep, fn) in enumerate(probes)
        ]
        for fut in concurrent.futures.as_completed(futs):
            idx, rec = fut.result()
            results[idx] = rec
            if access_registry is not None:
                cap = _classify_probe_capability(str(rec.get("endpoint") or ""))
                if cap:
                    fp = _client_capability_fp(client, cap)
                    if rec.get("status") == "available":
                        access_registry.record_available(cap, credential_fp=fp)
                    elif rec.get("status") == "not_entitled" and is_permanent_access_denial(
                        rec.get("status_code"),
                        message=str(rec.get("detail") or ""),
                    ):
                        access_registry.record_denial(
                            cap,
                            credential_fp=fp,
                            status_code=rec.get("status_code"),
                            reason=str(rec.get("detail") or ""),
                        )
    return [results[i] for i in range(len(probes))]
