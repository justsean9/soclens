"""Pivot extraction, deduplication, OSINT outcome mapping, and unified verdict scoring."""

from __future__ import annotations

import time
from collections.abc import Callable, Iterable
from typing import Any

from soclens.connectors.osint import OSINTSectionOutcome
from soclens.connectors.recorded_future import RecordedFutureAuthError, RecordedFutureError
from soclens.core_config.config import ConfigurationError
from soclens.intel_engines.research.models_constants import (
    _SECTION_TITLES,
    ResearchDossier,
    ResearchPivot,
    ResearchSectionResult,
)
from soclens.intel_engines.research.target_resolution import _infer_pivot_kind


def _safe_run_section(
    key: str,
    fn: Callable[[], tuple[Any, int, list[ResearchPivot], str]],
) -> ResearchSectionResult:
    title = _SECTION_TITLES.get(key, key)
    started = time.perf_counter()
    try:
        data, count, pivots, msg = fn()
        elapsed_ms = (time.perf_counter() - started) * 1000.0
        status = "ok" if count > 0 else "empty"
        return ResearchSectionResult(
            key=key,
            title=title,
            status=status,
            message=msg or (f"{count} result(s)" if count else "No records returned."),
            count=count,
            elapsed_ms=round(elapsed_ms, 2),
            data=data,
            pivots=pivots,
        )
    except RecordedFutureAuthError as exc:
        elapsed_ms = (time.perf_counter() - started) * 1000.0
        return ResearchSectionResult(
            key=key,
            title=title,
            status="not_entitled",
            status_code=exc.status_code,
            permission_type=exc.permission_type,
            message=str(exc),
            elapsed_ms=round(elapsed_ms, 2),
        )
    except ConfigurationError as exc:
        elapsed_ms = (time.perf_counter() - started) * 1000.0
        return ResearchSectionResult(
            key=key,
            title=title,
            status="not_configured",
            message=str(exc),
            elapsed_ms=round(elapsed_ms, 2),
        )
    except RecordedFutureError as exc:
        elapsed_ms = (time.perf_counter() - started) * 1000.0
        return ResearchSectionResult(
            key=key,
            title=title,
            status="error",
            status_code=exc.status_code,
            message=str(exc),
            elapsed_ms=round(elapsed_ms, 2),
        )
    except Exception as exc:
        elapsed_ms = (time.perf_counter() - started) * 1000.0
        return ResearchSectionResult(
            key=key,
            title=title,
            status="error",
            message=str(exc),
            elapsed_ms=round(elapsed_ms, 2),
        )


def _skipped_section(key: str, reason: str) -> ResearchSectionResult:
    return ResearchSectionResult(
        key=key,
        title=_SECTION_TITLES.get(key, key),
        status="skipped",
        message=reason,
    )


def _extract_v2_pivots(data_block: dict[str, Any]) -> list[ResearchPivot]:
    pivots: list[ResearchPivot] = []
    for rel_group in data_block.get("relatedEntities") or []:
        if not isinstance(rel_group, dict):
            continue
        rel_type = str(rel_group.get("type") or "Related")
        for item in rel_group.get("entities") or []:
            if not isinstance(item, dict):
                continue
            ent = item.get("entity") if isinstance(item.get("entity"), dict) else item
            if not isinstance(ent, dict):
                continue
            eid = str(ent.get("id") or "").strip()
            name = str(ent.get("name") or eid).strip()
            etype = str(ent.get("type") or rel_type).strip()
            if not eid:
                continue
            score = item.get("score") if isinstance(item.get("score"), int) else None
            pivots.append(
                ResearchPivot(
                    entity_id=eid,
                    name=name,
                    entity_type=etype,
                    source_section="v2_intel",
                    risk_score=score,
                    relationship=rel_type,
                    pivot_kind=_infer_pivot_kind(etype, eid),
                )
            )
    return pivots


def _extract_links_pivots(payload: dict[str, Any]) -> tuple[list[dict[str, Any]], list[ResearchPivot]]:
    raw_data = payload.get("data")
    groups: list[dict[str, Any]] = []
    if isinstance(raw_data, list):
        groups = [g for g in raw_data if isinstance(g, dict)]
    elif isinstance(raw_data, dict):
        groups = [raw_data]

    flat_links: list[dict[str, Any]] = []
    pivots: list[ResearchPivot] = []
    for grp in groups:
        for link in grp.get("links") or []:
            if not isinstance(link, dict):
                continue
            flat_links.append(link)
            eid = str(link.get("id") or "").strip()
            if not eid:
                continue
            name = str(link.get("name") or eid).strip()
            etype = str(link.get("type") or "").replace("type:", "").strip()
            raw_risk = link.get("risk")
            risk_obj: dict[str, Any] = raw_risk if isinstance(raw_risk, dict) else {}
            score = risk_obj.get("score") if isinstance(risk_obj.get("score"), int) else None
            secs = [
                str(s.get("name") or s.get("id") or "")
                for s in (link.get("sections") or [])
                if isinstance(s, dict)
            ]
            pivots.append(
                ResearchPivot(
                    entity_id=eid,
                    name=name,
                    entity_type=etype or "Entity",
                    source_section="links",
                    risk_score=score,
                    relationship=", ".join(s for s in secs if s) or "Linked",
                    pivot_kind=_infer_pivot_kind(etype, eid),
                )
            )
    return flat_links, pivots


def _extract_note_pivots(notes: list[dict[str, Any]]) -> list[ResearchPivot]:
    pivots: list[ResearchPivot] = []
    for note in notes:
        if not isinstance(note, dict):
            continue
        raw_attrs = note.get("attributes")
        attrs: dict[str, Any] = raw_attrs if isinstance(raw_attrs, dict) else {}
        title = str(attrs.get("title") or note.get("id") or "Analyst Note")
        for key, rel in (("note_entities", "Mentioned in Note"), ("context_entities", "Note Context")):
            for ent in attrs.get(key) or []:
                if not isinstance(ent, dict):
                    continue
                eid = str(ent.get("id") or "").strip()
                if not eid:
                    continue
                etype = str(ent.get("type") or "Entity").strip()
                name = str(ent.get("name") or eid).strip()
                pivots.append(
                    ResearchPivot(
                        entity_id=eid,
                        name=name,
                        entity_type=etype,
                        source_section="analyst_notes",
                        relationship=f"{rel}: {title[:45]}",
                        pivot_kind=_infer_pivot_kind(etype, eid),
                    )
                )
    return pivots


def _deduplicate_pivots(
    pivots: Iterable[ResearchPivot], *, exclude_entity_id: str | None
) -> list[ResearchPivot]:
    excl = (exclude_entity_id or "").strip().lower()
    merged: dict[str, ResearchPivot] = {}
    for p in pivots:
        eid_low = p.entity_id.strip().lower()
        if not eid_low or (excl and eid_low == excl):
            continue
        existing = merged.get(eid_low)
        if existing is None:
            merged[eid_low] = ResearchPivot(
                entity_id=p.entity_id,
                name=p.name,
                entity_type=p.entity_type,
                source_section=p.source_section,
                risk_score=p.risk_score,
                relationship=p.relationship,
                pivot_kind=p.pivot_kind,
            )
        else:
            if existing.risk_score is None and p.risk_score is not None:
                existing.risk_score = p.risk_score
            elif (
                existing.risk_score is not None
                and p.risk_score is not None
                and p.risk_score > existing.risk_score
            ):
                existing.risk_score = p.risk_score
            if p.source_section and p.source_section not in existing.source_section:
                existing.source_section = f"{existing.source_section}, {p.source_section}"
            if p.relationship and p.relationship not in existing.relationship:
                existing.relationship = (
                    f"{existing.relationship}; {p.relationship}"
                    if existing.relationship
                    else p.relationship
                )
    out = list(merged.values())
    out.sort(
        key=lambda x: (
            x.risk_score is not None,
            x.risk_score if x.risk_score is not None else -1,
            x.name.lower(),
        ),
        reverse=True,
    )
    return out


def _osint_outcome_to_section(outcome: OSINTSectionOutcome) -> ResearchSectionResult:
    """Convert an ``OSINTSectionOutcome`` into a unified ``ResearchSectionResult``."""
    pivots: list[ResearchPivot] = []
    for raw_piv in outcome.pivots:
        if not isinstance(raw_piv, dict):
            continue
        eid = str(raw_piv.get("entity_id") or "").strip()
        if not eid:
            continue
        pivots.append(
            ResearchPivot(
                entity_id=eid,
                name=str(raw_piv.get("name") or eid),
                entity_type=str(raw_piv.get("entity_type") or "Entity"),
                source_section=str(raw_piv.get("source_section") or outcome.key),
                risk_score=(
                    raw_piv["risk_score"]
                    if isinstance(raw_piv.get("risk_score"), int)
                    else None
                ),
                relationship=str(raw_piv.get("relationship") or ""),
                pivot_kind=str(raw_piv.get("pivot_kind") or "auto"),
            )
        )
    return ResearchSectionResult(
        key=outcome.key,
        title=outcome.title,
        status=outcome.status,
        status_code=outcome.status_code,
        message=outcome.message,
        count=outcome.count,
        elapsed_ms=outcome.elapsed_ms,
        data=outcome.data,
        pivots=pivots,
        source_group="osint",
    )


def compute_unified_verdict(dossier: ResearchDossier) -> dict[str, Any]:
    """Synthesize Recorded Future risk + all passive OSINT findings into one verdict object."""
    signals: list[dict[str, str]] = []
    severity_rank = {"unknown": 0, "benign": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}
    max_level = "unknown"
    benign_evidence: list[str] = []

    def _bump(level: str) -> None:
        nonlocal max_level
        if severity_rank.get(level, 0) > severity_rank.get(max_level, 0):
            max_level = level

    # 1. Recorded Future Risk Score
    if dossier.risk_score is not None:
        score = dossier.risk_score
        if score >= 90:
            rf_sev = "critical"
        elif score >= 65:
            rf_sev = "high"
        elif score >= 25:
            rf_sev = "medium"
        elif score >= 5:
            rf_sev = "low"
        else:
            rf_sev = "benign"
        _bump(rf_sev)
        lbl = f" ({dossier.criticality_label})" if dossier.criticality_label else ""
        signals.append({"source": "Recorded Future", "severity": rf_sev, "text": f"Risk {score}/99{lbl}"})

    # 2. VirusTotal
    vt_sec = dossier.sections.get("osint_virustotal")
    if vt_sec and vt_sec.status == "ok" and isinstance(vt_sec.data, dict):
        mal = int(vt_sec.data.get("malicious") or 0)
        susp = int(vt_sec.data.get("suspicious") or 0)
        tot = int(vt_sec.data.get("total_engines") or 0)
        if mal >= 5:
            vt_sev = "critical"
        elif mal >= 1:
            vt_sev = "high"
        elif susp >= 1:
            vt_sev = "medium"
        else:
            vt_sev = "benign"
            benign_evidence.append(f"VT 0/{tot}")
        _bump(vt_sev)
        txt = f"{mal}/{tot} malicious" + (f", {susp} suspicious" if susp else "")
        signals.append({"source": "VirusTotal", "severity": vt_sev, "text": txt})

    # 3. AbuseIPDB
    ab_sec = dossier.sections.get("osint_abuseipdb")
    if ab_sec and ab_sec.status == "ok" and isinstance(ab_sec.data, dict):
        ab_score = int(ab_sec.data.get("abuse_confidence_score") or 0)
        ab_rep = int(ab_sec.data.get("total_reports") or 0)
        is_tor = bool(ab_sec.data.get("is_tor"))
        is_wl = bool(ab_sec.data.get("is_whitelisted"))
        if ab_score >= 75:
            ab_sev = "critical"
        elif ab_score >= 35 or is_tor:
            ab_sev = "high"
        elif ab_score >= 10:
            ab_sev = "medium"
        elif is_wl:
            ab_sev = "benign"
            benign_evidence.append("AbuseIPDB Whitelisted")
        else:
            ab_sev = "low"
        _bump(ab_sev)
        extra = " (TOR)" if is_tor else (" (Whitelisted)" if is_wl else "")
        signals.append(
            {"source": "AbuseIPDB", "severity": ab_sev, "text": f"{ab_score}% ({ab_rep} reports){extra}"}
        )

    # 4. abuse.ch (ThreatFox / URLhaus / MalwareBazaar)
    ach_sec = dossier.sections.get("osint_abusech")
    if ach_sec and ach_sec.status == "ok" and isinstance(ach_sec.data, dict):
        tf_cnt = len(ach_sec.data.get("threatfox") or [])
        mb_cnt = len(ach_sec.data.get("malwarebazaar") or [])
        uh_present = bool(ach_sec.data.get("urlhaus"))
        if tf_cnt or mb_cnt or uh_present:
            _bump("critical")
            signals.append(
                {"source": "abuse.ch", "severity": "critical", "text": ach_sec.message}
            )

    # 5. AlienVault OTX
    otx_sec = dossier.sections.get("osint_otx")
    if otx_sec and otx_sec.status == "ok" and isinstance(otx_sec.data, dict):
        p_cnt = int(otx_sec.data.get("pulse_count") or 0)
        vals = otx_sec.data.get("validations") or []
        if p_cnt >= 10:
            o_sev = "high"
        elif p_cnt >= 1:
            o_sev = "medium"
        elif vals:
            o_sev = "benign"
            benign_evidence.append("OTX Validated")
        else:
            o_sev = "low"
        _bump(o_sev)
        if p_cnt or vals:
            signals.append(
                {
                    "source": "OTX",
                    "severity": o_sev,
                    "text": f"{p_cnt} pulse(s)" if p_cnt else "Validated/Whitelisted",
                }
            )

    # 6. URLScan
    us_sec = dossier.sections.get("osint_urlscan")
    if us_sec and us_sec.status == "ok" and isinstance(us_sec.data, dict):
        mal_cnt = int(us_sec.data.get("malicious_count") or 0)
        tot_cnt = int(us_sec.data.get("total") or 0)
        if mal_cnt > 0:
            _bump("high")
            signals.append(
                {"source": "URLScan", "severity": "high", "text": f"{mal_cnt} malicious scan(s)"}
            )
        elif tot_cnt > 0:
            signals.append({"source": "URLScan", "severity": "low", "text": f"{tot_cnt} public scan(s)"})

    # 7. GreyNoise
    gn_sec = dossier.sections.get("osint_greynoise")
    if gn_sec and gn_sec.status == "ok" and isinstance(gn_sec.data, dict):
        cls = str(gn_sec.data.get("classification") or "unknown").lower()
        riot = bool(gn_sec.data.get("riot"))
        noise = bool(gn_sec.data.get("noise"))
        if cls == "malicious":
            _bump("high")
            signals.append({"source": "GreyNoise", "severity": "high", "text": "Malicious Scanner"})
        elif riot:
            _bump("benign")
            benign_evidence.append(f"GreyNoise RIOT ({gn_sec.data.get('name') or 'Benign'})")
            signals.append(
                {
                    "source": "GreyNoise",
                    "severity": "benign",
                    "text": f"RIOT Benign ({gn_sec.data.get('name') or 'Service'})",
                }
            )
        elif noise:
            _bump("medium")
            signals.append({"source": "GreyNoise", "severity": "medium", "text": "Internet Mass Scanner"})

    # 8. SANS DShield
    ds_sec = dossier.sections.get("osint_dshield")
    if ds_sec and ds_sec.status == "ok" and isinstance(ds_sec.data, dict):
        att = int(ds_sec.data.get("attacks") or 0)
        cnt = int(ds_sec.data.get("count") or 0)
        if cnt >= 100 or att >= 50:
            _bump("high")
            signals.append(
                {"source": "DShield", "severity": "high", "text": f"{cnt} reports / {att} targets"}
            )
        elif cnt > 0 or att > 0:
            _bump("medium")
            signals.append(
                {"source": "DShield", "severity": "medium", "text": f"{cnt} reports / {att} targets"}
            )

    # 9. Shodan InternetDB
    sh_sec = dossier.sections.get("osint_shodan")
    if sh_sec and sh_sec.status == "ok" and isinstance(sh_sec.data, dict):
        ports = sh_sec.data.get("ports") or []
        vulns = sh_sec.data.get("vulns") or []
        tags = sh_sec.data.get("tags") or []
        if "compromised" in [str(t).lower() for t in tags]:
            _bump("critical")
            sh_sev = "critical"
        elif vulns:
            _bump("medium")
            sh_sev = "medium"
        else:
            sh_sev = "low"
        signals.append(
            {
                "source": "Shodan",
                "severity": sh_sev,
                "text": f"{len(ports)} open port(s)" + (f", {len(vulns)} CVE(s)" if vulns else ""),
            }
        )

    # 10. WHOIS / RDAP Newly Registered Domain signal
    rdap_sec = dossier.sections.get("osint_rdap")
    if rdap_sec and rdap_sec.status == "ok" and isinstance(rdap_sec.data, dict):
        age = rdap_sec.data.get("age_days")
        flag = rdap_sec.data.get("age_flag")
        if flag == "newly_registered" and isinstance(age, int):
            _bump("high")
            signals.append(
                {"source": "WHOIS", "severity": "high", "text": f"Newly Registered ({age}d old)"}
            )
        elif flag == "recent" and isinstance(age, int):
            _bump("medium")
            signals.append({"source": "WHOIS", "severity": "medium", "text": f"Recent Domain ({age}d old)"})

    # 11. CIRCL Hashlookup (NSRL Known-Good)
    hl_sec = dossier.sections.get("osint_hashlookup")
    if hl_sec and hl_sec.status == "ok" and isinstance(hl_sec.data, dict) and hl_sec.data.get("known_good"):
        _bump("benign")
        prod = str(hl_sec.data.get("product_name") or hl_sec.data.get("file_name") or "NSRL")
        benign_evidence.append(f"NSRL Known-Good ({prod})")
        signals.append({"source": "NSRL", "severity": "benign", "text": f"Known-Good ({prod})"})

    # 12. CVE / EPSS / CISA KEV
    vuln_sec = dossier.sections.get("osint_vuln")
    if vuln_sec and vuln_sec.status == "ok" and isinstance(vuln_sec.data, dict):
        in_kev = bool(vuln_sec.data.get("in_kev"))
        epss = vuln_sec.data.get("epss_score")
        cvss = vuln_sec.data.get("cvss_score")
        if in_kev:
            _bump("critical")
            signals.append({"source": "CISA KEV", "severity": "critical", "text": "Actively Exploited (KEV)"})
        if isinstance(epss, float):
            ep_sev = "high" if epss >= 0.5 else ("medium" if epss >= 0.1 else "low")
            _bump(ep_sev)
            signals.append({"source": "EPSS", "severity": ep_sev, "text": f"{epss * 100:.1f}% exploit prob"})
        elif isinstance(cvss, float):
            cv_sev = "critical" if cvss >= 9.0 else ("high" if cvss >= 7.0 else "medium")
            _bump(cv_sev)
            signals.append({"source": "CVE", "severity": cv_sev, "text": f"CVSS {cvss}"})

    label_map = {
        "critical": "CRITICAL RISK",
        "high": "HIGH RISK",
        "medium": "SUSPICIOUS / MODERATE",
        "low": "LOW RISK",
        "benign": "KNOWN BENIGN / CLEAN",
        "unknown": "INFO / UNRATED",
    }

    osint_secs = list(dossier.osint_sections.values())
    rf_secs = list(dossier.rf_sections.values())
    osint_ok = sum(1 for s in osint_secs if s.status == "ok")
    osint_need_key = sum(1 for s in osint_secs if s.status == "not_configured")
    rf_ok = sum(1 for s in rf_secs if s.status == "ok")

    top_summary = " | ".join(f"{s['source']}: {s['text']}" for s in signals[:5])
    if not top_summary and benign_evidence:
        top_summary = " | ".join(benign_evidence[:3])

    return {
        "level": max_level,
        "label": label_map.get(max_level, "INFO / UNRATED"),
        "summary": top_summary,
        "signals": signals,
        "rf_sources_ok": rf_ok,
        "osint_sources_ok": osint_ok,
        "osint_sources_total": len(osint_secs),
        "osint_sources_need_key": osint_need_key,
    }
