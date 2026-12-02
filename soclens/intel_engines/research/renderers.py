"""Markdown and JSON dossier renderers and file exporters."""

from __future__ import annotations

import json
from pathlib import Path

from soclens.intel_engines.research.models_constants import ResearchDossier
from soclens.intel_engines.research.pivots_verdict import compute_unified_verdict


def render_dossier_markdown(dossier: ResearchDossier) -> str:
    """Render a unified RF + OSINT ``ResearchDossier`` as a structured Markdown report."""
    t = dossier.target
    verdict = dossier.unified_verdict or compute_unified_verdict(dossier)
    has_rf = bool(dossier.rf_sections)
    title_prefix = (
        "Recorded Future Threat Research Dossier"
        if has_rf
        else "SOCLens Passive OSINT Dossier"
    )
    lines: list[str] = [
        f"# {title_prefix}: {t.canonical_name}",
        "",
        f"- **Raw Query:** `{t.raw_query}`",
        f"- **Detected Kind:** `{t.detected_kind}`",
        f"- **Entity ID:** `{t.entity_id or 'Unresolved'}`",
        f"- **Entity Type:** `{t.rf_type or 'N/A'}`",
        f"- **Generated At:** `{dossier.generated_at}`",
    ]
    if verdict.get("label"):
        v_sum = f" — {verdict['summary']}" if verdict.get("summary") else ""
        lines.append(f"- **Unified Verdict:** **{verdict['label']}**{v_sum}")
    if dossier.risk_score is not None:
        crit = f" ({dossier.criticality_label})" if dossier.criticality_label else ""
        rstr = f" [{dossier.risk_string}]" if dossier.risk_string else ""
        lines.append(f"- **Recorded Future Risk Score:** **{dossier.risk_score}/99**{crit}{rstr}")
    if t.aliases:
        lines.append(f"- **Aliases:** {', '.join(t.aliases[:15])}")
    if dossier.ai_summary:
        lines.extend(["", "## Executive Summary / AI Insights", "", dossier.ai_summary])

    # OSINT Infrastructure & Reputation Intelligence
    osint_secs = dossier.osint_sections
    osint_ok = [s for s in osint_secs.values() if s.status == "ok" and isinstance(s.data, dict)]
    if osint_ok:
        lines.extend(["", "## OSINT & Infrastructure Intelligence", ""])
        for sec in osint_ok:
            d = sec.data
            lines.append(f"### {sec.title}")
            lines.append(f"- **Summary:** {sec.message}")
            if sec.key == "osint_rdap":
                for lbl, key_name in (
                    ("Registrar", "registrar"),
                    ("Registrant", "registrant"),
                    ("Created", "created"),
                    ("Expires", "expires"),
                    ("Domain Age (days)", "age_days"),
                    ("Abuse Email", "abuse_email"),
                    ("Country", "country"),
                ):
                    if d.get(key_name) not in (None, ""):
                        lines.append(f"- **{lbl}:** {d[key_name]}")
                if d.get("cidrs"):
                    lines.append(f"- **CIDR(s):** {', '.join(d['cidrs'])}")
                if d.get("nameservers"):
                    lines.append(f"- **Nameservers:** {', '.join(d['nameservers'][:8])}")
            elif sec.key == "osint_dns":
                for rtype in ("a", "aaaa", "mx", "ns", "cname", "ptr"):
                    if d.get(rtype):
                        lines.append(f"- **{rtype.upper()}:** {', '.join(str(x) for x in d[rtype][:8])}")
                if d.get("spf_status"):
                    lines.append(f"- **SPF:** {d['spf_status']}")
                if d.get("dmarc_policy"):
                    lines.append(f"- **DMARC:** {d['dmarc_policy']}")
            elif sec.key == "osint_geoip":
                loc = ", ".join(p for p in (d.get("city"), d.get("region"), d.get("country")) if p)
                lines.append(f"- **Location:** {loc or '-'} | **ASN:** {d.get('asn') or '-'} | **ISP/Org:** {d.get('org') or d.get('isp') or '-'}")
            elif sec.key == "osint_bgp":
                if d.get("prefix"):
                    lines.append(f"- **BGP Prefix:** `{d['prefix']}` | **ASNs:** {', '.join(d.get('asns') or []) or '-'} | **Holder:** {d.get('holder') or '-'}")
                if d.get("abuse_contacts"):
                    lines.append(f"- **Abuse Contacts:** {', '.join(d['abuse_contacts'])}")
            elif sec.key == "osint_shodan":
                if d.get("ports"):
                    lines.append(f"- **Open Ports:** {', '.join(str(p) for p in d['ports'])}")
                if d.get("vulns"):
                    lines.append(f"- **CVEs:** {', '.join(d['vulns'][:15])}")
                if d.get("cpes"):
                    lines.append(f"- **Services (CPEs):** {', '.join(d['cpes'][:10])}")
                if d.get("tags"):
                    lines.append(f"- **Tags:** {', '.join(d['tags'])}")
            elif sec.key == "osint_virustotal":
                lines.append(
                    f"- **Detections:** {d.get('malicious', 0)} malicious, "
                    f"{d.get('suspicious', 0)} suspicious / {d.get('total_engines', 0)} engines"
                )
                if d.get("gui_url"):
                    lines.append(f"- **Report:** {d['gui_url']}")
            elif sec.key == "osint_crtsh":
                lines.append(f"- **Certificates:** {d.get('total_certs', 0)} | **Subdomains:** {d.get('unique_subdomains_count', 0)}")
                if d.get("subdomains"):
                    lines.append(f"- **Sample Subdomains:** {', '.join(d['subdomains'][:12])}")
            elif sec.key == "osint_vuln":
                if d.get("in_kev"):
                    lines.append("- **CISA KEV:** YES — Actively Exploited in the Wild")
                if d.get("epss_score") is not None:
                    lines.append(f"- **EPSS:** {d['epss_score'] * 100:.2f}% (percentile {(d.get('epss_percentile') or 0) * 100:.1f}%)")
                if d.get("cvss_score") is not None:
                    lines.append(f"- **CVSS:** {d['cvss_score']} ({d.get('cvss_severity') or '-'})")
            lines.append("")

    # Triggered risk rules
    v2_sec = dossier.sections.get("v2_intel")
    if v2_sec and isinstance(v2_sec.data, dict):
        lookup = v2_sec.data.get("lookup") or {}
        d = lookup.get("data") if isinstance(lookup.get("data"), dict) else lookup
        risk_obj = d.get("risk") if isinstance(d, dict) else {}
        evidence = risk_obj.get("evidenceDetails") if isinstance(risk_obj, dict) else []
        if evidence:
            lines.extend(["", "## Triggered Risk Rules", "", "| Criticality | Rule | Evidence |", "|---|---|---|"])
            for ev in evidence[:20]:
                if not isinstance(ev, dict):
                    continue
                crit = ev.get("criticalityLabel") or ev.get("criticality") or "-"
                rule = str(ev.get("rule") or "-").replace("|", "\\|")
                ev_str = str(ev.get("evidenceString") or "-").replace("|", "\\|").replace("\n", " ")
                lines.append(f"| {crit} | {rule} | {ev_str[:180]} |")

    # Linked Entities / Pivots
    if dossier.pivots:
        lines.extend(
            [
                "",
                "## Linked Entities & Pivots",
                "",
                "| Entity | Type | ID | Risk | Sources | Relationship |",
                "|---|---|---|---|---|---|",
            ]
        )
        for p in dossier.pivots[:30]:
            score_str = str(p.risk_score) if p.risk_score is not None else "-"
            lines.append(
                f"| {p.name.replace('|', '\\|')} | {p.entity_type} | `{p.entity_id}` | "
                f"{score_str} | {p.source_section} | {p.relationship.replace('|', '\\|')[:100]} |"
            )

    # Analyst Notes
    notes_sec = dossier.sections.get("analyst_notes")
    if notes_sec and isinstance(notes_sec.data, dict):
        notes = notes_sec.data.get("data") or []
        if notes:
            lines.extend(["", "## Analyst Notes", ""])
            for note in notes[:15]:
                if not isinstance(note, dict):
                    continue
                attrs = note.get("attributes") or {}
                title = attrs.get("title") or note.get("id")
                pub = attrs.get("published") or "-"
                topic_names = [
                    str(tp.get("name") or tp.get("id"))
                    for tp in (attrs.get("topic") or [])
                    if isinstance(tp, dict)
                ]
                lines.append(f"### {title}")
                lines.append(f"- **ID:** `{note.get('id')}` | **Published:** {pub} | **Topics:** {', '.join(topic_names) or '-'}")
                text_body = str(attrs.get("text") or "").strip()
                if text_body:
                    lines.extend(["", text_body[:1200] + ("..." if len(text_body) > 1200 else ""), ""])

    # Detection Rules
    rules_sec = dossier.sections.get("detection_rules")
    if rules_sec and isinstance(rules_sec.data, list) and rules_sec.data:
        lines.extend(["", "## Detection Rules", ""])
        for rule in rules_sec.data[:15]:
            if not isinstance(rule, dict):
                continue
            lines.append(
                f"- **{rule.get('title') or rule.get('id')}** "
                f"(type: `{rule.get('type', 'unknown')}`, updated: {rule.get('updated', '-')})"
            )

    # Section Status Matrix
    lines.extend(
        [
            "",
            "## API & OSINT Source Coverage",
            "",
            "| Source | Group | Status | HTTP | Count | Elapsed (ms) | Notes |",
            "|---|---|---|---|---|---|---|",
        ]
    )
    for sec in dossier.sections.values():
        code_str = str(sec.status_code) if sec.status_code is not None else "-"
        grp = "OSINT" if sec.source_group == "osint" else "RF"
        lines.append(
            f"| {sec.title} | `{grp}` | `{sec.status}` | {code_str} | {sec.count} | {sec.elapsed_ms:.1f} | "
            f"{sec.message.replace('|', '\\|')[:120]} |"
        )
    lines.append("")
    return "\n".join(lines)


def export_dossier_markdown(dossier: ResearchDossier, output_path: Path | str) -> Path:
    """Write a ``ResearchDossier`` Markdown report to disk cross-platform."""
    dest = Path(output_path).expanduser().resolve()
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(render_dossier_markdown(dossier), encoding="utf-8")
    return dest


def export_dossier_json(dossier: ResearchDossier, output_path: Path | str) -> Path:
    """Write a ``ResearchDossier`` JSON report to disk cross-platform."""
    dest = Path(output_path).expanduser().resolve()
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(json.dumps(dossier.to_dict(), indent=2, default=str), encoding="utf-8")
    return dest
