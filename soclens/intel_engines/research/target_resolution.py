"""Target classification and Recorded Future entity resolution."""

from __future__ import annotations

import ipaddress
import logging
from typing import Any
from urllib.parse import urlparse

from soclens.connectors.recorded_future import ENTITY_ID_PREFIXES, RecordedFutureClient
from soclens.intel_engines.research.models_constants import (
    _ASN_RE,
    _CVE_RE,
    _DOMAIN_RE,
    _EMAIL_RE,
    _HEX_HASH_RE,
    _MITRE_RE,
    _RF_TYPE_TO_PIVOT_KIND,
    _RF_TYPE_TO_V2_TYPE,
    ResolvedTarget,
)

logger = logging.getLogger("soclens.intel_engines.research")

def _strip_prefix(value: str) -> str:
    lower = value.lower()
    for prefix in sorted(ENTITY_ID_PREFIXES.values(), key=len, reverse=True):
        if lower.startswith(prefix):
            return value[len(prefix) :].strip()
    for prefix in ("vuln:", "company:", "malware:", "threatactor:"):
        if lower.startswith(prefix):
            return value[len(prefix) :].strip()
    return value.strip()


def _infer_pivot_kind(entity_type: str, entity_id: str) -> str:
    clean_type = entity_type.replace("type:", "").strip().lower()
    if clean_type in _RF_TYPE_TO_PIVOT_KIND:
        return _RF_TYPE_TO_PIVOT_KIND[clean_type]
    low_id = entity_id.strip().lower()
    if low_id.startswith("ip:"):
        return "ip"
    if low_id.startswith("idn:"):
        return "domain"
    if low_id.startswith("hash:"):
        return "hash"
    if low_id.startswith("url:"):
        return "url"
    if low_id.startswith("mitre:"):
        return "mitre"
    if low_id.startswith("asn:"):
        return "asn"
    if low_id.startswith("email:"):
        return "email"
    return "auto"


def classify_research_target(
    raw_query: str, explicit_type: str | None = None
) -> ResolvedTarget:
    """Classify a user query or RF entity ID into a normalized ``ResolvedTarget``."""
    from soclens.platform.ioc_utils import fang_ioc

    clean = fang_ioc(raw_query.strip()) if isinstance(raw_query, str) else ""
    if not clean:
        raise ValueError("Research target cannot be empty.")

    forced = (explicit_type or "auto").strip().lower()
    if forced == "cve":
        forced = "vulnerability"

    lower = clean.lower()
    if forced in ("auto", ""):
        if lower.startswith("ip:"):
            val = clean[3:].strip()
            return ResolvedTarget(
                raw_query=clean,
                detected_kind="ip",
                entity_id=f"ip:{val}",
                canonical_name=val,
                rf_type="IpAddress",
                v2_type="ip",
                v2_lookup_id=val,
            )
        if lower.startswith("idn:"):
            val = clean[4:].strip().lower()
            return ResolvedTarget(
                raw_query=clean,
                detected_kind="domain",
                entity_id=f"idn:{val}",
                canonical_name=val,
                rf_type="InternetDomainName",
                v2_type="domain",
                v2_lookup_id=val,
                extracted_domain=val,
            )
        if lower.startswith("hash:"):
            val = clean[5:].strip().lower()
            return ResolvedTarget(
                raw_query=clean,
                detected_kind="hash",
                entity_id=f"hash:{val}",
                canonical_name=val,
                rf_type="Hash",
                v2_type="hash",
                v2_lookup_id=val,
            )
        if lower.startswith("url:"):
            val = clean[4:].strip()
            host = urlparse(val).hostname
            return ResolvedTarget(
                raw_query=clean,
                detected_kind="url",
                entity_id=f"url:{val}",
                canonical_name=val,
                rf_type="URL",
                v2_type="url",
                v2_lookup_id=f"url:{val}",
                extracted_domain=host.lower() if host else None,
            )
        if lower.startswith("mitre:"):
            val = clean[6:].strip().upper()
            return ResolvedTarget(
                raw_query=clean,
                detected_kind="mitre",
                entity_id=f"mitre:{val}",
                canonical_name=val,
                rf_type="MitreAttackIdentifier",
            )
        if lower.startswith("asn:"):
            val = clean[4:].strip().upper()
            return ResolvedTarget(
                raw_query=clean,
                detected_kind="asn",
                entity_id=f"asn:{val}",
                canonical_name=val,
                rf_type="ASNumber",
            )
        if lower.startswith("email:"):
            val = clean[6:].strip().lower()
            dom = val.split("@", 1)[1] if "@" in val else None
            return ResolvedTarget(
                raw_query=clean,
                detected_kind="email",
                entity_id=f"email:{val}",
                canonical_name=val,
                rf_type="EmailAddress",
                extracted_domain=dom,
            )

        known_other_prefixes = tuple(
            p
            for p in ENTITY_ID_PREFIXES.values()
            if p not in ("ip:", "idn:", "hash:", "url:", "mitre:", "asn:", "email:")
        ) + ("vuln:", "company:", "malware:", "threatactor:")
        if lower.startswith(known_other_prefixes):
            val = _strip_prefix(clean)
            if lower.startswith("vuln:"):
                return ResolvedTarget(
                    raw_query=clean,
                    detected_kind="vulnerability",
                    entity_id=clean,
                    canonical_name=val,
                    rf_type="CyberVulnerability",
                    v2_type="vulnerability",
                    v2_lookup_id=clean,
                )
            if lower.startswith("company:"):
                return ResolvedTarget(
                    raw_query=clean,
                    detected_kind="company",
                    entity_id=clean,
                    canonical_name=val,
                    rf_type="Company",
                    v2_type="company",
                    v2_lookup_id=clean,
                )
            if lower.startswith("malware:"):
                return ResolvedTarget(
                    raw_query=clean,
                    detected_kind="malware",
                    entity_id=clean,
                    canonical_name=val,
                    rf_type="Malware",
                    v2_type="malware",
                    v2_lookup_id=clean,
                )
            return ResolvedTarget(
                raw_query=clean,
                detected_kind="entity_id",
                entity_id=clean,
                canonical_name=val,
            )

        # Infer by syntax when no prefix was provided
        if lower.startswith(("http://", "https://")):
            host = urlparse(clean).hostname
            return ResolvedTarget(
                raw_query=clean,
                detected_kind="url",
                entity_id=f"url:{clean}",
                canonical_name=clean,
                rf_type="URL",
                v2_type="url",
                v2_lookup_id=f"url:{clean}",
                extracted_domain=host.lower() if host else None,
            )
        try:
            ip_obj = ipaddress.ip_address(clean)
            ip_str = str(ip_obj)
            return ResolvedTarget(
                raw_query=clean,
                detected_kind="ip",
                entity_id=f"ip:{ip_str}",
                canonical_name=ip_str,
                rf_type="IpAddress",
                v2_type="ip",
                v2_lookup_id=ip_str,
            )
        except ValueError:
            pass

        if _CVE_RE.match(clean):
            cve_norm = clean.upper()
            return ResolvedTarget(
                raw_query=clean,
                detected_kind="vulnerability",
                entity_id=None,
                canonical_name=cve_norm,
                rf_type="CyberVulnerability",
                v2_type="vulnerability",
                v2_lookup_id=None,
            )
        if _HEX_HASH_RE.match(clean):
            h_norm = clean.lower()
            return ResolvedTarget(
                raw_query=clean,
                detected_kind="hash",
                entity_id=f"hash:{h_norm}",
                canonical_name=h_norm,
                rf_type="Hash",
                v2_type="hash",
                v2_lookup_id=h_norm,
            )
        email_match = _EMAIL_RE.match(clean)
        if email_match:
            return ResolvedTarget(
                raw_query=clean,
                detected_kind="email",
                entity_id=f"email:{clean.lower()}",
                canonical_name=clean.lower(),
                rf_type="EmailAddress",
                extracted_domain=email_match.group(1).lower(),
            )
        if _MITRE_RE.match(clean):
            code = clean.upper()
            return ResolvedTarget(
                raw_query=clean,
                detected_kind="mitre",
                entity_id=f"mitre:{code}",
                canonical_name=code,
                rf_type="MitreAttackIdentifier",
            )
        if _ASN_RE.match(clean):
            asn = clean.upper()
            return ResolvedTarget(
                raw_query=clean,
                detected_kind="asn",
                entity_id=f"asn:{asn}",
                canonical_name=asn,
                rf_type="ASNumber",
            )
        if _DOMAIN_RE.match(clean):
            dom = clean.lower()
            return ResolvedTarget(
                raw_query=clean,
                detected_kind="domain",
                entity_id=f"idn:{dom}",
                canonical_name=dom,
                rf_type="InternetDomainName",
                v2_type="domain",
                v2_lookup_id=dom,
                extracted_domain=dom,
            )
        return ResolvedTarget(
            raw_query=clean,
            detected_kind="text",
            entity_id=None,
            canonical_name=clean,
        )

    # Explicit type handling
    val = _strip_prefix(clean)
    if forced == "ip":
        return ResolvedTarget(
            raw_query=clean,
            detected_kind="ip",
            entity_id=f"ip:{val}",
            canonical_name=val,
            rf_type="IpAddress",
            v2_type="ip",
            v2_lookup_id=val,
        )
    if forced == "domain":
        dom = val.lower()
        return ResolvedTarget(
            raw_query=clean,
            detected_kind="domain",
            entity_id=f"idn:{dom}",
            canonical_name=dom,
            rf_type="InternetDomainName",
            v2_type="domain",
            v2_lookup_id=dom,
            extracted_domain=dom,
        )
    if forced == "hash":
        h_val = val.lower()
        return ResolvedTarget(
            raw_query=clean,
            detected_kind="hash",
            entity_id=f"hash:{h_val}",
            canonical_name=h_val,
            rf_type="Hash",
            v2_type="hash",
            v2_lookup_id=h_val,
        )
    if forced == "url":
        host = urlparse(val).hostname
        return ResolvedTarget(
            raw_query=clean,
            detected_kind="url",
            entity_id=f"url:{val}",
            canonical_name=val,
            rf_type="URL",
            v2_type="url",
            v2_lookup_id=f"url:{val}",
            extracted_domain=host.lower() if host else None,
        )
    if forced == "vulnerability":
        is_opaque = (
            not _CVE_RE.match(clean)
            and ":" not in clean
            and len(clean) in range(4, 16)
            and any(c.isdigit() or c in "-_" for c in clean)
        )
        return ResolvedTarget(
            raw_query=clean,
            detected_kind="vulnerability",
            entity_id=clean if is_opaque else None,
            canonical_name=clean.upper() if _CVE_RE.match(clean) else val,
            rf_type="CyberVulnerability",
            v2_type="vulnerability",
            v2_lookup_id=clean if is_opaque else None,
        )
    if forced == "malware":
        return ResolvedTarget(
            raw_query=clean,
            detected_kind="malware",
            entity_id=None,
            canonical_name=val,
            rf_type="Malware",
            v2_type="malware",
            v2_lookup_id=None,
        )
    if forced == "actor":
        return ResolvedTarget(
            raw_query=clean,
            detected_kind="actor",
            entity_id=None,
            canonical_name=val,
            rf_type="Organization",
        )
    if forced == "company":
        return ResolvedTarget(
            raw_query=clean,
            detected_kind="company",
            entity_id=None,
            canonical_name=val,
            rf_type="Company",
            v2_type="company",
            v2_lookup_id=None,
        )
    if forced == "email":
        em = val.lower()
        dom = em.split("@", 1)[1] if "@" in em else None
        return ResolvedTarget(
            raw_query=clean,
            detected_kind="email",
            entity_id=f"email:{em}",
            canonical_name=em,
            rf_type="EmailAddress",
            extracted_domain=dom,
        )
    if forced == "mitre":
        code = val.upper()
        return ResolvedTarget(
            raw_query=clean,
            detected_kind="mitre",
            entity_id=f"mitre:{code}",
            canonical_name=code,
            rf_type="MitreAttackIdentifier",
        )
    if forced == "asn":
        asn = val.upper()
        return ResolvedTarget(
            raw_query=clean,
            detected_kind="asn",
            entity_id=f"asn:{asn}",
            canonical_name=asn,
            rf_type="ASNumber",
        )
    if forced == "entity_id":
        return ResolvedTarget(
            raw_query=clean,
            detected_kind="entity_id",
            entity_id=clean,
            canonical_name=val,
        )
    return ResolvedTarget(
        raw_query=clean,
        detected_kind="text",
        entity_id=None,
        canonical_name=clean,
    )


def _pick_best_candidate(
    query: str, candidates: list[dict[str, Any]]
) -> dict[str, Any] | None:
    if not candidates:
        return None
    q_low = query.strip().lower()
    for cand in candidates:
        name = str(cand.get("name") or "").strip().lower()
        if name == q_low:
            return cand
        for alias in cand.get("aliases") or []:
            if str(alias).strip().lower() == q_low:
                return cand
    return candidates[0]


def resolve_research_target(
    client: RecordedFutureClient,
    raw_query: str,
    explicit_type: str | None = None,
) -> ResolvedTarget:
    """Resolve opaque RF entity IDs and aliases via Entity Match / Search APIs."""
    target = classify_research_target(raw_query, explicit_type=explicit_type)
    kind = target.detected_kind

    if kind in ("ip", "domain", "hash", "url"):
        return target

    if kind == "entity_id" and target.entity_id:
        try:
            meta = client.entity_lookup(target.entity_id)
            if isinstance(meta, dict) and meta:
                target.canonical_name = str(meta.get("name") or target.canonical_name)
                rf_type = str(meta.get("type") or "")
                if rf_type:
                    target.rf_type = rf_type
                    v2_mapped = _RF_TYPE_TO_V2_TYPE.get(rf_type.lower())
                    if v2_mapped:
                        target.v2_type = v2_mapped
                        target.v2_lookup_id = target.entity_id
                    mapped_kind = _RF_TYPE_TO_PIVOT_KIND.get(rf_type.lower())
                    if mapped_kind:
                        target.detected_kind = mapped_kind
                target.aliases = [str(a) for a in (meta.get("aliases") or []) if a]
        except Exception as exc:
            logger.debug("Entity lookup skipped for %s: %s", target.entity_id, exc)
        return target

    if kind == "vulnerability" and not target.entity_id:
        candidates: list[dict[str, Any]] = []
        try:
            matches = client.entity_match(
                target.canonical_name, types=["CyberVulnerability"], limit=5
            )
            if isinstance(matches, list):
                candidates.extend(m for m in matches if isinstance(m, dict))
        except Exception as exc:
            logger.debug("Entity match failed for CVE %s: %s", target.canonical_name, exc)

        if not candidates:
            try:
                srch = client.v2_search(
                    "vulnerability", freetext=target.canonical_name, limit=5
                )
                for row in (srch.get("data") or {}).get("results") or []:
                    ent = row.get("entity") if isinstance(row, dict) else None
                    if isinstance(ent, dict) and ent.get("id"):
                        candidates.append(ent)
            except Exception as exc:
                logger.debug("v2 vuln search fallback failed: %s", exc)

        target.candidates = candidates
        best = _pick_best_candidate(target.canonical_name, candidates)
        if best and best.get("id"):
            target.entity_id = str(best["id"])
            target.v2_lookup_id = target.entity_id
            target.canonical_name = str(best.get("name") or target.canonical_name)
            target.rf_type = str(best.get("type") or "CyberVulnerability")
        return target

    if kind == "actor":
        candidates = []
        aliases: list[str] = []
        try:
            actor_res = client.search_threat_actors(name=target.raw_query, limit=10)
            for item in actor_res.get("data") or []:
                if not isinstance(item, dict):
                    continue
                attrs = item.get("attributes") or {}
                item_aliases = [
                    str(a)
                    for a in (attrs.get("common_names") or []) + (attrs.get("alias") or [])
                    if a
                ]
                candidates.append(
                    {
                        "id": item.get("id"),
                        "type": item.get("type") or "Organization",
                        "name": attrs.get("name") or item.get("id"),
                        "aliases": item_aliases,
                    }
                )
        except Exception as exc:
            logger.debug("Threat actor search failed during resolution: %s", exc)

        if not candidates:
            try:
                matches = client.entity_match(target.raw_query, limit=10)
                if isinstance(matches, list):
                    candidates.extend(m for m in matches if isinstance(m, dict))
            except Exception as exc:
                logger.debug("Entity match failed for actor %s: %s", target.raw_query, exc)

        target.candidates = candidates
        best = _pick_best_candidate(target.raw_query, candidates)
        if best and best.get("id"):
            target.entity_id = str(best["id"])
            target.canonical_name = str(best.get("name") or target.canonical_name)
            target.rf_type = str(best.get("type") or "Organization")
            aliases = [str(a) for a in (best.get("aliases") or []) if a]
            target.aliases = aliases
        return target

    if kind == "malware":
        candidates = []
        try:
            matches = client.entity_match(target.raw_query, types=["Malware"], limit=10)
            if isinstance(matches, list):
                candidates.extend(m for m in matches if isinstance(m, dict))
        except Exception as exc:
            logger.debug("Entity match failed for malware %s: %s", target.raw_query, exc)

        if not candidates:
            try:
                srch = client.v2_search("malware", freetext=target.raw_query, limit=10)
                for row in (srch.get("data") or {}).get("results") or []:
                    ent = row.get("entity") if isinstance(row, dict) else None
                    if isinstance(ent, dict) and ent.get("id"):
                        candidates.append(ent)
            except Exception as exc:
                logger.debug("v2 malware search fallback failed: %s", exc)

        target.candidates = candidates
        best = _pick_best_candidate(target.raw_query, candidates)
        if best and best.get("id"):
            target.entity_id = str(best["id"])
            target.v2_lookup_id = target.entity_id
            target.canonical_name = str(best.get("name") or target.canonical_name)
            target.rf_type = str(best.get("type") or "Malware")
        return target

    if kind == "company":
        candidates = []
        try:
            matches = client.entity_match(
                target.raw_query, types=["Company", "Organization"], limit=10
            )
            if isinstance(matches, list):
                candidates.extend(m for m in matches if isinstance(m, dict))
        except Exception as exc:
            logger.debug("Entity match failed for company %s: %s", target.raw_query, exc)
        target.candidates = candidates
        best = _pick_best_candidate(target.raw_query, candidates)
        if best and best.get("id"):
            target.entity_id = str(best["id"])
            target.v2_lookup_id = target.entity_id
            target.canonical_name = str(best.get("name") or target.canonical_name)
            target.rf_type = str(best.get("type") or "Company")
        return target

    if kind == "text":
        candidates = []
        try:
            actor_res = client.search_threat_actors(name=target.raw_query, limit=5)
            for item in actor_res.get("data") or []:
                if not isinstance(item, dict):
                    continue
                attrs = item.get("attributes") or {}
                item_aliases = [
                    str(a)
                    for a in (attrs.get("common_names") or []) + (attrs.get("alias") or [])
                    if a
                ]
                candidates.append(
                    {
                        "id": item.get("id"),
                        "type": item.get("type") or "Organization",
                        "name": attrs.get("name") or item.get("id"),
                        "aliases": item_aliases,
                        "_from_actor_search": True,
                    }
                )
        except Exception as exc:
            logger.debug("Actor search skipped during text resolution: %s", exc)

        try:
            matches = client.entity_match(target.raw_query, limit=15)
            if isinstance(matches, list):
                seen_ids = {str(c.get("id")) for c in candidates if c.get("id")}
                for m in matches:
                    if isinstance(m, dict) and str(m.get("id")) not in seen_ids:
                        candidates.append(m)
        except Exception as exc:
            logger.debug("Entity match skipped during text resolution: %s", exc)

        target.candidates = candidates
        best = _pick_best_candidate(target.raw_query, candidates)
        if best and best.get("id"):
            target.entity_id = str(best["id"])
            target.canonical_name = str(best.get("name") or target.canonical_name)
            rf_type = str(best.get("type") or "")
            target.rf_type = rf_type or None
            target.aliases = [str(a) for a in (best.get("aliases") or []) if a]
            if best.get("_from_actor_search"):
                target.detected_kind = "actor"
            else:
                v2_mapped = _RF_TYPE_TO_V2_TYPE.get(rf_type.lower())
                if v2_mapped:
                    target.v2_type = v2_mapped
                    target.v2_lookup_id = target.entity_id
                mapped_kind = _RF_TYPE_TO_PIVOT_KIND.get(rf_type.lower())
                if mapped_kind:
                    target.detected_kind = mapped_kind
        return target

    # mitre / asn / email: try entity_lookup to enrich aliases when available
    if target.entity_id:
        try:
            meta = client.entity_lookup(target.entity_id)
            if isinstance(meta, dict) and meta.get("name"):
                target.canonical_name = str(meta["name"])
                target.aliases = [str(a) for a in (meta.get("aliases") or []) if a]
        except Exception:
            pass
    return target
