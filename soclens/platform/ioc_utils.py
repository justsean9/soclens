"""Offline Mozilla Public Suffix List (PSL) and IOC fang/defang utilities."""

from __future__ import annotations

from typing import Any

import ioc_fanger  # type: ignore[import-untyped]
import tldextract

# 100% offline: uses the bundled Mozilla PSL snapshot with zero runtime network requests.
_OFFLINE_TLD_EXTRACTOR = tldextract.TLDExtract(
    suffix_list_urls=(),
    cache_dir=None,
)


def extract_domain_parts(domain: str, *, include_private: bool = False) -> dict[str, Any]:
    """Extract subdomain, domain, suffix, and registered_domain offline via Mozilla PSL."""
    clean = str(domain or "").strip().lower().rstrip(".")
    if not clean:
        return {
            "subdomain": "",
            "domain": "",
            "suffix": "",
            "registered_domain": "",
            "is_private": False,
        }
    ext = _OFFLINE_TLD_EXTRACTOR.extract_str(clean, include_psl_private_domains=include_private)
    registered = ext.top_domain_under_public_suffix or clean
    return {
        "subdomain": ext.subdomain,
        "domain": ext.domain,
        "suffix": ext.suffix,
        "registered_domain": registered,
        "is_private": bool(ext.is_private),
    }


def extract_registrable_domain(domain: str, *, include_private: bool = False) -> str:
    """Return the registrable apex domain (eTLD+1) offline using Mozilla's PSL."""
    clean = str(domain or "").strip().lower().rstrip(".")
    if not clean:
        return ""
    ext = _OFFLINE_TLD_EXTRACTOR.extract_str(clean, include_psl_private_domains=include_private)
    if ext.top_domain_under_public_suffix:
        return str(ext.top_domain_under_public_suffix)
    # Fallback for reserved/internal TLDs not in Mozilla PSL (e.g. .example, .internal)
    parts = [p for p in clean.split(".") if p]
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return clean


def fang_ioc(text: str) -> str:
    """Refang a defanged IOC string (e.g. ``hxxps://evil[.]example`` -> ``https://evil.example``)."""
    raw = str(text or "")
    if not raw:
        return ""
    return str(ioc_fanger.fang(raw))


def defang_ioc(text: str) -> str:
    """Defang an IOC string safely for analyst sharing/reporting."""
    raw = str(text or "")
    if not raw:
        return ""
    return str(ioc_fanger.defang(raw))


def normalize_ioc_input(text: str) -> str:
    """Strip whitespace and refang any defanged IOC notation."""
    return fang_ioc(str(text or "").strip())


__all__ = [
    "defang_ioc",
    "extract_domain_parts",
    "extract_registrable_domain",
    "fang_ioc",
    "normalize_ioc_input",
]
