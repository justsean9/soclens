"""HTML/CSS logo candidate discovery, scoring, and single-domain extraction."""

from __future__ import annotations

import html as html_lib
import json
import logging
import posixpath
import re
import urllib.parse
from collections.abc import Mapping
from typing import Any

import requests
from bs4 import BeautifulSoup

from soclens.logos.hashing import (
    canonicalize_inline_svg,
    compute_image_hashes,
    load_ignored_hashes,
    match_ignored_hash,
)
from soclens.logos.http_runner import (
    _build_session,
    _fetch_with_retry,
    _read_response_bytes,
)
from soclens.logos.image_validator import (
    _host_matches,
    _is_og_image_candidate_allowed,
    decode_data_uri,
    is_excluded_image,
    is_ignored_domain,
    parse_srcset,
    validate_image_bytes,
)
from soclens.logos.keywords_models import (
    DomainExtractionResult,
    ExtractedLogo,
    ExtractorConfig,
)

logger = logging.getLogger("soclens.logos.extractor")

_TAILWIND_BRAND_UTILITY_RE = re.compile(
    r"\b(?:[a-z0-9-]+:)*(?:text|bg|border|fill|stroke|ring|from|to|via|outline|decoration|accent|divide|placeholder)-brand(?:-[a-z0-9-]+)?\b",
    re.IGNORECASE,
)
_ALT_LOGO_WORD_RE = re.compile(r"\b(?:logo|brand|logotype|wordmark)\b", re.IGNORECASE)
_WP_VARIANT_RE = re.compile(r"^(.*?)-(\d+)x(\d+)(\.[a-z0-9]+)$", re.IGNORECASE)
_WF_VARIANT_RE = re.compile(r"^(.*?)-p-(\d+)(\.[a-z0-9]+)$", re.IGNORECASE)
_WEBFLOW_ICON_PREFIX_RE = re.compile(r"^(?:[0-9a-f]{24}_)+", re.IGNORECASE)
_SAVINGS_INSTITUTION_RE = re.compile(
    r"\b(?:savings\s+(?:bank|loan|assoc(?:iation)?|institution|trust|society)|for\s+savings)\b",
    re.IGNORECASE,
)
_COMBINED_LOGO_EHL_RE = re.compile(r"\blogo\s+(?:w|with)\s+ehl\b", re.IGNORECASE)
_STYLE_SELECTOR_LOGO_RE = re.compile(
    r"[#.][a-z0-9_-]*(?:logo|brand|wordmark)[a-z0-9_-]*",
    re.IGNORECASE,
)
_STYLE_SELECTOR_NOISE_RE = re.compile(
    r"(?<![a-z0-9])(?:footer|aside|sidebar|modal|carousel|slider|fdic|ncua|social|partner|client|sponsor|badge|award|arrow)(?![a-z0-9])",
    re.IGNORECASE,
)
_STYLE_BG_URL_RE = re.compile(
    r"background(?:-image)?\s*:[^;{}]*?url\(\s*(['\"]?)([^)'\"]+)\1\s*\)",
    re.IGNORECASE,
)
_MAX_ICON_FALLBACKS = 2


def _normalize_icon_stem(filename: str) -> str:
    """Normalize Webflow 24-hex upload prefixes and dimension suffixes for icon dedup."""
    cleaned = _WEBFLOW_ICON_PREFIX_RE.sub("", filename.lower())
    return re.sub(r"[-_](\d+x\d+|\d+)(\.[a-z0-9]+)$", r"\2", cleaned)


def _has_visible_img_tags(soup: BeautifulSoup) -> bool:
    """Return True if the DOM contains at least one non-tracking-pixel ``<img>`` tag."""
    for img in soup.find_all("img"):
        src_lower = str(img.get("src", "") or "").strip().lower()
        if any(tok in src_lower for tok in ("bping.php", "pixel.gif", "/1x1.", "1x1.gif")):
            continue
        style_lower = str(img.get("style", "") or "").lower().replace(" ", "")
        if "display:none" in style_lower or "visibility:hidden" in style_lower:
            continue
        dim_hidden = False
        for attr in ("width", "height"):
            raw_dim = str(img.get(attr, "") or "").strip().lower().removesuffix("px")
            if raw_dim.isdigit() and int(raw_dim) <= 1:
                dim_hidden = True
                break
        if dim_hidden:
            continue
        return True
    return False


def _has_real_icon_or_manifest_links(soup: BeautifulSoup) -> bool:
    """Return True if a ``<link rel='icon|manifest'>`` points to a non-stub asset."""
    for link in soup.find_all("link", rel=re.compile(r"icon|manifest", re.I)):
        href = str(link.get("href", "") or "").strip()
        if not href or href == "#":
            continue
        if href.lower().startswith("data:") and len(href) < 64:
            continue
        return True
    return False


def _css_url_resolution_score(abs_url: str) -> tuple[int, int]:
    if abs_url.lower().startswith("data:"):
        return (1, 0)
    parsed = urllib.parse.urlparse(abs_url)
    qs = urllib.parse.parse_qs(parsed.query)
    best_w = 0
    for qk in ("width", "w", "height", "h"):
        if qk in qs and qs[qk]:
            try:
                best_w = max(best_w, int(qs[qk][0]))
            except ValueError:
                pass
    if best_w > 0:
        return (0, best_w)
    return (1, 0)


def _extract_inline_style_logo_urls(
    soup: BeautifulSoup,
    effective_base: str,
) -> tuple[list[tuple[str, str]], list[tuple[str, str, str]]]:
    """Discover ``#logo`` / ``.logo`` / ``.brand`` CSS background-image URLs in ``<style>`` tags."""
    raw_candidates: list[tuple[str, str]] = []
    seen_urls: set[str] = set()

    for style_tag in soup.find_all("style"):
        css_text = style_tag.string or style_tag.get_text() or ""
        if not css_text.strip():
            continue
        css_clean = re.sub(r"/\*.*?\*/", " ", css_text, flags=re.S)
        for match in re.finditer(r"([^{};@]+)\{([^{}]+)\}", css_clean):
            selector = " ".join(match.group(1).split())
            body = match.group(2)
            sel_lower = selector.lower()
            if not _STYLE_SELECTOR_LOGO_RE.search(sel_lower):
                continue
            if _STYLE_SELECTOR_NOISE_RE.search(sel_lower):
                continue
            for bg_match in _STYLE_BG_URL_RE.finditer(body):
                raw_url = html_lib.unescape(bg_match.group(2)).strip()
                if not raw_url or raw_url.lower().startswith(("javascript:", "mailto:", "tel:", "#")):
                    continue
                abs_url = (
                    raw_url
                    if raw_url.lower().startswith("data:")
                    else urllib.parse.urljoin(effective_base, raw_url)
                )
                if abs_url not in seen_urls:
                    seen_urls.add(abs_url)
                    raw_candidates.append((raw_url, abs_url))

    if not raw_candidates:
        return [], []

    groups: dict[tuple[str, str, str], list[int]] = {}
    scored_entries: list[tuple[str, str, tuple[int, int]]] = []
    for raw_url, abs_url in raw_candidates:
        idx = len(scored_entries)
        scored_entries.append((raw_url, abs_url, _css_url_resolution_score(abs_url)))
        if abs_url.lower().startswith("data:"):
            continue
        parsed = urllib.parse.urlparse(abs_url)
        key = (parsed.scheme.lower(), parsed.netloc.lower(), parsed.path.lower())
        groups.setdefault(key, []).append(idx)

    winners: dict[tuple[str, str, str], int] = {}
    for key, indices in groups.items():
        if len(indices) > 1:
            winners[key] = max(indices, key=lambda i: scored_entries[i][2])

    kept: list[tuple[str, str]] = []
    excluded: list[tuple[str, str, str]] = []
    for idx, (raw_url, abs_url, _score) in enumerate(scored_entries):
        if not abs_url.lower().startswith("data:"):
            parsed = urllib.parse.urlparse(abs_url)
            key = (parsed.scheme.lower(), parsed.netloc.lower(), parsed.path.lower())
            if key in winners and winners[key] != idx:
                best_url = scored_entries[winners[key]][1]
                excluded.append(
                    (
                        abs_url,
                        "inline <style> CSS logo",
                        f"Excluded: lower-resolution CSS background variant (preferred '{best_url}')",
                    )
                )
                continue
        kept.append((raw_url, "inline <style> CSS logo"))
    return kept, excluded


def _strip_tailwind_brand_utilities(text: str) -> str:
    """Strip Tailwind utility tokens like ``text-brand-dark-gray`` before brand matching."""
    if not text:
        return ""
    return " ".join(_TAILWIND_BRAND_UTILITY_RE.sub(" ", text).split())


def _responsive_stem_and_score(
    abs_url: str,
) -> tuple[tuple[str, str, str, str] | None, tuple[int, int, int]]:
    if abs_url.lower().startswith("data:"):
        return None, (1, 0, 0)
    parsed = urllib.parse.urlparse(abs_url)
    path = parsed.path
    m_wp = _WP_VARIANT_RE.match(path)
    if m_wp:
        prefix, w_s, h_s, ext = m_wp.groups()
        w, h = int(w_s), int(h_s)
        stem = (parsed.scheme.lower(), parsed.netloc.lower(), f"{prefix}{ext}".lower(), parsed.query)
        return stem, (0, w * h, w)
    m_wf = _WF_VARIANT_RE.match(path)
    if m_wf:
        prefix, w_s, ext = m_wf.groups()
        w = int(w_s)
        stem = (parsed.scheme.lower(), parsed.netloc.lower(), f"{prefix}{ext}".lower(), parsed.query)
        return stem, (0, w, w)
    stem = (parsed.scheme.lower(), parsed.netloc.lower(), path.lower(), parsed.query)
    return stem, (1, 0, 0)


def _dedup_img_responsive_urls(
    candidates: list[tuple[str, str]],
    base_url: str,
) -> tuple[list[tuple[str, str]], list[tuple[str, str, str]]]:
    """Keep unscaled original or highest-res responsive ``-WxH`` / ``-p-W`` variant per stem."""
    deduped_inputs: list[tuple[str, str, str, tuple[str, str, str, str] | None, tuple[int, int, int]]] = []
    seen_raw: set[str] = set()
    groups: dict[tuple[str, str, str, str], list[int]] = {}

    for raw_url, desc in candidates:
        if raw_url in seen_raw:
            continue
        seen_raw.add(raw_url)
        abs_url = raw_url if raw_url.lower().startswith("data:") else urllib.parse.urljoin(base_url, raw_url)
        stem, score = _responsive_stem_and_score(abs_url)
        idx = len(deduped_inputs)
        deduped_inputs.append((raw_url, desc, abs_url, stem, score))
        if stem is not None:
            groups.setdefault(stem, []).append(idx)

    winners: dict[tuple[str, str, str, str], int] = {}
    for stem, indices in groups.items():
        if len(indices) > 1:
            winners[stem] = max(indices, key=lambda i: deduped_inputs[i][4])

    kept: list[tuple[str, str]] = []
    excluded: list[tuple[str, str, str]] = []
    for idx, (raw_url, desc, abs_url, stem, _score) in enumerate(deduped_inputs):
        if stem is not None and stem in winners and winners[stem] != idx:
            best_url = deduped_inputs[winners[stem]][2]
            excluded.append(
                (
                    abs_url,
                    desc,
                    f"Excluded: lower-resolution responsive srcset variant (preferred '{best_url}')",
                )
            )
            continue
        kept.append((raw_url, desc))
    return kept, excluded

def _attr_as_str(tag: Any, attr: str) -> str:
    val: Any = tag.get(attr)
    if val is None:
        return ""
    if isinstance(val, list):
        return " ".join(str(x) for x in val)
    return str(val)


def _collect_parent_context(tag: Any) -> tuple[list[str], list[str], list[str]]:
    p_tags: list[str] = []
    p_classes: list[str] = []
    p_ids: list[str] = []
    for parent in tag.parents:
        if parent.name:
            tag_name = parent.name.lower()
            p_tags.append(tag_name)
            if tag_name not in ("body", "html", "[document]"):
                parent_cls = parent.get("class", [])
                if isinstance(parent_cls, list):
                    p_classes.extend(str(c) for c in parent_cls)
                elif parent_cls:
                    p_classes.append(str(parent_cls))
                parent_id = parent.get("id")
                if parent_id:
                    p_ids.append(str(parent_id))
    return p_tags, p_classes, p_ids


def extract_domain_logos(
    domain: str,
    idx: int = 1,
    total: int = 1,
    ignored_hashes: Mapping[str, str] | None = None,
    config: ExtractorConfig | None = None,
    session: requests.Session | None = None,
) -> DomainExtractionResult:
    """Discover, filter, validate, and hash legitimate brand logos for a single domain."""
    cfg = config or ExtractorConfig()
    clean_domain = domain.strip()
    result = DomainExtractionResult(domain=clean_domain)

    if is_ignored_domain(clean_domain, ignored_domains=cfg.ignored_domains):
        print(f"\n[{idx}/{total}] Skipping ignored domain {clean_domain}...")
        result.domain_error = "Ignored domain"
        return result

    active_ignored = (
        dict(ignored_hashes) if ignored_hashes is not None else load_ignored_hashes()
    )

    own_session = session is None
    active_session = session if session is not None else _build_session(cfg)

    try:
        initial_url = f"https://{clean_domain}"
        print(f"\n[{idx}/{total}] Processing {clean_domain}...")

        try:
            response = _fetch_with_retry(active_session, initial_url, cfg, stream=False)
        except requests.exceptions.RequestException:
            initial_url = f"http://{clean_domain}"
            try:
                response = _fetch_with_retry(active_session, initial_url, cfg, stream=False)
            except requests.exceptions.RequestException as exc:
                result.domain_error = f"Connection failed: {exc}"
                return result

        raw_resp_url = getattr(response, "url", None)
        final_url = (
            raw_resp_url
            if isinstance(raw_resp_url, str) and raw_resp_url.startswith(("http://", "https://"))
            else initial_url
        )
        result.final_url = final_url
        final_host = (urllib.parse.urlparse(final_url).hostname or clean_domain).lower()
        target_root = (
            (urllib.parse.urlparse(f"http://{clean_domain}").hostname or clean_domain)
            .lower()
            .removeprefix("www.")
        )
        final_root = final_host.removeprefix("www.")
        is_cross_domain_redirect = bool(
            final_root
            and target_root
            and final_root != target_root
            and not final_root.endswith(f".{target_root}")
            and not target_root.endswith(f".{final_root}")
        )
        if is_cross_domain_redirect:
            logger.warning(
                "Domain '%s' redirected cross-domain to '%s' (%s)",
                clean_domain,
                final_host,
                final_url,
            )
            print(f"    [!] Cross-domain redirect: {clean_domain} -> {final_host}")

        if response.status_code != 200:
            result.domain_error = (
                f"HTTP {response.status_code} (redirected to {final_host})"
                if is_cross_domain_redirect
                else f"HTTP {response.status_code}"
            )
            return result

        html = response.text if isinstance(getattr(response, "text", None), str) else ""
        try:
            soup = BeautifulSoup(html, "lxml")
        except Exception:
            soup = BeautifulSoup(html, "html.parser")

        has_visible_imgs = _has_visible_img_tags(soup)
        has_real_icons = _has_real_icon_or_manifest_links(soup)
        has_jsonld_scripts = bool(
            soup.find("script", type=re.compile(r"application/ld\+json", re.I))
        )
        if not has_visible_imgs and not has_jsonld_scripts:
            html_lower = html.lower()
            strong_bot_markers = (
                "gdprappliesglobally",
                "cf-browser-verification",
                "/cdn-cgi/challenge-platform",
                "attention required! | cloudflare",
                "tspd_101",
                "/tspd/",
                'window["bobcmn"]',
                "<title>web page under construction</title>",
            )
            general_bot_markers = (
                "just a moment...",
                "bot verification",
            )
            is_strong_marker = any(marker in html_lower for marker in strong_bot_markers)
            is_general_marker = not has_real_icons and any(
                marker in html_lower for marker in general_bot_markers
            )
            is_tiny_stub = (
                not has_real_icons
                and len(html.strip()) < 256
                and (
                    "<script" in html_lower
                    or 'http-equiv="refresh"' in html_lower
                    or "http-equiv='refresh'" in html_lower
                )
            )
            if is_strong_marker or is_general_marker or is_tiny_stub:
                result.domain_error = (
                    f"Bot challenge / parking interstitial (HTTP 200) (redirected to {final_host})"
                    if is_cross_domain_redirect
                    else "Bot challenge / parking interstitial (HTTP 200)"
                )
                return result

        effective_base = final_url
        base_tag = soup.find("base", href=True)
        if base_tag and base_tag.get("href"):
            base_href = str(base_tag.get("href")).strip()
            if base_href and not base_href.lower().startswith(("data:", "javascript:")):
                effective_base = urllib.parse.urljoin(final_url, base_href)

        resolved_urls: dict[str, dict[str, Any]] = {}
        inline_svg_candidates: list[dict[str, Any]] = []
        icon_group_fallbacks: dict[str, tuple[str, dict[str, Any], list[dict[str, Any]]]] = {}

        def add_discovered(
            path: str,
            source: str,
            *,
            base_url: str = effective_base,
            alt: str = "",
            cls: str = "",
            id_val: str = "",
            parent_tags: list[str] | None = None,
            parent_classes: list[str] | None = None,
            parent_ids: list[str] | None = None,
        ) -> None:
            if not path or not str(path).strip():
                return
            raw_path = str(path).strip()
            if raw_path.lower().startswith(("javascript:", "mailto:", "tel:", "#")):
                return
            if raw_path.lower().startswith("data:"):
                abs_url = raw_path
            else:
                abs_url = urllib.parse.urljoin(base_url, raw_path)
            if abs_url not in resolved_urls:
                resolved_urls[abs_url] = {
                    "url": abs_url,
                    "source": source,
                    "alt": alt,
                    "class": cls,
                    "id": id_val,
                    "parent_tags": parent_tags or [],
                    "parent_classes": parent_classes or [],
                    "parent_ids": parent_ids or [],
                }

        # S1: Schema.org JSON-LD logo (+ og:logo)
        for script_tag in soup.find_all("script", type=re.compile(r"application/ld\+json", re.I)):
            try:
                raw_json = script_tag.string or script_tag.get_text()
                if not raw_json or not raw_json.strip():
                    continue
                data = json.loads(raw_json)
                items: list[Any] = []
                if isinstance(data, list):
                    items.extend(data)
                elif isinstance(data, dict):
                    if isinstance(data.get("@graph"), list):
                        items.extend(data["@graph"])
                    items.append(data)

                target_types = (
                    "bankorcreditunion",
                    "financialservice",
                    "organization",
                    "corporation",
                    "localbusiness",
                    "creditunion",
                    "bank",
                    "website",
                )
                for item in items:
                    if not isinstance(item, dict):
                        continue
                    external_entity = False
                    for id_key in ("url", "@id"):
                        raw_ref = item.get(id_key)
                        if isinstance(raw_ref, str) and raw_ref.strip().lower().startswith(("http://", "https://")):
                            ref_host = (urllib.parse.urlparse(raw_ref.strip()).hostname or "").lower()
                            if ref_host and not (
                                _host_matches(ref_host, target_root)
                                or _host_matches(ref_host, final_root)
                                or any(_host_matches(ref_host, d) for d in cfg.allow_domains)
                            ):
                                external_entity = True
                                break
                    if external_entity:
                        continue
                    t_val = item.get("@type", "")
                    if isinstance(t_val, list):
                        t = " ".join(str(x) for x in t_val).lower()
                    else:
                        t = str(t_val).lower()
                    if any(tt in t for tt in target_types) or not t:
                        logo_val = item.get("logo")
                        if isinstance(logo_val, str) and logo_val:
                            add_discovered(logo_val, "schema.org JSON-LD logo")
                        elif isinstance(logo_val, dict):
                            logo_url = logo_val.get("url") or logo_val.get("contentUrl")
                            if logo_url:
                                add_discovered(str(logo_url), "schema.org JSON-LD logo")
                        elif isinstance(logo_val, list):
                            for lv in logo_val:
                                if isinstance(lv, str) and lv:
                                    add_discovered(lv, "schema.org JSON-LD logo")
                                elif isinstance(lv, dict):
                                    l_url = lv.get("url") or lv.get("contentUrl")
                                    if l_url:
                                        add_discovered(str(l_url), "schema.org JSON-LD logo")
            except Exception:
                pass

        og_logo = soup.find("meta", property="og:logo") or soup.find("meta", attrs={"name": "og:logo"})
        if og_logo and og_logo.get("content"):
            add_discovered(str(og_logo.get("content")), "og:logo")

        # S2: <link> icons (icon, shortcut icon, apple-touch-icon, mask-icon)
        icon_tags = soup.find_all(
            "link",
            rel=re.compile(r"^(?:shortcut\s+)?icon$|apple-touch-icon(?:-precomposed)?$|^mask-icon$", re.I),
        )
        all_icon_items: list[dict[str, Any]] = []
        for icon in icon_tags:
            href_val = icon.get("href")
            if not href_val:
                continue
            href = str(href_val).strip()
            rel = _attr_as_str(icon, "rel")
            sizes = str(icon.get("sizes", "")).strip().lower()

            dim = 0
            if sizes and sizes != "any":
                m = re.search(r"(\d+)x(\d+)", sizes)
                if m:
                    dim = int(m.group(1))
                else:
                    m = re.search(r"(\d+)", sizes)
                    if m:
                        dim = int(m.group(1))
            if dim == 0:
                m = re.search(r"[-_](\d+)x(\d+)", href)
                if m:
                    dim = int(m.group(1))
                else:
                    m = re.search(r"[-_](\d+)\.[a-z0-9]+$", href, re.I)
                    if m:
                        dim = int(m.group(1))

            is_touch = "apple-touch-icon" in rel.lower()
            is_svg = href.lower().endswith(".svg") or "image/svg" in str(icon.get("type", "")).lower()

            path = urllib.parse.urlparse(href).path
            filename = posixpath.basename(path).lower()
            stem = _normalize_icon_stem(filename)

            all_icon_items.append(
                {
                    "href": href,
                    "rel": rel,
                    "dim": dim,
                    "is_svg": is_svg,
                    "is_touch": is_touch,
                    "stem": stem,
                    "source": f"link rel={rel}",
                }
            )

        stem_groups: dict[str, list[dict[str, Any]]] = {}
        for item in all_icon_items:
            stem_groups.setdefault(item["stem"], []).append(item)

        for stem, group in stem_groups.items():
            ordered = sorted(
                group,
                key=lambda x: (1 if x["is_svg"] else 0, x["dim"]),
                reverse=True,
            )
            dedup_ordered: list[dict[str, Any]] = []
            seen_abs: set[str] = set()
            for icon_entry in ordered:
                abs_icon_url = (
                    icon_entry["href"]
                    if icon_entry["href"].lower().startswith("data:")
                    else urllib.parse.urljoin(effective_base, icon_entry["href"])
                )
                if abs_icon_url not in seen_abs:
                    seen_abs.add(abs_icon_url)
                    entry_copy = dict(icon_entry)
                    entry_copy["abs_url"] = abs_icon_url
                    dedup_ordered.append(entry_copy)

            best = dedup_ordered[0]
            fallbacks = dedup_ordered[1:]
            add_discovered(best["href"], best["source"])
            if fallbacks and best["abs_url"] not in icon_group_fallbacks:
                icon_group_fallbacks[best["abs_url"]] = (stem, best, fallbacks)

        # S3: <link rel="manifest">
        for manifest_tag in soup.find_all("link", rel=re.compile(r"\bmanifest\b", re.I)):
            m_href = manifest_tag.get("href")
            if not m_href:
                continue
            manifest_url = urllib.parse.urljoin(effective_base, str(m_href).strip())
            if not manifest_url.lower().startswith(("http://", "https://")):
                continue
            m_resp = None
            try:
                m_resp = _fetch_with_retry(active_session, manifest_url, cfg, stream=True)
                if getattr(m_resp, "status_code", 0) == 200:
                    m_bytes, m_err = _read_response_bytes(m_resp, cfg.max_manifest_bytes)
                    if m_bytes and not m_err:
                        m_data = json.loads(m_bytes.decode("utf-8", errors="replace"))
                        if isinstance(m_data, dict) and isinstance(m_data.get("icons"), list):
                            m_resp_url = getattr(m_resp, "url", None)
                            m_base = (
                                m_resp_url
                                if isinstance(m_resp_url, str)
                                and m_resp_url.startswith(("http://", "https://"))
                                else manifest_url
                            )
                            m_items: list[dict[str, Any]] = []
                            for icon_obj in m_data["icons"]:
                                if not isinstance(icon_obj, dict) or not icon_obj.get("src"):
                                    continue
                                icon_src = str(icon_obj["src"]).strip()
                                sizes = str(icon_obj.get("sizes", "")).strip().lower()
                                dim = 0
                                dm = re.search(r"(\d+)x(\d+)", sizes)
                                if dm:
                                    dim = int(dm.group(1))
                                m_path = urllib.parse.urlparse(icon_src).path
                                m_fn = posixpath.basename(m_path).lower()
                                m_stem = _normalize_icon_stem(m_fn)
                                m_items.append(
                                    {
                                        "src": icon_src,
                                        "dim": dim,
                                        "is_svg": m_fn.endswith(".svg")
                                        or "svg" in str(icon_obj.get("type", "")).lower(),
                                        "stem": m_stem,
                                    }
                                )
                            m_groups: dict[str, list[dict[str, Any]]] = {}
                            for mi in m_items:
                                m_groups.setdefault(mi["stem"], []).append(mi)
                            for m_group in m_groups.values():
                                svgs = [x for x in m_group if x["is_svg"]]
                                if svgs:
                                    best_m = svgs[0]
                                else:
                                    m_group.sort(key=lambda x: x["dim"], reverse=True)
                                    best_m = m_group[0]
                                add_discovered(
                                    best_m["src"],
                                    "link rel=manifest",
                                    base_url=m_base,
                                )
            except Exception as exc:
                logger.debug("Manifest parse/fetch skipped for %s: %s", manifest_url, exc)
            finally:
                if m_resp is not None:
                    try:
                        m_resp.close()
                    except Exception:
                        pass

        # S4: <meta name="msapplication-TileImage"> & square logos (dedup shared stems)
        tile_candidates: list[dict[str, Any]] = []
        for meta_tag in soup.find_all("meta", attrs={"name": True, "content": True}):
            m_name = str(meta_tag.get("name", "")).strip().lower()
            if m_name == "msapplication-tileimage" or (
                m_name.startswith("msapplication-square") and m_name.endswith("logo")
            ):
                content_val = str(meta_tag.get("content", "") or "").strip()
                if not content_val or content_val.lower().startswith(
                    ("javascript:", "mailto:", "tel:", "#")
                ):
                    continue
                abs_tile = (
                    content_val
                    if content_val.lower().startswith("data:")
                    else urllib.parse.urljoin(effective_base, content_val)
                )
                t_dim = 0
                dm_name = re.search(r"(\d+)x(\d+)", m_name)
                if dm_name:
                    t_dim = int(dm_name.group(1))
                elif not abs_tile.lower().startswith("data:"):
                    tp = urllib.parse.urlparse(abs_tile)
                    qs = urllib.parse.parse_qs(tp.query)
                    for qk in ("width", "w", "size"):
                        if qk in qs and qs[qk]:
                            try:
                                t_dim = max(t_dim, int(qs[qk][0]))
                            except ValueError:
                                pass
                    if t_dim == 0:
                        dm_path = re.search(
                            r"[-_](\d+)(?:x\d+)?(?:\.[a-z0-9]+)?$", tp.path, re.I
                        )
                        if dm_path:
                            t_dim = int(dm_path.group(1))
                if abs_tile.lower().startswith("data:"):
                    t_stem = abs_tile
                else:
                    tp = urllib.parse.urlparse(abs_tile)
                    clean_path = re.sub(
                        r"[-_](\d+)x(\d+)(\.[a-z0-9]+)$", r"\3", tp.path, flags=re.I
                    )
                    t_stem = f"{tp.scheme.lower()}://{tp.netloc.lower()}{clean_path.lower()}"
                tile_candidates.append(
                    {
                        "raw": content_val,
                        "abs": abs_tile,
                        "source": f"meta {m_name}",
                        "dim": t_dim,
                        "stem": t_stem,
                    }
                )

        tile_groups: dict[str, list[dict[str, Any]]] = {}
        for tc in tile_candidates:
            tile_groups.setdefault(tc["stem"], []).append(tc)
        for t_group in tile_groups.values():
            best_t = max(t_group, key=lambda x: x["dim"])
            add_discovered(best_t["raw"], best_t["source"])
            for tc in t_group:
                if tc["abs"] != best_t["abs"]:
                    result.discovered_locations.append(
                        {
                            "domain": clean_domain,
                            "url": tc["abs"],
                            "source": tc["source"],
                            "status": "excluded",
                            "exclusion_reason": (
                                f"Excluded: lower-resolution duplicate tile icon ({tc['dim']}px) "
                                f"- preferred ({best_t['dim']}px)"
                            ),
                        }
                    )

        # S5: <img> & <picture> (supporting src, data-src, data-lazy-src, data-original, srcset, data-srcset)
        home_hrefs = {
            "/",
            "",
            initial_url.lower(),
            final_url.lower(),
            effective_base.lower(),
            f"https://{clean_domain.lower()}",
            f"https://{clean_domain.lower()}/",
            f"http://{clean_domain.lower()}",
            f"http://{clean_domain.lower()}/",
            f"https://{final_host}",
            f"https://{final_host}/",
        }
        for img in soup.find_all("img"):
            raw_src = str(img.get("src", "") or "").strip()
            lazy_attrs = [
                str(img.get(attr, "") or "").strip()
                for attr in ("data-src", "data-lazy-src", "data-original")
            ]
            lazy_urls = [u for u in lazy_attrs if u]

            alt = str(img.get("alt", "") or "")
            cls = _attr_as_str(img, "class")
            id_val = str(img.get("id", "") or "")

            p_tags, p_classes, p_ids = _collect_parent_context(img)
            clean_cls = _strip_tailwind_brand_utilities(cls)
            clean_p_classes = [_strip_tailwind_brand_utilities(c) for c in p_classes]

            is_header_home_logo = False
            if any(t in ("header", "nav") for t in p_tags):
                for parent in img.parents:
                    if parent.name and parent.name.lower() == "a":
                        a_href = str(parent.get("href", "")).strip().lower()
                        a_rel = _attr_as_str(parent, "rel").strip().lower()
                        a_label = str(parent.get("aria-label", "")).strip().lower()
                        a_cls = _strip_tailwind_brand_utilities(_attr_as_str(parent, "class"))
                        if (
                            a_href in home_hrefs
                            or "home" in a_rel
                            or "home" in a_label
                            or "brand" in a_cls.lower()
                            or "logo" in a_cls.lower()
                        ):
                            is_header_home_logo = True
                            break

            srcset_candidates: list[str] = []
            for ss_attr in ("srcset", "data-srcset"):
                ss_val = str(img.get(ss_attr, "") or "").strip()
                if ss_val:
                    srcset_candidates.extend(parse_srcset(ss_val))

            non_alt_text = " ".join(
                [raw_src, *lazy_urls, *srcset_candidates, clean_cls, id_val, *clean_p_classes, *p_ids]
            ).lower()
            alt_has_logo = len(alt.split()) <= 6 and bool(_ALT_LOGO_WORD_RE.search(alt))
            is_logo_candidate = ("logo" in non_alt_text or "brand" in non_alt_text) or alt_has_logo

            if is_logo_candidate or is_header_home_logo:
                src_desc = (
                    "header/brand home link img"
                    if is_header_home_logo and not is_logo_candidate
                    else "img tag with 'logo' or 'brand'"
                )
                img_url_candidates: list[tuple[str, str]] = []
                if raw_src:
                    img_url_candidates.append((raw_src, src_desc))
                for l_url in lazy_urls:
                    img_url_candidates.append((l_url, src_desc))
                for ss_url in srcset_candidates:
                    img_url_candidates.append((ss_url, "img srcset logo"))

                kept_urls, excluded_variants = _dedup_img_responsive_urls(
                    img_url_candidates, effective_base
                )
                for kept_url, kept_desc in kept_urls:
                    add_discovered(
                        kept_url,
                        kept_desc,
                        alt=alt,
                        cls=cls,
                        id_val=id_val,
                        parent_tags=p_tags,
                        parent_classes=p_classes,
                        parent_ids=p_ids,
                    )
                for excl_url, excl_desc, excl_reason in excluded_variants:
                    result.discovered_locations.append(
                        {
                            "domain": clean_domain,
                            "url": excl_url,
                            "source": excl_desc,
                            "status": "excluded",
                            "exclusion_reason": excl_reason,
                        }
                    )
                picture_tag = img.find_parent("picture")
                if picture_tag is not None:
                    for source in picture_tag.find_all("source"):
                        for p_attr in ("srcset", "data-srcset"):
                            p_ss = str(source.get(p_attr, "") or "").strip()
                            if p_ss:
                                for cand in parse_srcset(p_ss):
                                    add_discovered(
                                        cand,
                                        "picture source (srcset) logo",
                                        alt=alt,
                                        cls=cls,
                                        id_val=id_val,
                                        parent_tags=p_tags,
                                        parent_classes=p_classes,
                                        parent_ids=p_ids,
                                    )

        # S6: Inline <svg> in header/home/logo containers
        svg_index = 0
        for svg_tag in soup.find_all("svg"):
            p_tags, p_classes, p_ids = _collect_parent_context(svg_tag)
            if "button" in p_tags:
                continue

            svg_cls = _attr_as_str(svg_tag, "class")
            svg_id = str(svg_tag.get("id", "") or "")
            svg_aria = str(svg_tag.get("aria-label", "") or "")
            clean_svg_cls = _strip_tailwind_brand_utilities(svg_cls)
            clean_p_classes = [_strip_tailwind_brand_utilities(c) for c in p_classes]

            in_header_home = False
            if any(t in ("header", "nav") for t in p_tags):
                for parent in svg_tag.parents:
                    if parent.name and parent.name.lower() == "a":
                        a_href = str(parent.get("href", "")).strip().lower()
                        a_rel = _attr_as_str(parent, "rel").strip().lower()
                        a_label = str(parent.get("aria-label", "")).strip().lower()
                        a_cls = _strip_tailwind_brand_utilities(_attr_as_str(parent, "class"))
                        if (
                            a_href in home_hrefs
                            or "home" in a_rel
                            or "home" in a_label
                            or "brand" in a_cls.lower()
                            or "logo" in a_cls.lower()
                        ):
                            in_header_home = True
                            break

            has_logo_attr = any(
                kw in " ".join([clean_svg_cls, svg_id, svg_aria, *clean_p_classes, *p_ids]).lower()
                for kw in ("logo", "brand")
            )
            is_aria_hidden = str(svg_tag.get("aria-hidden", "")).strip().lower() == "true"
            if is_aria_hidden and not (in_header_home and has_logo_attr):
                continue

            if in_header_home or has_logo_attr:
                svg_index += 1
                synthetic_url = f"inline-svg://{clean_domain}/{svg_index}"
                inline_svg_candidates.append(
                    {
                        "url": synthetic_url,
                        "source": "inline <svg> brand logo",
                        "svg_markup": str(svg_tag),
                        "alt": svg_aria,
                        "class": svg_cls,
                        "id": svg_id,
                        "parent_tags": p_tags,
                        "parent_classes": p_classes,
                        "parent_ids": p_ids,
                    }
                )

        # S7b: Inline <style> CSS background-image logo rules (#logo / .logo / .brand)
        style_kept, style_excluded = _extract_inline_style_logo_urls(soup, effective_base)
        for style_raw_url, style_src in style_kept:
            add_discovered(style_raw_url, style_src)
        for style_excl_url, style_excl_src, style_excl_reason in style_excluded:
            result.discovered_locations.append(
                {
                    "domain": clean_domain,
                    "url": style_excl_url,
                    "source": style_excl_src,
                    "status": "excluded",
                    "exclusion_reason": style_excl_reason,
                }
            )

        # S7: Gated og:image (accept only with explicit brand-logo signal & no banner cues)
        og_image = soup.find("meta", property="og:image") or soup.find(
            "meta", attrs={"name": "og:image"}
        )
        if og_image and og_image.get("content"):
            og_url_raw = str(og_image.get("content")).strip()
            og_alt_tag = soup.find("meta", property="og:image:alt") or soup.find(
                "meta", attrs={"name": "og:image:alt"}
            )
            og_alt = str(og_alt_tag.get("content", "")) if og_alt_tag else ""
            og_abs = urllib.parse.urljoin(effective_base, og_url_raw)
            if _is_og_image_candidate_allowed(og_abs, og_alt, clean_domain):
                add_discovered(og_url_raw, "og:image", alt=og_alt)
            else:
                result.discovered_locations.append(
                    {
                        "domain": clean_domain,
                        "url": og_abs,
                        "source": "og:image",
                        "status": "excluded",
                        "exclusion_reason": "Excluded: og:image failed brand-logo gate (missing logo signal or promotional/banner cues)",
                    }
                )

        # S8: /favicon.ico fallback + configurable force_urls
        add_discovered("/favicon.ico", "default favicon path")
        for forced_url in cfg.force_urls.get(clean_domain.lower(), []):
            add_discovered(forced_url, "Configured domain override URL")

        seen_sha256: set[str] = set()

        def _record_validated_bytes(
            img_url: str,
            source: str,
            img_data: bytes,
            content_type: str | None = None,
        ) -> str:
            is_valid, info, invalid_reason = validate_image_bytes(
                img_data,
                content_type=content_type,
                source=source,
                config=cfg,
            )
            if not is_valid:
                result.discovered_locations.append(
                    {
                        "domain": clean_domain,
                        "url": img_url,
                        "source": source,
                        "status": "empty_or_non_image",
                        "error": invalid_reason or "Invalid image",
                    }
                )
                return "failed"

            hashes = compute_image_hashes(img_data)
            matched_hash, matched_reason = match_ignored_hash(hashes, active_ignored)
            if matched_hash is not None:
                result.discovered_locations.append(
                    {
                        "domain": clean_domain,
                        "url": img_url,
                        "source": source,
                        "status": "excluded",
                        "exclusion_reason": f"Excluded: Ignored hash ({matched_reason})",
                    }
                )
                return "ignored_hash"

            sha256_val = hashes["sha256"]
            if sha256_val in seen_sha256:
                result.discovered_locations.append(
                    {
                        "domain": clean_domain,
                        "url": img_url,
                        "source": source,
                        "status": "excluded",
                        "exclusion_reason": (
                            f"Excluded: duplicate image hash '{sha256_val}' "
                            "already processed for this domain"
                        ),
                    }
                )
                return "duplicate_hash"

            seen_sha256.add(sha256_val)
            result.logos.append(
                ExtractedLogo(
                    domain=clean_domain,
                    image_url=img_url,
                    source=source,
                    md5=hashes["md5"],
                    sha1=hashes["sha1"],
                    sha256=sha256_val,
                    image_info=info,
                    byte_length=len(img_data),
                )
            )
            loc_entry: dict[str, Any] = {
                "domain": clean_domain,
                "url": img_url,
                "source": source,
                "status": "included",
                "md5": hashes["md5"],
                "sha1": hashes["sha1"],
                "sha256": sha256_val,
            }
            if info is not None:
                loc_entry["format"] = info.format
                if info.width is not None and info.height is not None:
                    loc_entry["dimensions"] = f"{info.width}x{info.height}"
            result.discovered_locations.append(loc_entry)
            return "included"

        def _record_lower_res_icons(
            stem: str,
            preferred_item: dict[str, Any],
            superseded: list[dict[str, Any]],
        ) -> None:
            for lower_icon in superseded:
                excl_reason = (
                    f"Excluded: lower-resolution duplicate touch icon ({lower_icon['dim']}x{lower_icon['dim']}) "
                    f"of '{stem}' - preferred ({preferred_item['dim']}x{preferred_item['dim']})"
                    if lower_icon["is_touch"]
                    else f"Excluded: lower-resolution duplicate favicon ({lower_icon['dim']}x{lower_icon['dim']}) "
                    f"of '{stem}' - preferred ({preferred_item['dim']}x{preferred_item['dim']})"
                )
                result.discovered_locations.append(
                    {
                        "domain": clean_domain,
                        "url": lower_icon["abs_url"],
                        "source": lower_icon["source"],
                        "status": "excluded",
                        "exclusion_reason": excl_reason,
                    }
                )

        def _evaluate_url_candidate(
            img_url: str,
            item_meta: Mapping[str, Any],
            *,
            capture_image_errors: list[str] | None = None,
        ) -> str:
            is_excl, reason = is_excluded_image(
                url=img_url,
                target_domain=clean_domain,
                alt=item_meta.get("alt", ""),
                cls=item_meta.get("class", ""),
                id_val=item_meta.get("id", ""),
                parent_tags=item_meta.get("parent_tags"),
                parent_classes=item_meta.get("parent_classes"),
                parent_ids=item_meta.get("parent_ids"),
                config=cfg,
                final_host=final_host,
                source=str(item_meta.get("source", "")),
            )
            if is_excl:
                result.discovered_locations.append(
                    {
                        "domain": clean_domain,
                        "url": img_url,
                        "source": item_meta["source"],
                        "status": "excluded",
                        "exclusion_reason": reason,
                    }
                )
                return "excluded_keyword"

            err_sink = capture_image_errors if capture_image_errors is not None else result.image_errors

            if img_url.lower().startswith("data:"):
                decoded = decode_data_uri(img_url, max_bytes=cfg.max_image_bytes)
                if decoded is None:
                    result.discovered_locations.append(
                        {
                            "domain": clean_domain,
                            "url": img_url[:128],
                            "source": item_meta["source"],
                            "status": "empty_or_non_image",
                            "error": "Invalid or unsupported data: URI",
                        }
                    )
                    return "failed"
                raw_data, mime_type = decoded
                return _record_validated_bytes(
                    img_url, item_meta["source"], raw_data, content_type=mime_type
                )

            try:
                img_resp = _fetch_with_retry(active_session, img_url, cfg, stream=True)
            except requests.exceptions.RequestException as exc:
                err_sink.append(f"{img_url} (Network error: {exc})")
                result.discovered_locations.append(
                    {
                        "domain": clean_domain,
                        "url": img_url,
                        "source": item_meta["source"],
                        "status": "download_failed",
                        "error": str(exc),
                    }
                )
                return "failed"

            if img_resp.status_code != 200:
                try:
                    img_resp.close()
                except Exception:
                    pass
                err_sink.append(f"{img_url} (HTTP {img_resp.status_code})")
                result.discovered_locations.append(
                    {
                        "domain": clean_domain,
                        "url": img_url,
                        "source": item_meta["source"],
                        "status": "download_failed",
                        "error": f"HTTP {img_resp.status_code}",
                    }
                )
                return "failed"

            resp_headers = getattr(img_resp, "headers", None)
            content_type = (
                resp_headers.get("Content-Type")
                if isinstance(resp_headers, Mapping)
                else None
            )
            img_data, read_err = _read_response_bytes(img_resp, cfg.max_image_bytes)
            if read_err or img_data is None:
                result.discovered_locations.append(
                    {
                        "domain": clean_domain,
                        "url": img_url,
                        "source": item_meta["source"],
                        "status": "empty_or_non_image",
                        "error": read_err or "Failed to read image payload",
                    }
                )
                return "failed"

            return _record_validated_bytes(
                img_url, item_meta["source"], img_data, content_type=content_type
            )

        # Evaluate URL candidates (with fallback to next-largest icon on 404/network failure)
        for item in resolved_urls.values():
            img_url = item["url"]
            if img_url not in icon_group_fallbacks:
                _evaluate_url_candidate(img_url, item)
                continue

            stem, primary_icon, fallbacks = icon_group_fallbacks[img_url]
            primary_errs: list[str] = []
            outcome = _evaluate_url_candidate(
                img_url, item, capture_image_errors=primary_errs
            )
            if outcome in ("included", "ignored_hash", "duplicate_hash", "excluded_keyword"):
                _record_lower_res_icons(stem, primary_icon, fallbacks)
                continue

            preferred = primary_icon
            tried_count = 0
            last_idx = -1
            recovered = False
            for idx, fb in enumerate(fallbacks):
                if tried_count >= _MAX_ICON_FALLBACKS:
                    break
                fb_url = fb["abs_url"]
                if fb_url in resolved_urls:
                    continue
                tried_count += 1
                last_idx = idx
                fb_meta: dict[str, Any] = {
                    "url": fb_url,
                    "source": fb["source"],
                    "alt": "",
                    "class": "",
                    "id": "",
                    "parent_tags": [],
                    "parent_classes": [],
                    "parent_ids": [],
                }
                fb_errs: list[str] = []
                fb_outcome = _evaluate_url_candidate(
                    fb_url, fb_meta, capture_image_errors=fb_errs
                )
                if fb_outcome in ("included", "ignored_hash", "duplicate_hash"):
                    preferred = fb
                    recovered = True
                    rem = [x for x in fallbacks[idx + 1 :] if x["abs_url"] not in resolved_urls]
                    if rem:
                        _record_lower_res_icons(stem, preferred, rem)
                    break

            if not recovered:
                result.image_errors.extend(primary_errs)
                rem = [x for x in fallbacks[last_idx + 1 :] if x["abs_url"] not in resolved_urls]
                if rem:
                    _record_lower_res_icons(stem, preferred, rem)

        # Evaluate inline <svg> candidates (no network fetch)
        for svg_item in inline_svg_candidates:
            is_excl, reason = is_excluded_image(
                url=svg_item["url"],
                target_domain=clean_domain,
                alt=svg_item["alt"],
                cls=svg_item["class"],
                id_val=svg_item["id"],
                parent_tags=svg_item.get("parent_tags"),
                parent_classes=svg_item.get("parent_classes"),
                parent_ids=svg_item.get("parent_ids"),
                config=cfg,
                final_host=final_host,
                source=svg_item["source"],
            )
            if is_excl:
                result.discovered_locations.append(
                    {
                        "domain": clean_domain,
                        "url": svg_item["url"],
                        "source": svg_item["source"],
                        "status": "excluded",
                        "exclusion_reason": reason,
                    }
                )
                continue

            canonical_bytes = canonicalize_inline_svg(svg_item["svg_markup"])
            _record_validated_bytes(
                svg_item["url"],
                svg_item["source"],
                canonical_bytes,
                content_type="image/svg+xml",
            )

        excluded_count = sum(
            1 for item in result.discovered_locations if item.get("status") == "excluded"
        )
        to_query_count = sum(
            1
            for item in result.discovered_locations
            if item.get("status") in ("included", "download_failed")
        )
        result.to_query_count = to_query_count
        total_discovered = excluded_count + to_query_count
        print(
            f"    - Found {total_discovered} potential image URLs "
            f"({excluded_count} excluded, {to_query_count} to query)"
        )
        print(f"    - Successfully downloaded and hashed {len(result.logos)} images.")
        return result
    finally:
        if own_session:
            try:
                active_session.close()
            except Exception:
                pass
