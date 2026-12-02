"""Logo image exclusion, SVG/raster dimension parsing, and validation."""

from __future__ import annotations

import base64
import logging
import posixpath
import re
import struct
import urllib.parse
import xml.etree.ElementTree as ET
import zlib
from collections.abc import Iterable

from soclens.logos.keywords_models import (
    _BYPASSABLE_LAYOUT_PROMO_KEYWORDS,
    _FOOTER_NOISE_KWS,
    _REJECTED_CONTENT_TYPES,
    _SVG_PRIMITIVES,
    _WORD_BOUNDARY_KEYWORDS,
    DEFAULT_IGNORED_DOMAINS,
    EXCLUSION_KEYWORDS,
    PROMO_KEYWORDS,
    THIRD_PARTY_BADGE_HOSTS,
    UI_ICON_KEYWORDS,
    ExtractorConfig,
    ImageInfo,
)

logger = logging.getLogger("soclens.logos.extractor")

_SAVINGS_INSTITUTION_RE = re.compile(
    r"\b(?:savings\s+(?:bank|loan|assoc(?:iation)?|institution|trust|society)|for\s+savings)\b",
    re.IGNORECASE,
)
_COMBINED_LOGO_EHL_RE = re.compile(r"\blogo\s+(?:w|with)\s+ehl\b", re.IGNORECASE)

def normalize_text(text: str) -> str:
    """Remove non-alphanumeric characters, replacing with spaces, and lowercase."""
    return re.sub(r"[^a-z0-9]", " ", text.lower()).strip()


def _normalize_tokens(text: str) -> str:
    """Split CamelCase boundaries before normalizing to lowercase alphanumeric tokens."""
    camel_split = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", text)
    camel_split = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1 \2", camel_split)
    return normalize_text(camel_split)


def _kw_matches(
    kw: str,
    norm_text: str,
    token_text: str,
    *,
    force_boundary: bool = False,
) -> bool:
    if not kw or (not norm_text and not token_text):
        return False
    norm_kw = normalize_text(kw)
    if not norm_kw:
        return False

    use_boundary = (
        force_boundary
        or len(norm_kw) <= 4
        or " " in norm_kw
        or norm_kw in _WORD_BOUNDARY_KEYWORDS
        or any(
            len(tok) <= 4 or tok in _WORD_BOUNDARY_KEYWORDS
            for tok in norm_kw.split()
        )
    )
    if use_boundary:
        pattern = rf"\b{re.escape(norm_kw)}\b"
        return bool(re.search(pattern, token_text) or re.search(pattern, norm_text))
    return (
        norm_kw in norm_text
        or norm_kw in token_text
        or kw.lower() in norm_text
        or kw.lower() in token_text
    )


def is_noise_match(text: str, kw: str) -> bool:
    """Check if a class or ID matches a noise keyword without being negated."""
    if not text or not kw:
        return False
    text_lower = text.lower()
    kw_lower = kw.lower()
    if kw_lower not in text_lower:
        return False

    escaped_kw = re.escape(kw_lower)
    negation_pattern = (
        rf"\b(no|non|without|not)[-_]{escaped_kw}\b|"
        rf"\b{escaped_kw}[-_](none|off|false|0)\b"
    )
    if re.search(negation_pattern, text_lower):
        cleaned = re.sub(negation_pattern, "", text_lower)
        if kw_lower not in cleaned:
            return False

    tokens = re.split(r"[^a-z0-9]+", text_lower)
    if kw_lower in tokens:
        return True

    compound_pattern = rf"\b[a-z0-9]*[-_]?{escaped_kw}[-_]?[a-z0-9]*\b"
    for match in re.finditer(compound_pattern, text_lower):
        word = match.group(0)
        if not re.search(negation_pattern, word):
            return True

    return False


def is_ignored_domain(
    domain: str,
    ignored_domains: Iterable[str] | None = None,
) -> bool:
    """Check if a domain matches ignored domains (default: slack.com, service-now.com)."""
    if not domain:
        return False
    dom_lower = domain.lower().strip().rstrip(".")
    candidates = ignored_domains if ignored_domains is not None else DEFAULT_IGNORED_DOMAINS
    for ignored in candidates:
        ig = str(ignored).lower().strip().rstrip(".")
        if ig and (dom_lower == ig or dom_lower.endswith(f".{ig}")):
            return True
    return False


def _host_matches(host: str, candidate: str) -> bool:
    h = host.lower().strip().rstrip(".")
    c = candidate.lower().strip().rstrip(".")
    if not h or not c:
        return False
    return h == c or h.endswith(f".{c}")


def is_excluded_image(
    url: str,
    target_domain: str,
    alt: str = "",
    cls: str = "",
    id_val: str = "",
    parent_tags: list[str] | None = None,
    parent_classes: list[str] | None = None,
    parent_ids: list[str] | None = None,
    *,
    config: ExtractorConfig | None = None,
    final_host: str | None = None,
    source: str = "",
) -> tuple[bool, str | None]:
    """Determine if a discovered image should be excluded as non-brand/noise."""
    url_lower = url.lower()
    if config is not None and url_lower in config.allow_urls:
        return False, None

    alt_lower = alt.lower()
    cls_lower = cls.lower()
    id_lower = id_val.lower()
    target_lower = target_domain.lower().strip()
    target_root = target_lower.removeprefix("www.")
    final_root = (final_host or "").lower().strip().removeprefix("www.")

    p_tags = [t.lower() for t in (parent_tags or [])]
    p_classes = [c.lower() for c in (parent_classes or [])]
    p_ids = [i.lower() for i in (parent_ids or [])]

    norm_url = normalize_text(url_lower)
    norm_alt = normalize_text(alt_lower)
    norm_cls = normalize_text(cls_lower)
    norm_id = normalize_text(id_lower)

    tok_alt = _normalize_tokens(alt)
    tok_cls = _normalize_tokens(cls)
    tok_id = _normalize_tokens(id_val)
    tok_p_classes = [(_normalize_tokens(c), normalize_text(c)) for c in (parent_classes or [])]
    tok_p_ids = [(_normalize_tokens(i), normalize_text(i)) for i in (parent_ids or [])]

    # 1. Structural parent tags
    if "footer" in p_tags:
        return True, "Excluded: Image is located inside a <footer> tag"
    if "aside" in p_tags:
        return True, "Excluded: Image is located inside an <aside> tag"
    if "dialog" in p_tags:
        return True, "Excluded: Image is located inside a <dialog> tag"

    # 2. Ancestor class/ID noise checks (note: 'widget' intentionally removed)
    for kw in _FOOTER_NOISE_KWS:
        if kw in target_lower:
            continue
        for p_cls in p_classes:
            if is_noise_match(p_cls, kw):
                return True, f"Excluded: parent class '{p_cls}' matches noise/footer keyword '{kw}'"
        for p_id in p_ids:
            if is_noise_match(p_id, kw):
                return True, f"Excluded: parent ID '{p_id}' matches noise/footer keyword '{kw}'"

    # 3. Parse URL path & host safely (POSIX basename cross-platform)
    is_data_uri = url_lower.startswith("data:")
    if is_data_uri:
        url_host = ""
        url_domain_norm = ""
        raw_path_query = ""
        norm_url_path_query = ""
        tok_url_path_query = ""
        filename = ""
        norm_filename = ""
        tok_filename = ""
    else:
        try:
            parsed_url = urllib.parse.urlparse(url)
            url_host = (parsed_url.hostname or "").lower()
            url_domain_norm = normalize_text(url_host)
            raw_path_query = parsed_url.path + ("?" + parsed_url.query if parsed_url.query else "")
            norm_url_path_query = normalize_text(raw_path_query)
            tok_url_path_query = _normalize_tokens(raw_path_query)
            filename = posixpath.basename(parsed_url.path)
            norm_filename = normalize_text(filename)
            tok_filename = _normalize_tokens(filename)
        except Exception:
            url_host = ""
            url_domain_norm = ""
            raw_path_query = url
            norm_url_path_query = norm_url
            tok_url_path_query = _normalize_tokens(url)
            filename = ""
            norm_filename = norm_url
            tok_filename = tok_url_path_query

    # 3a. Third-party badge/social/compliance/payment host exclusion
    if url_host:
        is_first_party = _host_matches(url_host, target_root) or (
            bool(final_root) and _host_matches(url_host, final_root)
        )
        is_allowed_host = config is not None and any(
            _host_matches(url_host, d) for d in config.allow_domains
        )
        if not is_first_party and not is_allowed_host:
            for badge_host in THIRD_PARTY_BADGE_HOSTS:
                if _host_matches(url_host, badge_host):
                    return (
                        True,
                        f"Excluded: third-party badge/social/compliance host '{url_host}'",
                    )

    # Explicit logo filename markers help exempt combined primary logos (e.g. logo-w-EHL.png)
    # and narrow layout words ('banner', 'hero', 'billboard') where safe.
    filename_has_logo_marker = any(
        marker in tok_filename.split() or marker in norm_filename.split()
        for marker in ("logo", "brand", "favicon", "logotype", "wordmark")
    )

    # 3b. Exclusion dictionary checks (regulatory, social, awards, payment, vendor badges)
    for kw, description in EXCLUSION_KEYWORDS.items():
        if kw in target_lower or (final_root and kw in final_root):
            continue
        if (
            kw == "ehl"
            and filename_has_logo_marker
            and _COMBINED_LOGO_EHL_RE.search(f"{tok_filename} {tok_alt}")
        ):
            continue

        matched = (
            _kw_matches(kw, norm_alt, tok_alt)
            or _kw_matches(kw, norm_cls, tok_cls)
            or _kw_matches(kw, norm_id, tok_id)
            or _kw_matches(kw, norm_url_path_query, tok_url_path_query)
            or any(_kw_matches(kw, np, tp) for tp, np in tok_p_classes)
            or any(_kw_matches(kw, np, tp) for tp, np in tok_p_ids)
        )
        if matched:
            return True, f"Excluded: matches keyword '{kw}' ({description})"

        if url_host:
            norm_kw_dom = normalize_text(kw)
            if (
                len(norm_kw_dom) <= 4
                or " " in norm_kw_dom
                or norm_kw_dom in _WORD_BOUNDARY_KEYWORDS
                or any(
                    len(tok) <= 4 or tok in _WORD_BOUNDARY_KEYWORDS
                    for tok in norm_kw_dom.split()
                )
            ):
                if _kw_matches(kw, url_domain_norm, url_domain_norm, force_boundary=True):
                    return (
                        True,
                        f"Excluded: matches keyword '{kw}' in external domain '{url_host}' ({description})",
                    )
            elif kw in url_host:
                return (
                    True,
                    f"Excluded: matches keyword '{kw}' in external domain '{url_host}' ({description})",
                )

    # 4. UI Icon keywords are NEVER bypassed by 'logo'/'brand' labels
    for icon_kw, icon_desc in UI_ICON_KEYWORDS.items():
        norm_icon_kw = normalize_text(icon_kw)
        if norm_icon_kw in target_lower or icon_kw in target_lower:
            continue
        if final_root and (norm_icon_kw in final_root or icon_kw in final_root):
            continue
        if (
            _kw_matches(icon_kw, norm_filename, tok_filename)
            or _kw_matches(icon_kw, norm_alt, tok_alt)
            or _kw_matches(icon_kw, norm_cls, tok_cls)
            or _kw_matches(icon_kw, norm_id, tok_id)
            or _kw_matches(icon_kw, norm_url_path_query, tok_url_path_query)
        ):
            return True, f"Excluded: UI icon/navigation element matches '{icon_kw}' ({icon_desc})"

    # 5. Promotional/marketing/product keywords
    # Only narrow layout words ('banner', 'hero', 'billboard') may be bypassed when
    # the filename itself explicitly states 'logo'/'brand'/'favicon' (e.g. 'banner-logo.png').
    # 'savings' is also exempted for institutional Savings Bank names and schema/JSON-LD logos.
    for p_kw, p_desc in PROMO_KEYWORDS.items():
        norm_p_kw = normalize_text(p_kw)
        if norm_p_kw in target_lower or p_kw in target_lower:
            continue
        if final_root and (norm_p_kw in final_root or p_kw in final_root):
            continue
        if p_kw in _BYPASSABLE_LAYOUT_PROMO_KEYWORDS and filename_has_logo_marker:
            continue
        if p_kw == "savings":
            savings_ctx = f"{tok_filename} {tok_alt} {tok_url_path_query}"
            if _SAVINGS_INSTITUTION_RE.search(savings_ctx) or (
                source == "schema.org JSON-LD logo" and filename_has_logo_marker
            ):
                continue
        if (
            _kw_matches(p_kw, norm_filename, tok_filename)
            or _kw_matches(p_kw, norm_alt, tok_alt)
            or _kw_matches(p_kw, norm_cls, tok_cls)
            or _kw_matches(p_kw, norm_id, tok_id)
            or _kw_matches(p_kw, norm_url_path_query, tok_url_path_query)
        ):
            return True, f"Excluded: Promotional/marketing graphic matches '{p_kw}' ({p_desc})"

    # 6. Footer & sidebar keywords in the image itself
    if "footer" not in target_lower:
        if (
            "footer" in norm_url_path_query
            or "footer" in norm_alt
            or "footer" in norm_cls
            or "footer" in norm_id
        ):
            return True, "Excluded: Matches footer keyword in image attributes"
    if "sidebar" not in target_lower and (
        is_noise_match(raw_path_query, "sidebar") or is_noise_match(filename, "sidebar")
    ):
        return True, "Excluded: Matches sidebar keyword in image URL"

    return False, None


def parse_srcset(srcset: str) -> list[str]:
    """Parse an HTML ``srcset`` attribute safely even when URLs contain commas.

    Preserves CDN transformation paths such as
    ``/cdn-cgi/image/w=200,fit=contain/logo.png 1x, /cdn-cgi/image/w=400,fit=contain/logo.png 2x``
    as well as inline ``data:image/...;base64,...`` URIs.
    """
    if not srcset or not srcset.strip():
        return []

    text = srcset.strip()
    entries: list[str] = []
    start = 0
    i = 0
    n = len(text)
    descriptor_tail_re = re.compile(r"\s+\d+(?:\.\d+)?[wx]\s*$")
    next_url_re = re.compile(r"^(?:https?://|//|data:)", re.IGNORECASE)

    while i < n:
        if text[i] == ",":
            before = text[start:i]
            after = text[i + 1 :]
            is_split = False
            if descriptor_tail_re.search(before):
                is_split = True
            elif after and after[0].isspace():
                # Do not split inside a malformed 'data:image/png;base64, ...' header,
                # though standard data URIs never have whitespace right after the header comma.
                if not re.match(r"^\s*data:[^,]*$", before, re.IGNORECASE):
                    is_split = True
            elif next_url_re.match(after):
                is_split = True

            if is_split:
                candidate = before.strip()
                if candidate:
                    entries.append(candidate)
                start = i + 1
        i += 1

    tail = text[start:].strip()
    if tail:
        entries.append(tail)

    urls: list[str] = []
    for entry in entries:
        parts = entry.split()
        if parts:
            urls.append(parts[0])
    return urls


def decode_data_uri(uri: str, max_bytes: int = 10 * 1024 * 1024) -> tuple[bytes, str] | None:
    """Decode an image ``data:`` URI into ``(raw_bytes, mime_type)``, or ``None`` if invalid."""
    if not uri or not uri.strip().lower().startswith("data:"):
        return None
    rest = uri.strip()[5:]
    if "," not in rest:
        return None
    header, payload = rest.split(",", 1)
    header_parts = [p.strip().lower() for p in header.split(";") if p.strip()]
    is_base64 = "base64" in header_parts
    mime_type = ""
    for part in header_parts:
        if "/" in part:
            mime_type = part
            break

    if mime_type and not mime_type.startswith("image/"):
        return None

    try:
        if is_base64:
            cleaned = re.sub(r"\s+", "", payload)
            if not cleaned:
                return b"", mime_type or "application/octet-stream"
            # Pad missing '=' if needed
            pad = (-len(cleaned)) % 4
            if pad:
                cleaned += "=" * pad
            raw = base64.b64decode(cleaned, validate=False)
        else:
            raw = urllib.parse.unquote_to_bytes(payload)
    except Exception:
        return None

    if len(raw) > max_bytes:
        return None
    return raw, mime_type or "application/octet-stream"


def _parse_svg_length(raw: str | None) -> float | None:
    if not raw:
        return None
    val = raw.strip().lower()
    if not val or val.endswith("%"):
        return None
    m = re.match(r"^([0-9]+(?:\.[0-9]+)?)\s*(px|pt|pc|em|rem)?$", val)
    if not m:
        return None
    num = float(m.group(1))
    unit = m.group(2) or "px"
    if unit == "pt":
        num *= 96.0 / 72.0
    elif unit == "pc":
        num *= 16.0
    return num


def _strip_svg_prologue(text: str) -> str:
    """Strip leading whitespace, XML/HTML comments, XML declarations, and DOCTYPEs."""
    pos = 0
    n = len(text)
    while pos < n:
        while pos < n and text[pos].isspace():
            pos += 1
        if text.startswith("<!--", pos):
            end = text.find("-->", pos + 4)
            if end == -1:
                break
            pos = end + 3
        elif text.startswith("<?", pos):
            end = text.find("?>", pos + 2)
            if end == -1:
                break
            pos = end + 2
        elif text[pos : pos + 9].lower() == "<!doctype":
            end = text.find(">", pos + 9)
            if end == -1:
                break
            pos = end + 1
        else:
            break
    return text[pos:]


def _parse_svg_info(data: bytes) -> ImageInfo | None:
    head = data[:4096].lstrip(b"\xef\xbb\xbf \t\r\n").lower()
    if re.search(rb"<!doctype\s+html\b|<(?:html|head|body)\b", head):
        return None
    if b"<svg" not in head:
        return None

    try:
        text = data.decode("utf-8", errors="replace").lstrip("\ufeff").strip()
    except Exception:
        return None

    stripped_root = _strip_svg_prologue(text)
    if not re.match(r"^<svg\b", stripped_root, flags=re.IGNORECASE):
        return None

    width: int | None = None
    height: int | None = None
    has_primitive = False

    try:
        root = ET.fromstring(text)
        root_tag = root.tag.rsplit("}", 1)[-1].lower()
        if root_tag != "svg":
            return None

        for elem in root.iter():
            local_tag = elem.tag.rsplit("}", 1)[-1].lower()
            if local_tag in _SVG_PRIMITIVES:
                has_primitive = True
                break

        vb = root.attrib.get("viewBox") or root.attrib.get("viewbox")
        if vb:
            nums = re.split(r"[\s,]+", vb.strip())
            if len(nums) == 4:
                try:
                    vb_w = float(nums[2])
                    vb_h = float(nums[3])
                    if vb_w > 0 and vb_h > 0:
                        width = max(1, round(vb_w))
                        height = max(1, round(vb_h))
                except ValueError:
                    pass

        if width is None or height is None:
            w_attr = _parse_svg_length(root.attrib.get("width"))
            h_attr = _parse_svg_length(root.attrib.get("height"))
            if w_attr and h_attr and w_attr > 0 and h_attr > 0:
                width = max(1, round(w_attr))
                height = max(1, round(h_attr))
    except ET.ParseError:
        # Fallback regex inspection for SVGs with undeclared prefixes
        svg_match = re.search(r"<svg\b([^>]*)>", stripped_root, flags=re.IGNORECASE | re.DOTALL)
        if not svg_match:
            return None
        attrs = svg_match.group(1)
        has_primitive = bool(
            re.search(
                r"<(?:[a-z0-9_-]+:)?(?:" + "|".join(sorted(_SVG_PRIMITIVES)) + r")\b",
                stripped_root,
                flags=re.IGNORECASE,
            )
        )
        vb_match = re.search(r'viewBox\s*=\s*["\']([^"\']+)["\']', attrs, flags=re.IGNORECASE)
        if vb_match:
            nums = re.split(r"[\s,]+", vb_match.group(1).strip())
            if len(nums) == 4:
                try:
                    vb_w = float(nums[2])
                    vb_h = float(nums[3])
                    if vb_w > 0 and vb_h > 0:
                        width = max(1, round(vb_w))
                        height = max(1, round(vb_h))
                except ValueError:
                    pass
        if width is None or height is None:
            w_m = re.search(r'\bwidth\s*=\s*["\']([^"\']+)["\']', attrs, flags=re.IGNORECASE)
            h_m = re.search(r'\bheight\s*=\s*["\']([^"\']+)["\']', attrs, flags=re.IGNORECASE)
            w_attr = _parse_svg_length(w_m.group(1)) if w_m else None
            h_attr = _parse_svg_length(h_m.group(1)) if h_m else None
            if w_attr and h_attr and w_attr > 0 and h_attr > 0:
                width = max(1, round(w_attr))
                height = max(1, round(h_attr))

    if not has_primitive:
        return None

    return ImageInfo(format="SVG", mime_type="image/svg+xml", width=width, height=height)


def _parse_jpeg_dimensions(data: bytes) -> tuple[int, int] | None:
    pos = 2
    n = len(data)
    sof_markers = {
        0xC0,
        0xC1,
        0xC2,
        0xC3,
        0xC5,
        0xC6,
        0xC7,
        0xC9,
        0xCA,
        0xCB,
        0xCD,
        0xCE,
        0xCF,
    }
    while pos < n - 1:
        if data[pos] != 0xFF:
            pos += 1
            continue
        while pos < n and data[pos] == 0xFF:
            pos += 1
        if pos >= n:
            break
        marker = data[pos]
        pos += 1
        if marker in (0x00, 0x01) or (0xD0 <= marker <= 0xD9):
            continue
        if pos + 2 > n:
            break
        seg_len = struct.unpack(">H", data[pos : pos + 2])[0]
        if seg_len < 2 or pos + seg_len > n:
            break
        if marker in sof_markers and pos + 7 <= n:
            h, w = struct.unpack(">HH", data[pos + 3 : pos + 7])
            return w, h
        pos += seg_len
    return None


def parse_image_info(data: bytes) -> ImageInfo | None:
    """Pure-Python magic-byte and image dimension parser (PNG, JPEG, GIF, WEBP, ICO, BMP, SVG)."""
    if not data:
        return None

    # PNG
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        if len(data) >= 33 and data[12:16] == b"IHDR":
            ihdr_len = struct.unpack(">I", data[8:12])[0]
            if ihdr_len != 13:
                return None
            w, h, bit_depth, color_type, comp, filt, interlace = struct.unpack(
                ">IIBBBBB", data[16:29]
            )
            if (
                w == 0
                or h == 0
                or w > 0x7FFFFFFF
                or h > 0x7FFFFFFF
                or bit_depth not in (1, 2, 4, 8, 16)
                or color_type not in (0, 2, 3, 4, 6)
                or comp != 0
                or filt != 0
                or interlace not in (0, 1)
            ):
                return None
            expected_crc = zlib.crc32(data[12:29]) & 0xFFFFFFFF
            actual_crc = struct.unpack(">I", data[29:33])[0]
            if actual_crc != expected_crc:
                return None
            return ImageInfo(format="PNG", mime_type="image/png", width=w, height=h)
        return None

    # JPEG
    if data.startswith(b"\xff\xd8\xff"):
        dims = _parse_jpeg_dimensions(data)
        if dims is not None:
            return ImageInfo(format="JPEG", mime_type="image/jpeg", width=dims[0], height=dims[1])
        return None

    # GIF
    if data[:6] in (b"GIF87a", b"GIF89a"):
        if len(data) >= 10:
            w, h = struct.unpack("<HH", data[6:10])
            return ImageInfo(format="GIF", mime_type="image/gif", width=w, height=h)
        return None

    # WEBP
    if len(data) >= 25 and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        chunk = data[12:16]
        if chunk == b"VP8 " and len(data) >= 30 and data[23:26] == b"\x9d\x01\x2a":
            raw_w, raw_h = struct.unpack("<HH", data[26:30])
            return ImageInfo(
                format="WEBP",
                mime_type="image/webp",
                width=raw_w & 0x3FFF,
                height=raw_h & 0x3FFF,
            )
        if chunk == b"VP8L" and data[20] == 0x2F:
            bits = struct.unpack("<I", data[21:25])[0]
            w = (bits & 0x3FFF) + 1
            h = ((bits >> 14) & 0x3FFF) + 1
            return ImageInfo(format="WEBP", mime_type="image/webp", width=w, height=h)
        if chunk == b"VP8X" and len(data) >= 30:
            w = int.from_bytes(data[24:27], "little") + 1
            h = int.from_bytes(data[27:30], "little") + 1
            return ImageInfo(format="WEBP", mime_type="image/webp", width=w, height=h)
        if len(data) >= 30 and chunk not in (b"VP8 ", b"VP8L", b"VP8X"):
            return ImageInfo(format="WEBP", mime_type="image/webp", width=None, height=None)
        return None

    # ICO / CUR
    if data[:4] in (b"\x00\x00\x01\x00", b"\x00\x00\x02\x00") and len(data) >= 6:
        count = struct.unpack("<H", data[4:6])[0]
        if count == 0 or 6 + 16 * count > len(data):
            return None
        best_w, best_h = 0, 0
        for idx in range(count):
            offset = 6 + 16 * idx
            entry_w = data[offset] or 256
            entry_h = data[offset + 1] or 256
            if entry_w * entry_h >= best_w * best_h:
                best_w, best_h = entry_w, entry_h
        mime = "image/x-icon" if data[2] == 1 else "image/cur"
        return ImageInfo(format="ICO", mime_type=mime, width=best_w, height=best_h)

    # BMP
    if data[:2] == b"BM" and len(data) >= 26:
        w, raw_h = struct.unpack("<ii", data[18:26])
        return ImageInfo(format="BMP", mime_type="image/bmp", width=w, height=abs(raw_h))

    # SVG
    return _parse_svg_info(data)


def validate_image_bytes(
    data: bytes,
    content_type: str | None = None,
    source: str = "",
    config: ExtractorConfig | None = None,
) -> tuple[bool, ImageInfo | None, str | None]:
    """Validate downloaded/decoded bytes as a legitimate brand logo asset."""
    cfg = config or ExtractorConfig()
    if not data:
        return False, None, "Empty image payload"
    if len(data) > cfg.max_image_bytes:
        return False, None, f"Image exceeds {cfg.max_image_bytes} byte limit"

    info = parse_image_info(data)

    if isinstance(content_type, str) and content_type.strip():
        ct_main = content_type.split(";", 1)[0].strip().lower()
        if ct_main in _REJECTED_CONTENT_TYPES:
            return False, None, f"Non-image Content-Type '{ct_main}'"
        if ct_main == "text/plain" and (info is None or info.format != "SVG"):
            return False, None, "Non-image Content-Type 'text/plain'"

    if info is None:
        return False, None, "Unrecognized or corrupt image bytes (magic-byte check failed)"

    if info.width is not None and info.height is not None:
        if info.width <= 0 or info.height <= 0:
            return False, info, f"Invalid zero/negative dimensions ({info.width}x{info.height})"
        if max(info.width, info.height) < cfg.min_dimension or info.width <= 2 or info.height <= 2:
            return (
                False,
                info,
                f"Rejected spacer/tiny image ({info.width}x{info.height} < {cfg.min_dimension}px)",
            )
        if info.format == "SVG":
            max_ratio = cfg.svg_max_aspect_ratio
        elif (
            info.format in ("PNG", "WEBP", "GIF")
            and info.width > info.height
            and info.height >= cfg.min_dimension
        ):
            max_ratio = cfg.horizontal_logo_max_aspect_ratio
        else:
            max_ratio = cfg.max_aspect_ratio
        ratio = max(info.width / info.height, info.height / info.width)
        if ratio > max_ratio:
            return (
                False,
                info,
                f"Rejected extreme aspect-ratio banner ({info.width}x{info.height}, ratio {ratio:.2f})",
            )
        if (
            source != "schema.org JSON-LD logo"
            and info.format == "JPEG"
            and info.width >= 1000
            and info.height >= 450
        ):
            return (
                False,
                info,
                f"Rejected oversized JPEG hero/photo ({info.width}x{info.height})",
            )
        if source == "og:image":
            if (
                (info.width >= 1000 and info.height >= 500)
                or ratio > cfg.og_max_aspect_ratio
                or (info.format == "JPEG" and info.width >= 800)
            ):
                return (
                    False,
                    info,
                    f"Rejected og:image social/promo banner ({info.width}x{info.height})",
                )

    return True, info, None


def _is_og_image_candidate_allowed(og_url: str, og_alt: str, target_domain: str) -> bool:
    """Pre-download gate for ``og:image``: require explicit brand-logo signal & no banner cues."""
    if not og_url or og_url.strip().lower().startswith("data:"):
        return False
    parsed = urllib.parse.urlparse(og_url)
    filename = posixpath.basename(parsed.path).lower()
    path_lower = parsed.path.lower()
    combined_tok = _normalize_tokens(f"{filename} {og_alt}")
    combined_norm = normalize_text(f"{filename} {og_alt}")

    logo_signals = ("logo", "brand", "wordmark", "logotype", "emblem")
    has_logo_signal = any(
        re.search(rf"\b{sig}\b", combined_tok) or sig in combined_norm
        for sig in logo_signals
    )
    if not has_logo_signal:
        return False

    banner_cues = (
        "1200x630",
        "1200x627",
        "og-image",
        "og_image",
        "share-image",
        "skyline",
        "header",
        "slider",
        "hero",
        "checking",
        "heloc",
    )
    is_svg = filename.endswith(".svg")
    if not is_svg and any(cue in path_lower or cue in combined_norm for cue in banner_cues):
        return False

    excluded, _ = is_excluded_image(og_url, target_domain, alt=og_alt)
    return not excluded
