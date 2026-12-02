"""Shared admin authorization guards, path validators, and brand preview cache state."""

from __future__ import annotations

import json
import logging
import os
import re
import tempfile
import threading
from collections import OrderedDict
from pathlib import Path
from typing import Any

from starlette.requests import Request

from soclens.connectors.recorded_future import (
    MAX_ENTITY_TAGS,
    RF_AVAILABLE_ENTITY_TAGS,
)
from soclens.web.fast_json import FastJSONResponse as JSONResponse
from soclens.web.security import (
    is_request_admin,
    is_request_tier2,
)

logger = logging.getLogger("soclens.web")
_RF_AVAILABLE_TAGS_SET: frozenset[str] = frozenset(RF_AVAILABLE_ENTITY_TAGS)
_SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_ANNOTATION_URL_RE = re.compile(r"\(URL:\s*(https?://[^\s)]+)\)", re.IGNORECASE)
_PREVIEW_FORMAT_MEDIA_TYPES: dict[str, str] = {
    "PNG": "image/png",
    "JPEG": "image/jpeg",
    "GIF": "image/gif",
    "WEBP": "image/webp",
    "ICO": "image/x-icon",
    "BMP": "image/bmp",
    "SVG": "image/svg+xml",
}
_PREVIEW_MAX_BYTES = 5 * 1024 * 1024
_PREVIEW_CACHE_MAX = 64
_PREVIEW_CACHE_TTL_S = 300.0
_PREVIEW_CACHE_LOCK = threading.Lock()
_BRAND_PREVIEW_CACHE: OrderedDict[tuple[str, str], tuple[float, bytes, str, dict[str, str]]] = (
    OrderedDict()
)
_API_SURFACES: tuple[tuple[str, str, str, str], ...] = (
    ("Lists & Watchlists", "/list/*", "X-RFToken", "Watchlists / watchlist CLI"),
    ("Entity Match & Lookup", "/entity-match/*", "X-RFToken", "Threat Research / rf entity-match"),
    ("Connect API v2 & Extensions", "/v2/{type}/*", "X-RFToken", "Threat Research / rf lookup,extension"),
    ("SOAR API v3", "/soar/v3/*", "X-RFToken", "Queue & Research / rf enrich,triage"),
    ("Detection Rules", "/detection-rule/*", "X-RFToken", "Admin Sigma & Research / research rules"),
    ("Playbook Alerts", "/playbook-alert/*", "X-RFToken", "Unified Queue / rf playbook-alerts"),
    ("Alerts v3 & v2", "/alert/{v3,v2/rule,v2/update}", "X-RFToken", "Unified Queue / rf alerts"),
    ("Cases", "/case/*", "X-RFToken", "Threat Research / rf cases"),
    ("Sandbox v0", "sandbox.recordedfuture.com/api/v0", "Authorization: Bearer", "Threat Research / research sandbox"),
    ("Links Graph", "/links/*", "X-RFToken", "Threat Research / research links"),
    ("Analyst Notes", "/analyst-note/*", "X-RFToken", "Threat Research / research notes"),
    ("Threat Maps & Actors", "/threat/*", "X-RFToken", "Threat Research / research actors"),
    ("Malware Intelligence", "/malware-intelligence/v1/*", "X-RFToken", "Threat Research / research malware"),
    ("Risk History & Active Rules", "/risk/*", "X-RFToken", "Threat Research / research risk"),
    ("Identity Intelligence", "/identity/*", "X-RFToken", "Threat Research / research identity"),
    ("Collective Insights", "/collective-insights/*", "X-RFToken", "Threat Research / research collective-insights"),
    ("Fusion v3", "/fusion/v3/*", "X-RFToken", "Threat Research / research fusion"),
    ("Autonomous Threat Ops (ATO)", "/autonomous-threat-operations/v1/*", "X-RFToken", "Threat Research / research ato"),
    ("STIX / TAXII 2.1", "/taxii2/*", "Basic :token", "Threat Research / research taxii2"),
    ("Attack Surface Intel (ASI)", "api.securitytrails.com/v2/*", "apikey", "Threat Research / research asi"),
    ("Payment Fraud Intel (PFI)", "pfi.regemini.com/api/v1/*", "X-RFToken", "Threat Research / research pfi"),
    ("RiskRecon", "api.riskrecon.com/v1/*", "Authorization: Bearer", "Threat Research / research riskrecon"),
)
_ES_DETECTION_SENSITIVE_KEYS: frozenset[str] = frozenset(
    {
        "disabled",
        "is_scheduled",
        "action.notable",
        "action.risk",
        "action.test_notable",
        "action.test_risk",
        "action.correlationsearch.enabled",
    }
)


def _validate_brand_hash_inputs(
    entity: str,
    entity_id: str,
    entity_type: str,
) -> str | None:
    clean_type = str(entity_type or "").strip()
    if clean_type and clean_type.lower() != "hash":
        return "Recorded Future 'brand' watchlists accept Hash entities only."
    candidates = [v.strip() for v in (entity, entity_id) if str(v or "").strip()]
    if not candidates:
        return "Recorded Future 'brand' watchlists accept valid SHA-256 Hash entities only."
    for raw_val in candidates:
        digest = raw_val[5:].strip() if raw_val.lower().startswith("hash:") else raw_val
        if not _SHA256_HEX_RE.fullmatch(digest):
            return "Recorded Future 'brand' watchlists accept valid SHA-256 Hash entities only."
    return None


def _validate_company_watchlist_tags(
    raw_tags: Any,
    *,
    list_type: str,
) -> tuple[list[str] | None, str | None]:
    if raw_tags is None:
        return None, None
    if list_type != "company":
        return None, "Entity tag replacement is supported exclusively on 'company' watchlists."
    if not isinstance(raw_tags, list):
        return None, "tags must be a JSON array of tag slugs."
    clean_tags: list[str] = []
    for raw_tag in raw_tags:
        if not isinstance(raw_tag, str) or not raw_tag.strip():
            return None, "Each Recorded Future company entity tag must be a non-empty string."
        clean_tags.append(raw_tag.strip())
    if len(clean_tags) > MAX_ENTITY_TAGS:
        return (
            None,
            f"Recorded Future allows at most {MAX_ENTITY_TAGS} tags per entity (got {len(clean_tags)}).",
        )
    invalid_tags = [t for t in clean_tags if t not in _RF_AVAILABLE_TAGS_SET]
    if invalid_tags:
        return (
            None,
            f"Unsupported Recorded Future company entity tag(s): {', '.join(invalid_tags)}",
        )
    return clean_tags, None


def _resolve_safe_admin_output_path(
    base_dir: Path,
    raw_output: Any,
    *,
    default_name: str,
    workspace_dir: Path | None = None,
) -> Path:
    if raw_output is None or raw_output == "":
        out_name = default_name
    else:
        raw_str = str(raw_output).strip()
        if not raw_str:
            raise ValueError("Invalid output_path: must not be blank.")
        if "\x00" in raw_str:
            raise ValueError("Invalid output_path: null byte is not permitted.")
        if raw_str in (".", "..") or "/" in raw_str or "\\" in raw_str:
            raise ValueError("Invalid output_path: must be a filename within the target directory.")
        candidate_path = Path(raw_str)
        if candidate_path.is_absolute() or candidate_path.name in ("", ".", ".."):
            raise ValueError("Invalid output_path: must be a filename within the target directory.")
        out_name = candidate_path.name

    if base_dir.is_symlink():
        raise ValueError("Invalid output_path: target directory cannot be a symlink.")
    resolved_base = base_dir.resolve()
    if workspace_dir is not None:
        ws_root = workspace_dir.resolve()
        if not resolved_base.is_relative_to(ws_root):
            raise ValueError("Invalid output_path: target directory escapes workspace directory.")
    raw_out = resolved_base / out_name
    if raw_out.is_symlink():
        raise ValueError("Invalid output_path: symlinks are not permitted.")
    resolved_out = raw_out.resolve()
    if resolved_out == resolved_base or resolved_out.parent != resolved_base:
        raise ValueError("Invalid output_path: path escapes target directory.")
    return resolved_out


def _atomic_write_text(path: Path, text: str, *, prefix: str) -> None:
    target = path.resolve()
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        prefix=prefix,
        suffix=".tmp",
        dir=str(target.parent),
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as fh:
            fh.write(text)
            fh.flush()
        os.replace(tmp_name, target)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


async def _parse_json_body(request: Request) -> dict[str, Any]:
    raw = await request.body()
    if not raw or not raw.strip():
        return {}
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise ValueError(f"Invalid JSON payload: {exc}") from exc
    if not isinstance(parsed, dict):
        raise ValueError("JSON request body must be an object.")
    return parsed


def _require_admin(request: Request) -> JSONResponse | None:
    if not is_request_admin(request):
        return JSONResponse(
            {"ok": False, "error": "Admin mode (--admin or admin password unlock) is required for this endpoint."},
            status_code=403,
        )
    return None


def _require_tier2(request: Request) -> JSONResponse | None:
    if not is_request_tier2(request):
        return JSONResponse(
            {"ok": False, "error": "Tier 2 or Admin mode is required for this endpoint."},
            status_code=403,
        )
    return None
