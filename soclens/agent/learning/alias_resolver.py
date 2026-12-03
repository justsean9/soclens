"""Fuzzy cross-tool identity & alias resolution using rapidfuzz."""

from __future__ import annotations

import re
from collections.abc import Sequence
from typing import Any

from rapidfuzz import fuzz
from rapidfuzz.distance import JaroWinkler

_ADMIN_PREFIX_RE = re.compile(r"^(?:adm_|da_|sa_|svc_|admin_|priv_)")
_ADMIN_SUFFIX_RE = re.compile(r"(?:-adm|_adm|-admin|_admin|-svc|_svc)$")


def normalize_identity_token(raw: str) -> tuple[str, bool, bool]:
    """Normalize ``DOMAIN\\user`` / UPN / admin conventions into ``(base_name, is_admin, is_svc)``."""
    clean = str(raw or "").strip().lower()
    if "\\" in clean:
        clean = clean.split("\\", 1)[1]
    if "@" in clean:
        clean = clean.split("@", 1)[0]
    is_svc = clean.startswith(("svc_", "svc-")) or clean.endswith(("_svc", "-svc"))
    is_admin = bool(_ADMIN_PREFIX_RE.match(clean) or _ADMIN_SUFFIX_RE.search(clean)) and not is_svc
    base = _ADMIN_PREFIX_RE.sub("", clean)
    base = _ADMIN_SUFFIX_RE.sub("", base)
    base = re.sub(r"[._-]+", " ", base).strip()
    return base, is_admin, is_svc


def find_alias_candidates(
    entities: Sequence[dict[str, Any]],
    *,
    min_score: float = 0.84,
    limit: int = 50,
) -> list[dict[str, Any]]:
    """Propose ``admin_alias_of`` and ``same_identity_as`` pairs via rapidfuzz."""
    user_types = {"user", "admin_account", "service_account", "rf_identity"}
    users = [e for e in entities if str(e.get("entity_type") or "") in user_types]
    candidates: list[dict[str, Any]] = []
    seen_pairs: set[tuple[str, str]] = set()

    for i, a in enumerate(users):
        a_id = str(a.get("entity_id") or "")
        a_norm, a_adm, a_svc = normalize_identity_token(str(a.get("canonical_name") or ""))
        if not a_norm:
            continue
        for b in users[i + 1 :]:
            b_id = str(b.get("entity_id") or "")
            if not b_id or a_id == b_id:
                continue
            a_tid = str(a.get("tenant_id") or "").lower()
            b_tid = str(b.get("tenant_id") or "").lower()
            if a_tid and b_tid and a_tid != b_tid:
                continue
            pair = (min(a_id, b_id), max(a_id, b_id))
            if pair in seen_pairs:
                continue

            b_norm, b_adm, b_svc = normalize_identity_token(str(b.get("canonical_name") or ""))
            if not b_norm:
                continue
            jw = JaroWinkler.similarity(a_norm, b_norm)
            tok = fuzz.token_set_ratio(a_norm, b_norm) / 100.0
            score = round(0.6 * jw + 0.4 * tok, 4)
            if score < min_score:
                continue
            seen_pairs.add(pair)
            rel_type = "admin_alias_of" if (a_adm != b_adm or a_svc != b_svc) else "same_identity_as"
            candidates.append(
                {
                    "src_entity_id": a_id,
                    "src_name": a.get("canonical_name"),
                    "dst_entity_id": b_id,
                    "dst_name": b.get("canonical_name"),
                    "rel_type": rel_type,
                    "confidence": min(0.95, max(0.72, score)),
                }
            )
            if len(candidates) >= limit:
                return candidates
    return candidates
