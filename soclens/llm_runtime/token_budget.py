"""Exact BPE token counting and truncation helpers powered by ``tiktoken``."""

from __future__ import annotations

import logging
import math
from typing import Any

logger = logging.getLogger("soclens.llm_runtime.token_budget")

DEFAULT_COPILOT_RECALL_TOKENS: int = 350
DEFAULT_LOCAL_RECALL_TOKENS: int = 2500
DEFAULT_COPILOT_TOOL_TOKENS: int = 900
DEFAULT_LOCAL_TOOL_TOKENS: int = 3500
DEFAULT_DIRECTLINE_FOLD_TOKENS: int = 7000

_ENCODER: Any | None = None
_ENCODER_INIT_TRIED: bool = False


def _get_encoder() -> Any | None:
    global _ENCODER, _ENCODER_INIT_TRIED
    if _ENCODER_INIT_TRIED:
        return _ENCODER
    _ENCODER_INIT_TRIED = True
    try:
        import tiktoken

        for enc_name in ("o200k_base", "cl100k_base"):
            try:
                _ENCODER = tiktoken.get_encoding(enc_name)
                return _ENCODER
            except Exception:
                continue
    except Exception as exc:
        logger.debug("tiktoken encoder unavailable; using calibrated fallback: %s", exc)
    _ENCODER = None
    return None


def count_tokens(text: str | None) -> int:
    """Count exact BPE tokens for ``text`` (with air-gapped deterministic fallback)."""
    raw = str(text or "")
    if not raw:
        return 0
    enc = _get_encoder()
    if enc is not None:
        try:
            return len(enc.encode(raw, disallowed_special=()))
        except Exception:
            pass
    # Calibrated ~4 chars/token fallback when BPE vocab is unavailable offline
    return max(1, math.ceil(len(raw) / 4.0))


def truncate_to_tokens(text: str | None, max_tokens: int, *, suffix: str = "...") -> str:
    """Truncate ``text`` cleanly to at most ``max_tokens`` tokens."""
    raw = str(text or "")
    budget = max(0, int(max_tokens))
    if not raw or budget == 0:
        return ""
    if count_tokens(raw) <= budget:
        return raw

    enc = _get_encoder()
    if enc is not None:
        try:
            tokens = enc.encode(raw, disallowed_special=())
            if len(tokens) <= budget:
                return raw
            suffix_tokens = len(enc.encode(suffix, disallowed_special=())) if suffix else 0
            keep = max(1, budget - suffix_tokens)
            return enc.decode(tokens[:keep]) + (suffix if suffix and budget > suffix_tokens else "")
        except Exception:
            pass

    approx_chars = max(1, budget * 4 - len(suffix))
    return raw[:approx_chars].rstrip() + (suffix if suffix and len(raw) > approx_chars else "")


def resolve_recall_token_budget(*, is_copilot: bool) -> int:
    """Return the exact memory recall token cap for Copilot vs. local/cloud endpoints."""
    return DEFAULT_COPILOT_RECALL_TOKENS if is_copilot else DEFAULT_LOCAL_RECALL_TOKENS


__all__ = [
    "DEFAULT_COPILOT_RECALL_TOKENS",
    "DEFAULT_COPILOT_TOOL_TOKENS",
    "DEFAULT_DIRECTLINE_FOLD_TOKENS",
    "DEFAULT_LOCAL_RECALL_TOKENS",
    "DEFAULT_LOCAL_TOOL_TOKENS",
    "count_tokens",
    "resolve_recall_token_budget",
    "truncate_to_tokens",
]
