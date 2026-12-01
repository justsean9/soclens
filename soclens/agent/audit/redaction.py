"""Recursive structured data and string secret redaction entrypoints."""

from __future__ import annotations

from collections.abc import (
    Callable,
    Mapping,
)
from typing import Any

from .redaction_ascii import (
    _find_triggered_slices,
    _redact_string_ascii,
)
from .redaction_quotes import _shift_ranges
from .redaction_unicode import _redact_unicode_obfuscated_tokens
from .types import (
    _MAX_REDACT_DEPTH,
    _is_env_var_reference,
    _is_sensitive_key,
)


def _redact_string(text: str, *, preserve_env_var_refs: bool = False) -> str:
    if not text:
        return text
    if len(text) <= 4096:
        if not text.isascii():
            text = _redact_unicode_obfuscated_tokens(
                text, preserve_env_var_refs=preserve_env_var_refs
            )
        return _redact_string_ascii(text, preserve_env_var_refs=preserve_env_var_refs)

    ranges, any_kv, any_bearer, any_lit = _find_triggered_slices(text)
    if not ranges:
        return text

    out = text
    if not out.isascii():
        stage1_edits: list[tuple[int, int, int]] = []
        out = _redact_unicode_obfuscated_tokens(
            out,
            preserve_env_var_refs=preserve_env_var_refs,
            _ranges=ranges,
            _edits_out=stage1_edits,
        )
        if out is not text:
            if len(out) <= 4096:
                return _redact_string_ascii(
                    out, preserve_env_var_refs=preserve_env_var_refs
                )
            if stage1_edits:
                shifted_ranges = _shift_ranges(ranges, stage1_edits, len(out))
                if shifted_ranges is not None:
                    ranges = shifted_ranges
            if not ranges:
                return out

    return _redact_string_ascii(
        out,
        preserve_env_var_refs=preserve_env_var_refs,
        _ranges=ranges,
        _any_kv=any_kv,
        _any_bearer=any_bearer,
        _any_lit=any_lit,
    )


def _redact_recursive(
    value: Any,
    *,
    _depth: int = 0,
    preserve_env_var_refs: bool = False,
    _post_str: Callable[[str], str] | None = None,
) -> Any:
    if _depth >= _MAX_REDACT_DEPTH:
        return "<REDACTED_MAX_DEPTH>"

    t = type(value)
    if value is None or t is bool or t is int or t is float:
        return value

    if t is str:
        out = _redact_string(value, preserve_env_var_refs=preserve_env_var_refs)
        return _post_str(out) if _post_str is not None else out

    if t is dict or (
        not isinstance(value, (list, tuple, set, bytes, bytearray, str, int, float, bool))
        and isinstance(value, Mapping)
    ):
        redacted: dict[str, Any] = {}
        next_depth = _depth + 1
        for raw_k, raw_v in value.items():
            key_str = raw_k if type(raw_k) is str else str(raw_k)
            if _is_sensitive_key(key_str):
                vt = type(raw_v)
                if raw_v is None or vt is bool:
                    redacted[key_str] = raw_v
                elif vt is str and not raw_v:
                    redacted[key_str] = raw_v
                elif (
                    preserve_env_var_refs
                    and vt is str
                    and _is_env_var_reference(raw_v, allow_auth_scheme=True)
                ):
                    redacted[key_str] = _post_str(raw_v) if _post_str is not None else raw_v
                elif vt is dict or (
                    not isinstance(raw_v, (str, list, tuple, set, bytes, bytearray, int, float, bool))
                    and isinstance(raw_v, Mapping)
                ):
                    redacted[key_str] = _redact_recursive(
                        raw_v,
                        _depth=next_depth,
                        preserve_env_var_refs=preserve_env_var_refs,
                        _post_str=_post_str,
                    )
                else:
                    redacted[key_str] = "<REDACTED>"
            else:
                vt = type(raw_v)
                if raw_v is None or vt is bool or vt is int or vt is float:
                    redacted[key_str] = raw_v if next_depth < _MAX_REDACT_DEPTH else "<REDACTED_MAX_DEPTH>"
                elif vt is str and next_depth < _MAX_REDACT_DEPTH:
                    out = _redact_string(raw_v, preserve_env_var_refs=preserve_env_var_refs)
                    redacted[key_str] = _post_str(out) if _post_str is not None else out
                else:
                    redacted[key_str] = _redact_recursive(
                        raw_v,
                        _depth=next_depth,
                        preserve_env_var_refs=preserve_env_var_refs,
                        _post_str=_post_str,
                    )
        return redacted

    if isinstance(value, list):
        next_depth = _depth + 1
        if next_depth >= _MAX_REDACT_DEPTH:
            return ["<REDACTED_MAX_DEPTH>" for _ in value]
        return [
            item
            if (item is None or type(item) in (bool, int, float))
            else (
                (_post_str(s) if _post_str is not None else s)
                if (
                    type(item) is str
                    and (s := _redact_string(item, preserve_env_var_refs=preserve_env_var_refs))
                    is not None
                )
                else _redact_recursive(
                    item,
                    _depth=next_depth,
                    preserve_env_var_refs=preserve_env_var_refs,
                    _post_str=_post_str,
                )
            )
            for item in value
        ]

    if isinstance(value, str):
        out = _redact_string(value, preserve_env_var_refs=preserve_env_var_refs)
        return _post_str(out) if _post_str is not None else out

    if isinstance(value, (bool, int, float)):
        return value

    if isinstance(value, tuple):
        return tuple(
            _redact_recursive(
                item,
                _depth=_depth + 1,
                preserve_env_var_refs=preserve_env_var_refs,
                _post_str=_post_str,
            )
            for item in value
        )

    if isinstance(value, set):
        return [
            _redact_recursive(
                item,
                _depth=_depth + 1,
                preserve_env_var_refs=preserve_env_var_refs,
                _post_str=_post_str,
            )
            for item in sorted(value, key=str)
        ]

    out = _redact_string(str(value), preserve_env_var_refs=preserve_env_var_refs)
    return _post_str(out) if _post_str is not None else out


def redact_sensitive_data(value: Any, *, preserve_env_var_refs: bool = False) -> Any:
    """Recursively redact Bearer tokens, API keys, secrets, JWTs, and passwords."""
    return _redact_recursive(value, _depth=0, preserve_env_var_refs=preserve_env_var_refs)
