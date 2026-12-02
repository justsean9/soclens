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


def _redact_cookie_field_value(
    raw_v: Any,
    *,
    next_depth: int,
    preserve_env_var_refs: bool,
    _post_str: Callable[[str], str] | None,
    _cookie_keys: frozenset[str] | None,
) -> Any:
    if isinstance(raw_v, str):
        return "<REDACTED>" if (raw_v and raw_v != "<REDACTED>") else raw_v
    if isinstance(raw_v, (bytes, bytearray)):
        return "<REDACTED>" if raw_v else raw_v
    if isinstance(raw_v, list):
        changed = False
        out_list: list[Any] = []
        for item in raw_v:
            if isinstance(item, str) and item and item != "<REDACTED>":
                out_list.append("<REDACTED>")
                changed = True
            else:
                nv = _redact_recursive(
                    item,
                    _depth=next_depth,
                    preserve_env_var_refs=preserve_env_var_refs,
                    _post_str=_post_str,
                    _cookie_keys=_cookie_keys,
                )
                if nv is not item:
                    changed = True
                out_list.append(nv)
        return out_list if changed else raw_v
    if isinstance(raw_v, dict) or (
        not isinstance(raw_v, (str, list, tuple, set, bytes, bytearray, int, float, bool))
        and isinstance(raw_v, Mapping)
    ):
        return _redact_recursive(
            raw_v,
            _depth=next_depth,
            preserve_env_var_refs=preserve_env_var_refs,
            _post_str=_post_str,
            _cookie_keys=_cookie_keys,
        )
    return raw_v


def _redact_recursive(
    value: Any,
    *,
    _depth: int = 0,
    preserve_env_var_refs: bool = False,
    _post_str: Callable[[str], str] | None = None,
    _cookie_keys: frozenset[str] | None = None,
) -> Any:
    if _depth >= _MAX_REDACT_DEPTH:
        return "<REDACTED_MAX_DEPTH>"

    t = type(value)
    if value is None or t is bool or t is int or t is float:
        return value

    if t is str:
        out = _redact_string(value, preserve_env_var_refs=preserve_env_var_refs)
        if _post_str is not None:
            out = _post_str(out)
        return value if out == value else out

    if t is dict or (
        not isinstance(value, (list, tuple, set, bytes, bytearray, str, int, float, bool))
        and isinstance(value, Mapping)
    ):
        next_depth = _depth + 1
        changed = t is not dict
        redacted: dict[str, Any] | None = {} if changed else None
        items_list = list(value.items()) if changed else None
        iter_source = items_list if items_list is not None else value.items()

        for idx, (raw_k, raw_v) in enumerate(iter_source):
            key_str = raw_k if type(raw_k) is str else str(raw_k)
            if key_str is not raw_k:
                changed = True

            if _is_sensitive_key(key_str):
                vt = type(raw_v)
                if raw_v is None or vt is bool:
                    nv = raw_v
                elif vt is str and not raw_v:
                    nv = raw_v
                elif (
                    preserve_env_var_refs
                    and vt is str
                    and _is_env_var_reference(raw_v, allow_auth_scheme=True)
                ):
                    nv = _post_str(raw_v) if _post_str is not None else raw_v
                elif vt is dict or (
                    not isinstance(raw_v, (str, list, tuple, set, bytes, bytearray, int, float, bool))
                    and isinstance(raw_v, Mapping)
                ):
                    nv = _redact_recursive(
                        raw_v,
                        _depth=next_depth,
                        preserve_env_var_refs=preserve_env_var_refs,
                        _post_str=_post_str,
                        _cookie_keys=_cookie_keys,
                    )
                else:
                    nv = "<REDACTED>"
            elif _cookie_keys is not None and key_str.strip().lower() in _cookie_keys:
                nv = _redact_cookie_field_value(
                    raw_v,
                    next_depth=next_depth,
                    preserve_env_var_refs=preserve_env_var_refs,
                    _post_str=_post_str,
                    _cookie_keys=_cookie_keys,
                )
            else:
                vt = type(raw_v)
                if raw_v is None or vt is bool or vt is int or vt is float:
                    nv = raw_v if next_depth < _MAX_REDACT_DEPTH else "<REDACTED_MAX_DEPTH>"
                elif vt is str and next_depth < _MAX_REDACT_DEPTH:
                    out = _redact_string(raw_v, preserve_env_var_refs=preserve_env_var_refs)
                    if _post_str is not None:
                        out = _post_str(out)
                    nv = raw_v if out == raw_v else out
                else:
                    nv = _redact_recursive(
                        raw_v,
                        _depth=next_depth,
                        preserve_env_var_refs=preserve_env_var_refs,
                        _post_str=_post_str,
                        _cookie_keys=_cookie_keys,
                    )

            if not changed and nv is not raw_v:
                changed = True
                redacted = {}
                for prev_i, (pk, pv) in enumerate(value.items()):
                    if prev_i >= idx:
                        break
                    redacted[pk if type(pk) is str else str(pk)] = pv
            if redacted is not None:
                redacted[key_str] = nv

        return redacted if redacted is not None else value

    if isinstance(value, list):
        next_depth = _depth + 1
        if next_depth >= _MAX_REDACT_DEPTH:
            return ["<REDACTED_MAX_DEPTH>" for _ in value]
        changed_list = False
        out_list: list[Any] | None = None
        for idx, item in enumerate(value):
            it_type = type(item)
            if item is None or it_type is bool or it_type is int or it_type is float:
                nv = item
            elif it_type is str:
                out = _redact_string(item, preserve_env_var_refs=preserve_env_var_refs)
                if _post_str is not None:
                    out = _post_str(out)
                nv = item if out == item else out
            else:
                nv = _redact_recursive(
                    item,
                    _depth=next_depth,
                    preserve_env_var_refs=preserve_env_var_refs,
                    _post_str=_post_str,
                    _cookie_keys=_cookie_keys,
                )
            if not changed_list and nv is not item:
                changed_list = True
                out_list = list(value[:idx])
            if out_list is not None:
                out_list.append(nv)
        return out_list if out_list is not None else value

    if isinstance(value, str):
        out = _redact_string(value, preserve_env_var_refs=preserve_env_var_refs)
        if _post_str is not None:
            out = _post_str(out)
        return value if out == value else out

    if isinstance(value, (bool, int, float)):
        return value

    if isinstance(value, tuple):
        next_depth = _depth + 1
        out_items = [
            _redact_recursive(
                item,
                _depth=next_depth,
                preserve_env_var_refs=preserve_env_var_refs,
                _post_str=_post_str,
                _cookie_keys=_cookie_keys,
            )
            for item in value
        ]
        return tuple(out_items) if any(a is not b for a, b in zip(out_items, value, strict=False)) else value

    if isinstance(value, set):
        return [
            _redact_recursive(
                item,
                _depth=_depth + 1,
                preserve_env_var_refs=preserve_env_var_refs,
                _post_str=_post_str,
                _cookie_keys=_cookie_keys,
            )
            for item in sorted(value, key=str)
        ]

    out = _redact_string(str(value), preserve_env_var_refs=preserve_env_var_refs)
    return _post_str(out) if _post_str is not None else out


def redact_sensitive_data(
    value: Any,
    *,
    preserve_env_var_refs: bool = False,
    _cookie_keys: frozenset[str] | None = None,
) -> Any:
    """Recursively redact Bearer tokens, API keys, secrets, JWTs, and passwords."""
    return _redact_recursive(
        value,
        _depth=0,
        preserve_env_var_refs=preserve_env_var_refs,
        _cookie_keys=_cookie_keys,
    )
