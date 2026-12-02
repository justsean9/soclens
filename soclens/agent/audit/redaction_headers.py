"""HTTP Authorization, Bearer, and multi-parameter header secret redaction scanners."""

from __future__ import annotations

from functools import lru_cache

from .redaction_quotes import (
    _advance_in_ranges,
    _build_pem_end_index,
    _find_closing_quote_ex,
    _find_prev_unquoted_key_start,
    _LineQuoteTracker,
    _next_kv_sep,
    _resolve_encl_end,
    _scan_kv_value_end,
)
from .types import (
    _AUTH_HEADER_KEYS,
    _AUTH_KV_PREFIX_RE,
    _AUTH_KV_QUOTED_RE,
    _AUTH_MORE_PARAMS_KV_RE,
    _AUTH_MULTI_SCHEME_RE,
    _AUTH_REDACTED_KV_RE,
    _AUTH_SINGLE_SCHEME_RE,
    _AUTH_SINGLE_TOKEN_SCHEME_SET,
    _AUTH_UNKNOWN_SCHEME_RE,
    _BEARER_PLAIN_RUN_RE,
    _BEARER_SCHEME_START_RE,
    _COMMA_SEP_RE,
    _ENV_VAR_BRACED_AT_START_RE,
    _HEADER_KEY_SEP_RE,
    _HTTP_AUTH_PARAM_KEYS,
    _IDENT_FULL_RE,
    _KV_SEP_AHEAD_RE,
    _MULTIPARAM_SPACE_OPTIONAL_AUTH_KEYS,
    _NON_AUTH_LOG_KEYS,
    _NON_AUTH_SPACE_LOG_KEYS,
    _NON_SECRET_METADATA_KEYS,
    _QUOTED_START_RE,
    _REDACTED_PLACEHOLDER_RE,
    _SPACE_EQ_RE,
    _UNAMBIGUOUS_HTTP_AUTH_PARAM_KEYS,
    _is_env_var_reference,
    _is_redacted_placeholder,
    _is_sensitive_key,
)


@lru_cache(maxsize=1024)
def _is_non_auth_separator_key(key_low: str) -> bool:
    return (
        key_low in _NON_AUTH_LOG_KEYS
        or key_low in _NON_SECRET_METADATA_KEYS
        or _is_sensitive_key(key_low)
    )


@lru_cache(maxsize=1024)
def _is_non_auth_space_separator_key(key_low: str) -> bool:
    return _is_non_auth_separator_key(key_low) or key_low in _NON_AUTH_SPACE_LOG_KEYS


@lru_cache(maxsize=1024)
def _is_auth_param_key(key_low: str) -> bool:
    if (
        key_low in _NON_AUTH_LOG_KEYS
        or key_low in _NON_SECRET_METADATA_KEYS
        or _is_sensitive_key(key_low)
    ):
        return False
    if key_low in _HTTP_AUTH_PARAM_KEYS:
        return True
    if key_low.startswith(("auth_", "auth-")):
        return True
    return key_low.endswith(
        (
            "_sig",
            "-sig",
            "_mac",
            "-mac",
            "_key",
            "-key",
            "_auth",
            "-auth",
            "_nonce",
            "-nonce",
            "_signature",
            "-signature",
        )
    )


def _has_comma_auth_param(
    text: str,
    first_kv_key: str,
    after_kv: int,
    *,
    quote_tracker: _LineQuoteTracker,
    pem_index: tuple[dict[str, list[int]], list[int]],
    allow_oauth_params: bool = False,
) -> bool:
    n = len(text)
    has_auth_param = _is_auth_param_key(first_kv_key) or (
        allow_oauth_params and first_kv_key.startswith("oauth_")
    )
    cur = after_kv
    snap = quote_tracker.snapshot()
    try:
        for step_idx in range(32):
            while cur < n and text[cur] in (" ", "\t"):
                cur += 1
            if cur >= n or text[cur] in "\r\n}];":
                return False
            q_chk = _QUOTED_START_RE.match(text, cur)
            if q_chk is not None:
                q_bs = q_chk.group(1)
                q_ch = q_chk.group(2)
                quote_tracker.advance_to(q_chk.start())
                if quote_tracker.is_closing_quote(len(q_bs), q_ch, q_chk.start()):
                    return False
                close_idx, _ = _find_closing_quote_ex(
                    text, q_chk.end(), len(q_bs), q_ch, json_field=False, pem_index=pem_index
                )
                if close_idx is None:
                    return False
                val_end = close_idx + len(q_bs) + 1
            else:
                sv_end = _scan_kv_value_end(text, cur, multi_param=True)
                if sv_end is None:
                    return False
                val_end = sv_end
            if step_idx > 0 and has_auth_param:
                return True
            more_m = _AUTH_MORE_PARAMS_KV_RE.match(text, val_end)
            if more_m is None:
                if (comma_m := _COMMA_SEP_RE.match(text, val_end)) is not None:
                    cur = comma_m.end()
                    continue
                return step_idx > 0 and has_auth_param
            next_k = more_m.group(1).lower()
            is_oauth_k = allow_oauth_params and next_k.startswith("oauth_")
            if _is_sensitive_key(next_k) and not is_oauth_k and not has_auth_param:
                return False
            if is_oauth_k or _is_auth_param_key(next_k):
                has_auth_param = True
            cur = more_m.end()
        return has_auth_param
    finally:
        quote_tracker.restore(snap)


def _has_space_auth_params(
    text: str,
    first_kv_key: str,
    after_kv: int,
    *,
    quote_tracker: _LineQuoteTracker,
    pem_index: tuple[dict[str, list[int]], list[int]],
) -> bool:
    if _is_non_auth_space_separator_key(first_kv_key):
        return False
    n = len(text)
    snap = quote_tracker.snapshot()
    try:
        while after_kv < n and text[after_kv] in (" ", "\t"):
            after_kv += 1
        if after_kv >= n or text[after_kv] in "\r\n}];":
            return False
        q_chk = _QUOTED_START_RE.match(text, after_kv)
        if q_chk is not None:
            q_bs = q_chk.group(1)
            q_ch = q_chk.group(2)
            quote_tracker.advance_to(q_chk.start())
            if quote_tracker.is_closing_quote(len(q_bs), q_ch, q_chk.start()):
                return False
            close_idx, _ = _find_closing_quote_ex(
                text, q_chk.end(), len(q_bs), q_ch, json_field=False, pem_index=pem_index
            )
            if close_idx is None:
                return False
            val_end = close_idx + len(q_bs) + 1
        else:
            sv_end = _scan_kv_value_end(text, after_kv, multi_param=False)
            if sv_end is None:
                return False
            val_end = sv_end

        cur = val_end
        ws_start = cur
        while cur < n and text[cur] in (" ", "\t"):
            cur += 1
        if cur == ws_start or cur >= n or text[cur] in "\r\n}];,":
            return False
        kv2 = _AUTH_KV_PREFIX_RE.match(text, cur)
        if kv2 is None or kv2.group(2) == ":":
            return False
        next_k = kv2.group(1).lower()
        if _is_non_auth_space_separator_key(next_k) or _is_sensitive_key(next_k):
            return False
        return True
    finally:
        quote_tracker.restore(snap)


def _has_multiparam_space_auth_ahead(
    text: str,
    after_kv: int,
    *,
    quote_tracker: _LineQuoteTracker | None,
    pem_index: tuple[dict[str, list[int]], list[int]] | None,
) -> int | None:
    n = len(text)
    cur = after_kv
    snap = quote_tracker.snapshot() if quote_tracker is not None else None
    try:
        for _ in range(32):
            while cur < n and text[cur] in (" ", "\t"):
                cur += 1
            if cur >= n or text[cur] in "\r\n}];":
                return None
            q_chk = _QUOTED_START_RE.match(text, cur)
            if q_chk is not None:
                q_bs = q_chk.group(1)
                q_ch = q_chk.group(2)
                if quote_tracker is not None:
                    quote_tracker.advance_to(q_chk.start())
                    if quote_tracker.is_closing_quote(len(q_bs), q_ch, q_chk.start()):
                        return None
                if pem_index is None:
                    pem_index = (
                        _build_pem_end_index(text) if "-----END " in text else ({}, [])
                    )
                close_idx, _ = _find_closing_quote_ex(
                    text, q_chk.end(), len(q_bs), q_ch, json_field=False, pem_index=pem_index
                )
                if close_idx is None:
                    return None
                val_end = close_idx + len(q_bs) + 1
            else:
                mv_end = _scan_kv_value_end(text, cur, multi_param=True)
                if mv_end is None:
                    return None
                val_end = mv_end

            cur = val_end
            ws_start = cur
            while cur < n and text[cur] in (" ", "\t"):
                cur += 1
            if cur >= n or text[cur] in "\r\n}];":
                return None
            has_comma = False
            if text[cur] == ",":
                has_comma = True
                cur += 1
                while cur < n and text[cur] in (" ", "\t"):
                    cur += 1
                if cur >= n or text[cur] in "\r\n}];":
                    return None
            elif cur == ws_start:
                return None

            next_kv = _AUTH_KV_PREFIX_RE.match(text, cur)
            if next_kv is None or next_kv.group(2) == ":":
                return None
            next_k = next_kv.group(1).lower()
            if next_k in _UNAMBIGUOUS_HTTP_AUTH_PARAM_KEYS:
                return next_kv.start()
            if next_k in _NON_SECRET_METADATA_KEYS or _is_sensitive_key(next_k):
                return None
            if not has_comma:
                if next_k in _NON_AUTH_LOG_KEYS:
                    return None
                if (
                    next_k in _NON_AUTH_SPACE_LOG_KEYS
                    and next_k not in _MULTIPARAM_SPACE_OPTIONAL_AUTH_KEYS
                ):
                    return None
            cur = next_kv.end()
        return None
    finally:
        if quote_tracker is not None and snap is not None:
            quote_tracker.restore(snap)


def _scan_auth_more_params_end(
    text: str,
    first_end: int,
    *,
    allow_unquoted_space_token: bool,
    pem_index: tuple[dict[str, list[int]], list[int]] | None,
    quote_tracker: _LineQuoteTracker | None = None,
    multi_param: bool = False,
) -> int | None:
    n = len(text)
    last_end = first_end
    cur = first_end
    found_more = False
    confirmed_until = -1

    while cur < n:
        iter_snap = quote_tracker.snapshot() if quote_tracker is not None else None
        ws_start = cur
        while cur < n and text[cur] in (" ", "\t"):
            cur += 1
        if cur >= n or text[cur] in "\r\n}];":
            break

        has_comma = False
        if text[cur] == ",":
            has_comma = True
            cur += 1
            while cur < n and text[cur] in (" ", "\t"):
                cur += 1
            if cur >= n or text[cur] in "\r\n}];":
                break
        elif cur == ws_start:
            break

        kv_m = _AUTH_KV_PREFIX_RE.match(text, cur)
        if kv_m is not None:
            kv_key = kv_m.group(1).lower()
            kv_sep = kv_m.group(2)
            if kv_sep == ":":
                break
            if not has_comma and _is_non_auth_space_separator_key(kv_key):
                if not (multi_param and kv_key in _MULTIPARAM_SPACE_OPTIONAL_AUTH_KEYS):
                    break
                if cur >= confirmed_until:
                    conf_pos = _has_multiparam_space_auth_ahead(
                        text,
                        kv_m.end(),
                        quote_tracker=quote_tracker,
                        pem_index=pem_index,
                    )
                    if conf_pos is None:
                        break
                    confirmed_until = conf_pos
            if not multi_param and has_comma and kv_key in _NON_AUTH_LOG_KEYS:
                break
            after_kv = kv_m.end()
            while after_kv < n and text[after_kv] in (" ", "\t"):
                after_kv += 1
            if after_kv >= n or text[after_kv] in "\r\n}];":
                last_end = after_kv
                found_more = True
                cur = after_kv
                continue
            q_m = _QUOTED_START_RE.match(text, after_kv)
            if q_m is not None:
                q_bs = q_m.group(1)
                q_ch = q_m.group(2)
                is_close = False
                if quote_tracker is not None:
                    quote_tracker.advance_to(q_m.start())
                    is_close = quote_tracker.is_closing_quote(len(q_bs), q_ch, q_m.start())
                if not is_close:
                    if pem_index is None:
                        pem_index = (
                            _build_pem_end_index(text) if "-----END " in text else ({}, [])
                        )
                    close_idx, unclosed_end = _find_closing_quote_ex(
                        text, q_m.end(), len(q_bs), q_ch, json_field=False, pem_index=pem_index
                    )
                    param_end = (
                        close_idx + len(q_bs) + 1
                        if close_idx is not None
                        else max(q_m.end(), unclosed_end)
                    )
                else:
                    if quote_tracker is not None and iter_snap is not None:
                        quote_tracker.restore(iter_snap)
                    break
            else:
                sv_end = _scan_kv_value_end(text, after_kv, multi_param=multi_param)
                param_end = sv_end if sv_end is not None else after_kv
            last_end = param_end
            found_more = True
            cur = param_end
            continue

        if not has_comma and not allow_unquoted_space_token:
            break

        q_m = _QUOTED_START_RE.match(text, cur)
        if q_m is not None:
            q_bs = q_m.group(1)
            q_ch = q_m.group(2)
            if quote_tracker is not None:
                quote_tracker.advance_to(q_m.start())
                if quote_tracker.is_closing_quote(len(q_bs), q_ch, q_m.start()):
                    if iter_snap is not None:
                        quote_tracker.restore(iter_snap)
                    break
            if pem_index is None:
                pem_index = _build_pem_end_index(text) if "-----END " in text else ({}, [])
            close_idx, unclosed_end = _find_closing_quote_ex(
                text, q_m.end(), len(q_bs), q_ch, json_field=False, pem_index=pem_index
            )
            param_end = (
                close_idx + len(q_bs) + 1
                if close_idx is not None
                else max(q_m.end(), unclosed_end)
            )
            last_end = param_end
            found_more = True
            cur = param_end
            continue

        sv_end = _scan_kv_value_end(text, cur, multi_param=multi_param)
        if sv_end is None:
            break
        last_end = sv_end
        found_more = True
        cur = sv_end

    return last_end if found_more else None

def _redact_header_kvs(
    text: str,
    *,
    preserve_env_var_refs: bool = False,
    _scan_ranges: list[tuple[int, int]] | None = None,
    _edits_out: list[tuple[int, int, int]] | None = None,
) -> str:
    parts: list[str] = []
    pos = 0
    scan_pos = 0
    n = len(text)
    range_idx = 0
    if _scan_ranges is not None:
        has_colon = any(text.find(":", rs, re_) != -1 for rs, re_ in _scan_ranges)
        has_eq = any(text.find("=", rs, re_) != -1 for rs, re_ in _scan_ranges)
    else:
        has_colon = ":" in text if n > 4096 else True
        has_eq = "=" in text if n > 4096 else True
    pem_index: tuple[dict[str, list[int]], list[int]] | None = None
    quote_tracker: _LineQuoteTracker | None = None
    while scan_pos < n:
        if _scan_ranges is not None:
            scan_pos, range_idx = _advance_in_ranges(scan_pos, _scan_ranges, range_idx)
            if scan_pos == -1:
                break
        if n > 4096:
            match = None
            while scan_pos < n:
                if _scan_ranges is not None:
                    scan_pos, range_idx = _advance_in_ranges(scan_pos, _scan_ranges, range_idx)
                    if scan_pos == -1:
                        scan_pos = n
                        break
                    range_end = _scan_ranges[range_idx][1]
                else:
                    range_end = n
                sep_idx = _next_kv_sep(
                    text, scan_pos, range_end, has_colon=has_colon, has_eq=has_eq
                )
                if sep_idx == -1:
                    scan_pos = range_end
                    continue
                cand_start = _find_prev_unquoted_key_start(text, sep_idx, scan_pos, ws_chars=" \t")
                if cand_start is None:
                    scan_pos = sep_idx + 1
                    continue
                match = _HEADER_KEY_SEP_RE.match(text, cand_start)
                if match is not None:
                    break
                scan_pos = sep_idx + 1
            if match is None:
                break
        else:
            range_end = _scan_ranges[range_idx][1] if _scan_ranges is not None else n
            match = _HEADER_KEY_SEP_RE.search(text, scan_pos, range_end)
            if match is None:
                scan_pos = range_end
                continue
        cli_prefix = match.group(1)
        key = match.group(2)
        if not _is_sensitive_key(key):
            scan_pos = match.end()
            continue

        val_start = match.end()
        if val_start >= n or text[val_start] in "\r\n":
            scan_pos = val_start
            continue

        q_m = _QUOTED_START_RE.match(text, val_start)
        if q_m is not None:
            q_bs = q_m.group(1)
            q_ch = q_m.group(2)
            if quote_tracker is None:
                quote_tracker = _LineQuoteTracker(text)
            quote_tracker.advance_to(q_m.start())
            if quote_tracker.is_closing_quote(len(q_bs), q_ch, q_m.start()):
                scan_pos = val_start
                continue
            if pem_index is None:
                pem_index = _build_pem_end_index(text) if "-----END " in text else ({}, [])
            close_idx, unclosed_end = _find_closing_quote_ex(
                text, q_m.end(), len(q_bs), q_ch, json_field=False, pem_index=pem_index
            )
            skip_end = (
                close_idx + len(q_bs) + 1 if close_idx is not None else max(q_m.end(), unclosed_end)
            )
            scan_pos = skip_end
            continue

        sep = match.group(3)
        sep_out = ": " if sep == ":" else "="
        key_low = key.strip().lower()

        multi_m = _AUTH_MULTI_SCHEME_RE.match(text, val_start)
        if multi_m is not None:
            scheme_text = multi_m.group(0)
            after_scheme = multi_m.end()
            if after_scheme >= n or text[after_scheme] in "\r\n":
                scan_pos = after_scheme
                continue
            if quote_tracker is None:
                quote_tracker = _LineQuoteTracker(text)
            quote_tracker.advance_to(match.start())
            encl = quote_tracker.innermost_open_ex()
            multi_snap = quote_tracker.snapshot()
            skip_multi = False
            q_m = _QUOTED_START_RE.match(text, after_scheme)
            if q_m is not None:
                quote_tracker.advance_to(q_m.start())
                if quote_tracker.is_closing_quote(len(q_m.group(1)), q_m.group(2), q_m.start()):
                    if key_low in _AUTH_HEADER_KEYS:
                        parts.append(text[pos:after_scheme])
                        pos = scan_pos = after_scheme
                        continue
                    quote_tracker.restore(multi_snap)
                    skip_multi = True
            if not skip_multi and key_low not in _AUTH_HEADER_KEYS:
                if (kv_p := _AUTH_KV_PREFIX_RE.match(text, after_scheme)) is not None:
                    kv_key = kv_p.group(1).lower()
                    if kv_p.group(2) == ":":
                        quote_tracker.restore(multi_snap)
                        skip_multi = True
                    elif (
                        kv_key not in _HTTP_AUTH_PARAM_KEYS
                        and _is_non_auth_space_separator_key(kv_key)
                    ):
                        if pem_index is None:
                            pem_index = (
                                _build_pem_end_index(text) if "-----END " in text else ({}, [])
                            )
                        if not _has_comma_auth_param(
                            text,
                            kv_key,
                            kv_p.end(),
                            quote_tracker=quote_tracker,
                            pem_index=pem_index,
                        ):
                            quote_tracker.restore(multi_snap)
                            skip_multi = True
            if not skip_multi:
                if q_m is not None:
                    if pem_index is None:
                        pem_index = _build_pem_end_index(text) if "-----END " in text else ({}, [])
                    q_bs = q_m.group(1)
                    q_ch = q_m.group(2)
                    q = f"{q_bs}{q_ch}"
                    close_idx, unclosed_end = _find_closing_quote_ex(
                        text, q_m.end(), len(q_bs), q_ch, json_field=False, pem_index=pem_index
                    )
                    if close_idx is not None:
                        close_end = close_idx + len(q_bs) + 1
                        more_end = _scan_auth_more_params_end(
                            text,
                            close_end,
                            allow_unquoted_space_token=True,
                            pem_index=pem_index,
                            quote_tracker=quote_tracker,
                            multi_param=True,
                        )
                        if more_end is None:
                            encl_end, pem_index = _resolve_encl_end(
                                text, after_scheme, close_end, encl, pem_index
                            )
                            if encl_end < close_end:
                                end_pos = encl_end
                                if (
                                    end_pos > q_m.end()
                                    and end_pos < n
                                    and text[end_pos] == "\n"
                                    and text[end_pos - 1] == "\r"
                                ):
                                    end_pos -= 1
                                quote_tracker.restore(multi_snap)
                                quote_tracker.advance_to(end_pos)
                                val = text[q_m.end() : end_pos]
                                if not val or _is_redacted_placeholder(val):
                                    parts.append(text[pos:end_pos])
                                    pos = scan_pos = end_pos
                                    continue
                                repl = f"{cli_prefix}{key}{sep_out}{scheme_text}{q}<REDACTED>"
                                parts.append(text[pos : match.start()])
                                parts.append(repl)
                                if _edits_out is not None:
                                    _edits_out.append((match.start(), end_pos, len(repl)))
                                pos = scan_pos = end_pos
                                continue
                            val = text[q_m.end() : close_idx]
                            if not val or _is_redacted_placeholder(val):
                                parts.append(text[pos:close_end])
                                pos = scan_pos = close_end
                                continue
                            repl = f"{cli_prefix}{key}{sep_out}{scheme_text}{q}<REDACTED>{q}"
                            parts.append(text[pos : match.start()])
                            parts.append(repl)
                            if _edits_out is not None:
                                _edits_out.append((match.start(), close_end, len(repl)))
                            pos = scan_pos = close_end
                            continue
                        end_pos = more_end
                    else:
                        end_pos = max(q_m.end(), unclosed_end)
                else:
                    first_end: int
                    if (
                        kv_p := _AUTH_KV_PREFIX_RE.match(text, after_scheme)
                    ) is not None and kv_p.group(2) == "=":
                        after_kv = kv_p.end()
                        while after_kv < n and text[after_kv] in (" ", "\t"):
                            after_kv += 1
                        if after_kv >= n or text[after_kv] in "\r\n}];":
                            first_end = after_kv
                        elif (q_kv := _QUOTED_START_RE.match(text, after_kv)) is not None:
                            quote_tracker.advance_to(q_kv.start())
                            if quote_tracker.is_closing_quote(
                                len(q_kv.group(1)), q_kv.group(2), q_kv.start()
                            ):
                                quote_tracker.restore(multi_snap)
                                first_end = after_scheme
                            else:
                                if pem_index is None:
                                    pem_index = (
                                        _build_pem_end_index(text)
                                        if "-----END " in text
                                        else ({}, [])
                                    )
                                c_idx, u_end = _find_closing_quote_ex(
                                    text,
                                    q_kv.end(),
                                    len(q_kv.group(1)),
                                    q_kv.group(2),
                                    json_field=False,
                                    pem_index=pem_index,
                                )
                                first_end = (
                                    c_idx + len(q_kv.group(1)) + 1
                                    if c_idx is not None
                                    else max(q_kv.end(), u_end)
                                )
                        else:
                            mv_end = _scan_kv_value_end(text, after_kv, multi_param=True)
                            first_end = mv_end if mv_end is not None else after_kv
                    else:
                        mv_end = _scan_kv_value_end(text, after_scheme, multi_param=True)
                        first_end = mv_end if mv_end is not None else after_scheme

                    if first_end <= after_scheme:
                        end_pos = after_scheme
                    else:
                        more_end = _scan_auth_more_params_end(
                            text,
                            first_end,
                            allow_unquoted_space_token=True,
                            pem_index=pem_index,
                            quote_tracker=quote_tracker,
                            multi_param=True,
                        )
                        end_pos = more_end if more_end is not None else first_end

                encl_end, pem_index = _resolve_encl_end(
                    text, after_scheme, end_pos, encl, pem_index
                )
                if encl_end < end_pos:
                    end_pos = encl_end
                    quote_tracker.restore(multi_snap)
                    quote_tracker.advance_to(end_pos)
                if (
                    end_pos > after_scheme
                    and end_pos < n
                    and text[end_pos] == "\n"
                    and text[end_pos - 1] == "\r"
                ):
                    end_pos -= 1
                if end_pos <= after_scheme:
                    quote_tracker.restore(multi_snap)
                    quote_tracker.advance_to(after_scheme)
                    parts.append(text[pos:after_scheme])
                    pos = scan_pos = after_scheme
                    continue
                if _REDACTED_PLACEHOLDER_RE.fullmatch(text[after_scheme:end_pos]) is not None:
                    parts.append(text[pos:end_pos])
                    pos = scan_pos = end_pos
                    continue
                repl = f"{cli_prefix}{key}{sep_out}{scheme_text}<REDACTED>"
                parts.append(text[pos : match.start()])
                parts.append(repl)
                if _edits_out is not None:
                    _edits_out.append((match.start(), end_pos, len(repl)))
                pos = scan_pos = end_pos
                continue

        is_oauth_comma_multiparam = False
        single_m = _AUTH_SINGLE_SCHEME_RE.match(text, val_start)
        if single_m is not None:
            after_s = single_m.end()
            if (kv_p := _AUTH_KV_PREFIX_RE.match(text, after_s)) is not None:
                kv_key = kv_p.group(1).lower()
                kv_sep = kv_p.group(2)
                if kv_sep == ":" or kv_key in _NON_AUTH_LOG_KEYS or (
                    (sep == "=" or key_low not in _AUTH_HEADER_KEYS)
                    and _is_non_auth_space_separator_key(kv_key)
                ):
                    if kv_sep != ":" and single_m.group(1).strip().lower() == "oauth":
                        if quote_tracker is None:
                            quote_tracker = _LineQuoteTracker(text)
                        quote_tracker.advance_to(match.start())
                        if pem_index is None:
                            pem_index = (
                                _build_pem_end_index(text) if "-----END " in text else ({}, [])
                            )
                        if _has_comma_auth_param(
                            text,
                            kv_key,
                            kv_p.end(),
                            quote_tracker=quote_tracker,
                            pem_index=pem_index,
                            allow_oauth_params=True,
                        ):
                            is_oauth_comma_multiparam = True
                        else:
                            single_m = None
                    else:
                        single_m = None

        is_unknown_comma_multiparam = False
        unknown_m = (
            _AUTH_UNKNOWN_SCHEME_RE.match(text, val_start)
            if (single_m is None and sep == ":" and key_low in _AUTH_HEADER_KEYS)
            else None
        )
        if unknown_m is not None:
            after_unk = unknown_m.end()
            if after_unk >= n or text[after_unk] in "\r\n,}]":
                unknown_m = None
            else:
                if quote_tracker is None:
                    quote_tracker = _LineQuoteTracker(text)
                quote_tracker.advance_to(match.start())
                unk_snap = quote_tracker.snapshot()
                if (q_chk := _QUOTED_START_RE.match(text, after_unk)) is not None:
                    quote_tracker.advance_to(q_chk.start())
                    is_unk_close = quote_tracker.is_closing_quote(
                        len(q_chk.group(1)), q_chk.group(2), q_chk.start()
                    )
                    quote_tracker.restore(unk_snap)
                    if is_unk_close:
                        unknown_m = None
                elif (kv_p := _AUTH_KV_PREFIX_RE.match(text, after_unk)) is not None:
                    kv_key = kv_p.group(1).lower()
                    if kv_p.group(2) == ":" or _is_sensitive_key(kv_key):
                        unknown_m = None
                    elif kv_key not in _HTTP_AUTH_PARAM_KEYS:
                        if pem_index is None:
                            pem_index = (
                                _build_pem_end_index(text) if "-----END " in text else ({}, [])
                            )
                        if _has_comma_auth_param(
                            text,
                            kv_key,
                            kv_p.end(),
                            quote_tracker=quote_tracker,
                            pem_index=pem_index,
                        ):
                            is_unknown_comma_multiparam = True
                        elif not _has_space_auth_params(
                            text,
                            kv_key,
                            kv_p.end(),
                            quote_tracker=quote_tracker,
                            pem_index=pem_index,
                        ):
                            unknown_m = None
                    else:
                        if pem_index is None:
                            pem_index = (
                                _build_pem_end_index(text) if "-----END " in text else ({}, [])
                            )
                        if _has_comma_auth_param(
                            text,
                            kv_key,
                            kv_p.end(),
                            quote_tracker=quote_tracker,
                            pem_index=pem_index,
                        ):
                            is_unknown_comma_multiparam = True

        is_unknown_scheme = single_m is None and unknown_m is not None
        scheme_m = single_m if single_m is not None else unknown_m
        if scheme_m is not None and (
            key_low in _AUTH_HEADER_KEYS
            or scheme_m.group(1).strip().lower() in _AUTH_SINGLE_TOKEN_SCHEME_SET
        ):
            scheme_low = scheme_m.group(1).strip().lower()
            scheme_text = scheme_m.group(0)
            after_scheme = scheme_m.end()
            if after_scheme >= n or text[after_scheme] in "\r\n":
                parts.append(text[pos:after_scheme])
                pos = scan_pos = after_scheme
                continue
            if quote_tracker is None:
                quote_tracker = _LineQuoteTracker(text)
            quote_tracker.advance_to(match.start())
            scheme_encl = quote_tracker.innermost_open_ex()
            scheme_snap = quote_tracker.snapshot()
            is_multi_scheme = (
                is_unknown_comma_multiparam
                or is_oauth_comma_multiparam
                or scheme_low == "oauth"
            )
            if (q_m := _QUOTED_START_RE.match(text, after_scheme)) is not None:
                q_bs = q_m.group(1)
                q_ch = q_m.group(2)
                quote_tracker.advance_to(q_m.start())
                if quote_tracker.is_closing_quote(len(q_bs), q_ch, q_m.start()):
                    parts.append(text[pos:after_scheme])
                    pos = scan_pos = after_scheme
                    continue
                if pem_index is None:
                    pem_index = _build_pem_end_index(text) if "-----END " in text else ({}, [])
                q = f"{q_bs}{q_ch}"
                close_idx, unclosed_end = _find_closing_quote_ex(
                    text, q_m.end(), len(q_bs), q_ch, json_field=False, pem_index=pem_index
                )
                if close_idx is None:
                    end_idx = max(q_m.end(), unclosed_end)
                    encl_end, pem_index = _resolve_encl_end(
                        text, after_scheme, end_idx, scheme_encl, pem_index
                    )
                    if encl_end < end_idx:
                        end_idx = encl_end
                        quote_tracker.restore(scheme_snap)
                        quote_tracker.advance_to(end_idx)
                    if (
                        end_idx > q_m.end()
                        and end_idx < n
                        and text[end_idx] == "\n"
                        and text[end_idx - 1] == "\r"
                    ):
                        end_idx -= 1
                    val = text[q_m.end() : end_idx]
                    if not val or _is_redacted_placeholder(val):
                        parts.append(text[pos:end_idx])
                        pos = scan_pos = end_idx
                        continue
                    repl = f"{cli_prefix}{key}{sep_out}{scheme_text}{q}<REDACTED>"
                    parts.append(text[pos : match.start()])
                    parts.append(repl)
                    if _edits_out is not None:
                        _edits_out.append((match.start(), end_idx, len(repl)))
                    pos = scan_pos = end_idx
                    continue
                close_end = close_idx + len(q_bs) + 1
                if (key_low in _AUTH_HEADER_KEYS and sep == ":") or (
                    scheme_low == "oauth"
                    and _AUTH_MORE_PARAMS_KV_RE.match(text, close_end) is not None
                ):
                    more_end = _scan_auth_more_params_end(
                        text,
                        close_end,
                        allow_unquoted_space_token=is_unknown_scheme,
                        pem_index=pem_index,
                        quote_tracker=quote_tracker,
                        multi_param=is_multi_scheme,
                    )
                    if more_end is not None:
                        end_pos = more_end
                        encl_end, pem_index = _resolve_encl_end(
                            text, after_scheme, end_pos, scheme_encl, pem_index
                        )
                        if encl_end < end_pos:
                            end_pos = encl_end
                            quote_tracker.restore(scheme_snap)
                            quote_tracker.advance_to(end_pos)
                        if (
                            end_pos > after_scheme
                            and end_pos < n
                            and text[end_pos] == "\n"
                            and text[end_pos - 1] == "\r"
                        ):
                            end_pos -= 1
                        if end_pos <= after_scheme:
                            quote_tracker.restore(scheme_snap)
                            quote_tracker.advance_to(after_scheme)
                            parts.append(text[pos:after_scheme])
                            pos = scan_pos = after_scheme
                            continue
                        repl = f"{cli_prefix}{key}{sep_out}{scheme_text}<REDACTED>"
                        parts.append(text[pos : match.start()])
                        parts.append(repl)
                        if _edits_out is not None:
                            _edits_out.append((match.start(), end_pos, len(repl)))
                        pos = scan_pos = end_pos
                        continue
                encl_end, pem_index = _resolve_encl_end(
                    text, after_scheme, close_end, scheme_encl, pem_index
                )
                if encl_end < close_end:
                    end_idx = encl_end
                    if (
                        end_idx > q_m.end()
                        and end_idx < n
                        and text[end_idx] == "\n"
                        and text[end_idx - 1] == "\r"
                    ):
                        end_idx -= 1
                    quote_tracker.restore(scheme_snap)
                    quote_tracker.advance_to(end_idx)
                    val = text[q_m.end() : end_idx]
                    if not val or _is_redacted_placeholder(val):
                        parts.append(text[pos:end_idx])
                        pos = scan_pos = end_idx
                        continue
                    repl = f"{cli_prefix}{key}{sep_out}{scheme_text}{q}<REDACTED>"
                    parts.append(text[pos : match.start()])
                    parts.append(repl)
                    if _edits_out is not None:
                        _edits_out.append((match.start(), end_idx, len(repl)))
                    pos = scan_pos = end_idx
                    continue
                val = text[q_m.end() : close_idx]
                if not val or _is_redacted_placeholder(val):
                    parts.append(text[pos:close_end])
                    pos = scan_pos = close_end
                    continue
                repl = f"{cli_prefix}{key}{sep_out}{scheme_text}{q}<REDACTED>{q}"
                parts.append(text[pos : match.start()])
                parts.append(repl)
                if _edits_out is not None:
                    _edits_out.append((match.start(), close_end, len(repl)))
                pos = scan_pos = close_end
                continue

            if (kv_m := _AUTH_KV_QUOTED_RE.match(text, after_scheme)) is not None:
                kv_prefix = kv_m.group(1)
                q_bs = kv_m.group(2)
                q_ch = kv_m.group(3)
                quote_tracker.advance_to(kv_m.start(2))
                if quote_tracker.is_closing_quote(len(q_bs), q_ch, kv_m.start(2)):
                    parts.append(text[pos : kv_m.start(2)])
                    pos = scan_pos = kv_m.start(2)
                    continue
                if pem_index is None:
                    pem_index = _build_pem_end_index(text) if "-----END " in text else ({}, [])
                q = f"{q_bs}{q_ch}"
                close_idx, unclosed_end = _find_closing_quote_ex(
                    text, kv_m.end(), len(q_bs), q_ch, json_field=False, pem_index=pem_index
                )
                if close_idx is None:
                    end_idx = max(kv_m.end(), unclosed_end)
                    encl_end, pem_index = _resolve_encl_end(
                        text, after_scheme, end_idx, scheme_encl, pem_index
                    )
                    if encl_end < end_idx:
                        end_idx = encl_end
                        quote_tracker.restore(scheme_snap)
                        quote_tracker.advance_to(end_idx)
                    if (
                        end_idx > kv_m.end()
                        and end_idx < n
                        and text[end_idx] == "\n"
                        and text[end_idx - 1] == "\r"
                    ):
                        end_idx -= 1
                    val = text[kv_m.end() : end_idx]
                    if not val or _is_redacted_placeholder(val):
                        parts.append(text[pos:end_idx])
                        pos = scan_pos = end_idx
                        continue
                    repl = f"{cli_prefix}{key}{sep_out}{scheme_text}{kv_prefix}{q}<REDACTED>"
                    parts.append(text[pos : match.start()])
                    parts.append(repl)
                    if _edits_out is not None:
                        _edits_out.append((match.start(), end_idx, len(repl)))
                    pos = scan_pos = end_idx
                    continue
                close_end = close_idx + len(q_bs) + 1
                if (key_low in _AUTH_HEADER_KEYS and sep == ":") or (
                    scheme_low == "oauth"
                    and _AUTH_MORE_PARAMS_KV_RE.match(text, close_end) is not None
                ):
                    more_end = _scan_auth_more_params_end(
                        text,
                        close_end,
                        allow_unquoted_space_token=is_unknown_scheme,
                        pem_index=pem_index,
                        quote_tracker=quote_tracker,
                        multi_param=is_multi_scheme,
                    )
                    if more_end is not None:
                        end_pos = more_end
                        encl_end, pem_index = _resolve_encl_end(
                            text, after_scheme, end_pos, scheme_encl, pem_index
                        )
                        if encl_end < end_pos:
                            end_pos = encl_end
                            quote_tracker.restore(scheme_snap)
                            quote_tracker.advance_to(end_pos)
                        if (
                            end_pos > after_scheme
                            and end_pos < n
                            and text[end_pos] == "\n"
                            and text[end_pos - 1] == "\r"
                        ):
                            end_pos -= 1
                        if end_pos <= after_scheme:
                            quote_tracker.restore(scheme_snap)
                            quote_tracker.advance_to(after_scheme)
                            parts.append(text[pos:after_scheme])
                            pos = scan_pos = after_scheme
                            continue
                        repl = f"{cli_prefix}{key}{sep_out}{scheme_text}<REDACTED>"
                        parts.append(text[pos : match.start()])
                        parts.append(repl)
                        if _edits_out is not None:
                            _edits_out.append((match.start(), end_pos, len(repl)))
                        pos = scan_pos = end_pos
                        continue
                encl_end, pem_index = _resolve_encl_end(
                    text, after_scheme, close_end, scheme_encl, pem_index
                )
                if encl_end < close_end:
                    end_idx = encl_end
                    if (
                        end_idx > kv_m.end()
                        and end_idx < n
                        and text[end_idx] == "\n"
                        and text[end_idx - 1] == "\r"
                    ):
                        end_idx -= 1
                    quote_tracker.restore(scheme_snap)
                    quote_tracker.advance_to(end_idx)
                    val = text[kv_m.end() : end_idx]
                    if not val or _is_redacted_placeholder(val):
                        parts.append(text[pos:end_idx])
                        pos = scan_pos = end_idx
                        continue
                    repl = f"{cli_prefix}{key}{sep_out}{scheme_text}{kv_prefix}{q}<REDACTED>"
                    parts.append(text[pos : match.start()])
                    parts.append(repl)
                    if _edits_out is not None:
                        _edits_out.append((match.start(), end_idx, len(repl)))
                    pos = scan_pos = end_idx
                    continue
                val = text[kv_m.end() : close_idx]
                if not val or _is_redacted_placeholder(val):
                    parts.append(text[pos:close_end])
                    pos = scan_pos = close_end
                    continue
                repl = f"{cli_prefix}{key}{sep_out}{scheme_text}{kv_prefix}{q}<REDACTED>{q}"
                parts.append(text[pos : match.start()])
                parts.append(repl)
                if _edits_out is not None:
                    _edits_out.append((match.start(), close_end, len(repl)))
                pos = scan_pos = close_end
                continue

            if preserve_env_var_refs and (
                braced_m := _ENV_VAR_BRACED_AT_START_RE.match(text, after_scheme)
            ) is not None:
                parts.append(text[pos : braced_m.end()])
                pos = scan_pos = braced_m.end()
                continue
            sv_end = _scan_kv_value_end(text, after_scheme, multi_param=False)
            if sv_end is None:
                parts.append(text[pos:after_scheme])
                pos = scan_pos = after_scheme
                continue
            if (key_low in _AUTH_HEADER_KEYS and sep == ":") or (
                scheme_low == "oauth"
                and _AUTH_MORE_PARAMS_KV_RE.match(text, sv_end) is not None
            ):
                if pem_index is None:
                    pem_index = _build_pem_end_index(text) if "-----END " in text else ({}, [])
                more_end = _scan_auth_more_params_end(
                    text,
                    sv_end,
                    allow_unquoted_space_token=is_unknown_scheme,
                    pem_index=pem_index,
                    quote_tracker=quote_tracker,
                    multi_param=is_multi_scheme,
                )
                if more_end is not None:
                    end_pos = more_end
                    encl_end, pem_index = _resolve_encl_end(
                        text, after_scheme, end_pos, scheme_encl, pem_index
                    )
                    if encl_end < end_pos:
                        end_pos = encl_end
                        quote_tracker.restore(scheme_snap)
                        quote_tracker.advance_to(end_pos)
                    if (
                        end_pos > after_scheme
                        and end_pos < n
                        and text[end_pos] == "\n"
                        and text[end_pos - 1] == "\r"
                    ):
                        end_pos -= 1
                    if end_pos <= after_scheme:
                        quote_tracker.restore(scheme_snap)
                        quote_tracker.advance_to(after_scheme)
                        parts.append(text[pos:after_scheme])
                        pos = scan_pos = after_scheme
                        continue
                    if _is_redacted_placeholder(text[after_scheme:end_pos]):
                        parts.append(text[pos:end_pos])
                        pos = scan_pos = end_pos
                        continue
                    repl = f"{cli_prefix}{key}{sep_out}{scheme_text}<REDACTED>"
                    parts.append(text[pos : match.start()])
                    parts.append(repl)
                    if _edits_out is not None:
                        _edits_out.append((match.start(), end_pos, len(repl)))
                    pos = scan_pos = end_pos
                    continue
            sv_val = text[after_scheme:sv_end]
            if (
                _is_redacted_placeholder(sv_val)
                or _AUTH_REDACTED_KV_RE.fullmatch(sv_val) is not None
                or (preserve_env_var_refs and _is_env_var_reference(sv_val, allow_trailing_dot=True))
            ):
                parts.append(text[pos:sv_end])
                pos = scan_pos = sv_end
                continue
            repl = f"{cli_prefix}{key}{sep_out}{scheme_text}<REDACTED>"
            parts.append(text[pos : match.start()])
            parts.append(repl)
            if _edits_out is not None:
                _edits_out.append((match.start(), sv_end, len(repl)))
            pos = scan_pos = sv_end
            continue

        if preserve_env_var_refs and (
            braced_m := _ENV_VAR_BRACED_AT_START_RE.match(text, val_start)
        ) is not None:
            parts.append(text[pos : braced_m.end()])
            pos = scan_pos = braced_m.end()
            continue

        sv_end = _scan_kv_value_end(text, val_start, multi_param=False)
        if sv_end is None:
            parts.append(text[pos:val_start])
            pos = scan_pos = val_start
            continue
        sv_raw = text[val_start:sv_end]
        if _is_redacted_placeholder(sv_raw) or (
            preserve_env_var_refs and _is_env_var_reference(sv_raw, allow_trailing_dot=True)
        ):
            parts.append(text[pos:sv_end])
            pos = scan_pos = sv_end
            continue
        repl = f"{cli_prefix}{key}{sep_out}<REDACTED>"
        parts.append(text[pos : match.start()])
        parts.append(repl)
        if _edits_out is not None:
            _edits_out.append((match.start(), sv_end, len(repl)))
        pos = scan_pos = sv_end

    if pos == 0:
        return text
    parts.append(text[pos:])
    return "".join(parts)


def _scan_bearer_unquoted_end(text: str, start: int) -> int | None:
    """Monotonic O(N) scan for an unquoted Bearer/ApiToken value ending."""
    n = len(text)
    cur = start
    brace_depth = 0
    while cur < n:
        m = _BEARER_PLAIN_RUN_RE.match(text, cur)
        if m is not None:
            cur = m.end()
            continue
        ch = text[cur]
        if ch == "<":
            ph_m = _REDACTED_PLACEHOLDER_RE.match(text, cur)
            if ph_m is not None:
                cur = ph_m.end()
                continue
            break
        if ch == "{":
            if (cur > start and text[cur - 1] == "$") or brace_depth > 0:
                brace_depth += 1
                cur += 1
                continue
            break
        if ch == "}":
            if brace_depth > 0:
                brace_depth -= 1
                cur += 1
                continue
            break
        break
    return cur if cur > start else None


def _redact_bearer_schemes(
    text: str,
    *,
    preserve_env_var_refs: bool = False,
    _scan_ranges: list[tuple[int, int]] | None = None,
) -> str:
    parts: list[str] = []
    pos = 0
    scan_pos = 0
    n = len(text)
    range_idx = 0
    pem_index: tuple[dict[str, list[int]], list[int]] | None = None
    quote_tracker: _LineQuoteTracker | None = None
    while scan_pos < n:
        if _scan_ranges is not None:
            scan_pos, range_idx = _advance_in_ranges(scan_pos, _scan_ranges, range_idx)
            if scan_pos == -1:
                break
            range_end = _scan_ranges[range_idx][1]
        else:
            range_end = n
        match = _BEARER_SCHEME_START_RE.search(text, scan_pos, range_end)
        if match is None:
            scan_pos = range_end
            continue
        if match.group(1) is not None:
            parts.append(text[pos : match.end()])
            pos = scan_pos = match.end()
            continue
        val_start = match.end()
        if val_start >= n or text[val_start] in "\r\n":
            parts.append(text[pos:val_start])
            pos = scan_pos = val_start
            continue
        q_m = _QUOTED_START_RE.match(text, val_start)
        if q_m is not None:
            q_bs = q_m.group(1)
            q_ch = q_m.group(2)
            if quote_tracker is None:
                quote_tracker = _LineQuoteTracker(text)
            quote_tracker.advance_to(q_m.start())
            if quote_tracker.is_closing_quote(len(q_bs), q_ch, q_m.start()):
                parts.append(text[pos:val_start])
                pos = scan_pos = val_start
                continue
            q = f"{q_bs}{q_ch}"
            if pem_index is None:
                pem_index = _build_pem_end_index(text) if "-----END " in text else ({}, [])
            close_idx, unclosed_end = _find_closing_quote_ex(
                text, q_m.end(), len(q_bs), q_ch, json_field=False, pem_index=pem_index
            )
            if close_idx is None:
                end_idx = max(q_m.end(), unclosed_end)
                if (
                    end_idx > q_m.end()
                    and end_idx < n
                    and text[end_idx] == "\n"
                    and text[end_idx - 1] == "\r"
                ):
                    end_idx -= 1
                val = text[q_m.end() : end_idx]
                if (
                    not val
                    or _is_redacted_placeholder(val)
                    or (preserve_env_var_refs and _is_env_var_reference(val))
                ):
                    parts.append(text[pos:end_idx])
                    pos = scan_pos = end_idx
                    continue
                parts.append(text[pos : match.start()])
                parts.append(f"{match.group(2)} {q}<REDACTED>")
                pos = scan_pos = end_idx
                continue
            close_end = close_idx + len(q_bs) + 1
            val = text[q_m.end() : close_idx]
            if (
                not val
                or _is_redacted_placeholder(val)
                or (preserve_env_var_refs and _is_env_var_reference(val))
            ):
                parts.append(text[pos:close_end])
                pos = scan_pos = close_end
                continue
            parts.append(text[pos : match.start()])
            parts.append(f"{match.group(2)} {q}<REDACTED>{q}")
            pos = scan_pos = close_end
            continue

        if (kv_m := _AUTH_KV_QUOTED_RE.match(text, val_start)) is not None:
            if quote_tracker is None:
                quote_tracker = _LineQuoteTracker(text)
            kv_snap = quote_tracker.snapshot()
            quote_tracker.advance_to(match.start())
            encl = quote_tracker.innermost_open_ex()
            kv_prefix = kv_m.group(1)
            q_bs = kv_m.group(2)
            q_ch = kv_m.group(3)
            quote_tracker.advance_to(kv_m.start(2))
            if quote_tracker.is_closing_quote(len(q_bs), q_ch, kv_m.start(2)):
                quote_tracker.restore(kv_snap)
            else:
                if pem_index is None:
                    pem_index = _build_pem_end_index(text) if "-----END " in text else ({}, [])
                q = f"{q_bs}{q_ch}"
                kv_key = kv_prefix.split("=", 1)[0].strip().lower()
                is_non_secret_kv = kv_key in _NON_SECRET_METADATA_KEYS or (
                    not _is_sensitive_key(kv_key)
                    and (kv_key in _NON_AUTH_LOG_KEYS or kv_key in _NON_AUTH_SPACE_LOG_KEYS)
                )
                close_idx, unclosed_end = _find_closing_quote_ex(
                    text, kv_m.end(), len(q_bs), q_ch, json_field=False, pem_index=pem_index
                )
                if close_idx is None:
                    end_idx = max(kv_m.end(), unclosed_end)
                    encl_end, pem_index = _resolve_encl_end(
                        text, val_start, end_idx, encl, pem_index
                    )
                    if encl_end < end_idx:
                        end_idx = encl_end
                        quote_tracker.restore(kv_snap)
                        quote_tracker.advance_to(end_idx)
                    if (
                        end_idx > kv_m.end()
                        and end_idx < n
                        and text[end_idx] == "\n"
                        and text[end_idx - 1] == "\r"
                    ):
                        end_idx -= 1
                    val = text[kv_m.end() : end_idx]
                    if (
                        is_non_secret_kv
                        or not val
                        or _is_redacted_placeholder(val)
                        or (preserve_env_var_refs and _is_env_var_reference(val))
                    ):
                        parts.append(text[pos:end_idx])
                        pos = scan_pos = end_idx
                        continue
                    parts.append(text[pos : match.start()])
                    parts.append(f"{match.group(2)} {kv_prefix}{q}<REDACTED>")
                    pos = scan_pos = end_idx
                    continue
                close_end = close_idx + len(q_bs) + 1
                encl_end, pem_index = _resolve_encl_end(
                    text, val_start, close_end, encl, pem_index
                )
                if encl_end < close_end:
                    end_idx = encl_end
                    if (
                        end_idx > kv_m.end()
                        and end_idx < n
                        and text[end_idx] == "\n"
                        and text[end_idx - 1] == "\r"
                    ):
                        end_idx -= 1
                    quote_tracker.restore(kv_snap)
                    quote_tracker.advance_to(end_idx)
                    val = text[kv_m.end() : end_idx]
                    if (
                        is_non_secret_kv
                        or not val
                        or _is_redacted_placeholder(val)
                        or (preserve_env_var_refs and _is_env_var_reference(val))
                    ):
                        parts.append(text[pos:end_idx])
                        pos = scan_pos = end_idx
                        continue
                    parts.append(text[pos : match.start()])
                    parts.append(f"{match.group(2)} {kv_prefix}{q}<REDACTED>")
                    pos = scan_pos = end_idx
                    continue
                val = text[kv_m.end() : close_idx]
                if (
                    is_non_secret_kv
                    or not val
                    or _is_redacted_placeholder(val)
                    or (preserve_env_var_refs and _is_env_var_reference(val))
                ):
                    parts.append(text[pos:close_end])
                    pos = scan_pos = close_end
                    continue
                parts.append(text[pos : match.start()])
                parts.append(f"{match.group(2)} {kv_prefix}{q}<REDACTED>{q}")
                pos = scan_pos = close_end
                continue

        val_end = _scan_bearer_unquoted_end(text, val_start)
        if val_end is None:
            parts.append(text[pos:val_start])
            pos = scan_pos = val_start
            continue
        val = text[val_start:val_end]
        if _is_redacted_placeholder(val) or (
            preserve_env_var_refs and _is_env_var_reference(val, allow_trailing_dot=True)
        ):
            parts.append(text[pos:val_end])
            pos = scan_pos = val_end
            continue
        if (
            val.lower() in _NON_SECRET_METADATA_KEYS
            and _KV_SEP_AHEAD_RE.match(text, val_end) is not None
        ):
            parts.append(text[pos:val_end])
            pos = scan_pos = val_end
            continue
        if (
            _IDENT_FULL_RE.fullmatch(val) is not None
            and (sp_eq := _SPACE_EQ_RE.match(text, val_end)) is not None
        ):
            val_low = val.lower()
            if val_low in _NON_AUTH_LOG_KEYS or val_low in _NON_AUTH_SPACE_LOG_KEYS:
                parts.append(text[pos:val_end])
                pos = scan_pos = val_end
                continue
            rhs_end = _scan_bearer_unquoted_end(text, sp_eq.end())
            if rhs_end is not None:
                rhs = text[sp_eq.end() : rhs_end]
                if _is_redacted_placeholder(rhs):
                    parts.append(text[pos:rhs_end])
                    pos = scan_pos = rhs_end
                    continue
                rhs_has_ph = (
                    "<REDACTED" in rhs and _REDACTED_PLACEHOLDER_RE.search(rhs) is not None
                )
                if rhs_has_ph or len(rhs) >= 6 or len(val) >= 6:
                    parts.append(text[pos : match.start()])
                    parts.append(f"{match.group(2)} <REDACTED>")
                    pos = scan_pos = rhs_end
                    continue
                parts.append(text[pos:rhs_end])
                pos = scan_pos = rhs_end
                continue
        if (kv_p := _AUTH_KV_PREFIX_RE.match(val)) is not None and kv_p.group(2) == "=":
            k_low = kv_p.group(1).lower()
            if k_low in _NON_SECRET_METADATA_KEYS or (
                not _is_sensitive_key(k_low)
                and (k_low in _NON_AUTH_LOG_KEYS or k_low in _NON_AUTH_SPACE_LOG_KEYS)
            ):
                parts.append(text[pos:val_end])
                pos = scan_pos = val_end
                continue
            if _AUTH_REDACTED_KV_RE.fullmatch(val) is not None:
                parts.append(text[pos:val_end])
                pos = scan_pos = val_end
                continue
        has_placeholder = "<REDACTED" in val and _REDACTED_PLACEHOLDER_RE.search(val) is not None
        if has_placeholder or len(val) >= 6:
            parts.append(text[pos : match.start()])
            parts.append(f"{match.group(2)} <REDACTED>")
            pos = scan_pos = val_end
            continue
        parts.append(text[pos:val_end])
        pos = scan_pos = val_end
    if pos == 0:
        return text
    parts.append(text[pos:])
    return "".join(parts)
