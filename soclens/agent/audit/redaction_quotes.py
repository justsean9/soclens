"""JSON, PEM block, quoted-assignment, and URL query secret redaction scanners."""

from __future__ import annotations

import bisect
import string

from .types import (
    _BS_RUN_RE,
    _CLOSING_TAG_RE,
    _KV_NEXT_KEY_RE,
    _KV_SEMI_STOP_RE,
    _KV_STOP_SCAN_RE,
    _QUOTE_NO_NL_RE,
    _QUOTE_SPECIAL_RE,
    _QUOTED_ASSIGNMENT_START_RE,
    _QUOTED_FIELD_START_RE,
    _QUOTED_START_RE,
    _REDACTED_PLACEHOLDER_RE,
    _URL_QUERY_KEY_RE,
    _URL_QUERY_SCAN_RE,
    _is_env_var_reference,
    _is_redacted_placeholder,
    _is_sensitive_key,
    _is_sensitive_url_param,
)


def _closing_quote_step(backslash_count: int) -> int:
    if (backslash_count & (backslash_count + 1)) == 0:
        return 2 * (backslash_count + 1)
    if backslash_count % 2 == 0:
        return 2
    return 0


def _is_valid_json_after_comma(text: str, comma_pos: int) -> bool:
    n = len(text)
    k = comma_pos + 1
    while k < n and text[k] in (" ", "\t", "\r", "\n"):
        k += 1
    if k >= n:
        return True
    ch = text[k]
    if ch in ('"', "'", "\\", "{", "[", "}", "]"):
        return True
    end = -1
    if ch == "-" or ("0" <= ch <= "9"):
        j = k + 1
        while j < n and ("0" <= text[j] <= "9" or text[j] in (".", "-", "+", "e", "E")):
            j += 1
        if j > k + 1 or ch != "-":
            end = j
    elif text.startswith("true", k):
        end = k + 4
    elif text.startswith("false", k):
        end = k + 5
    elif text.startswith("null", k):
        end = k + 4
    if end == -1:
        return False
    while end < n and text[end] in (" ", "\t", "\r", "\n"):
        end += 1
    return end >= n or text[end] in (",", "]", "}")


def _bs2_gt2_matches(text: str, quote_pos: int, *, json_field: bool) -> bool:
    n = len(text)
    after_pos = quote_pos + 1
    if json_field:
        k = after_pos
        while k < n and text[k] in (" ", "\t"):
            k += 1
        if k >= n:
            return True
        if text[k] in "}]\r\n":
            return True
        if text[k] == ",":
            return _is_valid_json_after_comma(text, k)
        return False
    return after_pos >= n or text[after_pos] in " \t\r\n,};])"


def _is_json_val_opener(text: str, quote_start: int) -> bool:
    j = quote_start - 1
    while j >= 0 and text[j] in (" ", "\t", "\r", "\n"):
        j -= 1
    if j < 0:
        return False
    ch = text[j]
    if ch == "[":
        return True
    if ch == ":":
        j -= 1
        while j >= 0 and text[j] in (" ", "\t", "\r", "\n"):
            j -= 1
        return j >= 0 and text[j] in ('"', "'")
    if ch == ",":
        j -= 1
        while j >= 0 and text[j] in (" ", "\t", "\r", "\n"):
            j -= 1
        if j < 0:
            return False
        prev = text[j]
        if prev in ('"', "'", "]", "}"):
            return True
        tok_start: int | None = None
        if "0" <= prev <= "9":
            k = j - 1
            while k >= 0 and (
                "0" <= text[k] <= "9" or text[k] in (".", "-", "+", "e", "E")
            ):
                k -= 1
            if k < 0 or not (text[k].isalnum() or text[k] == "_"):
                tok_start = k
        elif prev == "e":
            if j >= 3 and text[j - 3 : j + 1] == "true" and (
                j == 3 or not (text[j - 4].isalnum() or text[j - 4] == "_")
            ):
                tok_start = j - 4
            elif j >= 4 and text[j - 4 : j + 1] == "false" and (
                j == 4 or not (text[j - 5].isalnum() or text[j - 5] == "_")
            ):
                tok_start = j - 5
        elif prev == "l" and j >= 3 and text[j - 3 : j + 1] == "null" and (
            j == 3 or not (text[j - 4].isalnum() or text[j - 4] == "_")
        ):
            tok_start = j - 4
        if tok_start is None:
            return False
        while tok_start >= 0 and text[tok_start] in (" ", "\t", "\r", "\n"):
            tok_start -= 1
        return tok_start >= 0 and text[tok_start] in (":", "[", ",")
    return False


def _is_valid_multiline_close(
    text: str,
    cand_idx: int,
    close_after: int,
    line_start: int,
    *,
    json_field: bool,
) -> bool:
    n = len(text)
    j = cand_idx - 1
    while j >= line_start and text[j] in (" ", "\t"):
        j -= 1
    if j >= line_start and text[j] in ("=", ":"):
        return False

    if json_field:
        k = close_after
        while k < n and text[k] in (" ", "\t"):
            k += 1
        return k >= n or text[k] in ",}]\r\n"

    return close_after >= n or text[close_after] in " \t\r\n,;})]"


def _build_pem_end_index(text: str) -> tuple[dict[str, list[int]], list[int]]:
    end_index: dict[str, list[int]] = {}
    pos = 0
    while (end_idx := text.find("-----END ", pos)) != -1:
        label_start = end_idx + 9
        header_end = text.find("-----", label_start)
        if header_end == -1:
            break
        label = text[label_start:header_end]
        if "\n" in label or "\r" in label:
            pos = end_idx + 9
            continue
        end_index.setdefault(label, []).append(end_idx)
        pos = header_end + 5

    begin_positions: list[int] = []
    if end_index:
        pos = 0
        while (begin_idx := text.find("-----BEGIN ", pos)) != -1:
            begin_positions.append(begin_idx)
            pos = begin_idx + 11
    return end_index, begin_positions


def _extract_pem_header(
    text: str, start: int, first_nl: int, n: int
) -> tuple[bool, str | None, int]:
    line1 = text[start:first_nl]
    begin_rel = line1.find("-----BEGIN ")
    if begin_rel != -1:
        begin_abs = start + begin_rel
    elif not line1.strip(" \t\r"):
        j = first_nl + 1
        while j < n and text[j] in (" ", "\t", "\r", "\n"):
            j += 1
        if text.startswith("-----BEGIN ", j):
            begin_abs = j
        else:
            return False, None, start
    else:
        return False, None, start

    label_start = begin_abs + 11
    header_end = text.find("-----", label_start)
    if (
        header_end == -1
        or "\n" in text[label_start:header_end]
        or "\r" in text[label_start:header_end]
    ):
        return True, None, label_start
    return True, text[label_start:header_end], header_end + 5


def _find_closing_quote_ex(
    text: str,
    start: int,
    backslash_count: int,
    quote_char: str,
    *,
    json_field: bool,
    pem_index: tuple[dict[str, list[int]], list[int]] | None = None,
    max_end: int | None = None,
) -> tuple[int | None, int]:
    """Return ``(close_idx, unclosed_end)`` for a quoted value starting at ``start``."""
    n = len(text)
    scan_end = n if max_end is None else min(n, max_end)
    if start >= scan_end:
        return None, scan_end
    step = _closing_quote_step(backslash_count)
    fast_i = start
    first_nl: int | None = None
    if backslash_count == 0:
        while fast_i < scan_end:
            q_pos = text.find(quote_char, fast_i, scan_end)
            bs_limit = q_pos if q_pos != -1 else scan_end
            bs_pos = text.find("\\", fast_i, bs_limit)
            seg_end = bs_pos if bs_pos != -1 else bs_limit
            nl_pos = text.find("\n", fast_i, seg_end)
            if nl_pos != -1:
                first_nl = nl_pos
                break
            if bs_pos != -1:
                if bs_pos + 1 >= scan_end:
                    return None, scan_end
                if text[bs_pos + 1] == "\n":
                    first_nl = bs_pos + 1
                    break
                fast_i = bs_pos + 2
                continue
            if q_pos != -1:
                return q_pos, q_pos
            return None, scan_end
        else:
            return None, scan_end
    else:
        while fast_i < scan_end:
            bs_pos = text.find("\\", fast_i, scan_end)
            seg_end = bs_pos if bs_pos != -1 else scan_end
            nl_pos = text.find("\n", fast_i, seg_end)
            if nl_pos != -1:
                first_nl = nl_pos
                break
            if bs_pos == -1:
                return None, scan_end
            bs = 1
            while bs_pos + bs < n and text[bs_pos + bs] == "\\":
                bs += 1
            if bs_pos + bs < n and text[bs_pos + bs] == quote_char:
                is_match = False
                if step and bs >= backslash_count and (bs - backslash_count) % step == 0:
                    if backslash_count == 2 and bs > 2 and (bs - 2) % 4 == 0:
                        is_match = _bs2_gt2_matches(text, bs_pos + bs, json_field=json_field)
                    else:
                        is_match = True
                elif not step and bs == backslash_count:
                    is_match = True
                if is_match:
                    cand_idx = bs_pos + bs - backslash_count
                    if cand_idx >= scan_end:
                        return None, scan_end
                    return cand_idx, cand_idx
                fast_i = bs_pos + bs + 1
                continue
            fast_i = bs_pos + bs
        else:
            return None, scan_end

    line1_end = scan_end if first_nl is None else first_nl

    is_pem = False
    end_marker = -1
    if first_nl is not None:
        is_pem, pem_label, search_from = _extract_pem_header(text, start, first_nl, n)
        if not is_pem and _is_redacted_placeholder(text[start:first_nl].rstrip("\r")):
            return None, first_nl
        if is_pem and pem_label is not None:
            if pem_index is not None:
                end_map, begin_positions = pem_index
                positions = end_map.get(pem_label)
                if positions:
                    pos_i = bisect.bisect_left(positions, search_from)
                    if pos_i < len(positions):
                        cand_end = positions[pos_i]
                        b_i = bisect.bisect_left(begin_positions, search_from)
                        if b_i < len(begin_positions) and begin_positions[b_i] < cand_end:
                            end_marker = -1
                        else:
                            end_marker = cand_end
            else:
                cand_end = text.find(f"-----END {pem_label}-----", search_from)
                if cand_end != -1:
                    next_begin = text.find("-----BEGIN ", search_from, cand_end)
                    end_marker = -1 if next_begin != -1 else cand_end

    i = start
    line_start = start
    limit = line1_end
    in_multiline = False

    while True:
        while i < limit:
            if backslash_count == 0:
                q_pos = text.find(quote_char, i, limit)
                bs_limit = q_pos if q_pos != -1 else limit
                bs_pos = text.find("\\", i, bs_limit)
                if q_pos == -1 and bs_pos == -1:
                    i = limit
                    break
                if bs_pos != -1:
                    if bs_pos + 1 >= scan_end:
                        i = scan_end
                        break
                    if not in_multiline and bs_pos + 1 == line1_end:
                        i = bs_pos + 2
                        break
                    i = bs_pos + 2
                    continue
                cand_idx = q_pos
                if in_multiline:
                    nl_before = text.rfind("\n", line_start, cand_idx)
                    if nl_before != -1:
                        line_start = nl_before + 1
                close_after = cand_idx + 1
                if in_multiline:
                    if is_pem:
                        if end_marker != -1:
                            if cand_idx >= end_marker:
                                return cand_idx, cand_idx
                            i = cand_idx + 1
                            continue
                        if not _is_valid_multiline_close(
                            text, cand_idx, close_after, line_start, json_field=json_field
                        ):
                            unclosed = (
                                max(start, line_start - 1) if line_start > start else first_nl
                            )
                            return None, unclosed if unclosed is not None else scan_end
                        return cand_idx, cand_idx
                    if _is_valid_multiline_close(
                        text, cand_idx, close_after, line_start, json_field=json_field
                    ):
                        return cand_idx, cand_idx
                    return None, first_nl if first_nl is not None else scan_end
                return cand_idx, cand_idx

            bs_pos = text.find("\\", i, limit)
            if bs_pos == -1:
                i = limit
                break
            if in_multiline:
                nl_before = text.rfind("\n", line_start, bs_pos)
                if nl_before != -1:
                    line_start = nl_before + 1
            i = bs_pos
            bs = 0
            while i + bs < n and text[i + bs] == "\\":
                bs += 1
            if i + bs < n and text[i + bs] == quote_char:
                is_match = False
                if step and bs >= backslash_count and (bs - backslash_count) % step == 0:
                    if backslash_count == 2 and bs > 2 and (bs - 2) % 4 == 0:
                        is_match = _bs2_gt2_matches(text, i + bs, json_field=json_field)
                    else:
                        is_match = True
                elif not step and bs == backslash_count:
                    is_match = True

                if is_match:
                    cand_idx = i + bs - backslash_count
                    if cand_idx >= scan_end:
                        return None, first_nl if (first_nl is not None and not is_pem) else scan_end
                    close_after = i + bs + 1
                    if in_multiline:
                        if is_pem:
                            if end_marker != -1:
                                if cand_idx >= end_marker:
                                    return cand_idx, cand_idx
                                i += bs + 1
                                continue
                            if not _is_valid_multiline_close(
                                text, cand_idx, close_after, line_start, json_field=json_field
                            ):
                                unclosed = (
                                    max(start, line_start - 1)
                                    if line_start > start
                                    else first_nl
                                )
                                return None, unclosed if unclosed is not None else scan_end
                            return cand_idx, cand_idx
                        if _is_valid_multiline_close(
                            text, cand_idx, close_after, line_start, json_field=json_field
                        ):
                            return cand_idx, cand_idx
                        return None, first_nl if first_nl is not None else scan_end
                    return cand_idx, cand_idx
                i += bs + 1
                continue
            i += bs
            continue

        if in_multiline or first_nl is None:
            break
        in_multiline = True
        if i <= first_nl:
            i = first_nl + 1
        line_start = first_nl + 1
        limit = scan_end

    if first_nl is None or is_pem:
        return None, scan_end
    return None, first_nl


def _find_closing_quote(
    text: str, start: int, backslash_count: int, quote_char: str
) -> int | None:
    """Return the index where the matching closing quote delimiter begins, or ``None``."""
    close_idx, _ = _find_closing_quote_ex(
        text, start, backslash_count, quote_char, json_field=False
    )
    return close_idx


_ASCII_KEY_CHARS: frozenset[str] = frozenset(string.ascii_letters + string.digits + "_-")


def _find_prev_colon_key_start(text: str, colon_idx: int, min_pos: int) -> int | None:
    j = colon_idx - 1
    while j >= min_pos and text[j].isspace():
        j -= 1
    if j < min_pos:
        return None
    q_ch = text[j]
    if q_ch not in ('"', "'"):
        return None
    k = j - 1
    bs_end = k
    while k >= min_pos and text[k] == "\\":
        k -= 1
    close_bs = bs_end - k
    key_end = k
    while k >= min_pos and text[k] in _ASCII_KEY_CHARS:
        k -= 1
    if k == key_end or k < min_pos or text[k] != q_ch:
        return None
    k -= 1
    open_bs_end = k
    while k >= min_pos and text[k] == "\\":
        k -= 1
    if (open_bs_end - k) != close_bs:
        return None
    return k + 1


def _next_kv_sep(
    text: str,
    start: int,
    end: int | None = None,
    *,
    has_colon: bool = True,
    has_eq: bool = True,
) -> int:
    stop = len(text) if end is None else end
    if not has_colon:
        return text.find("=", start, stop) if has_eq else -1
    c_idx = text.find(":", start, stop)
    if not has_eq:
        return c_idx
    if c_idx == -1:
        return text.find("=", start, stop)
    e_idx = text.find("=", start, c_idx)
    return e_idx if e_idx != -1 else c_idx


def _advance_in_ranges(
    scan_pos: int, ranges: list[tuple[int, int]] | None, range_idx: int
) -> tuple[int, int]:
    if ranges is None:
        return scan_pos, range_idx
    n_ranges = len(ranges)
    while range_idx < n_ranges and scan_pos >= ranges[range_idx][1]:
        range_idx += 1
    if range_idx >= n_ranges:
        return -1, range_idx
    if scan_pos < ranges[range_idx][0]:
        scan_pos = ranges[range_idx][0]
    return scan_pos, range_idx


def _shift_ranges(
    ranges: list[tuple[int, int]] | None,
    edits: list[tuple[int, int, int]],
    new_len: int,
) -> list[tuple[int, int]] | None:
    if ranges is None or not edits:
        return ranges
    out: list[tuple[int, int]] = []
    delta = 0
    ei = 0
    ne = len(edits)
    for rs, re_ in ranges:
        while ei < ne and edits[ei][1] <= rs:
            es, ee, rlen = edits[ei]
            delta += rlen - (ee - es)
            ei += 1
        if ei < ne and edits[ei][0] < rs:
            es, ee, rlen = edits[ei]
            new_rs = es + delta + rlen
            if ee >= re_:
                continue
            cur_delta = delta + rlen - (ee - es)
            j = ei + 1
        else:
            new_rs = rs + delta
            cur_delta = delta
            j = ei
        while j < ne and edits[j][0] < re_:
            es, ee, rlen = edits[j]
            if ee > re_:
                new_re = es + cur_delta + rlen
                if new_rs > new_re:
                    new_rs = new_re
                break
            cur_delta += rlen - (ee - es)
            j += 1
        else:
            new_re = re_ + cur_delta
        new_rs = max(0, min(new_len, new_rs))
        new_re = max(new_rs, min(new_len, new_re))
        if out and new_rs <= out[-1][1]:
            if new_re > out[-1][1]:
                out[-1] = (out[-1][0], new_re)
        elif new_rs < new_re:
            out.append((new_rs, new_re))
    return out


def _find_prev_unquoted_key_start(
    text: str, sep_idx: int, min_pos: int, *, ws_chars: str | None
) -> int | None:
    j = sep_idx - 1
    if ws_chars is None:
        while j >= min_pos and text[j].isspace():
            j -= 1
    else:
        while j >= min_pos and text[j] in ws_chars:
            j -= 1
    if j < min_pos:
        return None
    if text[j] not in _ASCII_KEY_CHARS:
        return None
    k = j - 1
    while k >= min_pos and text[k] in _ASCII_KEY_CHARS:
        k -= 1
    return k + 1


def _redact_quoted_fields(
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
    pem_index: tuple[dict[str, list[int]], list[int]] | None = None
    while scan_pos < n:
        if _scan_ranges is not None:
            scan_pos, range_idx = _advance_in_ranges(scan_pos, _scan_ranges, range_idx)
            if scan_pos == -1:
                break
            range_end = _scan_ranges[range_idx][1]
        else:
            range_end = n
        if n > 4096:
            colon_idx = text.find(":", scan_pos, range_end)
            if colon_idx == -1:
                scan_pos = range_end
                continue
            cand_start = _find_prev_colon_key_start(text, colon_idx, scan_pos)
            if cand_start is None:
                scan_pos = colon_idx + 1
                continue
            match = _QUOTED_FIELD_START_RE.match(text, cand_start)
            if match is None:
                scan_pos = colon_idx + 1
                continue
        else:
            match = _QUOTED_FIELD_START_RE.search(text, scan_pos, range_end)
            if match is None:
                scan_pos = range_end
                continue
        key = match.group(3)
        if not _is_sensitive_key(key):
            scan_pos = match.end()
            continue

        if pem_index is None:
            pem_index = _build_pem_end_index(text) if "-----END " in text else ({}, [])

        q2_backslashes = match.group(4)
        q2_char = match.group(5)
        close_idx, unclosed_end = _find_closing_quote_ex(
            text,
            match.end(),
            len(q2_backslashes),
            q2_char,
            json_field=True,
            pem_index=pem_index,
        )
        q1 = f"{match.group(1)}{match.group(2)}"
        q2 = f"{q2_backslashes}{q2_char}"

        if close_idx is None:
            end_idx = max(match.end(), unclosed_end)
            if (
                end_idx > match.end()
                and end_idx < n
                and text[end_idx] == "\n"
                and text[end_idx - 1] == "\r"
            ):
                end_idx -= 1
            val = text[match.end() : end_idx]
            if (
                not val
                or _is_redacted_placeholder(val)
                or (preserve_env_var_refs and _is_env_var_reference(val, allow_auth_scheme=True))
            ):
                scan_pos = end_idx
                continue
            repl = f"{q1}{key}{q1}: {q2}<REDACTED>"
            parts.append(text[pos : match.start()])
            parts.append(repl)
            if _edits_out is not None:
                _edits_out.append((match.start(), end_idx, len(repl)))
            pos = end_idx
            scan_pos = end_idx
            continue

        close_end = close_idx + len(q2_backslashes) + 1
        val = text[match.end() : close_idx]
        if (
            not val
            or _is_redacted_placeholder(val)
            or (preserve_env_var_refs and _is_env_var_reference(val, allow_auth_scheme=True))
        ):
            scan_pos = close_end
            continue

        repl = f"{q1}{key}{q1}: {q2}<REDACTED>{q2}"
        parts.append(text[pos : match.start()])
        parts.append(repl)
        if _edits_out is not None:
            _edits_out.append((match.start(), close_end, len(repl)))
        pos = close_end
        scan_pos = close_end

    if pos == 0:
        return text
    parts.append(text[pos:])
    return "".join(parts)


def _redact_quoted_assignments(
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
    while scan_pos < n:
        if _scan_ranges is not None:
            scan_pos, range_idx = _advance_in_ranges(scan_pos, _scan_ranges, range_idx)
            if scan_pos == -1:
                break
            range_end = _scan_ranges[range_idx][1]
        else:
            range_end = n
        if n > 4096:
            sep_idx = _next_kv_sep(
                text, scan_pos, range_end, has_colon=has_colon, has_eq=has_eq
            )
            if sep_idx == -1:
                scan_pos = range_end
                continue
            cand_start = _find_prev_unquoted_key_start(
                text, sep_idx, scan_pos, ws_chars=None
            )
            if cand_start is None:
                scan_pos = sep_idx + 1
                continue
            match = _QUOTED_ASSIGNMENT_START_RE.match(text, cand_start)
            if match is None:
                scan_pos = sep_idx + 1
                continue
        else:
            match = _QUOTED_ASSIGNMENT_START_RE.search(text, scan_pos, range_end)
            if match is None:
                scan_pos = range_end
                continue
        cli_prefix = match.group(1)
        key = match.group(2)
        if not _is_sensitive_key(key):
            scan_pos = match.end()
            continue

        if pem_index is None:
            pem_index = _build_pem_end_index(text) if "-----END " in text else ({}, [])

        sep = match.group(3)
        sep_out = ": " if sep == ":" else "="
        q_backslashes = match.group(4)
        q_char = match.group(5)
        q = f"{q_backslashes}{q_char}"
        close_idx, unclosed_end = _find_closing_quote_ex(
            text,
            match.end(),
            len(q_backslashes),
            q_char,
            json_field=False,
            pem_index=pem_index,
        )

        if close_idx is None:
            end_idx = max(match.end(), unclosed_end)
            if (
                end_idx > match.end()
                and end_idx < n
                and text[end_idx] == "\n"
                and text[end_idx - 1] == "\r"
            ):
                end_idx -= 1
            val = text[match.end() : end_idx]
            if (
                not val
                or _is_redacted_placeholder(val)
                or (preserve_env_var_refs and _is_env_var_reference(val, allow_auth_scheme=True))
            ):
                scan_pos = end_idx
                continue
            repl = f"{cli_prefix}{key}{sep_out}{q}<REDACTED>"
            parts.append(text[pos : match.start()])
            parts.append(repl)
            if _edits_out is not None:
                _edits_out.append((match.start(), end_idx, len(repl)))
            pos = end_idx
            scan_pos = end_idx
            continue

        close_end = close_idx + len(q_backslashes) + 1
        val = text[match.end() : close_idx]
        if (
            not val
            or _is_redacted_placeholder(val)
            or (preserve_env_var_refs and _is_env_var_reference(val, allow_auth_scheme=True))
        ):
            scan_pos = close_end
            continue

        repl = f"{cli_prefix}{key}{sep_out}{q}<REDACTED>{q}"
        parts.append(text[pos : match.start()])
        parts.append(repl)
        if _edits_out is not None:
            _edits_out.append((match.start(), close_end, len(repl)))
        pos = close_end
        scan_pos = close_end

    if pos == 0:
        return text
    parts.append(text[pos:])
    return "".join(parts)


def _redact_pem_blocks(text: str) -> str:
    if "-----BEGIN " not in text:
        return text
    parts: list[str] = []
    pos = 0
    n = len(text)
    while (begin_idx := text.find("-----BEGIN ", pos)) != -1:
        header_end = text.find("-----", begin_idx + 11)
        if header_end == -1 or "\n" in text[begin_idx + 11 : header_end]:
            parts.append(text[pos : begin_idx + 11])
            pos = begin_idx + 11
            continue
        label = text[begin_idx + 11 : header_end]
        if "PRIVATE KEY" not in label.upper():
            parts.append(text[pos : header_end + 5])
            pos = header_end + 5
            continue
        end_marker = f"-----END {label}-----"
        end_idx = text.find(end_marker, header_end + 5)
        close_pos = end_idx + len(end_marker) if end_idx != -1 else n
        parts.append(text[pos:begin_idx])
        parts.append("<REDACTED>")
        pos = close_pos
    if pos == 0:
        return text
    parts.append(text[pos:])
    return "".join(parts)


def _scan_url_query_value_end(text: str, start: int) -> int | None:
    """Monotonic O(N) scan for an unquoted URL query value ending."""
    n = len(text)
    cur = start
    angle_depth = 0
    brace_depth = 0
    while cur < n:
        m = _URL_QUERY_SCAN_RE.search(text, cur)
        if m is None:
            end = n
            break
        pos_ch = m.start()
        ch = text[pos_ch]
        if ch == "\\":
            bs_m = _BS_RUN_RE.match(text, pos_ch)
            bs_end = bs_m.end() if bs_m is not None else pos_ch + 1
            if bs_end < n and text[bs_end] in ('"', "'"):
                end = pos_ch
                break
            cur = bs_end
            continue
        if ch == "{":
            if (pos_ch > start and text[pos_ch - 1] == "$") or brace_depth > 0:
                brace_depth += 1
            cur = pos_ch + 1
            continue
        if ch == "}":
            if brace_depth > 0:
                brace_depth -= 1
                cur = pos_ch + 1
                continue
            end = pos_ch
            break
        if ch == "<":
            ph_m = _REDACTED_PLACEHOLDER_RE.match(text, pos_ch)
            if ph_m is not None:
                cur = ph_m.end()
                continue
            if _CLOSING_TAG_RE.match(text, pos_ch) is not None:
                end = pos_ch
                break
            angle_depth += 1
            cur = pos_ch + 1
            continue
        if ch == ">":
            if angle_depth > 0:
                angle_depth -= 1
                cur = pos_ch + 1
                continue
            end = pos_ch
            break
        end = pos_ch
        break
    else:
        end = n
    return end if end > start else None


def _scan_kv_value_end(text: str, start: int, *, multi_param: bool = False) -> int | None:
    """Monotonic O(N) scan for an unquoted header/KV value ending."""
    n = len(text)
    cur = start
    angle_depth = 0
    brace_depth = 0
    while cur < n:
        m = _KV_STOP_SCAN_RE.search(text, cur)
        if m is None:
            end = n
            break
        pos_ch = m.start()
        ch = text[pos_ch]
        if ch == "&":
            if _KV_NEXT_KEY_RE.match(text, pos_ch + 1) is not None:
                end = pos_ch
                break
            cur = pos_ch + 1
            continue
        if ch == ";":
            if not multi_param or _KV_SEMI_STOP_RE.match(text, pos_ch + 1) is not None:
                end = pos_ch
                break
            cur = pos_ch + 1
            continue
        if ch == "\\":
            bs_m = _BS_RUN_RE.match(text, pos_ch)
            bs_end = bs_m.end() if bs_m is not None else pos_ch + 1
            if bs_end < n and text[bs_end] in ('"', "'"):
                end = pos_ch
                break
            cur = bs_end
            continue
        if ch == "{":
            if (pos_ch > start and text[pos_ch - 1] == "$") or brace_depth > 0:
                brace_depth += 1
            cur = pos_ch + 1
            continue
        if ch == "}":
            if brace_depth > 0:
                brace_depth -= 1
                cur = pos_ch + 1
                continue
            end = pos_ch
            break
        if ch == "<":
            ph_m = _REDACTED_PLACEHOLDER_RE.match(text, pos_ch)
            if ph_m is not None:
                cur = ph_m.end()
                continue
            if _CLOSING_TAG_RE.match(text, pos_ch) is not None:
                end = pos_ch
                break
            angle_depth += 1
            cur = pos_ch + 1
            continue
        if ch == ">":
            if angle_depth > 0:
                angle_depth -= 1
                cur = pos_ch + 1
                continue
            if pos_ch + 1 >= n or text[pos_ch + 1] in " \t\r\n,;\"'})]&<":
                end = pos_ch
                break
            cur = pos_ch + 1
            continue
        if ch in ("]", ")"):
            if (
                pos_ch - start <= 20
                and _is_redacted_placeholder(text[start:pos_ch])
                and (pos_ch + 1 >= n or text[pos_ch + 1] in " \t\r\n,;\"'})]&<")
            ):
                end = pos_ch
                break
            cur = pos_ch + 1
            continue
        end = pos_ch
        break
    else:
        end = n
    return end if end > start else None


def _redact_url_query_secrets(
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
        match = _URL_QUERY_KEY_RE.search(text, scan_pos, range_end)
        if match is None:
            scan_pos = range_end
            continue
        param = match.group(2)
        if not _is_sensitive_url_param(param):
            parts.append(text[pos : match.end()])
            pos = scan_pos = match.end()
            continue
        val_start = match.end()
        if (q_m := _QUOTED_START_RE.match(text, val_start)) is not None:
            if quote_tracker is None:
                quote_tracker = _LineQuoteTracker(text)
            q_snap = quote_tracker.snapshot()
            quote_tracker.advance_to(match.start())
            encl = quote_tracker.innermost_open_ex()
            q_bs = q_m.group(1)
            q_ch = q_m.group(2)
            quote_tracker.advance_to(q_m.start())
            if quote_tracker.is_closing_quote(len(q_bs), q_ch, q_m.start()):
                parts.append(text[pos:val_start])
                pos = scan_pos = val_start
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
                    text, val_start, end_idx, encl, pem_index
                )
                if encl_end < end_idx:
                    end_idx = encl_end
                    quote_tracker.restore(q_snap)
                    quote_tracker.advance_to(end_idx)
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
                repl = f"{match.group(1)}{param}={q}<REDACTED>"
                parts.append(text[pos : match.start()])
                parts.append(repl)
                if _edits_out is not None:
                    _edits_out.append((match.start(), end_idx, len(repl)))
                pos = scan_pos = end_idx
                continue
            close_end = close_idx + len(q_bs) + 1
            encl_end, pem_index = _resolve_encl_end(
                text, val_start, close_end, encl, pem_index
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
                quote_tracker.restore(q_snap)
                quote_tracker.advance_to(end_idx)
                val = text[q_m.end() : end_idx]
                if (
                    not val
                    or _is_redacted_placeholder(val)
                    or (preserve_env_var_refs and _is_env_var_reference(val))
                ):
                    parts.append(text[pos:end_idx])
                    pos = scan_pos = end_idx
                    continue
                repl = f"{match.group(1)}{param}={q}<REDACTED>"
                parts.append(text[pos : match.start()])
                parts.append(repl)
                if _edits_out is not None:
                    _edits_out.append((match.start(), end_idx, len(repl)))
                pos = scan_pos = end_idx
                continue
            val = text[q_m.end() : close_idx]
            if (
                not val
                or _is_redacted_placeholder(val)
                or (preserve_env_var_refs and _is_env_var_reference(val))
            ):
                parts.append(text[pos:close_end])
                pos = scan_pos = close_end
                continue
            repl = f"{match.group(1)}{param}={q}<REDACTED>{q}"
            parts.append(text[pos : match.start()])
            parts.append(repl)
            if _edits_out is not None:
                _edits_out.append((match.start(), close_end, len(repl)))
            pos = scan_pos = close_end
            continue

        val_end = _scan_url_query_value_end(text, val_start)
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
        repl = f"{match.group(1)}{param}=<REDACTED>"
        parts.append(text[pos : match.start()])
        parts.append(repl)
        if _edits_out is not None:
            _edits_out.append((match.start(), val_end, len(repl)))
        pos = scan_pos = val_end
    if pos == 0:
        return text
    parts.append(text[pos:])
    return "".join(parts)


def _quote_matches(s_bs: int, bs: int) -> bool:
    if bs < s_bs:
        return False
    step = _closing_quote_step(s_bs)
    if step == 0:
        return bs == s_bs
    return (bs - s_bs) % step == 0


class _LineQuoteTracker:
    """Monotonic O(N) per-line quote-parity tracker for distinguishing closing quotes."""

    __slots__ = ("_text", "_n", "_cursor", "_stack")

    def __init__(self, text: str) -> None:
        self._text = text
        self._n = len(text)
        self._cursor = 0
        self._stack: list[tuple[str, int, bool]] = []

    def snapshot(self) -> tuple[int, list[tuple[str, int, bool]]]:
        return (self._cursor, self._stack.copy())

    def restore(self, snap: tuple[int, list[tuple[str, int, bool]]]) -> None:
        self._cursor, saved_stack = snap
        self._stack = saved_stack.copy()

    def _toggle(self, ch: str, bs: int, quote_pos: int) -> None:
        stack = self._stack
        for idx in range(len(stack) - 1, -1, -1):
            s_ch, s_bs, s_json = stack[idx]
            if s_ch == ch and _quote_matches(s_bs, bs):
                if s_bs == 2 and bs > 2 and (bs - 2) % 4 == 0:
                    if not _bs2_gt2_matches(self._text, quote_pos, json_field=s_json):
                        return
                del stack[idx:]
                return
        if (
            bs == 0
            and ch == "'"
            and quote_pos > 0
            and quote_pos + 1 < self._n
            and self._text[quote_pos - 1].isalnum()
            and self._text[quote_pos + 1].isalnum()
        ):
            return
        is_json = bs == 2 and _is_json_val_opener(self._text, quote_pos - bs)
        stack.append((ch, bs, is_json))

    def advance_to(self, target: int) -> None:
        text = self._text
        n = min(target, self._n)
        i = self._cursor
        stack = self._stack
        search_with_nl = _QUOTE_SPECIAL_RE.search
        search_no_nl = _QUOTE_NO_NL_RE.search
        while i < n:
            m = search_with_nl(text, i, n) if stack else search_no_nl(text, i, n)
            if m is None:
                i = n
                break
            pos = m.start()
            ch = text[pos]
            if ch == "\n":
                stack.clear()
                i = pos + 1
                continue
            if ch == "\\":
                bs = 1
                while pos + bs < self._n and text[pos + bs] == "\\":
                    bs += 1
                if pos + bs >= n:
                    i = self._n if pos + bs >= self._n else pos
                    break
                nxt = text[pos + bs]
                if nxt in ("'", '"'):
                    self._toggle(nxt, bs, pos + bs)
                    i = pos + bs + 1
                    continue
                i = pos + bs
                continue
            self._toggle(ch, 0, pos)
            i = pos + 1
        self._cursor = i

    def is_closing_quote(self, bs: int, ch: str, _quote_start: int | None = None) -> bool:
        quote_pos = (_quote_start + bs) if _quote_start is not None else -1
        for s_ch, s_bs, s_json in reversed(self._stack):
            if s_ch == ch and _quote_matches(s_bs, bs):
                if s_bs == 2 and bs > 2 and (bs - 2) % 4 == 0 and quote_pos >= 0:
                    return _bs2_gt2_matches(self._text, quote_pos, json_field=s_json)
                return True
        return False

    def innermost_open(self) -> tuple[str, int] | None:
        if not self._stack:
            return None
        ch, bs, _ = self._stack[-1]
        return (ch, bs)

    def innermost_open_ex(self) -> tuple[str, int, bool] | None:
        if not self._stack:
            return None
        return self._stack[-1]

def _resolve_encl_end(
    text: str,
    start: int,
    end_pos: int,
    encl: tuple[str, int, bool] | None,
    pem_index: tuple[dict[str, list[int]], list[int]] | None,
) -> tuple[int, tuple[dict[str, list[int]], list[int]] | None]:
    if encl is not None and end_pos > start:
        encl_ch, encl_bs, encl_is_json = encl
        if pem_index is None:
            pem_index = _build_pem_end_index(text) if "-----END " in text else ({}, [])
        encl_close_idx, _ = _find_closing_quote_ex(
            text,
            start,
            encl_bs,
            encl_ch,
            json_field=encl_is_json,
            pem_index=pem_index,
            max_end=end_pos,
        )
        if encl_close_idx is not None and encl_close_idx < end_pos:
            return encl_close_idx, pem_index
    return end_pos, pem_index
