"""Unicode homoglyph, invisible-character, and Latin-accent obfuscation redaction scanners."""

from __future__ import annotations

import difflib
import re
import unicodedata
from collections.abc import Sequence
from functools import lru_cache
from typing import Literal

from .redaction_ascii import (
    _NON_ASCII_RUN_RE,
    _POSSIBLE_OBF_UNICODE_RE,
    _find_triggered_slices,
    _redact_string_ascii,
    _tokenize_for_redaction_diff,
)
from .redaction_quotes import _ASCII_KEY_CHARS
from .types import (
    _REDACTED_PLACEHOLDERS,
    _is_sensitive_url_param,
)

_HAS_LATIN_ACCENT_RE = re.compile(r"[\u00c0-\u017e]")
_LATIN_KV_HINT_RE = re.compile(
    r"[\u00c0-\u017e][A-Za-z0-9_+\-\u00c0-\u017e]{0,128}+(?:\\*+[\"'])?+[ \t\r\n]*+[=:]"
)
_LATIN_PEM_HINT_RE = re.compile(r"-----[^\r\n\u00c0-\u017e]{0,64}+[\u00c0-\u017e]")

_LA_A_UP = r"[A\u00c0-\u00c5\u0100\u0102\u0104]"
_LA_A_LO = r"[a\u00e0-\u00e5\u0101\u0103\u0105]"
_LA_A = r"[Aa\u00c0-\u00c5\u00e0-\u00e5\u0100-\u0105]"
_LA_C = r"[Cc\u00c7\u00e7\u0106-\u010d]"
_LA_D = r"[Dd\u010e-\u0111]"
_LA_E = r"[Ee\u00c8-\u00cb\u00e8-\u00eb\u0112-\u011b]"
_LA_E_LO = r"[e\u00e8-\u00eb\u0113\u0115\u0117\u0119\u011b]"
_LA_G = r"[Gg\u011c-\u0123]"
_LA_G_LO = r"[g\u011d\u011f\u0121\u0123]"
_LA_H_LO = r"[h\u0125]"
_LA_I_UP = r"[I\u00cc-\u00cf\u0128\u012a\u012c\u012e\u0130]"
_LA_I_LO = r"[i\u00ec-\u00ef\u0129\u012b\u012d\u012f]"
_LA_I = r"[Ii\u00cc-\u00cf\u00ec-\u00ef\u0128-\u0130]"
_LA_K_UP = r"[K\u0136]"
_LA_K_LO = r"[k\u0137]"
_LA_K = r"[Kk\u0136\u0137]"
_LA_L_LO = r"[l\u013a\u013c\u013e\u0140]"
_LA_O_LO = r"[o\u00f2-\u00f6\u014d\u014f\u0151]"
_LA_O = r"[Oo\u00d2-\u00d6\u00f2-\u00f6\u014c-\u0151]"
_LA_R_LO = r"[r\u0155\u0157\u0159]"
_LA_R = r"[Rr\u0154-\u0159]"
_LA_S_LO = r"[s\u015b\u015d\u015f\u0161]"
_LA_S = r"[Ss\u015a-\u0161]"
_LA_T_LO = r"[t\u0163\u0165]"
_LA_T = r"[Tt\u0162-\u0165]"
_LA_U_LO = r"[u\u00f9-\u00fc\u0169\u016b\u016d\u016f\u0171\u0173]"
_LA_U = r"[Uu\u00d9-\u00dc\u00f9-\u00fc\u0168-\u0173]"
_LA_Z_LO = r"[z\u017a\u017c\u017e]"

_LATIN_SK_HINT_RE = re.compile(rf"{_LA_S_LO}{_LA_K_LO}-")
_LATIN_GLPAT_HINT_RE = re.compile(rf"{_LA_G_LO}{_LA_L_LO}p{_LA_A_LO}{_LA_T_LO}-")
_LATIN_XOX_HINT_RE = re.compile(rf"x{_LA_O_LO}x(?:{_LA_A_LO}|[bp]|{_LA_R_LO}|{_LA_S_LO})-")
_LATIN_GH_UNDER_HINT_RE = re.compile(
    rf"{_LA_G_LO}{_LA_H_LO}(?:p|{_LA_O_LO}|{_LA_U_LO}|{_LA_S_LO}|{_LA_R_LO})_"
)
_LATIN_GITHUB_PAT_HINT_RE = re.compile(
    rf"{_LA_G_LO}{_LA_I_LO}{_LA_T_LO}{_LA_H_LO}{_LA_U_LO}b_p{_LA_A_LO}{_LA_T_LO}_"
)
_LATIN_HVS_HINT_RE = re.compile(rf"{_LA_H_LO}v{_LA_S_LO}\.")
_LATIN_JWT_HINT_RE = re.compile(r"[J\u0134][A-Za-z0-9_\-\u00c0-\u017e]{6,}+\.")
_LATIN_BEARER_HINT_RE = re.compile(rf"[Bb]{_LA_E}{_LA_A}{_LA_R}{_LA_E}{_LA_R}[ \t]")
_LA_E_LO_CHARS = frozenset("e\u00e8\u00e9\u00ea\u00eb\u0113\u0115\u0117\u0119\u011b")
_LA_Y_LO_CHARS = frozenset("y\u00fd\u00ff\u0177")
_LA_A_CHARS = frozenset("Aa\u00c0\u00c1\u00c2\u00c3\u00c4\u00c5\u00e0\u00e1\u00e2\u00e3\u00e4\u00e5\u0100\u0101\u0102\u0103\u0104\u0105")
_LA_A_UP_CHARS = frozenset("A\u00c0\u00c1\u00c2\u00c3\u00c4\u00c5\u0100\u0102\u0104")
_LA_I_UP_CHARS = frozenset("I\u00cc\u00cd\u00ce\u00cf\u0128\u012a\u012c\u012e\u0130")
_LATIN_APITOKEN_HINT_RE = re.compile(rf"[Pp]{_LA_I}{_LA_T}{_LA_O}{_LA_K}{_LA_E}[Nn\u00d1\u00f1\u0143-\u0149][ \t]")
_LATIN_AKIA_HINT_RE = re.compile(rf"{_LA_K_UP}{_LA_I_UP}{_LA_A_UP}")
_LATIN_AIZA_HINT_RE = re.compile(rf"{_LA_Z_LO}{_LA_A_LO}")
_LATIN_AUTH_HDR_HINT_RE = re.compile(
    r"(?i:(?:proxy[-_])?authorization)[ \t]*:[ \t]*[^\r\n\u00c0-\u017e]{0,64}[\u00c0-\u017e]"
)
_LATIN_VAULT_URI_HINT_RE = re.compile(r"(?i)vault://[^\s\"'<>]{1,512}")

_LATIN_KV_ROOT_RES: tuple[re.Pattern[str], ...] = (
    re.compile(rf"{_LA_S}{_LA_S}"),
    re.compile(rf"{_LA_C}{_LA_R}"),
    re.compile(rf"{_LA_K}{_LA_E}"),
    re.compile(rf"{_LA_A}{_LA_U}"),
    re.compile(rf"{_LA_E}{_LA_A}"),
    re.compile(rf"[Pp]{_LA_I}"),
    re.compile(rf"{_LA_I}{_LA_G}"),
    re.compile(rf"{_LA_D}{_LA_S}"),
    re.compile(r"[Jj\u0134\u0135][Ww\u0174\u0175]"),
    re.compile(rf"[Pp]{_LA_R}"),
    re.compile(rf"{_LA_R}[Ff]{_LA_T}"),
)


def _has_latin_accent(text: str) -> bool:
    for ch in text:
        if 0x00C0 <= ord(ch) <= 0x017E:
            return True
    return False


def _is_latin_token_boundary(text: str, start: int) -> bool:
    if start <= 0:
        return True
    prev = text[start - 1]
    return prev not in _ASCII_KEY_CHARS and not (0x00C0 <= ord(prev) <= 0x017E)


def _scan_latin_token_tail(
    text: str,
    start: int,
    *,
    allow_dot: bool = False,
    allow_eq: bool = False,
    max_len: int = 256,
) -> int:
    lim = min(len(text), start + max_len)
    cur = start
    while cur < lim:
        ch = text[cur]
        if (
            ch in _ASCII_KEY_CHARS
            or (0x00C0 <= ord(ch) <= 0x017E)
            or (allow_dot and ch == ".")
            or (allow_eq and ch == "=")
        ):
            cur += 1
        else:
            break
    return cur


@lru_cache(maxsize=4096)
def _is_latin_sensitive_key(raw_key: str) -> bool:
    folded = unicodedata.normalize("NFKD", raw_key).encode("ascii", "ignore").decode("ascii")
    return _is_sensitive_url_param(folded)


def _extract_latin_kv_span(
    text: str, sep_idx: int, min_floor: int = 0
) -> tuple[int, int, str, bool]:
    j = sep_idx - 1
    floor = max(min_floor, sep_idx - 128)
    while j >= floor and text[j] in " \t\r\n":
        j -= 1
    if j >= floor and text[j] in ('"', "'"):
        j -= 1
        while j >= floor and text[j] == "\\":
            j -= 1
    key_end = j + 1
    k = j
    found_latin = False
    while k >= floor:
        ch = text[k]
        oc = ord(ch)
        if 0x00C0 <= oc <= 0x017E:
            found_latin = True
        elif ch not in _ASCII_KEY_CHARS and ch != "+":
            break
        k -= 1
    return k + 1, key_end, text[k + 1 : key_end], found_latin


def _find_latin_accent_secret_hints(
    text: str,
    *,
    first_only: bool = False,
    _ranges: list[tuple[int, int]] | None = None,
) -> list[tuple[int, int]]:
    if _HAS_LATIN_ACCENT_RE.search(text) is None:
        return []
    n = len(text)
    if _ranges is not None:
        scan_ranges = _ranges
    elif n > 4096:
        scan_ranges, _, _, _ = _find_triggered_slices(text)
    else:
        scan_ranges = [(0, n)]
    if not scan_ranges:
        return []

    hits: list[tuple[int, int]] = []
    for rs, re_ in scan_ranges:
        has_c = text.find(":", rs, re_) != -1
        has_e = text.find("=", rs, re_) != -1
        if has_c or has_e:
            pos = rs
            seps_checked = 0
            latin_seps = 0
            while pos < re_ and seps_checked < 256:
                if has_c and has_e:
                    c_idx = text.find(":", pos, re_)
                    e_idx = text.find("=", pos, re_)
                    if c_idx == -1:
                        sep_idx = e_idx
                    elif e_idx == -1:
                        sep_idx = c_idx
                    else:
                        sep_idx = c_idx if c_idx < e_idx else e_idx
                elif has_c:
                    sep_idx = text.find(":", pos, re_)
                else:
                    sep_idx = text.find("=", pos, re_)
                if sep_idx == -1:
                    pos = re_
                    break
                seps_checked += 1
                key_start, key_end, raw_key, found_latin = _extract_latin_kv_span(
                    text, sep_idx
                )
                if found_latin:
                    latin_seps += 1
                    is_uri_sep = (
                        text[sep_idx] == ":" and text.startswith("://", sep_idx)
                    )
                    if is_uri_sep or (key_end > key_start and _is_latin_sensitive_key(raw_key)):
                        hits.append((key_start, sep_idx + 1))
                        if first_only:
                            return hits
                pos = sep_idx + 1

            if pos < re_:
                scan_from = max(rs, pos - 128)
                if latin_seps < 16:
                    for m in _LATIN_KV_HINT_RE.finditer(text, scan_from, re_):
                        sep_idx = m.end() - 1
                        key_start, key_end, raw_key, _ = _extract_latin_kv_span(
                            text, sep_idx
                        )
                        is_uri_sep = (
                            text[sep_idx] == ":" and text.startswith("://", sep_idx)
                        )
                        if is_uri_sep or (
                            key_end > key_start and _is_latin_sensitive_key(raw_key)
                        ):
                            hits.append((key_start, sep_idx + 1))
                            if first_only:
                                return hits
                else:
                    seen_seps: set[int] = set()
                    for root_re in _LATIN_KV_ROOT_RES:
                        for rm in root_re.finditer(text, scan_from, re_):
                            cur_k = rm.end()
                            k_lim = min(re_, cur_k + 128)
                            while cur_k < k_lim:
                                ch = text[cur_k]
                                if ch in _ASCII_KEY_CHARS or ch == "+" or (0x00C0 <= ord(ch) <= 0x017E):
                                    cur_k += 1
                                else:
                                    break
                            while cur_k < k_lim and text[cur_k] == "\\":
                                cur_k += 1
                            if cur_k < k_lim and text[cur_k] in ('"', "'"):
                                cur_k += 1
                            while cur_k < k_lim and text[cur_k] in " \t\r\n":
                                cur_k += 1
                            if cur_k >= re_ or text[cur_k] not in (":", "="):
                                continue
                            if cur_k in seen_seps:
                                continue
                            key_start, key_end, raw_key, found_latin = _extract_latin_kv_span(
                                text, cur_k
                            )
                            if found_latin and key_end > key_start and _is_latin_sensitive_key(raw_key):
                                seen_seps.add(cur_k)
                                hits.append((key_start, cur_k + 1))
                                if first_only:
                                    return hits
                    if text.find("://", scan_from, re_) != -1:
                        u_pos = scan_from
                        while (u_idx := text.find("://", u_pos, re_)) != -1:
                            if u_idx not in seen_seps:
                                key_start, _ke, _rk, found_latin = _extract_latin_kv_span(
                                    text, u_idx
                                )
                                if found_latin:
                                    seen_seps.add(u_idx)
                                    hits.append((key_start, u_idx + 1))
                                    if first_only:
                                        return hits
                            u_pos = u_idx + 3

        if text.find("-----", rs, re_) != -1:
            for m in _LATIN_PEM_HINT_RE.finditer(text, rs, re_):
                hits.append((m.start(), m.end()))
                if first_only:
                    return hits

        if text.find("-", rs, re_) != -1:
            if text.find("k-", rs, re_) != -1 or text.find("\u0137-", rs, re_) != -1:
                for m in _LATIN_SK_HINT_RE.finditer(text, rs, re_):
                    if _has_latin_accent(m.group(0)) and _is_latin_token_boundary(text, m.start()):
                        hits.append((m.start(), m.end()))
                        if first_only:
                            return hits
                pos = rs
                while (idx := text.find("sk-", pos, re_)) != -1:
                    if _is_latin_token_boundary(text, idx):
                        tok_end = _scan_latin_token_tail(text, idx + 3, max_len=256)
                        if (
                            tok_end - idx >= 13
                            and _HAS_LATIN_ACCENT_RE.search(text, idx, tok_end) is not None
                        ):
                            hits.append((idx, tok_end))
                            if first_only:
                                return hits
                        pos = max(idx + 3, tok_end)
                    else:
                        pos = idx + 3
            if text.find("p", rs, re_) != -1:
                for m in _LATIN_GLPAT_HINT_RE.finditer(text, rs, re_):
                    if _has_latin_accent(m.group(0)) and _is_latin_token_boundary(text, m.start()):
                        hits.append((m.start(), m.end()))
                        if first_only:
                            return hits
                pos = rs
                while (idx := text.find("glpat-", pos, re_)) != -1:
                    if _is_latin_token_boundary(text, idx):
                        tok_end = _scan_latin_token_tail(text, idx + 6, max_len=256)
                        if (
                            tok_end - idx >= 22
                            and _HAS_LATIN_ACCENT_RE.search(text, idx, tok_end) is not None
                        ):
                            hits.append((idx, tok_end))
                            if first_only:
                                return hits
                        pos = max(idx + 6, tok_end)
                    else:
                        pos = idx + 6
            if text.find("x", rs, re_) != -1:
                for m in _LATIN_XOX_HINT_RE.finditer(text, rs, re_):
                    if _has_latin_accent(m.group(0)) and _is_latin_token_boundary(text, m.start()):
                        hits.append((m.start(), m.end()))
                        if first_only:
                            return hits
                pos = rs
                while (idx := text.find("xox", pos, re_)) != -1:
                    if (
                        idx + 4 < n
                        and text[idx + 3] in "baprs"
                        and text[idx + 4] == "-"
                        and _is_latin_token_boundary(text, idx)
                    ):
                        tok_end = _scan_latin_token_tail(text, idx + 5, max_len=256)
                        if (
                            tok_end - idx >= 15
                            and _HAS_LATIN_ACCENT_RE.search(text, idx, tok_end) is not None
                        ):
                            hits.append((idx, tok_end))
                            if first_only:
                                return hits
                        pos = max(idx + 5, tok_end)
                    else:
                        pos = idx + 3

        if text.find("_", rs, re_) != -1:
            if text.find("h", rs, re_) != -1 or text.find("\u0125", rs, re_) != -1:
                for m in _LATIN_GH_UNDER_HINT_RE.finditer(text, rs, re_):
                    if _has_latin_accent(m.group(0)) and _is_latin_token_boundary(text, m.start()):
                        hits.append((m.start(), m.end()))
                        if first_only:
                            return hits
            if text.find("b_p", rs, re_) != -1:
                for m in _LATIN_GITHUB_PAT_HINT_RE.finditer(text, rs, re_):
                    if _has_latin_accent(m.group(0)) and _is_latin_token_boundary(text, m.start()):
                        hits.append((m.start(), m.end()))
                        if first_only:
                            return hits
                if text.find("github_pat_", rs, re_) != -1:
                    pos = rs
                    while (idx := text.find("github_pat_", pos, re_)) != -1:
                        if _is_latin_token_boundary(text, idx):
                            tok_end = _scan_latin_token_tail(text, idx + 11, max_len=256)
                            if (
                                tok_end - idx >= 21
                                and _HAS_LATIN_ACCENT_RE.search(text, idx, tok_end) is not None
                            ):
                                hits.append((idx, tok_end))
                                if first_only:
                                    return hits
                            pos = max(idx + 11, tok_end)
                        else:
                            pos = idx + 11
            if text.find("gh", rs, re_) != -1:
                for prefix in ("ghp_", "gho_", "ghu_", "ghs_", "ghr_"):
                    if text.find(prefix, rs, re_) != -1:
                        plen = len(prefix)
                        pos = rs
                        while (idx := text.find(prefix, pos, re_)) != -1:
                            if _is_latin_token_boundary(text, idx):
                                tok_end = _scan_latin_token_tail(text, idx + plen, max_len=256)
                                if (
                                    tok_end - idx >= plen + 10
                                    and _HAS_LATIN_ACCENT_RE.search(text, idx, tok_end) is not None
                                ):
                                    hits.append((idx, tok_end))
                                    if first_only:
                                        return hits
                                pos = max(idx + plen, tok_end)
                            else:
                                pos = idx + plen

        if text.find(".", rs, re_) != -1:
            if text.find("v", rs, re_) != -1:
                for m in _LATIN_HVS_HINT_RE.finditer(text, rs, re_):
                    if _has_latin_accent(m.group(0)) and _is_latin_token_boundary(text, m.start()):
                        hits.append((m.start(), m.end()))
                        if first_only:
                            return hits
                if text.find("hvs.", rs, re_) != -1:
                    pos = rs
                    while (idx := text.find("hvs.", pos, re_)) != -1:
                        if _is_latin_token_boundary(text, idx):
                            tok_end = _scan_latin_token_tail(
                                text, idx + 4, allow_dot=True, max_len=256
                            )
                            if (
                                tok_end - idx >= 14
                                and _HAS_LATIN_ACCENT_RE.search(text, idx, tok_end) is not None
                            ):
                                hits.append((idx, tok_end))
                                if first_only:
                                    return hits
                            pos = max(idx + 4, tok_end)
                        else:
                            pos = idx + 4
            if text.find("J", rs, re_) != -1 or text.find("\u0134", rs, re_) != -1:
                for m in _LATIN_JWT_HINT_RE.finditer(text, rs, re_):
                    s_idx = m.start() - 2
                    if (
                        s_idx >= 0
                        and text[s_idx] in _LA_E_LO_CHARS
                        and text[s_idx + 1] in _LA_Y_LO_CHARS
                        and _has_latin_accent(text[s_idx : m.end()])
                        and _is_latin_token_boundary(text, s_idx)
                    ):
                        hits.append((s_idx, m.end()))
                        if first_only:
                            return hits
                if text.find("eyJ", rs, re_) != -1:
                    pos = rs
                    while (idx := text.find("eyJ", pos, re_)) != -1:
                        if _is_latin_token_boundary(text, idx):
                            tok_end = _scan_latin_token_tail(
                                text, idx + 3, allow_dot=True, allow_eq=True, max_len=4096
                            )
                            if (
                                tok_end - idx >= 16
                                and text.find(".", idx, tok_end) != -1
                                and _HAS_LATIN_ACCENT_RE.search(text, idx, tok_end) is not None
                            ):
                                hits.append((idx, tok_end))
                                if first_only:
                                    return hits
                            pos = max(idx + 3, tok_end)
                        else:
                            pos = idx + 3

        if text.find("b", rs, re_) != -1 or text.find("B", rs, re_) != -1:
            for m in _LATIN_BEARER_HINT_RE.finditer(text, rs, re_):
                if _has_latin_accent(m.group(0)) and _is_latin_token_boundary(text, m.start()):
                    hits.append((m.start(), m.end()))
                    if first_only:
                        return hits

        if (
            (text.find("p", rs, re_) != -1 or text.find("P", rs, re_) != -1)
            and (
                text.find("k", rs, re_) != -1
                or text.find("K", rs, re_) != -1
                or text.find("\u0136", rs, re_) != -1
                or text.find("\u0137", rs, re_) != -1
            )
        ):
            for m in _LATIN_APITOKEN_HINT_RE.finditer(text, rs, re_):
                s_idx = m.start() - 1
                if (
                    s_idx >= 0
                    and text[s_idx] in _LA_A_CHARS
                    and _has_latin_accent(text[s_idx : m.end()])
                    and _is_latin_token_boundary(text, s_idx)
                ):
                    hits.append((s_idx, m.end()))
                    if first_only:
                        return hits

        if text.find("K", rs, re_) != -1 or text.find("\u0136", rs, re_) != -1:
            for m in _LATIN_AKIA_HINT_RE.finditer(text, rs, re_):
                s_idx = m.start() - 1
                if (
                    s_idx >= 0
                    and text[s_idx] in _LA_A_UP_CHARS
                    and _has_latin_accent(text[s_idx : m.end()])
                    and _is_latin_token_boundary(text, s_idx)
                ):
                    hits.append((s_idx, m.end()))
                    if first_only:
                        return hits

        if (
            text.find("z", rs, re_) != -1
            or text.find("\u017a", rs, re_) != -1
            or text.find("\u017c", rs, re_) != -1
            or text.find("\u017e", rs, re_) != -1
        ):
            for m in _LATIN_AIZA_HINT_RE.finditer(text, rs, re_):
                s_idx = m.start() - 2
                if (
                    s_idx >= 0
                    and text[s_idx] in _LA_A_UP_CHARS
                    and text[s_idx + 1] in _LA_I_UP_CHARS
                    and _has_latin_accent(text[s_idx : m.end()])
                    and _is_latin_token_boundary(text, s_idx)
                ):
                    hits.append((s_idx, m.end()))
                    if first_only:
                        return hits

        if text.find("AIza", rs, re_) != -1:
            pos = rs
            while (idx := text.find("AIza", pos, re_)) != -1:
                if _is_latin_token_boundary(text, idx):
                    tok_end = _scan_latin_token_tail(text, idx + 4, max_len=256)
                    if (
                        tok_end - idx >= 24
                        and _HAS_LATIN_ACCENT_RE.search(text, idx, tok_end) is not None
                    ):
                        hits.append((idx, tok_end))
                        if first_only:
                            return hits
                    pos = max(idx + 4, tok_end)
                else:
                    pos = idx + 4

        if text.find("AKIA", rs, re_) != -1:
            pos = rs
            while (idx := text.find("AKIA", pos, re_)) != -1:
                if _is_latin_token_boundary(text, idx):
                    tok_end = _scan_latin_token_tail(text, idx + 4, max_len=64)
                    if (
                        tok_end - idx >= 20
                        and _HAS_LATIN_ACCENT_RE.search(text, idx, tok_end) is not None
                    ):
                        hits.append((idx, tok_end))
                        if first_only:
                            return hits
                    pos = max(idx + 4, tok_end)
                else:
                    pos = idx + 4

        if text.find("://", rs, re_) != -1 and (
            text.find("v", rs, re_) != -1 or text.find("V", rs, re_) != -1
        ):
            for m in _LATIN_VAULT_URI_HINT_RE.finditer(text, rs, re_):
                if _HAS_LATIN_ACCENT_RE.search(text, m.start(), m.end()) is not None:
                    hits.append((m.start(), m.end()))
                    if first_only:
                        return hits

        if has_c and (
            text.find("au", rs, re_) != -1
            or text.find("AU", rs, re_) != -1
            or text.find("Au", rs, re_) != -1
            or text.find("aU", rs, re_) != -1
        ):
            for m in _LATIN_AUTH_HDR_HINT_RE.finditer(text, rs, re_):
                hits.append((m.start(), m.end()))
                if first_only:
                    return hits

    return hits


def _is_obf_invisible_or_mark(ch: str) -> bool:
    cp = ord(ch)
    return unicodedata.category(ch) in ("Cf", "Mn") or (0xE0000 <= cp <= 0xE007F)


@lru_cache(maxsize=4096)
def _is_obfuscating_unicode_char(ch: str, *, include_latin_nfc: bool = False) -> bool:
    cp = ord(ch)
    if cp < 128:
        return False
    if _is_obf_invisible_or_mark(ch) or (0x1E00 <= cp <= 0x1EFF):
        return True
    form: Literal["NFKD", "NFKC"] = "NFKD" if include_latin_nfc else "NFKC"
    norm = unicodedata.normalize(form, ch)
    if norm != ch:
        for sub_ch in norm:
            sub_cp = ord(sub_ch)
            if sub_cp < 128 or _is_obf_invisible_or_mark(sub_ch):
                return True
    return False


def _has_obfuscating_unicode(text: str) -> bool:
    if len(text) <= 4096:
        for run in _NON_ASCII_RUN_RE.findall(text):
            for ch in run:
                if _is_obfuscating_unicode_char(ch, include_latin_nfc=True):
                    return True
        return False
    seen: set[str] = set()
    for m in _POSSIBLE_OBF_UNICODE_RE.finditer(text):
        ch = m.group(0)
        if ch in seen:
            continue
        if _is_obfuscating_unicode_char(ch):
            return True
        seen.add(ch)
    return bool(_find_latin_accent_secret_hints(text, first_only=True))


def _next_obf_window_split(
    text: str, cur: int, end: int, *, max_slice: int = 8192
) -> int:
    if end - cur <= max_slice:
        return end
    target = cur + max_slice
    # Avoid splitting inside an unclosed PEM block up to 16384 chars
    pem_begin = text.rfind("-----BEGIN ", cur, target)
    if pem_begin != -1 and text.find("-----END ", pem_begin, target) == -1:
        pem_end = text.find("-----END ", target, min(end, pem_begin + 16384))
        if pem_end != -1:
            line_end = text.find("\n", pem_end)
            return (line_end + 1) if line_end != -1 else min(end, pem_begin + 16384)

    search_floor = max(cur + 1, target - 1024)
    # 1. Prefer line breaks (not before combining marks)
    nl_pos = target
    while True:
        nl_idx = text.rfind("\n", search_floor, nl_pos)
        if nl_idx == -1:
            break
        nxt = nl_idx + 1
        if nxt > cur and (nxt >= end or not _is_obf_invisible_or_mark(text[nxt])):
            return nxt
        nl_pos = nl_idx

    # 2. Structural delimiters (avoiding mid-word/combining boundaries)
    for boundary in ("}", "]", ";", ","):
        b_pos = target
        while True:
            b_idx = text.rfind(boundary, search_floor, b_pos)
            if b_idx == -1:
                break
            nxt = b_idx + 1
            if nxt > cur and (
                nxt >= end
                or (
                    text[nxt] not in _ASCII_KEY_CHARS
                    and not _is_obf_invisible_or_mark(text[nxt])
                )
            ):
                return nxt
            b_pos = b_idx

    # 3. Whitespace only when not immediately following ':' or '='
    for boundary in (" ", "\t"):
        b_pos = target
        while True:
            b_idx = text.rfind(boundary, search_floor, b_pos)
            if b_idx == -1:
                break
            nxt = b_idx + 1
            prev_ch = text[b_idx - 1] if b_idx > cur else ""
            if (
                nxt > cur
                and prev_ch not in (":", "=")
                and (nxt >= end or not _is_obf_invisible_or_mark(text[nxt]))
            ):
                return nxt
            b_pos = b_idx

    # 4. Fallback: walk backwards out of ASCII key run or combining marks
    split_at = target
    while split_at > search_floor and (
        _is_obf_invisible_or_mark(text[split_at])
        or (text[split_at - 1] in _ASCII_KEY_CHARS and text[split_at] in _ASCII_KEY_CHARS)
    ):
        split_at -= 1
    if split_at <= cur:
        return target
    return split_at


def _split_large_obfuscated_window(
    text: str, start: int, end: int, *, max_slice: int = 8192
) -> list[tuple[int, int]]:
    if end - start <= max_slice:
        return [(start, end)]
    slices: list[tuple[int, int]] = []
    cur = start
    while cur < end:
        nxt = _next_obf_window_split(text, cur, end, max_slice=max_slice)
        if nxt <= cur:
            nxt = min(end, cur + max_slice)
        slices.append((cur, nxt))
        cur = nxt
    return slices


def _find_subseq(
    seq: list[str], pat: list[str], start: int, end: int
) -> int:
    m = len(pat)
    if m == 0:
        return start
    first = pat[0]
    limit = end - m + 1
    i = start
    while i < limit:
        if seq[i] == first and seq[i : i + m] == pat:
            return i
        i += 1
    return -1


def _emit_gap_opcodes(
    s_mid: list[str],
    r_mid: list[str],
    s_a: int,
    s_b: int,
    r_a: int,
    r_b: int,
    out: list[tuple[str, int, int, int, int]],
) -> None:
    while s_a < s_b and r_a < r_b and s_mid[s_a] == r_mid[r_a]:
        s_a += 1
        r_a += 1
    while s_a < s_b and r_a < r_b and s_mid[s_b - 1] == r_mid[r_b - 1]:
        s_b -= 1
        r_b -= 1
    if s_a == s_b and r_a == r_b:
        return
    if (s_b - s_a) <= 512 and (r_b - r_a) <= 512:
        matcher = difflib.SequenceMatcher(
            None, s_mid[s_a:s_b], r_mid[r_a:r_b], autojunk=False
        )
        for tag, i1, i2, j1, j2 in matcher.get_opcodes():
            if tag != "equal":
                out.append((tag, s_a + i1, s_a + i2, r_a + j1, r_a + j2))
        return
    if (r_b - r_a) == 1 and r_mid[r_a] in _REDACTED_PLACEHOLDERS:
        out.append(("replace", s_a, s_b, r_a, r_b))
        return

    si = s_a
    ri = r_a
    while si < s_b and ri < r_b:
        if s_mid[si] == r_mid[ri]:
            si += 1
            ri += 1
            continue
        # Find next literal run of >= 8 non-placeholder tokens in r_mid[ri:r_b]
        lit_start = -1
        lit_end = -1
        cur_r = ri
        while cur_r < r_b:
            if r_mid[cur_r] in _REDACTED_PLACEHOLDERS:
                cur_r += 1
                continue
            run_start = cur_r
            while cur_r < r_b and r_mid[cur_r] not in _REDACTED_PLACEHOLDERS:
                cur_r += 1
            if cur_r - run_start >= 8:
                lit_start = run_start
                lit_end = min(cur_r, run_start + 16)
                break
        if lit_start == -1:
            break
        found = _find_subseq(s_mid, r_mid[lit_start:lit_end], si, s_b)
        if found == -1:
            # Advance past this literal block and keep searching
            ri = lit_end
            continue
        if (found - si) <= 512 and (lit_start - ri) <= 512:
            matcher = difflib.SequenceMatcher(
                None, s_mid[si:found], r_mid[ri:lit_start], autojunk=False
            )
            for tag, i1, i2, j1, j2 in matcher.get_opcodes():
                if tag != "equal":
                    out.append((tag, si + i1, si + i2, ri + j1, ri + j2))
        else:
            out.append(("replace", si, found, ri, lit_start))
        si = found + (lit_end - lit_start)
        ri = lit_end

    if si < s_b or ri < r_b:
        if (s_b - si) <= 512 and (r_b - ri) <= 512:
            matcher = difflib.SequenceMatcher(
                None, s_mid[si:s_b], r_mid[ri:r_b], autojunk=False
            )
            for tag, i1, i2, j1, j2 in matcher.get_opcodes():
                if tag != "equal":
                    out.append((tag, si + i1, si + i2, ri + j1, ri + j2))
        else:
            out.append(("replace", si, s_b, ri, r_b))


def _bounded_diff_opcodes(
    s_mid: list[str], r_mid: list[str]
) -> Sequence[tuple[str, int, int, int, int]]:
    if len(s_mid) <= 512 and len(r_mid) <= 512:
        return difflib.SequenceMatcher(None, s_mid, r_mid, autojunk=False).get_opcodes()

    anchor_len = 16
    s_counts: dict[tuple[str, ...], int] = {}
    s_pos: dict[tuple[str, ...], int] = {}
    for idx in range(0, max(0, len(s_mid) - anchor_len + 1), 8):
        key = tuple(s_mid[idx : idx + anchor_len])
        if any(tok in _REDACTED_PLACEHOLDERS for tok in key):
            continue
        cnt = s_counts.get(key, 0) + 1
        s_counts[key] = cnt
        if cnt == 1:
            s_pos[key] = idx

    r_counts: dict[tuple[str, ...], int] = {}
    r_pos: dict[tuple[str, ...], int] = {}
    for idx in range(0, max(0, len(r_mid) - anchor_len + 1)):
        key = tuple(r_mid[idx : idx + anchor_len])
        if key not in s_pos or s_counts.get(key, 0) != 1:
            continue
        cnt = r_counts.get(key, 0) + 1
        r_counts[key] = cnt
        if cnt == 1:
            r_pos[key] = idx

    anchors: list[tuple[int, int]] = []
    last_s = -1
    last_r = -1
    for key, r_idx in sorted(r_pos.items(), key=lambda item: item[1]):
        if r_counts.get(key, 0) != 1:
            continue
        s_idx = s_pos[key]
        if s_idx > last_s and r_idx > last_r:
            anchors.append((s_idx, r_idx))
            last_s = s_idx + anchor_len - 1
            last_r = r_idx + anchor_len - 1

    out: list[tuple[str, int, int, int, int]] = []
    prev_s = 0
    prev_r = 0
    for s_idx, r_idx in anchors:
        _emit_gap_opcodes(s_mid, r_mid, prev_s, s_idx, prev_r, r_idx, out)
        prev_s = s_idx + anchor_len
        prev_r = r_idx + anchor_len
    _emit_gap_opcodes(s_mid, r_mid, prev_s, len(s_mid), prev_r, len(r_mid), out)
    return out


def _compute_unicode_obfuscated_replacements(
    text: str, *, preserve_env_var_refs: bool = False
) -> list[tuple[int, int, str]]:
    shadow_parts: list[str] = []
    last = 0
    for m in _NON_ASCII_RUN_RE.finditer(text):
        if m.start() > last:
            shadow_parts.append(text[last : m.start()])
        for ch in m.group(0):
            if _is_obf_invisible_or_mark(ch):
                continue
            decomposed = unicodedata.normalize("NFKD", ch)
            for sub_ch in decomposed:
                if _is_obf_invisible_or_mark(sub_ch):
                    continue
                shadow_parts.append(sub_ch)
        last = m.end()
    if last < len(text):
        shadow_parts.append(text[last:])

    shadow = "".join(shadow_parts)
    if not shadow:
        return []

    redacted_shadow = _redact_string_ascii(
        shadow, preserve_env_var_refs=preserve_env_var_refs
    )
    if redacted_shadow == shadow:
        return []

    orig_spans: list[tuple[int, int]] = []
    last = 0
    for m in _NON_ASCII_RUN_RE.finditer(text):
        for idx in range(last, m.start()):
            orig_spans.append((idx, idx + 1))
        for offset, ch in enumerate(m.group(0)):
            idx = m.start() + offset
            if _is_obf_invisible_or_mark(ch):
                continue
            decomposed = unicodedata.normalize("NFKD", ch)
            for sub_ch in decomposed:
                if _is_obf_invisible_or_mark(sub_ch):
                    continue
                orig_spans.append((idx, idx + 1))
        last = m.end()
    for idx in range(last, len(text)):
        orig_spans.append((idx, idx + 1))

    shadow_tokens, shadow_tok_spans = _tokenize_for_redaction_diff(shadow)
    redacted_tokens, _ = _tokenize_for_redaction_diff(redacted_shadow)

    prefix = 0
    limit = min(len(shadow_tokens), len(redacted_tokens))
    while prefix < limit and shadow_tokens[prefix] == redacted_tokens[prefix]:
        prefix += 1
    suffix = 0
    while (
        suffix < (limit - prefix)
        and shadow_tokens[len(shadow_tokens) - 1 - suffix]
        == redacted_tokens[len(redacted_tokens) - 1 - suffix]
    ):
        suffix += 1

    s_mid = shadow_tokens[prefix : len(shadow_tokens) - suffix]
    r_mid = redacted_tokens[prefix : len(redacted_tokens) - suffix]
    opcodes = _bounded_diff_opcodes(s_mid, r_mid)

    replacements: list[tuple[int, int, str]] = []
    for tag, i1_rel, i2_rel, j1_rel, j2_rel in opcodes:
        if tag == "equal":
            continue
        i1 = prefix + i1_rel
        i2 = prefix + i2_rel
        j1 = prefix + j1_rel
        j2 = prefix + j2_rel
        repl_text = "".join(redacted_tokens[j1:j2])
        if tag == "insert":
            ins_pos = (
                orig_spans[shadow_tok_spans[i1][0]][0]
                if i1 < len(shadow_tok_spans)
                else len(text)
            )
            replacements.append((ins_pos, ins_pos, repl_text))
            continue
        s_start = shadow_tok_spans[i1][0]
        s_end = shadow_tok_spans[i2 - 1][1]
        r_start = orig_spans[s_start][0]
        r_end = orig_spans[s_end - 1][1]
        next_orig_start = orig_spans[s_end][0] if s_end < len(orig_spans) else len(text)
        while r_end < next_orig_start and _is_obf_invisible_or_mark(text[r_end]):
            r_end += 1
        replacements.append((r_start, r_end, repl_text))

    replacements.sort(key=lambda item: (item[0], item[1]))
    return replacements


def _apply_replacements(text: str, replacements: list[tuple[int, int, str]]) -> str:
    if not replacements:
        return text
    out_parts: list[str] = []
    cursor = 0
    for r_start, r_end, repl in replacements:
        if r_start < cursor:
            continue
        if r_start > cursor:
            out_parts.append(text[cursor:r_start])
        out_parts.append(repl)
        cursor = r_end
    if cursor < len(text):
        out_parts.append(text[cursor:])
    return "".join(out_parts)


def _redact_unicode_obfuscated_chunk(
    text: str, *, preserve_env_var_refs: bool = False
) -> str:
    replacements = _compute_unicode_obfuscated_replacements(
        text, preserve_env_var_refs=preserve_env_var_refs
    )
    return _apply_replacements(text, replacements)


def _redact_unicode_obfuscated_tokens(
    text: str,
    *,
    preserve_env_var_refs: bool = False,
    _ranges: list[tuple[int, int]] | None = None,
    _edits_out: list[tuple[int, int, int]] | None = None,
) -> str:
    """Scrub fullwidth/NFKD-equivalent and invisible/combining-split secret tokens."""
    if not text or text.isascii():
        return text

    n = len(text)
    if n <= 4096:
        if not _has_obfuscating_unicode(text):
            return text
        return _redact_unicode_obfuscated_chunk(
            text, preserve_env_var_refs=preserve_env_var_refs
        )

    scan_ranges = _ranges if _ranges is not None else [(0, n)]
    hit_spans: list[tuple[int, int]] = []
    non_obf_seen: set[str] = set()
    for rs, re_ in scan_ranges:
        for m in _POSSIBLE_OBF_UNICODE_RE.finditer(text, rs, re_):
            ch = m.group(0)
            if ch in non_obf_seen:
                continue
            if not _is_obfuscating_unicode_char(ch):
                non_obf_seen.add(ch)
                continue
            hit_spans.append((m.start(), m.end()))

    latin_hits = _find_latin_accent_secret_hints(
        text, first_only=False, _ranges=scan_ranges
    )
    if latin_hits:
        hit_spans.extend(latin_hits)
    if not hit_spans:
        return text
    if latin_hits and len(hit_spans) > 1:
        hit_spans.sort()

    windows: list[tuple[int, int]] = []
    for h_start, h_end in hit_spans:
        if windows and h_start <= windows[-1][1] and h_end + 4096 <= windows[-1][1]:
            continue
        w_start = max(0, h_start - 2048)
        walk_floor = max(0, w_start - 128)
        while (
            w_start > walk_floor
            and text[w_start - 1] in _ASCII_KEY_CHARS
            and text[w_start] in _ASCII_KEY_CHARS
        ):
            w_start -= 1
        mark_floor = max(0, w_start - 128)
        while w_start > mark_floor and _is_obf_invisible_or_mark(text[w_start]):
            w_start -= 1
        w_end = min(n, h_end + 4096)
        dash_idx = text.find("-----", w_start, w_end)
        if dash_idx != -1:
            w_end = min(n, max(w_end, dash_idx + 16384))
        if windows and w_start <= windows[-1][1]:
            windows[-1] = (windows[-1][0], max(windows[-1][1], w_end))
        else:
            windows.append((w_start, w_end))

    if not windows:
        return text

    out_parts: list[str] = []
    cursor = 0
    changed = False
    max_slice = 8192
    lookahead = 1024
    max_expand = 65536
    win_idx = 0
    while win_idx < len(windows):
        w_start, w_end = windows[win_idx]
        win_idx += 1
        if w_start < cursor:
            w_start = cursor
        if w_start >= w_end:
            continue
        if w_start > cursor:
            out_parts.append(text[cursor:w_start])
            cursor = w_start
        cur = w_start
        while cur < w_end:
            if w_end - cur <= max_slice + lookahead:
                cut = w_end
                probe_end = w_end
            else:
                cut = _next_obf_window_split(text, cur, w_end, max_slice=max_slice)
                probe_end = w_end if cut >= w_end else min(w_end, cut + lookahead)

            probe_chunk = text[cur:probe_end]
            repls = _compute_unicode_obfuscated_replacements(
                probe_chunk, preserve_env_var_refs=preserve_env_var_refs
            )

            while probe_end < n and (probe_end - cur) < max_expand and repls:
                _last_r_start, last_r_end, _ = repls[-1]
                need_window_extend = (probe_end >= w_end) and (
                    last_r_end >= len(probe_chunk) - 64
                )
                need_slice_extend = False
                if not need_window_extend and probe_end < w_end:
                    rel_cut = cut - cur
                    safe_m = len(probe_chunk) - 64
                    prev_end = 0
                    for rs, re_, _ in repls:
                        if re_ <= rel_cut:
                            prev_end = max(prev_end, re_)
                            continue
                        if rs <= rel_cut + 256 and re_ > safe_m:
                            if prev_end == 0 and rs <= 512:
                                need_slice_extend = True
                        break
                need_multiline_extend = False
                if not (need_window_extend or need_slice_extend):
                    rel_limit = len(probe_chunk) if probe_end >= w_end else (cut - cur + 256)
                    p_len = len(probe_chunk)
                    tail_end = min(n, cur + max_expand)
                    for rs, re_, repl in repls:
                        if rs > rel_limit:
                            break
                        if (
                            re_ < p_len
                            and probe_chunk[re_] in ("\n", "\r")
                            and repl.endswith("<REDACTED>")
                            and (
                                (
                                    rs > 0
                                    and probe_chunk[rs - 1] in ('"', "'")
                                    and probe_chunk[rs - 1] in text[probe_end:tail_end]
                                )
                                or ('"<REDACTED>' in repl and '"' in text[probe_end:tail_end])
                                or ("'<REDACTED>" in repl and "'" in text[probe_end:tail_end])
                            )
                        ):
                            need_multiline_extend = True
                            break
                if not (need_window_extend or need_slice_extend or need_multiline_extend):
                    break
                new_probe_end = min(n, cur + max_expand, probe_end + 8192)
                if new_probe_end <= probe_end:
                    break
                probe_end = new_probe_end
                if probe_end > w_end:
                    w_end = probe_end
                    while win_idx < len(windows) and windows[win_idx][0] <= w_end:
                        w_end = max(w_end, windows[win_idx][1])
                        win_idx += 1
                probe_chunk = text[cur:probe_end]
                repls = _compute_unicode_obfuscated_replacements(
                    probe_chunk, preserve_env_var_refs=preserve_env_var_refs
                )
                if probe_end >= w_end:
                    cut = w_end

            if cut >= w_end:
                if repls:
                    redacted_chunk = _apply_replacements(probe_chunk, repls)
                    if redacted_chunk != probe_chunk:
                        changed = True
                        if _edits_out is not None:
                            local_cur = 0
                            for r_start, r_end, repl in repls:
                                if r_start < local_cur:
                                    continue
                                if probe_chunk[r_start:r_end] != repl:
                                    _edits_out.append((cur + r_start, cur + r_end, len(repl)))
                                local_cur = r_end
                    out_parts.append(redacted_chunk)
                else:
                    out_parts.append(probe_chunk)
                cur = w_end
                cursor = w_end
                break

            rel_cut = cut - cur
            commit_rel = rel_cut
            if repls:
                safe_margin = len(probe_chunk) - 64 if probe_end < w_end else len(probe_chunk)
                last_committed_end = 0
                for r_start, r_end, _repl in repls:
                    if r_end <= commit_rel:
                        last_committed_end = max(last_committed_end, r_end)
                        continue
                    if r_start <= commit_rel + 256:
                        if r_end <= safe_margin:
                            commit_rel = r_end
                            if (
                                commit_rel < safe_margin
                                and r_start > 0
                                and probe_chunk[r_start - 1] in ('"', "'")
                                and probe_chunk[commit_rel] == probe_chunk[r_start - 1]
                            ):
                                commit_rel += 1
                            last_committed_end = max(last_committed_end, commit_rel)
                        else:
                            if 0 < last_committed_end < r_start:
                                commit_rel = last_committed_end
                            elif r_start > 512:
                                back = r_start - 256
                                while back > 1 and (
                                    _is_obf_invisible_or_mark(probe_chunk[back])
                                    or (
                                        probe_chunk[back - 1] in _ASCII_KEY_CHARS
                                        and probe_chunk[back] in _ASCII_KEY_CHARS
                                    )
                                ):
                                    back -= 1
                                commit_rel = max(1, min(commit_rel, back))
                            else:
                                commit_rel = len(probe_chunk)
                            break
                    else:
                        break
                committed_repls = [r for r in repls if r[1] <= commit_rel]
                head_orig = probe_chunk[:commit_rel]
                head_redacted = _apply_replacements(head_orig, committed_repls)
                if head_redacted != head_orig:
                    changed = True
                    if _edits_out is not None:
                        local_cur = 0
                        for r_start, r_end, repl in committed_repls:
                            if r_start < local_cur:
                                continue
                            if head_orig[r_start:r_end] != repl:
                                _edits_out.append((cur + r_start, cur + r_end, len(repl)))
                            local_cur = r_end
                out_parts.append(head_redacted)
            else:
                out_parts.append(probe_chunk[:commit_rel])
            cur += commit_rel
            cursor = cur

    if not changed:
        return text
    if cursor < n:
        out_parts.append(text[cursor:])
    return "".join(out_parts)
