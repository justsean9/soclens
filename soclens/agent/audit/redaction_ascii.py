"""Fast-path ASCII secret redaction orchestrator and byte-slice trigger scanner."""

from __future__ import annotations

import re
import unicodedata

from .redaction_headers import (
    _redact_bearer_schemes,
    _redact_header_kvs,
)
from .redaction_quotes import (
    _redact_pem_blocks,
    _redact_quoted_assignments,
    _redact_quoted_fields,
    _redact_url_query_secrets,
    _shift_ranges,
)
from .types import (
    _JWT_RE,
    _REDACTED_PLACEHOLDER_RE,
    _URL_USERINFO_RE,
    _VAULT_TOKEN_RE,
    _VAULT_URI_RE,
    _VENDOR_PREFIX_RE,
)


def _tokenize_for_redaction_diff(text: str) -> tuple[list[str], list[tuple[int, int]]]:
    tokens: list[str] = []
    spans: list[tuple[int, int]] = []
    pos = 0
    for m in _REDACTED_PLACEHOLDER_RE.finditer(text):
        for i in range(pos, m.start()):
            tokens.append(text[i])
            spans.append((i, i + 1))
        tokens.append(m.group(0))
        spans.append((m.start(), m.end()))
        pos = m.end()
    for i in range(pos, len(text)):
        tokens.append(text[i])
        spans.append((i, i + 1))
    return tokens, spans


_NON_ASCII_RUN_RE = re.compile(r"[^\x00-\x7f]+")
_POSSIBLE_OBF_UNICODE_RE = re.compile(
    r"[^\x00-\x7f\u00c0-\u0131\u0134-\u013e\u0141-\u0148\u014a-\u017e"
    r"\u0400-\u0482\u2013-\u2015\u2600-\u27bf\u3041-\u3096\u30a1-\u30ff\u4e00-\u9fff"
    r"\uac00-\ud7af\U0001f300-\U0001faff]"
)

_SENSITIVE_ROOTS_BYTES: tuple[bytes, ...] = (
    b"auth",
    b"api",
    b"tok",
    b"sec",
    b"pass",
    b"bear",
    b"priv",
    b"cred",
    b"sig",
    b"dsn",
    b"vault",
    b"jwt",
    b"key",
)


_CROSS_BOUNDARY_KV_RE = re.compile(
    r"[A-Za-z0-9_\u00c0-\u017e-]*+(?:\\*+[\"'])?+[ \t\r\n]*+[:=]"
)
_CROSS_BOUNDARY_USERINFO_RE = re.compile(r"[^/\s\"'@<>]*+@")


def _find_triggered_slices(
    text: str,
) -> tuple[list[tuple[int, int]], bool, bool, bool]:
    n = len(text)
    slice_size = 65536
    step = 61440
    has_sep_global = False
    has_at_global = False
    any_bearer = False
    any_lit = False
    kv_slices: list[tuple[int, int]] = []
    uri_slices: list[tuple[int, int]] = []
    other_slices: list[tuple[int, int]] = []

    for start in range(0, n, step):
        end = min(n, start + slice_size)
        chunk = text[start:end]
        if chunk.isascii():
            al = chunk.encode("ascii").lower()
        else:
            al = unicodedata.normalize("NFKD", chunk).encode("ascii", "ignore").lower()

        if not has_sep_global and (b":" in al or b"=" in al):
            has_sep_global = True
        if not has_at_global and b"@" in al:
            has_at_global = True

        has_p = b"p" in al
        has_k = b"k" in al
        has_s = b"s" in al
        has_v = b"v" in al
        has_b = b"b" in al
        has_root = (
            (b"u" in al and b"auth" in al)
            or (has_p and ((b"a" in al and b"api" in al) or (has_s and b"pass" in al) or (has_v and b"priv" in al)))
            or (has_k and (b"tok" in al or b"key" in al))
            or (has_b and b"bear" in al)
            or (has_v and b"vault" in al)
            or (has_s and ((b"c" in al and b"sec" in al) or (b"g" in al and b"sig" in al) or (b"d" in al and b"dsn" in al)))
            or (b"r" in al and b"d" in al and b"cred" in al)
            or (b"j" in al and b"jwt" in al)
        )
        if has_root:
            kv_slices.append((start, end))

        has_uri_sep = b"://" in al
        if has_uri_sep:
            uri_slices.append((start, end))

        slice_bearer = (has_b and b"bearer" in al) or (has_p and has_k and b"apitoken" in al)
        if slice_bearer:
            any_bearer = True

        has_dash = b"-" in al
        has_under = b"_" in al
        slice_lit = (
            (
                has_dash
                and (
                    (has_k and b"sk-" in al)
                    or (has_p and b"glpat-" in al)
                    or (b"x" in al and b"xox" in al)
                    or b"-----begin" in al
                )
            )
            or (
                has_under
                and (
                    (
                        b"gh" in al
                        and (
                            b"ghp_" in al
                            or b"gho_" in al
                            or b"ghu_" in al
                            or b"ghs_" in al
                            or b"ghr_" in al
                        )
                    )
                    or (has_p and b"g" in al and b"github_pat_" in al)
                )
            )
            or (b"y" in al and b"eyj" in al)
            or (b"z" in al and b"aiza" in al)
            or (has_k and b"akia" in al)
            or (has_v and b"." in al and b"hvs." in al)
            or (has_uri_sep and has_v and b"vault://" in al)
        )
        if slice_lit:
            any_lit = True

        if slice_bearer or slice_lit:
            other_slices.append((start, end))

        if end >= n:
            break

    any_kv = (has_sep_global and bool(kv_slices)) or (has_at_global and bool(uri_slices))
    active: list[tuple[int, int]] = []
    if other_slices:
        active.extend(other_slices)
    if has_sep_global and kv_slices:
        active.extend(kv_slices)
    if has_at_global and uri_slices:
        active.extend(uri_slices)

    if not active:
        return [], False, False, False

    if len(active) > 1:
        active.sort()
    merged: list[tuple[int, int]] = []
    for rs, re_ in active:
        if merged and rs <= merged[-1][1]:
            if re_ > merged[-1][1]:
                merged[-1] = (merged[-1][0], re_)
        else:
            merged.append((rs, re_))
    if merged and (has_sep_global or (has_at_global and uri_slices)):
        lim_max = 65536
        extended = False
        for idx, (rs, re_) in enumerate(merged):
            if re_ >= n:
                continue
            new_re = re_
            lim = min(n, re_ + lim_max)
            if has_sep_global:
                kv_m = _CROSS_BOUNDARY_KV_RE.match(text, re_, lim)
                if kv_m is not None:
                    new_re = max(new_re, min(n, kv_m.end() + 256))
            if has_at_global and uri_slices:
                u_m = _CROSS_BOUNDARY_USERINFO_RE.match(text, re_, lim)
                if u_m is not None:
                    new_re = max(new_re, min(n, u_m.end() + 256))
            if new_re > re_:
                merged[idx] = (rs, new_re)
                extended = True
        if extended and len(merged) > 1:
            remerged: list[tuple[int, int]] = []
            for rs, re_ in merged:
                if remerged and rs <= remerged[-1][1]:
                    if re_ > remerged[-1][1]:
                        remerged[-1] = (remerged[-1][0], re_)
                else:
                    remerged.append((rs, re_))
            merged = remerged
    return merged, any_kv, any_bearer, any_lit

_BEARER_EXACT_RE = re.compile(r"[Bb][Ee][Aa][Rr][Ee][Rr][ \t]")
_APITOKEN_EXACT_RE = re.compile(r"[Aa][Pp][Ii][Tt][Oo][Kk][Ee][Nn][ \t]")


def _redact_string_ascii(
    text: str,
    *,
    preserve_env_var_refs: bool = False,
    _ranges: list[tuple[int, int]] | None = None,
    _any_kv: bool = True,
    _any_bearer: bool = True,
    _any_lit: bool = True,
) -> str:
    if not text:
        return text
    out = text
    kv_ranges = _ranges if (_ranges is not None and len(out) > 4096) else None
    if kv_ranges is not None:
        has_colon = any(out.find(":", rs, re_) != -1 for rs, re_ in kv_ranges)
        has_eq = any(out.find("=", rs, re_) != -1 for rs, re_ in kv_ranges)
        has_uri = has_colon and any(out.find("://", rs, re_) != -1 for rs, re_ in kv_ranges)
    else:
        has_colon = ":" in out
        has_eq = "=" in out
        has_uri = has_colon and ("://" in out)
    if has_uri and "@" in out:
        prev = out
        out = _URL_USERINFO_RE.sub(r"\1://\2:<REDACTED>@", out)
        if out is not prev:
            if kv_ranges is not None and len(out) > 4096:
                kv_ranges, _any_kv, _any_bearer, _any_lit = _find_triggered_slices(out)
                if not kv_ranges:
                    return out
                has_colon = any(out.find(":", rs, re_) != -1 for rs, re_ in kv_ranges)
                has_eq = any(out.find("=", rs, re_) != -1 for rs, re_ in kv_ranges)
                has_uri = has_colon and any(out.find("://", rs, re_) != -1 for rs, re_ in kv_ranges)
            elif len(out) <= 4096:
                kv_ranges = None
                has_colon = ":" in out
                has_eq = "=" in out
                has_uri = has_colon and ("://" in out)
                _any_kv = _any_bearer = _any_lit = True

    if (_any_kv or len(out) <= 4096) and (has_colon or has_eq):
        if kv_ranges is not None and len(out) > 4096:
            has_q = any(
                out.find('"', rs, re_) != -1 or out.find("'", rs, re_) != -1
                for rs, re_ in kv_ranges
            )
        else:
            has_q = '"' in out or "'" in out
        if has_colon and has_q:
            edits: list[tuple[int, int, int]] = []
            prev = out
            out = _redact_quoted_fields(
                out,
                preserve_env_var_refs=preserve_env_var_refs,
                _scan_ranges=kv_ranges if len(out) > 4096 else None,
                _edits_out=edits if (kv_ranges is not None and len(out) > 4096) else None,
            )
            if out is not prev:
                if len(out) <= 4096:
                    kv_ranges = None
                    has_colon = ":" in out
                    has_eq = "=" in out
                    has_uri = has_colon and ("://" in out)
                    _any_kv = _any_bearer = _any_lit = True
                elif kv_ranges is not None and edits:
                    kv_ranges = _shift_ranges(kv_ranges, edits, len(out))
        if (has_eq or has_colon) and has_q:
            edits = []
            prev = out
            out = _redact_quoted_assignments(
                out,
                preserve_env_var_refs=preserve_env_var_refs,
                _scan_ranges=kv_ranges if len(out) > 4096 else None,
                _edits_out=edits if (kv_ranges is not None and len(out) > 4096) else None,
            )
            if out is not prev:
                if len(out) <= 4096:
                    kv_ranges = None
                    has_colon = ":" in out
                    has_eq = "=" in out
                    has_uri = has_colon and ("://" in out)
                    _any_kv = _any_bearer = _any_lit = True
                elif kv_ranges is not None and edits:
                    kv_ranges = _shift_ranges(kv_ranges, edits, len(out))

    if (_any_lit or len(out) <= 4096) and (
        "-----BEGIN " in out
        if (kv_ranges is None or len(out) <= 4096)
        else any(out.find("-----BEGIN ", rs, re_) != -1 for rs, re_ in kv_ranges)
    ):
        prev = out
        out = _redact_pem_blocks(out)
        if out is not prev:
            if kv_ranges is not None and len(out) > 4096:
                kv_ranges, _any_kv, _any_bearer, _any_lit = _find_triggered_slices(out)
                if not kv_ranges:
                    return out
                has_colon = any(out.find(":", rs, re_) != -1 for rs, re_ in kv_ranges)
                has_eq = any(out.find("=", rs, re_) != -1 for rs, re_ in kv_ranges)
                has_uri = has_colon and any(out.find("://", rs, re_) != -1 for rs, re_ in kv_ranges)
            elif len(out) <= 4096:
                kv_ranges = None
                has_colon = ":" in out
                has_eq = "=" in out
                has_uri = has_colon and ("://" in out)
                _any_kv = _any_bearer = _any_lit = True

    if (_any_kv or len(out) <= 4096) and has_eq:
        if kv_ranges is not None and len(out) > 4096:
            has_qsep = any(
                out.find("?", rs, re_) != -1
                or out.find("&", rs, re_) != -1
                or out.find(";", rs, re_) != -1
                for rs, re_ in kv_ranges
            )
        else:
            has_qsep = "?" in out or "&" in out or ";" in out
        if has_qsep:
            edits = []
            prev = out
            out = _redact_url_query_secrets(
                out,
                preserve_env_var_refs=preserve_env_var_refs,
                _scan_ranges=kv_ranges if len(out) > 4096 else None,
                _edits_out=edits if (kv_ranges is not None and len(out) > 4096) else None,
            )
            if out is not prev:
                if len(out) <= 4096:
                    kv_ranges = None
                    has_colon = ":" in out
                    has_eq = "=" in out
                    has_uri = has_colon and ("://" in out)
                    _any_kv = _any_bearer = _any_lit = True
                elif kv_ranges is not None and edits:
                    kv_ranges = _shift_ranges(kv_ranges, edits, len(out))

    if (_any_kv or len(out) <= 4096) and (has_colon or has_eq):
        edits = []
        prev = out
        out = _redact_header_kvs(
            out,
            preserve_env_var_refs=preserve_env_var_refs,
            _scan_ranges=kv_ranges if len(out) > 4096 else None,
            _edits_out=edits if (kv_ranges is not None and len(out) > 4096) else None,
        )
        if out is not prev:
            if len(out) <= 4096:
                kv_ranges = None
                has_colon = ":" in out
                has_eq = "=" in out
                has_uri = has_colon and ("://" in out)
                _any_kv = _any_bearer = _any_lit = True
            elif kv_ranges is not None and edits:
                kv_ranges = _shift_ranges(kv_ranges, edits, len(out))

    if _any_bearer or len(out) <= 4096:
        if len(out) <= 4096:
            if " " in out or "\t" in out:
                low = out.lower()
                if "bearer" in low or "apitoken" in low:
                    out = _redact_bearer_schemes(out, preserve_env_var_refs=preserve_env_var_refs)
        else:
            b_ranges = kv_ranges if kv_ranges is not None else [(0, len(out))]
            has_bearer_hit = any(
                (out.find(" ", rs, re_) != -1 or out.find("\t", rs, re_) != -1)
                and (
                    _BEARER_EXACT_RE.search(out, rs, re_) is not None
                    or _APITOKEN_EXACT_RE.search(out, rs, re_) is not None
                )
                for rs, re_ in b_ranges
            )
            if has_bearer_hit:
                out = _redact_bearer_schemes(
                    out,
                    preserve_env_var_refs=preserve_env_var_refs,
                    _scan_ranges=kv_ranges,
                )

    if _any_lit or len(out) <= 4096:
        if kv_ranges is not None and len(out) > 4096:
            has_jwt = any(out.find("eyJ", rs, re_) != -1 for rs, re_ in kv_ranges)
            has_vendor = any(
                out.find("sk-", rs, re_) != -1
                or out.find("AIza", rs, re_) != -1
                or out.find("gh", rs, re_) != -1
                or out.find("github_pat_", rs, re_) != -1
                or out.find("glpat-", rs, re_) != -1
                or out.find("AKIA", rs, re_) != -1
                or out.find("xox", rs, re_) != -1
                for rs, re_ in kv_ranges
            )
            has_hvs = any(out.find("hvs.", rs, re_) != -1 for rs, re_ in kv_ranges)
        else:
            has_jwt = "eyJ" in out
            has_vendor = (
                "sk-" in out
                or "AIza" in out
                or "gh" in out
                or "github_pat_" in out
                or "glpat-" in out
                or "AKIA" in out
                or "xox" in out
            )
            has_hvs = "hvs." in out
        if has_jwt:
            out = _JWT_RE.sub("<REDACTED_JWT>", out)
        if has_vendor:
            out = _VENDOR_PREFIX_RE.sub("<REDACTED>", out)
    else:
        has_hvs = False
    if has_uri:
        out = _VAULT_URI_RE.sub("<REDACTED>", out)
    if has_hvs:
        out = _VAULT_TOKEN_RE.sub("<REDACTED>", out)
    return out
