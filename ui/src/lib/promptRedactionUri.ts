/**
 * Strictly linear-time O(n) URI authority and schemeless `user:pass@host` redaction helpers,
 * mirroring `crates/soclens-core/src/redaction/credentials.rs`.
 *
 * All boundary checks (query chains, trailing bare-email lookahead, hostname validation) are
 * bounded O(1) and fail closed whenever an adversarial token could hide a trailing `@host`.
 */

const HOST_PREFIX_RE =
  /^(?:localhost(?=$|[:/?#&\s"'<>),;\]}])|\[[0-9a-fA-F:.]+\]|\d{1,3}(?:\.\d{1,3}){3}|[A-Za-z0-9_-]+\.[A-Za-z0-9_.-]+|[A-Za-z0-9-]+:\d{1,5}(?=$|[/?#&\s"'<>),;\]}]))/i;
const PCT_HOST_PREFIX_RE =
  /^(?:localhost(?=$|%3a|%2f|%3f|%23|%26|%3b|[:/?#&\s"'<>),;\]}])|\[[0-9a-fA-F:.]+\]|%5b(?:[0-9a-fA-F.]|%3a)+%5d|\d{1,3}(?:\.\d{1,3}){3}|[A-Za-z0-9_-]+\.[A-Za-z0-9_.-]+|[A-Za-z0-9-]+(?:%3a|:)\d{1,5}(?=$|%2f|%3f|%23|%26|%3b|[/?#&\s"'<>),;\]}]))/i;

const PCT_HARD_STOPS = new Set(["2f", "5c", "3f", "23", "22", "27", "3c", "3e", "20", "09", "0a", "0d"]);
const PCT_SOFT_CHAR: Record<string, string> = { "26": "&", "3b": ";", "2c": ",", "29": ")", "5d": "]", "7d": "}" };
const PCT_SCHEMELESS_STOPS = new Set([...PCT_HARD_STOPS, ...Object.keys(PCT_SOFT_CHAR), "3d", "28", "5b", "7b"]);
const PCT_QUERY_PATH_DELIMS = new Set(["2f", "5c", "3a", "3f", "23"]);

export function isWhitespace(ch: string): boolean {
  return ch === " " || ch === "\t" || ch === "\r" || ch === "\n";
}

function isAsciiAlpha(c: number): boolean {
  return (c >= 65 && c <= 90) || (c >= 97 && c <= 122);
}

function isAsciiDigit(c: number): boolean {
  return c >= 48 && c <= 57;
}

function isHexDigit(c: number): boolean {
  return isAsciiDigit(c) || (c >= 65 && c <= 70) || (c >= 97 && c <= 102);
}

function isPctEscapeAt(input: string, idx: number): boolean {
  return (
    idx + 2 < input.length &&
    input.charCodeAt(idx) === 37 &&
    isHexDigit(input.charCodeAt(idx + 1)) &&
    isHexDigit(input.charCodeAt(idx + 2))
  );
}

function isSchemeChar(c: number): boolean {
  return isAsciiAlpha(c) || isAsciiDigit(c) || c === 43 || c === 45 || c === 46;
}

function isUserChar(c: number): boolean {
  return isAsciiAlpha(c) || isAsciiDigit(c) || c === 46 || c === 95 || c === 37 || c === 43 || c === 45;
}

function isEmailLocalChar(c: number): boolean {
  return isAsciiAlpha(c) || isAsciiDigit(c) || c === 46 || c === 95 || c === 43 || c === 45;
}

function isEmailDomainChar(c: number): boolean {
  return isAsciiAlpha(c) || isAsciiDigit(c) || c === 45 || c === 46;
}

function isHostBodyChar(c: number): boolean {
  return isEmailDomainChar(c) || c === 58;
}

function isTokenEndChar(ch: string): boolean {
  return isWhitespace(ch) || ch === '"' || ch === "'" || ch === "<" || ch === ">";
}

function isHardAuthorityStop(ch: string): boolean {
  return isTokenEndChar(ch) || ch === "/" || ch === "\\" || ch === "?" || ch === "#";
}

function isSoftAuthorityStop(ch: string): boolean {
  return ch === "&" || ch === ";" || ch === "," || ch === ")" || ch === "]" || ch === "}";
}

function isClosingPunct(ch: string): boolean {
  return ch === ")" || ch === "]" || ch === "}" || ch === "," || ch === ";" || ch === ".";
}

function isProtoRelPrefix(ch: string): boolean {
  return (
    isTokenEndChar(ch) ||
    isSoftAuthorityStop(ch) ||
    ch === "(" ||
    ch === "[" ||
    ch === "{" ||
    ch === "=" ||
    ch === "?" ||
    ch === "#"
  );
}

function isDigitsOnly(s: string, maxLen: number): boolean {
  if (s.length === 0 || s.length > maxLen) return false;
  for (let i = 0; i < s.length; i += 1) {
    if (!isAsciiDigit(s.charCodeAt(i))) return false;
  }
  return true;
}

function isValidDnsLabel(label: string): boolean {
  if (label.length === 0 || label.length > 63 || label.startsWith("-") || label.endsWith("-")) {
    return false;
  }
  for (let i = 0; i < label.length; i += 1) {
    const c = label.charCodeAt(i);
    if (!isAsciiAlpha(c) && !isAsciiDigit(c) && c !== 45) return false;
  }
  return true;
}

/**
 * Mirrors `is_complete_authority_host_before_amp` in `credentials.rs`.
 * Always called on bounded slices (<= 255 chars) with no backtracking regexes.
 */
function isCompleteHost(raw: string, allowSingleLabelPort: boolean): boolean {
  if (raw.length === 0 || raw.length > 255) return false;
  const candidate = raw.includes("%")
    ? raw.replace(/%3a/gi, ":").replace(/%5b/gi, "[").replace(/%5d/gi, "]")
    : raw;
  if (candidate.startsWith("[")) {
    const close = candidate.indexOf("]");
    if (close < 2) return false;
    const inner = candidate.slice(1, close);
    if (!inner.includes(":")) return false;
    for (let i = 0; i < inner.length; i += 1) {
      const c = inner.charCodeAt(i);
      if (!isHexDigit(c) && c !== 58 && c !== 46) return false;
    }
    const rest = candidate.slice(close + 1);
    return rest === "" || (rest.startsWith(":") && isDigitsOnly(rest.slice(1), 5));
  }
  let hostOnly = candidate;
  let hasPort = false;
  const colonIdx = candidate.lastIndexOf(":");
  if (colonIdx >= 0) {
    const port = candidate.slice(colonIdx + 1);
    if (!isDigitsOnly(port, 5)) return false;
    hostOnly = candidate.slice(0, colonIdx);
    if (hostOnly.includes(":")) return false;
    hasPort = true;
  }
  if (hostOnly.toLowerCase() === "localhost") return true;
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(hostOnly)) return true;
  const bare = hostOnly.endsWith(".") ? hostOnly.slice(0, -1) : hostOnly;
  const dotIdx = bare.lastIndexOf(".");
  if (dotIdx < 0) return allowSingleLabelPort && hasPort && isValidDnsLabel(bare);
  const tld = bare.slice(dotIdx + 1);
  if (tld.length < 2 || tld.length > 24) return false;
  for (let i = 0; i < tld.length; i += 1) {
    if (!isAsciiAlpha(tld.charCodeAt(i))) return false;
  }
  const labels = bare.split(".");
  return labels.length >= 2 && labels.every(isValidDnsLabel);
}

function isHostStart(input: string, lower: string, idx: number): boolean {
  if (idx >= input.length) return false;
  const c = input.charCodeAt(idx);
  return isAsciiAlpha(c) || isAsciiDigit(c) || c === 91 || c === 95 || (c === 37 && lower.startsWith("5b", idx + 1));
}

function findSchemeStart(input: string, colonIdx: number): number {
  let i = colonIdx;
  while (i > 0) {
    // Stop at `%XX` percent-escapes (e.g. `?next%3Dscheme://` or `%22scheme://`) so hex digits
    // like `3D` or `22` do not fuse into the scheme name.
    if (
      i >= 3 &&
      input.charCodeAt(i - 3) === 37 &&
      isHexDigit(input.charCodeAt(i - 2)) &&
      isHexDigit(input.charCodeAt(i - 1))
    ) {
      break;
    }
    if (!isSchemeChar(input.charCodeAt(i - 1))) break;
    i -= 1;
  }
  return i < colonIdx && isAsciiAlpha(input.charCodeAt(i)) ? i : -1;
}

function hasMatchingOpenBracket(
  input: string,
  lower: string,
  schemeStart: number,
  closeChar: string,
  isPctScheme: boolean,
): boolean {
  const openChar = closeChar === ")" ? "(" : closeChar === "]" ? "[" : "{";
  if (schemeStart > 0 && input[schemeStart - 1] === openChar) return true;
  if (isPctScheme && schemeStart >= 3) {
    return lower.startsWith(closeChar === ")" ? "%28" : closeChar === "]" ? "%5b" : "%7b", schemeStart - 3);
  }
  return false;
}

function isSafeTimestampTail(s: string): boolean {
  if (s.length === 0) return false;
  for (let i = 0; i < s.length; i += 1) {
    const c = s.charCodeAt(i);
    if (!isAsciiDigit(c) && c !== 58 && c !== 46 && c !== 90 && c !== 122 && c !== 43 && c !== 45) {
      return false;
    }
  }
  return true;
}

function isSafeTimestampBeforeAmp(user: string, beforeFirstAmp: string): boolean {
  return isDigitsOnly(user, 16) && isSafeTimestampTail(beforeFirstAmp);
}

function isStrictNumericTimestamp(value: string): boolean {
  const colonIdx = value.indexOf(":");
  if (colonIdx <= 0) return false;
  return isSafeTimestampBeforeAmp(value.slice(0, colonIdx), value.slice(colonIdx + 1));
}

function isOnlyClosingPunctToTokenEnd(input: string, start: number, limit: number): boolean {
  let p = start;
  while (p < limit && isClosingPunct(input[p])) p += 1;
  if (p >= input.length) return true;
  if (p >= limit) return false;
  return isTokenEndChar(input[p]);
}

function hasAtMarkerBeforeHardStop(
  input: string,
  lower: string,
  start: number,
  limit: number,
  isPctScheme: boolean,
): boolean {
  let p = start;
  while (p < limit) {
    const ch = input[p];
    if (isHardAuthorityStop(ch)) return false;
    if (ch === "@") return true;
    if (ch === "%" && p + 2 < input.length) {
      const code = lower.slice(p + 1, p + 3);
      if (isPctScheme && PCT_HARD_STOPS.has(code)) return false;
      if (code === "40") return true;
    }
    p += 1;
  }
  // Truncated at bounded limit -> fail closed (assume `@` could follow).
  return limit < input.length;
}

function isStrictBareEmail(local: string, domain: string): boolean {
  if (local.length === 0 || domain.length === 0 || domain.length > 255) return false;
  for (let i = 0; i < local.length; i += 1) {
    if (!isEmailLocalChar(local.charCodeAt(i))) return false;
  }
  for (let i = 0; i < domain.length; i += 1) {
    if (!isEmailDomainChar(domain.charCodeAt(i))) return false;
  }
  return isCompleteHost(domain, false);
}

/**
 * Validates that every chained `&key=val` (or `%26key%3dval` when `isPctScheme`) segment starting
 * at `start` up to the next hard authority stop / token end is strictly safe:
 * - No `@`/`%40` paired with `:` before `@`, a second `@`, non-email local/domain chars, or
 *   trailing `/ \ : ? #` (`%2f`/`%5c`/`%3a`/`%3f`/`%23`).
 * - No `:`/`%3a` inside a non-`@` value except strict numeric timestamps (`12:30`) or nested
 *   `scheme://` prefixes (whose `/` immediately stops authority scanning).
 * Bounded to <= 512 chars (O(1)); fails closed on truncation or malformed segments.
 */
function isSafeQueryChain(
  input: string,
  lower: string,
  start: number,
  isPctScheme: boolean,
): boolean {
  const len = input.length;
  const limit = Math.min(len, start + 512);
  let p = start;

  while (p < limit) {
    if (isHardAuthorityStop(input[p])) return true;
    if (isPctScheme && input[p] === "%" && p + 2 < len && PCT_HARD_STOPS.has(lower.slice(p + 1, p + 3))) {
      return true;
    }
    if (isOnlyClosingPunctToTokenEnd(input, p, limit)) return true;

    if (!isAsciiAlpha(input.charCodeAt(p))) return false;
    let k = p + 1;
    while (k < limit && k - p < 64) {
      const c = input.charCodeAt(k);
      if (!isAsciiAlpha(c) && !isAsciiDigit(c) && c !== 95 && c !== 45 && c !== 46) break;
      k += 1;
    }
    let valStart = -1;
    if (k < limit && input[k] === "=") {
      valStart = k + 1;
    } else if (isPctScheme && k + 2 < len && lower.startsWith("%3d", k)) {
      valStart = k + 3;
    } else {
      return false;
    }
    if (valStart >= len) return false;

    let v = valStart;
    let atPos = -1;
    let atLen = 0;
    let colonCount = 0;
    let hitChainSep = false;
    let nextP = len;
    let valEnd = valStart;

    while (v < limit) {
      const ch = input[v];
      if (isTokenEndChar(ch)) {
        valEnd = v;
        nextP = v;
        break;
      }
      if (ch === "/" || ch === "\\" || ch === "?" || ch === "#") {
        // After `@`, path/query/fragment indicates a URL credential (`a=1@evil.example/login`).
        if (atPos >= 0) return false;
        // Before `@`, only a single scheme `:` immediately before `/` or `\` is safe.
        if (colonCount > 0 && !(colonCount === 1 && (ch === "/" || ch === "\\") && v > valStart && input[v - 1] === ":")) {
          return false;
        }
        return true;
      }
      if (ch === "&") {
        valEnd = v;
        nextP = v + 1;
        hitChainSep = true;
        break;
      }
      if (isPctEscapeAt(input, v)) {
        const code = lower.slice(v + 1, v + 3);
        if (isPctScheme && PCT_HARD_STOPS.has(code)) {
          if (atPos >= 0) return false;
          if (colonCount > 0 && !(colonCount === 1 && lower.startsWith("%2f%2f", v) && v >= valStart + 3 && lower.startsWith("%3a", v - 3))) {
            return false;
          }
          return true;
        }
        if (isPctScheme && code === "26") {
          valEnd = v;
          nextP = v + 3;
          hitChainSep = true;
          break;
        }
        if (code === "40") {
          // Reject mixed raw-scheme `%40`, duplicate `@`, or `:` before `@`.
          if (!isPctScheme || atPos >= 0 || colonCount > 0) return false;
          atPos = v;
          atLen = 3;
          v += 3;
          continue;
        }
        if (code === "3a") {
          if (atPos >= 0) return false;
          colonCount += 1;
          v += 3;
          continue;
        }
        if (atPos >= 0 && PCT_QUERY_PATH_DELIMS.has(code)) return false;
        v += 3;
        continue;
      }
      if (ch === "%" && atPos >= 0) return false;
      if (ch === "@") {
        if (atPos >= 0 || colonCount > 0) return false;
        atPos = v;
        atLen = 1;
        v += 1;
        continue;
      }
      if (ch === ":") {
        if (atPos >= 0) return false;
        colonCount += 1;
        v += 1;
        continue;
      }
      if (isClosingPunct(ch) && isOnlyClosingPunctToTokenEnd(input, v, limit)) {
        valEnd = v;
        nextP = len;
        break;
      }
      v += 1;
    }

    if (v >= limit && limit < len && !hitChainSep && valEnd === valStart) return false;
    if (v >= len && !hitChainSep) {
      valEnd = len;
      nextP = len;
    }
    if (valEnd <= valStart) return false;

    if (atPos >= 0) {
      const local = input.slice(valStart, atPos);
      const domain = input.slice(atPos + atLen, valEnd);
      if (!isStrictBareEmail(local, domain)) return false;
    } else if (colonCount > 0) {
      if (!isStrictNumericTimestamp(input.slice(valStart, valEnd))) return false;
    }

    if (!hitChainSep) return true;
    p = nextP;
  }

  return p >= len;
}

/**
 * Returns true only when `input[start..]` immediately after `delimChar` (`)`/`]`/`}`/`,`/`;`)
 * cannot hide an authority `@host` credential:
 * - If no `@`/`%40` appears before the next hard stop (bounded 320 chars), returns true.
 * - If `delimChar` is `)`/`]`/`}`, requires a comma separator (`skippedComma`) before accepting a
 *   single strict bare `local@domain` email (so `(scheme://tok.example)Secret@evil.example)` is
 *   never exempted, while `(scheme://evil.example.test),ops@example.com` is preserved).
 * - If `delimChar` is `,` (only reached after `@`), accepts a single strict bare email ending at
 *   token end (plus optional trailing closing punctuation).
 * - If `delimChar` is `;` (only reached after `@`), never accepts an `@`/`%40` ahead.
 */
function followedByBareEmailOrEnd(
  input: string,
  lower: string,
  start: number,
  delimChar: string,
  isPctScheme: boolean,
): boolean {
  const len = input.length;
  const limit = Math.min(len, start + 320);
  if (start >= len || isHardAuthorityStop(input[start])) return true;
  if (isPctScheme && input[start] === "%" && start + 2 < len && PCT_HARD_STOPS.has(lower.slice(start + 1, start + 3))) {
    return true;
  }

  // If there is no `@`/`%40` anywhere before the next hard stop, authority scanning cannot match one.
  if (!hasAtMarkerBeforeHardStop(input, lower, start, limit, isPctScheme)) return true;

  // Never exempt a `;`-separated token that still contains `@`/`%40`.
  if (delimChar === ";") return false;

  let p = start;
  let allowEmail = delimChar === ",";
  if (!allowEmail) {
    // For closing brackets `)`/`]`/`}`, require an explicit `,` separator (never `&` or glue).
    let skipped = 0;
    while (p < limit && skipped < 4) {
      const ch = input[p];
      if (ch === ",") {
        allowEmail = true;
        p += 1;
        break;
      }
      if (ch === ")" || ch === "]" || ch === "}") {
        p += 1;
        skipped += 1;
        continue;
      }
      if (isPctScheme && ch === "%" && p + 2 < len) {
        const code = lower.slice(p + 1, p + 3);
        if (code === "2c") {
          allowEmail = true;
          p += 3;
          break;
        }
        if (code === "29" || code === "5d" || code === "7d") {
          p += 3;
          skipped += 1;
          continue;
        }
      }
      break;
    }
  }
  if (!allowEmail || p >= limit) return false;

  // Match strictly one bare `local@domain` email extending to token end (or trailing closing punct).
  let q = p;
  while (q < limit && isEmailLocalChar(input.charCodeAt(q))) q += 1;
  if (q === p || q >= limit) return false;

  let atLen = 0;
  if (input[q] === "@") {
    atLen = 1;
  } else if (isPctScheme && q + 2 < len && lower.startsWith("%40", q)) {
    atLen = 3;
  } else {
    return false;
  }
  const domStart = q + atLen;
  let d = domStart;
  while (d < limit && isEmailDomainChar(input.charCodeAt(d))) d += 1;
  if (d === domStart) return false;

  const domain = input.slice(domStart, d);
  if (!isCompleteHost(domain, false)) return false;
  if (d >= len) return true;
  if (d >= limit) return false;
  if (isTokenEndChar(input[d])) return true;
  return isOnlyClosingPunctToTokenEnd(input, d, limit);
}

function redactUserinfoSegment(userinfo: string, uiLower: string): string | null {
  const encColon = uiLower.indexOf("%3a");
  const rawColon = uiLower.indexOf(":");
  const sep =
    encColon >= 0 && (rawColon < 0 || encColon < rawColon)
      ? { idx: encColon, len: 3 }
      : rawColon >= 0
        ? { idx: rawColon, len: 1 }
        : null;
  if (sep) {
    const pass = userinfo.slice(sep.idx + sep.len);
    if (!pass || pass === "[REDACTED]") return null;
    return `${userinfo.slice(0, sep.idx + sep.len)}[REDACTED]`;
  }
  if (!userinfo || userinfo === "[REDACTED]") return null;
  return "[REDACTED]";
}

/**
 * Single-pass O(n) authority userinfo redactor handling raw (`scheme://`, `scheme:/`,
 * protocol-relative `//`), percent-encoded (`scheme%3A%2F%2F`), and mixed encodings
 * (e.g. `scheme://u:pw%40host/x` and `scheme%3A%2F%2Fu%3Apw@host%2Fx`).
 */
function redactAuthorityUserinfo(input: string, lower: string): string {
  const len = input.length;
  let out = "";
  let emit = 0;
  let i = 0;
  let qCursor = 0;
  let tokenHasQuery = false;

  const syncTokenHasQuery = (target: number): boolean => {
    while (qCursor < target) {
      const c = input[qCursor];
      if (isTokenEndChar(c)) {
        tokenHasQuery = false;
      } else if (c === "?" || c === "#") {
        tokenHasQuery = true;
      } else if (isPctEscapeAt(input, qCursor)) {
        const code = lower.slice(qCursor + 1, qCursor + 3);
        if (code === "3f" || code === "23") {
          tokenHasQuery = true;
        } else if (code === "22" || code === "27" || code === "3c" || code === "3e" || code === "09" || code === "0a" || code === "0d") {
          tokenHasQuery = false;
        }
        qCursor += 3;
        continue;
      }
      qCursor += 1;
    }
    return tokenHasQuery;
  };

  while (i < len) {
    let authStart = -1;
    let schemeStart = i;
    let isPctScheme = false;
    const ch = input[i];

    if (ch === ":" && i + 1 < len && (input[i + 1] === "/" || input[i + 1] === "\\")) {
      const found = findSchemeStart(input, i);
      if (found >= 0) {
        let s = i + 1;
        while (s < len && (input[s] === "/" || input[s] === "\\")) s += 1;
        authStart = s;
        schemeStart = found;
      }
    } else if (ch === "%" && lower.startsWith("%3a%2f%2f", i)) {
      const found = findSchemeStart(input, i);
      if (found >= 0) {
        let s = i + 9;
        while (s + 2 < len && (lower.startsWith("%2f", s) || lower.startsWith("%5c", s))) s += 3;
        authStart = s;
        schemeStart = found;
        isPctScheme = true;
      }
    } else if (ch === "/" && i + 1 < len && input[i + 1] === "/" && (i === 0 || isProtoRelPrefix(input[i - 1]))) {
      authStart = i + 2;
      schemeStart = i;
    }

    if (authStart < 0) {
      i += 1;
      continue;
    }

    const inQuery = syncTokenHasQuery(schemeStart);
    let pos = authStart;
    let lastAt = -1;
    let lastAtLen = 0;
    let hostStart = authStart;
    let hostValidChars = true;
    let hostHasColon = false;
    let hostHasDot = false;
    let hostHasBracket = false;
    let bracketOpen = false;

    while (pos < len) {
      const c = input[pos];
      if (isHardAuthorityStop(c)) break;
      const isPct = c === "%" && pos + 2 < len;
      const pctCode = isPct ? lower.slice(pos + 1, pos + 3) : "";

      if (isPctScheme && isPct && PCT_HARD_STOPS.has(pctCode)) break;

      if (c === "@" || (isPct && pctCode === "40")) {
        const atLen = c === "@" ? 1 : 3;
        lastAt = pos;
        lastAtLen = atLen;
        pos += atLen;
        hostStart = pos;
        hostValidChars = true;
        hostHasColon = false;
        hostHasDot = false;
        hostHasBracket = false;
        bracketOpen = false;
        continue;
      }

      if (c === "[" || (isPct && pctCode === "5b")) {
        if (pos === hostStart) {
          bracketOpen = true;
          hostHasBracket = true;
        } else {
          hostValidChars = false;
        }
        pos += c === "[" ? 1 : 3;
        continue;
      }

      if (bracketOpen && (c === "]" || (isPct && pctCode === "5d"))) {
        bracketOpen = false;
        pos += c === "]" ? 1 : 3;
        continue;
      }

      const rawSoft = !bracketOpen && isSoftAuthorityStop(c);
      const pctDelim = !bracketOpen && isPctScheme && isPct ? PCT_SOFT_CHAR[pctCode] : undefined;
      if (rawSoft || pctDelim) {
        const step = rawSoft ? 1 : 3;
        const delimChar = rawSoft ? c : pctDelim!;
        const segLen = pos - hostStart;
        const maybeHost =
          hostValidChars &&
          segLen > 0 &&
          segLen <= 255 &&
          (hostHasDot || hostHasColon || hostHasBracket || segLen === 9);
        if (maybeHost) {
          const seg = input.slice(hostStart, pos);
          const afterDelim = pos + step;
          if (lastAt >= 0) {
            if (isCompleteHost(seg, true)) {
              const safeAfter =
                delimChar === "&"
                  ? inQuery && isSafeQueryChain(input, lower, afterDelim, isPctScheme)
                  : followedByBareEmailOrEnd(input, lower, afterDelim, delimChar, isPctScheme);
              if (safeAfter) break;
            }
          } else if (!hostHasColon && isCompleteHost(seg, false)) {
            if (delimChar === "&") {
              if (inQuery && isSafeQueryChain(input, lower, afterDelim, isPctScheme)) break;
            } else if (
              (delimChar === ")" || delimChar === "]" || delimChar === "}") &&
              hasMatchingOpenBracket(input, lower, schemeStart, delimChar, isPctScheme) &&
              followedByBareEmailOrEnd(input, lower, afterDelim, delimChar, isPctScheme)
            ) {
              break;
            }
          }
        }
        hostValidChars = false;
        pos += step;
        continue;
      }

      if (c === ":" || (isPct && pctCode === "3a")) {
        hostHasColon = true;
        pos += c === ":" ? 1 : 3;
        continue;
      }
      if (c === ".") hostHasDot = true;
      if (!isHostBodyChar(input.charCodeAt(pos))) hostValidChars = false;
      pos += 1;
    }

    const authEnd = pos;
    if (lastAt > authStart && isHostStart(input, lower, lastAt + lastAtLen)) {
      const replacement = redactUserinfoSegment(
        input.slice(authStart, lastAt),
        lower.slice(authStart, lastAt),
      );
      if (replacement !== null) {
        out += input.slice(emit, authStart) + replacement;
        emit = lastAt;
      }
    }
    if (authEnd > authStart && authEnd < len && input[authEnd] === "/" && input[authEnd - 1] === ":") {
      i = authEnd - 1;
    } else if (authEnd >= authStart + 3 && lower.startsWith("%2f%2f", authEnd) && lower.startsWith("%3a", authEnd - 3)) {
      i = authEnd - 3;
    } else {
      i = authEnd;
    }
  }

  return emit === 0 ? input : out + input.slice(emit);
}

function nextAtMarker(
  input: string,
  lower: string,
  from: number,
  cache: { raw: number; pct: number },
): { idx: number; len: number } | null {
  if (cache.raw >= 0 && cache.raw < from) cache.raw = input.indexOf("@", from);
  if (cache.pct >= 0 && cache.pct < from) cache.pct = lower.indexOf("%40", from);
  if (cache.raw < 0 && cache.pct < 0) return null;
  if (cache.raw >= 0 && (cache.pct < 0 || cache.raw < cache.pct)) return { idx: cache.raw, len: 1 };
  return { idx: cache.pct, len: 3 };
}

function nextColonMarker(
  lower: string,
  from: number,
  end: number,
  cache: { raw: number; pct: number },
): { idx: number; len: number } | null {
  if (cache.raw >= 0 && cache.raw < from) cache.raw = lower.indexOf(":", from);
  if (cache.pct >= 0 && cache.pct < from) cache.pct = lower.indexOf("%3a", from);
  const rawOk = cache.raw >= 0 && cache.raw < end;
  const pctOk = cache.pct >= 0 && cache.pct + 2 < end;
  if (!rawOk && !pctOk) return null;
  if (pctOk && (!rawOk || cache.pct < cache.raw)) return { idx: cache.pct, len: 3 };
  return { idx: cache.raw, len: 1 };
}

function extractUserBeforeColon(input: string, lower: string, floor: number, colonIdx: number): string {
  let u = colonIdx;
  while (u > floor && isUserChar(input.charCodeAt(u - 1))) {
    if (u >= floor + 3 && input[u - 3] === "%" && PCT_SCHEMELESS_STOPS.has(lower.slice(u - 2, u))) break;
    u -= 1;
  }
  return input.slice(u, colonIdx);
}

/**
 * Single-pass O(n) schemeless `user:pass@host` redactor supporting raw, percent-encoded,
 * mixed encodings, embedded `@`/`%40`, and soft delimiters inside passwords. `stopFloor`
 * ensures each index is scanned backward at most once.
 */
function redactSchemelessUserinfo(input: string): string {
  if (!input.includes(":") && !/%3a/i.test(input)) return input;
  const lower = input.toLowerCase();
  const atCache = { raw: input.indexOf("@"), pct: lower.indexOf("%40") };
  const colonCache = { raw: lower.indexOf(":"), pct: lower.indexOf("%3a") };
  const ampCache = { idx: input.indexOf("&") };
  const nextAmpBefore = (from: number, end: number): number => {
    if (ampCache.idx >= 0 && ampCache.idx < from) ampCache.idx = input.indexOf("&", from);
    return ampCache.idx >= 0 && ampCache.idx < end ? ampCache.idx : -1;
  };
  let out = "";
  let emit = 0;
  let stopFloor = 0;
  let scan = 0;

  while (scan < input.length) {
    const marker = nextAtMarker(input, lower, scan, atCache);
    if (!marker) break;
    const atEnd = marker.idx + marker.len;
    scan = atEnd;

    const hostMatch = (marker.len === 1 ? HOST_PREFIX_RE : PCT_HOST_PREFIX_RE).exec(
      input.slice(atEnd, atEnd + 260),
    );
    if (!hostMatch) continue;
    const afterHostIdx = atEnd + hostMatch[0].length;
    if (afterHostIdx < input.length && (input[afterHostIdx] === "@" || lower.startsWith("%40", afterHostIdx))) {
      continue;
    }

    let tokenStart = marker.idx;
    while (tokenStart > stopFloor && !isHardAuthorityStop(input[tokenStart - 1])) {
      if (
        tokenStart >= stopFloor + 3 &&
        input[tokenStart - 3] === "%" &&
        PCT_HARD_STOPS.has(lower.slice(tokenStart - 2, tokenStart))
      ) {
        break;
      }
      tokenStart -= 1;
    }
    if (tokenStart >= marker.idx) {
      stopFloor = atEnd;
      continue;
    }

    let curFloor = tokenStart;
    let sep = nextColonMarker(lower, curFloor, marker.idx, colonCache);
    if (!sep) {
      stopFloor = atEnd;
      continue;
    }

    let user = extractUserBeforeColon(input, lower, curFloor, sep.idx);
    let passStart = sep.idx + sep.len;
    const precededByQuery =
      (tokenStart > 0 && input[tokenStart - 1] === "?") ||
      (tokenStart >= 3 && lower.startsWith("%3f", tokenStart - 3));

    // Preserve numeric timestamp query params ONLY when the entire remaining query chain is
    // strictly safe (e.g. `?time=12:30&contact=ops@example.com`). If a later credential exists
    // (e.g. `?time=12:30&u=alice:Pass@evil.example`), skip benign timestamp prefix(es) using
    // monotonic cached cursors (strictly O(n), no per-iteration tail slices) and redact from the
    // first non-timestamp `:` onward; if no later `:` exists, fail closed.
    if (precededByQuery) {
      const firstAmp = nextAmpBefore(passStart, marker.idx);
      if (firstAmp >= 0 && isSafeTimestampBeforeAmp(user, input.slice(passStart, firstAmp))) {
        if (isSafeQueryChain(input, lower, firstAmp + 1, false)) {
          stopFloor = atEnd;
          continue;
        }
        while (true) {
          const amp = nextAmpBefore(passStart, marker.idx);
          if (amp < 0 || !isSafeTimestampBeforeAmp(user, input.slice(passStart, amp))) break;
          const afterAmp = amp + 1;
          const nextSep = nextColonMarker(lower, afterAmp, marker.idx, colonCache);
          if (!nextSep) break;
          curFloor = afterAmp;
          sep = nextSep;
          user = extractUserBeforeColon(input, lower, curFloor, sep.idx);
          passStart = sep.idx + sep.len;
        }
      }
    }

    const pass = input.slice(passStart, marker.idx);

    if (
      !pass ||
      pass === "[REDACTED]" ||
      pass.startsWith("//") ||
      lower.startsWith("%2f%2f", passStart)
    ) {
      stopFloor = atEnd;
      continue;
    }
    if (user.toLowerCase() === "mailto" && !pass.includes(":") && !lower.slice(passStart, marker.idx).includes("%3a")) {
      stopFloor = atEnd;
      continue;
    }

    out += input.slice(emit, passStart) + "[REDACTED]";
    emit = marker.idx;
    stopFloor = atEnd;
  }

  return emit === 0 ? input : out + input.slice(emit);
}

export function redactUriUserinfo(input: string): string {
  if (!input.includes("@") && !/%40/i.test(input)) return input;
  const afterAuth = redactAuthorityUserinfo(input, input.toLowerCase());
  return redactSchemelessUserinfo(afterAuth);
}
