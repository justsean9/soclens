/**
 * Optimistic client-side secret redaction mirroring `crates/soclens-core/src/redaction/mod.rs`
 * so raw secrets cannot flash or persist in React preview/chat/swarm state before IPC returns.
 *
 * Uses strictly linear-time O(n) scans and anchored/disjoint patterns (no polynomial ReDoS on V8)
 * and ASCII `\uXXXX` / `\u{XXXXX}` escapes exclusively to preserve invisible-Unicode hygiene.
 */

const FORBIDDEN_INVISIBLE_RE =
  /[\u00AD\u034F\u061C\u115F\u1160\u17B4\u17B5\u1806\u180B-\u180F\u200B-\u200F\u202A-\u202E\u2060-\u206F\u3164\uFE00-\uFE0F\uFEFF\uFFA0\uFFF0-\uFFF8\u{1BCA0}-\u{1BCA3}\u{1D173}-\u{1D17A}\u{E0000}-\u{E0FFF}]/gu;

const FORBIDDEN_INVISIBLE_PROBE_RE =
  /[\u00AD\u034F\u061C\u115F\u1160\u17B4\u17B5\u1806\u180B-\u180F\u200B-\u200F\u202A-\u202E\u2060-\u206F\u3164\uFE00-\uFE0F\uFEFF\uFFA0\uFFF0-\uFFF8\u{1BCA0}-\u{1BCA3}\u{1D173}-\u{1D17A}\u{E0000}-\u{E0FFF}]/u;

const FULLWIDTH_OR_IDEOGRAPHIC_RE = /[\u3002\uFF01-\uFF5E\uFF61]/;

function foldFullwidthForSecretProbe(input: string): string {
  return input
    .replace(/[\uFF01-\uFF5E]/g, (ch) => String.fromCharCode(ch.charCodeAt(0) - 0xfee0))
    .replace(/[\u3002\uFF61]/g, ".");
}

const EXACT_SENSITIVE_HEADERS = new Set([
  "x-api-key",
  "x-apikey",
  "x-apikeys",
  "x-rftoken",
  "x-vault-token",
  "x-auth-token",
  "x-goog-api-key",
  "auth-key",
]);

const SENSITIVE_KEY_SUFFIX_RE =
  /(?:^|[_-])(?:api[_-]?key|private[_-]?key|secret(?:[_-]?access)?[_-]?key|secret|access[_-]?key|password|passwd|session[_-]?token|access[_-]?token|refresh[_-]?token|bearer[_-]?token|vault[_-]?token|auth[_-]?token|security[_-]?token|client[_-]?secret)$/;

function isSensitiveKey(rawKey: string): boolean {
  const lower = rawKey.toLowerCase();
  return EXACT_SENSITIVE_HEADERS.has(lower) || SENSITIVE_KEY_SUFFIX_RE.test(lower);
}

const STRICT_QUERY_PARAMS = new Set([
  "passwd",
  "password",
  "client_secret",
  "clientsecret",
  "secret_key",
  "secretkey",
  "private_key",
  "privatekey",
  "access_token",
  "accesstoken",
  "refresh_token",
  "refreshtoken",
  "auth_token",
  "authtoken",
  "id_token",
  "idtoken",
  "security_token",
  "securitytoken",
  "api_key",
  "apikey",
]);

const SHORT_QUERY_PARAMS = new Set(["token", "sig", "signature", "key", "code", "secret"]);

const HOST_PREFIX_RE =
  /^(?:localhost(?=$|[:/?#&\s"'<>),;\]}])|\[[0-9a-fA-F:.]+\]|\d{1,3}(?:\.\d{1,3}){3}|[A-Za-z0-9_-]+\.[A-Za-z0-9_.-]+|[A-Za-z0-9-]+:\d{1,5}(?=$|[/?#&\s"'<>),;\]}]))/i;
const PCT_HOST_PREFIX_RE =
  /^(?:localhost(?=$|%3a|%2f|%3f|%23|%26|%3b|[:/?#&\s"'<>),;\]}])|\[[0-9a-fA-F:.]+\]|%5b(?:[0-9a-fA-F.]|%3a)+%5d|\d{1,3}(?:\.\d{1,3}){3}|[A-Za-z0-9_-]+\.[A-Za-z0-9_.-]+|[A-Za-z0-9-]+(?:%3a|:)\d{1,5}(?=$|%2f|%3f|%23|%26|%3b|[/?#&\s"'<>),;\]}]))/i;

const PCT_HARD_STOPS = new Set(["2f", "5c", "3f", "23", "22", "27", "3c", "3e", "20", "09", "0a", "0d"]);
const PCT_SOFT_STOPS = new Set(["26", "3b", "2c", "29", "5d", "7d"]);
const PCT_SCHEMELESS_STOPS = new Set([
  ...PCT_HARD_STOPS,
  ...PCT_SOFT_STOPS,
  "3d",
  "28",
  "5b",
  "7b",
]);

function isAsciiAlpha(code: number): boolean {
  return (code >= 65 && code <= 90) || (code >= 97 && code <= 122);
}

function isAsciiDigit(code: number): boolean {
  return code >= 48 && code <= 57;
}

function isHexDigit(code: number): boolean {
  return isAsciiDigit(code) || (code >= 65 && code <= 70) || (code >= 97 && code <= 102);
}

function isSchemeChar(code: number): boolean {
  return isAsciiAlpha(code) || isAsciiDigit(code) || code === 43 || code === 45 || code === 46;
}

function isUserChar(code: number): boolean {
  return (
    isAsciiAlpha(code) ||
    isAsciiDigit(code) ||
    code === 46 ||
    code === 95 ||
    code === 37 ||
    code === 43 ||
    code === 45
  );
}

function isHostBodyChar(code: number): boolean {
  return isAsciiAlpha(code) || isAsciiDigit(code) || code === 45 || code === 46 || code === 58;
}

function isWhitespace(ch: string): boolean {
  return ch === " " || ch === "\t" || ch === "\r" || ch === "\n";
}

function isHardAuthorityStop(ch: string): boolean {
  return (
    isWhitespace(ch) ||
    ch === "/" ||
    ch === "\\" ||
    ch === "?" ||
    ch === "#" ||
    ch === '"' ||
    ch === "'" ||
    ch === "<" ||
    ch === ">"
  );
}

function isSoftAuthorityStop(ch: string): boolean {
  return ch === "&" || ch === ";" || ch === "," || ch === ")" || ch === "]" || ch === "}";
}

function isProtoRelPrefix(ch: string): boolean {
  return (
    isWhitespace(ch) ||
    ch === '"' ||
    ch === "'" ||
    ch === "(" ||
    ch === "<" ||
    ch === "[" ||
    ch === "{" ||
    ch === "," ||
    ch === ";" ||
    ch === "=" ||
    ch === "?" ||
    ch === "&" ||
    ch === "#"
  );
}

function hasValidSchemeBefore(input: string, colonIdx: number): boolean {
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
    if (!isSchemeChar(input.charCodeAt(i - 1))) {
      break;
    }
    i -= 1;
  }
  return i < colonIdx && isAsciiAlpha(input.charCodeAt(i));
}

function isDigitsOnly(s: string): boolean {
  if (s.length === 0 || s.length > 5) return false;
  for (let i = 0; i < s.length; i += 1) {
    if (!isAsciiDigit(s.charCodeAt(i))) return false;
  }
  return true;
}

function isValidDnsLabel(label: string): boolean {
  if (label.length === 0 || label.length > 63) return false;
  if (label.startsWith("-") || label.endsWith("-")) return false;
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
    return rest === "" || (rest.startsWith(":") && isDigitsOnly(rest.slice(1)));
  }
  let hostOnly = candidate;
  let hasPort = false;
  const colonIdx = candidate.lastIndexOf(":");
  if (colonIdx >= 0) {
    const port = candidate.slice(colonIdx + 1);
    if (!isDigitsOnly(port)) return false;
    hostOnly = candidate.slice(0, colonIdx);
    if (hostOnly.includes(":")) return false;
    hasPort = true;
  }
  if (hostOnly.toLowerCase() === "localhost") return true;
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(hostOnly)) return true;
  const bare = hostOnly.endsWith(".") ? hostOnly.slice(0, -1) : hostOnly;
  const dotIdx = bare.lastIndexOf(".");
  if (dotIdx < 0) {
    return allowSingleLabelPort && hasPort && isValidDnsLabel(bare);
  }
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
  if (isAsciiAlpha(c) || isAsciiDigit(c) || c === 91) return true;
  return c === 37 && lower.startsWith("5b", idx + 1);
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

  while (i < len) {
    let authStart = -1;
    let isPctScheme = false;
    const ch = input[i];

    if (ch === ":" && i + 1 < len && (input[i + 1] === "/" || input[i + 1] === "\\") && hasValidSchemeBefore(input, i)) {
      let s = i + 1;
      while (s < len && (input[s] === "/" || input[s] === "\\")) {
        s += 1;
      }
      authStart = s;
    } else if (
      ch === "%" &&
      lower.startsWith("%3a%2f%2f", i) &&
      hasValidSchemeBefore(input, i)
    ) {
      let s = i + 9;
      while (s + 2 < len && (lower.startsWith("%2f", s) || lower.startsWith("%5c", s))) {
        s += 3;
      }
      authStart = s;
      isPctScheme = true;
    } else if (
      ch === "/" &&
      i + 1 < len &&
      input[i + 1] === "/" &&
      (i === 0 || isProtoRelPrefix(input[i - 1]))
    ) {
      authStart = i + 2;
    }

    if (authStart < 0) {
      i += 1;
      continue;
    }

    let pos = authStart;
    let lastAt = -1;
    let lastAtLen = 0;
    let hostStart = authStart;
    let hostValidChars = true;
    let hostHasColon = false;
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
        bracketOpen = false;
        continue;
      }

      if (c === "[" || (isPct && pctCode === "5b")) {
        const step = c === "[" ? 1 : 3;
        if (pos === hostStart) {
          bracketOpen = true;
        } else {
          hostValidChars = false;
        }
        pos += step;
        continue;
      }

      if (bracketOpen && (c === "]" || (isPct && pctCode === "5d"))) {
        bracketOpen = false;
        pos += c === "]" ? 1 : 3;
        continue;
      }

      const rawSoft = !bracketOpen && isSoftAuthorityStop(c);
      const pctSoft = !bracketOpen && isPctScheme && isPct && PCT_SOFT_STOPS.has(pctCode);
      if (rawSoft || pctSoft) {
        if (hostValidChars && pos > hostStart && pos - hostStart <= 255) {
          const seg = input.slice(hostStart, pos);
          const complete =
            lastAt >= 0
              ? isCompleteHost(seg, true)
              : !hostHasColon && isCompleteHost(seg, false);
          if (complete) break;
        }
        // Fail closed once a soft delimiter is not preceded by a complete host; prevents
        // calling isCompleteHost repeatedly on adversarial `a,a,a,...` inputs.
        hostValidChars = false;
        pos += rawSoft ? 1 : 3;
        continue;
      }

      if (c === ":" || (isPct && pctCode === "3a")) {
        hostHasColon = true;
        pos += c === ":" ? 1 : 3;
        continue;
      }

      if (!isHostBodyChar(input.charCodeAt(pos))) {
        hostValidChars = false;
      }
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
    if (
      authEnd > authStart &&
      authEnd < len &&
      input[authEnd] === "/" &&
      input[authEnd - 1] === ":"
    ) {
      // Allow a nested `scheme://` immediately after a non-host token (e.g. `tok&next=scheme://...`).
      i = authEnd - 1;
    } else if (
      authEnd >= authStart + 3 &&
      lower.startsWith("%2f%2f", authEnd) &&
      lower.startsWith("%3a", authEnd - 3)
    ) {
      i = authEnd - 3;
    } else {
      i = authEnd;
    }
  }

  return emit === 0 ? input : out + input.slice(emit);
}

function isSchemelessStop(ch: string): boolean {
  return (
    isHardAuthorityStop(ch) ||
    isSoftAuthorityStop(ch) ||
    ch === "=" ||
    ch === "(" ||
    ch === "[" ||
    ch === "{"
  );
}

function nextAtMarker(
  input: string,
  lower: string,
  from: number,
  cache: { raw: number; pct: number },
): { idx: number; len: number } | null {
  if (cache.raw >= 0 && cache.raw < from) {
    cache.raw = input.indexOf("@", from);
  }
  if (cache.pct >= 0 && cache.pct < from) {
    cache.pct = lower.indexOf("%40", from);
  }
  if (cache.raw < 0 && cache.pct < 0) return null;
  if (cache.raw >= 0 && (cache.pct < 0 || cache.raw < cache.pct)) {
    return { idx: cache.raw, len: 1 };
  }
  return { idx: cache.pct, len: 3 };
}

/**
 * Single-pass O(n) schemeless `user:pass@host` redactor supporting raw, percent-encoded,
 * mixed encodings, and embedded `@`/`%40` inside passwords. `stopFloor` ensures each index
 * is scanned backward at most once.
 */
function redactSchemelessUserinfo(input: string): string {
  const lower = input.toLowerCase();
  const cache = { raw: input.indexOf("@"), pct: lower.indexOf("%40") };
  let out = "";
  let emit = 0;
  let stopFloor = 0;
  let scan = 0;

  while (scan < input.length) {
    const marker = nextAtMarker(input, lower, scan, cache);
    if (!marker) break;
    const atEnd = marker.idx + marker.len;
    scan = atEnd;

    const hostSlice = input.slice(atEnd, atEnd + 260);
    const hostMatch = (marker.len === 1 ? HOST_PREFIX_RE : PCT_HOST_PREFIX_RE).exec(hostSlice);
    if (!hostMatch) continue;
    const afterHostIdx = atEnd + hostMatch[0].length;
    if (
      afterHostIdx < input.length &&
      (input[afterHostIdx] === "@" || lower.startsWith("%40", afterHostIdx))
    ) {
      // Another `@` follows the candidate host in the same token; defer to the rightmost host.
      continue;
    }

    let start = marker.idx;
    while (start > stopFloor && !isSchemelessStop(input[start - 1])) {
      if (
        start >= stopFloor + 3 &&
        input[start - 3] === "%" &&
        PCT_SCHEMELESS_STOPS.has(lower.slice(start - 2, start))
      ) {
        break;
      }
      start -= 1;
    }
    if (start >= marker.idx) {
      stopFloor = atEnd;
      continue;
    }
    const userinfo = input.slice(start, marker.idx);
    const uiLower = lower.slice(start, marker.idx);
    const encColon = uiLower.indexOf("%3a");
    const rawColon = uiLower.indexOf(":");
    const sep =
      encColon >= 0 && (rawColon < 0 || encColon < rawColon)
        ? { idx: encColon, len: 3 }
        : rawColon >= 0
          ? { idx: rawColon, len: 1 }
          : null;
    if (!sep) {
      stopFloor = atEnd;
      continue;
    }
    let validUser = true;
    for (let u = 0; u < sep.idx; u += 1) {
      if (!isUserChar(userinfo.charCodeAt(u))) {
        validUser = false;
        break;
      }
    }
    if (!validUser) {
      stopFloor = atEnd;
      continue;
    }
    const pass = userinfo.slice(sep.idx + sep.len);
    if (
      !pass ||
      pass === "[REDACTED]" ||
      pass.startsWith("//") ||
      uiLower.startsWith("%2f%2f", sep.idx + sep.len)
    ) {
      stopFloor = atEnd;
      continue;
    }
    out += input.slice(emit, start + sep.idx + sep.len) + "[REDACTED]";
    emit = marker.idx;
    stopFloor = atEnd;
  }

  return emit === 0 ? input : out + input.slice(emit);
}

function redactUriUserinfo(input: string): string {
  const hasAt = input.includes("@");
  const hasEncAt = /%40/i.test(input);
  if (!hasAt && !hasEncAt) return input;
  const afterAuth = redactAuthorityUserinfo(input, input.toLowerCase());
  return redactSchemelessUserinfo(afterAuth);
}

const HTTP_SCHEME_RE = /https?:\/\//gi;

function isSensitiveWebhookSegment(lower: string, authStart: number, segEnd: number): boolean {
  const slashIdx = lower.indexOf("/", authStart);
  if (slashIdx < 0 || slashIdx >= segEnd - 1) return false;
  const rawHost = lower.slice(authStart, slashIdx);
  const atIdx = rawHost.lastIndexOf("@");
  const host = atIdx >= 0 ? rawHost.slice(atIdx + 1) : rawHost;
  const path = lower.slice(slashIdx, segEnd);
  if (
    (host === "hooks.slack.com" || host === "hooks.slack-gov.com") &&
    (path.startsWith("/services/") || path.startsWith("/workflows/"))
  ) {
    return true;
  }
  if ((host === "discord.com" || host === "discordapp.com") && path.startsWith("/api/webhooks/")) {
    return true;
  }
  if (host.endsWith(".webhook.office.com") && path.startsWith("/webhookb2/")) {
    return true;
  }
  if (
    (host.endsWith(".logic.azure.com") || host.endsWith(".api.powerplatform.com")) &&
    path.includes("triggers/")
  ) {
    return true;
  }
  return false;
}

function redactWebhookUrls(input: string): string {
  if (!input.includes("://")) return input;
  const lower = input.toLowerCase();
  const starts: number[] = [];
  const authStarts: number[] = [];
  HTTP_SCHEME_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = HTTP_SCHEME_RE.exec(lower)) !== null) {
    starts.push(m.index);
    authStarts.push(HTTP_SCHEME_RE.lastIndex);
  }
  if (starts.length === 0) return input;

  let out = "";
  let emit = 0;
  for (let idx = 0; idx < starts.length; idx += 1) {
    const start = starts[idx];
    if (start < emit) continue;
    const limit = idx + 1 < starts.length ? starts[idx + 1] : input.length;
    let segEnd = authStarts[idx];
    while (segEnd < limit) {
      const ch = input[segEnd];
      if (isWhitespace(ch) || ch === '"' || ch === "'" || ch === "<" || ch === ">") break;
      segEnd += 1;
    }
    if (isSensitiveWebhookSegment(lower, authStarts[idx], segEnd)) {
      out += input.slice(emit, start) + "[REDACTED_WEBHOOK_URL]";
      emit = segEnd;
    }
  }
  return emit === 0 ? input : out + input.slice(emit);
}

function findQueryValueEnd(input: string, start: number): number {
  let i = start;
  while (i < input.length) {
    const ch = input[i];
    if (
      isWhitespace(ch) ||
      ch === '"' ||
      ch === "'" ||
      ch === "<" ||
      ch === ">" ||
      ch === "&" ||
      ch === "#" ||
      ch === ";" ||
      ch === "?"
    ) {
      break;
    }
    if (ch === "%" && i + 2 < input.length) {
      const code = input.slice(i + 1, i + 3).toLowerCase();
      if (code === "26" || code === "23" || code === "3b" || code === "3f") {
        break;
      }
    }
    i += 1;
  }
  return i;
}

const QUERY_PARAM_HEAD_RE = /(?:[?&#;]|%3f|%26|%23|%3b)([A-Za-z0-9_]+)(?:=|%3d)/gi;

function redactQueryParams(input: string): string {
  if (!input.includes("=") && !/%3d/i.test(input)) return input;
  QUERY_PARAM_HEAD_RE.lastIndex = 0;
  let out = "";
  let emit = 0;
  let match: RegExpExecArray | null;
  while ((match = QUERY_PARAM_HEAD_RE.exec(input)) !== null) {
    const param = match[1].toLowerCase();
    const isStrict = STRICT_QUERY_PARAMS.has(param);
    const isShort = !isStrict && SHORT_QUERY_PARAMS.has(param);
    if (!isStrict && !isShort) continue;
    const valStart = QUERY_PARAM_HEAD_RE.lastIndex;
    const valEnd = findQueryValueEnd(input, valStart);
    const valLen = valEnd - valStart;
    if ((isStrict && valLen >= 1) || (isShort && valLen >= 4)) {
      out += input.slice(emit, valStart) + "[REDACTED]";
      emit = valEnd;
      QUERY_PARAM_HEAD_RE.lastIndex = valEnd;
    }
  }
  return emit === 0 ? input : out + input.slice(emit);
}

const KV_HEAD_RE = /(?<![A-Za-z0-9_-])(\\"|\\'|['"])?([A-Za-z0-9_-]+)\1[ \t]*[:=][ \t]*/g;

function redactKvPairs(input: string): string {
  if (!input.includes(":") && !input.includes("=")) return input;
  KV_HEAD_RE.lastIndex = 0;
  const noClosing = { dq: false, sq: false, escDq: false, escSq: false };
  let out = "";
  let emit = 0;
  let match: RegExpExecArray | null;
  while ((match = KV_HEAD_RE.exec(input)) !== null) {
    const key = match[2];
    if (!isSensitiveKey(key)) continue;
    const valStart = KV_HEAD_RE.lastIndex;
    if (valStart >= input.length) break;
    const first = input[valStart];
    if (first === "\\" && valStart + 1 < input.length && (input[valStart + 1] === '"' || input[valStart + 1] === "'")) {
      const q = input[valStart + 1];
      const flag = q === '"' ? "escDq" : "escSq";
      if (noClosing[flag]) continue;
      let end = valStart + 2;
      let closed = false;
      while (end < input.length) {
        const c = input[end];
        if (c === "\r" || c === "\n" || c === q) break;
        if (c === "\\" && end + 1 < input.length) {
          if (input[end + 1] === q) {
            closed = true;
            break;
          }
          if (input[end + 1] === "\\") {
            end += 2;
            continue;
          }
        }
        end += 1;
      }
      if (closed) {
        if (end - (valStart + 2) >= 6) {
          out += input.slice(emit, valStart + 2) + "[REDACTED]\\" + q;
          emit = end + 2;
          KV_HEAD_RE.lastIndex = end + 2;
        }
      } else if (end >= input.length) {
        noClosing[flag] = true;
      }
    } else if (first === '"' || first === "'") {
      const flag = first === '"' ? "dq" : "sq";
      if (noClosing[flag]) continue;
      let end = valStart + 1;
      while (end < input.length && input[end] !== first && input[end] !== "\r" && input[end] !== "\n") {
        if (input[end] === "\\" && end + 1 < input.length && input[end + 1] !== "\r" && input[end + 1] !== "\n") {
          end += 2;
          continue;
        }
        end += 1;
      }
      if (end < input.length && input[end] === first) {
        if (end - (valStart + 1) >= 6) {
          out += input.slice(emit, valStart + 1) + "[REDACTED]" + first;
          emit = end + 1;
          KV_HEAD_RE.lastIndex = end + 1;
        }
      } else if (end >= input.length) {
        noClosing[flag] = true;
      }
    } else {
      let end = valStart;
      while (
        end < input.length &&
        !isWhitespace(input[end]) &&
        input[end] !== '"' &&
        input[end] !== "'" &&
        input[end] !== "," &&
        input[end] !== ";" &&
        input[end] !== "}"
      ) {
        end += 1;
      }
      if (end - valStart >= 6) {
        out += input.slice(emit, valStart) + "[REDACTED]";
        emit = end;
        KV_HEAD_RE.lastIndex = end;
      }
    }
  }
  return emit === 0 ? input : out + input.slice(emit);
}

const PEM_MARKER_RE = /-----(BEGIN|END) ([A-Z0-9 ]{0,128})PRIVATE KEY-----/g;

function redactPrivateKeys(input: string): string {
  if (!input.includes("-----BEGIN ") || !input.includes("-----END ")) return input;
  PEM_MARKER_RE.lastIndex = 0;
  const openBegins = new Map<string, number>();
  const spans: Array<[number, number]> = [];
  let match: RegExpExecArray | null;
  while ((match = PEM_MARKER_RE.exec(input)) !== null) {
    const kind = match[1];
    const label = match[2];
    if (kind === "BEGIN") {
      if (!openBegins.has(label)) {
        openBegins.set(label, match.index);
      }
    } else {
      const start = openBegins.get(label);
      if (start !== undefined) {
        openBegins.delete(label);
        let mergedStart = start;
        const end = PEM_MARKER_RE.lastIndex;
        while (spans.length > 0 && spans[spans.length - 1][1] >= mergedStart) {
          mergedStart = Math.min(mergedStart, spans[spans.length - 1][0]);
          spans.pop();
        }
        spans.push([mergedStart, end]);
      }
    }
  }
  if (spans.length === 0) return input;
  let out = "";
  let emit = 0;
  for (const [start, end] of spans) {
    out += input.slice(emit, start) + "[REDACTED_PRIVATE_KEY]";
    emit = end;
  }
  return out + input.slice(emit);
}

function redactDirect(raw: string): string {
  let out = redactPrivateKeys(raw);
  out = redactUriUserinfo(out);
  out = redactWebhookUrls(out);
  out = out
    .replace(/\bsk-(?:proj-|svcacct-|ant-)?[A-Za-z0-9_-]{16,}\b/g, "[REDACTED_API_KEY]")
    .replace(/\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/g, "[REDACTED_GITHUB_TOKEN]")
    .replace(/\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g, "[REDACTED_SLACK_TOKEN]")
    .replace(/\b00D[A-Za-z0-9]{12,15}![A-Za-z0-9._\-+/=]{12,}/g, "[REDACTED_SF_SESSION]")
    .replace(
      /\b(?:glpat-[A-Za-z0-9_-]{16,}|AIza[0-9A-Za-z_-]{30,}|AQ\.[A-Za-z0-9_-]{20,}|(?:AKIA|ASIA)[0-9A-Z]{16}|hv[sb]\.[A-Za-z0-9_-]{16,})\b/g,
      "[REDACTED_SECRET]",
    )
    .replace(/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g, "[REDACTED_JWT]")
    .replace(
      /\b((?:authorization|proxy-authorization)[ \t]*:[ \t]*(?:basic|ssws|apikey)[ \t]+)[A-Za-z0-9._~+/=!-]{8,}/gi,
      "$1[REDACTED_TOKEN]",
    )
    .replace(
      /\b((?:Bearer|Basic|ApiKey|Splunk|SSWS|ApiToken)[ \t]+)[A-Za-z0-9._~+/=!-]{12,}/gi,
      "$1[REDACTED_TOKEN]",
    );
  out = redactQueryParams(out);
  return redactKvPairs(out);
}

export function maskOptimisticPrompt(raw: string): string {
  // Stage 1: strip invisible/BiDi chars before matching so `\b`-bounded tokens cannot split
  // (`sk-...\u200BTail`), without prematurely folding fullwidth quotes inside `password="my\uFF02..."`.
  const stage1Input = FORBIDDEN_INVISIBLE_PROBE_RE.test(raw)
    ? raw.replace(FORBIDDEN_INVISIBLE_RE, "")
    : raw;
  const stage1 = redactDirect(stage1Input);
  // Stage 2: if fullwidth/ideographic chars remain, fold them and re-run redaction.
  if (FULLWIDTH_OR_IDEOGRAPHIC_RE.test(stage1)) {
    const folded = foldFullwidthForSecretProbe(stage1);
    const redactedFolded = redactDirect(folded);
    if (redactedFolded !== folded) {
      return redactedFolded;
    }
  }
  return stage1;
}
