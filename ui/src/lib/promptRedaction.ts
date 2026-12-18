/**
 * Optimistic client-side secret redaction mirroring `crates/soclens-core/src/redaction/mod.rs`
 * so raw secrets cannot flash or persist in React preview/chat/swarm state before IPC returns.
 *
 * Uses strictly linear-time O(n) scans and anchored patterns (no polynomial ReDoS on V8) and
 * ASCII `\uXXXX` / `\u{XXXXX}` escapes exclusively to preserve invisible-Unicode hygiene.
 */

const FORBIDDEN_INVISIBLE_RE =
  /[\u00AD\u034F\u061C\u115F\u1160\u17B4\u17B5\u1806\u180B-\u180F\u200B-\u200F\u202A-\u202E\u2060-\u206F\u3164\uFE00-\uFE0F\uFEFF\uFFA0\uFFF0-\uFFF8\u{1BCA0}-\u{1BCA3}\u{1D173}-\u{1D17A}\u{E0000}-\u{E0FFF}]/gu;

const UNICODE_EVASION_PROBE_RE =
  /[\u00AD\u034F\u061C\u115F\u1160\u17B4\u17B5\u1806\u180B-\u180F\u200B-\u200F\u202A-\u202E\u2060-\u206F\u3002\u3164\uFE00-\uFE0F\uFEFF\uFF01-\uFF5E\uFF61\uFFA0\uFFF0-\uFFF8\u{1BCA0}-\u{1BCA3}\u{1D173}-\u{1D17A}\u{E0000}-\u{E0FFF}]/u;

function normalizeForSecretProbe(input: string): string {
  return input
    .replace(FORBIDDEN_INVISIBLE_RE, "")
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
  /^(?:localhost(?=$|[:/?#\s"'<>),;\]}])|\[[0-9a-fA-F:.]+\]|\d{1,3}(?:\.\d{1,3}){3}|[A-Za-z0-9_-]+\.[A-Za-z0-9_.-]+)/i;
const PCT_HOST_PREFIX_RE =
  /^(?:localhost(?=$|%3a|%2f|%3f|%23|%26|%3b|[:/?#\s"'<>),;\]}])|\[[0-9a-fA-F:.]+\]|\d{1,3}(?:\.\d{1,3}){3}|[A-Za-z0-9_-]+\.[A-Za-z0-9_.-]+)/i;

function isAsciiAlpha(code: number): boolean {
  return (code >= 65 && code <= 90) || (code >= 97 && code <= 122);
}

function isSchemeChar(code: number): boolean {
  return (
    isAsciiAlpha(code) ||
    (code >= 48 && code <= 57) ||
    code === 43 ||
    code === 45 ||
    code === 46
  );
}

function isUserChar(code: number): boolean {
  return (
    isAsciiAlpha(code) ||
    (code >= 48 && code <= 57) ||
    code === 46 ||
    code === 95 ||
    code === 37 ||
    code === 43 ||
    code === 45
  );
}

function isWhitespace(ch: string): boolean {
  return ch === " " || ch === "\t" || ch === "\r" || ch === "\n";
}

function isAuthorityStop(ch: string): boolean {
  return (
    isWhitespace(ch) ||
    ch === "/" || ch === "?" || ch === "#" || ch === "&" ||
    ch === '"' || ch === "'" || ch === "<" || ch === ">" ||
    ch === "," || ch === ";" || ch === ")" || ch === "]" || ch === "}"
  );
}

function isProtoRelPrefix(ch: string): boolean {
  return (
    isWhitespace(ch) ||
    ch === '"' || ch === "'" || ch === "(" || ch === "<" ||
    ch === "[" || ch === "{" || ch === "," || ch === ";" ||
    ch === "=" || ch === "?" || ch === "&"
  );
}

function hasValidSchemeBefore(input: string, colonIdx: number): boolean {
  let i = colonIdx;
  while (i > 0 && isSchemeChar(input.charCodeAt(i - 1))) {
    i -= 1;
  }
  return i < colonIdx && isAsciiAlpha(input.charCodeAt(i));
}

function redactAuthoritySlice(authority: string): string {
  const atIdx = authority.lastIndexOf("@");
  if (atIdx <= 0) return authority;
  const userinfo = authority.slice(0, atIdx);
  const host = authority.slice(atIdx);
  if (host.length <= 1) return authority;
  const colonIdx = userinfo.indexOf(":");
  if (colonIdx >= 0) {
    const pass = userinfo.slice(colonIdx + 1);
    if (!pass || pass === "[REDACTED]") return authority;
    return `${userinfo.slice(0, colonIdx + 1)}[REDACTED]${host}`;
  }
  if (userinfo === "[REDACTED]") return authority;
  return `[REDACTED]${host}`;
}

function redactRawSchemeAndProtoRel(input: string): string {
  let out = "";
  let emit = 0;
  let i = 0;
  const len = input.length;
  while (i < len) {
    let authStart = -1;
    const ch = input[i];
    if (ch === ":" && i + 1 < len && input[i + 1] === "/" && hasValidSchemeBefore(input, i)) {
      let s = i + 1;
      let slashes = 0;
      while (s < len && input[s] === "/" && slashes < 3) {
        s += 1;
        slashes += 1;
      }
      authStart = s;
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
    let authEnd = authStart;
    while (authEnd < len && !isAuthorityStop(input[authEnd])) {
      authEnd += 1;
    }
    const authority = input.slice(authStart, authEnd);
    const redacted = redactAuthoritySlice(authority);
    if (redacted !== authority) {
      out += input.slice(emit, authStart) + redacted;
      emit = authEnd;
    }
    i = authEnd;
  }
  return emit === 0 ? input : out + input.slice(emit);
}

function isPctAuthorityStop(lower: string, idx: number): boolean {
  const ch = lower[idx];
  if (isAuthorityStop(ch)) return true;
  if (ch === "%" && idx + 2 < lower.length) {
    const code = lower.slice(idx + 1, idx + 3);
    return code === "2f" || code === "3f" || code === "23" || code === "26" || code === "3b";
  }
  return false;
}

function redactPctAuthoritySlice(authority: string): string {
  const lower = authority.toLowerCase();
  const atIdx = lower.lastIndexOf("%40");
  if (atIdx <= 0) return authority;
  const afterAt = authority.slice(atIdx + 3);
  if (!PCT_HOST_PREFIX_RE.test(afterAt)) return authority;
  const userinfo = authority.slice(0, atIdx);
  const uiLower = userinfo.toLowerCase();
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
    if (!pass || pass === "[REDACTED]") return authority;
    return `${userinfo.slice(0, sep.idx + sep.len)}[REDACTED]${authority.slice(atIdx)}`;
  }
  if (userinfo === "[REDACTED]") return authority;
  return `[REDACTED]${authority.slice(atIdx)}`;
}

function redactPctSchemeUserinfo(input: string): string {
  const lower = input.toLowerCase();
  let out = "";
  let emit = 0;
  let scan = 0;
  while (scan < input.length) {
    const idx = lower.indexOf("%3a%2f%2f", scan);
    if (idx < 0) break;
    if (!hasValidSchemeBefore(input, idx)) {
      scan = idx + 3;
      continue;
    }
    let authStart = idx + 9;
    if (lower.startsWith("%2f", authStart)) {
      authStart += 3;
    }
    let authEnd = authStart;
    while (authEnd < input.length && !isPctAuthorityStop(lower, authEnd)) {
      authEnd += 1;
    }
    const authority = input.slice(authStart, authEnd);
    const redacted = redactPctAuthoritySlice(authority);
    if (redacted !== authority) {
      out += input.slice(emit, authStart) + redacted;
      emit = authEnd;
    }
    scan = authEnd;
  }
  return emit === 0 ? input : out + input.slice(emit);
}

function isSchemelessStop(ch: string): boolean {
  return (
    isAuthorityStop(ch) ||
    ch === "@" || ch === "=" || ch === "(" || ch === "[" || ch === "{"
  );
}

function redactSchemelessUserinfo(input: string): string {
  let out = "";
  let emit = 0;
  let scan = 0;
  while (scan < input.length) {
    const atIdx = input.indexOf("@", scan);
    if (atIdx < 0) break;
    scan = atIdx + 1;
    if (!HOST_PREFIX_RE.test(input.slice(atIdx + 1, atIdx + 260))) continue;
    let start = atIdx;
    while (start > emit && !isSchemelessStop(input[start - 1])) {
      start -= 1;
    }
    if (start >= atIdx) continue;
    const userinfo = input.slice(start, atIdx);
    const colonIdx = userinfo.indexOf(":");
    if (colonIdx < 0) continue;
    let validUser = true;
    for (let u = 0; u < colonIdx; u += 1) {
      if (!isUserChar(userinfo.charCodeAt(u))) {
        validUser = false;
        break;
      }
    }
    if (!validUser) continue;
    const pass = userinfo.slice(colonIdx + 1);
    if (!pass || pass === "[REDACTED]" || pass.startsWith("//")) continue;
    out += input.slice(emit, start + colonIdx + 1) + "[REDACTED]";
    emit = atIdx;
  }
  return emit === 0 ? input : out + input.slice(emit);
}

function redactPctSchemelessUserinfo(input: string): string {
  const lower = input.toLowerCase();
  let out = "";
  let emit = 0;
  let scan = 0;
  while (scan < input.length) {
    const atIdx = lower.indexOf("%40", scan);
    if (atIdx < 0) break;
    scan = atIdx + 3;
    if (!PCT_HOST_PREFIX_RE.test(input.slice(atIdx + 3, atIdx + 262))) continue;
    let start = atIdx;
    while (start > emit && !isSchemelessStop(input[start - 1])) {
      if (start >= 3 && lower.startsWith("%40", start - 3)) break;
      start -= 1;
    }
    if (start >= atIdx) continue;
    const uiLower = lower.slice(start, atIdx);
    const colonIdx = uiLower.indexOf("%3a");
    if (colonIdx < 0) continue;
    const pass = input.slice(start + colonIdx + 3, atIdx);
    if (!pass || pass === "[REDACTED]") continue;
    out += input.slice(emit, start + colonIdx + 3) + "[REDACTED]";
    emit = atIdx;
  }
  return emit === 0 ? input : out + input.slice(emit);
}

function redactUriUserinfo(input: string): string {
  const hasAt = input.includes("@");
  const hasEncAt = /%40/i.test(input);
  if (!hasAt && !hasEncAt) return input;
  let out = input;
  if (hasAt) {
    out = redactRawSchemeAndProtoRel(out);
    out = redactSchemelessUserinfo(out);
  }
  if (hasEncAt) {
    out = redactPctSchemeUserinfo(out);
    out = redactPctSchemelessUserinfo(out);
  }
  return out;
}

const WEBHOOK_URL_RE = /https?:\/\/[^\s"'<>]+/gi;

function isSensitiveWebhookUrl(url: string): boolean {
  const lower = url.toLowerCase();
  const schemeEnd = lower.indexOf("://");
  if (schemeEnd < 0) return false;
  const rest = lower.slice(schemeEnd + 3);
  const slashIdx = rest.indexOf("/");
  if (slashIdx < 0 || slashIdx === rest.length - 1) return false;
  const rawHost = rest.slice(0, slashIdx);
  const atIdx = rawHost.lastIndexOf("@");
  const host = atIdx >= 0 ? rawHost.slice(atIdx + 1) : rawHost;
  const path = rest.slice(slashIdx);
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

function findQueryValueEnd(input: string, start: number): number {
  let i = start;
  while (i < input.length) {
    const ch = input[i];
    if (
      isWhitespace(ch) ||
      ch === '"' || ch === "'" || ch === "<" || ch === ">" ||
      ch === "&" || ch === "#" || ch === ";" || ch === "?"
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

const KV_HEAD_RE = /(?<![A-Za-z0-9_-])(['"]?)([A-Za-z0-9_-]+)\1[ \t]*[:=][ \t]*/g;

function redactKvPairs(input: string): string {
  if (!input.includes(":") && !input.includes("=")) return input;
  KV_HEAD_RE.lastIndex = 0;
  let out = "";
  let emit = 0;
  let match: RegExpExecArray | null;
  while ((match = KV_HEAD_RE.exec(input)) !== null) {
    const key = match[2];
    if (!isSensitiveKey(key)) continue;
    const valStart = KV_HEAD_RE.lastIndex;
    if (valStart >= input.length) break;
    const first = input[valStart];
    if (first === '"' || first === "'") {
      let end = valStart + 1;
      while (end < input.length && input[end] !== first && input[end] !== "\r" && input[end] !== "\n") {
        end += 1;
      }
      if (end < input.length && input[end] === first && end - (valStart + 1) >= 6) {
        out += input.slice(emit, valStart + 1) + "[REDACTED]" + first;
        emit = end + 1;
        KV_HEAD_RE.lastIndex = end + 1;
      }
    } else {
      let end = valStart;
      while (
        end < input.length &&
        !isWhitespace(input[end]) &&
        input[end] !== '"' && input[end] !== "'" &&
        input[end] !== "," && input[end] !== ";" && input[end] !== "}"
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

function isValidPemLabel(label: string): boolean {
  for (let i = 0; i < label.length; i += 1) {
    const c = label.charCodeAt(i);
    const ok = (c >= 65 && c <= 90) || (c >= 48 && c <= 57) || c === 32;
    if (!ok) return false;
  }
  return true;
}

function redactPrivateKeys(input: string): string {
  const BEGIN_PREFIX = "-----BEGIN ";
  const HEADER_SUFFIX = "PRIVATE KEY-----";
  if (!input.includes(BEGIN_PREFIX) || !input.includes("-----END ")) return input;
  let out = "";
  let emit = 0;
  let scan = 0;
  let cachedHeaderEnd = -1;
  const cachedEnds = new Map<string, number>();

  while (scan < input.length) {
    const start = input.indexOf(BEGIN_PREFIX, scan);
    if (start < 0) break;
    const labelStart = start + BEGIN_PREFIX.length;
    if (cachedHeaderEnd < labelStart) {
      cachedHeaderEnd = input.indexOf(HEADER_SUFFIX, labelStart);
    }
    if (cachedHeaderEnd < 0) break;
    const nextBegin = input.indexOf(BEGIN_PREFIX, labelStart);
    if (nextBegin >= 0 && nextBegin < cachedHeaderEnd) {
      scan = nextBegin;
      continue;
    }
    const label = input.slice(labelStart, cachedHeaderEnd);
    const bodyStart = cachedHeaderEnd + HEADER_SUFFIX.length;
    if (!isValidPemLabel(label)) {
      scan = labelStart;
      continue;
    }
    const endMarker = `-----END ${label}${HEADER_SUFFIX}`;
    let end: number;
    if (nextBegin >= 0) {
      const rel = input.slice(bodyStart, nextBegin).indexOf(endMarker);
      end = rel >= 0 ? bodyStart + rel : -1;
    } else {
      let cached = cachedEnds.get(endMarker);
      if (cached === undefined || (cached >= 0 && cached < bodyStart)) {
        cached = input.indexOf(endMarker, bodyStart);
        cachedEnds.set(endMarker, cached);
      }
      end = cached;
    }
    if (end < 0) {
      scan = nextBegin >= 0 ? nextBegin : bodyStart;
      continue;
    }
    out += input.slice(emit, start) + "[REDACTED_PRIVATE_KEY]";
    emit = end + endMarker.length;
    scan = emit;
  }
  return emit === 0 ? input : out + input.slice(emit);
}

function redactDirect(raw: string): string {
  let out = redactPrivateKeys(raw);
  out = redactUriUserinfo(out);
  if (out.includes("://")) {
    out = out.replace(WEBHOOK_URL_RE, (url) =>
      isSensitiveWebhookUrl(url) ? "[REDACTED_WEBHOOK_URL]" : url,
    );
  }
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
  const direct = redactDirect(raw);
  if (UNICODE_EVASION_PROBE_RE.test(direct)) {
    const normalized = normalizeForSecretProbe(direct);
    const redactedNorm = redactDirect(normalized);
    if (redactedNorm !== normalized) {
      return redactedNorm;
    }
  }
  return direct;
}
