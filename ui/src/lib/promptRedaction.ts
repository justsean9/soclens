/**
 * Optimistic client-side secret redaction mirroring `crates/soclens-core/src/redaction/mod.rs`
 * so raw secrets cannot flash or persist in React preview/chat/swarm state before IPC returns.
 *
 * Uses strictly linear-time token scans / anchored patterns (no polynomial ReDoS on V8) and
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

const SCHEME_PREFIX_RE = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/{1,3}/;
const HOST_PREFIX_RE =
  /^(?:localhost(?=$|[:/?#])|\[[0-9a-fA-F:.]+\]|\d{1,3}(?:\.\d{1,3}){3}|[A-Za-z0-9_-]+\.[A-Za-z0-9_.-]+)/i;
const PCT_SCHEME_PREFIX_RE = /^[a-zA-Z][a-zA-Z0-9+.-]*%3a%2f%2f/i;
const PCT_HOST_PREFIX_RE =
  /^(?:localhost(?=$|%3a|%2f|%3f|%23|[:/?#])|\[[0-9a-fA-F:.]+\]|\d{1,3}(?:\.\d{1,3}){3}|[A-Za-z0-9_-]+\.[A-Za-z0-9_.-]+)/i;

function redactAuthoritySlice(authority: string): string {
  const atIdx = authority.lastIndexOf("@");
  if (atIdx <= 0) return authority;
  const userinfo = authority.slice(0, atIdx);
  const host = authority.slice(atIdx);
  const colonIdx = userinfo.indexOf(":");
  if (colonIdx >= 0) {
    const pass = userinfo.slice(colonIdx + 1);
    if (!pass || pass === "[REDACTED]") return authority;
    return `${userinfo.slice(0, colonIdx + 1)}[REDACTED]${host}`;
  }
  if (userinfo === "[REDACTED]") return authority;
  return `[REDACTED]${host}`;
}

function redactPctEncodedUserinfo(core: string): string {
  const lower = core.toLowerCase();
  const atIdx = lower.indexOf("%40");
  if (atIdx <= 0) return core;
  const schemeMatch = PCT_SCHEME_PREFIX_RE.exec(core);
  if (schemeMatch) {
    const prefixEnd = schemeMatch[0].length;
    if (atIdx <= prefixEnd) return core;
    const afterAt = core.slice(atIdx + 3);
    if (!PCT_HOST_PREFIX_RE.test(afterAt)) return core;
    const userinfo = core.slice(prefixEnd, atIdx);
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
      if (!pass || pass === "[REDACTED]") return core;
      return `${core.slice(0, prefixEnd + sep.idx + sep.len)}[REDACTED]${core.slice(atIdx)}`;
    }
    return `${core.slice(0, prefixEnd)}[REDACTED]${core.slice(atIdx)}`;
  }
  const afterAt = core.slice(atIdx + 3);
  if (!PCT_HOST_PREFIX_RE.test(afterAt)) return core;
  const userinfo = core.slice(0, atIdx);
  const encColon = userinfo.toLowerCase().indexOf("%3a");
  if (encColon < 0) return core;
  if (!/^[A-Za-z0-9._%+-]*$/.test(userinfo.slice(0, encColon))) return core;
  const pass = userinfo.slice(encColon + 3);
  if (!pass || pass === "[REDACTED]") return core;
  return `${userinfo.slice(0, encColon + 3)}[REDACTED]${core.slice(atIdx)}`;
}

function redactUriUserinfoInToken(token: string): string {
  const leadMatch = /^["'(<[{]*/.exec(token);
  const lead = leadMatch ? leadMatch[0] : "";
  const rest = token.slice(lead.length);
  const trailMatch = /["')>\]};,]*$/.exec(rest);
  const trail = trailMatch ? trailMatch[0] : "";
  const core = rest.slice(0, rest.length - trail.length);
  if (!core) return token;

  let out = core;
  const schemeMatch = SCHEME_PREFIX_RE.exec(out);
  if (schemeMatch) {
    const authStart = schemeMatch[0].length;
    const afterScheme = out.slice(authStart);
    const authEndRel = afterScheme.search(/[/?#"'<>]/);
    const authority = authEndRel >= 0 ? afterScheme.slice(0, authEndRel) : afterScheme;
    const tail = authEndRel >= 0 ? afterScheme.slice(authEndRel) : "";
    out = out.slice(0, authStart) + redactAuthoritySlice(authority) + tail;
  } else if (out.startsWith("//")) {
    const afterSlashes = out.slice(2);
    const authEndRel = afterSlashes.search(/[/?#"'<>]/);
    const authority = authEndRel >= 0 ? afterSlashes.slice(0, authEndRel) : afterSlashes;
    const tail = authEndRel >= 0 ? afterSlashes.slice(authEndRel) : "";
    out = "//" + redactAuthoritySlice(authority) + tail;
  } else if (out.includes("@")) {
    const atIdx = out.lastIndexOf("@");
    const userinfo = out.slice(0, atIdx);
    const host = out.slice(atIdx + 1);
    const colonIdx = userinfo.indexOf(":");
    if (
      colonIdx >= 0 &&
      HOST_PREFIX_RE.test(host) &&
      /^[A-Za-z0-9._%+-]*$/.test(userinfo.slice(0, colonIdx))
    ) {
      const pass = userinfo.slice(colonIdx + 1);
      if (pass && pass !== "[REDACTED]" && !pass.startsWith("//") && !/[/?"'<>#]/.test(pass)) {
        out = `${userinfo.slice(0, colonIdx + 1)}[REDACTED]@${host}`;
      }
    }
  }

  if (out.toLowerCase().includes("%40")) {
    out = redactPctEncodedUserinfo(out);
  }
  return lead + out + trail;
}

function redactUriUserinfo(input: string): string {
  if (!input.includes("@") && !/%40/i.test(input)) return input;
  return input.replace(/\S+/g, redactUriUserinfoInToken);
}

const WEBHOOK_URL_RE = /https?:\/\/[^\s"'<>]+/gi;

function isSensitiveWebhookUrl(url: string): boolean {
  const lower = url.toLowerCase();
  const schemeEnd = lower.indexOf("://");
  if (schemeEnd < 0) return false;
  const rest = lower.slice(schemeEnd + 3);
  const slashIdx = rest.indexOf("/");
  if (slashIdx < 0 || slashIdx === rest.length - 1) return false;
  const host = rest.slice(0, slashIdx);
  const path = rest.slice(slashIdx);
  if ((host === "hooks.slack.com" || host === "hooks.slack-gov.com") &&
      (path.startsWith("/services/") || path.startsWith("/workflows/"))) {
    return true;
  }
  if ((host === "discord.com" || host === "discordapp.com") && path.startsWith("/api/webhooks/")) {
    return true;
  }
  if (host.endsWith(".webhook.office.com") && path.startsWith("/webhookb2/")) {
    return true;
  }
  if ((host.endsWith(".logic.azure.com") || host.endsWith(".api.powerplatform.com")) &&
      path.includes("triggers/")) {
    return true;
  }
  return false;
}

function findQueryValueEnd(input: string, start: number): number {
  let i = start;
  while (i < input.length) {
    const ch = input[i];
    if (
      ch === " " || ch === "\t" || ch === "\r" || ch === "\n" ||
      ch === '"' || ch === "'" || ch === "<" || ch === ">" ||
      ch === "&" || ch === "#"
    ) {
      break;
    }
    if (ch === "%" && i + 2 < input.length) {
      const code = input.slice(i + 1, i + 3).toLowerCase();
      if (code === "26" || code === "23" || code === "3b") {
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
  let cursor = 0;
  let match: RegExpExecArray | null;
  while ((match = QUERY_PARAM_HEAD_RE.exec(input)) !== null) {
    const param = match[1].toLowerCase();
    const valStart = QUERY_PARAM_HEAD_RE.lastIndex;
    const valEnd = findQueryValueEnd(input, valStart);
    const valLen = valEnd - valStart;
    const shouldRedact =
      (STRICT_QUERY_PARAMS.has(param) && valLen >= 1) ||
      (SHORT_QUERY_PARAMS.has(param) && valLen >= 4);
    if (shouldRedact) {
      out += input.slice(cursor, valStart) + "[REDACTED]";
      cursor = valEnd;
    }
    QUERY_PARAM_HEAD_RE.lastIndex = valEnd;
  }
  return cursor === 0 ? input : out + input.slice(cursor);
}

const QUOTED_KV_RE =
  /(?<![A-Za-z0-9_-])(['"]?)([A-Za-z0-9_-]+)\1([ \t]*[:=][ \t]*)(['"])([^'"\r\n]{6,})\4/g;
const UNQUOTED_KV_RE =
  /(?<![A-Za-z0-9_-])(['"]?)([A-Za-z0-9_-]+)\1([ \t]*[:=][ \t]*)([^\s"',;}]{6,})/g;

function redactKvPairs(input: string): string {
  if (!input.includes(":") && !input.includes("=")) return input;
  let out = input.replace(QUOTED_KV_RE, (full, q1: string, key: string, sep: string, q2: string) =>
    isSensitiveKey(key) ? `${q1}${key}${q1}${sep}${q2}[REDACTED]${q2}` : full,
  );
  out = out.replace(UNQUOTED_KV_RE, (full, q1: string, key: string, sep: string) =>
    isSensitiveKey(key) ? `${q1}${key}${q1}${sep}[REDACTED]` : full,
  );
  return out;
}

function redactPrivateKeys(input: string): string {
  if (!input.includes("-----BEGIN ")) return input;
  let out = "";
  let cursor = 0;
  while (cursor < input.length) {
    const start = input.indexOf("-----BEGIN ", cursor);
    if (start < 0) break;
    const headerEnd = input.indexOf("PRIVATE KEY-----", start + 11);
    if (headerEnd < 0) break;
    const label = input.slice(start + 11, headerEnd);
    if (!/^[A-Z0-9 ]*$/.test(label)) {
      cursor = start + 11;
      continue;
    }
    const endMarker = `-----END ${label}PRIVATE KEY-----`;
    const end = input.indexOf(endMarker, headerEnd + 16);
    if (end < 0) break;
    out += input.slice(cursor, start) + "[REDACTED_PRIVATE_KEY]";
    cursor = end + endMarker.length;
  }
  return cursor === 0 ? input : out + input.slice(cursor);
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
  if (UNICODE_EVASION_PROBE_RE.test(raw)) {
    const normalized = normalizeForSecretProbe(raw);
    const redactedNorm = redactDirect(normalized);
    return redactedNorm !== normalized ? redactedNorm : raw;
  }
  return redactDirect(raw);
}
