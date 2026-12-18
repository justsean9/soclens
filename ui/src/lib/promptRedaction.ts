/**
 * Optimistic client-side secret redaction mirroring `crates/soclens-core/src/redaction/mod.rs`
 * so raw secrets cannot flash or persist in React preview/chat/swarm state before IPC returns.
 *
 * Uses ASCII `\uXXXX` / `\u{XXXXX}` escapes exclusively to preserve invisible-Unicode hygiene.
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

const SENSITIVE_KEY_PATTERN =
  "x-api-key|x-apikey|x-apikeys|x-rftoken|x-vault-token|x-auth-token|x-goog-api-key|auth-key|" +
  "(?:[A-Za-z0-9_]*[_-])?(?:api[_-]?key|private[_-]?key|secret(?:[_-]?access)?[_-]?key|secret|" +
  "access[_-]?key|password|passwd|session[_-]?token|access[_-]?token|refresh[_-]?token|" +
  "bearer[_-]?token|vault[_-]?token|auth[_-]?token|security[_-]?token|client[_-]?secret)";

const QUOTED_KV_RE = new RegExp(
  `((?:['"]?)(?:${SENSITIVE_KEY_PATTERN})(?:['"]?)\\s*[:=]\\s*)(['"])([^'"\\r\\n]{6,})\\2`,
  "gi",
);

const UNQUOTED_KV_RE = new RegExp(
  `((?:['"]?)(?:${SENSITIVE_KEY_PATTERN})(?:['"]?)\\s*[:=]\\s*)([^\\s"',;}]{6,})`,
  "gi",
);

const HOST_SUFFIX =
  "(?:localhost\\b|\\[[0-9a-fA-F:.]+\\]|\\d{1,3}(?:\\.\\d{1,3}){3}|[A-Za-z0-9_-]+(?:\\.[A-Za-z0-9_.-]+)+)";

const SCHEMELESS_USERINFO_RE = new RegExp(
  `((?:^|[\\s"'(<\\[])(?:[A-Za-z0-9._%+-]*):)(?!\\/\\/|\\[REDACTED\\])([^\\s"'<>/?#@&]+)(@${HOST_SUFFIX})`,
  "g",
);

const HOST_OR_ENC_HOST =
  "(?:localhost\\b|\\[[0-9a-fA-F:.]+\\]|\\d{1,3}(?:\\.\\d{1,3}){3}|[A-Za-z0-9_-]+(?:\\.[A-Za-z0-9_.-]+)+)";

const PCT_ENCODED_URI_USERINFO_RE = new RegExp(
  `(\\b[a-zA-Z][a-zA-Z0-9+.-]*%3a%2f%2f(?:[^\\s"'<>%]*?(?:%3a|:))?)(?!\\[REDACTED\\])([^\\s"'<>/@&]+?)(%40${HOST_OR_ENC_HOST})`,
  "gi",
);

const PCT_ENCODED_SCHEMELESS_RE = new RegExp(
  `((?:^|[\\s"'(<\\[])[A-Za-z0-9._%+-]*%3a)(?!\\[REDACTED\\])([^\\s"'<>/@&]+?)(%40${HOST_OR_ENC_HOST})`,
  "gi",
);

function redactDirect(raw: string): string {
  return raw
    .replace(
      /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
      "[REDACTED_PRIVATE_KEY]",
    )
    // Standard scheme://[user:]pass@host, malformed scheme:/[user:]pass@host, protocol-relative //[user:]pass@host
    .replace(
      /((?:\b[a-zA-Z][a-zA-Z0-9+.-]*:\/{1,2}|(?:^|[\s"'(<\[])\/\/)(?:[^/\s:@"'<>]*:)?)(?!\/\/|\[REDACTED\])([^@\s/"'<>]+)(@)/g,
      "$1[REDACTED]$3",
    )
    // Percent-encoded scheme%3A%2F%2F[user%3A]pass%40host and user%3Apass%40host
    .replace(PCT_ENCODED_URI_USERINFO_RE, "$1[REDACTED]$3")
    .replace(PCT_ENCODED_SCHEMELESS_RE, "$1[REDACTED]$3")
    // Schemeless user:pass@host and empty-user :pass@host
    .replace(SCHEMELESS_USERINFO_RE, "$1[REDACTED]$3")
    .replace(
      /\bhttps?:\/\/(?:hooks\.slack(?:-gov)?\.com\/(?:services|workflows)|discord(?:app)?\.com\/api\/webhooks|[a-z0-9.-]+\.webhook\.office\.com\/webhookb2|[a-z0-9.-]+\.logic\.azure\.com\/[^\s"'<>]*triggers|[a-z0-9.-]+\.api\.powerplatform\.com\/[^\s"'<>]*triggers)\/[^\s"'<>]+/gi,
      "[REDACTED_WEBHOOK_URL]",
    )
    .replace(/\b(sk-(?:proj-|svcacct-|ant-)?[A-Za-z0-9_-]{16,})\b/g, "[REDACTED_API_KEY]")
    .replace(/\b(gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/g, "[REDACTED_GITHUB_TOKEN]")
    .replace(/\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g, "[REDACTED_SLACK_TOKEN]")
    .replace(/\b00D[A-Za-z0-9]{12,15}![A-Za-z0-9._\-+/=]{12,}/g, "[REDACTED_SF_SESSION]")
    .replace(
      /\b(glpat-[A-Za-z0-9_-]{16,}|AIza[0-9A-Za-z_-]{30,}|AQ\.[A-Za-z0-9_-]{20,}|(?:AKIA|ASIA)[0-9A-Z]{16}|hv[sb]\.[A-Za-z0-9_-]{16,})\b/g,
      "[REDACTED_SECRET]",
    )
    .replace(/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g, "[REDACTED_JWT]")
    .replace(
      /\b((?:authorization|proxy-authorization)\s*:\s*(?:basic|ssws|apikey)\s+)[A-Za-z0-9._~+/=!-]{8,}/gi,
      "$1[REDACTED_TOKEN]",
    )
    .replace(
      /\b((?:Bearer|Basic|ApiKey|Splunk|SSWS|ApiToken)\s+)[A-Za-z0-9._~+/=!-]{12,}/gi,
      "$1[REDACTED_TOKEN]",
    )
    .replace(
      /((?:[?&#;]|%3f|%26|%23|%3b)(?:passwd|password|client_?secret|secret_?key|private_?key|access_?token|refresh_?token|auth_?token|id_?token|security_?token|api_?key)(?:=|%3d))((?:(?!%26|%23|%3b)[^\s"'<>&#])+)/gi,
      "$1[REDACTED]",
    )
    .replace(
      /((?:[?&#;]|%3f|%26|%23|%3b)(?:token|sig|signature|key|code|secret)(?:=|%3d))((?:(?!%26|%23|%3b)[^\s"'<>&#]){4,})/gi,
      "$1[REDACTED]",
    )
    .replace(QUOTED_KV_RE, "$1$2[REDACTED]$2")
    .replace(UNQUOTED_KV_RE, "$1[REDACTED]");
}

export function maskOptimisticPrompt(raw: string): string {
  if (UNICODE_EVASION_PROBE_RE.test(raw)) {
    const normalized = normalizeForSecretProbe(raw);
    const redactedNorm = redactDirect(normalized);
    if (redactedNorm !== normalized) {
      return redactedNorm;
    }
  }
  return redactDirect(raw);
}
