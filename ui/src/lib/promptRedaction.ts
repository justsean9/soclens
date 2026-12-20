/**
 * Optimistic client-side secret redaction mirroring `crates/soclens-core/src/redaction/mod.rs`
 * so raw secrets cannot flash or persist in React preview/chat/swarm state before IPC returns.
 *
 * Uses strictly linear-time O(n) scans and anchored/disjoint patterns (no polynomial ReDoS on V8)
 * and ASCII `\uXXXX` / `\u{XXXXX}` escapes exclusively to preserve invisible-Unicode hygiene.
 */

import { isWhitespace, redactUriUserinfo } from "./promptRedactionUri";

export const FORBIDDEN_INVISIBLE_RE =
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
    if (isWhitespace(ch) || ch === '"' || ch === "'" || ch === "<" || ch === ">" || ch === "&" || ch === "#" || ch === ";" || ch === "?") {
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
