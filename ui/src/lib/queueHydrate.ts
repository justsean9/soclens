import type { AlertQueueItem } from "../types";
import {
  decodeSafeHtmlEntities,
  parseSplunkRawKvPairs,
  tryParseSafeJsonString,
} from "./queueFormatters";

const FORBIDDEN_SEGMENTS = new Set(["__proto__", "constructor", "prototype"]);
const TOKEN_REGEX = /\$([A-Za-z_][A-Za-z0-9_.:-]{0,127})\$/g;
const DEFAULT_MAX_OUTPUT_LENGTH = 8192;
const MAX_TOKEN_VALUE_LENGTH = 512;

// Strip C0 control chars (preserving \n and \t), BiDi overrides, and Unicode tag chars.
const UNSAFE_CONTROL_RE =
  /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f\u200b-\u200d\u202a-\u202e\u2060\u2066-\u2069\ufeff\u{e0000}-\u{e007f}]/gu;
const TOKEN_LINEBREAK_RE = /[\r\n]+/g;

/**
 * Strict allowlist of telemetry keys that may be opportunistically extracted from `_raw`
 * when absent from structured containers. Matches Rust `ALLOWED_RAW_TELEMETRY_KEYS` 1:1
 * (`crates/soclens-connectors/src/splunk/es_workflow/hydrate.rs`).
 * Identity, tenant, status, disposition, and ownership fields are excluded by default
 * to prevent `_raw` spoofing.
 */
export const ALLOWED_RAW_TELEMETRY_KEYS: ReadonlySet<string> = new Set([
  "host",
  "src",
  "src_ip",
  "dest",
  "dest_ip",
  "user",
  "process",
  "process_name",
  "image",
  "parent_process",
  "parentimage",
  "commandline",
  "command_line",
  "service_account",
  "change_ticket",
  "mitre_technique_id",
  "events",
  "payload",
]);

export interface HydrateQueueTextOptions {
  maxOutputLength?: number;
  collapseWhitespace?: boolean;
  protectedFields?: readonly string[];
}

export type HydratableAlertItem = Pick<AlertQueueItem, "title" | "raw_json"> &
  Partial<
    Pick<
      AlertQueueItem,
      "summary" | "tenant_id" | "severity" | "external_id" | "source" | "assignee" | "status" | "disposition"
    >
  >;

function isPlainRecord(val: unknown): val is Record<string, unknown> {
  return Boolean(val) && typeof val === "object" && !Array.isArray(val);
}

function hasForbiddenSegment(path: string): boolean {
  return path.split(".").some((seg) => FORBIDDEN_SEGMENTS.has(seg));
}

function formatTokenScalar(val: unknown): string | null {
  if (val === null || val === undefined) return null;
  if (typeof val === "string") {
    const clean = decodeSafeHtmlEntities(val)
      .replace(UNSAFE_CONTROL_RE, "")
      .replace(TOKEN_LINEBREAK_RE, " ")
      .trim();
    return clean ? clean.slice(0, MAX_TOKEN_VALUE_LENGTH) : null;
  }
  if (typeof val === "number") {
    return Number.isFinite(val) ? String(val) : null;
  }
  if (typeof val === "boolean") {
    return String(val);
  }
  if (Array.isArray(val)) {
    const parts: string[] = [];
    for (const item of val.slice(0, 16)) {
      if (typeof item === "string" || typeof item === "number" || typeof item === "boolean") {
        const s = formatTokenScalar(item);
        if (s) parts.push(s);
      }
    }
    if (parts.length === 0) return null;
    return parts.join(", ").slice(0, MAX_TOKEN_VALUE_LENGTH);
  }
  if (isPlainRecord(val) && Object.prototype.hasOwnProperty.call(val, "display_value")) {
    return formatTokenScalar(val.display_value);
  }
  return null;
}

function lookupExactInObject(root: Record<string, unknown>, path: string): string | null {
  if (!path || hasForbiddenSegment(path)) return null;
  if (Object.prototype.hasOwnProperty.call(root, path)) {
    const direct = formatTokenScalar(root[path]);
    if (direct !== null) return direct;
  }
  if (!path.includes(".")) return null;

  let cur: unknown = root;
  for (const seg of path.split(".")) {
    if (!seg || FORBIDDEN_SEGMENTS.has(seg)) return null;
    if (cur === null || cur === undefined || typeof cur !== "object") return null;
    if (Array.isArray(cur)) {
      const idx = Number(seg);
      if (!Number.isInteger(idx) || idx < 0 || idx >= cur.length) return null;
      cur = cur[idx];
    } else {
      const rec = cur as Record<string, unknown>;
      if (!Object.prototype.hasOwnProperty.call(rec, seg)) return null;
      cur = rec[seg];
    }
  }
  return formatTokenScalar(cur);
}

function lookupCaseInsensitiveInObject(root: Record<string, unknown>, path: string): string | null {
  if (!path || hasForbiddenSegment(path)) return null;
  const targetLow = path.toLowerCase();
  for (const [k, v] of Object.entries(root)) {
    if (FORBIDDEN_SEGMENTS.has(k)) continue;
    if (k.toLowerCase() === targetLow) {
      const s = formatTokenScalar(v);
      if (s !== null) return s;
    }
  }
  if (!path.includes(".")) return null;

  let cur: unknown = root;
  for (const seg of path.split(".")) {
    if (!seg || FORBIDDEN_SEGMENTS.has(seg)) return null;
    if (cur === null || cur === undefined || typeof cur !== "object") return null;
    if (Array.isArray(cur)) {
      const idx = Number(seg);
      if (!Number.isInteger(idx) || idx < 0 || idx >= cur.length) return null;
      cur = cur[idx];
    } else {
      const rec = cur as Record<string, unknown>;
      const segLow = seg.toLowerCase();
      let matchedVal: unknown = undefined;
      let found = false;
      for (const [k, v] of Object.entries(rec)) {
        if (FORBIDDEN_SEGMENTS.has(k)) continue;
        if (k.toLowerCase() === segLow) {
          matchedVal = v;
          found = true;
          break;
        }
      }
      if (!found) return null;
      cur = matchedVal;
    }
  }
  return formatTokenScalar(cur);
}

function extractNestedContainer(
  root: Record<string, unknown>,
  key: "fields" | "additional_fields",
): Record<string, unknown> | null {
  if (!Object.prototype.hasOwnProperty.call(root, key)) return null;
  const val = root[key];
  if (isPlainRecord(val)) return val;
  if (typeof val === "string") {
    const parsed = tryParseSafeJsonString(val);
    if (parsed.ok && isPlainRecord(parsed.value)) return parsed.value;
  }
  return null;
}

function isAllowedRawKey(
  token: string,
  extraProtected?: ReadonlySet<string>,
): boolean {
  const tokenLow = token.toLowerCase();
  const strippedLow = tokenLow.startsWith("result.") ? tokenLow.slice(7) : tokenLow;
  if (!ALLOWED_RAW_TELEMETRY_KEYS.has(strippedLow)) return false;
  if (extraProtected && (extraProtected.has(strippedLow) || extraProtected.has(tokenLow))) {
    return false;
  }
  return true;
}

/**
 * Single-pass O(n) non-recursive `$field$` and `$result.<field>$` token hydrator.
 * Lookup precedence:
 *   1. Authoritative `extraFields` (exact, then ASCII case-insensitive) so updated item state overrides stale `rawJson`
 *   2. Exact match across `rawJson` structured tiers (top-level `rawJson`, nested `fields`/`additional_fields`)
 *   3. ASCII case-insensitive match across `rawJson` structured tiers
 *   4. `_raw` KV/JSON fallback ONLY for strict `ALLOWED_RAW_TELEMETRY_KEYS` not in `options.protectedFields`
 */
export function hydrateQueueText(
  template: string,
  rawJson: unknown,
  extraFields?: Record<string, unknown>,
  options?: HydrateQueueTextOptions,
): string {
  if (!template) return "";
  const maxOut = Math.max(64, options?.maxOutputLength ?? DEFAULT_MAX_OUTPUT_LENGTH);
  const collapseWs = options?.collapseWhitespace ?? false;

  const cleanLiteral = (segment: string): string => {
    const decoded = decodeSafeHtmlEntities(segment).replace(UNSAFE_CONTROL_RE, "");
    return collapseWs ? decoded.replace(TOKEN_LINEBREAK_RE, " ") : decoded;
  };

  if (!template.includes("$")) {
    const out = cleanLiteral(template);
    const trimmed = collapseWs ? out.trim() : out;
    return trimmed.length > maxOut ? trimmed.slice(0, maxOut) : trimmed;
  }

  const authoritativeContainer = isPlainRecord(extraFields) ? extraFields : null;
  const rawContainers: Record<string, unknown>[] = [];
  let rawKvPairs: Array<[string, string]> | null = null;
  let rawKvLoaded = false;

  if (isPlainRecord(rawJson)) {
    rawContainers.push(rawJson);
    const fieldsObj = extractNestedContainer(rawJson, "fields");
    if (fieldsObj) rawContainers.push(fieldsObj);
    const addObj = extractNestedContainer(rawJson, "additional_fields");
    if (addObj) rawContainers.push(addObj);
  }

  const extraProtected =
    options?.protectedFields && options.protectedFields.length > 0
      ? new Set(options.protectedFields.map((s) => s.trim().toLowerCase()).filter(Boolean))
      : undefined;

  const ensureRawKv = (): Array<[string, string]> => {
    if (!rawKvLoaded) {
      rawKvLoaded = true;
      if (
        isPlainRecord(rawJson) &&
        Object.prototype.hasOwnProperty.call(rawJson, "_raw") &&
        typeof rawJson._raw === "string" &&
        rawJson._raw.trim()
      ) {
        rawKvPairs = parseSplunkRawKvPairs(rawJson._raw);
      } else {
        rawKvPairs = [];
      }
    }
    return rawKvPairs ?? [];
  };

  const resolveToken = (token: string): string | null => {
    if (!token || hasForbiddenSegment(token)) return null;
    const stripped = token.toLowerCase().startsWith("result.") ? token.slice(7) : token;
    const candidates = stripped !== token ? [token, stripped] : [token];

    // 1. Authoritative extraFields tier (exact, then ASCII case-insensitive)
    if (authoritativeContainer) {
      for (const cand of candidates) {
        const hit = lookupExactInObject(authoritativeContainer, cand);
        if (hit !== null) return hit;
      }
      for (const cand of candidates) {
        const hit = lookupCaseInsensitiveInObject(authoritativeContainer, cand);
        if (hit !== null) return hit;
      }
    }

    // 2. Exact match across rawJson structured tiers
    for (const container of rawContainers) {
      for (const cand of candidates) {
        const hit = lookupExactInObject(container, cand);
        if (hit !== null) return hit;
      }
    }

    // 3. ASCII case-insensitive match across rawJson structured tiers
    for (const container of rawContainers) {
      for (const cand of candidates) {
        const hit = lookupCaseInsensitiveInObject(container, cand);
        if (hit !== null) return hit;
      }
    }

    // 4. _raw KV/JSON fallback (strict telemetry allowlist + caller protectedFields)
    if (!isAllowedRawKey(token, extraProtected)) return null;
    const kvPairs = ensureRawKv();
    if (kvPairs.length === 0) return null;

    const strippedLow = stripped.toLowerCase();
    for (const [k, v] of kvPairs) {
      if (k === stripped && ALLOWED_RAW_TELEMETRY_KEYS.has(k.toLowerCase())) {
        const s = formatTokenScalar(v);
        if (s !== null) return s;
      }
    }
    for (const [k, v] of kvPairs) {
      const kLow = k.toLowerCase();
      if (kLow === strippedLow && ALLOWED_RAW_TELEMETRY_KEYS.has(kLow)) {
        const s = formatTokenScalar(v);
        if (s !== null) return s;
      }
    }
    return null;
  };

  // Single-pass scan with strict output-length bounding (never re-scans substituted values)
  const chunks: string[] = [];
  let totalLen = 0;
  let lastIdx = 0;
  const re = new RegExp(TOKEN_REGEX.source, "g");
  let match: RegExpExecArray | null;

  const pushChunk = (text: string): boolean => {
    if (!text) return totalLen < maxOut;
    const remaining = maxOut - totalLen;
    if (remaining <= 0) return false;
    if (text.length <= remaining) {
      chunks.push(text);
      totalLen += text.length;
      return true;
    }
    chunks.push(text.slice(0, remaining));
    totalLen = maxOut;
    return false;
  };

  while ((match = re.exec(template)) !== null) {
    const lit = cleanLiteral(template.slice(lastIdx, match.index));
    if (!pushChunk(lit)) {
      lastIdx = template.length;
      break;
    }
    const resolved = resolveToken(match[1]);
    const replacement = resolved !== null ? resolved : match[0];
    if (!pushChunk(replacement)) {
      lastIdx = template.length;
      break;
    }
    lastIdx = match.index + match[0].length;
  }

  if (lastIdx < template.length && totalLen < maxOut) {
    pushChunk(cleanLiteral(template.slice(lastIdx)));
  }

  const combined = chunks.join("");
  return collapseWs ? combined.trim() : combined;
}

export function buildAlertHydrationExtras(
  item: HydratableAlertItem | null | undefined,
): Record<string, unknown> {
  if (!item) return {};
  const extras: Record<string, unknown> = {};
  if (item.tenant_id) extras.tenant_id = item.tenant_id;
  if (item.severity) extras.severity = item.severity;
  if (item.external_id) extras.external_id = item.external_id;
  if (item.source) extras.source = item.source;
  if (item.assignee) extras.assignee = item.assignee;
  if (item.status) extras.status = item.status;
  if (item.disposition) extras.disposition = item.disposition;
  return extras;
}

function readRawString(raw: unknown, key: string): string | null {
  if (!isPlainRecord(raw) || !Object.prototype.hasOwnProperty.call(raw, key)) return null;
  const v = raw[key];
  return typeof v === "string" && v.trim() ? v.trim() : null;
}

function lookupLongStringPath(root: Record<string, unknown>, path: string): string | null {
  if (!path || hasForbiddenSegment(path)) return null;
  let cur: unknown = root;
  for (const seg of path.split(".")) {
    if (!seg || FORBIDDEN_SEGMENTS.has(seg)) return null;
    if (cur === null || cur === undefined || typeof cur !== "object") return null;
    if (Array.isArray(cur)) {
      const idx = Number(seg);
      if (!Number.isInteger(idx) || idx < 0 || idx >= cur.length) return null;
      cur = cur[idx];
    } else {
      const rec = cur as Record<string, unknown>;
      if (!Object.prototype.hasOwnProperty.call(rec, seg)) return null;
      cur = rec[seg];
    }
  }
  if (typeof cur === "string" && cur.trim()) return cur.trim();
  if (
    isPlainRecord(cur) &&
    Object.prototype.hasOwnProperty.call(cur, "display_value") &&
    typeof cur.display_value === "string" &&
    cur.display_value.trim()
  ) {
    return cur.display_value.trim();
  }
  return null;
}

export function getHydratedAlertTitle(item: HydratableAlertItem | null | undefined): string {
  if (!item) return "";
  const base =
    item.title?.trim() ||
    readRawString(item.raw_json, "rule_title") ||
    readRawString(item.raw_json, "orig_rule_title") ||
    "";
  if (!base) return "";
  return hydrateQueueText(base, item.raw_json, buildAlertHydrationExtras(item), {
    collapseWhitespace: true,
  });
}

export function getRawAlertTitleTemplate(
  item: HydratableAlertItem | null | undefined,
): string | null {
  if (!item) return null;
  const hydrated = getHydratedAlertTitle(item);
  const backendRaw = readRawString(item.raw_json, "_soclens_raw_rule_title");
  if (backendRaw && backendRaw !== hydrated) {
    return backendRaw;
  }

  const titleTrimmed = (item.title ?? "").trim();
  if (titleTrimmed && titleTrimmed.includes("$") && titleTrimmed !== hydrated) {
    return titleTrimmed;
  }

  const origRuleTitle =
    readRawString(item.raw_json, "orig_rule_title") ??
    readRawString(item.raw_json, "rule_title");
  if (origRuleTitle && origRuleTitle.includes("$") && origRuleTitle !== hydrated) {
    return origRuleTitle;
  }
  return null;
}

export function getHydratedAlertDescription(
  item: HydratableAlertItem | null | undefined,
  descriptionPaths?: readonly string[],
): string {
  if (!item) return "";
  let base = "";
  if (descriptionPaths && descriptionPaths.length > 0 && isPlainRecord(item.raw_json)) {
    for (const p of descriptionPaths) {
      const hit = lookupLongStringPath(item.raw_json, p);
      if (hit) {
        base = hit;
        break;
      }
    }
  }
  if (!base) {
    base =
      item.summary?.trim() ||
      readRawString(item.raw_json, "rule_description") ||
      readRawString(item.raw_json, "orig_rule_description") ||
      readRawString(item.raw_json, "description") ||
      "";
  }
  if (!base) return "";
  return hydrateQueueText(base, item.raw_json, buildAlertHydrationExtras(item));
}
