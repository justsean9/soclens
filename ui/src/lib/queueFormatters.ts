const FORBIDDEN_KEYS = new Set(["__proto__", "constructor", "prototype"]);
const hasOwn = (obj: object, key: string): boolean => Object.prototype.hasOwnProperty.call(obj, key);

// Epoch bounds: 2000-01-01T00:00:00Z through 2100-01-01T00:00:00Z
const MIN_EPOCH_SEC = 946_684_800;
const MAX_EPOCH_SEC = 4_102_444_800;
const MIN_EPOCH_MS = MIN_EPOCH_SEC * 1_000;
const MAX_EPOCH_MS = MAX_EPOCH_SEC * 1_000;
const MIN_EPOCH_US = MIN_EPOCH_SEC * 1_000_000;
const MAX_EPOCH_US = MAX_EPOCH_SEC * 1_000_000;

const MAX_JSON_STRING_BYTES = 65_536;
const MAX_SANITIZE_DEPTH = 8;
const MAX_DTF_CACHE = 32;

const HTML_ENTITY_RE = /&(amp|lt|gt|quot|apos|nbsp|#39|#x27|#34|#x22|#160|#xa0);/gi;
const NUMERIC_EPOCH_RE = /^\d{9,16}(?:\.\d{1,9})?$/;
const FRACTIONAL_EPOCH_RE = /^[1-4]\d{9}\.\d{1,9}$/;
const ISO_OR_SQL_DATE_RE =
  /^\d{4}-\d{2}-\d{2}(?:[T\s]\d{2}:\d{2}(?::\d{2}(?:\.\d{1,9})?)?(?:Z|[+-]\d{2}:?\d{2})?)?$/;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

const dtfCache = new Map<string, Intl.DateTimeFormat>();

export interface HumanTimestampOptions {
  includeSeconds?: boolean;
  includeZone?: boolean;
}

export interface AgeTimeDisplay {
  age: string;
  dateTime: string;
  fullTitle: string;
  iso?: string;
}

export type FormattedFieldKind =
  | "empty" | "timestamp" | "bytes" | "duration" | "boolean" | "sentinel"
  | "status" | "disposition" | "chips" | "json_object" | "json_array" | "kv_pairs" | "text";

export interface FormattedFieldValue {
  kind: FormattedFieldKind;
  text: string;
  rawText: string;
  iso?: string;
  relative?: string;
  boolValue?: boolean;
  items?: string[];
  parsedJson?: unknown;
  pairs?: Array<[string, string]>;
}

const ES_STATUS_FALLBACK: ReadonlyMap<string, string> = new Map([
  ["0", "Unassigned"], ["1", "New"], ["2", "In Progress"], ["3", "Pending"], ["4", "Resolved"], ["5", "Closed"],
]);

const ES_DISPOSITION_FALLBACK: ReadonlyMap<string, string> = new Map([
  ["0", "Unassigned"],
  ["1", "True Positive"],
  ["2", "Benign Positive"],
  ["3", "False Positive"],
  ["4", "False Positive - Inaccurate Data"],
  ["5", "Other"],
  ["6", "Undetermined"],
]);

const SENTINEL_LABELS: ReadonlyMap<string, string> = new Map([
  ["unassigned", "Unassigned"], ["unknown", "Unknown"], ["none", "None"], ["n/a", "N/A"], ["null", "Null"],
]);

const EXACT_TIMESTAMP_KEYS = new Set([
  "_time", "time", "timestamp", "orig_time", "review_time", "create_time", "update_time",
  "created_at", "updated_at", "occurred_at", "closed_at", "start_time", "end_time",
  "first_found", "last_found", "first_seen", "last_seen", "last_notification_time",
  "acknowledged_time", "createdtimeutc", "lastactivitytimeutc", "_indextime", "indextime",
  "info_min_time", "info_max_time", "info_search_time", "record_time",
]);

const EXACT_BYTES_KEYS = new Set([
  "bytes", "bytes_in", "bytes_out", "size_bytes", "file_size", "byte_count", "total_bytes",
  "sent_bytes", "received_bytes", "bytes_sent", "bytes_received", "response_bytes", "request_bytes",
]);

const EXACT_DURATION_KEYS = new Set([
  "duration", "duration_sec", "duration_secs", "duration_seconds", "duration_ms",
  "elapsed", "elapsed_ms", "elapsed_sec", "elapsed_seconds", "latency", "latency_ms",
  "response_time_ms", "ttl",
]);

const leafKey = (key: string): string => (key.split(".").pop() ?? key).trim().toLowerCase();

export function isTimestampFieldKey(key: string): boolean {
  const leaf = leafKey(key);
  if (!leaf || leaf === "drilldown_earliest_offset" || leaf === "drilldown_latest_offset") return false;
  return (
    EXACT_TIMESTAMP_KEYS.has(leaf) ||
    leaf.endsWith("_time") || leaf.endsWith("_at") || leaf.endsWith("_ts") ||
    leaf.endsWith("_timestamp") || leaf.endsWith("timeutc")
  );
}

export function isBytesFieldKey(key: string): boolean {
  const leaf = leafKey(key);
  return Boolean(leaf) && (EXACT_BYTES_KEYS.has(leaf) || leaf.endsWith("_bytes") || leaf.startsWith("bytes_"));
}

export function isDurationFieldKey(key: string): boolean {
  const leaf = leafKey(key);
  return (
    Boolean(leaf) &&
    (EXACT_DURATION_KEYS.has(leaf) ||
      leaf.endsWith("_duration") || leaf.endsWith("_duration_ms") || leaf.endsWith("_duration_sec") ||
      leaf.endsWith("_elapsed") || leaf.endsWith("_elapsed_ms") || leaf.endsWith("_latency_ms"))
  );
}

/** Single-pass O(n) plain-text HTML entity decoder (never double-decodes, zero DOM). */
export function decodeSafeHtmlEntities(text: string): string {
  if (!text || !text.includes("&")) return text;
  return text.replace(HTML_ENTITY_RE, (full, entity: string) => {
    switch (entity.toLowerCase()) {
      case "amp": return "&";
      case "lt": return "<";
      case "gt": return ">";
      case "quot": case "#34": case "#x22": return '"';
      case "apos": case "#39": case "#x27": return "'";
      case "nbsp": case "#160": case "#xa0": return " ";
      default: return full;
    }
  });
}

function epochNumberToDate(num: number): Date | null {
  if (!Number.isFinite(num) || num <= 0) return null;
  let ms: number;
  if (num >= MIN_EPOCH_SEC && num <= MAX_EPOCH_SEC) ms = Math.round(num * 1000);
  else if (num >= MIN_EPOCH_MS && num <= MAX_EPOCH_MS) ms = Math.round(num);
  else if (num >= MIN_EPOCH_US && num <= MAX_EPOCH_US) ms = Math.round(num / 1000);
  else return null;
  const dt = new Date(ms);
  return Number.isFinite(dt.getTime()) ? dt : null;
}

/** Parse ISO-8601, SQL UTC, epoch-sec (int/float), epoch-ms, and epoch-us timestamps safely. */
export function parseFlexibleTimestamp(value: unknown): Date | null {
  if (value === null || value === undefined) return null;
  if (value instanceof Date) return Number.isFinite(value.getTime()) ? value : null;
  if (typeof value === "number") return epochNumberToDate(value);
  if (typeof value !== "string") return null;

  const trimmed = value.trim();
  if (!trimmed || trimmed.length > 64) return null;
  if (NUMERIC_EPOCH_RE.test(trimmed)) return epochNumberToDate(Number(trimmed));

  if (ISO_OR_SQL_DATE_RE.test(trimmed)) {
    const normalized =
      trimmed.includes(" ") && !trimmed.includes("T")
        ? `${trimmed.replace(" ", "T")}${/[Z+-]/.test(trimmed.slice(10)) ? "" : "Z"}`
        : trimmed;
    const ms = Date.parse(normalized);
    if (Number.isFinite(ms)) {
      const dt = new Date(ms);
      return Number.isFinite(dt.getTime()) ? dt : null;
    }
  }
  return null;
}

export function toIsoTimestamp(value: unknown): string | null {
  const dt = parseFlexibleTimestamp(value);
  return dt ? dt.toISOString() : null;
}

function getDateTimeFormatter(
  timezone: string | null | undefined,
  includeSeconds: boolean,
  includeZone: boolean,
): Intl.DateTimeFormat {
  const rawTz = (timezone ?? "").trim();
  const requestedTz = rawTz && rawTz.toLowerCase() !== "local" && rawTz.toLowerCase() !== "system" ? rawTz : "";
  const cacheKey = `${requestedTz}|${includeSeconds ? 1 : 0}|${includeZone ? 1 : 0}`;
  const cached = dtfCache.get(cacheKey);
  if (cached) return cached;

  const baseOpts: Intl.DateTimeFormatOptions = {
    year: "numeric", month: "short", day: "2-digit", hour: "2-digit", minute: "2-digit",
    ...(includeSeconds ? { second: "2-digit" } : {}),
    ...(includeZone ? { timeZoneName: "short" } : {}),
  };

  let formatter: Intl.DateTimeFormat;
  if (requestedTz) {
    try {
      formatter = new Intl.DateTimeFormat(undefined, { ...baseOpts, timeZone: requestedTz });
    } catch {
      formatter = new Intl.DateTimeFormat(undefined, { ...baseOpts, timeZone: "UTC" });
    }
  } else {
    formatter = new Intl.DateTimeFormat(undefined, baseOpts);
  }

  if (dtfCache.size >= MAX_DTF_CACHE) {
    const firstKey = dtfCache.keys().next().value;
    if (firstKey !== undefined) dtfCache.delete(firstKey);
  }
  dtfCache.set(cacheKey, formatter);
  return formatter;
}

export function formatHumanTimestamp(
  value: unknown,
  timezone?: string | null,
  options?: HumanTimestampOptions,
): string {
  const dt = parseFlexibleTimestamp(value);
  if (!dt) return value === null || value === undefined ? "" : String(value);
  return getDateTimeFormatter(timezone, options?.includeSeconds ?? true, options?.includeZone ?? true).format(dt);
}

export function formatRelativeTimestamp(value: unknown, nowMs = Date.now()): string {
  const dt = parseFlexibleTimestamp(value);
  if (!dt) return value === null || value === undefined ? "" : String(value);

  const diffSec = Math.round((dt.getTime() - nowMs) / 1000);
  const absSec = Math.abs(diffSec);
  if (absSec < 45) return "just now";

  const [amount, unit]: [number, Intl.RelativeTimeFormatUnit] =
    absSec < 3600 ? [Math.round(diffSec / 60), "minute"] :
    absSec < 86_400 ? [Math.round(diffSec / 3600), "hour"] :
    absSec < 86_400 * 30 ? [Math.round(diffSec / 86_400), "day"] :
    absSec < 86_400 * 365 ? [Math.round(diffSec / (86_400 * 30)), "month"] :
    [Math.round(diffSec / (86_400 * 365)), "year"];

  if (typeof Intl !== "undefined" && typeof Intl.RelativeTimeFormat === "function") {
    try {
      return new Intl.RelativeTimeFormat("en", { numeric: "auto", style: "short" }).format(amount, unit);
    } catch {
      /* fall through */
    }
  }
  return amount < 0 ? `${Math.abs(amount)}${unit[0]} ago` : `in ${Math.abs(amount)}${unit[0]}`;
}

function getShortDateTimeFormatter(timezone?: string | null): { fmt: Intl.DateTimeFormat; isUtc: boolean } {
  const rawTz = (timezone ?? "").trim();
  const requestedTz = rawTz && rawTz.toLowerCase() !== "local" && rawTz.toLowerCase() !== "system" ? rawTz : "";
  const cacheKey = `short|${requestedTz}`;
  const cached = dtfCache.get(cacheKey);
  if (cached) {
    return {
      fmt: cached,
      isUtc: requestedTz.toUpperCase() === "UTC" || cached.resolvedOptions().timeZone === "UTC",
    };
  }

  const opts: Intl.DateTimeFormatOptions = {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
    hourCycle: "h23",
    timeZoneName: "short",
  };
  let fmt: Intl.DateTimeFormat;
  if (requestedTz) {
    try {
      fmt = new Intl.DateTimeFormat("en-US", { ...opts, timeZone: requestedTz });
    } catch {
      fmt = new Intl.DateTimeFormat("en-US", { ...opts, timeZone: "UTC" });
    }
  } else {
    fmt = new Intl.DateTimeFormat("en-US", opts);
  }
  if (dtfCache.size >= MAX_DTF_CACHE) {
    const firstKey = dtfCache.keys().next().value;
    if (firstKey !== undefined) dtfCache.delete(firstKey);
  }
  dtfCache.set(cacheKey, fmt);
  return {
    fmt,
    isUtc: requestedTz.toUpperCase() === "UTC" || fmt.resolvedOptions().timeZone === "UTC",
  };
}

/** Compact relative age string (e.g., `just now`, `11m ago`, `3h ago`, `2d ago`). */
export function formatCompactAge(value: unknown, nowMs = Date.now()): string {
  const dt = parseFlexibleTimestamp(value);
  if (!dt) return value === null || value === undefined ? "" : String(value);
  const diffSec = Math.round((dt.getTime() - nowMs) / 1000);
  const absSec = Math.abs(diffSec);
  if (absSec < 45) return "just now";
  let num: number;
  let suffix: string;
  if (absSec < 3600) {
    num = Math.max(1, Math.round(absSec / 60));
    suffix = "m";
  } else if (absSec < 86_400) {
    num = Math.max(1, Math.round(absSec / 3600));
    suffix = "h";
  } else if (absSec < 86_400 * 30) {
    num = Math.max(1, Math.round(absSec / 86_400));
    suffix = "d";
  } else if (absSec < 86_400 * 365) {
    num = Math.max(1, Math.round(absSec / (86_400 * 30)));
    suffix = "mo";
  } else {
    num = Math.max(1, Math.round(absSec / (86_400 * 365)));
    suffix = "y";
  }
  return diffSec < 0 ? `${num}${suffix} ago` : `in ${num}${suffix}`;
}

/** Short date + time string synchronized to the SOC Clock timezone (e.g., `Dec 19, 20:41 UTC`). */
export function formatShortDateTime(value: unknown, timezone?: string | null): string {
  const dt = parseFlexibleTimestamp(value);
  if (!dt) return value === null || value === undefined ? "" : String(value);
  const { fmt, isUtc } = getShortDateTimeFormatter(timezone);
  const parts = fmt.formatToParts(dt);
  const get = (type: Intl.DateTimeFormatPartTypes) => parts.find((p) => p.type === type)?.value ?? "";
  const month = get("month");
  const day = get("day");
  const hour = get("hour");
  const minute = get("minute");
  let tz = get("timeZoneName");
  if (isUtc && (tz === "GMT" || !tz)) tz = "UTC";
  if (!month || !day || !hour || !minute) return fmt.format(dt);
  return tz ? `${month} ${day}, ${hour}:${minute} ${tz}` : `${month} ${day}, ${hour}:${minute}`;
}

/** Dual `AGE / TIME` readout synchronized to the active SOC Clock timezone. */
export function formatAgeTimeDisplay(
  value: unknown,
  timezone?: string | null,
  nowMs = Date.now(),
): AgeTimeDisplay {
  const dt = parseFlexibleTimestamp(value);
  if (!dt) {
    const fallback = value === null || value === undefined ? "" : String(value);
    return { age: fallback, dateTime: "", fullTitle: fallback };
  }
  return {
    age: formatCompactAge(dt, nowMs),
    dateTime: formatShortDateTime(dt, timezone),
    fullTitle: formatHumanTimestamp(dt, timezone),
    iso: dt.toISOString(),
  };
}

export function formatBytes(bytes: number | string | null | undefined): string {
  if (bytes === null || bytes === undefined || bytes === "") return "";
  const num = typeof bytes === "number" ? bytes : Number(String(bytes).trim());
  if (!Number.isFinite(num) || num < 0) return "";
  if (num < 1024) return `${Math.round(num)} B`;
  const units = ["KB", "MB", "GB", "TB", "PB"];
  let scaled = num / 1024;
  let idx = 0;
  while (scaled >= 1024 && idx < units.length - 1) {
    scaled /= 1024;
    idx += 1;
  }
  return `${scaled.toFixed(1)} ${units[idx]}`;
}

interface IntlDurationFormatLike { format(duration: Record<string, number>): string; }
type IntlDurationFormatCtor = new (
  locales?: string | string[],
  options?: { style?: "long" | "short" | "narrow" | "digital" },
) => IntlDurationFormatLike;

export function formatDuration(
  value: number | string | null | undefined,
  unit: "seconds" | "ms" = "seconds",
): string {
  if (value === null || value === undefined || value === "") return "";
  const num = typeof value === "number" ? value : Number(String(value).trim());
  if (!Number.isFinite(num) || num < 0) return "";

  const totalMs = unit === "ms" ? num : num * 1000;
  if (totalMs === 0) return unit === "ms" ? "0 ms" : "0s";
  if (totalMs < 1000) return `${Math.round(totalMs)} ms`;
  if (unit === "ms" && totalMs < 10_000 && totalMs % 1000 !== 0) return `${(totalMs / 1000).toFixed(1)}s`;

  const totalSec = Math.floor(totalMs / 1000);
  const days = Math.floor(totalSec / 86_400);
  const hours = Math.floor((totalSec % 86_400) / 3600);
  const minutes = Math.floor((totalSec % 3600) / 60);
  const seconds = totalSec % 60;

  const parts: Record<string, number> = {};
  if (days > 0) {
    parts.days = days;
    if (hours > 0) parts.hours = hours;
    else if (minutes > 0) parts.minutes = minutes;
  } else if (hours > 0) {
    parts.hours = hours;
    if (minutes > 0) parts.minutes = minutes;
  } else if (minutes > 0) {
    parts.minutes = minutes;
    if (seconds > 0) parts.seconds = seconds;
  } else {
    parts.seconds = seconds;
  }

  const DurationFormatCtor = (Intl as unknown as { DurationFormat?: IntlDurationFormatCtor }).DurationFormat;
  if (typeof DurationFormatCtor === "function") {
    try {
      return new DurationFormatCtor("en", { style: "narrow" }).format(parts).replace(/,\s+/g, " ");
    } catch {
      /* fall through */
    }
  }
  return [
    parts.days ? `${parts.days}d` : "",
    parts.hours ? `${parts.hours}h` : "",
    parts.minutes ? `${parts.minutes}m` : "",
    parts.seconds ? `${parts.seconds}s` : "",
  ].filter(Boolean).join(" ") || "0s";
}

export function formatCompactExternalId(id: string | null | undefined): string {
  const clean = (id ?? "").trim();
  if (!clean) return "";
  if (clean.includes("@@")) {
    const prefix = (clean.split("@@")[0] ?? "").slice(0, 8) || clean.slice(0, 8);
    return `${prefix}…${clean.slice(-6)}`;
  }
  if (UUID_RE.test(clean)) return `${clean.slice(0, 8)}…${clean.slice(-4)}`;
  return clean.length > 28 ? `${clean.slice(0, 12)}…${clean.slice(-6)}` : clean;
}

function isBlankOrUnassigned(val: string): boolean {
  const low = val.trim().toLowerCase();
  return !low || low === "unassigned" || low === "unknown" || low === "none" || low === "null" || low === "n/a";
}

function readOwnerRecord(obj: Record<string, unknown> | undefined): { owner: string | null; realname: string | null } {
  if (!obj) return { owner: null, realname: null };
  let owner: string | null = null;
  let realname: string | null = null;
  if (hasOwn(obj, "owner_realname") && typeof obj.owner_realname === "string" && !isBlankOrUnassigned(obj.owner_realname)) {
    realname = decodeSafeHtmlEntities(obj.owner_realname.trim());
  }
  if (hasOwn(obj, "owner")) {
    const rawOwner = obj.owner;
    if (typeof rawOwner === "string" && !isBlankOrUnassigned(rawOwner)) {
      owner = decodeSafeHtmlEntities(rawOwner.trim());
    } else if (rawOwner && typeof rawOwner === "object" && !Array.isArray(rawOwner)) {
      const ownerObj = rawOwner as Record<string, unknown>;
      const rn = hasOwn(ownerObj, "realname") ? ownerObj.realname : undefined;
      if (!realname && typeof rn === "string" && !isBlankOrUnassigned(rn)) {
        realname = decodeSafeHtmlEntities(rn.trim());
      }
      const uname = hasOwn(ownerObj, "username")
        ? ownerObj.username
        : hasOwn(ownerObj, "name")
          ? ownerObj.name
          : undefined;
      if (typeof uname === "string" && !isBlankOrUnassigned(uname)) {
        owner = decodeSafeHtmlEntities(uname.trim());
      }
    }
  }
  return { owner, realname };
}

export function formatOwnerDisplay(assignee: string | null | undefined, rawJson?: unknown): string {
  let rawOwner: string | null = null;
  let rawRealname: string | null = null;
  if (rawJson && typeof rawJson === "object" && !Array.isArray(rawJson)) {
    const rec = rawJson as Record<string, unknown>;
    const containers = [
      rec,
      hasOwn(rec, "fields") ? rec.fields : undefined,
      hasOwn(rec, "additional_fields") ? rec.additional_fields : undefined,
    ];
    for (const c of containers) {
      if (c && typeof c === "object" && !Array.isArray(c)) {
        const parsed = readOwnerRecord(c as Record<string, unknown>);
        if (!rawOwner && parsed.owner) rawOwner = parsed.owner;
        if (!rawRealname && parsed.realname) rawRealname = parsed.realname;
      }
    }
  }
  const cleanAssignee = (assignee ?? "").trim();
  if (isBlankOrUnassigned(cleanAssignee)) {
    return rawRealname ?? rawOwner ?? "Unassigned";
  }
  const decodedAssignee = decodeSafeHtmlEntities(cleanAssignee);
  if (
    rawRealname &&
    ((rawOwner && rawOwner.toLowerCase() === decodedAssignee.toLowerCase()) ||
      rawRealname.toLowerCase() === decodedAssignee.toLowerCase())
  ) {
    return rawRealname;
  }
  return decodedAssignee;
}

const titleCaseSlug = (raw: string): string =>
  raw.replace(/[_-]+/g, " ").replace(/\s+/g, " ").trim().replace(/\b[a-z]/g, (ch) => ch.toUpperCase());

export function formatStatusFallbackLabel(status: string | number | null | undefined): string {
  const clean = status === null || status === undefined ? "" : String(status).trim();
  if (!clean) return "Unassigned";
  const low = clean.toLowerCase();
  const stripped = low.startsWith("investigation:") ? low.slice("investigation:".length) : low;
  const mappedStatus = ES_STATUS_FALLBACK.get(stripped);
  if (mappedStatus) return mappedStatus;
  if (/^\d+$/.test(stripped)) return `Status #${stripped}`;
  if (low === "in_progress" || low === "in progress") return "In Progress";
  if (low === "in-progress") return "In-progress";
  return clean.includes("_") ? titleCaseSlug(clean) : clean.charAt(0).toUpperCase() + clean.slice(1);
}

export function formatDispositionFallbackLabel(disposition: string | number | null | undefined): string {
  const clean = disposition === null || disposition === undefined ? "" : String(disposition).trim();
  if (!clean) return "Undetermined";
  const low = clean.toLowerCase();
  const code = low.startsWith("disposition:") ? low.slice("disposition:".length) : low;
  const mappedDisposition = ES_DISPOSITION_FALLBACK.get(code);
  if (mappedDisposition) return mappedDisposition;
  if (/^\d+$/.test(code)) return `Custom Disposition #${code}`;
  if (clean.includes("_") || clean.includes("-")) return titleCaseSlug(clean);
  return clean.charAt(0).toUpperCase() + clean.slice(1);
}

export function sanitizeJsonValue(val: unknown, depth = 0): unknown {
  if (val === null || val === undefined || typeof val !== "object") return val;
  if (depth >= MAX_SANITIZE_DEPTH) return Array.isArray(val) ? "[Array]" : "[Object]";
  if (Array.isArray(val)) return val.slice(0, 100).map((item) => sanitizeJsonValue(item, depth + 1));
  const out: Record<string, unknown> = Object.create(null) as Record<string, unknown>;
  for (const [k, v] of Object.entries(val as Record<string, unknown>).slice(0, 100)) {
    if (!FORBIDDEN_KEYS.has(k)) out[k] = sanitizeJsonValue(v, depth + 1);
  }
  return out;
}

export function tryParseSafeJsonString(text: string): { ok: true; value: unknown } | { ok: false } {
  const trimmed = text.trim();
  if (trimmed.length < 2 || trimmed.length > MAX_JSON_STRING_BYTES) return { ok: false };
  const f = trimmed[0];
  const l = trimmed[trimmed.length - 1];
  if (!((f === "{" && l === "}") || (f === "[" && l === "]"))) return { ok: false };
  try {
    const parsed = JSON.parse(trimmed) as unknown;
    if (parsed && typeof parsed === "object") return { ok: true, value: sanitizeJsonValue(parsed) };
  } catch {
    return { ok: false };
  }
  return { ok: false };
}

export function parseSplunkRawKvPairs(rawText: string): Array<[string, string]> {
  const trimmed = rawText.trim();
  if (!trimmed) return [];
  const pairs: Array<[string, string]> = [];
  if (trimmed.startsWith("{")) {
    const parsed = tryParseSafeJsonString(trimmed);
    if (parsed.ok && parsed.value && typeof parsed.value === "object" && !Array.isArray(parsed.value)) {
      for (const [k, v] of Object.entries(parsed.value as Record<string, unknown>).slice(0, 80)) {
        if (k.split(".").some((s) => FORBIDDEN_KEYS.has(s))) continue;
        const dv = typeof v === "string" || typeof v === "number" || typeof v === "boolean"
          ? String(v).trim()
          : summarizeStructuredValue(v);
        if (dv) pairs.push([k, dv]);
      }
      return pairs;
    }
  }
  const kvRegex = /(?:^|[,\s])([A-Za-z_][A-Za-z0-9_.:-]{0,63})=(?:"([^"]{0,512})"|([^\s,"]{1,256}))/g;
  let m: RegExpExecArray | null;
  while ((m = kvRegex.exec(trimmed)) !== null && pairs.length < 80) {
    const key = m[1];
    const val = m[2] ?? m[3];
    if (key && !key.split(".").some((s) => FORBIDDEN_KEYS.has(s)) && val !== undefined) pairs.push([key, val]);
  }
  return pairs;
}

export function summarizeStructuredValue(value: unknown): string {
  if (value === null || value === undefined) return "";
  if (typeof value === "string") return decodeSafeHtmlEntities(value);
  if (typeof value === "number" || typeof value === "boolean") return String(value);
  if (Array.isArray(value)) {
    if (value.length === 0) return "";
    const allPrim = value.every((x) => x === null || ["string", "number", "boolean"].includes(typeof x));
    if (allPrim) {
      return value.filter((x) => x !== null && String(x).trim() !== "").map((x) => decodeSafeHtmlEntities(String(x))).join(", ");
    }
    return `${value.length} item${value.length === 1 ? "" : "s"}`;
  }
  if (typeof value === "object") {
    const entries = Object.entries(value as Record<string, unknown>).filter(([k]) => !FORBIDDEN_KEYS.has(k));
    if (entries.length === 0) return "";
    const preview = entries.slice(0, 3).map(([k, v]) => {
      const vStr = v === null || v === undefined ? "null" : typeof v === "object"
        ? (Array.isArray(v) ? `[${v.length}]` : "{…}")
        : decodeSafeHtmlEntities(String(v)).slice(0, 48);
      return `${k}: ${vStr}`;
    });
    return `${preview.join(" · ")}${entries.length > 3 ? ` (+${entries.length - 3} more)` : ""}`;
  }
  return String(value);
}

const safePrettyJson = (val: unknown): string => {
  try { return JSON.stringify(val, null, 2); } catch { return String(val); }
};

function formatArrayField(arr: unknown[], rawFallback?: string): FormattedFieldValue {
  if (arr.length === 0) {
    return rawFallback
      ? { kind: "json_array", parsedJson: [], text: "0 items", rawText: rawFallback }
      : { kind: "empty", text: "(empty)", rawText: "" };
  }
  const allPrim = arr.every((x) => x === null || ["string", "number", "boolean"].includes(typeof x));
  if (allPrim) {
    const items = arr.filter((x) => x !== null && String(x).trim() !== "").map((x) => decodeSafeHtmlEntities(String(x).trim()));
    if (items.length === 0) return { kind: "empty", text: "(empty)", rawText: "" };
    return { kind: "chips", items, text: items.join(", "), rawText: rawFallback ?? items.join(", ") };
  }
  const sanitized = sanitizeJsonValue(arr);
  return { kind: "json_array", parsedJson: sanitized, text: `${arr.length} item${arr.length === 1 ? "" : "s"}`, rawText: rawFallback ?? safePrettyJson(sanitized) };
}

export function formatStructuredFieldValue(key: string, value: unknown, timezone?: string | null): FormattedFieldValue {
  if (value === null || value === undefined) return { kind: "empty", text: "(empty)", rawText: "" };
  const leaf = leafKey(key);

  if (typeof value === "boolean") {
    return { kind: "boolean", boolValue: value, text: value ? "True" : "False", rawText: String(value) };
  }
  if (Array.isArray(value)) return formatArrayField(value);
  if (typeof value === "object") {
    const rec = value as Record<string, unknown>;
    if (hasOwn(rec, "display_value") && rec.display_value !== undefined && rec.display_value !== null) {
      const dv = decodeSafeHtmlEntities(String(rec.display_value).trim());
      if (dv) return { kind: "text", text: dv, rawText: dv };
    }
    const sanitized = sanitizeJsonValue(rec) as Record<string, unknown>;
    if (Object.keys(sanitized).length === 0) return { kind: "empty", text: "(empty)", rawText: "" };
    return { kind: "json_object", parsedJson: sanitized, text: summarizeStructuredValue(sanitized), rawText: safePrettyJson(sanitized) };
  }

  const rawText = String(value);
  const trimmed = rawText.trim();
  if (!trimmed) return { kind: "empty", text: "(empty)", rawText: "" };
  const low = trimmed.toLowerCase();

  if ((leaf === "status" || leaf === "review_status") && (/^\d+$/.test(trimmed) || low.startsWith("investigation:") || low.includes("_"))) {
    return { kind: "status", text: formatStatusFallbackLabel(trimmed), rawText: trimmed };
  }
  if (leaf === "disposition" && (low.startsWith("disposition:") || /^\d+$/.test(trimmed) || low.includes("_"))) {
    return { kind: "disposition", text: formatDispositionFallbackLabel(trimmed), rawText: trimmed };
  }
  if (typeof value === "string") {
    const sentinelLabel = SENTINEL_LABELS.get(low);
    if (sentinelLabel) {
      return { kind: "sentinel", text: sentinelLabel, rawText: trimmed };
    }
  }
  if (low === "true" || low === "false") {
    return { kind: "boolean", boolValue: low === "true", text: low === "true" ? "True" : "False", rawText: trimmed };
  }
  if (isBytesFieldKey(key)) {
    const formatted = formatBytes(trimmed);
    if (formatted) return { kind: "bytes", text: formatted, rawText: trimmed };
  }
  if (isDurationFieldKey(key)) {
    const unit = leaf.endsWith("_ms") || leaf.includes("millis") || leaf === "latency" ? "ms" : "seconds";
    const formatted = formatDuration(trimmed, unit);
    if (formatted) return { kind: "duration", text: formatted, rawText: trimmed };
  }
  if (ISO_OR_SQL_DATE_RE.test(trimmed) || FRACTIONAL_EPOCH_RE.test(trimmed) || isTimestampFieldKey(key)) {
    const dt = parseFlexibleTimestamp(value);
    if (dt) {
      return { kind: "timestamp", text: formatHumanTimestamp(dt, timezone), iso: dt.toISOString(), relative: formatRelativeTimestamp(dt), rawText: trimmed };
    }
  }
  if (leaf === "_raw" && typeof value === "string") {
    const pairs = parseSplunkRawKvPairs(trimmed);
    if (pairs.length >= 2) {
      const preview = pairs.slice(0, 3).map(([k, v]) => `${k}=${v.slice(0, 32)}`).join(" · ");
      return { kind: "kv_pairs", pairs, text: `${preview}${pairs.length > 3 ? ` (+${pairs.length - 3} more)` : ""}`, rawText: trimmed };
    }
  }
  if (typeof value === "string") {
    const parsed = tryParseSafeJsonString(trimmed);
    if (parsed.ok) {
      return Array.isArray(parsed.value)
        ? formatArrayField(parsed.value, trimmed)
        : { kind: "json_object", parsedJson: parsed.value, text: summarizeStructuredValue(parsed.value), rawText: trimmed };
    }
  }
  return { kind: "text", text: decodeSafeHtmlEntities(rawText), rawText };
}
