import type { NormalizedObservable, ProviderFieldMapping } from "../../../types";

export type FieldValueType = "str" | "num" | "bool" | "arr" | "obj" | "date" | "empty";

export interface FlattenedJsonField {
  path: string;
  key: string;
  displayValue: string;
  rawValue: unknown;
  valueType: FieldValueType;
  isEmpty: boolean;
  isInternal: boolean;
  fromRawLog?: boolean;
  mapping?: ProviderFieldMapping;
}

export interface FlattenedJsonResult {
  fields: FlattenedJsonField[];
  truncated: boolean;
}

const FORBIDDEN_SEGMENTS = new Set(["__proto__", "constructor", "prototype"]);
const MAX_DEPTH = 8;
const MAX_FIELDS = 500;

const COMMON_INTERNAL_KEYS = new Set([
  "_bkt",
  "_cd",
  "_si",
  "_serial",
  "_indextime",
  "_subsecond",
  "_sourcetype",
  "_eventtype_color",
  "_offset",
  "_position",
  "_score",
  "_shard",
  "_node",
  "sort",
  "linecount",
  "timestartpos",
  "timeendpos",
  "splunk_server",
  "splunk_server_group",
  "info_min_time",
  "info_max_time",
  "info_search_time",
  "orig_action_name",
  "orig_rid",
  "orig_sid",
  "orig_queue_id",
  "queue_id",
  "agent_response_progress_key",
  "extract_artifacts",
  "investigation_profiles",
  "is_investigation",
  "tag::eventtype",
  "sys_mod_count",
  "sys_class_name",
  "etag",
  "@etag",
]);

export function isInternalMetadataKey(providerId: string, fieldPath: string): boolean {
  const leaf = fieldPath.split(".").pop() ?? fieldPath;
  const low = leaf.toLowerCase();
  const pathLow = fieldPath.toLowerCase();

  if (COMMON_INTERNAL_KEYS.has(low)) return true;
  if (low.startsWith("psrsvd_") || low.startsWith("date_")) return true;
  if (providerId === "splunk_es") {
    if (
      low === "notable_type" ||
      low === "source_guid" ||
      low === "status_default" ||
      low === "disposition_default" ||
      low === "status_end" ||
      low === "drilldown_earliest_offset" ||
      low === "drilldown_latest_offset"
    ) {
      return true;
    }
  }
  if (pathLow.startsWith("_raw.") && (COMMON_INTERNAL_KEYS.has(low) || low.startsWith("info_"))) {
    return true;
  }
  return false;
}

export function classifyValueType(val: unknown): FieldValueType {
  if (val === null || val === undefined) return "empty";
  if (typeof val === "string") {
    const t = val.trim();
    if (!t) return "empty";
    if (/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}/.test(t)) return "date";
    return "str";
  }
  if (typeof val === "number") return Number.isFinite(val) ? "num" : "empty";
  if (typeof val === "boolean") return "bool";
  if (Array.isArray(val)) return val.length === 0 ? "empty" : "arr";
  if (typeof val === "object") return Object.keys(val as Record<string, unknown>).length === 0 ? "empty" : "obj";
  return "str";
}

function extractAdfPlainText(
  node: unknown,
  depth = 0,
  state = { nodes: 0, chars: 0 },
): string {
  if (!node || typeof node !== "object" || depth > 16 || state.nodes >= 512 || state.chars >= 8192) {
    return "";
  }
  state.nodes += 1;
  const rec = node as Record<string, unknown>;
  if (typeof rec.text === "string") {
    const remaining = 8192 - state.chars;
    if (remaining <= 0) return "";
    const slice = rec.text.slice(0, remaining);
    state.chars += slice.length;
    return slice;
  }
  if (Array.isArray(rec.content)) {
    const joined = rec.content
      .map((child) => extractAdfPlainText(child, depth + 1, state))
      .filter(Boolean)
      .join(" ");
    return depth === 0 ? joined.replace(/\s+/g, " ").trim() : joined;
  }
  return "";
}

export function unwrapDisplayValue(val: unknown): string {
  if (val === null || val === undefined) return "";
  if (typeof val === "string") return val;
  if (typeof val === "number" || typeof val === "boolean") return String(val);
  if (Array.isArray(val)) {
    if (val.length === 0) return "";
    const primitives = val.every((x) => x === null || ["string", "number", "boolean"].includes(typeof x));
    if (primitives) return val.filter((x) => x !== null && x !== "").join(", ");
    try {
      return JSON.stringify(val);
    } catch {
      return "[Array]";
    }
  }
  if (typeof val === "object") {
    const rec = val as Record<string, unknown>;
    if ("display_value" in rec && rec.display_value !== undefined && rec.display_value !== null) {
      const dv = String(rec.display_value).trim();
      if (dv) return dv;
      if ("value" in rec && rec.value !== undefined && rec.value !== null) return String(rec.value);
      return "";
    }
    if (rec.type === "doc" && Array.isArray(rec.content)) {
      return extractAdfPlainText(rec);
    }
    try {
      return JSON.stringify(rec);
    } catch {
      return "[Object]";
    }
  }
  return String(val);
}

export function lookupJsonPath(root: unknown, dotPath: string): unknown {
  if (!root || typeof root !== "object" || !dotPath) return undefined;
  const parts = dotPath.split(".");
  let cur: unknown = root;
  for (const seg of parts) {
    if (!seg || FORBIDDEN_SEGMENTS.has(seg)) return undefined;
    if (cur === null || cur === undefined || typeof cur !== "object") return undefined;
    if (Array.isArray(cur)) {
      const idx = Number(seg);
      if (!Number.isInteger(idx) || idx < 0 || idx >= cur.length) return undefined;
      cur = cur[idx];
    } else {
      const obj = cur as Record<string, unknown>;
      if (!Object.prototype.hasOwnProperty.call(obj, seg)) return undefined;
      cur = obj[seg];
    }
  }
  return cur;
}

export function lookupAnyPath(root: unknown, paths: readonly string[]): { path: string; value: string; raw: unknown } | null {
  for (const p of paths) {
    const raw = lookupJsonPath(root, p);
    const str = unwrapDisplayValue(raw).trim();
    if (str) return { path: p, value: str, raw };
  }
  return null;
}

function parseSplunkRawPairs(rawText: string): Array<[string, string]> {
  const trimmed = rawText.trim();
  if (!trimmed) return [];
  const pairs: Array<[string, string]> = [];
  if (trimmed.startsWith("{")) {
    try {
      const parsed = JSON.parse(trimmed) as unknown;
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        for (const [k, v] of Object.entries(parsed as Record<string, unknown>).slice(0, 80)) {
          if (!k.split(".").some((s) => FORBIDDEN_SEGMENTS.has(s))) {
            const dv = unwrapDisplayValue(v).trim();
            if (dv) pairs.push([k, dv]);
          }
        }
        return pairs;
      }
    } catch {
      // fall through to KV parse
    }
  }
  const kvRegex = /(?:^|[,\s])([A-Za-z_][A-Za-z0-9_.:-]{0,63})=(?:"([^"]{0,512})"|([^\s,"]{1,256}))/g;
  let m: RegExpExecArray | null;
  while ((m = kvRegex.exec(trimmed)) !== null && pairs.length < 80) {
    const key = m[1];
    const val = m[2] ?? m[3];
    if (key && !key.split(".").some((s) => FORBIDDEN_SEGMENTS.has(s)) && val !== undefined) {
      pairs.push([key, val]);
    }
  }
  return pairs;
}

export function resolveMappingMap(
  mappings: readonly ProviderFieldMapping[],
  providerId: string,
): Map<string, ProviderFieldMapping> {
  const normPid = providerId.trim().toLowerCase();
  const map = new Map<string, ProviderFieldMapping>();
  for (const m of mappings) {
    if (m.provider_id === "*") {
      map.set(m.field_path.toLowerCase(), m);
    }
  }
  for (const m of mappings) {
    if (m.provider_id.toLowerCase() === normPid) {
      map.set(m.field_path.toLowerCase(), m);
    }
  }
  return map;
}

export function flattenRawJson(
  rawJson: unknown,
  providerId: string,
  mappings: readonly ProviderFieldMapping[] = [],
): FlattenedJsonResult {
  const fields: FlattenedJsonField[] = [];
  const seenPaths = new Set<string>();
  const mappingMap = resolveMappingMap(mappings, providerId);
  let truncated = false;

  const pushField = (path: string, rawVal: unknown, fromRawLog = false) => {
    if (fields.length >= MAX_FIELDS) {
      truncated = true;
      return;
    }
    const lowPath = path.toLowerCase();
    if (seenPaths.has(lowPath)) return;
    seenPaths.add(lowPath);

    const valType = classifyValueType(rawVal);
    const displayValue = unwrapDisplayValue(rawVal).trim();
    const isEmpty = valType === "empty" || displayValue === "";
    const mapping = mappingMap.get(lowPath);
    const isInternal =
      mapping?.target_section === "hidden_internal" ||
      (!mapping && isInternalMetadataKey(providerId, path));

    fields.push({
      path,
      key: path.split(".").pop() ?? path,
      displayValue,
      rawValue: rawVal,
      valueType: valType,
      isEmpty,
      isInternal,
      fromRawLog,
      mapping,
    });
  };

  const walk = (node: unknown, prefix: string, depth: number) => {
    if (fields.length >= MAX_FIELDS) {
      truncated = true;
      return;
    }
    if (node === null || node === undefined) {
      if (prefix) pushField(prefix, node);
      return;
    }
    if (typeof node !== "object") {
      if (prefix) pushField(prefix, node);
      return;
    }
    if (Array.isArray(node)) {
      if (node.length === 0) {
        if (prefix) pushField(prefix, node);
        return;
      }
      const allPrimitives = node.every(
        (x) => x === null || ["string", "number", "boolean"].includes(typeof x),
      );
      if (allPrimitives || depth >= MAX_DEPTH) {
        if (prefix) pushField(prefix, node);
        return;
      }
      if (prefix) pushField(prefix, node);
      node.slice(0, 10).forEach((item, idx) => {
        walk(item, `${prefix}.${idx}`, depth + 1);
      });
      return;
    }

    const obj = node as Record<string, unknown>;
    if ("display_value" in obj && Object.keys(obj).length <= 3) {
      if (prefix) pushField(prefix, obj);
      return;
    }
    if (obj.type === "doc" && Array.isArray(obj.content)) {
      if (prefix) pushField(prefix, obj);
      return;
    }

    const entries = Object.entries(obj);
    if (entries.length === 0) {
      if (prefix) pushField(prefix, obj);
      return;
    }
    if (depth >= MAX_DEPTH) {
      if (prefix) pushField(prefix, obj);
      return;
    }
    for (const [k, v] of entries) {
      if (FORBIDDEN_SEGMENTS.has(k)) continue;
      const nextPath = prefix ? `${prefix}.${k}` : k;
      if (v && typeof v === "object") {
        walk(v, nextPath, depth + 1);
      } else {
        pushField(nextPath, v);
      }
    }
  };

  if (rawJson && typeof rawJson === "object") {
    walk(rawJson, "", 0);
    const rawStr = lookupJsonPath(rawJson, "_raw");
    if (typeof rawStr === "string" && rawStr.trim()) {
      for (const [k, v] of parseSplunkRawPairs(rawStr)) {
        if (!seenPaths.has(k.toLowerCase())) {
          pushField(`_raw.${k}`, v, true);
        }
      }
    }
  }

  return { fields, truncated };
}

export function interpolateSplunkTokens(template: string, rawJson: unknown): string {
  if (!template) return "";
  const sanitized = template.replace(/[\r\n\0-\x1f]/g, " ").trim();
  return sanitized.replace(/\$([A-Za-z0-9_.:-]+)\$/g, (full, tok: string) => {
    const val = lookupJsonPath(rawJson, tok);
    const str = unwrapDisplayValue(val).trim();
    if (!str) return full;
    return str.replace(/[\r\n\0-\x1f]/g, " ");
  });
}

export function mappingSemanticToObservableKind(semanticType: string): string | null {
  switch (semanticType) {
    case "ioc_ip":
      return "ip";
    case "ioc_domain":
      return "domain";
    case "ioc_user":
      return "user";
    case "ioc_host":
      return "host";
    case "ioc_hash":
      return "hash";
    case "ioc_url":
      return "url";
    default:
      return null;
  }
}

export function extractMappedObservables(
  fields: readonly FlattenedJsonField[],
): NormalizedObservable[] {
  const out: NormalizedObservable[] = [];
  for (const f of fields) {
    if (!f.mapping || f.isEmpty) continue;
    const kind = mappingSemanticToObservableKind(f.mapping.semantic_type);
    if (!kind) continue;
    out.push({
      kind,
      value: f.displayValue,
      role: "mapped_field",
      reputation: null,
      detail: `${f.mapping.display_label} (${f.path})`,
    });
  }
  return out;
}
