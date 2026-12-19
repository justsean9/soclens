import type { AlertQueueItem, ProviderDescriptor, ProviderFieldMapping } from "../types";
import { lookupJsonPath } from "../views/queue/inspector/rawJsonExplorer";
import {
  isAlertClosed,
  resolveDispositionDisplayLabel,
  resolveProviderDescriptor,
  resolveStatusDisplayLabel,
} from "./alertProviders";
import {
  canonicalDispositionKeys,
  findProviderDispositionOption,
  isDefaultDisposition,
  normalizeStatusKey,
  statusValuesEqual,
} from "./esWorkflow/workflow";
import { classifyAlertVerdict, pickPreferredTenantLabel } from "./queueGrouping";
import { computeAlertSla } from "./queueSla";

export const MAX_QUERY_LENGTH = 512;
export const MAX_QUERY_TOKENS = 32;
const MAX_RAW_JSON_LEAVES = 80;
const MAX_RAW_JSON_LEAF_LEN = 120;

export interface QueryToken {
  raw: string;
  negated: boolean;
  key: string | null;
  values: string[];
  hasWildcard: boolean;
}

export interface ParsedQueueQuery {
  raw: string;
  truncated: boolean;
  tokens: QueryToken[];
}

export interface QueueQueryEvalContext {
  resolvedSite?: string;
  sitePrefix?: string;
  siteByAlertId?: ReadonlyMap<string, string>;
  provider?: ProviderDescriptor | null;
  resolveProv?: (src: string) => ProviderDescriptor;
  currentAnalystId?: string;
  mappings?: readonly ProviderFieldMapping[];
  clusterAlertIds?: ReadonlySet<string>;
  clusterByAlertId?: ReadonlyMap<string, unknown>;
  nowMs?: number;
}

export interface QuerySuggestion {
  label: string;
  insertText: string;
  description?: string;
  count?: number;
}

const KEY_ALIAS_GROUP: ReadonlyMap<string, string> = new Map([
  ["site", "site"], ["tenant", "tenant"], ["fi", "tenant"], ["source", "source"], ["src", "source"],
  ["sev", "sev"], ["severity", "sev"], ["verdict", "verdict"], ["ai", "verdict"], ["conf", "conf"], ["confidence", "conf"],
  ["status", "status"], ["owner", "owner"], ["assignee", "owner"], ["host", "host"], ["ip", "ip"],
  ["user", "user"], ["sender", "user"], ["mitre", "mitre"], ["id", "id"], ["sla", "sla"], ["has", "has"], ["field", "field"],
]);

const SEV_ALIASES: ReadonlyMap<string, string> = new Map([
  ["crit", "critical"], ["critical", "critical"], ["high", "high"], ["med", "medium"], ["medium", "medium"], ["low", "low"], ["info", "low"],
]);

const VERDICT_SYNONYMS: ReadonlyMap<string, readonly string[]> = new Map([
  ["tp", ["true_positive", "threat"]], ["true_positive", ["true_positive", "threat"]], ["threat", ["true_positive", "threat"]],
  ["fp", ["false_positive", "clean"]], ["false_positive", ["false_positive", "clean"]], ["clean", ["false_positive", "clean"]],
  ["benign", ["benign_positive", "spam", "benign"]], ["benign_positive", ["benign_positive", "spam", "benign"]], ["spam", ["benign_positive", "spam", "benign"]],
  ["susp", ["suspicious"]], ["suspicious", ["suspicious"]],
  ["untriaged", ["untriaged", "undetermined", "inconclusive", ""]], ["undetermined", ["untriaged", "undetermined", "inconclusive", ""]], ["inconclusive", ["untriaged", "undetermined", "inconclusive", ""]],
]);

/**
 * Iterative two-pointer case-insensitive glob matcher supporting `*` and `?`.
 * Never uses `new RegExp(...)` on user input, preventing ReDoS.
 */
export function globMatch(pattern: string, text: string): boolean {
  const p = pattern.toLowerCase();
  const t = text.toLowerCase();
  let pi = 0;
  let ti = 0;
  let starIdx = -1;
  let matchIdx = 0;

  while (ti < t.length) {
    if (pi < p.length && (p[pi] === "?" || p[pi] === t[ti])) {
      pi += 1;
      ti += 1;
    } else if (pi < p.length && p[pi] === "*") {
      starIdx = pi;
      matchIdx = ti;
      pi += 1;
    } else if (starIdx !== -1) {
      pi = starIdx + 1;
      matchIdx += 1;
      ti = matchIdx;
    } else {
      return false;
    }
  }
  while (pi < p.length && p[pi] === "*") pi += 1;
  return pi === p.length;
}

function matchValue(pattern: string, candidate: string): boolean {
  const pat = pattern.trim();
  if (!pat) return true;
  const text = candidate.trim();
  if (!text) return false;
  return pat.includes("*") || pat.includes("?") ? globMatch(pat, text) : text.toLowerCase().includes(pat.toLowerCase());
}

function splitRawSegments(input: string): string[] {
  const out: string[] = [];
  let cur = "";
  let inQuotes = false;
  for (let i = 0; i < input.length; i += 1) {
    const ch = input[i];
    if (ch === '"') {
      inQuotes = !inQuotes;
      cur += ch;
    } else if (!inQuotes && /\s/.test(ch)) {
      if (cur.length > 0) {
        out.push(cur);
        cur = "";
        if (out.length >= MAX_QUERY_TOKENS) break;
      }
    } else {
      cur += ch;
    }
  }
  if (cur.length > 0 && out.length < MAX_QUERY_TOKENS) out.push(cur);
  return out;
}

const stripOuterQuotes = (s: string) => (s.length >= 2 && s.startsWith('"') && s.endsWith('"') ? s.slice(1, -1) : s);

function splitCommaValues(rawVal: string): string[] {
  const vals: string[] = [];
  let cur = "";
  let inQuotes = false;
  for (let i = 0; i < rawVal.length; i += 1) {
    const ch = rawVal[i];
    if (ch === '"') inQuotes = !inQuotes;
    else if (!inQuotes && ch === ",") {
      const cleaned = stripOuterQuotes(cur.trim());
      if (cleaned) vals.push(cleaned);
      cur = "";
    } else cur += ch;
  }
  const tail = stripOuterQuotes(cur.trim());
  if (tail) vals.push(tail);
  return vals;
}

export function parseQueueQuery(raw: string): ParsedQueueQuery {
  const bounded = (raw ?? "").slice(0, MAX_QUERY_LENGTH);
  const truncated = (raw ?? "").length > MAX_QUERY_LENGTH;
  const tokens: QueryToken[] = [];

  for (const seg of splitRawSegments(bounded.trim())) {
    if (!seg) continue;
    let rest = seg;
    let negated = false;
    if ((rest.startsWith("-") || rest.startsWith("!")) && rest.length > 1) {
      negated = true;
      rest = rest.slice(1);
    }
    const colonIdx = rest.indexOf(":");
    if (colonIdx > 0 && !rest.startsWith('"')) {
      const rawKey = rest.slice(0, colonIdx).toLowerCase();
      const rawVal = rest.slice(colonIdx + 1);
      if (/^[a-z0-9_.-]+$/.test(rawKey)) {
        if (!rawVal) continue;
        const values = splitCommaValues(rawVal);
        if (values.length > 0) {
          tokens.push({ raw: seg, negated, key: rawKey, values, hasWildcard: values.some((v) => v.includes("*") || v.includes("?")) });
        }
        continue;
      }
    }
    const bare = stripOuterQuotes(rest);
    if (bare) tokens.push({ raw: seg, negated, key: null, values: [bare], hasWildcard: bare.includes("*") || bare.includes("?") });
  }
  return { raw: bounded, truncated, tokens };
}

const slugifyLabel = (label: string) => label.trim().toLowerCase().replace(/[^a-z0-9]+/g, "_").replace(/^_+|_+$/g, "");

function collectRawJsonLeaves(root: unknown, out: Array<[string, string]>, prefix = ""): void {
  if (out.length >= MAX_RAW_JSON_LEAVES || root === null || root === undefined) return;
  if (typeof root === "string" || typeof root === "number" || typeof root === "boolean") {
    const s = String(root).trim();
    if (s) out.push([prefix, s.slice(0, MAX_RAW_JSON_LEAF_LEN)]);
    return;
  }
  if (Array.isArray(root)) {
    for (let i = 0; i < root.length && out.length < MAX_RAW_JSON_LEAVES; i += 1) collectRawJsonLeaves(root[i], out, prefix);
    return;
  }
  if (typeof root === "object") {
    for (const [k, v] of Object.entries(root as Record<string, unknown>)) {
      if (out.length >= MAX_RAW_JSON_LEAVES) break;
      if (k === "__proto__" || k === "constructor" || k === "prototype") continue;
      collectRawJsonLeaves(v, out, prefix ? `${prefix}.${k}` : k);
    }
  }
}

function extractMappedValues(item: AlertQueueItem, mappings: readonly ProviderFieldMapping[]) {
  if (!item.raw_json || typeof item.raw_json !== "object" || mappings.length === 0) return [];
  const src = (item.source || "").toLowerCase();
  const res: Array<{ slug: string; semanticType: string; value: string }> = [];
  for (const m of mappings) {
    const pid = (m.provider_id || "").toLowerCase();
    if (pid !== src && pid !== "*") continue;
    const raw = lookupJsonPath(item.raw_json, m.field_path);
    if (raw === undefined || raw === null) continue;
    const str = typeof raw === "string" ? raw.trim() : typeof raw === "number" || typeof raw === "boolean" ? String(raw) : "";
    if (str) res.push({ slug: slugifyLabel(m.display_label), semanticType: m.semantic_type, value: str });
  }
  return res;
}

function evalConfidence(item: AlertQueueItem, expr: string): boolean {
  if (item.ai_triage?.status !== "ready" || typeof item.ai_triage.confidence !== "number") return false;
  const conf = item.ai_triage.confidence;
  const m = /^(>=|<=|>|<|=)?\s*(\d+(?:\.\d+)?)$/.exec(expr.trim());
  if (!m) return false;
  const op = m[1] || "=";
  const target = Number(m[2]);
  if (!Number.isFinite(target)) return false;
  if (op === ">=") return conf >= target;
  if (op === "<=") return conf <= target;
  if (op === ">") return conf > target;
  if (op === "<") return conf < target;
  return conf === target;
}

function evalStructuredToken(
  token: QueryToken,
  item: AlertQueueItem,
  ctx: QueueQueryEvalContext,
  prov: ProviderDescriptor,
  mapped: Array<{ slug: string; semanticType: string; value: string }>,
  leaves: Array<[string, string]>,
): boolean {
  const canonicalKey = KEY_ALIAS_GROUP.get(token.key ?? "") ?? token.key ?? "";
  const resolvedSite = ctx.resolvedSite ?? ctx.siteByAlertId?.get(item.id) ?? item.evidence?.endpoint?.site_name ?? item.tenant_id;

  return token.values.some((val) => {
    const vLower = val.toLowerCase();
    switch (canonicalKey) {
      case "site":
        return [resolvedSite, ctx.sitePrefix ?? "", item.evidence?.endpoint?.site_name ?? "", ...mapped.filter((m) => /\bsite\b/i.test(m.slug)).map((m) => m.value)].some((c) => c && matchValue(val, c));
      case "tenant": {
        const candidates = [item.tenant_id, ...mapped.filter((m) => m.semanticType === "tenant").map((m) => m.value)]
          .map((c) => (c ?? "").trim())
          .filter(Boolean);
        if (vLower === "unscoped" || vLower === "unassigned" || vLower === "none") {
          return candidates.length === 0;
        }
        return candidates.some((c) => matchValue(val, c));
      }
      case "source":
        return [item.source, prov.short_badge, prov.display_name].some((c) => c && matchValue(val, c));
      case "sev": {
        const target = SEV_ALIASES.get(vLower) ?? vLower;
        return item.severity.toLowerCase() === target || (token.hasWildcard && globMatch(val, item.severity));
      }
      case "verdict": {
        const eff = (item.ai_triage?.status === "ready" ? item.ai_triage.verdict : item.disposition || "undetermined").toLowerCase();
        const dispLabel = resolveDispositionDisplayLabel(item, prov);
        const dispOpt = findProviderDispositionOption(item.disposition, prov);
        const dispKeys = canonicalDispositionKeys(item.disposition);
        const bucket = classifyAlertVerdict(item, prov);
        if (vLower === "untriaged" || vLower === "undetermined" || vLower === "inconclusive") {
          return (
            bucket === "untriaged" ||
            (vLower === "inconclusive" && eff === "inconclusive") ||
            (isDefaultDisposition(item.disposition, prov) && item.ai_triage?.status !== "ready")
          );
        }
        const syns = VERDICT_SYNONYMS.get(vLower);
        if (syns) {
          if (syns.includes(eff) || dispKeys.some((k) => syns.includes(k))) return true;
          if ((vLower === "tp" || vLower === "true_positive" || vLower === "threat") && bucket === "tp") return true;
          if ((vLower === "fp" || vLower === "false_positive" || vLower === "clean") && bucket === "fp") return true;
          if ((vLower === "benign" || vLower === "benign_positive" || vLower === "spam") && bucket === "benign") return true;
          if ((vLower === "susp" || vLower === "suspicious") && bucket === "suspicious") return true;
        }
        return [eff, item.disposition, item.disposition_label ?? "", dispLabel, dispOpt?.label ?? ""]
          .some((c) => c && matchValue(val, c));
      }
      case "conf":
        return evalConfidence(item, val);
      case "status": {
        const closed = isAlertClosed(item, prov);
        if (vLower === "open") return !closed;
        if (vLower === "closed") return closed;
        if (!token.hasWildcard && statusValuesEqual(item.status, val, prov)) return true;
        const resolvedLabel = resolveStatusDisplayLabel(item, prov);
        const normVal = normalizeStatusKey(val);
        if (!token.hasWildcard && normVal && normalizeStatusKey(resolvedLabel) === normVal) return true;
        return [item.status, item.status_label ?? "", resolvedLabel].some((c) => c && matchValue(val, c));
      }
      case "owner": {
        const assignee = (item.assignee || "").trim();
        if (vLower === "unassigned") return !assignee;
        if (vLower === "me") return Boolean(ctx.currentAnalystId) && assignee.toLowerCase() === ctx.currentAnalystId!.trim().toLowerCase();
        return Boolean(assignee) && matchValue(val, assignee);
      }
      case "host":
        return [item.evidence?.endpoint?.hostname, item.evidence?.network?.src_host, item.evidence?.network?.dest_host, ...item.entities].some((h) => h && matchValue(val, h));
      case "ip":
        return [item.evidence?.network?.src_ip, item.evidence?.network?.dest_ip, ...(item.evidence?.observables ?? []).filter((o) => o.kind.toLowerCase().includes("ip")).map((o) => o.value), ...item.entities].some((ip) => ip && matchValue(val, ip));
      case "user":
        return [item.evidence?.endpoint?.username, item.evidence?.endpoint?.user, item.evidence?.email?.sender_email, item.evidence?.email?.sender_display_name, ...(item.evidence?.email?.recipients ?? []), ...item.entities].some((u) => u && matchValue(val, u));
      case "mitre":
        return [...(item.evidence?.network?.mitre_techniques ?? []), ...item.entities].some((t) => t && matchValue(val, t));
      case "id":
        return [item.id, item.external_id].some((id) => id && matchValue(val, id));
      case "sla": {
        const sla = computeAlertSla(item, undefined, ctx.nowMs);
        return vLower === "ok" ? sla.status === "on_track" || sla.status === "closed" : sla.status === vLower;
      }
      case "has":
        if (vLower === "cluster" || vLower === "related") return Boolean(ctx.clusterAlertIds?.has(item.id) || ctx.clusterByAlertId?.has(item.id) || (item.ai_triage?.similar_alert_ids?.length ?? 0) > 0);
        if (vLower === "notes") return (item.notes?.length ?? 0) > 0 || Boolean(item.closeout_note?.trim());
        if (vLower === "ai") return item.ai_triage?.status === "ready";
        if (vLower === "similar") return (item.ai_triage?.similar_alert_ids?.length ?? 0) > 0;
        return false;
      case "field": {
        const eqIdx = val.indexOf("=");
        if (eqIdx <= 0) return false;
        const fKey = val.slice(0, eqIdx).trim();
        const fPat = val.slice(eqIdx + 1).trim();
        const direct = lookupJsonPath(item.raw_json, fKey);
        if (direct !== undefined && direct !== null && matchValue(fPat, String(direct))) return true;
        const fKeyLower = fKey.toLowerCase();
        return leaves.some(([path, lval]) => {
          const leafName = path.split(".").pop()?.toLowerCase() ?? "";
          return (path.toLowerCase() === fKeyLower || leafName === fKeyLower) && matchValue(fPat, lval);
        });
      }
      default: {
        const keySlug = slugifyLabel(canonicalKey);
        const mappedMatches = mapped.filter((m) => m.slug === keySlug);
        if (mappedMatches.length > 0) return mappedMatches.some((m) => matchValue(val, m.value));
        const direct = lookupJsonPath(item.raw_json, canonicalKey);
        return direct !== undefined && direct !== null && matchValue(val, String(direct));
      }
    }
  });
}

function extractPriorityRawStrings(rawJson: unknown): string[] {
  if (!rawJson || typeof rawJson !== "object" || Array.isArray(rawJson)) return [];
  const raw = rawJson as Record<string, unknown>;
  const keys = [
    "_soclens_raw_rule_title",
    "_soclens_raw_rule_description",
    "rule_title",
    "rule_description",
    "description",
    "orig_rule_title",
    "orig_rule_description",
  ];
  const out: string[] = [];
  for (const k of keys) {
    if (!Object.prototype.hasOwnProperty.call(raw, k)) continue;
    const v = raw[k];
    if (typeof v === "string" && v.trim()) out.push(v.trim());
  }
  return out;
}

function evalBareTerm(
  term: string,
  hasWildcard: boolean,
  item: AlertQueueItem,
  resolvedSite: string,
  prov: ProviderDescriptor,
  mapped: Array<{ slug: string; semanticType: string; value: string }>,
  leaves: Array<[string, string]>,
): boolean {
  const priorityRaw = extractPriorityRawStrings(item.raw_json);
  const fields: string[] = [
    item.title, item.external_id, resolvedSite, item.tenant_id, item.assignee, item.summary, item.source,
    prov.short_badge, prov.display_name, item.evidence?.network?.rule_name ?? "",
    ...priorityRaw,
    ...item.entities, ...(item.evidence?.observables ?? []).map((o) => o.value),
    item.evidence?.email?.sender_email ?? "", item.evidence?.email?.subject ?? "",
    item.evidence?.endpoint?.hostname ?? "", item.evidence?.endpoint?.site_name ?? "", item.evidence?.endpoint?.process_name ?? "",
    ...mapped.map((m) => m.value), ...leaves.map(([, v]) => v),
  ];
  if (!hasWildcard) {
    const q = term.toLowerCase();
    return fields.some((f) => f && f.toLowerCase().includes(q));
  }
  if (fields.some((f) => f && globMatch(term, f))) return true;
  return `${item.title} ${item.summary} ${priorityRaw.join(" ")}`.split(/[\s,;:()[\]{}]+/).some((w) => w && globMatch(term, w));
}

export function matchesQueueQuery(item: AlertQueueItem, parsed: ParsedQueueQuery, ctx: QueueQueryEvalContext = {}): boolean {
  if (parsed.tokens.length === 0) return true;
  const prov = ctx.provider ?? (ctx.resolveProv ? ctx.resolveProv(item.source) : resolveProviderDescriptor(item.source));
  const resolvedSite = ctx.resolvedSite ?? ctx.siteByAlertId?.get(item.id) ?? item.evidence?.endpoint?.site_name ?? item.tenant_id;
  const mapped = extractMappedValues(item, ctx.mappings ?? []);
  const leaves: Array<[string, string]> = [];
  collectRawJsonLeaves(item.raw_json, leaves);

  for (const token of parsed.tokens) {
    const matched = token.key
      ? evalStructuredToken(token, item, ctx, prov, mapped, leaves)
      : evalBareTerm(token.values[0], token.hasWildcard, item, resolvedSite, prov, mapped, leaves);
    if (token.negated ? matched : !matched) return false;
  }
  return true;
}

const canonicalTokenKey = (key: string) => KEY_ALIAS_GROUP.get(key.toLowerCase()) ?? key.toLowerCase();
const formatTokenValue = (val: string) => (/\s/.test(val) ? `"${val}"` : val);

export function getQueryTokenValues(raw: string, key: string): string[] {
  const target = canonicalTokenKey(key);
  const seen = new Set<string>();
  const out: string[] = [];
  for (const t of parseQueueQuery(raw).tokens) {
    if (t.negated || !t.key || canonicalTokenKey(t.key) !== target) continue;
    for (const v of t.values) {
      if (!seen.has(v)) { seen.add(v); out.push(v); }
    }
  }
  return out;
}

export function setQueryToken(raw: string, key: string, values: string[]): string {
  const target = canonicalTokenKey(key);
  const kept = parseQueueQuery(raw).tokens
    .filter((t) => !(!t.negated && t.key && canonicalTokenKey(t.key) === target))
    .map((t) => t.raw);
  const cleanVals = values.map((v) => v.trim()).filter(Boolean);
  if (cleanVals.length > 0) kept.push(`${key}:${cleanVals.map(formatTokenValue).join(",")}`);
  return kept.join(" ");
}

const STRUCTURED_KEYS: ReadonlyArray<{ key: string; desc: string }> = [
  { key: "site:", desc: "Filter by resolved site or site glob (e.g. mdr-*)" },
  { key: "tenant:", desc: "Filter by tenant / FI ID" },
  { key: "source:", desc: "Filter by alert source / connector" },
  { key: "sev:", desc: "Severity (crit, high, med, low)" },
  { key: "verdict:", desc: "AI verdict (tp, fp, benign, susp, untriaged)" },
  { key: "conf:", desc: "AI confidence (e.g. >=90, <80)" },
  { key: "status:", desc: "Alert status (open, closed)" },
  { key: "owner:", desc: "Assignee (me, unassigned, or name)" },
  { key: "host:", desc: "Endpoint or network hostname" },
  { key: "ip:", desc: "Source/destination IP or observable" },
  { key: "user:", desc: "User or email sender" },
  { key: "mitre:", desc: "MITRE ATT&CK technique ID" },
  { key: "sla:", desc: "SLA state (breached, at_risk, ok)" },
  { key: "has:", desc: "Attributes (cluster, notes, ai, similar)" },
];

export function buildQueueAutocomplete(
  raw: string,
  cursor: number,
  items: AlertQueueItem[],
  siteByAlertId: Map<string, string>,
  providers: ProviderDescriptor[],
  extraTenants?: readonly string[],
): QuerySuggestion[] {
  const safeCursor = Math.max(0, Math.min(cursor, raw.length));
  const before = raw.slice(0, safeCursor);
  const tokenStart = Math.max(before.lastIndexOf(" "), before.lastIndexOf("\t")) + 1;
  const current = before.slice(tokenStart).replace(/^[-!]/, "");
  const colonIdx = current.indexOf(":");

  if (colonIdx === -1) {
    const prefix = current.toLowerCase();
    return STRUCTURED_KEYS.filter((k) => !prefix || k.key.startsWith(prefix))
      .slice(0, 8)
      .map((k) => ({ label: k.key, insertText: k.key, description: k.desc }));
  }

  const key = canonicalTokenKey(current.slice(0, colonIdx));
  const valPart = current.slice(colonIdx + 1).split(",").pop()?.trim().toLowerCase() ?? "";
  const counts = new Map<string, number>();
  const bump = (v?: string | null) => {
    const clean = (v ?? "").trim();
    if (clean) counts.set(clean, (counts.get(clean) ?? 0) + 1);
  };

  if (key === "site") for (const i of items) bump(siteByAlertId.get(i.id) ?? i.evidence?.endpoint?.site_name ?? i.tenant_id);
  else if (key === "tenant") {
    const byNorm = new Map<string, { label: string; count: number }>();
    for (const t of extraTenants ?? []) {
      const clean = (t ?? "").trim();
      if (clean && !byNorm.has(clean.toLowerCase())) byNorm.set(clean.toLowerCase(), { label: clean, count: 0 });
    }
    for (const i of items) {
      const clean = (i.tenant_id ?? "").trim();
      if (!clean) continue;
      const norm = clean.toLowerCase();
      const prev = byNorm.get(norm);
      if (prev) {
        prev.count += 1;
        prev.label = pickPreferredTenantLabel(prev.label, clean);
      } else {
        byNorm.set(norm, { label: clean, count: 1 });
      }
    }
    for (const { label, count } of byNorm.values()) counts.set(label, count);
  } else if (key === "source") {
    for (const i of items) bump(i.source);
    for (const p of providers) if (!counts.has(p.id) && p.configured) counts.set(p.id, 0);
  } else if (key === "status") {
    counts.set("open", 0);
    counts.set("closed", 0);
    for (const i of items) {
      const prov = resolveProviderDescriptor(i.source, providers);
      const label = resolveStatusDisplayLabel(i, prov);
      if (label) bump(label);
    }
  } else if (key === "owner") {
    counts.set("me", items.length);
    counts.set("unassigned", items.filter((i) => !i.assignee.trim()).length);
    for (const i of items) bump(i.assignee);
  } else if (key === "sev") {
    for (const s of ["critical", "high", "medium", "low"]) counts.set(s, items.filter((i) => i.severity.toLowerCase() === s).length);
  } else if (key === "verdict") {
    for (const v of ["tp", "fp", "benign", "susp", "untriaged"]) counts.set(v, 0);
    for (const i of items) {
      const prov = resolveProviderDescriptor(i.source, providers);
      const label = resolveDispositionDisplayLabel(i, prov);
      if (label && label !== "Undetermined") bump(label);
    }
  } else if (key === "sla") for (const v of ["breached", "at_risk", "ok"]) counts.set(v, 0);
  else if (key === "has") for (const v of ["cluster", "notes", "ai", "similar"]) counts.set(v, 0);

  return Array.from(counts.entries())
    .filter(([v]) => !valPart || v.toLowerCase().includes(valPart))
    .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
    .slice(0, 10)
    .map(([v, count]) => ({ label: `${current.slice(0, colonIdx)}:${v}`, insertText: `${current.slice(0, colonIdx)}:${formatTokenValue(v)}`, count }));
}
