import type { AlertQueueItem, DiscoveredTenant, ProviderDescriptor, QueueGroupBy } from "../types";
import {
  isAlertClosed,
  resolveDispositionDisplayLabel,
  resolveProviderDescriptor,
  resolveStatusDisplayLabel,
} from "./alertProviders";
import {
  canonicalDispositionKeys,
  canonicalStatusKeys,
  findProviderDispositionOption,
  findProviderStatusOption,
  formatFallbackDispositionLabel,
  isDefaultDisposition,
  isInProgressStatus,
  normalizeStatusKey,
} from "./esWorkflow/workflow";
import {
  computeAlertClusters,
  isSingleTenantSelection,
  isSplunkInfraHost,
  severityRank,
  stripInvisibleAndControl,
  worstSeverity,
  type AlertCluster,
  type ClusterPivotKind,
  type SingleTenantCheck,
} from "./queueClustering";
import { computeSitePrefix } from "./queueSiteResolver";

export const DEFAULT_GROUP_BY_TENANT = true;

export { computeAlertClusters, isSingleTenantSelection, isSplunkInfraHost, severityRank, worstSeverity };
export type { AlertCluster, ClusterPivotKind, SingleTenantCheck };

const GROUP_COLLATOR = new Intl.Collator(undefined, { numeric: true, sensitivity: "base" });
const ENTITY_SENTINELS = new Set(["unknown", "none", "n/a", "na", "null", "-", "unassigned"]);
const MITRE_ID_RE = /^T\d{4}(?:\.\d{3})?$/i;
const RAW_ENTITY_KEYS = [
  "dest", "src", "host", "hostname", "asset",
  "user", "target_user", "target_users", "TargetUserName", "src_user", "dest_user", "SubjectUserName",
  "src_ip", "dest_ip", "entity",
] as const;

export interface VerdictBreakdown {
  tp: number;
  fp: number;
  benign: number;
  suspicious: number;
  untriaged: number;
  other: number;
}

export interface QueueAlertGroup {
  key: string;
  label: string;
  sublabel?: string;
  alerts: AlertQueueItem[];
  count: number;
  worstSeverity: string;
  verdictCounts: VerdictBreakdown;
  verdictSummary: string;
  singleTenant: SingleTenantCheck;
  fpReviewCount: number;
  fpReviewAlertIds: string[];
  canCorrelate: boolean;
  cluster?: AlertCluster;
  isTenantContainer?: boolean;
  tenantId?: string;
  subgroups?: QueueAlertGroup[];
}

export interface QueueGroupBuildContext {
  siteByAlertId: ReadonlyMap<string, string>;
  sitePrefixByAlertId?: ReadonlyMap<string, string>;
  clusterByAlertId?: ReadonlyMap<string, AlertCluster>;
  clusters?: readonly AlertCluster[];
  resolveProv?: (src: string) => ProviderDescriptor;
  discoveredTenants?: readonly DiscoveredTenant[];
  groupByTenant?: boolean;
}

export function pickPreferredTenantLabel(existing: string, candidate: string): string {
  const a = existing.trim();
  const b = candidate.trim();
  if (!a) return b;
  if (!b) return a;
  if (a === a.toLowerCase() && b !== b.toLowerCase()) return b;
  return a;
}

/**
 * Workflow rank for sorting alerts and status groups:
 * Unassigned (5) -> New/Open (10) -> In-progress (20) -> Pending/Other open (30-39)
 * -> Custom End Statuses (40-49) -> Resolved/Dismissed (50) -> Closed (55).
 */
export function getStatusWorkflowRank(alert: AlertQueueItem, prov?: ProviderDescriptor | null): number {
  const matched =
    findProviderStatusOption(alert.status, prov) ??
    (alert.status_label ? findProviderStatusOption(alert.status_label, prov) : undefined);
  const closed = isAlertClosed(alert, prov);
  const keys = canonicalStatusKeys(matched?.value ?? alert.status);
  const labelNorm = normalizeStatusKey(resolveStatusDisplayLabel(alert, prov));

  if (!closed) {
    if (keys.includes("unassigned") || keys.includes("0") || labelNorm === "unassigned") return 5;
    if (
      keys.includes("new") ||
      keys.includes("1") ||
      keys.includes("open") ||
      keys.includes("unresolved") ||
      labelNorm === "new" ||
      labelNorm === "open" ||
      labelNorm === "unresolved"
    ) {
      return 10;
    }
    if (isInProgressStatus(alert.status, prov) || labelNorm === "in_progress" || labelNorm === "investigating") {
      return 20;
    }
    if (keys.includes("pending") || keys.includes("3") || labelNorm === "pending") return 30;
    const rankOffset = typeof matched?.rank === "number" && Number.isFinite(matched.rank)
      ? Math.min(4, Math.max(0, matched.rank) / 100)
      : 0;
    return 35 + rankOffset;
  }

  const isStandardClosedKey =
    keys.includes("closed") ||
    keys.includes("5") ||
    keys.includes("resolved") ||
    keys.includes("4") ||
    keys.includes("dismissed") ||
    keys.includes("no_action") ||
    labelNorm === "closed" ||
    labelNorm === "resolved";
  const isCustomEndStatus = matched?.is_custom === true || (matched?.is_custom !== false && !isStandardClosedKey);
  if (isCustomEndStatus) {
    const rankOffset = typeof matched?.rank === "number" && Number.isFinite(matched.rank)
      ? Math.min(9, Math.max(0, matched.rank) / 100)
      : 0;
    return 40 + rankOffset;
  }
  if (keys.includes("closed") || keys.includes("5") || labelNorm === "closed") return 55;
  return 50;
}

const USER_ENTITY_SENTINELS = new Set([
  "system", "nt authority\\system", "anonymous logon", "local service", "network service",
  "nt authority\\local service", "nt authority\\network service",
  "nt authority\\anonymous logon", "nt authority\\iusr",
]);
const RAW_USER_ENTITY_KEYS = new Set([
  "user", "target_user", "target_users", "TargetUserName", "src_user", "dest_user", "SubjectUserName",
]);

function cleanEntityCandidate(raw: unknown, isUserKey = false): string {
  if (typeof raw === "string") {
    const trimmed = stripInvisibleAndControl(raw).trim();
    if (!trimmed) return "";
    const low = trimmed.toLowerCase();
    if (ENTITY_SENTINELS.has(low)) return "";
    if (isUserKey && (trimmed.endsWith("$") || USER_ENTITY_SENTINELS.has(low))) return "";
    return trimmed;
  }
  if (Array.isArray(raw)) {
    const limit = Math.min(raw.length, 32);
    for (let i = 0; i < limit; i += 1) {
      const entry = raw[i];
      if (typeof entry !== "string") continue;
      const clean = cleanEntityCandidate(entry, isUserKey);
      if (clean) return clean;
    }
  }
  return "";
}

export function resolvePrimaryEntity(alert: AlertQueueItem): string {
  const direct: Array<[unknown, boolean]> = [
    [alert.evidence?.endpoint?.hostname, false],
    [alert.evidence?.network?.src_host, false],
    [alert.evidence?.network?.dest_host, false],
    [alert.evidence?.endpoint?.username, true],
    [alert.evidence?.endpoint?.user, true],
    [alert.evidence?.email?.sender_email, false],
    [alert.evidence?.network?.src_ip, false],
    [alert.evidence?.network?.dest_ip, false],
  ];
  for (const [candidate, isUserKey] of direct) {
    const clean = cleanEntityCandidate(candidate, isUserKey);
    if (clean) return clean;
  }
  let firstMitre = "";
  for (const ent of alert.entities ?? []) {
    const clean = cleanEntityCandidate(ent);
    if (!clean) continue;
    if (!MITRE_ID_RE.test(clean)) return clean;
    if (!firstMitre) firstMitre = clean;
  }
  if (alert.raw_json && typeof alert.raw_json === "object") {
    const raw = alert.raw_json as Record<string, unknown>;
    for (const key of RAW_ENTITY_KEYS) {
      const clean = cleanEntityCandidate(raw[key], RAW_USER_ENTITY_KEYS.has(key));
      if (clean) return clean;
    }
  }
  return firstMitre;
}

export function resolveAlertVerdictLabel(alert: AlertQueueItem, prov?: ProviderDescriptor | null): string {
  if (alert.ai_triage?.status === "ready") {
    const v = (alert.ai_triage.verdict || "").trim().toLowerCase();
    if (v === "true_positive" || v === "threat") return "True Positive";
    if (v === "false_positive" || v === "clean") return "False Positive";
    if (v === "benign_positive" || v === "benign") return "Benign Positive";
    if (v === "spam") return "Spam";
    if (v === "suspicious") return "Suspicious";
    if (v === "inconclusive") {
      if ((alert.disposition || "").trim() && !isDefaultDisposition(alert.disposition, prov)) {
        return resolveDispositionDisplayLabel(alert, prov);
      }
      return "Inconclusive";
    }
    if (v) return formatFallbackDispositionLabel(v);
  }
  return resolveDispositionDisplayLabel(alert, prov);
}

export function classifyAlertVerdict(
  alert: AlertQueueItem,
  prov?: ProviderDescriptor | null,
): keyof VerdictBreakdown {
  if (alert.ai_triage?.status === "ready") {
    const v = (alert.ai_triage.verdict || "").trim().toLowerCase();
    if (v === "true_positive" || v === "threat") return "tp";
    if (v === "false_positive" || v === "clean") return "fp";
    if (v === "benign_positive" || v === "spam" || v === "benign") return "benign";
    if (v === "suspicious") return "suspicious";
  }

  const rawDisp = (alert.disposition || "").trim();
  if (!rawDisp || isDefaultDisposition(rawDisp, prov)) return "untriaged";

  const keys = canonicalDispositionKeys(rawDisp);
  if (keys.includes("true_positive") || keys.includes("disposition:1") || keys.includes("threat")) return "tp";
  if (
    keys.includes("false_positive") ||
    keys.includes("disposition:3") ||
    keys.includes("disposition:4") ||
    keys.includes("clean")
  ) {
    return "fp";
  }
  if (keys.includes("benign_positive") || keys.includes("disposition:2") || keys.includes("benign") || keys.includes("spam")) {
    return "benign";
  }
  if (keys.includes("suspicious")) return "suspicious";
  if (keys.includes("undetermined") || keys.includes("disposition:6") || keys.includes("inconclusive") || keys.includes("untriaged")) {
    return "untriaged";
  }

  const opt = findProviderDispositionOption(rawDisp, prov);
  const label = resolveDispositionDisplayLabel(alert, prov).toLowerCase();
  if (opt?.tone === "danger") return "tp";
  if (opt?.tone === "ok") return "fp";
  if (opt?.tone === "warn") return /\bbenign\b|\bspam\b/.test(label) ? "benign" : "suspicious";

  if (/\btrue\s*positive\b|\bmalicious\b|\bconfirmed\s*threat\b/.test(label)) return "tp";
  if (/\bfalse\s*positive\b|\bnoise\b|\btuning\b|\bclean\b/.test(label)) return "fp";
  if (/\bbenign\b|\bspam\b|\bauthorized\b/.test(label)) return "benign";
  if (/\bsuspicious\b|\bescalat/.test(label)) return "suspicious";
  return "other";
}

export function summarizeVerdicts(
  alerts: readonly AlertQueueItem[],
  resolveProv?: (src: string) => ProviderDescriptor,
): VerdictBreakdown {
  const out: VerdictBreakdown = { tp: 0, fp: 0, benign: 0, suspicious: 0, untriaged: 0, other: 0 };
  for (const a of alerts) {
    const prov = resolveProv ? resolveProv(a.source) : undefined;
    out[classifyAlertVerdict(a, prov)] += 1;
  }
  return out;
}

export function formatVerdictSummary(counts: VerdictBreakdown): string {
  const parts: string[] = [];
  if (counts.tp > 0) parts.push(`${counts.tp} TP`);
  if (counts.fp > 0) parts.push(`${counts.fp} FP`);
  if (counts.benign > 0) parts.push(`${counts.benign} Benign`);
  if (counts.suspicious > 0) parts.push(`${counts.suspicious} Susp`);
  if (counts.other > 0) parts.push(`${counts.other} Other`);
  if (counts.untriaged > 0) parts.push(`${counts.untriaged} Untriaged`);
  return parts.join(" · ");
}

function isSafeFpReviewCandidate(
  item: AlertQueueItem,
  resolveProv: (src: string) => ProviderDescriptor,
): boolean {
  if (isAlertClosed(item, resolveProv(item.source))) return false;
  if (item.ai_triage?.status !== "ready") return false;
  if ((item.ai_triage.confidence ?? 0) < 90) return false;
  const v = (item.ai_triage.verdict || "").toLowerCase();
  return v === "false_positive" || v === "clean" || v === "benign_positive" || v === "spam" || v === "benign";
}

function finalizeGroup(
  key: string,
  label: string,
  alerts: AlertQueueItem[],
  resolveProv: (src: string) => ProviderDescriptor,
  sublabel?: string,
  cluster?: AlertCluster,
): QueueAlertGroup {
  const singleTenant = isSingleTenantSelection(alerts);
  const fpReviewAlertIds = singleTenant.ok
    ? alerts.filter((a) => isSafeFpReviewCandidate(a, resolveProv)).map((a) => a.id)
    : [];
  const verdictCounts = summarizeVerdicts(alerts, resolveProv);

  return {
    key,
    label,
    sublabel,
    alerts,
    count: alerts.length,
    worstSeverity: worstSeverity(alerts),
    verdictCounts,
    verdictSummary: formatVerdictSummary(verdictCounts),
    singleTenant,
    fpReviewCount: fpReviewAlertIds.length,
    fpReviewAlertIds,
    canCorrelate: alerts.length >= 2 && singleTenant.ok,
    cluster,
  };
}

function buildClusterGroupsForBucket(
  alerts: readonly AlertQueueItem[],
  siteByAlertId: ReadonlyMap<string, string>,
  resolveProv: (src: string) => ProviderDescriptor,
  providedClusterMap?: ReadonlyMap<string, AlertCluster>,
  tenantScopeKey?: string,
): QueueAlertGroup[] {
  const clusterByAlertId = providedClusterMap ?? computeAlertClusters(alerts, siteByAlertId).clusterByAlertId;
  const grouped = new Map<string, { cluster: AlertCluster; alerts: AlertQueueItem[] }>();
  const standalone: AlertQueueItem[] = [];

  for (const a of alerts) {
    const c = clusterByAlertId.get(a.id);
    if (!c) {
      standalone.push(a);
      continue;
    }
    const entry = grouped.get(c.id);
    if (entry) entry.alerts.push(a);
    else grouped.set(c.id, { cluster: c, alerts: [a] });
  }

  const out: QueueAlertGroup[] = Array.from(grouped.values())
    .sort(
      (a, b) =>
        b.alerts.length - a.alerts.length ||
        (a.cluster.pivotPriority ?? 99) - (b.cluster.pivotPriority ?? 99) ||
        severityRank(b.cluster.worstSeverity) - severityRank(a.cluster.worstSeverity),
    )
    .map(({ cluster, alerts: list }) =>
      finalizeGroup(cluster.id, cluster.label, list, resolveProv, cluster.reason, cluster),
    );
  if (standalone.length > 0) {
    const soloKey = tenantScopeKey ? `unclustered::${tenantScopeKey}` : "unclustered";
    out.push(finalizeGroup(soloKey, "Standalone Alerts", standalone, resolveProv));
  }
  return out;
}

export function filterQueueGroupsToAlerts(
  groups: readonly QueueAlertGroup[],
  visibleAlerts: readonly AlertQueueItem[],
  resolveProv?: (src: string) => ProviderDescriptor,
): QueueAlertGroup[] {
  if (groups.length === 0 || visibleAlerts.length === 0) return [];
  const visibleIds = new Set(visibleAlerts.map((a) => a.id));
  const provFn = resolveProv ?? ((src: string) => resolveProviderDescriptor(src));
  const out: QueueAlertGroup[] = [];
  for (const g of groups) {
    const kept = g.alerts.filter((a) => visibleIds.has(a.id));
    if (kept.length === 0) continue;
    const filteredSubs = g.subgroups?.length
      ? filterQueueGroupsToAlerts(g.subgroups, visibleAlerts, provFn)
      : undefined;
    if (kept.length === g.alerts.length && g.verdictSummary && !filteredSubs) {
      out.push(g);
    } else {
      const next = finalizeGroup(g.key, g.label, kept, provFn, g.sublabel, g.cluster);
      if (g.isTenantContainer) next.isTenantContainer = true;
      if (g.tenantId !== undefined) next.tenantId = g.tenantId;
      if (filteredSubs) next.subgroups = filteredSubs;
      out.push(next);
    }
  }
  return out;
}

export function buildQueueGroups(
  alerts: readonly AlertQueueItem[],
  groupBy: QueueGroupBy,
  ctx: QueueGroupBuildContext,
): QueueAlertGroup[] {
  if (groupBy === "none" || alerts.length === 0) return [];
  const resolveProv = ctx.resolveProv ?? ((src: string) => resolveProviderDescriptor(src));

  const canonicalTenantLabels = new Map<string, string>();
  for (const dt of ctx.discoveredTenants ?? []) {
    const clean = (dt.tenant_id || "").trim();
    if (clean) canonicalTenantLabels.set(clean.toLowerCase(), clean);
  }

  if (groupBy === "clusters") {
    const useTenantFirst = ctx.groupByTenant ?? DEFAULT_GROUP_BY_TENANT;
    if (!useTenantFirst) {
      return buildClusterGroupsForBucket(alerts, ctx.siteByAlertId, resolveProv, ctx.clusterByAlertId);
    }

    const tenantBuckets = new Map<string, { label: string; alerts: AlertQueueItem[] }>();
    for (const a of alerts) {
      const raw = (a.tenant_id || "").trim();
      const key = raw ? raw.toLowerCase() : "__unscoped__";
      const label = raw ? (canonicalTenantLabels.get(key) ?? raw) : "Unscoped";
      const existing = tenantBuckets.get(key);
      if (existing) {
        existing.alerts.push(a);
        if (key !== "__unscoped__") {
          existing.label = pickPreferredTenantLabel(existing.label, label);
        }
      } else {
        tenantBuckets.set(key, { label, alerts: [a] });
      }
    }

    const out: QueueAlertGroup[] = Array.from(tenantBuckets.entries()).map(([key, bucket]) => {
      const tenantGroup = finalizeGroup(key, bucket.label, bucket.alerts, resolveProv);
      tenantGroup.isTenantContainer = true;
      tenantGroup.tenantId = key === "__unscoped__" ? "" : bucket.label;
      tenantGroup.subgroups = buildClusterGroupsForBucket(
        bucket.alerts,
        ctx.siteByAlertId,
        resolveProv,
        undefined,
        key,
      );
      return tenantGroup;
    });

    out.sort((a, b) => {
      const aEmpty = a.key === "__unscoped__";
      const bEmpty = b.key === "__unscoped__";
      if (aEmpty !== bEmpty) return aEmpty ? 1 : -1;
      return b.count - a.count || GROUP_COLLATOR.compare(a.label, b.label);
    });
    return out;
  }

  const buckets = new Map<string, { label: string; alerts: AlertQueueItem[]; sortRank?: number }>();
  for (const a of alerts) {
    const prov = resolveProv(a.source);
    let key = "";
    let label = "";
    let sortRank: number | undefined;
    switch (groupBy) {
      case "site": {
        const site = ctx.siteByAlertId.get(a.id) ?? a.evidence?.endpoint?.site_name ?? (a.tenant_id || "unassigned-site");
        key = site.toLowerCase();
        label = site;
        break;
      }
      case "site_prefix": {
        const site = ctx.siteByAlertId.get(a.id) ?? a.evidence?.endpoint?.site_name ?? (a.tenant_id || "unassigned-site");
        const prefix = ctx.sitePrefixByAlertId?.get(a.id) ?? computeSitePrefix(site);
        key = prefix.toLowerCase();
        label = prefix;
        break;
      }
      case "tenant": {
        const raw = (a.tenant_id || "").trim();
        if (!raw) {
          key = "__unscoped__";
          label = "Unscoped";
        } else {
          key = raw.toLowerCase();
          label = canonicalTenantLabels.get(key) ?? raw;
        }
        break;
      }
      case "source": {
        key = a.source.toLowerCase();
        label = prov.display_name || a.source;
        break;
      }
      case "severity": {
        const s = (a.severity || "low").trim().toLowerCase();
        key = s;
        label = s.charAt(0).toUpperCase() + s.slice(1);
        sortRank = severityRank(s);
        break;
      }
      case "status": {
        label = resolveStatusDisplayLabel(a, prov);
        key = normalizeStatusKey(label) || normalizeStatusKey(a.status) || "unknown";
        sortRank = getStatusWorkflowRank(a, prov);
        break;
      }
      case "entity": {
        const ent = resolvePrimaryEntity(a);
        if (!ent) {
          key = "__no_entity__";
          label = "No Entity";
        } else {
          key = ent.toLowerCase();
          label = ent;
        }
        break;
      }
      case "verdict": {
        label = resolveAlertVerdictLabel(a, prov);
        key = normalizeStatusKey(label) || "undetermined";
        break;
      }
      case "rule": {
        const r = (a.evidence?.network?.rule_name || a.title || "Untitled").trim();
        key = r.toLowerCase();
        label = r;
        break;
      }
      case "owner": {
        const o = (a.assignee || "").trim() || "Unassigned";
        key = o.toLowerCase();
        label = o;
        break;
      }
    }

    const bucket = buckets.get(key);
    if (bucket) {
      bucket.alerts.push(a);
      if (groupBy === "tenant" && key !== "__unscoped__") {
        bucket.label = pickPreferredTenantLabel(bucket.label, label);
      }
      if (sortRank !== undefined) {
        bucket.sortRank =
          bucket.sortRank === undefined
            ? sortRank
            : groupBy === "status"
              ? Math.min(bucket.sortRank, sortRank)
              : Math.max(bucket.sortRank, sortRank);
      }
    } else {
      buckets.set(key, { label, alerts: [a], sortRank });
    }
  }

  const entries = Array.from(buckets.entries()).map(([k, b]) => ({
    group: finalizeGroup(k, b.label, b.alerts, resolveProv),
    sortRank: b.sortRank,
  }));

  entries.sort((a, b) => {
    if (groupBy === "severity") {
      return (b.sortRank ?? 0) - (a.sortRank ?? 0) || GROUP_COLLATOR.compare(a.group.label, b.group.label);
    }
    if (groupBy === "status") {
      return (a.sortRank ?? 99) - (b.sortRank ?? 99) || GROUP_COLLATOR.compare(a.group.label, b.group.label);
    }
    if (groupBy === "tenant" || groupBy === "entity") {
      const aEmpty = a.group.key === "__unscoped__" || a.group.key === "__no_entity__";
      const bEmpty = b.group.key === "__unscoped__" || b.group.key === "__no_entity__";
      if (aEmpty !== bEmpty) return aEmpty ? 1 : -1;
    }
    return b.group.count - a.group.count || GROUP_COLLATOR.compare(a.group.label, b.group.label);
  });

  return entries.map((e) => e.group);
}
