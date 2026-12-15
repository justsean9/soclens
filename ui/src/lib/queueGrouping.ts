import type { AlertQueueItem, ProviderDescriptor, QueueGroupBy } from "../types";
import { isAlertClosed, resolveProviderDescriptor } from "./alertProviders";
import { computeSitePrefix } from "./queueSiteResolver";

const CLUSTER_WINDOW_MS = 24 * 60 * 60 * 1000;
const SHA256_RE = /^[a-f0-9]{64}$/i;
const IPV4_RE = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;

export interface AlertCluster {
  id: string;
  tenantId: string;
  label: string;
  reason: string;
  alerts: AlertQueueItem[];
  alertIds: string[];
  sources: string[];
  worstSeverity: string;
}

export interface VerdictBreakdown {
  tp: number;
  fp: number;
  benign: number;
  suspicious: number;
  untriaged: number;
}

export interface SingleTenantCheck {
  ok: boolean;
  tenantId: string | null;
  distinctTenants: string[];
}

export interface QueueAlertGroup {
  key: string;
  label: string;
  sublabel?: string;
  alerts: AlertQueueItem[];
  count: number;
  worstSeverity: string;
  verdictCounts: VerdictBreakdown;
  singleTenant: SingleTenantCheck;
  fpReviewCount: number;
  fpReviewAlertIds: string[];
  canCorrelate: boolean;
  cluster?: AlertCluster;
}

export interface QueueGroupBuildContext {
  siteByAlertId: ReadonlyMap<string, string>;
  sitePrefixByAlertId?: ReadonlyMap<string, string>;
  clusterByAlertId?: ReadonlyMap<string, AlertCluster>;
  clusters?: readonly AlertCluster[];
  resolveProv?: (src: string) => ProviderDescriptor;
}

function sevRank(sev: string): number {
  const s = (sev || "").trim().toLowerCase();
  if (s === "critical" || s === "p1") return 4;
  if (s === "high" || s === "p2") return 3;
  if (s === "medium" || s === "moderate" || s === "p3") return 2;
  if (s === "low" || s === "p4") return 1;
  return 0;
}

function worstSev(alerts: readonly AlertQueueItem[]): string {
  let best = "low";
  let bestRank = -1;
  for (const a of alerts) {
    const r = sevRank(a.severity);
    if (r > bestRank) {
      bestRank = r;
      best = a.severity || "low";
    }
  }
  return best;
}

/**
 * Verify that all selected alerts belong to a single non-empty tenant_id (case-insensitive).
 * Fails closed (`ok: false`) if empty, missing tenant_id, or >1 distinct tenants.
 */
export function isSingleTenantSelection(alerts: readonly AlertQueueItem[]): SingleTenantCheck {
  if (alerts.length === 0) {
    return { ok: false, tenantId: null, distinctTenants: [] };
  }
  const seen = new Map<string, string>();
  let hasEmpty = false;
  for (const a of alerts) {
    const raw = (a.tenant_id || "").trim();
    const norm = raw.toLowerCase();
    if (!norm) {
      hasEmpty = true;
      continue;
    }
    if (!seen.has(norm)) {
      seen.set(norm, raw);
    }
  }
  const distinctTenants = Array.from(seen.keys());
  if (hasEmpty || distinctTenants.length !== 1) {
    return { ok: false, tenantId: null, distinctTenants };
  }
  return {
    ok: true,
    tenantId: seen.get(distinctTenants[0]) ?? distinctTenants[0],
    distinctTenants,
  };
}

function isPublicRoutableIp(raw: string): boolean {
  const s = raw.trim();
  const m = IPV4_RE.exec(s);
  if (m) {
    const a = Number(m[1]);
    const b = Number(m[2]);
    const c = Number(m[3]);
    const d = Number(m[4]);
    if (a > 255 || b > 255 || c > 255 || d > 255) return false;
    if (a === 10 || a === 127 || a === 0) return false;
    if (a === 172 && b >= 16 && b <= 31) return false;
    if (a === 192 && b === 168) return false;
    if (a === 169 && b === 254) return false;
    if (a === 100 && b >= 64 && b <= 127) return false;
    return true;
  }
  const lower = s.toLowerCase();
  if (lower.includes(":") && /^[0-9a-f:]+$/i.test(lower)) {
    if (lower === "::1" || lower === "::" || lower.startsWith("fe80:") || lower.startsWith("fc") || lower.startsWith("fd")) {
      return false;
    }
    return true;
  }
  return false;
}

function normalizeSubjectOrRule(raw: string): string {
  return raw
    .trim()
    .replace(/^(?:(?:re|fwd|fw)\s*:\s*|\[external\]\s*)+/gi, "")
    .trim()
    .toLowerCase();
}

function isValidHost(host: string): boolean {
  const h = host.trim().toLowerCase();
  return Boolean(h) && h !== "localhost" && h !== "localhost.localdomain" && h !== "127.0.0.1";
}

class UnionFind {
  private parent: Int32Array;
  constructor(n: number) {
    this.parent = new Int32Array(n);
    for (let i = 0; i < n; i += 1) this.parent[i] = i;
  }
  find(x: number): number {
    let root = x;
    while (this.parent[root] !== root) root = this.parent[root];
    let cur = x;
    while (cur !== root) {
      const next = this.parent[cur];
      this.parent[cur] = root;
      cur = next;
    }
    return root;
  }
  union(a: number, b: number): void {
    const ra = this.find(a);
    const rb = this.find(b);
    if (ra !== rb) this.parent[rb] = ra;
  }
}

interface SignalKey {
  key: string;
  reason: string;
  label: string;
}

function extractSignalKeys(
  item: AlertQueueItem,
  tenantKey: string,
  resolvedSite: string,
): SignalKey[] {
  const signals: SignalKey[] = [];
  const prefix = `${tenantKey}::`;

  const host = (item.evidence?.endpoint?.hostname ?? "").trim();
  if (isValidHost(host)) {
    signals.push({ key: `${prefix}host::${host.toLowerCase()}`, reason: "Shared Host", label: host });
  }

  const addIp = (ip?: string | null) => {
    const clean = (ip ?? "").trim();
    if (clean && isPublicRoutableIp(clean)) {
      signals.push({ key: `${prefix}ip::${clean.toLowerCase()}`, reason: "Shared IOC", label: clean });
    }
  };
  addIp(item.evidence?.network?.src_ip);
  addIp(item.evidence?.network?.dest_ip);

  const addSha256 = (hash?: string | null) => {
    const clean = (hash ?? "").trim();
    if (SHA256_RE.test(clean)) {
      signals.push({ key: `${prefix}sha256::${clean.toLowerCase()}`, reason: "Shared IOC", label: `${clean.slice(0, 12)}…` });
    }
  };
  addSha256(item.evidence?.endpoint?.sha256);
  for (const att of item.evidence?.email?.attachments ?? []) {
    addSha256(att.sha256);
  }

  const senderEmail = (item.evidence?.email?.sender_email ?? "").trim().toLowerCase();
  if (senderEmail) {
    signals.push({ key: `${prefix}sender::${senderEmail}`, reason: "Shared Sender", label: senderEmail });
  }
  const senderDomain = (item.evidence?.email?.sender_domain ?? "").trim().toLowerCase();
  if (senderDomain) {
    signals.push({ key: `${prefix}domain::${senderDomain}`, reason: "Shared Domain", label: senderDomain });
  }

  for (const obs of item.evidence?.observables ?? []) {
    const val = (obs.value ?? "").trim();
    if (!val) continue;
    const rep = (obs.reputation ?? "").toLowerCase();
    if (rep === "malicious" || rep === "suspicious") {
      signals.push({ key: `${prefix}obs::${obs.kind.toLowerCase()}::${val.toLowerCase()}`, reason: "Shared IOC", label: val });
    } else if (obs.kind.toLowerCase().includes("ip") && isPublicRoutableIp(val)) {
      addIp(val);
    } else if (SHA256_RE.test(val)) {
      addSha256(val);
    }
  }

  for (const ent of item.entities) {
    const clean = ent.trim();
    if (isPublicRoutableIp(clean)) addIp(clean);
    else if (SHA256_RE.test(clean)) addSha256(clean);
  }

  const siteNorm = resolvedSite.trim().toLowerCase();
  const ruleOrSubject =
    normalizeSubjectOrRule(item.evidence?.network?.rule_name ?? "") ||
    normalizeSubjectOrRule(item.evidence?.email?.subject ?? "") ||
    normalizeSubjectOrRule(item.title);
  if (siteNorm && ruleOrSubject) {
    signals.push({
      key: `${prefix}rule_site::${siteNorm}::${ruleOrSubject}`,
      reason: "Same Rule & Site",
      label: item.evidence?.network?.rule_name || item.evidence?.email?.subject || item.title,
    });
  }

  return signals;
}

/**
 * Deterministic, tenant-isolated union-find clustering over alerts within a 24h window.
 * Every union key is prefixed with normalized tenant_id so cross-tenant clustering is impossible.
 */
export function computeAlertClusters(
  alerts: readonly AlertQueueItem[],
  siteByAlertId: ReadonlyMap<string, string>,
): { clusters: AlertCluster[]; clusterByAlertId: Map<string, AlertCluster> } {
  const n = alerts.length;
  const clusterByAlertId = new Map<string, AlertCluster>();
  if (n < 2) return { clusters: [], clusterByAlertId };

  const uf = new UnionFind(n);
  const timestamps = alerts.map((a) => Date.parse(a.occurred_at));
  const tenantKeys = alerts.map((a) => (a.tenant_id || "").trim().toLowerCase() || `__no_tenant_${a.id}`);
  const idToIndex = new Map<string, number>();
  alerts.forEach((a, idx) => idToIndex.set(a.id, idx));

  const sortedIndices = Array.from({ length: n }, (_, i) => i).sort((a, b) => {
    const ta = Number.isFinite(timestamps[a]) ? timestamps[a] : 0;
    const tb = Number.isFinite(timestamps[b]) ? timestamps[b] : 0;
    return ta - tb;
  });

  const lastIdxByKey = new Map<string, number>();
  const primarySignalByIdx = new Map<number, SignalKey>();

  for (const idx of sortedIndices) {
    const item = alerts[idx];
    const tKey = tenantKeys[idx];
    const site = siteByAlertId.get(item.id) ?? item.evidence?.endpoint?.site_name ?? item.tenant_id;
    const signals = extractSignalKeys(item, tKey, site);
    if (signals.length > 0 && !primarySignalByIdx.has(idx)) {
      primarySignalByIdx.set(idx, signals[0]);
    }

    for (const sig of signals) {
      const prevIdx = lastIdxByKey.get(sig.key);
      if (prevIdx !== undefined) {
        const dt = Math.abs((timestamps[idx] || 0) - (timestamps[prevIdx] || 0));
        if (Number.isFinite(timestamps[idx]) && Number.isFinite(timestamps[prevIdx]) && dt <= CLUSTER_WINDOW_MS) {
          uf.union(prevIdx, idx);
        }
      }
      lastIdxByKey.set(sig.key, idx);
    }

    for (const simId of item.ai_triage?.similar_alert_ids ?? []) {
      const targetIdx = idToIndex.get(simId);
      if (targetIdx === undefined || targetIdx === idx) continue;
      if (tenantKeys[targetIdx] !== tKey) continue;
      const dt = Math.abs((timestamps[idx] || 0) - (timestamps[targetIdx] || 0));
      if (!Number.isFinite(timestamps[idx]) || !Number.isFinite(timestamps[targetIdx]) || dt <= CLUSTER_WINDOW_MS) {
        uf.union(idx, targetIdx);
      }
    }
  }

  const components = new Map<number, number[]>();
  for (let i = 0; i < n; i += 1) {
    const root = uf.find(i);
    const list = components.get(root);
    if (list) list.push(i);
    else components.set(root, [i]);
  }

  const clusters: AlertCluster[] = [];
  for (const members of components.values()) {
    if (members.length < 2) continue;
    const memberAlerts = members.map((i) => alerts[i]);
    const sig = primarySignalByIdx.get(members[0]);
    const sortedIds = memberAlerts.map((a) => a.id).sort();
    const tenantId = memberAlerts[0].tenant_id || "";
    const cluster: AlertCluster = {
      id: `cluster_${tenantKeys[members[0]]}_${sortedIds[0]}`,
      tenantId,
      label: sig?.label || memberAlerts[0].title,
      reason: sig?.reason || "AI Correlated",
      alerts: memberAlerts,
      alertIds: memberAlerts.map((a) => a.id),
      sources: Array.from(new Set(memberAlerts.map((a) => a.source))),
      worstSeverity: worstSev(memberAlerts),
    };
    clusters.push(cluster);
    for (const a of memberAlerts) {
      clusterByAlertId.set(a.id, cluster);
    }
  }

  clusters.sort((a, b) => b.alerts.length - a.alerts.length || sevRank(b.worstSeverity) - sevRank(a.worstSeverity));
  return { clusters, clusterByAlertId };
}

function summarizeVerdicts(alerts: readonly AlertQueueItem[]): VerdictBreakdown {
  const out: VerdictBreakdown = { tp: 0, fp: 0, benign: 0, suspicious: 0, untriaged: 0 };
  for (const a of alerts) {
    const v = (a.ai_triage?.status === "ready" ? a.ai_triage.verdict : a.disposition || "undetermined").toLowerCase();
    if (v === "true_positive" || v === "threat") out.tp += 1;
    else if (v === "false_positive" || v === "clean") out.fp += 1;
    else if (v === "benign_positive" || v === "spam" || v === "benign") out.benign += 1;
    else if (v === "suspicious") out.suspicious += 1;
    else out.untriaged += 1;
  }
  return out;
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

  return {
    key,
    label,
    sublabel,
    alerts,
    count: alerts.length,
    worstSeverity: worstSev(alerts),
    verdictCounts: summarizeVerdicts(alerts),
    singleTenant,
    fpReviewCount: fpReviewAlertIds.length,
    fpReviewAlertIds,
    canCorrelate: alerts.length >= 2 && singleTenant.ok,
    cluster,
  };
}

export function buildQueueGroups(
  alerts: readonly AlertQueueItem[],
  groupBy: QueueGroupBy,
  ctx: QueueGroupBuildContext,
): QueueAlertGroup[] {
  if (groupBy === "none" || alerts.length === 0) return [];
  const resolveProv = ctx.resolveProv ?? ((src: string) => resolveProviderDescriptor(src));

  if (groupBy === "clusters") {
    const clusterByAlertId = ctx.clusterByAlertId ?? computeAlertClusters(alerts, ctx.siteByAlertId).clusterByAlertId;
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

    const out: QueueAlertGroup[] = Array.from(grouped.values()).map(({ cluster, alerts: list }) =>
      finalizeGroup(cluster.id, cluster.label, list, resolveProv, cluster.reason, cluster),
    );
    if (standalone.length > 0) {
      out.push(finalizeGroup("unclustered", "Standalone Alerts", standalone, resolveProv));
    }
    return out;
  }

  const buckets = new Map<string, { label: string; alerts: AlertQueueItem[] }>();
  for (const a of alerts) {
    let key = "";
    let label = "";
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
        const t = (a.tenant_id || "").trim() || "unassigned-tenant";
        key = t.toLowerCase();
        label = t;
        break;
      }
      case "source": {
        const p = resolveProv(a.source);
        key = a.source.toLowerCase();
        label = p.display_name || a.source;
        break;
      }
      case "severity": {
        const s = (a.severity || "low").toLowerCase();
        key = s;
        label = s.charAt(0).toUpperCase() + s.slice(1);
        break;
      }
      case "verdict": {
        const v = (a.ai_triage?.status === "ready" ? a.ai_triage.verdict : a.disposition || "undetermined").toLowerCase();
        key = v;
        label = v.replace(/_/g, " ");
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
    if (bucket) bucket.alerts.push(a);
    else buckets.set(key, { label, alerts: [a] });
  }

  return Array.from(buckets.entries())
    .map(([k, b]) => finalizeGroup(k, b.label, b.alerts, resolveProv))
    .sort((a, b) => b.count - a.count || a.label.localeCompare(b.label));
}
