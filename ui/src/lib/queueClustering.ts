import type { AlertQueueItem } from "../types";

const CLUSTER_WINDOW_MS = 24 * 60 * 60 * 1000;
const SHA256_RE = /^[a-f0-9]{64}$/i;
const IPV4_RE = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;

export type ClusterPivotKind =
  | "sha256"
  | "public_ip"
  | "domain_sender"
  | "user"
  | "host"
  | "rule";

export interface AlertCluster {
  id: string;
  tenantId: string;
  label: string;
  reason: string;
  alerts: AlertQueueItem[];
  alertIds: string[];
  sources: string[];
  worstSeverity: string;
  pivotKind?: ClusterPivotKind;
  pivotPriority?: number;
}

export interface SingleTenantCheck {
  ok: boolean;
  tenantId: string | null;
  distinctTenants: string[];
}

export function severityRank(sev: string): number {
  const s = (sev || "").trim().toLowerCase();
  if (s === "critical" || s === "p1") return 5;
  if (s === "high" || s === "p2") return 4;
  if (s === "medium" || s === "moderate" || s === "p3") return 3;
  if (s === "low" || s === "p4") return 2;
  if (s === "info" || s === "informational" || s === "p5") return 1;
  return 0;
}

export function worstSeverity(alerts: readonly AlertQueueItem[]): string {
  let best = "low";
  let bestRank = -1;
  for (const a of alerts) {
    const r = severityRank(a.severity);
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
    if (
      lower === "::1" ||
      lower === "::" ||
      lower.startsWith("fe80:") ||
      lower.startsWith("fc") ||
      lower.startsWith("fd")
    ) {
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

const SPLUNK_INFRA_PREFIX_RE = /^(?:sh|idx|cm|hf|uf|ds)-/i;
const IGNORED_USERS = new Set([
  "unknown", "none", "n/a", "na", "null", "-", "unassigned",
  "system", "nt authority\\system", "anonymous logon", "local service", "network service",
]);

/** Return true for loopback or Splunk infrastructure hostnames that must never drive clustering. */
export function isSplunkInfraHost(host: string): boolean {
  const h = host.trim().toLowerCase().replace(/\.+$/, "");
  if (!h) return true;
  if (h === "localhost" || h === "localhost.localdomain" || h === "127.0.0.1" || h === "::1") {
    return true;
  }
  const firstLabel = h.split(".")[0] ?? h;
  return firstLabel === "splunk-dev" || SPLUNK_INFRA_PREFIX_RE.test(firstLabel);
}

function isValidHost(host: string): boolean {
  return Boolean(host.trim()) && !isSplunkInfraHost(host);
}

function isValidUser(user: string): boolean {
  const u = user.trim().toLowerCase();
  return Boolean(u) && !IGNORED_USERS.has(u);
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
  kind: ClusterPivotKind;
  priority: number;
  reason: string;
  label: string;
}

/**
 * Extract tenant-prefixed clustering signals in strict priority order:
 * SHA256 (1) > public IP (2) > external domain/sender (3) > user (4) > endpoint host (5) > rule title (6).
 */
function extractSignalKeys(
  item: AlertQueueItem,
  tenantKey: string,
  resolvedSite: string,
): SignalKey[] {
  const signals: SignalKey[] = [];
  const seenKeys = new Set<string>();
  const prefix = `${tenantKey}::`;
  const pushSig = (sig: SignalKey) => {
    if (seenKeys.has(sig.key)) return;
    seenKeys.add(sig.key);
    signals.push(sig);
  };

  // 1. SHA256 (highest priority)
  const addSha256 = (hash?: string | null) => {
    const clean = (hash ?? "").trim();
    if (SHA256_RE.test(clean)) {
      pushSig({
        key: `${prefix}sha256::${clean.toLowerCase()}`,
        kind: "sha256",
        priority: 1,
        reason: "Shared SHA256",
        label: `${clean.slice(0, 12)}…`,
      });
    }
  };
  addSha256(item.evidence?.endpoint?.sha256);
  for (const att of item.evidence?.email?.attachments ?? []) {
    addSha256(att.sha256);
  }

  // 2. Public routable IP (never RFC 1918 / loopback / link-local)
  const addIp = (ip?: string | null) => {
    const clean = (ip ?? "").trim();
    if (clean && isPublicRoutableIp(clean)) {
      pushSig({
        key: `${prefix}ip::${clean.toLowerCase()}`,
        kind: "public_ip",
        priority: 2,
        reason: "Shared Public IP",
        label: clean,
      });
    }
  };
  addIp(item.evidence?.network?.src_ip);
  addIp(item.evidence?.network?.dest_ip);

  // 3. External domain / sender
  const senderEmail = (item.evidence?.email?.sender_email ?? "").trim().toLowerCase();
  if (senderEmail) {
    pushSig({
      key: `${prefix}sender::${senderEmail}`,
      kind: "domain_sender",
      priority: 3,
      reason: "Shared Sender",
      label: senderEmail,
    });
  }
  const addDomain = (dom?: string | null) => {
    const clean = (dom ?? "").trim().toLowerCase();
    if (clean && !isSplunkInfraHost(clean) && !IPV4_RE.test(clean)) {
      pushSig({
        key: `${prefix}domain::${clean}`,
        kind: "domain_sender",
        priority: 3,
        reason: "Shared Domain",
        label: clean,
      });
    }
  };
  addDomain(item.evidence?.email?.sender_domain);
  addDomain(item.evidence?.network?.dest_domain);

  // 4. User (excluding generic/system sentinels)
  const addUser = (u?: string | null) => {
    const clean = (u ?? "").trim();
    if (isValidUser(clean)) {
      pushSig({
        key: `${prefix}user::${clean.toLowerCase()}`,
        kind: "user",
        priority: 4,
        reason: "Shared User",
        label: clean,
      });
    }
  };
  addUser(item.evidence?.endpoint?.username);
  addUser(item.evidence?.endpoint?.user);

  // 5. Endpoint host (excluding localhost and Splunk infrastructure hosts)
  const addHost = (host?: string | null) => {
    const clean = (host ?? "").trim();
    if (isValidHost(clean) && !IPV4_RE.test(clean)) {
      pushSig({
        key: `${prefix}host::${clean.toLowerCase()}`,
        kind: "host",
        priority: 5,
        reason: "Shared Host",
        label: clean,
      });
    }
  };
  addHost(item.evidence?.endpoint?.hostname);

  // Observables & entities mapped to strict priority tiers
  for (const obs of item.evidence?.observables ?? []) {
    const val = (obs.value ?? "").trim();
    if (!val) continue;
    const kind = (obs.kind ?? "").toLowerCase();
    const rep = (obs.reputation ?? "").toLowerCase();
    if (SHA256_RE.test(val)) {
      addSha256(val);
    } else if (kind.includes("ip")) {
      addIp(val);
    } else if (kind.includes("domain") || kind.includes("email") || kind.includes("sender") || kind.includes("url")) {
      addDomain(val);
    } else if (kind.includes("user")) {
      addUser(val);
    } else if (kind.includes("host")) {
      addHost(val);
    } else if (rep === "malicious" || rep === "suspicious") {
      pushSig({
        key: `${prefix}obs::${kind}::${val.toLowerCase()}`,
        kind: "domain_sender",
        priority: 3,
        reason: "Shared IOC",
        label: val,
      });
    }
  }

  for (const ent of item.entities) {
    const clean = ent.trim();
    if (SHA256_RE.test(clean)) addSha256(clean);
    else if (isPublicRoutableIp(clean)) addIp(clean);
  }

  // 6. Rule title + resolved site (lowest priority)
  const siteNorm = resolvedSite.trim().toLowerCase();
  const ruleOrSubject =
    normalizeSubjectOrRule(item.evidence?.network?.rule_name ?? "") ||
    normalizeSubjectOrRule(item.evidence?.email?.subject ?? "") ||
    normalizeSubjectOrRule(item.title);
  if (siteNorm && ruleOrSubject) {
    pushSig({
      key: `${prefix}rule_site::${siteNorm}::${ruleOrSubject}`,
      kind: "rule",
      priority: 6,
      reason: "Same Rule & Site",
      label: item.evidence?.network?.rule_name || item.evidence?.email?.subject || item.title,
    });
  }

  signals.sort((a, b) => a.priority - b.priority);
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
  const matchedSignals: Array<{ idx: number; sig: SignalKey }> = [];

  for (const idx of sortedIndices) {
    const item = alerts[idx];
    const tKey = tenantKeys[idx];
    const site = siteByAlertId.get(item.id) ?? item.evidence?.endpoint?.site_name ?? item.tenant_id;
    const signals = extractSignalKeys(item, tKey, site);

    for (const sig of signals) {
      const prevIdx = lastIdxByKey.get(sig.key);
      if (prevIdx !== undefined) {
        const dt = Math.abs((timestamps[idx] || 0) - (timestamps[prevIdx] || 0));
        if (Number.isFinite(timestamps[idx]) && Number.isFinite(timestamps[prevIdx]) && dt <= CLUSTER_WINDOW_MS) {
          uf.union(prevIdx, idx);
          matchedSignals.push({ idx, sig });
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

  const bestSignalByRoot = new Map<number, SignalKey>();
  for (const { idx, sig } of matchedSignals) {
    const root = uf.find(idx);
    const prev = bestSignalByRoot.get(root);
    if (!prev || sig.priority < prev.priority) {
      bestSignalByRoot.set(root, sig);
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
  for (const [root, members] of components.entries()) {
    if (members.length < 2) continue;
    const memberAlerts = members.map((i) => alerts[i]);
    const sig = bestSignalByRoot.get(root);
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
      worstSeverity: worstSeverity(memberAlerts),
      pivotKind: sig?.kind,
      pivotPriority: sig?.priority,
    };
    clusters.push(cluster);
    for (const a of memberAlerts) {
      clusterByAlertId.set(a.id, cluster);
    }
  }

  clusters.sort(
    (a, b) =>
      b.alerts.length - a.alerts.length ||
      (a.pivotPriority ?? 99) - (b.pivotPriority ?? 99) ||
      severityRank(b.worstSeverity) - severityRank(a.worstSeverity),
  );
  return { clusters, clusterByAlertId };
}
