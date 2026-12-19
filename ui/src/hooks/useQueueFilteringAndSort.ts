import { useMemo } from "react";
import {
  DEFAULT_QUEUE_PRESETS,
  isAlertClosed,
  isAlertProducingProvider,
  normalizeEnabledProviderIds,
  resolveProviderDescriptor,
  resolveStatusDisplayLabel,
} from "../lib/alertProviders";
import {
  buildQueueGroups,
  classifyAlertVerdict,
  computeAlertClusters,
  getStatusWorkflowRank,
  pickPreferredTenantLabel,
  resolveAlertVerdictLabel,
  severityRank,
} from "../lib/queueGrouping";
import { matchesQueueQuery, parseQueueQuery } from "../lib/queueQueryParser";
import { resolveAlertSite } from "../lib/queueSiteResolver";
import { computeAlertSla } from "../lib/queueSla";
import type {
  AlertQueueItem,
  DiscoveredTenant,
  ProviderDescriptor,
  QueueGroupBy,
  QueuePreset,
  QueueSortBy,
  QueueUiPrefs,
} from "../types";
import type { QueueSidebarTenantItem } from "../views/queue/AppSidebarQueueTree";
import type { DynamicSourcePill } from "../views/queue/QueueHeaderBar";
import { useProviderFieldMappings } from "./useProviderFieldMappings";

const QUEUE_COLLATOR = new Intl.Collator(undefined, { numeric: true, sensitivity: "base" });

const TIMEFRAME_MS: Record<string, number> = {
  last_15m: 900_000,
  last_1h: 3_600_000,
  last_4h: 14_400_000,
  last_24h: 86_400_000,
  last_48h: 172_800_000,
  last_7d: 604_800_000,
  last_30d: 2_592_000_000,
};

const SAFE_CLOSE_VERDICTS = new Set(["false_positive", "clean", "benign_positive", "spam", "benign"]);
const THREAT_VERDICTS = new Set(["true_positive", "threat", "suspicious"]);

function resolveAssigneeSortKey(item: AlertQueueItem): string {
  const rawRealname = item.raw_json && typeof item.raw_json === "object" ? item.raw_json.owner_realname : undefined;
  if (typeof rawRealname === "string") {
    const clean = rawRealname.trim();
    if (clean && clean.toLowerCase() !== "unassigned") return clean;
  }
  const clean = (item.assignee || "").trim();
  return clean.toLowerCase() === "unassigned" ? "" : clean;
}

export function compareQueueAlerts(
  a: AlertQueueItem,
  b: AlertQueueItem,
  sortKey: QueueSortBy,
  sortDir: "asc" | "desc",
  occurredTsMap: ReadonlyMap<string, number>,
  resolveProv: (src: string) => ProviderDescriptor,
): number {
  let cmp = 0;
  switch (sortKey) {
    case "time":
      cmp = (occurredTsMap.get(a.id) || 0) - (occurredTsMap.get(b.id) || 0);
      break;
    case "severity":
      cmp = severityRank(a.severity) - severityRank(b.severity);
      break;
    case "source":
      cmp = QUEUE_COLLATOR.compare(a.source, b.source);
      break;
    case "tenant":
      cmp = QUEUE_COLLATOR.compare(a.tenant_id || "", b.tenant_id || "");
      break;
    case "status": {
      const provA = resolveProv(a.source);
      const provB = resolveProv(b.source);
      cmp =
        getStatusWorkflowRank(a, provA) - getStatusWorkflowRank(b, provB) ||
        QUEUE_COLLATOR.compare(resolveStatusDisplayLabel(a, provA), resolveStatusDisplayLabel(b, provB));
      break;
    }
    case "assignee": {
      const oa = resolveAssigneeSortKey(a);
      const ob = resolveAssigneeSortKey(b);
      cmp = !oa && !ob ? 0 : !oa ? 1 : !ob ? -1 : QUEUE_COLLATOR.compare(oa, ob);
      break;
    }
    case "verdict": {
      const provA = resolveProv(a.source);
      const provB = resolveProv(b.source);
      cmp = QUEUE_COLLATOR.compare(resolveAlertVerdictLabel(a, provA), resolveAlertVerdictLabel(b, provB));
      break;
    }
    case "rule":
    default:
      cmp = QUEUE_COLLATOR.compare(a.title, b.title);
      break;
  }
  if (cmp === 0) cmp = QUEUE_COLLATOR.compare(a.id, b.id);
  return sortDir === "asc" ? cmp : -cmp;
}

export function matchesPreset(
  item: AlertQueueItem,
  preset: QueuePreset,
  analystId: string,
  resolveProv: (src: string) => ProviderDescriptor,
): boolean {
  const prov = resolveProv(item.source);
  const closed = isAlertClosed(item, prov);
  const st = item.status.toLowerCase();
  if (preset.onlyClosed) {
    if (!closed) return false;
  } else if (preset.statuses?.length) {
    const isOpenPreset = preset.statuses.includes("new") && preset.statuses.includes("in_progress");
    if (isOpenPreset) {
      if (closed) return false;
    } else if (!preset.statuses.includes(st)) {
      return false;
    }
  }
  if (preset.severities?.length && !preset.severities.includes(item.severity.toLowerCase())) return false;
  if (preset.sources?.length && !preset.sources.includes(item.source)) return false;
  if (preset.categories?.length && !preset.categories.includes(item.source_category || prov.category)) return false;
  if (preset.onlyAiReady && item.ai_triage?.status !== "ready") return false;
  if (preset.onlyMine && (!analystId || item.assignee.toLowerCase() !== analystId.toLowerCase())) return false;

  if (preset.id === "unassigned" && item.assignee.trim()) return false;
  if (preset.id === "sla_at_risk") {
    const sla = computeAlertSla(item);
    if (sla.status !== "at_risk" && sla.status !== "breached") return false;
  }

  if (preset.aiBucket) {
    const aiReady = item.ai_triage?.status === "ready";
    const verdict = (item.ai_triage?.verdict || "").toLowerCase();
    const conf = item.ai_triage?.confidence ?? 0;
    if (preset.aiBucket === "safe_close") {
      if (!aiReady || !SAFE_CLOSE_VERDICTS.has(verdict) || conf < 90) return false;
    } else if (preset.aiBucket === "threats") {
      if (!aiReady || !THREAT_VERDICTS.has(verdict)) return false;
    } else if (preset.aiBucket === "needs_review") {
      if (aiReady && conf >= 80) return false;
    }
  }

  if (preset.searchQuery && preset.id !== "unassigned") {
    const parsedPresetQuery = parseQueueQuery(preset.searchQuery);
    if (!matchesQueueQuery(item, parsedPresetQuery, { provider: prov, currentAnalystId: analystId })) {
      return false;
    }
  }

  return true;
}

export interface UseQueueFilteringAndSortOptions {
  items: AlertQueueItem[];
  providers: ProviderDescriptor[];
  prefs: QueueUiPrefs;
  currentAnalystId: string;
  activePresetId: string;
  disabledSources: Set<string>;
  timeframe: string;
  customFrom: string;
  customTo: string;
  search: string;
  tenantFilter: string;
  severity: string;
  lifecycle: string;
  verdictFilter: string;
  sortKey: QueueSortBy;
  sortDir: "asc" | "desc";
  resolveProv: (src: string) => ProviderDescriptor;
  groupBy?: QueueGroupBy;
  enabledIntegrations?: readonly string[] | null;
  settings?: Record<string, unknown> | null;
  discoveredTenants?: readonly DiscoveredTenant[];
}

export function useQueueFilteringAndSort({
  items,
  providers,
  prefs,
  currentAnalystId,
  activePresetId,
  disabledSources,
  timeframe,
  customFrom,
  customTo,
  search,
  tenantFilter,
  severity,
  lifecycle,
  verdictFilter,
  sortKey,
  sortDir,
  resolveProv,
  groupBy = "none",
  enabledIntegrations,
  settings,
  discoveredTenants,
}: UseQueueFilteringAndSortOptions) {
  const { allMappings } = useProviderFieldMappings();

  const occurredTsMap = useMemo(() => {
    const map = new Map<string, number>();
    for (const item of items) {
      map.set(item.id, Date.parse(item.occurred_at));
    }
    return map;
  }, [items]);

  const { siteByAlertId, sitePrefixByAlertId } = useMemo(() => {
    const sMap = new Map<string, string>();
    const pMap = new Map<string, string>();
    for (const item of items) {
      const res = resolveAlertSite(item, allMappings);
      sMap.set(item.id, res.site);
      pMap.set(item.id, res.sitePrefix);
    }
    return { siteByAlertId: sMap, sitePrefixByAlertId: pMap };
  }, [items, allMappings]);

  const dynamicSources = useMemo<DynamicSourcePill[]>(() => {
    const counts = new Map<string, number>();
    for (const item of items) counts.set(item.source, (counts.get(item.source) ?? 0) + 1);
    const normalizedEnabled = normalizeEnabledProviderIds(enabledIntegrations, settings);
    const seen = new Set<string>();
    const out: DynamicSourcePill[] = [];
    for (const p of providers) {
      const count = counts.get(p.id) ?? 0;
      if (p.id === "demo" && count === 0) continue;
      const isEnabled = normalizedEnabled !== undefined ? normalizedEnabled.has(p.id) : p.configured;
      if (count === 0 && !(isAlertProducingProvider(p) && isEnabled)) continue;
      seen.add(p.id);
      out.push({ id: p.id, label: p.display_name, shortBadge: p.short_badge, count, enabled: !disabledSources.has(p.id) });
    }
    for (const [src, count] of counts.entries()) {
      if (seen.has(src)) continue;
      const p = resolveProviderDescriptor(src, providers);
      out.push({ id: src, label: p.display_name, shortBadge: p.short_badge, count, enabled: !disabledSources.has(src) });
    }
    return out;
  }, [items, providers, disabledSources, enabledIntegrations, settings]);

  const allPresets = useMemo(
    () =>
      [...DEFAULT_QUEUE_PRESETS, ...(prefs.customPresets ?? [])].map((p) => ({
        ...p,
        count: items.filter((item) => matchesPreset(item, p, currentAnalystId, resolveProv)).length,
      })),
    [items, prefs.customPresets, currentAnalystId, resolveProv],
  );

  const { distinctTenants, sidebarTenants } = useMemo(() => {
    const byNorm = new Map<string, { label: string; count: number; source?: string }>();
    for (const dt of discoveredTenants ?? []) {
      const clean = (dt.tenant_id || "").trim();
      if (!clean) continue;
      const norm = clean.toLowerCase();
      if (!byNorm.has(norm)) byNorm.set(norm, { label: clean, count: 0, source: dt.source });
    }
    for (const item of items) {
      const clean = (item.tenant_id || "").trim();
      if (!clean) continue;
      const norm = clean.toLowerCase();
      const open = !isAlertClosed(item, resolveProv(item.source));
      const existing = byNorm.get(norm);
      if (existing) {
        existing.label = pickPreferredTenantLabel(existing.label, clean);
        if (open) existing.count += 1;
      } else {
        byNorm.set(norm, { label: clean, count: open ? 1 : 0, source: item.source });
      }
    }
    const sorted = Array.from(byNorm.values()).sort((a, b) => QUEUE_COLLATOR.compare(a.label, b.label));
    return {
      distinctTenants: sorted.map((t) => t.label),
      sidebarTenants: sorted.map<QueueSidebarTenantItem>((t) => ({
        id: t.label,
        label: t.label,
        count: t.count,
        source: t.source,
      })),
    };
  }, [items, discoveredTenants, resolveProv]);

  const parsedQuery = useMemo(() => parseQueueQuery(search), [search]);

  const itemClusters = useMemo(
    () => computeAlertClusters(items, siteByAlertId),
    [items, siteByAlertId],
  );

  const filtered = useMemo(() => {
    const now = Date.now();
    const customFromMs = customFrom ? Date.parse(customFrom) : NaN;
    const customToMs = customTo ? Date.parse(customTo) + 86_400_000 : NaN;
    const preset = activePresetId ? allPresets.find((p) => p.id === activePresetId) : undefined;
    const normalizedTenantFilter = (tenantFilter || "__all__").trim().toLowerCase();
    const list = items.filter((item) => {
      if (preset && !matchesPreset(item, preset, currentAnalystId, resolveProv)) return false;
      if (disabledSources.has(item.source)) return false;
      if (normalizedTenantFilter && normalizedTenantFilter !== "__all__") {
        const itemTenantNorm = (item.tenant_id || "").trim().toLowerCase();
        if (normalizedTenantFilter === "__unscoped__") {
          if (itemTenantNorm) return false;
        } else if (itemTenantNorm !== normalizedTenantFilter) {
          return false;
        }
      }
      if (severity !== "ALL" && item.severity.toLowerCase() !== severity.toLowerCase()) return false;
      const prov = resolveProv(item.source);
      const closed = isAlertClosed(item, prov);
      if (lifecycle === "OPEN" && closed) return false;
      if (lifecycle === "CLOSED" && !closed) return false;
      if (verdictFilter !== "__all__") {
        const bucket = classifyAlertVerdict(item, prov);
        if (verdictFilter === "undetermined" && bucket !== "untriaged") return false;
        if (verdictFilter === "true_positive" && bucket !== "tp") return false;
        if (verdictFilter === "false_positive" && bucket !== "fp") return false;
        if (verdictFilter === "benign_positive" && bucket !== "benign") return false;
        if (verdictFilter === "suspicious" && bucket !== "suspicious") return false;
      }
      if (timeframe !== "any") {
        const ts = occurredTsMap.get(item.id) ?? NaN;
        if (Number.isFinite(ts)) {
          if (timeframe === "custom") {
            if (Number.isFinite(customFromMs) && ts < customFromMs) return false;
            if (Number.isFinite(customToMs) && ts > customToMs) return false;
          } else if (TIMEFRAME_MS[timeframe] && now - ts > TIMEFRAME_MS[timeframe]) return false;
        }
      }
      if (parsedQuery.tokens.length > 0) {
        return matchesQueueQuery(item, parsedQuery, {
          resolvedSite: siteByAlertId.get(item.id),
          sitePrefix: sitePrefixByAlertId.get(item.id),
          siteByAlertId,
          provider: prov,
          resolveProv,
          currentAnalystId,
          mappings: allMappings,
          clusterByAlertId: itemClusters.clusterByAlertId,
          nowMs: now,
        });
      }
      return true;
    });
    list.sort((a, b) => compareQueueAlerts(a, b, sortKey, sortDir, occurredTsMap, resolveProv));
    return list;
  }, [
    items, occurredTsMap, activePresetId, allPresets, currentAnalystId, resolveProv, disabledSources,
    tenantFilter, severity, lifecycle, verdictFilter, timeframe, customFrom, customTo, parsedQuery,
    siteByAlertId, sitePrefixByAlertId, allMappings, itemClusters.clusterByAlertId, sortKey, sortDir,
  ]);

  const { clusters, clusterByAlertId } = useMemo(
    () => computeAlertClusters(filtered, siteByAlertId),
    [filtered, siteByAlertId],
  );

  const groups = useMemo(
    () =>
      buildQueueGroups(filtered, groupBy, {
        siteByAlertId,
        sitePrefixByAlertId,
        clusterByAlertId,
        clusters,
        resolveProv,
        discoveredTenants,
      }),
    [filtered, groupBy, siteByAlertId, sitePrefixByAlertId, clusterByAlertId, clusters, resolveProv, discoveredTenants],
  );

  return {
    dynamicSources,
    allPresets,
    distinctTenants,
    sidebarTenants,
    filtered,
    siteByAlertId,
    sitePrefixByAlertId,
    clusters,
    clusterByAlertId,
    groups,
  };
}
