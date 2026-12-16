import { useMemo } from "react";
import {
  DEFAULT_QUEUE_PRESETS,
  isAlertClosed,
  isAlertProducingProvider,
  normalizeEnabledProviderIds,
  resolveProviderDescriptor,
} from "../lib/alertProviders";
import { buildQueueGroups, computeAlertClusters } from "../lib/queueGrouping";
import { matchesQueueQuery, parseQueueQuery } from "../lib/queueQueryParser";
import { resolveAlertSite } from "../lib/queueSiteResolver";
import { computeAlertSla } from "../lib/queueSla";
import type { AlertQueueItem, ProviderDescriptor, QueueGroupBy, QueuePreset, QueueUiPrefs } from "../types";
import type { DynamicSourcePill } from "../views/queue/QueueHeaderBar";
import type { QueueSortKey } from "../views/queue/QueueTable";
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

function sevRank(s: string): number {
  const l = s.toLowerCase();
  return l === "critical" ? 4 : l === "high" ? 3 : l === "medium" ? 2 : l === "low" ? 1 : 0;
}

const SAFE_CLOSE_VERDICTS = new Set(["false_positive", "clean", "benign_positive", "spam", "benign"]);
const THREAT_VERDICTS = new Set(["true_positive", "threat", "suspicious"]);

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
  sortKey: QueueSortKey;
  sortDir: "asc" | "desc";
  resolveProv: (src: string) => ProviderDescriptor;
  groupBy?: QueueGroupBy;
  enabledIntegrations?: readonly string[] | null;
  settings?: Record<string, unknown> | null;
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

  const distinctTenants = useMemo(
    () => Array.from(new Set(items.map((i) => i.tenant_id).filter(Boolean))).sort((a, b) => QUEUE_COLLATOR.compare(a, b)),
    [items],
  );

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
    const list = items.filter((item) => {
      if (preset && !matchesPreset(item, preset, currentAnalystId, resolveProv)) return false;
      if (disabledSources.has(item.source)) return false;
      if (tenantFilter !== "__all__" && item.tenant_id !== tenantFilter) return false;
      if (severity !== "ALL" && item.severity.toLowerCase() !== severity.toLowerCase()) return false;
      const prov = resolveProv(item.source);
      const closed = isAlertClosed(item, prov);
      if (lifecycle === "OPEN" && closed) return false;
      if (lifecycle === "CLOSED" && !closed) return false;
      if (verdictFilter !== "__all__") {
        const eff = (item.ai_triage?.status === "ready" ? item.ai_triage.verdict : item.disposition || "undetermined").toLowerCase();
        if (verdictFilter === "undetermined" && eff !== "undetermined" && eff !== "") return false;
        if (verdictFilter === "true_positive" && eff !== "true_positive" && eff !== "threat") return false;
        if (verdictFilter === "false_positive" && eff !== "false_positive" && eff !== "clean") return false;
        if (verdictFilter === "benign_positive" && eff !== "benign_positive" && eff !== "spam") return false;
        if (verdictFilter === "suspicious" && eff !== "suspicious") return false;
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
    list.sort((a, b) => {
      const cmp =
        sortKey === "time"
          ? (occurredTsMap.get(a.id) || 0) - (occurredTsMap.get(b.id) || 0)
          : sortKey === "severity"
            ? sevRank(a.severity) - sevRank(b.severity)
            : sortKey === "source"
              ? QUEUE_COLLATOR.compare(a.source, b.source)
              : sortKey === "tenant"
                ? QUEUE_COLLATOR.compare(a.tenant_id, b.tenant_id)
                : QUEUE_COLLATOR.compare(a.title, b.title);
      return sortDir === "asc" ? cmp : -cmp;
    });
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
      }),
    [filtered, groupBy, siteByAlertId, sitePrefixByAlertId, clusterByAlertId, clusters, resolveProv],
  );

  return {
    dynamicSources,
    allPresets,
    distinctTenants,
    filtered,
    siteByAlertId,
    sitePrefixByAlertId,
    clusters,
    clusterByAlertId,
    groups,
  };
}
