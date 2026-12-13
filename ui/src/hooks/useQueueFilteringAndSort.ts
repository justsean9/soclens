import { useMemo } from "react";
import {
  DEFAULT_QUEUE_PRESETS,
  isAlertClosed,
  resolveProviderDescriptor,
} from "../lib/alertProviders";
import type { AlertQueueItem, ProviderDescriptor, QueuePreset, QueueUiPrefs } from "../types";
import type { DynamicSourcePill } from "../views/queue/QueueHeaderBar";
import type { QueueSortKey } from "../views/queue/QueueTable";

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
}: UseQueueFilteringAndSortOptions) {
  // Pre-parse occurred_at timestamps once per items update instead of inside .filter/.sort
  const occurredTsMap = useMemo(() => {
    const map = new Map<string, number>();
    for (const item of items) {
      map.set(item.id, Date.parse(item.occurred_at));
    }
    return map;
  }, [items]);

  const dynamicSources = useMemo<DynamicSourcePill[]>(() => {
    const counts = new Map<string, number>();
    for (const item of items) counts.set(item.source, (counts.get(item.source) ?? 0) + 1);
    const seen = new Set<string>();
    const out: DynamicSourcePill[] = [];
    for (const p of providers) {
      const count = counts.get(p.id) ?? 0;
      if (p.id === "demo" && count === 0) continue;
      if (!p.configured && count === 0) continue;
      seen.add(p.id);
      out.push({ id: p.id, label: p.display_name, shortBadge: p.short_badge, count, enabled: !disabledSources.has(p.id) });
    }
    for (const [src, count] of counts.entries()) {
      if (seen.has(src)) continue;
      const p = resolveProviderDescriptor(src, providers);
      out.push({ id: src, label: p.display_name, shortBadge: p.short_badge, count, enabled: !disabledSources.has(src) });
    }
    return out;
  }, [items, providers, disabledSources]);

  const allPresets = useMemo(
    () =>
      [...DEFAULT_QUEUE_PRESETS, ...(prefs.customPresets ?? [])].map((p) => ({
        ...p,
        count: items.filter((item) => matchesPreset(item, p, currentAnalystId, resolveProv)).length,
      })),
    [items, prefs.customPresets, currentAnalystId, resolveProv],
  );

  const distinctTenants = useMemo(
    () => Array.from(new Set(items.map((i) => i.tenant_id).filter(Boolean))).sort((a, b) => a.localeCompare(b)),
    [items],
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
      const closed = isAlertClosed(item, resolveProv(item.source));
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
      if (search.trim()) {
        const q = search.toLowerCase();
        return (
          item.title.toLowerCase().includes(q) ||
          item.external_id.toLowerCase().includes(q) ||
          item.tenant_id.toLowerCase().includes(q) ||
          item.assignee.toLowerCase().includes(q) ||
          item.summary.toLowerCase().includes(q) ||
          (item.evidence?.email?.sender_email?.toLowerCase().includes(q) ?? false) ||
          item.entities.some((e) => e.toLowerCase().includes(q))
        );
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
              ? a.source.localeCompare(b.source)
              : sortKey === "tenant"
                ? a.tenant_id.localeCompare(b.tenant_id)
                : a.title.localeCompare(b.title);
      return sortDir === "asc" ? cmp : -cmp;
    });
    return list;
  }, [
    items, occurredTsMap, activePresetId, allPresets, currentAnalystId, resolveProv, disabledSources,
    tenantFilter, severity, lifecycle, verdictFilter, timeframe, customFrom, customTo, search, sortKey, sortDir,
  ]);

  return { dynamicSources, allPresets, distinctTenants, filtered };
}
