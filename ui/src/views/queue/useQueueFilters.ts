import { useCallback, useEffect, useMemo, useState } from "react";
import {
  DEFAULT_QUEUE_PRESETS,
  isAlertClosed,
  resolveProviderDescriptor,
} from "../../lib/alertProviders";
import { getEphemeralUiState, updateEphemeralUiState } from "../../lib/workspaceUiState";
import type {
  AlertQueueItem,
  ProviderDescriptor,
  QueuePreset,
  QueueUiPrefs,
} from "../../types";
import type { DynamicSourcePill } from "./QueueHeaderBar";
import type { QueueSortKey } from "./QueueTable";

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

function matchesPreset(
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

export interface SavedQueueFilterDefaults {
  activePresetId: string;
  disabledSources: string[];
  timeframe: string;
  customFrom: string;
  customTo: string;
  tenantFilter: string;
  severity: string;
  lifecycle: string;
  verdictFilter: string;
  sortKey: QueueSortKey;
  sortDir: "asc" | "desc";
}

interface UseQueueFiltersParams {
  items: AlertQueueItem[];
  providers: ProviderDescriptor[];
  prefs: QueueUiPrefs;
  currentAnalystId: string;
  savedDefaults: SavedQueueFilterDefaults;
}

export function useQueueFilters({
  items,
  providers,
  prefs,
  currentAnalystId,
  savedDefaults,
}: UseQueueFiltersParams) {
  const [activePresetId, setActivePresetId] = useState(() => savedDefaults.activePresetId);
  const [disabledSources, setDisabledSources] = useState<Set<string>>(
    () => new Set(savedDefaults.disabledSources),
  );
  const [timeframe, setTimeframe] = useState(() => savedDefaults.timeframe);
  const [customFrom, setCustomFrom] = useState(() => savedDefaults.customFrom);
  const [customTo, setCustomTo] = useState(() => savedDefaults.customTo);
  const [search, setSearch] = useState(() => getEphemeralUiState().queueSearch);
  const [tenantFilter, setTenantFilter] = useState(() => savedDefaults.tenantFilter);
  const [severity, setSeverity] = useState(() => savedDefaults.severity);
  const [lifecycle, setLifecycle] = useState(() => savedDefaults.lifecycle);
  const [verdictFilter, setVerdictFilter] = useState(() => savedDefaults.verdictFilter);
  const [sortKey, setSortKey] = useState<QueueSortKey>(() => savedDefaults.sortKey);
  const [sortDir, setSortDir] = useState<"asc" | "desc">(() => savedDefaults.sortDir);
  const [checkedIds, setCheckedIds] = useState<Set<string>>(
    () => new Set(getEphemeralUiState().queueCheckedIds),
  );

  useEffect(() => {
    updateEphemeralUiState({ queueSearch: search, queueCheckedIds: Array.from(checkedIds) });
  }, [search, checkedIds]);

  const resolveProv = useCallback(
    (src: string) => resolveProviderDescriptor(src, providers),
    [providers],
  );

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
      out.push({
        id: p.id,
        label: p.display_name,
        shortBadge: p.short_badge,
        count,
        enabled: !disabledSources.has(p.id),
      });
    }
    for (const [src, count] of counts.entries()) {
      if (seen.has(src)) continue;
      const p = resolveProviderDescriptor(src, providers);
      out.push({
        id: src,
        label: p.display_name,
        shortBadge: p.short_badge,
        count,
        enabled: !disabledSources.has(src),
      });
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
    () =>
      Array.from(new Set(items.map((i) => i.tenant_id).filter(Boolean))).sort((a, b) =>
        a.localeCompare(b),
      ),
    [items],
  );

  const filtered = useMemo(() => {
    const now = Date.now();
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
        const eff = (
          item.ai_triage?.status === "ready"
            ? item.ai_triage.verdict
            : item.disposition || "undetermined"
        ).toLowerCase();
        if (verdictFilter === "undetermined" && eff !== "undetermined" && eff !== "") return false;
        if (verdictFilter === "true_positive" && eff !== "true_positive" && eff !== "threat")
          return false;
        if (verdictFilter === "false_positive" && eff !== "false_positive" && eff !== "clean")
          return false;
        if (verdictFilter === "benign_positive" && eff !== "benign_positive" && eff !== "spam")
          return false;
        if (verdictFilter === "suspicious" && eff !== "suspicious") return false;
      }
      if (timeframe !== "any") {
        const ts = Date.parse(item.occurred_at);
        if (Number.isFinite(ts)) {
          if (timeframe === "custom") {
            if (customFrom && ts < Date.parse(customFrom)) return false;
            if (customTo && ts > Date.parse(customTo) + 86_400_000) return false;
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
          ? (Date.parse(a.occurred_at) || 0) - (Date.parse(b.occurred_at) || 0)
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
    items,
    activePresetId,
    allPresets,
    currentAnalystId,
    resolveProv,
    disabledSources,
    tenantFilter,
    severity,
    lifecycle,
    verdictFilter,
    timeframe,
    customFrom,
    customTo,
    search,
    sortKey,
    sortDir,
  ]);

  const checkedAlerts = useMemo(
    () => items.filter((i) => checkedIds.has(i.id)),
    [items, checkedIds],
  );

  const toggleChecked = useCallback((id: string) => {
    setCheckedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }, []);

  const handleResetFilters = useCallback(() => {
    setActivePresetId("");
    setDisabledSources(new Set());
    setSearch("");
    setTenantFilter("__all__");
    setSeverity("ALL");
    setLifecycle("ALL");
    setVerdictFilter("__all__");
    setTimeframe("any");
  }, []);

  return {
    activePresetId,
    setActivePresetId,
    disabledSources,
    setDisabledSources,
    timeframe,
    setTimeframe,
    customFrom,
    setCustomFrom,
    customTo,
    setCustomTo,
    search,
    setSearch,
    tenantFilter,
    setTenantFilter,
    severity,
    setSeverity,
    lifecycle,
    setLifecycle,
    verdictFilter,
    setVerdictFilter,
    sortKey,
    setSortKey,
    sortDir,
    setSortDir,
    checkedIds,
    setCheckedIds,
    resolveProv,
    dynamicSources,
    allPresets,
    distinctTenants,
    filtered,
    checkedAlerts,
    toggleChecked,
    handleResetFilters,
  };
}
