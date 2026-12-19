import { useCallback, useMemo } from "react";
import { isAlertClosed, resolveProviderDescriptor } from "../lib/alertProviders";
import {
  buildQueueGroups,
  filterQueueGroupsToAlerts,
  formatVerdictSummary,
  pickPreferredTenantLabel,
  type AlertCluster,
  type QueueAlertGroup,
} from "../lib/queueGrouping";
import { buildQueueAutocomplete, getQueryTokenValues, setQueryToken } from "../lib/queueQueryParser";
import type { AlertQueueItem, DiscoveredTenant, ProviderDescriptor, QueueGroupBy, QueuePreset } from "../types";
import type { QueueSidebarBucketItem, QueueSidebarTenantItem } from "../views/queue/AppSidebarQueueTree";
import type { QueueCardClusterInfo, QueueCardGroup } from "../views/queue/QueueCardList";

const DERIVED_COLLATOR = new Intl.Collator(undefined, { numeric: true, sensitivity: "base" });

export function useQueueViewDerived({
  search,
  setSearch,
  items,
  providers,
  allPresets,
  siteByAlertId,
  clusterByAlertId,
  groups,
  selectedAlert,
  displayAlerts,
  groupBy,
  sitePrefixByAlertId,
  resolveProv,
  discoveredTenants,
}: {
  search: string;
  setSearch: (q: string) => void;
  items: AlertQueueItem[];
  providers: ProviderDescriptor[];
  allPresets: Array<QueuePreset & { count: number }>;
  siteByAlertId: Map<string, string>;
  clusterByAlertId: ReadonlyMap<string, AlertCluster>;
  groups: QueueAlertGroup[];
  selectedAlert: AlertQueueItem | null;
  displayAlerts: AlertQueueItem[];
  groupBy?: QueueGroupBy;
  sitePrefixByAlertId?: ReadonlyMap<string, string>;
  resolveProv?: (src: string) => ProviderDescriptor;
  discoveredTenants?: readonly DiscoveredTenant[];
}) {
  const effectiveResolveProv = useMemo(
    () => resolveProv ?? ((src: string) => resolveProviderDescriptor(src, providers)),
    [resolveProv, providers],
  );

  const selectedSeverities = useMemo(() => getQueryTokenValues(search, "sev"), [search]);
  const selectedVerdicts = useMemo(() => getQueryTokenValues(search, "verdict"), [search]);
  const selectedSites = useMemo(() => getQueryTokenValues(search, "site"), [search]);
  const selectedTenants = useMemo(() => getQueryTokenValues(search, "tenant"), [search]);
  const availableSites = useMemo(
    () => Array.from(new Set(siteByAlertId.values())).sort((a, b) => DERIVED_COLLATOR.compare(a, b)),
    [siteByAlertId],
  );

  const { availableTenants, sidebarTenants } = useMemo(() => {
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
      const open = !isAlertClosed(item, effectiveResolveProv(item.source));
      const prev = byNorm.get(norm);
      if (prev) {
        prev.label = pickPreferredTenantLabel(prev.label, clean);
        if (open) prev.count += 1;
      } else {
        byNorm.set(norm, { label: clean, count: open ? 1 : 0, source: item.source });
      }
    }
    const sorted = Array.from(byNorm.values()).sort((a, b) => DERIVED_COLLATOR.compare(a.label, b.label));
    return {
      availableTenants: sorted.map((t) => t.label),
      sidebarTenants: sorted.map<QueueSidebarTenantItem>((t) => ({
        id: t.label,
        label: t.label,
        count: t.count,
        source: t.source,
      })),
    };
  }, [items, discoveredTenants, effectiveResolveProv]);

  const toggleQueryFacet = useCallback(
    (key: string, current: string[], val: string) => {
      setSearch(setQueryToken(search, key, current.includes(val) ? current.filter((x) => x !== val) : [...current, val]));
    },
    [search, setSearch],
  );

  const suggestions = useMemo(
    () =>
      buildQueueAutocomplete(search, search.length, items, siteByAlertId, providers, availableTenants).map((s) => ({
        token: s.insertText,
        label: s.label,
        hint: s.description,
        count: s.count,
      })),
    [search, items, siteByAlertId, providers, availableTenants],
  );

  const sidebarQueues = useMemo<QueueSidebarBucketItem[]>(
    () =>
      allPresets
        .filter((p) => p.builtin !== false && !p.aiBucket)
        .map((p) => ({
          id: p.id,
          label: p.label,
          count: p.count,
          tone: p.id === "high_critical" ? "danger" : p.id === "sla_at_risk" ? "warn" : "default",
        })),
    [allPresets],
  );

  const sidebarAiBuckets = useMemo<QueueSidebarBucketItem[]>(
    () =>
      allPresets
        .filter((p) => Boolean(p.aiBucket))
        .map((p) => ({
          id: p.id,
          label: p.label,
          count: p.count,
          tone: p.aiBucket === "safe_close" ? "ok" : p.aiBucket === "threats" ? "danger" : "warn",
        })),
    [allPresets],
  );

  const sidebarSavedViews = useMemo(
    () =>
      allPresets
        .filter((p) => p.builtin === false)
        .map((p) => ({ id: p.id, label: p.label, count: p.count, builtin: false })),
    [allPresets],
  );

  const displayGroups = useMemo<QueueAlertGroup[]>(() => {
    if (groupBy !== undefined) {
      if (groupBy === "none") return [];
      return buildQueueGroups(displayAlerts, groupBy, {
        siteByAlertId,
        sitePrefixByAlertId,
        clusterByAlertId,
        resolveProv: effectiveResolveProv,
        discoveredTenants,
      });
    }
    return filterQueueGroupsToAlerts(groups, displayAlerts, effectiveResolveProv);
  }, [
    groupBy,
    displayAlerts,
    siteByAlertId,
    sitePrefixByAlertId,
    clusterByAlertId,
    effectiveResolveProv,
    discoveredTenants,
    groups,
  ]);

  const cardGroups = useMemo<QueueCardGroup[]>(
    () =>
      displayGroups.map((g) => ({
        key: g.key,
        label: g.label,
        reasonBadge: g.cluster?.reason,
        items: g.alerts,
        singleTenant: g.singleTenant.ok,
        fpReadyIds: g.fpReviewAlertIds,
        worstSeverity: g.worstSeverity,
        verdictSummary: g.verdictSummary || formatVerdictSummary(g.verdictCounts),
      })),
    [displayGroups],
  );

  const cardClustersByAlertId = useMemo<ReadonlyMap<string, QueueCardClusterInfo>>(() => {
    const map = new Map<string, QueueCardClusterInfo>();
    for (const [id, c] of clusterByAlertId.entries()) {
      map.set(id, { clusterId: c.id, label: c.label, reason: c.reason, relatedAlerts: c.alerts });
    }
    return map;
  }, [clusterByAlertId]);

  const selectedIndex = selectedAlert ? displayAlerts.findIndex((a) => a.id === selectedAlert.id) : -1;
  const selectedClusterPeers = useMemo(() => {
    if (!selectedAlert) return [];
    const c = clusterByAlertId.get(selectedAlert.id);
    return c ? c.alerts.filter((a) => a.id !== selectedAlert.id) : [];
  }, [selectedAlert, clusterByAlertId]);

  return {
    selectedSeverities,
    selectedVerdicts,
    selectedSites,
    selectedTenants,
    availableSites,
    availableTenants,
    sidebarTenants,
    toggleQueryFacet,
    suggestions,
    sidebarQueues,
    sidebarAiBuckets,
    sidebarSavedViews,
    displayGroups,
    cardGroups,
    cardClustersByAlertId,
    selectedIndex,
    selectedClusterPeers,
  };
}
