import { useCallback, useMemo } from "react";
import type { AlertCluster, QueueAlertGroup } from "../lib/queueGrouping";
import { buildQueueAutocomplete, getQueryTokenValues, setQueryToken } from "../lib/queueQueryParser";
import type { AlertQueueItem, ProviderDescriptor, QueuePreset } from "../types";
import type { QueueSidebarBucketItem } from "../views/queue/AppSidebarQueueTree";
import type { QueueCardClusterInfo, QueueCardGroup } from "../views/queue/QueueCardList";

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
}) {
  const selectedSeverities = useMemo(() => getQueryTokenValues(search, "sev"), [search]);
  const selectedVerdicts = useMemo(() => getQueryTokenValues(search, "verdict"), [search]);
  const selectedSites = useMemo(() => getQueryTokenValues(search, "site"), [search]);
  const availableSites = useMemo(() => Array.from(new Set(siteByAlertId.values())).sort(), [siteByAlertId]);

  const toggleQueryFacet = useCallback((key: string, current: string[], val: string) => {
    setSearch(setQueryToken(search, key, current.includes(val) ? current.filter((x) => x !== val) : [...current, val]));
  }, [search, setSearch]);

  const suggestions = useMemo(
    () => buildQueueAutocomplete(search, search.length, items, siteByAlertId, providers).map((s) => ({
      token: s.insertText, label: s.label, hint: s.description, count: s.count,
    })),
    [search, items, siteByAlertId, providers],
  );

  const sidebarQueues = useMemo<QueueSidebarBucketItem[]>(
    () => allPresets.filter((p) => p.builtin !== false && !p.aiBucket).map((p) => ({
      id: p.id, label: p.label, count: p.count,
      tone: p.id === "high_critical" ? "danger" : p.id === "sla_at_risk" ? "warn" : "default",
    })),
    [allPresets],
  );

  const sidebarAiBuckets = useMemo<QueueSidebarBucketItem[]>(
    () => allPresets.filter((p) => Boolean(p.aiBucket)).map((p) => ({
      id: p.id, label: p.label, count: p.count,
      tone: p.aiBucket === "safe_close" ? "ok" : p.aiBucket === "threats" ? "danger" : "warn",
    })),
    [allPresets],
  );

  const sidebarSavedViews = useMemo(
    () => allPresets.filter((p) => p.builtin === false).map((p) => ({ id: p.id, label: p.label, count: p.count, builtin: false })),
    [allPresets],
  );

  const cardGroups = useMemo<QueueCardGroup[]>(
    () => groups.map((g) => ({
      key: g.key, label: g.label, reasonBadge: g.cluster?.reason, items: g.alerts,
      singleTenant: g.singleTenant.ok, fpReadyIds: g.fpReviewAlertIds, worstSeverity: g.worstSeverity,
    })),
    [groups],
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
    selectedSeverities, selectedVerdicts, selectedSites, availableSites,
    toggleQueryFacet, suggestions, sidebarQueues, sidebarAiBuckets, sidebarSavedViews,
    cardGroups, cardClustersByAlertId, selectedIndex, selectedClusterPeers,
  };
}
