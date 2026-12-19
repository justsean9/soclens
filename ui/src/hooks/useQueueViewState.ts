import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import { getEphemeralUiState, loadWorkspaceUiState, saveWorkspaceUiStatePatch, updateEphemeralUiState } from "../lib/workspaceUiState";
import type { QueueCopilotMode, QueueGroupBy, QueueUiPrefs, QueueViewMode } from "../types";
import type { InspectorTab } from "../views/queue/QueueInspectorSheet";
import type { QueueSortKey } from "../views/queue/QueueTable";

export function useQueueViewState() {
  const savedQueueRef = useRef(loadWorkspaceUiState().queue);
  const [activePresetId, setActivePresetId] = useState(() => savedQueueRef.current.activePresetId || "all_open");
  const [disabledSources, setDisabledSources] = useState<Set<string>>(() => new Set(savedQueueRef.current.disabledSources));
  const [timeframe, setTimeframe] = useState(() => savedQueueRef.current.timeframe);
  const [customFrom, setCustomFrom] = useState(() => savedQueueRef.current.customFrom);
  const [customTo, setCustomTo] = useState(() => savedQueueRef.current.customTo);
  const [search, setSearch] = useState(() => getEphemeralUiState().queueSearch);
  const [tenantFilter, setTenantFilter] = useState(() => savedQueueRef.current.tenantFilter);
  const [severity, setSeverity] = useState(() => savedQueueRef.current.severity);
  const [lifecycle, setLifecycle] = useState(() => savedQueueRef.current.lifecycle);
  const [verdictFilter, setVerdictFilter] = useState(() => savedQueueRef.current.verdictFilter);
  const [sortKey, setSortKey] = useState<QueueSortKey>(() => savedQueueRef.current.sortKey);
  const [sortDir, setSortDir] = useState<"asc" | "desc">(() => savedQueueRef.current.sortDir);
  const [viewMode, setViewMode] = useState<QueueViewMode>(() => savedQueueRef.current.viewMode);
  const [groupBy, setGroupBy] = useState<QueueGroupBy>(() => savedQueueRef.current.groupBy);
  const [showSparkline, setShowSparkline] = useState<boolean>(() => savedQueueRef.current.showVolumeSparkline);
  const [selectedHourStartMs, setSelectedHourStartMs] = useState<number | null>(null);
  const [clusterBannerDismissed, setClusterBannerDismissed] = useState(false);
  const [checkedIds, setCheckedIds] = useState<Set<string>>(() => new Set(getEphemeralUiState().queueCheckedIds));
  const [collapsedGroups, setCollapsedGroups] = useState<Set<string>>(() => new Set());
  const [dockTab, setDockTab] = useState<InspectorTab>(() => savedQueueRef.current.dockTab);
  const [inspectorExpanded, setInspectorExpanded] = useState(() => savedQueueRef.current.inspectorExpanded);
  const [pinnedTarget, setPinnedTarget] = useState<{ alertId: string | null; threadId: string }>({
    alertId: savedQueueRef.current.pinnedAlertId,
    threadId: savedQueueRef.current.pinnedThreadId,
  });
  const [containerWidth, setContainerWidth] = useState(0);
  const [draggingSplit, setDraggingSplit] = useState(false);
  const [sidebarSlot, setSidebarSlot] = useState<HTMLElement | null>(() => (typeof document !== "undefined" ? document.getElementById("sidebar-view-slot") : null));
  const [topbarSlot, setTopbarSlot] = useState<HTMLElement | null>(() => (typeof document !== "undefined" ? document.getElementById("topbar-view-slot") : null));
  const workbenchRef = useRef<HTMLDivElement | null>(null);
  const splitCleanupRef = useRef<(() => void) | null>(null);

  useLayoutEffect(() => {
    setSidebarSlot(document.getElementById("sidebar-view-slot"));
    setTopbarSlot(document.getElementById("topbar-view-slot"));
  }, []);

  useEffect(() => () => { splitCleanupRef.current?.(); splitCleanupRef.current = null; }, []);

  useEffect(() => {
    const el = workbenchRef.current;
    if (!el || typeof ResizeObserver === "undefined") return;
    const ro = new ResizeObserver((entries) => { const w = entries[0]?.contentRect?.width ?? 0; if (w > 0) setContainerWidth(w); });
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  const startSplitResize = useCallback((
    e: React.PointerEvent<HTMLDivElement>,
    effectiveCopilotOpen: boolean,
    effectiveCopilotMode: QueueCopilotMode,
    copilotDockWidth: number,
    updatePrefs: (patch: Partial<QueueUiPrefs>) => void,
  ) => {
    e.preventDefault(); splitCleanupRef.current?.(); setDraggingSplit(true);
    const totalW = workbenchRef.current?.getBoundingClientRect().width || window.innerWidth;
    const dockedPx = effectiveCopilotOpen && effectiveCopilotMode === "docked" && dockTab !== "chat" ? copilotDockWidth : 0;
    const availW = Math.max(760, totalW - dockedPx);
    const onMove = (ev: PointerEvent) => {
      const rect = workbenchRef.current?.getBoundingClientRect();
      if (rect) updatePrefs({ inspectorWidthPct: Math.round((Math.max(440, Math.min(availW - 300, rect.right - dockedPx - ev.clientX)) / availW) * 100) });
    };
    const cleanupSplit = () => {
      setDraggingSplit(false); window.removeEventListener("pointermove", onMove);
      window.removeEventListener("pointerup", cleanupSplit); window.removeEventListener("pointercancel", cleanupSplit); splitCleanupRef.current = null;
    };
    window.addEventListener("pointermove", onMove); window.addEventListener("pointerup", cleanupSplit); window.addEventListener("pointercancel", cleanupSplit);
    splitCleanupRef.current = cleanupSplit;
  }, [dockTab]);

  const mountedRef = useRef(false);
  useEffect(() => {
    if (!mountedRef.current) { mountedRef.current = true; return; }
    saveWorkspaceUiStatePatch("queue", {
      activePresetId, disabledSources: Array.from(disabledSources), timeframe, customFrom, customTo,
      tenantFilter, severity, lifecycle, verdictFilter, sortKey, sortDir, viewMode, groupBy,
      showVolumeSparkline: showSparkline, dockTab, inspectorExpanded,
      pinnedAlertId: pinnedTarget.alertId, pinnedThreadId: pinnedTarget.threadId,
    });
  }, [
    activePresetId, disabledSources, timeframe, customFrom, customTo, tenantFilter, severity,
    lifecycle, verdictFilter, sortKey, sortDir, viewMode, groupBy, showSparkline,
    dockTab, inspectorExpanded, pinnedTarget.alertId, pinnedTarget.threadId,
  ]);

  useEffect(() => {
    setCollapsedGroups(new Set());
  }, [groupBy]);

  const toggleGroupCollapsed = useCallback((key: string) => {
    setCollapsedGroups((prev) => {
      const next = new Set(prev);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });
  }, []);

  const expandAllGroups = useCallback(() => setCollapsedGroups(new Set()), []);
  const collapseAllGroups = useCallback((keys: readonly string[]) => setCollapsedGroups(new Set(keys)), []);

  useEffect(() => {
    updateEphemeralUiState({ queueSearch: search, queueCheckedIds: Array.from(checkedIds) });
  }, [search, checkedIds]);

  return {
    savedQueueRef,
    activePresetId, setActivePresetId, disabledSources, setDisabledSources,
    timeframe, setTimeframe, customFrom, setCustomFrom, customTo, setCustomTo,
    search, setSearch, tenantFilter, setTenantFilter, severity, setSeverity,
    lifecycle, setLifecycle, verdictFilter, setVerdictFilter, sortKey, setSortKey,
    sortDir, setSortDir, viewMode, setViewMode, groupBy, setGroupBy,
    collapsedGroups, toggleGroupCollapsed, expandAllGroups, collapseAllGroups,
    showSparkline, setShowSparkline, selectedHourStartMs, setSelectedHourStartMs,
    clusterBannerDismissed, setClusterBannerDismissed, checkedIds, setCheckedIds,
    dockTab, setDockTab, inspectorExpanded, setInspectorExpanded, setPinnedTarget,
    containerWidth, draggingSplit, sidebarSlot, topbarSlot, workbenchRef, startSplitResize,
  };
}
