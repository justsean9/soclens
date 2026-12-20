import { useDeferredValue, useEffect, useLayoutEffect, useMemo, useOptimistic, useRef, useState, useTransition } from "react";
import { createPortal } from "react-dom";
import {
  ChevronDown,
  Download,
  MoreHorizontal,
  Network,
  Plus,
  RefreshCw,
  RotateCcw,
  SlidersHorizontal,
  Sparkles,
} from "lucide-react";
import { Badge } from "../components/ui/badge";
import { Button } from "../components/ui/button";
import { Card } from "../components/ui/card";
import { Input } from "../components/ui/input";
import { Tabs, TabsContent } from "../components/ui/tabs";
import { VirtualList } from "../components/ui/VirtualList";
import { cn } from "../lib/utils";
import { soclensApi } from "../ipc/client";
import {
  getEphemeralUiState,
  loadWorkspaceUiState,
  saveWorkspaceUiStatePatch,
  updateEphemeralUiState,
} from "../lib/workspaceUiState";
import type {
  DiscoveredTenant,
  EntityMappingSuggestion,
  KnowledgeConsolidationReport,
  KnowledgeViewProps,
  SocEntity,
  SocLearningEntry,
  StaticContextEntry,
} from "../types";
import { EntityMapTab } from "./knowledge/EntityMapTab";
import { KnowledgeDetailDrawer, type KnowledgeDetailItem } from "./knowledge/KnowledgeDetailDrawer";
import { KnowledgeInspector } from "./knowledge/KnowledgeInspector";
import { KnowledgeSidebarSlot, type KnowledgeTenantSection } from "./knowledge/KnowledgeSidebarSlot";
import { KnowledgeTenantHeader } from "./knowledge/KnowledgeTenantHeader";
import { LearningPolicyDrawer } from "./knowledge/LearningPolicyDrawer";
import { SplunkTelemetryTab, type SplunkTelemetryAdapter } from "./knowledge/SplunkTelemetryTab";
import { StaticContextTab } from "./knowledge/StaticContextTab";
import { TeachLessonModal } from "./knowledge/TeachLessonModal";
import { TenantOverviewTab } from "./knowledge/TenantOverviewTab";
import {
  computePerTenantPrefixChars,
  formatCategoryLabel,
  formatEntryCount,
  formatSourceLabel,
} from "./knowledge/knowledgeUtils";

type KbTab = "telemetry" | "static" | "library" | "entities" | "tenants";

export type KnowledgeViewExtendedProps = KnowledgeViewProps & {
  telemetryAdapter?: SplunkTelemetryAdapter;
  pinnedTenants?: string[];
  onPinnedTenantsChange?: (tenantIds: string[]) => void;
};

export function KnowledgeView({
  policy,
  discoveredTenants: initialDiscoveredTenants = [],
  isAdmin = false,
  timezone,
  onUpdatePolicy,
  onRefreshBootstrap,
  onStatus,
  onOpenView,
  onOpenAlert,
  onPivotToOsint,
  onUseInThreatHunt,
  telemetryAdapter,
  pinnedTenants,
  onPinnedTenantsChange,
}: KnowledgeViewExtendedProps) {
  const savedKbRef = useRef(loadWorkspaceUiState().knowledge);
  const [activeTab, setActiveTab] = useState<KbTab>(() => savedKbRef.current.activeTab);
  const [globalRefActive, setGlobalRefActive] = useState(false);
  const [drawerItem, setDrawerItem] = useState<KnowledgeDetailItem | null>(null);
  const [silentByTenant, setSilentByTenant] = useState<Record<string, number>>({});
  const [localPinnedTenants, setLocalPinnedTenants] = useState<string[]>([]);
  const [sidebarSlotHost, setSidebarSlotHost] = useState<HTMLElement | null>(() =>
    typeof document !== "undefined" ? document.getElementById("sidebar-view-slot") : null,
  );
  const [topbarSlotHost, setTopbarSlotHost] = useState<HTMLElement | null>(() =>
    typeof document !== "undefined" ? document.getElementById("topbar-view-slot") : null,
  );
  useLayoutEffect(() => {
    if (typeof document !== "undefined") {
      setSidebarSlotHost(document.getElementById("sidebar-view-slot"));
      setTopbarSlotHost(document.getElementById("topbar-view-slot"));
    }
  }, []);
  const [entries, setEntries] = useState<SocLearningEntry[]>([]);
  const [staticEntries, setStaticEntries] = useState<StaticContextEntry[]>([]);
  const [suggestions, setSuggestions] = useState<EntityMappingSuggestion[]>([]);
  const [entities, setEntities] = useState<SocEntity[]>([]);
  const [discoveredTenants, setDiscoveredTenants] = useState<DiscoveredTenant[]>(
    initialDiscoveredTenants,
  );
  const [loading, setLoading] = useState(true);
  const [consolidating, startConsolidateTransition] = useTransition();
  const [rebuildingMap, startRebuildTransition] = useTransition();
  const [consolidationBanner, setConsolidationBanner] =
    useState<KnowledgeConsolidationReport | null>(null);
  const [loadError, setLoadError] = useState("");
  const [statusChip, setStatusChip] = useState<"all" | "pending" | "approved" | "rejected">(() => savedKbRef.current.statusChip);
  const [tenantFilter, setTenantFilter] = useState(() => savedKbRef.current.tenantFilter);
  const [categoryFilter, setCategoryFilter] = useState(() => savedKbRef.current.categoryFilter);
  const [sourceFilter, setSourceFilter] = useState(() => savedKbRef.current.sourceFilter);
  const [searchQuery, setSearchQuery] = useState(() => getEphemeralUiState().knowledgeSearch);
  const [selectedId, setSelectedId] = useState(() => savedKbRef.current.selectedId);
  const [selectedEntityId, setSelectedEntityId] = useState(() => savedKbRef.current.selectedEntityId);
  const kbMountedRef = useRef(false);

  useEffect(() => {
    if (!kbMountedRef.current) {
      kbMountedRef.current = true;
      return;
    }
    const persistTab = activeTab === "telemetry" ? "tenants" : activeTab;
    saveWorkspaceUiStatePatch("knowledge", {
      activeTab: persistTab,
      statusChip,
      tenantFilter,
      categoryFilter,
      sourceFilter,
      selectedId,
      selectedEntityId,
    });
  }, [activeTab, statusChip, tenantFilter, categoryFilter, sourceFilter, selectedId, selectedEntityId]);

  useEffect(() => {
    updateEphemeralUiState({ knowledgeSearch: searchQuery });
  }, [searchQuery]);
  const [policyDrawerOpen, setPolicyDrawerOpen] = useState(false);
  const [utilityMenuOpen, setUtilityMenuOpen] = useState(false);
  const utilityMenuRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (!utilityMenuOpen) return;
    function handleOutside(e: MouseEvent) {
      if (utilityMenuRef.current && !utilityMenuRef.current.contains(e.target as Node)) {
        setUtilityMenuOpen(false);
      }
    }
    function handleEsc(e: KeyboardEvent) {
      if (e.key === "Escape") setUtilityMenuOpen(false);
    }
    document.addEventListener("mousedown", handleOutside);
    document.addEventListener("keydown", handleEsc);
    return () => {
      document.removeEventListener("mousedown", handleOutside);
      document.removeEventListener("keydown", handleEsc);
    };
  }, [utilityMenuOpen]);
  const [teachOpen, setTeachOpen] = useState(false);
  const [teachPrefill, setTeachPrefill] = useState<{
    tenant?: string;
    category?: string;
    title?: string;
    lesson?: string;
  }>({});
  const [batchApproving, startBatchApproveTransition] = useTransition();
  const [, startReviewTransition] = useTransition();
  const [optimisticEntries, applyOptimisticEntry] = useOptimistic(
    entries,
    (
      state: SocLearningEntry[],
      action:
        | { type: "review"; id: string; status: "approved" | "rejected" }
        | { type: "delete"; id: string },
    ) => {
      if (action.type === "delete") {
        return state.filter((e) => e.id !== action.id);
      }
      return state.map((e) => (e.id === action.id ? { ...e, status: action.status } : e));
    },
  );

  useEffect(() => {
    if (initialDiscoveredTenants.length > 0) {
      setDiscoveredTenants(initialDiscoveredTenants);
    }
  }, [initialDiscoveredTenants]);

  const refreshSeqRef = useRef(0);
  const mountedRef = useRef(true);
  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  async function refresh() {
    const seq = ++refreshSeqRef.current;
    setLoading(true);
    setLoadError("");
    try {
      const [itemsRes, tenantsRes, entitiesRes, scRes, sugRes] = await Promise.allSettled([
        soclensApi.listKnowledge(undefined, undefined),
        soclensApi.listDiscoveredTenants(),
        soclensApi.listKnowledgeEntities(undefined, undefined, undefined, 250),
        soclensApi.listStaticContext({ limit: 300 }),
        soclensApi.listEntitySuggestions({ status: "open", limit: 200 }),
      ]);
      if (!mountedRef.current || seq !== refreshSeqRef.current) return;
      const errs: string[] = [];
      if (itemsRes.status === "fulfilled") {
        setEntries(Array.isArray(itemsRes.value) ? itemsRes.value : []);
      } else {
        errs.push(String(itemsRes.reason));
      }
      if (tenantsRes.status === "fulfilled") {
        if (Array.isArray(tenantsRes.value)) setDiscoveredTenants(tenantsRes.value);
      } else {
        errs.push(String(tenantsRes.reason));
      }
      if (entitiesRes.status === "fulfilled") {
        setEntities(Array.isArray(entitiesRes.value) ? entitiesRes.value : []);
      } else {
        errs.push(String(entitiesRes.reason));
      }
      if (scRes.status === "fulfilled") {
        setStaticEntries(Array.isArray(scRes.value) ? scRes.value : []);
      } else {
        errs.push(String(scRes.reason));
      }
      if (sugRes.status === "fulfilled") {
        setSuggestions(Array.isArray(sugRes.value) ? sugRes.value : []);
      } else {
        errs.push(String(sugRes.reason));
      }
      if (errs.length > 0) {
        const msg = errs[0];
        setLoadError(msg);
        onStatus(`Failed to load knowledge: ${msg}`);
      }
    } catch (err) {
      if (!mountedRef.current || seq !== refreshSeqRef.current) return;
      const msg = String(err);
      setLoadError(msg);
      onStatus(`Failed to load knowledge: ${msg}`);
    } finally {
      if (mountedRef.current && seq === refreshSeqRef.current) {
        setLoading(false);
      }
    }
  }

  useEffect(() => {
    void refresh();
  }, []);

  function handleConsolidateNoise() {
    startConsolidateTransition(async () => {
      try {
        const report = await soclensApi.consolidateKnowledgeBase();
        setConsolidationBanner(report);
        await refresh();
        await onRefreshBootstrap();
        onStatus(
          `Cleaned ${report.noise_pruned} noisy item(s) and merged ${report.duplicates_merged} duplicate(s).`,
        );
      } catch (err) {
        onStatus(`Knowledge consolidation failed: ${String(err)}`);
      }
    });
  }

  function handleRebuildEntityMap() {
    startRebuildTransition(async () => {
      try {
        const rep = await soclensApi.rebuildKnowledgeEntityMap();
        await refresh();
        onStatus(
          `Rebuilt entity map: ${rep.entities_upserted} entities and ${rep.edges_upserted} relationships from ${rep.alerts_scanned} alerts & ${rep.learnings_scanned} rules.`,
        );
      } catch (err) {
        onStatus(`Rebuild entity map failed: ${String(err)}`);
      }
    });
  }

  function handleReview(id: string, status: "approved" | "rejected"): Promise<void> {
    return new Promise((resolve) => {
      startReviewTransition(async () => {
        applyOptimisticEntry({ type: "review", id, status });
        try {
          await soclensApi.reviewKnowledgeItem(id, status);
          await refresh();
          await onRefreshBootstrap();
          onStatus(`Knowledge item ${status}.`);
        } catch (err) {
          onStatus(`Failed to review knowledge item: ${String(err)}`);
        } finally {
          resolve();
        }
      });
    });
  }

  function handleDeleteEntry(id: string): Promise<void> {
    return new Promise((resolve) => {
      startReviewTransition(async () => {
        applyOptimisticEntry({ type: "delete", id });
        try {
          await soclensApi.deleteKnowledgeEntry(id);
          if (selectedId === id) setSelectedId("");
          await refresh();
          await onRefreshBootstrap();
          onStatus("Knowledge entry deleted.");
        } catch (err) {
          onStatus(`Failed to delete knowledge entry: ${String(err)}`);
        } finally {
          resolve();
        }
      });
    });
  }

  async function handleUpdateLesson(args: {
    id: string;
    category: string;
    title: string;
    lesson: string;
    tags: string[];
  }) {
    const updated = await soclensApi.updateKnowledgeEntry(args);
    await refresh();
    await onRefreshBootstrap();
    setSelectedId(updated.id);
    onStatus(`Updated knowledge lesson: ${updated.title}`);
  }

  function handleBatchApprovePending() {
    const pendingItems = filtered.filter((e) => e.status === "pending");
    if (!isAdmin || pendingItems.length === 0) return;
    startBatchApproveTransition(async () => {
      try {
        for (const item of pendingItems) {
          await soclensApi.reviewKnowledgeItem(item.id, "approved");
        }
        await refresh();
        await onRefreshBootstrap();
        onStatus(`Approved ${pendingItems.length} pending knowledge item(s).`);
      } catch (err) {
        onStatus(`Batch approval failed: ${String(err)}`);
      }
    });
  }

  const tenantOptions = useMemo(() => {
    const set = new Set<string>(entries.map((e) => e.tenant_id).filter(Boolean));
    for (const dt of discoveredTenants) {
      if (dt.tenant_id) set.add(dt.tenant_id);
    }
    return Array.from(set)
      .filter((tid) => tid.toLowerCase() !== "global")
      .sort((a, b) => a.localeCompare(b));
  }, [entries, discoveredTenants]);

  const effectivePinnedTenants = pinnedTenants ?? localPinnedTenants;
  const handleTogglePinTenant = (tid: string) => {
    const next = effectivePinnedTenants.includes(tid)
      ? effectivePinnedTenants.filter((id) => id !== tid)
      : [...effectivePinnedTenants, tid];
    if (onPinnedTenantsChange) onPinnedTenantsChange(next);
    else setLocalPinnedTenants(next);
  };

  const issueCountsByTenant = useMemo(() => {
    const countsMap: Record<string, number> = {};
    for (const e of entries) {
      if (e.status === "pending" && e.tenant_id && e.tenant_id.toLowerCase() !== "global") {
        countsMap[e.tenant_id] = (countsMap[e.tenant_id] ?? 0) + 1;
      }
    }
    for (const sg of suggestions) {
      if (sg.status === "open" && sg.tenant_id && sg.tenant_id.toLowerCase() !== "global") {
        countsMap[sg.tenant_id] = (countsMap[sg.tenant_id] ?? 0) + 1;
      }
    }
    for (const [tid, silentCount] of Object.entries(silentByTenant)) {
      if (silentCount > 0 && tid.toLowerCase() !== "global") {
        countsMap[tid] = (countsMap[tid] ?? 0) + silentCount;
      }
    }
    return countsMap;
  }, [entries, suggestions, silentByTenant]);

  const sidebarTenants = useMemo<DiscoveredTenant[]>(() => {
    const byId = new Map<string, DiscoveredTenant>();
    for (const dt of discoveredTenants) {
      if (dt.tenant_id && dt.tenant_id.toLowerCase() !== "global") {
        byId.set(dt.tenant_id, dt);
      }
    }
    for (const tid of tenantOptions) {
      if (!byId.has(tid)) {
        byId.set(tid, { tenant_id: tid, tenant_field: "tenant", source: "knowledge", last_seen_at: "" });
      }
    }
    return Array.from(byId.values());
  }, [discoveredTenants, tenantOptions]);

  const activeTelemetryTenant =
    tenantFilter !== "__all__" && tenantFilter.toLowerCase() !== "global"
      ? tenantFilter
      : tenantOptions[0] ?? "";

  function handleSelectTenantSection(tid: string, section: KnowledgeTenantSection) {
    setGlobalRefActive(false);
    setTenantFilter(tid);
    setActiveTab(section);
  }

  const categoryOptions = useMemo(
    () => Array.from(new Set(entries.map((e) => e.category).filter(Boolean))).sort(),
    [entries],
  );

  const sourceOptions = useMemo(
    () => Array.from(new Set(entries.map((e) => e.source).filter(Boolean))).sort(),
    [entries],
  );

  const deferredSearchQuery = useDeferredValue(searchQuery);

  const filtered = useMemo(() => {
    const q = deferredSearchQuery.trim().toLowerCase();
    return optimisticEntries.filter((e) => {
      if (statusChip !== "all" && e.status !== statusChip) return false;
      if (tenantFilter !== "__all__" && e.tenant_id !== tenantFilter) return false;
      if (categoryFilter !== "__all__" && e.category !== categoryFilter) return false;
      if (sourceFilter !== "__all__" && e.source !== sourceFilter) return false;
      if (!q) return true;
      return (
        e.title.toLowerCase().includes(q) ||
        e.lesson.toLowerCase().includes(q) ||
        e.tenant_id.toLowerCase().includes(q) ||
        e.tags.some((t) => t.toLowerCase().includes(q)) ||
        (e.linked_entities ?? []).some((ent) => ent.toLowerCase().includes(q))
      );
    });
  }, [optimisticEntries, statusChip, tenantFilter, categoryFilter, sourceFilter, deferredSearchQuery]);

  const selectedEntry = useMemo(
    () => filtered.find((e) => e.id === selectedId) ?? filtered[0] ?? null,
    [filtered, selectedId],
  );

  const counts = useMemo(
    () => ({
      all: entries.length,
      pending: entries.filter((e) => e.status === "pending").length,
      approved: entries.filter((e) => e.status === "approved").length,
      rejected: entries.filter((e) => e.status === "rejected").length,
    }),
    [entries],
  );

  const prefixChars = useMemo(
    () => computePerTenantPrefixChars(entries, tenantFilter),
    [entries, tenantFilter],
  );

  const filteredPendingCount = useMemo(
    () => filtered.filter((e) => e.status === "pending").length,
    [filtered],
  );

  function handleExportJson() {
    const payload = {
      exported_at: new Date().toISOString(),
      count: filtered.length,
      entries: filtered,
      entities,
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `soclens-knowledge-${new Date().toISOString().slice(0, 10)}.json`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    onStatus(`Exported ${filtered.length} knowledge item(s).`);
  }

  function jumpToEntityByName(name: string) {
    const match = entities.find(
      (e) =>
        e.canonical_name.toLowerCase() === name.toLowerCase() ||
        e.aliases.some((a) => a.toLowerCase() === name.toLowerCase()),
    );
    if (match) {
      setSelectedEntityId(match.entity_id);
    }
    setActiveTab("entities");
  }

  const headerActions = (
        <div className="flex flex-wrap items-center gap-1.5">
          <Button
            size="xs"
            variant="default"
            onClick={() => {
              setTeachPrefill({});
              setTeachOpen(true);
            }}
          >
            <Plus className="h-3.5 w-3.5" />
            Teach Lesson
          </Button>
          <Button size="xs" variant="outline" onClick={() => setPolicyDrawerOpen(true)}>
            <SlidersHorizontal className="h-3.5 w-3.5" />
            Learning Policy
          </Button>
          <div className="relative" ref={utilityMenuRef}>
            <Button
              size="xs"
              variant="outline"
              aria-haspopup="menu"
              aria-expanded={utilityMenuOpen}
              aria-label="Knowledge maintenance utilities"
              data-testid="kb-utilities-menu-btn"
              onClick={() => setUtilityMenuOpen((prev) => !prev)}
            >
              <MoreHorizontal className="h-3.5 w-3.5" />
              Utilities
              <ChevronDown className="h-3 w-3 opacity-70" />
            </Button>
            {utilityMenuOpen && (
              <div
                role="menu"
                aria-label="Knowledge maintenance utilities"
                className="absolute right-0 top-full z-30 mt-1 w-56 rounded-md border border-border-strong bg-popover p-1 shadow-lg"
              >
                {isAdmin && (
                  <button
                    type="button"
                    role="menuitem"
                    disabled={consolidating}
                    onClick={() => {
                      setUtilityMenuOpen(false);
                      void handleConsolidateNoise();
                    }}
                    className="flex w-full items-center gap-2 rounded px-2.5 py-1.5 text-left text-xs text-foreground hover:bg-accent hover:text-bright disabled:opacity-50"
                  >
                    <Sparkles className="h-3.5 w-3.5 shrink-0" />
                    {consolidating ? "Cleaning..." : "Clean Noise & Deduplicate"}
                  </button>
                )}
                {isAdmin && (
                  <button
                    type="button"
                    role="menuitem"
                    disabled={rebuildingMap}
                    onClick={() => {
                      setUtilityMenuOpen(false);
                      void handleRebuildEntityMap();
                    }}
                    className="flex w-full items-center gap-2 rounded px-2.5 py-1.5 text-left text-xs text-foreground hover:bg-accent hover:text-bright disabled:opacity-50"
                  >
                    <Network className="h-3.5 w-3.5 shrink-0" />
                    {rebuildingMap ? "Rebuilding..." : "Rebuild Entity Map"}
                  </button>
                )}
                <button
                  type="button"
                  role="menuitem"
                  disabled={filtered.length === 0}
                  onClick={() => {
                    setUtilityMenuOpen(false);
                    handleExportJson();
                  }}
                  className="flex w-full items-center gap-2 rounded px-2.5 py-1.5 text-left text-xs text-foreground hover:bg-accent hover:text-bright disabled:opacity-50"
                >
                  <Download className="h-3.5 w-3.5 shrink-0" />
                  Export JSON
                </button>
                <button
                  type="button"
                  role="menuitem"
                  disabled={loading}
                  onClick={() => {
                    setUtilityMenuOpen(false);
                    void refresh();
                  }}
                  className="flex w-full items-center gap-2 rounded px-2.5 py-1.5 text-left text-xs text-foreground hover:bg-accent hover:text-bright disabled:opacity-50"
                >
                  <RefreshCw className={cn("h-3.5 w-3.5 shrink-0", loading && "animate-spin")} />
                  Reload
                </button>
              </div>
            )}
          </div>
        </div>
  );

  const sidebarContent = (
    <KnowledgeSidebarSlot
      tenants={sidebarTenants}
      selectedTenantId={activeTelemetryTenant}
      activeSection={activeTab === "tenants" ? "telemetry" : activeTab}
      globalRefActive={globalRefActive}
      issueCountsByTenant={issueCountsByTenant}
      pinnedTenantIds={effectivePinnedTenants}
      onTogglePinTenant={handleTogglePinTenant}
      onSelectTenantSection={handleSelectTenantSection}
      onOpenGlobalReference={() => {
        setGlobalRefActive(true);
        setActiveTab("static");
      }}
      onOpenSigmaStudio={() => onOpenView("tools")}
    />
  );

  const sectionLabel =
    activeTab === "telemetry"
      ? "Splunk Telemetry"
      : activeTab === "entities"
        ? "Entity Map & IOCs"
        : activeTab === "static"
          ? "Static Reference"
          : activeTab === "library"
            ? "AI Lessons"
            : "Tenants";

  return (
    <div className="flex h-full min-h-0 overflow-hidden bg-transparent" data-testid="knowledge-view">
      {sidebarSlotHost
        ? createPortal(sidebarContent, sidebarSlotHost)
        : (
          <aside className="hidden w-56 shrink-0 flex-col bg-elev-shell lg:flex">
            {sidebarContent}
          </aside>
        )}
      {topbarSlotHost && createPortal(
        <div className="flex h-full min-w-0 flex-1 items-center justify-between gap-2">
          <div className="flex min-w-0 items-center gap-1.5 text-[0.8125rem]">
            <span className="font-medium text-muted-foreground">Knowledge</span>
            <span className="text-dim">/</span>
            <span className="truncate font-medium text-foreground">
              {globalRefActive ? "Global" : activeTelemetryTenant || "All"}
            </span>
            <span className="text-dim">/</span>
            <span className="truncate font-semibold text-bright">{sectionLabel}</span>
          </div>
          {headerActions}
        </div>,
        topbarSlotHost,
      )}
      <div className="flex min-h-0 min-w-0 flex-1 flex-col gap-3 px-6 py-4">
      {/* Header (inline fallback when shell topbar slot is absent) */}
      {!topbarSlotHost && (
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-sm font-bold text-bright">Unified SOC Knowledge Base</h2>
            <p className="text-xs text-muted-foreground">
              Institutional baselines, semantic entity graph, and per-tenant environment intelligence.
            </p>
          </div>
          {headerActions}
        </div>
      )}

      {consolidationBanner && (
        <div
          role="status"
          data-testid="consolidation-banner"
          className="flex items-center justify-between gap-2 rounded border border-ok/45 bg-ok-bg px-3 py-1.5 text-xs text-bright"
        >
          <span>
            Knowledge Base cleaned: pruned <strong>{consolidationBanner.noise_pruned}</strong> noisy
            item(s), merged <strong>{consolidationBanner.duplicates_merged}</strong> duplicate(s) —{" "}
            <strong>{consolidationBanner.remaining_entries}</strong> high-signal rule(s) active.
          </span>
          <Button size="xs" variant="ghost" onClick={() => setConsolidationBanner(null)}>
            Dismiss
          </Button>
        </div>
      )}

      <Tabs
        value={activeTab}
        onValueChange={(v) => {
          const next = v as KbTab;
          if (next !== "static") setGlobalRefActive(false);
          setActiveTab(next);
        }}
        className="flex min-h-0 flex-1 flex-col gap-3"
      >
        <KnowledgeTenantHeader
          tenantId={activeTelemetryTenant}
          globalRefActive={globalRefActive}
          silentCount={silentByTenant[activeTelemetryTenant] ?? 0}
          isPinned={effectivePinnedTenants.includes(activeTelemetryTenant)}
          onTogglePin={activeTelemetryTenant ? () => handleTogglePinTenant(activeTelemetryTenant) : undefined}
          lessonCount={entries.length}
          staticCount={staticEntries.length}
          entityCount={entities.length}
          suggestionCount={suggestions.length}
          tenantCount={tenantOptions.length}
          activeTab={activeTab}
          statsNode={
            activeTab === "library" ? (
              <div className="flex items-center gap-1.5 pb-1 text-[0.6875rem] text-muted-foreground" data-testid="ai-lessons-stats">
                <span>{counts.approved} approved</span>
                <span>·</span>
                <span>{counts.pending} pending</span>
                <span>·</span>
                <span className="font-mono">{prefixChars}/2,500 chars</span>
              </div>
            ) : undefined
          }
        />

        <TabsContent value="telemetry" className="mt-0 flex min-h-0 flex-1 data-[state=inactive]:hidden">
          <SplunkTelemetryTab
            tenantId={activeTelemetryTenant}
            timezone={timezone}
            adapter={telemetryAdapter}
            onSelectDetail={setDrawerItem}
            onSnapshotLoaded={(snap) =>
              setSilentByTenant((prev) => ({
                ...prev,
                [snap.tenant_id]: snap.silent_source_count,
              }))
            }
            onStatus={onStatus}
          />
        </TabsContent>

        <TabsContent value="static" className="mt-0 flex min-h-0 flex-1 data-[state=inactive]:hidden">
          <StaticContextTab
            entries={staticEntries}
            tenants={tenantOptions}
            activeTenant={globalRefActive ? "global" : tenantFilter === "__all__" ? "all" : tenantFilter}
            globalOnly={globalRefActive}
            onRefresh={async () => {
              await refresh();
              await onRefreshBootstrap();
            }}
            onStatus={(msg) => onStatus(msg)}
          />
        </TabsContent>

        <TabsContent value="library" className="mt-0 flex min-h-0 flex-1 flex-col gap-3 data-[state=inactive]:hidden">
          {/* Filter Bar */}
          <Card className="flex flex-wrap items-center gap-2 p-2.5">
            {(["all", "pending", "approved", "rejected"] as const).map((chip) => (
              <Button
                key={chip}
                size="xs"
                variant={statusChip === chip ? "default" : "outline"}
                onClick={() => setStatusChip(chip)}
                className="capitalize"
              >
                {chip} ({counts[chip]})
              </Button>
            ))}
            <Input
              aria-label="Search knowledge"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Search rules, entities, IPs, hosts..."
              className="h-7 w-52 text-xs"
            />
            <select
              aria-label="Filter by tenant"
              value={tenantFilter}
              onChange={(e) => setTenantFilter(e.target.value)}
              className="h-7 rounded border border-input bg-deep px-2 text-xs text-foreground"
            >
              <option value="__all__">All tenants</option>
              {tenantOptions.map((t) => (
                <option key={t} value={t}>{t}</option>
              ))}
            </select>
            <select
              aria-label="Filter by category"
              value={categoryFilter}
              onChange={(e) => setCategoryFilter(e.target.value)}
              className="h-7 rounded border border-input bg-deep px-2 text-xs text-foreground"
            >
              <option value="__all__">All categories</option>
              {categoryOptions.map((c) => (
                <option key={c} value={c}>{formatCategoryLabel(c)}</option>
              ))}
            </select>
            <select
              aria-label="Filter by source"
              value={sourceFilter}
              onChange={(e) => setSourceFilter(e.target.value)}
              className="h-7 rounded border border-input bg-deep px-2 text-xs text-foreground"
            >
              <option value="__all__">All sources</option>
              {sourceOptions.map((s) => (
                <option key={s} value={s}>{formatSourceLabel(s)}</option>
              ))}
            </select>
            {isAdmin && filteredPendingCount > 0 && (
              <Button
                size="xs"
                variant="ok"
                disabled={batchApproving}
                onClick={() => void handleBatchApprovePending()}
              >
                {batchApproving ? "Approving..." : `Batch Approve Pending (${filteredPendingCount})`}
              </Button>
            )}
            <Button
              size="xs"
              variant="ghost"
              onClick={() => {
                setStatusChip("all");
                setTenantFilter("__all__");
                setCategoryFilter("__all__");
                setSourceFilter("__all__");
                setSearchQuery("");
              }}
            >
              <RotateCcw className="h-3 w-3" />
              Reset Filters
            </Button>
          </Card>

          {loadError && (
            <div role="alert" className="rounded border border-destructive/60 bg-destructive-bg px-3 py-2 text-xs text-destructive-bright">
              {loadError}
            </div>
          )}

          {/* Split Master-Detail */}
          <div className="grid min-h-0 flex-1 grid-cols-1 gap-3 lg:grid-cols-[360px_minmax(0,1fr)]">
            <Card className="flex min-h-0 flex-col overflow-hidden p-2.5">
              <div className="mb-2 flex items-center justify-between text-[0.6875rem] text-muted-foreground">
                <span>Showing {formatEntryCount(filtered.length)}</span>
              </div>
              <VirtualList
                items={filtered}
                estimateSize={112}
                overscan={5}
                className="flex-1 pr-1"
                itemClassName="mb-1.5"
                getItemKey={(entry) => entry.id}
                renderItem={(entry) => {
                  const active = selectedEntry?.id === entry.id;
                  return (
                    <div
                      className={cn(
                        "w-full rounded-md border p-2.5 text-left transition",
                        active ? "border-accent bg-accent/10" : "border-border/70 bg-card hover:border-border-strong",
                      )}
                    >
                      <button
                        type="button"
                        onClick={() => setSelectedId(entry.id)}
                        className="w-full cursor-pointer text-left focus:outline-none focus-visible:ring-1 focus-visible:ring-accent"
                      >
                        <div className="flex items-center justify-between gap-1.5">
                          <Badge variant={entry.status === "approved" ? "ok" : entry.status === "rejected" ? "destructive" : "warn"} className="text-[9.5px]">
                            {entry.status}
                          </Badge>
                          <span className="truncate font-mono text-[10px] text-cyan-bright">{entry.tenant_id}</span>
                        </div>
                        <div className="mt-1 line-clamp-1 text-xs font-semibold text-bright">{entry.title}</div>
                        <div className="mt-0.5 line-clamp-2 text-[11px] text-muted-foreground">{entry.lesson}</div>
                      </button>
                      <div className="mt-1.5 flex flex-wrap items-center gap-1 text-[10px] text-dim">
                        <span>{formatCategoryLabel(entry.category)}</span>
                        <span>·</span>
                        <span>{formatSourceLabel(entry.source)}</span>
                        {(entry.use_count ?? 0) > 0 && <span>· {entry.use_count}x used</span>}
                        {entry.status === "pending" && (
                          <span className="ml-auto flex items-center gap-1">
                            <Button
                              size="xs"
                              variant="ok"
                              disabled={!isAdmin}
                              title={isAdmin ? undefined : "Administrator role required"}
                              onClick={() => void handleReview(entry.id, "approved")}
                              className="h-5 px-1.5 text-[10px]"
                            >
                              Approve
                            </Button>
                            <Button
                              size="xs"
                              variant="destructive"
                              disabled={!isAdmin}
                              title={isAdmin ? undefined : "Administrator role required"}
                              onClick={() => void handleReview(entry.id, "rejected")}
                              className="h-5 px-1.5 text-[10px]"
                            >
                              Reject
                            </Button>
                          </span>
                        )}
                      </div>
                    </div>
                  );
                }}
              />
            </Card>

            <Card className="min-h-0 overflow-hidden">
              <KnowledgeInspector
                selectedEntry={selectedEntry}
                allEntries={entries}
                discoveredTenants={discoveredTenants}
                policy={policy}
                isAdmin={isAdmin}
                timezone={timezone}
                onReview={handleReview}
                onUpdateLesson={handleUpdateLesson}
                onDelete={handleDeleteEntry}
                onJumpToEntity={jumpToEntityByName}
                onFilterTenant={(tid) => setTenantFilter(tid)}
                onUseInThreatHunt={onUseInThreatHunt}
              />
            </Card>
          </div>
        </TabsContent>

        <TabsContent value="entities" className="mt-0 flex min-h-0 flex-1 data-[state=inactive]:hidden">
          <EntityMapTab
            entities={entities}
            suggestions={suggestions}
            selectedEntityId={selectedEntityId}
            tenantFilter={tenantFilter}
            timezone={timezone}
            onSelectEntity={setSelectedEntityId}
            onRefresh={async () => {
              await refresh();
              await onRefreshBootstrap();
            }}
            onTeachForEntity={(ent) => {
              setTeachPrefill({
                tenant: ent.tenant_id,
                category: "host_role",
                title: `Baseline for ${ent.display_name || ent.canonical_name}`,
                lesson: `${ent.entity_type} ${ent.canonical_name} in tenant ${ent.tenant_id}: `,
              });
              setTeachOpen(true);
            }}
            onOpenAlert={onOpenAlert}
            onPivotToOsint={onPivotToOsint}
            onUseInThreatHunt={onUseInThreatHunt}
            onStatus={onStatus}
          />
        </TabsContent>

        <TabsContent value="tenants" className="mt-0 flex min-h-0 flex-1 data-[state=inactive]:hidden">
          <TenantOverviewTab
            entries={entries}
            entities={entities}
            staticEntries={staticEntries}
            suggestions={suggestions}
            discoveredTenants={discoveredTenants}
            onViewTenantRules={(tid) => {
              setTenantFilter(tid);
              setActiveTab("library");
            }}
            onViewTenantEntities={(tid) => {
              setGlobalRefActive(false);
              setTenantFilter(tid);
              setActiveTab("entities");
            }}
            onViewTenantTelemetry={(tid) => {
              setGlobalRefActive(false);
              setTenantFilter(tid);
              setActiveTab("telemetry");
            }}
            onTeachTenantRule={(tid) => {
              setTeachPrefill({ tenant: tid });
              setTeachOpen(true);
            }}
          />
        </TabsContent>
      </Tabs>

      <KnowledgeDetailDrawer
        item={drawerItem}
        timezone={timezone}
        onClose={() => setDrawerItem(null)}
        onUseInThreatHunt={onUseInThreatHunt}
        onCopy={onStatus}
      />

      <LearningPolicyDrawer
        open={policyDrawerOpen}
        onOpenChange={setPolicyDrawerOpen}
        policy={policy}
        prefixChars={prefixChars}
        isAdmin={isAdmin}
        onUpdatePolicy={onUpdatePolicy}
        onStatus={onStatus}
      />

      <TeachLessonModal
        open={teachOpen}
        defaultTenantFields={policy.env_tenant_fields}
        discoveredTenants={discoveredTenants}
        isAdmin={isAdmin}
        initialTenant={teachPrefill.tenant}
        initialCategory={teachPrefill.category}
        initialTitle={teachPrefill.title}
        initialLesson={teachPrefill.lesson}
        onOpenChange={setTeachOpen}
        onCreated={async (created) => {
          await refresh();
          await onRefreshBootstrap();
          setSelectedId(created.id);
          onStatus(`Added knowledge lesson "${created.title}".`);
        }}
        onError={(msg) => onStatus(msg)}
      />
      </div>
    </div>
  );
}
