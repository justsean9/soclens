import { useEffect, useMemo, useRef, useState, type RefObject } from "react";
import {
  ArrowDown, ArrowUp, BookmarkPlus, ClipboardList, Columns3, FastForward, Loader2,
  RefreshCw, RotateCcw, SlidersHorizontal, X,
} from "lucide-react";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Checkbox } from "../../components/ui/checkbox";
import { Input } from "../../components/ui/input";
import {
  DEFAULT_QUEUE_COLUMN_ORDER, DEFAULT_VISIBLE_QUEUE_COLS, isOperationalQueueSourceId, normalizeQueueColumnOrder,
} from "../../lib/alertProviders";
import { cn } from "../../lib/utils";
import type { QueueColKey, QueueCopilotMode, QueueDensity, QueuePreset } from "../../types";

export type { QueueColKey };

export const QUEUE_COLUMN_DEFS: { key: QueueColKey; label: string; defaultVisible: boolean }[] = [
  { key: "source", label: "SOURCE", defaultVisible: true },
  { key: "severity", label: "SEV", defaultVisible: true },
  { key: "tenant", label: "TENANT / SITE", defaultVisible: true },
  { key: "rule", label: "FINDING / RULE", defaultVisible: true },
  { key: "notes", label: "AI VERDICT & DRAFT", defaultVisible: true },
  { key: "assignee", label: "OWNER", defaultVisible: true },
  { key: "time", label: "AGE / TIME", defaultVisible: true },
  { key: "id", label: "EVENT ID", defaultVisible: false },
  { key: "status", label: "STATUS", defaultVisible: false },
  { key: "entities", label: "ENTITIES", defaultVisible: false },
  { key: "verdict", label: "DISPOSITION", defaultVisible: false },
];

const COL_DEF_BY_KEY = Object.fromEntries(
  QUEUE_COLUMN_DEFS.map((c) => [c.key, c]),
) as Record<QueueColKey, (typeof QUEUE_COLUMN_DEFS)[number]>;

export const DEFAULT_VISIBLE_COLS: Record<QueueColKey, boolean> = DEFAULT_VISIBLE_QUEUE_COLS;

export interface DynamicSourcePill {
  id: string; label: string; shortBadge: string; count: number; enabled: boolean;
}

export interface QueueHeaderBarProps {
  visibleCount: number;
  totalCount: number;
  presets: Array<QueuePreset & { count: number }>;
  activePresetId: string;
  sources: DynamicSourcePill[];
  allSourcesEnabled: boolean;
  timeframe: string;
  customFrom: string;
  customTo: string;
  search: string;
  tenantFilter: string;
  tenants: string[];
  severity: string;
  lifecycle: string;
  verdictFilter: string;
  syncing: boolean;
  triagingCount?: number;
  visibleCols: Record<QueueColKey, boolean>;
  columnOrder?: QueueColKey[];
  density: QueueDensity;
  autoAdvance: boolean;
  copilotOpen?: boolean;
  copilotMode?: QueueCopilotMode;
  searchInputRef: RefObject<HTMLInputElement | null>;
  onSelectPreset: (presetId: string) => void;
  onSaveCurrentPreset: (label: string) => void;
  onDeleteCustomPreset: (presetId: string) => void;
  onToggleSource: (sourceId: string) => void;
  onEnableAllSources: () => void;
  onTimeframeChange: (tf: string) => void;
  onCustomFromChange: (val: string) => void;
  onCustomToChange: (val: string) => void;
  onSearchChange: (val: string) => void;
  onTenantFilterChange: (val: string) => void;
  onSeverityChange: (val: string) => void;
  onLifecycleChange: (val: string) => void;
  onVerdictFilterChange: (val: string) => void;
  onToggleColumn: (col: QueueColKey) => void;
  onMoveColumn?: (col: QueueColKey, direction: -1 | 1) => void;
  onResetColumns: () => void;
  onDensityChange: (d: QueueDensity) => void;
  onToggleAutoAdvance: () => void;
  onToggleCopilot?: () => void;
  onRefreshQueue: () => void;
  onResetFilters: () => void;
  onOpenShiftHandoff?: () => void;
}

const PRESET_SHORT: Record<string, string> = {
  all_open: "All Open", ai_ready: "AI Ready", high_critical: "High / Crit",
  email_security: "Email Security", my_queue: "My Queue", closed_reviewed: "Closed",
};
const DENSITIES: QueueDensity[] = ["compact", "comfortable", "spacious"];
const SELECT_CLS = "h-7 w-full rounded border border-input bg-deep px-2 text-[0.6875rem] text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-1 focus-visible:ring-offset-background";

const VERDICT_LABELS: Record<string, string> = {
  true_positive: "True Positive",
  false_positive: "False Positive",
  benign_positive: "Benign / Spam",
  suspicious: "Suspicious",
  undetermined: "Undetermined",
};

const TIMEFRAME_LABELS: Record<string, string> = {
  last_15m: "Last 15m",
  last_1h: "Last 1h",
  last_4h: "Last 4h",
  last_24h: "Last 24h",
  last_48h: "Last 48h",
  last_7d: "Last 7d",
  last_30d: "Last 30d",
  custom: "Custom Range",
};

export function QueueHeaderBar({
  visibleCount, totalCount, presets, activePresetId, sources, allSourcesEnabled,
  timeframe, customFrom, customTo, search, tenantFilter, tenants, severity,
  lifecycle, verdictFilter, syncing, triagingCount = 0, visibleCols, columnOrder, density, autoAdvance,
  searchInputRef, onSelectPreset, onSaveCurrentPreset,
  onDeleteCustomPreset, onToggleSource, onEnableAllSources, onTimeframeChange,
  onCustomFromChange, onCustomToChange, onSearchChange, onTenantFilterChange,
  onSeverityChange, onLifecycleChange, onVerdictFilterChange, onToggleColumn,
  onMoveColumn, onResetColumns, onDensityChange, onToggleAutoAdvance,
  onRefreshQueue, onResetFilters, onOpenShiftHandoff,
}: QueueHeaderBarProps) {
  const [colsOpen, setColsOpen] = useState(false);
  const [filtersOpen, setFiltersOpen] = useState(false);
  const [showEmptySources, setShowEmptySources] = useState(false);
  const [savingPreset, setSavingPreset] = useState(false);
  const [presetName, setPresetName] = useState("");
  const colsPopoverRef = useRef<HTMLDivElement | null>(null);
  const filtersPopoverRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (!colsOpen && !filtersOpen) return;
    const onDocMouseDown = (e: MouseEvent) => {
      const target = e.target as Node;
      if (colsOpen && colsPopoverRef.current && !colsPopoverRef.current.contains(target)) {
        setColsOpen(false);
      }
      if (filtersOpen && filtersPopoverRef.current && !filtersPopoverRef.current.contains(target)) {
        setFiltersOpen(false);
      }
    };
    const onDocKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        setColsOpen(false);
        setFiltersOpen(false);
      }
    };
    document.addEventListener("mousedown", onDocMouseDown);
    document.addEventListener("keydown", onDocKeyDown);
    return () => {
      document.removeEventListener("mousedown", onDocMouseDown);
      document.removeEventListener("keydown", onDocKeyDown);
    };
  }, [colsOpen, filtersOpen]);

  const orderedCols = useMemo(
    () => normalizeQueueColumnOrder(columnOrder ?? DEFAULT_QUEUE_COLUMN_ORDER).map((k) => COL_DEF_BY_KEY[k]),
    [columnOrder],
  );

  const activeFacetChips = useMemo(() => {
    const chips: Array<{ key: string; label: string; removeLabel: string; onRemove: () => void }> = [];
    if (tenantFilter !== "__all__") {
      chips.push({
        key: "tenant",
        label: `Tenant: ${tenantFilter}`,
        removeLabel: "Remove Tenant filter",
        onRemove: () => onTenantFilterChange("__all__"),
      });
    }
    if (severity !== "ALL") {
      chips.push({
        key: "severity",
        label: `Severity: ${severity}`,
        removeLabel: "Remove Severity filter",
        onRemove: () => onSeverityChange("ALL"),
      });
    }
    if (lifecycle !== "ALL") {
      chips.push({
        key: "lifecycle",
        label: `Lifecycle: ${lifecycle === "OPEN" ? "Open" : "Closed"}`,
        removeLabel: "Remove Lifecycle filter",
        onRemove: () => onLifecycleChange("ALL"),
      });
    }
    if (verdictFilter !== "__all__") {
      chips.push({
        key: "verdict",
        label: `Verdict: ${VERDICT_LABELS[verdictFilter] ?? verdictFilter}`,
        removeLabel: "Remove AI Verdict filter",
        onRemove: () => onVerdictFilterChange("__all__"),
      });
    }
    if (timeframe !== "any") {
      const tfLabel =
        timeframe === "custom" && (customFrom || customTo)
          ? `${customFrom || "…"} → ${customTo || "…"}`
          : (TIMEFRAME_LABELS[timeframe] ?? timeframe);
      chips.push({
        key: "timeframe",
        label: `Time: ${tfLabel}`,
        removeLabel: "Remove Timeframe filter",
        onRemove: () => {
          onTimeframeChange("any");
          onCustomFromChange("");
          onCustomToChange("");
        },
      });
    }
    return chips;
  }, [
    tenantFilter, severity, lifecycle, verdictFilter, timeframe, customFrom, customTo,
    onTenantFilterChange, onSeverityChange, onLifecycleChange, onVerdictFilterChange,
    onTimeframeChange, onCustomFromChange, onCustomToChange,
  ]);

  const operationalSources = useMemo(
    () => sources.filter((src) => isOperationalQueueSourceId(src.id)),
    [sources],
  );
  const activeFacetCount = activeFacetChips.length;
  const hasAnyFilter = Boolean(activePresetId || !allSourcesEnabled || search.trim() || activeFacetCount > 0);

  return (
    <div data-testid="queue-header-bar" className="shrink-0 border-b border-border">
      {/* Row 1: Title + Counts + Search + Filters + View & Actions + Refresh */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border bg-bar px-3 py-1.5">
        <div className="flex min-w-0 items-center gap-2">
          <strong className="shrink-0 text-xs text-bright">Queue</strong>
          <Badge variant="meta" className="shrink-0 font-mono text-[0.65625rem]">
            {visibleCount}{visibleCount !== totalCount ? ` / ${totalCount}` : ""} Visible
          </Badge>
          {triagingCount > 0 && (
            <Badge variant="cyan" data-testid="queue-triaging-count" className="shrink-0 font-mono text-[0.625rem]">
              <Loader2 className="mr-1 h-2.5 w-2.5 animate-spin" />
              {triagingCount} Triaging
            </Badge>
          )}
        </div>

        <div className="flex min-w-0 flex-1 flex-wrap items-center justify-end gap-1.5">
          <div className="min-w-[160px] max-w-xs flex-1">
            <label htmlFor="queue-search-input" className="sr-only">Search queue alerts</label>
            <Input
              id="queue-search-input"
              ref={searchInputRef}
              type="search"
              aria-label="Search queue alerts"
              value={search}
              onChange={(e) => onSearchChange(e.target.value)}
              placeholder="Search host, sender, IP, rule... (/)"
              className="h-7 text-[0.6875rem]"
            />
          </div>

          <div className="relative" ref={filtersPopoverRef}>
            <Button
              type="button"
              variant={activeFacetCount > 0 ? "cyan" : "outline"}
              size="xs"
              aria-expanded={filtersOpen}
              aria-label="Filters"
              onClick={() => { setFiltersOpen((v) => !v); setColsOpen(false); }}
              className="h-7 px-2.5"
            >
              <SlidersHorizontal className="h-3 w-3" />
              <span>Filters</span>
              {activeFacetCount > 0 && (
                <span
                  data-testid="active-filter-count"
                  className="ml-0.5 inline-flex h-4 min-w-[16px] items-center justify-center rounded-full bg-cyan-bright/20 px-1 font-mono text-[0.625rem] font-bold text-cyan-bright"
                >
                  {activeFacetCount}
                </span>
              )}
            </Button>

            {filtersOpen && (
              <div
                data-testid="queue-filters-popover"
                className="sl-popover absolute right-0 top-full z-40 mt-1 w-80 rounded-md border border-border-strong bg-popover p-3 shadow-2xl"
              >
                <div className="mb-2 flex items-center justify-between">
                  <span className="text-[0.6875rem] font-bold text-bright">Queue Filters</span>
                  {activeFacetCount > 0 && (
                    <button
                      type="button"
                      onClick={() => {
                        onTenantFilterChange("__all__");
                        onSeverityChange("ALL");
                        onLifecycleChange("ALL");
                        onVerdictFilterChange("__all__");
                        onTimeframeChange("any");
                        onCustomFromChange("");
                        onCustomToChange("");
                      }}
                      className="text-[0.65625rem] text-accent-bright hover:underline"
                    >
                      Clear facets
                    </button>
                  )}
                </div>

                <div className="space-y-2">
                  <div className="space-y-1">
                    <label htmlFor="queue-filter-tenant" className="block text-[10px] font-semibold uppercase tracking-wider text-dim">
                      Tenant / FI
                    </label>
                    <select id="queue-filter-tenant" aria-label="Tenant / FI" value={tenantFilter} onChange={(e) => onTenantFilterChange(e.target.value)} className={SELECT_CLS}>
                      <option value="__all__">Tenant / FI: All ({tenants.length})</option>
                      {tenants.map((t) => <option key={t} value={t}>Tenant: {t}</option>)}
                    </select>
                  </div>

                  <div className="grid grid-cols-2 gap-2">
                    <div className="space-y-1">
                      <label htmlFor="queue-filter-severity" className="block text-[10px] font-semibold uppercase tracking-wider text-dim">
                        Severity
                      </label>
                      <select id="queue-filter-severity" aria-label="Severity" value={severity} onChange={(e) => onSeverityChange(e.target.value)} className={SELECT_CLS}>
                        <option value="ALL">Severity: All</option>
                        <option value="Critical">Critical</option>
                        <option value="High">High</option>
                        <option value="Medium">Medium</option>
                        <option value="Low">Low</option>
                      </select>
                    </div>
                    <div className="space-y-1">
                      <label htmlFor="queue-filter-lifecycle" className="block text-[10px] font-semibold uppercase tracking-wider text-dim">
                        Lifecycle
                      </label>
                      <select id="queue-filter-lifecycle" aria-label="Lifecycle" value={lifecycle} onChange={(e) => onLifecycleChange(e.target.value)} className={SELECT_CLS}>
                        <option value="ALL">Lifecycle: All</option>
                        <option value="OPEN">Open / In Progress</option>
                        <option value="CLOSED">Closed / Resolved</option>
                      </select>
                    </div>
                  </div>

                  <div className="grid grid-cols-2 gap-2">
                    <div className="space-y-1">
                      <label htmlFor="queue-filter-verdict" className="block text-[10px] font-semibold uppercase tracking-wider text-dim">
                        AI Verdict
                      </label>
                      <select id="queue-filter-verdict" aria-label="AI Verdict" value={verdictFilter} onChange={(e) => onVerdictFilterChange(e.target.value)} className={SELECT_CLS}>
                        <option value="__all__">AI Verdict: All</option>
                        <option value="true_positive">True Positive / Threat</option>
                        <option value="false_positive">False Positive / Clean</option>
                        <option value="benign_positive">Benign / Spam</option>
                        <option value="suspicious">Suspicious</option>
                        <option value="undetermined">Undetermined / Untriaged</option>
                      </select>
                    </div>
                    <div className="space-y-1">
                      <label htmlFor="queue-filter-timeframe" className="block text-[10px] font-semibold uppercase tracking-wider text-dim">
                        Timeframe
                      </label>
                      <select id="queue-filter-timeframe" aria-label="Queue Timeframe" value={timeframe} onChange={(e) => onTimeframeChange(e.target.value)} className={SELECT_CLS}>
                        <option value="any">Timeframe: All Time</option>
                        <option value="last_15m">Last 15m</option>
                        <option value="last_1h">Last 1h</option>
                        <option value="last_4h">Last 4h</option>
                        <option value="last_24h">Last 24h</option>
                        <option value="last_48h">Last 48h</option>
                        <option value="last_7d">Last 7d</option>
                        <option value="last_30d">Last 30d</option>
                        <option value="custom">Custom Range…</option>
                      </select>
                    </div>
                  </div>

                  {timeframe === "custom" && (
                    <div className="grid grid-cols-2 gap-2 pt-0.5">
                      <div>
                        <label htmlFor="queue-filter-custom-from" className="sr-only">Custom start date</label>
                        <Input id="queue-filter-custom-from" type="date" aria-label="Custom start date" value={customFrom} onChange={(e) => onCustomFromChange(e.target.value)} className="h-7 text-[11px]" />
                      </div>
                      <div>
                        <label htmlFor="queue-filter-custom-to" className="sr-only">Custom end date</label>
                        <Input id="queue-filter-custom-to" type="date" aria-label="Custom end date" value={customTo} onChange={(e) => onCustomToChange(e.target.value)} className="h-7 text-[11px]" />
                      </div>
                    </div>
                  )}
                </div>
              </div>
            )}
          </div>

          <div className="relative" ref={colsPopoverRef}>
            <Button
              type="button"
              variant="outline"
              size="xs"
              className="sl-win98-btn h-7"
              aria-expanded={colsOpen}
              onClick={() => { setColsOpen((v) => !v); setFiltersOpen(false); }}
            >
              <Columns3 className="h-3 w-3" />View &amp; Actions ▾
            </Button>

            {colsOpen && (
              <div className="sl-popover absolute right-0 top-full z-40 mt-1 w-72 rounded-md border border-border-strong bg-popover p-2.5 shadow-2xl">
                <div className="mb-1.5 flex items-center justify-between text-[11px] font-bold text-bright">
                  <span>Columns &amp; Order</span>
                  <button type="button" onClick={onResetColumns} className="text-[10.5px] text-accent-bright hover:underline">Reset</button>
                </div>
                <div className="grid grid-cols-1 gap-1 text-[11px]">
                  {orderedCols.map((col, idx) => (
                    <div key={col.key} className="flex items-center justify-between gap-2 rounded px-1 py-0.5 hover:bg-hover/60">
                      <label className="flex min-w-0 flex-1 cursor-pointer items-center gap-2">
                        <Checkbox checked={Boolean(visibleCols[col.key])} onChange={() => onToggleColumn(col.key)} />
                        <span className="truncate text-foreground">{col.label}</span>
                      </label>
                      {onMoveColumn && (
                        <div className="flex shrink-0 items-center gap-0.5">
                          <button
                            type="button"
                            aria-label={`Move ${col.label} up`}
                            title={`Move ${col.label} up`}
                            disabled={idx === 0}
                            onClick={() => onMoveColumn(col.key, -1)}
                            className="rounded border border-border/70 bg-deep p-0.5 text-muted-foreground hover:border-border-strong hover:text-bright disabled:opacity-35"
                          >
                            <ArrowUp className="h-2.5 w-2.5" />
                          </button>
                          <button
                            type="button"
                            aria-label={`Move ${col.label} down`}
                            title={`Move ${col.label} down`}
                            disabled={idx === orderedCols.length - 1}
                            onClick={() => onMoveColumn(col.key, 1)}
                            className="rounded border border-border/70 bg-deep p-0.5 text-muted-foreground hover:border-border-strong hover:text-bright disabled:opacity-35"
                          >
                            <ArrowDown className="h-2.5 w-2.5" />
                          </button>
                        </div>
                      )}
                    </div>
                  ))}
                </div>
                <div className="mt-1.5 text-[10px] text-dim">Tip: You can also drag table column headers to reorder.</div>

                <div className="mt-2 border-t border-border pt-2">
                  <div className="mb-1 text-[10.5px] font-semibold text-muted-foreground">Density</div>
                  <div className="flex gap-1">
                    {DENSITIES.map((d) => (
                      <Button key={d} type="button" size="xs" variant={density === d ? "default" : "outline"} onClick={() => onDensityChange(d)} className="capitalize">
                        {d}
                      </Button>
                    ))}
                  </div>
                </div>

                <div className="mt-2 space-y-1.5 border-t border-border pt-2">
                  <Button
                    type="button"
                    variant={autoAdvance ? "ok" : "outline"}
                    size="xs"
                    className="w-full justify-start"
                    onClick={onToggleAutoAdvance}
                    aria-pressed={autoAdvance}
                    title="Auto-advance to next open alert on closeout"
                  >
                    <FastForward className="h-3 w-3" />
                    <span>Auto-Advance: {autoAdvance ? "On" : "Off"}</span>
                  </Button>
                  {onOpenShiftHandoff && (
                    <Button
                      type="button"
                      variant="outline"
                      size="xs"
                      className="w-full justify-start"
                      onClick={() => { setColsOpen(false); onOpenShiftHandoff(); }}
                      title="Open Shift Handoff digest"
                    >
                      <ClipboardList className="h-3 w-3" />
                      <span>Shift Handoff</span>
                    </Button>
                  )}
                  <Button
                    type="button"
                    variant={hasAnyFilter ? "secondary" : "outline"}
                    size="xs"
                    className="w-full justify-start"
                    onClick={() => { setColsOpen(false); onResetFilters(); }}
                  >
                    <RotateCcw className="h-3 w-3" />
                    <span>Reset Filters</span>
                  </Button>
                </div>
              </div>
            )}
          </div>

          <Button
            type="button"
            variant="outline"
            size="xs"
            className="sl-win98-btn h-7"
            disabled={syncing}
            onClick={onRefreshQueue}
            title="Reload Queue alerts from configured connectors"
          >
            <RefreshCw className={cn("h-3 w-3", syncing && "animate-spin")} />
            <span>{syncing ? "Syncing..." : "Refresh Queue"}</span>
          </Button>
        </div>
      </div>

      {/* Row 2: Compact Strip Combining Presets + Concise Sources + Active Facet Chips */}
      <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1 bg-header px-3 py-1.5">
        <div className="flex flex-wrap items-center gap-1" role="group" aria-label="Saved Filter Presets">
          {presets.map((preset) => {
            const active = preset.id === activePresetId;
            return (
              <div key={preset.id} className="inline-flex items-center">
                <button
                  type="button"
                  aria-pressed={active}
                  onClick={() => onSelectPreset(preset.id)}
                  title={preset.description || preset.label}
                  className={cn(
                    "inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-[10.5px] transition-colors",
                    active
                      ? "border-accent-brand bg-accent-active text-bright font-semibold"
                      : "border-border bg-deep/70 font-medium text-muted-foreground hover:border-border-strong hover:text-foreground",
                    !preset.builtin && "rounded-r-none border-r-0",
                  )}
                >
                  <span>{PRESET_SHORT[preset.id] ?? preset.label}</span>
                  <span className="font-mono text-[9.5px] opacity-75">{preset.count}</span>
                </button>
                {!preset.builtin && (
                  <button
                    type="button"
                    aria-label={`Delete preset ${preset.label}`}
                    onClick={() => onDeleteCustomPreset(preset.id)}
                    className="rounded-r-full border border-border bg-deep/70 px-1 py-0.5 text-[10px] text-dim hover:text-destructive-bright"
                  >
                    <X className="h-2.5 w-2.5" />
                  </button>
                )}
              </div>
            );
          })}

          {savingPreset ? (
            <form
              className="inline-flex items-center gap-1"
              onSubmit={(e) => {
                e.preventDefault();
                if (presetName.trim()) { onSaveCurrentPreset(presetName.trim()); setPresetName(""); setSavingPreset(false); }
              }}
            >
              <label htmlFor="queue-preset-name" className="sr-only">Preset name</label>
              <Input id="queue-preset-name" value={presetName} onChange={(e) => setPresetName(e.target.value)} placeholder="Preset name..." className="h-6 w-28 px-1.5 text-[11px]" autoFocus />
              <Button type="submit" size="xs" variant="ok">Save</Button>
              <Button type="button" size="xs" variant="ghost" onClick={() => { setSavingPreset(false); setPresetName(""); }}><X className="h-3 w-3" /></Button>
            </form>
          ) : (
            <button
              type="button"
              onClick={() => setSavingPreset(true)}
              title="Save active filters as a preset"
              className="inline-flex items-center gap-1 rounded-full border border-dashed border-border-strong px-2 py-0.5 text-[10.5px] text-dim transition-colors hover:border-primary-border hover:text-bright"
            >
              <BookmarkPlus className="h-3 w-3" />+ Save
            </button>
          )}
        </div>

        <div className="h-3.5 w-px bg-border" aria-hidden="true" />

        <div className="flex flex-wrap items-center gap-1" role="group" aria-label="Queue Sources">
          <button
            type="button"
            aria-pressed={allSourcesEnabled}
            onClick={onEnableAllSources}
            className={cn(
              "inline-flex items-center gap-1 rounded-md border px-2 py-0.5 text-[10.5px] font-semibold transition-colors",
              allSourcesEnabled
                ? "border-accent-brand bg-accent-active text-bright"
                : "border-border bg-deep text-muted-foreground hover:border-border-strong hover:text-foreground",
            )}
          >
            All Sources ({totalCount})
          </button>
          {(showEmptySources
            ? operationalSources
            : operationalSources.filter((src) => src.count > 0 || !src.enabled)
          ).map((src) => (
            <button
              key={src.id}
              type="button"
              onClick={() => onToggleSource(src.id)}
              aria-pressed={!allSourcesEnabled && src.enabled}
              title={`${src.label} (${src.count})`}
              className={cn(
                "inline-flex items-center gap-1 rounded-md border px-1.5 py-0.5 text-[10.5px] font-medium transition-colors",
                allSourcesEnabled
                  ? "border-border bg-card text-foreground hover:border-border-strong hover:bg-hover"
                  : src.enabled
                    ? "border-accent-brand bg-accent-active text-bright font-semibold"
                    : "border-border/60 bg-deep/40 text-dim opacity-55 line-through hover:opacity-90",
              )}
            >
              <span className="font-mono text-[10px]">{src.shortBadge}</span>
              <span className="font-mono text-[9.5px] opacity-75">({src.count})</span>
            </button>
          ))}
          {operationalSources.some((src) => src.count === 0 && src.enabled) && (
            <button
              type="button"
              onClick={() => setShowEmptySources((v) => !v)}
              className="inline-flex items-center gap-1 rounded-md border border-dashed border-border px-1.5 py-0.5 text-[10px] font-medium text-muted-foreground transition-colors hover:border-border-strong hover:text-foreground"
            >
              {showEmptySources
                ? "Hide 0-count"
                : `+${operationalSources.filter((src) => src.count === 0 && src.enabled).length} idle`}
            </button>
          )}
        </div>

        {activeFacetChips.length > 0 && (
          <div data-testid="active-filter-chips" className="flex flex-wrap items-center gap-1">
            {activeFacetChips.map((chip) => (
              <span
                key={chip.key}
                className="inline-flex items-center gap-1 rounded-full border border-cyan/45 bg-cyan-bg/35 px-2 py-0.5 text-[0.65625rem] font-medium text-cyan-bright"
              >
                <span>{chip.label}</span>
                <button
                  type="button"
                  aria-label={chip.removeLabel}
                  onClick={chip.onRemove}
                  className="rounded-full p-0.5 hover:bg-cyan/20 hover:text-bright"
                >
                  <X className="h-2.5 w-2.5" />
                </button>
              </span>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
