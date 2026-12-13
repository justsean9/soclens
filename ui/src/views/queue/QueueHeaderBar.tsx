import { useEffect, useMemo, useRef, useState, type RefObject } from "react";
import {
  ArrowDown, ArrowUp, BookmarkPlus, ClipboardList, Columns3, FastForward, Loader2, MessageSquare, PanelRight,
  RefreshCw, RotateCcw, Rows3, SlidersHorizontal, Sparkles, X,
} from "lucide-react";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Checkbox } from "../../components/ui/checkbox";
import { Input } from "../../components/ui/input";
import {
  DEFAULT_QUEUE_COLUMN_ORDER, DEFAULT_VISIBLE_QUEUE_COLS, normalizeQueueColumnOrder,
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
  copilotOpen: boolean;
  copilotMode: QueueCopilotMode;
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
  onToggleCopilot: () => void;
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
  copilotOpen, copilotMode, searchInputRef, onSelectPreset, onSaveCurrentPreset,
  onDeleteCustomPreset, onToggleSource, onEnableAllSources, onTimeframeChange,
  onCustomFromChange, onCustomToChange, onSearchChange, onTenantFilterChange,
  onSeverityChange, onLifecycleChange, onVerdictFilterChange, onToggleColumn,
  onMoveColumn, onResetColumns, onDensityChange, onToggleAutoAdvance, onToggleCopilot,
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
  const copilotLabel = copilotOpen ? (copilotMode === "docked" ? "Dock AI" : "Hover AI") : "Open AI";
  const cycleDensity = () => onDensityChange(DENSITIES[(DENSITIES.indexOf(density) + 1) % DENSITIES.length]);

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

  const activeFacetCount = activeFacetChips.length;
  const hasAnyFilter = Boolean(activePresetId || !allSourcesEnabled || search.trim() || activeFacetCount > 0);

  return (
    <div data-testid="queue-header-bar" className="shrink-0 border-b border-border">
      {/* Row 1: Queue Title + Uniform Action Toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border bg-bar px-3 py-1.5">
        <div className="flex min-w-0 items-center gap-2">
          <strong className="shrink-0 text-xs text-bright">Unified Security Queue</strong>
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

        <div className="flex flex-wrap items-center gap-1.5">
          <Button type="button" variant={copilotOpen ? "cyan" : "outline"} size="xs" className="sl-win98-btn" onClick={onToggleCopilot} title="Toggle AI Copilot (i) · Float/Dock (Ctrl/Cmd+Shift+D)">
            {copilotMode === "docked" && copilotOpen ? <PanelRight className="h-3 w-3" /> : copilotOpen ? <Sparkles className="h-3 w-3" /> : <MessageSquare className="h-3 w-3" />}
            <span>{copilotLabel}</span>
          </Button>
          <Button type="button" variant="outline" size="xs" className="sl-win98-btn hidden capitalize sm:inline-flex" onClick={cycleDensity} title="Cycle row density">
            <Rows3 className="h-3 w-3" />
            <span>{density}</span>
          </Button>
          <Button type="button" variant={autoAdvance ? "ok" : "outline"} size="xs" className="sl-win98-btn" onClick={onToggleAutoAdvance} aria-pressed={autoAdvance} title="Auto-advance to next open alert on closeout">
            <FastForward className="h-3 w-3" /><span className="hidden md:inline">Auto-Advance</span>
          </Button>
          {onOpenShiftHandoff && (
            <Button type="button" variant="outline" size="xs" className="sl-win98-btn" onClick={onOpenShiftHandoff} title="Open SLA settings and Shift Handoff digest">
              <ClipboardList className="h-3 w-3" /><span className="hidden md:inline">Shift Handoff</span>
            </Button>
          )}

          <div className="relative" ref={colsPopoverRef}>
            <Button type="button" variant="outline" size="xs" className="sl-win98-btn" aria-expanded={colsOpen} onClick={() => { setColsOpen((v) => !v); setFiltersOpen(false); }}>
              <Columns3 className="h-3 w-3" />Columns &amp; View ▾
            </Button>

            {colsOpen && (
              <div className="sl-popover absolute right-0 top-full z-40 mt-1 w-72 rounded-md border border-border-strong bg-popover p-2.5 shadow-2xl">
                <div className="mb-1.5 flex items-center justify-between text-[0.6875rem] font-bold text-bright">
                  <span>Visible Columns</span>
                  <button type="button" onClick={onResetColumns} className="text-[0.65625rem] text-accent-bright hover:underline">Reset</button>
                </div>
                <div className="grid grid-cols-1 gap-1 text-[0.6875rem]">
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
                <div className="mt-1.5 text-[0.625rem] text-dim">Tip: You can also drag table column headers to reorder.</div>
                <div className="mt-2 border-t border-border pt-2">
                  <div className="mb-1 text-[0.65625rem] font-semibold text-muted-foreground">Row Density</div>
                  <div className="flex gap-1">
                    {DENSITIES.map((d) => (
                      <Button key={d} type="button" size="xs" variant={density === d ? "default" : "outline"} onClick={() => onDensityChange(d)} className="capitalize">
                        {d}
                      </Button>
                    ))}
                  </div>
                </div>
              </div>
            )}
          </div>

          <Button
            type="button"
            variant="outline"
            size="xs"
            className="sl-win98-btn"
            disabled={syncing}
            onClick={onRefreshQueue}
            title="Reload Queue alerts from configured connectors"
          >
            <RefreshCw className={cn("h-3 w-3", syncing && "animate-spin")} />{syncing ? "Syncing..." : "Refresh Queue"}
          </Button>
          <Button
            type="button"
            variant={hasAnyFilter ? "secondary" : "outline"}
            size="xs"
            className="sl-win98-btn"
            onClick={onResetFilters}
          >
            <RotateCcw className="h-3 w-3" />Reset Filters
          </Button>
        </div>
      </div>

      {/* Row 2: Pane-Scoped Search + Compact Filters Popover + Saved Views + Sources */}
      <div className="space-y-1.5 bg-header px-3 py-1.5">
        {/* Search + Filters Popover + Saved Views */}
        <div className="flex flex-wrap items-center gap-1.5">
          <div className="min-w-[180px] flex-1">
            <Input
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
                  <label className="block space-y-1">
                    <span className="text-[0.625rem] font-semibold uppercase tracking-wider text-dim">Tenant / FI</span>
                    <select aria-label="Tenant / FI" value={tenantFilter} onChange={(e) => onTenantFilterChange(e.target.value)} className={SELECT_CLS}>
                      <option value="__all__">Tenant / FI: All ({tenants.length})</option>
                      {tenants.map((t) => <option key={t} value={t}>Tenant: {t}</option>)}
                    </select>
                  </label>

                  <div className="grid grid-cols-2 gap-2">
                    <label className="block space-y-1">
                      <span className="text-[0.625rem] font-semibold uppercase tracking-wider text-dim">Severity</span>
                      <select aria-label="Severity" value={severity} onChange={(e) => onSeverityChange(e.target.value)} className={SELECT_CLS}>
                        <option value="ALL">Severity: All</option>
                        <option value="Critical">Critical</option>
                        <option value="High">High</option>
                        <option value="Medium">Medium</option>
                        <option value="Low">Low</option>
                      </select>
                    </label>
                    <label className="block space-y-1">
                      <span className="text-[0.625rem] font-semibold uppercase tracking-wider text-dim">Lifecycle</span>
                      <select aria-label="Lifecycle" value={lifecycle} onChange={(e) => onLifecycleChange(e.target.value)} className={SELECT_CLS}>
                        <option value="ALL">Lifecycle: All</option>
                        <option value="OPEN">Open / In Progress</option>
                        <option value="CLOSED">Closed / Resolved</option>
                      </select>
                    </label>
                  </div>

                  <div className="grid grid-cols-2 gap-2">
                    <label className="block space-y-1">
                      <span className="text-[0.625rem] font-semibold uppercase tracking-wider text-dim">AI Verdict</span>
                      <select aria-label="AI Verdict" value={verdictFilter} onChange={(e) => onVerdictFilterChange(e.target.value)} className={SELECT_CLS}>
                        <option value="__all__">AI Verdict: All</option>
                        <option value="true_positive">True Positive / Threat</option>
                        <option value="false_positive">False Positive / Clean</option>
                        <option value="benign_positive">Benign / Spam</option>
                        <option value="suspicious">Suspicious</option>
                        <option value="undetermined">Undetermined / Untriaged</option>
                      </select>
                    </label>
                    <label className="block space-y-1">
                      <span className="text-[0.625rem] font-semibold uppercase tracking-wider text-dim">Timeframe</span>
                      <select aria-label="Queue Timeframe" value={timeframe} onChange={(e) => onTimeframeChange(e.target.value)} className={SELECT_CLS}>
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
                    </label>
                  </div>

                  {timeframe === "custom" && (
                    <div className="grid grid-cols-2 gap-2 pt-0.5">
                      <Input type="date" aria-label="Custom start date" value={customFrom} onChange={(e) => onCustomFromChange(e.target.value)} className="h-7 text-[0.6875rem]" />
                      <Input type="date" aria-label="Custom end date" value={customTo} onChange={(e) => onCustomToChange(e.target.value)} className="h-7 text-[0.6875rem]" />
                    </div>
                  )}
                </div>
              </div>
            )}
          </div>
        </div>

        {/* Removable Active Facet Chips */}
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

        {/* Quick Views / Saved Presets */}
        <div className="flex flex-wrap items-center gap-1" role="group" aria-label="Saved Filter Presets">
          {presets.map((preset) => {
            const active = preset.id === activePresetId;
            return (
              <div key={preset.id} className="inline-flex items-center">
                <button
                  type="button" onClick={() => onSelectPreset(preset.id)} title={preset.description || preset.label}
                  className={cn(
                    "inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-[0.65625rem] font-medium transition-colors",
                    active ? "border-primary-border bg-accent-active text-bright" : "border-border bg-deep/70 text-muted-foreground hover:border-border-strong hover:text-foreground",
                    !preset.builtin && "rounded-r-none border-r-0",
                  )}
                >
                  <span>{PRESET_SHORT[preset.id] ?? preset.label}</span>
                  <span className="font-mono text-[0.59375rem] opacity-75">{preset.count}</span>
                </button>
                {!preset.builtin && (
                  <button
                    type="button" aria-label={`Delete preset ${preset.label}`} onClick={() => onDeleteCustomPreset(preset.id)}
                    className="inline-flex h-6 w-6 items-center justify-center rounded-r-full border border-border bg-deep/70 text-[0.625rem] text-dim hover:text-destructive-bright"
                  >
                    <X className="h-2.5 w-2.5" />
                  </button>
                )}
              </div>
            );
          })}

          {savingPreset ? (
            <form className="inline-flex items-center gap-1" onSubmit={(e) => {
              e.preventDefault();
              if (presetName.trim()) { onSaveCurrentPreset(presetName.trim()); setPresetName(""); setSavingPreset(false); }
            }}>
              <Input aria-label="New preset name" value={presetName} onChange={(e) => setPresetName(e.target.value)} placeholder="Preset name..." className="h-6 w-28 px-1.5 text-[0.6875rem]" autoFocus />
              <Button type="submit" size="xs" variant="ok">Save</Button>
              <Button type="button" size="xs" variant="ghost" aria-label="Cancel preset name" onClick={() => { setSavingPreset(false); setPresetName(""); }}><X className="h-3 w-3" /></Button>
            </form>
          ) : (
            <button
              type="button" onClick={() => setSavingPreset(true)} title="Save active filters as a preset"
              className="inline-flex items-center gap-1 rounded-full border border-dashed border-border-strong px-2 py-0.5 text-[0.65625rem] text-dim transition-colors hover:border-primary-border hover:text-bright"
            >
              <BookmarkPlus className="h-3 w-3" />+ Save
            </button>
          )}
        </div>

        {/* Sources Strip */}
        <div className="flex flex-wrap items-center gap-1">
          <span className="mr-0.5 text-[0.625rem] font-bold uppercase tracking-wider text-dim">Sources:</span>
          <button
            type="button" onClick={onEnableAllSources}
            className={cn(
              "inline-flex items-center gap-1 rounded-md border px-2 py-0.5 text-[0.65625rem] font-semibold transition-colors",
              allSourcesEnabled ? "border-primary-border bg-accent-active text-bright" : "border-border bg-deep text-muted-foreground hover:border-border-strong hover:text-foreground",
            )}
          >
            All Sources ({totalCount})
          </button>
          {(showEmptySources
            ? sources
            : sources.filter((src) => src.count > 0 || !src.enabled)
          ).map((src) => (
            <button
              key={src.id} type="button" onClick={() => onToggleSource(src.id)} aria-pressed={src.enabled}
              className={cn(
                "inline-flex items-center gap-1 rounded-md border px-1.5 py-0.5 text-[0.65625rem] font-medium transition-colors",
                allSourcesEnabled
                  ? "border-border bg-card text-foreground hover:border-border-strong hover:bg-hover"
                  : src.enabled
                    ? "border-accent-brand bg-accent-active text-bright"
                    : "border-border/60 bg-deep/40 text-dim opacity-55 line-through hover:opacity-90",
              )}
            >
              <span className="font-mono text-[0.5625rem] text-dim">{src.shortBadge}</span>
              <span>{src.label}</span>
              <span className="font-mono text-[0.59375rem] opacity-75">({src.count})</span>
            </button>
          ))}
          {sources.some((src) => src.count === 0 && src.enabled) && (
            <button
              type="button"
              onClick={() => setShowEmptySources((v) => !v)}
              className="inline-flex items-center gap-1 rounded-md border border-dashed border-border px-1.5 py-0.5 text-[0.625rem] font-medium text-muted-foreground transition-colors hover:border-border-strong hover:text-foreground"
            >
              {showEmptySources
                ? "Hide 0-count"
                : `+${sources.filter((src) => src.count === 0 && src.enabled).length} idle`}
            </button>
          )}
        </div>
      </div>
    </div>
  );
}
