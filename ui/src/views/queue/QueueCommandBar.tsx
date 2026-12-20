import { useCallback, useEffect, useId, useMemo, useRef, useState, type RefObject } from "react";
import {
  BookmarkPlus, ChevronDown, ChevronsDownUp, ChevronsUpDown, Columns3,
  Layers, Search, SlidersHorizontal, X,
} from "lucide-react";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Input } from "../../components/ui/input";
import { normalizeQueueColumnOrder } from "../../lib/alertProviders";
import { isImeComposing } from "../../lib/keyboard";
import { setQueryToken } from "../../lib/queueQueryParser";
import { cn } from "../../lib/utils";
import type { QueueColKey, QueueDensity, QueueGroupBy } from "../../types";
import {
  GROUP_OPTIONS,
  QueueDisplayPopover,
  QueueFiltersPopover,
  QueueGroupPopover,
  TIMEFRAME_OPTIONS,
  anchorTriggerStyle,
  supportsNativePopoverApi,
} from "./QueueCommandPopovers";

export { GROUP_OPTIONS, TIMEFRAME_OPTIONS };
export type QueueGroupByValue = QueueGroupBy;

export interface QueueAutocompleteSuggestion {
  token: string;
  label: string;
  hint?: string;
  count?: number;
}

export interface QueueCommandBarProps {
  query: string;
  onQueryChange: (next: string) => void;
  searchInputRef?: RefObject<HTMLInputElement | null>;
  suggestions?: QueueAutocompleteSuggestion[];
  onApplySuggestion?: (suggestion: QueueAutocompleteSuggestion) => void;
  onSaveView: (label: string) => void;
  groupBy: QueueGroupByValue;
  onGroupByChange: (next: QueueGroupByValue) => void;
  groupByTenant?: boolean;
  onToggleGroupByTenant?: () => void;
  onExpandAllGroups?: () => void;
  onCollapseAllGroups?: () => void;
  selectedSeverities: string[];
  onToggleSeverity: (severity: string) => void;
  selectedVerdicts: string[];
  onToggleVerdict: (verdict: string) => void;
  availableSites: string[];
  selectedSites: string[];
  onToggleSite: (site: string) => void;
  tenants?: readonly string[];
  tenantFilter?: string;
  onTenantFilterChange?: (tenantId: string) => void;
  selectedTenants?: string[];
  timeframe: string;
  customFrom?: string;
  customTo?: string;
  onTimeframeChange: (tf: string) => void;
  onCustomFromChange?: (val: string) => void;
  onCustomToChange?: (val: string) => void;
  onResetFilters: () => void;
  viewMode: "table" | "split";
  visibleCols: Record<QueueColKey, boolean>;
  columnOrder?: QueueColKey[];
  onToggleColumn: (col: QueueColKey) => void;
  onMoveColumn?: (col: QueueColKey, direction: -1 | 1) => void;
  onResetColumns: () => void;
  density: QueueDensity;
  onDensityChange: (d: QueueDensity) => void;
  autoAdvance: boolean;
  onToggleAutoAdvance: () => void;
  showSparkline: boolean;
  onToggleSparkline: () => void;
  onOpenShiftHandoff?: () => void;
}

type OpenPopover = "group" | "filters" | "display" | null;

function replaceTrailingToken(query: string, token: string): string {
  const trimmedRight = query.replace(/\s+$/, "");
  if (!trimmedRight || query.endsWith(" ")) {
    return trimmedRight ? `${trimmedRight} ${token} ` : `${token} `;
  }
  const lastSpace = trimmedRight.lastIndexOf(" ");
  const prefix = lastSpace >= 0 ? `${trimmedRight.slice(0, lastSpace + 1)}` : "";
  return `${prefix}${token} `;
}

export function QueueCommandBar({
  query, onQueryChange, searchInputRef: externalInputRef, suggestions = [],
  onApplySuggestion, onSaveView, groupBy, onGroupByChange, groupByTenant = true, onToggleGroupByTenant, onExpandAllGroups, onCollapseAllGroups,
  selectedSeverities, onToggleSeverity, selectedVerdicts, onToggleVerdict,
  availableSites, selectedSites, onToggleSite, tenants, tenantFilter = "__all__",
  onTenantFilterChange, selectedTenants = [], timeframe, customFrom = "", customTo = "",
  onTimeframeChange, onCustomFromChange, onCustomToChange, onResetFilters,
  viewMode, visibleCols, columnOrder, onToggleColumn, onMoveColumn, onResetColumns,
  density, onDensityChange, autoAdvance, onToggleAutoAdvance,
  showSparkline, onToggleSparkline, onOpenShiftHandoff,
}: QueueCommandBarProps) {
  const baseId = useId().replace(/[^a-zA-Z0-9_-]/g, "");
  const groupPopoverId = `qcmd-group-${baseId}`;
  const filtersPopoverId = `qcmd-filters-${baseId}`;
  const displayPopoverId = `qcmd-display-${baseId}`;

  const internalInputRef = useRef<HTMLInputElement | null>(null);
  const inputRef = externalInputRef ?? internalInputRef;
  const barRef = useRef<HTMLDivElement | null>(null);
  const groupBtnRef = useRef<HTMLButtonElement | null>(null);
  const filtersBtnRef = useRef<HTMLButtonElement | null>(null);
  const displayBtnRef = useRef<HTMLButtonElement | null>(null);
  const suppressNextClickRef = useRef<OpenPopover>(null);

  const [openPopover, setOpenPopover] = useState<OpenPopover>(null);
  const [acOpen, setAcOpen] = useState(false);
  const [acIndex, setAcIndex] = useState(0);
  const [savingView, setSavingView] = useState(false);
  const [viewNameDraft, setViewNameDraft] = useState("");
  const orderedColKeys = useMemo(() => normalizeQueueColumnOrder(columnOrder), [columnOrder]);
  const activeGroupLabel = GROUP_OPTIONS.find((g) => g.value === groupBy)?.label ?? "None";

  const hasActiveTenantFilter = Boolean(tenantFilter && tenantFilter !== "__all__");
  const tenantFilterCount = selectedTenants.length > 0 ? selectedTenants.length : hasActiveTenantFilter ? 1 : 0;
  const activeFilterCount =
    selectedSeverities.length +
    selectedVerdicts.length +
    selectedSites.length +
    tenantFilterCount +
    (timeframe && timeframe !== "any" ? 1 : 0);

  const handleTenantDropdownChange = useCallback(
    (nextTenant: string) => {
      if (onTenantFilterChange) {
        onTenantFilterChange(nextTenant);
      } else {
        onQueryChange(setQueryToken(query, "tenant", nextTenant === "__all__" ? [] : [nextTenant === "__unscoped__" ? "unscoped" : nextTenant]));
      }
    },
    [onTenantFilterChange, onQueryChange, query],
  );

  const handleTriggerPointerDown = useCallback(
    (id: Exclude<OpenPopover, null>) => {
      if (supportsNativePopoverApi() && openPopover === id) {
        suppressNextClickRef.current = id;
      }
    },
    [openPopover],
  );

  const handleTriggerClick = useCallback((id: Exclude<OpenPopover, null>) => {
    if (suppressNextClickRef.current === id) {
      suppressNextClickRef.current = null;
      setOpenPopover(null);
      return;
    }
    suppressNextClickRef.current = null;
    setOpenPopover((p) => (p === id ? null : id));
  }, []);

  const closePopover = useCallback(() => setOpenPopover(null), []);

  useEffect(() => { if (acIndex >= suggestions.length) setAcIndex(0); }, [acIndex, suggestions.length]);

  useEffect(() => {
    if (!openPopover && !acOpen) return;
    const nativePopover = supportsNativePopoverApi();
    const onMouseDown = (e: MouseEvent) => {
      if (barRef.current && !barRef.current.contains(e.target as Node)) {
        if (!nativePopover) setOpenPopover(null);
        setAcOpen(false);
      }
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key !== "Escape") return;
      if (acOpen) { e.stopPropagation(); setAcOpen(false); return; }
      if (openPopover && !nativePopover) { e.stopPropagation(); setOpenPopover(null); }
    };
    document.addEventListener("mousedown", onMouseDown);
    document.addEventListener("keydown", onKeyDown);
    return () => {
      document.removeEventListener("mousedown", onMouseDown);
      document.removeEventListener("keydown", onKeyDown);
    };
  }, [openPopover, acOpen]);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key !== "/" || e.metaKey || e.ctrlKey || e.altKey) return;
      const target = e.target as HTMLElement | null;
      const tag = target?.tagName?.toLowerCase();
      if (tag === "input" || tag === "textarea" || tag === "select" || target?.isContentEditable) return;
      e.preventDefault();
      inputRef.current?.focus();
    };
    document.addEventListener("keydown", onKeyDown);
    return () => document.removeEventListener("keydown", onKeyDown);
  }, [inputRef]);

  function selectSuggestion(item: QueueAutocompleteSuggestion) {
    if (onApplySuggestion) onApplySuggestion(item);
    else onQueryChange(replaceTrailingToken(query, item.token));
    setAcOpen(false);
    inputRef.current?.focus();
  }

  function handleSaveViewCommit() {
    const trimmed = viewNameDraft.trim();
    if (!trimmed) { setSavingView(false); return; }
    onSaveView(trimmed);
    setViewNameDraft("");
    setSavingView(false);
  }

  return (
    <div
      ref={barRef}
      data-testid="queue-command-bar"
      style={{ containerType: "inline-size" }}
      className="relative z-20 flex min-h-[48px] shrink-0 flex-wrap items-center gap-2 bg-transparent px-4 py-2"
    >
      {/* Flex-1 Freeform Query Input + Autocomplete + Save View */}
      <div className="relative flex min-w-[180px] flex-1 items-center gap-1">
        <div className="relative min-w-0 flex-1">
          <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-dim" aria-hidden="true" />
          <Input
            ref={inputRef}
            type="text"
            value={query}
            onChange={(e) => { onQueryChange(e.target.value); setAcOpen(true); setAcIndex(0); }}
            onFocus={() => { if (suggestions.length > 0) setAcOpen(true); }}
            onKeyDown={(e) => {
              if (isImeComposing(e)) return;
              if (acOpen && suggestions.length > 0) {
                if (e.key === "ArrowDown") { e.preventDefault(); setAcIndex((i) => (i + 1) % suggestions.length); return; }
                if (e.key === "ArrowUp") { e.preventDefault(); setAcIndex((i) => (i - 1 + suggestions.length) % suggestions.length); return; }
                if (e.key === "Enter" || e.key === "Tab") {
                  e.preventDefault();
                  const chosen = suggestions[acIndex] ?? suggestions[0];
                  if (chosen) selectSuggestion(chosen);
                  return;
                }
              }
              if (e.key === "Escape" && acOpen) { e.preventDefault(); e.stopPropagation(); setAcOpen(false); }
            }}
            placeholder="Filter queue..."
            aria-label="Filter queue alerts"
            aria-autocomplete="list"
            aria-expanded={acOpen && suggestions.length > 0}
            maxLength={512}
            autoComplete="off"
            className="h-8 w-full rounded-lg border-border-rim bg-input-bg pl-8 pr-7 text-xs placeholder:text-dim focus-visible:border-accent-brand"
          />
          {query.length > 0 && (
            <button
              type="button"
              aria-label="Clear query"
              onClick={() => { onQueryChange(""); setAcOpen(false); inputRef.current?.focus(); }}
              className="absolute right-1.5 top-1/2 inline-flex h-4 w-4 -translate-y-1/2 items-center justify-center rounded text-dim hover:bg-hover hover:text-bright"
            >
              <X className="h-3 w-3" aria-hidden="true" />
            </button>
          )}

          {acOpen && suggestions.length > 0 && (
            <div
              role="listbox"
              aria-label="Query suggestions"
              className="sl-scroll-thin absolute left-0 right-0 top-full z-40 mt-1 max-h-56 overflow-y-auto rounded-md border border-border bg-card p-1 shadow-lg"
            >
              {suggestions.slice(0, 12).map((s, idx) => (
                <button
                  key={`${s.token}-${idx}`}
                  type="button"
                  role="option"
                  aria-selected={idx === acIndex}
                  onMouseDown={(e) => { e.preventDefault(); selectSuggestion(s); }}
                  onMouseEnter={() => setAcIndex(idx)}
                  className={cn(
                    "flex w-full items-center gap-2 rounded px-2 py-1 text-left text-xs",
                    idx === acIndex ? "bg-accent-active text-bright" : "text-foreground hover:bg-hover/70",
                  )}
                >
                  <code className="font-mono text-[0.6875rem] text-cyan-bright">{s.label}</code>
                  {s.hint && <span className="min-w-0 flex-1 truncate text-[0.6875rem] text-dim">{s.hint}</span>}
                  {typeof s.count === "number" && (
                    <span className="ml-auto font-mono text-[0.625rem] text-muted-foreground tabular-nums">{s.count}</span>
                  )}
                </button>
              ))}
            </div>
          )}
        </div>

        {query.trim().length > 0 && (savingView ? (
          <div className="flex shrink-0 items-center gap-1">
            <Input
              autoFocus
              value={viewNameDraft}
              onChange={(e) => setViewNameDraft(e.target.value)}
              placeholder="View name..."
              aria-label="Saved view name"
              maxLength={64}
              className="h-7 w-28 px-2 text-xs"
              onKeyDown={(e) => {
                if (isImeComposing(e)) return;
                if (e.key === "Enter") { e.preventDefault(); handleSaveViewCommit(); }
                else if (e.key === "Escape") { e.preventDefault(); setSavingView(false); setViewNameDraft(""); }
              }}
            />
            <Button type="button" size="sm" variant="secondary" className="h-7 px-2 text-[0.6875rem]" onClick={handleSaveViewCommit}>
              Save
            </Button>
          </div>
        ) : (
          <Button
            type="button" size="sm" variant="ghost" onClick={() => setSavingView(true)}
            className="h-7 shrink-0 gap-1 px-2 text-[0.6875rem] text-muted-foreground hover:text-bright"
            title="Save query as a Saved View"
          >
            <BookmarkPlus className="h-3.5 w-3.5" aria-hidden="true" />
            <span className="hidden @[540px]:inline">Save</span>
          </Button>
        ))}
      </div>

      {/* Right Controls — compact pills matching Adaline mockup, wrapping cleanly in narrow Split mode */}
      <div className="flex shrink-0 flex-wrap items-center gap-1.5">
        {onToggleGroupByTenant && (
          <button
            type="button"
            data-testid="queue-group-by-tenant-toggle"
            aria-pressed={groupByTenant}
            onClick={onToggleGroupByTenant}
            className={cn(
              "inline-flex h-7 items-center gap-1.5 rounded-full px-2.5 text-[0.6875rem] font-medium transition-colors",
              groupByTenant ? "bg-purple-bg text-cyan-bright ring-1 ring-inset ring-border-rim" : "bg-surface/60 text-muted-foreground hover:text-bright",
            )}
          >
            <span>By Tenant</span>
            <span className={cn("font-mono text-[0.59375rem] font-bold uppercase", groupByTenant ? "text-ok" : "text-dim")}>
              {groupByTenant ? "ON" : "OFF"}
            </span>
          </button>
        )}
        <button
          type="button"
          data-testid="queue-ioc-clusters-toggle"
          aria-pressed={groupBy === "clusters"}
          onClick={() => onGroupByChange(groupBy === "clusters" ? "none" : "clusters")}
          className={cn(
            "inline-flex h-7 items-center gap-1.5 rounded-full px-2.5 text-[0.6875rem] font-medium transition-colors",
            groupBy === "clusters" ? "bg-purple-bg text-cyan-bright ring-1 ring-inset ring-border-rim" : "bg-surface/60 text-muted-foreground hover:text-bright",
          )}
        >
          <span>IOC Clusters</span>
          <span className={cn("font-mono text-[0.59375rem] font-bold uppercase", groupBy === "clusters" ? "text-ok" : "text-dim")}>
            {groupBy === "clusters" ? "ON" : "OFF"}
          </span>
        </button>
        {/* Group By Selector */}
        <div className="relative">
          <Button
            ref={groupBtnRef}
            type="button" size="sm" variant={groupBy !== "none" ? "secondary" : "ghost"}
            aria-expanded={openPopover === "group"} aria-controls={groupPopoverId} aria-label="Group alerts by"
            style={anchorTriggerStyle(`--${groupPopoverId}`)}
            onPointerDown={() => handleTriggerPointerDown("group")}
            onClick={() => handleTriggerClick("group")}
            className="h-7 gap-1 px-2 text-[0.6875rem]"
          >
            <Layers className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
            <span className="hidden @[620px]:inline">Group:</span>
            <span className="max-w-[92px] truncate font-semibold">{activeGroupLabel}</span>
            <ChevronDown className="h-3 w-3 shrink-0 text-dim" aria-hidden="true" />
          </Button>

          {openPopover === "group" && (
            <QueueGroupPopover
              id={groupPopoverId}
              anchorName={`--${groupPopoverId}`}
              triggerRef={groupBtnRef}
              groupBy={groupBy}
              onSelect={onGroupByChange}
              onClose={closePopover}
            />
          )}
        </div>

        {/* Expand / Collapse All Groups (shown only when grouped and wired) */}
        {groupBy !== "none" && (onExpandAllGroups || onCollapseAllGroups) && (
          <div className="flex items-center gap-0.5">
            {onExpandAllGroups && (
              <Button
                type="button" size="sm" variant="ghost"
                data-testid="queue-expand-all-groups"
                aria-label="Expand all groups"
                title="Expand all groups"
                onClick={onExpandAllGroups}
                className="h-7 w-7 px-0 text-dim hover:text-bright"
              >
                <ChevronsUpDown className="h-3.5 w-3.5" aria-hidden="true" />
              </Button>
            )}
            {onCollapseAllGroups && (
              <Button
                type="button" size="sm" variant="ghost"
                data-testid="queue-collapse-all-groups"
                aria-label="Collapse all groups"
                title="Collapse all groups"
                onClick={onCollapseAllGroups}
                className="h-7 w-7 px-0 text-dim hover:text-bright"
              >
                <ChevronsDownUp className="h-3.5 w-3.5" aria-hidden="true" />
              </Button>
            )}
          </div>
        )}

        {/* Filters Popover */}
        <div className="relative">
          <Button
            ref={filtersBtnRef}
            type="button" size="sm" variant={activeFilterCount > 0 ? "secondary" : "ghost"}
            aria-expanded={openPopover === "filters"} aria-controls={filtersPopoverId}
            style={anchorTriggerStyle(`--${filtersPopoverId}`)}
            onPointerDown={() => handleTriggerPointerDown("filters")}
            onClick={() => handleTriggerClick("filters")}
            className="h-7 gap-1 px-2 text-[0.6875rem]"
          >
            <SlidersHorizontal className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
            <span className="hidden @[520px]:inline">Filters</span>
            {activeFilterCount > 0 && <Badge variant="default" className="h-4 px-1 text-[0.59375rem]">{activeFilterCount}</Badge>}
          </Button>

          {openPopover === "filters" && (
            <QueueFiltersPopover
              id={filtersPopoverId}
              anchorName={`--${filtersPopoverId}`}
              triggerRef={filtersBtnRef}
              selectedSeverities={selectedSeverities}
              onToggleSeverity={onToggleSeverity}
              selectedVerdicts={selectedVerdicts}
              onToggleVerdict={onToggleVerdict}
              availableSites={availableSites}
              selectedSites={selectedSites}
              onToggleSite={onToggleSite}
              tenants={tenants}
              tenantFilter={tenantFilter}
              onTenantChange={tenants?.length ? handleTenantDropdownChange : undefined}
              timeframe={timeframe}
              customFrom={customFrom}
              customTo={customTo}
              onTimeframeChange={onTimeframeChange}
              onCustomFromChange={onCustomFromChange}
              onCustomToChange={onCustomToChange}
              onResetFilters={onResetFilters}
              onClose={closePopover}
            />
          )}
        </div>

        {/* Display Popover */}
        <div className="relative">
          <Button
            ref={displayBtnRef}
            type="button" size="sm" variant="ghost"
            aria-expanded={openPopover === "display"} aria-controls={displayPopoverId}
            style={anchorTriggerStyle(`--${displayPopoverId}`)}
            onPointerDown={() => handleTriggerPointerDown("display")}
            onClick={() => handleTriggerClick("display")}
            className="h-7 gap-1 px-2 text-[0.6875rem]"
          >
            <Columns3 className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
            <span className="hidden @[520px]:inline">Display</span>
            <ChevronDown className="h-3 w-3 shrink-0 text-dim" aria-hidden="true" />
          </Button>

          {openPopover === "display" && (
            <QueueDisplayPopover
              id={displayPopoverId}
              anchorName={`--${displayPopoverId}`}
              triggerRef={displayBtnRef}
              viewMode={viewMode}
              visibleCols={visibleCols}
              orderedColKeys={orderedColKeys}
              onToggleColumn={onToggleColumn}
              onMoveColumn={onMoveColumn}
              onResetColumns={onResetColumns}
              density={density}
              onDensityChange={onDensityChange}
              autoAdvance={autoAdvance}
              onToggleAutoAdvance={onToggleAutoAdvance}
              showSparkline={showSparkline}
              onToggleSparkline={onToggleSparkline}
              onOpenShiftHandoff={onOpenShiftHandoff}
              onClose={closePopover}
            />
          )}
        </div>
      </div>
    </div>
  );
}
