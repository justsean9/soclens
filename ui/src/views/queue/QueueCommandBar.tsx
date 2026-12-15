import { useEffect, useMemo, useRef, useState, type RefObject } from "react";
import {
  Activity, ArrowDown, ArrowUp, BookmarkPlus, Check, ChevronDown,
  ClipboardList, Columns3, FastForward, Layers, RotateCcw, Search,
  SlidersHorizontal, X,
} from "lucide-react";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Checkbox } from "../../components/ui/checkbox";
import { Input } from "../../components/ui/input";
import { normalizeQueueColumnOrder } from "../../lib/alertProviders";
import { isImeComposing } from "../../lib/keyboard";
import { cn } from "../../lib/utils";
import type { QueueColKey, QueueDensity } from "../../types";
import { QUEUE_COLUMN_DEFS } from "./QueueHeaderBar";

export type QueueGroupByValue =
  | "none" | "clusters" | "site" | "site_prefix" | "tenant"
  | "source" | "severity" | "verdict" | "rule" | "owner";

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
  selectedSeverities: string[];
  onToggleSeverity: (severity: string) => void;
  selectedVerdicts: string[];
  onToggleVerdict: (verdict: string) => void;
  availableSites: string[];
  selectedSites: string[];
  onToggleSite: (site: string) => void;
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

const GROUP_OPTIONS: { value: QueueGroupByValue; label: string }[] = [
  { value: "none", label: "None" }, { value: "clusters", label: "Auto-Clusters" },
  { value: "site", label: "Site" }, { value: "site_prefix", label: "Site Prefix" },
  { value: "tenant", label: "Tenant" }, { value: "source", label: "Source" },
  { value: "severity", label: "Severity" }, { value: "verdict", label: "AI Verdict" },
  { value: "rule", label: "Rule / Title" }, { value: "owner", label: "Owner" },
];
const SEVERITY_OPTIONS = [
  { value: "critical", label: "Critical" }, { value: "high", label: "High" },
  { value: "medium", label: "Medium" }, { value: "low", label: "Low" },
];
const VERDICT_OPTIONS = [
  { value: "true_positive", label: "True Positive" }, { value: "false_positive", label: "False Positive" },
  { value: "benign_positive", label: "Benign / Spam" }, { value: "suspicious", label: "Suspicious" },
  { value: "untriaged", label: "Untriaged" },
];
const TIMEFRAME_OPTIONS = [
  { value: "last_15m", label: "Last 15m" }, { value: "last_1h", label: "Last 1h" },
  { value: "last_4h", label: "Last 4h" }, { value: "last_24h", label: "Last 24h" },
  { value: "last_48h", label: "Last 48h" }, { value: "last_7d", label: "Last 7d" },
  { value: "last_30d", label: "Last 30d" }, { value: "custom", label: "Custom Range" },
];

const DENSITIES: QueueDensity[] = ["compact", "comfortable", "spacious"];
const COL_DEF_BY_KEY = Object.fromEntries(
  QUEUE_COLUMN_DEFS.map((c) => [c.key, c]),
) as Record<QueueColKey, (typeof QUEUE_COLUMN_DEFS)[number]>;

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
  onApplySuggestion, onSaveView, groupBy, onGroupByChange,
  selectedSeverities, onToggleSeverity, selectedVerdicts, onToggleVerdict,
  availableSites, selectedSites, onToggleSite, timeframe, customFrom = "", customTo = "",
  onTimeframeChange, onCustomFromChange, onCustomToChange, onResetFilters,
  viewMode, visibleCols, columnOrder, onToggleColumn, onMoveColumn, onResetColumns,
  density, onDensityChange, autoAdvance, onToggleAutoAdvance,
  showSparkline, onToggleSparkline, onOpenShiftHandoff,
}: QueueCommandBarProps) {
  const internalInputRef = useRef<HTMLInputElement | null>(null);
  const inputRef = externalInputRef ?? internalInputRef;
  const barRef = useRef<HTMLDivElement | null>(null);

  const [openPopover, setOpenPopover] = useState<OpenPopover>(null);
  const [acOpen, setAcOpen] = useState(false);
  const [acIndex, setAcIndex] = useState(0);
  const [savingView, setSavingView] = useState(false);
  const [viewNameDraft, setViewNameDraft] = useState("");
  const orderedColKeys = useMemo(() => normalizeQueueColumnOrder(columnOrder), [columnOrder]);
  const activeGroupLabel = GROUP_OPTIONS.find((g) => g.value === groupBy)?.label ?? "None";
  const activeFilterCount = selectedSeverities.length + selectedVerdicts.length + selectedSites.length + (timeframe && timeframe !== "last_7d" ? 1 : 0);

  useEffect(() => { if (acIndex >= suggestions.length) setAcIndex(0); }, [acIndex, suggestions.length]);

  useEffect(() => {
    if (!openPopover && !acOpen) return;
    const onMouseDown = (e: MouseEvent) => {
      if (barRef.current && !barRef.current.contains(e.target as Node)) {
        setOpenPopover(null);
        setAcOpen(false);
      }
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key !== "Escape") return;
      if (acOpen) { e.stopPropagation(); setAcOpen(false); return; }
      if (openPopover) { e.stopPropagation(); setOpenPopover(null); }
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
      className="relative z-20 flex h-10 shrink-0 items-center gap-1.5 border-b border-border bg-bar/70 px-3"
    >
      {/* Flex-1 Freeform Query Input + Autocomplete + Save View */}
      <div className="relative flex min-w-0 flex-1 items-center gap-1">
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
            placeholder="Filter queue: mdr-*, site:globex-*, sev:crit,high -verdict:fp ... (/)"
            aria-label="Filter queue alerts"
            aria-autocomplete="list"
            aria-expanded={acOpen && suggestions.length > 0}
            maxLength={512}
            autoComplete="off"
            className="h-7 w-full border-border/80 bg-deep pl-8 pr-7 text-xs placeholder:text-dim"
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

      {/* Right Controls — single-line, never wrap */}
      <div className="flex shrink-0 items-center gap-1">
        {/* Group By Selector */}
        <div className="relative">
          <Button
            type="button" size="sm" variant={groupBy !== "none" ? "secondary" : "ghost"}
            aria-expanded={openPopover === "group"} aria-label="Group alerts by"
            onClick={() => setOpenPopover((p) => (p === "group" ? null : "group"))}
            className="h-7 gap-1 px-2 text-[0.6875rem]"
          >
            <Layers className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
            <span className="hidden @[620px]:inline">Group:</span>
            <span className="max-w-[84px] truncate font-semibold">{activeGroupLabel}</span>
            <ChevronDown className="h-3 w-3 shrink-0 text-dim" aria-hidden="true" />
          </Button>

          {openPopover === "group" && (
            <div role="listbox" aria-label="Group by options" className="absolute right-0 top-full z-40 mt-1 w-44 rounded-md border border-border bg-card p-1 shadow-lg">
              {GROUP_OPTIONS.map((opt) => {
                const selected = groupBy === opt.value;
                return (
                  <button
                    key={opt.value} type="button" role="option" aria-selected={selected}
                    onClick={() => { onGroupByChange(opt.value); setOpenPopover(null); }}
                    className={cn(
                      "flex w-full items-center gap-2 rounded px-2 py-1 text-left text-xs",
                      selected ? "bg-accent-active font-semibold text-bright" : "text-foreground hover:bg-hover/70",
                    )}
                  >
                    <Check className={cn("h-3 w-3 shrink-0", selected ? "opacity-100" : "opacity-0")} aria-hidden="true" />
                    <span className="truncate">{opt.label}</span>
                  </button>
                );
              })}
            </div>
          )}
        </div>

        {/* Filters Popover */}
        <div className="relative">
          <Button
            type="button" size="sm" variant={activeFilterCount > 0 ? "secondary" : "ghost"}
            aria-expanded={openPopover === "filters"}
            onClick={() => setOpenPopover((p) => (p === "filters" ? null : "filters"))}
            className="h-7 gap-1 px-2 text-[0.6875rem]"
          >
            <SlidersHorizontal className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
            <span className="hidden @[520px]:inline">Filters</span>
            {activeFilterCount > 0 && <Badge variant="default" className="h-4 px-1 text-[0.59375rem]">{activeFilterCount}</Badge>}
          </Button>

          {openPopover === "filters" && (
            <div data-testid="queue-filters-popover" className="sl-scroll-thin absolute right-0 top-full z-40 mt-1 max-h-[75vh] w-72 overflow-y-auto rounded-md border border-border bg-card p-3 shadow-lg">
              <div className="space-y-3">
                <div className="space-y-1.5">
                  <div className="text-[0.625rem] font-bold uppercase tracking-wider text-dim">Severity</div>
                  <div className="grid grid-cols-2 gap-1.5">
                    {SEVERITY_OPTIONS.map((sev) => (
                      <label key={sev.value} className="flex cursor-pointer items-center gap-1.5 rounded px-1 py-0.5 text-xs hover:bg-hover/60">
                        <Checkbox checked={selectedSeverities.includes(sev.value)} onChange={() => onToggleSeverity(sev.value)} />
                        <span>{sev.label}</span>
                      </label>
                    ))}
                  </div>
                </div>

                <div className="space-y-1.5 border-t border-border/60 pt-2">
                  <div className="text-[0.625rem] font-bold uppercase tracking-wider text-dim">AI Verdict</div>
                  <div className="grid grid-cols-2 gap-1.5">
                    {VERDICT_OPTIONS.map((v) => (
                      <label key={v.value} className="flex cursor-pointer items-center gap-1.5 rounded px-1 py-0.5 text-xs hover:bg-hover/60">
                        <Checkbox checked={selectedVerdicts.includes(v.value)} onChange={() => onToggleVerdict(v.value)} />
                        <span className="truncate">{v.label}</span>
                      </label>
                    ))}
                  </div>
                </div>

                {availableSites.length > 0 && (
                  <div className="space-y-1.5 border-t border-border/60 pt-2">
                    <div className="text-[0.625rem] font-bold uppercase tracking-wider text-dim">Site / Tenant</div>
                    <div className="sl-scroll-thin max-h-28 space-y-1 overflow-y-auto pr-1">
                      {availableSites.map((site) => (
                        <label key={site} className="flex cursor-pointer items-center gap-1.5 rounded px-1 py-0.5 text-xs hover:bg-hover/60">
                          <Checkbox checked={selectedSites.includes(site)} onChange={() => onToggleSite(site)} />
                          <span className="truncate font-mono text-[0.6875rem]">{site}</span>
                        </label>
                      ))}
                    </div>
                  </div>
                )}

                <div className="space-y-1.5 border-t border-border/60 pt-2">
                  <label htmlFor="queue-timeframe-select" className="block text-[0.625rem] font-bold uppercase tracking-wider text-dim">
                    Timeframe
                  </label>
                  <select
                    id="queue-timeframe-select" value={timeframe} onChange={(e) => onTimeframeChange(e.target.value)}
                    className="h-7 w-full rounded border border-input bg-deep px-2 text-xs text-foreground focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring"
                  >
                    {TIMEFRAME_OPTIONS.map((tf) => <option key={tf.value} value={tf.value}>{tf.label}</option>)}
                  </select>
                  {timeframe === "custom" && (
                    <div className="grid grid-cols-2 gap-1.5 pt-1">
                      <Input type="datetime-local" value={customFrom} aria-label="Custom start time" onChange={(e) => onCustomFromChange?.(e.target.value)} className="h-6 px-1.5 text-[0.625rem]" />
                      <Input type="datetime-local" value={customTo} aria-label="Custom end time" onChange={(e) => onCustomToChange?.(e.target.value)} className="h-6 px-1.5 text-[0.625rem]" />
                    </div>
                  )}
                </div>

                <div className="border-t border-border/60 pt-2">
                  <Button type="button" variant="secondary" size="sm" onClick={() => { onResetFilters(); setOpenPopover(null); }} className="h-7 w-full gap-1.5 text-xs font-semibold">
                    <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
                    Reset Filters
                  </Button>
                </div>
              </div>
            </div>
          )}
        </div>

        {/* Display Popover */}
        <div className="relative">
          <Button
            type="button" size="sm" variant="ghost" aria-expanded={openPopover === "display"}
            onClick={() => setOpenPopover((p) => (p === "display" ? null : "display"))}
            className="h-7 gap-1 px-2 text-[0.6875rem]"
          >
            <Columns3 className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
            <span className="hidden @[520px]:inline">Display</span>
            <ChevronDown className="h-3 w-3 shrink-0 text-dim" aria-hidden="true" />
          </Button>

          {openPopover === "display" && (
            <div data-testid="queue-display-popover" className="sl-scroll-thin absolute right-0 top-full z-40 mt-1 max-h-[75vh] w-72 overflow-y-auto rounded-md border border-border bg-card p-3 shadow-lg">
              <div className="space-y-3">
                <div className="space-y-1.5">
                  <div className="text-[0.625rem] font-bold uppercase tracking-wider text-dim">Density</div>
                  <div className="grid grid-cols-3 gap-1 rounded bg-deep p-0.5">
                    {DENSITIES.map((d) => (
                      <button
                        key={d} type="button" aria-pressed={density === d} onClick={() => onDensityChange(d)}
                        className={cn("rounded px-1.5 py-1 text-[0.6875rem] capitalize transition-colors", density === d ? "bg-accent-active font-semibold text-bright" : "text-muted-foreground hover:text-bright")}
                      >
                        {d}
                      </button>
                    ))}
                  </div>
                </div>

                <div className="space-y-1.5 border-t border-border/60 pt-2">
                  <label className="flex cursor-pointer items-center justify-between gap-2 rounded px-1 py-1 text-xs hover:bg-hover/60">
                    <span className="flex items-center gap-1.5"><FastForward className="h-3.5 w-3.5 text-dim" aria-hidden="true" />Auto-Advance on Close</span>
                    <Checkbox checked={autoAdvance} onChange={onToggleAutoAdvance} />
                  </label>
                  <label className="flex cursor-pointer items-center justify-between gap-2 rounded px-1 py-1 text-xs hover:bg-hover/60">
                    <span className="flex items-center gap-1.5"><Activity className="h-3.5 w-3.5 text-dim" aria-hidden="true" />Show 24h Activity Bar</span>
                    <Checkbox checked={showSparkline} onChange={onToggleSparkline} />
                  </label>
                </div>

                <div className="space-y-1.5 border-t border-border/60 pt-2">
                  <div className="flex items-center justify-between">
                    <span className="text-[0.625rem] font-bold uppercase tracking-wider text-dim">
                      Columns {viewMode === "split" && "(table mode)"}
                    </span>
                    <button type="button" onClick={onResetColumns} className="text-[0.625rem] text-accent-bright hover:underline">Reset</button>
                  </div>
                  <div className="sl-scroll-thin max-h-40 space-y-0.5 overflow-y-auto pr-1">
                    {orderedColKeys.map((key, idx) => {
                      const def = COL_DEF_BY_KEY[key];
                      if (!def) return null;
                      return (
                        <div key={key} className="flex items-center gap-1.5 rounded px-1 py-0.5 text-xs hover:bg-hover/60">
                          <Checkbox checked={visibleCols[key] !== false} onChange={() => onToggleColumn(key)} />
                          <span className="min-w-0 flex-1 truncate text-[0.6875rem]">{def.label}</span>
                          {onMoveColumn && (
                            <div className="flex items-center gap-0.5">
                              <button type="button" disabled={idx === 0} aria-label={`Move ${def.label} up`} onClick={() => onMoveColumn(key, -1)} className="rounded p-0.5 text-dim hover:bg-bar hover:text-bright disabled:opacity-30">
                                <ArrowUp className="h-3 w-3" aria-hidden="true" />
                              </button>
                              <button type="button" disabled={idx === orderedColKeys.length - 1} aria-label={`Move ${def.label} down`} onClick={() => onMoveColumn(key, 1)} className="rounded p-0.5 text-dim hover:bg-bar hover:text-bright disabled:opacity-30">
                                <ArrowDown className="h-3 w-3" aria-hidden="true" />
                              </button>
                            </div>
                          )}
                        </div>
                      );
                    })}
                  </div>
                </div>

                {onOpenShiftHandoff && (
                  <div className="border-t border-border/60 pt-2">
                    <Button type="button" variant="ghost" size="sm" onClick={() => { setOpenPopover(null); onOpenShiftHandoff(); }} className="h-7 w-full justify-start gap-1.5 px-2 text-xs">
                      <ClipboardList className="h-3.5 w-3.5" aria-hidden="true" />
                      Shift Handoff Summary
                    </Button>
                  </div>
                )}
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
