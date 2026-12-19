import { useEffect, useRef, type CSSProperties, type ReactNode, type RefObject } from "react";
import { Activity, ArrowDown, ArrowUp, Check, ClipboardList, FastForward, RotateCcw } from "lucide-react";
import { Button } from "../../components/ui/button";
import { Checkbox } from "../../components/ui/checkbox";
import { Input } from "../../components/ui/input";
import { cn } from "../../lib/utils";
import type { QueueColKey, QueueDensity, QueueGroupBy } from "../../types";
import { QUEUE_COLUMN_DEFS } from "./QueueHeaderBar";

export const GROUP_OPTIONS: { value: QueueGroupBy; label: string }[] = [
  { value: "none", label: "None" },
  { value: "clusters", label: "Auto-Clusters" },
  { value: "status", label: "Status" },
  { value: "severity", label: "Severity" },
  { value: "tenant", label: "Tenant" },
  { value: "entity", label: "Entity" },
  { value: "site", label: "Site" },
  { value: "site_prefix", label: "Site Prefix" },
  { value: "source", label: "Source" },
  { value: "verdict", label: "Verdict / Disposition" },
  { value: "rule", label: "Rule / Title" },
  { value: "owner", label: "Owner" },
];

export const SEVERITY_OPTIONS = [
  { value: "critical", label: "Critical" },
  { value: "high", label: "High" },
  { value: "medium", label: "Medium" },
  { value: "low", label: "Low" },
];

export const VERDICT_OPTIONS = [
  { value: "true_positive", label: "True Positive" },
  { value: "false_positive", label: "False Positive" },
  { value: "benign_positive", label: "Benign / Spam" },
  { value: "suspicious", label: "Suspicious" },
  { value: "untriaged", label: "Untriaged" },
];

export const TIMEFRAME_OPTIONS = [
  { value: "any", label: "All Time" },
  { value: "last_15m", label: "Last 15m" },
  { value: "last_1h", label: "Last 1h" },
  { value: "last_4h", label: "Last 4h" },
  { value: "last_24h", label: "Last 24h" },
  { value: "last_48h", label: "Last 48h" },
  { value: "last_7d", label: "Last 7d" },
  { value: "last_30d", label: "Last 30d" },
  { value: "custom", label: "Custom Range" },
];

const DENSITIES: QueueDensity[] = ["compact", "comfortable", "spacious"];
const COL_DEF_BY_KEY = Object.fromEntries(
  QUEUE_COLUMN_DEFS.map((c) => [c.key, c]),
) as Record<QueueColKey, (typeof QUEUE_COLUMN_DEFS)[number]>;

type NativeToggleEvent = Event & { newState?: string };
type AnchorStyle = CSSProperties & { anchorName?: string; positionAnchor?: string };

export function supportsNativePopoverApi(): boolean {
  return typeof HTMLElement !== "undefined" && typeof HTMLElement.prototype.showPopover === "function";
}

function supportsCssPositionArea(): boolean {
  return typeof CSS !== "undefined" && typeof CSS.supports === "function" && CSS.supports("position-area: block-end");
}

export function anchorTriggerStyle(anchorName: string): AnchorStyle | undefined {
  return supportsCssPositionArea() ? { anchorName } : undefined;
}

interface NativePopoverSurfaceProps {
  id: string;
  anchorName: string;
  triggerRef: RefObject<HTMLButtonElement | null>;
  onClose: () => void;
  testId?: string;
  role?: string;
  ariaLabel?: string;
  className: string;
  children: ReactNode;
}

function NativePopoverSurface({
  id,
  anchorName,
  triggerRef,
  onClose,
  testId,
  role,
  ariaLabel,
  className,
  children,
}: NativePopoverSurfaceProps) {
  const popRef = useRef<HTMLDivElement | null>(null);
  const nativePopover = supportsNativePopoverApi();
  const anchorSupported = supportsCssPositionArea();

  useEffect(() => {
    const el = popRef.current;
    if (!el || typeof el.showPopover !== "function") return;
    try {
      if (!el.matches(":popover-open")) el.showPopover();
    } catch {
      /* ignore if already open */
    }
    if (!anchorSupported && triggerRef.current) {
      const rect = triggerRef.current.getBoundingClientRect();
      const popW = el.offsetWidth || 288;
      const left = Math.max(8, Math.min(window.innerWidth - popW - 8, rect.right - popW));
      const top = Math.min(window.innerHeight - 16, rect.bottom + 4);
      el.style.position = "fixed";
      el.style.left = `${left}px`;
      el.style.top = `${top}px`;
      el.style.right = "auto";
      el.style.bottom = "auto";
    }
    const onToggle = (ev: Event) => {
      if ((ev as NativeToggleEvent).newState === "closed") onClose();
    };
    el.addEventListener("toggle", onToggle);
    return () => {
      el.removeEventListener("toggle", onToggle);
      try {
        if (el.matches(":popover-open")) el.hidePopover();
      } catch {
        /* ignore */
      }
    };
  }, [anchorSupported, onClose, triggerRef]);

  const style: AnchorStyle | undefined = !nativePopover
    ? { display: "block" }
    : anchorSupported
      ? { positionAnchor: anchorName }
      : undefined;

  return (
    <div
      id={id}
      ref={popRef}
      popover="auto"
      data-testid={testId}
      role={role}
      aria-label={ariaLabel}
      style={style}
      className={cn(!nativePopover && "absolute right-0 top-full z-40 mt-1", nativePopover && "mt-1", className)}
    >
      {children}
    </div>
  );
}

export function QueueGroupPopover({
  id,
  anchorName,
  triggerRef,
  groupBy,
  onSelect,
  onClose,
}: {
  id: string;
  anchorName: string;
  triggerRef: RefObject<HTMLButtonElement | null>;
  groupBy: QueueGroupBy;
  onSelect: (next: QueueGroupBy) => void;
  onClose: () => void;
}) {
  return (
    <NativePopoverSurface
      id={id}
      anchorName={anchorName}
      triggerRef={triggerRef}
      onClose={onClose}
      role="listbox"
      ariaLabel="Group by options"
      className="w-48 rounded-md border border-border bg-card p-1 shadow-lg"
    >
      {GROUP_OPTIONS.map((opt) => {
        const selected = groupBy === opt.value;
        return (
          <button
            key={opt.value}
            type="button"
            role="option"
            aria-selected={selected}
            onClick={() => { onSelect(opt.value); onClose(); }}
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
    </NativePopoverSurface>
  );
}

export function QueueFiltersPopover({
  id,
  anchorName,
  triggerRef,
  selectedSeverities,
  onToggleSeverity,
  selectedVerdicts,
  onToggleVerdict,
  availableSites,
  selectedSites,
  onToggleSite,
  tenants,
  tenantFilter,
  onTenantChange,
  timeframe,
  customFrom,
  customTo,
  onTimeframeChange,
  onCustomFromChange,
  onCustomToChange,
  onResetFilters,
  onClose,
}: {
  id: string;
  anchorName: string;
  triggerRef: RefObject<HTMLButtonElement | null>;
  selectedSeverities: string[];
  onToggleSeverity: (severity: string) => void;
  selectedVerdicts: string[];
  onToggleVerdict: (verdict: string) => void;
  availableSites: string[];
  selectedSites: string[];
  onToggleSite: (site: string) => void;
  tenants?: readonly string[];
  tenantFilter?: string;
  onTenantChange?: (tenantId: string) => void;
  timeframe: string;
  customFrom: string;
  customTo: string;
  onTimeframeChange: (tf: string) => void;
  onCustomFromChange?: (val: string) => void;
  onCustomToChange?: (val: string) => void;
  onResetFilters: () => void;
  onClose: () => void;
}) {
  const tenantList = tenants ?? [];
  const activeTenantNorm = (tenantFilter || "__all__").trim().toLowerCase();
  const matchedTenant =
    activeTenantNorm === "__all__" || activeTenantNorm === "__unscoped__"
      ? activeTenantNorm
      : tenantList.find((t) => t.trim().toLowerCase() === activeTenantNorm) ?? tenantFilter ?? "__all__";

  return (
    <NativePopoverSurface
      id={id}
      anchorName={anchorName}
      triggerRef={triggerRef}
      onClose={onClose}
      testId="queue-filters-popover"
      className="sl-scroll-thin max-h-[75vh] w-72 overflow-y-auto rounded-md border border-border bg-card p-3 shadow-lg"
    >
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

        {tenantList.length > 0 && onTenantChange && (
          <div className="space-y-1.5 border-t border-border/60 pt-2">
            <label htmlFor="queue-tenant-select" className="block text-[0.625rem] font-bold uppercase tracking-wider text-dim">
              Tenant
            </label>
            <select
              id="queue-tenant-select"
              data-testid="queue-tenant-filter-select"
              value={matchedTenant}
              onChange={(e) => onTenantChange(e.target.value)}
              className="h-7 w-full rounded border border-input bg-deep px-2 font-mono text-xs text-foreground focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring"
            >
              <option value="__all__">All Tenants</option>
              {tenantList.map((t) => (
                <option key={t} value={t}>{t}</option>
              ))}
              <option value="__unscoped__">Unscoped</option>
            </select>
          </div>
        )}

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
            id="queue-timeframe-select"
            value={timeframe || "any"}
            onChange={(e) => onTimeframeChange(e.target.value)}
            className="h-7 w-full rounded border border-input bg-deep px-2 text-xs text-foreground focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring"
          >
            {TIMEFRAME_OPTIONS.map((tf) => (
              <option key={tf.value} value={tf.value}>{tf.label}</option>
            ))}
          </select>
          {timeframe === "custom" && (
            <div className="grid grid-cols-2 gap-1.5 pt-1">
              <Input type="datetime-local" value={customFrom} aria-label="Custom start time" onChange={(e) => onCustomFromChange?.(e.target.value)} className="h-6 px-1.5 text-[0.625rem]" />
              <Input type="datetime-local" value={customTo} aria-label="Custom end time" onChange={(e) => onCustomToChange?.(e.target.value)} className="h-6 px-1.5 text-[0.625rem]" />
            </div>
          )}
        </div>

        <div className="border-t border-border/60 pt-2">
          <Button type="button" variant="secondary" size="sm" onClick={() => { onResetFilters(); onClose(); }} className="h-7 w-full gap-1.5 text-xs font-semibold">
            <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
            Reset Filters
          </Button>
        </div>
      </div>
    </NativePopoverSurface>
  );
}

export function QueueDisplayPopover({
  id,
  anchorName,
  triggerRef,
  viewMode,
  visibleCols,
  orderedColKeys,
  onToggleColumn,
  onMoveColumn,
  onResetColumns,
  density,
  onDensityChange,
  autoAdvance,
  onToggleAutoAdvance,
  showSparkline,
  onToggleSparkline,
  onOpenShiftHandoff,
  onClose,
}: {
  id: string;
  anchorName: string;
  triggerRef: RefObject<HTMLButtonElement | null>;
  viewMode: "table" | "split";
  visibleCols: Record<QueueColKey, boolean>;
  orderedColKeys: QueueColKey[];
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
  onClose: () => void;
}) {
  return (
    <NativePopoverSurface
      id={id}
      anchorName={anchorName}
      triggerRef={triggerRef}
      onClose={onClose}
      testId="queue-display-popover"
      className="sl-scroll-thin max-h-[75vh] w-72 overflow-y-auto rounded-md border border-border bg-card p-3 shadow-lg"
    >
      <div className="space-y-3">
        <div className="space-y-1.5">
          <div className="text-[0.625rem] font-bold uppercase tracking-wider text-dim">Density</div>
          <div className="grid grid-cols-3 gap-1 rounded bg-deep p-0.5">
            {DENSITIES.map((d) => (
              <button
                key={d}
                type="button"
                aria-pressed={density === d}
                onClick={() => onDensityChange(d)}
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
            <Button type="button" variant="ghost" size="sm" onClick={() => { onClose(); onOpenShiftHandoff(); }} className="h-7 w-full justify-start gap-1.5 px-2 text-xs">
              <ClipboardList className="h-3.5 w-3.5" aria-hidden="true" />
              Shift Handoff Summary
            </Button>
          </div>
        )}
      </div>
    </NativePopoverSurface>
  );
}
