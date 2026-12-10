import type { RefObject } from "react";
import { Download, RefreshCw, RotateCcw, X } from "lucide-react";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Input } from "../../components/ui/input";

export type LogStreamKind =
  | "ALL"
  | "AI_AUDIT"
  | "UI_AUDIT"
  | "APP_RUNTIME"
  | "API_ERROR"
  | "HTTP_WIRE";

export const LOG_STREAMS: { id: LogStreamKind; label: string }[] = [
  { id: "ALL", label: "ALL Streams" },
  { id: "AI_AUDIT", label: "AI_AUDIT" },
  { id: "UI_AUDIT", label: "UI_AUDIT" },
  { id: "APP_RUNTIME", label: "APP_RUNTIME" },
  { id: "API_ERROR", label: "API_ERROR" },
  { id: "HTTP_WIRE", label: "HTTP_WIRE" },
];

interface LogsFilterBarProps {
  activeStream: LogStreamKind;
  streamCounts: Record<LogStreamKind, number>;
  allExpanded: boolean;
  liveStream: boolean;
  loading: boolean;
  searchText: string;
  levelFilter: string;
  eventFilter: string;
  moduleFilter: string;
  blockedOnly: boolean;
  eventTypes: string[];
  modules: string[];
  runIdFilter?: string;
  searchInputRef?: RefObject<HTMLInputElement | null>;
  activeFilterCount?: number;
  onStreamChange: (s: LogStreamKind) => void;
  onToggleExpandAll: () => void;
  onToggleLiveStream: () => void;
  onRefresh: () => void;
  onExportJsonl: () => void;
  onExportOcsf: () => void;
  onSearchChange: (val: string) => void;
  onLevelChange: (val: string) => void;
  onEventChange: (val: string) => void;
  onModuleChange: (val: string) => void;
  onBlockedOnlyChange: (val: boolean) => void;
  onClearRunFilter?: () => void;
  onReset: () => void;
}

export function LogsFilterBar({
  activeStream,
  streamCounts,
  allExpanded,
  liveStream,
  loading,
  searchText,
  levelFilter,
  eventFilter,
  moduleFilter,
  blockedOnly,
  eventTypes,
  modules,
  runIdFilter,
  searchInputRef,
  activeFilterCount,
  onStreamChange,
  onToggleExpandAll,
  onToggleLiveStream,
  onRefresh,
  onExportJsonl,
  onExportOcsf,
  onSearchChange,
  onLevelChange,
  onEventChange,
  onModuleChange,
  onBlockedOnlyChange,
  onClearRunFilter,
  onReset,
}: LogsFilterBarProps) {
  const computedFilterCount =
    (activeStream !== "ALL" ? 1 : 0) +
    (levelFilter !== "ALL" ? 1 : 0) +
    (eventFilter !== "ALL" ? 1 : 0) +
    (moduleFilter !== "ALL" ? 1 : 0) +
    (searchText.trim().length > 0 ? 1 : 0) +
    (blockedOnly ? 1 : 0) +
    (runIdFilter ? 1 : 0);
  const effectiveActiveFilterCount = activeFilterCount ?? computedFilterCount;

  return (
    <div className="shrink-0 space-y-2 border-b border-border bg-bar px-3.5 py-2.5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div
          role="group"
          aria-label="Log stream filters"
          className="flex flex-wrap items-center gap-1.5"
        >
          {LOG_STREAMS.map((st) => {
            const active = activeStream === st.id;
            const count = streamCounts[st.id] ?? 0;
            return (
              <Button
                key={st.id}
                type="button"
                size="xs"
                variant={active ? "default" : "outline"}
                aria-pressed={active}
                className="sl-win98-btn rounded-full"
                onClick={() => onStreamChange(st.id)}
              >
                {st.label} ({count})
              </Button>
            );
          })}
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          <Button
            type="button"
            size="xs"
            variant={allExpanded ? "default" : "outline"}
            aria-pressed={allExpanded}
            className="sl-win98-btn"
            onClick={onToggleExpandAll}
          >
            {allExpanded ? "Collapse Inline Rows" : "Expand All Rows Inline"}
          </Button>
          <Button
            type="button"
            size="xs"
            variant={liveStream ? "ok" : "ghost"}
            aria-pressed={liveStream}
            className="sl-win98-btn"
            onClick={onToggleLiveStream}
          >
            Live Stream: {liveStream ? "ON" : "PAUSED"}
          </Button>
          <Button
            type="button"
            size="xs"
            variant="secondary"
            className="sl-win98-btn"
            disabled={loading}
            onClick={onRefresh}
          >
            <RefreshCw className={loading ? "h-3 w-3 animate-spin" : "h-3 w-3"} aria-hidden="true" />
            Refresh
          </Button>
          <Button
            type="button"
            size="xs"
            variant="outline"
            className="sl-win98-btn"
            onClick={onExportJsonl}
          >
            <Download className="h-3 w-3" aria-hidden="true" />
            Export .jsonl
          </Button>
          <Button
            type="button"
            size="xs"
            variant="cyan"
            className="sl-win98-btn"
            onClick={onExportOcsf}
          >
            <Download className="h-3 w-3" aria-hidden="true" />
            Export OCSF
          </Button>
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-2">
        <div className="relative flex min-w-[220px] flex-1 items-center">
          <Input
            ref={searchInputRef}
            type="search"
            aria-label="Search forensic logs"
            value={searchText}
            onChange={(e) => onSearchChange(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Escape" && searchText.length > 0) {
                e.preventDefault();
                e.stopPropagation();
                onSearchChange("");
              }
            }}
            placeholder="Search run_id, actor, action, target, detail..."
            className={
              searchText
                ? "h-7 w-full pr-7 text-[11px] [&::-webkit-search-cancel-button]:hidden"
                : "h-7 w-full text-[11px] [&::-webkit-search-cancel-button]:hidden"
            }
          />
          {searchText.length > 0 && (
            <button
              type="button"
              aria-label="Clear search"
              onClick={() => {
                onSearchChange("");
                searchInputRef?.current?.focus();
              }}
              className="absolute right-0.5 inline-flex h-6 w-6 items-center justify-center rounded text-dim hover:bg-accent hover:text-bright focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring"
            >
              <X className="h-3 w-3" aria-hidden="true" />
            </button>
          )}
        </div>

        <select
          aria-label="Level"
          value={levelFilter}
          onChange={(e) => onLevelChange(e.target.value)}
          className="h-7 rounded border border-input bg-deep px-2 text-[11px] text-foreground focus:outline-none focus:ring-1 focus:ring-ring"
        >
          <option value="ALL">Level: All</option>
          <option value="INFO">INFO</option>
          <option value="WARN">WARN</option>
          <option value="ERROR">ERROR</option>
          <option value="BLOCKED">BLOCKED</option>
          <option value="AUDIT">AUDIT</option>
        </select>

        <select
          aria-label="Event Type"
          value={eventFilter}
          onChange={(e) => onEventChange(e.target.value)}
          className="h-7 max-w-[180px] rounded border border-input bg-deep px-2 text-[11px] text-foreground focus:outline-none focus:ring-1 focus:ring-ring"
        >
          <option value="ALL">Event Type: All</option>
          {eventTypes.map((ev) => (
            <option key={ev} value={ev}>
              {ev}
            </option>
          ))}
        </select>

        <select
          aria-label="Service / Module"
          value={moduleFilter}
          onChange={(e) => onModuleChange(e.target.value)}
          className="h-7 max-w-[180px] rounded border border-input bg-deep px-2 text-[11px] text-foreground focus:outline-none focus:ring-1 focus:ring-ring"
        >
          <option value="ALL">Service / Module: All</option>
          {modules.map((m) => (
            <option key={m} value={m}>
              {m}
            </option>
          ))}
        </select>

        <label className="flex cursor-pointer items-center gap-1.5 text-[11px] text-muted-foreground">
          <input
            type="checkbox"
            checked={blockedOnly}
            onChange={(e) => onBlockedOnlyChange(e.target.checked)}
          />
          <span>Blocked Only</span>
        </label>

        {runIdFilter && (
          <Badge variant="cyan" className="gap-1 font-mono text-[10px]">
            Run: {runIdFilter}
            {onClearRunFilter && (
              <button
                type="button"
                aria-label="Clear run filter"
                onClick={onClearRunFilter}
                className="ml-0.5 rounded-full hover:text-bright focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring"
              >
                <X className="h-3 w-3" aria-hidden="true" />
              </button>
            )}
          </Badge>
        )}

        <Button
          type="button"
          size="xs"
          variant="ghost"
          className="sl-win98-btn"
          disabled={effectiveActiveFilterCount === 0}
          onClick={onReset}
        >
          <RotateCcw className="h-3 w-3" aria-hidden="true" />
          {effectiveActiveFilterCount > 0 ? `Reset (${effectiveActiveFilterCount})` : "Reset"}
        </Button>
      </div>
    </div>
  );
}
