import type { RefObject } from "react";
import { Download, Radio, RotateCcw, X } from "lucide-react";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Checkbox } from "../../components/ui/checkbox";
import { Input } from "../../components/ui/input";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "../../components/ui/select";
import { cn } from "../../lib/utils";

export type LogStreamKind =
  | "ALL"
  | "AI_AUDIT"
  | "UI_AUDIT"
  | "APP_RUNTIME"
  | "API_ERROR"
  | "HTTP_WIRE";

export const LOG_STREAMS: { id: LogStreamKind; label: string }[] = [
  { id: "ALL", label: "All Streams" },
  { id: "AI_AUDIT", label: "AI Audit" },
  { id: "UI_AUDIT", label: "UI Audit" },
  { id: "APP_RUNTIME", label: "Runtime" },
  { id: "API_ERROR", label: "API Errors" },
  { id: "HTTP_WIRE", label: "HTTP Wire" },
];

interface LogsFilterBarProps {
  activeStream: LogStreamKind;
  streamCounts: Record<LogStreamKind, number>;
  liveStream: boolean;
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
  onToggleLiveStream: () => void;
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
  liveStream,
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
  onToggleLiveStream,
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
    <div className="shrink-0 space-y-1.5 border-b border-border bg-bar px-3 py-1.5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div
          role="group"
          aria-label="Log streams"
          className="flex flex-wrap items-center gap-1"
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
                className="sl-win98-btn h-6 gap-1 rounded-md px-2 text-[0.65625rem]"
                onClick={() => onStreamChange(st.id)}
              >
                <span>{st.label}</span>{" "}
                <span
                  className={cn(
                    "font-mono text-[0.625rem] tabular-nums",
                    active ? "opacity-90" : "text-dim",
                  )}
                >
                  ({count})
                </span>
              </Button>
            );
          })}
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          <Button
            type="button"
            size="xs"
            variant={liveStream ? "ok" : "outline"}
            aria-pressed={liveStream}
            className="sl-win98-btn h-6 px-2 text-[0.65625rem]"
            onClick={onToggleLiveStream}
          >
            <Radio
              className={cn("h-3 w-3", liveStream && "animate-pulse")}
              aria-hidden="true"
            />
            Live Stream: {liveStream ? "ON" : "PAUSED"}
          </Button>
          <Button
            type="button"
            size="xs"
            variant="outline"
            className="sl-win98-btn h-6 px-2 text-[0.65625rem]"
            onClick={onExportJsonl}
          >
            <Download className="h-3 w-3" aria-hidden="true" />
            Export .jsonl
          </Button>
          <Button
            type="button"
            size="xs"
            variant="cyan"
            className="sl-win98-btn h-6 px-2 text-[0.65625rem]"
            onClick={onExportOcsf}
          >
            <Download className="h-3 w-3" aria-hidden="true" />
            Export OCSF
          </Button>
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-1.5">
        <div className="relative flex min-w-[200px] flex-1 items-center">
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
                ? "h-7 w-full pr-7 text-[0.6875rem] [&::-webkit-search-cancel-button]:hidden"
                : "h-7 w-full text-[0.6875rem] [&::-webkit-search-cancel-button]:hidden"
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

        <label htmlFor="logs-filter-level" className="sr-only">
          Level
        </label>
        <Select value={levelFilter} onValueChange={onLevelChange}>
          <SelectTrigger
            id="logs-filter-level"
            aria-label="Level"
            className="h-7 w-auto min-w-[115px] px-2 text-[0.6875rem]"
          >
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="ALL">Level: All</SelectItem>
            <SelectItem value="INFO">INFO</SelectItem>
            <SelectItem value="WARN">WARN</SelectItem>
            <SelectItem value="ERROR">ERROR</SelectItem>
            <SelectItem value="BLOCKED">BLOCKED</SelectItem>
            <SelectItem value="AUDIT">AUDIT</SelectItem>
          </SelectContent>
        </Select>

        <label htmlFor="logs-filter-event" className="sr-only">
          Event Type
        </label>
        <Select value={eventFilter} onValueChange={onEventChange}>
          <SelectTrigger
            id="logs-filter-event"
            aria-label="Event Type"
            className="h-7 w-auto min-w-[140px] max-w-[175px] px-2 text-[0.6875rem]"
          >
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="ALL">Event Type: All</SelectItem>
            {eventTypes.map((ev) => (
              <SelectItem key={ev} value={ev}>
                {ev}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>

        <label htmlFor="logs-filter-module" className="sr-only">
          Service / Module
        </label>
        <Select value={moduleFilter} onValueChange={onModuleChange}>
          <SelectTrigger
            id="logs-filter-module"
            aria-label="Service / Module"
            className="h-7 w-auto min-w-[155px] max-w-[175px] px-2 text-[0.6875rem]"
          >
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="ALL">Service / Module: All</SelectItem>
            {modules.map((m) => (
              <SelectItem key={m} value={m}>
                {m}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>

        <label className="flex cursor-pointer select-none items-center gap-1.5 px-1 text-[0.6875rem] text-muted-foreground">
          <Checkbox
            checked={blockedOnly}
            onChange={(e) => onBlockedOnlyChange(e.target.checked)}
          />
          <span>Blocked Only</span>
        </label>

        {runIdFilter && (
          <Badge variant="cyan" className="gap-1 font-mono text-[0.625rem]">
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
          disabled={effectiveActiveFilterCount === 0}
          onClick={onReset}
          className="sl-win98-btn h-7 px-2 text-[0.6875rem]"
        >
          <RotateCcw className="h-3 w-3" aria-hidden="true" />
          {effectiveActiveFilterCount > 0 ? `Reset (${effectiveActiveFilterCount})` : "Reset"}
        </Button>
      </div>
    </div>
  );
}
