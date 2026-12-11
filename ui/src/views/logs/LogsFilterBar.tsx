import { Download, RefreshCw, RotateCcw, X } from "lucide-react";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Checkbox } from "../../components/ui/checkbox";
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
  return (
    <div className="shrink-0 space-y-2 border-b border-border bg-bar px-3.5 py-2.5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-1.5">
          {LOG_STREAMS.map((st) => {
            const active = activeStream === st.id;
            const count = streamCounts[st.id] ?? 0;
            return (
              <Button
                key={st.id}
                size="xs"
                variant={active ? "default" : "outline"}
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
            size="xs"
            variant={allExpanded ? "default" : "outline"}
            className="sl-win98-btn"
            onClick={onToggleExpandAll}
          >
            {allExpanded ? "Collapse Inline Rows" : "Expand All Rows Inline"}
          </Button>
          <Button
            size="xs"
            variant={liveStream ? "ok" : "ghost"}
            className="sl-win98-btn"
            onClick={onToggleLiveStream}
          >
            Live Stream: {liveStream ? "ON" : "PAUSED"}
          </Button>
          <Button
            size="xs"
            variant="secondary"
            className="sl-win98-btn"
            disabled={loading}
            onClick={onRefresh}
          >
            <RefreshCw className={loading ? "h-3 w-3 animate-spin" : "h-3 w-3"} />
            Refresh
          </Button>
          <Button size="xs" variant="outline" className="sl-win98-btn" onClick={onExportJsonl}>
            <Download className="h-3 w-3" />
            Export .jsonl
          </Button>
          <Button size="xs" variant="cyan" className="sl-win98-btn" onClick={onExportOcsf}>
            <Download className="h-3 w-3" />
            Export OCSF
          </Button>
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-2">
        <Input
          type="search"
          value={searchText}
          onChange={(e) => onSearchChange(e.target.value)}
          placeholder="Search run_id, actor, action, target, detail..."
          className="h-7 min-w-[220px] flex-1 text-[11px]"
        />

        <select
          aria-label="Level"
          value={levelFilter}
          onChange={(e) => onLevelChange(e.target.value)}
          className="h-7 rounded border border-input bg-deep px-2 text-[11px] text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-1 focus-visible:ring-offset-background"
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
          className="h-7 max-w-[180px] rounded border border-input bg-deep px-2 text-[11px] text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-1 focus-visible:ring-offset-background"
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
          className="h-7 max-w-[180px] rounded border border-input bg-deep px-2 text-[11px] text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-1 focus-visible:ring-offset-background"
        >
          <option value="ALL">Service / Module: All</option>
          {modules.map((m) => (
            <option key={m} value={m}>
              {m}
            </option>
          ))}
        </select>

        <label className="flex cursor-pointer items-center gap-1.5 text-[11px] text-muted-foreground">
          <Checkbox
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
                className="ml-0.5 rounded-full hover:text-bright"
              >
                <X className="h-3 w-3" />
              </button>
            )}
          </Badge>
        )}

        <Button size="xs" variant="ghost" onClick={onReset}>
          <RotateCcw className="h-3 w-3" />
          Reset
        </Button>
      </div>
    </div>
  );
}
