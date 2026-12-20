import { useEffect, useRef, useState } from "react";
import {
  Bell,
  Command,
  Minus,
  Plus,
  RefreshCw,
  RotateCcw,
  Settings,
  X,
  ZoomIn,
} from "lucide-react";
import { isMacPlatform } from "../../lib/keyboard";
import {
  DEFAULT_TEXT_SCALE,
  DEFAULT_UI_ZOOM,
  formatZoomPercent,
  stepUiZoom,
  TEXT_SCALE_PRESETS,
  UI_ZOOM_STEPS,
} from "../../lib/uiZoom";
import { cn } from "../../lib/utils";
import type { ActiveRunInfo, ViewId, WorkspaceProfile } from "../../types";
import { formatKeybinding, useKeybindings } from "../redesign/keybindingsStore";
import { clearToastHistory, markAllToastsRead, useToasts } from "../redesign/toastStore";
import { Button } from "../ui/button";
import { ActiveRunsPopover } from "./ActiveRunsPopover";

export interface StatusBarProps {
  workspace: WorkspaceProfile;
  timezone: string;
  activeRuns: ActiveRunInfo[];
  keysConfigured: boolean;
  configuredSecretsCount?: number | null;
  keysTooltip?: string;
  roleLabel?: string;
  refreshing?: boolean;
  uiZoom?: number;
  textScale?: number;
  onChangeUiZoom?: (zoom: number) => void;
  onChangeTextScale?: (scale: number) => void;
  onResetDisplayScale?: () => void;
  onSelectView: (v: ViewId) => void;
  onOpenSettings?: () => void;
  onOpenCommandPalette?: () => void;
  onOpenAnalystDialog?: () => void;
  onOpenTimezoneDialog: () => void;
  onStopRun: (runId: string) => void | Promise<void>;
  onJumpToRun?: (run: ActiveRunInfo) => void;
  onRefresh: () => void;
}

/**
 * Clean Adaline Bottom Bar:
 * Left: role dot (`● ADM`/`● T2`/`● T1`), `Settings`, `AI: Idle` (or active runs popover).
 * Right: labeled `Commands <userKey>` (always visible regardless of `showShortcutHints`),
 * display zoom, sync icon, and `Recent Notifications` bell history popover.
 * Workspace backend (`default · sqlite`) and `Keys Ready` live in `Settings -> App Status`.
 */
export function StatusBar({
  activeRuns,
  roleLabel = "T1",
  refreshing = false,
  uiZoom = DEFAULT_UI_ZOOM,
  textScale = DEFAULT_TEXT_SCALE,
  onChangeUiZoom,
  onChangeTextScale,
  onResetDisplayScale,
  onSelectView,
  onOpenSettings,
  onOpenCommandPalette,
  onOpenAnalystDialog,
  onStopRun,
  onJumpToRun,
  onRefresh,
}: StatusBarProps) {
  const { bindings } = useKeybindings();
  const { history, unreadCount } = useToasts();
  const [aiPopoverOpen, setAiPopoverOpen] = useState(false);
  const [displayPopoverOpen, setDisplayPopoverOpen] = useState(false);
  const [bellOpen, setBellOpen] = useState(false);

  const aiPopoverRef = useRef<HTMLDivElement | null>(null);
  const aiTriggerRef = useRef<HTMLButtonElement | null>(null);
  const displayPopoverRef = useRef<HTMLDivElement | null>(null);
  const displayTriggerRef = useRef<HTMLButtonElement | null>(null);
  const bellRef = useRef<HTMLDivElement | null>(null);
  const bellTriggerRef = useRef<HTMLButtonElement | null>(null);

  useEffect(() => {
    if (activeRuns.length === 0) setAiPopoverOpen(false);
  }, [activeRuns.length]);

  useEffect(() => {
    if (!aiPopoverOpen && !displayPopoverOpen && !bellOpen) return;
    function onDocClick(e: MouseEvent) {
      const t = e.target as Node;
      if (aiPopoverOpen && aiPopoverRef.current && !aiPopoverRef.current.contains(t) && !aiTriggerRef.current?.contains(t)) {
        setAiPopoverOpen(false);
      }
      if (displayPopoverOpen && displayPopoverRef.current && !displayPopoverRef.current.contains(t)) {
        setDisplayPopoverOpen(false);
      }
      if (bellOpen && bellRef.current && !bellRef.current.contains(t)) {
        setBellOpen(false);
      }
    }
    function onDocKey(e: KeyboardEvent) {
      if (e.key !== "Escape") return;
      e.stopPropagation();
      const restore = bellOpen ? bellTriggerRef : displayPopoverOpen ? displayTriggerRef : aiPopoverOpen ? aiTriggerRef : null;
      setAiPopoverOpen(false);
      setDisplayPopoverOpen(false);
      setBellOpen(false);
      restore?.current?.focus();
    }
    document.addEventListener("mousedown", onDocClick);
    document.addEventListener("keydown", onDocKey);
    return () => {
      document.removeEventListener("mousedown", onDocClick);
      document.removeEventListener("keydown", onDocKey);
    };
  }, [aiPopoverOpen, bellOpen, displayPopoverOpen]);

  const commandsKey = formatKeybinding(bindings["command-palette"], isMacPlatform());
  const anyPopoverOpen = aiPopoverOpen || displayPopoverOpen || bellOpen;
  const shortRole = roleLabel.trim().toUpperCase() || "T1";

  return (
    <footer
      aria-label="Workspace Status Bar"
      className={cn(
        "sl-statusbar relative flex h-[28px] shrink-0 select-none items-center justify-between gap-2 border-t border-border bg-header px-2.5 text-[0.6875rem] text-muted-foreground",
        anyPopoverOpen ? "z-[45]" : "z-30",
      )}
    >
      <div className="relative flex min-w-0 items-center gap-1.5">
        <button
          type="button"
          data-testid="statusbar-role-indicator"
          onClick={onOpenAnalystDialog}
          title={`Active role: ${shortRole}`}
          className="sl-status-item sl-status-pane inline-flex h-6 min-h-[24px] items-center gap-1.5 whitespace-nowrap rounded px-1.5 font-mono text-[0.65625rem] font-semibold text-bright transition-colors hover:bg-accent"
        >
          <span className={cn("h-1.5 w-1.5 rounded-full", shortRole.startsWith("ADM") ? "bg-ok-bright" : "bg-cyan-bright")} aria-hidden="true" />
          <span>{shortRole}</span>
        </button>

        <span className="sl-status-divider h-3 w-px shrink-0 bg-border" aria-hidden="true" />

        <button
          type="button"
          data-testid="statusbar-settings-btn"
          onClick={() => (onOpenSettings ? onOpenSettings() : onSelectView("settings"))}
          title="Open Settings overlay"
          className="sl-status-item sl-status-pane inline-flex h-6 min-h-[24px] items-center gap-1 whitespace-nowrap rounded px-1.5 font-medium text-foreground transition-colors hover:bg-accent hover:text-bright"
        >
          <Settings className="h-3 w-3 shrink-0" aria-hidden="true" />
          <span>Settings</span>
        </button>

        <span className="sl-status-divider h-3 w-px shrink-0 bg-border" aria-hidden="true" />

        {activeRuns.length > 0 ? (
          <button
            ref={aiTriggerRef}
            type="button"
            aria-expanded={aiPopoverOpen}
            aria-controls="statusbarActiveAiPopover"
            onClick={() => {
              setDisplayPopoverOpen(false);
              setBellOpen(false);
              setAiPopoverOpen((prev) => !prev);
            }}
            title="Active AI sessions — click to open or stop"
            className="sl-status-item sl-status-pane inline-flex h-6 min-h-[24px] items-center gap-1.5 whitespace-nowrap rounded px-1.5 font-medium text-cyan-bright transition-colors hover:bg-accent"
          >
            <span className="h-1.5 w-1.5 animate-pulse rounded-full bg-cyan-bright" aria-hidden="true" />
            <span>AI: {activeRuns.length} running</span>
          </button>
        ) : (
          <span
            className="sl-status-pane inline-flex items-center whitespace-nowrap px-1 text-muted-foreground"
            title="No active AI sessions"
          >
            AI: Idle
          </span>
        )}

        {activeRuns.length > 0 && aiPopoverOpen && (
          <div ref={aiPopoverRef} className="absolute bottom-full left-0 z-50 mb-1">
            <ActiveRunsPopover
              id="statusbarActiveAiPopover"
              activeRuns={activeRuns}
              direction="up"
              align="left"
              onClose={() => setAiPopoverOpen(false)}
              onStopRun={onStopRun}
              onJumpToRun={onJumpToRun}
              onSelectView={onSelectView}
            />
          </div>
        )}
      </div>

      <div className="flex shrink-0 items-center gap-1.5">
        <button
          type="button"
          data-testid="statusbar-commands-btn"
          onClick={onOpenCommandPalette}
          title={`Open Commands (${commandsKey})`}
          className="sl-status-item sl-status-pane inline-flex h-6 min-h-[24px] items-center gap-1.5 whitespace-nowrap rounded px-1.5 font-medium text-foreground transition-colors hover:bg-accent hover:text-bright"
        >
          <Command className="h-3 w-3 shrink-0 text-muted-foreground" aria-hidden="true" />
          <span>Commands</span>
          <kbd className="rounded border border-border bg-deep px-1 py-px font-mono text-[0.59375rem] text-muted-foreground">
            {commandsKey}
          </kbd>
        </button>

        <span className="sl-status-divider h-3 w-px shrink-0 bg-border" aria-hidden="true" />

        <div className="relative flex items-center" ref={displayPopoverRef}>
          <button
            ref={displayTriggerRef}
            type="button"
            aria-expanded={displayPopoverOpen}
            aria-controls="statusbarDisplayPopover"
            onClick={() => {
              setAiPopoverOpen(false);
              setBellOpen(false);
              setDisplayPopoverOpen((prev) => !prev);
            }}
            title="Display zoom & text size"
            className="sl-status-item sl-status-pane inline-flex h-6 min-h-[24px] items-center gap-1 whitespace-nowrap rounded px-1.5 font-mono tabular-nums text-muted-foreground transition-colors hover:bg-accent hover:text-bright"
          >
            <ZoomIn className="h-3 w-3 shrink-0" aria-hidden="true" />
            <span>{formatZoomPercent(uiZoom)}</span>
          </button>

          {displayPopoverOpen && (
            <div
              id="statusbarDisplayPopover"
              role="dialog"
              aria-label="Display & Zoom"
              className="sl-popover absolute bottom-full right-0 z-50 mb-1.5 flex w-64 flex-col gap-2.5 rounded-lg border border-border-strong bg-popover p-3 shadow-2xl"
            >
              <div className="flex items-center justify-between gap-2">
                <span className="text-[0.6875rem] font-bold text-bright">Display &amp; Zoom</span>
                <div className="flex items-center gap-1">
                  <button
                    type="button"
                    onClick={() => {
                      if (onResetDisplayScale) onResetDisplayScale();
                      else {
                        onChangeUiZoom?.(DEFAULT_UI_ZOOM);
                        onChangeTextScale?.(DEFAULT_TEXT_SCALE);
                      }
                    }}
                    className="inline-flex min-h-[24px] items-center gap-1 rounded px-1.5 text-[0.625rem] text-muted-foreground hover:bg-accent hover:text-bright"
                  >
                    <RotateCcw className="h-2.5 w-2.5" aria-hidden="true" />
                    Reset
                  </button>
                  <Button
                    type="button"
                    variant="ghost"
                    size="xs"
                    aria-label="Close display settings"
                    className="h-6 w-6 px-0"
                    onClick={() => {
                      setDisplayPopoverOpen(false);
                      displayTriggerRef.current?.focus();
                    }}
                  >
                    <X className="h-3 w-3" aria-hidden="true" />
                  </Button>
                </div>
              </div>
              <div className="flex items-center justify-between gap-2">
                <span className="text-[0.6875rem] text-muted-foreground">UI Zoom</span>
                <div className="flex items-center gap-1">
                  <Button type="button" variant="outline" size="xs" onClick={() => onChangeUiZoom?.(stepUiZoom(uiZoom, -1))} disabled={uiZoom <= UI_ZOOM_STEPS[0]} aria-label="Zoom out">
                    <Minus className="h-3 w-3" aria-hidden="true" />
                  </Button>
                  <Button type="button" variant="outline" size="xs" className="min-w-[48px] font-mono" aria-label="Reset UI zoom to 100%" onClick={() => onChangeUiZoom?.(DEFAULT_UI_ZOOM)}>
                    {formatZoomPercent(uiZoom)}
                  </Button>
                  <Button type="button" variant="outline" size="xs" onClick={() => onChangeUiZoom?.(stepUiZoom(uiZoom, 1))} disabled={uiZoom >= UI_ZOOM_STEPS[UI_ZOOM_STEPS.length - 1]} aria-label="Zoom in">
                    <Plus className="h-3 w-3" aria-hidden="true" />
                  </Button>
                </div>
              </div>
              <div className="space-y-1">
                <span className="text-[0.6875rem] text-muted-foreground">Text Size</span>
                <div className="grid grid-cols-5 gap-1">
                  {TEXT_SCALE_PRESETS.map((preset) => {
                    const active = Math.abs(textScale - preset.scale) < 0.001;
                    return (
                      <button
                        key={preset.id}
                        type="button"
                        aria-pressed={active}
                        onClick={() => onChangeTextScale?.(preset.scale)}
                        className={cn(
                          "rounded border py-1 text-center text-[0.625rem] font-semibold transition-colors",
                          active ? "border-accent-brand bg-accent-active text-bright" : "border-border bg-deep text-muted-foreground hover:bg-accent hover:text-bright",
                        )}
                      >
                        {preset.shortLabel}
                      </button>
                    );
                  })}
                </div>
              </div>
            </div>
          )}
        </div>

        <button
          type="button"
          data-testid="statusbar-sync-btn"
          aria-label="Sync workspace"
          disabled={refreshing}
          onClick={onRefresh}
          title="Sync workspace & connectors"
          className="sl-status-item inline-flex h-6 w-6 items-center justify-center rounded text-foreground transition-colors hover:bg-accent hover:text-bright disabled:pointer-events-none disabled:opacity-50"
        >
          <RefreshCw className={cn("h-3 w-3 shrink-0", refreshing && "animate-spin")} aria-hidden="true" />
        </button>

        <div className="relative flex items-center" ref={bellRef}>
          <button
            ref={bellTriggerRef}
            type="button"
            data-testid="statusbar-notifications-bell"
            aria-label="Recent Notifications"
            aria-expanded={bellOpen}
            aria-controls="notificationsHistoryPopover"
            onClick={() => {
              setAiPopoverOpen(false);
              setDisplayPopoverOpen(false);
              setBellOpen((prev) => !prev);
            }}
            title="Recent Notifications"
            className="sl-status-item relative inline-flex h-6 w-6 items-center justify-center rounded text-foreground transition-colors hover:bg-accent hover:text-bright"
          >
            <Bell className="h-3 w-3 shrink-0" aria-hidden="true" />
            {unreadCount > 0 && (
              <span
                data-testid="statusbar-bell-badge"
                className="absolute -right-0.5 -top-0.5 flex h-3.5 min-w-[14px] items-center justify-center rounded-full bg-accent-brand px-1 text-[0.5rem] font-bold leading-none text-primary-foreground"
              >
                {unreadCount > 9 ? "9+" : unreadCount}
              </span>
            )}
          </button>

          {bellOpen && (
            <div
              id="notificationsHistoryPopover"
              data-testid="notifications-history-popover"
              role="dialog"
              aria-label="Recent Notifications"
              className="sl-popover absolute bottom-full right-0 z-50 mb-1.5 flex w-80 flex-col overflow-hidden rounded-lg border border-border-hairline-strong bg-elev-drawer shadow-[var(--elev-drawer-shadow)]"
            >
              <div className="flex items-center justify-between gap-2 border-b border-border-hairline px-3 py-2">
                <span className="text-[0.6875rem] font-bold text-bright">Recent Notifications</span>
                <div className="flex items-center gap-1">
                  <button
                    type="button"
                    onClick={() => markAllToastsRead()}
                    className="rounded px-1.5 py-0.5 text-[0.625rem] text-muted-foreground hover:bg-hover hover:text-bright"
                  >
                    Mark all read
                  </button>
                  <button
                    type="button"
                    onClick={() => clearToastHistory()}
                    className="rounded px-1.5 py-0.5 text-[0.625rem] text-muted-foreground hover:bg-hover hover:text-bright"
                  >
                    Clear
                  </button>
                </div>
              </div>
              <div className="sl-scroll-thin max-h-64 space-y-1 overflow-y-auto p-2">
                {history.length === 0 ? (
                  <div className="py-6 text-center text-[0.6875rem] text-dim">
                    No recent notifications.
                  </div>
                ) : (
                  history.map((entry) => (
                    <div
                      key={entry.id}
                      className={cn(
                        "rounded-md border px-2.5 py-1.5 text-[0.6875rem]",
                        entry.read
                          ? "border-border/50 bg-surface/50 text-muted-foreground"
                          : "border-border-hairline-strong bg-surface text-foreground",
                      )}
                    >
                      <div className="font-semibold text-bright break-words">{entry.title}</div>
                      {entry.message && (
                        <div className="mt-0.5 text-[0.625rem] text-muted-foreground break-words">
                          {entry.message}
                        </div>
                      )}
                    </div>
                  ))
                )}
              </div>
            </div>
          )}
        </div>
      </div>
    </footer>
  );
}
