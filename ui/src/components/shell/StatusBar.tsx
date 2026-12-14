import { useEffect, useRef, useState } from "react";
import {
  Database,
  KeyRound,
  Minus,
  Plus,
  RefreshCw,
  RotateCcw,
  X,
  ZoomIn,
} from "lucide-react";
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
import { Button } from "../ui/button";
import { ActiveRunsPopover } from "./ActiveRunsPopover";

export interface StatusBarProps {
  workspace: WorkspaceProfile;
  timezone: string;
  navLayout: "horizontal" | "vertical";
  activeRuns: ActiveRunInfo[];
  keysConfigured: boolean;
  configuredSecretsCount?: number | null;
  keysTooltip?: string;
  refreshing?: boolean;
  uiZoom?: number;
  textScale?: number;
  onChangeUiZoom?: (zoom: number) => void;
  onChangeTextScale?: (scale: number) => void;
  onResetDisplayScale?: () => void;
  onSelectView: (v: ViewId) => void;
  onToggleNavOrientation: () => void;
  onOpenTimezoneDialog: () => void;
  onStopRun: (runId: string) => void | Promise<void>;
  onJumpToRun?: (run: ActiveRunInfo) => void;
  onRefresh: () => void;
}

function LiveClock({
  timezone,
  onOpenTimezoneDialog,
}: {
  timezone: string;
  onOpenTimezoneDialog: () => void;
}) {
  const [now, setNow] = useState(() => new Date());

  useEffect(() => {
    const id = setInterval(() => setNow(new Date()), 1000);
    return () => clearInterval(id);
  }, []);

  let formattedTime = "";
  let tzAbbr = timezone;
  try {
    formattedTime = now.toLocaleTimeString("en-US", {
      timeZone: timezone === "local" ? undefined : timezone,
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
    });
    const parts = new Intl.DateTimeFormat("en-US", {
      timeZone: timezone === "local" ? undefined : timezone,
      timeZoneName: "short",
    }).formatToParts(now);
    tzAbbr = parts.find((p) => p.type === "timeZoneName")?.value ?? timezone;
  } catch {
    formattedTime = now.toLocaleTimeString("en-US", {
      timeZone: "UTC",
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
    });
    tzAbbr = "UTC";
  }

  return (
    <button
      type="button"
      onClick={onOpenTimezoneDialog}
      title="Active display timezone — click to configure"
      className="sl-status-item sl-status-pane inline-flex h-5 items-center gap-1 whitespace-nowrap rounded px-1.5 font-mono tabular-nums text-foreground transition-colors hover:bg-accent hover:text-bright"
    >
      <span>{formattedTime}</span>
      <span className="text-muted-foreground">{tzAbbr}</span>
    </button>
  );
}

export function StatusBar({
  workspace,
  timezone,
  navLayout,
  activeRuns,
  keysConfigured,
  configuredSecretsCount,
  keysTooltip,
  refreshing = false,
  uiZoom = DEFAULT_UI_ZOOM,
  textScale = DEFAULT_TEXT_SCALE,
  onChangeUiZoom,
  onChangeTextScale,
  onResetDisplayScale,
  onSelectView,
  onToggleNavOrientation,
  onOpenTimezoneDialog,
  onStopRun,
  onJumpToRun,
  onRefresh,
}: StatusBarProps) {
  const [aiPopoverOpen, setAiPopoverOpen] = useState(false);
  const [displayPopoverOpen, setDisplayPopoverOpen] = useState(false);
  const aiPopoverRef = useRef<HTMLDivElement | null>(null);
  const aiTriggerRef = useRef<HTMLButtonElement | null>(null);
  const displayPopoverRef = useRef<HTMLDivElement | null>(null);
  const displayTriggerRef = useRef<HTMLButtonElement | null>(null);

  useEffect(() => {
    if (activeRuns.length === 0) {
      setAiPopoverOpen(false);
    }
  }, [activeRuns.length]);

  useEffect(() => {
    if (!aiPopoverOpen && !displayPopoverOpen) return;
    function onDocClick(e: MouseEvent) {
      const target = e.target as Node;
      if (
        aiPopoverOpen &&
        aiPopoverRef.current &&
        !aiPopoverRef.current.contains(target) &&
        !aiTriggerRef.current?.contains(target)
      ) {
        setAiPopoverOpen(false);
      }
      if (
        displayPopoverOpen &&
        displayPopoverRef.current &&
        !displayPopoverRef.current.contains(target)
      ) {
        setDisplayPopoverOpen(false);
      }
    }
    function onDocKey(e: KeyboardEvent) {
      if (e.key === "Escape") {
        e.stopPropagation();
        const restoreAi = aiPopoverOpen;
        const restoreDisplay = displayPopoverOpen;
        setAiPopoverOpen(false);
        setDisplayPopoverOpen(false);
        if (restoreDisplay) displayTriggerRef.current?.focus();
        else if (restoreAi) aiTriggerRef.current?.focus();
      }
    }
    document.addEventListener("mousedown", onDocClick);
    document.addEventListener("keydown", onDocKey);
    return () => {
      document.removeEventListener("mousedown", onDocClick);
      document.removeEventListener("keydown", onDocKey);
    };
  }, [aiPopoverOpen, displayPopoverOpen]);

  const effectiveKeysConfigured = keysConfigured || (configuredSecretsCount ?? 0) > 0;
  const keysLabel = effectiveKeysConfigured
    ? configuredSecretsCount !== null && configuredSecretsCount !== undefined
      ? `Keys Ready (${configuredSecretsCount})`
      : "Keys Ready"
    : configuredSecretsCount === 0
      ? "Keys Setup (0)"
      : "Keys Setup";

  const anyPopoverOpen = aiPopoverOpen || displayPopoverOpen;

  return (
    <footer
      aria-label="Workspace Status Bar"
      className={cn(
        "sl-statusbar relative flex h-[26px] shrink-0 select-none items-center justify-between gap-2 border-t border-border bg-header px-2.5 text-[0.6875rem] text-muted-foreground",
        anyPopoverOpen ? "z-[45]" : "z-30",
      )}
    >
      <div className="relative flex min-w-0 items-center">
        <div className="sl-scroll-thin flex min-w-0 items-center gap-2 overflow-x-auto">
          <span
            className="sl-status-pane inline-flex items-center gap-1 whitespace-nowrap font-mono text-[0.65625rem] text-muted-foreground"
            title="Active Profile and Storage"
          >
            <Database className="h-3 w-3 shrink-0 opacity-75" aria-hidden="true" />
            <span>
              {workspace.slug} · {workspace.backend}
            </span>
          </span>

          <span className="sl-status-divider h-3 w-px shrink-0 bg-border" aria-hidden="true" />

          <button
            type="button"
            onClick={() => onSelectView("settings")}
            title={
              keysTooltip ||
              "API Keys & Vault status — click to configure in Settings (Alt+5)"
            }
            className={cn(
              "sl-status-item sl-status-pane inline-flex h-6 min-h-[24px] items-center gap-1 whitespace-nowrap rounded px-1.5 font-medium transition-colors hover:bg-accent",
              effectiveKeysConfigured ? "text-ok-bright" : "text-warn-bright",
            )}
          >
            <KeyRound className="h-3 w-3 shrink-0" aria-hidden="true" />
            <span>{keysLabel}</span>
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
              className="sl-status-pane inline-flex items-center whitespace-nowrap text-muted-foreground"
              title="No active AI sessions"
            >
              AI: Idle
            </span>
          )}
        </div>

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

      <div className="flex shrink-0 items-center gap-2">
        <LiveClock timezone={timezone} onOpenTimezoneDialog={onOpenTimezoneDialog} />

        <span className="sl-status-divider h-3 w-px shrink-0 bg-border" aria-hidden="true" />

        <div className="relative flex items-center" ref={displayPopoverRef}>
          <button
            ref={displayTriggerRef}
            type="button"
            aria-expanded={displayPopoverOpen}
            aria-controls="statusbarDisplayPopover"
            onClick={() => {
              setAiPopoverOpen(false);
              setDisplayPopoverOpen((prev) => !prev);
            }}
            title="Display zoom, text size & navigation layout (Ctrl/Cmd + +/-/0)"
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
                      if (onResetDisplayScale) {
                        onResetDisplayScale();
                      } else {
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
                  <Button
                    type="button"
                    variant="outline"
                    size="xs"
                    onClick={() => onChangeUiZoom?.(stepUiZoom(uiZoom, -1))}
                    disabled={uiZoom <= UI_ZOOM_STEPS[0]}
                    aria-label="Zoom out"
                  >
                    <Minus className="h-3 w-3" aria-hidden="true" />
                  </Button>
                  <Button
                    type="button"
                    variant="outline"
                    size="xs"
                    className="min-w-[48px] font-mono"
                    aria-label="Reset UI zoom to 100%"
                    title="Reset UI zoom to 100%"
                    onClick={() => onChangeUiZoom?.(DEFAULT_UI_ZOOM)}
                  >
                    {formatZoomPercent(uiZoom)}
                  </Button>
                  <Button
                    type="button"
                    variant="outline"
                    size="xs"
                    onClick={() => onChangeUiZoom?.(stepUiZoom(uiZoom, 1))}
                    disabled={uiZoom >= UI_ZOOM_STEPS[UI_ZOOM_STEPS.length - 1]}
                    aria-label="Zoom in"
                  >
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
                        title={`${preset.label} (${Math.round(preset.scale * 100)}%)`}
                        className={cn(
                          "rounded border py-1 text-center text-[0.625rem] font-semibold transition-colors",
                          active
                            ? "border-accent-brand bg-accent-active text-bright"
                            : "border-border bg-deep text-muted-foreground hover:bg-accent hover:text-bright",
                        )}
                      >
                        {preset.shortLabel}
                      </button>
                    );
                  })}
                </div>
              </div>

              <div className="flex items-center justify-between border-t border-border pt-2">
                <span className="text-[0.6875rem] text-muted-foreground">Navigation</span>
                <div className="flex items-center gap-1">
                  <Button
                    type="button"
                    variant={navLayout === "horizontal" ? "default" : "outline"}
                    size="xs"
                    aria-pressed={navLayout === "horizontal"}
                    onClick={() => {
                      if (navLayout !== "horizontal") onToggleNavOrientation();
                    }}
                  >
                    Horizontal
                  </Button>
                  <Button
                    type="button"
                    variant={navLayout === "vertical" ? "default" : "outline"}
                    size="xs"
                    aria-pressed={navLayout === "vertical"}
                    onClick={() => {
                      if (navLayout !== "vertical") onToggleNavOrientation();
                    }}
                  >
                    Vertical
                  </Button>
                </div>
              </div>
            </div>
          )}
        </div>

        <span className="sl-status-divider h-3 w-px shrink-0 bg-border" aria-hidden="true" />

        <span
          className="sl-status-pane whitespace-nowrap font-mono text-[0.65625rem] text-muted-foreground"
          title="SOCLens Native Desktop version"
        >
          v4.0
        </span>

        <span className="sl-status-divider h-3 w-px shrink-0 bg-border" aria-hidden="true" />

        <button
          type="button"
          disabled={refreshing}
          onClick={onRefresh}
          title="Workspace Sync — re-hydrate DB settings and pull live alerts from configured connectors"
          className="sl-status-item sl-status-pane inline-flex h-6 min-h-[24px] items-center gap-1 whitespace-nowrap rounded px-1.5 font-medium text-foreground transition-colors hover:bg-accent hover:text-bright disabled:pointer-events-none disabled:opacity-50"
        >
          <RefreshCw className={cn("h-3 w-3 shrink-0", refreshing && "animate-spin")} aria-hidden="true" />
          <span>{refreshing ? "Refreshing..." : "Refresh"}</span>
        </button>
      </div>
    </footer>
  );
}
