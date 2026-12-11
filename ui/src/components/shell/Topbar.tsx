import { useEffect, useRef, useState } from "react";
import { KeyRound, Minus, Plus, RefreshCw, RotateCcw, ShieldAlert, Square, ZoomIn } from "lucide-react";
import {
  DEFAULT_TEXT_SCALE,
  DEFAULT_UI_ZOOM,
  formatZoomPercent,
  stepUiZoom,
  TEXT_SCALE_PRESETS,
  UI_ZOOM_STEPS,
} from "../../lib/uiZoom";
import { cn } from "../../lib/utils";
import type {
  ActiveRunInfo,
  AnalystIdentity,
  FocusedQueueContext,
  UiBranding,
  ViewId,
  WorkspaceProfile,
} from "../../types";
import { Badge } from "../ui/badge";
import { Button } from "../ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "../ui/dialog";
import { Input } from "../ui/input";

interface Props {
  activeView: ViewId;
  navLayout: "horizontal" | "vertical";
  verticalNavOpen: boolean;
  branding: UiBranding;
  workspace: WorkspaceProfile;
  identity: AnalystIdentity;
  timezone: string;
  queueCount: number;
  pendingKnowledgeCount: number;
  isAdmin?: boolean;
  killSwitchEngaged: boolean;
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
  focusedQueueContext?: FocusedQueueContext | null;
  onReturnToQueue?: () => void;
  onSelectView: (v: ViewId) => void;
  onToggleNavOrientation: () => void;
  onToggleVerticalMenu: () => void;
  onToggleKillSwitch: () => void;
  onStopRun: (runId: string) => void | Promise<void>;
  onJumpToRun?: (run: ActiveRunInfo) => void;
  onOpenCommandPalette: () => void;
  onOpenShortcuts: () => void;
  onRefresh: () => void;
  onSaveAnalystId: (analystId: string) => void;
  onSaveTimezone: (tz: string) => void;
}

const VIEW_LABELS: Record<ViewId, string> = {
  "free-chat": "AI Threat Hunt",
  "queue-chat": "Queue & Closeout",
  settings: "User Settings",
  admin: "Admin",
  logs: "Expanded Logs",
  knowledge: "Knowledge",
};

export function Topbar({
  activeView,
  navLayout,
  verticalNavOpen,
  branding,
  workspace,
  identity,
  timezone,
  queueCount,
  pendingKnowledgeCount,
  isAdmin = false,
  killSwitchEngaged,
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
  focusedQueueContext = null,
  onReturnToQueue,
  onSelectView,
  onToggleNavOrientation,
  onToggleVerticalMenu,
  onToggleKillSwitch,
  onStopRun,
  onJumpToRun,
  onOpenCommandPalette,
  onOpenShortcuts,
  onRefresh,
  onSaveAnalystId,
  onSaveTimezone,
}: Props) {
  const [now, setNow] = useState(() => new Date());
  const [analystOpen, setAnalystOpen] = useState(false);
  const [analystInput, setAnalystInput] = useState(identity.analyst_id);
  const [tzOpen, setTzOpen] = useState(false);
  const [tzInput, setTzInput] = useState(timezone);
  const [aiPopoverOpen, setAiPopoverOpen] = useState(false);
  const [displayPopoverOpen, setDisplayPopoverOpen] = useState(false);
  const [stoppingRunId, setStoppingRunId] = useState<string | null>(null);
  const aiPopoverRef = useRef<HTMLDivElement | null>(null);
  const displayPopoverRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    const id = setInterval(() => setNow(new Date()), 1000);
    return () => clearInterval(id);
  }, []);

  useEffect(() => setAnalystInput(identity.analyst_id), [identity.analyst_id]);
  useEffect(() => setTzInput(timezone), [timezone]);
  useEffect(() => {
    if (activeRuns.length === 0) {
      setAiPopoverOpen(false);
    }
  }, [activeRuns.length]);

  useEffect(() => {
    if (!aiPopoverOpen && !displayPopoverOpen) return;
    function onDocClick(e: MouseEvent) {
      if (aiPopoverOpen && aiPopoverRef.current && !aiPopoverRef.current.contains(e.target as Node)) {
        setAiPopoverOpen(false);
      }
      if (
        displayPopoverOpen &&
        displayPopoverRef.current &&
        !displayPopoverRef.current.contains(e.target as Node)
      ) {
        setDisplayPopoverOpen(false);
      }
    }
    function onDocKey(e: KeyboardEvent) {
      if (e.key === "Escape") {
        setAiPopoverOpen(false);
        setDisplayPopoverOpen(false);
      }
    }
    document.addEventListener("mousedown", onDocClick);
    document.addEventListener("keydown", onDocKey);
    return () => {
      document.removeEventListener("mousedown", onDocClick);
      document.removeEventListener("keydown", onDocKey);
    };
  }, [aiPopoverOpen, displayPopoverOpen]);

  let formattedTime = now.toLocaleTimeString();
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
    tzAbbr = "UTC";
  }

  const navItems: {
    id: ViewId;
    label: string;
    shortcut: string;
    badge?: string;
    badgeVariant?: "default" | "cyan" | "warn";
  }[] = [
    { id: "free-chat", label: "AI Threat Hunt", shortcut: "Alt+1" },
    {
      id: "queue-chat",
      label: "Queue & Closeout",
      shortcut: "Alt+2",
      badge: queueCount > 0 ? String(queueCount) : undefined,
      badgeVariant: "default",
    },
    { id: "settings", label: "User Settings", shortcut: "Alt+3" },
    { id: "admin", label: "Admin", shortcut: "Alt+4" },
    { id: "logs", label: "Expanded Logs", shortcut: "Alt+5" },
    {
      id: "knowledge",
      label: "Knowledge",
      shortcut: "Alt+6",
      badge: pendingKnowledgeCount > 0 ? String(pendingKnowledgeCount) : undefined,
      badgeVariant: "warn",
    },
  ];

  const renderNavButtons = () =>
    navItems.map((item) => {
      const active = activeView === item.id;
      return (
        <button
          key={item.id}
          type="button"
          onClick={() => onSelectView(item.id)}
          title={`${item.label} (${item.shortcut})`}
          className={cn(
            "sl-nav-tab inline-flex items-center gap-1.5 whitespace-nowrap rounded-md border px-2.5 py-1 text-xs font-semibold transition-colors",
            active
              ? "active border-accent-brand bg-accent-active text-bright shadow-sm"
              : "border-transparent bg-transparent text-muted-foreground hover:bg-accent hover:text-bright",
          )}
        >
          <span>{item.label}</span>
          {item.badge && (
            <Badge
              variant={item.badgeVariant ?? "secondary"}
              className="sl-tab-badge px-1.5 py-0 text-[9.5px]"
            >
              {item.badge}
            </Badge>
          )}
        </button>
      );
    });

  async function handleStopClick(runId: string) {
    setStoppingRunId(runId);
    try {
      await onStopRun(runId);
    } finally {
      setStoppingRunId((prev) => (prev === runId ? null : prev));
    }
  }

  return (
    <header className="sl-topbar relative z-30 flex flex-wrap items-center justify-between gap-2 border-b border-border bg-header px-3 py-2">
      <div className="flex flex-wrap items-center gap-2">
        {navLayout === "vertical" && (
          <Button variant="secondary" size="xs" className="sl-win98-btn" onClick={onToggleVerticalMenu}>
            Menu
          </Button>
        )}

        <div className="flex items-center gap-2">
          <span className="sl-btn-primary flex h-6 w-6 items-center justify-center rounded-md border border-primary-border bg-primary text-[11px] font-bold text-primary-foreground">
            {branding.logo_text || "SL"}
          </span>
          <span className="sl-brand-title text-sm font-bold tracking-tight text-bright">
            {branding.app_title || "SOCLens"}
          </span>
          <Badge variant="meta" className="font-mono text-[10px]">
            v4.0
          </Badge>
          <Badge
            variant="meta"
            className="font-mono text-[10px]"
            title="Active Profile and Storage"
          >
            {workspace.slug} • {workspace.backend}
          </Badge>
          {branding.banner_text && (
            <Badge variant="cyan" className="sl-pill text-[10px]">
              {branding.banner_text}
            </Badge>
          )}
          {navLayout === "vertical" && (
            <Badge variant="default" className="sl-pill text-[10px]">
              {VIEW_LABELS[activeView]}
            </Badge>
          )}
        </div>

        {navLayout === "horizontal" && (
          <nav aria-label="Primary Views" className="flex flex-wrap items-center gap-1 pl-1">
            {renderNavButtons()}
          </nav>
        )}

        {activeView === "free-chat" && focusedQueueContext && (
          <div className="flex items-center gap-1.5 pl-1">
            <Badge variant="warn" className="sl-pill max-w-[220px] truncate font-mono text-[10px]">
              Queue · {focusedQueueContext.externalId ?? focusedQueueContext.title}
            </Badge>
            {onReturnToQueue && (
              <Button
                type="button"
                variant="outline"
                size="xs"
                className="sl-win98-btn"
                onClick={onReturnToQueue}
              >
                ← Back to Queue
              </Button>
            )}
          </div>
        )}
      </div>

      {navLayout === "vertical" && verticalNavOpen && (
        <nav
          aria-label="Primary Views"
          className="sl-popover absolute left-3 top-12 z-40 flex w-64 flex-col gap-1 rounded-lg border border-border-strong bg-popover p-2 shadow-2xl"
        >
          {renderNavButtons()}
        </nav>
      )}

      <div className="flex flex-wrap items-center gap-1.5">
        {activeRuns.length > 0 && (
          <div className="relative" ref={aiPopoverRef}>
            <Button
              variant="cyan"
              size="xs"
              className="sl-win98-btn"
              aria-expanded={aiPopoverOpen}
              aria-controls="topbarActiveAiPopover"
              onClick={() => setAiPopoverOpen((prev) => !prev)}
              title="Active AI sessions — click to open or stop"
            >
              <span className="h-1.5 w-1.5 animate-pulse rounded-full bg-cyan-bright" />
              AI Active ({activeRuns.length})
            </Button>

            {aiPopoverOpen && (
              <div
                id="topbarActiveAiPopover"
                role="dialog"
                aria-label="Active AI Sessions"
                className="sl-popover absolute right-0 top-full z-50 mt-1.5 flex w-80 max-w-[calc(100vw-24px)] flex-col gap-2 rounded-lg border border-cyan/60 bg-popover p-2.5 shadow-2xl"
              >
                <div className="flex items-center justify-between text-[11.5px] font-bold text-bright">
                  <span>Running AI Sessions ({activeRuns.length})</span>
                  <span className="font-mono text-[10px] text-dim">Native IPC</span>
                </div>
                <div className="flex max-h-64 flex-col gap-1.5 overflow-y-auto">
                  {activeRuns.map((run) => {
                    const isStopping = stoppingRunId === run.run_id;
                    const scopeLabel = run.scope_type === "queue" ? "Queue" : "Hunt";
                    return (
                      <div
                        key={run.run_id}
                        className="flex flex-col gap-1.5 rounded border border-border bg-deep p-2"
                      >
                        <div className="flex items-center justify-between gap-2 text-[11px]">
                          <strong className="truncate text-bright">
                            {scopeLabel}: {run.scope_id}
                          </strong>
                          <span className="font-mono text-[10px] text-cyan-bright">
                            {run.analyst}
                          </span>
                        </div>
                        <div className="flex items-center justify-between gap-2">
                          <span className="truncate font-mono text-[10px] text-dim">
                            {run.run_id.slice(0, 12)}
                            {run.sub_id && run.sub_id !== "default" ? ` • ${run.sub_id}` : ""}
                          </span>
                          <div className="flex items-center gap-1">
                            <Button
                              variant="cyan"
                              size="xs"
                              onClick={() => {
                                setAiPopoverOpen(false);
                                if (onJumpToRun) {
                                  onJumpToRun(run);
                                } else {
                                  onSelectView(run.scope_type === "queue" ? "queue-chat" : "free-chat");
                                }
                              }}
                            >
                              Open →
                            </Button>
                            <Button
                              variant="destructive"
                              size="xs"
                              className="sl-btn-danger"
                              disabled={isStopping}
                              onClick={() => void handleStopClick(run.run_id)}
                            >
                              <Square className="h-2.5 w-2.5 fill-current" />
                              {isStopping ? "Stopping…" : "Stop"}
                            </Button>
                          </div>
                        </div>
                      </div>
                    );
                  })}
                </div>
              </div>
            )}
          </div>
        )}

        <Button
          variant="outline"
          size="xs"
          className={cn(
            "sl-win98-btn",
            keysConfigured ? "border-ok/50 text-ok-bright" : "border-warn/60 text-warn-bright",
          )}
          onClick={() => onSelectView("settings")}
          title={keysTooltip || "API Keys & Vault status — click to configure in User Settings (Alt+3)"}
        >
          <KeyRound className="h-3 w-3" />
          <span>
            {keysConfigured
              ? configuredSecretsCount !== null && configuredSecretsCount !== undefined
                ? `Keys Ready (${configuredSecretsCount})`
                : "Keys Ready"
              : configuredSecretsCount === 0
                ? "Keys Setup (0)"
                : "Keys Setup"}
          </span>
        </Button>

        <Button
          variant="outline"
          size="xs"
          className="sl-win98-btn"
          onClick={() => setAnalystOpen(true)}
          title="Analyst identity — click to configure"
        >
          <span className="h-1.5 w-1.5 rounded-full bg-ok-bright" />
          <span>Analyst: {identity.display_name}</span>
          <Badge variant="subtle" className="ml-1 px-1 py-0 text-[9px]">
            {identity.source === "manual" ? "MANUAL" : "AUTO"}
          </Badge>
        </Button>

        <Button
          variant="outline"
          size="xs"
          className="sl-win98-btn"
          onClick={() => setTzOpen(true)}
          title="Active display timezone — click to configure"
        >
          <span className="font-mono text-bright">{formattedTime}</span>
          <span className="text-muted-foreground">{tzAbbr}</span>
        </Button>

        {isAdmin ? (
          <Button
            variant={killSwitchEngaged ? "destructive" : "secondary"}
            size="xs"
            className={
              killSwitchEngaged
                ? "sl-btn-danger"
                : "sl-win98-btn border-border bg-bar text-muted-foreground hover:bg-hover hover:text-bright"
            }
            onClick={onToggleKillSwitch}
          >
            <ShieldAlert className="h-3.5 w-3.5" />
            {killSwitchEngaged ? "AI Kill Switch: ON" : "AI Kill Switch: OFF"}
          </Button>
        ) : killSwitchEngaged ? (
          <Badge
            variant="destructive"
            className="sl-kill-switch-badge gap-1 px-2 py-0.5 font-semibold"
            title="AI Kill Switch is engaged by an administrator"
          >
            <ShieldAlert className="h-3.5 w-3.5" />
            AI Kill Switch: ON
          </Badge>
        ) : null}

        <div className="relative" ref={displayPopoverRef}>
          <Button
            variant="outline"
            size="xs"
            className="sl-win98-btn font-mono"
            aria-expanded={displayPopoverOpen}
            aria-controls="topbarDisplayPopover"
            onClick={() => setDisplayPopoverOpen((prev) => !prev)}
            title="Display zoom, text size & navigation layout (Ctrl/Cmd + +/-/0)"
          >
            <ZoomIn className="h-3 w-3" />
            <span>{formatZoomPercent(uiZoom)}</span>
          </Button>

          {displayPopoverOpen && (
            <div
              id="topbarDisplayPopover"
              role="dialog"
              aria-label="Display & Zoom"
              className="sl-popover absolute right-0 top-full z-50 mt-1.5 flex w-64 flex-col gap-2.5 rounded-lg border border-border-strong bg-popover p-3 shadow-2xl"
            >
              <div className="flex items-center justify-between">
                <span className="text-[11px] font-bold text-bright">Display &amp; Zoom</span>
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
                  className="inline-flex items-center gap-1 text-[10px] text-muted-foreground hover:text-bright"
                >
                  <RotateCcw className="h-2.5 w-2.5" />
                  Reset
                </button>
              </div>

              <div className="flex items-center justify-between gap-2">
                <span className="text-[11px] text-muted-foreground">UI Zoom</span>
                <div className="flex items-center gap-1">
                  <Button
                    type="button"
                    variant="outline"
                    size="xs"
                    onClick={() => onChangeUiZoom?.(stepUiZoom(uiZoom, -1))}
                    disabled={uiZoom <= UI_ZOOM_STEPS[0]}
                    aria-label="Zoom out"
                  >
                    <Minus className="h-3 w-3" />
                  </Button>
                  <Button
                    type="button"
                    variant="outline"
                    size="xs"
                    className="min-w-[48px] font-mono"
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
                    <Plus className="h-3 w-3" />
                  </Button>
                </div>
              </div>

              <div className="space-y-1">
                <span className="text-[11px] text-muted-foreground">Text Size</span>
                <div className="grid grid-cols-5 gap-1">
                  {TEXT_SCALE_PRESETS.map((preset) => {
                    const active = Math.abs(textScale - preset.scale) < 0.001;
                    return (
                      <button
                        key={preset.id}
                        type="button"
                        onClick={() => onChangeTextScale?.(preset.scale)}
                        title={`${preset.label} (${Math.round(preset.scale * 100)}%)`}
                        className={cn(
                          "rounded border py-1 text-center text-[10px] font-semibold transition-colors",
                          active
                            ? "border-accent-brand bg-accent-active text-bright"
                            : "border-border bg-deep text-muted-foreground hover:bg-hover hover:text-bright",
                        )}
                      >
                        {preset.shortLabel}
                      </button>
                    );
                  })}
                </div>
              </div>

              <div className="flex items-center justify-between border-t border-border pt-2">
                <span className="text-[11px] text-muted-foreground">Navigation</span>
                <div className="flex items-center gap-1">
                  <Button
                    type="button"
                    variant={navLayout === "horizontal" ? "default" : "outline"}
                    size="xs"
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

        <Button
          variant="ghost"
          size="xs"
          className="sl-win98-btn"
          onClick={onOpenCommandPalette}
          title="Open Command Palette (Ctrl/Cmd+K)"
        >
          ⌘K
        </Button>
        <Button
          variant="ghost"
          size="xs"
          className="sl-win98-btn"
          onClick={onOpenShortcuts}
          title="Keyboard Shortcuts (?)"
        >
          ?
        </Button>
        <Button
          variant="secondary"
          size="xs"
          className="sl-win98-btn"
          disabled={refreshing}
          onClick={onRefresh}
          title="Re-hydrate DB settings and pull live alerts from configured connectors"
        >
          <RefreshCw className={cn("h-3 w-3", refreshing && "animate-spin")} />
          {refreshing ? "Refreshing..." : "Refresh"}
        </Button>
      </div>

      <Dialog open={analystOpen} onOpenChange={setAnalystOpen}>
        <DialogContent className="max-w-sm">
          <DialogHeader>
            <DialogTitle>Analyst Identity</DialogTitle>
            <DialogDescription>Source: {identity.source}</DialogDescription>
          </DialogHeader>
          <Input value={analystInput} onChange={(e) => setAnalystInput(e.target.value)} placeholder="Analyst ID..." />
          <DialogFooter>
            <Button variant="ghost" size="sm" onClick={() => { onSaveAnalystId(""); setAnalystOpen(false); }}>
              Reset Auto
            </Button>
            <Button size="sm" className="sl-btn-primary" onClick={() => { onSaveAnalystId(analystInput.trim()); setAnalystOpen(false); }}>
              Save ID
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog open={tzOpen} onOpenChange={setTzOpen}>
        <DialogContent className="max-w-sm">
          <DialogHeader>
            <DialogTitle>Display Timezone</DialogTitle>
            <DialogDescription>Current: {timezone}</DialogDescription>
          </DialogHeader>
          <Input value={tzInput} onChange={(e) => setTzInput(e.target.value)} placeholder="America/New_York, UTC, local" />
          <DialogFooter>
            <Button variant="ghost" size="sm" onClick={() => { onSaveTimezone("America/New_York"); setTzOpen(false); }}>
              US Eastern
            </Button>
            <Button variant="ghost" size="sm" onClick={() => { onSaveTimezone("UTC"); setTzOpen(false); }}>
              UTC
            </Button>
            <Button size="sm" className="sl-btn-primary" onClick={() => { onSaveTimezone(tzInput.trim() || "America/New_York"); setTzOpen(false); }}>
              Apply
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </header>
  );
}
