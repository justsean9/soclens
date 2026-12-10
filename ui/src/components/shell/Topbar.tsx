import { useEffect, useRef, useState } from "react";
import {
  ChevronDown,
  Clock,
  Keyboard,
  PanelLeft,
  PanelTop,
  Search,
  Settings,
  Shield,
  ShieldAlert,
  User,
} from "lucide-react";
import { cn } from "../../lib/utils";
import type {
  ActiveRunInfo,
  AnalystIdentity,
  FocusedQueueContext,
  UiBranding,
  ViewId,
} from "../../types";
import { Badge } from "../ui/badge";
import { Button } from "../ui/button";
import { ActiveRunsPopover } from "./ActiveRunsPopover";

export interface TopbarProps {
  activeView: ViewId;
  navLayout: "horizontal" | "vertical";
  verticalNavOpen: boolean;
  branding: UiBranding;
  identity: AnalystIdentity;
  roleLabel?: string;
  queueCount: number;
  pendingKnowledgeCount: number;
  killSwitchEngaged: boolean;
  canToggleKillSwitch?: boolean;
  activeRuns: ActiveRunInfo[];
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
  onOpenAnalystDialog: () => void;
  onOpenTimezoneDialog: () => void;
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
  identity,
  roleLabel,
  queueCount,
  pendingKnowledgeCount,
  killSwitchEngaged,
  canToggleKillSwitch = true,
  activeRuns,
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
  onOpenAnalystDialog,
  onOpenTimezoneDialog,
}: TopbarProps) {
  const [aiPopoverOpen, setAiPopoverOpen] = useState(false);
  const [userMenuOpen, setUserMenuOpen] = useState(false);
  const aiPopoverRef = useRef<HTMLDivElement | null>(null);
  const userMenuRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (activeRuns.length === 0) {
      setAiPopoverOpen(false);
    }
  }, [activeRuns.length]);

  useEffect(() => {
    if (!aiPopoverOpen && !userMenuOpen) return;
    function onDocClick(e: MouseEvent) {
      const target = e.target as Node;
      if (aiPopoverOpen && aiPopoverRef.current && !aiPopoverRef.current.contains(target)) {
        setAiPopoverOpen(false);
      }
      if (userMenuOpen && userMenuRef.current && !userMenuRef.current.contains(target)) {
        setUserMenuOpen(false);
      }
    }
    function onDocKey(e: KeyboardEvent) {
      if (e.key === "Escape") {
        setAiPopoverOpen(false);
        setUserMenuOpen(false);
      }
    }
    document.addEventListener("mousedown", onDocClick);
    document.addEventListener("keydown", onDocKey);
    return () => {
      document.removeEventListener("mousedown", onDocClick);
      document.removeEventListener("keydown", onDocKey);
    };
  }, [aiPopoverOpen, userMenuOpen]);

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

  const userBadgeText = roleLabel || (identity.source === "manual" ? "MANUAL" : "AUTO");

  const renderNavButtons = () =>
    navItems.map((item) => {
      const active = activeView === item.id;
      return (
        <button
          key={item.id}
          type="button"
          onClick={() => onSelectView(item.id)}
          title={`${item.label} (${item.shortcut})`}
          aria-current={active ? "page" : undefined}
          className={cn(
            "sl-nav-tab inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-md border px-2 py-1 text-xs font-medium transition-colors",
            active
              ? "active border-accent-brand/80 bg-accent-active font-semibold text-bright"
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

  return (
    <header className="sl-topbar relative z-30 flex h-11 min-h-[40px] max-h-[44px] flex-nowrap items-center justify-between gap-2 border-b border-border bg-header px-3">
      <div className="flex min-w-0 items-center gap-2">
        {navLayout === "vertical" && (
          <Button
            type="button"
            variant="secondary"
            size="xs"
            className="sl-win98-btn shrink-0"
            onClick={onToggleVerticalMenu}
          >
            Menu
          </Button>
        )}

        <div className="flex shrink-0 items-center gap-1.5">
          <span className="sl-btn-primary flex h-6 w-6 shrink-0 items-center justify-center rounded-md border border-primary-border bg-primary text-[11px] font-bold text-primary-foreground">
            {branding.logo_text || "SL"}
          </span>
          <span className="sl-brand-title whitespace-nowrap text-sm font-bold tracking-tight text-bright">
            {branding.app_title || "SOCLens"}
          </span>
          {branding.banner_text && (
            <Badge
              variant="cyan"
              className="sl-pill max-w-[140px] truncate text-[10px]"
              title={branding.banner_text}
            >
              {branding.banner_text}
            </Badge>
          )}
          {navLayout === "vertical" && (
            <Badge variant="default" className="sl-pill shrink-0 text-[10px]">
              {VIEW_LABELS[activeView]}
            </Badge>
          )}
        </div>

        {navLayout === "horizontal" && (
          <nav
            aria-label="Primary Views"
            className="flex min-w-0 flex-nowrap items-center gap-0.5 pl-1"
          >
            {renderNavButtons()}
          </nav>
        )}

        {activeView === "free-chat" && focusedQueueContext && (
          <div className="flex min-w-0 shrink items-center gap-1.5 pl-1">
            <Badge
              variant="warn"
              className="sl-pill max-w-[160px] truncate font-mono text-[10px]"
              title={`Queue · ${focusedQueueContext.externalId ?? focusedQueueContext.title}`}
            >
              Queue · {focusedQueueContext.externalId ?? focusedQueueContext.title}
            </Badge>
            {onReturnToQueue && (
              <Button
                type="button"
                variant="outline"
                size="xs"
                className="sl-win98-btn shrink-0 whitespace-nowrap"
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
          className="sl-popover absolute left-3 top-11 z-40 flex w-64 flex-col gap-1 rounded-lg border border-border-strong bg-popover p-2 shadow-2xl"
        >
          {renderNavButtons()}
        </nav>
      )}

      <div className="flex shrink-0 items-center gap-1.5">
        <Button
          type="button"
          variant="outline"
          size="xs"
          className="sl-win98-btn sl-cmd-trigger h-7 shrink-0 gap-1.5 border-border-strong/80 bg-deep/75 px-2 text-foreground hover:border-border-strong hover:text-bright"
          onClick={onOpenCommandPalette}
          title="Open Command Palette (Ctrl/Cmd+K)"
        >
          <Search className="h-3 w-3 shrink-0 text-muted-foreground" aria-hidden="true" />
          <kbd className="font-mono text-[10.5px] font-semibold leading-none">⌘K</kbd>
        </Button>

        {activeRuns.length > 0 && (
          <div className="relative" ref={aiPopoverRef}>
            <Button
              type="button"
              variant="cyan"
              size="xs"
              className="sl-win98-btn h-7 shrink-0"
              aria-expanded={aiPopoverOpen}
              aria-controls="topbarActiveAiPopover"
              onClick={() => {
                setUserMenuOpen(false);
                setAiPopoverOpen((prev) => !prev);
              }}
              title="Active AI sessions — click to open or stop"
            >
              <span className="h-1.5 w-1.5 animate-pulse rounded-full bg-cyan-bright" />
              <span>AI Active ({activeRuns.length})</span>
            </Button>

            {aiPopoverOpen && (
              <ActiveRunsPopover
                id="topbarActiveAiPopover"
                activeRuns={activeRuns}
                direction="down"
                align="right"
                onClose={() => setAiPopoverOpen(false)}
                onStopRun={onStopRun}
                onJumpToRun={onJumpToRun}
                onSelectView={onSelectView}
              />
            )}
          </div>
        )}

        {killSwitchEngaged ? (
          canToggleKillSwitch ? (
            <Button
              type="button"
              variant="destructive"
              size="xs"
              className="sl-btn-danger h-7 shrink-0"
              onClick={onToggleKillSwitch}
              title="AI Kill Switch: ON — click to release"
            >
              <ShieldAlert className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
              <span>AI Kill Switch: ON</span>
            </Button>
          ) : (
            <Badge
              variant="destructive"
              role="status"
              className="sl-pill sl-btn-danger h-7 shrink-0 gap-1 whitespace-nowrap rounded-md px-2 text-[11px]"
              title="AI Kill Switch: ON (Admin permission required to release)"
            >
              <ShieldAlert className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
              <span>AI Kill Switch: ON</span>
            </Badge>
          )
        ) : canToggleKillSwitch ? (
          <Button
            type="button"
            variant="ghost"
            size="xs"
            className="sl-win98-btn h-7 shrink-0 border-border-strong/70 text-foreground hover:border-border-strong hover:bg-accent hover:text-bright"
            onClick={onToggleKillSwitch}
            title="AI Kill Switch: OFF — click to engage"
          >
            <Shield className="h-3 w-3 shrink-0 text-warn-bright" aria-hidden="true" />
            <span>Kill Switch</span>
          </Button>
        ) : null}

        <div className="relative" ref={userMenuRef}>
          <Button
            type="button"
            variant="ghost"
            size="xs"
            className="sl-win98-btn h-7 shrink-0 gap-1.5 border-border-strong/70 px-2 text-foreground hover:border-border-strong hover:bg-accent hover:text-bright"
            aria-haspopup="menu"
            aria-expanded={userMenuOpen}
            aria-controls="topbarUserMenu"
            onClick={() => {
              setAiPopoverOpen(false);
              setUserMenuOpen((prev) => !prev);
            }}
            title={`Analyst: ${identity.display_name} (${identity.analyst_id})`}
          >
            <span className="h-1.5 w-1.5 shrink-0 rounded-full bg-ok-bright" aria-hidden="true" />
            <span className="max-w-[110px] truncate text-xs font-medium text-bright">
              {identity.display_name}
            </span>
            <span className="mr-0.5 rounded border border-border/80 bg-bar px-1 py-px font-mono text-[9.5px] font-semibold uppercase tracking-wide text-foreground">
              {userBadgeText}
            </span>
            <ChevronDown
              className={cn(
                "h-3 w-3 shrink-0 text-muted-foreground transition-transform",
                userMenuOpen && "rotate-180",
              )}
              aria-hidden="true"
            />
          </Button>

          {userMenuOpen && (
            <div
              id="topbarUserMenu"
              role="menu"
              aria-label="Analyst menu"
              className="sl-popover absolute right-0 top-full z-50 mt-1.5 flex w-60 flex-col rounded-lg border border-border-strong bg-popover p-1.5 shadow-2xl"
            >
              <div className="border-b border-border px-2 py-1.5">
                <div className="flex items-center justify-between gap-2">
                  <span className="truncate text-xs font-semibold text-bright">
                    {identity.display_name}
                  </span>
                  <span className="shrink-0 rounded bg-bar px-1.5 py-0.5 font-mono text-[9px] uppercase text-muted-foreground">
                    {identity.source}
                  </span>
                </div>
                <div className="truncate font-mono text-[10.5px] text-dim">
                  {identity.analyst_id}
                </div>
              </div>

              <div className="flex flex-col gap-0.5 py-1">
                <button
                  type="button"
                  role="menuitem"
                  onClick={() => {
                    setUserMenuOpen(false);
                    onOpenAnalystDialog();
                  }}
                  className="flex w-full items-center justify-between gap-2 rounded px-2 py-1.5 text-left text-xs text-foreground transition-colors hover:bg-accent hover:text-bright"
                >
                  <span className="inline-flex items-center gap-2">
                    <User className="h-3.5 w-3.5 text-muted-foreground" aria-hidden="true" />
                    <span>Analyst Identity...</span>
                  </span>
                </button>

                <button
                  type="button"
                  role="menuitem"
                  onClick={() => {
                    setUserMenuOpen(false);
                    onOpenTimezoneDialog();
                  }}
                  className="flex w-full items-center justify-between gap-2 rounded px-2 py-1.5 text-left text-xs text-foreground transition-colors hover:bg-accent hover:text-bright"
                >
                  <span className="inline-flex items-center gap-2">
                    <Clock className="h-3.5 w-3.5 text-muted-foreground" aria-hidden="true" />
                    <span>Display Timezone...</span>
                  </span>
                </button>

                <button
                  type="button"
                  role="menuitem"
                  onClick={() => {
                    setUserMenuOpen(false);
                    onOpenShortcuts();
                  }}
                  className="flex w-full items-center justify-between gap-2 rounded px-2 py-1.5 text-left text-xs text-foreground transition-colors hover:bg-accent hover:text-bright"
                >
                  <span className="inline-flex items-center gap-2">
                    <Keyboard className="h-3.5 w-3.5 text-muted-foreground" aria-hidden="true" />
                    <span>Keyboard Shortcuts</span>
                  </span>
                  <kbd className="rounded border border-border bg-deep px-1.5 py-0.5 font-mono text-[10px] text-muted-foreground">
                    ?
                  </kbd>
                </button>

                <button
                  type="button"
                  role="menuitem"
                  onClick={() => {
                    setUserMenuOpen(false);
                    onSelectView("settings");
                  }}
                  className="flex w-full items-center justify-between gap-2 rounded px-2 py-1.5 text-left text-xs text-foreground transition-colors hover:bg-accent hover:text-bright"
                >
                  <span className="inline-flex items-center gap-2">
                    <Settings className="h-3.5 w-3.5 text-muted-foreground" aria-hidden="true" />
                    <span>User Settings</span>
                  </span>
                  <kbd className="rounded border border-border bg-deep px-1.5 py-0.5 font-mono text-[10px] text-muted-foreground">
                    Alt+3
                  </kbd>
                </button>
              </div>

              <div className="border-t border-border pt-1">
                <button
                  type="button"
                  role="menuitem"
                  onClick={() => {
                    setUserMenuOpen(false);
                    onToggleNavOrientation();
                  }}
                  className="flex w-full items-center gap-2 rounded px-2 py-1.5 text-left text-xs text-foreground transition-colors hover:bg-accent hover:text-bright"
                >
                  {navLayout === "horizontal" ? (
                    <PanelLeft className="h-3.5 w-3.5 text-muted-foreground" aria-hidden="true" />
                  ) : (
                    <PanelTop className="h-3.5 w-3.5 text-muted-foreground" aria-hidden="true" />
                  )}
                  <span>
                    {navLayout === "horizontal"
                      ? "Switch to Vertical Nav"
                      : "Switch to Horizontal Nav"}
                  </span>
                </button>
              </div>
            </div>
          )}
        </div>
      </div>
    </header>
  );
}
