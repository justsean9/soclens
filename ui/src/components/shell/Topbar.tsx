import { useEffect, useRef, useState } from "react";
import {
  ChevronDown, Keyboard, KeyRound, Lock, LogOut,
  Search, Settings, Shield, ShieldAlert, User,
} from "lucide-react";
import { VIEW_META } from "../../lib/navigation";
import { cn } from "../../lib/utils";
import type {
  ActiveRunInfo,
  AnalystIdentity,
  AuthStatusPayload,
  CallerRbacRoleName,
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
  isAdmin?: boolean;
  callerRbacRole?: CallerRbacRoleName;
  killSwitchEngaged: boolean;
  canToggleKillSwitch?: boolean;
  activeRuns: ActiveRunInfo[];
  focusedQueueContext?: FocusedQueueContext | null;
  onReturnToQueue?: () => void;
  onSelectView: (v: ViewId) => void;
  onToggleNavOrientation?: () => void;
  onToggleVerticalMenu: () => void;
  onToggleKillSwitch: () => void;
  onStopRun: (runId: string) => void | Promise<void>;
  onJumpToRun?: (run: ActiveRunInfo) => void;
  onOpenCommandPalette: () => void;
  onOpenShortcuts: () => void;
  onOpenAnalystDialog: () => void;
  onOpenTimezoneDialog?: () => void;
  authStatus?: AuthStatusPayload | null;
  onOpenRoleElevation?: (targetRole: "tier2" | "admin") => void;
  onDropElevatedRole?: () => void | Promise<void>;
  onLockWorkspace?: () => void | Promise<void>;
}

const VIEW_LABELS: Record<ViewId, string> = {
  "free-chat": "AI Threat Hunt",
  "queue-chat": "Queue & Closeout",
  swarm: "Swarm",
  knowledge: "Knowledge",
  tools: "Tools",
  settings: "Settings",
  logs: "Forensic Logs",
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
  isAdmin = false,
  callerRbacRole,
  killSwitchEngaged,
  canToggleKillSwitch = true,
  activeRuns,
  focusedQueueContext = null,
  onReturnToQueue,
  onSelectView,
  onToggleVerticalMenu,
  onToggleKillSwitch,
  onStopRun,
  onJumpToRun,
  onOpenCommandPalette,
  onOpenShortcuts,
  onOpenAnalystDialog,
  authStatus,
  onOpenRoleElevation,
  onDropElevatedRole,
  onLockWorkspace,
}: TopbarProps) {
  const [aiPopoverOpen, setAiPopoverOpen] = useState(false);
  const [userMenuOpen, setUserMenuOpen] = useState(false);
  const aiPopoverRef = useRef<HTMLDivElement | null>(null);
  const userMenuRef = useRef<HTMLDivElement | null>(null);
  const userMenuTriggerRef = useRef<HTMLButtonElement | null>(null);
  const userMenuPanelRef = useRef<HTMLDivElement | null>(null);
  const verticalNavRef = useRef<HTMLDivElement | null>(null);
  const verticalMenuBtnRef = useRef<HTMLButtonElement | null>(null);

  useEffect(() => {
    if (activeRuns.length === 0) {
      setAiPopoverOpen(false);
    }
  }, [activeRuns.length]);

  useEffect(() => {
    if (!userMenuOpen) return;
    const first = userMenuPanelRef.current?.querySelector<HTMLButtonElement>('[role="menuitem"]');
    first?.focus();
  }, [userMenuOpen]);

  useEffect(() => {
    if (!verticalNavOpen) return;
    const first = verticalNavRef.current?.querySelector<HTMLButtonElement>("button");
    first?.focus();
  }, [verticalNavOpen]);

  useEffect(() => {
    if (!aiPopoverOpen && !userMenuOpen && !verticalNavOpen) return;
    function onDocClick(e: MouseEvent) {
      const target = e.target as Node;
      if (aiPopoverOpen && aiPopoverRef.current && !aiPopoverRef.current.contains(target)) {
        setAiPopoverOpen(false);
      }
      if (userMenuOpen && userMenuRef.current && !userMenuRef.current.contains(target)) {
        setUserMenuOpen(false);
      }
      if (
        verticalNavOpen &&
        verticalNavRef.current &&
        !verticalNavRef.current.contains(target) &&
        !verticalMenuBtnRef.current?.contains(target)
      ) {
        onToggleVerticalMenu();
      }
    }
    function onDocKey(e: KeyboardEvent) {
      if (e.key === "Escape") {
        e.stopPropagation();
        const restoreUserFocus = userMenuOpen;
        const restoreVertFocus = verticalNavOpen;
        setAiPopoverOpen(false);
        setUserMenuOpen(false);
        if (verticalNavOpen) onToggleVerticalMenu();
        if (restoreUserFocus) userMenuTriggerRef.current?.focus();
        else if (restoreVertFocus) verticalMenuBtnRef.current?.focus();
      }
    }
    document.addEventListener("mousedown", onDocClick);
    document.addEventListener("keydown", onDocKey);
    return () => {
      document.removeEventListener("mousedown", onDocClick);
      document.removeEventListener("keydown", onDocKey);
    };
  }, [aiPopoverOpen, userMenuOpen, verticalNavOpen, onToggleVerticalMenu]);

  function handleUserMenuKeyDown(e: React.KeyboardEvent<HTMLDivElement>) {
    if (e.key === "Tab") {
      setUserMenuOpen(false);
      return;
    }
    const items = Array.from(
      userMenuPanelRef.current?.querySelectorAll<HTMLButtonElement>('[role="menuitem"]') ?? [],
    );
    if (items.length === 0) return;
    const idx = items.indexOf(document.activeElement as HTMLButtonElement);
    if (e.key === "ArrowDown") {
      e.preventDefault();
      items[(idx + 1 + items.length) % items.length]?.focus();
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      items[(idx - 1 + items.length) % items.length]?.focus();
    } else if (e.key === "Home") {
      e.preventDefault();
      items[0]?.focus();
    } else if (e.key === "End") {
      e.preventDefault();
      items[items.length - 1]?.focus();
    }
  }

  const navItems: {
    id: ViewId;
    label: string;
    shortcut: string;
    badge?: string;
    badgeVariant?: "default" | "cyan" | "warn";
  }[] = VIEW_META.map((meta) => {
    if (meta.id === "queue-chat") {
      return {
        ...meta,
        badge: queueCount > 0 ? String(queueCount) : undefined,
        badgeVariant: "default" as const,
      };
    }
    if (meta.id === "knowledge") {
      return {
        ...meta,
        badge: pendingKnowledgeCount > 0 ? String(pendingKnowledgeCount) : undefined,
        badgeVariant: "warn" as const,
      };
    }
    if (meta.id === "swarm") {
      const effRole = callerRbacRole ?? (isAdmin ? "admin" : "analyst");
      return {
        ...meta,
        badge: effRole === "admin" ? "ADM" : effRole === "tier2_analyst" ? "T2" : "T1",
        badgeVariant: (effRole === "analyst" ? "warn" : "cyan") as "warn" | "cyan",
      };
    }
    return meta;
  });

  const userBadgeText = roleLabel || (identity.source === "manual" ? "MANUAL" : "AUTO");

  const renderNavButtons = () =>
    navItems.map((item) => {
      const active = activeView === item.id;
      const isSettingsTail = item.id === "settings";
      return (
        <button
          key={item.id}
          type="button"
          data-testid={`nav-tab-${item.id}`}
          onClick={() => onSelectView(item.id)}
          title={`${item.label} (${item.shortcut})`}
          aria-current={active ? "page" : undefined}
          className={cn(
            "sl-nav-tab inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-md border px-2 py-1 text-xs font-medium transition-colors",
            isSettingsTail && navLayout === "horizontal" && "ml-auto",
            isSettingsTail && navLayout === "vertical" && "mt-1 border-t border-border/60 pt-1.5",
            active
              ? "active border-accent-brand/80 bg-accent-active font-semibold text-bright"
              : "border-transparent bg-transparent text-muted-foreground hover:bg-accent hover:text-bright",
          )}
        >
          <span>{item.label}</span>
          {item.id === "swarm" && (callerRbacRole ?? (isAdmin ? "admin" : "analyst")) === "analyst" && (
            <Lock className="h-3 w-3 text-warn-bright" aria-hidden="true" />
          )}
          {item.badge && (
            <Badge
              variant={item.badgeVariant ?? "secondary"}
              className="sl-tab-badge px-1.5 py-0 text-[0.59375rem]"
            >
              {item.badge}
            </Badge>
          )}
        </button>
      );
    });

  const anyMenuOpen = aiPopoverOpen || userMenuOpen || verticalNavOpen;

  return (
    <header
      data-testid="app-topbar"
      className={cn(
        "sl-topbar relative flex h-11 min-h-[40px] max-h-[44px] flex-nowrap items-center justify-between gap-2 border-b border-border bg-header px-3",
        anyMenuOpen ? "z-[45]" : "z-30",
      )}
    >
      <div className="flex min-w-0 flex-1 items-center gap-2">
        {navLayout === "vertical" && (
          <Button
            ref={verticalMenuBtnRef}
            type="button"
            variant="secondary"
            size="xs"
            aria-expanded={verticalNavOpen}
            aria-controls="topbarVerticalNav"
            className="sl-win98-btn shrink-0"
            onClick={onToggleVerticalMenu}
          >
            Menu
          </Button>
        )}

        <div className="flex shrink-0 items-center gap-1.5">
          <span className="sl-btn-primary flex h-6 w-6 shrink-0 items-center justify-center rounded-md border border-primary-border bg-primary text-[0.6875rem] font-bold text-primary-foreground">
            {branding.logo_text || "SL"}
          </span>
          <span className="sl-brand-title whitespace-nowrap text-sm font-bold tracking-tight text-bright">
            {branding.app_title || "SOCLens"}
          </span>

          {branding.banner_text && (
            <Badge
              variant="cyan"
              className="sl-pill max-w-[140px] truncate text-[0.625rem]"
              title={branding.banner_text}
            >
              {branding.banner_text}
            </Badge>
          )}
          {navLayout === "vertical" && (
            <Badge variant="default" className="sl-pill shrink-0 text-[0.625rem]">
              {VIEW_LABELS[activeView]}
            </Badge>
          )}
        </div>

        {navLayout === "horizontal" && (
          <nav
            data-testid="primary-nav"
            aria-label="Primary Views"
            className="sl-scroll-thin flex min-w-0 flex-1 flex-nowrap items-center gap-0.5 overflow-x-auto pl-1"
          >
            {renderNavButtons()}
          </nav>
        )}

        {activeView === "free-chat" && focusedQueueContext && (
          <div className="flex min-w-0 shrink items-center gap-1.5 pl-1">
            <Badge
              variant="warn"
              className="sl-pill max-w-[160px] truncate font-mono text-[0.625rem]"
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
        <div ref={verticalNavRef} className="absolute left-3 top-11 z-40">
          <nav
            id="topbarVerticalNav"
            aria-label="Primary Views"
            className="sl-popover flex w-64 flex-col gap-1 rounded-lg border border-border-strong bg-popover p-2 shadow-2xl"
          >
            {renderNavButtons()}
          </nav>
        </div>
      )}

      <div className="flex shrink-0 items-center gap-1.5">
        <Button
          type="button"
          variant="outline"
          size="xs"
          aria-label="Open Command Palette"
          className="sl-win98-btn sl-cmd-trigger h-7 shrink-0 gap-1.5 border-border-strong/80 bg-deep/75 px-2 text-foreground hover:border-border-strong hover:text-bright"
          onClick={onOpenCommandPalette}
          title="Open Command Palette (Ctrl/Cmd+K)"
        >
          <Search className="h-3 w-3 shrink-0 text-muted-foreground" aria-hidden="true" />
          <kbd className="font-mono text-[0.65625rem] font-semibold leading-none">
            {typeof navigator !== "undefined" && /Mac|iPhone|iPad/.test(navigator.platform) ? "⌘K" : "Ctrl+K"}
          </kbd>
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
              <span className="h-1.5 w-1.5 animate-pulse rounded-full bg-cyan-bright" aria-hidden="true" />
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
          isAdmin && canToggleKillSwitch ? (
            <Button
              type="button"
              variant="destructive"
              size="xs"
              data-testid="topbar-kill-switch"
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
              data-testid="topbar-kill-switch"
              className="sl-kill-switch-badge sl-pill sl-btn-danger h-7 shrink-0 gap-1 whitespace-nowrap rounded-md px-2 text-[0.6875rem] font-semibold"
              title="AI Kill Switch is engaged by an administrator"
            >
              <ShieldAlert className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
              <span>AI Kill Switch: ON</span>
            </Badge>
          )
        ) : isAdmin && canToggleKillSwitch ? (
          <Button
            type="button"
            variant="secondary"
            size="xs"
            data-testid="topbar-kill-switch"
            className="sl-win98-btn h-7 shrink-0 border-border bg-bar text-muted-foreground hover:bg-hover hover:text-bright"
            onClick={onToggleKillSwitch}
            title="AI Kill Switch: OFF — click to engage"
          >
            <Shield className="h-3 w-3 shrink-0 text-warn-bright" aria-hidden="true" />
            <span>AI Kill Switch: OFF</span>
          </Button>
        ) : null}

        {onDropElevatedRole && authStatus?.role_elevation.elevated_until_epoch_ms != null && (
          <Button
            type="button"
            variant="outline"
            size="xs"
            data-testid="topbar-lock-role-btn"
            onClick={() => void onDropElevatedRole()}
            title="Lock elevated role & drop back to Tier 1"
            className="sl-win98-btn h-7 shrink-0 gap-1 border-cyan-bright/50 bg-cyan-bg/25 px-2 text-cyan-bright hover:bg-cyan-bg/45"
          >
            <Lock className="h-3 w-3" aria-hidden="true" />
            <span className="font-mono text-[0.625rem] font-semibold uppercase">
              {(authStatus.role_elevation.effective_role ?? callerRbacRole) === "admin"
                ? "Lock ADM"
                : "Lock T2"}
            </span>
          </Button>
        )}

        <div className="relative" ref={userMenuRef}>
          <Button
            ref={userMenuTriggerRef}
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
            <span
              data-testid="topbar-role-badge"
              title={
                authStatus?.role_elevation.elevated_until_epoch_ms
                  ? "Session role is temporarily elevated"
                  : `Active role: ${userBadgeText}`
              }
              className={cn(
                "mr-0.5 rounded border px-1 py-px font-mono text-[0.59375rem] font-semibold uppercase tracking-wide",
                authStatus?.role_elevation.elevated_until_epoch_ms
                  ? "border-cyan-bright/70 bg-cyan-bg/40 text-cyan-bright"
                  : "border-border/80 bg-bar text-foreground",
              )}
            >
              {(() => {
                const eff = authStatus?.role_elevation.effective_role ?? callerRbacRole ?? (isAdmin ? "admin" : "analyst");
                const short = eff === "admin" ? "ADM" : eff === "tier2_analyst" || eff === "tier2" ? "T2" : "T1";
                return authStatus?.role_elevation.elevated_until_epoch_ms ? `${short} ↑` : short;
              })()}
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
              ref={userMenuPanelRef}
              id="topbarUserMenu"
              role="menu"
              aria-label="Analyst menu"
              onKeyDown={handleUserMenuKeyDown}
              className="sl-popover absolute right-0 top-full z-50 mt-1.5 flex w-60 flex-col rounded-lg border border-border-strong bg-popover p-1.5 shadow-2xl"
            >
              <div className="border-b border-border px-2 py-1.5">
                <div className="flex items-center justify-between gap-2">
                  <span className="truncate text-xs font-semibold text-bright">{identity.display_name}</span>
                  <span className="shrink-0 rounded bg-bar px-1.5 py-0.5 font-mono text-[0.5625rem] uppercase text-muted-foreground">
                    {identity.source}
                  </span>
                </div>
                <div className="truncate font-mono text-[0.65625rem] text-dim">{identity.analyst_id}</div>
              </div>

              <div className="flex flex-col gap-0.5 py-1">
                {[
                  { label: "Analyst Identity...", icon: User, onClick: onOpenAnalystDialog },
                  { label: "Keyboard Shortcuts", icon: Keyboard, kbd: "?", onClick: onOpenShortcuts },
                  { label: "Settings", icon: Settings, kbd: "Alt+5", onClick: () => onSelectView("settings") },
                ].map(({ label, icon: Icon, kbd, onClick }) => (
                  <button
                    key={label}
                    type="button"
                    role="menuitem"
                    onClick={() => { setUserMenuOpen(false); onClick(); }}
                    className="flex w-full items-center justify-between gap-2 rounded px-2 py-1.5 text-left text-xs text-foreground transition-colors hover:bg-accent hover:text-bright focus:bg-accent focus:text-bright focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-[-2px] focus-visible:outline-ring"
                  >
                    <span className="inline-flex items-center gap-2">
                      <Icon className="h-3.5 w-3.5 text-muted-foreground" aria-hidden="true" />
                      <span>{label}</span>
                    </span>
                    {kbd && (
                      <kbd className="rounded border border-border bg-deep px-1.5 py-0.5 font-mono text-[0.625rem] text-muted-foreground">
                        {kbd}
                      </kbd>
                    )}
                  </button>
                ))}
              </div>

              {(onOpenRoleElevation || onDropElevatedRole || onLockWorkspace) && (
                <div className="flex flex-col gap-0.5 border-t border-border py-1">
                  {onOpenRoleElevation &&
                    (authStatus?.role_elevation.effective_role ?? callerRbacRole) === "analyst" && (
                      <button
                        type="button"
                        role="menuitem"
                        data-testid="menu-unlock-tier2"
                        onClick={() => { setUserMenuOpen(false); onOpenRoleElevation("tier2"); }}
                        className="flex w-full items-center gap-2 rounded px-2 py-1.5 text-left text-xs text-foreground transition-colors hover:bg-accent hover:text-bright focus:bg-accent focus:text-bright"
                      >
                        <KeyRound className="h-3.5 w-3.5 text-cyan-bright" aria-hidden="true" />
                        <span>Unlock Tier 2...</span>
                      </button>
                    )}
                  {onOpenRoleElevation &&
                    (authStatus?.role_elevation.effective_role ?? callerRbacRole) !== "admin" && (
                      <button
                        type="button"
                        role="menuitem"
                        data-testid="menu-unlock-admin"
                        onClick={() => { setUserMenuOpen(false); onOpenRoleElevation("admin"); }}
                        className="flex w-full items-center gap-2 rounded px-2 py-1.5 text-left text-xs text-foreground transition-colors hover:bg-accent hover:text-bright focus:bg-accent focus:text-bright"
                      >
                        <Shield className="h-3.5 w-3.5 text-warn-bright" aria-hidden="true" />
                        <span>Unlock Admin...</span>
                      </button>
                    )}
                  {onDropElevatedRole && authStatus?.role_elevation.elevated_until_epoch_ms != null && (
                    <button
                      type="button"
                      role="menuitem"
                      data-testid="menu-drop-tier1"
                      onClick={() => { setUserMenuOpen(false); void onDropElevatedRole(); }}
                      className="flex w-full items-center gap-2 rounded px-2 py-1.5 text-left text-xs text-foreground transition-colors hover:bg-accent hover:text-bright focus:bg-accent focus:text-bright"
                    >
                      <LogOut className="h-3.5 w-3.5 text-muted-foreground" aria-hidden="true" />
                      <span>
                        {(authStatus.role_elevation.effective_role ?? callerRbacRole) === "admin"
                          ? "Lock Admin (Drop to Tier 1)"
                          : "Lock Tier 2 (Drop to Tier 1)"}
                      </span>
                    </button>
                  )}
                  {onLockWorkspace && (
                    <button
                      type="button"
                      role="menuitem"
                      data-testid="menu-lock-workspace"
                      onClick={() => { setUserMenuOpen(false); void onLockWorkspace(); }}
                      className="flex w-full items-center justify-between gap-2 rounded px-2 py-1.5 text-left text-xs text-foreground transition-colors hover:bg-accent hover:text-bright focus:bg-accent focus:text-bright"
                    >
                      <span className="inline-flex items-center gap-2">
                        <Lock className="h-3.5 w-3.5 text-muted-foreground" aria-hidden="true" />
                        <span>Lock Workspace</span>
                      </span>
                      <kbd className="rounded border border-border bg-deep px-1.5 py-0.5 font-mono text-[0.625rem] text-muted-foreground">
                        {typeof navigator !== "undefined" && /Mac|iPhone|iPad/.test(navigator.platform) ? "⌘⇧L" : "Ctrl+Shift+L"}
                      </kbd>
                    </button>
                  )}
                </div>
              )}

            </div>
          )}
        </div>
      </div>
    </header>
  );
}
