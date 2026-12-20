import { useEffect, useRef, useState } from "react";
import {
  ChevronDown, Clock, Keyboard, KeyRound, Lock, LogOut,
  Search, Settings, Shield, ShieldAlert, User,
} from "lucide-react";
import { isMacPlatform } from "../../lib/keyboard";
import { cn } from "../../lib/utils";
import type {
  ActiveRunInfo, AnalystIdentity, AuthStatusPayload,
  CallerRbacRoleName, FocusedQueueContext, UiBranding, ViewId,
} from "../../types";
import { formatKeybinding, useKeybindings } from "../redesign/keybindingsStore";
import { Badge } from "../ui/badge";
import { Button } from "../ui/button";
import { ActiveRunsPopover } from "./ActiveRunsPopover";

export interface TopbarProps {
  activeView: ViewId;
  branding: UiBranding;
  identity: AnalystIdentity;
  roleLabel?: string;
  isAdmin?: boolean;
  callerRbacRole?: CallerRbacRoleName;
  killSwitchEngaged: boolean;
  canToggleKillSwitch?: boolean;
  timezone?: string;
  activeRuns: ActiveRunInfo[];
  focusedQueueContext?: FocusedQueueContext | null;
  onReturnToQueue?: () => void;
  onSelectView: (v: ViewId) => void;
  onOpenSettings?: () => void;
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
  "free-chat": "Hunt",
  "queue-chat": "Queue",
  threat: "Threat",
  knowledge: "Knowledge",
  swarm: "Swarm",
  tools: "Threat",
  settings: "Settings",
  logs: "Forensic Logs",
};

function TopbarSocClock({ timezone = "UTC", onOpenTimezoneDialog }: { timezone?: string; onOpenTimezoneDialog?: () => void }) {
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
    formattedTime = now.toLocaleTimeString("en-US", { timeZone: "UTC", hour: "2-digit", minute: "2-digit", second: "2-digit" });
    tzAbbr = "UTC";
  }
  return (
    <button
      type="button"
      data-testid="topbar-soc-clock"
      onClick={onOpenTimezoneDialog}
      title="Active SOC display timezone — click to configure"
      className="inline-flex h-7 shrink-0 items-center gap-1 whitespace-nowrap rounded-md border border-border/70 bg-deep/65 px-2 font-mono text-[0.65625rem] tabular-nums text-foreground transition-colors hover:border-border-strong hover:bg-hover hover:text-bright"
    >
      <Clock className="h-3 w-3 shrink-0 text-muted-foreground" aria-hidden="true" />
      <span>{formattedTime}</span>
      <span className="text-muted-foreground">{tzAbbr}</span>
    </button>
  );
}

const MENU_ITEM_CLS =
  "flex w-full items-center gap-2 rounded px-2 py-1.5 text-left text-xs text-foreground transition-colors hover:bg-accent hover:text-bright focus:bg-accent focus:text-bright focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-[-2px] focus-visible:outline-ring";

export function Topbar({
  activeView, branding, identity, roleLabel, isAdmin = false, callerRbacRole,
  killSwitchEngaged, canToggleKillSwitch = true, timezone = "UTC", activeRuns, focusedQueueContext = null,
  onReturnToQueue, onSelectView, onOpenSettings, onToggleKillSwitch, onStopRun, onJumpToRun,
  onOpenCommandPalette, onOpenShortcuts, onOpenAnalystDialog, onOpenTimezoneDialog, authStatus,
  onOpenRoleElevation, onDropElevatedRole, onLockWorkspace,
}: TopbarProps) {
  const { bindings } = useKeybindings();
  const [aiPopoverOpen, setAiPopoverOpen] = useState(false);
  const [userMenuOpen, setUserMenuOpen] = useState(false);
  const [portalHasContent, setPortalHasContent] = useState(false);
  const aiPopoverRef = useRef<HTMLDivElement | null>(null);
  const userMenuRef = useRef<HTMLDivElement | null>(null);
  const userMenuTriggerRef = useRef<HTMLButtonElement | null>(null);
  const userMenuPanelRef = useRef<HTMLDivElement | null>(null);
  const viewSlotRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    const el = viewSlotRef.current;
    if (!el) return;
    const sync = () => setPortalHasContent(el.childElementCount > 0);
    sync();
    if (typeof MutationObserver === "undefined") return;
    const observer = new MutationObserver(sync);
    observer.observe(el, { childList: true });
    return () => observer.disconnect();
  }, [activeView]);

  useEffect(() => {
    if (activeRuns.length === 0) setAiPopoverOpen(false);
  }, [activeRuns.length]);
  useEffect(() => {
    if (userMenuOpen) userMenuPanelRef.current?.querySelector<HTMLButtonElement>('[role="menuitem"]')?.focus();
  }, [userMenuOpen]);

  useEffect(() => {
    if (!aiPopoverOpen && !userMenuOpen) return;
    const onDocClick = (e: MouseEvent) => {
      const t = e.target as Node;
      if (aiPopoverOpen && aiPopoverRef.current && !aiPopoverRef.current.contains(t)) setAiPopoverOpen(false);
      if (userMenuOpen && userMenuRef.current && !userMenuRef.current.contains(t)) setUserMenuOpen(false);
    };
    const onDocKey = (e: KeyboardEvent) => {
      if (e.key !== "Escape") return;
      e.stopPropagation();
      const restore = userMenuOpen;
      setAiPopoverOpen(false);
      setUserMenuOpen(false);
      if (restore) userMenuTriggerRef.current?.focus();
    };
    document.addEventListener("mousedown", onDocClick);
    document.addEventListener("keydown", onDocKey);
    return () => { document.removeEventListener("mousedown", onDocClick); document.removeEventListener("keydown", onDocKey); };
  }, [aiPopoverOpen, userMenuOpen]);

  function handleUserMenuKeyDown(e: React.KeyboardEvent<HTMLDivElement>) {
    if (e.key === "Tab") { setUserMenuOpen(false); return; }
    const items = Array.from(userMenuPanelRef.current?.querySelectorAll<HTMLButtonElement>('[role="menuitem"]') ?? []);
    if (!items.length) return;
    const idx = items.indexOf(document.activeElement as HTMLButtonElement);
    if (e.key === "ArrowDown") { e.preventDefault(); items[(idx + 1 + items.length) % items.length]?.focus(); }
    else if (e.key === "ArrowUp") { e.preventDefault(); items[(idx - 1 + items.length) % items.length]?.focus(); }
    else if (e.key === "Home") { e.preventDefault(); items[0]?.focus(); }
    else if (e.key === "End") { e.preventDefault(); items[items.length - 1]?.focus(); }
  }

  const userBadgeText = roleLabel || (identity.source === "manual" ? "MANUAL" : "AUTO");
  const isMac = isMacPlatform();
  const effRole = authStatus?.role_elevation.effective_role ?? callerRbacRole ?? (isAdmin ? "admin" : "analyst");
  const shortRole = effRole === "admin" ? "ADM" : effRole === "tier2_analyst" || effRole === "tier2" ? "T2" : "T1";
  const elevated = authStatus?.role_elevation.elevated_until_epoch_ms != null;

  return (
    <header
      data-testid="app-topbar"
      className={cn(
        "sl-topbar relative flex h-10 min-h-[40px] max-h-[40px] flex-nowrap items-center justify-between gap-2 border-b border-border bg-header px-3",
        aiPopoverOpen || userMenuOpen ? "z-[45]" : "z-30",
      )}
    >
      <div className="flex min-w-0 flex-1 items-center gap-2">
        <div
          id="topbar-view-slot"
          data-testid="topbar-view-slot"
          ref={viewSlotRef}
          className={cn("min-w-0 items-center gap-2", portalHasContent ? "flex flex-1" : "hidden")}
        />
        {!portalHasContent && (
          <span data-testid="topbar-view-title" className="truncate text-xs font-semibold text-bright">
            {VIEW_LABELS[activeView]}
          </span>
        )}
        {branding.banner_text && (
          <Badge variant="cyan" className="sl-pill max-w-[140px] shrink-0 truncate text-[0.625rem]" title={branding.banner_text}>
            {branding.banner_text}
          </Badge>
        )}
        {activeView === "free-chat" && focusedQueueContext && !portalHasContent && (
          <div className="flex min-w-0 shrink items-center gap-1.5 pl-1">
            <Badge variant="warn" className="sl-pill max-w-[160px] truncate font-mono text-[0.625rem]" title={`Queue · ${focusedQueueContext.externalId ?? focusedQueueContext.title}`}>
              Queue · {focusedQueueContext.externalId ?? focusedQueueContext.title}
            </Badge>
            {onReturnToQueue && (
              <Button type="button" variant="outline" size="xs" className="sl-win98-btn shrink-0 whitespace-nowrap" onClick={onReturnToQueue}>
                ← Back to Queue
              </Button>
            )}
          </div>
        )}
      </div>

      <div className="flex shrink-0 items-center gap-1.5">
        <Button
          type="button" variant="outline" size="xs" aria-label="Open Command Palette"
          className="sl-win98-btn sl-cmd-trigger h-7 shrink-0 gap-1.5 border-border-strong/80 bg-deep/75 px-2 text-foreground hover:border-border-strong hover:text-bright"
          onClick={onOpenCommandPalette} title={`Open Command Palette (${formatKeybinding(bindings["command-palette"], isMac)})`}
        >
          <Search className="h-3 w-3 shrink-0 text-muted-foreground" aria-hidden="true" />
          <kbd className="font-mono text-[0.65625rem] font-semibold leading-none">{formatKeybinding(bindings["command-palette"], isMac)}</kbd>
        </Button>

        {activeRuns.length > 0 && (
          <div className="relative" ref={aiPopoverRef}>
            <Button
              type="button" variant="cyan" size="xs" className="sl-win98-btn h-7 shrink-0"
              aria-expanded={aiPopoverOpen} aria-controls="topbarActiveAiPopover"
              onClick={() => { setUserMenuOpen(false); setAiPopoverOpen((p) => !p); }}
              title="Active AI sessions — click to open or stop"
            >
              <span className="h-1.5 w-1.5 animate-pulse rounded-full bg-cyan-bright" aria-hidden="true" />
              <span>AI Active ({activeRuns.length})</span>
            </Button>
            {aiPopoverOpen && (
              <ActiveRunsPopover
                id="topbarActiveAiPopover" activeRuns={activeRuns} direction="down" align="right"
                onClose={() => setAiPopoverOpen(false)} onStopRun={onStopRun}
                onJumpToRun={onJumpToRun} onSelectView={onSelectView}
              />
            )}
          </div>
        )}

        {killSwitchEngaged ? (
          isAdmin && canToggleKillSwitch ? (
            <Button type="button" variant="destructive" size="xs" data-testid="topbar-kill-switch" className="sl-btn-danger h-7 shrink-0" onClick={onToggleKillSwitch} title="AI Kill Switch: ON — click to release">
              <ShieldAlert className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
              <span>AI Kill Switch: ON</span>
            </Button>
          ) : (
            <Badge variant="destructive" role="status" data-testid="topbar-kill-switch" className="sl-kill-switch-badge sl-pill sl-btn-danger h-7 shrink-0 gap-1 whitespace-nowrap rounded-md px-2 text-[0.6875rem] font-semibold" title="AI Kill Switch is engaged by an administrator">
              <ShieldAlert className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
              <span>AI Kill Switch: ON</span>
            </Badge>
          )
        ) : isAdmin && canToggleKillSwitch ? (
          <Button type="button" variant="secondary" size="xs" data-testid="topbar-kill-switch" className="sl-win98-btn h-7 shrink-0 border-border bg-bar text-muted-foreground hover:bg-hover hover:text-bright" onClick={onToggleKillSwitch} title="AI Kill Switch: OFF — click to engage">
            <Shield className="h-3 w-3 shrink-0 text-warn-bright" aria-hidden="true" />
            <span>AI Kill Switch: OFF</span>
          </Button>
        ) : (
          <Badge variant="secondary" role="status" aria-disabled="true" data-testid="topbar-kill-switch" className="sl-pill h-7 shrink-0 gap-1 whitespace-nowrap rounded-md border border-border bg-bar px-2 text-[0.6875rem] font-medium text-muted-foreground" title="AI Kill Switch: OFF (administrator role required to toggle)">
            <Shield className="h-3 w-3 shrink-0 text-muted-foreground" aria-hidden="true" />
            <span>AI Kill Switch: OFF</span>
          </Badge>
        )}

        <TopbarSocClock timezone={timezone} onOpenTimezoneDialog={onOpenTimezoneDialog} />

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
            ref={userMenuTriggerRef} type="button" variant="ghost" size="xs"
            className="sl-win98-btn h-7 shrink-0 gap-1.5 border-border-strong/70 px-2 text-foreground hover:border-border-strong hover:bg-accent hover:text-bright"
            aria-haspopup="menu" aria-expanded={userMenuOpen} aria-controls="topbarUserMenu"
            onClick={() => { setAiPopoverOpen(false); setUserMenuOpen((p) => !p); }}
            title={`Analyst: ${identity.display_name} (${identity.analyst_id})`}
          >
            <span className="h-1.5 w-1.5 shrink-0 rounded-full bg-ok-bright" aria-hidden="true" />
            <span className="max-w-[110px] truncate text-xs font-medium text-bright">{identity.display_name}</span>
            <span
              data-testid="topbar-role-badge"
              title={elevated ? "Session role is temporarily elevated" : `Active role: ${userBadgeText}`}
              className={cn(
                "mr-0.5 rounded border px-1 py-px font-mono text-[0.59375rem] font-semibold uppercase tracking-wide",
                elevated ? "border-cyan-bright/70 bg-cyan-bg/40 text-cyan-bright" : "border-border/80 bg-bar text-foreground",
              )}
            >
              {elevated ? `${shortRole} ↑` : shortRole}
            </span>
            <ChevronDown className={cn("h-3 w-3 shrink-0 text-muted-foreground transition-transform", userMenuOpen && "rotate-180")} aria-hidden="true" />
          </Button>

          {userMenuOpen && (
            <div ref={userMenuPanelRef} id="topbarUserMenu" role="menu" aria-label="Analyst menu" onKeyDown={handleUserMenuKeyDown} className="sl-popover absolute right-0 top-full z-50 mt-1.5 flex w-60 flex-col rounded-lg border border-border-strong bg-popover p-1.5 shadow-2xl">
              <div className="border-b border-border px-2 py-1.5">
                <div className="flex items-center justify-between gap-2">
                  <span className="truncate text-xs font-semibold text-bright">{identity.display_name}</span>
                  <span className="shrink-0 rounded bg-bar px-1.5 py-0.5 font-mono text-[0.5625rem] uppercase text-muted-foreground">{identity.source}</span>
                </div>
                <div className="truncate font-mono text-[0.65625rem] text-dim">{identity.analyst_id}</div>
              </div>
              <div className="flex flex-col gap-0.5 py-1">
                {[
                  { label: "Analyst Identity...", icon: User, onClick: onOpenAnalystDialog },
                  { label: "Keyboard Shortcuts", icon: Keyboard, kbd: "?", onClick: onOpenShortcuts },
                  { label: "Settings", icon: Settings, kbd: formatKeybinding(bindings["open-settings"], isMac), onClick: () => (onOpenSettings ? onOpenSettings() : onSelectView("settings")) },
                ].map(({ label, icon: Icon, kbd, onClick }) => (
                  <button key={label} type="button" role="menuitem" onClick={() => { setUserMenuOpen(false); onClick(); }} className={cn(MENU_ITEM_CLS, "justify-between")}>
                    <span className="inline-flex items-center gap-2">
                      <Icon className="h-3.5 w-3.5 text-muted-foreground" aria-hidden="true" />
                      <span>{label}</span>
                    </span>
                    {kbd && <>{" "}<kbd className="rounded border border-border bg-deep px-1.5 py-0.5 font-mono text-[0.625rem] text-muted-foreground">{kbd}</kbd></>}
                  </button>
                ))}
              </div>
              {(onOpenRoleElevation || onDropElevatedRole || onLockWorkspace) && (
                <div className="flex flex-col gap-0.5 border-t border-border py-1">
                  {onOpenRoleElevation && effRole === "analyst" && (
                    <button type="button" role="menuitem" data-testid="menu-unlock-tier2" onClick={() => { setUserMenuOpen(false); onOpenRoleElevation("tier2"); }} className={MENU_ITEM_CLS}>
                      <KeyRound className="h-3.5 w-3.5 text-cyan-bright" aria-hidden="true" />
                      <span>Unlock Tier 2...</span>
                    </button>
                  )}
                  {onOpenRoleElevation && effRole !== "admin" && (
                    <button type="button" role="menuitem" data-testid="menu-unlock-admin" onClick={() => { setUserMenuOpen(false); onOpenRoleElevation("admin"); }} className={MENU_ITEM_CLS}>
                      <Shield className="h-3.5 w-3.5 text-warn-bright" aria-hidden="true" />
                      <span>Unlock Admin...</span>
                    </button>
                  )}
                  {onDropElevatedRole && elevated && (
                    <button type="button" role="menuitem" data-testid="menu-drop-tier1" onClick={() => { setUserMenuOpen(false); void onDropElevatedRole(); }} className={MENU_ITEM_CLS}>
                      <LogOut className="h-3.5 w-3.5 text-muted-foreground" aria-hidden="true" />
                      <span>
                        {(authStatus.role_elevation.effective_role ?? callerRbacRole) === "admin"
                          ? "Lock Admin (Drop to Tier 1)"
                          : "Lock Tier 2 (Drop to Tier 1)"}
                      </span>
                    </button>
                  )}
                  {onLockWorkspace && (
                    <button type="button" role="menuitem" data-testid="menu-lock-workspace" onClick={() => { setUserMenuOpen(false); void onLockWorkspace(); }} className={cn(MENU_ITEM_CLS, "justify-between")}>
                      <span className="inline-flex items-center gap-2">
                        <Lock className="h-3.5 w-3.5 text-muted-foreground" aria-hidden="true" />
                        <span>Lock Workspace</span>
                      </span>{" "}
                      <kbd className="rounded border border-border bg-deep px-1.5 py-0.5 font-mono text-[0.625rem] text-muted-foreground">{isMac ? "⌘⇧L" : "Ctrl+Shift+L"}</kbd>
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
