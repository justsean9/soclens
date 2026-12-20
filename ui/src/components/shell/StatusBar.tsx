import { useEffect, useRef, useState } from "react";
import {
  Bell,
  Keyboard,
  KeyRound,
  Lock,
  LogOut,
  RefreshCw,
  Search,
  Settings,
  Shield,
  User,
} from "lucide-react";
import { isMacPlatform } from "../../lib/keyboard";
import { cn } from "../../lib/utils";
import type {
  ActiveRunInfo,
  AnalystIdentity,
  AuthStatusPayload,
  CallerRbacRoleName,
  ViewId,
  WorkspaceProfile,
} from "../../types";
import { formatKeybinding, useKeybindings } from "../redesign/keybindingsStore";
import { clearToastHistory, markAllToastsRead, useToasts } from "../redesign/toastStore";
import { ActiveRunsPopover } from "./ActiveRunsPopover";

export interface StatusBarProps {
  workspace: WorkspaceProfile;
  timezone: string;
  activeRuns: ActiveRunInfo[];
  keysConfigured: boolean;
  configuredSecretsCount?: number | null;
  keysTooltip?: string;
  roleLabel?: string;
  identity?: AnalystIdentity;
  isAdmin?: boolean;
  callerRbacRole?: CallerRbacRoleName;
  authStatus?: AuthStatusPayload | null;
  refreshing?: boolean;
  uiZoom?: number;
  textScale?: number;
  onChangeUiZoom?: (zoom: number) => void;
  onChangeTextScale?: (scale: number) => void;
  onResetDisplayScale?: () => void;
  onSelectView: (v: ViewId) => void;
  onOpenSettings?: () => void;
  onOpenCommandPalette?: () => void;
  onOpenShortcuts?: () => void;
  onOpenAnalystDialog?: () => void;
  onOpenTimezoneDialog: () => void;
  onOpenRoleElevation?: (targetRole: "tier2" | "admin") => void;
  onDropElevatedRole?: () => void | Promise<void>;
  onLockWorkspace?: () => void | Promise<void>;
  onStopRun: (runId: string) => void | Promise<void>;
  onJumpToRun?: (run: ActiveRunInfo) => void;
  onRefresh: () => void;
}

const MENU_ITEM_CLS =
  "flex w-full items-center gap-2 rounded-md px-2 py-1.5 text-left text-xs text-foreground transition-colors hover:bg-hover hover:text-bright focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring";

/**
 * Clean borderless Adaline Elevation 0 Status Bar:
 * Left: clickable role pill (`● ADM`/`● T2`/`● T1`) with full Identity/Elevation/Lock menu,
 * `Settings`, and `● AI: Idle` (or active runs popover).
 * Right: `Commands [Ctrl+K]`, refresh icon, and `Bell N` notification history popover.
 */
export function StatusBar({
  activeRuns,
  roleLabel = "T1",
  identity,
  isAdmin = false,
  callerRbacRole,
  authStatus,
  refreshing = false,
  onSelectView,
  onOpenSettings,
  onOpenCommandPalette,
  onOpenShortcuts,
  onOpenAnalystDialog,
  onOpenRoleElevation,
  onDropElevatedRole,
  onLockWorkspace,
  onStopRun,
  onJumpToRun,
  onRefresh,
}: StatusBarProps) {
  const { bindings } = useKeybindings();
  const { history, unreadCount } = useToasts();
  const [aiPopoverOpen, setAiPopoverOpen] = useState(false);
  const [roleMenuOpen, setRoleMenuOpen] = useState(false);
  const [bellOpen, setBellOpen] = useState(false);

  const aiPopoverRef = useRef<HTMLDivElement | null>(null);
  const aiTriggerRef = useRef<HTMLButtonElement | null>(null);
  const roleMenuRef = useRef<HTMLDivElement | null>(null);
  const roleTriggerRef = useRef<HTMLButtonElement | null>(null);
  const bellRef = useRef<HTMLDivElement | null>(null);
  const bellTriggerRef = useRef<HTMLButtonElement | null>(null);

  useEffect(() => {
    if (activeRuns.length === 0) setAiPopoverOpen(false);
  }, [activeRuns.length]);

  useEffect(() => {
    if (!aiPopoverOpen && !roleMenuOpen && !bellOpen) return;
    function onDocClick(e: MouseEvent) {
      const t = e.target as Node;
      if (aiPopoverOpen && aiPopoverRef.current && !aiPopoverRef.current.contains(t) && !aiTriggerRef.current?.contains(t)) {
        setAiPopoverOpen(false);
      }
      if (roleMenuOpen && roleMenuRef.current && !roleMenuRef.current.contains(t) && !roleTriggerRef.current?.contains(t)) {
        setRoleMenuOpen(false);
      }
      if (bellOpen && bellRef.current && !bellRef.current.contains(t)) {
        setBellOpen(false);
      }
    }
    function onDocKey(e: KeyboardEvent) {
      if (e.key !== "Escape") return;
      e.stopPropagation();
      const restore = bellOpen ? bellTriggerRef : roleMenuOpen ? roleTriggerRef : aiPopoverOpen ? aiTriggerRef : null;
      setAiPopoverOpen(false);
      setRoleMenuOpen(false);
      setBellOpen(false);
      restore?.current?.focus();
    }
    document.addEventListener("mousedown", onDocClick);
    document.addEventListener("keydown", onDocKey);
    return () => {
      document.removeEventListener("mousedown", onDocClick);
      document.removeEventListener("keydown", onDocKey);
    };
  }, [aiPopoverOpen, bellOpen, roleMenuOpen]);

  const isMac = isMacPlatform();
  const commandsKey = formatKeybinding(bindings["command-palette"], isMac);
  const anyPopoverOpen = aiPopoverOpen || roleMenuOpen || bellOpen;
  const effRole = authStatus?.role_elevation.effective_role ?? callerRbacRole ?? (isAdmin ? "admin" : "analyst");
  const elevated = authStatus?.role_elevation.elevated_until_epoch_ms != null;
  const shortRole = (roleLabel || (effRole === "admin" ? "ADM" : effRole === "tier2_analyst" || effRole === "tier2" ? "T2" : "T1"))
    .trim()
    .toUpperCase();

  return (
    <footer
      aria-label="Workspace Status Bar"
      className={cn(
        "sl-statusbar sl-shell-chrome relative flex h-[28px] shrink-0 select-none items-center justify-between gap-2 px-3 text-[0.6875rem] text-muted-foreground",
        anyPopoverOpen ? "z-[45]" : "z-30",
      )}
    >
      <div className="relative flex min-w-0 items-center gap-2">
        <div className="relative flex items-center" ref={roleMenuRef}>
          <button
            ref={roleTriggerRef}
            type="button"
            data-testid="statusbar-role-indicator"
            aria-haspopup="menu"
            aria-expanded={roleMenuOpen}
            aria-controls="statusbarRoleMenu"
            onClick={() => {
              setAiPopoverOpen(false);
              setBellOpen(false);
              setRoleMenuOpen((prev) => !prev);
            }}
            title={elevated ? `Session role temporarily elevated (${shortRole})` : `Active role: ${shortRole} — account & lock options`}
            className="sl-status-item inline-flex h-6 min-h-[24px] items-center gap-1.5 whitespace-nowrap rounded-md px-1.5 font-mono text-[0.65625rem] font-semibold text-bright transition-colors"
          >
            <span
              className={cn("h-1.5 w-1.5 rounded-full", shortRole.startsWith("ADM") ? "bg-ok" : "bg-cyan-bright")}
              aria-hidden="true"
            />
            <span>{elevated ? `${shortRole} ↑` : shortRole}</span>
          </button>

          {roleMenuOpen && (
            <div
              id="statusbarRoleMenu"
              data-testid="statusbar-role-menu"
              role="menu"
              aria-label="Analyst menu"
              className="absolute bottom-full left-0 z-50 mb-1.5 flex w-60 flex-col rounded-xl border border-border-drawer-rim bg-elev-drawer p-1.5 shadow-[var(--elev-drawer-shadow)]"
            >
              {identity && (
                <div className="border-b border-border-hairline px-2 py-1.5">
                  <div className="flex items-center justify-between gap-2">
                    <span className="truncate text-xs font-semibold text-bright">{identity.display_name}</span>
                    <span className="shrink-0 rounded bg-purple-bg px-1.5 py-0.5 font-mono text-[0.5625rem] font-semibold uppercase text-cyan-bright">
                      {shortRole}
                    </span>
                  </div>
                  <div className="truncate font-mono text-[0.625rem] text-dim">{identity.analyst_id}</div>
                </div>
              )}

              <div className="flex flex-col gap-0.5 py-1">
                {onOpenAnalystDialog && (
                  <button
                    type="button"
                    role="menuitem"
                    onClick={() => {
                      setRoleMenuOpen(false);
                      onOpenAnalystDialog();
                    }}
                    className={MENU_ITEM_CLS}
                  >
                    <User className="h-3.5 w-3.5 text-muted-foreground" aria-hidden="true" />
                    <span>Analyst Identity...</span>
                  </button>
                )}
                {onOpenShortcuts && (
                  <button
                    type="button"
                    role="menuitem"
                    onClick={() => {
                      setRoleMenuOpen(false);
                      onOpenShortcuts();
                    }}
                    className={cn(MENU_ITEM_CLS, "justify-between")}
                  >
                    <span className="inline-flex items-center gap-2">
                      <Keyboard className="h-3.5 w-3.5 text-muted-foreground" aria-hidden="true" />
                      <span>Keyboard Shortcuts</span>
                    </span>{" "}
                    <kbd className="rounded bg-surface px-1.5 py-0.5 font-mono text-[0.59375rem] text-dim">?</kbd>
                  </button>
                )}
                <button
                  type="button"
                  role="menuitem"
                  onClick={() => {
                    setRoleMenuOpen(false);
                    if (onOpenSettings) onOpenSettings();
                    else onSelectView("settings");
                  }}
                  className={cn(MENU_ITEM_CLS, "justify-between")}
                >
                  <span className="inline-flex items-center gap-2">
                    <Settings className="h-3.5 w-3.5 text-muted-foreground" aria-hidden="true" />
                    <span>Settings</span>
                  </span>{" "}
                  <kbd className="rounded bg-surface px-1.5 py-0.5 font-mono text-[0.59375rem] text-dim">
                    {formatKeybinding(bindings["open-settings"], isMac)}
                  </kbd>
                </button>
              </div>

              {(onOpenRoleElevation || onDropElevatedRole || onLockWorkspace) && (
                <div className="flex flex-col gap-0.5 border-t border-border-hairline py-1">
                  {onOpenRoleElevation && effRole === "analyst" && (
                    <button
                      type="button"
                      role="menuitem"
                      data-testid="menu-unlock-tier2"
                      onClick={() => {
                        setRoleMenuOpen(false);
                        onOpenRoleElevation("tier2");
                      }}
                      className={MENU_ITEM_CLS}
                    >
                      <KeyRound className="h-3.5 w-3.5 text-cyan-bright" aria-hidden="true" />
                      <span>Unlock Tier 2...</span>
                    </button>
                  )}
                  {onOpenRoleElevation && effRole !== "admin" && (
                    <button
                      type="button"
                      role="menuitem"
                      data-testid="menu-unlock-admin"
                      onClick={() => {
                        setRoleMenuOpen(false);
                        onOpenRoleElevation("admin");
                      }}
                      className={MENU_ITEM_CLS}
                    >
                      <Shield className="h-3.5 w-3.5 text-warn-bright" aria-hidden="true" />
                      <span>Unlock Admin...</span>
                    </button>
                  )}
                  {onDropElevatedRole && elevated && (
                    <button
                      type="button"
                      role="menuitem"
                      data-testid="menu-drop-tier1"
                      onClick={() => {
                        setRoleMenuOpen(false);
                        void onDropElevatedRole();
                      }}
                      className={MENU_ITEM_CLS}
                    >
                      <LogOut className="h-3.5 w-3.5 text-muted-foreground" aria-hidden="true" />
                      <span>
                        {effRole === "admin"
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
                      onClick={() => {
                        setRoleMenuOpen(false);
                        void onLockWorkspace();
                      }}
                      className={cn(MENU_ITEM_CLS, "justify-between")}
                    >
                      <span className="inline-flex items-center gap-2">
                        <Lock className="h-3.5 w-3.5 text-muted-foreground" aria-hidden="true" />
                        <span>Lock Workspace</span>
                      </span>{" "}
                      <kbd className="rounded bg-surface px-1.5 py-0.5 font-mono text-[0.59375rem] text-dim">
                        {isMac ? "⌘⇧L" : "Ctrl+Shift+L"}
                      </kbd>
                    </button>
                  )}
                </div>
              )}
            </div>
          )}
        </div>

        <button
          type="button"
          data-testid="statusbar-settings-btn"
          onClick={() => (onOpenSettings ? onOpenSettings() : onSelectView("settings"))}
          title="Open Settings overlay"
          className="sl-status-item inline-flex h-6 min-h-[24px] items-center gap-1 whitespace-nowrap rounded-md px-1.5 font-medium text-muted-foreground transition-colors hover:text-bright"
        >
          <Settings className="h-3 w-3 shrink-0" aria-hidden="true" />
          <span>Settings</span>
        </button>

        {activeRuns.length > 0 ? (
          <button
            ref={aiTriggerRef}
            type="button"
            aria-expanded={aiPopoverOpen}
            aria-controls="statusbarActiveAiPopover"
            onClick={() => {
              setRoleMenuOpen(false);
              setBellOpen(false);
              setAiPopoverOpen((prev) => !prev);
            }}
            title="Active AI sessions — click to open or stop"
            className="sl-status-item inline-flex h-6 min-h-[24px] items-center gap-1.5 whitespace-nowrap rounded-md px-1.5 font-medium text-cyan-bright transition-colors"
          >
            <span className="h-1.5 w-1.5 animate-pulse rounded-full bg-cyan-bright" aria-hidden="true" />
            <span>AI: {activeRuns.length} running</span>
          </button>
        ) : (
          <span
            className="inline-flex items-center gap-1.5 whitespace-nowrap px-1.5 text-dim"
            title="No active AI sessions"
          >
            <span className="h-1.5 w-1.5 rounded-full bg-muted-foreground/60" aria-hidden="true" />
            <span>AI: Idle</span>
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

      <div className="flex shrink-0 items-center gap-2">
        <button
          type="button"
          data-testid="statusbar-commands-btn"
          onClick={onOpenCommandPalette}
          title={`Open Commands (${commandsKey})`}
          className="sl-status-item inline-flex h-6 min-h-[24px] items-center gap-1.5 whitespace-nowrap rounded-md px-1.5 font-medium text-muted-foreground transition-colors hover:text-bright"
        >
          <Search className="h-3 w-3 shrink-0" aria-hidden="true" />
          <span>Commands</span>
          <kbd className="rounded bg-surface px-1 py-px font-mono text-[0.59375rem] text-dim">
            {commandsKey}
          </kbd>
        </button>

        <button
          type="button"
          data-testid="statusbar-sync-btn"
          aria-label="Sync workspace"
          disabled={refreshing}
          onClick={onRefresh}
          title="Sync workspace & connectors"
          className="sl-status-item inline-flex h-6 w-6 items-center justify-center rounded-md text-muted-foreground transition-colors hover:text-bright disabled:pointer-events-none disabled:opacity-50"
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
              setRoleMenuOpen(false);
              setBellOpen((prev) => !prev);
            }}
            title="Recent Notifications"
            className="sl-status-item inline-flex h-6 items-center gap-1 rounded-md px-1.5 font-mono text-[0.65625rem] tabular-nums text-muted-foreground transition-colors hover:text-bright"
          >
            <Bell className="h-3 w-3 shrink-0" aria-hidden="true" />
            <span data-testid="statusbar-bell-badge" className={cn(unreadCount > 0 ? "font-semibold text-accent-bright" : "text-dim")}>
              {unreadCount > 9 ? "9+" : unreadCount}
            </span>
          </button>

          {bellOpen && (
            <div
              id="notificationsHistoryPopover"
              data-testid="notifications-history-popover"
              role="dialog"
              aria-label="Recent Notifications"
              className="absolute bottom-full right-0 z-50 mb-1.5 flex w-80 flex-col overflow-hidden rounded-xl border border-border-drawer-rim bg-elev-drawer shadow-[var(--elev-drawer-shadow)]"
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
                        "rounded-lg px-2.5 py-1.5 text-[0.6875rem]",
                        entry.read
                          ? "bg-surface/40 text-muted-foreground"
                          : "border border-border-rim bg-surface text-foreground",
                      )}
                    >
                      <div className="break-words font-semibold text-bright">{entry.title}</div>
                      {entry.message && (
                        <div className="mt-0.5 break-words text-[0.625rem] text-muted-foreground">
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
