import { useEffect, useRef, useState } from "react";
import {
  ArrowLeft, Bookmark, BookOpen, Crosshair, Inbox, Lock, Network,
  PanelLeftClose, PanelLeftOpen, Radar, Search, SquarePen,
} from "lucide-react";
import { isMacPlatform } from "../../lib/keyboard";
import type { SettingsSectionId } from "../../lib/navigation";
import { cn } from "../../lib/utils";
import type {
  ActiveRunInfo, CallerRbacRoleName, Channel, ChatGroup,
  Persona, ToolDefinition, UiBranding, ViewId,
} from "../../types";
import { ADMIN_NAV_ITEMS, LOGS_NAV_ITEMS, PERSONAL_NAV_ITEMS, SettingsSidebar } from "../../views/settings/SettingsSidebar";
import { formatKeybinding, useKeybindings } from "../redesign/keybindingsStore";
import { Badge } from "../ui/badge";
import { AppSidebarHuntTree } from "./AppSidebarHuntTree";

const MIN_WIDTH = 240;
const MAX_WIDTH = 360;

export interface AppSidebarProps {
  activeView: ViewId;
  previousNonSettingsView: ViewId;
  branding: UiBranding;
  collapsed: boolean;
  width: number;
  queueCount: number;
  pendingKnowledgeCount: number;
  isAdmin: boolean;
  callerRbacRole?: CallerRbacRoleName;
  onToggleCollapsed: () => void;
  onResizeWidth: (nextWidth: number) => void;
  onSelectView: (v: ViewId) => void;
  onNewHunt: (groupId?: string | null) => void | Promise<unknown>;
  onOpenCommandPalette: () => void;
  onOpenSavedCommands?: () => void;
  settingsSection: SettingsSectionId;
  settingsSearchQuery: string;
  settingsConnectedOrgCount: number;
  settingsDbManagedCount: number;
  onSettingsSearchChange: (q: string) => void;
  onSelectSettingsSection: (section: SettingsSectionId) => void;
  channels: Channel[];
  chatGroups: ChatGroup[];
  currentAnalystId: string;
  activeChannelId: string;
  personas: Persona[];
  activePersonaId: string | null;
  activeRuns: ActiveRunInfo[];
  availableTools: ToolDefinition[];
  onSelectChannel: (id: string) => void;
  onOpenChannelInNewTile: (id: string) => void;
  onSelectPersonaForHunt: (persona: Persona) => void | Promise<void>;
  onDeleteThread: (id: string) => Promise<void>;
  onClearThread: (id: string) => Promise<void>;
  onDuplicateThread: (id: string) => Promise<void>;
  onPinThread: (id: string, pinned: boolean) => Promise<void>;
  onBootstrapRefresh: () => Promise<void>;
  onToolConfigChanged?: () => void;
}

export function AppSidebar(props: AppSidebarProps) {
  const {
    activeView, previousNonSettingsView, branding, collapsed, width, queueCount,
    pendingKnowledgeCount, isAdmin, callerRbacRole, onToggleCollapsed, onResizeWidth,
    onSelectView, onNewHunt, onOpenCommandPalette, onOpenSavedCommands,
    settingsSection, settingsSearchQuery, settingsConnectedOrgCount, settingsDbManagedCount,
    onSettingsSearchChange, onSelectSettingsSection,
  } = props;
  const [viewportWidth, setViewportWidth] = useState<number>(() => (typeof window !== "undefined" ? window.innerWidth : 1440));
  const [narrowOverlayOpen, setNarrowOverlayOpen] = useState(false);
  const draggingRef = useRef(false);
  const resizeCleanupRef = useRef<(() => void) | null>(null);
  const isNarrow = viewportWidth < 900;
  const effectiveCollapsed = isNarrow ? !narrowOverlayOpen : collapsed;

  useEffect(() => {
    const onResize = () => {
      setViewportWidth(window.innerWidth);
      if (window.innerWidth >= 900) setNarrowOverlayOpen(false);
    };
    window.addEventListener("resize", onResize);
    return () => window.removeEventListener("resize", onResize);
  }, []);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && !e.altKey && !e.shiftKey && e.key.toLowerCase() === "b") {
        e.preventDefault();
        if (window.innerWidth < 900) setNarrowOverlayOpen((p) => !p);
        else onToggleCollapsed();
      } else if (e.key === "Escape" && narrowOverlayOpen) {
        setNarrowOverlayOpen(false);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [narrowOverlayOpen, onToggleCollapsed]);

  useEffect(() => () => { resizeCleanupRef.current?.(); resizeCleanupRef.current = null; }, []);

  function startResize(e: React.MouseEvent) {
    e.preventDefault();
    resizeCleanupRef.current?.();
    draggingRef.current = true;
    const startX = e.clientX;
    const startW = width;
    const onMove = (ev: MouseEvent) => {
      if (draggingRef.current) onResizeWidth(Math.max(MIN_WIDTH, Math.min(MAX_WIDTH, startW + (ev.clientX - startX))));
    };
    const cleanup = () => {
      draggingRef.current = false;
      window.removeEventListener("mousemove", onMove);
      window.removeEventListener("mouseup", cleanup);
      window.removeEventListener("pointercancel", cleanup);
      resizeCleanupRef.current = null;
    };
    resizeCleanupRef.current = cleanup;
    window.addEventListener("mousemove", onMove);
    window.addEventListener("mouseup", cleanup);
    window.addEventListener("pointercancel", cleanup);
  }

  const { bindings } = useKeybindings();
  const effRole = callerRbacRole ?? (isAdmin ? "admin" : "analyst");
  const kbdSearch = formatKeybinding(bindings["command-palette"], isMacPlatform());
  const closeNarrow = () => { if (isNarrow) setNarrowOverlayOpen(false); };
  const backTarget: ViewId = previousNonSettingsView === "settings" ? "free-chat" : previousNonSettingsView;
  const clampedWidth = Math.max(MIN_WIDTH, Math.min(MAX_WIDTH, width));

  const navItems: {
    id: ViewId; label: string; shortcut: string; icon: typeof Crosshair;
    badge?: string; badgeVariant?: "default" | "secondary" | "cyan" | "warn"; locked?: boolean;
  }[] = [
    { id: "free-chat", label: "Hunt", shortcut: bindings["view-free-chat"] || "Alt+1", icon: Crosshair },
    { id: "queue-chat", label: "Queue", shortcut: bindings["view-queue-chat"] || "Alt+2", icon: Inbox, badge: queueCount > 0 ? String(queueCount) : undefined, badgeVariant: "default" },
    { id: "threat", label: "Threat", shortcut: bindings["view-threat"] || "Alt+3", icon: Radar },
    { id: "knowledge", label: "Knowledge", shortcut: bindings["view-knowledge"] || "Alt+4", icon: BookOpen, badge: pendingKnowledgeCount > 0 ? String(pendingKnowledgeCount) : undefined, badgeVariant: "warn" },
    { id: "swarm", label: "Swarm", shortcut: bindings["view-swarm"] || "Alt+5", icon: Network, badge: effRole === "admin" ? "ADM" : effRole === "tier2_analyst" ? "T2" : "T1", badgeVariant: effRole === "analyst" ? "warn" : "cyan", locked: effRole === "analyst" },
  ];

  const compactNavBtn = (item: (typeof navItems)[number]) => {
    const Icon = item.icon;
    const active = activeView === item.id;
    return (
      <button
        key={item.id} type="button" data-testid={`nav-tab-${item.id}`}
        aria-label={item.label} aria-current={active ? "page" : undefined} title={`${item.label} (${item.shortcut})`}
        onClick={() => { onSelectView(item.id); closeNarrow(); }}
        className={cn(
          "relative flex h-8 w-8 items-center justify-center rounded-md border transition-colors",
          active ? "border-accent-brand/80 bg-accent-active text-bright" : "border-transparent text-muted-foreground hover:bg-hover/75 hover:text-bright",
        )}
      >
        <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
        {item.badge && (
          <span className="absolute -right-0.5 -top-0.5 rounded-full bg-accent-brand px-1 text-[0.53125rem] font-bold leading-tight text-primary-foreground">
            {item.badge}
          </span>
        )}
      </button>
    );
  };

  const expandedNavBtn = (item: (typeof navItems)[number]) => {
    const Icon = item.icon;
    const active = activeView === item.id;
    return (
      <button
        key={item.id} type="button" data-testid={`nav-tab-${item.id}`}
        title={`${item.label} (${item.shortcut})`} aria-current={active ? "page" : undefined}
        onClick={() => { onSelectView(item.id); closeNarrow(); }}
        className={cn(
          "sl-nav-tab flex w-full items-center justify-between gap-2 rounded-md border px-2 py-1.5 text-left text-xs font-medium transition-colors",
          active ? "active border-accent-brand/80 bg-accent-active font-semibold text-bright" : "border-transparent text-muted-foreground hover:bg-hover/75 hover:text-bright",
        )}
      >
        <span className="flex min-w-0 items-center gap-2">
          <Icon className="h-3.5 w-3.5 shrink-0 opacity-85" aria-hidden="true" />
          <span className="truncate">{item.label}</span>
        </span>{" "}
        <span className="flex shrink-0 items-center gap-1">
          {item.locked && <Lock className="h-3 w-3 text-warn-bright" aria-hidden="true" />}
          {item.badge && <Badge variant={item.badgeVariant ?? "secondary"} className="sl-tab-badge px-1.5 py-0 text-[0.59375rem]">{item.badge}</Badge>}
        </span>
      </button>
    );
  };

  return (
    <>
      {isNarrow && narrowOverlayOpen && (
        <div aria-hidden="true" data-testid="app-sidebar-backdrop" onClick={() => setNarrowOverlayOpen(false)} className="fixed inset-0 z-30 bg-black/50" />
      )}
      <aside
        data-testid="app-sidebar"
        data-collapsed={effectiveCollapsed ? "true" : "false"}
        aria-label="Workspace Navigation"
        style={effectiveCollapsed ? { width: "52px" } : { width: `${clampedWidth}px` }}
        className={cn(
          "sl-sidebar relative flex shrink-0 flex-col border-r border-border bg-header select-none",
          isNarrow && narrowOverlayOpen && "fixed inset-y-0 left-0 z-40 shadow-2xl",
        )}
      >
        <div className={cn("flex h-10 shrink-0 items-center border-b border-border/60", effectiveCollapsed ? "justify-center px-1" : "justify-between gap-2 px-2.5")}>
          {!effectiveCollapsed && (
            <div className="flex min-w-0 items-center gap-1.5">
              <span className="sl-btn-primary flex h-6 w-6 shrink-0 items-center justify-center rounded-md border border-primary-border bg-primary text-[0.6875rem] font-bold text-primary-foreground">
                {branding.logo_text || "SL"}
              </span>
              <span className="sl-brand-title truncate text-sm font-bold tracking-tight text-bright">
                {branding.app_title || "SOCLens"}
              </span>
            </div>
          )}
          <button
            type="button" data-testid="sidebar-toggle-btn"
            aria-label={effectiveCollapsed ? "Expand sidebar" : "Collapse sidebar"}
            title="Toggle sidebar (Ctrl/Cmd+B)"
            onClick={() => (isNarrow ? setNarrowOverlayOpen((p) => !p) : onToggleCollapsed())}
            className="inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-md text-muted-foreground transition-colors hover:bg-hover hover:text-bright"
          >
            {effectiveCollapsed ? <PanelLeftOpen className="h-4 w-4" aria-hidden="true" /> : <PanelLeftClose className="h-4 w-4" aria-hidden="true" />}
          </button>
        </div>

        {activeView === "settings" ? (
          effectiveCollapsed ? (
            <div className="flex min-h-0 flex-1 flex-col items-center gap-1.5 overflow-y-auto py-2">
              <button type="button" data-testid="sidebar-back-to-app" aria-label="Back to app" title="Back to app" onClick={() => { onSelectView(backTarget); closeNarrow(); }} className="flex h-8 w-8 items-center justify-center rounded-md text-muted-foreground hover:bg-hover hover:text-bright">
                <ArrowLeft className="h-4 w-4" aria-hidden="true" />
              </button>
              <div className="h-px w-6 bg-border/60" />
              {[...PERSONAL_NAV_ITEMS, ...LOGS_NAV_ITEMS, ...(isAdmin ? ADMIN_NAV_ITEMS : [])].map((item) => {
                const Icon = item.icon;
                const active = settingsSection === item.id;
                return (
                  <button
                    key={item.id} type="button" data-testid={`settings-nav-${item.id}`}
                    aria-label={item.label} aria-current={active ? "page" : undefined} title={item.label}
                    onClick={() => onSelectSettingsSection(item.id)}
                    className={cn("flex h-8 w-8 items-center justify-center rounded-md transition-colors", active ? "bg-accent-active text-bright" : "text-muted-foreground hover:bg-hover hover:text-bright")}
                  >
                    <Icon className="h-4 w-4" aria-hidden="true" />
                  </button>
                );
              })}
            </div>
          ) : (
            <div className="flex min-h-0 flex-1 flex-col">
              <div className="border-b border-border/50 px-2 py-2">
                <button type="button" data-testid="sidebar-back-to-app" onClick={() => { onSelectView(backTarget); closeNarrow(); }} className="flex w-full items-center gap-2 rounded-md px-2 py-1.5 text-left text-xs font-medium text-muted-foreground transition-colors hover:bg-hover/75 hover:text-bright">
                  <ArrowLeft className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                  <span>Back to app</span>
                </button>
              </div>
              <SettingsSidebar
                embedded isAdmin={isAdmin} selectedSection={settingsSection} searchQuery={settingsSearchQuery}
                connectedOrgCount={settingsConnectedOrgCount} dbManagedCount={settingsDbManagedCount}
                onSearchChange={onSettingsSearchChange} onSelectSection={onSelectSettingsSection}
              />
            </div>
          )
        ) : effectiveCollapsed ? (
          <div className="flex min-h-0 flex-1 flex-col items-center gap-1.5 overflow-y-auto py-2">
            <button type="button" data-testid="sidebar-new-hunt" aria-label="New Hunt" title="New Hunt" onClick={() => { void onNewHunt(); closeNarrow(); }} className="flex h-8 w-8 items-center justify-center rounded-md border border-primary-border/60 bg-primary/15 text-bright hover:bg-primary/25">
              <SquarePen className="h-4 w-4" aria-hidden="true" />
            </button>
            <button type="button" data-testid="sidebar-search" aria-label="Search" title={`Search (${kbdSearch})`} onClick={onOpenCommandPalette} className="flex h-8 w-8 items-center justify-center rounded-md text-muted-foreground hover:bg-hover hover:text-bright">
              <Search className="h-4 w-4" aria-hidden="true" />
            </button>
            <div className="my-0.5 h-px w-6 bg-border/60" />
            <nav data-testid="primary-nav" aria-label="Primary Views" className="flex flex-col items-center gap-1">
              {navItems.map(compactNavBtn)}
              <button type="button" data-testid="sidebar-saved-commands" aria-label="Saved Commands" title="Saved Commands" onClick={() => { onOpenSavedCommands?.(); closeNarrow(); }} className="flex h-8 w-8 items-center justify-center rounded-md text-muted-foreground hover:bg-hover hover:text-bright">
                <Bookmark className="h-4 w-4" aria-hidden="true" />
              </button>
            </nav>
          </div>
        ) : (
          <div className="flex min-h-0 flex-1 flex-col overflow-hidden">
            <div className="space-y-1 px-2 pt-2">
              <button type="button" data-testid="sidebar-new-hunt" onClick={() => { void onNewHunt(); closeNarrow(); }} className="sl-btn-primary flex w-full items-center gap-2 rounded-md border border-primary-border bg-primary px-2.5 py-1.5 text-xs font-semibold text-primary-foreground transition-colors hover:opacity-95">
                <SquarePen className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                <span>New Hunt</span>
              </button>
              <button type="button" data-testid="sidebar-search" onClick={onOpenCommandPalette} title={`Search (${kbdSearch})`} className="flex w-full items-center justify-between gap-2 rounded-md border border-border/70 bg-deep/60 px-2.5 py-1 text-xs text-muted-foreground transition-colors hover:border-border-strong hover:text-bright">
                <span className="inline-flex items-center gap-2">
                  <Search className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                  <span>Search</span>
                </span>
                <kbd className="font-mono text-[0.625rem] text-dim">{kbdSearch}</kbd>
              </button>
            </div>

            <nav data-testid="primary-nav" aria-label="Primary Views" className="space-y-0.5 px-2 py-2">
              {navItems.map(expandedNavBtn)}
              <button type="button" data-testid="sidebar-saved-commands" onClick={() => { onOpenSavedCommands?.(); closeNarrow(); }} className="flex w-full items-center gap-2 rounded-md border border-transparent px-2 py-1.5 text-left text-xs font-medium text-muted-foreground transition-colors hover:bg-hover/75 hover:text-bright">
                <Bookmark className="h-3.5 w-3.5 shrink-0 opacity-85" aria-hidden="true" />
                <span className="truncate">Saved Commands</span>
              </button>
            </nav>

            {activeView === "free-chat" ? (
              <AppSidebarHuntTree
                channels={props.channels} chatGroups={props.chatGroups} currentAnalystId={props.currentAnalystId}
                activeChannelId={props.activeChannelId} personas={props.personas} activePersonaId={props.activePersonaId}
                activeRuns={props.activeRuns} availableTools={props.availableTools} onSelectChannel={props.onSelectChannel}
                onOpenChannelInNewTile={props.onOpenChannelInNewTile} onNewHunt={onNewHunt}
                onSelectPersonaForHunt={props.onSelectPersonaForHunt} onDeleteThread={props.onDeleteThread}
                onClearThread={props.onClearThread} onDuplicateThread={props.onDuplicateThread}
                onPinThread={props.onPinThread} onBootstrapRefresh={props.onBootstrapRefresh}
                onToolConfigChanged={props.onToolConfigChanged} onAfterSelect={closeNarrow}
              />
            ) : (
              <div
                id="sidebar-view-slot"
                data-testid="sidebar-view-slot"
                className="flex min-h-0 flex-1 flex-col overflow-hidden"
              />
            )}
          </div>
        )}

        {!effectiveCollapsed && !isNarrow && (
          <div
            role="separator" tabIndex={0} aria-orientation="vertical" aria-label="Resize Navigation Sidebar"
            aria-valuenow={clampedWidth} aria-valuemin={MIN_WIDTH} aria-valuemax={MAX_WIDTH}
            onMouseDown={startResize}
            onKeyDown={(e) => {
              const step = e.shiftKey ? 32 : 12;
              if (e.key === "ArrowLeft") { e.preventDefault(); onResizeWidth(Math.max(MIN_WIDTH, clampedWidth - step)); }
              else if (e.key === "ArrowRight") { e.preventDefault(); onResizeWidth(Math.min(MAX_WIDTH, clampedWidth + step)); }
              else if (e.key === "Home") { e.preventDefault(); onResizeWidth(MIN_WIDTH); }
              else if (e.key === "End") { e.preventDefault(); onResizeWidth(MAX_WIDTH); }
            }}
            className="absolute inset-y-0 right-0 w-1 cursor-col-resize bg-transparent transition-colors hover:bg-accent-brand/60 focus-visible:bg-accent-brand focus-visible:outline-none"
          />
        )}
      </aside>
    </>
  );
}
