import { useEffect, useRef, useState } from "react";
import { Power } from "lucide-react";
import { cn } from "../../lib/utils";
import type {
  ActiveRunInfo, AnalystIdentity, AuthStatusPayload,
  CallerRbacRoleName, FocusedQueueContext, UiBranding, ViewId,
} from "../../types";
import { Badge } from "../ui/badge";
import { Button } from "../ui/button";
import { ActiveRunsPopover } from "./ActiveRunsPopover";

export interface TopbarProps {
  activeView: ViewId;
  branding: UiBranding;
  identity?: AnalystIdentity;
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
  onOpenCommandPalette?: () => void;
  onOpenShortcuts?: () => void;
  onOpenAnalystDialog?: () => void;
  onOpenTimezoneDialog?: () => void;
  authStatus?: AuthStatusPayload | null;
  onOpenRoleElevation?: (targetRole: "tier2" | "admin") => void;
  onDropElevatedRole?: () => void | Promise<void>;
  onLockWorkspace?: () => void | Promise<void>;
}

const VIEW_LABELS: Record<ViewId, string> = {
  "free-chat": "New Hunt",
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
  let formattedDate = "";
  let formattedTime = "";
  let tzAbbr = timezone;
  try {
    const tz = timezone === "local" ? undefined : timezone;
    formattedDate = now.toLocaleDateString("en-US", { timeZone: tz, month: "short", day: "2-digit" });
    formattedTime = now.toLocaleTimeString("en-US", {
      timeZone: tz,
      hour12: false,
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
    });
    const parts = new Intl.DateTimeFormat("en-US", {
      timeZone: tz,
      timeZoneName: "short",
    }).formatToParts(now);
    tzAbbr = parts.find((p) => p.type === "timeZoneName")?.value ?? timezone;
  } catch {
    formattedDate = now.toLocaleDateString("en-US", { timeZone: "UTC", month: "short", day: "2-digit" });
    formattedTime = now.toLocaleTimeString("en-US", { timeZone: "UTC", hour12: false, hour: "2-digit", minute: "2-digit", second: "2-digit" });
    tzAbbr = "UTC";
  }
  return (
    <button
      type="button"
      data-testid="topbar-soc-clock"
      onClick={onOpenTimezoneDialog}
      title="Active SOC display timezone — click to configure"
      className="sl-clock-pill inline-flex h-7 shrink-0 items-center gap-1.5 whitespace-nowrap rounded-full px-2.5 font-mono text-[0.6875rem] tabular-nums text-foreground"
    >
      <span className="h-1.5 w-1.5 shrink-0 rounded-full bg-ok" aria-hidden="true" />
      <span className="text-muted-foreground">{formattedDate}</span>
      <span className="font-semibold text-bright">{formattedTime}</span>
      <span className="text-[0.625rem] text-dim">{tzAbbr}</span>
    </button>
  );
}

/**
 * Clean borderless Adaline Elevation 0 Topbar:
 * Left/middle: `#topbar-view-slot` breadcrumb & view-specific actions.
 * Right: active runs indicator (when running), crimson-rimmed `AI Kill Switch` pill, and SOC Clock pill.
 * Analyst Identity / Role Elevation / Lock controls live on the StatusBar role pill popover.
 */
export function Topbar({
  activeView,
  branding,
  isAdmin = false,
  killSwitchEngaged,
  canToggleKillSwitch = true,
  timezone = "UTC",
  activeRuns,
  focusedQueueContext = null,
  onReturnToQueue,
  onSelectView,
  onToggleKillSwitch,
  onStopRun,
  onJumpToRun,
  onOpenTimezoneDialog,
}: TopbarProps) {
  const [aiPopoverOpen, setAiPopoverOpen] = useState(false);
  const [portalHasContent, setPortalHasContent] = useState(false);
  const aiPopoverRef = useRef<HTMLDivElement | null>(null);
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
    if (!aiPopoverOpen) return;
    const onDocClick = (e: MouseEvent) => {
      if (aiPopoverRef.current && !aiPopoverRef.current.contains(e.target as Node)) {
        setAiPopoverOpen(false);
      }
    };
    const onDocKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.stopPropagation();
        setAiPopoverOpen(false);
      }
    };
    document.addEventListener("mousedown", onDocClick);
    document.addEventListener("keydown", onDocKey);
    return () => {
      document.removeEventListener("mousedown", onDocClick);
      document.removeEventListener("keydown", onDocKey);
    };
  }, [aiPopoverOpen]);

  return (
    <header
      data-testid="app-topbar"
      className={cn(
        "sl-topbar sl-shell-chrome relative flex h-10 min-h-[40px] max-h-[40px] flex-nowrap items-center justify-between gap-2 bg-elev-shell px-3",
        aiPopoverOpen ? "z-[45]" : "z-30",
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
          <span data-testid="topbar-view-title" className="truncate text-[0.8125rem] font-semibold text-bright">
            {VIEW_LABELS[activeView]}
          </span>
        )}
        {branding.banner_text && (
          <Badge variant="cyan" className="max-w-[140px] shrink-0 truncate text-[0.625rem]" title={branding.banner_text}>
            {branding.banner_text}
          </Badge>
        )}
        {activeView === "free-chat" && focusedQueueContext && !portalHasContent && (
          <div className="flex min-w-0 shrink items-center gap-1.5 pl-1">
            <Badge variant="warn" className="max-w-[160px] truncate font-mono text-[0.625rem]" title={`Queue · ${focusedQueueContext.externalId ?? focusedQueueContext.title}`}>
              Queue · {focusedQueueContext.externalId ?? focusedQueueContext.title}
            </Badge>
            {onReturnToQueue && (
              <Button type="button" variant="outline" size="xs" className="shrink-0 whitespace-nowrap" onClick={onReturnToQueue}>
                ← Back to Queue
              </Button>
            )}
          </div>
        )}
      </div>

      <div className="flex shrink-0 items-center gap-2">
        {activeRuns.length > 0 && (
          <div className="relative" ref={aiPopoverRef}>
            <button
              type="button"
              aria-expanded={aiPopoverOpen}
              aria-controls="topbarActiveAiPopover"
              onClick={() => setAiPopoverOpen((p) => !p)}
              title="Active AI sessions — click to open or stop"
              className="inline-flex h-7 shrink-0 items-center gap-1.5 rounded-full bg-purple-bg px-2.5 text-[0.6875rem] font-medium text-cyan-bright transition-colors hover:bg-hover"
            >
              <span className="h-1.5 w-1.5 animate-pulse rounded-full bg-cyan-bright" aria-hidden="true" />
              <span>AI Active ({activeRuns.length})</span>
            </button>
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

        {isAdmin && canToggleKillSwitch ? (
          <button
            type="button"
            data-testid="topbar-kill-switch"
            data-engaged={killSwitchEngaged ? "true" : "false"}
            aria-pressed={killSwitchEngaged}
            onClick={onToggleKillSwitch}
            title={
              killSwitchEngaged
                ? "AI Kill Switch engaged — click to release"
                : "Emergency stop all outbound AI calls"
            }
            className="sl-kill-btn inline-flex h-7 shrink-0 items-center gap-1.5 whitespace-nowrap rounded-full px-2.5 text-[0.6875rem] font-semibold"
          >
            <Power className="h-3 w-3 shrink-0" aria-hidden="true" />
            <span>{killSwitchEngaged ? "AI KILLED" : "AI Kill Switch"}</span>
          </button>
        ) : (
          <span
            role="status"
            data-testid="topbar-kill-switch"
            data-engaged={killSwitchEngaged ? "true" : "false"}
            aria-disabled="true"
            title={
              killSwitchEngaged
                ? "AI Kill Switch is engaged by an administrator"
                : "AI Kill Switch (administrator role required to toggle)"
            }
            className="sl-kill-btn inline-flex h-7 shrink-0 items-center gap-1.5 whitespace-nowrap rounded-full px-2.5 text-[0.6875rem] font-semibold"
          >
            <Power className="h-3 w-3 shrink-0" aria-hidden="true" />
            <span>{killSwitchEngaged ? "AI KILLED" : "AI Kill Switch"}</span>
          </span>
        )}

        <TopbarSocClock timezone={timezone} onOpenTimezoneDialog={onOpenTimezoneDialog} />
      </div>
    </header>
  );
}
