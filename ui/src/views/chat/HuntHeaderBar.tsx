import { useEffect, useId, useLayoutEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";
import {
  ArrowLeft, BookOpen, Check, ChevronDown, Cloud, FileText, LayoutGrid, Lock,
  Minimize2, MoreHorizontal, PanelLeftClose, PanelLeftOpen, Pencil, Plus,
  Send, Share2, Sparkles, Users, UsersRound, X,
} from "lucide-react";
import { resolveChannelShareScope } from "../../components/chat/ChatShareModal";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Input } from "../../components/ui/input";
import { Switch } from "../../components/ui/switch";
import { isImeComposing } from "../../lib/keyboard";
import { SAVED_COMMAND_LOOKBACKS } from "../../lib/savedCommandVars";
import { cn } from "../../lib/utils";
import type { Channel, FocusedQueueContext, TileLayoutPreset, ViewId } from "../../types";

export const MANUAL_MODEL_SENTINEL = "__manual__";
export const AUTO_SENTINEL = "__auto__";

export interface HuntHeaderBarProps {
  testId?: string;
  activeThread?: Channel;
  focusedQueueContext?: FocusedQueueContext | null;
  sidebarOpen: boolean;
  hideSidebarToggle?: boolean;
  tiledCount: number;
  layoutPreset: TileLayoutPreset;
  isMaximizedFromGrid?: boolean;
  knowledgeOpen: boolean;
  pendingKnowledgeCount: number;
  showThinking: boolean;
  showTools: boolean;
  showMatchedFindings: boolean;
  lookback: string;
  stepsExpanded: boolean;
  latestRunId?: string;
  onToggleSidebar: () => void;
  onReturnToQueue?: (ctx?: FocusedQueueContext | null) => void;
  onRenameThread: (channelId: string, name: string) => Promise<void>;
  onOpenShareModal: () => void;
  onToggleKnowledgePopover: () => void;
  onApplyLayoutPreset: (preset: TileLayoutPreset) => void;
  onAddTilePane: () => void;
  onRestoreFromMaximize?: () => void;
  onToggleVisibility: (key: "show_thinking" | "show_tools" | "show_matched_findings", val: boolean) => void;
  onLookbackChange: (val: string) => void;
  onExpandSteps: () => void;
  onCollapseSteps: () => void;
  onInspectRunInLogs?: (runId?: string) => void;
  onOpenView: (v: ViewId) => void;
  onEscalateToSwarm?: () => void;
  onOpenDispatchNotification?: () => void;
  onOpenCreateSalesforceCase?: () => void;
  onOpenExportEvidence?: () => void;
}

export function HuntHeaderBar(props: HuntHeaderBarProps) {
  const {
    testId, activeThread, focusedQueueContext = null, sidebarOpen, hideSidebarToggle = false,
    tiledCount, layoutPreset, isMaximizedFromGrid = false, knowledgeOpen, pendingKnowledgeCount,
    showThinking, showTools, showMatchedFindings, lookback, stepsExpanded, latestRunId,
    onToggleSidebar, onReturnToQueue, onRenameThread, onOpenShareModal, onToggleKnowledgePopover,
    onApplyLayoutPreset, onAddTilePane, onRestoreFromMaximize, onToggleVisibility, onLookbackChange,
    onExpandSteps, onCollapseSteps, onInspectRunInLogs, onOpenView, onEscalateToSwarm,
    onOpenDispatchNotification, onOpenCreateSalesforceCase, onOpenExportEvidence,
  } = props;

  const [renaming, setRenaming] = useState(false);
  const [renameDraft, setRenameDraft] = useState("");
  const [actionsOpen, setActionsOpen] = useState(false);
  const [portalHost, setPortalHost] = useState<HTMLElement | null>(() =>
    typeof document !== "undefined" ? document.getElementById("topbar-view-slot") : null,
  );
  const actionsMenuRef = useRef<HTMLDivElement | null>(null);
  const actionsBtnRef = useRef<HTMLButtonElement | null>(null);
  const actionsMenuId = useId();
  const thinkingSwitchId = useId();
  const toolsSwitchId = useId();
  const findingsSwitchId = useId();

  useLayoutEffect(() => {
    if (typeof document !== "undefined") setPortalHost(document.getElementById("topbar-view-slot"));
  }, []);

  useEffect(() => {
    if (!actionsOpen) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") { setActionsOpen(false); actionsBtnRef.current?.focus(); }
    };
    const onMouseDown = (e: MouseEvent) => {
      const target = e.target as Node | null;
      if (target && !actionsMenuRef.current?.contains(target) && !actionsBtnRef.current?.contains(target)) {
        setActionsOpen(false);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    window.addEventListener("mousedown", onMouseDown);
    return () => { window.removeEventListener("keydown", onKeyDown); window.removeEventListener("mousedown", onMouseDown); };
  }, [actionsOpen]);

  const shareScope = resolveChannelShareScope(activeThread);
  const lookbackOptions = SAVED_COMMAND_LOOKBACKS.some((o) => o.value === lookback)
    ? SAVED_COMMAND_LOOKBACKS
    : [{ value: lookback, label: lookback }, ...SAVED_COMMAND_LOOKBACKS];

  async function commitRename() {
    const trimmed = renameDraft.trim();
    setRenaming(false);
    if (activeThread && trimmed && trimmed !== activeThread.name) await onRenameThread(activeThread.id, trimmed);
  }

  const barContent = (
    <div
      data-testid={testId}
      className={cn(
        "relative flex shrink-0 items-center justify-between gap-2",
        portalHost ? "h-full min-w-0 flex-1 bg-transparent px-0" : "h-11 border-b border-border bg-bar px-3",
      )}
    >
      <div className="flex min-w-0 flex-1 items-center gap-1.5">
        {!hideSidebarToggle && (
          <Button
            type="button" variant={sidebarOpen ? "ghost" : "outline"} size="icon"
            aria-label="Toggle Chat Sidebar"
            title={sidebarOpen ? "Collapse Chat Sidebar (Ctrl/Cmd+B)" : "Expand Chat Sidebar (Ctrl/Cmd+B)"}
            className="h-7 w-7 shrink-0" onClick={onToggleSidebar}
          >
            {sidebarOpen ? <PanelLeftClose className="h-3.5 w-3.5" /> : <PanelLeftOpen className="h-3.5 w-3.5" />}
          </Button>
        )}

        {focusedQueueContext ? (
          <div className="flex min-w-0 items-center gap-1.5">
            <Badge variant="warn" className="shrink-0 px-1.5 py-0 text-[0.59375rem]">Queue Triage</Badge>
            <strong className="truncate text-xs font-semibold text-bright">{focusedQueueContext.title}</strong>
            {onReturnToQueue && (
              <Button type="button" variant="cyan" size="xs" onClick={() => onReturnToQueue(focusedQueueContext)} className="h-6 shrink-0 gap-1 px-2 text-[0.65625rem]" title="Return to Queue & Closeout drawer">
                <ArrowLeft className="h-3 w-3" /><span>Back to Queue</span>
              </Button>
            )}
          </div>
        ) : renaming && activeThread ? (
          <div className="flex min-w-0 items-center gap-1">
            <Input
              value={renameDraft} autoFocus onChange={(e) => setRenameDraft(e.target.value)}
              onKeyDown={(e) => {
                if (isImeComposing(e)) return;
                if (e.key === "Enter") { e.preventDefault(); void commitRename(); }
                else if (e.key === "Escape") setRenaming(false);
              }}
              className="h-7 w-48 text-xs" aria-label="Rename Chat Title"
            />
            <Button type="button" size="icon" variant="ok" className="h-6 w-6 shrink-0" aria-label="Save Chat Title" onClick={() => void commitRename()}><Check className="h-3 w-3" /></Button>
            <Button type="button" size="icon" variant="ghost" className="h-6 w-6 shrink-0" aria-label="Cancel Rename" onClick={() => setRenaming(false)}><X className="h-3 w-3" /></Button>
          </div>
        ) : (
          <div className="flex min-w-0 items-center gap-1">
            <strong className="truncate text-xs font-semibold text-bright">{activeThread ? activeThread.name : "AI Threat Hunt"}</strong>
            {activeThread && (
              <button
                type="button" aria-label="Rename Chat" title="Rename chat"
                onClick={() => { setRenameDraft(activeThread.name); setRenaming(true); }}
                className="inline-flex h-6 w-6 shrink-0 items-center justify-center rounded text-dim hover:bg-accent hover:text-bright"
              >
                <Pencil className="h-3 w-3" />
              </button>
            )}
            {activeThread?.auto_named && !activeThread?.title_locked && (
              <Badge variant="purple" className="shrink-0 gap-1 px-1.5 py-0 text-[0.5625rem]"><Sparkles className="h-2.5 w-2.5" />Auto</Badge>
            )}
          </div>
        )}

        {!focusedQueueContext && activeThread && (
          <button
            type="button" onClick={onOpenShareModal} title="Manage chat sharing"
            className="inline-flex h-6 shrink-0 items-center gap-1 rounded-full border border-border/70 bg-deep/60 px-2 text-[0.65625rem] text-muted-foreground transition-colors hover:border-border-strong hover:text-bright"
          >
            {shareScope === "team" ? <UsersRound className="h-3 w-3 text-cyan-bright" /> : shareScope === "users" ? <Users className="h-3 w-3 text-accent-bright" /> : <Lock className="h-3 w-3 text-dim" />}
            <span>{shareScope === "team" ? "Team" : shareScope === "users" ? `${activeThread.shared_with?.length ?? 0} Users` : "Private"}</span>
            <Share2 className="h-2.5 w-2.5 opacity-60" />
          </button>
        )}
      </div>

      <div className="flex shrink-0 items-center gap-1.5">
        <div role="group" aria-label="Tile Layout Presets" className="flex items-center rounded-md border border-border bg-deep p-0.5">
          <LayoutGrid className="mx-1 h-3 w-3 text-dim" aria-hidden="true" />
          {(["1", "2", "4", "6"] as const).map((preset) => {
            const active = (preset === "1" && tiledCount <= 1 && layoutPreset === "1") || (layoutPreset === preset && tiledCount > 1);
            return (
              <button
                key={preset} type="button" aria-label={`Tile Layout ${preset}`} aria-pressed={active}
                onClick={() => onApplyLayoutPreset(preset)}
                className={active ? "inline-flex h-6 min-w-[22px] items-center justify-center rounded bg-primary px-1.5 text-[0.65625rem] font-semibold text-primary-foreground" : "inline-flex h-6 min-w-[22px] items-center justify-center rounded px-1.5 text-[0.65625rem] font-semibold text-muted-foreground hover:bg-accent hover:text-bright"}
              >
                {preset}
              </button>
            );
          })}
          <button type="button" aria-label="Add Chat Tile" onClick={onAddTilePane} className="ml-0.5 inline-flex h-6 items-center gap-0.5 rounded px-1.5 text-[0.65625rem] font-semibold text-cyan-bright hover:bg-accent" title="Open another chat tile">
            <Plus className="h-3 w-3" />Tile
          </button>
        </div>

        {isMaximizedFromGrid && onRestoreFromMaximize && (
          <Button type="button" variant="cyan" size="xs" aria-label="Restore Tiles" className="h-7" onClick={onRestoreFromMaximize}>
            <Minimize2 className="h-3 w-3" /><span>Restore Tiles</span>
          </Button>
        )}

        <div className="relative">
          <Button
            ref={actionsBtnRef} type="button" variant={actionsOpen || knowledgeOpen ? "default" : "outline"} size="xs"
            aria-label="Hunt Actions" aria-haspopup="dialog" aria-expanded={actionsOpen} aria-controls={actionsOpen ? actionsMenuId : undefined}
            data-testid="hunt-actions-menu-btn" className="h-7 gap-1" onClick={() => setActionsOpen((v) => !v)}
          >
            <MoreHorizontal className="h-3.5 w-3.5" aria-hidden="true" /><span>Actions</span><ChevronDown className="h-3 w-3 opacity-70" aria-hidden="true" />
          </Button>

          {actionsOpen && (
            <div
              ref={actionsMenuRef} id={actionsMenuId} role="dialog" aria-label="Hunt Actions & View Options" data-testid="hunt-actions-popover"
              className="sl-popover absolute right-0 top-8 z-50 w-72 space-y-2.5 rounded-xl border border-border-strong bg-popover p-3 text-xs text-popover-foreground shadow-2xl"
            >
              <div className="space-y-0.5">
                {onOpenDispatchNotification && (
                  <button type="button" data-testid="hunt-send-notification" onClick={() => { setActionsOpen(false); onOpenDispatchNotification(); }} className="flex w-full items-center gap-2 rounded-lg px-2 py-1.5 text-left text-[0.6875rem] font-medium hover:bg-accent hover:text-bright">
                    <Send className="h-3.5 w-3.5 text-accent-bright" aria-hidden="true" /><span>Send Notification</span>
                  </button>
                )}
                <button type="button" data-testid="hunt-escalate-swarm" onClick={() => { setActionsOpen(false); if (onEscalateToSwarm) onEscalateToSwarm(); else onOpenView("swarm"); }} className="flex w-full items-center gap-2 rounded-lg px-2 py-1.5 text-left text-[0.6875rem] font-medium hover:bg-accent hover:text-bright">
                  <Sparkles className="h-3.5 w-3.5 text-cyan-bright" aria-hidden="true" /><span>Escalate to Swarm</span>
                </button>
                {onOpenCreateSalesforceCase && (
                  <button type="button" data-testid="hunt-create-salesforce-case" onClick={() => { setActionsOpen(false); onOpenCreateSalesforceCase(); }} className="flex w-full items-center gap-2 rounded-lg px-2 py-1.5 text-left text-[0.6875rem] font-medium hover:bg-accent hover:text-bright">
                    <Cloud className="h-3.5 w-3.5 text-cyan-bright" aria-hidden="true" /><span>Create Salesforce Case</span>
                  </button>
                )}
                {onOpenExportEvidence && (
                  <button type="button" data-testid="hunt-export-evidence" onClick={() => { setActionsOpen(false); onOpenExportEvidence(); }} className="flex w-full items-center gap-2 rounded-lg px-2 py-1.5 text-left text-[0.6875rem] font-medium hover:bg-accent hover:text-bright">
                    <FileText className="h-3.5 w-3.5 text-cyan-bright" aria-hidden="true" /><span>Export Evidence Brief</span>
                  </button>
                )}
                <button type="button" aria-label="Knowledge Context" onClick={() => { setActionsOpen(false); onToggleKnowledgePopover(); }} className="flex w-full items-center justify-between gap-2 rounded-lg px-2 py-1.5 text-left text-[0.6875rem] font-medium hover:bg-accent hover:text-bright">
                  <span className="flex items-center gap-2"><BookOpen className="h-3.5 w-3.5 text-accent-bright" aria-hidden="true" /><span>Context</span></span>
                  {pendingKnowledgeCount > 0 && <Badge variant="warn" className="px-1.5 py-0 text-[0.5625rem]">{pendingKnowledgeCount} pending</Badge>}
                </button>
              </div>

              <div className="space-y-1.5 border-t border-border pt-2 text-[0.6875rem]">
                <div className="font-semibold text-bright">Trace &amp; View Options</div>
                <div className="flex items-center justify-between gap-2"><label htmlFor={thinkingSwitchId} className="cursor-pointer">Show Thinking Steps</label><Switch id={thinkingSwitchId} checked={showThinking} onCheckedChange={(v) => onToggleVisibility("show_thinking", v)} /></div>
                <div className="flex items-center justify-between gap-2"><label htmlFor={toolsSwitchId} className="cursor-pointer">Show All Tool Usage</label><Switch id={toolsSwitchId} checked={showTools} onCheckedChange={(v) => onToggleVisibility("show_tools", v)} /></div>
                <div className="flex items-center justify-between gap-2"><label htmlFor={findingsSwitchId} className="cursor-pointer">Show Matched Findings</label><Switch id={findingsSwitchId} checked={showMatchedFindings} onCheckedChange={(v) => onToggleVisibility("show_matched_findings", v)} /></div>
                <div className="flex items-center justify-between gap-2 pt-1">
                  <span className="text-muted-foreground">Traces:</span>
                  <div className="flex items-center gap-1">
                    <Button type="button" size="xs" variant={stepsExpanded ? "default" : "secondary"} onClick={onExpandSteps}>Expand</Button>
                    <Button type="button" size="xs" variant={!stepsExpanded ? "default" : "secondary"} onClick={onCollapseSteps}>Collapse</Button>
                  </div>
                </div>
                <div className="flex items-center justify-between gap-2 pt-1">
                  <span className="text-muted-foreground">Default Sweep:</span>
                  <select aria-label="Default Sweep" value={lookback} onChange={(e) => onLookbackChange(e.target.value)} className="h-7 rounded border border-input bg-deep px-2 text-[0.6875rem] text-foreground">
                    {lookbackOptions.map((opt) => <option key={opt.value} value={opt.value}>{opt.label}</option>)}
                  </select>
                </div>
              </div>

              <div className="flex flex-wrap gap-1.5 border-t border-border pt-2">
                <Button type="button" size="xs" variant="cyan" onClick={() => { setActionsOpen(false); onOpenView("tools"); }}>Sigma Studio (Alt+4)</Button>
                {onInspectRunInLogs && <Button type="button" size="xs" variant="outline" onClick={() => { setActionsOpen(false); onInspectRunInLogs(latestRunId); }}>Inspect Logs →</Button>}
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );

  return portalHost ? createPortal(barContent, portalHost) : barContent;
}
