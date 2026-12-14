import { useEffect, useId, useRef, useState } from "react";
import {
  ArrowLeft,
  BookOpen,
  Check,
  Cloud,
  FileText,
  LayoutGrid,
  Lock,
  Minimize2,
  PanelLeftClose,
  PanelLeftOpen,
  Pencil,
  Plus,
  Send,
  Share2,
  SlidersHorizontal,
  Sparkles,
  Users,
  UsersRound,
  X,
} from "lucide-react";
import { resolveChannelShareScope } from "../../components/chat/ChatShareModal";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Input } from "../../components/ui/input";
import { Switch } from "../../components/ui/switch";
import { isImeComposing } from "../../lib/keyboard";
import type { Channel, FocusedQueueContext, TileLayoutPreset, ViewId } from "../../types";

export const MANUAL_MODEL_SENTINEL = "__manual__";
export const AUTO_SENTINEL = "__auto__";

interface HuntHeaderBarProps {
  testId?: string;
  activeThread?: Channel;
  focusedQueueContext?: FocusedQueueContext | null;
  sidebarOpen: boolean;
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
  onToggleVisibility: (
    key: "show_thinking" | "show_tools" | "show_matched_findings",
    val: boolean,
  ) => void;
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

export function HuntHeaderBar({
  testId,
  activeThread,
  focusedQueueContext = null,
  sidebarOpen,
  tiledCount,
  layoutPreset,
  isMaximizedFromGrid = false,
  knowledgeOpen,
  pendingKnowledgeCount,
  showThinking,
  showTools,
  showMatchedFindings,
  lookback,
  stepsExpanded,
  latestRunId,
  onToggleSidebar,
  onReturnToQueue,
  onRenameThread,
  onOpenShareModal,
  onToggleKnowledgePopover,
  onApplyLayoutPreset,
  onAddTilePane,
  onRestoreFromMaximize,
  onToggleVisibility,
  onLookbackChange,
  onExpandSteps,
  onCollapseSteps,
  onInspectRunInLogs,
  onOpenView,
  onEscalateToSwarm,
  onOpenDispatchNotification,
  onOpenCreateSalesforceCase,
  onOpenExportEvidence,
}: HuntHeaderBarProps) {
  const [renaming, setRenaming] = useState(false);
  const [renameDraft, setRenameDraft] = useState("");
  const [viewMenuOpen, setViewMenuOpen] = useState(false);
  const viewMenuRef = useRef<HTMLDivElement | null>(null);
  const viewMenuBtnRef = useRef<HTMLButtonElement | null>(null);
  const viewMenuId = useId();
  const thinkingSwitchId = useId();
  const toolsSwitchId = useId();
  const findingsSwitchId = useId();

  useEffect(() => {
    if (!viewMenuOpen) return;
    function onKeyDown(e: KeyboardEvent) {
      if (e.key === "Escape") {
        setViewMenuOpen(false);
        viewMenuBtnRef.current?.focus();
      }
    }
    function onMouseDown(e: MouseEvent) {
      const target = e.target as Node | null;
      if (
        target &&
        !viewMenuRef.current?.contains(target) &&
        !viewMenuBtnRef.current?.contains(target)
      ) {
        setViewMenuOpen(false);
      }
    }
    window.addEventListener("keydown", onKeyDown);
    window.addEventListener("mousedown", onMouseDown);
    return () => {
      window.removeEventListener("keydown", onKeyDown);
      window.removeEventListener("mousedown", onMouseDown);
    };
  }, [viewMenuOpen]);

  const shareScope = resolveChannelShareScope(activeThread);

  async function commitRename() {
    const trimmed = renameDraft.trim();
    setRenaming(false);
    if (activeThread && trimmed && trimmed !== activeThread.name) {
      await onRenameThread(activeThread.id, trimmed);
    }
  }

  return (
    <div
      data-testid={testId}
      className="relative flex h-11 shrink-0 items-center justify-between gap-2 border-b border-border bg-bar px-3"
    >
      <div className="flex min-w-0 flex-1 items-center gap-1.5">
        <Button
          type="button"
          variant={sidebarOpen ? "ghost" : "outline"}
          size="icon"
          aria-label="Toggle Chat Sidebar"
          title={sidebarOpen ? "Collapse Chat Sidebar (Ctrl/Cmd+B)" : "Expand Chat Sidebar (Ctrl/Cmd+B)"}
          className="h-7 w-7 shrink-0"
          onClick={onToggleSidebar}
        >
          {sidebarOpen ? (
            <PanelLeftClose className="h-3.5 w-3.5" />
          ) : (
            <PanelLeftOpen className="h-3.5 w-3.5" />
          )}
        </Button>

        {focusedQueueContext ? (
          <div className="flex min-w-0 items-center gap-1.5">
            <Badge variant="warn" className="shrink-0 px-1.5 py-0 text-[0.59375rem]">
              Queue Triage
            </Badge>
            <strong className="truncate text-xs font-semibold text-bright">
              {focusedQueueContext.title}
            </strong>
            {onReturnToQueue && (
              <Button
                type="button"
                variant="cyan"
                size="xs"
                onClick={() => onReturnToQueue(focusedQueueContext)}
                className="h-6 shrink-0 gap-1 px-2 text-[0.65625rem]"
                title="Return to Queue & Closeout drawer"
              >
                <ArrowLeft className="h-3 w-3" />
                <span>Back to Queue</span>
              </Button>
            )}
          </div>
        ) : renaming && activeThread ? (
          <div className="flex min-w-0 items-center gap-1">
            <Input
              value={renameDraft}
              autoFocus
              onChange={(e) => setRenameDraft(e.target.value)}
              onKeyDown={(e) => {
                if (isImeComposing(e)) return;
                if (e.key === "Enter") {
                  e.preventDefault();
                  void commitRename();
                } else if (e.key === "Escape") {
                  setRenaming(false);
                }
              }}
              className="h-7 w-48 text-xs"
              aria-label="Rename Chat Title"
            />
            <Button
              type="button"
              size="icon"
              variant="ok"
              className="h-6 w-6 shrink-0"
              aria-label="Save Chat Title"
              onClick={() => void commitRename()}
            >
              <Check className="h-3 w-3" />
            </Button>
            <Button
              type="button"
              size="icon"
              variant="ghost"
              className="h-6 w-6 shrink-0"
              aria-label="Cancel Rename"
              onClick={() => setRenaming(false)}
            >
              <X className="h-3 w-3" />
            </Button>
          </div>
        ) : (
          <div className="flex min-w-0 items-center gap-1">
            <strong className="truncate text-xs font-semibold text-bright">
              {activeThread ? activeThread.name : "AI Threat Hunt"}
            </strong>
            {activeThread && (
              <button
                type="button"
                aria-label="Rename Chat"
                title="Rename chat"
                onClick={() => {
                  setRenameDraft(activeThread.name);
                  setRenaming(true);
                }}
                className="inline-flex h-6 w-6 shrink-0 items-center justify-center rounded text-dim hover:bg-accent hover:text-bright"
              >
                <Pencil className="h-3 w-3" />
              </button>
            )}
            {activeThread?.auto_named && !activeThread?.title_locked && (
              <Badge variant="purple" className="shrink-0 gap-1 px-1.5 py-0 text-[0.5625rem]">
                <Sparkles className="h-2.5 w-2.5" />
                Auto
              </Badge>
            )}
          </div>
        )}

        {!focusedQueueContext && activeThread && (
          <button
            type="button"
            onClick={onOpenShareModal}
            title="Manage chat sharing"
            className="inline-flex h-6 shrink-0 items-center gap-1 rounded-full border border-border/70 bg-deep/60 px-2 text-[0.65625rem] text-muted-foreground transition-colors hover:border-border-strong hover:text-bright"
          >
            {shareScope === "team" ? (
              <UsersRound className="h-3 w-3 text-cyan-bright" />
            ) : shareScope === "users" ? (
              <Users className="h-3 w-3 text-accent-bright" />
            ) : (
              <Lock className="h-3 w-3 text-dim" />
            )}
            <span>
              {shareScope === "team"
                ? "Team"
                : shareScope === "users"
                  ? `${activeThread.shared_with?.length ?? 0} Users`
                  : "Private"}
            </span>
            <Share2 className="h-2.5 w-2.5 opacity-60" />
          </button>
        )}
      </div>

      <div className="flex shrink-0 items-center gap-1.5">
        <div
          role="group"
          aria-label="Tile Layout Presets"
          className="flex items-center rounded-md border border-border bg-deep p-0.5"
        >
          <LayoutGrid className="mx-1 h-3 w-3 text-dim" />
          {(["1", "2", "4", "6"] as const).map((preset) => {
            const active =
              (preset === "1" && tiledCount <= 1 && layoutPreset === "1") ||
              (layoutPreset === preset && tiledCount > 1);
            return (
              <button
                key={preset}
                type="button"
                aria-label={`Tile Layout ${preset}`}
                aria-pressed={active}
                onClick={() => onApplyLayoutPreset(preset)}
                className={
                  active
                    ? "inline-flex h-6 min-w-[22px] items-center justify-center rounded bg-primary px-1.5 text-[0.65625rem] font-semibold text-primary-foreground"
                    : "inline-flex h-6 min-w-[22px] items-center justify-center rounded px-1.5 text-[0.65625rem] font-semibold text-muted-foreground hover:bg-accent hover:text-bright"
                }
              >
                {preset}
              </button>
            );
          })}
          <button
            type="button"
            aria-label="Add Chat Tile"
            onClick={onAddTilePane}
            className="ml-0.5 inline-flex h-6 items-center gap-0.5 rounded px-1.5 text-[0.65625rem] font-semibold text-cyan-bright hover:bg-accent"
            title="Open another chat tile"
          >
            <Plus className="h-3 w-3" />
            Tile
          </button>
        </div>

        {isMaximizedFromGrid && onRestoreFromMaximize && (
          <Button
            type="button"
            variant="cyan"
            size="xs"
            aria-label="Restore Tiles"
            className="h-7"
            onClick={onRestoreFromMaximize}
            title="Restore multi-chat tile layout"
          >
            <Minimize2 className="h-3 w-3" />
            <span>Restore Tiles</span>
          </Button>
        )}

        {onOpenDispatchNotification && (
          <Button
            type="button"
            variant="outline"
            size="xs"
            aria-label="Send Notification"
            className="h-7 gap-1"
            onClick={onOpenDispatchNotification}
            title="Send redacted hunt summary to Teams, Slack, xMatters, or Webhook"
            data-testid="hunt-send-notification"
          >
            <Send className="h-3 w-3 text-accent-bright" />
            <span className="hidden lg:inline">Notify</span>
          </Button>
        )}

        <Button
          type="button"
          variant="outline"
          size="xs"
          className="h-7 gap-1"
          onClick={() => (onEscalateToSwarm ? onEscalateToSwarm() : onOpenView("swarm"))}
          title="Escalate this Hunt Channel to Investigation Swarm"
          data-testid="hunt-escalate-swarm"
        >
          <Sparkles className="h-3 w-3 text-cyan-bright" />
          <span className="hidden lg:inline">Escalate to Swarm</span>
        </Button>

        {onOpenCreateSalesforceCase && (
          <Button
            type="button"
            variant="outline"
            size="xs"
            aria-label="Create Salesforce Case"
            className="h-7 gap-1"
            onClick={onOpenCreateSalesforceCase}
            title="Create Salesforce Service Cloud Case from this Hunt"
            data-testid="hunt-create-salesforce-case"
          >
            <Cloud className="h-3 w-3 text-cyan-bright" />
            <span className="hidden lg:inline">SF Case</span>
          </Button>
        )}

        {onOpenExportEvidence && (
          <Button
            type="button"
            variant="outline"
            size="xs"
            aria-label="Export Evidence"
            className="h-7 gap-1"
            onClick={onOpenExportEvidence}
            title="Export redacted Evidence Brief (Markdown / OCSF / STIX 2.1)"
            data-testid="hunt-export-evidence"
          >
            <FileText className="h-3 w-3 text-cyan-bright" />
            <span className="hidden lg:inline">Export</span>
          </Button>
        )}

        <Button
          type="button"
          variant={knowledgeOpen ? "default" : "outline"}
          size="xs"
          aria-label="Knowledge Context"
          className="h-7 gap-1"
          onClick={onToggleKnowledgePopover}
          title={
            pendingKnowledgeCount > 0
              ? `Tenant & knowledge context (${pendingKnowledgeCount} pending review in Knowledge)`
              : "On-demand tenant & knowledge context"
          }
        >
          <BookOpen className="h-3 w-3" />
          <span>Context</span>
        </Button>

        <div className="relative">
          <Button
            ref={viewMenuBtnRef}
            type="button"
            variant={viewMenuOpen ? "default" : "outline"}
            size="xs"
            aria-label="Chat View Options"
            aria-haspopup="dialog"
            aria-expanded={viewMenuOpen}
            aria-controls={viewMenuOpen ? viewMenuId : undefined}
            className="h-7 gap-1"
            onClick={() => setViewMenuOpen((v) => !v)}
          >
            <SlidersHorizontal className="h-3 w-3" />
            <span>View</span>
          </Button>

          {viewMenuOpen && (
            <div
              ref={viewMenuRef}
              id={viewMenuId}
              role="dialog"
              aria-label="Execution Visibility & View Options"
              className="sl-popover absolute right-0 top-8 z-40 w-72 space-y-2.5 rounded-lg border border-border-strong bg-popover p-3 text-xs text-popover-foreground shadow-xl"
            >
              <div className="flex items-center justify-between">
                <strong className="text-bright">View &amp; Trace Options</strong>
                <button
                  type="button"
                  aria-label="Close View Options"
                  onClick={() => {
                    setViewMenuOpen(false);
                    viewMenuBtnRef.current?.focus();
                  }}
                  className="inline-flex h-6 w-6 items-center justify-center rounded text-muted-foreground hover:bg-accent hover:text-bright"
                >
                  <X className="h-3.5 w-3.5" />
                </button>
              </div>

              <div className="space-y-1.5 text-[0.6875rem]">
                <div className="flex items-center justify-between gap-2">
                  <label htmlFor={thinkingSwitchId} className="cursor-pointer">
                    Show Thinking Steps
                  </label>
                  <Switch
                    id={thinkingSwitchId}
                    checked={showThinking}
                    onCheckedChange={(v) => onToggleVisibility("show_thinking", v)}
                  />
                </div>
                <div className="flex items-center justify-between gap-2">
                  <label htmlFor={toolsSwitchId} className="cursor-pointer">
                    Show All Tool Usage
                  </label>
                  <Switch
                    id={toolsSwitchId}
                    checked={showTools}
                    onCheckedChange={(v) => onToggleVisibility("show_tools", v)}
                  />
                </div>
                <div className="flex items-center justify-between gap-2">
                  <label htmlFor={findingsSwitchId} className="cursor-pointer">
                    Show Matched Findings
                  </label>
                  <Switch
                    id={findingsSwitchId}
                    checked={showMatchedFindings}
                    onCheckedChange={(v) => onToggleVisibility("show_matched_findings", v)}
                  />
                </div>
              </div>

              <div className="flex items-center justify-between gap-2 border-t border-border pt-2 text-[0.6875rem]">
                <span className="text-muted-foreground">Reasoning &amp; Tools:</span>
                <div className="flex items-center gap-1">
                  <Button
                    type="button"
                    size="xs"
                    variant={stepsExpanded ? "default" : "secondary"}
                    onClick={onExpandSteps}
                  >
                    Expand Traces
                  </Button>
                  <Button
                    type="button"
                    size="xs"
                    variant={!stepsExpanded ? "default" : "secondary"}
                    onClick={onCollapseSteps}
                  >
                    Collapse
                  </Button>
                </div>
              </div>

              <div className="flex items-center justify-between gap-2 border-t border-border pt-2 text-[0.6875rem]">
                <span className="text-muted-foreground">Default Sweep:</span>
                <select
                  aria-label="Default Sweep"
                  value={lookback}
                  onChange={(e) => onLookbackChange(e.target.value)}
                  className="h-7 rounded border border-input bg-deep px-2 text-[0.6875rem] text-foreground"
                >
                  <option value="-24h">Last 24 Hours (-24h)</option>
                  <option value="-7d">Last 7 Days (-7d)</option>
                  <option value="-30d">Last 30 Days (-30d)</option>
                </select>
              </div>

              <div className="flex flex-wrap gap-1.5 border-t border-border pt-2">
                <Button
                  type="button"
                  size="xs"
                  variant="cyan"
                  onClick={() => {
                    setViewMenuOpen(false);
                    onOpenView("tools");
                  }}
                >
                  Sigma Studio (Alt+6)
                </Button>
                {onInspectRunInLogs && (
                  <Button
                    type="button"
                    size="xs"
                    variant="outline"
                    onClick={() => {
                      setViewMenuOpen(false);
                      onInspectRunInLogs(latestRunId);
                    }}
                  >
                    Inspect Logs →
                  </Button>
                )}
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
