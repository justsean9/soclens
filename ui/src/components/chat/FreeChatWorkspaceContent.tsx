import type { ReactNode } from "react";
import { Plus } from "lucide-react";
import type { ActivePointerDrag, PointerDragItem } from "../../hooks/useChatPointerDrag";
import { cn } from "../../lib/utils";
import { setChatDraft } from "../../lib/workspaceUiState";
import type {
  ActiveRunInfo,
  Channel,
  ChatMessage,
  ChatSendOptions,
  ChatSkillDefinition,
  ChatTilePane as TiledChatPane,
  ChatToolConfig,
  FocusedQueueContext,
  LearningProposalCard,
  LiveChatState,
  Persona,
  ToolDefinition,
} from "../../types";
import { ChatTilePane } from "../../views/chat/ChatTilePane";
import { Button } from "../ui/button";
import { ChatComposer, ChatTimeline } from "./DualChat";
import { TileDropOverlay } from "./TileDropOverlay";
import { paneKey, slotToGridStyle } from "./tileLayout";

interface FreeChatWorkspaceContentProps {
  isMultiTile: boolean;
  tiledPanes: TiledChatPane[];
  activePaneId: string | null;
  gridLayout: { cols: number; rows: number; stackedScroll: boolean };
  totalGridSlots: number;
  paneSlots: Map<string, number>;
  emptySlots: number[];
  channels: Channel[];
  activeThread: Channel | undefined;
  activeChannelKey: string;
  messages: ChatMessage[];
  liveStates: LiveChatState[];
  showThinking: boolean;
  showTools: boolean;
  showMatchedFindings: boolean;
  stepsExpanded: boolean;
  killSwitchEngaged: boolean;
  provider: string;
  personas: Persona[];
  activePersona: Persona | null;
  chatSkills: ChatSkillDefinition[];
  activeRuns: ActiveRunInfo[];
  effectiveTools: ToolDefinition[];
  syncRevision: number;
  toolConfigRevision: number;
  localToolConfigRevision: number;
  inlineError: string | null;
  chatErrors: Record<string, string>;
  draft: string;
  activeThreadRunId: string | null;
  learningOverrides: Record<string, LearningProposalCard>;
  composerFooterLeft: ReactNode;
  activeDrag: ActivePointerDrag | null;
  onStartPointerDrag: (
    item: PointerDragItem,
    event: React.PointerEvent,
    opts?: { sourceRect?: DOMRect; onClick?: () => void },
  ) => void;
  onFocusTilePane: (paneId: string) => void;
  onCloseTilePane: (paneId: string) => void;
  onToggleMaximizePane: (paneId: string) => void;
  onReplaceTileChat: (paneId: string, st: "channel" | "queue", sid: string, sub: string) => void;
  onAddTilePane: (slotIndex?: number, totalGridSlots?: number) => void;
  onReturnToQueue?: (ctx?: FocusedQueueContext | null) => void;
  onRenameChannel: (channelId: string, name: string) => Promise<void>;
  onClearChannel: (channelId: string) => Promise<void>;
  onCreateNewForSlot: (paneId: string) => void;
  onOpenToolPicker: (
    st: "channel" | "queue",
    sid: string,
    sub: string,
    title: string,
    cfg?: ChatToolConfig,
  ) => void;
  onOpenShareModal: (ch: Channel) => void;
  onSendMessage: (prompt: string, opts?: ChatSendOptions) => Promise<void> | void;
  onSendScopedMessage?: (
    st: "channel" | "queue",
    sid: string,
    sub: string,
    prompt: string,
    opts?: ChatSendOptions,
  ) => Promise<void> | void;
  onTyping: (active: boolean) => void;
  onScopedTyping?: (st: "channel" | "queue", sid: string, sub: string, active: boolean) => void;
  onStopRun: (runId: string) => void;
  onSendPrompt: (prompt: string) => void;
  onDraftChange: (val: string) => void;
  onSelectPersona: (p: Persona | null) => void;
  onKnowledgeRefresh: () => void;
  onLearningOverride: (messageId: string, updated: LearningProposalCard) => void;
}

export function FreeChatWorkspaceContent({
  isMultiTile,
  tiledPanes,
  activePaneId,
  gridLayout,
  totalGridSlots,
  paneSlots,
  emptySlots,
  channels,
  activeThread,
  activeChannelKey,
  messages,
  liveStates,
  showThinking,
  showTools,
  showMatchedFindings,
  stepsExpanded,
  killSwitchEngaged,
  provider,
  personas,
  activePersona,
  chatSkills,
  activeRuns,
  effectiveTools,
  syncRevision,
  toolConfigRevision,
  localToolConfigRevision,
  inlineError,
  chatErrors,
  draft,
  activeThreadRunId,
  learningOverrides,
  composerFooterLeft,
  activeDrag,
  onStartPointerDrag,
  onFocusTilePane,
  onCloseTilePane,
  onToggleMaximizePane,
  onReplaceTileChat,
  onAddTilePane,
  onReturnToQueue,
  onRenameChannel,
  onClearChannel,
  onCreateNewForSlot,
  onOpenToolPicker,
  onOpenShareModal,
  onSendMessage,
  onSendScopedMessage,
  onTyping,
  onScopedTyping,
  onStopRun,
  onSendPrompt,
  onDraftChange,
  onSelectPersona,
  onKnowledgeRefresh,
  onLearningOverride,
}: FreeChatWorkspaceContentProps) {
  if (isMultiTile) {
    return (
      <div
        data-testid="tile-grid"
        style={{
          gridTemplateColumns: `repeat(${gridLayout.cols}, minmax(0, 1fr))`,
          gridAutoRows: gridLayout.stackedScroll ? "minmax(280px, 1fr)" : "minmax(0, 1fr)",
        }}
        className={cn(
          "grid min-h-0 w-full flex-1 gap-2 p-2",
          gridLayout.stackedScroll ? "overflow-y-auto overflow-x-hidden" : "overflow-hidden",
        )}
      >
        {tiledPanes.map((pane) => {
          const slotIdx = paneSlots.get(pane.paneId) ?? 0;
          return (
            <ChatTilePane
              key={pane.paneId}
              pane={pane}
              paneCount={tiledPanes.length}
              isActive={pane.paneId === activePaneId}
              channels={channels}
              showThinking={showThinking}
              showTools={showTools}
              showMatchedFindings={showMatchedFindings}
              stepsExpanded={stepsExpanded}
              killSwitchEngaged={killSwitchEngaged}
              defaultProvider={provider}
              personas={personas}
              chatSkills={chatSkills}
              activeRuns={activeRuns}
              availableTools={effectiveTools}
              syncRevision={syncRevision}
              toolConfigRevision={toolConfigRevision + localToolConfigRevision}
              inlineError={chatErrors[paneKey(pane.scopeType, pane.scopeId, pane.subId)] ?? null}
              onFocus={() => onFocusTilePane(pane.paneId)}
              onClose={() => onCloseTilePane(pane.paneId)}
              onMaximize={() => onToggleMaximizePane(pane.paneId)}
              onReplaceChat={(st, sid, sub) => onReplaceTileChat(pane.paneId, st, sid, sub)}
              activeDrag={activeDrag}
              onStartPointerDrag={onStartPointerDrag}
              gridStyle={slotToGridStyle(slotIdx, gridLayout.cols)}
              slotIndex={slotIdx}
              onReturnToQueue={onReturnToQueue}
              onRenameChannel={onRenameChannel}
              onClearChannel={onClearChannel}
              onCreateNewForSlot={() => onCreateNewForSlot(pane.paneId)}
              onOpenToolPicker={onOpenToolPicker}
              onOpenShareModal={onOpenShareModal}
              onSendScopedMessage={async (st, sid, sub, prompt, opts) => {
                if (onSendScopedMessage) {
                  await onSendScopedMessage(st, sid, sub, prompt, opts);
                } else {
                  await onSendMessage(prompt, opts);
                }
              }}
              onScopedTyping={(st, sid, sub, active) => {
                if (onScopedTyping) onScopedTyping(st, sid, sub, active);
                else onTyping(active);
              }}
              onStopRun={onStopRun}
              onLearningProposalResolved={onKnowledgeRefresh}
            />
          );
        })}
        {emptySlots.map((slotIdx) => {
          const isHovered = activeDrag?.hoverEmptySlot === slotIdx;
          const isDragging = Boolean(activeDrag);
          return (
            <div
              key={`empty-slot-${slotIdx}`}
              data-testid="tile-empty-slot"
              data-grid-slot={slotIdx}
              data-drop-empty-slot={slotIdx}
              style={slotToGridStyle(slotIdx, gridLayout.cols)}
              className={cn(
                "flex min-h-[240px] flex-col items-center justify-center gap-2 rounded-lg border-2 border-dashed p-4 text-center transition-all",
                isHovered
                  ? "border-cyan-bright bg-cyan-500/15 ring-2 ring-cyan-400/60"
                  : isDragging
                    ? "border-accent-brand/50 bg-accent-brand/5"
                    : "border-border/60 bg-deep/40",
              )}
            >
              <span className="text-xs font-medium text-muted-foreground">
                {isHovered
                  ? activeDrag?.item.kind === "tile"
                    ? "Drop here to move tile"
                    : "Drop here to open chat"
                  : isDragging
                    ? "Drop tile or chat here"
                    : "Empty Tile Slot"}
              </span>
              {!isDragging && (
                <Button
                  type="button"
                  size="xs"
                  variant="outline"
                  onClick={() => onAddTilePane(slotIdx, totalGridSlots)}
                  className="h-7 gap-1 text-[11px]"
                >
                  <Plus className="h-3 w-3" />
                  Add Tile Here
                </Button>
              )}
            </div>
          );
        })}
      </div>
    );
  }

  if (tiledPanes[0]?.scopeType === "queue") {
    const queuePane = tiledPanes[0];
    return (
      <div className="flex min-h-0 flex-1 p-2">
        <ChatTilePane
          pane={queuePane}
          paneCount={1}
          isActive
          channels={channels}
          showThinking={showThinking}
          showTools={showTools}
          showMatchedFindings={showMatchedFindings}
          stepsExpanded={stepsExpanded}
          killSwitchEngaged={killSwitchEngaged}
          defaultProvider={provider}
          personas={personas}
          chatSkills={chatSkills}
          activeRuns={activeRuns}
          availableTools={effectiveTools}
          syncRevision={syncRevision}
          toolConfigRevision={toolConfigRevision + localToolConfigRevision}
          inlineError={
            chatErrors[paneKey(queuePane.scopeType, queuePane.scopeId, queuePane.subId)] ?? null
          }
          onFocus={() => {}}
          onClose={() => onCloseTilePane(queuePane.paneId)}
          onMaximize={() => onToggleMaximizePane(queuePane.paneId)}
          onReplaceChat={(st, sid, sub) => onReplaceTileChat(queuePane.paneId, st, sid, sub)}
          activeDrag={activeDrag}
          onStartPointerDrag={onStartPointerDrag}
          onReturnToQueue={onReturnToQueue}
          onRenameChannel={onRenameChannel}
          onClearChannel={onClearChannel}
          onCreateNewForSlot={() => onCreateNewForSlot(queuePane.paneId)}
          onOpenToolPicker={onOpenToolPicker}
          onOpenShareModal={onOpenShareModal}
          onSendScopedMessage={async (st, sid, sub, prompt, opts) => {
            if (onSendScopedMessage) await onSendScopedMessage(st, sid, sub, prompt, opts);
            else await onSendMessage(prompt, opts);
          }}
          onScopedTyping={(st, sid, sub, active) => {
            if (onScopedTyping) onScopedTyping(st, sid, sub, active);
            else onTyping(active);
          }}
          onStopRun={onStopRun}
          onLearningProposalResolved={onKnowledgeRefresh}
        />
      </div>
    );
  }

  const singlePaneId = tiledPanes[0]?.paneId ?? "__single__";
  const activeZone: ActivePointerDrag["hoverTileZone"] | null =
    activeDrag?.hoverTilePaneId === singlePaneId ? activeDrag.hoverTileZone ?? null : null;

  return (
    <div
      data-drop-tile-pane-id={singlePaneId}
      className="relative flex min-h-0 w-full flex-1 flex-col overflow-hidden"
    >
      <TileDropOverlay
        visible={Boolean(
          activeDrag?.item.kind === "chat" &&
            activeDrag.hoverTilePaneId === singlePaneId &&
            activeDrag.hoverTileZone,
        )}
        activeZone={activeZone}
      />

      <ChatTimeline
        testId="tile-timeline"
        centered
        messages={
          channels.length === 0
            ? []
            : messages.map((m) =>
                learningOverrides[m.id] ? { ...m, learning_proposal: learningOverrides[m.id] } : m,
              )
        }
        liveStates={channels.length === 0 ? [] : liveStates}
        showThinking={showThinking}
        showTools={showTools}
        showMatchedFindings={showMatchedFindings}
        activeRuns={activeRuns}
        onStopRun={onStopRun}
        stepsExpanded={stepsExpanded}
        inlineError={inlineError}
        onStarterPrompt={(prompt) => {
          onDraftChange(prompt);
          if (activeChannelKey) setChatDraft(activeChannelKey, prompt);
        }}
        onLearningProposalResolved={(messageId, updated) => {
          onLearningOverride(messageId, updated);
          onKnowledgeRefresh();
        }}
      />

      <ChatComposer
        testId="tile-composer"
        centered
        placeholder={
          channels.length === 0
            ? "Start a new threat hunt — type a question, / for SOC skills, or @ to call a persona..."
            : "Message hunt — type / for SOC skills, @ for personas... (Enter to send)"
        }
        disabled={killSwitchEngaged}
        draft={draft}
        onDraftChange={(val) => {
          onDraftChange(val);
          setChatDraft(activeChannelKey, val);
        }}
        activeRunId={activeThreadRunId}
        onStopRun={onStopRun}
        onSend={onSendPrompt}
        onTyping={onTyping}
        skills={chatSkills}
        personas={personas}
        activePersona={activePersona}
        onSelectPersona={onSelectPersona}
        onClientSlashAction={async (cmd) => {
          if (cmd === "/clear" && activeThread?.id) {
            await onClearChannel(activeThread.id);
          }
        }}
        footerLeft={composerFooterLeft}
      />
    </div>
  );
}
