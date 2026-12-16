import { useCallback, useEffect, useRef, useState } from "react";
import {
  ArrowLeft,
  GripVertical,
  Maximize2,
  Minimize2,
  MoreHorizontal,
  Pencil,
  Plus,
  Share2,
  Wrench,
  X,
} from "lucide-react";
import {
  ChatContextMenu,
  type ContextMenuSection,
} from "../../components/chat/ChatContextMenu";
import {
  countEnabledTools,
  DEFAULT_CHAT_TOOL_CONFIG,
  FALLBACK_TOOL_CATALOG,
} from "../../components/chat/ChatToolPickerModal";
import { ChatComposer, ChatTimeline } from "../../components/chat/DualChat";
import { TileDropOverlay } from "../../components/chat/TileDropOverlay";
import { paneKey } from "../../components/chat/tileLayout";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Input } from "../../components/ui/input";
import type { ActivePointerDrag, PointerDragItem } from "../../hooks/useChatPointerDrag";
import { soclensApi } from "../../ipc/client";
import { DEFAULT_CHAT_SKILLS } from "../../lib/chatSkills";
import { isImeComposing } from "../../lib/keyboard";
import { cn } from "../../lib/utils";
import { getEphemeralUiState, setChatDraft } from "../../lib/workspaceUiState";
import type {
  ActiveRunInfo,
  Channel,
  ChatMessage,
  ChatSendOptions,
  ChatSkillDefinition,
  ChatTilePane as ChatTilePaneModel,
  ChatToolConfig,
  FocusedQueueContext,
  LiveChatState,
  Persona,
  ToolDefinition,
} from "../../types";

interface ChatTilePaneProps {
  pane: ChatTilePaneModel;
  paneCount: number;
  isActive: boolean;
  channels: Channel[];
  showThinking: boolean;
  showTools: boolean;
  showMatchedFindings: boolean;
  stepsExpanded: boolean;
  killSwitchEngaged: boolean;
  defaultProvider: string;
  defaultModel?: string;
  defaultReasoningEffort?: string;
  personas: Persona[];
  chatSkills?: ChatSkillDefinition[];
  activeRuns: ActiveRunInfo[];
  availableTools?: ToolDefinition[];
  syncRevision: number;
  toolConfigRevision: number;
  inlineError?: string | null;
  onFocus: () => void;
  onClose: () => void;
  onMaximize: () => void;
  onReplaceChat: (scopeType: "channel" | "queue", scopeId: string, subId: string) => void;
  activeDrag?: ActivePointerDrag | null;
  onStartPointerDrag?: (item: PointerDragItem, e: React.PointerEvent) => void;
  gridStyle?: React.CSSProperties;
  slotIndex?: number;
  onReturnToQueue?: (ctx?: FocusedQueueContext | null) => void;
  onRenameChannel?: (channelId: string, name: string) => Promise<void>;
  onClearChannel?: (channelId: string) => Promise<void>;
  onCreateNewForSlot: () => void;
  onOpenToolPicker: (
    scopeType: "channel" | "queue",
    scopeId: string,
    subId: string,
    title: string,
    config: ChatToolConfig,
  ) => void;
  onOpenShareModal: (channel: Channel) => void;
  onSendScopedMessage: (
    scopeType: "channel" | "queue",
    scopeId: string,
    subId: string,
    prompt: string,
    opts?: ChatSendOptions,
  ) => Promise<void>;
  onScopedTyping: (
    scopeType: "channel" | "queue",
    scopeId: string,
    subId: string,
    active: boolean,
  ) => void;
  onStopRun: (runId: string) => void | Promise<void>;
  onLearningProposalResolved?: () => void;
}

export function ChatTilePane({
  pane,
  paneCount,
  isActive,
  channels,
  showThinking,
  showTools,
  showMatchedFindings,
  stepsExpanded,
  killSwitchEngaged,
  defaultProvider,
  defaultModel,
  defaultReasoningEffort,
  personas,
  chatSkills = DEFAULT_CHAT_SKILLS,
  activeRuns,
  availableTools,
  syncRevision,
  toolConfigRevision,
  inlineError = null,
  onFocus,
  onClose,
  onMaximize,
  onReplaceChat,
  activeDrag = null,
  onStartPointerDrag,
  gridStyle,
  slotIndex,
  onReturnToQueue,
  onRenameChannel,
  onClearChannel,
  onCreateNewForSlot,
  onOpenToolPicker,
  onOpenShareModal,
  onSendScopedMessage,
  onScopedTyping,
  onStopRun,
  onLearningProposalResolved,
}: ChatTilePaneProps) {
  const key = paneKey(pane.scopeType, pane.scopeId, pane.subId);
  const [messagesByKey, setMessagesByKey] = useState<Record<string, ChatMessage[]>>({});
  const [liveByKey, setLiveByKey] = useState<Record<string, LiveChatState[]>>({});
  const [toolCfgByKey, setToolCfgByKey] = useState<Record<string, ChatToolConfig>>({});
  const [draftsByKey, setDraftsByKey] = useState<Record<string, string>>(
    () => ({ ...getEphemeralUiState().chatDraftsByKey }),
  );
  const [activePersona, setActivePersona] = useState<Persona | null>(null);
  const [headerMenuPos, setHeaderMenuPos] = useState<{ x: number; y: number } | null>(null);
  const [renaming, setRenaming] = useState(false);
  const [renameDraft, setRenameDraft] = useState("");
  const [loadingPane, setLoadingPane] = useState(false);
  const [paneError, setPaneError] = useState<string | null>(null);
  const mountedRef = useRef(true);
  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  const channel =
    pane.scopeType === "channel" ? channels.find((c) => c.id === pane.scopeId) : undefined;

  const title =
    pane.scopeType === "queue"
      ? pane.titleOverride || `Queue: ${pane.scopeId}`
      : channel?.name || (pane.scopeId ? pane.scopeId : "Select Chat");

  const messages = messagesByKey[key] ?? [];
  const liveStates = liveByKey[key] ?? [];
  const toolConfig =
    toolCfgByKey[key] ?? channel?.tool_config ?? DEFAULT_CHAT_TOOL_CONFIG;
  const draft = draftsByKey[key] ?? "";

  const loadSeqRef = useRef(0);

  const loadPaneData = useCallback(async () => {
    if (!pane.scopeId) return;
    const seq = ++loadSeqRef.current;
    setLoadingPane(true);
    setPaneError(null);
    try {
      const [msgs, live, cfg] = await Promise.all([
        soclensApi.getChatMessages(pane.scopeType, pane.scopeId, pane.subId),
        soclensApi.getLiveChatStates(pane.scopeType, pane.scopeId, pane.subId),
        soclensApi.getChatToolConfig(pane.scopeType, pane.scopeId, pane.subId).catch(() => null),
      ]);
      if (!mountedRef.current || seq !== loadSeqRef.current) return;
      const boundRecord = <T,>(prev: Record<string, T>, nextVal: T): Record<string, T> => {
        const next: Record<string, T> = { ...prev, [key]: nextVal };
        const keys = Object.keys(next);
        if (keys.length > 24) {
          for (const k of keys.slice(0, keys.length - 24)) {
            if (k !== key) delete next[k];
          }
        }
        return next;
      };
      setMessagesByKey((prev) => boundRecord(prev, Array.isArray(msgs) ? msgs : []));
      setLiveByKey((prev) => boundRecord(prev, Array.isArray(live) ? live : []));
      if (cfg && typeof cfg.tools_enabled === "boolean") {
        setToolCfgByKey((prev) => boundRecord(prev, cfg));
      }
    } catch (err) {
      if (mountedRef.current) {
        setPaneError(err instanceof Error ? err.message : String(err));
      }
    } finally {
      if (mountedRef.current) setLoadingPane(false);
    }
  }, [key, pane.scopeType, pane.scopeId, pane.subId]);

  useEffect(() => {
    void loadPaneData();
  }, [loadPaneData, syncRevision, toolConfigRevision]);

  const activeRun = activeRuns.find(
    (r) =>
      r.scope_type === pane.scopeType &&
      r.scope_id === pane.scopeId &&
      r.sub_id === pane.subId,
  );
  const toolCount = countEnabledTools(toolConfig, availableTools ?? FALLBACK_TOOL_CATALOG);

  async function handleSend(prompt: string) {
    if (!pane.scopeId) return;
    const opts: ChatSendOptions = {
      providerOverride: defaultProvider || undefined,
      modelOverride: defaultModel || undefined,
      reasoningEffort: defaultReasoningEffort || undefined,
      enableTools: toolConfig.tools_enabled,
      toolConfig,
      personaPrompt: activePersona?.system_prompt || undefined,
    };
    await onSendScopedMessage(pane.scopeType, pane.scopeId, pane.subId, prompt, opts);
    await loadPaneData();
  }

  async function commitRename() {
    const trimmed = renameDraft.trim();
    setRenaming(false);
    if (channel && trimmed && trimmed !== channel.name && onRenameChannel) {
      await onRenameChannel(channel.id, trimmed);
    }
  }

  const headerMenuSections: ContextMenuSection[] = [
    {
      id: "tile-actions",
      items: [
        ...(channel && onRenameChannel
          ? [
              {
                id: "rename",
                label: "Rename",
                icon: <Pencil className="h-3.5 w-3.5" />,
                onSelect: () => {
                  setRenameDraft(channel.name);
                  setRenaming(true);
                },
              },
            ]
          : []),
        ...(channel
          ? [
              {
                id: "share",
                label: "Share...",
                icon: <Share2 className="h-3.5 w-3.5" />,
                onSelect: () => onOpenShareModal(channel),
              },
            ]
          : []),
        ...(pane.scopeId
          ? [
              {
                id: "tools",
                label: "Configure Tools...",
                icon: <Wrench className="h-3.5 w-3.5" />,
                onSelect: () =>
                  onOpenToolPicker(pane.scopeType, pane.scopeId, pane.subId, title, toolConfig),
              },
            ]
          : []),
        {
          id: "maximize",
          label: paneCount <= 1 ? "Restore Tiles" : "Maximize Tile",
          icon:
            paneCount <= 1 ? (
              <Minimize2 className="h-3.5 w-3.5" />
            ) : (
              <Maximize2 className="h-3.5 w-3.5" />
            ),
          onSelect: onMaximize,
        },
      ],
    },
    {
      id: "tile-close",
      items: [
        {
          id: "close",
          label: "Close Tile",
          icon: <X className="h-3.5 w-3.5" />,
          destructive: true,
          disabled: paneCount <= 1 && pane.scopeType !== "queue",
          onSelect: onClose,
        },
      ],
    },
  ];

  const isDropTarget =
    activeDrag?.item.kind === "chat" && activeDrag.hoverTilePaneId === pane.paneId;
  const isSwapTarget =
    activeDrag?.item.kind === "tile" && activeDrag.hoverSwapPaneId === pane.paneId;

  return (
    <div
      data-testid="chat-tile-pane"
      data-pane-id={pane.paneId}
      data-scope-key={key}
      data-grid-slot={slotIndex}
      data-drop-tile-pane-id={pane.paneId}
      data-drop-swap-pane-id={pane.paneId}
      style={gridStyle}
      onMouseDown={onFocus}
      onFocusCapture={onFocus}
      className={cn(
        "relative flex min-h-[240px] w-full min-w-0 flex-1 flex-col overflow-hidden rounded-lg border bg-card",
        isActive ? "border-accent-brand ring-1 ring-accent-brand/40" : "border-border",
        isSwapTarget && "ring-2 ring-cyan-bright",
      )}
    >
      <TileDropOverlay
        visible={isDropTarget && Boolean(activeDrag?.hoverTileZone)}
        activeZone={isDropTarget ? activeDrag?.hoverTileZone ?? null : null}
      />

      <div
        data-testid="tile-header"
        onPointerDown={(e) => {
          if (!renaming && paneCount > 1 && onStartPointerDrag) {
            onStartPointerDrag({ kind: "tile", paneId: pane.paneId, title }, e);
          }
        }}
        onContextMenu={(e) => {
          e.preventDefault();
          e.stopPropagation();
          setHeaderMenuPos({ x: e.clientX, y: e.clientY });
        }}
        className="flex shrink-0 select-none items-center gap-1.5 border-b border-border bg-bar px-2 py-1.5"
      >
        {paneCount > 1 && (
          <span
            title="Drag tile to move or swap"
            className="-ml-0.5 inline-flex cursor-grab items-center justify-center rounded px-1 py-0.5 text-dim hover:bg-accent hover:text-bright active:cursor-grabbing"
          >
            <GripVertical className="h-3.5 w-3.5 shrink-0" aria-label="Drag to reorder tile" />
          </span>
        )}

        {renaming && channel ? (
          <Input
            value={renameDraft}
            autoFocus
            onChange={(e) => setRenameDraft(e.target.value)}
            onBlur={() => void commitRename()}
            onKeyDown={(e) => {
              if (isImeComposing(e)) return;
              if (e.key === "Enter") {
                e.preventDefault();
                void commitRename();
              } else if (e.key === "Escape") {
                setRenaming(false);
              }
            }}
            className="h-6 min-w-0 flex-1 text-[0.6875rem]"
            aria-label={`Rename ${channel.name}`}
          />
        ) : pane.scopeType === "channel" ? (
          <select
            aria-label={`Select chat for tile ${title}`}
            value={pane.scopeId}
            onChange={(e) => {
              if (e.target.value) onReplaceChat("channel", e.target.value, "default");
            }}
            className="h-6 min-w-0 flex-1 truncate rounded border border-input bg-deep px-1.5 text-[0.6875rem] font-semibold text-bright focus:outline-none focus:ring-1 focus:ring-ring"
          >
            <option value="">Select Chat...</option>
            {channels.map((c) => (
              <option key={c.id} value={c.id}>
                {c.name}
              </option>
            ))}
          </select>
        ) : (
          <div className="flex min-w-0 flex-1 items-center gap-1">
            <Badge variant="warn" className="shrink-0 px-1 py-0 text-[0.5625rem]">
              QUEUE
            </Badge>
            <span className="min-w-0 flex-1 truncate text-[0.6875rem] font-semibold text-bright">
              {title}
            </span>
          </div>
        )}

        <div className="flex shrink-0 items-center gap-1">
          {pane.scopeType === "queue" && onReturnToQueue && (
            <Button
              type="button"
              size="xs"
              variant="cyan"
              aria-label={`Back to Queue from ${title}`}
              title="Return to Queue & Closeout drawer"
              className="h-6 shrink-0 gap-1 px-1.5 text-[0.625rem]"
              onClick={(e) => {
                e.stopPropagation();
                onReturnToQueue({
                  alertId: pane.scopeId,
                  threadId: pane.subId,
                  title,
                });
              }}
            >
              <ArrowLeft className="h-3 w-3" />
              <span>Back to Queue</span>
            </Button>
          )}

          {pane.scopeId && (
            <Button
              type="button"
              size="xs"
              variant={toolCount === 0 ? "destructive" : "outline"}
              aria-label={`Tools for ${title}`}
              title="Per-chat tool settings"
              className="h-6 shrink-0 gap-1 px-1.5 text-[0.625rem]"
              onClick={(e) => {
                e.stopPropagation();
                onOpenToolPicker(pane.scopeType, pane.scopeId, pane.subId, title, toolConfig);
              }}
            >
              <Wrench className="h-3 w-3" />
              <span>{toolCount}</span>
            </Button>
          )}

          {channel && (
            <Button
              type="button"
              size="icon"
              variant="ghost"
              aria-label={`Share ${title}`}
              title="Share chat"
              className="h-6 w-6 shrink-0"
              onClick={(e) => {
                e.stopPropagation();
                onOpenShareModal(channel);
              }}
            >
              <Share2 className="h-3 w-3" />
            </Button>
          )}

          <Button
            type="button"
            size="icon"
            variant="ghost"
            aria-label={paneCount <= 1 ? `Restore Tiles from ${title}` : `Maximize ${title}`}
            title={paneCount <= 1 ? "Restore Tiles" : "Maximize pane"}
            className="h-6 w-6 shrink-0"
            onClick={(e) => {
              e.stopPropagation();
              onMaximize();
            }}
          >
            {paneCount <= 1 ? (
              <Minimize2 className="h-3 w-3" />
            ) : (
              <Maximize2 className="h-3 w-3" />
            )}
          </Button>

          <Button
            type="button"
            size="icon"
            variant="ghost"
            aria-label={`Tile menu for ${title}`}
            title="Tile actions"
            className="h-6 w-6 shrink-0"
            onClick={(e) => {
              e.stopPropagation();
              const rect = e.currentTarget.getBoundingClientRect();
              setHeaderMenuPos({ x: rect.right, y: rect.bottom });
            }}
          >
            <MoreHorizontal className="h-3 w-3" />
          </Button>

          {(paneCount > 1 || pane.scopeType === "queue") && (
            <Button
              type="button"
              size="icon"
              variant="ghost"
              aria-label={`Close ${title}`}
              title="Close tile"
              className="h-6 w-6 shrink-0 text-muted-foreground hover:text-destructive-bright"
              onClick={(e) => {
                e.stopPropagation();
                onClose();
              }}
            >
              <X className="h-3 w-3" />
            </Button>
          )}
        </div>
      </div>

      {!pane.scopeId ? (
        <div
          data-testid="tile-timeline"
          className="flex min-h-0 flex-1 flex-col items-center justify-center gap-2 bg-deep p-3 text-center"
        >
          <div className="text-xs text-muted-foreground">
            Choose an existing chat above or start a new threat hunt.
          </div>
          <Button
            type="button"
            size="xs"
            className="sl-btn-primary h-6"
            onClick={onCreateNewForSlot}
          >
            <Plus className="h-3 w-3" />
            New Chat
          </Button>
        </div>
      ) : loadingPane && messages.length === 0 ? (
        <div
          data-testid="tile-timeline"
          role="status"
          className="flex min-h-0 flex-1 items-center justify-center bg-deep p-3 text-xs text-muted-foreground"
        >
          Loading chat messages...
        </div>
      ) : paneError && messages.length === 0 ? (
        <div
          data-testid="tile-timeline"
          role="alert"
          className="flex min-h-0 flex-1 flex-col items-center justify-center gap-2 bg-deep p-3 text-center text-xs text-destructive-bright"
        >
          <div>{paneError}</div>
          <Button type="button" size="xs" variant="outline" onClick={() => void loadPaneData()}>
            Retry
          </Button>
        </div>
      ) : (
        <ChatTimeline
          testId="tile-timeline"
          compact
          messages={messages}
          liveStates={liveStates}
          showThinking={showThinking}
          showTools={showTools}
          showMatchedFindings={showMatchedFindings}
          activeRuns={activeRuns}
          onStopRun={onStopRun}
          stepsExpanded={stepsExpanded}
          inlineError={inlineError ?? paneError}
          onLearningProposalResolved={(messageId, updated) => {
            setMessagesByKey((prev) => ({
              ...prev,
              [key]: (prev[key] ?? []).map((m) =>
                m.id === messageId ? { ...m, learning_proposal: updated } : m,
              ),
            }));
            onLearningProposalResolved?.();
          }}
        />
      )}

      <ChatComposer
        testId="tile-composer"
        compact
        placeholder={
          pane.scopeId
            ? `Message ${title}... (/ for skills, @ for personas)`
            : "Select a chat above to start messaging..."
        }
        disabled={killSwitchEngaged || !pane.scopeId}
        draft={draft}
        onDraftChange={(val) => {
          setDraftsByKey((prev) => ({ ...prev, [key]: val }));
          setChatDraft(key, val);
        }}
        activeRunId={activeRun?.run_id ?? null}
        onStopRun={onStopRun}
        onSend={(prompt) => void handleSend(prompt)}
        onTyping={(active) => {
          if (pane.scopeId) onScopedTyping(pane.scopeType, pane.scopeId, pane.subId, active);
        }}
        skills={chatSkills}
        personas={personas}
        activePersona={activePersona}
        onSelectPersona={setActivePersona}
        onClientSlashAction={async (cmd) => {
          if (cmd === "/clear") {
            if (channel && onClearChannel) {
              await onClearChannel(channel.id);
              await loadPaneData();
            } else if (pane.scopeType === "queue" && pane.scopeId) {
              setMessagesByKey((prev) => ({ ...prev, [key]: [] }));
            }
          }
        }}
      />

      <ChatContextMenu
        open={Boolean(headerMenuPos)}
        x={headerMenuPos?.x ?? 0}
        y={headerMenuPos?.y ?? 0}
        sections={headerMenuSections}
        onClose={() => setHeaderMenuPos(null)}
      />
    </div>
  );
}
