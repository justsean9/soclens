import { useEffect, useMemo, useRef, useState } from "react";
import { Plus } from "lucide-react";
import { ChatDragGhost } from "../components/chat/ChatDragGhost";
import { ChatGroupModal } from "../components/chat/ChatGroupModal";
import { HuntDispatchModals } from "./chat/HuntDispatchModals";
import { ChatModelPopover } from "../components/chat/ChatModelPopover";
import { ChatShareModal } from "../components/chat/ChatShareModal";
import {
  ChatToolPickerModal,
  DEFAULT_CHAT_TOOL_CONFIG,
} from "../components/chat/ChatToolPickerModal";
import { ChatToolsSummaryButton } from "../components/chat/ChatToolsSummaryButton";
import { ChatComposer, ChatTimeline } from "../components/chat/DualChat";
import {
  KnowledgeContextPopover,
  type TenantKnowledgeSummary,
} from "../components/chat/KnowledgeContextPopover";
import { TileDropOverlay } from "../components/chat/TileDropOverlay";
import {
  computeTileGridLayout,
  paneKey,
  resolveTileSlotAssignments,
  slotToGridStyle,
} from "../components/chat/tileLayout";
import { Button } from "../components/ui/button";
import { useChatPointerDrag } from "../hooks/useChatPointerDrag";
import { useChatTiling } from "../hooks/useChatTiling";
import { useAvailableTools } from "../hooks/useAvailableTools";
import {
  getEnabledNotificationPlatforms,
  resolveEnabledIntegrationSet,
} from "../lib/integrationCapabilities";
import { soclensApi } from "../ipc/client";
import { DEFAULT_CHAT_SKILLS } from "../lib/chatSkills";
import { cn } from "../lib/utils";
import {
  getChatDraft,
  getEphemeralUiState,
  loadWorkspaceUiState,
  saveWorkspaceUiStatePatch,
  setChatDraft,
  updateEphemeralUiState,
} from "../lib/workspaceUiState";
import type {
  AiModelsCatalog,
  Channel,
  ChatGroup,
  ChatMessage,
  ChatSendOptions,
  ChatToolConfig,
  FocusedQueueContext,
  FreeChatViewProps,
  LearningProposalCard,
  Persona,
  SocLearningEntry,
} from "../types";
import { ChatTilePane } from "./chat/ChatTilePane";
import { AUTO_SENTINEL, HuntHeaderBar } from "./chat/HuntHeaderBar";
import { HuntSidebar } from "./chat/HuntSidebar";

function formatMessagesMarkdown(title: string, msgs: ChatMessage[]): string {
  const header = `# ${title}\n\n`;
  const body = msgs
    .map((m) => {
      const who = m.role === "user" ? "Analyst" : m.author || "SOCLens AI";
      const ts = m.created_at ? ` (${m.created_at})` : "";
      return `## ${who}${ts}\n\n${m.content}\n`;
    })
    .join("\n---\n\n");
  return header + (body || "_No messages yet._\n");
}

function downloadMarkdown(filename: string, content: string) {
  const blob = new Blob([content], { type: "text/markdown;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

export function FreeChatView({
  channels,
  chatGroups = [],
  currentAnalystId = "",
  activeThreadId,
  messages,
  liveStates,
  showThinking,
  showTools,
  showMatchedFindings,
  killSwitchEngaged,
  pendingKnowledgeCount,
  discoveredTenants = [],
  settings,
  personas,
  chatSkills = DEFAULT_CHAT_SKILLS,
  activeRuns,
  availableTools: availableToolsProp,
  enabledIntegrations,
  configuredSecrets,
  syncRevision = 0,
  toolConfigRevision = 0,
  pendingTileTarget = null,
  inlineError = null,
  chatErrors = {},
  onConsumePendingTile,
  onFocusedQueueContextChange,
  onReturnToQueue,
  onSelectThread,
  onNewThread,
  onDeleteThread,
  onClearThread,
  onDuplicateThread,
  onPinThread,
  onSendMessage,
  onSendScopedMessage,
  onStopRun,
  onTyping,
  onScopedTyping,
  onToggleVisibility,
  onBootstrapRefresh,
  onOpenView,
  onInspectRunInLogs,
}: FreeChatViewProps) {
  const fetchedTools = useAvailableTools(false);
  const effectiveTools = availableToolsProp ?? fetchedTools;
  const enabledIntegSet = resolveEnabledIntegrationSet(enabledIntegrations, settings);
  const canNotifyFromHunt =
    enabledIntegrations === undefined || getEnabledNotificationPlatforms(enabledIntegSet).length > 0;
  const canCreateSfFromHunt =
    enabledIntegrations === undefined || enabledIntegSet.has("salesforce");
  const [viewportWidth, setViewportWidth] = useState<number>(() =>
    typeof window !== "undefined" ? window.innerWidth : 1440,
  );
  const isNarrowViewport = viewportWidth < 900;

  const savedChatRef = useRef(loadWorkspaceUiState().chat);
  const [sidebarOpen, setSidebarOpen] = useState<boolean>(() =>
    savedChatRef.current.sidebarOpen ?? (typeof window !== "undefined" ? window.innerWidth >= 900 : true),
  );
  const [sidebarWidth, setSidebarWidth] = useState<number>(() => savedChatRef.current.sidebarWidth);
  const [knowledgeOpen, setKnowledgeOpen] = useState<boolean>(false);

  const [scope, setScope] = useState<"all" | "mine" | "shared">(() => savedChatRef.current.scope);
  const [search, setSearch] = useState(() => getEphemeralUiState().chatSearch);
  const [lookback, setLookback] = useState(() => savedChatRef.current.lookback);
  const [stepsExpanded, setStepsExpanded] = useState(() => savedChatRef.current.stepsExpanded);

  const [provider, setProvider] = useState(() => savedChatRef.current.provider || settings.llm_provider || "ollama");
  const [model, setModel] = useState(() => savedChatRef.current.model || AUTO_SENTINEL);
  const [reasoningEffort, setReasoningEffort] = useState(() => savedChatRef.current.reasoningEffort || AUTO_SENTINEL);
  const [activePersona, setActivePersona] = useState<Persona | null>(
    () => (savedChatRef.current.activePersonaId ? personas.find((p) => p.id === savedChatRef.current.activePersonaId) ?? null : null),
  );
  const activeThread = channels.find((c) => c.id === activeThreadId) ?? channels[0];
  const activeChannelKey = activeThread ? paneKey("channel", activeThread.id, "default") : "";
  const [draft, setDraft] = useState(() => getChatDraft(activeChannelKey));
  const prevSettingsProviderRef = useRef(settings.llm_provider);

  const [modelsCatalog, setModelsCatalog] = useState<AiModelsCatalog | null>(null);
  const [probingModels, setProbingModels] = useState(false);
  const [modelProbeError, setModelProbeError] = useState("");
  const [knowledgeEntries, setKnowledgeEntries] = useState<SocLearningEntry[]>([]);
  const [knowledgeRefreshNonce, setKnowledgeRefreshNonce] = useState(0);
  const [learningOverrides, setLearningOverrides] = useState<Record<string, LearningProposalCard>>({});

  const [toolConfigsByKey, setToolConfigsByKey] = useState<Record<string, ChatToolConfig>>({});
  const [localToolConfigRevision, setLocalToolConfigRevision] = useState(0);
  const [localGroups, setLocalGroups] = useState<ChatGroup[]>(chatGroups);
  const [toolPickerTarget, setToolPickerTarget] = useState<{
    scopeType: "channel" | "queue";
    scopeId: string;
    subId: string;
    title: string;
    config?: ChatToolConfig;
  } | null>(null);
  const [shareModalChannel, setShareModalChannel] = useState<Channel | null>(null);
  const [groupModalOpen, setGroupModalOpen] = useState(false);
  const [groupModalChannel, setGroupModalChannel] = useState<Channel | null>(null);
  const [huntNotifyOpen, setHuntNotifyOpen] = useState(false);
  const [huntSfOpen, setHuntSfOpen] = useState(false);
  const [huntExportOpen, setHuntExportOpen] = useState(false);

  const tiling = useChatTiling(
    channels,
    activeThreadId,
    onSelectThread,
    pendingTileTarget,
    onConsumePendingTile,
  );

  const totalGridSlotsRef = useRef(1);

  const pointerDrag = useChatPointerDrag({
    onDropOnGroup: async (item, groupId) => {
      if (item.kind !== "chat" || item.scopeType !== "channel") return;
      const targetGroupId = groupId === "__ungrouped__" ? null : groupId;
      await soclensApi.assignChannelGroup(item.scopeId, targetGroupId);
      await onBootstrapRefresh?.();
    },
    onDropOnEmptySlot: (item, slotIndex) => {
      if (item.kind === "tile") {
        tiling.moveTileToSlot(item.paneId, slotIndex, totalGridSlotsRef.current);
      } else if (item.kind === "chat") {
        tiling.dropChatIntoEmptySlot(
          {
            scopeType: item.scopeType,
            scopeId: item.scopeId,
            subId: item.subId,
            titleOverride: item.title,
          },
          slotIndex,
          totalGridSlotsRef.current,
        );
      }
    },
    onDropOnTile: (item, paneId, zone) => {
      if (item.kind !== "chat") return;
      const resolvedTarget =
        paneId === "__single__" ? tiling.tiledPanes[0]?.paneId ?? null : paneId;
      tiling.dropChatIntoTile(
        {
          scopeType: item.scopeType,
          scopeId: item.scopeId,
          subId: item.subId,
          titleOverride: item.title,
        },
        resolvedTarget,
        zone,
      );
    },
    onSwapTiles: (sourcePaneId, targetPaneId) => {
      tiling.swapTilePanes(sourcePaneId, targetPaneId, totalGridSlotsRef.current);
    },
  });

  const focusedPane = useMemo(
    () =>
      tiling.tiledPanes.find((p) => p.paneId === tiling.activePaneId) ??
      tiling.tiledPanes[0] ??
      null,
    [tiling.tiledPanes, tiling.activePaneId],
  );

  const focusedQueueContext = useMemo<FocusedQueueContext | null>(() => {
    if (!focusedPane || focusedPane.scopeType !== "queue" || !focusedPane.scopeId) return null;
    return {
      alertId: focusedPane.scopeId,
      threadId: focusedPane.subId || "default",
      title: focusedPane.titleOverride || `Queue: ${focusedPane.scopeId}`,
    };
  }, [focusedPane]);

  useEffect(() => {
    onFocusedQueueContextChange?.(focusedQueueContext);
  }, [focusedQueueContext, onFocusedQueueContextChange]);

  useEffect(() => () => onFocusedQueueContextChange?.(null), [onFocusedQueueContextChange]);

  useEffect(() => {
    setLocalGroups(chatGroups);
  }, [chatGroups]);

  useEffect(() => {
    function onResize() {
      setViewportWidth(window.innerWidth);
    }
    window.addEventListener("resize", onResize);
    return () => window.removeEventListener("resize", onResize);
  }, []);

  useEffect(() => {
    function onKeyDown(e: KeyboardEvent) {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "b") {
        e.preventDefault();
        setSidebarOpen((prev) => !prev);
      }
    }
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, []);

  useEffect(() => {
    if (settings.llm_provider && settings.llm_provider !== prevSettingsProviderRef.current) {
      prevSettingsProviderRef.current = settings.llm_provider;
      if (!savedChatRef.current.provider) setProvider(settings.llm_provider);
    }
  }, [settings.llm_provider]);

  const personaRestoredRef = useRef(false);
  useEffect(() => {
    if (personaRestoredRef.current) return;
    if (!activePersona && savedChatRef.current.activePersonaId && personas.length > 0) {
      const found = personas.find((p) => p.id === savedChatRef.current.activePersonaId);
      if (found) setActivePersona(found);
      personaRestoredRef.current = true;
    }
  }, [personas, activePersona]);

  useEffect(() => {
    setDraft(getChatDraft(activeChannelKey));
  }, [activeChannelKey]);

  const chatSetupMountedRef = useRef(false);
  useEffect(() => {
    if (!chatSetupMountedRef.current) {
      chatSetupMountedRef.current = true;
      return;
    }
    saveWorkspaceUiStatePatch("chat", {
      sidebarOpen,
      sidebarWidth,
      scope,
      lookback,
      stepsExpanded,
      provider,
      model,
      reasoningEffort,
      activePersonaId: activePersona?.id ?? null,
    });
  }, [sidebarOpen, sidebarWidth, scope, lookback, stepsExpanded, provider, model, reasoningEffort, activePersona?.id]);

  useEffect(() => {
    updateEphemeralUiState({ chatSearch: search });
  }, [search]);

  useEffect(() => {
    let cancelled = false;
    setModelProbeError("");
    void soclensApi
      .listAiModels(undefined, settings.llm_base_url || undefined, false)
      .then((cat) => {
        if (cancelled || !cat) return;
        setModelsCatalog(cat);
        if (!settings.llm_provider && cat.default_provider) {
          setProvider(cat.default_provider);
        }
      })
      .catch((err) => {
        if (!cancelled) setModelProbeError(String(err));
      });

    return () => {
      cancelled = true;
    };
  }, [settings.llm_provider, settings.llm_base_url]);

  useEffect(() => {
    let cancelled = false;
    void soclensApi
      .listKnowledge(undefined, undefined)
      .then((list) => {
        if (!cancelled && Array.isArray(list)) {
          setKnowledgeEntries(list);
        }
      })
      .catch(() => {});

    return () => {
      cancelled = true;
    };
  }, [pendingKnowledgeCount, syncRevision, knowledgeRefreshNonce]);

  const activeToolConfig =
    toolConfigsByKey[activeChannelKey] ?? activeThread?.tool_config ?? DEFAULT_CHAT_TOOL_CONFIG;

  async function handleRefreshModels() {
    setProbingModels(true);
    setModelProbeError("");
    try {
      const cat = await soclensApi.listAiModels(
        provider || undefined,
        settings.llm_base_url || undefined,
        true,
      );
      if (cat && typeof cat === "object") {
        setModelsCatalog(cat);
        const info = cat.providers?.find(
          (p) => p.provider.toLowerCase() === provider.toLowerCase(),
        );
        if (info && !info.ok && info.error) {
          setModelProbeError(info.error);
        }
      }
    } catch (err) {
      setModelProbeError(String(err));
    } finally {
      setProbingModels(false);
    }
  }

  const { activeKnowledgeCount, tenantSummaries, mappedPct } = useMemo(() => {
    let approved = 0;
    let mapped = 0;
    const byTenant = new Map<string, number>();
    for (const dt of discoveredTenants) {
      const tid = (dt.tenant_id || "").trim();
      if (tid && tid.toLowerCase() !== "global" && !byTenant.has(tid)) {
        byTenant.set(tid, 0);
      }
    }
    for (const entry of knowledgeEntries) {
      if (entry.status === "approved") approved += 1;
      const tid = (entry.tenant_id || "").trim();
      if (tid && tid.toLowerCase() !== "global") {
        mapped += 1;
        byTenant.set(tid, (byTenant.get(tid) ?? 0) + 1);
      } else if (entry.tenant_scope === "global") {
        mapped += 1;
      }
    }
    const summaries: TenantKnowledgeSummary[] = Array.from(byTenant.entries())
      .map(([tenantId, count]) => ({ tenantId, count }))
      .sort((a, b) => b.count - a.count || a.tenantId.localeCompare(b.tenantId));
    const pct = knowledgeEntries.length > 0 ? Math.round((mapped / knowledgeEntries.length) * 100) : 100;
    return {
      activeKnowledgeCount: approved,
      tenantSummaries: summaries,
      mappedPct: pct,
    };
  }, [knowledgeEntries, discoveredTenants]);

  const activeThreadRun = activeRuns.find(
    (r) => r.scope_type === "channel" && r.scope_id === (activeThread?.id ?? activeThreadId),
  );
  const latestStreamRunId =
    activeThreadRun?.run_id ??
    liveStates.find((s) => s.kind === "stream" && s.run_id)?.run_id ??
    undefined;

  function buildSendOptions(cfg: ChatToolConfig = activeToolConfig): ChatSendOptions {
    const resolvedModel =
      !model || model === AUTO_SENTINEL || model === "default" ? undefined : model;
    return {
      providerOverride: provider || undefined,
      modelOverride: resolvedModel,
      reasoningEffort:
        !reasoningEffort ||
        reasoningEffort === AUTO_SENTINEL ||
        reasoningEffort === "auto" ||
        reasoningEffort === "default"
          ? undefined
          : reasoningEffort,
      enableTools: cfg.tools_enabled,
      personaPrompt: activePersona?.system_prompt || undefined,
      toolConfig: cfg,
    };
  }

  function handleSendPrompt(rawPrompt: string) {
    const trimmed = rawPrompt.trim();
    if (!trimmed) return;
    const finalPrompt =
      lookback !== "-7d" && !trimmed.startsWith("/")
        ? `[Sweep Window: ${lookback}] ${trimmed}`
        : trimmed;
    const opts = buildSendOptions();
    if (onSendScopedMessage && activeThread?.id) {
      void onSendScopedMessage("channel", activeThread.id, "default", finalPrompt, opts);
    } else {
      void onSendMessage(finalPrompt, opts);
    }
  }

  async function handleCreateNewForSlot(paneId: string) {
    const created = await onNewThread();
    if (created && typeof created === "object" && "id" in created && created.id) {
      tiling.replaceTileChat(paneId, "channel", created.id, "default");
    }
  }

  async function handleToggleGroupCollapse(group: ChatGroup) {
    const nextCollapsed = !group.is_collapsed;
    setLocalGroups((prev) =>
      prev.map((g) => (g.id === group.id ? { ...g, is_collapsed: nextCollapsed } : g)),
    );
    try {
      await soclensApi.updateChatGroup(group.id, { isCollapsed: nextCollapsed });
      await onBootstrapRefresh?.();
    } catch {
      // keep optimistic toggle in mocked environments
    }
  }

  async function handleRenameChannel(channelId: string, name: string) {
    await soclensApi.renameChannel(channelId, name);
    await onBootstrapRefresh?.();
  }

  async function handleClearChannel(channelId: string) {
    if (onClearThread) {
      await onClearThread(channelId);
    } else {
      await soclensApi.clearChannelMessages(channelId);
      await onBootstrapRefresh?.();
    }
  }

  async function handleDeleteChannel(channelId: string) {
    if (onDeleteThread) {
      await onDeleteThread(channelId);
    } else {
      await soclensApi.deleteChannel(channelId);
      await onBootstrapRefresh?.();
    }
  }

  async function handleDuplicateChannel(channelId: string) {
    if (onDuplicateThread) {
      await onDuplicateThread(channelId);
    } else {
      await soclensApi.duplicateChannel(channelId);
      await onBootstrapRefresh?.();
    }
  }

  async function handlePinChannel(channelId: string, pinned: boolean) {
    if (onPinThread) {
      await onPinThread(channelId, pinned);
    } else {
      await soclensApi.setChannelPinned(channelId, pinned);
      await onBootstrapRefresh?.();
    }
  }

  async function handleExportChannelMarkdown(ch: Channel) {
    try {
      const msgs = await soclensApi.getChatMessages("channel", ch.id, "default");
      const md = formatMessagesMarkdown(ch.name, Array.isArray(msgs) ? msgs : []);
      const safeName = (ch.slug || ch.name || "chat").replace(/[^a-z0-9-_]+/gi, "-").toLowerCase();
      downloadMarkdown(`${safeName}.md`, md);
    } catch {
      // ignore export error
    }
  }

  const isMultiTile = tiling.tiledPanes.length > 1;
  const gridLayout = computeTileGridLayout(tiling.tiledPanes.length, viewportWidth);
  const totalGridSlots = gridLayout.cols * gridLayout.rows;
  totalGridSlotsRef.current = totalGridSlots;
  const { paneSlots, emptySlots } = useMemo(
    () => resolveTileSlotAssignments(tiling.tiledPanes, totalGridSlots),
    [tiling.tiledPanes, totalGridSlots],
  );
  const openTileChannelIds = useMemo(
    () =>
      new Set(
        tiling.tiledPanes
          .filter((p) => p.scopeType === "channel" && p.scopeId)
          .map((p) => p.scopeId),
      ),
    [tiling.tiledPanes],
  );

  useEffect(() => {
    if (!activeThread?.id) return;
    let cancelled = false;
    void soclensApi
      .getChatToolConfig("channel", activeThread.id, "default")
      .then((cfg) => {
        if (!cancelled && cfg && typeof cfg.tools_enabled === "boolean") {
          setToolConfigsByKey((prev) => ({
            ...prev,
            [paneKey("channel", activeThread.id, "default")]: cfg,
          }));
        }
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, [activeThread?.id, toolConfigRevision]);

  const tileModel = model === AUTO_SENTINEL || model === "default" ? "" : model;
  const tileEffort =
    reasoningEffort === AUTO_SENTINEL || reasoningEffort === "default" ? "" : reasoningEffort;

  const composerFooterLeft = (
    <div className="flex items-center gap-1.5">
      <ChatModelPopover
        align="left"
        provider={provider}
        model={tileModel}
        reasoningEffort={tileEffort || "auto"}
        catalog={modelsCatalog}
        loading={probingModels}
        onProviderChange={(nextProv) => {
          setProvider(nextProv);
          setModel(AUTO_SENTINEL);
        }}
        onModelChange={(nextModel) => setModel(nextModel || AUTO_SENTINEL)}
        onReasoningEffortChange={(nextEff) =>
          setReasoningEffort(nextEff === "auto" ? AUTO_SENTINEL : nextEff)
        }
        onRefreshModels={() => void handleRefreshModels()}
      />
      {activeThread && (
        <ChatToolsSummaryButton
          config={activeToolConfig}
          catalog={effectiveTools}
          onOpenPicker={() =>
            setToolPickerTarget({
              scopeType: "channel",
              scopeId: activeThread.id,
              subId: "default",
              title: activeThread.name,
              config: activeToolConfig,
            })
          }
        />
      )}
    </div>
  );

  return (
    <div data-testid="free-chat-view" className="relative flex h-full min-h-0 w-full overflow-hidden">
      <HuntSidebar
        open={sidebarOpen}
        width={sidebarWidth}
        isNarrowViewport={isNarrowViewport}
        channels={channels}
        chatGroups={localGroups}
        activeThreadId={activeThread?.id ?? activeThreadId}
        openTileChannelIds={openTileChannelIds}
        scope={scope}
        search={search}
        activeRuns={activeRuns}
        onCloseSidebar={() => setSidebarOpen(false)}
        onResizeWidth={setSidebarWidth}
        onScopeChange={setScope}
        onSearchChange={setSearch}
        onSelectThread={(id) => {
          tiling.sidebarSelectChannel(id);
          if (isNarrowViewport) setSidebarOpen(false);
        }}
        onOpenInNewTile={(id) => {
          tiling.openInNewTile("channel", id, "default");
          if (isNarrowViewport) setSidebarOpen(false);
        }}
        onNewThread={(gid) => void onNewThread(gid)}
        onRenameThread={handleRenameChannel}
        onAutoNameThread={async (id) => {
          await soclensApi.autoNameChat("channel", id, "default", true);
          await onBootstrapRefresh?.();
        }}
        onPinThread={handlePinChannel}
        onMoveChannelToGroup={async (id, gid) => {
          await soclensApi.assignChannelGroup(id, gid);
          await onBootstrapRefresh?.();
        }}
        onOpenShareModal={(ch) => setShareModalChannel(ch)}
        onOpenToolPicker={(ch) =>
          setToolPickerTarget({
            scopeType: "channel",
            scopeId: ch.id,
            subId: "default",
            title: ch.name,
            config: ch.tool_config,
          })
        }
        onDuplicateThread={handleDuplicateChannel}
        onExportMarkdown={handleExportChannelMarkdown}
        onClearThread={handleClearChannel}
        onDeleteThread={handleDeleteChannel}
        onOpenGroupModal={(ch) => {
          setGroupModalChannel(ch);
          setGroupModalOpen(true);
        }}
        onToggleGroupCollapse={(g) => void handleToggleGroupCollapse(g)}
        onRenameGroup={async (gid, name) => {
          await soclensApi.updateChatGroup(gid, { name });
          const list = await soclensApi.listChatGroups().catch(() => null);
          if (Array.isArray(list)) setLocalGroups(list);
          await onBootstrapRefresh?.();
        }}
        onDeleteGroup={async (gid) => {
          await soclensApi.deleteChatGroup(gid);
          const list = await soclensApi.listChatGroups().catch(() => null);
          if (Array.isArray(list)) setLocalGroups(list);
          await onBootstrapRefresh?.();
        }}
        activeDrag={pointerDrag.activeDrag}
        onStartPointerDrag={pointerDrag.startPointerDrag}
      />

      <section
        data-testid={!isMultiTile && tiling.tiledPanes[0]?.scopeType !== "queue" ? "chat-tile-pane" : undefined}
        className="relative flex min-w-0 flex-1 flex-col bg-background"
      >
        <HuntHeaderBar
          testId={!isMultiTile && tiling.tiledPanes[0]?.scopeType !== "queue" ? "tile-header" : undefined}
          activeThread={activeThread}
          focusedQueueContext={focusedQueueContext}
          sidebarOpen={sidebarOpen}
          tiledCount={tiling.tiledPanes.length}
          layoutPreset={tiling.layoutPreset}
          isMaximizedFromGrid={tiling.isMaximizedFromGrid}
          knowledgeOpen={knowledgeOpen}
          pendingKnowledgeCount={pendingKnowledgeCount}
          showThinking={showThinking}
          showTools={showTools}
          showMatchedFindings={showMatchedFindings}
          lookback={lookback}
          stepsExpanded={stepsExpanded}
          latestRunId={latestStreamRunId}
          onToggleSidebar={() => setSidebarOpen((v) => !v)}
          onReturnToQueue={onReturnToQueue}
          onRenameThread={handleRenameChannel}
          onOpenShareModal={() => {
            if (activeThread) setShareModalChannel(activeThread);
          }}
          onToggleKnowledgePopover={() => setKnowledgeOpen((v) => !v)}
          onApplyLayoutPreset={tiling.applyLayoutPreset}
          onAddTilePane={tiling.addTilePane}
          onRestoreFromMaximize={() =>
            tiling.tiledPanes[0] && tiling.toggleMaximizePane(tiling.tiledPanes[0].paneId)
          }
          onToggleVisibility={onToggleVisibility}
          onLookbackChange={setLookback}
          onExpandSteps={() => setStepsExpanded(true)}
          onCollapseSteps={() => setStepsExpanded(false)}
          onInspectRunInLogs={onInspectRunInLogs}
          onOpenView={onOpenView}
          onOpenDispatchNotification={canNotifyFromHunt ? () => setHuntNotifyOpen(true) : undefined}
          onOpenCreateSalesforceCase={canCreateSfFromHunt ? () => setHuntSfOpen(true) : undefined}
          onOpenExportEvidence={() => setHuntExportOpen(true)}
        />

        <KnowledgeContextPopover
          open={knowledgeOpen}
          onClose={() => setKnowledgeOpen(false)}
          activeKnowledgeCount={activeKnowledgeCount}
          pendingKnowledgeCount={pendingKnowledgeCount}
          mappedPct={mappedPct}
          tenantSummaries={tenantSummaries}
          onSelectTenantPill={(tid) =>
            setDraft((prev) =>
              prev.trim()
                ? `${prev.trim()} tenant=${tid}`
                : `Investigate recent activity for tenant=${tid} across ${lookback}`,
            )
          }
          onOpenKnowledge={() => onOpenView("knowledge")}
        />

        {modelProbeError && (
          <div
            role="alert"
            className="flex shrink-0 items-center justify-between gap-2 border-b border-destructive/50 bg-destructive-bg px-3 py-1 text-[0.6875rem] text-destructive-bright"
          >
            <span className="truncate">
              AI model probe ({provider}): {modelProbeError}
            </span>
            <button
              type="button"
              onClick={() => setModelProbeError("")}
              className="rounded px-1.5 py-0.5 text-[0.625rem] hover:bg-destructive/20"
            >
              Dismiss
            </button>
          </div>
        )}

        {isMultiTile ? (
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
            {tiling.tiledPanes.map((pane) => {
              const slotIdx = paneSlots.get(pane.paneId) ?? 0;
              return (
                <ChatTilePane
                  key={pane.paneId}
                  pane={pane}
                  paneCount={tiling.tiledPanes.length}
                  isActive={pane.paneId === tiling.activePaneId}
                  channels={channels}
                  showThinking={showThinking}
                  showTools={showTools}
                  showMatchedFindings={showMatchedFindings}
                  stepsExpanded={stepsExpanded}
                  killSwitchEngaged={killSwitchEngaged}
                  defaultProvider={provider}
                  defaultModel={tileModel}
                  defaultReasoningEffort={tileEffort}
                  personas={personas}
                  chatSkills={chatSkills}
                  activeRuns={activeRuns}
                  availableTools={effectiveTools}
                  syncRevision={syncRevision}
                  toolConfigRevision={toolConfigRevision + localToolConfigRevision}
                  inlineError={chatErrors[paneKey(pane.scopeType, pane.scopeId, pane.subId)] ?? null}
                  onFocus={() => tiling.focusTilePane(pane.paneId)}
                  onClose={() => tiling.closeTilePane(pane.paneId)}
                  onMaximize={() => tiling.toggleMaximizePane(pane.paneId)}
                  onReplaceChat={(st, sid, sub) => tiling.replaceTileChat(pane.paneId, st, sid, sub)}
                  activeDrag={pointerDrag.activeDrag}
                  onStartPointerDrag={pointerDrag.startPointerDrag}
                  gridStyle={slotToGridStyle(slotIdx, gridLayout.cols)}
                  slotIndex={slotIdx}
                  onReturnToQueue={onReturnToQueue}
                  onRenameChannel={handleRenameChannel}
                  onClearChannel={handleClearChannel}
                  onCreateNewForSlot={() => void handleCreateNewForSlot(pane.paneId)}
                  onOpenToolPicker={(st, sid, sub, title, cfg) =>
                    setToolPickerTarget({ scopeType: st, scopeId: sid, subId: sub, title, config: cfg })
                  }
                  onOpenShareModal={(ch) => setShareModalChannel(ch)}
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
                  onLearningProposalResolved={() => setKnowledgeRefreshNonce((v) => v + 1)}
                />
              );
            })}
            {emptySlots.map((slotIdx) => {
              const isHovered = pointerDrag.activeDrag?.hoverEmptySlot === slotIdx;
              const isDragging = Boolean(pointerDrag.activeDrag);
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
                      ? "border-cyan-bright bg-cyan-bg ring-2 ring-cyan-bright/60"
                      : isDragging
                        ? "border-accent-brand/50 bg-accent-brand/5"
                        : "border-border/60 bg-deep/40",
                  )}
                >
                  <span className="text-xs font-medium text-muted-foreground">
                    {isHovered
                      ? pointerDrag.activeDrag?.item.kind === "tile"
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
                      onClick={() => tiling.addTilePane(slotIdx, totalGridSlots)}
                      className="h-7 gap-1 text-[0.6875rem]"
                    >
                      <Plus className="h-3 w-3" />
                      Add Tile Here
                    </Button>
                  )}
                </div>
              );
            })}
          </div>
        ) : tiling.tiledPanes[0]?.scopeType === "queue" ? (
          <div className="flex min-h-0 flex-1 p-2">
            <ChatTilePane
              pane={tiling.tiledPanes[0]}
              paneCount={1}
              isActive
              channels={channels}
              showThinking={showThinking}
              showTools={showTools}
              showMatchedFindings={showMatchedFindings}
              stepsExpanded={stepsExpanded}
              killSwitchEngaged={killSwitchEngaged}
              defaultProvider={provider}
              defaultModel={tileModel}
              defaultReasoningEffort={tileEffort}
              personas={personas}
              chatSkills={chatSkills}
              activeRuns={activeRuns}
              availableTools={effectiveTools}
              syncRevision={syncRevision}
              toolConfigRevision={toolConfigRevision + localToolConfigRevision}
              inlineError={
                chatErrors[
                  paneKey(
                    tiling.tiledPanes[0].scopeType,
                    tiling.tiledPanes[0].scopeId,
                    tiling.tiledPanes[0].subId,
                  )
                ] ?? null
              }
              onFocus={() => {}}
              onClose={() => tiling.closeTilePane(tiling.tiledPanes[0].paneId)}
              onMaximize={() => tiling.toggleMaximizePane(tiling.tiledPanes[0].paneId)}
              onReplaceChat={(st, sid, sub) =>
                tiling.replaceTileChat(tiling.tiledPanes[0].paneId, st, sid, sub)
              }
              activeDrag={pointerDrag.activeDrag}
              onStartPointerDrag={pointerDrag.startPointerDrag}
              onReturnToQueue={onReturnToQueue}
              onRenameChannel={handleRenameChannel}
              onClearChannel={handleClearChannel}
              onCreateNewForSlot={() => void handleCreateNewForSlot(tiling.tiledPanes[0].paneId)}
              onOpenToolPicker={(st, sid, sub, title, cfg) =>
                setToolPickerTarget({ scopeType: st, scopeId: sid, subId: sub, title, config: cfg })
              }
              onOpenShareModal={(ch) => setShareModalChannel(ch)}
              onSendScopedMessage={async (st, sid, sub, prompt, opts) => {
                if (onSendScopedMessage) await onSendScopedMessage(st, sid, sub, prompt, opts);
                else await onSendMessage(prompt, opts);
              }}
              onScopedTyping={(st, sid, sub, active) => {
                if (onScopedTyping) onScopedTyping(st, sid, sub, active);
                else onTyping(active);
              }}
              onStopRun={onStopRun}
              onLearningProposalResolved={() => setKnowledgeRefreshNonce((v) => v + 1)}
            />
          </div>
        ) : (
          <div
            data-drop-tile-pane-id={tiling.tiledPanes[0]?.paneId ?? "__single__"}
            className="relative flex min-h-0 w-full flex-1 flex-col overflow-hidden"
          >
            <TileDropOverlay
              visible={Boolean(
                pointerDrag.activeDrag?.item.kind === "chat" &&
                  pointerDrag.activeDrag.hoverTilePaneId ===
                    (tiling.tiledPanes[0]?.paneId ?? "__single__") &&
                  pointerDrag.activeDrag.hoverTileZone,
              )}
              activeZone={
                pointerDrag.activeDrag?.hoverTilePaneId ===
                (tiling.tiledPanes[0]?.paneId ?? "__single__")
                  ? pointerDrag.activeDrag.hoverTileZone ?? null
                  : null
              }
            />

            <ChatTimeline
              testId="tile-timeline"
              centered
              messages={
                channels.length === 0
                  ? []
                  : messages.map((m) =>
                      learningOverrides[m.id]
                        ? { ...m, learning_proposal: learningOverrides[m.id] }
                        : m,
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
              onLearningProposalResolved={(messageId, updated) => {
                setLearningOverrides((prev) => ({ ...prev, [messageId]: updated }));
                setKnowledgeRefreshNonce((v) => v + 1);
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
                setDraft(val);
                setChatDraft(activeChannelKey, val);
              }}
              activeRunId={activeThreadRun?.run_id ?? null}
              onStopRun={onStopRun}
              onSend={handleSendPrompt}
              onTyping={onTyping}
              skills={chatSkills}
              personas={personas}
              activePersona={activePersona}
              onSelectPersona={(p) => {
                setActivePersona(p);
                savedChatRef.current.activePersonaId = p?.id ?? null;
              }}
              onClientSlashAction={async (cmd) => {
                if (cmd === "/clear" && activeThread?.id) {
                  await handleClearChannel(activeThread.id);
                }
              }}
              footerLeft={composerFooterLeft}
            />
          </div>
        )}
      </section>

      <ChatToolPickerModal
        open={Boolean(toolPickerTarget)}
        onOpenChange={(o) => {
          if (!o) setToolPickerTarget(null);
        }}
        scopeType={toolPickerTarget?.scopeType ?? "channel"}
        scopeId={toolPickerTarget?.scopeId ?? ""}
        subId={toolPickerTarget?.subId ?? "default"}
        chatTitle={toolPickerTarget?.title ?? ""}
        initialConfig={toolPickerTarget?.config}
        catalog={effectiveTools}
        onSaved={(saved) => {
          if (!toolPickerTarget) return;
          const k = paneKey(
            toolPickerTarget.scopeType,
            toolPickerTarget.scopeId,
            toolPickerTarget.subId,
          );
          setToolConfigsByKey((prev) => ({ ...prev, [k]: saved }));
          setLocalToolConfigRevision((v) => v + 1);
          void onBootstrapRefresh?.();
        }}
      />

      <ChatShareModal
        open={Boolean(shareModalChannel)}
        onOpenChange={(o) => {
          if (!o) setShareModalChannel(null);
        }}
        channel={shareModalChannel}
        currentAnalystId={currentAnalystId}
        onUpdated={() => void onBootstrapRefresh?.()}
      />

      <ChatGroupModal
        open={groupModalOpen}
        onOpenChange={(o) => {
          setGroupModalOpen(o);
          if (!o) setGroupModalChannel(null);
        }}
        groups={localGroups}
        targetChannel={groupModalChannel}
        onChanged={async () => {
          try {
            const list = await soclensApi.listChatGroups();
            if (Array.isArray(list)) setLocalGroups(list);
          } catch {
            // ignore
          }
          await onBootstrapRefresh?.();
        }}
      />
      <ChatDragGhost activeDrag={pointerDrag.activeDrag} />

      <HuntDispatchModals
        activeThread={activeThread}
        messages={messages}
        currentAnalystId={currentAnalystId}
        killSwitchEngaged={killSwitchEngaged}
        enabledIntegrations={enabledIntegrations}
        configuredSecrets={configuredSecrets}
        settings={settings}
        notifyOpen={huntNotifyOpen}
        onNotifyOpenChange={setHuntNotifyOpen}
        sfOpen={huntSfOpen}
        onSfOpenChange={setHuntSfOpen}
        exportOpen={huntExportOpen}
        onExportOpenChange={setHuntExportOpen}
        onCompleted={() => void onBootstrapRefresh?.()}
      />
    </div>
  );
}
