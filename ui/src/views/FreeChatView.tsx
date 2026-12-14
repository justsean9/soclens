import { useMemo, useRef, useState } from "react";
import { ChatModelPopover } from "../components/chat/ChatModelPopover";
import { ChatToolsSummaryButton } from "../components/chat/ChatToolsSummaryButton";
import { FreeChatModals } from "../components/chat/FreeChatModals";
import { FreeChatWorkspaceContent } from "../components/chat/FreeChatWorkspaceContent";
import { KnowledgeContextPopover } from "../components/chat/KnowledgeContextPopover";
import { computeTileGridLayout, paneKey, resolveTileSlotAssignments } from "../components/chat/tileLayout";
import { type ToolPickerTarget, useFreeChatData } from "../components/chat/useFreeChatData";
import { useFreeChatWorkspace } from "../components/chat/useFreeChatWorkspace";
import { useAvailableTools } from "../hooks/useAvailableTools";
import { useChatTiling } from "../hooks/useChatTiling";
import { soclensApi } from "../ipc/client";
import { DEFAULT_CHAT_SKILLS } from "../lib/chatSkills";
import { getEnabledNotificationPlatforms, resolveEnabledIntegrationSet } from "../lib/integrationCapabilities";
import { getChatDraft, getEphemeralUiState, loadWorkspaceUiState } from "../lib/workspaceUiState";
import type { Channel, ChatGroup, FreeChatViewProps, LearningProposalCard, Persona } from "../types";
import { AUTO_SENTINEL, HuntHeaderBar } from "./chat/HuntHeaderBar";
import { HuntSidebar } from "./chat/HuntSidebar";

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
  onEscalateToSwarm,
  onInspectRunInLogs,
}: FreeChatViewProps) {
  const fetchedTools = useAvailableTools(false);
  const effectiveTools = availableToolsProp ?? fetchedTools;
  const enabledIntegSet = resolveEnabledIntegrationSet(enabledIntegrations, settings);
  const canNotifyFromHunt =
    enabledIntegrations === undefined || getEnabledNotificationPlatforms(enabledIntegSet).length > 0;
  const canCreateSfFromHunt =
    enabledIntegrations === undefined || enabledIntegSet.has("salesforce");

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

  const [learningOverrides, setLearningOverrides] = useState<Record<string, LearningProposalCard>>({});
  const [localGroups, setLocalGroups] = useState<ChatGroup[]>(chatGroups);
  const [toolPickerTarget, setToolPickerTarget] = useState<ToolPickerTarget | null>(null);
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

  const { viewportWidth, isNarrowViewport, pointerDrag, focusedQueueContext } = useFreeChatWorkspace({
    chatGroups,
    settings,
    personas,
    activeChannelKey,
    savedProvider: savedChatRef.current.provider,
    savedActivePersonaId: savedChatRef.current.activePersonaId,
    sidebarOpen,
    sidebarWidth,
    scope,
    lookback,
    stepsExpanded,
    provider,
    model,
    reasoningEffort,
    activePersona,
    search,
    tiledPanes: tiling.tiledPanes,
    activePaneId: tiling.activePaneId,
    totalGridSlotsRef,
    setLocalGroups,
    setSidebarOpen,
    setProvider,
    setActivePersona,
    setDraft,
    onBootstrapRefresh,
    onFocusedQueueContextChange,
    moveTileToSlot: tiling.moveTileToSlot,
    dropChatIntoEmptySlot: tiling.dropChatIntoEmptySlot,
    dropChatIntoTile: tiling.dropChatIntoTile,
    swapTilePanes: tiling.swapTilePanes,
  });

  const data = useFreeChatData({
    activeThread,
    activeChannelKey,
    settings,
    provider,
    model,
    reasoningEffort,
    lookback,
    activePersona,
    pendingKnowledgeCount,
    syncRevision,
    toolConfigRevision,
    discoveredTenants,
    setProvider,
    setLocalGroups,
    onNewThread,
    onDeleteThread,
    onClearThread,
    onDuplicateThread,
    onPinThread,
    onSendMessage,
    onSendScopedMessage,
    onBootstrapRefresh,
    replaceTileChat: tiling.replaceTileChat,
  });

  const activeThreadRun = activeRuns.find(
    (r) => r.scope_type === "channel" && r.scope_id === (activeThread?.id ?? activeThreadId),
  );
  const latestStreamRunId =
    activeThreadRun?.run_id ??
    liveStates.find((s) => s.kind === "stream" && s.run_id)?.run_id ??
    undefined;

  const isMultiTile = tiling.tiledPanes.length > 1;
  const gridLayout = computeTileGridLayout(tiling.tiledPanes.length, viewportWidth);
  const totalGridSlots = gridLayout.cols * gridLayout.rows;
  totalGridSlotsRef.current = totalGridSlots;
  const { paneSlots, emptySlots } = useMemo(
    () => resolveTileSlotAssignments(tiling.tiledPanes, totalGridSlots),
    [tiling.tiledPanes, totalGridSlots],
  );
  const openTileChannelIds = useMemo(
    () => new Set(tiling.tiledPanes.filter((p) => p.scopeType === "channel" && p.scopeId).map((p) => p.scopeId)),
    [tiling.tiledPanes],
  );

  const composerFooterLeft = (
    <div className="flex items-center gap-1.5">
      <ChatModelPopover
        provider={provider}
        model={model === AUTO_SENTINEL ? "" : model}
        reasoningEffort={reasoningEffort === AUTO_SENTINEL ? "auto" : reasoningEffort}
        catalog={data.modelsCatalog}
        loading={data.probingModels}
        onProviderChange={(nextProv) => { setProvider(nextProv); setModel(AUTO_SENTINEL); }}
        onModelChange={(nextModel) => setModel(nextModel || AUTO_SENTINEL)}
        onReasoningEffortChange={(nextEff) => setReasoningEffort(nextEff === "auto" ? AUTO_SENTINEL : nextEff)}
        onRefreshModels={() => void data.handleRefreshModels()}
      />
      {activeThread && (
        <ChatToolsSummaryButton
          config={data.activeToolConfig}
          catalog={effectiveTools}
          onOpenPicker={() =>
            setToolPickerTarget({
              scopeType: "channel",
              scopeId: activeThread.id,
              subId: "default",
              title: activeThread.name,
              config: data.activeToolConfig,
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
        onRenameThread={data.handleRenameChannel}
        onAutoNameThread={async (id) => { await soclensApi.autoNameChat("channel", id, "default", true); await onBootstrapRefresh?.(); }}
        onPinThread={data.handlePinChannel}
        onMoveChannelToGroup={async (id, gid) => { await soclensApi.assignChannelGroup(id, gid); await onBootstrapRefresh?.(); }}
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
        onDuplicateThread={data.handleDuplicateChannel}
        onExportMarkdown={data.handleExportChannelMarkdown}
        onClearThread={data.handleClearChannel}
        onDeleteThread={data.handleDeleteChannel}
        onOpenGroupModal={(ch) => { setGroupModalChannel(ch); setGroupModalOpen(true); }}
        onToggleGroupCollapse={(g) => void data.handleToggleGroupCollapse(g)}
        onRenameGroup={data.handleRenameGroup}
        onDeleteGroup={data.handleDeleteGroup}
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
          onRenameThread={data.handleRenameChannel}
          onOpenShareModal={() => { if (activeThread) setShareModalChannel(activeThread); }}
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
          onEscalateToSwarm={
            onEscalateToSwarm
              ? () =>
                  onEscalateToSwarm({
                    scopeType: "channel",
                    scopeId: activeThread?.id ?? (activeThreadId || "ch_general_hunt"),
                    scopeLabel: activeThread?.name || "Hunt Channel",
                    tenantId: discoveredTenants?.[0]?.tenant_id ?? "acme-corp",
                  })
              : undefined
          }
          onOpenDispatchNotification={canNotifyFromHunt ? () => setHuntNotifyOpen(true) : undefined}
          onOpenCreateSalesforceCase={canCreateSfFromHunt ? () => setHuntSfOpen(true) : undefined}
          onOpenExportEvidence={() => setHuntExportOpen(true)}
        />

        <KnowledgeContextPopover
          open={knowledgeOpen}
          onClose={() => setKnowledgeOpen(false)}
          activeKnowledgeCount={data.activeKnowledgeCount}
          pendingKnowledgeCount={pendingKnowledgeCount}
          mappedPct={data.mappedPct}
          tenantSummaries={data.tenantSummaries}
          onSelectTenantPill={(tid) =>
            setDraft((prev) =>
              prev.trim()
                ? `${prev.trim()} tenant=${tid}`
                : `Investigate recent activity for tenant=${tid} across ${lookback}`,
            )
          }
          onOpenKnowledge={() => onOpenView("knowledge")}
        />

        {data.modelProbeError && (
          <div
            role="alert"
            className="flex shrink-0 items-center justify-between gap-2 border-b border-destructive/50 bg-destructive-bg px-3 py-1 text-[11px] text-destructive-bright"
          >
            <span className="truncate">AI model probe ({provider}): {data.modelProbeError}</span>
            <button
              type="button"
              onClick={() => data.setModelProbeError("")}
              className="rounded px-1.5 py-0.5 text-[10px] hover:bg-destructive/20"
            >
              Dismiss
            </button>
          </div>
        )}

        <FreeChatWorkspaceContent
          isMultiTile={isMultiTile}
          tiledPanes={tiling.tiledPanes}
          activePaneId={tiling.activePaneId}
          gridLayout={gridLayout}
          totalGridSlots={totalGridSlots}
          paneSlots={paneSlots}
          emptySlots={emptySlots}
          channels={channels}
          activeThread={activeThread}
          activeChannelKey={activeChannelKey}
          messages={messages}
          liveStates={liveStates}
          showThinking={showThinking}
          showTools={showTools}
          showMatchedFindings={showMatchedFindings}
          stepsExpanded={stepsExpanded}
          killSwitchEngaged={killSwitchEngaged}
          provider={provider}
          personas={personas}
          activePersona={activePersona}
          chatSkills={chatSkills}
          activeRuns={activeRuns}
          effectiveTools={effectiveTools}
          syncRevision={syncRevision}
          toolConfigRevision={toolConfigRevision}
          localToolConfigRevision={data.localToolConfigRevision}
          inlineError={inlineError}
          chatErrors={chatErrors}
          draft={draft}
          activeThreadRunId={activeThreadRun?.run_id ?? null}
          learningOverrides={learningOverrides}
          composerFooterLeft={composerFooterLeft}
          activeDrag={pointerDrag.activeDrag}
          onStartPointerDrag={pointerDrag.startPointerDrag}
          onFocusTilePane={tiling.focusTilePane}
          onCloseTilePane={tiling.closeTilePane}
          onToggleMaximizePane={tiling.toggleMaximizePane}
          onReplaceTileChat={tiling.replaceTileChat}
          onAddTilePane={tiling.addTilePane}
          onReturnToQueue={onReturnToQueue}
          onRenameChannel={data.handleRenameChannel}
          onClearChannel={data.handleClearChannel}
          onCreateNewForSlot={(paneId) => void data.handleCreateNewForSlot(paneId)}
          onOpenToolPicker={(st, sid, sub, title, cfg) =>
            setToolPickerTarget({ scopeType: st, scopeId: sid, subId: sub, title, config: cfg })
          }
          onOpenShareModal={(ch) => setShareModalChannel(ch)}
          onSendMessage={onSendMessage}
          onSendScopedMessage={onSendScopedMessage}
          onTyping={onTyping}
          onScopedTyping={onScopedTyping}
          onStopRun={onStopRun}
          onSendPrompt={data.handleSendPrompt}
          onDraftChange={setDraft}
          onSelectPersona={setActivePersona}
          onKnowledgeRefresh={data.bumpKnowledgeRefresh}
          onLearningOverride={(messageId, updated) =>
            setLearningOverrides((prev) => ({ ...prev, [messageId]: updated }))
          }
        />
      </section>

      <FreeChatModals
        toolPickerTarget={toolPickerTarget}
        onCloseToolPicker={() => setToolPickerTarget(null)}
        effectiveTools={effectiveTools}
        onToolConfigSaved={(k, saved) => {
          data.setToolConfigsByKey((prev) => ({ ...prev, [k]: saved }));
          data.bumpToolConfigRevision();
        }}
        shareModalChannel={shareModalChannel}
        onCloseShareModal={() => setShareModalChannel(null)}
        currentAnalystId={currentAnalystId}
        groupModalOpen={groupModalOpen}
        onGroupModalOpenChange={setGroupModalOpen}
        localGroups={localGroups}
        setLocalGroups={setLocalGroups}
        groupModalChannel={groupModalChannel}
        activeDrag={pointerDrag.activeDrag}
        activeThread={activeThread}
        messages={messages}
        killSwitchEngaged={killSwitchEngaged}
        enabledIntegrations={enabledIntegrations}
        configuredSecrets={configuredSecrets}
        settings={settings}
        huntNotifyOpen={huntNotifyOpen}
        onHuntNotifyOpenChange={setHuntNotifyOpen}
        huntSfOpen={huntSfOpen}
        onHuntSfOpenChange={setHuntSfOpen}
        huntExportOpen={huntExportOpen}
        onHuntExportOpenChange={setHuntExportOpen}
        onBootstrapRefresh={onBootstrapRefresh}
      />
    </div>
  );
}
