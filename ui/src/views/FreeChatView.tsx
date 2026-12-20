import { useEffect, useMemo, useRef, useState } from "react";
import { Plus } from "lucide-react";
import { toggleSuiteInToolConfig } from "../components/chat/ChatComposerPlusMenu";
import { ChatModelPopover } from "../components/chat/ChatModelPopover";
import { DEFAULT_CHAT_TOOL_CONFIG } from "../components/chat/ChatToolPickerModal";
import { ChatToolsSummaryButton } from "../components/chat/ChatToolsSummaryButton";
import { ChatComposer, ChatTimeline } from "../components/chat/DualChat";
import { KnowledgeContextPopover } from "../components/chat/KnowledgeContextPopover";
import { SavedCommandsModal } from "../components/chat/SavedCommandsModal";
import { SavedCommandVarsModal } from "../components/chat/SavedCommandVarsModal";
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
import { useFreeChatModelsAndKnowledge } from "../hooks/useFreeChatModelsAndKnowledge";
import { soclensApi } from "../ipc/client";
import { DEFAULT_CHAT_SKILLS } from "../lib/chatSkills";
import {
  getEnabledNotificationPlatforms,
  resolveEnabledIntegrationSet,
} from "../lib/integrationCapabilities";
import {
  DEFAULT_BUILTIN_SAVED_COMMANDS,
  extractTemplateVariables,
  type SavedCommandItem,
  type SaveSavedCommandPayload,
} from "../lib/savedCommandVars";
import { cn } from "../lib/utils";
import {
  WORKSPACE_UI_STATE_STORAGE_KEY,
  getChatDraft,
  getEphemeralUiState,
  loadWorkspaceUiState,
  saveWorkspaceUiStatePatch,
  setChatDraft,
  updateEphemeralUiState,
} from "../lib/workspaceUiState";
import type {
  Channel,
  ChatGroup,
  ChatSendOptions,
  ChatToolConfig,
  DiscoveredTenant,
  FocusedQueueContext,
  FreeChatViewProps,
  LearningProposalCard,
  Persona,
  ToolDefinition,
} from "../types";
import { ChatTilePane } from "./chat/ChatTilePane";
import { FreeChatModals, type ToolPickerTarget } from "./chat/FreeChatModals";
import { downloadMarkdown, formatMessagesMarkdown } from "./chat/freeChatUtils";
import { HuntArtifactDrawer, type HuntArtifact } from "./chat/HuntArtifactDrawer";
import { HuntStartLanding } from "./chat/HuntStartLanding";
import { AUTO_SENTINEL, HuntHeaderBar } from "./chat/HuntHeaderBar";
import { HuntSidebar } from "./chat/HuntSidebar";

const HUNT_STARTER_CHIPS: ReadonlyArray<{ label: string; prompt: string }> = [
  { label: "BEC Drift Sweep", prompt: "Sweep recent sign-in and mailbox rules for BEC drift across the last 24h" },
  { label: "LSASS Dump Hunt", prompt: "/spl Search Endpoint.Processes and Sysmon EventCode 10 for LSASS access" },
  { label: "IOC Triage", prompt: "/lookup 198.51.100.42" },
  { label: "Draft Sigma Rule", prompt: "/sigma Draft PowerShell encoded command detection rule" },
];

const EMPTY_CHAT_GROUPS: ChatGroup[] = [];
const EMPTY_TENANTS: DiscoveredTenant[] = [];

export type FreeChatViewExtendedProps = FreeChatViewProps & {
  hideSidebar?: boolean;
  savedCommands?: SavedCommandItem[];
  onSaveSavedCommand?: (
    payload: SaveSavedCommandPayload,
  ) => Promise<SavedCommandItem | void> | SavedCommandItem | void;
  onDeleteSavedCommand?: (commandId: string) => Promise<void> | void;
  onRecordSavedCommandUse?: (commandId: string) => Promise<void> | void;
  onOpenSavedCommandsModal?: () => void;
  pendingOpenSavedCommands?: boolean;
  onConsumeOpenSavedCommands?: () => void;
  isAdmin?: boolean;
  tenantId?: string;
  onTenantIdChange?: (tenantId: string) => void;
  externalPersonaId?: string | null;
};

export function FreeChatView({
  channels,
  chatGroups = EMPTY_CHAT_GROUPS,
  currentAnalystId = "",
  activeThreadId,
  messages,
  liveStates,
  showThinking,
  showTools,
  showMatchedFindings,
  killSwitchEngaged,
  pendingKnowledgeCount,
  discoveredTenants = EMPTY_TENANTS,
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
  hideSidebar = false,
  savedCommands: savedCommandsProp,
  onSaveSavedCommand,
  onDeleteSavedCommand,
  onRecordSavedCommandUse,
  onOpenSavedCommandsModal: _onOpenSavedCommandsModal,
  pendingOpenSavedCommands = false,
  onConsumeOpenSavedCommands,
  isAdmin = false,
  tenantId: _tenantIdProp,
  onTenantIdChange: _onTenantIdChange,
  externalPersonaId,
}: FreeChatViewExtendedProps) {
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
  const [lookback, setLookback] = useState(() => {
    try {
      const raw = typeof window !== "undefined" ? window.localStorage.getItem(WORKSPACE_UI_STATE_STORAGE_KEY) : null;
      return raw && raw.includes('"lookback"') ? savedChatRef.current.lookback : "-24h";
    } catch {
      return "-24h";
    }
  });
  const [composerCompact, setComposerCompact] = useState(true);
  const [stepsExpanded, setStepsExpanded] = useState(() => savedChatRef.current.stepsExpanded);

  const [provider, setProvider] = useState(() => savedChatRef.current.provider || settings.llm_provider || "ollama");
  const [model, setModel] = useState(() => savedChatRef.current.model || AUTO_SENTINEL);
  const [reasoningEffort, setReasoningEffort] = useState(() => savedChatRef.current.reasoningEffort || AUTO_SENTINEL);
  const [activePersona, setActivePersona] = useState<Persona | null>(
    () => (savedChatRef.current.activePersonaId ? personas.find((p) => p.id === savedChatRef.current.activePersonaId) ?? null : null),
  );
  const personaRestoredRef = useRef(Boolean(savedChatRef.current.activePersonaId && personas.some((p) => p.id === savedChatRef.current.activePersonaId)));
  const tileModel = model === AUTO_SENTINEL ? "" : model;
  const tileEffort = reasoningEffort === AUTO_SENTINEL ? "" : reasoningEffort;
  const activeThread = channels.find((c) => c.id === activeThreadId) ?? channels[0];
  const activeChannelKey = activeThread ? paneKey("channel", activeThread.id, "default") : "";
  const [draft, setDraft] = useState(() => getChatDraft(activeChannelKey));
  const prevSettingsProviderRef = useRef(settings.llm_provider);

  const [learningOverrides, setLearningOverrides] = useState<Record<string, LearningProposalCard>>({});
  const [localGroups, setLocalGroups] = useState<ChatGroup[]>(chatGroups);
  const [toolPickerTarget, setToolPickerTarget] = useState<ToolPickerTarget | null>(null);
  const [shareModalChannel, setShareModalChannel] = useState<Channel | null>(null);
  const [groupModalOpen, setGroupModalOpen] = useState(false);
  const [groupModalChannel, setGroupModalChannel] = useState<Channel | null>(null);
  const [huntNotifyOpen, setHuntNotifyOpen] = useState(false);
  const [huntSfOpen, setHuntSfOpen] = useState(false);
  const [huntExportOpen, setHuntExportOpen] = useState(false);
  const [dismissedProbeError, setDismissedProbeError] = useState("");
  const [localSavedCommands, setLocalSavedCommands] = useState<SavedCommandItem[]>(
    () => savedCommandsProp ?? DEFAULT_BUILTIN_SAVED_COMMANDS,
  );
  const [savedCommandsModalOpen, setSavedCommandsModalOpen] = useState(false);
  const [savedCommandsEditTarget, setSavedCommandsEditTarget] = useState<SavedCommandItem | null>(null);
  const [savedCommandsCreateMode, setSavedCommandsCreateMode] = useState(false);
  const [varsModalCommand, setVarsModalCommand] = useState<SavedCommandItem | null>(null);
  const [artifactDrawer, setArtifactDrawer] = useState<HuntArtifact | null>(null);

  const effectiveSavedCommands = savedCommandsProp ?? localSavedCommands;
  const autoResumedRef = useRef(false);
  useEffect(() => {
    if (autoResumedRef.current) return;
    autoResumedRef.current = true;
    if (activeThreadId && channels.some((c) => c.id === activeThreadId)) return;
    if (channels.length > 0) {
      const savedId = loadWorkspaceUiState().shell.activeChannelId;
      const savedMatch = savedId ? channels.find((c) => c.id === savedId) : undefined;
      const latest = [...channels].sort(
        (a, b) =>
          (Date.parse(b.updated_at ?? b.created_at ?? "") || 0) -
          (Date.parse(a.updated_at ?? a.created_at ?? "") || 0),
      )[0];
      const target = savedMatch ?? latest;
      if (target) onSelectThread(target.id);
    } else {
      void onNewThread();
    }
  }, [channels, activeThreadId, onSelectThread, onNewThread]);

  const {
    effectiveTools,
    modelsCatalog,
    probingModels,
    modelProbeError,
    handleRefreshModels,
    activeKnowledgeCount,
    tenantSummaries,
    mappedPct,
    setKnowledgeRefreshNonce,
    toolConfigsByKey,
    setToolConfigsByKey,
    localToolConfigRevision,
    setLocalToolConfigRevision,
  } = useFreeChatModelsAndKnowledge({
    availableToolsProp,
    llmProvider: settings.llm_provider,
    llmBaseUrl: settings.llm_base_url,
    provider,
    setProvider,
    activeThreadId: activeThread?.id,
    activeChannelKey,
    discoveredTenants,
    pendingKnowledgeCount,
    syncRevision,
    toolConfigRevision,
  });

  useEffect(() => {
    setDismissedProbeError("");
  }, [modelProbeError]);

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
      await soclensApi.assignChannelGroup(item.scopeId, groupId === "__ungrouped__" ? null : groupId);
      await onBootstrapRefresh?.();
    },
    onDropOnEmptySlot: (item, slotIndex) => {
      if (item.kind === "tile") {
        tiling.moveTileToSlot(item.paneId, slotIndex, totalGridSlotsRef.current);
      } else if (item.kind === "chat") {
        tiling.dropChatIntoEmptySlot(
          { scopeType: item.scopeType, scopeId: item.scopeId, subId: item.subId, titleOverride: item.title },
          slotIndex,
          totalGridSlotsRef.current,
        );
      }
    },
    onDropOnTile: (item, paneId, zone) => {
      if (item.kind !== "chat") return;
      const resolvedTarget = paneId === "__single__" ? tiling.tiledPanes[0]?.paneId ?? null : paneId;
      tiling.dropChatIntoTile(
        { scopeType: item.scopeType, scopeId: item.scopeId, subId: item.subId, titleOverride: item.title },
        resolvedTarget,
        zone,
      );
    },
    onSwapTiles: (sourcePaneId, targetPaneId) => {
      tiling.swapTilePanes(sourcePaneId, targetPaneId, totalGridSlotsRef.current);
    },
  });

  const focusedPane = useMemo(
    () => tiling.tiledPanes.find((p) => p.paneId === tiling.activePaneId) ?? tiling.tiledPanes[0] ?? null,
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

  useEffect(() => { onFocusedQueueContextChange?.(focusedQueueContext); }, [focusedQueueContext, onFocusedQueueContextChange]);
  useEffect(() => () => onFocusedQueueContextChange?.(null), [onFocusedQueueContextChange]);
  useEffect(() => { setLocalGroups((prev) => (prev === chatGroups || (prev.length === 0 && chatGroups.length === 0) ? prev : chatGroups)); }, [chatGroups]);
  useEffect(() => {
    const onResize = () => setViewportWidth(window.innerWidth);
    window.addEventListener("resize", onResize);
    return () => window.removeEventListener("resize", onResize);
  }, []);
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "b") {
        e.preventDefault();
        setSidebarOpen((prev) => !prev);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, []);
  useEffect(() => {
    if (settings.llm_provider && settings.llm_provider !== prevSettingsProviderRef.current) {
      prevSettingsProviderRef.current = settings.llm_provider;
      if (!savedChatRef.current.provider) setProvider(settings.llm_provider);
    }
  }, [settings.llm_provider]);
  useEffect(() => {
    if (personaRestoredRef.current) return;
    if (!activePersona && savedChatRef.current.activePersonaId && personas.length > 0) {
      const found = personas.find((p) => p.id === savedChatRef.current.activePersonaId);
      if (found) setActivePersona(found);
      personaRestoredRef.current = true;
    }
  }, [personas, activePersona]);
  useEffect(() => {
    if (!externalPersonaId) return;
    const found = personas.find((p) => p.id === externalPersonaId);
    if (found) setActivePersona(found);
  }, [externalPersonaId, personas]);
  useEffect(() => {
    if (!pendingOpenSavedCommands) return;
    setSavedCommandsCreateMode(false);
    setSavedCommandsEditTarget(null);
    setSavedCommandsModalOpen(true);
    onConsumeOpenSavedCommands?.();
  }, [pendingOpenSavedCommands, onConsumeOpenSavedCommands]);
  useEffect(() => { setDraft(getChatDraft(activeChannelKey)); }, [activeChannelKey]);
  useEffect(() => { setArtifactDrawer(null); }, [activeChannelKey]);

  const chatSetupMountedRef = useRef(false);
  useEffect(() => {
    if (!chatSetupMountedRef.current) {
      chatSetupMountedRef.current = true;
      return;
    }
    saveWorkspaceUiStatePatch("chat", {
      sidebarOpen, sidebarWidth, scope, lookback, stepsExpanded,
      provider, model, reasoningEffort, activePersonaId: activePersona?.id ?? null,
    });
  }, [sidebarOpen, sidebarWidth, scope, lookback, stepsExpanded, provider, model, reasoningEffort, activePersona?.id]);

  useEffect(() => { updateEphemeralUiState({ chatSearch: search }); }, [search]);

  const activeToolConfig =
    toolConfigsByKey[activeChannelKey] ?? activeThread?.tool_config ?? DEFAULT_CHAT_TOOL_CONFIG;
  const activeThreadRun = activeRuns.find(
    (r) => r.scope_type === "channel" && r.scope_id === (activeThread?.id ?? activeThreadId),
  );
  const latestStreamRunId =
    activeThreadRun?.run_id ??
    liveStates.find((s) => (s.kind === "stream" || s.kind === "ai_stream") && s.run_id)?.run_id ??
    undefined;

  function buildSendOptions(cfg: ChatToolConfig = activeToolConfig): ChatSendOptions {
    const resolvedModel =
      !model || model === AUTO_SENTINEL || model === "default" ? undefined : model;
    return {
      providerOverride: provider || undefined,
      modelOverride: resolvedModel,
      reasoningEffort: reasoningEffort === AUTO_SENTINEL || reasoningEffort === "auto" ? undefined : reasoningEffort,
      enableTools: cfg.tools_enabled,
      personaPrompt: activePersona?.system_prompt || undefined,
      toolConfig: cfg,
    };
  }

  async function handleToggleSuite(
    _suiteId: string,
    suiteTools: ToolDefinition[],
    enabled: boolean,
  ) {
    if (!activeThread?.id || !activeChannelKey) return;
    const prevCfg = activeToolConfig;
    const nextCfg = toggleSuiteInToolConfig(prevCfg, suiteTools, enabled);
    setToolConfigsByKey((prev) => ({ ...prev, [activeChannelKey]: nextCfg }));
    try {
      const saved = await soclensApi.setChatToolConfig("channel", activeThread.id, "default", nextCfg);
      const resolved = saved && typeof saved.tools_enabled === "boolean" ? saved : nextCfg;
      setToolConfigsByKey((prev) => ({ ...prev, [activeChannelKey]: resolved }));
      setLocalToolConfigRevision((v) => v + 1);
    } catch {
      setToolConfigsByKey((prev) => ({ ...prev, [activeChannelKey]: prevCfg }));
    }
  }

  function applySavedCommandDefaults(cmd: SavedCommandItem) {
    if (cmd.default_lookback) setLookback(cmd.default_lookback);
    if (cmd.default_persona_id) {
      const found = personas.find((p) => p.id === cmd.default_persona_id);
      if (found) setActivePersona(found);
    }
  }

  function handleSelectSavedCommand(cmd: SavedCommandItem) {
    applySavedCommandDefaults(cmd);
    if (extractTemplateVariables(cmd.prompt_template).length > 0) { setVarsModalCommand(cmd); return; }
    setDraft(cmd.prompt_template);
    if (activeChannelKey) setChatDraft(activeChannelKey, cmd.prompt_template);
    void onRecordSavedCommandUse?.(cmd.id);
  }
  async function handleSaveCommandPayload(payload: SaveSavedCommandPayload) {
    if (onSaveSavedCommand) { await onSaveSavedCommand(payload); return; }
    const now = new Date().toISOString();
    setLocalSavedCommands((prev) => {
      if (payload.id) {
        return prev.map((c) => (c.id === payload.id ? { ...c, title: payload.title, description: payload.description ?? c.description, prompt_template: payload.prompt_template, category: payload.category, scope: payload.scope, default_persona_id: payload.default_persona_id ?? null, default_lookback: payload.default_lookback ?? null, updated_at: now } : c));
      }
      return [{ id: `cmd_${Date.now()}`, workspace_id: "default", title: payload.title, description: payload.description ?? "", prompt_template: payload.prompt_template, category: payload.category, scope: payload.scope, owner: currentAnalystId || "analyst", default_persona_id: payload.default_persona_id ?? null, default_lookback: payload.default_lookback ?? null, is_builtin: false, use_count: 0, sort_order: prev.length + 1, created_at: now, updated_at: now }, ...prev];
    });
  }
  async function handleDeleteCommandById(commandId: string) {
    if (onDeleteSavedCommand) { await onDeleteSavedCommand(commandId); return; }
    setLocalSavedCommands((prev) => prev.filter((c) => c.id !== commandId));
  }

  function openSavedCommandsManager(opts?: { create?: boolean; edit?: SavedCommandItem | null }) {
    setSavedCommandsCreateMode(Boolean(opts?.create));
    setSavedCommandsEditTarget(opts?.edit ?? null);
    setSavedCommandsModalOpen(true);
  }

  function handleSendPrompt(rawPrompt: string) {
    const trimmed = rawPrompt.trim();
    if (!trimmed) return;
    const finalPrompt = lookback !== "-7d" && !trimmed.startsWith("/") ? `[Sweep Window: ${lookback}] ${trimmed}` : trimmed;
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
    setLocalGroups((prev) => prev.map((g) => (g.id === group.id ? { ...g, is_collapsed: nextCollapsed } : g)));
    try {
      await soclensApi.updateChatGroup(group.id, { isCollapsed: nextCollapsed });
      await onBootstrapRefresh?.();
    } catch { /* keep optimistic toggle */ }
  }

  async function handleRenameChannel(channelId: string, name: string) {
    await soclensApi.renameChannel(channelId, name);
    await onBootstrapRefresh?.();
  }
  async function handleClearChannel(channelId: string) {
    await onClearThread?.(channelId);
  }
  async function handleDeleteChannel(channelId: string) {
    await onDeleteThread?.(channelId);
  }
  async function handleDuplicateChannel(channelId: string) {
    await onDuplicateThread?.(channelId);
  }
  async function handlePinChannel(channelId: string, pinned: boolean) {
    await onPinThread?.(channelId, pinned);
  }
  async function handleExportChannelMarkdown(ch: Channel) {
    try {
      const msgs = await soclensApi.getChatMessages("channel", ch.id, "default");
      const md = formatMessagesMarkdown(ch.name, Array.isArray(msgs) ? msgs : []);
      const safeName = (ch.slug || ch.name || "chat").replace(/[^a-z0-9-_]+/gi, "-").toLowerCase();
      downloadMarkdown(`${safeName}.md`, md);
    } catch { /* ignore */ }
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
    () => new Set(tiling.tiledPanes.filter((p) => p.scopeType === "channel" && p.scopeId).map((p) => p.scopeId)),
    [tiling.tiledPanes],
  );

  const composerFooterLeft = (
    <div className="flex items-center gap-1.5">
      <ChatModelPopover
        align="left"
        provider={provider}
        model={tileModel}
        reasoningEffort={tileEffort || "auto"}
        catalog={modelsCatalog}
        loading={probingModels}
        onProviderChange={(nextProv) => { setProvider(nextProv); setModel(AUTO_SENTINEL); }}
        onModelChange={(nextModel) => setModel(nextModel || AUTO_SENTINEL)}
        onReasoningEffortChange={(nextEff) => setReasoningEffort(nextEff === "auto" ? AUTO_SENTINEL : nextEff)}
        onRefreshModels={() => void handleRefreshModels()}
      />
      {activeThread && (
        <ChatToolsSummaryButton
          config={activeToolConfig}
          catalog={effectiveTools}
          onOpenPicker={() =>
            setToolPickerTarget({
              scopeType: "channel", scopeId: activeThread.id, subId: "default",
              title: activeThread.name, config: activeToolConfig,
            })
          }
        />
      )}
    </div>
  );

  const visibleProbeError = modelProbeError && modelProbeError !== dismissedProbeError ? modelProbeError : "";
  const singleQueuePane = !isMultiTile && tiling.tiledPanes[0]?.scopeType === "queue" ? tiling.tiledPanes[0] : null;
  const singleChannelMode = !isMultiTile && !singleQueuePane;
  const hasActiveChannelStream =
    channels.length > 0 && liveStates.some((s) => s.kind === "stream" && s.status === "running");
  const showEmptyLanding =
    singleChannelMode && (channels.length === 0 || (messages.length === 0 && !hasActiveChannelStream));

  const singleComposer = (
    <ChatComposer
      testId="tile-composer"
      centered
      compact={composerCompact}
      variant={composerCompact ? "pill" : "standard"}
      placeholder={
        composerCompact
          ? "Ask SOCLens to hunt across Splunk, SentinelOne, or OSINT..."
          : channels.length === 0
            ? "Start a new Hunt — type a question, / for SOC skills, or @ to call a persona..."
            : "Message Hunt — type / for SOC skills, @ for personas... (Enter to send)"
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
      onSelectPersona={setActivePersona}
      onClientSlashAction={async (cmd) => {
        if (cmd === "/clear" && activeThread?.id) await handleClearChannel(activeThread.id);
      }}
      footerLeft={composerFooterLeft}
      scopeMode="hunt"
      lookback={lookback}
      onChangeLookback={setLookback}
      toolConfig={activeToolConfig}
      toolCatalog={effectiveTools}
      onToggleSuite={activeThread ? handleToggleSuite : undefined}
      onOpenAllTools={
        activeThread
          ? () =>
              setToolPickerTarget({
                scopeType: "channel",
                scopeId: activeThread.id,
                subId: "default",
                title: activeThread.name,
                config: activeToolConfig,
              })
          : undefined
      }
      savedCommands={effectiveSavedCommands}
      onSelectSavedCommand={handleSelectSavedCommand}
      onOpenSavedCommandsModal={() => openSavedCommandsManager()}
      showPlusMenu
      showConnectorPill={false}
    />
  );

  return (
    <div data-testid="free-chat-view" className="relative flex h-full min-h-0 w-full overflow-hidden">
      {!hideSidebar && (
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
        onSelectThread={(id) => { tiling.sidebarSelectChannel(id); if (isNarrowViewport) setSidebarOpen(false); }}
        onOpenInNewTile={(id) => { tiling.openInNewTile("channel", id, "default"); if (isNarrowViewport) setSidebarOpen(false); }}
        onNewThread={(gid) => void onNewThread(gid)}
        onRenameThread={handleRenameChannel}
        onAutoNameThread={async (id) => { await soclensApi.autoNameChat("channel", id, "default", true); await onBootstrapRefresh?.(); }}
        onPinThread={handlePinChannel}
        onMoveChannelToGroup={async (id, gid) => { await soclensApi.assignChannelGroup(id, gid); await onBootstrapRefresh?.(); }}
        onOpenShareModal={(ch) => setShareModalChannel(ch)}
        onOpenToolPicker={(ch) => setToolPickerTarget({ scopeType: "channel", scopeId: ch.id, subId: "default", title: ch.name, config: ch.tool_config })}
        onDuplicateThread={handleDuplicateChannel}
        onExportMarkdown={handleExportChannelMarkdown}
        onClearThread={handleClearChannel}
        onDeleteThread={handleDeleteChannel}
        onOpenGroupModal={(ch) => { setGroupModalChannel(ch); setGroupModalOpen(true); }}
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
        savedCommands={effectiveSavedCommands}
        onSelectSavedCommand={handleSelectSavedCommand}
        onManageSavedCommands={() => openSavedCommandsManager()}
      />
      )}

      <section
        data-testid={singleChannelMode ? "chat-tile-pane" : undefined}
        className="relative flex min-w-0 flex-1 flex-col bg-transparent"
      >
        <HuntHeaderBar
          testId={singleChannelMode ? "tile-header" : undefined}
          activeThread={activeThread}
          focusedQueueContext={focusedQueueContext}
          sidebarOpen={sidebarOpen}
          hideSidebarToggle={hideSidebar && !isNarrowViewport}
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
          isEmptyLanding={showEmptyLanding}
          composerCompact={composerCompact}
          onToggleComposerCompact={setComposerCompact}
          onToggleSidebar={() => setSidebarOpen((v) => !v)}
          onReturnToQueue={onReturnToQueue}
          onRenameThread={handleRenameChannel}
          onOpenShareModal={() => { if (activeThread) setShareModalChannel(activeThread); }}
          onToggleKnowledgePopover={() => setKnowledgeOpen((v) => !v)}
          onApplyLayoutPreset={tiling.applyLayoutPreset}
          onAddTilePane={tiling.addTilePane}
          onRestoreFromMaximize={() => tiling.tiledPanes[0] && tiling.toggleMaximizePane(tiling.tiledPanes[0].paneId)}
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
                    subId: "default",
                    scopeLabel: activeThread?.name || "Hunt Channel",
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
          activeKnowledgeCount={activeKnowledgeCount}
          pendingKnowledgeCount={pendingKnowledgeCount}
          mappedPct={mappedPct}
          tenantSummaries={tenantSummaries}
          onSelectTenantPill={(tid) =>
            setDraft((prev) =>
              prev.trim() ? `${prev.trim()} tenant=${tid}` : `Investigate recent activity for tenant=${tid} across ${lookback}`,
            )
          }
          onOpenKnowledge={() => onOpenView("knowledge")}
        />

        {visibleProbeError && (
          <div role="alert" className="flex shrink-0 items-center justify-between gap-2 border-b border-destructive/50 bg-destructive-bg px-3 py-1 text-[11px] text-destructive-bright">
            <span className="truncate">AI model probe ({provider}): {visibleProbeError}</span>
            <button type="button" onClick={() => setDismissedProbeError(visibleProbeError)} className="rounded px-1.5 py-0.5 text-[10px] hover:bg-destructive/20">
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
            className={cn("grid min-h-0 w-full flex-1 gap-2 p-2", gridLayout.stackedScroll ? "overflow-y-auto overflow-x-hidden" : "overflow-hidden")}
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
                  onOpenToolPicker={(st, sid, sub, title, cfg) => setToolPickerTarget({ scopeType: st, scopeId: sid, subId: sub, title, config: cfg })}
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
                    isHovered ? "border-cyan-bright bg-cyan-500/15 ring-2 ring-cyan-400/60" : isDragging ? "border-accent-brand/50 bg-accent-brand/5" : "border-border/60 bg-deep/40",
                  )}
                >
                  <span className="text-xs font-medium text-muted-foreground">
                    {isHovered ? (pointerDrag.activeDrag?.item.kind === "tile" ? "Drop here to move tile" : "Drop here to open chat") : isDragging ? "Drop tile or chat here" : "Empty Tile Slot"}
                  </span>
                  {!isDragging && (
                    <Button type="button" size="xs" variant="outline" onClick={() => tiling.addTilePane(slotIdx, totalGridSlots)} className="h-7 gap-1 text-[11px]">
                      <Plus className="h-3 w-3" />
                      Add Tile Here
                    </Button>
                  )}
                </div>
              );
            })}
          </div>
        ) : singleQueuePane ? (
          <div className="flex min-h-0 flex-1 p-2">
            <ChatTilePane
              pane={singleQueuePane}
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
              inlineError={chatErrors[paneKey(singleQueuePane.scopeType, singleQueuePane.scopeId, singleQueuePane.subId)] ?? null}
              onFocus={() => {}}
              onClose={() => tiling.closeTilePane(singleQueuePane.paneId)}
              onMaximize={() => tiling.toggleMaximizePane(singleQueuePane.paneId)}
              onReplaceChat={(st, sid, sub) => tiling.replaceTileChat(singleQueuePane.paneId, st, sid, sub)}
              activeDrag={pointerDrag.activeDrag}
              onStartPointerDrag={pointerDrag.startPointerDrag}
              onReturnToQueue={onReturnToQueue}
              onRenameChannel={handleRenameChannel}
              onClearChannel={handleClearChannel}
              onCreateNewForSlot={() => void handleCreateNewForSlot(singleQueuePane.paneId)}
              onOpenToolPicker={(st, sid, sub, title, cfg) => setToolPickerTarget({ scopeType: st, scopeId: sid, subId: sub, title, config: cfg })}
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
                  pointerDrag.activeDrag.hoverTilePaneId === (tiling.tiledPanes[0]?.paneId ?? "__single__") &&
                  pointerDrag.activeDrag.hoverTileZone,
              )}
              activeZone={
                pointerDrag.activeDrag?.hoverTilePaneId === (tiling.tiledPanes[0]?.paneId ?? "__single__")
                  ? pointerDrag.activeDrag.hoverTileZone ?? null
                  : null
              }
            />
            <div className="flex min-h-0 flex-1 overflow-hidden">
              <div
                className={cn(
                  "flex min-h-0 min-w-0 flex-1 flex-col bg-transparent",
                  showEmptyLanding ? "overflow-y-auto overflow-x-hidden" : "overflow-hidden",
                )}
              >
                {showEmptyLanding ? (
                  <HuntStartLanding
                    inlineError={inlineError}
                    composer={singleComposer}
                    starterChips={HUNT_STARTER_CHIPS}
                    onSelectStarter={(prompt) => {
                      setDraft(prompt);
                      if (activeChannelKey) setChatDraft(activeChannelKey, prompt);
                    }}
                    onOpenAllCommands={() => openSavedCommandsManager()}
                    savedCommands={effectiveSavedCommands}
                  />
                ) : (
                  <>
                    <div className="mx-auto mt-2 flex w-full max-w-[760px] shrink-0 items-center gap-2 rounded-full bg-purple-bg/60 px-3 py-1 text-[0.6875rem] text-cyan-bright ring-1 ring-inset ring-border-rim">
                      <span className="truncate">
                        Tip: Highlight any IOC or Base64 string, or open the Tool Dock below to decode offline without leaving Hunt.
                      </span>
                    </div>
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
                      onStarterPrompt={(prompt) => {
                        setDraft(prompt);
                        if (activeChannelKey) setChatDraft(activeChannelKey, prompt);
                      }}
                      onLearningProposalResolved={(messageId, updated) => {
                        setLearningOverrides((prev) => ({ ...prev, [messageId]: updated }));
                        setKnowledgeRefreshNonce((v) => v + 1);
                      }}
                      onPopOutSigma={(card) => setArtifactDrawer({ kind: "sigma", card })}
                      onPopOutMessage={(m) =>
                        setArtifactDrawer({
                          kind: "markdown",
                          title: activeThread?.name
                            ? `${activeThread.name} — Evidence Brief`
                            : "Evidence Brief",
                          content: m.content,
                          author: m.author,
                          createdAt: m.created_at,
                        })
                      }
                    />
                    {singleComposer}
                  </>
                )}
              </div>
              {!showEmptyLanding && (
                <HuntArtifactDrawer
                  artifact={artifactDrawer}
                  onClose={() => setArtifactDrawer(null)}
                />
              )}
            </div>
          </div>
        )}
      </section>

      <SavedCommandVarsModal
        open={Boolean(varsModalCommand)}
        command={varsModalCommand}
        defaultTenant=""
        onOpenChange={(o) => {
          if (!o) setVarsModalCommand(null);
        }}
        onInsert={(filledPrompt, cmd) => {
          setDraft(filledPrompt);
          if (activeChannelKey) setChatDraft(activeChannelKey, filledPrompt);
          void onRecordSavedCommandUse?.(cmd.id);
        }}
      />

      <SavedCommandsModal
        open={savedCommandsModalOpen}
        onOpenChange={(o) => {
          setSavedCommandsModalOpen(o);
          if (!o) {
            setSavedCommandsEditTarget(null);
            setSavedCommandsCreateMode(false);
          }
        }}
        commands={effectiveSavedCommands}
        currentAnalystId={currentAnalystId}
        isAdmin={isAdmin}
        personas={personas}
        initialEditCommand={savedCommandsEditTarget}
        initialCreateMode={savedCommandsCreateMode}
        onSaveCommand={handleSaveCommandPayload}
        onDeleteCommand={handleDeleteCommandById}
        onUseCommand={handleSelectSavedCommand}
      />

      <FreeChatModals
        toolPickerTarget={toolPickerTarget}
        onCloseToolPicker={() => setToolPickerTarget(null)}
        effectiveTools={effectiveTools}
        onToolConfigSaved={(k, saved) => {
          setToolConfigsByKey((prev) => ({ ...prev, [k]: saved }));
          setLocalToolConfigRevision((v) => v + 1);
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
