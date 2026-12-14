import { useEffect, useRef, useState } from "react";
import { AppMainViews } from "./app/AppMainViews";
import { AppBanners, BootstrapFallback } from "./app/BootstrapFallback";
import { useAppChatHandlers } from "./app/useAppChatHandlers";
import { useAppWorkspaceEffects } from "./app/useAppWorkspaceEffects";
import { AppModals } from "./components/shell/AppModals";
import { StatusBar } from "./components/shell/StatusBar";
import { Topbar } from "./components/shell/Topbar";
import { useAppChannelActions } from "./hooks/useAppChannelActions";
import { useAppKeyboardShortcuts } from "./hooks/useAppKeyboardShortcuts";
import { useAvailableTools } from "./hooks/useAvailableTools";
import { useDisplayPrefs } from "./hooks/useDisplayPrefs";
import { useKillSwitchDialog } from "./hooks/useKillSwitchDialog";
import { useQueueActions } from "./hooks/useQueueActions";
import { getInitialShellUiState, resolveInitialView, useE2eCaptureDataset, useShellUiSync } from "./hooks/useShellUiSync";
import type { SettingsSectionId, ToolsTabId } from "./lib/navigation";
import { computeKeyReadiness } from "./lib/settingsUtils";
import { DEFAULT_UI_ZOOM, stepUiZoom } from "./lib/uiZoom";
import { soclensApi } from "./ipc/client";
import type {
  ActiveRunInfo,
  AlertQueueItem,
  AlertTriageThread,
  BootstrapState,
  CallerRbacRoleInfo,
  Channel,
  ChatMessage,
  ChatSkillDefinition,
  FocusedQueueContext,
  LiveChatState,
  PendingTileTarget,
  Persona,
  SwarmKickoffContext,
  ViewId,
} from "./types";

export function App() {
  const [bootstrap, setBootstrap] = useState<BootstrapState | null>(null);
  const [callerRbac, setCallerRbac] = useState<CallerRbacRoleInfo | undefined>(undefined);
  const [swarmKickoffContext, setSwarmKickoffContext] = useState<SwarmKickoffContext | null>(null);
  const availableTools = useAvailableTools(
    false,
    bootstrap?.enabled_integrations,
    bootstrap?.policy?.disabled_tools,
  );
  const initialViewInfo = useRef(resolveInitialView());
  const [activeView, setActiveView] = useState<ViewId>(() => initialViewInfo.current.activeView);
  const [settingsSection, setSettingsSection] = useState<SettingsSectionId | undefined>(undefined);
  const [settingsIntegrationId, setSettingsIntegrationId] = useState<string | null>(null);
  const [toolsTab, setToolsTab] = useState<ToolsTabId | undefined>(undefined);
  const [osintIndicator, setOsintIndicator] = useState<string | undefined>(undefined);
  const [navRevision, setNavRevision] = useState(0);
  const {
    navLayout,
    verticalNavOpen,
    setVerticalNavOpen,
    activeThemeId,
    themeControls,
    uiZoom,
    uiZoomRef,
    textScale,
    initialQueuePrefs,
    handleSelectTheme,
    handleToggleNavOrientation,
    handleChangeUiZoom,
    handleChangeTextScale,
    handleResetDisplayScale,
  } = useDisplayPrefs();

  useE2eCaptureDataset();
  const [commandOpen, setCommandOpen] = useState(false);
  const [shortcutsOpen, setShortcutsOpen] = useState(false);
  const [analystDialogOpen, setAnalystDialogOpen] = useState(false);
  const [timezoneDialogOpen, setTimezoneDialogOpen] = useState(false);
  const [statusBanner, setStatusBanner] = useState("");
  const [bootstrapError, setBootstrapError] = useState("");
  const [refreshingWorkspace, setRefreshingWorkspace] = useState(false);
  const [pendingKnowledgeCount, setPendingKnowledgeCount] = useState(0);
  const [personas, setPersonas] = useState<Persona[]>([]);
  const [chatSkills, setChatSkills] = useState<ChatSkillDefinition[]>([]);
  const [activeRuns, setActiveRuns] = useState<ActiveRunInfo[]>([]);
  const [logsRunFilter, setLogsRunFilter] = useState<string | undefined>(undefined);

  const [activeChannelId, setActiveChannelId] = useState(() => getInitialShellUiState().activeChannelId);
  const [freeMessages, setFreeMessages] = useState<ChatMessage[]>([]);
  const [freeLiveStates, setFreeLiveStates] = useState<LiveChatState[]>([]);
  const [syncRevision, setSyncRevision] = useState(0);
  const [toolConfigRevision, setToolConfigRevision] = useState(0);
  const [pendingTileTarget, setPendingTileTarget] = useState<PendingTileTarget | null>(null);
  const [chatErrors, setChatErrors] = useState<Record<string, string>>({});

  const [selectedAlert, setSelectedAlert] = useState<AlertQueueItem | null>(null);
  const [alertThreads, setAlertThreads] = useState<AlertTriageThread[]>([]);
  const [activeQueueThreadId, setActiveQueueThreadId] = useState(
    () => getInitialShellUiState().activeQueueThreadId || "default",
  );
  const userNavigatedRef = useRef(false);
  const bootstrapAppliedRef = useRef(false);
  const restoredAlertIdRef = useRef<string | null>(getInitialShellUiState().selectedAlertId);
  const [focusedQueueContext, setFocusedQueueContext] = useState<FocusedQueueContext | null>(null);
  const [queueMessages, setQueueMessages] = useState<ChatMessage[]>([]);
  const [queueLiveStates, setQueueLiveStates] = useState<LiveChatState[]>([]);

  const activeViewRef = useRef(activeView);
  activeViewRef.current = activeView;
  const activeChannelRef = useRef(activeChannelId);
  activeChannelRef.current = activeChannelId;
  const focusedQueueContextRef = useRef(focusedQueueContext);
  focusedQueueContextRef.current = focusedQueueContext;
  const pendingQueueThreadIdRef = useRef<string | null>(null);
  const selectedAlertIdRef = useRef(selectedAlert?.id ?? "");
  selectedAlertIdRef.current = selectedAlert?.id ?? "";
  const activeQueueThreadRef = useRef(activeQueueThreadId);
  activeQueueThreadRef.current = activeQueueThreadId;
  const isAdminRef = useRef(false);
  isAdminRef.current = bootstrap?.is_admin === true;
  const handleNewThreadRef = useRef<() => Promise<Channel | null | undefined>>(async () => null);

  const {
    loadPendingKnowledge,
    refreshPersonas,
    refreshActiveRuns,
    applyBootstrap,
    loadBootstrap,
    handleAlertMutated,
    runLiveConnectorSync,
    handleWorkspaceRefresh,
    refreshFreeChat,
    refreshQueueChat,
  } = useAppWorkspaceEffects({
    bootstrap,
    activeView,
    activeChannelId,
    selectedAlert,
    activeQueueThreadId,
    focusedQueueContext,
    activeViewRef,
    activeChannelRef,
    focusedQueueContextRef,
    pendingQueueThreadIdRef,
    selectedAlertIdRef,
    activeQueueThreadRef,
    bootstrapAppliedRef,
    restoredAlertIdRef,
    setBootstrap,
    setBootstrapError,
    setStatusBanner,
    setRefreshingWorkspace,
    setPendingKnowledgeCount,
    setPersonas,
    setChatSkills,
    setActiveRuns,
    setActiveChannelId,
    setSelectedAlert,
    setAlertThreads,
    setActiveQueueThreadId,
    setFreeMessages,
    setFreeLiveStates,
    setQueueMessages,
    setQueueLiveStates,
    setSyncRevision,
    setToolConfigRevision,
  });

  useShellUiSync({
    activeView, activeChannelId, activeQueueThreadId,
    selectedAlertId: selectedAlert?.id ?? null,
    hasViewQueryParam: initialViewInfo.current.hasQueryParam,
    userNavigatedRef, bootstrapAppliedRef, queueItems: bootstrap?.queue_items,
    setActiveView, setActiveChannelId, setActiveQueueThreadId, setSelectedAlert,
  });

  const queueActions = useQueueActions({
    initialQueuePrefs,
    onStatus: setStatusBanner,
    onRefreshBootstrap: loadBootstrap,
    onAlertMutated: handleAlertMutated,
  });

  const killSwitchDialog = useKillSwitchDialog({
    bootstrap,
    onLoadBootstrap: loadBootstrap,
    onRefreshActiveRuns: refreshActiveRuns,
    onStatus: setStatusBanner,
  });

  const {
    handleNavigate,
    handleReturnToQueue,
    handleSelectFreeChannel,
    handleSaveDesktopPrefs,
    handleUpdatePolicy,
    handleToggleChatVisibility,
    handleSendScopedMessage,
    handleSendFreeChat,
    handleSendQueueChat,
    handleStopRun,
    handleJumpToRun,
  } = useAppChatHandlers({
    bootstrap,
    activeChannelId,
    selectedAlert,
    activeQueueThreadId,
    focusedQueueContext,
    activeChannelRef,
    selectedAlertIdRef,
    pendingQueueThreadIdRef,
    userNavigatedRef,
    isAdminRef,
    setBootstrap,
    setActiveView,
    setSettingsSection,
    setSettingsIntegrationId,
    setToolsTab,
    setOsintIndicator,
    setNavRevision,
    setVerticalNavOpen,
    setActiveChannelId,
    setSelectedAlert,
    setActiveQueueThreadId,
    setStatusBanner,
    setChatErrors,
    setSyncRevision,
    setSwarmKickoffContext,
    applyBootstrap,
    loadBootstrap,
    refreshFreeChat,
    refreshQueueChat,
    refreshActiveRuns,
    getHandleNewThread: () => handleNewThreadRef.current,
  });

  useAppKeyboardShortcuts({
    isAdminRef,
    uiZoomRef,
    killSwitchOpenRef: killSwitchDialog.isOpenRef,
    onSelectView: (v) => handleNavigate({ view: v }),
    onToggleCommandPalette: () => setCommandOpen((prev) => !prev),
    onToggleShortcuts: () => setShortcutsOpen((prev) => !prev),
    onCloseModals: () => {
      setCommandOpen(false);
      setShortcutsOpen(false);
      setVerticalNavOpen(false);
    },
    onChangeUiZoom: (z) => void handleChangeUiZoom(z),
    onResetUiZoom: () => void handleChangeUiZoom(DEFAULT_UI_ZOOM),
  });

  const channelActions = useAppChannelActions({
    bootstrap,
    activeChannelId,
    activeChannelRef,
    selectedAlert,
    alertThreads,
    activeQueueThreadRef,
    setActiveChannelId,
    setFreeMessages,
    setFreeLiveStates,
    setSyncRevision,
    setAlertThreads,
    setActiveQueueThreadId,
    setStatusBanner,
    setActiveView,
    loadBootstrap,
    refreshFreeChat,
    refreshQueueChat,
    handleAlertMutated,
    loadPendingKnowledge,
    handleSendFreeChat,
  });
  handleNewThreadRef.current = channelActions.handleNewThread;

  useEffect(() => {
    if (!bootstrap) return;
    let cancelled = false;
    void soclensApi
      .getCallerRbacRole()
      .then((info) => {
        if (!cancelled && info) setCallerRbac(info);
      })
      .catch(() => {
        /* fallback to bootstrap-derived role */
      });
    return () => {
      cancelled = true;
    };
  }, [bootstrap?.identity?.analyst_id, bootstrap?.is_admin]);

  if (!bootstrap) {
    return (
      <BootstrapFallback
        bootstrapError={bootstrapError}
        onRetryBootstrap={() => void loadBootstrap()}
        onSetBootstrapError={setBootstrapError}
      />
    );
  }

  const keyReadiness = computeKeyReadiness(bootstrap);
  const isAdmin = bootstrap.is_admin === true;

  return (
    <div
      data-testid="app-shell"
      data-active-view={activeView}
      data-active-theme={activeThemeId}
      className="flex h-full w-full flex-col overflow-hidden bg-background text-foreground"
    >
      <Topbar
        activeView={activeView}
        navLayout={navLayout}
        verticalNavOpen={verticalNavOpen}
        branding={bootstrap.branding}
        identity={bootstrap.identity}
        queueCount={bootstrap.queue_items.length}
        pendingKnowledgeCount={pendingKnowledgeCount}
        isAdmin={isAdmin}
        callerRbacRole={callerRbac?.role ?? (isAdmin ? "admin" : "analyst")}
        killSwitchEngaged={bootstrap.policy.kill_switch_engaged}
        activeRuns={activeRuns}
        focusedQueueContext={focusedQueueContext}
        onReturnToQueue={() => handleReturnToQueue()}
        onSelectView={(v) => handleNavigate({ view: v })}
        onToggleNavOrientation={() => void handleToggleNavOrientation()}
        onToggleVerticalMenu={() => setVerticalNavOpen((prev) => !prev)}
        onToggleKillSwitch={() =>
          killSwitchDialog.requestKillSwitch(!bootstrap.policy.kill_switch_engaged)
        }
        onStopRun={handleStopRun}
        onJumpToRun={handleJumpToRun}
        onOpenCommandPalette={() => setCommandOpen(true)}
        onOpenShortcuts={() => setShortcutsOpen(true)}
        onOpenAnalystDialog={() => setAnalystDialogOpen(true)}
        onOpenTimezoneDialog={() => setTimezoneDialogOpen(true)}
      />

      <AppBanners
        killSwitchEngaged={bootstrap.policy.kill_switch_engaged}
        isAdmin={isAdmin}
        statusBanner={statusBanner}
        onReleaseKillSwitch={() => killSwitchDialog.requestKillSwitch(false)}
        onDismissStatus={() => setStatusBanner("")}
      />

      <AppMainViews
        activeView={activeView}
        bootstrap={bootstrap}
        isAdmin={isAdmin}
        callerRbac={callerRbac}
        swarmKickoffContext={swarmKickoffContext}
        onEscalateToSwarm={(ctx) => {
          setSwarmKickoffContext(ctx);
          setActiveView("swarm");
        }}
        onRbacUpdated={setCallerRbac}
        availableTools={availableTools}
        activeChannelId={activeChannelId}
        freeMessages={freeMessages}
        freeLiveStates={freeLiveStates}
        pendingKnowledgeCount={pendingKnowledgeCount}
        personas={personas}
        chatSkills={chatSkills}
        activeRuns={activeRuns}
        syncRevision={syncRevision}
        toolConfigRevision={toolConfigRevision}
        pendingTileTarget={pendingTileTarget}
        chatErrors={chatErrors}
        selectedAlert={selectedAlert}
        alertThreads={alertThreads}
        activeQueueThreadId={activeQueueThreadId}
        queueMessages={queueMessages}
        queueLiveStates={queueLiveStates}
        uiZoom={uiZoom}
        textScale={textScale}
        activeThemeId={activeThemeId}
        themeControls={themeControls}
        settingsSection={settingsSection}
        settingsIntegrationId={settingsIntegrationId}
        toolsTab={toolsTab}
        osintIndicator={osintIndicator}
        navRevision={navRevision}
        logsRunFilter={logsRunFilter}
        queueActions={queueActions}
        channelActions={channelActions}
        setPendingTileTarget={setPendingTileTarget}
        setFocusedQueueContext={setFocusedQueueContext}
        setSelectedAlert={setSelectedAlert}
        setActiveQueueThreadId={setActiveQueueThreadId}
        setActiveView={setActiveView}
        setLogsRunFilter={setLogsRunFilter}
        setStatusBanner={setStatusBanner}
        handleReturnToQueue={handleReturnToQueue}
        handleSelectFreeChannel={handleSelectFreeChannel}
        handleSendFreeChat={handleSendFreeChat}
        handleSendQueueChat={handleSendQueueChat}
        handleSendScopedMessage={handleSendScopedMessage}
        handleStopRun={handleStopRun}
        handleToggleChatVisibility={handleToggleChatVisibility}
        loadBootstrap={loadBootstrap}
        applyBootstrap={applyBootstrap}
        handleNavigate={handleNavigate}
        handleSelectTheme={handleSelectTheme}
        handleChangeUiZoom={handleChangeUiZoom}
        handleChangeTextScale={handleChangeTextScale}
        handleResetDisplayScale={handleResetDisplayScale}
        handleSaveDesktopPrefs={handleSaveDesktopPrefs}
        handleUpdatePolicy={handleUpdatePolicy}
        refreshPersonas={refreshPersonas}
      />

      <StatusBar
        workspace={bootstrap.active_workspace}
        timezone={bootstrap.preferences.timezone}
        navLayout={navLayout}
        activeRuns={activeRuns}
        keysConfigured={keyReadiness.keysReady}
        configuredSecretsCount={keyReadiness.configuredSecretCount}
        keysTooltip={keyReadiness.tooltip}
        refreshing={refreshingWorkspace}
        uiZoom={uiZoom}
        textScale={textScale}
        onChangeUiZoom={(z) => void handleChangeUiZoom(z)}
        onChangeTextScale={(s) => void handleChangeTextScale(s)}
        onResetDisplayScale={() => void handleResetDisplayScale()}
        onSelectView={(v) => handleNavigate({ view: v })}
        onToggleNavOrientation={() => void handleToggleNavOrientation()}
        onOpenTimezoneDialog={() => setTimezoneDialogOpen(true)}
        onStopRun={handleStopRun}
        onJumpToRun={handleJumpToRun}
        onRefresh={() => void handleWorkspaceRefresh()}
      />

      <AppModals
        commandOpen={commandOpen}
        onCommandOpenChange={setCommandOpen}
        shortcutsOpen={shortcutsOpen}
        onShortcutsOpenChange={setShortcutsOpen}
        analystDialogOpen={analystDialogOpen}
        onAnalystDialogOpenChange={setAnalystDialogOpen}
        timezoneDialogOpen={timezoneDialogOpen}
        onTimezoneDialogOpenChange={setTimezoneDialogOpen}
        isAdmin={isAdmin}
        activeRuns={activeRuns}
        identity={bootstrap.identity}
        preferences={bootstrap.preferences}
        killSwitchTargetEngaged={killSwitchDialog.targetEngaged}
        killSwitchSubmitting={killSwitchDialog.submitting}
        killSwitchCurrentEngaged={bootstrap.policy.kill_switch_engaged}
        onCloseKillSwitch={killSwitchDialog.closeDialog}
        onConfirmKillSwitch={killSwitchDialog.confirmKillSwitch}
        onRequestKillSwitch={killSwitchDialog.requestKillSwitch}
        onSelectView={(v) => handleNavigate({ view: v })}
        onNavigate={handleNavigate}
        onNewHunt={() => {
          setActiveView("free-chat");
          void channelActions.handleNewThread();
        }}
        onSelectTheme={(id) => void handleSelectTheme(id)}
        onSyncQueue={() => void runLiveConnectorSync(false).then(() => loadBootstrap())}
        onRefreshWorkspace={() => void handleWorkspaceRefresh()}
        onZoomIn={() => void handleChangeUiZoom(stepUiZoom(uiZoomRef.current, 1))}
        onZoomOut={() => void handleChangeUiZoom(stepUiZoom(uiZoomRef.current, -1))}
        onZoomReset={() => void handleChangeUiZoom(DEFAULT_UI_ZOOM)}
        onStopRun={handleStopRun}
        onSaveDesktopPrefs={(prefs) => void handleSaveDesktopPrefs(prefs)}
      />
    </div>
  );
}

export default App;
