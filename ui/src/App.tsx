import { lazy, Suspense, useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { AppModals } from "./components/shell/AppModals";
import { AppSidebar } from "./components/shell/AppSidebar";
import { StatusBar } from "./components/shell/StatusBar";
import { Topbar } from "./components/shell/Topbar";
import { WorkspaceSheetFrame } from "./components/shell/WorkspaceSheetFrame";
import { SettingsOverlayDialog } from "./components/redesign/SettingsOverlayDialog";
import { ToastStackOverlay } from "./components/redesign/ToastStackOverlay";
import { lockAndResetToastStore, unlockToastStore } from "./components/redesign/toastStore";
import { ContextualToolDock } from "./components/redesign/tools/ContextualToolDock";
import { useAdalineShellState } from "./components/redesign/useAdalineShellState";
import { Button } from "./components/ui/button";
import { ChatSyncProvider } from "./contexts/ChatSyncContext";
import { QueueProvider } from "./contexts/QueueContext";
import { ShellProvider } from "./contexts/ShellContext";
import { useAppChannelActions } from "./hooks/useAppChannelActions";
import { useAppKeyboardShortcuts } from "./hooks/useAppKeyboardShortcuts";
import { useAvailableTools } from "./hooks/useAvailableTools";
import { maskOptimisticPrompt, useChatMessaging } from "./hooks/useChatMessaging";
import { useDisplayPrefs } from "./hooks/useDisplayPrefs";
import { useAppAuthLifecycle } from "./hooks/useIdleAutoLock";
import { useKillSwitchDialog } from "./hooks/useKillSwitchDialog";
import { useQueueActions } from "./hooks/useQueueActions";
import {
  getInitialShellUiState,
  resolveInitialView,
  useE2eCaptureDataset,
  useShellUiSync,
} from "./hooks/useShellUiSync";
import { AppBootstrapGate } from "./hooks/AppBootstrapGate";
import { parseSwarmSlashPrompt, useAppSwarmState } from "./hooks/useAppSwarmState";
import { useSwarmAppHandoffs } from "./components/swarm/useSwarmAppHandoffs";
import { useWorkspaceSyncEvents } from "./hooks/useWorkspaceSyncEvents";
import { formatIpcError, soclensApi } from "./ipc/client";
import {
  deleteSavedCommand,
  listSavedCommands,
  recordSavedCommandUse,
  saveSavedCommand,
  type SaveSavedCommandInput,
  type SavedCommand,
} from "./ipc/savedCommandsApi";
import { LockScreen } from "./views/auth/LockScreen";
import { RoleElevationModal } from "./views/auth/RoleElevationModal";
import {
  isAdminSettingsSection,
  resolveNavigationForRole,
  VIEW_TITLES,
  type NavigationTarget,
  type SettingsSectionId,
} from "./lib/navigation";
import { computeKeyReadiness, formatSyncReportSummary } from "./lib/settingsUtils";
import { DEFAULT_UI_ZOOM, stepUiZoom } from "./lib/uiZoom";
import { loadWorkspaceUiState, saveWorkspaceUiStatePatch } from "./lib/workspaceUiState";
import type {
  ActiveRunInfo,
  AIPolicyConfig,
  AlertQueueItem,
  AlertTriageThread,
  AppPreferences,
  BootstrapState,
  ChatSendOptions,
  ChatSkillDefinition,
  FocusedQueueContext,
  PendingTileTarget,
  Persona,
  ViewId,
} from "./types";

const FreeChatView = lazy(() => import("./views/FreeChatView").then((m) => ({ default: m.FreeChatView })));
const QueueCloseoutView = lazy(() => import("./views/QueueCloseoutView").then((m) => ({ default: m.QueueCloseoutView })));
const ThreatView = lazy(() => import("./views/threat/ThreatView").then((m) => ({ default: m.ThreatView })));
const SettingsView = lazy(() => import("./views/SettingsView").then((m) => ({ default: m.SettingsView })));
const KnowledgeView = lazy(() => import("./views/KnowledgeView").then((m) => ({ default: m.KnowledgeView })));
const SigmaStudioWorkbench = lazy(() => import("./views/tools/SigmaStudioWorkbench").then((m) => ({ default: m.SigmaStudioWorkbench })));
const SwarmView = lazy(() => import("./views/SwarmView").then((m) => ({ default: m.SwarmView })));
const OnboardingWizard = lazy(() => import("./views/onboarding/OnboardingWizard").then((m) => ({ default: m.OnboardingWizard })));

function ViewLoadingFallback() {
  return <div className="flex h-full w-full items-center justify-center text-xs text-muted-foreground">Loading view...</div>;
}

export function App() {
  const [bootstrap, setBootstrap] = useState<BootstrapState | null>(null);
  const availableTools = useAvailableTools(
    false,
    bootstrap?.enabled_integrations,
    bootstrap?.policy?.disabled_tools,
  );
  const initialViewInfo = useRef(resolveInitialView());
  const [activeView, setActiveView] = useState<ViewId>(() => initialViewInfo.current.activeView);
  const [previousNonSettingsView, setPreviousNonSettingsView] = useState<ViewId>(() =>
    initialViewInfo.current.activeView === "settings" ? "free-chat" : initialViewInfo.current.activeView,
  );
  const [sidebarCollapsed, setSidebarCollapsedState] = useState<boolean>(() => getInitialShellUiState().sidebarCollapsed);
  const [sidebarWidth, setSidebarWidthState] = useState<number>(() => getInitialShellUiState().sidebarWidth);
  const [settingsSection, setSettingsSection] = useState<SettingsSectionId | undefined>(
    () => initialViewInfo.current.settingsSection,
  );
  const [activeSettingsSection, setActiveSettingsSection] = useState<SettingsSectionId>(
    () => initialViewInfo.current.settingsSection ?? loadWorkspaceUiState().settings.selectedSection,
  );
  const [settingsSearchQuery, setSettingsSearchQuery] = useState("");
  const [settingsSidebarStats, setSettingsSidebarStats] = useState({ connectedOrgCount: 0, dbManagedCount: 0 });
  const settingsSectionNavRef = useRef<((sec: SettingsSectionId) => void) | null>(null);
  const [settingsIntegrationId, setSettingsIntegrationId] = useState<string | null>(null);
  const [navRevision, setNavRevision] = useState(0);
  const [externalPersona, setExternalPersona] = useState<Persona | null>(null);
  const {
    activeThemeId, themeControls, uiZoom, uiZoomRef, textScale, initialQueuePrefs,
    handleSelectTheme, handleChangeUiZoom, handleChangeTextScale, handleResetDisplayScale,
  } = useDisplayPrefs();

  const setSidebarCollapsed = useCallback((collapsed: boolean) => {
    setSidebarCollapsedState(collapsed);
    saveWorkspaceUiStatePatch("shell", { sidebarCollapsed: collapsed });
  }, []);
  const handleToggleSidebarCollapsed = useCallback(() => {
    setSidebarCollapsedState((prev) => {
      const next = !prev;
      saveWorkspaceUiStatePatch("shell", { sidebarCollapsed: next });
      return next;
    });
  }, []);
  const handleResizeSidebarWidth = useCallback((nextWidth: number) => {
    setSidebarWidthState(nextWidth);
    saveWorkspaceUiStatePatch("shell", { sidebarWidth: nextWidth });
  }, []);

  useE2eCaptureDataset();
  const [commandOpen, setCommandOpen] = useState(false);
  const [shortcutsOpen, setShortcutsOpen] = useState(false);
  const [analystDialogOpen, setAnalystDialogOpen] = useState(false);
  const [timezoneDialogOpen, setTimezoneDialogOpen] = useState(false);
  const [statusBanner, setStatusBannerRaw] = useState("");
  const [bootstrapError, setBootstrapError] = useState("");
  const [refreshingWorkspace, setRefreshingWorkspace] = useState(false);
  const [pendingKnowledgeCount, setPendingKnowledgeCount] = useState(0);
  const [personas, setPersonas] = useState<Persona[]>([]);
  const [savedCommands, setSavedCommands] = useState<SavedCommand[]>([]);
  const [pendingOpenSavedCommands, setPendingOpenSavedCommands] = useState(false);
  const [chatSkills, setChatSkills] = useState<ChatSkillDefinition[]>([]);
  const [activeRuns, setActiveRuns] = useState<ActiveRunInfo[]>([]);
  const [logsRunFilter, setLogsRunFilter] = useState<string | undefined>(undefined);

  const [activeChannelId, setActiveChannelId] = useState(() => getInitialShellUiState().activeChannelId);
  const [syncRevision, setSyncRevision] = useState(0);
  const [settingsSyncRevision, setSettingsSyncRevision] = useState(0);
  const [toolConfigRevision, setToolConfigRevision] = useState(0);
  const [pendingTileTarget, setPendingTileTarget] = useState<PendingTileTarget | null>(null);

  const [selectedAlert, setSelectedAlert] = useState<AlertQueueItem | null>(null);
  const [alertThreads, setAlertThreads] = useState<AlertTriageThread[]>([]);
  const [activeQueueThreadId, setActiveQueueThreadId] = useState(
    () => getInitialShellUiState().activeQueueThreadId || "default",
  );
  const userNavigatedRef = useRef(false);
  const bootstrapAppliedRef = useRef(false);
  const deepLinkAlertRef = useRef(false);
  const restoredAlertIdRef = useRef<string | null>(getInitialShellUiState().selectedAlertId);
  const [focusedQueueContext, setFocusedQueueContext] = useState<FocusedQueueContext | null>(null);

  const mountedRef = useRef(true);
  const activeViewRef = useRef(activeView);
  const activeChannelRef = useRef(activeChannelId);
  const focusedQueueContextRef = useRef(focusedQueueContext);
  const pendingQueueThreadIdRef = useRef<string | null>(null);
  const selectedAlertIdRef = useRef(selectedAlert?.id ?? "");
  const activeQueueThreadRef = useRef(activeQueueThreadId);
  activeQueueThreadRef.current = activeQueueThreadId;
  const alertThreadsSeqRef = useRef(0);
  const isAdminRef = useRef(false);
  const startupSyncTriggeredRef = useRef(false);
  const {
    settingsOverlayOpen, settingsOverlayOrigin, openSettingsOverlay, closeSettingsOverlay,
    sigmaStudioSheetOpen, sigmaStudioSourceLabel, openSigmaStudio, closeSigmaStudio,
    huntTenantId, setHuntTenantId, setStatusBanner, handlePivotToOsint, handleToolDockOsintLookup,
  } = useAdalineShellState({
    isAdminRef, setActiveView, setPreviousNonSettingsView, setSettingsSection,
    setActiveSettingsSection, setSettingsIntegrationId, setNavRevision, setStatusBannerRaw,
  });

  useLayoutEffect(() => {
    activeViewRef.current = activeView; activeChannelRef.current = activeChannelId;
    focusedQueueContextRef.current = focusedQueueContext; selectedAlertIdRef.current = selectedAlert?.id ?? "";
    activeQueueThreadRef.current = activeQueueThreadId; isAdminRef.current = bootstrap?.is_admin === true;
    document.title = `${VIEW_TITLES[activeView]} — SOCLens`;
  }, [activeView, activeChannelId, focusedQueueContext, selectedAlert?.id, activeQueueThreadId, bootstrap?.is_admin]);

  const loadPendingKnowledge = useCallback(async () => {
    try { const p = await soclensApi.listKnowledge(undefined, "pending"); setPendingKnowledgeCount(Array.isArray(p) ? p.length : 0); } catch { /* ignore */ }
  }, []);
  const refreshPersonas = useCallback(async () => {
    try { const list = await soclensApi.listPersonas(); if (Array.isArray(list)) setPersonas(list); } catch { /* ignore */ }
  }, []);
  const refreshSavedCommands = useCallback(async () => {
    try { const list = await listSavedCommands(); if (mountedRef.current && Array.isArray(list)) setSavedCommands(list); } catch { /* ignore */ }
  }, []);
  const refreshActiveRuns = useCallback(async () => {
    try { const runs = await soclensApi.listActiveRuns(); if (Array.isArray(runs)) setActiveRuns(runs); } catch { /* ignore */ }
  }, []);

  const applyBootstrap = useCallback((state: BootstrapState) => {
    const shouldRestore = !bootstrapAppliedRef.current;
    bootstrapAppliedRef.current = true;
    setBootstrap(state);
    if (Array.isArray(state.active_runs)) setActiveRuns(state.active_runs);
    setActiveChannelId((prev) => (prev && state.channels.some((c) => c.id === prev) ? prev : state.channels[0]?.id ?? ""));
    setSelectedAlert((prev) => {
      const queueViewMode = loadWorkspaceUiState().queue.viewMode;
      const allowRestore = queueViewMode === "split" || deepLinkAlertRef.current;
      const targetId = prev?.id ?? (shouldRestore && allowRestore ? restoredAlertIdRef.current : null);
      if (targetId && !prev && shouldRestore && allowRestore) {
        pendingQueueThreadIdRef.current = activeQueueThreadRef.current || null;
      }
      return targetId ? state.queue_items.find((q) => q.id === targetId) ?? null : null;
    });
  }, []);

  useShellUiSync({
    activeView, activeChannelId, activeQueueThreadId,
    selectedAlertId: selectedAlert?.id ?? null,
    hasViewQueryParam: initialViewInfo.current.hasQueryParam,
    userNavigatedRef, bootstrapAppliedRef, queueItems: bootstrap?.queue_items,
    setActiveView, setActiveChannelId, setActiveQueueThreadId, setSelectedAlert,
  });

  const authEpochRef = useRef(0);
  const loadBootstrapChecked = useCallback(async (expectedEpoch?: number): Promise<boolean> => {
    const startEpoch = expectedEpoch ?? authEpochRef.current;
    try {
      setBootstrapError("");
      const state = await soclensApi.getBootstrapState();
      if (!mountedRef.current || authEpochRef.current !== startEpoch) return false;
      applyBootstrap(state);
      void loadPendingKnowledge();
      return true;
    } catch (err) {
      if (mountedRef.current && authEpochRef.current === startEpoch) {
        setBootstrapError(formatIpcError(err));
      }
      return false;
    }
  }, [applyBootstrap, loadPendingKnowledge]);

  const loadBootstrap = useCallback(async () => {
    await loadBootstrapChecked();
  }, [loadBootstrapChecked]);

  const handleAlertMutated = useCallback((alert: AlertQueueItem) => {
    setSelectedAlert((prev) => (prev?.id === alert.id ? alert : prev));
    setBootstrap((prev) =>
      prev ? { ...prev, queue_items: prev.queue_items.map((q) => (q.id === alert.id ? alert : q)) } : prev,
    );
  }, []);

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

  const runLiveConnectorSync = useCallback(async (silentOnZero = false) => {
    try {
      const detailed = await soclensApi.syncConnectorsDetailed();
      if (detailed && typeof detailed === "object" && "total_synced" in detailed) {
        const { summary, hasErrors } = formatSyncReportSummary(detailed);
        if (detailed.total_synced > 0 || !silentOnZero || hasErrors) setStatusBanner(summary);
        return detailed.total_synced;
      }
      const count = await soclensApi.syncConnectorsNow();
      const safeCount = typeof count === "number" ? count : 0;
      if (safeCount > 0 || !silentOnZero) setStatusBanner(`Synced ${safeCount} queue item(s).`);
      return safeCount;
    } catch (err) {
      setStatusBanner(`Connector sync failed: ${formatIpcError(err)}`);
      return 0;
    }
  }, []);

  const handleWorkspaceRefresh = useCallback(async () => {
    setRefreshingWorkspace(true);
    try {
      const rehydrated = await soclensApi.rehydrateSettings().catch(() => null);
      if (rehydrated && typeof rehydrated === "object" && "settings" in rehydrated) {
        applyBootstrap(rehydrated);
      }
      await runLiveConnectorSync(false);
      await loadBootstrap();
      await Promise.all([refreshActiveRuns(), refreshPersonas(), refreshSavedCommands(), loadPendingKnowledge()]);
    } catch (err) {
      setStatusBanner(`Workspace refresh failed: ${formatIpcError(err)}`);
    } finally {
      setRefreshingWorkspace(false);
    }
  }, [applyBootstrap, loadBootstrap, loadPendingKnowledge, refreshActiveRuns, refreshPersonas, refreshSavedCommands, runLiveConnectorSync]);

  const {
    freeMessages, setFreeMessages, freeLiveStates, setFreeLiveStates,
    queueMessages, setQueueMessages, queueLiveStates, setQueueLiveStates,
    chatErrors, resetChatMessagingState, refreshFreeChat, refreshQueueChat,
    handleSendScopedMessage: rawSendScopedMessage, handleStopRun,
  } = useChatMessaging({
    mountedRef, bootstrap, activeChannelRef, selectedAlertIdRef, activeQueueThreadRef,
    setStatusBanner, setSyncRevision, loadBootstrap, refreshActiveRuns,
  });

  const { callerRbac, setCallerRbac, swarmKickoffContext, setSwarmKickoffContext, handleEscalateToSwarm } =
    useAppSwarmState(bootstrap, setActiveView);

  const handleSendScopedMessage = useCallback(
    async (
      scopeType: "channel" | "queue",
      scopeId: string,
      subId: string,
      prompt: string,
      opts?: ChatSendOptions,
    ) => {
      const swarmArg = parseSwarmSlashPrompt(prompt);
      if (swarmArg !== null) {
        const ch = (bootstrap?.channels ?? []).find((c) => c.id === scopeId);
        const al = (bootstrap?.queue_items ?? []).find((q) => q.id === scopeId);
        handleEscalateToSwarm({
          scopeType,
          scopeId,
          subId: subId || undefined,
          scopeLabel: scopeType === "queue" ? al?.title || al?.external_id || scopeId : ch?.name || scopeId,
          tenantId: scopeType === "queue" ? al?.tenant_id : bootstrap?.discovered_tenants?.[0]?.tenant_id,
          initialMessage: swarmArg ? maskOptimisticPrompt(swarmArg) : undefined,
        });
        return;
      }
      await rawSendScopedMessage(scopeType, scopeId, subId, prompt, opts);
    },
    [bootstrap, handleEscalateToSwarm, rawSendScopedMessage],
  );

  useEffect(() => {
    if (!bootstrap || startupSyncTriggeredRef.current) return;
    if (!Array.isArray(bootstrap.configured_secrets)) return;
    if (!computeKeyReadiness(bootstrap).hasConnectorKeys) return;
    startupSyncTriggeredRef.current = true;
    void runLiveConnectorSync(true)
      .then((synced) => {
        if (synced > 0) void loadBootstrap().catch((err) => setStatusBanner(`Bootstrap load failed: ${formatIpcError(err)}`));
      })
      .catch((err) => setStatusBanner(`Startup sync failed: ${formatIpcError(err)}`));
  }, [bootstrap, loadBootstrap, runLiveConnectorSync]);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  const clearSensitiveState = useCallback(() => {
    authEpochRef.current += 1;
    setBootstrap(null);
    bootstrapAppliedRef.current = false;
    activeChannelRef.current = "";
    setActiveChannelId("");
    resetChatMessagingState();
    setSelectedAlert(null);
    setAlertThreads([]);
    setPersonas([]);
    setSavedCommands([]);
    setActiveRuns([]);
    setSwarmKickoffContext(null);
    setCallerRbac(undefined);
    setChatSkills([]);
    setStatusBanner("");
    lockAndResetToastStore();
  }, [resetChatMessagingState, setCallerRbac, setSwarmKickoffContext]);

  const loadUnlockedWorkspace = useCallback(async () => {
    const startEpoch = authEpochRef.current;
    const ok = await loadBootstrapChecked(startEpoch);
    if (!ok || !mountedRef.current || authEpochRef.current !== startEpoch) return;
    unlockToastStore();
    void refreshPersonas().catch((err) => {
      if (mountedRef.current && authEpochRef.current === startEpoch) {
        setStatusBanner(`Failed to load personas: ${formatIpcError(err)}`);
      }
    });
    void refreshSavedCommands().catch(() => { /* non-fatal */ });
    void refreshActiveRuns().catch(() => { /* non-fatal */ });
    void soclensApi.listChatSkills().then((skills) => {
      if (mountedRef.current && authEpochRef.current === startEpoch && Array.isArray(skills)) setChatSkills(skills);
    }).catch(() => { /* ignore */ });
  }, [loadBootstrapChecked, refreshActiveRuns, refreshPersonas, refreshSavedCommands]);

  const {
    authStatus, setAuthStatus, authLoading,
    roleElevationTarget, setRoleElevationTarget,
    refreshAuthAndBoot, handleAuthUnlocked, handleLockWorkspace, handleDropElevatedRole,
  } = useAppAuthLifecycle({
    mountedRef, clearSensitiveState, loadUnlockedWorkspace,
    applyBootstrap, loadBootstrap, loadPendingKnowledge,
    refreshPersonas, refreshActiveRuns, setBootstrapError, setStatusBanner,
  });

  useEffect(() => {
    setFreeMessages((prev) => (prev.every((m) => m.scope_type === "channel" && m.scope_id === activeChannelId) ? prev : prev.filter((m) => m.scope_type === "channel" && m.scope_id === activeChannelId)));
    setFreeLiveStates((prev) => (prev.every((s) => s.scope_type === "channel" && s.scope_id === activeChannelId) ? prev : prev.filter((s) => s.scope_type === "channel" && s.scope_id === activeChannelId)));
    if (activeChannelId) void refreshFreeChat(activeChannelId);
  }, [activeChannelId, refreshFreeChat, setFreeLiveStates, setFreeMessages]);

  useEffect(() => {
    alertThreadsSeqRef.current += 1;
    setAlertThreads([]); activeQueueThreadRef.current = ""; setActiveQueueThreadId("");
    setQueueMessages((prev) => prev.filter((m) => m.scope_type === "queue" && m.scope_id === (selectedAlert?.id ?? "")));
    setQueueLiveStates((prev) => prev.filter((s) => s.scope_type === "queue" && s.scope_id === (selectedAlert?.id ?? "")));
    if (!selectedAlert) return;
    let cancelled = false;
    const seq = alertThreadsSeqRef.current;
    const alertId = selectedAlert.id;
    void soclensApi
      .getAlertThreads(alertId)
      .then((threads) => {
        if (cancelled || !mountedRef.current || seq !== alertThreadsSeqRef.current || selectedAlertIdRef.current !== alertId) {
          return;
        }
        const safe = Array.isArray(threads) ? threads : [];
        setAlertThreads(safe);
        const requested = pendingQueueThreadIdRef.current;
        pendingQueueThreadIdRef.current = null;
        const nextThread =
          requested && safe.some((t) => t.id === requested)
            ? requested
            : safe[0]?.id ?? "default";
        setActiveQueueThreadId(nextThread);
      })
      .catch((err) => {
        if (!cancelled && mountedRef.current && seq === alertThreadsSeqRef.current) {
          setStatusBanner(`Failed to load alert threads: ${formatIpcError(err)}`);
        }
      });
    return () => {
      cancelled = true;
    };
  }, [selectedAlert?.id, setQueueLiveStates, setQueueMessages]);

  useEffect(() => {
    const aid = selectedAlert?.id ?? "";
    const threadMatchesAlert = Boolean(activeQueueThreadId) && (activeQueueThreadId === "default" ? alertThreads.every((t) => !t.alert_id || t.alert_id === aid) : alertThreads.some((t) => t.id === activeQueueThreadId && (!t.alert_id || t.alert_id === aid)));
    setQueueMessages((prev) => (prev.every((m) => m.scope_type === "queue" && m.scope_id === aid && m.sub_id === activeQueueThreadId) ? prev : prev.filter((m) => m.scope_type === "queue" && m.scope_id === aid && m.sub_id === activeQueueThreadId)));
    setQueueLiveStates((prev) => (prev.every((s) => s.scope_type === "queue" && s.scope_id === aid && s.sub_id === activeQueueThreadId) ? prev : prev.filter((s) => s.scope_type === "queue" && s.scope_id === aid && s.sub_id === activeQueueThreadId)));
    if (selectedAlert && threadMatchesAlert) void refreshQueueChat(selectedAlert.id, activeQueueThreadId);
  }, [selectedAlert?.id, activeQueueThreadId, alertThreads, refreshQueueChat, setQueueLiveStates, setQueueMessages]);

  const handleSettingsSynced = useCallback(() => setSettingsSyncRevision((v) => v + 1), []);

  useWorkspaceSyncEvents({
    mountedRef, activeViewRef, activeChannelRef, focusedQueueContextRef,
    selectedAlertIdRef, activeQueueThreadRef, alertThreadsSeqRef,
    setBootstrap, setAlertThreads, setSyncRevision, setToolConfigRevision,
    setStatusBanner, loadBootstrap, loadPendingKnowledge,
    refreshSavedCommands, refreshActiveRuns, refreshFreeChat, refreshQueueChat,
    onSettingsSynced: handleSettingsSynced,
  });

  const handleNavigate = useCallback((target: NavigationTarget) => {
    userNavigatedRef.current = true;
    const resolved = resolveNavigationForRole(target, isAdminRef.current);
    if (resolved.view === "settings") {
      openSettingsOverlay(resolved.settingsSection, resolved.integrationId ?? null, "center");
      return;
    }
    setPreviousNonSettingsView(resolved.view);
    if (resolved.view === "knowledge" && resolved.toolsTab === "sigma") {
      openSigmaStudio();
      return;
    }
    if (resolved.view === "threat" && resolved.osintIndicator) {
      handlePivotToOsint(resolved.osintIndicator);
    }
    if (resolved.view === "queue-chat") {
      if (!deepLinkAlertRef.current && loadWorkspaceUiState().queue.viewMode === "table") {
        setSelectedAlert(null);
      }
      deepLinkAlertRef.current = false;
    }
    setActiveView(resolved.view);
  }, [handlePivotToOsint, openSettingsOverlay, openSigmaStudio]);

  useAppKeyboardShortcuts({
    isAdminRef,
    uiZoomRef,
    killSwitchOpenRef: killSwitchDialog.isOpenRef,
    onSelectView: (v) => handleNavigate({ view: v }),
    onToggleCommandPalette: () => setCommandOpen((prev) => !prev),
    onToggleShortcuts: () => setShortcutsOpen((prev) => !prev),
    onCloseModals: () => { setCommandOpen(false); setShortcutsOpen(false); closeSettingsOverlay(); },
    onChangeUiZoom: (z) => void handleChangeUiZoom(z),
    onResetUiZoom: () => void handleChangeUiZoom(DEFAULT_UI_ZOOM),
    onLockWorkspace: () => void handleLockWorkspace(),
  });

  useEffect(() => {
    if (activeView !== "free-chat" || !activeChannelId || focusedQueueContext) return;
    const target = bootstrap?.channels.find((c) => c.id === activeChannelId);
    if (!target || (target.unread_count ?? 0) === 0) return;
    setBootstrap((prev) =>
      prev
        ? {
            ...prev,
            channels: prev.channels.map((c) =>
              c.id === activeChannelId ? { ...c, unread_count: 0 } : c,
            ),
          }
        : prev,
    );
    void soclensApi.markChannelRead(activeChannelId).catch(() => {});
  }, [activeView, activeChannelId, focusedQueueContext, bootstrap?.channels]);

  const handleReturnToQueue = useCallback((ctx?: FocusedQueueContext | null) => {
    const target = ctx ?? focusedQueueContext;
    if (target && bootstrap) {
      const alert = bootstrap.queue_items.find((q) => q.id === target.alertId) ?? null;
      if (alert) {
        deepLinkAlertRef.current = true;
        pendingQueueThreadIdRef.current = target.threadId || null;
        setSelectedAlert(alert);
        setActiveQueueThreadId(target.threadId || "default");
      }
    }
    setActiveView("queue-chat");
    setPreviousNonSettingsView("queue-chat");
  }, [bootstrap, focusedQueueContext]);

  const handleSelectFreeChannel = useCallback((id: string) => {
    setActiveChannelId(id);
    if (id) {
      setBootstrap((prev) =>
        prev
          ? {
              ...prev,
              channels: prev.channels.map((c) =>
                c.id === id && (c.unread_count ?? 0) > 0 ? { ...c, unread_count: 0 } : c,
              ),
            }
          : prev,
      );
      void soclensApi.markChannelRead(id).catch(() => {});
    }
  }, []);

  const handleSaveDesktopPrefs = useCallback(async (prefs: AppPreferences): Promise<boolean> => {
    if (!bootstrap) return false;
    try {
      const next = await soclensApi.saveSettings({
        settings: bootstrap.settings, policy: bootstrap.policy, preferences: prefs, branding: bootstrap.branding,
      });
      applyBootstrap(next);
      return true;
    } catch (err) {
      setStatusBanner(`Failed to save preferences: ${formatIpcError(err)}`);
      return false;
    }
  }, [applyBootstrap, bootstrap]);

  const handleUpdatePolicy = useCallback(async (nextPolicy: AIPolicyConfig) => {
    if (!bootstrap) return;
    try {
      const next = await soclensApi.saveSettings({
        settings: bootstrap.settings, policy: nextPolicy, preferences: bootstrap.preferences, branding: bootstrap.branding,
      });
      applyBootstrap(next);
    } catch (err) {
      setStatusBanner(`Failed to update AI policy: ${formatIpcError(err)}`);
    }
  }, [applyBootstrap, bootstrap]);

  const handleToggleChatVisibility = useCallback(async (
    key: "show_thinking" | "show_tools" | "show_matched_findings",
    val: boolean,
  ) => {
    if (!bootstrap) return;
    await handleSaveDesktopPrefs({ ...bootstrap.preferences, [key]: val });
  }, [bootstrap, handleSaveDesktopPrefs]);

  const { handleJumpToRun, viewProps: swarmHandoffProps } = useSwarmAppHandoffs({
    bootstrap, deepLinkAlertRef, setSelectedAlert, setActiveQueueThreadId, setActiveChannelId,
    setActiveView, handleNavigate, setStatusBanner, loadPendingKnowledge, refreshFreeChat, refreshQueueChat,
  });

  const channelActionsRef = useRef<(() => Promise<string | null>) | null>(null);
  const handleSendFreeChat = useCallback(async (prompt: string, opts?: ChatSendOptions) => {
    let targetId = activeChannelId;
    if (!targetId && channelActionsRef.current) {
      const createdId = await channelActionsRef.current();
      targetId = createdId ?? activeChannelRef.current;
    }
    if (!targetId) return;
    await handleSendScopedMessage("channel", targetId, "default", prompt, opts);
  }, [activeChannelId, handleSendScopedMessage]);

  const handleSendQueueChat = useCallback(async (prompt: string, opts?: ChatSendOptions) => {
    if (!selectedAlert || !activeQueueThreadId) return;
    await handleSendScopedMessage("queue", selectedAlert.id, activeQueueThreadId, prompt, opts);
  }, [activeQueueThreadId, handleSendScopedMessage, selectedAlert]);

  const {
    handleNewThread, handleDeleteThread, handleClearThread, handleDuplicateThread,
    handlePinThread, handleCreateQueueThread, handleDeleteQueueThread,
    handleAssignToSelf, handlePivotToHunt, handleTeachFromAlert, handleUseInThreatHunt,
  } = useAppChannelActions({
    bootstrap, activeChannelId, activeChannelRef, selectedAlert, alertThreads, activeQueueThreadRef,
    setActiveChannelId, setFreeMessages, setFreeLiveStates, setSyncRevision, setAlertThreads,
    setActiveQueueThreadId, setStatusBanner, setActiveView, loadBootstrap, refreshFreeChat,
    refreshQueueChat, handleAlertMutated, loadPendingKnowledge, handleSendFreeChat,
  });

  channelActionsRef.current = async () => {
    const created = await handleNewThread();
    if (created?.id) {
      activeChannelRef.current = created.id;
      setActiveChannelId(created.id);
      return created.id;
    }
    return null;
  };

  const handleSelectPersonaForHunt = useCallback(async (persona: Persona) => {
    setExternalPersona(persona);
    saveWorkspaceUiStatePatch("chat", { activePersonaId: persona.id });
    setPreviousNonSettingsView("free-chat");
    setActiveView("free-chat");
    if (!activeChannelRef.current || freeMessages.length > 0) {
      await handleNewThread();
    }
  }, [freeMessages.length, handleNewThread]);

  const handleOpenSavedCommands = useCallback(() => {
    setPreviousNonSettingsView("free-chat"); setActiveView("free-chat"); setPendingOpenSavedCommands(true);
  }, []);
  const handleSaveSavedCommand = useCallback(async (input: SaveSavedCommandInput) => {
    const saved = await saveSavedCommand(input); await refreshSavedCommands(); return saved;
  }, [refreshSavedCommands]);
  const handleDeleteSavedCommand = useCallback(async (commandId: string) => {
    await deleteSavedCommand(commandId); await refreshSavedCommands();
  }, [refreshSavedCommands]);
  const handleRecordSavedCommandUse = useCallback(async (commandId: string) => {
    await recordSavedCommandUse(commandId); await refreshSavedCommands();
  }, [refreshSavedCommands]);
  const registerSettingsSectionNavigate = useCallback((fn: ((sec: SettingsSectionId) => void) | null) => {
    settingsSectionNavRef.current = fn;
  }, []);

  const isAdmin = bootstrap?.is_admin === true;

  const shellContextValue = useMemo(
    () =>
      bootstrap
        ? {
            bootstrap, isAdmin, activeView, sidebarCollapsed, setSidebarCollapsed,
            activeThemeId, themeControls, uiZoom, textScale, statusBanner,
            refreshingWorkspace, pendingKnowledgeCount, personas, chatSkills, activeRuns,
            availableTools, setStatusBanner, setActiveView, handleNavigate, loadBootstrap,
            applyBootstrap, handleWorkspaceRefresh, handleSelectTheme, handleChangeUiZoom,
            handleChangeTextScale, handleResetDisplayScale, handleSaveDesktopPrefs,
            handleUpdatePolicy, handleToggleChatVisibility, refreshPersonas,
            refreshActiveRuns, loadPendingKnowledge,
          }
        : null,
    [
      activeRuns, activeThemeId, activeView, applyBootstrap, availableTools, bootstrap,
      chatSkills, handleChangeTextScale, handleChangeUiZoom, handleNavigate,
      handleResetDisplayScale, handleSaveDesktopPrefs, handleSelectTheme,
      handleToggleChatVisibility, handleUpdatePolicy, handleWorkspaceRefresh, isAdmin,
      loadBootstrap, loadPendingKnowledge, pendingKnowledgeCount, personas,
      refreshActiveRuns, refreshPersonas, refreshingWorkspace, setSidebarCollapsed,
      sidebarCollapsed, statusBanner, textScale, themeControls, uiZoom,
    ],
  );

  const chatSyncContextValue = useMemo(
    () => ({
      activeChannelId, freeMessages, freeLiveStates, syncRevision, toolConfigRevision,
      pendingTileTarget, focusedQueueContext, chatErrors, setActiveChannelId,
      setPendingTileTarget, setFocusedQueueContext, handleSelectFreeChannel, refreshFreeChat,
      handleSendScopedMessage, handleSendFreeChat, handleStopRun, handleJumpToRun,
      handleNewThread, handleDeleteThread, handleClearThread, handleDuplicateThread, handlePinThread,
    }),
    [
      activeChannelId, chatErrors, focusedQueueContext, freeLiveStates, freeMessages,
      handleClearThread, handleDeleteThread, handleDuplicateThread, handleJumpToRun,
      handleNewThread, handlePinThread, handleSelectFreeChannel, handleSendFreeChat,
      handleSendScopedMessage, handleStopRun, pendingTileTarget, refreshFreeChat,
      syncRevision, toolConfigRevision,
    ],
  );

  const queueContextValue = useMemo(
    () => ({
      selectedAlert, alertThreads, activeQueueThreadId, queueMessages, queueLiveStates,
      queueActions, setSelectedAlert, setActiveQueueThreadId, refreshQueueChat,
      handleSendQueueChat, handleReturnToQueue, handleCreateQueueThread, handleDeleteQueueThread,
      handleAssignToSelf, handlePivotToHunt, handleTeachFromAlert, handleUseInThreatHunt, handleAlertMutated,
    }),
    [
      activeQueueThreadId, alertThreads, handleAlertMutated, handleAssignToSelf,
      handleCreateQueueThread, handleDeleteQueueThread, handlePivotToHunt,
      handleReturnToQueue, handleSendQueueChat, handleTeachFromAlert,
      handleUseInThreatHunt, queueActions, queueLiveStates, queueMessages,
      refreshQueueChat, selectedAlert,
    ],
  );

  if (authStatus?.phase === "onboarding_required") {
    return <Suspense fallback={<ViewLoadingFallback />}><OnboardingWizard authStatus={authStatus} onComplete={handleAuthUnlocked} /></Suspense>;
  }
  if (authStatus?.phase === "locked") {
    return <LockScreen authStatus={authStatus} onUnlocked={handleAuthUnlocked} onAuthStatusUpdated={setAuthStatus} />;
  }
  if ((authLoading && !authStatus) || !bootstrap || !shellContextValue) {
    return <AppBootstrapGate bootstrapError={bootstrapError} onRetry={refreshAuthAndBoot} onError={setBootstrapError} />;
  }

  const keyReadiness = computeKeyReadiness(bootstrap);

  return (
    <ShellProvider value={shellContextValue}>
      <ChatSyncProvider value={chatSyncContextValue}>
        <QueueProvider value={queueContextValue}>
          <div
            data-testid="app-shell"
            data-active-view={activeView}
            data-active-theme={activeThemeId}
            className="sl-shell-chrome flex h-full w-full flex-col overflow-hidden bg-elev-shell text-foreground"
          >
            <div className="flex min-h-0 flex-1 overflow-hidden">
              <AppSidebar
                activeView={activeView} previousNonSettingsView={previousNonSettingsView}
                branding={bootstrap.branding} collapsed={sidebarCollapsed} width={sidebarWidth}
                queueCount={bootstrap.queue_items.length} pendingKnowledgeCount={pendingKnowledgeCount}
                isAdmin={isAdmin} callerRbacRole={callerRbac?.role ?? (isAdmin ? "admin" : "analyst")}
                onToggleCollapsed={handleToggleSidebarCollapsed} onResizeWidth={handleResizeSidebarWidth}
                onSelectView={(v) => handleNavigate({ view: v })}
                onNewHunt={(gid) => { setPreviousNonSettingsView("free-chat"); setActiveView("free-chat"); return handleNewThread(gid); }}
                onOpenCommandPalette={() => setCommandOpen(true)} onOpenSavedCommands={handleOpenSavedCommands}
                settingsSection={activeSettingsSection} settingsSearchQuery={settingsSearchQuery}
                settingsConnectedOrgCount={settingsSidebarStats.connectedOrgCount} settingsDbManagedCount={settingsSidebarStats.dbManagedCount}
                onSettingsSearchChange={setSettingsSearchQuery}
                onSelectSettingsSection={(sec) => {
                  const safeSec = isAdminSettingsSection(sec) && !isAdmin ? "profile" : sec;
                  if (settingsSectionNavRef.current) settingsSectionNavRef.current(safeSec);
                  else {
                    setSettingsSection(safeSec);
                    setActiveSettingsSection(safeSec);
                    setNavRevision((v) => v + 1);
                    saveWorkspaceUiStatePatch("settings", { selectedSection: safeSec, selectedIntegrationId: null });
                  }
                }}
                channels={bootstrap.channels ?? []} chatGroups={bootstrap.chat_groups ?? []}
                currentAnalystId={bootstrap.identity?.analyst_id ?? ""} activeChannelId={activeChannelId}
                personas={personas} activePersonaId={externalPersona?.id ?? loadWorkspaceUiState().chat.activePersonaId}
                activeRuns={activeRuns} availableTools={availableTools}
                onSelectChannel={(id) => { handleSelectFreeChannel(id); if (activeView !== "free-chat") { setPreviousNonSettingsView("free-chat"); setActiveView("free-chat"); } }}
                onOpenChannelInNewTile={(id) => { setPendingTileTarget({ scopeType: "channel", scopeId: id, subId: "default" }); setPreviousNonSettingsView("free-chat"); setActiveView("free-chat"); }}
                onSelectPersonaForHunt={handleSelectPersonaForHunt}
                onDeleteThread={handleDeleteThread} onClearThread={handleClearThread}
                onDuplicateThread={handleDuplicateThread} onPinThread={handlePinThread}
                onBootstrapRefresh={loadBootstrap} onToolConfigChanged={() => setToolConfigRevision((v) => v + 1)}
              />

              <div className="flex min-w-0 flex-1 flex-col overflow-hidden">
                <Topbar
                  activeView={activeView} branding={bootstrap.branding} identity={bootstrap.identity}
                  isAdmin={isAdmin} callerRbacRole={callerRbac?.role ?? (isAdmin ? "admin" : "analyst")}
                  killSwitchEngaged={bootstrap.policy.kill_switch_engaged} timezone={bootstrap.preferences.timezone} activeRuns={activeRuns}
                  focusedQueueContext={focusedQueueContext} onReturnToQueue={() => handleReturnToQueue()}
                  onSelectView={(v) => handleNavigate({ view: v })}
                  onOpenSettings={() => openSettingsOverlay(undefined, null, "top")}
                  onToggleKillSwitch={() => killSwitchDialog.requestKillSwitch(!bootstrap.policy.kill_switch_engaged)}
                  onStopRun={handleStopRun} onJumpToRun={handleJumpToRun}
                  onOpenCommandPalette={() => setCommandOpen(true)} onOpenShortcuts={() => setShortcutsOpen(true)}
                  onOpenAnalystDialog={() => setAnalystDialogOpen(true)} onOpenTimezoneDialog={() => setTimezoneDialogOpen(true)}
                  authStatus={authStatus} onOpenRoleElevation={(role) => setRoleElevationTarget(role)}
                  onDropElevatedRole={handleDropElevatedRole} onLockWorkspace={handleLockWorkspace}
                />

            {authStatus?.db_connection_error && (
              <div
                data-testid="db-connection-error-banner"
                role="alert"
                className="flex items-center justify-between gap-3 border-b border-destructive bg-destructive-bg px-4 py-1.5 text-xs text-destructive-bright"
              >
                <span className="truncate">
                  <strong>Database Connection Error:</strong> {authStatus.db_connection_error}
                </span>
                <Button
                  type="button"
                  variant="outline"
                  size="xs"
                  data-testid="open-db-settings-banner-btn"
                  onClick={() => handleNavigate({ view: "settings", settingsSection: "database" })}
                >
                  Open Database Settings
                </Button>
              </div>
            )}

            {bootstrap.policy.kill_switch_engaged && (
              <div id="killSwitchBanner" data-testid="kill-switch-banner" role="alert" className="flex items-center justify-between border-b border-destructive bg-destructive-bg px-4 py-1.5 text-xs text-destructive-bright">
                <strong>Global AI Kill Switch Engaged — all outbound LLM calls are blocked.</strong>
                {isAdmin ? (
                  <Button variant="outline" size="xs" onClick={() => killSwitchDialog.requestKillSwitch(false)}>
                    Release Kill Switch
                  </Button>
                ) : (
                  <span className="text-[11px] font-medium">Contact an administrator to release.</span>
                )}
              </div>
            )}

            <WorkspaceSheetFrame dualSheets={activeView === "swarm"}>
              <Suspense key={activeView} fallback={<ViewLoadingFallback />}>
                {activeView === "free-chat" && (
                  <FreeChatView
                    channels={bootstrap.channels ?? []} chatGroups={bootstrap.chat_groups ?? []}
                    currentAnalystId={bootstrap.identity?.analyst_id ?? ""} activeThreadId={activeChannelId}
                    messages={freeMessages} liveStates={freeLiveStates}
                    showThinking={bootstrap.preferences.show_thinking} showTools={bootstrap.preferences.show_tools}
                    showMatchedFindings={bootstrap.preferences.show_matched_findings}
                    killSwitchEngaged={bootstrap.policy.kill_switch_engaged}
                    pendingKnowledgeCount={pendingKnowledgeCount} discoveredTenants={bootstrap.discovered_tenants}
                    settings={bootstrap.settings} personas={personas} chatSkills={chatSkills}
                    activeRuns={activeRuns} availableTools={availableTools}
                    enabledIntegrations={bootstrap.enabled_integrations ?? []} configuredSecrets={bootstrap.configured_secrets}
                    syncRevision={syncRevision} toolConfigRevision={toolConfigRevision}
                    pendingTileTarget={pendingTileTarget}
                    inlineError={chatErrors[`channel:${activeChannelId}:default`] ?? null} chatErrors={chatErrors}
                    onConsumePendingTile={() => setPendingTileTarget(null)}
                    onFocusedQueueContextChange={setFocusedQueueContext} onReturnToQueue={handleReturnToQueue}
                    onSelectThread={handleSelectFreeChannel} onNewThread={(gid) => handleNewThread(gid)}
                    onDeleteThread={handleDeleteThread} onClearThread={handleClearThread}
                    onDuplicateThread={handleDuplicateThread} onPinThread={handlePinThread}
                    onSendMessage={(prompt: string, opts?: ChatSendOptions) => handleSendFreeChat(prompt, opts)}
                    onSendScopedMessage={handleSendScopedMessage} onStopRun={(runId: string) => handleStopRun(runId)}
                    onTyping={(active) => { if (activeChannelId) void soclensApi.updateTypingPresence("channel", activeChannelId, "default", active); }}
                    onScopedTyping={(st, sid, sub, active) => { if (sid) void soclensApi.updateTypingPresence(st, sid, sub, active); }}
                    onToggleVisibility={(k, v) => void handleToggleChatVisibility(k, v)}
                    onBootstrapRefresh={loadBootstrap} onOpenView={(v) => handleNavigate({ view: v })}
                    onEscalateToSwarm={handleEscalateToSwarm}
                    onInspectRunInLogs={(runId?: string) => { setLogsRunFilter(runId); handleNavigate({ view: "settings", settingsSection: "forensic_logs" }); }}
                    hideSidebar isAdmin={isAdmin} externalPersona={externalPersona}
                    externalPersonaId={externalPersona?.id ?? null}
                    tenantId={huntTenantId} onTenantIdChange={setHuntTenantId}
                    savedCommands={savedCommands}
                    onSaveSavedCommand={handleSaveSavedCommand}
                    onDeleteSavedCommand={handleDeleteSavedCommand}
                    onRecordSavedCommandUse={handleRecordSavedCommandUse}
                    onOpenSavedCommandsModal={handleOpenSavedCommands}
                    pendingOpenSavedCommands={pendingOpenSavedCommands}
                    onConsumeOpenSavedCommands={() => setPendingOpenSavedCommands(false)}
                  />
                )}

                {activeView === "queue-chat" && (
                  <QueueCloseoutView
                    items={bootstrap.queue_items} availableTools={availableTools}
                    enabledIntegrations={bootstrap.enabled_integrations} configuredSecrets={bootstrap.configured_secrets}
                    selectedAlert={selectedAlert} threads={alertThreads} activeThreadId={activeQueueThreadId}
                    messages={queueMessages} liveStates={queueLiveStates}
                    showThinking={bootstrap.preferences.show_thinking} showTools={bootstrap.preferences.show_tools}
                    showMatchedFindings={bootstrap.preferences.show_matched_findings}
                    killSwitchEngaged={bootstrap.policy.kill_switch_engaged} settings={bootstrap.settings}
                    personas={personas} chatSkills={chatSkills} activeRuns={activeRuns} toolConfigRevision={toolConfigRevision}
                    inlineError={selectedAlert ? (chatErrors[`queue:${selectedAlert.id}:${activeQueueThreadId}`] ?? null) : null}
                    onSelectAlert={setSelectedAlert} onCloseDrawer={() => setSelectedAlert(null)}
                    onSelectThread={setActiveQueueThreadId} onCreateThread={() => void handleCreateQueueThread()}
                    onDeleteThread={handleDeleteQueueThread}
                    onSendMessage={(prompt: string, opts?: ChatSendOptions) => handleSendQueueChat(prompt, opts)}
                    onSendAlertMessage={async (alertId: string, threadId: string, prompt: string, opts?: ChatSendOptions) => {
                      const effThread = threadId || (await soclensApi.getAlertThreads(alertId).catch(() => [])).find((t) => !t.alert_id || t.alert_id === alertId)?.id || "default";
                      if (selectedAlertIdRef.current === alertId && activeQueueThreadRef.current !== effThread) { activeQueueThreadRef.current = effThread; setActiveQueueThreadId(effThread); }
                      return handleSendScopedMessage("queue", alertId, effThread, prompt, opts);
                    }}
                    onStopRun={(runId: string) => handleStopRun(runId)}
                    onTyping={(active) => { if (selectedAlert) void soclensApi.updateTypingPresence("queue", selectedAlert.id, activeQueueThreadId, active); }}
                    onToggleVisibility={(k: "show_thinking" | "show_tools" | "show_matched_findings", v: boolean) => void handleToggleChatVisibility(k, v)}
                    onCloseout={async (alertId, status, disposition, comment) => {
                      await queueActions.executeProviderAction({ alertId, actionId: "closeout", status, disposition, comment });
                    }}
                    onAssignToSelf={handleAssignToSelf} onPivotToHunt={handlePivotToHunt}
                    onTeachFromAlert={handleTeachFromAlert} onSynced={() => void loadBootstrap()}
                    onStatus={setStatusBanner}
                    onOpenInTileWorkspace={(alertId, threadId, title) => {
                      setPendingTileTarget({ scopeType: "queue", scopeId: alertId, subId: threadId, title });
                      setActiveView("free-chat");
                    }}
                    onOpenView={(v) => handleNavigate({ view: v })} onEscalateToSwarm={handleEscalateToSwarm}
                    onOpenSigmaStudio={(techniqueId) => openSigmaStudio(undefined, techniqueId ? `MITRE ${techniqueId}` : undefined)}
                    onPivotToOsint={handlePivotToOsint}
                    uiZoom={uiZoom} currentAnalystId={bootstrap.identity?.analyst_id ?? ""}
                    discoveredTenants={bootstrap.discovered_tenants} timezone={bootstrap.preferences.timezone}
                    providers={queueActions.providers} queueUiPrefs={queueActions.queueUiPrefs}
                    onRefreshEsWorkflow={queueActions.refreshEsWorkflowMetadata} refreshingEsWorkflow={queueActions.refreshingEsWorkflow}
                    onUpdateQueueUiPrefs={queueActions.updateQueueUiPrefs} triagingAlertIds={queueActions.triagingAlertIds}
                    onRunAiTriage={queueActions.runAiTriage} onRefineCloseoutNote={queueActions.refineCloseoutNote}
                    onExecuteProviderAction={queueActions.executeProviderAction} onBulkCloseout={queueActions.bulkCloseoutAlerts}
                    onFindSimilarAlerts={queueActions.findSimilarAlerts} onRefreshProviders={queueActions.refreshProviders}
                    onFetchAlertNotes={queueActions.fetchAlertNotes} onAddAlertNote={queueActions.addAlertNote}
                    savedCommands={savedCommands}
                    onRecordSavedCommandUse={handleRecordSavedCommandUse}
                    onOpenSavedCommandsModal={handleOpenSavedCommands}
                  />
                )}

                {(activeView === "threat" || activeView === "tools") && (
                  <ThreatView onOpenSigmaStudio={openSigmaStudio} />
                )}

                {activeView === "settings" && (
                  <div className="flex h-full items-center justify-center p-6 text-xs text-muted-foreground">
                    <Button type="button" variant="outline" size="sm" onClick={() => openSettingsOverlay(settingsSection, settingsIntegrationId, "center")}>
                      Open Settings
                    </Button>
                  </div>
                )}

                {activeView === "swarm" && (
                  <SwarmView
                    workspaceId={bootstrap.active_workspace?.id ?? "ws_default"}
                    tenantId={swarmKickoffContext?.tenantId ?? bootstrap.discovered_tenants?.[0]?.tenant_id ?? "global"}
                    analystId={bootstrap.identity?.analyst_id ?? "analyst"}
                    callerRbac={callerRbac ?? { role: isAdmin ? "admin" : "analyst", analystId: bootstrap.identity?.analyst_id ?? "analyst", canLaunchSwarm: isAdmin, canManageStandingCron: isAdmin, canManageAdminPolicy: isAdmin }}
                    killSwitchEngaged={bootstrap.policy.kill_switch_engaged}
                    enabledIntegrations={bootstrap.enabled_integrations ?? []}
                    kickoffContext={swarmKickoffContext}
                    {...swarmHandoffProps}
                    onRbacUpdated={setCallerRbac}
                    onOpenSettings={() => openSettingsOverlay(undefined, null, "center")}
                    onStatus={setStatusBanner}
                  />
                )}

                {activeView === "knowledge" && (
                  sigmaStudioSheetOpen ? (
                    <div className="flex h-full min-h-0 flex-col gap-3 p-4" data-testid="knowledge-sigma-studio">
                      <div className="flex items-center justify-between border-b border-border/60 pb-2">
                        <span className="text-xs font-semibold text-bright">Knowledge → Sigma Studio · {sigmaStudioSourceLabel}</span>
                        <Button type="button" variant="outline" size="xs" onClick={closeSigmaStudio}>Back to Knowledge</Button>
                      </div>
                      <div className="min-h-0 flex-1 overflow-y-auto">
                        <SigmaStudioWorkbench onStatus={setStatusBanner} />
                      </div>
                    </div>
                  ) : (
                    <KnowledgeView
                      policy={bootstrap.policy}
                      discoveredTenants={bootstrap.discovered_tenants}
                      isAdmin={isAdmin}
                      timezone={bootstrap.preferences.timezone}
                      onUpdatePolicy={handleUpdatePolicy}
                      onRefreshBootstrap={async () => { await loadBootstrap(); }}
                      onStatus={setStatusBanner}
                      onOpenView={(v) => handleNavigate(v === "tools" ? { view: "knowledge", toolsTab: "sigma" } : { view: v })}
                      onOpenAlert={(alertId) => { const found = bootstrap.queue_items.find((q) => q.id === alertId); if (found) { deepLinkAlertRef.current = true; setSelectedAlert(found); } handleNavigate({ view: "queue-chat" }); }}
                      onPivotToOsint={handlePivotToOsint}
                      onUseInThreatHunt={handleUseInThreatHunt}
                    />
                  )
                )}
              </Suspense>
            </WorkspaceSheetFrame>
              </div>
            </div>

            <StatusBar
              workspace={bootstrap.active_workspace} timezone={bootstrap.preferences.timezone}
              activeRuns={activeRuns} keysConfigured={keyReadiness.keysReady}
              configuredSecretsCount={keyReadiness.configuredSecretCount} keysTooltip={keyReadiness.tooltip}
              roleLabel={(callerRbac?.role ?? (isAdmin ? "admin" : "analyst")) === "admin" ? "ADM" : (callerRbac?.role ?? "") === "tier2_analyst" ? "T2" : "T1"}
              identity={bootstrap.identity} isAdmin={isAdmin} callerRbacRole={callerRbac?.role ?? (isAdmin ? "admin" : "analyst")}
              authStatus={authStatus} refreshing={refreshingWorkspace}
              onSelectView={(v) => handleNavigate({ view: v })}
              onOpenSettings={() => openSettingsOverlay(undefined, null, "bottom")}
              onOpenCommandPalette={() => setCommandOpen(true)}
              onOpenShortcuts={() => setShortcutsOpen(true)}
              onOpenAnalystDialog={() => setAnalystDialogOpen(true)}
              onOpenTimezoneDialog={() => setTimezoneDialogOpen(true)}
              onOpenRoleElevation={(role) => setRoleElevationTarget(role)}
              onDropElevatedRole={handleDropElevatedRole} onLockWorkspace={handleLockWorkspace}
              onStopRun={handleStopRun} onJumpToRun={handleJumpToRun} onRefresh={() => void handleWorkspaceRefresh()}
            />

            <SettingsOverlayDialog
              open={settingsOverlayOpen}
              origin={settingsOverlayOrigin}
              activeSectionLabel={activeSettingsSection.replace(/_/g, " ")}
              onClose={closeSettingsOverlay}
            >
              <Suspense fallback={<ViewLoadingFallback />}>
                <SettingsView
                  bootstrap={bootstrap} activeThemeId={activeThemeId} themeControls={themeControls}
                  preferences={bootstrap.preferences} policy={bootstrap.policy} branding={bootstrap.branding} settings={bootstrap.settings}
                  isAdmin={isAdmin} personas={personas} providers={queueActions.providers} uiZoom={uiZoom} textScale={textScale}
                  initialSection={settingsSection} initialIntegrationId={settingsIntegrationId} navigationRevision={navRevision}
                  settingsSyncRevision={settingsSyncRevision}
                  externalSearchQuery={settingsSearchQuery} onExternalSearchQueryChange={setSettingsSearchQuery}
                  onSelectedSectionChange={setActiveSettingsSection} onSidebarStatsChange={setSettingsSidebarStats}
                  registerSectionNavigate={registerSettingsSectionNavigate}
                  logsRunFilter={logsRunFilter} onClearLogsRunFilter={() => setLogsRunFilter(undefined)}
                  onCloseOverlay={closeSettingsOverlay} overlayOrigin={settingsOverlayOrigin}
                  onSelectTheme={(id) => void handleSelectTheme(id)} onChangeUiZoom={(z) => void handleChangeUiZoom(z)}
                  onChangeTextScale={(s) => void handleChangeTextScale(s)} onResetDisplayScale={() => void handleResetDisplayScale()}
                  onSaveDesktopPrefs={handleSaveDesktopPrefs} onSettingsUpdated={async () => { await loadBootstrap(); }}
                  onBootstrapUpdated={applyBootstrap} onRefreshPersonas={refreshPersonas}
                  onSaveCustomProvider={queueActions.saveCustomProvider} onDeleteCustomProvider={queueActions.deleteCustomProvider}
                  onStatus={setStatusBanner}
                />
              </Suspense>
            </SettingsOverlayDialog>
            <ToastStackOverlay bottomOffsetPx={80} />
            <ContextualToolDock onOsintLookup={handleToolDockOsintLookup} />

            <AppModals
              commandOpen={commandOpen} onCommandOpenChange={setCommandOpen}
              shortcutsOpen={shortcutsOpen} onShortcutsOpenChange={setShortcutsOpen}
              analystDialogOpen={analystDialogOpen} onAnalystDialogOpenChange={setAnalystDialogOpen}
              timezoneDialogOpen={timezoneDialogOpen} onTimezoneDialogOpenChange={setTimezoneDialogOpen}
              isAdmin={isAdmin} activeRuns={activeRuns}
              identity={bootstrap.identity} preferences={bootstrap.preferences}
              killSwitchTargetEngaged={killSwitchDialog.targetEngaged}
              killSwitchSubmitting={killSwitchDialog.submitting}
              killSwitchCurrentEngaged={bootstrap.policy.kill_switch_engaged}
              onCloseKillSwitch={killSwitchDialog.closeDialog}
              onConfirmKillSwitch={killSwitchDialog.confirmKillSwitch}
              onRequestKillSwitch={killSwitchDialog.requestKillSwitch}
              onSelectView={(v) => handleNavigate({ view: v })} onNavigate={handleNavigate}
              onNewHunt={() => { setActiveView("free-chat"); void handleNewThread(); }}
              onSelectTheme={(id) => void handleSelectTheme(id)}
              onSyncQueue={() => void runLiveConnectorSync(false).then(() => loadBootstrap())}
              onRefreshWorkspace={() => void handleWorkspaceRefresh()}
              onZoomIn={() => void handleChangeUiZoom(stepUiZoom(uiZoomRef.current, 1))}
              onZoomOut={() => void handleChangeUiZoom(stepUiZoom(uiZoomRef.current, -1))}
              onZoomReset={() => void handleChangeUiZoom(DEFAULT_UI_ZOOM)}
              onStopRun={handleStopRun}
              settings={bootstrap.settings}
              policy={bootstrap.policy}
              branding={bootstrap.branding}
              onBootstrapUpdated={applyBootstrap}
              onStatus={setStatusBanner}
              onSaveDesktopPrefs={(prefs) => handleSaveDesktopPrefs(prefs)}
            />
            {authStatus && (
              <RoleElevationModal
                open={roleElevationTarget !== null}
                initialTargetRole={roleElevationTarget ?? "tier2"}
                authStatus={authStatus}
                onClose={() => setRoleElevationTarget(null)}
                onElevated={async () => {
                  const next = await soclensApi.getAuthStatus().catch(() => null);
                  if (next && mountedRef.current) setAuthStatus(next);
                  await loadBootstrap();
                }}
              />
            )}
          </div>
        </QueueProvider>
      </ChatSyncProvider>
    </ShellProvider>
  );
}

export default App;
