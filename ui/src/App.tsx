import { useCallback, useEffect, useRef, useState } from "react";
import { AppModals } from "./components/shell/AppModals";
import { StatusBar } from "./components/shell/StatusBar";
import { Topbar } from "./components/shell/Topbar";
import { Button } from "./components/ui/button";
import { useAppKeyboardShortcuts } from "./hooks/useAppKeyboardShortcuts";
import { useAvailableTools } from "./hooks/useAvailableTools";
import { useDisplayPrefs } from "./hooks/useDisplayPrefs";
import { useKillSwitchDialog } from "./hooks/useKillSwitchDialog";
import { useQueueActions } from "./hooks/useQueueActions";
import { getInitialShellUiState, resolveInitialView, useE2eCaptureDataset, useShellUiSync } from "./hooks/useShellUiSync";
import { ipcListen, soclensApi } from "./ipc/client";
import {
  resolveNavigationForRole,
  type NavigationTarget,
  type SettingsSectionId,
  type ToolsTabId,
} from "./lib/navigation";
import { computeKeyReadiness, formatSyncReportSummary } from "./lib/settingsUtils";
import { DEFAULT_UI_ZOOM, stepUiZoom } from "./lib/uiZoom";
import type {
  ActiveRunInfo,
  AIPolicyConfig,
  AlertQueueItem,
  AlertTriageThread,
  AppPreferences,
  BootstrapState,
  ChatMessage,
  ChatSendOptions,
  ChatSkillDefinition,
  FocusedQueueContext,
  LiveChatState,
  PendingTileTarget,
  Persona,
  ViewId,
  WorkspaceSyncEvent,
} from "./types";
import { ForensicLogsView } from "./views/ForensicLogsView";
import { FreeChatView } from "./views/FreeChatView";
import { KnowledgeView } from "./views/KnowledgeView";
import { QueueCloseoutView } from "./views/QueueCloseoutView";
import { SettingsView } from "./views/SettingsView";
import { ToolsView } from "./views/ToolsView";

function isErrorBannerMessage(msg: string): boolean {
  return /^(failed|error|could not|invalid|cannot)\b/i.test(msg.trim()) || /\b(failed|error):/i.test(msg);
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
  const startupSyncTriggeredRef = useRef(false);

  const loadPendingKnowledge = useCallback(async () => {
    try {
      const pending = await soclensApi.listKnowledge(undefined, "pending");
      setPendingKnowledgeCount(Array.isArray(pending) ? pending.length : 0);
    } catch { /* ignore */ }
  }, []);

  const refreshPersonas = useCallback(async () => {
    try {
      const list = await soclensApi.listPersonas();
      if (Array.isArray(list)) setPersonas(list);
    } catch { /* ignore */ }
  }, []);

  const refreshActiveRuns = useCallback(async () => {
    try {
      const runs = await soclensApi.listActiveRuns();
      if (Array.isArray(runs)) setActiveRuns(runs);
    } catch { /* ignore */ }
  }, []);

  const applyBootstrap = useCallback((state: BootstrapState) => {
    const shouldRestore = !bootstrapAppliedRef.current;
    bootstrapAppliedRef.current = true;
    setBootstrap(state);
    if (Array.isArray(state.active_runs)) setActiveRuns(state.active_runs);
    setActiveChannelId((prev) => (prev && state.channels.some((c) => c.id === prev) ? prev : state.channels[0]?.id ?? ""));
    setSelectedAlert((prev) => {
      const targetId = prev?.id ?? (shouldRestore ? restoredAlertIdRef.current : null);
      if (targetId && !prev && shouldRestore) {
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

  const loadBootstrap = useCallback(async () => {
    try {
      setBootstrapError("");
      const state = await soclensApi.getBootstrapState();
      applyBootstrap(state);
      void loadPendingKnowledge();
    } catch (err) {
      setBootstrapError(String(err));
    }
  }, [applyBootstrap, loadPendingKnowledge]);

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
        if (detailed.total_synced > 0 || !silentOnZero || hasErrors) {
          setStatusBanner(summary);
        }
        return detailed.total_synced;
      }
      const count = await soclensApi.syncConnectorsNow();
      const safeCount = typeof count === "number" ? count : 0;
      if (safeCount > 0 || !silentOnZero) {
        setStatusBanner(`Synced ${safeCount} queue item(s).`);
      }
      return safeCount;
    } catch (err) {
      setStatusBanner(`Connector sync failed: ${String(err)}`);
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
      await Promise.all([refreshActiveRuns(), refreshPersonas(), loadPendingKnowledge()]);
    } catch (err) {
      setStatusBanner(`Workspace refresh failed: ${String(err)}`);
    } finally {
      setRefreshingWorkspace(false);
    }
  }, [applyBootstrap, loadBootstrap, loadPendingKnowledge, refreshActiveRuns, refreshPersonas, runLiveConnectorSync]);

  useEffect(() => {
    if (!bootstrap || startupSyncTriggeredRef.current) return;
    if (!Array.isArray(bootstrap.configured_secrets)) return;
    const readiness = computeKeyReadiness(bootstrap);
    if (!readiness.hasConnectorKeys) return;
    startupSyncTriggeredRef.current = true;
    void runLiveConnectorSync(true)
      .then((synced) => {
        if (synced > 0) void loadBootstrap().catch((err) => setStatusBanner(`Bootstrap load failed: ${String(err)}`));
      })
      .catch((err) => setStatusBanner(`Startup sync failed: ${String(err)}`));
  }, [bootstrap, loadBootstrap, runLiveConnectorSync]);

  const mountedRef = useRef(true);
  const freeChatSeqRef = useRef(0);
  const queueChatSeqRef = useRef(0);
  const alertThreadsSeqRef = useRef(0);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  useEffect(() => {
    void loadBootstrap().catch((err) => setStatusBanner(`Failed to load workspace: ${String(err)}`));
    void refreshPersonas().catch((err) => setStatusBanner(`Failed to load personas: ${String(err)}`));
    void refreshActiveRuns().catch(() => { /* non-fatal */ });
    void soclensApi
      .listChatSkills()
      .then((skills) => {
        if (mountedRef.current && Array.isArray(skills)) setChatSkills(skills);
      })
      .catch(() => { /* ignore */ });
  }, []);

  const refreshFreeChat = useCallback(async (channelId: string) => {
    if (!channelId) return;
    const seq = ++freeChatSeqRef.current;
    try {
      const [msgs, live] = await Promise.all([
        soclensApi.getChatMessages("channel", channelId, "default"),
        soclensApi.getLiveChatStates("channel", channelId, "default"),
      ]);
      if (!mountedRef.current || seq !== freeChatSeqRef.current || activeChannelRef.current !== channelId) {
        return;
      }
      setFreeMessages(Array.isArray(msgs) ? msgs : []);
      setFreeLiveStates(Array.isArray(live) ? live : []);
    } catch (err) {
      if (mountedRef.current && seq === freeChatSeqRef.current) {
        setStatusBanner(`Failed to refresh chat: ${String(err)}`);
      }
    }
  }, []);

  useEffect(() => {
    if (activeChannelId) void refreshFreeChat(activeChannelId);
  }, [activeChannelId, refreshFreeChat]);

  const refreshQueueChat = useCallback(async (alertId: string, threadId: string) => {
    const seq = ++queueChatSeqRef.current;
    try {
      const [msgs, live] = await Promise.all([
        soclensApi.getChatMessages("queue", alertId, threadId),
        soclensApi.getLiveChatStates("queue", alertId, threadId),
      ]);
      if (
        !mountedRef.current ||
        seq !== queueChatSeqRef.current ||
        selectedAlertIdRef.current !== alertId ||
        activeQueueThreadRef.current !== threadId
      ) {
        return;
      }
      setQueueMessages(Array.isArray(msgs) ? msgs : []);
      setQueueLiveStates(Array.isArray(live) ? live : []);
    } catch (err) {
      if (mountedRef.current && seq === queueChatSeqRef.current) {
        setStatusBanner(`Failed to refresh queue chat: ${String(err)}`);
      }
    }
  }, []);

  useEffect(() => {
    if (!selectedAlert) {
      alertThreadsSeqRef.current += 1;
      setAlertThreads([]);
      setQueueMessages([]);
      setQueueLiveStates([]);
      return;
    }
    let cancelled = false;
    const seq = ++alertThreadsSeqRef.current;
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
        void refreshQueueChat(alertId, nextThread);
      })
      .catch((err) => {
        if (!cancelled && mountedRef.current && seq === alertThreadsSeqRef.current) {
          setStatusBanner(`Failed to load alert threads: ${String(err)}`);
        }
      });
    return () => {
      cancelled = true;
    };
  }, [selectedAlert?.id, refreshQueueChat]);

  useEffect(() => {
    if (selectedAlert && activeQueueThreadId) {
      void refreshQueueChat(selectedAlert.id, activeQueueThreadId);
    }
  }, [selectedAlert?.id, activeQueueThreadId, refreshQueueChat]);

  useEffect(() => {
    let disposed = false;
    let unlistenFn: (() => void) | null = null;
    void ipcListen<WorkspaceSyncEvent>("workspace:sync_event", (evt) => {
      if (disposed || !evt) return;
      void refreshActiveRuns();

      if (
        evt.event_type === "channels_updated" ||
        evt.event_type === "channel_updated" ||
        evt.event_type === "group_updated"
      ) {
        void loadBootstrap();
        setSyncRevision((v) => v + 1);
      } else if (evt.event_type === "thread_updated") {
        const alertId = selectedAlertIdRef.current;
        if (alertId && evt.scope_id === alertId) {
          const seq = ++alertThreadsSeqRef.current;
          void soclensApi
            .getAlertThreads(alertId)
            .then((threads) => {
              if (
                !disposed &&
                mountedRef.current &&
                seq === alertThreadsSeqRef.current &&
                selectedAlertIdRef.current === alertId &&
                Array.isArray(threads)
              ) {
                setAlertThreads(threads);
              }
            })
            .catch(() => { /* ignore */ });
        }
        setSyncRevision((v) => v + 1);
      } else if (evt.event_type === "tool_config_updated") {
        setToolConfigRevision((v) => v + 1);
        void loadBootstrap();
      } else if (evt.scope_type === "knowledge" || evt.event_type === "knowledge_updated") {
        void loadPendingKnowledge();
        setSyncRevision((v) => v + 1);
      } else if (
        evt.event_type === "queue_updated" ||
        evt.event_type === "alert_updated" ||
        evt.event_type === "policy_updated" ||
        evt.event_type === "settings_updated"
      ) {
        void loadBootstrap();
      }

      if (evt.scope_type === "channel") {
        setSyncRevision((v) => v + 1);
        const chId = activeChannelRef.current;
        const isFocusedChannel =
          activeViewRef.current === "free-chat" &&
          Boolean(evt.scope_id) &&
          evt.scope_id === chId &&
          focusedQueueContextRef.current === null;
        if (evt.event_type === "chat_message_created" && evt.scope_id) {
          if (isFocusedChannel) {
            void soclensApi.markChannelRead(evt.scope_id).catch(() => {});
            setBootstrap((prev) =>
              prev
                ? {
                    ...prev,
                    channels: prev.channels.map((c) =>
                      c.id === evt.scope_id ? { ...c, unread_count: 0 } : c,
                    ),
                  }
                : prev,
            );
          } else {
            setBootstrap((prev) =>
              prev
                ? {
                    ...prev,
                    channels: prev.channels.map((c) =>
                      c.id === evt.scope_id
                        ? { ...c, unread_count: (c.unread_count ?? 0) + 1 }
                        : c,
                    ),
                  }
                : prev,
            );
          }
        }
        if (chId && (!evt.scope_id || evt.scope_id === chId)) void refreshFreeChat(chId);
      } else if (evt.scope_type === "queue") {
        setSyncRevision((v) => v + 1);
        const alertId = selectedAlertIdRef.current;
        const activeThread = activeQueueThreadRef.current;
        if (alertId && evt.scope_id === alertId && (!evt.sub_id || evt.sub_id === activeThread)) {
          void refreshQueueChat(alertId, activeThread);
        }
      }
    })
      .then((unlisten) => {
        if (disposed) unlisten();
        else unlistenFn = unlisten;
      })
      .catch((err) => {
        if (!disposed && mountedRef.current) {
          setStatusBanner(`Workspace event subscription failed: ${String(err)}`);
        }
      });
    return () => {
      disposed = true;
      unlistenFn?.();
    };
  }, [loadBootstrap, loadPendingKnowledge, refreshActiveRuns, refreshFreeChat, refreshQueueChat]);

  const handleNavigate = useCallback((target: NavigationTarget) => {
    userNavigatedRef.current = true;
    const resolved = resolveNavigationForRole(target, isAdminRef.current);
    if (resolved.view === "settings") {
      if (resolved.settingsSection !== undefined || resolved.integrationId !== undefined) {
        setSettingsSection(resolved.settingsSection);
        setSettingsIntegrationId(resolved.integrationId ?? null);
        setNavRevision((v) => v + 1);
      } else {
        setSettingsSection(undefined);
        setSettingsIntegrationId(null);
      }
    }
    if (resolved.view === "tools") {
      if (resolved.toolsTab !== undefined || resolved.osintIndicator !== undefined) {
        setToolsTab(resolved.toolsTab);
        if (resolved.osintIndicator !== undefined) setOsintIndicator(resolved.osintIndicator);
        setNavRevision((v) => v + 1);
      } else {
        setToolsTab(undefined);
      }
    }
    setActiveView(resolved.view);
    setVerticalNavOpen(false);
  }, []);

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

  function handleReturnToQueue(ctx?: FocusedQueueContext | null) {
    const target = ctx ?? focusedQueueContext;
    if (target && bootstrap) {
      const alert = bootstrap.queue_items.find((q) => q.id === target.alertId) ?? null;
      if (alert) {
        pendingQueueThreadIdRef.current = target.threadId || null;
        setSelectedAlert(alert);
        setActiveQueueThreadId(target.threadId || "default");
      }
    }
    setActiveView("queue-chat");
    setVerticalNavOpen(false);
  }

  function handleSelectFreeChannel(id: string) {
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
  }

  async function handleSaveDesktopPrefs(prefs: AppPreferences): Promise<boolean> {
    if (!bootstrap) return false;
    try {
      const next = await soclensApi.saveSettings({
        settings: bootstrap.settings, policy: bootstrap.policy, preferences: prefs, branding: bootstrap.branding,
      });
      applyBootstrap(next);
      return true;
    } catch (err) {
      setStatusBanner(`Failed to save preferences: ${String(err)}`);
      return false;
    }
  }

  async function handleUpdatePolicy(nextPolicy: AIPolicyConfig) {
    if (!bootstrap) return;
    try {
      const next = await soclensApi.saveSettings({
        settings: bootstrap.settings, policy: nextPolicy, preferences: bootstrap.preferences, branding: bootstrap.branding,
      });
      applyBootstrap(next);
    } catch (err) {
      setStatusBanner(`Failed to update AI policy: ${String(err)}`);
    }
  }

  async function handleToggleChatVisibility(key: "show_thinking" | "show_tools" | "show_matched_findings", val: boolean) {
    if (!bootstrap) return;
    await handleSaveDesktopPrefs({ ...bootstrap.preferences, [key]: val });
  }

  async function handleSendScopedMessage(
    scopeType: "channel" | "queue",
    scopeId: string,
    subId: string,
    prompt: string,
    opts?: ChatSendOptions,
  ) {
    if (!scopeId) return;
    const errKey = `${scopeType}:${scopeId}:${subId}`;
    setChatErrors((prev) => {
      if (!(errKey in prev)) return prev;
      const next = { ...prev };
      delete next[errKey];
      return next;
    });
    const tenantId =
      scopeType === "queue"
        ? bootstrap?.queue_items.find((q) => q.id === scopeId)?.tenant_id ?? ""
        : "";
    try {
      await soclensApi.sendChatMessage(
        scopeType,
        scopeId,
        subId,
        prompt,
        tenantId,
        opts?.personaPrompt ?? "",
        opts,
      );
      setSyncRevision((v) => v + 1);
      if (scopeType === "channel" && scopeId === activeChannelRef.current) {
        await refreshFreeChat(scopeId);
      }
      if (scopeType === "queue" && scopeId === selectedAlertIdRef.current) {
        await refreshQueueChat(scopeId, subId);
      }
      if (scopeType === "channel") {
        const ch = bootstrap?.channels.find((c) => c.id === scopeId);
        if (ch && !ch.title_locked && !ch.auto_named) {
          void loadBootstrap();
        }
      }
      void refreshActiveRuns();
    } catch (err) {
      const msg = String(err);
      setChatErrors((prev) => ({ ...prev, [errKey]: msg }));
      setStatusBanner(`Chat send failed: ${msg}`);
    }
  }

  async function handleSendFreeChat(prompt: string, opts?: ChatSendOptions) {
    let targetId = activeChannelId;
    if (!targetId) {
      const created = await handleNewThread();
      if (!created?.id) return;
      targetId = created.id;
      setActiveChannelId(targetId);
    }
    await handleSendScopedMessage("channel", targetId, "default", prompt, opts);
  }

  async function handleSendQueueChat(prompt: string, opts?: ChatSendOptions) {
    if (!selectedAlert) return;
    await handleSendScopedMessage("queue", selectedAlert.id, activeQueueThreadId, prompt, opts);
  }

  async function handleStopRun(runId: string) {
    try {
      await soclensApi.stopAiRun(runId);
      setStatusBanner(`Stop signal sent for AI run ${runId.slice(0, 12)}.`);
    } catch (err) {
      setStatusBanner(`Failed to stop AI run ${runId.slice(0, 12)}: ${String(err)}`);
    } finally {
      await refreshActiveRuns();
      setSyncRevision((v) => v + 1);
      if (activeChannelId) void refreshFreeChat(activeChannelId);
      if (selectedAlert) void refreshQueueChat(selectedAlert.id, activeQueueThreadId);
    }
  }

  function handleJumpToRun(run: ActiveRunInfo) {
    if (run.scope_type === "queue" && bootstrap) {
      const targetAlert = bootstrap.queue_items.find((q) => q.id === run.scope_id) ?? null;
      if (targetAlert) setSelectedAlert(targetAlert);
      if (run.sub_id) setActiveQueueThreadId(run.sub_id);
      setActiveView("queue-chat");
      return;
    }
    if (run.scope_id) setActiveChannelId(run.scope_id);
    setActiveView("free-chat");
  }

  async function handleNewThread(groupId?: string | null) {
    const created = await soclensApi.createChannel(
      "New Chat",
      "hunt_channel",
      "",
      false,
      "private",
      undefined,
      groupId,
    );
    await loadBootstrap();
    if (created?.id) setActiveChannelId(created.id);
    return created;
  }

  async function handleDeleteThread(id: string) {
    await soclensApi.deleteChannel(id);
    if (activeChannelRef.current === id) {
      setActiveChannelId("");
      setFreeMessages([]);
      setFreeLiveStates([]);
    }
    await loadBootstrap();
    setSyncRevision((v) => v + 1);
  }

  async function handleClearThread(id: string) {
    await soclensApi.clearChannelMessages(id);
    if (activeChannelRef.current === id) {
      await refreshFreeChat(id);
    }
    setSyncRevision((v) => v + 1);
  }

  async function handleDuplicateThread(id: string) {
    const created = await soclensApi.duplicateChannel(id);
    await loadBootstrap();
    if (created?.id) setActiveChannelId(created.id);
    setSyncRevision((v) => v + 1);
  }

  async function handlePinThread(id: string, pinned: boolean) {
    await soclensApi.setChannelPinned(id, pinned);
    await loadBootstrap();
    setSyncRevision((v) => v + 1);
  }

  async function handleCreateQueueThread() {
    if (!selectedAlert) return;
    const created = await soclensApi.createAlertThread(selectedAlert.id, `Triage Thread #${alertThreads.length + 1}`);
    setAlertThreads((prev) => [...prev, created]);
    setActiveQueueThreadId(created.id);
  }

  async function handleDeleteQueueThread(threadId: string) {
    await soclensApi.deleteAlertThread(threadId);
    if (selectedAlert) {
      const threads = await soclensApi.getAlertThreads(selectedAlert.id);
      const safe = Array.isArray(threads) ? threads : [];
      setAlertThreads(safe);
      if (activeQueueThreadRef.current === threadId) {
        const nextThread = safe[0]?.id ?? "default";
        setActiveQueueThreadId(nextThread);
        await refreshQueueChat(selectedAlert.id, nextThread);
      }
    }
    setSyncRevision((v) => v + 1);
  }

  async function handleAssignToSelf(alertId: string) {
    try {
      const updated = await soclensApi.assignAlertToSelf(alertId);
      if (updated && typeof updated === "object" && "id" in updated) {
        handleAlertMutated(updated);
      }
      await loadBootstrap();
      setStatusBanner(`Assigned ${updated?.external_id || alertId} to ${updated?.assignee || "self"}.`);
    } catch (err) {
      setStatusBanner(`Assign to self failed: ${String(err)}`);
      throw err;
    }
  }

  async function handlePivotToHunt(query: string) {
    let targetId = activeChannelId;
    if (!targetId && bootstrap) {
      const created = await soclensApi.createChannel(`IOC Pivot #${bootstrap.channels.length + 1}`, "hunt_channel", "Pivoted Queue Investigation", true);
      await loadBootstrap();
      targetId = created.id;
      setActiveChannelId(created.id);
    }
    setActiveView("free-chat");
    if (targetId) {
      await soclensApi.sendChatMessage("channel", targetId, "default", query, "", "");
      await refreshFreeChat(targetId);
    }
  }

  async function handleTeachFromAlert(entry: { tenantId: string; title: string; lesson: string }) {
    const tenantField = bootstrap?.policy.env_tenant_fields[0] ?? "tenant";
    await soclensApi.addKnowledgeEntry({
      tenantId: entry.tenantId, tenantField, category: "takeaway", title: entry.title, lesson: entry.lesson,
      tags: ["queue-triage"], status: "pending",
    });
    await loadPendingKnowledge();
    setStatusBanner(`Staged SOC Knowledge lesson: ${entry.title}`);
  }

  async function handleUseInThreatHunt(lessonText: string) {
    setActiveView("free-chat");
    if (activeChannelId) await handleSendFreeChat(lessonText);
  }

  if (!bootstrap) {
    return (
      <div className="flex h-full w-full flex-col items-center justify-center gap-3 bg-background p-6 text-xs text-muted-foreground">
        {bootstrapError ? (
          <div className="max-w-lg space-y-3 rounded-lg border border-destructive/60 bg-card p-4 text-foreground shadow-lg">
            <div className="font-semibold text-destructive-bright">
              Failed to initialize SOCLens Desktop
            </div>
            <div className="break-words font-mono text-[11px] text-muted-foreground">
              {bootstrapError}
            </div>
            <div className="flex flex-wrap gap-2">
              <Button size="sm" onClick={() => void loadBootstrap()}>
                Retry Bootstrap
              </Button>
              <Button
                variant="outline"
                size="sm"
                onClick={() =>
                  void soclensApi
                    .configureDatabaseBackend(undefined)
                    .then(() => loadBootstrap())
                    .catch((e) => setBootstrapError(String(e)))
                }
              >
                Fallback to Local SQLite
              </Button>
            </div>
          </div>
        ) : (
          <span>Loading SOCLens Native Desktop...</span>
        )}
      </div>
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

      {statusBanner && (
        <div
          role="status"
          className={
            isErrorBannerMessage(statusBanner)
              ? "flex items-center justify-between border-b border-destructive/60 bg-destructive-bg/40 px-4 py-1.5 text-xs text-destructive-bright"
              : "flex items-center justify-between border-b border-border bg-bar px-4 py-1.5 text-xs text-foreground"
          }
        >
          <span>{statusBanner}</span>
          <Button variant="ghost" size="xs" onClick={() => setStatusBanner("")}>Dismiss</Button>
        </div>
      )}

      <main data-testid="app-main" className="min-h-0 flex-1 overflow-hidden">
        {activeView === "free-chat" && (
          <FreeChatView
            channels={bootstrap.channels ?? []}
            chatGroups={bootstrap.chat_groups ?? []}
            currentAnalystId={bootstrap.identity?.analyst_id ?? ""}
            activeThreadId={activeChannelId}
            messages={freeMessages}
            liveStates={freeLiveStates}
            showThinking={bootstrap.preferences.show_thinking}
            showTools={bootstrap.preferences.show_tools}
            showMatchedFindings={bootstrap.preferences.show_matched_findings}
            killSwitchEngaged={bootstrap.policy.kill_switch_engaged}
            pendingKnowledgeCount={pendingKnowledgeCount}
            discoveredTenants={bootstrap.discovered_tenants}
            settings={bootstrap.settings}
            personas={personas}
            chatSkills={chatSkills}
            activeRuns={activeRuns}
            availableTools={availableTools}
            enabledIntegrations={bootstrap.enabled_integrations}
            configuredSecrets={bootstrap.configured_secrets}
            syncRevision={syncRevision}
            toolConfigRevision={toolConfigRevision}
            pendingTileTarget={pendingTileTarget}
            inlineError={chatErrors[`channel:${activeChannelId}:default`] ?? null}
            chatErrors={chatErrors}
            onConsumePendingTile={() => setPendingTileTarget(null)}
            onFocusedQueueContextChange={setFocusedQueueContext}
            onReturnToQueue={handleReturnToQueue}
            onSelectThread={handleSelectFreeChannel}
            onNewThread={(gid) => handleNewThread(gid)}
            onDeleteThread={handleDeleteThread}
            onClearThread={handleClearThread}
            onDuplicateThread={handleDuplicateThread}
            onPinThread={handlePinThread}
            onSendMessage={(prompt: string, opts?: ChatSendOptions) => handleSendFreeChat(prompt, opts)}
            onSendScopedMessage={handleSendScopedMessage}
            onStopRun={(runId: string) => handleStopRun(runId)}
            onTyping={(active) => { if (activeChannelId) void soclensApi.updateTypingPresence("channel", activeChannelId, "default", active); }}
            onScopedTyping={(st, sid, sub, active) => {
              if (sid) void soclensApi.updateTypingPresence(st, sid, sub, active);
            }}
            onToggleVisibility={(k, v) => void handleToggleChatVisibility(k, v)}
            onBootstrapRefresh={loadBootstrap}
            onOpenView={setActiveView}
            onInspectRunInLogs={(runId?: string) => { setLogsRunFilter(runId); setActiveView("logs"); }}
          />
        )}

        {activeView === "queue-chat" && (
          <QueueCloseoutView
            items={bootstrap.queue_items}
            availableTools={availableTools}
            enabledIntegrations={bootstrap.enabled_integrations}
            configuredSecrets={bootstrap.configured_secrets}
            selectedAlert={selectedAlert}
            threads={alertThreads}
            activeThreadId={activeQueueThreadId}
            messages={queueMessages}
            liveStates={queueLiveStates}
            showThinking={bootstrap.preferences.show_thinking}
            showTools={bootstrap.preferences.show_tools}
            showMatchedFindings={bootstrap.preferences.show_matched_findings}
            killSwitchEngaged={bootstrap.policy.kill_switch_engaged}
            settings={bootstrap.settings}
            personas={personas}
            chatSkills={chatSkills}
            activeRuns={activeRuns}
            toolConfigRevision={toolConfigRevision}
            inlineError={
              selectedAlert
                ? (chatErrors[`queue:${selectedAlert.id}:${activeQueueThreadId}`] ?? null)
                : null
            }
            onSelectAlert={setSelectedAlert}
            onCloseDrawer={() => setSelectedAlert(null)}
            onSelectThread={setActiveQueueThreadId}
            onCreateThread={() => void handleCreateQueueThread()}
            onDeleteThread={handleDeleteQueueThread}
            onSendMessage={(prompt: string, opts?: ChatSendOptions) => handleSendQueueChat(prompt, opts)}
            onSendAlertMessage={(alertId: string, threadId: string, prompt: string, opts?: ChatSendOptions) =>
              handleSendScopedMessage("queue", alertId, threadId || "default", prompt, opts)
            }
            onStopRun={(runId: string) => handleStopRun(runId)}
            onTyping={(active) => { if (selectedAlert) void soclensApi.updateTypingPresence("queue", selectedAlert.id, activeQueueThreadId, active); }}
            onToggleVisibility={(k: "show_thinking" | "show_tools" | "show_matched_findings", v: boolean) => void handleToggleChatVisibility(k, v)}
            onCloseout={async (alertId, status, disposition, comment) => {
              await soclensApi.closeoutAlert(alertId, status, disposition, comment);
              await loadBootstrap();
              setStatusBanner(`Alert ${alertId} updated (${status} / ${disposition}).`);
            }}
            onAssignToSelf={handleAssignToSelf}
            onPivotToHunt={handlePivotToHunt}
            onTeachFromAlert={handleTeachFromAlert}
            onSynced={() => void loadBootstrap()}
            onStatus={setStatusBanner}
            onOpenInTileWorkspace={(alertId, threadId, title) => {
              setPendingTileTarget({ scopeType: "queue", scopeId: alertId, subId: threadId, title });
              setActiveView("free-chat");
            }}
            onOpenView={setActiveView}
            onPivotToOsint={(ind) => handleNavigate({ view: "tools", toolsTab: "osint", osintIndicator: ind })}
            uiZoom={uiZoom}
            currentAnalystId={bootstrap.identity?.analyst_id ?? ""}
            providers={queueActions.providers}
            queueUiPrefs={queueActions.queueUiPrefs}
            onUpdateQueueUiPrefs={queueActions.updateQueueUiPrefs}
            triagingAlertIds={queueActions.triagingAlertIds}
            onRunAiTriage={queueActions.runAiTriage}
            onRefineCloseoutNote={queueActions.refineCloseoutNote}
            onExecuteProviderAction={queueActions.executeProviderAction}
            onBulkCloseout={queueActions.bulkCloseoutAlerts}
            onFindSimilarAlerts={queueActions.findSimilarAlerts}
            onRefreshProviders={queueActions.refreshProviders}
            onFetchAlertNotes={queueActions.fetchAlertNotes}
            onAddAlertNote={queueActions.addAlertNote}
          />
        )}

        {activeView === "settings" && (
          <SettingsView
            bootstrap={bootstrap}
            activeThemeId={activeThemeId}
            themeControls={{
              ...themeControls,
              onSaveOrg: isAdmin ? themeControls.onSaveOrg : undefined,
              onDeleteOrg: isAdmin ? themeControls.onDeleteOrg : undefined,
            }}
            preferences={bootstrap.preferences}
            policy={bootstrap.policy}
            branding={bootstrap.branding}
            settings={bootstrap.settings}
            isAdmin={isAdmin}
            personas={personas}
            providers={queueActions.providers}
            uiZoom={uiZoom}
            textScale={textScale}
            initialSection={settingsSection}
            initialIntegrationId={settingsIntegrationId}
            navigationRevision={navRevision}
            onSelectTheme={(id) => void handleSelectTheme(id)}
            onChangeUiZoom={(z) => void handleChangeUiZoom(z)}
            onChangeTextScale={(s) => void handleChangeTextScale(s)}
            onResetDisplayScale={() => void handleResetDisplayScale()}
            onSaveDesktopPrefs={handleSaveDesktopPrefs}
            onSettingsUpdated={async () => { await loadBootstrap(); }}
            onBootstrapUpdated={applyBootstrap}
            onRefreshPersonas={refreshPersonas}
            onSaveCustomProvider={queueActions.saveCustomProvider}
            onDeleteCustomProvider={queueActions.deleteCustomProvider}
            onStatus={setStatusBanner}
          />
        )}

        {activeView === "tools" && (
          <ToolsView
            initialTab={toolsTab}
            initialIndicator={osintIndicator}
            navigationRevision={navRevision}
            queueItems={bootstrap.queue_items}
            onOpenAlert={(alertId) => { const found = bootstrap.queue_items.find((q) => q.id === alertId); if (found) setSelectedAlert(found); handleNavigate({ view: "queue-chat" }); }}
            onPivotToHunt={(prompt) => void handleUseInThreatHunt(prompt)}
            onStatus={setStatusBanner}
          />
        )}

        {activeView === "logs" && (
          <ForensicLogsView
            timezone={bootstrap.preferences.timezone}
            runIdFilter={logsRunFilter}
            onClearRunFilter={() => setLogsRunFilter(undefined)}
          />
        )}

        {activeView === "knowledge" && (
          <KnowledgeView
            policy={bootstrap.policy}
            discoveredTenants={bootstrap.discovered_tenants}
            isAdmin={isAdmin}
            timezone={bootstrap.preferences.timezone}
            onUpdatePolicy={handleUpdatePolicy}
            onRefreshBootstrap={async () => { await loadBootstrap(); }}
            onStatus={setStatusBanner}
            onOpenView={setActiveView}
            onOpenAlert={(alertId) => { const found = bootstrap.queue_items.find((q) => q.id === alertId); if (found) setSelectedAlert(found); handleNavigate({ view: "queue-chat" }); }}
            onPivotToOsint={(ind) => handleNavigate({ view: "tools", toolsTab: "osint", osintIndicator: ind })}
            onUseInThreatHunt={handleUseInThreatHunt}
          />
        )}
      </main>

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
          void handleNewThread();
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
