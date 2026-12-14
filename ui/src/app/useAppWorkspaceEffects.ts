import { type Dispatch, type MutableRefObject, type SetStateAction, useCallback, useEffect, useRef } from "react";
import { ipcListen, soclensApi } from "../ipc/client";
import { computeKeyReadiness, formatSyncReportSummary } from "../lib/settingsUtils";
import type {
  ActiveRunInfo,
  AlertQueueItem,
  AlertTriageThread,
  BootstrapState,
  ChatMessage,
  ChatSkillDefinition,
  FocusedQueueContext,
  LiveChatState,
  Persona,
  ViewId,
  WorkspaceSyncEvent,
} from "../types";

interface UseAppWorkspaceEffectsParams {
  bootstrap: BootstrapState | null;
  activeView: ViewId;
  activeChannelId: string;
  selectedAlert: AlertQueueItem | null;
  activeQueueThreadId: string;
  focusedQueueContext: FocusedQueueContext | null;
  activeViewRef: MutableRefObject<ViewId>;
  activeChannelRef: MutableRefObject<string>;
  focusedQueueContextRef: MutableRefObject<FocusedQueueContext | null>;
  pendingQueueThreadIdRef: MutableRefObject<string | null>;
  selectedAlertIdRef: MutableRefObject<string>;
  activeQueueThreadRef: MutableRefObject<string>;
  bootstrapAppliedRef: MutableRefObject<boolean>;
  restoredAlertIdRef: MutableRefObject<string | null>;
  setBootstrap: Dispatch<SetStateAction<BootstrapState | null>>;
  setBootstrapError: Dispatch<SetStateAction<string>>;
  setStatusBanner: Dispatch<SetStateAction<string>>;
  setRefreshingWorkspace: Dispatch<SetStateAction<boolean>>;
  setPendingKnowledgeCount: Dispatch<SetStateAction<number>>;
  setPersonas: Dispatch<SetStateAction<Persona[]>>;
  setChatSkills: Dispatch<SetStateAction<ChatSkillDefinition[]>>;
  setActiveRuns: Dispatch<SetStateAction<ActiveRunInfo[]>>;
  setActiveChannelId: Dispatch<SetStateAction<string>>;
  setSelectedAlert: Dispatch<SetStateAction<AlertQueueItem | null>>;
  setAlertThreads: Dispatch<SetStateAction<AlertTriageThread[]>>;
  setActiveQueueThreadId: Dispatch<SetStateAction<string>>;
  setFreeMessages: Dispatch<SetStateAction<ChatMessage[]>>;
  setFreeLiveStates: Dispatch<SetStateAction<LiveChatState[]>>;
  setQueueMessages: Dispatch<SetStateAction<ChatMessage[]>>;
  setQueueLiveStates: Dispatch<SetStateAction<LiveChatState[]>>;
  setSyncRevision: Dispatch<SetStateAction<number>>;
  setToolConfigRevision: Dispatch<SetStateAction<number>>;
}

export function useAppWorkspaceEffects({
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
}: UseAppWorkspaceEffectsParams) {
  const startupSyncTriggeredRef = useRef(false);
  const mountedRef = useRef(true);
  const freeChatSeqRef = useRef(0);
  const queueChatSeqRef = useRef(0);
  const alertThreadsSeqRef = useRef(0);

  const loadPendingKnowledge = useCallback(async () => {
    try {
      const pending = await soclensApi.listKnowledge(undefined, "pending");
      setPendingKnowledgeCount(Array.isArray(pending) ? pending.length : 0);
    } catch { /* ignore */ }
  }, [setPendingKnowledgeCount]);

  const refreshPersonas = useCallback(async () => {
    try {
      const list = await soclensApi.listPersonas();
      if (Array.isArray(list)) setPersonas(list);
    } catch { /* ignore */ }
  }, [setPersonas]);

  const refreshActiveRuns = useCallback(async () => {
    try {
      const runs = await soclensApi.listActiveRuns();
      if (Array.isArray(runs)) setActiveRuns(runs);
    } catch { /* ignore */ }
  }, [setActiveRuns]);

  const applyBootstrap = useCallback(
    (state: BootstrapState) => {
      const shouldRestore = !bootstrapAppliedRef.current;
      bootstrapAppliedRef.current = true;
      setBootstrap(state);
      if (Array.isArray(state.active_runs)) setActiveRuns(state.active_runs);
      setActiveChannelId((prev) =>
        prev && state.channels.some((c) => c.id === prev) ? prev : state.channels[0]?.id ?? "",
      );
      setSelectedAlert((prev) => {
        const targetId = prev?.id ?? (shouldRestore ? restoredAlertIdRef.current : null);
        if (targetId && !prev && shouldRestore) {
          pendingQueueThreadIdRef.current = activeQueueThreadRef.current || null;
        }
        return targetId ? state.queue_items.find((q) => q.id === targetId) ?? null : null;
      });
    },
    [
      activeQueueThreadRef,
      bootstrapAppliedRef,
      pendingQueueThreadIdRef,
      restoredAlertIdRef,
      setActiveChannelId,
      setActiveRuns,
      setBootstrap,
      setSelectedAlert,
    ],
  );

  const loadBootstrap = useCallback(async () => {
    try {
      setBootstrapError("");
      const state = await soclensApi.getBootstrapState();
      applyBootstrap(state);
      void loadPendingKnowledge();
    } catch (err) {
      setBootstrapError(String(err));
    }
  }, [applyBootstrap, loadPendingKnowledge, setBootstrapError]);

  const handleAlertMutated = useCallback(
    (alert: AlertQueueItem) => {
      setSelectedAlert((prev) => (prev?.id === alert.id ? alert : prev));
      setBootstrap((prev) =>
        prev
          ? { ...prev, queue_items: prev.queue_items.map((q) => (q.id === alert.id ? alert : q)) }
          : prev,
      );
    },
    [setBootstrap, setSelectedAlert],
  );

  const runLiveConnectorSync = useCallback(
    async (silentOnZero = false) => {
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
    },
    [setStatusBanner],
  );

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
  }, [
    applyBootstrap,
    loadBootstrap,
    loadPendingKnowledge,
    refreshActiveRuns,
    refreshPersonas,
    runLiveConnectorSync,
    setRefreshingWorkspace,
    setStatusBanner,
  ]);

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
  }, [bootstrap, loadBootstrap, runLiveConnectorSync, setStatusBanner]);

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

  const refreshFreeChat = useCallback(
    async (channelId: string) => {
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
    },
    [activeChannelRef, setFreeLiveStates, setFreeMessages, setStatusBanner],
  );

  useEffect(() => {
    if (activeChannelId) void refreshFreeChat(activeChannelId);
  }, [activeChannelId, refreshFreeChat]);

  const refreshQueueChat = useCallback(
    async (alertId: string, threadId: string) => {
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
    },
    [activeQueueThreadRef, selectedAlertIdRef, setQueueLiveStates, setQueueMessages, setStatusBanner],
  );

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
        if (
          cancelled ||
          !mountedRef.current ||
          seq !== alertThreadsSeqRef.current ||
          selectedAlertIdRef.current !== alertId
        ) {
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
  }, [
    selectedAlert?.id,
    refreshQueueChat,
    pendingQueueThreadIdRef,
    selectedAlertIdRef,
    setActiveQueueThreadId,
    setAlertThreads,
    setQueueLiveStates,
    setQueueMessages,
    setStatusBanner,
  ]);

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
  }, [
    activeChannelRef,
    activeQueueThreadRef,
    activeViewRef,
    focusedQueueContextRef,
    loadBootstrap,
    loadPendingKnowledge,
    refreshActiveRuns,
    refreshFreeChat,
    refreshQueueChat,
    selectedAlertIdRef,
    setAlertThreads,
    setBootstrap,
    setStatusBanner,
    setSyncRevision,
    setToolConfigRevision,
  ]);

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
  }, [activeView, activeChannelId, focusedQueueContext, bootstrap?.channels, setBootstrap]);

  return {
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
  };
}
