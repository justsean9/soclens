import { useEffect, type Dispatch, type RefObject, type SetStateAction } from "react";
import { ipcListen, soclensApi } from "../ipc/client";
import type { AlertTriageThread, BootstrapState, ViewId, WorkspaceSyncEvent } from "../types";

export interface UseWorkspaceSyncEventsOptions {
  mountedRef: RefObject<boolean>;
  activeViewRef: RefObject<ViewId>;
  activeChannelRef: RefObject<string>;
  focusedQueueContextRef: RefObject<unknown>;
  selectedAlertIdRef: RefObject<string>;
  activeQueueThreadRef: RefObject<string>;
  alertThreadsSeqRef: RefObject<number>;
  setBootstrap: Dispatch<SetStateAction<BootstrapState | null>>;
  setAlertThreads: Dispatch<SetStateAction<AlertTriageThread[]>>;
  setSyncRevision: Dispatch<SetStateAction<number>>;
  setToolConfigRevision: Dispatch<SetStateAction<number>>;
  setStatusBanner: (msg: string) => void;
  loadBootstrap: () => Promise<void>;
  loadPendingKnowledge: () => Promise<void>;
  refreshSavedCommands?: () => Promise<void>;
  refreshActiveRuns: () => Promise<void>;
  refreshFreeChat: (channelId: string) => Promise<void>;
  refreshQueueChat: (alertId: string, threadId: string) => Promise<void>;
  onSettingsSynced?: () => void;
}

export function useWorkspaceSyncEvents({
  mountedRef,
  activeViewRef,
  activeChannelRef,
  focusedQueueContextRef,
  selectedAlertIdRef,
  activeQueueThreadRef,
  alertThreadsSeqRef,
  setBootstrap,
  setAlertThreads,
  setSyncRevision,
  setToolConfigRevision,
  setStatusBanner,
  loadBootstrap,
  loadPendingKnowledge,
  refreshSavedCommands,
  refreshActiveRuns,
  refreshFreeChat,
  refreshQueueChat,
  onSettingsSynced,
}: UseWorkspaceSyncEventsOptions) {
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
            .catch(() => {
              /* ignore */
            });
        }
        setSyncRevision((v) => v + 1);
      } else if (evt.event_type === "tool_config_updated") {
        setToolConfigRevision((v) => v + 1);
        void loadBootstrap();
      } else if (evt.scope_type === "knowledge" || evt.event_type === "knowledge_updated") {
        void loadPendingKnowledge();
        setSyncRevision((v) => v + 1);
      } else if (evt.event_type === "saved_commands_updated" || evt.scope_type === "saved_command") {
        void refreshSavedCommands?.();
        setSyncRevision((v) => v + 1);
      } else if (
        evt.event_type === "queue_updated" ||
        evt.event_type === "alert_updated" ||
        evt.event_type === "policy_updated" ||
        evt.event_type === "settings_updated" ||
        evt.event_type === "resync"
      ) {
        void loadBootstrap();
        if (
          evt.event_type === "settings_updated" ||
          evt.event_type === "policy_updated" ||
          evt.event_type === "resync"
        ) {
          onSettingsSynced?.();
        }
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
    alertThreadsSeqRef,
    focusedQueueContextRef,
    loadBootstrap,
    loadPendingKnowledge,
    refreshSavedCommands,
    mountedRef,
    onSettingsSynced,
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
}
