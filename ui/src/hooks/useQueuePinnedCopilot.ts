import { useCallback, useEffect, useMemo, useRef, useState, type MutableRefObject } from "react";
import { formatIpcError, soclensApi } from "../ipc/client";
import { resolveProviderDescriptor } from "../lib/alertProviders";
import type {
  AlertQueueItem,
  AlertTriageThread,
  ChatMessage,
  LiveChatState,
  ProviderDescriptor,
} from "../types";

export interface UseQueuePinnedCopilotOptions {
  mountedRef: MutableRefObject<boolean>;
  items: AlertQueueItem[];
  selectedAlert: AlertQueueItem | null;
  providers: ProviderDescriptor[];
  copilotPinned: boolean;
  initialPinnedAlertId: string | null;
  initialPinnedThreadId: string;
  onStatus?: (msg: string) => void;
}

export function useQueuePinnedCopilot({
  mountedRef,
  items,
  selectedAlert,
  providers,
  copilotPinned,
  initialPinnedAlertId,
  initialPinnedThreadId,
  onStatus,
}: UseQueuePinnedCopilotOptions) {
  const [pinnedAlert, setPinnedAlert] = useState<AlertQueueItem | null>(() =>
    initialPinnedAlertId ? items.find((i) => i.id === initialPinnedAlertId) ?? null : null,
  );
  const [pinnedThreads, setPinnedThreads] = useState<AlertTriageThread[]>([]);
  const [pinnedThreadId, setPinnedThreadId] = useState(() => initialPinnedThreadId || "default");
  const [pinnedMessages, setPinnedMessages] = useState<ChatMessage[]>([]);
  const [pinnedLiveStates, setPinnedLiveStates] = useState<LiveChatState[]>([]);
  const pinnedChatSeqRef = useRef(0);

  useEffect(() => {
    if (!copilotPinned) setPinnedAlert(selectedAlert);
  }, [selectedAlert, copilotPinned]);

  const copilotAlert = useMemo(() => {
    if (!copilotPinned || !pinnedAlert) return selectedAlert;
    return items.find((i) => i.id === pinnedAlert.id) ?? pinnedAlert;
  }, [copilotPinned, pinnedAlert, selectedAlert, items]);

  const copilotProvider = useMemo(
    () => (copilotAlert ? resolveProviderDescriptor(copilotAlert.source, providers) : null),
    [copilotAlert, providers],
  );

  const isPinnedDifferent = Boolean(
    copilotPinned && copilotAlert && selectedAlert && copilotAlert.id !== selectedAlert.id,
  );

  useEffect(() => {
    if (!isPinnedDifferent || !copilotAlert) return;
    let cancelled = false;
    void soclensApi
      .getAlertThreads(copilotAlert.id)
      .then((list) => {
        if (cancelled) return;
        const safe = Array.isArray(list) ? list : [];
        setPinnedThreads(safe);
        const nextTid = safe[0]?.id ?? "default";
        setPinnedThreadId((curr) => (safe.some((t) => t.id === curr) ? curr : nextTid));
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, [isPinnedDifferent, copilotAlert?.id]);

  const refreshPinnedChat = useCallback(
    async (alertId: string, tid: string) => {
      const seq = ++pinnedChatSeqRef.current;
      try {
        const [msgs, live] = await Promise.all([
          soclensApi.getChatMessages("queue", alertId, tid),
          soclensApi.getLiveChatStates("queue", alertId, tid),
        ]);
        if (!mountedRef.current || seq !== pinnedChatSeqRef.current) return;
        setPinnedMessages(Array.isArray(msgs) ? msgs : []);
        setPinnedLiveStates(Array.isArray(live) ? live : []);
      } catch (err) {
        if (mountedRef.current && seq === pinnedChatSeqRef.current) {
          onStatus?.(`Failed to refresh pinned chat: ${formatIpcError(err)}`);
        }
      }
    },
    [mountedRef, onStatus],
  );

  useEffect(() => {
    if (!isPinnedDifferent || !copilotAlert) return;
    void refreshPinnedChat(copilotAlert.id, pinnedThreadId);
  }, [isPinnedDifferent, copilotAlert?.id, pinnedThreadId, refreshPinnedChat]);

  return {
    pinnedAlert,
    pinnedThreads,
    setPinnedThreads,
    pinnedThreadId,
    setPinnedThreadId,
    pinnedMessages,
    pinnedLiveStates,
    copilotAlert,
    copilotProvider,
    isPinnedDifferent,
    refreshPinnedChat,
  };
}
