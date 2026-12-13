import {
  useCallback,
  useRef,
  useState,
  type Dispatch,
  type MutableRefObject,
  type SetStateAction,
} from "react";
import { createIpcChannel, formatIpcError, soclensApi } from "../ipc/client";
import type {
  BootstrapState,
  ChatMessage,
  ChatSendOptions,
  ChatStreamEvent,
  LiveChatState,
} from "../types";

export interface UseChatMessagingOptions {
  mountedRef: MutableRefObject<boolean>;
  bootstrap: BootstrapState | null;
  activeChannelRef: MutableRefObject<string>;
  selectedAlertIdRef: MutableRefObject<string>;
  activeQueueThreadRef: MutableRefObject<string>;
  setStatusBanner: (msg: string) => void;
  setSyncRevision: Dispatch<SetStateAction<number>>;
  loadBootstrap: () => Promise<void>;
  refreshActiveRuns: () => Promise<void>;
}

function upsertStreamingLiveState(
  prev: LiveChatState[],
  scopeType: "channel" | "queue",
  scopeId: string,
  subId: string,
  analyst: string,
  question: string,
  updater: (current: LiveChatState) => LiveChatState,
): LiveChatState[] {
  const idx = prev.findIndex(
    (s) =>
      s.scope_type === scopeType &&
      s.scope_id === scopeId &&
      s.sub_id === subId &&
      s.kind === "stream",
  );
  const base: LiveChatState =
    idx >= 0
      ? prev[idx]
      : {
          scope_type: scopeType,
          scope_id: scopeId,
          sub_id: subId,
          kind: "stream",
          status: "running",
          analyst,
          question,
          thinking: [],
          content: "",
          tool_events: [],
          run_id: `stream:${scopeType}:${scopeId}:${subId}`,
          updated_at: new Date().toISOString(),
        };
  const updated = updater({ ...base, updated_at: new Date().toISOString() });
  if (idx >= 0) {
    const next = [...prev];
    next[idx] = updated;
    return next;
  }
  return [...prev, updated];
}

function removeStreamingLiveState(
  prev: LiveChatState[],
  scopeType: "channel" | "queue",
  scopeId: string,
  subId: string,
): LiveChatState[] {
  const next = prev.filter(
    (s) =>
      !(
        s.scope_type === scopeType &&
        s.scope_id === scopeId &&
        s.sub_id === subId &&
        s.kind === "stream"
      ),
  );
  return next.length === prev.length ? prev : next;
}

function appendMessageDeduped(prev: ChatMessage[], msg: ChatMessage): ChatMessage[] {
  if (prev.some((m) => m.id === msg.id)) return prev;
  return [...prev, msg];
}

export function useChatMessaging({
  mountedRef,
  bootstrap,
  activeChannelRef,
  selectedAlertIdRef,
  activeQueueThreadRef,
  setStatusBanner,
  setSyncRevision,
  loadBootstrap,
  refreshActiveRuns,
}: UseChatMessagingOptions) {
  const [freeMessages, setFreeMessages] = useState<ChatMessage[]>([]);
  const [freeLiveStates, setFreeLiveStates] = useState<LiveChatState[]>([]);
  const [queueMessages, setQueueMessages] = useState<ChatMessage[]>([]);
  const [queueLiveStates, setQueueLiveStates] = useState<LiveChatState[]>([]);
  const [chatErrors, setChatErrors] = useState<Record<string, string>>({});

  const freeChatSeqRef = useRef(0);
  const queueChatSeqRef = useRef(0);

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
          setStatusBanner(`Failed to refresh chat: ${formatIpcError(err)}`);
        }
      }
    },
    [activeChannelRef, mountedRef, setStatusBanner],
  );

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
          setStatusBanner(`Failed to refresh queue chat: ${formatIpcError(err)}`);
        }
      }
    },
    [activeQueueThreadRef, mountedRef, selectedAlertIdRef, setStatusBanner],
  );

  const handleSendScopedMessage = useCallback(
    async (
      scopeType: "channel" | "queue",
      scopeId: string,
      subId: string,
      prompt: string,
      opts?: ChatSendOptions,
    ) => {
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
      const analyst = bootstrap?.identity?.analyst_id ?? "analyst";
      const setMessages = scopeType === "channel" ? setFreeMessages : setQueueMessages;
      const setLiveStates = scopeType === "channel" ? setFreeLiveStates : setQueueLiveStates;

      let receivedStreamDone = false;
      let receivedStreamError = false;
      const streamChannel = createIpcChannel<ChatStreamEvent>((evt) => {
        if (!mountedRef.current || !evt) return;
        const isCurrentTarget =
          scopeType === "channel"
            ? activeChannelRef.current === scopeId
            : selectedAlertIdRef.current === scopeId && activeQueueThreadRef.current === subId;
        if (!isCurrentTarget) return;

        switch (evt.type) {
          case "thinking":
            setLiveStates((prev) =>
              upsertStreamingLiveState(prev, scopeType, scopeId, subId, analyst, prompt, (cur) => ({
                ...cur,
                thinking: [...cur.thinking, evt.data],
              })),
            );
            break;
          case "token":
            setLiveStates((prev) =>
              upsertStreamingLiveState(prev, scopeType, scopeId, subId, analyst, prompt, (cur) => ({
                ...cur,
                content: cur.content + evt.data,
              })),
            );
            break;
          case "tool_trace":
            setLiveStates((prev) =>
              upsertStreamingLiveState(prev, scopeType, scopeId, subId, analyst, prompt, (cur) => ({
                ...cur,
                tool_events: [...cur.tool_events, evt.data],
              })),
            );
            break;
          case "done":
            receivedStreamDone = true;
            setLiveStates((prev) => removeStreamingLiveState(prev, scopeType, scopeId, subId));
            if (evt.data) {
              setMessages((prev) => appendMessageDeduped(prev, evt.data));
            }
            break;
          case "error":
            receivedStreamError = true;
            setLiveStates((prev) => removeStreamingLiveState(prev, scopeType, scopeId, subId));
            {
              const msg = evt.data?.message || "Streaming error";
              setChatErrors((prev) => ({ ...prev, [errKey]: msg }));
              setStatusBanner(`Chat send failed: ${msg}`);
            }
            break;
          case "matched_finding":
          case "sigma_card":
            // Streamed metadata is included on the final persisted ChatMessage in "done"
            break;
        }
      });

      try {
        const result = await soclensApi.sendChatMessage(
          scopeType,
          scopeId,
          subId,
          prompt,
          tenantId,
          opts?.personaPrompt ?? "",
          opts,
          streamChannel,
        );
        setLiveStates((prev) => removeStreamingLiveState(prev, scopeType, scopeId, subId));

        if (!receivedStreamDone && !receivedStreamError) {
          if (result && typeof result === "object" && "id" in result) {
            const isCurrentTarget =
              scopeType === "channel"
                ? activeChannelRef.current === scopeId
                : selectedAlertIdRef.current === scopeId && activeQueueThreadRef.current === subId;
            if (isCurrentTarget) {
              setMessages((prev) => appendMessageDeduped(prev, result));
            }
          } else {
            if (scopeType === "channel" && scopeId === activeChannelRef.current) {
              await refreshFreeChat(scopeId);
            }
            if (scopeType === "queue" && scopeId === selectedAlertIdRef.current) {
              await refreshQueueChat(scopeId, subId);
            }
          }
        }
        if (scopeType === "channel") {
          const ch = bootstrap?.channels.find((c) => c.id === scopeId);
          if (ch && !ch.title_locked && !ch.auto_named) {
            void loadBootstrap();
          }
        }
        void refreshActiveRuns();
      } catch (err) {
        setLiveStates((prev) => removeStreamingLiveState(prev, scopeType, scopeId, subId));
        const msg = formatIpcError(err);
        setChatErrors((prev) => ({ ...prev, [errKey]: msg }));
        setStatusBanner(`Chat send failed: ${msg}`);
      }
    },
    [
      activeChannelRef,
      activeQueueThreadRef,
      bootstrap?.channels,
      bootstrap?.identity?.analyst_id,
      bootstrap?.queue_items,
      loadBootstrap,
      mountedRef,
      refreshActiveRuns,
      refreshFreeChat,
      refreshQueueChat,
      selectedAlertIdRef,
      setStatusBanner,
    ],
  );

  const handleStopRun = useCallback(
    async (runId: string) => {
      try {
        await soclensApi.stopAiRun(runId);
        setStatusBanner(`Stop signal sent for AI run ${runId.slice(0, 12)}.`);
      } catch (err) {
        setStatusBanner(`Failed to stop AI run ${runId.slice(0, 12)}: ${formatIpcError(err)}`);
      } finally {
        await refreshActiveRuns();
        setSyncRevision((v) => v + 1);
        if (activeChannelRef.current) void refreshFreeChat(activeChannelRef.current);
        if (selectedAlertIdRef.current) {
          void refreshQueueChat(selectedAlertIdRef.current, activeQueueThreadRef.current);
        }
      }
    },
    [
      activeChannelRef,
      activeQueueThreadRef,
      refreshActiveRuns,
      refreshFreeChat,
      refreshQueueChat,
      selectedAlertIdRef,
      setStatusBanner,
      setSyncRevision,
    ],
  );

  return {
    freeMessages,
    setFreeMessages,
    freeLiveStates,
    setFreeLiveStates,
    queueMessages,
    setQueueMessages,
    queueLiveStates,
    setQueueLiveStates,
    chatErrors,
    refreshFreeChat,
    refreshQueueChat,
    handleSendScopedMessage,
    handleStopRun,
  };
}
