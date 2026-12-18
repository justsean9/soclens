import {
  useCallback,
  useRef,
  useState,
  type Dispatch,
  type RefObject,
  type SetStateAction,
} from "react";
import { createIpcChannel, formatIpcError, soclensApi } from "../ipc/client";
import { maskOptimisticPrompt } from "../lib/promptRedaction";

export { maskOptimisticPrompt };
import type {
  BootstrapState,
  ChatMessage,
  ChatSendOptions,
  ChatStreamEvent,
  LiveChatState,
} from "../types";

export interface UseChatMessagingOptions {
  mountedRef: RefObject<boolean>;
  bootstrap: BootstrapState | null;
  activeChannelRef: RefObject<string>;
  selectedAlertIdRef: RefObject<string>;
  activeQueueThreadRef: RefObject<string>;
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

interface InFlightTurnMeta {
  optimisticId: string;
  scopeKey: string;
  scopeType: "channel" | "queue";
  scopeId: string;
  subId: string;
  baselineCount: number;
}



function appendMessageDeduped(prev: ChatMessage[], msg: ChatMessage): ChatMessage[] {
  if (prev.some((m) => m.id === msg.id)) return prev;
  return [...prev, msg];
}

function isSameScope(
  m: Pick<ChatMessage, "scope_type" | "scope_id" | "sub_id">,
  scopeType: "channel" | "queue",
  scopeId: string,
  subId: string,
): boolean {
  return m.scope_type === scopeType && m.scope_id === scopeId && m.sub_id === subId;
}

function normalizeFetchedScopeMessages(
  raw: unknown,
  scopeType: "channel" | "queue",
  scopeId: string,
  subId: string,
): ChatMessage[] {
  if (!Array.isArray(raw)) return [];
  return (raw as ChatMessage[])
    .map((m) => ({
      ...m,
      scope_type: m.scope_type ?? scopeType,
      scope_id: m.scope_id ?? scopeId,
      sub_id: m.sub_id ?? subId,
    }))
    .filter((m) => isSameScope(m, scopeType, scopeId, subId));
}

function reconcileScopedMessages(
  prev: ChatMessage[],
  persisted: ChatMessage[],
  scopeType: "channel" | "queue",
  scopeId: string,
  subId: string,
  completedOptimisticId: string,
  inFlightTurns: Map<string, InFlightTurnMeta>,
  fallbackAssistant?: ChatMessage | null,
): ChatMessage[] {
  const scopeKey = `${scopeType}:${scopeId}:${subId}`;
  // Drop any in-flight optimistic bubble whose user message has already landed in `persisted`.
  for (const [optId, meta] of inFlightTurns.entries()) {
    if (meta.scopeKey === scopeKey && persisted.length > meta.baselineCount) {
      inFlightTurns.delete(optId);
    }
  }
  let next = persisted.filter((m) => isSameScope(m, scopeType, scopeId, subId));
  if (
    fallbackAssistant &&
    isSameScope(fallbackAssistant, scopeType, scopeId, subId) &&
    !next.some((m) => m.id === fallbackAssistant.id)
  ) {
    next = [...next, fallbackAssistant];
  }
  for (const m of prev) {
    const meta = inFlightTurns.get(m.id);
    if (
      m.id !== completedOptimisticId &&
      meta &&
      meta.scopeKey === scopeKey &&
      isSameScope(m, scopeType, scopeId, subId) &&
      !next.some((p) => p.id === m.id)
    ) {
      next.push(m);
    }
  }
  return next;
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
  const messagingEpochRef = useRef(0);
  const optimisticSeqRef = useRef(0);
  const inFlightTurnsRef = useRef<Map<string, InFlightTurnMeta>>(new Map());
  const inFlightScopeCountsRef = useRef<Map<string, number>>(new Map());

  const resetChatMessagingState = useCallback(() => {
    messagingEpochRef.current += 1;
    freeChatSeqRef.current += 1;
    queueChatSeqRef.current += 1;
    inFlightTurnsRef.current.clear();
    inFlightScopeCountsRef.current.clear();
    setFreeMessages([]);
    setFreeLiveStates([]);
    setQueueMessages([]);
    setQueueLiveStates([]);
    setChatErrors({});
  }, []);

  const refreshFreeChat = useCallback(
    async (channelId: string) => {
      if (!channelId) return;
      const seq = ++freeChatSeqRef.current;
      const epoch = messagingEpochRef.current;
      try {
        const [msgs, live] = await Promise.all([
          soclensApi.getChatMessages("channel", channelId, "default"),
          soclensApi.getLiveChatStates("channel", channelId, "default"),
        ]);
        if (
          !mountedRef.current ||
          epoch !== messagingEpochRef.current ||
          seq !== freeChatSeqRef.current ||
          activeChannelRef.current !== channelId
        ) {
          return;
        }
        const safeMsgs = normalizeFetchedScopeMessages(msgs, "channel", channelId, "default");
        const scopeKey = `channel:${channelId}:default`;
        const hasInFlight = (inFlightScopeCountsRef.current.get(scopeKey) ?? 0) > 0;
        setFreeMessages((prev) => {
          if (safeMsgs.length === 0 && hasInFlight) {
            const pending = prev.filter((m) => {
              const meta = inFlightTurnsRef.current.get(m.id);
              return Boolean(meta && meta.scopeKey === scopeKey && isSameScope(m, "channel", channelId, "default"));
            });
            return pending.length > 0 ? pending : [];
          }
          if (hasInFlight && safeMsgs.length > 0) {
            return reconcileScopedMessages(
              prev,
              safeMsgs,
              "channel",
              channelId,
              "default",
              "",
              inFlightTurnsRef.current,
            );
          }
          return safeMsgs;
        });
        const safeLive = Array.isArray(live) ? live : [];
        setFreeLiveStates((prev) => {
          if (hasInFlight && !safeLive.some((s) => s.kind === "stream")) {
            const localStreams = prev.filter(
              (s) => s.scope_type === "channel" && s.scope_id === channelId && s.sub_id === "default" && s.kind === "stream",
            );
            if (localStreams.length > 0) return [...safeLive, ...localStreams];
          }
          return safeLive;
        });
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
      const epoch = messagingEpochRef.current;
      try {
        const [msgs, live] = await Promise.all([
          soclensApi.getChatMessages("queue", alertId, threadId),
          soclensApi.getLiveChatStates("queue", alertId, threadId),
        ]);
        if (
          !mountedRef.current ||
          epoch !== messagingEpochRef.current ||
          seq !== queueChatSeqRef.current ||
          selectedAlertIdRef.current !== alertId ||
          activeQueueThreadRef.current !== threadId
        ) {
          return;
        }
        const safeMsgs = normalizeFetchedScopeMessages(msgs, "queue", alertId, threadId);
        const scopeKey = `queue:${alertId}:${threadId}`;
        const hasInFlight = (inFlightScopeCountsRef.current.get(scopeKey) ?? 0) > 0;
        setQueueMessages((prev) => {
          if (safeMsgs.length === 0 && hasInFlight) {
            const pending = prev.filter((m) => {
              const meta = inFlightTurnsRef.current.get(m.id);
              return Boolean(meta && meta.scopeKey === scopeKey && isSameScope(m, "queue", alertId, threadId));
            });
            return pending.length > 0 ? pending : [];
          }
          if (hasInFlight && safeMsgs.length > 0) {
            return reconcileScopedMessages(
              prev,
              safeMsgs,
              "queue",
              alertId,
              threadId,
              "",
              inFlightTurnsRef.current,
            );
          }
          return safeMsgs;
        });
        const safeLive = Array.isArray(live) ? live : [];
        setQueueLiveStates((prev) => {
          if (hasInFlight && !safeLive.some((s) => s.kind === "stream")) {
            const localStreams = prev.filter(
              (s) =>
                s.scope_type === "queue" &&
                s.scope_id === alertId &&
                s.sub_id === threadId &&
                s.kind === "stream",
            );
            if (localStreams.length > 0) return [...safeLive, ...localStreams];
          }
          return safeLive;
        });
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
      const sendEpoch = messagingEpochRef.current;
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
          : opts?.tenantId ?? "";
      const analyst = bootstrap?.identity?.analyst_id ?? "analyst";
      const setMessages = scopeType === "channel" ? setFreeMessages : setQueueMessages;
      const setLiveStates = scopeType === "channel" ? setFreeLiveStates : setQueueLiveStates;
      const isCurrentTargetNow = () =>
        sendEpoch === messagingEpochRef.current &&
        (scopeType === "channel"
          ? activeChannelRef.current === scopeId
          : selectedAlertIdRef.current === scopeId && activeQueueThreadRef.current === subId);

      const safePreviewPrompt = maskOptimisticPrompt(prompt);
      const optimisticId = `optimistic_user_${Date.now()}_${++optimisticSeqRef.current}`;
      const optimisticUserMsg: ChatMessage = {
        id: optimisticId,
        scope_type: scopeType,
        scope_id: scopeId,
        sub_id: subId,
        role: "user",
        author: analyst,
        content: safePreviewPrompt,
        thinking_steps: [],
        tool_calls: [],
        matched_findings: [],
        sigma_card: null,
        learning_proposal: null,
        created_at: new Date().toISOString(),
      };
      inFlightScopeCountsRef.current.set(
        errKey,
        (inFlightScopeCountsRef.current.get(errKey) ?? 0) + 1,
      );
      if (isCurrentTargetNow()) {
        setMessages((prev) => {
          const baselineCount = prev.filter(
            (m) =>
              isSameScope(m, scopeType, scopeId, subId) &&
              !m.id.startsWith("optimistic_user_"),
          ).length;
          inFlightTurnsRef.current.set(optimisticId, {
            optimisticId,
            scopeKey: errKey,
            scopeType,
            scopeId,
            subId,
            baselineCount,
          });
          return appendMessageDeduped(prev, optimisticUserMsg);
        });
        setLiveStates((prev) =>
          upsertStreamingLiveState(
            prev,
            scopeType,
            scopeId,
            subId,
            analyst,
            safePreviewPrompt,
            (cur) => cur,
          ),
        );
      } else {
        inFlightTurnsRef.current.set(optimisticId, {
          optimisticId,
          scopeKey: errKey,
          scopeType,
          scopeId,
          subId,
          baselineCount: 0,
        });
      }

      let receivedStreamDone = false;
      let receivedStreamError = false;
      let streamDoneMsg: ChatMessage | null = null;
      const streamChannel = createIpcChannel<ChatStreamEvent>((evt) => {
        if (!mountedRef.current || !evt) return;
        if (!isCurrentTargetNow()) return;

        switch (evt.type) {
          case "thinking":
            setLiveStates((prev) =>
              upsertStreamingLiveState(
                prev,
                scopeType,
                scopeId,
                subId,
                analyst,
                safePreviewPrompt,
                (cur) => ({
                  ...cur,
                  thinking: [...cur.thinking, evt.data],
                }),
              ),
            );
            break;
          case "token":
            setLiveStates((prev) =>
              upsertStreamingLiveState(
                prev,
                scopeType,
                scopeId,
                subId,
                analyst,
                safePreviewPrompt,
                (cur) => ({
                  ...cur,
                  content: cur.content + evt.data,
                }),
              ),
            );
            break;
          case "tool_trace":
            setLiveStates((prev) =>
              upsertStreamingLiveState(
                prev,
                scopeType,
                scopeId,
                subId,
                analyst,
                safePreviewPrompt,
                (cur) => ({
                  ...cur,
                  tool_events: [...cur.tool_events, evt.data],
                }),
              ),
            );
            break;
          case "done":
            receivedStreamDone = true;
            streamDoneMsg = evt.data ?? null;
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

      const decrementInFlight = () => {
        inFlightTurnsRef.current.delete(optimisticId);
        const rem = (inFlightScopeCountsRef.current.get(errKey) ?? 1) - 1;
        if (rem <= 0) inFlightScopeCountsRef.current.delete(errKey);
        else inFlightScopeCountsRef.current.set(errKey, rem);
      };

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
        decrementInFlight();
        if (sendEpoch !== messagingEpochRef.current) return;
        setLiveStates((prev) => removeStreamingLiveState(prev, scopeType, scopeId, subId));

        const rawAssistant: ChatMessage | null =
          streamDoneMsg ??
          (result && typeof result === "object" && "id" in result ? result : null);
        const finalAssistant: ChatMessage | null = rawAssistant
          ? {
              ...rawAssistant,
              scope_type: rawAssistant.scope_type ?? scopeType,
              scope_id: rawAssistant.scope_id ?? scopeId,
              sub_id: rawAssistant.sub_id ?? subId,
            }
          : null;

        if (
          !receivedStreamDone &&
          !receivedStreamError &&
          finalAssistant &&
          isSameScope(finalAssistant, scopeType, scopeId, subId) &&
          isCurrentTargetNow()
        ) {
          setMessages((prev) => appendMessageDeduped(prev, finalAssistant));
        }

        // Reconcile with authoritative persisted messages; evict optimistic bubble if read fails.
        const persisted = await soclensApi
          .getChatMessages(scopeType, scopeId, subId)
          .catch(() => null);
        if (mountedRef.current && isCurrentTargetNow()) {
          if (Array.isArray(persisted)) {
            const normalized = normalizeFetchedScopeMessages(persisted, scopeType, scopeId, subId);
            if (normalized.length > 0) {
              setMessages((prev) =>
                reconcileScopedMessages(
                  prev,
                  normalized,
                  scopeType,
                  scopeId,
                  subId,
                  optimisticId,
                  inFlightTurnsRef.current,
                  finalAssistant,
                ),
              );
            } else {
              setMessages((prev) => prev.filter((m) => m.id !== optimisticId));
            }
          } else if (persisted === null) {
            setMessages((prev) => prev.filter((m) => m.id !== optimisticId));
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
        decrementInFlight();
        if (sendEpoch !== messagingEpochRef.current) return;
        setLiveStates((prev) => removeStreamingLiveState(prev, scopeType, scopeId, subId));
        const persisted = await soclensApi
          .getChatMessages(scopeType, scopeId, subId)
          .catch(() => null);
        if (mountedRef.current && isCurrentTargetNow()) {
          if (Array.isArray(persisted)) {
            const normalized = normalizeFetchedScopeMessages(persisted, scopeType, scopeId, subId);
            if (normalized.length > 0) {
              setMessages((prev) =>
                reconcileScopedMessages(
                  prev,
                  normalized,
                  scopeType,
                  scopeId,
                  subId,
                  optimisticId,
                  inFlightTurnsRef.current,
                ),
              );
            } else {
              setMessages((prev) => prev.filter((m) => m.id !== optimisticId));
            }
          } else {
            setMessages((prev) => prev.filter((m) => m.id !== optimisticId));
          }
        }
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
    resetChatMessagingState,
    refreshFreeChat,
    refreshQueueChat,
    handleSendScopedMessage,
    handleStopRun,
  };
}
