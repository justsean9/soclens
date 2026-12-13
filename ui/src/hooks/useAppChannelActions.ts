import type { Dispatch, MutableRefObject, SetStateAction } from "react";
import { soclensApi } from "../ipc/client";
import type {
  AlertQueueItem,
  AlertTriageThread,
  BootstrapState,
  ChatMessage,
  ChatSendOptions,
  LiveChatState,
  ViewId,
} from "../types";

export interface UseAppChannelActionsParams {
  bootstrap: BootstrapState | null;
  activeChannelId: string;
  activeChannelRef: MutableRefObject<string>;
  selectedAlert: AlertQueueItem | null;
  alertThreads: AlertTriageThread[];
  activeQueueThreadRef: MutableRefObject<string>;
  setActiveChannelId: Dispatch<SetStateAction<string>>;
  setFreeMessages: Dispatch<SetStateAction<ChatMessage[]>>;
  setFreeLiveStates: Dispatch<SetStateAction<LiveChatState[]>>;
  setSyncRevision: Dispatch<SetStateAction<number>>;
  setAlertThreads: Dispatch<SetStateAction<AlertTriageThread[]>>;
  setActiveQueueThreadId: Dispatch<SetStateAction<string>>;
  setStatusBanner: Dispatch<SetStateAction<string>>;
  setActiveView: Dispatch<SetStateAction<ViewId>>;
  loadBootstrap: () => Promise<void>;
  refreshFreeChat: (channelId: string) => Promise<void>;
  refreshQueueChat: (alertId: string, threadId: string) => Promise<void>;
  handleAlertMutated: (alert: AlertQueueItem) => void;
  loadPendingKnowledge: () => Promise<void>;
  handleSendFreeChat: (prompt: string, opts?: ChatSendOptions) => Promise<void>;
}

export function useAppChannelActions({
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
}: UseAppChannelActionsParams) {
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
    const created = await soclensApi.createAlertThread(
      selectedAlert.id,
      `Triage Thread #${alertThreads.length + 1}`,
    );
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
      const created = await soclensApi.createChannel(
        `IOC Pivot #${bootstrap.channels.length + 1}`,
        "hunt_channel",
        "Pivoted Queue Investigation",
        true,
      );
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
      tenantId: entry.tenantId,
      tenantField,
      category: "takeaway",
      title: entry.title,
      lesson: entry.lesson,
      tags: ["queue-triage"],
      status: "pending",
    });
    await loadPendingKnowledge();
    setStatusBanner(`Staged SOC Knowledge lesson: ${entry.title}`);
  }

  async function handleUseInThreatHunt(lessonText: string) {
    setActiveView("free-chat");
    if (activeChannelId) await handleSendFreeChat(lessonText);
  }

  return {
    handleNewThread,
    handleDeleteThread,
    handleClearThread,
    handleDuplicateThread,
    handlePinThread,
    handleCreateQueueThread,
    handleDeleteQueueThread,
    handleAssignToSelf,
    handlePivotToHunt,
    handleTeachFromAlert,
    handleUseInThreatHunt,
  };
}
