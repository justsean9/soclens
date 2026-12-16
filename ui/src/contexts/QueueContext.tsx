import { createContext, useContext, type ReactNode } from "react";
import type { useQueueActions } from "../hooks/useQueueActions";
import type {
  AlertQueueItem,
  AlertTriageThread,
  ChatMessage,
  ChatSendOptions,
  FocusedQueueContext,
  LiveChatState,
} from "../types";

export type QueueActionsApi = ReturnType<typeof useQueueActions>;

export interface QueueContextValue {
  selectedAlert: AlertQueueItem | null;
  alertThreads: AlertTriageThread[];
  activeQueueThreadId: string;
  queueMessages: ChatMessage[];
  queueLiveStates: LiveChatState[];
  queueActions: QueueActionsApi;
  setSelectedAlert: (alert: AlertQueueItem | null) => void;
  setActiveQueueThreadId: (threadId: string) => void;
  refreshQueueChat: (alertId: string, threadId: string) => Promise<void>;
  handleSendQueueChat: (prompt: string, opts?: ChatSendOptions) => Promise<void>;
  handleReturnToQueue: (ctx?: FocusedQueueContext | null) => void;
  handleCreateQueueThread: () => Promise<void>;
  handleDeleteQueueThread: (threadId: string) => Promise<void>;
  handleAssignToSelf: (alertId: string) => Promise<void>;
  handlePivotToHunt: (query: string) => Promise<void>;
  handleTeachFromAlert: (entry: { tenantId: string; title: string; lesson: string }) => Promise<void>;
  handleUseInThreatHunt: (prompt: string) => Promise<void>;
  handleAlertMutated: (alert: AlertQueueItem) => void;
}

const QueueContext = createContext<QueueContextValue | null>(null);

export function QueueProvider({
  value,
  children,
}: {
  value: QueueContextValue;
  children: ReactNode;
}) {
  return <QueueContext value={value}>{children}</QueueContext>;
}

export function useQueueContext(): QueueContextValue {
  const ctx = useContext(QueueContext);
  if (!ctx) {
    throw new Error("useQueueContext must be used within QueueProvider");
  }
  return ctx;
}
