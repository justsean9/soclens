import { createContext, useContext, type ReactNode } from "react";
import type {
  ActiveRunInfo,
  Channel,
  ChatMessage,
  ChatSendOptions,
  FocusedQueueContext,
  LiveChatState,
  PendingTileTarget,
} from "../types";

export interface ChatSyncContextValue {
  activeChannelId: string;
  freeMessages: ChatMessage[];
  freeLiveStates: LiveChatState[];
  syncRevision: number;
  toolConfigRevision: number;
  pendingTileTarget: PendingTileTarget | null;
  focusedQueueContext: FocusedQueueContext | null;
  chatErrors: Record<string, string>;
  setActiveChannelId: (id: string) => void;
  setPendingTileTarget: (target: PendingTileTarget | null) => void;
  setFocusedQueueContext: (ctx: FocusedQueueContext | null) => void;
  handleSelectFreeChannel: (id: string) => void;
  refreshFreeChat: (channelId: string) => Promise<void>;
  handleSendScopedMessage: (
    scopeType: "channel" | "queue",
    scopeId: string,
    subId: string,
    prompt: string,
    opts?: ChatSendOptions,
  ) => Promise<void>;
  handleSendFreeChat: (prompt: string, opts?: ChatSendOptions) => Promise<void>;
  handleStopRun: (runId: string) => Promise<void>;
  handleJumpToRun: (run: ActiveRunInfo) => void;
  handleNewThread: (groupId?: string | null) => Promise<Channel | null>;
  handleDeleteThread: (channelId: string) => Promise<void>;
  handleClearThread: (channelId: string) => Promise<void>;
  handleDuplicateThread: (channelId: string) => Promise<void>;
  handlePinThread: (channelId: string, pinned: boolean) => Promise<void>;
}

const ChatSyncContext = createContext<ChatSyncContextValue | null>(null);

export function ChatSyncProvider({
  value,
  children,
}: {
  value: ChatSyncContextValue;
  children: ReactNode;
}) {
  return <ChatSyncContext value={value}>{children}</ChatSyncContext>;
}

export function useChatSyncContext(): ChatSyncContextValue {
  const ctx = useContext(ChatSyncContext);
  if (!ctx) {
    throw new Error("useChatSyncContext must be used within ChatSyncProvider");
  }
  return ctx;
}
