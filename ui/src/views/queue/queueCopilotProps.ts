import { soclensApi } from "../../ipc/client";
import type { SavedCommand } from "../../ipc/savedCommandsApi";
import type {
  ActiveRunInfo, AlertQueueItem, AlertTriageThread, ChatMessage,
  ChatSendOptions, ChatSkillDefinition, ConnectorSettings, LiveChatState, Persona, ProviderDescriptor,
  QueueUiPrefs, ViewId,
} from "../../types";
import type { CopilotBaseProps } from "./QueueInspectorSheet";

export interface BuildQueueCopilotPropsArgs {
  selectedAlert: AlertQueueItem | null;
  selectedProvider: ProviderDescriptor | null;
  copilotAlert: AlertQueueItem | null;
  copilotProvider: ProviderDescriptor | null;
  isPinnedDifferent: boolean;
  uiZoom?: number;
  prefs: QueueUiPrefs;
  checkedCount: number;
  threads: AlertTriageThread[];
  activeThreadId: string;
  messages: ChatMessage[];
  liveStates: LiveChatState[];
  pinnedThreads: AlertTriageThread[];
  pinnedThreadId: string;
  pinnedMessages: ChatMessage[];
  pinnedLiveStates: LiveChatState[];
  setPinnedThreads: React.Dispatch<React.SetStateAction<AlertTriageThread[]>>;
  setPinnedThreadId: (id: string) => void;
  personas: Persona[];
  currentAnalystId: string;
  killSwitchEngaged: boolean;
  settings: ConnectorSettings;
  availableTools?: CopilotBaseProps["toolCatalog"];
  chatSkills?: ChatSkillDefinition[];
  activeRuns: ActiveRunInfo[];
  toolConfigRevision?: number;
  inlineError: string | null;
  savedCommands?: SavedCommand[];
  markCopilotToggled: () => void;
  updatePrefs: (patch: Partial<QueueUiPrefs>) => void;
  onApplyToCloseoutNote: (content: string, mode: "replace" | "append") => void;
  onCorrelateSelected: () => void;
  onSelectThread: (id: string) => void;
  onCreateThread: () => void;
  onDeleteThread?: (id: string) => void | Promise<void>;
  onStopRun: (runId: string) => void;
  onTyping: (active: boolean) => void;
  showThinking: boolean;
  showTools: boolean;
  showMatchedFindings: boolean;
  onToggleVisibility: (key: "show_thinking" | "show_tools" | "show_matched_findings", val: boolean) => void;
  onOpenInTileWorkspace?: (alertId: string, threadId: string, title: string) => void;
  onEscalateToSwarm?: (ctx: { scopeType: "queue"; scopeId: string; scopeLabel: string; tenantId?: string }) => void;
  onOpenView: (v: ViewId) => void;
  onTeachFromAlert: (entry: { tenantId: string; title: string; lesson: string }) => Promise<void>;
  onRecordSavedCommandUse?: (commandId: string) => void | Promise<void>;
  onOpenSavedCommandsModal?: () => void;
  sendToAlertChat: (target: AlertQueueItem | null, tid: string, prompt: string, opts?: ChatSendOptions) => Promise<void>;
}

export function buildQueueCopilotProps(a: BuildQueueCopilotPropsArgs): {
  embeddedCopilotProps: CopilotBaseProps;
  copilotBaseProps: CopilotBaseProps;
} {
  const embeddedCopilotProps: CopilotBaseProps = {
    alert: a.selectedAlert, selectedAlert: a.selectedAlert, provider: a.selectedProvider, uiZoom: a.uiZoom,
    minimized: a.prefs.copilotMinimized, expanded: a.prefs.copilotExpanded, pinned: a.prefs.copilotPinned,
    floatingRect: a.prefs.floatingRect, dockedWidth: a.prefs.copilotDockWidth, selectedAlertCount: a.checkedCount,
    onOpen: () => { a.markCopilotToggled(); a.updatePrefs({ copilotOpen: true, copilotMinimized: false }); },
    onToggleMinimized: () => a.updatePrefs({ copilotMinimized: !a.prefs.copilotMinimized }),
    onToggleExpanded: () => a.updatePrefs({ copilotExpanded: !a.prefs.copilotExpanded }),
    onTogglePinned: () => a.updatePrefs({ copilotPinned: !a.prefs.copilotPinned }),
    onChangeFloatingRect: (floatingRect) => a.updatePrefs({ floatingRect }),
    onChangeDockedWidth: (copilotDockWidth) => a.updatePrefs({ copilotDockWidth }),
    onApplyToCloseoutNote: a.onApplyToCloseoutNote, onCorrelateSelected: a.onCorrelateSelected,
    threads: a.threads, activeThreadId: a.activeThreadId, messages: a.messages, liveStates: a.liveStates,
    personas: a.personas, currentUserId: a.currentAnalystId, killSwitchEngaged: a.killSwitchEngaged,
    defaultProvider: a.settings.llm_provider || "ollama", defaultModel: a.settings.llm_model || "",
    availableModels: [], providerStatus: {}, onSelectThread: a.onSelectThread,
    onCreateThread: () => a.onCreateThread(), onDeleteThread: a.onDeleteThread,
    onSendMessage: (p, o) => a.sendToAlertChat(a.selectedAlert, o?.threadId || a.activeThreadId, p, o),
    onStopRun: a.onStopRun, onTyping: a.onTyping, showThinking: a.showThinking, showTools: a.showTools,
    showMatchedFindings: a.showMatchedFindings, onToggleVisibility: a.onToggleVisibility, chatSkills: a.chatSkills,
    activeRuns: a.activeRuns, toolConfigRevision: a.toolConfigRevision, inlineError: a.inlineError,
    llmBaseUrl: a.settings.llm_base_url || undefined,
    onOpenInTileWorkspace: a.onOpenInTileWorkspace ? (aid, tid, title) => a.onOpenInTileWorkspace!(aid, tid, title) : undefined,
    onEscalateToSwarm: (alert) => a.onEscalateToSwarm
      ? a.onEscalateToSwarm({ scopeType: "queue", scopeId: alert.id, scopeLabel: alert.title || alert.external_id, tenantId: alert.tenant_id })
      : a.onOpenView("swarm"),
    onTeachKnowledge: (al) => void a.onTeachFromAlert({
      tenantId: al.tenant_id || "global", title: `Triage Pattern: ${al.title}`,
      lesson: `${al.ai_triage?.executive_summary || al.summary || al.title}`,
    }),
    savedCommands: a.savedCommands, onRecordSavedCommandUse: a.onRecordSavedCommandUse, onOpenSavedCommandsModal: a.onOpenSavedCommandsModal,
  };

  const copilotBaseProps: CopilotBaseProps = {
    ...embeddedCopilotProps, toolCatalog: a.availableTools, alert: a.copilotAlert, provider: a.copilotProvider,
    threads: a.isPinnedDifferent ? a.pinnedThreads : a.threads,
    activeThreadId: a.isPinnedDifferent ? a.pinnedThreadId : a.activeThreadId,
    messages: a.isPinnedDifferent ? a.pinnedMessages : a.messages,
    liveStates: a.isPinnedDifferent ? a.pinnedLiveStates : a.liveStates,
    onSelectThread: a.isPinnedDifferent ? a.setPinnedThreadId : a.onSelectThread,
    onCreateThread: a.isPinnedDifferent && a.copilotAlert
      ? () => { void soclensApi.createAlertThread(a.copilotAlert!.id, "Follow-up Triage").then((t) => { if (t?.id) { a.setPinnedThreads((prev) => [...prev, t]); a.setPinnedThreadId(t.id); } }).catch(() => {}); }
      : () => a.onCreateThread(),
    onTyping: a.isPinnedDifferent && a.copilotAlert
      ? (active) => { void soclensApi.updateTypingPresence("queue", a.copilotAlert!.id, a.pinnedThreadId, active); }
      : a.onTyping,
    onSendMessage: (p, o) => a.sendToAlertChat(a.copilotAlert, o?.threadId || (a.isPinnedDifferent ? a.pinnedThreadId : a.activeThreadId), p, o),
  };

  return { embeddedCopilotProps, copilotBaseProps };
}
