import { useEffect, useMemo, useRef, useState } from "react";
import { LayoutGrid, Sparkles } from "lucide-react";
import { toggleSuiteInToolConfig } from "../../components/chat/ChatComposerPlusMenu";
import { ChatModelPopover } from "../../components/chat/ChatModelPopover";
import {
  ChatToolPickerModal,
  DEFAULT_CHAT_TOOL_CONFIG,
} from "../../components/chat/ChatToolPickerModal";
import { ChatComposer, ChatTimeline } from "../../components/chat/DualChat";
import { SavedCommandVarsModal } from "../../components/chat/SavedCommandVarsModal";
import { Button } from "../../components/ui/button";
import { useAvailableTools } from "../../hooks/useAvailableTools";
import { soclensApi } from "../../ipc/client";
import { DEFAULT_CHAT_SKILLS } from "../../lib/chatSkills";
import { formatCompactExternalId } from "../../lib/queueFormatters";
import { getHydratedAlertTitle } from "../../lib/queueHydrate";
import {
  DEFAULT_BUILTIN_SAVED_COMMANDS,
  extractTemplateVariables,
  type SavedCommandItem,
} from "../../lib/savedCommandVars";
import type {
  ActiveRunInfo, AiModelsCatalog, AlertQueueItem, AlertTriageThread, ChatMessage,
  ChatSkillDefinition, ChatToolConfig, LearningProposalCard, LiveChatState, Persona,
  ProviderDescriptor, QueueCopilotMode, QueueFloatingRect, SocLearningEntry, ToolDefinition,
} from "../../types";
import {
  AUTO_SENTINEL, buildQuickPrompts, MANUAL_MODEL_SENTINEL,
} from "./QueueCopilotControls";

export interface QueueCopilotShellProps {
  alert: AlertQueueItem | null;
  selectedAlert?: AlertQueueItem | null;
  provider: ProviderDescriptor | null;
  mode: QueueCopilotMode;
  open: boolean;
  minimized: boolean;
  expanded: boolean;
  pinned: boolean;
  floatingRect: QueueFloatingRect;
  dockedWidth: number;
  selectedAlertCount?: number;
  uiZoom?: number;
  onChangeMode: (mode: QueueCopilotMode) => void;
  onClose: () => void;
  onOpen: () => void;
  onToggleMinimized: () => void;
  onToggleExpanded: () => void;
  onTogglePinned: () => void;
  onChangeFloatingRect: (rect: QueueFloatingRect) => void;
  onChangeDockedWidth: (width: number) => void;
  onApplyToCloseoutNote?: (content: string, mode: "replace" | "append") => void;
  onCorrelateSelected?: () => void;
  threads: AlertTriageThread[];
  activeThreadId: string | null;
  messages: ChatMessage[];
  liveStates: LiveChatState[];
  personas: Persona[];
  currentUserId: string;
  killSwitchEngaged: boolean;
  defaultProvider: string;
  defaultModel: string;
  availableModels: string[];
  modelOptionsByProvider?: Record<string, string[]>;
  providerStatus: Record<string, boolean>;
  modelsLoading?: boolean;
  toolCatalog?: ToolDefinition[];
  threadToolConfig?: ChatToolConfig | null;
  onRefreshModels?: (provider: string) => void;
  onSelectThread?: (threadId: string) => void;
  onCreateThread?: (alertId: string, title?: string) => void;
  onRenameThread?: (threadId: string, title: string) => Promise<void> | void;
  onDeleteThread?: (threadId: string) => Promise<void> | void;
  onSetThreadToolConfig?: (threadId: string, cfg: ChatToolConfig) => Promise<void> | void;
  onSendMessage: (
    prompt: string,
    options?: {
      personaPrompt?: string; providerOverride?: string; modelOverride?: string;
      reasoningEffort?: string; enableTools?: boolean; toolConfig?: ChatToolConfig; threadId?: string;
    },
  ) => Promise<void> | void;
  onStopStream?: () => void;
  onTyping: (active: boolean) => void;
  onReviewLearningProposal?: (
    messageId: string, proposalId: string, action: "approve" | "reject",
    editedSummary?: string, editedCategory?: string,
  ) => Promise<void> | void;
  onCommitLearningProposals?: (
    messageId: string, selectedIds: string[],
    edits: Record<string, { summary: string; category: string }>,
  ) => Promise<void> | void;
  onOpenInTileWorkspace?: (alertId: string, threadId: string, title: string) => void;
  onTeachKnowledge?: (alert: AlertQueueItem) => void;
  tenantLearnings?: SocLearningEntry[];
  activeRuns?: ActiveRunInfo[];
  onStopRun?: (runId: string) => void | Promise<void>;
  showThinking?: boolean;
  showTools?: boolean;
  showMatchedFindings?: boolean;
  onToggleVisibility?: (key: "show_thinking" | "show_tools" | "show_matched_findings", val: boolean) => void;
  chatSkills?: ChatSkillDefinition[];
  inlineError?: string | null;
  llmBaseUrl?: string;
  toolConfigRevision?: number;
  onLearningProposalResolved?: (messageId: string, updated: LearningProposalCard) => void;
  onEscalateToSwarm?: (alert: AlertQueueItem, subId?: string) => void;
  savedCommands?: SavedCommandItem[];
  onRecordSavedCommandUse?: (commandId: string) => void | Promise<void>;
  onOpenSavedCommandsModal?: () => void;
}

export function QueueCopilotShell(props: QueueCopilotShellProps) {
  const { alert, provider, open, threads, messages, liveStates, personas } = props;
  const [toolConfig, setToolConfig] = useState<ChatToolConfig>(props.threadToolConfig ?? DEFAULT_CHAT_TOOL_CONFIG);
  const [toolPickerOpen, setToolPickerOpen] = useState(false);
  const [activePersona, setActivePersona] = useState<Persona | null>(null);
  const [composerDraft, setComposerDraft] = useState("");
  const [varsModalCommand, setVarsModalCommand] = useState<SavedCommandItem | null>(null);
  const [selectedProvider, setSelectedProvider] = useState(props.defaultProvider || "ollama");
  const [selectedModel, setSelectedModel] = useState(AUTO_SENTINEL);
  const [manualModel] = useState("");
  const [personaId] = useState(AUTO_SENTINEL);
  const [reasoningEffort, setReasoningEffort] = useState(AUTO_SENTINEL);
  const [modelsCatalog, setModelsCatalog] = useState<AiModelsCatalog | null>(null);
  const [probingModels, setProbingModels] = useState(false);
  const [, setModelProbeError] = useState("");
  const [learningOverrides, setLearningOverrides] = useState<Record<string, LearningProposalCard>>({});
  const [localVis] = useState({ show_thinking: true, show_tools: true, show_matched_findings: true });
  const toolConfigOpRef = useRef(0);
  const activeContextKeyRef = useRef("");

  const scopedThreads = alert ? threads.filter((t) => !t.alert_id || t.alert_id === alert.id) : [];
  const resolvedThreadId =
    (props.activeThreadId &&
    (props.activeThreadId === "default" || scopedThreads.some((t) => t.id === props.activeThreadId))
      ? props.activeThreadId
      : scopedThreads[0]?.id) || "";
  const activeThread = scopedThreads.find((t) => t.id === resolvedThreadId);
  const activeThreadTitle = activeThread?.title ?? "Primary Triage";
  const showThinking = props.showThinking ?? localVis.show_thinking;
  const showTools = props.showTools ?? localVis.show_tools;
  const showMatchedFindings = props.showMatchedFindings ?? localVis.show_matched_findings;

  useEffect(() => { setSelectedProvider(props.defaultProvider || "ollama"); }, [props.defaultProvider]);

  useEffect(() => {
    setToolConfig(props.threadToolConfig ?? activeThread?.tool_config ?? DEFAULT_CHAT_TOOL_CONFIG);
    if (!alert?.id) return;
    let cancelled = false;
    void soclensApi.getChatToolConfig("queue", alert.id, resolvedThreadId).then((cfg) => { if (!cancelled && cfg && typeof cfg.tools_enabled === "boolean") setToolConfig(cfg); }).catch(() => {});
    return () => { cancelled = true; };
  }, [alert?.id, resolvedThreadId, activeThread?.tool_config, props.threadToolConfig, props.toolConfigRevision]);

  useEffect(() => {
    if (!open) return;
    let cancelled = false;
    setModelProbeError("");
    void soclensApi.listAiModels(undefined, undefined, false).then((cat) => {
      if (cancelled || !cat) return;
      setModelsCatalog(cat);
      if (!props.defaultProvider && cat.default_provider) setSelectedProvider(cat.default_provider);
    }).catch((err) => { if (!cancelled) setModelProbeError(String(err)); });
    return () => { cancelled = true; };
  }, [open, props.defaultProvider, props.llmBaseUrl]);

  const isProbing = Boolean(props.modelsLoading) || probingModels;
  const fetchedTools = useAvailableTools(
    false,
    undefined,
    undefined,
    Boolean(props.toolCatalog && props.toolCatalog.length > 0),
  );
  const effectiveCatalog =
    props.toolCatalog && props.toolCatalog.length > 0 ? props.toolCatalog : fetchedTools;
  const activeRuns = props.activeRuns ?? [];
  const activeStreams = liveStates.filter((s) => s.kind === "stream" && s.status === "running");
  const matchedRun = alert ? activeRuns.find((r) => r.scope_type === "queue" && r.scope_id === alert.id && r.sub_id === resolvedThreadId) : undefined;
  const activeRunId = matchedRun?.run_id ?? activeStreams[0]?.run_id ?? null;
  const currentContextKey = `${alert?.id ?? ""}:${resolvedThreadId}`;
  if (activeContextKeyRef.current !== currentContextKey) {
    activeContextKeyRef.current = currentContextKey;
    toolConfigOpRef.current += 1;
  }
  const quickPrompts = useMemo(() => buildQuickPrompts(alert, provider), [alert, provider]);

  async function handleRefreshModels() {
    setProbingModels(true); setModelProbeError(""); props.onRefreshModels?.(selectedProvider);
    try {
      const cat = await soclensApi.listAiModels(selectedProvider || undefined, undefined, true);
      if (cat && typeof cat === "object") {
        setModelsCatalog(cat);
        const info = cat.providers?.find((p) => p.provider.toLowerCase() === selectedProvider.toLowerCase());
        if (info && !info.ok && info.error) setModelProbeError(info.error);
      }
    } catch (err) { setModelProbeError(String(err)); } finally { setProbingModels(false); }
  }

  async function handleToggleSuite(
    _suiteId: string,
    suiteTools: ToolDefinition[],
    enabled: boolean,
  ) {
    const prevCfg = toolConfig;
    const nextCfg = toggleSuiteInToolConfig(prevCfg, suiteTools, enabled);
    const ctxKey = `${alert?.id ?? ""}:${resolvedThreadId}`;
    const opId = ++toolConfigOpRef.current;
    setToolConfig(nextCfg);
    if (!alert?.id) return;
    try {
      if (props.onSetThreadToolConfig) await props.onSetThreadToolConfig(resolvedThreadId, nextCfg);
      else {
        const saved = await soclensApi.setChatToolConfig("queue", alert.id, resolvedThreadId, nextCfg);
        if (
          toolConfigOpRef.current === opId &&
          activeContextKeyRef.current === ctxKey &&
          saved &&
          typeof saved.tools_enabled === "boolean"
        ) {
          setToolConfig(saved);
        }
      }
    } catch {
      if (toolConfigOpRef.current === opId && activeContextKeyRef.current === ctxKey) {
        setToolConfig(prevCfg);
      }
    }
  }

  function handleSelectSavedCommand(cmd: SavedCommandItem) {
    if (cmd.default_persona_id) {
      const found = personas.find((p) => p.id === cmd.default_persona_id);
      if (found) setActivePersona(found);
    }
    if (extractTemplateVariables(cmd.prompt_template).length > 0) {
      setVarsModalCommand(cmd);
      return;
    }
    setComposerDraft(cmd.prompt_template);
    void props.onRecordSavedCommandUse?.(cmd.id);
  }

  function handleStopActiveRun(runIdOverride?: string) {
    const targetRunId = runIdOverride || activeRunId;
    if (targetRunId && props.onStopRun) void props.onStopRun(targetRunId);
    else if (props.onStopStream) props.onStopStream();
    else if (targetRunId) void soclensApi.stopAiRun(targetRunId).catch(() => {});
  }

  function buildSendOpts() {
    const resolvedModel = selectedModel === MANUAL_MODEL_SENTINEL ? manualModel.trim() || undefined : selectedModel === AUTO_SENTINEL ? undefined : selectedModel;
    const chosenPersona = activePersona ?? personas.find((p) => p.id === personaId);
    return {
      providerOverride: selectedProvider || undefined, modelOverride: resolvedModel,
      reasoningEffort: reasoningEffort === AUTO_SENTINEL ? undefined : reasoningEffort,
      enableTools: toolConfig.tools_enabled, personaPrompt: chosenPersona?.system_prompt || undefined,
      toolConfig, threadId: resolvedThreadId,
    };
  }

  const timelineMessages = messages.map((m) => learningOverrides[m.id] ? { ...m, learning_proposal: learningOverrides[m.id] } : m);

  return (
    <div data-testid="queue-copilot-shell" data-mode="embedded" data-user={props.currentUserId} className="flex h-full min-h-0 flex-1 flex-col overflow-hidden bg-background">
      <div
        data-testid="copilot-embedded-bar"
        className="flex h-[34px] min-h-[34px] shrink-0 items-center justify-between gap-1.5 border-b border-border bg-header/90 px-2.5"
      >
        <div className="flex min-w-0 items-center gap-1.5">
          <Sparkles className="h-3.5 w-3.5 shrink-0 text-accent-bright" aria-hidden="true" />
          <span className="truncate text-xs font-semibold text-bright">AI Copilot</span>
          {alert?.external_id && (
            <span title={alert.external_id} className="hidden truncate rounded bg-deep/90 px-1.5 py-0.5 font-mono text-[0.625rem] text-cyan-bright sm:inline">
              {formatCompactExternalId(alert.external_id)}
            </span>
          )}
        </div>

        <div className="flex shrink-0 items-center gap-1">
          {alert && (
            <Button
              type="button"
              size="xs"
              variant="outline"
              className="h-6 px-1.5 text-[0.625rem]"
              onClick={() => props.onEscalateToSwarm?.(alert, resolvedThreadId)}
              title="Escalate alert to Investigation Swarm"
              data-testid="queue-escalate-swarm"
            >
              <Sparkles className="h-3 w-3 text-cyan-bright" />
              <span className="hidden md:inline">Escalate to Swarm</span>
            </Button>
          )}
          {props.onOpenInTileWorkspace && alert && (
            <Button
              type="button"
              size="xs"
              variant="ghost"
              onClick={() =>
                props.onOpenInTileWorkspace?.(alert.id, resolvedThreadId, `${alert.external_id}: ${activeThreadTitle}`)
              }
              title="Open in Tile Workspace"
              className="h-6 px-1.5 text-[0.625rem]"
            >
              <LayoutGrid className="h-3 w-3" />
              <span className="hidden lg:inline">Open in Tile Workspace</span>
            </Button>
          )}
        </div>
      </div>

      <ChatTimeline
        compact messages={timelineMessages} liveStates={liveStates} showThinking={showThinking} showTools={showTools}
        showMatchedFindings={showMatchedFindings} activeRuns={activeRuns} onStopRun={(runId) => handleStopActiveRun(runId)}
        inlineError={props.inlineError ?? null} emptyStateTitle={alert ? `AI Copilot ready for ${alert.external_id}` : "AI Copilot ready"}
        emptyStateHint="Use a quick prompt below, type / for SOC skills, or @ to invoke a persona"
        onUseMessageAsCloseout={props.onApplyToCloseoutNote}
        onLearningProposalResolved={(messageId, updated) => { setLearningOverrides((prev) => ({ ...prev, [messageId]: updated })); props.onLearningProposalResolved?.(messageId, updated); }}
      />

      {quickPrompts.length > 0 && (
        <div className="sl-scroll-thin flex shrink-0 items-center gap-1 overflow-x-auto border-t border-border/60 bg-deep px-2.5 py-1.5">
          {quickPrompts.map((chip) => (
            <button key={chip.id} type="button" disabled={props.killSwitchEngaged} onClick={() => void props.onSendMessage(chip.prompt, buildSendOpts())} className="shrink-0 rounded-full border border-border-strong/80 bg-card/85 px-2.5 py-0.5 text-[0.65625rem] font-medium text-foreground transition-colors hover:border-accent-brand hover:bg-accent hover:text-bright disabled:pointer-events-none disabled:opacity-45">
              {chip.label}
            </button>
          ))}
        </div>
      )}

      <ChatComposer
        compact placeholder="Ask about focused queue finding, or type / for SOC skills, @ for personas..."
        disabled={props.killSwitchEngaged || !alert} activeRunId={activeRunId} onStopRun={(runId) => handleStopActiveRun(runId)}
        draft={composerDraft} onDraftChange={setComposerDraft} onSend={(prompt) => void props.onSendMessage(prompt, buildSendOpts())}
        onTyping={props.onTyping} skills={props.chatSkills ?? DEFAULT_CHAT_SKILLS} personas={personas}
        activePersona={activePersona} onSelectPersona={setActivePersona}
        scopeMode="queue"
        alertContext={alert ? { externalId: alert.external_id, title: getHydratedAlertTitle(alert), tenantId: alert.tenant_id } : null}
        toolConfig={toolConfig}
        toolCatalog={effectiveCatalog}
        onToggleSuite={alert ? handleToggleSuite : undefined}
        onOpenAllTools={() => setToolPickerOpen(true)}
        savedCommands={props.savedCommands ?? DEFAULT_BUILTIN_SAVED_COMMANDS}
        onSelectSavedCommand={handleSelectSavedCommand}
        onOpenSavedCommandsModal={props.onOpenSavedCommandsModal}
        footerLeft={
          <ChatModelPopover
            align="left"
            provider={selectedProvider}
            model={
              selectedModel === AUTO_SENTINEL
                ? ""
                : selectedModel === MANUAL_MODEL_SENTINEL
                  ? manualModel
                  : selectedModel
            }
            reasoningEffort={reasoningEffort === AUTO_SENTINEL ? "auto" : reasoningEffort}
            catalog={modelsCatalog}
            loading={isProbing}
            onProviderChange={(nextProv) => {
              setSelectedProvider(nextProv);
              setSelectedModel(AUTO_SENTINEL);
            }}
            onModelChange={(nextModel) => setSelectedModel(nextModel || AUTO_SENTINEL)}
            onReasoningEffortChange={(nextEff) =>
              setReasoningEffort(nextEff === "auto" ? AUTO_SENTINEL : nextEff)
            }
            onRefreshModels={() => void handleRefreshModels()}
          />
        }
        showPlusMenu
        showConnectorPill
      />

      <SavedCommandVarsModal
        open={Boolean(varsModalCommand)}
        command={varsModalCommand}
        defaultTenant={alert?.tenant_id ?? ""}
        onOpenChange={(o) => { if (!o) setVarsModalCommand(null); }}
        onInsert={(filledPrompt, cmd) => {
          setComposerDraft(filledPrompt);
          void props.onRecordSavedCommandUse?.(cmd.id);
        }}
      />

      {alert && (
        <ChatToolPickerModal
          open={toolPickerOpen} onOpenChange={setToolPickerOpen} scopeType="queue" scopeId={alert.id} subId={resolvedThreadId}
          chatTitle={`${alert.external_id} — ${activeThreadTitle}`} initialConfig={toolConfig} catalog={effectiveCatalog}
          onSaved={(saved) => { setToolConfig(saved); if (props.onSetThreadToolConfig) void props.onSetThreadToolConfig(resolvedThreadId, saved); }}
        />
      )}
    </div>
  );
}
