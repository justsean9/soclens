import { useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import {
  ArrowUpRight, GitMerge, GripHorizontal, LayoutGrid, Lock, Maximize2,
  Minimize2, Minus, PanelRight, Pencil, Pin, Sparkles, Trash2, Wrench, X,
} from "lucide-react";
import { toggleSuiteInToolConfig } from "../../components/chat/ChatComposerPlusMenu";
import { ChatContextMenu, type ContextMenuSection } from "../../components/chat/ChatContextMenu";
import { ChatModelPopover } from "../../components/chat/ChatModelPopover";
import {
  ChatToolPickerModal,
  countEnabledTools,
  DEFAULT_CHAT_TOOL_CONFIG,
} from "../../components/chat/ChatToolPickerModal";
import { ChatComposer, ChatTimeline } from "../../components/chat/DualChat";
import { SavedCommandVarsModal } from "../../components/chat/SavedCommandVarsModal";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { useAvailableTools } from "../../hooks/useAvailableTools";
import { soclensApi } from "../../ipc/client";
import { DEFAULT_CHAT_SKILLS } from "../../lib/chatSkills";
import {
  DEFAULT_BUILTIN_SAVED_COMMANDS,
  extractTemplateVariables,
  type SavedCommandItem,
} from "../../lib/savedCommandVars";
import { cn } from "../../lib/utils";
import type {
  ActiveRunInfo, AiModelsCatalog, AlertQueueItem, AlertTriageThread, ChatMessage,
  ChatSkillDefinition, ChatToolConfig, LearningProposalCard, LiveChatState, Persona,
  ProviderDescriptor, QueueCopilotMode, QueueFloatingRect, SocLearningEntry, ToolDefinition,
} from "../../types";
import {
  AUTO_SENTINEL, bindPointerSession, buildQuickPrompts, clampDockedWidth, clampFloatingRect,
  computeExpandedFloatingRect, FALLBACK_PROVIDERS, FLOATING_MARGIN, getScaledViewport,
  MANUAL_MODEL_SENTINEL, MIN_FLOATING_HEIGHT, MIN_FLOATING_WIDTH, QueueCopilotControls,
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
  onSelectThread: (threadId: string) => void;
  onCreateThread: (alertId: string, title?: string) => void;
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
  onEscalateToSwarm?: (alert: AlertQueueItem) => void;
  savedCommands?: SavedCommandItem[];
  onRecordSavedCommandUse?: (commandId: string) => void | Promise<void>;
  onOpenSavedCommandsModal?: () => void;
}

type ResizeEdge = "se" | "w" | "s" | "sw";

export function QueueCopilotShell(props: QueueCopilotShellProps) {
  const { alert, selectedAlert, provider, mode, open, minimized, expanded, pinned, floatingRect, dockedWidth, uiZoom, threads, messages, liveStates, personas } = props;
  const [toolConfig, setToolConfig] = useState<ChatToolConfig>(props.threadToolConfig ?? DEFAULT_CHAT_TOOL_CONFIG);
  const [toolPickerOpen, setToolPickerOpen] = useState(false);
  const [controlsExpanded, setControlsExpanded] = useState(false);
  const [renamingThread, setRenamingThread] = useState(false);
  const [threadTitleDraft, setThreadTitleDraft] = useState("");
  const [threadTitleOverrides, setThreadTitleOverrides] = useState<Record<string, string>>({});
  const [activePersona, setActivePersona] = useState<Persona | null>(null);
  const [composerDraft, setComposerDraft] = useState("");
  const [varsModalCommand, setVarsModalCommand] = useState<SavedCommandItem | null>(null);
  const [tabContextMenu, setTabContextMenu] = useState<{ thread: AlertTriageThread; x: number; y: number } | null>(null);
  const [selectedProvider, setSelectedProvider] = useState(props.defaultProvider || "ollama");
  const [selectedModel, setSelectedModel] = useState(AUTO_SENTINEL);
  const [manualModel, setManualModel] = useState("");
  const [personaId, setPersonaId] = useState(AUTO_SENTINEL);
  const [reasoningEffort, setReasoningEffort] = useState(AUTO_SENTINEL);
  const [modelsCatalog, setModelsCatalog] = useState<AiModelsCatalog | null>(null);
  const [probingModels, setProbingModels] = useState(false);
  const [modelProbeError, setModelProbeError] = useState("");
  const [learningOverrides, setLearningOverrides] = useState<Record<string, LearningProposalCard>>({});
  const [localVis, setLocalVis] = useState({ show_thinking: true, show_tools: true, show_matched_findings: true });
  const [viewportTick, setViewportTick] = useState(0);
  const [liveRect, setLiveRect] = useState<QueueFloatingRect>(floatingRect);
  const [liveDockedWidth, setLiveDockedWidth] = useState(() => clampDockedWidth(dockedWidth));
  const [resizingDock, setResizingDock] = useState(false);
  const [draggingFloating, setDraggingFloating] = useState(false);
  const liveRectRef = useRef(liveRect);
  const liveDockedWidthRef = useRef(liveDockedWidth);
  const toolConfigOpRef = useRef(0);
  const activeContextKeyRef = useRef("");
  useLayoutEffect(() => {
    liveRectRef.current = liveRect;
    liveDockedWidthRef.current = liveDockedWidth;
  }, [liveRect, liveDockedWidth]);

  const resolvedThreadId = props.activeThreadId || threads[0]?.id || "_primary";
  const activeThread = threads.find((t) => t.id === resolvedThreadId);
  const activeThreadTitle = threadTitleOverrides[resolvedThreadId] ?? activeThread?.title ?? "Triage Thread";
  const showThinking = props.showThinking ?? localVis.show_thinking;
  const showTools = props.showTools ?? localVis.show_tools;
  const showMatchedFindings = props.showMatchedFindings ?? localVis.show_matched_findings;

  useEffect(() => { setSelectedProvider(props.defaultProvider || "ollama"); }, [props.defaultProvider]);
  useEffect(() => { setRenamingThread(false); setTabContextMenu(null); }, [alert?.id]);
  useEffect(() => { setLiveRect(floatingRect); }, [floatingRect.x, floatingRect.y, floatingRect.width, floatingRect.height]);
  useEffect(() => { setLiveDockedWidth(clampDockedWidth(dockedWidth)); }, [dockedWidth]);

  useEffect(() => {
    if (typeof window === "undefined") return;
    const onResize = () => {
      const { vw, vh } = getScaledViewport(uiZoom);
      if (vw < 200 || vh < 200) return;
      setViewportTick((t) => t + 1);
    };
    window.addEventListener("resize", onResize);
    return () => window.removeEventListener("resize", onResize);
  }, [uiZoom]);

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
    void soclensApi.listAiModels(undefined, props.llmBaseUrl || undefined, false).then((cat) => {
      if (cancelled || !cat) return;
      setModelsCatalog(cat);
      if (!props.defaultProvider && cat.default_provider) setSelectedProvider(cat.default_provider);
    }).catch((err) => { if (!cancelled) setModelProbeError(String(err)); });
    return () => { cancelled = true; };
  }, [open, props.defaultProvider, props.llmBaseUrl]);

  const catalogProviders = modelsCatalog?.providers.map((p) => p.provider) ?? [];
  const providerList = useMemo(() => Array.from(new Set([...(catalogProviders.length ? catalogProviders : FALLBACK_PROVIDERS), ...Object.keys(props.providerStatus || {}), selectedProvider].filter(Boolean))), [catalogProviders, props.providerStatus, selectedProvider]);
  const selectedProvInfo = modelsCatalog?.providers.find((p) => p.provider.toLowerCase() === selectedProvider.toLowerCase());
  const discoveredModels = useMemo(() => Array.from(new Set([...(selectedProvInfo?.models ?? []), ...(props.modelOptionsByProvider?.[selectedProvider] ?? []), ...(selectedProvider === props.defaultProvider ? props.availableModels : [])].filter(Boolean))), [selectedProvInfo?.models, props.modelOptionsByProvider, selectedProvider, props.defaultProvider, props.availableModels]);

  const effectiveModelError = modelProbeError || selectedProvInfo?.error || "";
  const isProbing = Boolean(props.modelsLoading) || probingModels;
  const fetchedTools = useAvailableTools(
    false,
    undefined,
    undefined,
    Boolean(props.toolCatalog && props.toolCatalog.length > 0),
  );
  const effectiveCatalog =
    props.toolCatalog && props.toolCatalog.length > 0 ? props.toolCatalog : fetchedTools;
  const totalTools = effectiveCatalog.length;
  const toolCount = countEnabledTools(toolConfig, effectiveCatalog);
  const activeRuns = props.activeRuns ?? [];
  const activeStreams = liveStates.filter((s) => s.kind === "stream" && s.status === "running");
  const matchedRun = alert ? activeRuns.find((r) => r.scope_type === "queue" && r.scope_id === alert.id && r.sub_id === resolvedThreadId) : undefined;
  const activeRunId = matchedRun?.run_id ?? activeStreams[0]?.run_id ?? null;
  const hasActiveStream = activeStreams.length > 0 || Boolean(matchedRun);
  const currentContextKey = `${alert?.id ?? ""}:${resolvedThreadId}`;
  if (activeContextKeyRef.current !== currentContextKey) {
    activeContextKeyRef.current = currentContextKey;
    toolConfigOpRef.current += 1;
  }
  const quickPrompts = useMemo(() => buildQuickPrompts(alert, provider), [alert, provider]);
  const renderedFloatingRect = useMemo(() => {
    const { vw, vh } = getScaledViewport(uiZoom);
    if (vw < 200 || vh < 200) return liveRect;
    return expanded ? computeExpandedFloatingRect(vw, vh) : clampFloatingRect(liveRect, vw, vh);
  }, [expanded, liveRect, uiZoom, viewportTick]);

  async function handleRefreshModels() {
    setProbingModels(true); setModelProbeError(""); props.onRefreshModels?.(selectedProvider);
    try {
      const cat = await soclensApi.listAiModels(selectedProvider || undefined, props.llmBaseUrl || undefined, true);
      if (cat && typeof cat === "object") {
        setModelsCatalog(cat);
        const info = cat.providers?.find((p) => p.provider.toLowerCase() === selectedProvider.toLowerCase());
        if (info && !info.ok && info.error) setModelProbeError(info.error);
      }
    } catch (err) { setModelProbeError(String(err)); } finally { setProbingModels(false); }
  }

  async function handleInvestigationModeChange(nextMode: "full" | "ask") {
    const prevCfg = toolConfig;
    const nextCfg: ChatToolConfig = { ...toolConfig, tools_enabled: nextMode === "full" };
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

  async function commitRenameThread() {
    const trimmed = threadTitleDraft.trim();
    setRenamingThread(false);
    if (!trimmed || trimmed === activeThreadTitle) return;
    const prevOverride = threadTitleOverrides[resolvedThreadId];
    setThreadTitleOverrides((prev) => ({ ...prev, [resolvedThreadId]: trimmed }));
    try {
      if (props.onRenameThread) await props.onRenameThread(resolvedThreadId, trimmed);
      else await soclensApi.renameAlertThread(resolvedThreadId, trimmed);
    } catch {
      setThreadTitleOverrides((prev) => {
        const next = { ...prev };
        if (prevOverride === undefined) delete next[resolvedThreadId];
        else next[resolvedThreadId] = prevOverride;
        return next;
      });
    }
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

  const pointerCleanupRef = useRef<(() => void) | null>(null);
  useEffect(() => {
    return () => {
      pointerCleanupRef.current?.();
      pointerCleanupRef.current = null;
    };
  }, []);

  function handleDragPointerDown(e: React.PointerEvent<HTMLDivElement>) {
    if (mode !== "floating" || expanded || e.button !== 0 || (e.target as HTMLElement | null)?.closest("button, input, select, textarea, a, [role='button']")) return;
    e.preventDefault();
    pointerCleanupRef.current?.();
    const { vw, vh, zoom } = getScaledViewport(uiZoom);
    const [startX, startY, startRect] = [e.clientX, e.clientY, clampFloatingRect(liveRectRef.current, vw, vh)];
    setDraggingFloating(true);
    pointerCleanupRef.current = bindPointerSession(
      (ev) => { const next = clampFloatingRect({ ...startRect, x: startRect.x + (ev.clientX - startX) / zoom, y: startRect.y + (ev.clientY - startY) / zoom }, vw, vh); liveRectRef.current = next; setLiveRect(next); },
      () => { pointerCleanupRef.current = null; setDraggingFloating(false); props.onChangeFloatingRect(liveRectRef.current); },
    );
  }

  function handleFloatingResizePointerDown(edge: ResizeEdge, e: React.PointerEvent) {
    if (mode !== "floating" || expanded || e.button !== 0) return;
    e.preventDefault(); e.stopPropagation();
    pointerCleanupRef.current?.();
    const { vw, vh, zoom } = getScaledViewport(uiZoom);
    const [startX, startY, startRect] = [e.clientX, e.clientY, clampFloatingRect(liveRectRef.current, vw, vh)];
    pointerCleanupRef.current = bindPointerSession((ev) => {
      const [dx, dy] = [(ev.clientX - startX) / zoom, (ev.clientY - startY) / zoom];
      let { x, y, width, height } = startRect;
      if (edge === "se") { width = Math.max(MIN_FLOATING_WIDTH, startRect.width + dx); height = Math.max(MIN_FLOATING_HEIGHT, startRect.height + dy); }
      else if (edge === "s") { height = Math.max(MIN_FLOATING_HEIGHT, startRect.height + dy); }
      else { const right = startRect.x + startRect.width; x = Math.max(FLOATING_MARGIN, Math.min(right - MIN_FLOATING_WIDTH, startRect.x + dx)); width = right - x; if (edge === "sw") height = Math.max(MIN_FLOATING_HEIGHT, startRect.height + dy); }
      const next = clampFloatingRect({ x, y, width, height }, vw, vh);
      liveRectRef.current = next; setLiveRect(next);
    }, () => { pointerCleanupRef.current = null; props.onChangeFloatingRect(liveRectRef.current); });
  }

  function handleDockResizePointerDown(e: React.PointerEvent) {
    if (mode !== "docked" || e.button !== 0) return;
    e.preventDefault();
    pointerCleanupRef.current?.();
    const { zoom } = getScaledViewport(uiZoom);
    const [startX, startWidth] = [e.clientX, liveDockedWidthRef.current];
    setResizingDock(true);
    pointerCleanupRef.current = bindPointerSession(
      (ev) => { const next = clampDockedWidth(startWidth - (ev.clientX - startX) / zoom); liveDockedWidthRef.current = next; setLiveDockedWidth(next); },
      () => { pointerCleanupRef.current = null; setResizingDock(false); props.onChangeDockedWidth(liveDockedWidthRef.current); },
    );
  }

  if (mode !== "embedded" && !open) {
    return mode === "floating" && hasActiveStream ? (
      <button type="button" onClick={props.onOpen} data-testid="copilot-minimized-pill" className="sl-floating-pill fixed bottom-9 right-4 z-40 inline-flex items-center gap-2 rounded-full px-3.5 py-2 text-xs font-semibold text-bright">
        <span className="h-2 w-2 animate-pulse rounded-full bg-cyan-bright" /><Sparkles className="h-3.5 w-3.5 text-accent-bright" /><span>AI Copilot</span>
        {alert && <span className="font-mono text-[0.65625rem] text-cyan-bright">{alert.external_id}</span>}
      </button>
    ) : null;
  }

  if (mode === "floating" && minimized) {
    return (
      <div role="region" aria-label="Queue AI Copilot Minimized" data-testid="copilot-minimized-pill" className="sl-floating-pill fixed bottom-9 right-4 z-40 flex items-center gap-1.5 rounded-full py-1.5 pl-3 pr-1.5 text-xs">
        <button type="button" onClick={props.onToggleMinimized} className="flex min-w-0 items-center gap-2 text-left text-bright" title="Restore hovering AI Copilot">
          {hasActiveStream && <span className="h-2 w-2 shrink-0 animate-pulse rounded-full bg-cyan-bright" />}
          <Sparkles className="h-3.5 w-3.5 shrink-0 text-accent-bright" /><span className="font-semibold">AI Copilot</span>
          {alert ? <span className="max-w-[160px] truncate rounded bg-deep/90 px-1.5 py-0.5 font-mono text-[0.625rem] text-cyan-bright">{alert.external_id}</span> : <span className="text-[0.6875rem] text-dim">Ready</span>}
        </button>
        <Button type="button" size="icon" variant="ghost" className="h-6 w-6 rounded-full" aria-label="Dock AI Copilot" title="Dock to right rail" onClick={() => props.onChangeMode("docked")}><PanelRight className="h-3 w-3" /></Button>
        <Button type="button" size="icon" variant="ghost" className="h-6 w-6 rounded-full" aria-label="Close AI Copilot" title="Close AI Copilot" onClick={props.onClose}><X className="h-3 w-3" /></Button>
      </div>
    );
  }

  const sourceBadge = provider?.short_badge || alert?.source_label || (alert ? alert.source.toUpperCase() : "");
  const showFollowSelected = Boolean(pinned && alert && selectedAlert && selectedAlert.id !== alert.id);
  const timelineMessages = messages.map((m) => learningOverrides[m.id] ? { ...m, learning_proposal: learningOverrides[m.id] } : m);
  const canDeleteCtxThread = Boolean(tabContextMenu && tabContextMenu.thread.id !== "_primary" && !tabContextMenu.thread.id.endsWith("_primary") && threads.length > 1 && threads[0]?.id !== tabContextMenu.thread.id);
  const contextMenuSections: ContextMenuSection[] = tabContextMenu && alert ? [
    {
      id: "thread-actions",
      items: [
        { id: "rename-thread", label: "Rename Thread", icon: <Pencil className="h-3.5 w-3.5" />, onSelect: () => { if (tabContextMenu.thread.id !== resolvedThreadId) props.onSelectThread(tabContextMenu.thread.id); setThreadTitleDraft(threadTitleOverrides[tabContextMenu.thread.id] ?? tabContextMenu.thread.title); setRenamingThread(true); } },
        ...(props.onOpenInTileWorkspace ? [{ id: "open-tile", label: "Open in Tile Workspace", icon: <LayoutGrid className="h-3.5 w-3.5" />, onSelect: () => props.onOpenInTileWorkspace?.(alert.id, tabContextMenu.thread.id, `${alert.external_id}: ${threadTitleOverrides[tabContextMenu.thread.id] ?? tabContextMenu.thread.title}`) }] : []),
        { id: "thread-tools", label: "Configure Tools...", icon: <Wrench className="h-3.5 w-3.5" />, onSelect: () => { if (tabContextMenu.thread.id !== resolvedThreadId) props.onSelectThread(tabContextMenu.thread.id); setToolPickerOpen(true); } },
      ],
    },
    ...(canDeleteCtxThread ? [{
      id: "thread-danger",
      items: [{ id: "delete-thread", label: "Delete Thread", icon: <Trash2 className="h-3.5 w-3.5" />, destructive: true, onSelect: async () => { await props.onDeleteThread?.(tabContextMenu.thread.id); } }],
    }] : []),
  ] : [];

  const shellContent = (
    <div data-testid="queue-copilot-shell" data-mode={mode} data-user={props.currentUserId} className="flex h-full min-h-0 flex-1 flex-col overflow-hidden bg-background">
      {mode === "embedded" ? (
        <div
          data-testid="copilot-embedded-bar"
          className="flex h-[34px] min-h-[34px] shrink-0 items-center justify-between gap-1.5 border-b border-border bg-header/90 px-2"
        >
          <div className="sl-scroll-thin flex min-w-0 flex-1 items-center gap-1 overflow-x-auto">
            {threads.map((th) => (
              <Button
                key={th.id}
                type="button"
                size="xs"
                variant={th.id === resolvedThreadId ? "default" : "ghost"}
                onClick={() => props.onSelectThread(th.id)}
                onContextMenu={(e) => {
                  e.preventDefault();
                  e.stopPropagation();
                  setTabContextMenu({ thread: th, x: e.clientX, y: e.clientY });
                }}
                className="h-6 max-w-[140px] shrink-0 gap-1 px-2 text-[0.65625rem]"
              >
                <span className="truncate">{threadTitleOverrides[th.id] ?? th.title}</span>
                {th.auto_named && !th.title_locked && (
                  <Badge variant="purple" className="px-1 py-0 text-[0.53125rem]">Auto</Badge>
                )}
              </Button>
            ))}
            {alert && (
              <Button
                type="button"
                size="xs"
                variant="outline"
                onClick={() => props.onCreateThread(alert.id)}
                className="h-6 shrink-0 px-1.5 text-[0.65625rem]"
              >
                + Tab
              </Button>
            )}
            {activeThread && !renamingThread && (
              <Button
                type="button"
                size="icon"
                variant="ghost"
                aria-label="Rename Queue Thread"
                title="Rename thread"
                className="h-6 w-6 shrink-0"
                onClick={() => {
                  setThreadTitleDraft(activeThreadTitle);
                  setRenamingThread(true);
                }}
              >
                <Pencil className="h-3 w-3" />
              </Button>
            )}
          </div>

          <div className="flex shrink-0 items-center gap-1">
            {alert && (
              <Button
                type="button"
                size="xs"
                variant={pinned ? "cyan" : "ghost"}
                aria-pressed={pinned}
                className="h-6 px-1.5 text-[0.625rem]"
                onClick={props.onTogglePinned}
                title={pinned ? "Context pinned — click to follow queue selection" : "Pin context while browsing queue"}
              >
                {pinned ? <Lock className="h-3 w-3" /> : <Pin className="h-3 w-3" />}
                <span className="hidden sm:inline">{pinned ? "Pinned" : "Pin"}</span>
              </Button>
            )}
            {alert && props.onEscalateToSwarm && (
              <Button
                type="button"
                size="xs"
                variant="outline"
                className="h-6 px-1.5 text-[0.625rem]"
                onClick={() => props.onEscalateToSwarm?.(alert)}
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
            <Button
              type="button"
              size="xs"
              variant="ghost"
              className="h-6 px-1.5 text-[0.625rem]"
              onClick={() => props.onChangeMode("floating")}
              title="Pop out into hovering AI Copilot"
            >
              <ArrowUpRight className="h-3 w-3" />
              <span>Pop Out</span>
            </Button>
            <Button
              type="button"
              size="xs"
              variant="ghost"
              className="h-6 px-1.5 text-[0.625rem]"
              onClick={() => props.onChangeMode("docked")}
              title="Dock AI Copilot to right rail"
            >
              <PanelRight className="h-3 w-3" />
              <span>Dock</span>
            </Button>
          </div>
        </div>
      ) : (
        <>
          {/* Compact Bar 1: Unified Header + Context (floating / docked) */}
          <div
            onPointerDown={handleDragPointerDown}
            data-testid="copilot-drag-handle"
            className={cn(
              "flex shrink-0 select-none flex-col gap-1 border-b border-border bg-bar/95 px-2.5 py-1.5",
              mode === "floating" && !expanded && (draggingFloating ? "cursor-grabbing" : "cursor-grab"),
            )}
          >
            <div className="flex flex-nowrap items-center justify-between gap-1.5">
              <div className="flex min-w-0 flex-1 items-center gap-1.5">
                {mode === "floating" && <GripHorizontal className="h-3.5 w-3.5 shrink-0 text-dim" />}
                <Sparkles className="h-3.5 w-3.5 shrink-0 text-accent-bright" />
                <span className="shrink-0 whitespace-nowrap text-xs font-bold text-bright">AI Copilot</span>
                {hasActiveStream && (
                  <span className="inline-flex shrink-0 items-center gap-1 rounded-full border border-cyan/50 bg-cyan-bg px-1.5 py-0 text-[9.5px] font-semibold text-cyan-bright">
                    <span className="h-1.5 w-1.5 animate-pulse rounded-full bg-cyan-bright" />Live
                  </span>
                )}
                {alert ? (
                  <div className="flex min-w-0 flex-1 items-center gap-1 text-[11px]">
                    <Badge variant="meta" className="shrink-0 px-1.5 py-0 font-mono text-[9.5px]">{sourceBadge}</Badge>
                    <span className="truncate font-medium text-foreground" title={`${alert.title} (${alert.external_id})`}>{alert.title}</span>
                    {alert.tenant_id && <Badge variant="meta" className="hidden shrink-0 px-1.5 py-0 font-mono text-[9.5px] sm:inline-flex">{alert.tenant_id}</Badge>}
                  </div>
                ) : (
                  <span className="truncate text-[11px] text-muted-foreground">Select an alert to focus context</span>
                )}
              </div>

              <div className="flex shrink-0 flex-nowrap items-center gap-1">
                {showFollowSelected && selectedAlert && (
                  <Button type="button" size="xs" variant="cyan" aria-label="Follow selected" className="h-5 whitespace-nowrap px-1.5 text-[10px]" onClick={props.onTogglePinned} title={`Switch copilot context to ${selectedAlert.external_id}`}>Follow</Button>
                )}
                {alert && (
                  <Button
                    type="button"
                    size="xs"
                    variant="outline"
                    className="h-5 whitespace-nowrap px-1.5 text-[10px]"
                    onClick={() => props.onEscalateToSwarm?.(alert)}
                    title="Escalate alert to Investigation Swarm"
                    data-testid="queue-escalate-swarm"
                  >
                    <Sparkles className="h-2.5 w-2.5 text-cyan-bright" />
                    {mode !== "floating" && <span>Escalate to Swarm</span>}
                  </Button>
                )}
                {alert && (
                  <Button type="button" size="xs" variant={pinned ? "cyan" : "ghost"} aria-pressed={pinned} aria-label={pinned ? "Pinned" : "Pin"} className="h-5 whitespace-nowrap px-1.5 text-[10px]" onClick={props.onTogglePinned} title={pinned ? "Context pinned — click to follow queue selection" : "Pin context while browsing queue"}>
                    {pinned ? <Lock className="h-2.5 w-2.5" /> : <Pin className="h-2.5 w-2.5" />}
                    {mode !== "floating" && <span>{pinned ? "Pinned" : "Pin"}</span>}
                  </Button>
                )}
                {mode === "floating" ? (
                  <>
                    <Button type="button" size="xs" variant="ghost" className="h-6 whitespace-nowrap px-1.5 text-[10.5px]" title="Dock AI Copilot to right rail" onClick={() => props.onChangeMode("docked")}><PanelRight className="h-3 w-3" /><span>Dock</span></Button>
                    <Button type="button" size="icon" variant="ghost" className="h-6 w-6" aria-label={expanded ? "Compact AI Copilot" : "Expand AI Copilot"} title={expanded ? "Restore compact size" : "Expand for deep analysis"} onClick={props.onToggleExpanded}>{expanded ? <Minimize2 className="h-3 w-3" /> : <Maximize2 className="h-3 w-3" />}</Button>
                    <Button type="button" size="icon" variant="ghost" className="h-6 w-6" aria-label="Minimize AI Copilot" title="Minimize to floating pill" onClick={props.onToggleMinimized}><Minus className="h-3 w-3" /></Button>
                    <Button type="button" size="icon" variant="ghost" className="h-6 w-6" aria-label="Close AI Copilot" title="Close AI Copilot" onClick={props.onClose}><X className="h-3.5 w-3.5" /></Button>
                  </>
                ) : (
                  <>
                    <Button type="button" size="xs" variant="ghost" className="h-6 whitespace-nowrap px-1.5 text-[10.5px]" title="Switch to non-modal hovering AI Copilot" onClick={() => props.onChangeMode("floating")}><ArrowUpRight className="h-3 w-3" /><span>Float</span></Button>
                    <Button type="button" size="icon" variant="ghost" className="h-6 w-6" aria-label="Close AI Copilot" title="Close AI Copilot" onClick={props.onClose}><X className="h-3.5 w-3.5" /></Button>
                  </>
                )}
              </div>
            </div>

            {(props.selectedAlertCount ?? 0) >= 2 && props.onCorrelateSelected && (
              <div className="flex items-center justify-between gap-2 rounded border border-cyan/30 bg-cyan-bg/40 px-2 py-0.5 text-[10.5px]">
                <span className="text-cyan-bright">{props.selectedAlertCount} alerts selected in queue</span>
                <Button type="button" size="xs" variant="cyan" className="h-5 px-2 text-[10px]" onClick={props.onCorrelateSelected}><GitMerge className="h-3 w-3" />Correlate {props.selectedAlertCount} selected alerts</Button>
              </div>
            )}
          </div>

          <QueueCopilotControls
            alert={alert} threads={threads} activeThreadId={resolvedThreadId} threadTitleOverrides={threadTitleOverrides}
            renamingThread={renamingThread} threadTitleDraft={threadTitleDraft} controlsExpanded={controlsExpanded}
            investigationMode={toolConfig.tools_enabled ? "full" : "ask"} toolCount={toolCount} totalTools={totalTools}
            selectedProvider={selectedProvider} providerList={providerList} providerStatus={props.providerStatus}
            selectedModel={selectedModel} manualModel={manualModel} defaultModel={props.defaultModel} discoveredModels={discoveredModels}
            personaId={personaId} personas={personas} reasoningEffort={reasoningEffort} isProbingModels={isProbing}
            effectiveModelError={effectiveModelError} selectedProvBaseUrl={selectedProvInfo?.base_url}
            showThinking={showThinking} showTools={showTools} showMatchedFindings={showMatchedFindings}
            hasActiveRun={hasActiveStream} tenantLearnings={props.tenantLearnings}
            onSelectThread={props.onSelectThread} onCreateThread={() => { if (alert) props.onCreateThread(alert.id); }}
            onStartRenameThread={() => { setThreadTitleDraft(activeThreadTitle); setRenamingThread(true); }}
            onChangeThreadTitleDraft={setThreadTitleDraft} onCommitRenameThread={() => void commitRenameThread()}
            onCancelRenameThread={() => setRenamingThread(false)} onThreadContextMenu={(thread, x, y) => setTabContextMenu({ thread, x, y })}
            onOpenToolPicker={() => setToolPickerOpen(true)}
            onOpenInTileWorkspace={props.onOpenInTileWorkspace && alert ? () => props.onOpenInTileWorkspace?.(alert.id, resolvedThreadId, `${alert.external_id}: ${activeThreadTitle}`) : undefined}
            onStopActiveRun={() => handleStopActiveRun()} onToggleControlsExpanded={() => setControlsExpanded((v) => !v)}
            onChangeInvestigationMode={(m) => void handleInvestigationModeChange(m)}
            onChangeProvider={(prov) => { setSelectedProvider(prov); setSelectedModel(AUTO_SENTINEL); }}
            onChangeModel={setSelectedModel} onChangeManualModel={setManualModel} onChangePersonaId={setPersonaId}
            onChangeReasoningEffort={setReasoningEffort} onRefreshModels={() => void handleRefreshModels()}
            onToggleVisibility={(k, v) => { setLocalVis((prev) => ({ ...prev, [k]: v })); props.onToggleVisibility?.(k, v); }}
            onTeachKnowledge={props.onTeachKnowledge && alert ? () => props.onTeachKnowledge?.(alert) : undefined}
          />
        </>
      )}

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
        alertContext={alert ? { externalId: alert.external_id, title: alert.title, tenantId: alert.tenant_id } : null}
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

      <ChatContextMenu open={Boolean(tabContextMenu)} x={tabContextMenu?.x ?? 0} y={tabContextMenu?.y ?? 0} onClose={() => setTabContextMenu(null)} sections={contextMenuSections} />
      {alert && (
        <ChatToolPickerModal
          open={toolPickerOpen} onOpenChange={setToolPickerOpen} scopeType="queue" scopeId={alert.id} subId={resolvedThreadId}
          chatTitle={`${alert.external_id} — ${activeThreadTitle}`} initialConfig={toolConfig} catalog={effectiveCatalog}
          onSaved={(saved) => { setToolConfig(saved); if (props.onSetThreadToolConfig) void props.onSetThreadToolConfig(resolvedThreadId, saved); }}
        />
      )}
    </div>
  );

  if (mode === "embedded") return shellContent;
  if (mode === "docked") {
    return (
      <aside aria-label="Queue AI Copilot" data-testid="copilot-docked-rail" className="relative flex h-full min-h-0 shrink-0 flex-row bg-background">
        <div role="separator" aria-orientation="vertical" aria-label="Resize docked AI Copilot" data-dragging={resizingDock ? "true" : "false"} onPointerDown={handleDockResizePointerDown} className="sl-resize-gutter" />
        <div style={{ width: liveDockedWidth }} className="flex h-full min-h-0 flex-col">{shellContent}</div>
      </aside>
    );
  }

  return (
    <div
      role="region" aria-label="Queue AI Copilot" data-testid="copilot-floating-window"
      style={{ left: renderedFloatingRect.x, top: renderedFloatingRect.y, width: renderedFloatingRect.width, height: renderedFloatingRect.height }}
      className="sl-floating-copilot fixed z-40 flex max-h-[calc(100vh-8rem)] flex-col overflow-hidden"
    >
      {shellContent}
      {!expanded && (
        <>
          <div aria-label="Resize floating AI Copilot left edge" onPointerDown={(e) => handleFloatingResizePointerDown("w", e)} className="absolute inset-y-2 left-0 z-10 w-1.5 cursor-ew-resize" />
          <div aria-label="Resize floating AI Copilot bottom edge" onPointerDown={(e) => handleFloatingResizePointerDown("s", e)} className="absolute inset-x-3 bottom-0 z-10 h-1.5 cursor-ns-resize" />
          <div aria-label="Resize floating AI Copilot bottom-left" onPointerDown={(e) => handleFloatingResizePointerDown("sw", e)} className="absolute bottom-0 left-0 z-20 h-3 w-3 cursor-nesw-resize" />
          <div aria-label="Resize floating AI Copilot" onPointerDown={(e) => handleFloatingResizePointerDown("se", e)} title="Drag to resize" className="absolute bottom-0 right-0 z-20 flex h-4 w-4 cursor-nwse-resize items-end justify-end p-0.5 text-dim hover:text-accent-bright">
            <svg viewBox="0 0 10 10" className="h-2.5 w-2.5" aria-hidden="true"><path d="M9 1L1 9M9 5L5 9" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" /></svg>
          </div>
        </>
      )}
    </div>
  );
}
