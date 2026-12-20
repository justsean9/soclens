import { memo, useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  AlertTriangle, ArrowDown, ArrowUp, AtSign, Check, Copy, FileCheck2, FilePlus2,
  PanelRightOpen, Send, Shield, Slash, Square,
} from "lucide-react";
import { DEFAULT_CHAT_SKILLS, detectActiveTrigger } from "../../lib/chatSkills";
import { copyTextSafely } from "../../lib/clipboard";
import { isImeComposing } from "../../lib/keyboard";
import { SAVED_COMMAND_LOOKBACKS, type SavedCommandItem } from "../../lib/savedCommandVars";
import { cn } from "../../lib/utils";
import { useSafeTimeout } from "../../hooks/useSafeTimeout";
import { useVirtualList } from "../ui/VirtualList";
import type {
  ActiveRunInfo, ChatMessage, ChatSkillDefinition, ChatToolConfig, DiscoveredTenant,
  LearningProposalCard, LiveChatState, Persona, SigmaEmbedCard, ToolDefinition,
} from "../../types";
import { Badge } from "../ui/badge";
import { Button } from "../ui/button";
import { Card } from "../ui/card";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "../ui/tabs";
import { ChatComposerPlusMenu } from "./ChatComposerPlusMenu";
import { ChatComposerScopeBar, SHORT_LOOKBACK_LABELS, type ComposerAlertScope } from "./ChatComposerScopeBar";
import { ChatMarkdown } from "./ChatMarkdown";
import { ComposerCommandMenu, useComposerMenuItems } from "./ComposerCommandMenu";
import { InvestigationTraceCard } from "./InvestigationTraceCard";
import { LearningProposalCardView } from "./LearningProposalCard";

export const DEFAULT_STARTER_PROMPTS: ReadonlyArray<{ label: string; prompt: string }> = [
  { label: "Triage high-severity alerts", prompt: "Triage high-severity alerts" },
  { label: "/spl Search failed logins", prompt: "/spl Search failed logins" },
  { label: "/lookup 198.51.100.42", prompt: "/lookup 198.51.100.42" },
  { label: "/sigma Draft PowerShell rule", prompt: "/sigma Draft PowerShell rule" },
];

export interface TimelineProps {
  messages: ChatMessage[];
  liveStates: LiveChatState[];
  showThinking: boolean;
  showTools: boolean;
  showMatchedFindings?: boolean;
  activeRuns?: ActiveRunInfo[];
  onStopRun?: (runId: string) => void | Promise<void>;
  stepsExpanded?: boolean;
  centered?: boolean;
  compact?: boolean;
  inlineError?: string | null;
  testId?: string;
  emptyStateTitle?: string;
  emptyStateHint?: string;
  starterPrompts?: ReadonlyArray<{ label: string; prompt: string }>;
  onStarterPrompt?: (prompt: string) => void;
  onFindingClick?: (finding: string) => void;
  onLearningProposalResolved?: (messageId: string, updated: LearningProposalCard) => void;
  onUseMessageAsCloseout?: (content: string, mode: "replace" | "append") => void;
  onPopOutSigma?: (card: SigmaEmbedCard) => void;
  onPopOutMessage?: (message: ChatMessage) => void;
}

function SigmaInlineCard({
  card,
  onPopOut,
}: {
  card: SigmaEmbedCard;
  onPopOut?: (card: SigmaEmbedCard) => void;
}) {
  const [tab, setTab] = useState<"spl" | "cim" | "stanza" | "s1ql">("spl");
  const [copied, setCopied] = useState(false);
  const scheduleTimeout = useSafeTimeout();
  const map = { spl: card.spl, cim: card.cim_tstats, stanza: card.savedsearch, s1ql: card.s1ql };

  return (
    <Card className="mt-2.5 border-border-strong bg-bar/80 p-2.5">
      <Tabs value={tab} onValueChange={(v) => setTab(v as typeof tab)}>
        <div className="flex flex-wrap items-center justify-between gap-2">
          <strong className="text-[0.71875rem] text-cyan-bright">
            Sigma Conversion • {card.title} ({card.pipeline})
          </strong>
          <div className="flex items-center gap-1.5">
            <TabsList className="h-7 p-0.5">
              {(["spl", "cim", "stanza", "s1ql"] as const).map((k) => (
                <TabsTrigger key={k} value={k} className="px-2 py-0.5 text-[0.65625rem] uppercase">
                  {k === "stanza" ? "STANZA" : k}
                </TabsTrigger>
              ))}
            </TabsList>
            <Button
              type="button"
              variant="cyan"
              size="xs"
              onClick={() => {
                void copyTextSafely(map[tab]).then((ok) => {
                  if (ok) {
                    setCopied(true);
                    scheduleTimeout(() => setCopied(false), 1200);
                  }
                });
              }}
            >
              {copied ? "Copied" : "Copy"}
            </Button>
            {onPopOut && (
              <Button
                type="button"
                variant="outline"
                size="xs"
                aria-label="Pop out Sigma card"
                onClick={() => onPopOut(card)}
                className="gap-1"
              >
                <PanelRightOpen className="h-3 w-3" aria-hidden="true" />
                <span>Pop out</span>
              </Button>
            )}
          </div>
        </div>
        {(["spl", "cim", "stanza", "s1ql"] as const).map((key) => (
          <TabsContent key={key} value={key} className="mt-2">
            <pre className="overflow-x-auto rounded border border-border bg-deep p-2 font-mono text-[0.6875rem] text-foreground">
              {map[key]}
            </pre>
          </TabsContent>
        ))}
      </Tabs>
    </Card>
  );
}

interface MessageRowProps {
  m: ChatMessage;
  compact: boolean;
  showThinking: boolean;
  showTools: boolean;
  showMatchedFindings: boolean;
  stepsExpanded: boolean;
  defaultOpen: boolean;
  isCopied: boolean;
  appliedMode: "replace" | "append" | null;
  onCopy: (id: string, content: string) => void;
  onFindingClick?: (finding: string) => void;
  onLearningProposalResolved?: (messageId: string, updated: LearningProposalCard) => void;
  onUseMessageAsCloseout?: (text: string, mode: "replace" | "append") => void;
  onAppliedCloseout: (id: string, mode: "replace" | "append") => void;
  onPopOutSigma?: (card: SigmaEmbedCard) => void;
  onPopOutMessage?: (message: ChatMessage) => void;
}

const DualChatMessageRow = memo(function DualChatMessageRow({
  m,
  compact,
  showThinking,
  showTools,
  showMatchedFindings,
  stepsExpanded,
  defaultOpen,
  isCopied,
  appliedMode,
  onCopy,
  onFindingClick,
  onLearningProposalResolved,
  onUseMessageAsCloseout,
  onAppliedCloseout,
  onPopOutSigma,
  onPopOutMessage,
}: MessageRowProps) {
  const isUser = m.role === "user";
  const trimmed = m.content.trim();
  const isErrorMsg =
    !isUser &&
    (trimmed.startsWith("**AI Error") ||
      trimmed.startsWith("Provider error:") ||
      trimmed.length === 0);
  const displayContent =
    !isUser && trimmed.length === 0
      ? "**AI Error:** No response text was returned for this turn. Check Expanded Logs or resend."
      : m.content;

  if (isUser) {
    return (
      <div
        className={cn(
          "ml-auto w-fit max-w-[85%] min-w-0 rounded-2xl rounded-br-sm border border-primary-border/35 bg-accent-active/70 shadow-sm",
          compact ? "px-3 py-2" : "px-4 py-2.5",
        )}
      >
        <div className="mb-1 flex items-center justify-end gap-2 text-[10.5px]">
          <span className="truncate font-semibold text-bright">{m.author}</span>
          <span className="shrink-0 font-mono text-[10px] text-dim">
            {new Date(m.created_at).toLocaleTimeString()}
          </span>
        </div>
        <div className="min-w-0 break-words">
          <ChatMarkdown content={displayContent} />
        </div>
      </div>
    );
  }

  return (
    <article
      className={cn(
        "group min-w-0 max-w-full",
        isErrorMsg && "rounded-r-lg border-l-2 border-rose-500/70 bg-rose-950/15 py-2 pl-3.5 pr-2",
      )}
    >
      <div className="mb-1.5 flex items-center justify-between gap-2 text-[11px]">
        <div className="flex min-w-0 items-center gap-2">
          <span
            className={cn(
              "truncate font-semibold",
              isErrorMsg ? "text-rose-300" : "text-accent-bright",
            )}
          >
            {m.author}
          </span>
          {isErrorMsg && (
            <Badge variant="destructive" className="gap-1 text-[9.5px]">
              <AlertTriangle className="h-2.5 w-2.5" />
              Error
            </Badge>
          )}
          <span className="shrink-0 font-mono text-[10px] text-dim">
            {new Date(m.created_at).toLocaleTimeString()}
          </span>
        </div>
        <div className="flex items-center gap-1">
          {onPopOutMessage && !isErrorMsg && trimmed.length > 0 && (
            <button
              type="button"
              aria-label="Pop out message"
              onClick={() => onPopOutMessage(m)}
              className="inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-[10px] text-dim opacity-0 transition-opacity hover:bg-accent hover:text-bright focus:opacity-100 group-hover:opacity-100"
            >
              <PanelRightOpen className="h-3 w-3" aria-hidden="true" />
              Pop out
            </button>
          )}
          <button
            type="button"
            aria-label="Copy message"
            onClick={() => onCopy(m.id, displayContent)}
            className="inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-[10px] text-dim opacity-0 transition-opacity hover:bg-accent hover:text-bright focus:opacity-100 group-hover:opacity-100"
          >
            {isCopied ? <Check className="h-3 w-3 text-ok-bright" /> : <Copy className="h-3 w-3" />}
            {isCopied ? "Copied" : "Copy"}
          </button>
        </div>
      </div>

      <InvestigationTraceCard
        key={`trace-${m.id}-${String(stepsExpanded)}`}
        thinking={m.thinking_steps}
        tools={m.tool_calls}
        showThinking={showThinking}
        showTools={showTools}
        stepsExpanded={defaultOpen}
      />

      {showMatchedFindings && m.matched_findings.length > 0 && (
        <div className="mb-2 flex flex-wrap items-center gap-1.5 rounded-lg border border-ok/35 bg-ok-bg/70 px-2.5 py-1.5">
          <span className="text-[10.5px] font-semibold text-ok-bright">
            Matched Findings ({m.matched_findings.length}):
          </span>
          {m.matched_findings.map((finding, idx) => (
            <button
              key={idx}
              type="button"
              onClick={() => onFindingClick?.(finding)}
              className="rounded border border-ok/40 bg-deep/80 px-1.5 py-0.5 font-mono text-[10px] text-ok-bright transition-colors hover:border-ok hover:bg-deep"
            >
              {finding}
            </button>
          ))}
        </div>
      )}

      <div className="min-w-0 break-words">
        <ChatMarkdown content={displayContent} />
      </div>
      {m.sigma_card && <SigmaInlineCard card={m.sigma_card} onPopOut={onPopOutSigma} />}
      {m.learning_proposal && (
        <LearningProposalCardView
          messageId={m.id}
          card={m.learning_proposal}
          onResolved={(updated) => onLearningProposalResolved?.(m.id, updated)}
        />
      )}
      {onUseMessageAsCloseout && !isErrorMsg && trimmed.length > 0 && (
        <div className="mt-2 flex flex-wrap items-center gap-1.5 border-t border-border/50 pt-1.5">
          <button
            type="button"
            onClick={() => {
              onUseMessageAsCloseout(displayContent, "replace");
              onAppliedCloseout(m.id, "replace");
            }}
            className="inline-flex items-center gap-1 rounded-md border border-ok/40 bg-ok-bg/60 px-2 py-0.5 text-[10.5px] font-medium text-ok-bright transition-colors hover:border-ok hover:bg-ok-bg"
            title="Replace the Inspector closeout note with this AI response"
          >
            {appliedMode === "replace" ? <Check className="h-3 w-3" /> : <FileCheck2 className="h-3 w-3" />}
            <span>{appliedMode === "replace" ? "Applied to Closeout" : "Use as Closeout"}</span>
          </button>
          <button
            type="button"
            onClick={() => {
              onUseMessageAsCloseout(displayContent, "append");
              onAppliedCloseout(m.id, "append");
            }}
            className="inline-flex items-center gap-1 rounded-md border border-border-strong/70 bg-card/80 px-2 py-0.5 text-[10.5px] font-medium text-muted-foreground transition-colors hover:border-accent-brand/60 hover:bg-accent hover:text-bright"
            title="Append this AI response to the Inspector closeout note"
          >
            {appliedMode === "append" ? (
              <Check className="h-3 w-3 text-ok-bright" />
            ) : (
              <FilePlus2 className="h-3 w-3" />
            )}
            <span>{appliedMode === "append" ? "Appended" : "Append to Note"}</span>
          </button>
        </div>
      )}
    </article>
  );
});

export function ChatTimeline({
  messages,
  liveStates,
  showThinking,
  showTools,
  showMatchedFindings = true,
  activeRuns = [],
  onStopRun,
  stepsExpanded,
  centered = false,
  compact = false,
  inlineError = null,
  testId,
  emptyStateTitle = "Ready to hunt",
  emptyStateHint = "Type / for SOC skills · @ to call a persona · Drag a chat to split",
  starterPrompts = DEFAULT_STARTER_PROMPTS,
  onStarterPrompt,
  onFindingClick,
  onLearningProposalResolved,
  onUseMessageAsCloseout,
  onPopOutSigma,
  onPopOutMessage,
}: TimelineProps) {
  const scrollRef = useRef<HTMLDivElement>(null);
  const scheduleTimeout = useSafeTimeout();
  const [nearBottom, setNearBottom] = useState(true);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [appliedCloseout, setAppliedCloseout] = useState<{
    id: string;
    mode: "replace" | "append";
  } | null>(null);
  const defaultOpen = stepsExpanded === true;
  const streams = liveStates.filter((s) => s.kind === "stream" && s.status === "running");
  const typers = liveStates.filter((s) => s.kind === "typing");

  const {
    virtualItems: virtualMessages,
    paddingTop: msgPaddingTop,
    paddingBottom: msgPaddingBottom,
    measureElement: measureMessage,
  } = useVirtualList({
    count: messages.length,
    estimateSize: compact ? 110 : 140,
    gap: compact ? 12 : 20,
    overscan: 6,
    scrollElementRef: scrollRef,
  });

  const scrollToBottom = useCallback(() => {
    const el = scrollRef.current;
    if (el) el.scrollTo({ top: el.scrollHeight, behavior: "smooth" });
  }, []);

  const handleScroll = () => {
    const el = scrollRef.current;
    if (!el) return;
    setNearBottom(el.scrollHeight - el.scrollTop - el.clientHeight < 96);
  };

  useEffect(() => {
    if (nearBottom && scrollRef.current) {
      scrollRef.current.scrollTop = scrollRef.current.scrollHeight;
    }
  }, [messages.length, streams.map((s) => s.content.length).join(","), nearBottom]);

  return (
    <div className="relative flex min-h-0 flex-1 flex-col overflow-hidden bg-transparent">
      <div
        ref={scrollRef}
        onScroll={handleScroll}
        data-testid={testId}
        className={cn(
          "min-h-0 flex-1 overflow-y-auto overflow-x-hidden",
          compact ? "px-3 pb-5 pt-3" : "px-6 pb-10 pt-6",
        )}
      >
        <div
          className={cn(
            "flex flex-col break-words",
            compact ? "gap-3" : "gap-5",
            centered && "mx-auto w-full max-w-4xl",
            messages.length === 0 && streams.length === 0 && "min-h-full",
          )}
        >
          {messages.length === 0 && streams.length === 0 && (
            <div className="flex flex-1 flex-col items-center justify-center py-8 text-center">
              <div className="mb-3 flex h-11 w-11 items-center justify-center rounded-2xl border border-border-strong/70 bg-card/80 text-accent-bright shadow-sm">
                <Shield className="h-5 w-5" />
              </div>
              <h3 className="text-sm font-semibold text-bright">{emptyStateTitle}</h3>
              <p className="mt-1 max-w-md text-xs text-muted-foreground">{emptyStateHint}</p>
              {onStarterPrompt && starterPrompts.length > 0 && (
                <div
                  role="group"
                  aria-label="Starter Prompts"
                  className="mt-4 flex max-w-xl flex-wrap items-center justify-center gap-1.5"
                >
                  {starterPrompts.map((chip) => (
                    <button
                      key={chip.label}
                      type="button"
                      onClick={() => onStarterPrompt(chip.prompt)}
                      className="rounded-full border border-border-strong/80 bg-card/85 px-3 py-1 text-[11px] font-medium text-foreground transition-colors hover:border-accent-brand hover:bg-accent hover:text-bright"
                    >
                      {chip.label}
                    </button>
                  ))}
                </div>
              )}
            </div>
          )}

          {msgPaddingTop > 0 && <div aria-hidden="true" style={{ height: msgPaddingTop }} />}
          {virtualMessages.map((vi) => {
            const m = messages[vi.index];
            return (
              <div key={m.id} ref={measureMessage(vi.index)}>
                <DualChatMessageRow
                  m={m}
                  compact={compact}
                  showThinking={showThinking}
                  showTools={showTools}
                  showMatchedFindings={showMatchedFindings}
                  stepsExpanded={Boolean(stepsExpanded)}
                  defaultOpen={defaultOpen}
                  isCopied={copiedId === m.id}
                  appliedMode={appliedCloseout?.id === m.id ? appliedCloseout.mode : null}
                  onCopy={(id, content) => {
                    void navigator.clipboard?.writeText(content);
                    setCopiedId(id);
                    scheduleTimeout(() => setCopiedId((prev) => (prev === id ? null : prev)), 1200);
                  }}
                  onFindingClick={onFindingClick}
                  onLearningProposalResolved={onLearningProposalResolved}
                  onUseMessageAsCloseout={onUseMessageAsCloseout}
                  onAppliedCloseout={(id, mode) => {
                    setAppliedCloseout({ id, mode });
                    scheduleTimeout(
                      () =>
                        setAppliedCloseout((prev) =>
                          prev?.id === id && prev.mode === mode ? null : prev,
                        ),
                      1400,
                    );
                  }}
                  onPopOutSigma={onPopOutSigma}
                  onPopOutMessage={onPopOutMessage}
                />
              </div>
            );
          })}
          {msgPaddingBottom > 0 && <div aria-hidden="true" style={{ height: msgPaddingBottom }} />}

          {streams.map((st) => {
            const matchedRun = activeRuns.find(
              (r) => r.scope_type === st.scope_type && r.scope_id === st.scope_id && r.sub_id === st.sub_id,
            );
            const runId = st.run_id ?? matchedRun?.run_id ?? null;

            return (
              <article
                key={`${st.analyst}-${st.sub_id}`}
                className="min-w-0 max-w-full rounded-r-lg border-l-2 border-cyan/60 pl-3.5"
              >
                <div className="mb-1.5 flex items-center justify-between gap-2 text-[0.6875rem]">
                  <div className="flex min-w-0 items-center gap-2">
                    <span className="truncate font-semibold text-cyan-bright">
                      Live Stream ({st.analyst})
                    </span>
                    <Badge variant="cyan">Running</Badge>
                  </div>
                  {runId && onStopRun && (
                    <Button
                      type="button"
                      variant="destructive"
                      size="xs"
                      className="sl-btn-danger min-h-[24px] shrink-0"
                      onClick={() => void Promise.resolve(onStopRun(runId)).catch(() => {})}
                    >
                      <Square className="h-2.5 w-2.5 fill-current" aria-hidden="true" />
                      Stop
                    </Button>
                  )}
                </div>

                <InvestigationTraceCard
                  thinking={st.thinking}
                  tools={st.tool_events}
                  showThinking={showThinking}
                  showTools={showTools}
                  stepsExpanded
                  isStreaming
                  startedAt={st.updated_at}
                />

                <div className="min-w-0 break-words">
                  <ChatMarkdown content={st.content || "Thinking..."} />
                </div>
              </article>
            );
          })}

          {typers.length > 0 && (
            <div className="text-[0.6875rem] italic text-muted-foreground">
              {typers.map((t) => t.analyst).join(", ")} typing...
            </div>
          )}

          {inlineError && (
            <div
              role="alert"
              className="flex items-start gap-2 rounded-xl border border-destructive/45 bg-destructive-bg p-3 text-xs text-destructive-bright"
            >
              <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-destructive-bright" aria-hidden="true" />
              <div className="min-w-0 flex-1 break-words">
                <div className="font-semibold text-destructive-bright">Chat Request Failed</div>
                <div className="mt-0.5 text-[0.6875rem]">{inlineError}</div>
              </div>
            </div>
          )}
        </div>
      </div>

      <div
        aria-hidden="true"
        data-testid="timeline-bottom-fade"
        className="pointer-events-none absolute inset-x-0 bottom-0 z-10 h-6 bg-gradient-to-t from-deep via-deep/65 to-transparent"
      />

      {!nearBottom && messages.length > 0 && (
        <button
          type="button"
          onClick={scrollToBottom}
          className="absolute bottom-3 left-1/2 z-20 inline-flex -translate-x-1/2 items-center gap-1 rounded-full border border-border-strong bg-card/95 px-3 py-1 text-[0.6875rem] font-medium text-bright shadow-lg backdrop-blur hover:border-accent-brand"
        >
          <ArrowDown className="h-3 w-3 text-accent-bright" />
          Jump to latest
        </button>
      )}
    </div>
  );
}

export interface ComposerProps {
  placeholder: string;
  disabled: boolean;
  onSend: (text: string) => void;
  onTyping?: (active: boolean) => void;
  activeRunId?: string | null;
  onStopRun?: (runId: string) => void | Promise<void>;
  draft?: string;
  onDraftChange?: (val: string) => void;
  centered?: boolean;
  compact?: boolean;
  variant?: "pill" | "standard";
  testId?: string;
  skills?: ChatSkillDefinition[];
  personas?: Persona[];
  activePersona?: Persona | null;
  onSelectPersona?: (persona: Persona | null) => void;
  onClientSlashAction?: (command: string) => void | Promise<void>;
  footerLeft?: React.ReactNode;
  footerRight?: React.ReactNode;
  scopeMode?: "hunt" | "queue";
  tenantId?: string;
  tenants?: ReadonlyArray<Pick<DiscoveredTenant, "tenant_id">>;
  onChangeTenant?: (tenantId: string) => void;
  alertContext?: ComposerAlertScope | null;
  lookback?: string;
  onChangeLookback?: (lookback: string) => void;
  toolConfig?: ChatToolConfig;
  toolCatalog?: ToolDefinition[];
  onToggleSuite?: (
    suiteId: string,
    suiteTools: ToolDefinition[],
    enabled: boolean,
  ) => void | Promise<void>;
  onOpenAllTools?: () => void;
  savedCommands?: SavedCommandItem[];
  onSelectSavedCommand?: (command: SavedCommandItem) => void;
  onOpenSavedCommandsModal?: () => void;
  showPlusMenu?: boolean;
  showConnectorPill?: boolean;
}

export function ChatComposer(props: ComposerProps) {
  const {
    placeholder, disabled, onSend, onTyping, activeRunId, onStopRun, draft, onDraftChange,
    centered = false, compact = false, variant = "standard", testId, skills = DEFAULT_CHAT_SKILLS, personas = [],
    activePersona = null, onSelectPersona, onClientSlashAction, footerLeft, footerRight,
    scopeMode = "hunt", tenantId, tenants, onChangeTenant, alertContext = null, lookback,
    onChangeLookback, toolConfig, toolCatalog, onToggleSuite, onOpenAllTools, savedCommands,
    onSelectSavedCommand, onOpenSavedCommandsModal, showPlusMenu, showConnectorPill = true,
  } = props;
  const [internalText, setInternalText] = useState("");
  const [cursorPos, setCursorPos] = useState(0);
  const [menuIndex, setMenuIndex] = useState(0);
  const [menuDismissed, setMenuDismissed] = useState(false);
  const textareaRef = useRef<HTMLTextAreaElement>(null);
  const text = draft !== undefined ? draft : internalText;

  const trigger = useMemo(
    () => (menuDismissed ? null : detectActiveTrigger(text, cursorPos)),
    [text, cursorPos, menuDismissed],
  );

  const menuItems = useComposerMenuItems(
    trigger?.kind ?? "/",
    trigger?.query ?? "",
    skills,
    personas,
  );
  const menuOpen = Boolean(trigger) && !disabled;

  useEffect(() => {
    setMenuIndex(0);
  }, [trigger?.kind, trigger?.query]);

  useEffect(() => {
    const el = textareaRef.current;
    if (!el) return;
    el.style.height = "auto";
    el.style.height = `${Math.min(el.scrollHeight, 180)}px`;
  }, [text]);

  const lastTypingRef = useRef(false);
  const lastTypingHeartbeatRef = useRef(0);

  const emitTyping = useCallback(
    (nextTyping: boolean) => {
      if (!onTyping) return;
      const now = Date.now();
      if (nextTyping !== lastTypingRef.current) {
        lastTypingRef.current = nextTyping;
        lastTypingHeartbeatRef.current = nextTyping ? now : 0;
        onTyping(nextTyping);
        return;
      }
      if (nextTyping && now - lastTypingHeartbeatRef.current >= 2500) {
        lastTypingHeartbeatRef.current = now;
        onTyping(true);
      }
    },
    [onTyping],
  );

  const updateText = (val: string, nextCursor?: number) => {
    setMenuDismissed(false);
    if (draft !== undefined) onDraftChange?.(val);
    else setInternalText(val);
    if (nextCursor !== undefined) setCursorPos(nextCursor);
    emitTyping(val.trim().length > 0);
  };

  const focusCursor = (expected: string, pos: number) => {
    requestAnimationFrame(() => {
      const el = textareaRef.current;
      if (!el) return;
      el.focus();
      if (el.value === expected) el.setSelectionRange(pos, pos);
    });
  };

  const applySkill = (skill: ChatSkillDefinition) => {
    if (skill.kind === "client_action") {
      updateText("", 0);
      setMenuDismissed(true);
      void onClientSlashAction?.(skill.command);
      return;
    }
    const start = trigger?.replaceStart ?? 0;
    const end = trigger?.replaceEnd ?? text.length;
    const inserted = `${skill.command} `;
    const next = `${text.slice(0, start)}${inserted}${text.slice(end)}`;
    const nextCursor = start + inserted.length;
    updateText(next, nextCursor);
    setMenuDismissed(true);
    focusCursor(next, nextCursor);
  };

  const applyPersona = (persona: Persona) => {
    const start = trigger?.replaceStart ?? 0;
    const end = trigger?.replaceEnd ?? text.length;
    const inserted = `@${persona.handle} `;
    const next = `${text.slice(0, start)}${inserted}${text.slice(end)}`;
    const nextCursor = start + inserted.length;
    updateText(next, nextCursor);
    onSelectPersona?.(persona);
    setMenuDismissed(true);
    focusCursor(next, nextCursor);
  };

  const insertTriggerPrefix = (prefix: "/" | "@") => {
    const sep = text.length > 0 && !/\s$/.test(text) ? " " : "";
    const next = `${text}${sep}${prefix}`;
    const pos = next.length;
    updateText(next, pos);
    focusCursor(next, pos);
  };

  const submit = () => {
    const trimmed = text.trim();
    if (!trimmed || disabled) return;
    if (trimmed === "/clear") {
      updateText("", 0);
      void onClientSlashAction?.("/clear");
      return;
    }
    onSend(trimmed);
    updateText("", 0);
    onTyping?.(false);
  };

  const handleComposerKeyDown = (e: React.KeyboardEvent<HTMLTextAreaElement>) => {
    if (isImeComposing(e)) return;
    if (menuOpen && menuItems.count > 0) {
      if (e.key === "ArrowDown") {
        e.preventDefault();
        setMenuIndex((i) => (i + 1) % menuItems.count);
        return;
      }
      if (e.key === "ArrowUp") {
        e.preventDefault();
        setMenuIndex((i) => (i - 1 + menuItems.count) % menuItems.count);
        return;
      }
      if (e.key === "Enter" || e.key === "Tab") {
        e.preventDefault();
        if (trigger?.kind === "/") {
          const skill = menuItems.flatSkills[menuIndex];
          if (skill) applySkill(skill);
        } else {
          const persona = menuItems.personas[menuIndex];
          if (persona) applyPersona(persona);
        }
        return;
      }
      if (e.key === "Escape") {
        e.preventDefault();
        setMenuDismissed(true);
        return;
      }
    }
    if (e.key === "Enter" && !e.shiftKey) {
      e.preventDefault();
      submit();
    }
  };

  const lookbackOptions = lookback && !SAVED_COMMAND_LOOKBACKS.some((o) => o.value === lookback)
    ? [{ value: lookback, label: lookback }, ...SAVED_COMMAND_LOOKBACKS]
    : SAVED_COMMAND_LOOKBACKS;

  return (
    <div
      data-testid={testId}
      className={cn(
        "shrink-0 bg-transparent",
        compact ? "px-4 pb-3 pt-1.5" : "px-6 pb-4 pt-2.5",
      )}
    >
      <div className={cn("relative", centered && "mx-auto w-full max-w-[760px]")}>
        <ComposerCommandMenu
          open={menuOpen}
          kind={trigger?.kind ?? "/"}
          query={trigger?.query ?? ""}
          skills={skills}
          personas={personas}
          selectedIndex={menuIndex}
          onSelectIndex={setMenuIndex}
          onSelectSkill={applySkill}
          onSelectPersona={applyPersona}
          onClose={() => setMenuDismissed(true)}
        />

        {variant === "pill" ? (
          <div className="sl-chat-composer flex items-center gap-2 rounded-full px-2.5 py-1.5">
            {(showPlusMenu ||
              Boolean(
                onToggleSuite ||
                  onOpenAllTools ||
                  onSelectSavedCommand ||
                  onOpenSavedCommandsModal,
              )) && (
              <div className="shrink-0">
                <ChatComposerPlusMenu
                  disabled={disabled}
                  toolConfig={toolConfig}
                  toolCatalog={toolCatalog}
                  onToggleSuite={onToggleSuite}
                  onOpenAllTools={onOpenAllTools}
                  savedCommands={savedCommands}
                  onSelectSavedCommand={onSelectSavedCommand}
                  onOpenSavedCommandsModal={onOpenSavedCommandsModal}
                  onInsertSkill={() => insertTriggerPrefix("/")}
                  onMentionPersona={() => insertTriggerPrefix("@")}
                  showConnectorPill={showConnectorPill}
                />
              </div>
            )}

            <textarea
              ref={textareaRef}
              aria-label="Message composer"
              role="combobox"
              aria-expanded={menuOpen}
              aria-autocomplete="list"
              rows={1}
              value={text}
              disabled={disabled}
              placeholder={placeholder}
              onChange={(e) => updateText(e.target.value, e.target.selectionStart ?? e.target.value.length)}
              onSelect={(e) => setCursorPos((e.target as HTMLTextAreaElement).selectionStart ?? 0)}
              onKeyDown={handleComposerKeyDown}
              className="max-h-[120px] min-h-[24px] flex-1 resize-none bg-transparent py-1 text-[0.8125rem] text-foreground placeholder:text-dim focus:outline-none"
            />

            <div className="flex shrink-0 items-center gap-1.5">
              {onChangeLookback && lookback && (
                <select
                  data-testid="composer-lookback-chip"
                  aria-label="Search lookback window"
                  value={lookback}
                  disabled={disabled}
                  onChange={(e) => onChangeLookback(e.target.value)}
                  className="h-7 cursor-pointer rounded-full border border-transparent bg-elev-shell/55 px-2.5 text-[0.6875rem] font-medium text-muted-foreground transition-colors hover:border-border-rim hover:text-bright focus:border-accent-brand focus:outline-none"
                >
                  {lookbackOptions.map((opt) => (
                    <option key={opt.value} value={opt.value}>
                      {SHORT_LOOKBACK_LABELS[opt.value] ?? opt.label}
                    </option>
                  ))}
                </select>
              )}
              {activeRunId && onStopRun && (
                <Button
                  type="button"
                  variant="destructive"
                  size="icon"
                  aria-label="Stop active run"
                  className="h-8 w-8 shrink-0 rounded-full"
                  onClick={() => void Promise.resolve(onStopRun(activeRunId)).catch(() => {})}
                >
                  <Square className="h-3 w-3 fill-current" aria-hidden="true" />
                </Button>
              )}
              <button
                type="button"
                aria-label="Send"
                disabled={disabled || !text.trim()}
                onClick={submit}
                className="inline-flex h-8 w-8 shrink-0 items-center justify-center rounded-full bg-primary text-primary-foreground transition-all hover:bg-primary-hover disabled:cursor-not-allowed disabled:opacity-40"
              >
                <ArrowUp className="h-4 w-4" aria-hidden="true" />
              </button>
            </div>
          </div>
        ) : (
          <div className="sl-chat-composer rounded-2xl">
            <ChatComposerScopeBar
              mode={scopeMode}
              tenantId={tenantId}
              tenants={tenants}
              onChangeTenant={onChangeTenant}
              alertContext={alertContext}
              lookback={lookback}
              onChangeLookback={onChangeLookback}
              activePersona={activePersona}
              onSelectPersona={onSelectPersona}
              disabled={disabled}
              compact={compact}
            />

            <textarea
              ref={textareaRef}
              aria-label="Message composer"
              role="combobox"
              aria-expanded={menuOpen}
              aria-autocomplete="list"
              rows={1}
              value={text}
              disabled={disabled}
              placeholder={placeholder}
              onChange={(e) => updateText(e.target.value, e.target.selectionStart ?? e.target.value.length)}
              onSelect={(e) => setCursorPos((e.target as HTMLTextAreaElement).selectionStart ?? 0)}
              onKeyDown={handleComposerKeyDown}
              className="min-h-[44px] w-full resize-none bg-transparent px-3.5 pt-2.5 text-[0.8125rem] text-foreground placeholder:text-dim focus:outline-none"
            />

            <div className="flex flex-wrap items-center justify-between gap-2 px-2.5 pb-2 pt-1">
              <div className="flex min-w-0 flex-wrap items-center gap-1">
                {(showPlusMenu ||
                  Boolean(
                    onToggleSuite ||
                      onOpenAllTools ||
                      onSelectSavedCommand ||
                      onOpenSavedCommandsModal,
                  )) && (
                  <ChatComposerPlusMenu
                    disabled={disabled}
                    toolConfig={toolConfig}
                    toolCatalog={toolCatalog}
                    onToggleSuite={onToggleSuite}
                    onOpenAllTools={onOpenAllTools}
                    savedCommands={savedCommands}
                    onSelectSavedCommand={onSelectSavedCommand}
                    onOpenSavedCommandsModal={onOpenSavedCommandsModal}
                    onInsertSkill={() => insertTriggerPrefix("/")}
                    onMentionPersona={() => insertTriggerPrefix("@")}
                    showConnectorPill={showConnectorPill}
                  />
                )}
                <button
                  type="button"
                  disabled={disabled}
                  aria-label="Insert slash skill"
                  onClick={() => insertTriggerPrefix("/")}
                  className="inline-flex h-6 w-6 items-center justify-center rounded-md text-dim transition-colors hover:bg-hover hover:text-bright disabled:pointer-events-none disabled:opacity-40"
                >
                  <Slash className="h-3.5 w-3.5" aria-hidden="true" />
                </button>
                <button
                  type="button"
                  disabled={disabled}
                  aria-label="Mention persona"
                  onClick={() => insertTriggerPrefix("@")}
                  className="inline-flex h-6 w-6 items-center justify-center rounded-md text-dim transition-colors hover:bg-hover hover:text-bright disabled:pointer-events-none disabled:opacity-40"
                >
                  <AtSign className="h-3.5 w-3.5" aria-hidden="true" />
                </button>
                {footerLeft}
              </div>

              <div className="flex items-center gap-1.5">
                {footerRight}
                {activeRunId && onStopRun && (
                  <Button
                    type="button"
                    variant="destructive"
                    size="xs"
                    className="min-h-[26px] shrink-0"
                    onClick={() => void Promise.resolve(onStopRun(activeRunId)).catch(() => {})}
                  >
                    <Square className="h-2.5 w-2.5 fill-current" aria-hidden="true" />
                    Stop
                  </Button>
                )}
                <Button
                  type="button"
                  size="xs"
                  aria-label="Send"
                  className="min-h-[26px] shrink-0 rounded-full px-3"
                  disabled={disabled || !text.trim()}
                  onClick={submit}
                >
                  <Send className="h-3 w-3" aria-hidden="true" />
                  <span>Send</span>
                </Button>
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
