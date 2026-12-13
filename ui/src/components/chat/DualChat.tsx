import { memo, useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  AlertTriangle,
  ArrowDown,
  AtSign,
  Check,
  ChevronRight,
  Copy,
  FileCheck2,
  FilePlus2,
  Send,
  Shield,
  Slash,
  Square,
  Wrench,
  X,
} from "lucide-react";
import { DEFAULT_CHAT_SKILLS, detectActiveTrigger } from "../../lib/chatSkills";
import { copyTextSafely } from "../../lib/clipboard";
import { isImeComposing } from "../../lib/keyboard";
import { cn } from "../../lib/utils";
import { useSafeTimeout } from "../../hooks/useSafeTimeout";
import { useVirtualList } from "../ui/VirtualList";
import type {
  ActiveRunInfo,
  ChatMessage,
  ChatSkillDefinition,
  LearningProposalCard,
  LiveChatState,
  Persona,
  SigmaEmbedCard,
} from "../../types";
import { Badge } from "../ui/badge";
import { Button } from "../ui/button";
import { Card } from "../ui/card";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "../ui/tabs";
import { ChatMarkdown } from "./ChatMarkdown";
import { ComposerCommandMenu, useComposerMenuItems } from "./ComposerCommandMenu";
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
}

function SigmaInlineCard({ card }: { card: SigmaEmbedCard }) {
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

function UnifiedTraceAccordion({
  thinking,
  tools,
  defaultOpen,
  isStreaming = false,
}: {
  thinking: string[];
  tools: { tool_name: string; summary: string; status: string; duration_ms: number }[];
  defaultOpen: boolean;
  isStreaming?: boolean;
}) {
  const [open, setOpen] = useState(defaultOpen);
  const userToggledRef = useRef(false);

  useEffect(() => {
    if (!userToggledRef.current) {
      setOpen(defaultOpen);
    }
  }, [defaultOpen]);

  if (thinking.length === 0 && tools.length === 0) return null;

  const parts: string[] = [];
  if (thinking.length > 0) parts.push(`${isStreaming ? "Live Reasoning" : "Reasoning"} (${thinking.length})`);
  if (tools.length > 0) parts.push(`Tools (${tools.length})`);

  return (
    <details
      open={open}
      onToggle={(e) => {
        const nextOpen = (e.currentTarget as HTMLDetailsElement).open;
        if (nextOpen !== open) {
          userToggledRef.current = true;
          setOpen(nextOpen);
        }
      }}
      className="group/trace mb-2 rounded-lg border border-border/70 bg-deep/75 px-2.5 py-1.5 text-[0.6875rem]"
    >
      <summary className="flex cursor-pointer list-none items-center gap-1.5 font-medium text-muted-foreground hover:text-bright">
        <ChevronRight className="h-3 w-3 shrink-0 transition-transform group-open/trace:rotate-90" aria-hidden="true" />
        <Wrench className="h-3 w-3 shrink-0 text-cyan-bright" aria-hidden="true" />
        <span>{parts.join(" · ")}</span>
      </summary>
      <div className="mt-2 space-y-2 border-t border-border/60 pt-2">
        {thinking.length > 0 && (
          <ol className="list-decimal space-y-0.5 pl-4 text-dim">
            {thinking.map((step, idx) => (
              <li key={idx} className="break-words">{step}</li>
            ))}
          </ol>
        )}
        {tools.length > 0 && (
          <div className="flex flex-wrap gap-1.5">
            {tools.map((tc, i) => (
              <Badge
                key={i}
                variant={tc.status === "error" || tc.status === "blocked" ? "destructive" : "secondary"}
                className="max-w-full whitespace-normal break-all font-mono text-[0.625rem]"
              >
                {tc.tool_name}: {tc.summary} ({tc.duration_ms}ms)
              </Badge>
            ))}
          </div>
        )}
      </div>
    </details>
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

      <UnifiedTraceAccordion
        key={`trace-${m.id}-${String(stepsExpanded)}`}
        thinking={showThinking ? m.thinking_steps : []}
        tools={showTools ? m.tool_calls : []}
        defaultOpen={defaultOpen}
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
      {m.sigma_card && <SigmaInlineCard card={m.sigma_card} />}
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
    <div className="relative flex min-h-0 flex-1 flex-col overflow-hidden bg-deep">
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

                <UnifiedTraceAccordion
                  thinking={showThinking ? st.thinking : []}
                  tools={showTools ? st.tool_events : []}
                  defaultOpen
                  isStreaming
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
  testId?: string;
  skills?: ChatSkillDefinition[];
  personas?: Persona[];
  activePersona?: Persona | null;
  onSelectPersona?: (persona: Persona | null) => void;
  onClientSlashAction?: (command: string) => void | Promise<void>;
  footerLeft?: React.ReactNode;
  footerRight?: React.ReactNode;
}

export function ChatComposer({
  placeholder,
  disabled,
  onSend,
  onTyping,
  activeRunId,
  onStopRun,
  draft,
  onDraftChange,
  centered = false,
  compact = false,
  testId,
  skills = DEFAULT_CHAT_SKILLS,
  personas = [],
  activePersona = null,
  onSelectPersona,
  onClientSlashAction,
  footerLeft,
  footerRight,
}: ComposerProps) {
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
    requestAnimationFrame(() => {
      const el = textareaRef.current;
      if (!el) return;
      el.focus();
      if (el.value === next) el.setSelectionRange(nextCursor, nextCursor);
    });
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
    requestAnimationFrame(() => {
      const el = textareaRef.current;
      if (!el) return;
      el.focus();
      if (el.value === next) el.setSelectionRange(nextCursor, nextCursor);
    });
  };

  const insertTriggerPrefix = (prefix: "/" | "@") => {
    const sep = text.length > 0 && !/\s$/.test(text) ? " " : "";
    const next = `${text}${sep}${prefix}`;
    const pos = next.length;
    updateText(next, pos);
    requestAnimationFrame(() => {
      const el = textareaRef.current;
      if (!el) return;
      el.focus();
      if (el.value === next) el.setSelectionRange(pos, pos);
    });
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

  return (
    <div
      data-testid={testId}
      className={cn(
        "shrink-0 border-t border-border/50 bg-deep",
        compact ? "px-2.5 pb-2.5 pt-1.5" : "px-6 pb-4 pt-2.5",
      )}
    >
      <div className={cn("relative", centered && "mx-auto w-full max-w-4xl")}>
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

        <div className="rounded-2xl border border-border-strong/70 bg-card/95 shadow-sm transition-colors focus-within:border-accent-brand/80 focus-within:ring-2 focus-within:ring-ring/40">
          {activePersona && (
            <div className="flex items-center gap-1.5 border-b border-border/60 px-3 py-1.5 text-[0.6875rem]">
              <span className="text-dim">Persona:</span>
              <span className="inline-flex items-center gap-1 rounded-full border border-accent-brand/40 bg-accent-active/50 px-2 py-0.5 font-mono text-[0.65625rem] text-accent-bright">
                @{activePersona.handle}
                <button
                  type="button"
                  aria-label="Clear active persona"
                  onClick={() => onSelectPersona?.(null)}
                  className="ml-0.5 inline-flex h-5 w-5 items-center justify-center rounded-full hover:bg-accent hover:text-bright"
                >
                  <X className="h-3 w-3" aria-hidden="true" />
                </button>
              </span>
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
            onKeyDown={(e) => {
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
            }}
            className={cn(
              "w-full resize-none bg-transparent text-foreground placeholder:text-dim focus:outline-none",
              compact ? "min-h-[38px] px-3 pt-2 text-xs" : "min-h-[44px] px-3.5 pt-2.5 text-[0.8125rem]",
            )}
          />

          <div className="flex flex-wrap items-center justify-between gap-2 px-2.5 pb-2 pt-1">
            <div className="flex min-w-0 flex-wrap items-center gap-1">
              <button
                type="button"
                disabled={disabled}
                aria-label="Insert slash skill"
                onClick={() => insertTriggerPrefix("/")}
                className="inline-flex h-6 w-6 items-center justify-center rounded-md text-dim transition-colors hover:bg-accent hover:text-bright disabled:pointer-events-none disabled:opacity-40"
              >
                <Slash className="h-3.5 w-3.5" aria-hidden="true" />
              </button>
              <button
                type="button"
                disabled={disabled}
                aria-label="Mention persona"
                onClick={() => insertTriggerPrefix("@")}
                className="inline-flex h-6 w-6 items-center justify-center rounded-md text-dim transition-colors hover:bg-accent hover:text-bright disabled:pointer-events-none disabled:opacity-40"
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
                  className="sl-btn-danger min-h-[26px] shrink-0"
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
                className="sl-btn-primary min-h-[26px] shrink-0 rounded-lg px-2.5"
                disabled={disabled || !text.trim()}
                onClick={submit}
              >
                <Send className="h-3 w-3" aria-hidden="true" />
                {!compact && <span>Send</span>}
              </Button>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
