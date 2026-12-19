import { Fragment, useEffect, useState, type ReactNode } from "react";
import {
  AlertTriangle, CheckCircle2, ChevronDown, ChevronRight, History, Info,
  Loader2, MessageSquarePlus, RefreshCw, Send, Sparkles, StickyNote, XCircle,
} from "lucide-react";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Card } from "../../components/ui/card";
import { Input } from "../../components/ui/input";
import {
  isLocalAlertNote,
  resolveDispositionDisplayLabel,
  resolveStatusDisplayLabel,
  supportsUpstreamNotes,
} from "../../lib/alertProviders";
import { isDefaultDisposition } from "../../lib/esWorkflow/workflow";
import {
  formatCompactExternalId,
  formatHumanTimestamp,
  formatOwnerDisplay,
  formatRelativeTimestamp,
  toIsoTimestamp,
} from "../../lib/queueFormatters";
import { getHydratedAlertTitle } from "../../lib/queueHydrate";
import { cn } from "../../lib/utils";
import type { AlertQueueItem, ProviderDescriptor, TriageReasoningStep } from "../../types";

export type RefineStyle = "shorten" | "executive" | "add_iocs" | "regenerate";

export interface AiTriageCloseoutCardProps {
  alert: AlertQueueItem;
  provider?: ProviderDescriptor | null;
  timezone?: string | null;
  similarAlerts: AlertQueueItem[];
  triaging: boolean;
  notesLoading?: boolean;
  addingNote?: boolean;
  onRefreshNotes?: () => Promise<void> | void;
  onOpenAddNote?: () => void;
  onAddNoteOnly?: (note: string) => Promise<boolean | void>;
  evidenceSlot?: ReactNode;
  onRunAiTriage: (force: boolean) => Promise<void>;
  onSelectSimilarAlert?: (alert: AlertQueueItem) => void;
}

function renderCleanInlineText(raw: string): ReactNode[] {
  return raw.replace(/\r\n/g, "\n").trim().split(/(\*\*[^*]+\*\*|`[^`]+`)/g).map((tok, idx) => {
    if (tok.startsWith("**") && tok.endsWith("**") && tok.length > 4) {
      return <strong key={idx} className="font-semibold text-bright">{tok.slice(2, -2)}</strong>;
    }
    if (tok.startsWith("`") && tok.endsWith("`") && tok.length > 2) {
      return <code key={idx} className="rounded border border-border bg-deep px-1 py-0.5 font-mono text-[0.6875rem] text-accent-soft">{tok.slice(1, -1)}</code>;
    }
    return <Fragment key={idx}>{tok.replace(/\*\*/g, "")}</Fragment>;
  });
}

function verdictStyle(verdict?: string): { label: string; badge: "destructive" | "ok" | "warn" | "benign" | "meta"; bar: string; ring: string } {
  const v = (verdict || "").toLowerCase();
  if (v === "true_positive" || v === "threat" || v === "malicious") {
    return { label: v === "threat" ? "THREAT" : "TRUE POSITIVE", badge: "destructive", bar: "bg-destructive", ring: "border-destructive/40 bg-destructive-bg/20" };
  }
  if (v === "false_positive" || v === "clean") {
    return { label: v === "clean" ? "CLEAN" : "FALSE POSITIVE", badge: "ok", bar: "bg-ok", ring: "border-ok/40 bg-ok-bg/20" };
  }
  if (v === "benign_positive" || v === "spam" || v === "benign") {
    return { label: v === "spam" ? "SPAM / GRAYMAIL" : "BENIGN POSITIVE", badge: "benign", bar: "bg-benign", ring: "border-benign-border bg-benign-bg" };
  }
  if (v === "suspicious") return { label: "SUSPICIOUS", badge: "warn", bar: "bg-warn", ring: "border-warn/40 bg-warn-bg/20" };
  return { label: "UNTRIAGED", badge: "meta", bar: "bg-muted-foreground", ring: "border-border bg-deep" };
}

function StepIcon({ outcome }: { outcome: TriageReasoningStep["outcome"] }) {
  const o = outcome.toLowerCase();
  if (o === "pass" || o === "ok") return <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-ok-bright" />;
  if (o === "fail" || o === "malicious" || o === "danger") return <XCircle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-destructive-bright" />;
  if (o === "warn" || o === "suspicious") return <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-warn-bright" />;
  return <Info className="mt-0.5 h-3.5 w-3.5 shrink-0 text-cyan-bright" />;
}

export function AiTriageCloseoutCard({
  alert, provider = null, timezone, similarAlerts, triaging, notesLoading = false,
  addingNote = false, onRefreshNotes, onOpenAddNote, onAddNoteOnly,
  evidenceSlot, onRunAiTriage, onSelectSimilarAlert,
}: AiTriageCloseoutCardProps) {
  const [stepsExpanded, setStepsExpanded] = useState(false);
  const [memoryExpanded, setMemoryExpanded] = useState(true);
  const [inlineNote, setInlineNote] = useState("");

  useEffect(() => {
    setInlineNote("");
  }, [alert.id]);

  const triage = alert.ai_triage ?? null;
  const isReady = triage?.status === "ready";
  const confidence = isReady ? Math.max(0, Math.min(100, Math.round(triage.confidence))) : 0;
  const vStyle = verdictStyle(isReady ? triage.verdict : undefined);
  const syncedNotes = alert.notes ?? [];
  const hasUpstreamNotes = supportsUpstreamNotes(alert.source);
  const matchedMemoryCount = triage?.matched_memory_ids?.length ?? 0;
  const reasoningSteps = triage?.reasoning_steps ?? [];

  async function handleInlineNoteSubmit() {
    const trimmed = inlineNote.trim();
    if (!trimmed || !onAddNoteOnly || addingNote) return;
    const ok = await onAddNoteOnly(trimmed);
    if (ok !== false) setInlineNote("");
  }

  return (
    <div className="space-y-2.5">
      {/* Zone A: Slim Untriaged Strip OR Full Hero AI Verdict */}
      {!isReady ? (
        <Card
          data-testid="ai-verdict-untriaged-strip"
          className="sl-card flex flex-wrap items-center justify-between gap-2 border-border/60 bg-surface/65 px-3 py-2"
        >
          <div className="flex flex-wrap items-center gap-2">
            <span className="inline-flex items-center gap-1 text-[0.6875rem] font-bold uppercase tracking-wider text-dim">
              <Sparkles className="h-3.5 w-3.5 text-cyan-bright" />AI Verdict
            </span>
            <Badge variant="meta" className="font-mono text-[0.625rem] tracking-wide">
              {triage?.status === "triaging" || triaging ? "TRIAGING" : "UNTRIAGED"}
            </Badge>
            <span className="text-[0.6875rem] text-muted-foreground">
              Correlate evidence, check tenant SOC memory, and pre-draft a closeout note.
            </span>
          </div>
          <Button
            type="button"
            size="xs"
            variant="outline"
            disabled={triaging}
            onClick={() => void onRunAiTriage(true)}
            title="Run AI triage & draft verified closeout note (r)"
          >
            <RefreshCw className={cn("h-3 w-3", triaging && "animate-spin")} />
            {triaging ? "Triaging..." : "Run AI Triage"}
          </Button>
        </Card>
      ) : (
        <Card className={cn("sl-card overflow-hidden border p-3", vStyle.ring)}>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-2">
              <span className="inline-flex items-center gap-1 text-[0.6875rem] font-bold uppercase tracking-wider text-dim">
                <Sparkles className="h-3.5 w-3.5 text-cyan-bright" />AI Verdict
              </span>
              <Badge variant={vStyle.badge} className="font-mono text-[0.65625rem] tracking-wide">{vStyle.label}</Badge>
              <div className="flex items-center gap-1.5" title={`AI confidence: ${confidence}%`}>
                <div className="h-1.5 w-20 overflow-hidden rounded-full bg-deep/90">
                  <div className={cn("h-full rounded-full transition-all", vStyle.bar)} style={{ width: `${confidence}%` }} />
                </div>
                <span className="font-mono text-[0.6875rem] font-semibold text-bright">{confidence}%</span>
              </div>
              {triage?.triaged_at && (
                <time
                  dateTime={toIsoTimestamp(triage.triaged_at) ?? undefined}
                  title={formatHumanTimestamp(triage.triaged_at, timezone)}
                  className="text-[0.65625rem] text-dim"
                >
                  {formatRelativeTimestamp(triage.triaged_at)}
                </time>
              )}
            </div>
            <Button type="button" size="xs" variant="outline" disabled={triaging} onClick={() => void onRunAiTriage(true)} title="Re-run AI triage & refresh pre-drafted closeout (r)">
              <RefreshCw className={cn("h-3 w-3", triaging && "animate-spin")} />
              {triaging ? "Triaging..." : "Re-Triage"}
            </Button>
          </div>

          {triage.executive_summary && (
            <p className="sl-prose-cap mt-2 text-xs leading-relaxed text-foreground">
              {renderCleanInlineText(triage.executive_summary)}
            </p>
          )}

          {reasoningSteps.length > 0 && (
            <div className="mt-2.5 border-t border-border/60 pt-2">
              <button type="button" aria-expanded={stepsExpanded} onClick={() => setStepsExpanded((v) => !v)}
                className="flex w-full items-center justify-between text-left text-[0.6875rem] font-semibold text-muted-foreground transition-colors hover:text-bright">
                <span className="inline-flex items-center gap-1.5">
                  {stepsExpanded ? <ChevronDown className="h-3.5 w-3.5" /> : <ChevronRight className="h-3.5 w-3.5" />}
                  AI Investigation Steps ({reasoningSteps.length})
                </span>
                {!stepsExpanded && <span className="hidden truncate font-normal text-dim sm:inline">{reasoningSteps.slice(0, 3).map((s) => s.label).join(" · ")}</span>}
              </button>
              {stepsExpanded && (
                <div className="mt-2 space-y-1.5">
                  {reasoningSteps.map((step, idx) => (
                    <div key={`${step.label}-${idx}`} className="flex items-start gap-2 rounded border border-border/60 bg-deep/70 px-2.5 py-1.5 text-[0.71875rem]">
                      <StepIcon outcome={step.outcome} />
                      <div className="min-w-0 flex-1">
                        <span className="font-semibold text-bright">{step.label}: </span>
                        <span className="text-muted-foreground">{renderCleanInlineText(step.detail)}</span>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}
        </Card>
      )}

      {evidenceSlot}

      {(similarAlerts.length > 0 || matchedMemoryCount > 0) && (
        <Card className="sl-card border-cyan/30 bg-cyan-bg/15 p-2.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <button
              type="button"
              aria-expanded={memoryExpanded}
              onClick={() => setMemoryExpanded((v) => !v)}
              className="inline-flex items-center gap-1.5 text-[0.6875rem] font-bold text-cyan-bright hover:underline"
            >
              {memoryExpanded ? <ChevronDown className="h-3.5 w-3.5" /> : <ChevronRight className="h-3.5 w-3.5" />}
              <History className="h-3.5 w-3.5" />Tenant Memory &amp; Similar Alerts
            </button>
            <div className="flex items-center gap-1.5">
              <Badge variant="outline" className="font-mono text-[0.625rem]">tenant: {alert.tenant_id || "global"}</Badge>
              {matchedMemoryCount > 0 && <Badge variant="cyan" className="text-[0.625rem]">{matchedMemoryCount} SOC Memory Match{matchedMemoryCount === 1 ? "" : "es"}</Badge>}
            </div>
          </div>
          {memoryExpanded && similarAlerts.length > 0 && (
            <div className="mt-2 space-y-1">
              {similarAlerts.slice(0, 3).map((sim) => {
                const simTitle = getHydratedAlertTitle(sim);
                const simDisp = sim.disposition && !isDefaultDisposition(sim.disposition, provider)
                  ? resolveDispositionDisplayLabel(sim, provider)
                  : resolveStatusDisplayLabel(sim, provider);
                return (
                  <button key={sim.id} type="button" onClick={() => onSelectSimilarAlert?.(sim)}
                    className="flex w-full items-center justify-between gap-2 rounded border border-border/60 bg-deep/70 px-2 py-1 text-left text-[0.6875rem] transition-colors hover:border-cyan/60 hover:bg-hover">
                    <span className="min-w-0 truncate font-medium text-foreground" title={simTitle}>
                      <span className="mr-1.5 font-mono text-[0.625rem] text-dim" title={sim.external_id}>{formatCompactExternalId(sim.external_id)}</span>
                      {simTitle}
                    </span>
                    <span className="flex shrink-0 items-center gap-1.5">
                      <Badge variant="secondary" className="max-w-[130px] truncate px-1.5 py-0 text-[0.59375rem]">{simDisp}</Badge>
                      <time
                        dateTime={toIsoTimestamp(sim.occurred_at) ?? undefined}
                        title={formatHumanTimestamp(sim.occurred_at, timezone)}
                        className="text-[0.625rem] text-dim"
                      >
                        {formatRelativeTimestamp(sim.occurred_at)}
                      </time>
                    </span>
                  </button>
                );
              })}
            </div>
          )}
        </Card>
      )}

      {/* Synced Upstream Notes & Comments History + Inline Quick-Note Composer */}
      <div data-testid="synced-notes-section" className="sl-card space-y-2 rounded-lg bg-surface/85 p-2.5 shadow-sm">
        <div className="flex items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="inline-flex items-center gap-1.5 text-[0.6875rem] font-semibold text-bright">
              <StickyNote className="h-3.5 w-3.5 text-cyan-bright" />Synced Notes &amp; Comments ({syncedNotes.length})
            </span>
            <Badge
              variant={hasUpstreamNotes ? "cyan" : "meta"}
              className="px-1.5 py-0 text-[0.59375rem]"
              data-testid="notes-capability-badge"
            >
              {hasUpstreamNotes ? "Upstream Sync" : "Local Only (no upstream notes API)"}
            </Badge>
          </div>
          <div className="flex items-center gap-1">
            {onOpenAddNote && (
              <Button
                type="button"
                size="xs"
                variant="outline"
                onClick={onOpenAddNote}
                data-testid="synced-notes-add-btn"
                title="Add investigation note to upstream provider (e / n)"
              >
                <MessageSquarePlus className="h-3 w-3 text-cyan-bright" />
                <span>+ Add Note</span>
              </Button>
            )}
            {onRefreshNotes && (
              <Button type="button" size="xs" variant="ghost" disabled={notesLoading} aria-label="Refresh synced notes" title="Refresh notes from upstream provider" onClick={() => void onRefreshNotes()}>
                <RefreshCw className={cn("h-3 w-3", notesLoading && "animate-spin")} />
              </Button>
            )}
          </div>
        </div>

        {onAddNoteOnly && (
          <form
            className="flex items-center gap-1.5"
            onSubmit={(e) => {
              e.preventDefault();
              void handleInlineNoteSubmit();
            }}
          >
            <Input
              data-testid="inline-quick-note-input"
              aria-label="Quick investigation note"
              value={inlineNote}
              onChange={(e) => setInlineNote(e.target.value)}
              placeholder="Add a quick note directly..."
              disabled={addingNote}
              className="h-7 flex-1 bg-deep px-2 text-xs"
            />
            <Button
              type="submit"
              size="xs"
              variant="secondary"
              data-testid="inline-quick-note-submit"
              disabled={addingNote || !inlineNote.trim()}
              className="h-7 shrink-0 px-2 text-[0.6875rem]"
            >
              {addingNote ? <Loader2 className="h-3 w-3 animate-spin" /> : <Send className="h-3 w-3" />}
              <span>Add</span>
            </Button>
          </form>
        )}

        {syncedNotes.length === 0 ? (
          <div className="text-[0.6875rem] text-dim">{notesLoading ? "Loading upstream notes..." : "No synced notes yet."}</div>
        ) : (
          <div className="sl-scroll-thin max-h-72 space-y-1.5 overflow-y-auto pr-0.5">
            {syncedNotes.map((n, idx) => {
              const isLocal = isLocalAlertNote(n);
              const noteIso = toIsoTimestamp(n.created_at) ?? undefined;
              const noteHuman = formatHumanTimestamp(n.created_at, timezone, { includeSeconds: false });
              const noteFull = formatHumanTimestamp(n.created_at, timezone, { includeSeconds: true });
              const authorDisplay = n.author ? formatOwnerDisplay(n.author) : "Analyst";
              return (
                <div key={n.id || `${n.created_at}-${idx}`} className="rounded border border-border/60 bg-card/80 px-2.5 py-1.5 text-[0.6875rem]">
                  <div className="flex flex-wrap items-center justify-between gap-1 text-[0.625rem] text-dim">
                    <span className="font-semibold text-foreground">{authorDisplay}</span>
                    <span className="flex items-center gap-1.5">
                      <Badge
                        variant={isLocal ? "meta" : "ok"}
                        className="px-1 py-0 text-[0.5625rem]"
                        data-testid="note-sync-badge"
                      >
                        {isLocal ? "Local" : "Synced"}
                      </Badge>
                      {n.kind && <Badge variant="subtle" className="px-1 py-0 text-[0.5625rem]">{n.kind}</Badge>}
                      <time dateTime={noteIso} title={noteFull || n.created_at}>
                        {noteHuman || formatRelativeTimestamp(n.created_at) || n.created_at}
                      </time>
                    </span>
                  </div>
                  {n.title && <div className="mt-0.5 font-semibold text-bright">{n.title}</div>}
                  <div className="mt-0.5 whitespace-pre-wrap break-words text-muted-foreground">{n.text}</div>
                </div>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
}
