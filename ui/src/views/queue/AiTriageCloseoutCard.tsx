import { Fragment, useEffect, useMemo, useState, type ReactNode, type RefObject } from "react";
import {
  AlertTriangle, Check, CheckCircle2, ChevronDown, ChevronRight, History, Info,
  Loader2, MessageSquare, MessageSquarePlus, Plus, RefreshCw, ShieldAlert, Sparkles,
  StickyNote, Trash2, Wand2, XCircle,
} from "lucide-react";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Card } from "../../components/ui/card";
import { Checkbox } from "../../components/ui/checkbox";
import { Textarea } from "../../components/ui/textarea";
import {
  isAlertClosed, isStatusClosed, matchProviderDispositionValue, matchProviderStatusValue,
  QUICK_CLOSEOUT_SNIPPETS, resolveDispositionDisplayLabel, resolveStatusDisplayLabel,
} from "../../lib/alertProviders";
import { cn } from "../../lib/utils";
import type {
  AlertQueueItem, CustomCloseButton, ProviderActionSpec, ProviderDescriptor, TriageReasoningStep,
} from "../../types";
import { CustomCloseButtonEditor } from "./CustomCloseButtonEditor";

export type RefineStyle = "shorten" | "executive" | "add_iocs" | "regenerate";

export interface AiTriageCloseoutCardProps {
  alert: AlertQueueItem;
  provider: ProviderDescriptor;
  similarAlerts: AlertQueueItem[];
  triaging: boolean;
  closeoutNote: string;
  onCloseoutNoteChange: (note: string) => void;
  selectedActionId: string;
  onSelectActionId: (actionId: string) => void;
  selectedDisposition: string;
  onSelectDisposition: (disposition: string) => void;
  selectedStatus: string;
  onSelectStatus: (status: string) => void;
  teachKnowledge: boolean;
  onToggleTeachKnowledge: (next: boolean) => void;
  safetyConfirmed?: boolean;
  onSafetyConfirmedChange?: (confirmed: boolean) => void;
  noteTextareaRef?: RefObject<HTMLTextAreaElement | null>;
  submitting: boolean;
  notesLoading?: boolean;
  addingNote?: boolean;
  customCloseButtons?: CustomCloseButton[];
  onAddCustomCloseButton?: (btn: CustomCloseButton) => void;
  onDeleteCustomCloseButton?: (id: string) => void;
  onRefreshNotes?: () => Promise<void> | void;
  onAddNoteOnly?: (note: string) => Promise<void>;
  onRunAiTriage: (force: boolean) => Promise<void>;
  onRefineNote: (style: RefineStyle) => Promise<void>;
  onApproveAndClose: (confirmedDestructive: boolean) => Promise<void>;
  onEscalateToCopilot?: () => void;
  onEscalateToHunt?: () => void;
  onSelectSimilarAlert?: (alert: AlertQueueItem) => void;
}

function renderCleanInlineText(raw: string): ReactNode[] {
  return raw.replace(/\r\n/g, "\n").trim().split(/(\*\*[^*]+\*\*|`[^`]+`)/g).map((tok, idx) => {
    if (tok.startsWith("**") && tok.endsWith("**") && tok.length > 4) {
      return <strong key={idx} className="font-semibold text-bright">{tok.slice(2, -2)}</strong>;
    }
    if (tok.startsWith("`") && tok.endsWith("`") && tok.length > 2) {
      return <code key={idx} className="rounded border border-border bg-deep px-1 py-0.5 font-mono text-[11px] text-accent-soft">{tok.slice(1, -1)}</code>;
    }
    return <Fragment key={idx}>{tok.replace(/\*\*/g, "")}</Fragment>;
  });
}

function verdictStyle(verdict?: string): { label: string; badge: "destructive" | "ok" | "warn" | "secondary"; bar: string; ring: string } {
  const v = (verdict || "").toLowerCase();
  if (v === "true_positive" || v === "threat" || v === "malicious") {
    return { label: v === "threat" ? "THREAT" : "TRUE POSITIVE", badge: "destructive", bar: "bg-destructive", ring: "border-destructive/30 bg-destructive-bg/20" };
  }
  if (v === "false_positive" || v === "clean") {
    return { label: v === "clean" ? "CLEAN" : "FALSE POSITIVE", badge: "ok", bar: "bg-ok", ring: "border-ok/30 bg-ok-bg/20" };
  }
  if (v === "benign_positive" || v === "spam" || v === "benign") {
    return { label: v === "spam" ? "SPAM / GRAYMAIL" : "BENIGN POSITIVE", badge: "warn", bar: "bg-warn", ring: "border-warn/30 bg-warn-bg/20" };
  }
  if (v === "suspicious") return { label: "SUSPICIOUS", badge: "warn", bar: "bg-warn", ring: "border-warn/30 bg-warn-bg/20" };
  return { label: "UNTRIAGED", badge: "secondary", bar: "bg-muted-foreground", ring: "border-border/55 bg-surface" };
}

function StepIcon({ outcome }: { outcome: TriageReasoningStep["outcome"] }) {
  const o = outcome.toLowerCase();
  if (o === "pass" || o === "ok") return <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-ok-bright" />;
  if (o === "fail" || o === "malicious" || o === "danger") return <XCircle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-destructive-bright" />;
  if (o === "warn" || o === "suspicious") return <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-warn-bright" />;
  return <Info className="mt-0.5 h-3.5 w-3.5 shrink-0 text-cyan-bright" />;
}

function formatAgeShort(iso?: string | null): string {
  const ts = iso ? Date.parse(iso) : NaN;
  if (!Number.isFinite(ts)) return "";
  const mins = Math.max(0, Math.round((Date.now() - ts) / 60000));
  if (mins < 1) return "just now";
  if (mins < 60) return `${mins}m ago`;
  const hrs = Math.round(mins / 60);
  return hrs < 24 ? `${hrs}h ago` : `${Math.round(hrs / 24)}d ago`;
}

function customToneClasses(tone: CustomCloseButton["tone"], active: boolean): string {
  if (!active) return "border-border/45 bg-surface/85 text-foreground hover:border-border-strong/75 hover:bg-hover/75";
  if (tone === "danger") return "border-destructive bg-destructive-bg/45 text-destructive-bright shadow-sm";
  if (tone === "warn") return "border-warn bg-warn-bg/45 text-warn-bright shadow-sm";
  if (tone === "ok") return "border-ok bg-ok-bg/45 text-ok-bright shadow-sm";
  return "border-primary-border bg-accent-active text-bright shadow-sm";
}

const SELECT_CLS = "h-7 w-full rounded border border-input bg-deep px-2 text-[11px] text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-1 focus-visible:ring-offset-background";
const REFINE_CHIPS = [["shorten", "Shorten"], ["executive", "Executive"], ["add_iocs", "Add IOCs"], ["regenerate", "Regenerate"]] as const;

export function AiTriageCloseoutCard({
  alert, provider, similarAlerts, triaging, closeoutNote, onCloseoutNoteChange,
  selectedActionId, onSelectActionId, selectedDisposition, onSelectDisposition,
  selectedStatus, onSelectStatus, teachKnowledge, onToggleTeachKnowledge,
  safetyConfirmed: controlledSafetyConfirmed, onSafetyConfirmedChange,
  noteTextareaRef, submitting, notesLoading = false, addingNote = false,
  customCloseButtons = [], onAddCustomCloseButton, onDeleteCustomCloseButton,
  onRefreshNotes, onAddNoteOnly, onRunAiTriage, onRefineNote, onApproveAndClose,
  onEscalateToCopilot, onEscalateToHunt, onSelectSimilarAlert,
}: AiTriageCloseoutCardProps) {
  const [stepsExpanded, setStepsExpanded] = useState(false);
  const [showOverrides, setShowOverrides] = useState(false);
  const [showSnippets, setShowSnippets] = useState(false);
  const [addingCustomBtn, setAddingCustomBtn] = useState(false);
  const [refiningStyle, setRefiningStyle] = useState<RefineStyle | null>(null);
  const [localSafetyConfirmed, setLocalSafetyConfirmed] = useState(false);

  const safetyConfirmed = controlledSafetyConfirmed ?? localSafetyConfirmed;
  const setSafetyConfirmed = onSafetyConfirmedChange ?? setLocalSafetyConfirmed;
  const triage = alert.ai_triage ?? null;
  const isReady = triage?.status === "ready";
  const confidence = isReady ? Math.max(0, Math.min(100, Math.round(triage.confidence))) : 0;
  const vStyle = verdictStyle(isReady ? triage.verdict : undefined);
  const isClosed = isAlertClosed(alert, provider);
  const statusDisplayLabel = resolveStatusDisplayLabel(alert, provider);
  const dispositionDisplayLabel = resolveDispositionDisplayLabel(alert, provider);
  const syncedNotes = alert.notes ?? [];
  const matchingCustomButtons = useMemo(
    () => customCloseButtons.filter((b) => b.providerId === provider.id || b.providerId === "*"),
    [customCloseButtons, provider.id],
  );
  const selectedAction: ProviderActionSpec | undefined = useMemo(
    () => provider.actions.find((a) => a.id === selectedActionId),
    [provider.actions, selectedActionId],
  );
  const needsDestructiveConfirm = Boolean(selectedAction?.requires_confirmation || selectedAction?.risk_level === "destructive");
  const safetyGateRequired = needsDestructiveConfirm || (isReady && confidence < 80);

  useEffect(() => {
    if (controlledSafetyConfirmed === undefined) setLocalSafetyConfirmed(false);
  }, [alert.id, selectedActionId, controlledSafetyConfirmed]);

  const matchedMemoryCount = triage?.matched_memory_ids?.length ?? 0;
  const reasoningSteps = triage?.reasoning_steps ?? [];
  const hasCustomStatusOpt = Boolean(selectedStatus && !provider.statuses.some((s) => s.value === selectedStatus));
  const hasCustomDispOpt = Boolean(selectedDisposition && !provider.dispositions.some((d) => d.value === selectedDisposition));

  async function handleRefineClick(style: RefineStyle) {
    setRefiningStyle(style);
    try { await onRefineNote(style); } finally { setRefiningStyle(null); }
  }

  return (
    <div className="space-y-2.5">
      {/* Zone A: Hero AI Verdict, Confidence & Auditable Reasoning */}
      <Card className={cn("sl-card overflow-hidden border p-3", vStyle.ring)}>
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-2">
            <span className="inline-flex items-center gap-1 text-[11px] font-bold uppercase tracking-wider text-dim">
              <Sparkles className="h-3.5 w-3.5 text-cyan-bright" />AI Verdict
            </span>
            <Badge variant={vStyle.badge} className="font-mono text-[10.5px] tracking-wide">{vStyle.label}</Badge>
            {isReady && (
              <div className="flex items-center gap-1.5" title={`AI confidence: ${confidence}%`}>
                <div className="h-1.5 w-20 overflow-hidden rounded-full bg-deep/90">
                  <div className={cn("h-full rounded-full transition-all", vStyle.bar)} style={{ width: `${confidence}%` }} />
                </div>
                <span className="font-mono text-[11px] font-semibold text-bright">{confidence}%</span>
              </div>
            )}
            {triage?.triaged_at && <span className="text-[10.5px] text-dim">{formatAgeShort(triage.triaged_at)}</span>}
          </div>
          <Button type="button" size="xs" variant="outline" disabled={triaging} onClick={() => void onRunAiTriage(true)} title="Re-run AI triage & refresh pre-drafted closeout (r)">
            <RefreshCw className={cn("h-3 w-3", triaging && "animate-spin")} />
            {triaging ? "Triaging..." : isReady ? "Re-Triage" : "Run AI Triage"}
          </Button>
        </div>

        <p className="sl-prose-cap mt-2 text-xs leading-relaxed text-foreground">
          {isReady && triage.executive_summary
            ? renderCleanInlineText(triage.executive_summary)
            : alert.summary
              ? renderCleanInlineText(alert.summary)
              : "Click Run AI Triage to correlate evidence, check tenant SOC memory, and pre-draft a verified closeout note."}
        </p>

        {reasoningSteps.length > 0 && (
          <div className="mt-2.5 border-t border-border/45 pt-2">
            <button type="button" aria-expanded={stepsExpanded} onClick={() => setStepsExpanded((v) => !v)}
              className="flex w-full items-center justify-between text-left text-[11px] font-semibold text-muted-foreground transition-colors hover:text-bright">
              <span className="inline-flex items-center gap-1.5">
                {stepsExpanded ? <ChevronDown className="h-3.5 w-3.5" /> : <ChevronRight className="h-3.5 w-3.5" />}
                AI Investigation Steps ({reasoningSteps.length})
              </span>
              {!stepsExpanded && <span className="hidden truncate font-normal text-dim sm:inline">{reasoningSteps.slice(0, 3).map((s) => s.label).join(" · ")}</span>}
            </button>
            {stepsExpanded && (
              <div className="mt-2 space-y-1.5">
                {reasoningSteps.map((step, idx) => (
                  <div key={`${step.label}-${idx}`} className="flex items-start gap-2 rounded-md bg-surface/85 px-2.5 py-1.5 text-[11.5px]">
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

      {(similarAlerts.length > 0 || matchedMemoryCount > 0) && (
        <Card className="sl-card border-cyan/30 bg-cyan-bg/15 p-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="inline-flex items-center gap-1.5 text-[11px] font-bold text-cyan-bright">
              <History className="h-3.5 w-3.5" />Tenant Memory &amp; Similar Alerts
            </span>
            <div className="flex items-center gap-1.5">
              <Badge variant="outline" className="font-mono text-[10px]">tenant: {alert.tenant_id || "global"}</Badge>
              {matchedMemoryCount > 0 && <Badge variant="cyan" className="text-[10px]">{matchedMemoryCount} SOC Memory Match{matchedMemoryCount === 1 ? "" : "es"}</Badge>}
            </div>
          </div>
          {similarAlerts.length > 0 && (
            <div className="mt-2 space-y-1">
              {similarAlerts.slice(0, 3).map((sim) => (
                <button key={sim.id} type="button" onClick={() => onSelectSimilarAlert?.(sim)}
                  className="flex w-full items-center justify-between gap-2 rounded-md bg-surface/85 px-2 py-1 text-left text-[11px] transition-colors hover:bg-hover">
                  <span className="min-w-0 truncate font-medium text-foreground">
                    <span className="mr-1.5 font-mono text-[10px] text-dim">{sim.external_id}</span>{sim.title}
                  </span>
                  <span className="flex shrink-0 items-center gap-1.5">
                    <Badge variant="secondary" className="px-1.5 py-0 text-[9.5px]">{(sim.disposition_label || sim.disposition || sim.status_label || sim.status).replace(/_/g, " ")}</Badge>
                    <span className="text-[10px] text-dim">{formatAgeShort(sim.occurred_at)}</span>
                  </span>
                </button>
              ))}
            </div>
          )}
        </Card>
      )}

      {/* Zone B: Closeout Actions, Custom Buttons, Synced Notes & Sign-Off */}
      <Card className="sl-card space-y-2.5 border-border/60 bg-card p-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-1.5">
            <strong className="text-xs text-bright">Closeout &amp; Sign-Off</strong>
            <Badge variant="outline" className="font-mono text-[10px]">{provider.short_badge}</Badge>
            {isClosed && (
              <>
                <Badge variant="ok" className="text-[10px]" data-testid="closed-status-badge">{statusDisplayLabel}</Badge>
                {alert.disposition && <Badge variant="secondary" className="text-[10px]" data-testid="closed-disposition-badge">{dispositionDisplayLabel}</Badge>}
              </>
            )}
          </div>
          <button type="button" onClick={() => setShowOverrides((v) => !v)} className="text-[11px] text-muted-foreground hover:text-bright hover:underline">
            {showOverrides ? "Hide status / disposition" : "Customize status / disposition"}
          </button>
        </div>

        <div className="space-y-1.5">
          <div className="flex items-center justify-between gap-2">
            <div className="text-[10.5px] font-semibold uppercase tracking-wider text-dim">{provider.display_name} Action</div>
            {onAddCustomCloseButton && (
              <button type="button" onClick={() => setAddingCustomBtn((v) => !v)} className="inline-flex items-center gap-1 rounded border border-dashed border-border-strong px-1.5 py-0.5 text-[10px] font-medium text-cyan-bright hover:border-cyan">
                <Plus className="h-2.5 w-2.5" />Custom Button
              </button>
            )}
          </div>

          <div className="grid grid-cols-1 gap-1.5 sm:grid-cols-2">
            {provider.actions.map((action, idx) => {
              const active = action.id === selectedActionId;
              const isAiPick = triage?.recommended_action_id === action.id && !(isClosed && !isStatusClosed(action.default_status, provider));
              const isDestructive = action.risk_level === "destructive";
              return (
                <button key={action.id} type="button" onClick={() => {
                  onSelectActionId(action.id);
                  onSelectDisposition(matchProviderDispositionValue(action.default_disposition, provider, action.default_disposition));
                  onSelectStatus(matchProviderStatusValue(action.default_status, provider, action.default_status));
                }} className={cn(
                  "flex items-center justify-between gap-2 rounded-md border px-2.5 py-2 text-left text-[11.5px] transition-colors",
                  active
                    ? isDestructive ? "border-warn bg-warn-bg/50 text-warn-bright shadow-sm" : "border-primary-border bg-accent-active text-bright shadow-sm"
                    : "border-border/45 bg-surface/85 text-foreground hover:border-border-strong/75 hover:bg-hover/75",
                )}>
                  <span className="flex min-w-0 items-center gap-1.5">
                    {idx < 9 && <kbd className="rounded border border-border bg-card px-1 py-0 font-mono text-[9.5px] text-dim">{idx + 1}</kbd>}
                    <span className="truncate font-medium">{action.label}</span>
                  </span>
                  <span className="flex shrink-0 items-center gap-1">
                    {isAiPick && <span className="inline-flex items-center rounded-full border border-cyan/50 bg-cyan-bg px-1.5 py-0 text-[9.5px] font-semibold text-cyan-bright">✦ AI Pick</span>}
                    {isDestructive && <AlertTriangle className="h-3.5 w-3.5 text-warn-bright" />}
                  </span>
                </button>
              );
            })}

            {matchingCustomButtons.map((btn, cIdx) => {
              const key = `custom:${btn.id}`;
              const shortcutNum = provider.actions.length + cIdx + 1;
              return (
                <div key={btn.id} className={cn("flex items-center justify-between gap-1 rounded-md border px-2 py-1.5 text-[11.5px] transition-colors", customToneClasses(btn.tone, selectedActionId === key))}>
                  <button type="button" aria-label={btn.label} onClick={() => {
                    onSelectActionId(key); onSelectStatus(btn.status); onSelectDisposition(btn.disposition);
                    if (btn.defaultNote?.trim()) onCloseoutNoteChange(btn.defaultNote.trim());
                  }} className="flex min-w-0 flex-1 items-center gap-1.5 text-left">
                    {shortcutNum <= 9 && <kbd className="rounded border border-border bg-card px-1 py-0 font-mono text-[9.5px] text-dim">{shortcutNum}</kbd>}
                    <span className="truncate font-medium">{btn.label}</span>
                  </button>
                  <span className="flex shrink-0 items-center gap-1">
                    <span className="rounded border border-cyan/40 bg-cyan-bg/50 px-1 py-0 text-[9px] font-semibold text-cyan-bright">Custom</span>
                    {onDeleteCustomCloseButton && (
                      <button type="button" aria-label={`Delete custom button ${btn.label}`} title={`Delete ${btn.label}`} onClick={() => onDeleteCustomCloseButton(btn.id)} className="rounded p-0.5 text-dim hover:text-destructive-bright">
                        <Trash2 className="h-3 w-3" />
                      </button>
                    )}
                  </span>
                </div>
              );
            })}
          </div>

          {addingCustomBtn && onAddCustomCloseButton && (
            <CustomCloseButtonEditor provider={provider} onAddButton={(btn) => { onAddCustomCloseButton(btn); setAddingCustomBtn(false); }} onCancel={() => setAddingCustomBtn(false)} />
          )}
        </div>

        {showOverrides && (
          <div className="grid grid-cols-1 gap-2 rounded-md bg-surface/85 p-2.5 sm:grid-cols-2">
            <label className="space-y-1">
              <span className="text-[10.5px] font-semibold text-muted-foreground">Status</span>
              <select aria-label="Inline Closeout Status" value={selectedStatus} onChange={(e) => onSelectStatus(e.target.value)} className={SELECT_CLS}>
                {hasCustomStatusOpt && <option value={selectedStatus}>{alert.status_label || selectedStatus}</option>}
                {provider.statuses.map((st) => <option key={st.value} value={st.value}>{st.label}</option>)}
              </select>
            </label>
            <label className="space-y-1">
              <span className="text-[10.5px] font-semibold text-muted-foreground">Disposition</span>
              <select aria-label="Inline Closeout Disposition" value={selectedDisposition} onChange={(e) => onSelectDisposition(e.target.value)} className={SELECT_CLS}>
                {hasCustomDispOpt && <option value={selectedDisposition}>{alert.disposition_label || selectedDisposition}</option>}
                {provider.dispositions.map((d) => <option key={d.value} value={d.value}>{d.label}</option>)}
              </select>
            </label>
          </div>
        )}

        {/* Synced Upstream Notes & Comments History */}
        <div data-testid="synced-notes-section" className="space-y-1.5 rounded-md bg-surface/85 p-2.5">
          <div className="flex items-center justify-between gap-2">
            <span className="inline-flex items-center gap-1.5 text-[11px] font-semibold text-bright">
              <StickyNote className="h-3.5 w-3.5 text-cyan-bright" />Synced Notes &amp; Comments ({syncedNotes.length})
            </span>
            {onRefreshNotes && (
              <Button type="button" size="xs" variant="ghost" disabled={notesLoading} aria-label="Refresh synced notes" title="Refresh notes from upstream provider" onClick={() => void onRefreshNotes()}>
                <RefreshCw className={cn("h-3 w-3", notesLoading && "animate-spin")} />
              </Button>
            )}
          </div>
          {syncedNotes.length === 0 ? (
            <div className="text-[11px] text-dim">{notesLoading ? "Loading upstream notes..." : "No synced notes yet."}</div>
          ) : (
            <div className="sl-scroll-thin max-h-36 divide-y divide-border/35 overflow-y-auto pr-0.5">
              {syncedNotes.map((n, idx) => (
                <div key={n.id || `${n.created_at}-${idx}`} className="py-1.5 text-[11px] first:pt-0 last:pb-0">
                  <div className="flex flex-wrap items-center justify-between gap-1 text-[10px] text-dim">
                    <span className="font-semibold text-foreground">{n.author || "analyst"}</span>
                    <span className="flex items-center gap-1.5">
                      {n.kind && <Badge variant="secondary" className="px-1 py-0 text-[9px]">{n.kind}</Badge>}
                      <span title={n.created_at}>{formatAgeShort(n.created_at) || n.created_at}</span>
                    </span>
                  </div>
                  {n.title && <div className="mt-0.5 font-semibold text-bright">{n.title}</div>}
                  <div className="mt-0.5 whitespace-pre-wrap break-words text-muted-foreground">{n.text}</div>
                </div>
              ))}
            </div>
          )}
        </div>

        {/* Inline Editable Closeout Note + Refinement Chips */}
        <div className="space-y-1.5">
          <div className="flex flex-wrap items-center justify-between gap-1.5">
            <label htmlFor={`closeout-note-${alert.id}`} className="text-[11px] font-semibold text-muted-foreground">
              Pre-Drafted Closeout Note <span className="font-normal text-dim">(press e to edit)</span>
            </label>
            <div className="flex flex-wrap items-center gap-1">
              {REFINE_CHIPS.map(([style, label]) => (
                <button key={style} type="button" disabled={refiningStyle !== null} onClick={() => void handleRefineClick(style)}
                  className="inline-flex items-center gap-1 rounded border border-border bg-deep px-1.5 py-0.5 text-[10px] font-medium text-muted-foreground transition-colors hover:border-border-strong hover:text-bright disabled:opacity-50">
                  {refiningStyle === style ? <Loader2 className="h-2.5 w-2.5 animate-spin" /> : <Wand2 className="h-2.5 w-2.5" />}{label}
                </button>
              ))}
              <button type="button" onClick={() => setShowSnippets((v) => !v)} className="rounded border border-border bg-deep px-1.5 py-0.5 text-[10px] font-medium text-accent-soft hover:border-primary-border">Snippets ▾</button>
            </div>
          </div>

          {showSnippets && (
            <div className="flex flex-wrap gap-1 rounded-md bg-surface/85 p-2">
              {QUICK_CLOSEOUT_SNIPPETS.map((snip) => (
                <button key={snip.id} type="button" onClick={() => {
                  onCloseoutNoteChange(snip.text);
                  const match = snip.disposition && provider.dispositions.find((d) => d.value === snip.disposition);
                  if (match) onSelectDisposition(match.value);
                  setShowSnippets(false);
                }} className="rounded-full border border-border bg-card px-2 py-0.5 text-[10.5px] text-foreground transition-colors hover:border-primary-border hover:text-bright">
                  {snip.label}
                </button>
              ))}
            </div>
          )}

          <Textarea id={`closeout-note-${alert.id}`} ref={noteTextareaRef} rows={3} value={closeoutNote} onChange={(e) => onCloseoutNoteChange(e.target.value)}
            placeholder="AI-drafted closeout note will appear here — edit directly, push from AI Copilot, or click Add Note Only..." className="w-full font-sans text-xs leading-relaxed" />
        </div>

        {safetyGateRequired && (
          <div className="rounded-md border border-warn/45 bg-warn-bg/30 p-2.5 text-[11.5px] text-warn-bright">
            <div className="flex items-start gap-2">
              <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0" />
              <div className="space-y-1.5">
                <div className="font-semibold">
                  {needsDestructiveConfirm ? `Confirmation required: ${selectedAction?.label}` : `Low AI confidence (${confidence}%) — verify before closing`}
                </div>
                {selectedAction?.confirmation_hint && <div className="text-[11px] opacity-90">{selectedAction.confirmation_hint}</div>}
                <label className="flex cursor-pointer items-center gap-2 pt-0.5 text-[11px] font-medium text-bright">
                  <Checkbox checked={safetyConfirmed} onChange={(e) => setSafetyConfirmed(e.target.checked)} />
                  <span>I have verified the evidence and confirm executing this action</span>
                </label>
              </div>
            </div>
          </div>
        )}

        <div className="flex flex-wrap items-center justify-between gap-2 pt-0.5">
          <label className="flex cursor-pointer items-center gap-1.5 text-[11px] text-muted-foreground hover:text-foreground">
            <Checkbox checked={teachKnowledge} onChange={(e) => onToggleTeachKnowledge(e.target.checked)} />
            <span>Teach SOC Knowledge from this closeout</span>
          </label>
          <span className="text-[10.5px] text-dim">{provider.supports_writeback ? `Syncs to ${provider.display_name}` : "Local audit record"}</span>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <Button type="button" variant="ok" size="default" disabled={submitting || (safetyGateRequired && !safetyConfirmed)} onClick={() => void onApproveAndClose(safetyConfirmed)} className="flex-1 justify-center font-semibold shadow-sm">
            {submitting ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Check className="h-3.5 w-3.5" />}
            <span>{submitting ? (isClosed ? "Updating..." : "Closing...") : (isClosed ? `Update Closeout in ${provider.display_name}` : `Approve & Close in ${provider.display_name}`)}</span>
            <kbd className="ml-1 rounded border border-ok/40 bg-ok-bg/80 px-1 py-0 font-mono text-[9.5px] text-ok-bright">⌘↵</kbd>
          </Button>
          {onAddNoteOnly && (
            <Button type="button" variant="outline" size="sm" disabled={addingNote || !closeoutNote.trim()} onClick={() => void onAddNoteOnly(closeoutNote.trim())} title={`Push comment to ${provider.display_name} without changing alert status`}>
              {addingNote ? <Loader2 className="h-3 w-3 animate-spin" /> : <MessageSquarePlus className="h-3 w-3" />}
              <span>{addingNote ? "Adding..." : "Add Note Only"}</span>
            </Button>
          )}
          <Button type="button" variant="ghost" size="sm" onClick={onEscalateToCopilot ?? onEscalateToHunt} title="Open AI Chat for this alert">
            <MessageSquare className="h-3 w-3" />Escalate
          </Button>
        </div>
      </Card>
    </div>
  );
}
