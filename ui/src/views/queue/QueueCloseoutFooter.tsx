import { useEffect, useMemo, useState, type RefObject } from "react";
import {
  AlertTriangle, Check, ChevronDown, ChevronUp, Loader2, MessageSquare,
  MessageSquarePlus, Plus, ShieldAlert, Trash2, Wand2,
} from "lucide-react";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Textarea } from "../../components/ui/textarea";
import {
  isAlertClosed, isStatusClosed, matchProviderDispositionValue, matchProviderStatusValue,
  QUICK_CLOSEOUT_SNIPPETS, resolveDispositionDisplayLabel, resolveStatusDisplayLabel,
} from "../../lib/alertProviders";
import { cn } from "../../lib/utils";
import type {
  AlertQueueItem, CustomCloseButton, ProviderActionSpec, ProviderDescriptor,
} from "../../types";
import type { RefineStyle } from "./AiTriageCloseoutCard";
import { CustomCloseButtonEditor } from "./CustomCloseButtonEditor";

export interface QueueCloseoutFooterProps {
  alert: AlertQueueItem;
  provider: ProviderDescriptor;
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
  addingNote?: boolean;
  customCloseButtons?: CustomCloseButton[];
  onAddCustomCloseButton?: (btn: CustomCloseButton) => void;
  onDeleteCustomCloseButton?: (id: string) => void;
  onAddNoteOnly?: (note: string) => Promise<void>;
  onRefineNote: (style: RefineStyle) => Promise<void>;
  onApproveAndClose: (confirmedDestructive: boolean) => Promise<void>;
  onEscalateToCopilot?: () => void;
  onEscalateToHunt?: () => void;
}

function customToneClasses(tone: CustomCloseButton["tone"], active: boolean): string {
  if (!active) return "border-border bg-deep/70 text-foreground hover:border-border-strong hover:bg-hover";
  if (tone === "danger") return "border-destructive bg-destructive-bg/45 text-destructive-bright shadow-sm";
  if (tone === "warn") return "border-warn bg-warn-bg/45 text-warn-bright shadow-sm";
  if (tone === "ok") return "border-ok bg-ok-bg/45 text-ok-bright shadow-sm";
  return "border-primary-border bg-accent-active text-bright shadow-sm";
}

const SELECT_CLS = "h-7 w-full rounded border border-input bg-deep px-2 text-[11px] text-foreground focus:outline-none focus:ring-1 focus:ring-ring";
const REFINE_CHIPS = [["shorten", "Shorten"], ["executive", "Executive"], ["add_iocs", "Add IOCs"], ["regenerate", "Regenerate"]] as const;

export function QueueCloseoutFooter({
  alert, provider, closeoutNote, onCloseoutNoteChange,
  selectedActionId, onSelectActionId, selectedDisposition, onSelectDisposition,
  selectedStatus, onSelectStatus, teachKnowledge, onToggleTeachKnowledge,
  safetyConfirmed: controlledSafetyConfirmed, onSafetyConfirmedChange,
  noteTextareaRef, submitting, addingNote = false,
  customCloseButtons = [], onAddCustomCloseButton, onDeleteCustomCloseButton,
  onAddNoteOnly, onRefineNote, onApproveAndClose,
  onEscalateToCopilot, onEscalateToHunt,
}: QueueCloseoutFooterProps) {
  const [collapsed, setCollapsed] = useState(false);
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
  const isClosed = isAlertClosed(alert, provider);
  const statusDisplayLabel = resolveStatusDisplayLabel(alert, provider);
  const dispositionDisplayLabel = resolveDispositionDisplayLabel(alert, provider);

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

  const hasCustomStatusOpt = Boolean(selectedStatus && !provider.statuses.some((s) => s.value === selectedStatus));
  const hasCustomDispOpt = Boolean(selectedDisposition && !provider.dispositions.some((d) => d.value === selectedDisposition));

  async function handleRefineClick(style: RefineStyle) {
    setRefiningStyle(style);
    try { await onRefineNote(style); } finally { setRefiningStyle(null); }
  }

  return (
    <div
      data-testid="sticky-closeout-footer"
      className="shrink-0 border-t border-border-strong bg-card/98 px-3.5 py-2.5 shadow-[0_-6px_20px_rgba(0,0,0,0.16)] backdrop-blur-sm"
    >
      <div className="space-y-2">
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
          <div className="flex items-center gap-1.5">
            {!collapsed && onAddCustomCloseButton && (
              <Button
                type="button"
                size="xs"
                variant="outline"
                onClick={() => setAddingCustomBtn((v) => !v)}
                className="h-5 border-dashed px-1.5 text-[10px] text-cyan-bright hover:border-cyan"
              >
                <Plus className="h-2.5 w-2.5" />Custom Button
              </Button>
            )}
            {!collapsed && (
              <Button
                type="button"
                size="xs"
                variant="ghost"
                onClick={() => setShowOverrides((v) => !v)}
                className="h-5 px-1.5 text-[10.5px]"
              >
                {showOverrides ? "Hide status / disposition" : "Customize status / disposition"}
              </Button>
            )}
            <Button
              type="button"
              size="icon"
              variant="ghost"
              aria-label={collapsed ? "Expand closeout drawer" : "Collapse closeout drawer"}
              title={collapsed ? "Expand closeout controls" : "Collapse closeout controls"}
              onClick={() => setCollapsed((v) => !v)}
              className="h-5 w-5"
            >
              {collapsed ? <ChevronUp className="h-3.5 w-3.5" /> : <ChevronDown className="h-3.5 w-3.5" />}
            </Button>
          </div>
        </div>

        {!collapsed && (
          <>
            <div className="space-y-1.5">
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
                      "flex items-center justify-between gap-2 rounded-md border px-2 py-1.5 text-left text-[11px] transition-colors",
                      active
                        ? isDestructive ? "border-warn bg-warn-bg/50 text-warn-bright shadow-sm" : "border-primary-border bg-accent-active text-bright shadow-sm"
                        : "border-border bg-deep/70 text-foreground hover:border-border-strong hover:bg-hover",
                    )}>
                      <span className="flex min-w-0 items-center gap-1.5">
                        {idx < 9 && <kbd className="rounded border border-border bg-card px-1 py-0 font-mono text-[9.5px] text-dim">{idx + 1}</kbd>}
                        <span className="truncate font-medium">{action.label}</span>
                      </span>
                      <span className="flex shrink-0 items-center gap-1">
                        {isAiPick && <span className="inline-flex items-center rounded-full border border-cyan/50 bg-cyan-bg px-1.5 py-0 text-[9px] font-semibold text-cyan-bright">✦ AI Pick</span>}
                        {isDestructive && <AlertTriangle className="h-3 w-3 text-warn-bright" />}
                      </span>
                    </button>
                  );
                })}

                {matchingCustomButtons.map((btn, cIdx) => {
                  const key = `custom:${btn.id}`;
                  const shortcutNum = provider.actions.length + cIdx + 1;
                  return (
                    <div key={btn.id} className={cn("flex items-center justify-between gap-1 rounded-md border px-2 py-1.5 text-[11px] transition-colors", customToneClasses(btn.tone, selectedActionId === key))}>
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
              <div className="grid grid-cols-1 gap-2 rounded-md border border-border bg-deep/60 p-2 sm:grid-cols-2">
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
                <div className="flex flex-wrap gap-1 rounded border border-border bg-deep/70 p-2">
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

              <Textarea
                id={`closeout-note-${alert.id}`}
                ref={noteTextareaRef}
                rows={2}
                value={closeoutNote}
                onChange={(e) => onCloseoutNoteChange(e.target.value)}
                placeholder="AI-drafted closeout note will appear here — edit directly, push from AI Copilot, or click Add Note Only..."
                className="min-h-[54px] w-full font-sans text-xs leading-relaxed"
              />
            </div>

            {safetyGateRequired && (
              <div className="rounded-md border border-warn/60 bg-warn-bg/35 p-2 text-[11px] text-warn-bright">
                <div className="flex items-start gap-2">
                  <ShieldAlert className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                  <div className="space-y-1">
                    <div className="font-semibold">
                      {needsDestructiveConfirm ? `Confirmation required: ${selectedAction?.label}` : `Low AI confidence (${confidence}%) — verify before closing`}
                    </div>
                    {selectedAction?.confirmation_hint && <div className="text-[10.5px] opacity-90">{selectedAction.confirmation_hint}</div>}
                    <label className="flex cursor-pointer items-center gap-2 text-[11px] font-medium text-bright">
                      <input type="checkbox" checked={safetyConfirmed} onChange={(e) => setSafetyConfirmed(e.target.checked)} />
                      <span>I have verified the evidence and confirm executing this action</span>
                    </label>
                  </div>
                </div>
              </div>
            )}

            <div className="flex flex-wrap items-center justify-between gap-2">
              <label className="flex cursor-pointer items-center gap-1.5 text-[11px] text-muted-foreground hover:text-foreground">
                <input type="checkbox" checked={teachKnowledge} onChange={(e) => onToggleTeachKnowledge(e.target.checked)} />
                <span>Teach SOC Knowledge from this closeout</span>
              </label>
              <span className="text-[10.5px] text-dim">{provider.supports_writeback ? `Syncs to ${provider.display_name}` : "Local audit record"}</span>
            </div>
          </>
        )}

        <div className="flex flex-wrap items-center gap-2">
          <Button type="button" variant="ok" size="sm" disabled={submitting || (safetyGateRequired && !safetyConfirmed)} onClick={() => void onApproveAndClose(safetyConfirmed)} className="flex-1 justify-center font-semibold shadow-sm">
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
          <Button type="button" variant="outline" size="sm" onClick={onEscalateToCopilot ?? onEscalateToHunt} title="Open AI Chat for this alert">
            <MessageSquare className="h-3 w-3" />Escalate
          </Button>
        </div>
      </div>
    </div>
  );
}
