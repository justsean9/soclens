import { useEffect, useMemo, useRef, useState, type RefObject } from "react";
import {
  AlertCircle, AlertTriangle, Check, Loader2, MessageSquarePlus, Plus, ShieldAlert, Trash2, Wand2,
} from "lucide-react";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "../../components/ui/dialog";
import { Textarea } from "../../components/ui/textarea";
import {
  isAlertClosed, isStatusClosed, matchProviderDispositionValue, matchProviderStatusValue,
  QUICK_CLOSEOUT_SNIPPETS, resolveDispositionDisplayLabel, resolveStatusDisplayLabel,
  supportsUpstreamNotes,
} from "../../lib/alertProviders";
import {
  findProviderStatusOption,
  formatFallbackStatusLabel,
  getAllowedTargetStatuses,
  getDispositionValidationError,
  isDispositionRequiredForTarget,
  isInProgressStatus,
  isTransitionAllowed,
  statusValuesEqual,
} from "../../lib/esWorkflow/workflow";
import { formatCompactExternalId } from "../../lib/queueFormatters";
import { getHydratedAlertTitle, getRawAlertTitleTemplate } from "../../lib/queueHydrate";
import { cn } from "../../lib/utils";
import type {
  AlertQueueItem, CustomCloseButton, ProviderActionSpec, ProviderDescriptor,
} from "../../types";
import type { RefineStyle } from "./AiTriageCloseoutCard";
import { CustomCloseButtonEditor } from "./CustomCloseButtonEditor";

export type CloseoutDialogMode = "closeout" | "note";

export interface QueueCloseoutDialogProps {
  open: boolean;
  mode: CloseoutDialogMode;
  onModeChange: (mode: CloseoutDialogMode) => void;
  onOpenChange: (open: boolean) => void;
  alert: AlertQueueItem;
  provider: ProviderDescriptor;
  closeoutNote: string;
  onCloseoutNoteChange: (note: string) => void;
  noteDraft?: string;
  onNoteDraftChange?: (note: string) => void;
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
  onAddNoteOnly?: (note: string) => Promise<boolean | void>;
  onRefineNote: (style: RefineStyle) => Promise<void>;
  onApproveAndClose: (confirmedDestructive: boolean) => Promise<boolean | void>;
}

function customToneClasses(tone: CustomCloseButton["tone"], active: boolean): string {
  if (!active) return "border-border bg-deep/70 text-foreground hover:border-border-strong hover:bg-hover";
  if (tone === "danger") return "border-destructive bg-destructive-bg/45 text-destructive-bright shadow-sm";
  if (tone === "warn") return "border-warn bg-warn-bg/45 text-warn-bright shadow-sm";
  if (tone === "ok") return "border-ok bg-ok-bg/45 text-ok-bright shadow-sm";
  return "border-primary-border bg-accent-active text-bright shadow-sm";
}

const SELECT_CLS =
  "h-7 w-full rounded border border-input bg-deep px-2 text-[0.6875rem] text-foreground focus:outline-none focus:ring-1 focus:ring-ring";
const REFINE_CHIPS = [
  ["shorten", "Shorten"],
  ["executive", "Executive"],
  ["add_iocs", "Add IOCs"],
  ["regenerate", "Regenerate"],
] as const;

export function QueueCloseoutDialog({
  open, mode, onModeChange, onOpenChange,
  alert, provider, closeoutNote, onCloseoutNoteChange,
  noteDraft, onNoteDraftChange,
  selectedActionId, onSelectActionId, selectedDisposition, onSelectDisposition,
  selectedStatus, onSelectStatus, teachKnowledge, onToggleTeachKnowledge,
  safetyConfirmed: controlledSafetyConfirmed, onSafetyConfirmedChange,
  noteTextareaRef, submitting, addingNote = false,
  customCloseButtons = [], onAddCustomCloseButton, onDeleteCustomCloseButton,
  onAddNoteOnly, onRefineNote, onApproveAndClose,
}: QueueCloseoutDialogProps) {
  const statusSelectRef = useRef<HTMLSelectElement | null>(null);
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
  const hasUpstreamNotes = supportsUpstreamNotes(alert.source);
  const statusDisplayLabel = resolveStatusDisplayLabel(alert, provider);
  const dispositionDisplayLabel = resolveDispositionDisplayLabel(alert, provider);
  const hydratedTitle = getHydratedAlertTitle(alert);
  const rawTitleTemplate = getRawAlertTitleTemplate(alert);
  const compactId = formatCompactExternalId(alert.external_id);

  const activeNoteValue = mode === "note" && noteDraft !== undefined ? noteDraft : closeoutNote;
  const handleActiveNoteChange = (val: string) => {
    if (mode === "note" && onNoteDraftChange) onNoteDraftChange(val);
    else onCloseoutNoteChange(val);
  };

  const allowedStatuses = useMemo(
    () => getAllowedTargetStatuses(alert.status, provider),
    [alert.status, provider],
  );
  const noPermittedTransitions = Boolean(provider.workflow_enforced && allowedStatuses.length === 0);
  const statusOptions = provider.workflow_enforced
    ? allowedStatuses
    : (allowedStatuses.length > 0 ? allowedStatuses : provider.statuses);

  const transitionError = useMemo(() => {
    if (!provider.workflow_enforced) return null;
    if (noPermittedTransitions) {
      return `No permitted transitions for your role from "${statusDisplayLabel}".`;
    }
    if (!selectedStatus) return null;
    if (isTransitionAllowed(alert.status, selectedStatus, provider)) return null;
    return `Cannot transition directly from "${statusDisplayLabel}" to "${formatFallbackStatusLabel(selectedStatus)}". Move to In-progress first.`;
  }, [provider, selectedStatus, alert.status, statusDisplayLabel, noPermittedTransitions]);

  const dispositionRequired = isDispositionRequiredForTarget(selectedStatus, provider);
  const dispositionError = useMemo(
    () => getDispositionValidationError(selectedStatus, selectedDisposition, provider),
    [selectedStatus, selectedDisposition, provider],
  );

  const matchingCustomButtons = useMemo(
    () => customCloseButtons.filter((b) => b.providerId === provider.id || b.providerId === "*"),
    [customCloseButtons, provider.id],
  );
  const selectedAction: ProviderActionSpec | undefined = useMemo(
    () => provider.actions.find((a) => a.id === selectedActionId),
    [provider.actions, selectedActionId],
  );
  const needsDestructiveConfirm = Boolean(
    selectedAction?.requires_confirmation || selectedAction?.risk_level === "destructive",
  );
  const safetyGateRequired = needsDestructiveConfirm || (isReady && confidence < 80);

  useEffect(() => {
    if (controlledSafetyConfirmed === undefined) setLocalSafetyConfirmed(false);
  }, [alert.id, selectedActionId, controlledSafetyConfirmed]);

  useEffect(() => {
    if (!open) return;
    const t = setTimeout(() => {
      if (mode === "note") noteTextareaRef?.current?.focus();
    }, 30);
    return () => clearTimeout(t);
  }, [open, mode, noteTextareaRef]);

  const hasCustomStatusOpt = Boolean(
    selectedStatus && !provider.workflow_enforced && !statusOptions.some((s) => s.value === selectedStatus),
  );
  const hasCustomDispOpt = Boolean(
    selectedDisposition && !provider.dispositions.some((d) => d.value === selectedDisposition),
  );

  const targetStatusOpt = findProviderStatusOption(selectedStatus, provider);
  const targetStatusLabel = targetStatusOpt?.label || formatFallbackStatusLabel(selectedStatus);
  const targetIsClosed = isStatusClosed(selectedStatus, provider);
  const targetIsInProgress = isInProgressStatus(selectedStatus, provider);

  const submitLabel = (() => {
    if (submitting) {
      if (isClosed && !targetIsClosed) return "Reopening...";
      if (!targetIsClosed || isClosed) return "Updating...";
      return "Closing...";
    }
    if (noPermittedTransitions) return "No Permitted Transitions";
    if (isClosed && !targetIsClosed) return "Reopen Alert";
    if (!isClosed && !targetIsClosed) {
      return targetIsInProgress ? "Move to In-progress" : `Move to ${targetStatusLabel}`;
    }
    if (isClosed && statusValuesEqual(selectedStatus, alert.status, provider)) {
      return `Update Closeout in ${provider.display_name}`;
    }
    if (provider.workflow_enforced || targetStatusOpt?.is_custom || isClosed) {
      return `Close as ${targetStatusLabel}`;
    }
    return `Approve & Close in ${provider.display_name}`;
  })();

  const closeSubmitDisabled =
    submitting ||
    noPermittedTransitions ||
    (safetyGateRequired && !safetyConfirmed) ||
    Boolean(transitionError) ||
    Boolean(dispositionError);

  async function handleRefineClick(style: RefineStyle) {
    setRefiningStyle(style);
    try {
      await onRefineNote(style);
    } finally {
      setRefiningStyle(null);
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent
        data-testid="queue-closeout-dialog"
        className="flex max-h-[90vh] max-w-2xl flex-col overflow-hidden p-4 sm:p-5"
      >
        <DialogHeader>
          <div className="flex flex-wrap items-center justify-between gap-2 pr-6">
            <DialogTitle className="flex items-center gap-2 text-sm">
              {mode === "note" ? (
                <MessageSquarePlus className="h-4 w-4 text-cyan-bright" />
              ) : (
                <Check className="h-4 w-4 text-ok-bright" />
              )}
              <span title={alert.external_id}>
                {mode === "note"
                  ? `Add Note • ${compactId}`
                  : isClosed
                    ? `Update Closeout • ${compactId}`
                    : `Close Out Alert • ${compactId}`}
              </span>
              <Badge variant="outline" className="font-mono text-[0.625rem]">
                {provider.short_badge}
              </Badge>
              {mode === "note" && (
                <Badge
                  variant={hasUpstreamNotes ? "cyan" : "meta"}
                  className="text-[0.625rem]"
                  data-testid="dialog-notes-capability-badge"
                >
                  {hasUpstreamNotes ? "Upstream Sync" : "Local Only (no upstream notes API)"}
                </Badge>
              )}
              {isClosed && (
                <Badge variant="ok" className="text-[0.625rem]" data-testid="closed-status-badge">
                  {statusDisplayLabel}
                </Badge>
              )}
              {isClosed && alert.disposition && (
                <Badge variant="secondary" className="text-[0.625rem]" data-testid="closed-disposition-badge">
                  {dispositionDisplayLabel}
                </Badge>
              )}
            </DialogTitle>

            <div className="flex items-center gap-1 rounded-md border border-border bg-deep p-0.5">
              <button
                type="button"
                aria-pressed={mode === "closeout"}
                onClick={() => onModeChange("closeout")}
                className={cn(
                  "rounded px-2 py-0.5 text-[0.6875rem] font-semibold transition-colors",
                  mode === "closeout" ? "bg-primary text-primary-foreground" : "text-muted-foreground hover:text-bright",
                )}
              >
                Close Out
              </button>
              {onAddNoteOnly && (
                <button
                  type="button"
                  aria-pressed={mode === "note"}
                  onClick={() => onModeChange("note")}
                  className={cn(
                    "rounded px-2 py-0.5 text-[0.6875rem] font-semibold transition-colors",
                    mode === "note" ? "bg-primary text-primary-foreground" : "text-muted-foreground hover:text-bright",
                  )}
                >
                  Add Note
                </button>
              )}
            </div>
          </div>
          <DialogDescription className="text-xs" title={rawTitleTemplate ? `Raw template: ${rawTitleTemplate}` : undefined}>
            {mode === "note"
              ? `Push an investigation comment to ${provider.display_name} without changing alert status.`
              : `${provider.display_name} — ${hydratedTitle}`}
          </DialogDescription>
        </DialogHeader>

        <div className="sl-scroll-thin min-h-0 flex-1 space-y-3 overflow-y-auto pr-1">
          {mode === "closeout" && (
            <>
              <div className="space-y-1.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="text-[0.6875rem] font-semibold text-muted-foreground">Closeout Action</span>
                  <div className="flex items-center gap-1.5">
                    {onAddCustomCloseButton && (
                      <Button
                        type="button"
                        size="xs"
                        variant="outline"
                        onClick={() => setAddingCustomBtn((v) => !v)}
                        className="h-5 border-dashed px-1.5 text-[0.625rem] text-cyan-bright hover:border-cyan"
                      >
                        <Plus className="h-2.5 w-2.5" />Custom Button
                      </Button>
                    )}
                    <Button
                      type="button"
                      size="xs"
                      variant="ghost"
                      onClick={() => statusSelectRef.current?.focus()}
                      className="h-5 px-1.5 text-[0.65625rem]"
                    >
                      Customize status / disposition
                    </Button>
                  </div>
                </div>

                <div className="grid grid-cols-1 gap-1.5 sm:grid-cols-2">
                  {provider.actions.map((action, idx) => {
                    const active = action.id === selectedActionId;
                    const blockedByWorkflow = Boolean(
                      provider.workflow_enforced && !isTransitionAllowed(alert.status, action.default_status, provider),
                    );
                    const isAiPick =
                      !blockedByWorkflow &&
                      triage?.recommended_action_id === action.id &&
                      !(isClosed && !isStatusClosed(action.default_status, provider));
                    const isDestructive = action.risk_level === "destructive";
                    const disp = (action.default_disposition || "").toLowerCase();
                    const isFpAction = /false_positive|clean|benign|spam/.test(disp);
                    const isTpAction = /true_positive|threat|malicious/.test(disp);
                    return (
                      <button
                        key={action.id}
                        type="button"
                        disabled={blockedByWorkflow}
                        title={blockedByWorkflow ? `Blocked from "${statusDisplayLabel}" — move to In-progress first` : action.label}
                        onClick={() => {
                          onSelectActionId(action.id);
                          if (action.default_disposition) {
                            onSelectDisposition(
                              matchProviderDispositionValue(action.default_disposition, provider, action.default_disposition),
                            );
                          }
                          onSelectStatus(
                            matchProviderStatusValue(action.default_status, provider, action.default_status),
                          );
                        }}
                        className={cn(
                          "flex items-center justify-between gap-2 rounded-md border px-2 py-1.5 text-left text-[0.6875rem] transition-colors disabled:cursor-not-allowed disabled:opacity-45",
                          active
                            ? isDestructive
                              ? "border-warn bg-warn-bg/50 text-warn-bright shadow-sm"
                              : isFpAction
                                ? "border-ok bg-ok-bg/35 text-bright shadow-sm"
                                : isTpAction
                                  ? "border-destructive bg-destructive-bg/35 text-bright shadow-sm"
                                  : "border-primary-border bg-accent-active text-bright shadow-sm"
                            : isFpAction
                              ? "border-ok/35 bg-deep/70 text-foreground hover:border-ok/70 hover:bg-hover"
                              : isTpAction
                                ? "border-destructive/35 bg-deep/70 text-foreground hover:border-destructive/70 hover:bg-hover"
                                : "border-border bg-deep/70 text-foreground hover:border-border-strong hover:bg-hover",
                        )}
                      >
                        <span className="flex min-w-0 items-center gap-1.5">
                          {idx < 9 && (
                            <kbd className="rounded border border-border bg-card px-1 py-0 font-mono text-[0.59375rem] text-dim">
                              {idx + 1}
                            </kbd>
                          )}
                          <span className="truncate font-medium">{action.label}</span>
                        </span>
                        <span className="flex shrink-0 items-center gap-1">
                          {isAiPick && (
                            <span className="inline-flex items-center rounded-full border border-cyan/50 bg-cyan-bg px-1.5 py-0 text-[0.5625rem] font-semibold text-cyan-bright">
                              ✦ AI Pick
                            </span>
                          )}
                          {isDestructive && <AlertTriangle className="h-3 w-3 text-warn-bright" />}
                        </span>
                      </button>
                    );
                  })}

                  {matchingCustomButtons.map((btn, cIdx) => {
                    const key = `custom:${btn.id}`;
                    const shortcutNum = provider.actions.length + cIdx + 1;
                    const blockedByWorkflow = Boolean(
                      provider.workflow_enforced && !isTransitionAllowed(alert.status, btn.status, provider),
                    );
                    return (
                      <div
                        key={btn.id}
                        className={cn(
                          "flex items-center justify-between gap-1 rounded-md border px-2 py-1.5 text-[0.6875rem] transition-colors",
                          customToneClasses(btn.tone, selectedActionId === key),
                          blockedByWorkflow && "opacity-45",
                        )}
                      >
                        <button
                          type="button"
                          disabled={blockedByWorkflow}
                          aria-label={btn.label}
                          onClick={() => {
                            onSelectActionId(key);
                            onSelectStatus(btn.status);
                            onSelectDisposition(btn.disposition);
                            if (btn.defaultNote?.trim()) onCloseoutNoteChange(btn.defaultNote.trim());
                          }}
                          className="flex min-w-0 flex-1 items-center gap-1.5 text-left disabled:cursor-not-allowed"
                        >
                          {shortcutNum <= 9 && (
                            <kbd className="rounded border border-border bg-card px-1 py-0 font-mono text-[0.59375rem] text-dim">
                              {shortcutNum}
                            </kbd>
                          )}
                          <span className="truncate font-medium">{btn.label}</span>
                        </button>
                        <span className="flex shrink-0 items-center gap-1">
                          <span className="rounded border border-cyan/40 bg-cyan-bg/50 px-1 py-0 text-[0.5625rem] font-semibold text-cyan-bright">
                            Custom
                          </span>
                          {onDeleteCustomCloseButton && (
                            <button
                              type="button"
                              aria-label={`Delete custom button ${btn.label}`}
                              title={`Delete ${btn.label}`}
                              onClick={() => onDeleteCustomCloseButton(btn.id)}
                              className="rounded p-0.5 text-dim hover:text-destructive-bright"
                            >
                              <Trash2 className="h-3 w-3" />
                            </button>
                          )}
                        </span>
                      </div>
                    );
                  })}
                </div>

                {addingCustomBtn && onAddCustomCloseButton && (
                  <CustomCloseButtonEditor
                    provider={provider}
                    onAddButton={(btn) => {
                      onAddCustomCloseButton(btn);
                      setAddingCustomBtn(false);
                    }}
                    onCancel={() => setAddingCustomBtn(false)}
                  />
                )}
              </div>

              {/* Status & Disposition pickers are ALWAYS visible so custom End Statuses & workflow rules are never hidden */}
              <div className="space-y-1.5 rounded-md border border-border bg-deep/60 p-2">
                <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                  <div className="space-y-1">
                    <label htmlFor={`closeout-status-${alert.id}`} className="block text-[10.5px] font-semibold text-muted-foreground">
                      Status
                    </label>
                    <select
                      ref={statusSelectRef}
                      id={`closeout-status-${alert.id}`}
                      aria-label="Inline Closeout Status"
                      value={noPermittedTransitions ? "" : selectedStatus}
                      disabled={noPermittedTransitions}
                      onChange={(e) => onSelectStatus(e.target.value)}
                      className={cn(SELECT_CLS, noPermittedTransitions && "cursor-not-allowed opacity-60")}
                    >
                      {noPermittedTransitions ? (
                        <option value="" disabled>
                          No permitted transitions for your role
                        </option>
                      ) : (
                        <>
                          {hasCustomStatusOpt && (
                            <option value={selectedStatus}>{alert.status_label || selectedStatus}</option>
                          )}
                          {statusOptions.map((st) => (
                            <option key={st.value} value={st.value}>
                              {st.label}
                            </option>
                          ))}
                        </>
                      )}
                    </select>
                  </div>
                  <div className="space-y-1">
                    <label htmlFor={`closeout-disposition-${alert.id}`} className="block text-[10.5px] font-semibold text-muted-foreground">
                      Disposition{dispositionRequired ? " *" : ""}
                    </label>
                    <select
                      id={`closeout-disposition-${alert.id}`}
                      aria-label="Inline Closeout Disposition"
                      value={selectedDisposition}
                      onChange={(e) => onSelectDisposition(e.target.value)}
                      className={SELECT_CLS}
                    >
                      {dispositionRequired && !selectedDisposition && (
                        <option value="">Select disposition...</option>
                      )}
                      {hasCustomDispOpt && (
                        <option value={selectedDisposition}>{alert.disposition_label || selectedDisposition}</option>
                      )}
                      {provider.dispositions.map((d) => (
                        <option key={d.value} value={d.value}>
                          {d.label}
                        </option>
                      ))}
                    </select>
                  </div>
                </div>
                {transitionError && (
                  <div role="alert" data-testid="closeout-transition-error" className="flex items-start gap-1 text-[0.65625rem] text-destructive-bright">
                    <AlertCircle className="mt-0.5 h-3 w-3 shrink-0" aria-hidden="true" />
                    <span>{transitionError}</span>
                  </div>
                )}
                {dispositionError && (
                  <div role="alert" data-testid="closeout-disposition-error" className="flex items-start gap-1 text-[0.65625rem] text-warn-bright">
                    <AlertCircle className="mt-0.5 h-3 w-3 shrink-0" aria-hidden="true" />
                    <span>{dispositionError}</span>
                  </div>
                )}
              </div>
            </>
          )}

          <form id={`closeout-form-${alert.id}`} onSubmit={(e) => e.preventDefault()} className="space-y-3">
            <div className="space-y-1.5">
              <div className="flex flex-wrap items-center justify-between gap-1.5">
                <label htmlFor={`closeout-note-${alert.id}`} className="text-[0.6875rem] font-semibold text-muted-foreground">
                  {mode === "note" ? "Analyst Note" : "Pre-Drafted Closeout Note"}
                </label>
                {mode === "closeout" && (
                  <div className="flex flex-wrap items-center gap-1">
                    {REFINE_CHIPS.map(([style, label]) => (
                      <button
                        key={style}
                        type="button"
                        disabled={refiningStyle !== null}
                        onClick={() => void handleRefineClick(style)}
                        className="inline-flex items-center gap-1 rounded border border-border bg-deep px-1.5 py-0.5 text-[0.625rem] font-medium text-muted-foreground transition-colors hover:border-border-strong hover:text-bright disabled:opacity-50"
                      >
                        {refiningStyle === style ? <Loader2 className="h-2.5 w-2.5 animate-spin" /> : <Wand2 className="h-2.5 w-2.5" />}
                        {label}
                      </button>
                    ))}
                    <button
                      type="button"
                      onClick={() => setShowSnippets((v) => !v)}
                      className="rounded border border-border bg-deep px-1.5 py-0.5 text-[0.625rem] font-medium text-accent-soft hover:border-primary-border"
                    >
                      Snippets ▾
                    </button>
                  </div>
                )}
              </div>

              {mode === "closeout" && showSnippets && (
                <div className="flex flex-wrap gap-1 rounded border border-border bg-deep/70 p-2">
                  {QUICK_CLOSEOUT_SNIPPETS.map((snip) => (
                    <button
                      key={snip.id}
                      type="button"
                      onClick={() => {
                        onCloseoutNoteChange(snip.text);
                        const match = snip.disposition && provider.dispositions.find((d) => d.value === snip.disposition);
                        if (match) onSelectDisposition(match.value);
                        setShowSnippets(false);
                      }}
                      className="rounded-full border border-border bg-card px-2 py-0.5 text-[0.65625rem] text-foreground transition-colors hover:border-primary-border hover:text-bright"
                    >
                      {snip.label}
                    </button>
                  ))}
                </div>
              )}

              <Textarea
                id={`closeout-note-${alert.id}`}
                ref={noteTextareaRef}
                rows={4}
                value={activeNoteValue}
                onChange={(e) => handleActiveNoteChange(e.target.value)}
                placeholder={
                  mode === "note"
                    ? `Add an investigation note to ${provider.display_name}...`
                    : "AI-drafted closeout note will appear here — edit directly or push from AI Copilot..."
                }
                className="min-h-[88px] w-full font-sans text-xs leading-relaxed"
              />
            </div>

            {mode === "closeout" && safetyGateRequired && (
              <div className="rounded-md border border-warn/60 bg-warn-bg/35 p-2 text-[0.6875rem] text-warn-bright">
                <div className="flex items-start gap-2">
                  <ShieldAlert className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                  <div className="space-y-1">
                    <div className="font-semibold">
                      {needsDestructiveConfirm
                        ? `Confirmation required: ${selectedAction?.label}`
                        : `Low AI confidence (${confidence}%) — verify before closing`}
                    </div>
                    {selectedAction?.confirmation_hint && (
                      <div className="text-[0.65625rem] opacity-90">{selectedAction.confirmation_hint}</div>
                    )}
                    <label htmlFor={`closeout-safety-${alert.id}`} className="flex cursor-pointer items-center gap-2 text-[11px] font-medium text-bright">
                      <input
                        id={`closeout-safety-${alert.id}`}
                        type="checkbox"
                        checked={safetyConfirmed}
                        onChange={(e) => setSafetyConfirmed(e.target.checked)}
                      />
                      <span>I have verified the evidence and confirm executing this action</span>
                    </label>
                  </div>
                </div>
              </div>
            )}

            {mode === "closeout" && (
              <div className="flex flex-wrap items-center justify-between gap-2">
                <label htmlFor={`closeout-teach-${alert.id}`} className="flex cursor-pointer items-center gap-1.5 text-[11px] text-muted-foreground hover:text-foreground">
                  <input
                    id={`closeout-teach-${alert.id}`}
                    type="checkbox"
                    checked={teachKnowledge}
                    onChange={(e) => onToggleTeachKnowledge(e.target.checked)}
                  />
                  <span>Teach SOC Knowledge from this closeout</span>
                </label>
                <span className="text-[0.65625rem] text-dim">
                  {provider.supports_writeback ? `Syncs to ${provider.display_name}` : "Local audit record"}
                </span>
              </div>
            )}
          </form>
        </div>

        <DialogFooter>
          <Button type="button" variant="outline" size="sm" onClick={() => onOpenChange(false)}>
            Cancel
          </Button>
          {mode === "note" && onAddNoteOnly ? (
            <Button
              type="button"
              variant="default"
              size="sm"
              disabled={addingNote || !activeNoteValue.trim()}
              onClick={async () => {
                const ok = await onAddNoteOnly(activeNoteValue.trim());
                if (ok !== false) onOpenChange(false);
              }}
            >
              {addingNote ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <MessageSquarePlus className="h-3.5 w-3.5" />}
              <span>{addingNote ? "Adding..." : "Add Note Only"}</span>
            </Button>
          ) : (
            <Button
              type="button"
              variant="default"
              size="sm"
              disabled={closeSubmitDisabled}
              onClick={async () => {
                if (closeSubmitDisabled) return;
                const ok = await onApproveAndClose(safetyConfirmed);
                if (ok !== false) onOpenChange(false);
              }}
            >
              {submitting ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Check className="h-3.5 w-3.5" />}
              <span>{submitLabel}</span>
              <kbd className="ml-1 rounded border border-primary-foreground/30 bg-primary-foreground/15 px-1 py-0 font-mono text-[9.5px]">
                {typeof navigator !== "undefined" && /Mac|iPhone|iPad/i.test(navigator.platform) ? "⌘↵" : "Ctrl+↵"}
              </kbd>
            </Button>
          )}
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
