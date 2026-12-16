import { AlertTriangle, Check, CheckCircle2, Copy, ShieldAlert } from "lucide-react";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Checkbox } from "../../components/ui/checkbox";
import { Textarea } from "../../components/ui/textarea";
import type {
  ProviderActionSpec,
  ProviderDescriptor,
  ServiceNowCatalogVariable,
  ServiceNowEscalateAndCloseResult,
} from "../../types";
import { TRIO_SELECT_CLS } from "./trioShared";

export interface ServiceNowSourceCloseoutSectionProps {
  resolvedProvider: ProviderDescriptor;
  aiDescription: string;
  closeSource: boolean;
  sourceActionId: string;
  sourceStatus: string;
  sourceDisposition: string;
  closingNotePreview: string;
  needsSirConfirm: boolean;
  confirmSir: boolean;
  needsSourceConfirm: boolean;
  sourceConfirmReason?: string;
  selectedSourceAction?: ProviderActionSpec;
  confirmSource: boolean;
  missingCatalogVars: ServiceNowCatalogVariable[];
  error: string;
  result: ServiceNowEscalateAndCloseResult | null;
  copiedTicket: boolean;
  onAiDescriptionChange: (val: string) => void;
  onCloseSourceChange: (checked: boolean) => void;
  onSourceActionChange: (actionId: string) => void;
  onSourceStatusChange: (status: string) => void;
  onSourceDispositionChange: (disposition: string) => void;
  onConfirmSirChange: (checked: boolean) => void;
  onConfirmSourceChange: (checked: boolean) => void;
  onCopyTicketNumber: (val: string) => void;
}

export function ServiceNowSourceCloseoutSection({
  resolvedProvider,
  aiDescription,
  closeSource,
  sourceActionId,
  sourceStatus,
  sourceDisposition,
  closingNotePreview,
  needsSirConfirm,
  confirmSir,
  needsSourceConfirm,
  sourceConfirmReason,
  selectedSourceAction,
  confirmSource,
  missingCatalogVars,
  error,
  result,
  copiedTicket,
  onAiDescriptionChange,
  onCloseSourceChange,
  onSourceActionChange,
  onSourceStatusChange,
  onSourceDispositionChange,
  onConfirmSirChange,
  onConfirmSourceChange,
  onCopyTicketNumber,
}: ServiceNowSourceCloseoutSectionProps) {
  return (
    <div className="space-y-3">
      <div className="space-y-2.5 rounded-md border border-border-strong bg-deep/80 p-3">
        <label className="block space-y-1">
          <span className="text-[0.6875rem] font-semibold text-bright">
            AI Description / Closing Summary
          </span>
          <Textarea
            aria-label="AI Description / Closing Summary"
            rows={2}
            value={aiDescription}
            onChange={(e) => onAiDescriptionChange(e.target.value)}
            placeholder="Concise AI triage summary appended with ticket reference..."
          />
        </label>

        <label className="flex cursor-pointer items-center gap-2 text-xs font-semibold text-bright">
          <Checkbox
            checked={closeSource}
            onChange={(e) => onCloseSourceChange(e.target.checked)}
          />
          <span>Close alert in {resolvedProvider.display_name} with closing note</span>
        </label>

        {closeSource && (
          <div className="space-y-2.5 pl-5">
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
              <label className="space-y-1">
                <span className="text-[0.6875rem] font-semibold text-muted-foreground">Action</span>
                <select
                  aria-label="Source Portal Closeout Action"
                  value={sourceActionId}
                  onChange={(e) => onSourceActionChange(e.target.value)}
                  className={TRIO_SELECT_CLS}
                >
                  {resolvedProvider.actions.map((a) => (
                    <option key={a.id} value={a.id}>
                      {a.label}
                    </option>
                  ))}
                </select>
              </label>
              <label className="space-y-1">
                <span className="text-[0.6875rem] font-semibold text-muted-foreground">Status</span>
                <select
                  aria-label="Source Portal Closeout Status"
                  value={sourceStatus}
                  onChange={(e) => onSourceStatusChange(e.target.value)}
                  className={TRIO_SELECT_CLS}
                >
                  {resolvedProvider.statuses.map((st) => (
                    <option key={st.value} value={st.value}>
                      {st.label}
                    </option>
                  ))}
                </select>
              </label>
              <label className="space-y-1">
                <span className="text-[0.6875rem] font-semibold text-muted-foreground">Disposition</span>
                <select
                  aria-label="Source Portal Closeout Disposition"
                  value={sourceDisposition}
                  onChange={(e) => onSourceDispositionChange(e.target.value)}
                  className={TRIO_SELECT_CLS}
                >
                  {resolvedProvider.dispositions.map((d) => (
                    <option key={d.value} value={d.value}>
                      {d.label}
                    </option>
                  ))}
                </select>
              </label>
            </div>

            <div
              data-testid="snow-closing-note-preview"
              className="rounded border border-cyan/40 bg-background/85 px-2.5 py-2 text-[0.6875rem]"
            >
              <div className="mb-0.5 text-[0.625rem] font-bold uppercase tracking-wider text-cyan-bright">
                Live Closing Note Preview ({resolvedProvider.display_name})
              </div>
              <div className="break-words font-mono text-foreground">{closingNotePreview}</div>
            </div>
          </div>
        )}
      </div>

      {needsSirConfirm && (
        <div className="rounded-md border border-warn/60 bg-warn-bg/35 p-2.5 text-[0.71875rem] text-warn-bright">
          <label className="flex cursor-pointer items-start gap-2">
            <Checkbox
              checked={confirmSir}
              onChange={(e) => onConfirmSirChange(e.target.checked)}
              className="mt-0.5"
            />
            <span>
              <ShieldAlert className="mr-1 inline h-3.5 w-3.5" />
              I confirm escalating this alert to a ServiceNow SecOps SIR (sn_si_incident).
            </span>
          </label>
        </div>
      )}

      {needsSourceConfirm && (
        <div className="rounded-md border border-destructive/60 bg-destructive-bg/40 p-2.5 text-[0.71875rem] text-destructive-bright">
          <label className="flex cursor-pointer items-start gap-2">
            <Checkbox
              checked={confirmSource}
              onChange={(e) => onConfirmSourceChange(e.target.checked)}
              className="mt-0.5"
            />
            <span>
              <AlertTriangle className="mr-1 inline h-3.5 w-3.5" />
              I confirm executing &ldquo;
              {selectedSourceAction?.label || `${sourceStatus} / ${sourceDisposition}`}
              &rdquo; in {resolvedProvider.display_name}.
              {sourceConfirmReason || selectedSourceAction?.confirmation_hint
                ? ` ${sourceConfirmReason || selectedSourceAction?.confirmation_hint}`
                : ""}
            </span>
          </label>
        </div>
      )}

      {missingCatalogVars.length > 0 && (
        <div className="rounded border border-warn/50 bg-warn-bg/25 px-2.5 py-1.5 text-[0.6875rem] text-warn-bright">
          Complete mandatory catalog variables: {missingCatalogVars.map((v) => v.label).join(", ")}.
        </div>
      )}

      {error && (
        <div
          role="alert"
          className="rounded border border-destructive/60 bg-destructive-bg px-2.5 py-1.5 text-xs text-destructive-bright"
        >
          {error}
        </div>
      )}

      {result && (
        <div
          role="status"
          data-testid="snow-escalate-result"
          className="space-y-2 rounded-md border border-ok/55 bg-ok-bg/35 p-3 text-xs"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-2 text-ok-bright">
              <CheckCircle2 className="h-4 w-4 shrink-0" />
              <span className="font-semibold">
                SNOW Ticket: <code className="font-mono text-bright">{result.snow_number}</code>
              </span>
              {result.snow_request_number && (
                <Badge variant="outline" className="font-mono text-[0.625rem]">
                  Parent {result.snow_request_number}
                </Badge>
              )}
            </div>
            <Button
              type="button"
              size="xs"
              variant="outline"
              onClick={() => onCopyTicketNumber(result.snow_number)}
            >
              {copiedTicket ? <Check className="h-3 w-3 text-ok-bright" /> : <Copy className="h-3 w-3" />}
              <span>{copiedTicket ? "Copied" : "Copy Ticket #"}</span>
            </Button>
          </div>
          <div className="flex flex-wrap items-center gap-2 text-[0.6875rem]">
            <Badge variant={result.source_closed ? "ok" : closeSource ? "warn" : "secondary"}>
              {result.source_closed
                ? result.source_synced
                  ? `${resolvedProvider.display_name}: Closed & Synced`
                  : `${resolvedProvider.display_name}: Closed Locally`
                : closeSource
                  ? `${resolvedProvider.display_name}: Closeout Failed`
                  : `${resolvedProvider.display_name}: Left Open`}
            </Badge>
            <span className="text-foreground">{result.source_message || result.message}</span>
          </div>
          {result.closing_note && (
            <div className="rounded border border-border bg-deep/80 px-2 py-1.5 font-mono text-[0.6875rem] text-foreground">
              Closing Note: {result.closing_note}
            </div>
          )}
          {result.snow_url && (
            <div className="truncate font-mono text-[0.65625rem] text-muted-foreground" title={result.snow_url}>
              Ref: {result.snow_url}
            </div>
          )}
        </div>
      )}
    </div>
  );
}
