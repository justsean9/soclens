import { useEffect, useId, useMemo, useState } from "react";
import { AlertTriangle, Check, Loader2, Sparkles } from "lucide-react";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Checkbox } from "../../components/ui/checkbox";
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
  isAlertClosed,
  matchProviderDispositionValue,
  matchProviderStatusValue,
  resolveProviderDescriptor,
} from "../../lib/alertProviders";
import type { AlertQueueItem, ChatMessage, ConnectorSettings, ProviderDescriptor } from "../../types";
import { TrioEscalationBar } from "./TrioEscalationBar";

interface QueueCloseoutModalProps {
  open: boolean;
  targets: AlertQueueItem[];
  providers?: ProviderDescriptor[];
  messages: ChatMessage[];
  enabledIntegrations?: readonly string[];
  configuredSecrets?: readonly string[];
  settings?: ConnectorSettings;
  onOpenChange: (open: boolean) => void;
  onConfirmCloseout: (
    alertIds: string[],
    status: string,
    disposition: string,
    comment: string,
    useAiDrafts?: boolean,
  ) => Promise<void>;
  onQueueMutated?: () => void | Promise<void>;
  allowAiBulkDrafts?: boolean;
}

export function QueueCloseoutModal({
  open,
  targets,
  providers = [],
  messages,
  enabledIntegrations,
  configuredSecrets,
  settings,
  onOpenChange,
  onConfirmCloseout,
  onQueueMutated,
  allowAiBulkDrafts = true,
}: QueueCloseoutModalProps) {
  const primary = targets[0];
  const provider = useMemo(
    () => resolveProviderDescriptor(primary?.source ?? "splunk_es", providers),
    [primary?.source, providers],
  );
  const isBulk = targets.length > 1;
  const distinctTenants = useMemo(() => {
    const set = new Set<string>();
    for (const t of targets) {
      const norm = (t.tenant_id ?? "").trim().toLowerCase();
      if (norm) set.add(norm);
    }
    return Array.from(set);
  }, [targets]);
  const isMultiTenant = distinctTenants.length > 1;
  const canUseAiBulkDrafts = isBulk && allowAiBulkDrafts;
  const aiReadyCount = targets.filter((t) => t.ai_triage?.status === "ready").length;
  const statusId = useId();
  const dispId = useId();
  const noteId = useId();

  const [useAiDrafts, setUseAiDrafts] = useState(true);
  const [status, setStatus] = useState("closed");
  const [disposition, setDisposition] = useState("benign_positive");
  const [comment, setComment] = useState("");
  const [saving, setSaving] = useState(false);
  const [saveError, setSaveError] = useState<string | null>(null);

  useEffect(() => {
    if (!open || !primary) return;
    setSaveError(null);
    const alreadyClosed = isAlertClosed(primary, provider);
    const rawRecStatus = alreadyClosed
      ? primary.status
      : primary.ai_triage?.recommended_status || "closed";
    const recStatus = matchProviderStatusValue(rawRecStatus, provider, "closed");
    const rawRecDisp = alreadyClosed && primary.disposition && primary.disposition !== "undetermined"
      ? primary.disposition
      : primary.ai_triage?.recommended_disposition ||
        (primary.disposition && primary.disposition !== "undetermined"
          ? primary.disposition
          : provider.dispositions[0]?.value || "benign_positive");
    const recDisp = matchProviderDispositionValue(rawRecDisp, provider, "benign_positive");
    setStatus(recStatus);
    setDisposition(recDisp);
    setComment(primary.ai_triage?.draft_closeout_note || primary.closeout_note || "");
    setUseAiDrafts(canUseAiBulkDrafts && aiReadyCount > 0);
  }, [open, primary?.id, canUseAiBulkDrafts, aiReadyCount, provider]);

  function handleDraftFromAi() {
    if (primary?.ai_triage?.draft_closeout_note) {
      setComment(primary.ai_triage.draft_closeout_note);
      return;
    }
    const latestAssistant = [...messages]
      .reverse()
      .find((m) => m.role === "assistant" && m.content.trim());
    if (latestAssistant) {
      const cleaned = latestAssistant.content
        .replace(/\*\*/g, "")
        .split("\n")
        .map((l) => l.trim())
        .filter(Boolean)
        .slice(0, 4)
        .join(" ");
      setComment(cleaned.slice(0, 520));
    } else if (primary) {
      setComment(
        `Verified ${primary.external_id} (${primary.title}) for tenant ${primary.tenant_id || "default"}; disposition set to ${disposition.replace(/_/g, " ")}.`,
      );
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="flex max-h-[90vh] max-w-xl flex-col overflow-hidden">
        <DialogHeader>
          <DialogTitle>
            {isBulk
              ? `Bulk AI Closeout (${targets.length} Alerts)`
              : `Close Finding • ${primary?.external_id || ""}`}
          </DialogTitle>
          <DialogDescription>
            {isBulk
              ? "Review each alert's AI-drafted verdict & closeout note, or apply a shared override across selected alerts."
              : `${provider.display_name} — ${primary?.title || "Document triage outcome and closeout notes."}`}
          </DialogDescription>
        </DialogHeader>

        <div className="min-h-0 min-w-0 flex-1 space-y-3 overflow-y-auto pr-1">
          {isMultiTenant && (
            <div
              role="alert"
              data-testid="closeout-modal-multitenant-error"
              className="flex items-start gap-2 rounded-md border border-destructive/70 bg-destructive-bg/45 px-3 py-2 text-xs text-destructive-bright"
            >
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
              <div>
                <div className="font-semibold">Cross-tenant bulk closeout blocked</div>
                <div className="text-[0.6875rem]">
                  Selected alerts span {distinctTenants.length} tenants ({distinctTenants.join(", ")}). Select alerts from a single tenant to bulk close.
                </div>
              </div>
            </div>
          )}
          {isBulk && (
            <div className="min-w-0 space-y-2">
              {canUseAiBulkDrafts && (
                <label className="flex cursor-pointer items-center justify-between gap-2 rounded-md border border-cyan/40 bg-cyan-bg/20 px-3 py-2 text-xs">
                  <span className="flex min-w-0 items-center gap-2 font-semibold text-bright">
                    <Checkbox
                      checked={useAiDrafts}
                      onChange={(e) => setUseAiDrafts(e.target.checked)}
                    />
                    <Sparkles className="h-3.5 w-3.5 shrink-0 text-cyan-bright" />
                    <span className="truncate">Approve each alert&apos;s pre-drafted AI verdict &amp; note</span>
                  </span>
                  <Badge variant="cyan" className="shrink-0 whitespace-nowrap text-[0.625rem]">
                    {aiReadyCount}/{targets.length} AI Ready
                  </Badge>
                </label>
              )}

              <div className="max-h-48 min-w-0 space-y-1.5 overflow-y-auto overflow-x-hidden rounded-md border border-border bg-deep p-2">
                {targets.map((item) => {
                  const p = resolveProviderDescriptor(item.source, providers);
                  const ai = item.ai_triage;
                  return (
                    <div
                      key={item.id}
                      className="min-w-0 rounded border border-border/70 bg-card px-2.5 py-1.5 text-[0.6875rem]"
                    >
                      <div className="flex min-w-0 items-center justify-between gap-2">
                        <div className="flex min-w-0 flex-1 items-center gap-1.5">
                          <Badge variant="meta" className="shrink-0 whitespace-nowrap font-mono text-[0.59375rem]">
                            {p.short_badge}
                          </Badge>
                          <span className="truncate font-semibold text-bright">{item.title}</span>
                        </div>
                        <Badge variant={ai?.status === "ready" ? "ok" : "meta"} className="shrink-0 whitespace-nowrap text-[0.59375rem]">
                          {ai?.status === "ready"
                            ? `${ai.recommended_disposition.replace(/_/g, " ")} (${ai.confidence}%)`
                            : "Manual override"}
                        </Badge>
                      </div>
                      {ai?.draft_closeout_note && (
                        <div className="mt-1 line-clamp-2 break-words text-[0.65625rem] text-muted-foreground">
                          {ai.draft_closeout_note}
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            </div>
          )}

          {(!canUseAiBulkDrafts || !useAiDrafts) && (
            <>
              <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
                <div className="space-y-1">
                  <label htmlFor={statusId} className="text-xs font-semibold text-muted-foreground">Status</label>
                  <select
                    id={statusId}
                    aria-label="Closeout Status"
                    value={status}
                    onChange={(e) => setStatus(e.target.value)}
                    className="h-8 w-full rounded-md border border-input bg-deep px-2.5 text-xs text-foreground focus:outline-none focus:ring-1 focus:ring-ring"
                  >
                    {provider.statuses.map((st) => (
                      <option key={st.value} value={st.value}>
                        {st.label}
                      </option>
                    ))}
                  </select>
                </div>

                <div className="space-y-1">
                  <label htmlFor={dispId} className="text-xs font-semibold text-muted-foreground">Disposition</label>
                  <select
                    id={dispId}
                    aria-label="Closeout Disposition"
                    value={disposition}
                    onChange={(e) => setDisposition(e.target.value)}
                    className="h-8 w-full rounded-md border border-input bg-deep px-2.5 text-xs text-foreground focus:outline-none focus:ring-1 focus:ring-ring"
                  >
                    {provider.dispositions.map((d) => (
                      <option key={d.value} value={d.value}>
                        {d.label}
                      </option>
                    ))}
                  </select>
                </div>
              </div>

              <div className="space-y-1">
                <div className="flex items-center justify-between">
                  <label htmlFor={noteId} className="text-xs font-semibold text-muted-foreground">Analyst Closeout Note</label>
                  <Button type="button" variant="ghost" size="xs" onClick={handleDraftFromAi}>
                    Use AI Draft Note
                  </Button>
                </div>
                <Textarea
                  id={noteId}
                  rows={4}
                  value={comment}
                  onChange={(e) => setComment(e.target.value)}
                  placeholder="Document verification & closeout note..."
                />
              </div>

              {!isBulk && primary && (
                <TrioEscalationBar
                  alert={primary}
                  provider={provider}
                  closeoutNote={comment}
                  compact
                  enabledIntegrations={enabledIntegrations}
                  configuredSecrets={configuredSecrets}
                  settings={settings}
                  onAppendNote={(line) =>
                    setComment((prev) => (prev.trim() ? `${prev.trim()}\n${line}` : line))
                  }
                  onQueueMutated={onQueueMutated}
                />
              )}
            </>
          )}
          {saveError && (
            <div role="alert" className="rounded border border-destructive/60 bg-destructive-bg/40 px-2.5 py-1.5 text-xs text-destructive-bright">
              {saveError}
            </div>
          )}
        </div>

        <DialogFooter>
          <Button variant="ghost" size="sm" onClick={() => onOpenChange(false)}>
            Cancel
          </Button>
          <Button
            variant="ok"
            size="sm"
            disabled={saving || targets.length === 0 || isMultiTenant}
            onClick={async () => {
              if (isMultiTenant) return;
              setSaving(true);
              setSaveError(null);
              try {
                await onConfirmCloseout(
                  targets.map((t) => t.id),
                  status,
                  disposition,
                  comment.trim(),
                  canUseAiBulkDrafts && useAiDrafts,
                );
                onOpenChange(false);
              } catch (err) {
                setSaveError(err instanceof Error ? err.message : String(err));
              } finally {
                setSaving(false);
              }
            }}
          >
            {saving ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Check className="h-3.5 w-3.5" />}
            {saving
              ? "Closing..."
              : isBulk
                ? canUseAiBulkDrafts && useAiDrafts
                  ? `Bulk Approve AI Closeouts (${targets.length})`
                  : `Close Selected (${targets.length})`
                : `Approve & Close in ${provider.display_name}`}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
