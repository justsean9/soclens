import { useEffect, useMemo, useState } from "react";
import { Check, CheckCircle2, Cloud, Copy, Loader2, RefreshCw } from "lucide-react";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Checkbox } from "../../components/ui/checkbox";
import { DialogFooter } from "../../components/ui/dialog";
import { Input } from "../../components/ui/input";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "../../components/ui/select";
import { Textarea } from "../../components/ui/textarea";
import { ticketingApi } from "../../ipc/ticketingApi";
import { useSafeTimeout } from "../../hooks/useSafeTimeout";
import {
  matchProviderDispositionValue,
  matchProviderStatusValue,
  resolveProviderDescriptor,
} from "../../lib/alertProviders";
import type { AlertQueueItem, ProviderDescriptor } from "../../types";
import type {
  SalesforceEscalateAndCloseResult,
  SalesforceHydrationBundle,
  SalesforceInstanceSummary,
} from "../../types/ticketing";
import {
  buildInitialSnowFormState,
  requiresSourceCloseoutConfirmation,
} from "./serviceNowOptions";
import { ServiceNowSourceCloseoutSection } from "./ServiceNowSourceCloseoutSection";
import { buildDefaultEscalationSummary } from "./trioShared";

export interface SalesforceEscalatePaneProps {
  open: boolean;
  alert: AlertQueueItem;
  provider?: ProviderDescriptor;
  closeoutNote?: string;
  defaultCloseSource?: boolean;
  onCloseDialog: () => void;
  onAppendNote?: (line: string) => void;
  onEscalated?: (summary: string) => void;
  onQueueMutated?: () => void | Promise<void>;
}

export function SalesforceEscalatePane({
  open,
  alert,
  provider,
  closeoutNote,
  defaultCloseSource = true,
  onCloseDialog,
  onAppendNote,
  onEscalated,
  onQueueMutated,
}: SalesforceEscalatePaneProps) {
  const resolvedProvider = useMemo(
    () => provider ?? resolveProviderDescriptor(alert.source),
    [provider, alert.source],
  );
  const initial = useMemo(
    () =>
      buildInitialSnowFormState(
        alert,
        resolvedProvider,
        buildDefaultEscalationSummary(alert, closeoutNote),
        closeoutNote,
        defaultCloseSource,
      ),
    [alert.id, resolvedProvider, closeoutNote, defaultCloseSource],
  );

  const [instances, setInstances] = useState<SalesforceInstanceSummary[]>([]);
  const [instanceId, setInstanceId] = useState("");
  const [hydration, setHydration] = useState<SalesforceHydrationBundle | null>(null);
  const [hydrating, setHydrating] = useState(false);

  const [subject, setSubject] = useState(initial.shortDesc);
  const [description, setDescription] = useState(initial.description);
  const [priority, setPriority] = useState(
    alert.severity.toLowerCase() === "critical"
      ? "Critical"
      : alert.severity.toLowerCase() === "high"
        ? "High"
        : "Medium",
  );
  const [caseType, setCaseType] = useState("Security Incident");
  const [origin, setOrigin] = useState("SOCLens");
  const [accountId, setAccountId] = useState("__none__");
  const [contactId, setContactId] = useState("__none__");
  const [ownerId, setOwnerId] = useState("__none__");

  const [aiDescription, setAiDescription] = useState(initial.aiDescription);
  const [closeSource, setCloseSource] = useState(defaultCloseSource);
  const [sourceActionId, setSourceActionId] = useState(initial.sourceActionId);
  const [sourceStatus, setSourceStatus] = useState(initial.sourceStatus);
  const [sourceDisposition, setSourceDisposition] = useState(initial.sourceDisposition);
  const [confirmSf, setConfirmSf] = useState(false);
  const [confirmSource, setConfirmSource] = useState(false);

  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState("");
  const [result, setResult] = useState<SalesforceEscalateAndCloseResult | null>(null);
  const [copiedCase, setCopiedCase] = useState(false);
  const scheduleTimeout = useSafeTimeout();

  useEffect(() => {
    if (!open) return;
    setSubject(initial.shortDesc);
    setDescription(initial.description);
    setAiDescription(initial.aiDescription);
    setCloseSource(defaultCloseSource);
    setSourceActionId(initial.sourceActionId);
    setSourceStatus(initial.sourceStatus);
    setSourceDisposition(initial.sourceDisposition);
    setConfirmSf(false);
    setConfirmSource(false);
    setError("");
    setResult(null);
    setCopiedCase(false);

    void ticketingApi
      .listSalesforceInstances()
      .then((list) => {
        const enabled = list.filter((i) => i.enabled);
        setInstances(enabled);
        const firstId = enabled[0]?.id ?? "";
        setInstanceId(firstId);
        return ticketingApi.getSalesforceHydratedReferenceData(firstId || undefined);
      })
      .then((bundle) => {
        if (bundle) setHydration(bundle);
      })
      .catch((err) => setError(String(err)));
  }, [open, alert.id, defaultCloseSource]);

  async function handleRefreshHydration() {
    setHydrating(true);
    setError("");
    try {
      const bundle = await ticketingApi.hydrateSalesforceReferenceData(instanceId || undefined, 100);
      setHydration(bundle);
    } catch (err) {
      setError(String(err));
    } finally {
      setHydrating(false);
    }
  }

  function handleSourceActionChange(nextActionId: string) {
    setConfirmSource(false);
    setSourceActionId(nextActionId);
    const act = resolvedProvider.actions.find((a) => a.id === nextActionId);
    if (!act) return;
    setSourceStatus(matchProviderStatusValue(act.default_status, resolvedProvider, sourceStatus));
    setSourceDisposition(
      matchProviderDispositionValue(act.default_disposition, resolvedProvider, sourceDisposition),
    );
  }

  const selectedSourceAction = useMemo(
    () => resolvedProvider.actions.find((a) => a.id === sourceActionId),
    [resolvedProvider.actions, sourceActionId],
  );
  const sourceConfirmCheck = useMemo(
    () =>
      closeSource
        ? requiresSourceCloseoutConfirmation(
            alert.source,
            selectedSourceAction,
            sourceStatus,
            sourceDisposition,
          )
        : { required: false, reason: "" },
    [closeSource, alert.source, selectedSourceAction, sourceStatus, sourceDisposition],
  );
  const needsSourceConfirm = sourceConfirmCheck.required;
  const closingNotePreview = `${(aiDescription.trim() || "Verified alert.").replace(/\.+$/, "")}. Escalated via SF Case <CASE_ID>`;
  const canSubmit =
    !submitting &&
    Boolean(subject.trim()) &&
    confirmSf &&
    (!needsSourceConfirm || confirmSource);

  async function handleSubmit() {
    if (!canSubmit) return;
    setSubmitting(true);
    setError("");
    try {
      const res = await ticketingApi.escalateToSalesforceAndCloseSource({
        alert_id: alert.id,
        instance_id: instanceId || undefined,
        subject: subject.trim(),
        description: description.trim(),
        priority,
        case_type: caseType,
        origin,
        account_id: accountId === "__none__" ? undefined : accountId,
        contact_id: contactId === "__none__" ? undefined : contactId,
        owner_id: ownerId === "__none__" ? undefined : ownerId,
        ai_description: aiDescription.trim() || undefined,
        close_source: closeSource,
        source_action_id: closeSource ? sourceActionId : undefined,
        source_status: closeSource ? sourceStatus : undefined,
        source_disposition: closeSource ? sourceDisposition : undefined,
        confirmed_salesforce: true,
        confirmed_source: closeSource ? (needsSourceConfirm ? confirmSource : true) : undefined,
      });
      setResult(res);
      onAppendNote?.(
        res.closing_note?.trim() || `Escalated to Salesforce Case ${res.case_id}.`,
      );
      onEscalated?.(
        res.source_closed
          ? `SF Case ${res.case_id} created & ${resolvedProvider.display_name} closed.`
          : `Salesforce Case ${res.case_id} created.`,
      );
      await onQueueMutated?.();
    } catch (err) {
      setError(String(err));
    } finally {
      setSubmitting(false);
    }
  }

  const filteredContacts = (hydration?.contacts ?? []).filter(
    (c) => accountId === "__none__" || c.account_id === accountId,
  );

  return (
    <>
      <div className="sl-scroll-thin min-h-0 flex-1 space-y-3 overflow-y-auto pr-1" data-testid="salesforce-escalate-pane">
        <div className="flex flex-wrap items-end gap-2">
          <div className="min-w-[180px] flex-1 space-y-1 text-xs">
            <span className="block font-medium text-muted-foreground">Salesforce Instance</span>
            <Select
              value={instanceId || "primary"}
              onValueChange={(nextId) => {
                setInstanceId(nextId);
                setAccountId("__none__");
                setContactId("__none__");
                setOwnerId("__none__");
                void ticketingApi
                  .getSalesforceHydratedReferenceData(nextId === "primary" ? undefined : nextId)
                  .then((bundle) => {
                    if (bundle) setHydration(bundle);
                  })
                  .catch(() => {});
              }}
            >
              <SelectTrigger aria-label="Salesforce Instance">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {instances.length === 0 ? (
                  <SelectItem value="primary">Primary Instance</SelectItem>
                ) : (
                  instances
                    .filter((i) => i.id !== "")
                    .map((i) => (
                      <SelectItem key={i.id} value={i.id}>
                        {i.name || i.id}
                      </SelectItem>
                    ))
                )}
              </SelectContent>
            </Select>
          </div>
          <Button type="button" size="xs" variant="outline" disabled={hydrating} onClick={() => void handleRefreshHydration()}>
            <RefreshCw className={`mr-1.5 h-3 w-3 ${hydrating ? "animate-spin" : ""}`} />
            <span>Refresh Hydration</span>
          </Button>
        </div>

        <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
          <div className="space-y-1 text-xs">
            <span className="block font-medium text-muted-foreground">Account / Client</span>
            <Select
              value={accountId}
              onValueChange={(v) => {
                setAccountId(v);
                setContactId("__none__");
              }}
            >
              <SelectTrigger aria-label="Salesforce Account"><SelectValue /></SelectTrigger>
              <SelectContent>
                <SelectItem value="__none__">Unassigned Account</SelectItem>
                {(hydration?.accounts ?? [])
                  .filter((a) => a.id !== "")
                  .map((a) => (
                    <SelectItem key={a.id} value={a.id}>{a.name}</SelectItem>
                  ))}
              </SelectContent>
            </Select>
          </div>
          <div className="space-y-1 text-xs">
            <span className="block font-medium text-muted-foreground">Contact</span>
            <Select value={contactId} onValueChange={setContactId}>
              <SelectTrigger aria-label="Salesforce Contact"><SelectValue /></SelectTrigger>
              <SelectContent>
                <SelectItem value="__none__">No Contact</SelectItem>
                {filteredContacts
                  .filter((c) => c.id !== "")
                  .map((c) => (
                    <SelectItem key={c.id} value={c.id}>{c.name} ({c.email})</SelectItem>
                  ))}
              </SelectContent>
            </Select>
          </div>
          <div className="space-y-1 text-xs">
            <span className="block font-medium text-muted-foreground">Owner / Queue</span>
            <Select value={ownerId} onValueChange={setOwnerId}>
              <SelectTrigger aria-label="Salesforce Owner"><SelectValue /></SelectTrigger>
              <SelectContent>
                <SelectItem value="__none__">Default Owner</SelectItem>
                {(hydration?.users ?? [])
                  .filter((u) => u.id !== "")
                  .map((u) => (
                    <SelectItem key={u.id} value={u.id}>User: {u.name}</SelectItem>
                  ))}
                {(hydration?.queues ?? [])
                  .filter((q) => q.id !== "")
                  .map((q) => (
                    <SelectItem key={q.id} value={q.id}>Queue: {q.name}</SelectItem>
                  ))}
              </SelectContent>
            </Select>
          </div>
        </div>

        <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
          <label className="space-y-1 text-xs">
            <span className="font-medium text-muted-foreground">Priority</span>
            <Select value={priority} onValueChange={setPriority}>
              <SelectTrigger aria-label="Case Priority"><SelectValue /></SelectTrigger>
              <SelectContent>
                {(hydration?.picklists.priority.length
                  ? hydration.picklists.priority.filter((p) => p.value !== "")
                  : [{ value: "Critical", label: "Critical" }, { value: "High", label: "High" }, { value: "Medium", label: "Medium" }, { value: "Low", label: "Low" }]
                ).map((p) => (
                  <SelectItem key={p.value} value={p.value}>{p.label}</SelectItem>
                ))}
              </SelectContent>
            </Select>
          </label>
          <label className="space-y-1 text-xs">
            <span className="font-medium text-muted-foreground">Type</span>
            <Input aria-label="Case Type" value={caseType} onChange={(e) => setCaseType(e.target.value)} />
          </label>
          <label className="space-y-1 text-xs">
            <span className="font-medium text-muted-foreground">Origin</span>
            <Input aria-label="Case Origin" value={origin} onChange={(e) => setOrigin(e.target.value)} />
          </label>
        </div>

        <label className="block space-y-1 text-xs">
          <span className="font-medium text-muted-foreground">Subject</span>
          <Input aria-label="Salesforce Case Subject" value={subject} onChange={(e) => setSubject(e.target.value)} />
        </label>
        <label className="block space-y-1 text-xs">
          <span className="font-medium text-muted-foreground">Description</span>
          <Textarea aria-label="Salesforce Case Description" rows={3} value={description} onChange={(e) => setDescription(e.target.value)} />
        </label>

        <ServiceNowSourceCloseoutSection
          resolvedProvider={resolvedProvider}
          aiDescription={aiDescription}
          closeSource={closeSource}
          sourceActionId={sourceActionId}
          sourceStatus={sourceStatus}
          sourceDisposition={sourceDisposition}
          closingNotePreview={closingNotePreview}
          needsSirConfirm={false}
          confirmSir={false}
          needsSourceConfirm={needsSourceConfirm}
          sourceConfirmReason={sourceConfirmCheck.reason}
          selectedSourceAction={selectedSourceAction}
          confirmSource={confirmSource}
          missingCatalogVars={[]}
          error={error}
          result={null}
          copiedTicket={false}
          onAiDescriptionChange={setAiDescription}
          onCloseSourceChange={(c) => { setCloseSource(c); setConfirmSource(false); }}
          onSourceActionChange={handleSourceActionChange}
          onSourceStatusChange={(v) => { setSourceStatus(v); setConfirmSource(false); }}
          onSourceDispositionChange={(v) => { setSourceDisposition(v); setConfirmSource(false); }}
          onConfirmSirChange={() => {}}
          onConfirmSourceChange={setConfirmSource}
          onCopyTicketNumber={() => {}}
        />

        <label className="flex items-start gap-2 rounded-md border border-border/60 bg-surface p-2.5 text-xs">
          <Checkbox
            checked={confirmSf}
            onChange={(e) => setConfirmSf(e.target.checked)}
            data-testid="confirm-create-salesforce-case"
          />
          <span>
            I have reviewed the Account, Contact, and Case details and confirm creating this Salesforce Case.
          </span>
        </label>

        {result && (
          <div role="status" data-testid="salesforce-escalate-result" className="space-y-2 rounded-md border border-ok/55 bg-ok-bg/35 p-3 text-xs">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-ok-bright">
                <CheckCircle2 className="h-4 w-4 shrink-0" />
                <span className="font-semibold">
                  SF Case: <code className="font-mono text-bright">{result.case_id}</code>
                </span>
              </div>
              <Button
                type="button"
                size="xs"
                variant="outline"
                onClick={() => {
                  if (typeof navigator !== "undefined" && navigator.clipboard?.writeText) {
                    void navigator.clipboard.writeText(result.case_id).catch(() => {});
                  }
                  setCopiedCase(true);
                  scheduleTimeout(() => setCopiedCase(false), 1400);
                }}
              >
                {copiedCase ? <Check className="h-3 w-3 text-ok-bright" /> : <Copy className="h-3 w-3" />}
                <span>{copiedCase ? "Copied" : "Copy Case ID"}</span>
              </Button>
            </div>
            <div className="flex flex-wrap items-center gap-2 text-[0.6875rem]">
              <Badge variant={result.source_closed ? "ok" : closeSource ? "warn" : "secondary"}>
                {result.source_closed
                  ? `${resolvedProvider.display_name}: Closed`
                  : closeSource
                    ? `${resolvedProvider.display_name}: Closeout Failed`
                    : `${resolvedProvider.display_name}: Left Open`}
              </Badge>
              <span className="text-foreground">{result.source_message || result.message}</span>
            </div>
          </div>
        )}
      </div>

      <DialogFooter>
        <Button type="button" variant="ghost" size="sm" onClick={onCloseDialog}>
          {result ? "Done" : "Cancel"}
        </Button>
        <Button
          type="button"
          variant="ok"
          size="sm"
          disabled={!canSubmit}
          onClick={() => void handleSubmit()}
          data-testid="submit-salesforce-escalate"
        >
          {submitting ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Cloud className="h-3.5 w-3.5" />}
          <span>
            {submitting
              ? closeSource ? "Creating Case & Closing Alert..." : "Creating Case..."
              : closeSource ? `Create SF Case & Close ${resolvedProvider.display_name}` : "Create Salesforce Case"}
          </span>
        </Button>
      </DialogFooter>
    </>
  );
}
