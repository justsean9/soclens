import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Loader2, RefreshCw, Search, Ticket } from "lucide-react";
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
import { Input } from "../../components/ui/input";
import { Textarea } from "../../components/ui/textarea";
import { soclensApi } from "../../ipc/client";
import { useSafeTimeout } from "../../hooks/useSafeTimeout";
import {
  matchProviderDispositionValue,
  matchProviderStatusValue,
  resolveProviderDescriptor,
} from "../../lib/alertProviders";
import { cn } from "../../lib/utils";
import type {
  AlertQueueItem,
  ProviderDescriptor,
  ServiceNowCatalogItemDetailResult,
  ServiceNowEscalateAndCloseResult,
  ServiceNowHydrateOptionsResult,
  ServiceNowRecordTable,
} from "../../types";
import { ServiceNowHydratedFields } from "./ServiceNowHydratedFields";
import {
  buildClosingNotePreview,
  buildEscalateAndClosePayload,
  buildInitialSnowFormState,
  getMissingMandatoryCatalogVariables,
  getTableTabSpec,
  requiresSourceCloseoutConfirmation,
  resolveSubcategoryChoices,
  SERVICENOW_TABLE_TABS,
  type SnowDialogFormState,
} from "./serviceNowOptions";
import { ServiceNowSourceCloseoutSection } from "./ServiceNowSourceCloseoutSection";
import { buildDefaultEscalationSummary } from "./trioShared";

export interface ServiceNowCaseRitmDialogProps {
  open: boolean;
  alert: AlertQueueItem;
  provider?: ProviderDescriptor;
  closeoutNote?: string;
  defaultTable?: ServiceNowRecordTable;
  defaultCloseSource?: boolean;
  embedded?: boolean;
  onOpenChange: (open: boolean) => void;
  onAppendNote?: (line: string) => void;
  onEscalated?: (summary: string) => void;
  onQueueMutated?: () => void | Promise<void>;
}

export function ServiceNowCaseRitmDialog({
  open,
  alert,
  provider,
  closeoutNote,
  defaultTable = "sn_customerservice_case",
  defaultCloseSource = false,
  embedded = false,
  onOpenChange,
  onAppendNote,
  onEscalated,
  onQueueMutated,
}: ServiceNowCaseRitmDialogProps) {
  const resolvedProvider = useMemo(
    () => provider ?? resolveProviderDescriptor(alert.source),
    [provider, alert.source],
  );
  const [table, setTable] = useState<ServiceNowRecordTable>(defaultTable);
  const [searchQuery, setSearchQuery] = useState("");
  const [hydrated, setHydrated] = useState<ServiceNowHydrateOptionsResult | null>(null);
  const [hydrating, setHydrating] = useState(false);
  const [hydratingContacts, setHydratingContacts] = useState(false);
  const [hydrateError, setHydrateError] = useState("");

  const [form, setForm] = useState<SnowDialogFormState>(() =>
    buildInitialSnowFormState(
      alert,
      resolvedProvider,
      buildDefaultEscalationSummary(alert, closeoutNote),
      closeoutNote,
      defaultCloseSource,
    ),
  );
  const [catItemSysId, setCatItemSysId] = useState("");
  const [catalogDetail, setCatalogDetail] = useState<ServiceNowCatalogItemDetailResult | null>(null);
  const [loadingCatalogItem, setLoadingCatalogItem] = useState(false);
  const [catalogVariables, setCatalogVariables] = useState<Record<string, string>>({});

  const [confirmSir, setConfirmSir] = useState(false);
  const [confirmSource, setConfirmSource] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState("");
  const [result, setResult] = useState<ServiceNowEscalateAndCloseResult | null>(null);
  const [copiedTicket, setCopiedTicket] = useState(false);
  const scheduleTimeout = useSafeTimeout();

  const hydrateSeqRef = useRef(0);
  const catalogSeqRef = useRef(0);

  const patchForm = useCallback((patch: Partial<SnowDialogFormState>) => {
    setForm((prev) => ({ ...prev, ...patch }));
  }, []);

  const runHydration = useCallback(
    async (
      targetTable: ServiceNowRecordTable,
      queryStr: string,
      acctId: string,
      contactsRefreshOnly = false,
    ) => {
      const seq = ++hydrateSeqRef.current;
      if (contactsRefreshOnly) setHydratingContacts(true);
      else setHydrating(true);
      setHydrateError("");
      try {
        const res = await soclensApi.hydrateServiceNowOptions({
          table: targetTable,
          query: queryStr.trim() || undefined,
          accountSysId: acctId.trim() || undefined,
        });
        if (seq !== hydrateSeqRef.current) return;
        if (res && typeof res === "object" && "accounts" in res) {
          setHydrated(res);
          if (!res.ok && res.message) setHydrateError(res.message);
          if (acctId) {
            setForm((prev) => ({
              ...prev,
              personSysId:
                prev.personSysId && res.contacts.some((c) => c.sys_id === prev.personSysId)
                  ? prev.personSysId
                  : "",
            }));
          }
        }
      } catch (err) {
        if (seq === hydrateSeqRef.current) setHydrateError(String(err));
      } finally {
        if (seq === hydrateSeqRef.current) {
          setHydrating(false);
          setHydratingContacts(false);
        }
      }
    },
    [],
  );

  useEffect(() => {
    if (!open) return;
    setTable(defaultTable);
    setSearchQuery("");
    setHydrated(null);
    setHydrateError("");
    setForm(
      buildInitialSnowFormState(
        alert,
        resolvedProvider,
        buildDefaultEscalationSummary(alert, closeoutNote),
        closeoutNote,
        defaultCloseSource,
      ),
    );
    setCatItemSysId("");
    setCatalogDetail(null);
    setCatalogVariables({});
    setConfirmSir(false);
    setConfirmSource(false);
    setError("");
    setResult(null);
    setCopiedTicket(false);
    void runHydration(defaultTable, "", "");
  }, [open, alert.id, defaultTable, defaultCloseSource, resolvedProvider, runHydration]);

  function handleSelectTable(nextTable: ServiceNowRecordTable) {
    if (nextTable === table) return;
    setTable(nextTable);
    setConfirmSir(false);
    setError("");
    void runHydration(nextTable, searchQuery, form.accountSysId);
  }

  function handleAccountChange(nextAccount: string) {
    patchForm({ accountSysId: nextAccount });
    void runHydration(table, searchQuery, nextAccount, true);
  }

  function handleCategoryChange(nextCat: string) {
    const validSubs = resolveSubcategoryChoices(hydrated?.choices, nextCat);
    setForm((prev) => ({
      ...prev,
      category: nextCat,
      subcategory: validSubs.some((s) => s.value === prev.subcategory) ? prev.subcategory : "",
    }));
  }

  async function handleCatalogItemChange(nextCatItem: string) {
    setCatItemSysId(nextCatItem);
    setCatalogDetail(null);
    setCatalogVariables({});
    if (!nextCatItem) return;
    const seq = ++catalogSeqRef.current;
    setLoadingCatalogItem(true);
    try {
      const detail = await soclensApi.getServiceNowCatalogItem(nextCatItem);
      if (seq !== catalogSeqRef.current) return;
      if (detail && detail.ok) {
        setCatalogDetail(detail);
        const defaults: Record<string, string> = {};
        for (const v of detail.variables) defaults[v.name] = v.default_value ?? "";
        setCatalogVariables(defaults);
      } else if (detail?.message) {
        setError(detail.message);
      }
    } catch (err) {
      if (seq === catalogSeqRef.current) setError(String(err));
    } finally {
      if (seq === catalogSeqRef.current) setLoadingCatalogItem(false);
    }
  }

  function handleSourceActionChange(nextActionId: string) {
    setConfirmSource(false);
    const act = resolvedProvider.actions.find((a) => a.id === nextActionId);
    if (!act) {
      patchForm({ sourceActionId: nextActionId });
      return;
    }
    patchForm({
      sourceActionId: nextActionId,
      sourceStatus: matchProviderStatusValue(act.default_status, resolvedProvider, form.sourceStatus),
      sourceDisposition: matchProviderDispositionValue(act.default_disposition, resolvedProvider, form.sourceDisposition),
    });
  }

  const tabSpec = getTableTabSpec(table);
  const selectedSourceAction = useMemo(
    () => resolvedProvider.actions.find((a) => a.id === form.sourceActionId),
    [resolvedProvider.actions, form.sourceActionId],
  );
  const needsSirConfirm = table === "sn_si_incident";
  const sourceConfirmCheck = useMemo(
    () =>
      form.closeSource
        ? requiresSourceCloseoutConfirmation(
            alert.source,
            selectedSourceAction,
            form.sourceStatus,
            form.sourceDisposition,
          )
        : { required: false, reason: "" },
    [form.closeSource, alert.source, selectedSourceAction, form.sourceStatus, form.sourceDisposition],
  );
  const needsSourceConfirm = sourceConfirmCheck.required;
  const missingCatalogVars = useMemo(
    () =>
      table === "sc_req_item" && catItemSysId && catalogDetail
        ? getMissingMandatoryCatalogVariables(catalogDetail.variables, catalogVariables)
        : [],
    [table, catItemSysId, catalogDetail, catalogVariables],
  );
  const closingNotePreview = useMemo(() => buildClosingNotePreview(form.aiDescription, table), [form.aiDescription, table]);
  const canSubmit =
    !submitting &&
    Boolean(form.shortDesc.trim()) &&
    (!needsSirConfirm || confirmSir) &&
    (!needsSourceConfirm || confirmSource) &&
    missingCatalogVars.length === 0;

  async function handleSubmit() {
    if (!canSubmit) return;
    setSubmitting(true);
    setError("");
    try {
      const req = buildEscalateAndClosePayload({
        alertId: alert.id,
        table,
        form,
        catItemSysId,
        catalogVariables,
        needsSirConfirm,
        needsSourceConfirm,
      });
      const res = await soclensApi.escalateToServiceNowAndCloseSource(req);
      if (!res || (!res.ok && !res.snow_ok)) {
        setError(res?.message || "ServiceNow escalation failed.");
        return;
      }
      setResult(res);
      onAppendNote?.(
        res.closing_note?.trim() ||
          `Escalated to ServiceNow ${res.snow_number} (${res.snow_table || table}).`,
      );
      onEscalated?.(
        res.source_closed
          ? `SNOW ${res.snow_number} created & ${resolvedProvider.display_name} closed.`
          : `ServiceNow ${res.snow_number} created.`,
      );
      await onQueueMutated?.();
    } catch (err) {
      setError(String(err));
    } finally {
      setSubmitting(false);
    }
  }

  function copyTicketNumber(val: string) {
    if (typeof navigator !== "undefined" && navigator.clipboard?.writeText) {
      void navigator.clipboard.writeText(val).catch(() => {});
    }
    setCopiedTicket(true);
    scheduleTimeout(() => setCopiedTicket(false), 1400);
  }

  const innerContent = (
    <>
      <div className="sl-scroll-thin min-h-0 flex-1 space-y-3 overflow-y-auto pr-1">
          <div role="tablist" aria-label="ServiceNow Record Type" className="grid grid-cols-2 gap-1.5 sm:grid-cols-4">
            {SERVICENOW_TABLE_TABS.map((tab) => {
              const active = table === tab.table;
              return (
                <button
                  key={tab.table}
                  type="button"
                  role="tab"
                  aria-selected={active}
                  onClick={() => handleSelectTable(tab.table)}
                  className={cn(
                    "flex flex-col items-start rounded-md border px-2.5 py-1.5 text-left transition-colors",
                    active
                      ? "border-ok/70 bg-ok-bg/40 text-bright"
                      : "border-border bg-deep/70 text-muted-foreground hover:bg-accent hover:text-bright",
                  )}
                >
                  <span className="text-xs font-semibold">{tab.label}</span>
                  <span className="font-mono text-[0.59375rem] opacity-80">{tab.table}</span>
                </button>
              );
            })}
          </div>

          <div className="flex flex-wrap items-center gap-2 rounded-md border border-border bg-deep/65 p-2">
            <div className="relative min-w-[180px] flex-1">
              <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-dim" />
              <Input
                aria-label="Search ServiceNow Records"
                className="h-7 pl-8 text-xs"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "Enter") {
                    e.preventDefault();
                    void runHydration(table, searchQuery, form.accountSysId);
                  }
                }}
                placeholder="Search SNOW accounts, contacts, products, groups, CIs..."
              />
            </div>
            <Button
              type="button"
              size="xs"
              variant="outline"
              disabled={hydrating}
              onClick={() => void runHydration(table, searchQuery, form.accountSysId)}
            >
              <RefreshCw className={hydrating ? "h-3 w-3 animate-spin" : "h-3 w-3"} />
              <span>{hydrating ? "Hydrating..." : "Refresh / Search SNOW"}</span>
            </Button>
            {hydrated && hydrated.ok && (
              <Badge variant="secondary" className="font-mono text-[0.59375rem]">
                {hydrated.accounts.length} acct · {hydrated.contacts.length} contact ·{" "}
                {hydrated.products.length} prod · {hydrated.catalog_items.length} cat
              </Badge>
            )}
          </div>

          {(hydrateError || (hydrated?.warnings?.length ?? 0) > 0) && (
            <div className="rounded-md border border-warn/50 bg-warn-bg/25 px-2.5 py-1.5 text-[0.6875rem] text-warn-bright">
              {hydrateError && <div>{hydrateError}</div>}
              {hydrated?.warnings?.map((w, idx) => <div key={idx}>{w}</div>)}
            </div>
          )}

          <ServiceNowHydratedFields
            table={table}
            hydrated={hydrated}
            hydrating={hydrating}
            hydratingContacts={hydratingContacts}
            form={form}
            catItemSysId={catItemSysId}
            catalogDetail={catalogDetail}
            loadingCatalogItem={loadingCatalogItem}
            catalogVariables={catalogVariables}
            onAccountChange={handleAccountChange}
            onCategoryChange={handleCategoryChange}
            onPatchForm={patchForm}
            onCatalogItemChange={(id) => void handleCatalogItemChange(id)}
            onCatalogVariableChange={(name, value) => setCatalogVariables((prev) => ({ ...prev, [name]: value }))}
          />

          <div className="space-y-2">
            <label className="block space-y-1">
              <span className="text-[0.6875rem] font-semibold text-muted-foreground">Short Description</span>
              <Input aria-label="ServiceNow Short Description" value={form.shortDesc} onChange={(e) => patchForm({ shortDesc: e.target.value })} placeholder="Concise ticket summary..." />
            </label>
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
              <label className="block space-y-1">
                <span className="text-[0.6875rem] font-semibold text-muted-foreground">Description</span>
                <Textarea aria-label="ServiceNow Description" rows={3} value={form.description} onChange={(e) => patchForm({ description: e.target.value })} placeholder="Evidence, impacted assets, and remediation details..." />
              </label>
              <label className="block space-y-1">
                <span className="text-[0.6875rem] font-semibold text-muted-foreground">Internal Work Notes (Optional)</span>
                <Textarea aria-label="ServiceNow Work Notes" rows={3} value={form.workNotes} onChange={(e) => patchForm({ workNotes: e.target.value })} placeholder="SOC-internal journal work notes..." />
              </label>
            </div>
          </div>

          <ServiceNowSourceCloseoutSection
            resolvedProvider={resolvedProvider}
            aiDescription={form.aiDescription}
            closeSource={form.closeSource}
            sourceActionId={form.sourceActionId}
            sourceStatus={form.sourceStatus}
            sourceDisposition={form.sourceDisposition}
            closingNotePreview={closingNotePreview}
            needsSirConfirm={needsSirConfirm}
            confirmSir={confirmSir}
            needsSourceConfirm={needsSourceConfirm}
            sourceConfirmReason={sourceConfirmCheck.reason}
            selectedSourceAction={selectedSourceAction}
            confirmSource={confirmSource}
            missingCatalogVars={missingCatalogVars}
            error={error}
            result={result}
            copiedTicket={copiedTicket}
            onAiDescriptionChange={(v) => patchForm({ aiDescription: v })}
            onCloseSourceChange={(checked) => { patchForm({ closeSource: checked }); setConfirmSource(false); }}
            onSourceActionChange={handleSourceActionChange}
            onSourceStatusChange={(v) => { patchForm({ sourceStatus: v }); setConfirmSource(false); }}
            onSourceDispositionChange={(v) => { patchForm({ sourceDisposition: v }); setConfirmSource(false); }}
            onConfirmSirChange={setConfirmSir}
            onConfirmSourceChange={setConfirmSource}
            onCopyTicketNumber={copyTicketNumber}
          />
        </div>

        <DialogFooter>
          <Button type="button" variant="ghost" size="sm" onClick={() => onOpenChange(false)}>
            {result ? "Done" : "Cancel"}
          </Button>
          <Button type="button" variant="ok" size="sm" disabled={!canSubmit} onClick={() => void handleSubmit()}>
            {submitting ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Ticket className="h-3.5 w-3.5" />}
            {submitting
              ? form.closeSource
                ? "Creating Ticket & Closing Alert..."
                : "Creating Ticket..."
              : form.closeSource
                ? `Create ${tabSpec.submitNoun} & Close ${resolvedProvider.display_name}`
                : `Create ${tabSpec.submitNoun}`}
          </Button>
        </DialogFooter>
    </>
  );

  if (embedded) return innerContent;

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="flex max-h-[90vh] max-w-3xl flex-col overflow-hidden p-4 sm:p-5">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <Ticket className="h-4 w-4 text-ok-bright" />
            <span>ServiceNow Escalation &amp; Source Closeout</span>
          </DialogTitle>
          <DialogDescription>
            Create a ServiceNow CSM Case, RITM, ITSM Incident, or SecOps SIR for {alert.external_id} with live instance hydration.
          </DialogDescription>
        </DialogHeader>
        {innerContent}
      </DialogContent>
    </Dialog>
  );
}
