import { useEffect, useRef, useState } from "react";
import { CheckCircle2, Cloud, Loader2, RefreshCw } from "lucide-react";
import { Badge } from "../ui/badge";
import { Button } from "../ui/button";
import { Checkbox } from "../ui/checkbox";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "../ui/dialog";
import { Input } from "../ui/input";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "../ui/select";
import { Textarea } from "../ui/textarea";
import { ticketingApi } from "../../ipc/ticketingApi";
import type {
  SalesforceHydrationBundle,
  SalesforceInstanceSummary,
} from "../../types/ticketing";

export interface SalesforceCaseDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  defaultSubject?: string;
  defaultDescription?: string;
  defaultPriority?: string;
  onCreated?: (summary: string) => void;
}

export function SalesforceCaseDialog({
  open,
  onOpenChange,
  defaultSubject = "",
  defaultDescription = "",
  defaultPriority = "High",
  onCreated,
}: SalesforceCaseDialogProps) {
  const [instances, setInstances] = useState<SalesforceInstanceSummary[]>([]);
  const [instanceId, setInstanceId] = useState<string>("");
  const [hydration, setHydration] = useState<SalesforceHydrationBundle | null>(null);
  const [hydrating, setHydrating] = useState(false);

  const [subject, setSubject] = useState(defaultSubject);
  const [description, setDescription] = useState(defaultDescription);
  const [priority, setPriority] = useState(defaultPriority);
  const [caseType, setCaseType] = useState("Security Incident");
  const [origin, setOrigin] = useState("SOCLens");
  const [accountId, setAccountId] = useState("__none__");
  const [contactId, setContactId] = useState("__none__");
  const [ownerId, setOwnerId] = useState("__none__");
  const [confirmed, setConfirmed] = useState(false);

  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [createdMsg, setCreatedMsg] = useState<string | null>(null);
  const wasOpenRef = useRef(false);
  const hydrationSeqRef = useRef(0);
  const activeInstanceIdRef = useRef("");
  activeInstanceIdRef.current = instanceId;

  useEffect(() => {
    const justOpened = open && !wasOpenRef.current;
    wasOpenRef.current = open;
    if (!open) {
      hydrationSeqRef.current += 1;
      setHydrating(false);
      return;
    }
    if (!justOpened) return;
    const seq = ++hydrationSeqRef.current;
    setSubject(defaultSubject);
    setDescription(defaultDescription);
    setPriority(defaultPriority || "High");
    setAccountId("__none__");
    setContactId("__none__");
    setOwnerId("__none__");
    setConfirmed(false);
    setError(null);
    setCreatedMsg(null);
    setHydrating(true);

    void ticketingApi
      .listSalesforceInstances()
      .then((list) => {
        if (hydrationSeqRef.current !== seq) return null;
        const enabled = list.filter((i) => i.enabled);
        setInstances(enabled);
        const firstId = enabled[0]?.id ?? "";
        activeInstanceIdRef.current = firstId;
        setInstanceId(firstId);
        return ticketingApi.getSalesforceHydratedReferenceData(firstId || undefined);
      })
      .then((bundle) => {
        if (hydrationSeqRef.current === seq && bundle) setHydration(bundle);
      })
      .catch((err) => {
        if (hydrationSeqRef.current === seq) setError(String(err));
      })
      .finally(() => {
        if (hydrationSeqRef.current === seq) setHydrating(false);
      });
    return () => {
      hydrationSeqRef.current += 1;
    };
  }, [open, defaultSubject, defaultDescription, defaultPriority]);

  async function handleInstanceChange(nextId: string) {
    const seq = ++hydrationSeqRef.current;
    activeInstanceIdRef.current = nextId;
    setInstanceId(nextId);
    setAccountId("__none__");
    setContactId("__none__");
    setOwnerId("__none__");
    setHydrating(true);
    setError(null);
    try {
      const bundle = await ticketingApi.getSalesforceHydratedReferenceData(
        nextId === "primary" ? undefined : nextId || undefined,
      );
      if (hydrationSeqRef.current === seq && activeInstanceIdRef.current === nextId && bundle) {
        setHydration(bundle);
      }
    } catch (err) {
      if (hydrationSeqRef.current === seq && activeInstanceIdRef.current === nextId) {
        setError(String(err));
      }
    } finally {
      if (hydrationSeqRef.current === seq) setHydrating(false);
    }
  }

  async function handleRefreshHydration() {
    const seq = ++hydrationSeqRef.current;
    const targetId = instanceId;
    setHydrating(true);
    setError(null);
    try {
      const bundle = await ticketingApi.hydrateSalesforceReferenceData(targetId || undefined, 100);
      if (hydrationSeqRef.current === seq && activeInstanceIdRef.current === targetId) {
        setHydration(bundle);
      }
    } catch (err) {
      if (hydrationSeqRef.current === seq && activeInstanceIdRef.current === targetId) {
        setError(String(err));
      }
    } finally {
      if (hydrationSeqRef.current === seq) setHydrating(false);
    }
  }

  async function handleCreate() {
    if (!confirmed || !subject.trim()) return;
    setSubmitting(true);
    setError(null);
    setCreatedMsg(null);
    try {
      const created = await ticketingApi.createSalesforceCase({
        instanceId: instanceId || undefined,
        request: {
          subject: subject.trim(),
          description: description.trim(),
          priority,
          case_type: caseType,
          origin,
          account_id: accountId === "__none__" ? undefined : accountId,
          contact_id: contactId === "__none__" ? undefined : contactId,
          owner_id: ownerId === "__none__" ? undefined : ownerId,
        },
        confirmed: true,
      });
      const msg = `Created Salesforce Case ${created.id}`;
      setCreatedMsg(msg);
      onCreated?.(msg);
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
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="flex max-h-[90vh] max-w-2xl flex-col overflow-hidden" data-testid="salesforce-case-dialog">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2 text-sm">
            <Cloud className="h-4 w-4 text-cyan-bright" aria-hidden="true" />
            <span>Create Salesforce Service Cloud Case</span>
            <Badge variant="meta" className="font-mono text-[0.625rem]">
              Analyst-Confirmed
            </Badge>
          </DialogTitle>
          <DialogDescription className="text-xs">
            Open a client-facing or internal Salesforce Case using hydrated Accounts, Contacts,
            Users/Queues, and Picklists.
          </DialogDescription>
        </DialogHeader>

        <div className="min-h-0 flex-1 space-y-3 overflow-y-auto py-1 pr-1">
          <div className="flex flex-wrap items-end gap-2">
            <div className="min-w-[180px] flex-1 space-y-1 text-xs">
              <span className="block font-medium text-muted-foreground">Salesforce Instance</span>
              <Select value={instanceId || "primary"} onValueChange={(v) => void handleInstanceChange(v)}>
                <SelectTrigger aria-label="Salesforce Instance">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {instances.length === 0 ? (
                    <SelectItem value="primary">Primary Instance</SelectItem>
                  ) : (
                    instances.map((i) => (
                      <SelectItem key={i.id} value={i.id}>
                        {i.name || i.id}
                      </SelectItem>
                    ))
                  )}
                </SelectContent>
              </Select>
            </div>
            <Button
              type="button"
              size="xs"
              variant="outline"
              aria-label="Refresh Hydration"
              disabled={hydrating}
              onClick={() => void handleRefreshHydration()}
            >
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
                <SelectTrigger aria-label="Salesforce Account">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="__none__">Unassigned Account</SelectItem>
                  {(hydration?.accounts ?? []).map((a) => (
                    <SelectItem key={a.id} value={a.id}>
                      {a.name}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <div className="space-y-1 text-xs">
              <span className="block font-medium text-muted-foreground">Contact</span>
              <Select value={contactId} onValueChange={setContactId}>
                <SelectTrigger aria-label="Salesforce Contact">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="__none__">No Contact</SelectItem>
                  {filteredContacts.map((c) => (
                    <SelectItem key={c.id} value={c.id}>
                      {c.name} ({c.email})
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <div className="space-y-1 text-xs">
              <span className="block font-medium text-muted-foreground">Owner / Queue</span>
              <Select value={ownerId} onValueChange={setOwnerId}>
                <SelectTrigger aria-label="Salesforce Owner">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="__none__">Default Owner</SelectItem>
                  {(hydration?.users ?? []).map((u) => (
                    <SelectItem key={u.id} value={u.id}>
                      User: {u.name}
                    </SelectItem>
                  ))}
                  {(hydration?.queues ?? []).map((q) => (
                    <SelectItem key={q.id} value={q.id}>
                      Queue: {q.name}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
          </div>

          <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
            <div className="space-y-1 text-xs">
              <span className="block font-medium text-muted-foreground">Priority</span>
              <Select value={priority} onValueChange={setPriority}>
                <SelectTrigger aria-label="Case Priority">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {(hydration?.picklists.priority.length
                    ? hydration.picklists.priority
                    : [
                        { value: "Critical", label: "Critical" },
                        { value: "High", label: "High" },
                        { value: "Medium", label: "Medium" },
                        { value: "Low", label: "Low" },
                      ]
                  ).map((p) => (
                    <SelectItem key={p.value} value={p.value}>
                      {p.label}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <label className="space-y-1 text-xs">
              <span className="font-medium text-muted-foreground">Type</span>
              <Input value={caseType} onChange={(e) => setCaseType(e.target.value)} />
            </label>
            <label className="space-y-1 text-xs">
              <span className="font-medium text-muted-foreground">Origin</span>
              <Input value={origin} onChange={(e) => setOrigin(e.target.value)} />
            </label>
          </div>

          <label className="block space-y-1 text-xs">
            <span className="font-medium text-muted-foreground">Subject</span>
            <Input value={subject} onChange={(e) => setSubject(e.target.value)} />
          </label>

          <label className="block space-y-1 text-xs">
            <span className="font-medium text-muted-foreground">Description</span>
            <Textarea
              rows={4}
              value={description}
              onChange={(e) => setDescription(e.target.value)}
            />
          </label>

          <label className="flex items-start gap-2 rounded-md border border-border/60 bg-surface p-2.5 text-xs">
            <Checkbox
              checked={confirmed}
              onChange={(e) => setConfirmed(e.target.checked)}
              data-testid="confirm-create-salesforce-case"
            />
            <span>
              I have reviewed the Account, Contact, and Case details and confirm creating this
              Salesforce Case.
            </span>
          </label>

          {error && (
            <div role="alert" className="rounded-md border border-destructive/40 bg-destructive-bg/30 px-3 py-2 text-xs text-destructive-bright">
              {error}
            </div>
          )}
          {createdMsg && (
            <div role="status" className="flex items-center gap-2 rounded-md border border-ok/40 bg-ok-bg/30 px-3 py-2 text-xs text-ok-bright">
              <CheckCircle2 className="h-4 w-4 shrink-0" aria-hidden="true" />
              <span>{createdMsg}</span>
            </div>
          )}
        </div>

        <DialogFooter>
          <Button type="button" variant="outline" size="sm" onClick={() => onOpenChange(false)}>
            Close
          </Button>
          <Button
            type="button"
            size="sm"
            disabled={!confirmed || submitting || !subject.trim()}
            onClick={() => void handleCreate()}
            data-testid="submit-create-salesforce-case"
          >
            {submitting ? <Loader2 className="mr-1.5 h-3.5 w-3.5 animate-spin" /> : null}
            <span>Create Salesforce Case</span>
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
