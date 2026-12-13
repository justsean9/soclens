import { useEffect, useState } from "react";
import { AlertTriangle, CheckCircle2, Loader2, Lock, MessageSquare, UserCheck } from "lucide-react";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Card } from "../../components/ui/card";
import { Checkbox } from "../../components/ui/checkbox";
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
import type {
  SalesforceCaseDetail,
  ServiceNowRecordDetailResult,
} from "../../types/ticketing";

export interface CaseDetailDrawerProps {
  provider: "servicenow" | "salesforce";
  snowTable: string;
  snowDetail: ServiceNowRecordDetailResult | null;
  sfInstanceId?: string;
  sfDetail: SalesforceCaseDetail | null;
  loading: boolean;
  onUpdated: () => Promise<void> | void;
  onStatus: (msg: string) => void;
}

export function CaseDetailDrawer({
  provider,
  snowTable,
  snowDetail,
  sfInstanceId,
  sfDetail,
  loading,
  onUpdated,
  onStatus,
}: CaseDetailDrawerProps) {
  const [statusInput, setStatusInput] = useState("");
  const [priorityInput, setPriorityInput] = useState("");
  const [commentBody, setCommentBody] = useState("");
  const [externalVisible, setExternalVisible] = useState(false);
  const [confirmExternal, setConfirmExternal] = useState(false);
  const [confirmMutation, setConfirmMutation] = useState(false);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  const activeRecordKey = `${provider}:${snowDetail?.record?.sys_id ?? ""}:${sfDetail?.case?.id ?? ""}`;
  useEffect(() => {
    setStatusInput("");
    setPriorityInput("");
    setCommentBody("");
    setExternalVisible(false);
    setConfirmExternal(false);
    setConfirmMutation(false);
    setErr(null);
  }, [activeRecordKey]);

  if (loading) {
    return (
      <Card className="flex h-64 items-center justify-center p-4 text-xs text-muted-foreground">
        <Loader2 className="mr-2 h-4 w-4 animate-spin" />
        <span>Loading record detail...</span>
      </Card>
    );
  }

  if (provider === "servicenow") {
    const rec = snowDetail?.record;
    if (!rec) {
      return (
        <Card className="flex h-64 items-center justify-center p-4 text-xs text-muted-foreground">
          Select a ServiceNow Case, RITM, Incident, or SIR to inspect &amp; update.
        </Card>
      );
    }

    async function handleSnowAssignToMe() {
      if (!rec) return;
      setBusy(true);
      setErr(null);
      try {
        const res = await ticketingApi.servicenowAssignToMe(rec.sys_id, snowTable);
        onStatus(res.message || `Assigned ${rec.number} to current analyst.`);
        await onUpdated();
      } catch (e) {
        setErr(String(e));
      } finally {
        setBusy(false);
      }
    }

    async function handleSnowUpdate() {
      if (!rec || !confirmMutation) return;
      if (externalVisible && commentBody.trim() && !confirmExternal) return;
      setBusy(true);
      setErr(null);
      try {
        const res = await ticketingApi.servicenowUpdateRecord({
          table: snowTable,
          sys_id: rec.sys_id,
          state: statusInput.trim() || undefined,
          work_notes: !externalVisible && commentBody.trim() ? commentBody.trim() : undefined,
          comments: externalVisible && commentBody.trim() ? commentBody.trim() : undefined,
          confirmed_snow: true,
          confirmed_customer_visible: externalVisible ? confirmExternal : false,
        });
        setCommentBody("");
        setConfirmExternal(false);
        setConfirmMutation(false);
        onStatus(res.message || `Updated ${rec.number}.`);
        await onUpdated();
      } catch (e) {
        setErr(String(e));
      } finally {
        setBusy(false);
      }
    }

    return (
      <Card className="space-y-3 p-4" data-testid="snow-record-detail">
        <div className="flex flex-wrap items-start justify-between gap-2 border-b border-border/50 pb-2.5">
          <div>
            <div className="flex items-center gap-2">
              <Badge variant="cyan" className="font-mono text-[0.625rem]">
                {rec.number}
              </Badge>
              <Badge variant="meta" className="text-[0.625rem]">
                {rec.state_label || rec.state}
              </Badge>
              <Badge variant="outline" className="text-[0.625rem]">
                P{rec.priority || "-"}
              </Badge>
            </div>
            <h4 className="mt-1 text-sm font-semibold text-bright">{rec.short_description}</h4>
            <p className="text-[0.6875rem] text-muted-foreground">
              Assigned: {rec.assigned_to || "Unassigned"} · Group: {rec.assignment_group || "-"} ·
              CI: {rec.cmdb_ci || "-"}
            </p>
          </div>
          <Button
            type="button"
            size="xs"
            variant="outline"
            disabled={busy}
            onClick={() => void handleSnowAssignToMe()}
            data-testid="snow-assign-to-me"
          >
            <UserCheck className="mr-1 h-3 w-3 text-ok-bright" />
            <span>Assign to Me</span>
          </Button>
        </div>

        <p className="whitespace-pre-wrap rounded bg-deep p-2.5 text-xs text-muted-foreground">
          {rec.description || "No description."}
        </p>

        <div className="space-y-1.5">
          <div className="text-[0.6875rem] font-semibold text-bright">
            Journal History ({snowDetail?.journal_entries.length ?? 0})
          </div>
          <div className="max-h-36 space-y-1.5 overflow-y-auto pr-1">
            {(snowDetail?.journal_entries ?? []).map((j) => {
              const isCustomer = j.element === "comments";
              return (
                <div
                  key={j.sys_id}
                  className="rounded border border-border/50 bg-surface p-2 text-[0.6875rem]"
                >
                  <div className="mb-0.5 flex items-center justify-between gap-2">
                    <Badge variant={isCustomer ? "warn" : "meta"} className="text-[0.59375rem]">
                      {isCustomer ? "Customer-Visible Comment" : "Internal Work Note"}
                    </Badge>
                    <span className="font-mono text-[0.625rem] text-dim">
                      {j.created_by} · {j.created_on}
                    </span>
                  </div>
                  <p className="whitespace-pre-wrap text-foreground">{j.value}</p>
                </div>
              );
            })}
          </div>
        </div>

        <div className="space-y-2 border-t border-border/50 pt-2.5">
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
            <Input
              value={statusInput}
              onChange={(e) => setStatusInput(e.target.value)}
              placeholder="New State code (e.g. 2 = In Progress, 6 = Resolved)"
              className="text-xs"
            />
            <label className="flex items-center gap-2 text-xs">
              <Checkbox
                checked={externalVisible}
                onChange={(e) => {
                  setExternalVisible(e.target.checked);
                  setConfirmExternal(false);
                }}
                data-testid="snow-external-comment-toggle"
              />
              <span>Post as Customer-Visible Comment (otherwise Internal Work Note)</span>
            </label>
          </div>
          <Textarea
            rows={3}
            value={commentBody}
            onChange={(e) => setCommentBody(e.target.value)}
            placeholder={externalVisible ? "Customer-visible comment..." : "Internal work note..."}
          />

          {externalVisible && commentBody.trim().length > 0 && (
            <label className="flex items-start gap-2 rounded border border-destructive/50 bg-destructive/10 p-2 text-xs text-destructive-bright">
              <Checkbox
                checked={confirmExternal}
                onChange={(e) => setConfirmExternal(e.target.checked)}
                data-testid="confirm-snow-external-comment"
              />
              <span>
                <AlertTriangle className="mr-1 inline h-3.5 w-3.5" />
                Confirm exposing this comment externally to the customer.
              </span>
            </label>
          )}

          <label className="flex items-center gap-2 text-xs">
            <Checkbox
              checked={confirmMutation}
              onChange={(e) => setConfirmMutation(e.target.checked)}
              data-testid="confirm-snow-update"
            />
            <span>Confirm ServiceNow record update</span>
          </label>

          {err && <div className="text-xs text-destructive">{err}</div>}

          <Button
            type="button"
            size="xs"
            disabled={
              busy ||
              !confirmMutation ||
              (externalVisible && commentBody.trim().length > 0 && !confirmExternal)
            }
            onClick={() => void handleSnowUpdate()}
            data-testid="submit-snow-update"
          >
            <CheckCircle2 className="mr-1 h-3 w-3" />
            <span>Save ServiceNow Update</span>
          </Button>
        </div>
      </Card>
    );
  }

  // Salesforce Case Detail
  const sfCase = sfDetail?.case;
  if (!sfCase) {
    return (
      <Card className="flex h-64 items-center justify-center p-4 text-xs text-muted-foreground">
        Select a Salesforce Service Cloud Case to inspect, assign, or comment.
      </Card>
    );
  }

  async function handleSfAssignToMe() {
    if (!sfCase) return;
    setBusy(true);
    setErr(null);
    try {
      const res = await ticketingApi.assignSalesforceCase({
        instanceId: sfInstanceId,
        caseId: sfCase.id,
        assignToMe: true,
        confirmed: true,
      });
      onStatus(`Assigned Case ${sfCase.case_number} to ${res.owner_id}.`);
      await onUpdated();
    } catch (e) {
      setErr(String(e));
    } finally {
      setBusy(false);
    }
  }

  async function handleSfUpdate() {
    if (!sfCase || !confirmMutation) return;
    setBusy(true);
    setErr(null);
    try {
      if (statusInput.trim() || priorityInput.trim()) {
        await ticketingApi.updateSalesforceCase({
          instanceId: sfInstanceId,
          caseId: sfCase.id,
          request: {
            status: statusInput.trim() || undefined,
            priority: priorityInput.trim() || undefined,
          },
          confirmed: true,
        });
      }
      if (commentBody.trim()) {
        if (externalVisible && !confirmExternal) {
          throw new Error("Confirm publishing comment externally before submitting.");
        }
        await ticketingApi.addSalesforceCaseComment({
          instanceId: sfInstanceId,
          request: {
            case_id: sfCase.id,
            comment_body: commentBody.trim(),
            is_published: externalVisible,
          },
          confirmed: true,
          publishedConfirmed: externalVisible ? confirmExternal : false,
        });
      }
      setCommentBody("");
      setConfirmExternal(false);
      setConfirmMutation(false);
      onStatus(`Updated Salesforce Case ${sfCase.case_number}.`);
      await onUpdated();
    } catch (e) {
      setErr(String(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Card className="space-y-3 p-4" data-testid="sf-case-detail">
      <div className="flex flex-wrap items-start justify-between gap-2 border-b border-border/50 pb-2.5">
        <div>
          <div className="flex items-center gap-2">
            <Badge variant="cyan" className="font-mono text-[0.625rem]">
              #{sfCase.case_number}
            </Badge>
            <Badge variant="meta" className="text-[0.625rem]">
              {sfCase.status}
            </Badge>
            <Badge variant="outline" className="text-[0.625rem]">
              {sfCase.priority}
            </Badge>
          </div>
          <h4 className="mt-1 text-sm font-semibold text-bright">{sfCase.subject}</h4>
          <p className="text-[0.6875rem] text-muted-foreground">
            Account: {sfCase.account_name || "-"} · Contact: {sfCase.contact_name || "-"} · Owner:{" "}
            {sfCase.owner_name || sfCase.owner_id}
          </p>
        </div>
        <Button
          type="button"
          size="xs"
          variant="outline"
          disabled={busy}
          onClick={() => void handleSfAssignToMe()}
          data-testid="sf-assign-to-me"
        >
          <UserCheck className="mr-1 h-3 w-3 text-ok-bright" />
          <span>Assign to Me</span>
        </Button>
      </div>

      <p className="whitespace-pre-wrap rounded bg-deep p-2.5 text-xs text-muted-foreground">
        {sfCase.description || "No description."}
      </p>

      <div className="space-y-1.5">
        <div className="flex items-center gap-1.5 text-[0.6875rem] font-semibold text-bright">
          <MessageSquare className="h-3.5 w-3.5" />
          <span>Case Comments ({sfDetail?.comments.length ?? 0})</span>
        </div>
        <div className="max-h-36 space-y-1.5 overflow-y-auto pr-1">
          {(sfDetail?.comments ?? []).map((c) => (
            <div
              key={c.id}
              className="rounded border border-border/50 bg-surface p-2 text-[0.6875rem]"
            >
              <div className="mb-0.5 flex items-center justify-between gap-2">
                <Badge variant={c.is_published ? "warn" : "meta"} className="text-[0.59375rem]">
                  {c.is_published ? "Published (External)" : "Internal Only"}
                </Badge>
                <span className="font-mono text-[0.625rem] text-dim">
                  {c.created_by_name} · {c.created_date}
                </span>
              </div>
              <p className="whitespace-pre-wrap text-foreground">{c.comment_body}</p>
            </div>
          ))}
        </div>
      </div>

      <div className="space-y-2 border-t border-border/50 pt-2.5">
        <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
          <Select value={statusInput || "__keep__"} onValueChange={(v) => setStatusInput(v === "__keep__" ? "" : v)}>
            <SelectTrigger aria-label="Update Case Status">
              <SelectValue placeholder="Keep Status" />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="__keep__">Keep Status ({sfCase.status})</SelectItem>
              <SelectItem value="New">New</SelectItem>
              <SelectItem value="Working">Working</SelectItem>
              <SelectItem value="Escalated">Escalated</SelectItem>
              <SelectItem value="Closed">Closed</SelectItem>
            </SelectContent>
          </Select>

          <Select value={priorityInput || "__keep__"} onValueChange={(v) => setPriorityInput(v === "__keep__" ? "" : v)}>
            <SelectTrigger aria-label="Update Case Priority">
              <SelectValue placeholder="Keep Priority" />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="__keep__">Keep Priority ({sfCase.priority})</SelectItem>
              <SelectItem value="Critical">Critical</SelectItem>
              <SelectItem value="High">High</SelectItem>
              <SelectItem value="Medium">Medium</SelectItem>
              <SelectItem value="Low">Low</SelectItem>
            </SelectContent>
          </Select>
        </div>

        <label className="flex items-center gap-2 text-xs">
          <Checkbox
            checked={externalVisible}
            onChange={(e) => {
              setExternalVisible(e.target.checked);
              setConfirmExternal(false);
            }}
            data-testid="sf-published-comment-toggle"
          />
          <span>
            <Lock className="mr-1 inline h-3 w-3" />
            Publish comment externally (<code>IsPublished = true</code>)
          </span>
        </label>

        <Textarea
          rows={3}
          value={commentBody}
          onChange={(e) => setCommentBody(e.target.value)}
          placeholder="Add CaseComment..."
        />

        {externalVisible && commentBody.trim().length > 0 && (
          <label className="flex items-start gap-2 rounded border border-destructive/50 bg-destructive/10 p-2 text-xs text-destructive-bright">
            <Checkbox
              checked={confirmExternal}
              onChange={(e) => setConfirmExternal(e.target.checked)}
              data-testid="confirm-sf-published-comment"
            />
            <span>Confirm publishing this comment to external customer contacts.</span>
          </label>
        )}

        <label className="flex items-center gap-2 text-xs">
          <Checkbox
            checked={confirmMutation}
            onChange={(e) => setConfirmMutation(e.target.checked)}
            data-testid="confirm-sf-update"
          />
          <span>Confirm Salesforce Case update</span>
        </label>

        {err && <div className="text-xs text-destructive">{err}</div>}

        <Button
          type="button"
          size="xs"
          disabled={
            busy ||
            !confirmMutation ||
            (externalVisible && commentBody.trim().length > 0 && !confirmExternal)
          }
          onClick={() => void handleSfUpdate()}
          data-testid="submit-sf-update"
        >
          <CheckCircle2 className="mr-1 h-3 w-3" />
          <span>Save Salesforce Case Update</span>
        </Button>
      </div>
    </Card>
  );
}
