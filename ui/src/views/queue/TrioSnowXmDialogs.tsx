import { useEffect, useState } from "react";
import { BellRing, Loader2, RefreshCw, ShieldAlert } from "lucide-react";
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
import type { XMattersOnCallResult, XMattersPageResult } from "../../types";
import {
  ServiceNowCaseRitmDialog,
  type ServiceNowCaseRitmDialogProps,
} from "./ServiceNowCaseRitmDialog";
import {
  buildDefaultEscalationSummary,
  TRIO_SELECT_CLS,
  type TrioDialogSharedProps,
} from "./trioShared";

export { buildDefaultEscalationSummary, TRIO_SELECT_CLS, type TrioDialogSharedProps };

export function ServiceNowEscalationDialog(props: ServiceNowCaseRitmDialogProps) {
  return <ServiceNowCaseRitmDialog {...props} />;
}

export function XMattersPageDialog({
  open,
  alert,
  closeoutNote,
  onOpenChange,
  onAppendNote,
  onEscalated,
}: TrioDialogSharedProps) {
  const [groupInput, setGroupInput] = useState("");
  const [onCall, setOnCall] = useState<XMattersOnCallResult | null>(null);
  const [loadingOnCall, setLoadingOnCall] = useState(false);
  const [summary, setSummary] = useState("");
  const [priority, setPriority] = useState("high");
  const [createIncident, setCreateIncident] = useState(true);
  const [confirmed, setConfirmed] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState("");
  const [result, setResult] = useState<XMattersPageResult | null>(null);

  async function fetchRoster(group?: string) {
    setLoadingOnCall(true);
    setError("");
    try {
      const res = await soclensApi.getXMattersOnCall(group?.trim() || undefined);
      setOnCall(res);
      if (res?.group && !group) setGroupInput(res.group);
      if (res && !res.ok && res.message) setError(res.message);
    } catch (err) {
      setError(String(err));
    } finally {
      setLoadingOnCall(false);
    }
  }

  useEffect(() => {
    if (!open) return;
    setGroupInput("");
    setOnCall(null);
    setSummary(buildDefaultEscalationSummary(alert, closeoutNote));
    setPriority(
      alert.severity.toLowerCase() === "critical"
        ? "high"
        : alert.severity.toLowerCase() === "low"
          ? "low"
          : "medium",
    );
    setCreateIncident(true);
    setConfirmed(false);
    setError("");
    setResult(null);
    void fetchRoster();
  }, [open, alert.id]);

  async function handlePage() {
    if (!confirmed || !summary.trim()) return;
    setSubmitting(true);
    setError("");
    try {
      const res = await soclensApi.pageOnCallXMatters({
        alertId: alert.id,
        targetGroup: groupInput.trim() || undefined,
        summary: summary.trim(),
        priority,
        createIncident,
        confirmed: true,
      });
      if (!res || !res.ok) {
        setError(res?.message || "xMatters page request failed.");
        return;
      }
      setResult(res);
      onEscalated?.(`Paged xMatters (${res.id}).`);
    } catch (err) {
      setError(String(err));
    } finally {
      setSubmitting(false);
    }
  }

  const responders = [...(onCall?.responders ?? [])].sort(
    (a, b) => a.escalation_order - b.escalation_order,
  );

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-lg">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <BellRing className="h-4 w-4 text-cyan-bright" />
            <span>Page On-Call (xMatters)</span>
          </DialogTitle>
          <DialogDescription>
            Verify live on-call responders before paging for {alert.external_id}.
          </DialogDescription>
        </DialogHeader>

        <div className="space-y-3">
          <div className="flex items-end gap-2">
            <label className="flex-1 space-y-1">
              <span className="text-[11px] font-semibold text-muted-foreground">On-Call Group</span>
              <Input
                aria-label="xMatters Target Group"
                value={groupInput}
                onChange={(e) => setGroupInput(e.target.value)}
                placeholder="Default configured on-call group..."
              />
            </label>
            <Button
              type="button"
              size="sm"
              variant="outline"
              disabled={loadingOnCall}
              onClick={() => void fetchRoster(groupInput)}
            >
              <RefreshCw className={loadingOnCall ? "h-3.5 w-3.5 animate-spin" : "h-3.5 w-3.5"} />
              Refresh On-Call
            </Button>
          </div>

          <div data-testid="xmatters-oncall-roster" className="rounded-md border border-border bg-deep/75 p-2.5 text-xs">
            <div className="mb-1.5 flex items-center justify-between">
              <span className="font-semibold text-bright">
                Active On-Call Roster{onCall?.group ? ` — ${onCall.group}` : ""}
              </span>
              <Badge variant={responders.length > 0 ? "cyan" : "secondary"} className="text-[10px]">
                {loadingOnCall ? "Loading..." : `${responders.length} Responder(s)`}
              </Badge>
            </div>
            {loadingOnCall ? (
              <div className="text-[11px] text-dim">Querying xMatters /api/xm/1/on-call...</div>
            ) : responders.length === 0 ? (
              <div className="text-[11px] text-dim">No active on-call responders returned for this group.</div>
            ) : (
              <ul className="space-y-1">
                {responders.map((r) => (
                  <li
                    key={`${r.target_name}-${r.escalation_order}`}
                    className="flex items-center justify-between gap-2 rounded border border-border/60 bg-card/80 px-2 py-1 text-[11px]"
                  >
                    <span className="font-medium text-bright">
                      #{r.escalation_order} {r.name}{" "}
                      <span className="font-mono text-dim">({r.target_name})</span>
                    </span>
                    <span className="text-muted-foreground">{r.shift}</span>
                  </li>
                ))}
              </ul>
            )}
          </div>

          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
            <label className="space-y-1">
              <span className="text-[11px] font-semibold text-muted-foreground">Priority</span>
              <select
                aria-label="xMatters Priority"
                value={priority}
                onChange={(e) => setPriority(e.target.value)}
                className={TRIO_SELECT_CLS}
              >
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
              </select>
            </label>
            <label className="mt-5 flex cursor-pointer items-center gap-2 rounded-md border border-border bg-deep px-2.5 py-1.5 text-xs">
              <input
                type="checkbox"
                checked={createIncident}
                onChange={(e) => setCreateIncident(e.target.checked)}
              />
              <span>Also create xMatters Incident</span>
            </label>
          </div>

          <label className="block space-y-1">
            <span className="text-[11px] font-semibold text-muted-foreground">Page Summary</span>
            <Textarea
              aria-label="xMatters Page Summary"
              rows={3}
              value={summary}
              onChange={(e) => setSummary(e.target.value)}
            />
          </label>

          <div className="rounded-md border border-warn/60 bg-warn-bg/35 p-2.5 text-[11.5px] text-warn-bright">
            <label className="flex cursor-pointer items-start gap-2">
              <input
                type="checkbox"
                checked={confirmed}
                onChange={(e) => setConfirmed(e.target.checked)}
                className="mt-0.5"
              />
              <span>
                <ShieldAlert className="mr-1 inline h-3.5 w-3.5" />
                I have reviewed the on-call roster and confirm paging responders via xMatters.
              </span>
            </label>
          </div>

          {error && (
            <div role="alert" className="rounded border border-destructive/60 bg-destructive-bg px-2.5 py-1.5 text-xs text-destructive-bright">
              {error}
            </div>
          )}

          {result && (
            <div role="status" className="space-y-1 rounded border border-ok/50 bg-ok-bg/40 p-2.5 text-xs text-ok-bright">
              <div className="flex items-center justify-between gap-2">
                <span className="font-semibold">
                  Paged: <code className="font-mono text-bright">{result.id}</code> ({result.status})
                </span>
                {onAppendNote && (
                  <Button
                    type="button"
                    size="xs"
                    variant="outline"
                    onClick={() =>
                      onAppendNote(
                        `Paged xMatters on-call (${result.id}): ${result.on_call_summary || result.message}`,
                      )
                    }
                  >
                    Append to Closeout Note
                  </Button>
                )}
              </div>
              <div className="text-[11px] text-foreground">{result.message}</div>
            </div>
          )}
        </div>

        <DialogFooter>
          <Button type="button" variant="ghost" size="sm" onClick={() => onOpenChange(false)}>
            Cancel
          </Button>
          <Button
            type="button"
            variant="cyan"
            size="sm"
            disabled={submitting || !confirmed || !summary.trim()}
            onClick={() => void handlePage()}
          >
            {submitting ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <BellRing className="h-3.5 w-3.5" />}
            {submitting ? "Paging..." : "Confirm & Page On-Call"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
