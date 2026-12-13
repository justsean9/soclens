import { useEffect, useState } from "react";
import { RefreshCw } from "lucide-react";
import { Badge } from "../ui/badge";
import { Button } from "../ui/button";
import { Checkbox } from "../ui/checkbox";
import { Input } from "../ui/input";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "../ui/select";
import { soclensApi } from "../../ipc/client";
import type { XMattersOnCallResult } from "../../types";
import type { XMattersRecipientItem } from "../../types/notifications";

export interface XMattersNotificationPaneProps {
  xmTarget: string;
  onChangeXmTarget: (val: string) => void;
  xmRecipients: XMattersRecipientItem[];
  createIncident: boolean;
  onChangeCreateIncident: (val: boolean) => void;
}

export function XMattersNotificationPane({
  xmTarget,
  onChangeXmTarget,
  xmRecipients,
  createIncident,
  onChangeCreateIncident,
}: XMattersNotificationPaneProps) {
  const [onCall, setOnCall] = useState<XMattersOnCallResult | null>(null);
  const [loadingOnCall, setLoadingOnCall] = useState(false);

  async function refreshOnCall(group?: string) {
    setLoadingOnCall(true);
    try {
      const res = await soclensApi.getXMattersOnCall(group?.trim() || undefined);
      setOnCall(res);
      if (res?.group && !xmTarget) onChangeXmTarget(res.group);
    } catch {
      /* best effort */
    } finally {
      setLoadingOnCall(false);
    }
  }

  useEffect(() => {
    void refreshOnCall(xmTarget);
  }, []);

  const responders = [...(onCall?.responders ?? [])].sort(
    (a, b) => a.escalation_order - b.escalation_order,
  );

  return (
    <div className="space-y-2.5" data-testid="xmatters-notification-pane">
      <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
        <label className="space-y-1 text-xs">
          <span className="font-medium text-muted-foreground">On-Call / Group Target</span>
          <div className="flex items-center gap-1.5">
            <Input
              aria-label="xMatters Target Group"
              value={xmTarget}
              onChange={(e) => onChangeXmTarget(e.target.value)}
              placeholder="soc-tier2-oncall"
            />
            <Button
              type="button"
              size="sm"
              variant="outline"
              disabled={loadingOnCall}
              onClick={() => void refreshOnCall(xmTarget)}
              title="Refresh active xMatters on-call roster"
            >
              <RefreshCw className={loadingOnCall ? "h-3.5 w-3.5 animate-spin" : "h-3.5 w-3.5"} />
            </Button>
          </div>
        </label>
        <label className="space-y-1 text-xs">
          <span className="font-medium text-muted-foreground">Hydrated Roster</span>
          <Select value={xmTarget || "__none__"} onValueChange={onChangeXmTarget}>
            <SelectTrigger aria-label="Hydrated xMatters Roster">
              <SelectValue placeholder="Select hydrated recipient" />
            </SelectTrigger>
            <SelectContent>
              {xmRecipients.length === 0 ? (
                <SelectItem value="soc-tier2-oncall">soc-tier2-oncall</SelectItem>
              ) : (
                xmRecipients.map((r) => (
                  <SelectItem key={r.id} value={r.target_name}>
                    {r.target_name} ({r.kind})
                  </SelectItem>
                ))
              )}
            </SelectContent>
          </Select>
        </label>
      </div>

      <div data-testid="xmatters-oncall-roster" className="rounded-md border border-border bg-deep/75 p-2.5 text-xs">
        <div className="mb-1 flex items-center justify-between">
          <span className="font-semibold text-bright">
            Active On-Call Roster{onCall?.group ? ` — ${onCall.group}` : ""}
          </span>
          <Badge variant={responders.length > 0 ? "cyan" : "secondary"} className="text-[0.625rem]">
            {loadingOnCall ? "Loading..." : `${responders.length} Responder(s)`}
          </Badge>
        </div>
        {responders.length === 0 ? (
          <div className="text-[0.6875rem] text-dim">
            {loadingOnCall ? "Querying xMatters on-call schedule..." : "No active on-call responders returned for this group."}
          </div>
        ) : (
          <ul className="space-y-1">
            {responders.map((r) => (
              <li
                key={`${r.target_name}-${r.escalation_order}`}
                className="flex items-center justify-between gap-2 rounded border border-border/60 bg-card/80 px-2 py-1 text-[0.6875rem]"
              >
                <span className="font-medium text-bright">
                  #{r.escalation_order} {r.name} <span className="font-mono text-dim">({r.target_name})</span>
                </span>
                <span className="text-muted-foreground">{r.shift}</span>
              </li>
            ))}
          </ul>
        )}
      </div>

      <label className="flex cursor-pointer items-center gap-2 rounded-md border border-border bg-deep px-2.5 py-1.5 text-xs">
        <Checkbox
          checked={createIncident}
          onChange={(e) => onChangeCreateIncident(e.target.checked)}
        />
        <span>Also create xMatters Incident</span>
      </label>
    </div>
  );
}
