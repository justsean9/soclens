import { useState } from "react";
import { BellRing, CheckCircle2, Cloud, Hash, Send, Ticket } from "lucide-react";
import {
  SendNotificationModal,
  type NotificationPlatformTab,
} from "../../components/dispatch/SendNotificationModal";
import { SalesforceCaseDialog } from "../../components/dispatch/SalesforceCaseDialog";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { cn } from "../../lib/utils";
import type { AlertQueueItem, ProviderDescriptor } from "../../types";
import { ServiceNowCaseRitmDialog } from "./ServiceNowCaseRitmDialog";
import { SlackEscalationDialog } from "./TrioSlackDialog";
import { XMattersPageDialog } from "./TrioSnowXmDialogs";

export interface TrioEscalationBarProps {
  alert: AlertQueueItem;
  provider?: ProviderDescriptor;
  closeoutNote?: string;
  compact?: boolean;
  onAppendNote?: (line: string) => void;
  onEscalated?: (summary: string) => void;
  onQueueMutated?: () => void | Promise<void>;
}

export function TrioEscalationBar({
  alert,
  provider,
  closeoutNote,
  compact = false,
  onAppendNote,
  onEscalated,
  onQueueMutated,
}: TrioEscalationBarProps) {
  const [snowOpen, setSnowOpen] = useState(false);
  const [snowCloseSource, setSnowCloseSource] = useState(true);
  const [xmOpen, setXmOpen] = useState(false);
  const [slackOpen, setSlackOpen] = useState(false);
  const [sfOpen, setSfOpen] = useState(false);
  const [notifyOpen, setNotifyOpen] = useState(false);
  const [notifyTab, setNotifyTab] = useState<NotificationPlatformTab>("teams");
  const [lastOutcome, setLastOutcome] = useState("");

  function handleEscalated(summary: string) {
    setLastOutcome(summary);
    onEscalated?.(summary);
  }

  return (
    <div
      data-testid="trio-escalation-bar"
      className={cn(
        "rounded-lg border border-border/45 bg-surface",
        compact ? "space-y-1.5 p-2" : "space-y-2 p-2.5",
      )}
    >
      <div className="flex flex-wrap items-center justify-between gap-1.5">
        <div className="flex items-center gap-1.5">
          <span className="text-[10.5px] font-bold uppercase tracking-wider text-dim">
            Response &amp; Escalation
          </span>
          <Badge variant="meta" className="font-mono text-[9.5px]">
            SNOW · SFDC · Teams · Slack · xMatters · Webhook
          </Badge>
        </div>
        {lastOutcome && (
          <Badge variant="ok" className="max-w-full truncate text-[10px]">
            {lastOutcome}
          </Badge>
        )}
      </div>

      <div className="flex flex-wrap items-center gap-1.5">
        <Button
          type="button"
          size="xs"
          variant="ok"
          onClick={() => {
            setSnowCloseSource(true);
            setSnowOpen(true);
          }}
          title="Create ServiceNow Case / RITM / Incident / SIR and close source alert with closing note"
        >
          <CheckCircle2 className="h-3 w-3" />
          <span>Escalate to SNOW &amp; Close</span>
        </Button>

        <Button
          type="button"
          size="xs"
          variant="outline"
          onClick={() => {
            setSnowCloseSource(false);
            setSnowOpen(true);
          }}
          title="Create ServiceNow CSM Case, RITM, ITSM Incident, or SecOps SIR record"
        >
          <Ticket className="h-3 w-3 text-ok-bright" />
          <span>Escalate to ServiceNow</span>
        </Button>

        <Button
          type="button"
          size="xs"
          variant="outline"
          onClick={() => setXmOpen(true)}
          title="Check active on-call roster and page responders via xMatters"
        >
          <BellRing className="h-3 w-3 text-cyan-bright" />
          <span>Page On-Call (xMatters)</span>
        </Button>

        <Button
          type="button"
          size="xs"
          variant="outline"
          onClick={() => setSlackOpen(true)}
          title="Post Block Kit alert to Slack or create an incident war room"
        >
          <Hash className="h-3 w-3 text-accent-bright" />
          <span>Slack Escalate / War Room</span>
        </Button>

        <Button
          type="button"
          size="xs"
          variant="outline"
          onClick={() => setSfOpen(true)}
          title="Create a Salesforce Service Cloud Case from this alert"
          data-testid="queue-create-salesforce-case"
        >
          <Cloud className="h-3 w-3 text-cyan-bright" />
          <span>Salesforce Case</span>
        </Button>

        <Button
          type="button"
          size="xs"
          variant="outline"
          onClick={() => {
            setNotifyTab("teams");
            setNotifyOpen(true);
          }}
          title="Send one-way notification to Microsoft Teams, Slack, xMatters, or Webhook"
          data-testid="queue-send-notification"
        >
          <Send className="h-3 w-3 text-accent-bright" />
          <span>Send Notification</span>
        </Button>
      </div>

      <ServiceNowCaseRitmDialog
        open={snowOpen}
        alert={alert}
        provider={provider}
        closeoutNote={closeoutNote}
        defaultCloseSource={snowCloseSource}
        onOpenChange={setSnowOpen}
        onAppendNote={onAppendNote}
        onEscalated={handleEscalated}
        onQueueMutated={onQueueMutated}
      />

      <XMattersPageDialog
        open={xmOpen}
        alert={alert}
        closeoutNote={closeoutNote}
        onOpenChange={setXmOpen}
        onAppendNote={onAppendNote}
        onEscalated={handleEscalated}
      />

      <SlackEscalationDialog
        open={slackOpen}
        alert={alert}
        closeoutNote={closeoutNote}
        onOpenChange={setSlackOpen}
        onAppendNote={onAppendNote}
        onEscalated={handleEscalated}
      />

      <SalesforceCaseDialog
        open={sfOpen}
        onOpenChange={setSfOpen}
        defaultSubject={`[${alert.severity.toUpperCase()}] ${alert.title}`}
        defaultDescription={
          closeoutNote?.trim() ||
          alert.summary ||
          `Source: ${alert.source}\nTenant: ${alert.tenant_id || "default"}`
        }
        defaultPriority={
          alert.severity.toLowerCase() === "critical"
            ? "Critical"
            : alert.severity.toLowerCase() === "high"
              ? "High"
              : "Medium"
        }
        onCreated={(msg) => {
          onAppendNote?.(`[Salesforce] ${msg}`);
          handleEscalated(msg);
        }}
      />

      <SendNotificationModal
        open={notifyOpen}
        onOpenChange={setNotifyOpen}
        initialPlatform={notifyTab}
        seed={{
          eventKey: alert.id,
          source: alert.source,
          tenant: alert.tenant_id || "default",
          severity: alert.severity,
          status: alert.status,
          verdict: alert.disposition || "under_investigation",
          title: alert.title,
          summary: closeoutNote?.trim() || alert.summary || alert.title,
          entities: alert.entities ?? [],
        }}
        onDispatched={(msg) => {
          onAppendNote?.(`[Notify] ${msg}`);
          handleEscalated(msg);
        }}
      />
    </div>
  );
}
