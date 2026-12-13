import { useMemo, useState } from "react";
import { Send, Ticket } from "lucide-react";
import { SendNotificationModal } from "../../components/dispatch/SendNotificationModal";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import {
  getEnabledNotificationPlatforms,
  getEnabledTicketingSystems,
  resolveEnabledIntegrationSet,
} from "../../lib/integrationCapabilities";
import { cn } from "../../lib/utils";
import type { AlertQueueItem, ConnectorSettings, ProviderDescriptor } from "../../types";
import { TicketEscalateDialog } from "./TicketEscalateDialog";

export interface TrioEscalationBarProps {
  alert: AlertQueueItem;
  provider?: ProviderDescriptor;
  closeoutNote?: string;
  compact?: boolean;
  enabledIntegrations?: readonly string[];
  configuredSecrets?: readonly string[];
  settings?: ConnectorSettings;
  onAppendNote?: (line: string) => void;
  onEscalated?: (summary: string) => void;
  onQueueMutated?: () => void | Promise<void>;
}

export function TrioEscalationBar({
  alert,
  provider,
  closeoutNote,
  compact = false,
  enabledIntegrations,
  configuredSecrets,
  settings,
  onAppendNote,
  onEscalated,
  onQueueMutated,
}: TrioEscalationBarProps) {
  const [ticketOpen, setTicketOpen] = useState(false);
  const [notifyOpen, setNotifyOpen] = useState(false);
  const [lastOutcome, setLastOutcome] = useState("");

  const enabledSet = useMemo(
    () => resolveEnabledIntegrationSet(enabledIntegrations, settings),
    [enabledIntegrations, settings],
  );
  const enabledTicketing = useMemo(() => getEnabledTicketingSystems(enabledSet), [enabledSet]);
  const enabledNotifications = useMemo(
    () => getEnabledNotificationPlatforms(enabledSet),
    [enabledSet],
  );

  if (enabledTicketing.length === 0 && enabledNotifications.length === 0) {
    return null;
  }

  const ticketingLabel = enabledTicketing
    .map((id) => (id === "servicenow" ? "SNOW" : "SFDC"))
    .join(" · ");
  const notifyLabel = enabledNotifications
    .map((p) => (p === "teams" ? "Teams" : p === "slack" ? "Slack" : p === "xmatters" ? "xMatters" : "Webhook"))
    .join(" · ");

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
          <span className="text-[0.65625rem] font-bold uppercase tracking-wider text-dim">
            Response &amp; Escalation
          </span>
          <Badge variant="meta" className="font-mono text-[0.59375rem]">
            {[ticketingLabel, notifyLabel].filter(Boolean).join(" · ")}
          </Badge>
        </div>
        {lastOutcome && (
          <Badge variant="ok" className="max-w-full truncate text-[0.625rem]">
            {lastOutcome}
          </Badge>
        )}
      </div>

      <div className="flex flex-wrap items-center gap-1.5">
        {enabledTicketing.length > 0 && (
          <Button
            type="button"
            size="xs"
            variant="ok"
            onClick={() => setTicketOpen(true)}
            data-testid="queue-escalate-and-close"
            title={`Create ${ticketingLabel} ticket and close source alert`}
          >
            <Ticket className="h-3 w-3" />
            <span>Escalate &amp; Close</span>
          </Button>
        )}

        {enabledNotifications.length > 0 && (
          <Button
            type="button"
            size="xs"
            variant="outline"
            onClick={() => setNotifyOpen(true)}
            data-testid="queue-send-notification"
            title={`Send notification via ${notifyLabel}`}
          >
            <Send className="h-3 w-3 text-accent-bright" />
            <span>Send Notification</span>
          </Button>
        )}
      </div>

      {enabledTicketing.length > 0 && (
        <TicketEscalateDialog
          open={ticketOpen}
          alert={alert}
          provider={provider}
          closeoutNote={closeoutNote}
          enabledTicketingSystems={enabledTicketing}
          defaultCloseSource={true}
          onOpenChange={setTicketOpen}
          onAppendNote={onAppendNote}
          onEscalated={handleEscalated}
          onQueueMutated={onQueueMutated}
        />
      )}

      {enabledNotifications.length > 0 && (
        <SendNotificationModal
          open={notifyOpen}
          onOpenChange={setNotifyOpen}
          initialPlatform={enabledNotifications[0]}
          enabledIntegrations={enabledIntegrations}
          configuredSecrets={configuredSecrets}
          settings={settings}
          alert={alert}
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
      )}
    </div>
  );
}
