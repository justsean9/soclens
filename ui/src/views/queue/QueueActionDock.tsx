import { useEffect, useMemo, useState } from "react";
import { Check, MessageSquarePlus, Send, Sparkles, Ticket } from "lucide-react";
import { SendNotificationModal } from "../../components/dispatch/SendNotificationModal";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { isAlertClosed, resolveDispositionDisplayLabel, resolveStatusDisplayLabel } from "../../lib/alertProviders";
import {
  getEnabledNotificationPlatforms,
  getEnabledTicketingSystems,
  resolveEnabledIntegrationSet,
} from "../../lib/integrationCapabilities";
import type { AlertQueueItem, ConnectorSettings, ProviderDescriptor } from "../../types";
import type { CloseoutDialogMode } from "./QueueCloseoutDialog";
import { TicketEscalateDialog } from "./TicketEscalateDialog";

export interface QueueActionDockProps {
  alert: AlertQueueItem;
  provider: ProviderDescriptor;
  closeoutNote: string;
  onAppendNote: (line: string) => void;
  enabledIntegrations?: readonly string[];
  configuredSecrets?: readonly string[];
  settings?: ConnectorSettings;
  onOpenCloseoutDialog: (mode: CloseoutDialogMode) => void;
  onOpenAiChat: () => void;
  onQueueMutated?: () => void | Promise<void>;
  hasAddNote?: boolean;
}

export function QueueActionDock({
  alert,
  provider,
  closeoutNote,
  onAppendNote,
  enabledIntegrations,
  configuredSecrets,
  settings,
  onOpenCloseoutDialog,
  onOpenAiChat,
  onQueueMutated,
  hasAddNote = true,
}: QueueActionDockProps) {
  const [ticketOpen, setTicketOpen] = useState(false);
  const [notifyOpen, setNotifyOpen] = useState(false);
  const [lastOutcome, setLastOutcome] = useState("");

  useEffect(() => {
    setLastOutcome("");
  }, [alert.id]);

  const enabledSet = useMemo(
    () => resolveEnabledIntegrationSet(enabledIntegrations, settings),
    [enabledIntegrations, settings],
  );
  const enabledTicketing = useMemo(() => getEnabledTicketingSystems(enabledSet), [enabledSet]);
  const enabledNotifications = useMemo(
    () => getEnabledNotificationPlatforms(enabledSet),
    [enabledSet],
  );

  const isClosed = isAlertClosed(alert, provider);
  const statusDisplayLabel = resolveStatusDisplayLabel(alert, provider);
  const dispositionDisplayLabel = resolveDispositionDisplayLabel(alert, provider);
  const hasIntegrationActions = enabledTicketing.length > 0 || enabledNotifications.length > 0;
  const ticketingLabel = enabledTicketing
    .map((id) => (id === "servicenow" ? "SNOW" : "SFDC"))
    .join(" / ");

  return (
    <div
      data-testid="sticky-closeout-footer"
      className="shrink-0 border-t border-border-strong bg-card/95 px-3.5 py-2 shadow-[0_-6px_20px_rgba(0,0,0,0.16)] backdrop-blur-sm"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-1.5">
          <Button
            type="button"
            variant="ok"
            size="sm"
            onClick={() => onOpenCloseoutDialog("closeout")}
            data-testid="dock-close-out-btn"
            title={isClosed ? `Update closeout in ${provider.display_name}` : `Close out alert in ${provider.display_name}`}
          >
            <Check className="h-3.5 w-3.5" />
            <span>{isClosed ? "Update Closeout" : "Close Out"}</span>
          </Button>

          {hasAddNote && (
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() => onOpenCloseoutDialog("note")}
              data-testid="dock-add-note-btn"
              title={`Add note to ${provider.display_name} without changing status (e)`}
            >
              <MessageSquarePlus className="h-3.5 w-3.5 text-cyan-bright" />
              <span>Add Note</span>
            </Button>
          )}

          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={onOpenAiChat}
            data-testid="dock-ai-chat-btn"
            title="Open AI Chat for this alert"
          >
            <Sparkles className="h-3.5 w-3.5 text-cyan-bright" />
            <span>AI Chat</span>
          </Button>
        </div>

        {hasIntegrationActions && (
          <div
            data-testid="dock-action-spots"
            className="flex flex-wrap items-center gap-1.5 border-l border-border/60 pl-2"
          >
            {enabledTicketing.length > 0 && (
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={() => setTicketOpen(true)}
                data-testid="dock-escalate-close-btn"
                title={`Escalate to ${ticketingLabel} and close alert`}
              >
                <Ticket className="h-3.5 w-3.5 text-ok-bright" />
                <span>Escalate &amp; Close</span>
                <Badge variant="meta" className="ml-0.5 px-1 py-0 font-mono text-[0.5625rem]">
                  {ticketingLabel}
                </Badge>
              </Button>
            )}

            {enabledNotifications.length > 0 && (
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={() => setNotifyOpen(true)}
                data-testid="dock-send-notification-btn"
                title="Send notification to enabled channels"
              >
                <Send className="h-3.5 w-3.5 text-accent-bright" />
                <span>Send Notification</span>
              </Button>
            )}
          </div>
        )}
      </div>

      {(isClosed || lastOutcome) && (
        <div className="mt-1.5 flex flex-wrap items-center gap-1.5 text-[0.65625rem]">
          {isClosed && (
            <>
              <Badge variant="ok" className="text-[0.625rem]" data-testid="closed-status-badge">
                {statusDisplayLabel}
              </Badge>
              {alert.disposition && (
                <Badge variant="secondary" className="text-[0.625rem]" data-testid="closed-disposition-badge">
                  {dispositionDisplayLabel}
                </Badge>
              )}
            </>
          )}
          {lastOutcome && (
            <Badge variant="ok" className="max-w-full truncate text-[0.625rem]">
              {lastOutcome}
            </Badge>
          )}
        </div>
      )}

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
          onEscalated={(msg) => setLastOutcome(msg)}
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
            onAppendNote(`[Notify] ${msg}`);
            setLastOutcome(msg);
          }}
        />
      )}
    </div>
  );
}
