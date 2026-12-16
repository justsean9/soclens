import { useEffect, useMemo, useState } from "react";
import { Cloud, Ticket } from "lucide-react";
import { Badge } from "../../components/ui/badge";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "../../components/ui/dialog";
import type { TicketingIntegrationId } from "../../lib/integrationCapabilities";
import { cn } from "../../lib/utils";
import type { AlertQueueItem, ProviderDescriptor } from "../../types";
import { SalesforceEscalatePane } from "./SalesforceEscalatePane";
import { ServiceNowCaseRitmDialog } from "./ServiceNowCaseRitmDialog";

export interface TicketEscalateDialogProps {
  open: boolean;
  alert: AlertQueueItem;
  provider?: ProviderDescriptor;
  closeoutNote?: string;
  enabledTicketingSystems: TicketingIntegrationId[];
  defaultPlatform?: TicketingIntegrationId;
  defaultCloseSource?: boolean;
  onOpenChange: (open: boolean) => void;
  onAppendNote?: (line: string) => void;
  onEscalated?: (summary: string) => void;
  onQueueMutated?: () => void | Promise<void>;
}

const TICKETING_LABELS: Record<TicketingIntegrationId, string> = {
  servicenow: "ServiceNow",
  salesforce: "Salesforce",
};

export function TicketEscalateDialog({
  open,
  alert,
  provider,
  closeoutNote,
  enabledTicketingSystems,
  defaultPlatform,
  defaultCloseSource = true,
  onOpenChange,
  onAppendNote,
  onEscalated,
  onQueueMutated,
}: TicketEscalateDialogProps) {
  const systems = useMemo<TicketingIntegrationId[]>(
    () => (enabledTicketingSystems.length > 0 ? enabledTicketingSystems : []),
    [enabledTicketingSystems],
  );
  const initialPlatform: TicketingIntegrationId =
    defaultPlatform && systems.includes(defaultPlatform)
      ? defaultPlatform
      : (systems[0] ?? "servicenow");

  const [platform, setPlatform] = useState<TicketingIntegrationId>(initialPlatform);

  useEffect(() => {
    if (open) setPlatform(initialPlatform);
  }, [open, initialPlatform]);

  if (systems.length === 0) return null;

  // When ServiceNow is selected (or the only enabled ticketing system), use the full
  // ServiceNowCaseRitmDialog, optionally passing a header slot or wrapping cleanly.
  if (systems.length === 1 && systems[0] === "servicenow") {
    return (
      <ServiceNowCaseRitmDialog
        open={open}
        alert={alert}
        provider={provider}
        closeoutNote={closeoutNote}
        defaultCloseSource={defaultCloseSource}
        onOpenChange={onOpenChange}
        onAppendNote={onAppendNote}
        onEscalated={onEscalated}
        onQueueMutated={onQueueMutated}
      />
    );
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="flex max-h-[90vh] max-w-3xl flex-col overflow-hidden p-4 sm:p-5" data-testid="ticket-escalate-dialog">
        <DialogHeader>
          <div className="flex flex-wrap items-center justify-between gap-2 pr-6">
            <DialogTitle className="flex items-center gap-2">
              {platform === "salesforce" ? (
                <Cloud className="h-4 w-4 text-cyan-bright" />
              ) : (
                <Ticket className="h-4 w-4 text-ok-bright" />
              )}
              <span>Escalate Ticket &amp; Source Closeout</span>
            </DialogTitle>
            {systems.length > 1 ? (
              <div role="tablist" aria-label="Ticketing System" className="flex items-center gap-1 rounded-md border border-border bg-deep p-0.5">
                {systems.map((sys) => (
                  <button
                    key={sys}
                    type="button"
                    role="tab"
                    aria-selected={platform === sys}
                    onClick={() => setPlatform(sys)}
                    className={cn(
                      "rounded px-2.5 py-1 text-xs font-semibold transition-colors",
                      platform === sys
                        ? "bg-primary text-primary-foreground shadow-sm"
                        : "text-muted-foreground hover:text-bright",
                    )}
                  >
                    {TICKETING_LABELS[sys]}
                  </button>
                ))}
              </div>
            ) : (
              <Badge variant="meta" className="font-mono text-[0.625rem]">
                {TICKETING_LABELS[platform]}
              </Badge>
            )}
          </div>
          <DialogDescription>
            Create a {TICKETING_LABELS[platform]} ticket for {alert.external_id} and optionally close the source alert.
          </DialogDescription>
        </DialogHeader>

        {platform === "salesforce" ? (
          <SalesforceEscalatePane
            open={open}
            alert={alert}
            provider={provider}
            closeoutNote={closeoutNote}
            defaultCloseSource={defaultCloseSource}
            onCloseDialog={() => onOpenChange(false)}
            onAppendNote={onAppendNote}
            onEscalated={onEscalated}
            onQueueMutated={onQueueMutated}
          />
        ) : (
          <ServiceNowCaseRitmDialog
            open={open}
            embedded
            alert={alert}
            provider={provider}
            closeoutNote={closeoutNote}
            defaultCloseSource={defaultCloseSource}
            onOpenChange={onOpenChange}
            onAppendNote={onAppendNote}
            onEscalated={onEscalated}
            onQueueMutated={onQueueMutated}
          />
        )}
      </DialogContent>
    </Dialog>
  );
}
