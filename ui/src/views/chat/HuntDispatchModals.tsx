import { EvidenceExportModal } from "../../components/dispatch/EvidenceExportModal";
import { SalesforceCaseDialog } from "../../components/dispatch/SalesforceCaseDialog";
import { SendNotificationModal } from "../../components/dispatch/SendNotificationModal";
import type { Channel, ChatMessage, ConnectorSettings } from "../../types";

export interface HuntDispatchModalsProps {
  activeThread?: Channel;
  messages: ChatMessage[];
  currentAnalystId: string;
  killSwitchEngaged: boolean;
  enabledIntegrations?: readonly string[];
  configuredSecrets?: readonly string[];
  settings?: ConnectorSettings;
  notifyOpen: boolean;
  onNotifyOpenChange: (open: boolean) => void;
  sfOpen: boolean;
  onSfOpenChange: (open: boolean) => void;
  exportOpen: boolean;
  onExportOpenChange: (open: boolean) => void;
  onCompleted: () => void;
}

export function HuntDispatchModals({
  activeThread,
  messages,
  currentAnalystId,
  killSwitchEngaged,
  enabledIntegrations,
  configuredSecrets,
  settings,
  notifyOpen,
  onNotifyOpenChange,
  sfOpen,
  onSfOpenChange,
  exportOpen,
  onExportOpenChange,
  onCompleted,
}: HuntDispatchModalsProps) {
  const latestSummary =
    [...messages].reverse().find((m) => m.role === "assistant")?.content?.slice(0, 1500) ||
    activeThread?.topic ||
    "SOCLens AI Threat Hunt finding.";
  const title = activeThread?.name
    ? `Threat Hunt: ${activeThread.name}`
    : "AI Threat Hunt Finding";

  return (
    <>
      <SendNotificationModal
        open={notifyOpen}
        onOpenChange={onNotifyOpenChange}
        killSwitchEngaged={killSwitchEngaged}
        enabledIntegrations={enabledIntegrations}
        configuredSecrets={configuredSecrets}
        settings={settings}
        seed={{
          eventKey: activeThread?.id ?? "hunt",
          source: "ai_threat_hunt",
          tenant: "default",
          severity: "high",
          status: "investigating",
          verdict: "threat_hunt",
          title,
          summary: latestSummary,
          entities: [],
          analyst: currentAnalystId,
        }}
        onDispatched={() => onCompleted()}
      />

      <SalesforceCaseDialog
        open={sfOpen}
        onOpenChange={onSfOpenChange}
        defaultSubject={title}
        defaultDescription={latestSummary}
        onCreated={() => onCompleted()}
      />

      <EvidenceExportModal
        open={exportOpen}
        onOpenChange={onExportOpenChange}
        scopeType="channel"
        scopeId={activeThread?.id ?? "default"}
        fallbackTitle={title}
        fallbackSummary={latestSummary}
      />
    </>
  );
}
