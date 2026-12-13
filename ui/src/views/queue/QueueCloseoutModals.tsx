import type { QueueSlaConfig } from "../../lib/queueSla";
import type {
  AlertQueueItem,
  ChatMessage,
  ConnectorSettings,
  ProviderDescriptor,
} from "../../types";
import { QueueCloseoutModal } from "./QueueCloseoutModal";
import { ShiftHandoffModal } from "./ShiftHandoffModal";

export interface QueueCloseoutModalsProps {
  closeModalOpen: boolean;
  onCloseModalOpenChange: (open: boolean) => void;
  closeTargets: AlertQueueItem[];
  providers: ProviderDescriptor[];
  messages: ChatMessage[];
  enabledIntegrations?: string[];
  configuredSecrets?: string[];
  settings: ConnectorSettings;
  onQueueMutated: () => void | Promise<void>;
  onBulkCloseout?: (args: {
    alertIds: string[];
    status: string;
    disposition: string;
    comment: string;
    useAiDrafts?: boolean;
  }) => Promise<unknown>;
  onCloseout: (
    alertId: string,
    status: string,
    disposition: string,
    comment: string,
  ) => Promise<void>;
  onClearChecked: () => void;
  onShowToast: (text: string, isError?: boolean) => void;
  shiftHandoffOpen: boolean;
  onShiftHandoffOpenChange: (open: boolean) => void;
  items: AlertQueueItem[];
  slaConfig: QueueSlaConfig;
  currentAnalystId: string;
  onSaveSlaConfig: (next: QueueSlaConfig) => void;
}

export function QueueCloseoutModals({
  closeModalOpen,
  onCloseModalOpenChange,
  closeTargets,
  providers,
  messages,
  enabledIntegrations,
  configuredSecrets,
  settings,
  onQueueMutated,
  onBulkCloseout,
  onCloseout,
  onClearChecked,
  onShowToast,
  shiftHandoffOpen,
  onShiftHandoffOpenChange,
  items,
  slaConfig,
  currentAnalystId,
  onSaveSlaConfig,
}: QueueCloseoutModalsProps) {
  return (
    <>
      <QueueCloseoutModal
        open={closeModalOpen}
        targets={closeTargets}
        providers={providers}
        messages={messages}
        enabledIntegrations={enabledIntegrations}
        configuredSecrets={configuredSecrets}
        settings={settings}
        onOpenChange={onCloseModalOpenChange}
        onQueueMutated={onQueueMutated}
        allowAiBulkDrafts={Boolean(onBulkCloseout)}
        onConfirmCloseout={async (alertIds, status, disposition, comment, useAiDrafts) => {
          let closedCount = alertIds.length;
          let failedCount = 0;
          if (alertIds.length > 1 && onBulkCloseout) {
            const res = await onBulkCloseout({ alertIds, status, disposition, comment, useAiDrafts });
            if (Array.isArray(res)) {
              failedCount = res.filter(
                (r) =>
                  r?.alert?.status === "error" ||
                  r?.alert?.status === "not_found" ||
                  r?.upstream_synced === false,
              ).length;
              closedCount = res.length - failedCount;
            }
          } else {
            closedCount = 0;
            for (const id of alertIds) {
              try {
                await onCloseout(id, status, disposition, comment);
                closedCount += 1;
              } catch {
                failedCount += 1;
              }
            }
          }
          onClearChecked();
          onShowToast(
            failedCount > 0
              ? `Closed ${closedCount} alert(s); ${failedCount} failed.`
              : `Closed ${closedCount} alert(s).`,
            failedCount > 0,
          );
        }}
      />
      <ShiftHandoffModal
        open={shiftHandoffOpen}
        onOpenChange={onShiftHandoffOpenChange}
        alerts={items}
        slaConfig={slaConfig}
        analystId={currentAnalystId}
        enabledIntegrations={enabledIntegrations}
        configuredSecrets={configuredSecrets}
        settings={settings}
        onSaveSlaConfig={onSaveSlaConfig}
      />
    </>
  );
}
