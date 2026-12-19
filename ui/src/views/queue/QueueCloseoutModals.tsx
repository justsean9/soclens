import { isAlertClosed, resolveProviderDescriptor } from "../../lib/alertProviders";
import { isInProgressStatus, isStatusClosed } from "../../lib/esWorkflow/workflow";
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
  onExecuteProviderAction?: (args: {
    alertId: string;
    actionId: string;
    status: string;
    disposition: string;
    comment: string;
    teachKnowledge?: boolean;
  }) => Promise<unknown>;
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
  onExecuteProviderAction,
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
                if (onExecuteProviderAction) {
                  const target = closeTargets.find((t) => t.id === id) ?? items.find((i) => i.id === id);
                  const prov = target ? resolveProviderDescriptor(target.source, providers) : null;
                  const closing = isStatusClosed(status, prov);
                  const wasClosed = target ? isAlertClosed(target, prov) : false;
                  const actionId = !closing && isInProgressStatus(status, prov)
                    ? wasClosed
                      ? "reopen_in_progress"
                      : "mark_in_progress"
                    : prov?.actions.find((a) => a.id === `close_es_status_${status.trim()}`)?.id ??
                      prov?.actions.find((a) => a.default_status === status)?.id ??
                      "closeout";
                  await onExecuteProviderAction({
                    alertId: id,
                    actionId,
                    status,
                    disposition,
                    comment,
                    teachKnowledge: false,
                  });
                } else {
                  await onCloseout(id, status, disposition, comment);
                }
                closedCount += 1;
              } catch {
                failedCount += 1;
              }
            }
          }
          onClearChecked();
          const primaryProv = closeTargets[0]
            ? resolveProviderDescriptor(closeTargets[0].source, providers)
            : null;
          const verb = isStatusClosed(status, primaryProv) ? "Closed" : "Updated";
          onShowToast(
            failedCount > 0
              ? `${verb} ${closedCount} alert(s); ${failedCount} failed.`
              : `${verb} ${closedCount} alert(s).`,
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
