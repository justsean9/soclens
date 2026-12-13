import { ChatDragGhost } from "../../components/chat/ChatDragGhost";
import { ChatGroupModal } from "../../components/chat/ChatGroupModal";
import { ChatShareModal } from "../../components/chat/ChatShareModal";
import { ChatToolPickerModal } from "../../components/chat/ChatToolPickerModal";
import { paneKey } from "../../components/chat/tileLayout";
import type { useChatPointerDrag } from "../../hooks/useChatPointerDrag";
import { soclensApi } from "../../ipc/client";
import type {
  Channel,
  ChatGroup,
  ChatMessage,
  ChatToolConfig,
  ConnectorSettings,
  ToolDefinition,
} from "../../types";
import { HuntDispatchModals } from "./HuntDispatchModals";

export interface ToolPickerTarget {
  scopeType: "channel" | "queue";
  scopeId: string;
  subId: string;
  title: string;
  config?: ChatToolConfig;
}

export interface FreeChatModalsProps {
  toolPickerTarget: ToolPickerTarget | null;
  onCloseToolPicker: () => void;
  effectiveTools: ToolDefinition[];
  onToolConfigSaved: (key: string, saved: ChatToolConfig) => void;
  shareModalChannel: Channel | null;
  onCloseShareModal: () => void;
  currentAnalystId: string;
  groupModalOpen: boolean;
  onGroupModalOpenChange: (open: boolean) => void;
  localGroups: ChatGroup[];
  setLocalGroups: (groups: ChatGroup[]) => void;
  groupModalChannel: Channel | null;
  activeDrag: ReturnType<typeof useChatPointerDrag>["activeDrag"];
  activeThread?: Channel;
  messages: ChatMessage[];
  killSwitchEngaged: boolean;
  enabledIntegrations?: string[];
  configuredSecrets?: string[];
  settings: ConnectorSettings;
  huntNotifyOpen: boolean;
  onHuntNotifyOpenChange: (open: boolean) => void;
  huntSfOpen: boolean;
  onHuntSfOpenChange: (open: boolean) => void;
  huntExportOpen: boolean;
  onHuntExportOpenChange: (open: boolean) => void;
  onBootstrapRefresh?: () => void | Promise<void>;
}

export function FreeChatModals({
  toolPickerTarget,
  onCloseToolPicker,
  effectiveTools,
  onToolConfigSaved,
  shareModalChannel,
  onCloseShareModal,
  currentAnalystId,
  groupModalOpen,
  onGroupModalOpenChange,
  localGroups,
  setLocalGroups,
  groupModalChannel,
  activeDrag,
  activeThread,
  messages,
  killSwitchEngaged,
  enabledIntegrations,
  configuredSecrets,
  settings,
  huntNotifyOpen,
  onHuntNotifyOpenChange,
  huntSfOpen,
  onHuntSfOpenChange,
  huntExportOpen,
  onHuntExportOpenChange,
  onBootstrapRefresh,
}: FreeChatModalsProps) {
  return (
    <>
      <ChatToolPickerModal
        open={Boolean(toolPickerTarget)}
        onOpenChange={(o) => {
          if (!o) onCloseToolPicker();
        }}
        scopeType={toolPickerTarget?.scopeType ?? "channel"}
        scopeId={toolPickerTarget?.scopeId ?? ""}
        subId={toolPickerTarget?.subId ?? "default"}
        chatTitle={toolPickerTarget?.title ?? ""}
        initialConfig={toolPickerTarget?.config}
        catalog={effectiveTools}
        onSaved={(saved) => {
          if (!toolPickerTarget) return;
          const k = paneKey(
            toolPickerTarget.scopeType,
            toolPickerTarget.scopeId,
            toolPickerTarget.subId,
          );
          onToolConfigSaved(k, saved);
          void onBootstrapRefresh?.();
        }}
      />

      <ChatShareModal
        open={Boolean(shareModalChannel)}
        onOpenChange={(o) => {
          if (!o) onCloseShareModal();
        }}
        channel={shareModalChannel}
        currentAnalystId={currentAnalystId}
        onUpdated={() => void onBootstrapRefresh?.()}
      />

      <ChatGroupModal
        open={groupModalOpen}
        onOpenChange={onGroupModalOpenChange}
        groups={localGroups}
        targetChannel={groupModalChannel}
        onChanged={async () => {
          try {
            const list = await soclensApi.listChatGroups();
            if (Array.isArray(list)) setLocalGroups(list);
          } catch {
            // ignore
          }
          await onBootstrapRefresh?.();
        }}
      />

      <ChatDragGhost activeDrag={activeDrag} />

      <HuntDispatchModals
        activeThread={activeThread}
        messages={messages}
        currentAnalystId={currentAnalystId}
        killSwitchEngaged={killSwitchEngaged}
        enabledIntegrations={enabledIntegrations}
        configuredSecrets={configuredSecrets}
        settings={settings}
        notifyOpen={huntNotifyOpen}
        onNotifyOpenChange={onHuntNotifyOpenChange}
        sfOpen={huntSfOpen}
        onSfOpenChange={onHuntSfOpenChange}
        exportOpen={huntExportOpen}
        onExportOpenChange={onHuntExportOpenChange}
        onCompleted={() => void onBootstrapRefresh?.()}
      />
    </>
  );
}
