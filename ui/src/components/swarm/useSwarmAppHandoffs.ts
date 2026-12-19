import { useCallback, useEffect, useMemo, useState, type Dispatch, type MutableRefObject, type SetStateAction } from "react";
import type { NavigationTarget } from "../../lib/navigation";
import { updateEphemeralUiState } from "../../lib/workspaceUiState";
import type {
  ActiveRunInfo,
  AlertQueueItem,
  BootstrapState,
  ChatMessage,
  SwarmCloseoutHandoff,
  SwarmMission,
  ViewId,
} from "../../types";

export interface UseSwarmAppHandoffsParams {
  bootstrap: BootstrapState | null;
  deepLinkAlertRef: MutableRefObject<boolean>;
  setSelectedAlert: Dispatch<SetStateAction<AlertQueueItem | null>>;
  setActiveQueueThreadId: Dispatch<SetStateAction<string>>;
  setActiveChannelId: Dispatch<SetStateAction<string>>;
  setActiveView: Dispatch<SetStateAction<ViewId>>;
  handleNavigate: (target: NavigationTarget) => void;
  setStatusBanner: (msg: string) => void;
  loadPendingKnowledge: () => Promise<void>;
  refreshFreeChat: (channelId: string) => Promise<void>;
  refreshQueueChat: (alertId: string, threadId: string) => Promise<void>;
}

export function useSwarmAppHandoffs({
  bootstrap,
  deepLinkAlertRef,
  setSelectedAlert,
  setActiveQueueThreadId,
  setActiveChannelId,
  setActiveView,
  handleNavigate,
  setStatusBanner,
  loadPendingKnowledge,
  refreshFreeChat,
  refreshQueueChat,
}: UseSwarmAppHandoffsParams) {
  const [requestedMissionId, setRequestedMissionId] = useState<string | null>(null);
  const [requestedMissionRevision, setRequestedMissionRevision] = useState(0);

  useEffect(() => {
    if (!bootstrap) setRequestedMissionId(null);
  }, [bootstrap]);

  const handleJumpToRun = useCallback(
    (run: ActiveRunInfo) => {
      if (run.scope_type === "swarm") {
        setRequestedMissionId(run.scope_id || run.run_id);
        setRequestedMissionRevision((v) => v + 1);
        setActiveView("swarm");
        return;
      }
      if (run.scope_type === "queue" && bootstrap) {
        const targetAlert = bootstrap.queue_items.find((q) => q.id === run.scope_id) ?? null;
        if (targetAlert) {
          deepLinkAlertRef.current = true;
          setSelectedAlert(targetAlert);
        }
        if (run.sub_id) setActiveQueueThreadId(run.sub_id);
        setActiveView("queue-chat");
        return;
      }
      if (run.scope_id) setActiveChannelId(run.scope_id);
      setActiveView("free-chat");
    },
    [bootstrap, deepLinkAlertRef, setActiveChannelId, setActiveQueueThreadId, setActiveView, setSelectedAlert],
  );

  const onSendToSigmaStudio = useCallback(
    (sigmaRules: string[]) => {
      updateEphemeralUiState({ sigmaYaml: sigmaRules.join("\n---\n") });
      handleNavigate({ view: "tools", toolsTab: "sigma" });
      setStatusBanner(`Loaded ${sigmaRules.length} Sigma rule(s) into Sigma Studio.`);
    },
    [handleNavigate, setStatusBanner],
  );

  const onPostedToChat = useCallback(
    (message: ChatMessage) => {
      if (message.scope_type === "queue") {
        void refreshQueueChat(message.scope_id, message.sub_id || "default");
      } else if (message.scope_id) {
        void refreshFreeChat(message.scope_id);
      }
      setStatusBanner("Posted Swarm summary to originating chat thread.");
    },
    [refreshFreeChat, refreshQueueChat, setStatusBanner],
  );

  const onLearningCommitted = useCallback(() => {
    void loadPendingKnowledge();
  }, [loadPendingKnowledge]);

  const onCloseoutReady = useCallback(
    (handoff: SwarmCloseoutHandoff, mission: SwarmMission) => {
      setStatusBanner(
        `Closeout note ready for ${mission.title} (${handoff.confirmed_entities.length} confirmed entities).`,
      );
    },
    [setStatusBanner],
  );

  const viewProps = useMemo(
    () => ({
      requestedMissionId,
      requestedMissionRevision,
      onSendToSigmaStudio,
      onPostedToChat,
      onLearningCommitted,
      onCloseoutReady,
    }),
    [
      requestedMissionId,
      requestedMissionRevision,
      onSendToSigmaStudio,
      onPostedToChat,
      onLearningCommitted,
      onCloseoutReady,
    ],
  );

  return { handleJumpToRun, viewProps };
}
