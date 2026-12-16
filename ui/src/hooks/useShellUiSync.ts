import { useEffect, useRef, type RefObject } from "react";
import {
  loadWorkspaceUiState,
  saveWorkspaceUiStatePatch,
  subscribeWorkspaceUiState,
} from "../lib/workspaceUiState";
import type { AlertQueueItem, ViewId } from "../types";
import type { SettingsSectionId } from "../lib/navigation";

interface UseShellUiSyncArgs {
  activeView: ViewId;
  activeChannelId: string;
  activeQueueThreadId: string;
  selectedAlertId: string | null;
  hasViewQueryParam: boolean;
  userNavigatedRef: RefObject<boolean>;
  bootstrapAppliedRef: RefObject<boolean>;
  queueItems: AlertQueueItem[] | undefined;
  setActiveView: (v: ViewId) => void;
  setActiveChannelId: (id: string) => void;
  setActiveQueueThreadId: (id: string) => void;
  setSelectedAlert: (alert: AlertQueueItem | null) => void;
}

export function useShellUiSync({
  activeView,
  activeChannelId,
  activeQueueThreadId,
  selectedAlertId,
  hasViewQueryParam,
  userNavigatedRef,
  bootstrapAppliedRef,
  queueItems,
  setActiveView,
  setActiveChannelId,
  setActiveQueueThreadId,
  setSelectedAlert,
}: UseShellUiSyncArgs) {
  const mountedRef = useRef(false);
  const queueItemsRef = useRef(queueItems);
  queueItemsRef.current = queueItems;

  useEffect(() => {
    if (!mountedRef.current) {
      mountedRef.current = true;
      return;
    }
    saveWorkspaceUiStatePatch("shell", { activeView });
  }, [activeView]);

  useEffect(() => {
    if (activeChannelId) saveWorkspaceUiStatePatch("shell", { activeChannelId });
  }, [activeChannelId]);

  useEffect(() => {
    if (activeQueueThreadId) saveWorkspaceUiStatePatch("shell", { activeQueueThreadId });
  }, [activeQueueThreadId]);

  useEffect(() => {
    if (bootstrapAppliedRef.current) {
      saveWorkspaceUiStatePatch("shell", { selectedAlertId });
    }
  }, [selectedAlertId, bootstrapAppliedRef]);

  useEffect(() => {
    return subscribeWorkspaceUiState((next) => {
      if (!hasViewQueryParam && !userNavigatedRef.current) {
        setActiveView(next.shell.activeView);
      }
      if (next.shell.activeChannelId) {
        setActiveChannelId(next.shell.activeChannelId);
      }
      if (next.shell.activeQueueThreadId) {
        setActiveQueueThreadId(next.shell.activeQueueThreadId);
      }
      if (next.shell.selectedAlertId && queueItemsRef.current) {
        const found = queueItemsRef.current.find((q) => q.id === next.shell.selectedAlertId) ?? null;
        if (found) setSelectedAlert(found);
      }
    });
  }, [hasViewQueryParam, userNavigatedRef, setActiveView, setActiveChannelId, setActiveQueueThreadId, setSelectedAlert]);
}

export function getInitialShellUiState() {
  return loadWorkspaceUiState().shell;
}

const VALID_INITIAL_VIEWS: readonly ViewId[] = [
  "free-chat",
  "queue-chat",
  "swarm",
  "settings",
  "logs",
  "knowledge",
  "tools",
];

export function resolveInitialView(): {
  activeView: ViewId;
  settingsSection?: SettingsSectionId;
  hasQueryParam: boolean;
} {
  if (typeof window !== "undefined") {
    const v = new URLSearchParams(window.location.search).get("view");
    if (v && (VALID_INITIAL_VIEWS as readonly string[]).includes(v)) {
      if (v === "logs") {
        return { activeView: "settings", settingsSection: "forensic_logs", hasQueryParam: true };
      }
      return { activeView: v as ViewId, hasQueryParam: true };
    }
  }
  const storedView = getInitialShellUiState().activeView;
  if (storedView === "logs") {
    return { activeView: "settings", settingsSection: "forensic_logs", hasQueryParam: false };
  }
  return { activeView: storedView, hasQueryParam: false };
}

export function useE2eCaptureDataset(): void {
  useEffect(() => {
    if (typeof window === "undefined") return;
    const params = new URLSearchParams(window.location.search);
    const e2eParam = params.get("e2e");
    const isE2e =
      e2eParam === "1" ||
      e2eParam === "true" ||
      Boolean((window as unknown as { __SOCLENS_E2E_CAPTURE__?: boolean }).__SOCLENS_E2E_CAPTURE__);
    if (isE2e) document.documentElement.dataset.e2eCapture = "true";
    return () => {
      if (isE2e) delete document.documentElement.dataset.e2eCapture;
    };
  }, []);
}
