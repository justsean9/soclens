import { type Dispatch, type MutableRefObject, type SetStateAction, useCallback } from "react";
import { soclensApi } from "../ipc/client";
import {
  resolveNavigationForRole,
  type NavigationTarget,
  type SettingsSectionId,
  type ToolsTabId,
} from "../lib/navigation";
import type {
  ActiveRunInfo,
  AIPolicyConfig,
  AlertQueueItem,
  AppPreferences,
  BootstrapState,
  Channel,
  ChatSendOptions,
  FocusedQueueContext,
  SwarmKickoffContext,
  ViewId,
} from "../types";

interface UseAppChatHandlersParams {
  bootstrap: BootstrapState | null;
  activeChannelId: string;
  selectedAlert: AlertQueueItem | null;
  activeQueueThreadId: string;
  focusedQueueContext: FocusedQueueContext | null;
  activeChannelRef: MutableRefObject<string>;
  selectedAlertIdRef: MutableRefObject<string>;
  pendingQueueThreadIdRef: MutableRefObject<string | null>;
  userNavigatedRef: MutableRefObject<boolean>;
  isAdminRef: MutableRefObject<boolean>;
  setBootstrap: Dispatch<SetStateAction<BootstrapState | null>>;
  setActiveView: Dispatch<SetStateAction<ViewId>>;
  setSettingsSection: Dispatch<SetStateAction<SettingsSectionId | undefined>>;
  setSettingsIntegrationId: Dispatch<SetStateAction<string | null>>;
  setToolsTab: Dispatch<SetStateAction<ToolsTabId | undefined>>;
  setOsintIndicator: Dispatch<SetStateAction<string | undefined>>;
  setNavRevision: Dispatch<SetStateAction<number>>;
  setVerticalNavOpen: Dispatch<SetStateAction<boolean>>;
  setActiveChannelId: Dispatch<SetStateAction<string>>;
  setSelectedAlert: Dispatch<SetStateAction<AlertQueueItem | null>>;
  setActiveQueueThreadId: Dispatch<SetStateAction<string>>;
  setStatusBanner: Dispatch<SetStateAction<string>>;
  setChatErrors: Dispatch<SetStateAction<Record<string, string>>>;
  setSyncRevision: Dispatch<SetStateAction<number>>;
  setSwarmKickoffContext?: Dispatch<SetStateAction<SwarmKickoffContext | null>>;
  applyBootstrap: (state: BootstrapState) => void;
  loadBootstrap: () => Promise<void>;
  refreshFreeChat: (channelId: string) => Promise<void>;
  refreshQueueChat: (alertId: string, threadId: string) => Promise<void>;
  refreshActiveRuns: () => Promise<void>;
  getHandleNewThread: () => () => Promise<Channel | null | undefined>;
}

export function useAppChatHandlers({
  bootstrap,
  activeChannelId,
  selectedAlert,
  activeQueueThreadId,
  focusedQueueContext,
  activeChannelRef,
  selectedAlertIdRef,
  pendingQueueThreadIdRef,
  userNavigatedRef,
  isAdminRef,
  setBootstrap,
  setActiveView,
  setSettingsSection,
  setSettingsIntegrationId,
  setToolsTab,
  setOsintIndicator,
  setNavRevision,
  setVerticalNavOpen,
  setActiveChannelId,
  setSelectedAlert,
  setActiveQueueThreadId,
  setStatusBanner,
  setChatErrors,
  setSyncRevision,
  setSwarmKickoffContext,
  applyBootstrap,
  loadBootstrap,
  refreshFreeChat,
  refreshQueueChat,
  refreshActiveRuns,
  getHandleNewThread,
}: UseAppChatHandlersParams) {
  const handleNavigate = useCallback(
    (target: NavigationTarget) => {
      userNavigatedRef.current = true;
      const resolved = resolveNavigationForRole(target, isAdminRef.current);
      if (resolved.view === "settings") {
        if (resolved.settingsSection !== undefined || resolved.integrationId !== undefined) {
          setSettingsSection(resolved.settingsSection);
          setSettingsIntegrationId(resolved.integrationId ?? null);
          setNavRevision((v) => v + 1);
        } else {
          setSettingsSection(undefined);
          setSettingsIntegrationId(null);
        }
      }
      if (resolved.view === "tools") {
        if (resolved.toolsTab !== undefined || resolved.osintIndicator !== undefined) {
          setToolsTab(resolved.toolsTab);
          if (resolved.osintIndicator !== undefined) setOsintIndicator(resolved.osintIndicator);
          setNavRevision((v) => v + 1);
        } else {
          setToolsTab(undefined);
        }
      }
      setActiveView(resolved.view);
      setVerticalNavOpen(false);
    },
    [
      isAdminRef,
      setActiveView,
      setNavRevision,
      setOsintIndicator,
      setSettingsIntegrationId,
      setSettingsSection,
      setToolsTab,
      setVerticalNavOpen,
      userNavigatedRef,
    ],
  );

  function handleReturnToQueue(ctx?: FocusedQueueContext | null) {
    const target = ctx ?? focusedQueueContext;
    if (target && bootstrap) {
      const alert = bootstrap.queue_items.find((q) => q.id === target.alertId) ?? null;
      if (alert) {
        pendingQueueThreadIdRef.current = target.threadId || null;
        setSelectedAlert(alert);
        setActiveQueueThreadId(target.threadId || "default");
      }
    }
    setActiveView("queue-chat");
    setVerticalNavOpen(false);
  }

  function handleSelectFreeChannel(id: string) {
    setActiveChannelId(id);
    if (id) {
      setBootstrap((prev) =>
        prev
          ? {
              ...prev,
              channels: prev.channels.map((c) =>
                c.id === id && (c.unread_count ?? 0) > 0 ? { ...c, unread_count: 0 } : c,
              ),
            }
          : prev,
      );
      void soclensApi.markChannelRead(id).catch(() => {});
    }
  }

  async function handleSaveDesktopPrefs(prefs: AppPreferences): Promise<boolean> {
    if (!bootstrap) return false;
    try {
      const next = await soclensApi.saveSettings({
        settings: bootstrap.settings,
        policy: bootstrap.policy,
        preferences: prefs,
        branding: bootstrap.branding,
      });
      applyBootstrap(next);
      return true;
    } catch (err) {
      setStatusBanner(`Failed to save preferences: ${String(err)}`);
      return false;
    }
  }

  async function handleUpdatePolicy(nextPolicy: AIPolicyConfig) {
    if (!bootstrap) return;
    try {
      const next = await soclensApi.saveSettings({
        settings: bootstrap.settings,
        policy: nextPolicy,
        preferences: bootstrap.preferences,
        branding: bootstrap.branding,
      });
      applyBootstrap(next);
    } catch (err) {
      setStatusBanner(`Failed to update AI policy: ${String(err)}`);
    }
  }

  async function handleToggleChatVisibility(
    key: "show_thinking" | "show_tools" | "show_matched_findings",
    val: boolean,
  ) {
    if (!bootstrap) return;
    await handleSaveDesktopPrefs({ ...bootstrap.preferences, [key]: val });
  }

  async function handleSendScopedMessage(
    scopeType: "channel" | "queue",
    scopeId: string,
    subId: string,
    prompt: string,
    opts?: ChatSendOptions,
  ) {
    if (!scopeId) return;
    if (scopeType === "channel") {
      const ch = bootstrap?.channels.find((c) => c.id === scopeId);
      if (
        tryInterceptSwarmSlash(prompt, {
          scopeType: "channel",
          scopeId,
          scopeLabel: ch?.name || "Hunt Channel",
          tenantId: bootstrap?.discovered_tenants?.[0]?.tenant_id ?? "acme-corp",
        })
      ) {
        return;
      }
    } else {
      const alert = bootstrap?.queue_items.find((q) => q.id === scopeId);
      if (
        tryInterceptSwarmSlash(prompt, {
          scopeType: "queue",
          scopeId,
          scopeLabel: alert?.title || alert?.external_id || scopeId,
          tenantId:
            alert?.tenant_id ||
            bootstrap?.discovered_tenants?.[0]?.tenant_id ||
            "acme-corp",
        })
      ) {
        return;
      }
    }
    const errKey = `${scopeType}:${scopeId}:${subId}`;
    setChatErrors((prev) => {
      if (!(errKey in prev)) return prev;
      const next = { ...prev };
      delete next[errKey];
      return next;
    });
    const tenantId =
      scopeType === "queue"
        ? bootstrap?.queue_items.find((q) => q.id === scopeId)?.tenant_id ?? ""
        : "";
    try {
      await soclensApi.sendChatMessage(
        scopeType,
        scopeId,
        subId,
        prompt,
        tenantId,
        opts?.personaPrompt ?? "",
        opts,
      );
      setSyncRevision((v) => v + 1);
      if (scopeType === "channel" && scopeId === activeChannelRef.current) {
        await refreshFreeChat(scopeId);
      }
      if (scopeType === "queue" && scopeId === selectedAlertIdRef.current) {
        await refreshQueueChat(scopeId, subId);
      }
      if (scopeType === "channel") {
        const ch = bootstrap?.channels.find((c) => c.id === scopeId);
        if (ch && !ch.title_locked && !ch.auto_named) {
          void loadBootstrap();
        }
      }
      void refreshActiveRuns();
    } catch (err) {
      const msg = String(err);
      setChatErrors((prev) => ({ ...prev, [errKey]: msg }));
      setStatusBanner(`Chat send failed: ${msg}`);
    }
  }

  function tryInterceptSwarmSlash(
    prompt: string,
    ctx: Omit<SwarmKickoffContext, "initialMessage">,
  ): boolean {
    const trimmed = prompt.trim();
    if (trimmed !== "/swarm" && !trimmed.startsWith("/swarm ")) {
      return false;
    }
    const initialMessage = trimmed === "/swarm" ? "" : trimmed.slice("/swarm ".length).trim();
    setSwarmKickoffContext?.({
      ...ctx,
      ...(initialMessage ? { initialMessage } : {}),
    });
    setActiveView("swarm");
    setVerticalNavOpen(false);
    return true;
  }

  async function handleSendFreeChat(prompt: string, opts?: ChatSendOptions) {
    const activeChannel = bootstrap?.channels.find((c) => c.id === activeChannelId);
    if (
      tryInterceptSwarmSlash(prompt, {
        scopeType: "channel",
        scopeId: activeChannelId || "ch_general_hunt",
        scopeLabel: activeChannel?.name || "Hunt Channel",
        tenantId: bootstrap?.discovered_tenants?.[0]?.tenant_id ?? "acme-corp",
      })
    ) {
      return;
    }
    let targetId = activeChannelId;
    if (!targetId) {
      const created = await getHandleNewThread()();
      if (!created?.id) return;
      targetId = created.id;
      setActiveChannelId(targetId);
    }
    await handleSendScopedMessage("channel", targetId, "default", prompt, opts);
  }

  async function handleSendQueueChat(prompt: string, opts?: ChatSendOptions) {
    if (!selectedAlert) return;
    if (
      tryInterceptSwarmSlash(prompt, {
        scopeType: "queue",
        scopeId: selectedAlert.id,
        scopeLabel: selectedAlert.title || selectedAlert.external_id,
        tenantId:
          selectedAlert.tenant_id ||
          bootstrap?.discovered_tenants?.[0]?.tenant_id ||
          "acme-corp",
      })
    ) {
      return;
    }
    await handleSendScopedMessage("queue", selectedAlert.id, activeQueueThreadId, prompt, opts);
  }

  async function handleStopRun(runId: string) {
    try {
      await soclensApi.stopAiRun(runId);
      setStatusBanner(`Stop signal sent for AI run ${runId.slice(0, 12)}.`);
    } catch (err) {
      setStatusBanner(`Failed to stop AI run ${runId.slice(0, 12)}: ${String(err)}`);
    } finally {
      await refreshActiveRuns();
      setSyncRevision((v) => v + 1);
      if (activeChannelId) void refreshFreeChat(activeChannelId);
      if (selectedAlert) void refreshQueueChat(selectedAlert.id, activeQueueThreadId);
    }
  }

  function handleJumpToRun(run: ActiveRunInfo) {
    if (run.scope_type === "queue" && bootstrap) {
      const targetAlert = bootstrap.queue_items.find((q) => q.id === run.scope_id) ?? null;
      if (targetAlert) setSelectedAlert(targetAlert);
      if (run.sub_id) setActiveQueueThreadId(run.sub_id);
      setActiveView("queue-chat");
      return;
    }
    if (run.scope_id) setActiveChannelId(run.scope_id);
    setActiveView("free-chat");
  }

  return {
    handleNavigate,
    handleReturnToQueue,
    handleSelectFreeChannel,
    handleSaveDesktopPrefs,
    handleUpdatePolicy,
    handleToggleChatVisibility,
    handleSendScopedMessage,
    handleSendFreeChat,
    handleSendQueueChat,
    handleStopRun,
    handleJumpToRun,
  };
}
