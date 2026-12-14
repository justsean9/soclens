import type { Dispatch, SetStateAction } from "react";
import type { useAppChannelActions } from "../hooks/useAppChannelActions";
import type { UseQueueActionsResult } from "../hooks/useQueueActions";
import { soclensApi } from "../ipc/client";
import type { NavigationTarget, SettingsSectionId, ToolsTabId } from "../lib/navigation";
import type {
  ActiveRunInfo,
  AIPolicyConfig,
  AlertQueueItem,
  AlertTriageThread,
  AppPreferences,
  BootstrapState,
  CallerRbacRoleInfo,
  ChatMessage,
  ChatSendOptions,
  ChatSkillDefinition,
  CustomThemeControls,
  FocusedQueueContext,
  LiveChatState,
  PendingTileTarget,
  Persona,
  SwarmKickoffContext,
  ToolDefinition,
  ViewId,
} from "../types";
import { FreeChatView } from "../views/FreeChatView";
import { KnowledgeView } from "../views/KnowledgeView";
import { QueueCloseoutView } from "../views/QueueCloseoutView";
import { SettingsView } from "../views/SettingsView";
import { SwarmView } from "../views/SwarmView";
import { ToolsView } from "../views/ToolsView";

interface AppMainViewsProps {
  activeView: ViewId;
  bootstrap: BootstrapState;
  isAdmin: boolean;
  callerRbac?: CallerRbacRoleInfo;
  swarmKickoffContext?: SwarmKickoffContext | null;
  onEscalateToSwarm?: (ctx: SwarmKickoffContext) => void;
  onRbacUpdated?: (next: CallerRbacRoleInfo) => void;
  availableTools: ToolDefinition[];
  activeChannelId: string;
  freeMessages: ChatMessage[];
  freeLiveStates: LiveChatState[];
  pendingKnowledgeCount: number;
  personas: Persona[];
  chatSkills: ChatSkillDefinition[];
  activeRuns: ActiveRunInfo[];
  syncRevision: number;
  toolConfigRevision: number;
  pendingTileTarget: PendingTileTarget | null;
  chatErrors: Record<string, string>;
  selectedAlert: AlertQueueItem | null;
  alertThreads: AlertTriageThread[];
  activeQueueThreadId: string;
  queueMessages: ChatMessage[];
  queueLiveStates: LiveChatState[];
  uiZoom: number;
  textScale: number;
  activeThemeId: string;
  themeControls: CustomThemeControls;
  settingsSection: SettingsSectionId | undefined;
  settingsIntegrationId: string | null;
  toolsTab: ToolsTabId | undefined;
  osintIndicator: string | undefined;
  navRevision: number;
  logsRunFilter: string | undefined;
  queueActions: UseQueueActionsResult;
  channelActions: ReturnType<typeof useAppChannelActions>;
  setPendingTileTarget: Dispatch<SetStateAction<PendingTileTarget | null>>;
  setFocusedQueueContext: Dispatch<SetStateAction<FocusedQueueContext | null>>;
  setSelectedAlert: Dispatch<SetStateAction<AlertQueueItem | null>>;
  setActiveQueueThreadId: Dispatch<SetStateAction<string>>;
  setActiveView: Dispatch<SetStateAction<ViewId>>;
  setLogsRunFilter: Dispatch<SetStateAction<string | undefined>>;
  setStatusBanner: Dispatch<SetStateAction<string>>;
  handleReturnToQueue: (ctx?: FocusedQueueContext | null) => void;
  handleSelectFreeChannel: (id: string) => void;
  handleSendFreeChat: (prompt: string, opts?: ChatSendOptions) => Promise<void>;
  handleSendQueueChat: (prompt: string, opts?: ChatSendOptions) => Promise<void>;
  handleSendScopedMessage: (
    scopeType: "channel" | "queue",
    scopeId: string,
    subId: string,
    prompt: string,
    opts?: ChatSendOptions,
  ) => Promise<void>;
  handleStopRun: (runId: string) => Promise<void>;
  handleToggleChatVisibility: (
    key: "show_thinking" | "show_tools" | "show_matched_findings",
    val: boolean,
  ) => Promise<void>;
  loadBootstrap: () => Promise<void>;
  applyBootstrap: (state: BootstrapState) => void;
  handleNavigate: (target: NavigationTarget) => void;
  handleSelectTheme: (id: string) => Promise<void>;
  handleChangeUiZoom: (z: number) => Promise<void>;
  handleChangeTextScale: (s: number) => Promise<void>;
  handleResetDisplayScale: () => Promise<void>;
  handleSaveDesktopPrefs: (prefs: AppPreferences) => Promise<boolean>;
  handleUpdatePolicy: (nextPolicy: AIPolicyConfig) => Promise<void>;
  refreshPersonas: () => Promise<void>;
}

export function AppMainViews(p: AppMainViewsProps) {
  return (
    <main data-testid="app-main" className="min-h-0 flex-1 overflow-hidden">
      {p.activeView === "free-chat" && (
        <FreeChatView
          channels={p.bootstrap.channels ?? []}
          chatGroups={p.bootstrap.chat_groups ?? []}
          currentAnalystId={p.bootstrap.identity?.analyst_id ?? ""}
          activeThreadId={p.activeChannelId}
          messages={p.freeMessages}
          liveStates={p.freeLiveStates}
          showThinking={p.bootstrap.preferences.show_thinking}
          showTools={p.bootstrap.preferences.show_tools}
          showMatchedFindings={p.bootstrap.preferences.show_matched_findings}
          killSwitchEngaged={p.bootstrap.policy.kill_switch_engaged}
          pendingKnowledgeCount={p.pendingKnowledgeCount}
          discoveredTenants={p.bootstrap.discovered_tenants}
          settings={p.bootstrap.settings}
          personas={p.personas}
          chatSkills={p.chatSkills}
          activeRuns={p.activeRuns}
          availableTools={p.availableTools}
          enabledIntegrations={p.bootstrap.enabled_integrations}
          configuredSecrets={p.bootstrap.configured_secrets}
          syncRevision={p.syncRevision}
          toolConfigRevision={p.toolConfigRevision}
          pendingTileTarget={p.pendingTileTarget}
          inlineError={p.chatErrors[`channel:${p.activeChannelId}:default`] ?? null}
          chatErrors={p.chatErrors}
          onConsumePendingTile={() => p.setPendingTileTarget(null)}
          onFocusedQueueContextChange={p.setFocusedQueueContext}
          onReturnToQueue={p.handleReturnToQueue}
          onSelectThread={p.handleSelectFreeChannel}
          onNewThread={(gid) => p.channelActions.handleNewThread(gid)}
          onDeleteThread={p.channelActions.handleDeleteThread}
          onClearThread={p.channelActions.handleClearThread}
          onDuplicateThread={p.channelActions.handleDuplicateThread}
          onPinThread={p.channelActions.handlePinThread}
          onSendMessage={(prompt, opts) => p.handleSendFreeChat(prompt, opts)}
          onSendScopedMessage={p.handleSendScopedMessage}
          onStopRun={(runId) => p.handleStopRun(runId)}
          onTyping={(active) => {
            if (p.activeChannelId) void soclensApi.updateTypingPresence("channel", p.activeChannelId, "default", active);
          }}
          onScopedTyping={(st, sid, sub, active) => {
            if (sid) void soclensApi.updateTypingPresence(st, sid, sub, active);
          }}
          onToggleVisibility={(k, v) => void p.handleToggleChatVisibility(k, v)}
          onBootstrapRefresh={p.loadBootstrap}
          onOpenView={(v) => p.handleNavigate({ view: v })}
          onEscalateToSwarm={p.onEscalateToSwarm}
          onInspectRunInLogs={(runId) => {
            p.setLogsRunFilter(runId);
            p.handleNavigate({ view: "settings", settingsSection: "forensic_logs" });
          }}
        />
      )}

      {p.activeView === "queue-chat" && (
        <QueueCloseoutView
          items={p.bootstrap.queue_items}
          availableTools={p.availableTools}
          enabledIntegrations={p.bootstrap.enabled_integrations}
          configuredSecrets={p.bootstrap.configured_secrets}
          selectedAlert={p.selectedAlert}
          threads={p.alertThreads}
          activeThreadId={p.activeQueueThreadId}
          messages={p.queueMessages}
          liveStates={p.queueLiveStates}
          showThinking={p.bootstrap.preferences.show_thinking}
          showTools={p.bootstrap.preferences.show_tools}
          showMatchedFindings={p.bootstrap.preferences.show_matched_findings}
          killSwitchEngaged={p.bootstrap.policy.kill_switch_engaged}
          settings={p.bootstrap.settings}
          personas={p.personas}
          chatSkills={p.chatSkills}
          activeRuns={p.activeRuns}
          toolConfigRevision={p.toolConfigRevision}
          inlineError={
            p.selectedAlert
              ? (p.chatErrors[`queue:${p.selectedAlert.id}:${p.activeQueueThreadId}`] ?? null)
              : null
          }
          onSelectAlert={p.setSelectedAlert}
          onCloseDrawer={() => p.setSelectedAlert(null)}
          onSelectThread={p.setActiveQueueThreadId}
          onCreateThread={() => void p.channelActions.handleCreateQueueThread()}
          onDeleteThread={p.channelActions.handleDeleteQueueThread}
          onSendMessage={(prompt, opts) => p.handleSendQueueChat(prompt, opts)}
          onSendAlertMessage={(alertId, threadId, prompt, opts) =>
            p.handleSendScopedMessage("queue", alertId, threadId || "default", prompt, opts)
          }
          onStopRun={(runId) => p.handleStopRun(runId)}
          onTyping={(active) => {
            if (p.selectedAlert) void soclensApi.updateTypingPresence("queue", p.selectedAlert.id, p.activeQueueThreadId, active);
          }}
          onToggleVisibility={(k, v) => void p.handleToggleChatVisibility(k, v)}
          onCloseout={async (alertId, status, disposition, comment) => {
            await soclensApi.closeoutAlert(alertId, status, disposition, comment);
            await p.loadBootstrap();
            p.setStatusBanner(`Alert ${alertId} updated (${status} / ${disposition}).`);
          }}
          onAssignToSelf={p.channelActions.handleAssignToSelf}
          onPivotToHunt={p.channelActions.handlePivotToHunt}
          onTeachFromAlert={p.channelActions.handleTeachFromAlert}
          onSynced={() => void p.loadBootstrap()}
          onStatus={p.setStatusBanner}
          onOpenInTileWorkspace={(alertId, threadId, title) => {
            p.setPendingTileTarget({ scopeType: "queue", scopeId: alertId, subId: threadId, title });
            p.setActiveView("free-chat");
          }}
          onOpenView={(v) => p.handleNavigate({ view: v })}
          onEscalateToSwarm={p.onEscalateToSwarm}
          onPivotToOsint={(ind) => p.handleNavigate({ view: "tools", toolsTab: "osint", osintIndicator: ind })}
          uiZoom={p.uiZoom}
          currentAnalystId={p.bootstrap.identity?.analyst_id ?? ""}
          providers={p.queueActions.providers}
          queueUiPrefs={p.queueActions.queueUiPrefs}
          onUpdateQueueUiPrefs={p.queueActions.updateQueueUiPrefs}
          triagingAlertIds={p.queueActions.triagingAlertIds}
          onRunAiTriage={p.queueActions.runAiTriage}
          onRefineCloseoutNote={p.queueActions.refineCloseoutNote}
          onExecuteProviderAction={p.queueActions.executeProviderAction}
          onBulkCloseout={p.queueActions.bulkCloseoutAlerts}
          onFindSimilarAlerts={p.queueActions.findSimilarAlerts}
          onRefreshProviders={p.queueActions.refreshProviders}
          onFetchAlertNotes={p.queueActions.fetchAlertNotes}
          onAddAlertNote={p.queueActions.addAlertNote}
        />
      )}

      {p.activeView === "settings" && (
        <SettingsView
          bootstrap={p.bootstrap}
          activeThemeId={p.activeThemeId}
          themeControls={{
            ...p.themeControls,
            onSaveOrg: p.isAdmin ? p.themeControls.onSaveOrg : undefined,
            onDeleteOrg: p.isAdmin ? p.themeControls.onDeleteOrg : undefined,
          }}
          preferences={p.bootstrap.preferences}
          policy={p.bootstrap.policy}
          branding={p.bootstrap.branding}
          settings={p.bootstrap.settings}
          isAdmin={p.isAdmin}
          personas={p.personas}
          providers={p.queueActions.providers}
          uiZoom={p.uiZoom}
          textScale={p.textScale}
          initialSection={p.settingsSection}
          initialIntegrationId={p.settingsIntegrationId}
          navigationRevision={p.navRevision}
          logsRunFilter={p.logsRunFilter}
          onClearLogsRunFilter={() => p.setLogsRunFilter(undefined)}
          onSelectTheme={(id) => void p.handleSelectTheme(id)}
          onChangeUiZoom={(z) => void p.handleChangeUiZoom(z)}
          onChangeTextScale={(s) => void p.handleChangeTextScale(s)}
          onResetDisplayScale={() => void p.handleResetDisplayScale()}
          onSaveDesktopPrefs={p.handleSaveDesktopPrefs}
          onSettingsUpdated={async () => { await p.loadBootstrap(); }}
          onBootstrapUpdated={p.applyBootstrap}
          onRefreshPersonas={p.refreshPersonas}
          onSaveCustomProvider={p.queueActions.saveCustomProvider}
          onDeleteCustomProvider={p.queueActions.deleteCustomProvider}
          onStatus={p.setStatusBanner}
        />
      )}

      {p.activeView === "tools" && (
        <ToolsView
          initialTab={p.toolsTab}
          initialIndicator={p.osintIndicator}
          navigationRevision={p.navRevision}
          queueItems={p.bootstrap.queue_items}
          onOpenAlert={(alertId) => {
            const found = p.bootstrap.queue_items.find((q) => q.id === alertId);
            if (found) p.setSelectedAlert(found);
            p.handleNavigate({ view: "queue-chat" });
          }}
          onPivotToHunt={(prompt) => void p.channelActions.handleUseInThreatHunt(prompt)}
          onStatus={p.setStatusBanner}
        />
      )}

      {p.activeView === "knowledge" && (
        <KnowledgeView
          policy={p.bootstrap.policy}
          discoveredTenants={p.bootstrap.discovered_tenants}
          isAdmin={p.isAdmin}
          timezone={p.bootstrap.preferences.timezone}
          onUpdatePolicy={p.handleUpdatePolicy}
          onRefreshBootstrap={async () => { await p.loadBootstrap(); }}
          onStatus={p.setStatusBanner}
          onOpenView={(v) => p.handleNavigate({ view: v })}
          onOpenAlert={(alertId) => {
            const found = p.bootstrap.queue_items.find((q) => q.id === alertId);
            if (found) p.setSelectedAlert(found);
            p.handleNavigate({ view: "queue-chat" });
          }}
          onPivotToOsint={(ind) => p.handleNavigate({ view: "tools", toolsTab: "osint", osintIndicator: ind })}
          onUseInThreatHunt={p.channelActions.handleUseInThreatHunt}
        />
      )}

      {p.activeView === "swarm" && (
        <SwarmView
          workspaceId={p.bootstrap.active_workspace?.id ?? "ws_default"}
          tenantId={p.bootstrap.discovered_tenants?.[0]?.tenant_id ?? "acme-corp"}
          analystId={p.bootstrap.identity?.analyst_id ?? "analyst"}
          callerRbac={
            p.callerRbac ?? {
              role: p.isAdmin ? "admin" : "analyst",
              analystId: p.bootstrap.identity?.analyst_id ?? "analyst",
              canLaunchSwarm: p.isAdmin,
              canManageStandingCron: p.isAdmin,
              canManageAdminPolicy: p.isAdmin,
            }
          }
          killSwitchEngaged={p.bootstrap.policy.kill_switch_engaged}
          enabledIntegrations={p.bootstrap.enabled_integrations ?? []}
          kickoffContext={p.swarmKickoffContext}
          onRbacUpdated={p.onRbacUpdated}
          onStatus={p.setStatusBanner}
        />
      )}
    </main>
  );
}
