import * as tauriCore from "@tauri-apps/api/core";
import type { Channel as TauriChannel } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import type { WorkspaceUiState } from "../lib/workspaceUiState";
import { createSwarmApi } from "./swarmApi";
import type {
  ActiveRunInfo,
  AdminControlledSettingItem,
  AIPolicyConfig,
  AiModelsCatalog,
  AlertQueueItem,
  AlertTriageThread,
  AppPreferences,
  AuthStatusPayload,
  BootstrapState,
  Channel,
  ChatGroup,
  ChatMessage,
  ChatSendOptions,
  ChatSkillDefinition,
  ChatStreamEvent,
  ChatToolConfig,
  CloseoutActionResult,
  CommitLearningProposalsResult,
  CompleteOnboardingPayload,
  ConnectorHealthCard,
  ConnectorSettings,
  CustomProviderConfig,
  DatabaseConnectionTestResult,
  DiscoveredTenant,
  EntityMapRebuildReport,
  EntityMappingSuggestion,
  EntityNeighborhood,
  ForensicAuditLog,
  GrafanaConnectionTestReport,
  GrafanaDatasourceOption,
  GrafanaInstanceInput,
  GrafanaInstanceSecretInput,
  GrafanaInstanceSummary,
  IpcError,
  IntegrationUsersResponse,
  IpcErrorCode,
  KnowledgeConsolidationReport,
  LearningProposalCard,
  LiveChatState,
  OnboardingConnectionTestResult,
  OsintFeedCatalogResponse,
  OsintLookupBundle,
  Persona,
  PostgresOnboardingProbe,
  ProposedLearningItem,
  ProviderDescriptor,
  ProviderFieldMapping,
  QueueUiPrefs,
  RoleElevationPolicySummary,
  RoleElevationStatusPayload,
  ServiceNowCatalogItemDetailResult,
  ServiceNowEscalateAndCloseRequest,
  ServiceNowEscalateAndCloseResult,
  ServiceNowEscalationRequest,
  ServiceNowEscalationResult,
  ServiceNowHydrateOptionsResult,
  ServiceNowHydrateRequest,
  ShareScope,
  SigmaConversionOutput,
  SigmaConversionProfile,
  SigmaLibraryEntry,
  SlackChannelListResult,
  SlackEscalateRequest,
  SlackEscalateResult,
  SnowEscalateAndCloseInput,
  SocEntity,
  SocEntityEdge,
  SocLearningEntry,
  SplunkEsUser,
  SplunkTelemetryCatalogResponse,
  StaticContextEntry,
  StaticContextImportReport,
  StructuredSettingsPayload,
  SyncConnectorsReport,
  TenantKnowledgeSummary,
  TestOnboardingAiPayload,
  TestOnboardingIntegrationPayload,
  ToolDefinition,
  UiBranding,
  UpdateAuthPreferencesPayload,
  UpsertProviderFieldMappingInput,
  XMattersOnCallResult,
  XMattersPageRequest,
  XMattersPageResult,
} from "../types";
import type {
  OfflineDecodeMode,
  OfflineDecodeResult,
  RfCapabilitiesReport,
  RfCtiModule,
  RfCtiQueryResult,
} from "../views/threat/threatTypes";

const VALID_IPC_ERROR_CODES = new Set<IpcErrorCode>([
  "validation",
  "permission_denied",
  "not_found",
  "conflict",
  "upstream",
  "internal",
]);

export class IpcClientError extends Error {
  readonly code: IpcErrorCode;

  constructor(code: IpcErrorCode, message: string) {
    super(message);
    this.name = "IpcClientError";
    this.code = code;
  }

  override toString(): string {
    return this.message;
  }
}

export function parseIpcError(err: unknown): IpcError {
  if (err instanceof IpcClientError) {
    return { code: err.code, message: err.message };
  }
  if (err && typeof err === "object" && "code" in err && "message" in err) {
    const rawCode = String((err as { code: unknown }).code);
    const code: IpcErrorCode = VALID_IPC_ERROR_CODES.has(rawCode as IpcErrorCode)
      ? (rawCode as IpcErrorCode)
      : "internal";
    return { code, message: String((err as { message: unknown }).message) };
  }
  if (typeof err === "string") {
    const trimmed = err.trim();
    if (trimmed.startsWith("{") && trimmed.endsWith("}")) {
      try {
        const parsed = JSON.parse(trimmed) as { code?: unknown; message?: unknown };
        if (typeof parsed.code === "string" && typeof parsed.message === "string") {
          const code: IpcErrorCode = VALID_IPC_ERROR_CODES.has(parsed.code as IpcErrorCode)
            ? (parsed.code as IpcErrorCode)
            : "internal";
          return { code, message: parsed.message };
        }
      } catch {
        /* fall through to plain string */
      }
    }
    return { code: "internal", message: err };
  }
  if (err instanceof Error) {
    return { code: "internal", message: err.message };
  }
  return { code: "internal", message: String(err) };
}

export function formatIpcError(err: unknown): string {
  return parseIpcError(err).message;
}

export function createIpcChannel<T>(handler: (evt: T) => void): TauriChannel<T> | undefined {
  try {
    if (typeof window !== "undefined" && "__TAURI_INTERNALS__" in window) {
      const Ctor = tauriCore.Channel;
      if (typeof Ctor === "function") {
        return new Ctor<T>(handler);
      }
    }
  } catch {
    return undefined;
  }
  return undefined;
}

export function isLiveTauriRuntime(): boolean {
  return (
    typeof window !== "undefined" &&
    "__TAURI_INTERNALS__" in window &&
    !("__SOCLENS_DEV_PREVIEW__" in window)
  );
}

export async function ipcInvoke<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
  try {
    return await tauriCore.invoke<T>(cmd, args);
  } catch (err) {
    const parsed = parseIpcError(err);
    throw new IpcClientError(parsed.code, parsed.message);
  }
}

export async function ipcListen<T>(
  eventName: string,
  handler: (payload: T) => void,
): Promise<UnlistenFn> {
  if (typeof window !== "undefined" && !("__TAURI_INTERNALS__" in window)) {
    return () => {};
  }
  return listen<T>(eventName, (evt) => handler(evt.payload));
}

export const soclensApi = {
  getBootstrapState: () => ipcInvoke<BootstrapState>("get_bootstrap_state"),
  createChannel: (
    name: string,
    kind: string,
    topic: string,
    isShared: boolean,
    shareScope?: ShareScope,
    sharedWith?: string[],
    groupId?: string | null,
  ) => {
    const payload: Record<string, unknown> = { name, kind, topic, isShared };
    if (shareScope !== undefined) payload.shareScope = shareScope;
    if (sharedWith !== undefined) payload.sharedWith = sharedWith;
    if (groupId !== undefined) payload.groupId = groupId;
    return ipcInvoke<Channel>("create_channel", payload);
  },
  getChatMessages: (scopeType: string, scopeId: string, subId: string) =>
    ipcInvoke<ChatMessage[]>("get_chat_messages", { scopeType, scopeId, subId }),
  getLiveChatStates: (scopeType: string, scopeId: string, subId: string) =>
    ipcInvoke<LiveChatState[]>("get_live_chat_states", { scopeType, scopeId, subId }),
  sendChatMessage: (
    scopeType: string,
    scopeId: string,
    subId: string,
    prompt: string,
    tenantId: string,
    personaPrompt: string,
    options?: ChatSendOptions,
    onEvent?: TauriChannel<ChatStreamEvent>,
  ) => {
    const payload: Record<string, unknown> = {
      scopeType,
      scopeId,
      subId,
      prompt,
      tenantId,
      personaPrompt: options?.personaPrompt ?? personaPrompt,
      providerOverride: options?.providerOverride,
      modelOverride: options?.modelOverride,
      reasoningEffort: options?.reasoningEffort,
      enableTools: options?.enableTools,
    };
    if (options?.toolConfig !== undefined) {
      payload.toolConfig = options.toolConfig;
    }
    if (onEvent !== undefined) {
      payload.onEvent = onEvent;
    }
    return ipcInvoke<ChatMessage>("send_chat_message", payload);
  },
  updateChannelSharing: (channelId: string, shareScope: ShareScope, sharedWith: string[]) =>
    ipcInvoke<Channel>("update_channel_sharing", { channelId, shareScope, sharedWith }),
  listKnownAnalysts: () => ipcInvoke<string[]>("list_known_analysts"),
  listChatGroups: () => ipcInvoke<ChatGroup[]>("list_chat_groups"),
  createChatGroup: (name: string, color?: string, isShared?: boolean) => {
    const payload: Record<string, unknown> = { name };
    if (color !== undefined) payload.color = color;
    if (isShared !== undefined) payload.isShared = isShared;
    return ipcInvoke<ChatGroup>("create_chat_group", payload);
  },
  updateChatGroup: (
    groupId: string,
    updates: { name?: string; color?: string; isCollapsed?: boolean; sortOrder?: number },
  ) => {
    const payload: Record<string, unknown> = { groupId };
    if (updates.name !== undefined) payload.name = updates.name;
    if (updates.color !== undefined) payload.color = updates.color;
    if (updates.isCollapsed !== undefined) payload.isCollapsed = updates.isCollapsed;
    if (updates.sortOrder !== undefined) payload.sortOrder = updates.sortOrder;
    return ipcInvoke<ChatGroup>("update_chat_group", payload);
  },
  deleteChatGroup: (groupId: string) => ipcInvoke<void>("delete_chat_group", { groupId }),
  assignChannelGroup: (channelId: string, groupId: string | null) =>
    ipcInvoke<Channel>("assign_channel_group", { channelId, groupId }),
  renameChannel: (channelId: string, name: string) =>
    ipcInvoke<Channel>("rename_channel", { channelId, name }),
  deleteChannel: (channelId: string) =>
    ipcInvoke<void>("delete_channel", { channelId }),
  clearChannelMessages: (channelId: string) =>
    ipcInvoke<void>("clear_channel_messages", { channelId }),
  duplicateChannel: (channelId: string) =>
    ipcInvoke<Channel>("duplicate_channel", { channelId }),
  setChannelPinned: (channelId: string, pinned: boolean) =>
    ipcInvoke<Channel>("set_channel_pinned", { channelId, pinned }),
  markChannelRead: (channelId: string) =>
    ipcInvoke<Channel>("mark_channel_read", { channelId }),
  renameAlertThread: (threadId: string, title: string) =>
    ipcInvoke<AlertTriageThread>("rename_alert_thread", { threadId, title }),
  deleteAlertThread: (threadId: string) =>
    ipcInvoke<void>("delete_alert_thread", { threadId }),
  listChatSkills: () => ipcInvoke<ChatSkillDefinition[]>("list_chat_skills"),
  autoNameChat: (scopeType: string, scopeId: string, subId: string, force?: boolean) => {
    const payload: Record<string, unknown> = { scopeType, scopeId, subId };
    if (force !== undefined) payload.force = force;
    return ipcInvoke<string>("auto_name_chat", payload);
  },
  listAvailableTools: (includePolicyDisabled?: boolean) =>
    includePolicyDisabled === undefined
      ? ipcInvoke<ToolDefinition[]>("list_available_tools")
      : ipcInvoke<ToolDefinition[]>("list_available_tools", { includePolicyDisabled }),
  getChatToolConfig: (scopeType: string, scopeId: string, subId: string) =>
    ipcInvoke<ChatToolConfig>("get_chat_tool_config", { scopeType, scopeId, subId }),
  setChatToolConfig: (
    scopeType: string,
    scopeId: string,
    subId: string,
    config: ChatToolConfig,
  ) => ipcInvoke<ChatToolConfig>("set_chat_tool_config", { scopeType, scopeId, subId, config }),
  updateTypingPresence: (scopeType: string, scopeId: string, subId: string, active: boolean) =>
    ipcInvoke<void>("update_typing_presence", { scopeType, scopeId, subId, active }),
  setKillSwitch: (engaged: boolean) => ipcInvoke<boolean>("set_kill_switch", { engaged }),
  stopAiRun: (runId: string) => ipcInvoke<boolean>("stop_ai_run", { runId }),
  listActiveRuns: () => ipcInvoke<ActiveRunInfo[]>("list_active_runs"),
  listQueueItems: () => ipcInvoke<AlertQueueItem[]>("list_queue_items"),
  assignAlertToSelf: (alertId: string) =>
    ipcInvoke<AlertQueueItem>("assign_alert_to_self", { alertId }),
  listSplunkEsUsers: (refresh?: boolean) =>
    ipcInvoke<SplunkEsUser[]>("list_splunk_es_users", { refresh }),
  listIntegrationUsers: (integrationId: string, refresh = false) =>
    ipcInvoke<IntegrationUsersResponse>("list_integration_users", { integrationId, refresh }),
  getAlertThreads: (alertId: string) =>
    ipcInvoke<AlertTriageThread[]>("get_alert_threads", { alertId }),
  createAlertThread: (alertId: string, title: string) =>
    ipcInvoke<AlertTriageThread>("create_alert_thread", { alertId, title }),
  closeoutAlert: (alertId: string, status: string, disposition: string, comment: string) =>
    ipcInvoke<void>("closeout_alert", { alertId, status, disposition, comment }),
  listAlertProviders: () => ipcInvoke<ProviderDescriptor[]>("list_alert_providers"),
  refreshEsWorkflowMetadata: (instanceId?: string) => {
    const payload: Record<string, unknown> = {};
    if (instanceId !== undefined) payload.instanceId = instanceId;
    return ipcInvoke<ProviderDescriptor[]>("refresh_es_workflow_metadata", payload);
  },
  saveCustomProvider: (config: CustomProviderConfig) =>
    ipcInvoke<ProviderDescriptor>("save_custom_provider", { config }),
  deleteCustomProvider: (providerId: string) =>
    ipcInvoke<void>("delete_custom_provider", { providerId }),
  importAlertPayload: (
    payload: string,
    options?: {
      formatHint?: string;
      providerId?: string;
      tenantId?: string;
      autoTriage?: boolean;
    },
  ) => {
    const args: Record<string, unknown> = { payload };
    if (options?.formatHint !== undefined) args.formatHint = options.formatHint;
    if (options?.providerId !== undefined) args.providerId = options.providerId;
    if (options?.tenantId !== undefined) args.tenantId = options.tenantId;
    if (options?.autoTriage !== undefined) args.autoTriage = options.autoTriage;
    return ipcInvoke<AlertQueueItem[]>("import_alert_payload", args);
  },
  runAlertAiTriage: (alertId: string, force?: boolean) => {
    const args: Record<string, unknown> = { alertId };
    if (force !== undefined) args.force = force;
    return ipcInvoke<AlertQueueItem>("run_alert_ai_triage", args);
  },
  refineCloseoutNote: (
    alertId: string,
    currentNote: string,
    style: string,
    disposition: string,
  ) =>
    ipcInvoke<string>("refine_closeout_note", {
      alertId,
      currentNote,
      style,
      disposition,
    }),
  executeProviderAction: (args: {
    alertId: string;
    actionId: string;
    status: string;
    disposition: string;
    comment: string;
    teachKnowledge?: boolean;
    extraParams?: Record<string, unknown>;
  }) => {
    const payload: Record<string, unknown> = {
      alertId: args.alertId,
      actionId: args.actionId,
      status: args.status,
      disposition: args.disposition,
      comment: args.comment,
    };
    if (args.teachKnowledge !== undefined) payload.teachKnowledge = args.teachKnowledge;
    if (args.extraParams !== undefined) payload.extraParams = args.extraParams;
    return ipcInvoke<CloseoutActionResult>("execute_provider_action", payload);
  },
  bulkCloseoutAlerts: (args: {
    alertIds: string[];
    status?: string;
    disposition?: string;
    comment?: string;
    useAiDrafts?: boolean;
  }) => {
    const payload: Record<string, unknown> = { alertIds: args.alertIds };
    if (args.status !== undefined) payload.status = args.status;
    if (args.disposition !== undefined) payload.disposition = args.disposition;
    if (args.comment !== undefined) payload.comment = args.comment;
    if (args.useAiDrafts !== undefined) payload.useAiDrafts = args.useAiDrafts;
    return ipcInvoke<CloseoutActionResult[]>("bulk_closeout_alerts", payload);
  },
  findSimilarAlerts: (alertId: string) =>
    ipcInvoke<AlertQueueItem[]>("find_similar_alerts", { alertId }),
  fetchAlertNotes: (alertId: string) =>
    ipcInvoke<AlertQueueItem>("fetch_alert_notes", { alertId }),
  addAlertNote: (alertId: string, note: string) =>
    ipcInvoke<CloseoutActionResult>("add_alert_note", { alertId, note }),
  escalateAlertToServiceNow: (args: ServiceNowEscalationRequest) => {
    const payload: Record<string, unknown> = {
      alertId: args.alertId,
      shortDescription: args.shortDescription,
      description: args.description,
    };
    if (args.table !== undefined) payload.table = args.table;
    if (args.urgency !== undefined) payload.urgency = args.urgency;
    if (args.impact !== undefined) payload.impact = args.impact;
    if (args.confirmed !== undefined) payload.confirmed = args.confirmed;
    return ipcInvoke<ServiceNowEscalationResult>("escalate_alert_to_servicenow", payload);
  },
  hydrateServiceNowOptions: (args?: ServiceNowHydrateRequest) => {
    const payload: Record<string, unknown> = {};
    if (args?.table !== undefined) payload.table = args.table;
    if (args?.query !== undefined) payload.query = args.query;
    if (args?.accountSysId !== undefined) payload.accountSysId = args.accountSysId;
    if (args?.limit !== undefined) payload.limit = args.limit;
    return ipcInvoke<ServiceNowHydrateOptionsResult>("hydrate_servicenow_options", payload);
  },
  getServiceNowCatalogItem: (catItemSysId: string) =>
    ipcInvoke<ServiceNowCatalogItemDetailResult>("get_servicenow_catalog_item", { catItemSysId }),
  escalateToServiceNowAndCloseSource: (args: ServiceNowEscalateAndCloseRequest) => {
    const input: SnowEscalateAndCloseInput = {
      alert_id: args.alertId,
      table: args.table,
      short_description: args.shortDescription,
      description: args.description,
      close_source: args.closeSource,
    };
    if (args.aiDescription !== undefined) input.ai_description = args.aiDescription;
    if (args.workNotes !== undefined) input.work_notes = args.workNotes;
    if (args.accountSysId !== undefined) input.account_sys_id = args.accountSysId;
    if (args.contactSysId !== undefined) input.contact_sys_id = args.contactSysId;
    if (args.callerSysId !== undefined) input.caller_sys_id = args.callerSysId;
    if (args.requestedForSysId !== undefined) input.requested_for_sys_id = args.requestedForSysId;
    if (args.productSysId !== undefined) input.product_sys_id = args.productSysId;
    if (args.cmdbCiSysId !== undefined) input.cmdb_ci_sys_id = args.cmdbCiSysId;
    if (args.assignmentGroupSysId !== undefined) {
      input.assignment_group_sys_id = args.assignmentGroupSysId;
    }
    if (args.assignedToSysId !== undefined) input.assigned_to_sys_id = args.assignedToSysId;
    if (args.category !== undefined) input.category = args.category;
    if (args.subcategory !== undefined) input.subcategory = args.subcategory;
    if (args.contactType !== undefined) input.contact_type = args.contactType;
    if (args.urgency !== undefined) input.urgency = args.urgency;
    if (args.impact !== undefined) input.impact = args.impact;
    if (args.catItemSysId !== undefined) input.cat_item_sys_id = args.catItemSysId;
    if (args.changeType !== undefined) input.change_type = args.changeType;
    if (args.justification !== undefined) input.justification = args.justification;
    if (args.backoutPlan !== undefined) input.backout_plan = args.backoutPlan;
    if (args.implementationPlan !== undefined) input.implementation_plan = args.implementationPlan;
    if (args.testPlan !== undefined) input.test_plan = args.testPlan;
    if (args.riskImpactAnalysis !== undefined) {
      input.risk_impact_analysis = args.riskImpactAnalysis;
    }
    if (args.catalogVariables !== undefined) input.catalog_variables = args.catalogVariables;
    if (args.extraFields !== undefined) input.extra_fields = args.extraFields;
    if (args.sourceActionId !== undefined) input.source_action_id = args.sourceActionId;
    if (args.sourceStatus !== undefined) input.source_status = args.sourceStatus;
    if (args.sourceDisposition !== undefined) input.source_disposition = args.sourceDisposition;
    if (args.confirmedSnow !== undefined) input.confirmed_snow = args.confirmedSnow;
    if (args.confirmedSource !== undefined) input.confirmed_source = args.confirmedSource;
    return ipcInvoke<ServiceNowEscalateAndCloseResult>(
      "escalate_to_servicenow_and_close_source",
      { input },
    );
  },
  getXMattersOnCall: (group?: string) => {
    const payload: Record<string, unknown> = {};
    if (group !== undefined) payload.group = group;
    return ipcInvoke<XMattersOnCallResult>("get_xmatters_on_call", payload);
  },
  pageOnCallXMatters: (args: XMattersPageRequest) => {
    const payload: Record<string, unknown> = {
      alertId: args.alertId,
      summary: args.summary,
      priority: args.priority,
      createIncident: args.createIncident,
    };
    if (args.targetGroup !== undefined) payload.targetGroup = args.targetGroup;
    if (args.confirmed !== undefined) payload.confirmed = args.confirmed;
    return ipcInvoke<XMattersPageResult>("page_on_call_xmatters", payload);
  },
  listSlackChannels: () => ipcInvoke<SlackChannelListResult>("list_slack_channels", {}),
  slackEscalateOrWarRoom: (args: SlackEscalateRequest) => {
    const payload: Record<string, unknown> = {
      alertId: args.alertId,
      mode: args.mode,
      summary: args.summary,
    };
    if (args.channelId !== undefined) payload.channelId = args.channelId;
    if (args.warRoomSlug !== undefined) payload.warRoomSlug = args.warRoomSlug;
    if (args.topic !== undefined) payload.topic = args.topic;
    if (args.inviteUsers !== undefined) payload.inviteUsers = args.inviteUsers;
    if (args.confirmed !== undefined) payload.confirmed = args.confirmed;
    return ipcInvoke<SlackEscalateResult>("slack_escalate_or_war_room", payload);
  },
  getAlertEventUrl: (alertId: string) =>
    ipcInvoke<string | null>("get_alert_event_url", { alertId }),
  openAlertEventUrl: (alertId: string) =>
    ipcInvoke<string>("open_alert_event_url", { alertId }),
  convertSigma: (yaml: string, profile: SigmaConversionProfile) =>
    ipcInvoke<SigmaConversionOutput[]>("convert_sigma", { yaml, profile }),
  listSigmaLibrary: () => ipcInvoke<SigmaLibraryEntry[]>("list_sigma_library"),
  scanSigmaFolder: (folderPath: string) =>
    ipcInvoke<SigmaLibraryEntry[]>("scan_sigma_folder", { folderPath }),
  exportSigmaBulk: (inputDir: string, outputDir: string, profile: SigmaConversionProfile) =>
    ipcInvoke<{ total_rules: number; exported_rules: number; generated_files: string[] }>(
      "export_sigma_bulk",
      { inputDir, outputDir, profile },
    ),
  dryRunSplunkQuery: (spl: string) => ipcInvoke<Record<string, unknown>>("dry_run_splunk_query", { spl }),
  lookupIocIntel: (indicator: string) => ipcInvoke<OsintLookupBundle>("lookup_ioc_intel", { indicator }),
  getOsintFeedCatalog: () => ipcInvoke<OsintFeedCatalogResponse>("get_osint_feed_catalog"),
  openOsintExternalUrl: (url: string) => ipcInvoke<string>("open_osint_external_url", { url }),
  syncConnectorsNow: () => ipcInvoke<number>("sync_connectors_now"),
  syncConnectorsDetailed: () => ipcInvoke<SyncConnectorsReport>("sync_connectors_detailed"),
  hydratePamSecrets: (
    provider: string,
    baseUrl: string,
    authToken: string,
    secretPath: string,
    verifySsl?: boolean,
  ) =>
    ipcInvoke<number>("hydrate_pam_secrets", {
      provider,
      baseUrl,
      authToken,
      secretPath,
      verifySsl,
    }),
  startCopilotOauth: (tenantId: string, clientId: string) =>
    ipcInvoke<{ user_code: string; verification_uri: string; message: string }>(
      "start_copilot_oauth",
      { tenantId, clientId },
    ),
  configureDatabaseBackend: (postgresUrl?: string) =>
    ipcInvoke<string>("configure_database_backend", { postgresUrl }),
  testDatabaseConnection: (postgresUrl?: string, dbBackend?: string) =>
    ipcInvoke<DatabaseConnectionTestResult>("test_database_connection", { postgresUrl, dbBackend }),
  listAiModels: (provider?: string, baseUrl?: string, probe?: boolean) =>
    ipcInvoke<AiModelsCatalog>("list_ai_models", { provider, baseUrl, probe }),
  testConnectorHealth: (live?: boolean) =>
    live === undefined
      ? ipcInvoke<ConnectorHealthCard[]>("test_connector_health")
      : ipcInvoke<ConnectorHealthCard[]>("test_connector_health", { live }),
  listDiscoveredTenants: () => ipcInvoke<DiscoveredTenant[]>("list_discovered_tenants"),
  listStaticContext: (args?: {
    tenantId?: string;
    kind?: string;
    query?: string;
    limit?: number;
  }) => ipcInvoke<StaticContextEntry[]>("list_static_context", args),
  upsertStaticContext: (entry: StaticContextEntry) =>
    ipcInvoke<StaticContextEntry>("upsert_static_context", { entry }),
  deleteStaticContext: (id: string) =>
    ipcInvoke<void>("delete_static_context", { id }),
  importStaticContextBulk: (args: {
    format: "splunk_es_csv" | "csv" | "json";
    tenantId: string;
    rawContent: string;
  }) => ipcInvoke<StaticContextImportReport>("import_static_context_bulk", args),
  listEntitySuggestions: (args?: {
    tenantId?: string;
    status?: string;
    limit?: number;
  }) => ipcInvoke<EntityMappingSuggestion[]>("list_entity_suggestions", args),
  resolveEntitySuggestion: (args: {
    suggestionId: string;
    action: "dismiss" | "map_static" | "teach_lesson";
    customEntry?: StaticContextEntry;
    customLesson?: string;
  }) => ipcInvoke<EntityMappingSuggestion>("resolve_entity_suggestion", args),
  listAdminControlledSettings: (profile?: string) =>
    ipcInvoke<AdminControlledSettingItem[]>("list_admin_controlled_settings", { profile }),
  upsertAdminControlledSetting: (args: {
    profile?: string;
    key: string;
    value: string;
    category?: string;
    isSensitive?: boolean;
    lockedForAnalysts?: boolean;
  }) => {
    const payload: Record<string, unknown> = { key: args.key, value: args.value };
    if (args.profile !== undefined) payload.profile = args.profile;
    if (args.category !== undefined) payload.category = args.category;
    if (args.isSensitive !== undefined) payload.isSensitive = args.isSensitive;
    if (args.lockedForAnalysts !== undefined) payload.lockedForAnalysts = args.lockedForAnalysts;
    return ipcInvoke<AdminControlledSettingItem[]>("upsert_admin_controlled_setting", payload);
  },
  deleteAdminControlledSetting: (key: string, profile?: string) => {
    const payload: Record<string, unknown> = { key };
    if (profile !== undefined) payload.profile = profile;
    return ipcInvoke<AdminControlledSettingItem[]>("delete_admin_controlled_setting", payload);
  },
  rehydrateSettings: (profile?: string) =>
    ipcInvoke<BootstrapState>("rehydrate_settings", { profile }),
  listPersonas: () => ipcInvoke<Persona[]>("list_personas"),
  upsertPersona: (persona: Persona) => ipcInvoke<Persona>("upsert_persona", { persona }),
  listKnowledge: (tenantId?: string, statusFilter?: string) =>
    ipcInvoke<SocLearningEntry[]>("list_knowledge", { tenantId, statusFilter }),
  addKnowledgeEntry: (args: {
    tenantId: string;
    tenantField: string;
    category: string;
    title: string;
    lesson: string;
    tags: string[];
    status?: string;
  }) => ipcInvoke<SocLearningEntry>("add_knowledge_entry", args),
  updateKnowledgeEntry: (args: {
    id: string;
    category: string;
    title: string;
    lesson: string;
    tags: string[];
  }) => ipcInvoke<SocLearningEntry>("update_knowledge_entry", args),
  reviewKnowledgeItem: (id: string, status: string) =>
    ipcInvoke<void>("review_knowledge_item", { id, status }),
  deleteKnowledgeEntry: (id: string) =>
    ipcInvoke<void>("delete_knowledge_entry", { id }),
  consolidateKnowledgeBase: () =>
    ipcInvoke<KnowledgeConsolidationReport>("consolidate_knowledge_base"),
  listKnowledgeEntities: (tenantId?: string, kind?: string, query?: string, limit?: number) =>
    ipcInvoke<SocEntity[]>("list_knowledge_entities", { tenantId, kind, query, limit }),
  listKnowledgeEdges: (tenantId?: string, limit?: number) =>
    ipcInvoke<SocEntityEdge[]>("list_knowledge_edges", { tenantId, limit }),
  getEntityNeighborhood: (entityId: string, tenantId?: string) =>
    ipcInvoke<EntityNeighborhood | null>("get_entity_neighborhood", { entityId, tenantId }),
  rebuildKnowledgeEntityMap: () =>
    ipcInvoke<EntityMapRebuildReport>("rebuild_knowledge_entity_map"),
  commitLearningProposals: (
    messageId: string,
    items: ProposedLearningItem[],
    targetStatus?: "approved" | "pending",
  ) =>
    ipcInvoke<CommitLearningProposalsResult>("commit_learning_proposals", {
      messageId,
      items,
      targetStatus,
    }),
  dismissLearningProposal: (messageId: string) =>
    ipcInvoke<LearningProposalCard>("dismiss_learning_proposal", { messageId }),
  listAuditLogs: () => ipcInvoke<ForensicAuditLog[]>("list_audit_logs"),
  saveSettings: (payload: {
    settings: ConnectorSettings;
    policy: AIPolicyConfig;
    preferences: AppPreferences;
    branding: UiBranding;
    secrets?: Record<string, string>;
    vaultPassphrase?: string;
  }) => ipcInvoke<BootstrapState>("save_settings", { payload }),
  getStructuredSettings: (profile?: string) =>
    ipcInvoke<StructuredSettingsPayload>("get_structured_settings", { profile }),
  saveStructuredSettings: (
    profile: string,
    updates: Record<string, string>,
    clearKeys: string[],
  ) => ipcInvoke<BootstrapState>("save_structured_settings", { profile, updates, clearKeys }),
  switchOrCreateProfile: (profile: string) =>
    ipcInvoke<BootstrapState>("switch_or_create_profile", { profile }),
  importSettingsFromPath: (path: string) =>
    ipcInvoke<BootstrapState>("import_settings_from_path", { path }),
  saveUiPrefs: (
    themeId: string,
    uiZoom?: number,
    textScale?: number,
    followOsAppearance?: boolean,
    preferredDarkTheme?: string,
    preferredLightTheme?: string,
    customThemeSeed?: { mode: "dark" | "light"; base: string; accent: string; contrast: number },
  ) => {
    const payload: Record<string, unknown> = { themeId };
    if (uiZoom !== undefined) payload.uiZoom = uiZoom;
    if (textScale !== undefined) payload.textScale = textScale;
    if (followOsAppearance !== undefined) payload.followOsAppearance = followOsAppearance;
    if (preferredDarkTheme !== undefined) payload.preferredDarkTheme = preferredDarkTheme;
    if (preferredLightTheme !== undefined) payload.preferredLightTheme = preferredLightTheme;
    if (customThemeSeed !== undefined) payload.customThemeSeed = customThemeSeed;
    return ipcInvoke<void>("save_ui_prefs", payload);
  },
  getUiPrefs: () =>
    ipcInvoke<{
      analyst_theme: string;
      ui_zoom?: number;
      text_scale?: number;
      follow_os_appearance?: boolean;
      preferred_dark_theme?: string;
      preferred_light_theme?: string;
      custom_theme_seed?: { mode: "dark" | "light"; base: string; accent: string; contrast: number };
      queue_prefs?: Partial<QueueUiPrefs>;
      workspace_ui_state?: Partial<WorkspaceUiState>;
    }>("get_ui_prefs"),
  saveQueueUiPrefs: (prefs: Partial<QueueUiPrefs>) =>
    ipcInvoke<Record<string, unknown>>("save_queue_ui_prefs", { prefs }),
  saveWorkspaceUiState: (uiState: Partial<WorkspaceUiState>) =>
    ipcInvoke<Record<string, unknown>>("save_workspace_ui_state", { uiState }),
  listGrafanaInstances: () =>
    ipcInvoke<GrafanaInstanceSummary[]>("list_grafana_instances"),
  listGrafanaDatasources: (instanceId?: string, refresh = false) => {
    const payload: Record<string, unknown> = { refresh };
    if (instanceId !== undefined) payload.instanceId = instanceId;
    return ipcInvoke<GrafanaDatasourceOption[]>("list_grafana_datasources", payload);
  },
  saveGrafanaInstances: (
    profile: string,
    instances: GrafanaInstanceInput[],
    instanceSecrets?: Record<string, GrafanaInstanceSecretInput>,
  ) => {
    const payload: Record<string, unknown> = { profile, instances };
    if (instanceSecrets !== undefined) payload.instanceSecrets = instanceSecrets;
    return ipcInvoke<BootstrapState>("save_grafana_instances", payload);
  },
  testGrafanaConnection: (instanceId?: string) => {
    const payload: Record<string, unknown> = {};
    if (instanceId !== undefined) payload.instanceId = instanceId;
    return ipcInvoke<GrafanaConnectionTestReport>("test_grafana_connection", payload);
  },
  queryGrafanaLoki: (args: {
    query: string;
    instanceId?: string;
    datasourceUid?: string;
    lookbackMinutes?: number;
    limit?: number;
  }) => {
    const payload: Record<string, unknown> = { query: args.query };
    if (args.instanceId !== undefined) payload.instanceId = args.instanceId;
    if (args.datasourceUid !== undefined) payload.datasourceUid = args.datasourceUid;
    if (args.lookbackMinutes !== undefined) payload.lookbackMinutes = args.lookbackMinutes;
    if (args.limit !== undefined) payload.limit = args.limit;
    return ipcInvoke<Record<string, unknown>>("query_grafana_loki", payload);
  },
  queryGrafanaPromql: (args: {
    query: string;
    instanceId?: string;
    datasourceUid?: string;
    rangeQuery?: boolean;
    lookbackMinutes?: number;
    stepSecs?: number;
    baselineOffsetSecs?: number;
  }) => {
    const payload: Record<string, unknown> = { query: args.query };
    if (args.instanceId !== undefined) payload.instanceId = args.instanceId;
    if (args.datasourceUid !== undefined) payload.datasourceUid = args.datasourceUid;
    if (args.rangeQuery !== undefined) payload.rangeQuery = args.rangeQuery;
    if (args.lookbackMinutes !== undefined) payload.lookbackMinutes = args.lookbackMinutes;
    if (args.stepSecs !== undefined) payload.stepSecs = args.stepSecs;
    if (args.baselineOffsetSecs !== undefined) payload.baselineOffsetSecs = args.baselineOffsetSecs;
    return ipcInvoke<Record<string, unknown>>("query_grafana_promql", payload);
  },
  searchGrafanaDashboards: (args?: {
    instanceId?: string;
    query?: string;
    tag?: string;
    limit?: number;
  }) => {
    const payload: Record<string, unknown> = {};
    if (args?.instanceId !== undefined) payload.instanceId = args.instanceId;
    if (args?.query !== undefined) payload.query = args.query;
    if (args?.tag !== undefined) payload.tag = args.tag;
    if (args?.limit !== undefined) payload.limit = args.limit;
    return ipcInvoke<Array<Record<string, unknown>>>("search_grafana_dashboards", payload);
  },
  getGrafanaDashboard: (uid: string, instanceId?: string) => {
    const payload: Record<string, unknown> = { uid };
    if (instanceId !== undefined) payload.instanceId = instanceId;
    return ipcInvoke<Record<string, unknown>>("get_grafana_dashboard", payload);
  },
  buildGrafanaDeepLink: (args: {
    kind: "dashboard" | "explore" | string;
    instanceId?: string;
    targetUid?: string;
    expr?: string;
    fromMs?: number;
    toMs?: number;
    vars?: Record<string, string>;
  }) => {
    const payload: Record<string, unknown> = { kind: args.kind };
    if (args.instanceId !== undefined) payload.instanceId = args.instanceId;
    if (args.targetUid !== undefined) payload.targetUid = args.targetUid;
    if (args.expr !== undefined) payload.expr = args.expr;
    if (args.fromMs !== undefined) payload.fromMs = args.fromMs;
    if (args.toMs !== undefined) payload.toMs = args.toMs;
    if (args.vars !== undefined) payload.vars = args.vars;
    return ipcInvoke<string>("build_grafana_deep_link", payload);
  },
  listProviderFieldMappings: (providerId?: string) =>
    providerId
      ? ipcInvoke<ProviderFieldMapping[]>("list_provider_field_mappings", { providerId })
      : ipcInvoke<ProviderFieldMapping[]>("list_provider_field_mappings", {}),
  upsertProviderFieldMapping: (input: UpsertProviderFieldMappingInput) =>
    ipcInvoke<ProviderFieldMapping>("upsert_provider_field_mapping", { input }),
  deleteProviderFieldMapping: (id: string) =>
    ipcInvoke<boolean>("delete_provider_field_mapping", { id }),
  getAuthStatus: () => ipcInvoke<AuthStatusPayload>("get_auth_status"),
  unlockWorkspace: (passphrase?: string) =>
    ipcInvoke<BootstrapState>("unlock_workspace", { passphrase }),
  lockWorkspace: () => ipcInvoke<void>("lock_workspace"),
  updateAuthPreferences: (payload: UpdateAuthPreferencesPayload) =>
    ipcInvoke<AuthStatusPayload>("update_auth_preferences", { payload }),
  setAdminSettingsKey: (keyBase64: string) =>
    ipcInvoke<void>("set_admin_settings_key", { keyBase64 }),
  exportAdminSettingsKey: () => ipcInvoke<string>("export_admin_settings_key"),
  getRoleElevationStatus: () =>
    ipcInvoke<RoleElevationStatusPayload>("get_role_elevation_status"),
  configureRolePassword: (args: {
    roleName: string;
    password: string;
    sessionTtlMinutes?: number;
  }) =>
    ipcInvoke<RoleElevationPolicySummary>("configure_role_password", {
      roleName: args.roleName,
      password: args.password,
      sessionTtlMinutes: args.sessionTtlMinutes,
    }),
  disableRolePassword: (roleName: string) =>
    ipcInvoke<boolean>("disable_role_password", { roleName }),
  elevateSessionRole: (args: {
    targetRole: string;
    password: string;
    optionalPgUsername?: string;
    optionalPgPassword?: string;
  }) =>
    ipcInvoke<RoleElevationStatusPayload>("elevate_session_role", {
      targetRole: args.targetRole,
      password: args.password,
      optionalPgUsername: args.optionalPgUsername,
      optionalPgPassword: args.optionalPgPassword,
    }),
  dropElevatedRole: () =>
    ipcInvoke<RoleElevationStatusPayload>("drop_elevated_role"),
  probeOnboardingDatabase: (postgresUrl: string, allowInsecureCerts?: boolean) =>
    ipcInvoke<PostgresOnboardingProbe>("probe_onboarding_database", {
      postgresUrl,
      allowInsecureCerts: Boolean(allowInsecureCerts),
    }),
  testOnboardingIntegrationConnection: (payload: TestOnboardingIntegrationPayload) =>
    ipcInvoke<OnboardingConnectionTestResult>("test_onboarding_integration_connection", { payload }),
  testOnboardingAiConnection: (payload: TestOnboardingAiPayload) =>
    ipcInvoke<OnboardingConnectionTestResult>("test_onboarding_ai_connection", { payload }),
  completeOnboarding: (payload: CompleteOnboardingPayload) =>
    ipcInvoke<BootstrapState>("complete_onboarding", { payload }),
  probeRfCapabilities: () => ipcInvoke<RfCapabilitiesReport>("probe_rf_capabilities"),
  queryRfCti: (args: {
    module: RfCtiModule;
    query?: string;
    limit?: number;
    tenantId?: string;
  }) =>
    ipcInvoke<RfCtiQueryResult>("query_rf_cti", {
      module: args.module,
      query: args.query,
      limit: args.limit,
      tenantId: args.tenantId,
    }),
  listSplunkTelemetryCatalog: (args: {
    tenantId: string;
    search?: string;
    silentOnly?: boolean;
  }) =>
    ipcInvoke<SplunkTelemetryCatalogResponse>("list_splunk_telemetry_catalog", {
      tenantId: args.tenantId,
      search: args.search,
      silentOnly: args.silentOnly,
    }),
  syncSplunkTelemetryCatalog: (args: {
    tenantId: string;
    instanceId?: string;
  }) =>
    ipcInvoke<SplunkTelemetryCatalogResponse>("sync_splunk_telemetry_catalog", {
      tenantId: args.tenantId,
      instanceId: args.instanceId,
    }),
  listTenantKnowledgeSummaries: (args?: {
    search?: string;
    issuesOnly?: boolean;
    limit?: number;
    offset?: number;
  }) =>
    ipcInvoke<TenantKnowledgeSummary[]>("list_tenant_knowledge_summaries", {
      search: args?.search,
      issuesOnly: args?.issuesOnly,
      limit: args?.limit,
      offset: args?.offset,
    }),
  decodeOfflinePayload: (args: {
    input: string;
    mode: OfflineDecodeMode;
  }) =>
    ipcInvoke<OfflineDecodeResult>("decode_offline_payload", {
      input: args.input,
      mode: args.mode,
    }),
  ...createSwarmApi(ipcInvoke, isLiveTauriRuntime),
};
