import type {
  AiTriageAssessment,
  AlertCategory,
  AlertNote,
  AlertSourceId,
  CloseoutActionResult,
  CustomProviderConfig,
  NormalizedAlertEvidence,
  ProviderDescriptor,
  QueueUiPrefs,
} from "./types/queue";
import type { SavedCommand } from "./ipc/savedCommandsApi";

export * from "./types/queue";
export * from "./types/servicenow";
export * from "./authTypes";

export interface WorkspaceProfile {
  id: string;
  name: string;
  slug: string;
  backend: "sqlite" | "postgres";
  description: string;
}

export type ShareScope = "private" | "team" | "users";

export interface ToolDefinition {
  name: string;
  group: string;
  integration?: string | null;
  label: string;
  description: string;
}

export interface ChatToolConfig {
  tools_enabled: boolean;
  mode: "all" | "custom" | string;
  enabled_tools: string[];
  disabled_tools: string[];
}

export interface ChatGroup {
  id: string;
  workspace_id: string;
  name: string;
  color: string;
  owner: string;
  is_shared: boolean;
  sort_order: number;
  is_collapsed: boolean;
  created_at: string;
  updated_at: string;
}

export interface Channel {
  id: string;
  workspace_id: string;
  slug: string;
  name: string;
  kind: "hunt_channel" | "persona_dm" | "incident_channel";
  is_shared: boolean;
  share_scope?: ShareScope;
  shared_with?: string[];
  group_id?: string | null;
  sort_order?: number;
  auto_named?: boolean;
  title_locked?: boolean;
  tool_config?: ChatToolConfig;
  owner: string;
  topic: string;
  persona_id?: string | null;
  unread_count: number;
  is_pinned?: boolean;
  created_at?: string;
  updated_at?: string;
}

export type {
  SavedCommand,
  SavedCommandCategory,
  SavedCommandScope,
  SaveSavedCommandInput,
} from "./ipc/savedCommandsApi";

export interface ChatSkillDefinition {
  command: string;
  aliases: string[];
  label: string;
  category: "soc_skills" | "detection_query" | "knowledge_actions";
  arg_hint: string;
  description: string;
  kind: "fast_path" | "prompt_skill" | "client_action";
}

export interface ToolTrace {
  tool_name: string;
  summary: string;
  status: string;
  duration_ms: number;
}

export interface SigmaEmbedCard {
  title: string;
  pipeline: string;
  spl: string;
  cim_tstats: string;
  savedsearch: string;
  s1ql: string;
}

export interface ProposedLearningItem {
  proposal_id: string;
  tenant_id: string;
  tenant_field: string;
  tenant_scope: "tenant" | "global" | string;
  category: string;
  title: string;
  lesson: string;
  rationale: string;
  tags: string[];
  selected: boolean;
}

export interface LearningProposalCard {
  status: "proposed" | "approved" | "staged" | "dismissed" | string;
  source_summary: string;
  items: ProposedLearningItem[];
  committed_ids: string[];
}

export interface CommitLearningProposalsResult {
  saved_entries: SocLearningEntry[];
  updated_card: LearningProposalCard;
}

export interface ChatMessage {
  id: string;
  scope_type: string;
  scope_id: string;
  sub_id: string;
  role: string;
  author: string;
  content: string;
  thinking_steps: string[];
  tool_calls: ToolTrace[];
  matched_findings: string[];
  sigma_card?: SigmaEmbedCard | null;
  learning_proposal?: LearningProposalCard | null;
  created_at: string;
}

export interface LiveChatState {
  scope_type: string;
  scope_id: string;
  sub_id: string;
  kind: string;
  status: string;
  analyst: string;
  question: string;
  thinking: string[];
  content: string;
  tool_events: ToolTrace[];
  run_id?: string | null;
  updated_at: string;
}

export const MULTI_INSTANCE_INTEGRATION_IDS = [
  "splunk",
  "sentinelone",
  "recorded_future",
  "checkpoint_email",
  "knowbe4",
  "servicenow",
  "xmatters",
  "wazuh",
  "elastic_security",
  "opensearch_siem",
  "misp",
  "opencti",
  "dfir_iris",
  "jira_cloud",
  "okta",
  "cloudflare",
  "github_security",
  "crowdstrike",
  "ms_defender_xdr",
  "ms_sentinel",
  "cortex_xdr",
  "proofpoint_tap",
  "wiz",
  "tenable_vm",
] as const;

export type MultiInstanceIntegrationId = (typeof MULTI_INSTANCE_INTEGRATION_IDS)[number];

export interface IntegrationInstanceMeta {
  id: string;
  name: string;
  enabled: boolean;
  settings: Record<string, string>;
}

export interface AlertQueueItem {
  id: string;
  workspace_id: string;
  source: AlertSourceId;
  external_id: string;
  instance_id?: string;
  instance_name?: string;
  title: string;
  severity: string;
  status: string;
  status_label?: string;
  disposition: string;
  disposition_label?: string;
  notes?: AlertNote[];
  assignee: string;
  tenant_id: string;
  entities: string[];
  summary: string;
  raw_json: Record<string, unknown>;
  occurred_at: string;
  updated_at: string;
  unread: boolean;
  source_label?: string;
  source_category?: AlertCategory;
  closeout_note?: string;
  closed_at?: string | null;
  closed_by?: string | null;
  fingerprint?: string;
  ai_triage?: AiTriageAssessment | null;
  evidence?: NormalizedAlertEvidence | null;
}

export interface AlertTriageThread {
  id: string;
  alert_id: string;
  title: string;
  created_by: string;
  created_at: string;
  auto_named?: boolean;
  title_locked?: boolean;
  tool_config?: ChatToolConfig;
}

export interface SigmaConversionProfile {
  name: string;
  pipeline: string;
  index_map: Record<string, string>;
  default_index?: string | null;
  index_override?: string | null;
  sourcetype_map: Record<string, string>;
  field_map: Record<string, string>;
  table_fields: string[];
  suppress_fields: string[];
  tenant_field?: string | null;
  cron_schedule: string;
  earliest_time: string;
  latest_time: string;
  suppress_period: string;
  stanza_prefix: string;
  security_domain: string;
  split_by_index: boolean;
}

export interface SigmaConversionOutput {
  title: string;
  rule_id: string;
  level: string;
  status: string;
  mitre_tags: string[];
  logsource_summary: string;
  spl: string;
  cim_tstats: string;
  savedsearch_stanza: string;
  s1ql: string;
  warnings: string[];
}

export interface SigmaLibraryEntry {
  id: string;
  title: string;
  level: string;
  logsource: string;
  mitre_tags: string[];
  source_path: string;
  yaml: string;
}

export interface OsintFeedDetailField {
  label: string;
  value: string;
}

export interface OsintFeedHit {
  feed: string;
  status: string;
  verdict: string;
  summary: string;
  display_name?: string;
  tier?: string;
  latency_ms?: number;
  score?: number | null;
  metrics?: OsintFeedDetailField[];
  tags?: string[];
  raw_data?: unknown;
  external_url?: string | null;
}

export interface OsintLookupBundle {
  indicator: string;
  kind: string;
  feeds: OsintFeedHit[];
  queried_at?: string;
  duration_ms?: number;
}

export interface OsintFeedStatus {
  id: string;
  display_name: string;
  tier: "zero_key" | "api_key" | "commercial" | string;
  category: string;
  supported_kinds: string[];
  description: string;
  what_it_returns: string;
  enabled: boolean;
  configured: boolean;
  setting_key: string | null;
  setting_label: string | null;
  cache_note: string;
}

export interface OsintFeedCatalogResponse {
  osint_enabled: boolean;
  recorded_future_enabled: boolean;
  feeds: OsintFeedStatus[];
}

export interface SocLearningEntry {
  id: string;
  tenant_id: string;
  tenant_field: string;
  tenant_scope: string;
  category: string;
  title: string;
  lesson: string;
  status: string;
  source: string;
  tags: string[];
  created_at: string;
  fingerprint?: string;
  confidence?: number;
  seen_count?: number;
  use_count?: number;
  pinned?: boolean;
  expires_at?: string | null;
  updated_at?: string | null;
  linked_entities?: string[];
  predicates?: string[];
}

export type EntityKind =
  | "host"
  | "ip"
  | "user"
  | "service_account"
  | "process"
  | "domain"
  | "url"
  | "email"
  | "hash"
  | "mitre_technique"
  | "change_ticket"
  | "rule"
  | "splunk_index"
  | "cve";

export type RelationKind =
  | "runs_process"
  | "spawned_process"
  | "accessed_process"
  | "logged_on_host"
  | "executed_process"
  | "uses_ip"
  | "communicates_with"
  | "forwards_mail_to"
  | "authorized_by"
  | "triggered_rule"
  | "maps_to_technique"
  | "logs_to_index"
  | "described_by_knowledge"
  | "observed_with";

export * from "./staticContextTypes";
import type { StaticContextEntry, EntityMappingSuggestion } from "./staticContextTypes";

export interface SocEntity {
  entity_id: string;
  entity_type: EntityKind;
  canonical_name: string;
  display_name: string;
  tenant_id: string;
  aliases: string[];
  attributes: Record<string, unknown>;
  source: string;
  confidence: number;
  sighting_count: number;
  risk_level: string;
  priority?: string;
  category_tags?: string[];
  bunit?: string;
  owner?: string;
  mapping_status?: string;
  source_platforms?: string[];
  first_seen_at: string;
  last_seen_at: string;
}

export interface SocEntityEdge {
  edge_id: string;
  src_entity_id: string;
  rel_type: string;
  dst_entity_id: string;
  tenant_id: string;
  source: string;
  evidence_summary: string;
  confidence: number;
  observation_count: number;
  first_seen_at: string;
  last_seen_at: string;
}

export interface EntityAlertRef {
  id: string;
  title: string;
  source: string;
  severity: string;
  status: string;
  disposition: string;
  occurred_at: string;
}

export interface EntityNeighborhood {
  entity: SocEntity;
  edges: SocEntityEdge[];
  neighbors: SocEntity[];
  linked_learnings: SocLearningEntry[];
  linked_alerts: EntityAlertRef[];
  linked_static_context?: StaticContextEntry[];
  open_suggestions?: EntityMappingSuggestion[];
}

export interface KnowledgeConsolidationReport {
  noise_pruned: number;
  duplicates_merged: number;
  remaining_entries: number;
}

export interface EntityMapRebuildReport {
  alerts_scanned: number;
  learnings_scanned: number;
  entities_upserted: number;
  edges_upserted: number;
}

export interface ForensicAuditLog {
  id: string;
  actor: string;
  action: string;
  target: string;
  status: string;
  detail: string;
  created_at: string;
}

export interface AnalystIdentity {
  analyst_id: string;
  display_name: string;
  source: string;
}

export interface AIPolicyConfig {
  kill_switch_engaged: boolean;
  max_tool_steps: number;
  learning_mode: string;
  env_tenant_fields: string[];
  grafana_enabled?: boolean;
  disabled_tools?: string[];
  max_identical_tool_calls?: number;
  max_same_tool_failures?: number;
}

export interface AppPreferences {
  minimize_to_tray: boolean;
  quit_on_close: boolean;
  desktop_notifications: boolean;
  timezone: string;
  manual_analyst_id?: string | null;
  show_thinking: boolean;
  show_tools: boolean;
  show_matched_findings: boolean;
}

export interface UiBranding {
  app_title: string;
  subtitle: string;
  logo_text: string;
  accent_color: string;
  banner_text: string;
  banner_tone: string;
}

export interface ConnectorSettings {
  splunk_base_url: string;
  splunk_verify_ssl: boolean;
  splunk_ca_bundle: string;
  s1_base_url: string;
  s1_verify_ssl: boolean;
  rf_base_url: string;
  llm_provider: string;
  llm_base_url: string;
  llm_model: string;
  copilot_transport: string;
  copilot_tenant_id: string;
  copilot_client_id: string;
  pam_provider: string;
  pam_url: string;
  pam_mount: string;
  custom_fields: Record<string, string>;
}

export interface Persona {
  id: string;
  name: string;
  handle: string;
  role_title: string;
  system_prompt: string;
  avatar_badge: string;
}

export interface ActiveRunInfo {
  run_id: string;
  scope_type: string;
  scope_id: string;
  sub_id: string;
  analyst: string;
}

export interface ChatSendOptions {
  providerOverride?: string;
  modelOverride?: string;
  reasoningEffort?: string;
  enableTools?: boolean;
  personaPrompt?: string;
  toolConfig?: ChatToolConfig;
  tenantId?: string;
}

export interface ChatTilePane {
  paneId: string;
  scopeType: "channel" | "queue";
  scopeId: string;
  subId: string;
  titleOverride?: string;
  gridSlot?: number;
}

export type TileLayoutPreset = "auto" | "1" | "2" | "4" | "6";

export interface WorkspaceSyncEvent {
  event_type: string;
  scope_type: string;
  scope_id: string;
  sub_id: string;
  timestamp: string;
}

export interface DatabaseConnectionTestResult {
  ok: boolean;
  dialect: string;
  detail: string;
}

export interface AiProviderModelsInfo {
  provider: string;
  configured?: boolean;
  ok: boolean;
  live_verified?: boolean;
  swarm_supported?: boolean;
  models: string[];
  embedding_models?: string[];
  base_url: string;
  error?: string | null;
}

export * from "./types/swarm";

export interface AiModelsCatalog {
  default_provider: string;
  default_model: string;
  provider_defaults: Record<string, string>;
  providers: AiProviderModelsInfo[];
  embedding_models?: string[];
}

export interface ConnectorHealthCard {
  id: string;
  label: string;
  status: string;
  ok: boolean;
  detail: string;
  configured?: boolean;
  error?: string;
  latency_ms?: number;
  source?: string;
}

export interface DiscoveredTenant {
  tenant_id: string;
  tenant_field: string;
  source: string;
  last_seen_at: string;
}

export interface UserCredentialSummary {
  service: string;
  instance_id: string;
  username: string;
  has_secret: boolean;
  expires_at?: number | null;
  updated_at: number;
}

export interface AdminControlledSettingItem {
  key: string;
  category: string;
  value_display: string;
  is_sensitive: boolean;
  locked_for_analysts: boolean;
  configured: boolean;
  updated_by: string;
  updated_at: string;
}

export interface ConnectorSyncSourceResult {
  source: string;
  ok: boolean;
  synced: number;
  error?: string | null;
}

export interface SyncConnectorsReport {
  total_synced: number;
  tenants_discovered: number;
  sources: ConnectorSyncSourceResult[];
}

export interface KnowledgeDiscoveryReport {
  tenants_discovered: number;
  learnings_staged: number;
  sources: ConnectorSyncSourceResult[];
}

export interface ServiceNowEscalationRequest {
  alertId: string;
  table?: string;
  shortDescription: string;
  description: string;
  urgency?: string;
  impact?: string;
  confirmed?: boolean;
}

export interface ServiceNowEscalationResult {
  ok: boolean;
  sys_id: string;
  number: string;
  url: string;
  message: string;
}

export interface XMattersOnCallResponder {
  name: string;
  target_name: string;
  shift: string;
  escalation_order: number;
}

export interface XMattersOnCallResult {
  ok: boolean;
  group: string;
  responders: XMattersOnCallResponder[];
  message: string;
}

export interface XMattersPageRequest {
  alertId: string;
  targetGroup?: string;
  summary: string;
  priority: string;
  createIncident: boolean;
  confirmed?: boolean;
}

export interface XMattersPageResult {
  ok: boolean;
  id: string;
  status: string;
  message: string;
  on_call_summary: string;
}

export interface SlackChannelInfo {
  id: string;
  name: string;
  is_private: boolean;
}

export interface SlackChannelListResult {
  ok: boolean;
  channels: SlackChannelInfo[];
  message: string;
}

export interface SlackEscalateRequest {
  alertId: string;
  mode: "post_alert" | "create_war_room";
  channelId?: string;
  warRoomSlug?: string;
  topic?: string;
  inviteUsers?: string[];
  summary: string;
  confirmed?: boolean;
}

export interface SlackEscalateResult {
  ok: boolean;
  channel_id: string;
  channel_name: string;
  ts: string;
  message: string;
}

export interface GrafanaInstanceSummary {
  id: string;
  name: string;
  base_url: string;
  auth_mode: "bearer" | "basic" | string;
  username: string;
  org_id: string;
  default_loki_uid: string;
  default_prom_uid: string;
  loki_direct_url: string;
  enabled: boolean;
  has_token: boolean;
  has_password: boolean;
  secret_source: string;
}

export interface GrafanaInstanceInput {
  id: string;
  name: string;
  base_url: string;
  auth_mode: "bearer" | "basic" | string;
  username: string;
  org_id: string;
  default_loki_uid: string;
  default_prom_uid: string;
  loki_direct_url: string;
  enabled: boolean;
}

export interface GrafanaInstanceSecretInput {
  api_token?: string;
  password?: string;
  clear_token?: boolean;
  clear_password?: boolean;
}

export interface GrafanaInstanceTestResult {
  instance_id: string;
  name: string;
  base_url: string;
  ok: boolean;
  detail: string;
  error?: string | null;
  loki_datasources: number;
  prom_datasources: number;
  total_datasources: number;
}

export interface GrafanaConnectionTestReport {
  ok: boolean;
  results: GrafanaInstanceTestResult[];
}

export interface GrafanaDatasourceOption {
  uid: string;
  name: string;
  ds_type: string;
  is_default: boolean;
}

export interface IntegrationUserOption {
  id: string;
  username: string;
  display_name: string;
  email?: string | null;
  source: string;
}

export interface IntegrationUsersResponse {
  integration_id: string;
  users: IntegrationUserOption[];
  hydrated: boolean;
  source: string;
  error?: string | null;
}

export type CallerRole = "admin" | "tier2_analyst" | "analyst";
export type SettingScope = "personal" | "workspace" | "admin";

export interface BootstrapState {
  workspaces: WorkspaceProfile[];
  active_workspace: WorkspaceProfile;
  channels: Channel[];
  chat_groups?: ChatGroup[];
  queue_items: AlertQueueItem[];
  identity: AnalystIdentity;
  policy: AIPolicyConfig;
  preferences: AppPreferences;
  branding: UiBranding;
  settings: ConnectorSettings;
  active_runs: ActiveRunInfo[];
  configured_secrets?: string[];
  secret_sources?: Record<string, string>;
  db_controlled_count?: number;
  discovered_tenants?: DiscoveredTenant[];
  enabled_integrations?: string[];
  is_admin?: boolean;
  caller_role?: CallerRole;
}

export type ViewId = "free-chat" | "queue-chat" | "swarm" | "tools" | "settings" | "logs" | "knowledge";

export interface SettingCategoryInfo {
  id: string;
  label: string;
}

export interface SanitizedSettingItem {
  key: string;
  category: string;
  label: string;
  secret: boolean;
  value_type: string;
  value: string;
  configured: boolean;
  source: string;
  description: string;
  choices: string[];
  locked?: boolean;
  locked_for_analysts?: boolean;
  db_controlled?: boolean;
  updated_by?: string | null;
  updated_at?: string | null;
  scope?: SettingScope;
  privileged?: boolean;
}

export interface StructuredSettingsPayload {
  categories: SettingCategoryInfo[];
  settings: SanitizedSettingItem[];
  active_profile: string;
  target_profile: string;
  profiles: string[];
  settings_path: string;
  encryption_summary: string;
  db_backend?: "postgres" | "sqlite" | string;
  db_controlled_keys?: string[];
  db_controlled_count?: number;
  hydrated_secrets_count?: number;
  user_credentials?: UserCredentialSummary[];
  enabled_integrations?: string[];
  is_admin?: boolean;
  caller_role?: CallerRole;
}

export interface PendingTileTarget {
  scopeType: "channel" | "queue";
  scopeId: string;
  subId: string;
  title?: string;
}

export interface FocusedQueueContext {
  alertId: string;
  threadId: string;
  title: string;
  externalId?: string;
  severity?: string;
}

export interface FreeChatViewProps {
  channels: Channel[];
  chatGroups?: ChatGroup[];
  currentAnalystId?: string;
  activeThreadId: string;
  messages: ChatMessage[];
  liveStates: LiveChatState[];
  showThinking: boolean;
  showTools: boolean;
  showMatchedFindings: boolean;
  killSwitchEngaged: boolean;
  pendingKnowledgeCount: number;
  discoveredTenants?: DiscoveredTenant[];
  settings: ConnectorSettings;
  personas: Persona[];
  chatSkills?: ChatSkillDefinition[];
  activeRuns: ActiveRunInfo[];
  availableTools?: ToolDefinition[];
  enabledIntegrations?: string[];
  configuredSecrets?: string[];
  syncRevision?: number;
  toolConfigRevision?: number;
  pendingTileTarget?: PendingTileTarget | null;
  inlineError?: string | null;
  chatErrors?: Record<string, string>;
  onConsumePendingTile?: () => void;
  onFocusedQueueContextChange?: (ctx: FocusedQueueContext | null) => void;
  onReturnToQueue?: (ctx?: FocusedQueueContext | null) => void;
  onSelectThread: (id: string) => void;
  onNewThread: (groupId?: string | null) => void | Promise<Channel | void>;
  onDeleteThread?: (id: string) => Promise<void>;
  onClearThread?: (id: string) => Promise<void>;
  onDuplicateThread?: (id: string) => Promise<void>;
  onPinThread?: (id: string, pinned: boolean) => Promise<void>;
  onSendMessage: (prompt: string, opts?: ChatSendOptions) => void | Promise<void>;
  onSendScopedMessage?: (
    scopeType: "channel" | "queue",
    scopeId: string,
    subId: string,
    prompt: string,
    opts?: ChatSendOptions,
  ) => void | Promise<void>;
  onStopRun: (runId: string) => void | Promise<void>;
  onTyping: (active: boolean) => void;
  onScopedTyping?: (
    scopeType: "channel" | "queue",
    scopeId: string,
    subId: string,
    active: boolean,
  ) => void;
  onToggleVisibility: (key: "show_thinking" | "show_tools" | "show_matched_findings", val: boolean) => void;
  onBootstrapRefresh?: () => Promise<void> | void;
  onOpenView: (v: ViewId) => void;
  onEscalateToSwarm?: (ctx: import("./types/swarm").SwarmKickoffContext) => void;
  onPivotToOsint?: (indicator: string) => void;
  onInspectRunInLogs?: (runId?: string) => void;
  hideSidebar?: boolean;
  savedCommands?: SavedCommand[];
  onRecordSavedCommandUse?: (commandId: string) => void | Promise<void>;
  onOpenSavedCommandsModal?: () => void;
  pendingOpenSavedCommands?: boolean;
  onConsumeOpenSavedCommands?: () => void;
  isAdmin?: boolean;
  externalPersona?: Persona | null;
  externalPersonaId?: string | null;
  tenantId?: string;
  onTenantIdChange?: (tenantId: string) => void;
  onSavedCommandsChanged?: () => void | Promise<void>;
}

export interface QueueCloseoutViewProps {
  items: AlertQueueItem[];
  selectedAlert: AlertQueueItem | null;
  threads: AlertTriageThread[];
  activeThreadId: string;
  messages: ChatMessage[];
  liveStates: LiveChatState[];
  showThinking: boolean;
  showTools: boolean;
  showMatchedFindings: boolean;
  killSwitchEngaged: boolean;
  settings: ConnectorSettings;
  personas: Persona[];
  chatSkills?: ChatSkillDefinition[];
  activeRuns: ActiveRunInfo[];
  availableTools?: ToolDefinition[];
  enabledIntegrations?: string[];
  configuredSecrets?: string[];
  toolConfigRevision?: number;
  inlineError?: string | null;
  onSelectAlert: (alert: AlertQueueItem) => void;
  onCloseDrawer: () => void;
  onSelectThread: (threadId: string) => void;
  onCreateThread: () => void;
  onDeleteThread?: (threadId: string) => Promise<void>;
  onSendMessage: (prompt: string, opts?: ChatSendOptions) => void | Promise<void>;
  onStopRun: (runId: string) => void | Promise<void>;
  onTyping: (active: boolean) => void;
  onToggleVisibility: (key: "show_thinking" | "show_tools" | "show_matched_findings", val: boolean) => void;
  onCloseout: (alertId: string, status: string, disposition: string, comment: string) => Promise<void>;
  onAssignToSelf: (alertId: string) => Promise<void>;
  onPivotToHunt: (query: string) => Promise<void>;
  onTeachFromAlert: (entry: { tenantId: string; title: string; lesson: string }) => Promise<void>;
  onSynced: () => void | Promise<void>;
  onStatus?: (msg: string) => void;
  onOpenInTileWorkspace?: (alertId: string, threadId: string, title?: string) => void;
  onOpenView: (v: ViewId) => void;
  onEscalateToSwarm?: (ctx: import("./types/swarm").SwarmKickoffContext) => void;
  onPivotToOsint?: (indicator: string) => void;
  savedCommands?: SavedCommand[];
  onRecordSavedCommandUse?: (commandId: string) => void | Promise<void>;
  onOpenSavedCommandsModal?: () => void;
  currentAnalystId?: string;
  providers?: ProviderDescriptor[];
  queueUiPrefs?: QueueUiPrefs;
  onUpdateQueueUiPrefs?: (patch: Partial<QueueUiPrefs>) => void;
  triagingAlertIds?: ReadonlySet<string>;
  onRunAiTriage?: (alertId: string, force?: boolean) => Promise<AlertQueueItem | null>;
  onRefineCloseoutNote?: (
    alertId: string,
    currentNote: string,
    style: string,
    disposition: string,
  ) => Promise<string>;
  onExecuteProviderAction?: (args: {
    alertId: string;
    actionId: string;
    status: string;
    disposition: string;
    comment: string;
    teachKnowledge?: boolean;
    extraParams?: Record<string, unknown>;
  }) => Promise<CloseoutActionResult | null>;
  onBulkCloseout?: (args: {
    alertIds: string[];
    status?: string;
    disposition?: string;
    comment?: string;
    useAiDrafts?: boolean;
  }) => Promise<CloseoutActionResult[]>;
  onImportAlertPayload?: (args: {
    payload: string;
    formatHint?: string;
    providerId?: string;
    tenantId?: string;
    autoTriage?: boolean;
  }) => Promise<AlertQueueItem[]>;
  onSaveCustomProvider?: (config: CustomProviderConfig) => Promise<ProviderDescriptor | null>;
  onDeleteCustomProvider?: (providerId: string) => Promise<boolean | void>;
  onFindSimilarAlerts?: (alertId: string) => Promise<AlertQueueItem[]>;
  onRefreshProviders?: () => Promise<ProviderDescriptor[] | void>;
  onFetchAlertNotes?: (alertId: string) => Promise<AlertQueueItem | null>;
  onAddAlertNote?: (alertId: string, note: string) => Promise<CloseoutActionResult | null>;
}

export interface ThemeAppearanceControls {
  allThemes: import("./themes").ThemeDefinition[];
  followOsAppearance: boolean;
  preferredDarkTheme: string;
  preferredLightTheme: string;
  customSeed: import("./themes").CustomThemeSeed;
  onUpdateOsSync: (follow: boolean, darkId: string, lightId: string) => Promise<void>;
  onUpdateCustomSeed: (seed: import("./themes").CustomThemeSeed, activate?: boolean) => Promise<void>;
}

export interface SettingsViewProps {
  bootstrap?: BootstrapState;
  activeThemeId: string;
  themeControls?: ThemeAppearanceControls;
  preferences: AppPreferences;
  policy: AIPolicyConfig;
  branding: UiBranding;
  settings: ConnectorSettings;
  isAdmin?: boolean;
  personas?: Persona[];
  providers?: ProviderDescriptor[];
  uiZoom?: number;
  textScale?: number;
  initialSection?: string;
  initialIntegrationId?: string | null;
  navigationRevision?: number;
  onSelectTheme: (id: string) => void;
  onChangeUiZoom?: (zoom: number) => void;
  onChangeTextScale?: (scale: number) => void;
  onResetDisplayScale?: () => void;
  onSaveDesktopPrefs: (prefs: AppPreferences) => Promise<boolean | void>;
  onSettingsUpdated: () => Promise<void>;
  onBootstrapUpdated?: (next: BootstrapState) => void;
  onRefreshPersonas?: () => Promise<void>;
  onSaveCustomProvider?: (config: CustomProviderConfig) => Promise<ProviderDescriptor | null>;
  onDeleteCustomProvider?: (providerId: string) => Promise<boolean | void>;
  onToggleKillSwitch?: (engaged: boolean) => void;
  onStatus?: (msg: string) => void;
}

export interface ForensicLogsViewProps {
  timezone: string;
  runIdFilter?: string;
  onClearRunFilter?: () => void;
}

export interface KnowledgeViewProps {
  policy: AIPolicyConfig;
  discoveredTenants?: DiscoveredTenant[];
  isAdmin?: boolean;
  timezone?: string;
  onUpdatePolicy: (next: AIPolicyConfig) => Promise<void>;
  onRefreshBootstrap: () => Promise<void>;
  onStatus: (msg: string) => void;
  onOpenView: (v: ViewId) => void;
  onOpenAlert?: (alertId: string) => void;
  onPivotToOsint?: (indicator: string) => void;
  onUseInThreatHunt?: (lessonText: string) => Promise<void>;
}

export type IpcErrorCode = "validation" | "permission_denied" | "not_found" | "conflict" | "upstream" | "internal";

export interface IpcError {
  code: IpcErrorCode;
  message: string;
}

export type ChatStreamEvent =
  | { type: "thinking"; data: string }
  | { type: "token"; data: string }
  | { type: "tool_trace"; data: ToolTrace }
  | { type: "matched_finding"; data: string }
  | { type: "sigma_card"; data: SigmaEmbedCard }
  | { type: "done"; data: ChatMessage }
  | { type: "error"; data: IpcError };

