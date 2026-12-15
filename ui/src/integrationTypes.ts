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
