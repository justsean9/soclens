export interface NotificationTargetSummary {
  id: string;
  name: string;
  platform: string;
  delivery_mode: string;
  configured: boolean;
  enabled: boolean;
  has_webhook?: boolean;
  has_bot_token?: boolean;
}

export interface NotificationTargetListResult {
  ok: boolean;
  targets: NotificationTargetSummary[];
  message: string;
}

export interface NotificationDispatchResult {
  ok: boolean;
  platform: string;
  target_id: string;
  delivery_mode: string;
  message_id: string;
  status_code: number;
  message: string;
}

export interface SlackField {
  label: string;
  value: string;
  short?: boolean;
}

export interface SlackNotificationLink {
  label: string;
  url: string;
}

export interface SlackNotificationRequest {
  target_id?: string | null;
  channel_id?: string | null;
  prefer_webhook?: boolean;
  title: string;
  severity: string;
  source: string;
  tenant: string;
  status: string;
  verdict: string;
  summary: string;
  entities: string[];
  fields?: SlackField[];
  links?: SlackNotificationLink[];
  thread_ts?: string | null;
}

export type TeamsDeliveryMode = "workflow_webhook" | "legacy_connector" | "graph_api";

export interface TeamsFact {
  name: string;
  value: string;
}

export interface TeamsNotificationLink {
  title: string;
  url: string;
}

export interface TeamsNotificationRequest {
  target_id?: string | null;
  delivery_mode_override?: TeamsDeliveryMode | null;
  team_id_override?: string | null;
  channel_id_override?: string | null;
  title: string;
  severity: string;
  source: string;
  tenant: string;
  status: string;
  verdict: string;
  summary: string;
  entities: string[];
  facts?: TeamsFact[];
  links?: TeamsNotificationLink[];
}

export interface RoutingAlertContext {
  alert_id: string;
  fingerprint: string;
  source: string;
  tenant: string;
  severity: string;
  verdict: string;
}

export interface MatchedNotificationRoute {
  rule_id: string;
  rule_name: string;
  platform: string;
  target_id: string;
  cooldown_secs: number;
}

export interface NotificationRoutingEvalResult {
  ok: boolean;
  kill_switch_engaged: boolean;
  matched: MatchedNotificationRoute[];
  message: string;
}

export interface WebhookTargetSummary {
  id: string;
  name: string;
  kind: string;
  url: string;
  method: string;
  auth_mode: string;
  auth_header_name: string;
  username: string;
  signature_header: string;
  custom_headers: Array<[string, string]>;
  payload_template: string | null;
  default_recipients: string;
  allow_private_network: boolean;
  allow_insecure_http: boolean;
  timeout_secs: number;
  max_retries: number;
  enabled: boolean;
  has_auth_token: boolean;
  has_password: boolean;
  has_signing_secret: boolean;
  has_signed_url: boolean;
  secret_source: string;
}

export interface WebhookTargetInput {
  id: string;
  name: string;
  kind: string;
  url: string;
  method: string;
  auth_mode: string;
  auth_header_name: string;
  username: string;
  signature_header: string;
  custom_headers: Array<[string, string]>;
  payload_template: string | null;
  default_recipients: string;
  allow_private_network: boolean;
  allow_insecure_http: boolean;
  timeout_secs: number;
  max_retries: number;
  enabled: boolean;
}

export interface WebhookTargetSecretInput {
  auth_token?: string;
  password?: string;
  signing_secret?: string;
  signed_url?: string;
  clear_auth_token?: boolean;
  clear_password?: boolean;
  clear_signing_secret?: boolean;
  clear_signed_url?: boolean;
}

export interface NotificationRule {
  id: string;
  name: string;
  enabled: boolean;
  target_ids: string[];
  sources: string[];
  tenants: string[];
  min_severity: string;
  verdicts: string[];
  cooldown_secs: number;
}

export interface NotificationContext {
  event_key: string;
  source: string;
  tenant: string;
  severity: string;
  title: string;
  entities: string[];
  summary: string;
  analyst: string;
  deep_link: string;
  recipients: string[];
  priority?: string | null;
  verdict?: string | null;
  extra?: Record<string, unknown>;
}

export interface WebhookDeliveryResult {
  ok: boolean;
  target_id: string;
  target_name: string;
  status_code: number;
  attempts: number;
  signed: boolean;
  signature_header: string | null;
  request_id: string;
  detail: string;
  payload_preview: string;
}

export interface RuleMatchDecision {
  rule_id: string;
  target_ids: string[];
  suppressed_reason: string | null;
}

export interface RuleEvaluationReport {
  kill_switch_active: boolean;
  decisions: RuleMatchDecision[];
  deliveries: WebhookDeliveryResult[];
}

export interface XMattersRecipientItem {
  id: string;
  target_name: string;
  kind: string;
  detail: string;
}

export interface XMattersRecipientsResult {
  ok: boolean;
  recipients: XMattersRecipientItem[];
  message: string;
}
