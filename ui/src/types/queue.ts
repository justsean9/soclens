import type { AlertQueueItem } from "../types";

export type AlertSourceId = string;

export type AlertCategory =
  | "siem"
  | "edr"
  | "email_security"
  | "threat_intel"
  | "itsm"
  | "incident_response"
  | "collaboration"
  | "identity"
  | "network_edge"
  | "appsec"
  | "cloud"
  | "vuln_mgmt"
  | "observability"
  | "demo"
  | "custom"
  | string;

export type UiCardType =
  | "siem_notable"
  | "endpoint_process"
  | "email_security"
  | "threat_intel"
  | "generic_kv"
  | string;

export interface TriageReasoningStep {
  label: string;
  outcome: "pass" | "fail" | "warn" | "info" | string;
  detail: string;
}

export interface AiTriageAssessment {
  status: "untriaged" | "triaging" | "ready" | "error" | string;
  verdict:
    | "true_positive"
    | "false_positive"
    | "benign_positive"
    | "suspicious"
    | "inconclusive"
    | string;
  confidence: number;
  executive_summary: string;
  reasoning_steps: TriageReasoningStep[];
  recommended_disposition: string;
  recommended_status?: string;
  recommended_action_id?: string | null;
  recommended_actions: string[];
  draft_closeout_note: string;
  matched_memory_ids: string[];
  similar_alert_ids: string[];
  triaged_at?: string | null;
}

export interface EmailAuthResults {
  spf: string;
  dkim: string;
  dmarc: string;
}

export interface EmailAttachment {
  filename: string;
  content_type: string;
  size_bytes?: number | null;
  sha256: string;
  verdict: string;
}

export interface EmailLink {
  display_url: string;
  final_domain: string;
  domain_age_days?: number | null;
  verdict: string;
  detections: string;
}

export interface EmailEvidence {
  message_id?: string | null;
  sender_email: string;
  sender_display_name?: string | null;
  sender_domain?: string | null;
  return_path?: string | null;
  reply_to?: string | null;
  recipients: string[];
  cc: string[];
  subject: string;
  auth: EmailAuthResults;
  threat_type?: string | null;
  detecting_engine?: string | null;
  quarantine_status?: string | null;
  pab_reported: boolean;
  is_simulated_phish: boolean;
  attachments: EmailAttachment[];
  links: EmailLink[];
  headers: Array<[string, string]>;
  body_preview?: string | null;
}

export interface EndpointEvidence {
  hostname?: string | null;
  agent_id?: string | null;
  os_name?: string | null;
  os?: string | null;
  site_name?: string | null;
  username?: string | null;
  user?: string | null;
  process_name?: string | null;
  parent_process?: string | null;
  command_line?: string | null;
  file_path?: string | null;
  sha256?: string | null;
  sha1?: string | null;
  mitigation_status?: string | null;
  classification?: string | null;
  agent_version?: string | null;
  network_status?: string | null;
  is_isolated?: boolean;
  process_tree?: string[];
}

export interface NetworkEvidence {
  src_ip?: string | null;
  src_port?: number | null;
  src_host?: string | null;
  dest_ip?: string | null;
  dest_port?: number | null;
  dest_host?: string | null;
  protocol?: string | null;
  direction?: string | null;
  action?: string | null;
  bytes_out?: number | null;
  bytes_in?: number | null;
  event_count?: number | null;
  dest_domain?: string | null;
  rule_name?: string | null;
  search_name?: string | null;
  mitre_techniques?: string[];
}

export interface EvidenceFact {
  label: string;
  value: string;
  group: string;
}

export interface NormalizedObservable {
  kind: string;
  value: string;
  role: string;
  reputation?: string | null;
  detail?: string | null;
}

export interface NormalizedAlertEvidence {
  ui_card_type: UiCardType;
  email?: EmailEvidence | null;
  endpoint?: EndpointEvidence | null;
  network?: NetworkEvidence | null;
  facts: EvidenceFact[];
  observables: NormalizedObservable[];
}

export interface AlertNote {
  id: string;
  text: string;
  title?: string;
  author: string;
  created_at: string;
  source?: string;
  kind?: string;
}

export interface ProviderOption {
  value: string;
  label: string;
  is_closed?: boolean;
  is_custom?: boolean;
  is_default?: boolean;
  description?: string;
  rank?: number;
}

export interface ProviderDispositionOption {
  value: string;
  label: string;
  tone: "danger" | "ok" | "warn" | "neutral" | string;
  is_default?: boolean;
  description?: string;
}

export interface ProviderActionSpec {
  id: string;
  label: string;
  kind: "closeout" | "remediation" | "enrichment" | string;
  risk_level: "safe" | "moderate" | "destructive" | string;
  default_status: string;
  default_disposition: string;
  requires_note: boolean;
  requires_confirmation: boolean;
  confirmation_hint: string;
}

export interface ProviderDescriptor {
  id: AlertSourceId;
  display_name: string;
  short_badge: string;
  category: AlertCategory;
  ui_card_type: UiCardType;
  accent_color: string;
  builtin: boolean;
  configured: boolean;
  supports_polling: boolean;
  supports_writeback: boolean;
  statuses: ProviderOption[];
  dispositions: ProviderDispositionOption[];
  actions: ProviderActionSpec[];
  allowed_transitions?: Record<string, string[]>;
  require_disposition_on_close?: boolean;
  default_disposition?: string;
  workflow_enforced?: boolean;
}

export interface CustomProviderFieldMap {
  external_id?: string;
  title?: string;
  severity?: string;
  tenant_id?: string;
  sender?: string;
  recipients?: string;
  subject?: string;
  summary?: string;
  status?: string;
  occurred_at?: string;
  entities?: string;
}

export interface CustomProviderConfig {
  id: string;
  display_name: string;
  short_badge: string;
  category: AlertCategory;
  ui_card_type: UiCardType;
  accent_color: string;
  poll_url: string;
  auth_header: string;
  auth_secret_key: string;
  items_path: string;
  field_map: CustomProviderFieldMap;
  default_disposition: string;
}

export interface CloseoutActionResult {
  alert: AlertQueueItem;
  upstream_synced: boolean;
  upstream_message: string;
  learning_created: boolean;
}

export interface SplunkEsUser {
  username: string;
  realname: string;
  email: string;
  roles: string[];
}

export type QueueViewMode = "table" | "split";

export type QueueGroupBy =
  | "none"
  | "clusters"
  | "site"
  | "site_prefix"
  | "tenant"
  | "source"
  | "severity"
  | "status"
  | "entity"
  | "verdict"
  | "rule"
  | "owner";

export type QueueSortBy =
  | "time"
  | "source"
  | "severity"
  | "tenant"
  | "rule"
  | "status"
  | "assignee"
  | "verdict";

export interface QueueGroupSummary {
  key: string;
  label: string;
  sublabel?: string;
  count: number;
  worstSeverity: string;
  verdictSummary?: string;
  singleTenant: boolean;
  fpReviewCount: number;
  canCorrelate: boolean;
}

export type QueueAiBucket = "safe_close" | "threats" | "needs_review";

export interface QueuePreset {
  id: string;
  label: string;
  description?: string;
  builtin?: boolean;
  sources?: string[];
  categories?: string[];
  severities?: string[];
  statuses?: string[];
  verdicts?: string[];
  onlyAiReady?: boolean;
  onlyMine?: boolean;
  onlyClosed?: boolean;
  searchQuery?: string;
  groupBy?: QueueGroupBy;
  aiBucket?: QueueAiBucket;
}

export type QueueCopilotMode = "floating" | "docked" | "embedded";

export type QueueDensity = "compact" | "comfortable" | "spacious";

export interface QueueFloatingRect {
  x: number;
  y: number;
  width: number;
  height: number;
}

export type QueueColKey =
  | "time"
  | "id"
  | "source"
  | "severity"
  | "tenant"
  | "rule"
  | "notes"
  | "assignee"
  | "status"
  | "entities"
  | "verdict";

export interface CustomCloseButton {
  id: string;
  providerId: string;
  label: string;
  status: string;
  disposition: string;
  defaultNote?: string;
  tone?: "danger" | "ok" | "warn" | "neutral";
}

export interface QueueUiPrefs {
  copilotMode: QueueCopilotMode;
  copilotOpen: boolean;
  copilotMinimized: boolean;
  copilotExpanded: boolean;
  copilotPinned: boolean;
  copilotDockWidth: number;
  inspectorWidthPct: number;
  density: QueueDensity;
  autoAdvanceOnClose: boolean;
  floatingRect: QueueFloatingRect;
  activePresetId: string;
  customPresets?: QueuePreset[];
  visibleCols?: Record<string, boolean>;
  columnOrder?: QueueColKey[];
  customCloseButtons?: CustomCloseButton[];
}

export interface CloseoutSnippet {
  id: string;
  label: string;
  disposition?: string;
  text: string;
}

export interface SampleIngestPayload {
  id: string;
  label: string;
  providerId: string;
  formatHint: "json" | "eml" | "cef" | "auto";
  description: string;
  payload: string;
}

export type FieldTargetSection =
  | "overview"
  | "telemetry"
  | "entities"
  | "risk_mitre"
  | "compliance"
  | "custom_pinned"
  | "hidden_internal";

export type FieldSemanticType =
  | "plain"
  | "badge"
  | "ioc_ip"
  | "ioc_domain"
  | "ioc_user"
  | "ioc_host"
  | "ioc_hash"
  | "ioc_url"
  | "tenant"
  | "query"
  | "timestamp"
  | "ticket_ref"
  | "json_block";

export interface ProviderFieldMapping {
  id: string;
  provider_id: string;
  field_path: string;
  display_label: string;
  target_section: FieldTargetSection | string;
  semantic_type: FieldSemanticType | string;
  description: string;
  locked_for_analysts: boolean;
  created_by: string;
  updated_by: string;
  created_at: string;
  updated_at: string;
}

export interface UpsertProviderFieldMappingInput {
  id?: string;
  provider_id: string;
  field_path: string;
  display_label: string;
  target_section: FieldTargetSection | string;
  semantic_type: FieldSemanticType | string;
  description?: string;
  locked_for_analysts?: boolean;
}
