export interface ServiceNowIncidentRecord {
  sys_id: string;
  number: string;
  table: string;
  short_description: string;
  description: string;
  state: string;
  state_label: string;
  priority: string;
  impact: string;
  urgency: string;
  category: string;
  assignment_group: string;
  assigned_to: string;
  caller_id: string;
  cmdb_ci: string;
  company: string;
  close_code: string;
  close_notes: string;
  created_on: string;
  updated_on: string;
  url: string;
  subcategory?: string;
  contact_type?: string;
  account?: string;
  contact?: string;
  product?: string;
  resolution_code?: string;
  request_number?: string;
  cat_item?: string;
  requested_for?: string;
  stage?: string;
}

export interface ServiceNowJournalEntry {
  sys_id: string;
  element: string;
  value: string;
  created_by: string;
  created_on: string;
}

export interface ServiceNowAttachment {
  sys_id: string;
  file_name: string;
  table_name: string;
  table_sys_id: string;
  content_type: string;
  size_bytes: number;
}

export interface ServiceNowSearchResult {
  ok: boolean;
  table: string;
  records: ServiceNowIncidentRecord[];
  message: string;
}

export interface ServiceNowRecordDetailResult {
  ok: boolean;
  table: string;
  record: ServiceNowIncidentRecord | null;
  journal_entries: ServiceNowJournalEntry[];
  attachments: ServiceNowAttachment[];
  message: string;
}

export interface ServiceNowCreateInput {
  table?: string;
  short_description: string;
  description: string;
  work_notes?: string;
  comments?: string;
  account_sys_id?: string;
  contact_sys_id?: string;
  caller_sys_id?: string;
  requested_for_sys_id?: string;
  product_sys_id?: string;
  cmdb_ci_sys_id?: string;
  assignment_group_sys_id?: string;
  assigned_to_sys_id?: string;
  category?: string;
  subcategory?: string;
  contact_type?: string;
  priority?: string;
  urgency?: string;
  impact?: string;
  cat_item_sys_id?: string;
  extra_fields?: Record<string, string>;
  confirmed_snow?: boolean;
  confirmed_customer_visible?: boolean;
}

export interface ServiceNowCreateRecordResult {
  ok: boolean;
  table: string;
  sys_id: string;
  number: string;
  request_number: string;
  url: string;
  message: string;
}

export interface ServiceNowUpdateInput {
  table?: string;
  sys_id: string;
  state?: string;
  disposition?: string;
  assigned_to?: string;
  assignment_group?: string;
  work_notes?: string;
  comments?: string;
  close_code?: string;
  close_notes?: string;
  extra_fields?: Record<string, string>;
  confirmed_customer_visible?: boolean;
  confirmed_snow?: boolean;
}

export interface ServiceNowUpdateRecordResult {
  ok: boolean;
  record: {
    sys_id: string;
    number: string;
    table: string;
    state: string;
    assigned_to: string;
    assignment_group: string;
    url: string;
  } | null;
  message: string;
}

export interface SalesforceInstanceSummary {
  id: string;
  name: string;
  api_url: string;
  login_url: string;
  web_base_url: string;
  api_version: string;
  auth_mode: string;
  client_id: string;
  username: string;
  enabled: boolean;
  has_client_secret: boolean;
  has_password: boolean;
  has_refresh_token: boolean;
  has_access_token: boolean;
  secret_source: string;
}

export interface SalesforceInstanceInput {
  id: string;
  name: string;
  api_url: string;
  login_url: string;
  web_base_url: string;
  api_version: string;
  auth_mode: string;
  client_id: string;
  username: string;
  enabled: boolean;
}

export interface SalesforceInstanceSecretInput {
  client_secret?: string;
  password?: string;
  security_token?: string;
  refresh_token?: string;
  access_token?: string;
  clear_client_secret?: boolean;
  clear_password?: boolean;
  clear_security_token?: boolean;
  clear_refresh_token?: boolean;
  clear_access_token?: boolean;
}

export interface SalesforceInstanceTestResult {
  instance_id: string;
  name: string;
  api_url: string;
  ok: boolean;
  detail: string;
  error: string | null;
}

export interface SalesforceConnectionTestReport {
  ok: boolean;
  results: SalesforceInstanceTestResult[];
}

export interface SalesforceUser {
  id: string;
  name: string;
  email: string;
  username: string;
  is_active: boolean;
}

export interface SalesforceQueue {
  id: string;
  name: string;
  developer_name: string;
  email: string;
}

export interface SalesforceAccount {
  id: string;
  name: string;
  account_type: string;
  industry: string;
  account_number: string;
  website: string;
}

export interface SalesforceContact {
  id: string;
  name: string;
  email: string;
  account_id: string;
  title: string;
}

export interface SalesforcePicklistValue {
  value: string;
  label: string;
  active: boolean;
  default_value: boolean;
}

export interface SalesforceCasePicklists {
  status: SalesforcePicklistValue[];
  priority: SalesforcePicklistValue[];
  origin: SalesforcePicklistValue[];
  case_type: SalesforcePicklistValue[];
  reason: SalesforcePicklistValue[];
  record_types: Array<{
    record_type_id: string;
    name: string;
    developer_name: string;
    available: boolean;
    default_record_type_mapping: boolean;
  }>;
}

export interface SalesforceHydrationBundle {
  instance_id: string;
  hydrated_at: string;
  users: SalesforceUser[];
  queues: SalesforceQueue[];
  accounts: SalesforceAccount[];
  contacts: SalesforceContact[];
  picklists: SalesforceCasePicklists;
  warnings: string[];
}

export interface SalesforceCase {
  id: string;
  case_number: string;
  subject: string;
  description: string;
  status: string;
  priority: string;
  origin: string;
  case_type: string;
  reason: string;
  owner_id: string;
  owner_name: string;
  account_id: string;
  account_name: string;
  contact_id: string;
  contact_name: string;
  created_date: string;
  last_modified_date: string;
  is_closed: boolean;
  web_url: string | null;
}

export interface SalesforceCaseComment {
  id: string;
  parent_id: string;
  comment_body: string;
  is_published: boolean;
  created_by_id: string;
  created_by_name: string;
  created_date: string;
}

export interface SalesforceCaseDetail {
  case: SalesforceCase;
  comments: SalesforceCaseComment[];
}

export interface SalesforceCaseFilter {
  status?: string;
  priority?: string;
  owner_id?: string;
  account_id?: string;
  case_type?: string;
  origin?: string;
  created_after?: string;
  created_before?: string;
  keyword?: string;
  limit?: number;
}

export interface SalesforceCreateCaseRequest {
  subject: string;
  description: string;
  status?: string;
  priority?: string;
  origin?: string;
  case_type?: string;
  reason?: string;
  account_id?: string;
  contact_id?: string;
  owner_id?: string;
  record_type_id?: string;
  extra_fields?: Record<string, unknown>;
}

export interface SalesforceUpdateCaseRequest {
  subject?: string;
  description?: string;
  status?: string;
  priority?: string;
  case_type?: string;
  reason?: string;
  owner_id?: string;
  resolution_summary?: string;
  extra_fields?: Record<string, unknown>;
}

export interface SalesforceAddCommentRequest {
  case_id: string;
  comment_body: string;
  is_published: boolean;
}

export interface SalesforceCreatedRecord {
  id: string;
  success: boolean;
  web_url: string | null;
}

export interface SalesforceAssignCaseResult {
  case_id: string;
  owner_id: string;
  resolved_via_identity: boolean;
}

export interface SalesforceEscalateAndCloseInput {
  alert_id: string;
  instance_id?: string | null;
  subject: string;
  description: string;
  priority?: string | null;
  case_type?: string | null;
  origin?: string | null;
  account_id?: string | null;
  contact_id?: string | null;
  owner_id?: string | null;
  ai_description?: string | null;
  close_source: boolean;
  source_action_id?: string | null;
  source_status?: string | null;
  source_disposition?: string | null;
  confirmed_salesforce?: boolean;
  confirmed_source?: boolean;
}

export interface SalesforceEscalateAndCloseResult {
  ok: boolean;
  salesforce_ok: boolean;
  case_id: string;
  case_url: string;
  instance_id: string;
  closing_note: string;
  source_closed: boolean;
  source_synced: boolean;
  source_message: string;
  message: string;
}
