export type ServiceNowRecordTable =
  | "sn_customerservice_case"
  | "sc_req_item"
  | "incident"
  | "sn_si_incident";

export interface ServiceNowAccountOption {
  sys_id: string;
  name: string;
  number: string;
  source_table: string;
}

export interface ServiceNowContactOption {
  sys_id: string;
  name: string;
  email: string;
  title: string;
  phone: string;
  account_sys_id: string;
  account_name: string;
  source_table: string;
}

export interface ServiceNowProductOption {
  sys_id: string;
  name: string;
  model_number: string;
  manufacturer: string;
  class_name: string;
}

export interface ServiceNowGroupOption {
  sys_id: string;
  name: string;
  description: string;
}

export interface ServiceNowAssigneeOption {
  sys_id: string;
  name: string;
  email: string;
  title: string;
}

export interface ServiceNowCiOption {
  sys_id: string;
  name: string;
  fqdn: string;
  ip_address: string;
  class_name: string;
}

export interface ServiceNowCatalogItemOption {
  sys_id: string;
  name: string;
  short_description: string;
  category: string;
}

export interface ServiceNowChoiceOption {
  value: string;
  label: string;
  dependent_value: string;
}

export interface ServiceNowHydrateRequest {
  table?: string;
  query?: string;
  accountSysId?: string;
  limit?: number;
}

export interface ServiceNowHydrateOptionsResult {
  ok: boolean;
  table: string;
  accounts: ServiceNowAccountOption[];
  contacts: ServiceNowContactOption[];
  products: ServiceNowProductOption[];
  groups: ServiceNowGroupOption[];
  assignees: ServiceNowAssigneeOption[];
  cis: ServiceNowCiOption[];
  catalog_items: ServiceNowCatalogItemOption[];
  choices: Record<string, ServiceNowChoiceOption[]>;
  warnings: string[];
  message: string;
}

export interface ServiceNowCatalogVariableChoice {
  value: string;
  label: string;
}

export interface ServiceNowCatalogVariable {
  name: string;
  label: string;
  field_type: string;
  mandatory: boolean;
  default_value: string;
  reference: string;
  choices: ServiceNowCatalogVariableChoice[];
}

export interface ServiceNowCatalogItemDetailResult {
  ok: boolean;
  sys_id: string;
  name: string;
  short_description: string;
  variables: ServiceNowCatalogVariable[];
  message: string;
}

export interface ServiceNowEscalateAndCloseRequest {
  alertId: string;
  table: ServiceNowRecordTable;
  shortDescription: string;
  description: string;
  aiDescription?: string;
  workNotes?: string;
  accountSysId?: string;
  contactSysId?: string;
  callerSysId?: string;
  requestedForSysId?: string;
  productSysId?: string;
  cmdbCiSysId?: string;
  assignmentGroupSysId?: string;
  assignedToSysId?: string;
  category?: string;
  subcategory?: string;
  contactType?: string;
  urgency?: string;
  impact?: string;
  catItemSysId?: string;
  changeType?: string;
  justification?: string;
  backoutPlan?: string;
  implementationPlan?: string;
  testPlan?: string;
  riskImpactAnalysis?: string;
  catalogVariables?: Record<string, string>;
  extraFields?: Record<string, string>;
  closeSource: boolean;
  sourceActionId?: string;
  sourceStatus?: string;
  sourceDisposition?: string;
  confirmedSnow?: boolean;
  confirmedSource?: boolean;
}

export interface SnowEscalateAndCloseInput {
  alert_id: string;
  table: ServiceNowRecordTable;
  short_description: string;
  description: string;
  ai_description?: string;
  work_notes?: string;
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
  urgency?: string;
  impact?: string;
  cat_item_sys_id?: string;
  change_type?: string;
  justification?: string;
  backout_plan?: string;
  implementation_plan?: string;
  test_plan?: string;
  risk_impact_analysis?: string;
  catalog_variables?: Record<string, string>;
  extra_fields?: Record<string, string>;
  close_source: boolean;
  source_action_id?: string;
  source_status?: string;
  source_disposition?: string;
  confirmed_snow?: boolean;
  confirmed_source?: boolean;
}

export interface ServiceNowEscalateAndCloseResult {
  ok: boolean;
  snow_ok: boolean;
  snow_table: string;
  snow_sys_id: string;
  snow_number: string;
  snow_request_number: string;
  snow_url: string;
  closing_note: string;
  source_closed: boolean;
  source_synced: boolean;
  source_message: string;
  message: string;
}
