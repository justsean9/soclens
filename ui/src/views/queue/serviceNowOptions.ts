import type {
  AlertQueueItem,
  ProviderActionSpec,
  ProviderDescriptor,
  ServiceNowCatalogVariable,
  ServiceNowChoiceOption,
  ServiceNowEscalateAndCloseRequest,
  ServiceNowRecordTable,
} from "../../types";
import { matchProviderDispositionValue, matchProviderStatusValue } from "../../lib/alertProviders";

export interface ServiceNowTableTabSpec {
  table: ServiceNowRecordTable;
  label: string;
  shortLabel: string;
  numberPlaceholder: string;
  personLabel: string;
  submitNoun: string;
  requiresConfirmation: boolean;
}

export const SERVICENOW_TABLE_TABS: ServiceNowTableTabSpec[] = [
  {
    table: "sn_customerservice_case",
    label: "CSM Case",
    shortLabel: "Case",
    numberPlaceholder: "<CS NUMBER>",
    personLabel: "Contact",
    submitNoun: "CSM Case",
    requiresConfirmation: false,
  },
  {
    table: "sc_req_item",
    label: "RITM",
    shortLabel: "RITM",
    numberPlaceholder: "<RITM NUMBER>",
    personLabel: "Requested For",
    submitNoun: "RITM",
    requiresConfirmation: false,
  },
  {
    table: "incident",
    label: "ITSM Incident",
    shortLabel: "Incident",
    numberPlaceholder: "<INC NUMBER>",
    personLabel: "Caller",
    submitNoun: "Incident",
    requiresConfirmation: false,
  },
  {
    table: "sn_si_incident",
    label: "SecOps SIR",
    shortLabel: "SIR",
    numberPlaceholder: "<SIR NUMBER>",
    personLabel: "Caller",
    submitNoun: "SecOps SIR",
    requiresConfirmation: true,
  },
];

export const FALLBACK_CATEGORIES_BY_TABLE: Record<ServiceNowRecordTable, ServiceNowChoiceOption[]> = {
  sn_customerservice_case: [
    { value: "security", label: "Security", dependent_value: "" },
    { value: "product", label: "Product", dependent_value: "" },
    { value: "technical", label: "Technical", dependent_value: "" },
    { value: "inquiry", label: "Inquiry", dependent_value: "" },
  ],
  sc_req_item: [
    { value: "security", label: "Security", dependent_value: "" },
    { value: "access", label: "Access", dependent_value: "" },
    { value: "technical", label: "Technical", dependent_value: "" },
    { value: "inquiry", label: "Inquiry", dependent_value: "" },
  ],
  incident: [
    { value: "security", label: "Security", dependent_value: "" },
    { value: "software", label: "Software", dependent_value: "" },
    { value: "hardware", label: "Hardware", dependent_value: "" },
    { value: "network", label: "Network", dependent_value: "" },
    { value: "inquiry", label: "Inquiry / Help", dependent_value: "" },
  ],
  sn_si_incident: [
    { value: "security", label: "Security", dependent_value: "" },
    { value: "malware", label: "Malware / C2", dependent_value: "" },
    { value: "phishing", label: "Phishing / BEC", dependent_value: "" },
    { value: "unauthorized_access", label: "Unauthorized Access", dependent_value: "" },
  ],
};

export const FALLBACK_SUBCATEGORIES: ServiceNowChoiceOption[] = [
  { value: "malware_c2", label: "Malware / C2", dependent_value: "security" },
  { value: "phishing", label: "Phishing / BEC", dependent_value: "security" },
  { value: "credential_access", label: "Credential Access", dependent_value: "security" },
  { value: "product_issue", label: "Product Issue", dependent_value: "product" },
  { value: "detection_tuning", label: "Detection Tuning", dependent_value: "technical" },
  { value: "general_inquiry", label: "General Inquiry", dependent_value: "inquiry" },
];

export const FALLBACK_CONTACT_TYPES: ServiceNowChoiceOption[] = [
  { value: "alert", label: "Alert / SIEM", dependent_value: "" },
  { value: "email", label: "Email", dependent_value: "" },
  { value: "phone", label: "Phone", dependent_value: "" },
  { value: "self-service", label: "Self-Service", dependent_value: "" },
  { value: "web", label: "Web", dependent_value: "" },
];

export const FALLBACK_URGENCY_CHOICES: ServiceNowChoiceOption[] = [
  { value: "1", label: "1 - Critical", dependent_value: "" },
  { value: "2", label: "2 - High", dependent_value: "" },
  { value: "3", label: "3 - Medium", dependent_value: "" },
  { value: "4", label: "4 - Low", dependent_value: "" },
  { value: "5", label: "5 - Planning", dependent_value: "" },
];

export const FALLBACK_IMPACT_CHOICES: ServiceNowChoiceOption[] = [
  { value: "1", label: "1 - Critical / Enterprise", dependent_value: "" },
  { value: "2", label: "2 - High / Site", dependent_value: "" },
  { value: "3", label: "3 - Medium / User", dependent_value: "" },
  { value: "4", label: "4 - Low", dependent_value: "" },
  { value: "5", label: "5 - Informational", dependent_value: "" },
];

export function getTableTabSpec(table: ServiceNowRecordTable): ServiceNowTableTabSpec {
  return SERVICENOW_TABLE_TABS.find((t) => t.table === table) ?? SERVICENOW_TABLE_TABS[0];
}

export function resolveCategoryChoices(
  choices: Record<string, ServiceNowChoiceOption[]> | undefined,
  table: ServiceNowRecordTable,
): ServiceNowChoiceOption[] {
  const live = choices?.category;
  return Array.isArray(live) && live.length > 0 ? live : FALLBACK_CATEGORIES_BY_TABLE[table];
}

export function resolveSubcategoryChoices(
  choices: Record<string, ServiceNowChoiceOption[]> | undefined,
  selectedCategory: string,
): ServiceNowChoiceOption[] {
  const live = choices?.subcategory;
  const pool = Array.isArray(live) && live.length > 0 ? live : FALLBACK_SUBCATEGORIES;
  const cat = selectedCategory.trim().toLowerCase();
  if (!cat) return pool;
  const dependent = pool.filter(
    (c) => c.dependent_value.trim().toLowerCase() === cat,
  );
  if (dependent.length === 0) return pool;
  const globalItems = pool.filter((c) => !c.dependent_value.trim());
  return [...dependent, ...globalItems];
}

export function resolveChoiceList(
  choices: Record<string, ServiceNowChoiceOption[]> | undefined,
  key: string,
  fallback: ServiceNowChoiceOption[],
): ServiceNowChoiceOption[] {
  const live = choices?.[key];
  return Array.isArray(live) && live.length > 0 ? live : fallback;
}

export function buildDefaultAiDescription(alert: AlertQueueItem, closeoutNote?: string): string {
  return (
    alert.ai_triage?.executive_summary?.trim() ||
    alert.ai_triage?.draft_closeout_note?.trim() ||
    (closeoutNote ?? "").trim() ||
    alert.summary?.trim() ||
    alert.title?.trim() ||
    ""
  );
}

export function buildClosingNotePreview(
  aiDescription: string,
  table: ServiceNowRecordTable,
  ticketNumber?: string,
): string {
  const placeholder = ticketNumber?.trim() || getTableTabSpec(table).numberPlaceholder;
  const base = aiDescription.trim().replace(/\.+$/, "");
  return base ? `${base}. Escalated via ${placeholder}` : `Escalated via ${placeholder}`;
}

export function getMissingMandatoryCatalogVariables(
  variables: ServiceNowCatalogVariable[],
  values: Record<string, string>,
): ServiceNowCatalogVariable[] {
  return variables.filter((v) => v.mandatory && !(values[v.name] ?? "").trim());
}

export function requiresSourceCloseoutConfirmation(
  source: string,
  action: ProviderActionSpec | undefined,
  status: string,
  disposition: string,
): { required: boolean; reason: string } {
  const src = source.trim().toLowerCase();
  const st = status.trim().toLowerCase();
  const disp = disposition.trim().toLowerCase();
  if (action?.requires_confirmation || action?.risk_level === "destructive") {
    return { required: true, reason: action.confirmation_hint || "" };
  }
  if (src === "misp" && disp === "false_positive") {
    return {
      required: true,
      reason: "Submits a MISP false-positive sighting (type=1) for the matched attribute(s).",
    };
  }
  if (src === "wiz" && st === "rejected") {
    return {
      required: true,
      reason: "Marks the Wiz issue REJECTED via updateIssue mutation with mandatory justification note.",
    };
  }
  if (src === "checkpoint_harmony_email" && disp === "false_positive") {
    return {
      required: true,
      reason: "Closing a Check Point Harmony Email alert as False Positive triggers mailbox release safeguards.",
    };
  }
  return { required: false, reason: "" };
}

export interface SnowDialogFormState {
  accountSysId: string;
  personSysId: string;
  productSysId: string;
  cmdbCiSysId: string;
  assignmentGroupSysId: string;
  assignedToSysId: string;
  category: string;
  subcategory: string;
  contactType: string;
  urgency: string;
  impact: string;
  shortDesc: string;
  description: string;
  workNotes: string;
  aiDescription: string;
  closeSource: boolean;
  sourceActionId: string;
  sourceStatus: string;
  sourceDisposition: string;
}

export function buildInitialSnowFormState(
  alert: AlertQueueItem,
  provider: ProviderDescriptor,
  defaultSummary: string,
  closeoutNote: string | undefined,
  defaultCloseSource: boolean,
): SnowDialogFormState {
  const sev = alert.severity.toLowerCase();
  const recAct =
    provider.actions.find((a) => a.id === alert.ai_triage?.recommended_action_id) ??
    provider.actions.find((a) => a.kind === "closeout") ??
    provider.actions[0];
  const scale = sev === "critical" ? "1" : sev === "high" ? "2" : sev === "low" ? "4" : "3";
  return {
    accountSysId: "",
    personSysId: "",
    productSysId: "",
    cmdbCiSysId: "",
    assignmentGroupSysId: "",
    assignedToSysId: "",
    category: "",
    subcategory: "",
    contactType: "alert",
    urgency: scale,
    impact: scale,
    shortDesc: `[${alert.severity.toUpperCase()}] ${alert.title}`.slice(0, 160),
    description: defaultSummary,
    workNotes: "",
    aiDescription: buildDefaultAiDescription(alert, closeoutNote),
    closeSource: defaultCloseSource,
    sourceActionId: recAct?.id ?? "",
    sourceStatus: matchProviderStatusValue(
      alert.ai_triage?.recommended_status || recAct?.default_status || "closed",
      provider,
      "closed",
    ),
    sourceDisposition: matchProviderDispositionValue(
      alert.ai_triage?.recommended_disposition ||
        recAct?.default_disposition ||
        alert.disposition ||
        "true_positive",
      provider,
      "true_positive",
    ),
  };
}

export function buildEscalateAndClosePayload(args: {
  alertId: string;
  table: ServiceNowRecordTable;
  form: SnowDialogFormState;
  catItemSysId: string;
  catalogVariables: Record<string, string>;
  needsSirConfirm: boolean;
  needsSourceConfirm: boolean;
}): ServiceNowEscalateAndCloseRequest {
  const { alertId, table, form, catItemSysId, catalogVariables, needsSirConfirm, needsSourceConfirm } = args;
  const cleanedVars: Record<string, string> = {};
  if (table === "sc_req_item" && catItemSysId) {
    for (const [k, v] of Object.entries(catalogVariables)) {
      if (v.trim() !== "") cleanedVars[k] = v.trim();
    }
  }
  return {
    alertId,
    table,
    shortDescription: form.shortDesc.trim(),
    description: form.description.trim(),
    aiDescription: form.aiDescription.trim() || undefined,
    workNotes: form.workNotes.trim() || undefined,
    accountSysId: form.accountSysId || undefined,
    contactSysId: table === "sn_customerservice_case" && form.personSysId ? form.personSysId : undefined,
    requestedForSysId: table === "sc_req_item" && form.personSysId ? form.personSysId : undefined,
    callerSysId: (table === "incident" || table === "sn_si_incident") && form.personSysId ? form.personSysId : undefined,
    productSysId: form.productSysId || undefined,
    cmdbCiSysId: form.cmdbCiSysId || undefined,
    assignmentGroupSysId: form.assignmentGroupSysId || undefined,
    assignedToSysId: form.assignedToSysId || undefined,
    category: form.category || undefined,
    subcategory: form.subcategory || undefined,
    contactType: form.contactType || undefined,
    urgency: form.urgency || undefined,
    impact: form.impact || undefined,
    catItemSysId: table === "sc_req_item" && catItemSysId ? catItemSysId : undefined,
    catalogVariables: Object.keys(cleanedVars).length > 0 ? cleanedVars : undefined,
    closeSource: form.closeSource,
    sourceActionId: form.closeSource && form.sourceActionId ? form.sourceActionId : undefined,
    sourceStatus: form.closeSource && form.sourceStatus ? form.sourceStatus : undefined,
    sourceDisposition: form.closeSource && form.sourceDisposition ? form.sourceDisposition : undefined,
    confirmedSnow: needsSirConfirm ? true : undefined,
    confirmedSource: needsSourceConfirm ? true : undefined,
  };
}
