import type { AlertQueueItem } from "../types";
import type {
  AlertCategory,
  CloseoutSnippet,
  ProviderDescriptor,
  QueueColKey,
  QueuePreset,
  QueueUiPrefs,
  UiCardType,
} from "../types/queue";
import {
  act,
  CLOSED_STATUS_VALUES,
  DEFAULT_BUILT_IN_PROVIDERS,
  STD_DISPOSITIONS,
  STD_STATUSES,
} from "./alertProviderCatalog";

export { DEFAULT_BUILT_IN_PROVIDERS };

const QUEUE_PREFS_STORAGE_KEY = "soclens_queue_ui_prefs_v1";

const ES_DISPOSITION_ALIASES: Record<string, string> = {
  true_positive: "disposition:1",
  benign_positive: "disposition:2",
  false_positive: "disposition:3",
  other: "disposition:5",
  undetermined: "disposition:6",
};

const ES_STATUS_ALIASES: Record<string, string> = {
  unassigned: "0",
  new: "1",
  in_progress: "2",
  pending: "3",
  resolved: "4",
  closed: "5",
};

export function isStatusClosed(status?: string | null, provider?: ProviderDescriptor | null): boolean {
  const st = (status ?? "").trim().toLowerCase();
  if (!st) return false;
  if (CLOSED_STATUS_VALUES.has(st)) return true;
  const matched = provider?.statuses.find((s) => s.value.trim().toLowerCase() === st);
  if (matched?.is_closed) return true;
  return false;
}

export function isAlertClosed(alert: AlertQueueItem, provider?: ProviderDescriptor | null): boolean {
  if (isStatusClosed(alert.status, provider)) return true;
  const labelNorm = (alert.status_label ?? "").trim().toLowerCase();
  if (labelNorm) {
    const matchedByLabel = provider?.statuses.find((s) => s.label.trim().toLowerCase() === labelNorm);
    if (matchedByLabel?.is_closed) return true;
  }
  const raw = alert.raw_json ?? {};
  const statusEnd = raw.status_end;
  if (statusEnd === true || String(statusEnd ?? "").trim().toLowerCase() === "true" || String(statusEnd ?? "").trim() === "1") {
    return true;
  }
  const statusGroup = String(raw.status_group ?? "").trim().toLowerCase();
  return statusGroup === "closed";
}

export function resolveStatusDisplayLabel(alert: AlertQueueItem, provider?: ProviderDescriptor | null): string {
  const st = (alert.status ?? "").trim();
  const stLower = st.toLowerCase();
  const rawLabel = alert.status_label?.trim() ?? "";
  const labelLower = rawLabel.toLowerCase();
  const isClosedState = stLower === "closed" || stLower === "resolved" || stLower === "dismissed";
  const isStaleOpenLabel = labelLower === "new" || labelLower === "open" || labelLower === "in progress" || labelLower === "pending";
  if (rawLabel && !(isClosedState && isStaleOpenLabel)) return rawLabel;
  const matched = provider?.statuses.find((s) => s.value.toLowerCase() === stLower);
  return matched?.label || st.replace(/_/g, " ");
}

export function resolveDispositionDisplayLabel(alert: AlertQueueItem, provider?: ProviderDescriptor | null): string {
  const d = (alert.disposition ?? "").trim();
  const dLower = d.toLowerCase();
  const rawLabel = alert.disposition_label?.trim() ?? "";
  const isStaleUndetermined = Boolean(d && dLower !== "undetermined" && rawLabel.toLowerCase() === "undetermined");
  if (rawLabel && !isStaleUndetermined) return rawLabel;
  if (!d) return "undetermined";
  const matched = provider?.dispositions.find((optItem) => optItem.value.toLowerCase() === dLower);
  return matched?.label || d.replace(/_/g, " ");
}

export function matchProviderStatusValue(
  rawValue: string | undefined | null,
  provider?: ProviderDescriptor | null,
  fallback = "closed",
): string {
  const target = (rawValue ?? "").trim();
  const opts = provider?.statuses ?? [];
  if (!target) return opts[opts.length - 1]?.value ?? fallback;
  const lower = target.toLowerCase();
  const exact = opts.find((o) => o.value.toLowerCase() === lower);
  if (exact) return exact.value;
  const alias = ES_STATUS_ALIASES[lower];
  if (alias) {
    const byAlias = opts.find((o) => o.value.toLowerCase() === alias);
    if (byAlias) return byAlias.value;
  }
  const reverseEntry = Object.entries(ES_STATUS_ALIASES).find(([, code]) => code === lower);
  if (reverseEntry) {
    const bySlug = opts.find((o) => o.value.toLowerCase() === reverseEntry[0]);
    if (bySlug) return bySlug.value;
  }
  const byLabel = opts.find((o) => o.label.toLowerCase() === lower);
  if (byLabel) return byLabel.value;
  return target;
}

export function matchProviderDispositionValue(
  rawValue: string | undefined | null,
  provider?: ProviderDescriptor | null,
  fallback = "undetermined",
): string {
  const target = (rawValue ?? "").trim();
  const opts = provider?.dispositions ?? [];
  if (!target) return opts[0]?.value ?? fallback;
  const lower = target.toLowerCase();
  const exact = opts.find((o) => o.value.toLowerCase() === lower);
  if (exact) return exact.value;
  const alias = ES_DISPOSITION_ALIASES[lower];
  if (alias) {
    const byAlias = opts.find((o) => o.value.toLowerCase() === alias);
    if (byAlias) return byAlias.value;
  }
  const reverseEntry = Object.entries(ES_DISPOSITION_ALIASES).find(([, code]) => code === lower);
  if (reverseEntry) {
    const bySlug = opts.find((o) => o.value.toLowerCase() === reverseEntry[0]);
    if (bySlug) return bySlug.value;
  }
  const byLabel = opts.find((o) => o.label.toLowerCase() === lower);
  if (byLabel) return byLabel.value;
  return target;
}

function normalizeSourceKey(raw: string): string {
  return raw.trim().toLowerCase().replace(/[^a-z0-9]+/g, "_").replace(/^_+|_+$/g, "");
}

export function inferCategoryAndCard(sourceId: string): { category: AlertCategory; card: UiCardType } {
  const id = normalizeSourceKey(sourceId);
  if (/mail|phish|proofpoint|mimecast|sublime|avanan|abnormal|knowbe4/.test(id)) {
    return { category: "email_security", card: "email_security" };
  }
  if (/ms_sentinel|siem|splunk|elastic|opensearch|wazuh|qradar|chronicle|panther/.test(id)) {
    return { category: "siem", card: "siem_notable" };
  }
  if (/edr|crowdstrike|defender|sentinel|cortex|carbon|endpoint/.test(id)) {
    return { category: "edr", card: "endpoint_process" };
  }
  if (/intel|threat|rf|cti|misp|opencti/.test(id)) {
    return { category: "threat_intel", card: "threat_intel" };
  }
  if (/servicenow|snow|jira|itsm|ticket/.test(id)) {
    return { category: "itsm", card: "generic_kv" };
  }
  if (/xmatters|pagerduty|dfir|iris|incident/.test(id)) {
    return { category: "incident_response", card: "generic_kv" };
  }
  if (/slack|teams|chatops/.test(id)) {
    return { category: "collaboration", card: "generic_kv" };
  }
  if (/okta|entra|idp|identity|iam/.test(id)) {
    return { category: "identity", card: "generic_kv" };
  }
  if (/cloudflare|waf|firewall|network_edge|edge/.test(id)) {
    return { category: "network_edge", card: "siem_notable" };
  }
  if (/github|gitlab|appsec|snyk|dependabot/.test(id)) {
    return { category: "appsec", card: "generic_kv" };
  }
  if (/wiz|cloud|cspm|cnapp/.test(id)) {
    return { category: "cloud", card: "generic_kv" };
  }
  if (/tenable|qualys|rapid7|vuln/.test(id)) {
    return { category: "vuln_mgmt", card: "generic_kv" };
  }
  if (/grafana|loki|promql|prometheus|mimir|alertmanager/.test(id)) {
    return { category: "observability", card: "siem_notable" };
  }
  return { category: "custom", card: "generic_kv" };
}

export function resolveProviderDescriptor(
  source: string,
  providers: ProviderDescriptor[] = DEFAULT_BUILT_IN_PROVIDERS,
): ProviderDescriptor {
  const normalized = normalizeSourceKey(source || "demo");
  const found =
    providers.find((p) => normalizeSourceKey(p.id) === normalized) ??
    DEFAULT_BUILT_IN_PROVIDERS.find((p) => normalizeSourceKey(p.id) === normalized);
  if (found) return found;

  const words = normalized.split("_").filter(Boolean);
  const displayName = words.length > 0
    ? words.map((w) => w.charAt(0).toUpperCase() + w.slice(1)).join(" ")
    : "Custom Source";
  const shortBadge = words.length >= 2
    ? words.slice(0, 2).map((w) => w.slice(0, 3).toUpperCase()).join("-")
    : normalized.slice(0, 8).toUpperCase() || "CUSTOM";
  const inferred = inferCategoryAndCard(normalized);

  return {
    id: normalized || "custom", display_name: displayName, short_badge: shortBadge,
    category: inferred.category, ui_card_type: inferred.card, accent_color: "blue",
    builtin: false, configured: true, supports_polling: false, supports_writeback: false,
    statuses: STD_STATUSES, dispositions: STD_DISPOSITIONS,
    actions: [
      act("close_true_positive", "Close as True Positive", "closed", "true_positive"),
      act("close_false_positive", "Close as False Positive", "closed", "false_positive"),
    ],
  };
}

export const INTEGRATION_TO_PROVIDER_ALIAS_MAP: Readonly<Record<string, string>> = {
  splunk: "splunk_es",
  splunk_es: "splunk_es",
  sentinelone: "sentinel_one",
  sentinel_one: "sentinel_one",
  checkpoint_email: "checkpoint_harmony_email",
  checkpoint_harmony_email: "checkpoint_harmony_email",
  knowbe4: "knowbe4_phisher",
  knowbe4_phisher: "knowbe4_phisher",
  recorded_future: "recorded_future",
  grafana: "grafana",
  wazuh: "wazuh",
  elastic: "elastic_security",
  elastic_security: "elastic_security",
  opensearch: "opensearch_siem",
  opensearch_siem: "opensearch_siem",
  ms_sentinel: "ms_sentinel",
  crowdstrike: "crowdstrike",
  ms_defender: "ms_defender_xdr",
  ms_defender_xdr: "ms_defender_xdr",
  cortex_xdr: "cortex_xdr",
  proofpoint_tap: "proofpoint_tap",
  servicenow: "servicenow",
  salesforce: "salesforce",
  xmatters: "xmatters",
  slack: "slack",
  teams: "teams",
  webhook: "webhook",
  webhooks: "webhook",
  dfir_iris: "dfir_iris",
  jira: "jira_cloud",
  jira_cloud: "jira_cloud",
  pagerduty: "pagerduty",
  misp: "misp",
  opencti: "opencti",
  okta: "okta",
  cloudflare: "cloudflare",
  github_security: "github_security",
  wiz: "wiz",
  tenable: "tenable_vm",
  tenable_vm: "tenable_vm",
  osint: "osint",
};

const NON_ALERT_PRODUCING_IDS = new Set([
  "servicenow",
  "salesforce",
  "slack",
  "teams",
  "xmatters",
  "jira",
  "jira_cloud",
  "pagerduty",
  "webhook",
  "webhooks",
  "osint",
]);

const NON_ALERT_PRODUCING_CATEGORIES = new Set(["itsm", "collaboration"]);

const SETTINGS_ENABLED_KEY_TO_PROVIDER: Readonly<Record<string, string>> = {
  splunk_enabled: "splunk_es",
  grafana_enabled: "grafana",
  wazuh_enabled: "wazuh",
  elastic_enabled: "elastic_security",
  opensearch_enabled: "opensearch_siem",
  ms_sentinel_enabled: "ms_sentinel",
  sentinelone_enabled: "sentinel_one",
  crowdstrike_enabled: "crowdstrike",
  ms_defender_enabled: "ms_defender_xdr",
  cortex_xdr_enabled: "cortex_xdr",
  checkpoint_email_enabled: "checkpoint_harmony_email",
  knowbe4_enabled: "knowbe4_phisher",
  proofpoint_tap_enabled: "proofpoint_tap",
  servicenow_enabled: "servicenow",
  salesforce_enabled: "salesforce",
  xmatters_enabled: "xmatters",
  slack_enabled: "slack",
  teams_enabled: "teams",
  webhooks_enabled: "webhook",
  dfir_iris_enabled: "dfir_iris",
  jira_enabled: "jira_cloud",
  recorded_future_enabled: "recorded_future",
  misp_enabled: "misp",
  opencti_enabled: "opencti",
  okta_enabled: "okta",
  cloudflare_enabled: "cloudflare",
  github_security_enabled: "github_security",
  wiz_enabled: "wiz",
  tenable_enabled: "tenable_vm",
};

/**
 * Normalize catalog integration IDs (from bootstrap.enabled_integrations / settings)
 * into canonical ProviderDescriptor.id values.
 * Returns `undefined` when `enabledIntegrations` is omitted and no settings flags are present
 * so callers can preserve fallback to `provider.configured`.
 */
export function normalizeEnabledProviderIds(
  enabledIntegrations?: readonly string[] | null,
  settings?: Record<string, unknown> | null,
): Set<string> | undefined {
  let hasExplicitSource = false;
  const out = new Set<string>();

  if (Array.isArray(enabledIntegrations)) {
    hasExplicitSource = true;
    for (const rawId of enabledIntegrations) {
      if (typeof rawId !== "string") continue;
      const norm = normalizeSourceKey(rawId);
      if (!norm) continue;
      out.add(INTEGRATION_TO_PROVIDER_ALIAS_MAP[norm] ?? norm);
    }
  }

  if (settings && typeof settings === "object") {
    for (const [key, providerId] of Object.entries(SETTINGS_ENABLED_KEY_TO_PROVIDER)) {
      if (typeof settings[key] === "boolean") {
        hasExplicitSource = true;
        if (settings[key] === true) {
          out.add(providerId);
        }
      }
    }
  }

  return hasExplicitSource ? out : undefined;
}

/**
 * Return true for alert-producing connectors (excluding pure ticketing/chatops/notification
 * connectors like servicenow, salesforce, slack, xmatters, jira, pagerduty, webhook).
 */
export function isAlertProducingProvider(provider: ProviderDescriptor): boolean {
  const idNorm = normalizeSourceKey(provider.id);
  if (NON_ALERT_PRODUCING_IDS.has(idNorm)) return false;
  if (NON_ALERT_PRODUCING_CATEGORIES.has((provider.category || "").toLowerCase())) return false;
  return true;
}

export const DEFAULT_QUEUE_PRESETS: QueuePreset[] = [
  { id: "all_open", label: "All Open", description: "Active alerts awaiting review", builtin: true, statuses: ["new", "in_progress", "pending"] },
  { id: "unassigned", label: "Unassigned", description: "Open alerts with no owner assigned", builtin: true, statuses: ["new", "in_progress", "pending"], searchQuery: "owner:unassigned" },
  { id: "my_queue", label: "My Queue", description: "Open alerts assigned to you", builtin: true, onlyMine: true, statuses: ["new", "in_progress", "pending"] },
  { id: "high_critical", label: "High / Critical", description: "Urgent findings across all providers", builtin: true, severities: ["critical", "high"], statuses: ["new", "in_progress", "pending"] },
  { id: "sla_at_risk", label: "SLA At Risk", description: "Open alerts nearing or past SLA target", builtin: true, statuses: ["new", "in_progress", "pending"] },
  { id: "closed", label: "Closed", description: "Resolved & closed alerts", builtin: true, onlyClosed: true, statuses: ["closed", "resolved"] },
  { id: "ai_safe_close", label: "Ready (FP / Benign)", description: "Open alerts with high-confidence FP/benign AI verdicts for review", builtin: true, statuses: ["new", "in_progress", "pending"], aiBucket: "safe_close", onlyAiReady: true },
  { id: "ai_threats", label: "Flagged Threats", description: "Open alerts flagged as true positive, threat, or suspicious by AI", builtin: true, statuses: ["new", "in_progress", "pending"], aiBucket: "threats", onlyAiReady: true },
  { id: "ai_needs_review", label: "Needs Review", description: "Open alerts untriaged or below 80% AI confidence", builtin: true, statuses: ["new", "in_progress", "pending"], aiBucket: "needs_review" },
];

export const QUICK_CLOSEOUT_SNIPPETS: CloseoutSnippet[] = [
  { id: "expected_it_admin", label: "Expected IT / Admin", disposition: "false_positive", text: "Verified expected IT administrative activity matching tenant baseline. No malicious follow-on behavior observed; closing false positive." },
  { id: "authorized_scanner", label: "Authorized Scanner", disposition: "false_positive", text: "Source IP matches authorized internal vulnerability scanner during approved window. Zero anomalous post-scan access detected." },
  { id: "verified_phish_quarantined", label: "Verified Phishing — Quarantined", disposition: "true_positive", text: "Confirmed credential phishing email with failed SPF/DMARC alignment and malicious link. Message remains quarantined; sender domain logged." },
  { id: "simulated_phish_kb4", label: "Simulated Phish (KB4)", disposition: "clean", text: "Confirmed authorized KnowBe4 security awareness simulation via X-PHISH-TEST header. User reported via PAB; closing clean." },
  { id: "user_confirmed_benign", label: "User Confirmed Benign", disposition: "benign_positive", text: "Recipient verified expected external correspondence and attachment. Email authentication checks passed; closing benign." },
  { id: "escalated_ir", label: "Escalated to IR", disposition: "true_positive", text: "Confirmed true positive requiring containment and Incident Response follow-up. Preserved IOCs and escalated to IR lead." },
];

export const DEFAULT_QUEUE_COLUMN_ORDER: QueueColKey[] = [
  "source", "severity", "tenant", "rule", "notes", "assignee", "time",
  "id", "status", "entities", "verdict",
];

export const DEFAULT_VISIBLE_QUEUE_COLS: Record<QueueColKey, boolean> = {
  source: true, severity: true, tenant: true, rule: true, notes: true,
  assignee: true, time: true, id: false, status: false, entities: false, verdict: false,
};

export function normalizeQueueColumnOrder(order?: QueueColKey[] | null): QueueColKey[] {
  const valid = new Set<QueueColKey>(DEFAULT_QUEUE_COLUMN_ORDER);
  const out: QueueColKey[] = [];
  if (Array.isArray(order)) {
    for (const key of order) {
      if (valid.has(key) && !out.includes(key)) out.push(key);
    }
  }
  for (const key of DEFAULT_QUEUE_COLUMN_ORDER) {
    if (!out.includes(key)) out.push(key);
  }
  return out;
}

export const DEFAULT_QUEUE_UI_PREFS: QueueUiPrefs = {
  copilotMode: "floating", copilotOpen: false, copilotMinimized: false, copilotExpanded: false,
  copilotPinned: false, copilotDockWidth: 420, inspectorWidthPct: 56, density: "comfortable",
  autoAdvanceOnClose: true, floatingRect: { x: 1440, y: 84, width: 440, height: 580 },
  activePresetId: "all_open", customPresets: [],
  visibleCols: { ...DEFAULT_VISIBLE_QUEUE_COLS },
  columnOrder: [...DEFAULT_QUEUE_COLUMN_ORDER],
  customCloseButtons: [],
};

export function computeDefaultQueueUiPrefs(): QueueUiPrefs {
  const width = typeof window !== "undefined" ? window.innerWidth : 1920;
  const isWide = width >= 1960;
  return {
    ...DEFAULT_QUEUE_UI_PREFS,
    copilotMode: isWide ? "docked" : "floating",
    copilotOpen: isWide,
    copilotDockWidth: width >= 2560 ? 480 : 420,
    inspectorWidthPct: isWide ? 48 : 50,
    floatingRect: { x: Math.max(24, width - 468), y: 84, width: 440, height: 580 },
    visibleCols: { ...DEFAULT_VISIBLE_QUEUE_COLS },
    columnOrder: [...DEFAULT_QUEUE_COLUMN_ORDER],
    customCloseButtons: [],
  };
}

export function mergeQueueUiPrefs(base: QueueUiPrefs, patch?: Partial<QueueUiPrefs> | null): QueueUiPrefs {
  if (!patch || typeof patch !== "object") return base;
  return {
    ...base,
    ...patch,
    floatingRect: { ...base.floatingRect, ...(patch.floatingRect ?? {}) },
    customPresets: Array.isArray(patch.customPresets) ? patch.customPresets : base.customPresets ?? [],
    visibleCols: {
      ...DEFAULT_VISIBLE_QUEUE_COLS,
      ...(base.visibleCols ?? {}),
      ...(patch.visibleCols ?? {}),
    },
    columnOrder: Array.isArray(patch.columnOrder)
      ? normalizeQueueColumnOrder(patch.columnOrder)
      : normalizeQueueColumnOrder(base.columnOrder),
    customCloseButtons: Array.isArray(patch.customCloseButtons)
      ? patch.customCloseButtons
      : base.customCloseButtons ?? [],
  };
}

export function loadQueueUiPrefs(): QueueUiPrefs {
  const defaults = computeDefaultQueueUiPrefs();
  if (typeof window === "undefined") return defaults;
  try {
    const raw = window.localStorage.getItem(QUEUE_PREFS_STORAGE_KEY);
    return raw ? mergeQueueUiPrefs(defaults, JSON.parse(raw) as Partial<QueueUiPrefs>) : defaults;
  } catch {
    return defaults;
  }
}

export function persistQueueUiPrefs(prefs: QueueUiPrefs): void {
  if (typeof window === "undefined") return;
  try {
    window.localStorage.setItem(QUEUE_PREFS_STORAGE_KEY, JSON.stringify(prefs));
  } catch {
    /* ignore storage errors */
  }
}

const UPSTREAM_NOTES_SOURCES = new Set([
  "splunk_es",
  "sentinel_one",
  "recorded_future",
  "dfir_iris",
  "opencti",
  "elastic_security",
  "misp",
  "grafana",
]);

export function supportsUpstreamNotes(source?: string | null): boolean {
  return UPSTREAM_NOTES_SOURCES.has((source ?? "").trim().toLowerCase());
}

export function isLocalAlertNote(note: { id?: string; source?: string; kind?: string }): boolean {
  return (
    note.source === "local_soclens" ||
    note.kind === "local_note" ||
    Boolean(note.id && note.id.startsWith("local_note_"))
  );
}
