import type { AlertQueueItem } from "../types";
import type {
  AlertCategory,
  CloseoutSnippet,
  ProviderActionSpec,
  ProviderDescriptor,
  ProviderDispositionOption,
  ProviderOption,
  QueueColKey,
  QueuePreset,
  QueueUiPrefs,
  UiCardType,
} from "../types/queue";

const QUEUE_PREFS_STORAGE_KEY = "soclens_queue_ui_prefs_v1";

const opt = (
  value: string,
  label: string,
  extra: Partial<Pick<ProviderOption, "is_closed" | "is_custom">> = {},
): ProviderOption => ({ value, label, ...extra });

const disp = (
  value: string,
  label: string,
  tone: ProviderDispositionOption["tone"],
): ProviderDispositionOption => ({ value, label, tone });

const act = (
  id: string,
  label: string,
  default_status: string,
  default_disposition: string,
  extra: Partial<ProviderActionSpec> = {},
): ProviderActionSpec => ({
  id,
  label,
  kind: extra.kind ?? "closeout",
  risk_level: extra.risk_level ?? "safe",
  default_status,
  default_disposition,
  requires_note: extra.requires_note ?? true,
  requires_confirmation: extra.requires_confirmation ?? false,
  confirmation_hint: extra.confirmation_hint ?? "",
});

const STD_STATUSES: ProviderOption[] = [
  opt("new", "New"),
  opt("in_progress", "In Progress"),
  opt("closed", "Closed", { is_closed: true }),
];

const STD_DISPOSITIONS: ProviderDispositionOption[] = [
  disp("true_positive", "True Positive", "danger"),
  disp("benign_positive", "Benign Positive", "warn"),
  disp("false_positive", "False Positive", "ok"),
  disp("undetermined", "Undetermined", "neutral"),
];

const CLOSED_STATUS_VALUES = new Set(["closed", "resolved", "dismissed", "no-action", "4", "5", "9"]);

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
  if (alert.status_label?.trim()) return alert.status_label.trim();
  const st = (alert.status ?? "").trim();
  const matched = provider?.statuses.find((s) => s.value.toLowerCase() === st.toLowerCase());
  return matched?.label || st.replace(/_/g, " ");
}

export function resolveDispositionDisplayLabel(alert: AlertQueueItem, provider?: ProviderDescriptor | null): string {
  if (alert.disposition_label?.trim()) return alert.disposition_label.trim();
  const d = (alert.disposition ?? "").trim();
  if (!d) return "undetermined";
  const matched = provider?.dispositions.find((optItem) => optItem.value.toLowerCase() === d.toLowerCase());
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

export const DEFAULT_BUILT_IN_PROVIDERS: ProviderDescriptor[] = [
  {
    id: "splunk_es", display_name: "Splunk ES", short_badge: "SPLUNK",
    category: "siem", ui_card_type: "siem_notable", accent_color: "emerald",
    builtin: true, configured: false, supports_polling: true, supports_writeback: true,
    statuses: [
      opt("new", "New (1)"), opt("in_progress", "In Progress (2)"),
      opt("pending", "Pending (3)"), opt("resolved", "Resolved (4)", { is_closed: true }),
      opt("closed", "Closed (5)", { is_closed: true }),
    ],
    dispositions: STD_DISPOSITIONS,
    actions: [
      act("close_true_positive", "Close as True Positive", "closed", "true_positive"),
      act("close_false_positive", "Close as False Positive", "closed", "false_positive"),
      act("close_benign_positive", "Close as Benign Positive", "closed", "benign_positive"),
      act("mark_in_progress", "Mark In Progress", "in_progress", "undetermined", { kind: "triage", requires_note: false }),
    ],
  },
  {
    id: "sentinel_one", display_name: "SentinelOne", short_badge: "S1",
    category: "edr", ui_card_type: "endpoint_process", accent_color: "purple",
    builtin: true, configured: false, supports_polling: true, supports_writeback: true,
    statuses: [
      opt("unresolved", "Unresolved"),
      opt("in_progress", "In Progress"),
      opt("resolved", "Resolved", { is_closed: true }),
    ],
    dispositions: [
      disp("false_positive", "False Positive", "ok"), disp("true_positive", "True Positive", "danger"),
      disp("suspicious", "Suspicious", "warn"), disp("undetermined", "Undetermined", "neutral"),
    ],
    actions: [
      act("resolve_fp", "Resolve False Positive", "resolved", "false_positive"),
      act("resolve_tp", "Resolve True Positive", "resolved", "true_positive"),
    ],
  },
  {
    id: "recorded_future", display_name: "Recorded Future", short_badge: "RF",
    category: "threat_intel", ui_card_type: "threat_intel", accent_color: "cyan",
    builtin: true, configured: false, supports_polling: true, supports_writeback: true,
    statuses: [
      opt("new", "New"), opt("pending", "Pending"), opt("in_progress", "Investigating"),
      opt("resolved", "Resolved", { is_closed: true }), opt("no-action", "No Action", { is_closed: true }),
    ],
    dispositions: STD_DISPOSITIONS,
    actions: [
      act("resolve_confirmed", "Resolve Confirmed Alert", "resolved", "true_positive"),
      act("dismiss_no_action", "Dismiss (No Action)", "no-action", "false_positive"),
    ],
  },
  {
    id: "checkpoint_harmony_email", display_name: "Check Point Harmony Email", short_badge: "CP-EMAIL",
    category: "email_security", ui_card_type: "email_security", accent_color: "rose",
    builtin: true, configured: false, supports_polling: true, supports_writeback: true,
    statuses: [
      opt("new", "New / Pending"), opt("in_progress", "Investigating"),
      opt("closed", "Closed / Resolved", { is_closed: true }),
    ],
    dispositions: [
      disp("true_positive", "True Positive (Malicious)", "danger"), disp("false_positive", "False Positive (Benign)", "ok"),
      disp("benign_positive", "Spam / Graymail", "warn"), disp("undetermined", "Undetermined", "neutral"),
    ],
    actions: [
      act("close_malicious_keep_quarantined", "Confirm Threat & Keep Quarantined", "closed", "true_positive"),
      act("quarantine", "Quarantine Email Now", "closed", "true_positive", {
        kind: "remediation", risk_level: "moderate", requires_confirmation: true,
        confirmation_hint: "Pulls the delivered message from recipient mailbox(es) into Harmony quarantine.",
      }),
      act("restore", "Restore to Mailbox (False Positive)", "closed", "false_positive", {
        risk_level: "destructive", requires_confirmation: true,
        confirmation_hint: "Releases this quarantined email directly into recipient mailbox(es).",
      }),
      act("decline_restore_request", "Decline Restore Request", "closed", "true_positive"),
    ],
  },
  {
    id: "knowbe4_phisher", display_name: "KnowBe4 PhishER", short_badge: "KB4",
    category: "email_security", ui_card_type: "email_security", accent_color: "amber",
    builtin: true, configured: false, supports_polling: true, supports_writeback: true,
    statuses: [
      opt("new", "Received / New"), opt("in_progress", "In Review"),
      opt("closed", "Closed / Resolved", { is_closed: true }),
    ],
    dispositions: [
      disp("threat", "Threat (Malicious)", "danger"), disp("spam", "Spam / Unwanted", "warn"),
      disp("clean", "Clean (Benign / Sim)", "ok"), disp("undetermined", "Undetermined", "neutral"),
    ],
    actions: [
      act("close_threat", "Close as Threat", "closed", "threat", { risk_level: "moderate" }),
      act("close_threat_phishrip", "Close as Threat + PhishRIP Purge", "closed", "threat", {
        kind: "remediation", risk_level: "destructive", requires_confirmation: true,
        confirmation_hint: "Runs PhishRIP to hunt and quarantine matching emails across tenant mailboxes.",
      }),
      act("close_spam", "Close as Spam", "closed", "spam"),
      act("close_clean", "Close as Clean", "closed", "clean"),
    ],
  },
  {
    id: "demo", display_name: "Local / Demo", short_badge: "DEMO",
    category: "custom", ui_card_type: "generic_kv", accent_color: "slate",
    builtin: true, configured: true, supports_polling: false, supports_writeback: false,
    statuses: STD_STATUSES, dispositions: STD_DISPOSITIONS,
    actions: [
      act("close_true_positive", "Close as True Positive", "closed", "true_positive"),
      act("close_false_positive", "Close as False Positive", "closed", "false_positive"),
    ],
  },
];

function normalizeSourceKey(raw: string): string {
  return raw.trim().toLowerCase().replace(/[^a-z0-9]+/g, "_").replace(/^_+|_+$/g, "");
}

function inferCategoryAndCard(sourceId: string): { category: AlertCategory; card: UiCardType } {
  if (/mail|phish|proofpoint|mimecast|sublime|avanan|abnormal|knowbe4/.test(sourceId)) {
    return { category: "email_security", card: "email_security" };
  }
  if (/edr|crowdstrike|defender|sentinel|carbon|endpoint/.test(sourceId)) {
    return { category: "edr", card: "endpoint_process" };
  }
  if (/intel|threat|rf|cti/.test(sourceId)) return { category: "threat_intel", card: "threat_intel" };
  if (/siem|splunk|elastic|qradar|chronicle|panther/.test(sourceId)) {
    return { category: "siem", card: "siem_notable" };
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

export const DEFAULT_QUEUE_PRESETS: QueuePreset[] = [
  { id: "all_open", label: "All Open", description: "Active alerts awaiting review", builtin: true, statuses: ["new", "in_progress", "pending"] },
  { id: "ai_ready", label: "AI Ready to Close", description: "Open alerts with AI verdicts & draft notes", builtin: true, statuses: ["new", "in_progress", "pending"], onlyAiReady: true },
  { id: "high_critical", label: "High & Critical", description: "Urgent findings across all providers", builtin: true, severities: ["critical", "high"], statuses: ["new", "in_progress", "pending"] },
  { id: "email_security", label: "Email Security", description: "Harmony Email, PhishER & imported mail", builtin: true, categories: ["email_security"], statuses: ["new", "in_progress", "pending"] },
  { id: "my_queue", label: "My Queue", description: "Open alerts assigned to you", builtin: true, onlyMine: true, statuses: ["new", "in_progress", "pending"] },
  { id: "closed_reviewed", label: "Closed / Reviewed", description: "Resolved & closed alerts", builtin: true, onlyClosed: true, statuses: ["closed", "resolved"] },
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
  const isWide = width >= 1720;
  return {
    ...DEFAULT_QUEUE_UI_PREFS,
    copilotMode: isWide ? "docked" : "floating",
    copilotOpen: isWide,
    copilotDockWidth: width >= 2560 ? 480 : 420,
    inspectorWidthPct: isWide ? 48 : 56,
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
