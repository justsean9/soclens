import type {
  AlertQueueItem,
  ProviderDescriptor,
  ProviderDispositionOption,
  ProviderOption,
} from "../../types";
import { CLOSED_STATUS_VALUES } from "../alertProviderCatalog";

function ownGet<V>(record: Readonly<Record<string, V>>, key: string): V | undefined {
  return Object.prototype.hasOwnProperty.call(record, key) ? record[key] : undefined;
}

export const ES_STATUS_ALIASES: Readonly<Record<string, string>> = Object.freeze(
  Object.assign(Object.create(null) as Record<string, string>, {
    unassigned: "0", new: "1", in_progress: "2", pending: "3", resolved: "4", closed: "5",
  }),
);

export const ES_DISPOSITION_ALIASES: Readonly<Record<string, string>> = Object.freeze(
  Object.assign(Object.create(null) as Record<string, string>, {
    true_positive: "disposition:1",
    benign_positive: "disposition:2",
    false_positive: "disposition:3",
    other: "disposition:5",
    undetermined: "disposition:6",
  }),
);

const REVERSE_ES_STATUS_ALIASES: ReadonlyMap<string, string> = new Map(
  Object.entries(ES_STATUS_ALIASES).map(([slug, code]) => [code, slug]),
);
const REVERSE_ES_DISPOSITION_ALIASES: ReadonlyMap<string, string> = new Map(
  Object.entries(ES_DISPOSITION_ALIASES).map(([slug, code]) => [code, slug]),
);

const BUILTIN_STATUS_LABELS: ReadonlyMap<string, string> = new Map([
  ["0", "Unassigned"], ["unassigned", "Unassigned"],
  ["1", "New"], ["new", "New"],
  ["2", "In Progress"], ["in_progress", "In Progress"],
  ["3", "Pending"], ["pending", "Pending"],
  ["4", "Resolved"], ["resolved", "Resolved"],
  ["5", "Closed"], ["closed", "Closed"],
]);

const BUILTIN_DISPOSITION_LABELS: ReadonlyMap<string, string> = new Map([
  ["disposition:1", "True Positive"], ["true_positive", "True Positive"],
  ["disposition:2", "Benign Positive"], ["benign_positive", "Benign Positive"],
  ["disposition:3", "False Positive"], ["false_positive", "False Positive"],
  ["disposition:4", "False Positive - Inaccurate Data"],
  ["disposition:5", "Other"], ["other", "Other"],
  ["disposition:6", "Undetermined"], ["undetermined", "Undetermined"],
]);

export interface QuickCloseTargets {
  standard: ProviderOption[];
  custom: ProviderOption[];
  all: ProviderOption[];
}

export interface QuickWorkflowSummary {
  isClosed: boolean;
  isInProgress: boolean;
  canQuickStartInProgress: boolean;
  canQuickReopenInProgress: boolean;
  inProgressTarget: ProviderOption | null;
  closeTargets: QuickCloseTargets;
  allowedTargets: ProviderOption[];
  requiresDispositionOnClose: boolean;
}

/** Normalize status/disposition identifiers ("In-progress", "In Progress", "in_progress"). */
export function normalizeStatusKey(raw?: string | null): string {
  return (raw ?? "").trim().toLowerCase().replace(/[\s_-]+/g, "_").replace(/^_+|_+$/g, "");
}

function toTitleCaseLabel(raw: string): string {
  return raw
    .trim()
    .replace(/[_-]+/g, " ")
    .replace(/\s+/g, " ")
    .split(" ")
    .filter(Boolean)
    .map((w) => w.charAt(0).toUpperCase() + w.slice(1).toLowerCase())
    .join(" ");
}

export function formatFallbackStatusLabel(raw?: string | null): string {
  const trimmed = (raw ?? "").trim();
  if (!trimmed) return "Unknown";
  const lower = trimmed.toLowerCase();
  const norm = normalizeStatusKey(lower);
  const direct = BUILTIN_STATUS_LABELS.get(lower);
  if (direct) return direct;
  const normalized = BUILTIN_STATUS_LABELS.get(norm);
  if (normalized) return normalized;
  return /^\d+$/.test(trimmed) ? `Status ${trimmed}` : toTitleCaseLabel(trimmed);
}

export function formatFallbackDispositionLabel(raw?: string | null): string {
  const trimmed = (raw ?? "").trim();
  if (!trimmed) return "Undetermined";
  const lower = trimmed.toLowerCase();
  const norm = normalizeStatusKey(lower);
  const direct = BUILTIN_DISPOSITION_LABELS.get(lower);
  if (direct) return direct;
  const normalized = BUILTIN_DISPOSITION_LABELS.get(norm);
  if (normalized) return normalized;
  const dispMatch = /^disposition[:=](.+)$/i.exec(trimmed);
  if (dispMatch) {
    const suffix = dispMatch[1].trim();
    return /^\d+$/.test(suffix) ? `Disposition ${suffix}` : toTitleCaseLabel(suffix);
  }
  return toTitleCaseLabel(trimmed);
}

function buildCanonicalKeys(
  raw: string | undefined | null,
  forward: Readonly<Record<string, string>>,
  reverse: ReadonlyMap<string, string>,
): string[] {
  const lower = (raw ?? "").trim().toLowerCase();
  if (!lower) return [];
  const norm = normalizeStatusKey(lower);
  const keys: string[] = [];
  const push = (v?: string) => {
    if (v && !keys.includes(v)) keys.push(v);
  };
  push(lower);
  push(norm);
  push(ownGet(forward, lower) ?? ownGet(forward, norm));
  push(reverse.get(lower) ?? reverse.get(norm));
  return keys;
}

export function canonicalStatusKeys(raw?: string | null): string[] {
  return buildCanonicalKeys(raw, ES_STATUS_ALIASES, REVERSE_ES_STATUS_ALIASES);
}

export function canonicalDispositionKeys(raw?: string | null): string[] {
  return buildCanonicalKeys(raw, ES_DISPOSITION_ALIASES, REVERSE_ES_DISPOSITION_ALIASES);
}

function findMatchingOption<T extends { value: string; label: string }>(
  rawValue: string | undefined | null,
  opts: readonly T[],
  keyFn: (raw?: string | null) => string[],
): T | undefined {
  const target = (rawValue ?? "").trim();
  if (!target || opts.length === 0) return undefined;
  const lower = target.toLowerCase();
  const norm = normalizeStatusKey(target);

  const exact = opts.find((o) => o.value.trim().toLowerCase() === lower);
  if (exact) return exact;
  if (norm) {
    const byNormVal = opts.find((o) => normalizeStatusKey(o.value) === norm);
    if (byNormVal) return byNormVal;
  }
  for (const key of keyFn(target)) {
    const byAlias = opts.find((o) => {
      const val = o.value.trim().toLowerCase();
      return val === key || normalizeStatusKey(val) === key;
    });
    if (byAlias) return byAlias;
  }
  const byLabel = opts.find((o) => o.label.trim().toLowerCase() === lower);
  if (byLabel) return byLabel;
  return norm ? opts.find((o) => normalizeStatusKey(o.label) === norm) : undefined;
}

export function findProviderStatusOption(
  rawValue?: string | null,
  provider?: ProviderDescriptor | null,
): ProviderOption | undefined {
  return findMatchingOption(rawValue, provider?.statuses ?? [], canonicalStatusKeys);
}

export function findProviderDispositionOption(
  rawValue?: string | null,
  provider?: ProviderDescriptor | null,
): ProviderDispositionOption | undefined {
  return findMatchingOption(rawValue, provider?.dispositions ?? [], canonicalDispositionKeys);
}

function canonicalValuesEqual<T extends { value: string }>(
  a: string | undefined | null,
  b: string | undefined | null,
  findOpt: (v: string) => T | undefined,
  keyFn: (v?: string | null) => string[],
): boolean {
  const aTrim = (a ?? "").trim();
  const bTrim = (b ?? "").trim();
  if (!aTrim || !bTrim) return false;
  if (aTrim.toLowerCase() === bTrim.toLowerCase()) return true;
  const optA = findOpt(aTrim);
  const optB = findOpt(bTrim);
  if (optA && optB && optA.value.trim().toLowerCase() === optB.value.trim().toLowerCase()) return true;
  const keysA = new Set(keyFn(optA?.value ?? aTrim));
  return keyFn(optB?.value ?? bTrim).some((k) => keysA.has(k));
}

export function statusValuesEqual(
  a?: string | null,
  b?: string | null,
  provider?: ProviderDescriptor | null,
): boolean {
  return canonicalValuesEqual(a, b, (v) => findProviderStatusOption(v, provider), canonicalStatusKeys);
}

export function dispositionValuesEqual(
  a?: string | null,
  b?: string | null,
  provider?: ProviderDescriptor | null,
): boolean {
  return canonicalValuesEqual(a, b, (v) => findProviderDispositionOption(v, provider), canonicalDispositionKeys);
}

function compareStatusRank(a: ProviderOption, b: ProviderOption, fallbackCmp: number): number {
  const aRank = typeof a.rank === "number" && Number.isFinite(a.rank) ? a.rank : null;
  const bRank = typeof b.rank === "number" && Number.isFinite(b.rank) ? b.rank : null;
  if (aRank !== null && bRank !== null && aRank !== bRank) return aRank - bRank;
  if (aRank !== null && bRank === null) return -1;
  if (aRank === null && bRank !== null) return 1;
  return fallbackCmp;
}

export function sortProviderStatuses(statuses: readonly ProviderOption[]): ProviderOption[] {
  return statuses
    .map((option, idx) => ({ option, idx }))
    .sort((a, b) => compareStatusRank(a.option, b.option, a.idx - b.idx))
    .map((entry) => entry.option);
}

/** Honors explicit `provider.statuses` `is_closed` boolean (true OR false) BEFORE fallback closed sets. */
export function isStatusClosed(
  status?: string | null,
  provider?: ProviderDescriptor | null,
): boolean {
  const st = (status ?? "").trim().toLowerCase();
  if (!st) return false;
  const matched = findProviderStatusOption(status, provider);
  if (matched && typeof matched.is_closed === "boolean") return matched.is_closed;
  return CLOSED_STATUS_VALUES.has(st) || CLOSED_STATUS_VALUES.has(normalizeStatusKey(st));
}

export function isAlertClosedByWorkflow(
  alert: AlertQueueItem,
  provider?: ProviderDescriptor | null,
): boolean {
  if (typeof alert.closed_at === "string" && alert.closed_at.trim().length > 0) return true;
  const matchedByStatus = findProviderStatusOption(alert.status, provider);
  if (matchedByStatus && typeof matchedByStatus.is_closed === "boolean") return matchedByStatus.is_closed;
  if (isStatusClosed(alert.status, provider)) return true;

  const label = (alert.status_label ?? "").trim();
  if (label) {
    const matchedByLabel = findProviderStatusOption(label, provider);
    if (matchedByLabel && typeof matchedByLabel.is_closed === "boolean") return matchedByLabel.is_closed;
  }

  const raw = alert.raw_json ?? {};
  const statusEnd = ownGet(raw, "status_end");
  if (
    statusEnd === true ||
    String(statusEnd ?? "").trim().toLowerCase() === "true" ||
    String(statusEnd ?? "").trim() === "1"
  ) {
    return true;
  }
  return String(ownGet(raw, "status_group") ?? "").trim().toLowerCase() === "closed";
}

export function findInProgressStatusOption(provider?: ProviderDescriptor | null): ProviderOption | undefined {
  return (
    findProviderStatusOption("in_progress", provider) ??
    findProviderStatusOption("in-progress", provider) ??
    findProviderStatusOption("2", provider)
  );
}

export function isInProgressStatus(status?: string | null, provider?: ProviderDescriptor | null): boolean {
  const trimmed = (status ?? "").trim();
  if (!trimmed || isStatusClosed(trimmed, provider)) return false;
  const inProgOpt = findInProgressStatusOption(provider);
  if (inProgOpt && statusValuesEqual(trimmed, inProgOpt.value, provider)) return true;
  const keys = canonicalStatusKeys(trimmed);
  return keys.includes("in_progress") || keys.includes("2");
}

function lookupAllowedTransitionValues(
  currentStatus: string | undefined | null,
  provider: ProviderDescriptor,
): string[] | null {
  const map = provider.allowed_transitions;
  if (!map || typeof map !== "object") return null;
  const entries = Object.entries(map);
  const trimmed = (currentStatus ?? "").trim();
  if (entries.length === 0 || !trimmed) return null;

  const matchedCurrent = findProviderStatusOption(trimmed, provider);
  if (Object.prototype.hasOwnProperty.call(map, trimmed)) return map[trimmed] ?? [];
  if (matchedCurrent && Object.prototype.hasOwnProperty.call(map, matchedCurrent.value)) {
    return map[matchedCurrent.value] ?? [];
  }

  const sourceKeys = new Set<string>(canonicalStatusKeys(trimmed));
  if (matchedCurrent) {
    for (const k of canonicalStatusKeys(matchedCurrent.value)) sourceKeys.add(k);
    for (const k of canonicalStatusKeys(matchedCurrent.label)) sourceKeys.add(k);
  }
  for (const [key, targets] of entries) {
    if (canonicalStatusKeys(key).some((c) => sourceKeys.has(c))) return targets ?? [];
  }
  return null;
}

/**
 * Returns allowed target statuses for `currentStatus`.
 * When `provider.workflow_enforced` is true, fails closed on missing/unmatched transitions
 * and strictly filters targets against enabled `provider.statuses` (hiding disabled statuses).
 */
export function getAllowedTargetStatuses(
  currentStatus: string | undefined | null,
  provider?: ProviderDescriptor | null,
): ProviderOption[] {
  if (!provider || provider.statuses.length === 0) return [];
  if (!provider.workflow_enforced) return sortProviderStatuses(provider.statuses);

  const rawTargets = lookupAllowedTransitionValues(currentStatus, provider);
  if (!rawTargets || rawTargets.length === 0) return [];

  const seen = new Set<string>();
  const resolved: ProviderOption[] = [];
  for (const targetRef of rawTargets) {
    const matched = findProviderStatusOption(targetRef, provider);
    if (!matched) continue;
    const dedupeKey = matched.value.trim().toLowerCase();
    if (seen.has(dedupeKey)) continue;
    seen.add(dedupeKey);
    resolved.push(matched);
  }

  const orderIndex = new Map<string, number>(
    provider.statuses.map((s, idx) => [s.value.trim().toLowerCase(), idx]),
  );
  resolved.sort((a, b) =>
    compareStatusRank(
      a,
      b,
      (orderIndex.get(a.value.trim().toLowerCase()) ?? Number.MAX_SAFE_INTEGER) -
        (orderIndex.get(b.value.trim().toLowerCase()) ?? Number.MAX_SAFE_INTEGER),
    ),
  );
  return resolved;
}

export function isTransitionAllowed(
  currentStatus: string | undefined | null,
  targetStatus: string | undefined | null,
  provider?: ProviderDescriptor | null,
): boolean {
  const target = (targetStatus ?? "").trim();
  if (!target) return false;
  if (!provider) return true;
  if (!provider.workflow_enforced) {
    return provider.statuses.length === 0 || Boolean(findProviderStatusOption(target, provider));
  }
  const targetOpt = findProviderStatusOption(target, provider);
  if (!targetOpt) return false;
  const targetKey = targetOpt.value.trim().toLowerCase();
  return getAllowedTargetStatuses(currentStatus, provider).some(
    (opt) => opt.value.trim().toLowerCase() === targetKey,
  );
}

export function isDefaultDisposition(
  disposition: string | undefined | null,
  provider?: ProviderDescriptor | null,
): boolean {
  const trimmed = (disposition ?? "").trim();
  if (!trimmed) return false;
  const matched = findProviderDispositionOption(trimmed, provider);
  if (matched?.is_default === true) return true;
  if (provider?.default_disposition?.trim()) {
    if (dispositionValuesEqual(trimmed, provider.default_disposition, provider)) return true;
    if (matched?.is_default === false) return false;
  }
  const keys = canonicalDispositionKeys(trimmed);
  if (keys.includes("disposition:6") || keys.includes("undetermined")) return true;
  return Boolean(matched && normalizeStatusKey(matched.label) === "undetermined");
}

export function isDispositionRequiredForTarget(
  targetStatus: string | undefined | null,
  provider?: ProviderDescriptor | null,
): boolean {
  return Boolean(provider?.require_disposition_on_close) && isStatusClosed(targetStatus, provider);
}

export function isDispositionValidForTarget(
  targetStatus: string | undefined | null,
  disposition: string | undefined | null,
  provider?: ProviderDescriptor | null,
): boolean {
  const trimmed = (disposition ?? "").trim();
  if (isDispositionRequiredForTarget(targetStatus, provider)) {
    if (!trimmed) return false;
    const matched = findProviderDispositionOption(trimmed, provider);
    if (!matched) return false;
    return !isDefaultDisposition(matched.value, provider) && !isDefaultDisposition(trimmed, provider);
  }
  if (!trimmed || isDefaultDisposition(trimmed, provider)) return true;
  if (provider?.workflow_enforced && provider.dispositions.length > 0) {
    return Boolean(findProviderDispositionOption(trimmed, provider));
  }
  return true;
}

export function getDispositionValidationError(
  targetStatus: string | undefined | null,
  disposition: string | undefined | null,
  provider?: ProviderDescriptor | null,
): string | null {
  if (isDispositionValidForTarget(targetStatus, disposition, provider)) return null;
  if (!(disposition ?? "").trim()) return "Select a disposition before closing into this End Status.";
  if (!findProviderDispositionOption(disposition, provider)) {
    return "Selected disposition is not valid for this provider.";
  }
  return "Default disposition (Undetermined) cannot be used to close into an End Status.";
}

export function getSelectableDispositionsForTarget(
  targetStatus: string | undefined | null,
  provider?: ProviderDescriptor | null,
): ProviderDispositionOption[] {
  const all = provider?.dispositions ?? [];
  return isDispositionRequiredForTarget(targetStatus, provider)
    ? all.filter((d) => !isDefaultDisposition(d.value, provider))
    : [...all];
}

function isCustomCloseStatusOption(opt: ProviderOption): boolean {
  if (typeof opt.is_custom === "boolean") return opt.is_custom;
  const lower = opt.value.trim().toLowerCase();
  return !(CLOSED_STATUS_VALUES.has(lower) || CLOSED_STATUS_VALUES.has(normalizeStatusKey(lower)));
}

function canTransitionToInProgress(item: AlertQueueItem, provider: ProviderDescriptor): boolean {
  const inProgOpt = findInProgressStatusOption(provider);
  if (!inProgOpt) return false;
  const targetKey = inProgOpt.value.trim().toLowerCase();
  return getAllowedTargetStatuses(item.status, provider).some(
    (opt) => opt.value.trim().toLowerCase() === targetKey,
  );
}

export function canQuickStartInProgress(item: AlertQueueItem, provider?: ProviderDescriptor | null): boolean {
  if (!provider || isAlertClosedByWorkflow(item, provider) || isInProgressStatus(item.status, provider)) {
    return false;
  }
  return canTransitionToInProgress(item, provider);
}

export function canQuickReopenInProgress(item: AlertQueueItem, provider?: ProviderDescriptor | null): boolean {
  return Boolean(provider && isAlertClosedByWorkflow(item, provider) && canTransitionToInProgress(item, provider));
}

export function getQuickCloseTargetStatuses(
  item: AlertQueueItem,
  provider?: ProviderDescriptor | null,
): QuickCloseTargets {
  if (!provider) return { standard: [], custom: [], all: [] };
  const closedTargets = getAllowedTargetStatuses(item.status, provider).filter(
    (opt) => isStatusClosed(opt.value, provider) && !statusValuesEqual(opt.value, item.status, provider),
  );
  const standard: ProviderOption[] = [];
  const custom: ProviderOption[] = [];
  for (const opt of closedTargets) {
    (isCustomCloseStatusOption(opt) ? custom : standard).push(opt);
  }
  return { standard, custom, all: closedTargets };
}

export function getQuickWorkflowSummary(
  item: AlertQueueItem,
  provider?: ProviderDescriptor | null,
): QuickWorkflowSummary {
  return {
    isClosed: isAlertClosedByWorkflow(item, provider),
    isInProgress: isInProgressStatus(item.status, provider),
    canQuickStartInProgress: canQuickStartInProgress(item, provider),
    canQuickReopenInProgress: canQuickReopenInProgress(item, provider),
    inProgressTarget: findInProgressStatusOption(provider) ?? null,
    closeTargets: getQuickCloseTargetStatuses(item, provider),
    allowedTargets: getAllowedTargetStatuses(item.status, provider),
    requiresDispositionOnClose: Boolean(provider?.require_disposition_on_close),
  };
}
