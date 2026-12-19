import { describe, expect, it } from "vitest";
import type { AlertQueueItem, ProviderDescriptor } from "../../types";
import { CLOSED_STATUS_VALUES, DEFAULT_BUILT_IN_PROVIDERS } from "../alertProviderCatalog";
import {
  isAlertClosed,
  isStatusClosed,
  matchProviderDispositionValue,
  matchProviderStatusValue,
  resolveDispositionDisplayLabel,
  resolveStatusDisplayLabel,
} from "../alertProviders";
import {
  buildShiftHandoffDigest,
  computeAlertSla,
  DEFAULT_QUEUE_SLA_CONFIG,
  formatMinutesCompact,
  isAlertClosedStatus,
} from "../queueSla";
import {
  buildQueueAutocomplete,
  getQueryTokenValues,
  matchesQueueQuery,
  parseQueueQuery,
  setQueryToken,
} from "../queueQueryParser";
import {
  canonicalDispositionKeys,
  canonicalStatusKeys,
  canQuickReopenInProgress,
  canQuickStartInProgress,
  formatFallbackDispositionLabel,
  formatFallbackStatusLabel,
  getAllowedTargetStatuses,
  getDispositionValidationError,
  getQuickCloseTargetStatuses,
  getQuickWorkflowSummary,
  getSelectableDispositionsForTarget,
  isDefaultDisposition,
  isDispositionRequiredForTarget,
  isDispositionValidForTarget,
  isTransitionAllowed,
  normalizeStatusKey,
} from "./workflow";

function makeEnforcedSplunkProvider(
  overrides: Partial<ProviderDescriptor> = {},
): ProviderDescriptor {
  return {
    id: "splunk_es",
    display_name: "Splunk ES",
    short_badge: "SPLUNK",
    category: "siem",
    ui_card_type: "siem_notable",
    accent_color: "emerald",
    builtin: true,
    configured: true,
    supports_polling: true,
    supports_writeback: true,
    workflow_enforced: true,
    require_disposition_on_close: true,
    default_disposition: "disposition:6",
    // Pending (3) and Resolved (4) are intentionally disabled/excluded by ES config.
    statuses: [
      { value: "new", label: "New", is_closed: false, is_custom: false, is_default: true, rank: 1 },
      { value: "in_progress", label: "In-progress", is_closed: false, is_custom: false, rank: 2 },
      { value: "closed", label: "Closed", is_closed: true, is_custom: false, rank: 5 },
      {
        value: "7",
        label: "Closed - Escalated",
        is_closed: true,
        is_custom: true,
        description: "Escalated to incident response",
        rank: 7,
      },
      {
        value: "6",
        label: "Closed - Tuning Needed",
        is_closed: true,
        is_custom: true,
        description: "Requires detection tuning",
        rank: 6,
      },
      {
        value: "11",
        label: "Closed - Authorized Test",
        is_closed: true,
        is_custom: true,
        rank: 11,
      },
    ],
    dispositions: [
      { value: "disposition:1", label: "True Positive - Suspicious Activity", tone: "danger" },
      { value: "disposition:2", label: "Benign Positive - Suspicious But Expected", tone: "warn" },
      { value: "disposition:3", label: "False Positive - Incorrect Analytic Logic", tone: "ok" },
      { value: "disposition:6", label: "Undetermined", tone: "neutral", is_default: true },
      { value: "disposition:7", label: "Authorized Red Team Exercise", tone: "ok" },
    ],
    actions: [
      {
        id: "mark_in_progress",
        label: "Mark In-progress",
        kind: "triage",
        risk_level: "safe",
        default_status: "in_progress",
        default_disposition: "disposition:6",
        requires_note: false,
        requires_confirmation: false,
        confirmation_hint: "",
      },
      {
        id: "close_true_positive",
        label: "Close as True Positive",
        kind: "closeout",
        risk_level: "safe",
        default_status: "closed",
        default_disposition: "disposition:1",
        requires_note: true,
        requires_confirmation: false,
        confirmation_hint: "",
      },
    ],
    allowed_transitions: {
      new: ["in_progress"],
      // Includes disabled statuses ("pending", "resolved") to prove they are hidden/filtered out.
      in_progress: ["pending", "resolved", "closed", "7", "6", "11"],
      closed: ["in_progress"],
      "6": ["in_progress"],
      "7": ["in_progress"],
      "11": ["in_progress"],
      // Disabled source status still exposes its valid escape transition if an old alert is stuck there.
      pending: ["in_progress"],
    },
    ...overrides,
  };
}

function makeAlert(overrides: Partial<AlertQueueItem> = {}): AlertQueueItem {
  return {
    id: "al_es_1",
    workspace_id: "ws_default",
    source: "splunk_es",
    external_id: "notable-1001",
    title: "Suspicious process on host-01.example.com",
    severity: "high",
    status: "new",
    status_label: "New",
    disposition: "disposition:6",
    disposition_label: "Undetermined",
    assignee: "",
    tenant_id: "org_fi",
    entities: ["host-01.example.com", "198.51.100.42"],
    summary: "Synthetic test finding",
    raw_json: {},
    occurred_at: "2026-12-19T10:00:00.000Z",
    updated_at: "2026-12-19T10:05:00.000Z",
    unread: true,
    closed_at: null,
    closed_by: null,
    ...overrides,
  };
}

describe("esWorkflow dynamic transition graph & policy helpers", () => {
  describe("a) getAllowedTargetStatuses & transition enforcement", () => {
    it("blocks New -> Closed and New -> custom End Statuses when workflow_enforced is true", () => {
      const provider = makeEnforcedSplunkProvider();
      const targets = getAllowedTargetStatuses("new", provider);

      expect(targets.map((s) => s.value)).toEqual(["in_progress"]);
      expect(isTransitionAllowed("new", "in_progress", provider)).toBe(true);
      expect(isTransitionAllowed("new", "In-progress", provider)).toBe(true);
      expect(isTransitionAllowed("new", "closed", provider)).toBe(false);
      expect(isTransitionAllowed("new", "6", provider)).toBe(false);
      expect(isTransitionAllowed("new", "7", provider)).toBe(false);
      expect(isTransitionAllowed("new", "pending", provider)).toBe(false);
    });

    it("hides disabled statuses (Pending, Resolved) and surfaces custom End Statuses sorted by rank from In-progress", () => {
      const provider = makeEnforcedSplunkProvider();
      const targets = getAllowedTargetStatuses("in_progress", provider);

      // Pending and Resolved are disabled (absent from provider.statuses) so must be hidden.
      // Remaining End Statuses are sorted by rank: 5 (closed), 6, 7, 11.
      expect(targets.map((s) => s.value)).toEqual(["closed", "6", "7", "11"]);
      expect(targets.some((s) => s.value === "pending" || s.value === "resolved")).toBe(false);
      expect(isTransitionAllowed("in_progress", "pending", provider)).toBe(false);
      expect(isTransitionAllowed("in_progress", "resolved", provider)).toBe(false);
      expect(isTransitionAllowed("in_progress", "new", provider)).toBe(false);
      expect(isTransitionAllowed("in_progress", "6", provider)).toBe(true);
      expect(isTransitionAllowed("in_progress", "11", provider)).toBe(true);
    });

    it("allows In-progress reopen from standard Closed and every custom End Status, while blocking End -> New", () => {
      const provider = makeEnforcedSplunkProvider();

      for (const endStatus of ["closed", "5", "6", "7", "11", "Closed - Escalated"]) {
        const targets = getAllowedTargetStatuses(endStatus, provider);
        expect(targets.map((s) => s.value)).toEqual(["in_progress"]);
        expect(isTransitionAllowed(endStatus, "in_progress", provider)).toBe(true);
        expect(isTransitionAllowed(endStatus, "In-progress", provider)).toBe(true);
        expect(isTransitionAllowed(endStatus, "new", provider)).toBe(false);
      }
    });

    it("fails closed when workflow_enforced is true and transition graph is missing, empty, or lacks current status", () => {
      const noTransitions = makeEnforcedSplunkProvider({ allowed_transitions: {} });
      expect(getAllowedTargetStatuses("new", noTransitions)).toEqual([]);
      expect(getAllowedTargetStatuses("in_progress", noTransitions)).toEqual([]);
      expect(isTransitionAllowed("in_progress", "closed", noTransitions)).toBe(false);

      const undefinedTransitions = makeEnforcedSplunkProvider({ allowed_transitions: undefined });
      expect(getAllowedTargetStatuses("new", undefinedTransitions)).toEqual([]);

      const provider = makeEnforcedSplunkProvider();
      expect(getAllowedTargetStatuses("unlisted_status", provider)).toEqual([]);
      // Disabled source status ("pending") that IS listed in allowed_transitions can still escape to in_progress.
      expect(getAllowedTargetStatuses("pending", provider).map((s) => s.value)).toEqual(["in_progress"]);
    });

    it("supports numeric ES code keys inside allowed_transitions and returns all statuses when workflow_enforced is false", () => {
      const numericGraph = makeEnforcedSplunkProvider({
        allowed_transitions: {
          "1": ["2"],
          "2": ["5", "6"],
          "5": ["2"],
          "6": ["2"],
        },
      });
      expect(getAllowedTargetStatuses("new", numericGraph).map((s) => s.value)).toEqual(["in_progress"]);
      expect(getAllowedTargetStatuses("In-progress", numericGraph).map((s) => s.value)).toEqual(["closed", "6"]);
      expect(getAllowedTargetStatuses("6", numericGraph).map((s) => s.value)).toEqual(["in_progress"]);

      const relaxed = makeEnforcedSplunkProvider({ workflow_enforced: false });
      expect(getAllowedTargetStatuses("new", relaxed).map((s) => s.value)).toEqual([
        "new",
        "in_progress",
        "closed",
        "6",
        "7",
        "11",
      ]);
    });
  });

  describe("b) isDispositionRequiredForTarget & isDispositionValidForTarget", () => {
    it("requires non-default listed disposition for standard Closed and any custom End Status when enabled", () => {
      const provider = makeEnforcedSplunkProvider();

      expect(isDispositionRequiredForTarget("closed", provider)).toBe(true);
      expect(isDispositionRequiredForTarget("6", provider)).toBe(true);
      expect(isDispositionRequiredForTarget("7", provider)).toBe(true);
      expect(isDispositionRequiredForTarget("Closed - Escalated", provider)).toBe(true);
      expect(isDispositionRequiredForTarget("in_progress", provider)).toBe(false);
      expect(isDispositionRequiredForTarget("In-progress", provider)).toBe(false);
      expect(isDispositionRequiredForTarget("new", provider)).toBe(false);

      // Reject empty, default (disposition:6 / Undetermined), and unlisted dispositions on any End Status.
      for (const endTarget of ["closed", "6", "7", "11"]) {
        expect(isDispositionValidForTarget(endTarget, "", provider)).toBe(false);
        expect(isDispositionValidForTarget(endTarget, "   ", provider)).toBe(false);
        expect(isDispositionValidForTarget(endTarget, "disposition:6", provider)).toBe(false);
        expect(isDispositionValidForTarget(endTarget, "undetermined", provider)).toBe(false);
        expect(isDispositionValidForTarget(endTarget, "Undetermined", provider)).toBe(false);
        expect(isDispositionValidForTarget(endTarget, "disposition:999", provider)).toBe(false);
        expect(isDispositionValidForTarget(endTarget, "not_a_real_disposition", provider)).toBe(false);

        // Accept valid built-in and custom listed dispositions.
        expect(isDispositionValidForTarget(endTarget, "disposition:1", provider)).toBe(true);
        expect(isDispositionValidForTarget(endTarget, "true_positive", provider)).toBe(true);
        expect(isDispositionValidForTarget(endTarget, "disposition:7", provider)).toBe(true);
        expect(isDispositionValidForTarget(endTarget, "Authorized Red Team Exercise", provider)).toBe(true);
        expect(getDispositionValidationError(endTarget, "disposition:6", provider)).toBeTruthy();
        expect(getDispositionValidationError(endTarget, "disposition:1", provider)).toBeNull();
      }
    });

    it("allows empty or Undetermined disposition when transitioning to In-progress or when requirement is disabled", () => {
      const provider = makeEnforcedSplunkProvider();
      expect(isDispositionValidForTarget("in_progress", "", provider)).toBe(true);
      expect(isDispositionValidForTarget("in_progress", "disposition:6", provider)).toBe(true);
      expect(isDispositionValidForTarget("in_progress", "undetermined", provider)).toBe(true);
      expect(isDefaultDisposition("disposition:6", provider)).toBe(true);
      expect(isDefaultDisposition("Undetermined", provider)).toBe(true);
      expect(isDefaultDisposition("disposition:1", provider)).toBe(false);

      expect(getSelectableDispositionsForTarget("closed", provider).map((d) => d.value)).toEqual([
        "disposition:1",
        "disposition:2",
        "disposition:3",
        "disposition:7",
      ]);
      expect(getSelectableDispositionsForTarget("in_progress", provider)).toHaveLength(5);

      const optionalDisp = makeEnforcedSplunkProvider({ require_disposition_on_close: false });
      expect(isDispositionRequiredForTarget("closed", optionalDisp)).toBe(false);
      expect(isDispositionValidForTarget("closed", "", optionalDisp)).toBe(true);
      expect(isDispositionValidForTarget("closed", "disposition:6", optionalDisp)).toBe(true);
    });
  });

  describe("c) isStatusClosed honors explicit provider is_closed flag and removes prior hardcoded '9'", () => {
    it("removes prior hardcoded '9' from fallback closed status sets", () => {
      expect(CLOSED_STATUS_VALUES.has("9")).toBe(false);
      expect(isStatusClosed("9")).toBe(false);
      expect(isStatusClosed("9", null)).toBe(false);
      expect(isAlertClosedStatus("9")).toBe(false);
    });

    it("honors explicit provider.statuses is_closed=false BEFORE fallback closed sets", () => {
      const provider = makeEnforcedSplunkProvider({
        statuses: [
          { value: "new", label: "New", is_closed: false },
          { value: "4", label: "Resolved", is_closed: false },
          { value: "9", label: "Peer Review", is_closed: false, is_custom: true },
          { value: "6", label: "Closed - Escalated", is_closed: true, is_custom: true },
        ],
      });

      // Fallback set contains "4" / "resolved", but explicit provider metadata says is_closed=false.
      expect(isStatusClosed("4", provider)).toBe(false);
      expect(isStatusClosed("resolved", provider)).toBe(false);
      expect(isStatusClosed("9", provider)).toBe(false);
      // Custom status "6" is NOT in fallback set, but explicit provider metadata says is_closed=true.
      expect(isStatusClosed("6", provider)).toBe(true);
      expect(isStatusClosed("Closed - Escalated", provider)).toBe(true);
    });

    it("still treats status '9' as closed if a provider explicitly marks it is_closed=true", () => {
      const provider = makeEnforcedSplunkProvider({
        statuses: [
          { value: "9", label: "Closed - Archived", is_closed: true, is_custom: true },
        ],
      });
      expect(isStatusClosed("9", provider)).toBe(true);
    });
  });

  describe("d) Hyphenated In-progress normalization across helpers", () => {
    it("matches In-progress, in-progress, In Progress, in_progress, and code 2 cleanly", () => {
      const provider = makeEnforcedSplunkProvider();

      expect(normalizeStatusKey("In-progress")).toBe("in_progress");
      expect(normalizeStatusKey("in-progress")).toBe("in_progress");
      expect(normalizeStatusKey("In Progress")).toBe("in_progress");
      expect(normalizeStatusKey("IN_PROGRESS")).toBe("in_progress");

      expect(matchProviderStatusValue("In-progress", provider)).toBe("in_progress");
      expect(matchProviderStatusValue("in-progress", provider)).toBe("in_progress");
      expect(matchProviderStatusValue("In Progress", provider)).toBe("in_progress");
      expect(matchProviderStatusValue("2", provider)).toBe("in_progress");

      expect(matchProviderDispositionValue("Undetermined", provider)).toBe("disposition:6");
      expect(matchProviderDispositionValue("true_positive", provider)).toBe("disposition:1");

      const alert = makeAlert({ status: "In-progress", status_label: "" });
      expect(resolveStatusDisplayLabel(alert, provider)).toBe("In-progress");
      expect(getAllowedTargetStatuses("In-progress", provider).map((s) => s.value)).toEqual([
        "closed",
        "6",
        "7",
        "11",
      ]);

      // Stale "In-progress" label on a custom End Status should resolve to the closed status label.
      const closedWithStaleLabel = makeAlert({
        status: "6",
        status_label: "In-progress",
        disposition: "disposition:1",
        disposition_label: "Undetermined",
      });
      expect(resolveStatusDisplayLabel(closedWithStaleLabel, provider)).toBe("Closed - Tuning Needed");
      expect(resolveDispositionDisplayLabel(closedWithStaleLabel, provider)).toBe(
        "True Positive - Suspicious Activity",
      );
    });
  });

  describe("e) queueSla treats arbitrary custom End Statuses as closed via provider is_closed or closed_at", () => {
    it("marks alerts in custom End Statuses as SLA closed via provider.statuses is_closed", () => {
      const provider = makeEnforcedSplunkProvider();
      const now = Date.parse("2026-12-19T14:00:00.000Z"); // 4 hours past occurred_at -> would breach high SLA (60m) if open
      const customClosed = makeAlert({
        status: "6",
        status_label: "Closed - Tuning Needed",
        closed_at: null,
      });
      const openPriorNine = makeAlert({
        id: "al_es_9",
        status: "9",
        status_label: "Custom Open 9",
        closed_at: null,
      });

      expect(isAlertClosedStatus("6", provider)).toBe(true);
      expect(computeAlertSla(customClosed, DEFAULT_QUEUE_SLA_CONFIG, now, provider).status).toBe("closed");
      expect(computeAlertSla(openPriorNine, DEFAULT_QUEUE_SLA_CONFIG, now, provider).status).toBe("breached");
    });

    it("marks alerts with non-empty closed_at as SLA closed even when provider descriptor is omitted", () => {
      const now = Date.parse("2026-12-19T14:00:00.000Z");
      const closedByTimestamp = makeAlert({
        status: "11",
        status_label: "Closed - Authorized Test",
        closed_at: "2026-12-19T10:20:00.000Z",
      });
      const reopenedAlert = makeAlert({
        id: "al_es_reopened",
        status: "in_progress",
        status_label: "In-progress",
        closed_at: null,
        raw_json: { status_end: "1" },
      });
      const provider = makeEnforcedSplunkProvider();

      expect(computeAlertSla(closedByTimestamp, DEFAULT_QUEUE_SLA_CONFIG, now).status).toBe("closed");
      // Reopened alert with explicit is_closed=false and cleared closed_at must NOT be treated as closed by stale raw_json.
      expect(isAlertClosed(reopenedAlert, provider)).toBe(false);
      expect(computeAlertSla(reopenedAlert, DEFAULT_QUEUE_SLA_CONFIG, now, provider).status).toBe("breached");

      const digest = buildShiftHandoffDigest({
        alerts: [closedByTimestamp, reopenedAlert],
        slaConfig: DEFAULT_QUEUE_SLA_CONFIG,
        analystId: "analyst-1",
        nowMs: now,
        providers: [provider],
      });
      expect(digest).toContain("**Open Queue:** 1");
      expect(digest).toContain("**SLA Breached:** 1");
    });
  });

  describe("f) quick-action next-step classification helpers", () => {
    it("enables 1-click In-progress and hides closeout targets on New alerts under enforced workflow", () => {
      const provider = makeEnforcedSplunkProvider();
      const newAlert = makeAlert({ status: "new" });

      expect(canQuickStartInProgress(newAlert, provider)).toBe(true);
      expect(canQuickReopenInProgress(newAlert, provider)).toBe(false);

      const closeTargets = getQuickCloseTargetStatuses(newAlert, provider);
      expect(closeTargets.standard).toEqual([]);
      expect(closeTargets.custom).toEqual([]);
      expect(closeTargets.all).toEqual([]);
    });

    it("separates standard Closed vs custom End Statuses sorted by rank when alert is In-progress", () => {
      const provider = makeEnforcedSplunkProvider();
      const inProgAlert = makeAlert({ status: "In-progress", status_label: "In-progress" });

      expect(canQuickStartInProgress(inProgAlert, provider)).toBe(false);
      expect(canQuickReopenInProgress(inProgAlert, provider)).toBe(false);

      const closeTargets = getQuickCloseTargetStatuses(inProgAlert, provider);
      expect(closeTargets.standard.map((s) => s.value)).toEqual(["closed"]);
      expect(closeTargets.custom.map((s) => s.value)).toEqual(["6", "7", "11"]);
      expect(closeTargets.all.map((s) => s.value)).toEqual(["closed", "6", "7", "11"]);

      const summary = getQuickWorkflowSummary(inProgAlert, provider);
      expect(summary.isClosed).toBe(false);
      expect(summary.isInProgress).toBe(true);
      expect(summary.canQuickStartInProgress).toBe(false);
      expect(summary.canQuickReopenInProgress).toBe(false);
      expect(summary.requiresDispositionOnClose).toBe(true);
      expect(summary.closeTargets.custom.map((s) => s.value)).toEqual(["6", "7", "11"]);
    });

    it("offers quick Reopen to In-progress (not quick Start or re-close) from standard and custom End Statuses", () => {
      const provider = makeEnforcedSplunkProvider();
      const customClosedAlert = makeAlert({
        status: "7",
        status_label: "Closed - Escalated",
        closed_at: "2026-12-19T11:00:00.000Z",
      });

      expect(canQuickStartInProgress(customClosedAlert, provider)).toBe(false);
      expect(canQuickReopenInProgress(customClosedAlert, provider)).toBe(true);
      expect(getQuickCloseTargetStatuses(customClosedAlert, provider).all).toEqual([]);

      const summary = getQuickWorkflowSummary(customClosedAlert, provider);
      expect(summary.isClosed).toBe(true);
      expect(summary.canQuickReopenInProgress).toBe(true);
      expect(summary.inProgressTarget?.value).toBe("in_progress");
    });
  });

  describe("g) human-readable catalog labels, disposition/status fallbacks, and day-balanced SLA durations", () => {
    it("removes raw numeric suffixes from default Splunk ES status catalog labels", () => {
      const splunk = DEFAULT_BUILT_IN_PROVIDERS.find((p) => p.id === "splunk_es");
      expect(splunk).toBeDefined();
      expect(splunk?.statuses.map((s) => s.label)).toEqual([
        "New",
        "In Progress",
        "Pending",
        "Resolved",
        "Closed",
      ]);
      for (const st of splunk?.statuses ?? []) {
        expect(st.label).not.toMatch(/\(\d+\)/);
      }
    });

    it("formats fallback status and disposition labels in Title Case without raw disposition:N or lowercase undetermined", () => {
      expect(
        resolveDispositionDisplayLabel(makeAlert({ disposition: "", disposition_label: "" }), null),
      ).toBe("Undetermined");
      expect(
        resolveDispositionDisplayLabel(
          makeAlert({ disposition: "undetermined", disposition_label: "" }),
          null,
        ),
      ).toBe("Undetermined");
      expect(
        resolveDispositionDisplayLabel(
          makeAlert({ disposition: "disposition:1", disposition_label: "" }),
          null,
        ),
      ).toBe("True Positive");
      expect(
        resolveDispositionDisplayLabel(
          makeAlert({ disposition: "disposition:4", disposition_label: "" }),
          null,
        ),
      ).toBe("False Positive - Inaccurate Data");
      expect(
        resolveDispositionDisplayLabel(
          makeAlert({ disposition: "disposition:7", disposition_label: "" }),
          null,
        ),
      ).toBe("Disposition 7");
      expect(
        resolveDispositionDisplayLabel(
          makeAlert({ disposition: "true_positive", disposition_label: "Undetermined" }),
          null,
        ),
      ).toBe("True Positive");
      expect(
        resolveStatusDisplayLabel(makeAlert({ status: "closed", status_label: "New" }), null),
      ).toBe("Closed");
      expect(
        resolveStatusDisplayLabel(makeAlert({ status: "6", status_label: "" }), null),
      ).toBe("Status 6");
    });

    it("formats SLA durations cleanly with day-balanced units for >= 24h while preserving compact hours/minutes", () => {
      expect(formatMinutesCompact(45)).toBe("45m");
      expect(formatMinutesCompact(60)).toBe("1h");
      expect(formatMinutesCompact(90)).toBe("1h 30m");
      expect(formatMinutesCompact(1440)).toBe("1d 0h");
      expect(formatMinutesCompact(48 * 60 + 15)).toBe("2d 0h");
      expect(formatMinutesCompact(50 * 60 + 20)).toBe("2d 2h");
    });
  });

  describe("h) Object.prototype key hardening in workflow & queueQueryParser (Finding #7.3)", () => {
    const PROTO_KEYS = ["toString", "constructor", "valueOf", "__proto__", "hasOwnProperty"] as const;

    it("never resolves inherited Object.prototype properties in status/disposition label and canonical key helpers", () => {
      const provider = makeEnforcedSplunkProvider();

      for (const hostile of PROTO_KEYS) {
        const statusLabel = formatFallbackStatusLabel(hostile);
        expect(typeof statusLabel).toBe("string");
        expect(statusLabel).not.toContain("[object Object]");
        expect(statusLabel).not.toContain("function ");
        expect(statusLabel).not.toContain("[native code]");

        const dispLabel = formatFallbackDispositionLabel(hostile);
        expect(typeof dispLabel).toBe("string");
        expect(dispLabel).not.toContain("[object Object]");
        expect(dispLabel).not.toContain("function ");
        expect(dispLabel).not.toContain("[native code]");

        const sKeys = canonicalStatusKeys(hostile);
        expect(sKeys.every((k) => typeof k === "string" && !k.includes("[object Object]") && !k.includes("function "))).toBe(true);

        const dKeys = canonicalDispositionKeys(hostile);
        expect(dKeys.every((k) => typeof k === "string" && !k.includes("[object Object]") && !k.includes("function "))).toBe(true);

        expect(getAllowedTargetStatuses(hostile, provider)).toEqual([]);
        expect(isTransitionAllowed(hostile, "in_progress", provider)).toBe(false);
        expect(isTransitionAllowed("new", hostile, provider)).toBe(false);
      }
    });

    it("guards KEY_ALIAS_GROUP, SEV_ALIASES, and VERDICT_SYNONYMS in queueQueryParser against Object.prototype keys", () => {
      const provider = makeEnforcedSplunkProvider();
      const alert = makeAlert();

      for (const hostile of PROTO_KEYS) {
        expect(() => matchesQueueQuery(alert, parseQueueQuery(`${hostile}:sample`), { provider })).not.toThrow();
        expect(matchesQueueQuery(alert, parseQueueQuery(`${hostile}:sample`), { provider })).toBe(false);

        expect(() => matchesQueueQuery(alert, parseQueueQuery(`sev:${hostile}`), { provider })).not.toThrow();
        expect(matchesQueueQuery(alert, parseQueueQuery(`sev:${hostile}`), { provider })).toBe(false);

        expect(() => matchesQueueQuery(alert, parseQueueQuery(`verdict:${hostile}`), { provider })).not.toThrow();
        expect(matchesQueueQuery(alert, parseQueueQuery(`verdict:${hostile}`), { provider })).toBe(false);

        expect(getQueryTokenValues(`${hostile}:val1`, hostile)).toEqual(["val1"]);
        expect(setQueryToken("sev:high", hostile, ["val2"])).toBe(`sev:high ${hostile}:val2`);
        expect(() =>
          buildQueueAutocomplete(`${hostile}:x`, hostile.length + 2, [alert], new Map(), [provider]),
        ).not.toThrow();
      }
    });
  });
});
