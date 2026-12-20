// @vitest-environment jsdom
import React from "react";
import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { AlertQueueItem, ProviderDescriptor } from "../types";
import {
  decodeSafeHtmlEntities,
  formatAgeTimeDisplay,
  formatBytes,
  formatCompactExternalId,
  formatDispositionFallbackLabel,
  formatDuration,
  formatHumanTimestamp,
  formatOwnerDisplay,
  formatRelativeTimestamp,
  formatStatusFallbackLabel,
  formatStructuredFieldValue,
  parseFlexibleTimestamp,
  toIsoTimestamp,
} from "./queueFormatters";
import { AttackGraphTimelineTab } from "../views/queue/AttackGraphTimelineTab";
import { SourceEvidenceCard } from "../views/queue/SourceEvidenceCard";
import { DynamicFieldsExplorer } from "../views/queue/inspector/DynamicFieldsExplorer";
import { resolveProviderBlueprint } from "../views/queue/inspector/providerLayouts";
import { ProviderNativeSections } from "../views/queue/inspector/ProviderNativeSections";
import { classifyValueType, flattenRawJson } from "../views/queue/inspector/rawJsonExplorer";

afterEach(() => {
  cleanup();
});

describe("queueFormatters — timestamps", () => {
  it("parses ISO-8601, integer epoch-sec, fractional epoch-sec, 13-digit epoch-ms, and numeric floats", () => {
    const isoDate = parseFlexibleTimestamp("2026-12-19T01:32:12.000+00:00");
    expect(isoDate).not.toBeNull();
    expect(isoDate?.toISOString()).toBe("2026-12-19T01:32:12.000Z");

    // Integer epoch seconds string
    const secStr = parseFlexibleTimestamp("1797643932");
    expect(secStr).not.toBeNull();
    expect(secStr?.getTime()).toBe(1797643932 * 1000);

    // Fractional epoch seconds strings (microsecond & nanosecond precision from ES 8.8)
    const frac6 = parseFlexibleTimestamp("1797644128.143973");
    expect(frac6).not.toBeNull();
    expect(frac6?.getTime()).toBe(Math.round(1797644128.143973 * 1000));

    const frac9 = parseFlexibleTimestamp("1797643931.245665000");
    expect(frac9).not.toBeNull();
    expect(frac9?.getTime()).toBe(Math.round(1797643931.245665 * 1000));

    // 13-digit epoch milliseconds (string and number)
    const msStr = parseFlexibleTimestamp("1797643932450");
    expect(msStr?.getTime()).toBe(1797643932450);
    const msNum = parseFlexibleTimestamp(1797643932450);
    expect(msNum?.getTime()).toBe(1797643932450);

    // Float epoch seconds (as in mc_notes / incident_review)
    const floatNum = parseFlexibleTimestamp(1796586334.589498);
    expect(floatNum?.getTime()).toBe(Math.round(1796586334.589498 * 1000));
  });

  it("rejects non-timestamp numbers and arbitrary strings safely", () => {
    expect(parseFlexibleTimestamp(null)).toBeNull();
    expect(parseFlexibleTimestamp(undefined)).toBeNull();
    expect(parseFlexibleTimestamp("")).toBeNull();
    expect(parseFlexibleTimestamp("   ")).toBeNull();
    expect(parseFlexibleTimestamp(443)).toBeNull();
    expect(parseFlexibleTimestamp("443")).toBeNull();
    expect(parseFlexibleTimestamp("2026")).toBeNull();
    expect(parseFlexibleTimestamp("alert 1")).toBeNull();
    expect(parseFlexibleTimestamp("not-a-date")).toBeNull();
    expect(parseFlexibleTimestamp(NaN)).toBeNull();
    expect(parseFlexibleTimestamp(Infinity)).toBeNull();
  });

  it("formats human timestamps honoring valid IANA timezones and falling back safely on invalid timezones", () => {
    const iso = toIsoTimestamp("1797643932");
    expect(iso).toBe("2026-12-19T01:32:12.000Z");

    const utcStr = formatHumanTimestamp("1797643932", "UTC");
    expect(utcStr).toContain("2026");
    expect(utcStr).toMatch(/UTC|GMT/);

    const nyStr = formatHumanTimestamp("1797643932", "America/New_York");
    expect(nyStr).toContain("2026");
    expect(nyStr).not.toBe(utcStr);

    // Invalid timezone must never throw and still render a human-readable date
    const fallbackStr = formatHumanTimestamp("1797643932", "Mars/Olympus_Mons");
    expect(fallbackStr).toContain("2026");
    expect(fallbackStr).not.toBe("1797643932");
  });

  it("formats relative timestamps using Intl.RelativeTimeFormat for past, present, and future", () => {
    const now = Date.parse("2026-12-19T12:00:00.000Z");
    expect(formatRelativeTimestamp("2026-12-19T11:59:40.000Z", now)).toBe("just now");
    expect(formatRelativeTimestamp("2026-12-19T11:55:00.000Z", now)).toMatch(/5.*min.*ago/i);
    expect(formatRelativeTimestamp("2026-12-19T09:00:00.000Z", now)).toMatch(/3.*hr.*ago|3.*hour.*ago/i);
    expect(formatRelativeTimestamp("2026-12-17T12:00:00.000Z", now)).toMatch(/2.*day.*ago/i);
    expect(formatRelativeTimestamp("2026-12-19T12:10:00.000Z", now)).toMatch(/in 10.*min/i);
  });
});

describe("queueFormatters — bytes, durations, IDs, owners, entities, status/disposition", () => {
  it("formats byte sizes cleanly across B/KB/MB/GB/TB", () => {
    expect(formatBytes(0)).toBe("0 B");
    expect(formatBytes(512)).toBe("512 B");
    expect(formatBytes(1536)).toBe("1.5 KB");
    expect(formatBytes(2_621_440)).toBe("2.5 MB");
    expect(formatBytes(3_221_225_472)).toBe("3.0 GB");
    expect(formatBytes("2048")).toBe("2.0 KB");
    expect(formatBytes(null)).toBe("");
    expect(formatBytes(-5)).toBe("");
  });

  it("formats durations cleanly for seconds and milliseconds including day-balanced output", () => {
    expect(formatDuration(0)).toBe("0s");
    expect(formatDuration(45)).toBe("45s");
    expect(formatDuration(125)).toBe("2m 5s");
    expect(formatDuration(3665)).toBe("1h 1m");
    // 48h 15m -> day-balanced 2d 15m (never 48h 15m)
    expect(formatDuration(48 * 3600 + 15 * 60)).toBe("2d 15m");
    expect(formatDuration(250, "ms")).toBe("250 ms");
    expect(formatDuration(2500, "ms")).toBe("2.5s");
    expect(formatDuration(null)).toBe("");
  });

  it("shortens long Splunk notable IDs and UUIDs cleanly while leaving short IDs intact", () => {
    expect(formatCompactExternalId("ES-1001")).toBe("ES-1001");
    expect(formatCompactExternalId("notable-abc-123")).toBe("notable-abc-123");
    const longSplunk = "5f8a2b1c-9d4e-4f1a-8b2c-1234567890ab@@notable@@time1797643932";
    const compact = formatCompactExternalId(longSplunk);
    expect(compact.length).toBeLessThan(24);
    expect(compact).toContain("5f8a2b1c");
    expect(compact).toContain("643932");
    expect(compact).toContain("…");
  });

  it("prefers raw_json.owner_realname over raw username and normalizes unassigned", () => {
    expect(
      formatOwnerDisplay("jsmith", { owner: "jsmith", owner_realname: "Jordan Smith" }),
    ).toBe("Jordan Smith");
    expect(
      formatOwnerDisplay("JSMITH", { owner: "jsmith", owner_realname: "Jordan Smith" }),
    ).toBe("Jordan Smith");
    expect(
      formatOwnerDisplay("jsmith", { owner: "jsmith", owner_realname: "unassigned" }),
    ).toBe("jsmith");
    expect(formatOwnerDisplay("unassigned", { owner: "unassigned" })).toBe("Unassigned");
    expect(formatOwnerDisplay("", {})).toBe("Unassigned");
    expect(
      formatOwnerDisplay("", { fields: { owner_realname: "Alex Rivera" } }),
    ).toBe("Alex Rivera");
    // Reassigned assignee MUST take precedence over stale raw_json.owner_realname when assignee != raw_json.owner
    expect(
      formatOwnerDisplay("analyst.demo", { owner: "daniel.brooks", owner_realname: "Daniel Brooks" }),
    ).toBe("analyst.demo");
    expect(
      formatOwnerDisplay("analyst.demo", { owner_realname: "Daniel Brooks" }),
    ).toBe("analyst.demo");
    expect(
      formatOwnerDisplay("unassigned", { owner: "daniel.brooks", owner_realname: "Daniel Brooks" }),
    ).toBe("Daniel Brooks");
  });

  it("decodes safe plain-text HTML entities in a single pass without double-decoding", () => {
    expect(
      decodeSafeHtmlEntities("Auth &amp; Access: &lt;admin&gt; &quot;OK&quot; &#39;yes&#39;&nbsp;done"),
    ).toBe('Auth & Access: <admin> "OK" \'yes\' done');
    // Must NOT double-decode &amp;lt; into <
    expect(decodeSafeHtmlEntities("&amp;lt;script&amp;gt;")).toBe("&lt;script&gt;");
  });

  it("maps numeric/prefixed status and disposition codes to human-readable fallback labels", () => {
    expect(formatStatusFallbackLabel("1")).toBe("New");
    expect(formatStatusFallbackLabel("2")).toBe("In Progress");
    expect(formatStatusFallbackLabel("5")).toBe("Closed");
    expect(formatStatusFallbackLabel("in_progress")).toBe("In Progress");
    expect(formatStatusFallbackLabel("investigation:5")).toBe("Closed");
    expect(formatStatusFallbackLabel("7")).not.toBe("7");

    expect(formatDispositionFallbackLabel("disposition:1")).toBe("True Positive");
    expect(formatDispositionFallbackLabel("disposition:2")).toBe("Benign Positive");
    expect(formatDispositionFallbackLabel("disposition:3")).toBe("False Positive");
    expect(formatDispositionFallbackLabel("disposition:6")).toBe("Undetermined");
    expect(formatDispositionFallbackLabel("disposition:7")).toBe("Custom Disposition #7");
    expect(formatDispositionFallbackLabel("false_positive")).toBe("False Positive");
  });

  it("rejects Object.prototype keys in status, disposition, and sentinel dictionary lookups (Finding #7.3)", () => {
    const hostileKeys = ["toString", "constructor", "valueOf", "__proto__", "hasOwnProperty"];

    for (const key of hostileKeys) {
      const statusRes = formatStatusFallbackLabel(key);
      expect(typeof statusRes).toBe("string");
      expect(statusRes).not.toContain("[object Object]");
      expect(statusRes).not.toContain("function ");
      expect(statusRes).not.toContain("[native code]");

      const prefixedStatus = formatStatusFallbackLabel(`investigation:${key}`);
      expect(typeof prefixedStatus).toBe("string");
      expect(prefixedStatus).not.toContain("[object Object]");
      expect(prefixedStatus).not.toContain("function ");

      const dispRes = formatDispositionFallbackLabel(key);
      expect(typeof dispRes).toBe("string");
      expect(dispRes).not.toContain("[object Object]");
      expect(dispRes).not.toContain("function ");
      expect(dispRes).not.toContain("[native code]");

      const prefixedDisp = formatDispositionFallbackLabel(`disposition:${key}`);
      expect(typeof prefixedDisp).toBe("string");
      expect(prefixedDisp).not.toContain("[object Object]");
      expect(prefixedDisp).not.toContain("function ");

      const structured = formatStructuredFieldValue("custom_note", key);
      expect(structured.kind).toBe("text");
      expect(typeof structured.text).toBe("string");
      expect(structured.text).toBe(key);
      expect(structured.text).not.toContain("[object Object]");
      expect(structured.text).not.toContain("function ");
    }
  });
});

describe("queueFormatters — formatStructuredFieldValue", () => {
  it("parses JSON-in-string fields, multi-value arrays, booleans, timestamps, bytes, durations, and sentinels", () => {
    const ts = formatStructuredFieldValue("update_time", "1797644128.143973", "UTC");
    expect(ts.kind).toBe("timestamp");
    expect(ts.iso).toBe("2026-12-19T01:35:28.144Z");
    expect(ts.text).toContain("2026");

    const bytes = formatStructuredFieldValue("bytes_out", 2_621_440);
    expect(bytes.kind).toBe("bytes");
    expect(bytes.text).toBe("2.5 MB");

    const dur = formatStructuredFieldValue("duration_ms", 125_000);
    expect(dur.kind).toBe("duration");
    expect(dur.text).toBe("2m 5s");

    const boolTrue = formatStructuredFieldValue("is_investigation", "False");
    expect(boolTrue.kind).toBe("boolean");
    expect(boolTrue.boolValue).toBe(false);
    expect(boolTrue.text).toBe("False");

    const sentinel = formatStructuredFieldValue("priority", "unknown");
    expect(sentinel.kind).toBe("sentinel");
    expect(sentinel.text).toBe("Unknown");

    const chips = formatStructuredFieldValue("target_users", ["adm_alice", "svc_scanner"]);
    expect(chips.kind).toBe("chips");
    expect(chips.items).toEqual(["adm_alice", "svc_scanner"]);

    const jsonObj = formatStructuredFieldValue(
      "telemetry_summary",
      '{"host":"wkstn-01.example","count":12,"__proto__":{"polluted":true}}',
    );
    expect(jsonObj.kind).toBe("json_object");
    expect(jsonObj.text).toContain("host: wkstn-01.example");
    expect(({} as Record<string, unknown>).polluted).toBeUndefined();

    const jsonArr = formatStructuredFieldValue(
      "extract_artifacts",
      '[{"type":"ip","value":"198.51.100.10"}]',
    );
    expect(jsonArr.kind).toBe("json_array");
    expect(jsonArr.text).toBe("1 item");

    const status = formatStructuredFieldValue("status", "5");
    expect(status.kind).toBe("status");
    expect(status.text).toBe("Closed");

    const disp = formatStructuredFieldValue("disposition", "disposition:7");
    expect(disp.kind).toBe("disposition");
    expect(disp.text).toBe("Custom Disposition #7");
  });
});

describe("inspector & explorer formatting upgrades", () => {
  const splunkProvider: ProviderDescriptor = {
    id: "splunk_es",
    display_name: "Splunk ES",
    short_badge: "SPL",
    category: "siem",
    ui_card_type: "siem_notable",
    accent_color: "emerald",
    builtin: true,
    configured: true,
    supports_polling: true,
    supports_writeback: true,
    statuses: [],
    dispositions: [],
    actions: [],
  };

  const makeAlert = (overrides: Partial<AlertQueueItem> = {}): AlertQueueItem => ({
    id: "al-fmt-1",
    workspace_id: "ws-default",
    source: "splunk_es",
    external_id: "5f8a2b1c-9d4e-4f1a-8b2c-1234567890ab@@notable@@time1797643932",
    title: "Formatted Alert",
    severity: "high",
    status: "5",
    disposition: "disposition:7",
    assignee: "jdoe",
    tenant_id: "FI_1042",
    entities: ["198.51.100.10"],
    summary: "Summary",
    raw_json: {},
    occurred_at: "2026-12-19T01:32:12.000Z",
    updated_at: "2026-12-19T01:35:28.000Z",
    unread: false,
    ...overrides,
  });

  it("classifies epoch timestamps cleanly and avoids array duplication and _raw wall-of-text duplication in rawJsonExplorer", () => {
    expect(classifyValueType("1797643932", "orig_time")).toBe("date");
    expect(classifyValueType("1797644128.143973", "update_time")).toBe("date");
    expect(classifyValueType(1797643932000, "timestamp")).toBe("date");
    expect(classifyValueType(1_500_000_000, "bytes_out")).toBe("num");
    expect(classifyValueType("False", "is_investigation")).toBe("bool");
    expect(classifyValueType('{"k":"v"}', "telemetry_summary")).toBe("obj");

    const { fields } = flattenRawJson(
      {
        behaviors: [{ tactic: "Execution", technique: "T1059" }],
        telemetry_summary: '{"host":"wkstn-01.example","count":5}',
        _raw: 'custom_tag="alpha", custom_code="200"',
      },
      "splunk_es",
    );

    // Must NOT emit parent JSON blob alongside behaviors.0.*
    expect(fields.find((f) => f.path === "behaviors")).toBeUndefined();
    expect(fields.find((f) => f.path === "behaviors.0.tactic")?.displayValue).toBe("Execution");

    // JSON-in-string parsed cleanly without raw JSON soup
    const tsField = fields.find((f) => f.path === "telemetry_summary");
    expect(tsField?.valueType).toBe("obj");
    expect(tsField?.displayValue).toContain("host: wkstn-01.example");

    // _raw moved to internal once parsed into _raw.* pairs
    const rawField = fields.find((f) => f.path === "_raw");
    expect(rawField?.isInternal).toBe(true);
    expect(fields.find((f) => f.path === "_raw.custom_tag")?.isInternal).toBe(false);
  });

  it("adds Splunk ES timestamp fields and prioritizes configuredTenantField in providerLayouts without mutating defaults", () => {
    const defaultBp = resolveProviderBlueprint("splunk_es");
    const tsFields = defaultBp.fields.filter((f) => f.semantic === "timestamp");
    const tsPaths = tsFields.flatMap((f) => f.paths);
    expect(tsPaths).toEqual(
      expect.arrayContaining(["_time", "orig_time", "review_time", "create_time", "update_time"]),
    );

    const customBp = resolveProviderBlueprint("splunk_es", {
      configuredTenantField: "custom_org_field",
      tenantAliases: "org_alias, tenant",
    });
    const customTenantSpec = customBp.fields.find((f) => f.semantic === "tenant");
    expect(customTenantSpec?.paths[0]).toBe("custom_org_field");
    expect(customTenantSpec?.paths[1]).toBe("org_alias");

    // Default blueprint must remain unmutated
    const freshDefault = resolveProviderBlueprint("splunk_es");
    const defaultTenantSpec = freshDefault.fields.find((f) => f.semantic === "tenant");
    expect(defaultTenantSpec?.paths[0]).not.toBe("custom_org_field");
  });

  it("renders <time dateTime> for semantic timestamp fields, owner_realname, and multi-value chips in ProviderNativeSections", () => {
    const alert = makeAlert({
      raw_json: {
        _time: "2026-12-19T01:32:12.000+00:00",
        orig_time: "1797643932",
        update_time: "1797644128.143973",
        owner: "jdoe",
        owner_realname: "Jordan Doe",
        target_users: ["adm_alice", "svc_scanner"],
      },
    });
    const bp = resolveProviderBlueprint("splunk_es");
    const { fields } = flattenRawJson(alert.raw_json, "splunk_es");

    const { container } = render(
      React.createElement(ProviderNativeSections, {
        alert,
        provider: splunkProvider,
        blueprint: bp,
        flattenedFields: fields,
        timezone: "UTC",
        onPivotToHunt: vi.fn(),
        onAskCopilot: vi.fn(),
        onOpenMapField: vi.fn(),
      }),
    );

    const timeEls = container.querySelectorAll("time[datetime]");
    expect(timeEls.length).toBeGreaterThanOrEqual(3);
    expect(
      Array.from(timeEls).some((el) => el.getAttribute("datetime") === "2026-12-19T01:32:12.000Z"),
    ).toBe(true);
    // Raw unformatted epoch must not be rendered directly as text
    expect(container.textContent).not.toContain("1797644128.143973");
    expect(container.textContent).toContain("Jordan Doe");
    expect(screen.getByText("adm_alice")).toBeTruthy();
    expect(screen.getByText("svc_scanner")).toBeTruthy();
  });

  it("renders human-readable timestamps, bytes, durations, status/disposition labels, chips, and structured JSON in DynamicFieldsExplorer", () => {
    const { fields } = flattenRawJson(
      {
        update_time: "1797644128.143973",
        bytes_out: 2_621_440,
        duration_ms: 125_000,
        status: "5",
        disposition: "disposition:7",
        target_users: ["adm_alice", "svc_scanner"],
        telemetry_summary: '{"host":"wkstn-01.example","count":12}',
      },
      "splunk_es",
    );

    const { container } = render(
      React.createElement(DynamicFieldsExplorer, {
        fields,
        claimedPaths: new Set<string>(),
        truncated: false,
        tenantId: "FI_1042",
        externalId: "ES-1",
        mode: "full",
        timezone: "UTC",
        onPivotToHunt: vi.fn(),
        onAskCopilot: vi.fn(),
        onOpenMapField: vi.fn(),
        onOpenManageMappings: vi.fn(),
      }),
    );

    expect(container.querySelector('time[datetime="2026-12-19T01:35:28.144Z"]')).not.toBeNull();
    expect(container.textContent).toContain("2.5 MB");
    expect(container.textContent).toContain("2m 5s");
    expect(container.textContent).toContain("Closed");
    expect(container.textContent).toContain("Custom Disposition #7");
    expect(container.textContent).toContain("adm_alice");
    expect(container.textContent).toContain("host: wkstn-01.example");
  });

  it("renders bytes_out and bytes_in in SourceEvidenceCard NetworkFlowPanel and <time dateTime> in AttackGraphTimelineTab", () => {
    const alert = makeAlert({
      evidence: {
        ui_card_type: "siem_notable",
        network: {
          src_ip: "198.51.100.10",
          src_port: 51234,
          dest_ip: "203.0.113.42",
          dest_port: 443,
          protocol: "TCP",
          bytes_out: 2_621_440,
          bytes_in: 524_288,
          event_count: 4,
        },
        facts: [],
        observables: [],
      },
    });

    const { container: evContainer, unmount } = render(
      React.createElement(SourceEvidenceCard, {
        alert,
        provider: splunkProvider,
        mode: "summary",
        timezone: "UTC",
        onPivotToHunt: vi.fn(),
        onAskCopilot: vi.fn(),
      }),
    );

    expect(evContainer.textContent).toContain("2.5 MB");
    expect(evContainer.textContent).toContain("512.0 KB");
    unmount();

    const { container: graphContainer } = render(
      React.createElement(AttackGraphTimelineTab, {
        alert,
        similarAlerts: [],
        timezone: "UTC",
        onPivotToHunt: vi.fn(async () => {}),
        onSelectSimilarAlert: vi.fn(),
      }),
    );

    const timelineTime = graphContainer.querySelector('time[datetime="2026-12-19T01:32:12.000Z"]');
    expect(timelineTime).not.toBeNull();
    // Must not use raw YYYY-MM-DD HH:MM:SS slice format
    expect(timelineTime?.textContent).not.toBe("2026-12-19 01:32:12");
    expect(timelineTime?.textContent).toContain("2026");
  });
});

describe("queueFormatters — AGE / TIME dual readout", () => {
  it("renders concise relative age AND actual date + time synchronized to the active SOC Clock timezone", () => {
    const eventIso = "2026-12-19T20:41:00.000Z";
    const nowMs = Date.parse("2026-12-19T20:52:00.000Z");

    const utc = formatAgeTimeDisplay(eventIso, "UTC", nowMs);
    expect(utc.age).toBe("11m ago");
    expect(utc.dateTime).toBe("Dec 19, 20:41 UTC");
    expect(utc.iso).toBe(eventIso);

    const ny = formatAgeTimeDisplay(eventIso, "America/New_York", nowMs);
    expect(ny.age).toBe("11m ago");
    expect(ny.dateTime).toContain("Dec 19");
    expect(ny.dateTime).toContain("15:41");
    expect(ny.dateTime).toMatch(/EST/);

    // Invalid timezone must fall back safely to UTC without throwing
    const fallback = formatAgeTimeDisplay(eventIso, "Mars/Olympus_Mons", nowMs);
    expect(fallback.age).toBe("11m ago");
    expect(fallback.dateTime).toBe("Dec 19, 20:41 UTC");

    // Older durations stay compact
    const hours = formatAgeTimeDisplay("2026-12-19T17:52:00.000Z", "UTC", nowMs);
    expect(hours.age).toBe("3h ago");
    const justNow = formatAgeTimeDisplay("2026-12-19T20:51:40.000Z", "UTC", nowMs);
    expect(justNow.age).toBe("just now");
  });
});
