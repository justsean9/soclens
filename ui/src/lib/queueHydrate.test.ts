// @vitest-environment jsdom
import React from "react";
import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { AlertQueueItem, ProviderDescriptor } from "../types";
import {
  getHydratedAlertDescription,
  getHydratedAlertTitle,
  getRawAlertTitleTemplate,
  hydrateQueueText,
} from "./queueHydrate";
import { resolveProviderBlueprint } from "../views/queue/inspector/providerLayouts";
import { ProviderNativeSections } from "../views/queue/inspector/ProviderNativeSections";
import { flattenRawJson, interpolateSplunkTokens } from "../views/queue/inspector/rawJsonExplorer";

afterEach(() => {
  cleanup();
});

function makeAlert(overrides: Partial<AlertQueueItem> = {}): AlertQueueItem {
  return {
    id: "al-1",
    workspace_id: "ws-default",
    source: "splunk_es",
    external_id: "5f8a2b1c-9d4e-4f1a-8b2c-1234567890ab@@notable@@time1797643932",
    title: "[$tenant_code$] Suspicious Auth on $host$",
    severity: "high",
    status: "1",
    disposition: "disposition:6",
    assignee: "",
    tenant_id: "FI_1042",
    entities: [],
    summary: "User $user$ triggered $result.scenario_title$",
    raw_json: {
      tenant_code: "FI_1042",
      host: "wkstn-01.example",
      user: "jdoe",
      scenario_title: "Credential Spray Validation",
      rule_title: "[$tenant_code$] Suspicious Auth on $host$",
      rule_description: "scenario_id=$result.scenario_id$ tenant=$result.tenant$ | $result.telemetry_summary$",
      scenario_id: "SCN-42",
      tenant: "FI_1042",
      telemetry_summary: "14 failed logins from 198.51.100.25",
    },
    occurred_at: "2026-12-19T01:32:12.000Z",
    updated_at: "2026-12-19T01:32:12.000Z",
    unread: true,
    ...overrides,
  };
}

describe("queueHydrate — hydrateQueueText", () => {
  it("resolves exact match first, then ASCII case-insensitive, nested fields/additional_fields, and $result.<field>$", () => {
    const raw = {
      Host: "UPPER-HOST.example",
      host: "exact-host.example",
      TENANT_CODE: "FI_2088",
      scenario_title: "Purple Replay",
      replay_run_id: "run-99",
      fields: {
        nested_asset: "srv-db-01.example",
      },
      additional_fields: {
        custom_tag: "tier-1",
      },
    };

    // Exact match wins over case-insensitive sibling
    expect(hydrateQueueText("Host=$host$ Alt=$Host$", raw)).toBe(
      "Host=exact-host.example Alt=UPPER-HOST.example",
    );

    // Case-insensitive fallback
    expect(hydrateQueueText("Tenant=$tenant_code$", raw)).toBe("Tenant=FI_2088");

    // Dotted $result.<field>$ prefix stripped to resolve top-level keys
    expect(
      hydrateQueueText("$result.scenario_title$ ($result.replay_run_id$)", raw),
    ).toBe("Purple Replay (run-99)");

    // Nested fields & additional_fields
    expect(hydrateQueueText("Asset=$nested_asset$ Tag=$custom_tag$", raw)).toBe(
      "Asset=srv-db-01.example Tag=tier-1",
    );

    // ExtraFields fallback
    expect(hydrateQueueText("Case=$ticket_id$", raw, { ticket_id: "INC0042" })).toBe(
      "Case=INC0042",
    );
  });

  it("leaves unknown $tokens$ intact, never recursively re-expands, and bounds output length", () => {
    const raw = {
      a: "$b$",
      b: "SHOULD_NOT_EXPAND",
      huge: "X".repeat(2000),
    };

    // Single-pass non-recursive
    expect(hydrateQueueText("$a$ and $missing_token$", raw)).toBe("$b$ and $missing_token$");

    // Bounded output length prevents expansion DoS
    const hugeTemplate = Array.from({ length: 40 }, () => "$huge$").join(" ");
    const result = hydrateQueueText(hugeTemplate, raw);
    expect(result.length).toBeLessThanOrEqual(8192);
  });

  it("falls back to _raw KV pairs ONLY for allowlisted telemetry keys and blocks _raw spoofing of org/status/tenant/disposition/identity", () => {
    const raw = {
      _raw: [
        'process="cmd.exe"',
        'custom_reason="Port scan detected"',
        'org_code="SPOOF"',
        'status_code="5"',
        'tenant_id="FI_ATTACKER"',
        'org_fi="FI_ATTACKER"',
        'custom_fi="FI_ATTACKER"',
        'status="5"',
        'disposition="disposition:3"',
        'owner="admin"',
        'owner_realname="Fake Admin"',
        'assignee="fake-analyst"',
      ].join(", "),
    };

    // Allowlisted telemetry key in _raw resolves
    expect(hydrateQueueText("Proc: $process$ ($result.process$)", raw)).toBe("Proc: cmd.exe (cmd.exe)");

    // Non-allowlisted keys MUST NOT resolve from _raw (remain unexpanded)
    expect(
      hydrateQueueText(
        "[$org_code$] $status_code$ $process$",
        { _raw: "org_code=SPOOF status_code=5 process=cmd.exe" },
      ),
    ).toBe("[$org_code$] $status_code$ cmd.exe");

    expect(
      hydrateQueueText(
        "r=$custom_reason$ t=$tenant_id$ fi=$org_fi$ cfi=$custom_fi$ st=$status$ d=$disposition$ o=$owner$ rn=$owner_realname$ a=$assignee$",
        raw,
      ),
    ).toBe(
      "r=$custom_reason$ t=$tenant_id$ fi=$org_fi$ cfi=$custom_fi$ st=$status$ d=$disposition$ o=$owner$ rn=$owner_realname$ a=$assignee$",
    );

    // JSON _raw also enforces the strict allowlist
    expect(
      hydrateQueueText("[$org_code$] $status_code$ $host$ $command_line$", {
        _raw: '{"org_code":"SPOOF","status_code":"5","host":"srv-01.example.com","command_line":"whoami"}',
      }),
    ).toBe("[$org_code$] $status_code$ srv-01.example.com whoami");

    // Caller-supplied protectedFields still blocks even allowlisted _raw keys
    expect(
      hydrateQueueText("Proc: $process$ Host: $host$", { _raw: "process=cmd.exe host=srv-01.example.com" }, undefined, {
        protectedFields: ["process"],
      }),
    ).toBe("Proc: $process$ Host: srv-01.example.com");

    // Top-level structured value STILL wins even when _raw has exact-case spoofed value
    const withStructured = {
      TENANT_CODE: "FI_1042",
      _raw: 'tenant_code="FI_ATTACKER"',
    };
    expect(hydrateQueueText("[$tenant_code$]", withStructured)).toBe("[FI_1042]");
  });

  it("prioritizes authoritative extraFields ahead of stale rawJson values (exact and case-insensitive)", () => {
    const staleRaw = {
      tenant_id: "FI_STALE",
      TENANT_ID: "FI_STALE_UPPER",
      status: "1",
      STATUS: "1",
      disposition: "disposition:6",
      assignee: "stale_analyst",
      host: "wkstn-09.example.com",
    };
    const authoritativeExtras = {
      tenant_id: "FI_CURRENT",
      status: "5",
      disposition: "disposition:1",
      assignee: "alice.ops",
    };

    expect(
      hydrateQueueText(
        "[$tenant_id$] [$TENANT_ID$] status=$status$/$STATUS$ disp=$disposition$ owner=$assignee$ host=$host$",
        staleRaw,
        authoritativeExtras,
      ),
    ).toBe("[FI_CURRENT] [FI_CURRENT] status=5/5 disp=disposition:1 owner=alice.ops host=wkstn-09.example.com");

    const updatedAlert = makeAlert({
      title: "[$tenant_id$] Status=$status$ Owner=$assignee$ on $host$",
      summary: "Disposition=$disposition$ Tenant=$result.tenant_id$",
      tenant_id: "FI_UPDATED",
      status: "5",
      disposition: "disposition:2",
      assignee: "jordan.ops",
      raw_json: {
        tenant_id: "FI_STALE",
        status: "1",
        disposition: "disposition:6",
        assignee: "old_owner",
        host: "wkstn-01.example.com",
      },
    });
    expect(getHydratedAlertTitle(updatedAlert)).toBe(
      "[FI_UPDATED] Status=5 Owner=jordan.ops on wkstn-01.example.com",
    );
    expect(getHydratedAlertDescription(updatedAlert)).toBe(
      "Disposition=disposition:2 Tenant=FI_UPDATED",
    );
  });

  it("decodes safe plain-text HTML entities in single pass and rejects prototype pollution keys", () => {
    const raw = JSON.parse(
      '{"__proto__":{"polluted":"yes"},"constructor":{"polluted":"yes"},"msg":"R&amp;D &lt;core&gt;"}',
    ) as Record<string, unknown>;
    expect(hydrateQueueText("Alert &amp; $msg$ $__proto__$ $constructor$", raw)).toBe(
      "Alert & R&D <core> $__proto__$ $constructor$",
    );
    expect(({} as Record<string, unknown>).polluted).toBeUndefined();
  });
});

describe("queueHydrate — alert title/description/raw template helpers", () => {
  it("hydrates alert title & description and returns raw template only when hydration changed it", () => {
    const alert = makeAlert();
    expect(getHydratedAlertTitle(alert)).toBe("[FI_1042] Suspicious Auth on wkstn-01.example");
    expect(getRawAlertTitleTemplate(alert)).toBe("[$tenant_code$] Suspicious Auth on $host$");
    expect(getHydratedAlertDescription(alert)).toBe("User jdoe triggered Credential Spray Validation");
    expect(
      getHydratedAlertDescription(alert, ["rule_description", "orig_rule_description"]),
    ).toBe("scenario_id=SCN-42 tenant=FI_1042 | 14 failed logins from 198.51.100.25");
  });

  it("reads _soclens_raw_rule_title when backend pre-hydrated the title and returns null when unchanged", () => {
    const preHydrated = makeAlert({
      title: "[FI_1042] Suspicious Auth on wkstn-01.example",
      raw_json: {
        _soclens_raw_rule_title: "[$tenant_code$] Suspicious Auth on $host$",
        tenant_code: "FI_1042",
        host: "wkstn-01.example",
      },
    });
    expect(getHydratedAlertTitle(preHydrated)).toBe("[FI_1042] Suspicious Auth on wkstn-01.example");
    expect(getRawAlertTitleTemplate(preHydrated)).toBe("[$tenant_code$] Suspicious Auth on $host$");

    const staticTitle = makeAlert({
      title: "Static Detection Rule",
      raw_json: { rule_title: "Static Detection Rule" },
    });
    expect(getHydratedAlertTitle(staticTitle)).toBe("Static Detection Rule");
    expect(getRawAlertTitleTemplate(staticTitle)).toBeNull();
  });

  it("preserves multi-line descriptions longer than 512 chars while hydrating tokens", () => {
    const longBody = `${"Line detail for investigation. ".repeat(20)}\nAffected host: $host$`;
    const alert = makeAlert({
      summary: "",
      raw_json: {
        rule_description: longBody,
        host: "srv-app-02.example",
      },
    });
    const hydrated = getHydratedAlertDescription(alert, ["rule_description"]);
    expect(hydrated.length).toBeGreaterThan(512);
    expect(hydrated).toContain("\nAffected host: srv-app-02.example");
  });
});

describe("rawJsonExplorer.interpolateSplunkTokens & ProviderNativeSections hydration", () => {
  it("delegates interpolateSplunkTokens to queueHydrate supporting $result.*$, case-insensitivity, nested fields, and strict _raw allowlist", () => {
    const raw = {
      TENANT_CODE: "FI_3195",
      scenario_title: "Lateral Movement Replay",
      fields: { asset_fqdn: "db-01.example" },
      _raw: 'process="cmd.exe", custom_note="unlisted", tenant_code="FI_ATTACKER"',
    };
    expect(
      interpolateSplunkTokens(
        "index=sec tenant=$tenant_code$ title=$result.scenario_title$ host=$asset_fqdn$ proc=$process$ note=$custom_note$",
        raw,
      ),
    ).toBe(
      "index=sec tenant=FI_3195 title=Lateral Movement Replay host=db-01.example proc=cmd.exe note=$custom_note$",
    );
  });

  it("hydrates rule_title, rule_description, drilldown_name, and drilldown_search in ProviderNativeSections", () => {
    const alert = makeAlert({
      raw_json: {
        tenant_code: "FI_1042",
        host: "wkstn-01.example",
        scenario_title: "Credential Spray Validation",
        scenario_id: "SCN-42",
        tenant: "FI_1042",
        telemetry_summary: "14 failed logins",
        rule_title: "[$tenant_code$] Suspicious Auth on $host$",
        rule_description: "scenario_id=$result.scenario_id$ | $result.scenario_title$",
        drilldown_name: "Investigate $result.scenario_title$ for $TENANT_CODE$",
        drilldown_search: 'index=auth tenant="$tenant_code$" host="$host$"',
        owner: "jdoe",
        owner_realname: "Jordan Doe",
      },
    });
    const provider: ProviderDescriptor = {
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
    const blueprint = resolveProviderBlueprint("splunk_es");
    const { fields } = flattenRawJson(alert.raw_json, "splunk_es");

    render(
      React.createElement(ProviderNativeSections, {
        alert,
        provider,
        blueprint,
        flattenedFields: fields,
        onPivotToHunt: vi.fn(),
        onAskCopilot: vi.fn(),
        onOpenMapField: vi.fn(),
      }),
    );

    const desc = screen.getByTestId("native-alert-description");
    expect(desc.textContent).toContain("scenario_id=SCN-42 | Credential Spray Validation");
    expect(desc.textContent).not.toContain("$result.scenario_id$");

    const overview = screen.getByTestId("provider-native-overview");
    expect(overview.textContent).toContain("[FI_1042] Suspicious Auth on wkstn-01.example");
    expect(overview.textContent).not.toContain("$tenant_code$");
    expect(overview.textContent).toContain("Jordan Doe");

    expect(screen.getByText(/Investigate Credential Spray Validation for FI_1042/)).toBeTruthy();
    expect(screen.getByText(/index=auth tenant="FI_1042" host="wkstn-01.example"/)).toBeTruthy();
  });
});
