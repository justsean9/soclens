import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { resetProviderFieldMappingsStore } from "../hooks/useProviderFieldMappings";
import { DEFAULT_BUILT_IN_PROVIDERS } from "../lib/alertProviders";
import type { AlertQueueItem, ProviderDescriptor, ProviderFieldMapping } from "../types";
import { AiTriageCloseoutCard } from "../views/queue/AiTriageCloseoutCard";
import { QueueCloseoutDialog } from "../views/queue/QueueCloseoutDialog";
import { SourceEvidenceCard } from "../views/queue/SourceEvidenceCard";

const mockInvoke = vi.fn();
let syncCallback: ((event: { payload: unknown }) => void) | null = null;

vi.mock("@tauri-apps/api/core", () => ({
  invoke: (cmd: string, args?: unknown) => mockInvoke(cmd, args),
}));

vi.mock("@tauri-apps/api/event", () => ({
  listen: vi.fn(async (eventName: string, cb: (event: { payload: unknown }) => void) => {
    if (eventName === "workspace:sync_event") {
      syncCallback = cb;
    }
    return () => {
      if (syncCallback === cb) syncCallback = null;
    };
  }),
}));

const NOW_ISO = new Date().toISOString();

function getProvider(id: string): ProviderDescriptor {
  const found = DEFAULT_BUILT_IN_PROVIDERS.find((p) => p.id === id);
  if (found) return { ...structuredClone(found), configured: true };
  return {
    ...structuredClone(DEFAULT_BUILT_IN_PROVIDERS[0]),
    id,
    display_name: id,
    configured: true,
  };
}

function makeAlert(
  overrides: Partial<AlertQueueItem> & Pick<AlertQueueItem, "id" | "source" | "external_id" | "title">,
): AlertQueueItem {
  return {
    workspace_id: "ws_default",
    severity: "high",
    status: "new",
    disposition: "undetermined",
    assignee: "",
    tenant_id: "4712",
    entities: [],
    summary: "",
    raw_json: {},
    occurred_at: NOW_ISO,
    updated_at: NOW_ISO,
    unread: true,
    ai_triage: null,
    notes: [],
    ...overrides,
  };
}

describe("Alert Inspector Native Layouts, Zero-Miss JSON & Shared Field Mappings", () => {
  let dbMappings: ProviderFieldMapping[];

  beforeEach(() => {
    (window as unknown as Record<string, unknown>).__TAURI_INTERNALS__ = {};
    resetProviderFieldMappingsStore();
    syncCallback = null;
    dbMappings = [];
    mockInvoke.mockReset();
    mockInvoke.mockImplementation(async (cmd: string, args?: Record<string, unknown>) => {
      if (cmd === "list_provider_field_mappings") {
        return structuredClone(dbMappings);
      }
      if (cmd === "upsert_provider_field_mapping") {
        const input = (args as { input: Record<string, unknown> }).input;
        const row: ProviderFieldMapping = {
          id: (input.id as string) || `pfm_${dbMappings.length + 1}`,
          provider_id: String(input.provider_id || "*"),
          field_path: String(input.field_path || ""),
          display_label: String(input.display_label || input.field_path || ""),
          target_section: (input.target_section as ProviderFieldMapping["target_section"]) || "overview",
          semantic_type: (input.semantic_type as ProviderFieldMapping["semantic_type"]) || "text",
          description: String(input.description || ""),
          locked_for_analysts: Boolean(input.locked_for_analysts),
          created_by: "analyst1",
          updated_by: "analyst1",
          created_at: NOW_ISO,
          updated_at: NOW_ISO,
        };
        dbMappings = [
          ...dbMappings.filter(
            (m) =>
              m.id !== row.id &&
              !(m.provider_id === row.provider_id && m.field_path.toLowerCase() === row.field_path.toLowerCase()),
          ),
          row,
        ];
        return structuredClone(row);
      }
      if (cmd === "delete_provider_field_mapping") {
        const id = String((args as { id: string }).id);
        dbMappings = dbMappings.filter((m) => m.id !== id);
        return true;
      }
      return null;
    });
  });

  afterEach(() => {
    delete (window as unknown as Record<string, unknown>).__TAURI_INTERNALS__;
  });

  it("renders slim untriaged AI Verdict strip and permanent Splunk ES description + drilldown + code wells", async () => {
    const user = userEvent.setup();
    const onPivotToHunt = vi.fn();
    const splunkAlert = makeAlert({
      id: "al-splunk-1",
      source: "splunk_es",
      external_id: "notable-abc-123",
      title: "[4712] Suspicious Encoded PowerShell",
      summary: "Detected encoded PowerShell execution on fi4712-wks-fin-01",
      raw_json: {
        event_id: "notable-abc-123",
        rule_name: "CORP - Encoded PowerShell",
        rule_description: "Permanent Splunk ES correlation rule description for encoded PowerShell.",
        urgency: "high",
        security_domain: "endpoint",
        risk_score: 92,
        owner: "unassigned",
        tenant_code: "4712",
        asset: "fi4712-wks-fin-01",
        commands: "powershell.exe -EncodedCommand ZQBjAGgAbwA=",
        hashes: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        drilldown_name: "View Encoded PowerShell Events",
        drilldown_search: "index=win_sec tenant_code=$tenant_code$ host=$asset$ | stats count",
      },
    });

    const { rerender } = render(
      <div>
        <AiTriageCloseoutCard
          alert={splunkAlert}
          similarAlerts={[]}
          triaging={false}
          onRunAiTriage={vi.fn(async () => {})}
        />
        <SourceEvidenceCard
          alert={splunkAlert}
          provider={getProvider("splunk_es")}
          mode="summary"
          onPivotToHunt={onPivotToHunt}
          onAskCopilot={vi.fn()}
          onOpenInSource={vi.fn()}
        />
      </div>,
    );

    const untriagedStrip = screen.getByTestId("ai-verdict-untriaged-strip");
    expect(untriagedStrip).toBeTruthy();
    expect(untriagedStrip.textContent).not.toContain("Detected encoded PowerShell execution on fi4712-wks-fin-01");

    const nativeDesc = screen.getByTestId("native-alert-description");
    expect(nativeDesc.textContent).toContain("Permanent Splunk ES correlation rule description");

    // Re-render with AI Triage ready: native description MUST remain visible
    const triagedAlert: AlertQueueItem = {
      ...splunkAlert,
      ai_triage: {
        status: "ready",
        verdict: "true_positive",
        confidence: 94,
        executive_summary: "AI confirmed malicious encoded PowerShell.",
        reasoning_steps: [],
        recommended_disposition: "true_positive",
        recommended_actions: ["Isolate host"],
        draft_closeout_note: "Confirmed malicious.",
        matched_memory_ids: [],
        similar_alert_ids: [],
        triaged_at: NOW_ISO,
      },
    };
    rerender(
      <div>
        <AiTriageCloseoutCard
          alert={triagedAlert}
          similarAlerts={[]}
          triaging={false}
          onRunAiTriage={vi.fn(async () => {})}
        />
        <SourceEvidenceCard
          alert={triagedAlert}
          provider={getProvider("splunk_es")}
          mode="summary"
          onPivotToHunt={onPivotToHunt}
          onAskCopilot={vi.fn()}
          onOpenInSource={vi.fn()}
        />
      </div>,
    );
    expect(screen.queryByTestId("ai-verdict-untriaged-strip")).toBeNull();
    expect(screen.getByTestId("native-alert-description").textContent).toContain(
      "Permanent Splunk ES correlation rule description",
    );

    // Verify commands & hashes wells
    expect(screen.getByText(/powershell\.exe -EncodedCommand/i)).toBeTruthy();
    expect(screen.getByText(/e3b0c44298fc1c149afbf4c8996fb924/)).toBeTruthy();

    // Verify drilldown token interpolation ($tenant_code$, $asset$) and Run in Threat Hunt pivot
    expect(screen.getByText(/tenant_code=4712 host=fi4712-wks-fin-01/)).toBeTruthy();
    await user.click(screen.getByRole("button", { name: /Run in Threat Hunt/i }));
    expect(onPivotToHunt).toHaveBeenCalledWith(
      "Run this search to investigate: index=win_sec tenant_code=4712 host=fi4712-wks-fin-01 | stats count",
    );

    // Verify no duplicate Tenant label in overview
    const overview = screen.getByTestId("provider-native-overview");
    const tenantLabels = within(overview).queryAllByText(/^Tenant(\s*\/\s*Site)?$/i);
    expect(tenantLabels.length).toBeLessThanOrEqual(1);
  });

  it("populates 40+ dynamic/unknown fields, parses _raw KV/JSON, tiers internals, and toggles empty fields", async () => {
    const user = userEvent.setup();
    const rawJson: Record<string, unknown> = {
      event_id: "es-dyn-1",
      rule_name: "Dynamic Fields Test",
      _bkt: "main~12~ABCD",
      _cd: "12:345",
      date_hour: "14",
      _score: 9.8,
      empty_custom_field: "",
      null_custom_field: null,
      _raw: "src_port=4433 custom_raw_tag=alpha_sentinel",
      custom: { nested: { tag: "tier-1-critical" } },
    };
    for (let i = 1; i <= 42; i++) {
      rawJson[`custom_vendor_field_${String(i).padStart(2, "0")}`] = `val_${i}`;
    }

    const alert = makeAlert({
      id: "al-dyn-1",
      source: "splunk_es",
      external_id: "es-dyn-1",
      title: "Dynamic Fields Alert",
      raw_json: rawJson,
    });

    render(
      <SourceEvidenceCard
        alert={alert}
        provider={getProvider("splunk_es")}
        mode="full"
        onPivotToHunt={vi.fn()}
        onAskCopilot={vi.fn()}
      />,
    );

    const explorer = screen.getByTestId("dynamic-fields-explorer");
    expect(within(explorer).getByTestId("dynamic-field-row-custom_vendor_field_01")).toBeTruthy();
    expect(within(explorer).getByTestId("dynamic-field-row-custom_vendor_field_42")).toBeTruthy();
    expect(within(explorer).getByTestId("dynamic-field-row-custom.nested.tag")).toBeTruthy();
    expect(within(explorer).getByTestId("dynamic-field-row-_raw.custom_raw_tag")).toBeTruthy();

    // Empty fields hidden by default
    expect(within(explorer).queryByTestId("dynamic-field-row-empty_custom_field")).toBeNull();
    await user.click(within(explorer).getByRole("button", { name: /Empty/i }));
    expect(within(explorer).getByTestId("dynamic-field-row-empty_custom_field")).toBeTruthy();

    // Internal metadata collapsed by default
    expect(within(explorer).queryByTestId("dynamic-field-row-_bkt")).toBeNull();
    await user.click(within(explorer).getByRole("button", { name: /System & Internal Metadata/i }));
    expect(within(explorer).getByTestId("dynamic-field-row-_bkt")).toBeTruthy();
  }, 15000);

  it("maps an unmapped field into shared DB, promotes IOC chip, and reloads on workspace:sync_event", async () => {
    const user = userEvent.setup();
    const alert = makeAlert({
      id: "al-map-1",
      source: "splunk_es",
      external_id: "es-map-1",
      title: "Field Mapping Test",
      raw_json: {
        event_id: "es-map-1",
        rule_name: "Mapping Rule",
        custom_c2_ip: "203.0.113.42",
        custom_bunit: "Treasury-EMEA",
      },
    });

    render(
      <SourceEvidenceCard
        alert={alert}
        provider={getProvider("splunk_es")}
        mode="summary"
        onPivotToHunt={vi.fn()}
        onAskCopilot={vi.fn()}
      />,
    );

    await waitFor(() => expect(mockInvoke).toHaveBeenCalledWith("list_provider_field_mappings", expect.anything()));

    await user.click(screen.getByTestId("map-field-btn-custom_c2_ip"));
    const dialog = screen.getByRole("dialog", { name: /Map Field custom_c2_ip/i });
    await user.clear(within(dialog).getByLabelText(/Display Label/i));
    await user.type(within(dialog).getByLabelText(/Display Label/i), "C2 Relay IP");
    await user.selectOptions(within(dialog).getByLabelText(/Semantic Type/i), "ioc_ip");
    await user.click(within(dialog).getByRole("button", { name: /Save to Shared DB/i }));

    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith(
        "upsert_provider_field_mapping",
        expect.objectContaining({
          input: expect.objectContaining({
            provider_id: "splunk_es",
            field_path: "custom_c2_ip",
            display_label: "C2 Relay IP",
            semantic_type: "ioc_ip",
          }),
        }),
      );
    });

    // Promoted into native overview and IOC strip
    await waitFor(() => {
      expect(within(screen.getByTestId("provider-native-overview")).getByText("C2 Relay IP")).toBeTruthy();
      expect(screen.getAllByText(/203\.0\.113\.42/).length).toBeGreaterThan(0);
      expect(screen.getByText(/ENRICHED IOCS & ENTITIES \(1\)/i)).toBeTruthy();
    });

    // Simulate another client updating mappings via workspace:sync_event
    dbMappings.push({
      id: "pfm_sync_1",
      provider_id: "splunk_es",
      field_path: "custom_bunit",
      display_label: "Business Unit (Synced)",
      target_section: "overview",
      semantic_type: "text",
      description: "",
      locked_for_analysts: false,
      created_by: "admin",
      updated_by: "admin",
      created_at: NOW_ISO,
      updated_at: NOW_ISO,
    });
    mockInvoke.mockClear();
    syncCallback?.({ payload: { event_type: "field_mappings_updated" } });

    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("list_provider_field_mappings", expect.anything());
      expect(within(screen.getByTestId("provider-native-overview")).getByText("Business Unit (Synced)")).toBeTruthy();
    });
  });

  it("renders native sections for Elastic, Wazuh, Tenable, ServiceNow, CrowdStrike, GitHub and blocks XSS/proto pollution", () => {
    const cases: Array<{ id: string; raw_json: Record<string, unknown>; expectedText: RegExp }> = [
      {
        id: "elastic_security",
        raw_json: {
          kibana: {
            alert: {
              rule: { name: "Elastic Behavior Rule", description: "Elastic native rule description", risk_score: 75 },
            },
          },
          host: { name: "elk-node-01" },
        },
        expectedText: /Elastic native rule description/i,
      },
      {
        id: "wazuh",
        raw_json: {
          rule: { id: "5710", description: "SSH brute force attempt", level: 10, pci_dss: ["10.2.4"], mitre: { id: ["T1110"] } },
          agent: { name: "ubuntu-edge-01", ip: "198.51.100.12" },
        },
        expectedText: /10\.2\.4/,
      },
      {
        id: "tenable",
        raw_json: {
          plugin: { name: "OpenSSL RCE", vpr: { score: 8.9 }, cvss3_base_score: 9.8, cve: ["CVE-2024-0001"] },
          asset: { hostname: "dmz-proxy-01" },
        },
        expectedText: /CVE-2024-0001/i,
      },
      {
        id: "servicenow",
        raw_json: {
          number: "SIR001024",
          short_description: "Phishing Escalation",
          description: "ServiceNow SIR native ticket description",
          priority: "1 - Critical",
          assignment_group: "SOC Tier 2",
        },
        expectedText: /ServiceNow SIR native ticket description/i,
      },
      {
        id: "crowdstrike",
        raw_json: {
          detection_id: "ldt:12345",
          max_severity_displayname: "Critical",
          behaviors: [{ tactic: "Execution", technique: "PowerShell", description: "Falcon behavioral match" }],
          device: { hostname: "corp-mac-09" },
        },
        expectedText: /Falcon behavioral match/i,
      },
      {
        id: "github_security",
        raw_json: {
          number: 42,
          state: "open",
          security_advisory: { summary: "Prototype pollution in dep", severity: "high", cve_id: "CVE-2025-1111" },
          repository: { full_name: "acme/payments-api" },
        },
        expectedText: /acme\/payments-api/i,
      },
    ];

    for (const c of cases) {
      const { unmount } = render(
        <SourceEvidenceCard
          alert={makeAlert({
            id: `al-${c.id}`,
            source: c.id,
            external_id: `ext-${c.id}`,
            title: `${c.id} alert`,
            raw_json: c.raw_json,
          })}
          provider={getProvider(c.id)}
          mode="summary"
          onPivotToHunt={vi.fn()}
          onAskCopilot={vi.fn()}
        />,
      );
      expect(screen.getAllByText(c.expectedText).length).toBeGreaterThan(0);
      unmount();
    }

    // Security negative test: XSS payload renders as escaped text & __proto__/constructor never pollute
    const hostilePayload = JSON.parse(
      '{"__proto__":{"polluted":"yes"},"constructor":{"polluted":"yes"},"prototype":{"polluted":"yes"},"xss_field":"<script>alert(1)</script>"}',
    ) as Record<string, unknown>;
    const { container, unmount: unmountXss } = render(
      <SourceEvidenceCard
        alert={makeAlert({
          id: "al-xss",
          source: "splunk_es",
          external_id: "ext-xss",
          title: "XSS & Proto Test",
          raw_json: hostilePayload,
        })}
        provider={getProvider("splunk_es")}
        mode="full"
        onPivotToHunt={vi.fn()}
        onAskCopilot={vi.fn()}
      />,
    );
    expect(container.querySelector("script")).toBeNull();
    expect(screen.getByText("<script>alert(1)</script>")).toBeTruthy();
    expect(({} as Record<string, unknown>).polluted).toBeUndefined();
    expect(screen.queryByTestId("dynamic-field-row-__proto__.polluted")).toBeNull();
    expect(screen.queryByTestId("dynamic-field-row-constructor.polluted")).toBeNull();
    unmountXss();

    // Negative DoS test: deeply nested Jira ADF doc does not overflow the call stack
    let deepAdf: Record<string, unknown> = { type: "text", text: "deep leaf" };
    for (let i = 0; i < 60; i++) {
      deepAdf = { type: "doc", content: [deepAdf] };
    }
    const { unmount: unmountAdf } = render(
      <SourceEvidenceCard
        alert={makeAlert({
          id: "al-adf-dos",
          source: "jira",
          external_id: "SEC-999",
          title: "Deep ADF Test",
          raw_json: { fields: { description: deepAdf } },
        })}
        provider={getProvider("jira")}
        mode="full"
        onPivotToHunt={vi.fn()}
        onAskCopilot={vi.fn()}
      />,
    );
    expect(screen.getByTestId("dynamic-fields-explorer")).toBeTruthy();
    unmountAdf();
  });

  it("renders Upstream Sync vs Local Only capability and per-note Synced/Local badges and keeps dialog open on failure", async () => {
    const user = userEvent.setup();
    const { rerender, unmount } = render(
      <AiTriageCloseoutCard
        alert={makeAlert({
          id: "al-iris-1",
          source: "dfir_iris",
          external_id: "IRIS-42",
          title: "IRIS Alert",
          notes: [
            {
              id: "iris-c1",
              text: "Upstream IRIS comment",
              title: "",
              author: "analyst-one",
              created_at: NOW_ISO,
              source: "dfir_iris",
              kind: "comment",
            },
            {
              id: "local_note_123",
              text: "Local fallback note",
              title: "",
              author: "analyst-one",
              created_at: NOW_ISO,
              source: "local_soclens",
              kind: "local_note",
            },
          ],
        })}
        similarAlerts={[]}
        triaging={false}
        onRunAiTriage={vi.fn(async () => {})}
      />,
    );

    expect(screen.getByTestId("notes-capability-badge").textContent).toBe("Upstream Sync");
    const syncBadges = screen.getAllByTestId("note-sync-badge").map((el) => el.textContent);
    expect(syncBadges).toEqual(["Synced", "Local"]);

    rerender(
      <AiTriageCloseoutCard
        alert={makeAlert({
          id: "al-wazuh-1",
          source: "wazuh",
          external_id: "WZ-9",
          title: "Wazuh Alert",
          notes: [],
        })}
        similarAlerts={[]}
        triaging={false}
        onRunAiTriage={vi.fn(async () => {})}
      />,
    );
    expect(screen.getByTestId("notes-capability-badge").textContent).toBe(
      "Local Only (no upstream notes API)",
    );
    unmount();

    const onOpenChange = vi.fn();
    const onAddNoteOnly = vi.fn(async () => false);
    render(
      <QueueCloseoutDialog
        open={true}
        mode="note"
        onModeChange={vi.fn()}
        onOpenChange={onOpenChange}
        alert={makeAlert({ id: "al-misp-1", source: "misp", external_id: "101", title: "MISP Event" })}
        provider={getProvider("misp")}
        closeoutNote="Failed sync note text"
        onCloseoutNoteChange={vi.fn()}
        selectedActionId="close_true_positive"
        onSelectActionId={vi.fn()}
        selectedDisposition="true_positive"
        onSelectDisposition={vi.fn()}
        selectedStatus="closed"
        onSelectStatus={vi.fn()}
        teachKnowledge={false}
        onToggleTeachKnowledge={vi.fn()}
        submitting={false}
        onAddNoteOnly={onAddNoteOnly}
        onRefineNote={vi.fn(async () => {})}
        onApproveAndClose={vi.fn(async () => true)}
      />,
    );

    expect(screen.getByTestId("dialog-notes-capability-badge").textContent).toBe("Upstream Sync");
    await user.click(screen.getByRole("button", { name: /Add Note Only/i }));
    expect(onAddNoteOnly).toHaveBeenCalledWith("Failed sync note text");
    expect(onOpenChange).not.toHaveBeenCalledWith(false);
  });
});
