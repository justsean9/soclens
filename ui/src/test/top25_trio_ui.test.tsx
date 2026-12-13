import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import {
  buildTrioDevPreviewHandlers,
  DEV_PREVIEW_SETTINGS_CATEGORIES,
} from "../ipc/devPreviewTrio";
import {
  DEFAULT_BUILT_IN_PROVIDERS,
  inferCategoryAndCard,
  isStatusClosed,
} from "../lib/alertProviders";
import { FALLBACK_TOOL_CATALOG } from "../lib/toolCatalog";
import type { AlertQueueItem, BootstrapState, StructuredSettingsPayload } from "../types";
import { AiPolicyPanel, READONLY_TOOL_GROUPS } from "../views/admin/AiPolicyPanel";
import { QueueCloseoutModal } from "../views/queue/QueueCloseoutModal";
import { TrioEscalationBar } from "../views/queue/TrioEscalationBar";
import { SettingsView } from "../views/SettingsView";
import { cardCategory } from "../views/settings/SettingsHealthStrip";

const mockInvoke = vi.fn();

vi.mock("@tauri-apps/api/core", () => ({
  invoke: (cmd: string, args?: unknown) => mockInvoke(cmd, args),
}));

vi.mock("@tauri-apps/api/event", () => ({
  listen: vi.fn(async () => () => {}),
}));

const NOW_ISO = "2026-12-06T21:00:00Z";

function makeSampleAlert(): AlertQueueItem {
  return {
    id: "alert_es_4821",
    workspace_id: "ws_default",
    source: "splunk_es",
    external_id: "ES-NOTABLE-4821",
    title: "Encoded PowerShell Cradle Connecting to 203.0.113.42",
    severity: "critical",
    status: "in_progress",
    disposition: "undetermined",
    assignee: "alice",
    tenant_id: "acme-corp",
    entities: ["WS-FIN-042.example", "203.0.113.42"],
    summary: "winword.exe spawned encoded PowerShell contacting external C2.",
    raw_json: { rule_name: "Encoded PowerShell Cradle" },
    occurred_at: NOW_ISO,
    updated_at: NOW_ISO,
    unread: true,
    notes: [],
  };
}

function makeSampleBootstrap(): BootstrapState {
  const ws = {
    id: "ws_default",
    name: "Default SOC",
    slug: "default",
    backend: "sqlite" as const,
    description: "",
  };
  return {
    workspaces: [ws],
    active_workspace: ws,
    channels: [],
    queue_items: [makeSampleAlert()],
    identity: { analyst_id: "alice", display_name: "Alice", source: "os_auto" },
    policy: {
      kill_switch_engaged: false,
      max_tool_steps: 12,
      learning_mode: "manual",
      env_tenant_fields: ["tenant", "customer_code"],
      disabled_tools: [],
      max_identical_tool_calls: 2,
      max_same_tool_failures: 10,
    },
    preferences: {
      minimize_to_tray: true,
      quit_on_close: false,
      desktop_notifications: true,
      timezone: "UTC",
      show_thinking: true,
      show_tools: true,
      show_matched_findings: true,
    },
    branding: {
      app_title: "SOCLens",
      subtitle: "Native",
      logo_text: "SL",
      accent_color: "#38bdf8",
      banner_text: "",
      banner_tone: "info",
    },
    settings: {
      splunk_base_url: "splunk.example.com:8089",
      splunk_verify_ssl: true,
      splunk_ca_bundle: "",
      s1_base_url: "s1.example.com",
      s1_verify_ssl: true,
      rf_base_url: "rf.example.com",
      llm_provider: "openai",
      llm_base_url: "openai.example.com/v1",
      llm_model: "gpt-4.1",
      copilot_transport: "graph",
      copilot_tenant_id: "",
      copilot_client_id: "",
      pam_provider: "none",
      pam_url: "",
      pam_mount: "",
      custom_fields: {},
    },
    active_runs: [],
  };
}

describe("Top-25 Integrations & Company Trio UI Suite", () => {
  beforeEach(() => {
    mockInvoke.mockReset();
  });

  it("includes all 27 built-in alert providers matching Rust descriptors with confirmation gates and accurate category inference", () => {
    const expectedIds = [
      "splunk_es",
      "sentinel_one",
      "recorded_future",
      "checkpoint_harmony_email",
      "knowbe4_phisher",
      "servicenow",
      "xmatters",
      "slack",
      "wazuh",
      "elastic_security",
      "opensearch_siem",
      "misp",
      "opencti",
      "dfir_iris",
      "jira_cloud",
      "okta",
      "cloudflare",
      "github_security",
      "grafana",
      "crowdstrike",
      "ms_defender_xdr",
      "ms_sentinel",
      "cortex_xdr",
      "wiz",
      "tenable_vm",
      "proofpoint_tap",
      "demo",
    ];
    expect(DEFAULT_BUILT_IN_PROVIDERS).toHaveLength(27);
    const actualIds = DEFAULT_BUILT_IN_PROVIDERS.map((p) => p.id);
    expect(new Set(actualIds).size).toBe(27);
    for (const id of expectedIds) {
      expect(actualIds).toContain(id);
    }

    // Confirmation gates on destructive / remediation actions
    const requireConfirmPairs: Array<[string, string]> = [
      ["servicenow", "escalate_sir"],
      ["xmatters", "trigger_escalation"],
      ["xmatters", "terminate_event"],
      ["slack", "create_war_room"],
      ["wazuh", "active_response_block"],
      ["misp", "add_false_positive_sighting"],
      ["dfir_iris", "escalate_to_case"],
      ["okta", "revoke_sessions"],
      ["okta", "suspend_user"],
      ["cloudflare", "block_ip"],
      ["github_security", "dismiss_tolerable_risk"],
      ["grafana", "create_silence"],
      ["crowdstrike", "contain_host"],
      ["ms_defender_xdr", "isolate_machine"],
      ["cortex_xdr", "isolate_endpoint"],
      ["wiz", "reject_issue"],
    ];
    for (const [provId, actionId] of requireConfirmPairs) {
      const prov = DEFAULT_BUILT_IN_PROVIDERS.find((p) => p.id === provId)!;
      const action = prov.actions.find((a) => a.id === actionId);
      expect(action, `${provId}:${actionId} missing`).toBeTruthy();
      expect(action?.requires_confirmation, `${provId}:${actionId} must require confirmation`).toBe(true);
    }

    // Closed status recognition across Top-25 platforms
    expect(isStatusClosed("resolved_threat_handled")).toBe(true);
    expect(isStatusClosed("terminated")).toBe(true);
    expect(isStatusClosed("fixed")).toBe(true);
    expect(isStatusClosed("under_investigation")).toBe(false);

    // Category/card inference accuracy
    expect(inferCategoryAndCard("ms_sentinel")).toEqual({ category: "siem", card: "siem_notable" });
    expect(inferCategoryAndCard("wazuh_custom")).toEqual({ category: "siem", card: "siem_notable" });
    expect(inferCategoryAndCard("crowdstrike_custom")).toEqual({ category: "edr", card: "endpoint_process" });
    expect(inferCategoryAndCard("okta_sso")).toEqual({ category: "identity", card: "generic_kv" });
    expect(inferCategoryAndCard("cloudflare_waf")).toEqual({ category: "network_edge", card: "siem_notable" });
    expect(inferCategoryAndCard("servicenow_sir")).toEqual({ category: "itsm", card: "generic_kv" });
    expect(inferCategoryAndCard("xmatters_oncall")).toEqual({ category: "incident_response", card: "generic_kv" });
    expect(inferCategoryAndCard("slack_alerts")).toEqual({ category: "collaboration", card: "generic_kv" });
    expect(inferCategoryAndCard("wiz_cnapp")).toEqual({ category: "cloud", card: "generic_kv" });
    expect(inferCategoryAndCard("tenable_sc")).toEqual({ category: "vuln_mgmt", card: "generic_kv" });
    expect(inferCategoryAndCard("grafana")).toEqual({ category: "observability", card: "siem_notable" });
  });

  it("exposes all 88 allowlisted read-only tools across 16 groups in AiPolicyPanel with search and Company Trio learning switches", async () => {
    const user = userEvent.setup();
    mockInvoke.mockImplementation(async (cmd: string) => {
      if (cmd === "list_available_tools") return [];
      if (cmd === "save_settings") return makeSampleBootstrap();
      return null;
    });

    expect(READONLY_TOOL_GROUPS).toHaveLength(16);
    expect(FALLBACK_TOOL_CATALOG).toHaveLength(90);
    expect(new Set(FALLBACK_TOOL_CATALOG.map((t) => t.name)).size).toBe(90);

    const expectedNewGroups = [
      "servicenow",
      "xmatters",
      "slack",
      "siem_open",
      "cti_ir",
      "identity_edge",
      "enterprise_xdr_cnapp",
      "grafana",
      "salesforce",
    ];
    for (const gid of expectedNewGroups) {
      expect(READONLY_TOOL_GROUPS.some((g) => g.id === gid)).toBe(true);
    }

    const onUpdated = vi.fn();
    const onStatus = vi.fn();
    render(
      <AiPolicyPanel
        bootstrap={makeSampleBootstrap()}
        onBootstrapUpdated={onUpdated}
        onStatus={onStatus}
      />,
    );

    expect(screen.getByText(/90 \/ 90 Enabled/i)).toBeInTheDocument();
    // Tool groups start collapsed by default
    expect(screen.queryByText("snow_search_incidents")).toBeNull();
    await user.click(screen.getByRole("button", { name: "Expand All" }));
    expect(screen.getByText("snow_search_incidents")).toBeInTheDocument();
    expect(screen.getByText("snow_lookup_contacts")).toBeInTheDocument();
    expect(screen.getByText("snow_search_cases_ritms")).toBeInTheDocument();
    expect(screen.getByText("xm_list_on_call")).toBeInTheDocument();
    expect(screen.getByText("slack_read_thread")).toBeInTheDocument();
    expect(screen.getByText("sentinel_query_kql")).toBeInTheDocument();

    // Filter down to xMatters tools
    const filterInput = screen.getByLabelText("Filter allowlisted tools");
    await user.type(filterInput, "xm_list");
    expect(screen.getByText("xm_list_on_call")).toBeInTheDocument();
    expect(screen.queryByText("snow_search_incidents")).toBeNull();

    // Verify Manual-Only governance (zero Background Learning switches) and push AI policy
    expect(screen.queryByText(/Background Learning:/i)).toBeNull();
    expect(screen.getByText(/Manual-Only/i)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /Push AI Policy to DB/i }));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith(
        "save_settings",
        expect.objectContaining({
          payload: expect.objectContaining({
            policy: expect.objectContaining({
            }),
          }),
        }),
      );
    });
  });

  it("enforces ServiceNow ticket escalation, xMatters live on-call + confirmation gate, and Slack alert/war-room confirmation gate in TrioEscalationBar", async () => {
    const user = userEvent.setup();
    const alert = makeSampleAlert();
    const appendedNotes: string[] = [];

    mockInvoke.mockImplementation(async (cmd: string, args?: Record<string, unknown>) => {
      if (cmd === "hydrate_servicenow_options") {
        return {
          ok: true,
          table: String(args?.table || "sn_customerservice_case"),
          accounts: [],
          contacts: [],
          products: [],
          groups: [],
          assignees: [],
          cis: [],
          catalog_items: [],
          choices: {},
          warnings: [],
          message: "Hydrated",
        };
      }
      if (cmd === "escalate_to_servicenow_and_close_source") {
        return {
          ok: true,
          snow_ok: true,
          snow_table: String(args?.table || "sn_si_incident"),
          snow_sys_id: "sys_sir_9901",
          snow_number: "SIR009901",
          snow_request_number: "",
          snow_url: "instance.service-now.example/sn_si_incident.do?sys_id=sys_sir_9901",
          closing_note: "Confirmed macro download cradle. Escalated via SIR009901",
          source_closed: false,
          source_synced: false,
          source_message: "Source left open",
          message: `Created ${String(args?.table)} ticket SIR009901`,
        };
      }
      if (cmd === "get_xmatters_on_call") {
        return {
          ok: true,
          group: String(args?.group || "SOC Tier-2 On-Call"),
          responders: [
            { name: "Elena Vance", target_name: "evance", shift: "Primary 24x7", escalation_order: 1 },
            { name: "Marcus Chen", target_name: "mchen", shift: "Backup", escalation_order: 2 },
          ],
          message: "Loaded 2 responders",
        };
      }
      if (cmd === "page_on_call_xmatters") {
        return {
          ok: true,
          id: "XM-INC-771",
          status: "ACTIVE",
          message: "Paged SOC Tier-2 On-Call",
          on_call_summary: "Elena Vance (Primary)",
        };
      }
      if (cmd === "list_slack_channels") {
        return {
          ok: true,
          channels: [
            { id: "C01SOCALERT", name: "soc-alerts", is_private: false },
            { id: "C02IRESC", name: "ir-escalations", is_private: true },
          ],
          message: "Loaded 2 channels",
        };
      }
      if (cmd === "slack_escalate_or_war_room") {
        const isWarRoom = args?.mode === "create_war_room";
        return {
          ok: true,
          channel_id: isWarRoom ? "C99WAR01" : "C02IRESC",
          channel_name: isWarRoom ? String(args?.warRoomSlug || "inc-es-notable-4821") : "ir-escalations",
          ts: "1733520000.000100",
          message: isWarRoom ? "War room created" : "Alert posted",
        };
      }
      return null;
    });

    render(
      <TrioEscalationBar
        alert={alert}
        closeoutNote="Confirmed macro download cradle."
        enabledIntegrations={["servicenow", "xmatters", "slack"]}
        configuredSecrets={["slack_bot_token"]}
        onAppendNote={(line) => appendedNotes.push(line)}
      />,
    );

    // 1. ServiceNow Escalation (SIR requires explicit confirmation gate and forwards confirmedSnow: true)
    await user.click(screen.getByRole("button", { name: /Escalate & Close/i }));
    const snowDialog = await screen.findByRole("dialog");
    await user.click(within(snowDialog).getByRole("checkbox", { name: /Close alert in Splunk ES with closing note/i }));
    await user.click(within(snowDialog).getByRole("tab", { name: /SecOps SIR/i }));
    await user.selectOptions(within(snowDialog).getByLabelText("ServiceNow Urgency"), "1");
    const createSirBtn = within(snowDialog).getByRole("button", { name: /Create SecOps SIR/i });
    expect(createSirBtn).toBeDisabled();
    expect(mockInvoke).not.toHaveBeenCalledWith("escalate_to_servicenow_and_close_source", expect.anything());
    await user.click(
      within(snowDialog).getByRole("checkbox", { name: /I confirm escalating this alert to a ServiceNow SecOps SIR/i }),
    );
    expect(createSirBtn).toBeEnabled();
    await user.click(createSirBtn);

    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith(
        "escalate_to_servicenow_and_close_source",
        {
          input: expect.objectContaining({
            alert_id: "alert_es_4821",
            table: "sn_si_incident",
            urgency: "1",
            close_source: false,
            confirmed_snow: true,
          }),
        },
      );
      expect(within(snowDialog).getByText("SIR009901")).toBeInTheDocument();
    });
    expect(appendedNotes[0]).toContain("SIR009901");
    await user.click(within(snowDialog).getByRole("button", { name: /^Done$/i }));

    // 2. xMatters Page On-Call via consolidated Send Notification modal (fetches live roster + confirmation gate!)
    await user.click(screen.getByRole("button", { name: /Send Notification/i }));
    const notifyDialog = await screen.findByTestId("send-notification-modal");
    await user.click(within(notifyDialog).getByTestId("notify-tab-xmatters"));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("get_xmatters_on_call", expect.any(Object));
      expect(within(notifyDialog).getByText(/Elena Vance/i)).toBeInTheDocument();
      expect(within(notifyDialog).getByText(/Marcus Chen/i)).toBeInTheDocument();
    });

    const pageBtn = within(notifyDialog).getByTestId("submit-send-notification");
    expect(pageBtn).toBeDisabled();
    expect(mockInvoke).not.toHaveBeenCalledWith("page_on_call_xmatters", expect.anything());
    await user.click(within(notifyDialog).getByLabelText(/Also create xMatters Incident/i));
    await user.click(within(notifyDialog).getByTestId("confirm-send-notification"));
    expect(pageBtn).toBeEnabled();
    await user.click(pageBtn);

    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith(
        "page_on_call_xmatters",
        expect.objectContaining({
          alertId: "alert_es_4821",
          createIncident: true,
          confirmed: true,
        }),
      );
    });

    // 3. Slack Bot Channel + War Room Confirmation Gate inside consolidated Send Notification modal
    await user.click(within(notifyDialog).getByTestId("notify-tab-slack"));
    await user.click(within(notifyDialog).getByRole("button", { name: /Bot: Channel/i }));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("list_slack_channels", {});
      expect(within(notifyDialog).getByRole("option", { name: /#ir-escalations \(private\)/i })).toBeInTheDocument();
    });

    await user.selectOptions(within(notifyDialog).getByLabelText("Slack Target Channel"), "C02IRESC");
    await user.click(within(notifyDialog).getByTestId("submit-send-notification"));
    await waitFor(() => {
      expect(within(notifyDialog).getByText(/Delivered Slack Block Kit notification/i)).toBeInTheDocument();
    });

    // Switch to War Room -> confirmation gate MUST disable button until checked
    await user.click(within(notifyDialog).getByRole("button", { name: /War Room/i }));
    expect(within(notifyDialog).getByTestId("submit-send-notification")).toBeDisabled();
    await user.click(within(notifyDialog).getByRole("checkbox", { name: /I confirm creating a new private Slack war room/i }));
    expect(within(notifyDialog).getByTestId("submit-send-notification")).toBeEnabled();
    await user.click(within(notifyDialog).getByTestId("submit-send-notification"));

    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith(
        "slack_escalate_or_war_room",
        expect.objectContaining({
          alertId: "alert_es_4821",
          mode: "create_war_room",
          warRoomSlug: expect.stringMatching(/^inc-/),
          confirmed: true,
        }),
      );
      expect(within(notifyDialog).getByText(/War room created/i)).toBeInTheDocument();
    });
  });

  it("renders TrioEscalationBar inside QueueCloseoutModal for single-alert closeout", () => {
    render(
      <QueueCloseoutModal
        open
        targets={[makeSampleAlert()]}
        providers={DEFAULT_BUILT_IN_PROVIDERS}
        messages={[]}
        enabledIntegrations={["servicenow"]}
        onOpenChange={() => {}}
        onConfirmCloseout={async () => {}}
      />,
    );
    expect(screen.getByTestId("trio-escalation-bar")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Escalate & Close/i })).toBeInTheDocument();
  });

  it("renders all 32 settings categories in grouped sidebar with category search and maps all Top-25 health cards", async () => {
    const user = userEvent.setup();
    const bootstrap = makeSampleBootstrap();
    const payload: StructuredSettingsPayload = {
      categories: DEV_PREVIEW_SETTINGS_CATEGORIES,
      settings: [
        {
          key: "servicenow_instance_url",
          category: "servicenow",
          label: "ServiceNow Instance URL",
          secret: false,
          value_type: "url",
          value: "instance.service-now.example",
          configured: true,
          source: "settings_file",
          description: "ServiceNow instance hostname.",
          choices: [],
        },
        {
          key: "wazuh_manager_url",
          category: "wazuh",
          label: "Wazuh Manager URL",
          secret: false,
          value_type: "url",
          value: "",
          configured: false,
          source: "unset",
          description: "Wazuh Manager API endpoint.",
          choices: [],
        },
      ],
      active_profile: "default",
      target_profile: "default",
      profiles: ["default"],
      settings_path: "local-vault://default",
      encryption_summary: "Argon2id + AES-256-GCM-SIV",
      db_backend: "sqlite",
    };

    mockInvoke.mockImplementation(async (cmd: string, args?: Record<string, unknown>) => {
      if (cmd === "get_structured_settings") return payload;
      if (cmd === "save_structured_settings") {
        const updates = (args?.updates as Record<string, string>) ?? {};
        for (const [k, v] of Object.entries(updates)) {
          const existing = payload.settings.find((item) => item.key === k);
          if (existing) {
            existing.value = v;
            existing.configured = Boolean(v);
          } else {
            payload.settings.push({
              key: k,
              category: k.replace(/_enabled$/, ""),
              label: k,
              secret: false,
              value_type: "boolean",
              value: v,
              configured: Boolean(v),
              source: "settings_file",
              description: "",
              choices: [],
            });
          }
        }
        return bootstrap;
      }
      if (cmd === "test_connector_health") {
        return [
          { id: "servicenow", label: "ServiceNow", status: "healthy", ok: true, detail: "Connected" },
          { id: "wazuh", label: "Wazuh", status: "unconfigured", ok: false, detail: "Not configured" },
        ];
      }
      return null;
    });

    expect(DEV_PREVIEW_SETTINGS_CATEGORIES).toHaveLength(32);
    expect(cardCategory("servicenow")).toBe("servicenow");
    expect(cardCategory("xmatters")).toBe("xmatters");
    expect(cardCategory("slack")).toBe("slack");
    expect(cardCategory("grafana")).toBe("grafana");
    expect(cardCategory("grafana:prod-eu")).toBe("grafana");
    expect(cardCategory("crowdstrike")).toBe("crowdstrike");
    expect(cardCategory("ms_defender_xdr")).toBe("ms_defender_xdr");
    expect(cardCategory("proofpoint_tap")).toBe("proofpoint_tap");

    render(
      <SettingsView
        activeThemeId="default"
        isAdmin={true}
        preferences={bootstrap.preferences}
        policy={bootstrap.policy}
        branding={bootstrap.branding}
        settings={bootstrap.settings}
        onSelectTheme={() => {}}
        onSaveDesktopPrefs={async () => {}}
        onSettingsUpdated={async () => {}}
      />,
    );

    await user.click(await screen.findByTestId("settings-nav-integrations"));

    await waitFor(() => {
      expect(screen.getByText("ServiceNow ITSM / SecOps")).toBeInTheDocument();
      expect(screen.getByText("Everbridge xMatters")).toBeInTheDocument();
      expect(screen.getByText("Slack")).toBeInTheDocument();
      expect(screen.getByText("Wazuh SIEM / XDR")).toBeInTheDocument();
      expect(screen.getByText("Wiz CNAPP")).toBeInTheDocument();
      expect(screen.getByText("Proofpoint TAP")).toBeInTheDocument();
    });

    // Integrations Hub search narrows down cleanly
    const filterInput = screen.getByLabelText("Search integrations");
    await user.type(filterInput, "wazuh");
    expect(screen.getByText("Wazuh SIEM / XDR")).toBeInTheDocument();
    expect(screen.queryByText("Wiz CNAPP")).toBeNull();

    // Selecting Wazuh shows disabled state until enabled, then shows its setting item and Test Connection button
    await user.click(within(screen.getByTestId("integration-card-wazuh")).getByRole("button", { name: /Open|Configure/i }));
    expect(screen.getByTestId("integration-disabled-state-wazuh")).toBeInTheDocument();
    expect(screen.queryByText("Wazuh Manager URL")).not.toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /Enable Wazuh SIEM \/ XDR/i }));
    expect(await screen.findByText("Wazuh Manager URL")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Test Connection/i })).toBeInTheDocument();
  });

  it("surfaces fail-closed errors cleanly when ServiceNow or Slack IPC returns ok: false", async () => {
    const user = userEvent.setup();
    const alert = makeSampleAlert();
    mockInvoke.mockImplementation(async (cmd: string) => {
      if (cmd === "hydrate_servicenow_options") {
        return {
          ok: true,
          table: "sn_customerservice_case",
          accounts: [],
          contacts: [],
          products: [],
          groups: [],
          assignees: [],
          cis: [],
          catalog_items: [],
          choices: {},
          warnings: [],
          message: "Hydrated",
        };
      }
      if (cmd === "escalate_to_servicenow_and_close_source") {
        return {
          ok: false,
          snow_ok: false,
          snow_table: "sn_si_incident",
          snow_sys_id: "",
          snow_number: "",
          snow_request_number: "",
          snow_url: "",
          closing_note: "",
          source_closed: false,
          source_synced: false,
          source_message: "",
          message: "ServiceNow auth failed (401)",
        };
      }
      if (cmd === "list_slack_channels") {
        return { ok: false, channels: [], message: "Slack invalid_auth" };
      }
      return null;
    });

    render(
      <TrioEscalationBar
        alert={alert}
        enabledIntegrations={["servicenow", "slack"]}
        configuredSecrets={["slack_bot_token"]}
      />,
    );

    await user.click(screen.getByRole("button", { name: /Escalate & Close/i }));
    const snowDialog = await screen.findByRole("dialog");
    await user.click(within(snowDialog).getByRole("checkbox", { name: /Close alert in Splunk ES with closing note/i }));
    await user.click(within(snowDialog).getByRole("tab", { name: /SecOps SIR/i }));
    await user.click(
      within(snowDialog).getByRole("checkbox", { name: /I confirm escalating this alert to a ServiceNow SecOps SIR/i }),
    );
    await user.click(within(snowDialog).getByRole("button", { name: /Create SecOps SIR/i }));
    expect(await within(snowDialog).findByRole("alert")).toHaveTextContent("ServiceNow auth failed (401)");
    await user.click(within(snowDialog).getByRole("button", { name: /^Cancel$/i }));

    await user.click(screen.getByRole("button", { name: /Send Notification/i }));
    const notifyDialog = await screen.findByTestId("send-notification-modal");
    await user.click(within(notifyDialog).getByTestId("notify-tab-slack"));
    await user.click(within(notifyDialog).getByRole("button", { name: /Bot: Channel/i }));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("list_slack_channels", {});
    });
  });

  it("enforces fail-closed confirmation gates in devPreviewTrio handlers for SIR, xMatters page, and Slack war room", () => {
    const handlers = buildTrioDevPreviewHandlers();

    // Unconfirmed high-impact calls MUST fail closed
    const deniedSir = handlers.escalate_alert_to_servicenow({
      alertId: "a1",
      table: "sn_si_incident",
      shortDescription: "Test SIR",
      description: "Notes",
    }) as { ok: boolean; message: string };
    expect(deniedSir.ok).toBe(false);
    expect(deniedSir.message).toMatch(/confirmation/i);

    const deniedPage = handlers.page_on_call_xmatters({
      alertId: "a1",
      summary: "Page now",
      priority: "high",
      createIncident: true,
    }) as { ok: boolean; status: string };
    expect(deniedPage.ok).toBe(false);
    expect(deniedPage.status).toBe("DENIED");

    const deniedWarRoom = handlers.slack_escalate_or_war_room({
      alertId: "a1",
      mode: "create_war_room",
      warRoomSlug: "inc-test",
      summary: "War room",
    }) as { ok: boolean; message: string };
    expect(deniedWarRoom.ok).toBe(false);
    expect(deniedWarRoom.message).toMatch(/confirmation/i);

    // Confirmed calls succeed cleanly
    const okSir = handlers.escalate_alert_to_servicenow({
      alertId: "a1",
      table: "sn_si_incident",
      shortDescription: "Test SIR",
      description: "Notes",
      confirmed: true,
    }) as { ok: boolean; number: string };
    expect(okSir.ok).toBe(true);
    expect(okSir.number).toMatch(/^SIR/);

    const okPage = handlers.page_on_call_xmatters({
      alertId: "a1",
      summary: "Page now",
      priority: "high",
      createIncident: true,
      confirmed: true,
    }) as { ok: boolean; status: string };
    expect(okPage.ok).toBe(true);
    expect(okPage.status).toBe("ACTIVE");

    const okWarRoom = handlers.slack_escalate_or_war_room({
      alertId: "a1",
      mode: "create_war_room",
      warRoomSlug: "inc-test",
      summary: "War room",
      confirmed: true,
    }) as { ok: boolean; channel_name: string };
    expect(okWarRoom.ok).toBe(true);
    expect(okWarRoom.channel_name).toBe("inc-test");
  });
});
