import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { render, screen, cleanup, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { createRef } from "react";
import type {
  AlertQueueItem,
  BootstrapState,
  ConnectorHealthCard,
  SanitizedSettingItem,
  StructuredSettingsPayload,
} from "../types";
import { MULTI_INSTANCE_INTEGRATION_IDS } from "../types";
import { DEFAULT_BUILT_IN_PROVIDERS, resolveProviderDescriptor } from "../lib/alertProviders";
import { matchIntegrationHealthCards } from "../views/settings/integrationCatalog";
import { SettingsView } from "../views/SettingsView";
import { QueueCardList } from "../views/queue/QueueCardList";
import { QueueInspectorSheet, type CopilotBaseProps } from "../views/queue/QueueInspectorSheet";
import { renderQueueTableCell } from "../views/queue/QueueTableCells";
import { DEFAULT_QUEUE_SLA_CONFIG } from "../lib/queueSla";
import { soclensApi } from "../ipc/client";

const mockInvoke = vi.fn();
vi.mock("@tauri-apps/api/core", () => ({
  invoke: (cmd: string, args?: unknown) => mockInvoke(cmd, args),
}));
vi.mock("@tauri-apps/api/event", () => ({
  listen: vi.fn(async () => () => {}),
}));

function makeBootstrap(enabledIntegrations: string[]): BootstrapState {
  const ws = {
    id: "ws_default",
    name: "SOC Workspace",
    slug: "default",
    backend: "sqlite" as const,
    description: "",
  };
  return {
    workspaces: [ws],
    active_workspace: ws,
    channels: [],
    queue_items: [],
    identity: { analyst_id: "admin1", display_name: "Admin", source: "os_auto" },
    policy: {
      kill_switch_engaged: false,
      max_tool_steps: 8,
      learning_mode: "manual",
      env_tenant_fields: ["tenant"],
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
      accent_color: "#5865f2",
      banner_text: "",
      banner_tone: "info",
    },
    settings: {
      splunk_base_url: "",
      splunk_verify_ssl: true,
      splunk_ca_bundle: "",
      s1_base_url: "https://prod.s1.example.test",
      s1_verify_ssl: true,
      rf_base_url: "",
      llm_provider: "openai",
      llm_base_url: "",
      llm_model: "gpt-4.1",
      copilot_transport: "graph",
      copilot_tenant_id: "",
      copilot_client_id: "",
      pam_provider: "none",
      pam_url: "",
      pam_mount: "secret",
      custom_fields: {},
    },
    active_runs: [],
    enabled_integrations: enabledIntegrations,
    is_admin: true,
  };
}

function makeStructured(): StructuredSettingsPayload {
  const settings: SanitizedSettingItem[] = [
    {
      key: "s1_console_url",
      category: "sentinelone",
      label: "SentinelOne Console URL",
      secret: false,
      value_type: "url",
      value: "https://prod.s1.example.test",
      configured: true,
      source: "local",
      description: "Primary S1 Console",
      choices: [],
      scope: "admin",
    },
    {
      key: "s1_api_token",
      category: "sentinelone",
      label: "SentinelOne API Token",
      secret: true,
      value_type: "secret",
      value: "********",
      configured: true,
      source: "vault",
      description: "Primary S1 Token",
      choices: [],
      scope: "personal",
    },
    {
      key: "sentinelone_instances_json",
      category: "sentinelone",
      label: "SentinelOne Instances JSON",
      secret: false,
      value_type: "text",
      value: "",
      configured: false,
      source: "default",
      description: "Additional instances",
      choices: [],
      scope: "admin",
    },
    {
      key: "sentinelone_enabled",
      category: "sentinelone",
      label: "Enable SentinelOne",
      secret: false,
      value_type: "bool",
      value: "true",
      configured: true,
      source: "local",
      description: "Enable S1",
      choices: ["true", "false"],
      scope: "admin",
      privileged: true,
    },
  ];
  return {
    categories: [{ id: "sentinelone", label: "SentinelOne EDR" }],
    settings,
    active_profile: "default",
    target_profile: "default",
    profiles: ["default"],
    settings_path: "/tmp/soclens-test.json",
    encryption_summary: "Argon2id + AES-256-GCM-SIV",
    db_backend: "sqlite",
    enabled_integrations: ["sentinelone"],
    is_admin: true,
  };
}

function makeAlert(overrides: Partial<AlertQueueItem> = {}): AlertQueueItem {
  return {
    id: "s1_mssp-eu_9001",
    workspace_id: "ws_default",
    source: "sentinel_one",
    external_id: "9001",
    instance_id: "mssp-eu",
    instance_name: "MSSP EU",
    title: "Suspicious PowerShell Download Cradle",
    severity: "high",
    status: "new",
    disposition: "undetermined",
    assignee: "",
    tenant_id: "acme-eu",
    entities: ["host-eu-01"],
    summary: "Encoded PowerShell invocation detected.",
    raw_json: {},
    occurred_at: new Date().toISOString(),
    updated_at: new Date().toISOString(),
    unread: true,
    ...overrides,
  };
}

describe("Multi-instance Settings & Queue Provenance Parity", () => {
  beforeEach(() => {
    mockInvoke.mockReset();
    mockInvoke.mockImplementation(async (cmd: string) => {
      if (cmd === "get_structured_settings") return makeStructured();
      if (cmd === "test_connector_health") return [];
      if (cmd === "save_structured_settings") return makeBootstrap(["sentinelone"]);
      if (cmd === "list_entity_suggestions") return [];
      return null;
    });
  });

  afterEach(() => {
    cleanup();
  });

  it("exports all 24 generic multi-instance integration IDs", () => {
    expect(MULTI_INSTANCE_INTEGRATION_IDS).toHaveLength(24);
    expect(MULTI_INSTANCE_INTEGRATION_IDS).toContain("sentinelone");
    expect(MULTI_INSTANCE_INTEGRATION_IDS).toContain("splunk");
    expect(MULTI_INSTANCE_INTEGRATION_IDS).toContain("recorded_future");
    expect(MULTI_INSTANCE_INTEGRATION_IDS).not.toContain("osint");
    expect(MULTI_INSTANCE_INTEGRATION_IDS).not.toContain("grafana");
  });

  it("matches health cards for both exact ID and ${id}:* across all integrations", () => {
    const cards: ConnectorHealthCard[] = [
      { id: "sentinelone", label: "SentinelOne · Primary", status: "ok", ok: true, detail: "ok" },
      { id: "sentinelone:mssp-eu", label: "SentinelOne · MSSP EU", status: "ok", ok: true, detail: "ok" },
      { id: "splunk:corp", label: "Splunk · Corp", status: "ok", ok: true, detail: "ok" },
      { id: "wazuh:eu", label: "Wazuh · EU", status: "ok", ok: true, detail: "ok" },
      { id: "grafana:prod", label: "Grafana · Prod", status: "ok", ok: true, detail: "ok" },
    ];

    expect(matchIntegrationHealthCards("sentinelone", cards).map((c) => c.id)).toEqual([
      "sentinelone",
      "sentinelone:mssp-eu",
    ]);
    expect(matchIntegrationHealthCards("splunk", cards).map((c) => c.id)).toEqual(["splunk:corp"]);
    expect(matchIntegrationHealthCards("wazuh", cards).map((c) => c.id)).toEqual(["wazuh:eu"]);
    expect(matchIntegrationHealthCards("grafana", cards).map((c) => c.id)).toEqual(["grafana:prod"]);
  });

  it("edits multi-instance SentinelOne in SettingsView and saves zero-secret JSON + scoped vault secret", async () => {
    const user = userEvent.setup();
    const boot = makeBootstrap(["sentinelone"]);
    render(
      <SettingsView
        bootstrap={boot}
        activeThemeId="default"
        preferences={boot.preferences}
        policy={boot.policy}
        branding={boot.branding}
        settings={boot.settings}
        isAdmin={true}
        initialSection="integrations"
        initialIntegrationId="sentinelone"
        onSelectTheme={vi.fn()}
        onSaveDesktopPrefs={vi.fn()}
        onSettingsUpdated={vi.fn()}
        onStatus={vi.fn()}
      />,
    );

    const multiCard = await screen.findByTestId("settings-multi-instance-sentinelone");
    // Raw JSON setting must NOT appear in the flat SettingsCategoryPanel
    expect(screen.queryByText("SentinelOne Instances JSON")).not.toBeInTheDocument();

    await user.click(within(multiCard).getByTestId("add-instance-sentinelone"));
    const nameInput = within(multiCard).getByLabelText(/Instance Name/i);
    await user.clear(nameInput);
    await user.type(nameInput, "MSSP EU");

    const msspRow = within(multiCard).getByTestId("instance-row-sentinelone-mssp-eu");
    await user.type(
      within(msspRow).getByLabelText(/SentinelOne Console URL/i, { selector: "input" }),
      "https://eu.s1.example.test",
    );
    await user.type(
      within(msspRow).getByLabelText(/SentinelOne API Token/i, { selector: "input" }),
      "s1-mssp-secret-token",
    );

    // Save via SettingsView StickySaveBar
    await user.click(screen.getByRole("button", { name: /Save Changes/i }));

    await waitFor(() => {
      const saveCall = mockInvoke.mock.calls.find(([cmd]) => cmd === "save_structured_settings");
      expect(saveCall).toBeDefined();
      const updates = (saveCall?.[1] as { updates: Record<string, string> }).updates;
      expect(updates.sentinelone_instance_mssp_eu_s1_api_token).toBeUndefined();
      expect(updates["sentinelone_instance_mssp-eu_s1_api_token"]).toBe("s1-mssp-secret-token");
      const metaJson = JSON.parse(updates.sentinelone_instances_json) as Array<{
        id: string;
        name: string;
        enabled: boolean;
        settings: Record<string, string>;
      }>;
      expect(metaJson).toEqual([
        {
          id: "mssp-eu",
          name: "MSSP EU",
          enabled: true,
          settings: { s1_console_url: "https://eu.s1.example.test" },
        },
      ]);
      expect(updates.sentinelone_instances_json).not.toContain("s1-mssp-secret-token");
    });
  });

  it("renders instance provenance badges cleanly in Queue table cell, card list, and inspector", () => {
    const alert = makeAlert();
    const defaultAlert = makeAlert({
      id: "s1_default_1",
      instance_id: "default",
      instance_name: "",
    });
    const prov = resolveProviderDescriptor(alert.source, DEFAULT_BUILT_IN_PROVIDERS);

    // 1. Table cell
    const { unmount: unmountCell } = render(
      <table>
        <tbody>
          <tr>
            {renderQueueTableCell("source", alert, prov, {
              cellPad: "px-2 py-1",
              rowPadding: "px-2 py-1",
              density: "comfortable",
              allowTwoLineWrap: false,
              ultraTight: false,
              slaConfig: DEFAULT_QUEUE_SLA_CONFIG,
              slaHighlightMode: false,
              currentAnalystId: "admin1",
              openClusterId: null,
              setOpenClusterId: vi.fn(),
              onSelectAlert: vi.fn(),
            })}
          </tr>
        </tbody>
      </table>,
    );
    expect(screen.getByTestId("alert-instance-badge-s1_mssp-eu_9001")).toHaveTextContent(
      "MSSP EU",
    );
    unmountCell();

    // 2. Card list
    const { unmount: unmountCards } = render(
      <QueueCardList
        items={[alert, defaultAlert]}
        selectedAlert={null}
        checkedIds={new Set()}
        providers={DEFAULT_BUILT_IN_PROVIDERS}
        onSelectAlert={vi.fn()}
        onToggleChecked={vi.fn()}
        onOpenCloseout={vi.fn()}
      />,
    );
    expect(screen.getByTestId("card-instance-badge-s1_mssp-eu_9001")).toHaveTextContent("MSSP EU");
    expect(screen.queryByTestId("card-instance-badge-s1_default_1")).not.toBeInTheDocument();
    unmountCards();

    // 3. Inspector sheet
    render(
      <QueueInspectorSheet
        alert={alert}
        provider={prov}
        similarAlerts={[]}
        dockTab="details"
        expanded={false}
        triaging={false}
        submittingCloseout={false}
        closeoutNote=""
        selectedActionId=""
        selectedDisposition="undetermined"
        selectedStatus="new"
        teachKnowledge={false}
        safetyConfirmed={false}
        noteTextareaRef={createRef<HTMLTextAreaElement>()}
        embeddedCopilotProps={{
          alert,
          provider: prov,
          minimized: false,
          expanded: false,
          pinned: false,
          floatingRect: { x: 0, y: 0, width: 400, height: 500 },
          dockedWidth: 400,
          onOpen: vi.fn(),
          onToggleMinimized: vi.fn(),
          onToggleExpanded: vi.fn(),
          onTogglePinned: vi.fn(),
          onChangeFloatingRect: vi.fn(),
          onChangeDockedWidth: vi.fn(),
          threads: [],
          activeThreadId: "",
          messages: [],
          liveStates: [],
          personas: [],
          currentUserId: "admin1",
          killSwitchEngaged: false,
          defaultProvider: "openai",
          defaultModel: "gpt-4.1",
          showThinking: true,
          showTools: true,
          showMatchedFindings: true,
          activeRuns: [],
          onSelectThread: vi.fn(),
          onCreateThread: vi.fn(),
          onSendMessage: vi.fn(),
          onStopRun: vi.fn(),
          onTyping: vi.fn(),
          onToggleVisibility: vi.fn(),
          onOpenView: vi.fn(),
        } as unknown as CopilotBaseProps}
        onDockTabChange={vi.fn()}
        onToggleExpanded={vi.fn()}
        onCloseDrawer={vi.fn()}
        onCloseoutNoteChange={vi.fn()}
        onSelectActionId={vi.fn()}
        onSelectDisposition={vi.fn()}
        onSelectStatus={vi.fn()}
        onToggleTeachKnowledge={vi.fn()}
        onSafetyConfirmedChange={vi.fn()}
        onRunAiTriage={vi.fn()}
        onRefineNote={vi.fn()}
        onApproveAndClose={vi.fn()}
        onAssignToSelf={vi.fn()}
        onPivotToHunt={vi.fn()}
        onTeachFromAlert={vi.fn()}
        onOpenView={vi.fn()}
        onSelectSimilarAlert={vi.fn()}
        onAskCopilot={vi.fn()}
      />,
    );
    expect(screen.getByTestId("inspector-instance-badge")).toHaveTextContent("MSSP EU");
  });

  it("invokes onboarding connection test IPC commands with camelCase payload wrapper", async () => {
    mockInvoke.mockResolvedValue({ ok: true, latency_ms: 55, detail: "Connected", error: null });
    await soclensApi.testOnboardingIntegrationConnection({
      integrationId: "splunk",
      instanceId: "corp",
      instanceName: "Corp Splunk",
      settings: { splunk_host: "https://splunk.example.test:8089" },
      secrets: { splunk_token: "tok" },
    });
    expect(mockInvoke).toHaveBeenCalledWith("test_onboarding_integration_connection", {
      payload: expect.objectContaining({ integrationId: "splunk", instanceId: "corp" }),
    });

    await soclensApi.testOnboardingAiConnection({
      provider: "openai",
      model: "gpt-4.1",
      apiKey: "fixture-ai-key",
    });
    expect(mockInvoke).toHaveBeenCalledWith("test_onboarding_ai_connection", {
      payload: expect.objectContaining({ provider: "openai", model: "gpt-4.1" }),
    });
  });
});
