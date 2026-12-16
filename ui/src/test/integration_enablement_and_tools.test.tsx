import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { ChatToolPickerModal, DEFAULT_CHAT_TOOL_CONFIG } from "../components/chat/ChatToolPickerModal";
import { ChatToolsSummaryButton } from "../components/chat/ChatToolsSummaryButton";
import { FALLBACK_TOOL_CATALOG, filterToolsByEnabledIntegrations } from "../lib/toolCatalog";
import type { BootstrapState, SanitizedSettingItem, StructuredSettingsPayload } from "../types";
import { resolveEnabledIntegrations } from "../views/settings/integrationCatalog";
import { AiPolicyPanel } from "../views/admin/AiPolicyPanel";
import { SettingsView } from "../views/SettingsView";

const mockInvoke = vi.fn();
vi.mock("@tauri-apps/api/core", () => ({ invoke: (cmd: string, args?: unknown) => mockInvoke(cmd, args) }));
vi.mock("@tauri-apps/api/event", () => ({ listen: vi.fn(async () => () => {}) }));

function makeBootstrap(enabledIntegrations: string[], isAdmin = true): BootstrapState {
  const ws = { id: "ws_default", name: "SOC Workspace", slug: "default", backend: "sqlite" as const, description: "" };
  return {
    workspaces: [ws],
    active_workspace: ws,
    channels: [],
    queue_items: [],
    identity: { analyst_id: isAdmin ? "admin1" : "analyst1", display_name: "User", source: "os_auto" },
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
    branding: { app_title: "SOCLens", subtitle: "Native", logo_text: "SL", accent_color: "#5865f2", banner_text: "", banner_tone: "info" },
    settings: {
      splunk_base_url: "",
      splunk_verify_ssl: true,
      splunk_ca_bundle: "",
      s1_base_url: "",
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
    is_admin: isAdmin,
  };
}

function makeStructured(enabledIntegrations: string[], isAdmin = true): StructuredSettingsPayload {
  const settings: SanitizedSettingItem[] = [
    { key: "splunk_host", category: "splunk", label: "Splunk Management Host", secret: false, value_type: "url", value: "", configured: false, source: "unset", description: "Splunk REST API", choices: [], scope: "admin" },
    { key: "splunk_token", category: "splunk", label: "Splunk Bearer Token", secret: true, value_type: "secret", value: "", configured: false, source: "unset", description: "Splunk token", choices: [], scope: "personal" },
    { key: "splunk_es_user", category: "splunk", label: "Splunk ES User Profile", secret: false, value_type: "str", value: "", configured: false, source: "unset", description: "ES owner", choices: [], scope: "personal" },
    { key: "splunk_enabled", category: "splunk", label: "Enable Splunk", secret: false, value_type: "bool", value: enabledIntegrations.includes("splunk") ? "true" : "false", configured: true, source: "local", description: "Enable Splunk", choices: ["true", "false"], scope: "admin", privileged: true },
    { key: "s1_console_url", category: "sentinelone", label: "SentinelOne Console URL", secret: false, value_type: "url", value: "", configured: false, source: "unset", description: "S1 URL", choices: [], scope: "admin" },
    { key: "s1_api_token", category: "sentinelone", label: "SentinelOne API Token", secret: true, value_type: "secret", value: "", configured: false, source: "unset", description: "S1 token", choices: [], scope: "personal" },
    { key: "sentinelone_enabled", category: "sentinelone", label: "Enable SentinelOne", secret: false, value_type: "bool", value: enabledIntegrations.includes("sentinelone") ? "true" : "false", configured: true, source: "local", description: "Enable S1", choices: ["true", "false"], scope: "admin", privileged: true },
    { key: "wazuh_manager_url", category: "wazuh", label: "Wazuh Manager API URL", secret: false, value_type: "url", value: "", configured: false, source: "unset", description: "Wazuh URL", choices: [], scope: "admin" },
    { key: "wazuh_enabled", category: "wazuh", label: "Enable Wazuh", secret: false, value_type: "bool", value: enabledIntegrations.includes("wazuh") ? "true" : "false", configured: true, source: "local", description: "Enable Wazuh", choices: ["true", "false"], scope: "admin", privileged: true },
    { key: "soclens_timezone", category: "workspace", label: "Display Timezone", secret: false, value_type: "str", value: "UTC", configured: true, source: "default", description: "Timezone", choices: [], scope: "personal" },
  ];
  return {
    categories: [
      { id: "splunk", label: "Splunk & Splunk ES" },
      { id: "sentinelone", label: "SentinelOne EDR" },
      { id: "wazuh", label: "Wazuh SIEM / XDR" },
      { id: "workspace", label: "Workspace" },
    ],
    settings,
    active_profile: "default",
    target_profile: "default",
    profiles: ["default"],
    settings_path: "/tmp/soclens-test.json",
    encryption_summary: "Argon2id + AES-256-GCM-SIV",
    db_backend: "sqlite",
    enabled_integrations: enabledIntegrations,
    is_admin: isAdmin,
  };
}

describe("Integration Enablement, Hidden Settings & Tool Access Control", () => {
  let currentEnabled: string[];
  let currentIsAdmin: boolean;

  beforeEach(() => {
    currentEnabled = ["splunk"];
    currentIsAdmin = true;
    mockInvoke.mockReset();
    mockInvoke.mockImplementation(async (cmd: string, args?: Record<string, unknown>) => {
      if (cmd === "get_structured_settings") return makeStructured(currentEnabled, currentIsAdmin);
      if (cmd === "test_connector_health") return [];
      if (cmd === "list_splunk_es_users") return [];
      if (cmd === "list_available_tools") {
        return filterToolsByEnabledIntegrations(FALLBACK_TOOL_CATALOG, currentEnabled);
      }
      if (cmd === "save_structured_settings") {
        const updates = (args?.updates as Record<string, string>) ?? {};
        for (const [k, v] of Object.entries(updates)) {
          if (k.endsWith("_enabled")) {
            const id = k.replace(/_enabled$/, "");
            if (v === "true" && !currentEnabled.includes(id)) currentEnabled = [...currentEnabled, id];
            if (v === "false") currentEnabled = currentEnabled.filter((x) => x !== id);
          }
        }
        return makeBootstrap(currentEnabled, currentIsAdmin);
      }
      return null;
    });
  });

  it("hides disabled integration settings in detail view and global search, and toggles live", async () => {
    const user = userEvent.setup();
    const boot = makeBootstrap(currentEnabled, true);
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
        onSelectTheme={vi.fn()}
        onSaveDesktopPrefs={vi.fn()}
        onSettingsUpdated={vi.fn()}
        onStatus={vi.fn()}
      />,
    );

    const hub = await screen.findByTestId("integrations-hub");
    // Wazuh is disabled -> card shows "Disabled" and "Settings hidden"
    const wazuhCard = within(hub).getByTestId("integration-card-wazuh");
    expect(within(wazuhCard).getByText("Disabled")).toBeInTheDocument();
    expect(within(wazuhCard).getByText("Settings hidden")).toBeInTheDocument();

    // Global settings search hides disabled Wazuh settings while showing enabled Splunk settings
    const searchInput = screen.getByLabelText("Search settings");
    await user.type(searchInput, "URL");
    expect(screen.queryByText("Wazuh Manager API URL")).not.toBeInTheDocument();
    await user.clear(searchInput);
    await user.type(searchInput, "Splunk Management Host");
    expect(screen.getByText("Splunk Management Host")).toBeInTheDocument();
    await user.clear(searchInput);

    // Open Wazuh detail view -> disabled empty state, zero setting inputs
    await user.click(within(screen.getByTestId("integration-card-wazuh")).getByRole("button", { name: "Open" }));
    expect(await screen.findByTestId("integration-disabled-state-wazuh")).toBeInTheDocument();
    expect(screen.queryByText("Wazuh Manager API URL")).not.toBeInTheDocument();

    // Enable Wazuh -> settings and AI tools appear immediately
    await user.click(screen.getByRole("button", { name: /Enable Wazuh SIEM \/ XDR/i }));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith(
        "save_structured_settings",
        expect.objectContaining({ updates: { wazuh_enabled: "true" } }),
      );
    });
    expect(await screen.findByText("Wazuh Manager API URL")).toBeInTheDocument();
    expect(screen.getByTestId("integration-tools-card-wazuh")).toBeInTheDocument();
    expect(screen.getByText("wazuh_search_alerts")).toBeInTheDocument();
  });

  it("hides disabled integration fields in Profile & Personal Vault and Connected Services", async () => {
    const user = userEvent.setup();
    currentEnabled = [];
    currentIsAdmin = false;
    const boot = makeBootstrap([], false);

    render(
      <SettingsView
        bootstrap={boot}
        activeThemeId="default"
        preferences={boot.preferences}
        policy={boot.policy}
        branding={boot.branding}
        settings={boot.settings}
        isAdmin={false}
        onSelectTheme={vi.fn()}
        onSaveDesktopPrefs={vi.fn()}
        onSettingsUpdated={vi.fn()}
        onStatus={vi.fn()}
      />,
    );

    // Profile hides Splunk ES Default Owner and Recorded Future Fallback User when disabled
    await screen.findByTestId("settings-profile-panel");
    expect(screen.queryByText("Splunk ES Default Owner")).not.toBeInTheDocument();
    expect(screen.queryByText("Recorded Future Fallback User")).not.toBeInTheDocument();

    // Personal Vault hides S1/Splunk/RF token inputs when disabled
    await user.click(screen.getByTestId("settings-nav-personal_vault"));
    expect(screen.queryByText("SentinelOne Token")).not.toBeInTheDocument();
    expect(screen.queryByText("Splunk / ES Token")).not.toBeInTheDocument();
    expect(screen.queryByText("Recorded Future Token")).not.toBeInTheDocument();

    // Connected Services shows zero services when all are disabled
    await user.click(screen.getByTestId("settings-nav-connected_services"));
    expect(screen.queryByText("Splunk & Splunk ES")).not.toBeInTheDocument();
  });

  it("excludes disabled integration tools from AiPolicyPanel, ChatToolPickerModal, and ChatToolsSummaryButton", async () => {
    const user = userEvent.setup();
    currentEnabled = ["splunk"];
    const boot = makeBootstrap(["splunk"], true);
    const filteredCatalog = filterToolsByEnabledIntegrations(FALLBACK_TOOL_CATALOG, ["splunk"]);

    const { unmount } = render(
      <AiPolicyPanel bootstrap={boot} onBootstrapUpdated={vi.fn()} onStatus={vi.fn()} />,
    );
    // 7 core + 11 splunk = 18 tools
    expect(await screen.findByText(/18 \/ 18 Enabled/i)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Expand All" }));
    expect(screen.getByText("splunk_search")).toBeInTheDocument();
    expect(screen.getByText("sigma_convert_rule")).toBeInTheDocument();
    expect(screen.queryByText("grafana_loki_query")).not.toBeInTheDocument();
    expect(screen.queryByText("snow_search_incidents")).not.toBeInTheDocument();
    unmount();

    render(
      <>
        <ChatToolsSummaryButton
          config={DEFAULT_CHAT_TOOL_CONFIG}
          catalog={filteredCatalog}
          onOpenPicker={vi.fn()}
        />
        <ChatToolPickerModal
          open={true}
          onOpenChange={vi.fn()}
          scopeType="channel"
          scopeId="ch_1"
          subId="default"
          chatTitle="Test Hunt"
          catalog={filteredCatalog}
          onSaved={vi.fn()}
        />
      </>,
    );

    expect(screen.getByRole("button", { name: "Chat Tools", hidden: true })).toHaveTextContent("2 Suites · 18 Tools");
    const dialog = screen.getByRole("dialog");
    expect(within(dialog).getByText("18 / 18 Active")).toBeInTheDocument();
    expect(within(dialog).getByText("splunk_search")).toBeInTheDocument();
    expect(within(dialog).queryByText("grafana_loki_query")).not.toBeInTheDocument();
  });

  it("enables locked Postgres DB-controlled OSINT feeds via UI and persists across reload", async () => {
    const user = userEvent.setup();
    let pgOsintEnabled = false;
    mockInvoke.mockImplementation(async (cmd: string, args?: Record<string, unknown>) => {
      if (cmd === "get_structured_settings") {
        const base = makeStructured(pgOsintEnabled ? ["osint"] : [], true);
        return {
          ...base,
          db_backend: "postgres",
          categories: [...base.categories, { id: "osint", label: "OSINT Enrichment APIs" }],
          settings: [
            ...base.settings,
            {
              key: "osint_enabled",
              category: "osint",
              label: "Enable Passive OSINT Feeds",
              secret: false,
              value_type: "bool",
              value: pgOsintEnabled ? "true" : "false",
              configured: true,
              source: "db_admin",
              locked: true,
              db_controlled: true,
              description: "Enable OSINT",
              choices: ["true", "false"],
              scope: "admin",
              privileged: true,
            },
            {
              key: "virustotal_api_key",
              category: "osint",
              label: "VirusTotal API Key",
              secret: true,
              value_type: "secret",
              value: "",
              configured: false,
              source: "unset",
              description: "VirusTotal v3 API key.",
              choices: [],
              scope: "admin",
            },
          ],
        } satisfies StructuredSettingsPayload;
      }
      if (cmd === "test_connector_health") return [];
      if (cmd === "save_structured_settings") {
        const updates = (args?.updates as Record<string, string>) ?? {};
        if (updates.osint_enabled === "true") pgOsintEnabled = true;
        if (updates.osint_enabled === "false") pgOsintEnabled = false;
        return makeBootstrap(pgOsintEnabled ? ["osint"] : [], true);
      }
      return null;
    });

    const boot = makeBootstrap([], true);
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
        onSelectTheme={vi.fn()}
        onSaveDesktopPrefs={vi.fn()}
        onSettingsUpdated={vi.fn()}
        onStatus={vi.fn()}
      />,
    );

    const hub = await screen.findByTestId("integrations-hub");
    const osintCard = within(hub).getByTestId("integration-card-osint");
    expect(within(osintCard).getByText("Disabled")).toBeInTheDocument();

    // Toggle OSINT ON in Integrations Hub
    await user.click(within(osintCard).getByRole("switch", { name: /Enable Passive OSINT Enrichment/i }));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith(
        "save_structured_settings",
        expect.objectContaining({ updates: { osint_enabled: "true" } }),
      );
    });

    // Stays enabled after reload and shows Active · Passive
    expect(await within(osintCard).findByText("Active · Passive")).toBeInTheDocument();
    expect(within(osintCard).getByRole("switch", { name: /Enable Passive OSINT Enrichment/i })).toHaveAttribute(
      "aria-checked",
      "true",
    );

    // Open OSINT detail view -> API key input & osint_lookup_ioc tool render
    await user.click(within(osintCard).getByRole("button", { name: "Configure" }));
    expect(await screen.findByText("VirusTotal API Key")).toBeInTheDocument();
    expect(screen.getByText("osint_lookup_ioc")).toBeInTheDocument();
  });

  it("preserves backend auto-enabled integrations when draft holds default false and surfaces toggle failure", async () => {
    const user = userEvent.setup();
    const structured = makeStructured(["splunk"], true);
    const splunkFlag = structured.settings.find((s) => s.key === "splunk_enabled")!;
    splunkFlag.value = "false";
    splunkFlag.configured = false;
    splunkFlag.source = "default";

    // Default draft ("false" matching initial value) must NOT wipe backend-enabled splunk
    const resolved = resolveEnabledIntegrations(structured, { splunk_enabled: "false" });
    expect(resolved.has("splunk")).toBe(true);

    // If backend fails to persist toggle (returns unchanged enabled_integrations), surface error banner
    mockInvoke.mockImplementation(async (cmd: string) => {
      if (cmd === "get_structured_settings") return makeStructured([], true);
      if (cmd === "test_connector_health") return [];
      if (cmd === "save_structured_settings") return makeBootstrap([], true);
      return null;
    });

    const boot = makeBootstrap([], true);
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
        onSelectTheme={vi.fn()}
        onSaveDesktopPrefs={vi.fn()}
        onSettingsUpdated={vi.fn()}
        onStatus={vi.fn()}
      />,
    );

    const hub = await screen.findByTestId("integrations-hub");
    const osintCard = within(hub).getByTestId("integration-card-osint");
    await user.click(within(osintCard).getByRole("switch", { name: /Enable Passive OSINT Enrichment/i }));

    const alertBanner = await screen.findByRole("alert");
    expect(alertBanner).toHaveTextContent(/Failed to enable Passive OSINT Enrichment/i);
  });
});
