import { useState } from "react";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import App from "../App";
import { makeRoleElevationStatus, makeUnlockedAuthStatus } from "./helpers/authTestFixtures";
import { CommandPaletteModal } from "../components/shell/CommandPaletteModal";
import { buildCommandPaletteGroups } from "../components/shell/commandPaletteItems";
import { FALLBACK_TOOL_CATALOG } from "../lib/toolCatalog";
import type { BootstrapState, SanitizedSettingItem, StructuredSettingsPayload } from "../types";
import { AiPolicyPanel } from "../views/admin/AiPolicyPanel";
import { AiSettingsSection } from "../views/settings/AiSettingsSection";
import { PamSecretManagerSection } from "../views/settings/PamSecretManagerSection";
import { SettingsCategoryPanel } from "../views/settings/SettingsCategoryPanel";
import { SettingsSectionRouter } from "../views/settings/SettingsSectionRouter";
import { parseVaultSecretMap, serializeVaultSecretMap } from "../views/settings/VaultSecretMapTable";
import { SettingsView } from "../views/SettingsView";
import { ToolsView } from "../views/ToolsView";

const mockInvoke = vi.fn();
vi.mock("@tauri-apps/api/core", () => ({ invoke: (cmd: string, args?: unknown) => mockInvoke(cmd, args) }));
vi.mock("@tauri-apps/api/event", () => ({ listen: vi.fn(async () => () => {}) }));

function makeBootstrap(isAdmin?: boolean): BootstrapState {
  const ws = { id: "ws_default", name: "SOC Workspace", slug: "default", backend: "sqlite" as const, description: "" };
  return {
    workspaces: [ws],
    active_workspace: ws,
    channels: [{ id: "ch_hunt", workspace_id: "ws_default", slug: "general-hunt", name: "general-hunt", kind: "hunt_channel", is_shared: true, owner: "system", topic: "Hunt", unread_count: 0 }],
    queue_items: [],
    identity: { analyst_id: "analyst1", display_name: "analyst1", source: "os_auto" },
    policy: {
      kill_switch_engaged: false, max_tool_steps: 8, learning_mode: "manual", env_tenant_fields: ["tenant"],
      disabled_tools: [], max_identical_tool_calls: 2, max_same_tool_failures: 10,
    },
    preferences: { minimize_to_tray: true, quit_on_close: false, desktop_notifications: true, timezone: "UTC", show_thinking: true, show_tools: true, show_matched_findings: true },
    branding: { app_title: "SOCLens", subtitle: "Native", logo_text: "SL", accent_color: "#5865f2", banner_text: "", banner_tone: "info" },
    settings: {
      splunk_base_url: "https://splunk.example.com:8089", splunk_verify_ssl: true, splunk_ca_bundle: "",
      s1_base_url: "", s1_verify_ssl: true, rf_base_url: "", llm_provider: "openai", llm_base_url: "", llm_model: "gpt-4.1",
      copilot_transport: "graph", copilot_tenant_id: "", copilot_client_id: "", pam_provider: "none", pam_url: "", pam_mount: "secret", custom_fields: {},
    },
    active_runs: [],
    ...(isAdmin === undefined ? {} : { is_admin: isAdmin }),
  };
}

function makeStructuredSettings(isAdmin = true): StructuredSettingsPayload {
  const settings: SanitizedSettingItem[] = [
    { key: "analyst_name", category: "identity", label: "Analyst Name", secret: false, value_type: "string", value: "analyst1", configured: true, source: "local", description: "Display name", choices: [], scope: "personal" },
    { key: "splunk_base_url", category: "splunk", label: "Splunk Base URL", secret: false, value_type: "string", value: "https://splunk.example.com:8089", configured: true, source: "db", description: "Splunk REST API", choices: [], scope: "workspace", locked: true, locked_for_analysts: true },
    { key: "verify_ssl", category: "splunk", label: "Verify SSL", secret: false, value_type: "bool", value: "true", configured: true, source: "default", description: "TLS check", choices: ["true", "false"], scope: "workspace" },
    { key: "allow_insecure_certs", category: "network", label: "Allow Insecure TLS Certificates", secret: false, value_type: "bool", value: "false", configured: true, source: "default", description: "Global TLS bypass", choices: ["false", "true"], scope: "workspace" },
    { key: "s1_base_url", category: "sentinelone", label: "S1 Base URL", secret: false, value_type: "string", value: "", configured: false, source: "default", description: "S1 API URL", choices: [], scope: "workspace" },
    { key: "secret_provider", category: "secret_manager", label: "Secret Provider", secret: false, value_type: "string", value: "none", configured: false, source: "default", description: "PAM backend", choices: ["none", "hashicorp_vault", "akeyless"] },
    { key: "vault_url", category: "secret_manager", label: "Vault URL", secret: false, value_type: "string", value: "", configured: false, source: "default", description: "HashiCorp Vault URL", choices: [] },
    { key: "vault_token", category: "secret_manager", label: "Vault Token", secret: true, value_type: "string", value: "", configured: false, source: "default", description: "HashiCorp Vault token", choices: [] },
    { key: "vault_mount", category: "secret_manager", label: "Vault Mount", secret: false, value_type: "string", value: "secret", configured: true, source: "default", description: "KV mount", choices: [] },
    { key: "akeyless_url", category: "secret_manager", label: "Akeyless Gateway URL", secret: false, value_type: "string", value: "", configured: false, source: "default", description: "Akeyless URL", choices: [] },
    { key: "akeyless_token", category: "secret_manager", label: "Akeyless Access Token", secret: true, value_type: "string", value: "", configured: false, source: "default", description: "Akeyless token", choices: [] },
    { key: "vault_secret_map", category: "secret_manager", label: "Vault Secret Map", secret: false, value_type: "string", value: "splunk_token=pam://secret/soc/splunk", configured: true, source: "local", description: "Map", choices: [] },
  ];
  return {
    categories: [
      { id: "splunk", label: "Splunk & Splunk ES" },
      { id: "sentinelone", label: "SentinelOne EDR" },
      { id: "secret_manager", label: "Secret Manager" },
      { id: "network", label: "Network & PKI" },
    ],
    settings,
    active_profile: "default",
    target_profile: "default",
    profiles: ["default"],
    settings_path: "/tmp/soclens-test.json",
    encryption_summary: "Argon2id + AES-256-GCM-SIV",
    db_backend: "sqlite",
    is_admin: isAdmin,
  };
}

function setupMockInvoke(isAdmin?: boolean) {
  let boot = makeBootstrap(isAdmin);
  const structured = makeStructuredSettings(Boolean(isAdmin));
  mockInvoke.mockReset();
  mockInvoke.mockImplementation(async (cmd: string, args?: Record<string, unknown>) => {
    if (cmd === "get_auth_status") {
      const role = isAdmin ? "admin" : "analyst";
      return makeUnlockedAuthStatus({
        os_identity: "analyst1",
        role_elevation: {
          base_role: role,
          effective_role: role,
          elevated_until_epoch_ms: null,
          can_write_admin_settings: Boolean(isAdmin),
        },
      });
    }
    if (cmd === "get_role_elevation_status") {
      const role = isAdmin ? "admin" : "analyst";
      return makeRoleElevationStatus({
        base_role: role,
        effective_role: role,
        can_write_admin_settings: Boolean(isAdmin),
      });
    }
    if (cmd === "get_ui_prefs") return { analyst_theme: "default" };
    if (cmd === "get_bootstrap_state") return boot;
    if (cmd === "get_structured_settings") return structured;
    if (cmd === "test_connector_health") return [{ id: "splunk", label: "Splunk", ok: true, status: "connected", detail: "https://splunk.example.com:8089" }];
    if (cmd === "list_available_tools") return FALLBACK_TOOL_CATALOG;
    if (cmd === "save_settings") {
      boot = { ...boot, preferences: { ...boot.preferences, ...((args?.preferences as object) ?? {}) } };
      return boot;
    }
    if (cmd === "save_structured_settings") return boot;
    if (cmd === "get_db_status") return { backend: "sqlite", connected: true, detail: "ok", migrations_applied: true };
    if (["get_chat_messages", "get_live_chat_states", "list_active_runs", "list_personas", "list_custom_providers", "list_knowledge_entries", "list_audit_logs", "list_admin_controlled_settings"].includes(cmd)) return [];
    return null;
  });
}

describe("Settings, RBAC & Analyst Tools Overhaul", () => {
  beforeEach(() => setupMockInvoke(true));

  describe("1. Non-Admin Analyst Mode", () => {
    it.each([false, undefined])("hides Admin tab, shows Threat (Alt+3) without Tools nav, and fails closed on admin sections (is_admin=%s)", async (roleFlag) => {
      setupMockInvoke(roleFlag);
      render(<App />);
      const sidebar = await screen.findByTestId("app-sidebar");
      expect(within(sidebar).queryByTitle(/Admin/i)).not.toBeInTheDocument();
      expect(within(sidebar).getByTitle("Threat (Alt+3)")).toBeInTheDocument();
      expect(within(sidebar).queryByTestId("nav-tab-tools")).not.toBeInTheDocument();

      fireEvent.keyDown(window, { key: ",", ctrlKey: true });
      await waitFor(() => expect(screen.getByTestId("settings-overlay-dialog")).toBeInTheDocument());
      await waitFor(() => expect(screen.getByTestId("settings-nav-profile")).toBeInTheDocument());
      expect(screen.getByTestId("settings-nav-keybindings")).toBeInTheDocument();
      expect(screen.getByTestId("settings-nav-app_status")).toBeInTheDocument();
      expect(screen.queryByTestId("settings-nav-integrations")).not.toBeInTheDocument();

      const boot = makeBootstrap(roleFlag);
      const structured = makeStructuredSettings(false);
      render(
        <SettingsSectionRouter
          data={structured}
          bootstrap={boot}
          isAdmin={false}
          selectedSection="ai_policy"
          selectedIntegrationId={null}
          searchQuery=""
          draft={{}}
          clearKeys={[]}
          showSecrets={false}
          showTechnicalKeys={false}
          saving={false}
          rehydrating={false}
          healthCards={[]}
          healthLoading={false}
          activeThemeId="default"
          preferences={boot.preferences}
          policy={boot.policy}
          branding={boot.branding}
          settings={boot.settings}
          personas={[]}
          providers={[]}
          onRequestNavigate={vi.fn()}
          onClearSearch={vi.fn()}
          onChangeDraft={vi.fn()}
          onClearKey={vi.fn()}
          onSaveStructured={vi.fn(async () => true)}
          onResetCategory={vi.fn()}
          onResetPersonalOverrides={vi.fn()}
          onAppliedBootstrap={vi.fn()}
          onSelectTheme={vi.fn()}
          onSaveDesktopPrefs={vi.fn()}
          onSettingsUpdated={vi.fn()}
          onSwitchOrCreateProfile={vi.fn()}
          onRehydrate={vi.fn()}
          onImportPath={vi.fn()}
          onOpenPamModal={vi.fn()}
          onTestHealth={vi.fn()}
          onStatus={vi.fn()}
        />,
      );
      expect(screen.getByTestId("settings-admin-denied")).toBeInTheDocument();
    });

    it("lands Settings on Profile, hides Administration sidebar, shows Managed by Org Admin in Connected Services, autosaves Notifications, and opens ToolsView", async () => {
      const user = userEvent.setup();
      setupMockInvoke(false);
      const boot = makeBootstrap(false);
      const onSaveDesktopPrefs = vi.fn(async (prefs) => {
        await mockInvoke("save_settings", { preferences: prefs });
      });

      render(
        <SettingsView
          bootstrap={boot}
          activeThemeId="default"
          preferences={boot.preferences}
          policy={boot.policy}
          branding={boot.branding}
          settings={boot.settings}
          isAdmin={false}
          uiZoom={1}
          textScale={1}
          onSelectTheme={vi.fn()}
          onChangeUiZoom={vi.fn()}
          onChangeTextScale={vi.fn()}
          onResetDisplayScale={vi.fn()}
          onSaveDesktopPrefs={onSaveDesktopPrefs}
          onSettingsUpdated={vi.fn()}
          onStatus={vi.fn()}
        />,
      );

      await waitFor(() => expect(screen.getByTestId("settings-nav-profile")).toHaveAttribute("aria-current", "page"));
      expect(screen.getByText("Account")).toBeInTheDocument();
      expect(screen.queryByText("Access & Governance")).not.toBeInTheDocument();
      expect(screen.queryByTestId("settings-nav-integrations")).not.toBeInTheDocument();

      await user.click(screen.getByTestId("settings-nav-connected_services"));
      const connected = screen.getByTestId("settings-connected-services");
      expect(within(connected).getByText("Splunk & Splunk ES")).toBeInTheDocument();
      expect(within(connected).getByText("Managed by Org Admin")).toBeInTheDocument();
      expect(within(connected).queryByText("SentinelOne EDR")).not.toBeInTheDocument();

      await user.click(screen.getByTestId("settings-nav-notifications"));
      const notifCard = screen.getByTestId("settings-notifications");
      const switches = within(notifCard).getAllByRole("switch");
      await user.click(switches[2]);
      await waitFor(() => expect(onSaveDesktopPrefs).toHaveBeenCalledTimes(1));
      expect(mockInvoke).toHaveBeenCalledWith("save_settings", expect.objectContaining({ preferences: expect.objectContaining({ show_thinking: false }) }));

      render(<ToolsView onStatus={vi.fn()} />);
      expect(screen.getByTestId("tools-view")).toBeInTheDocument();
      expect(screen.getByTestId("tools-tab-sigma")).toBeInTheDocument();
      await user.click(screen.getByTestId("tools-tab-osint"));
      expect(screen.getByTestId("tools-tab-osint")).toHaveAttribute("data-state", "active");
    });
  });

  describe("2. Admin Mode", () => {
    it("renders Personal + Administration sidebar, Integrations Hub tabs/pills without QA label, and drills into detail view", async () => {
      const user = userEvent.setup();
      const boot = makeBootstrap(true);
      render(
        <SettingsView
          bootstrap={boot}
          activeThemeId="default"
          preferences={boot.preferences}
          policy={boot.policy}
          branding={boot.branding}
          settings={boot.settings}
          isAdmin={true}
          uiZoom={1}
          textScale={1}
          initialSection="integrations"
          onSelectTheme={vi.fn()}
          onChangeUiZoom={vi.fn()}
          onChangeTextScale={vi.fn()}
          onResetDisplayScale={vi.fn()}
          onSaveDesktopPrefs={vi.fn()}
          onSettingsUpdated={vi.fn()}
          onStatus={vi.fn()}
        />,
      );

      const hub = await screen.findByTestId("integrations-hub");
      const sidebarNav = screen.getByRole("navigation");
      expect(within(sidebarNav).getByText("Account")).toBeInTheDocument();
      expect(within(sidebarNav).getByText("Access & Governance")).toBeInTheDocument();
      expect(screen.queryByText(/Open & Free-Testable Integrations/i)).not.toBeInTheDocument();

      for (const tab of [/^All\b/i, /^Enabled\b/i, /^Needs Attention\b/i, /^Disabled\b/i]) {
        expect(within(hub).getByRole("tab", { name: tab })).toBeInTheDocument();
      }
      for (const pill of ["SIEM", "EDR & XDR", "Email Security", "ITSM & Response", "Threat Intel", "Cloud & Identity", "OSINT Feeds"]) {
        expect(within(hub).getByRole("button", { name: pill })).toBeInTheDocument();
      }

      const splunkCard = within(hub).getByTestId("integration-card-splunk");
      await user.click(within(splunkCard).getByRole("button", { name: /Configure|Open/i }));
      const detail = await screen.findByTestId("integration-detail-splunk");
      expect(within(detail).getByRole("button", { name: /Integrations/i })).toBeInTheDocument();
    });

    it("toggles PamSecretManagerSection provider fields and supports VaultSecretMapTable round-trip + row/raw editing", async () => {
      const user = userEvent.setup();
      const parsed = parseVaultSecretMap("splunk_token=pam://secret/soc/splunk\ns1_token=pam://secret/soc/s1");
      expect(parsed).toHaveLength(2);
      expect(serializeVaultSecretMap(parsed)).toBe("splunk_token=pam://secret/soc/splunk, s1_token=pam://secret/soc/s1");

      const allSettings = makeStructuredSettings(true).settings;
      function PamHarness() {
        const [draft, setDraft] = useState<Record<string, string>>({
          secret_provider: "none",
          vault_secret_map: "splunk_token=pam://secret/soc/splunk",
        });
        return (
          <PamSecretManagerSection
            allSettings={allSettings}
            draft={draft}
            clearKeys={[]}
            showSecrets={false}
            onChangeDraft={(k, v) => setDraft((p) => ({ ...p, [k]: v }))}
            onClearKey={vi.fn()}
            onOpenPamModal={vi.fn()}
          />
        );
      }

      render(<PamHarness />);
      expect(screen.queryByLabelText(/Vault URL/i)).not.toBeInTheDocument();
      expect(screen.queryByLabelText(/Akeyless Gateway URL/i)).not.toBeInTheDocument();

      await user.click(screen.getByRole("combobox", { name: /Active Secret Provider/i }));
      await user.click(await screen.findByRole("option", { name: "HashiCorp Vault" }));
      expect(screen.getByLabelText(/Vault URL/i)).toBeInTheDocument();
      expect(screen.queryByLabelText(/Akeyless Gateway URL/i)).not.toBeInTheDocument();

      await user.click(screen.getByRole("combobox", { name: /Active Secret Provider/i }));
      await user.click(await screen.findByRole("option", { name: "Akeyless Gateway" }));
      expect(screen.getByLabelText(/Akeyless Gateway URL/i)).toBeInTheDocument();
      expect(screen.queryByLabelText(/Vault URL/i)).not.toBeInTheDocument();

      await user.click(screen.getByRole("button", { name: /Add Mapping/i }));
      const keyInput2 = screen.getByRole("combobox", { name: "Mapping 2 setting key" });
      const pathInput2 = screen.getByLabelText("Mapping 2 secret path");
      await user.click(keyInput2);
      await user.type(await screen.findByPlaceholderText("Search secret setting keys..."), "vault_token");
      await user.click(await screen.findByRole("option", { name: /vault_token/i }));
      await user.clear(pathInput2);
      await user.type(pathInput2, "pam://secret/soc/vault");
      expect(keyInput2).toHaveTextContent(/vault_token/i);

      await user.click(screen.getByRole("button", { name: /Remove mapping vault_token/i }));
      expect(screen.queryByLabelText("Mapping 2 setting key")).not.toBeInTheDocument();

      await user.click(screen.getByRole("button", { name: /Raw Text/i }));
      expect(screen.getByLabelText("Vault secret mapping raw value")).toBeInTheDocument();
    });

    it("renders per-connector verify_ssl with live global TLS status and Network TLS Settings link", async () => {
      const user = userEvent.setup();
      const onNavigateNetworkPki = vi.fn();
      const boot = makeBootstrap(true);
      const { rerender } = render(
        <SettingsCategoryPanel
          data={makeStructuredSettings(true)}
          selectedCat="splunk"
          searchQuery=""
          draft={{ verify_ssl: "true", allow_insecure_certs: "false" }}
          clearKeys={[]}
          showSecrets={false}
          showTechnicalKeys={false}
          saving={false}
          allowLocked={true}
          healthCards={[]}
          healthLoading={false}
          onTestHealth={vi.fn()}
          activeThemeId="default"
          preferences={boot.preferences}
          policy={boot.policy}
          branding={boot.branding}
          settings={boot.settings}
          onChangeDraft={vi.fn()}
          onClearKey={vi.fn()}
          onSaveStructured={vi.fn()}
          onResetCategory={vi.fn()}
          onAppliedBootstrap={vi.fn()}
          onSelectTheme={vi.fn()}
          onSaveDesktopPrefs={vi.fn()}
          onSettingsUpdated={vi.fn()}
          onNavigateNetworkPki={onNavigateNetworkPki}
          onStatus={vi.fn()}
        />,
      );

      const tlsRow = screen.getByTestId("tls-status-verify_ssl");
      expect(within(tlsRow).getByText("Global: TLS Verified")).toBeInTheDocument();
      expect(within(tlsRow).queryByRole("combobox")).not.toBeInTheDocument();
      await user.click(within(tlsRow).getByRole("button", { name: /Network TLS Settings/i }));
      expect(onNavigateNetworkPki).toHaveBeenCalledTimes(1);

      rerender(
        <SettingsCategoryPanel
          data={makeStructuredSettings(true)}
          selectedCat="splunk"
          searchQuery=""
          draft={{ verify_ssl: "true", allow_insecure_certs: "true" }}
          clearKeys={[]}
          showSecrets={false}
          showTechnicalKeys={false}
          saving={false}
          allowLocked={true}
          healthCards={[]}
          healthLoading={false}
          onTestHealth={vi.fn()}
          activeThemeId="default"
          preferences={boot.preferences}
          policy={boot.policy}
          branding={boot.branding}
          settings={boot.settings}
          onChangeDraft={vi.fn()}
          onClearKey={vi.fn()}
          onSaveStructured={vi.fn()}
          onResetCategory={vi.fn()}
          onAppliedBootstrap={vi.fn()}
          onSelectTheme={vi.fn()}
          onSaveDesktopPrefs={vi.fn()}
          onSettingsUpdated={vi.fn()}
          onNavigateNetworkPki={onNavigateNetworkPki}
          onStatus={vi.fn()}
        />,
      );

      const updatedTlsRow = screen.getByTestId("tls-status-verify_ssl");
      expect(within(updatedTlsRow).getByText("Global: Insecure Allowed")).toBeInTheDocument();
    });

    it("renders AiSettingsSection rf_llm_verify_ssl as read-only global TLS status without an editable select", async () => {
      const user = userEvent.setup();
      const onNavigateNetworkPki = vi.fn();
      const aiItems: SanitizedSettingItem[] = [
        {
          key: "rf_llm_verify_ssl",
          category: "ai",
          label: "AI / LLM Verify SSL",
          secret: false,
          value_type: "bool",
          value: "true",
          configured: true,
          source: "default",
          description: "Verify TLS certificates for outbound AI requests",
          choices: ["", "true"],
          scope: "admin",
        },
      ];
      const allSettings: SanitizedSettingItem[] = [
        ...aiItems,
        {
          key: "allow_insecure_certs",
          category: "network",
          label: "Allow Insecure TLS Certificates",
          secret: false,
          value_type: "bool",
          value: "false",
          configured: true,
          source: "default",
          description: "Global TLS bypass",
          choices: ["false", "true"],
          scope: "admin",
        },
      ];

      const { rerender } = render(
        <AiSettingsSection
          items={aiItems}
          allSettings={allSettings}
          draft={{ rf_llm_verify_ssl: "true", allow_insecure_certs: "false" }}
          showSecrets={false}
          allowLocked={true}
          onChange={vi.fn()}
          onClearKey={vi.fn()}
          onNavigateNetworkPki={onNavigateNetworkPki}
          onStatus={vi.fn()}
        />,
      );

      const tlsRow = screen.getByTestId("tls-status-rf_llm_verify_ssl");
      expect(within(tlsRow).getByText("Global: TLS Verified")).toBeInTheDocument();
      expect(within(tlsRow).queryByRole("combobox")).not.toBeInTheDocument();
      await user.click(within(tlsRow).getByRole("button", { name: /Network TLS Settings/i }));
      expect(onNavigateNetworkPki).toHaveBeenCalledTimes(1);

      rerender(
        <AiSettingsSection
          items={aiItems}
          allSettings={allSettings}
          draft={{ rf_llm_verify_ssl: "true", allow_insecure_certs: "true" }}
          showSecrets={false}
          allowLocked={true}
          onChange={vi.fn()}
          onClearKey={vi.fn()}
          onNavigateNetworkPki={onNavigateNetworkPki}
          onStatus={vi.fn()}
        />,
      );

      expect(
        within(screen.getByTestId("tls-status-rf_llm_verify_ssl")).getByText(
          "Global: Insecure Allowed",
        ),
      ).toBeInTheDocument();
    });

    it("shows StickySaveBar on edit, opens UnsavedChangesDialog on navigation, and gates DangerZoneCard Reset Local Overrides", async () => {
      const user = userEvent.setup();
      const boot = makeBootstrap(true);
      render(
        <SettingsView
          bootstrap={boot}
          activeThemeId="default"
          preferences={boot.preferences}
          policy={boot.policy}
          branding={boot.branding}
          settings={boot.settings}
          isAdmin={true}
          uiZoom={1}
          textScale={1}
          initialSection="integrations"
          initialIntegrationId="splunk"
          onSelectTheme={vi.fn()}
          onChangeUiZoom={vi.fn()}
          onChangeTextScale={vi.fn()}
          onResetDisplayScale={vi.fn()}
          onSaveDesktopPrefs={vi.fn()}
          onSettingsUpdated={vi.fn()}
          onStatus={vi.fn()}
        />,
      );

      const detail = await screen.findByTestId("integration-detail-splunk");
      const urlInput = within(detail).getByDisplayValue("https://splunk.example.com:8089");
      await user.clear(urlInput);
      await user.type(urlInput, "https://splunk-new.example.org:8089");

      const saveBar = screen.getByTestId("sticky-save-bar");
      expect(within(saveBar).getByRole("button", { name: /Discard/i })).toBeInTheDocument();
      expect(within(saveBar).getByRole("button", { name: /Save Changes/i })).toBeInTheDocument();

      await user.click(screen.getByTestId("settings-nav-appearance"));
      expect(await screen.findByText("Unsaved Settings Changes")).toBeInTheDocument();
      await user.click(screen.getByRole("button", { name: /Discard Changes/i }));
      await waitFor(() => expect(screen.getByTestId("settings-nav-appearance")).toHaveAttribute("aria-current", "page"));

      await user.click(screen.getByTestId("settings-nav-profiles"));
      await user.click(screen.getByRole("button", { name: /Reset Local Overrides/i }));
      expect(mockInvoke).not.toHaveBeenCalledWith("save_structured_settings", expect.anything());
      const dialog = await screen.findByRole("dialog");
      expect(within(dialog).getByText(/Reset unlocked local overrides\?/i)).toBeInTheDocument();
      await user.click(within(dialog).getByRole("button", { name: /Reset Local Overrides/i }));
      await waitFor(() => expect(mockInvoke).toHaveBeenCalledWith("save_structured_settings", expect.anything()));
    });

    it("keeps AiPolicyPanel tool groups collapsed by default, expands on Expand All / search, bounds numeric inputs, and confirms Kill Switch", async () => {
      const user = userEvent.setup();
      render(<AiPolicyPanel bootstrap={makeBootstrap(true)} onBootstrapUpdated={vi.fn()} onStatus={vi.fn()} />);

      const groupButtons = await screen.findAllByRole("button", { expanded: false });
      expect(groupButtons.length).toBeGreaterThan(5);
      for (const spin of screen.getAllByRole("spinbutton")) {
        expect(spin.className).toContain("max-w-[140px]");
      }

      await user.click(screen.getByRole("button", { name: "Expand All" }));
      expect(screen.getAllByRole("button", { expanded: true }).length).toBeGreaterThan(5);
      await user.click(screen.getByRole("button", { name: "Collapse All" }));
      expect(screen.queryAllByRole("button", { expanded: true })).toHaveLength(0);

      await user.type(screen.getByLabelText("Filter allowlisted tools"), "splunk");
      expect(screen.getAllByRole("button", { expanded: true }).length).toBeGreaterThan(0);

      await user.click(screen.getByRole("switch", { name: "AI Kill Switch Engaged" }));
      expect(await screen.findByText("Engage Global AI Kill Switch?")).toBeInTheDocument();
    });
  });

  describe("3. Command Palette Deep Links", () => {
    it("hides Admin commands and Integration deep links when isAdmin is false", () => {
      const nonAdminItems = buildCommandPaletteGroups({ isAdmin: false }).flatMap((g) => g.items);
      expect(nonAdminItems.some((i) => i.hint === "Admin" || i.id.startsWith("admin-") || i.id.startsWith("integration-"))).toBe(false);
      expect(nonAdminItems.some((i) => i.id === "tools-sigma")).toBe(true);
      expect(nonAdminItems.some((i) => i.id === "tools-osint")).toBe(true);
      expect(nonAdminItems.some((i) => /cases & tickets/i.test(i.label))).toBe(false);
      expect(nonAdminItems.some((i) => i.hint === "Tools")).toBe(false);
    });

    it.each([
      ["splunk", /Splunk & Splunk ES/i, { view: "settings", settingsSection: "integrations", integrationId: "splunk" }],
      ["sigma", /Sigma Studio/i, { view: "knowledge", toolsTab: "sigma" }],
      ["osint", /Threat & OSINT Lookup/i, { view: "threat" }],
      ["vault", /Secret Manager \(PAM \/ Vault\)/i, { view: "settings", settingsSection: "secret_manager" }],
      ["pam", /Secret Manager \(PAM \/ Vault\)/i, { view: "settings", settingsSection: "secret_manager" }],
      ["keybindings", /Settings: Keybindings/i, { view: "settings", settingsSection: "keybindings" }],
      ["app status", /Settings: App Status/i, { view: "settings", settingsSection: "app_status" }],
    ] as const)("fuzzy searches %s and navigates to exact target", async (query, itemPattern, expectedTarget) => {
      const user = userEvent.setup();
      const onNavigate = vi.fn();
      render(
        <CommandPaletteModal
          open={true}
          isAdmin={true}
          onClose={vi.fn()}
          onSelectView={vi.fn()}
          onNavigate={onNavigate}
          onSelectTheme={vi.fn()}
          onToggleKillSwitch={vi.fn()}
          onSyncQueue={vi.fn()}
        />,
      );

      const input = screen.getByPlaceholderText(/Jump to views, Sigma Studio/i);
      await user.type(input, query);
      await user.click(await screen.findByText(itemPattern));
      expect(onNavigate).toHaveBeenCalledWith(expectedTarget);
    });

    it("fuzzy searches theme and triggers onSelectTheme", async () => {
      const user = userEvent.setup();
      const onSelectTheme = vi.fn();
      render(
        <CommandPaletteModal
          open={true}
          isAdmin={true}
          onClose={vi.fn()}
          onSelectView={vi.fn()}
          onNavigate={vi.fn()}
          onSelectTheme={onSelectTheme}
          onToggleKillSwitch={vi.fn()}
          onSyncQueue={vi.fn()}
        />,
      );

      await user.type(screen.getByPlaceholderText(/Jump to views, Sigma Studio/i), "theme");
      const themeItem = (await screen.findAllByText(/Theme:/i))[0];
      await user.click(themeItem);
      expect(onSelectTheme).toHaveBeenCalledTimes(1);
    });
  });
});
