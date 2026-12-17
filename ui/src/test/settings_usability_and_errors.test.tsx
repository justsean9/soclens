import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import App from "../App";
import { makeRoleElevationStatus, makeUnlockedAuthStatus } from "./helpers/authTestFixtures";
import { FALLBACK_TOOL_CATALOG } from "../lib/toolCatalog";
import type { BootstrapState, SanitizedSettingItem, StructuredSettingsPayload } from "../types";
import { SettingsView } from "../views/SettingsView";

const mockInvoke = vi.fn();
vi.mock("@tauri-apps/api/core", () => ({
  invoke: (cmd: string, args?: unknown) => mockInvoke(cmd, args),
}));
vi.mock("@tauri-apps/api/event", () => ({
  listen: vi.fn(async () => () => {}),
}));

function makeBootstrap(isAdmin = true): BootstrapState {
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
      custom_fields: { splunk_enabled: "true" },
    },
    active_runs: [],
    enabled_integrations: ["splunk"],
    is_admin: isAdmin,
  };
}

function makeStructured(isAdmin = true): StructuredSettingsPayload {
  const settings: SanitizedSettingItem[] = [
    {
      key: "splunk_host",
      category: "splunk",
      label: "Splunk Management Host",
      secret: false,
      value_type: "url",
      value: "splunk.example.com:8089",
      configured: true,
      source: "local",
      description: "Splunk REST API",
      choices: [],
      scope: "admin",
    },
    {
      key: "splunk_es_user",
      category: "splunk",
      label: "Splunk ES User Profile (Default Owner)",
      secret: false,
      value_type: "str",
      value: "",
      configured: false,
      source: "unset",
      description: "Splunk ES default owner",
      choices: [],
      scope: "personal",
    },
    {
      key: "splunk_enabled",
      category: "splunk",
      label: "Enable Splunk",
      secret: false,
      value_type: "bool",
      value: "true",
      configured: true,
      source: "local",
      description: "Enable Splunk",
      choices: ["true", "false"],
      scope: "admin",
      privileged: true,
    },
    {
      key: "rf_llm_provider",
      category: "ai",
      label: "Default AI Provider",
      secret: false,
      value_type: "choice",
      value: "openai",
      configured: true,
      source: "local",
      description: "LLM provider",
      choices: ["", "openai", "anthropic"],
      scope: "admin",
    },
    {
      key: "rf_llm_model",
      category: "ai",
      label: "Default AI / LLM Model",
      secret: false,
      value_type: "str",
      value: "gpt-4.1",
      configured: true,
      source: "local",
      description: "LLM model",
      choices: [],
      scope: "admin",
    },
    {
      key: "db_backend",
      category: "database",
      label: "Database Backend",
      secret: false,
      value_type: "choice",
      value: "sqlite",
      configured: true,
      source: "local",
      description: "DB dialect",
      choices: ["sqlite", "postgres"],
      scope: "admin",
    },
    {
      key: "db_dsn",
      category: "database",
      label: "PostgreSQL DSN",
      secret: true,
      value_type: "secret",
      value: "",
      configured: false,
      source: "unset",
      description: "PostgreSQL URI",
      choices: [],
      scope: "admin",
    },
  ];
  return {
    categories: [
      { id: "splunk", label: "Splunk & Splunk ES" },
      { id: "ai", label: "AI & LLM" },
      { id: "database", label: "Database" },
    ],
    settings,
    active_profile: "default",
    target_profile: "default",
    profiles: ["default"],
    settings_path: "/tmp/soclens-test.json",
    encryption_summary: "Argon2id + AES-256-GCM-SIV",
    db_backend: "sqlite",
    enabled_integrations: ["splunk"],
    is_admin: isAdmin,
  };
}

describe("Unified Settings Usability, Single Save Bar & Inline Error UX", () => {
  beforeEach(() => {
    window.history.replaceState({}, "", "/");
    mockInvoke.mockReset();
    mockInvoke.mockImplementation(async (cmd: string, args?: Record<string, unknown>) => {
      if (cmd === "get_auth_status") return makeUnlockedAuthStatus();
      if (cmd === "get_role_elevation_status") return makeRoleElevationStatus();
      if (cmd === "get_ui_prefs") return { analyst_theme: "default" };
      if (cmd === "get_bootstrap_state") return makeBootstrap(true);
      if (cmd === "get_structured_settings") return makeStructured(true);
      if (cmd === "test_connector_health") return [];
      if (cmd === "list_available_tools") return FALLBACK_TOOL_CATALOG;
      if (cmd === "list_splunk_es_users") {
        return [{ username: "daniel.brooks", realname: "Daniel Brooks", email: "", roles: [] }];
      }
      if (cmd === "list_integration_users") {
        const integrationId = String(args?.integrationId ?? "splunk");
        return {
          integration_id: integrationId,
          users:
            integrationId === "splunk"
              ? [{ value: "daniel.brooks", label: "Daniel Brooks (daniel.brooks)", username: "daniel.brooks", display_name: "Daniel Brooks" }]
              : [],
          hydrated: true,
          source: "live",
          error: null,
        };
      }
      if (cmd === "list_ai_models") {
        return {
          default_provider: "openai",
          default_model: "gpt-4.1",
          provider_defaults: { openai: "gpt-4.1" },
          providers: [{ provider: "openai", ok: true, models: ["gpt-4.1"], error: null }],
        };
      }
      if (
        [
          "get_chat_messages",
          "get_live_chat_states",
          "list_active_runs",
          "list_personas",
          "list_custom_providers",
          "list_knowledge",
          "list_admin_controlled_settings",
        ].includes(cmd)
      ) {
        return [];
      }
      if (cmd === "save_settings" || cmd === "save_structured_settings") return makeBootstrap(true);
      return null;
    });
  });

  it("falls back to free-chat when ?view=admin query parameter is unknown", async () => {
    window.history.replaceState({}, "", "/?view=admin");
    render(<App />);
    expect(await screen.findByTestId("nav-tab-free-chat")).toHaveAttribute(
      "aria-current",
      "page",
    );
    expect(screen.queryByTestId("settings-nav-ai_policy")).not.toBeInTheDocument();
  });

  it("never renders double save bars on Profile, Database, or AI Provider & Policy", async () => {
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
        onSelectTheme={vi.fn()}
        onSaveDesktopPrefs={vi.fn(async () => true)}
        onSettingsUpdated={vi.fn()}
        onBootstrapUpdated={vi.fn()}
        onStatus={vi.fn()}
      />,
    );

    // 1. Profile: changing Splunk ES Owner shows Save Profile only (no StickySaveBar)
    const ownerSelect = await screen.findByRole("combobox", {
      name: "Splunk ES User Profile (Default Owner)",
    });
    await waitFor(() => expect(ownerSelect).toBeEnabled());
    await user.click(ownerSelect);
    await user.click(await screen.findByRole("option", { name: /Daniel Brooks/i }));
    expect(screen.queryByTestId("sticky-save-bar")).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Save Profile/i })).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /Discard/i }));

    // 2. Database: switching to postgres shows Save & Apply only (no StickySaveBar)
    await user.click(screen.getByTestId("settings-nav-database"));
    await user.click(screen.getByRole("combobox"));
    await user.click(await screen.findByRole("option", { name: /postgres/i }));
    expect(screen.queryByTestId("sticky-save-bar")).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Save & Apply/i })).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /Discard/i }));

    // 3. AI Provider & Policy: editing tool shows ONLY ONE StickySaveBar
    await user.click(screen.getByTestId("settings-nav-ai_policy"));
    await user.click(await screen.findByRole("button", { name: "Expand All" }));
    await user.click(screen.getByRole("switch", { name: "Allow tool splunk_search" }));
    expect(screen.getAllByTestId("sticky-save-bar")).toHaveLength(1);
    await user.click(screen.getByRole("button", { name: /Discard/i }));
  });

  it("shows clear inline validation and backend error alerts across Profile, Vault, Notifications, Database, Branding, and Personas", async () => {
    const user = userEvent.setup();
    const boot = makeBootstrap(true);
    const failPrefs = vi.fn(async () => false);
    render(
      <SettingsView
        bootstrap={boot}
        activeThemeId="default"
        preferences={boot.preferences}
        policy={boot.policy}
        branding={boot.branding}
        settings={boot.settings}
        isAdmin={true}
        personas={[{ id: "p1", name: "Hunter", handle: "hunter", role_title: "Analyst", system_prompt: "", avatar_badge: "H" }]}
        onSelectTheme={vi.fn()}
        onSaveDesktopPrefs={failPrefs}
        onSettingsUpdated={vi.fn()}
        onBootstrapUpdated={vi.fn()}
        onRefreshPersonas={vi.fn()}
        onStatus={vi.fn()}
      />,
    );

    // 1. Profile failed desktop preference save shows alert
    const tzCombobox = await screen.findByRole("combobox", { name: /Timezone/i });
    await user.click(tzCombobox);
    await user.click(await screen.findByRole("option", { name: /Europe\/London/i }));
    await user.click(screen.getByRole("button", { name: /Save Profile/i }));
    expect(await screen.findByRole("alert")).toHaveTextContent(/Failed to save desktop profile preferences/i);
    await user.click(screen.getByRole("button", { name: /Discard/i }));

    // 2. Personal Vault short passphrase
    await user.click(screen.getByTestId("settings-nav-personal_vault"));
    await user.type(screen.getByPlaceholderText(/Min 12 characters/i), "short");
    await user.click(screen.getByRole("button", { name: /Encrypt & Save Vault/i }));
    expect(await screen.findByRole("alert")).toHaveTextContent(/at least 12 characters/i);

    // 3. Notifications failed save shows alert (not "Saved")
    await user.click(screen.getByTestId("settings-nav-notifications"));
    const switches = within(screen.getByTestId("settings-notifications")).getAllByRole("switch");
    await user.click(switches[0]);
    expect(await screen.findByRole("alert")).toHaveTextContent(/Failed to save/i);

    // 4. Database missing postgres DSN
    await user.click(screen.getByTestId("settings-nav-database"));
    await user.click(screen.getByRole("combobox"));
    await user.click(await screen.findByRole("option", { name: /postgres/i }));
    await user.click(screen.getByRole("button", { name: /Save & Apply/i }));
    expect(await screen.findByRole("alert")).toHaveTextContent(/PostgreSQL connection details are required/i);
    await user.click(screen.getByRole("button", { name: /Discard/i }));

    // 5. Branding invalid hex color
    await user.click(screen.getByTestId("settings-nav-branding"));
    const hexInput = screen.getByPlaceholderText("#38bdf8");
    await user.clear(hexInput);
    await user.type(hexInput, "not-a-hex");
    await user.click(screen.getByRole("button", { name: /Save Branding/i }));
    expect(await screen.findByRole("alert")).toHaveTextContent(/valid hex color/i);
    await user.click(screen.getByRole("button", { name: /Discard/i }));

    // 6. Personas blank display name
    await user.click(screen.getByTestId("settings-nav-personas"));
    const nameInput = screen.getByPlaceholderText("e.g. Threat Hunter");
    await user.clear(nameInput);
    await user.click(screen.getByRole("button", { name: /Save Persona/i }));
    expect(await screen.findByRole("alert")).toHaveTextContent(/Display Name is required/i);
  });

  it("shows matching Sections, Integrations, and Fields in Global Settings Search and gates admin results", async () => {
    const user = userEvent.setup();
    const bootAdmin = makeBootstrap(true);
    const { rerender } = render(
      <SettingsView
        bootstrap={bootAdmin}
        activeThemeId="default"
        preferences={bootAdmin.preferences}
        policy={bootAdmin.policy}
        branding={bootAdmin.branding}
        settings={bootAdmin.settings}
        isAdmin={true}
        onSelectTheme={vi.fn()}
        onSaveDesktopPrefs={vi.fn()}
        onSettingsUpdated={vi.fn()}
        onStatus={vi.fn()}
      />,
    );

    const search = await screen.findByLabelText("Search settings");
    await user.type(search, "branding");
    const results = await screen.findByTestId("settings-search-results");
    expect(within(results).getByText("Interface Branding")).toBeInTheDocument();

    // Clear search with X button and search for an integration
    await user.click(screen.getByLabelText("Clear settings search"));
    await user.type(search, "splunk");
    expect(within(await screen.findByTestId("settings-search-results")).getByText("Splunk & Splunk ES")).toBeInTheDocument();

    // Non-admin must NOT see admin sections or admin integrations in search
    const bootAnalyst = makeBootstrap(false);
    rerender(
      <SettingsView
        bootstrap={bootAnalyst}
        activeThemeId="default"
        preferences={bootAnalyst.preferences}
        policy={bootAnalyst.policy}
        branding={bootAnalyst.branding}
        settings={bootAnalyst.settings}
        isAdmin={false}
        onSelectTheme={vi.fn()}
        onSaveDesktopPrefs={vi.fn()}
        onSettingsUpdated={vi.fn()}
        onStatus={vi.fn()}
      />,
    );
    await user.clear(search);
    await user.type(search, "branding");
    await waitFor(() => {
      expect(screen.queryByText("Interface Branding")).not.toBeInTheDocument();
    });
  });

  it("shows StickySaveBar Retry Save on backend failure and triggers UnsavedChangesDialog on dirty Branding", async () => {
    const user = userEvent.setup();
    mockInvoke.mockImplementation(async (cmd: string) => {
      if (cmd === "get_structured_settings") return makeStructured(true);
      if (cmd === "test_connector_health") return [];
      if (cmd === "save_structured_settings") throw new Error("Simulated vault write error");
      return makeBootstrap(true);
    });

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
        onSelectTheme={vi.fn()}
        onSaveDesktopPrefs={vi.fn()}
        onSettingsUpdated={vi.fn()}
        onBootstrapUpdated={vi.fn()}
        onStatus={vi.fn()}
      />,
    );

    // Dirty Branding -> switch section -> UnsavedChangesDialog appears
    await user.click(await screen.findByTestId("settings-nav-branding"));
    const titleInput = screen.getByDisplayValue("SOCLens");
    await user.type(titleInput, " Pro");
    await user.click(screen.getByTestId("settings-nav-integrations"));
    expect(await screen.findByText("Unsaved Settings Changes")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /Discard Changes/i }));

    // Open Splunk -> edit -> Save Changes fails -> StickySaveBar shows Retry Save
    await user.click(within(await screen.findByTestId("integration-card-splunk")).getByRole("button", { name: /Configure/i }));
    const hostInput = await screen.findByDisplayValue("splunk.example.com:8089");
    await user.type(hostInput, "/api");
    await user.click(screen.getByRole("button", { name: /Save Changes/i }));

    const errBar = await screen.findByTestId("sticky-save-bar");
    expect(errBar).toHaveAttribute("role", "alert");
    expect(errBar).toHaveTextContent(/Simulated vault write error/i);
    expect(within(errBar).getByRole("button", { name: /Retry Save/i })).toBeInTheDocument();
  });

  it("isolates local vs cloud AI URLs, probes unsaved drafts into Default Model & Task Routing, shows WILL CLEAR & error alerts, and updates Search/Connected Services/Diagnostics", async () => {
    const user = userEvent.setup();
    const baseStruct = makeStructured(true);
    const aiExtras: SanitizedSettingItem[] = [
      {
        key: "rf_llm_base_url",
        category: "ai",
        label: "Shared LLM Base URL (Fallback)",
        secret: false,
        value_type: "url",
        value: "",
        configured: false,
        source: "unset",
        description: "Fallback URL",
        choices: [],
        scope: "admin",
      },
      {
        key: "ollama_base_url",
        category: "ai",
        label: "Local LLM Base URL",
        secret: false,
        value_type: "url",
        value: "http://127.0.0.1:11434",
        configured: true,
        source: "local",
        description: "Local or LAN endpoint",
        choices: [],
        scope: "admin",
      },
      {
        key: "ollama_api_key",
        category: "ai",
        label: "Local LLM API Key (Optional)",
        secret: true,
        value_type: "secret",
        value: "",
        configured: false,
        source: "unset",
        description: "Optional local token",
        choices: [],
        scope: "admin",
      },
      {
        key: "openai_base_url",
        category: "ai",
        label: "OpenAI Gateway Base URL (Optional)",
        secret: false,
        value_type: "url",
        value: "",
        configured: false,
        source: "unset",
        description: "Optional HTTPS gateway",
        choices: [],
        scope: "admin",
      },
      {
        key: "openai_api_key",
        category: "ai",
        label: "OpenAI API Key",
        secret: true,
        value_type: "secret",
        value: "********",
        configured: true,
        source: "local_vault",
        description: "OpenAI API key",
        choices: [],
        scope: "admin",
      },
      {
        key: "secret_provider",
        category: "secret_manager",
        label: "Active Secret Provider",
        secret: false,
        value_type: "choice",
        value: "hashicorp_vault",
        configured: true,
        source: "local",
        description: "Enterprise PAM backend",
        choices: ["none", "hashicorp_vault"],
        scope: "admin",
      },
      {
        key: "vault_secret_map",
        category: "secret_manager",
        label: "Vault Secret Map",
        secret: false,
        value_type: "str",
        value: "",
        configured: false,
        source: "unset",
        description: "Key-to-PAM path mappings",
        choices: [],
        scope: "admin",
      },
    ];
    const richStructured: StructuredSettingsPayload = {
      ...baseStruct,
      settings: [
        ...baseStruct.settings.map((s) =>
          s.key === "rf_llm_provider"
            ? { ...s, value: "ollama", choices: ["", "ollama", "openai", "anthropic"], scope: "workspace" as const }
            : s,
        ),
        ...aiExtras,
      ],
    };

    mockInvoke.mockImplementation(async (cmd: string, args?: Record<string, unknown>) => {
      if (cmd === "get_structured_settings") return richStructured;
      if (cmd === "test_connector_health") return [];
      if (cmd === "list_known_analysts") return ["alice"];
      if (cmd === "list_admin_controlled_settings") return [];
      if (cmd === "list_alert_providers") return [];
      if (cmd === "list_provider_field_mappings") return [];
      if (cmd === "list_ai_models") {
        return {
          default_provider: "ollama",
          default_model: "",
          provider_defaults: { ollama: "" },
          providers: [
            { provider: "ollama", configured: true, ok: true, models: ["llama3.1:8b"], detected_dialect: "ollama", base_url: "http://127.0.0.1:11434", error: null },
            { provider: "openai", configured: true, ok: false, models: [], base_url: "https://api.openai.com/v1", error: "HTTP 401 Unauthorized" },
            { provider: "anthropic", configured: false, ok: false, models: [], base_url: "https://api.anthropic.com/v1", error: null },
          ],
        };
      }
      if (cmd === "test_onboarding_ai_connection") {
        const p = (args?.payload ?? {}) as Record<string, unknown>;
        if (p.provider === "ollama" && String(p.baseUrl ?? "").includes("1234")) {
          return {
            ok: true,
            latency_ms: 12,
            detail: "Connected via openai_compat (2 model(s) discovered)",
            error: null,
            models: ["qwen2.5-coder-32b", "nomic-embed-text"],
          };
        }
        return { ok: false, latency_ms: 5, detail: "Connection refused", error: "Connection refused", models: null };
      }
      return makeBootstrap(true);
    });

    const boot = makeBootstrap(true);
    boot.active_workspace.backend = "postgres";
    boot.settings.llm_provider = "ollama";
    render(
      <SettingsView
        bootstrap={boot}
        activeThemeId="default"
        preferences={boot.preferences}
        policy={boot.policy}
        branding={boot.branding}
        settings={boot.settings}
        isAdmin={true}
        onSelectTheme={vi.fn()}
        onSaveDesktopPrefs={vi.fn(async () => true)}
        onSettingsUpdated={vi.fn()}
        onBootstrapUpdated={vi.fn()}
        onStatus={vi.fn()}
      />,
    );

    // 1. AI Models & Policy: Local LLM accordion shows isolated ollama_base_url + ollama_api_key and WILL CLEAR on Clear
    await user.click(await screen.findByTestId("settings-nav-ai_policy"));
    const localUrlInput = await screen.findByLabelText(/Local LLM Base URL/i);
    expect(localUrlInput).toHaveValue("http://127.0.0.1:11434");
    await user.click(screen.getAllByRole("button", { name: /^Clear$/i })[0]);
    expect(await screen.findByText("WILL CLEAR")).toBeInTheDocument();

    // 2. Typing an unsaved LM Studio URL and clicking inline Test & Hydrate probes draft & hydrates dialect badge
    await user.clear(localUrlInput);
    await user.type(localUrlInput, "http://127.0.0.1:1234/v1");
    await user.click(screen.getByRole("button", { name: /Test & Hydrate/i }));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith(
        "test_onboarding_ai_connection",
        expect.objectContaining({
          payload: expect.objectContaining({
            provider: "ollama",
            baseUrl: "http://127.0.0.1:1234/v1",
          }),
        }),
      );
    });
    expect(await screen.findByText(/DETECTED: OPENAI-COMPAT/i)).toBeInTheDocument();

    // Discard unsaved edits before navigating
    await user.click(screen.getByRole("button", { name: /Discard/i }));

    // 3. Selecting unconfigured Anthropic and clicking Refresh Models shows explicit role="alert" probe error
    await user.click(screen.getByRole("combobox", { name: "Default AI Provider" }));
    await user.click(await screen.findByRole("option", { name: /Anthropic Claude/i }));
    await user.click(screen.getByRole("button", { name: /Refresh Models/i }));
    const alerts = await screen.findAllByRole("alert");
    expect(alerts.some((el) => /Model probe failed \(anthropic\)/i.test(el.textContent ?? ""))).toBe(true);
    await user.click(screen.getByRole("button", { name: /Discard/i }));

    // 4. Settings Search: searching "lm studio" matches AI Models & Policy; searching "base url" hides unconfigured rf_llm_base_url
    const searchInput = screen.getByLabelText("Search settings");
    await user.type(searchInput, "lm studio");
    expect(await screen.findByText(/Matching Sections/i)).toBeInTheDocument();
    expect(screen.getAllByText("AI Models & Policy").length).toBeGreaterThanOrEqual(2);
    await user.clear(searchInput);
    await user.type(searchInput, "base url");
    expect(await screen.findByText(/Local LLM Base URL/i)).toBeInTheDocument();
    expect(screen.queryByText(/Shared LLM Base URL/i)).not.toBeInTheDocument();
    await user.click(screen.getByLabelText("Clear settings search"));

    // 5. Connected Services: unlocked workspace rf_llm_provider renders a friendly Select rather than raw "ollama" Input
    await user.click(screen.getByTestId("settings-nav-connected_services"));
    expect(
      await screen.findByRole("combobox", { name: /Default AI Provider/i }),
    ).toBeInTheDocument();

    // 6. Diagnostics & Doctor: displays friendly Local LLM label
    await user.click(screen.getByTestId("settings-nav-diagnostics"));
    expect(
      await screen.findByText(/Local \/ Self-Hosted LLM/i),
    ).toBeInTheDocument();

    // 7. Secret Manager (PAM): VaultSecretMapTable includes ollama_api_key
    await user.click(screen.getByTestId("settings-nav-secret_manager"));
    await user.click(await screen.findByRole("button", { name: /Add Mapping/i }));
    await user.click(await screen.findByRole("combobox", { name: /Mapping 1 setting key/i }));
    expect(
      await screen.findByText(/Local LLM API Key \(Optional\)/i),
    ).toBeInTheDocument();

    // 8. Admin Locks: AdminDbControlledSection includes ollama_base_url & ollama_api_key
    await user.click(screen.getByTestId("settings-nav-admin_locks"));
    await user.click(await screen.findByRole("combobox", { name: /Admin DB Setting Key/i }));
    expect(
      await screen.findByText(/Local LLM Base URL/i),
    ).toBeInTheDocument();
    expect(
      screen.getByText(/Local LLM API Key \(Optional\)/i),
    ).toBeInTheDocument();
  });
});
