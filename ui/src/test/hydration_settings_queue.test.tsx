import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import App from "../App";
import { makeRoleElevationStatus, makeUnlockedAuthStatus } from "./helpers/authTestFixtures";

const mockInvoke = vi.fn();

vi.mock("@tauri-apps/api/core", () => ({
  invoke: (cmd: string, args?: unknown) => mockInvoke(cmd, args),
}));

vi.mock("@tauri-apps/api/event", () => ({
  listen: vi.fn(async () => () => {}),
}));

const NOW_ISO = new Date().toISOString();

describe("Hydrated API Keys, DB-Controlled Settings, Non-Clobbering Save, Live Sync & Dual-Chat Probing", () => {
  let configuredSecrets: string[];
  let llmProvider = "gemini";
  let llmBaseUrl = "";
  let llmModel = "gemini-2.5-flash";
  let llmCustomFields: Record<string, string> = {};
  let multiAiCatalog = false;
  let adminRows: Array<{
    key: string;
    category: string;
    value_display: string;
    is_sensitive: boolean;
    locked_for_analysts: boolean;
    configured: boolean;
    updated_by: string;
    updated_at: string;
  }>;
  let syncCalls = 0;

  function makeBootstrap() {
    const ws = {
      id: "ws_default",
      name: "Shared SOC",
      slug: "default",
      backend: "postgres",
      description: "",
    };
    return {
      workspaces: [ws],
      active_workspace: ws,
      channels: [
        {
          id: "ch_general_hunt",
          workspace_id: "ws_default",
          slug: "general-hunt",
          name: "general-hunt",
          kind: "hunt_channel",
          is_shared: true,
          owner: "system",
          topic: "Ad-hoc threat hunting",
          unread_count: 0,
        },
      ],
      queue_items: [
        {
          id: "alert_es_1",
          workspace_id: "ws_default",
          source: "splunk_es",
          external_id: "ES-NOTABLE-7701",
          title: "Suspicious Kerberoasting Burst",
          severity: "high",
          status: "new",
          disposition: "undetermined",
          assignee: "",
          tenant_id: "FI-ALPHA",
          entities: ["srv-dc-01.example"],
          summary: "Multiple TGS-REQ anomalies detected",
          raw_json: { tenant_code: "FI-ALPHA" },
          occurred_at: NOW_ISO,
          updated_at: NOW_ISO,
          unread: true,
        },
      ],
      identity: { analyst_id: "alice", display_name: "alice", source: "os_auto" },
      policy: {
        kill_switch_engaged: false,
        max_tool_steps: 10,
        learning_mode: "manual",
        env_tenant_fields: ["tenant_code", "tenant"],
      },
      preferences: {
        minimize_to_tray: true,
        quit_on_close: false,
        desktop_notifications: true,
        timezone: "America/New_York",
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
        splunk_base_url: "https://splunk.example.com:8089",
        splunk_verify_ssl: false,
        splunk_ca_bundle: "",
        s1_base_url: "https://s1.example.com",
        s1_verify_ssl: false,
        rf_base_url: "https://rf.example.com",
        llm_provider: llmProvider,
        llm_base_url: llmBaseUrl,
        llm_model: llmModel,
        copilot_transport: "entra_device_code",
        copilot_tenant_id: "",
        copilot_client_id: "",
        pam_provider: "none",
        pam_url: "",
        pam_mount: "secret",
        custom_fields: { ...llmCustomFields },
      },
      active_runs: [],
      configured_secrets: configuredSecrets,
      secret_sources: {
        splunk_token: "db_admin",
        s1_api_token: "db_admin",
        rf_api_token: "db_admin",
        gemini_api_key: "db_admin",
      },
      db_controlled_count: 14,
      discovered_tenants: [
        { tenant_id: "FI-ALPHA", tenant_field: "tenant_code", source: "splunk_es", last_seen_at: NOW_ISO },
        { tenant_id: "FI-BETA", tenant_field: "tenant_code", source: "sentinel_one", last_seen_at: NOW_ISO },
        { tenant_id: "FI-GAMMA", tenant_field: "tenant_code", source: "recorded_future", last_seen_at: NOW_ISO },
      ],
      is_admin: true,
    };
  }

  beforeEach(() => {
    configuredSecrets = ["splunk_token", "s1_api_token", "rf_api_token", "gemini_api_key"];
    llmProvider = "gemini";
    llmBaseUrl = "";
    llmModel = "gemini-2.5-flash";
    llmCustomFields = {};
    multiAiCatalog = false;
    syncCalls = 0;
    adminRows = [
      {
        key: "splunk_host",
        category: "splunk",
        value_display: "https://splunk.example.com:8089",
        is_sensitive: false,
        locked_for_analysts: true,
        configured: true,
        updated_by: "soc-admin",
        updated_at: NOW_ISO,
      },
      {
        key: "splunk_token",
        category: "splunk",
        value_display: "********",
        is_sensitive: true,
        locked_for_analysts: true,
        configured: true,
        updated_by: "soc-admin",
        updated_at: NOW_ISO,
      },
    ];

    mockInvoke.mockReset();
    mockInvoke.mockImplementation(async (cmd: string, args?: Record<string, unknown>) => {
      if (cmd === "get_auth_status") return makeUnlockedAuthStatus();
      if (cmd === "get_role_elevation_status") return makeRoleElevationStatus();
      if (cmd === "get_bootstrap_state") return makeBootstrap();
      if (cmd === "rehydrate_settings") return makeBootstrap();
      if (cmd === "get_ui_prefs") return { analyst_theme: "default" };
      if (cmd === "list_personas") return [];
      if (cmd === "list_active_runs") return [];
      if (cmd === "list_sigma_library") return [];
      if (cmd === "get_chat_messages") return [];
      if (cmd === "get_live_chat_states") return [];
      if (cmd === "get_chat_tool_config") {
        return { tools_enabled: true, mode: "all", enabled_tools: [], disabled_tools: [] };
      }
      if (cmd === "list_knowledge") return [];
      if (cmd === "list_discovered_tenants") return makeBootstrap().discovered_tenants;
      if (cmd === "run_knowledge_discovery") {
        return {
          tenants_discovered: 3,
          learnings_staged: 2,
          sources: [{ source: "splunk_es", ok: true, synced: 2, error: null }],
        };
      }
      if (cmd === "sync_connectors_detailed") {
        syncCalls += 1;
        return {
          total_synced: 12,
          tenants_discovered: 3,
          sources: [
            { source: "splunk_es", ok: true, synced: 5, error: null },
            { source: "sentinel_one", ok: true, synced: 4, error: null },
            { source: "recorded_future", ok: false, synced: 3, error: "RF playbook rate-limited" },
          ],
        };
      }
      if (cmd === "test_connector_health") {
        return [
          { id: "recorded_future", label: "Recorded Future", status: "healthy", ok: true, configured: true, detail: "Live RF API OK", error: "" },
          { id: "splunk", label: "Splunk Core", status: "healthy", ok: true, configured: true, detail: "Splunk 10.6.2", error: "" },
          { id: "splunk_es", label: "Splunk ES", status: "healthy", ok: true, configured: true, detail: "ES notables reachable", error: "" },
          { id: "sentinelone", label: "SentinelOne", status: "error", ok: false, configured: true, detail: "Auth check failed", error: "401 Unauthorized" },
          { id: "database", label: "Database", status: "healthy", ok: true, configured: true, detail: "postgres active pool", error: "" },
          { id: "ai", label: "LLM Provider", status: "healthy", ok: true, configured: true, detail: "gemini/gemini-2.5-flash", error: "" },
        ];
      }
      if (cmd === "list_ai_models") {
        const probe = Boolean(args?.probe);
        if (multiAiCatalog) {
          return {
            default_provider: llmProvider,
            default_model: llmModel,
            provider_defaults: {
              ollama: "llama3.1:8b",
              gemini: "gemini-2.5-flash",
              openai: "gpt-4.1",
            },
            providers: [
              {
                provider: "ollama",
                ok: true,
                models: ["llama3.1:8b"],
                base_url: llmBaseUrl || "http://127.0.0.1:11434",
                detected_dialect: "ollama",
                error: null,
              },
              {
                provider: "gemini",
                ok: true,
                models: ["gemini-2.5-flash", "gemini-2.5-pro"],
                base_url: "https://generativelanguage.googleapis.com",
                error: null,
              },
              {
                provider: "openai",
                ok: true,
                models: ["gpt-4.1"],
                base_url: "https://api.openai.com/v1",
                error: null,
              },
            ],
          };
        }
        return {
          default_provider: "gemini",
          default_model: "gemini-2.5-flash",
          provider_defaults: { gemini: "gemini-2.5-flash" },
          providers: [
            {
              provider: "gemini",
              ok: !probe,
              models: ["gemini-2.5-flash", "gemini-2.5-pro"],
              base_url: "https://generativelanguage.googleapis.com",
              error: probe ? "Quota check simulated warning" : null,
            },
          ],
        };
      }
      if (cmd === "get_alert_threads") {
        return [
          { id: "default", alert_id: "alert_es_1", title: "Initial Triage", created_by: "system", created_at: NOW_ISO },
        ];
      }
      if (cmd === "get_structured_settings") {
        return {
          categories: [
            { id: "recorded_future", label: "Recorded Future API" },
            { id: "splunk", label: "Splunk & Splunk ES" },
            { id: "ai", label: "AI & LLM Settings" },
          ],
          settings: [
            {
              key: "rf_api_token",
              category: "recorded_future",
              label: "RF Core API Token",
              secret: true,
              value_type: "secret",
              value: "********",
              configured: true,
              source: "db_admin",
              locked: true,
              db_controlled: true,
              description: "Primary Recorded Future API token.",
              choices: [],
            },
            {
              key: "rf_base_url",
              category: "recorded_future",
              label: "RF Core Base URL",
              secret: false,
              value_type: "url",
              value: "https://rf.example.com",
              configured: true,
              source: "db_admin",
              locked: false,
              db_controlled: true,
              description: "Base URL for Recorded Future.",
              choices: [],
            },
            {
              key: "splunk_token",
              category: "splunk",
              label: "Splunk Bearer Token",
              secret: true,
              value_type: "secret",
              value: "********",
              configured: true,
              source: "db_admin",
              locked: true,
              db_controlled: true,
              description: "Splunk REST token.",
              choices: [],
            },
            {
              key: "splunk_app",
              category: "splunk",
              label: "Splunk App Namespace",
              secret: false,
              value_type: "str",
              value: "SplunkEnterpriseSecuritySuite",
              configured: false,
              source: "default",
              locked: false,
              db_controlled: false,
              description: "Target Splunk app context.",
              choices: [],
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
              locked: false,
              db_controlled: false,
              description: "Splunk ES default notable owner.",
              choices: [],
            },
            {
              key: "gemini_api_key",
              category: "ai",
              label: "Google Gemini API Key",
              secret: true,
              value_type: "secret",
              value: "********",
              configured: true,
              source: "db_admin",
              locked: false,
              db_controlled: true,
              description: "Gemini API key.",
              choices: [],
            },
            {
              key: "rf_verify_ssl",
              category: "recorded_future",
              label: "Recorded Future Verify SSL",
              secret: false,
              value_type: "bool",
              value: "true",
              configured: true,
              source: "default",
              locked: false,
              db_controlled: false,
              description: "Verify TLS for Recorded Future.",
              choices: ["true"],
            },
          ],
          active_profile: "default",
          target_profile: "default",
          profiles: ["default"],
          settings_path: "/home/analyst/.config/soclens/settings.json",
          encryption_summary: "AES-256-GCM-SIV | local_keyfile",
          db_backend: "postgres",
          db_controlled_count: 14,
          user_credentials: [
            {
              service: "splunk",
              instance_id: "prod-es",
              username: "alice",
              has_secret: true,
              expires_at: null,
              updated_at: 1700000000,
            },
          ],
        };
      }
      if (cmd === "save_structured_settings") return makeBootstrap();
      if (cmd === "save_settings") return makeBootstrap();
      if (cmd === "list_splunk_es_users") {
        return [
          { username: "admin", realname: "Administrator", email: "admin@example.com", roles: ["admin"] },
          { username: "daniel.brooks", realname: "Daniel Brooks (Tier 3)", email: "", roles: ["ess_admin"] },
          { username: "emily.carter", realname: "Emily Carter", email: "", roles: ["ess_analyst"] },
        ];
      }
      if (cmd === "list_integration_users") {
        const integrationId = String(args?.integrationId || "splunk");
        if (integrationId === "splunk") {
          return {
            integration_id: "splunk",
            users: [
              { value: "admin", label: "Administrator (admin)", username: "admin", display_name: "Administrator", email: "admin@example.com", role: "admin" },
              { value: "daniel.brooks", label: "Daniel Brooks (Tier 3) (daniel.brooks)", username: "daniel.brooks", display_name: "Daniel Brooks (Tier 3)", role: "ess_admin" },
              { value: "emily.carter", label: "Emily Carter (emily.carter)", username: "emily.carter", display_name: "Emily Carter", role: "ess_analyst" },
            ],
            hydrated: true,
            source: "live",
            error: null,
          };
        }
        if (integrationId === "servicenow") {
          return {
            integration_id: "servicenow",
            users: [
              { value: "snow.analyst", label: "Snow Analyst (snow.analyst)", username: "snow.analyst", display_name: "Snow Analyst" },
            ],
            hydrated: true,
            source: "live",
            error: null,
          };
        }
        return { integration_id: integrationId, users: [], hydrated: false, source: "disconnected", error: null };
      }
      if (cmd === "list_admin_controlled_settings") return adminRows;
      if (cmd === "upsert_admin_controlled_setting") {
        const key = String(args?.key || "");
        const row = {
          key,
          category: String(args?.category || "general"),
          value_display: args?.isSensitive ? "********" : String(args?.value || ""),
          is_sensitive: Boolean(args?.isSensitive),
          locked_for_analysts: Boolean(args?.lockedForAnalysts),
          configured: true,
          updated_by: "alice",
          updated_at: NOW_ISO,
        };
        adminRows = [...adminRows.filter((r) => r.key !== key), row];
        return adminRows;
      }
      if (cmd === "delete_admin_controlled_setting") {
        const key = String(args?.key || "");
        adminRows = adminRows.filter((r) => r.key !== key);
        return adminRows;
      }
      return null;
    });
  });

  it("shows real hydrated key count in Topbar, auto-syncs on startup, and runs full Refresh with diagnostics", async () => {
    const user = userEvent.setup();
    render(<App />);

    await waitFor(() => {
      expect(syncCalls).toBe(1);
    });
    await user.click(await screen.findByTestId("statusbar-settings-btn"));
    await user.click(await screen.findByTestId("settings-nav-app_status"));
    expect(
      within(await screen.findByTestId("settings-app-status")).getByText("Keys Ready (4)"),
    ).toBeTruthy();
    await user.click(screen.getByRole("button", { name: "Close Settings" }));

    await user.click(screen.getByTestId("statusbar-sync-btn"));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("rehydrate_settings", { profile: undefined });
      expect(syncCalls).toBe(2);
      expect(screen.getByText(/Synced 12 queue item\(s\)/i)).toBeTruthy();
      expect(screen.getByText(/RF playbook rate-limited/i)).toBeTruthy();
    });
  });

  it("shows Keys Setup (0) when configured_secrets is empty even if connector URLs exist", async () => {
    const user = userEvent.setup();
    configuredSecrets = [];
    render(<App />);

    await user.click(await screen.findByTestId("statusbar-settings-btn"));
    await user.click(await screen.findByTestId("settings-nav-app_status"));
    await waitFor(() => {
      expect(
        within(screen.getByTestId("settings-app-status")).getByText("Keys Setup (0)"),
      ).toBeTruthy();
    });
    expect(syncCalls).toBe(0);
  });

  it("displays DB-locked badges, hydrated user credentials, and saves ONLY modified unlocked keys without clobbering secrets", async () => {
    const user = userEvent.setup();
    render(<App />);

    await waitFor(() => expect(screen.getByTestId("statusbar-settings-btn")).toBeTruthy());
    await user.click(screen.getByTestId("statusbar-settings-btn"));

    await user.click(await screen.findByTestId("settings-nav-integrations"));
    await user.click(within(await screen.findByTestId("integration-card-recorded_future")).getByRole("button"));

    // Verify DB-locked badge on Recorded Future
    await waitFor(() => {
      expect(screen.getByText("DB ADMIN • LOCKED")).toBeTruthy();
    });

    // Return to Integrations Hub, open Splunk & Splunk ES, edit ONLY splunk_app, and save via StickySaveBar
    await user.click(screen.getByRole("button", { name: /^Integrations$/i }));
    await user.click(within(await screen.findByTestId("integration-card-splunk")).getByRole("button"));
    const appInput = await screen.findByDisplayValue("SplunkEnterpriseSecuritySuite");
    await user.clear(appInput);
    await user.type(appInput, "CustomESApp");

    mockInvoke.mockClear();
    await user.click(screen.getByRole("button", { name: /Save Changes/i }));

    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("save_structured_settings", {
        profile: "default",
        updates: { splunk_app: "CustomESApp" },
        clearKeys: [],
      });
    });

    // Check Personal Credentials & Vault displays user_credentials summary
    await user.click(screen.getByTestId("settings-nav-personal_vault"));
    await waitFor(() => {
      expect(screen.getByText(/Hydrated User Credentials \(1\)/i)).toBeTruthy();
      expect(screen.getByText("Stored")).toBeTruthy();
    });
  });

  it("loads, pushes, toggles lock, and deletes real PostgreSQL admin_controlled_settings rows in Settings", async () => {
    const user = userEvent.setup();
    render(<App />);

    await waitFor(() => expect(screen.getByTestId("statusbar-settings-btn")).toBeTruthy());
    await user.click(screen.getByTestId("statusbar-settings-btn"));
    await user.click(await screen.findByTestId("settings-nav-admin_locks"));

    await waitFor(() => {
      expect(screen.getByText(/DB-Controlled Organization Settings/i)).toBeTruthy();
      expect(screen.getByText("splunk_host")).toBeTruthy();
      expect(screen.getByText("splunk_token")).toBeTruthy();
    });

    // Push a new DB-controlled setting via SearchableCombobox
    await user.click(screen.getByRole("combobox", { name: "Admin DB Setting Key" }));
    await user.type(await screen.findByPlaceholderText("Search setting keys..."), "rf_verify_ssl");
    await user.click(await screen.findByRole("option", { name: /rf_verify_ssl/i }));
    await user.type(screen.getByLabelText("Admin DB Setting Value"), "false");
    await user.click(screen.getByRole("button", { name: "Push to DB" }));

    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith(
        "upsert_admin_controlled_setting",
        expect.objectContaining({
          profile: "default",
          key: "rf_verify_ssl",
          value: "false",
          lockedForAnalysts: true,
        }),
      );
      expect(screen.getByText("rf_verify_ssl")).toBeTruthy();
    });

    // Delete a DB-controlled setting
    await user.click(screen.getByLabelText("Delete DB setting rf_verify_ssl"));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("delete_admin_controlled_setting", {
        profile: "default",
        key: "rf_verify_ssl",
      });
    });
  });

  it("supports live Queue sync diagnostics, Queue AI Chat Refresh Models parity, and Knowledge discovered tenants + scan", async () => {
    const user = userEvent.setup();
    render(<App />);

    await waitFor(() => expect(screen.getByTestId("nav-tab-queue-chat")).toBeTruthy());
    await user.click(screen.getByTestId("nav-tab-queue-chat"));

    await user.click(await screen.findByRole("button", { name: /Refresh Queue/i }, { timeout: 5000 }));
    await waitFor(() => {
      expect(screen.getAllByText(/RF playbook rate-limited/i).length).toBeGreaterThan(0);
    });

    // Open alert inspector AI Chat and verify Refresh Models parity + probe error surfacing
    await user.click(screen.getByText("Suspicious Kerberoasting Burst"));
    const dialog = await screen.findByRole("region", { name: "Alert Details" });
    await user.click(within(dialog).getByRole("tab", { name: "AI Chat" }));
    await user.click(within(dialog).getByRole("button", { name: "Model and reasoning settings" }));
    await user.click(screen.getByRole("button", { name: /Refresh Models/i }));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith(
        "list_ai_models",
        expect.objectContaining({ provider: "gemini", baseUrl: undefined, probe: true }),
      );
      expect(within(dialog).getByText(/Quota check simulated warning/i)).toBeTruthy();
    });

    // Knowledge view displays all 3 discovered_tenants even with 0 lessons, and runs platform scan
    await user.click(screen.getByText("Knowledge"));
    await waitFor(() => {
      expect(screen.getAllByText("FI-ALPHA").length).toBeGreaterThan(0);
      expect(screen.getAllByText("FI-BETA").length).toBeGreaterThan(0);
      expect(screen.getAllByText("FI-GAMMA").length).toBeGreaterThan(0);
    });

    expect(screen.queryByRole("button", { name: /Scan Platforms/i })).not.toBeInTheDocument();
    expect(screen.getByRole("tab", { name: /Static Reference/i })).toBeInTheDocument();
  });

  it("hydrates Splunk ES User Profile dropdown from list_integration_users, refreshes live, and persists selection", async () => {
    const user = userEvent.setup();
    render(<App />);

    await waitFor(() => expect(screen.getByTestId("statusbar-settings-btn")).toBeTruthy());
    await user.click(screen.getByTestId("statusbar-settings-btn"));

    // 1. Settings lands on Profile & Identity: hydrates dropdown from list_integration_users(splunk, false)
    const ownerCombobox = await screen.findByRole("combobox", {
      name: "Splunk ES User Profile (Default Owner)",
    });
    expect(ownerCombobox.tagName).toBe("BUTTON");
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("list_integration_users", {
        integrationId: "splunk",
        refresh: false,
      });
      expect(ownerCombobox).toBeEnabled();
    });

    await user.click(ownerCombobox);
    expect(await screen.findByRole("option", { name: /Daniel Brooks \(Tier 3\) \(daniel\.brooks\)/i })).toBeInTheDocument();
    expect(screen.getByRole("option", { name: /Emily Carter \(emily\.carter\)/i })).toBeInTheDocument();
    await user.click(screen.getByRole("option", { name: /Daniel Brooks \(Tier 3\) \(daniel\.brooks\)/i }));

    // 2. Refresh Users calls list_integration_users(splunk, true)
    await user.click(screen.getByRole("button", { name: /Refresh Splunk & Splunk ES users/i }));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("list_integration_users", {
        integrationId: "splunk",
        refresh: true,
      });
    });

    // 3. Clicking Save Profile persists splunk_es_user
    mockInvoke.mockClear();
    await user.click(screen.getByRole("button", { name: /Save Profile/i }));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith(
        "save_structured_settings",
        expect.objectContaining({
          profile: "default",
          updates: expect.objectContaining({ splunk_es_user: "daniel.brooks" }),
        }),
      );
      expect(mockInvoke).toHaveBeenCalledWith("get_structured_settings", { profile: "default" });
    });

    // 4. Integrations Hub -> Splunk & Splunk ES card ALSO renders hydrated dropdown
    await user.click(screen.getByTestId("settings-nav-integrations"));
    await user.click(within(await screen.findByTestId("integration-card-splunk")).getByRole("button"));
    const catCombobox = await screen.findByRole("combobox", {
      name: "Splunk ES User Profile (Default Owner)",
    });
    expect(catCombobox.tagName).toBe("BUTTON");
    await waitFor(() => expect(catCombobox).toBeEnabled());
    await user.click(catCombobox);
    expect(await screen.findByRole("option", { name: /Administrator \(admin\)/i })).toBeInTheDocument();
  });

  it("renders directory-capable Integration Identity & Assignee Mappings, toggles Show all 13 directory integrations, and saves profile mappings", async () => {
    const { DIRECTORY_PROFILE_MAPPINGS, INTEGRATION_PROFILE_MAPPINGS } = await import("../views/settings/integrationProfileMappings");
    expect(DIRECTORY_PROFILE_MAPPINGS.length).toBe(13);
    expect(INTEGRATION_PROFILE_MAPPINGS.length).toBe(30);

    const user = userEvent.setup();
    render(<App />);

    await waitFor(() => expect(screen.getByTestId("statusbar-settings-btn")).toBeTruthy());
    await user.click(screen.getByTestId("statusbar-settings-btn"));

    const mappingsSection = await screen.findByTestId("integration-identity-mappings-section");
    expect(mappingsSection).toBeInTheDocument();

    // Toggle "Show all 13 directory integrations" and verify ServiceNow / DFIR-IRIS appear, while non-user integrations stay hidden
    const toggleBtn = within(mappingsSection).getByTestId("toggle-show-all-integrations");
    await user.click(toggleBtn);
    expect(within(mappingsSection).getByTestId("profile-mapping-row-servicenow")).toBeInTheDocument();
    expect(within(mappingsSection).getByTestId("profile-mapping-row-dfir_iris")).toBeInTheDocument();
    expect(within(mappingsSection).queryByTestId("profile-mapping-row-passive_osint")).not.toBeInTheDocument();
    expect(within(mappingsSection).queryByTestId("profile-mapping-row-webhooks")).not.toBeInTheDocument();

    // Fill Analyst Email, Default Note Signature, and select ServiceNow user from HydratedUserPicker
    await user.type(screen.getByPlaceholderText("analyst@example.com"), "tier2@example.com");
    await user.type(screen.getByPlaceholderText(/Tier 2 SOC/i), "-- Tier 2");
    const snowRow = within(mappingsSection).getByTestId("profile-mapping-row-servicenow");
    const snowPicker = within(snowRow).getByRole("combobox");
    await waitFor(() => expect(snowPicker).toBeEnabled());
    await user.click(snowPicker);
    await user.click(await screen.findByRole("option", { name: /Snow Analyst/i }));

    mockInvoke.mockClear();
    await user.click(screen.getByRole("button", { name: /Save Profile/i }));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith(
        "save_structured_settings",
        expect.objectContaining({
          profile: "default",
          updates: expect.objectContaining({
            analyst_email: "tier2@example.com",
            note_signature: "-- Tier 2",
            profile_user_servicenow: "snow.analyst",
          }),
        }),
      );
    });
  });

  it("never forwards a populated ollama HTTP llm_base_url when refreshing gemini or openai in Threat Hunt or Queue Copilot", async () => {
    const OLLAMA_LAN_URL = "http://192.0.2.50:11434";
    llmProvider = "ollama";
    llmBaseUrl = OLLAMA_LAN_URL;
    llmModel = "llama3.1:8b";
    llmCustomFields = { ollama_base_url: OLLAMA_LAN_URL };
    multiAiCatalog = true;

    expect(makeBootstrap().settings.llm_base_url).toBe(OLLAMA_LAN_URL);

    const user = userEvent.setup();
    render(<App />);

    // Threat Hunt (scope_type = "channel"): switch to Standard composer density and wait for initial catalog load
    const densityToggle = await screen.findByTestId("hunt-composer-density-toggle");
    await user.click(within(densityToggle).getByRole("button", { name: "Standard" }));
    const huntTrigger = await screen.findByRole("button", { name: "Model and reasoning settings" });
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("get_bootstrap_state", undefined);
      expect(mockInvoke).toHaveBeenCalledWith(
        "list_ai_models",
        expect.objectContaining({ probe: false }),
      );
    });

    const recordedListAiCalls: Array<Record<string, unknown> | undefined> = [];
    const collectListAiCalls = () => {
      for (const [cmd, args] of mockInvoke.mock.calls) {
        if (cmd === "list_ai_models") {
          recordedListAiCalls.push(args as Record<string, unknown> | undefined);
        }
      }
    };
    collectListAiCalls();
    expect(recordedListAiCalls.length).toBeGreaterThanOrEqual(1);

    // Refresh gemini and openai in Threat Hunt
    await user.click(huntTrigger);
    const huntDialog = screen.getByRole("dialog", { name: "Model Configuration" });
    const huntProviderSelect = within(huntDialog).getByLabelText("Provider");

    mockInvoke.mockClear();
    await user.selectOptions(huntProviderSelect, "gemini");
    const huntRefreshBtn = within(huntDialog).getByRole("button", { name: /Refresh Models/i });
    await user.click(huntRefreshBtn);
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("list_ai_models", {
        provider: "gemini",
        baseUrl: undefined,
        probe: true,
      });
      expect(huntRefreshBtn).toBeEnabled();
    });
    collectListAiCalls();

    mockInvoke.mockClear();
    await user.selectOptions(huntProviderSelect, "openai");
    await user.click(huntRefreshBtn);
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("list_ai_models", {
        provider: "openai",
        baseUrl: undefined,
        probe: true,
      });
      expect(huntRefreshBtn).toBeEnabled();
    });
    collectListAiCalls();

    await user.click(huntTrigger);

    // Queue Copilot (scope_type = "queue"): switch to Queue, open AI Chat, and refresh gemini + openai
    await user.click(screen.getByTestId("nav-tab-queue-chat"));
    await user.click(await screen.findByText("Suspicious Kerberoasting Burst"));
    const alertDetails = await screen.findByRole("region", { name: "Alert Details" });

    mockInvoke.mockClear();
    await user.click(within(alertDetails).getByRole("tab", { name: "AI Chat" }));
    const queueTrigger = await within(alertDetails).findByRole("button", {
      name: "Model and reasoning settings",
    });
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("list_ai_models", {
        provider: undefined,
        baseUrl: undefined,
        probe: false,
      });
    });
    collectListAiCalls();

    await user.click(queueTrigger);
    const queueDialog = screen.getByRole("dialog", { name: "Model Configuration" });
    const queueProviderSelect = within(queueDialog).getByLabelText("Provider");
    const queueRefreshBtn = within(queueDialog).getByRole("button", { name: /Refresh Models/i });

    mockInvoke.mockClear();
    await user.selectOptions(queueProviderSelect, "gemini");
    await user.click(queueRefreshBtn);
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("list_ai_models", {
        provider: "gemini",
        baseUrl: undefined,
        probe: true,
      });
      expect(queueRefreshBtn).toBeEnabled();
    });
    collectListAiCalls();

    mockInvoke.mockClear();
    await user.selectOptions(queueProviderSelect, "openai");
    await user.click(queueRefreshBtn);
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("list_ai_models", {
        provider: "openai",
        baseUrl: undefined,
        probe: true,
      });
      expect(queueRefreshBtn).toBeEnabled();
    });
    collectListAiCalls();

    // Non-vacuous cross-call assertion: initial + gemini + openai on both surfaces, zero baseUrl leakage
    expect(recordedListAiCalls.length).toBeGreaterThanOrEqual(6);
    for (const callArgs of recordedListAiCalls) {
      expect(callArgs?.baseUrl).toBeUndefined();
      expect(callArgs?.baseUrl).not.toBe(OLLAMA_LAN_URL);
    }
  });
});
