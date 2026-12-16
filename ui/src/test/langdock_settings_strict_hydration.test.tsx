import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import axe from "axe-core";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { FALLBACK_TOOL_CATALOG } from "../lib/toolCatalog";
import type { BootstrapState, SanitizedSettingItem, StructuredSettingsPayload } from "../types";
import { SettingsView } from "../views/SettingsView";
import { ForensicLogsView } from "../views/ForensicLogsView";
import { makeRoleElevationStatus, makeUnlockedAuthStatus } from "./helpers/authTestFixtures";

const mockInvoke = vi.fn();
vi.mock("@tauri-apps/api/core", () => ({
  invoke: (cmd: string, args?: unknown) => mockInvoke(cmd, args),
}));
vi.mock("@tauri-apps/api/event", () => ({
  listen: vi.fn(async () => () => {}),
}));

async function expectNoSevereA11yViolations(container: HTMLElement) {
  const results = await axe.run(container, {
    rules: { "color-contrast": { enabled: false } },
  });
  const severe = results.violations.filter(
    (v) => v.impact === "critical" || v.impact === "serious",
  );
  expect(
    severe.map((v) => `${v.id}: ${v.help} (${v.nodes.length} nodes)`),
  ).toEqual([]);
}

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
    channels: [
      {
        id: "ch_hunt",
        workspace_id: "ws_default",
        slug: "general-hunt",
        name: "general-hunt",
        kind: "hunt_channel",
        is_shared: true,
        owner: "system",
        topic: "Hunt",
        unread_count: 0,
      },
    ],
    queue_items: [],
    identity: { analyst_id: isAdmin ? "admin1" : "analyst1", display_name: "Analyst", source: "os_auto" },
    policy: {
      kill_switch_engaged: false,
      max_tool_steps: 8,
      learning_mode: "manual",
      env_tenant_fields: ["tenant", "environment"],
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
      splunk_base_url: "https://splunk.example.com:8089",
      splunk_verify_ssl: true,
      splunk_ca_bundle: "",
      s1_base_url: "",
      s1_verify_ssl: true,
      rf_base_url: "",
      llm_provider: "openai",
      llm_base_url: "",
      llm_model: "gpt-4o",
      copilot_transport: "graph",
      copilot_tenant_id: "",
      copilot_client_id: "",
      pam_provider: "none",
      pam_url: "",
      pam_mount: "secret",
      custom_fields: {},
    },
    active_runs: [],
    is_admin: isAdmin,
  };
}

function makeStructured(isAdmin = true): StructuredSettingsPayload {
  const settings: SanitizedSettingItem[] = [
    { key: "soclens_timezone", category: "identity", label: "Timezone", secret: false, value_type: "str", value: "UTC", configured: true, source: "local", description: "IANA timezone", choices: [], scope: "personal" },
    { key: "splunk_base_url", category: "splunk", label: "Splunk Base URL", secret: false, value_type: "str", value: "https://splunk.example.com:8089", configured: true, source: "local", description: "Splunk URL", choices: [], scope: "admin" },
    { key: "splunk_es_user", category: "splunk", label: "Splunk ES User Profile (Default Owner)", secret: false, value_type: "str", value: "", configured: false, source: "unset", description: "Splunk ES owner", choices: [], scope: "personal" },
    { key: "openai_api_key", category: "ai", label: "OpenAI API Key", secret: true, value_type: "secret", value: "********", configured: true, source: "local", description: "OpenAI key", choices: [] },
    { key: "ai_task_routing", category: "ai", label: "AI Task Routing", secret: false, value_type: "str", value: JSON.stringify({ triage_fast_model: "saved-unverified-model" }), configured: true, source: "local", description: "Task routing", choices: [] },
    { key: "swarm_tier2_operators", category: "ai", label: "Tier-2 Swarm Operators", secret: false, value_type: "str", value: "alice.tier2", configured: true, source: "local", description: "Tier-2 operators", choices: [] },
    { key: "secret_provider", category: "secret_manager", label: "Secret Provider", secret: false, value_type: "str", value: "none", configured: false, source: "default", description: "PAM backend", choices: ["none", "hashicorp_vault", "akeyless"] },
    { key: "grafana_url", category: "grafana", label: "Grafana URL", secret: false, value_type: "str", value: "https://grafana.example.com", configured: true, source: "local", description: "Grafana base URL", choices: [] },
    { key: "salesforce_instance_url", category: "salesforce", label: "Salesforce Instance URL", secret: false, value_type: "str", value: "https://salesforce.example.com", configured: true, source: "local", description: "Salesforce URL", choices: [] },
    { key: "webhook_rules", category: "webhooks", label: "Webhook Rules", secret: false, value_type: "str", value: "[]", configured: false, source: "default", description: "Webhook routing rules", choices: [] },
  ];
  return {
    categories: [
      { id: "splunk", label: "Splunk & Splunk ES" },
      { id: "ai", label: "AI Providers" },
      { id: "secret_manager", label: "Secret Manager" },
      { id: "grafana", label: "Grafana" },
      { id: "salesforce", label: "Salesforce" },
      { id: "webhooks", label: "Outbound Webhooks" },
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

describe("Langdock Settings & Strict Hydration Review Focus", () => {
  let isAdminMode = true;

  beforeEach(() => {
    isAdminMode = true;
    mockInvoke.mockReset();
    mockInvoke.mockImplementation(async (cmd: string, args?: Record<string, unknown>) => {
      if (cmd === "get_auth_status") {
        return makeUnlockedAuthStatus({
          role_elevation: {
            base_role: isAdminMode ? "admin" : "analyst",
            effective_role: isAdminMode ? "admin" : "analyst",
            elevated_until_epoch_ms: null,
            can_write_admin_settings: isAdminMode,
          },
        });
      }
      if (cmd === "get_role_elevation_status") {
        return makeRoleElevationStatus({
          base_role: isAdminMode ? "admin" : "analyst",
          effective_role: isAdminMode ? "admin" : "analyst",
          can_write_admin_settings: isAdminMode,
        });
      }
      if (cmd === "get_ui_prefs") return { analyst_theme: "default", nav_layout: "horizontal" };
      if (cmd === "get_bootstrap_state") return makeBootstrap(isAdminMode);
      if (cmd === "get_structured_settings") return makeStructured(isAdminMode);
      if (cmd === "test_connector_health") return [];
      if (cmd === "list_available_tools") return FALLBACK_TOOL_CATALOG;
      if (cmd === "list_known_analysts") return ["alice.tier2", "bob.lead", "carol.ir"];
      if (cmd === "list_integration_users") {
        const integrationId = String(args?.integrationId ?? "splunk");
        if (integrationId === "splunk") {
          return {
            integration_id: "splunk",
            users: [{ value: "daniel.brooks", label: "Daniel Brooks (daniel.brooks)", username: "daniel.brooks", display_name: "Daniel Brooks" }],
            hydrated: true,
            source: "live",
            error: null,
          };
        }
        return { integration_id: integrationId, users: [], hydrated: false, source: "disconnected", error: null };
      }
      if (cmd === "list_grafana_datasources") {
        return [{ uid: "loki-1", name: "Loki Prod", type: "loki", is_default: true }];
      }
      if (cmd === "list_ai_models") {
        return {
          default_provider: "openai",
          default_model: "gpt-4o",
          provider_defaults: { openai: "gpt-4o" },
          providers: [
            {
              provider: "openai",
              ok: true,
              configured: true,
              models: ["gpt-4o", "o3-mini"],
              embedding_models: ["text-embedding-3-small", "text-embedding-3-large"],
              error: null,
            },
            {
              provider: "anthropic",
              ok: false,
              configured: false,
              models: ["claude-unconfigured-leak"],
              embedding_models: [],
              error: "Not configured",
            },
          ],
        };
      }
      if (cmd === "list_forensic_logs") {
        return [
          { id: "log1", ts: "2026-12-14T20:00:00Z", stream: "AI_AUDIT", level: "INFO", event_type: "ai.call", module: "soclens_ai", actor: "alice", target: "gpt-4o", detail: "ok", blocked: false },
        ];
      }
      if (cmd === "save_structured_settings" || cmd === "save_settings") return makeBootstrap(isAdminMode);
      return [];
    });
  });

  it("1. Timezone combobox renders IANA zones with UTC offsets, persists cleanly, and is not duplicated in Workflow Defaults", async () => {
    const user = userEvent.setup();
    const onSaveDesktopPrefs = vi.fn(async () => true);
    const boot = makeBootstrap(true);
    const { container } = render(
      <SettingsView
        bootstrap={boot}
        activeThemeId="default"
        preferences={boot.preferences}
        policy={boot.policy}
        branding={boot.branding}
        settings={boot.settings}
        isAdmin={true}
        onSelectTheme={vi.fn()}
        onSaveDesktopPrefs={onSaveDesktopPrefs}
        onSettingsUpdated={vi.fn()}
        onStatus={vi.fn()}
      />,
    );

    const tzCombo = await screen.findByRole("combobox", { name: /Timezone/i });
    await user.click(tzCombo);
    const nyOption = await screen.findByRole("option", { name: /America\/New York/i });
    expect(nyOption.textContent).toMatch(/UTC/);
    await user.click(nyOption);

    await user.click(screen.getByRole("button", { name: /Save Profile/i }));
    await waitFor(() => {
      expect(onSaveDesktopPrefs).toHaveBeenCalledWith(
        expect.objectContaining({ timezone: "America/New_York" }),
      );
      expect(mockInvoke).toHaveBeenCalledWith(
        "save_structured_settings",
        expect.objectContaining({
          updates: expect.objectContaining({ soclens_timezone: "America/New_York" }),
        }),
      );
    });

    await user.click(screen.getByTestId("settings-nav-workflow"));
    expect(screen.queryByRole("combobox", { name: /Timezone/i })).not.toBeInTheDocument();
    expect(screen.queryByPlaceholderText(/America\/New_York/i)).not.toBeInTheDocument();
    await expectNoSevereA11yViolations(container);
  });

  it("2. HydratedUserPicker auto-hydrates on mount, has 0 free-text inputs when connected or disconnected, and hides non-user integrations", async () => {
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
        onStatus={vi.fn()}
      />,
    );

    const mappings = await screen.findByTestId("integration-identity-mappings-section");
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("list_integration_users", {
        integrationId: "splunk",
        refresh: false,
      });
    });

    await user.click(within(mappings).getByTestId("toggle-show-all-integrations"));

    // Connected (splunk) and disconnected (servicenow, dfir_iris) rows have ZERO <input> elements
    for (const id of ["splunk", "servicenow", "dfir_iris"]) {
      const row = within(mappings).getByTestId(`profile-mapping-row-${id}`);
      expect(row.querySelectorAll("input")).toHaveLength(0);
      expect(within(row).getByRole("combobox")).toBeInTheDocument();
    }

    // Non-user integrations are hidden
    expect(within(mappings).queryByTestId("profile-mapping-row-passive_osint")).not.toBeInTheDocument();
    expect(within(mappings).queryByTestId("profile-mapping-row-webhooks")).not.toBeInTheDocument();
  });

  it("3 & 4. AI Task Routing hydrates strictly from configured providers + embeddings, preserves saved unverified models, saves to ai_task_routing, and gates Tier-2 Swarm Operators", async () => {
    const user = userEvent.setup();
    const boot = makeBootstrap(true);
    const { container } = render(
      <SettingsView
        bootstrap={boot}
        activeThemeId="default"
        preferences={boot.preferences}
        policy={boot.policy}
        branding={boot.branding}
        settings={boot.settings}
        isAdmin={true}
        initialSection="ai_policy"
        onSelectTheme={vi.fn()}
        onSaveDesktopPrefs={vi.fn(async () => true)}
        onSettingsUpdated={vi.fn()}
        onStatus={vi.fn()}
      />,
    );

    // Wait for list_ai_models & list_known_analysts hydration
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("list_ai_models", expect.any(Object));
      expect(mockInvoke).toHaveBeenCalledWith("list_known_analysts", undefined);
    });

    // Saved unverified model is visibly preserved
    expect(screen.getByText(/saved-unverified-model/i)).toBeInTheDocument();

    // Queue Triage & Closeout combobox shows ONLY configured OpenAI models (never unconfigured Anthropic)
    const fastTriage = screen.getByRole("combobox", { name: /Queue Triage & Closeout/i });
    await user.click(fastTriage);
    expect(await screen.findByRole("option", { name: /gpt-4o/i })).toBeInTheDocument();
    expect(screen.queryByRole("option", { name: /claude-unconfigured-leak/i })).not.toBeInTheDocument();
    await user.click(screen.getByRole("option", { name: /o3-mini/i }));

    // Embeddings combobox shows provider-matched embedding models
    const embeddingsCombo = screen.getByRole("combobox", { name: /Embeddings/i });
    await user.click(embeddingsCombo);
    expect(await screen.findByRole("option", { name: /text-embedding-3-small/i })).toBeInTheDocument();
    await user.click(screen.getByRole("option", { name: /text-embedding-3-large/i }));

    // Tier-2 Swarm Operators has clean label without backticks and hydrates from list_known_analysts
    expect(screen.getByText("Tier-2 Swarm Operators")).toBeInTheDocument();
    expect(screen.queryByText(/`Tier-2/)).not.toBeInTheDocument();
    const tier2Combo = screen.getByRole("combobox", { name: "Tier-2 Swarm Operators" });
    await user.click(tier2Combo);
    expect(await screen.findByRole("option", { name: /bob\.lead/i })).toBeInTheDocument();
    await user.click(screen.getByRole("option", { name: /bob\.lead/i }));

    // Saving persists to `ai_task_routing` (NOT `ai_task_routing_json`)
    mockInvoke.mockClear();
    await user.click(screen.getByRole("button", { name: /Save Changes/i }));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith(
        "save_structured_settings",
        expect.objectContaining({
          updates: expect.objectContaining({
            ai_task_routing: expect.stringContaining("o3-mini"),
          }),
        }),
      );
    });
    const saveCall = mockInvoke.mock.calls.find(([c]) => c === "save_structured_settings");
    expect(saveCall?.[1]?.updates).not.toHaveProperty("ai_task_routing_json");
    await expectNoSevereA11yViolations(container);
  });

  it("5. Zero raw <select> or <datalist> remain across Settings sections and ForensicLogsView, and zero duplicate raw inputs in Grafana/Salesforce/Webhooks", async () => {
    const user = userEvent.setup();
    const boot = makeBootstrap(true);
    const { container } = render(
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
        onStatus={vi.fn()}
      />,
    );

    const sections = [
      "settings-nav-profile",
      "settings-nav-ai_policy",
      "settings-nav-secret_manager",
      "settings-nav-admin_locks",
      "settings-nav-branding",
      "settings-nav-appearance",
    ] as const;

    for (const navId of sections) {
      await user.click(await screen.findByTestId(navId));
      expect(container.querySelectorAll("select:not([aria-hidden='true']), datalist")).toHaveLength(0);
    }

    // Check Grafana, Salesforce, and Outbound Webhooks for zero duplicate raw inputs
    await user.click(screen.getByTestId("settings-nav-integrations"));
    for (const id of ["grafana", "salesforce", "webhooks"] as const) {
      await user.click(within(await screen.findByTestId(`integration-card-${id}`)).getByRole("button"));
      const detail = await screen.findByTestId(`integration-detail-${id}`);
      expect(detail.querySelectorAll("select:not([aria-hidden='true']), datalist")).toHaveLength(0);
      if (id === "grafana") {
        expect(within(detail).getAllByLabelText(/Grafana URL/i)).toHaveLength(1);
      }
      if (id === "salesforce") {
        expect(within(detail).getAllByLabelText(/Salesforce Instance URL/i)).toHaveLength(1);
      }
      if (id === "webhooks") {
        expect(within(detail).queryByLabelText(/Webhook Rules/i)).not.toBeInTheDocument();
      }
      await user.click(within(detail).getByRole("button", { name: /Integrations/i }));
    }

    // ForensicLogsView also has zero visible raw <select> or <datalist>
    const logsRender = render(<ForensicLogsView timezone="UTC" />);
    await waitFor(() =>
      expect(logsRender.container.querySelectorAll("select:not([aria-hidden='true']), datalist")).toHaveLength(0),
    );
    await expectNoSevereA11yViolations(logsRender.container);
  });
});
