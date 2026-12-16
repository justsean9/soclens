import { act, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import App from "../App";
import { makeRoleElevationStatus, makeUnlockedAuthStatus } from "./helpers/authTestFixtures";

const mockInvoke = vi.fn();
const syncListeners: Array<(evt: { payload: Record<string, unknown> }) => void> = [];

vi.mock("@tauri-apps/api/core", () => ({
  invoke: (cmd: string, args?: unknown) => mockInvoke(cmd, args),
}));

vi.mock("@tauri-apps/api/event", () => ({
  listen: vi.fn(async (event: string, cb: (evt: { payload: Record<string, unknown> }) => void) => {
    if (event === "workspace:sync_event") syncListeners.push(cb);
    return () => {
      const idx = syncListeners.indexOf(cb);
      if (idx >= 0) syncListeners.splice(idx, 1);
    };
  }),
}));

describe("SettingsView live workspace:sync_event AI hydration", () => {
  let currentModel = "gpt-4o-mini";
  let structuredCalls = 0;

  beforeEach(() => {
    vi.clearAllMocks();
    (window as { __TAURI_INTERNALS__?: unknown }).__TAURI_INTERNALS__ = {};
    syncListeners.length = 0;
    window.localStorage.clear();
    currentModel = "gpt-4o-mini";
    structuredCalls = 0;

    mockInvoke.mockImplementation(async (cmd: string) => {
      switch (cmd) {
        case "get_auth_status":
          return makeUnlockedAuthStatus({ backend_kind: "postgres" });
        case "get_role_elevation_status":
          return makeRoleElevationStatus();
        case "get_caller_rbac_role":
          return { role: "admin", analyst_id: "pg_admin", can_launch_swarm: true, can_manage_standing_cron: true, can_manage_admin_policy: true };
        case "get_bootstrap_state":
          return {
            workspaces: [{ id: "ws_default", name: "Team", slug: "default", backend: "postgres", description: "" }],
            active_workspace: { id: "ws_default", name: "Team", slug: "default", backend: "postgres", description: "" },
            channels: [],
            chat_groups: [],
            queue_items: [],
            identity: { analyst_id: "pg_admin", display_name: "Admin User", source: "pg_session" },
            policy: { kill_switch_engaged: false, max_tool_steps: 10, learning_mode: "manual", env_tenant_fields: [] },
            preferences: { minimize_to_tray: true, quit_on_close: false, desktop_notifications: true, timezone: "UTC", show_thinking: true, show_tools: true, show_matched_findings: true },
            branding: { app_title: "SOCLens", subtitle: "", logo_text: "SL", accent_color: "#5865f2", banner_text: "", banner_tone: "info" },
            settings: { llm_provider: "openai", llm_model: currentModel, custom_fields: { display_name: "Admin User" } },
            active_runs: [],
            configured_secrets: ["openai_api_key"],
            secret_sources: { openai_api_key: "db_admin" },
            db_controlled_count: 3,
            discovered_tenants: [],
            enabled_integrations: [],
            is_admin: true,
            caller_role: "admin",
          };
        case "get_structured_settings":
          structuredCalls += 1;
          return {
            categories: [{ id: "ai", label: "AI & LLM Settings" }],
            settings: [
              { key: "rf_llm_provider", category: "ai", label: "Default AI Provider", secret: false, value_type: "choice", value: "openai", configured: true, source: "db_admin", locked: true, db_controlled: true, description: "", choices: ["", "openai", "gemini"], scope: "admin", privileged: false },
              { key: "rf_llm_model", category: "ai", label: "Default AI / LLM Model", secret: false, value_type: "str", value: currentModel, configured: true, source: "db_admin", locked: true, db_controlled: true, description: "", choices: [], scope: "admin", privileged: false },
              { key: "openai_api_key", category: "ai", label: "OpenAI API Key", secret: true, value_type: "secret", value: "********", configured: true, source: "db_admin", locked: true, db_controlled: true, description: "", choices: [], scope: "admin", privileged: false },
            ],
            active_profile: "default",
            target_profile: "default",
            profiles: ["default"],
            settings_path: "/tmp/settings.json",
            encryption_summary: "OS Keystore",
            db_controlled_count: 3,
            db_backend: "postgres",
            user_credentials: [],
            enabled_integrations: [],
            is_admin: true,
            caller_role: "admin",
          };
        case "list_ai_models":
          return { default_provider: "openai", default_model: currentModel, provider_defaults: { openai: currentModel }, providers: [{ provider: "openai", configured: true, ok: true, models: ["gpt-4o-mini", "gpt-4o"] }] };
        case "list_swarm_accessible_models":
          return { models: [] };
        case "list_known_analysts":
          return [];
        case "list_alert_providers":
        case "list_personas":
        case "list_saved_commands":
        case "list_active_runs":
        case "list_knowledge":
        case "list_chat_skills":
        case "list_admin_controlled_settings":
          return [];
        default:
          return null;
      }
    });
  });

  it("reloads structured settings on remote settings_updated when clean, and preserves dirty edits", async () => {
    const user = (await import("@testing-library/user-event")).default.setup();
    render(<App />);
    const settingsBtn = await screen.findByRole("button", { name: /^Settings$/i });
    await user.click(settingsBtn);
    const aiBtn = await screen.findByTestId("settings-nav-ai_policy");
    await user.click(aiBtn);

    await screen.findByText(/Default Model & Provider/i);
    const initialCalls = structuredCalls;
    await waitFor(() => {
      expect(syncListeners.length).toBeGreaterThan(0);
    });

    currentModel = "gpt-4o";
    await act(async () => {
      for (const cb of syncListeners) {
        cb({ payload: { event_type: "settings_updated", scope_type: "settings", scope_id: "default", sub_id: "default" } });
      }
    });

    await waitFor(() => {
      expect(structuredCalls).toBeGreaterThan(initialCalls);
    });

    // Dirty edits in SettingsView must NOT be clobbered by incoming settings_updated events.
    const callsBeforeDirty = structuredCalls;
    const effortTrigger = screen.getByRole("combobox", { name: /AI Reasoning Effort/i });
    await user.click(effortTrigger);
    const highOption = await screen.findByRole("option", { name: "high" });
    await user.click(highOption);
    await screen.findByText(/1 unsaved change/i);

    currentModel = "gpt-4.1";
    await act(async () => {
      for (const cb of syncListeners) {
        cb({ payload: { event_type: "settings_updated", scope_type: "settings", scope_id: "default", sub_id: "default" } });
      }
    });
    expect(structuredCalls).toBe(callsBeforeDirty);
    expect(screen.getByText(/1 unsaved change/i)).toBeInTheDocument();
  });
});
