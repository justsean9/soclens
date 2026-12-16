import type { Mock } from "vitest";
import { FALLBACK_TOOL_CATALOG } from "../../lib/toolCatalog";
import type { BootstrapState, SanitizedSettingItem, StructuredSettingsPayload } from "../../types";
import { makeRoleElevationStatus, makeUnlockedAuthStatus } from "./authTestFixtures";

export function makeBootstrap(isAdmin?: boolean): BootstrapState {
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

export function makeStructuredSettings(isAdmin = true): StructuredSettingsPayload {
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

export function setupSettingsRbacMock(mockInvoke: Mock, isAdmin?: boolean) {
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
