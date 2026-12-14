import type { Mock } from "vitest";
import { makeRoleElevationStatus, makeUnlockedAuthStatus } from "./authTestFixtures";

export const NOW_ISO = new Date().toISOString();

function createFixtures() {
  const channels = [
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
  ];

  const queueItems = [
    {
      id: "alert_demo_1",
      workspace_id: "ws_default",
      source: "splunk_es",
      external_id: "ES-NOTABLE-4821",
      title: "Encoded PowerShell Staging",
      severity: "high",
      status: "new",
      disposition: "undetermined",
      assignee: "",
      tenant_id: "contoso-prod",
      entities: ["win-wks-042.contoso.example", "203.0.113.88"],
      summary: "winword.exe spawned powershell.exe",
      raw_json: { host: "win-wks-042.contoso.example" },
      occurred_at: NOW_ISO,
      updated_at: NOW_ISO,
      unread: true,
    },
    {
      id: "alert_demo_2",
      workspace_id: "ws_default",
      source: "sentinel_one",
      external_id: "S1-THREAT-9012",
      title: "Suspicious LSASS Access",
      severity: "critical",
      status: "in_progress",
      disposition: "true_positive",
      assignee: "alice",
      tenant_id: "fabrikam-eu",
      entities: ["srv-dc-01.fabrikam.example"],
      summary: "Credential dumping tool attempted handle open on lsass.exe",
      raw_json: { host: "srv-dc-01.fabrikam.example" },
      occurred_at: NOW_ISO,
      updated_at: NOW_ISO,
      unread: false,
    },
  ];

  const personas = [
    {
      id: "persona_hunter",
      name: "Threat Hunter",
      handle: "threat-hunter",
      role_title: "Tier-3 Threat Hunter",
      system_prompt: "Hunt IOCs systematically across Splunk and S1.",
      avatar_badge: "TH",
    },
  ];

  const knowledgeEntries = [
    {
      id: "lrn_1",
      tenant_id: "contoso-prod",
      tenant_field: "tenant",
      tenant_scope: "tenant",
      category: "benign_tool",
      title: "Authorized Qualys Scanner",
      lesson: "Scanner 198.51.100.10 executes nightly vulnerability sweeps at 02:00Z.",
      status: "approved",
      source: "manual_ui",
      tags: ["scanner", "baseline"],
      created_at: NOW_ISO,
    },
    {
      id: "lrn_2",
      tenant_id: "fabrikam-eu",
      tenant_field: "tenant",
      tenant_scope: "tenant",
      category: "triage_runbook",
      title: "Fabrikam DC Containment Rule",
      lesson: "Escalate any LSASS dump on srv-dc-* immediately to Tier-3.",
      status: "pending",
      source: "chat_learning",
      tags: ["lsass", "escalation"],
      created_at: NOW_ISO,
    },
  ];

  const auditLogs = [
    {
      id: "aud_1",
      actor: "alice",
      action: "ai.chat.turn",
      target: "run_active_001",
      status: "ok",
      detail: "Completed threat hunt sweep for 203.0.113.88",
      created_at: NOW_ISO,
    },
    {
      id: "aud_2",
      actor: "system",
      action: "spl.guard.blocked",
      target: "run_active_002",
      status: "blocked",
      detail: "Blocked mutating SPL command | delete",
      created_at: NOW_ISO,
    },
  ];

  return { channels, queueItems, personas, knowledgeEntries, auditLogs };
}

export function setupAppMock(mockInvoke: Mock) {
  window.localStorage.clear();
  mockInvoke.mockReset();
  let killSwitch = false;
  const fixtures = createFixtures();
  let chatMessages: Record<string, unknown[]> = {};
  let liveStates: Record<string, unknown[]> = {};
  let activeRuns: unknown[] = [];
  let currentDbBackend = "sqlite";

  function buildBootstrapState() {
    return {
      workspaces: [
        { id: "ws_default", name: "Default SOC", slug: "default", backend: currentDbBackend, description: "" },
      ],
      active_workspace: {
        id: "ws_default",
        name: "Default SOC",
        slug: "default",
        backend: currentDbBackend,
        description: "",
      },
      channels: fixtures.channels,
      queue_items: fixtures.queueItems,
      identity: { analyst_id: "alice", display_name: "alice", source: "os_auto" },
      policy: {
        kill_switch_engaged: killSwitch,
        max_tool_steps: 6,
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
        splunk_verify_ssl: true,
        splunk_ca_bundle: "",
        s1_base_url: "https://s1.example.com",
        s1_verify_ssl: true,
        rf_base_url: "https://rf.example.com",
        llm_provider: "openai",
        llm_base_url: "https://openai.example.com/v1",
        llm_model: "gpt-4.1",
        copilot_transport: "graph",
        copilot_tenant_id: "",
        copilot_client_id: "",
        pam_provider: "none",
        pam_url: "",
        pam_mount: "secret",
        custom_fields: {},
      },
      active_runs: activeRuns,
      is_admin: true,
    };
  }
    liveStates = {};
    activeRuns = [];
    currentDbBackend = "sqlite";

    mockInvoke.mockReset();
    mockInvoke.mockImplementation(async (cmd: string, args?: Record<string, unknown>) => {
      if (cmd === "set_kill_switch") {
        killSwitch = Boolean(args?.engaged);
        return killSwitch;
      }
      if (cmd === "get_ui_prefs") {
        return { analyst_theme: "default", nav_layout: "horizontal" };
      }
      if (cmd === "save_ui_prefs") {
        return null;
      }
      if (cmd === "get_auth_status") {
        return makeUnlockedAuthStatus();
      }
      if (cmd === "get_role_elevation_status") {
        return makeRoleElevationStatus();
      }
      if (cmd === "get_bootstrap_state") {
        return buildBootstrapState();
      }
      if (cmd === "get_chat_messages") {
        const key = `${args?.scopeType}:${args?.scopeId}:${args?.subId}`;
        return chatMessages[key] ?? [];
      }
      if (cmd === "get_live_chat_states") {
        const key = `${args?.scopeType}:${args?.scopeId}:${args?.subId}`;
        return liveStates[key] ?? [];
      }
      if (cmd === "list_active_runs") {
        return activeRuns;
      }
      if (cmd === "stop_ai_run") {
        activeRuns = [];
        return true;
      }
      if (cmd === "list_personas") {
        return fixtures.personas;
      }
      if (cmd === "upsert_persona") {
        const p = args?.persona as (typeof fixtures.personas)[number];
        const saved = { ...p, id: p.id || "persona_custom_1" };
        fixtures.personas = [...fixtures.personas.filter((x) => x.id !== saved.id), saved];
        return saved;
      }
      if (cmd === "list_ai_models") {
        return {
          default_provider: "openai",
          default_model: "gpt-4.1",
          provider_defaults: { openai: "gpt-4.1", anthropic: "claude-sonnet-4-20250514", ollama: "llama3.1:8b" },
          providers: [
            { provider: "openai", ok: true, models: ["gpt-4.1", "gpt-4o", "o3-mini"], base_url: "https://openai.example.com/v1" },
            { provider: "anthropic", ok: true, models: ["claude-sonnet-4-20250514"], base_url: "https://anthropic.example.com" },
            { provider: "ollama", ok: true, models: ["llama3.1:8b", "qwen2.5:14b"], base_url: "http://127.0.0.1:11434" },
          ],
        };
      }
      if (cmd === "test_connector_health") {
        return [
          { id: "recorded_future", label: "Recorded Future", status: "configured", ok: true, detail: "RF API token configured" },
          { id: "splunk", label: "Splunk Core", status: "configured", ok: true, detail: "https://splunk.example.com:8089" },
          { id: "splunk_es", label: "Splunk ES", status: "configured", ok: true, detail: "ES notables ready" },
          { id: "sentinelone", label: "SentinelOne", status: "configured", ok: true, detail: "https://s1.example.com" },
          { id: "database", label: "Database", status: "healthy", ok: true, detail: `${currentDbBackend} active pool` },
          { id: "ai", label: "LLM Provider", status: "configured", ok: true, detail: "openai/gpt-4.1" },
        ];
      }
      if (cmd === "test_database_connection") {
        return {
          ok: true,
          dialect: String(args?.dbBackend || "sqlite"),
          detail: "PostgreSQL connection verified (mock).",
        };
      }
      if (cmd === "configure_database_backend") {
        currentDbBackend = args?.postgresUrl ? "postgres" : "sqlite";
        return args?.postgresUrl
          ? "PostgreSQL verified & saved."
          : "Reverted to local-first SQLite backend.";
      }
      if (cmd === "save_structured_settings") {
        const updates = (args?.updates as Record<string, string>) || {};
        if (updates.db_backend) currentDbBackend = updates.db_backend;
        return buildBootstrapState();
      }
      if (cmd === "save_settings") {
        return buildBootstrapState();
      }
      if (cmd === "list_knowledge") {
        const statusFilter = args?.statusFilter as string | undefined;
        return statusFilter
          ? fixtures.knowledgeEntries.filter((e) => e.status === statusFilter)
          : fixtures.knowledgeEntries;
      }
      if (cmd === "add_knowledge_entry") {
        const entry = {
          id: `lrn_${fixtures.knowledgeEntries.length + 1}`,
          tenant_id: String(args?.tenantId || "global"),
          tenant_field: String(args?.tenantField || "tenant"),
          tenant_scope: args?.tenantId === "global" ? "global" : "tenant",
          category: String(args?.category || "environment_fact"),
          title: String(args?.title || "Untitled"),
          lesson: String(args?.lesson || ""),
          status: String(args?.status || "pending"),
          source: "manual_ui",
          tags: (args?.tags as string[]) || [],
          created_at: NOW_ISO,
        };
        fixtures.knowledgeEntries = [entry, ...fixtures.knowledgeEntries];
        return entry;
      }
      if (cmd === "list_audit_logs") {
        return fixtures.auditLogs;
      }
      if (cmd === "list_sigma_library") {
        return [];
      }
      if (cmd === "assign_alert_to_self") {
        const id = String(args?.alertId);
        fixtures.queueItems = fixtures.queueItems.map((q) =>
          q.id === id ? { ...q, assignee: "alice" } : q,
        );
        return fixtures.queueItems.find((q) => q.id === id) ?? null;
      }
      if (cmd === "get_alert_threads") {
        return [
          {
            id: "default",
            alert_id: String(args?.alertId || "alert_demo_1"),
            title: "Initial Triage",
            created_by: "system",
            created_at: NOW_ISO,
          },
        ];
      }
      if (cmd === "sigma_validation_targets") {
        return [];
      }
      if (cmd === "sigma_transpile") {
        return {
          rule_title: "Suspicious Encoded PowerShell Execution",
          rule_id: "9f3c1e72",
          results: [
            {
              target: "spl",
              query: 'index=main Image="*\\\\powershell.exe"',
              warnings: [],
              error: null,
            },
          ],
        };
      }
      if (cmd === "convert_sigma") {
        return [
          {
            title: "Suspicious Encoded PowerShell Execution",
            rule_id: "9f3c1e72",
            level: "high",
            status: "test",
            mitre_tags: ["attack.execution"],
            logsource_summary: "windows / process_creation",
            spl: 'index=main Image="*\\\\powershell.exe"',
            cim_tstats: "| tstats count from datamodel=Endpoint.Processes",
            savedsearch_stanza: "[SOCLens - Suspicious Encoded PowerShell]",
            s1ql: 'src.process.name endswith "powershell.exe"',
            warnings: [],
          },
        ];
      }
      if (cmd === "get_structured_settings") {
        return {
          categories: [
            { id: "recorded_future", label: "Recorded Future" },
            { id: "splunk", label: "Splunk" },
            { id: "ai", label: "AI & LLM" },
            { id: "database", label: "Database" },
          ],
          settings: [
            {
              key: "rf_api_token",
              category: "recorded_future",
              label: "Recorded Future API Token",
              secret: true,
              value_type: "string",
              value: "••••••",
              configured: true,
              source: "settings.json",
              description: "API token",
              choices: [],
            },
            {
              key: "rf_llm_provider",
              category: "ai",
              label: "Default LLM Provider",
              secret: false,
              value_type: "string",
              value: "openai",
              configured: true,
              source: "settings.json",
              description: "Default AI provider",
              choices: [],
            },
            {
              key: "rf_llm_model",
              category: "ai",
              label: "Default LLM Model",
              secret: false,
              value_type: "string",
              value: "gpt-4.1",
              configured: true,
              source: "settings.json",
              description: "Default AI model",
              choices: [],
            },
            {
              key: "rf_llm_reasoning_effort",
              category: "ai",
              label: "AI Reasoning Effort",
              secret: false,
              value_type: "string",
              value: "medium",
              configured: true,
              source: "settings.json",
              description: "Reasoning effort",
              choices: ["", "low", "medium", "high"],
            },
            {
              key: "db_backend",
              category: "database",
              label: "Database Backend",
              secret: false,
              value_type: "string",
              value: currentDbBackend,
              configured: true,
              source: "settings.json",
              description: "Database dialect",
              choices: ["sqlite", "postgres"],
            },
            {
              key: "db_dsn",
              category: "database",
              label: "PostgreSQL DSN",
              secret: true,
              value_type: "string",
              value: "",
              configured: false,
              source: "default",
              description: "PostgreSQL connection URI",
              choices: [],
            },
          ],
          active_profile: "default",
          target_profile: "default",
          profiles: ["default"],
          settings_path: "/home/analyst/.config/soclens/settings.json",
          encryption_summary: "AES-256-GCM-SIV | local_keyfile",
        };
      }
      return null;
    });
  return {
    buildBootstrapState,
    chatMessages,
    setActiveRuns: (runs: unknown[]) => {
      activeRuns = runs;
    },
  };
}
