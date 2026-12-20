import { render, screen, fireEvent, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, it, expect, vi, beforeEach } from "vitest";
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

describe("SOCLens Restored Original UI (Tailwind + shadcn/ui)", () => {
  let killSwitch = false;
  let fixtures = createFixtures();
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

  beforeEach(() => {
    killSwitch = false;
    fixtures = createFixtures();
    chatMessages = {};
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
        return { analyst_theme: "default" };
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
  });

  it("renders 7-tab topbar, Sheet inspector drawer, Sigma Studio, and Settings", async () => {
    const user = userEvent.setup();
    render(<App />);

    await waitFor(() => {
      expect(screen.getByTitle("Hunt (Alt+1)")).toBeTruthy();
    });

    expect(screen.getByTitle("Queue (Alt+2)")).toBeTruthy();
    expect(screen.getByTitle("Threat (Alt+3)")).toBeTruthy();
    expect(screen.getByTitle("Knowledge (Alt+4)")).toBeTruthy();
    expect(screen.getByTitle("Swarm (Alt+5)")).toBeTruthy();
    expect(screen.queryByTestId("nav-tab-tools")).toBeNull();
    expect(screen.queryByTestId("nav-tab-settings")).toBeNull();
    expect(screen.getByTestId("statusbar-settings-btn")).toHaveAttribute(
      "title",
      "Open Settings overlay",
    );
    expect(screen.queryByTitle(/Admin/i)).toBeNull();
    expect(screen.queryByTitle(/Expanded Logs/i)).toBeNull();

    // Open Queue and click alert row to open inspector
    await user.click(screen.getByTestId("nav-tab-queue-chat"));
    await waitFor(() => {
      expect(screen.getByText("Encoded PowerShell Staging")).toBeTruthy();
    });
    await user.click(screen.getByText("Encoded PowerShell Staging"));
    await waitFor(() => {
      expect(screen.getByRole("region", { name: "Alert Details" })).toBeTruthy();
      expect(screen.getAllByText("ES-NOTABLE-4821").length).toBeGreaterThan(1);
      expect(screen.getByRole("tab", { name: "Details" })).toBeTruthy();
      expect(screen.getByRole("tab", { name: "AI Chat" })).toBeTruthy();
      expect(screen.getByRole("tab", { name: "Raw JSON" })).toBeTruthy();
    });

    await user.keyboard("{Escape}");

    // Switch to Knowledge -> Sigma Studio and transpile Sigma
    await user.click(screen.getByTestId("nav-tab-knowledge"));
    await user.click(await screen.findByRole("button", { name: /Sigma Studio/i }));
    await waitFor(() => {
      expect(screen.getByText("Transpile Rule")).toBeTruthy();
    });
    await user.click(screen.getByText("Transpile Rule"));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith(
        "sigma_transpile",
        expect.objectContaining({ yaml: expect.any(String) }),
      );
      expect(screen.getByText(/index=main Image=/i)).toBeTruthy();
    });

    // Open Settings overlay -> Integrations Hub -> Recorded Future
    await user.click(screen.getByTestId("statusbar-settings-btn"));
    expect(await screen.findByTestId("settings-overlay-dialog")).toBeTruthy();
    await user.click(await screen.findByTestId("settings-nav-integrations"));
    await user.click(within(await screen.findByTestId("integration-card-recorded_future")).getByRole("button"));
    await waitFor(() => {
      expect(screen.getByText(/Recorded Future API Token/i)).toBeTruthy();
    });
  });

  it("opens cmdk Command Palette on Ctrl+K and engages Kill Switch", async () => {
    const user = userEvent.setup();
    render(<App />);
    await waitFor(() => {
      expect(screen.getByTestId("nav-tab-free-chat")).toBeTruthy();
    });

    fireEvent.keyDown(window, { key: "k", ctrlKey: true });
    await waitFor(() => {
      expect(screen.getByRole("dialog", { name: "Command Palette" })).toBeTruthy();
    });

    await user.click(screen.getByText("Action: Toggle Emergency AI Kill Switch"));
    const confirmDialog = await screen.findByRole("dialog", {
      name: /Engage Global AI Kill Switch\?/i,
    });
    expect(mockInvoke).not.toHaveBeenCalledWith("set_kill_switch", expect.anything());
    await user.click(within(confirmDialog).getByRole("button", { name: "Engage Kill Switch" }));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("set_kill_switch", { engaged: true });
      expect(screen.getByText(/all outbound LLM calls are blocked/i)).toBeTruthy();
    });
  });

  it("verifies AI Threat Hunt dropdowns, Refresh Models, TRY ASKING chips, matched_findings, and Stop button", async () => {
    const user = userEvent.setup();
    activeRuns = [
      {
        run_id: "run_hunt_99",
        scope_type: "channel",
        scope_id: "ch_general_hunt",
        sub_id: "default",
        analyst: "alice",
      },
    ];
    chatMessages["channel:ch_general_hunt:default"] = [
      {
        id: "msg_1",
        scope_type: "channel",
        scope_id: "ch_general_hunt",
        sub_id: "default",
        role: "assistant",
        author: "SOCLens AI",
        content: "Observed encoded PowerShell execution.",
        thinking_steps: ["Querying Splunk ES notables"],
        tool_calls: [{ tool_name: "splunk_search", summary: "2 hits", status: "ok", duration_ms: 42 }],
        matched_findings: ["ES-NOTABLE-4821", "S1-THREAT-9012"],
        created_at: NOW_ISO,
      },
    ];

    render(<App />);
    const densityToggle = await screen.findByTestId("hunt-composer-density-toggle");
    await user.click(within(densityToggle).getByRole("button", { name: "Standard" }));
    const modelPopoverBtn = await screen.findByRole("button", {
      name: "Model and reasoning settings",
    });
    await user.click(modelPopoverBtn);

    expect(screen.getByLabelText("Provider")).toBeTruthy();
    expect(screen.getByLabelText("Model")).toBeTruthy();
    expect(screen.getByLabelText("Reasoning Effort")).toBeTruthy();

    // Refresh Models probes live models
    await user.click(screen.getByRole("button", { name: /Refresh Models/i }));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith(
        "list_ai_models",
        expect.objectContaining({ probe: true }),
      );
    });

    // TRY ASKING chips removed; composer supports / skills
    expect(screen.queryByRole("button", { name: /7d IOC Sweep/i })).toBeNull();
    const composer = screen.getByPlaceholderText(/Message hunt/i) as HTMLTextAreaElement;
    await user.type(composer, "/ioc 203.0.113.88");
    expect(composer.value).toContain("203.0.113.88");

    // matched_findings rendered in DualChat
    expect(screen.getByText("Matched Findings (2):")).toBeTruthy();
    expect(screen.getByText("ES-NOTABLE-4821")).toBeTruthy();

    // Stop button cancels active run
    await user.click(screen.getByRole("button", { name: /^Stop$/i }));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("stop_ai_run", { runId: "run_hunt_99" });
    });
  });

  it("verifies Queue & Closeout filters, Columns & View, Assign to Self, AI Chat dropdowns & matched_findings", async () => {
    const user = userEvent.setup();
    chatMessages["queue:alert_demo_1:default"] = [
      {
        id: "qmsg_1",
        scope_type: "queue",
        scope_id: "alert_demo_1",
        sub_id: "default",
        role: "assistant",
        author: "SOCLens AI",
        content: "Triaged notable alert.",
        thinking_steps: [],
        tool_calls: [],
        matched_findings: ["CORRELATED-HOST-042"],
        created_at: NOW_ISO,
      },
    ];

    render(<App />);
    await waitFor(() => expect(screen.getByTestId("nav-tab-queue-chat")).toBeTruthy());
    await user.click(screen.getByTestId("nav-tab-queue-chat"));

    // Open compact Filters popover & verify faceted checkboxes
    await user.click(await screen.findByRole("button", { name: /^Filters/i }));
    const filtersPopover = screen.getByTestId("queue-filters-popover");
    await waitFor(() => expect(within(filtersPopover).getByText("Site / Tenant")).toBeTruthy());
    expect(within(filtersPopover).getByText("AI Verdict")).toBeTruthy();
    expect(within(filtersPopover).getByLabelText("Timeframe")).toBeTruthy();

    // Filter by Site / Tenant and verify query token sync
    await user.click(within(filtersPopover).getByLabelText("contoso-prod"));
    expect(screen.getByText("Encoded PowerShell Staging")).toBeTruthy();
    expect(screen.queryByText("Suspicious LSASS Access")).toBeNull();

    // Display popover
    await user.click(screen.getByRole("button", { name: /Display/i }));
    expect(screen.getByText("Columns")).toBeTruthy();

    // Open inspector
    await user.click(screen.getByText("Encoded PowerShell Staging"));
    const dialog = await screen.findByRole("region", { name: "Alert Details" });
    await user.click(within(dialog).getByRole("button", { name: /Assign to Self/i }));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("assign_alert_to_self", { alertId: "alert_demo_1" });
    });

    // Switch to AI Chat tab in inspector & verify Plane model picker + matched_findings
    await user.click(within(dialog).getByRole("tab", { name: "AI Chat" }));
    await user.click(within(dialog).getByRole("button", { name: "Model and reasoning settings" }));
    expect(screen.getByLabelText("Provider")).toBeTruthy();
    expect(screen.getByLabelText("Model")).toBeTruthy();
    expect(screen.getByLabelText("Reasoning Effort")).toBeTruthy();
    expect(within(dialog).getByText("Matched Findings (1):")).toBeTruthy();
    expect(within(dialog).getByText("CORRELATED-HOST-042")).toBeTruthy();
  });

  it("verifies User Settings Health Strip, AI dropdowns, Database DSN controls, and no stale saveSettings clobber", async () => {
    const user = userEvent.setup();
    render(<App />);
    await waitFor(() => expect(screen.getByTestId("statusbar-settings-btn")).toBeTruthy());
    await user.click(screen.getByTestId("statusbar-settings-btn"));

    // Integrations Hub: connectors render
    await user.click(await screen.findByTestId("settings-nav-integrations"));
    await waitFor(() => {
      expect(screen.getByText("Splunk & Splunk ES")).toBeTruthy();
      expect(screen.getByText("SentinelOne EDR")).toBeTruthy();
      expect(screen.getByText("Recorded Future")).toBeTruthy();
    });

    // AI & LLM category: dropdowns + Refresh Models
    await user.click(screen.getByTestId("settings-nav-ai_policy"));
    await waitFor(() => {
      expect(screen.getByText(/Default AI Provider/i)).toBeTruthy();
      expect(screen.getByText(/Default AI \/ LLM Model/i)).toBeTruthy();
      expect(screen.getByText(/AI Reasoning Effort/i)).toBeTruthy();
    });
    await user.click(screen.getByRole("button", { name: /Refresh Models/i }));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith(
        "list_ai_models",
        expect.objectContaining({ probe: true }),
      );
    });

    // Change AI Reasoning Effort to trigger StickySaveBar and verify NO save_settings clobber
    await user.click(screen.getAllByText("medium")[0].closest("button")!);
    await user.click(await screen.findByRole("option", { name: "high" }));
    mockInvoke.mockClear();
    await user.click(screen.getByRole("button", { name: /Save Changes/i }));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith(
        "save_structured_settings",
        expect.objectContaining({ profile: "default" }),
      );
    });
    const calledSaveSettings = mockInvoke.mock.calls.some(([cmd]) => cmd === "save_settings");
    expect(calledSaveSettings).toBe(false);

    // Database category: Test DB Connection & Save & Apply
    await user.click(screen.getByTestId("settings-nav-database"));
    await waitFor(() => {
      expect(screen.getByText(/Database Connection & Backend/i)).toBeTruthy();
    });
    await user.click(screen.getByRole("button", { name: /Test DB Connection/i }));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith(
        "test_database_connection",
        expect.objectContaining({ dbBackend: "sqlite" }),
      );
    });
    await user.click(screen.getByRole("button", { name: /Save & Apply/i }));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith(
        "configure_database_backend",
        { postgresUrl: undefined },
      );
    });
  });

  it("verifies Admin sections inside Settings, AI Policy { payload } save, and Personas Studio", async () => {
    const user = userEvent.setup();
    render(<App />);
    await waitFor(() => expect(screen.getByTestId("statusbar-settings-btn")).toBeTruthy());
    await user.click(screen.getByTestId("statusbar-settings-btn"));

    for (const secId of [
      "integrations",
      "ai_policy",
      "personas",
      "database",
      "secret_manager",
      "network",
      "admin_locks",
      "branding",
      "diagnostics",
    ]) {
      expect(await screen.findByTestId(`settings-nav-${secId}`)).toBeTruthy();
    }

    // AI Policy & Tools
    await user.click(screen.getByTestId("settings-nav-ai_policy"));
    await waitFor(() => {
      expect(screen.getByText(/Allowlisted Read-Only Agent Tools/i)).toBeTruthy();
    });
    await user.click(screen.getByRole("button", { name: "Expand All" }));
    await user.click(screen.getByRole("switch", { name: "Allow tool splunk_search" }));
    await user.click(screen.getByRole("button", { name: /Save Changes/i }));
    await waitFor(() => {
      const saveCall = mockInvoke.mock.calls.find(([cmd]) => cmd === "save_settings");
      expect(saveCall).toBeTruthy();
      expect(Object.keys(saveCall?.[1] as Record<string, unknown>)).toEqual(["payload"]);
    });

    // Personas Studio
    await user.click(screen.getByTestId("settings-nav-personas"));
    await waitFor(() => expect(screen.getByText("Threat Hunter")).toBeTruthy());
    await user.click(screen.getByRole("button", { name: /Save Persona/i }));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith(
        "upsert_persona",
        expect.objectContaining({ persona: expect.objectContaining({ name: "Threat Hunter" }) }),
      );
    });
  });

  it("verifies Expanded Logs stream pills, dropdowns, export buttons, and Forensic Inspector", async () => {
    const user = userEvent.setup();
    render(<App />);
    await waitFor(() => expect(screen.getByTestId("statusbar-settings-btn")).toBeTruthy());
    await user.click(screen.getByTestId("statusbar-settings-btn"));
    await user.click(await screen.findByTestId("settings-nav-forensic_logs"));

    await waitFor(() => {
      expect(screen.getByRole("button", { name: /All Streams \(2\)/i })).toBeTruthy();
    });
    expect(screen.getByRole("button", { name: /AI Audit/i })).toBeTruthy();
    expect(screen.getByRole("button", { name: /UI Audit/i })).toBeTruthy();
    expect(screen.getByRole("button", { name: /Runtime/i })).toBeTruthy();
    expect(screen.getByRole("button", { name: /API Errors/i })).toBeTruthy();
    expect(screen.getByRole("button", { name: /HTTP Wire/i })).toBeTruthy();

    expect(screen.getByLabelText("Level")).toBeTruthy();
    expect(screen.getByLabelText("Event Type")).toBeTruthy();
    expect(screen.getByLabelText("Service / Module")).toBeTruthy();
    expect(screen.getByRole("button", { name: /Export \.jsonl/i })).toBeTruthy();
    expect(screen.getByRole("button", { name: /Export OCSF/i })).toBeTruthy();

    expect(screen.getByText(/Forensic Inspector —/i)).toBeTruthy();
    expect(screen.getByRole("tab", { name: /Overview & Provenance/i })).toBeTruthy();
    expect(screen.getByRole("tab", { name: /Detail & Payload/i })).toBeTruthy();
    expect(screen.getByRole("tab", { name: /Raw JSON/i })).toBeTruthy();
  });

  it("verifies Knowledge governance bar, Per-Tenant overview, + Teach modal, and Inspector", async () => {
    const user = userEvent.setup();
    render(<App />);
    await waitFor(() => expect(screen.getByTitle("Knowledge (Alt+4)")).toBeTruthy());
    await user.click(screen.getByTitle("Knowledge (Alt+4)"));

    await waitFor(() => {
      expect(screen.getByRole("button", { name: /Learning Policy/i })).toBeTruthy();
    });
    expect(screen.getByRole("tab", { name: /Splunk Telemetry/i })).toBeTruthy();
    await user.click(screen.getByRole("tab", { name: /AI Lessons/i }));
    expect(await screen.findByText(/^Knowledge Inspector/)).toBeTruthy();

    // Open compact Learning Policy drawer to verify Manual-Only Learning & Frozen Prefix
    await user.click(screen.getByRole("button", { name: /Learning Policy/i }));
    const policyDrawer = await screen.findByRole("dialog", { name: /Learning Policy/i });
    expect(within(policyDrawer).getByText(/Manual-Only Learning Active/i)).toBeTruthy();
    expect(within(policyDrawer).getByText(/Frozen Prefix Budget/i)).toBeTruthy();
    await user.click(within(policyDrawer).getByRole("button", { name: /Close drawer/i }));

    // Open Teach Lesson modal & submit
    await user.click(screen.getByRole("button", { name: /Teach Lesson/i }));
    const modal = await screen.findByRole("dialog", { name: /Teach SOC Institutional Knowledge/i });
    await user.type(within(modal).getByPlaceholderText(/e\.g\. ACME-CORP/i), "contoso-prod");
    await user.type(
      within(modal).getByPlaceholderText(/e\.g\. Approved Qualys Scanner/i),
      "Authorized Backup Job",
    );
    await user.type(
      within(modal).getByPlaceholderText(/Describe exact host\/IP\/account/i),
      "SVC-BACKUP-01 runs at 02:00Z on SRV-BACKUP-01.example.com.",
    );
    await user.click(within(modal).getByRole("button", { name: /Save Knowledge Lesson/i }));

    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith(
        "add_knowledge_entry",
        expect.objectContaining({
          tenantId: "contoso-prod",
          title: "Authorized Backup Job",
        }),
      );
    });
  });

  it("regression: Admin Settings + Profile loads the newly created profile (not workspace slug 'default')", async () => {
    const user = userEvent.setup();
    const baseImpl = mockInvoke.getMockImplementation()!;
    mockInvoke.mockImplementation(async (cmd: string, args?: Record<string, unknown>) => {
      if (cmd === "switch_or_create_profile") {
        return buildBootstrapState();
      }
      return baseImpl(cmd, args);
    });
    render(<App />);
    await waitFor(() => expect(screen.getByTestId("statusbar-settings-btn")).toBeTruthy());
    await user.click(screen.getByTestId("statusbar-settings-btn"));

    await user.click(await screen.findByTestId("settings-nav-profiles"));
    await waitFor(() => {
      expect(screen.getByPlaceholderText("New profile name...")).toBeTruthy();
    });

    mockInvoke.mockClear();
    await user.type(screen.getByPlaceholderText("New profile name..."), "incident-ops");
    await user.click(screen.getByRole("button", { name: /^Create$/i }));

    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("switch_or_create_profile", {
        profile: "incident-ops",
      });
    });
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("get_structured_settings", {
        profile: "incident-ops",
      });
    });
  });

  it("regression: AiSettingsSection keeps custom model input mounted when clearing an existing custom model", async () => {
    const user = userEvent.setup();
    const baseImpl = mockInvoke.getMockImplementation()!;
    mockInvoke.mockImplementation(async (cmd: string, args?: Record<string, unknown>) => {
      const res = await baseImpl(cmd, args);
      if (cmd === "get_structured_settings" && res && typeof res === "object") {
        const typed = res as { settings: Array<Record<string, unknown>> };
        typed.settings = typed.settings.map((s) =>
          s.key === "rf_llm_model" ? { ...s, value: "custom-override-model" } : s,
        );
      }
      return res;
    });

    render(<App />);
    await waitFor(() => expect(screen.getByTestId("statusbar-settings-btn")).toBeTruthy());
    await user.click(screen.getByTestId("statusbar-settings-btn"));
    await user.click(await screen.findByTestId("settings-nav-ai_policy"));

    const customInput = await screen.findByPlaceholderText(/Enter custom model identifier/i);
    await user.clear(customInput);
    expect(screen.getByPlaceholderText(/Enter custom model identifier/i)).toBeTruthy();
    await user.type(screen.getByPlaceholderText(/Enter custom model identifier/i), "gpt-4.1-custom");

    await user.click(screen.getByRole("button", { name: /Save Changes/i }));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith(
        "save_structured_settings",
        expect.objectContaining({
          updates: expect.objectContaining({ rf_llm_model: "gpt-4.1-custom" }),
        }),
      );
    });
  });

  it("regression: DatabaseSettingsSection preserves masked db_dsn ('********') on Save & Apply", async () => {
    const user = userEvent.setup();
    const baseImpl = mockInvoke.getMockImplementation()!;
    mockInvoke.mockImplementation(async (cmd: string, args?: Record<string, unknown>) => {
      const res = await baseImpl(cmd, args);
      if (cmd === "get_structured_settings" && res && typeof res === "object") {
        const typed = res as { settings: Array<Record<string, unknown>> };
        typed.settings = typed.settings.map((s) => {
          if (s.key === "db_backend") return { ...s, value: "postgres" };
          if (s.key === "db_dsn") return { ...s, value: "********", configured: true };
          return s;
        });
      }
      return res;
    });

    render(<App />);
    await waitFor(() => expect(screen.getByTestId("statusbar-settings-btn")).toBeTruthy());
    await user.click(screen.getByTestId("statusbar-settings-btn"));
    await user.click(await screen.findByTestId("settings-nav-database"));

    await waitFor(() => {
      expect(screen.getByText(/Database Connection & Backend/i)).toBeTruthy();
    });

    mockInvoke.mockClear();
    await user.click(screen.getByRole("button", { name: /Save & Apply/i }));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith(
        "save_structured_settings",
        expect.objectContaining({
          updates: expect.objectContaining({ db_backend: "postgres", db_dsn: "********" }),
        }),
      );
    });
    expect(mockInvoke).not.toHaveBeenCalledWith(
      "configure_database_backend",
      expect.objectContaining({ postgresUrl: "********" }),
    );
  });

  it("DatabaseSettingsSection sends postgresUrl: undefined on Test DB Connection when db_dsn is masked '********'", async () => {
    const user = userEvent.setup();
    const baseImpl = mockInvoke.getMockImplementation()!;
    mockInvoke.mockImplementation(async (cmd: string, args?: Record<string, unknown>) => {
      const res = await baseImpl(cmd, args);
      if (cmd === "get_structured_settings" && res && typeof res === "object") {
        const typed = res as { settings: Array<Record<string, unknown>> };
        typed.settings = typed.settings.map((s) => {
          if (s.key === "db_backend") return { ...s, value: "postgres" };
          if (s.key === "db_dsn") return { ...s, value: "********", configured: true };
          return s;
        });
      }
      return res;
    });

    render(<App />);
    await waitFor(() => expect(screen.getByTestId("statusbar-settings-btn")).toBeTruthy());
    await user.click(screen.getByTestId("statusbar-settings-btn"));
    await user.click(await screen.findByTestId("settings-nav-database"));

    await waitFor(() => {
      expect(screen.getByText("Active: Team PostgreSQL")).toBeTruthy();
    });

    mockInvoke.mockClear();
    await user.click(screen.getByRole("button", { name: /Test DB Connection/i }));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("test_database_connection", {
        dbBackend: "postgres",
        postgresUrl: undefined,
      });
    });
  });
});
