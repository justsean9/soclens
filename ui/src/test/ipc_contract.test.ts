import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { Channel } from "@tauri-apps/api/core";
import { ipcListen, soclensApi } from "../ipc/client";
import {
  deleteSavedCommand,
  listSavedCommands,
  recordSavedCommandUse,
  saveSavedCommand,
} from "../ipc/savedCommandsApi";
import type {
  AIPolicyConfig,
  AppPreferences,
  ConnectorSettings,
  CustomProviderConfig,
  Persona,
  QueueUiPrefs,
  SigmaConversionProfile,
  UiBranding,
} from "../types";

describe("Tauri v2 IPC Contract (soclensApi -> window.__TAURI_INTERNALS__.invoke)", () => {
  const invokeSpy = vi.fn();
  const transformCallbackSpy = vi.fn(() => 42);
  const unregisterCallbackSpy = vi.fn();
  const unregisterListenerSpy = vi.fn();

  beforeEach(() => {
    invokeSpy.mockReset();
    invokeSpy.mockResolvedValue({});
    transformCallbackSpy.mockClear();
    unregisterCallbackSpy.mockClear();
    unregisterListenerSpy.mockClear();

    Object.defineProperty(window, "__TAURI_INTERNALS__", {
      configurable: true,
      writable: true,
      value: {
        invoke: invokeSpy,
        transformCallback: transformCallbackSpy,
        unregisterCallback: unregisterCallbackSpy,
      },
    });
    Object.defineProperty(window, "__TAURI_EVENT_PLUGIN_INTERNALS__", {
      configurable: true,
      writable: true,
      value: {
        unregisterListener: unregisterListenerSpy,
      },
    });
  });

  afterEach(() => {
    delete (window as unknown as Record<string, unknown>).__TAURI_INTERNALS__;
    delete (window as unknown as Record<string, unknown>).__TAURI_EVENT_PLUGIN_INTERNALS__;
  });

  const sampleSettings: ConnectorSettings = {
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
    pam_provider: "vault",
    pam_url: "https://vault.example.com:8200",
    pam_mount: "secret",
    custom_fields: {},
  };

  const samplePolicy: AIPolicyConfig = {
    kill_switch_engaged: false,
    max_tool_steps: 12,
    learning_mode: "manual",
    env_tenant_fields: ["tenant", "customer"],
    disabled_tools: ["splunk_search"],
    max_identical_tool_calls: 2,
    max_same_tool_failures: 10,
  };

  const samplePrefs: AppPreferences = {
    minimize_to_tray: true,
    quit_on_close: false,
    desktop_notifications: true,
    timezone: "America/New_York",
    manual_analyst_id: "alice",
    show_thinking: true,
    show_tools: true,
    show_matched_findings: true,
  };

  const sampleBranding: UiBranding = {
    app_title: "SOCLens",
    subtitle: "Native",
    logo_text: "SL",
    accent_color: "#5865f2",
    banner_text: "",
    banner_tone: "info",
  };

  const sampleSigmaProfile: SigmaConversionProfile = {
    name: "default",
    pipeline: "splunk_cim",
    index_map: { process_creation: "endpoint" },
    default_index: "main",
    index_override: null,
    sourcetype_map: {},
    field_map: {},
    table_fields: ["_time", "host", "user"],
    suppress_fields: ["host"],
    tenant_field: "tenant",
    cron_schedule: "*/15 * * * *",
    earliest_time: "-15m",
    latest_time: "now",
    suppress_period: "1h",
    stanza_prefix: "SOCLens - ",
    security_domain: "endpoint",
    split_by_index: false,
  };

  it("wraps saveSettings argument strictly under { payload } and NOT unwrapped", async () => {
    const payload = {
      settings: sampleSettings,
      policy: samplePolicy,
      preferences: samplePrefs,
      branding: sampleBranding,
      secrets: { rf_token: "test-placeholder-token" },
      vaultPassphrase: "local-test-passphrase",
    };

    await soclensApi.saveSettings(payload);

    expect(invokeSpy).toHaveBeenCalledTimes(1);
    const [cmd, args] = invokeSpy.mock.calls[0];
    expect(cmd).toBe("save_settings");
    expect(Object.keys(args)).toEqual(["payload"]);
    expect(args).toEqual({ payload });
    expect(args).not.toHaveProperty("settings");
    expect(args).not.toHaveProperty("policy");
  });

  it("sends exact camelCase keys for structured settings, profiles, and UI prefs", async () => {
    await soclensApi.getStructuredSettings("prod");
    await soclensApi.saveStructuredSettings(
      "prod",
      { rf_llm_provider: "anthropic", db_backend: "postgres" },
      ["old_key"],
    );
    await soclensApi.switchOrCreateProfile("staging");
    await soclensApi.importSettingsFromPath("/tmp/settings.example.json");
    await soclensApi.saveUiPrefs("github-light");
    await soclensApi.getUiPrefs();

    expect(invokeSpy.mock.calls).toEqual([
      ["get_structured_settings", { profile: "prod" }, undefined],
      [
        "save_structured_settings",
        {
          profile: "prod",
          updates: { rf_llm_provider: "anthropic", db_backend: "postgres" },
          clearKeys: ["old_key"],
        },
        undefined,
      ],
      ["switch_or_create_profile", { profile: "staging" }, undefined],
      ["import_settings_from_path", { path: "/tmp/settings.example.json" }, undefined],
      ["save_ui_prefs", { themeId: "github-light" }, undefined],
      ["get_ui_prefs", {}, undefined],
    ]);
  });

  it("sends exact camelCase keys for database backend & connection testing", async () => {
    await soclensApi.configureDatabaseBackend("postgres://soclens:pw@db.example.com:5432/soclens");
    await soclensApi.configureDatabaseBackend(undefined);
    await soclensApi.testDatabaseConnection(
      "postgres://soclens:pw@db.example.com:5432/soclens",
      "postgres",
    );

    expect(invokeSpy.mock.calls).toEqual([
      [
        "configure_database_backend",
        { postgresUrl: "postgres://soclens:pw@db.example.com:5432/soclens" },
        undefined,
      ],
      ["configure_database_backend", { postgresUrl: undefined }, undefined],
      [
        "test_database_connection",
        {
          postgresUrl: "postgres://soclens:pw@db.example.com:5432/soclens",
          dbBackend: "postgres",
        },
        undefined,
      ],
    ]);
  });

  it("sends exact camelCase keys for dual-chat, overrides, runs, and presence", async () => {
    await soclensApi.getBootstrapState();
    await soclensApi.createChannel("Threat Hunt #2", "hunt_channel", "7d IOC sweep", true);
    await soclensApi.getChatMessages("channel", "ch_1", "default");
    await soclensApi.getLiveChatStates("queue", "alert_1", "thr_1");
    await soclensApi.sendChatMessage(
      "queue",
      "alert_1",
      "thr_1",
      "Investigate PowerShell",
      "contoso-prod",
      "Base prompt",
      {
        providerOverride: "anthropic",
        modelOverride: "claude-sonnet-4-20250514",
        reasoningEffort: "high",
        enableTools: false,
        personaPrompt: "Override persona prompt",
      },
    );
    await soclensApi.updateTypingPresence("channel", "ch_1", "default", true);
    await soclensApi.setKillSwitch(true);
    await soclensApi.stopAiRun("run_abc123");
    await soclensApi.listActiveRuns();

    expect(invokeSpy.mock.calls).toEqual([
      ["get_bootstrap_state", {}, undefined],
      [
        "create_channel",
        { name: "Threat Hunt #2", kind: "hunt_channel", topic: "7d IOC sweep", isShared: true },
        undefined,
      ],
      ["get_chat_messages", { scopeType: "channel", scopeId: "ch_1", subId: "default" }, undefined],
      ["get_live_chat_states", { scopeType: "queue", scopeId: "alert_1", subId: "thr_1" }, undefined],
      [
        "send_chat_message",
        {
          scopeType: "queue",
          scopeId: "alert_1",
          subId: "thr_1",
          prompt: "Investigate PowerShell",
          tenantId: "contoso-prod",
          personaPrompt: "Override persona prompt",
          providerOverride: "anthropic",
          modelOverride: "claude-sonnet-4-20250514",
          reasoningEffort: "high",
          enableTools: false,
        },
        undefined,
      ],
      [
        "update_typing_presence",
        { scopeType: "channel", scopeId: "ch_1", subId: "default", active: true },
        undefined,
      ],
      ["set_kill_switch", { engaged: true }, undefined],
      ["stop_ai_run", { runId: "run_abc123" }, undefined],
      ["list_active_runs", {}, undefined],
    ]);
  });

  it("sends exact camelCase keys for queue, sigma, OSINT, PAM, OAuth, AI models, personas, knowledge & logs", async () => {
    const persona: Persona = {
      id: "persona_hunter",
      name: "Threat Hunter",
      handle: "threat-hunter",
      role_title: "Tier-3 Hunter",
      system_prompt: "Pivot across Splunk and S1",
      avatar_badge: "TH",
    };

    await soclensApi.listQueueItems();
    await soclensApi.assignAlertToSelf("alert_demo_1");
    await soclensApi.getAlertThreads("alert_demo_1");
    await soclensApi.createAlertThread("alert_demo_1", "Deep Dive");
    await soclensApi.closeoutAlert("alert_demo_1", "closed", "true_positive", "Confirmed incident");
    await soclensApi.convertSigma("title: Test", sampleSigmaProfile);
    await soclensApi.listSigmaLibrary();
    await soclensApi.scanSigmaFolder("/rules/sigma");
    await soclensApi.exportSigmaBulk("/rules/sigma", "/out/splunk", sampleSigmaProfile);
    await soclensApi.dryRunSplunkQuery("index=main | stats count");
    await soclensApi.lookupIocIntel("203.0.113.42");
    await soclensApi.getOsintFeedCatalog();
    await soclensApi.openOsintExternalUrl("https://osint.example.com/host/1.1.1.1");
    await soclensApi.syncConnectorsNow();
    await soclensApi.hydratePamSecrets(
      "hashicorp_vault",
      "https://vault.example.com:8200",
      "tok-placeholder",
      "secret/data/soclens",
      false,
    );
    await soclensApi.startCopilotOauth("tenant-uuid-example", "client-uuid-example");
    await soclensApi.listAiModels("openai", "https://openai.example.com/v1", true);
    await soclensApi.listSwarmAccessibleModels(true);
    await soclensApi.testConnectorHealth();
    await soclensApi.listPersonas();
    await soclensApi.upsertPersona(persona);
    await soclensApi.listKnowledge("contoso-prod", "pending");
    await soclensApi.addKnowledgeEntry({
      tenantId: "contoso-prod",
      tenantField: "tenant",
      category: "benign_tool",
      title: "Authorized Vulnerability Scanner",
      lesson: "Scanner 198.51.100.10 runs nightly at 02:00Z.",
      tags: ["scanner", "baseline"],
      status: "approved",
    });
    await soclensApi.reviewKnowledgeItem("lrn_123", "approved");
    await soclensApi.listAuditLogs();

    expect(invokeSpy.mock.calls).toEqual([
      ["list_queue_items", {}, undefined],
      ["assign_alert_to_self", { alertId: "alert_demo_1" }, undefined],
      ["get_alert_threads", { alertId: "alert_demo_1" }, undefined],
      ["create_alert_thread", { alertId: "alert_demo_1", title: "Deep Dive" }, undefined],
      [
        "closeout_alert",
        {
          alertId: "alert_demo_1",
          status: "closed",
          disposition: "true_positive",
          comment: "Confirmed incident",
        },
        undefined,
      ],
      ["convert_sigma", { yaml: "title: Test", profile: sampleSigmaProfile }, undefined],
      ["list_sigma_library", {}, undefined],
      ["scan_sigma_folder", { folderPath: "/rules/sigma" }, undefined],
      [
        "export_sigma_bulk",
        { inputDir: "/rules/sigma", outputDir: "/out/splunk", profile: sampleSigmaProfile },
        undefined,
      ],
      ["dry_run_splunk_query", { spl: "index=main | stats count" }, undefined],
      ["lookup_ioc_intel", { indicator: "203.0.113.42" }, undefined],
      ["get_osint_feed_catalog", {}, undefined],
      ["open_osint_external_url", { url: "https://osint.example.com/host/1.1.1.1" }, undefined],
      ["sync_connectors_now", {}, undefined],
      [
        "hydrate_pam_secrets",
        {
          provider: "hashicorp_vault",
          baseUrl: "https://vault.example.com:8200",
          authToken: "tok-placeholder",
          secretPath: "secret/data/soclens",
          verifySsl: false,
        },
        undefined,
      ],
      [
        "start_copilot_oauth",
        { tenantId: "tenant-uuid-example", clientId: "client-uuid-example" },
        undefined,
      ],
      [
        "list_ai_models",
        { provider: "openai", baseUrl: "https://openai.example.com/v1", probe: true },
        undefined,
      ],
      [
        "list_swarm_accessible_models",
        { forceRefresh: true },
        undefined,
      ],
      ["test_connector_health", {}, undefined],
      ["list_personas", {}, undefined],
      ["upsert_persona", { persona }, undefined],
      ["list_knowledge", { tenantId: "contoso-prod", statusFilter: "pending" }, undefined],
      [
        "add_knowledge_entry",
        {
          tenantId: "contoso-prod",
          tenantField: "tenant",
          category: "benign_tool",
          title: "Authorized Vulnerability Scanner",
          lesson: "Scanner 198.51.100.10 runs nightly at 02:00Z.",
          tags: ["scanner", "baseline"],
          status: "approved",
        },
        undefined,
      ],
      ["review_knowledge_item", { id: "lrn_123", status: "approved" }, undefined],
      ["list_audit_logs", {}, undefined],
    ]);
  });

  it("registers and unlistens workspace:sync_event via ipcListen when __TAURI_INTERNALS__ exists", async () => {
    invokeSpy.mockResolvedValueOnce(99);
    const handler = vi.fn();
    const unlisten = await ipcListen("workspace:sync_event", handler);

    expect(invokeSpy).toHaveBeenCalledWith(
      "plugin:event|listen",
      expect.objectContaining({ event: "workspace:sync_event" }),
      undefined,
    );

    await unlisten();
    expect(unregisterListenerSpy).toHaveBeenCalledWith("workspace:sync_event", 99);
  });

  it("returns no-op unlisten from ipcListen when __TAURI_INTERNALS__ is absent", async () => {
    delete (window as unknown as Record<string, unknown>).__TAURI_INTERNALS__;
    const unlisten = await ipcListen("workspace:sync_event", vi.fn());
    expect(invokeSpy).not.toHaveBeenCalled();
    expect(() => unlisten()).not.toThrow();
  });

  it("sends exact camelCase keys for sharing, grouping, naming, and per-chat tool IPCs", async () => {
    const toolConfig = {
      tools_enabled: true,
      mode: "custom",
      enabled_tools: ["osint_lookup_ioc", "local_search_soc_knowledge"],
      disabled_tools: ["sigma_convert_rule"],
    };

    await soclensApi.createChannel(
      "Scoped Hunt",
      "hunt_channel",
      "User-scoped investigation",
      false,
      "users",
      ["bob", "charlie"],
      "grp_ransomware",
    );
    await soclensApi.sendChatMessage(
      "channel",
      "ch_scoped_1",
      "default",
      "Lookup 203.0.113.88",
      "contoso-prod",
      "Default prompt",
      {
        providerOverride: "openai",
        modelOverride: "gpt-4.1",
        reasoningEffort: "medium",
        enableTools: true,
        toolConfig,
      },
    );
    await soclensApi.updateChannelSharing("ch_scoped_1", "users", ["bob"]);
    await soclensApi.listKnownAnalysts();
    await soclensApi.listChatGroups();
    await soclensApi.createChatGroup("Ransomware Hunts", "#38bdf8", true);
    await soclensApi.updateChatGroup("grp_ransomware", {
      name: "Critical Hunts",
      color: "#f43f5e",
      isCollapsed: true,
      sortOrder: 2,
    });
    await soclensApi.deleteChatGroup("grp_ransomware");
    await soclensApi.assignChannelGroup("ch_scoped_1", "grp_ransomware");
    await soclensApi.assignChannelGroup("ch_scoped_1", null);
    await soclensApi.renameChannel("ch_scoped_1", "IOC Sweep: 203.0.113.88");
    await soclensApi.renameAlertThread("thr_1", "PowerShell Deep Dive");
    await soclensApi.autoNameChat("channel", "ch_scoped_1", "default", true);
    await soclensApi.autoNameChat("queue", "alert_demo_1", "thr_1");
    await soclensApi.listAvailableTools();
    await soclensApi.getChatToolConfig("channel", "ch_scoped_1", "default");
    await soclensApi.setChatToolConfig("queue", "alert_demo_1", "thr_1", toolConfig);

    expect(invokeSpy.mock.calls).toEqual([
      [
        "create_channel",
        {
          name: "Scoped Hunt",
          kind: "hunt_channel",
          topic: "User-scoped investigation",
          isShared: false,
          shareScope: "users",
          sharedWith: ["bob", "charlie"],
          groupId: "grp_ransomware",
        },
        undefined,
      ],
      [
        "send_chat_message",
        {
          scopeType: "channel",
          scopeId: "ch_scoped_1",
          subId: "default",
          prompt: "Lookup 203.0.113.88",
          tenantId: "contoso-prod",
          personaPrompt: "Default prompt",
          providerOverride: "openai",
          modelOverride: "gpt-4.1",
          reasoningEffort: "medium",
          enableTools: true,
          toolConfig,
        },
        undefined,
      ],
      [
        "update_channel_sharing",
        { channelId: "ch_scoped_1", shareScope: "users", sharedWith: ["bob"] },
        undefined,
      ],
      ["list_known_analysts", {}, undefined],
      ["list_chat_groups", {}, undefined],
      ["create_chat_group", { name: "Ransomware Hunts", color: "#38bdf8", isShared: true }, undefined],
      [
        "update_chat_group",
        {
          groupId: "grp_ransomware",
          name: "Critical Hunts",
          color: "#f43f5e",
          isCollapsed: true,
          sortOrder: 2,
        },
        undefined,
      ],
      ["delete_chat_group", { groupId: "grp_ransomware" }, undefined],
      ["assign_channel_group", { channelId: "ch_scoped_1", groupId: "grp_ransomware" }, undefined],
      ["assign_channel_group", { channelId: "ch_scoped_1", groupId: null }, undefined],
      ["rename_channel", { channelId: "ch_scoped_1", name: "IOC Sweep: 203.0.113.88" }, undefined],
      ["rename_alert_thread", { threadId: "thr_1", title: "PowerShell Deep Dive" }, undefined],
      [
        "auto_name_chat",
        { scopeType: "channel", scopeId: "ch_scoped_1", subId: "default", force: true },
        undefined,
      ],
      ["auto_name_chat", { scopeType: "queue", scopeId: "alert_demo_1", subId: "thr_1" }, undefined],
      ["list_available_tools", {}, undefined],
      ["get_chat_tool_config", { scopeType: "channel", scopeId: "ch_scoped_1", subId: "default" }, undefined],
      [
        "set_chat_tool_config",
        { scopeType: "queue", scopeId: "alert_demo_1", subId: "thr_1", config: toolConfig },
        undefined,
      ],
    ]);
  });

  it("sends exact camelCase keys for DB-controlled settings, re-hydration, detailed sync, and tenant discovery", async () => {
    await soclensApi.syncConnectorsDetailed();
    await soclensApi.testConnectorHealth(true);
    await soclensApi.listAdminControlledSettings("prod");
    await soclensApi.upsertAdminControlledSetting({
      profile: "prod",
      key: "splunk_token",
      value: "placeholder-tok",
      category: "splunk",
      isSensitive: true,
      lockedForAnalysts: true,
    });
    await soclensApi.deleteAdminControlledSetting("splunk_host", "prod");
    await soclensApi.rehydrateSettings("prod");
    await soclensApi.listDiscoveredTenants();
    await soclensApi.listStaticContext({ tenantId: "acme", limit: 50 });
    await soclensApi.listEntitySuggestions({ tenantId: "acme", status: "open", limit: 25 });
    await soclensApi.resolveEntitySuggestion({ suggestionId: "sug_1", action: "map_static" });

    expect(invokeSpy.mock.calls).toEqual([
      ["sync_connectors_detailed", {}, undefined],
      ["test_connector_health", { live: true }, undefined],
      ["list_admin_controlled_settings", { profile: "prod" }, undefined],
      [
        "upsert_admin_controlled_setting",
        {
          profile: "prod",
          key: "splunk_token",
          value: "placeholder-tok",
          category: "splunk",
          isSensitive: true,
          lockedForAnalysts: true,
        },
        undefined,
      ],
      ["delete_admin_controlled_setting", { profile: "prod", key: "splunk_host" }, undefined],
      ["rehydrate_settings", { profile: "prod" }, undefined],
      ["list_discovered_tenants", {}, undefined],
      ["list_static_context", { tenantId: "acme", limit: 50 }, undefined],
      ["list_entity_suggestions", { tenantId: "acme", status: "open", limit: 25 }, undefined],
      ["resolve_entity_suggestion", { suggestionId: "sug_1", action: "map_static" }, undefined],
    ]);
  });

  it("sends exact camelCase keys for channel actions, alert thread deletion, skills, and zoom/textScale UI prefs", async () => {
    await soclensApi.deleteChannel("ch_1");
    await soclensApi.clearChannelMessages("ch_1");
    await soclensApi.duplicateChannel("ch_1");
    await soclensApi.setChannelPinned("ch_1", true);
    await soclensApi.markChannelRead("ch_1");
    await soclensApi.deleteAlertThread("thr_2");
    await soclensApi.listChatSkills();
    await soclensApi.saveUiPrefs("default", 1.15, 1.05);

    expect(invokeSpy.mock.calls).toEqual([
      ["delete_channel", { channelId: "ch_1" }, undefined],
      ["clear_channel_messages", { channelId: "ch_1" }, undefined],
      ["duplicate_channel", { channelId: "ch_1" }, undefined],
      ["set_channel_pinned", { channelId: "ch_1", pinned: true }, undefined],
      ["mark_channel_read", { channelId: "ch_1" }, undefined],
      ["delete_alert_thread", { threadId: "thr_2" }, undefined],
      ["list_chat_skills", {}, undefined],
      [
        "save_ui_prefs",
        { themeId: "default", uiZoom: 1.15, textScale: 1.05 },
        undefined,
      ],
    ]);
  });

  it("sends exact camelCase keys for /learn commitLearningProposals and dismissLearningProposal", async () => {
    const items = [
      {
        proposal_id: "prop_1",
        tenant_id: "acme-corp",
        tenant_field: "customer_code",
        tenant_scope: "tenant",
        category: "false_positive",
        title: "Authorized SCCM Script",
        lesson: "Signed SCCM inventory script runs every 4h.",
        rationale: "Verified in hunt",
        tags: ["sccm"],
        selected: true,
      },
    ];
    await soclensApi.commitLearningProposals("msg_learn_1", items, "approved");
    await soclensApi.dismissLearningProposal("msg_learn_2");

    expect(invokeSpy.mock.calls).toEqual([
      [
        "commit_learning_proposals",
        { messageId: "msg_learn_1", items, targetStatus: "approved" },
        undefined,
      ],
      ["dismiss_learning_proposal", { messageId: "msg_learn_2" }, undefined],
    ]);
  });

  it("sends exact camelCase keys for all 10 Queue & Closeout v2 IPC commands", async () => {
    const customConfig: CustomProviderConfig = {
      id: "proofpoint_tap",
      display_name: "Proofpoint TAP",
      short_badge: "PP-TAP",
      category: "email_security",
      ui_card_type: "email_security",
      accent_color: "amber",
      poll_url: "https://tap.example.com/v2/siem/all",
      auth_header: "Authorization",
      auth_secret_key: "proofpoint_tap_token",
      items_path: "messagesBlocked",
      field_map: {
        external_id: "GUID",
        title: "subject",
        severity: "severity",
        tenant_id: "cluster",
        sender: "sender",
        recipients: "recipient",
        subject: "subject",
        summary: "threatsInfoMap.0.threat",
      },
      default_disposition: "undetermined",
    };

    const queuePrefs: Partial<QueueUiPrefs> = {
      copilotMode: "docked",
      copilotOpen: true,
      copilotMinimized: false,
      copilotPinned: true,
      copilotDockWidth: 460,
      inspectorWidthPct: 52,
      density: "compact",
      autoAdvanceOnClose: true,
      floatingRect: { x: 1200, y: 72, width: 440, height: 560 },
      activePresetId: "email_security",
    };

    await soclensApi.listAlertProviders();
    await soclensApi.saveCustomProvider(customConfig);
    await soclensApi.deleteCustomProvider("proofpoint_tap");
    await soclensApi.importAlertPayload("From: billing@lookalike-acme.example", {
      formatHint: "eml",
      providerId: "checkpoint_harmony_email",
      tenantId: "acme-corp",
      autoTriage: true,
    });
    await soclensApi.runAlertAiTriage("alert_cp_1", true);
    await soclensApi.refineCloseoutNote(
      "alert_cp_1",
      "Verified phishing email from spoofed domain.",
      "executive",
      "true_positive",
    );
    await soclensApi.executeProviderAction({
      alertId: "alert_cp_1",
      actionId: "restore",
      status: "closed",
      disposition: "false_positive",
      comment: "User verified expected vendor correspondence.",
      teachKnowledge: true,
      extraParams: { notify_recipient: false },
    });
    await soclensApi.bulkCloseoutAlerts({
      alertIds: ["alert_cp_1", "alert_kb4_1"],
      status: "closed",
      disposition: "true_positive",
      comment: "Confirmed phishing campaign.",
      useAiDrafts: true,
    });
    await soclensApi.findSimilarAlerts("alert_cp_1");
    await soclensApi.saveQueueUiPrefs(queuePrefs);

    expect(invokeSpy.mock.calls).toEqual([
      ["list_alert_providers", {}, undefined],
      ["save_custom_provider", { config: customConfig }, undefined],
      ["delete_custom_provider", { providerId: "proofpoint_tap" }, undefined],
      [
        "import_alert_payload",
        {
          payload: "From: billing@lookalike-acme.example",
          formatHint: "eml",
          providerId: "checkpoint_harmony_email",
          tenantId: "acme-corp",
          autoTriage: true,
        },
        undefined,
      ],
      ["run_alert_ai_triage", { alertId: "alert_cp_1", force: true }, undefined],
      [
        "refine_closeout_note",
        {
          alertId: "alert_cp_1",
          currentNote: "Verified phishing email from spoofed domain.",
          style: "executive",
          disposition: "true_positive",
        },
        undefined,
      ],
      [
        "execute_provider_action",
        {
          alertId: "alert_cp_1",
          actionId: "restore",
          status: "closed",
          disposition: "false_positive",
          comment: "User verified expected vendor correspondence.",
          teachKnowledge: true,
          extraParams: { notify_recipient: false },
        },
        undefined,
      ],
      [
        "bulk_closeout_alerts",
        {
          alertIds: ["alert_cp_1", "alert_kb4_1"],
          status: "closed",
          disposition: "true_positive",
          comment: "Confirmed phishing campaign.",
          useAiDrafts: true,
        },
        undefined,
      ],
      ["find_similar_alerts", { alertId: "alert_cp_1" }, undefined],
      ["save_queue_ui_prefs", { prefs: queuePrefs }, undefined],
    ]);

    // Guard: saveQueueUiPrefs wraps strictly under { prefs } (not unwrapped)
    const prefsCallArgs = invokeSpy.mock.calls[9][1] as Record<string, unknown>;
    expect(Object.keys(prefsCallArgs)).toEqual(["prefs"]);
    expect(prefsCallArgs).not.toHaveProperty("copilotMode");

    invokeSpy.mockClear();
    const wsPayload = { shell: { activeView: "free-chat" as const, activeChannelId: "ch_1", selectedAlertId: null, activeQueueThreadId: "default", sidebarCollapsed: false, sidebarWidth: 260 } };
    await soclensApi.saveWorkspaceUiState(wsPayload);
    expect(invokeSpy.mock.calls).toEqual([
      ["save_workspace_ui_state", { uiState: wsPayload }, undefined],
    ]);
    const wsCallArgs = invokeSpy.mock.calls[0][1] as Record<string, unknown>;
    expect(Object.keys(wsCallArgs)).toEqual(["uiState"]);
  });

  it("omits undefined optional keys in Queue v2 IPC commands", async () => {
    await soclensApi.importAlertPayload('{"id":"evt-1"}');
    await soclensApi.runAlertAiTriage("alert_es_1");
    await soclensApi.executeProviderAction({
      alertId: "alert_es_1",
      actionId: "close_false_positive",
      status: "closed",
      disposition: "false_positive",
      comment: "Verified authorized admin task.",
    });
    await soclensApi.bulkCloseoutAlerts({
      alertIds: ["alert_es_1", "alert_s1_1"],
      useAiDrafts: true,
    });

    expect(invokeSpy.mock.calls).toEqual([
      ["import_alert_payload", { payload: '{"id":"evt-1"}' }, undefined],
      ["run_alert_ai_triage", { alertId: "alert_es_1" }, undefined],
      [
        "execute_provider_action",
        {
          alertId: "alert_es_1",
          actionId: "close_false_positive",
          status: "closed",
          disposition: "false_positive",
          comment: "Verified authorized admin task.",
        },
        undefined,
      ],
      [
        "bulk_closeout_alerts",
        { alertIds: ["alert_es_1", "alert_s1_1"], useAiDrafts: true },
        undefined,
      ],
    ]);
    expect(invokeSpy.mock.calls[0][1]).not.toHaveProperty("formatHint");
    expect(invokeSpy.mock.calls[1][1]).not.toHaveProperty("force");
    expect(invokeSpy.mock.calls[2][1]).not.toHaveProperty("teachKnowledge");
    expect(invokeSpy.mock.calls[3][1]).not.toHaveProperty("status");
  });

  it("invokes fetch_alert_notes, add_alert_note, and refresh_es_workflow_metadata with exact camelCase keys", async () => {
    await soclensApi.fetchAlertNotes("alert_es_1");
    await soclensApi.addAlertNote("alert_es_1", "Verified endpoint telemetry on host-01.example.");
    await soclensApi.refreshEsWorkflowMetadata();
    await soclensApi.refreshEsWorkflowMetadata("es_prod_1");

    expect(invokeSpy.mock.calls).toEqual([
      ["fetch_alert_notes", { alertId: "alert_es_1" }, undefined],
      [
        "add_alert_note",
        { alertId: "alert_es_1", note: "Verified endpoint telemetry on host-01.example." },
        undefined,
      ],
      ["refresh_es_workflow_metadata", {}, undefined],
      ["refresh_es_workflow_metadata", { instanceId: "es_prod_1" }, undefined],
    ]);
  });

  it("invokes all 5 Company Trio escalation IPC commands with exact camelCase keys", async () => {
    await soclensApi.escalateAlertToServiceNow({
      alertId: "alert_es_1",
      table: "sn_si_incident",
      shortDescription: "[HIGH] Encoded PowerShell Staging",
      description: "Confirmed macro download cradle on WS-FIN-042.example.",
      urgency: "1",
      impact: "2",
      confirmed: true,
    });
    await soclensApi.getXMattersOnCall("SOC Tier-2 On-Call");
    await soclensApi.pageOnCallXMatters({
      alertId: "alert_es_1",
      targetGroup: "SOC Tier-2 On-Call",
      summary: "Active C2 beacon requires containment",
      priority: "high",
      createIncident: true,
      confirmed: true,
    });
    await soclensApi.listSlackChannels();
    await soclensApi.slackEscalateOrWarRoom({
      alertId: "alert_es_1",
      mode: "create_war_room",
      warRoomSlug: "inc-es-notable-4821",
      topic: "ES-NOTABLE-4821 | PowerShell C2",
      inviteUsers: ["U01SOCLEAD", "U02IRENG"],
      summary: "Spinning up war room for active C2 investigation.",
      confirmed: true,
    });

    expect(invokeSpy.mock.calls).toEqual([
      [
        "escalate_alert_to_servicenow",
        {
          alertId: "alert_es_1",
          table: "sn_si_incident",
          shortDescription: "[HIGH] Encoded PowerShell Staging",
          description: "Confirmed macro download cradle on WS-FIN-042.example.",
          urgency: "1",
          impact: "2",
          confirmed: true,
        },
        undefined,
      ],
      ["get_xmatters_on_call", { group: "SOC Tier-2 On-Call" }, undefined],
      [
        "page_on_call_xmatters",
        {
          alertId: "alert_es_1",
          targetGroup: "SOC Tier-2 On-Call",
          summary: "Active C2 beacon requires containment",
          priority: "high",
          createIncident: true,
          confirmed: true,
        },
        undefined,
      ],
      ["list_slack_channels", {}, undefined],
      [
        "slack_escalate_or_war_room",
        {
          alertId: "alert_es_1",
          mode: "create_war_room",
          warRoomSlug: "inc-es-notable-4821",
          topic: "ES-NOTABLE-4821 | PowerShell C2",
          inviteUsers: ["U01SOCLEAD", "U02IRENG"],
          summary: "Spinning up war room for active C2 investigation.",
          confirmed: true,
        },
        undefined,
      ],
    ]);
  });

  it("omits undefined optional keys in Company Trio IPC commands", async () => {
    await soclensApi.escalateAlertToServiceNow({
      alertId: "alert_es_2",
      shortDescription: "Minimal SNOW Escalation",
      description: "Details attached.",
    });
    await soclensApi.getXMattersOnCall();
    await soclensApi.pageOnCallXMatters({
      alertId: "alert_es_2",
      summary: "Page default group",
      priority: "medium",
      createIncident: false,
    });
    await soclensApi.slackEscalateOrWarRoom({
      alertId: "alert_es_2",
      mode: "post_alert",
      channelId: "C01SOCALERT",
      summary: "Post Block Kit alert",
    });

    expect(invokeSpy.mock.calls).toEqual([
      [
        "escalate_alert_to_servicenow",
        {
          alertId: "alert_es_2",
          shortDescription: "Minimal SNOW Escalation",
          description: "Details attached.",
        },
        undefined,
      ],
      ["get_xmatters_on_call", {}, undefined],
      [
        "page_on_call_xmatters",
        {
          alertId: "alert_es_2",
          summary: "Page default group",
          priority: "medium",
          createIncident: false,
        },
        undefined,
      ],
      [
        "slack_escalate_or_war_room",
        {
          alertId: "alert_es_2",
          mode: "post_alert",
          channelId: "C01SOCALERT",
          summary: "Post Block Kit alert",
        },
        undefined,
      ],
    ]);
    expect(invokeSpy.mock.calls[0][1]).not.toHaveProperty("table");
    expect(invokeSpy.mock.calls[0][1]).not.toHaveProperty("confirmed");
    expect(invokeSpy.mock.calls[1][1]).not.toHaveProperty("group");
    expect(invokeSpy.mock.calls[2][1]).not.toHaveProperty("targetGroup");
    expect(invokeSpy.mock.calls[2][1]).not.toHaveProperty("confirmed");
    expect(invokeSpy.mock.calls[3][1]).not.toHaveProperty("warRoomSlug");
    expect(invokeSpy.mock.calls[3][1]).not.toHaveProperty("confirmed");
  });

  it("invokes get_alert_event_url and open_alert_event_url with exact camelCase keys", async () => {
    await soclensApi.getAlertEventUrl("alert_es_1");
    await soclensApi.openAlertEventUrl("alert_es_1");

    expect(invokeSpy.mock.calls).toEqual([
      ["get_alert_event_url", { alertId: "alert_es_1" }, undefined],
      ["open_alert_event_url", { alertId: "alert_es_1" }, undefined],
    ]);
  });

  it("invokes list_splunk_es_users with optional refresh boolean", async () => {
    await soclensApi.listSplunkEsUsers(false);
    await soclensApi.listSplunkEsUsers(true);

    expect(invokeSpy.mock.calls).toEqual([
      ["list_splunk_es_users", { refresh: false }, undefined],
      ["list_splunk_es_users", { refresh: true }, undefined],
    ]);
  });

  it("invokes ServiceNow hydration, catalog item, and escalate-and-close IPCs with exact camelCase keys and omits undefined fields", async () => {
    await soclensApi.hydrateServiceNowOptions({
      table: "sn_customerservice_case",
      query: "acme",
      accountSysId: "acct_acme",
      limit: 25,
    });
    await soclensApi.hydrateServiceNowOptions();
    await soclensApi.getServiceNowCatalogItem("cat_host_iso");
    await soclensApi.escalateToServiceNowAndCloseSource({
      alertId: "alert_es_1",
      table: "sc_req_item",
      shortDescription: "[HIGH] Endpoint Containment",
      description: "Isolate WS-FIN-042.example",
      aiDescription: "Confirmed C2 beacon on WS-FIN-042.example",
      workNotes: "SOC internal note",
      accountSysId: "acct_acme",
      requestedForSysId: "cnt_jdoe",
      productSysId: "prod_s1",
      cmdbCiSysId: "ci_ws_fin_042",
      assignmentGroupSysId: "grp_ir",
      assignedToSysId: "usr_elena",
      category: "security",
      subcategory: "malware_c2",
      contactType: "alert",
      urgency: "1",
      impact: "2",
      catItemSysId: "cat_host_iso",
      catalogVariables: { target_host: "WS-FIN-042.example" },
      extraFields: { u_soc_tenant: "acme-corp" },
      closeSource: true,
      sourceActionId: "close_true_positive",
      sourceStatus: "closed",
      sourceDisposition: "true_positive",
      confirmedSnow: false,
      confirmedSource: true,
    });
    await soclensApi.escalateToServiceNowAndCloseSource({
      alertId: "alert_es_2",
      table: "sn_customerservice_case",
      shortDescription: "Minimal Case",
      description: "Details",
      closeSource: false,
    });

    expect(invokeSpy.mock.calls).toEqual([
      [
        "hydrate_servicenow_options",
        {
          table: "sn_customerservice_case",
          query: "acme",
          accountSysId: "acct_acme",
          limit: 25,
        },
        undefined,
      ],
      ["hydrate_servicenow_options", {}, undefined],
      ["get_servicenow_catalog_item", { catItemSysId: "cat_host_iso" }, undefined],
      [
        "escalate_to_servicenow_and_close_source",
        {
          input: {
            alert_id: "alert_es_1",
            table: "sc_req_item",
            short_description: "[HIGH] Endpoint Containment",
            description: "Isolate WS-FIN-042.example",
            ai_description: "Confirmed C2 beacon on WS-FIN-042.example",
            work_notes: "SOC internal note",
            account_sys_id: "acct_acme",
            requested_for_sys_id: "cnt_jdoe",
            product_sys_id: "prod_s1",
            cmdb_ci_sys_id: "ci_ws_fin_042",
            assignment_group_sys_id: "grp_ir",
            assigned_to_sys_id: "usr_elena",
            category: "security",
            subcategory: "malware_c2",
            contact_type: "alert",
            urgency: "1",
            impact: "2",
            cat_item_sys_id: "cat_host_iso",
            catalog_variables: { target_host: "WS-FIN-042.example" },
            extra_fields: { u_soc_tenant: "acme-corp" },
            close_source: true,
            source_action_id: "close_true_positive",
            source_status: "closed",
            source_disposition: "true_positive",
            confirmed_snow: false,
            confirmed_source: true,
          },
        },
        undefined,
      ],
      [
        "escalate_to_servicenow_and_close_source",
        {
          input: {
            alert_id: "alert_es_2",
            table: "sn_customerservice_case",
            short_description: "Minimal Case",
            description: "Details",
            close_source: false,
          },
        },
        undefined,
      ],
    ]);

    expect(invokeSpy.mock.calls[1][1]).not.toHaveProperty("table");
    expect(invokeSpy.mock.calls[1][1]).not.toHaveProperty("accountSysId");
    const minimalInput = (invokeSpy.mock.calls[4][1] as { input: Record<string, unknown> }).input;
    expect(minimalInput).not.toHaveProperty("account_sys_id");
    expect(minimalInput).not.toHaveProperty("cat_item_sys_id");
    expect(invokeSpy.mock.calls[4][1]).not.toHaveProperty("confirmedSnow");
  });

  it("invokes all 8 Grafana IPC commands with exact camelCase keys", async () => {
    const inst = { id: "prod-eu", name: "EU Grafana", base_url: "grafana.example.invalid", auth_mode: "bearer", username: "", org_id: "2", default_loki_uid: "loki-eu", default_prom_uid: "prom-eu", loki_direct_url: "", enabled: true };
    const sec = { "prod-eu": { api_token: "mock-graf-token" } };
    await soclensApi.listGrafanaInstances();
    await soclensApi.saveGrafanaInstances("prod", [inst], sec);
    await soclensApi.testGrafanaConnection("prod-eu");
    await soclensApi.testGrafanaConnection();
    await soclensApi.queryGrafanaLoki({ instanceId: "prod-eu", query: '{app="auth"}', datasourceUid: "loki-eu", lookbackMinutes: 60, limit: 100 });
    await soclensApi.queryGrafanaPromql({ instanceId: "prod-eu", query: "up", datasourceUid: "prom-eu", rangeQuery: true, lookbackMinutes: 30, stepSecs: 60, baselineOffsetSecs: 86400 });
    await soclensApi.searchGrafanaDashboards({ instanceId: "prod-eu", query: "auth", tag: "soc", limit: 20 });
    await soclensApi.getGrafanaDashboard("dash-uid-1", "prod-eu");
    await soclensApi.buildGrafanaDeepLink({ instanceId: "prod-eu", kind: "explore", targetUid: "loki-eu", expr: '{app="auth"}', fromMs: 1000, toMs: 2000, vars: { env: "prod" } });
    expect(invokeSpy.mock.calls).toEqual([
      ["list_grafana_instances", {}, undefined],
      ["save_grafana_instances", { profile: "prod", instances: [inst], instanceSecrets: sec }, undefined],
      ["test_grafana_connection", { instanceId: "prod-eu" }, undefined],
      ["test_grafana_connection", {}, undefined],
      ["query_grafana_loki", { instanceId: "prod-eu", query: '{app="auth"}', datasourceUid: "loki-eu", lookbackMinutes: 60, limit: 100 }, undefined],
      ["query_grafana_promql", { instanceId: "prod-eu", query: "up", datasourceUid: "prom-eu", rangeQuery: true, lookbackMinutes: 30, stepSecs: 60, baselineOffsetSecs: 86400 }, undefined],
      ["search_grafana_dashboards", { instanceId: "prod-eu", query: "auth", tag: "soc", limit: 20 }, undefined],
      ["get_grafana_dashboard", { uid: "dash-uid-1", instanceId: "prod-eu" }, undefined],
      ["build_grafana_deep_link", { instanceId: "prod-eu", kind: "explore", targetUid: "loki-eu", expr: '{app="auth"}', fromMs: 1000, toMs: 2000, vars: { env: "prod" } }, undefined],
    ]);
  });

  it("invokes all 4 Saved Commands IPC commands with exact camelCase keys", async () => {
    const input = {
      title: "Pivot on PowerShell",
      description: "Check encoded PowerShell executions",
      prompt_template: "Hunt encoded PowerShell on {{host}}",
      category: "hunt" as const,
      scope: "personal" as const,
      default_persona_id: "deep_threat_hunter",
      default_lookback: "-24h",
    };

    await listSavedCommands();
    await saveSavedCommand(input);
    await recordSavedCommandUse("cmd_123");
    await deleteSavedCommand("cmd_123");

    expect(invokeSpy.mock.calls).toEqual([
      ["list_saved_commands", {}, undefined],
      ["save_saved_command", { input }, undefined],
      ["record_saved_command_use", { commandId: "cmd_123" }, undefined],
      ["delete_saved_command", { commandId: "cmd_123" }, undefined],
    ]);
  });

  it("invokes Swarm v2 IPC commands with exact camelCase keys", async () => {
    const budget = {
      max_phases: 6,
      max_total_tool_calls: 60,
      max_wall_clock_secs: 7200,
      max_total_tokens: 1_000_000,
    };
    const onEvent = vi.fn();

    await soclensApi.startSwarmMission(
      {
        workspaceId: "ws_1",
        scopeType: "channel",
        scopeId: "ch_1",
        tenantId: "global",
        objective: "Hunt encoded PowerShell",
        maxWorkers: 4,
        budget,
      },
      onEvent,
    );
    await soclensApi.resumeSwarmMission("ws_1", "global", "m_42", onEvent);
    await soclensApi.getSwarmEventsSince("ws_1", "global", "m_42", 12, 200);
    await soclensApi.getSwarmEventsSince("ws_1", "global", "m_42", 12);
    await soclensApi.getSwarmArtifact("ws_1", "global", "art_001");
    await soclensApi.formatSwarmCloseoutHandoff("ws_1", "global", "m_42");
    await soclensApi.postSwarmSummaryToChat("ws_1", "global", "m_42");
    await soclensApi.proposeSwarmLearnings("ws_1", "global", "m_42");

    expect(invokeSpy.mock.calls).toEqual([
      [
        "start_swarm_mission",
        {
          workspaceId: "ws_1",
          scopeType: "channel",
          scopeId: "ch_1",
          tenantId: "global",
          objective: "Hunt encoded PowerShell",
          maxWorkers: 4,
          budget,
          onEvent: expect.any(Channel),
        },
        undefined,
      ],
      [
        "resume_swarm_mission",
        {
          workspaceId: "ws_1",
          tenantId: "global",
          missionId: "m_42",
          onEvent: expect.any(Channel),
        },
        undefined,
      ],
      [
        "get_swarm_events_since",
        {
          workspaceId: "ws_1",
          tenantId: "global",
          missionId: "m_42",
          afterSeqId: 12,
          limit: 200,
        },
        undefined,
      ],
      [
        "get_swarm_events_since",
        {
          workspaceId: "ws_1",
          tenantId: "global",
          missionId: "m_42",
          afterSeqId: 12,
          limit: null,
        },
        undefined,
      ],
      [
        "get_swarm_artifact",
        {
          workspaceId: "ws_1",
          tenantId: "global",
          artifactId: "art_001",
        },
        undefined,
      ],
      [
        "format_swarm_closeout_handoff",
        {
          workspaceId: "ws_1",
          tenantId: "global",
          missionId: "m_42",
        },
        undefined,
      ],
      [
        "post_swarm_summary_to_chat",
        {
          workspaceId: "ws_1",
          tenantId: "global",
          missionId: "m_42",
        },
        undefined,
      ],
      [
        "propose_swarm_learnings",
        {
          workspaceId: "ws_1",
          tenantId: "global",
          missionId: "m_42",
        },
        undefined,
      ],
    ]);
  });
});
