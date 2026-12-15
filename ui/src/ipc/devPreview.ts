/// <reference types="vite/client" />
import { DEFAULT_BUILT_IN_PROVIDERS, resolveProviderDescriptor } from "../lib/alertProviders";
import { DEFAULT_CHAT_SKILLS } from "../lib/chatSkills";
import { FALLBACK_TOOL_CATALOG, filterToolsByEnabledIntegrations } from "../lib/toolCatalog";
import { buildDevPreviewOsintCatalog, buildDevPreviewOsintLookup } from "./devPreviewOsint";
import { isSafeExternalHttpsUrl } from "../views/tools/osint/osintTypes";
import { buildSigmaStudioDevPreviewHandlers } from "./devPreviewSigma";
import { buildAuthDevPreviewHandlers } from "./devPreviewAuth";
import { createDevPreviewSwarmState } from "./devPreviewSwarm";
import { buildSyntheticTriage, ensureSlackPreviewSettings, parseRawEml, previewIntegrationUsersFor, seedQueueAlerts } from "./devPreviewSeed";
import { buildDefaultPreviewEntities, buildEntityPreviewHandlers, readWindowPreviewSeed } from "./devPreviewEntities";
import { buildDefaultStaticContextAndSuggestions, buildStaticContextPreviewHandlers } from "./devPreviewStaticContext";
import {
  buildTrioDevPreviewHandlers,
  DEV_PREVIEW_HEALTH_CARDS,
  DEV_PREVIEW_SETTINGS_CATEGORIES,
  DEV_PREVIEW_SETTINGS_ITEMS,
} from "./devPreviewTrio";
import type { SaveSavedCommandInput, SavedCommand } from "./savedCommandsApi";
import type {
  ActiveRunInfo, AdminControlledSettingItem, AiModelsCatalog,
  AlertNote, AlertQueueItem, AlertTriageThread, BootstrapState, Channel, ChatGroup, ChatMessage,
  ChatToolConfig, CloseoutActionResult, CommitLearningProposalsResult, ConnectorHealthCard,
  CustomProviderConfig, DiscoveredTenant, EmailEvidence, ForensicAuditLog, GrafanaDatasourceOption,
  IntegrationUsersResponse, LearningProposalCard,
  Persona, ProposedLearningItem, ProviderDescriptor, QueueUiPrefs,
  ShareScope, SigmaLibraryEntry, SocLearningEntry, StructuredSettingsPayload, ToolDefinition,
} from "../types";

const shouldActivate =
  import.meta.env.DEV && typeof window !== "undefined" &&
  !("__TAURI_INTERNALS__" in window) && new URLSearchParams(window.location.search).has("preview");

if (shouldActivate) installDevPreviewIpc();

function installDevPreviewIpc(): void {
  const isEmpty = new URLSearchParams(window.location.search).has("empty");
  const now = "2026-12-06T14:10:00Z";

  const personas: Persona[] = [
    { id: "soc-investigator", name: "SOC Investigator", handle: "soc-investigator", role_title: "Lead Incident Investigator", system_prompt: "Investigate alerts methodically with Splunk SPL and S1 telemetry.", avatar_badge: "SI" },
    { id: "tier1-triage", name: "Tier 1 Triage", handle: "tier1-triage", role_title: "Queue Triage Analyst", system_prompt: "Assess alert severity, IOCs, and initial disposition.", avatar_badge: "T1" },
    { id: "threat-hunter", name: "Threat Hunter", handle: "threat-hunter", role_title: "Proactive Threat Hunter", system_prompt: "Hunt lateral movement, living-off-the-land, and persistence.", avatar_badge: "TH" },
    { id: "cti-profiler", name: "CTI Profiler", handle: "cti-profiler", role_title: "Threat Intelligence Analyst", system_prompt: "Correlate IOCs across passive OSINT and threat actor TTPs.", avatar_badge: "CT" },
    { id: "spl-engineer", name: "SPL Engineer", handle: "spl-engineer", role_title: "Detection & SPL Engineer", system_prompt: "Author optimized Splunk SPL, CIM tstats, and Sigma rules.", avatar_badge: "SP" },
    { id: "payload-auditor", name: "Payload Auditor", handle: "payload-auditor", role_title: "Script & Binary Analyst", system_prompt: "Deobfuscate PowerShell, shell scripts, and suspicious payloads.", avatar_badge: "PA" },
  ];

  const customProviders: ProviderDescriptor[] = [];
  const getAllProviders = (): ProviderDescriptor[] => [
    ...DEFAULT_BUILT_IN_PROVIDERS.map((p) => {
      if (p.id === "splunk_es") {
        return {
          ...p, configured: true,
          statuses: [
            ...p.statuses,
            { value: "6", label: "CUSTOM - Escalated to Client (Malicious)", is_closed: false, is_custom: true },
            { value: "7", label: "CUSTOM - Escalated to Client (Suspicious)", is_closed: false, is_custom: true },
            { value: "8", label: "CUSTOM - Awaiting Customer Response", is_closed: false, is_custom: true },
            { value: "9", label: "CUSTOM - Closed (SOC Verified)", is_closed: true, is_custom: true },
          ],
          dispositions: [
            { value: "disposition:1", label: "True Positive - Suspicious Activity", tone: "danger" },
            { value: "disposition:2", label: "Benign Positive - Suspicious But Expected", tone: "warn" },
            { value: "disposition:3", label: "False Positive - Incorrect Analytic Logic", tone: "ok" },
            { value: "disposition:6", label: "Undetermined", tone: "neutral" },
            { value: "disposition:7", label: "CUSTOM - True Positive (Confirmed Malicious)", tone: "danger" },
            { value: "disposition:10", label: "CUSTOM - Known Noise / Tuning Needed", tone: "warn" },
          ],
        };
      }
      return { ...p, configured: p.id !== "demo" };
    }),
    ...customProviders,
  ];

  const chatGroups: ChatGroup[] = isEmpty ? [] : [{
    id: "grp_ir_active", workspace_id: "ws_default", name: "Active Investigations",
    color: "#38bdf8", owner: "analyst.demo", is_shared: true, sort_order: 1,
    is_collapsed: false, created_at: now, updated_at: now,
  }];
  const channels: Channel[] = isEmpty ? [] : [
    { id: "ch_general_hunt", workspace_id: "ws_default", slug: "general-hunt", name: "General Threat Hunt", kind: "hunt_channel", is_shared: true, share_scope: "team", shared_with: [], group_id: "grp_ir_active", sort_order: 1, owner: "analyst.demo", topic: "Correlate suspicious PowerShell & C2 beacons across acme-corp", unread_count: 0 },
    { id: "ch_dm_threat_hunter", workspace_id: "ws_default", slug: "dm-threat-hunter", name: "@threat-hunter", kind: "persona_dm", is_shared: false, share_scope: "private", shared_with: [], group_id: null, sort_order: 2, owner: "analyst.demo", topic: "Direct hunt session with Threat Hunter", persona_id: "threat-hunter", unread_count: 1 },
    { id: "ch_c2_pivot", workspace_id: "ws_default", slug: "c2-beacon-pivot", name: "C2 Beacon Pivot", kind: "incident_channel", is_shared: false, share_scope: "private", shared_with: [], group_id: "grp_ir_active", sort_order: 3, owner: "analyst.demo", topic: "Egress traffic to 203.0.113.42 & 198.51.100.10", unread_count: 0 },
  ];
  const seed = readWindowPreviewSeed();
  const discoveredTenants: DiscoveredTenant[] = seed?.discovered_tenants ?? [
    { tenant_id: "acme-corp", tenant_field: "customer_code", source: "splunk_es", last_seen_at: now },
    { tenant_id: "globex-eu", tenant_field: "customer_code", source: "sentinel_one", last_seen_at: now },
    { tenant_id: "fin-204", tenant_field: "tenant_id", source: "knowbe4_phisher", last_seen_at: now },
  ];
  const queueItems = seed?.queue_items ?? seedQueueAlerts(now);
  const alertThreads: Record<string, AlertTriageThread[]> = Object.fromEntries(
    queueItems.map((q) => [q.id, [{ id: "default", alert_id: q.id, title: "Initial Triage", created_by: "analyst.demo", created_at: now }]]),
  );

  const messagesByScope: Record<string, ChatMessage[]> = {
    "channel:ch_general_hunt:default": [
      { id: "msg_1", scope_type: "channel", scope_id: "ch_general_hunt", sub_id: "default", role: "user", author: "analyst.demo", content: "Pivot on encoded PowerShell executions contacting `203.0.113.42` in `acme-corp` over the last 24h and draft a Sigma detection.", thinking_steps: [], tool_calls: [], matched_findings: [], created_at: "2026-12-06T14:01:00Z" },
      {
        id: "msg_2", scope_type: "channel", scope_id: "ch_general_hunt", sub_id: "default", role: "assistant", author: "SOC Investigator",
        content: "Found **3 matching process executions** on `WS-FIN-042.example.com` initiating outbound connections to `203.0.113.42`:\n\n| Host | User | Parent Process | Dest IP | Bytes Out |\n| --- | --- | --- | --- | --- |\n| `WS-FIN-042.example.com` | `j.doe` | `winword.exe` | `203.0.113.42` | `18,420` |\n| `WS-FIN-042.example.com` | `j.doe` | `powershell.exe` | `198.51.100.10` | `4,112` |\n\n```spl\nindex=edr customer_code=\"acme-corp\" process_name=\"powershell.exe\" CommandLine=\"*-enc*\"\n| stats count values(CommandLine) as cmds by host, user, dest_ip\n```",
        thinking_steps: ["Scoped Splunk search to tenant acme-corp", "Correlated process_create with 203.0.113.42", "Compiled Sigma rule"],
        tool_calls: [
          { tool_name: "splunk_search_oneshot", summary: "3 events returned across index=edr (142ms)", status: "ok", duration_ms: 142 },
          { tool_name: "osint_lookup_ioc", summary: "203.0.113.42 flagged malicious (C2 beacon)", status: "ok", duration_ms: 88 },
        ],
        matched_findings: ["tenant:acme-corp -> winword.exe spawning powershell.exe is high-confidence macro execution"],
        sigma_card: {
          title: "Encoded PowerShell Download Cradle", pipeline: "splunk_cim",
          spl: "index=edr Image=\"*\\\\powershell.exe\" CommandLine=\"*-enc*\" dest_ip=\"203.0.113.42\"",
          cim_tstats: "| tstats count from datamodel=Endpoint.Processes where Processes.process_name=powershell.exe by Processes.dest, Processes.user",
          savedsearch: "[SOCLens - Encoded PowerShell Cradle]\nsearch = index=edr process_name=powershell.exe",
          s1ql: "SrcProcName = 'powershell.exe' AND CmdLine ContainsAnyCase '-enc'",
        },
        created_at: "2026-12-06T14:02:00Z",
      },
    ],
    "queue:ES-NOTABLE-4821:default": [
      { id: "qmsg_1", scope_type: "queue", scope_id: "ES-NOTABLE-4821", sub_id: "default", role: "user", author: "analyst.demo", content: "Summarize blast radius for ES-NOTABLE-4821 and check if 203.0.113.42 hit other hosts.", thinking_steps: [], tool_calls: [], matched_findings: [], created_at: "2026-12-06T14:05:00Z" },
      { id: "qmsg_2", scope_type: "queue", scope_id: "ES-NOTABLE-4821", sub_id: "default", role: "assistant", author: "Tier 1 Triage", content: "Blast radius is currently isolated to `WS-FIN-042.example.com` (`j.doe@acme.com`). No lateral SMB/WinRM sessions observed to other `acme-corp` endpoints.", thinking_steps: ["Queried Splunk ES notable context", "Checked lateral movement logs for j.doe"], tool_calls: [{ tool_name: "splunk_search_oneshot", summary: "0 lateral sessions found", status: "ok", duration_ms: 96 }], matched_findings: ["WS-FIN-042.example.com -> isolate host recommended"], created_at: "2026-12-06T14:06:00Z" },
    ],
    "queue:CP-EMAIL-3104:default": [
      { id: "qmsg_cp_1", scope_type: "queue", scope_id: "CP-EMAIL-3104", sub_id: "default", role: "assistant", author: "Tier 1 Triage", content: "Checked SPF/DMARC headers and URL reputation for `CP-EMAIL-3104`: `lookalike-acme.example` failed SPF/DMARC and `login-verify.example` was registered 2 days ago (14/90 phishing). Recommend **Confirm Threat & Keep Quarantined**.", thinking_steps: ["Parsed Harmony Email headers", "Enriched login-verify.example via OSINT"], tool_calls: [{ tool_name: "osint_lookup_ioc", summary: "login-verify.example -> Malicious (14/90)", status: "ok", duration_ms: 74 }], matched_findings: ["Reply-To paydesk@external-mail.example mismatches From domain"], created_at: "2026-12-06T14:07:00Z" },
    ],
  };

  const toolConfigs: Record<string, ChatToolConfig> = {};
  const defaultGraph = buildDefaultPreviewEntities(now);
  const previewEntities = seed?.entities ?? defaultGraph.entities;
  const previewEdges = seed?.edges ?? defaultGraph.edges;
  const knowledge: SocLearningEntry[] = seed?.knowledge ?? [{
    id: "kn_1", tenant_id: "acme-corp", tenant_field: "customer_code", tenant_scope: "tenant",
    category: "false_positive", title: "Authorized SCCM & Internal Vulnerability Scanner (10.85.15.88)",
    lesson: "10.85.15.88 runs scheduled vulnerability scans and signed SCCM inventory scripts on acme-corp subnets.",
    status: "approved", source: "splunk_es", tags: ["scanner", "sccm", "acme-corp"], created_at: now,
    confidence: 0.96, seen_count: 4, use_count: 2, linked_entities: ["10.85.15.88", "CcmExec.exe", "srv-bak-01.acme.example"],
  }];
  const auditLogs: ForensicAuditLog[] = seed?.audit_logs ?? [{ id: "aud_1", actor: "analyst.demo", action: "splunk_search_oneshot", target: "index=edr", status: "ok", detail: "Read-only SPL guard passed", created_at: now }];
  const sigmaLibrary: SigmaLibraryEntry[] = [{ id: "sig_1", title: "Encoded PowerShell Download Cradle", level: "high", logsource: "windows/process_creation", mitre_tags: ["attack.execution", "attack.t1059.001"], source_path: "rules/ps_cradle.yml", yaml: "title: Encoded PowerShell Download Cradle\nstatus: experimental\nlevel: high" }];
  const tools: ToolDefinition[] = FALLBACK_TOOL_CATALOG;
  const adminSettings: AdminControlledSettingItem[] = [];
  let uiPrefs: { analyst_theme: string; ui_zoom: number; text_scale: number; queue_prefs?: Partial<QueueUiPrefs>; workspace_ui_state?: Record<string, unknown>; follow_os_appearance?: boolean; preferred_dark_theme?: string; preferred_light_theme?: string; custom_theme_seed?: Record<string, unknown>; } = {
    analyst_theme: "default", ui_zoom: 1, text_scale: 1,
  };
  const savedCommands: SavedCommand[] = [
    { id: "cmd_builtin_triage_high", workspace_id: "ws_default", title: "Triage High-Severity Alerts", description: "Rapidly summarize open critical/high alerts and recommend initial dispositions.", prompt_template: "/triage Review open critical and high-severity alerts for {{tenant}} across the active lookback window. Summarize blast radius, affected hosts/users, key IOCs, and recommended disposition.", category: "triage", scope: "shared", owner: "system", default_persona_id: "tier1-triage", default_lookback: "-24h", is_builtin: true, use_count: 14, sort_order: 10, created_at: now, updated_at: now },
    { id: "cmd_builtin_hunt_powershell", workspace_id: "ws_default", title: "Hunt Suspicious PowerShell", description: "Hypothesis-driven SPL & EDR hunt for encoded commands and LOLBin cradles.", prompt_template: "Form a threat hunt hypothesis for encoded, obfuscated, or Office-spawned PowerShell execution. Query Splunk and SentinelOne telemetry for suspicious command lines, parent-child chains, and outbound download cradles, then list prioritized leads.", category: "hunt", scope: "shared", owner: "system", default_persona_id: "threat-hunter", default_lookback: "-24h", is_builtin: true, use_count: 11, sort_order: 20, created_at: now, updated_at: now },
    { id: "cmd_builtin_enrich_ioc", workspace_id: "ws_default", title: "Enrich IOC Bundle", description: "Correlate an IP, domain, hash, or URL across passive OSINT and SIEM telemetry.", prompt_template: "/ioc {{indicator}} Enrich this indicator across passive OSINT feeds and local telemetry. Summarize reputation, associated threat actors or malware families, internal sightings, and recommended pivot queries.", category: "osint", scope: "shared", owner: "system", default_persona_id: "cti-profiler", default_lookback: "-7d", is_builtin: true, use_count: 9, sort_order: 30, created_at: now, updated_at: now },
    { id: "cmd_builtin_draft_sigma", workspace_id: "ws_default", title: "Draft Sigma Detection Rule", description: "Generate a production-ready Sigma YAML rule with SPL, CIM tstats, and S1QL.", prompt_template: "/sigma Draft a high-signal Sigma detection rule for {{behavior}}. Include MITRE ATT&CK tags, realistic false-positive tuning guidance, and verify field mappings for Splunk CIM and SentinelOne.", category: "detection", scope: "shared", owner: "system", default_persona_id: "spl-engineer", default_lookback: null, is_builtin: true, use_count: 7, sort_order: 40, created_at: now, updated_at: now },
    { id: "cmd_builtin_lateral_movement", workspace_id: "ws_default", title: "Investigate Lateral Movement", description: "Pivot across RDP, SMB, WinRM, and Kerberos activity for a host or account.", prompt_template: "Investigate potential lateral movement involving {{host_or_user}}. Correlate RDP, SMB/admin share access, WinRM, Kerberos service tickets, and remote process creation to reconstruct the pivot timeline and scope.", category: "hunt", scope: "shared", owner: "system", default_persona_id: "soc-investigator", default_lookback: "-24h", is_builtin: true, use_count: 6, sort_order: 50, created_at: now, updated_at: now },
    { id: "cmd_builtin_exec_brief", workspace_id: "ws_default", title: "Executive Incident Brief", description: "Produce a concise BLUF summary, timeline, impact assessment, and containment plan.", prompt_template: "/report Produce an executive incident brief from this investigation: Bottom Line Up Front (BLUF), verified timeline, impacted assets/tenants, current containment status, and prioritized next actions.", category: "reporting", scope: "shared", owner: "system", default_persona_id: "soc-investigator", default_lookback: "-24h", is_builtin: true, use_count: 4, sort_order: 60, created_at: now, updated_at: now },
  ];
  const structuredItems = structuredClone(DEV_PREVIEW_SETTINGS_ITEMS);
  ensureSlackPreviewSettings(structuredItems);
  const { staticEntries, suggestions } = buildDefaultStaticContextAndSuggestions(new Date().toISOString());
  const activeRuns: ActiveRunInfo[] = [];

  const isPostgresPreview =
    typeof window !== "undefined" &&
    new URLSearchParams(window.location.search).get("db") === "postgres";
  const isAnalystRolePreview =
    typeof window !== "undefined" &&
    new URLSearchParams(window.location.search).get("role") === "analyst";

  if (isPostgresPreview) {
    for (const item of structuredItems) {
      if (item.key.endsWith("_enabled")) {
        const initVal = item.key === "osint_enabled" ? "false" : item.value || "false";
        item.value = initVal;
        item.configured = true;
        item.source = "db_admin";
        item.locked = true;
        item.db_controlled = true;
        adminSettings.push({
          key: item.key,
          category: item.category,
          value_display: initVal,
          configured: true,
          is_sensitive: false,
          locked_for_analysts: true,
          updated_by: "postgres-admin",
          updated_at: now,
        });
      }
    }
  }

  const bootstrap: BootstrapState = {
    workspaces: [{ id: "ws_default", name: "Default SOC", slug: "default", backend: isPostgresPreview ? "postgres" : "sqlite", description: isPostgresPreview ? "Shared Team PostgreSQL workspace" : "Local-first SOC workspace" }],
    active_workspace: { id: "ws_default", name: "Default SOC", slug: "default", backend: isPostgresPreview ? "postgres" : "sqlite", description: isPostgresPreview ? "Shared Team PostgreSQL workspace" : "Local-first SOC workspace" },
    channels, chat_groups: chatGroups, queue_items: queueItems,
    identity: { analyst_id: "analyst.demo", display_name: "Demo Analyst", source: "os_env" },
    policy: {
      kill_switch_engaged: false, max_tool_steps: 8, learning_mode: "manual", env_tenant_fields: ["customer_code", "tenant_id"],
      grafana_enabled: true,
    },
    preferences: { minimize_to_tray: false, quit_on_close: true, desktop_notifications: true, timezone: "UTC", show_thinking: true, show_tools: true, show_matched_findings: true },
    branding: { app_title: "SOCLens", subtitle: "Native Threat Hunt & Triage", logo_text: "SL", accent_color: "#38bdf8", banner_text: "", banner_tone: "info" },
    settings: {
      splunk_base_url: "splunk.example.com:8089", splunk_verify_ssl: true, splunk_ca_bundle: "",
      s1_base_url: "s1.example.com", s1_verify_ssl: true, rf_base_url: "api.recordedfuture.example.com",
      llm_provider: "openai", llm_base_url: "openai.example.com/v1", llm_model: "gpt-4o",
      copilot_transport: "graph", copilot_tenant_id: "", copilot_client_id: "",
      pam_provider: "none", pam_url: "", pam_mount: "", custom_fields: { splunk_enabled: "true", sentinelone_enabled: "true", recorded_future_enabled: "true", osint_enabled: isPostgresPreview ? "false" : "true" },
    },
    active_runs: activeRuns, configured_secrets: ["splunk_token", "rf_api_token"], secret_sources: { splunk_token: "vault", rf_api_token: "vault" }, db_controlled_count: adminSettings.length, discovered_tenants: discoveredTenants, enabled_integrations: isPostgresPreview ? ["splunk", "sentinelone", "recorded_future"] : ["splunk", "sentinelone", "recorded_future", "osint"], is_admin: !isAnalystRolePreview, caller_role: isAnalystRolePreview ? "analyst" : "admin",
  };
  const recomputeEnabledIntegrations = () => {
    const cf = bootstrap.settings.custom_fields ?? {};
    const out: string[] = [];
    for (const [key, val] of Object.entries(cf)) {
      if (key.endsWith("_enabled") && val.toLowerCase() === "true") {
        const id = key === "elastic_enabled" ? "elastic_security"
          : key === "opensearch_enabled" ? "opensearch_siem"
          : key === "jira_enabled" ? "jira_cloud"
          : key === "github_enabled" ? "github_security"
          : key === "ms_defender_enabled" ? "ms_defender_xdr"
          : key === "tenable_enabled" ? "tenable_vm"
          : key.slice(0, -"_enabled".length);
        out.push(id);
      }
    }
    bootstrap.enabled_integrations = out;
  };

  let nextCbId = 1;
  const callbacks = new Map<number, { fn: (data: unknown) => void; once: boolean }>();
  const eventListeners = new Map<string, Set<number>>();
  const scopeKey = (a: Record<string, unknown>) => `${String(a.scopeType ?? "channel")}:${String(a.scopeId ?? "")}:${String(a.subId ?? "default")}`;
  const emitSyncEvent = (eventType: string, extra: Record<string, unknown> = {}) => {
    const ids = eventListeners.get("workspace:sync_event");
    if (!ids) return;
    const payload = { event_type: eventType, timestamp: new Date().toISOString(), ...extra };
    for (const id of ids) callbacks.get(id)?.fn({ event: "workspace:sync_event", id, payload });
  };
  const emitWindowEvent = (eventName: string, payload: unknown = {}) => {
    const ids = eventListeners.get(eventName);
    if (!ids) return;
    for (const id of ids) callbacks.get(id)?.fn({ event: eventName, id, payload });
  };
  const findMessageById = (messageId: string): ChatMessage | undefined => {
    for (const list of Object.values(messagesByScope)) {
      const found = list.find((m) => m.id === messageId);
      if (found) return found;
    }
    return undefined;
  };
  const applyAlertCloseout = (
    alert: AlertQueueItem, status: string, disposition: string, comment: string, actionId = "closeout", teachKnowledge = false,
  ): CloseoutActionResult => {
    const ts = new Date().toISOString();
    alert.status = status || "closed";
    alert.disposition = disposition || alert.disposition || "undetermined";
    alert.closeout_note = comment;
    alert.closed_at = ts;
    alert.closed_by = bootstrap.identity.analyst_id;
    alert.updated_at = ts;
    alert.unread = false;
    let learning_created = false;
    if (teachKnowledge && comment.trim()) {
      knowledge.unshift({
        id: `kn_close_${Date.now()}`, tenant_id: alert.tenant_id || "acme-corp", tenant_field: "customer_code",
        tenant_scope: alert.tenant_id || "acme-corp",
        category: disposition === "false_positive" || disposition === "clean" ? "false_positive" : "incident_pattern",
        title: `${alert.external_id}: ${alert.title.slice(0, 64)}`, lesson: comment.trim(),
        status: "approved", source: alert.source, tags: [alert.source, disposition], created_at: ts,
      });
      learning_created = true;
      emitSyncEvent("knowledge_updated");
    }
    const desc = resolveProviderDescriptor(alert.source, getAllProviders());
    return {
      alert: { ...alert },
      upstream_synced: desc.supports_writeback,
      upstream_message: desc.supports_writeback
        ? `Synced "${actionId}" to ${desc.display_name} (${alert.status} / ${alert.disposition})`
        : `Closed locally in SOCLens (${alert.status} / ${alert.disposition})`,
      learning_created,
    };
  };

  const trioHandlers = buildTrioDevPreviewHandlers({
    getAlertSource: (alertId) => queueItems.find((q) => q.id === alertId)?.source,
    closeSourceAlert: ({ alertId, actionId, status, disposition, comment, confirmedSource }) => {
      const alert = queueItems.find((q) => q.id === alertId);
      if (!alert) return { closed: false, synced: false, message: `Alert ${alertId} not found.` };
      const prov = resolveProviderDescriptor(alert.source, getAllProviders());
      const spec = prov.actions.find((x) => x.id === actionId);
      const needsConfirm =
        actionId === "restore" || actionId === "close_threat_phishrip" ||
        (alert.source === "misp" && disposition === "false_positive") ||
        (alert.source === "wiz" && status === "rejected") ||
        (alert.source === "checkpoint_harmony_email" && disposition === "false_positive") ||
        spec?.risk_level === "destructive" || Boolean(spec?.requires_confirmation);
      if (needsConfirm && !confirmedSource) {
        return { closed: false, synced: false, message: `Action '${actionId}' requires explicit confirmation.` };
      }
      const res = applyAlertCloseout(alert, status, disposition, comment, actionId, false);
      emitSyncEvent("queue_updated", { scope_id: alert.id });
      return { closed: true, synced: res.upstream_synced, message: res.upstream_message };
    },
  });

  const swarmState = createDevPreviewSwarmState({
    getAnalystId: () => bootstrap.identity.analyst_id,
    isKillSwitchEngaged: () => bootstrap.policy.kill_switch_engaged,
    getCallerRole: () => bootstrap.caller_role,
  });

  const handlers: Record<string, (a: Record<string, unknown>) => unknown> = {
    "plugin:event|listen": (a) => {
      const ev = String(a.event ?? ""); const id = Number(a.handler ?? 0);
      if (!eventListeners.has(ev)) eventListeners.set(ev, new Set());
      eventListeners.get(ev)!.add(id);
      return id;
    },
    "plugin:event|unlisten": (a) => { eventListeners.get(String(a.event ?? ""))?.delete(Number(a.eventId ?? 0)); return null; },
    "plugin:event|emit": () => null,
    get_bootstrap_state: () => structuredClone(bootstrap),
    rehydrate_settings: () => structuredClone(bootstrap),
    get_ui_prefs: () => uiPrefs,
    save_ui_prefs: (a) => {
      uiPrefs = { ...uiPrefs, analyst_theme: String(a.themeId ?? uiPrefs.analyst_theme ?? "default"),
        ui_zoom: a.uiZoom !== undefined ? Number(a.uiZoom) : uiPrefs.ui_zoom,
        text_scale: a.textScale !== undefined ? Number(a.textScale) : uiPrefs.text_scale };
      if (a.followOsAppearance !== undefined) uiPrefs.follow_os_appearance = Boolean(a.followOsAppearance);
      if (a.preferredDarkTheme !== undefined) uiPrefs.preferred_dark_theme = String(a.preferredDarkTheme);
      if (a.preferredLightTheme !== undefined) uiPrefs.preferred_light_theme = String(a.preferredLightTheme);
      if (a.customThemeSeed !== undefined) uiPrefs.custom_theme_seed = a.customThemeSeed as Record<string, unknown>;
      return null;
    },
    save_queue_ui_prefs: (a) => {
      const incoming = (a.prefs as Partial<QueueUiPrefs> | undefined) ?? {};
      uiPrefs = { ...uiPrefs, queue_prefs: { ...(uiPrefs.queue_prefs ?? {}), ...incoming } };
      return uiPrefs;
    },
    save_workspace_ui_state: (a) => {
      const incoming = (a.uiState as Record<string, unknown> | undefined) ?? {};
      const mergedWs: Record<string, unknown> = { ...(uiPrefs.workspace_ui_state ?? {}) };
      for (const [k, v] of Object.entries(incoming)) {
        const prevSec = mergedWs[k];
        if (prevSec && typeof prevSec === "object" && !Array.isArray(prevSec) && v && typeof v === "object" && !Array.isArray(v)) {
          mergedWs[k] = { ...(prevSec as Record<string, unknown>), ...(v as Record<string, unknown>) };
        } else {
          mergedWs[k] = v;
        }
      }
      uiPrefs = { ...uiPrefs, workspace_ui_state: mergedWs };
      return uiPrefs;
    },
    list_alert_providers: () => getAllProviders(),
    save_custom_provider: (a) => {
      const cfg = a.config as CustomProviderConfig;
      const base = resolveProviderDescriptor(cfg.id || cfg.display_name);
      const next: ProviderDescriptor = {
        ...base, id: cfg.id || base.id, display_name: cfg.display_name || base.display_name,
        short_badge: cfg.short_badge || base.short_badge, category: cfg.category || base.category,
        ui_card_type: cfg.ui_card_type || base.ui_card_type, accent_color: cfg.accent_color || base.accent_color,
        builtin: false, configured: true, supports_polling: Boolean(cfg.poll_url),
      };
      const idx = customProviders.findIndex((p) => p.id === next.id);
      if (idx >= 0) customProviders[idx] = next; else customProviders.push(next);
      emitSyncEvent("providers_updated");
      return next;
    },
    delete_custom_provider: (a) => {
      const idx = customProviders.findIndex((p) => p.id === String(a.providerId ?? ""));
      if (idx >= 0) customProviders.splice(idx, 1);
      emitSyncEvent("providers_updated");
      return null;
    },
    import_alert_payload: (a) => {
      const raw = String(a.payload ?? "").trim();
      const formatHint = String(a.formatHint ?? "auto").toLowerCase();
      const providerId = String(a.providerId ?? "").trim();
      const tenantId = String(a.tenantId ?? "").trim();
      const autoTriage = a.autoTriage !== false;
      const ts = new Date().toISOString();
      const created: AlertQueueItem[] = [];
      const looksEml = formatHint === "eml" || (!raw.startsWith("{") && !raw.startsWith("[") && /^From:/im.test(raw) && /^Subject:/im.test(raw));
      if (looksEml) {
        const parsed = parseRawEml(raw);
        const desc = resolveProviderDescriptor(providerId || "checkpoint_harmony_email", getAllProviders());
        const id = `IMP-EML-${Date.now().toString().slice(-5)}`;
        const item: AlertQueueItem = {
          id, workspace_id: "ws_default", source: desc.id, external_id: id, source_label: desc.display_name, source_category: "email_security",
          title: `[Imported EML] ${parsed.subject}`, severity: parsed.email.auth.spf === "fail" || parsed.email.auth.dmarc === "fail" ? "high" : "medium",
          status: "new", disposition: "undetermined", assignee: "", tenant_id: tenantId || "acme-corp", entities: parsed.entities,
          summary: `Imported email from ${parsed.email.sender_email} to ${parsed.email.recipients.join(", ") || "recipient"}.`,
          raw_json: { format: "eml", subject: parsed.subject, from: parsed.email.sender_email }, occurred_at: ts, updated_at: ts, unread: true, closeout_note: "",
          fingerprint: `${desc.id}:${tenantId || "acme-corp"}:${parsed.email.sender_email}`,
          evidence: { ui_card_type: "email_security", email: parsed.email, facts: [{ label: "Import", value: "RFC-5322 .eml", group: "overview" }], observables: parsed.entities.map((v) => ({ kind: v.includes("@") ? "email" : "domain", value: v, role: "imported", reputation: "suspicious" })) },
        };
        if (autoTriage) item.ai_triage = buildSyntheticTriage(item);
        created.push(item);
      } else {
        let records: Record<string, unknown>[] = [];
        try {
          const parsed = JSON.parse(raw) as unknown;
          records = Array.isArray(parsed) ? (parsed as Record<string, unknown>[]) : [parsed as Record<string, unknown>];
        } catch {
          records = [{ title: raw.slice(0, 96) || "Imported Alert", summary: raw }];
        }
        records.forEach((rec, i) => {
          const ep = (rec.entityPayload as Record<string, unknown> | undefined) ?? rec;
          const src = providerId || (rec.eventId ? "checkpoint_harmony_email" : rec.pabReported ? "knowbe4_phisher" : rec.GUID ? "proofpoint_tap" : "custom_json");
          const desc = resolveProviderDescriptor(src, getAllProviders());
          const extId = String(rec.eventId ?? rec.id ?? rec.GUID ?? `IMP-${Date.now().toString().slice(-5)}-${i + 1}`);
          const sender = String(ep.fromEmail ?? ep.from ?? rec.sender ?? "");
          const subject = String(ep.subject ?? rec.subject ?? rec.title ?? `Imported ${desc.display_name} Finding`);
          const sev = String(rec.severity ?? "medium").toLowerCase();
          const tId = tenantId || String(rec.customerId ?? rec.tenantId ?? rec.cluster ?? "acme-corp");
          const recips = Array.isArray(ep.to) ? ep.to.map(String) : Array.isArray(rec.recipient) ? rec.recipient.map(String) : ep.to ? [String(ep.to)] : [];
          const hasEmail = Boolean(sender || desc.ui_card_type === "email_security");
          const authObj = (ep.auth as { spf?: string; dkim?: string; dmarc?: string } | undefined) ?? { spf: "fail", dkim: "none", dmarc: "fail" };
          const item: AlertQueueItem = {
            id: extId, workspace_id: "ws_default", source: desc.id, external_id: extId, source_label: desc.display_name, source_category: desc.category,
            title: rec.type ? `[${String(rec.type)}] ${subject}` : subject, severity: ["critical", "high", "medium", "low"].includes(sev) ? sev : "medium",
            status: "new", disposition: "undetermined", assignee: "", tenant_id: tId, entities: [sender, ...recips].filter(Boolean),
            summary: String(ep.bodyPreview ?? rec.summary ?? `Imported from ${desc.display_name}`),
            raw_json: rec, occurred_at: String(rec.detectionTime ?? ts), updated_at: ts, unread: true, closeout_note: "",
            fingerprint: `${desc.id}:${tId}:${extId.toLowerCase()}`,
            evidence: hasEmail
              ? {
                  ui_card_type: "email_security",
                  email: {
                    message_id: ep.messageId ? String(ep.messageId) : null, sender_email: sender || "unknown@sender.example",
                    sender_display_name: ep.fromName ? String(ep.fromName) : null, sender_domain: sender.includes("@") ? sender.split("@")[1] : null,
                    return_path: ep.returnPath ? String(ep.returnPath) : null, reply_to: ep.replyTo ? String(ep.replyTo) : null,
                    recipients: recips, cc: [], subject, auth: { spf: authObj.spf ?? "none", dkim: authObj.dkim ?? "none", dmarc: authObj.dmarc ?? "none" },
                    threat_type: rec.type ? String(rec.type) : "Phishing", detecting_engine: ep.detectingEngine ? String(ep.detectingEngine) : desc.display_name,
                    quarantine_status: rec.state ? String(rec.state).toLowerCase() : "imported", pab_reported: Boolean(rec.pabReported), is_simulated_phish: false,
                    attachments: Array.isArray(ep.attachments) ? (ep.attachments as EmailEvidence["attachments"]) : [],
                    links: Array.isArray(ep.links) ? ep.links.map((l) => typeof l === "string" ? { display_url: l, final_domain: l.replace(/^hxxps?:\/\//i, "").split("/")[0], verdict: "malicious", detections: "10/90" } : (l as EmailEvidence["links"][number])) : [],
                    headers: Array.isArray(rec.headers) ? (rec.headers as Array<[string, string]>) : [], body_preview: ep.bodyPreview ? String(ep.bodyPreview) : null,
                  },
                  facts: [{ label: "Provider", value: desc.display_name, group: "overview" }],
                  observables: [sender, ...recips].filter(Boolean).map((v) => ({ kind: "email", value: v, role: v === sender ? "sender" : "recipient", reputation: v === sender ? "malicious" : "benign" })),
                }
              : { ui_card_type: desc.ui_card_type, facts: [{ label: "Provider", value: desc.display_name, group: "overview" }], observables: [] },
          };
          if (autoTriage) item.ai_triage = buildSyntheticTriage(item);
          created.push(item);
        });
      }
      for (const item of [...created].reverse()) {
        queueItems.unshift(item);
        alertThreads[item.id] = [{ id: "default", alert_id: item.id, title: "Initial Triage", created_by: "analyst.demo", created_at: ts }];
      }
      emitSyncEvent("queue_updated");
      return created;
    },
    run_alert_ai_triage: (a) => {
      const alert = queueItems.find((q) => q.id === String(a.alertId ?? ""));
      if (!alert) return null;
      alert.ai_triage = buildSyntheticTriage(alert);
      alert.updated_at = new Date().toISOString();
      emitSyncEvent("queue_updated", { scope_id: alert.id });
      return { ...alert };
    },
    refine_closeout_note: (a) => {
      const alert = queueItems.find((q) => q.id === String(a.alertId ?? ""));
      const current = String(a.currentNote ?? "").trim();
      const style = String(a.style ?? "shorten").toLowerCase();
      const disp = String(a.disposition ?? "undetermined").replace(/_/g, " ");
      const id = alert?.external_id ?? String(a.alertId ?? "alert");
      const iocs = alert?.entities.slice(0, 4).join(", ") || "none";
      if (style === "shorten") return `${id} (${disp}): Verified alert telemetry (${iocs}). Closing per SOC triage review.`;
      if (style === "executive") return `Executive Summary: Alert ${id} for tenant ${alert?.tenant_id ?? "default"} was reviewed and classified as ${disp}. Controls operated as designed.`;
      if (style === "add_iocs") return `${current || `Reviewed ${id} (${disp}).`}\nIOCs: ${iocs}`;
      if (style === "regenerate" && alert) return buildSyntheticTriage(alert).draft_closeout_note;
      return current || `Reviewed ${id} and closed as ${disp} (entities: ${iocs}).`;
    },
    execute_provider_action: (a) => {
      const alert = queueItems.find((q) => q.id === String(a.alertId ?? ""));
      if (!alert) throw new Error(`Alert ${String(a.alertId)} not found`);
      const actionId = String(a.actionId ?? "closeout");
      const prov = resolveProviderDescriptor(alert.source, getAllProviders());
      const spec = prov.actions.find((x) => x.id === actionId);
      const isDestructive =
        actionId === "restore" || actionId === "close_threat_phishrip" ||
        spec?.risk_level === "destructive" || Boolean(spec?.requires_confirmation);
      const confirmed = (a.extraParams as Record<string, unknown> | undefined)?.confirm_destructive === true;
      if (isDestructive && !confirmed) {
        throw new Error(`Destructive action '${actionId}' requires explicit confirmation.`);
      }
      const res = applyAlertCloseout(alert, String(a.status ?? "closed"), String(a.disposition ?? "undetermined"), String(a.comment ?? ""), actionId, Boolean(a.teachKnowledge));
      emitSyncEvent("queue_updated", { scope_id: alert.id });
      return res;
    },
    bulk_closeout_alerts: (a) => {
      const ids = (a.alertIds as string[] | undefined) ?? [];
      const useAiDrafts = Boolean(a.useAiDrafts);
      const results: CloseoutActionResult[] = [];
      const destructiveIds = new Set(["restore", "close_threat_phishrip"]);
      for (const id of ids) {
        const alert = queueItems.find((q) => q.id === id);
        if (!alert) continue;
        const st = String(a.status ?? (useAiDrafts ? alert.ai_triage?.recommended_status : undefined) ?? "closed");
        const dp = String(a.disposition ?? (useAiDrafts ? alert.ai_triage?.recommended_disposition : undefined) ?? "false_positive");
        const note = String((useAiDrafts ? alert.ai_triage?.draft_closeout_note : undefined) ?? a.comment ?? "Bulk closed via SOCLens Queue.");
        const rawAct = (useAiDrafts ? alert.ai_triage?.recommended_action_id : undefined) ?? "bulk_closeout";
        const safeAct = destructiveIds.has(rawAct) ? "bulk_closeout" : rawAct;
        results.push(applyAlertCloseout(alert, st, dp, note, safeAct, false));
      }
      emitSyncEvent("queue_updated");
      return results;
    },
    find_similar_alerts: (a) => {
      const target = queueItems.find((q) => q.id === String(a.alertId ?? ""));
      if (!target) return [];
      const targetEntities = new Set(target.entities.map((e) => e.toLowerCase()));
      return queueItems.filter((other) => {
        if (other.id === target.id || other.tenant_id !== target.tenant_id) return false;
        if (target.fingerprint && other.fingerprint === target.fingerprint) return true;
        if (other.entities.some((e) => targetEntities.has(e.toLowerCase()))) return true;
        return other.source === target.source || other.source_category === target.source_category;
      });
    },
    fetch_alert_notes: (a) => {
      const target = queueItems.find((q) => q.id === String(a.alertId ?? ""));
      return target ? structuredClone(target) : null;
    },
    add_alert_note: (a): CloseoutActionResult => {
      const target = queueItems.find((q) => q.id === String(a.alertId ?? ""));
      if (!target) throw new Error(`Alert ${String(a.alertId)} not found`);
      const text = String(a.note ?? "").trim();
      if (!text) throw new Error("Note cannot be empty.");
      const ts = new Date().toISOString();
      const noteEntry: AlertNote = {
        id: `note_${Date.now()}`, text, author: bootstrap.identity.analyst_id,
        created_at: ts, source: target.source, kind: "note",
      };
      target.notes = [noteEntry, ...(target.notes ?? [])];
      target.updated_at = ts;
      const desc = resolveProviderDescriptor(target.source, getAllProviders());
      emitSyncEvent("queue_updated", { scope_id: target.id });
      return {
        alert: structuredClone(target),
        upstream_synced: desc.supports_writeback,
        upstream_message: desc.supports_writeback
          ? `Added note to ${target.external_id} in ${desc.display_name} (status unchanged)`
          : `Added local note to ${target.external_id}`,
        learning_created: false,
      };
    },
    list_chat_skills: () => DEFAULT_CHAT_SKILLS,
    list_saved_commands: () => {
      const actor = bootstrap.identity.analyst_id.trim().toLowerCase();
      return structuredClone(
        savedCommands
          .filter((c) => c.scope === "shared" || c.owner.trim().toLowerCase() === actor)
          .sort((a, b) => a.sort_order - b.sort_order || b.use_count - a.use_count || b.updated_at.localeCompare(a.updated_at)),
      );
    },
    save_saved_command: (a) => {
      const inp = (a.input as SaveSavedCommandInput | undefined) ?? { title: "", prompt_template: "", category: "hunt", scope: "personal" };
      const actor = bootstrap.identity.analyst_id;
      const existing = inp.id ? savedCommands.find((c) => c.id === inp.id) : undefined;
      if ((existing?.is_builtin || existing?.scope === "shared" || inp.scope === "shared") && isAnalystRolePreview) {
        throw new Error("Permission denied: administrator role is required for shared saved commands.");
      }
      if (existing && existing.scope === "personal" && existing.owner.toLowerCase() !== actor.toLowerCase()) {
        throw new Error("Permission denied: you can only modify your own personal saved commands.");
      }
      const ts = new Date().toISOString();
      const record: SavedCommand = existing
        ? {
            ...existing,
            title: String(inp.title ?? "").trim(),
            description: String(inp.description ?? "").trim(),
            prompt_template: String(inp.prompt_template ?? "").trim(),
            category: String(inp.category ?? existing.category).trim().toLowerCase(),
            scope: inp.scope ?? existing.scope,
            default_persona_id: inp.default_persona_id ?? null,
            default_lookback: inp.default_lookback ?? null,
            sort_order: inp.sort_order ?? existing.sort_order,
            updated_at: ts,
          }
        : {
            id: inp.id?.trim() || `cmd_${Date.now()}`,
            workspace_id: "ws_default",
            title: String(inp.title ?? "").trim(),
            description: String(inp.description ?? "").trim(),
            prompt_template: String(inp.prompt_template ?? "").trim(),
            category: String(inp.category ?? "hunt").trim().toLowerCase(),
            scope: inp.scope ?? "personal",
            owner: actor,
            default_persona_id: inp.default_persona_id ?? null,
            default_lookback: inp.default_lookback ?? null,
            is_builtin: false,
            use_count: 0,
            sort_order: inp.sort_order ?? 100,
            created_at: ts,
            updated_at: ts,
          };
      const idx = savedCommands.findIndex((c) => c.id === record.id);
      if (idx >= 0) savedCommands[idx] = record; else savedCommands.push(record);
      emitSyncEvent("saved_commands_updated", { scope_type: "saved_command", scope_id: record.id });
      return structuredClone(record);
    },
    delete_saved_command: (a) => {
      const id = String(a.commandId ?? "");
      const idx = savedCommands.findIndex((c) => c.id === id);
      if (idx < 0) throw new Error(`Not found: saved command ${id} does not exist.`);
      const existing = savedCommands[idx];
      if ((existing.is_builtin || existing.scope === "shared") && isAnalystRolePreview) {
        throw new Error("Permission denied: administrator role is required for shared saved commands.");
      }
      savedCommands.splice(idx, 1);
      emitSyncEvent("saved_commands_updated", { scope_type: "saved_command", scope_id: id });
      return null;
    },
    record_saved_command_use: (a) => {
      const id = String(a.commandId ?? "");
      const item = savedCommands.find((c) => c.id === id);
      if (!item) throw new Error(`Not found: saved command ${id} does not exist.`);
      item.use_count += 1;
      item.updated_at = new Date().toISOString();
      emitSyncEvent("saved_commands_updated", { scope_type: "saved_command", scope_id: id });
      return null;
    },
    list_personas: () => personas,
    upsert_persona: (a) => { const p = a.persona as Persona; const idx = personas.findIndex((x) => x.id === p.id); if (idx >= 0) personas[idx] = p; else personas.push(p); return p; },
    list_ai_models: (): AiModelsCatalog => ({
      default_provider: "openai",
      default_model: "gpt-4o",
      provider_defaults: {
        openai: "gpt-4o",
        anthropic: "claude-sonnet-4",
        gemini: "gemini-2.5-pro",
        ollama: "llama3.3:70b",
      },
      embedding_models: ["text-embedding-3-small", "text-embedding-3-large"],
      providers: [
        {
          provider: "openai",
          configured: true,
          ok: true,
          live_verified: true,
          swarm_supported: true,
          models: ["gpt-4o", "o3-mini"],
          embedding_models: ["text-embedding-3-small", "text-embedding-3-large"],
          base_url: "api.openai.com/v1",
        },
        {
          provider: "anthropic",
          configured: false,
          ok: false,
          live_verified: false,
          swarm_supported: true,
          models: [],
          embedding_models: [],
          base_url: "api.anthropic.com",
        },
        {
          provider: "gemini",
          configured: false,
          ok: false,
          live_verified: false,
          swarm_supported: true,
          models: [],
          embedding_models: [],
          base_url: "generativelanguage.googleapis.com",
        },
        {
          provider: "ollama",
          configured: false,
          ok: false,
          live_verified: false,
          swarm_supported: true,
          models: [],
          embedding_models: [],
          base_url: "localhost:11434",
        },
      ],
    }),
    list_knowledge: (a) => knowledge.filter((k) => (!a.tenantId || k.tenant_id === a.tenantId) && (!a.statusFilter || k.status === a.statusFilter)),
    add_knowledge_entry: (a) => {
      const tid = String(a.tenantId ?? "acme-corp");
      const entry: SocLearningEntry = { id: `kn_${Date.now()}`, tenant_id: tid, tenant_field: String(a.tenantField ?? "customer_code"), tenant_scope: tid === "global" ? "global" : "tenant", category: String(a.category ?? "pattern"), title: String(a.title ?? "New Learning"), lesson: String(a.lesson ?? ""), status: String(a.status ?? "pending"), source: "manual", tags: (a.tags as string[]) ?? [], created_at: new Date().toISOString() };
      knowledge.unshift(entry);
      return entry;
    },
    update_knowledge_entry: (a) => {
      const item = knowledge.find((k) => k.id === a.id);
      if (!item) throw new Error(`Not found: knowledge entry ${String(a.id ?? "")} does not exist.`);
      item.category = String(a.category ?? item.category).trim() || item.category;
      item.title = String(a.title ?? item.title).trim();
      item.lesson = String(a.lesson ?? item.lesson).trim();
      item.tags = Array.isArray(a.tags) ? a.tags.map((t) => String(t).trim()).filter(Boolean) : item.tags;
      emitSyncEvent("knowledge_updated");
      return { ...item };
    },
    review_knowledge_item: (a) => { const item = knowledge.find((k) => k.id === a.id); if (item) item.status = String(a.status ?? "approved"); return null; },
    commit_learning_proposals: (a): CommitLearningProposalsResult => {
      const messageId = String(a.messageId ?? "");
      const targetStatus = String(a.targetStatus ?? "approved") === "pending" ? "pending" : "approved";
      const items = ((a.items as ProposedLearningItem[] | undefined) ?? []).filter((i) => i.selected);
      const saved_entries: SocLearningEntry[] = items.map((item, idx) => {
        const entry: SocLearningEntry = { id: `kn_${Date.now()}_${idx}`, tenant_id: item.tenant_scope === "global" ? "global" : item.tenant_id || "acme-corp", tenant_field: item.tenant_field || "customer_code", tenant_scope: item.tenant_scope === "global" ? "global" : "tenant", category: item.category || "pattern", title: item.title, lesson: item.lesson, status: targetStatus, source: "slash_learn_ai", tags: item.tags ?? [], created_at: new Date().toISOString() };
        knowledge.unshift(entry);
        return entry;
      });
      const msg = findMessageById(messageId);
      const updated_card: LearningProposalCard = { status: targetStatus === "pending" ? "staged" : "approved", source_summary: msg?.learning_proposal?.source_summary ?? "Chat learning", items: (a.items as ProposedLearningItem[] | undefined) ?? msg?.learning_proposal?.items ?? [], committed_ids: saved_entries.map((e) => e.id) };
      if (msg) msg.learning_proposal = updated_card;
      emitSyncEvent("knowledge_updated");
      emitSyncEvent("chat_message_updated", { message_id: messageId });
      return { saved_entries, updated_card };
    },
    dismiss_learning_proposal: (a): LearningProposalCard => {
      const messageId = String(a.messageId ?? "");
      const msg = findMessageById(messageId);
      const updated_card: LearningProposalCard = { status: "dismissed", source_summary: msg?.learning_proposal?.source_summary ?? "Chat learning", items: msg?.learning_proposal?.items ?? [], committed_ids: [] };
      if (msg) msg.learning_proposal = updated_card;
      emitSyncEvent("chat_message_updated", { message_id: messageId });
      return updated_card;
    },
    get_chat_messages: (a) => messagesByScope[scopeKey(a)] ?? [],
    get_live_chat_states: () => [],
    send_chat_message: (a) => {
      const key = scopeKey(a);
      if (!messagesByScope[key]) messagesByScope[key] = [];
      const rawPrompt = String(a.prompt ?? "").trim();
      const tenant = String(a.tenantId ?? "acme-corp");
      const userMsg: ChatMessage = { id: `msg_${Date.now()}_u`, scope_type: String(a.scopeType ?? "channel"), scope_id: String(a.scopeId ?? ""), sub_id: String(a.subId ?? "default"), role: "user", author: bootstrap.identity.analyst_id, content: rawPrompt, thinking_steps: [], tool_calls: [], matched_findings: [], created_at: new Date().toISOString() };
      const personaMatch = rawPrompt.match(/^@([a-z0-9_-]+)\s*(.*)$/is);
      const matchedPersona = personaMatch ? personas.find((p) => p.handle.toLowerCase() === personaMatch[1].toLowerCase()) : undefined;
      const effectivePrompt = matchedPersona ? (personaMatch?.[2] ?? "").trim() : rawPrompt;
      const author = matchedPersona?.name ?? "SOC Investigator";
      const skillMatch = effectivePrompt.match(/^(\/[a-z0-9_-]+)(?:\s+(.*))?$/is);
      const cmd = skillMatch ? skillMatch[1].toLowerCase() : "";
      const arg = skillMatch?.[2]?.trim() ?? "";

      let content = `Preview response for \`${rawPrompt.slice(0, 60)}\` in tenant \`${tenant}\`.`;
      const thinking_steps = matchedPersona ? [`Activated persona @${matchedPersona.handle}`] : ["Analyzed prompt in preview mode"];
      const tool_calls: ChatMessage["tool_calls"] = [];
      const matched_findings: string[] = [];
      let sigma_card: ChatMessage["sigma_card"];
      let learning_proposal: ChatMessage["learning_proposal"];

      if (cmd === "/ioc" || cmd === "/lookup") {
        const indicator = arg || "203.0.113.42";
        thinking_steps.push(`Ran 16-feed passive OSINT enrichment for ${indicator}`);
        tool_calls.push({ tool_name: "osint_lookup_ioc", summary: `16 feeds queried for ${indicator}`, status: "ok", duration_ms: 112 });
        matched_findings.push(`${indicator} -> High-confidence C2 infrastructure`);
        content = `### IOC Enrichment: \`${indicator}\`\n\n| Feed | Verdict | Confidence | Notes |\n| --- | --- | --- | --- |\n| VirusTotal | Malicious | 92/100 | 11/94 engines flagged C2 |\n| AbuseIPDB | Suspicious | 84/100 | ASN 64512 · Beacon activity |`;
      } else if (cmd === "/sigma") {
        thinking_steps.push("Compiled Sigma YAML to Splunk SPL, CIM tstats, ES savedsearch, and S1QL");
        content = `Compiled Sigma rule for \`${tenant}\`:`;
        sigma_card = { title: "Suspicious Encoded PowerShell Execution", pipeline: "splunk_cim", spl: `index=edr customer_code="${tenant}" process_name="powershell.exe" CommandLine="*-enc*"`, cim_tstats: "| tstats count from datamodel=Endpoint.Processes where Processes.process_name=powershell.exe by Processes.dest, Processes.user", savedsearch: "[SOCLens - Encoded PowerShell]\nsearch = index=edr process_name=powershell.exe", s1ql: "SrcProcName = 'powershell.exe' AND CmdLine ContainsAnyCase '-enc'" };
      } else if (cmd === "/spl") {
        const spl = arg || `index=edr customer_code="${tenant}" | stats count by host`;
        thinking_steps.push("Validated read-only SPL syntax");
        tool_calls.push({ tool_name: "splunk_search_oneshot", summary: "Read-only SPL guard passed (3 rows)", status: "ok", duration_ms: 94 });
        content = `**SPL Validated (Read-Only Guard Passed)**\n\n\`\`\`spl\n${spl}\n\`\`\``;
      } else if (cmd === "/learn") {
        const existingMsgs = messagesByScope[key] ?? [];
        const queueAlert = userMsg.scope_type === "queue" ? queueItems.find((q) => q.id === userMsg.scope_id) : undefined;
        const effectiveTenant = queueAlert?.tenant_id || tenant || "acme-corp";
        const items: ProposedLearningItem[] = [{
          proposal_id: `prop_${Date.now()}_1`, tenant_id: effectiveTenant, tenant_field: "customer_code", tenant_scope: "tenant",
          category: queueAlert ? "incident_pattern" : "pattern",
          title: arg ? `SOC Takeaway: ${arg.slice(0, 64)}` : queueAlert ? `${queueAlert.external_id}: Triage Pattern` : "Encoded PowerShell C2 Egress Pattern",
          lesson: arg || (queueAlert ? `Alert ${queueAlert.external_id} on ${queueAlert.entities[0] ?? "asset"} correlates with tenant ${effectiveTenant}.` : "winword.exe spawning powershell.exe -EncodedCommand indicates macro C2."),
          rationale: queueAlert ? `Synthesized from Queue alert ${queueAlert.external_id}.` : `Synthesized from ${existingMsgs.length} message(s).`,
          tags: [queueAlert?.source ?? "powershell", effectiveTenant], selected: true,
        }];
        thinking_steps.push("Synthesized SOC learning proposal for review");
        tool_calls.push({ tool_name: "ai_learn_synthesizer", summary: `Proposed ${items.length} learning item(s)`, status: "ok", duration_ms: 84 });
        content = "### This is what I want to learn\n\nI reviewed the current conversation and prepared the SOC knowledge proposals below.";
        learning_proposal = { status: "proposed", source_summary: queueAlert ? `Queue ${queueAlert.external_id}` : `${existingMsgs.length} msg(s)`, items, committed_ids: [] };
      } else if (cmd === "/triage") {
        content = `**BLUF:** High-confidence activity in \`${tenant}\` (${arg || "active scope"}).\n- **Blast Radius:** Isolated to 1 asset\n- **Next Step:** Apply recommended closeout.`;
      } else if (cmd === "/hunt") {
        content = `### Threat Hunt Plan (${arg || "Lateral Movement"})\n\n\`\`\`spl\nindex=edr customer_code="${tenant}" EventCode=4624 Logon_Type=3 | stats dc(dest) by user\n\`\`\``;
      } else if (cmd === "/report") {
        content = `### Incident Summary Report (${tenant})\n\n- **Scope:** ${arg || "Active investigation"}\n- **Containment:** Recommended.`;
      } else if (cmd === "/mitre") {
        content = `### MITRE ATT&CK Mapping\n\n- **TA0002:** \`T1059.001\` PowerShell\n- **TA0011:** \`T1071.001\` Web Protocols`;
      } else if (cmd === "/decode") {
        content = `### Safe Payload Decode\n\n- **Input:** \`${arg || "aHR0cHM6Ly9leGFtcGxlLmNvbQ=="}\`\n- **Decoded:** \`IEX (New-Object Net.WebClient)...\` (defanged)`;
      } else if (cmd === "/help") {
        content = "### Available `/` Skills & `@` Personas\n\n`/ioc` · `/sigma` · `/spl` · `/triage` · `/hunt` · `/report` · `/mitre` · `/decode` · `/learn`";
      }
      const aiMsg: ChatMessage = { id: `msg_${Date.now()}_a`, scope_type: userMsg.scope_type, scope_id: userMsg.scope_id, sub_id: userMsg.sub_id, role: "assistant", author, content, thinking_steps, tool_calls, matched_findings, sigma_card, learning_proposal, created_at: new Date().toISOString() };
      messagesByScope[key].push(userMsg, aiMsg);
      return aiMsg;
    },
    create_channel: (a) => { const ch: Channel = { id: `ch_${Date.now()}`, workspace_id: "ws_default", slug: String(a.name ?? "new-hunt").toLowerCase().replace(/\s+/g, "-"), name: String(a.name ?? "New Hunt"), kind: (a.kind as Channel["kind"]) ?? "hunt_channel", is_shared: Boolean(a.isShared), share_scope: (a.shareScope as ShareScope) ?? (a.isShared ? "team" : "private"), shared_with: (a.sharedWith as string[]) ?? [], group_id: (a.groupId as string | null) ?? null, owner: bootstrap.identity.analyst_id, topic: String(a.topic ?? ""), unread_count: 0 }; channels.push(ch); return ch; },
    rename_channel: (a) => { const ch = channels.find((c) => c.id === a.channelId); if (ch) ch.name = String(a.name ?? ch.name); return ch; },
    delete_channel: (a) => { const idx = channels.findIndex((c) => c.id === a.channelId); if (idx >= 0) channels.splice(idx, 1); delete messagesByScope[`channel:${String(a.channelId ?? "")}:default`]; return null; },
    clear_channel_messages: (a) => { messagesByScope[`channel:${String(a.channelId ?? "")}:default`] = []; return null; },
    duplicate_channel: (a) => { const src = channels.find((c) => c.id === a.channelId); if (!src) return null; const copyId = `ch_${Date.now()}`; const copy: Channel = { ...src, id: copyId, slug: `${src.slug}-copy`, name: `${src.name} (Copy)`, is_pinned: false, sort_order: channels.length + 1, unread_count: 0 }; channels.push(copy); messagesByScope[`channel:${copyId}:default`] = (messagesByScope[`channel:${src.id}:default`] ?? []).map((m, idx) => ({ ...m, id: `${m.id}_copy_${idx}`, scope_id: copyId })); return copy; },
    set_channel_pinned: (a) => { const ch = channels.find((c) => c.id === a.channelId); if (ch) ch.is_pinned = Boolean(a.pinned); return ch; },
    mark_channel_read: (a) => { const ch = channels.find((c) => c.id === a.channelId); if (ch) ch.unread_count = 0; return ch; },
    update_channel_sharing: (a) => { const ch = channels.find((c) => c.id === a.channelId); if (ch) { ch.share_scope = a.shareScope as ShareScope; ch.is_shared = ch.share_scope !== "private"; ch.shared_with = (a.sharedWith as string[]) ?? []; } return ch; },
    list_known_analysts: () => ["analyst.demo", "alice.tier2", "bob.lead", "carol.ir"],
    list_chat_groups: () => chatGroups,
    create_chat_group: (a) => { const g: ChatGroup = { id: `grp_${Date.now()}`, workspace_id: "ws_default", name: String(a.name ?? "Group"), color: String(a.color ?? "#38bdf8"), owner: bootstrap.identity.analyst_id, is_shared: Boolean(a.isShared), sort_order: chatGroups.length + 1, is_collapsed: false, created_at: now, updated_at: now }; chatGroups.push(g); return g; },
    update_chat_group: (a) => { const g = chatGroups.find((x) => x.id === a.groupId); if (g) Object.assign(g, { ...a, groupId: undefined }); return g; },
    delete_chat_group: (a) => { const idx = chatGroups.findIndex((x) => x.id === a.groupId); if (idx >= 0) chatGroups.splice(idx, 1); channels.forEach((c) => { if (c.group_id === a.groupId) c.group_id = null; }); return null; },
    assign_channel_group: (a) => { const ch = channels.find((c) => c.id === a.channelId); if (ch) ch.group_id = (a.groupId as string | null) ?? null; return ch; },
    list_available_tools: (a) => {
      const includePolicyDisabled = Boolean(a?.includePolicyDisabled);
      const enabledSet = new Set(bootstrap.enabled_integrations ?? []);
      const disabledSet = new Set((bootstrap.policy.disabled_tools ?? []).map((t) => t.toLowerCase()));
      return filterToolsByEnabledIntegrations(tools, enabledSet).filter(
        (t) => includePolicyDisabled || !disabledSet.has(t.name.toLowerCase()),
      );
    },
    get_chat_tool_config: (a) => toolConfigs[scopeKey(a)] ?? { tools_enabled: true, mode: "all", enabled_tools: [], disabled_tools: [] },
    set_chat_tool_config: (a) => { const cfg = a.config as ChatToolConfig; toolConfigs[scopeKey(a)] = cfg; return cfg; },
    update_typing_presence: () => null,
    auto_name_chat: () => "PowerShell C2 Hunt",
    set_kill_switch: (a) => { bootstrap.policy.kill_switch_engaged = Boolean(a.engaged); return bootstrap.policy.kill_switch_engaged; },
    stop_ai_run: () => true,
    list_active_runs: () => activeRuns,
    list_queue_items: () => structuredClone(queueItems),
    assign_alert_to_self: (a) => { const q = queueItems.find((x) => x.id === a.alertId); if (q) { const own = q.source === "splunk_es" ? (bootstrap.settings.custom_fields?.splunk_es_user?.trim() || "daniel.brooks") : bootstrap.identity.analyst_id; q.assignee = own; emitSyncEvent("queue_updated", { scope_id: q.id }); } return q ? structuredClone(q) : undefined; },
    list_splunk_es_users: () => [
      { username: "admin", realname: "Administrator", email: "admin@example.com", roles: ["admin"] },
      { username: "daniel.brooks", realname: "Daniel Brooks (Tier 3)", email: "daniel.brooks@example.com", roles: ["ess_admin"] },
      { username: "analyst.demo", realname: "Demo Analyst", email: "analyst.demo@example.com", roles: ["ess_analyst"] },
      { username: "emily.carter", realname: "Emily Carter", email: "emily.carter@example.com", roles: ["ess_analyst"] },
    ],
    list_integration_users: (a): IntegrationUsersResponse => {
      const id = String(a?.integrationId ?? "").trim().toLowerCase();
      const enabledSet = new Set(bootstrap.enabled_integrations ?? []);
      if (!enabledSet.has(id)) {
        return { integration_id: id, users: [], hydrated: false, source: "not_configured", error: null };
      }
      return {
        integration_id: id,
        users: previewIntegrationUsersFor(id),
        hydrated: true,
        source: id,
        error: null,
      };
    },
    list_grafana_datasources: (): GrafanaDatasourceOption[] => [
      { uid: "loki-prod", name: "Loki Production Logs", ds_type: "loki", is_default: true },
      { uid: "loki-sec", name: "Loki Security Audit", ds_type: "loki", is_default: false },
      { uid: "prom-mimir", name: "Mimir Metrics", ds_type: "prometheus", is_default: true },
    ],
    get_alert_threads: (a) => structuredClone(alertThreads[String(a.alertId ?? "")] ?? []),
    create_alert_thread: (a) => { const aid = String(a.alertId ?? ""); const t: AlertTriageThread = { id: `thr_${Date.now()}`, alert_id: aid, title: String(a.title ?? "Triage"), created_by: bootstrap.identity.analyst_id, created_at: new Date().toISOString() }; if (!alertThreads[aid]) alertThreads[aid] = []; alertThreads[aid].push(t); return t; },
    rename_alert_thread: (a) => ({ id: String(a.threadId), alert_id: "", title: String(a.title), created_by: "analyst.demo", created_at: now }),
    delete_alert_thread: (a) => {
      const tid = String(a.threadId ?? "");
      if (tid === "_primary" || tid === "default") throw new Error("Cannot delete primary triage thread");
      for (const [aid, list] of Object.entries(alertThreads)) {
        const idx = list.findIndex((t) => t.id === tid);
        if (idx >= 0) { list.splice(idx, 1); delete messagesByScope[`queue:${aid}:${tid}`]; break; }
      }
      return null;
    },
    closeout_alert: (a) => { const q = queueItems.find((x) => x.id === a.alertId); if (q) { applyAlertCloseout(q, String(a.status ?? "closed"), String(a.disposition ?? "true_positive"), String(a.comment ?? "")); emitSyncEvent("queue_updated", { scope_id: q.id }); } return null; },
    get_alert_event_url: (a) => { const q = queueItems.find((x) => x.id === a.alertId); if (!q || q.source === "demo") return null; const pfx = ["https", "://"].join(""); const enc = encodeURIComponent(q.external_id); return q.source === "splunk_es" ? `${pfx}splunk.example.com:8000/en-US/app/SplunkEnterpriseSecuritySuite/incident_review?search=${encodeURIComponent(`event_id="${q.external_id}"`)}` : q.source === "sentinel_one" ? `${pfx}s1.example.com/incidents/threats/${enc}/overview` : q.source === "recorded_future" ? `${pfx}app.recordedfuture.com/live/sc/notification/?id=${enc}` : `${pfx}portal.example.com/events/${enc}`; },
    open_alert_event_url: (a) => { const u = handlers.get_alert_event_url(a); if (!u) throw new Error("Source URL is not configured for this alert."); return u; },
    list_audit_logs: () => auditLogs,
    list_sigma_library: () => sigmaLibrary,
    scan_sigma_folder: () => sigmaLibrary,
    convert_sigma: () => [],
    export_sigma_bulk: () => ({ total_rules: 1, exported_rules: 1, generated_files: [] }),
    dry_run_splunk_query: () => ({ ok: true, rows: 3 }),
    ...buildSigmaStudioDevPreviewHandlers(),
    get_osint_feed_catalog: () => {
      const enabled = bootstrap.enabled_integrations ?? [];
      const osintEnabled = enabled.includes("osint");
      const rfEnabled = enabled.includes("recorded_future");
      return buildDevPreviewOsintCatalog(osintEnabled, rfEnabled, new Set(bootstrap.configured_secrets));
    },
    open_osint_external_url: (a) => {
      const url = String(a?.url ?? "").trim();
      if (!isSafeExternalHttpsUrl(url)) {
        throw new Error("Blocked non-allowlisted OSINT portal URL.");
      }
      return url;
    },
    lookup_ioc_intel: (a) => {
      const enabled = bootstrap.enabled_integrations ?? [];
      const osintEnabled = enabled.includes("osint");
      const rfEnabled = enabled.includes("recorded_future");
      const catalog = buildDevPreviewOsintCatalog(
        osintEnabled,
        rfEnabled,
        new Set(bootstrap.configured_secrets),
      );
      return buildDevPreviewOsintLookup(String(a.indicator ?? ""), catalog);
    },
    sync_connectors_now: () => 0,
    sync_connectors_detailed: () => ({ total_synced: 0, tenants_discovered: discoveredTenants.length, sources: [] }),
    list_discovered_tenants: () => discoveredTenants,
    test_connector_health: (): ConnectorHealthCard[] => DEV_PREVIEW_HEALTH_CARDS,
    list_admin_controlled_settings: () => adminSettings,
    upsert_admin_controlled_setting: (a) => {
      if (!bootstrap.is_admin) throw new Error("Permission denied: administrator role required.");
      const key = String(a?.key ?? "").trim().toLowerCase();
      const val = String(a?.value ?? "").trim();
      const category = String(a?.category ?? "general");
      const isSensitive = Boolean(a?.isSensitive);
      const locked = a?.lockedForAnalysts !== false;
      const existing = adminSettings.find((r) => r.key === key);
      if (existing) {
        existing.value_display = isSensitive ? "********" : val;
        existing.locked_for_analysts = locked;
        existing.is_sensitive = isSensitive;
        existing.updated_at = new Date().toISOString();
      } else {
        adminSettings.push({
          key,
          category,
          value_display: isSensitive ? "********" : val,
          configured: Boolean(val),
          is_sensitive: isSensitive,
          locked_for_analysts: locked,
          updated_by: bootstrap.identity.analyst_id,
          updated_at: new Date().toISOString(),
        });
      }
      const item = structuredItems.find((s) => s.key === key);
      if (item) {
        item.value = isSensitive ? "********" : val;
        item.configured = Boolean(val);
        item.source = "db_admin";
        item.locked = locked;
        item.db_controlled = true;
      }
      if (key.endsWith("_enabled")) {
        bootstrap.settings.custom_fields = { ...(bootstrap.settings.custom_fields ?? {}), [key]: val };
        recomputeEnabledIntegrations();
      }
      bootstrap.db_controlled_count = adminSettings.length;
      return structuredClone(adminSettings);
    },
    delete_admin_controlled_setting: (a) => {
      if (!bootstrap.is_admin) throw new Error("Permission denied: administrator role required.");
      const key = String(a?.key ?? "").trim().toLowerCase();
      const idx = adminSettings.findIndex((r) => r.key === key);
      if (idx >= 0) adminSettings.splice(idx, 1);
      const item = structuredItems.find((s) => s.key === key);
      if (item) {
        item.locked = false;
        item.db_controlled = false;
        item.source = "unset";
        item.configured = false;
        item.value = "";
      }
      bootstrap.db_controlled_count = adminSettings.length;
      return structuredClone(adminSettings);
    },
    get_structured_settings: (): StructuredSettingsPayload => ({
      categories: DEV_PREVIEW_SETTINGS_CATEGORIES,
      settings: structuredClone(structuredItems), active_profile: "default", target_profile: "default", profiles: ["default"],
      settings_path: "local-vault://default", encryption_summary: "Argon2id + AES-256-GCM-SIV (Preview)", db_backend: isPostgresPreview ? "postgres" : "sqlite", db_controlled_count: adminSettings.length, enabled_integrations: bootstrap.enabled_integrations ?? [], is_admin: bootstrap.is_admin, caller_role: bootstrap.caller_role,
    }),
    ...buildEntityPreviewHandlers({ knowledge, queueItems, entities: previewEntities, edges: previewEdges, staticEntries, suggestions, emitSyncEvent }),
    ...buildStaticContextPreviewHandlers({ staticEntries, suggestions, entities: previewEntities, knowledge, emitSyncEvent }),
    ...trioHandlers,
    save_settings: (a) => {
      if (a?.policy) bootstrap.policy = a.policy as BootstrapState["policy"];
      if (a?.settings) bootstrap.settings = a.settings as BootstrapState["settings"];
      recomputeEnabledIntegrations();
      return structuredClone(bootstrap);
    },
    save_grafana_instances: (a) => {
      trioHandlers.save_grafana_instances?.(a);
      return structuredClone(bootstrap);
    },
    save_structured_settings: (a) => {
      const updates = (a?.updates as Record<string, string>) ?? {};
      const clearKeys = (a?.clearKeys as string[]) ?? [];
      if (!bootstrap.is_admin) {
        for (const k of [...clearKeys, ...Object.keys(updates)]) {
          const item = structuredItems.find((s) => s.key === k);
          if (item?.locked || item?.privileged || k.endsWith("_enabled")) {
            throw new Error(`Permission denied: setting '${k}' requires administrator role.`);
          }
        }
      }
      const nextCf = { ...(bootstrap.settings.custom_fields ?? {}) };
      for (const k of clearKeys) {
        const item = structuredItems.find((s) => s.key === k);
        if (item?.locked) continue;
        delete nextCf[k];
        if (item) {
          item.value = "";
          item.configured = false;
          item.source = "unset";
        }
      }
      for (const [k, v] of Object.entries(updates)) {
        const key = k.trim().toLowerCase();
        const trimmed = v.trim();
        if (trimmed === "********" || !trimmed) continue;
        nextCf[key] = trimmed;
        const dbRow = adminSettings.find((r) => r.key === key);
        const item = structuredItems.find((s) => s.key === key);
        if (dbRow) {
          dbRow.value_display = dbRow.is_sensitive ? "********" : trimmed;
          dbRow.configured = true;
          dbRow.updated_at = new Date().toISOString();
        }
        if (item) {
          item.value = item.secret ? "********" : trimmed;
          item.configured = true;
          item.source = dbRow ? "db_admin" : "local";
        }
      }
      bootstrap.settings.custom_fields = nextCf;
      recomputeEnabledIntegrations();
      return structuredClone(bootstrap);
    },
    switch_or_create_profile: () => bootstrap,
    import_settings_from_path: () => bootstrap,
    configure_database_backend: () => "sqlite",
    test_database_connection: () => ({ ok: true, dialect: "sqlite", detail: "Preview SQLite in-memory" }),
    hydrate_pam_secrets: () => 0,
    start_copilot_oauth: () => ({ user_code: "DEMO-1234", verification_uri: "login.example.com/device", message: "Preview mode" }),
    list_provider_field_mappings: (a) => {
      const pid = typeof a.providerId === "string" ? a.providerId.trim().toLowerCase() : "";
      const list = (w.__SOCLENS_DEV_FIELD_MAPPINGS__ as Array<Record<string, unknown>> | undefined) ?? [];
      if (!pid) return structuredClone(list);
      return structuredClone(list.filter((m) => m.provider_id === pid || m.provider_id === "*"));
    },
    upsert_provider_field_mapping: (a) => {
      const inp = (a.input as Record<string, unknown>) ?? {};
      const list = ((w.__SOCLENS_DEV_FIELD_MAPPINGS__ as Array<Record<string, unknown>> | undefined) ??= []);
      const pid = String(inp.provider_id ?? "*").trim().toLowerCase();
      const fp = String(inp.field_path ?? "").trim();
      const idx = list.findIndex((m) => m.id === inp.id || (m.provider_id === pid && String(m.field_path).toLowerCase() === fp.toLowerCase()));
      const ts = new Date().toISOString();
      const row = {
        id: idx >= 0 ? list[idx].id : String(inp.id ?? `fm_${Date.now()}`),
        provider_id: pid,
        field_path: fp,
        display_label: String(inp.display_label ?? fp).trim(),
        target_section: String(inp.target_section ?? "overview"),
        semantic_type: String(inp.semantic_type ?? "plain"),
        description: String(inp.description ?? ""),
        locked_for_analysts: Boolean(inp.locked_for_analysts),
        created_by: idx >= 0 ? list[idx].created_by : bootstrap.identity.analyst_id,
        updated_by: bootstrap.identity.analyst_id,
        created_at: idx >= 0 ? list[idx].created_at : ts,
        updated_at: ts,
      };
      if (idx >= 0) list[idx] = row; else list.push(row);
      emitSyncEvent("field_mappings_updated", { scope_type: "provider", scope_id: pid, sub_id: String(row.id) });
      return structuredClone(row);
    },
    delete_provider_field_mapping: (a) => {
      const id = String(a.id ?? "");
      const list = ((w.__SOCLENS_DEV_FIELD_MAPPINGS__ as Array<Record<string, unknown>> | undefined) ??= []);
      const idx = list.findIndex((m) => m.id === id);
      if (idx < 0) return false;
      const [removed] = list.splice(idx, 1);
      emitSyncEvent("field_mappings_updated", { scope_type: "provider", scope_id: String(removed.provider_id ?? "*"), sub_id: id });
      return true;
    },
    ...swarmState.handlers,
    ...buildAuthDevPreviewHandlers({
      bootstrap,
      isPostgresPreview,
      isAnalystRolePreview,
      emitWindowEvent,
    }),
  };

  const w = window as unknown as Record<string, unknown>;
  w.__SOCLENS_DEV_PREVIEW__ = true;
  w.__SOCLENS_DEV_SWARM_BRIDGE__ = {
    startWithChannel: swarmState.startWithChannel,
    setRole: swarmState.setRole,
  };
  w.__TAURI_EVENT_PLUGIN_INTERNALS__ = { unregisterListener: (ev: string, id: number) => eventListeners.get(ev)?.delete(id) };
  w.__TAURI_INTERNALS__ = {
    callbacks,
    metadata: { currentWindow: { label: "main" }, currentWebview: { label: "main", windowLabel: "main" } },
    convertFileSrc: (p: string) => p,
    transformCallback: (fn: (data: unknown) => void, once = false) => { const id = nextCbId++; callbacks.set(id, { fn, once }); return id; },
    unregisterCallback: (id: number) => callbacks.delete(id),
    runCallback: (id: number, data: unknown) => { const cb = callbacks.get(id); if (!cb) return; if (cb.once) callbacks.delete(id); cb.fn(data); },
    invoke: async (cmd: string, args: Record<string, unknown> = {}) => {
      const handler = handlers[cmd];
      if (!handler) { console.warn(`[devPreview] unhandled IPC command: ${cmd}`, args); return null; }
      return handler(args);
    },
  };
}
