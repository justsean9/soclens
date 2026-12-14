import { screen } from "@testing-library/react";
import type userEvent from "@testing-library/user-event";
import type { Mock } from "vitest";
import { makeRoleElevationStatus, makeUnlockedAuthStatus } from "./authTestFixtures";
import { DEFAULT_BUILT_IN_PROVIDERS } from "../../lib/alertProviders";
import type { AlertNote, AlertQueueItem, CustomProviderConfig, ProviderDescriptor } from "../../types";

const NOW_ISO = new Date().toISOString();

export function makeAlert(overrides: Partial<AlertQueueItem> & Pick<AlertQueueItem, "id" | "source" | "external_id" | "title">): AlertQueueItem {
  return {
    workspace_id: "ws_default", severity: "high", status: "new", disposition: "undetermined",
    assignee: "", tenant_id: "acme-corp", entities: [], summary: "", raw_json: {},
    occurred_at: NOW_ISO, updated_at: NOW_ISO, unread: true, ai_triage: null, notes: [], ...overrides,
  };
}

function createHydratedProviders(): ProviderDescriptor[] {
  return structuredClone(DEFAULT_BUILT_IN_PROVIDERS).map((p) => {
    if (p.id === "splunk_es") {
      return {
        ...p,
        configured: true,
        statuses: [
          ...p.statuses,
          { value: "6", label: "CUSTOM - Escalated to Client (Malicious)", is_closed: false, is_custom: true },
          { value: "9", label: "CUSTOM - Closed (SOC Verified)", is_closed: true, is_custom: true },
        ],
        dispositions: [
          { value: "disposition:1", label: "True Positive - Suspicious Activity", tone: "danger" },
          { value: "disposition:3", label: "False Positive - Incorrect Analytic Logic", tone: "ok" },
          { value: "disposition:6", label: "Undetermined", tone: "neutral" },
          { value: "disposition:7", label: "CUSTOM - True Positive (Confirmed Malicious)", tone: "danger" },
          { value: "disposition:10", label: "CUSTOM - Known Noise / Tuning Needed", tone: "warn" },
        ],
      };
    }
    if (p.id === "recorded_future" || p.id === "sentinel_one") {
      return { ...p, configured: false };
    }
    return p;
  });
}

function createQueueFixtures(): AlertQueueItem[] {
  return [
    makeAlert({
      id: "alert_es_1", source: "splunk_es", source_label: "Splunk ES", source_category: "siem",
      external_id: "ES-NOTABLE-4821", title: "Encoded PowerShell Staging", assignee: "bob-tier2",
      tenant_id: "contoso-prod", entities: ["win-wks-042.contoso.example", "203.0.113.88"],
      summary: "winword.exe spawned powershell.exe with encoded payload.",
      raw_json: { host: "win-wks-042.contoso.example", rule: "Encoded PowerShell Staging" },
    }),
    makeAlert({
      id: "alert_es_closed", source: "splunk_es", source_label: "Splunk ES", source_category: "siem",
      external_id: "ES-NOTABLE-4999", title: "Already Closed Lateral Scan Notable",
      severity: "medium", status: "9", status_label: "CUSTOM - Closed (SOC Verified)",
      disposition: "disposition:7", disposition_label: "CUSTOM - True Positive (Confirmed Malicious)",
      assignee: "alice", tenant_id: "contoso-prod", entities: ["198.51.100.14"],
      summary: "Previously verified and closed upstream in Splunk ES.",
      raw_json: { status_end: "true", status_group: "Closed" },
      ai_triage: {
        status: "ready", verdict: "true_positive", confidence: 88,
        executive_summary: "Confirmed true positive; already closed upstream.",
        reasoning_steps: [], recommended_disposition: "disposition:7", recommended_status: "9",
        recommended_action_id: "mark_in_progress", recommended_actions: ["mark_in_progress"],
        draft_closeout_note: "Confirmed true positive.", matched_memory_ids: [], similar_alert_ids: [], triaged_at: NOW_ISO,
      },
    }),
    makeAlert({
      id: "alert_cp_1", source: "checkpoint_harmony_email", source_label: "Check Point Harmony Email",
      source_category: "email_security", external_id: "CP-EVT-88412",
      title: "URGENT: Q4 Vendor Wire Instructions", assignee: "carol-soc", tenant_id: "acme-corp",
      entities: ["cfo-desk@lookalike-acme.example", "login-acme-verify.example"],
      summary: "Quarantined BEC wire-fraud email.", raw_json: { eventId: "CP-EVT-88412", state: "Quarantined" },
      ai_triage: {
        status: "ready", verdict: "true_positive", confidence: 94,
        executive_summary: "Spoofed billing wire phish failed SPF and DMARC.",
        reasoning_steps: [{ label: "SPF/DKIM/DMARC Check", outcome: "fail", detail: "SPF fail, DMARC fail" }],
        recommended_disposition: "true_positive", recommended_status: "closed",
        recommended_action_id: "close_malicious_keep_quarantined", recommended_actions: ["close_malicious_keep_quarantined"],
        draft_closeout_note: "Confirmed credential phishing email from lookalike-acme.example; kept quarantined.",
        matched_memory_ids: [], similar_alert_ids: [], triaged_at: NOW_ISO,
      },
      evidence: {
        ui_card_type: "email_security", facts: [], observables: [],
        email: {
          message_id: "<wire-88412@lookalike-acme.example>",
          sender_email: "cfo-desk@lookalike-acme.example", sender_display_name: "Acme CFO Office",
          sender_domain: "lookalike-acme.example", return_path: "bounce@bulk-relay.example",
          reply_to: "paydesk@external-mail.example", recipients: ["ap-team@acme.example"], cc: [],
          subject: "URGENT: Q4 Vendor Wire Instructions", auth: { spf: "fail", dkim: "none", dmarc: "fail" },
          threat_type: "Phishing", detecting_engine: "Harmony Anti-Phishing ML", quarantine_status: "quarantined",
          pab_reported: false, is_simulated_phish: false,
          attachments: [{ filename: "Wire_Q4.html", content_type: "text/html", size_bytes: 38420, sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", verdict: "malicious" }],
          links: [{ display_url: "hxxps://login-acme-verify.example/auth", final_domain: "login-acme-verify.example", domain_age_days: 2, verdict: "malicious", detections: "14/90" }],
          headers: [["Return-Path", "bounce@bulk-relay.example"]], body_preview: "Process Q4 wire transfer via verification portal.",
        },
      },
    }),
    makeAlert({
      id: "alert_kb4_1", source: "knowbe4_phisher", source_label: "KnowBe4 PhishER",
      source_category: "email_security", external_id: "KB4-MSG-99204", title: "M365 Mailbox Quota Phish",
      assignee: "dave-soc", tenant_id: "contoso-prod", entities: ["it-helpdesk@m365-notice.example"],
      summary: "PAB-reported credential phish targeting contoso.example.", raw_json: { id: "KB4-MSG-99204", pabReported: true },
      ai_triage: {
        status: "ready", verdict: "threat", confidence: 92,
        executive_summary: "PAB-reported credential phish targeting contoso.example.",
        reasoning_steps: [], recommended_disposition: "threat", recommended_status: "closed",
        recommended_action_id: "close_threat", recommended_actions: ["close_threat"],
        draft_closeout_note: "Confirmed PhishER threat targeting m.patel@contoso.example.",
        matched_memory_ids: [], similar_alert_ids: [], triaged_at: NOW_ISO,
      },
      evidence: { ui_card_type: "email_security", email: null, facts: [], observables: [] },
    }),
    makeAlert({
      id: "alert_custom_1", source: "acme_mail_gw", source_label: "Acme Mail Gw",
      source_category: "email_security", external_id: "ACME-GW-301", title: "Custom Gateway Spoofed Invoice",
      severity: "medium", assignee: "erin-soc", tenant_id: "fabrikam-eu", unread: false,
      entities: ["billing@spoofed-vendor.example"], summary: "Custom declarative email gateway alert.",
      raw_json: { guid: "ACME-GW-301" },
    }),
  ];
}

function makeBootstrap(queueItems: AlertQueueItem[]) {
  const ws = { id: "ws_default", name: "Default SOC", slug: "default", backend: "sqlite", description: "" };
  return {
    workspaces: [ws], active_workspace: ws,
    channels: [{ id: "ch_general_hunt", workspace_id: "ws_default", slug: "general-hunt", name: "general-hunt", kind: "hunt_channel", is_shared: true, owner: "system", topic: "Ad-hoc threat hunting", unread_count: 0 }],
    queue_items: structuredClone(queueItems),
    identity: { analyst_id: "alice", display_name: "alice", source: "os_auto" },
    policy: { kill_switch_engaged: false, max_tool_steps: 6, learning_mode: "manual", env_tenant_fields: ["tenant"], disabled_tools: [], max_identical_tool_calls: 2, max_same_tool_failures: 10 },
    preferences: { minimize_to_tray: true, quit_on_close: false, desktop_notifications: true, timezone: "UTC", show_thinking: true, show_tools: true, show_matched_findings: true },
    branding: { app_title: "SOCLens", subtitle: "Native", logo_text: "SL", accent_color: "#5865f2", banner_text: "", banner_tone: "info" },
    settings: { splunk_base_url: "https://splunk.example.com:8089", splunk_verify_ssl: true, splunk_ca_bundle: "", s1_base_url: "https://s1.example.com", s1_verify_ssl: true, rf_base_url: "https://rf.example.com", llm_provider: "openai", llm_base_url: "https://openai.example.com/v1", llm_model: "gpt-4.1", copilot_transport: "graph", copilot_tenant_id: "", copilot_client_id: "", pam_provider: "none", pam_url: "", pam_mount: "secret", custom_fields: {} },
    active_runs: [],
    is_admin: true,
  };
}

export function setupQueueOverhaulMock(mockInvoke: Mock) {
  window.localStorage.clear();
  let queueItems = createQueueFixtures();
  let providers = createHydratedProviders();
  const chatMessages: Record<string, unknown[]> = {};
  const notesByAlert: Record<string, AlertNote[]> = {
    alert_cp_1: [
      { id: "n_cp_1", title: "Harmony Analyst Review", text: "Verified domain lookalike-acme.example was registered 48h ago.", author: "carol-soc", created_at: NOW_ISO, source: "checkpoint_harmony_email", kind: "note" },
    ],
  };
  mockInvoke.mockReset();

    mockInvoke.mockImplementation(async (cmd: string, args?: Record<string, unknown>) => {
      switch (cmd) {
        case "get_auth_status": return makeUnlockedAuthStatus();
        case "get_role_elevation_status": return makeRoleElevationStatus();
        case "get_bootstrap_state": return makeBootstrap(queueItems);
        case "get_ui_prefs": return { analyst_theme: "default", nav_layout: "horizontal" };
        case "save_queue_ui_prefs": return args?.prefs ?? {};
        case "list_alert_providers": return structuredClone(providers);
        case "list_personas": case "list_active_runs": case "list_knowledge":
        case "list_chat_skills": case "list_chat_groups": case "list_available_tools":
        case "find_similar_alerts": case "get_live_chat_states":
        case "list_admin_controlled_settings": return [];
        case "get_chat_tool_config": return null;
        case "get_structured_settings":
          return {
            categories: [{ id: "ai", label: "AI & LLM" }], settings: [], active_profile: "default",
            target_profile: "default", profiles: ["default"], settings_path: "/tmp/settings.json",
            encryption_summary: "AES-256-GCM-SIV", db_backend: "sqlite",
          };
        case "list_ai_models":
          return { default_provider: "openai", default_model: "gpt-4.1", provider_defaults: { openai: "gpt-4.1" }, providers: [{ provider: "openai", ok: true, models: ["gpt-4.1"], base_url: "https://openai.example.com/v1" }] };
        case "get_alert_threads":
          return [{ id: "default", alert_id: String(args?.alertId || ""), title: "Initial Triage", created_by: "system", created_at: NOW_ISO }];
        case "get_chat_messages":
          return chatMessages[`${args?.scopeType}:${args?.scopeId}:${args?.subId}`] ?? [];
        case "send_chat_message":
          return { id: "msg_sent", scope_type: String(args?.scopeType || "queue"), scope_id: String(args?.scopeId || ""), sub_id: String(args?.subId || "default"), role: "user", author: "alice", content: String(args?.prompt || ""), thinking_steps: [], tool_calls: [], matched_findings: [], created_at: NOW_ISO };
        case "fetch_alert_notes": {
          const id = String(args?.alertId);
          queueItems = queueItems.map((q) => (q.id === id ? { ...q, notes: structuredClone(notesByAlert[id] ?? q.notes ?? []) } : q));
          const found = queueItems.find((q) => q.id === id);
          return found ? structuredClone(found) : null;
        }
        case "add_alert_note": {
          const id = String(args?.alertId);
          const noteText = String(args?.note ?? "");
          const entry: AlertNote = { id: `note_${Date.now()}`, text: noteText, author: "alice", created_at: NOW_ISO, source: "upstream", kind: "note" };
          notesByAlert[id] = [entry, ...(notesByAlert[id] ?? [])];
          queueItems = queueItems.map((q) => (q.id === id ? { ...q, notes: structuredClone(notesByAlert[id]) } : q));
          const updated = queueItems.find((q) => q.id === id)!;
          return { alert: structuredClone(updated), upstream_synced: true, upstream_message: `Added note to ${updated.external_id}`, learning_created: false };
        }
        case "execute_provider_action": {
          const id = String(args?.alertId);
          queueItems = queueItems.map((q) => q.id === id
            ? { ...q, status: String(args?.status || "closed"), disposition: String(args?.disposition || "false_positive"), closeout_note: String(args?.comment || ""), updated_at: NOW_ISO } : q);
          const updated = queueItems.find((q) => q.id === id)!;
          return { alert: structuredClone(updated), upstream_synced: true, upstream_message: `Synced ${args?.actionId}`, learning_created: Boolean(args?.teachKnowledge) };
        }
        case "bulk_closeout_alerts": {
          const ids = (args?.alertIds as string[]) || [];
          queueItems = queueItems.map((q) => ids.includes(q.id)
            ? { ...q, status: String(args?.status || "closed"), disposition: String(args?.disposition || "true_positive"), updated_at: NOW_ISO } : q);
          return ids.map((id) => ({ alert: structuredClone(queueItems.find((q) => q.id === id)!), upstream_synced: true, upstream_message: "Bulk closed", learning_created: false }));
        }
        case "save_custom_provider": {
          const cfg = args?.config as CustomProviderConfig;
          const created: ProviderDescriptor = {
            id: cfg.id, display_name: cfg.display_name, short_badge: cfg.short_badge,
            category: cfg.category, ui_card_type: cfg.ui_card_type, accent_color: cfg.accent_color,
            builtin: false, configured: true, supports_polling: false, supports_writeback: false,
            statuses: [{ value: "new", label: "New" }, { value: "closed", label: "Closed", is_closed: true }],
            dispositions: [{ value: "true_positive", label: "True Positive", tone: "danger" }],
            actions: [{ id: "close_true_positive", label: "Close as True Positive", kind: "closeout", risk_level: "safe", default_status: "closed", default_disposition: "true_positive", requires_note: true, requires_confirmation: false, confirmation_hint: "" }],
          };
          providers = [...providers.filter((p) => p.id !== created.id), created];
          return structuredClone(created);
        }
        case "delete_custom_provider": {
          const pid = String(args?.providerId ?? "");
          providers = providers.filter((p) => p.id !== pid);
          return null;
        }
        case "get_alert_event_url":
        case "open_alert_event_url": {
          const id = String(args?.alertId ?? "");
          const found = queueItems.find((q) => q.id === id);
          if (!found) throw new Error("Not found");
          return `https://splunk.example.com:8000/en-US/app/SplunkEnterpriseSecuritySuite/incident_review?search=${encodeURIComponent(found.external_id)}`;
        }
        case "assign_alert_to_self": {
          const id = String(args?.alertId ?? "");
          queueItems = queueItems.map((q) => (q.id === id ? { ...q, assignee: "daniel.brooks", unread: false } : q));
          const updated = queueItems.find((q) => q.id === id);
          if (!updated) throw new Error("Alert not found");
          return structuredClone(updated);
        }
        default: return null;
      }
    });
  return {
    getQueueItems: () => queueItems,
    setQueueItems: (items: AlertQueueItem[]) => {
      queueItems = items;
    },
  };
}

export async function openQueueView(user: ReturnType<typeof userEvent.setup>, renderFn: () => void) {
  renderFn();
  await user.click(await screen.findByText("Queue & Closeout"));
  await screen.findByText("Unified Security Queue");
  await screen.findByText("Encoded PowerShell Staging");
}
