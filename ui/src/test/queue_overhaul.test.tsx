import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import App from "../App";
import { makeRoleElevationStatus, makeUnlockedAuthStatus } from "./helpers/authTestFixtures";
import { DEFAULT_BUILT_IN_PROVIDERS } from "../lib/alertProviders";
import type { AlertNote, AlertQueueItem, CustomProviderConfig, ProviderDescriptor } from "../types";

const mockInvoke = vi.fn();

vi.mock("@tauri-apps/api/core", () => ({
  invoke: (cmd: string, args?: unknown) => mockInvoke(cmd, args),
}));

vi.mock("@tauri-apps/api/event", () => ({
  listen: vi.fn(async () => () => {}),
}));

const NOW_ISO = new Date().toISOString();

function makeAlert(overrides: Partial<AlertQueueItem> & Pick<AlertQueueItem, "id" | "source" | "external_id" | "title">): AlertQueueItem {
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

describe("Queue & Closeout Overhaul UI Suite", () => {
  let queueItems: AlertQueueItem[] = [];
  let providers: ProviderDescriptor[] = [];
  let chatMessages: Record<string, unknown[]> = {};
  let notesByAlert: Record<string, AlertNote[]> = {};

  beforeEach(() => {
    window.localStorage.clear();
    queueItems = createQueueFixtures();
    providers = createHydratedProviders();
    chatMessages = {};
    notesByAlert = {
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
        case "get_ui_prefs": return { analyst_theme: "default" };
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
  });

  async function openQueueView(user: ReturnType<typeof userEvent.setup>) {
    render(<App />);
    await user.click(await screen.findByText("Queue & Closeout"));
    await screen.findByTestId("queue-command-bar");
    await screen.findByTestId("queue-table");
  }

  it("hides unconfigured 0-count providers from SOURCES bar, removes Quick Ingest from Queue, and supports presets", async () => {
    const user = userEvent.setup();
    await openQueueView(user);

    // Quick Ingest button removed from Queue header
    expect(screen.queryByRole("button", { name: /\+ Ingest \/ Sources/i })).toBeNull();

    // Unconfigured 0-count providers (SentinelOne, Recorded Future) MUST NOT clutter SOURCES bar
    expect(screen.queryByRole("button", { name: /SentinelOne/i })).toBeNull();
    expect(screen.queryByRole("button", { name: /Recorded Future/i })).toBeNull();

    // Configured / non-zero providers render concisely in AppSidebarQueueTree
    const sourcesSection = screen.getByTestId("queue-sidebar-sources");
    expect(within(sourcesSection).getByTestId("queue-sidebar-source-splunk_es")).toHaveTextContent("2");
    expect(within(sourcesSection).getByTestId("queue-sidebar-source-checkpoint_harmony_email")).toHaveTextContent("1");
    expect(within(sourcesSection).getByTestId("queue-sidebar-source-knowbe4_phisher")).toHaveTextContent("1");
    expect(screen.getAllByText("ACM-MAI").length).toBeGreaterThan(0);

    // AI Verdict & Draft column renders verdict + summary (never assignee)
    const cpRow = screen.getByText("URGENT: Q4 Vendor Wire Instructions").closest("tr")!;
    const verdictCell = within(cpRow).getAllByRole("cell")[5];
    expect(verdictCell).toHaveTextContent("TP 94%");
    expect(verdictCell).not.toHaveTextContent("carol-soc");

    // Alt-click solo (or toggling off splunk_es) scopes to Check Point Harmony Email and filters out SIEM alerts
    fireEvent.click(within(sourcesSection).getByTestId("queue-sidebar-source-checkpoint_harmony_email"), { altKey: true });
    expect(screen.queryByText("Encoded PowerShell Staging")).toBeNull();
    expect(screen.getByText("URGENT: Q4 Vendor Wire Instructions")).toBeInTheDocument();
  });

  it("never shows AI Pick on Mark In Progress for already-closed alerts and hydrates live custom Splunk ES statuses/dispositions", async () => {
    const user = userEvent.setup();
    await openQueueView(user);

    await user.click(screen.getByTestId("queue-sidebar-bucket-closed"));
    await user.click(screen.getByText("Already Closed Lateral Scan Notable"));
    const dialog = await screen.findByRole("region", { name: "Alert Details" });

    // Closeout & Notes MUST NOT be popped up by default
    expect(screen.queryByTestId("queue-closeout-dialog")).toBeNull();

    // Closed alert badges show hydrated custom status & disposition labels on the Action Dock
    expect(within(dialog).getByTestId("closed-status-badge")).toHaveTextContent("CUSTOM - Closed (SOC Verified)");
    expect(within(dialog).getByTestId("closed-disposition-badge")).toHaveTextContent("CUSTOM - True Positive (Confirmed Malicious)");

    // Clicking Update Closeout pops up the Closeout dialog
    await user.click(within(dialog).getByTestId("dock-close-out-btn"));
    const closeDialog = await screen.findByTestId("queue-closeout-dialog");

    // Mark In Progress MUST NEVER carry AI Pick on an already-closed alert
    const mipBtn = within(closeDialog).getByRole("button", { name: /Mark In Progress/i });
    expect(mipBtn).not.toHaveTextContent("AI Pick");

    // Primary CTA says Update Closeout (not Approve & Close)
    expect(within(closeDialog).getByRole("button", { name: /Update Closeout in Splunk ES/i })).toBeInTheDocument();

    // Live custom ES statuses & dispositions populate dropdowns
    await user.click(within(closeDialog).getByRole("button", { name: /Customize status \/ disposition/i }));
    const statusSel = within(closeDialog).getByLabelText("Inline Closeout Status") as HTMLSelectElement;
    const dispSel = within(closeDialog).getByLabelText("Inline Closeout Disposition") as HTMLSelectElement;
    expect(statusSel.value).toBe("9");
    expect(dispSel.value).toBe("disposition:7");
    expect(within(statusSel).getByRole("option", { name: "CUSTOM - Escalated to Client (Malicious)" })).toBeInTheDocument();
    expect(within(dispSel).getByRole("option", { name: "CUSTOM - Known Noise / Tuning Needed" })).toBeInTheDocument();
  });

  it("lets analysts create, persist, apply, and delete per-analyst custom closure buttons", async () => {
    const user = userEvent.setup();
    await openQueueView(user);

    await user.click(screen.getByText("Encoded PowerShell Staging"));
    const dialog = await screen.findByRole("region", { name: "Alert Details" });
    await user.click(within(dialog).getByTestId("dock-close-out-btn"));
    const closeDialog = await screen.findByTestId("queue-closeout-dialog");

    await user.click(within(closeDialog).getByRole("button", { name: /Custom Button/i }));
    fireEvent.change(within(closeDialog).getByLabelText("Custom Button Label"), { target: { value: "Closed - Tune Needed" } });
    await user.selectOptions(within(closeDialog).getByLabelText("Custom Button Status"), "9");
    await user.selectOptions(within(closeDialog).getByLabelText("Custom Button Disposition"), "disposition:10");
    fireEvent.change(within(closeDialog).getByLabelText("Custom Button Default Note"), {
      target: { value: "Known scanner noise; filed detection tune ticket." },
    });
    await user.click(within(closeDialog).getByRole("button", { name: /Save Custom Button/i }));

    // Custom button rendered and persisted via save_queue_ui_prefs
    const customBtn = await within(closeDialog).findByRole("button", { name: "Closed - Tune Needed" });
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith(
        "save_queue_ui_prefs",
        expect.objectContaining({
          prefs: expect.objectContaining({
            customCloseButtons: expect.arrayContaining([
              expect.objectContaining({ label: "Closed - Tune Needed", status: "9", disposition: "disposition:10", providerId: "splunk_es" }),
            ]),
          }),
        }),
      );
    });

    // Clicking custom button fills defaultNote and updates status/disposition
    await user.click(customBtn);
    const noteBox = within(closeDialog).getByLabelText(/Pre-Drafted Closeout Note/i) as HTMLTextAreaElement;
    expect(noteBox.value).toBe("Known scanner noise; filed detection tune ticket.");

    // Delete custom button removes it cleanly
    await user.click(within(closeDialog).getByLabelText("Delete custom button Closed - Tune Needed"));
    expect(within(closeDialog).queryByRole("button", { name: "Closed - Tune Needed" })).toBeNull();
  });

  it("auto-fetches synced notes on selection and allows Add Note Only without changing status or destructive confirmation", async () => {
    const user = userEvent.setup();
    await openQueueView(user);

    await user.click(screen.getByText("URGENT: Q4 Vendor Wire Instructions"));
    const dialog = await screen.findByRole("region", { name: "Alert Details" });

    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("fetch_alert_notes", { alertId: "alert_cp_1" });
    });
    expect(await within(dialog).findByText(/Synced Notes & Comments \(1\)/i)).toBeInTheDocument();
    expect(within(dialog).getByText("Harmony Analyst Review")).toBeInTheDocument();
    expect(within(dialog).getByText(/registered 48h ago/i)).toBeInTheDocument();

    // Regression: selecting an alert MUST NOT trigger an infinite fetch_alert_notes loop on onAlertMutated re-renders
    await new Promise((resolve) => setTimeout(resolve, 60));
    const fetchCallsAfterSelect = mockInvoke.mock.calls.filter(([cmd]) => cmd === "fetch_alert_notes");
    expect(fetchCallsAfterSelect).toHaveLength(1);

    // Explicit Refresh synced notes triggers a 2nd fetch cleanly
    await user.click(within(dialog).getByRole("button", { name: "Refresh synced notes" }));
    await waitFor(() => {
      expect(mockInvoke.mock.calls.filter(([cmd]) => cmd === "fetch_alert_notes")).toHaveLength(2);
    });

    // Select destructive Restore action (which locks Approve & Close) — Add Note Only MUST stay enabled & bypass destructive gate
    await user.click(within(dialog).getByTestId("dock-close-out-btn"));
    const closeDialog = await screen.findByTestId("queue-closeout-dialog");
    await user.click(within(closeDialog).getByRole("button", { name: /Restore to Mailbox \(False Positive\)/i }));
    expect(within(closeDialog).getByRole("button", { name: /Approve & Close in Check Point Harmony Email/i })).toBeDisabled();

    // Switch to Add Note mode -> Add Note Only is enabled & bypasses destructive gate
    await user.click(within(closeDialog).getByRole("button", { name: /^Add Note$/i }));
    const noteBox = within(closeDialog).getByLabelText(/Analyst Note/i);
    await user.clear(noteBox);
    await user.type(noteBox, "Waiting for AP lead callback before releasing.");
    const addNoteBtn = within(closeDialog).getByRole("button", { name: /Add Note Only/i });
    expect(addNoteBtn).toBeEnabled();
    await user.click(addNoteBtn);

    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("add_alert_note", {
        alertId: "alert_cp_1",
        note: "Waiting for AP lead callback before releasing.",
      });
    });
    expect(mockInvoke).not.toHaveBeenCalledWith("execute_provider_action", expect.anything());
    const notesSection = within(dialog).getByTestId("synced-notes-section");
    expect(await within(notesSection).findByText(/Synced Notes & Comments \(2\)/i)).toBeInTheDocument();
    expect(within(notesSection).getByText("Waiting for AP lead callback before releasing.")).toBeInTheDocument();
  });

  it("surfaces personal token IPC rejection error and preserves typed note text", async () => {
    const user = userEvent.setup();
    const baseImpl = mockInvoke.getMockImplementation();
    mockInvoke.mockImplementation(async (cmd: string, args?: unknown) => {
      if (cmd === "add_alert_note") {
        throw {
          code: "ipc_error",
          message:
            "Personal Splunk ES token required to send notes or closeout comments (currently using shared org token (db_admin)). Configure your personal Splunk ES token in Settings → Personal Vault.",
        };
      }
      return baseImpl ? baseImpl(cmd, args) : undefined;
    });

    await openQueueView(user);
    await user.click(screen.getByText("URGENT: Q4 Vendor Wire Instructions"));
    const dialog = await screen.findByRole("region", { name: "Alert Details" });
    await user.click(within(dialog).getByTestId("dock-close-out-btn"));
    const closeDialog = await screen.findByTestId("queue-closeout-dialog");

    await user.click(within(closeDialog).getByRole("button", { name: /^Add Note$/i }));
    const noteBox = within(closeDialog).getByLabelText(/Analyst Note/i);
    await user.clear(noteBox);
    await user.type(noteBox, "Do not lose this analyst note");
    await user.click(within(closeDialog).getByRole("button", { name: /Add Note Only/i }));

    const matches = await screen.findAllByText(/Personal Splunk ES token required/i);
    expect(matches.length).toBeGreaterThanOrEqual(1);
    expect(
      await screen.findByText(/Add note failed: Personal Splunk ES token required/i),
    ).toBeInTheDocument();
    expect(within(closeDialog).getByLabelText(/Analyst Note/i)).toHaveValue(
      "Do not lose this analyst note",
    );
  });

  it("rewires Escalate to open embedded Queue AI Chat for selected alert without switching to AI Threat Hunt", async () => {
    const user = userEvent.setup();
    await openQueueView(user);

    await user.click(screen.getByText("URGENT: Q4 Vendor Wire Instructions"));
    const firstDialog = await screen.findByRole("region", { name: "Alert Details" });
    await user.click(within(firstDialog).getByRole("tab", { name: "AI Chat" }));
    const firstBar = within(firstDialog).getByTestId("copilot-embedded-bar");
    expect(within(firstBar).getByText("CP-EVT-88412")).toBeInTheDocument();

    // Switching alerts updates embedded AI Chat context AND stays inside Queue (never jumps to AI Threat Hunt)
    await user.click(screen.getByText("Encoded PowerShell Staging"));
    const dialog = await screen.findByRole("region", { name: "Alert Details" });
    expect(within(dialog).queryByTestId("dock-ai-chat-btn")).toBeNull();
    await waitFor(() => {
      const bar = within(dialog).getByTestId("copilot-embedded-bar");
      expect(within(bar).getByText("ES-NOTABLE-4821")).toBeInTheDocument();
    });
    expect(screen.getByTestId("queue-command-bar")).toBeInTheDocument();
    expect(mockInvoke).not.toHaveBeenCalledWith("send_chat_message", expect.objectContaining({ scopeType: "channel" }));
  });

  it("supports movable/reorderable columns via Columns popover buttons and drag-and-drop headers with persistence", async () => {
    const user = userEvent.setup();
    await openQueueView(user);

    const getHeaderKeys = () =>
      Array.from(document.querySelectorAll("thead th[data-col-key]")).map((el) => el.getAttribute("data-col-key"));

    expect(getHeaderKeys().slice(0, 3)).toEqual(["source", "severity", "tenant"]);
    expect(document.querySelector('thead th[data-col-key="time"]')).toHaveAttribute("aria-sort", "descending");
    expect(document.querySelector('thead th[data-col-key="severity"]')).not.toHaveAttribute("aria-sort");

    // Move SEV up via Display popover
    await user.click(screen.getByRole("button", { name: /Display/i }));
    await user.click(screen.getByLabelText("Move SEV up"));

    expect(getHeaderKeys().slice(0, 3)).toEqual(["severity", "source", "tenant"]);
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith(
        "save_queue_ui_prefs",
        expect.objectContaining({
          prefs: expect.objectContaining({
            columnOrder: expect.arrayContaining(["severity", "source"]),
          }),
        }),
      );
    });

    // HTML5 drag-and-drop TENANT onto first header (SEV)
    const tenantTh = document.querySelector('thead th[data-col-key="tenant"]')!;
    const sevTh = document.querySelector('thead th[data-col-key="severity"]')!;
    fireEvent.dragStart(tenantTh, { dataTransfer: { setData: vi.fn(), getData: () => "tenant" } });
    fireEvent.dragOver(sevTh);
    fireEvent.drop(sevTh, { dataTransfer: { getData: () => "tenant" } });
    fireEvent.dragEnd(tenantTh);

    expect(getHeaderKeys().slice(0, 3)).toEqual(["tenant", "severity", "source"]);

    // Reset restores default order
    await user.click(screen.getByRole("button", { name: /^Reset$/i }));
    expect(getHeaderKeys().slice(0, 3)).toEqual(["source", "severity", "tenant"]);
  });

  it("exposes minimal Pluggable Alert Sources under Admin Tab 5 and verifies SentinelOne has zero Isolate action", async () => {
    const user = userEvent.setup();

    // SentinelOne provider MUST NOT expose resolve_and_isolate or Isolate
    const s1 = DEFAULT_BUILT_IN_PROVIDERS.find((p) => p.id === "sentinel_one")!;
    expect(s1.actions.map((a) => a.id)).toEqual(["resolve_fp", "resolve_tp"]);
    expect(s1.actions.some((a) => /isolate/i.test(a.id) || /isolate/i.test(a.label))).toBe(false);

    render(<App />);
    await user.click(await screen.findByTestId("nav-tab-settings"));
    await user.click(await screen.findByTestId("settings-nav-admin_locks"));

    expect(await screen.findByText("Pluggable Alert Sources")).toBeInTheDocument();
    expect(screen.getByText("Splunk ES")).toBeInTheDocument();

    // Expand minimal custom source form, save Custom SIEM Feed, then delete it
    await user.click(screen.getByRole("button", { name: /Add Custom Source/i }));
    await user.type(screen.getByPlaceholderText("e.g. Custom SIEM Feed"), "Custom SIEM Feed");
    await user.type(screen.getByPlaceholderText("e.g. messagesBlocked"), "messagesBlocked");
    await user.click(screen.getByRole("button", { name: /Save Custom Source/i }));

    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith(
        "save_custom_provider",
        expect.objectContaining({
          config: expect.objectContaining({ id: "custom_siem_feed", display_name: "Custom SIEM Feed", items_path: "messagesBlocked" }),
        }),
      );
    });
    expect(await screen.findByText("Custom SIEM Feed")).toBeInTheDocument();

    await user.click(screen.getByLabelText("Delete custom source Custom SIEM Feed"));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("delete_custom_provider", { providerId: "custom_siem_feed" });
    });
  });

  it("enforces destructive safety gate, blocks cross-tenant correlation, and preserves AI Threat Hunt non-regression", async () => {
    const user = userEvent.setup();
    await openQueueView(user);

    // Cross-tenant correlation block + bulk closeout (CP-EVT-88412 is acme-corp, KB4-MSG-99204 is contoso-prod)
    await user.click(screen.getByLabelText("Select CP-EVT-88412"));
    await user.click(screen.getByLabelText("Select KB4-MSG-99204"));
    expect(screen.getByTestId("bulk-multitenant-warning")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /AI Correlate in Copilot/i })).toBeDisabled();
    expect(screen.getByRole("button", { name: /Bulk Approve AI Closeouts/i })).toBeDisabled();

    // Destructive safety gate on Check Point Restore
    await user.click(screen.getByText("URGENT: Q4 Vendor Wire Instructions"));
    const dialog = await screen.findByRole("region", { name: "Alert Details" });
    await user.click(within(dialog).getByTestId("dock-close-out-btn"));
    const closeDialog = await screen.findByTestId("queue-closeout-dialog");
    const approveBtn = within(closeDialog).getByRole("button", { name: /Approve & Close in Check Point Harmony Email/i });
    await user.click(within(closeDialog).getByRole("button", { name: /Restore to Mailbox \(False Positive\)/i }));
    expect(approveBtn).toBeDisabled();
    fireEvent.keyDown(window, { key: "Enter", ctrlKey: true });
    expect(mockInvoke).not.toHaveBeenCalledWith("execute_provider_action", expect.anything());
    await user.click(within(closeDialog).getByLabelText(/I have verified the evidence and confirm executing this action/i));
    expect(approveBtn).toBeEnabled();
    await user.click(approveBtn);
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith(
        "execute_provider_action",
        expect.objectContaining({ alertId: "alert_cp_1", actionId: "restore", extraParams: { confirm_destructive: true } }),
      );
    });

    await user.click(within(screen.getByTestId("queue-table")).getByText("Encoded PowerShell Staging"));
    const alertDialog = await screen.findByRole("region", { name: "Alert Details" });
    await user.click(within(alertDialog).getByRole("tab", { name: "AI Chat" }));
    await user.click(within(alertDialog).getByRole("button", { name: /Open in Tile Workspace/i }));
    const topbarBackBtn = await within(screen.getByRole("banner")).findByRole("button", { name: /Back to Queue/i });
    expect(screen.getAllByText("general-hunt").length).toBeGreaterThan(0);

    await user.click(topbarBackBtn);
    await screen.findByTestId("queue-command-bar");
    const restoredDialog = await screen.findByRole("region", { name: "Alert Details" });
    expect(within(restoredDialog).getByRole("heading", { name: "Encoded PowerShell Staging" })).toBeInTheDocument();
  });

  it("opens verified end-system deep-link via Link to Event button and Finding Overview action", async () => {
    const user = userEvent.setup();
    await openQueueView(user);

    await user.click(screen.getByText("Encoded PowerShell Staging"));
    const dialog = await screen.findByRole("region", { name: "Alert Details" });

    // Row 1 utility button: Link to Event
    const linkBtn = within(dialog).getByRole("button", { name: /Link to Event in Splunk ES/i });
    expect(linkBtn).toHaveAttribute("title", "Open this event in Splunk ES");
    await user.click(linkBtn);

    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("open_alert_event_url", { alertId: "alert_es_1" });
    });
    expect(await screen.findByText(/Opened ES-NOTABLE-4821 in Splunk ES/i)).toBeInTheDocument();

    // Finding Overview header subtle button: Open in Splunk ES
    const overviewBtn = within(dialog).getByRole("button", { name: /Open in Splunk ES/i });
    await user.click(overviewBtn);
    await waitFor(() => {
      expect(mockInvoke.mock.calls.filter(([cmd]) => cmd === "open_alert_event_url")).toHaveLength(2);
    });
  });

  it("renders embedded AI Chat inside inspector with zero Pop Out or floating/docked Copilot windows", async () => {
    const user = userEvent.setup();
    await openQueueView(user);

    await user.click(screen.getByText("Encoded PowerShell Staging"));
    const dialog = await screen.findByRole("region", { name: "Alert Details" });

    // Click AI Chat tab: single embedded shell mounts with no Pop Out / Dock / floating window
    await user.click(within(dialog).getByRole("tab", { name: "AI Chat" }));
    expect(screen.queryByTestId("copilot-floating-window")).toBeNull();
    expect(screen.queryByTestId("copilot-docked-rail")).toBeNull();
    expect(screen.getAllByTestId("queue-copilot-shell")).toHaveLength(1);
    expect(within(dialog).queryByRole("button", { name: /Pop Out/i })).toBeNull();
    expect(within(dialog).queryByRole("button", { name: /^Dock$/i })).toBeNull();
    expect(within(dialog).getByRole("button", { name: /Open in Tile Workspace/i })).toBeInTheDocument();
  });

  it("tracks concurrent AI triage strictly per alert without locking other alerts or clobbering active notes", async () => {
    const user = userEvent.setup();
    const pendingResolvers: Record<string, (val: AlertQueueItem) => void> = {};
    const baseImpl = mockInvoke.getMockImplementation()!;
    mockInvoke.mockImplementation(async (cmd: string, args?: Record<string, unknown>) => {
      if (cmd === "run_alert_ai_triage") {
        const id = String(args?.alertId ?? "");
        return new Promise<AlertQueueItem>((resolve) => {
          pendingResolvers[id] = resolve;
        });
      }
      return baseImpl(cmd, args);
    });

    await openQueueView(user);

    // Start AI triage on Alert A (alert_es_1)
    await user.click(screen.getByText("Encoded PowerShell Staging"));
    const dialog = await screen.findByRole("region", { name: "Alert Details" });
    await user.click(within(dialog).getByRole("button", { name: /Run AI Triage/i }));

    expect(within(dialog).getByRole("button", { name: /Triaging\.\.\./i })).toBeDisabled();
    expect(screen.getByTestId("row-triaging-alert_es_1")).toBeInTheDocument();
    expect(screen.queryByTestId("row-triaging-alert_cp_1")).toBeNull();
    expect(screen.getByTestId("queue-triaging-count")).toHaveTextContent("Triaging 1");

    // Switch to Alert B (alert_cp_1) — MUST NOT appear triaging and MUST allow starting 2nd concurrent triage
    await user.click(screen.getByText("URGENT: Q4 Vendor Wire Instructions"));
    const reTriageB = within(dialog).getByRole("button", { name: /Re-Triage/i });
    expect(reTriageB).toBeEnabled();

    // Edit Alert B's note before launching concurrent triage on B
    await user.click(within(dialog).getByTestId("dock-add-note-btn"));
    const noteDialog = await screen.findByTestId("queue-closeout-dialog");
    const noteB = within(noteDialog).getByLabelText(/Analyst Note/i) as HTMLTextAreaElement;
    await user.clear(noteB);
    await user.type(noteB, "Analyst custom note for Alert B — do not clobber.");
    await user.click(within(noteDialog).getByRole("button", { name: /^Cancel$/i }));

    // Launch 2nd concurrent triage on Alert B while Alert A is still in-flight
    await user.click(reTriageB);
    expect(within(dialog).getByRole("button", { name: /Triaging\.\.\./i })).toBeDisabled();
    expect(screen.getByTestId("row-triaging-alert_es_1")).toBeInTheDocument();
    expect(screen.getByTestId("row-triaging-alert_cp_1")).toBeInTheDocument();
    expect(screen.getByTestId("queue-triaging-count")).toHaveTextContent("Triaging 2");

    // Resolve Alert A in background while viewing Alert B
    const alertA = queueItems.find((q) => q.id === "alert_es_1")!;
    pendingResolvers.alert_es_1({
      ...alertA,
      ai_triage: {
        status: "ready", verdict: "true_positive", confidence: 91,
        executive_summary: "Encoded PowerShell C2 staging verified.",
        reasoning_steps: [], recommended_disposition: "disposition:1", recommended_status: "5",
        recommended_action_id: "close_true_positive", recommended_actions: ["close_true_positive"],
        draft_closeout_note: "Alert A drafted closeout note.",
        matched_memory_ids: [], similar_alert_ids: [], triaged_at: new Date().toISOString(),
      },
    });

    await waitFor(() => {
      expect(screen.queryByTestId("row-triaging-alert_es_1")).toBeNull();
    });
    // Alert B is STILL triaging and its note was NOT clobbered by Alert A finishing!
    expect(screen.getByTestId("row-triaging-alert_cp_1")).toBeInTheDocument();
    expect(screen.getByTestId("queue-triaging-count")).toHaveTextContent("Triaging 1");
    await user.click(within(dialog).getByTestId("dock-add-note-btn"));
    const noteDialogAfter = await screen.findByTestId("queue-closeout-dialog");
    expect((within(noteDialogAfter).getByLabelText(/Analyst Note/i) as HTMLTextAreaElement).value).toBe(
      "Analyst custom note for Alert B — do not clobber.",
    );
    await user.click(within(noteDialogAfter).getByRole("button", { name: /^Cancel$/i }));

    // Resolve Alert B cleanly
    const alertB = queueItems.find((q) => q.id === "alert_cp_1")!;
    pendingResolvers.alert_cp_1({
      ...alertB,
      ai_triage: { ...alertB.ai_triage!, triaged_at: new Date(Date.now() + 1000).toISOString() },
    });
    await waitFor(() => {
      expect(screen.queryByTestId("row-triaging-alert_cp_1")).toBeNull();
      expect(screen.queryByTestId("queue-triaging-count")).toBeNull();
    });
  });

  it("Assign to Self updates owner immediately on success and surfaces backend errors clearly on failure", async () => {
    const user = userEvent.setup();
    await openQueueView(user);

    await user.click(screen.getByText("Encoded PowerShell Staging"));
    const dialog = await screen.findByRole("region", { name: "Alert Details" });

    // 1. Success path: updates inspector Owner button immediately to returned Splunk ES owner
    await user.click(within(dialog).getByRole("button", { name: /Assign to Self/i }));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("assign_alert_to_self", { alertId: "alert_es_1" });
      expect(
        within(dialog).getByRole("button", { name: /Assign to Self \(Owner: daniel\.brooks\)/i }),
      ).toHaveTextContent("daniel.brooks");
    });

    // 2. Failure path: backend rejects (e.g. unconfigured Splunk ES owner) -> surfaces red alert toast cleanly
    const baseImpl = mockInvoke.getMockImplementation()!;
    mockInvoke.mockImplementation(async (cmd: string, args?: Record<string, unknown>) => {
      if (cmd === "assign_alert_to_self") {
        throw new Error(
          "Configure your Splunk ES User Profile (Default Owner) in Settings before assigning or closing Splunk ES notables.",
        );
      }
      return baseImpl(cmd, args);
    });

    await user.click(within(dialog).getByRole("button", { name: /Assign to Self/i }));
    const errToast = await screen.findByRole("alert");
    expect(errToast).toHaveTextContent(/Configure your Splunk ES User Profile \(Default Owner\)/i);

    // 3. Closeout upstream writeback failure surfaces red alert toast instead of green success
    mockInvoke.mockImplementation(async (cmd: string, args?: Record<string, unknown>) => {
      if (cmd === "execute_provider_action") {
        const cur = queueItems.find((q) => q.id === String(args?.alertId))!;
        return {
          alert: structuredClone({ ...cur, status: "closed" }),
          upstream_synced: false,
          upstream_message: "Saved locally; Splunk ES writeback failed: HTTP 400 invalid owner",
          learning_created: false,
        };
      }
      return baseImpl(cmd, args);
    });
    await user.click(within(dialog).getByTestId("dock-close-out-btn"));
    const closeDialog = await screen.findByTestId("queue-closeout-dialog");
    const noteBox = within(closeDialog).getByLabelText(/Pre-Drafted Closeout Note/i);
    await user.clear(noteBox);
    await user.type(noteBox, "Closing after triage verification.");
    await user.click(within(closeDialog).getByRole("button", { name: /Approve & Close in Splunk ES/i }));
    const closeErrToasts = await screen.findAllByText(/Splunk ES writeback failed/i);
    expect(closeErrToasts.length).toBeGreaterThanOrEqual(1);
  });

  it("scopes QueueHeaderBar to the left pane, provides compact Filters popover with removable chips, sticky Closeout footer, hotkeys, and unassigned pill", async () => {
    const user = userEvent.setup();
    queueItems = [
      ...queueItems,
      makeAlert({
        id: "alert_unassigned_1",
        source: "splunk_es",
        source_label: "Splunk ES",
        source_category: "siem",
        external_id: "ES-NOTABLE-5001",
        title: "Unassigned Credential Spray",
        severity: "critical",
        assignee: "",
        tenant_id: "contoso-prod",
        summary: "Multiple failed logins from external IP.",
      }),
    ];
    await openQueueView(user);

    // 1. QueueCommandBar is scoped inside queue-left-pane, NOT spanning above Alert Details dialog
    const leftPane = screen.getByTestId("queue-left-pane");
    expect(within(leftPane).getByTestId("queue-command-bar")).toBeInTheDocument();

    // 2. Unassigned alert renders distinct muted italic pill
    const unassignedRow = screen.getByText("Unassigned Credential Spray").closest("tr")!;
    const unassignedPill = within(unassignedRow).getByTestId("unassigned-pill");
    expect(unassignedPill).toHaveTextContent("unassigned");
    expect(unassignedPill.className).toContain("italic");

    // 3. Compact Filters popover opens, applies severity + site/tenant filters via query token sync
    await user.click(within(leftPane).getByRole("button", { name: /^Filters/i }));
    const popover = screen.getByTestId("queue-filters-popover");
    await user.click(within(popover).getByLabelText("Critical"));
    await user.click(within(popover).getByLabelText("contoso-prod"));
    expect(within(leftPane).getByText("Unassigned Credential Spray")).toBeInTheDocument();
    expect(within(leftPane).queryByText("Encoded PowerShell Staging")).toBeNull();

    // Clear Critical filter -> Encoded PowerShell Staging reappears
    await user.click(within(popover).getByLabelText("Critical"));
    expect(within(leftPane).getByText("Encoded PowerShell Staging")).toBeInTheDocument();
    await user.click(within(popover).getByRole("button", { name: /Reset Filters/i }));

    // 4. Opening alert shows compact Action Dock (not popped up by default); hotkeys (/, e) work cleanly
    await user.click(within(leftPane).getByText("Encoded PowerShell Staging"));
    const dialog = await screen.findByRole("region", { name: "Alert Details" });
    expect(leftPane.contains(dialog)).toBe(false);
    const stickyFooter = within(dialog).getByTestId("sticky-closeout-footer");
    expect(within(stickyFooter).getByTestId("dock-close-out-btn")).toBeInTheDocument();
    expect(within(stickyFooter).getByTestId("dock-add-note-btn")).toBeInTheDocument();
    expect(within(stickyFooter).queryByTestId("dock-ai-chat-btn")).toBeNull();
    expect(screen.queryByTestId("queue-closeout-dialog")).toBeNull();

    // Hotkey '/' focuses search input
    fireEvent.keyDown(window, { key: "/" });
    expect(document.activeElement).toBe(screen.getByLabelText("Filter queue alerts"));
    (document.activeElement as HTMLElement).blur();

    // Hotkey 'e' pops up Add Note dialog and focuses note textarea
    fireEvent.keyDown(window, { key: "e" });
    const noteDialog = await screen.findByTestId("queue-closeout-dialog");
    await waitFor(() => {
      expect(document.activeElement).toBe(within(noteDialog).getByLabelText(/Analyst Note/i));
    });

    // Escape closes the Radix closeout dialog WITHOUT dismissing the Alert Details drawer
    fireEvent.keyDown(noteDialog, { key: "Escape" });
    await waitFor(() => {
      expect(screen.queryByTestId("queue-closeout-dialog")).toBeNull();
    });
    expect(screen.getByRole("region", { name: "Alert Details" })).toBeInTheDocument();

    // Zero-match filter state renders primary Reset Filters button in QueueTable
    await user.type(screen.getByLabelText("Filter queue alerts"), "nonexistent-zero-match-query-xyz");
    const queueTable = screen.getByTestId("queue-table");
    const resetFiltersBtn = within(queueTable).getByRole("button", { name: /^Reset Filters$/i });
    await user.click(resetFiltersBtn);
    expect(within(queueTable).getByText("Encoded PowerShell Staging")).toBeInTheDocument();
  });
});
