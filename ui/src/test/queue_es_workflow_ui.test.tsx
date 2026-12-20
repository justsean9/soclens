import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import App from "../App";
import { DEFAULT_BUILT_IN_PROVIDERS } from "../lib/alertProviders";
import type { AlertNote, AlertQueueItem, DiscoveredTenant, ProviderDescriptor } from "../types";
import { QueueCloseoutDialog } from "../views/queue/QueueCloseoutDialog";
import { QueueCloseoutModal } from "../views/queue/QueueCloseoutModal";
import { makeRoleElevationStatus, makeUnlockedAuthStatus } from "./helpers/authTestFixtures";

const mockInvoke = vi.fn();

vi.mock("@tauri-apps/api/core", () => ({
  invoke: (cmd: string, args?: unknown) => mockInvoke(cmd, args),
}));

vi.mock("@tauri-apps/api/event", () => ({
  listen: vi.fn(async () => () => {}),
}));

const NOW_MS = Date.now();
const HOUR_A_ISO = new Date(NOW_MS - 30 * 60_000).toISOString();
const HOUR_B_ISO = new Date(NOW_MS - 5 * 3_600_000).toISOString();
const NOTE_EPOCH_STR = "1765022400"; // 2025-12-06T12:00:00Z

function makeWorkflowEnforcedEsProvider(extraClosedStatus?: { value: string; label: string; rank: number }): ProviderDescriptor {
  const base = structuredClone(DEFAULT_BUILT_IN_PROVIDERS.find((p) => p.id === "splunk_es")!);
  const statuses = [
    { value: "0", label: "Unassigned", is_closed: false, is_custom: false, rank: 0 },
    { value: "1", label: "New", is_closed: false, is_custom: false, is_default: true, rank: 1 },
    { value: "2", label: "In-progress", is_closed: false, is_custom: false, rank: 2 },
    { value: "5", label: "Closed", is_closed: true, is_custom: false, rank: 5 },
    { value: "6", label: "Closed - Verified Benign", is_closed: true, is_custom: true, rank: 6 },
    { value: "7", label: "Closed - Escalated to Client", is_closed: true, is_custom: true, rank: 7 },
    ...(extraClosedStatus ? [{ ...extraClosedStatus, is_closed: true, is_custom: true }] : []),
  ];
  const closeTargets = ["5", "6", "7", ...(extraClosedStatus ? [extraClosedStatus.value] : [])];
  const allowed_transitions: Record<string, string[]> = {
    "0": ["1", "2"],
    "1": ["2"],
    "2": closeTargets,
    "5": ["2"],
    "6": ["2"],
    "7": ["2"],
  };
  if (extraClosedStatus) allowed_transitions[extraClosedStatus.value] = ["2"];

  return {
    ...base,
    configured: true,
    workflow_enforced: true,
    require_disposition_on_close: true,
    default_disposition: "disposition:6",
    statuses,
    dispositions: [
      { value: "disposition:1", label: "True Positive - Suspicious Activity", tone: "danger" },
      { value: "disposition:2", label: "Benign Positive - Expected Activity", tone: "warn" },
      { value: "disposition:3", label: "False Positive - Analytic Logic", tone: "ok" },
      { value: "disposition:6", label: "Undetermined", tone: "neutral", is_default: true },
      { value: "disposition:10", label: "Known Scanner Noise", tone: "warn" },
    ],
    allowed_transitions,
    actions: [
      {
        id: "mark_in_progress",
        label: "In-progress",
        kind: "closeout",
        risk_level: "safe",
        default_status: "2",
        default_disposition: "",
        requires_note: false,
        requires_confirmation: false,
        confirmation_hint: "",
      },
      {
        id: "reopen_in_progress",
        label: "Reopen (In-progress)",
        kind: "closeout",
        risk_level: "safe",
        default_status: "2",
        default_disposition: "",
        requires_note: false,
        requires_confirmation: false,
        confirmation_hint: "",
      },
      {
        id: "close_true_positive",
        label: "Close as True Positive",
        kind: "closeout",
        risk_level: "safe",
        default_status: "5",
        default_disposition: "disposition:1",
        requires_note: true,
        requires_confirmation: false,
        confirmation_hint: "",
      },
      {
        id: "close_es_status_6",
        label: "Close - Verified Benign",
        kind: "closeout",
        risk_level: "safe",
        default_status: "6",
        default_disposition: "disposition:2",
        requires_note: false,
        requires_confirmation: false,
        confirmation_hint: "",
      },
      {
        id: "close_es_status_7",
        label: "Close - Escalated to Client",
        kind: "closeout",
        risk_level: "safe",
        default_status: "7",
        default_disposition: "disposition:1",
        requires_note: false,
        requires_confirmation: false,
        confirmation_hint: "",
      },
    ],
  };
}

function makeAlert(overrides: Partial<AlertQueueItem> & Pick<AlertQueueItem, "id" | "external_id" | "title">): AlertQueueItem {
  return {
    workspace_id: "ws_default",
    source: "splunk_es",
    source_label: "Splunk ES",
    source_category: "siem",
    severity: "high",
    status: "1",
    status_label: "New",
    disposition: "disposition:6",
    disposition_label: "Undetermined",
    assignee: "",
    tenant_id: "fi_alpha",
    entities: ["host-01.example.com", "198.51.100.22"],
    summary: "Suspicious activity observed on $dest$ by $result.user$.",
    raw_json: {},
    occurred_at: HOUR_A_ISO,
    updated_at: HOUR_A_ISO,
    unread: true,
    ai_triage: null,
    notes: [],
    ...overrides,
  };
}

describe("Splunk ES Dynamic Workflow, Quick Actions, Notes, Hydration & Tenant Grouping UI", () => {
  let queueItems: AlertQueueItem[] = [];
  let providers: ProviderDescriptor[] = [];
  let discoveredTenants: DiscoveredTenant[] = [];
  let notesByAlert: Record<string, AlertNote[]> = {};

  beforeEach(() => {
    window.localStorage.clear();
    providers = [
      makeWorkflowEnforcedEsProvider(),
      ...structuredClone(DEFAULT_BUILT_IN_PROVIDERS.filter((p) => p.id !== "splunk_es")).map((p) => ({
        ...p,
        configured: false,
      })),
    ];
    discoveredTenants = [
      { tenant_id: "fi_alpha", tenant_field: "org_fi", source: "splunk_es", last_seen_at: HOUR_A_ISO },
      { tenant_id: "fi_beta", tenant_field: "org_fi", source: "splunk_es", last_seen_at: HOUR_A_ISO },
      { tenant_id: "fi_gamma_empty", tenant_field: "org_fi", source: "splunk_es", last_seen_at: HOUR_A_ISO },
    ];
    queueItems = [
      makeAlert({
        id: "es_new_1",
        external_id: "9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d@@notable@@time1765022400",
        title: "[$org_fi$] Suspicious $process$ by $result.user$",
        severity: "critical",
        status: "1",
        status_label: "New",
        disposition: "disposition:10",
        disposition_label: "",
        assignee: "j.smith",
        tenant_id: "fi_alpha",
        occurred_at: HOUR_A_ISO,
        summary: "Process $process$ ran on $dest$ for user $result.user$.",
        raw_json: {
          org_fi: "FI_ALPHA",
          process: "powershell.exe",
          user: "alice.ops",
          dest: "ws-01.example.com",
          owner: "j.smith",
          owner_realname: "Jordan Smith",
          _soclens_raw_rule_title: "[$org_fi$] Suspicious $process$ by $result.user$",
        },
      }),
      makeAlert({
        id: "es_inprog_1",
        external_id: "ES-INPROG-202",
        title: "Lateral SMB Enumeration on srv-02.example.com",
        severity: "high",
        status: "2",
        status_label: "In-progress",
        disposition: "disposition:6",
        disposition_label: "Undetermined",
        assignee: "alice",
        tenant_id: "fi_alpha",
        occurred_at: HOUR_B_ISO,
        summary: "SMB scan from 198.51.100.44 to srv-02.example.com.",
        raw_json: { src_ip: "198.51.100.44", dest: "srv-02.example.com" },
      }),
      makeAlert({
        id: "es_closed_custom",
        external_id: "ES-CLOSED-303",
        title: "Verified Benign Admin Script on app-03.example.com",
        severity: "medium",
        status: "6",
        status_label: "Closed - Verified Benign",
        disposition: "disposition:2",
        disposition_label: "Benign Positive - Expected Activity",
        assignee: "alice",
        tenant_id: "fi_beta",
        occurred_at: HOUR_A_ISO,
        closed_at: HOUR_A_ISO,
        closed_by: "alice",
        raw_json: { status_end: "true" },
      }),
      makeAlert({
        id: "es_new_beta",
        external_id: "ES-BETA-404",
        title: "Out-of-Hours Kerberoast Attempt",
        severity: "high",
        status: "1",
        status_label: "New",
        disposition: "disposition:6",
        disposition_label: "Undetermined",
        assignee: "",
        tenant_id: "fi_beta",
        occurred_at: HOUR_B_ISO,
        raw_json: { dest: "dc-01.example.com" },
      }),
    ];
    notesByAlert = {
      es_new_1: [
        {
          id: "n_es_1",
          text: "Checked host telemetry for powershell execution.",
          author: "jordan.smith",
          created_at: NOTE_EPOCH_STR,
          source: "splunk_es",
          kind: "note",
        },
      ],
    };

    mockInvoke.mockReset();
    mockInvoke.mockImplementation(async (cmd: string, args?: Record<string, unknown>) => {
      switch (cmd) {
        case "get_auth_status":
          return makeUnlockedAuthStatus();
        case "get_role_elevation_status":
          return makeRoleElevationStatus();
        case "get_bootstrap_state": {
          const ws = { id: "ws_default", name: "Default SOC", slug: "default", backend: "sqlite", description: "" };
          return {
            workspaces: [ws],
            active_workspace: ws,
            channels: [],
            queue_items: structuredClone(queueItems),
            discovered_tenants: structuredClone(discoveredTenants),
            identity: { analyst_id: "alice", display_name: "Alice Analyst", source: "os_auto" },
            policy: {
              kill_switch_engaged: false,
              max_tool_steps: 6,
              learning_mode: "manual",
              env_tenant_fields: ["org_fi"],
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
            branding: { app_title: "SOCLens", subtitle: "Native", logo_text: "SL", accent_color: "#5865f2", banner_text: "", banner_tone: "info" },
            settings: {
              splunk_base_url: "https://splunk.example.com:8089",
              splunk_verify_ssl: true,
              splunk_ca_bundle: "",
              s1_base_url: "",
              s1_verify_ssl: true,
              rf_base_url: "",
              llm_provider: "openai",
              llm_base_url: "https://openai.example.com/v1",
              llm_model: "gpt-4.1",
              copilot_transport: "graph",
              copilot_tenant_id: "",
              copilot_client_id: "",
              pam_provider: "none",
              pam_url: "",
              pam_mount: "",
              custom_fields: { splunk_enabled: "true" },
            },
            enabled_integrations: ["splunk"],
            active_runs: [],
            is_admin: true,
          };
        }
        case "get_ui_prefs":
          return { analyst_theme: "default" };
        case "save_queue_ui_prefs":
          return args?.prefs ?? {};
        case "save_workspace_ui_state":
          return {};
        case "list_alert_providers":
          return structuredClone(providers);
        case "refresh_es_workflow_metadata": {
          providers = [
            makeWorkflowEnforcedEsProvider({ value: "11", label: "Closed - Compliance Hold", rank: 11 }),
            ...providers.filter((p) => p.id !== "splunk_es"),
          ];
          return structuredClone(providers);
        }
        case "list_personas":
        case "list_active_runs":
        case "list_knowledge":
        case "list_chat_skills":
        case "list_chat_groups":
        case "list_available_tools":
        case "find_similar_alerts":
        case "get_live_chat_states":
        case "list_admin_controlled_settings":
        case "list_entity_suggestions":
        case "list_provider_field_mappings":
        case "list_saved_commands":
          return [];
        case "get_chat_tool_config":
          return null;
        case "get_alert_threads":
          return [{ id: "default", alert_id: String(args?.alertId || ""), title: "Initial Triage", created_by: "system", created_at: HOUR_A_ISO }];
        case "get_chat_messages":
          return [];
        case "fetch_alert_notes": {
          const id = String(args?.alertId ?? "");
          queueItems = queueItems.map((q) => (q.id === id ? { ...q, notes: structuredClone(notesByAlert[id] ?? q.notes ?? []) } : q));
          return structuredClone(queueItems.find((q) => q.id === id) ?? null);
        }
        case "add_alert_note": {
          const id = String(args?.alertId ?? "");
          const noteText = String(args?.note ?? "");
          const entry: AlertNote = { id: `note_${Date.now()}`, text: noteText, author: "alice", created_at: HOUR_A_ISO, source: "splunk_es", kind: "note" };
          notesByAlert[id] = [entry, ...(notesByAlert[id] ?? [])];
          queueItems = queueItems.map((q) => (q.id === id ? { ...q, notes: structuredClone(notesByAlert[id]) } : q));
          return {
            alert: structuredClone(queueItems.find((q) => q.id === id)!),
            upstream_synced: true,
            upstream_message: `Added note to ${id}`,
            learning_created: false,
          };
        }
        case "execute_provider_action": {
          const id = String(args?.alertId ?? "");
          const st = String(args?.status ?? "");
          const dp = String(args?.disposition ?? "");
          const prov = providers.find((p) => p.id === "splunk_es")!;
          const stOpt = prov.statuses.find((s) => s.value === st);
          const dpOpt = dp ? prov.dispositions.find((d) => d.value === dp) : undefined;
          const isClosing = Boolean(stOpt?.is_closed);
          queueItems = queueItems.map((q) => {
            if (q.id !== id) return q;
            return {
              ...q,
              status: st || q.status,
              status_label: stOpt?.label ?? q.status_label,
              disposition: dp ? dp : q.disposition,
              disposition_label: dp ? (dpOpt?.label ?? q.disposition_label) : q.disposition_label,
              assignee: q.assignee || "alice",
              closed_at: isClosing ? HOUR_A_ISO : null,
              closed_by: isClosing ? "alice" : null,
              closeout_note: String(args?.comment ?? q.closeout_note ?? ""),
              updated_at: HOUR_A_ISO,
            };
          });
          return {
            alert: structuredClone(queueItems.find((q) => q.id === id)!),
            upstream_synced: true,
            upstream_message: `Synced ${String(args?.actionId ?? "action")}`,
            learning_created: false,
          };
        }
        case "assign_alert_to_self": {
          const id = String(args?.alertId ?? "");
          queueItems = queueItems.map((q) => (q.id === id ? { ...q, assignee: "alice" } : q));
          return structuredClone(queueItems.find((q) => q.id === id)!);
        }
        default:
          return null;
      }
    });
  });

  async function openQueue(user: ReturnType<typeof userEvent.setup>) {
    render(<App />);
    await user.click(await screen.findByTestId("nav-tab-queue-chat"));
    await screen.findByTestId("queue-command-bar");
    await screen.findByTestId("queue-table");
  }

  it("hydrates $field$/$result.*$ tokens, shows raw template tooltips, human timestamps/owners/dispositions, and compact IDs", async () => {
    const user = userEvent.setup();
    await openQueue(user);

    // Table renders hydrated title (NOT raw $org_fi$/$process$/$result.user$)
    const hydratedTitle = "[FI_ALPHA] Suspicious powershell.exe by alice.ops";
    const row = screen.getByTestId("queue-row-es_new_1");
    expect(row).toHaveTextContent(hydratedTitle);
    expect(row).not.toHaveTextContent("$org_fi$");
    expect(row).not.toHaveTextContent("$result.user$");
    // Title tooltip preserves raw template
    const titleEl = within(row).getByText(hydratedTitle);
    expect(titleEl).toHaveAttribute("title", expect.stringContaining("[$org_fi$] Suspicious $process$ by $result.user$"));
    // Owner displays owner_realname ("Jordan Smith") instead of raw username "j.smith"
    expect(row).toHaveTextContent("Jordan Smith");
    // Custom ES disposition:10 renders human label ("Known Scanner Noise"), never "Untriaged" or "disposition:10"
    expect(row).toHaveTextContent("Known Scanner Noise");
    expect(row).not.toHaveTextContent("Untriaged");
    expect(row).not.toHaveTextContent("disposition:10");
    // Timestamp uses <time dateTime>
    const timeEl = row.querySelector("time[datetime]");
    expect(timeEl).not.toBeNull();
    // Compact external ID instead of raw full @@notable@@ string
    expect(row).not.toHaveTextContent("9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d@@notable@@time1765022400");

    // Inspector heading also renders hydrated title with raw template tooltip
    await user.click(titleEl);
    const inspector = await screen.findByRole("region", { name: "Alert Details" });
    const heading = within(inspector).getByRole("heading", { name: hydratedTitle });
    expect(heading).toHaveAttribute("title", expect.stringContaining("[$org_fi$] Suspicious $process$ by $result.user$"));
  });

  it("blocks New -> Closed when workflow_enforced and provides 1-click Start (In-progress) preserving disposition", async () => {
    const user = userEvent.setup();
    await openQueue(user);

    await user.click(screen.getByTestId("queue-row-es_new_1"));
    const inspector = await screen.findByRole("region", { name: "Alert Details" });
    const dock = within(inspector).getByTestId("sticky-closeout-footer");

    // Quick Closeout is disabled/guided cleanly on New when workflow_enforced blocks New -> End Status
    const quickCloseBtn = within(dock).getByTestId("dock-quick-close-btn");
    expect(quickCloseBtn).toBeDisabled();
    expect(dock).toHaveTextContent(/In-progress/i);

    // Closeout Dialog filters target statuses to ONLY In-progress (blocks New -> Closed, hides disabled Pending/Resolved)
    await user.click(within(dock).getByTestId("dock-close-out-btn"));
    const dialog = await screen.findByTestId("queue-closeout-dialog");
    const statusSel = within(dialog).getByLabelText("Inline Closeout Status") as HTMLSelectElement;
    const optionLabels = Array.from(statusSel.options).map((o) => o.textContent);
    expect(optionLabels).toEqual(["In-progress"]);
    expect(optionLabels).not.toContain("Closed");
    expect(optionLabels).not.toContain("Pending");
    expect(optionLabels).not.toContain("Resolved");
    expect(within(dialog).getByRole("button", { name: /Move to In-progress/i })).toBeInTheDocument();
    await user.click(within(dialog).getByRole("button", { name: /^Cancel$/i }));

    // 1-click Start (In-progress) transitions to "2" with EMPTY disposition (preserving disposition:10!)
    const startBtn = within(dock).getByTestId("dock-start-in-progress-btn");
    await user.click(startBtn);
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith(
        "execute_provider_action",
        expect.objectContaining({
          alertId: "es_new_1",
          actionId: "mark_in_progress",
          status: "2",
          disposition: "",
        }),
      );
    });
  });

  it("opens native popover='auto' Quick Closeout with standard + custom End Statuses, enforces disposition validation, and supports live workflow refresh", async () => {
    const user = userEvent.setup();
    await openQueue(user);

    await user.click(screen.getByTestId("queue-row-es_inprog_1"));
    const inspector = await screen.findByRole("region", { name: "Alert Details" });
    const dock = within(inspector).getByTestId("sticky-closeout-footer");

    // Open Quick Closeout popover
    const quickCloseBtn = within(dock).getByTestId("dock-quick-close-btn");
    expect(quickCloseBtn).toBeEnabled();
    await user.click(quickCloseBtn);
    const popover = await screen.findByTestId("quick-close-popover");
    expect(popover).toHaveAttribute("popover", "auto");

    // Lists Standard Closed AND Custom End Statuses sorted by rank
    expect(within(popover).getByTestId("quick-close-target-5")).toHaveTextContent("Closed");
    expect(within(popover).getByTestId("quick-close-target-6")).toHaveTextContent("Closed - Verified Benign");
    expect(within(popover).getByTestId("quick-close-target-7")).toHaveTextContent("Closed - Escalated to Client");

    // Select custom End Status "Closed - Escalated to Client" ("7")
    await user.click(within(popover).getByTestId("quick-close-target-7"));

    // Empty / default disposition rejected fail-closed before submit
    const submitBtn = within(popover).getByTestId("quick-close-submit-btn");
    expect(submitBtn).toBeDisabled();
    expect(within(popover).getByTestId("quick-close-disposition-error")).toHaveTextContent(/Select a disposition|Undetermined/i);

    // Pick valid disposition + optional note -> 1-click Close succeeds
    await user.selectOptions(within(popover).getByLabelText("Quick Closeout Disposition"), "disposition:1");
    expect(submitBtn).toBeEnabled();
    expect(submitBtn).toHaveTextContent("Close as Closed - Escalated to Client");
    expect(submitBtn).toHaveAttribute("title", "Close as Closed - Escalated to Client");
    expect(submitBtn.className).toContain("min-w-0");
    expect(submitBtn.className).toContain("max-w-full");
    expect(submitBtn.parentElement?.className).toContain("flex-wrap");
    await user.type(within(popover).getByLabelText("Quick closeout note"), "Escalated to client IR contact.");
    await user.click(submitBtn);

    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith(
        "execute_provider_action",
        expect.objectContaining({
          alertId: "es_inprog_1",
          status: "7",
          disposition: "disposition:1",
          comment: "Escalated to client IR contact.",
        }),
      );
    });

    // Live ES workflow refresh surfaces newly added custom End Status ("11" Closed - Compliance Hold) without restart
    await user.click(within(dock).getByTestId("dock-refresh-workflow-btn"));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("refresh_es_workflow_metadata", {});
    });

    // Auto-advance loaded the next open alert (New); click Start (In-progress), then open Quick Closeout popover
    // -> newly refreshed "Closed - Compliance Hold" appears without restart!
    await user.click(within(dock).getByTestId("dock-start-in-progress-btn"));
    await waitFor(() => {
      expect(within(dock).getByTestId("dock-quick-close-btn")).toBeEnabled();
    });
    await user.click(within(dock).getByTestId("dock-quick-close-btn"));
    const refreshedPop = await screen.findByTestId("quick-close-popover");
    expect(within(refreshedPop).getByTestId("quick-close-target-11")).toHaveTextContent("Closed - Compliance Hold");

    // "Open Full Closeout…" pre-seeds QueueCloseoutDialog with chosen End Status and rejects Undetermined fail-closed
    await user.click(within(refreshedPop).getByTestId("quick-close-target-11"));
    await user.click(within(refreshedPop).getByTestId("quick-close-open-full-btn"));
    const seededDialog = await screen.findByTestId("queue-closeout-dialog");
    expect((within(seededDialog).getByLabelText("Inline Closeout Status") as HTMLSelectElement).value).toBe("11");
    await user.selectOptions(within(seededDialog).getByLabelText("Inline Closeout Disposition"), "disposition:6");
    expect(within(seededDialog).getByTestId("closeout-disposition-error")).toHaveTextContent(/Undetermined/i);
    expect(within(seededDialog).getByRole("button", { name: /Close as Closed - Compliance Hold/i })).toBeDisabled();
  });

  it("supports 1-click Reopen on closed alerts and shows 'Reopen Alert' in Closeout Dialog", async () => {
    const user = userEvent.setup();
    await openQueue(user);

    await user.click(screen.getByTestId("queue-sidebar-bucket-closed"));
    await user.click(screen.getByTestId("queue-row-es_closed_custom"));
    const inspector = await screen.findByRole("region", { name: "Alert Details" });
    const dock = within(inspector).getByTestId("sticky-closeout-footer");

    // Dialog shows "Reopen Alert" when In-progress is selected on closed alert
    await user.click(within(dock).getByTestId("dock-close-out-btn"));
    const closeDialog = await screen.findByTestId("queue-closeout-dialog");
    expect(within(closeDialog).getByRole("button", { name: /Reopen Alert/i })).toBeInTheDocument();
    await user.click(within(closeDialog).getByRole("button", { name: /^Cancel$/i }));

    // 1-click Reopen button on dock transitions back to In-progress ("2") with empty disposition
    const reopenBtn = within(dock).getByTestId("dock-reopen-btn");
    await user.click(reopenBtn);
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith(
        "execute_provider_action",
        expect.objectContaining({
          alertId: "es_closed_custom",
          actionId: "reopen_in_progress",
          status: "2",
          disposition: "",
        }),
      );
    });
  });

  it("renders + Add Note and inline quick-note composer in Synced Notes, uses empty noteDraft in Add Note dialog, and formats note epoch timestamps", async () => {
    const user = userEvent.setup();
    await openQueue(user);

    await user.click(screen.getByTestId("queue-row-es_new_1"));
    const inspector = await screen.findByRole("region", { name: "Alert Details" });
    const notesSection = within(inspector).getByTestId("synced-notes-section");

    // Wait for synced notes fetch and verify epoch timestamp renders human-readably inside <time dateTime>
    await waitFor(() => {
      expect(within(notesSection).getByText(/Checked host telemetry/i)).toBeInTheDocument();
    });
    const noteTime = notesSection.querySelector("time[datetime]");
    expect(noteTime).not.toBeNull();
    expect(noteTime?.textContent).not.toContain(NOTE_EPOCH_STR);

    // + Add Note button renders inside Synced Notes and opens EMPTY composer (never pre-filled with "Verified ...")
    const addNoteBtn = within(notesSection).getByTestId("synced-notes-add-btn");
    await user.click(addNoteBtn);
    const noteDialog = await screen.findByTestId("queue-closeout-dialog");
    const modalNoteBox = within(noteDialog).getByLabelText(/Analyst Note/i) as HTMLTextAreaElement;
    expect(modalNoteBox.value).toBe("");
    await user.click(within(noteDialog).getByRole("button", { name: /^Cancel$/i }));

    // Inline quick-note composer submits directly via add_alert_note without opening modal
    const inlineInput = within(notesSection).getByTestId("inline-quick-note-input");
    await user.type(inlineInput, "Inline note from analyst workstation.");
    await user.click(within(notesSection).getByTestId("inline-quick-note-submit"));

    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("add_alert_note", {
        alertId: "es_new_1",
        note: "Inline note from analyst workstation.",
      });
    });
    expect(screen.queryByTestId("queue-closeout-dialog")).toBeNull();
  });

  it("wires sidebar & command bar Tenants, sparkline-synced grouping, group bulk actions, card status badges, and status/assignee/verdict sorting", async () => {
    const user = userEvent.setup();
    await openQueue(user);

    // Sidebar renders Tenants section including discovered empty tenant fi_gamma_empty
    const sidebar = screen.getByTestId("sidebar-view-slot");
    const tenantsSection = within(sidebar).getByTestId("queue-sidebar-tenants");
    expect(within(tenantsSection).getByTestId("queue-sidebar-tenant-fi_alpha")).toBeInTheDocument();
    expect(within(tenantsSection).getByTestId("queue-sidebar-tenant-fi_beta")).toBeInTheDocument();
    expect(within(tenantsSection).getByTestId("queue-sidebar-tenant-fi_gamma_empty")).toBeInTheDocument();

    // Filter by tenant fi_beta in sidebar
    await user.click(within(tenantsSection).getByTestId("queue-sidebar-tenant-fi_beta"));
    expect(screen.queryByTestId("queue-row-es_new_1")).toBeNull();
    expect(screen.getByTestId("queue-row-es_new_beta")).toBeInTheDocument();
    await user.click(within(tenantsSection).getByTestId("queue-sidebar-tenant-__all__"));
    expect(screen.getByTestId("queue-row-es_new_1")).toBeInTheDocument();

    // Enable Status and Disposition columns via Display popover and sort by status, assignee, verdict
    await user.click(screen.getByRole("button", { name: /Display/i }));
    const displayPop = screen.getByTestId("queue-display-popover");
    const statusCheckbox = within(displayPop).getByText("STATUS").parentElement?.querySelector('input[type="checkbox"]') as HTMLInputElement;
    const dispCheckbox = within(displayPop).getByText("DISPOSITION").parentElement?.querySelector('input[type="checkbox"]') as HTMLInputElement;
    expect(statusCheckbox).not.toBeNull();
    expect(dispCheckbox).not.toBeNull();
    await user.click(statusCheckbox);
    await user.click(dispCheckbox);
    await user.click(screen.getByRole("button", { name: /Display/i }));

    const statusHeaderBtn = within(document.querySelector('thead th[data-col-key="status"]')!).getByRole("button");
    expect(statusHeaderBtn).toHaveAttribute("aria-description", "Sortable");
    await user.click(statusHeaderBtn);
    expect(document.querySelector('thead th[data-col-key="status"]')).toHaveAttribute("aria-sort");

    const ownerHeaderBtn = within(document.querySelector('thead th[data-col-key="assignee"]')!).getByRole("button");
    expect(ownerHeaderBtn).toHaveAttribute("aria-description", "Sortable");
    await user.click(ownerHeaderBtn);
    expect(document.querySelector('thead th[data-col-key="assignee"]')).toHaveAttribute("aria-sort");

    const dispHeaderBtn = within(document.querySelector('thead th[data-col-key="verdict"]')!).getByRole("button");
    expect(dispHeaderBtn).toHaveAttribute("aria-description", "Sortable");
    await user.click(dispHeaderBtn);
    expect(document.querySelector('thead th[data-col-key="verdict"]')).toHaveAttribute("aria-sort");

    // Command Bar Filters popover Tenant dropdown filters case-insensitively
    await user.click(screen.getByRole("button", { name: /^Filters/i }));
    const filtersPop = screen.getByTestId("queue-filters-popover");
    const tenantSelect = within(filtersPop).getByTestId("queue-tenant-filter-select") as HTMLSelectElement;
    await user.selectOptions(tenantSelect, "fi_beta");
    expect(screen.queryByTestId("queue-row-es_new_1")).toBeNull();
    expect(screen.getByTestId("queue-row-es_new_beta")).toBeInTheDocument();
    await user.selectOptions(tenantSelect, "__all__");
    await user.click(screen.getByRole("button", { name: /^Filters/i }));

    // Group by Tenant -> Collapse All / Expand All + Reset collapsed on groupBy change + Select toggle + Bulk Start
    await user.click(screen.getByRole("button", { name: /Group alerts by/i }));
    await user.click(screen.getByRole("option", { name: "Tenant" }));
    await screen.findByTestId("queue-table-group-fi_alpha");

    // Collapse All hides rows; switching groupBy resets collapsed state automatically
    await user.click(screen.getByTestId("queue-collapse-all-groups"));
    expect(screen.queryByTestId("queue-row-es_new_1")).toBeNull();
    await user.click(screen.getByRole("button", { name: /Group alerts by/i }));
    await user.click(screen.getByRole("option", { name: "Status" }));
    expect(await screen.findByTestId("queue-row-es_new_1")).toBeInTheDocument();

    // Switch back to Group by Tenant -> Expand/Collapse All + Select toggle + Sparkline-synced grouping
    await user.click(screen.getByRole("button", { name: /Group alerts by/i }));
    await user.click(screen.getByRole("option", { name: "Tenant" }));
    const alphaGroup2 = await screen.findByTestId("queue-table-group-fi_alpha");
    await user.click(screen.getByTestId("queue-collapse-all-groups"));
    expect(screen.queryByTestId("queue-row-es_new_1")).toBeNull();
    await user.click(screen.getByTestId("queue-expand-all-groups"));
    expect(screen.getByTestId("queue-row-es_new_1")).toBeInTheDocument();

    // Clicking a sparkline hour filters grouped table rows accurately (displayGroups post-sparkline)
    const sparklineButtons = Array.from(
      document.querySelectorAll('[data-testid="queue-volume-sparkline"] button[aria-pressed]'),
    ) as HTMLButtonElement[];
    const nonEmptyHourBtns = sparklineButtons.filter((b) => !/0 alerts/i.test(b.getAttribute("aria-label") || b.title || ""));
    if (nonEmptyHourBtns.length >= 2) {
      await user.click(nonEmptyHourBtns[0]);
      // Only alerts from that hour remain visible in the grouped table
      const visibleAlertRows = document.querySelectorAll('tbody tr[data-testid^="queue-row-"]');
      expect(visibleAlertRows.length).toBeLessThan(3);
      await user.click(nonEmptyHourBtns[0]);
      expect(document.querySelectorAll('tbody tr[data-testid^="queue-row-"]').length).toBe(3);
    }

    // Select toggles group alerts on and off
    const selectGroupBtn = within(alphaGroup2).getByRole("button", { name: /Select \(2\)/i });
    await user.click(selectGroupBtn);
    expect(within(alphaGroup2).getByRole("button", { name: /Deselect \(2\)/i })).toBeInTheDocument();
    // Bulk bar includes Mark In-progress button
    expect(screen.getByTestId("bulk-mark-in-progress-btn")).toBeInTheDocument();
    await user.click(within(alphaGroup2).getByRole("button", { name: /Deselect \(2\)/i }));
    expect(within(alphaGroup2).getByRole("button", { name: /Select \(2\)/i })).toBeInTheDocument();

    // Switch to Split Card Rail -> card group header shows worstSeverity & verdictSummary; cards render Status badge
    await user.click(screen.getByTestId("queue-view-mode-split"));
    const cardGroup = await screen.findByTestId("queue-card-group-fi_alpha");
    expect(cardGroup).toHaveTextContent(/critical/i);
    expect(screen.getByTestId("card-status-es_new_1")).toHaveTextContent("New");
    expect(screen.getByTestId("card-status-es_inprog_1")).toHaveTextContent("In-progress");

    // Single-alert modal closeout routes through execute_provider_action (never prior closeout_alert)
    const betaCardGroup = await screen.findByTestId("queue-card-group-fi_beta");
    await user.click(within(betaCardGroup).getByTestId("group-close-fi_beta"));
    const modal = await screen.findByRole("dialog");
    expect(within(modal).getByLabelText("Closeout Status")).toBeInTheDocument();
    expect(within(modal).getByLabelText("Closeout Disposition")).toBeInTheDocument();
    await user.click(within(modal).getByRole("button", { name: /Move to In-progress/i }));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith(
        "execute_provider_action",
        expect.objectContaining({ alertId: "es_new_beta", status: "2", disposition: "" }),
      );
    });
    expect(mockInvoke).not.toHaveBeenCalledWith("closeout_alert", expect.anything());
  });

  it("fails closed in QueueCloseoutDialog and QueueCloseoutModal when workflow_enforced has zero permitted transitions (Finding #7.5)", () => {
    const noRoleProvider = makeWorkflowEnforcedEsProvider();
    noRoleProvider.allowed_transitions = {
      ...noRoleProvider.allowed_transitions,
      "1": [],
    };
    const restrictedAlert = makeAlert({
      id: "es_no_perm_1",
      external_id: "ES-NOPERM-501",
      title: "Restricted Finding",
      status: "1",
      status_label: "New",
    });
    const onApproveAndClose = vi.fn(async () => true);

    const { unmount } = render(
      <QueueCloseoutDialog
        open
        mode="closeout"
        onModeChange={vi.fn()}
        onOpenChange={vi.fn()}
        alert={restrictedAlert}
        provider={noRoleProvider}
        closeoutNote=""
        onCloseoutNoteChange={vi.fn()}
        selectedActionId=""
        onSelectActionId={vi.fn()}
        selectedDisposition="disposition:1"
        onSelectDisposition={vi.fn()}
        selectedStatus=""
        onSelectStatus={vi.fn()}
        teachKnowledge={false}
        onToggleTeachKnowledge={vi.fn()}
        submitting={false}
        onRefineNote={vi.fn(async () => {})}
        onApproveAndClose={onApproveAndClose}
      />,
    );

    const dialog = screen.getByTestId("queue-closeout-dialog");
    const dialogSelect = within(dialog).getByLabelText("Inline Closeout Status") as HTMLSelectElement;
    expect(dialogSelect).toBeDisabled();
    const dialogOpts = Array.from(dialogSelect.options);
    expect(dialogOpts).toHaveLength(1);
    expect(dialogOpts[0].value).toBe("");
    expect(dialogOpts[0].disabled).toBe(true);
    expect(dialogOpts[0].textContent).toBe("No permitted transitions for your role");
    expect(dialogOpts.map((o) => o.textContent)).not.toContain("Closed");
    expect(dialogOpts.map((o) => o.textContent)).not.toContain("In-progress");

    const dialogBanner = within(dialog).getByTestId("closeout-transition-error");
    expect(dialogBanner).toHaveAttribute("role", "alert");
    expect(dialogBanner).toHaveTextContent(/No permitted/i);

    const dialogSubmitBtn = within(dialog).getByRole("button", { name: /No Permitted Transitions/i });
    expect(dialogSubmitBtn).toBeDisabled();
    unmount();

    // Single-alert QueueCloseoutModal also fails closed without falling back to provider.statuses
    const onConfirmCloseout = vi.fn(async () => {});
    const { unmount: unmountSingleModal } = render(
      <QueueCloseoutModal
        open
        targets={[restrictedAlert]}
        providers={[noRoleProvider]}
        messages={[]}
        onOpenChange={vi.fn()}
        onConfirmCloseout={onConfirmCloseout}
      />,
    );

    const modal = screen.getByRole("dialog");
    const modalSelect = within(modal).getByLabelText("Closeout Status") as HTMLSelectElement;
    expect(modalSelect).toBeDisabled();
    const modalOpts = Array.from(modalSelect.options);
    expect(modalOpts).toHaveLength(1);
    expect(modalOpts[0].value).toBe("");
    expect(modalOpts[0].disabled).toBe(true);
    expect(modalOpts[0].textContent).toBe("No permitted transitions for your role");
    expect(modalOpts.map((o) => o.textContent)).not.toContain("Closed");
    expect(modalOpts.map((o) => o.textContent)).not.toContain("In-progress");

    const modalBanner = within(modal).getByTestId("closeout-modal-workflow-error");
    expect(modalBanner).toHaveAttribute("role", "alert");
    expect(modalBanner).toHaveTextContent(/No permitted transitions/i);

    const modalSubmitBtn = within(modal).getByRole("button", { name: /No Permitted Transitions/i });
    expect(modalSubmitBtn).toBeDisabled();
    unmountSingleModal();

    // Bulk QueueCloseoutModal with zero permitted transitions across all targets also fails closed
    const restrictedAlert2 = makeAlert({
      id: "es_no_perm_2",
      external_id: "ES-NOPERM-502",
      title: "Restricted Finding 2",
      status: "1",
      status_label: "New",
    });
    render(
      <QueueCloseoutModal
        open
        targets={[restrictedAlert, restrictedAlert2]}
        providers={[noRoleProvider]}
        messages={[]}
        onOpenChange={vi.fn()}
        onConfirmCloseout={onConfirmCloseout}
      />,
    );

    const bulkModal = screen.getByRole("dialog");
    const bulkSelect = within(bulkModal).getByLabelText("Closeout Status") as HTMLSelectElement;
    expect(bulkSelect).toBeDisabled();
    const bulkOpts = Array.from(bulkSelect.options);
    expect(bulkOpts).toHaveLength(1);
    expect(bulkOpts[0].value).toBe("");
    expect(bulkOpts[0].disabled).toBe(true);
    expect(bulkOpts[0].textContent).toBe("No permitted transitions for your role");
    expect(within(bulkModal).getByTestId("closeout-modal-workflow-error")).toHaveTextContent(
      /No permitted transitions/i,
    );
    expect(within(bulkModal).getByRole("button", { name: /No Permitted Transitions/i })).toBeDisabled();
  });

  it("counts blocked workflow-enforced splunk_es targets in mixed-provider bulk selection when targets[0] is not workflow-enforced (L-03)", async () => {
    const user = userEvent.setup();
    const esProvider = makeWorkflowEnforcedEsProvider();
    const nonEnforcedProvider: ProviderDescriptor = {
      ...structuredClone(
        DEFAULT_BUILT_IN_PROVIDERS.find((p) => p.id === "checkpoint_harmony_email")!,
      ),
      configured: true,
      workflow_enforced: false,
    };
    const primaryNonEnforced = makeAlert({
      id: "cp_mixed_1",
      external_id: "CP-MIXED-101",
      source: "checkpoint_harmony_email",
      source_label: "Check Point Harmony Email",
      source_category: "email_security",
      title: "Suspicious Invoice Delivery",
      status: "new",
      status_label: "New / Pending",
      disposition: "benign_positive",
      disposition_label: "Spam / Graymail",
      tenant_id: "fi_alpha",
    });
    const blockedEsTarget = makeAlert({
      id: "es_mixed_blocked_2",
      external_id: "ES-MIXED-202",
      source: "splunk_es",
      title: "Blocked New ES Notable",
      status: "1",
      status_label: "New",
      disposition: "disposition:6",
      disposition_label: "Undetermined",
      tenant_id: "fi_alpha",
    });
    const onConfirmCloseout = vi.fn(async () => {});

    render(
      <QueueCloseoutModal
        open
        targets={[primaryNonEnforced, blockedEsTarget]}
        providers={[nonEnforcedProvider, esProvider]}
        messages={[]}
        onOpenChange={vi.fn()}
        onConfirmCloseout={onConfirmCloseout}
      />,
    );

    const modal = screen.getByRole("dialog");
    const statusSelect = within(modal).getByLabelText("Closeout Status") as HTMLSelectElement;
    expect(statusSelect.value).toBe("closed");

    // targets[0] is NOT workflow-enforced, yet targets[1] (splunk_es New -> Closed) MUST be counted as blocked!
    const workflowBanner = within(modal).getByTestId("closeout-modal-workflow-error");
    expect(workflowBanner).toHaveAttribute("role", "alert");
    expect(workflowBanner).toHaveTextContent(/1 selected alert\(s\) cannot move directly/i);

    const submitBtn = within(modal).getByRole("button", { name: /Close Selected \(2\)/i });
    expect(submitBtn).toBeDisabled();

    // Switching to In-progress allows splunk_es New ("1") -> In-progress ("2"), unblocking the mixed selection.
    await user.selectOptions(statusSelect, "in_progress");
    expect(within(modal).queryByTestId("closeout-modal-workflow-error")).toBeNull();
    const moveBtn = within(modal).getByRole("button", { name: /Move to In-progress \(2\)/i });
    expect(moveBtn).toBeEnabled();
  });
});
