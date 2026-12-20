import { describe, expect, it, vi, beforeEach } from "vitest";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import App from "../App";
import { makeRoleElevationStatus, makeUnlockedAuthStatus } from "./helpers/authTestFixtures";
import { DEFAULT_CHAT_SKILLS } from "../lib/chatSkills";
import type {
  AlertQueueItem,
  AlertTriageThread,
  BootstrapState,
  Channel,
  ChatMessage,
  CommitLearningProposalsResult,
  LearningProposalCard,
  ProposedLearningItem,
  SocLearningEntry,
} from "../types";

const { mockInvoke } = vi.hoisted(() => ({
  mockInvoke: vi.fn(),
}));

vi.mock("@tauri-apps/api/core", () => ({
  invoke: mockInvoke,
}));

vi.mock("@tauri-apps/api/event", () => ({
  listen: vi.fn(async () => () => {}),
}));

const NOW_ISO = "2026-12-06T15:00:00Z";

function makeProposalItems(tenantId: string): ProposedLearningItem[] {
  return [
    {
      proposal_id: "prop_1",
      tenant_id: tenantId,
      tenant_field: "customer_code",
      tenant_scope: "tenant",
      category: "false_positive",
      title: "Authorized SCCM PowerShell Inventory",
      lesson: "Signed SCCM inventory script runs every 4h under SYSTEM.",
      rationale: "Confirmed benign across 3 endpoints.",
      tags: ["powershell", "sccm"],
      selected: true,
    },
    {
      proposal_id: "prop_2",
      tenant_id: tenantId,
      tenant_field: "customer_code",
      tenant_scope: "tenant",
      category: "detection_tuning",
      title: "Exclude Signed SCCM Parent",
      lesson: "Filter signed CcmExec.exe child scripts in Splunk ES rule.",
      rationale: "Reduces noisy notable alerts.",
      tags: ["splunk", "tuning"],
      selected: true,
    },
  ];
}

describe("Hermes / AGY-style AI /learn Workflow (Hunt & Queue Dual-Chat Parity)", () => {
  let channels: Channel[];
  let queueItems: AlertQueueItem[];
  let alertThreads: Record<string, AlertTriageThread[]>;
  let messagesByScope: Record<string, ChatMessage[]>;
  let knowledge: SocLearningEntry[];

  beforeEach(() => {
    vi.clearAllMocks();
    knowledge = [];
    channels = [
      {
        id: "ch_hunt_1",
        workspace_id: "ws_default",
        slug: "sccm-powershell-sweep",
        name: "SCCM PowerShell Sweep",
        kind: "hunt_channel",
        is_shared: false,
        share_scope: "private",
        shared_with: [],
        group_id: null,
        sort_order: 1,
        owner: "analyst.demo",
        topic: "Investigate PowerShell noise",
        unread_count: 0,
        is_pinned: false,
      },
    ];
    queueItems = [
      {
        id: "alert_q1",
        workspace_id: "ws_default",
        source: "splunk_es",
        external_id: "ES-NOTABLE-4821",
        title: "Encoded PowerShell Staging",
        severity: "high",
        status: "in_progress",
        disposition: "undetermined",
        assignee: "analyst.demo",
        tenant_id: "acme-corp",
        entities: ["WS-FIN-042.example.com", "203.0.113.42"],
        summary: "powershell.exe spawned by winword.exe",
        raw_json: {},
        occurred_at: NOW_ISO,
        updated_at: NOW_ISO,
        unread: true,
      },
    ];
    alertThreads = {
      alert_q1: [
        {
          id: "_primary",
          alert_id: "alert_q1",
          title: "Primary Triage",
          created_by: "analyst.demo",
          created_at: NOW_ISO,
        },
      ],
    };
    messagesByScope = {
      "channel:ch_hunt_1:default": [
        {
          id: "m_ctx_1",
          scope_type: "channel",
          scope_id: "ch_hunt_1",
          sub_id: "default",
          role: "user",
          author: "analyst.demo",
          content: "Check SCCM PowerShell executions in acme-corp.",
          thinking_steps: [],
          tool_calls: [],
          matched_findings: [],
          created_at: NOW_ISO,
        },
      ],
      "queue:alert_q1:_primary": [],
    };

    mockInvoke.mockImplementation(async (cmd: string, args?: Record<string, unknown>) => {
      switch (cmd) {
        case "get_auth_status": return makeUnlockedAuthStatus();
        case "get_role_elevation_status": return makeRoleElevationStatus();
        case "get_bootstrap_state": {
          const state: BootstrapState = {
            workspaces: [{ id: "ws_default", name: "Default", slug: "default", backend: "sqlite", description: "" }],
            active_workspace: { id: "ws_default", name: "Default", slug: "default", backend: "sqlite", description: "" },
            channels: [...channels],
            chat_groups: [],
            queue_items: [...queueItems],
            identity: { analyst_id: "analyst.demo", display_name: "Demo Analyst", source: "os_env" },
            policy: {
              kill_switch_engaged: false, max_tool_steps: 8, learning_mode: "passive",
              env_tenant_fields: ["customer_code"],
            },
            preferences: {
              minimize_to_tray: false, quit_on_close: true, desktop_notifications: true,
              timezone: "UTC", show_thinking: true, show_tools: true, show_matched_findings: true,
            },
            branding: {
              app_title: "SOCLens", subtitle: "Native Threat Hunt", logo_text: "SL",
              accent_color: "#38bdf8", banner_text: "", banner_tone: "info",
            },
            settings: {
              splunk_base_url: "splunk.example.com:8089", splunk_verify_ssl: true, splunk_ca_bundle: "",
              s1_base_url: "s1.example.com", s1_verify_ssl: true, rf_base_url: "rf.example.com",
              llm_provider: "openai", llm_base_url: "openai.example.com/v1", llm_model: "gpt-4o",
              copilot_transport: "graph", copilot_tenant_id: "", copilot_client_id: "",
              pam_provider: "none", pam_url: "", pam_mount: "", custom_fields: {},
            },
            active_runs: [], configured_secrets: ["llm_api_key"], secret_sources: {},
            db_controlled_count: 0, discovered_tenants: [],
          };
          return state;
        }
        case "get_ui_prefs":
          return { analyst_theme: "default", ui_zoom: 1, text_scale: 1 };
        case "list_personas":
          return [];
        case "list_chat_skills":
          return DEFAULT_CHAT_SKILLS;
        case "list_ai_models":
          return {
            default_provider: "openai",
            default_model: "gpt-4o",
            provider_defaults: { openai: "gpt-4o" },
            providers: [{ provider: "openai", ok: true, models: ["gpt-4o"], base_url: "openai.example.com/v1" }],
          };
        case "list_available_tools":
          return [];
        case "get_chat_tool_config":
          return { tools_enabled: true, mode: "all", enabled_tools: [], disabled_tools: [] };
        case "get_chat_messages":
          return [...(messagesByScope[`${args?.scopeType}:${args?.scopeId}:${args?.subId}`] ?? [])];
        case "get_live_chat_states":
        case "list_active_runs":
        case "list_chat_groups":
        case "list_audit_logs":
        case "list_sigma_library":
        case "list_discovered_tenants":
          return [];
        case "list_known_analysts":
          return ["analyst.demo"];
        case "list_knowledge":
          return [...knowledge];
        case "list_queue_items":
          return [...queueItems];
        case "get_alert_threads":
          return [...(alertThreads[String(args?.alertId ?? "")] ?? [])];
        case "sync_connectors_now":
        case "sync_connectors_detailed":
          return { total_synced: 0, tenants_discovered: 0, sources: [] };
        case "send_chat_message": {
          const key = `${args?.scopeType}:${args?.scopeId}:${args?.subId}`;
          const prompt = String(args?.prompt ?? "").trim();
          const tenantId =
            args?.scopeType === "queue"
              ? queueItems.find((q) => q.id === args?.scopeId)?.tenant_id ?? "acme-corp"
              : "acme-corp";
          const userMsg: ChatMessage = {
            id: `u_${Date.now()}`,
            scope_type: String(args?.scopeType),
            scope_id: String(args?.scopeId),
            sub_id: String(args?.subId),
            role: "user",
            author: "analyst.demo",
            content: prompt,
            thinking_steps: [],
            tool_calls: [],
            matched_findings: [],
            created_at: NOW_ISO,
          };
          const aiMsg: ChatMessage = {
            id: `msg_learn_${Date.now()}`,
            scope_type: String(args?.scopeType),
            scope_id: String(args?.scopeId),
            sub_id: String(args?.subId),
            role: "assistant",
            author: "SOC Investigator",
            content: "### This is what I want to learn\n\nReview the proposed learnings below.",
            thinking_steps: ["Synthesized proposals from conversation"],
            tool_calls: [{ tool_name: "ai_learn_synthesizer", summary: "Proposed 2 items", status: "ok", duration_ms: 42 }],
            matched_findings: [],
            learning_proposal: {
              status: "proposed",
              source_summary: args?.scopeType === "queue" ? "Queue ES-NOTABLE-4821" : "1 chat msg(s)",
              items: makeProposalItems(tenantId),
              committed_ids: [],
            },
            created_at: NOW_ISO,
          };
          messagesByScope[key] = [...(messagesByScope[key] ?? []), userMsg, aiMsg];
          return aiMsg;
        }
        case "commit_learning_proposals": {
          const items = (args?.items as ProposedLearningItem[]) ?? [];
          const targetStatus = args?.targetStatus === "pending" ? "pending" : "approved";
          const saved_entries: SocLearningEntry[] = items
            .filter((i) => i.selected)
            .map((i, idx) => ({
              id: `kn_saved_${idx}`,
              tenant_id: i.tenant_scope === "global" ? "global" : i.tenant_id,
              tenant_field: i.tenant_field,
              tenant_scope: i.tenant_scope === "global" ? "global" : i.tenant_id,
              category: i.category,
              title: i.title,
              lesson: i.lesson,
              status: targetStatus,
              source: "slash_learn_ai",
              tags: i.tags,
              created_at: NOW_ISO,
            }));
          knowledge = [...saved_entries, ...knowledge];
          const updated_card: LearningProposalCard = {
            status: targetStatus === "pending" ? "staged" : "approved",
            source_summary: "1 chat msg(s)",
            items,
            committed_ids: saved_entries.map((e) => e.id),
          };
          const res: CommitLearningProposalsResult = { saved_entries, updated_card };
          return res;
        }
        case "dismiss_learning_proposal": {
          const card: LearningProposalCard = {
            status: "dismissed",
            source_summary: "1 chat msg(s)",
            items: makeProposalItems("acme-corp"),
            committed_ids: [],
          };
          return card;
        }
        default:
          return null;
      }
    });
  });

  it("runs bare /learn in Hunt Chat, supports toggling/editing, and approves to Knowledge", async () => {
    const user = userEvent.setup();
    render(<App />);

    await screen.findByText(/Check SCCM PowerShell/i);
    const composer = await screen.findByRole("combobox", { name: "Message composer" });
    await user.type(composer, "/learn{Enter}{Enter}");

    const card = await screen.findByTestId("learning-proposal-card");
    expect(card).toHaveAttribute("data-status", "proposed");
    expect(within(card).getByText("This is what I want to learn")).toBeTruthy();
    expect(within(card).getByText("Awaiting Approval")).toBeTruthy();
    expect(knowledge).toHaveLength(0);

    // Deselect second item
    await user.click(within(card).getByLabelText("Select learning: Exclude Signed SCCM Parent"));
    expect(within(card).getByText("1 of 2 selected")).toBeTruthy();

    // Inline edit first item (title, category, scope, lesson)
    await user.click(within(card).getByLabelText("Edit learning: Authorized SCCM PowerShell Inventory"));
    const titleInput = within(card).getByPlaceholderText("Title");
    await user.clear(titleInput);
    await user.type(titleInput, "SCCM Signed Script Baseline");
    await user.selectOptions(within(card).getByLabelText(/Category for/i), "benign_tool");
    await user.selectOptions(within(card).getByLabelText(/Scope for/i), "global");
    const lessonInput = within(card).getByLabelText(/Lesson for/i);
    await user.clear(lessonInput);
    await user.type(lessonInput, "Global signed SCCM script is benign.");
    await user.click(within(card).getByRole("button", { name: "Done" }));

    // Approve & Submit to Knowledge
    await user.click(within(card).getByRole("button", { name: /Approve & Submit to Knowledge/i }));

    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith(
        "commit_learning_proposals",
        expect.objectContaining({
          targetStatus: "approved",
          items: [
            expect.objectContaining({
              title: "SCCM Signed Script Baseline",
              category: "benign_tool",
              tenant_scope: "global",
              lesson: "Global signed SCCM script is benign.",
            }),
          ],
        }),
      );
      expect(screen.getByTestId("learning-proposal-card")).toHaveAttribute("data-status", "approved");
      expect(within(screen.getByTestId("learning-proposal-card")).getByText(/Submitted to Knowledge \(1\)/i)).toBeTruthy();
    });
  });

  it("stages selected items as pending when clicking Stage as Pending", async () => {
    const user = userEvent.setup();
    render(<App />);

    await screen.findByText(/Check SCCM PowerShell/i);
    const composer = await screen.findByRole("combobox", { name: "Message composer" });
    await user.type(composer, "/learn{Enter}{Enter}");

    const card = await screen.findByTestId("learning-proposal-card");
    await user.click(within(card).getByRole("button", { name: "Stage as Pending" }));

    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith(
        "commit_learning_proposals",
        expect.objectContaining({ targetStatus: "pending" }),
      );
      expect(screen.getByTestId("learning-proposal-card")).toHaveAttribute("data-status", "staged");
      expect(within(screen.getByTestId("learning-proposal-card")).getByText(/Staged for Review \(2\)/i)).toBeTruthy();
    });
  });

  it("dismisses proposal card without committing entries when clicking Dismiss", async () => {
    const user = userEvent.setup();
    render(<App />);

    await screen.findByText(/Check SCCM PowerShell/i);
    const composer = await screen.findByRole("combobox", { name: "Message composer" });
    await user.type(composer, "/learn{Enter}{Enter}");

    const card = await screen.findByTestId("learning-proposal-card");
    await user.click(within(card).getByRole("button", { name: "Dismiss" }));

    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("dismiss_learning_proposal", {
        messageId: expect.stringMatching(/^msg_learn_/),
      });
      expect(screen.getByTestId("learning-proposal-card")).toHaveAttribute("data-status", "dismissed");
      expect(within(screen.getByTestId("learning-proposal-card")).getByText("Dismissed")).toBeTruthy();
      expect(knowledge).toHaveLength(0);
    });
  });

  it("renders interactive /learn proposal card inside Queue Alert Triage Thread (Dual-Chat Parity)", async () => {
    const user = userEvent.setup();
    render(<App />);

    await screen.findByTestId("app-sidebar-hunt-tree");
    await user.click(screen.getByTestId("nav-tab-queue-chat"));
    await user.click(await screen.findByText("Encoded PowerShell Staging"));
    const dialog = await screen.findByRole("region", { name: "Alert Details" });
    await user.click(within(dialog).getByRole("tab", { name: "AI Chat" }));

    const queueComposer = within(dialog).getByPlaceholderText(/Ask about focused queue finding/i);
    await user.type(queueComposer, "/learn{Enter}{Enter}");

    const card = await within(dialog).findByTestId("learning-proposal-card");
    expect(within(card).getByText("This is what I want to learn")).toBeTruthy();
    expect(within(card).getByText("Queue ES-NOTABLE-4821")).toBeTruthy();
    expect(within(card).getAllByText("tenant:acme-corp").length).toBeGreaterThan(0);

    await user.click(within(card).getByRole("button", { name: /Approve & Submit to Knowledge/i }));
    await waitFor(() => {
      expect(within(dialog).getByTestId("learning-proposal-card")).toHaveAttribute("data-status", "approved");
    });
  });
});
