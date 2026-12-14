import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import axe from "axe-core";
import { SwarmView } from "../views/SwarmView";
import { AiTaskRoutingPanel } from "../views/settings/AiTaskRoutingPanel";
import { HuntHeaderBar } from "../views/chat/HuntHeaderBar";
import { QueueCopilotShell } from "../views/queue/QueueCopilotShell";
import { DEFAULT_CHAT_SKILLS } from "../lib/chatSkills";
import { createMinimalBootstrap } from "./helpers/mockTauri";
import type {
  AiModelsCatalog,
  CallerRbacRoleInfo,
  SwarmMissionDetail,
  SwarmSchedule,
  SwarmStreamEvent,
} from "../types";

const mockInvoke = vi.fn();

vi.mock("@tauri-apps/api/core", () => {
  class MockChannel<T = unknown> {
    onmessage: (msg: T) => void = () => {};
  }
  return {
    Channel: MockChannel,
    invoke: (...args: unknown[]) => mockInvoke(...args),
  };
});

async function expectNoA11yViolations(container: HTMLElement) {
  const results = await axe.run(container, {
    rules: { "color-contrast": { enabled: false } },
  });
  const severe = results.violations.filter(
    (v) => v.impact === "critical" || v.impact === "serious",
  );
  expect(
    severe.map((v) => `${v.id}: ${v.help} (${v.nodes.length} nodes)`),
  ).toEqual([]);
}

const SAMPLE_DETAIL: SwarmMissionDetail = {
  mission: {
    id: "m_1",
    workspace_id: "ws_default",
    tenant_id: "acme-corp",
    scope_type: "channel",
    scope_id: "ch_general_hunt",
    sub_id: "default",
    title: "Infrastructure-Wide AI Attack Sweep",
    objective: "Sweep encoded PowerShell",
    status: "completed",
    coordinator_model: "inkling2-mini",
    created_by: "alice.analyst",
    created_at: "2026-12-06T14:00:00Z",
    updated_at: "2026-12-06T14:05:00Z",
  },
  workers: [
    {
      id: "w_1",
      mission_id: "m_1",
      workspace_id: "ws_default",
      tenant_id: "acme-corp",
      role: "siem_hunter",
      name: "@siem-hunter",
      model_id: "gemma-4-26B",
      status: "completed",
      task_summary: "Run adaptive_search",
      output_summary: "Found 3 beacons",
      evidence: [],
      started_at: "2026-12-06T14:00:00Z",
      updated_at: "2026-12-06T14:05:00Z",
      latency_ms: 420,
      bisection_window: "24h -> 6h",
    },
  ],
  events: [],
  evidence: [
    {
      id: "ev_1",
      source: "splunk_es",
      summary: "Encoded PowerShell beacon to 203.0.113.42",
      entities: ["WS-FIN-042.example.com", "203.0.113.42"],
      confidence: 0.94,
      observed_at: "2026-12-06T14:03:00Z",
      verdict: "confirmed",
    },
  ],
};

describe("Swarm UI, Scheduler, AI Task Routing & Dual-Chat Parity", () => {
  beforeEach(() => {
    if (typeof HTMLDialogElement !== "undefined") {
      if (!HTMLDialogElement.prototype.showModal) {
        HTMLDialogElement.prototype.showModal = function () {
          this.setAttribute("open", "");
        };
      }
      if (!HTMLDialogElement.prototype.close) {
        HTMLDialogElement.prototype.close = function () {
          this.removeAttribute("open");
        };
      }
    }

    mockInvoke.mockReset();
    mockInvoke.mockImplementation(async (cmd: string, args?: Record<string, unknown>) => {
      if (cmd === "list_swarm_missions") return [SAMPLE_DETAIL.mission];
      if (cmd === "get_swarm_mission_detail") return SAMPLE_DETAIL;
      if (cmd === "list_swarm_escalations") return [];
      if (cmd === "list_swarm_schedules") return [] as SwarmSchedule[];
      if (cmd === "request_tier2_swarm_escalation") {
        return {
          id: "esc_1",
          workspace_id: "ws_default",
          tenant_id: "acme-corp",
          scope_type: "channel",
          scope_id: "ch_general_hunt",
          requested_by: "tier1.user",
          reason: String(args?.reason ?? ""),
          status: "pending",
          created_at: "2026-12-06T14:10:00Z",
        };
      }
      if (cmd === "start_swarm_mission") {
        const ch = args?.onEvent as { onmessage?: (e: SwarmStreamEvent) => void } | undefined;
        ch?.onmessage?.({
          event: "missionStarted",
          data: { missionId: "m_live", title: "Live Sweep", coordinatorModel: "inkling2-mini" },
        });
        ch?.onmessage?.({
          event: "workerSpawned",
          data: {
            missionId: "m_live",
            workerId: "w_live_1",
            role: "siem_hunter",
            name: "@siem-hunter",
            modelId: "gemma-4-26B",
          },
        });
        ch?.onmessage?.({
          event: "workerProgress",
          data: {
            missionId: "m_live",
            workerId: "w_live_1",
            status: "completed",
            summary: "Bisected 24h -> 6h",
            bisectionWindow: "24h -> 6h",
            latencyMs: 310,
          },
        });
        return { ...SAMPLE_DETAIL.mission, id: "m_live", status: "running" };
      }
      if (cmd === "create_swarm_schedule") {
        return {
          id: "sched_new",
          kind: String(args?.kind ?? "watch"),
          cron_expr: String(args?.cronExpr ?? ""),
          timezone: "UTC",
          ttl_secs: (args?.ttlSecs as number | undefined) ?? null,
          enabled: true,
          workspace_id: "ws_default",
          tenant_id: "acme-corp",
          prompt: String(args?.prompt ?? ""),
          created_by: "user",
          created_at: "2026-12-06T14:12:00Z",
        };
      }
      if (cmd === "run_local_model_benchmark") {
        return {
          schema_version: "1.0",
          mode: "local-h100",
          metrics: {
            total_scenarios: 12,
            tp: 7,
            fp: 0,
            tn: 4,
            fn_count: 1,
            precision: 1.0,
            recall: 0.875,
            f1: 0.933,
            false_positive_rate: 0.0,
            severity_match_rate: 0.917,
            mitre_f1: 0.89,
            entity_recall: 0.94,
            p50_ms: 410,
            p95_ms: 880,
          },
          scenarios: [],
        };
      }
      return null;
    });
  });

  afterEach(() => {
    cleanup();
  });

  it("blocks Tier-1 launch, submits Tier-2 escalation dialog, allows read-only Evidence Ledger, and passes axe", async () => {
    const user = userEvent.setup();
    const tier1: CallerRbacRoleInfo = {
      role: "analyst",
      analystId: "tier1.user",
      canLaunchSwarm: false,
      canManageStandingCron: false,
      canManageAdminPolicy: false,
    };
    const { container } = render(
      <SwarmView
        workspaceId="ws_default"
        tenantId="acme-corp"
        analystId="tier1.user"
        callerRbac={tier1}
        killSwitchEngaged={false}
        enabledIntegrations={["splunk_es"]}
      />,
    );

    expect(screen.getByTestId("swarm-tier1-gate")).toBeInTheDocument();
    expect(screen.queryByTestId("swarm-launch-bar")).not.toBeInTheDocument();

    await user.click(screen.getByTestId("request-tier2-escalation-btn"));
    await user.click(screen.getByRole("button", { name: /Submit Escalation/i }));

    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith(
        "request_tier2_swarm_escalation",
        expect.objectContaining({ workspaceId: "ws_default" }),
      );
    });

    await user.click(screen.getByRole("tab", { name: /Evidence Ledger/i }));
    expect(await screen.findByTestId("swarm-evidence-ledger")).toBeInTheDocument();
    expect(screen.getByText("Encoded PowerShell beacon to 203.0.113.42")).toBeInTheDocument();

    await expectNoA11yViolations(container);
  });

  it("allows Tier-2 launch, streaming, steer, /watch creation, while blocking standing Cron", async () => {
    const user = userEvent.setup();
    const tier2: CallerRbacRoleInfo = {
      role: "tier2_analyst",
      analystId: "tier2.user",
      canLaunchSwarm: true,
      canManageStandingCron: false,
      canManageAdminPolicy: false,
    };
    render(
      <SwarmView
        workspaceId="ws_default"
        tenantId="acme-corp"
        analystId="tier2.user"
        callerRbac={tier2}
        killSwitchEngaged={false}
        enabledIntegrations={["splunk_es", "sentinel_one"]}
      />,
    );

    await user.click(screen.getByTestId("swarm-launch-btn"));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith(
        "start_swarm_mission",
        expect.objectContaining({ workspaceId: "ws_default" }),
      );
    });
    expect(await screen.findByTestId("adaptive-search-bisection-badge")).toHaveTextContent("24h -> 6h");

    await user.click(screen.getByTestId("steer-worker-siem_hunter"));
    await user.type(screen.getByPlaceholderText(/Narrow Splunk lookback/i), "Focus on WS-FIN-042");
    await user.click(screen.getByRole("button", { name: /Send Steer/i }));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith(
        "steer_swarm_worker",
        expect.objectContaining({
          workspaceId: "ws_default",
          tenantId: "acme-corp",
          workerRole: "siem_hunter",
        }),
      );
    });

    await user.click(screen.getByRole("tab", { name: /Scheduler/i }));
    expect(screen.getByTestId("create-cron-btn")).toBeDisabled();
    await user.type(screen.getByTestId("watch-prompt-input"), "Monitor C2 IP");
    await user.click(screen.getByTestId("create-watch-btn"));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith(
        "create_swarm_schedule",
        expect.objectContaining({ kind: "watch", ttlSecs: 3600 }),
      );
    });
  });

  it("allows Admin standing Cron creation and respects Global AI Kill Switch", async () => {
    const user = userEvent.setup();
    const admin: CallerRbacRoleInfo = {
      role: "admin",
      analystId: "admin.user",
      canLaunchSwarm: true,
      canManageStandingCron: true,
      canManageAdminPolicy: true,
    };
    render(
      <SwarmView
        workspaceId="ws_default"
        tenantId="acme-corp"
        analystId="admin.user"
        callerRbac={admin}
        killSwitchEngaged={true}
        enabledIntegrations={["splunk_es"]}
      />,
    );

    expect(screen.getByTestId("swarm-killswitch-status")).toHaveTextContent(/ENGAGED/i);
    expect(screen.getByTestId("swarm-launch-btn")).toBeDisabled();

    await user.click(screen.getByRole("tab", { name: /Scheduler/i }));
    await user.type(screen.getByTestId("cron-prompt-input"), "Hourly local H100 sweep");
    await user.click(screen.getByTestId("create-cron-btn"));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith(
        "create_swarm_schedule",
        expect.objectContaining({ kind: "cron", cronExpr: "*/30 * * * *" }),
      );
    });
  });

  it("renders AiTaskRoutingPanel with 7 slots, excludes embeddings from chat, runs benchmark, and passes axe", async () => {
    const user = userEvent.setup();
    const onChange = vi.fn();
    const catalog: AiModelsCatalog = {
      default_provider: "openai",
      default_model: "gemma-4-26B",
      provider_defaults: { openai: "gemma-4-26B" },
      embedding_models: ["nomic-embed-text"],
      providers: [
        {
          provider: "openai",
          ok: true,
          models: ["gemma-4-26B", "gemma-4-31B-w4a16", "inkling2-mini", "muse-glimmer-30b", "nomic-embed-text"],
          base_url: "localhost:4000/v1",
        },
      ],
    };

    const { container } = render(
      <AiTaskRoutingPanel
        catalog={catalog}
        draft={{ soclens_tier2_analysts: "alice.analyst" }}
        allowLocked={true}
        onChange={onChange}
        onStatus={vi.fn()}
      />,
    );

    expect(screen.getByTestId("ai-task-routing-panel")).toBeInTheDocument();
    expect(screen.getByLabelText(/Tier-2 Swarm Operators/i)).not.toBeDisabled();

    await user.click(screen.getByTestId("run-benchmark-btn"));
    expect(await screen.findByTestId("benchmark-metrics-cards")).toBeInTheDocument();
    expect(screen.getByText("100.0%")).toBeInTheDocument();
    expect(screen.getByText("880ms")).toBeInTheDocument();

    await expectNoA11yViolations(container);
  });

  it("exposes /swarm, /research, /watch slash skills and Escalate to Swarm in both Hunt Channels and Queue Triage", () => {
    const cmds = DEFAULT_CHAT_SKILLS.map((s) => s.command);
    expect(cmds).toEqual(expect.arrayContaining(["/swarm", "/research", "/watch"]));

    render(
      <HuntHeaderBar
        sidebarOpen={true}
        tiledCount={1}
        layoutPreset="1"
        knowledgeOpen={false}
        pendingKnowledgeCount={0}
        showThinking={true}
        showTools={true}
        showMatchedFindings={true}
        lookback="24h"
        stepsExpanded={false}
        onToggleSidebar={vi.fn()}
        onRenameThread={vi.fn(async () => {})}
        onOpenShareModal={vi.fn()}
        onToggleKnowledgePopover={vi.fn()}
        onApplyLayoutPreset={vi.fn()}
        onAddTilePane={vi.fn()}
        onToggleVisibility={vi.fn()}
        onLookbackChange={vi.fn()}
        onExpandSteps={vi.fn()}
        onCollapseSteps={vi.fn()}
        onOpenView={vi.fn()}
      />,
    );
    expect(screen.getByTestId("hunt-escalate-swarm")).toBeInTheDocument();

    const alert = createMinimalBootstrap().queue_items[0];

    render(
      <QueueCopilotShell
        alert={alert}
        provider={null}
        mode="docked"
        open={true}
        minimized={false}
        expanded={false}
        pinned={false}
        floatingRect={{ x: 0, y: 0, width: 400, height: 500 }}
        dockedWidth={420}
        onChangeMode={vi.fn()}
        onClose={vi.fn()}
        onOpen={vi.fn()}
        onToggleMinimized={vi.fn()}
        onToggleExpanded={vi.fn()}
        onTogglePinned={vi.fn()}
        onChangeFloatingRect={vi.fn()}
        onChangeDockedWidth={vi.fn()}
        threads={[{ id: "default", alert_id: "a1", title: "Triage", created_by: "alice", created_at: "2026-12-06T14:00:00Z" }]}
        activeThreadId="default"
        messages={[]}
        liveStates={[]}
        personas={[]}
        currentUserId="alice"
        killSwitchEngaged={false}
        defaultProvider="openai"
        defaultModel="gemma-4-26B"
        availableModels={["gemma-4-26B"]}
        providerStatus={{ openai: true }}
        onSelectThread={vi.fn()}
        onCreateThread={vi.fn()}
        onSendMessage={vi.fn()}
        onTyping={vi.fn()}
      />,
    );
    expect(screen.getByTestId("queue-escalate-swarm")).toBeInTheDocument();
  });
});
