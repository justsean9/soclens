import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, cleanup, render, renderHook, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import axe from "axe-core";
import { useState } from "react";
import { SwarmView } from "../views/SwarmView";
import { AiTaskRoutingPanel } from "../views/settings/AiTaskRoutingPanel";
import { HuntHeaderBar } from "../views/chat/HuntHeaderBar";
import { QueueCopilotShell } from "../views/queue/QueueCopilotShell";
import { useAppChatHandlers } from "../app/useAppChatHandlers";
import { createDevPreviewSwarmState } from "../ipc/devPreviewSwarm";
import { DEFAULT_CHAT_SKILLS } from "../lib/chatSkills";
import { createMinimalBootstrap } from "./helpers/mockTauri";
import type {
  AiModelsCatalog,
  CallerRbacRoleInfo,
  SwarmDraftPlan,
  SwarmKickoffContext,
  SwarmMissionDetail,
  SwarmSchedule,
  SwarmStreamEvent,
  ViewId,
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

const MULTI_PROVIDER_CATALOG: AiModelsCatalog = {
  default_provider: "openai",
  default_model: "gpt-4o",
  provider_defaults: {
    openai: "gpt-4o",
    anthropic: "claude-sonnet-4",
    gemini: "gemini-2.5-pro",
    ollama: "llama3.3:70b",
  },
  embedding_models: ["nomic-embed-text"],
  providers: [
    { provider: "openai", ok: true, models: ["gpt-4o", "o3-mini"], base_url: "api.openai.com/v1" },
    { provider: "anthropic", ok: true, models: ["claude-sonnet-4"], base_url: "api.anthropic.com" },
    { provider: "gemini", ok: true, models: ["gemini-2.5-pro"], base_url: "generativelanguage.googleapis.com" },
    { provider: "ollama", ok: true, models: ["llama3.3:70b", "nomic-embed-text"], base_url: "localhost:11434" },
  ],
};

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
    coordinator_model: "gpt-4o",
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
      provider: "openai",
      model_id: "gpt-4o",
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
      if (cmd === "list_ai_models") return MULTI_PROVIDER_CATALOG;
      if (cmd === "list_swarm_missions") return [SAMPLE_DETAIL.mission];
      if (cmd === "get_swarm_mission_detail") return SAMPLE_DETAIL;
      if (cmd === "list_swarm_escalations") return [];
      if (cmd === "list_swarm_schedules") return [] as SwarmSchedule[];
      if (cmd === "plan_swarm_mission") {
        const msgs = (args?.messages as Array<{ role: string; content: string }>) ?? [];
        const last = msgs[msgs.length - 1]?.content ?? "Investigate";
        const cur = args?.currentDraft as SwarmDraftPlan | undefined;
        const nextDraft: SwarmDraftPlan = {
          ...(cur ?? {
            objective: last,
            coordinator_provider: "openai",
            coordinator_model: "gpt-4o",
            enabled_integrations: ["splunk_es", "sentinel_one"],
            workers: [
              {
                role: "siem_hunter",
                name: "@siem-hunter",
                provider: "openai",
                model_id: "gpt-4o",
                enabled: true,
                task_summary: "Run adaptive_search",
              },
              {
                role: "edr_forensics",
                name: "@edr-forensics",
                provider: "anthropic",
                model_id: "claude-sonnet-4",
                enabled: true,
                task_summary: "Inspect EDR lineage",
              },
            ],
            ready_to_launch: true,
          }),
          objective: `Refined: ${last}`,
        };
        return {
          reply: `Plan updated for "${nextDraft.objective}".`,
          draft: nextDraft,
          should_launch: false,
        };
      }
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
          data: { missionId: "m_live", title: "Live Sweep", coordinatorModel: "gpt-4o" },
        });
        ch?.onmessage?.({
          event: "workerSpawned",
          data: {
            missionId: "m_live",
            workerId: "w_live_1",
            role: "siem_hunter",
            name: "@siem-hunter",
            modelId: "claude-sonnet-4",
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
          mode: "multi-provider",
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

    expect(container.textContent).not.toMatch(/H100/);
    expect(screen.getByTestId("swarm-tier1-gate")).toBeInTheDocument();
    expect(screen.queryByTestId("swarm-coordinator-chat")).not.toBeInTheDocument();

    await user.click(screen.getByTestId("request-tier2-escalation-btn"));
    await user.click(screen.getByRole("button", { name: /Submit Escalation/i }));

    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith(
        "request_tier2_swarm_escalation",
        expect.objectContaining({ workspaceId: "ws_default" }),
      );
    });

    await user.click(screen.getByRole("tab", { name: /Evidence & Blast-Radius/i }));
    expect(await screen.findByTestId("swarm-evidence-ledger")).toBeInTheDocument();
    expect(screen.getByText("Encoded PowerShell beacon to 203.0.113.42")).toBeInTheDocument();

    await expectNoA11yViolations(container);
  });

  it("allows free-form Coordinator chat, per-worker multi-provider model picker, Approve & Launch, steer, and /watch", async () => {
    const user = userEvent.setup();
    const tier2: CallerRbacRoleInfo = {
      role: "tier2_analyst",
      analystId: "tier2.user",
      canLaunchSwarm: true,
      canManageStandingCron: false,
      canManageAdminPolicy: false,
    };
    const { container } = render(
      <SwarmView
        workspaceId="ws_default"
        tenantId="acme-corp"
        analystId="tier2.user"
        callerRbac={tier2}
        killSwitchEngaged={false}
        enabledIntegrations={["splunk_es", "sentinel_one"]}
      />,
    );

    expect(container.textContent).not.toMatch(/H100/);
    expect(await screen.findByTestId("swarm-draft-plan-card")).toBeInTheDocument();

    // Free-form Coordinator chat updates Draft Plan
    await user.type(screen.getByTestId("swarm-coordinator-input"), "Hunt Cobalt Strike on WS-FIN-042");
    await user.click(screen.getByTestId("swarm-coordinator-send"));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith(
        "plan_swarm_mission",
        expect.objectContaining({ workspaceId: "ws_default", scopeType: "channel" }),
      );
    });
    expect(screen.getByTestId("swarm-draft-objective")).toHaveTextContent(
      "Refined: Hunt Cobalt Strike on WS-FIN-042",
    );

    // Per-worker multi-provider model picker excludes embedding models and allows mixing providers
    const siemSelect = screen.getByTestId("worker-model-select-siem_hunter") as HTMLSelectElement;
    const optionTexts = Array.from(siemSelect.options).map((o) => o.textContent);
    expect(optionTexts.join(" ")).not.toContain("nomic-embed-text");
    expect(optionTexts).toEqual(
      expect.arrayContaining(["anthropic / claude-sonnet-4", "gemini / gemini-2.5-pro", "ollama / llama3.3:70b"]),
    );
    await user.selectOptions(siemSelect, "anthropic::claude-sonnet-4");

    await user.click(screen.getByTestId("swarm-launch-btn"));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith(
        "start_swarm_mission",
        expect.objectContaining({
          workspaceId: "ws_default",
          workerOverrides: expect.arrayContaining([
            expect.objectContaining({ role: "siem_hunter", provider: "anthropic", model_id: "claude-sonnet-4" }),
          ]),
        }),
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
    const { container } = render(
      <SwarmView
        workspaceId="ws_default"
        tenantId="acme-corp"
        analystId="admin.user"
        callerRbac={admin}
        killSwitchEngaged={true}
        enabledIntegrations={["splunk_es"]}
      />,
    );

    expect(container.textContent).not.toMatch(/H100/);
    expect(screen.getByTestId("swarm-killswitch-status")).toHaveTextContent(/ENGAGED/i);
    expect(screen.getByTestId("swarm-launch-btn")).toBeDisabled();

    await user.click(screen.getByRole("tab", { name: /Scheduler/i }));
    expect(screen.getByText(/user-delegated M365 Copilot is excluded/i)).toBeInTheDocument();
    await user.type(screen.getByTestId("cron-prompt-input"), "Hourly multi-provider sweep");
    await user.click(screen.getByTestId("create-cron-btn"));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith(
        "create_swarm_schedule",
        expect.objectContaining({ kind: "cron", cronExpr: "*/30 * * * *" }),
      );
    });
  });

  it("renders AiTaskRoutingPanel with provider-agnostic title, Active Default Model, excludes embeddings, and passes axe", async () => {
    const user = userEvent.setup();
    const onChange = vi.fn();

    const { container } = render(
      <AiTaskRoutingPanel
        catalog={MULTI_PROVIDER_CATALOG}
        draft={{ soclens_tier2_analysts: "alice.analyst" }}
        allowLocked={true}
        onChange={onChange}
        onStatus={vi.fn()}
      />,
    );

    expect(container.textContent).not.toMatch(/H100/);
    expect(screen.getByText("AI Task & Swarm Role Routing")).toBeInTheDocument();
    expect(screen.getByLabelText("Bypass HTTP proxy for local/private AI endpoints")).toBeInTheDocument();
    expect(screen.getAllByText("Active Default Model").length).toBeGreaterThanOrEqual(1);
    expect(screen.getByLabelText(/Tier-2 Swarm Operators/i)).not.toBeDisabled();

    await user.click(screen.getByTestId("run-benchmark-btn"));
    expect(await screen.findByTestId("benchmark-metrics-cards")).toBeInTheDocument();
    expect(screen.getByText("100.0%")).toBeInTheDocument();
    expect(screen.getByText("880ms")).toBeInTheDocument();

    await expectNoA11yViolations(container);
  });

  it("intercepts /swarm in both Hunt Chat and Queue Triage, and exposes Escalate to Swarm with context", async () => {
    const cmds = DEFAULT_CHAT_SKILLS.map((s) => s.command);
    expect(cmds).toEqual(expect.arrayContaining(["/swarm", "/research", "/watch"]));

    const bootstrap = createMinimalBootstrap();
    const alert = bootstrap.queue_items[0];
    const { result } = renderHook(() => {
      const [activeView, setActiveView] = useState<ViewId>("free-chat");
      const [kickoff, setKickoff] = useState<SwarmKickoffContext | null>(null);
      const handlers = useAppChatHandlers({
        bootstrap,
        activeChannelId: bootstrap.channels[0].id,
        selectedAlert: alert,
        activeQueueThreadId: "default",
        focusedQueueContext: null,
        activeChannelRef: { current: bootstrap.channels[0].id },
        selectedAlertIdRef: { current: alert.id },
        pendingQueueThreadIdRef: { current: null },
        userNavigatedRef: { current: false },
        isAdminRef: { current: true },
        setBootstrap: vi.fn(),
        setActiveView,
        setSettingsSection: vi.fn(),
        setSettingsIntegrationId: vi.fn(),
        setToolsTab: vi.fn(),
        setOsintIndicator: vi.fn(),
        setNavRevision: vi.fn(),
        setVerticalNavOpen: vi.fn(),
        setActiveChannelId: vi.fn(),
        setSelectedAlert: vi.fn(),
        setActiveQueueThreadId: vi.fn(),
        setStatusBanner: vi.fn(),
        setChatErrors: vi.fn(),
        setSyncRevision: vi.fn(),
        setSwarmKickoffContext: setKickoff,
        applyBootstrap: vi.fn(),
        loadBootstrap: vi.fn(async () => {}),
        refreshFreeChat: vi.fn(async () => {}),
        refreshQueueChat: vi.fn(async () => {}),
        refreshActiveRuns: vi.fn(async () => {}),
        getHandleNewThread: () => async () => null,
      });
      return { activeView, kickoff, handlers };
    });

    await act(async () => {
      await result.current.handlers.handleSendFreeChat("/swarm Hunt PowerShell beacons");
    });
    expect(result.current.activeView).toBe("swarm");
    expect(result.current.kickoff).toEqual(
      expect.objectContaining({
        scopeType: "channel",
        scopeId: bootstrap.channels[0].id,
        initialMessage: "Hunt PowerShell beacons",
      }),
    );

    await act(async () => {
      await result.current.handlers.handleSendQueueChat("/swarm");
    });
    expect(result.current.activeView).toBe("swarm");
    expect(result.current.kickoff).toEqual(
      expect.objectContaining({
        scopeType: "queue",
        scopeId: alert.id,
        scopeLabel: alert.title,
      }),
    );

    // Scoped message paths used by FreeChatView (Hunt Chat) & QueueCloseoutView (Queue Triage)
    await act(async () => {
      result.current.handlers.handleNavigate({ view: "free-chat" });
    });
    await act(async () => {
      await result.current.handlers.handleSendScopedMessage(
        "channel",
        bootstrap.channels[0].id,
        "default",
        "/swarm check PowerShell beacons",
      );
    });
    expect(result.current.activeView).toBe("swarm");
    expect(result.current.kickoff).toEqual(
      expect.objectContaining({
        scopeType: "channel",
        scopeId: bootstrap.channels[0].id,
        initialMessage: "check PowerShell beacons",
      }),
    );

    await act(async () => {
      await result.current.handlers.handleSendScopedMessage(
        "queue",
        alert.id,
        "default",
        "/swarm triage lateral movement",
      );
    });
    expect(result.current.activeView).toBe("swarm");
    expect(result.current.kickoff).toEqual(
      expect.objectContaining({
        scopeType: "queue",
        scopeId: alert.id,
        initialMessage: "triage lateral movement",
      }),
    );
    expect(mockInvoke).not.toHaveBeenCalledWith("send_chat_message", expect.anything());

    const onEscalateHunt = vi.fn();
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
        onEscalateToSwarm={onEscalateHunt}
      />,
    );
    expect(screen.getByTestId("hunt-escalate-swarm")).toBeInTheDocument();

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
        defaultModel="gpt-4o"
        availableModels={["gpt-4o"]}
        providerStatus={{ openai: true }}
        onSelectThread={vi.fn()}
        onCreateThread={vi.fn()}
        onSendMessage={vi.fn()}
        onTyping={vi.fn()}
      />,
    );
    expect(screen.getByTestId("queue-escalate-swarm")).toBeInTheDocument();
  });

  it("propagates workerOverrides provider/model_id and enabled filter in devPreviewSwarm start_swarm_mission", async () => {
    const swarm = createDevPreviewSwarmState({
      getAnalystId: () => "admin.user",
      isKillSwitchEngaged: () => false,
    });
    const events: SwarmStreamEvent[] = [];
    const mission = swarm.startWithChannel(
      {
        workspaceId: "ws_default",
        tenantId: "acme-corp",
        scopeType: "channel",
        scopeId: "ch_general_hunt",
        objective: "Check PowerShell beacons",
        workerOverrides: [
          {
            role: "siem_hunter",
            name: "@siem-hunter",
            provider: "ollama",
            model_id: "llama3.3:70b",
            enabled: true,
            task_summary: "Run local SPL hunt",
          },
          {
            role: "edr_forensics",
            name: "@edr-forensics",
            provider: "anthropic",
            model_id: "claude-sonnet-4",
            enabled: false,
            task_summary: "Disabled",
          },
        ],
      },
      (evt) => events.push(evt),
    );

    await waitFor(
      () => {
        expect(events.some((e) => e.event === "missionCompleted")).toBe(true);
      },
      { timeout: 1500 },
    );

    const spawnedSiem = events.find(
      (e) => e.event === "workerSpawned" && e.data.role === "siem_hunter",
    );
    expect(spawnedSiem).toEqual(
      expect.objectContaining({
        event: "workerSpawned",
        data: expect.objectContaining({
          provider: "ollama",
          modelId: "llama3.3:70b",
        }),
      }),
    );

    const progressSiem = events.find(
      (e) =>
        e.event === "workerProgress" &&
        e.data.workerId === `${mission.id}_w2`,
    );
    expect(progressSiem).toEqual(
      expect.objectContaining({
        event: "workerProgress",
        data: expect.objectContaining({
          provider: "ollama",
          modelId: "llama3.3:70b",
        }),
      }),
    );

    const detail = swarm.handlers.get_swarm_mission_detail({
      workspaceId: "ws_default",
      tenantId: "acme-corp",
      missionId: mission.id,
    });
    expect(detail.workers.some((w) => w.role === "edr_forensics")).toBe(false);
    const siemWorker = detail.workers.find((w) => w.role === "siem_hunter");
    expect(siemWorker).toEqual(
      expect.objectContaining({
        provider: "ollama",
        model_id: "llama3.3:70b",
      }),
    );
  });
});
