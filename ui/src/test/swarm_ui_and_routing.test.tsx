import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, cleanup, fireEvent, render, renderHook, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import axe from "axe-core";
import { useState } from "react";
import { SwarmView } from "../views/SwarmView";
import { SwarmEvidenceLedger } from "../components/swarm/SwarmEvidenceLedger";
import { AiTaskRoutingPanel } from "../views/settings/AiTaskRoutingPanel";
import { HuntHeaderBar } from "../views/chat/HuntHeaderBar";
import { QueueCopilotShell } from "../views/queue/QueueCopilotShell";
import { parseSwarmSlashPrompt, useAppSwarmState } from "../hooks/useAppSwarmState";
import { useSwarmAppHandoffs } from "../components/swarm/useSwarmAppHandoffs";
import { clearSwarmCursors } from "../components/swarm/useSwarmLiveSync";
import { createDevPreviewSwarmState } from "../ipc/devPreviewSwarm";
import { getEphemeralUiState } from "../lib/workspaceUiState";
import { DEFAULT_CHAT_SKILLS, parseCompactSlashPrompt } from "../lib/chatSkills";
import { createMinimalBootstrap } from "./helpers/mockTauri";
import type {
  AccessibleSwarmModelsReport,
  AiModelsCatalog,
  CallerRbacRoleInfo,
  SwarmDraftPlan,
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
    { provider: "openai", configured: true, ok: true, models: ["gpt-4o", "o3-mini"], base_url: "api.openai.com/v1" },
    { provider: "anthropic", configured: true, ok: true, models: ["claude-sonnet-4"], base_url: "api.anthropic.com" },
    { provider: "gemini", configured: true, ok: true, models: ["gemini-2.5-pro"], base_url: "generativelanguage.googleapis.com" },
    { provider: "ollama", configured: true, ok: true, models: ["llama3.3:70b", "nomic-embed-text"], base_url: "localhost:11434" },
  ],
};

const ACCESSIBLE_MULTI_PROVIDER_REPORT: AccessibleSwarmModelsReport = {
  models: [
    { provider: "openai", model_id: "gpt-4o", label: "openai / gpt-4o", source: "live_probe", supports_tools: true },
    { provider: "openai", model_id: "o3-mini", label: "openai / o3-mini", source: "live_probe", supports_tools: true },
    { provider: "anthropic", model_id: "claude-sonnet-4", label: "anthropic / claude-sonnet-4", source: "live_probe", supports_tools: false },
    { provider: "gemini", model_id: "gemini-2.5-pro", label: "gemini / gemini-2.5-pro", source: "live_probe", supports_tools: true },
    { provider: "ollama", model_id: "llama3.3:70b", label: "ollama / llama3.3:70b", source: "live_probe", supports_tools: false },
  ],
  configured_providers: ["openai", "anthropic", "gemini", "ollama"],
  probed: true,
  default_provider: "openai",
  default_model: "gpt-4o",
  warnings: [],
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
  events: [
    {
      id: "ev_b1",
      mission_id: "m_1",
      workspace_id: "ws_default",
      tenant_id: "acme-corp",
      author: "@coordinator",
      role: "coordinator",
      event_kind: "brief",
      content: "Dispatched investigation for **Sweep encoded PowerShell** across @siem-hunter.",
      evidence: [],
      created_at: "2026-12-06T14:00:00Z",
    },
    {
      id: "ev_b2",
      mission_id: "m_1",
      workspace_id: "ws_default",
      tenant_id: "acme-corp",
      author: "@siem-hunter",
      role: "siem_hunter",
      event_kind: "finding",
      content: "Found 3 beacons to `203.0.113.42` on `WS-FIN-042.example.com`.",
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
      created_at: "2026-12-06T14:03:00Z",
    },
  ],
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

    let launchSeq = 0;
    const dynamicMissions: Array<typeof SAMPLE_DETAIL.mission> = [SAMPLE_DETAIL.mission];
    const dynamicDetails = new Map<string, SwarmMissionDetail>([["m_1", SAMPLE_DETAIL]]);
    mockInvoke.mockReset();
    mockInvoke.mockImplementation(async (cmd: string, args?: Record<string, unknown>) => {
      if (cmd === "list_ai_models") return MULTI_PROVIDER_CATALOG;
      if (cmd === "list_swarm_accessible_models") return ACCESSIBLE_MULTI_PROVIDER_REPORT;
      if (cmd === "list_swarm_missions") return [...dynamicMissions];
      if (cmd === "get_swarm_mission_detail") {
        const mid = String(args?.missionId ?? "m_1");
        return dynamicDetails.get(mid) ?? SAMPLE_DETAIL;
      }
      if (cmd === "list_swarm_escalations") return [];
      if (cmd === "list_swarm_schedules") return [] as SwarmSchedule[];
      if (cmd === "plan_swarm_mission") {
        const msgs = (args?.messages as Array<{ role: string; content: string }>) ?? [];
        const last = msgs[msgs.length - 1]?.content ?? "Investigate";
        const cur = args?.currentDraft as SwarmDraftPlan | undefined;
        const nextDraft: SwarmDraftPlan = {
          ...(cur ?? {
            objective: last,
            summary: "Plan updated",
            assistant_reply: `Plan updated for "Refined: ${last}".`,
            coordinator_provider: "openai",
            coordinator_model: "gpt-4o",
            enabled_integrations: ["splunk_es", "sentinel_one"],
            recommended_workers: [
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
            ready_to_launch: false,
          }),
          objective: `Refined: ${last}`,
          assistant_reply: `Plan updated for "Refined: ${last}".`,
          ready_to_launch: false,
        };
        return nextDraft;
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
        launchSeq += 1;
        const missionId = `m_live_${launchSeq}`;
        const obj = String(args?.objective ?? "Live Sweep");
        const launchedMission = { ...SAMPLE_DETAIL.mission, id: missionId, title: obj, objective: obj, status: "completed" };
        const briefEvt = {
          id: `brd_brief_${launchSeq}`,
          mission_id: missionId,
          workspace_id: "ws_default",
          tenant_id: "acme-corp",
          author: "@coordinator",
          role: "coordinator" as const,
          event_kind: "brief",
          content: `Dispatched investigation for **${obj}**.`,
          evidence: [],
          created_at: "2026-12-06T14:00:00Z",
        };
        const findEvt = {
          id: `brd_find_${launchSeq}`,
          mission_id: missionId,
          workspace_id: "ws_default",
          tenant_id: "acme-corp",
          author: "@siem-hunter",
          role: "siem_hunter" as const,
          event_kind: "finding",
          content: "Bisected **24h -> 6h**; isolated Cobalt Strike beacon.",
          evidence: [],
          created_at: "2026-12-06T14:02:00Z",
        };
        dynamicMissions.unshift(launchedMission);
        dynamicDetails.set(missionId, {
          ...SAMPLE_DETAIL,
          mission: launchedMission,
          events: [briefEvt, findEvt],
        });
        const ch = args?.onEvent as { onmessage?: (e: SwarmStreamEvent) => void } | undefined;
        ch?.onmessage?.({
          event: "missionStarted",
          data: { missionId, title: obj, coordinatorModel: "gpt-4o" },
        });
        ch?.onmessage?.({
          event: "boardPosted",
          data: {
            missionId,
            event: briefEvt,
          },
        });
        ch?.onmessage?.({
          event: "workerSpawned",
          data: {
            missionId,
            workerId: `w_live_${launchSeq}`,
            role: "siem_hunter",
            name: "@siem-hunter",
            modelId: "claude-sonnet-4",
          },
        });
        ch?.onmessage?.({
          event: "workerProgress",
          data: {
            missionId,
            workerId: `w_live_${launchSeq}`,
            status: "completed",
            summary: "Bisected 24h -> 6h",
            bisectionWindow: "24h -> 6h",
            latencyMs: 310,
          },
        });
        ch?.onmessage?.({
          event: "boardPosted",
          data: {
            missionId,
            event: findEvt,
          },
        });
        ch?.onmessage?.({
          event: "missionCompleted",
          data: {
            missionId,
            status: "completed",
            summary: "### Verification Verdict\n\n**203.0.113.42** confirmed benign after counter-hypothesis review.",
          },
        });
        return launchedMission;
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
      return null;
    });
  });

  afterEach(() => {
    cleanup();
    clearSwarmCursors();
    document.getElementById("sidebar-view-slot")?.remove();
    document.getElementById("topbar-view-slot")?.remove();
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

  it("hides draft until user asks, supports Coordinator chat, per-worker multi-provider model picker, Approve & Launch with Markdown verdict, follow-up Q&A, steer, and /watch", async () => {
    const user = userEvent.setup();
    const onStatus = vi.fn();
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
        onStatus={onStatus}
      />,
    );

    expect(container.textContent).not.toMatch(/H100/);
    // No premature draft or Approve & Launch Swarm button before user sends a message
    expect(screen.queryByTestId("swarm-draft-plan-card")).not.toBeInTheDocument();
    expect(screen.queryByTestId("swarm-launch-btn")).not.toBeInTheDocument();

    // First user message creates and displays Draft Plan
    await user.type(screen.getByTestId("swarm-coordinator-input"), "Hunt Cobalt Strike on WS-FIN-042");
    await user.click(screen.getByTestId("swarm-coordinator-send"));
    expect(await screen.findByTestId("swarm-draft-plan-card")).toBeInTheDocument();
    expect(screen.getByTestId("swarm-draft-objective")).toHaveTextContent(
      "Refined: Hunt Cobalt Strike on WS-FIN-042",
    );

    // Second message sends currentDraft with recommended_workers and NO duplicate workers field
    await user.type(screen.getByTestId("swarm-coordinator-input"), "Narrow lookback to 2h");
    await user.click(screen.getByTestId("swarm-coordinator-send"));
    await waitFor(() => {
      expect(mockInvoke.mock.calls.filter((c) => c[0] === "plan_swarm_mission").length).toBeGreaterThanOrEqual(2);
    });
    const planCalls = mockInvoke.mock.calls.filter((c) => c[0] === "plan_swarm_mission");
    const secondPlanCall = planCalls[1];
    const sentDraft = (secondPlanCall?.[1] as { currentDraft?: Record<string, unknown> } | undefined)?.currentDraft;
    expect(sentDraft).toBeDefined();
    expect("workers" in (sentDraft ?? {})).toBe(false);
    expect(Array.isArray(sentDraft?.recommended_workers)).toBe(true);

    // Per-worker multi-provider model picker excludes embedding models and allows mixing accessible providers
    const coordSelect = screen.getByTestId("coordinator-model-select") as HTMLSelectElement;
    await user.selectOptions(coordSelect, "gemini::gemini-2.5-pro");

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
            expect.objectContaining({ role: "coordinator", provider: "gemini", model_id: "gemini-2.5-pro" }),
            expect.objectContaining({ role: "siem_hunter", provider: "anthropic", model_id: "claude-sonnet-4" }),
          ]),
        }),
      );
    });
    expect(await screen.findByTestId("swarm-draft-plan-collapsed")).toBeInTheDocument();
    expect(await screen.findByTestId("swarm-live-board")).toBeInTheDocument();
    expect(await screen.findByTestId("swarm-board-post-1")).toHaveTextContent("@coordinator");
    expect(await screen.findByTestId("swarm-board-post-2")).toHaveTextContent("@siem-hunter");
    expect(await screen.findByTestId("adaptive-search-bisection-badge")).toHaveTextContent("24h -> 6h");

    // Multi-swarm: clicking + New Swarm opens a fresh Swarm workspace without losing m_live_1 in the rail
    expect(screen.getByTestId("swarm-mission-rail")).toBeInTheDocument();
    expect(screen.getByTestId("swarm-mission-item-m_live_1")).toBeInTheDocument();
    await user.click(screen.getByTestId("swarm-new-mission-btn"));
    expect(screen.getByTestId("swarm-rail-new-active")).toBeInTheDocument();
    expect(screen.queryByTestId("swarm-draft-plan-card")).not.toBeInTheDocument();

    // Selecting m_1 in the rail restores its historical Board + chat
    await user.click(screen.getByTestId("swarm-mission-item-m_1"));
    expect(await screen.findByTestId("swarm-board-post-1")).toHaveTextContent("Sweep encoded PowerShell");

    // Launch a second Swarm while keeping both m_live_1 and m_live_2 in the rail
    await user.click(screen.getByTestId("swarm-new-mission-btn"));
    await user.type(screen.getByTestId("swarm-coordinator-input"), "Second concurrent sweep");
    await user.click(screen.getByTestId("swarm-coordinator-send"));
    expect(await screen.findByTestId("swarm-launch-btn")).toBeInTheDocument();
    await user.click(screen.getByTestId("swarm-launch-btn"));
    expect(await screen.findByTestId("swarm-mission-item-m_live_2")).toBeInTheDocument();
    expect(screen.getByTestId("swarm-mission-item-m_live_1")).toBeInTheDocument();

    // Final verdict from missionCompleted renders as safe Markdown inside Coordinator chat, NOT dumped into top bar
    const chatMessages = screen.getByTestId("swarm-coordinator-messages");
    await waitFor(() => {
      expect(chatMessages).toHaveTextContent("Verification Verdict");
    });
    const heading = chatMessages.querySelector("h4");
    expect(heading).toHaveTextContent("Verification Verdict");
    expect(chatMessages.textContent).not.toContain("###");
    for (const call of onStatus.mock.calls) {
      const msg = String(call[0] ?? "");
      expect(msg.length).toBeLessThanOrEqual(140);
      expect(msg).not.toContain("###");
    }

    // Follow-up conversational reply (propose_plan: false) answers in chat without reopening draft card
    const prevImpl = mockInvoke.getMockImplementation();
    mockInvoke.mockImplementationOnce(async (cmd: string, args?: Record<string, unknown>) => {
      if (cmd === "plan_swarm_mission") {
        return {
          objective: "Follow-up",
          assistant_reply: "It belongs to **AS13335**.",
          ready_to_launch: false,
          propose_plan: false,
          enabled_integrations: ["splunk_es"],
          recommended_workers: [],
        } satisfies SwarmDraftPlan;
      }
      return prevImpl ? prevImpl(cmd, args) : null;
    });
    await user.type(screen.getByTestId("swarm-coordinator-input"), "Which ASN owns it?");
    await user.click(screen.getByTestId("swarm-coordinator-send"));
    await waitFor(() => {
      expect(chatMessages).toHaveTextContent("AS13335");
    });
    expect(screen.queryByTestId("swarm-draft-plan-card")).not.toBeInTheDocument();

    // Board search filters posts and Steer works directly from Board; Members tab shows worker cards
    await user.type(screen.getByTestId("swarm-board-search"), "Cobalt");
    expect(screen.queryByTestId("swarm-board-post-1")).not.toBeInTheDocument();
    expect(screen.getByTestId("swarm-board-post-2")).toBeInTheDocument();
    await user.clear(screen.getByTestId("swarm-board-search"));

    const steerSecret = ["sk-", "proj-", "steerWorkerSecret999"].join("");
    await user.click(screen.getByTestId("steer-worker-siem_hunter"));
    await user.type(screen.getByPlaceholderText(/Narrow Splunk lookback/i), `Focus on WS-FIN-042 ${steerSecret}`);
    await user.click(screen.getByRole("button", { name: /Send Steer/i }));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith(
        "steer_swarm_worker",
        expect.objectContaining({
          workspaceId: "ws_default",
          tenantId: "acme-corp",
          workerRole: "siem_hunter",
          instruction: "Focus on WS-FIN-042 [REDACTED_API_KEY]",
        }),
      );
    });
    expect(document.body.textContent ?? "").not.toContain(steerSecret);

    await user.click(screen.getByRole("tab", { name: /Members/i }));
    expect(await screen.findByTestId("swarm-worker-grid")).toBeInTheDocument();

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

    await expectNoA11yViolations(container);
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
    expect(screen.getByTestId("swarm-coordinator-input")).toBeDisabled();
    expect(screen.getByTestId("swarm-coordinator-send")).toBeDisabled();
    expect(screen.queryByTestId("swarm-launch-btn")).not.toBeInTheDocument();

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

    await expectNoA11yViolations(container);
  });

  it("intercepts /swarm in both Hunt Chat and Queue Triage, and exposes Escalate to Swarm with context", async () => {
    const cmds = DEFAULT_CHAT_SKILLS.map((s) => s.command);
    expect(cmds).toEqual(expect.arrayContaining(["/swarm", "/research", "/watch", "/compact"]));

    expect(parseCompactSlashPrompt("/compact")).toBe("");
    expect(parseCompactSlashPrompt("/compact focus on lateral movement")).toBe("focus on lateral movement");
    expect(parseCompactSlashPrompt("normal question")).toBeNull();

    expect(parseSwarmSlashPrompt("/swarm Hunt PowerShell beacons")).toBe("Hunt PowerShell beacons");
    expect(parseSwarmSlashPrompt("/swarm")).toBe("");
    expect(parseSwarmSlashPrompt("normal hunt question")).toBeNull();

    const bootstrap = createMinimalBootstrap();
    const alert = bootstrap.queue_items[0];
    const { result } = renderHook(() => {
      const [activeView, setActiveView] = useState<ViewId>("free-chat");
      const swarm = useAppSwarmState(bootstrap, setActiveView);
      return { activeView, ...swarm };
    });

    await act(async () => {
      result.current.handleEscalateToSwarm({
        scopeType: "channel",
        scopeId: bootstrap.channels[0].id,
        initialMessage: parseSwarmSlashPrompt("/swarm Hunt PowerShell beacons") || undefined,
      });
    });
    expect(result.current.activeView).toBe("swarm");
    expect(result.current.swarmKickoffContext).toEqual(
      expect.objectContaining({
        scopeType: "channel",
        scopeId: bootstrap.channels[0].id,
        initialMessage: "Hunt PowerShell beacons",
      }),
    );

    await act(async () => {
      result.current.handleEscalateToSwarm({
        scopeType: "queue",
        scopeId: alert.id,
        scopeLabel: alert.title,
      });
    });
    expect(result.current.activeView).toBe("swarm");
    expect(result.current.swarmKickoffContext).toEqual(
      expect.objectContaining({
        scopeType: "queue",
        scopeId: alert.id,
        scopeLabel: alert.title,
      }),
    );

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
    fireEvent.click(screen.getByRole("button", { name: "Hunt Actions" }));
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

  it("restricts Coordinator and worker pickers strictly to accessible models and handles zero-model empty state + refresh", async () => {
    const user = userEvent.setup();
    const singleProviderReport: AccessibleSwarmModelsReport = {
      models: [
        { provider: "openai", model_id: "gemma-4-26B", label: "openai / gemma-4-26B", source: "live_probe", supports_tools: true },
        { provider: "openai", model_id: "inkling2-mini", label: "openai / inkling2-mini", source: "live_probe", supports_tools: true },
      ],
      configured_providers: ["openai"],
      probed: true,
      default_provider: "openai",
      default_model: "gemma-4-26B",
      warnings: [],
    };
    const emptyReport: AccessibleSwarmModelsReport = {
      models: [],
      configured_providers: ["openai"],
      probed: true,
      default_provider: "openai",
      default_model: "",
      warnings: ["openai: HTTP 401 Unauthorized"],
    };

    let returnEmpty = false;
    const prevImpl = mockInvoke.getMockImplementation();
    mockInvoke.mockImplementation(async (cmd: string, args?: Record<string, unknown>) => {
      if (cmd === "list_swarm_accessible_models") {
        return returnEmpty ? emptyReport : singleProviderReport;
      }
      return prevImpl ? prevImpl(cmd, args) : null;
    });

    const tier2: CallerRbacRoleInfo = {
      role: "tier2_analyst",
      analystId: "tier2.user",
      canLaunchSwarm: true,
      canManageStandingCron: false,
      canManageAdminPolicy: false,
    };

    const { rerender, container } = render(
      <SwarmView
        workspaceId="ws_default"
        tenantId="acme-corp"
        analystId="tier2.user"
        callerRbac={tier2}
        killSwitchEngaged={false}
        enabledIntegrations={["splunk_es"]}
      />,
    );

    // Refresh Models button is immediately visible before sending a message
    expect(await screen.findByTestId("swarm-refresh-models-btn")).toBeInTheDocument();

    // Send a message to reveal Draft Swarm Plan with accessible model selectors
    await user.type(screen.getByTestId("swarm-coordinator-input"), "Research 1.1.1.1");
    await user.click(screen.getByTestId("swarm-coordinator-send"));

    const siemSelect = (await screen.findByTestId("worker-model-select-siem_hunter")) as HTMLSelectElement;
    await waitFor(() => {
      expect(Array.from(siemSelect.options).map((o) => o.textContent)).toEqual([
        "openai / gemma-4-26B",
        "openai / inkling2-mini",
      ]);
    });
    const coordSelect = screen.getByTestId("coordinator-model-select") as HTMLSelectElement;
    expect(Array.from(coordSelect.options).map((o) => o.textContent)).toEqual([
      "openai / gemma-4-26B",
      "openai / inkling2-mini",
    ]);

    returnEmpty = true;
    await user.click(screen.getByTestId("swarm-refresh-models-btn"));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith(
        "list_swarm_accessible_models",
        expect.objectContaining({ forceRefresh: true }),
      );
    });
    expect(await screen.findByTestId("swarm-no-accessible-models")).toBeInTheDocument();
    expect(screen.getByTestId("swarm-models-warnings")).toHaveTextContent("HTTP 401 Unauthorized");
    expect(screen.getByTestId("swarm-launch-btn")).toBeDisabled();

    rerender(
      <SwarmView
        workspaceId="ws_default"
        tenantId="acme-corp"
        analystId="tier2.user"
        callerRbac={tier2}
        killSwitchEngaged={false}
        enabledIntegrations={["splunk_es"]}
      />,
    );
    await expectNoA11yViolations(container);
  });

  it("propagates subId from SwarmKickoffContext through plan_swarm_mission and start_swarm_mission", async () => {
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
        enabledIntegrations={["splunk_es"]}
        kickoffContext={{
          scopeType: "queue",
          scopeId: "al_99",
          subId: "thread_triage_2",
          scopeLabel: "Suspicious PowerShell",
          tenantId: "acme-corp",
        }}
      />,
    );

    await user.type(screen.getByTestId("swarm-coordinator-input"), "Trace lateral movement");
    await user.click(screen.getByTestId("swarm-coordinator-send"));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith(
        "plan_swarm_mission",
        expect.objectContaining({
          scopeType: "queue",
          scopeId: "al_99",
          subId: "thread_triage_2",
        }),
      );
    });

    await user.click(screen.getByTestId("swarm-launch-btn"));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith(
        "start_swarm_mission",
        expect.objectContaining({
          scopeType: "queue",
          scopeId: "al_99",
          subId: "thread_triage_2",
        }),
      );
    });
  });

  it("resolves empty and whitespace tenantId to global instead of hardcoded default", async () => {
    const tier2: CallerRbacRoleInfo = {
      role: "tier2_analyst",
      analystId: "tier2.user",
      canLaunchSwarm: true,
      canManageStandingCron: false,
      canManageAdminPolicy: false,
    };
    const { rerender } = render(
      <SwarmView
        workspaceId="ws_default"
        tenantId=""
        analystId="tier2.user"
        callerRbac={tier2}
        killSwitchEngaged={false}
        enabledIntegrations={["splunk_es"]}
      />,
    );

    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith(
        "list_swarm_missions",
        expect.objectContaining({ workspaceId: "ws_default", tenantId: "global" }),
      );
    });
    expect(mockInvoke).not.toHaveBeenCalledWith(
      "list_swarm_missions",
      expect.objectContaining({ tenantId: "acme-corp" }),
    );

    mockInvoke.mockClear();
    rerender(
      <SwarmView
        workspaceId="ws_default"
        tenantId="   "
        analystId="tier2.user"
        callerRbac={tier2}
        killSwitchEngaged={false}
        enabledIntegrations={["splunk_es"]}
      />,
    );
    await waitFor(() => {
      expect(
        mockInvoke.mock.calls.every(
          ([cmd, args]) =>
            cmd !== "list_swarm_missions" ||
            (args as Record<string, unknown> | undefined)?.tenantId === "global",
        ),
      ).toBe(true);
    });
  });

  it("portals SwarmMissionRail and topbar controls into Langdock slots without duplicate aside or h1, and falls back inline", async () => {
    const tier2: CallerRbacRoleInfo = {
      role: "tier2_analyst",
      analystId: "tier2.user",
      canLaunchSwarm: true,
      canManageStandingCron: false,
      canManageAdminPolicy: false,
    };

    const sidebarSlot = document.createElement("div");
    sidebarSlot.id = "sidebar-view-slot";
    const topbarSlot = document.createElement("div");
    topbarSlot.id = "topbar-view-slot";
    document.body.appendChild(sidebarSlot);
    document.body.appendChild(topbarSlot);

    const { unmount } = render(
      <SwarmView
        workspaceId="ws_default"
        tenantId="global"
        analystId="tier2.user"
        callerRbac={tier2}
        killSwitchEngaged={false}
        enabledIntegrations={["splunk_es"]}
      />,
    );

    const swarmRoot = await screen.findByTestId("swarm-view");
    await waitFor(() => {
      expect(within(sidebarSlot).getByTestId("swarm-mission-rail")).toBeInTheDocument();
      expect(within(topbarSlot).getByTestId("swarm-new-mission-btn")).toBeInTheDocument();
    });
    expect(swarmRoot.querySelectorAll("aside").length).toBe(0);
    expect(swarmRoot.querySelectorAll("h1").length).toBe(0);
    expect(topbarSlot.querySelectorAll("h1").length).toBe(0);

    unmount();
    sidebarSlot.remove();
    topbarSlot.remove();

    render(
      <SwarmView
        workspaceId="ws_default"
        tenantId="global"
        analystId="tier2.user"
        callerRbac={tier2}
        killSwitchEngaged={false}
        enabledIntegrations={["splunk_es"]}
      />,
    );
    const fallbackRoot = await screen.findByTestId("swarm-view");
    expect(within(fallbackRoot).getByTestId("swarm-mission-rail")).toBeInTheDocument();
    expect(within(fallbackRoot).getByTestId("swarm-new-mission-btn")).toBeInTheDocument();
    expect(fallbackRoot.querySelectorAll("aside").length).toBe(1);
    expect(fallbackRoot.querySelectorAll("h1").length).toBe(1);
  });

  it("restores running mission state and replays get_swarm_events_since with stored afterSeqId across remount", async () => {
    const runningMission = {
      ...SAMPLE_DETAIL.mission,
      id: "m_live_resume_cursor",
      tenant_id: "global",
      status: "running",
      phase_index: 2,
      max_phases: 4,
      last_seq_id: 7,
    };
    const prevImpl = mockInvoke.getMockImplementation();
    let replayCalls = 0;
    mockInvoke.mockImplementation(async (cmd: string, args?: Record<string, unknown>) => {
      if (cmd === "list_swarm_missions") return [runningMission];
      if (cmd === "get_swarm_mission_detail") {
        return {
          ...SAMPLE_DETAIL,
          mission: runningMission,
          last_seq_id: 7,
        };
      }
      if (cmd === "get_swarm_events_since") {
        replayCalls += 1;
        if (replayCalls === 1) {
          return [
            {
              mission_id: runningMission.id,
              seq_id: 11,
              created_at: "2026-12-19T01:00:00Z",
              event: {
                event: "phaseStarted",
                data: {
                  missionId: runningMission.id,
                  phaseIndex: 3,
                  maxPhases: 4,
                  label: "Verification",
                },
              },
            },
          ];
        }
        return [];
      }
      return prevImpl ? prevImpl(cmd, args) : null;
    });

    const tier2: CallerRbacRoleInfo = {
      role: "tier2_analyst",
      analystId: "tier2.user",
      canLaunchSwarm: true,
      canManageStandingCron: false,
      canManageAdminPolicy: false,
    };

    const { unmount } = render(
      <SwarmView
        workspaceId="ws_default"
        tenantId="global"
        analystId="tier2.user"
        callerRbac={tier2}
        killSwitchEngaged={false}
        enabledIntegrations={["splunk_es"]}
      />,
    );

    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith(
        "get_swarm_events_since",
        expect.objectContaining({
          workspaceId: "ws_default",
          tenantId: "global",
          missionId: "m_live_resume_cursor",
          afterSeqId: 7,
        }),
      );
    });
    expect(screen.getByText(/1 running/i)).toBeInTheDocument();

    unmount();
    mockInvoke.mockClear();

    render(
      <SwarmView
        workspaceId="ws_default"
        tenantId="global"
        analystId="tier2.user"
        callerRbac={tier2}
        killSwitchEngaged={false}
        enabledIntegrations={["splunk_es"]}
      />,
    );

    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith(
        "get_swarm_events_since",
        expect.objectContaining({
          workspaceId: "ws_default",
          tenantId: "global",
          missionId: "m_live_resume_cursor",
          afterSeqId: 11,
        }),
      );
    });
    expect(screen.getByText(/1 running/i)).toBeInTheDocument();
  });

  it("renders verdict badges, entity-to-entity edges, and opens SwarmArtifactDrawer with safe ChatMarkdown", async () => {
    const user = userEvent.setup();
    const prevImpl = mockInvoke.getMockImplementation();
    mockInvoke.mockImplementation(async (cmd: string, args?: Record<string, unknown>) => {
      if (cmd === "get_swarm_mission_detail") {
        return {
          ...SAMPLE_DETAIL,
          mission: {
            ...SAMPLE_DETAIL.mission,
            seed_context: {
              entity_edges: [
                { source: "WS-FIN-042.example.com", target: "j.doe", relation: "logged_on" },
              ],
            },
          },
          evidence: [
            {
              id: "ev_c",
              source: "splunk_es",
              summary: "Confirmed PowerShell beacon",
              entities: ["WS-FIN-042.example.com", "203.0.113.42"],
              confidence: 0.95,
              observed_at: "2026-12-19T01:00:00Z",
              verdict: "confirmed",
              bisection_window: "7d -> 24h",
              artifact_id: "art_splunk_99",
            },
            {
              id: "ev_d",
              source: "okta",
              summary: "Disputed VPN rotation",
              entities: ["j.doe"],
              confidence: 0.2,
              observed_at: "2026-12-19T01:01:00Z",
              verdict: "disputed",
            },
            {
              id: "ev_i",
              source: "ti_osint",
              summary: "Inconclusive ASN hit",
              entities: ["198.51.100.7"],
              confidence: 0.5,
              observed_at: "2026-12-19T01:02:00Z",
              verdict: "inconclusive",
            },
          ],
        };
      }
      if (cmd === "get_swarm_artifact") {
        return {
          id: "art_splunk_99",
          mission_id: "m_1",
          workspace_id: "ws_default",
          tenant_id: "global",
          worker_id: "w_1",
          tool_name: "splunk_search",
          summary: "Offloaded 120 raw rows",
          redacted_payload: "### Raw Slice\n\n`203.0.113.42` <script>window.__xss=1</script>",
          byte_len: 6144,
          entities: ["WS-FIN-042.example.com", "203.0.113.42"],
          bisection_window: "7d -> 24h",
          created_at: "2026-12-19T01:00:00Z",
        };
      }
      return prevImpl ? prevImpl(cmd, args) : null;
    });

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
        tenantId="global"
        analystId="tier1.user"
        callerRbac={tier1}
        killSwitchEngaged={false}
        enabledIntegrations={["splunk_es"]}
      />,
    );

    await user.click(screen.getByRole("tab", { name: /Evidence & Blast-Radius/i }));
    const ledger = await screen.findByTestId("swarm-evidence-ledger");
    expect(within(ledger).getByText("7d -> 24h")).toBeInTheDocument();
    expect(within(ledger).getAllByText("confirmed").length).toBeGreaterThanOrEqual(2);
    expect(within(ledger).getAllByText("disputed").length).toBeGreaterThanOrEqual(2);
    expect(within(ledger).getAllByText("inconclusive").length).toBeGreaterThanOrEqual(2);

    const edges = within(ledger).getAllByTestId("entity-graph-edge");
    expect(edges.length).toBeGreaterThanOrEqual(2);

    await user.click(within(ledger).getByTestId("evidence-artifact-art_splunk_99"));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith(
        "get_swarm_artifact",
        expect.objectContaining({
          workspaceId: "ws_default",
          tenantId: "global",
          artifactId: "art_splunk_99",
        }),
      );
    });

    const drawer = await screen.findByTestId("swarm-artifact-drawer");
    expect(await within(drawer).findByText("splunk_search")).toBeInTheDocument();
    expect(drawer.querySelector("h4")).toHaveTextContent("Raw Slice");
    expect(drawer.querySelector("script")).toBeNull();
    expect(drawer.textContent).toContain("<script>window.__xss=1</script>");

    fireEvent.keyDown(drawer, { key: "Escape" });
    await waitFor(() => {
      expect(screen.queryByTestId("swarm-artifact-drawer")).not.toBeInTheDocument();
    });
    expect(container.querySelector("script")).toBeNull();
  });

  it("renders SwarmHypothesisDagPanel with Phase k/N, competing hypotheses, and task dependency status", async () => {
    const user = userEvent.setup();
    const prevImpl = mockInvoke.getMockImplementation();
    mockInvoke.mockImplementation(async (cmd: string, args?: Record<string, unknown>) => {
      if (cmd === "get_swarm_mission_detail") {
        return {
          ...SAMPLE_DETAIL,
          mission: {
            ...SAMPLE_DETAIL.mission,
            phase_index: 2,
            max_phases: 4,
            budget: {
              max_phases: 4,
              max_total_tool_calls: 48,
              max_wall_clock_secs: 3600,
              max_total_tokens: 500000,
            },
            usage: {
              phases_completed: 1,
              tool_calls_used: 14,
              estimated_tokens_used: 42000,
              elapsed_secs: 185,
            },
          },
          hypotheses: [
            {
              id: "hyp_1",
              mission_id: "m_1",
              workspace_id: "ws_default",
              tenant_id: "global",
              statement: "Encoded PowerShell staged Cobalt Strike",
              kind: "attack",
              status: "confirmed",
              confidence: 0.92,
              supporting_evidence_ids: ["ev_1"],
              refuting_evidence_ids: [],
              verifier_note: "Corroborated across SIEM and EDR.",
              updated_at: "2026-12-19T01:00:00Z",
            },
            {
              id: "hyp_2",
              mission_id: "m_1",
              workspace_id: "ws_default",
              tenant_id: "global",
              statement: "Authorized IT maintenance script",
              kind: "benign_alternative",
              status: "refuted",
              confidence: 0.12,
              supporting_evidence_ids: [],
              refuting_evidence_ids: ["ev_1"],
              verifier_note: "No change ticket matched.",
              updated_at: "2026-12-19T01:00:00Z",
            },
          ],
          tasks: [
            {
              id: "task_1",
              mission_id: "m_1",
              workspace_id: "ws_default",
              tenant_id: "global",
              phase_index: 1,
              role: "siem_hunter",
              worker_name: "@siem-hunter#1",
              title: "Pivot Splunk beacons",
              instruction: "Search egress",
              target_entities: ["203.0.113.42"],
              depends_on: [],
              status: "completed",
              result_summary: "Found 3 beacons",
              retry_count: 0,
              created_at: "2026-12-19T00:55:00Z",
              updated_at: "2026-12-19T00:58:00Z",
            },
            {
              id: "task_2",
              mission_id: "m_1",
              workspace_id: "ws_default",
              tenant_id: "global",
              phase_index: 2,
              role: "skeptic_verifier",
              worker_name: "@skeptic-verifier",
              title: "Counter-query maintenance window",
              instruction: "Verify benign alternative",
              target_entities: ["WS-FIN-042.example.com"],
              depends_on: ["task_1"],
              status: "in_progress",
              result_summary: "",
              retry_count: 0,
              created_at: "2026-12-19T00:59:00Z",
              updated_at: "2026-12-19T01:00:00Z",
            },
          ],
        };
      }
      return prevImpl ? prevImpl(cmd, args) : null;
    });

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
        tenantId="global"
        analystId="tier2.user"
        callerRbac={tier2}
        killSwitchEngaged={false}
        enabledIntegrations={["splunk_es"]}
      />,
    );

    await user.click(await screen.findByRole("tab", { name: /Hypotheses & DAG/i }));
    const panel = await screen.findByTestId("swarm-hypothesis-dag-panel");
    expect(panel).toHaveTextContent(/Phase 2\/4/i);
    expect(panel).toHaveTextContent(/14\/48/);
    expect(panel).toHaveTextContent("Encoded PowerShell staged Cobalt Strike");
    expect(panel).toHaveTextContent("Authorized IT maintenance script");
    expect(panel).toHaveTextContent(/attack/i);
    expect(panel).toHaveTextContent(/benign_alternative/i);
    expect(panel).toHaveTextContent("Counter-query maintenance window");
    expect(panel).toHaveTextContent("Pivot Splunk beacons");
    expect(panel).toHaveTextContent("in_progress");
  });

  it("triggers SwarmHandoffBar closeout, chat post, Sigma Studio, and manual-only /learn proposal actions", async () => {
    const user = userEvent.setup();
    const onSendToSigmaStudio = vi.fn();
    const onPostedToChat = vi.fn();
    const onLearningProposed = vi.fn();
    const prevImpl = mockInvoke.getMockImplementation();
    mockInvoke.mockImplementation(async (cmd: string, args?: Record<string, unknown>) => {
      if (cmd === "format_swarm_closeout_handoff") {
        return {
          closeout_markdown: "### Closeout BLUF\n\nConfirmed C2 to `203.0.113.42`.",
          sigma_rules: ["title: Detect Encoded PowerShell\nstatus: experimental"],
          confirmed_entities: ["203.0.113.42"],
        };
      }
      if (cmd === "post_swarm_summary_to_chat") {
        return {
          id: "msg_swarm_1",
          scope_type: "channel",
          scope_id: "ch_general_hunt",
          sub_id: "default",
          role: "assistant",
          author: "SOCLens Swarm",
          content: "Summary posted",
          thinking_steps: [],
          tool_calls: [],
          matched_findings: ["203.0.113.42"],
          created_at: "2026-12-19T01:05:00Z",
        };
      }
      if (cmd === "propose_swarm_learnings") {
        return {
          status: "proposed",
          source_summary: "Swarm mission m_1",
          items: [
            {
              proposal_id: "prop_1",
              tenant_id: "global",
              tenant_field: "tenant",
              tenant_scope: "global",
              category: "triage_runbook",
              title: "Watch encoded PowerShell from Word",
              lesson: "Verify parent winword.exe when powershell.exe uses -enc.",
              rationale: "Confirmed in m_1",
              tags: ["powershell"],
              selected: true,
            },
          ],
          committed_ids: [],
        };
      }
      return prevImpl ? prevImpl(cmd, args) : null;
    });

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
        tenantId="global"
        analystId="tier2.user"
        callerRbac={tier2}
        killSwitchEngaged={false}
        enabledIntegrations={["splunk_es"]}
        onSendToSigmaStudio={onSendToSigmaStudio}
        onPostedToChat={onPostedToChat}
        onLearningProposed={onLearningProposed}
      />,
    );

    const closeoutBtn = await screen.findByTestId("swarm-handoff-closeout-btn");
    await user.click(closeoutBtn);
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith(
        "format_swarm_closeout_handoff",
        { workspaceId: "ws_default", tenantId: "global", missionId: "m_1" },
      );
    });
    const closeoutDialog = await screen.findByTestId("swarm-closeout-dialog");
    expect(within(closeoutDialog).getByText("Closeout BLUF")).toBeInTheDocument();
    await user.click(within(closeoutDialog).getByRole("button", { name: /Close/i }));

    await user.click(screen.getByTestId("swarm-handoff-sigma-btn"));
    await waitFor(() => {
      expect(onSendToSigmaStudio).toHaveBeenCalledWith(
        ["title: Detect Encoded PowerShell\nstatus: experimental"],
        expect.objectContaining({ id: "m_1" }),
      );
    });

    await user.click(screen.getByTestId("swarm-handoff-chat-btn"));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith(
        "post_swarm_summary_to_chat",
        { workspaceId: "ws_default", tenantId: "global", missionId: "m_1" },
      );
    });
    expect(onPostedToChat).toHaveBeenCalled();

    await user.click(screen.getByTestId("swarm-handoff-learn-btn"));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith(
        "propose_swarm_learnings",
        { workspaceId: "ws_default", tenantId: "global", missionId: "m_1" },
      );
    });
    expect(onLearningProposed).toHaveBeenCalled();
    expect(await screen.findByTestId("swarm-learn-proposal-dialog")).toBeInTheDocument();
    expect(mockInvoke).not.toHaveBeenCalledWith("add_knowledge_entry", expect.anything());
    expect(mockInvoke).not.toHaveBeenCalledWith("commit_learning_proposals", expect.anything());
  });

  it("routes scope_type=swarm in useSwarmAppHandoffs and forwards Sigma rules to ephemeral state", async () => {
    const bootstrap = createMinimalBootstrap();
    const setActiveView = vi.fn();
    const setSelectedAlert = vi.fn();
    const setActiveQueueThreadId = vi.fn();
    const setActiveChannelId = vi.fn();
    const handleNavigate = vi.fn();
    const setStatusBanner = vi.fn();
    const loadPendingKnowledge = vi.fn(async () => {});
    const refreshFreeChat = vi.fn(async () => {});
    const refreshQueueChat = vi.fn(async () => {});
    const deepLinkAlertRef = { current: false };

    const { result } = renderHook(() =>
      useSwarmAppHandoffs({
        bootstrap,
        deepLinkAlertRef,
        setSelectedAlert,
        setActiveQueueThreadId,
        setActiveChannelId,
        setActiveView,
        handleNavigate,
        setStatusBanner,
        loadPendingKnowledge,
        refreshFreeChat,
        refreshQueueChat,
      }),
    );

    act(() => {
      result.current.handleJumpToRun({
        run_id: "run_swarm_9",
        scope_type: "swarm",
        scope_id: "m_swarm_9",
        sub_id: "default",
        analyst: "alice",
      });
    });

    expect(setActiveView).toHaveBeenCalledWith("swarm");
    expect(result.current.viewProps.requestedMissionId).toBe("m_swarm_9");
    expect(result.current.viewProps.requestedMissionRevision).toBe(1);

    act(() => {
      result.current.viewProps.onSendToSigmaStudio(["title: Test Rule"]);
    });
    expect(getEphemeralUiState().sigmaYaml).toBe("title: Test Rule");
    expect(handleNavigate).toHaveBeenCalledWith({ view: "tools", toolsTab: "sigma" });
  });

  it("renders entity_edges using both src/dst/rel_type and source/target/relation keys", () => {
    render(
      <SwarmEvidenceLedger
        evidence={[]}
        seedContext={{
          entity_edges: [
            {
              edge_id: "e_rust",
              tenant_id: "global",
              src: "wkst-01.example.com",
              dst: "203.0.113.50",
              rel_type: "connected_to",
              observation_count: 2,
            },
            {
              source: "j.doe",
              target: "dc-01.example.com",
              relation: "authenticated_to",
            },
          ],
        }}
      />,
    );

    const ledger = screen.getByTestId("swarm-evidence-ledger");
    const edges = within(ledger).getAllByTestId("entity-graph-edge");
    expect(edges).toHaveLength(2);
    const rustEdge = edges.find(
      (el) =>
        el.getAttribute("data-source") === "203.0.113.50" &&
        el.getAttribute("data-target") === "wkst-01.example.com",
    );
    expect(rustEdge).toBeDefined();
    expect(rustEdge?.querySelector("title")?.textContent).toContain("connected_to");
    const altEdge = edges.find(
      (el) =>
        el.getAttribute("data-source") === "dc-01.example.com" &&
        el.getAttribute("data-target") === "j.doe",
    );
    expect(altEdge).toBeDefined();
    expect(altEdge?.querySelector("title")?.textContent).toContain("authenticated_to");
  });
});
