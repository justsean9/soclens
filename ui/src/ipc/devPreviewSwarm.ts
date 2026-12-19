import type {
  AccessibleSwarmModelsReport,
  CallerRbacRoleInfo,
  CallerRbacRoleName,
  SwarmBoardEvent,
  SwarmBudgetConfig,
  SwarmDraftPlan,
  SwarmEscalationRequest,
  SwarmEvidenceItem,
  SwarmMission,
  SwarmMissionDetail,
  SwarmPlanMessage,
  SwarmRole,
  SwarmSchedule,
  SwarmSequencedEvent,
  SwarmStreamEvent,
  SwarmWorkerAssignment,
  SwarmWorkerState,
} from "../types";
import {
  appendSequencedStreamEvent,
  buildSwarmV2Handlers,
  createSeededSwarmV2Fixtures,
  DEFAULT_PREVIEW_BUDGET,
} from "./devPreviewSwarmV2";

export interface DevPreviewSwarmContext {
  getAnalystId: () => string;
  isKillSwitchEngaged: () => boolean;
  getCallerRole?: () => CallerRbacRoleName | undefined;
}

const STREAM_LISTENERS = new Set<(evt: SwarmStreamEvent) => void>();

export function buildCallerRbacInfo(
  role: CallerRbacRoleName,
  analystId: string,
): CallerRbacRoleInfo {
  return {
    role,
    analystId,
    canLaunchSwarm: role === "tier2_analyst" || role === "admin",
    canManageStandingCron: role === "admin",
    canManageAdminPolicy: role === "admin",
  };
}

export function createDevPreviewSwarmState(ctx: DevPreviewSwarmContext) {
  let activeRole: CallerRbacRoleName = "admin";
  const now = "2026-12-06T14:15:00Z";
  const defaultTenant = "global";
  const v2Fixtures = createSeededSwarmV2Fixtures(now, defaultTenant);

  const seededEvidence: SwarmEvidenceItem[] = [
    {
      id: "ev_1",
      source: "splunk_es",
      summary: "Adaptive search bisected (24h -> 6h): 3 encoded PowerShell executions on WS-FIN-042.example.com contacting 203.0.113.42.",
      entities: ["WS-FIN-042.example.com", "203.0.113.42", "j.doe"],
      confidence: 0.94,
      observed_at: now,
      verdict: "confirmed",
      bisection_window: "24h -> 6h",
      artifact_id: "art_splunk_ps_01",
    },
    {
      id: "ev_2",
      source: "sentinel_one",
      summary: "EDR process tree confirms winword.exe -> powershell.exe -enc -> net.exe lateral enumeration.",
      entities: ["WS-FIN-042.example.com", "powershell.exe", "winword.exe"],
      confidence: 0.91,
      observed_at: now,
      verdict: "confirmed",
    },
    {
      id: "ev_3",
      source: "ti_osint",
      summary: "Passive OSINT: 203.0.113.42 flagged in 4 threat feeds for Cobalt Strike staging.",
      entities: ["203.0.113.42"],
      confidence: 0.87,
      observed_at: now,
      verdict: "confirmed",
    },
    {
      id: "ev_4",
      source: "okta",
      summary: "Anomalous MFA push from 198.51.100.10 rejected by Skeptic Verifier as scheduled VPN rotation.",
      entities: ["198.51.100.10", "j.doe"],
      confidence: 0.34,
      observed_at: now,
      verdict: "disputed",
    },
  ];

  const seededWorkers: SwarmWorkerState[] = [
    {
      id: "wrk_coord",
      mission_id: "mission_demo_1",
      workspace_id: "ws_default",
      tenant_id: "acme-corp",
      role: "coordinator",
      name: "@coordinator",
      provider: "openai",
      model_id: "gpt-4o",
      status: "completed",
      task_summary: "Orchestrate multi-provider investigation swarm sweep",
      output_summary: "Confirmed Cobalt Strike staging on WS-FIN-042.example.com; 1 false-positive Okta lead rejected.",
      evidence: [seededEvidence[0]],
      started_at: now,
      updated_at: now,
      completed_at: now,
      thinking_text: "Decomposing sweep across SIEM, EDR, OSINT, and Skeptic Verifier lanes.",
      latency_ms: 412,
    },
    {
      id: "wrk_siem",
      mission_id: "mission_demo_1",
      workspace_id: "ws_default",
      tenant_id: "acme-corp",
      role: "siem_hunter",
      name: "@siem-hunter",
      provider: "openai",
      model_id: "gpt-4o",
      status: "completed",
      task_summary: "Run adaptive_search SPL pivots across index=edr and index=proxy",
      output_summary: "Bisected 24h -> 6h window after timeout; isolated 3 PowerShell beacons.",
      evidence: [seededEvidence[0]],
      started_at: now,
      updated_at: now,
      completed_at: now,
      latency_ms: 685,
      bisection_window: "24h -> 6h",
    },
    {
      id: "wrk_edr",
      mission_id: "mission_demo_1",
      workspace_id: "ws_default",
      tenant_id: "acme-corp",
      role: "edr_forensics",
      name: "@edr-forensics",
      provider: "anthropic",
      model_id: "claude-sonnet-4",
      status: "completed",
      task_summary: "Correlate SentinelOne Deep Visibility process trees",
      output_summary: "Validated winword.exe -> powershell.exe lineage on WS-FIN-042.example.com.",
      evidence: [seededEvidence[1]],
      started_at: now,
      updated_at: now,
      completed_at: now,
      latency_ms: 790,
    },
    {
      id: "wrk_skeptic",
      mission_id: "mission_demo_1",
      workspace_id: "ws_default",
      tenant_id: "acme-corp",
      role: "skeptic_verifier",
      name: "@skeptic-verifier",
      provider: "openai",
      model_id: "o3-mini",
      status: "completed",
      task_summary: "Counter-hypothesis verification (tools=[] read-only evidence audit)",
      output_summary: "Confirmed 3 findings; disputed 198.51.100.10 Okta push as benign VPN rotation.",
      evidence: [seededEvidence[3]],
      started_at: now,
      updated_at: now,
      completed_at: now,
      thinking_text: "Testing benign-positive alternative explanations against Okta ASN logs.",
      latency_ms: 930,
    },
  ];

  const missions: SwarmMission[] = [
    {
      id: "mission_demo_1",
      workspace_id: "ws_default",
      tenant_id: defaultTenant,
      scope_type: "channel",
      scope_id: "ch_general_hunt",
      sub_id: "default",
      title: "Infrastructure-Wide AI Attack Sweep",
      objective: "Sweep tenant for encoded PowerShell C2 staging and lateral movement",
      status: "completed",
      coordinator_model: "gpt-4o",
      created_by: "analyst.demo",
      created_at: now,
      updated_at: now,
      completed_at: now,
      phase_index: 2,
      max_phases: 4,
      budget: { ...DEFAULT_PREVIEW_BUDGET },
      usage: {
        phases_completed: 2,
        tool_calls_used: 12,
        estimated_tokens_used: 38_400,
        elapsed_secs: 245,
      },
      seed_context: {
        entity_edges: [
          { source: "WS-FIN-042.example.com", target: "j.doe", relation: "interactive_logon" },
          { source: "WS-FIN-042.example.com", target: "203.0.113.42", relation: "outbound_beacon" },
        ],
      },
      final_report_md: v2Fixtures.finalReportMd,
      last_seq_id: 2,
    },
  ];

  const detailsByMission = new Map<string, SwarmMissionDetail>([
    [
      "mission_demo_1",
      {
        mission: missions[0],
        workers: seededWorkers,
        events: [
          {
            id: "be_1",
            mission_id: "mission_demo_1",
            workspace_id: "ws_default",
            tenant_id: "acme-corp",
            author: "@siem-hunter",
            role: "siem_hunter",
            event_kind: "finding",
            content: "adaptive_search bisected 24h -> 6h; 3 beacons to 203.0.113.42.",
            evidence: [seededEvidence[0]],
            created_at: now,
          },
          {
            id: "be_2",
            mission_id: "mission_demo_1",
            workspace_id: "ws_default",
            tenant_id: "acme-corp",
            author: "@skeptic-verifier",
            role: "skeptic_verifier",
            event_kind: "verification",
            content: "Confirmed 3/4 leads; disputed 198.51.100.10 MFA push.",
            evidence: [seededEvidence[3]],
            created_at: now,
          },
        ],
        evidence: seededEvidence,
        hypotheses: v2Fixtures.hypotheses,
        tasks: v2Fixtures.tasks,
        last_seq_id: 2,
      },
    ],
  ]);

  const streamLogByMission = new Map<string, SwarmSequencedEvent[]>();

  const escalations: SwarmEscalationRequest[] = [];
  const schedules: SwarmSchedule[] = [
    {
      id: "sched_watch_1",
      kind: "watch",
      cron_expr: "",
      timezone: "UTC",
      ttl_secs: 14_400,
      enabled: true,
      approved_by: "analyst.demo",
      workspace_id: "ws_default",
      tenant_id: "acme-corp",
      prompt: "Watch WS-FIN-042.example.com for recurring C2 egress to 203.0.113.42",
      created_by: "analyst.demo",
      created_at: now,
    },
    {
      id: "sched_cron_1",
      kind: "cron",
      cron_expr: "*/30 * * * *",
      timezone: "UTC",
      ttl_secs: null,
      enabled: true,
      approved_by: "admin.demo",
      workspace_id: "ws_default",
      tenant_id: "acme-corp",
      created_by: "admin.demo",
      prompt: "Standing multi-provider sweep for LOLBins & anomalous Kerberos TGT requests",
      created_at: now,
    },
  ];

  const activeTimers = new Map<string, ReturnType<typeof setTimeout>[]>();

  function emitToStream(evt: SwarmStreamEvent, onEvent?: (e: SwarmStreamEvent) => void) {
    appendSequencedStreamEvent(streamLogByMission, detailsByMission, evt);
    onEvent?.(evt);
    for (const listener of STREAM_LISTENERS) {
      listener(evt);
    }
  }

  function requireOperator(action: string) {
    if (activeRole === "analyst") {
      throw new Error(`RBAC denied: Tier-1 analyst cannot execute ${action}. Request Tier-2 escalation.`);
    }
  }

  function runSimulatedMission(
    mission: SwarmMission,
    onEvent?: (evt: SwarmStreamEvent) => void,
    workerOverrides?: SwarmWorkerAssignment[],
  ) {
    const timers: ReturnType<typeof setTimeout>[] = [];
    const overrideMap = new Map<SwarmRole, SwarmWorkerAssignment>();
    for (const w of workerOverrides ?? []) {
      overrideMap.set(w.role, w);
    }

    const baseSpecs: Array<{
      id: string;
      role: SwarmRole;
      name: string;
      provider: string;
      model: string;
      task: string;
      thinking: string;
      summary: string;
      bisection?: string;
      latency: number;
      evidence: SwarmEvidenceItem;
    }> = [
      {
        id: `${mission.id}_w1`,
        role: "coordinator",
        name: "@coordinator",
        provider: "openai",
        model: "gpt-4o",
        task: "Decompose objective and dispatch parallel specialist lanes",
        thinking: "Planning parallel SIEM, EDR, and counter-hypothesis verification...",
        summary: "Dispatched specialist workers; monitoring evidence convergence.",
        latency: 380,
        evidence: {
          id: `${mission.id}_ev1`,
          source: "coordinator",
          summary: `Mission plan locked for ${mission.objective}`,
          entities: [mission.tenant_id],
          confidence: 0.9,
          observed_at: new Date().toISOString(),
          verdict: "confirmed",
        },
      },
      {
        id: `${mission.id}_w2`,
        role: "siem_hunter",
        name: "@siem-hunter",
        provider: "openai",
        model: "gpt-4o",
        task: "Splunk adaptive_search across recent 24h window",
        thinking: "",
        summary: "adaptive_search bisected 24h -> 6h; isolated anomalous outbound beacons.",
        bisection: "24h -> 6h",
        latency: 640,
        evidence: {
          id: `${mission.id}_ev2`,
          source: "splunk_es",
          summary: "Bisected 24h -> 6h: 2 encoded PowerShell sessions to 203.0.113.42",
          entities: ["WS-FIN-042.example.com", "203.0.113.42"],
          confidence: 0.93,
          observed_at: new Date().toISOString(),
          verdict: "confirmed",
          bisection_window: "24h -> 6h",
        },
      },
      {
        id: `${mission.id}_w3`,
        role: "edr_forensics",
        name: "@edr-forensics",
        provider: "anthropic",
        model: "claude-sonnet-4",
        task: "SentinelOne process lineage & child-process tree check",
        thinking: "",
        summary: "Verified parent-child spawn chain winword.exe -> powershell.exe.",
        latency: 720,
        evidence: {
          id: `${mission.id}_ev3`,
          source: "sentinel_one",
          summary: "Confirmed process injection artifact on WS-FIN-042.example.com",
          entities: ["WS-FIN-042.example.com", "powershell.exe"],
          confidence: 0.89,
          observed_at: new Date().toISOString(),
          verdict: "confirmed",
        },
      },
      {
        id: `${mission.id}_w4`,
        role: "ti_osint",
        name: "@ti-osint",
        provider: "gemini",
        model: "gemini-2.5-pro",
        task: "Correlate IOCs across passive OSINT threat intelligence feeds",
        thinking: "",
        summary: "Correlated 203.0.113.42 across passive OSINT feeds for C2 staging.",
        latency: 610,
        evidence: {
          id: `${mission.id}_ev4`,
          source: "ti_osint",
          summary: "Passive OSINT: 203.0.113.42 flagged for Cobalt Strike staging",
          entities: ["203.0.113.42"],
          confidence: 0.88,
          observed_at: new Date().toISOString(),
          verdict: "confirmed",
        },
      },
      {
        id: `${mission.id}_w5`,
        role: "skeptic_verifier",
        name: "@skeptic-verifier",
        provider: "openai",
        model: "o3-mini",
        task: "Counter-hypothesis verification (tools=[] pure reasoning)",
        thinking: "Evaluating benign automation hypotheses against process command lines...",
        summary: "Confirmed malicious staging; marked routine scanner traffic as disputed.",
        latency: 890,
        evidence: {
          id: `${mission.id}_ev5`,
          source: "skeptic_verifier",
          summary: "Counter-hypothesis rejected benign macro claim; confidence 0.92.",
          entities: ["203.0.113.42", "j.doe"],
          confidence: 0.92,
          observed_at: new Date().toISOString(),
          verdict: "confirmed",
        },
      },
    ];

    const workerSpecs = baseSpecs
      .filter((spec) => {
        const ov = overrideMap.get(spec.role);
        return ov ? ov.enabled !== false : true;
      })
      .map((spec) => {
        const ov = overrideMap.get(spec.role);
        return ov
          ? {
              ...spec,
              provider: ov.provider || spec.provider,
              model: ov.model_id || spec.model,
              task: ov.task_summary || spec.task,
            }
          : spec;
      });

    emitToStream(
      {
        event: "missionStarted",
        data: {
          missionId: mission.id,
          title: mission.title,
          coordinatorModel: mission.coordinator_model,
        },
      },
      onEvent,
    );

    workerSpecs.forEach((spec, idx) => {
      const spawnTimer = setTimeout(() => {
        if (ctx.isKillSwitchEngaged()) {
          emitToStream(
            {
              event: "missionError",
              data: { missionId: mission.id, error: "Aborted by Global AI Kill Switch" },
            },
            onEvent,
          );
          return;
        }
        const detail = detailsByMission.get(mission.id);
        if (detail) {
          detail.workers.push({
            id: spec.id,
            mission_id: mission.id,
            workspace_id: mission.workspace_id,
            tenant_id: mission.tenant_id,
            role: spec.role,
            name: spec.name,
            provider: spec.provider,
            model_id: spec.model,
            status: "running",
            task_summary: spec.task,
            output_summary: "",
            evidence: [],
            started_at: new Date().toISOString(),
            updated_at: new Date().toISOString(),
            thinking_text: spec.thinking,
            latency_ms: spec.latency,
            bisection_window: spec.bisection,
          });
        }
        emitToStream(
          {
            event: "workerSpawned",
            data: {
              missionId: mission.id,
              workerId: spec.id,
              role: spec.role,
              name: spec.name,
              provider: spec.provider,
              modelId: spec.model,
            },
          },
          onEvent,
        );
      }, 20 * (idx + 1));

      const progressTimer = setTimeout(() => {
        if (ctx.isKillSwitchEngaged()) return;
        const detail = detailsByMission.get(mission.id);
        if (detail) {
          const w = detail.workers.find((x) => x.id === spec.id);
          if (w) {
            w.status = "completed";
            w.output_summary = spec.summary;
            w.evidence = [spec.evidence];
            w.completed_at = new Date().toISOString();
          }
          detail.evidence.push(spec.evidence);
          const boardEvt: SwarmBoardEvent = {
            id: `${mission.id}_be_${idx + 1}`,
            mission_id: mission.id,
            workspace_id: mission.workspace_id,
            tenant_id: mission.tenant_id,
            author: spec.name,
            role: spec.role,
            event_kind: spec.role === "skeptic_verifier" ? "verification" : "finding",
            content: spec.summary,
            evidence: [spec.evidence],
            created_at: new Date().toISOString(),
          };
          detail.events.push(boardEvt);
          emitToStream(
            {
              event: "workerProgress",
              data: {
                missionId: mission.id,
                workerId: spec.id,
                status: "completed",
                summary: spec.summary,
                provider: spec.provider,
                modelId: spec.model,
                thinkingDelta: spec.thinking || undefined,
                latencyMs: spec.latency,
                bisectionWindow: spec.bisection,
              },
            },
            onEvent,
          );
          emitToStream({ event: "boardPosted", data: { missionId: mission.id, event: boardEvt } }, onEvent);
        }
      }, 60 * (idx + 1));

      timers.push(spawnTimer, progressTimer);
    });

    const completeTimer = setTimeout(() => {
      mission.status = ctx.isKillSwitchEngaged() ? "aborted" : "completed";
      mission.completed_at = new Date().toISOString();
      emitToStream(
        {
          event: "missionCompleted",
          data: {
            missionId: mission.id,
            status: mission.status,
            summary:
              mission.status === "aborted"
                ? "Mission aborted by Global AI Kill Switch"
                : "Investigation Swarm sweep completed with verified evidence ledger.",
          },
        },
        onEvent,
      );
    }, 280);
    timers.push(completeTimer);
    activeTimers.set(mission.id, timers);
  }

  const devAccessibleModels: AccessibleSwarmModelsReport = {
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

  function startWithChannel(
    args: Record<string, unknown>,
    onEvent?: (evt: SwarmStreamEvent) => void,
  ): SwarmMission {
    requireOperator("start_swarm_mission");
    if (ctx.isKillSwitchEngaged()) {
      throw new Error("Global AI Kill Switch is engaged. Disengage before launching a swarm.");
    }
    const id = `mission_${Date.now()}`;
    const ts = new Date().toISOString();
    const objective = String(args.objective ?? "Infrastructure-Wide AI Attack Sweep").trim();
    const workerOverrides = Array.isArray(args.workerOverrides)
      ? (args.workerOverrides as SwarmWorkerAssignment[])
      : undefined;
    for (const ov of workerOverrides ?? []) {
      if (!ov.enabled) continue;
      if (ov.model_id && ov.model_id.toLowerCase().includes("embed")) {
        throw new Error(`Model '${ov.model_id}' is an embedding model and cannot execute Swarm worker tasks.`);
      }
      if (ov.provider && ov.model_id) {
        const ok = devAccessibleModels.models.some(
          (m) => m.provider === ov.provider && m.model_id === ov.model_id,
        );
        if (!ok) {
          throw new Error(`Model '${ov.provider}/${ov.model_id}' is not accessible with your current credentials.`);
        }
      }
    }
    const rawTenant = typeof args.tenantId === "string" ? args.tenantId.trim() : "";
    const budget = (args.budget as SwarmBudgetConfig | undefined) ?? { ...DEFAULT_PREVIEW_BUDGET };
    const mission: SwarmMission = {
      id,
      workspace_id: String(args.workspaceId ?? "ws_default"),
      tenant_id: rawTenant || defaultTenant,
      scope_type: String(args.scopeType ?? "channel"),
      scope_id: String(args.scopeId ?? "ch_general_hunt"),
      sub_id: String(args.subId ?? (String(args.scopeType ?? "channel") === "queue" ? "_primary" : "default")),
      title: objective.slice(0, 64) || "Swarm Mission",
      objective,
      status: "running",
      coordinator_model: "gpt-4o",
      created_by: ctx.getAnalystId(),
      created_at: ts,
      updated_at: ts,
      phase_index: 1,
      max_phases: budget.max_phases,
      budget,
      usage: { phases_completed: 0, tool_calls_used: 0, estimated_tokens_used: 0, elapsed_secs: 0 },
      last_seq_id: 0,
    };
    missions.unshift(mission);
    detailsByMission.set(id, { mission, workers: [], events: [], evidence: [], hypotheses: [], tasks: [], last_seq_id: 0 });
    runSimulatedMission(mission, onEvent, workerOverrides);
    return structuredClone(mission);
  }

  const v2 = buildSwarmV2Handlers({
    missions,
    detailsByMission,
    artifacts: v2Fixtures.artifacts,
    streamLogByMission,
    requireOperator,
    getAnalystId: ctx.getAnalystId,
    isKillSwitchEngaged: ctx.isKillSwitchEngaged,
    runSimulatedMission,
  });

  return {
    getRole: () => activeRole,
    setRole: (role: CallerRbacRoleName) => {
      activeRole = role;
      return buildCallerRbacInfo(activeRole, ctx.getAnalystId());
    },
    subscribeStream: (fn: (evt: SwarmStreamEvent) => void) => {
      STREAM_LISTENERS.add(fn);
      return () => STREAM_LISTENERS.delete(fn);
    },
    startWithChannel,
    resumeWithChannel: v2.resumeWithChannel,
    handlers: {
      ...v2.handlers,
      start_swarm_mission: (a: Record<string, unknown>) => {
        const ch = a.onEvent as { onmessage?: (evt: SwarmStreamEvent) => void } | undefined;
        return startWithChannel(a, (evt: SwarmStreamEvent) => ch?.onmessage?.(evt));
      },
      get_caller_rbac_role: () => buildCallerRbacInfo(ctx.getCallerRole?.() ?? activeRole, ctx.getAnalystId()),
      list_swarm_accessible_models: () => structuredClone(devAccessibleModels),
      plan_swarm_mission: (a: Record<string, unknown>): SwarmDraftPlan => {
        const messages = Array.isArray(a.messages) ? (a.messages as SwarmPlanMessage[]) : [];
        const currentDraft = (a.currentDraft as SwarmDraftPlan | undefined) ?? null;
        const lastUserMsg =
          [...messages].reverse().find((m) => m.role === "user")?.content?.trim() ?? "";
        const lower = lastUserMsg.toLowerCase();
        const isLaunchCmd = /^(go|launch|approve|start|execute)(\s+swarm)?[.!]?$/i.test(lower);

        const defaultWorkers: SwarmWorkerAssignment[] = [
          {
            role: "siem_hunter",
            name: "@siem-hunter",
            provider: "openai",
            model_id: "gpt-4o",
            enabled: true,
            task_summary: "Run adaptive_search SPL pivots across SIEM logs",
          },
          {
            role: "edr_forensics",
            name: "@edr-forensics",
            provider: "anthropic",
            model_id: "claude-sonnet-4",
            enabled: true,
            task_summary: "Inspect EDR process lineage and host telemetry",
          },
          {
            role: "ti_osint",
            name: "@ti-osint",
            provider: "gemini",
            model_id: "gemini-2.5-pro",
            enabled: true,
            task_summary: "Correlate IOCs across passive OSINT feeds",
          },
          {
            role: "skeptic_verifier",
            name: "@skeptic-verifier",
            provider: "openai",
            model_id: "o3-mini",
            enabled: true,
            task_summary: "Challenge findings with counter-hypotheses (read-only)",
          },
        ];

        const baseDraft: SwarmDraftPlan = currentDraft
          ? {
              ...currentDraft,
              objective:
                !isLaunchCmd && lastUserMsg
                  ? `${currentDraft.objective}${currentDraft.objective ? " — " : ""}${lastUserMsg}`
                  : currentDraft.objective,
            }
          : {
              objective:
                lastUserMsg && !isLaunchCmd
                  ? lastUserMsg
                  : "Correlate suspicious host, SIEM, and OSINT activity",
              summary: "Multi-provider Swarm investigation plan",
              assistant_reply: "",
              coordinator_provider: "openai",
              coordinator_model: "gpt-4o",
              enabled_integrations: ["splunk", "sentinelone", "osint"],
              recommended_workers: defaultWorkers,
              ready_to_launch: false,
              notes: "You can customize any worker's accessible provider & model below before launching.",
            };

        if (isLaunchCmd) {
          return {
            ...baseDraft,
            assistant_reply: `Launching Investigation Swarm for: "${baseDraft.objective}".`,
            ready_to_launch: true,
          };
        }

        return {
          ...baseDraft,
          assistant_reply: `Updated the Swarm plan for "${baseDraft.objective}". Review the worker provider/model assignments below, refine further, or click Approve & Launch Swarm (or type "launch").`,
          ready_to_launch: false,
        };
      },
      list_swarm_missions: (a: Record<string, unknown>) => {
        const ws = String(a.workspaceId ?? "ws_default");
        const tenant = typeof a.tenantId === "string" && a.tenantId ? a.tenantId : null;
        return structuredClone(
          missions.filter((m) => m.workspace_id === ws && (!tenant || m.tenant_id === tenant)),
        );
      },
      get_swarm_mission_detail: (a: Record<string, unknown>) => {
        const ws = String(a.workspaceId ?? "");
        const tenant = String(a.tenantId ?? "");
        const id = String(a.missionId ?? "");
        const detail = detailsByMission.get(id);
        if (
          !detail ||
          (ws && detail.mission.workspace_id !== ws) ||
          (tenant && detail.mission.tenant_id !== tenant)
        ) {
          throw new Error(`Mission not found: ${id}`);
        }
        return structuredClone(detail);
      },
      request_tier2_swarm_escalation: (a: Record<string, unknown>) => {
        const req: SwarmEscalationRequest = {
          id: `esc_${Date.now()}`,
          workspace_id: String(a.workspaceId ?? "ws_default"),
          tenant_id: defaultTenant,
          scope_type: String(a.scopeType ?? "channel"),
          scope_id: String(a.scopeId ?? "ch_general_hunt"),
          requested_by: ctx.getAnalystId(),
          reason: String(a.reason ?? "Tier-2 Swarm escalation requested"),
          status: "pending",
          created_at: new Date().toISOString(),
        };
        escalations.unshift(req);
        return structuredClone(req);
      },
      list_swarm_escalations: (a: Record<string, unknown>) => {
        const ws = String(a.workspaceId ?? "ws_default");
        const tenant = typeof a.tenantId === "string" && a.tenantId ? a.tenantId : null;
        return structuredClone(
          escalations.filter((e) => e.workspace_id === ws && (!tenant || e.tenant_id === tenant)),
        );
      },
      steer_swarm_worker: (a: Record<string, unknown>) => {
        requireOperator("steer_swarm_worker");
        const ws = String(a.workspaceId ?? "");
        const tenant = String(a.tenantId ?? "");
        const missionId = String(a.missionId ?? "");
        const workerRole = String(a.workerRole ?? "coordinator");
        const instruction = String(a.instruction ?? "");
        const detail = detailsByMission.get(missionId);
        if (
          !detail ||
          (ws && detail.mission.workspace_id !== ws) ||
          (tenant && detail.mission.tenant_id !== tenant)
        ) {
          throw new Error(`Mission not found: ${missionId}`);
        }
        detail.events.push({
          id: `be_steer_${Date.now()}`,
          mission_id: missionId,
          workspace_id: detail.mission.workspace_id,
          tenant_id: detail.mission.tenant_id,
          author: ctx.getAnalystId(),
          role: workerRole as SwarmRole,
          event_kind: "steer",
          content: `Steered @${workerRole}: ${instruction}`,
          evidence: [],
          created_at: new Date().toISOString(),
        });
      },
      stop_swarm_mission: (a: Record<string, unknown>) => {
        requireOperator("stop_swarm_mission");
        const ws = String(a.workspaceId ?? "");
        const tenant = String(a.tenantId ?? "");
        const missionId = String(a.missionId ?? "");
        const m = missions.find(
          (x) =>
            x.id === missionId &&
            (!ws || x.workspace_id === ws) &&
            (!tenant || x.tenant_id === tenant),
        );
        if (!m) {
          throw new Error(`Mission not found: ${missionId}`);
        }
        for (const t of activeTimers.get(missionId) ?? []) clearTimeout(t);
        m.status = "stopped";
        m.completed_at = new Date().toISOString();
      },
      create_swarm_schedule: (a: Record<string, unknown>) => {
        const kind = String(a.kind ?? "watch");
        if (kind === "cron") {
          if (activeRole !== "admin") {
            throw new Error("RBAC denied: Standing 5-field Cron hunts require Admin privileges.");
          }
        } else {
          requireOperator("create_swarm_schedule");
          const ttl = Number(a.ttlSecs ?? 3600);
          if (ttl < 900 || ttl > 28_800) {
            throw new Error("Watch TTL must be between 15m (900s) and 8h (28,800s).");
          }
        }
        const sched: SwarmSchedule = {
          id: `sched_${Date.now()}`,
          kind,
          cron_expr: String(a.cronExpr ?? ""),
          timezone: String(a.timezone ?? "UTC"),
          ttl_secs: typeof a.ttlSecs === "number" ? a.ttlSecs : null,
          enabled: true,
          approved_by: ctx.getAnalystId(),
          workspace_id: String(a.workspaceId ?? "ws_default"),
          tenant_id: (typeof a.tenantId === "string" ? a.tenantId.trim() : "") || defaultTenant,
          prompt: String(a.prompt ?? ""),
          created_by: ctx.getAnalystId(),
          created_at: new Date().toISOString(),
        };
        schedules.unshift(sched);
        return structuredClone(sched);
      },
      list_swarm_schedules: (a: Record<string, unknown>) => {
        const ws = String(a.workspaceId ?? "ws_default");
        const tenant = typeof a.tenantId === "string" && a.tenantId ? a.tenantId : null;
        return structuredClone(
          schedules.filter((s) => s.workspace_id === ws && (!tenant || s.tenant_id === tenant)),
        );
      },
      delete_swarm_schedule: (a: Record<string, unknown>) => {
        const ws = String(a.workspaceId ?? "");
        const tenant = String(a.tenantId ?? "");
        const id = String(a.scheduleId ?? "");
        const idx = schedules.findIndex(
          (s) => s.id === id && (!ws || s.workspace_id === ws) && (!tenant || s.tenant_id === tenant),
        );
        if (idx >= 0) {
          if (schedules[idx].kind === "cron" && activeRole !== "admin") {
            throw new Error("RBAC denied: Deleting standing Cron requires Admin privileges.");
          }
          requireOperator("delete_swarm_schedule");
          schedules.splice(idx, 1);
        }
      },
    },
  };
}
