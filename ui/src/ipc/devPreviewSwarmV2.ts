import type {
  ChatMessage,
  LearningProposalCard,
  SwarmArtifactRecord,
  SwarmCloseoutHandoff,
  SwarmHypothesis,
  SwarmMission,
  SwarmMissionDetail,
  SwarmSequencedEvent,
  SwarmStreamEvent,
  SwarmTaskNode,
} from "../types";

export const DEFAULT_PREVIEW_BUDGET = {
  max_phases: 4,
  max_total_tool_calls: 48,
  max_wall_clock_secs: 3600,
  max_total_tokens: 500_000,
};

export function createSeededSwarmV2Fixtures(now: string, tenantId: string) {
  const hypotheses: SwarmHypothesis[] = [
    {
      id: "hyp_demo_attack",
      mission_id: "mission_demo_1",
      workspace_id: "ws_default",
      tenant_id: tenantId,
      statement: "Encoded PowerShell on WS-FIN-042.example.com staged Cobalt Strike toward 203.0.113.42.",
      kind: "attack",
      status: "confirmed",
      confidence: 0.94,
      supporting_evidence_ids: ["ev_1", "ev_2", "ev_3"],
      refuting_evidence_ids: [],
      verifier_note: "Corroborated across SIEM adaptive search, EDR process tree, and passive OSINT.",
      updated_at: now,
    },
    {
      id: "hyp_demo_benign",
      mission_id: "mission_demo_1",
      workspace_id: "ws_default",
      tenant_id: tenantId,
      statement: "Scheduled IT automation or VPN rotation triggered benign PowerShell and Okta events.",
      kind: "benign_alternative",
      status: "refuted",
      confidence: 0.14,
      supporting_evidence_ids: ["ev_4"],
      refuting_evidence_ids: ["ev_1", "ev_2"],
      verifier_note: "Okta push matched VPN rotation, but winword.exe -> powershell.exe -enc has no change ticket.",
      updated_at: now,
    },
  ];

  const tasks: SwarmTaskNode[] = [
    {
      id: "task_demo_1",
      mission_id: "mission_demo_1",
      workspace_id: "ws_default",
      tenant_id: tenantId,
      phase_index: 1,
      role: "siem_hunter",
      worker_name: "@siem-hunter#1",
      title: "Pivot Splunk beacons (24h -> 6h)",
      instruction: "Run adaptive SPL search for encoded PowerShell egress.",
      target_entities: ["WS-FIN-042.example.com", "203.0.113.42"],
      depends_on: [],
      status: "completed",
      assigned_worker_id: "wrk_siem",
      result_summary: "Isolated 3 beacons to 203.0.113.42; offloaded raw slice to art_splunk_ps_01.",
      retry_count: 0,
      created_at: now,
      updated_at: now,
    },
    {
      id: "task_demo_2",
      mission_id: "mission_demo_1",
      workspace_id: "ws_default",
      tenant_id: tenantId,
      phase_index: 1,
      role: "edr_forensics",
      worker_name: "@edr-forensics#1",
      title: "Validate EDR process lineage",
      instruction: "Confirm parent-child execution chain on WS-FIN-042.example.com.",
      target_entities: ["WS-FIN-042.example.com", "powershell.exe"],
      depends_on: [],
      status: "completed",
      assigned_worker_id: "wrk_edr",
      result_summary: "Confirmed winword.exe -> powershell.exe -enc -> net.exe.",
      retry_count: 0,
      created_at: now,
      updated_at: now,
    },
    {
      id: "task_demo_3",
      mission_id: "mission_demo_1",
      workspace_id: "ws_default",
      tenant_id: tenantId,
      phase_index: 2,
      role: "skeptic_verifier",
      worker_name: "@skeptic-verifier",
      title: "Falsify benign automation alternative",
      instruction: "Check Okta VPN rotation and change-ticket baselines against confirmed beacons.",
      target_entities: ["198.51.100.10", "j.doe"],
      depends_on: ["task_demo_1", "task_demo_2"],
      status: "completed",
      assigned_worker_id: "wrk_skeptic",
      result_summary: "Confirmed 3 attack leads; disputed 198.51.100.10 Okta push.",
      retry_count: 0,
      created_at: now,
      updated_at: now,
    },
  ];

  const artifacts = new Map<string, SwarmArtifactRecord>([
    [
      "art_splunk_ps_01",
      {
        id: "art_splunk_ps_01",
        mission_id: "mission_demo_1",
        workspace_id: "ws_default",
        tenant_id: tenantId,
        worker_id: "wrk_siem",
        tool_name: "splunk_search",
        summary: "Offloaded 3 redacted PowerShell beacon events (24h -> 6h bisection).",
        redacted_payload: [
          "### Splunk Adaptive Search Slice (`24h -> 6h`)",
          "",
          "| Time | Host | User | Destination | Process |",
          "| --- | --- | --- | --- | --- |",
          "| 2026-12-06T14:01:12Z | `WS-FIN-042.example.com` | `j.doe` | `203.0.113.42` | `powershell.exe -enc` |",
          "| 2026-12-06T14:04:40Z | `WS-FIN-042.example.com` | `j.doe` | `203.0.113.42` | `powershell.exe -enc` |",
          "| 2026-12-06T14:09:05Z | `WS-FIN-042.example.com` | `j.doe` | `203.0.113.42` | `net.exe view` |",
        ].join("\n"),
        byte_len: 5120,
        entities: ["WS-FIN-042.example.com", "203.0.113.42", "j.doe"],
        bisection_window: "24h -> 6h",
        created_at: now,
      },
    ],
  ]);

  const sampleSigmaRule = [
    "title: Encoded PowerShell Spawned by Word",
    "status: experimental",
    "logsource:",
    "  category: process_creation",
    "  product: windows",
    "detection:",
    "  selection:",
    "    ParentImage|endswith: '\\winword.exe'",
    "    Image|endswith: '\\powershell.exe'",
    "    CommandLine|contains: '-enc'",
    "  condition: selection",
    "level: high",
  ].join("\n");

  const finalReportMd = [
    "## Swarm Investigation Closeout",
    "",
    "Confirmed **Cobalt Strike staging** on `WS-FIN-042.example.com` (`j.doe`) communicating with `203.0.113.42`.",
    "",
    "```yaml",
    sampleSigmaRule,
    "```",
  ].join("\n");

  return { hypotheses, tasks, artifacts, sampleSigmaRule, finalReportMd };
}

export interface SwarmV2PreviewDeps {
  missions: SwarmMission[];
  detailsByMission: Map<string, SwarmMissionDetail>;
  artifacts: Map<string, SwarmArtifactRecord>;
  streamLogByMission: Map<string, SwarmSequencedEvent[]>;
  requireOperator: (action: string) => void;
  getAnalystId: () => string;
  isKillSwitchEngaged: () => boolean;
  runSimulatedMission: (
    mission: SwarmMission,
    onEvent?: (evt: SwarmStreamEvent) => void,
  ) => void;
}

export function appendSequencedStreamEvent(
  streamLogByMission: Map<string, SwarmSequencedEvent[]>,
  detailsByMission: Map<string, SwarmMissionDetail>,
  evt: SwarmStreamEvent,
): SwarmSequencedEvent {
  const mid = evt.data.missionId;
  const log = streamLogByMission.get(mid) ?? [];
  const nextSeq = (log[log.length - 1]?.seq_id ?? 0) + 1;
  const entry: SwarmSequencedEvent = {
    mission_id: mid,
    seq_id: nextSeq,
    event: structuredClone(evt),
    created_at: new Date().toISOString(),
  };
  log.push(entry);
  streamLogByMission.set(mid, log);
  const detail = detailsByMission.get(mid);
  if (detail) {
    detail.last_seq_id = nextSeq;
    detail.mission.last_seq_id = nextSeq;
  }
  return entry;
}

function findScopedDetail(
  detailsByMission: Map<string, SwarmMissionDetail>,
  a: Record<string, unknown>,
): SwarmMissionDetail {
  const ws = String(a.workspaceId ?? "").trim();
  const tenant = String(a.tenantId ?? "").trim();
  const missionId = String(a.missionId ?? "").trim();
  const detail = detailsByMission.get(missionId);
  if (
    !detail ||
    (ws && detail.mission.workspace_id !== ws) ||
    (tenant && detail.mission.tenant_id !== tenant)
  ) {
    throw new Error(`Mission not found: ${missionId}`);
  }
  return detail;
}

function extractSigmaBlocks(text: string): string[] {
  const found = new Set<string>();
  const re = /```(?:yaml|yml)[ \t]*\r?\n([\s\S]*?)```/gi;
  let match: RegExpExecArray | null;
  while ((match = re.exec(text)) !== null) {
    const trimmed = (match[1] ?? "").trim();
    if (trimmed) found.add(trimmed);
  }
  return Array.from(found);
}

export function buildSwarmV2Handlers(deps: SwarmV2PreviewDeps) {
  function resumeWithChannel(
    a: Record<string, unknown>,
    onEvent?: (evt: SwarmStreamEvent) => void,
  ): SwarmMission {
    deps.requireOperator("resume_swarm_mission");
    if (deps.isKillSwitchEngaged()) {
      throw new Error("Global AI Kill Switch is engaged. Disengage before resuming a swarm.");
    }
    const detail = findScopedDetail(deps.detailsByMission, a);
    const mission = detail.mission;
    mission.status = "running";
    mission.completed_at = null;
    mission.updated_at = new Date().toISOString();
    deps.runSimulatedMission(mission, onEvent);
    return structuredClone(mission);
  }

  return {
    resumeWithChannel,
    handlers: {
      resume_swarm_mission: (a: Record<string, unknown>) => {
        const ch = a.onEvent as { onmessage?: (evt: SwarmStreamEvent) => void } | undefined;
        return resumeWithChannel(a, (evt) => ch?.onmessage?.(evt));
      },
      get_swarm_events_since: (a: Record<string, unknown>): SwarmSequencedEvent[] => {
        const detail = findScopedDetail(deps.detailsByMission, a);
        const afterSeq = Number(a.afterSeqId ?? 0);
        const limitRaw = a.limit;
        const limit = typeof limitRaw === "number" && limitRaw > 0 ? limitRaw : 500;
        const log = deps.streamLogByMission.get(detail.mission.id) ?? [];
        return structuredClone(log.filter((e) => e.seq_id > afterSeq).slice(0, limit));
      },
      get_swarm_artifact: (a: Record<string, unknown>): SwarmArtifactRecord => {
        const ws = String(a.workspaceId ?? "").trim();
        const tenant = String(a.tenantId ?? "").trim();
        const artifactId = String(a.artifactId ?? "").trim();
        const artifact = deps.artifacts.get(artifactId);
        if (
          !artifact ||
          (ws && artifact.workspace_id !== ws) ||
          (tenant && artifact.tenant_id !== tenant)
        ) {
          throw new Error(`Artifact not found: ${artifactId}`);
        }
        return structuredClone(artifact);
      },
      format_swarm_closeout_handoff: (a: Record<string, unknown>): SwarmCloseoutHandoff => {
        const detail = findScopedDetail(deps.detailsByMission, a);
        const confirmedEvidence = detail.evidence.filter((e) => e.verdict === "confirmed");
        const entitySet = new Set<string>();
        for (const ev of confirmedEvidence) {
          for (const ent of ev.entities) entitySet.add(ent);
        }
        const confirmed_entities = Array.from(entitySet);
        const md =
          detail.mission.final_report_md?.trim() ||
          [
            `### Swarm Closeout: ${detail.mission.title}`,
            "",
            `Objective: ${detail.mission.objective}`,
            "",
            `Confirmed findings: ${confirmedEvidence.length} | Entities: ${confirmed_entities.join(", ") || "none"}`,
          ].join("\n");
        const sigma_rules = extractSigmaBlocks(md);
        return { closeout_markdown: md, sigma_rules, confirmed_entities };
      },
      post_swarm_summary_to_chat: (a: Record<string, unknown>): ChatMessage => {
        deps.requireOperator("post_swarm_summary_to_chat");
        const detail = findScopedDetail(deps.detailsByMission, a);
        const confirmedEntities = Array.from(
          new Set(
            detail.evidence
              .filter((e) => e.verdict === "confirmed")
              .flatMap((e) => e.entities),
          ),
        );
        return {
          id: `msg_swarm_${Date.now()}`,
          scope_type: detail.mission.scope_type,
          scope_id: detail.mission.scope_id,
          sub_id: detail.mission.sub_id || "default",
          tenant_id: detail.mission.tenant_id,
          role: "assistant",
          author: "SOCLens Swarm",
          content:
            detail.mission.final_report_md?.trim() ||
            `Swarm mission **${detail.mission.title}** finished (${detail.mission.status}).`,
          thinking_steps: [],
          tool_calls: [],
          matched_findings: confirmedEntities,
          created_at: new Date().toISOString(),
        };
      },
      propose_swarm_learnings: (a: Record<string, unknown>): LearningProposalCard => {
        deps.requireOperator("propose_swarm_learnings");
        const detail = findScopedDetail(deps.detailsByMission, a);
        const confirmedHyps = (detail.hypotheses ?? []).filter((h) => h.status === "confirmed");
        const items = confirmedHyps.map((h, idx) => ({
          proposal_id: `prop_${detail.mission.id}_${idx + 1}`,
          tenant_id: detail.mission.tenant_id,
          tenant_field: "tenant",
          tenant_scope: detail.mission.tenant_id === "global" ? "global" : "tenant",
          category: "triage_runbook",
          title: h.statement.slice(0, 72),
          lesson: `${h.statement} ${h.verifier_note}`.trim().slice(0, 500),
          rationale: `Derived from confirmed hypothesis ${h.id} in ${detail.mission.id}`,
          tags: ["swarm", h.kind],
          selected: true,
        }));
        return {
          status: "proposed",
          source_summary: `Swarm mission ${detail.mission.title}`,
          items,
          committed_ids: [],
        };
      },
    },
  };
}
