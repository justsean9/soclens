import type {
  SwarmBoardEvent,
  SwarmEvidenceItem,
  SwarmMissionDetail,
  SwarmPlanMessage,
  SwarmWorkerState,
} from "../../types";

export const INITIAL_COORDINATOR_MESSAGE: SwarmPlanMessage = {
  role: "assistant",
  content:
    "I'm the Swarm Coordinator. Tell me what you want to investigate — I'll draft a plan using your enabled integrations and accessible models, run the Swarm once you approve, and report the verified findings right here.",
};

export interface SwarmMissionSession {
  planMessages: SwarmPlanMessage[];
  workers: SwarmWorkerState[];
  events: SwarmBoardEvent[];
  evidence: SwarmEvidenceItem[];
}

export function createEmptySession(
  planMessages: SwarmPlanMessage[] = [INITIAL_COORDINATOR_MESSAGE],
): SwarmMissionSession {
  return {
    planMessages,
    workers: [],
    events: [],
    evidence: [],
  };
}

export function toConciseStatus(text: string, maxLen = 110): string {
  const cleaned = text
    .replace(/^[#*\s`>-]+/gm, "")
    .replace(/[*`]+/g, "")
    .replace(/\s+/g, " ")
    .trim();
  if (cleaned.length <= maxLen) return cleaned;
  return `${cleaned.slice(0, Math.max(0, maxLen - 1)).trimEnd()}…`;
}

export function hydrateMessagesFromDetail(detail: SwarmMissionDetail): SwarmPlanMessage[] {
  const verification = [...(detail.events ?? [])]
    .reverse()
    .find((e) => e.event_kind === "verification");
  const workerLines = (detail.workers ?? [])
    .filter((w) => w.output_summary.trim())
    .map((w) => `**${w.name}**: ${w.output_summary.trim()}`)
    .join("\n\n");
  const summaryContent =
    verification?.content?.trim() ||
    workerLines ||
    `Mission **${detail.mission.title}** (${detail.mission.status}).`;

  return [
    {
      role: "user",
      content: detail.mission.objective || detail.mission.title,
      timestamp: detail.mission.created_at,
    },
    {
      role: "assistant",
      content: summaryContent,
      timestamp: detail.mission.completed_at ?? detail.mission.updated_at,
    },
  ];
}

export function dedupeAppendEvent(
  events: SwarmBoardEvent[],
  evt: SwarmBoardEvent,
): SwarmBoardEvent[] {
  if (events.some((e) => e.id === evt.id)) return events;
  return [...events, evt];
}

export function dedupeAppendEvidence(
  existing: SwarmEvidenceItem[],
  incoming: SwarmEvidenceItem[],
): SwarmEvidenceItem[] {
  if (incoming.length === 0) return existing;
  const seen = new Set(existing.map((e) => e.id));
  const fresh = incoming.filter((e) => !seen.has(e.id));
  return fresh.length > 0 ? [...existing, ...fresh] : existing;
}
