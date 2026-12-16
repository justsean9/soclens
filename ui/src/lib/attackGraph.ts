import type { AlertQueueItem } from "../types";

export type GraphNodeKind =
  | "alert"
  | "related_alert"
  | "host"
  | "user"
  | "service_account"
  | "process"
  | "change_ticket"
  | "ip"
  | "domain"
  | "hash"
  | "mitre";

export interface AttackGraphNode {
  id: string;
  kind: GraphNodeKind;
  label: string;
  sublabel?: string;
  x: number;
  y: number;
  alertId?: string;
  iocValue?: string;
}

export interface AttackGraphEdge {
  id: string;
  from: string;
  to: string;
  label: string;
}

export interface TimelineEventItem {
  id: string;
  timestamp: string;
  kind: "alert_created" | "correlated_alert" | "ai_triage" | "analyst_note";
  title: string;
  detail: string;
  severity?: string;
}

export interface AttackGraphAndTimeline {
  nodes: AttackGraphNode[];
  edges: AttackGraphEdge[];
  timeline: TimelineEventItem[];
  truncatedEntities: number;
}

const MAX_NODES = 64;
const MAX_EDGES = 128;
const MAX_TIMELINE = 100;

export function defangIndicator(raw: string): string {
  return raw
    .replace(/\bhttps:\/\//gi, "hxxps://")
    .replace(/\bhttp:\/\//gi, "hxxp://")
    .replace(/\./g, "[.]")
    .replace(/@/g, "[@]");
}

function classifyEntity(raw: string): Exclude<GraphNodeKind, "alert" | "related_alert"> {
  const v = raw.trim();
  const low = v.toLowerCase();
  if (/^T\d{4}(?:\.\d{3})?$/i.test(v)) return "mitre";
  if (/^(?:CHG\d{4,}|SIR\d{4,}|INC\d{4,}|RITM\d{4,}|SEC-\d{2,})$/i.test(v)) return "change_ticket";
  if (/\.(?:exe|dll|ps1|bat|cmd|vbs|msi|sys|sh)$/i.test(v)) return "process";
  if (/^(?:svc[-_][a-z0-9._-]+|[a-z0-9._-]+_svc)$/i.test(v)) return "service_account";
  if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(v)) return "ip";
  if (/^[0-9a-f]{32,64}$/i.test(v)) return "hash";
  if (v.includes("@") || (!v.includes(".") && (v.includes("\\") || /^[a-z0-9._-]+$/i.test(v)))) {
    return "user";
  }
  if (low.startsWith("ws-") || low.startsWith("srv-") || low.startsWith("dc-") || low.includes("wks") || low.endsWith(".corp.example") || low.endsWith(".local")) {
    return "host";
  }
  if (v.includes(".")) return "domain";
  return "host";
}

function extractMitreFromAlert(alert: AlertQueueItem): string[] {
  const text = `${alert.title} ${alert.summary} ${JSON.stringify(alert.raw_json ?? {})}`;
  const matches = text.match(/\bT\d{4}(?:\.\d{3})?\b/gi) ?? [];
  return Array.from(new Set(matches.map((m) => m.toUpperCase()))).slice(0, 12);
}

export function buildAttackGraphAndTimeline(
  alert: AlertQueueItem,
  similarAlerts: AlertQueueItem[] = [],
): AttackGraphAndTimeline {
  const nodes: AttackGraphNode[] = [];
  const edges: AttackGraphEdge[] = [];
  const seen = new Map<string, AttackGraphNode>();

  const rootNode: AttackGraphNode = {
    id: `alert:${alert.id}`,
    kind: "alert",
    label: alert.title.length > 32 ? `${alert.title.slice(0, 31)}…` : alert.title,
    sublabel: `${alert.source} · ${alert.severity.toUpperCase()}`,
    x: 340,
    y: 190,
    alertId: alert.id,
  };
  nodes.push(rootNode);
  seen.set(rootNode.id, rootNode);

  const entityCandidates: Array<{ kind: GraphNodeKind; value: string }> = [];
  for (const ent of alert.entities ?? []) {
    const clean = ent.trim();
    if (clean) entityCandidates.push({ kind: classifyEntity(clean), value: clean });
  }
  for (const tech of extractMitreFromAlert(alert)) {
    entityCandidates.push({ kind: "mitre", value: tech });
  }

  // Deduplicate case-insensitively
  const uniqueEntities: Array<{ kind: GraphNodeKind; value: string }> = [];
  const entSeen = new Set<string>();
  for (const c of entityCandidates) {
    const key = `${c.kind}:${c.value.toLowerCase()}`;
    if (!entSeen.has(key)) {
      entSeen.add(key);
      uniqueEntities.push(c);
    }
  }

  const cappedSimilar = similarAlerts.slice(0, 6);
  const maxEntityNodes = MAX_NODES - 1 - cappedSimilar.length;
  const cappedEntities = uniqueEntities.slice(0, Math.max(0, maxEntityNodes));
  const truncatedEntities = Math.max(0, uniqueEntities.length - cappedEntities.length);

  cappedEntities.forEach((ent, idx) => {
    if (nodes.length >= MAX_NODES || edges.length >= MAX_EDGES) return;
    const angle = ((idx + 0.5) / Math.max(cappedEntities.length, 1)) * Math.PI * 1.4 - Math.PI * 0.7;
    const radius = 155 + (idx % 2) * 32;
    const node: AttackGraphNode = {
      id: `${ent.kind}:${ent.value.toLowerCase()}`,
      kind: ent.kind,
      label: ent.value.slice(0, 32),
      sublabel: ent.kind.toUpperCase(),
      x: Math.round(340 - Math.cos(angle) * radius),
      y: Math.round(190 + Math.sin(angle) * radius * 0.85),
      iocValue: ent.value,
    };
    nodes.push(node);
    seen.set(node.id, node);
    edges.push({
      id: `e:${rootNode.id}->${node.id}`,
      from: rootNode.id,
      to: node.id,
      label: ent.kind === "mitre" ? "technique" : "observed",
    });
  });

  const relatedStep = Math.min(54, Math.floor(280 / Math.max(1, cappedSimilar.length)));
  cappedSimilar.forEach((sim, idx) => {
    if (nodes.length >= MAX_NODES || edges.length >= MAX_EDGES) return;
    const simId = `related:${sim.id}`;
    const simNode: AttackGraphNode = {
      id: simId,
      kind: "related_alert",
      label: sim.title.length > 22 ? `${sim.title.slice(0, 21)}…` : sim.title,
      sublabel: `${sim.source} · ${sim.severity}`,
      x: 530,
      y: 54 + idx * relatedStep,
      alertId: sim.id,
    };
    nodes.push(simNode);
    seen.set(simId, simNode);
    edges.push({
      id: `e:${rootNode.id}->${simId}`,
      from: rootNode.id,
      to: simId,
      label: "correlated",
    });
  });

  // Chronological timeline
  const timeline: TimelineEventItem[] = [
    {
      id: `tl-alert-${alert.id}`,
      timestamp: alert.occurred_at,
      kind: "alert_created",
      title: `Alert Triggered (${alert.source})`,
      detail: alert.title,
      severity: alert.severity,
    },
  ];

  if (alert.ai_triage) {
    timeline.push({
      id: `tl-ai-${alert.id}`,
      timestamp: alert.updated_at || alert.occurred_at,
      kind: "ai_triage",
      title: `AI Triage Verdict: ${alert.ai_triage.verdict} (${alert.ai_triage.confidence}%)`,
      detail: alert.ai_triage.executive_summary,
      severity: alert.severity,
    });
  }

  for (const n of alert.notes ?? []) {
    timeline.push({
      id: `tl-note-${n.id}`,
      timestamp: n.created_at,
      kind: "analyst_note",
      title: `Analyst Note (${n.author})`,
      detail: n.text,
    });
  }

  for (const sim of similarAlerts.slice(0, 15)) {
    timeline.push({
      id: `tl-sim-${sim.id}`,
      timestamp: sim.occurred_at,
      kind: "correlated_alert",
      title: `Correlated Alert (${sim.source})`,
      detail: sim.title,
      severity: sim.severity,
    });
  }

  timeline.sort((a, b) => Date.parse(a.timestamp) - Date.parse(b.timestamp));

  return {
    nodes,
    edges,
    timeline: timeline.slice(0, MAX_TIMELINE),
    truncatedEntities,
  };
}
