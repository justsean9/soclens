import { useEffect, useMemo, useState } from "react";
import { Clock, Copy, ExternalLink, Network, Radar, Sparkles, ZoomIn, ZoomOut } from "lucide-react";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Card } from "../../components/ui/card";
import { useSafeTimeout } from "../../hooks/useSafeTimeout";
import {
  buildAttackGraphAndTimeline,
  defangIndicator,
  type AttackGraphNode,
} from "../../lib/attackGraph";
import { copyTextSafely } from "../../lib/clipboard";
import {
  formatHumanTimestamp,
  formatRelativeTimestamp,
  toIsoTimestamp,
} from "../../lib/queueFormatters";
import type { AlertQueueItem } from "../../types";

export interface AttackGraphTimelineTabProps {
  alert: AlertQueueItem;
  similarAlerts: AlertQueueItem[];
  timezone?: string | null;
  onPivotToHunt: (query: string) => Promise<void>;
  onPivotToOsint?: (indicator: string) => void;
  onSelectSimilarAlert: (alert: AlertQueueItem) => void;
}

const NODE_COLORS: Record<AttackGraphNode["kind"], string> = {
  alert: "var(--danger)",
  related_alert: "var(--warn)",
  host: "var(--cyan)",
  user: "var(--purple)",
  service_account: "var(--accent-bright)",
  process: "var(--warn-bright)",
  change_ticket: "var(--ok)",
  ip: "var(--accent)",
  domain: "var(--accent-soft)",
  hash: "var(--ok-bright)",
  mitre: "var(--sev-high)",
};

export function AttackGraphTimelineTab({
  alert,
  similarAlerts,
  timezone,
  onPivotToHunt,
  onPivotToOsint,
  onSelectSimilarAlert,
}: AttackGraphTimelineTabProps) {
  const { nodes, edges, timeline, truncatedEntities } = useMemo(
    () => buildAttackGraphAndTimeline(alert, similarAlerts),
    [alert, similarAlerts],
  );
  const [selectedId, setSelectedId] = useState<string>(nodes[0]?.id ?? "");
  const [zoom, setZoom] = useState<number>(1);
  const [copiedMsg, setCopiedMsg] = useState<string | null>(null);
  const scheduleTimeout = useSafeTimeout();

  useEffect(() => {
    setSelectedId(nodes[0]?.id ?? "");
  }, [alert.id]);

  const nodeMap = useMemo(() => new Map(nodes.map((n) => [n.id, n])), [nodes]);
  const selected = nodeMap.get(selectedId) ?? nodes[0] ?? null;

  const graphBounds = useMemo(() => {
    if (nodes.length === 0) return { minX: 0, minY: 0, width: 680, height: 380 };
    const pad = 48;
    let minX = Infinity;
    let maxX = -Infinity;
    let minY = Infinity;
    let maxY = -Infinity;
    for (const n of nodes) {
      if (n.x < minX) minX = n.x;
      if (n.x > maxX) maxX = n.x;
      if (n.y < minY) minY = n.y;
      if (n.y > maxY) maxY = n.y;
    }
    const minXPad = Math.floor(minX - pad);
    const minYPad = Math.floor(minY - pad);
    const width = Math.max(240, Math.ceil(maxX - minX + pad * 2));
    const height = Math.max(180, Math.ceil(maxY - minY + pad * 2));
    return { minX: minXPad, minY: minYPad, width, height };
  }, [nodes]);

  async function handleCopyDefanged(val: string) {
    const defanged = defangIndicator(val);
    const ok = await copyTextSafely(defanged);
    setCopiedMsg(ok ? `Copied defanged: ${defanged}` : "Clipboard copy failed");
    scheduleTimeout(() => setCopiedMsg(null), 2000);
  }

  return (
    <div className="space-y-3" data-testid="attack-graph-timeline-tab">
      <Card className="space-y-2 p-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Network className="h-4 w-4 text-cyan-bright" />
            <span className="text-xs font-semibold text-bright">
              Entity &amp; Attack Relationship Graph ({nodes.length} nodes · {edges.length} edges)
            </span>
            {truncatedEntities > 0 && (
              <Badge variant="meta" className="text-[0.625rem]">
                +{truncatedEntities} capped
              </Badge>
            )}
          </div>
          <div className="flex items-center gap-1">
            <Button
              type="button"
              size="xs"
              variant="outline"
              aria-label="Zoom out graph"
              onClick={() => setZoom((z) => Math.max(0.6, Number((z - 0.15).toFixed(2))))}
            >
              <ZoomOut className="h-3 w-3" />
            </Button>
            <Button
              type="button"
              size="xs"
              variant="outline"
              aria-label="Reset graph zoom"
              onClick={() => setZoom(1)}
            >
              {Math.round(zoom * 100)}%
            </Button>
            <Button
              type="button"
              size="xs"
              variant="outline"
              aria-label="Zoom in graph"
              onClick={() => setZoom((z) => Math.min(1.8, Number((z + 0.15).toFixed(2))))}
            >
              <ZoomIn className="h-3 w-3" />
            </Button>
          </div>
        </div>

        <div className="h-72 overflow-auto rounded border border-border/60 bg-deep">
          <svg
            viewBox={`${graphBounds.minX} ${graphBounds.minY} ${graphBounds.width} ${graphBounds.height}`}
            preserveAspectRatio="xMidYMid meet"
            style={
              zoom === 1
                ? { width: "100%", height: "100%" }
                : { width: `${Math.round(zoom * 100)}%`, height: `${Math.round(zoom * 100)}%` }
            }
            className="mx-auto block select-none"
            role="group"
            aria-label="Alert entity relationship graph"
          >
            <defs>
              <marker
                id="sl-graph-arrow"
                viewBox="0 0 10 10"
                refX="8"
                refY="5"
                markerWidth="5"
                markerHeight="5"
                orient="auto-start-reverse"
              >
                <path d="M 0 1.5 L 9 5 L 0 8.5 z" fill="var(--border-strong)" />
              </marker>
            </defs>
            {edges.map((e) => {
              const from = nodeMap.get(e.from);
              const to = nodeMap.get(e.to);
              if (!from || !to) return null;
              const dx = to.x - from.x;
              const dy = to.y - from.y;
              const dist = Math.hypot(dx, dy) || 1;
              const targetR = to.kind === "alert" ? 22 : 16;
              const x2 = dist > targetR ? to.x - (dx / dist) * targetR : to.x;
              const y2 = dist > targetR ? to.y - (dy / dist) * targetR : to.y;
              return (
                <g key={e.id}>
                  <line
                    x1={from.x}
                    y1={from.y}
                    x2={x2}
                    y2={y2}
                    stroke="var(--border-strong)"
                    strokeWidth={1.3}
                    strokeDasharray={e.label === "correlated" ? "4 3" : undefined}
                    markerEnd="url(#sl-graph-arrow)"
                  />
                </g>
              );
            })}

            {nodes.map((n) => {
              const isSelected = selected?.id === n.id;
              const fill = NODE_COLORS[n.kind];
              return (
                <g
                  key={n.id}
                  transform={`translate(${n.x},${n.y})`}
                  onClick={() => setSelectedId(n.id)}
                  className="cursor-pointer"
                  role="button"
                  tabIndex={0}
                  aria-label={`${n.kind}: ${n.label}`}
                  onKeyDown={(ev) => {
                    if (ev.key === "Enter" || ev.key === " ") {
                      ev.preventDefault();
                      setSelectedId(n.id);
                    }
                  }}
                >
                  <title>{n.label}</title>
                  <circle
                    r={n.kind === "alert" ? 20 : 14}
                    fill="var(--bg-surface)"
                    stroke={fill}
                    strokeWidth={isSelected ? 3 : 1.75}
                  />
                  <text
                    y={n.kind === "alert" ? 33 : 26}
                    textAnchor="middle"
                    fill="var(--text-bright)"
                    fontSize="10"
                    fontFamily="var(--font-mono)"
                  >
                    {n.label}
                  </text>
                </g>
              );
            })}
          </svg>
        </div>

        {selected && (
          <div className="flex flex-wrap items-center justify-between gap-2 rounded border border-border/50 bg-surface px-3 py-2 text-xs">
            <div className="min-w-0">
              <div className="flex items-center gap-1.5">
                <Badge variant="cyan" className="text-[0.59375rem] uppercase">
                  {selected.kind}
                </Badge>
                <strong className="truncate text-bright">{selected.label}</strong>
              </div>
              {selected.sublabel && (
                <div className="text-[0.65625rem] text-muted-foreground">{selected.sublabel}</div>
              )}
              {copiedMsg && <div className="text-[0.65625rem] text-ok-bright">{copiedMsg}</div>}
            </div>
            <div className="flex flex-wrap items-center gap-1.5">
              {selected.iocValue && (
                <>
                  <Button
                    type="button"
                    size="xs"
                    variant="outline"
                    onClick={() => handleCopyDefanged(selected.iocValue!)}
                  >
                    <Copy className="mr-1 h-3 w-3" />
                    Copy Defanged
                  </Button>
                  {onPivotToOsint && selected.kind !== "mitre" && (
                    <Button
                      type="button"
                      size="xs"
                      variant="outline"
                      onClick={() => onPivotToOsint(selected.iocValue!)}
                    >
                      <Radar className="mr-1 h-3 w-3 text-cyan-bright" />
                      OSINT Lookup
                    </Button>
                  )}
                  <Button
                    type="button"
                    size="xs"
                    variant="outline"
                    onClick={() =>
                      void onPivotToHunt(
                        `Investigate ${selected.kind} "${selected.iocValue}" observed in alert "${alert.title}"`,
                      )
                    }
                  >
                    <Sparkles className="mr-1 h-3 w-3 text-accent-bright" />
                    Pivot to Hunt
                  </Button>
                </>
              )}
              {selected.kind === "related_alert" && selected.alertId && (
                <Button
                  type="button"
                  size="xs"
                  variant="outline"
                  onClick={() => {
                    const hit = similarAlerts.find((s) => s.id === selected.alertId);
                    if (hit) onSelectSimilarAlert(hit);
                  }}
                >
                  <ExternalLink className="mr-1 h-3 w-3" />
                  Open Alert
                </Button>
              )}
            </div>
          </div>
        )}
      </Card>

      <Card className="space-y-2 p-3">
        <div className="flex items-center gap-2 text-xs font-semibold text-bright">
          <Clock className="h-3.5 w-3.5 text-accent-bright" />
          <span>Unified Incident Timeline ({timeline.length} events)</span>
        </div>
        <div className="max-h-56 space-y-1.5 overflow-y-auto pr-1">
          {timeline.map((ev) => {
            const iso = toIsoTimestamp(ev.timestamp);
            const humanTs = formatHumanTimestamp(ev.timestamp, timezone);
            const relTs = formatRelativeTimestamp(ev.timestamp);
            return (
              <div
                key={ev.id}
                className="flex items-start gap-2 rounded border border-border/40 bg-surface px-2.5 py-2 text-[0.6875rem]"
              >
                {iso ? (
                  <time
                    dateTime={iso}
                    title={`${iso} (${relTs})`}
                    className="shrink-0 font-mono text-[0.625rem] text-dim"
                  >
                    {humanTs}
                  </time>
                ) : (
                  <span className="shrink-0 font-mono text-[0.625rem] text-dim">
                    {ev.timestamp}
                  </span>
                )}
                <div className="min-w-0 flex-1">
                  <div className="font-semibold text-bright">{ev.title}</div>
                  <div className="line-clamp-2 text-muted-foreground">{ev.detail}</div>
                </div>
              </div>
            );
          })}
        </div>
      </Card>
    </div>
  );
}
