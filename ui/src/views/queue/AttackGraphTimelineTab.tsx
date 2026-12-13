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
import type { AlertQueueItem } from "../../types";

export interface AttackGraphTimelineTabProps {
  alert: AlertQueueItem;
  similarAlerts: AlertQueueItem[];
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

        <div className="max-h-72 overflow-auto rounded border border-border/60 bg-deep">
          <svg
            viewBox="0 0 680 380"
            width={Math.round(680 * zoom)}
            height={Math.round(380 * zoom)}
            className="mx-auto block select-none"
            role="group"
            aria-label="Alert entity relationship graph"
          >
            {edges.map((e) => {
              const from = nodeMap.get(e.from);
              const to = nodeMap.get(e.to);
              if (!from || !to) return null;
              return (
                <g key={e.id}>
                  <line
                    x1={from.x}
                    y1={from.y}
                    x2={to.x}
                    y2={to.y}
                    stroke="var(--border-strong)"
                    strokeWidth={1.3}
                    strokeDasharray={e.label === "correlated" ? "4 3" : undefined}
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
          {timeline.map((ev) => (
            <div
              key={ev.id}
              className="flex items-start gap-2 rounded border border-border/40 bg-surface px-2.5 py-2 text-[0.6875rem]"
            >
              <span className="shrink-0 font-mono text-[0.625rem] text-dim">
                {ev.timestamp.slice(0, 19).replace("T", " ")}
              </span>
              <div className="min-w-0 flex-1">
                <div className="font-semibold text-bright">{ev.title}</div>
                <div className="line-clamp-2 text-muted-foreground">{ev.detail}</div>
              </div>
            </div>
          ))}
        </div>
      </Card>
    </div>
  );
}
