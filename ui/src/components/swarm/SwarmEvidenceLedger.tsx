import { useMemo, useState } from "react";
import { ArrowDownUp, CheckCircle2, HelpCircle, Network, XCircle } from "lucide-react";
import { ChatMarkdown } from "../chat/ChatMarkdown";
import { Badge } from "../ui/badge";
import { Button } from "../ui/button";
import { Card } from "../ui/card";
import { Input } from "../ui/input";
import type { SwarmEvidenceItem } from "../../types";

export interface SwarmEvidenceLedgerProps {
  evidence: SwarmEvidenceItem[];
  seedContext?: Record<string, unknown>;
  onOpenArtifact?: (artifactId: string) => void;
}

type SortKey = "confidence" | "source" | "verdict";
type VerdictFilter = "all" | "confirmed" | "disputed" | "inconclusive";

export function SwarmEvidenceLedger({
  evidence,
  seedContext,
  onOpenArtifact,
}: SwarmEvidenceLedgerProps) {
  const [verdictFilter, setVerdictFilter] = useState<VerdictFilter>("all");
  const [entityFilter, setEntityFilter] = useState<string>("");
  const [query, setQuery] = useState("");
  const [sortKey, setSortKey] = useState<SortKey>("confidence");
  const [sortDir, setSortDir] = useState<"asc" | "desc">("desc");
  const [expandedFindings, setExpandedFindings] = useState<Record<string, boolean>>({});

  function toggleSort(nextKey: SortKey) {
    if (sortKey === nextKey) {
      setSortDir((d) => (d === "asc" ? "desc" : "asc"));
    } else {
      setSortKey(nextKey);
      setSortDir("desc");
    }
  }

  const { graphNodes, graphEdges } = useMemo(() => {
    const counts = new Map<string, number>();
    const edgeMap = new Map<string, { source: string; target: string; relation: string; weight: number }>();

    function recordEdge(a: string, b: string, relation: string) {
      const left = a.trim();
      const right = b.trim();
      if (!left || !right || left === right) return;
      const [source, target] = left < right ? [left, right] : [right, left];
      const key = `${source}\u0000${target}`;
      const existing = edgeMap.get(key);
      if (existing) {
        existing.weight += 1;
      } else {
        edgeMap.set(key, { source, target, relation: relation || "co_occurs", weight: 1 });
      }
    }

    const rawSeedEdges = seedContext?.entity_edges;
    if (Array.isArray(rawSeedEdges)) {
      for (const raw of rawSeedEdges) {
        if (!raw || typeof raw !== "object") continue;
        const rec = raw as Record<string, unknown>;
        const src = String(rec.src ?? rec.source ?? rec.from ?? "").trim();
        const dst = String(rec.dst ?? rec.target ?? rec.to ?? "").trim();
        const rel = String(rec.rel_type ?? rec.relation ?? rec.label ?? "linked").trim();
        if (src && dst && src !== dst) {
          counts.set(src, (counts.get(src) ?? 0) + 1);
          counts.set(dst, (counts.get(dst) ?? 0) + 1);
          recordEdge(src, dst, rel);
        }
      }
    }

    for (const item of evidence) {
      const unique = Array.from(new Set(item.entities.map((e) => e.trim()).filter(Boolean)));
      for (const ent of unique) {
        counts.set(ent, (counts.get(ent) ?? 0) + 1);
      }
      for (let i = 0; i < unique.length; i += 1) {
        for (let j = i + 1; j < unique.length; j += 1) {
          recordEdge(unique[i], unique[j], item.source || "co_occurs");
        }
      }
    }

    const nodes = Array.from(counts.entries())
      .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
      .slice(0, 10)
      .map(([entity, count], idx, arr) => {
        const angle = (idx / Math.max(arr.length, 1)) * Math.PI * 2 - Math.PI / 2;
        const cx = 180 + Math.cos(angle) * 102;
        const cy = 95 + Math.sin(angle) * 64;
        return { entity, count, cx, cy };
      });
    const nodeIndex = new Map(nodes.map((n) => [n.entity, n]));
    const edges = Array.from(edgeMap.values()).filter(
      (e) => nodeIndex.has(e.source) && nodeIndex.has(e.target),
    );
    return { graphNodes: nodes, graphEdges: edges };
  }, [evidence, seedContext]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    const list = evidence.filter((item) => {
      const verdict = item.verdict ?? "inconclusive";
      if (verdictFilter !== "all" && verdict !== verdictFilter) return false;
      if (entityFilter && !item.entities.includes(entityFilter)) return false;
      if (
        q &&
        !item.summary.toLowerCase().includes(q) &&
        !item.source.toLowerCase().includes(q) &&
        !item.entities.some((e) => e.toLowerCase().includes(q))
      ) {
        return false;
      }
      return true;
    });

    list.sort((a, b) => {
      const mul = sortDir === "asc" ? 1 : -1;
      if (sortKey === "confidence") return (a.confidence - b.confidence) * mul;
      if (sortKey === "source") return a.source.localeCompare(b.source) * mul;
      return (a.verdict ?? "inconclusive").localeCompare(b.verdict ?? "inconclusive") * mul;
    });
    return list;
  }, [evidence, verdictFilter, entityFilter, query, sortKey, sortDir]);

  function getAriaSort(key: SortKey): "ascending" | "descending" | "none" {
    if (sortKey !== key) return "none";
    return sortDir === "asc" ? "ascending" : "descending";
  }

  function renderVerdictBadge(verdict: SwarmEvidenceItem["verdict"]) {
    const v = verdict ?? "inconclusive";
    if (v === "disputed") {
      return (
        <Badge variant="destructive" className="gap-1">
          <XCircle className="h-3 w-3" aria-hidden="true" />
          disputed
        </Badge>
      );
    }
    if (v === "inconclusive") {
      return (
        <Badge variant="warn" className="gap-1">
          <HelpCircle className="h-3 w-3" aria-hidden="true" />
          inconclusive
        </Badge>
      );
    }
    return (
      <Badge variant="ok" className="gap-1">
        <CheckCircle2 className="h-3 w-3" aria-hidden="true" />
        confirmed
      </Badge>
    );
  }

  return (
    <div className="grid grid-cols-1 gap-3 xl:grid-cols-3" data-testid="swarm-evidence-ledger">
      <Card className="space-y-3 border-border/70 bg-card p-4 xl:col-span-2">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-1.5">
            {(["all", "confirmed", "disputed", "inconclusive"] as const).map((v) => (
              <Button
                key={v}
                type="button"
                size="xs"
                variant={verdictFilter === v ? "default" : "secondary"}
                onClick={() => setVerdictFilter(v)}
              >
                {v === "all" ? "All Verdicts" : v}
              </Button>
            ))}
            {entityFilter && (
              <Button
                type="button"
                size="xs"
                variant="cyan"
                onClick={() => setEntityFilter("")}
              >
                Entity: {entityFilter} ×
              </Button>
            )}
          </div>
          <label className="w-56">
            <span className="sr-only">Filter evidence</span>
            <Input
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Filter evidence or IOC..."
              className="h-7 text-xs"
            />
          </label>
        </div>

        <div
          tabIndex={0}
          role="region"
          aria-label="Swarm Evidence Ledger"
          className="overflow-x-auto rounded-md border border-border/60"
        >
          <table className="w-full border-collapse text-left text-xs">
            <caption className="sr-only">
              Swarm Evidence and Counter-Hypothesis Verification Ledger
            </caption>
            <thead className="border-b border-border bg-bar text-[11px] uppercase tracking-wide text-muted-foreground">
              <tr>
                <th scope="col" aria-sort={getAriaSort("source")} className="px-3 py-2">
                  <button
                    type="button"
                    onClick={() => toggleSort("source")}
                    className="inline-flex items-center gap-1 font-semibold hover:text-bright"
                  >
                    Source
                    <ArrowDownUp className="h-3 w-3" aria-hidden="true" />
                  </button>
                </th>
                <th scope="col" className="px-3 py-2">Finding &amp; Entities</th>
                <th scope="col" aria-sort={getAriaSort("confidence")} className="px-3 py-2">
                  <button
                    type="button"
                    onClick={() => toggleSort("confidence")}
                    className="inline-flex items-center gap-1 font-semibold hover:text-bright"
                  >
                    Confidence
                    <ArrowDownUp className="h-3 w-3" aria-hidden="true" />
                  </button>
                </th>
                <th scope="col" aria-sort={getAriaSort("verdict")} className="px-3 py-2">
                  <button
                    type="button"
                    onClick={() => toggleSort("verdict")}
                    className="inline-flex items-center gap-1 font-semibold hover:text-bright"
                  >
                    @skeptic-verifier
                    <ArrowDownUp className="h-3 w-3" aria-hidden="true" />
                  </button>
                </th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border/50">
              {filtered.length === 0 ? (
                <tr>
                  <td colSpan={4} className="px-3 py-6 text-center text-muted-foreground">
                    No evidence items match the current filter.
                  </td>
                </tr>
              ) : (
                filtered.map((item, idx) => (
                  <tr
                    key={item.id}
                    className={`hover:bg-hover/40 ${idx >= 12 ? "sl-contain-pane" : ""}`}
                  >
                    <td className="whitespace-nowrap px-3 py-2 font-mono text-[11px] text-cyan-bright">
                      {item.source}
                    </td>
                    <td className="px-3 py-2 align-top">
                      {(() => {
                        const isLong = item.summary.length > 320;
                        const isExpanded = Boolean(expandedFindings[item.id]);
                        return (
                          <div>
                            <div className={isLong && !isExpanded ? "max-h-36 overflow-hidden" : undefined}>
                              <ChatMarkdown content={item.summary} />
                            </div>
                            {isLong && (
                              <button
                                type="button"
                                onClick={() =>
                                  setExpandedFindings((prev) => ({
                                    ...prev,
                                    [item.id]: !prev[item.id],
                                  }))
                                }
                                className="mt-1 text-[10.5px] font-medium text-cyan-bright hover:underline"
                              >
                                {isExpanded ? "Collapse" : "Expand finding"}
                              </button>
                            )}
                          </div>
                        );
                      })()}
                      {(item.entities.length > 0 || item.bisection_window || item.artifact_id) && (
                        <div className="mt-1 flex flex-wrap items-center gap-1">
                          {item.bisection_window && (
                            <Badge variant="purple" className="font-mono text-[10px]">
                              {item.bisection_window}
                            </Badge>
                          )}
                          {item.artifact_id && (
                            <button
                              type="button"
                              data-testid={`evidence-artifact-${item.artifact_id}`}
                              onClick={() => onOpenArtifact?.(item.artifact_id!)}
                              className="rounded border border-cyan/50 bg-cyan/10 px-1.5 py-0.5 font-mono text-[10px] font-medium text-cyan-bright hover:bg-cyan/20"
                            >
                              {item.artifact_id}
                            </button>
                          )}
                          {item.entities.map((ent) => (
                            <button
                              key={ent}
                              type="button"
                              onClick={() => setEntityFilter((cur) => (cur === ent ? "" : ent))}
                              className="rounded border border-border/60 bg-surface px-1.5 py-0.5 font-mono text-[10px] text-muted-foreground hover:border-cyan/60 hover:text-bright"
                            >
                              {ent}
                            </button>
                          ))}
                        </div>
                      )}
                    </td>
                    <td className="whitespace-nowrap px-3 py-2 font-mono text-bright">
                      {Math.round(item.confidence * 100)}%
                    </td>
                    <td className="whitespace-nowrap px-3 py-2">
                      {renderVerdictBadge(item.verdict)}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </Card>

      <Card className="space-y-3 border-border/70 bg-card p-4" data-testid="swarm-blast-radius">
        <div className="flex items-center justify-between gap-2">
          <div className="flex items-center gap-1.5">
            <Network className="h-4 w-4 text-cyan-bright" aria-hidden="true" />
            <h3 className="text-xs font-bold text-bright">Blast-Radius Entity Graph</h3>
          </div>
          <div className="flex items-center gap-1">
            <Badge variant="secondary">{graphNodes.length} entities</Badge>
            <Badge variant="outline">{graphEdges.length} edges</Badge>
          </div>
        </div>

        <svg
          viewBox="0 0 360 190"
          role="img"
          aria-label="Blast-Radius Entity Graph"
          className="h-48 w-full rounded border border-border/50 bg-deep/70"
        >
          {graphEdges.map((edge) => {
            const src = graphNodes.find((n) => n.entity === edge.source);
            const dst = graphNodes.find((n) => n.entity === edge.target);
            if (!src || !dst) return null;
            const highlighted = entityFilter === edge.source || entityFilter === edge.target;
            return (
              <line
                key={`${edge.source}-${edge.target}`}
                data-testid="entity-graph-edge"
                data-source={edge.source}
                data-target={edge.target}
                x1={src.cx}
                y1={src.cy}
                x2={dst.cx}
                y2={dst.cy}
                stroke={highlighted ? "#549cff" : "#39c5cf"}
                strokeOpacity={highlighted ? 0.95 : 0.5}
                strokeWidth={Math.min(3, 1.2 + (edge.weight - 1) * 0.5)}
              >
                <title>{`${edge.source} <-> ${edge.target} (${edge.relation}, x${edge.weight})`}</title>
              </line>
            );
          })}
          {graphNodes.map((node) => {
            const selected = entityFilter === node.entity;
            return (
              <g key={node.entity}>
                <circle
                  cx={node.cx}
                  cy={node.cy}
                  r={selected ? 14 : 11}
                  fill={selected ? "rgba(84, 156, 255, 0.35)" : "rgba(21, 30, 49, 0.95)"}
                  stroke={selected ? "#6eb0ff" : "#5772a3"}
                  strokeWidth="1.5"
                />
                <text
                  x={node.cx}
                  y={node.cy + 22}
                  textAnchor="middle"
                  fill="#9fb2d6"
                  fontSize="8.5"
                >
                  {node.entity.length > 18 ? `${node.entity.slice(0, 16)}…` : node.entity}
                </text>
              </g>
            );
          })}
        </svg>

        <div className="flex flex-wrap gap-1.5">
          {graphNodes.map((n) => (
            <Button
              key={n.entity}
              type="button"
              size="xs"
              variant={entityFilter === n.entity ? "cyan" : "secondary"}
              onClick={() => setEntityFilter((cur) => (cur === n.entity ? "" : n.entity))}
            >
              {n.entity} ({n.count})
            </Button>
          ))}
        </div>
      </Card>
    </div>
  );
}
