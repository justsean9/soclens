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
}

type SortKey = "confidence" | "source" | "verdict";
type VerdictFilter = "all" | "confirmed" | "disputed" | "inconclusive";

export function SwarmEvidenceLedger({ evidence }: SwarmEvidenceLedgerProps) {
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

  const graphNodes = useMemo(() => {
    const counts = new Map<string, number>();
    for (const item of evidence) {
      for (const ent of item.entities) {
        counts.set(ent, (counts.get(ent) ?? 0) + 1);
      }
    }
    return Array.from(counts.entries())
      .slice(0, 8)
      .map(([entity, count], idx, arr) => {
        const angle = (idx / Math.max(arr.length, 1)) * Math.PI * 2;
        const cx = 180 + Math.cos(angle) * 95;
        const cy = 95 + Math.sin(angle) * 62;
        return { entity, count, cx, cy };
      });
  }, [evidence]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    const list = evidence.filter((item) => {
      const verdict = item.verdict ?? "confirmed";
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
      return (a.verdict ?? "confirmed").localeCompare(b.verdict ?? "confirmed") * mul;
    });
    return list;
  }, [evidence, verdictFilter, entityFilter, query, sortKey, sortDir]);

  function getAriaSort(key: SortKey): "ascending" | "descending" | "none" {
    if (sortKey !== key) return "none";
    return sortDir === "asc" ? "ascending" : "descending";
  }

  function renderVerdictBadge(verdict: SwarmEvidenceItem["verdict"]) {
    const v = verdict ?? "confirmed";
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
                filtered.map((item) => (
                  <tr key={item.id} className="hover:bg-hover/40">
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
                      {item.entities.length > 0 && (
                        <div className="mt-1 flex flex-wrap gap-1">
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
          <Badge variant="secondary">{graphNodes.length} entities</Badge>
        </div>

        <svg
          viewBox="0 0 360 190"
          role="img"
          aria-label="Blast-Radius Entity Graph"
          className="h-48 w-full rounded border border-border/50 bg-deep/70"
        >
          <circle cx="180" cy="95" r="20" fill="rgba(57, 197, 207, 0.22)" stroke="#39c5cf" strokeWidth="1.5" />
          <text x="180" y="99" textAnchor="middle" fill="#e6edf7" fontSize="9" fontWeight="bold">
            SWARM
          </text>
          {graphNodes.map((node) => {
            const selected = entityFilter === node.entity;
            return (
              <g key={node.entity}>
                <line
                  x1="180"
                  y1="95"
                  x2={node.cx}
                  y2={node.cy}
                  stroke={selected ? "#549cff" : "#273655"}
                  strokeWidth={selected ? "2" : "1.2"}
                />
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
