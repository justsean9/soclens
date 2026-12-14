import { useEffect, useMemo, useRef, useState } from "react";
import {
  getEphemeralUiState,
  loadWorkspaceUiState,
  saveWorkspaceUiStatePatch,
  updateEphemeralUiState,
} from "../../lib/workspaceUiState";
import { AlertTriangle, Grid3X3, Search, ShieldCheck, Sparkles, X } from "lucide-react";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Card } from "../../components/ui/card";
import { Input } from "../../components/ui/input";
import { Tabs, TabsList, TabsTrigger } from "../../components/ui/tabs";
import { soclensApi } from "../../ipc/client";
import {
  buildMitreHeatmap,
  MITRE_ENTERPRISE_MATRIX,
  type TechniqueHeatmapCell,
} from "../../lib/mitreMatrixData";
import type { AlertQueueItem, SigmaLibraryEntry } from "../../types";

export interface MitreAttackHeatmapPanelProps {
  queueItems: AlertQueueItem[];
  onOpenAlert?: (alertId: string) => void;
  onPivotToHunt?: (prompt: string) => void;
}

export function MitreAttackHeatmapPanel({
  queueItems,
  onOpenAlert,
  onPivotToHunt,
}: MitreAttackHeatmapPanelProps) {
  const savedToolsRef = useRef(loadWorkspaceUiState().tools);
  const [mode, setMode] = useState<"combined" | "activity" | "sigma">(() => savedToolsRef.current.attackMode);
  const [query, setQuery] = useState(() => getEphemeralUiState().attackSearch);
  const [sigmaLibrary, setSigmaLibrary] = useState<SigmaLibraryEntry[]>([]);
  const [selectedId, setSelectedId] = useState<string>(() => savedToolsRef.current.attackSelectedId);
  const [activeOnly, setActiveOnly] = useState(false);
  const mountedRef = useRef(false);

  useEffect(() => {
    if (!mountedRef.current) {
      mountedRef.current = true;
      return;
    }
    saveWorkspaceUiStatePatch("tools", { attackMode: mode, attackSelectedId: selectedId });
  }, [mode, selectedId]);

  useEffect(() => {
    updateEphemeralUiState({ attackSearch: query });
  }, [query]);

  useEffect(() => {
    void soclensApi
      .listSigmaLibrary()
      .then((list) => setSigmaLibrary(Array.isArray(list) ? list : []))
      .catch(() => {});
  }, []);

  const heatmap = useMemo(
    () => buildMitreHeatmap(queueItems, sigmaLibrary),
    [queueItems, sigmaLibrary],
  );

  const selectedCell: TechniqueHeatmapCell | null = heatmap.cellsById[selectedId] ?? null;
  const q = query.trim().toLowerCase();

  function cellToneClass(cell: TechniqueHeatmapCell): string {
    const hasAlerts = cell.alertHits.length > 0;
    const hasSigma = cell.sigmaRules.length > 0;
    if (mode === "activity") {
      if (!hasAlerts) return "border-border/75 bg-card/80 text-foreground/85 hover:border-border hover:bg-accent/40";
      return cell.peakSeverity === "critical"
        ? "border-destructive bg-destructive/20 text-bright"
        : "border-warn bg-warn/20 text-bright";
    }
    if (mode === "sigma") {
      return hasSigma
        ? "border-ok bg-ok/20 text-bright"
        : "border-border/75 bg-card/80 text-foreground/85 hover:border-border hover:bg-accent/40";
    }
    if (hasAlerts && !hasSigma) return "border-destructive bg-destructive/20 text-bright";
    if (hasAlerts && hasSigma) return "border-cyan bg-cyan/20 text-bright";
    if (hasSigma) return "border-ok/70 bg-ok/15 text-bright";
    return "border-border/75 bg-card/80 text-foreground/85 hover:border-border hover:bg-accent/40";
  }

  const visibleColumns = useMemo(() => {
    return MITRE_ENTERPRISE_MATRIX.map((col) => {
      const techniques = col.techniques.filter((t) => {
        if (activeOnly) {
          const cell = heatmap.cellsById[t.id];
          if (!cell || (cell.alertHits.length === 0 && cell.sigmaRules.length === 0)) {
            return false;
          }
        }
        if (q) {
          return t.id.toLowerCase().includes(q) || t.name.toLowerCase().includes(q);
        }
        return true;
      });
      return { ...col, filteredTechniques: techniques };
    }).filter((col) => {
      if (q) return col.filteredTechniques.length > 0;
      if (activeOnly) return col.filteredTechniques.length > 0;
      return true;
    });
  }, [activeOnly, heatmap.cellsById, q]);

  const gridColsClass =
    visibleColumns.length >= 5
      ? "grid flex-1 grid-flow-col auto-cols-[minmax(122px,1fr)] gap-1.5 xl:gap-2"
      : "grid flex-1 grid-flow-col auto-cols-[minmax(200px,340px)] gap-2";

  return (
    <div className="flex min-h-full flex-1 flex-col gap-3" data-testid="mitre-attack-heatmap-panel">
      <Card className="shrink-0 space-y-2 p-3">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-2">
            <Grid3X3 className="h-4 w-4 text-cyan-bright" aria-hidden="true" />
            <span className="text-xs font-semibold text-bright">
              MITRE ATT&amp;CK® Enterprise Coverage &amp; Activity Heatmap
            </span>
            <Badge variant="cyan" className="text-[0.625rem]">
              Observed: {heatmap.observedCount}
            </Badge>
            <Badge variant="ok" className="text-[0.625rem]">
              Sigma Covered: {heatmap.sigmaCoveredCount}
            </Badge>
            <Badge variant={heatmap.activeGapCount > 0 ? "destructive" : "meta"} className="text-[0.625rem]">
              Active Gaps: {heatmap.activeGapCount}
            </Badge>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <Tabs value={mode} onValueChange={(v) => setMode(v as typeof mode)}>
              <TabsList>
                <TabsTrigger value="combined">Combined &amp; Gaps</TabsTrigger>
                <TabsTrigger value="activity">Queue Activity</TabsTrigger>
                <TabsTrigger value="sigma">Sigma Coverage</TabsTrigger>
              </TabsList>
            </Tabs>
            <Button
              type="button"
              size="xs"
              variant={activeOnly ? "default" : "outline"}
              aria-pressed={activeOnly}
              onClick={() => setActiveOnly((prev) => !prev)}
              data-testid="mitre-active-only-toggle"
            >
              Active / Covered Only
            </Button>
            <div className="relative">
              <Search className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-dim" aria-hidden="true" />
              <Input
                aria-label="Filter MITRE techniques"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Filter T-ID or technique..."
                className="h-8 w-52 pl-8 pr-7 text-xs xl:w-64"
              />
              {query && (
                <button
                  type="button"
                  aria-label="Clear technique filter"
                  onClick={() => setQuery("")}
                  className="absolute right-2 top-2 text-dim hover:text-bright"
                >
                  <X className="h-3.5 w-3.5" aria-hidden="true" />
                </button>
              )}
            </div>
          </div>
        </div>

        <div
          className="flex flex-wrap items-center gap-x-4 gap-y-1 border-t border-border/40 pt-2 text-[0.6875rem] text-muted-foreground"
          data-testid="mitre-legend"
        >
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-sm border border-destructive bg-destructive/20" aria-hidden="true" />
            Active Gap (Observed, No Sigma)
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-sm border border-cyan bg-cyan/20" aria-hidden="true" />
            Covered &amp; Active (Observed + Sigma)
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-sm border border-ok/70 bg-ok/15" aria-hidden="true" />
            Sigma Covered
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-sm border border-border/75 bg-card/80" aria-hidden="true" />
            Unobserved
          </span>
        </div>
      </Card>

      <div
        className="flex min-h-[340px] flex-1 flex-col overflow-x-auto rounded-lg border border-border/60 bg-surface p-3"
        style={{ scrollSnapType: "x proximity" }}
        data-testid="mitre-matrix-grid-container"
      >
        {visibleColumns.length === 0 ? (
          <div className="flex flex-1 items-center justify-center py-8 text-center text-xs text-muted-foreground">
            {q
              ? `No techniques match "${query.trim()}".`
              : "No tactics have active alerts or Sigma rule coverage yet."}
          </div>
        ) : (
          <div className={gridColsClass}>
            {visibleColumns.map((col) => (
              <div
                key={col.id}
                className="flex min-w-0 snap-start flex-col rounded-md border border-border/40 bg-deep/50 p-1.5"
              >
                <div
                  title={`${col.id} · ${col.name}`}
                  className="mb-1.5 rounded border border-border/50 bg-bar px-1.5 py-1 text-center"
                >
                  <div className="truncate text-[0.65625rem] font-bold uppercase tracking-tight text-bright">
                    {col.name}
                  </div>
                  <div className="font-mono text-[0.59375rem] text-dim">
                    {col.id} · {col.filteredTechniques.length}
                  </div>
                </div>
                <div className="flex flex-1 flex-col gap-1.5">
                  {col.filteredTechniques.map((t) => {
                    const cell = heatmap.cellsById[t.id];
                    const isSelected = selectedId === t.id;
                    return (
                      <button
                        key={t.id}
                        type="button"
                        onClick={() => setSelectedId(t.id)}
                        data-testid={`mitre-cell-${t.id}`}
                        className={`w-full rounded border px-2 py-1.5 text-left transition-colors ${cellToneClass(cell)} ${
                          isSelected ? "ring-2 ring-accent-brand" : ""
                        }`}
                      >
                        <div className="flex items-center justify-between gap-1 font-mono text-[0.625rem]">
                          <span>{t.id}</span>
                          <span>
                            {cell.alertHits.length > 0 ? `${cell.alertHits.length}A` : ""}
                            {cell.sigmaRules.length > 0 ? ` ${cell.sigmaRules.length}S` : ""}
                          </span>
                        </div>
                        <div className="mt-0.5 line-clamp-2 text-[0.6875rem] leading-snug">{t.name}</div>
                      </button>
                    );
                  })}
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      {selectedCell && (
        <Card className="shrink-0 space-y-2.5 p-3.5 xl:p-4" data-testid="mitre-technique-inspector">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Badge variant="cyan" className="font-mono text-[0.625rem]">
                {selectedCell.technique.id}
              </Badge>
              <strong className="text-xs text-bright">{selectedCell.technique.name}</strong>
              {selectedCell.isGap ? (
                <Badge variant="destructive" className="text-[0.625rem]">
                  <AlertTriangle className="mr-1 h-3 w-3" />
                  Active Detection Gap (No Sigma Rule)
                </Badge>
              ) : selectedCell.sigmaRules.length > 0 ? (
                <Badge variant="ok" className="text-[0.625rem]">
                  <ShieldCheck className="mr-1 h-3 w-3" />
                  Covered by {selectedCell.sigmaRules.length} Sigma Rule(s)
                </Badge>
              ) : null}
            </div>
            {onPivotToHunt && (
              <Button
                type="button"
                size="xs"
                variant="outline"
                onClick={() =>
                  onPivotToHunt(
                    `Hunt for MITRE ATT&CK ${selectedCell.technique.id} (${selectedCell.technique.name}) across recent telemetry`,
                  )
                }
              >
                <Sparkles className="mr-1 h-3 w-3 text-accent-bright" />
                Hunt in AI Chat
              </Button>
            )}
          </div>

          <div className="grid grid-cols-1 gap-4 text-xs md:grid-cols-2">
            <div className="space-y-1.5">
              <div className="font-semibold text-muted-foreground">
                Matching Queue Alerts ({selectedCell.alertHits.length})
              </div>
              <div className="max-h-44 space-y-1 overflow-y-auto pr-1">
                {selectedCell.alertHits.length === 0 ? (
                  <div className="text-[0.6875rem] text-dim">No active alerts observed.</div>
                ) : (
                  selectedCell.alertHits.slice(0, 12).map((a) => (
                    <button
                      key={a.id}
                      type="button"
                      onClick={() => onOpenAlert?.(a.id)}
                      className="block w-full truncate rounded border border-border/40 bg-deep px-2 py-1 text-left text-[0.6875rem] hover:bg-hover"
                    >
                      [{a.severity}] {a.title}
                    </button>
                  ))
                )}
              </div>
            </div>
            <div className="space-y-1.5">
              <div className="font-semibold text-muted-foreground">
                Matching Sigma Rules ({selectedCell.sigmaRules.length})
              </div>
              <div className="max-h-44 space-y-1 overflow-y-auto pr-1">
                {selectedCell.sigmaRules.length === 0 ? (
                  <div className="text-[0.6875rem] text-dim">No local Sigma rules mapped.</div>
                ) : (
                  selectedCell.sigmaRules.slice(0, 12).map((r) => (
                    <div
                      key={r.id}
                      className="truncate rounded border border-border/40 bg-deep px-2 py-1 text-[0.6875rem]"
                    >
                      {r.title}
                    </div>
                  ))
                )}
              </div>
            </div>
          </div>
        </Card>
      )}
    </div>
  );
}
