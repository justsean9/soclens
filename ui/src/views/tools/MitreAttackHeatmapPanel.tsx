import { useEffect, useMemo, useRef, useState } from "react";
import {
  getEphemeralUiState,
  loadWorkspaceUiState,
  saveWorkspaceUiStatePatch,
  updateEphemeralUiState,
} from "../../lib/workspaceUiState";
import { AlertTriangle, Grid3X3, Search, ShieldCheck, Sparkles } from "lucide-react";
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
    return MITRE_ENTERPRISE_MATRIX.filter((col) => {
      if (!activeOnly) return true;
      return col.techniques.some((t) => {
        const cell = heatmap.cellsById[t.id];
        return Boolean(cell && (cell.alertHits.length > 0 || cell.sigmaRules.length > 0));
      });
    });
  }, [activeOnly, heatmap.cellsById]);

  return (
    <div className="space-y-4" data-testid="mitre-attack-heatmap-panel">
      <Card className="p-3">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-2">
            <Grid3X3 className="h-4 w-4 text-cyan-bright" />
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
              <Search className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-dim" />
              <Input
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Filter T-ID or technique..."
                className="h-8 w-48 pl-8 text-xs"
              />
            </div>
          </div>
        </div>
      </Card>

      <div
        className="overflow-x-auto rounded-lg border border-border/60 bg-surface p-3"
        style={{ scrollSnapType: "x proximity" }}
      >
        {visibleColumns.length === 0 ? (
          <div className="py-8 text-center text-xs text-muted-foreground">
            No tactics have active alerts or Sigma rule coverage yet.
          </div>
        ) : (
          <div className="grid grid-flow-col auto-cols-[minmax(148px,1fr)] gap-2">
            {visibleColumns.map((col) => (
              <div key={col.id} className="min-w-[148px] snap-start space-y-1.5">
                <div
                  title={col.name}
                  className="whitespace-nowrap rounded border border-border/50 bg-bar px-2 py-1 text-center text-[10px] font-bold uppercase tracking-tight text-bright"
                >
                  {col.name}
                </div>
              <div className="space-y-1">
                {col.techniques
                  .filter(
                    (t) =>
                      !q ||
                      t.id.toLowerCase().includes(q) ||
                      t.name.toLowerCase().includes(q),
                  )
                  .map((t) => {
                    const cell = heatmap.cellsById[t.id];
                    const isSelected = selectedId === t.id;
                    return (
                      <button
                        key={t.id}
                        type="button"
                        onClick={() => setSelectedId(t.id)}
                        data-testid={`mitre-cell-${t.id}`}
                        className={`w-full rounded border px-1.5 py-1 text-left transition-colors ${cellToneClass(cell)} ${
                          isSelected ? "ring-2 ring-accent-brand" : ""
                        }`}
                      >
                        <div className="flex items-center justify-between gap-1 font-mono text-[0.59375rem]">
                          <span>{t.id}</span>
                          <span>
                            {cell.alertHits.length > 0 ? `${cell.alertHits.length}A` : ""}
                            {cell.sigmaRules.length > 0 ? ` ${cell.sigmaRules.length}S` : ""}
                          </span>
                        </div>
                        <div className="truncate text-[0.625rem]">{t.name}</div>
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
        <Card className="space-y-2 p-3.5" data-testid="mitre-technique-inspector">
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

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 text-xs">
            <div className="space-y-1">
              <div className="font-semibold text-muted-foreground">
                Matching Queue Alerts ({selectedCell.alertHits.length})
              </div>
              {selectedCell.alertHits.length === 0 ? (
                <div className="text-[0.6875rem] text-dim">No active alerts observed.</div>
              ) : (
                selectedCell.alertHits.slice(0, 6).map((a) => (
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
            <div className="space-y-1">
              <div className="font-semibold text-muted-foreground">
                Matching Sigma Rules ({selectedCell.sigmaRules.length})
              </div>
              {selectedCell.sigmaRules.length === 0 ? (
                <div className="text-[0.6875rem] text-dim">No local Sigma rules mapped.</div>
              ) : (
                selectedCell.sigmaRules.slice(0, 6).map((r) => (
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
        </Card>
      )}
    </div>
  );
}
