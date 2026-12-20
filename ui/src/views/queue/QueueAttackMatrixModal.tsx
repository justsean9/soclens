import { useEffect, useMemo, useState } from "react";
import { AlertTriangle, ExternalLink, Grid3X3, Search, ShieldCheck, X } from "lucide-react";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Input } from "../../components/ui/input";
import { soclensApi } from "../../ipc/client";
import {
  buildMitreHeatmap,
  MITRE_ENTERPRISE_MATRIX,
  type TechniqueHeatmapCell,
} from "../../lib/mitreMatrixData";
import { getHydratedAlertTitle } from "../../lib/queueHydrate";
import { cn } from "../../lib/utils";
import type { AlertQueueItem, SigmaLibraryEntry } from "../../types";

export type AttackMatrixMode = "combined" | "alerts" | "sigma";

export interface QueueAttackMatrixModalProps {
  open: boolean;
  onClose: () => void;
  queueItems: AlertQueueItem[];
  sigmaLibrary?: SigmaLibraryEntry[];
  onInspectAlert: (alert: AlertQueueItem) => void;
  onOpenSigmaStudio: (techniqueId?: string) => void;
}

const MODE_OPTIONS: ReadonlyArray<{ id: AttackMatrixMode; label: string }> = [
  { id: "combined", label: "Combined" },
  { id: "alerts", label: "Queue Alerts" },
  { id: "sigma", label: "Sigma Rules" },
];

function cellToneClass(cell: TechniqueHeatmapCell, mode: AttackMatrixMode): string {
  const hasAlerts = cell.alertHits.length > 0;
  const hasSigma = cell.sigmaRules.length > 0;
  if (mode === "alerts") {
    if (!hasAlerts) return "border-border/70 bg-card/70 text-foreground/85 hover:border-border-strong hover:bg-hover/60";
    return cell.peakSeverity === "critical"
      ? "border-destructive bg-destructive-bg/70 text-bright"
      : "border-warn bg-warn-bg/70 text-bright";
  }
  if (mode === "sigma") {
    return hasSigma
      ? "border-ok bg-ok-bg/70 text-bright"
      : "border-border/70 bg-card/70 text-foreground/85 hover:border-border-strong hover:bg-hover/60";
  }
  if (hasAlerts && !hasSigma) return "border-destructive bg-destructive-bg/70 text-bright";
  if (hasAlerts && hasSigma) return "border-cyan bg-cyan-bg/70 text-bright";
  if (hasSigma) return "border-ok/70 bg-ok-bg/60 text-bright";
  return "border-border/70 bg-card/70 text-foreground/85 hover:border-border-strong hover:bg-hover/60";
}

export function QueueAttackMatrixModal({
  open,
  onClose,
  queueItems,
  sigmaLibrary: propSigmaLibrary,
  onInspectAlert,
  onOpenSigmaStudio,
}: QueueAttackMatrixModalProps) {
  const [mode, setMode] = useState<AttackMatrixMode>("combined");
  const [query, setQuery] = useState("");
  const [activeOnly, setActiveOnly] = useState(true);
  const [fetchedSigma, setFetchedSigma] = useState<SigmaLibraryEntry[]>([]);
  const [selectedId, setSelectedId] = useState("T1059.001");

  useEffect(() => {
    if (!open || propSigmaLibrary !== undefined) return;
    let cancelled = false;
    void soclensApi
      .listSigmaLibrary()
      .then((list) => {
        if (!cancelled) setFetchedSigma(Array.isArray(list) ? list : []);
      })
      .catch(() => {
        if (!cancelled) setFetchedSigma([]);
      });
    return () => {
      cancelled = true;
    };
  }, [open, propSigmaLibrary]);

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        e.stopPropagation();
        onClose();
      }
    };
    window.addEventListener("keydown", onKeyDown, true);
    return () => window.removeEventListener("keydown", onKeyDown, true);
  }, [open, onClose]);

  const effectiveSigma = propSigmaLibrary ?? fetchedSigma;

  const heatmap = useMemo(
    () => buildMitreHeatmap(queueItems, effectiveSigma),
    [queueItems, effectiveSigma],
  );

  const hasAnyActiveHits = heatmap.observedCount > 0 || heatmap.sigmaCoveredCount > 0;
  const effectiveActiveOnly = activeOnly && hasAnyActiveHits;

  const q = query.trim().toLowerCase();
  const visibleColumns = useMemo(() => {
    return MITRE_ENTERPRISE_MATRIX.map((col) => {
      const techniques = col.techniques.filter((t) => {
        const cell = heatmap.cellsById[t.id];
        if (effectiveActiveOnly && (!cell || (cell.alertHits.length === 0 && cell.sigmaRules.length === 0))) {
          return false;
        }
        if (q) {
          return t.id.toLowerCase().includes(q) || t.name.toLowerCase().includes(q);
        }
        return true;
      });
      return { ...col, filteredTechniques: techniques };
    }).filter((col) => (!q && !effectiveActiveOnly ? true : col.filteredTechniques.length > 0));
  }, [effectiveActiveOnly, heatmap.cellsById, q]);

  const visibleIds = useMemo(
    () => visibleColumns.flatMap((c) => c.filteredTechniques.map((t) => t.id)),
    [visibleColumns],
  );
  const effectiveSelectedId = useMemo(() => {
    if (visibleIds.includes(selectedId)) return selectedId;
    const gap = visibleIds.find((id) => heatmap.cellsById[id]?.isGap);
    if (gap) return gap;
    const alertHit = visibleIds.find((id) => (heatmap.cellsById[id]?.alertHits.length ?? 0) > 0);
    if (alertHit) return alertHit;
    const sigmaHit = visibleIds.find((id) => (heatmap.cellsById[id]?.sigmaRules.length ?? 0) > 0);
    return sigmaHit ?? visibleIds[0] ?? selectedId;
  }, [visibleIds, selectedId, heatmap.cellsById]);

  if (!open) return null;

  const selectedCell: TechniqueHeatmapCell | null = heatmap.cellsById[effectiveSelectedId] ?? null;
  const modalWidthClass =
    visibleColumns.length <= 3
      ? "w-[min(680px,calc(100vw-2.5rem))]"
      : visibleColumns.length <= 5
        ? "w-[min(920px,calc(100vw-2.5rem))]"
        : "w-[min(1080px,calc(100vw-2.5rem))]";

  return (
    <div className="fixed inset-0 z-20" style={{ zIndex: 20 }}>
      <div
        data-testid="attack-matrix-scrim"
        aria-hidden="true"
        onClick={onClose}
        style={{ zIndex: 20 }}
        className="sl-hover-scrim fixed inset-0 z-20"
      />
      <div
        className="pointer-events-none fixed inset-0 z-30 flex items-center justify-center p-5"
        style={{ zIndex: 30 }}
      >
        <div
          role="dialog"
          aria-modal="true"
          aria-label="MITRE ATT&CK Matrix"
          data-testid="queue-attack-matrix-modal"
          data-elevation="2"
          style={{ zIndex: 30, containerType: "inline-size" }}
          onClick={(e) => e.stopPropagation()}
          className={cn(
            "sl-hover-drawer pointer-events-auto flex max-h-[76vh] flex-col overflow-hidden rounded-2xl",
            modalWidthClass,
          )}
        >
          {/* Header */}
          <div className="flex shrink-0 flex-wrap items-center justify-between gap-2 border-b border-border-hairline bg-transparent px-4 py-2.5">
          <div className="flex min-w-0 flex-wrap items-center gap-2">
            <Grid3X3 className="h-4 w-4 shrink-0 text-cyan-bright" aria-hidden="true" />
            <h2 className="text-sm font-semibold text-bright">MITRE ATT&amp;CK Matrix</h2>
            <Badge variant="cyan" className="text-[0.625rem]">
              Alerts: {heatmap.observedCount}
            </Badge>
            <Badge variant="ok" className="text-[0.625rem]">
              Sigma: {heatmap.sigmaCoveredCount}
            </Badge>
            <Badge variant={heatmap.activeGapCount > 0 ? "destructive" : "meta"} className="text-[0.625rem]">
              Gaps: {heatmap.activeGapCount}
            </Badge>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <div
              role="group"
              aria-label="ATT&CK Matrix mode"
              className="inline-flex items-center rounded-md border border-border/80 bg-deep p-0.5"
            >
              {MODE_OPTIONS.map((opt) => {
                const active = mode === opt.id;
                return (
                  <button
                    key={opt.id}
                    type="button"
                    aria-pressed={active}
                    onClick={() => setMode(opt.id)}
                    className={cn(
                      "rounded px-2.5 py-1 text-[0.6875rem] font-medium transition-colors focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring",
                      active ? "bg-accent-active text-bright" : "text-muted-foreground hover:text-bright",
                    )}
                  >
                    {opt.label}
                  </button>
                );
              })}
            </div>

            <Button
              type="button"
              size="xs"
              variant={activeOnly ? "default" : "outline"}
              aria-pressed={activeOnly}
              onClick={() => setActiveOnly((v) => !v)}
            >
              Active Only
            </Button>

            <div className="relative">
              <Search className="pointer-events-none absolute left-2 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-dim" aria-hidden="true" />
              <Input
                aria-label="Filter ATT&CK techniques"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Filter T-ID or name..."
                className="h-7 w-44 pl-7 pr-6 text-xs"
              />
              {query && (
                <button
                  type="button"
                  aria-label="Clear ATT&CK filter"
                  onClick={() => setQuery("")}
                  className="absolute right-1.5 top-1/2 -translate-y-1/2 text-dim hover:text-bright"
                >
                  <X className="h-3 w-3" aria-hidden="true" />
                </button>
              )}
            </div>

            <Button
              type="button"
              variant="ghost"
              size="icon"
              className="h-7 w-7 text-muted-foreground hover:text-bright"
              aria-label="Close ATT&CK Matrix"
              onClick={onClose}
            >
              <X className="h-4 w-4" aria-hidden="true" />
            </Button>
          </div>
        </div>

        {/* Compact legend strip */}
        <div className="flex shrink-0 flex-wrap items-center gap-4 border-b border-border-hairline/70 px-4 py-1.5 text-[0.65625rem] text-muted-foreground">
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-full border border-cyan bg-cyan-bg/80" aria-hidden="true" />
            Alert + Sigma
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-full border border-destructive bg-destructive-bg/80" aria-hidden="true" />
            Detection Gap (0 Sigma)
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-full border border-ok/80 bg-ok-bg/70" aria-hidden="true" />
            Sigma Only
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-full border border-border/80 bg-card/80" aria-hidden="true" />
            No Hits
          </span>
        </div>

        {/* Matrix Grid */}
        <div className="sl-scroll-thin min-h-0 overflow-auto bg-transparent p-3">
          {visibleColumns.length === 0 ? (
            <div className="flex h-32 items-center justify-center text-xs text-muted-foreground">
              {q ? `No techniques match "${query.trim()}".` : "No active alerts or Sigma rules match this filter."}
            </div>
          ) : (
            <div
              className={
                visibleColumns.length <= 5
                  ? "grid gap-2"
                  : "grid grid-cols-2 gap-1.5 sm:grid-cols-4 md:grid-cols-5 lg:grid-cols-7"
              }
              style={
                visibleColumns.length <= 5
                  ? { gridTemplateColumns: `repeat(${visibleColumns.length}, minmax(140px, 1fr))` }
                  : undefined
              }
            >
              {visibleColumns.map((col) => (
                <div
                  key={col.id}
                  style={{ contentVisibility: "auto", contain: "layout style" }}
                  className="flex min-w-0 flex-col rounded-md border border-border/50 bg-deep/55 p-1.5"
                >
                  <div
                    title={`${col.id} · ${col.name}`}
                    className="mb-1.5 rounded border border-border/50 bg-bar px-1.5 py-1 text-center"
                  >
                    <div className="truncate text-[0.625rem] font-bold uppercase tracking-tight text-bright">
                      {col.name}
                    </div>
                    <div className="font-mono text-[0.5625rem] text-dim">
                      {col.id} · {col.filteredTechniques.length}
                    </div>
                  </div>
                  <div className="flex flex-col gap-1.5">
                    {col.filteredTechniques.map((t) => {
                      const cell = heatmap.cellsById[t.id];
                      const isSelected = effectiveSelectedId === t.id;
                      const showAlerts = mode !== "sigma" && cell.alertHits.length > 0;
                      const showSigma = mode !== "alerts" && cell.sigmaRules.length > 0;
                      return (
                        <button
                          key={t.id}
                          type="button"
                          data-testid={`attack-matrix-cell-${t.id}`}
                          aria-pressed={isSelected}
                          onClick={() => setSelectedId(t.id)}
                          className={cn(
                            "w-full rounded border px-2 py-1.5 text-left transition-colors focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring",
                            cellToneClass(cell, mode),
                            isSelected && "ring-2 ring-accent-brand",
                          )}
                        >
                          <div className="flex items-center justify-between gap-1 font-mono text-[0.625rem]">
                            <span>{t.id}</span>
                            <span className="tabular-nums">
                              {showAlerts ? `${cell.alertHits.length}A` : ""}
                              {showAlerts && showSigma ? " " : ""}
                              {showSigma ? `${cell.sigmaRules.length}S` : ""}
                            </span>
                          </div>
                          <div className="mt-0.5 line-clamp-2 text-[0.65625rem] leading-snug">{t.name}</div>
                        </button>
                      );
                    })}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>

        {/* Technique Inspector Footer */}
        {selectedCell && (
          <div
            data-testid="attack-matrix-inspector"
            className="shrink-0 space-y-2 border-t border-border-hairline bg-elev-drawer px-4 py-2.5"
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-2">
                <Badge variant="cyan" className="font-mono text-[0.625rem]">
                  {selectedCell.technique.id}
                </Badge>
                <strong className="text-xs text-bright">{selectedCell.technique.name}</strong>
                {selectedCell.isGap ? (
                  <Badge variant="destructive" className="gap-1 text-[0.625rem]">
                    <AlertTriangle className="h-3 w-3" aria-hidden="true" />
                    Active Detection Gap
                  </Badge>
                ) : selectedCell.sigmaRules.length > 0 ? (
                  <Badge variant="ok" className="gap-1 text-[0.625rem]">
                    <ShieldCheck className="h-3 w-3" aria-hidden="true" />
                    {selectedCell.sigmaRules.length} Sigma Rule{selectedCell.sigmaRules.length === 1 ? "" : "s"}
                  </Badge>
                ) : null}
              </div>

              <Button
                type="button"
                size="xs"
                variant="cyan"
                onClick={() => onOpenSigmaStudio(selectedCell.technique.id)}
              >
                <ExternalLink className="h-3 w-3" aria-hidden="true" />
                <span>Open in Knowledge &rarr; Sigma Studio</span>
              </Button>
            </div>

            <div className="grid grid-cols-1 gap-3 text-xs md:grid-cols-2">
              <div className="space-y-1">
                <div className="text-[0.6875rem] font-semibold text-muted-foreground">
                  Queue Alerts ({selectedCell.alertHits.length})
                </div>
                <div className="sl-scroll-thin max-h-24 space-y-1 overflow-y-auto pr-1">
                  {selectedCell.alertHits.length === 0 ? (
                    <div className="text-[0.6875rem] text-dim">No matching Queue alerts.</div>
                  ) : (
                    selectedCell.alertHits.slice(0, 10).map((alert) => {
                      const alertLabel = alert.external_id || alert.id;
                      const title = getHydratedAlertTitle(alert);
                      return (
                        <div
                          key={alert.id}
                          className="flex items-center justify-between gap-2 rounded border border-border/50 bg-deep px-2 py-1"
                        >
                          <div className="min-w-0 flex-1 truncate text-[0.6875rem] text-foreground" title={title}>
                            <span className="mr-1.5 font-mono text-[0.625rem] uppercase text-dim">{alert.severity}</span>
                            <span>{title}</span>
                          </div>
                          <Button
                            type="button"
                            size="xs"
                            variant="outline"
                            data-testid={`attack-matrix-inspect-${alert.id}`}
                            onClick={() => onInspectAlert(alert)}
                            className="h-5 shrink-0 px-2 font-mono text-[0.625rem]"
                          >
                            Inspect {alertLabel}
                          </Button>
                        </div>
                      );
                    })
                  )}
                </div>
              </div>

              <div className="space-y-1">
                <div className="text-[0.6875rem] font-semibold text-muted-foreground">
                  Sigma Rules ({selectedCell.sigmaRules.length})
                </div>
                <div className="sl-scroll-thin max-h-24 space-y-1 overflow-y-auto pr-1">
                  {selectedCell.sigmaRules.length === 0 ? (
                    <div className="text-[0.6875rem] text-dim">No Sigma rules mapped to this technique.</div>
                  ) : (
                    selectedCell.sigmaRules.slice(0, 10).map((rule) => (
                      <div
                        key={rule.id}
                        className="truncate rounded border border-border/50 bg-deep px-2 py-1 text-[0.6875rem] text-foreground"
                        title={rule.title}
                      >
                        <span className="mr-1.5 font-mono text-[0.625rem] uppercase text-ok-bright">{rule.level}</span>
                        <span>{rule.title}</span>
                      </div>
                    ))
                  )}
                </div>
              </div>
            </div>
          </div>
        )}
        </div>
      </div>
    </div>
  );
}
