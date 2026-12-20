import { Columns2, Grid3X3, Layers, Loader2, PanelRightOpen, RefreshCw, Table2, X } from "lucide-react";
import { createPortal } from "react-dom";
import { Button } from "../../components/ui/button";
import type { AlertCluster } from "../../lib/queueGrouping";
import { cn } from "../../lib/utils";
import type { QueueViewMode } from "../../types";

export interface QueueTopbarPortalProps {
  topbarSlot: HTMLElement | null;
  visibleCount: number;
  totalCount: number;
  triagingCount: number;
  viewMode: QueueViewMode;
  syncing: boolean;
  hasSelectedAlert?: boolean;
  canOpenInspector?: boolean;
  onOpenInspector?: () => void;
  onOpenAttackMatrix?: () => void;
  onChangeViewMode: (mode: QueueViewMode) => void;
  onRefreshQueue: () => void;
}

export function QueueTopbarPortal({
  topbarSlot,
  visibleCount,
  totalCount,
  triagingCount,
  viewMode,
  syncing,
  canOpenInspector = false,
  onOpenInspector,
  onOpenAttackMatrix,
  onChangeViewMode,
  onRefreshQueue,
}: QueueTopbarPortalProps) {
  const countLabel = visibleCount === totalCount ? `${totalCount}` : `${visibleCount} / ${totalCount}`;

  const content = (
    <div
      data-testid="queue-topbar-controls"
      style={{ containerType: "inline-size" }}
      className="flex min-w-0 flex-1 items-center justify-between gap-2"
    >
      <div className="flex min-w-0 items-center gap-2">
        <span className="truncate text-[0.8125rem] font-semibold text-bright">Queue</span>
        <span
          data-testid="queue-visible-count"
          className="sl-badge-meta inline-flex shrink-0 items-center justify-center rounded-full bg-surface px-1.5 py-px font-mono text-[0.625rem] font-semibold tabular-nums text-muted-foreground"
        >
          {countLabel}
        </span>
        {triagingCount > 0 && (
          <span
            data-testid="queue-triaging-count"
            className="inline-flex shrink-0 animate-pulse items-center gap-1 rounded-full bg-purple-bg px-2 py-px font-mono text-[0.625rem] font-semibold text-cyan-bright"
          >
            <Loader2 className="h-2.5 w-2.5 animate-spin" aria-hidden="true" />
            <span>Triaging {triagingCount}</span>
          </span>
        )}
      </div>

      <div className="flex shrink-0 items-center gap-1.5">
        {canOpenInspector && onOpenInspector && (
          <button
            type="button"
            data-testid="queue-open-inspector-btn"
            onClick={onOpenInspector}
            className="inline-flex h-7 items-center gap-1 rounded-full px-2.5 text-[0.6875rem] font-medium text-muted-foreground transition-colors hover:bg-hover hover:text-bright"
          >
            <PanelRightOpen className="h-3 w-3 shrink-0" aria-hidden="true" />
            <span className="hidden @[640px]:inline">Open Inspector</span>
          </button>
        )}

        {onOpenAttackMatrix && (
          <button
            type="button"
            data-testid="queue-attack-matrix-btn"
            aria-label="Open ATT&CK Matrix"
            title="Open MITRE ATT&CK Coverage Matrix"
            onClick={onOpenAttackMatrix}
            className="inline-flex h-7 items-center gap-1 rounded-full bg-purple-bg/65 px-2.5 text-[0.6875rem] font-medium text-cyan-bright transition-colors hover:bg-purple-bg"
          >
            <Grid3X3 className="h-3 w-3 shrink-0" aria-hidden="true" />
            <span className="hidden @[560px]:inline">ATT&amp;CK Matrix</span>
          </button>
        )}

        <div
          role="group"
          aria-label="Queue layout mode"
          className="inline-flex h-7 items-center rounded-full bg-elev-sheet/75 p-0.5 ring-1 ring-inset ring-border-hairline"
        >
          <button
            type="button"
            data-testid="queue-view-mode-table"
            aria-pressed={viewMode === "table"}
            title="Table view (v)"
            onClick={() => onChangeViewMode("table")}
            className={cn(
              "inline-flex h-6 items-center gap-1 rounded-full px-2.5 text-[0.6875rem] font-medium transition-colors",
              viewMode === "table" ? "bg-accent-active text-bright" : "text-muted-foreground hover:text-bright",
            )}
          >
            <Table2 className="h-3 w-3 shrink-0" aria-hidden="true" />
            <span className="hidden @[440px]:inline">Table</span>
          </button>
          <button
            type="button"
            data-testid="queue-view-mode-split"
            aria-pressed={viewMode === "split"}
            title="Split card rail view (v)"
            onClick={() => onChangeViewMode("split")}
            className={cn(
              "inline-flex h-6 items-center gap-1 rounded-full px-2.5 text-[0.6875rem] font-medium transition-colors",
              viewMode === "split" ? "bg-accent-active text-bright" : "text-muted-foreground hover:text-bright",
            )}
          >
            <Columns2 className="h-3 w-3 shrink-0" aria-hidden="true" />
            <span className="hidden @[440px]:inline">Split</span>
          </button>
        </div>

        <button
          type="button"
          data-testid="queue-refresh-btn"
          aria-label="Refresh Queue"
          disabled={syncing}
          title="Reload Queue alerts from configured connectors"
          onClick={onRefreshQueue}
          className="inline-flex h-7 items-center gap-1 rounded-full px-2.5 text-[0.6875rem] font-medium text-muted-foreground transition-colors hover:bg-hover hover:text-bright disabled:opacity-50"
        >
          <RefreshCw className={cn("h-3 w-3 shrink-0", syncing && "animate-spin")} aria-hidden="true" />
          <span className="hidden @[580px]:inline">{syncing ? "Syncing..." : "Refresh"}</span>
        </button>
      </div>
    </div>
  );

  if (topbarSlot) {
    return createPortal(content, topbarSlot);
  }

  return (
    <div
      data-testid="queue-standalone-topbar"
      className="flex h-10 shrink-0 items-center bg-elev-shell px-3"
    >
      {content}
    </div>
  );
}

export function QueueClusterBanner({
  clusters,
  onGroupByClusters,
  onDismiss,
}: {
  clusters: AlertCluster[];
  onGroupByClusters: () => void;
  onDismiss: () => void;
}) {
  const totalAlerts = clusters.reduce((s, c) => s + c.alerts.length, 0);
  return (
    <div
      data-testid="queue-cluster-banner"
      className="mx-3 mb-1 flex shrink-0 items-center justify-between gap-2 rounded-lg bg-purple-bg/60 px-3 py-1.5 text-xs ring-1 ring-inset ring-border-rim"
    >
      <div className="flex min-w-0 items-center gap-2 truncate text-foreground">
        <Layers className="h-3.5 w-3.5 shrink-0 text-cyan-bright" aria-hidden="true" />
        <span className="truncate">
          {clusters.length} related alert cluster{clusters.length === 1 ? "" : "s"} detected ({totalAlerts} alerts) ·{" "}
          {clusters.slice(0, 2).map((c) => `${c.label} (${c.alerts.length})`).join(", ")}
        </span>
      </div>
      <div className="flex shrink-0 items-center gap-1">
        <Button type="button" size="xs" variant="cyan" onClick={onGroupByClusters}>
          Group by Clusters
        </Button>
        <button
          type="button"
          aria-label="Dismiss cluster notice"
          onClick={onDismiss}
          className="rounded p-0.5 text-dim hover:bg-hover hover:text-bright"
        >
          <X className="h-3 w-3" aria-hidden="true" />
        </button>
      </div>
    </div>
  );
}
