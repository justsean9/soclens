import React, { useState } from "react";
import { AlertTriangle, BookOpen, CheckCircle2, Database, XCircle } from "lucide-react";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { soclensApi } from "../../ipc/client";
import type { EntityMappingSuggestion, EntitySuggestionKind } from "../../types";

interface EntityDriftPanelProps {
  suggestions: EntityMappingSuggestion[];
  compact?: boolean;
  onResolved: () => Promise<void> | void;
  onStatus?: (msg: string, isError?: boolean) => void;
}

const KIND_LABELS: Record<EntitySuggestionKind, string> = {
  unmapped_entity: "Unmapped Entity",
  ip_host_drift: "IP / Host Drift",
  unexpected_process: "Unexpected Process",
  alias_merge_candidate: "Alias Merge",
};

export const EntityDriftPanel: React.FC<EntityDriftPanelProps> = ({
  suggestions,
  compact = false,
  onResolved,
  onStatus,
}) => {
  const [busyId, setBusyId] = useState<string | null>(null);

  if (suggestions.length === 0) {
    return (
      <div className="flex items-center gap-2 rounded-lg border border-emerald-500/30 bg-emerald-500/5 px-3.5 py-2 text-xs text-emerald-600 dark:text-emerald-400">
        <CheckCircle2 className="h-4 w-4 shrink-0" />
        <span>All observed entities match Static Reference Context — zero open exposure/drift items.</span>
      </div>
    );
  }

  const handleAction = async (
    sug: EntityMappingSuggestion,
    action: "map_static" | "teach_lesson" | "dismiss",
  ) => {
    setBusyId(sug.suggestion_id);
    try {
      await soclensApi.resolveEntitySuggestion({
        suggestionId: sug.suggestion_id,
        action,
      });
      await onResolved();
      const verb =
        action === "map_static"
          ? "mapped to Static Reference"
          : action === "teach_lesson"
            ? "taught as manual AI lesson"
            : "dismissed";
      onStatus?.(`"${sug.entity_name}" ${verb}.`);
    } catch (err) {
      onStatus?.(err instanceof Error ? err.message : String(err), true);
    } finally {
      setBusyId(null);
    }
  };

  return (
    <div className="rounded-lg border border-amber-500/35 bg-amber-500/5 p-3 space-y-2.5">
      <div className="flex items-center justify-between gap-2">
        <div className="flex items-center gap-2 text-xs font-semibold text-amber-600 dark:text-amber-400">
          <AlertTriangle className="h-4 w-4 shrink-0" />
          <span>Entity Exposure &amp; Drift Suggestions ({suggestions.length})</span>
        </div>
        {!compact && (
          <span className="text-[0.6875rem] text-muted-foreground">
            Semi-auto detection: review and explicitly map or teach.
          </span>
        )}
      </div>

      <div className={compact ? "grid grid-cols-1 gap-2" : "grid grid-cols-1 xl:grid-cols-2 gap-2.5"}>
        {suggestions.map((sug) => {
          const isBusy = busyId === sug.suggestion_id;
          return (
            <div
              key={sug.suggestion_id}
              className="rounded-md border border-border/80 bg-card p-3 flex flex-col gap-2"
            >
              <div className="flex items-start justify-between gap-2">
                <div className="min-w-0">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <Badge
                      variant={sug.severity === "high" || sug.severity === "critical" ? "destructive" : "secondary"}
                      className="text-[0.625rem]"
                    >
                      {sug.severity}
                    </Badge>
                    <Badge variant="outline" className="text-[0.625rem]">
                      {KIND_LABELS[sug.kind] ?? sug.kind}
                    </Badge>
                    <Badge variant="secondary" className="text-[0.625rem]">
                      {sug.tenant_id}
                    </Badge>
                  </div>
                  <div className="mt-1 text-xs font-semibold text-foreground">{sug.title}</div>
                </div>
              </div>

              <p className="text-[0.6875rem] text-muted-foreground leading-relaxed">{sug.reason}</p>

              <div className="grid grid-cols-2 gap-2 rounded bg-muted/40 p-2 text-[0.6875rem]">
                <div>
                  <span className="text-muted-foreground block">Expected</span>
                  <code className="text-foreground break-all">
                    {sug.expected_value || "Unmapped (none)"}
                  </code>
                </div>
                <div>
                  <span className="text-muted-foreground block">Observed</span>
                  <code className="text-amber-600 dark:text-amber-400 break-all">
                    {sug.observed_value || sug.entity_name}
                  </code>
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-1.5 pt-1">
                <Button
                  size="sm"
                  variant="default"
                  className="h-7 text-[0.6875rem]"
                  disabled={isBusy}
                  onClick={() => void handleAction(sug, "map_static")}
                >
                  <Database className="h-3 w-3 mr-1" /> Map to Static Context
                </Button>
                <Button
                  size="sm"
                  variant="outline"
                  className="h-7 text-[0.6875rem]"
                  disabled={isBusy}
                  onClick={() => void handleAction(sug, "teach_lesson")}
                >
                  <BookOpen className="h-3 w-3 mr-1" /> Teach Lesson
                </Button>
                <Button
                  size="sm"
                  variant="ghost"
                  className="h-7 text-[0.6875rem] text-muted-foreground"
                  disabled={isBusy}
                  onClick={() => void handleAction(sug, "dismiss")}
                >
                  <XCircle className="h-3 w-3 mr-1" /> Dismiss
                </Button>
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
};
