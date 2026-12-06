import { RefreshCw } from "lucide-react";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { cn } from "../../lib/utils";
import type { ConnectorHealthCard } from "../../types";

interface SettingsHealthStripProps {
  cards: ConnectorHealthCard[];
  loading: boolean;
  error?: string;
  onJumpCategory: (categoryId: string) => void;
  onRefreshHealth: () => void;
}

const DEFAULT_CARDS: ConnectorHealthCard[] = [
  { id: "recorded_future", label: "Recorded Future", status: "unconfigured", ok: false, detail: "Not tested" },
  { id: "splunk", label: "Splunk Core", status: "unconfigured", ok: false, detail: "Not tested" },
  { id: "splunk_es", label: "Splunk ES", status: "unconfigured", ok: false, detail: "Not tested" },
  { id: "sentinelone", label: "SentinelOne", status: "unconfigured", ok: false, detail: "Not tested" },
  { id: "checkpoint_email", label: "Check Point Email", status: "unconfigured", ok: false, detail: "Not tested" },
  { id: "knowbe4", label: "KnowBe4 PhishER", status: "unconfigured", ok: false, detail: "Not tested" },
  { id: "database", label: "Database", status: "unconfigured", ok: false, detail: "Checking database..." },
  { id: "ai", label: "LLM Provider", status: "unconfigured", ok: false, detail: "Not tested" },
];

function cardCategory(id: string): string {
  if (id === "splunk_es" || id === "splunk") return "splunk";
  if (id === "recorded_future") return "recorded_future";
  if (id === "sentinelone") return "sentinelone";
  if (id === "checkpoint_email" || id === "checkpoint_harmony_email") return "checkpoint_email";
  if (id === "knowbe4" || id === "knowbe4_phisher") return "knowbe4";
  if (id === "database") return "database";
  if (id === "ai") return "ai";
  return "recorded_future";
}

function badgeLabel(card: ConnectorHealthCard): { text: string; variant: "ok" | "warn" | "destructive" | "secondary" } {
  const st = (card.status || "").toLowerCase();
  if (st === "error" || st === "failed" || st === "unreachable" || (!card.ok && Boolean(card.error))) {
    return { text: "err", variant: "destructive" };
  }
  if (st === "healthy" || st === "ok" || st === "connected") {
    return { text: "ok", variant: "ok" };
  }
  if (card.ok || st === "configured") {
    return { text: card.id === "database" ? "cfg" : "ok", variant: "ok" };
  }
  if (st === "degraded" || st === "warning" || card.configured) {
    return { text: "warn", variant: "warn" };
  }
  return { text: "unset", variant: "secondary" };
}

export function SettingsHealthStrip({
  cards,
  loading,
  error,
  onJumpCategory,
  onRefreshHealth,
}: SettingsHealthStripProps) {
  const list = cards.length > 0 ? cards : DEFAULT_CARDS;

  return (
    <div className="space-y-1.5">
      {error && (
        <div
          role="alert"
          className="flex items-center justify-between gap-2 rounded border border-destructive/60 bg-destructive-bg px-2.5 py-1 text-[11px] text-destructive-bright"
        >
          <span className="truncate">Connector health probe failed: {error}</span>
          <Button type="button" variant="outline" size="xs" onClick={onRefreshHealth}>
            Retry
          </Button>
        </div>
      )}
      <div
        className={cn(
          "grid gap-2",
          list.length > 6
            ? "grid-cols-2 md:grid-cols-4 2xl:grid-cols-8"
            : "grid-cols-2 md:grid-cols-3 xl:grid-cols-6",
        )}
      >
        {list.map((card) => {
          const badge = badgeLabel(card);
          const dotClass =
            badge.variant === "ok"
              ? "bg-ok"
              : badge.variant === "destructive"
                ? "bg-destructive"
                : "bg-warn";
          const targetCat = cardCategory(card.id);
          const subtitle =
            loading && cards.length === 0
              ? "Probing..."
              : !card.ok && card.error
                ? card.error
                : card.latency_ms !== undefined && card.ok
                  ? `${card.detail || "Connected"} (${card.latency_ms}ms)`
                  : card.detail || "Not configured";
          const tooltip = [card.detail, card.error ? `Error: ${card.error}` : "", card.source ? `Source: ${card.source}` : ""]
            .filter(Boolean)
            .join(" • ");

          return (
            <div
              key={card.id}
              role="button"
              tabIndex={0}
              onClick={() => onJumpCategory(targetCat)}
              onKeyDown={(e) => {
                if (e.key === "Enter" || e.key === " ") {
                  e.preventDefault();
                  onJumpCategory(targetCat);
                }
              }}
              className={cn(
                "sl-card flex cursor-pointer items-center justify-between gap-2 rounded-md border bg-surface px-2.5 py-2 text-left transition-colors hover:border-border-strong hover:bg-hover",
                badge.variant === "destructive" ? "border-destructive/60" : "border-border",
              )}
            >
              <div className="min-w-0 flex-1">
                <div className="flex items-center gap-1.5">
                  <span className={cn("h-2 w-2 shrink-0 rounded-full", dotClass)} />
                  <span className="truncate text-[11.5px] font-semibold text-bright">
                    {card.label}
                  </span>
                </div>
                <div
                  className={cn(
                    "mt-0.5 truncate text-[10.5px]",
                    !card.ok && card.error ? "text-destructive-bright" : "text-muted-foreground",
                  )}
                  title={tooltip || subtitle}
                >
                  {subtitle}
                </div>
              </div>
              <div className="flex shrink-0 items-center gap-1">
                <Badge variant={badge.variant} className="px-1.5 py-0 text-[10px]">
                  {badge.text}
                </Badge>
                <Button
                  type="button"
                  variant="ghost"
                  size="icon"
                  className="h-5 w-5"
                  title={`Test / Jump to ${card.label}`}
                  onClick={(e) => {
                    e.stopPropagation();
                    if (loading) return;
                    onRefreshHealth();
                    onJumpCategory(targetCat);
                  }}
                >
                  <RefreshCw className={cn("h-3 w-3", loading && "animate-spin")} />
                </Button>
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}
