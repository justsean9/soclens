import { useMemo } from "react";
import { X } from "lucide-react";
import { cn } from "../../lib/utils";
import type { AlertQueueItem } from "../../types";

export interface QueueVolumeSparklineProps {
  items: AlertQueueItem[];
  selectedHourStartMs: number | null;
  onToggleHour: (hourStartMs: number | null) => void;
  nowMs?: number;
}

interface HourlyBucket {
  startMs: number;
  label: string;
  critical: number;
  high: number;
  medium: number;
  low: number;
  total: number;
}

const HOUR_MS = 60 * 60 * 1000;

function formatHourLabel(ms: number): string {
  const d = new Date(ms);
  const hh = String(d.getHours()).padStart(2, "0");
  return `${hh}:00`;
}

export function QueueVolumeSparkline({
  items,
  selectedHourStartMs,
  onToggleHour,
  nowMs,
}: QueueVolumeSparklineProps) {
  const { buckets, maxTotal } = useMemo(() => {
    const refNow = nowMs ?? Date.now();
    const currentHourStart = Math.floor(refNow / HOUR_MS) * HOUR_MS;
    const windowStart = currentHourStart - 23 * HOUR_MS;

    const list: HourlyBucket[] = Array.from({ length: 24 }, (_, idx) => {
      const startMs = windowStart + idx * HOUR_MS;
      return {
        startMs,
        label: formatHourLabel(startMs),
        critical: 0,
        high: 0,
        medium: 0,
        low: 0,
        total: 0,
      };
    });

    for (const item of items) {
      const ts = Date.parse(item.occurred_at);
      if (!Number.isFinite(ts) || ts < windowStart || ts >= currentHourStart + HOUR_MS) {
        continue;
      }
      const idx = Math.floor((ts - windowStart) / HOUR_MS);
      const bucket = list[idx];
      if (!bucket) continue;
      const sev = (item.severity || "").toLowerCase();
      if (sev === "critical" || sev === "p1") bucket.critical += 1;
      else if (sev === "high" || sev === "p2") bucket.high += 1;
      else if (sev === "medium" || sev === "moderate" || sev === "p3") bucket.medium += 1;
      else bucket.low += 1;
      bucket.total += 1;
    }

    let peak = 1;
    for (const b of list) {
      if (b.total > peak) peak = b.total;
    }
    return { buckets: list, maxTotal: peak };
  }, [items, nowMs]);

  const activeBucket =
    selectedHourStartMs !== null
      ? buckets.find((b) => b.startMs === selectedHourStartMs) ?? null
      : null;

  return (
    <div
      data-testid="queue-volume-sparkline"
      className="flex h-9 shrink-0 items-center gap-2 border-b border-border bg-deep/50 px-3"
    >
      <span className="shrink-0 font-mono text-[0.625rem] font-semibold uppercase tracking-wider text-dim">
        24h
      </span>

      <div
        role="group"
        aria-label="24-hour alert volume by hour"
        className="flex h-6 min-w-0 flex-1 items-end gap-0.5"
      >
        {buckets.map((b) => {
          const selected = selectedHourStartMs === b.startMs;
          const heightPct = b.total === 0 ? 8 : Math.max(16, Math.round((b.total / maxTotal) * 100));
          const titleText = `${b.label} — ${b.total} alert${b.total === 1 ? "" : "s"} (${b.critical} crit, ${b.high} high, ${b.medium} med, ${b.low} low)`;

          return (
            <button
              key={b.startMs}
              type="button"
              aria-pressed={selected}
              aria-label={titleText}
              title={titleText}
              onClick={() => onToggleHour(selected ? null : b.startMs)}
              className={cn(
                "group relative flex h-full flex-1 items-end rounded-t-sm px-[1px] transition-opacity focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring",
                selectedHourStartMs !== null && !selected ? "opacity-35 hover:opacity-80" : "opacity-100",
              )}
            >
              <span
                style={{ height: `${heightPct}%` }}
                className={cn(
                  "flex w-full flex-col-reverse overflow-hidden rounded-t-[2px] transition-all",
                  selected && "ring-1 ring-accent-bright",
                )}
              >
                {b.total === 0 ? (
                  <span className="h-full w-full bg-border/40 group-hover:bg-border/80" />
                ) : (
                  <>
                    {b.low > 0 && (
                      <span
                        style={{ flexGrow: b.low }}
                        className="w-full bg-muted-foreground/50"
                      />
                    )}
                    {b.medium > 0 && (
                      <span
                        style={{ flexGrow: b.medium }}
                        className="w-full bg-primary/80"
                      />
                    )}
                    {b.high > 0 && (
                      <span
                        style={{ flexGrow: b.high }}
                        className="w-full bg-sev-high-bright/85"
                      />
                    )}
                    {b.critical > 0 && (
                      <span
                        style={{ flexGrow: b.critical }}
                        className="w-full bg-destructive-bright"
                      />
                    )}
                  </>
                )}
              </span>
            </button>
          );
        })}
      </div>

      {activeBucket && (
        <button
          type="button"
          onClick={() => onToggleHour(null)}
          className="inline-flex shrink-0 items-center gap-1 rounded border border-accent-brand/50 bg-accent-active px-1.5 py-0.5 font-mono text-[0.625rem] font-semibold text-bright hover:bg-accent-brand/30"
          title="Clear hour filter"
        >
          <span>{activeBucket.label}</span>
          <X className="h-2.5 w-2.5" aria-hidden="true" />
        </button>
      )}
    </div>
  );
}
