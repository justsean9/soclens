import { useDeferredValue, useMemo, useState } from "react";
import {
  ChevronRight,
  Copy,
  Download,
  ExternalLink,
  Eye,
  KeyRound,
  Settings,
  ShieldOff,
  Sparkles,
  X,
} from "lucide-react";
import { Badge } from "../../../components/ui/badge";
import { Button } from "../../../components/ui/button";
import { Card } from "../../../components/ui/card";
import { soclensApi } from "../../../ipc/client";
import { copyTextSafely, downloadBlobSafely } from "../../../lib/clipboard";
import type { OsintFeedHit, OsintLookupBundle } from "../../../types";
import {
  classifyHitBucket,
  computeCompositeVerdict,
  defangIndicator,
  extractSynthesizedContext,
  formatHuntPrompt,
  formatTriageMarkdown,
  isSafeExternalHttpsUrl,
  type HitBucket,
  type ResultsFilter,
} from "./osintTypes";

interface OsintResultsViewProps {
  bundle: OsintLookupBundle;
  onClear: () => void;
  onInspectHit: (hit: OsintFeedHit) => void;
  onPivotIndicator: (indicator: string) => void;
  onPivotToHunt?: (prompt: string) => void;
  onOpenOsintSettings?: () => void;
  onStatus: (msg: string) => void;
}

function bucketAccentClass(bucket: HitBucket): string {
  if (bucket === "malicious") return "border-l-2 border-l-destructive";
  if (bucket === "suspicious") return "border-l-2 border-l-warn";
  if (bucket === "clean") return "border-l-2 border-l-ok";
  if (bucket === "info") return "border-l-2 border-l-cyan";
  return "border-l-2 border-l-border";
}

function bucketBadgeVariant(bucket: HitBucket): "destructive" | "warn" | "ok" | "cyan" | "secondary" {
  if (bucket === "malicious") return "destructive";
  if (bucket === "suspicious") return "warn";
  if (bucket === "clean") return "ok";
  if (bucket === "info") return "cyan";
  return "secondary";
}

function bucketLabel(hit: OsintFeedHit, bucket: HitBucket): string {
  if (bucket === "error") return hit.status.replace(/_/g, " ");
  return hit.verdict || bucket;
}

export function OsintResultsView({
  bundle,
  onClear,
  onInspectHit,
  onPivotIndicator,
  onPivotToHunt,
  onOpenOsintSettings,
  onStatus,
}: OsintResultsViewProps) {
  const [filter, setFilter] = useState<ResultsFilter>("active");
  const deferredFilter = useDeferredValue(filter);

  const composite = useMemo(() => computeCompositeVerdict(bundle), [bundle]);
  const contextItems = useMemo(() => extractSynthesizedContext(bundle), [bundle]);

  const filteredActiveHits = useMemo(() => {
    if (deferredFilter === "active") return composite.activeHits;
    return composite.activeHits.filter((hit) => {
      const b = classifyHitBucket(hit);
      if (deferredFilter === "findings") return b === "malicious" || b === "suspicious";
      if (deferredFilter === "info_clean") return b === "info" || b === "clean";
      return b === "error";
    });
  }, [composite.activeHits, deferredFilter]);

  const findingsCount = composite.counts.malicious + composite.counts.suspicious;
  const infoCleanCount = composite.counts.info + composite.counts.clean;
  const hiddenNeedsKey = composite.hiddenHits.filter((h) => classifyHitBucket(h) === "needs_key");
  const hiddenNotApplicable = composite.hiddenHits.filter((h) => classifyHitBucket(h) === "not_applicable");

  const compositeBadgeVariant =
    composite.level === "malicious" || composite.level === "blocked"
      ? "destructive"
      : composite.level === "suspicious"
        ? "warn"
        : composite.level === "clean"
          ? "ok"
          : composite.level === "info"
            ? "cyan"
            : "secondary";

  const totalActive = Math.max(composite.activeHits.length, 1);

  return (
    <div
      className="flex min-h-0 flex-1 flex-col gap-3 overflow-hidden"
      data-testid="osint-results-section"
    >
      <Card className="shrink-0 space-y-2.5 border-border/60 bg-card p-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-2">
            <strong className="font-mono text-sm font-semibold text-bright">
              {bundle.indicator}
            </strong>
            <Badge variant="cyan" className="uppercase">
              {bundle.kind}
            </Badge>
            <Badge variant={compositeBadgeVariant}>{composite.label}</Badge>
            {composite.maxScore !== null && (
              <Badge variant="meta" className="tabular-nums">
                Max Score: {composite.maxScore}/100
              </Badge>
            )}
            <span className="text-[0.6875rem] tabular-nums text-muted-foreground">
              {composite.activeHits.length} active · {bundle.feeds.length} total
              {typeof bundle.duration_ms === "number" && bundle.duration_ms > 0
                ? ` · ${bundle.duration_ms} ms`
                : ""}
            </span>
          </div>

          <div className="flex flex-wrap items-center gap-1.5">
            <Button
              type="button"
              size="xs"
              variant="outline"
              onClick={() => {
                void copyTextSafely(bundle.indicator).then((ok) =>
                  onStatus(ok ? "Copied indicator." : "Clipboard unavailable."),
                );
              }}
            >
              <Copy className="mr-1 h-3 w-3" aria-hidden="true" />
              Copy
            </Button>
            <Button
              type="button"
              size="xs"
              variant="outline"
              onClick={() => {
                void copyTextSafely(defangIndicator(bundle.indicator)).then((ok) =>
                  onStatus(ok ? "Copied defanged indicator." : "Clipboard unavailable."),
                );
              }}
            >
              <ShieldOff className="mr-1 h-3 w-3" aria-hidden="true" />
              Defang
            </Button>
            <Button
              type="button"
              size="xs"
              variant="outline"
              onClick={() => {
                void copyTextSafely(formatTriageMarkdown(bundle)).then((ok) =>
                  onStatus(ok ? "Copied Markdown triage summary." : "Clipboard unavailable."),
                );
              }}
            >
              Copy MD
            </Button>
            <Button
              type="button"
              size="xs"
              variant="outline"
              onClick={() => {
                downloadBlobSafely(
                  JSON.stringify(bundle, null, 2),
                  `osint-${bundle.indicator.replace(/[^a-zA-Z0-9._-]/g, "_")}.json`,
                  "application/json",
                );
                onStatus("Exported OSINT bundle JSON.");
              }}
            >
              <Download className="mr-1 h-3 w-3" aria-hidden="true" />
              JSON
            </Button>
            {onPivotToHunt &&
              composite.level !== "blocked" &&
              bundle.kind !== "blocked" &&
              bundle.kind !== "unknown" && (
              <Button
                type="button"
                size="xs"
                variant="default"
                onClick={() => onPivotToHunt(formatHuntPrompt(bundle))}
              >
                <Sparkles className="mr-1 h-3 w-3" aria-hidden="true" />
                Hunt in AI Chat
              </Button>
            )}
            <Button type="button" size="xs" variant="ghost" onClick={onClear}>
              <X className="mr-1 h-3 w-3" aria-hidden="true" />
              Clear
            </Button>
          </div>
        </div>

        <div className="flex h-1.5 w-full overflow-hidden rounded-full bg-deep" aria-hidden="true">
          {composite.counts.malicious > 0 && (
            <div
              className="bg-destructive"
              style={{ width: `${(composite.counts.malicious / totalActive) * 100}%` }}
            />
          )}
          {composite.counts.suspicious > 0 && (
            <div
              className="bg-warn"
              style={{ width: `${(composite.counts.suspicious / totalActive) * 100}%` }}
            />
          )}
          {composite.counts.info > 0 && (
            <div
              className="bg-cyan"
              style={{ width: `${(composite.counts.info / totalActive) * 100}%` }}
            />
          )}
          {composite.counts.clean > 0 && (
            <div
              className="bg-ok"
              style={{ width: `${(composite.counts.clean / totalActive) * 100}%` }}
            />
          )}
        </div>

        {contextItems.length > 0 && (
          <div className="grid grid-cols-1 gap-2 pt-0.5 sm:grid-cols-2 lg:grid-cols-4 xl:grid-cols-5">
            {contextItems.map((ctx) => (
              <div
                key={ctx.label}
                className="rounded border border-border/50 bg-deep px-2.5 py-1.5 text-xs"
              >
                <div className="text-[0.625rem] uppercase tracking-wide text-dim">{ctx.label}</div>
                {ctx.pivotValue ? (
                  <button
                    type="button"
                    onClick={() => onPivotIndicator(ctx.pivotValue!)}
                    className="mt-0.5 truncate text-left font-mono text-[0.71875rem] font-medium text-cyan-bright hover:underline"
                    title={`Enrich ${ctx.pivotValue}`}
                  >
                    {ctx.value}
                  </button>
                ) : (
                  <div className="mt-0.5 truncate font-mono text-[0.71875rem] text-bright" title={ctx.value}>
                    {ctx.value}
                  </div>
                )}
              </div>
            ))}
          </div>
        )}

        <div className="flex flex-wrap items-center justify-between gap-2 border-t border-border/40 pt-2">
          <div className="flex flex-wrap items-center gap-1.5">
            {(
              [
                { id: "active", label: `Active (${composite.activeHits.length})` },
                { id: "findings", label: `Findings (${findingsCount})` },
                { id: "info_clean", label: `Info & Clean (${infoCleanCount})` },
                { id: "errors", label: `Errors (${composite.counts.error})` },
              ] as const
            ).map((opt) => (
              <Button
                key={opt.id}
                type="button"
                size="xs"
                variant={filter === opt.id ? "default" : "outline"}
                aria-pressed={filter === opt.id}
                onClick={() => setFilter(opt.id)}
              >
                {opt.label}
              </Button>
            ))}
          </div>
          <span className="text-[0.65625rem] text-dim">Sorted by severity</span>
        </div>
      </Card>

      <div className="min-h-0 flex-1 overflow-y-auto pr-1">
        {filteredActiveHits.length === 0 ? (
          <Card className="flex flex-col items-center justify-center gap-2 border-dashed p-6 text-xs text-muted-foreground">
            <span>No active feed responses match this filter.</span>
            <Button type="button" size="xs" variant="outline" onClick={() => setFilter("active")}>
              Show Active Feeds ({composite.activeHits.length})
            </Button>
          </Card>
        ) : (
          <div className="grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-3">
            {filteredActiveHits.map((hit) => {
              const bucket = classifyHitBucket(hit);
              const title = hit.display_name || hit.feed;
              const metrics = hit.metrics ?? [];
              const tags = hit.tags ?? [];
              return (
                <Card
                  key={hit.feed}
                  data-testid={`osint-hit-${hit.feed}`}
                  className={`flex flex-col justify-between gap-2.5 border-border/55 bg-card p-3.5 text-xs ${bucketAccentClass(bucket)}`}
                >
                  <div className="space-y-2">
                    <div className="flex items-start justify-between gap-2">
                      <div className="min-w-0">
                        <div className="truncate text-xs font-semibold text-bright">{title}</div>
                        <div className="mt-0.5 flex items-center gap-1.5 text-[0.625rem] text-dim">
                          <span>
                            {hit.tier === "zero_key"
                              ? "Zero-Key"
                              : hit.tier === "commercial"
                                ? "Commercial"
                                : "API Key"}
                          </span>
                          {typeof hit.latency_ms === "number" && hit.latency_ms > 0 && (
                            <span className="tabular-nums">· {hit.latency_ms} ms</span>
                          )}
                        </div>
                      </div>
                      <div className="flex shrink-0 items-center gap-1">
                        {typeof hit.score === "number" && (
                          <Badge variant="meta" className="tabular-nums text-[0.6rem]">
                            {hit.score}/100
                          </Badge>
                        )}
                        <Badge variant={bucketBadgeVariant(bucket)} className="capitalize">
                          {bucketLabel(hit, bucket)}
                        </Badge>
                      </div>
                    </div>

                    {metrics.length > 0 ? (
                      <dl className="space-y-1 rounded border border-border/40 bg-deep/70 px-2.5 py-2">
                        {metrics.slice(0, 4).map((m, idx) => (
                          <div key={`${m.label}-${idx}`} className="flex items-baseline justify-between gap-2 text-[0.6875rem]">
                            <dt className="shrink-0 text-dim">{m.label}</dt>
                            <dd className="truncate text-right font-mono text-foreground" title={m.value}>
                              {m.value}
                            </dd>
                          </div>
                        ))}
                      </dl>
                    ) : (
                      <p className="break-words text-[0.71875rem] leading-relaxed text-muted-foreground">
                        {hit.summary}
                      </p>
                    )}

                    {tags.length > 0 && (
                      <div className="flex flex-wrap gap-1">
                        {tags.slice(0, 5).map((tag, idx) => {
                          const canPivot =
                            /^CVE-\d{4}-\d{4,7}$/i.test(tag) ||
                            /^[a-z0-9.-]+\.[a-z]{2,}$/i.test(tag);
                          return canPivot ? (
                            <button
                              key={`${tag}-${idx}`}
                              type="button"
                              onClick={() => onPivotIndicator(tag)}
                              className="rounded border border-cyan/40 bg-deep px-1.5 py-0.5 font-mono text-[0.59375rem] text-cyan-bright hover:bg-accent"
                            >
                              {tag}
                            </button>
                          ) : (
                            <span
                              key={`${tag}-${idx}`}
                              className="rounded border border-border/50 bg-deep px-1.5 py-0.5 font-mono text-[0.59375rem] text-muted-foreground"
                            >
                              {tag}
                            </span>
                          );
                        })}
                      </div>
                    )}
                  </div>

                  <div className="flex items-center justify-between gap-2 border-t border-border/35 pt-2">
                    <Button type="button" size="xs" variant="ghost" onClick={() => onInspectHit(hit)}>
                      <Eye className="mr-1 h-3 w-3" aria-hidden="true" />
                      Inspect
                    </Button>
                    <div className="flex items-center gap-1">
                      <Button
                        type="button"
                        size="xs"
                        variant="ghost"
                        aria-label={`Copy ${title} summary`}
                        onClick={() => {
                          void copyTextSafely(`${title}: ${hit.summary}`).then((ok) =>
                            onStatus(ok ? `Copied ${title} summary.` : "Clipboard unavailable."),
                          );
                        }}
                      >
                        <Copy className="h-3 w-3" aria-hidden="true" />
                      </Button>
                      {isSafeExternalHttpsUrl(hit.external_url) && (
                        <Button
                          type="button"
                          size="xs"
                          variant="ghost"
                          aria-label={`Open ${title} in browser`}
                          className="h-6 w-6 p-0 text-dim hover:text-bright"
                          onClick={() => {
                            const url = hit.external_url;
                            if (!isSafeExternalHttpsUrl(url)) return;
                            void soclensApi
                              .openOsintExternalUrl(url)
                              .then(() => onStatus(`Opened ${title} in browser.`))
                              .catch((err) => onStatus(`Could not open provider portal: ${String(err)}`));
                          }}
                        >
                          <ExternalLink className="h-3 w-3" aria-hidden="true" />
                        </Button>
                      )}
                    </div>
                  </div>
                </Card>
              );
            })}
          </div>
        )}

        {composite.hiddenHits.length > 0 && (
          <details
            className="group mt-3 rounded-md border border-border/50 bg-deep/70 text-xs"
            data-testid="osint-hidden-feeds-disclosure"
          >
            <summary className="flex cursor-pointer list-none items-center justify-between gap-2 px-3 py-2 text-[0.6875rem] text-muted-foreground hover:text-bright">
              <span className="flex items-center gap-1.5">
                <ChevronRight
                  className="h-3.5 w-3.5 transition-transform group-open:rotate-90"
                  aria-hidden="true"
                />
                <span>
                  {hiddenNeedsKey.length > 0 &&
                    `${hiddenNeedsKey.length} unconfigured API-key feed${hiddenNeedsKey.length === 1 ? "" : "s"}`}
                  {hiddenNeedsKey.length > 0 && hiddenNotApplicable.length > 0 && " · "}
                  {hiddenNotApplicable.length > 0 &&
                    `${hiddenNotApplicable.length} not applicable for ${bundle.kind}`}
                </span>
              </span>
            </summary>
            <div className="space-y-2 border-t border-border/40 px-3 py-2.5">
              {hiddenNeedsKey.length > 0 && onOpenOsintSettings && (
                <div className="flex justify-end">
                  <Button
                    type="button"
                    size="xs"
                    variant="outline"
                    onClick={onOpenOsintSettings}
                  >
                    <Settings className="mr-1 h-3 w-3" aria-hidden="true" />
                    Configure Keys
                  </Button>
                </div>
              )}
              <div className="grid grid-cols-1 gap-1.5 sm:grid-cols-2 lg:grid-cols-3">
              {composite.hiddenHits.map((h) => (
                <div
                  key={h.feed}
                  className="flex items-center justify-between gap-2 rounded border border-border/40 bg-surface/40 px-2.5 py-1.5 text-[0.6875rem]"
                >
                  <span className="truncate font-medium text-muted-foreground">
                    {h.display_name || h.feed}
                  </span>
                  <span className="flex shrink-0 items-center gap-1 text-[0.625rem] text-dim">
                    {classifyHitBucket(h) === "needs_key" ? (
                      <>
                        <KeyRound className="h-2.5 w-2.5" aria-hidden="true" />
                        API Key
                      </>
                    ) : (
                      "N/A"
                    )}
                  </span>
                </div>
              ))}
              </div>
            </div>
          </details>
        )}
      </div>
    </div>
  );
}
