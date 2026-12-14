import { useDeferredValue, useMemo, useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  ChevronRight,
  Clock,
  KeyRound,
  Radar,
  Settings,
  ShieldCheck,
} from "lucide-react";
import { Badge } from "../../../components/ui/badge";
import { Button } from "../../../components/ui/button";
import { Card } from "../../../components/ui/card";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "../../../components/ui/tabs";
import type { AlertQueueItem, OsintFeedCatalogResponse, OsintLookupBundle } from "../../../types";
import { computeCompositeVerdict, extractQueueIocs } from "./osintTypes";

interface OsintDefaultViewProps {
  catalog: OsintFeedCatalogResponse | null;
  queueItems: AlertQueueItem[];
  recentHistory: OsintLookupBundle[];
  onEnrichIndicator: (indicator: string) => void;
  onSelectHistory: (bundle: OsintLookupBundle) => void;
  onOpenOsintSettings?: () => void;
}

type KindFilter = "all" | "ip" | "domain" | "url" | "hash" | "cve";

const KIND_FILTERS: Array<{ id: KindFilter; label: string }> = [
  { id: "all", label: "All" },
  { id: "ip", label: "IP" },
  { id: "domain", label: "Domain" },
  { id: "url", label: "URL" },
  { id: "hash", label: "Hash" },
  { id: "cve", label: "CVE" },
];

function matchesKindFilter(supportedKinds: string[], filter: KindFilter): boolean {
  if (filter === "all") return true;
  if (filter === "ip") return supportedKinds.includes("ipv4") || supportedKinds.includes("ipv6");
  if (filter === "hash") {
    return (
      supportedKinds.includes("sha256") ||
      supportedKinds.includes("sha1") ||
      supportedKinds.includes("md5")
    );
  }
  return supportedKinds.includes(filter);
}

function tierLabel(tier: string): string {
  if (tier === "zero_key") return "Zero-Key";
  if (tier === "commercial") return "Commercial";
  return "API Key";
}

function severityDotClass(sev: string): string {
  if (sev === "critical" || sev === "high") return "bg-destructive";
  if (sev === "medium") return "bg-warn";
  return "bg-cyan-bright";
}

export function OsintDefaultView({
  catalog,
  queueItems,
  recentHistory,
  onEnrichIndicator,
  onSelectHistory,
  onOpenOsintSettings,
}: OsintDefaultViewProps) {
  const [kindFilter, setKindFilter] = useState<KindFilter>("all");
  const deferredFilter = useDeferredValue(kindFilter);

  const feeds = catalog?.feeds ?? [];
  const activeFeeds = useMemo(
    () => feeds.filter((f) => f.enabled && f.configured),
    [feeds],
  );
  const optionalFeeds = useMemo(
    () => feeds.filter((f) => !(f.enabled && f.configured)),
    [feeds],
  );

  const filteredActive = useMemo(
    () => activeFeeds.filter((f) => matchesKindFilter(f.supported_kinds, deferredFilter)),
    [activeFeeds, deferredFilter],
  );

  const zeroKeyCount = activeFeeds.filter((f) => f.tier === "zero_key").length;
  const keyedActiveCount = activeFeeds.length - zeroKeyCount;
  const queueIocs = useMemo(() => extractQueueIocs(queueItems), [queueItems]);

  return (
    <div
      className="flex min-h-0 flex-1 flex-col gap-3 overflow-hidden"
      data-testid="osint-readiness-summary"
    >
      {catalog && !catalog.osint_enabled && (
        <div className="flex shrink-0 flex-wrap items-center justify-between gap-2 rounded-md border border-warn/50 bg-warn/10 px-3 py-2 text-xs">
          <div className="flex items-center gap-2 text-bright">
            <AlertTriangle className="h-4 w-4 shrink-0 text-warn" aria-hidden="true" />
            <span>
              Passive OSINT enrichment is currently disabled in workspace settings.
            </span>
          </div>
          {onOpenOsintSettings && (
            <Button type="button" size="xs" variant="outline" onClick={onOpenOsintSettings}>
              <Settings className="mr-1 h-3 w-3" aria-hidden="true" />
              Enable in Settings
            </Button>
          )}
        </div>
      )}

      <div className="grid min-h-0 flex-1 grid-cols-1 gap-3 lg:grid-cols-[minmax(0,1.5fr)_minmax(290px,1fr)]">
        <Card className="flex min-h-0 flex-col gap-3 overflow-hidden border-border/60 bg-card p-3.5">
          <div className="flex shrink-0 flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-2">
              <div className="flex items-center gap-1.5 text-xs font-semibold text-bright">
                <ShieldCheck className="h-4 w-4 text-ok-bright" aria-hidden="true" />
                <span>Active Enrichment Feeds</span>
              </div>
              <Badge variant="ok" className="text-[0.625rem] tabular-nums">
                {zeroKeyCount} Zero-Key Ready
              </Badge>
              {keyedActiveCount > 0 && (
                <Badge variant="cyan" className="text-[0.625rem] tabular-nums">
                  {keyedActiveCount} Keyed Active
                </Badge>
              )}
            </div>

            <div className="flex flex-wrap items-center gap-1">
              {KIND_FILTERS.map((opt) => (
                <Button
                  key={opt.id}
                  type="button"
                  size="xs"
                  variant={kindFilter === opt.id ? "default" : "ghost"}
                  aria-pressed={kindFilter === opt.id}
                  onClick={() => setKindFilter(opt.id)}
                >
                  {opt.label}
                </Button>
              ))}
            </div>
          </div>

          <div className="min-h-0 flex-1 overflow-y-auto pr-1">
            {filteredActive.length === 0 ? (
              <div className="flex h-full min-h-[140px] flex-col items-center justify-center gap-2 rounded border border-dashed border-border/60 p-4 text-center text-xs text-muted-foreground">
                <span>
                  {activeFeeds.length === 0
                    ? "No OSINT feeds are currently enabled."
                    : `No active feeds match the "${kindFilter}" indicator filter.`}
                </span>
                {activeFeeds.length > 0 ? (
                  <Button type="button" size="xs" variant="outline" onClick={() => setKindFilter("all")}>
                    Show All Active Feeds
                  </Button>
                ) : (
                  onOpenOsintSettings && (
                    <Button type="button" size="xs" variant="outline" onClick={onOpenOsintSettings}>
                      Configure in Settings
                    </Button>
                  )
                )}
              </div>
            ) : (
              <div className="grid grid-cols-1 gap-2.5 md:grid-cols-2">
                {filteredActive.map((feed) => (
                  <div
                    key={feed.id}
                    data-testid={`osint-active-feed-${feed.id}`}
                    className="flex flex-col justify-between gap-2 rounded-md border border-border/55 bg-deep p-3 text-xs"
                  >
                    <div className="flex items-start justify-between gap-2">
                      <div className="flex items-center gap-1.5">
                        <CheckCircle2 className="h-3.5 w-3.5 shrink-0 text-ok-bright" aria-hidden="true" />
                        <span className="font-semibold text-bright">{feed.display_name}</span>
                      </div>
                      <div className="flex shrink-0 items-center gap-1">
                        <Badge
                          variant={feed.tier === "zero_key" ? "ok" : "cyan"}
                          className="text-[0.6rem]"
                        >
                          {tierLabel(feed.tier)}
                        </Badge>
                        {feed.cache_note && feed.cache_note !== "Live" && (
                          <Badge variant="meta" className="text-[0.6rem]">
                            {feed.cache_note}
                          </Badge>
                        )}
                      </div>
                    </div>

                    <p className="text-[0.6875rem] leading-relaxed text-muted-foreground">
                      {feed.what_it_returns}
                    </p>

                    <div className="flex flex-wrap items-center justify-between gap-1.5 pt-0.5">
                      <div className="flex flex-wrap gap-1">
                        {feed.supported_kinds.map((k) => (
                          <span
                            key={k}
                            className="rounded border border-border/50 bg-surface/60 px-1.5 py-0.5 font-mono text-[0.59375rem] uppercase text-dim"
                          >
                            {k}
                          </span>
                        ))}
                      </div>
                      <span className="text-[0.625rem] text-dim">{feed.category}</span>
                    </div>
                  </div>
                ))}
              </div>
            )}

            {optionalFeeds.length > 0 && (
              <details
                className="group mt-3 rounded-md border border-border/50 bg-deep/70 text-xs"
                data-testid="osint-optional-feeds-disclosure"
              >
                <summary className="flex cursor-pointer list-none items-center justify-between gap-2 px-3 py-2 text-[0.6875rem] text-muted-foreground hover:text-bright">
                  <span className="flex items-center gap-1.5">
                    <ChevronRight
                      className="h-3.5 w-3.5 transition-transform group-open:rotate-90"
                      aria-hidden="true"
                    />
                    <KeyRound className="h-3 w-3 text-cyan-bright" aria-hidden="true" />
                    <span>
                      Expand Coverage — {optionalFeeds.length} optional API-key feed
                      {optionalFeeds.length === 1 ? "" : "s"} not configured
                    </span>
                  </span>
                </summary>
                <div className="space-y-2 border-t border-border/40 px-3 py-2.5">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <p className="text-[0.65625rem] text-dim">
                      Tip: adding a single <span className="font-mono text-foreground">abuse.ch Auth-Key</span>{" "}
                      unlocks ThreatFox, MalwareBazaar, URLhaus, and Feodo Tracker together.
                    </p>
                    {onOpenOsintSettings && (
                      <Button
                        type="button"
                        size="xs"
                        variant="outline"
                        onClick={onOpenOsintSettings}
                      >
                        <Settings className="mr-1 h-3 w-3" aria-hidden="true" />
                        Configure in Settings
                      </Button>
                    )}
                  </div>
                  <div className="grid grid-cols-1 gap-1.5 sm:grid-cols-2">
                    {optionalFeeds.map((f) => (
                      <div
                        key={f.id}
                        className="flex items-center justify-between gap-2 rounded border border-border/40 bg-surface/40 px-2.5 py-1.5 text-[0.6875rem]"
                      >
                        <div className="min-w-0">
                          <div className="truncate font-medium text-foreground">{f.display_name}</div>
                          <div className="truncate font-mono text-[0.625rem] text-dim">
                            {f.setting_label ?? f.setting_key ?? "API key"}
                          </div>
                        </div>
                        <span className="shrink-0 font-mono text-[0.59375rem] uppercase text-dim">
                          {f.supported_kinds.slice(0, 3).join("·")}
                        </span>
                      </div>
                    ))}
                  </div>
                </div>
              </details>
            )}
          </div>
        </Card>

        <Card className="flex min-h-0 flex-col overflow-hidden border-border/60 bg-card p-3.5">
          <Tabs defaultValue="queue" className="flex min-h-0 flex-1 flex-col">
            <div className="flex shrink-0 items-center justify-between gap-2 pb-2">
              <TabsList className="w-full">
                <TabsTrigger value="queue" className="flex-1 gap-1.5 text-xs">
                  <Radar className="h-3.5 w-3.5" aria-hidden="true" />
                  Queue IOCs ({queueIocs.length})
                </TabsTrigger>
                <TabsTrigger value="recent" className="flex-1 gap-1.5 text-xs">
                  <Clock className="h-3.5 w-3.5" aria-hidden="true" />
                  Recent ({recentHistory.length})
                </TabsTrigger>
              </TabsList>
            </div>

            <TabsContent value="queue" className="mt-0 min-h-0 flex-1 overflow-y-auto pr-0.5 data-[state=inactive]:hidden">
              {queueIocs.length === 0 ? (
                <div className="flex h-full min-h-[140px] items-center justify-center rounded border border-dashed border-border/50 p-4 text-center text-[0.6875rem] text-muted-foreground">
                  No public IOCs extracted from active queue alerts.
                </div>
              ) : (
                <div className="space-y-1.5">
                  {queueIocs.map((ioc) => (
                    <div
                      key={ioc.value}
                      className="flex items-center justify-between gap-2 rounded border border-border/50 bg-deep px-2.5 py-2 text-xs"
                    >
                      <div className="min-w-0 flex-1">
                        <div className="flex items-center gap-1.5">
                          <span
                            className={`h-2 w-2 shrink-0 rounded-full ${severityDotClass(ioc.maxSeverity)}`}
                            aria-hidden="true"
                          />
                          <span className="truncate font-mono text-[0.71875rem] font-medium text-bright">
                            {ioc.value}
                          </span>
                        </div>
                        <div className="mt-0.5 flex items-center gap-2 text-[0.625rem] text-dim">
                          <span className="uppercase">{ioc.kind}</span>
                          <span>·</span>
                          <span>
                            {ioc.alertCount} alert{ioc.alertCount === 1 ? "" : "s"}
                          </span>
                        </div>
                      </div>
                      <Button
                        type="button"
                        size="xs"
                        variant="outline"
                        onClick={() => onEnrichIndicator(ioc.value)}
                      >
                        Enrich
                      </Button>
                    </div>
                  ))}
                </div>
              )}
            </TabsContent>

            <TabsContent value="recent" className="mt-0 min-h-0 flex-1 overflow-y-auto pr-0.5 data-[state=inactive]:hidden">
              {recentHistory.length === 0 ? (
                <div className="flex h-full min-h-[140px] items-center justify-center rounded border border-dashed border-border/50 p-4 text-center text-[0.6875rem] text-muted-foreground">
                  Recent enrichments from this session appear here for instant reload.
                </div>
              ) : (
                <div className="space-y-1.5">
                  {recentHistory.map((item) => {
                    const v = computeCompositeVerdict(item);
                    const badgeVar =
                      v.level === "malicious"
                        ? "destructive"
                        : v.level === "suspicious"
                          ? "warn"
                          : v.level === "clean"
                            ? "ok"
                            : "cyan";
                    return (
                      <button
                        key={`${item.indicator}-${item.queried_at ?? ""}`}
                        type="button"
                        onClick={() => onSelectHistory(item)}
                        className="flex w-full items-center justify-between gap-2 rounded border border-border/50 bg-deep px-2.5 py-2 text-left text-xs transition-colors hover:border-cyan/60 hover:bg-accent/40"
                      >
                        <div className="min-w-0 flex-1">
                          <div className="truncate font-mono text-[0.71875rem] font-medium text-bright">
                            {item.indicator}
                          </div>
                          <div className="mt-0.5 text-[0.625rem] text-dim">
                            {item.kind.toUpperCase()} · {v.activeHits.length} active
                          </div>
                        </div>
                        <Badge variant={badgeVar} className="shrink-0 text-[0.6rem]">
                          {v.label}
                        </Badge>
                      </button>
                    );
                  })}
                </div>
              )}
            </TabsContent>
          </Tabs>
        </Card>
      </div>
    </div>
  );
}
