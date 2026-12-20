import { useEffect, useMemo, useState } from "react";
import { Activity, AlertTriangle, ChevronDown, ChevronRight, Database, Layers, RefreshCw, Search, Server } from "lucide-react";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Card } from "../../components/ui/card";
import { Input } from "../../components/ui/input";
import { cn } from "../../lib/utils";
import type { KnowledgeDetailItem } from "./KnowledgeDetailDrawer";
import { formatKnowledgeTimestamp } from "./knowledgeUtils";

export interface SplunkTelemetrySourceRow {
  source: string;
  event_count: number;
  last_seen_at: string;
  cim_models: string[];
  silent_over_24h?: boolean;
  host_count?: number;
  sample_fields?: string[];
}

export interface SplunkTelemetrySourcetypeRow {
  sourcetype: string;
  event_count: number;
  last_seen_at: string;
  cim_models: string[];
  sources: SplunkTelemetrySourceRow[];
}

export interface SplunkTelemetryIndexRow {
  index: string;
  event_count: number;
  last_seen_at: string;
  cim_models: string[];
  sourcetypes: SplunkTelemetrySourcetypeRow[];
}

export interface SplunkTelemetrySnapshot {
  tenant_id: string;
  synced_at: string;
  indexes: SplunkTelemetryIndexRow[];
  total_events: number;
  silent_source_count: number;
}

export interface SplunkTelemetryAdapter {
  loadTelemetry?: (tenantId: string) => Promise<SplunkTelemetrySnapshot>;
  syncTelemetry?: (tenantId: string) => Promise<SplunkTelemetrySnapshot>;
}

export interface SplunkTelemetryTabProps {
  tenantId: string;
  timezone?: string;
  adapter?: SplunkTelemetryAdapter;
  onSelectDetail?: (item: KnowledgeDetailItem) => void;
  onSnapshotLoaded?: (snapshot: SplunkTelemetrySnapshot) => void;
  onStatus?: (msg: string) => void;
}

const DAY_MS = 24 * 60 * 60 * 1000;

export function isSourceSilentOver24h(row: Pick<SplunkTelemetrySourceRow, "last_seen_at" | "silent_over_24h">): boolean {
  if (typeof row.silent_over_24h === "boolean") return row.silent_over_24h;
  const ts = Date.parse(row.last_seen_at);
  return Number.isFinite(ts) && Date.now() - ts > DAY_MS;
}

export function buildPreviewTelemetrySnapshot(tenantId: string): SplunkTelemetrySnapshot {
  const nowMs = Date.now();
  const ago = (h: number) => new Date(nowMs - h * 3_600_000).toISOString();
  const indexes: SplunkTelemetryIndexRow[] = [
    {
      index: "wineventlog",
      event_count: 18420,
      last_seen_at: ago(0.25),
      cim_models: ["Authentication", "Endpoint.Processes"],
      sourcetypes: [
        {
          sourcetype: "XmlWinEventLog:Security",
          event_count: 15200,
          last_seen_at: ago(0.25),
          cim_models: ["Authentication"],
          sources: [{ source: "WinEventLog:Security", event_count: 15200, last_seen_at: ago(0.25), cim_models: ["Authentication"], silent_over_24h: false, host_count: 24, sample_fields: ["user", "src_ip", "action", "EventCode"] }],
        },
        {
          sourcetype: "XmlWinEventLog:Sysmon",
          event_count: 3220,
          last_seen_at: ago(38),
          cim_models: ["Endpoint.Processes"],
          sources: [{ source: "WinEventLog:Microsoft-Windows-Sysmon/Operational", event_count: 3220, last_seen_at: ago(38), cim_models: ["Endpoint.Processes"], silent_over_24h: true, host_count: 6, sample_fields: ["host", "Image", "CommandLine", "ParentImage"] }],
        },
      ],
    },
    {
      index: "network",
      event_count: 9640,
      last_seen_at: ago(0.5),
      cim_models: ["Network_Traffic", "Network_Resolution"],
      sourcetypes: [
        {
          sourcetype: "pan:traffic",
          event_count: 9640,
          last_seen_at: ago(0.5),
          cim_models: ["Network_Traffic"],
          sources: [{ source: "udp:514", event_count: 9640, last_seen_at: ago(0.5), cim_models: ["Network_Traffic"], silent_over_24h: false, host_count: 4, sample_fields: ["src_ip", "dest_ip", "dest_port", "bytes"] }],
        },
      ],
    },
  ];
  const silentCount = indexes.reduce((a, idx) => a + idx.sourcetypes.reduce((b, st) => b + st.sources.filter(isSourceSilentOver24h).length, 0), 0);
  return { tenant_id: tenantId, synced_at: ago(0), indexes, total_events: indexes.reduce((a, idx) => a + idx.event_count, 0), silent_source_count: silentCount };
}

function formatCount(n: number): string {
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(1)}M`;
  if (n >= 1_000) return `${(n / 1_000).toFixed(1)}k`;
  return String(n);
}

export function SplunkTelemetryTab({
  tenantId,
  timezone,
  adapter,
  onSelectDetail,
  onSnapshotLoaded,
  onStatus,
}: SplunkTelemetryTabProps) {
  const [snapshot, setSnapshot] = useState<SplunkTelemetrySnapshot | null>(null);
  const [loading, setLoading] = useState(false);
  const [syncing, setSyncing] = useState(false);
  const [error, setError] = useState("");
  const [query, setQuery] = useState("");
  const [silentOnly, setSilentOnly] = useState(false);
  const [expandedIndexes, setExpandedIndexes] = useState<Record<string, boolean>>({});
  const [expandedSourcetypes, setExpandedSourcetypes] = useState<Record<string, boolean>>({});

  const cleanTenant = tenantId.trim();
  const isInvalidTenant = !cleanTenant || cleanTenant === "__all__" || cleanTenant.toLowerCase() === "global";

  useEffect(() => {
    if (isInvalidTenant) { setSnapshot(null); setError(""); return; }
    let cancelled = false;
    setLoading(true);
    setError("");
    const loadPromise = adapter?.loadTelemetry ? adapter.loadTelemetry(cleanTenant) : Promise.resolve(buildPreviewTelemetrySnapshot(cleanTenant));
    void loadPromise
      .then((snap) => { if (!cancelled) { setSnapshot(snap); onSnapshotLoaded?.(snap); } })
      .catch((err) => {
        if (cancelled) return;
        const msg = err instanceof Error ? err.message : String(err);
        setError(msg);
        onStatus?.(`Failed to load Splunk telemetry: ${msg}`);
      })
      .finally(() => { if (!cancelled) setLoading(false); });
    return () => { cancelled = true; };
  }, [cleanTenant, isInvalidTenant, adapter]);

  async function handleSync() {
    if (isInvalidTenant || syncing) return;
    setSyncing(true);
    setError("");
    try {
      const next = adapter?.syncTelemetry ? await adapter.syncTelemetry(cleanTenant) : buildPreviewTelemetrySnapshot(cleanTenant);
      setSnapshot(next);
      onSnapshotLoaded?.(next);
      onStatus?.(`Synced telemetry for ${cleanTenant}: ${next.indexes.length} index(es), ${next.silent_source_count} silent source(s).`);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setError(msg);
      onStatus?.(`Telemetry sync failed: ${msg}`);
    } finally {
      setSyncing(false);
    }
  }

  const filteredIndexes = useMemo(() => {
    if (!snapshot) return [];
    const q = query.trim().toLowerCase();
    return snapshot.indexes
      .map((idx) => {
        const idxHit = !q || idx.index.toLowerCase().includes(q) || idx.cim_models.some((c) => c.toLowerCase().includes(q));
        const sourcetypes = idx.sourcetypes
          .map((st) => {
            const stHit = !q || idxHit || st.sourcetype.toLowerCase().includes(q) || st.cim_models.some((c) => c.toLowerCase().includes(q));
            const sources = st.sources.filter((src) => {
              if (silentOnly && !isSourceSilentOver24h(src)) return false;
              return !q || stHit || src.source.toLowerCase().includes(q) || src.cim_models.some((c) => c.toLowerCase().includes(q));
            });
            return sources.length > 0 ? { ...st, sources } : null;
          })
          .filter((st): st is SplunkTelemetrySourcetypeRow => st !== null);
        return sourcetypes.length > 0 ? { ...idx, sourcetypes } : null;
      })
      .filter((idx): idx is SplunkTelemetryIndexRow => idx !== null);
  }, [snapshot, query, silentOnly]);

  if (isInvalidTenant) {
    return (
      <Card data-testid="splunk-telemetry-tab" className="flex flex-1 flex-col items-center justify-center gap-2 p-8 text-center text-xs text-muted-foreground">
        <Database className="h-7 w-7 opacity-45" aria-hidden="true" />
        <p className="font-medium text-bright">Select a tenant to inspect Splunk telemetry</p>
        <p>Choose any customer tenant in the sidebar to browse Index → Sourcetype → Source → CIM coverage.</p>
      </Card>
    );
  }

  return (
    <div data-testid="splunk-telemetry-tab" className="flex min-h-0 flex-1 flex-col gap-3 overflow-hidden">
      <div className="flex flex-wrap items-center justify-between gap-2 py-1">
        <div className="flex flex-wrap items-center gap-2 text-xs">
          <span className="font-mono text-[0.6875rem] font-semibold text-cyan-bright">{cleanTenant}</span>
          {snapshot && (
            <>
              <span className="text-muted-foreground">
                {snapshot.indexes.length} index{snapshot.indexes.length === 1 ? "" : "es"} · {formatCount(snapshot.total_events)} events
              </span>
              {snapshot.silent_source_count > 0 ? (
                <Badge variant="warn" className="gap-1">
                  <AlertTriangle className="h-3 w-3" aria-hidden="true" />
                  {snapshot.silent_source_count} silent (&gt;24h)
                </Badge>
              ) : (
                <Badge variant="ok">All sources active</Badge>
              )}
              {!adapter?.loadTelemetry && <Badge variant="meta" className="text-[10px]">Preview Telemetry</Badge>}
            </>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          <div className="relative">
            <Search className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-dim" aria-hidden="true" />
            <Input aria-label="Filter telemetry hierarchy" value={query} onChange={(e) => setQuery(e.target.value)} placeholder="Filter index, sourcetype, source, CIM..." className="h-7 w-56 rounded-lg border-border-rim bg-input-bg pl-8 text-xs focus-visible:border-accent-brand" />
          </div>
          <Button type="button" size="xs" variant={!silentOnly ? "secondary" : "ghost"} className="rounded-full" onClick={() => setSilentOnly(false)}>All</Button>
          <Button type="button" size="xs" variant={silentOnly ? "secondary" : "ghost"} className="rounded-full" onClick={() => setSilentOnly(true)}>Silent (&gt;24h)</Button>
          <Button type="button" size="xs" disabled={syncing || loading} onClick={() => void handleSync()} className="gap-1 rounded-full">
            <RefreshCw className={cn("h-3 w-3", (syncing || loading) && "animate-spin")} aria-hidden="true" />
            {syncing ? "Syncing..." : "Sync Telemetry"}
          </Button>
        </div>
      </div>

      {error && (
        <div role="alert" className="rounded-lg border border-destructive/60 bg-destructive-bg px-3 py-2 text-xs text-destructive-bright">{error}</div>
      )}

      <div className="sl-scroll-thin min-h-0 flex-1 overflow-y-auto pt-1">
        <div className="mb-2 flex items-center justify-between border-b border-border-hairline pb-2 text-[0.625rem] font-semibold uppercase tracking-wider text-dim">
          <span>Hierarchy: Index → Sourcetype → Source → CIM</span>
          {snapshot && (
            <span className="font-mono font-normal normal-case">
              Synced: <time dateTime={snapshot.synced_at} title={snapshot.synced_at}>{formatKnowledgeTimestamp(snapshot.synced_at, timezone)}</time>
            </span>
          )}
        </div>

        {loading ? (
          <div role="status" className="space-y-2 py-4">
            <div className="sl-skeleton h-9 rounded-md" />
            <div className="sl-skeleton h-9 rounded-md" />
          </div>
        ) : filteredIndexes.length === 0 ? (
          <div className="rounded border border-dashed border-border p-6 text-center text-xs text-muted-foreground">No telemetry rows match the current filter.</div>
        ) : (
          <div className="divide-y divide-border-hairline">
            {filteredIndexes.map((idx) => {
              const idxOpen = Boolean(expandedIndexes[idx.index]);
              const idxSilentCount = idx.sourcetypes.reduce((acc, st) => acc + st.sources.filter(isSourceSilentOver24h).length, 0);
              return (
                <section key={idx.index} className="sl-contain-pane bg-transparent" style={{ containIntrinsicSize: "auto 48px" }}>
                  <div className="flex items-center justify-between gap-2 px-3 py-2">
                    <button type="button" aria-expanded={idxOpen} onClick={() => setExpandedIndexes((p) => ({ ...p, [idx.index]: !p[idx.index] }))} className="flex min-w-0 flex-1 items-center gap-2 text-left text-xs font-semibold text-bright hover:text-cyan-bright">
                      {idxOpen ? <ChevronDown className="h-3.5 w-3.5 shrink-0" /> : <ChevronRight className="h-3.5 w-3.5 shrink-0" />}
                      <Database className="h-3.5 w-3.5 shrink-0 text-cyan-bright" aria-hidden="true" />
                      <span className="truncate font-mono">{idx.index}</span>
                      <span className="shrink-0 font-mono text-[10px] font-normal text-muted-foreground">{formatCount(idx.event_count)} events</span>
                      {idxSilentCount > 0 && <Badge variant="warn" className="text-[10px]">{idxSilentCount} silent</Badge>}
                    </button>
                    <div className="flex shrink-0 flex-wrap items-center gap-1">
                      {idx.cim_models.map((cim) => <Badge key={cim} variant="meta" className="font-mono text-[10px]">{cim}</Badge>)}
                      {onSelectDetail && (
                        <Button type="button" size="xs" variant="ghost" onClick={() => onSelectDetail({ kind: "telemetry", tenantId: cleanTenant, level: "index", title: idx.index, index: idx.index, eventCount: idx.event_count, lastSeenAt: idx.last_seen_at, cimModels: idx.cim_models, silentOver24h: idxSilentCount > 0 })}>
                          Inspect
                        </Button>
                      )}
                    </div>
                  </div>

                  {idxOpen && (
                    <div className="space-y-1.5 border-t border-border/50 px-3 py-2 pl-7">
                      {idx.sourcetypes.map((st) => {
                        const stKey = `${idx.index}::${st.sourcetype}`;
                        const stOpen = Boolean(expandedSourcetypes[stKey]);
                        return (
                          <div key={stKey} className="rounded-md border border-border/50 bg-card/75">
                            <div className="flex items-center justify-between gap-2 px-2.5 py-1.5">
                              <button type="button" aria-expanded={stOpen} onClick={() => setExpandedSourcetypes((p) => ({ ...p, [stKey]: !p[stKey] }))} className="flex min-w-0 flex-1 items-center gap-1.5 text-left text-xs font-medium text-bright hover:text-cyan-bright">
                                {stOpen ? <ChevronDown className="h-3 w-3 shrink-0" /> : <ChevronRight className="h-3 w-3 shrink-0" />}
                                <Layers className="h-3 w-3 shrink-0 text-accent-bright" aria-hidden="true" />
                                <span className="truncate font-mono">{st.sourcetype}</span>
                                <span className="shrink-0 font-mono text-[10px] font-normal text-muted-foreground">{formatCount(st.event_count)}</span>
                              </button>
                              <div className="flex shrink-0 flex-wrap items-center gap-1">
                                {st.cim_models.map((cim) => <Badge key={cim} variant="subtle" className="font-mono text-[10px]">{cim}</Badge>)}
                              </div>
                            </div>

                            {stOpen && (
                              <div className="divide-y divide-border/40 border-t border-border/40 pl-5">
                                {st.sources.map((src) => {
                                  const silent = isSourceSilentOver24h(src);
                                  return (
                                    <button
                                      key={`${stKey}::${src.source}`}
                                      type="button"
                                      onClick={() => onSelectDetail?.({ kind: "telemetry", tenantId: cleanTenant, level: "source", title: src.source, index: idx.index, sourcetype: st.sourcetype, eventCount: src.event_count, lastSeenAt: src.last_seen_at, cimModels: src.cim_models, silentOver24h: silent, hostCount: src.host_count, sampleFields: src.sample_fields })}
                                      className="flex w-full flex-wrap items-center justify-between gap-2 px-2.5 py-2 text-left text-xs transition-colors hover:bg-hover/60"
                                    >
                                      <div className="flex min-w-0 items-center gap-2">
                                        <Server className="h-3 w-3 shrink-0 text-dim" aria-hidden="true" />
                                        <span className="truncate font-mono text-bright">{src.source}</span>
                                        {silent ? (
                                          <Badge variant="warn" data-testid="silent-source-badge" className="gap-1 text-[10px]">
                                            <AlertTriangle className="h-2.5 w-2.5" aria-hidden="true" />Silent &gt;24h
                                          </Badge>
                                        ) : (
                                          <Badge variant="ok" className="gap-1 text-[10px]">
                                            <Activity className="h-2.5 w-2.5" aria-hidden="true" />Active
                                          </Badge>
                                        )}
                                      </div>
                                      <div className="flex shrink-0 flex-wrap items-center gap-1.5">
                                        <span className="font-mono text-[10px] text-muted-foreground">{formatCount(src.event_count)} events</span>
                                        {src.cim_models.map((cim) => <Badge key={cim} variant="cyan" className="font-mono text-[9.5px]">{cim}</Badge>)}
                                      </div>
                                    </button>
                                  );
                                })}
                              </div>
                            )}
                          </div>
                        );
                      })}
                    </div>
                  )}
                </section>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
}
