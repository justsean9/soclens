import { useDeferredValue, useEffect, useMemo, useRef, useState } from "react";
import {
  getEphemeralUiState,
  loadWorkspaceUiState,
  saveWorkspaceUiStatePatch,
  updateEphemeralUiState,
} from "../../lib/workspaceUiState";
import {
  Copy,
  ExternalLink,
  Network,
  Plus,
  Radar,
  Search,
  Sparkles,
  ZoomIn,
  ZoomOut,
} from "lucide-react";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Card } from "../../components/ui/card";
import { Input } from "../../components/ui/input";
import { soclensApi } from "../../ipc/client";
import { defangIndicator } from "../../lib/attackGraph";
import type {
  EntityKind,
  EntityMappingSuggestion,
  EntityNeighborhood,
  SocEntity,
} from "../../types";
import { EntityDriftPanel } from "./EntityDriftPanel";
import {
  formatEntityKindLabel,
  formatKnowledgeTimestamp,
  formatRelationLabel,
} from "./knowledgeUtils";

interface EntityMapTabProps {
  entities: SocEntity[];
  suggestions?: EntityMappingSuggestion[];
  selectedEntityId: string;
  tenantFilter: string;
  timezone?: string;
  onSelectEntity: (entityId: string) => void;
  onRefresh?: () => Promise<void> | void;
  onTeachForEntity: (entity: SocEntity) => void;
  onOpenAlert?: (alertId: string) => void;
  onPivotToOsint?: (indicator: string) => void;
  onUseInThreatHunt?: (prompt: string) => Promise<void>;
  onStatus: (msg: string) => void;
}

const KIND_FILTERS: Array<{ id: string; label: string }> = [
  { id: "all", label: "All" },
  { id: "host", label: "Hosts" },
  { id: "ip", label: "IPs" },
  { id: "user", label: "Users" },
  { id: "service_account", label: "Svc Accts" },
  { id: "process", label: "Processes" },
  { id: "change_ticket", label: "Tickets" },
  { id: "mitre_technique", label: "MITRE" },
  { id: "rule", label: "Rules" },
];

const KIND_COLORS: Record<EntityKind, string> = {
  host: "var(--cyan)",
  ip: "var(--accent)",
  user: "var(--purple)",
  service_account: "var(--accent-bright)",
  process: "var(--warn-bright)",
  domain: "var(--accent-soft)",
  url: "var(--warn)",
  email: "var(--purple)",
  hash: "var(--ok)",
  mitre_technique: "var(--sev-high)",
  change_ticket: "var(--ok-bright)",
  rule: "var(--danger)",
  splunk_index: "var(--text-muted)",
  cve: "var(--danger-bright)",
};

export function EntityMapTab({
  entities,
  suggestions = [],
  selectedEntityId,
  tenantFilter,
  timezone,
  onSelectEntity,
  onRefresh,
  onTeachForEntity,
  onOpenAlert,
  onPivotToOsint,
  onUseInThreatHunt,
  onStatus,
}: EntityMapTabProps) {
  const savedKbRef = useRef(loadWorkspaceUiState().knowledge);
  const [kindFilter, setKindFilter] = useState(() => savedKbRef.current.entityKindFilter);
  const [search, setSearch] = useState(() => getEphemeralUiState().entitySearch);
  const [zoom, setZoom] = useState(() => savedKbRef.current.entityZoom);
  const mountedRef = useRef(false);

  useEffect(() => {
    if (!mountedRef.current) {
      mountedRef.current = true;
      return;
    }
    saveWorkspaceUiStatePatch("knowledge", { entityKindFilter: kindFilter, entityZoom: zoom });
  }, [kindFilter, zoom]);

  useEffect(() => {
    updateEphemeralUiState({ entitySearch: search });
  }, [search]);
  const [neighborhood, setNeighborhood] = useState<EntityNeighborhood | null>(null);
  const [loadingHood, setLoadingHood] = useState(false);
  const [hoodError, setHoodError] = useState<string | null>(null);

  const deferredSearch = useDeferredValue(search);

  const filtered = useMemo(() => {
    const q = deferredSearch.trim().toLowerCase();
    const scopedTenant =
      tenantFilter && tenantFilter !== "__all__" && tenantFilter.toLowerCase() !== "global"
        ? tenantFilter
        : "";
    return entities.filter((e) => {
      if ((e.tenant_id || "").toLowerCase() === "global") return false;
      if (scopedTenant && e.tenant_id !== scopedTenant) return false;
      if (kindFilter !== "all" && e.entity_type !== kindFilter) return false;
      if (!q) return true;
      return (
        e.canonical_name.toLowerCase().includes(q) ||
        e.display_name.toLowerCase().includes(q) ||
        e.tenant_id.toLowerCase().includes(q) ||
        e.aliases.some((a) => a.toLowerCase().includes(q))
      );
    });
  }, [entities, kindFilter, deferredSearch, tenantFilter]);

  const activeEntity = useMemo(
    () => filtered.find((e) => e.entity_id === selectedEntityId) ?? filtered[0] ?? null,
    [filtered, selectedEntityId],
  );

  const suggestionsKey = suggestions.map((s) => `${s.suggestion_id}:${s.status}`).join(",");

  useEffect(() => {
    if (!activeEntity) {
      setNeighborhood(null);
      return;
    }
    let cancelled = false;
    setLoadingHood(true);
    setHoodError(null);
    const scope =
      tenantFilter === "__all__" || tenantFilter.toLowerCase() === "global"
        ? activeEntity.tenant_id
        : tenantFilter;
    void soclensApi
      .getEntityNeighborhood(activeEntity.entity_id, scope)
      .then((res) => {
        if (!cancelled) setNeighborhood(res);
      })
      .catch((err) => {
        if (!cancelled) {
          setNeighborhood(null);
          setHoodError(err instanceof Error ? err.message : String(err));
        }
      })
      .finally(() => {
        if (!cancelled) setLoadingHood(false);
      });
    return () => {
      cancelled = true;
    };
  }, [activeEntity?.entity_id, activeEntity?.tenant_id, tenantFilter, suggestionsKey]);

  const graphLayout = useMemo(() => {
    if (!neighborhood) return { nodes: [], edges: [] };
    const cx = 360;
    const cy = 220;
    const center = {
      id: neighborhood.entity.entity_id,
      label: neighborhood.entity.display_name || neighborhood.entity.canonical_name,
      kind: neighborhood.entity.entity_type,
      x: cx,
      y: cy,
      isCenter: true,
    };
    const neighbors = neighborhood.neighbors.slice(0, 10);
    const rx = 235;
    const ry = 155;
    const nodes = [
      center,
      ...neighbors.map((n, i) => {
        const angle = (2 * Math.PI * i) / Math.max(1, neighbors.length) - Math.PI / 2;
        return {
          id: n.entity_id,
          label: n.display_name || n.canonical_name,
          kind: n.entity_type,
          x: Math.round(cx + rx * Math.cos(angle)),
          y: Math.round(cy + ry * Math.sin(angle)),
          isCenter: false,
        };
      }),
    ];
    const nodeIds = new Set(nodes.map((n) => n.id));
    const edges = neighborhood.edges.filter(
      (ed) => nodeIds.has(ed.src_entity_id) && nodeIds.has(ed.dst_entity_id),
    );
    return { nodes, edges };
  }, [neighborhood]);

  const nodeLookup = useMemo(
    () => new Map(graphLayout.nodes.map((n) => [n.id, n])),
    [graphLayout.nodes],
  );

  return (
    <div className="flex min-h-0 flex-1 flex-col gap-3" data-testid="entity-map-tab">
      {suggestions.length > 0 && (
        <EntityDriftPanel
          suggestions={suggestions}
          onResolved={async () => {
            await onRefresh?.();
          }}
          onStatus={onStatus}
        />
      )}
      <div className="grid min-h-0 flex-1 grid-cols-1 gap-3 lg:grid-cols-[270px_minmax(340px,1fr)_360px]">
      {/* Left: Entity Directory */}
      <Card className="flex min-h-0 flex-col gap-2.5 overflow-hidden p-3">
        <div className="relative">
          <Search className="pointer-events-none absolute left-2.5 top-2.5 h-3.5 w-3.5 text-dim" />
          <Input
            aria-label="Search mapped entities"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search entities..."
            className="h-8 pl-8 text-xs"
          />
        </div>
        <div className="flex flex-wrap gap-1.5">
          {KIND_FILTERS.map((kf) => (
            <Button
              key={kf.id}
              type="button"
              size="xs"
              variant={kindFilter === kf.id ? "default" : "outline"}
              onClick={() => setKindFilter(kf.id)}
              className="h-6 px-2 text-[0.625rem]"
            >
              {kf.label}
            </Button>
          ))}
        </div>
        <div className="text-[0.6875rem] text-muted-foreground">
          {filtered.length} mapped entit{filtered.length === 1 ? "y" : "ies"}
        </div>
        <div className="flex-1 space-y-1.5 overflow-y-auto pr-1">
          {filtered.length === 0 ? (
            <div className="rounded border border-dashed border-border p-4 text-center text-xs text-muted-foreground">
              No mapped entities match your filter. Click &ldquo;Rebuild Entity Map&rdquo; to index alerts &amp; rules.
            </div>
          ) : (
            filtered.map((ent) => {
              const isSelected = activeEntity?.entity_id === ent.entity_id;
              return (
                <button
                  key={ent.entity_id}
                  type="button"
                  data-testid={`entity-row-${ent.canonical_name}`}
                  onClick={() => onSelectEntity(ent.entity_id)}
                  className={`w-full rounded-md border p-2 text-left transition ${
                    isSelected
                      ? "border-accent bg-accent/10"
                      : "border-border/70 bg-card hover:border-border-strong"
                  }`}
                >
                  <div className="flex items-center justify-between gap-1.5">
                    <div className="flex items-center gap-1">
                      <Badge variant="cyan" className="text-[0.59375rem]">
                        {formatEntityKindLabel(ent.entity_type)}
                      </Badge>
                      {ent.mapping_status && (
                        <Badge
                          variant={
                            ent.mapping_status === "verified"
                              ? "ok"
                              : ent.mapping_status === "drifted"
                                ? "warn"
                                : "destructive"
                          }
                          className="text-[0.5625rem] capitalize"
                        >
                          {ent.mapping_status}
                        </Badge>
                      )}
                    </div>
                    <span className="font-mono text-[0.625rem] text-muted-foreground">
                      {ent.sighting_count}x · {ent.tenant_id}
                    </span>
                  </div>
                  <div className="mt-1 truncate font-mono text-xs font-semibold text-bright">
                    {ent.display_name || ent.canonical_name}
                  </div>
                  {ent.aliases.length > 0 && (
                    <div className="mt-0.5 truncate text-[0.625rem] text-muted-foreground">
                      Aliases: {ent.aliases.join(", ")}
                    </div>
                  )}
                </button>
              );
            })
          )}
        </div>
      </Card>

      {/* Center: Interactive Relationship Graph */}
      <Card className="flex min-h-0 flex-col gap-2 overflow-hidden p-3">
        <div className="flex items-center justify-between gap-2">
          <div className="flex items-center gap-1.5 text-xs font-semibold text-bright">
            <Network className="h-4 w-4 text-cyan-bright" />
            Relationship Graph
            {neighborhood && (
              <span className="font-normal text-muted-foreground">
                ({graphLayout.nodes.length} nodes · {graphLayout.edges.length} edges)
              </span>
            )}
          </div>
          <div className="flex items-center gap-1">
            <Button
              type="button"
              size="xs"
              variant="outline"
              aria-label="Zoom out entity graph"
              onClick={() => setZoom((z) => Math.max(0.7, Number((z - 0.15).toFixed(2))))}
            >
              <ZoomOut className="h-3 w-3" />
            </Button>
            <Button type="button" size="xs" variant="outline" onClick={() => setZoom(1)}>
              {Math.round(zoom * 100)}%
            </Button>
            <Button
              type="button"
              size="xs"
              variant="outline"
              aria-label="Zoom in entity graph"
              onClick={() => setZoom((z) => Math.min(1.6, Number((z + 0.15).toFixed(2))))}
            >
              <ZoomIn className="h-3 w-3" />
            </Button>
          </div>
        </div>
        <div className="flex flex-1 items-center justify-center overflow-hidden rounded border border-border/60 bg-deep p-2">
          {!activeEntity ? (
            <div className="flex h-full min-h-[260px] items-center justify-center text-xs text-muted-foreground">
              Select an entity to visualize its semantic relationships.
            </div>
          ) : (
            (() => {
              const vbW = Math.round(720 / zoom);
              const vbH = Math.round(440 / zoom);
              const vbX = Math.round((720 - vbW) / 2);
              const vbY = Math.round((440 - vbH) / 2);
              const viewBox = zoom === 1 ? "0 0 720 440" : `${vbX} ${vbY} ${vbW} ${vbH}`;
              return (
            <svg
              viewBox={viewBox}
              preserveAspectRatio="xMidYMid meet"
              className="mx-auto block h-full w-full max-h-[420px] select-none"
              role="img"
              aria-label="Knowledge entity relationship graph"
            >
              {graphLayout.edges.map((ed) => {
                const s = nodeLookup.get(ed.src_entity_id);
                const d = nodeLookup.get(ed.dst_entity_id);
                if (!s || !d) return null;
                const mx = s.x + (d.x - s.x) * 0.48;
                const my = s.y + (d.y - s.y) * 0.48;
                const showInlineEdgeLabels = graphLayout.edges.length <= 8;
                return (
                  <g key={ed.edge_id}>
                    <title>{formatRelationLabel(ed.rel_type)}</title>
                    <line
                      x1={s.x}
                      y1={s.y}
                      x2={d.x}
                      y2={d.y}
                      stroke="var(--border-strong)"
                      strokeWidth={1.5}
                    />
                    {showInlineEdgeLabels && (
                      <text
                        x={mx}
                        y={my - 5}
                        textAnchor="middle"
                        fontSize="9.5"
                        fontWeight="500"
                        fill="var(--text-muted)"
                      >
                        {formatRelationLabel(ed.rel_type)}
                      </text>
                    )}
                  </g>
                );
              })}
              {graphLayout.nodes.map((n) => (
                <g
                  key={n.id}
                  onClick={() => onSelectEntity(n.id)}
                  style={{ cursor: "pointer" }}
                >
                  <title>{n.label}</title>
                  <circle
                    cx={n.x}
                    cy={n.y}
                    r={n.isCenter ? 22 : 16}
                    fill={KIND_COLORS[n.kind] ?? "var(--accent)"}
                    stroke={n.isCenter ? "var(--text-bright)" : "var(--bg-deep)"}
                    strokeWidth={n.isCenter ? 2.5 : 1.5}
                  />
                  <text
                    x={n.x}
                    y={n.y + (n.isCenter ? 34 : 28)}
                    textAnchor="middle"
                    fontSize={n.isCenter ? "10.5" : "9.5"}
                    fontWeight={n.isCenter ? "700" : "500"}
                    fill="var(--text)"
                  >
                    {n.label.length > 20 ? `${n.label.slice(0, 18)}…` : n.label}
                  </text>
                </g>
              ))}
            </svg>
              );
            })()
          )}
        </div>
      </Card>

      {/* Right: Human-Readable Entity Dossier */}
      <Card className="flex min-h-0 flex-col gap-3 overflow-y-auto p-3.5 text-xs" data-testid="entity-dossier">
        {!activeEntity ? (
          <div className="py-12 text-center text-muted-foreground">Select an entity from the directory.</div>
        ) : (
          <>
            <div className="space-y-1 border-b border-border/60 pb-2.5">
              <div className="flex flex-wrap items-center gap-1.5">
                <Badge variant="cyan">{formatEntityKindLabel(activeEntity.entity_type)}</Badge>
                <Badge variant="meta">{activeEntity.tenant_id}</Badge>
                <Badge variant="secondary">
                  {Math.round(activeEntity.confidence * 100)}% conf · {activeEntity.sighting_count} sightings
                </Badge>
                {activeEntity.mapping_status && (
                  <Badge
                    variant={
                      activeEntity.mapping_status === "verified"
                        ? "ok"
                        : activeEntity.mapping_status === "drifted"
                          ? "warn"
                          : "destructive"
                    }
                    className="capitalize"
                  >
                    {activeEntity.mapping_status}
                  </Badge>
                )}
              </div>
              {(activeEntity.priority || activeEntity.owner || activeEntity.bunit) && (
                <div className="flex flex-wrap gap-x-3 gap-y-0.5 text-[0.6875rem] text-muted-foreground">
                  {activeEntity.priority && <span>Priority: <strong className="text-bright">{activeEntity.priority}</strong></span>}
                  {activeEntity.bunit && <span>BUnit: <strong className="text-bright">{activeEntity.bunit}</strong></span>}
                  {activeEntity.owner && <span>Owner: <strong className="text-bright">{activeEntity.owner}</strong></span>}
                </div>
              )}
              <h3 className="break-all font-mono text-sm font-bold text-bright">
                {activeEntity.display_name || activeEntity.canonical_name}
              </h3>
              {activeEntity.aliases.length > 0 && (
                <p className="text-[0.6875rem] text-muted-foreground">
                  Also seen as: <span className="font-mono">{activeEntity.aliases.join(", ")}</span>
                </p>
              )}
              <p className="text-[0.6875rem] text-dim">
                First seen {formatKnowledgeTimestamp(activeEntity.first_seen_at, timezone)} · Last seen{" "}
                {formatKnowledgeTimestamp(activeEntity.last_seen_at, timezone)}
              </p>
            </div>

            <div className="flex flex-wrap gap-1.5">
              <Button type="button" size="xs" onClick={() => onTeachForEntity(activeEntity)}>
                <Plus className="mr-1 h-3 w-3" /> Teach Lesson
              </Button>
              <Button
                type="button"
                size="xs"
                variant="outline"
                onClick={() => {
                  const def = defangIndicator(activeEntity.canonical_name);
                  void navigator.clipboard?.writeText(def);
                  onStatus(`Copied defanged entity: ${def}`);
                }}
              >
                <Copy className="mr-1 h-3 w-3" /> Copy Defanged
              </Button>
              {onPivotToOsint && (
                <Button
                  type="button"
                  size="xs"
                  variant="outline"
                  onClick={() => onPivotToOsint(activeEntity.canonical_name)}
                >
                  <Radar className="mr-1 h-3 w-3" /> OSINT Lookup
                </Button>
              )}
              {onUseInThreatHunt && (
                <Button
                  type="button"
                  size="xs"
                  variant="outline"
                  onClick={() =>
                    void onUseInThreatHunt(
                      `Investigate ${formatEntityKindLabel(activeEntity.entity_type)} ${activeEntity.canonical_name} in tenant ${activeEntity.tenant_id}`,
                    )
                  }
                >
                  <Sparkles className="mr-1 h-3 w-3" /> Hunt Entity
                </Button>
              )}
            </div>

            {loadingHood ? (
              <div className="space-y-2" role="status" aria-label="Loading relationships">
                <div className="h-4 w-32 animate-pulse rounded bg-muted/60" />
                <div className="h-8 w-full animate-pulse rounded bg-muted/40" />
                <div className="h-8 w-full animate-pulse rounded bg-muted/40" />
                <div className="h-8 w-5/6 animate-pulse rounded bg-muted/40" />
              </div>
            ) : hoodError ? (
              <div role="alert" className="rounded border border-destructive/50 bg-destructive-bg/30 p-2 text-xs text-destructive-bright">
                Failed to load relationships: {hoodError}
              </div>
            ) : neighborhood ? (
              <>
                {(neighborhood.linked_static_context?.length ?? 0) > 0 && (
                  <div className="space-y-1.5">
                    <div className="font-semibold text-bright">
                      Static Reference Context ({neighborhood.linked_static_context?.length ?? 0})
                    </div>
                    {neighborhood.linked_static_context?.map((sc) => (
                      <div key={sc.id} className="rounded border border-ok/30 bg-ok-bg/40 p-2 text-[0.6875rem]">
                        <div className="flex items-center justify-between gap-1">
                          <span className="font-mono font-semibold text-bright">{sc.key}</span>
                          <Badge variant="outline" className="text-[0.59375rem]">{sc.priority}</Badge>
                        </div>
                        {sc.body && <p className="mt-0.5 text-muted-foreground">{sc.body}</p>}
                      </div>
                    ))}
                  </div>
                )}
                <div className="space-y-1.5">
                  <div className="font-semibold text-bright">
                    Relationships ({neighborhood.edges.length})
                  </div>
                  {neighborhood.edges.length === 0 ? (
                    <div className="text-[0.6875rem] text-muted-foreground">No edges recorded yet.</div>
                  ) : (
                    <div className="space-y-1">
                      {neighborhood.edges.slice(0, 12).map((ed) => {
                        const otherId =
                          ed.src_entity_id === activeEntity.entity_id
                            ? ed.dst_entity_id
                            : ed.src_entity_id;
                        const other = neighborhood.neighbors.find((n) => n.entity_id === otherId);
                        const dir = ed.src_entity_id === activeEntity.entity_id ? "→" : "←";
                        return (
                          <button
                            key={ed.edge_id}
                            type="button"
                            onClick={() => other && onSelectEntity(other.entity_id)}
                            className="flex w-full items-center justify-between gap-2 rounded border border-border/60 bg-deep px-2 py-1 text-left text-[0.6875rem] hover:border-accent"
                          >
                            <span className="truncate">
                              <span className="text-cyan-bright">{formatRelationLabel(ed.rel_type)}</span>{" "}
                              {dir} <span className="font-mono text-bright">{other?.display_name ?? otherId}</span>
                            </span>
                            <span className="shrink-0 text-[0.625rem] text-dim">{ed.observation_count}x</span>
                          </button>
                        );
                      })}
                    </div>
                  )}
                </div>

                <div className="space-y-1.5">
                  <div className="font-semibold text-bright">
                    Linked Knowledge Rules ({neighborhood.linked_learnings.length})
                  </div>
                  {neighborhood.linked_learnings.length === 0 ? (
                    <div className="text-[0.6875rem] text-muted-foreground">No linked rules yet.</div>
                  ) : (
                    neighborhood.linked_learnings.map((l) => (
                      <div key={l.id} className="rounded border border-border/60 bg-card p-2">
                        <div className="flex items-center justify-between gap-1">
                          <span className="font-semibold text-bright">{l.title}</span>
                          <Badge variant={l.status === "approved" ? "ok" : "warn"} className="text-[0.59375rem]">
                            {l.status}
                          </Badge>
                        </div>
                        <p className="mt-0.5 text-[0.6875rem] text-muted-foreground">{l.lesson}</p>
                      </div>
                    ))
                  )}
                </div>

                <div className="space-y-1.5">
                  <div className="font-semibold text-bright">
                    Linked Alerts ({neighborhood.linked_alerts.length})
                  </div>
                  {neighborhood.linked_alerts.length === 0 ? (
                    <div className="text-[0.6875rem] text-muted-foreground">No linked alerts in queue.</div>
                  ) : (
                    neighborhood.linked_alerts.slice(0, 8).map((al) => (
                      <button
                        key={al.id}
                        type="button"
                        onClick={() => onOpenAlert?.(al.id)}
                        className="flex w-full items-center justify-between gap-2 rounded border border-border/60 bg-card px-2 py-1.5 text-left hover:border-accent"
                      >
                        <div className="min-w-0">
                          <div className="truncate font-semibold text-bright">{al.title}</div>
                          <div className="text-[0.625rem] text-muted-foreground">
                            {al.severity} · {al.status} {al.disposition !== "none" ? `(${al.disposition})` : ""}
                          </div>
                        </div>
                        <ExternalLink className="h-3 w-3 shrink-0 text-dim" />
                      </button>
                    ))
                  )}
                </div>
              </>
            ) : null}
          </>
        )}
      </Card>
      </div>
    </div>
  );
}
