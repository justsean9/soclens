import { useEffect, useMemo, useState } from "react";
import { Download, Plus, Radar, RefreshCw, RotateCcw } from "lucide-react";
import { Badge } from "../components/ui/badge";
import { Button } from "../components/ui/button";
import { Card } from "../components/ui/card";
import { Input } from "../components/ui/input";
import { cn } from "../lib/utils";
import { soclensApi } from "../ipc/client";
import type { DiscoveredTenant, KnowledgeViewProps, SocLearningEntry } from "../types";
import { KnowledgeInspector } from "./knowledge/KnowledgeInspector";
import { TeachLessonModal } from "./knowledge/TeachLessonModal";

export function KnowledgeView({
  policy,
  discoveredTenants: initialDiscoveredTenants = [],
  onUpdatePolicy,
  onRefreshBootstrap,
  onStatus,
  onUseInThreatHunt,
}: KnowledgeViewProps) {
  const [entries, setEntries] = useState<SocLearningEntry[]>([]);
  const [discoveredTenants, setDiscoveredTenants] = useState<DiscoveredTenant[]>(
    initialDiscoveredTenants,
  );
  const [loading, setLoading] = useState(true);
  const [scanning, setScanning] = useState(false);
  const [loadError, setLoadError] = useState("");
  const [statusChip, setStatusChip] = useState<"all" | "pending" | "approved" | "rejected">("all");
  const [tenantFilter, setTenantFilter] = useState("__all__");
  const [categoryFilter, setCategoryFilter] = useState("__all__");
  const [sourceFilter, setSourceFilter] = useState("__all__");
  const [searchQuery, setSearchQuery] = useState("");
  const [selectedId, setSelectedId] = useState("");
  const [overviewCollapsed, setOverviewCollapsed] = useState(false);
  const [teachOpen, setTeachOpen] = useState(false);
  const [tenantFieldsDraft, setTenantFieldsDraft] = useState(policy.env_tenant_fields.join(", "));
  const [batchApproving, setBatchApproving] = useState(false);

  useEffect(() => {
    setTenantFieldsDraft(policy.env_tenant_fields.join(", "));
  }, [policy.env_tenant_fields]);

  useEffect(() => {
    if (initialDiscoveredTenants.length > 0) {
      setDiscoveredTenants(initialDiscoveredTenants);
    }
  }, [initialDiscoveredTenants]);

  async function refresh() {
    setLoading(true);
    setLoadError("");
    try {
      const [items, tenants] = await Promise.all([
        soclensApi.listKnowledge(undefined, undefined),
        soclensApi.listDiscoveredTenants().catch(() => null),
      ]);
      setEntries(Array.isArray(items) ? items : []);
      if (Array.isArray(tenants)) {
        setDiscoveredTenants(tenants);
      }
    } catch (err) {
      const msg = String(err);
      setLoadError(msg);
      onStatus(`Failed to load knowledge: ${msg}`);
    } finally {
      setLoading(false);
    }
  }

  async function handleRunDiscovery() {
    setScanning(true);
    try {
      const res = await soclensApi.runKnowledgeDiscovery();
      await refresh();
      await onRefreshBootstrap();
      if (res && typeof res === "object" && "tenants_discovered" in res) {
        const errs = (res.sources ?? [])
          .filter((s) => !s.ok)
          .map((s) => `${s.source}: ${s.error || "failed"}`);
        const base = `Platform scan discovered ${res.tenants_discovered} tenant(s) and staged ${res.learnings_staged} learning(s).`;
        onStatus(errs.length > 0 ? `${base} Warnings: ${errs.join(" | ")}` : base);
      } else {
        onStatus("Knowledge platform discovery completed.");
      }
    } catch (err) {
      onStatus(`Knowledge discovery failed: ${String(err)}`);
    } finally {
      setScanning(false);
    }
  }

  useEffect(() => {
    void refresh();
  }, []);

  async function handleReview(id: string, status: "approved" | "rejected") {
    try {
      await soclensApi.reviewKnowledgeItem(id, status);
      await refresh();
      await onRefreshBootstrap();
      onStatus(`Knowledge item ${status}.`);
    } catch (err) {
      onStatus(`Failed to review knowledge item: ${String(err)}`);
    }
  }

  async function handleApproveAllPending() {
    const pendingItems = entries.filter((e) => e.status === "pending");
    if (pendingItems.length === 0) return;
    setBatchApproving(true);
    try {
      for (const item of pendingItems) {
        await soclensApi.reviewKnowledgeItem(item.id, "approved");
      }
      await refresh();
      await onRefreshBootstrap();
      onStatus(`Approved ${pendingItems.length} pending knowledge item(s).`);
    } catch (err) {
      onStatus(`Batch approve failed: ${String(err)}`);
    } finally {
      setBatchApproving(false);
    }
  }

  const stats = useMemo(() => {
    let approved = 0;
    let pending = 0;
    let rejected = 0;
    let globalCount = 0;
    let mappedCount = 0;
    let prefixChars = 0;
    const byTenant = new Map<
      string,
      { approved: number; pending: number; total: number; source?: string; tenantField?: string }
    >();

    for (const dt of discoveredTenants) {
      const tid = (dt.tenant_id || "").trim();
      if (!tid || tid.toLowerCase() === "global") continue;
      if (!byTenant.has(tid)) {
        byTenant.set(tid, {
          approved: 0,
          pending: 0,
          total: 0,
          source: dt.source,
          tenantField: dt.tenant_field,
        });
      }
    }

    for (const e of entries) {
      if (e.status === "approved") {
        approved += 1;
        prefixChars += e.title.length + e.lesson.length + 12;
      } else if (e.status === "pending") {
        pending += 1;
      } else if (e.status === "rejected") {
        rejected += 1;
      }

      const tid = (e.tenant_id || "").trim();
      if (!tid || tid.toLowerCase() === "global" || e.tenant_scope === "global") {
        globalCount += 1;
        mappedCount += 1;
      } else {
        mappedCount += 1;
        const cur = byTenant.get(tid) ?? { approved: 0, pending: 0, total: 0 };
        cur.total += 1;
        if (e.status === "approved") cur.approved += 1;
        if (e.status === "pending") cur.pending += 1;
        byTenant.set(tid, cur);
      }
    }

    const tenantCards = Array.from(byTenant.entries())
      .map(([tenantId, counts]) => ({ tenantId, ...counts }))
      .sort((a, b) => b.total - a.total || a.tenantId.localeCompare(b.tenantId));

    const mappedPct = entries.length > 0 ? Math.round((mappedCount / entries.length) * 100) : 100;
    return {
      approved,
      pending,
      rejected,
      globalCount,
      mappedPct,
      prefixChars: Math.min(2500, prefixChars),
      tenantCards,
    };
  }, [entries, discoveredTenants]);

  const categories = useMemo(
    () => Array.from(new Set(entries.map((e) => e.category).filter(Boolean))).sort(),
    [entries],
  );
  const sources = useMemo(
    () => Array.from(new Set(entries.map((e) => e.source).filter(Boolean))).sort(),
    [entries],
  );

  const filtered = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return entries.filter((e) => {
      if (statusChip !== "all" && e.status !== statusChip) return false;
      if (tenantFilter === "__global__") {
        if (e.tenant_scope !== "global" && e.tenant_id.toLowerCase() !== "global") return false;
      } else if (tenantFilter !== "__all__" && e.tenant_id !== tenantFilter) {
        return false;
      }
      if (categoryFilter !== "__all__" && e.category !== categoryFilter) return false;
      if (sourceFilter !== "__all__" && e.source !== sourceFilter) return false;
      if (q) {
        return (
          e.title.toLowerCase().includes(q) ||
          e.lesson.toLowerCase().includes(q) ||
          e.tenant_id.toLowerCase().includes(q) ||
          e.tags.some((t) => t.toLowerCase().includes(q))
        );
      }
      return true;
    });
  }, [entries, statusChip, tenantFilter, categoryFilter, sourceFilter, searchQuery]);

  const selectedEntry = filtered.find((e) => e.id === selectedId) ?? filtered[0] ?? null;

  function handleExportJson() {
    const blob = new Blob([JSON.stringify(filtered, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "soclens_knowledge.json";
    a.click();
    URL.revokeObjectURL(url);
  }

  return (
    <div data-testid="knowledge-view" className="flex h-full min-h-0 flex-col bg-background">
      {/* Governance Header Bar */}
      <div className="shrink-0 space-y-2 border-b border-border bg-bar px-3.5 py-2.5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-2">
            <strong className="text-xs text-bright">
              SOC Institutional Knowledge &amp; Self-Learning
            </strong>
            <Badge variant="ok" className="font-mono text-[10px]">
              {stats.approved} Active
            </Badge>
            <div className="flex items-center gap-1.5 text-[11px]">
              <span className="text-muted-foreground">Self-Learning Mode:</span>
              <select
                aria-label="Self-Learning Mode"
                value={policy.learning_mode || "manual"}
                onChange={(e) =>
                  void onUpdatePolicy({ ...policy, learning_mode: e.target.value })
                }
                className="h-7 rounded border border-input bg-deep px-2 text-[11px] text-foreground"
              >
                <option value="manual">manual (Stage Pending Review)</option>
                <option value="auto">auto (Auto-Approve High-Confidence)</option>
              </select>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <div className="flex items-center gap-1.5 text-[11px]">
              <span className="text-muted-foreground">Frozen Prefix:</span>
              <div className="h-2 w-24 overflow-hidden rounded-full border border-border bg-deep">
                <div
                  className="h-full bg-ok"
                  style={{ width: `${Math.min(100, Math.round((stats.prefixChars / 2500) * 100))}%` }}
                />
              </div>
              <span className="font-mono text-[10.5px] text-bright">
                {stats.prefixChars} / 2,500 chars
              </span>
            </div>
            <Button
              size="xs"
              variant="default"
              className="sl-btn-primary sl-win98-btn"
              onClick={() => setTeachOpen(true)}
            >
              <Plus className="h-3 w-3" />
              Teach / New Lesson
            </Button>
            <Button
              size="xs"
              variant="ok"
              className="sl-win98-btn"
              disabled={stats.pending === 0 || batchApproving}
              onClick={() => void handleApproveAllPending()}
            >
              Approve Pending ({stats.pending})
            </Button>
            <Button
              size="xs"
              variant="cyan"
              className="sl-win98-btn"
              disabled={scanning}
              onClick={() => void handleRunDiscovery()}
              title="Discover tenants and stage baselines from configured Splunk, SentinelOne, RF, and Grafana connectors"
            >
              <Radar className={scanning ? "h-3 w-3 animate-spin" : "h-3 w-3"} />
              {scanning ? "Scanning..." : "Scan Platforms"}
            </Button>
            <Button size="xs" variant="outline" className="sl-win98-btn" onClick={handleExportJson}>
              <Download className="h-3 w-3" />
              Export JSON
            </Button>
            <Button size="xs" variant="secondary" className="sl-win98-btn" onClick={() => void refresh()}>
              <RefreshCw className={loading ? "h-3 w-3 animate-spin" : "h-3 w-3"} />
              Refresh
            </Button>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-3 text-[11px]">
          <label className="flex cursor-pointer items-center gap-1.5 text-foreground">
            <input
              type="checkbox"
              checked={policy.auto_splunk_learning_enabled}
              onChange={(e) =>
                void onUpdatePolicy({
                  ...policy,
                  auto_splunk_learning_enabled: e.target.checked,
                })
              }
            />
            <span>Auto-Learn Splunk</span>
          </label>
          <label className="flex cursor-pointer items-center gap-1.5 text-foreground">
            <input
              type="checkbox"
              checked={policy.auto_s1_learning_enabled}
              onChange={(e) =>
                void onUpdatePolicy({
                  ...policy,
                  auto_s1_learning_enabled: e.target.checked,
                })
              }
            />
            <span>Auto-Learn S1</span>
          </label>
          <label className="flex cursor-pointer items-center gap-1.5 text-foreground">
            <input
              type="checkbox"
              checked={policy.auto_rf_learning_enabled}
              onChange={(e) =>
                void onUpdatePolicy({
                  ...policy,
                  auto_rf_learning_enabled: e.target.checked,
                })
              }
            />
            <span>Auto-Learn RF</span>
          </label>
          <label className="flex cursor-pointer items-center gap-1.5 text-foreground">
            <input
              type="checkbox"
              checked={Boolean(policy.auto_grafana_learning_enabled)}
              onChange={(e) =>
                void onUpdatePolicy({
                  ...policy,
                  auto_grafana_learning_enabled: e.target.checked,
                })
              }
            />
            <span>Auto-Learn Grafana</span>
          </label>

          <div className="flex items-center gap-1.5">
            <span className="text-muted-foreground">Tenant Fields:</span>
            <Input
              value={tenantFieldsDraft}
              onChange={(e) => setTenantFieldsDraft(e.target.value)}
              className="h-6 w-56 text-[11px]"
            />
            <Button
              size="xs"
              variant="outline"
              onClick={() => {
                const parsed = tenantFieldsDraft
                  .split(",")
                  .map((s) => s.trim())
                  .filter(Boolean);
                if (parsed.length > 0) {
                  void onUpdatePolicy({ ...policy, env_tenant_fields: parsed });
                  onStatus(`Saved tenant fields: ${parsed.join(", ")}`);
                }
              }}
            >
              Set
            </Button>
          </div>
        </div>
      </div>

      {/* Collapsible Per-Tenant Knowledge Overview */}
      <div className="shrink-0 border-b border-border bg-header px-3.5 py-2">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-1.5 text-[10.5px]">
            <strong className="text-xs text-bright">Per-Tenant Knowledge Overview</strong>
            <Badge variant="cyan">Tenants: {stats.tenantCards.length}</Badge>
            <Badge variant="secondary">Total: {entries.length}</Badge>
            <Badge variant="ok">Mapped: {stats.mappedPct}%</Badge>
            <Badge variant="secondary">Global: {stats.globalCount}</Badge>
            <Badge variant="warn">Pending: {stats.pending}</Badge>
          </div>
          <Button
            size="xs"
            variant="ghost"
            onClick={() => setOverviewCollapsed((v) => !v)}
          >
            {overviewCollapsed ? "Expand" : "Collapse"}
          </Button>
        </div>

        {!overviewCollapsed && (
          <div className="mt-2 grid grid-cols-2 gap-2 sm:grid-cols-4 lg:grid-cols-6">
            <button
              type="button"
              onClick={() => setTenantFilter("__all__")}
              className={cn(
                "sl-card rounded border p-2 text-left transition-colors",
                tenantFilter === "__all__"
                  ? "border-accent-brand bg-accent-active"
                  : "border-border bg-card hover:border-border-strong",
              )}
            >
              <div className="flex items-center justify-between text-[11px] font-bold text-bright">
                <span>All Knowledge</span>
                <span className="font-mono text-[10px] text-ok-bright">{stats.approved} act</span>
              </div>
              <div className="mt-0.5 text-[10px] text-dim">All tenants + global</div>
            </button>

            <button
              type="button"
              onClick={() => setTenantFilter("__global__")}
              className={cn(
                "sl-card rounded border p-2 text-left transition-colors",
                tenantFilter === "__global__"
                  ? "border-accent-brand bg-accent-active"
                  : "border-border bg-card hover:border-border-strong",
              )}
            >
              <div className="flex items-center justify-between text-[11px] font-bold text-bright">
                <span>Global / Shared</span>
                <span className="font-mono text-[10px] text-cyan-bright">{stats.globalCount}</span>
              </div>
              <div className="mt-0.5 text-[10px] text-dim">Cross-tenant playbooks</div>
            </button>

            {stats.tenantCards.map((tc) => (
              <button
                key={tc.tenantId}
                type="button"
                onClick={() => setTenantFilter(tc.tenantId)}
                className={cn(
                  "sl-card rounded border p-2 text-left transition-colors",
                  tenantFilter === tc.tenantId
                    ? "border-accent-brand bg-accent-active"
                    : "border-border bg-card hover:border-border-strong",
                )}
              >
                <div className="flex items-center justify-between gap-1 text-[11px] font-bold text-bright">
                  <span className="truncate">{tc.tenantId}</span>
                  <span className="shrink-0 font-mono text-[10px] text-ok-bright">
                    {tc.approved} act
                  </span>
                </div>
                <div className="mt-0.5 text-[10px] text-dim">
                  {tc.total} entries
                  {tc.pending > 0 ? ` • ${tc.pending} pend` : ""}
                  {tc.source ? ` • ${tc.source}` : ""}
                </div>
              </button>
            ))}
          </div>
        )}
      </div>

      {/* Filter Bar */}
      <div className="shrink-0 flex flex-wrap items-center justify-between gap-2 border-b border-border bg-bar px-3.5 py-2">
        <div className="flex flex-wrap items-center gap-1.5">
          {(
            [
              ["all", `All (${entries.length})`],
              ["pending", `Pending (${stats.pending})`],
              ["approved", `Approved (${stats.approved})`],
              ["rejected", `Rejected (${stats.rejected})`],
            ] as const
          ).map(([id, label]) => (
            <Button
              key={id}
              size="xs"
              variant={statusChip === id ? "default" : "outline"}
              className="rounded-full"
              onClick={() => setStatusChip(id)}
            >
              {label}
            </Button>
          ))}
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          <Input
            type="search"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Search title, body, tags, tenant..."
            className="h-7 w-52 text-[11px]"
          />
          <select
            aria-label="Filter Category"
            value={categoryFilter}
            onChange={(e) => setCategoryFilter(e.target.value)}
            className="h-7 rounded border border-input bg-deep px-2 text-[11px] text-foreground"
          >
            <option value="__all__">Category: All ({categories.length})</option>
            {categories.map((c) => (
              <option key={c} value={c}>
                {c}
              </option>
            ))}
          </select>
          <select
            aria-label="Filter Source"
            value={sourceFilter}
            onChange={(e) => setSourceFilter(e.target.value)}
            className="h-7 rounded border border-input bg-deep px-2 text-[11px] text-foreground"
          >
            <option value="__all__">Source: All ({sources.length})</option>
            {sources.map((s) => (
              <option key={s} value={s}>
                {s}
              </option>
            ))}
          </select>
          <select
            aria-label="Filter Tenant"
            value={tenantFilter}
            onChange={(e) => setTenantFilter(e.target.value)}
            className="h-7 rounded border border-input bg-deep px-2 text-[11px] text-foreground"
          >
            <option value="__all__">Tenant: All</option>
            <option value="__global__">Global / Shared</option>
            {stats.tenantCards.map((tc) => (
              <option key={tc.tenantId} value={tc.tenantId}>
                {tc.tenantId}
              </option>
            ))}
          </select>
          <Button
            size="xs"
            variant="ghost"
            onClick={() => {
              setStatusChip("all");
              setTenantFilter("__all__");
              setCategoryFilter("__all__");
              setSourceFilter("__all__");
              setSearchQuery("");
            }}
          >
            <RotateCcw className="h-3 w-3" />
            Reset
          </Button>
        </div>
      </div>

      {/* Split Pane */}
      <div className="flex min-h-0 flex-1 overflow-hidden">
        <div className="flex min-w-0 flex-1 flex-col overflow-hidden border-r border-border">
          <div className="flex items-center justify-between border-b border-border bg-header px-3.5 py-2">
            <div className="flex items-center gap-2">
              <strong className="text-xs text-bright">Knowledge Entries</strong>
              <Badge variant="default" className="font-mono text-[10px]">
                {filtered.length} Visible
              </Badge>
            </div>
            <span className="text-[11px] text-dim">Click row to inspect &amp; simulate retrieval</span>
          </div>

          <div className="min-h-0 flex-1 space-y-2 overflow-y-auto bg-deep p-3">
            {loadError && (
              <div
                role="alert"
                className="flex items-center justify-between gap-2 rounded border border-destructive/60 bg-destructive-bg px-3 py-2 text-xs text-destructive-bright"
              >
                <span>Failed to load SOC knowledge: {loadError}</span>
                <Button size="xs" variant="outline" onClick={() => void refresh()}>
                  Retry
                </Button>
              </div>
            )}
            {loading && entries.length === 0 ? (
              <div className="text-xs text-muted-foreground">Loading SOC knowledge entries...</div>
            ) : filtered.length === 0 ? (
              <div className="rounded border border-dashed border-border p-6 text-center text-xs text-muted-foreground">
                No knowledge entries match this filter.
              </div>
            ) : (
              filtered.map((item) => {
                const active = selectedEntry?.id === item.id;
                return (
                  <Card
                    key={item.id}
                    onClick={() => setSelectedId(item.id)}
                    className={cn(
                      "sl-card cursor-pointer space-y-1.5 p-3 transition-colors",
                      active
                        ? "border-accent-brand bg-accent-active"
                        : "border-border bg-card hover:border-border-strong",
                    )}
                  >
                    <div className="flex items-start justify-between gap-2">
                      <div className="min-w-0 space-y-1">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <Badge variant="outline" className="font-mono text-[10px]">
                            {item.category}
                          </Badge>
                          <Badge variant="cyan" className="font-mono text-[10px]">
                            {item.tenant_id || "global"}
                          </Badge>
                          <strong className="text-xs text-bright">{item.title}</strong>
                        </div>
                        <p className="line-clamp-2 text-xs text-foreground">{item.lesson}</p>
                      </div>
                      <Badge
                        variant={
                          item.status === "approved"
                            ? "ok"
                            : item.status === "rejected"
                              ? "destructive"
                              : "warn"
                        }
                      >
                        {item.status}
                      </Badge>
                    </div>

                    <div className="flex flex-wrap items-center justify-between gap-2 pt-0.5">
                      <div className="flex flex-wrap items-center gap-1">
                        <span className="text-[10.5px] text-dim">{item.source}</span>
                        {item.tags.map((tag) => (
                          <Badge key={tag} variant="secondary" className="font-mono text-[9.5px]">
                            {tag}
                          </Badge>
                        ))}
                      </div>
                      {item.status === "pending" && (
                        <div className="flex items-center gap-1.5" onClick={(e) => e.stopPropagation()}>
                          <Button
                            variant="ok"
                            size="xs"
                            onClick={() => void handleReview(item.id, "approved")}
                          >
                            Approve
                          </Button>
                          <Button
                            variant="destructive"
                            size="xs"
                            onClick={() => void handleReview(item.id, "rejected")}
                          >
                            Reject
                          </Button>
                        </div>
                      )}
                    </div>
                  </Card>
                );
              })
            )}
          </div>
        </div>

        <div className="w-[44%] min-w-[380px] max-w-[600px] shrink-0">
          <KnowledgeInspector
            selectedEntry={selectedEntry}
            allEntries={entries}
            discoveredTenants={discoveredTenants}
            policy={policy}
            onReview={handleReview}
            onFilterTenant={(tid) => setTenantFilter(tid)}
            onUseInThreatHunt={onUseInThreatHunt}
          />
        </div>
      </div>

      <TeachLessonModal
        open={teachOpen}
        defaultTenantFields={policy.env_tenant_fields}
        onOpenChange={setTeachOpen}
        onCreated={async (created) => {
          setSelectedId(created.id);
          await refresh();
          await onRefreshBootstrap();
          onStatus(`Added knowledge lesson: ${created.title}`);
        }}
        onError={onStatus}
      />
    </div>
  );
}
