import { useMemo, useState } from "react";
import { Check, Copy, ExternalLink, Search, ShieldCheck } from "lucide-react";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Card } from "../../components/ui/card";
import { Input } from "../../components/ui/input";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "../../components/ui/tabs";
import type { AIPolicyConfig, DiscoveredTenant, SocLearningEntry } from "../../types";

interface KnowledgeInspectorProps {
  selectedEntry: SocLearningEntry | null;
  allEntries: SocLearningEntry[];
  discoveredTenants?: DiscoveredTenant[];
  policy: AIPolicyConfig;
  onReview: (id: string, status: "approved" | "rejected") => Promise<void>;
  onFilterTenant: (tenantId: string) => void;
  onUseInThreatHunt?: (lessonText: string) => Promise<void>;
}

const SPECULATIVE_TERMS = ["maybe", "probably", "might be", "consider checking", "could possibly"];
const SECRET_PATTERN = /(sk-[a-z0-9]{10,}|ghp_[a-z0-9]{10,}|xoxb-[a-z0-9-]+|bearer\s+[a-z0-9._-]{12,})/i;

export function KnowledgeInspector({
  selectedEntry,
  allEntries,
  discoveredTenants = [],
  policy,
  onReview,
  onFilterTenant,
  onUseInThreatHunt,
}: KnowledgeInspectorProps) {
  const [tab, setTab] = useState<"editor" | "simulator" | "envmap">("editor");
  const [copied, setCopied] = useState(false);
  const [simTenant, setSimTenant] = useState("global");
  const [simQuery, setSimQuery] = useState("");

  const distinctTenants = useMemo(
    () =>
      Array.from(
        new Set([
          ...discoveredTenants.map((d) => d.tenant_id),
          ...allEntries.map((e) => e.tenant_id),
        ].filter((t) => t && t.toLowerCase() !== "global")),
      ).sort(),
    [allEntries, discoveredTenants],
  );

  const simResults = useMemo(() => {
    const qTokens = simQuery
      .toLowerCase()
      .split(/\s+/)
      .filter((t) => t.length >= 2);
    const allowed: SocLearningEntry[] = [];
    const blockedCrossTenant: SocLearningEntry[] = [];

    for (const entry of allEntries) {
      if (entry.status !== "approved") continue;
      const haystack = `${entry.title} ${entry.lesson} ${entry.tags.join(" ")} ${entry.category}`.toLowerCase();
      const matchesQuery =
        qTokens.length === 0 || qTokens.some((tok) => haystack.includes(tok));
      if (!matchesQuery) continue;

      const isGlobal = entry.tenant_scope === "global" || entry.tenant_id.toLowerCase() === "global";
      const sameTenant =
        simTenant !== "global" && entry.tenant_id.toLowerCase() === simTenant.toLowerCase();

      if (isGlobal || sameTenant) {
        allowed.push(entry);
      } else {
        blockedCrossTenant.push(entry);
      }
    }
    return { allowed, blockedCrossTenant };
  }, [allEntries, simQuery, simTenant]);

  const envMapByTenant = useMemo(() => {
    const grouped = new Map<string, SocLearningEntry[]>();
    for (const dt of discoveredTenants) {
      const tid = (dt.tenant_id || "").trim();
      if (tid && !grouped.has(tid)) grouped.set(tid, []);
    }
    for (const e of allEntries) {
      const key = e.tenant_id || "global";
      const arr = grouped.get(key) ?? [];
      arr.push(e);
      grouped.set(key, arr);
    }
    return Array.from(grouped.entries()).sort((a, b) => a[0].localeCompare(b[0]));
  }, [allEntries, discoveredTenants]);

  function handleCopyJson() {
    if (!selectedEntry) return;
    void navigator.clipboard?.writeText(JSON.stringify(selectedEntry, null, 2));
    setCopied(true);
    setTimeout(() => setCopied(false), 1200);
  }

  const guardIssues = useMemo(() => {
    if (!selectedEntry) return [];
    const issues: string[] = [];
    if (SECRET_PATTERN.test(selectedEntry.lesson) || SECRET_PATTERN.test(selectedEntry.title)) {
      issues.push("Potential secret/token string detected — verify redaction before approval.");
    }
    for (const term of SPECULATIVE_TERMS) {
      if (selectedEntry.lesson.toLowerCase().includes(term)) {
        issues.push(`Speculative phrasing detected ("${term}") — prefer deterministic facts.`);
        break;
      }
    }
    return issues;
  }, [selectedEntry]);

  return (
    <div className="flex h-full min-h-0 flex-col bg-background">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border bg-header px-3.5 py-2.5">
        <strong className="truncate text-xs text-bright">
          Knowledge Inspector — {selectedEntry ? selectedEntry.title : "Environment & Guard"}
        </strong>
        <div className="flex items-center gap-1.5">
          {selectedEntry && onUseInThreatHunt && (
            <Button
              size="xs"
              variant="ok"
              className="sl-win98-btn"
              onClick={() =>
                void onUseInThreatHunt(
                  `Using SOC knowledge (${selectedEntry.tenant_id}): ${selectedEntry.title} — ${selectedEntry.lesson}`,
                )
              }
            >
              Use in AI Threat Hunt →
              <ExternalLink className="h-3 w-3" />
            </Button>
          )}
          {selectedEntry && (
            <Button
              size="xs"
              variant="outline"
              className="sl-win98-btn"
              onClick={handleCopyJson}
            >
              {copied ? <Check className="h-3 w-3 text-ok-bright" /> : <Copy className="h-3 w-3" />}
              {copied ? "Copied" : "Copy JSON"}
            </Button>
          )}
        </div>
      </div>

      <Tabs
        value={tab}
        onValueChange={(v) => setTab(v as typeof tab)}
        className="flex min-h-0 flex-1 flex-col"
      >
        <div className="border-b border-border bg-bar px-3 py-1.5">
          <TabsList>
            <TabsTrigger value="editor">1. Lesson Editor &amp; Guard</TabsTrigger>
            <TabsTrigger value="simulator">2. AI Retrieval Simulator</TabsTrigger>
            <TabsTrigger value="envmap">3. Environment Map</TabsTrigger>
          </TabsList>
        </div>

        <TabsContent value="editor" className="flex-1 space-y-3 overflow-y-auto p-3.5">
          {!selectedEntry ? (
            <div className="rounded border border-dashed border-border p-6 text-center text-xs text-muted-foreground">
              Select a knowledge lesson on the left to inspect its guard check and tenant scope.
            </div>
          ) : (
            <>
              <div className="grid grid-cols-2 gap-2 text-xs sm:grid-cols-3">
                <div className="rounded border border-border bg-card p-2">
                  <div className="text-[9.5px] font-bold uppercase text-dim">Entry ID</div>
                  <div className="truncate font-mono text-[11px] text-bright">{selectedEntry.id}</div>
                </div>
                <div className="rounded border border-border bg-card p-2">
                  <div className="text-[9.5px] font-bold uppercase text-dim">Tenant / Scope</div>
                  <div className="font-mono text-[11px] text-cyan-bright">
                    {selectedEntry.tenant_id || "global"} ({selectedEntry.tenant_scope})
                  </div>
                </div>
                <div className="rounded border border-border bg-card p-2">
                  <div className="text-[9.5px] font-bold uppercase text-dim">Category / Field</div>
                  <div className="font-mono text-[11px] text-bright">
                    {selectedEntry.category} • {selectedEntry.tenant_field}
                  </div>
                </div>
              </div>

              <Card className="sl-card space-y-2 border-border bg-card p-3">
                <div className="flex items-center justify-between gap-2">
                  <strong className="text-xs text-bright">{selectedEntry.title}</strong>
                  <Badge
                    variant={
                      selectedEntry.status === "approved"
                        ? "ok"
                        : selectedEntry.status === "rejected"
                          ? "destructive"
                          : "warn"
                    }
                  >
                    {selectedEntry.status}
                  </Badge>
                </div>
                <p className="whitespace-pre-wrap text-xs leading-relaxed text-foreground">
                  {selectedEntry.lesson}
                </p>
                {selectedEntry.tags.length > 0 && (
                  <div className="flex flex-wrap gap-1 pt-1">
                    {selectedEntry.tags.map((tag) => (
                      <Badge key={tag} variant="secondary" className="font-mono text-[10px]">
                        {tag}
                      </Badge>
                    ))}
                  </div>
                )}
                <div className="flex flex-wrap items-center gap-2 border-t border-border pt-2">
                  <span className="text-[11px] text-dim">
                    Source: {selectedEntry.source} • Created: {selectedEntry.created_at}
                  </span>
                  <div className="ml-auto flex gap-1.5">
                    {selectedEntry.status !== "approved" && (
                      <Button
                        size="xs"
                        variant="ok"
                        onClick={() => void onReview(selectedEntry.id, "approved")}
                      >
                        Approve Lesson
                      </Button>
                    )}
                    {selectedEntry.status !== "rejected" && (
                      <Button
                        size="xs"
                        variant="destructive"
                        onClick={() => void onReview(selectedEntry.id, "rejected")}
                      >
                        Reject Lesson
                      </Button>
                    )}
                  </div>
                </div>
              </Card>

              <Card
                className={
                  guardIssues.length > 0
                    ? "sl-card space-y-1 border-warn/60 bg-warn-bg p-3"
                    : "sl-card space-y-1 border-ok/50 bg-ok-bg p-3"
                }
              >
                <div className="flex items-center gap-1.5 text-xs font-bold text-bright">
                  <ShieldCheck className="h-3.5 w-3.5" />
                  Factual &amp; Secret Guard Check
                </div>
                {guardIssues.length === 0 ? (
                  <div className="text-[11px] text-ok-bright">
                    Passed deterministic guard: no unredacted tokens or speculative advice detected.
                  </div>
                ) : (
                  <ul className="list-disc space-y-0.5 pl-4 text-[11px] text-warn-bright">
                    {guardIssues.map((iss) => (
                      <li key={iss}>{iss}</li>
                    ))}
                  </ul>
                )}
              </Card>
            </>
          )}
        </TabsContent>

        <TabsContent value="simulator" className="flex-1 space-y-3 overflow-y-auto p-3.5">
          <Card className="sl-card space-y-2 border-border bg-card p-3">
            <div className="text-xs font-bold text-bright">
              AI Retrieval &amp; Cross-Tenant Isolation Simulator
            </div>
            <div className="flex flex-wrap gap-2">
              <select
                aria-label="Simulation Tenant"
                value={simTenant}
                onChange={(e) => setSimTenant(e.target.value)}
                className="h-8 rounded border border-input bg-deep px-2 text-xs text-foreground"
              >
                <option value="global">Scope: Global Only</option>
                {distinctTenants.map((t) => (
                  <option key={t} value={t}>
                    Tenant: {t} (+ Global)
                  </option>
                ))}
              </select>
              <div className="relative flex-1">
                <Search className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-dim" />
                <Input
                  value={simQuery}
                  onChange={(e) => setSimQuery(e.target.value)}
                  placeholder="Enter simulated alert/hunt query keywords..."
                  className="pl-8 text-xs"
                />
              </div>
            </div>
          </Card>

          <Card className="sl-card space-y-2 border-ok/40 bg-card p-3">
            <div className="flex items-center justify-between text-xs font-bold text-ok-bright">
              <span>Injected into AI Context ({simResults.allowed.length})</span>
              <Badge variant="ok">Tenant-Isolated</Badge>
            </div>
            {simResults.allowed.length === 0 ? (
              <div className="text-[11px] text-muted-foreground">
                No approved lessons matched for this tenant scope and query.
              </div>
            ) : (
              <div className="space-y-1.5">
                {simResults.allowed.map((e) => (
                  <div key={e.id} className="rounded border border-border bg-deep p-2 text-[11px]">
                    <div className="flex items-center justify-between gap-2">
                      <strong className="text-bright">{e.title}</strong>
                      <Badge variant="outline" className="font-mono text-[9.5px]">
                        {e.tenant_id || "global"}
                      </Badge>
                    </div>
                    <div className="mt-0.5 text-muted-foreground">{e.lesson}</div>
                  </div>
                ))}
              </div>
            )}
          </Card>

          {simResults.blockedCrossTenant.length > 0 && (
            <Card className="sl-card space-y-2 border-destructive/40 bg-card p-3">
              <div className="flex items-center justify-between text-xs font-bold text-destructive-bright">
                <span>Blocked by Cross-Tenant Guard ({simResults.blockedCrossTenant.length})</span>
                <Badge variant="destructive">ISOLATED</Badge>
              </div>
              <div className="space-y-1 text-[11px] text-muted-foreground">
                {simResults.blockedCrossTenant.map((e) => (
                  <div key={e.id} className="flex items-center justify-between rounded border border-border bg-deep px-2 py-1">
                    <span className="truncate">{e.title}</span>
                    <Badge variant="secondary" className="font-mono text-[9.5px]">
                      {e.tenant_id}
                    </Badge>
                  </div>
                ))}
              </div>
            </Card>
          )}
        </TabsContent>

        <TabsContent value="envmap" className="flex-1 space-y-3 overflow-y-auto p-3.5">
          <Card className="sl-card space-y-1 border-border bg-card p-3 text-xs">
            <strong className="text-bright">Environment Map &amp; Tenant Auto-Detection</strong>
            <div className="text-[11px] text-muted-foreground">
              Tenant Fields:{" "}
              <span className="font-mono text-cyan-bright">
                {policy.env_tenant_fields.join(", ")}
              </span>{" "}
              • Auto-Learn: Splunk={policy.auto_splunk_learning_enabled ? "ON" : "OFF"} • S1=
              {policy.auto_s1_learning_enabled ? "ON" : "OFF"} • RF=
              {policy.auto_rf_learning_enabled ? "ON" : "OFF"} • Grafana=
              {policy.auto_grafana_learning_enabled ? "ON" : "OFF"}
            </div>
          </Card>

          <div className="space-y-2">
            {envMapByTenant.map(([tid, list]) => (
              <Card key={tid} className="sl-card space-y-1.5 border-border bg-card p-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <strong className="font-mono text-xs text-cyan-bright">
                    tenant={tid} ({list.length} knowledge entries)
                  </strong>
                  <div className="flex items-center gap-1.5">
                    <Button size="xs" variant="outline" onClick={() => onFilterTenant(tid)}>
                      Filter Table
                    </Button>
                    {onUseInThreatHunt && (
                      <Button
                        size="xs"
                        variant="cyan"
                        onClick={() =>
                          void onUseInThreatHunt(`Investigate recent findings and baselines for tenant=${tid}`)
                        }
                      >
                        Hunt Tenant →
                      </Button>
                    )}
                  </div>
                </div>
                <div className="space-y-1 text-[11px] text-muted-foreground">
                  {list.slice(0, 4).map((e) => (
                    <div key={e.id} className="truncate">
                      [{e.status} • {e.category}] {e.title}
                    </div>
                  ))}
                </div>
              </Card>
            ))}
          </div>
        </TabsContent>
      </Tabs>
    </div>
  );
}
