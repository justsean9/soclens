import { useEffect, useMemo, useState } from "react";
import { Check, Copy, ExternalLink, Pencil, Save, Search, ShieldCheck, Trash2, X } from "lucide-react";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Card } from "../../components/ui/card";
import { Input } from "../../components/ui/input";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "../../components/ui/tabs";
import { Textarea } from "../../components/ui/textarea";
import { useSafeTimeout } from "../../hooks/useSafeTimeout";
import type { AIPolicyConfig, DiscoveredTenant, SocLearningEntry } from "../../types";
import {
  KNOWLEDGE_CATEGORIES,
  evaluateLessonGuard,
  formatCategoryLabel,
  formatEntryCount,
  formatKnowledgeTimestamp,
  formatSourceLabel,
} from "./knowledgeUtils";

interface KnowledgeInspectorProps {
  selectedEntry: SocLearningEntry | null;
  allEntries: SocLearningEntry[];
  discoveredTenants?: DiscoveredTenant[];
  policy: AIPolicyConfig;
  isAdmin?: boolean;
  timezone?: string;
  onReview: (id: string, status: "approved" | "rejected") => Promise<void>;
  onUpdateLesson?: (args: {
    id: string;
    category: string;
    title: string;
    lesson: string;
    tags: string[];
  }) => Promise<void>;
  onDelete?: (id: string) => Promise<void>;
  onJumpToEntity?: (entityName: string) => void;
  onFilterTenant: (tenantId: string) => void;
  onUseInThreatHunt?: (lessonText: string) => Promise<void>;
}

export function KnowledgeInspector({
  selectedEntry,
  allEntries,
  discoveredTenants = [],
  policy,
  isAdmin = true,
  timezone,
  onReview,
  onUpdateLesson,
  onDelete,
  onJumpToEntity,
  onFilterTenant,
  onUseInThreatHunt,
}: KnowledgeInspectorProps) {
  const [tab, setTab] = useState<"editor" | "simulator" | "envmap">("editor");
  const [copied, setCopied] = useState(false);
  const scheduleTimeout = useSafeTimeout();
  const [simTenant, setSimTenant] = useState("global");
  const [simQuery, setSimQuery] = useState("");

  const [isEditing, setIsEditing] = useState(false);
  const [savingEdit, setSavingEdit] = useState(false);
  const [editError, setEditError] = useState("");
  const [draftTitle, setDraftTitle] = useState("");
  const [draftLesson, setDraftLesson] = useState("");
  const [draftCategory, setDraftCategory] = useState("environment_fact");
  const [draftTagsRaw, setDraftTagsRaw] = useState("");

  useEffect(() => {
    setIsEditing(false);
    setEditError("");
    setSavingEdit(false);
    if (selectedEntry?.tenant_id) {
      setSimTenant(selectedEntry.tenant_id);
    }
  }, [selectedEntry?.id, selectedEntry?.tenant_id]);

  function startEditing() {
    if (!selectedEntry) return;
    setDraftTitle(selectedEntry.title);
    setDraftLesson(selectedEntry.lesson);
    setDraftCategory(selectedEntry.category || "environment_fact");
    setDraftTagsRaw(selectedEntry.tags.join(", "));
    setEditError("");
    setIsEditing(true);
  }

  function cancelEditing() {
    setIsEditing(false);
    setEditError("");
  }

  const categoryOptions = useMemo(() => {
    const list: string[] = [...KNOWLEDGE_CATEGORIES];
    if (selectedEntry?.category && !list.includes(selectedEntry.category)) {
      list.unshift(selectedEntry.category);
    }
    return list;
  }, [selectedEntry?.category]);

  const activeGuard = useMemo(() => {
    if (!selectedEntry) return { hasSecret: false, issues: [] as string[] };
    if (isEditing) {
      return evaluateLessonGuard(draftTitle, draftLesson);
    }
    return evaluateLessonGuard(selectedEntry.title, selectedEntry.lesson);
  }, [selectedEntry, isEditing, draftTitle, draftLesson]);

  async function handleSaveEdit() {
    if (!selectedEntry || !onUpdateLesson) return;
    const cleanTitle = draftTitle.trim();
    const cleanLesson = draftLesson.trim();
    if (!cleanTitle || !cleanLesson) {
      setEditError("Lesson title and body are required.");
      return;
    }
    if (activeGuard.hasSecret) {
      setEditError("Redact potential secret or token strings before saving.");
      return;
    }
    const tags = draftTagsRaw
      .split(",")
      .map((t) => t.trim())
      .filter(Boolean);
    setSavingEdit(true);
    setEditError("");
    try {
      await onUpdateLesson({
        id: selectedEntry.id,
        category: draftCategory,
        title: cleanTitle,
        lesson: cleanLesson,
        tags,
      });
      setIsEditing(false);
    } catch (err) {
      setEditError(String(err));
    } finally {
      setSavingEdit(false);
    }
  }

  const distinctTenants = useMemo(
    () =>
      Array.from(
        new Set(
          [
            ...discoveredTenants.map((d) => d.tenant_id),
            ...allEntries.map((e) => e.tenant_id),
          ].filter((t) => t && t.toLowerCase() !== "global"),
        ),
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
    scheduleTimeout(() => setCopied(false), 1200);
  }

  return (
    <div className="flex h-full min-h-0 flex-col bg-background">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border/55 bg-header px-3.5 py-2">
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
        <div className="border-b border-border/50 bg-bar px-3 py-1.5">
          <TabsList>
            <TabsTrigger value="editor">1. Lesson Editor &amp; Guard</TabsTrigger>
            <TabsTrigger value="simulator">2. AI Retrieval Simulator</TabsTrigger>
            <TabsTrigger value="envmap">3. Environment Map</TabsTrigger>
          </TabsList>
        </div>

        <TabsContent value="editor" className="flex-1 space-y-3 overflow-y-auto p-3.5">
          {!selectedEntry ? (
            <div className="rounded border border-dashed border-border p-6 text-center text-xs text-muted-foreground">
              Select a knowledge lesson on the left to inspect, edit, or run guard checks.
            </div>
          ) : (
            <>
              <div className="grid grid-cols-2 gap-px overflow-hidden rounded-lg border border-border/55 bg-border/40 text-xs sm:grid-cols-3">
                <div className="bg-card p-2">
                  <div className="text-[0.59375rem] font-bold uppercase text-dim">Entry ID</div>
                  <div className="truncate font-mono text-[0.6875rem] text-bright" title={selectedEntry.id}>
                    {selectedEntry.id}
                  </div>
                </div>
                <div className="bg-card p-2">
                  <div className="text-[0.59375rem] font-bold uppercase text-dim">Tenant / Scope</div>
                  <div className="truncate font-mono text-[0.6875rem] text-cyan-bright">
                    {selectedEntry.tenant_id || "global"} (
                    {selectedEntry.tenant_scope === "global" ? "Global" : "Tenant-Isolated"})
                  </div>
                </div>
                <div className="bg-card p-2">
                  <div className="text-[0.59375rem] font-bold uppercase text-dim">Category / Field</div>
                  <div className="truncate text-[0.6875rem] text-bright">
                    {formatCategoryLabel(selectedEntry.category)} • {selectedEntry.tenant_field || "tenant"}
                  </div>
                </div>
              </div>

              <Card className="sl-card space-y-2.5 border-border/60 bg-card p-3">
                {isEditing ? (
                  <div className="space-y-2.5 text-xs">
                    <div className="flex items-center justify-between gap-2">
                      <strong className="text-xs text-bright">Edit Institutional Lesson</strong>
                      <Badge variant="cyan" className="font-mono text-[0.625rem]">
                        Scope locked: {selectedEntry.tenant_id || "global"}
                      </Badge>
                    </div>

                    {editError && (
                      <div
                        role="alert"
                        className="rounded border border-destructive/60 bg-destructive-bg px-2.5 py-1.5 text-[0.6875rem] text-destructive-bright"
                      >
                        {editError}
                      </div>
                    )}

                    <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
                      <div className="space-y-1 sm:col-span-2">
                        <label htmlFor="kb-edit-title" className="font-semibold text-muted-foreground">
                          Lesson Title
                        </label>
                        <Input
                          id="kb-edit-title"
                          aria-label="Lesson Title"
                          value={draftTitle}
                          onChange={(e) => setDraftTitle(e.target.value)}
                          className="h-8 text-xs"
                        />
                      </div>
                      <div className="space-y-1">
                        <label htmlFor="kb-edit-category" className="font-semibold text-muted-foreground">
                          Category
                        </label>
                        <select
                          id="kb-edit-category"
                          aria-label="Edit Lesson Category"
                          value={draftCategory}
                          onChange={(e) => setDraftCategory(e.target.value)}
                          className="h-8 w-full rounded-md border border-input bg-deep px-2 text-xs text-foreground"
                        >
                          {categoryOptions.map((cat) => (
                            <option key={cat} value={cat}>
                              {cat}
                            </option>
                          ))}
                        </select>
                      </div>
                    </div>

                    <div className="space-y-1">
                      <label htmlFor="kb-edit-body" className="font-semibold text-muted-foreground">
                        Factual Lesson
                      </label>
                      <Textarea
                        id="kb-edit-body"
                        aria-label="Factual Lesson"
                        rows={4}
                        value={draftLesson}
                        onChange={(e) => setDraftLesson(e.target.value)}
                        className="text-xs leading-relaxed"
                      />
                    </div>

                    <div className="space-y-1">
                      <label htmlFor="kb-edit-tags" className="font-semibold text-muted-foreground">
                        Tags (comma-separated)
                      </label>
                      <Input
                        id="kb-edit-tags"
                        aria-label="Edit Lesson Tags"
                        value={draftTagsRaw}
                        onChange={(e) => setDraftTagsRaw(e.target.value)}
                        placeholder="splunk_es, baseline, scanner"
                        className="h-8 font-mono text-xs"
                      />
                    </div>

                    {!isAdmin && selectedEntry.status === "approved" && (
                      <div className="text-[0.6875rem] text-warn-bright">
                        Note: Editing an approved lesson as a non-admin re-stages it for administrator review.
                      </div>
                    )}

                    <div className="flex items-center justify-end gap-1.5 border-t border-border pt-2">
                      <Button
                        size="xs"
                        variant="ghost"
                        disabled={savingEdit}
                        onClick={cancelEditing}
                      >
                        <X className="h-3 w-3" />
                        Cancel
                      </Button>
                      <Button
                        size="xs"
                        variant="ok"
                        disabled={savingEdit || activeGuard.hasSecret || !draftTitle.trim() || !draftLesson.trim()}
                        onClick={() => void handleSaveEdit()}
                      >
                        <Save className="h-3 w-3" />
                        {savingEdit ? "Saving..." : "Save Changes"}
                      </Button>
                    </div>
                  </div>
                ) : (
                  <>
                    <div className="flex items-center justify-between gap-2">
                      <strong className="text-xs text-bright">{selectedEntry.title}</strong>
                      <div className="flex shrink-0 items-center gap-1.5">
                        {onUpdateLesson && (
                          <Button
                            size="xs"
                            variant="outline"
                            onClick={startEditing}
                          >
                            <Pencil className="h-3 w-3" />
                            Edit Lesson
                          </Button>
                        )}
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
                    </div>
                    <p className="whitespace-pre-wrap text-xs leading-relaxed text-foreground">
                      {selectedEntry.lesson}
                    </p>
                    {selectedEntry.tags.length > 0 && (
                      <div className="flex flex-wrap gap-1 pt-0.5">
                        {selectedEntry.tags.map((tag) => (
                          <Badge key={tag} variant="subtle" className="font-mono text-[0.625rem]">
                            {tag}
                          </Badge>
                        ))}
                      </div>
                    )}
                    {(selectedEntry.linked_entities ?? []).length > 0 && (
                      <div className="flex flex-wrap items-center gap-1 pt-0.5">
                        <span className="text-[0.65625rem] font-semibold text-muted-foreground">Linked Entities:</span>
                        {(selectedEntry.linked_entities ?? []).map((ent) => (
                          <Button
                            key={ent}
                            type="button"
                            size="xs"
                            variant="outline"
                            onClick={() => onJumpToEntity?.(ent)}
                            className="h-5 px-1.5 font-mono text-[0.625rem]"
                          >
                            {ent}
                          </Button>
                        ))}
                      </div>
                    )}
                    <div className="flex flex-wrap items-center gap-2 text-[0.65625rem] text-muted-foreground">
                      <span>Confidence: {Math.round((selectedEntry.confidence ?? 0.85) * 100)}%</span>
                      <span>· Sightings: {selectedEntry.seen_count ?? 1}</span>
                      <span>· Applied: {selectedEntry.use_count ?? 0}x</span>
                      {selectedEntry.pinned && <Badge variant="cyan" className="text-[0.59375rem]">Pinned</Badge>}
                      {selectedEntry.expires_at && (
                        <span>· Expires: {formatKnowledgeTimestamp(selectedEntry.expires_at, timezone)}</span>
                      )}
                    </div>
                    <div className="flex flex-wrap items-center gap-2 border-t border-border pt-2">
                      <span className="text-[0.6875rem] text-dim">
                        Source: {formatSourceLabel(selectedEntry.source)} • Created:{" "}
                        <time dateTime={selectedEntry.created_at} title={selectedEntry.created_at}>
                          {formatKnowledgeTimestamp(selectedEntry.created_at, timezone)}
                        </time>
                      </span>
                      <div className="ml-auto flex flex-wrap gap-1.5">
                        {selectedEntry.status !== "approved" && (
                          <Button
                            size="xs"
                            variant="ok"
                            disabled={!isAdmin}
                            title={isAdmin ? undefined : "Administrator role required to approve lessons"}
                            onClick={() => void onReview(selectedEntry.id, "approved")}
                          >
                            Approve
                          </Button>
                        )}
                        {selectedEntry.status !== "rejected" && (
                          <Button
                            size="xs"
                            variant="destructive"
                            disabled={!isAdmin}
                            title={isAdmin ? undefined : "Administrator role required to reject lessons"}
                            onClick={() => void onReview(selectedEntry.id, "rejected")}
                          >
                            Reject
                          </Button>
                        )}
                        {isAdmin && onDelete && (
                          <Button
                            size="xs"
                            variant="ghost"
                            aria-label="Delete knowledge entry"
                            onClick={() => void onDelete(selectedEntry.id)}
                          >
                            <Trash2 className="h-3 w-3 text-destructive-bright" />
                          </Button>
                        )}
                      </div>
                    </div>
                  </>
                )}
              </Card>

              <Card
                className={
                  activeGuard.hasSecret
                    ? "sl-card space-y-1 border-destructive/60 bg-destructive-bg p-3"
                    : activeGuard.issues.length > 0
                      ? "sl-card space-y-1 border-warn/45 bg-warn-bg p-3"
                      : "sl-card space-y-1 border-ok/40 bg-ok-bg p-3"
                }
              >
                <div className="flex items-center gap-1.5 text-xs font-bold text-bright">
                  <ShieldCheck className="h-3.5 w-3.5" />
                  Factual &amp; Secret Guard Check
                </div>
                {activeGuard.issues.length === 0 ? (
                  <div className="text-[0.6875rem] text-ok-bright">
                    Passed deterministic guard: no unredacted tokens or speculative advice detected.
                  </div>
                ) : (
                  <ul
                    className={
                      activeGuard.hasSecret
                        ? "list-disc space-y-0.5 pl-4 text-[0.6875rem] text-destructive-bright"
                        : "list-disc space-y-0.5 pl-4 text-[0.6875rem] text-warn-bright"
                    }
                  >
                    {activeGuard.issues.map((iss) => (
                      <li key={iss}>{iss}</li>
                    ))}
                  </ul>
                )}
              </Card>
            </>
          )}
        </TabsContent>

        <TabsContent value="simulator" className="flex-1 space-y-3 overflow-y-auto p-3.5">
          <Card className="sl-card space-y-2 border-border/60 bg-card p-3">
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
              <div className="text-[0.6875rem] text-muted-foreground">
                No approved lessons matched for this tenant scope and query.
              </div>
            ) : (
              <div className="space-y-1.5">
                {simResults.allowed.map((e) => (
                  <div key={e.id} className="rounded-md bg-surface/85 p-2 text-[0.6875rem]">
                    <div className="flex items-center justify-between gap-2">
                      <strong className="text-bright">{e.title}</strong>
                      <Badge variant="outline" className="font-mono text-[0.59375rem]">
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
              <div className="space-y-1 text-[0.6875rem] text-muted-foreground">
                {simResults.blockedCrossTenant.map((e) => (
                  <div key={e.id} className="flex items-center justify-between rounded-md bg-surface/85 px-2 py-1">
                    <span className="truncate">{e.title}</span>
                    <Badge variant="secondary" className="font-mono text-[0.59375rem]">
                      {e.tenant_id}
                    </Badge>
                  </div>
                ))}
              </div>
            </Card>
          )}
        </TabsContent>

        <TabsContent value="envmap" className="flex-1 space-y-3 overflow-y-auto p-3.5">
          <Card className="sl-card space-y-1 border-border/60 bg-card p-3 text-xs">
            <strong className="text-bright">Environment Map &amp; Tenant Auto-Detection</strong>
            <div className="text-[0.6875rem] text-muted-foreground">
              Tenant Fields:{" "}
              <span className="font-mono text-cyan-bright">
                {policy.env_tenant_fields.join(", ")}
              </span>{" "}
              • Learning Mode: Manual-Only (Static Reference + Semi-Auto Drift)
            </div>
          </Card>

          <div className="space-y-2">
            {envMapByTenant.map(([tid, list]) => (
              <Card key={tid} className="sl-card space-y-1.5 border-border/60 bg-card p-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <strong className="font-mono text-xs text-cyan-bright">
                    tenant={tid} ({formatEntryCount(list.length)})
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
                <div className="space-y-1 text-[0.6875rem] text-muted-foreground">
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
