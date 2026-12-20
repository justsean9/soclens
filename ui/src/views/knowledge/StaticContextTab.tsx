import React, { useEffect, useMemo, useRef, useState } from "react";
import { Database, Plus, Search, Trash2, Upload, Edit3, ShieldCheck } from "lucide-react";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "../../components/ui/dialog";
import { Input } from "../../components/ui/input";
import { soclensApi } from "../../ipc/client";
import {
  getEphemeralUiState,
  loadWorkspaceUiState,
  saveWorkspaceUiStatePatch,
  updateEphemeralUiState,
} from "../../lib/workspaceUiState";
import type {
  StaticContextEntry,
  StaticContextImportReport,
  StaticContextKind,
} from "../../types";

interface StaticContextTabProps {
  entries: StaticContextEntry[];
  tenants: string[];
  activeTenant: string;
  globalOnly?: boolean;
  onRefresh: () => Promise<void> | void;
  onStatus?: (msg: string, isError?: boolean) => void;
}

const KIND_TABS: Array<{ id: "all" | StaticContextKind; label: string }> = [
  { id: "all", label: "All" },
  { id: "asset_identity", label: "Assets & Identities" },
  { id: "authorized_tool", label: "Authorized Tools" },
  { id: "network_zone", label: "Network Zones" },
  { id: "escalation_contact", label: "Escalation Contacts" },
  { id: "environment_runbook", label: "Environment Runbooks" },
];

const KIND_LABEL: Record<StaticContextKind, string> = {
  asset_identity: "Asset & Identity",
  authorized_tool: "Authorized Tool",
  network_zone: "Network Zone",
  escalation_contact: "Escalation Contact",
  environment_runbook: "Environment Runbook",
};

const SAMPLE_SPLUNK_ES_CSV = `nt_host,ip,dns,owner,priority,bunit,category,expected_processes,notes
srv-app-12.acme.example,10.85.15.42,srv-app-12.acme.example,app-ops@acme.example,high,Engineering,web_tier|pci,nginx;node,Production web node
wkstn-exec-07.acme.example,10.85.22.19,wkstn-exec-07,it-help@acme.example,critical,Executive,vip_workstation,outlook.exe;teams.exe,Executive laptop`;

export const StaticContextTab: React.FC<StaticContextTabProps> = ({
  entries,
  tenants,
  activeTenant,
  globalOnly = false,
  onRefresh,
  onStatus,
}) => {
  const savedKbRef = useRef(loadWorkspaceUiState().knowledge);
  const [kindFilter, setKindFilter] = useState<"all" | StaticContextKind>(
    () => (savedKbRef.current.staticKindFilter as "all" | StaticContextKind) || "all",
  );
  const [search, setSearch] = useState(() => getEphemeralUiState().staticSearch);
  const mountedRef = useRef(false);

  useEffect(() => {
    if (!mountedRef.current) {
      mountedRef.current = true;
      return;
    }
    saveWorkspaceUiStatePatch("knowledge", { staticKindFilter: kindFilter });
  }, [kindFilter]);

  useEffect(() => {
    updateEphemeralUiState({ staticSearch: search });
  }, [search]);
  const [editing, setEditing] = useState<Partial<StaticContextEntry> | null>(null);
  const [expectedIpsRaw, setExpectedIpsRaw] = useState("");
  const [expectedProcessesRaw, setExpectedProcessesRaw] = useState("");
  const editingKey = editing ? (editing.id ?? "__new__") : "";
  useEffect(() => {
    if (!editing) return;
    setExpectedIpsRaw((editing.expected_ips ?? []).join(", "));
    setExpectedProcessesRaw((editing.expected_processes ?? []).join(", "));
  }, [editingKey]);
  const [showImport, setShowImport] = useState(false);
  const [importFormat, setImportFormat] = useState<"splunk_es_csv" | "json">("splunk_es_csv");
  const [importTenant, setImportTenant] = useState(
    activeTenant !== "all" ? activeTenant : tenants[0] || "global",
  );
  const [importRaw, setImportRaw] = useState("");
  const [importReport, setImportReport] = useState<StaticContextImportReport | null>(null);
  const [busy, setBusy] = useState(false);

  const isGlobalScope = globalOnly || activeTenant.toLowerCase() === "global";

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return entries.filter((e) => {
      if (kindFilter !== "all" && e.kind !== kindFilter) return false;
      if (isGlobalScope) {
        if ((e.tenant_id || "").toLowerCase() !== "global") return false;
      } else if (activeTenant !== "all" && e.tenant_id !== activeTenant && e.tenant_id !== "global") {
        return false;
      }
      if (!q) return true;
      return `${e.key} ${e.title} ${e.body} ${e.owner} ${e.bunit} ${e.aliases.join(" ")} ${e.expected_ips.join(" ")} ${e.expected_processes.join(" ")}`
        .toLowerCase()
        .includes(q);
    });
  }, [entries, kindFilter, activeTenant, isGlobalScope, search]);

  const openNewForm = () => {
    setEditing({
      tenant_id: isGlobalScope
        ? "global"
        : activeTenant !== "all"
          ? activeTenant
          : tenants[0] || "global",
      kind: "asset_identity",
      key: "",
      aliases: [],
      title: "",
      body: "",
      priority: "medium",
      bunit: "",
      owner: "",
      category_tags: [],
      expected_ips: [],
      expected_processes: [],
      predicates: [],
      source: "manual_ui",
    });
  };

  const handleSaveEntry = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!editing?.key?.trim()) return;
    setBusy(true);
    try {
      await soclensApi.upsertStaticContext({
        id: editing.id || "",
        tenant_id: editing.tenant_id || "global",
        kind: (editing.kind ?? "asset_identity") as StaticContextKind,
        key: editing.key.trim(),
        aliases: editing.aliases ?? [],
        title: (editing.title || editing.key).trim(),
        body: (editing.body || "").trim(),
        priority: editing.priority || "medium",
        bunit: editing.bunit || "",
        owner: editing.owner || "",
        category_tags: editing.category_tags ?? [],
        expected_ips: splitCsvList(expectedIpsRaw),
        expected_processes: splitCsvList(expectedProcessesRaw),
        predicates: editing.predicates ?? [],
        source: editing.source || "manual_ui",
        created_at: editing.created_at || new Date().toISOString(),
        updated_at: new Date().toISOString(),
      });
      setEditing(null);
      await onRefresh();
      onStatus?.(`Saved static reference "${editing.key.trim()}".`);
    } catch (err) {
      onStatus?.(err instanceof Error ? err.message : String(err), true);
    } finally {
      setBusy(false);
    }
  };

  const handleDelete = async (entry: StaticContextEntry) => {
    setBusy(true);
    try {
      await soclensApi.deleteStaticContext(entry.id);
      await onRefresh();
      onStatus?.(`Removed static reference "${entry.key}".`);
    } catch (err) {
      onStatus?.(err instanceof Error ? err.message : String(err), true);
    } finally {
      setBusy(false);
    }
  };

  const handleBulkImport = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!importRaw.trim()) return;
    setBusy(true);
    try {
      const rep = await soclensApi.importStaticContextBulk({
        format: importFormat,
        tenantId: importTenant.trim() || "global",
        rawContent: importRaw,
      });
      setImportReport(rep);
      await onRefresh();
      onStatus?.(`Imported ${rep.imported} static reference entries (${rep.skipped} skipped).`);
    } catch (err) {
      onStatus?.(err instanceof Error ? err.message : String(err), true);
    } finally {
      setBusy(false);
    }
  };

  const splitCsvList = (raw: string) =>
    raw
      .split(/[,;\n]/)
      .map((s) => s.trim())
      .filter(Boolean);

  return (
    <div className="flex flex-1 flex-col min-h-0 gap-3 p-4 overflow-auto">
      {isGlobalScope && (
        <div
          data-testid="static-global-scope-banner"
          className="flex items-center justify-between gap-2 rounded-lg border border-cyan/45 bg-cyan-bg/35 px-3.5 py-2 text-xs text-cyan-bright"
        >
          <span>
            <strong>Global Reference (Non-Tenant Shared):</strong> Entries scoped to{" "}
            <code className="font-mono">global</code> apply across every tenant read-only.
          </span>
        </div>
      )}
      <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-border/70 bg-card/60 px-3.5 py-2.5">
        <div className="flex items-center gap-2 text-xs text-muted-foreground">
          <ShieldCheck className="h-4 w-4 text-emerald-500 shrink-0" />
          <span>
            <strong className="text-foreground">Static SOC Reference:</strong> Authoritative Splunk ES
            Assets &amp; Identities, authorized tools, network zones, and runbooks. AI reads this
            directly without self-learning.
          </span>
        </div>
        <div className="flex items-center gap-2 shrink-0">
          <Button size="sm" variant="outline" onClick={() => { setShowImport(true); setImportReport(null); }}>
            <Upload className="h-3.5 w-3.5 mr-1.5" /> Bulk Import (CSV / JSON)
          </Button>
          <Button size="sm" onClick={openNewForm}>
            <Plus className="h-3.5 w-3.5 mr-1.5" /> Add Entry
          </Button>
        </div>
      </div>

      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-1">
          {KIND_TABS.map((t) => (
            <button
              key={t.id}
              type="button"
              onClick={() => setKindFilter(t.id)}
              className={`rounded-md px-2.5 py-1 text-xs font-medium transition-colors ${
                kindFilter === t.id
                  ? "bg-primary/15 text-primary border border-primary/30"
                  : "text-muted-foreground hover:bg-muted/60 border border-transparent"
              }`}
            >
              {t.label}
            </button>
          ))}
        </div>
        <div className="relative w-64 max-w-full">
          <Search className="h-3.5 w-3.5 absolute left-2.5 top-2.5 text-muted-foreground" />
          <Input
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search host, IP, owner, bunit..."
            className="h-8 pl-8 text-xs"
          />
        </div>
      </div>

      {filtered.length === 0 ? (
        <div className="rounded-lg border border-dashed border-border p-8 text-center text-xs text-muted-foreground">
          <Database className="h-7 w-7 mx-auto mb-2 opacity-50" />
          No static reference entries match the current filter. Add an entry or bulk-import a Splunk ES Asset &amp; Identity CSV.
        </div>
      ) : (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
          {filtered.map((entry) => (
            <div
              key={entry.id}
              className="rounded-lg border border-border/80 bg-card p-3.5 flex flex-col gap-2"
            >
              <div className="flex items-start justify-between gap-2">
                <div className="min-w-0">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <Badge variant="outline" className="text-[0.625rem]">
                      {KIND_LABEL[entry.kind] ?? entry.kind}
                    </Badge>
                    <Badge variant="secondary" className="text-[0.625rem]">
                      {entry.tenant_id}
                    </Badge>
                    <Badge
                      variant={entry.priority === "critical" || entry.priority === "high" ? "destructive" : "outline"}
                      className="text-[0.625rem]"
                    >
                      {entry.priority}
                    </Badge>
                  </div>
                  <div className="mt-1 font-mono text-sm font-semibold text-foreground truncate">
                    {entry.key}
                  </div>
                  <div className="text-xs text-muted-foreground truncate">{entry.title}</div>
                </div>
                <div className="flex items-center gap-1 shrink-0">
                  <Button
                    size="icon"
                    variant="ghost"
                    className="h-7 w-7"
                    title="Edit static entry"
                    onClick={() => setEditing(entry)}
                  >
                    <Edit3 className="h-3.5 w-3.5" />
                  </Button>
                  <Button
                    size="icon"
                    variant="ghost"
                    className="h-7 w-7 text-destructive hover:text-destructive"
                    title="Delete static entry"
                    disabled={busy}
                    onClick={() => void handleDelete(entry)}
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                  </Button>
                </div>
              </div>

              {entry.body && (
                <p className="text-xs text-foreground/85 leading-relaxed">{entry.body}</p>
              )}

              <div className="flex flex-wrap gap-x-4 gap-y-1 text-[0.6875rem] text-muted-foreground border-t border-border/50 pt-2">
                {entry.owner && <span>Owner: <strong className="text-foreground">{entry.owner}</strong></span>}
                {entry.bunit && <span>BUnit: <strong className="text-foreground">{entry.bunit}</strong></span>}
                {entry.expected_ips.length > 0 && (
                  <span>IPs: <code className="text-foreground">{entry.expected_ips.join(", ")}</code></span>
                )}
                {entry.expected_processes.length > 0 && (
                  <span>Procs: <code className="text-foreground">{entry.expected_processes.join(", ")}</code></span>
                )}
              </div>
            </div>
          ))}
        </div>
      )}

      {editing && (
        <Dialog open={Boolean(editing)} onOpenChange={(v) => { if (!v) setEditing(null); }}>
          <DialogContent className="flex max-h-[90vh] max-w-lg flex-col overflow-hidden p-5">
            <DialogHeader>
              <DialogTitle className="text-sm font-semibold">
                {editing.id ? "Edit Static Reference Entry" : "Add Static Reference Entry"}
              </DialogTitle>
              <DialogDescription className="sr-only">
                Configure static SOC reference context for assets, zones, tools, or runbooks.
              </DialogDescription>
            </DialogHeader>
            <form
              onSubmit={(e) => void handleSaveEntry(e)}
              className="min-h-0 flex-1 space-y-3 overflow-y-auto pr-1"
            >
            <div className="grid grid-cols-2 gap-2.5">
              <label className="text-xs space-y-1">
                <span className="text-muted-foreground">Tenant</span>
                <Input
                  value={editing.tenant_id ?? "global"}
                  onChange={(e) => setEditing({ ...editing, tenant_id: e.target.value })}
                  placeholder="acme-corp or global"
                />
              </label>
              <label className="text-xs space-y-1">
                <span className="text-muted-foreground">Kind</span>
                <select
                  className="h-9 w-full rounded-md border border-input bg-background px-2 text-xs"
                  value={editing.kind ?? "asset_identity"}
                  onChange={(e) =>
                    setEditing({ ...editing, kind: e.target.value as StaticContextKind })
                  }
                >
                  {KIND_TABS.filter((k) => k.id !== "all").map((k) => (
                    <option key={k.id} value={k.id}>{k.label}</option>
                  ))}
                </select>
              </label>
              <label className="text-xs space-y-1">
                <span className="text-muted-foreground">Primary Key (Host / Tool / Zone)</span>
                <Input
                  required
                  value={editing.key ?? ""}
                  onChange={(e) => setEditing({ ...editing, key: e.target.value })}
                  placeholder="srv-bak-01.acme.example"
                />
              </label>
              <label className="text-xs space-y-1">
                <span className="text-muted-foreground">Priority</span>
                <select
                  className="h-9 w-full rounded-md border border-input bg-background px-2 text-xs"
                  value={editing.priority ?? "medium"}
                  onChange={(e) => setEditing({ ...editing, priority: e.target.value })}
                >
                  <option value="low">low</option>
                  <option value="medium">medium</option>
                  <option value="high">high</option>
                  <option value="critical">critical</option>
                </select>
              </label>
              <label className="text-xs space-y-1">
                <span className="text-muted-foreground">Owner</span>
                <Input
                  value={editing.owner ?? ""}
                  onChange={(e) => setEditing({ ...editing, owner: e.target.value })}
                  placeholder="secops@acme.example"
                />
              </label>
              <label className="text-xs space-y-1">
                <span className="text-muted-foreground">Business Unit (bunit)</span>
                <Input
                  value={editing.bunit ?? ""}
                  onChange={(e) => setEditing({ ...editing, bunit: e.target.value })}
                  placeholder="IT-Infrastructure"
                />
              </label>
            </div>
            <label className="block text-xs space-y-1">
              <span className="text-muted-foreground">Title</span>
              <Input
                value={editing.title ?? ""}
                onChange={(e) => setEditing({ ...editing, title: e.target.value })}
                placeholder="Production Backup Server"
              />
            </label>
            <div className="grid grid-cols-2 gap-2.5">
              <label className="text-xs space-y-1">
                <span className="text-muted-foreground">Expected IPs (comma-separated)</span>
                <Input
                  value={expectedIpsRaw}
                  onChange={(e) => setExpectedIpsRaw(e.target.value)}
                  placeholder="10.85.15.88"
                />
              </label>
              <label className="text-xs space-y-1">
                <span className="text-muted-foreground">Expected Processes (comma-separated)</span>
                <Input
                  value={expectedProcessesRaw}
                  onChange={(e) => setExpectedProcessesRaw(e.target.value)}
                  placeholder="CcmExec.exe, Veeam.Backup.Agent.exe"
                />
              </label>
            </div>
            <label className="block text-xs space-y-1">
              <span className="text-muted-foreground">Description / Runbook Notes</span>
              <textarea
                rows={3}
                className="w-full rounded-md border border-input bg-background p-2 text-xs"
                value={editing.body ?? ""}
                onChange={(e) => setEditing({ ...editing, body: e.target.value })}
                placeholder="Authoritative context for AI triage & chat..."
              />
            </label>
            <div className="flex justify-end gap-2 pt-2">
              <Button type="button" variant="outline" size="sm" onClick={() => setEditing(null)}>
                Cancel
              </Button>
              <Button type="submit" size="sm" disabled={busy}>
                Save Static Entry
              </Button>
            </div>
            </form>
          </DialogContent>
        </Dialog>
      )}

      {showImport && (
        <Dialog open={showImport} onOpenChange={setShowImport}>
          <DialogContent className="flex max-h-[90vh] max-w-xl flex-col overflow-hidden p-5">
            <DialogHeader>
              <DialogTitle className="text-sm font-semibold">
                Bulk Import Static Reference (Splunk ES A&amp;I CSV / JSON)
              </DialogTitle>
              <DialogDescription className="sr-only">
                Paste Splunk ES Asset and Identity CSV or JSON to import static context entries.
              </DialogDescription>
            </DialogHeader>
            <form
              onSubmit={(e) => void handleBulkImport(e)}
              className="min-h-0 flex-1 space-y-3 overflow-y-auto pr-1"
            >
            <div className="grid grid-cols-2 gap-2.5">
              <label className="text-xs space-y-1">
                <span className="text-muted-foreground">Format</span>
                <select
                  className="h-9 w-full rounded-md border border-input bg-background px-2 text-xs"
                  value={importFormat}
                  onChange={(e) => setImportFormat(e.target.value as "splunk_es_csv" | "json")}
                >
                  <option value="splunk_es_csv">Splunk ES Asset &amp; Identity CSV</option>
                  <option value="json">JSON Array</option>
                </select>
              </label>
              <label className="text-xs space-y-1">
                <span className="text-muted-foreground">Target Tenant</span>
                <Input
                  value={importTenant}
                  onChange={(e) => setImportTenant(e.target.value)}
                  placeholder="acme-corp"
                />
              </label>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-xs text-muted-foreground">Paste CSV or JSON payload</span>
              <Button
                type="button"
                variant="ghost"
                size="sm"
                className="h-auto p-0 text-xs text-primary underline"
                onClick={() => {
                  setImportFormat("splunk_es_csv");
                  setImportRaw(SAMPLE_SPLUNK_ES_CSV);
                }}
              >
                Fill Splunk ES CSV Sample
              </Button>
            </div>
            <textarea
              rows={7}
              required
              className="w-full rounded-md border border-input bg-background p-2 font-mono text-xs"
              value={importRaw}
              onChange={(e) => setImportRaw(e.target.value)}
              placeholder={SAMPLE_SPLUNK_ES_CSV}
            />
            {importReport && (
              <div className="rounded-md border border-border bg-muted/40 p-2.5 text-xs space-y-1">
                <div>
                  Imported: <strong>{importReport.imported}</strong> • Skipped:{" "}
                  <strong>{importReport.skipped}</strong>
                </div>
                {importReport.skipped_reasons.length > 0 && (
                  <ul className="list-disc pl-4 text-[0.6875rem] text-warn-bright">
                    {importReport.skipped_reasons.map((r, i) => (
                      <li key={i}>{r}</li>
                    ))}
                  </ul>
                )}
              </div>
            )}
            <div className="flex justify-end gap-2">
              <Button type="button" variant="outline" size="sm" onClick={() => setShowImport(false)}>
                Close
              </Button>
              <Button type="submit" size="sm" disabled={busy}>
                Import Entries
              </Button>
            </div>
            </form>
          </DialogContent>
        </Dialog>
      )}
    </div>
  );
};
