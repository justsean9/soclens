import { useEffect, useMemo, useState } from "react";
import { Search, ShieldCheck, Wrench } from "lucide-react";
import { soclensApi } from "../../ipc/client";
import type { ChatToolConfig, ToolDefinition } from "../../types";
import { Badge } from "../ui/badge";
import { Button } from "../ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "../ui/dialog";
import { Input } from "../ui/input";
import { Switch } from "../ui/switch";

export const FALLBACK_TOOL_CATALOG: ToolDefinition[] = [
  { name: "local_lookup_ioc_sightings", group: "local_db", label: "Lookup Local IOC Sightings", description: "Search local workspace alert history and entity records." },
  { name: "local_search_alerts_history", group: "local_db", label: "Search Local Alerts History", description: "Query historical alerts and dispositions in the local queue." },
  { name: "local_search_soc_knowledge", group: "local_db", label: "Search SOC Knowledge", description: "Retrieve tenant-isolated SOC knowledge entries and runbooks." },
  { name: "osint_enrich_target", group: "watchlists_osint", label: "OSINT Enrich Target", description: "Enrich an indicator across configured passive OSINT feeds." },
  { name: "osint_lookup_ioc", group: "watchlists_osint", label: "OSINT Lookup IOC", description: "Look up an indicator across 16 passive OSINT feeds." },
  { name: "rf_get_watchlist_entities", group: "watchlists_osint", label: "RF Watchlist Entities", description: "List monitored entities inside a Recorded Future watchlist." },
  { name: "rf_get_watchlists", group: "watchlists_osint", label: "RF Get Watchlists", description: "List configured Recorded Future watchlists." },
  { name: "unified_research_target", group: "watchlists_osint", label: "Unified Target Research", description: "Correlate a target indicator across local DB, OSINT, and intel." },
  { name: "sigma_convert_rule", group: "sigma_native", label: "Sigma Convert Rule", description: "Compile Sigma YAML detections to SPL, CIM tstats, and S1QL." },
  { name: "spl_readonly_guard", group: "splunk_search", label: "SPL Read-Only Guard", description: "Validate a Splunk SPL query against read-only rules." },
  { name: "splunk_list_indexes", group: "splunk_search", label: "Splunk List Indexes", description: "Enumerate Splunk indexes and event counts." },
  { name: "splunk_list_saved_searches", group: "splunk_search", label: "Splunk Saved Searches", description: "List Splunk saved and correlation searches." },
  { name: "splunk_search", group: "splunk_search", label: "Splunk Search", description: "Execute a validated read-only Splunk SPL search." },
  { name: "rf_get_alert", group: "recorded_future", label: "RF Get Alert", description: "Fetch context for a Recorded Future alert." },
  { name: "rf_get_playbook_alert", group: "recorded_future", label: "RF Get Playbook Alert", description: "Retrieve details for a Recorded Future playbook alert." },
  { name: "rf_links_search", group: "recorded_future", label: "RF Links Search", description: "Explore entity links in Recorded Future." },
  { name: "rf_lookup_ioc_or_cve", group: "recorded_future", label: "RF Lookup IOC or CVE", description: "Query Recorded Future risk score and sightings." },
  { name: "rf_search_alerts", group: "recorded_future", label: "RF Search Alerts", description: "Search Recorded Future alerts." },
  { name: "rf_search_analyst_notes", group: "recorded_future", label: "RF Search Analyst Notes", description: "Search Insikt Group analyst notes." },
  { name: "rf_search_playbook_alerts", group: "recorded_future", label: "RF Search Playbook Alerts", description: "Search Recorded Future playbook alerts." },
  { name: "rf_soar_enrich", group: "recorded_future", label: "RF SOAR Enrich", description: "Run batch enrichment via Recorded Future SOAR." },
  { name: "s1_dv_query", group: "sentinelone", label: "S1 Deep Visibility Query", description: "Run a read-only SentinelOne S1QL telemetry query." },
  { name: "s1_get_agent", group: "sentinelone", label: "S1 Get Agent", description: "Retrieve SentinelOne endpoint agent metadata." },
  { name: "s1_get_threat_timeline", group: "sentinelone", label: "S1 Threat Timeline", description: "Fetch chronological detection timeline for a threat." },
  { name: "s1_list_activities", group: "sentinelone", label: "S1 List Activities", description: "Query SentinelOne management and threat activities." },
  { name: "s1_list_agents", group: "sentinelone", label: "S1 List Agents", description: "Search SentinelOne endpoint agents." },
  { name: "s1_list_cloud_alerts", group: "sentinelone", label: "S1 Cloud Alerts", description: "List SentinelOne Cloud Detection alerts." },
  { name: "s1_list_threats", group: "sentinelone", label: "S1 List Threats", description: "List SentinelOne endpoint threats." },
  { name: "splunk_es_get_finding", group: "splunk_es", label: "Splunk ES Get Finding", description: "Fetch finding details from Splunk ES / Mission Control." },
  { name: "splunk_es_list_investigations", group: "splunk_es", label: "Splunk ES Investigations", description: "List Splunk ES Mission Control investigations." },
  { name: "splunk_es_list_notables", group: "splunk_es", label: "Splunk ES List Notables", description: "Query Splunk ES notable events." },
  { name: "splunk_es_list_risk_events", group: "splunk_es", label: "Splunk ES Risk Events", description: "Retrieve RBA risk events for a host or user." },
  { name: "splunk_es_lookup_asset", group: "splunk_es", label: "Splunk ES Lookup Asset", description: "Look up asset criticality in Splunk ES." },
  { name: "splunk_es_lookup_identity", group: "splunk_es", label: "Splunk ES Lookup Identity", description: "Look up user identity attributes in Splunk ES." },
  { name: "splunk_es_query_threat_intel", group: "splunk_es", label: "Splunk ES Threat Intel", description: "Query Splunk ES threat intelligence collections." },
];

export const DEFAULT_CHAT_TOOL_CONFIG: ChatToolConfig = {
  tools_enabled: true,
  mode: "all",
  enabled_tools: [],
  disabled_tools: [],
};

export function countEnabledTools(config: ChatToolConfig | undefined, total = 35): number {
  const cfg = config ?? DEFAULT_CHAT_TOOL_CONFIG;
  if (!cfg.tools_enabled) return 0;
  if (cfg.mode === "custom") {
    return (cfg.enabled_tools ?? []).length;
  }
  const disabled = new Set((cfg.disabled_tools ?? []).map((t) => t.toLowerCase()));
  return Math.max(0, total - disabled.size);
}

interface ChatToolPickerModalProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  scopeType: "channel" | "queue";
  scopeId: string;
  subId: string;
  chatTitle: string;
  initialConfig?: ChatToolConfig;
  onSaved: (config: ChatToolConfig) => void;
}

export function ChatToolPickerModal({
  open,
  onOpenChange,
  scopeType,
  scopeId,
  subId,
  chatTitle,
  initialConfig,
  onSaved,
}: ChatToolPickerModalProps) {
  const [catalog, setCatalog] = useState<ToolDefinition[]>(FALLBACK_TOOL_CATALOG);
  const [draft, setDraft] = useState<ChatToolConfig>(initialConfig ?? DEFAULT_CHAT_TOOL_CONFIG);
  const [search, setSearch] = useState("");
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    if (!open) return;
    setError("");
    setSearch("");
    setDraft(initialConfig ?? DEFAULT_CHAT_TOOL_CONFIG);
    let cancelled = false;
    void soclensApi
      .listAvailableTools()
      .then((list) => {
        if (!cancelled && Array.isArray(list) && list.length > 0) setCatalog(list);
      })
      .catch(() => {});
    if (scopeId) {
      void soclensApi
        .getChatToolConfig(scopeType, scopeId, subId)
        .then((cfg) => {
          if (!cancelled && cfg && typeof cfg.tools_enabled === "boolean") {
            setDraft({
              tools_enabled: cfg.tools_enabled,
              mode: cfg.mode || "all",
              enabled_tools: Array.isArray(cfg.enabled_tools) ? cfg.enabled_tools : [],
              disabled_tools: Array.isArray(cfg.disabled_tools) ? cfg.disabled_tools : [],
            });
          }
        })
        .catch(() => {});
    }
    return () => {
      cancelled = true;
    };
  }, [open, scopeType, scopeId, subId, initialConfig]);

  const filteredTools = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return catalog;
    return catalog.filter(
      (t) =>
        t.name.toLowerCase().includes(q) ||
        t.label.toLowerCase().includes(q) ||
        t.group.toLowerCase().includes(q) ||
        t.description.toLowerCase().includes(q),
    );
  }, [catalog, search]);

  const groups = useMemo(() => {
    const map = new Map<string, ToolDefinition[]>();
    for (const tool of filteredTools) {
      const list = map.get(tool.group) ?? [];
      list.push(tool);
      map.set(tool.group, list);
    }
    return Array.from(map.entries());
  }, [filteredTools]);

  function isToolActive(name: string): boolean {
    if (!draft.tools_enabled) return false;
    if (draft.mode === "custom") {
      return (draft.enabled_tools ?? []).some((t) => t.toLowerCase() === name.toLowerCase());
    }
    return !(draft.disabled_tools ?? []).some((t) => t.toLowerCase() === name.toLowerCase());
  }

  function toggleTool(name: string, enabled: boolean) {
    setDraft((prev) => {
      if (prev.mode === "custom") {
        const set = new Set(prev.enabled_tools ?? []);
        if (enabled) set.add(name);
        else set.delete(name);
        return { ...prev, tools_enabled: true, enabled_tools: Array.from(set) };
      }
      const disabled = new Set(prev.disabled_tools ?? []);
      if (enabled) disabled.delete(name);
      else disabled.add(name);
      return { ...prev, tools_enabled: true, disabled_tools: Array.from(disabled) };
    });
  }

  function toggleGroup(groupTools: ToolDefinition[], enableAll: boolean) {
    setDraft((prev) => {
      if (prev.mode === "custom") {
        const set = new Set(prev.enabled_tools ?? []);
        for (const t of groupTools) {
          if (enableAll) set.add(t.name);
          else set.delete(t.name);
        }
        return { ...prev, tools_enabled: true, enabled_tools: Array.from(set) };
      }
      const disabled = new Set(prev.disabled_tools ?? []);
      for (const t of groupTools) {
        if (enableAll) disabled.delete(t.name);
        else disabled.add(t.name);
      }
      return { ...prev, tools_enabled: true, disabled_tools: Array.from(disabled) };
    });
  }

  async function handleSave() {
    if (!scopeId) return;
    setSaving(true);
    setError("");
    try {
      const res = await soclensApi.setChatToolConfig(scopeType, scopeId, subId, draft);
      onSaved(res && typeof res.tools_enabled === "boolean" ? res : draft);
      onOpenChange(false);
    } catch (err) {
      setError(String(err));
    } finally {
      setSaving(false);
    }
  }

  const activeCount = countEnabledTools(draft, catalog.length);

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="flex max-h-[85vh] max-w-2xl flex-col gap-3">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <Wrench className="h-4 w-4 text-cyan-bright" />
            <span>Per-Chat Tools — {chatTitle || "Active Chat"}</span>
            <Badge variant="cyan" className="ml-1 font-mono text-[10px]">
              {activeCount} / {catalog.length} Active
            </Badge>
          </DialogTitle>
          <DialogDescription>
            Customize which read-only SOC tools this chat can invoke. Changes apply only to this chat ({scopeType}) and are available to all analysts.
          </DialogDescription>
        </DialogHeader>

        <div className="flex flex-wrap items-center gap-2">
          <Button
            type="button"
            size="xs"
            variant={draft.tools_enabled && draft.mode === "all" ? "default" : "outline"}
            onClick={() =>
              setDraft((p) => ({ ...p, tools_enabled: true, mode: "all", disabled_tools: [] }))
            }
          >
            All Tools ({catalog.length})
          </Button>
          <Button
            type="button"
            size="xs"
            variant={draft.tools_enabled && draft.mode === "custom" ? "default" : "outline"}
            onClick={() =>
              setDraft((p) => ({
                ...p,
                tools_enabled: true,
                mode: "custom",
                enabled_tools:
                  p.enabled_tools.length > 0
                    ? p.enabled_tools
                    : catalog
                        .filter((t) => !(p.disabled_tools ?? []).includes(t.name))
                        .map((t) => t.name),
              }))
            }
          >
            Custom Subset
          </Button>
          <Button
            type="button"
            size="xs"
            variant={!draft.tools_enabled ? "destructive" : "outline"}
            onClick={() => setDraft((p) => ({ ...p, tools_enabled: false }))}
          >
            Ask-Only (No Tools)
          </Button>

          <div className="relative ml-auto min-w-[190px] flex-1">
            <Search className="pointer-events-none absolute left-2 top-2 h-3.5 w-3.5 text-dim" />
            <Input
              type="search"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Filter tools or groups..."
              className="h-7 pl-7 text-[11px]"
            />
          </div>
        </div>

        {!draft.tools_enabled ? (
          <div className="rounded-md border border-warn/40 bg-warn-bg p-3 text-xs text-warn-bright">
            <strong>Ask-Only Mode:</strong> All autonomous connector and OSINT tools are disabled for this chat. Switch to All Tools or Custom Subset to re-enable tools.
          </div>
        ) : (
          <div className="min-h-0 flex-1 space-y-3 overflow-y-auto pr-1">
            {groups.map(([groupName, groupTools]) => (
              <div key={groupName} className="rounded-md border border-border bg-deep p-2.5">
                <div className="mb-2 flex items-center justify-between gap-2">
                  <div className="flex items-center gap-1.5">
                    <ShieldCheck className="h-3.5 w-3.5 text-accent-bright" />
                    <span className="font-mono text-[11px] font-bold uppercase text-bright">
                      {groupName}
                    </span>
                    <Badge variant="secondary" className="text-[9.5px]">
                      {groupTools.filter((t) => isToolActive(t.name)).length}/{groupTools.length}
                    </Badge>
                  </div>
                  <div className="flex items-center gap-1">
                    <Button
                      type="button"
                      size="xs"
                      variant="ghost"
                      onClick={() => toggleGroup(groupTools, true)}
                    >
                      All
                    </Button>
                    <Button
                      type="button"
                      size="xs"
                      variant="ghost"
                      onClick={() => toggleGroup(groupTools, false)}
                    >
                      None
                    </Button>
                  </div>
                </div>
                <div className="grid grid-cols-1 gap-1.5 sm:grid-cols-2">
                  {groupTools.map((tool) => {
                    const checked = isToolActive(tool.name);
                    return (
                      <label
                        key={tool.name}
                        className="flex cursor-pointer items-center justify-between gap-2 rounded border border-border bg-card/80 px-2.5 py-1.5 text-xs hover:bg-accent/50"
                        title={tool.description}
                      >
                        <div className="min-w-0">
                          <div className="truncate font-mono text-[11px] font-semibold text-bright">
                            {tool.name}
                          </div>
                          <div className="truncate text-[10px] text-dim">{tool.label}</div>
                        </div>
                        <Switch
                          aria-label={`Toggle tool ${tool.name}`}
                          checked={checked}
                          onCheckedChange={(v) => toggleTool(tool.name, v)}
                        />
                      </label>
                    );
                  })}
                </div>
              </div>
            ))}
          </div>
        )}

        {error && (
          <div className="rounded border border-destructive/60 bg-destructive-bg px-2.5 py-1.5 text-[11px] text-destructive-bright">
            {error}
          </div>
        )}

        <DialogFooter>
          <Button type="button" variant="ghost" size="sm" onClick={() => onOpenChange(false)}>
            Cancel
          </Button>
          <Button
            type="button"
            size="sm"
            className="sl-btn-primary"
            disabled={saving}
            onClick={() => void handleSave()}
          >
            {saving ? "Saving..." : "Save Chat Tools"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
