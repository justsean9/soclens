import { useEffect, useMemo, useState } from "react";
import { Search, ShieldCheck } from "lucide-react";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Card } from "../../components/ui/card";
import { Input } from "../../components/ui/input";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "../../components/ui/select";
import { Switch } from "../../components/ui/switch";
import { soclensApi } from "../../ipc/client";
import {
  FALLBACK_TOOL_CATALOG,
  READONLY_TOOL_GROUPS,
  TOOL_GROUP_LABELS,
} from "../../lib/toolCatalog";
import type { AIPolicyConfig, BootstrapState, ToolDefinition } from "../../types";

export { READONLY_TOOL_GROUPS };

interface AiPolicyPanelProps {
  bootstrap: BootstrapState;
  onBootstrapUpdated: (next: BootstrapState) => void;
  onStatus: (msg: string) => void;
}

export function AiPolicyPanel({
  bootstrap,
  onBootstrapUpdated,
  onStatus,
}: AiPolicyPanelProps) {
  const [draft, setDraft] = useState<AIPolicyConfig>(() => ({
    ...bootstrap.policy,
    grafana_enabled: bootstrap.policy.grafana_enabled ?? true,
    auto_grafana_learning_enabled: Boolean(bootstrap.policy.auto_grafana_learning_enabled),
    auto_salesforce_learning_enabled: Boolean(bootstrap.policy.auto_salesforce_learning_enabled),
    disabled_tools: bootstrap.policy.disabled_tools ?? [],
    max_identical_tool_calls: bootstrap.policy.max_identical_tool_calls ?? 2,
    max_same_tool_failures: bootstrap.policy.max_same_tool_failures ?? 10,
  }));
  const [tenantInput, setTenantInput] = useState(() =>
    (bootstrap.policy.env_tenant_fields ?? []).join(", "),
  );
  const [toolCatalog, setToolCatalog] = useState<ToolDefinition[]>(FALLBACK_TOOL_CATALOG);
  const [toolSearch, setToolSearch] = useState("");
  const [dirty, setDirty] = useState(false);
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    let cancelled = false;
    void soclensApi
      .listAvailableTools()
      .then((list) => {
        if (!cancelled && Array.isArray(list) && list.length > 0) {
          setToolCatalog(list);
        }
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, []);

  useEffect(() => {
    setDraft({
      ...bootstrap.policy,
      grafana_enabled: bootstrap.policy.grafana_enabled ?? true,
      auto_grafana_learning_enabled: Boolean(bootstrap.policy.auto_grafana_learning_enabled),
      auto_salesforce_learning_enabled: Boolean(bootstrap.policy.auto_salesforce_learning_enabled),
      disabled_tools: bootstrap.policy.disabled_tools ?? [],
      max_identical_tool_calls: bootstrap.policy.max_identical_tool_calls ?? 2,
      max_same_tool_failures: bootstrap.policy.max_same_tool_failures ?? 10,
    });
    setTenantInput((bootstrap.policy.env_tenant_fields ?? []).join(", "));
    setDirty(false);
  }, [bootstrap.policy]);

  const disabledSet = useMemo(
    () => new Set((draft.disabled_tools ?? []).map((t) => t.toLowerCase())),
    [draft.disabled_tools],
  );
  const enabledCount = toolCatalog.filter((t) => !disabledSet.has(t.name.toLowerCase())).length;

  const groupedTools = useMemo(() => {
    const q = toolSearch.trim().toLowerCase();
    const filtered = q
      ? toolCatalog.filter(
          (t) =>
            t.name.toLowerCase().includes(q) ||
            t.label.toLowerCase().includes(q) ||
            t.group.toLowerCase().includes(q) ||
            (TOOL_GROUP_LABELS[t.group] ?? "").toLowerCase().includes(q) ||
            t.description.toLowerCase().includes(q),
        )
      : toolCatalog;

    const byGroup = new Map<string, ToolDefinition[]>();
    for (const tool of filtered) {
      const list = byGroup.get(tool.group) ?? [];
      list.push(tool);
      byGroup.set(tool.group, list);
    }

    const ordered: Array<{ id: string; label: string; tools: ToolDefinition[] }> = [];
    for (const group of READONLY_TOOL_GROUPS) {
      const items = byGroup.get(group.id);
      if (items && items.length > 0) {
        ordered.push({ id: group.id, label: group.label, tools: items });
        byGroup.delete(group.id);
      }
    }
    for (const [id, items] of byGroup.entries()) {
      ordered.push({ id, label: TOOL_GROUP_LABELS[id] ?? id, tools: items });
    }
    return ordered;
  }, [toolCatalog, toolSearch]);

  function toggleTool(toolName: string, enabled: boolean) {
    const nextDisabled = new Set(draft.disabled_tools ?? []);
    if (enabled) nextDisabled.delete(toolName);
    else nextDisabled.add(toolName);
    setDraft((prev) => ({ ...prev, disabled_tools: Array.from(nextDisabled) }));
    setDirty(true);
  }

  function toggleGroupTools(tools: ToolDefinition[], enableAll: boolean) {
    const nextDisabled = new Set(draft.disabled_tools ?? []);
    for (const t of tools) {
      if (enableAll) nextDisabled.delete(t.name);
      else nextDisabled.add(t.name);
    }
    setDraft((prev) => ({ ...prev, disabled_tools: Array.from(nextDisabled) }));
    setDirty(true);
  }

  async function handleSavePolicy() {
    setSaving(true);
    try {
      const nextPolicy: AIPolicyConfig = {
        ...draft,
        env_tenant_fields: tenantInput
          .split(",")
          .map((s) => s.trim())
          .filter(Boolean),
      };
      const next = await soclensApi.saveSettings({
        settings: bootstrap.settings,
        policy: nextPolicy,
        preferences: bootstrap.preferences,
        branding: bootstrap.branding,
      });
      onBootstrapUpdated(next);
      setDirty(false);
      onStatus("AI Policy & Allowlisted Tools pushed to DB.");
    } catch (err) {
      onStatus(`Failed to save AI policy: ${String(err)}`);
    } finally {
      setSaving(false);
    }
  }

  return (
    <div className="space-y-4">
      <Card className="sl-card space-y-3 border-border/60 bg-card p-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-2">
            <strong className="text-xs text-bright">
              Admin AI Policy &amp; {toolCatalog.length} Allowlisted Read-Only Tools
            </strong>
            <Badge variant="ok">
              DB Source of Record: {bootstrap.active_workspace.backend} ({bootstrap.active_workspace.slug})
            </Badge>
          </div>
          <div className="flex items-center gap-2">
            <Badge variant="cyan">
              {enabledCount} / {toolCatalog.length} Enabled
            </Badge>
            <Button
              type="button"
              variant="ok"
              size="xs"
              disabled={saving}
              onClick={() => void handleSavePolicy()}
            >
              {saving ? "Saving..." : dirty ? "Push AI Policy to DB *" : "Push AI Policy to DB"}
            </Button>
          </div>
        </div>

        <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
          <div className="space-y-1">
            <label className="text-[11px] font-semibold text-bright">
              Max Autonomous Tool Steps (max_tool_steps, 1..500)
            </label>
            <Input
              type="number"
              min={1}
              max={500}
              value={draft.max_tool_steps}
              onChange={(e) => {
                const v = Math.max(1, Math.min(500, Number(e.target.value) || 1));
                setDraft((p) => ({ ...p, max_tool_steps: v }));
                setDirty(true);
              }}
            />
          </div>

          <div className="space-y-1">
            <label className="text-[11px] font-semibold text-bright">
              Max Identical Tool Calls (max_identical_tool_calls, 1..50)
            </label>
            <Input
              type="number"
              min={1}
              max={50}
              value={draft.max_identical_tool_calls ?? 2}
              onChange={(e) => {
                const v = Math.max(1, Math.min(50, Number(e.target.value) || 1));
                setDraft((p) => ({ ...p, max_identical_tool_calls: v }));
                setDirty(true);
              }}
            />
          </div>

          <div className="space-y-1">
            <label className="text-[11px] font-semibold text-bright">
              Max Same Tool Failures (max_same_tool_failures, 1..100)
            </label>
            <Input
              type="number"
              min={1}
              max={100}
              value={draft.max_same_tool_failures ?? 10}
              onChange={(e) => {
                const v = Math.max(1, Math.min(100, Number(e.target.value) || 1));
                setDraft((p) => ({ ...p, max_same_tool_failures: v }));
                setDirty(true);
              }}
            />
          </div>

          <div className="space-y-1">
            <label className="text-[11px] font-semibold text-bright">
              Self-Learning Governance Mode (learning_mode)
            </label>
            <Select
              value={draft.learning_mode || "manual"}
              onValueChange={(val) => {
                setDraft((p) => ({ ...p, learning_mode: val }));
                setDirty(true);
              }}
            >
              <SelectTrigger>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="manual">manual (Stage Pending Review)</SelectItem>
                <SelectItem value="auto">auto (Promote conf &gt;= 0.80 or seen &gt;= 2)</SelectItem>
              </SelectContent>
            </Select>
          </div>
        </div>

        <div className="space-y-1">
          <label className="text-[11px] font-semibold text-bright">
            Tenant / Grouping Field Auto-Detection (env_tenant_fields)
          </label>
          <Input
            className="font-mono"
            value={tenantInput}
            onChange={(e) => {
              setTenantInput(e.target.value);
              setDirty(true);
            }}
            placeholder="tenant, customer, client, fi, org"
          />
        </div>

        <div className="grid grid-cols-1 gap-2 pt-1 sm:grid-cols-2 lg:grid-cols-4">
          <label className="flex cursor-pointer items-center justify-between rounded-md bg-surface px-3 py-2 text-xs transition-colors hover:bg-hover/65">
            <span>Background Learning: Splunk</span>
            <Switch
              checked={draft.auto_splunk_learning_enabled}
              onCheckedChange={(v) => {
                setDraft((p) => ({ ...p, auto_splunk_learning_enabled: v }));
                setDirty(true);
              }}
            />
          </label>
          <label className="flex cursor-pointer items-center justify-between rounded-md bg-surface px-3 py-2 text-xs transition-colors hover:bg-hover/65">
            <span>Background Learning: SentinelOne</span>
            <Switch
              checked={draft.auto_s1_learning_enabled}
              onCheckedChange={(v) => {
                setDraft((p) => ({ ...p, auto_s1_learning_enabled: v }));
                setDirty(true);
              }}
            />
          </label>
          <label className="flex cursor-pointer items-center justify-between rounded-md bg-surface px-3 py-2 text-xs transition-colors hover:bg-hover/65">
            <span>Background Learning: RF</span>
            <Switch
              checked={draft.auto_rf_learning_enabled}
              onCheckedChange={(v) => {
                setDraft((p) => ({ ...p, auto_rf_learning_enabled: v }));
                setDirty(true);
              }}
            />
          </label>
          <label className="flex cursor-pointer items-center justify-between rounded-md bg-surface px-3 py-2 text-xs transition-colors hover:bg-hover/65">
            <span>Background Learning: ServiceNow</span>
            <Switch
              checked={Boolean(draft.auto_servicenow_learning_enabled)}
              onCheckedChange={(v) => {
                setDraft((p) => ({ ...p, auto_servicenow_learning_enabled: v }));
                setDirty(true);
              }}
            />
          </label>
          <label className="flex cursor-pointer items-center justify-between rounded-md bg-surface px-3 py-2 text-xs transition-colors hover:bg-hover/65">
            <span>Background Learning: xMatters</span>
            <Switch
              checked={Boolean(draft.auto_xmatters_learning_enabled)}
              onCheckedChange={(v) => {
                setDraft((p) => ({ ...p, auto_xmatters_learning_enabled: v }));
                setDirty(true);
              }}
            />
          </label>
          <label className="flex cursor-pointer items-center justify-between rounded-md bg-surface px-3 py-2 text-xs transition-colors hover:bg-hover/65">
            <span>Background Learning: Slack</span>
            <Switch
              checked={Boolean(draft.auto_slack_learning_enabled)}
              onCheckedChange={(v) => {
                setDraft((p) => ({ ...p, auto_slack_learning_enabled: v }));
                setDirty(true);
              }}
            />
          </label>
          <label className="flex cursor-pointer items-center justify-between rounded-md bg-surface px-3 py-2 text-xs transition-colors hover:bg-hover/65">
            <span>Grafana AI Tools Enabled</span>
            <Switch
              checked={draft.grafana_enabled ?? true}
              onCheckedChange={(v) => {
                setDraft((p) => ({ ...p, grafana_enabled: v }));
                setDirty(true);
              }}
            />
          </label>
          <label className="flex cursor-pointer items-center justify-between rounded-md bg-surface px-3 py-2 text-xs transition-colors hover:bg-hover/65">
            <span>Background Learning: Grafana</span>
            <Switch
              checked={Boolean(draft.auto_grafana_learning_enabled)}
              onCheckedChange={(v) => {
                setDraft((p) => ({ ...p, auto_grafana_learning_enabled: v }));
                setDirty(true);
              }}
            />
          </label>
          <label className="flex cursor-pointer items-center justify-between rounded-md bg-surface px-3 py-2 text-xs transition-colors hover:bg-hover/65">
            <span>Background Learning: Salesforce</span>
            <Switch
              checked={Boolean(draft.auto_salesforce_learning_enabled)}
              onCheckedChange={(v) => {
                setDraft((p) => ({ ...p, auto_salesforce_learning_enabled: v }));
                setDirty(true);
              }}
            />
          </label>
          <label
            className={
              draft.kill_switch_engaged
                ? `flex ${bootstrap.is_admin === true ? "cursor-pointer" : "cursor-not-allowed opacity-75"} items-center justify-between rounded-md border border-destructive bg-destructive-bg px-3 py-2 text-xs sm:col-span-2`
                : `flex ${bootstrap.is_admin === true ? "cursor-pointer" : "cursor-not-allowed opacity-75"} items-center justify-between rounded-md border border-border bg-deep px-3 py-2 text-xs sm:col-span-2`
            }
          >
            <span className={draft.kill_switch_engaged ? "font-semibold text-destructive-bright" : "text-foreground"}>
              AI Kill Switch Engaged
            </span>
            <Switch
              checked={draft.kill_switch_engaged}
              disabled={bootstrap.is_admin !== true}
              onCheckedChange={(v) => {
                if (bootstrap.is_admin !== true) return;
                setDraft((p) => ({ ...p, kill_switch_engaged: v }));
                setDirty(true);
              }}
            />
          </label>
        </div>
      </Card>

      <Card className="sl-card space-y-3 border-border/60 bg-card p-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-2">
            <strong className="text-xs text-bright">
              Allowlisted Read-Only Agent Tools ({groupedTools.length} Groups)
            </strong>
          </div>
          <div className="flex flex-wrap items-center gap-1.5">
            <div className="relative min-w-[200px]">
              <Search className="pointer-events-none absolute left-2 top-2 h-3.5 w-3.5 text-dim" />
              <Input
                type="search"
                aria-label="Filter allowlisted tools"
                value={toolSearch}
                onChange={(e) => setToolSearch(e.target.value)}
                placeholder={`Filter ${toolCatalog.length} tools or groups...`}
                className="h-7 pl-7 text-[11px]"
              />
            </div>
            <Button
              type="button"
              variant="outline"
              size="xs"
              onClick={() => {
                setDraft((p) => ({ ...p, disabled_tools: [] }));
                setDirty(true);
              }}
            >
              Enable All {toolCatalog.length}
            </Button>
            <Button
              type="button"
              variant="ghost"
              size="xs"
              onClick={() => {
                setDraft((p) => ({
                  ...p,
                  disabled_tools: toolCatalog.map((t) => t.name),
                }));
                setDirty(true);
              }}
            >
              Disable All
            </Button>
          </div>
        </div>

        <div className="divide-y divide-border/40">
          {groupedTools.map((group) => {
            const activeInGroup = group.tools.filter(
              (t) => !disabledSet.has(t.name.toLowerCase()),
            ).length;
            return (
              <div key={group.id} className="space-y-2 py-3 first:pt-0 last:pb-0">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-1.5">
                    <ShieldCheck className="h-3.5 w-3.5 text-accent-bright" />
                    <span className="text-[11px] font-bold text-bright">{group.label}</span>
                    <span className="font-mono text-[10px] text-dim">({group.id})</span>
                    <Badge variant="secondary" className="font-mono text-[9.5px]">
                      {activeInGroup}/{group.tools.length}
                    </Badge>
                  </div>
                  <div className="flex items-center gap-1">
                    <Button
                      type="button"
                      size="xs"
                      variant="ghost"
                      onClick={() => toggleGroupTools(group.tools, true)}
                    >
                      All
                    </Button>
                    <Button
                      type="button"
                      size="xs"
                      variant="ghost"
                      onClick={() => toggleGroupTools(group.tools, false)}
                    >
                      None
                    </Button>
                  </div>
                </div>
                <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4">
                  {group.tools.map((tool) => {
                    const enabled = !disabledSet.has(tool.name.toLowerCase());
                    return (
                      <label
                        key={tool.name}
                        title={tool.description}
                        className="flex cursor-pointer items-center justify-between gap-2 rounded-md bg-surface px-2.5 py-2 text-xs transition-colors hover:bg-hover/70"
                      >
                        <div className="min-w-0">
                          <div className="truncate font-mono text-[11px] font-semibold text-bright">
                            {tool.name}
                          </div>
                          <div className="truncate text-[10px] text-dim">{tool.label}</div>
                        </div>
                        <Switch
                          aria-label={`Allow tool ${tool.name}`}
                          checked={enabled}
                          onCheckedChange={(checked) => toggleTool(tool.name, checked)}
                        />
                      </label>
                    );
                  })}
                </div>
              </div>
            );
          })}
        </div>
      </Card>
    </div>
  );
}
