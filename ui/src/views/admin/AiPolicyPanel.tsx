import { useEffect, useState } from "react";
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
import { FALLBACK_TOOL_CATALOG } from "../../components/chat/ChatToolPickerModal";
import { soclensApi } from "../../ipc/client";
import type { AIPolicyConfig, BootstrapState, ToolDefinition } from "../../types";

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
    disabled_tools: bootstrap.policy.disabled_tools ?? [],
    max_identical_tool_calls: bootstrap.policy.max_identical_tool_calls ?? 2,
    max_same_tool_failures: bootstrap.policy.max_same_tool_failures ?? 10,
  }));
  const [tenantInput, setTenantInput] = useState(() =>
    (bootstrap.policy.env_tenant_fields ?? []).join(", "),
  );
  const [toolCatalog, setToolCatalog] = useState<ToolDefinition[]>(FALLBACK_TOOL_CATALOG);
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
      disabled_tools: bootstrap.policy.disabled_tools ?? [],
      max_identical_tool_calls: bootstrap.policy.max_identical_tool_calls ?? 2,
      max_same_tool_failures: bootstrap.policy.max_same_tool_failures ?? 10,
    });
    setTenantInput((bootstrap.policy.env_tenant_fields ?? []).join(", "));
    setDirty(false);
  }, [bootstrap.policy]);

  const disabledSet = new Set(draft.disabled_tools ?? []);
  const enabledCount = toolCatalog.filter((t) => !disabledSet.has(t.name)).length;

  function toggleTool(toolName: string, enabled: boolean) {
    const nextDisabled = new Set(draft.disabled_tools ?? []);
    if (enabled) nextDisabled.delete(toolName);
    else nextDisabled.add(toolName);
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
      <Card className="sl-card space-y-3 border-accent-brand/40 bg-bar/70 p-4">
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
          <label className="flex cursor-pointer items-center justify-between rounded border border-border bg-deep px-3 py-2 text-xs">
            <span>Background Learning: Splunk</span>
            <Switch
              checked={draft.auto_splunk_learning_enabled}
              onCheckedChange={(v) => {
                setDraft((p) => ({ ...p, auto_splunk_learning_enabled: v }));
                setDirty(true);
              }}
            />
          </label>
          <label className="flex cursor-pointer items-center justify-between rounded border border-border bg-deep px-3 py-2 text-xs">
            <span>Background Learning: SentinelOne</span>
            <Switch
              checked={draft.auto_s1_learning_enabled}
              onCheckedChange={(v) => {
                setDraft((p) => ({ ...p, auto_s1_learning_enabled: v }));
                setDirty(true);
              }}
            />
          </label>
          <label className="flex cursor-pointer items-center justify-between rounded border border-border bg-deep px-3 py-2 text-xs">
            <span>Background Learning: RF</span>
            <Switch
              checked={draft.auto_rf_learning_enabled}
              onCheckedChange={(v) => {
                setDraft((p) => ({ ...p, auto_rf_learning_enabled: v }));
                setDirty(true);
              }}
            />
          </label>
          <label className="flex cursor-pointer items-center justify-between rounded border border-destructive/50 bg-destructive-bg/40 px-3 py-2 text-xs">
            <span className="text-destructive-bright">AI Kill Switch Engaged</span>
            <Switch
              checked={draft.kill_switch_engaged}
              onCheckedChange={(v) => {
                setDraft((p) => ({ ...p, kill_switch_engaged: v }));
                setDirty(true);
              }}
            />
          </label>
        </div>
      </Card>

      <Card className="sl-card space-y-3 p-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <strong className="text-xs text-bright">
            Allowlisted Read-Only Agent Tools
          </strong>
          <div className="flex items-center gap-1.5">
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

        <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4">
          {toolCatalog.map((tool) => {
            const enabled = !disabledSet.has(tool.name);
            return (
              <label
                key={tool.name}
                className="flex cursor-pointer items-center justify-between gap-2 rounded border border-border bg-deep px-2.5 py-2 text-xs hover:bg-hover"
              >
                <div className="min-w-0">
                  <div className="truncate font-mono text-[11px] font-semibold text-bright">
                    {tool.name}
                  </div>
                  <div className="text-[10px] text-dim">{tool.group}</div>
                </div>
                <Switch
                  checked={enabled}
                  onCheckedChange={(checked) => toggleTool(tool.name, checked)}
                />
              </label>
            );
          })}
        </div>
      </Card>
    </div>
  );
}
