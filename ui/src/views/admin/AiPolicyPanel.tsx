import { useEffect, useMemo, useState } from "react";
import { ShieldAlert } from "lucide-react";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Card } from "../../components/ui/card";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "../../components/ui/dialog";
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
import { StickySaveBar } from "../settings/StickySaveBar";
import { AllowlistedToolsAccordion, type ToolGroupBucket } from "./AllowlistedToolsAccordion";

export { READONLY_TOOL_GROUPS };

interface AiPolicyPanelProps {
  bootstrap: BootstrapState;
  onBootstrapUpdated: (next: BootstrapState) => void;
  onStatus: (msg: string) => void;
}

function normalizePolicy(p: AIPolicyConfig): AIPolicyConfig {
  return {
    ...p,
    grafana_enabled: p.grafana_enabled ?? true,
    auto_grafana_learning_enabled: Boolean(p.auto_grafana_learning_enabled),
    auto_salesforce_learning_enabled: Boolean(p.auto_salesforce_learning_enabled),
    disabled_tools: p.disabled_tools ?? [],
    max_identical_tool_calls: p.max_identical_tool_calls ?? 2,
    max_same_tool_failures: p.max_same_tool_failures ?? 10,
  };
}

export function AiPolicyPanel({
  bootstrap,
  onBootstrapUpdated,
  onStatus,
}: AiPolicyPanelProps) {
  const [draft, setDraft] = useState<AIPolicyConfig>(() => normalizePolicy(bootstrap.policy));
  const [tenantInput, setTenantInput] = useState(() =>
    (bootstrap.policy.env_tenant_fields ?? []).join(", "),
  );
  const [toolCatalog, setToolCatalog] = useState<ToolDefinition[]>(FALLBACK_TOOL_CATALOG);
  const [toolSearch, setToolSearch] = useState("");
  const [killConfirmTarget, setKillConfirmTarget] = useState<boolean | null>(null);
  const [dirty, setDirty] = useState(false);
  const [saving, setSaving] = useState(false);
  const isAdmin = bootstrap.is_admin === true;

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
    setDraft(normalizePolicy(bootstrap.policy));
    setTenantInput((bootstrap.policy.env_tenant_fields ?? []).join(", "));
    setDirty(false);
  }, [bootstrap.policy]);

  const disabledSet = useMemo(
    () => new Set((draft.disabled_tools ?? []).map((t) => t.toLowerCase())),
    [draft.disabled_tools],
  );
  const enabledCount = toolCatalog.filter((t) => !disabledSet.has(t.name.toLowerCase())).length;

  const groupedTools = useMemo<ToolGroupBucket[]>(() => {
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

    const ordered: ToolGroupBucket[] = [];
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

  function handleDiscard() {
    setDraft(normalizePolicy(bootstrap.policy));
    setTenantInput((bootstrap.policy.env_tenant_fields ?? []).join(", "));
    setDirty(false);
  }

  return (
    <div className="space-y-4">
      <Card className="sl-card space-y-4 border-border/60 bg-card p-5">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border/45 pb-3">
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
            {!dirty && (
              <Button
                type="button"
                variant="ok"
                size="xs"
                disabled={saving}
                onClick={() => void handleSavePolicy()}
              >
                {saving ? "Saving..." : "Push AI Policy to DB"}
              </Button>
            )}
          </div>
        </div>

        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
          <div className="space-y-1">
            <label className="text-[11px] font-semibold text-bright">Max Tool Steps</label>
            <Input
              type="number"
              className="max-w-[140px] font-mono text-xs"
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
            <label className="text-[11px] font-semibold text-bright">Max Identical Calls</label>
            <Input
              type="number"
              className="max-w-[140px] font-mono text-xs"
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
            <label className="text-[11px] font-semibold text-bright">Max Same-Tool Failures</label>
            <Input
              type="number"
              className="max-w-[140px] font-mono text-xs"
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
            <label className="text-[11px] font-semibold text-bright">Learning Governance Mode</label>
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
            className="font-mono text-xs"
            value={tenantInput}
            onChange={(e) => {
              setTenantInput(e.target.value);
              setDirty(true);
            }}
            placeholder="tenant, customer, client, fi, org"
          />
        </div>

        <div className="space-y-2 border-t border-border/40 pt-3">
          <div className="text-[11px] font-semibold uppercase tracking-wide text-muted-foreground">
            Background Knowledge Learning &amp; Tool Gates
          </div>
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-3">
            {(
              [
                ["Background Learning: Splunk", draft.auto_splunk_learning_enabled, "auto_splunk_learning_enabled"],
                ["Background Learning: SentinelOne", draft.auto_s1_learning_enabled, "auto_s1_learning_enabled"],
                ["Background Learning: RF", draft.auto_rf_learning_enabled, "auto_rf_learning_enabled"],
                ["Background Learning: ServiceNow", Boolean(draft.auto_servicenow_learning_enabled), "auto_servicenow_learning_enabled"],
                ["Background Learning: xMatters", Boolean(draft.auto_xmatters_learning_enabled), "auto_xmatters_learning_enabled"],
                ["Background Learning: Slack", Boolean(draft.auto_slack_learning_enabled), "auto_slack_learning_enabled"],
                ["Grafana AI Tools Enabled", draft.grafana_enabled ?? true, "grafana_enabled"],
                ["Background Learning: Grafana", Boolean(draft.auto_grafana_learning_enabled), "auto_grafana_learning_enabled"],
                ["Background Learning: Salesforce", Boolean(draft.auto_salesforce_learning_enabled), "auto_salesforce_learning_enabled"],
              ] as const
            ).map(([label, checked, field]) => (
              <label
                key={field}
                className="flex cursor-pointer items-center justify-between rounded-md bg-surface px-3 py-2 text-xs transition-colors hover:bg-hover/65"
              >
                <span>{label}</span>
                <Switch
                  checked={checked}
                  onCheckedChange={(v) => {
                    setDraft((p) => ({ ...p, [field]: v }));
                    setDirty(true);
                  }}
                />
              </label>
            ))}
          </div>
        </div>
      </Card>

      <Card
        data-testid="ai-policy-kill-switch-card"
        className={
          draft.kill_switch_engaged
            ? "flex flex-wrap items-center justify-between gap-3 border-destructive bg-destructive-bg/40 p-4"
            : "flex flex-wrap items-center justify-between gap-3 border-destructive/45 bg-card p-4"
        }
      >
        <div className="flex items-start gap-2.5">
          <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-destructive-bright" aria-hidden="true" />
          <div>
            <div className="text-xs font-bold text-destructive-bright">
              Emergency Control: AI Kill Switch {draft.kill_switch_engaged ? "(ENGAGED)" : "(Standby)"}
            </div>
            <p className="text-[11px] text-muted-foreground">
              Immediately blocks all outbound LLM calls across Threat Hunt and Queue Triage for every analyst.
            </p>
          </div>
        </div>
        <Switch
          aria-label="AI Kill Switch Engaged"
          checked={draft.kill_switch_engaged}
          disabled={!isAdmin}
          onCheckedChange={(nextVal) => {
            if (!isAdmin) return;
            setKillConfirmTarget(nextVal);
          }}
        />
      </Card>

      <AllowlistedToolsAccordion
        totalToolsCount={toolCatalog.length}
        groupedTools={groupedTools}
        disabledSet={disabledSet}
        toolSearch={toolSearch}
        onToolSearchChange={setToolSearch}
        onToggleTool={toggleTool}
        onToggleGroupTools={toggleGroupTools}
        onEnableAll={() => {
          setDraft((p) => ({ ...p, disabled_tools: [] }));
          setDirty(true);
        }}
        onDisableAll={() => {
          setDraft((p) => ({ ...p, disabled_tools: toolCatalog.map((t) => t.name) }));
          setDirty(true);
        }}
      />

      <StickySaveBar
        dirtyCount={dirty ? 1 : 0}
        saving={saving}
        label="Push AI Policy to DB"
        onDiscard={handleDiscard}
        onSave={() => void handleSavePolicy()}
      />

      <Dialog
        open={killConfirmTarget !== null}
        onOpenChange={(open) => !open && setKillConfirmTarget(null)}
      >
        <DialogContent className="max-w-md border-destructive/60">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2 text-sm text-destructive-bright">
              <ShieldAlert className="h-4 w-4" aria-hidden="true" />
              {killConfirmTarget ? "Engage Global AI Kill Switch?" : "Release Global AI Kill Switch?"}
            </DialogTitle>
            <DialogDescription className="text-xs">
              {killConfirmTarget
                ? "Engaging the Kill Switch stages an emergency halt on all outbound LLM calls once pushed to the database."
                : "Releasing the Kill Switch restores AI Threat Hunt and Queue Copilot calls once pushed to the database."}
            </DialogDescription>
          </DialogHeader>
          <DialogFooter className="gap-2">
            <Button type="button" variant="ghost" size="xs" onClick={() => setKillConfirmTarget(null)}>
              Cancel
            </Button>
            <Button
              type="button"
              variant={killConfirmTarget ? "destructive" : "default"}
              size="xs"
              onClick={() => {
                if (killConfirmTarget !== null) {
                  setDraft((p) => ({ ...p, kill_switch_engaged: killConfirmTarget }));
                  setDirty(true);
                }
                setKillConfirmTarget(null);
              }}
            >
              Confirm Change
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
