import { useEffect, useMemo, useRef, useState } from "react";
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
import { MultiSelectCombobox } from "../../components/ui/multi-select-combobox";
import type { ComboboxOption } from "../../components/ui/searchable-combobox";
import { Switch } from "../../components/ui/switch";
import { soclensApi } from "../../ipc/client";
import { useAvailableTools } from "../../hooks/useAvailableTools";
import {
  groupToolsByIntegration,
  INTEGRATION_TOOL_LABELS,
  READONLY_TOOL_GROUPS,
  TOOL_GROUP_LABELS,
} from "../../lib/toolCatalog";
import type { AIPolicyConfig, BootstrapState, ToolDefinition } from "../../types";
import type { SectionSaveActions } from "../settings/PersonalIdentityVault";
import { SettingsFeedbackBanner } from "../settings/SettingsFeedbackBanner";
import { StickySaveBar } from "../settings/StickySaveBar";
import { AllowlistedToolsAccordion, type ToolGroupBucket } from "./AllowlistedToolsAccordion";

export { READONLY_TOOL_GROUPS };

const SUGGESTED_TENANT_FIELDS: ComboboxOption[] = [
  { value: "tenant", label: "tenant", keywords: ["tenant"] },
  { value: "tenant_id", label: "tenant_id", keywords: ["tenant_id", "id"] },
  { value: "customer", label: "customer", keywords: ["customer"] },
  { value: "customer_code", label: "customer_code", keywords: ["customer_code"] },
  { value: "client", label: "client", keywords: ["client"] },
  { value: "org", label: "org", keywords: ["org", "organization"] },
  { value: "fi", label: "fi", keywords: ["fi", "financial institution"] },
  { value: "account", label: "account", keywords: ["account"] },
];

interface AiPolicyPanelProps {
  bootstrap: BootstrapState;
  coordinatedSave?: boolean;
  onBootstrapUpdated: (next: BootstrapState) => void;
  onOpenIntegrationsHub?: () => void;
  onDirtyStateChange?: (dirty: boolean, actions: SectionSaveActions) => void;
  onStatus: (msg: string) => void;
}

function normalizePolicy(p: AIPolicyConfig): AIPolicyConfig {
  return {
    ...p,
    learning_mode: "manual",
    grafana_enabled: p.grafana_enabled ?? true,
    disabled_tools: p.disabled_tools ?? [],
    max_identical_tool_calls: p.max_identical_tool_calls ?? 2,
    max_same_tool_failures: p.max_same_tool_failures ?? 10,
  };
}

export function AiPolicyPanel({
  bootstrap,
  coordinatedSave = false,
  onBootstrapUpdated,
  onOpenIntegrationsHub,
  onDirtyStateChange,
  onStatus,
}: AiPolicyPanelProps) {
  const [draft, setDraft] = useState<AIPolicyConfig>(() => normalizePolicy(bootstrap.policy));
  const [tenantFields, setTenantFields] = useState<string[]>(() =>
    (bootstrap.policy.env_tenant_fields ?? []).map((s) => s.trim()).filter(Boolean),
  );
  const toolCatalog = useAvailableTools(true, bootstrap.enabled_integrations);
  const [toolSearch, setToolSearch] = useState("");
  const [killConfirmTarget, setKillConfirmTarget] = useState<boolean | null>(null);
  const [dirty, setDirty] = useState(false);
  const [saving, setSaving] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [successMsg, setSuccessMsg] = useState<string | null>(null);
  const isAdmin = bootstrap.is_admin === true;

  useEffect(() => {
    setDraft(normalizePolicy(bootstrap.policy));
    setTenantFields(
      (bootstrap.policy.env_tenant_fields ?? []).map((s) => s.trim()).filter(Boolean),
    );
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
            (t.integration ?? "core").toLowerCase().includes(q) ||
            (INTEGRATION_TOOL_LABELS[t.integration ?? "core"] ?? "").toLowerCase().includes(q) ||
            (TOOL_GROUP_LABELS[t.group] ?? "").toLowerCase().includes(q) ||
            t.description.toLowerCase().includes(q),
        )
      : toolCatalog;

    return groupToolsByIntegration(filtered);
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

  async function handleSavePolicy(): Promise<boolean> {
    setSaving(true);
    setErrorMsg(null);
    setSuccessMsg(null);
    try {
      const nextPolicy: AIPolicyConfig = {
        ...draft,
        env_tenant_fields: tenantFields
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
      const okMsg = "AI Policy & Allowlisted Tools pushed to DB.";
      setSuccessMsg(okMsg);
      onStatus(okMsg);
      return true;
    } catch (err) {
      const msg = `Failed to save AI policy: ${String(err)}`;
      setErrorMsg(msg);
      onStatus(msg);
      return false;
    } finally {
      setSaving(false);
    }
  }

  function handleDiscard() {
    setDraft(normalizePolicy(bootstrap.policy));
    setTenantFields(
      (bootstrap.policy.env_tenant_fields ?? []).map((s) => s.trim()).filter(Boolean),
    );
    setDirty(false);
    setErrorMsg(null);
    setSuccessMsg(null);
  }

  const actionsRef = useRef<SectionSaveActions>({
    save: handleSavePolicy,
    discard: handleDiscard,
  });
  actionsRef.current = { save: handleSavePolicy, discard: handleDiscard };

  useEffect(() => {
    onDirtyStateChange?.(dirty, {
      save: () => actionsRef.current.save(),
      discard: () => actionsRef.current.discard(),
    });
  }, [dirty, onDirtyStateChange]);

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
            {!coordinatedSave && !dirty && (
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

        <SettingsFeedbackBanner
          error={errorMsg}
          success={coordinatedSave ? null : successMsg}
          onDismissError={() => setErrorMsg(null)}
          onDismissSuccess={() => setSuccessMsg(null)}
        />

        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
          <div className="space-y-1">
            <label htmlFor="ai-policy-max-steps" className="text-[0.6875rem] font-semibold text-bright">Max Tool Steps</label>
            <Input
              id="ai-policy-max-steps"
              type="number"
              className="max-w-[140px] font-mono text-xs"
              min={1}
              max={500}
              value={draft.max_tool_steps}
              onChange={(e) => {
                const raw = e.target.value;
                if (raw === "") return;
                const parsed = Number.parseInt(raw, 10);
                if (!Number.isFinite(parsed)) return;
                const v = Math.max(1, Math.min(500, parsed));
                setDraft((p) => ({ ...p, max_tool_steps: v }));
                setDirty(true);
              }}
            />
          </div>

          <div className="space-y-1">
            <label htmlFor="ai-policy-max-identical" className="text-[0.6875rem] font-semibold text-bright">Max Identical Calls</label>
            <Input
              id="ai-policy-max-identical"
              type="number"
              className="max-w-[140px] font-mono text-xs"
              min={1}
              max={50}
              value={draft.max_identical_tool_calls ?? 2}
              onChange={(e) => {
                const raw = e.target.value;
                if (raw === "") return;
                const parsed = Number.parseInt(raw, 10);
                if (!Number.isFinite(parsed)) return;
                const v = Math.max(1, Math.min(50, parsed));
                setDraft((p) => ({ ...p, max_identical_tool_calls: v }));
                setDirty(true);
              }}
            />
          </div>

          <div className="space-y-1">
            <label htmlFor="ai-policy-max-failures" className="text-[0.6875rem] font-semibold text-bright">Max Same-Tool Failures</label>
            <Input
              id="ai-policy-max-failures"
              type="number"
              className="max-w-[140px] font-mono text-xs"
              min={1}
              max={100}
              value={draft.max_same_tool_failures ?? 10}
              onChange={(e) => {
                const raw = e.target.value;
                if (raw === "") return;
                const parsed = Number.parseInt(raw, 10);
                if (!Number.isFinite(parsed)) return;
                const v = Math.max(1, Math.min(100, parsed));
                setDraft((p) => ({ ...p, max_same_tool_failures: v }));
                setDirty(true);
              }}
            />
          </div>

          <div className="space-y-1">
            <label className="text-[0.6875rem] font-semibold text-bright">Learning Governance Mode</label>
            <div className="flex h-9 items-center rounded-md border border-ok/35 bg-ok-bg/40 px-3 text-xs font-medium text-bright">
              Manual-Only (Static Reference + Explicit /learn)
            </div>
          </div>
        </div>

        <div className="space-y-1">
          <label
            htmlFor="ai-policy-tenant-fields"
            className="text-[0.6875rem] font-semibold text-bright"
          >
            Tenant / Grouping Field Auto-Detection
          </label>
          <MultiSelectCombobox
            id="ai-policy-tenant-fields"
            ariaLabel="Tenant / Grouping Field Auto-Detection"
            values={tenantFields}
            options={SUGGESTED_TENANT_FIELDS}
            allowCustomTags
            placeholder="+ Add field name..."
            searchPlaceholder="Search or type custom field name..."
            onValuesChange={(vals) => {
              setTenantFields(vals);
              setDirty(true);
            }}
          />
        </div>

        <div className="flex flex-wrap items-center justify-between gap-2 border-t border-border/40 pt-3 text-xs text-muted-foreground">
          <span>
            Tools for disabled integrations are automatically removed and never exposed to the AI.
            Enable or disable integrations in Integrations Hub.
          </span>
          {onOpenIntegrationsHub && (
            <Button type="button" variant="outline" size="xs" onClick={onOpenIntegrationsHub}>
              Manage Integrations →
            </Button>
          )}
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
            <p className="text-[0.6875rem] text-muted-foreground">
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

      {!coordinatedSave && (
        <StickySaveBar
          dirtyCount={dirty ? 1 : 0}
          saving={saving}
          error={errorMsg}
          label="Push AI Policy to DB"
          onDismissError={() => setErrorMsg(null)}
          onDiscard={handleDiscard}
          onSave={() => void handleSavePolicy()}
        />
      )}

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
