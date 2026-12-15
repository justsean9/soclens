import { useMemo, useRef, useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Loader2,
  PlugZap,
  Plus,
  Server,
  Trash2,
} from "lucide-react";
import { soclensApi } from "../../ipc/client";
import {
  getInstanceEndpointSummary,
  getIntegrationFieldSpecs,
  isMultiInstanceIntegration,
  MAX_ADDITIONAL_INSTANCES,
  slugifyInstanceName,
  validateInstanceSlug,
  type EditableIntegrationInstance,
  type IntegrationFieldSpec,
} from "../../lib/integrationFields";
import { cn } from "../../lib/utils";
import type {
  OnboardingConnectionTestResult,
  OnboardingNetworkConfig,
} from "../../types";
import { Badge } from "../ui/badge";
import { Button } from "../ui/button";
import { Input } from "../ui/input";
import { Switch } from "../ui/switch";
import { InstanceFieldInputs } from "./InstanceFieldInputs";

export interface InstanceTestState {
  status: "untested" | "testing" | "ok" | "error";
  latencyMs?: number | null;
  detail?: string;
  error?: string | null;
}

export interface IntegrationInstancesEditorProps {
  integrationId: string;
  integrationLabel: string;
  fieldSpecs?: readonly IntegrationFieldSpec[];
  instances: EditableIntegrationInstance[];
  allowMultiple?: boolean;
  mode?: "onboarding" | "settings";
  testStates?: Record<string, InstanceTestState>;
  onTestStateChange?: (rowKey: string, state: InstanceTestState) => void;
  onChange: (next: EditableIntegrationInstance[]) => void;
  onSecretChange?: (instanceId: string, canonicalKey: string, value: string) => void;
  onInstanceRemoved?: (removed: EditableIntegrationInstance) => void;
  onTestInstance?: (
    instance: EditableIntegrationInstance,
  ) => Promise<OnboardingConnectionTestResult>;
  networkConfig?: OnboardingNetworkConfig | null;
  defaultExpandedRowKey?: string | null;
  disabled?: boolean;
}

let instanceRowSeq = 1;
function nextInstanceRowKey(integrationId: string): string {
  instanceRowSeq += 1;
  return `${integrationId}_inst_${instanceRowSeq}`;
}

export function IntegrationInstancesEditor({
  integrationId,
  integrationLabel,
  fieldSpecs: fieldSpecsProp,
  instances,
  allowMultiple: allowMultipleProp,
  mode = "onboarding",
  testStates: externalTestStates,
  onTestStateChange,
  onChange,
  onSecretChange,
  onInstanceRemoved,
  onTestInstance,
  networkConfig,
  defaultExpandedRowKey = null,
  disabled = false,
}: IntegrationInstancesEditorProps) {
  const fieldSpecs = useMemo(
    () =>
      fieldSpecsProp && fieldSpecsProp.length > 0
        ? fieldSpecsProp
        : getIntegrationFieldSpecs(integrationId),
    [fieldSpecsProp, integrationId],
  );
  const allowMultiple = allowMultipleProp ?? isMultiInstanceIntegration(integrationId);

  const [expandedRowKeys, setExpandedRowKeys] = useState<Record<string, boolean>>(() =>
    defaultExpandedRowKey ? { [defaultExpandedRowKey]: true } : {},
  );
  const [manualSlugEdited, setManualSlugEdited] = useState<Record<string, boolean>>({});
  const [slugErrors, setSlugErrors] = useState<Record<string, string | null>>({});
  const [localTestStates, setLocalTestStates] = useState<Record<string, InstanceTestState>>({});
  const [liveStatus, setLiveStatus] = useState("");
  const containerRef = useRef<HTMLDivElement | null>(null);

  const testStates = externalTestStates ?? localTestStates;
  const additionalCount = instances.filter((i) => !i.isPrimary).length;
  const allSlugs = useMemo(() => instances.map((i) => i.id), [instances]);

  function setInstanceTestState(rowKey: string, next: InstanceTestState) {
    if (onTestStateChange) {
      onTestStateChange(rowKey, next);
    } else {
      setLocalTestStates((prev) => ({ ...prev, [rowKey]: next }));
    }
  }

  function toggleExpand(rowKey: string) {
    setExpandedRowKeys((prev) => ({ ...prev, [rowKey]: !prev[rowKey] }));
  }

  function buildNextUniqueSlug(baseSlug: string): string {
    const existing = new Set(instances.map((i) => i.id.trim().toLowerCase()));
    if (baseSlug && !existing.has(baseSlug)) return baseSlug;
    let idx = Math.max(2, additionalCount + 1);
    while (existing.has(`${baseSlug || "instance"}-${idx}`)) {
      idx += 1;
    }
    return `${baseSlug || "instance"}-${idx}`.slice(0, 32);
  }

  function handleAddInstance() {
    if (!allowMultiple || additionalCount >= MAX_ADDITIONAL_INSTANCES) return;
    const nextIdx = additionalCount + 1;
    const defaultName = `${integrationLabel.split(" ")[0]} Instance ${nextIdx + 1}`;
    const defaultSlug = buildNextUniqueSlug(`inst-${nextIdx + 1}`);
    const rowKey = nextInstanceRowKey(integrationId);
    const defaultSettings: Record<string, string> = {};
    for (const spec of fieldSpecs) {
      if (!spec.secret && spec.kind !== "secret" && spec.kind !== "verify_ssl" && spec.defaultValue) {
        defaultSettings[spec.key] = spec.defaultValue;
      }
    }
    const nextInst: EditableIntegrationInstance = {
      rowKey,
      id: defaultSlug,
      name: defaultName,
      enabled: true,
      isPrimary: false,
      settings: defaultSettings,
      secrets: {},
    };
    onChange([...instances, nextInst]);
    setExpandedRowKeys((prev) => ({ ...prev, [rowKey]: true }));
    setLiveStatus(`Added ${defaultName}.`);
  }

  function handleRemoveInstance(target: EditableIntegrationInstance) {
    if (target.isPrimary) return;
    const next = instances.filter((i) => i.rowKey !== target.rowKey);
    onChange(next);
    onInstanceRemoved?.(target);
    setSlugErrors((prev) => {
      const copy = { ...prev };
      delete copy[target.rowKey];
      return copy;
    });
    setLiveStatus(`Removed instance ${target.name || target.id}.`);
  }

  function updateInstance(
    rowKey: string,
    updater: (inst: EditableIntegrationInstance) => EditableIntegrationInstance,
  ) {
    onChange(instances.map((inst) => (inst.rowKey === rowKey ? updater(inst) : inst)));
  }

  function handleNameChange(inst: EditableIntegrationInstance, nextName: string) {
    const isCustomSlug = Boolean(manualSlugEdited[inst.rowKey]);
    let derivedSlug = inst.id;
    if (!inst.isPrimary && !isCustomSlug) {
      const candidate = slugifyInstanceName(nextName);
      if (candidate) {
        derivedSlug = candidate;
      }
    }
    updateInstance(inst.rowKey, (cur) => ({
      ...cur,
      name: nextName,
      id: derivedSlug,
    }));
    if (slugErrors[inst.rowKey]) {
      setSlugErrors((prev) => ({ ...prev, [inst.rowKey]: null }));
    }
  }

  function handleSlugChange(inst: EditableIntegrationInstance, nextSlug: string) {
    setManualSlugEdited((prev) => ({ ...prev, [inst.rowKey]: true }));
    updateInstance(inst.rowKey, (cur) => ({ ...cur, id: nextSlug }));
    if (slugErrors[inst.rowKey]) {
      setSlugErrors((prev) => ({ ...prev, [inst.rowKey]: null }));
    }
  }

  function handleSlugBlur(inst: EditableIntegrationInstance, idx: number) {
    if (inst.isPrimary) return;
    const err = validateInstanceSlug(inst.id, allSlugs, idx);
    setSlugErrors((prev) => ({ ...prev, [inst.rowKey]: err }));
  }

  async function handleTestConnection(inst: EditableIntegrationInstance, idx: number) {
    if (!inst.isPrimary) {
      const slugErr = validateInstanceSlug(inst.id, allSlugs, idx);
      if (slugErr) {
        setSlugErrors((prev) => ({ ...prev, [inst.rowKey]: slugErr }));
        setLiveStatus(slugErr);
        return;
      }
    }
    setInstanceTestState(inst.rowKey, { status: "testing" });
    setLiveStatus(`Testing connection to ${inst.name || inst.id}...`);
    try {
      const res = onTestInstance
        ? await onTestInstance(inst)
        : await soclensApi.testOnboardingIntegrationConnection({
            integrationId,
            instanceId: inst.isPrimary ? "default" : inst.id.trim(),
            instanceName: inst.name.trim() || (inst.isPrimary ? "Primary" : inst.id.trim()),
            settings: inst.settings,
            secrets: inst.secrets,
            network: networkConfig ?? undefined,
          });
      if (res.ok) {
        setInstanceTestState(inst.rowKey, {
          status: "ok",
          latencyMs: res.latency_ms,
          detail: res.detail,
          error: null,
        });
        const ms = typeof res.latency_ms === "number" ? ` (${res.latency_ms}ms)` : "";
        setLiveStatus(`${inst.name || inst.id} connected${ms}.`);
      } else {
        const errMsg = res.error || res.detail || "Connection check failed.";
        setInstanceTestState(inst.rowKey, {
          status: "error",
          latencyMs: res.latency_ms,
          detail: res.detail,
          error: errMsg,
        });
        setLiveStatus(`${inst.name || inst.id} test failed: ${errMsg}`);
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setInstanceTestState(inst.rowKey, {
        status: "error",
        error: msg,
        detail: msg,
      });
      setLiveStatus(`${inst.name || inst.id} test failed: ${msg}`);
    }
  }

  function renderStatusBadge(rowKey: string) {
    const st = testStates[rowKey];
    if (!st || st.status === "untested") {
      return (
        <Badge variant="secondary" className="text-[0.625rem]">
          Untested
        </Badge>
      );
    }
    if (st.status === "testing") {
      return (
        <Badge variant="cyan" className="gap-1 text-[0.625rem]">
          <Loader2 className="h-2.5 w-2.5 animate-spin" aria-hidden="true" />
          Testing
        </Badge>
      );
    }
    if (st.status === "ok") {
      const label =
        typeof st.latencyMs === "number" ? `Connected · ${st.latencyMs}ms` : "Connected";
      return (
        <Badge variant="ok" className="text-[0.625rem]">
          {label}
        </Badge>
      );
    }
    return (
      <Badge variant="destructive" className="text-[0.625rem]">
        Failed
      </Badge>
    );
  }

  return (
    <div
      ref={containerRef}
      data-testid={`instances-editor-${integrationId}`}
      className="space-y-2.5"
    >
      <div aria-live="polite" className="sr-only">
        {liveStatus}
      </div>

      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <Server className="h-3.5 w-3.5 text-accent" aria-hidden="true" />
          <span className="text-xs font-semibold text-bright">
            {mode === "settings" ? "Configured Instances" : `${integrationLabel} Instances`}
          </span>
          <Badge variant="meta" className="font-mono text-[0.625rem]">
            {instances.length}
          </Badge>
        </div>

        {allowMultiple && (
          <Button
            type="button"
            variant="outline"
            size="xs"
            disabled={disabled || additionalCount >= MAX_ADDITIONAL_INSTANCES}
            onClick={handleAddInstance}
            data-testid={`add-instance-${integrationId}`}
          >
            <Plus className="h-3 w-3" aria-hidden="true" />
            Add Instance
          </Button>
        )}
      </div>

      <div className="space-y-2">
        {instances.map((inst, idx) => {
          const isPrimary = inst.isPrimary;
          const isEditableInline = mode === "onboarding" || !isPrimary;
          const isExpanded = Boolean(expandedRowKeys[inst.rowKey]) && isEditableInline;
          const slugErr = slugErrors[inst.rowKey] ?? null;
          const testState = testStates[inst.rowKey];
          const endpointSummary = getInstanceEndpointSummary(inst, fieldSpecs);
          const slugInputId = `inst-slug-${integrationId}-${inst.rowKey}`;
          const slugErrId = `${slugInputId}-err`;
          const nameInputId = `inst-name-${integrationId}-${inst.rowKey}`;

          return (
            <div
              key={inst.rowKey}
              data-testid={`instance-row-${integrationId}-${inst.id || idx}`}
              className={cn(
                "rounded-lg border transition-colors",
                isExpanded
                  ? "border-primary-border/70 bg-surface"
                  : "border-border/70 bg-card/80 hover:border-border",
              )}
            >
              {/* Summary Header Row */}
              <div className="flex flex-wrap items-center justify-between gap-2 px-3 py-2">
                <div className="flex min-w-0 flex-1 items-center gap-2">
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="truncate text-xs font-semibold text-bright">
                        {isPrimary ? "Primary" : inst.name.trim() || "Unnamed Instance"}
                      </span>
                      <Badge variant="meta" className="font-mono text-[0.59375rem]">
                        {isPrimary ? "default" : inst.id || "unset-id"}
                      </Badge>
                      {!inst.enabled && (
                        <Badge variant="secondary" className="text-[0.59375rem]">
                          Paused
                        </Badge>
                      )}
                      {renderStatusBadge(inst.rowKey)}
                    </div>
                    <p className="truncate font-mono text-[0.65625rem] text-muted-foreground">
                      {endpointSummary}
                    </p>
                  </div>
                </div>

                <div className="flex shrink-0 flex-wrap items-center gap-1.5">
                  {!isPrimary && (
                    <label className="flex cursor-pointer items-center gap-1.5 pr-1 text-[0.6875rem] text-muted-foreground">
                      <Switch
                        checked={inst.enabled}
                        disabled={disabled}
                        aria-label={`Enable instance ${inst.name || inst.id}`}
                        onCheckedChange={(checked) =>
                          updateInstance(inst.rowKey, (cur) => ({ ...cur, enabled: checked }))
                        }
                      />
                      <span className="sr-only">Enabled</span>
                    </label>
                  )}

                  <Button
                    type="button"
                    variant="outline"
                    size="xs"
                    disabled={disabled || testState?.status === "testing"}
                    onClick={() => void handleTestConnection(inst, idx)}
                    data-testid={`test-instance-${integrationId}-${inst.id || idx}`}
                  >
                    {testState?.status === "testing" ? (
                      <Loader2 className="h-3 w-3 animate-spin" aria-hidden="true" />
                    ) : (
                      <PlugZap className="h-3 w-3 text-cyan-bright" aria-hidden="true" />
                    )}
                    <span>{mode === "settings" ? "Test Instance" : "Test Connection"}</span>
                  </Button>

                  {isEditableInline && (
                    <Button
                      type="button"
                      variant="ghost"
                      size="xs"
                      aria-expanded={isExpanded}
                      onClick={() => toggleExpand(inst.rowKey)}
                      data-testid={`toggle-instance-${integrationId}-${inst.id || idx}`}
                    >
                      {isExpanded ? (
                        <>
                          <ChevronUp className="h-3 w-3" aria-hidden="true" />
                          <span>Collapse</span>
                        </>
                      ) : (
                        <>
                          <ChevronDown className="h-3 w-3" aria-hidden="true" />
                          <span>Configure</span>
                        </>
                      )}
                    </Button>
                  )}

                  {!isPrimary && (
                    <Button
                      type="button"
                      variant="ghost"
                      size="icon"
                      disabled={disabled}
                      aria-label={`Remove ${inst.name || inst.id}`}
                      onClick={() => handleRemoveInstance(inst)}
                      className="h-7 w-7 text-muted-foreground hover:text-destructive-bright"
                    >
                      <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                    </Button>
                  )}
                </div>
              </div>

              {/* Test Result Feedback Banner */}
              {testState && (testState.status === "ok" || testState.status === "error") && (
                <div
                  role={testState.status === "error" ? "alert" : "status"}
                  className={cn(
                    "mx-3 mb-2 flex items-start gap-1.5 rounded-md border px-2.5 py-1.5 text-[0.6875rem]",
                    testState.status === "ok"
                      ? "border-ok/40 bg-ok-bg/40 text-ok-bright"
                      : "border-destructive/50 bg-destructive-bg/40 text-destructive-bright",
                  )}
                >
                  {testState.status === "ok" ? (
                    <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                  ) : (
                    <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                  )}
                  <span className="min-w-0 break-words">
                    {testState.status === "ok"
                      ? testState.detail || "Connection verified."
                      : testState.error || testState.detail || "Connection test failed."}
                  </span>
                </div>
              )}

              {/* Expanded Instance Editor Form */}
              {isExpanded && (
                <fieldset className="space-y-3 border-t border-border/50 px-3 py-3">
                  <legend className="sr-only">
                    {integrationLabel} — {isPrimary ? "Primary" : inst.name || inst.id} settings
                  </legend>

                  {!isPrimary && (
                    <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                      <div className="space-y-1">
                        <label
                          htmlFor={nameInputId}
                          className="block text-[0.71875rem] font-medium text-bright"
                        >
                          Instance Name
                        </label>
                        <Input
                          id={nameInputId}
                          name={`${integrationId}_instance_name_${idx}`}
                          type="text"
                          disabled={disabled}
                          value={inst.name}
                          onChange={(e) => handleNameChange(inst, e.target.value)}
                          placeholder="e.g. SentinelOne MSSP EU"
                          className="text-xs"
                        />
                      </div>

                      <div className="space-y-1">
                        <label
                          htmlFor={slugInputId}
                          className="block text-[0.71875rem] font-medium text-bright"
                        >
                          Instance ID (slug)
                        </label>
                        <Input
                          id={slugInputId}
                          name={`${integrationId}_instance_id_${idx}`}
                          type="text"
                          autoCorrect="off"
                          autoCapitalize="none"
                          spellCheck={false}
                          disabled={disabled}
                          value={inst.id}
                          onChange={(e) => handleSlugChange(inst, e.target.value)}
                          onBlur={() => handleSlugBlur(inst, idx)}
                          aria-invalid={slugErr ? "true" : "false"}
                          aria-describedby={slugErr ? slugErrId : undefined}
                          placeholder="mssp-eu"
                          className={cn("font-mono text-xs", slugErr && "border-destructive")}
                        />
                        {slugErr && (
                          <p
                            id={slugErrId}
                            className="flex items-center gap-1 text-[0.6875rem] text-destructive-bright"
                          >
                            <AlertTriangle className="h-3 w-3 shrink-0" aria-hidden="true" />
                            <span>{slugErr}</span>
                          </p>
                        )}
                      </div>
                    </div>
                  )}

                  <InstanceFieldInputs
                    integrationId={integrationId}
                    instance={inst}
                    fieldSpecs={fieldSpecs}
                    mode={mode}
                    disabled={disabled}
                    onChangeSetting={(key, value) =>
                      updateInstance(inst.rowKey, (cur) => ({
                        ...cur,
                        settings: { ...cur.settings, [key]: value },
                      }))
                    }
                    onChangeSecret={(key, value) => {
                      updateInstance(inst.rowKey, (cur) => ({
                        ...cur,
                        secrets: { ...cur.secrets, [key]: value },
                      }));
                      onSecretChange?.(inst.isPrimary ? "default" : inst.id.trim(), key, value);
                    }}
                  />
                </fieldset>
              )}
            </div>
          );
        })}
      </div>
    </div>
  );
}
