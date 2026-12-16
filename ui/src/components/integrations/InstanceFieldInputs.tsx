import { useState } from "react";
import { ChevronDown, ChevronRight, Eye, EyeOff, ShieldCheck } from "lucide-react";
import { Badge } from "../ui/badge";
import { Button } from "../ui/button";
import { Input } from "../ui/input";
import type {
  EditableIntegrationInstance,
  IntegrationFieldSpec,
} from "../../lib/integrationFields";
import { cn } from "../../lib/utils";

export interface InstanceFieldInputsProps {
  integrationId: string;
  instance: EditableIntegrationInstance;
  fieldSpecs: readonly IntegrationFieldSpec[];
  mode: "onboarding" | "settings";
  disabled?: boolean;
  onChangeSetting: (key: string, value: string) => void;
  onChangeSecret: (key: string, value: string) => void;
}

export function InstanceFieldInputs({
  integrationId,
  instance,
  fieldSpecs,
  mode,
  disabled = false,
  onChangeSetting,
  onChangeSecret,
}: InstanceFieldInputsProps) {
  const [revealedKeys, setRevealedKeys] = useState<Record<string, boolean>>({});
  const [showAdvanced, setShowAdvanced] = useState(false);

  const editableSpecs = fieldSpecs.filter((f) => f.kind !== "verify_ssl");
  const hasVerifySsl = fieldSpecs.some((f) => f.kind === "verify_ssl");

  const primarySpecs =
    mode === "onboarding"
      ? editableSpecs.filter((f) => f.primary)
      : editableSpecs;
  const advancedSpecs =
    mode === "onboarding"
      ? editableSpecs.filter((f) => !f.primary)
      : [];

  const displayPrimary = primarySpecs.length > 0 ? primarySpecs : editableSpecs;
  const displayAdvanced = primarySpecs.length > 0 ? advancedSpecs : [];

  function toggleReveal(key: string) {
    setRevealedKeys((prev) => ({ ...prev, [key]: !prev[key] }));
  }

  function renderField(spec: IntegrationFieldSpec) {
    const inputId = `inst-${integrationId}-${instance.rowKey}-${spec.key}`;
    const isSecret = Boolean(spec.secret || spec.kind === "secret");
    const isUrlOrCode = spec.kind === "url" || spec.kind === "text" || isSecret;

    if (spec.kind === "choice" && spec.choices && spec.choices.length > 0) {
      const value = instance.settings[spec.key] ?? spec.defaultValue ?? spec.choices[0] ?? "";
      return (
        <div key={spec.key} className="space-y-1">
          <label htmlFor={inputId} className="block text-[0.71875rem] font-medium text-bright">
            {spec.label}
          </label>
          <select
            id={inputId}
            name={`${instance.id}_${spec.key}`}
            value={value}
            disabled={disabled}
            onChange={(e) => onChangeSetting(spec.key, e.target.value)}
            className="flex h-8 w-full rounded-md border border-input bg-deep px-2.5 py-1 text-xs text-foreground shadow-sm focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-1 focus-visible:ring-offset-background"
          >
            {spec.choices.map((ch) => (
              <option key={ch} value={ch}>
                {ch}
              </option>
            ))}
          </select>
        </div>
      );
    }

    if (isSecret) {
      const revealed = Boolean(revealedKeys[spec.key]);
      const val = instance.secrets[spec.key] ?? "";
      const isSavedInVault = Boolean(instance.configuredSecrets?.[spec.key]);
      return (
        <div key={spec.key} className="space-y-1">
          <div className="flex items-center justify-between gap-1.5">
            <label htmlFor={inputId} className="block text-[0.71875rem] font-medium text-bright">
              {spec.label}
            </label>
            {isSavedInVault && !val && (
              <Badge variant="ok" className="h-4 px-1.5 text-[0.5625rem]">
                Saved in Vault
              </Badge>
            )}
          </div>
          <div className="flex items-center gap-1">
            <Input
              id={inputId}
              name={`${instance.id}_${spec.key}`}
              type={revealed ? "text" : "password"}
              autoComplete="new-password"
              autoCorrect="off"
              autoCapitalize="none"
              spellCheck={false}
              disabled={disabled}
              value={val}
              onChange={(e) => onChangeSecret(spec.key, e.target.value)}
              placeholder={
                isSavedInVault
                  ? "Configured — leave blank to keep existing key"
                  : spec.placeholder || `Enter ${spec.label}`
              }
              className="font-mono text-xs"
            />
            <Button
              type="button"
              variant="ghost"
              size="icon"
              disabled={disabled}
              aria-pressed={revealed}
              aria-label={`${revealed ? "Hide" : "Show"} ${spec.label} for ${instance.name || instance.id}`}
              onClick={() => toggleReveal(spec.key)}
              className="h-8 w-8 shrink-0"
            >
              {revealed ? (
                <EyeOff className="h-3.5 w-3.5" aria-hidden="true" />
              ) : (
                <Eye className="h-3.5 w-3.5" aria-hidden="true" />
              )}
            </Button>
          </div>
        </div>
      );
    }

    const val = instance.settings[spec.key] ?? "";
    return (
      <div key={spec.key} className="space-y-1">
        <label htmlFor={inputId} className="block text-[0.71875rem] font-medium text-bright">
          {spec.label}
        </label>
        <Input
          id={inputId}
          name={`${instance.id}_${spec.key}`}
          type={spec.kind === "url" ? "url" : "text"}
          autoCorrect={isUrlOrCode ? "off" : undefined}
          autoCapitalize={isUrlOrCode ? "none" : undefined}
          spellCheck={isUrlOrCode ? false : undefined}
          disabled={disabled}
          value={val}
          onChange={(e) => onChangeSetting(spec.key, e.target.value)}
          placeholder={spec.placeholder || spec.defaultValue || spec.description || ""}
          className={cn("text-xs", spec.kind === "url" && "font-mono")}
        />
      </div>
    );
  }

  return (
    <div className="space-y-3">
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
        {displayPrimary.map(renderField)}
      </div>

      {displayAdvanced.length > 0 && (
        <div className="space-y-2 border-t border-border/40 pt-2">
          <button
            type="button"
            aria-expanded={showAdvanced}
            onClick={() => setShowAdvanced((v) => !v)}
            className="inline-flex items-center gap-1 text-[0.6875rem] font-medium text-muted-foreground hover:text-bright"
          >
            {showAdvanced ? (
              <ChevronDown className="h-3 w-3" aria-hidden="true" />
            ) : (
              <ChevronRight className="h-3 w-3" aria-hidden="true" />
            )}
            <span>
              {showAdvanced ? "Hide" : "Show"} advanced options ({displayAdvanced.length})
            </span>
          </button>
          {showAdvanced && (
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              {displayAdvanced.map(renderField)}
            </div>
          )}
        </div>
      )}

      {hasVerifySsl && (
        <div className="flex items-center gap-1.5 text-[0.6875rem] text-muted-foreground">
          <ShieldCheck className="h-3.5 w-3.5 shrink-0 text-ok-bright" aria-hidden="true" />
          <span>TLS certificate verification is always enforced (use Network CA Bundle for internal PKI).</span>
        </div>
      )}
    </div>
  );
}
