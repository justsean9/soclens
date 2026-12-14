import { AlertTriangle, AtSign, Building2, Clock, X } from "lucide-react";
import { SAVED_COMMAND_LOOKBACKS } from "../../lib/savedCommandVars";
import { cn } from "../../lib/utils";
import type { DiscoveredTenant, Persona } from "../../types";

export interface ComposerAlertScope {
  externalId: string;
  title?: string;
  tenantId?: string;
}

export interface ChatComposerScopeBarProps {
  mode?: "hunt" | "queue";
  tenantId?: string;
  tenants?: ReadonlyArray<Pick<DiscoveredTenant, "tenant_id">>;
  onChangeTenant?: (tenantId: string) => void;
  alertContext?: ComposerAlertScope | null;
  lookback?: string;
  onChangeLookback?: (lookback: string) => void;
  activePersona?: Persona | null;
  onSelectPersona?: (persona: Persona | null) => void;
  disabled?: boolean;
  compact?: boolean;
}

export function ChatComposerScopeBar({
  mode = "hunt",
  tenantId = "",
  tenants = [],
  onChangeTenant,
  alertContext = null,
  lookback,
  onChangeLookback,
  activePersona = null,
  onSelectPersona,
  disabled = false,
  compact = false,
}: ChatComposerScopeBarProps) {
  const showTenantChip = mode === "hunt" && Boolean(onChangeTenant || tenantId);
  const showAlertChip = mode === "queue" && Boolean(alertContext);
  const showLookbackChip = Boolean(lookback);
  const showPersonaChip = Boolean(activePersona);

  if (!showTenantChip && !showAlertChip && !showLookbackChip && !showPersonaChip) {
    return null;
  }

  const lookbackOptions = SAVED_COMMAND_LOOKBACKS.some((o) => o.value === lookback)
    ? SAVED_COMMAND_LOOKBACKS
    : lookback
      ? [{ value: lookback, label: lookback }, ...SAVED_COMMAND_LOOKBACKS]
      : SAVED_COMMAND_LOOKBACKS;

  const tenantOptions =
    tenantId && !tenants.some((t) => t.tenant_id === tenantId)
      ? [{ tenant_id: tenantId }, ...tenants]
      : tenants;

  return (
    <div
      data-testid="composer-scope-bar"
      className={cn(
        "flex flex-wrap items-center gap-1.5 border-b border-border/60 text-[0.6875rem]",
        compact ? "px-2.5 py-1.5" : "px-3 py-1.5",
      )}
    >
      {showAlertChip && alertContext && (
        <span
          data-testid="composer-alert-scope-chip"
          title={alertContext.title || alertContext.externalId}
          className="inline-flex max-w-[260px] items-center gap-1 rounded-full border border-warn/40 bg-warn-bg/50 px-2 py-0.5 text-[0.65625rem] font-medium text-warn-bright"
        >
          <AlertTriangle className="h-3 w-3 shrink-0" aria-hidden="true" />
          <span className="truncate font-mono">{alertContext.externalId}</span>
          {alertContext.tenantId && (
            <span className="truncate border-l border-warn/40 pl-1 text-[0.625rem] opacity-85">
              {alertContext.tenantId}
            </span>
          )}
        </span>
      )}

      {showTenantChip && (
        <div
          data-testid="composer-tenant-chip"
          className={cn(
            "inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-[0.65625rem] transition-colors",
            tenantId
              ? "border-cyan/45 bg-cyan-bg/45 text-cyan-bright"
              : "border-border/80 bg-deep/70 text-muted-foreground",
          )}
        >
          <Building2 className="h-3 w-3 shrink-0" aria-hidden="true" />
          {onChangeTenant ? (
            <select
              aria-label="Composer Target Tenant"
              disabled={disabled}
              value={tenantId}
              onChange={(e) => onChangeTenant(e.target.value)}
              className="max-w-[150px] cursor-pointer bg-transparent font-medium text-inherit focus:outline-none disabled:cursor-not-allowed"
            >
              <option value="" className="bg-popover text-popover-foreground">
                All Tenants
              </option>
              {tenantOptions.map((t) => (
                <option
                  key={t.tenant_id}
                  value={t.tenant_id}
                  className="bg-popover text-popover-foreground"
                >
                  {t.tenant_id}
                </option>
              ))}
            </select>
          ) : (
            <span className="font-mono">{tenantId || "All Tenants"}</span>
          )}
          {tenantId && onChangeTenant && (
            <button
              type="button"
              disabled={disabled}
              aria-label="Clear tenant scope"
              onClick={() => onChangeTenant("")}
              className="inline-flex h-4 w-4 items-center justify-center rounded-full hover:bg-accent hover:text-bright"
            >
              <X className="h-2.5 w-2.5" aria-hidden="true" />
            </button>
          )}
        </div>
      )}

      {showLookbackChip && lookback && (
        <div
          data-testid="composer-lookback-chip"
          className="inline-flex items-center gap-1 rounded-full border border-border/80 bg-deep/70 px-2 py-0.5 text-[0.65625rem] text-muted-foreground"
        >
          <Clock className="h-3 w-3 shrink-0 text-dim" aria-hidden="true" />
          {onChangeLookback ? (
            <select
              aria-label="Composer Lookback"
              disabled={disabled}
              value={lookback}
              onChange={(e) => onChangeLookback(e.target.value)}
              className="cursor-pointer bg-transparent font-mono font-medium text-foreground focus:outline-none disabled:cursor-not-allowed"
            >
              {lookbackOptions.map((opt) => (
                <option
                  key={opt.value}
                  value={opt.value}
                  className="bg-popover text-popover-foreground"
                >
                  {opt.value}
                </option>
              ))}
            </select>
          ) : (
            <span className="font-mono text-foreground">{lookback}</span>
          )}
        </div>
      )}

      {showPersonaChip && activePersona && (
        <span
          data-testid="composer-persona-chip"
          className="inline-flex items-center gap-1 rounded-full border border-accent-brand/45 bg-accent-active/55 px-2 py-0.5 font-mono text-[0.65625rem] text-accent-bright"
        >
          <AtSign className="h-2.5 w-2.5 shrink-0" aria-hidden="true" />
          <span>{activePersona.handle}</span>
          {onSelectPersona && (
            <button
              type="button"
              disabled={disabled}
              aria-label="Clear active persona"
              onClick={() => onSelectPersona(null)}
              className="ml-0.5 inline-flex h-4 w-4 items-center justify-center rounded-full hover:bg-accent hover:text-bright"
            >
              <X className="h-2.5 w-2.5" aria-hidden="true" />
            </button>
          )}
        </span>
      )}
    </div>
  );
}
