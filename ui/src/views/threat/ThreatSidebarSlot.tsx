import { Clock, CheckCircle2, KeyRound, Lock, RefreshCw, ShieldAlert } from "lucide-react";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { cn } from "../../lib/utils";
import {
  isRfCtiModule,
  RF_CTI_MODULES,
  RF_STATUS_META,
  type RfCapabilitiesReport,
  type RfCapabilityEntry,
  type RfCapabilityStatus,
  type RfCtiModule,
} from "./threatTypes";

export interface ThreatSidebarSlotProps {
  report: RfCapabilitiesReport | null;
  selectedModule: RfCtiModule | string;
  probing: boolean;
  onSelectModule: (moduleId: string) => void;
  onReprobe: () => void;
  className?: string;
}

function StatusIcon({ status }: { status: RfCapabilityStatus }) {
  if (status === "active") {
    return <CheckCircle2 className="h-3.5 w-3.5 shrink-0 text-ok-bright" aria-hidden="true" />;
  }
  if (status === "rate_limited") {
    return <Clock className="h-3.5 w-3.5 shrink-0 text-warn-bright" aria-hidden="true" />;
  }
  if (status === "separate_auth_required") {
    return <KeyRound className="h-3.5 w-3.5 shrink-0 text-cyan-bright" aria-hidden="true" />;
  }
  if (status === "missing_data_permissions" || status === "unauthorized" || status === "blocked") {
    return <ShieldAlert className="h-3.5 w-3.5 shrink-0 text-destructive-bright" aria-hidden="true" />;
  }
  return <Lock className="h-3.5 w-3.5 shrink-0 text-warn-bright" aria-hidden="true" />;
}

function statusBadgeVariant(status: RfCapabilityStatus) {
  const tone = RF_STATUS_META[status].tone;
  if (tone === "ok") return "ok";
  if (tone === "warn") return "warn";
  if (tone === "destructive") return "destructive";
  if (tone === "cyan") return "cyan";
  return "secondary";
}

function ModuleRow({
  entry,
  selected,
  onSelect,
}: {
  entry: RfCapabilityEntry;
  selected: boolean;
  onSelect: () => void;
}) {
  return (
    <button
      type="button"
      data-testid={`rf-module-nav-${entry.id}`}
      aria-current={selected ? "page" : undefined}
      onClick={onSelect}
      className={cn(
        "flex w-full flex-col gap-1 rounded-md border px-2.5 py-2 text-left transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring",
        selected
          ? "border-border-strong bg-accent-active text-bright"
          : "border-transparent text-foreground hover:border-border-hairline hover:bg-hover",
      )}
    >
      <div className="flex items-center justify-between gap-2">
        <span className="flex min-w-0 items-center gap-1.5 text-xs font-medium">
          <StatusIcon status={entry.status} />
          <span className="truncate">{entry.name}</span>
        </span>
        {entry.active ? (
          <span className="shrink-0 text-[10px] text-dim">{entry.latency_ms}ms</span>
        ) : null}
      </div>
      <div className="flex items-center justify-between gap-1.5">
        <Badge variant={statusBadgeVariant(entry.status)} className="max-w-full truncate text-[10px]">
          {entry.status_label || RF_STATUS_META[entry.status].label}
        </Badge>
      </div>
    </button>
  );
}

/**
 * Contextual navigation tree for the Threat (Recorded Future) workbench.
 * Designed to mount inside `#sidebar-view-slot` in `AppSidebar` or render inline standalone.
 */
export function ThreatSidebarSlot({
  report,
  selectedModule,
  probing,
  onSelectModule,
  onReprobe,
  className,
}: ThreatSidebarSlotProps) {
  const capabilities = report?.capabilities ?? [];
  const separateAuth = report?.separate_auth_modules ?? [];

  const ctiEntries = RF_CTI_MODULES.map((id) => capabilities.find((c) => c.id === id)).filter(
    (entry): entry is RfCapabilityEntry => Boolean(entry),
  );
  const additionalProbes = capabilities.filter((c) => !isRfCtiModule(c.id));

  return (
    <nav
      data-testid="threat-sidebar-slot"
      aria-label="Recorded Future modules"
      className={cn("flex h-full min-h-0 flex-col gap-3 overflow-y-auto p-2.5", className)}
    >
      <div className="flex items-center justify-between gap-2 border-b border-border-hairline pb-2">
        <div className="min-w-0">
          <div className="truncate text-xs font-semibold text-bright">Threat Intel</div>
          <div className="text-[11px] text-muted-foreground">
            {report ? `${report.active_count} / ${report.total_probed} active` : "Not probed"}
          </div>
        </div>
        <Button
          variant="outline"
          size="xs"
          data-testid="rf-reprobe-btn"
          disabled={probing}
          onClick={onReprobe}
        >
          <RefreshCw className={cn("h-3 w-3", probing && "animate-spin")} aria-hidden="true" />
          {probing ? "Probing" : "Re-probe"}
        </Button>
      </div>

      <section className="space-y-1">
        <div className="px-1 text-[10px] font-semibold uppercase tracking-wider text-dim">
          CTI Modules
        </div>
        {ctiEntries.length === 0 ? (
          <div className="px-2 py-1 text-[11px] text-muted-foreground">
            {probing ? "Probing API entitlements..." : "No modules probed yet."}
          </div>
        ) : (
          <div className="space-y-1">
            {ctiEntries.map((entry) => (
              <ModuleRow
                key={entry.id}
                entry={entry}
                selected={selectedModule === entry.id}
                onSelect={() => onSelectModule(entry.id)}
              />
            ))}
          </div>
        )}
      </section>

      {additionalProbes.length > 0 ? (
        <section className="space-y-1 border-t border-border-hairline pt-2">
          <div className="px-1 text-[10px] font-semibold uppercase tracking-wider text-dim">
            Core API Probes
          </div>
          <div className="space-y-1">
            {additionalProbes.map((entry) => (
              <ModuleRow
                key={entry.id}
                entry={entry}
                selected={selectedModule === entry.id}
                onSelect={() => onSelectModule(entry.id)}
              />
            ))}
          </div>
        </section>
      ) : null}

      {separateAuth.length > 0 ? (
        <section className="space-y-1 border-t border-border-hairline pt-2">
          <div className="px-1 text-[10px] font-semibold uppercase tracking-wider text-dim">
            Separate Auth
          </div>
          <div className="space-y-1">
            {separateAuth.map((entry) => (
              <ModuleRow
                key={entry.id}
                entry={entry}
                selected={selectedModule === entry.id}
                onSelect={() => onSelectModule(entry.id)}
              />
            ))}
          </div>
        </section>
      ) : null}
    </nav>
  );
}
