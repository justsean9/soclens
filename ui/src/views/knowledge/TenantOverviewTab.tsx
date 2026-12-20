import { Building2, Network, Plus, ShieldCheck } from "lucide-react";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Card } from "../../components/ui/card";
import type {
  DiscoveredTenant,
  EntityMappingSuggestion,
  SocEntity,
  SocLearningEntry,
  StaticContextEntry,
} from "../../types";
import { computePerTenantPrefixChars, formatCategoryLabel } from "./knowledgeUtils";

interface TenantOverviewTabProps {
  entries: SocLearningEntry[];
  entities: SocEntity[];
  staticEntries?: StaticContextEntry[];
  suggestions?: EntityMappingSuggestion[];
  discoveredTenants: DiscoveredTenant[];
  onViewTenantRules: (tenantId: string) => void;
  onViewTenantEntities: (tenantId: string) => void;
  onViewTenantTelemetry?: (tenantId: string) => void;
  onTeachTenantRule: (tenantId: string) => void;
}

export function TenantOverviewTab({
  entries,
  entities,
  staticEntries = [],
  suggestions = [],
  discoveredTenants,
  onViewTenantRules,
  onViewTenantEntities,
  onViewTenantTelemetry,
  onTeachTenantRule,
}: TenantOverviewTabProps) {
  const tenantIds = Array.from(
    new Set([
      ...entries.map((e) => e.tenant_id),
      ...entities.map((e) => e.tenant_id),
      ...discoveredTenants.map((t) => t.tenant_id),
    ]),
  )
    .filter((tid) => Boolean(tid) && tid.toLowerCase() !== "global")
    .sort((a, b) => a.localeCompare(b));

  if (tenantIds.length === 0) {
    return (
      <Card className="p-8 text-center text-xs text-muted-foreground" data-testid="tenant-overview-tab">
        No tenant knowledge or entities discovered yet.
      </Card>
    );
  }

  return (
    <div
      className="grid flex-1 grid-cols-1 items-start content-start gap-3 overflow-y-auto md:grid-cols-2 xl:grid-cols-3"
      data-testid="tenant-overview-tab"
    >
      {tenantIds.map((tid) => {
        const tenantEntries = entries.filter((e) => e.tenant_id === tid);
        const approved = tenantEntries.filter((e) => e.status === "approved");
        const pending = tenantEntries.filter((e) => e.status === "pending");
        const tenantEntities = entities.filter((e) => e.tenant_id === tid);
        const tenantStatics = staticEntries.filter((s) => s.tenant_id === tid).length;
        const tenantDrift = suggestions.filter((sg) => sg.tenant_id === tid && sg.status === "open").length;
        const prefixChars = computePerTenantPrefixChars(entries, tid);
        const prefixPct = Math.min(100, Math.round((prefixChars / 2500) * 100));

        const hosts = tenantEntities.filter((e) => e.entity_type === "host").length;
        const ips = tenantEntities.filter((e) => e.entity_type === "ip").length;
        const procs = tenantEntities.filter((e) => e.entity_type === "process").length;
        const accounts = tenantEntities.filter(
          (e) => e.entity_type === "user" || e.entity_type === "service_account",
        ).length;
        const mitre = tenantEntities.filter((e) => e.entity_type === "mitre_technique").length;
        const connectorSources = Array.from(
          new Set(
            discoveredTenants.filter((t) => t.tenant_id === tid).map((t) => t.source),
          ),
        );

        return (
          <Card
            key={tid}
            className="sl-contain-pane flex flex-col justify-between gap-3 p-4 text-xs"
            style={{ containIntrinsicSize: "auto 240px" }}
          >
            <div className="space-y-2.5">
              <div className="flex items-start justify-between gap-2">
                <div className="flex items-center gap-2">
                  <Building2 className="h-4 w-4 text-cyan-bright" />
                  <div>
                    <h3 className="font-mono text-sm font-bold text-bright">{tid}</h3>
                    <div className="text-[0.6875rem] text-muted-foreground">
                      {connectorSources.length > 0
                        ? `Discovered via ${connectorSources.join(", ")}`
                        : "Tenant-isolated environment"}
                    </div>
                  </div>
                </div>
                <Badge variant={approved.length > 0 ? "ok" : "warn"}>
                  {approved.length} approved · {pending.length} pending
                </Badge>
              </div>

              <div className="space-y-1 rounded border border-border/60 bg-deep p-2.5">
                <div className="flex items-center justify-between text-[0.6875rem]">
                  <span className="text-muted-foreground">Prompt Injection Budget</span>
                  <span className="font-mono text-bright">{prefixChars} / 2,500 chars ({prefixPct}%)</span>
                </div>
                <div className="h-1.5 w-full overflow-hidden rounded-full bg-card">
                  <div
                    className={prefixPct >= 90 ? "h-full bg-warn" : "h-full bg-ok"}
                    style={{ width: `${prefixPct}%` }}
                  />
                </div>
              </div>

              <div className="flex flex-wrap gap-1.5 text-[0.65625rem]">
                <Badge variant={tenantStatics > 0 ? "ok" : "meta"}>{tenantStatics} static refs</Badge>
                {tenantDrift > 0 && <Badge variant="destructive">{tenantDrift} open drift</Badge>}
                <Badge variant="meta">{hosts} hosts</Badge>
                <Badge variant="meta">{ips} IPs</Badge>
                <Badge variant="meta">{accounts} accounts</Badge>
                <Badge variant="meta">{procs} processes</Badge>
                {mitre > 0 && <Badge variant="warn">{mitre} MITRE TTPs</Badge>}
              </div>

              <div className="space-y-1">
                <div className="text-[0.6875rem] font-semibold text-muted-foreground">
                  Key Baselines &amp; Context
                </div>
                {approved.slice(0, 3).map((rule) => (
                  <div key={rule.id} className="rounded border border-border/50 bg-card px-2 py-1">
                    <div className="truncate font-semibold text-bright">{rule.title}</div>
                    <div className="text-[0.625rem] text-muted-foreground">
                      {formatCategoryLabel(rule.category)} · used {rule.use_count ?? 0}x
                    </div>
                  </div>
                ))}
                {approved.length === 0 && (
                  <div className="text-[0.6875rem] text-dim">No approved rules yet for this tenant.</div>
                )}
              </div>
            </div>

            <div className="flex flex-wrap gap-1.5 border-t border-border/60 pt-2.5">
              <Button type="button" size="xs" variant="outline" onClick={() => onViewTenantRules(tid)}>
                <ShieldCheck className="mr-1 h-3 w-3" /> View Rules
              </Button>
              <Button type="button" size="xs" variant="outline" onClick={() => onViewTenantEntities(tid)}>
                <Network className="mr-1 h-3 w-3" /> Entity Map ({tenantEntities.length})
              </Button>
              {onViewTenantTelemetry && (
                <Button type="button" size="xs" variant="outline" onClick={() => onViewTenantTelemetry(tid)}>
                  Telemetry
                </Button>
              )}
              <Button type="button" size="xs" onClick={() => onTeachTenantRule(tid)}>
                <Plus className="mr-1 h-3 w-3" /> Teach Lesson
              </Button>
            </div>
          </Card>
        );
      })}
    </div>
  );
}
