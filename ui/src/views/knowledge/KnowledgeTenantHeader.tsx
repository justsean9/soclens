import { Star } from "lucide-react";
import { TabsList, TabsTrigger } from "../../components/ui/tabs";
import { cn } from "../../lib/utils";

export type KnowledgeTabId = "library" | "telemetry" | "static" | "entities" | "tenants";

export interface KnowledgeTenantHeaderProps {
  tenantId: string;
  globalRefActive: boolean;
  silentCount: number;
  isPinned: boolean;
  onTogglePin?: () => void;
  lessonCount: number;
  staticCount: number;
  entityCount: number;
  suggestionCount: number;
  tenantCount: number;
  activeTab: KnowledgeTabId;
  statsNode?: React.ReactNode;
}

/**
 * Clean PlanetScale-inspired tenant header & underline tabs matching mockup `08-knowledge-splunk-telemetry.png`.
 */
export function KnowledgeTenantHeader({
  tenantId,
  globalRefActive,
  silentCount,
  isPinned,
  onTogglePin,
  lessonCount,
  staticCount,
  entityCount,
  suggestionCount,
  tenantCount,
  activeTab,
  statsNode,
}: KnowledgeTenantHeaderProps) {
  const displayTenant = globalRefActive
    ? "Global Reference"
    : tenantId && tenantId !== "__all__"
      ? tenantId
      : "All Tenants";

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2">
            <h1 className="text-xl font-bold tracking-tight text-bright">{displayTenant}</h1>
            {!globalRefActive && silentCount > 0 && (
              <span className="inline-flex items-center gap-1.5 rounded-full bg-warn-bg px-2 py-0.5 font-mono text-[0.65625rem] font-medium text-warn">
                <span className="h-1.5 w-1.5 rounded-full bg-warn" aria-hidden="true" />
                {silentCount} silent source{silentCount === 1 ? "" : "s"}
              </span>
            )}
          </div>
          <p className="text-xs text-muted-foreground">
            {globalRefActive
              ? `Shared non-tenant reference · ${staticCount} global entries`
              : `${tenantCount} tenants indexed · ${entityCount} entities · ${staticCount} static entries · ${lessonCount} AI lessons`}
          </p>
        </div>

        {!globalRefActive && tenantId && tenantId !== "__all__" && onTogglePin && (
          <button
            type="button"
            aria-pressed={isPinned}
            onClick={onTogglePin}
            className={cn(
              "inline-flex h-7 items-center gap-1.5 rounded-full px-2.5 text-xs font-medium transition-colors",
              isPinned
                ? "bg-warn-bg text-warn"
                : "bg-surface/60 text-muted-foreground hover:bg-hover hover:text-bright",
            )}
          >
            <Star className={cn("h-3.5 w-3.5", isPinned && "fill-current")} aria-hidden="true" />
            <span>{isPinned ? "Pinned" : "Pin"}</span>
          </button>
        )}
      </div>

      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border-hairline">
        <TabsList className="h-auto gap-1 rounded-none border-0 bg-transparent p-0">
          {[
            { value: "telemetry", label: "Splunk Telemetry" },
            { value: "entities", label: `Entity Map & IOCs (${entityCount})`, badge: suggestionCount > 0 ? suggestionCount : undefined },
            { value: "static", label: `Static Reference (${staticCount})` },
            { value: "library", label: `AI Lessons (${lessonCount})` },
            { value: "tenants", label: `Tenants (${tenantCount})` },
          ].map((tab) => {
            const isActive = activeTab === tab.value;
            return (
              <TabsTrigger
                key={tab.value}
                value={tab.value}
                className={cn(
                  "relative -mb-px gap-1.5 rounded-none border-0 border-b-2 bg-transparent px-3 py-2 text-xs font-medium shadow-none transition-colors data-[state=active]:bg-transparent data-[state=active]:shadow-none",
                  isActive
                    ? "border-b-accent-brand text-bright"
                    : "border-b-transparent text-muted-foreground hover:text-bright",
                )}
              >
                <span>{tab.label}</span>
                {tab.badge ? (
                  <span className="inline-flex h-4 min-w-[16px] items-center justify-center rounded-full bg-destructive-bg px-1 font-mono text-[0.59375rem] font-semibold text-destructive-bright">
                    {tab.badge}
                  </span>
                ) : null}
              </TabsTrigger>
            );
          })}
        </TabsList>

        {statsNode}
      </div>
    </div>
  );
}
