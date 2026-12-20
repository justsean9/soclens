import { useDeferredValue, useMemo, useState } from "react";
import {
  Activity,
  AlertTriangle,
  Building2,
  ChevronDown,
  ChevronRight,
  Code2,
  Database,
  Globe,
  Library,
  Network,
  Pin,
  PinOff,
  Search,
} from "lucide-react";
import { Badge } from "../../components/ui/badge";
import { Input } from "../../components/ui/input";
import { cn } from "../../lib/utils";
import type { DiscoveredTenant } from "../../types";

export type KnowledgeTenantSection = "telemetry" | "entities" | "static" | "library";
export type KnowledgeTenantFilterPill = "all" | "issues" | "pinned";

export interface KnowledgeSidebarSlotProps {
  tenants: DiscoveredTenant[];
  selectedTenantId: string;
  activeSection: KnowledgeTenantSection;
  globalRefActive?: boolean;
  issueCountsByTenant?: Record<string, number>;
  pinnedTenantIds?: string[];
  onTogglePinTenant?: (tenantId: string) => void;
  onSelectTenantSection: (tenantId: string, section: KnowledgeTenantSection) => void;
  onOpenGlobalReference: () => void;
  onOpenSigmaStudio: () => void;
}

const TENANT_SUBITEMS: ReadonlyArray<{
  id: KnowledgeTenantSection;
  label: string;
  icon: typeof Activity;
}> = [
  { id: "telemetry", label: "Splunk Telemetry", icon: Activity },
  { id: "entities", label: "Entity Map & IOCs", icon: Network },
  { id: "static", label: "Static Reference", icon: Database },
  { id: "library", label: "AI Lessons", icon: Library },
];

export function KnowledgeSidebarSlot({
  tenants,
  selectedTenantId,
  activeSection,
  globalRefActive = false,
  issueCountsByTenant = {},
  pinnedTenantIds,
  onTogglePinTenant,
  onSelectTenantSection,
  onOpenGlobalReference,
  onOpenSigmaStudio,
}: KnowledgeSidebarSlotProps) {
  const [search, setSearch] = useState("");
  const [filterPill, setFilterPill] = useState<KnowledgeTenantFilterPill>("all");
  const [localPinned, setLocalPinned] = useState<string[]>([]);
  const [expandedTenants, setExpandedTenants] = useState<Record<string, boolean>>({});
  const deferredSearch = useDeferredValue(search);

  const effectivePinned = useMemo(
    () => new Set(pinnedTenantIds ?? localPinned),
    [pinnedTenantIds, localPinned],
  );

  function togglePin(tid: string) {
    if (onTogglePinTenant) {
      onTogglePinTenant(tid);
      return;
    }
    setLocalPinned((prev) =>
      prev.includes(tid) ? prev.filter((id) => id !== tid) : [...prev, tid],
    );
  }

  const normalizedTenants = useMemo(() => {
    const seen = new Set<string>();
    const out: string[] = [];
    for (const dt of tenants) {
      const tid = (dt.tenant_id || "").trim();
      if (!tid || tid.toLowerCase() === "global" || seen.has(tid)) continue;
      seen.add(tid);
      out.push(tid);
    }
    return out.sort((a, b) => a.localeCompare(b));
  }, [tenants]);

  const counts = useMemo(() => {
    let issues = 0;
    let pinned = 0;
    for (const tid of normalizedTenants) {
      if ((issueCountsByTenant[tid] ?? 0) > 0) issues += 1;
      if (effectivePinned.has(tid)) pinned += 1;
    }
    return { all: normalizedTenants.length, issues, pinned };
  }, [normalizedTenants, issueCountsByTenant, effectivePinned]);

  const visibleTenants = useMemo(() => {
    const q = deferredSearch.trim().toLowerCase();
    return normalizedTenants.filter((tid) => {
      if (filterPill === "issues" && (issueCountsByTenant[tid] ?? 0) === 0) return false;
      if (filterPill === "pinned" && !effectivePinned.has(tid)) return false;
      if (q && !tid.toLowerCase().includes(q)) return false;
      return true;
    });
  }, [normalizedTenants, filterPill, issueCountsByTenant, effectivePinned, deferredSearch]);

  function toggleExpand(tid: string) {
    setExpandedTenants((prev) => ({ ...prev, [tid]: !prev[tid] }));
  }

  return (
    <div
      data-testid="knowledge-sidebar-slot"
      className="flex min-h-0 flex-1 flex-col overflow-hidden pt-2"
    >
      <div className="shrink-0 space-y-1.5 px-3 pb-2">
        <div className="flex items-center justify-between px-0.5 text-[0.625rem] font-semibold uppercase tracking-wider text-dim">
          <span>Tenants ({counts.all})</span>
        </div>
        <div className="relative">
          <Search className="pointer-events-none absolute left-2.5 top-2 h-3 w-3 text-dim" aria-hidden="true" />
          <Input
            type="search"
            aria-label="Search tenants"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder={`Filter ${counts.all} tenants...`}
            autoComplete="off"
            className="h-7 rounded-lg border-border-rim bg-input-bg pl-7 text-[0.6875rem] focus-visible:border-accent-brand"
          />
        </div>

        <div role="group" aria-label="Tenant filter" className="grid grid-cols-3 gap-0.5 rounded-lg bg-surface/60 p-0.5">
          {([
            { id: "all", label: `All (${counts.all})` },
            { id: "issues", label: `Issues (${counts.issues})` },
            { id: "pinned", label: `Pinned (${counts.pinned})` },
          ] as const).map((pill) => (
            <button
              key={pill.id}
              type="button"
              aria-pressed={filterPill === pill.id}
              onClick={() => setFilterPill(pill.id)}
              className={cn(
                "truncate rounded px-1 py-0.5 text-[0.59375rem] font-medium transition-colors",
                filterPill === pill.id
                  ? "bg-accent-active text-bright"
                  : "text-muted-foreground hover:text-bright",
              )}
            >
              {pill.label}
            </button>
          ))}
        </div>
      </div>

      <div className="sl-scroll-thin min-h-0 flex-1 space-y-0.5 overflow-y-auto px-2 pb-2">
        {visibleTenants.length === 0 ? (
          <div className="rounded border border-dashed border-border/70 p-3 text-center text-[0.6875rem] text-dim">
            No matching tenants.
          </div>
        ) : (
          visibleTenants.map((tid) => {
            const isExpanded = Boolean(expandedTenants[tid]);
            const isPinned = effectivePinned.has(tid);
            const issueCount = issueCountsByTenant[tid] ?? 0;
            const isSelected = !globalRefActive && selectedTenantId === tid;

            return (
              <div
                key={tid}
                data-testid={`kb-tenant-row-${tid}`}
                className="sl-contain-pane rounded-md border border-transparent"
                style={{ containIntrinsicSize: "auto 32px" }}
              >
                <div
                  className={cn(
                    "group flex items-center gap-1 rounded-md px-1 py-1 text-xs transition-colors",
                    isSelected
                      ? "bg-accent-active/70 text-bright"
                      : "text-foreground hover:bg-hover/70",
                  )}
                >
                  <button
                    type="button"
                    data-testid={`kb-tenant-toggle-${tid}`}
                    aria-expanded={isExpanded}
                    onClick={() => toggleExpand(tid)}
                    className="flex min-w-0 flex-1 items-center gap-1 text-left"
                  >
                    {isExpanded ? (
                      <ChevronDown className="h-3 w-3 shrink-0 text-dim" aria-hidden="true" />
                    ) : (
                      <ChevronRight className="h-3 w-3 shrink-0 text-dim" aria-hidden="true" />
                    )}
                    <Building2 className="h-3 w-3 shrink-0 text-cyan-bright" aria-hidden="true" />
                    <span className="truncate font-mono text-[0.6875rem]">{tid}</span>
                    {issueCount > 0 && (
                      <Badge variant="warn" className="ml-auto shrink-0 gap-0.5 px-1 py-0 text-[0.5625rem]">
                        <AlertTriangle className="h-2.5 w-2.5" aria-hidden="true" />
                        {issueCount}
                      </Badge>
                    )}
                  </button>

                  <button
                    type="button"
                    aria-label={isPinned ? `Unpin tenant ${tid}` : `Pin tenant ${tid}`}
                    aria-pressed={isPinned}
                    onClick={() => togglePin(tid)}
                    className={cn(
                      "inline-flex h-5 w-5 shrink-0 items-center justify-center rounded transition-opacity hover:bg-bar hover:text-bright",
                      isPinned ? "text-cyan-bright opacity-100" : "text-dim opacity-70 group-hover:opacity-100",
                    )}
                  >
                    {isPinned ? (
                      <PinOff className="h-2.5 w-2.5" aria-hidden="true" />
                    ) : (
                      <Pin className="h-2.5 w-2.5" aria-hidden="true" />
                    )}
                  </button>
                </div>

                {isExpanded && (
                  <div className="mt-0.5 space-y-0.5 pl-5 pr-1 pb-1">
                    {TENANT_SUBITEMS.map(({ id, label, icon: Icon }) => {
                      const subActive = isSelected && activeSection === id;
                      return (
                        <button
                          key={id}
                          type="button"
                          onClick={() => onSelectTenantSection(tid, id)}
                          className={cn(
                            "flex w-full items-center gap-1.5 rounded px-2 py-1 text-left text-[0.6875rem] transition-colors",
                            subActive
                              ? "bg-primary/15 font-semibold text-bright"
                              : "text-muted-foreground hover:bg-hover/60 hover:text-bright",
                          )}
                        >
                          <Icon className="h-3 w-3 shrink-0" aria-hidden="true" />
                          <span className="truncate">{label}</span>
                        </button>
                      );
                    })}
                  </div>
                )}
              </div>
            );
          })
        )}
      </div>

      <div
        data-testid="kb-shared-footer"
        className="shrink-0 space-y-1 border-t border-border/60 bg-deep/60 p-2"
      >
        <div className="px-1 text-[0.59375rem] font-bold uppercase tracking-wider text-dim">
          Shared (Non-Tenant)
        </div>
        <button
          type="button"
          onClick={onOpenGlobalReference}
          className={cn(
            "flex w-full items-center gap-1.5 rounded-md px-2 py-1 text-left text-[0.6875rem] transition-colors",
            globalRefActive
              ? "bg-accent-active text-bright font-semibold"
              : "text-muted-foreground hover:bg-hover/70 hover:text-bright",
          )}
        >
          <Globe className="h-3 w-3 shrink-0 text-cyan-bright" aria-hidden="true" />
          <span className="truncate">Global Reference</span>
        </button>
        <button
          type="button"
          onClick={onOpenSigmaStudio}
          className="flex w-full items-center gap-1.5 rounded-md px-2 py-1 text-left text-[0.6875rem] text-muted-foreground transition-colors hover:bg-hover/70 hover:text-bright"
        >
          <Code2 className="h-3 w-3 shrink-0 text-accent-bright" aria-hidden="true" />
          <span className="truncate">Sigma Studio</span>
        </button>
      </div>
    </div>
  );
}
