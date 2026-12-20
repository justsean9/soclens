import { useState } from "react";
import { ChevronDown, ChevronRight } from "lucide-react";
import { cn } from "../../lib/utils";
import type { RfCapabilitiesReport, RfCapabilityEntry, RfCtiModule } from "./threatTypes";

export interface ThreatSidebarSlotProps {
  report: RfCapabilitiesReport | null;
  selectedModule: RfCtiModule | string;
  probing: boolean;
  onSelectModule: (moduleId: string) => void;
  onReprobe?: () => void;
  className?: string;
}

/**
 * Clean borderless contextual navigation tree for Recorded Future Threat Workbench:
 * - Header: `RECORDED FUTURE` + green `active/total` pill
 * - Default active: `Overview & Capabilities`
 * - Active modules list with subtle green dots
 * - Collapsed footer: `Unavailable on Key N`
 */
export function ThreatSidebarSlot({
  report,
  selectedModule,
  probing,
  onSelectModule,
  className,
}: ThreatSidebarSlotProps) {
  const [unavailableOpen, setUnavailableOpen] = useState(false);

  const capabilities = report?.capabilities ?? [];
  const separateAuth = report?.separate_auth_modules ?? [];
  const activeEntries: RfCapabilityEntry[] = capabilities.filter((c) => c.active);
  const unavailableEntries: RfCapabilityEntry[] = [
    ...capabilities.filter((c) => !c.active),
    ...separateAuth,
  ];
  const countText = report ? `${report.active_count}/${report.total_probed}` : "0/0";

  return (
    <nav
      data-testid="threat-sidebar-slot"
      aria-label="Recorded Future modules"
      className={cn("flex h-full min-h-0 flex-col gap-2 px-2.5 pt-2 pb-2", className)}
    >
      <div className="shrink-0 space-y-1 px-1">
        <div className="flex items-center justify-between gap-2">
          <span className="text-[0.625rem] font-semibold uppercase tracking-wider text-dim">
            Recorded Future
          </span>
          <span className="rounded-full bg-ok-bg px-1.5 py-px font-mono text-[0.59375rem] font-semibold tabular-nums text-ok">
            {probing ? "..." : countText}
          </span>
        </div>
        <p className="text-[0.65625rem] text-muted-foreground">
          {report ? "Auto-probed API key access" : "Probing API key entitlements..."}
        </p>
      </div>

      <div className="sl-scroll-thin min-h-0 flex-1 space-y-0.5 overflow-y-auto">
        <button
          type="button"
          data-testid="rf-module-nav-overview"
          aria-current={selectedModule === "overview" ? "page" : undefined}
          onClick={() => onSelectModule("overview")}
          className={cn(
            "flex w-full items-center justify-between gap-2 rounded-lg px-2.5 py-1.5 text-left text-xs transition-colors",
            selectedModule === "overview"
              ? "bg-accent-active font-semibold text-bright"
              : "text-foreground hover:bg-hover",
          )}
        >
          <span className="truncate">Overview &amp; Capabilities</span>
          <span className="shrink-0 font-mono text-[0.625rem] tabular-nums text-ok">
            {countText}
          </span>
        </button>

        {activeEntries.length > 0 && (
          <div className="pt-2 space-y-0.5">
            <div className="px-2 pb-0.5 text-[0.59375rem] font-semibold uppercase tracking-wider text-dim">
              Active Modules
            </div>
            {activeEntries.map((entry) => {
              const selected = selectedModule === entry.id;
              return (
                <button
                  key={entry.id}
                  type="button"
                  data-testid={`rf-module-nav-${entry.id}`}
                  aria-current={selected ? "page" : undefined}
                  onClick={() => onSelectModule(entry.id)}
                  className={cn(
                    "flex w-full items-center justify-between gap-2 rounded-lg px-2.5 py-1.5 text-left text-xs transition-colors",
                    selected
                      ? "bg-accent-active font-semibold text-bright"
                      : "text-muted-foreground hover:bg-hover hover:text-bright",
                  )}
                >
                  <span className="flex min-w-0 items-center gap-2">
                    <span className="h-1.5 w-1.5 shrink-0 rounded-full bg-ok" aria-hidden="true" />
                    <span className="truncate">{entry.name}</span>
                  </span>
                  <span className="shrink-0 font-mono text-[0.59375rem] tabular-nums text-dim">
                    {entry.latency_ms}ms
                  </span>
                </button>
              );
            })}
          </div>
        )}
      </div>

      {unavailableEntries.length > 0 && (
        <div className="shrink-0 pt-1">
          <button
            type="button"
            data-testid="rf-unavailable-toggle"
            aria-expanded={unavailableOpen}
            onClick={() => setUnavailableOpen((v) => !v)}
            className="flex w-full items-center justify-between gap-2 rounded-lg px-2.5 py-1.5 text-left text-[0.6875rem] font-medium text-muted-foreground transition-colors hover:bg-hover hover:text-bright"
          >
            <span className="flex items-center gap-1.5">
              {unavailableOpen ? (
                <ChevronDown className="h-3 w-3 shrink-0" aria-hidden="true" />
              ) : (
                <ChevronRight className="h-3 w-3 shrink-0" aria-hidden="true" />
              )}
              <span>Unavailable on Key</span>
            </span>
            <span className="rounded-full bg-surface px-1.5 py-px font-mono text-[0.59375rem] tabular-nums text-dim">
              {unavailableEntries.length}
            </span>
          </button>

          {unavailableOpen && (
            <div className="sl-scroll-thin mt-1 max-h-44 space-y-0.5 overflow-y-auto pl-2">
              {unavailableEntries.map((entry) => {
                const selected = selectedModule === entry.id;
                return (
                  <button
                    key={entry.id}
                    type="button"
                    data-testid={`rf-module-nav-${entry.id}`}
                    aria-current={selected ? "page" : undefined}
                    onClick={() => onSelectModule(entry.id)}
                    className={cn(
                      "flex w-full items-center justify-between gap-2 rounded-lg px-2.5 py-1 text-left text-[0.6875rem] transition-colors",
                      selected
                        ? "bg-accent-active font-semibold text-bright"
                        : "text-dim hover:bg-hover hover:text-foreground",
                    )}
                  >
                    <span className="truncate">{entry.name}</span>
                    <span className="shrink-0 font-mono text-[0.5625rem] text-dim">
                      {entry.separate_auth ? "Auth" : entry.http_status ?? "Off"}
                    </span>
                  </button>
                );
              })}
            </div>
          )}
        </div>
      )}
    </nav>
  );
}
