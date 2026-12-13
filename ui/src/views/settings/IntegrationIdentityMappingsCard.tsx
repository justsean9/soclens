import { useMemo, useState } from "react";
import { Search } from "lucide-react";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Input } from "../../components/ui/input";
import { domainLabel } from "./integrationCatalog";
import type { IntegrationProfileMapping } from "./integrationProfileMappings";
import { SplunkEsUserPicker } from "./SplunkEsUserPicker";

export interface IntegrationIdentityMappingsCardProps {
  mappings: readonly IntegrationProfileMapping[];
  values: Record<string, string>;
  enabledIntegrations?: ReadonlySet<string>;
  esUserLocked: boolean;
  onChangeMapping: (settingKey: string, value: string) => void;
  onStatus: (msg: string) => void;
}

export function IntegrationIdentityMappingsCard({
  mappings,
  values,
  enabledIntegrations,
  esUserLocked,
  onChangeMapping,
  onStatus,
}: IntegrationIdentityMappingsCardProps) {
  const [searchQuery, setSearchQuery] = useState("");
  const [showAll, setShowAll] = useState(false);

  const visibleMappings = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return mappings.filter((m) => {
      if (q) {
        const matchesQuery =
          m.label.toLowerCase().includes(q) ||
          m.integrationId.toLowerCase().includes(q) ||
          m.settingKey.toLowerCase().includes(q) ||
          domainLabel(m.domain).toLowerCase().includes(q);
        if (!matchesQuery) return false;
      } else if (!showAll && enabledIntegrations && !enabledIntegrations.has(m.integrationId)) {
        return false;
      }
      return true;
    });
  }, [mappings, searchQuery, showAll, enabledIntegrations]);

  return (
    <div
      className="space-y-3 border-t border-border/40 pt-3"
      data-testid="integration-identity-mappings-section"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h4 className="text-xs font-semibold text-bright">
            Integration Identity &amp; Assignee Mappings
          </h4>
          <p className="text-[0.6875rem] text-muted-foreground">
            Per-platform analyst usernames/emails used by Assign to Me and outbound note attribution.
          </p>
        </div>
        <Button
          type="button"
          size="xs"
          variant={showAll ? "secondary" : "outline"}
          aria-pressed={showAll}
          onClick={() => setShowAll((prev) => !prev)}
          data-testid="toggle-show-all-integrations"
        >
          {showAll ? "Showing all 30 integrations" : `Show all ${mappings.length} integrations`}
        </Button>
      </div>

      <div className="relative">
        <Search className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-dim" />
        <Input
          className="h-7 pl-8 text-xs"
          value={searchQuery}
          onChange={(e) => setSearchQuery(e.target.value)}
          placeholder="Filter integrations by name, domain, or key..."
          aria-label="Filter integration identity mappings"
        />
      </div>

      {visibleMappings.length === 0 ? (
        <div className="rounded border border-border/50 bg-deep/50 px-3 py-2 text-[0.6875rem] text-dim">
          No integrations match "{searchQuery.trim()}".
        </div>
      ) : (
        <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
          {visibleMappings.map((m) => (
            <div
              key={m.integrationId}
              className="space-y-1.5 rounded border border-border/50 bg-deep/40 p-2.5"
              data-testid={`profile-mapping-row-${m.integrationId}`}
            >
              <div className="flex flex-wrap items-center justify-between gap-1">
                <label className="text-xs font-semibold text-bright">
                  {m.label}
                </label>
                <div className="flex flex-wrap items-center gap-1">
                  <Badge
                    variant={m.assignMode === "upstream" ? "cyan" : "meta"}
                    className="px-1.5 py-0 text-[0.5625rem]"
                  >
                    {m.assignMode === "upstream" ? "Upstream Assign" : "Local Assign"}
                  </Badge>
                  <Badge
                    variant={m.notesMode === "upstream" ? "ok" : "meta"}
                    className="px-1.5 py-0 text-[0.5625rem]"
                  >
                    {m.notesMode === "upstream" ? "Upstream Notes" : "Local Notes"}
                  </Badge>
                </div>
              </div>

              {m.integrationId === "splunk" ? (
                <>
                  <SplunkEsUserPicker
                    value={values[m.settingKey] ?? ""}
                    disabled={esUserLocked}
                    onChange={(v) => onChangeMapping(m.settingKey, v)}
                    onStatus={onStatus}
                  />
                  {esUserLocked && (
                    <p className="text-[0.6875rem] text-dim">Managed by Org Admin.</p>
                  )}
                </>
              ) : (
                <Input
                  className="font-mono text-xs"
                  value={values[m.settingKey] ?? ""}
                  onChange={(e) => onChangeMapping(m.settingKey, e.target.value)}
                  placeholder={m.placeholder}
                  aria-label={`${m.label} Assignee Override`}
                />
              )}
              <div className="flex items-center justify-between text-[0.625rem] text-dim">
                <span>{domainLabel(m.domain)}</span>
                <span className="font-mono">{m.settingKey}</span>
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
