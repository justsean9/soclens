import { useMemo, useState } from "react";
import {
  ChevronDown,
  ChevronUp,
  Layers,
  Plus,
  Search,
  Sparkles,
  Trash2,
} from "lucide-react";
import {
  IntegrationInstancesEditor,
  type InstanceTestState,
} from "../../components/integrations/IntegrationInstancesEditor";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Input } from "../../components/ui/input";
import {
  createPrimaryInstance,
  getIntegrationFieldSpecs,
  isInstanceConfigured,
  isMultiInstanceIntegration,
  type EditableIntegrationInstance,
} from "../../lib/integrationFields";
import { cn } from "../../lib/utils";
import type { OnboardingNetworkConfig } from "../../types";
import {
  domainLabel,
  INTEGRATION_CATALOG,
  INTEGRATION_CATALOG_BY_ID,
  INTEGRATION_DOMAINS,
  type IntegrationDomainId,
} from "../settings/integrationCatalog";
import { PINNED_INTEGRATION_IDS } from "./onboardingState";

export interface OnboardingIntegrationsStepProps {
  integrationsDraft: Record<string, EditableIntegrationInstance[]>;
  testStates: Record<string, InstanceTestState>;
  networkConfig: OnboardingNetworkConfig | null;
  validationError: string | null;
  onChangeIntegrationInstances: (
    integrationId: string,
    instances: EditableIntegrationInstance[],
  ) => void;
  onAddIntegration: (integrationId: string) => void;
  onRemoveIntegration: (integrationId: string) => void;
  onTestStateChange: (rowKey: string, state: InstanceTestState) => void;
}

const PINNED_SET = new Set<string>(PINNED_INTEGRATION_IDS);

export function OnboardingIntegrationsStep({
  integrationsDraft,
  testStates,
  networkConfig,
  validationError,
  onChangeIntegrationInstances,
  onAddIntegration,
  onRemoveIntegration,
  onTestStateChange,
}: OnboardingIntegrationsStepProps) {
  const [expandedCards, setExpandedCards] = useState<Record<string, boolean>>({
    sentinelone: true,
    splunk: false,
    recorded_future: false,
  });
  const [catalogSearch, setCatalogSearch] = useState("");
  const [domainFilter, setDomainFilter] = useState<IntegrationDomainId | "all">("all");
  const [pickerOpen, setPickerOpen] = useState(false);

  const extraIntegrationIds = useMemo(
    () => Object.keys(integrationsDraft).filter((id) => !PINNED_SET.has(id)),
    [integrationsDraft],
  );

  const filteredCatalog = useMemo(() => {
    const q = catalogSearch.trim().toLowerCase();
    return INTEGRATION_CATALOG.filter((desc) => {
      if (PINNED_SET.has(desc.id) || desc.id in integrationsDraft) return false;
      if (domainFilter !== "all" && desc.domain !== domainFilter) return false;
      if (!q) return true;
      return (
        desc.label.toLowerCase().includes(q) ||
        desc.id.toLowerCase().includes(q) ||
        desc.description.toLowerCase().includes(q) ||
        domainLabel(desc.domain).toLowerCase().includes(q)
      );
    });
  }, [catalogSearch, domainFilter, integrationsDraft]);

  function toggleCard(id: string) {
    setExpandedCards((prev) => ({ ...prev, [id]: !prev[id] }));
  }

  function handleSelectFromCatalog(integrationId: string) {
    onAddIntegration(integrationId);
    setExpandedCards((prev) => ({ ...prev, [integrationId]: true }));
  }

  function renderIntegrationCard(integrationId: string, removable: boolean) {
    const desc = INTEGRATION_CATALOG_BY_ID.get(integrationId);
    const label = desc?.label ?? integrationId;
    const instances = integrationsDraft[integrationId] ?? [createPrimaryInstance(integrationId)];
    const specs = getIntegrationFieldSpecs(integrationId);
    const configuredCount = instances.filter((inst) => isInstanceConfigured(inst, specs)).length;
    const expanded = Boolean(expandedCards[integrationId]);
    const multiCapable = isMultiInstanceIntegration(integrationId);

    return (
      <div
        key={integrationId}
        data-testid={`onboarding-integration-card-${integrationId}`}
        className={cn(
          "rounded-lg border transition-colors",
          configuredCount > 0
            ? "border-primary-border/65 bg-card"
            : "border-border bg-card/70",
        )}
      >
        <div className="flex flex-wrap items-center justify-between gap-2 px-3.5 py-3">
          <div className="min-w-0 flex-1 space-y-0.5">
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-xs font-semibold text-bright">{label}</span>
              {desc && (
                <Badge variant="secondary" className="text-[0.59375rem]">
                  {domainLabel(desc.domain)}
                </Badge>
              )}
              {configuredCount > 0 ? (
                <Badge variant="ok" className="text-[0.59375rem]">
                  {configuredCount} configured
                </Badge>
              ) : (
                <Badge variant="meta" className="text-[0.59375rem]">
                  Optional
                </Badge>
              )}
            </div>
            {desc?.description && (
              <p className="text-[0.6875rem] text-muted-foreground">{desc.description}</p>
            )}
          </div>

          <div className="flex shrink-0 items-center gap-1.5">
            <Button
              type="button"
              variant={expanded ? "secondary" : "outline"}
              size="xs"
              aria-expanded={expanded}
              onClick={() => toggleCard(integrationId)}
              data-testid={`onboarding-expand-${integrationId}`}
            >
              {expanded ? (
                <>
                  <ChevronUp className="h-3 w-3" aria-hidden="true" />
                  <span>Hide</span>
                </>
              ) : (
                <>
                  <ChevronDown className="h-3 w-3" aria-hidden="true" />
                  <span>{configuredCount > 0 ? "Edit" : "Configure"}</span>
                </>
              )}
            </Button>

            {removable && (
              <Button
                type="button"
                variant="ghost"
                size="icon"
                aria-label={`Remove ${label} from onboarding`}
                onClick={() => onRemoveIntegration(integrationId)}
                className="h-7 w-7 text-muted-foreground hover:text-destructive-bright"
              >
                <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
              </Button>
            )}
          </div>
        </div>

        {expanded && (
          <div className="border-t border-border/50 bg-surface-subtle/60 p-3.5">
            <IntegrationInstancesEditor
              integrationId={integrationId}
              integrationLabel={label}
              instances={instances}
              allowMultiple={multiCapable}
              mode="onboarding"
              testStates={testStates}
              onTestStateChange={onTestStateChange}
              onChange={(next) => onChangeIntegrationInstances(integrationId, next)}
              networkConfig={networkConfig}
              defaultExpandedRowKey={instances[0]?.rowKey ?? null}
            />
          </div>
        )}
      </div>
    );
  }

  return (
    <div className="space-y-4">
      {validationError && (
        <div
          role="alert"
          className="rounded-md border border-destructive/60 bg-destructive-bg px-3 py-2 text-xs text-destructive-bright"
        >
          {validationError}
        </div>
      )}

      <fieldset className="space-y-3">
        <legend className="flex items-center gap-1.5 text-xs font-semibold text-bright">
          <Sparkles className="h-3.5 w-3.5 text-accent-bright" aria-hidden="true" />
          <span>Core SOC Quick-Start Platforms</span>
        </legend>
        <p className="text-[0.6875rem] text-muted-foreground">
          Configure one or more named consoles per platform (for example, Primary + MSSP/Lab)
          and verify each connection before launching.
        </p>

        <div className="space-y-2.5">
          {PINNED_INTEGRATION_IDS.map((id) => renderIntegrationCard(id, false))}
        </div>
      </fieldset>

      {extraIntegrationIds.length > 0 && (
        <fieldset className="space-y-2.5">
          <legend className="flex items-center gap-1.5 text-xs font-semibold text-bright">
            <Layers className="h-3.5 w-3.5 text-cyan-bright" aria-hidden="true" />
            <span>Additional Selected Integrations ({extraIntegrationIds.length})</span>
          </legend>
          <div className="space-y-2.5">
            {extraIntegrationIds.map((id) => renderIntegrationCard(id, true))}
          </div>
        </fieldset>
      )}

      <fieldset className="space-y-3 rounded-lg border border-dashed border-border bg-surface-subtle/50 p-3.5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <legend className="text-xs font-semibold text-bright">
            Add Another Integration ({INTEGRATION_CATALOG.length - PINNED_INTEGRATION_IDS.length} in Catalog)
          </legend>
          <Button
            type="button"
            variant="outline"
            size="xs"
            aria-expanded={pickerOpen}
            onClick={() => setPickerOpen((v) => !v)}
            data-testid="toggle-integration-catalog-picker"
          >
            <Plus className="h-3 w-3" aria-hidden="true" />
            <span>{pickerOpen ? "Hide Catalog" : "Browse Catalog"}</span>
          </Button>
        </div>

        {pickerOpen && (
          <div className="space-y-3">
            <div className="relative">
              <Search
                className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-muted-foreground"
                aria-hidden="true"
              />
              <Input
                type="search"
                aria-label="Search integration catalog"
                placeholder="Search SIEM, EDR, ITSM, Cloud, OSINT..."
                value={catalogSearch}
                onChange={(e) => setCatalogSearch(e.target.value)}
                className="pl-8 text-xs"
              />
            </div>

            <div className="flex flex-wrap gap-1.5" role="group" aria-label="Filter integrations by domain">
              <Button
                type="button"
                variant={domainFilter === "all" ? "secondary" : "ghost"}
                size="xs"
                onClick={() => setDomainFilter("all")}
              >
                All
              </Button>
              {INTEGRATION_DOMAINS.map((dom) => (
                <Button
                  key={dom.id}
                  type="button"
                  variant={domainFilter === dom.id ? "secondary" : "ghost"}
                  size="xs"
                  onClick={() => setDomainFilter(dom.id)}
                >
                  {dom.label}
                </Button>
              ))}
            </div>

            {filteredCatalog.length === 0 ? (
              <p className="py-2 text-xs text-muted-foreground">
                No matching integrations remaining in catalog.
              </p>
            ) : (
              <div className="grid max-h-56 grid-cols-1 gap-2 overflow-y-auto pr-1 sm:grid-cols-2">
                {filteredCatalog.map((desc) => (
                  <div
                    key={desc.id}
                    className="flex items-center justify-between gap-2 rounded-md border border-border/60 bg-card px-2.5 py-2"
                  >
                    <div className="min-w-0">
                      <div className="truncate text-xs font-medium text-bright">
                        {desc.label}
                      </div>
                      <div className="truncate text-[0.625rem] text-muted-foreground">
                        {domainLabel(desc.domain)}
                      </div>
                    </div>
                    <Button
                      type="button"
                      variant="outline"
                      size="xs"
                      onClick={() => handleSelectFromCatalog(desc.id)}
                      data-testid={`add-catalog-integration-${desc.id}`}
                    >
                      <Plus className="h-3 w-3" aria-hidden="true" />
                      Add
                    </Button>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}
      </fieldset>
    </div>
  );
}
