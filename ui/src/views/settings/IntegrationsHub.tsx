import { useMemo, useState } from "react";
import { RefreshCw, Search, Settings2 } from "lucide-react";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Card } from "../../components/ui/card";
import { Input } from "../../components/ui/input";
import { Switch } from "../../components/ui/switch";
import { cn } from "../../lib/utils";
import type {
  AIPolicyConfig,
  AppPreferences,
  BootstrapState,
  ConnectorHealthCard,
  ConnectorSettings,
  StructuredSettingsPayload,
  UiBranding,
} from "../../types";
import {
  domainLabel,
  INTEGRATION_DOMAINS,
  resolveEnabledIntegrations,
  resolveIntegrationDescriptors,
  summarizeIntegration,
  type IntegrationDomainId,
  type IntegrationStatusKind,
} from "./integrationCatalog";
import { IntegrationDetailView } from "./IntegrationDetailView";

type StatusFilter = "all" | "enabled" | IntegrationStatusKind;

interface IntegrationsHubProps {
  data: StructuredSettingsPayload;
  bootstrap?: BootstrapState;
  selectedIntegrationId: string | null;
  draft: Record<string, string>;
  clearKeys: string[];
  showSecrets: boolean;
  showTechnicalKeys: boolean;
  saving: boolean;
  allowLocked: boolean;
  healthCards: ConnectorHealthCard[];
  healthLoading: boolean;
  activeThemeId: string;
  preferences: AppPreferences;
  policy: AIPolicyConfig;
  branding: UiBranding;
  settings: ConnectorSettings;
  onSelectIntegration: (id: string | null) => void;
  onToggleIntegrationEnabled?: (integrationId: string, enabled: boolean) => Promise<void>;
  onTestHealth: () => void;
  onChangeDraft: (key: string, value: string) => void;
  onClearKey: (key: string) => void;
  onSaveStructured: () => Promise<void>;
  onResetCategory: (categoryId: string) => Promise<void>;
  onAppliedBootstrap: (next: BootstrapState, message: string) => Promise<void>;
  onSelectTheme: (id: string) => void;
  onSaveDesktopPrefs: (prefs: AppPreferences) => Promise<boolean | void>;
  onBootstrapUpdated?: (next: BootstrapState) => void;
  onSettingsUpdated: () => Promise<void>;
  onNavigateNetworkPki: () => void;
  onStatus: (msg: string) => void;
}

function statusDotClass(status: IntegrationStatusKind): string {
  if (status === "connected") return "bg-ok-bright";
  if (status === "attention") return "bg-warn-bright";
  return "bg-dim";
}

export function IntegrationsHub({
  data,
  bootstrap,
  selectedIntegrationId,
  draft,
  clearKeys,
  showSecrets,
  showTechnicalKeys,
  saving,
  allowLocked,
  healthCards,
  healthLoading,
  activeThemeId,
  preferences,
  policy,
  branding,
  settings,
  onSelectIntegration,
  onToggleIntegrationEnabled,
  onTestHealth,
  onChangeDraft,
  onClearKey,
  onSaveStructured,
  onResetCategory,
  onAppliedBootstrap,
  onSelectTheme,
  onSaveDesktopPrefs,
  onBootstrapUpdated,
  onSettingsUpdated,
  onNavigateNetworkPki,
  onStatus,
}: IntegrationsHubProps) {
  const [hubQuery, setHubQuery] = useState("");
  const [statusFilter, setStatusFilter] = useState<StatusFilter>("all");
  const [domainFilter, setDomainFilter] = useState<IntegrationDomainId | "all">("all");

  const enabledSet = useMemo(() => resolveEnabledIntegrations(data, draft), [data, draft]);

  const summaries = useMemo(() => {
    const descriptors = resolveIntegrationDescriptors(data.categories);
    return descriptors.map((desc) =>
      summarizeIntegration(desc, data.settings, healthCards, enabledSet),
    );
  }, [data.categories, data.settings, healthCards, enabledSet]);

  const counts = useMemo(() => {
    let enabled = 0;
    let attention = 0;
    let disabled = 0;
    for (const s of summaries) {
      if (s.enabled) {
        enabled += 1;
        if (s.status === "attention") attention += 1;
      } else {
        disabled += 1;
      }
    }
    return { all: summaries.length, enabled, attention, disabled };
  }, [summaries]);

  const filtered = useMemo(() => {
    const q = hubQuery.trim().toLowerCase();
    return summaries.filter((item) => {
      if (statusFilter === "enabled" && !item.enabled) return false;
      if (statusFilter === "attention" && item.status !== "attention") return false;
      if (statusFilter === "disabled" && item.enabled) return false;
      if (domainFilter !== "all" && item.descriptor.domain !== domainFilter) return false;
      if (!q) return true;
      return (
        item.descriptor.label.toLowerCase().includes(q) ||
        item.descriptor.id.toLowerCase().includes(q) ||
        item.descriptor.description.toLowerCase().includes(q) ||
        domainLabel(item.descriptor.domain).toLowerCase().includes(q)
      );
    });
  }, [summaries, statusFilter, domainFilter, hubQuery]);

  if (selectedIntegrationId) {
    const activeSummary = summaries.find((s) => s.descriptor.id === selectedIntegrationId);
    return (
      <IntegrationDetailView
        integrationId={selectedIntegrationId}
        summary={activeSummary}
        data={data}
        bootstrap={bootstrap}
        draft={draft}
        clearKeys={clearKeys}
        showSecrets={showSecrets}
        showTechnicalKeys={showTechnicalKeys}
        saving={saving}
        allowLocked={allowLocked}
        healthCards={healthCards}
        healthLoading={healthLoading}
        activeThemeId={activeThemeId}
        preferences={preferences}
        policy={policy}
        branding={branding}
        settings={settings}
        onBack={() => onSelectIntegration(null)}
        onToggleEnabled={onToggleIntegrationEnabled ?? (async () => {})}
        onTestHealth={onTestHealth}
        onChangeDraft={onChangeDraft}
        onClearKey={onClearKey}
        onSaveStructured={onSaveStructured}
        onResetCategory={onResetCategory}
        onAppliedBootstrap={onAppliedBootstrap}
        onSelectTheme={onSelectTheme}
        onSaveDesktopPrefs={onSaveDesktopPrefs}
        onBootstrapUpdated={onBootstrapUpdated}
        onSettingsUpdated={onSettingsUpdated}
        onNavigateNetworkPki={onNavigateNetworkPki}
        onStatus={onStatus}
      />
    );
  }

  return (
    <div className="space-y-4" data-testid="integrations-hub">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h3 className="text-sm font-semibold text-bright">Integrations Hub</h3>
          <p className="text-xs text-muted-foreground">
            Enable or disable SIEM, EDR, Email, ITSM, Threat Intel, Cloud, and OSINT platforms.
            Disabled integrations hide their settings and never expose AI tools.
          </p>
        </div>
        <Button
          type="button"
          variant="outline"
          size="xs"
          disabled={healthLoading}
          onClick={onTestHealth}
        >
          <RefreshCw
            className={cn("h-3 w-3", healthLoading && "animate-spin")}
            aria-hidden="true"
          />
          {healthLoading ? "Testing..." : "Test All Connections"}
        </Button>
      </div>

      {/* Search + status tabs */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="relative min-w-[220px] flex-1 max-w-sm">
          <Search
            className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-dim"
            aria-hidden="true"
          />
          <Input
            type="search"
            aria-label="Search integrations"
            className="h-8 pl-8 text-xs"
            value={hubQuery}
            onChange={(e) => setHubQuery(e.target.value)}
            placeholder={`Search ${counts.all} integrations...`}
          />
        </div>

        <div className="flex flex-wrap items-center gap-1" role="tablist" aria-label="Integration status filters">
          {(
            [
              ["all", `All (${counts.all})`],
              ["enabled", `Enabled (${counts.enabled})`],
              ["attention", `Needs Attention (${counts.attention})`],
              ["disabled", `Disabled (${counts.disabled})`],
            ] as const
          ).map(([id, label]) => (
            <button
              key={id}
              type="button"
              role="tab"
              aria-selected={statusFilter === id}
              onClick={() => setStatusFilter(id)}
              className={cn(
                "rounded-md border px-2.5 py-1 text-[0.6875rem] font-medium transition-colors",
                statusFilter === id
                  ? "border-accent-brand/80 bg-accent-active text-bright"
                  : "border-border/60 bg-surface text-muted-foreground hover:bg-hover hover:text-bright",
              )}
            >
              {label}
            </button>
          ))}
        </div>
      </div>

      {/* Domain filter pills */}
      <div className="flex flex-wrap items-center gap-1.5" aria-label="Integration domain filters">
        <button
          type="button"
          onClick={() => setDomainFilter("all")}
          className={cn(
            "rounded-full border px-2.5 py-0.5 text-[0.6875rem] transition-colors",
            domainFilter === "all"
              ? "border-accent-brand bg-accent-active font-semibold text-bright"
              : "border-border/60 bg-deep text-muted-foreground hover:text-bright",
          )}
        >
          All Domains
        </button>
        {INTEGRATION_DOMAINS.map((dom) => (
          <button
            key={dom.id}
            type="button"
            onClick={() => setDomainFilter(dom.id)}
            className={cn(
              "rounded-full border px-2.5 py-0.5 text-[0.6875rem] transition-colors",
              domainFilter === dom.id
                ? "border-accent-brand bg-accent-active font-semibold text-bright"
                : "border-border/60 bg-deep text-muted-foreground hover:text-bright",
            )}
          >
            {dom.label}
          </button>
        ))}
      </div>

      {/* 3-column card grid */}
      {filtered.length === 0 ? (
        <Card className="border-dashed border-border/70 p-6 text-center text-xs text-muted-foreground">
          No integrations match the active filter.
        </Card>
      ) : (
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-3">
          {filtered.map((item) => (
            <Card
              key={item.descriptor.id}
              data-testid={`integration-card-${item.descriptor.id}`}
              className={cn(
                "sl-card flex flex-col justify-between gap-3 border-border/60 bg-card p-3.5 transition-colors hover:border-border-strong",
                !item.enabled && "opacity-75 bg-card/60",
              )}
            >
              <div className="space-y-1.5">
                <div className="flex items-start justify-between gap-2">
                  <div className="min-w-0">
                    <div className="truncate text-xs font-semibold text-bright">
                      {item.descriptor.label}
                    </div>
                    <div className="mt-1 flex flex-wrap items-center gap-1">
                      <Badge variant="secondary" className="text-[0.59375rem]">
                        {domainLabel(item.descriptor.domain)}
                      </Badge>
                      <Badge variant={item.enabled ? "cyan" : "secondary"} className="font-mono text-[0.59375rem]">
                        {item.toolCount > 0 ? `${item.toolCount} AI tools` : "Sync / Notify"}
                      </Badge>
                    </div>
                  </div>
                  <div className="flex shrink-0 items-center gap-2">
                    <span
                      className="inline-flex items-center gap-1 text-[0.65625rem] font-medium text-muted-foreground"
                      title={item.healthDetail || item.statusLabel}
                    >
                      <span
                        className={cn("h-2 w-2 rounded-full", statusDotClass(item.status))}
                        aria-hidden="true"
                      />
                      <span>{item.statusLabel}</span>
                    </span>
                    <Switch
                      aria-label={`Enable ${item.descriptor.label}`}
                      checked={item.enabled}
                      disabled={saving}
                      onCheckedChange={(checked) =>
                        void onToggleIntegrationEnabled?.(item.descriptor.id, checked)
                      }
                    />
                  </div>
                </div>

                <p className="line-clamp-2 text-[0.6875rem] leading-relaxed text-muted-foreground">
                  {item.descriptor.description}
                </p>
              </div>

              <div className="flex items-center justify-between border-t border-border/35 pt-2.5">
                <span className="font-mono text-[0.625rem] text-dim">
                  {!item.enabled
                    ? "Settings hidden"
                    : item.configuredCount > 0
                      ? `${item.configuredCount} configured${item.configuredSecrets > 0 ? ` · ${item.configuredSecrets} key${item.configuredSecrets === 1 ? "" : "s"}` : ""}`
                      : "Needs setup"}
                </span>
                <Button
                  type="button"
                  variant={item.enabled ? "secondary" : "outline"}
                  size="xs"
                  onClick={() => onSelectIntegration(item.descriptor.id)}
                >
                  <Settings2 className="h-3 w-3" aria-hidden="true" />
                  {item.enabled ? "Configure" : "Open"}
                </Button>
              </div>
            </Card>
          ))}
        </div>
      )}
    </div>
  );
}
