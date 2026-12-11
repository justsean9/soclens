import { useMemo, useState } from "react";
import { ArrowLeft, RefreshCw, Search, Settings2 } from "lucide-react";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Card } from "../../components/ui/card";
import { Input } from "../../components/ui/input";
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
import { DangerZoneCard } from "./DangerZoneCard";
import { NotificationTargetsTestBar } from "./NotificationTargetsTestBar";
import { SalesforceInstancesEditor } from "./SalesforceInstancesEditor";
import { WebhookTargetsAndRulesEditor } from "./WebhookTargetsAndRulesEditor";
import {
  domainLabel,
  INTEGRATION_DOMAINS,
  resolveIntegrationDescriptors,
  summarizeIntegration,
  type IntegrationDomainId,
  type IntegrationStatusKind,
} from "./integrationCatalog";
import { SettingsCategoryPanel } from "./SettingsCategoryPanel";

type StatusFilter = "all" | IntegrationStatusKind;

interface IntegrationsHubProps {
  data: StructuredSettingsPayload;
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
  onTestHealth: () => void;
  onChangeDraft: (key: string, value: string) => void;
  onClearKey: (key: string) => void;
  onSaveStructured: () => Promise<void>;
  onResetCategory: (categoryId: string) => Promise<void>;
  onAppliedBootstrap: (next: BootstrapState, message: string) => Promise<void>;
  onSelectTheme: (id: string) => void;
  onSaveDesktopPrefs: (prefs: AppPreferences) => Promise<void>;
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

  const summaries = useMemo(() => {
    const descriptors = resolveIntegrationDescriptors(data.categories);
    return descriptors.map((desc) => summarizeIntegration(desc, data.settings, healthCards));
  }, [data.categories, data.settings, healthCards]);

  const counts = useMemo(() => {
    let connected = 0;
    let attention = 0;
    let notConfigured = 0;
    for (const s of summaries) {
      if (s.status === "connected") connected += 1;
      else if (s.status === "attention") attention += 1;
      else notConfigured += 1;
    }
    return { all: summaries.length, connected, attention, notConfigured };
  }, [summaries]);

  const filtered = useMemo(() => {
    const q = hubQuery.trim().toLowerCase();
    return summaries.filter((item) => {
      if (statusFilter !== "all" && item.status !== statusFilter) return false;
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
    const title = activeSummary?.descriptor.label ?? selectedIntegrationId;

    return (
      <div className="space-y-4" data-testid={`integration-detail-${selectedIntegrationId}`}>
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Button
              type="button"
              variant="ghost"
              size="xs"
              onClick={() => onSelectIntegration(null)}
            >
              <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" />
              Integrations
            </Button>
            <span className="text-xs text-dim">/</span>
            <h3 className="text-sm font-semibold text-bright">{title}</h3>
            {activeSummary && (
              <Badge variant="secondary" className="text-[10px]">
                {domainLabel(activeSummary.descriptor.domain)}
              </Badge>
            )}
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
            {healthLoading ? "Testing..." : "Test Connection"}
          </Button>
        </div>

        <SettingsCategoryPanel
          data={data}
          selectedCat={selectedIntegrationId}
          searchQuery=""
          draft={draft}
          clearKeys={clearKeys}
          showSecrets={showSecrets}
          showTechnicalKeys={showTechnicalKeys}
          hideInlineActions
          saving={saving}
          allowLocked={allowLocked}
          healthCards={healthCards}
          healthLoading={healthLoading}
          onTestHealth={onTestHealth}
          activeThemeId={activeThemeId}
          preferences={preferences}
          policy={policy}
          branding={branding}
          settings={settings}
          onChangeDraft={onChangeDraft}
          onClearKey={onClearKey}
          onSaveStructured={onSaveStructured}
          onResetCategory={() => onResetCategory(selectedIntegrationId)}
          onAppliedBootstrap={onAppliedBootstrap}
          onSelectTheme={onSelectTheme}
          onSaveDesktopPrefs={onSaveDesktopPrefs}
          onBootstrapUpdated={onBootstrapUpdated}
          onSettingsUpdated={onSettingsUpdated}
          onNavigateNetworkPki={onNavigateNetworkPki}
          onStatus={onStatus}
        />

        {selectedIntegrationId === "salesforce" && (
          <SalesforceInstancesEditor
            targetProfile={data.target_profile}
            onAppliedBootstrap={onAppliedBootstrap}
            onStatus={onStatus}
          />
        )}

        {selectedIntegrationId === "webhooks" && (
          <WebhookTargetsAndRulesEditor
            targetProfile={data.target_profile}
            onAppliedBootstrap={onAppliedBootstrap}
            onStatus={onStatus}
          />
        )}

        {(selectedIntegrationId === "slack" ||
          selectedIntegrationId === "teams" ||
          selectedIntegrationId === "xmatters") && (
          <NotificationTargetsTestBar platform={selectedIntegrationId} />
        )}

        <DangerZoneCard
          actions={[
            {
              id: `reset-${selectedIntegrationId}`,
              title: `Reset ${title} configuration`,
              description:
                "Clear all unlocked local profile values for this integration. Admin-locked database policies are untouched.",
              buttonLabel: "Reset Integration",
              confirmTitle: `Reset ${title}?`,
              confirmBody: `This clears all unlocked local settings stored under ${title} for profile "${data.target_profile}".`,
              disabled: saving,
              onConfirm: () => onResetCategory(selectedIntegrationId),
            },
          ]}
        />
      </div>
    );
  }

  return (
    <div className="space-y-4" data-testid="integrations-hub">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h3 className="text-sm font-semibold text-bright">Integrations Hub</h3>
          <p className="text-xs text-muted-foreground">
            Connect SIEM, EDR, Email, ITSM, Threat Intelligence, Cloud, and OSINT platforms.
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
              ["connected", `Connected (${counts.connected})`],
              ["attention", `Needs Attention (${counts.attention})`],
              ["not_configured", `Not Configured (${counts.notConfigured})`],
            ] as const
          ).map(([id, label]) => (
            <button
              key={id}
              type="button"
              role="tab"
              aria-selected={statusFilter === id}
              onClick={() => setStatusFilter(id)}
              className={cn(
                "rounded-md border px-2.5 py-1 text-[11px] font-medium transition-colors",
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
            "rounded-full border px-2.5 py-0.5 text-[11px] transition-colors",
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
              "rounded-full border px-2.5 py-0.5 text-[11px] transition-colors",
              domainFilter === dom.id
                ? "border-accent-brand bg-accent-active font-semibold text-bright"
                : "border-border/60 bg-deep text-muted-foreground hover:text-bright",
            )}
          >
            {dom.label}
          </button>
        ))}
      </div>

      {/* 3-column Datadog/Linear-style card grid */}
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
              className="sl-card flex flex-col justify-between gap-3 border-border/60 bg-card p-3.5 transition-colors hover:border-border-strong"
            >
              <div className="space-y-1.5">
                <div className="flex items-start justify-between gap-2">
                  <div className="min-w-0">
                    <div className="truncate text-xs font-semibold text-bright">
                      {item.descriptor.label}
                    </div>
                    <Badge variant="secondary" className="mt-1 text-[9.5px]">
                      {domainLabel(item.descriptor.domain)}
                    </Badge>
                  </div>
                  <span
                    className="inline-flex shrink-0 items-center gap-1.5 text-[10.5px] font-medium text-muted-foreground"
                    title={item.healthDetail || item.statusLabel}
                  >
                    <span
                      className={cn("h-2 w-2 rounded-full", statusDotClass(item.status))}
                      aria-hidden="true"
                    />
                    <span>{item.statusLabel}</span>
                  </span>
                </div>

                <p className="line-clamp-2 text-[11px] leading-relaxed text-muted-foreground">
                  {item.descriptor.description}
                </p>
              </div>

              <div className="flex items-center justify-between border-t border-border/35 pt-2.5">
                <span className="font-mono text-[10px] text-dim">
                  {item.configuredCount > 0
                    ? `${item.configuredCount} configured${item.configuredSecrets > 0 ? ` · ${item.configuredSecrets} key${item.configuredSecrets === 1 ? "" : "s"}` : ""}`
                    : "Not set up"}
                </span>
                <Button
                  type="button"
                  variant={item.status === "not_configured" ? "outline" : "secondary"}
                  size="xs"
                  onClick={() => onSelectIntegration(item.descriptor.id)}
                >
                  <Settings2 className="h-3 w-3" aria-hidden="true" />
                  {item.status === "not_configured" ? "Enable" : "Configure"}
                </Button>
              </div>
            </Card>
          ))}
        </div>
      )}
    </div>
  );
}
