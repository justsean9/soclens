import { ArrowRight, Blocks, SearchX } from "lucide-react";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Card } from "../../components/ui/card";
import type { SettingsSectionId } from "../../lib/navigation";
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
  ALL_INTEGRATION_IDS,
  domainLabel,
  resolveEnabledIntegrations,
  resolveIntegrationDescriptors,
  summarizeIntegration,
} from "./integrationCatalog";
import { SettingsCategoryPanel } from "./SettingsCategoryPanel";
import { ADMIN_NAV_ITEMS, PERSONAL_NAV_ITEMS } from "./SettingsSidebar";

interface SettingsSearchResultsProps {
  query: string;
  data: StructuredSettingsPayload;
  isAdmin: boolean;
  draft: Record<string, string>;
  clearKeys: string[];
  showSecrets: boolean;
  showTechnicalKeys: boolean;
  saving: boolean;
  healthCards: ConnectorHealthCard[];
  healthLoading: boolean;
  activeThemeId: string;
  preferences: AppPreferences;
  policy: AIPolicyConfig;
  branding: UiBranding;
  settings: ConnectorSettings;
  onClearSearch: () => void;
  onNavigate: (section: SettingsSectionId, integrationId?: string | null) => void;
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
  onStatus: (msg: string) => void;
}

export function SettingsSearchResults({
  query,
  data,
  isAdmin,
  draft,
  clearKeys,
  showSecrets,
  showTechnicalKeys,
  saving,
  healthCards,
  healthLoading,
  activeThemeId,
  preferences,
  policy,
  branding,
  settings,
  onClearSearch,
  onNavigate,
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
  onStatus,
}: SettingsSearchResultsProps) {
  const q = query.trim().toLowerCase();
  const enabledIntegrations = resolveEnabledIntegrations(data, draft);

  const sectionPool = isAdmin
    ? [...PERSONAL_NAV_ITEMS.map((item) => ({ ...item, admin: false })), ...ADMIN_NAV_ITEMS.map((item) => ({ ...item, admin: true }))]
    : PERSONAL_NAV_ITEMS.map((item) => ({ ...item, admin: false }));

  const matchingSections = sectionPool.filter(
    (s) =>
      s.label.toLowerCase().includes(q) ||
      s.description.toLowerCase().includes(q) ||
      s.keywords.toLowerCase().includes(q) ||
      s.id.toLowerCase().includes(q),
  );

  const matchingIntegrations = isAdmin
    ? resolveIntegrationDescriptors(data.categories)
        .map((desc) => summarizeIntegration(desc, data.settings, healthCards, enabledIntegrations))
        .filter(
          (item) =>
            item.descriptor.label.toLowerCase().includes(q) ||
            item.descriptor.id.toLowerCase().includes(q) ||
            item.descriptor.description.toLowerCase().includes(q) ||
            domainLabel(item.descriptor.domain).toLowerCase().includes(q),
        )
    : [];

  const visibleSearchSettings = {
    ...data,
    settings: data.settings.filter((s) => {
      if (!isAdmin && (s.privileged || s.scope === "admin")) return false;
      if (ALL_INTEGRATION_IDS.has(s.category) && !enabledIntegrations.has(s.category)) return false;
      return true;
    }),
  };

  const matchingFieldCount = visibleSearchSettings.settings.filter(
    (s) =>
      s.key.toLowerCase().includes(q) ||
      s.label.toLowerCase().includes(q) ||
      s.description.toLowerCase().includes(q) ||
      s.category.toLowerCase().includes(q),
  ).length;

  const nothingMatched =
    matchingSections.length === 0 &&
    matchingIntegrations.length === 0 &&
    matchingFieldCount === 0;

  if (nothingMatched) {
    return (
      <Card className="sl-card flex flex-col items-center justify-center gap-2.5 border-dashed border-border/70 p-8 text-center">
        <SearchX className="h-6 w-6 text-dim" aria-hidden="true" />
        <div className="space-y-1">
          <div className="text-xs font-semibold text-bright">No settings matched &ldquo;{query.trim()}&rdquo;</div>
          <p className="text-[0.6875rem] text-muted-foreground">
            Try searching by section name, theme, connector, or setting key.
          </p>
        </div>
        <Button type="button" variant="outline" size="xs" onClick={onClearSearch}>
          Clear search
        </Button>
      </Card>
    );
  }

  return (
    <div className="space-y-4" data-testid="settings-search-results">
      {matchingSections.length > 0 && (
        <Card className="sl-card space-y-2.5 border-border/60 bg-card p-4">
          <div className="flex items-center justify-between border-b border-border/45 pb-2">
            <strong className="text-xs text-bright">
              Matching Sections ({matchingSections.length})
            </strong>
          </div>
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
            {matchingSections.map((sec) => {
              const Icon = sec.icon;
              return (
                <button
                  key={sec.id}
                  type="button"
                  onClick={() => onNavigate(sec.id, null)}
                  className="flex items-center justify-between gap-2 rounded-md border border-border/55 bg-surface/70 px-3 py-2 text-left transition-colors hover:border-border-strong hover:bg-hover"
                >
                  <div className="min-w-0">
                    <div className="flex items-center gap-1.5 text-xs font-semibold text-bright">
                      <Icon className="h-3.5 w-3.5 shrink-0 text-accent-bright" aria-hidden="true" />
                      <span className="truncate">{sec.label}</span>
                      {sec.admin && (
                        <Badge variant="cyan" className="px-1 py-0 text-[0.5625rem]">
                          Admin
                        </Badge>
                      )}
                    </div>
                    <p className="mt-0.5 truncate text-[0.6875rem] text-muted-foreground">
                      {sec.description}
                    </p>
                  </div>
                  <ArrowRight className="h-3.5 w-3.5 shrink-0 text-dim" aria-hidden="true" />
                </button>
              );
            })}
          </div>
        </Card>
      )}

      {matchingIntegrations.length > 0 && (
        <Card className="sl-card space-y-2.5 border-border/60 bg-card p-4">
          <div className="flex items-center justify-between border-b border-border/45 pb-2">
            <strong className="flex items-center gap-1.5 text-xs text-bright">
              <Blocks className="h-3.5 w-3.5 text-cyan-bright" aria-hidden="true" />
              Matching Integrations ({matchingIntegrations.length})
            </strong>
          </div>
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
            {matchingIntegrations.map((item) => (
              <button
                key={item.descriptor.id}
                type="button"
                onClick={() => onNavigate("integrations", item.descriptor.id)}
                className="flex items-center justify-between gap-2 rounded-md border border-border/55 bg-surface/70 px-3 py-2 text-left transition-colors hover:border-border-strong hover:bg-hover"
              >
                <div className="min-w-0">
                  <div className="flex items-center gap-1.5 text-xs font-semibold text-bright">
                    <span
                      className={cn(
                        "h-2 w-2 shrink-0 rounded-full",
                        item.status === "connected"
                          ? "bg-ok-bright"
                          : item.status === "attention"
                            ? "bg-warn-bright"
                            : "bg-dim",
                      )}
                      aria-hidden="true"
                    />
                    <span className="truncate">{item.descriptor.label}</span>
                  </div>
                  <p className="mt-0.5 truncate text-[0.6875rem] text-muted-foreground">
                    {domainLabel(item.descriptor.domain)} · {item.statusLabel}
                  </p>
                </div>
                <Badge variant={item.enabled ? "ok" : "secondary"} className="shrink-0 text-[0.59375rem]">
                  {item.enabled ? "Enabled" : "Disabled"}
                </Badge>
              </button>
            ))}
          </div>
        </Card>
      )}

      {matchingFieldCount > 0 && (
        <SettingsCategoryPanel
          data={visibleSearchSettings}
          selectedCat="workspace"
          searchQuery={query.trim()}
          hiddenKeys={
            data.settings.some((s) => s.key === "rf_llm_base_url" && s.configured)
              ? []
              : ["rf_llm_base_url"]
          }
          draft={draft}
          clearKeys={clearKeys}
          showSecrets={showSecrets}
          showTechnicalKeys={showTechnicalKeys}
          hideInlineActions
          saving={saving}
          allowLocked={isAdmin}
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
          onResetCategory={() => onResetCategory("workspace")}
          onAppliedBootstrap={onAppliedBootstrap}
          onSelectTheme={onSelectTheme}
          onSaveDesktopPrefs={onSaveDesktopPrefs}
          onBootstrapUpdated={onBootstrapUpdated}
          onSettingsUpdated={onSettingsUpdated}
          onNavigateNetworkPki={isAdmin ? () => onNavigate("network", null) : undefined}
          onStatus={onStatus}
        />
      )}
    </div>
  );
}
