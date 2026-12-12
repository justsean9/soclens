import { ShieldCheck } from "lucide-react";
import { Badge } from "../../components/ui/badge";
import { Card } from "../../components/ui/card";
import type { SettingsSectionId } from "../../lib/navigation";
import type {
  AIPolicyConfig,
  AppPreferences,
  BootstrapState,
  ConnectorHealthCard,
  ConnectorSettings,
  CustomProviderConfig,
  CustomThemeControls,
  Persona,
  ProviderDescriptor,
  StructuredSettingsPayload,
  UiBranding,
} from "../../types";
import { AdminBrandingPanel } from "../admin/AdminBrandingPanel";
import { AdminDbControlledSection } from "../admin/AdminDbControlledSection";
import { AdminDiagnosticsPanel } from "../admin/AdminDiagnosticsPanel";
import { AiPolicyPanel } from "../admin/AiPolicyPanel";
import { PersonasPanel } from "../admin/PersonasPanel";
import { PluggableSourcesSection } from "../admin/PluggableSourcesSection";
import { AiSettingsSection } from "./AiSettingsSection";
import { AppearanceSection } from "./AppearanceSection";
import { DatabaseSettingsSection } from "./DatabaseSettingsSection";
import { ALL_INTEGRATION_IDS, resolveEnabledIntegrations } from "./integrationCatalog";
import { IntegrationsHub } from "./IntegrationsHub";
import { PamSecretManagerSection } from "./PamSecretManagerSection";
import { PersonalVaultPanel, ProfileIdentityPanel } from "./PersonalIdentityVault";
import {
  ConnectedServicesSummary,
  NotificationsChatPanel,
  ProfilesStoragePanel,
} from "./PersonalWorkspaceSections";
import { SettingsCategoryPanel } from "./SettingsCategoryPanel";

interface SettingsSectionRouterProps {
  data: StructuredSettingsPayload;
  bootstrap?: BootstrapState;
  isAdmin: boolean;
  selectedSection: SettingsSectionId;
  selectedIntegrationId: string | null;
  searchQuery: string;
  draft: Record<string, string>;
  clearKeys: string[];
  showSecrets: boolean;
  showTechnicalKeys: boolean;
  saving: boolean;
  rehydrating: boolean;
  healthCards: ConnectorHealthCard[];
  healthLoading: boolean;
  activeThemeId: string;
  themeControls?: CustomThemeControls;
  preferences: AppPreferences;
  policy: AIPolicyConfig;
  branding: UiBranding;
  settings: ConnectorSettings;
  personas: Persona[];
  providers: ProviderDescriptor[];
  uiZoom?: number;
  textScale?: number;
  onRequestNavigate: (section: SettingsSectionId, integrationId?: string | null) => void;
  onToggleIntegrationEnabled?: (integrationId: string, enabled: boolean) => Promise<void>;
  onChangeDraft: (key: string, value: string) => void;
  onClearKey: (key: string) => void;
  onSaveStructured: () => Promise<boolean>;
  onResetCategory: (categoryId: string) => Promise<void>;
  onResetPersonalOverrides: () => Promise<void>;
  onAppliedBootstrap: (next: BootstrapState, message: string) => Promise<void>;
  onSelectTheme: (id: string) => void;
  onChangeUiZoom?: (zoom: number) => void;
  onChangeTextScale?: (scale: number) => void;
  onResetDisplayScale?: () => void;
  onSaveDesktopPrefs: (prefs: AppPreferences) => Promise<void>;
  onBootstrapUpdated?: (next: BootstrapState) => void;
  onSettingsUpdated: () => Promise<void>;
  onRefreshPersonas?: () => Promise<void>;
  onSaveCustomProvider?: (config: CustomProviderConfig) => Promise<ProviderDescriptor | null>;
  onDeleteCustomProvider?: (providerId: string) => Promise<boolean | void>;
  onSwitchOrCreateProfile: (name: string) => Promise<void>;
  onRehydrate: () => Promise<void>;
  onImportPath: (path: string) => Promise<void>;
  onOpenPamModal: () => void;
  onTestHealth: () => void;
  onStatus: (msg: string) => void;
}

export function SettingsSectionRouter({
  data,
  bootstrap,
  isAdmin,
  selectedSection,
  selectedIntegrationId,
  searchQuery,
  draft,
  clearKeys,
  showSecrets,
  showTechnicalKeys,
  saving,
  rehydrating,
  healthCards,
  healthLoading,
  activeThemeId,
  themeControls,
  preferences,
  policy,
  branding,
  settings,
  personas,
  providers,
  uiZoom,
  textScale,
  onRequestNavigate,
  onToggleIntegrationEnabled,
  onChangeDraft,
  onClearKey,
  onSaveStructured,
  onResetCategory,
  onResetPersonalOverrides,
  onAppliedBootstrap,
  onSelectTheme,
  onChangeUiZoom,
  onChangeTextScale,
  onResetDisplayScale,
  onSaveDesktopPrefs,
  onBootstrapUpdated,
  onSettingsUpdated,
  onRefreshPersonas,
  onSaveCustomProvider,
  onDeleteCustomProvider,
  onSwitchOrCreateProfile,
  onRehydrate,
  onImportPath,
  onOpenPamModal,
  onTestHealth,
  onStatus,
}: SettingsSectionRouterProps) {
  const effectiveSearch = searchQuery.trim();
  const enabledIntegrations = resolveEnabledIntegrations(data, draft);
  const saveNoReturn = async () => {
    await onSaveStructured();
  };

  if (effectiveSearch) {
    const visibleSearchSettings = {
      ...data,
      settings: data.settings.filter((s) => {
        if (!isAdmin && (s.privileged || s.scope === "admin")) return false;
        if (ALL_INTEGRATION_IDS.has(s.category) && !enabledIntegrations.has(s.category)) return false;
        return true;
      }),
    };
    return (
      <SettingsCategoryPanel
        data={visibleSearchSettings}
        selectedCat="workspace"
        searchQuery={effectiveSearch}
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
        onSaveStructured={saveNoReturn}
        onResetCategory={() => onResetCategory("workspace")}
        onAppliedBootstrap={onAppliedBootstrap}
        onSelectTheme={onSelectTheme}
        onSaveDesktopPrefs={onSaveDesktopPrefs}
        onBootstrapUpdated={onBootstrapUpdated}
        onSettingsUpdated={onSettingsUpdated}
        onNavigateNetworkPki={isAdmin ? () => onRequestNavigate("network") : undefined}
        onStatus={onStatus}
      />
    );
  }

  switch (selectedSection) {
    case "profile":
      return (
        <ProfileIdentityPanel
          preferences={preferences}
          settings={settings}
          draft={draft}
          settingItems={data.settings}
          targetProfile={data.target_profile}
          allowLocked={isAdmin}
          enabledIntegrations={enabledIntegrations}
          onChangeDraft={onChangeDraft}
          onSaveDesktopPrefs={onSaveDesktopPrefs}
          onAppliedBootstrap={onAppliedBootstrap}
          onStatus={onStatus}
        />
      );
    case "personal_vault":
      return (
        <PersonalVaultPanel
          preferences={preferences}
          settings={settings}
          policy={policy}
          branding={branding}
          settingItems={data.settings}
          userCredentials={data.user_credentials ?? []}
          enabledIntegrations={enabledIntegrations}
          onBootstrapUpdated={onBootstrapUpdated}
          onSettingsUpdated={onSettingsUpdated}
          onOpenPamModal={onOpenPamModal}
          onStatus={onStatus}
        />
      );
    case "appearance":
      return (
        <AppearanceSection
          activeThemeId={activeThemeId}
          isAdmin={isAdmin}
          themeControls={themeControls}
          preferences={preferences}
          uiZoom={uiZoom}
          textScale={textScale}
          onSelectTheme={onSelectTheme}
          onChangeUiZoom={onChangeUiZoom}
          onChangeTextScale={onChangeTextScale}
          onResetDisplayScale={onResetDisplayScale}
          onSaveDesktopPrefs={onSaveDesktopPrefs}
        />
      );
    case "notifications":
      return (
        <NotificationsChatPanel
          preferences={preferences}
          onSaveDesktopPrefs={onSaveDesktopPrefs}
        />
      );
    case "workflow":
      return (
        <SettingsCategoryPanel
          data={data}
          selectedCat="workspace"
          searchQuery=""
          draft={draft}
          clearKeys={clearKeys}
          showSecrets={showSecrets}
          showTechnicalKeys={showTechnicalKeys}
          hideInlineActions
          saving={saving}
          allowLocked={isAdmin}
          activeThemeId={activeThemeId}
          preferences={preferences}
          policy={policy}
          branding={branding}
          settings={settings}
          onChangeDraft={onChangeDraft}
          onClearKey={onClearKey}
          onSaveStructured={saveNoReturn}
          onResetCategory={() => onResetCategory("workspace")}
          onAppliedBootstrap={onAppliedBootstrap}
          onSelectTheme={onSelectTheme}
          onSaveDesktopPrefs={onSaveDesktopPrefs}
          onBootstrapUpdated={onBootstrapUpdated}
          onSettingsUpdated={onSettingsUpdated}
          onStatus={onStatus}
        />
      );
    case "connected_services":
      return (
        <ConnectedServicesSummary
          data={data}
          healthCards={healthCards}
          draft={draft}
          isAdmin={isAdmin}
          enabledIntegrations={enabledIntegrations}
          onChangeDraft={onChangeDraft}
          onOpenIntegrationsHub={isAdmin ? () => onRequestNavigate("integrations", null) : undefined}
        />
      );
    case "profiles":
      return (
        <ProfilesStoragePanel
          data={data}
          isAdmin={isAdmin}
          rehydrating={rehydrating}
          saving={saving}
          onSwitchProfile={onSwitchOrCreateProfile}
          onCreateProfile={onSwitchOrCreateProfile}
          onRehydrate={onRehydrate}
          onImportPath={onImportPath}
          onResetCurrentProfileOverrides={onResetPersonalOverrides}
        />
      );
    case "integrations":
      return isAdmin ? (
        <IntegrationsHub
          data={data}
          bootstrap={bootstrap}
          selectedIntegrationId={selectedIntegrationId}
          draft={draft}
          clearKeys={clearKeys}
          showSecrets={showSecrets}
          showTechnicalKeys={showTechnicalKeys}
          saving={saving}
          allowLocked={isAdmin}
          healthCards={healthCards}
          healthLoading={healthLoading}
          activeThemeId={activeThemeId}
          preferences={preferences}
          policy={policy}
          branding={branding}
          settings={settings}
          onSelectIntegration={(id) => onRequestNavigate("integrations", id)}
          onToggleIntegrationEnabled={
            onToggleIntegrationEnabled ?? (async () => {})
          }
          onTestHealth={onTestHealth}
          onChangeDraft={onChangeDraft}
          onClearKey={onClearKey}
          onSaveStructured={saveNoReturn}
          onResetCategory={onResetCategory}
          onAppliedBootstrap={onAppliedBootstrap}
          onSelectTheme={onSelectTheme}
          onSaveDesktopPrefs={onSaveDesktopPrefs}
          onBootstrapUpdated={onBootstrapUpdated}
          onSettingsUpdated={onSettingsUpdated}
          onNavigateNetworkPki={() => onRequestNavigate("network")}
          onStatus={onStatus}
        />
      ) : null;
    case "ai_policy":
      return isAdmin ? (
        <div className="space-y-4">
          <AiSettingsSection
            items={data.settings.filter((s) => s.category === "ai")}
            draft={draft}
            showSecrets={showSecrets}
            allowLocked={isAdmin}
            onChange={onChangeDraft}
            onClearKey={onClearKey}
            onStatus={onStatus}
          />
          {bootstrap && onBootstrapUpdated && (
            <AiPolicyPanel
              bootstrap={bootstrap}
              onBootstrapUpdated={onBootstrapUpdated}
              onOpenIntegrationsHub={() => onRequestNavigate("integrations", null)}
              onStatus={onStatus}
            />
          )}
        </div>
      ) : null;
    case "database":
      return isAdmin ? (
        <DatabaseSettingsSection
          items={data.settings.filter((s) => s.category === "database")}
          draft={draft}
          targetProfile={data.target_profile}
          clearKeys={clearKeys}
          allowLocked={isAdmin}
          onChange={onChangeDraft}
          onClearKey={onClearKey}
          onApplied={onAppliedBootstrap}
          onStatus={onStatus}
        />
      ) : null;
    case "network":
      return isAdmin ? (
        <div className="space-y-4">
          <Card className="flex items-center justify-between gap-3 border-ok/35 bg-ok-bg/35 p-4 text-xs">
            <div className="flex items-center gap-2">
              <ShieldCheck className="h-4 w-4 text-ok-bright" aria-hidden="true" />
              <div>
                <strong className="text-bright">TLS Verification: Always Enforced</strong>
                <p className="text-[11px] text-muted-foreground">
                  SOCLens enforces TLS 1.2+ certificate validation on every outbound connector.
                  Configure a PEM CA bundle below for internal or self-signed PKI.
                </p>
              </div>
            </div>
            <Badge variant="ok">TLS 1.2+</Badge>
          </Card>
          <SettingsCategoryPanel
            data={data}
            selectedCat="network"
            searchQuery=""
            draft={draft}
            clearKeys={clearKeys}
            showSecrets={showSecrets}
            showTechnicalKeys={showTechnicalKeys}
            hideInlineActions
            saving={saving}
            allowLocked={isAdmin}
            activeThemeId={activeThemeId}
            preferences={preferences}
            policy={policy}
            branding={branding}
            settings={settings}
            onChangeDraft={onChangeDraft}
            onClearKey={onClearKey}
            onSaveStructured={saveNoReturn}
            onResetCategory={() => onResetCategory("network")}
            onAppliedBootstrap={onAppliedBootstrap}
            onSelectTheme={onSelectTheme}
            onSaveDesktopPrefs={onSaveDesktopPrefs}
            onBootstrapUpdated={onBootstrapUpdated}
            onSettingsUpdated={onSettingsUpdated}
            onStatus={onStatus}
          />
        </div>
      ) : null;
    case "secret_manager":
      return isAdmin ? (
        <PamSecretManagerSection
          allSettings={data.settings}
          draft={draft}
          clearKeys={clearKeys}
          showSecrets={showSecrets}
          showTechnicalKeys={showTechnicalKeys}
          allowLocked={isAdmin}
          onChangeDraft={onChangeDraft}
          onClearKey={onClearKey}
          onOpenPamModal={onOpenPamModal}
        />
      ) : null;
    case "admin_locks":
      return isAdmin ? (
        <div className="space-y-4">
          <AdminDbControlledSection
            backend={bootstrap?.active_workspace.backend ?? "sqlite"}
            targetProfile={data.target_profile}
            settingSpecs={data.settings}
            enabledIntegrations={enabledIntegrations}
            onChanged={async (msg) => {
              await onRehydrate();
              onStatus(msg);
            }}
            onStatus={onStatus}
          />
          <PluggableSourcesSection
            providers={providers}
            onSaveCustomProvider={onSaveCustomProvider}
            onDeleteCustomProvider={onDeleteCustomProvider}
            onStatus={onStatus}
          />
        </div>
      ) : null;
    case "branding":
      return isAdmin && bootstrap && onBootstrapUpdated ? (
        <AdminBrandingPanel
          bootstrap={bootstrap}
          activeThemeId={activeThemeId}
          onSelectTheme={onSelectTheme}
          onBootstrapUpdated={onBootstrapUpdated}
          onStatus={onStatus}
        />
      ) : null;
    case "personas":
      return isAdmin && onRefreshPersonas ? (
        <PersonasPanel
          personas={personas}
          onRefreshPersonas={onRefreshPersonas}
          onStatus={onStatus}
        />
      ) : null;
    case "diagnostics":
      return isAdmin && bootstrap ? (
        <AdminDiagnosticsPanel
          bootstrap={bootstrap}
          onRefresh={onSettingsUpdated}
          onStatus={onStatus}
        />
      ) : null;
    default:
      return null;
  }
}
