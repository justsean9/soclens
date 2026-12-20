import { useEffect, useMemo, useState } from "react";
import { AlertTriangle, KeyRound, Lock, ShieldCheck } from "lucide-react";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Card } from "../../components/ui/card";
import { soclensApi } from "../../ipc/client";
import { resolveGlobalAllowInsecureCerts, computeKeyReadiness } from "../../lib/settingsUtils";
import type { SettingsSectionId } from "../../lib/navigation";
import type {
  AIPolicyConfig,
  AppPreferences,
  AuthStatusPayload,
  BootstrapState,
  ConnectorHealthCard,
  ConnectorSettings,
  CustomProviderConfig,
  ThemeAppearanceControls,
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
import { ProviderFieldMappingsSection } from "../admin/ProviderFieldMappingsSection";
import { RoleAccessManagementCard } from "../admin/RoleAccessManagementCard";
import { RoleElevationModal } from "../auth/RoleElevationModal";
import { ForensicLogsView } from "../ForensicLogsView";
import { AiSettingsSection } from "./AiSettingsSection";
import { AppearanceSection } from "./AppearanceSection";
import { AppStatusSection } from "./AppStatusSection";
import { DatabaseSettingsSection } from "./DatabaseSettingsSection";
import { resolveEnabledIntegrations } from "./integrationCatalog";
import { IntegrationsHub } from "./IntegrationsHub";
import { KeybindingsSettingsSection } from "./KeybindingsSettingsSection";
import { PamSecretManagerSection } from "./PamSecretManagerSection";
import {
  PersonalVaultPanel,
  ProfileIdentityPanel,
  type SectionSaveActions,
} from "./PersonalIdentityVault";
import {
  ConnectedServicesSummary,
  NotificationsChatPanel,
  ProfilesStoragePanel,
} from "./PersonalWorkspaceSections";
import { SettingsCategoryPanel } from "./SettingsCategoryPanel";
import { SettingsGroup, SettingsRow } from "./SettingsLayoutPrimitives";
import { SettingsSearchResults } from "./SettingsSearchResults";

function AdminAccessRequiredCard({
  onElevated,
}: {
  onElevated?: () => Promise<void> | void;
}) {
  const [adminPasswordConfigured, setAdminPasswordConfigured] = useState(false);
  const [authStatus, setAuthStatus] = useState<AuthStatusPayload | null>(null);
  const [modalOpen, setModalOpen] = useState(false);

  useEffect(() => {
    let cancelled = false;
    void Promise.all([
      soclensApi.getRoleElevationStatus().catch(() => null),
      soclensApi.getAuthStatus().catch(() => null),
    ]).then(([roleStatus, auth]) => {
      if (cancelled) return;
      const adminPolicy = roleStatus?.policies.find((p) => p.role_name === "admin");
      setAdminPasswordConfigured(Boolean(adminPolicy?.configured && adminPolicy?.enabled));
      if (auth) setAuthStatus(auth);
    });
    return () => {
      cancelled = true;
    };
  }, []);

  return (
    <Card
      className="mx-auto max-w-md space-y-3 border-border/60 bg-card p-6 text-center"
      data-testid="settings-admin-denied"
    >
      <Lock className="mx-auto h-5 w-5 text-warn-bright" aria-hidden="true" />
      <h3 className="text-sm font-bold text-bright">Administrator Privileges Required</h3>
      <p className="text-xs text-muted-foreground">
        Organization governance, AI policy, and connector administration are restricted to SOC
        administrators.
      </p>
      {adminPasswordConfigured && authStatus && (
        <div className="pt-1">
          <Button
            type="button"
            variant="cyan"
            size="sm"
            data-testid="settings-unlock-admin-btn"
            onClick={() => setModalOpen(true)}
            className="gap-1.5"
          >
            <KeyRound className="h-3.5 w-3.5" aria-hidden="true" />
            Unlock Admin Mode
          </Button>
          <RoleElevationModal
            open={modalOpen}
            initialTargetRole="admin"
            authStatus={authStatus}
            onClose={() => setModalOpen(false)}
            onElevated={async () => {
              await onElevated?.();
            }}
          />
        </div>
      )}
    </Card>
  );
}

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
  themeControls?: ThemeAppearanceControls;
  preferences: AppPreferences;
  policy: AIPolicyConfig;
  branding: UiBranding;
  settings: ConnectorSettings;
  personas: Persona[];
  providers: ProviderDescriptor[];
  uiZoom?: number;
  textScale?: number;
  logsRunFilter?: string;
  onClearLogsRunFilter?: () => void;
  onRequestNavigate: (section: SettingsSectionId, integrationId?: string | null) => void;
  onClearSearch: () => void;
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
  onSaveDesktopPrefs: (prefs: AppPreferences) => Promise<boolean | void>;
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
  onSectionDirtyChange?: (dirty: boolean, actions: SectionSaveActions) => void;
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
  logsRunFilter,
  onClearLogsRunFilter,
  onRequestNavigate,
  onClearSearch,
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
  onSectionDirtyChange,
  onStatus,
}: SettingsSectionRouterProps) {
  const effectiveSearch = searchQuery.trim();
  const enabledIntegrations = resolveEnabledIntegrations(data, draft);
  const aiItems = useMemo(
    () => data.settings.filter((s) => s.category === "ai"),
    [data.settings],
  );
  const saveNoReturn = async () => {
    await onSaveStructured();
  };

  if (effectiveSearch) {
    return (
      <SettingsSearchResults
        query={effectiveSearch}
        data={data}
        isAdmin={isAdmin}
        draft={draft}
        clearKeys={clearKeys}
        showSecrets={showSecrets}
        showTechnicalKeys={showTechnicalKeys}
        saving={saving}
        healthCards={healthCards}
        healthLoading={healthLoading}
        activeThemeId={activeThemeId}
        preferences={preferences}
        policy={policy}
        branding={branding}
        settings={settings}
        onClearSearch={onClearSearch}
        onNavigate={(section, integrationId) => {
          onClearSearch();
          onRequestNavigate(section, integrationId ?? null);
        }}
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
        onStatus={onStatus}
      />
    );
  }

  switch (selectedSection) {
    case "forensic_logs":
      return (
        <ForensicLogsView
          timezone={preferences.timezone}
          runIdFilter={logsRunFilter}
          onClearRunFilter={onClearLogsRunFilter}
        />
      );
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
          onDirtyStateChange={onSectionDirtyChange}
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
          showSecrets={showSecrets}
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
    case "keybindings":
      return <KeybindingsSettingsSection />;
    case "app_status": {
      const readiness = bootstrap
        ? computeKeyReadiness(bootstrap)
        : { keysReady: false, configuredSecretCount: 0, tooltip: "Settings status unavailable." };
      return (
        <AppStatusSection
          workspace={
            bootstrap?.active_workspace ?? {
              id: data.active_profile,
              name: data.active_profile,
              slug: data.active_profile,
              backend: data.db_backend === "postgres" ? "postgres" : "sqlite",
              description: "",
            }
          }
          keysConfigured={readiness.keysReady}
          configuredSecretsCount={readiness.configuredSecretCount}
          keysTooltip={readiness.tooltip}
          readOnlyToolCount={bootstrap?.read_only_tool_count}
          redactorActive={bootstrap?.redactor_active}
          encryptionSummary={data.encryption_summary}
          activeRunsCount={bootstrap?.active_runs?.length ?? 0}
          onNavigateVault={() => onRequestNavigate("personal_vault", null)}
        />
      );
    }
    case "workflow":
      return (
        <div className="space-y-4">
          <SettingsGroup title="Identity &amp; Timezone">
            <SettingsRow
              label="Timezone &amp; Analyst ID"
              description="Configured in Profile &amp; Identity so timestamps and audit attribution stay consistent."
            >
              <Button
                type="button"
                variant="outline"
                size="xs"
                onClick={() => onRequestNavigate("profile", null)}
              >
                Open Profile &amp; Identity →
              </Button>
            </SettingsRow>
          </SettingsGroup>
          <SettingsCategoryPanel
            data={data}
            selectedCat="workspace"
            searchQuery=""
            hiddenKeys={["soclens_timezone", "soclens_analyst_id"]}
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
        </div>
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
      ) : (
        <AdminAccessRequiredCard onElevated={onSettingsUpdated} />
      );
    case "ai_policy":
      return isAdmin ? (
        <div className="space-y-4">
          <AiSettingsSection
            items={aiItems}
            allSettings={data.settings}
            allowInsecureCerts={resolveGlobalAllowInsecureCerts(draft, data.settings, settings)}
            draft={draft}
            clearKeys={clearKeys}
            showSecrets={showSecrets}
            showTechnicalKeys={showTechnicalKeys}
            allowLocked={isAdmin}
            onChange={onChangeDraft}
            onClearKey={onClearKey}
            onNavigateNetworkPki={() => onRequestNavigate("network", null)}
            onStatus={onStatus}
          />
          {bootstrap && onBootstrapUpdated && (
            <AiPolicyPanel
              bootstrap={bootstrap}
              coordinatedSave
              onBootstrapUpdated={onBootstrapUpdated}
              onOpenIntegrationsHub={() => onRequestNavigate("integrations", null)}
              onDirtyStateChange={onSectionDirtyChange}
              onStatus={onStatus}
            />
          )}
        </div>
      ) : (
        <AdminAccessRequiredCard onElevated={onSettingsUpdated} />
      );
    case "database":
      return (
        <DatabaseSettingsSection
          items={data.settings.filter((s) => s.category === "database")}
          draft={draft}
          targetProfile={data.target_profile}
          activeProfile={data.active_profile}
          clearKeys={clearKeys}
          showTechnicalKeys={showTechnicalKeys}
          allowLocked={isAdmin}
          onChange={onChangeDraft}
          onClearKey={onClearKey}
          onApplied={onAppliedBootstrap}
          onDirtyStateChange={onSectionDirtyChange}
          onStatus={onStatus}
        />
      );
    case "role_access":
      return isAdmin && bootstrap ? (
        <RoleAccessManagementCard
          bootstrap={bootstrap}
          settings={settings}
          policy={policy}
          preferences={preferences}
          branding={branding}
          onBootstrapUpdated={onBootstrapUpdated}
          onStatus={onStatus}
        />
      ) : (
        <AdminAccessRequiredCard onElevated={onSettingsUpdated} />
      );
    case "network": {
      if (!isAdmin) {
        return <AdminAccessRequiredCard onElevated={onSettingsUpdated} />;
      }
      const globalAllowInsecureCerts = resolveGlobalAllowInsecureCerts(
        draft,
        data.settings,
        settings,
      );
      return (
        <div className="space-y-4">
          {globalAllowInsecureCerts ? (
            <Card className="flex items-center justify-between gap-3 border-warn/45 bg-warn-bg/35 p-4 text-xs">
              <div className="flex items-center gap-2">
                <AlertTriangle className="h-4 w-4 text-warn-bright" aria-hidden="true" />
                <div>
                  <strong className="text-bright">
                    Global TLS Verification: Bypassed (Insecure Certs Allowed)
                  </strong>
                  <p className="text-[0.6875rem] text-muted-foreground">
                    Certificate verification is disabled globally for outbound HTTPS connectors, AI
                    providers, OSINT feeds, PAM vaults, and PostgreSQL connections.
                  </p>
                </div>
              </div>
              <Badge variant="warn">Insecure Certs Allowed</Badge>
            </Card>
          ) : (
            <Card className="flex items-center justify-between gap-3 border-ok/35 bg-ok-bg/35 p-4 text-xs">
              <div className="flex items-center gap-2">
                <ShieldCheck className="h-4 w-4 text-ok-bright" aria-hidden="true" />
                <div>
                  <strong className="text-bright">Global TLS Verification: Enabled</strong>
                  <p className="text-[0.6875rem] text-muted-foreground">
                    SOCLens enforces strict TLS 1.2+ certificate validation on every outbound
                    connector. Configure a PEM CA bundle below for internal or self-signed PKI.
                  </p>
                </div>
              </div>
              <Badge variant="ok">TLS Verified</Badge>
            </Card>
          )}
          <SettingsCategoryPanel
            data={data}
            selectedCat="network"
            searchQuery=""
            hiddenKeys={["verify_ssl"]}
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
      );
    }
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
      ) : (
        <AdminAccessRequiredCard onElevated={onSettingsUpdated} />
      );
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
            enabledIntegrations={enabledIntegrations}
            onSaveCustomProvider={onSaveCustomProvider}
            onDeleteCustomProvider={onDeleteCustomProvider}
            onStatus={onStatus}
          />
          <ProviderFieldMappingsSection
            backend={bootstrap?.active_workspace.backend ?? "sqlite"}
            providers={providers}
            isAdmin={isAdmin}
            onStatus={onStatus}
          />
        </div>
      ) : (
        <AdminAccessRequiredCard onElevated={onSettingsUpdated} />
      );
    case "branding":
      return !isAdmin ? (
        <AdminAccessRequiredCard onElevated={onSettingsUpdated} />
      ) : bootstrap && onBootstrapUpdated ? (
        <AdminBrandingPanel
          bootstrap={bootstrap}
          activeThemeId={activeThemeId}
          onSelectTheme={onSelectTheme}
          onBootstrapUpdated={onBootstrapUpdated}
          onDirtyStateChange={onSectionDirtyChange}
          onStatus={onStatus}
        />
      ) : null;
    case "personas":
      return !isAdmin ? (
        <AdminAccessRequiredCard onElevated={onSettingsUpdated} />
      ) : onRefreshPersonas ? (
        <PersonasPanel
          personas={personas}
          onRefreshPersonas={onRefreshPersonas}
          onDirtyStateChange={onSectionDirtyChange}
          onStatus={onStatus}
        />
      ) : null;
    case "diagnostics":
      return !isAdmin ? (
        <AdminAccessRequiredCard onElevated={onSettingsUpdated} />
      ) : bootstrap ? (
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
