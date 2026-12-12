import { useEffect, useMemo, useState } from "react";
import { Eye, EyeOff } from "lucide-react";
import { Badge } from "../components/ui/badge";
import { Button } from "../components/ui/button";
import { Card } from "../components/ui/card";
import { soclensApi } from "../ipc/client";
import { isAdminSettingsSection, isKnownSettingsSection, type SettingsSectionId } from "../lib/navigation";
import { buildInitialSettingsDraft, computeDirtySettingUpdates, isSettingDbControlled, isSettingLocked } from "../lib/settingsUtils";
import { cn } from "../lib/utils";
import type { BootstrapState, ConnectorHealthCard, SettingsViewProps, StructuredSettingsPayload } from "../types";
import {
  INTEGRATION_CATALOG_BY_ID,
  resolveEnabledIntegrations,
  resolveIntegrationDescriptors,
  summarizeIntegration,
} from "./settings/integrationCatalog";
import { PamHydrationModal } from "./settings/PamHydrationModal";
import { SettingsSectionRouter } from "./settings/SettingsSectionRouter";
import { ADMIN_NAV_ITEMS, PERSONAL_NAV_ITEMS, SettingsSidebar } from "./settings/SettingsSidebar";
import { StickySaveBar, UnsavedChangesDialog } from "./settings/StickySaveBar";

const WIDE_SECTIONS = new Set<SettingsSectionId>(["integrations", "ai_policy", "admin_locks", "diagnostics", "personas"]);

export function SettingsView({
  bootstrap,
  activeThemeId,
  themeControls,
  preferences,
  policy,
  branding,
  settings,
  isAdmin: isAdminProp,
  personas = [],
  providers = [],
  uiZoom,
  textScale,
  initialSection,
  initialIntegrationId = null,
  navigationRevision = 0,
  onSelectTheme,
  onChangeUiZoom,
  onChangeTextScale,
  onResetDisplayScale,
  onSaveDesktopPrefs,
  onSettingsUpdated,
  onBootstrapUpdated,
  onRefreshPersonas,
  onSaveCustomProvider,
  onDeleteCustomProvider,
  onStatus,
}: SettingsViewProps) {
  const [data, setData] = useState<StructuredSettingsPayload | null>(null);
  const [selectedSection, setSelectedSection] = useState<SettingsSectionId>("profile");
  const [selectedIntegrationId, setSelectedIntegrationId] = useState<string | null>(null);
  const [pendingNav, setPendingNav] = useState<{
    section: SettingsSectionId;
    integrationId: string | null;
  } | null>(null);

  const [draft, setDraft] = useState<Record<string, string>>({});
  const [initialValues, setInitialValues] = useState<Record<string, string>>({});
  const [clearKeys, setClearKeys] = useState<string[]>([]);
  const [searchQuery, setSearchQuery] = useState("");
  const [showSecrets, setShowSecrets] = useState(false);
  const [showTechnicalKeys, setShowTechnicalKeys] = useState(false);
  const [pamOpen, setPamOpen] = useState(false);
  const [healthCards, setHealthCards] = useState<ConnectorHealthCard[]>([]);
  const [healthLoading, setHealthLoading] = useState(false);
  const [loadError, setLoadError] = useState("");
  const [rehydrating, setRehydrating] = useState(false);
  const [saving, setSaving] = useState(false);

  const isAdmin = Boolean(isAdminProp ?? bootstrap?.is_admin ?? data?.is_admin);
  const reportStatus = (msg: string) => onStatus?.(msg);

  useEffect(() => {
    if (!initialSection && !initialIntegrationId) return;
    if (initialIntegrationId) {
      setSelectedSection(isAdmin ? "integrations" : "connected_services");
      setSelectedIntegrationId(isAdmin ? initialIntegrationId : null);
      return;
    }
    if (isKnownSettingsSection(initialSection)) {
      setSelectedSection(isAdminSettingsSection(initialSection) && !isAdmin ? "profile" : initialSection);
      setSelectedIntegrationId(null);
    }
  }, [initialSection, initialIntegrationId, navigationRevision, isAdmin]);

  useEffect(() => {
    if (!isAdmin && isAdminSettingsSection(selectedSection)) {
      setSelectedSection("profile");
      setSelectedIntegrationId(null);
    }
  }, [isAdmin, selectedSection]);

  const loadHealth = async () => {
    setHealthLoading(true);
    try {
      const cards = await soclensApi.testConnectorHealth();
      if (Array.isArray(cards)) setHealthCards(cards);
    } catch (err) {
      reportStatus(`Connector health test failed: ${String(err)}`);
    } finally {
      setHealthLoading(false);
    }
  };

  const loadSettings = async (profile?: string) => {
    setLoadError("");
    const res = await soclensApi.getStructuredSettings(profile);
    setData(res);
    const nextDraft = buildInitialSettingsDraft(res.settings);
    setDraft(nextDraft);
    setInitialValues(nextDraft);
    setClearKeys([]);
  };

  useEffect(() => {
    void loadSettings().catch((err) => setLoadError(String(err)));
    void loadHealth();
  }, []);

  const dirtySummary = useMemo(
    () =>
      data
        ? computeDirtySettingUpdates(data.settings, draft, initialValues, clearKeys, {
            allowLocked: isAdmin,
          })
        : { updates: {}, effectiveClearKeys: [], dirtyCount: 0 },
    [data, draft, initialValues, clearKeys, isAdmin],
  );
  const dirtyCount = dirtySummary.dirtyCount;

  const sidebarStats = useMemo(() => {
    if (!data) return { connectedOrgCount: 0, dbManagedCount: 0 };
    const enabledSet = resolveEnabledIntegrations(data, draft);
    const descriptors = resolveIntegrationDescriptors(data.categories);
    const connectedOrgCount = descriptors
      .map((d) => summarizeIntegration(d, data.settings, healthCards, enabledSet))
      .filter((s) => s.enabled).length;
    const dbManagedCount =
      data.db_controlled_count ?? data.settings.filter((s) => isSettingDbControlled(s)).length;
    return { connectedOrgCount, dbManagedCount };
  }, [data, draft, healthCards]);

  if (!data) {
    return (
      <div className="p-6 text-xs text-muted-foreground">
        {loadError ? (
          <Card className="max-w-lg space-y-2 border-destructive/60 bg-destructive-bg/40 p-4 text-foreground">
            <div className="font-semibold text-destructive-bright">
              Failed to load encrypted settings
            </div>
            <div className="font-mono text-[11px] text-muted-foreground">{loadError}</div>
            <Button
              type="button"
              size="xs"
              onClick={() => void loadSettings().catch((e) => setLoadError(String(e)))}
            >
              Retry Load Settings
            </Button>
          </Card>
        ) : (
          "Loading encrypted settings store..."
        )}
      </div>
    );
  }

  async function applyFreshBootstrap(next: BootstrapState, message: string) {
    if (onBootstrapUpdated) onBootstrapUpdated(next);
    else await onSettingsUpdated();
    await loadSettings(data?.target_profile);
    await loadHealth();
    reportStatus(message);
  }

  async function handleSaveStructured(): Promise<boolean> {
    if (!data) return false;
    setSaving(true);
    try {
      const { updates, effectiveClearKeys } = computeDirtySettingUpdates(
        data.settings,
        draft,
        initialValues,
        clearKeys,
        { allowLocked: isAdmin },
      );
      const next = await soclensApi.saveStructuredSettings(
        data.target_profile,
        updates,
        effectiveClearKeys,
      );
      const changedTotal = Object.keys(updates).length + effectiveClearKeys.length;
      await applyFreshBootstrap(
        next,
        changedTotal > 0
          ? `Saved ${changedTotal} updated setting(s) cleanly.`
          : "Settings verified (no local overrides modified).",
      );
      return true;
    } catch (e) {
      reportStatus(String(e));
      return false;
    } finally {
      setSaving(false);
    }
  }

  async function handleToggleIntegrationEnabled(integrationId: string, enabled: boolean) {
    if (!data) return;
    const desc = INTEGRATION_CATALOG_BY_ID.get(integrationId);
    const enabledKey = desc?.enabledKey ?? `${integrationId}_enabled`;
    const label = desc?.label ?? integrationId;
    setSaving(true);
    try {
      const next = await soclensApi.saveStructuredSettings(
        data.target_profile,
        { [enabledKey]: enabled ? "true" : "false" },
        [],
      );
      setDraft((prev) => ({ ...prev, [enabledKey]: enabled ? "true" : "false" }));
      setInitialValues((prev) => ({ ...prev, [enabledKey]: enabled ? "true" : "false" }));
      await applyFreshBootstrap(
        next,
        enabled
          ? `Enabled ${label} (settings & AI tools active).`
          : `Disabled ${label} (settings hidden & AI tools disabled).`,
      );
    } catch (e) {
      reportStatus(String(e));
    } finally {
      setSaving(false);
    }
  }

  function handleDiscardChanges() {
    setDraft({ ...initialValues });
    setClearKeys([]);
    reportStatus("Discarded unsaved edits.");
  }

  function requestNavigate(section: SettingsSectionId, integrationId: string | null = null) {
    if (section === selectedSection && integrationId === selectedIntegrationId) return;
    if (dirtyCount > 0) {
      setPendingNav({ section, integrationId });
      return;
    }
    setSelectedSection(section);
    setSelectedIntegrationId(integrationId);
    setSearchQuery("");
  }

  async function handleResetCategory(categoryId: string) {
    if (!data) return;
    const catKeys = data.settings
      .filter((s) => s.category === categoryId && (isAdmin || !isSettingLocked(s)))
      .map((s) => s.key);
    if (catKeys.length === 0) {
      reportStatus(`No unlocked local keys to reset in ${categoryId}.`);
      return;
    }
    setSaving(true);
    try {
      const next = await soclensApi.saveStructuredSettings(data.target_profile, {}, catKeys);
      await applyFreshBootstrap(next, `Reset ${catKeys.length} key(s) in ${categoryId}.`);
    } catch (e) {
      reportStatus(String(e));
    } finally {
      setSaving(false);
    }
  }

  async function handleResetPersonalOverrides() {
    if (!data) return;
    const unlocked = data.settings
      .filter((s) => s.scope === "personal" && !isSettingLocked(s) && s.configured)
      .map((s) => s.key);
    if (unlocked.length === 0) {
      reportStatus("No unlocked personal overrides to reset.");
      return;
    }
    setSaving(true);
    try {
      const next = await soclensApi.saveStructuredSettings(data.target_profile, {}, unlocked);
      await applyFreshBootstrap(next, `Cleared ${unlocked.length} local personal override(s).`);
    } catch (e) {
      reportStatus(String(e));
    } finally {
      setSaving(false);
    }
  }

  async function handleRehydrate() {
    if (!data) return;
    setRehydrating(true);
    try {
      const next = await soclensApi.rehydrateSettings(data.target_profile);
      if (next && typeof next === "object" && "settings" in next) {
        await applyFreshBootstrap(
          next,
          `Re-hydrated settings (${next.configured_secrets?.length ?? 0} key(s) ready).`,
        );
      } else {
        await loadSettings(data.target_profile);
        await loadHealth();
        reportStatus("Refreshed settings store.");
      }
    } catch (e) {
      reportStatus(`Re-hydrate failed: ${String(e)}`);
    } finally {
      setRehydrating(false);
    }
  }

  async function handleSwitchOrCreateProfile(name: string) {
    try {
      const next = await soclensApi.switchOrCreateProfile(name);
      if (onBootstrapUpdated) onBootstrapUpdated(next);
      else await onSettingsUpdated();
      await loadSettings(name);
      await loadHealth();
      reportStatus(`Activated profile '${name}'.`);
    } catch (e) {
      reportStatus(`Profile switch failed: ${String(e)}`);
    }
  }

  async function handleImportPath(path: string) {
    try {
      const next = await soclensApi.importSettingsFromPath(path);
      if (onBootstrapUpdated) onBootstrapUpdated(next);
      else await onSettingsUpdated();
      await loadSettings();
      await loadHealth();
      reportStatus("Imported encrypted settings store.");
    } catch (e) {
      reportStatus(`Import failed: ${String(e)}`);
    }
  }

  const onChangeDraft = (k: string, v: string) => {
    setDraft((prev) => ({ ...prev, [k]: v }));
    setClearKeys((prev) => prev.filter((x) => x !== k));
  };

  const onClearKey = (k: string) => {
    setDraft((prev) => ({ ...prev, [k]: "" }));
    setClearKeys((prev) => (prev.includes(k) ? prev : [...prev, k]));
  };

  const activeNavMeta =
    [...PERSONAL_NAV_ITEMS, ...ADMIN_NAV_ITEMS].find((n) => n.id === selectedSection) ??
    PERSONAL_NAV_ITEMS[0];
  const isConfigFormSection =
    selectedSection === "integrations" ||
    selectedSection === "ai_policy" ||
    selectedSection === "network" ||
    selectedSection === "secret_manager" ||
    selectedSection === "workflow";
  const isWide = WIDE_SECTIONS.has(selectedSection) && !selectedIntegrationId;

  return (
    <div className="flex h-full min-h-0 overflow-hidden bg-background" data-testid="settings-view">
      <SettingsSidebar
        isAdmin={isAdmin}
        selectedSection={selectedSection}
        searchQuery={searchQuery}
        connectedOrgCount={sidebarStats.connectedOrgCount}
        dbManagedCount={sidebarStats.dbManagedCount}
        onSearchChange={setSearchQuery}
        onSelectSection={(sec) => requestNavigate(sec, null)}
      />

      <div className="flex min-w-0 flex-1 flex-col overflow-hidden">
        <header className="flex shrink-0 flex-wrap items-center justify-between gap-2 border-b border-border/55 bg-header/50 px-6 py-3">
          <div className="flex items-center gap-2">
            <h2 className="text-sm font-semibold text-bright">
              {searchQuery.trim() ? "Search Results" : activeNavMeta.label}
            </h2>
            {isAdmin && isAdminSettingsSection(selectedSection) && !searchQuery.trim() && (
              <Badge variant="cyan" className="text-[10px]">
                Administration
              </Badge>
            )}
          </div>

          {(isConfigFormSection || Boolean(searchQuery.trim())) && (
            <div className="flex items-center gap-1.5">
              <Button
                type="button"
                variant="ghost"
                size="xs"
                onClick={() => setShowTechnicalKeys((p) => !p)}
                aria-pressed={showTechnicalKeys}
              >
                {showTechnicalKeys ? "Hide Technical Keys" : "Show Technical Keys"}
              </Button>
              <Button
                type="button"
                variant="ghost"
                size="xs"
                onClick={() => setShowSecrets((p) => !p)}
                aria-pressed={showSecrets}
              >
                {showSecrets ? (
                  <EyeOff className="h-3 w-3" aria-hidden="true" />
                ) : (
                  <Eye className="h-3 w-3" aria-hidden="true" />
                )}
                {showSecrets ? "Hide Secrets" : "Show Input"}
              </Button>
            </div>
          )}
        </header>

        <div className="sl-scroll-thin flex-1 overflow-y-auto px-6 py-5">
          <div className={cn("mx-auto w-full space-y-4", isWide ? "max-w-5xl" : "max-w-3xl")}>
            <SettingsSectionRouter
              data={data}
              bootstrap={bootstrap}
              isAdmin={isAdmin}
              selectedSection={selectedSection}
              selectedIntegrationId={selectedIntegrationId}
              searchQuery={searchQuery}
              draft={draft}
              clearKeys={clearKeys}
              showSecrets={showSecrets}
              showTechnicalKeys={showTechnicalKeys}
              saving={saving}
              rehydrating={rehydrating}
              healthCards={healthCards}
              healthLoading={healthLoading}
              activeThemeId={activeThemeId}
              themeControls={themeControls}
              preferences={preferences}
              policy={policy}
              branding={branding}
              settings={settings}
              personas={personas}
              providers={providers}
              uiZoom={uiZoom}
              textScale={textScale}
              onRequestNavigate={requestNavigate}
              onToggleIntegrationEnabled={handleToggleIntegrationEnabled}
              onChangeDraft={onChangeDraft}
              onClearKey={onClearKey}
              onSaveStructured={handleSaveStructured}
              onResetCategory={handleResetCategory}
              onResetPersonalOverrides={handleResetPersonalOverrides}
              onAppliedBootstrap={applyFreshBootstrap}
              onSelectTheme={onSelectTheme}
              onChangeUiZoom={onChangeUiZoom}
              onChangeTextScale={onChangeTextScale}
              onResetDisplayScale={onResetDisplayScale}
              onSaveDesktopPrefs={onSaveDesktopPrefs}
              onBootstrapUpdated={onBootstrapUpdated}
              onSettingsUpdated={onSettingsUpdated}
              onRefreshPersonas={onRefreshPersonas}
              onSaveCustomProvider={onSaveCustomProvider}
              onDeleteCustomProvider={onDeleteCustomProvider}
              onSwitchOrCreateProfile={handleSwitchOrCreateProfile}
              onRehydrate={handleRehydrate}
              onImportPath={handleImportPath}
              onOpenPamModal={() => setPamOpen(true)}
              onTestHealth={() => {
                void loadHealth();
                reportStatus("Tested all connector health statuses.");
              }}
              onStatus={reportStatus}
            />

            <StickySaveBar
              dirtyCount={dirtyCount}
              saving={saving}
              onDiscard={handleDiscardChanges}
              onSave={() => void handleSaveStructured()}
            />
          </div>
        </div>
      </div>

      <PamHydrationModal
        open={pamOpen}
        onClose={() => setPamOpen(false)}
        defaultProvider={draft.secret_provider || "hashicorp_vault"}
        providerUrls={{
          hashicorp_vault: draft.vault_addr,
          onepassword_connect: draft.op_connect_host,
          bitwarden: draft.bw_serve_url,
          secret_server: draft.delinea_url,
          akeyless: draft.akeyless_url,
        }}
        onHydrated={(count) => {
          void (async () => {
            await onSettingsUpdated();
            await loadSettings(data.target_profile);
            await loadHealth();
            reportStatus(`Hydrated ${count} secret(s) in memory from PAM.`);
          })();
        }}
        onError={reportStatus}
      />

      <UnsavedChangesDialog
        open={pendingNav !== null}
        dirtyCount={dirtyCount}
        onCancel={() => setPendingNav(null)}
        onDiscardAndContinue={() => {
          const target = pendingNav;
          setPendingNav(null);
          handleDiscardChanges();
          if (target) {
            setSelectedSection(target.section);
            setSelectedIntegrationId(target.integrationId);
          }
        }}
        onSaveAndContinue={async () => {
          const target = pendingNav;
          setPendingNav(null);
          const ok = await handleSaveStructured();
          if (ok && target) {
            setSelectedSection(target.section);
            setSelectedIntegrationId(target.integrationId);
          }
        }}
      />
    </div>
  );
}
