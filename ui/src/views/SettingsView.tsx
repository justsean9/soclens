import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Eye, EyeOff } from "lucide-react";
import { Badge } from "../components/ui/badge";
import { Button } from "../components/ui/button";
import { Card } from "../components/ui/card";
import { soclensApi } from "../ipc/client";
import { usePersistentScroll } from "../hooks/usePersistentScroll";
import { useSafeTimeout } from "../hooks/useSafeTimeout";
import { isAdminSettingsSection, isKnownSettingsSection, type SettingsSectionId } from "../lib/navigation";
import { buildInitialSettingsDraft, computeDirtySettingUpdates, isSettingDbControlled, isSettingLocked } from "../lib/settingsUtils";
import { cn } from "../lib/utils";
import {
  getEphemeralUiState,
  loadWorkspaceUiState,
  saveWorkspaceUiStatePatch,
  updateEphemeralUiState,
} from "../lib/workspaceUiState";
import type { BootstrapState, ConnectorHealthCard, SettingsViewProps, StructuredSettingsPayload } from "../types";
import {
  INTEGRATION_CATALOG_BY_ID,
  INTEGRATION_ENABLED_KEYS,
  resolveEnabledIntegrations,
  resolveIntegrationDescriptors,
  summarizeIntegration,
} from "./settings/integrationCatalog";
import { PamHydrationModal } from "./settings/PamHydrationModal";
import type { SectionSaveActions } from "./settings/PersonalIdentityVault";
import { SettingsSectionRouter } from "./settings/SettingsSectionRouter";
import { ADMIN_NAV_ITEMS, LOGS_NAV_ITEMS, PERSONAL_NAV_ITEMS, SettingsSidebar } from "./settings/SettingsSidebar";
import { StickySaveBar, UnsavedChangesDialog } from "./settings/StickySaveBar";

const WIDE_SECTIONS = new Set<SettingsSectionId>(["integrations", "ai_policy", "admin_locks", "diagnostics", "personas", "keybindings"]);
const HEALTH_SECTIONS = new Set<SettingsSectionId>(["diagnostics", "integrations", "connected_services"]);

type ExtendedSettingsViewProps = SettingsViewProps & {
  hideSidebar?: boolean;
  externalSearchQuery?: string;
  onExternalSearchQueryChange?: (q: string) => void;
  onSelectedSectionChange?: (section: SettingsSectionId) => void;
  onSidebarStatsChange?: (stats: { connectedOrgCount: number; dbManagedCount: number }) => void;
  registerSectionNavigate?: (fn: ((section: SettingsSectionId) => void) | null) => void;
  settingsSyncRevision?: number;
  logsRunFilter?: string;
  onClearLogsRunFilter?: () => void;
  onCloseOverlay?: () => void;
  overlayOrigin?: string;
};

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
  hideSidebar = false,
  externalSearchQuery,
  onExternalSearchQueryChange,
  onSelectedSectionChange,
  onSidebarStatsChange,
  registerSectionNavigate,
  settingsSyncRevision = 0,
  logsRunFilter,
  onClearLogsRunFilter,
  onCloseOverlay: _onCloseOverlay,
  overlayOrigin,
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
}: ExtendedSettingsViewProps) {
  const [data, setData] = useState<StructuredSettingsPayload | null>(null);
  const isAdmin = Boolean(isAdminProp ?? bootstrap?.is_admin ?? data?.is_admin);
  const savedSettingsRef = useRef(loadWorkspaceUiState().settings);
  const [selectedSection, setSelectedSection] = useState<SettingsSectionId>(() => {
    if (initialIntegrationId) return isAdmin ? "integrations" : "connected_services";
    if (isKnownSettingsSection(initialSection)) {
      return isAdminSettingsSection(initialSection) && !isAdmin ? "profile" : initialSection;
    }
    const sec = savedSettingsRef.current.selectedSection;
    return isAdminSettingsSection(sec) && !isAdmin ? "profile" : sec;
  });
  const [selectedIntegrationId, setSelectedIntegrationId] = useState<string | null>(() => {
    if (initialIntegrationId) return isAdmin ? initialIntegrationId : null;
    if (isKnownSettingsSection(initialSection)) return null;
    const sec = savedSettingsRef.current.selectedSection;
    return !isAdmin && (isAdminSettingsSection(sec) || sec === "integrations")
      ? null
      : savedSettingsRef.current.selectedIntegrationId;
  });
  const [pendingNav, setPendingNav] = useState<{
    section: SettingsSectionId;
    integrationId: string | null;
  } | null>(null);

  const [draft, setDraft] = useState<Record<string, string>>({});
  const [initialValues, setInitialValues] = useState<Record<string, string>>({});
  const [clearKeys, setClearKeys] = useState<string[]>([]);
  const [localSearchQuery, setLocalSearchQuery] = useState(() => getEphemeralUiState().settingsSearch);
  const searchQuery = externalSearchQuery ?? localSearchQuery;
  const setSearchQuery = useCallback(
    (q: string) => {
      setLocalSearchQuery(q);
      onExternalSearchQueryChange?.(q);
    },
    [onExternalSearchQueryChange],
  );
  const [showSecrets, setShowSecrets] = useState(false);
  const [showTechnicalKeys, setShowTechnicalKeys] = useState(() => savedSettingsRef.current.showTechnicalKeys);
  const [pamOpen, setPamOpen] = useState(false);
  const [healthCards, setHealthCards] = useState<ConnectorHealthCard[]>([]);
  const [healthLoading, setHealthLoading] = useState(false);
  const [loadError, setLoadError] = useState("");
  const [saveError, setSaveError] = useState<string | null>(null);
  const [savedNotice, setSavedNotice] = useState<string | null>(null);
  const [rehydrating, setRehydrating] = useState(false);
  const [saving, setSaving] = useState(false);

  const [sectionDirty, setSectionDirty] = useState(false);
  const sectionActionsRef = useRef<SectionSaveActions | null>(null);
  const scrollBind = usePersistentScroll("settings-content");
  const scheduleTimeout = useSafeTimeout();
  const reportStatus = (msg: string) => onStatus?.(msg);

  const flashSaved = useCallback((msg: string) => {
    setSavedNotice(msg);
    scheduleTimeout(() => {
      setSavedNotice((cur) => (cur === msg ? null : cur));
    }, 2600);
  }, [scheduleTimeout]);

  const handleSectionDirtyChange = useCallback((dirty: boolean, actions: SectionSaveActions) => {
    setSectionDirty(dirty);
    sectionActionsRef.current = actions;
  }, []);

  useEffect(() => {
    setSectionDirty(false);
    sectionActionsRef.current = null;
    setSaveError(null);
    setSavedNotice(null);
  }, [selectedSection, selectedIntegrationId]);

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

  useEffect(() => {
    onSelectedSectionChange?.(selectedSection);
  }, [onSelectedSectionChange, selectedSection]);

  const settingsMountedRef = useRef(false);
  useEffect(() => {
    if (!settingsMountedRef.current) {
      settingsMountedRef.current = true;
      return;
    }
    saveWorkspaceUiStatePatch("settings", {
      selectedSection,
      selectedIntegrationId,
      showTechnicalKeys,
    });
  }, [selectedSection, selectedIntegrationId, showTechnicalKeys]);

  useEffect(() => {
    updateEphemeralUiState({ settingsSearch: searchQuery });
  }, [searchQuery]);

  const healthLoadedRef = useRef(false);

  const loadHealth = async () => {
    setHealthLoading(true);
    try {
      const cards = await soclensApi.testConnectorHealth();
      if (Array.isArray(cards)) {
        setHealthCards(cards);
        healthLoadedRef.current = true;
      }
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
  }, []);

  useEffect(() => {
    if (HEALTH_SECTIONS.has(selectedSection) && !healthLoadedRef.current) {
      void loadHealth();
    }
  }, [selectedSection]);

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
  const stickyDirtyCount =
    selectedSection === "ai_policy"
      ? dirtyCount + (sectionDirty ? 1 : 0)
      : dirtyCount;
  const totalUnsavedCount = dirtyCount + (sectionDirty ? 1 : 0);
  const dirtyCountRef = useRef(totalUnsavedCount);
  dirtyCountRef.current = totalUnsavedCount;
  const targetProfileRef = useRef<string | undefined>(data?.target_profile);
  targetProfileRef.current = data?.target_profile;

  useEffect(() => {
    if (settingsSyncRevision > 0 && dirtyCountRef.current === 0) {
      void loadSettings(targetProfileRef.current).catch(() => {});
    }
  }, [settingsSyncRevision]);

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

  useEffect(() => {
    onSidebarStatsChange?.(sidebarStats);
  }, [onSidebarStatsChange, sidebarStats]);

  const requestNavigateRef = useRef<(section: SettingsSectionId) => void>(() => {});
  requestNavigateRef.current = (sec) => {
    if (sec === selectedSection && selectedIntegrationId === null) return;
    if (totalUnsavedCount > 0) {
      setPendingNav({ section: sec, integrationId: null });
      return;
    }
    setSelectedSection(sec);
    setSelectedIntegrationId(null);
    setSearchQuery("");
  };
  useEffect(() => {
    registerSectionNavigate?.((sec) => requestNavigateRef.current(sec));
    return () => registerSectionNavigate?.(null);
  }, [registerSectionNavigate]);

  const applyFreshBootstrap = useCallback(
    async (next: BootstrapState, message: string) => {
      if (onBootstrapUpdated) onBootstrapUpdated(next);
      else await onSettingsUpdated();
      await Promise.all([
        loadSettings(data?.target_profile),
        HEALTH_SECTIONS.has(selectedSection) ? loadHealth() : Promise.resolve(),
      ]);
      reportStatus(message);
    },
    [data?.target_profile, onBootstrapUpdated, onSettingsUpdated, selectedSection],
  );

  const handleSaveStructured = useCallback(async (): Promise<boolean> => {
    if (!data) return false;
    setSaving(true);
    setSaveError(null);
    try {
      const { updates, effectiveClearKeys } = computeDirtySettingUpdates(
        data.settings,
        draft,
        initialValues,
        clearKeys,
        { allowLocked: isAdmin },
      );
      let changedTotal = Object.keys(updates).length + effectiveClearKeys.length;
      if (changedTotal > 0 || !sectionDirty) {
        const next = await soclensApi.saveStructuredSettings(
          data.target_profile,
          updates,
          effectiveClearKeys,
        );
        await applyFreshBootstrap(
          next,
          changedTotal > 0
            ? `Saved ${changedTotal} updated setting(s) cleanly.`
            : "Settings verified (no local overrides modified).",
        );
      }

      if (sectionDirty && sectionActionsRef.current) {
        const sectionOk = await sectionActionsRef.current.save();
        if (!sectionOk) {
          setSaveError("Could not save changes — review the highlighted errors above.");
          return false;
        }
        changedTotal += 1;
      }

      flashSaved(
        changedTotal > 0
          ? `Saved ${changedTotal} change${changedTotal === 1 ? "" : "s"}`
          : "All changes saved",
      );
      return true;
    } catch (e) {
      const msg = String(e);
      setSaveError(msg);
      reportStatus(msg);
      return false;
    } finally {
      setSaving(false);
    }
  }, [applyFreshBootstrap, clearKeys, data, draft, flashSaved, initialValues, isAdmin, sectionDirty]);

  useEffect(() => {
    function onKeyDown(e: KeyboardEvent) {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "s") {
        if (totalUnsavedCount > 0 && !saving) {
          e.preventDefault();
          void handleSaveStructured();
        }
      }
    }
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [handleSaveStructured, saving, totalUnsavedCount]);

  if (!data) {
    return (
      <div className="p-6 text-xs text-muted-foreground">
        {loadError ? (
          <Card className="max-w-lg space-y-2 border-destructive/60 bg-destructive-bg/40 p-4 text-foreground">
            <div className="font-semibold text-destructive-bright">
              Failed to load encrypted settings
            </div>
            <div className="font-mono text-[0.6875rem] text-muted-foreground">{loadError}</div>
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

  async function handleToggleIntegrationEnabled(integrationId: string, enabled: boolean) {
    if (!data) return;
    const desc = INTEGRATION_CATALOG_BY_ID.get(integrationId);
    const enabledKey = desc?.enabledKey ?? `${integrationId}_enabled`;
    const label = desc?.label ?? integrationId;
    setSaving(true);
    setSaveError(null);
    try {
      const next = await soclensApi.saveStructuredSettings(
        data.target_profile,
        { [enabledKey]: enabled ? "true" : "false" },
        [],
      );
      if (Array.isArray(next?.enabled_integrations)) {
        const isNowEnabled = next.enabled_integrations.some(
          (id) => id.toLowerCase() === integrationId.toLowerCase(),
        );
        if (isNowEnabled !== enabled) {
          throw new Error(
            `Failed to ${enabled ? "enable" : "disable"} ${label}: backend state remained ${isNowEnabled ? "enabled" : "disabled"}.`,
          );
        }
      }
      setDraft((prev) => ({ ...prev, [enabledKey]: enabled ? "true" : "false" }));
      setInitialValues((prev) => ({ ...prev, [enabledKey]: enabled ? "true" : "false" }));
      const msg = enabled
        ? `Enabled ${label} (settings & AI tools active).`
        : `Disabled ${label} (settings hidden & AI tools disabled).`;
      await applyFreshBootstrap(next, msg);
      flashSaved(msg);
    } catch (e) {
      const msg = String(e);
      setSaveError(msg);
      reportStatus(msg);
    } finally {
      setSaving(false);
    }
  }

  function handleDiscardChanges() {
    setDraft({ ...initialValues });
    setClearKeys([]);
    setSaveError(null);
    if (sectionDirty && sectionActionsRef.current) {
      sectionActionsRef.current.discard();
    }
    reportStatus("Discarded unsaved edits.");
  }

  function requestNavigate(section: SettingsSectionId, integrationId: string | null = null) {
    if (section === selectedSection && integrationId === selectedIntegrationId) return;
    if (totalUnsavedCount > 0) {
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
      .filter(
        (s) =>
          s.category === categoryId &&
          !isSettingLocked(s) &&
          !INTEGRATION_ENABLED_KEYS.has(s.key),
      )
      .map((s) => s.key);
    if (catKeys.length === 0) {
      reportStatus(`No unlocked local keys to reset in ${categoryId}.`);
      return;
    }
    setSaving(true);
    setSaveError(null);
    try {
      const next = await soclensApi.saveStructuredSettings(data.target_profile, {}, catKeys);
      const msg = `Reset ${catKeys.length} key(s) in ${categoryId}.`;
      await applyFreshBootstrap(next, msg);
      flashSaved(msg);
    } catch (e) {
      const msg = String(e);
      setSaveError(msg);
      reportStatus(msg);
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
      const msg = String(e);
      reportStatus(msg);
      throw e;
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
        await Promise.all([
          loadSettings(data.target_profile),
          HEALTH_SECTIONS.has(selectedSection) ? loadHealth() : Promise.resolve(),
        ]);
        reportStatus("Refreshed settings store.");
      }
    } catch (e) {
      reportStatus(`Re-hydrate failed: ${String(e)}`);
      throw e;
    } finally {
      setRehydrating(false);
    }
  }

  async function handleSwitchOrCreateProfile(name: string) {
    try {
      const next = await soclensApi.switchOrCreateProfile(name);
      if (onBootstrapUpdated) onBootstrapUpdated(next);
      else await onSettingsUpdated();
      await Promise.all([
        loadSettings(name),
        HEALTH_SECTIONS.has(selectedSection) ? loadHealth() : Promise.resolve(),
      ]);
      reportStatus(`Activated profile '${name}'.`);
    } catch (e) {
      reportStatus(`Profile switch failed: ${String(e)}`);
      throw e;
    }
  }

  async function handleImportPath(path: string) {
    try {
      const next = await soclensApi.importSettingsFromPath(path);
      if (onBootstrapUpdated) onBootstrapUpdated(next);
      else await onSettingsUpdated();
      await Promise.all([
        loadSettings(),
        HEALTH_SECTIONS.has(selectedSection) ? loadHealth() : Promise.resolve(),
      ]);
      reportStatus("Imported encrypted settings store.");
    } catch (e) {
      reportStatus(`Import failed: ${String(e)}`);
      throw e;
    }
  }

  const onChangeDraft = (k: string, v: string) => {
    setDraft((prev) => ({ ...prev, [k]: v }));
    setClearKeys((prev) => prev.filter((x) => x !== k));
    setSaveError(null);
  };

  const onClearKey = (k: string) => {
    setDraft((prev) => ({ ...prev, [k]: "" }));
    setClearKeys((prev) => (prev.includes(k) ? prev : [...prev, k]));
    setSaveError(null);
  };

  const activeNavMeta =
    [...PERSONAL_NAV_ITEMS, ...LOGS_NAV_ITEMS, ...ADMIN_NAV_ITEMS].find((n) => n.id === selectedSection) ??
    PERSONAL_NAV_ITEMS[0];
  const isFullBleedLogs = selectedSection === "forensic_logs" && !searchQuery.trim();
  const activeDbBackend = (draft.db_backend || data.db_backend || "sqlite").trim().toLowerCase();
  const activeSecretProvider = (draft.secret_provider || "none").trim().toLowerCase();
  const hasSecretInputs =
    Boolean(searchQuery.trim()) ||
    selectedIntegrationId !== null ||
    selectedSection === "ai_policy" ||
    selectedSection === "personal_vault" ||
    (selectedSection === "database" && activeDbBackend !== "sqlite") ||
    (selectedSection === "secret_manager" && activeSecretProvider !== "none");
  const showKeyToggles =
    hasSecretInputs ||
    selectedSection === "database" ||
    selectedSection === "network" ||
    selectedSection === "secret_manager" ||
    selectedSection === "workflow";
  const isWide = WIDE_SECTIONS.has(selectedSection) && !selectedIntegrationId;

  return (
    <div className="flex h-full min-h-0 overflow-hidden bg-transparent" data-testid="settings-view">
      {!hideSidebar && (
        <SettingsSidebar
          isAdmin={isAdmin}
          selectedSection={selectedSection}
          searchQuery={searchQuery}
          connectedOrgCount={sidebarStats.connectedOrgCount}
          dbManagedCount={sidebarStats.dbManagedCount}
          onSearchChange={setSearchQuery}
          onSelectSection={(sec) => requestNavigate(sec, null)}
        />
      )}

      <div className="flex min-w-0 flex-1 flex-col overflow-hidden">
        {!isFullBleedLogs && (
          <header
            className={cn(
              "flex shrink-0 flex-wrap items-center justify-between gap-2 border-b border-border-hairline bg-transparent px-6 py-3.5",
              overlayOrigin && "pr-52",
            )}
          >
            <div className="min-w-0 space-y-0.5">
              <div className="flex items-center gap-2">
                <h2 className="text-[0.9375rem] font-semibold text-bright">
                  {searchQuery.trim() ? `Search: "${searchQuery.trim()}"` : activeNavMeta.label}
                </h2>
                {isAdmin && isAdminSettingsSection(selectedSection) && !searchQuery.trim() && (
                  <Badge variant="cyan" className="text-[10px]">
                    Admin
                  </Badge>
                )}
              </div>
              {!searchQuery.trim() && (
                <p className="truncate text-[11px] text-muted-foreground">
                  {activeNavMeta.description}
                </p>
              )}
            </div>

            <div className="flex items-center gap-2">
              {showKeyToggles && (
                <div className="flex items-center gap-1.5">
                  {selectedSection !== "personal_vault" && (
                    <Button
                      type="button"
                      variant="ghost"
                      size="xs"
                      onClick={() => setShowTechnicalKeys((p) => !p)}
                      aria-pressed={showTechnicalKeys}
                    >
                      {showTechnicalKeys ? "Hide Technical Keys" : "Show Technical Keys"}
                    </Button>
                  )}
                  {hasSecretInputs && (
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
                  )}
                </div>
              )}
            </div>
          </header>
        )}

        <div
          ref={isFullBleedLogs ? undefined : scrollBind.ref}
          onScroll={isFullBleedLogs ? undefined : scrollBind.onScroll}
          className={cn(
            "flex-1",
            isFullBleedLogs
              ? "flex min-h-0 flex-col overflow-hidden"
              : "sl-scroll-thin overflow-y-auto px-6 py-5",
          )}
        >
          <div
            className={cn(
              isFullBleedLogs
                ? "flex min-h-0 flex-1 flex-col overflow-hidden"
                : cn("mx-auto w-full space-y-4", isWide ? "max-w-5xl" : "max-w-3xl"),
            )}
          >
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
              logsRunFilter={logsRunFilter}
              onClearLogsRunFilter={onClearLogsRunFilter}
              onRequestNavigate={requestNavigate}
              onClearSearch={() => setSearchQuery("")}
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
              onSectionDirtyChange={handleSectionDirtyChange}
              onStatus={reportStatus}
            />

            {!isFullBleedLogs && (
              <StickySaveBar
                dirtyCount={stickyDirtyCount}
                saving={saving}
                error={saveError}
                savedMessage={savedNotice}
                wide={isWide}
                onDismissError={() => setSaveError(null)}
                onDiscard={handleDiscardChanges}
                onSave={() => void handleSaveStructured()}
              />
            )}
          </div>
        </div>
      </div>

      <PamHydrationModal
        open={pamOpen}
        onClose={() => setPamOpen(false)}
        defaultProvider={draft.secret_provider || "hashicorp_vault"}
        providerUrls={{
          hashicorp_vault: draft.vault_url,
          onepassword_connect: draft.onepassword_url,
          bitwarden: draft.bitwarden_url,
          secret_server: draft.tss_url,
          akeyless: draft.akeyless_url,
        }}
        onHydrated={(count) => {
          void (async () => {
            await onSettingsUpdated();
            await Promise.all([
              loadSettings(data.target_profile),
              HEALTH_SECTIONS.has(selectedSection) ? loadHealth() : Promise.resolve(),
            ]);
            reportStatus(`Hydrated ${count} secret(s) in memory from PAM.`);
          })();
        }}
        onError={reportStatus}
      />

      <UnsavedChangesDialog
        open={pendingNav !== null}
        dirtyCount={totalUnsavedCount}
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
