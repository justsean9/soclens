import { useEffect, useMemo, useState } from "react";
import { ShieldAlert } from "lucide-react";
import { Badge } from "../components/ui/badge";
import { Button } from "../components/ui/button";
import { Card } from "../components/ui/card";
import { Input } from "../components/ui/input";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "../components/ui/select";
import { soclensApi } from "../ipc/client";
import {
  buildInitialSettingsDraft,
  computeDirtySettingUpdates,
  isSettingDbControlled,
  isSettingLocked,
} from "../lib/settingsUtils";
import { cn } from "../lib/utils";
import type {
  BootstrapState,
  ConnectorHealthCard,
  SettingsViewProps,
  StructuredSettingsPayload,
} from "../types";
import { PamHydrationModal } from "./settings/PamHydrationModal";
import { AppearanceSection } from "./settings/AppearanceSection";
import { SettingsCategoryPanel } from "./settings/SettingsCategoryPanel";
import { SettingsHealthStrip } from "./settings/SettingsHealthStrip";

export function SettingsView({
  activeThemeId,
  preferences,
  policy,
  branding,
  settings,
  uiZoom,
  textScale,
  onSelectTheme,
  onChangeUiZoom,
  onChangeTextScale,
  onResetDisplayScale,
  onSaveDesktopPrefs,
  onSettingsUpdated,
  onBootstrapUpdated,
  onStatus,
  onNavigateAdmin,
}: SettingsViewProps) {
  const [data, setData] = useState<StructuredSettingsPayload | null>(null);
  const [selectedCat, setSelectedCat] = useState("recorded_future");
  const [draft, setDraft] = useState<Record<string, string>>({});
  const [initialValues, setInitialValues] = useState<Record<string, string>>({});
  const [clearKeys, setClearKeys] = useState<string[]>([]);
  const [searchQuery, setSearchQuery] = useState("");
  const [showSecrets, setShowSecrets] = useState(false);
  const [importPath, setImportPath] = useState("");
  const [newProfile, setNewProfile] = useState("");
  const [showNewProfile, setShowNewProfile] = useState(false);
  const [pamOpen, setPamOpen] = useState(false);
  const [healthCards, setHealthCards] = useState<ConnectorHealthCard[]>([]);
  const [healthLoading, setHealthLoading] = useState(false);
  const [healthError, setHealthError] = useState("");
  const [loadError, setLoadError] = useState("");
  const [rehydrating, setRehydrating] = useState(false);
  const [statusMsg, setStatusMsg] = useState("");
  const [saving, setSaving] = useState(false);

  const reportStatus = (msg: string) => {
    setStatusMsg(msg);
    onStatus?.(msg);
  };

  const loadHealth = async () => {
    setHealthLoading(true);
    setHealthError("");
    try {
      const cards = await soclensApi.testConnectorHealth();
      if (Array.isArray(cards)) {
        setHealthCards(cards);
      }
    } catch (err) {
      const msg = String(err);
      setHealthError(msg);
      reportStatus(`Connector health test failed: ${msg}`);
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
    if (
      selectedCat !== "_user_profile" &&
      selectedCat !== "_appearance" &&
      res.categories.length > 0 &&
      !res.categories.some((c) => c.id === selectedCat)
    ) {
      setSelectedCat(res.categories[0].id);
    }
  };

  useEffect(() => {
    void loadSettings().catch((err) => setLoadError(String(err)));
    void loadHealth();
  }, []);

  const dirtySummary = useMemo(
    () =>
      data
        ? computeDirtySettingUpdates(data.settings, draft, initialValues, clearKeys)
        : { updates: {}, effectiveClearKeys: [], dirtyCount: 0 },
    [data, draft, initialValues, clearKeys],
  );
  const dirtyCount = dirtySummary.dirtyCount;

  const hydrationStats = useMemo(() => {
    if (!data) return { secretsCount: 0, dbManagedCount: 0 };
    const secretsCount =
      data.hydrated_secrets_count ??
      data.settings.filter((s) => s.secret && s.configured).length;
    const dbManagedCount =
      data.db_controlled_count ??
      data.settings.filter((s) => isSettingDbControlled(s)).length;
    return { secretsCount, dbManagedCount };
  }, [data]);

  if (!data) {
    return (
      <div className="p-6 text-xs text-muted-foreground">
        {loadError ? (
          <Card className="max-w-lg space-y-2 border-destructive/60 bg-destructive-bg/40 p-4 text-foreground">
            <div className="font-semibold text-destructive-bright">
              Failed to load structured settings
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
    if (onBootstrapUpdated) {
      onBootstrapUpdated(next);
    } else {
      await onSettingsUpdated();
    }
    await loadSettings(data?.target_profile);
    await loadHealth();
    reportStatus(message);
  }

  async function handleSaveStructured() {
    if (!data) return;
    setSaving(true);
    try {
      const { updates, effectiveClearKeys } = computeDirtySettingUpdates(
        data.settings,
        draft,
        initialValues,
        clearKeys,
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
          ? `Saved ${changedTotal} updated setting(s) cleanly without clobbering hydrated keys.`
          : "Settings verified (no local overrides modified).",
      );
    } catch (e) {
      reportStatus(String(e));
    } finally {
      setSaving(false);
    }
  }

  async function handleResetCategory() {
    if (!data) return;
    const catKeys = data.settings
      .filter((s) => s.category === selectedCat && !isSettingLocked(s))
      .map((s) => s.key);
    if (catKeys.length === 0) {
      reportStatus(`No unlocked local keys to reset in ${selectedCat}.`);
      return;
    }
    setSaving(true);
    try {
      const next = await soclensApi.saveStructuredSettings(
        data.target_profile,
        {},
        catKeys,
      );
      await applyFreshBootstrap(next, `Reset ${catKeys.length} unlocked key(s) in ${selectedCat}.`);
    } catch (e) {
      reportStatus(String(e));
    } finally {
      setSaving(false);
    }
  }

  async function handleRehydrateFromDb() {
    if (!data) return;
    setRehydrating(true);
    try {
      const next = await soclensApi.rehydrateSettings(data.target_profile);
      if (next && typeof next === "object" && "settings" in next) {
        await applyFreshBootstrap(
          next,
          `Re-hydrated settings from ${data.db_backend || "storage"} (${next.configured_secrets?.length ?? 0} key(s) ready).`,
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

  function handleClearUnsaved() {
    setDraft({ ...initialValues });
    setClearKeys([]);
    reportStatus("Cleared unsaved edits.");
  }

  async function handleSwitchProfile(val: string) {
    const next = await soclensApi.switchOrCreateProfile(val);
    if (onBootstrapUpdated) onBootstrapUpdated(next);
    else await onSettingsUpdated();
    await loadSettings(val);
    await loadHealth();
    reportStatus(`Switched to profile '${val}'.`);
  }

  async function handleCreateProfile() {
    const clean = newProfile.trim();
    if (!clean) return;
    const next = await soclensApi.switchOrCreateProfile(clean);
    setNewProfile("");
    setShowNewProfile(false);
    if (onBootstrapUpdated) onBootstrapUpdated(next);
    else await onSettingsUpdated();
    await loadSettings(clean);
    await loadHealth();
    reportStatus(`Created & activated profile '${clean}'.`);
  }

  return (
    <div className="flex h-full min-h-0 flex-col overflow-hidden bg-background">
      {/* Top Toolbar */}
      <div className="space-y-2 border-b border-border bg-header px-4 py-2.5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-2">
            <strong className="text-xs font-bold text-bright">User Settings</strong>
            <Badge variant="ok">STORE ENCRYPTED</Badge>
            <Badge variant={hydrationStats.secretsCount > 0 ? "ok" : "warn"}>
              {hydrationStats.secretsCount} API Key{hydrationStats.secretsCount === 1 ? "" : "s"} Ready
            </Badge>
            {hydrationStats.dbManagedCount > 0 && (
              <Badge variant="cyan">{hydrationStats.dbManagedCount} DB Admin Managed</Badge>
            )}

            <span className="text-[11px] text-muted-foreground">Profile:</span>
            <Select value={data.target_profile} onValueChange={(v) => void handleSwitchProfile(v)}>
              <SelectTrigger className="h-7 w-40">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {data.profiles.map((p) => (
                  <SelectItem key={p} value={p}>
                    {p === data.active_profile ? `${p} (Active)` : p}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>

            {showNewProfile ? (
              <div className="flex items-center gap-1">
                <Input
                  className="h-7 w-32"
                  value={newProfile}
                  onChange={(e) => setNewProfile(e.target.value)}
                  placeholder="Profile name..."
                />
                <Button type="button" variant="default" size="xs" onClick={() => void handleCreateProfile()}>
                  Create
                </Button>
                <Button type="button" variant="ghost" size="xs" onClick={() => setShowNewProfile(false)}>
                  Cancel
                </Button>
              </div>
            ) : (
              <Button type="button" variant="outline" size="xs" onClick={() => setShowNewProfile(true)}>
                + Profile
              </Button>
            )}

            <Button
              type="button"
              variant="ghost"
              size="xs"
              disabled={dirtyCount === 0}
              onClick={handleClearUnsaved}
            >
              Clear
            </Button>

            <Button
              type="button"
              variant="destructive"
              size="xs"
              disabled={saving}
              onClick={() => void handleResetCategory()}
              title="Clear all saved keys in the active category"
            >
              Delete
            </Button>

            <Input
              className="h-7 w-56"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder={`Search ${data.settings.length} setting keys / ENV vars...`}
            />
          </div>

          <div className="flex flex-wrap items-center gap-1.5">
            <Button
              type="button"
              variant="outline"
              size="xs"
              onClick={() => setShowSecrets((prev) => !prev)}
            >
              {showSecrets ? "Mask Secrets: ON" : "Show Masked Refs: OFF"}
            </Button>
            <Button
              type="button"
              variant="cyan"
              size="xs"
              onClick={() => setPamOpen(true)}
            >
              Hydrate PAM / Vault
            </Button>
            <Button
              type="button"
              variant="outline"
              size="xs"
              disabled={rehydrating}
              onClick={() => void handleRehydrateFromDb()}
              title="Re-pull PostgreSQL admin_controlled_settings and user_credentials"
            >
              {rehydrating ? "Hydrating..." : "Re-Hydrate DB"}
            </Button>
            <Button
              type="button"
              variant="outline"
              size="xs"
              disabled={healthLoading}
              onClick={() => {
                void loadHealth();
                reportStatus("Tested all connector health statuses.");
              }}
            >
              {healthLoading ? "Testing..." : "Test All Connections"}
            </Button>
            <Button
              type="button"
              variant="ok"
              size="xs"
              disabled={saving}
              onClick={() => void handleSaveStructured()}
            >
              {saving
                ? "Saving..."
                : dirtyCount > 0
                  ? `Save Settings (${dirtyCount})`
                  : "Save Settings"}
            </Button>
          </div>
        </div>

        {/* 6-Card Connection Health Strip */}
        <SettingsHealthStrip
          cards={healthCards}
          loading={healthLoading}
          error={healthError}
          onJumpCategory={(catId) => {
            setSearchQuery("");
            setSelectedCat(catId);
          }}
          onRefreshHealth={() => void loadHealth()}
        />
      </div>

      {/* Main Split Area */}
      <div className="flex min-h-0 flex-1 overflow-hidden">
        <aside className="w-64 shrink-0 space-y-1 overflow-y-auto border-r border-border bg-header p-3">
          <button
            type="button"
            onClick={() => {
              setSearchQuery("");
              setSelectedCat("_user_profile");
            }}
            className={cn(
              "w-full rounded-md border px-2.5 py-1.5 text-left text-xs font-semibold transition-colors",
              selectedCat === "_user_profile" && !searchQuery
                ? "border-accent-brand bg-accent-active text-bright"
                : "border-transparent text-muted-foreground hover:bg-accent hover:text-bright",
            )}
          >
            0. User Profile &amp; API Keys
          </button>

          <div className="pt-1 text-[10px] font-bold uppercase tracking-wider text-dim">
            Connector &amp; Engine Categories
          </div>

          {data.categories.map((c) => (
            <button
              key={c.id}
              type="button"
              onClick={() => {
                setSearchQuery("");
                setSelectedCat(c.id);
              }}
              className={cn(
                "w-full rounded-md border px-2.5 py-1.5 text-left text-xs font-semibold transition-colors",
                selectedCat === c.id && !searchQuery
                  ? "border-accent-brand bg-accent-active text-bright"
                  : "border-transparent text-muted-foreground hover:bg-accent hover:text-bright",
              )}
            >
              {c.label}
            </button>
          ))}

          <button
            type="button"
            onClick={() => {
              setSearchQuery("");
              setSelectedCat("_appearance");
            }}
            className={cn(
              "mt-2 w-full rounded-md border px-2.5 py-1.5 text-left text-xs font-semibold transition-colors",
              selectedCat === "_appearance" && !searchQuery
                ? "border-accent-brand bg-accent-active text-bright"
                : "border-transparent text-muted-foreground hover:bg-accent hover:text-bright",
            )}
          >
            Appearance &amp; Theme
          </button>

          {onNavigateAdmin && (
            <div className="pt-3">
              <Button
                type="button"
                variant="outline"
                size="xs"
                className="w-full"
                onClick={onNavigateAdmin}
              >
                <ShieldAlert className="h-3.5 w-3.5" />
                Open Admin Workbench →
              </Button>
            </div>
          )}
        </aside>

        <div className="flex-1 space-y-3 overflow-y-auto p-4">
          <Card className="sl-card flex flex-wrap items-center justify-between gap-2 px-3.5 py-2.5">
            <div className="text-[11px] text-muted-foreground">
              Store: <code className="font-mono text-foreground">{data.settings_path}</code> •{" "}
              {data.encryption_summary}
            </div>
            <div className="flex items-center gap-2">
              <Input
                className="h-7 w-64"
                value={importPath}
                onChange={(e) => setImportPath(e.target.value)}
                placeholder="Import settings.json from path..."
              />
              <Button
                type="button"
                variant="cyan"
                size="xs"
                onClick={async () => {
                  if (!importPath.trim()) return;
                  try {
                    const next = await soclensApi.importSettingsFromPath(importPath.trim());
                    setImportPath("");
                    await applyFreshBootstrap(next, "Imported settings.json successfully.");
                  } catch (e) {
                    reportStatus(String(e));
                  }
                }}
              >
                Import settings.json
              </Button>
            </div>
          </Card>

          {statusMsg && (
            <Badge variant="default" className="px-3 py-1 text-xs">
              {statusMsg}
            </Badge>
          )}

          {!searchQuery.trim() && selectedCat === "_appearance" ? (
            <AppearanceSection
              activeThemeId={activeThemeId}
              preferences={preferences}
              uiZoom={uiZoom}
              textScale={textScale}
              onSelectTheme={onSelectTheme}
              onChangeUiZoom={onChangeUiZoom}
              onChangeTextScale={onChangeTextScale}
              onResetDisplayScale={onResetDisplayScale}
              onSaveDesktopPrefs={onSaveDesktopPrefs}
            />
          ) : (
            <SettingsCategoryPanel
              data={data}
              selectedCat={selectedCat}
              searchQuery={searchQuery}
              draft={draft}
              clearKeys={clearKeys}
              showSecrets={showSecrets}
              saving={saving}
              healthCards={healthCards}
              healthLoading={healthLoading}
              onTestHealth={() => void loadHealth()}
              activeThemeId={activeThemeId}
              preferences={preferences}
              policy={policy}
              branding={branding}
              settings={settings}
              onChangeDraft={(key, value) => {
                setDraft((prev) => ({ ...prev, [key]: value }));
                setClearKeys((prev) => prev.filter((k) => k !== key));
              }}
              onClearKey={(key) => {
                setClearKeys((prev) => (prev.includes(key) ? prev : [...prev, key]));
                setDraft((prev) => ({ ...prev, [key]: "" }));
              }}
              onSaveStructured={handleSaveStructured}
              onResetCategory={handleResetCategory}
              onAppliedBootstrap={applyFreshBootstrap}
              onSelectTheme={onSelectTheme}
              onSaveDesktopPrefs={onSaveDesktopPrefs}
              onBootstrapUpdated={onBootstrapUpdated}
              onSettingsUpdated={onSettingsUpdated}
              onStatus={reportStatus}
            />
          )}
        </div>
      </div>

      <PamHydrationModal
        open={pamOpen}
        onClose={() => setPamOpen(false)}
        defaultProvider={draft.secret_provider || settings.pam_provider}
        defaultBaseUrl={
          draft.vault_url ||
          draft.onepassword_url ||
          draft.bitwarden_url ||
          draft.tss_url ||
          draft.akeyless_url ||
          settings.pam_url
        }
        onHydrated={(count) => {
          void loadSettings(data.target_profile);
          void loadHealth();
          reportStatus(`Hydrated ${count} secret(s) into local encrypted vault.`);
        }}
        onError={reportStatus}
      />
    </div>
  );
}
