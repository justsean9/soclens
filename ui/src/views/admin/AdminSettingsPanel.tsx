import { useEffect, useState } from "react";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Card } from "../../components/ui/card";
import { Input } from "../../components/ui/input";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "../../components/ui/select";
import { soclensApi } from "../../ipc/client";
import { DEFAULT_BUILT_IN_PROVIDERS } from "../../lib/alertProviders";
import {
  buildInitialSettingsDraft,
  computeDirtySettingUpdates,
} from "../../lib/settingsUtils";
import { cn } from "../../lib/utils";
import type {
  BootstrapState,
  CustomProviderConfig,
  ProviderDescriptor,
  StructuredSettingsPayload,
} from "../../types";
import { PamHydrationModal, resolvePamProviderBaseUrl } from "../settings/PamHydrationModal";
import { SettingsCategoryPanel } from "../settings/SettingsCategoryPanel";
import { AdminDbControlledSection } from "./AdminDbControlledSection";
import { PluggableSourcesSection } from "./PluggableSourcesSection";

interface AdminSettingsPanelProps {
  bootstrap: BootstrapState;
  activeThemeId: string;
  providers?: ProviderDescriptor[];
  onSelectTheme: (id: string) => void;
  onBootstrapUpdated: (next: BootstrapState) => void;
  onRefresh: () => Promise<void>;
  onSaveCustomProvider?: (config: CustomProviderConfig) => Promise<ProviderDescriptor | null>;
  onDeleteCustomProvider?: (providerId: string) => Promise<boolean | void>;
  onStatus: (msg: string) => void;
}

export function AdminSettingsPanel({
  bootstrap,
  activeThemeId,
  providers,
  onSelectTheme,
  onBootstrapUpdated,
  onRefresh,
  onSaveCustomProvider,
  onDeleteCustomProvider,
  onStatus,
}: AdminSettingsPanelProps) {
  const [data, setData] = useState<StructuredSettingsPayload | null>(null);
  const [selectedCat, setSelectedCat] = useState("ai");
  const [draft, setDraft] = useState<Record<string, string>>({});
  const [initialValues, setInitialValues] = useState<Record<string, string>>({});
  const [clearKeys, setClearKeys] = useState<string[]>([]);
  const [searchQuery, setSearchQuery] = useState("");
  const [showSecrets, setShowSecrets] = useState(false);
  const [newProfile, setNewProfile] = useState("");
  const [pamOpen, setPamOpen] = useState(false);
  const [loadError, setLoadError] = useState("");
  const [rehydrating, setRehydrating] = useState(false);
  const [saving, setSaving] = useState(false);

  async function loadSettings(profile?: string) {
    setLoadError("");
    const res = await soclensApi.getStructuredSettings(profile);
    setData(res);
    const nextDraft = buildInitialSettingsDraft(res.settings);
    setDraft(nextDraft);
    setInitialValues(nextDraft);
    setClearKeys([]);
    if (
      res.categories.length > 0 &&
      !res.categories.some((c) => c.id === selectedCat)
    ) {
      setSelectedCat(res.categories[0].id);
    }
  }

  useEffect(() => {
    void loadSettings().catch((err) => setLoadError(String(err)));
  }, []);

  if (!data) {
    return (
      <div className="p-4 text-xs text-muted-foreground">
        {loadError ? (
          <Card className="max-w-lg space-y-2 border-destructive/60 bg-destructive-bg/40 p-3 text-foreground">
            <div className="font-semibold text-destructive-bright">
              Failed to load admin structured settings
            </div>
            <div className="font-mono text-[11px] text-muted-foreground">{loadError}</div>
            <Button
              type="button"
              size="xs"
              onClick={() => void loadSettings().catch((e) => setLoadError(String(e)))}
            >
              Retry
            </Button>
          </Card>
        ) : (
          "Loading admin structured settings..."
        )}
      </div>
    );
  }

  async function applyFreshBootstrap(next: BootstrapState, msg: string) {
    onBootstrapUpdated(next);
    await loadSettings(data?.target_profile);
    onStatus(msg);
  }

  async function handleRehydrateDb(customMsg?: string) {
    if (!data) return;
    setRehydrating(true);
    try {
      const next = await soclensApi.rehydrateSettings(data.target_profile);
      if (next && typeof next === "object" && "settings" in next) {
        await applyFreshBootstrap(
          next,
          customMsg ||
            `Re-hydrated from DB (${next.configured_secrets?.length ?? 0} key(s) ready, ${next.db_controlled_count ?? 0} DB-managed).`,
        );
      } else {
        await loadSettings(data.target_profile);
        await onRefresh();
        if (customMsg) onStatus(customMsg);
      }
    } catch (err) {
      onStatus(`DB re-hydration failed: ${String(err)}`);
    } finally {
      setRehydrating(false);
    }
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
        { allowLocked: true },
      );
      const next = await soclensApi.saveStructuredSettings(
        data.target_profile,
        updates,
        effectiveClearKeys,
      );
      await applyFreshBootstrap(next, "Admin profile settings saved & applied.");
    } catch (err) {
      onStatus(`Admin settings save failed: ${String(err)}`);
    } finally {
      setSaving(false);
    }
  }

  async function handleResetCategory() {
    if (!data) return;
    const catKeys = data.settings
      .filter((s) => s.category === selectedCat)
      .map((s) => s.key);
    if (catKeys.length === 0) return;
    setSaving(true);
    try {
      const next = await soclensApi.saveStructuredSettings(
        data.target_profile,
        {},
        catKeys,
      );
      await applyFreshBootstrap(next, `Reset ${catKeys.length} key(s) in ${selectedCat}.`);
    } catch (err) {
      onStatus(String(err));
    } finally {
      setSaving(false);
    }
  }

  return (
    <div className="space-y-3">
      <Card className="sl-card space-y-2.5 border-border/60 bg-card p-3.5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <strong className="text-xs text-bright">
              Admin Settings &amp; DB Sync ({bootstrap.active_workspace.backend})
            </strong>
            <div className="text-[11px] text-muted-foreground">
              Manage AI provider/model defaults, PostgreSQL DSN, connector credentials, and profiles directly inside Admin.
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-1.5">
            <Badge variant="ok">Profile: {data.target_profile}</Badge>
            <Button
              type="button"
              variant="outline"
              size="xs"
              onClick={() => setShowSecrets((p) => !p)}
            >
              {showSecrets ? "Mask Secrets" : "Show Masked"}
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
              onClick={() => void handleRehydrateDb()}
            >
              {rehydrating ? "Hydrating..." : "Re-Hydrate DB"}
            </Button>
            <Button
              type="button"
              variant="ok"
              size="xs"
              disabled={saving}
              onClick={() => void handleSaveStructured()}
            >
              {saving ? "Saving..." : "Save Admin Settings"}
            </Button>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <Select
            value={data.target_profile}
            onValueChange={async (val) => {
              const next = await soclensApi.switchOrCreateProfile(val);
              onBootstrapUpdated(next);
              await loadSettings(val);
              onStatus(`Switched active profile to '${val}'.`);
            }}
          >
            <SelectTrigger className="h-7 w-44">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {data.profiles.map((p) => (
                <SelectItem key={p} value={p}>
                  Profile: {p}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>

          <Input
            className="h-7 w-36"
            value={newProfile}
            onChange={(e) => setNewProfile(e.target.value)}
            placeholder="New profile..."
          />
          <Button
            type="button"
            variant="outline"
            size="xs"
            onClick={async () => {
              const clean = newProfile.trim();
              if (!clean) return;
              const next = await soclensApi.switchOrCreateProfile(clean);
              setNewProfile("");
              onBootstrapUpdated(next);
              await loadSettings(clean);
              onStatus(`Created & activated profile '${clean}'.`);
            }}
          >
            + Profile
          </Button>

          <Input
            className="h-7 min-w-[200px] flex-1"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Search setting keys / ENV vars..."
          />
        </div>

        <div className="sl-scroll-thin flex max-h-28 flex-wrap gap-1.5 overflow-y-auto pt-1 pr-1">
          {data.categories.map((c) => (
            <button
              key={c.id}
              type="button"
              onClick={() => {
                setSearchQuery("");
                setSelectedCat(c.id);
              }}
              className={cn(
                "rounded-md px-2.5 py-1 text-[11px] font-semibold transition-colors",
                selectedCat === c.id && !searchQuery
                  ? "bg-accent-active text-bright ring-1 ring-accent-brand/60"
                  : "bg-surface text-muted-foreground hover:bg-hover hover:text-bright",
              )}
            >
              {c.label}
            </button>
          ))}
        </div>
      </Card>

      <AdminDbControlledSection
        backend={data.db_backend || bootstrap.active_workspace.backend}
        targetProfile={data.target_profile}
        settingSpecs={data.settings}
        onChanged={(msg) => handleRehydrateDb(msg)}
        onStatus={onStatus}
      />

      <PluggableSourcesSection
        providers={providers?.length ? providers : DEFAULT_BUILT_IN_PROVIDERS}
        onSaveCustomProvider={onSaveCustomProvider}
        onDeleteCustomProvider={onDeleteCustomProvider}
        onStatus={onStatus}
      />

      <SettingsCategoryPanel
        data={data}
        selectedCat={selectedCat}
        searchQuery={searchQuery}
        draft={draft}
        clearKeys={clearKeys}
        showSecrets={showSecrets}
        saving={saving}
        allowLocked
        activeThemeId={activeThemeId}
        preferences={bootstrap.preferences}
        policy={bootstrap.policy}
        branding={bootstrap.branding}
        settings={bootstrap.settings}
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
        onSaveDesktopPrefs={async (prefs) => {
          const next = await soclensApi.saveSettings({
            settings: bootstrap.settings,
            policy: bootstrap.policy,
            preferences: prefs,
            branding: bootstrap.branding,
          });
          onBootstrapUpdated(next);
        }}
        onBootstrapUpdated={onBootstrapUpdated}
        onSettingsUpdated={onRefresh}
        onStatus={onStatus}
      />

      <PamHydrationModal
        open={pamOpen}
        onClose={() => setPamOpen(false)}
        defaultProvider={draft.secret_provider || bootstrap.settings.pam_provider}
        providerUrls={{
          hashicorp_vault: draft.vault_url,
          onepassword_connect: draft.onepassword_url,
          bitwarden: draft.bitwarden_url,
          secret_server: draft.tss_url,
          akeyless: draft.akeyless_url,
        }}
        defaultBaseUrl={resolvePamProviderBaseUrl(
          draft.secret_provider || bootstrap.settings.pam_provider,
          {
            hashicorp_vault: draft.vault_url,
            onepassword_connect: draft.onepassword_url,
            bitwarden: draft.bitwarden_url,
            secret_server: draft.tss_url,
            akeyless: draft.akeyless_url,
          },
          bootstrap.settings.pam_url,
          bootstrap.settings.pam_provider,
        )}
        onHydrated={(count) => {
          void loadSettings(data.target_profile);
          onStatus(`Hydrated ${count} secret(s) into process memory (zero disk persistence).`);
        }}
        onError={onStatus}
      />
    </div>
  );
}
