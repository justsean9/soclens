import { useEffect, useState } from "react";
import { KeyRound } from "lucide-react";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Card } from "../../components/ui/card";
import { Input } from "../../components/ui/input";
import { soclensApi } from "../../ipc/client";
import { describeSettingSource, isSettingLocked } from "../../lib/settingsUtils";
import type {
  AIPolicyConfig,
  AppPreferences,
  BootstrapState,
  ConnectorSettings,
  SanitizedSettingItem,
  UiBranding,
  UserCredentialSummary,
} from "../../types";
import { SplunkEsUserPicker } from "./SplunkEsUserPicker";

/* ── Profile & Identity ───────────────────────────────────────────────── */

interface ProfileIdentityPanelProps {
  preferences: AppPreferences;
  settings: ConnectorSettings;
  draft: Record<string, string>;
  settingItems: SanitizedSettingItem[];
  targetProfile: string;
  allowLocked: boolean;
  enabledIntegrations?: ReadonlySet<string>;
  onChangeDraft: (key: string, value: string) => void;
  onSaveDesktopPrefs: (prefs: AppPreferences) => Promise<void>;
  onAppliedBootstrap: (next: BootstrapState, message: string) => Promise<void>;
  onStatus: (msg: string) => void;
}

export function ProfileIdentityPanel({
  preferences,
  settings,
  draft,
  settingItems,
  targetProfile,
  allowLocked,
  enabledIntegrations,
  onChangeDraft,
  onSaveDesktopPrefs,
  onAppliedBootstrap,
  onStatus,
}: ProfileIdentityPanelProps) {
  const esUserItem = settingItems.find((it) => it.key === "splunk_es_user");
  const esUserLocked = Boolean(esUserItem && isSettingLocked(esUserItem)) && !allowLocked;
  const showSplunkOwner = !enabledIntegrations || enabledIntegrations.has("splunk");
  const showRfUser = !enabledIntegrations || enabledIntegrations.has("recorded_future");

  const [analystId, setAnalystId] = useState(
    preferences.manual_analyst_id ?? draft.soclens_analyst_id ?? "",
  );
  const [displayName, setDisplayName] = useState(settings.custom_fields?.display_name ?? "");
  const [esOwner, setEsOwner] = useState(
    draft.splunk_es_user ?? settings.custom_fields?.splunk_es_user ?? "",
  );
  const [rfUser, setRfUser] = useState(settings.custom_fields?.rf_user_account ?? "");
  const [timezone, setTimezone] = useState(preferences.timezone || "America/New_York");
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    setAnalystId(preferences.manual_analyst_id ?? draft.soclens_analyst_id ?? "");
    setTimezone(preferences.timezone || "America/New_York");
  }, [preferences.manual_analyst_id, preferences.timezone, draft.soclens_analyst_id]);

  useEffect(() => {
    setDisplayName(settings.custom_fields?.display_name ?? "");
    setEsOwner(draft.splunk_es_user ?? settings.custom_fields?.splunk_es_user ?? "");
    setRfUser(settings.custom_fields?.rf_user_account ?? "");
  }, [
    draft.splunk_es_user,
    settings.custom_fields?.display_name,
    settings.custom_fields?.splunk_es_user,
    settings.custom_fields?.rf_user_account,
  ]);

  async function handleSave() {
    setSaving(true);
    try {
      await onSaveDesktopPrefs({
        ...preferences,
        manual_analyst_id: analystId.trim() || null,
        timezone: timezone.trim() || "America/New_York",
      });
      const updates: Record<string, string> = {};
      const clears: string[] = [];
      const pairs: Array<readonly [string, string]> = [
        ["soclens_analyst_id", analystId.trim()],
        ["display_name", displayName.trim()],
        ["rf_user_account", rfUser.trim()],
        ["soclens_timezone", timezone.trim() || "America/New_York"],
      ];
      if (!esUserLocked) {
        pairs.push(["splunk_es_user", esOwner.trim()]);
      }
      for (const [k, v] of pairs) {
        if (v) updates[k] = v;
        else clears.push(k);
      }
      onChangeDraft("soclens_analyst_id", analystId.trim());
      if (!esUserLocked) onChangeDraft("splunk_es_user", esOwner.trim());
      const next = await soclensApi.saveStructuredSettings(targetProfile, updates, clears);
      await onAppliedBootstrap(next, "Profile & identity preferences saved.");
    } catch (err) {
      onStatus(`Failed to save profile: ${String(err)}`);
    } finally {
      setSaving(false);
    }
  }

  return (
    <Card className="sl-card space-y-4 border-border/60 bg-card p-5" data-testid="settings-profile-panel">
      <div className="border-b border-border/45 pb-3">
        <h3 className="text-sm font-semibold text-bright">Profile &amp; Identity</h3>
        <p className="text-xs text-muted-foreground">
          Configure how your analyst identity, timezone, and default alert assignees appear across
          Queue Closeout and Threat Hunt.
        </p>
      </div>

      <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
        <div className="space-y-1">
          <label className="text-xs font-semibold text-bright">Analyst ID</label>
          <Input
            className="font-mono text-xs"
            value={analystId}
            onChange={(e) => setAnalystId(e.target.value)}
            placeholder="Blank = OS / DB auto-detect"
          />
          <p className="text-[11px] text-dim">Used for audit trails and queue assignment.</p>
        </div>

        <div className="space-y-1">
          <label className="text-xs font-semibold text-bright">Display Name</label>
          <Input
            className="text-xs"
            value={displayName}
            onChange={(e) => setDisplayName(e.target.value)}
            placeholder="Your name in chats and notes"
          />
        </div>

        {showSplunkOwner && (
          <div className="space-y-1">
            <label className="text-xs font-semibold text-bright">Splunk ES Default Owner</label>
            <SplunkEsUserPicker
              value={esOwner}
              disabled={esUserLocked}
              onChange={(v) => {
                setEsOwner(v);
                onChangeDraft("splunk_es_user", v);
              }}
              onStatus={onStatus}
            />
            {esUserLocked && <p className="text-[11px] text-dim">Managed by Org Admin.</p>}
          </div>
        )}

        {showRfUser && (
          <div className="space-y-1">
            <label className="text-xs font-semibold text-bright">
              Recorded Future Fallback User
            </label>
            <Input
              className="font-mono text-xs"
              value={rfUser}
              onChange={(e) => setRfUser(e.target.value)}
              placeholder="uhash:... or analyst email"
            />
          </div>
        )}

        <div className="space-y-1">
          <label className="text-xs font-semibold text-bright">Display Timezone</label>
          <Input
            className="font-mono text-xs"
            value={timezone}
            onChange={(e) => setTimezone(e.target.value)}
            placeholder="America/New_York or UTC"
          />
        </div>
      </div>

      <div className="flex justify-end border-t border-border/40 pt-3">
        <Button type="button" size="xs" disabled={saving} onClick={() => void handleSave()}>
          {saving ? "Saving..." : "Save Profile"}
        </Button>
      </div>
    </Card>
  );
}

/* ── Personal Credentials & Vault ─────────────────────────────────────── */

interface PersonalVaultPanelProps {
  preferences: AppPreferences;
  settings: ConnectorSettings;
  policy: AIPolicyConfig;
  branding: UiBranding;
  settingItems: SanitizedSettingItem[];
  userCredentials: UserCredentialSummary[];
  enabledIntegrations?: ReadonlySet<string>;
  onBootstrapUpdated?: (next: BootstrapState) => void;
  onSettingsUpdated: () => Promise<void>;
  onOpenPamModal: () => void;
  onStatus: (msg: string) => void;
}

export function PersonalVaultPanel({
  preferences,
  settings,
  policy,
  branding,
  settingItems,
  userCredentials,
  enabledIntegrations,
  onBootstrapUpdated,
  onSettingsUpdated,
  onOpenPamModal,
  onStatus,
}: PersonalVaultPanelProps) {
  const itemByKey = new Map(settingItems.map((it) => [it.key, it]));
  const s1Spec = itemByKey.get("s1_api_token");
  const splunkSpec = itemByKey.get("splunk_token");
  const rfSpec = itemByKey.get("rf_api_token");

  const [vaultPassphrase, setVaultPassphrase] = useState("");
  const [s1Token, setS1Token] = useState("");
  const [splunkToken, setSplunkToken] = useState("");
  const [rfToken, setRfToken] = useState("");
  const [saving, setSaving] = useState(false);

  async function handleSaveVault() {
    setSaving(true);
    try {
      const secrets: Record<string, string> = {};
      if (s1Token.trim()) secrets.s1_token = s1Token.trim();
      if (splunkToken.trim()) secrets.splunk_token = splunkToken.trim();
      if (rfToken.trim()) secrets.rf_token = rfToken.trim();

      const next = await soclensApi.saveSettings({
        settings,
        policy,
        preferences,
        branding,
        secrets: Object.keys(secrets).length > 0 ? secrets : undefined,
        vaultPassphrase: vaultPassphrase.trim() || undefined,
      });
      setS1Token("");
      setSplunkToken("");
      setRfToken("");
      if (onBootstrapUpdated) onBootstrapUpdated(next);
      else await onSettingsUpdated();
      onStatus("Personal credentials encrypted and stored in local vault.");
    } catch (err) {
      onStatus(`Vault update failed: ${String(err)}`);
    } finally {
      setSaving(false);
    }
  }

  const vaultEntries = [
    { id: "sentinelone", label: "SentinelOne Token", spec: s1Spec, val: s1Token, set: setS1Token },
    { id: "splunk", label: "Splunk / ES Token", spec: splunkSpec, val: splunkToken, set: setSplunkToken },
    { id: "recorded_future", label: "Recorded Future Token", spec: rfSpec, val: rfToken, set: setRfToken },
  ].filter((e) => !enabledIntegrations || enabledIntegrations.has(e.id));

  return (
    <div className="space-y-4" data-testid="settings-personal-vault">
      <Card className="sl-card space-y-4 border-border/60 bg-card p-5">
        <div className="flex flex-wrap items-start justify-between gap-3 border-b border-border/45 pb-3">
          <div>
            <h3 className="text-sm font-semibold text-bright">Personal Credentials &amp; Vault</h3>
            <p className="text-xs text-muted-foreground">
              Store personal API token overrides encrypted locally with OS keyring protection, or
              hydrate session-only credentials from PAM.
            </p>
          </div>
          <Button type="button" variant="cyan" size="xs" onClick={onOpenPamModal}>
            <KeyRound className="h-3.5 w-3.5" aria-hidden="true" />
            Hydrate PAM / Vault
          </Button>
        </div>

        {vaultEntries.length === 0 ? (
          <div className="rounded-md border border-dashed border-border/70 px-4 py-4 text-center text-xs text-muted-foreground">
            No personal-override integrations (Splunk, SentinelOne, Recorded Future) are currently enabled.
          </div>
        ) : (
          <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
            {vaultEntries.map(({ label, spec, val, set }) => (
              <div key={label} className="space-y-1">
                <div className="flex items-center justify-between gap-1">
                  <label className="text-xs font-semibold text-bright">{label}</label>
                  {spec && (
                    <Badge variant={describeSettingSource(spec).variant} className="text-[9.5px]">
                      {describeSettingSource(spec).label}
                    </Badge>
                  )}
                </div>
                <Input
                  type="password"
                  className="font-mono text-xs"
                  value={val}
                  onChange={(e) => set(e.target.value)}
                  placeholder={spec?.configured ? "Configured — type to override" : "Enter token..."}
                />
              </div>
            ))}
          </div>
        )}

        <div className="grid grid-cols-1 items-end gap-3 border-t border-border/40 pt-3 sm:grid-cols-[1fr_auto]">
          <div className="space-y-1">
            <label className="text-xs font-semibold text-bright">
              Local Vault Passphrase (Optional Fallback)
            </label>
            <Input
              type="password"
              value={vaultPassphrase}
              onChange={(e) => setVaultPassphrase(e.target.value)}
              placeholder="Min 12 characters if OS keyring is unavailable..."
            />
          </div>
          <Button type="button" size="xs" disabled={saving} onClick={() => void handleSaveVault()}>
            {saving ? "Encrypting..." : "Encrypt & Save Vault"}
          </Button>
        </div>
      </Card>

      {userCredentials.length > 0 && (
        <Card className="sl-card space-y-2.5 border-border/60 bg-card p-4">
          <div className="flex items-center justify-between">
            <strong className="text-xs text-bright">
              Hydrated User Credentials ({userCredentials.length})
            </strong>
            <Badge variant="cyan" className="text-[10px]">
              Session Ready
            </Badge>
          </div>
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-3">
            {userCredentials.map((cred) => (
              <div
                key={`${cred.service}-${cred.instance_id}-${cred.username}`}
                className="rounded-md bg-surface p-2.5 text-[11px]"
              >
                <div className="flex items-center justify-between gap-1">
                  <strong className="font-mono text-bright">{cred.service}</strong>
                  <Badge variant={cred.has_secret ? "ok" : "secondary"} className="text-[9.5px]">
                    {cred.has_secret ? "Stored" : "No Secret"}
                  </Badge>
                </div>
                <div className="mt-0.5 truncate text-muted-foreground">
                  {cred.username || "Default user"}
                </div>
              </div>
            ))}
          </div>
        </Card>
      )}
    </div>
  );
}
