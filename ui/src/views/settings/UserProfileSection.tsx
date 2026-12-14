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
import { describeSettingSource, isSettingLocked } from "../../lib/settingsUtils";
import { HydratedUserPicker } from "./HydratedUserPicker";
import { SplunkEsUserPicker } from "./SplunkEsUserPicker";
import type {
  AIPolicyConfig,
  AppPreferences,
  BootstrapState,
  ConnectorSettings,
  SanitizedSettingItem,
  UiBranding,
  UserCredentialSummary,
} from "../../types";

interface UserProfileSectionProps {
  preferences: AppPreferences;
  settings: ConnectorSettings;
  policy: AIPolicyConfig;
  branding: UiBranding;
  draft: Record<string, string>;
  settingItems?: SanitizedSettingItem[];
  userCredentials?: UserCredentialSummary[];
  targetProfile: string;
  showTechnicalKeys?: boolean;
  allowLocked?: boolean;
  onChangeDraft: (key: string, value: string) => void;
  onSaveDesktopPrefs: (prefs: AppPreferences) => Promise<boolean | void>;
  onAppliedBootstrap?: (next: BootstrapState, message: string) => Promise<void>;
  onBootstrapUpdated?: (next: BootstrapState) => void;
  onSettingsUpdated: () => Promise<void>;
  onStatus: (msg: string) => void;
}

export function UserProfileSection({
  preferences,
  settings,
  policy,
  branding,
  draft,
  settingItems = [],
  userCredentials = [],
  targetProfile,
  showTechnicalKeys = false,
  allowLocked = false,
  onChangeDraft,
  onSaveDesktopPrefs,
  onAppliedBootstrap,
  onBootstrapUpdated,
  onSettingsUpdated,
  onStatus,
}: UserProfileSectionProps) {
  const itemByKey = new Map(settingItems.map((it) => [it.key, it]));
  const s1Spec = itemByKey.get("s1_api_token");
  const splunkSpec = itemByKey.get("splunk_token");
  const rfSpec = itemByKey.get("rf_api_token");
  const esUserItem = itemByKey.get("splunk_es_user");
  const esUserLocked = Boolean(esUserItem && isSettingLocked(esUserItem)) && !allowLocked;
  const [analystId, setAnalystId] = useState(
    preferences.manual_analyst_id ?? draft.soclens_analyst_id ?? "",
  );
  const [displayName, setDisplayName] = useState(
    settings.custom_fields?.display_name ?? "",
  );
  const [esOwner, setEsOwner] = useState(
    draft.splunk_es_user ?? settings.custom_fields?.splunk_es_user ?? "",
  );
  const [rfUser, setRfUser] = useState(
    settings.custom_fields?.rf_user_account ?? "",
  );
  const [irisUser, setIrisUser] = useState(
    settings.custom_fields?.dfir_iris_user ?? "",
  );
  const [openCtiUser, setOpenCtiUser] = useState(
    settings.custom_fields?.opencti_user ?? "",
  );
  const [elasticUser, setElasticUser] = useState(
    settings.custom_fields?.elastic_user ?? "",
  );
  const [mispUser, setMispUser] = useState(
    settings.custom_fields?.misp_user ?? "",
  );
  const [expiryDays, setExpiryDays] = useState(
    settings.custom_fields?.token_expiry_warning_days ?? "14",
  );

  useEffect(() => {
    setAnalystId(preferences.manual_analyst_id ?? draft.soclens_analyst_id ?? "");
  }, [preferences.manual_analyst_id, draft.soclens_analyst_id]);

  useEffect(() => {
    setDisplayName(settings.custom_fields?.display_name ?? "");
    setEsOwner(draft.splunk_es_user ?? settings.custom_fields?.splunk_es_user ?? "");
    setRfUser(settings.custom_fields?.rf_user_account ?? "");
    setIrisUser(settings.custom_fields?.dfir_iris_user ?? "");
    setOpenCtiUser(settings.custom_fields?.opencti_user ?? "");
    setElasticUser(settings.custom_fields?.elastic_user ?? "");
    setMispUser(settings.custom_fields?.misp_user ?? "");
    setExpiryDays(settings.custom_fields?.token_expiry_warning_days ?? "14");
  }, [
    draft.splunk_es_user,
    settings.custom_fields?.display_name,
    settings.custom_fields?.splunk_es_user,
    settings.custom_fields?.rf_user_account,
    settings.custom_fields?.dfir_iris_user,
    settings.custom_fields?.opencti_user,
    settings.custom_fields?.elastic_user,
    settings.custom_fields?.misp_user,
    settings.custom_fields?.token_expiry_warning_days,
  ]);

  const [vaultPassphrase, setVaultPassphrase] = useState("");
  const [s1Token, setS1Token] = useState("");
  const [splunkToken, setSplunkToken] = useState("");
  const [rfToken, setRfToken] = useState("");
  const [saving, setSaving] = useState(false);

  async function handleSaveUserProfile() {
    setSaving(true);
    try {
      const nextPrefs: AppPreferences = {
        ...preferences,
        manual_analyst_id: analystId.trim() || null,
      };
      await onSaveDesktopPrefs(nextPrefs);

      const cleanAid = analystId.trim();
      const cleanDisp = displayName.trim();
      const cleanEs = esOwner.trim();
      const cleanRf = rfUser.trim();
      const cleanExp = expiryDays.trim() || "14";

      onChangeDraft("soclens_analyst_id", cleanAid);
      if (!esUserLocked) {
        onChangeDraft("splunk_es_user", cleanEs);
      }

      const updates: Record<string, string> = {
        token_expiry_warning_days: cleanExp,
      };
      const clears: string[] = [];
      const fieldPairs: Array<readonly [string, string]> = [
        ["soclens_analyst_id", cleanAid],
        ["display_name", cleanDisp],
        ["rf_user_account", cleanRf],
        ["dfir_iris_user", irisUser.trim()],
        ["opencti_user", openCtiUser.trim()],
        ["elastic_user", elasticUser.trim()],
        ["misp_user", mispUser.trim()],
      ];
      if (!esUserLocked) {
        fieldPairs.push(["splunk_es_user", cleanEs]);
      }
      for (const [k, v] of fieldPairs) {
        if (v) updates[k] = v;
        else clears.push(k);
      }

      const next = await soclensApi.saveStructuredSettings(
        targetProfile,
        updates,
        clears,
      );
      const okMsg = cleanEs
        ? `User profile saved (Splunk ES Default Owner: ${cleanEs}).`
        : "User profile & assignee defaults saved.";
      if (onAppliedBootstrap) {
        await onAppliedBootstrap(next, okMsg);
      } else {
        if (onBootstrapUpdated) {
          onBootstrapUpdated(next);
        }
        await onSettingsUpdated();
        onStatus(okMsg);
      }
    } catch (err) {
      onStatus(`Failed to save user profile: ${String(err)}`);
    } finally {
      setSaving(false);
    }
  }

  async function handleSavePersonalVault() {
    setSaving(true);
    try {
      const secrets: Record<string, string> = {};
      if (s1Token.trim()) secrets.s1_token = s1Token.trim();
      if (splunkToken.trim()) secrets.splunk_token = splunkToken.trim();
      if (rfToken.trim()) secrets.rf_token = rfToken.trim();

      const nextSettings: ConnectorSettings = {
        ...settings,
        custom_fields: {
          ...settings.custom_fields,
          display_name: displayName.trim(),
          ...(esUserLocked ? {} : { splunk_es_user: esOwner.trim() }),
          rf_user_account: rfUser.trim(),
          dfir_iris_user: irisUser.trim(),
          opencti_user: openCtiUser.trim(),
          elastic_user: elasticUser.trim(),
          misp_user: mispUser.trim(),
          token_expiry_warning_days: expiryDays.trim() || "14",
        },
      };

      const next = await soclensApi.saveSettings({
        settings: nextSettings,
        policy,
        preferences: {
          ...preferences,
          manual_analyst_id: analystId.trim() || null,
        },
        branding,
        secrets: Object.keys(secrets).length > 0 ? secrets : undefined,
        vaultPassphrase: vaultPassphrase.trim() || undefined,
      });

      setS1Token("");
      setSplunkToken("");
      setRfToken("");
      if (onBootstrapUpdated) {
        onBootstrapUpdated(next);
      } else {
        await onSettingsUpdated();
      }
      onStatus("Personal API credentials encrypted in local vault.");
    } catch (err) {
      onStatus(`Vault update failed: ${String(err)}`);
    } finally {
      setSaving(false);
    }
  }

  return (
    <form onSubmit={(e) => e.preventDefault()} className="space-y-3">
      <Card className="sl-card space-y-2.5 border-warn/35 p-4">
        <div className="flex items-center justify-end gap-2">
          <Badge variant={vaultPassphrase.length >= 12 ? "ok" : "warn"}>
            {vaultPassphrase.length >= 12 ? "PASSPHRASE READY" : "KEYRING DEFAULT"}
          </Badge>
        </div>

        <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
          <div className="space-y-1">
            <label htmlFor="user-profile-vault-passphrase" className="text-[11px] font-semibold text-bright">
              Local Vault Passphrase
            </label>
            <Input
              id="user-profile-vault-passphrase"
              type="password"
              value={vaultPassphrase}
              onChange={(e) => setVaultPassphrase(e.target.value)}
              placeholder="Optional vault passphrase (min 12 chars)..."
            />
          </div>
          <div className="flex items-end justify-end">
            <Button
              type="button"
              variant="cyan"
              size="sm"
              disabled={saving}
              onClick={() => void handleSavePersonalVault()}
            >
              Encrypt &amp; Save Personal Vault
            </Button>
          </div>
        </div>
      </Card>

      <Card className="sl-card space-y-3 border-border/60 p-4">
        <strong className="text-xs text-bright">
          User Profile, Splunk ES &amp; Recorded Future Assignee
        </strong>

        <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
          <div className="space-y-1">
            <label className="text-[0.71875rem] font-semibold text-bright">Analyst ID</label>
            <Input
              value={analystId}
              onChange={(e) => setAnalystId(e.target.value)}
              placeholder="Blank = OS auto-detect"
              className="font-mono"
            />
          </div>
          <div className="space-y-1">
            <label className="text-[0.71875rem] font-semibold text-bright">Display Name</label>
            <Input
              value={displayName}
              onChange={(e) => setDisplayName(e.target.value)}
              placeholder="Display Name"
            />
          </div>
          <div className="space-y-1 md:col-span-2">
            <label className="text-[11.5px] font-semibold text-bright">
              Splunk ES User Profile (Default Owner)
              {showTechnicalKeys && (
                <span className="ml-1 font-mono text-[10.5px] font-normal text-dim">
                  (splunk_es_user)
                </span>
              )}
            </label>
            <SplunkEsUserPicker
              value={esOwner}
              disabled={esUserLocked}
              onChange={(nextVal) => {
                setEsOwner(nextVal);
                onChangeDraft("splunk_es_user", nextVal);
              }}
              onStatus={onStatus}
            />
          </div>
          <div className="space-y-1">
            <label className="text-[0.71875rem] font-semibold text-bright">
              Recorded Future User Account (Global Fallback)
            </label>
            <HydratedUserPicker
              integrationId="recorded_future"
              integrationLabel="Recorded Future"
              value={rfUser}
              ariaLabel="Recorded Future User Account (Global Fallback)"
              onChange={setRfUser}
              onStatus={onStatus}
            />
          </div>
          <div className="space-y-1">
            <label className="text-[0.71875rem] font-semibold text-bright">
              DFIR-IRIS Assignee Override
            </label>
            <HydratedUserPicker
              integrationId="dfir_iris"
              integrationLabel="DFIR-IRIS"
              value={irisUser}
              ariaLabel="DFIR-IRIS Assignee Override"
              onChange={setIrisUser}
              onStatus={onStatus}
            />
          </div>
          <div className="space-y-1">
            <label className="text-[0.71875rem] font-semibold text-bright">
              OpenCTI Assignee Override
            </label>
            <HydratedUserPicker
              integrationId="opencti"
              integrationLabel="OpenCTI"
              value={openCtiUser}
              ariaLabel="OpenCTI Assignee Override"
              onChange={setOpenCtiUser}
              onStatus={onStatus}
            />
          </div>
          <div className="space-y-1">
            <label className="text-[0.71875rem] font-semibold text-bright">
              Elastic Security Assignee Override
            </label>
            <HydratedUserPicker
              integrationId="elastic_security"
              integrationLabel="Elastic Security"
              value={elasticUser}
              ariaLabel="Elastic Security Assignee Override"
              onChange={setElasticUser}
              onStatus={onStatus}
            />
          </div>
          <div className="space-y-1">
            <label className="text-[0.71875rem] font-semibold text-bright">
              MISP Assignee Override
            </label>
            <HydratedUserPicker
              integrationId="misp"
              integrationLabel="MISP"
              value={mispUser}
              ariaLabel="MISP Assignee Override"
              onChange={setMispUser}
              onStatus={onStatus}
            />
          </div>
          <div className="space-y-1">
            <label className="text-[0.71875rem] font-semibold text-bright">
              Token Expiration Warning (Days)
            </label>
            <Select
              value={expiryDays || "14"}
              onValueChange={setExpiryDays}
            >
              <SelectTrigger aria-label="Token Expiration Warning (Days)" className="h-8 text-xs">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {!["7", "14", "30", "60", "90"].includes(expiryDays || "14") && expiryDays && (
                  <SelectItem value={expiryDays}>{expiryDays} days (saved)</SelectItem>
                )}
                <SelectItem value="7">7 days</SelectItem>
                <SelectItem value="14">14 days</SelectItem>
                <SelectItem value="30">30 days</SelectItem>
                <SelectItem value="60">60 days</SelectItem>
                <SelectItem value="90">90 days</SelectItem>
              </SelectContent>
            </Select>
          </div>
        </div>

        <div className="flex justify-end">
          <Button
            type="button"
            variant="ok"
            size="sm"
            disabled={saving}
            onClick={() => void handleSaveUserProfile()}
          >
            {saving ? "Saving..." : "Save User Profile"}
          </Button>
        </div>
      </Card>

      <Card className="sl-card space-y-3 border-border/60 p-4">
        <strong className="text-xs text-bright">Personal API Token Overrides</strong>
        <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
          <div className="space-y-1">
            <div className="flex items-center justify-between gap-1">
              <label htmlFor="user-profile-s1-token" className="text-[11px] font-semibold text-bright">SentinelOne Personal Token</label>
              {s1Spec && (
                <Badge variant={describeSettingSource(s1Spec).variant} className="text-[0.59375rem]">
                  {describeSettingSource(s1Spec).label}
                </Badge>
              )}
            </div>
            <Input
              id="user-profile-s1-token"
              type="password"
              value={s1Token}
              onChange={(e) => setS1Token(e.target.value)}
              placeholder={
                s1Spec?.configured
                  ? "Hydrated (enter new token to override)..."
                  : "Personal S1 API token..."
              }
              className="font-mono"
            />
          </div>
          <div className="space-y-1">
            <div className="flex items-center justify-between gap-1">
              <label htmlFor="user-profile-splunk-token" className="text-[11px] font-semibold text-bright">Splunk / ES Personal Token</label>
              {splunkSpec && (
                <Badge variant={describeSettingSource(splunkSpec).variant} className="text-[0.59375rem]">
                  {describeSettingSource(splunkSpec).label}
                </Badge>
              )}
            </div>
            <Input
              id="user-profile-splunk-token"
              type="password"
              value={splunkToken}
              onChange={(e) => setSplunkToken(e.target.value)}
              placeholder={
                splunkSpec?.configured
                  ? "Hydrated (enter new token to override)..."
                  : "Personal Splunk Bearer token..."
              }
              className="font-mono"
            />
          </div>
          <div className="space-y-1">
            <div className="flex items-center justify-between gap-1">
              <label htmlFor="user-profile-rf-token" className="text-[11px] font-semibold text-bright">Recorded Future Token</label>
              {rfSpec && (
                <Badge variant={describeSettingSource(rfSpec).variant} className="text-[0.59375rem]">
                  {describeSettingSource(rfSpec).label}
                </Badge>
              )}
            </div>
            <Input
              id="user-profile-rf-token"
              type="password"
              value={rfToken}
              onChange={(e) => setRfToken(e.target.value)}
              placeholder={
                rfSpec?.configured
                  ? "Hydrated (enter new token to override)..."
                  : "Personal RF X-RFToken..."
              }
              className="font-mono"
            />
          </div>
        </div>
      </Card>

      {userCredentials.length > 0 && (
        <Card className="sl-card space-y-2 border-border/60 p-4">
          <div className="flex items-center justify-between gap-2">
            <strong className="text-xs text-bright">
              Hydrated Database User Credentials ({userCredentials.length})
            </strong>
            <Badge variant="cyan">PostgreSQL user_credentials</Badge>
          </div>
          <div className="grid grid-cols-1 gap-2 md:grid-cols-3">
            {userCredentials.map((cred) => (
              <div
                key={`${cred.service}-${cred.instance_id}-${cred.username}`}
                className="rounded-md bg-surface p-2.5 text-[0.6875rem]"
              >
                <div className="flex items-center justify-between gap-1">
                  <strong className="font-mono text-bright">{cred.service}</strong>
                  <Badge variant={cred.has_secret ? "ok" : "secondary"} className="text-[0.59375rem]">
                    {cred.has_secret ? "TOKEN STORED" : "NO SECRET"}
                  </Badge>
                </div>
                <div className="mt-0.5 truncate text-muted-foreground">
                  User: <span className="font-mono text-foreground">{cred.username || "—"}</span>
                </div>
                {cred.instance_id && (
                  <div className="truncate font-mono text-[0.625rem] text-dim">
                    Instance: {cred.instance_id}
                  </div>
                )}
              </div>
            ))}
          </div>
        </Card>
      )}
    </form>
  );
}
