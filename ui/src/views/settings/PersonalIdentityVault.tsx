import { useEffect, useRef, useState } from "react";
import { KeyRound, RotateCcw } from "lucide-react";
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
import { SettingsFeedbackBanner } from "./SettingsFeedbackBanner";
import { SplunkEsUserPicker } from "./SplunkEsUserPicker";

export interface SectionSaveActions {
  save: () => Promise<boolean>;
  discard: () => void;
}

const COMMON_TIMEZONES = [
  "UTC",
  "America/New_York",
  "America/Chicago",
  "America/Denver",
  "America/Los_Angeles",
  "Europe/London",
  "Europe/Berlin",
  "Asia/Tokyo",
  "Australia/Sydney",
];

function isValidIanaTimezone(tz: string): boolean {
  if (!tz) return true;
  if (tz.toLowerCase() === "local") return true;
  try {
    Intl.DateTimeFormat(undefined, { timeZone: tz });
    return true;
  } catch {
    return false;
  }
}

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
  onSaveDesktopPrefs: (prefs: AppPreferences) => Promise<boolean | void>;
  onAppliedBootstrap: (next: BootstrapState, message: string) => Promise<void>;
  onDirtyStateChange?: (dirty: boolean, actions: SectionSaveActions) => void;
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
  onSaveDesktopPrefs,
  onAppliedBootstrap,
  onDirtyStateChange,
  onStatus,
}: ProfileIdentityPanelProps) {
  const esUserItem = settingItems.find((it) => it.key === "splunk_es_user");
  const esUserLocked = Boolean(esUserItem && isSettingLocked(esUserItem)) && !allowLocked;
  const showSplunkOwner = !enabledIntegrations || enabledIntegrations.has("splunk");
  const showRfUser = !enabledIntegrations || enabledIntegrations.has("recorded_future");
  const showIrisUser = !enabledIntegrations || enabledIntegrations.has("dfir_iris");
  const showOpenCtiUser = !enabledIntegrations || enabledIntegrations.has("opencti");
  const showElasticUser = !enabledIntegrations || enabledIntegrations.has("elastic_security");
  const showMispUser = !enabledIntegrations || enabledIntegrations.has("misp");

  const propAnalystId = preferences.manual_analyst_id ?? draft.soclens_analyst_id ?? "";
  const propDisplayName = settings.custom_fields?.display_name ?? "";
  const propEsOwner = draft.splunk_es_user ?? settings.custom_fields?.splunk_es_user ?? "";
  const propRfUser = settings.custom_fields?.rf_user_account ?? "";
  const propIrisUser = settings.custom_fields?.dfir_iris_user ?? "";
  const propOpenCtiUser = settings.custom_fields?.opencti_user ?? "";
  const propElasticUser = settings.custom_fields?.elastic_user ?? "";
  const propMispUser = settings.custom_fields?.misp_user ?? "";
  const propTimezone = preferences.timezone || "America/New_York";

  const [cleanBaseline, setCleanBaseline] = useState({
    analystId: propAnalystId,
    displayName: propDisplayName,
    esOwner: propEsOwner,
    rfUser: propRfUser,
    irisUser: propIrisUser,
    openCtiUser: propOpenCtiUser,
    elasticUser: propElasticUser,
    mispUser: propMispUser,
    timezone: propTimezone,
  });

  const [analystId, setAnalystId] = useState(propAnalystId);
  const [displayName, setDisplayName] = useState(propDisplayName);
  const [esOwner, setEsOwner] = useState(propEsOwner);
  const [rfUser, setRfUser] = useState(propRfUser);
  const [irisUser, setIrisUser] = useState(propIrisUser);
  const [openCtiUser, setOpenCtiUser] = useState(propOpenCtiUser);
  const [elasticUser, setElasticUser] = useState(propElasticUser);
  const [mispUser, setMispUser] = useState(propMispUser);
  const [timezone, setTimezone] = useState(propTimezone);
  const [saving, setSaving] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [successMsg, setSuccessMsg] = useState<string | null>(null);

  useEffect(() => {
    setAnalystId(propAnalystId);
    setTimezone(propTimezone);
    setCleanBaseline((prev) => ({ ...prev, analystId: propAnalystId, timezone: propTimezone }));
  }, [propAnalystId, propTimezone]);

  useEffect(() => {
    setDisplayName(propDisplayName);
    setEsOwner(propEsOwner);
    setRfUser(propRfUser);
    setIrisUser(propIrisUser);
    setOpenCtiUser(propOpenCtiUser);
    setElasticUser(propElasticUser);
    setMispUser(propMispUser);
    setCleanBaseline((prev) => ({
      ...prev,
      displayName: propDisplayName,
      esOwner: propEsOwner,
      rfUser: propRfUser,
      irisUser: propIrisUser,
      openCtiUser: propOpenCtiUser,
      elasticUser: propElasticUser,
      mispUser: propMispUser,
    }));
  }, [propDisplayName, propEsOwner, propRfUser, propIrisUser, propOpenCtiUser, propElasticUser, propMispUser]);

  const isDirty =
    analystId !== cleanBaseline.analystId ||
    displayName !== cleanBaseline.displayName ||
    esOwner !== cleanBaseline.esOwner ||
    rfUser !== cleanBaseline.rfUser ||
    irisUser !== cleanBaseline.irisUser ||
    openCtiUser !== cleanBaseline.openCtiUser ||
    elasticUser !== cleanBaseline.elasticUser ||
    mispUser !== cleanBaseline.mispUser ||
    timezone !== cleanBaseline.timezone;

  function handleDiscard() {
    setAnalystId(cleanBaseline.analystId);
    setDisplayName(cleanBaseline.displayName);
    setEsOwner(cleanBaseline.esOwner);
    setRfUser(cleanBaseline.rfUser);
    setIrisUser(cleanBaseline.irisUser);
    setOpenCtiUser(cleanBaseline.openCtiUser);
    setElasticUser(cleanBaseline.elasticUser);
    setMispUser(cleanBaseline.mispUser);
    setTimezone(cleanBaseline.timezone);
    setErrorMsg(null);
    setSuccessMsg(null);
  }

  async function handleSave(): Promise<boolean> {
    const cleanTz = timezone.trim() || "America/New_York";
    if (!isValidIanaTimezone(cleanTz)) {
      const msg = `Invalid IANA timezone "${cleanTz}". Try UTC or America/New_York.`;
      setErrorMsg(msg);
      setSuccessMsg(null);
      onStatus(msg);
      return false;
    }

    setSaving(true);
    setErrorMsg(null);
    setSuccessMsg(null);
    try {
      const prefOk = await onSaveDesktopPrefs({
        ...preferences,
        manual_analyst_id: analystId.trim() || null,
        timezone: cleanTz,
      });
      if (prefOk === false) {
        setErrorMsg("Failed to save desktop profile preferences.");
        return false;
      }

      const updates: Record<string, string> = {};
      const clears: string[] = [];
      const pairs: Array<readonly [string, string]> = [
        ["soclens_analyst_id", analystId.trim()],
        ["display_name", displayName.trim()],
        ["rf_user_account", rfUser.trim()],
        ["dfir_iris_user", irisUser.trim()],
        ["opencti_user", openCtiUser.trim()],
        ["elastic_user", elasticUser.trim()],
        ["misp_user", mispUser.trim()],
        ["soclens_timezone", cleanTz],
      ];
      if (!esUserLocked) {
        pairs.push(["splunk_es_user", esOwner.trim()]);
      }
      for (const [k, v] of pairs) {
        if (v) updates[k] = v;
        else clears.push(k);
      }
      const next = await soclensApi.saveStructuredSettings(targetProfile, updates, clears);
      setCleanBaseline({
        analystId: analystId.trim(),
        displayName: displayName.trim(),
        esOwner: esUserLocked ? cleanBaseline.esOwner : esOwner.trim(),
        rfUser: rfUser.trim(),
        irisUser: irisUser.trim(),
        openCtiUser: openCtiUser.trim(),
        elasticUser: elasticUser.trim(),
        mispUser: mispUser.trim(),
        timezone: cleanTz,
      });
      await onAppliedBootstrap(next, "Profile & identity preferences saved.");
      setSuccessMsg("Profile & identity preferences saved.");
      return true;
    } catch (err) {
      const msg = `Failed to save profile: ${String(err)}`;
      setErrorMsg(msg);
      onStatus(msg);
      return false;
    } finally {
      setSaving(false);
    }
  }

  const actionsRef = useRef<SectionSaveActions>({ save: handleSave, discard: handleDiscard });
  actionsRef.current = { save: handleSave, discard: handleDiscard };

  useEffect(() => {
    onDirtyStateChange?.(isDirty, {
      save: () => actionsRef.current.save(),
      discard: () => actionsRef.current.discard(),
    });
  }, [isDirty, onDirtyStateChange]);

  return (
    <Card className="sl-card space-y-4 border-border/60 bg-card p-5" data-testid="settings-profile-panel">
      <div className="flex flex-wrap items-start justify-between gap-2 border-b border-border/45 pb-3">
        <div>
          <h3 className="text-sm font-semibold text-bright">Profile &amp; Identity</h3>
          <p className="text-xs text-muted-foreground">
            Configure how your analyst identity, timezone, and default alert assignees appear across
            Queue Closeout and Threat Hunt.
          </p>
        </div>
        {isDirty && (
          <Badge variant="warn" className="text-[10px]">
            Unsaved changes
          </Badge>
        )}
      </div>

      <SettingsFeedbackBanner
        error={errorMsg}
        success={successMsg}
        onDismissError={() => setErrorMsg(null)}
        onDismissSuccess={() => setSuccessMsg(null)}
      />

      <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
        <div className="space-y-1">
          <label className="text-xs font-semibold text-bright">Analyst ID</label>
          <Input
            className="font-mono text-xs"
            value={analystId}
            onChange={(e) => {
              setAnalystId(e.target.value);
              setSuccessMsg(null);
            }}
            placeholder="Blank = OS / DB auto-detect"
          />
          <p className="text-[11px] text-dim">Used for audit trails and queue assignment.</p>
        </div>

        <div className="space-y-1">
          <label className="text-xs font-semibold text-bright">Display Name</label>
          <Input
            className="text-xs"
            value={displayName}
            onChange={(e) => {
              setDisplayName(e.target.value);
              setSuccessMsg(null);
            }}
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
                setSuccessMsg(null);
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
              onChange={(e) => {
                setRfUser(e.target.value);
                setSuccessMsg(null);
              }}
              placeholder="uhash:... or analyst email"
            />
          </div>
        )}

        {showIrisUser && (
          <div className="space-y-1">
            <label className="text-xs font-semibold text-bright">
              DFIR-IRIS Assignee Override
            </label>
            <Input
              className="font-mono text-xs"
              value={irisUser}
              onChange={(e) => {
                setIrisUser(e.target.value);
                setSuccessMsg(null);
              }}
              placeholder="IRIS login, email, or user ID"
            />
          </div>
        )}

        {showOpenCtiUser && (
          <div className="space-y-1">
            <label className="text-xs font-semibold text-bright">
              OpenCTI Assignee Override
            </label>
            <Input
              className="font-mono text-xs"
              value={openCtiUser}
              onChange={(e) => {
                setOpenCtiUser(e.target.value);
                setSuccessMsg(null);
              }}
              placeholder="OpenCTI user name, email, or UUID"
            />
          </div>
        )}

        {showElasticUser && (
          <div className="space-y-1">
            <label className="text-xs font-semibold text-bright">
              Elastic Security Assignee Override
            </label>
            <Input
              className="font-mono text-xs"
              value={elasticUser}
              onChange={(e) => {
                setElasticUser(e.target.value);
                setSuccessMsg(null);
              }}
              placeholder="Kibana / Elastic username"
            />
          </div>
        )}

        {showMispUser && (
          <div className="space-y-1">
            <label className="text-xs font-semibold text-bright">
              MISP Assignee Override
            </label>
            <Input
              className="font-mono text-xs"
              value={mispUser}
              onChange={(e) => {
                setMispUser(e.target.value);
                setSuccessMsg(null);
              }}
              placeholder="MISP user email"
            />
          </div>
        )}

        <div className="space-y-1">
          <label className="text-xs font-semibold text-bright">Display Timezone</label>
          <Input
            list="soclens-common-timezones"
            className="font-mono text-xs"
            value={timezone}
            onChange={(e) => {
              setTimezone(e.target.value);
              setErrorMsg(null);
              setSuccessMsg(null);
            }}
            placeholder="America/New_York or UTC"
          />
          <datalist id="soclens-common-timezones">
            {COMMON_TIMEZONES.map((tz) => (
              <option key={tz} value={tz} />
            ))}
          </datalist>
        </div>
      </div>

      <div className="flex items-center justify-end gap-2 border-t border-border/40 pt-3">
        {isDirty && (
          <Button type="button" variant="ghost" size="xs" disabled={saving} onClick={handleDiscard}>
            <RotateCcw className="h-3 w-3" aria-hidden="true" />
            Discard
          </Button>
        )}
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
  showSecrets?: boolean;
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
  showSecrets = false,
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
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [successMsg, setSuccessMsg] = useState<string | null>(null);

  async function handleSaveVault() {
    setErrorMsg(null);
    setSuccessMsg(null);

    const trimmedPass = vaultPassphrase.trim();
    if (trimmedPass.length > 0 && trimmedPass.length < 12) {
      const msg = "Vault passphrase must be at least 12 characters.";
      setErrorMsg(msg);
      onStatus(msg);
      return;
    }

    const secrets: Record<string, string> = {};
    if (s1Token.trim()) secrets.s1_token = s1Token.trim();
    if (splunkToken.trim()) secrets.splunk_token = splunkToken.trim();
    if (rfToken.trim()) secrets.rf_token = rfToken.trim();

    if (Object.keys(secrets).length === 0 && !trimmedPass) {
      const msg = "Enter at least one API token or a vault passphrase to save.";
      setErrorMsg(msg);
      return;
    }

    setSaving(true);
    try {
      const next = await soclensApi.saveSettings({
        settings,
        policy,
        preferences,
        branding,
        secrets: Object.keys(secrets).length > 0 ? secrets : undefined,
        vaultPassphrase: trimmedPass || undefined,
      });
      setS1Token("");
      setSplunkToken("");
      setRfToken("");
      if (onBootstrapUpdated) onBootstrapUpdated(next);
      else await onSettingsUpdated();
      const okMsg = "Personal credentials encrypted and stored in local vault.";
      setSuccessMsg(okMsg);
      onStatus(okMsg);
    } catch (err) {
      const msg = `Vault update failed: ${String(err)}`;
      setErrorMsg(msg);
      onStatus(msg);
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
            <h3 className="text-sm font-semibold text-bright">Credentials &amp; Vault</h3>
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

        <SettingsFeedbackBanner
          error={errorMsg}
          success={successMsg}
          onDismissError={() => setErrorMsg(null)}
          onDismissSuccess={() => setSuccessMsg(null)}
        />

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
                  type={showSecrets ? "text" : "password"}
                  className="font-mono text-xs"
                  value={val}
                  onChange={(e) => {
                    set(e.target.value);
                    setErrorMsg(null);
                  }}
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
              type={showSecrets ? "text" : "password"}
              value={vaultPassphrase}
              onChange={(e) => {
                setVaultPassphrase(e.target.value);
                setErrorMsg(null);
              }}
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
