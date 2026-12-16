import { useEffect, useId, useRef, useState } from "react";
import { Eye, EyeOff, KeyRound, Lock, RotateCcw, ShieldCheck } from "lucide-react";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Card } from "../../components/ui/card";
import { Input } from "../../components/ui/input";
import { formatIpcError, soclensApi } from "../../ipc/client";
import { describeSettingSource, isSettingLocked } from "../../lib/settingsUtils";
import type {
  AIPolicyConfig,
  AppPreferences,
  AuthStatusPayload,
  BootstrapState,
  ConnectorSettings,
  SanitizedSettingItem,
  UiBranding,
  UnlockMode,
  UserCredentialSummary,
} from "../../types";
import { TimezoneCombobox } from "../../components/ui/timezone-combobox";
import { IntegrationIdentityMappingsCard } from "./IntegrationIdentityMappingsCard";
import {
  DIRECTORY_PROFILE_MAPPINGS,
  extractProfileMappingValues,
  INTEGRATION_PROFILE_MAPPINGS,
} from "./integrationProfileMappings";
import { SettingsFeedbackBanner } from "./SettingsFeedbackBanner";
import { SettingsGroup, SettingsRow } from "./SettingsLayoutPrimitives";

export interface SectionSaveActions {
  save: () => Promise<boolean>;
  discard: () => void;
}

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

  const propAnalystId = preferences.manual_analyst_id ?? draft.soclens_analyst_id ?? "";
  const propDisplayName = settings.custom_fields?.display_name ?? "";
  const propAnalystEmail = settings.custom_fields?.analyst_email ?? "";
  const propNoteSignature = settings.custom_fields?.note_signature ?? "";
  const propTimezone = preferences.timezone || "America/New_York";
  const propMappings = extractProfileMappingValues(settings.custom_fields, draft.splunk_es_user);

  const [cleanBaseline, setCleanBaseline] = useState({
    analystId: propAnalystId,
    displayName: propDisplayName,
    analystEmail: propAnalystEmail,
    noteSignature: propNoteSignature,
    timezone: propTimezone,
    mappings: propMappings,
  });

  const [analystId, setAnalystId] = useState(propAnalystId);
  const [displayName, setDisplayName] = useState(propDisplayName);
  const [analystEmail, setAnalystEmail] = useState(propAnalystEmail);
  const [noteSignature, setNoteSignature] = useState(propNoteSignature);
  const [timezone, setTimezone] = useState(propTimezone);
  const [mappingValues, setMappingValues] = useState<Record<string, string>>(propMappings);
  const [saving, setSaving] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [successMsg, setSuccessMsg] = useState<string | null>(null);

  useEffect(() => {
    setAnalystId(propAnalystId);
    setTimezone(propTimezone);
    setCleanBaseline((prev) => ({ ...prev, analystId: propAnalystId, timezone: propTimezone }));
  }, [propAnalystId, propTimezone]);

  const mappingsKey = JSON.stringify(propMappings);
  useEffect(() => {
    const nextMappings = JSON.parse(mappingsKey) as Record<string, string>;
    setDisplayName(propDisplayName);
    setAnalystEmail(propAnalystEmail);
    setNoteSignature(propNoteSignature);
    setMappingValues(nextMappings);
    setCleanBaseline((prev) => ({
      ...prev,
      displayName: propDisplayName,
      analystEmail: propAnalystEmail,
      noteSignature: propNoteSignature,
      mappings: nextMappings,
    }));
  }, [propDisplayName, propAnalystEmail, propNoteSignature, mappingsKey]);

  const mappingsDirty = INTEGRATION_PROFILE_MAPPINGS.some(
    (m) => (mappingValues[m.settingKey] ?? "") !== (cleanBaseline.mappings[m.settingKey] ?? ""),
  );
  const isDirty =
    analystId !== cleanBaseline.analystId ||
    displayName !== cleanBaseline.displayName ||
    analystEmail !== cleanBaseline.analystEmail ||
    noteSignature !== cleanBaseline.noteSignature ||
    timezone !== cleanBaseline.timezone ||
    mappingsDirty;

  function handleDiscard() {
    setAnalystId(cleanBaseline.analystId);
    setDisplayName(cleanBaseline.displayName);
    setAnalystEmail(cleanBaseline.analystEmail);
    setNoteSignature(cleanBaseline.noteSignature);
    setTimezone(cleanBaseline.timezone);
    setMappingValues({ ...cleanBaseline.mappings });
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
        ["analyst_email", analystEmail.trim()],
        ["note_signature", noteSignature.trim()],
        ["soclens_timezone", cleanTz],
      ];
      const nextSavedMappings: Record<string, string> = {};
      for (const m of INTEGRATION_PROFILE_MAPPINGS) {
        if (m.settingKey === "splunk_es_user" && esUserLocked) {
          nextSavedMappings[m.settingKey] = cleanBaseline.mappings[m.settingKey] ?? "";
          continue;
        }
        const trimmed = (mappingValues[m.settingKey] ?? "").trim();
        nextSavedMappings[m.settingKey] = trimmed;
        const wasSet = Boolean(cleanBaseline.mappings[m.settingKey]);
        if (trimmed || wasSet) {
          pairs.push([m.settingKey, trimmed]);
        }
      }
      for (const [k, v] of pairs) {
        if (v) updates[k] = v;
        else clears.push(k);
      }
      const submittedMappings = { ...mappingValues };
      const next = await soclensApi.saveStructuredSettings(targetProfile, updates, clears);
      setCleanBaseline({
        analystId: analystId.trim(),
        displayName: displayName.trim(),
        analystEmail: analystEmail.trim(),
        noteSignature: noteSignature.trim(),
        timezone: cleanTz,
        mappings: nextSavedMappings,
      });
      setMappingValues((prev) => {
        const updated = { ...prev };
        for (const [k, trimmed] of Object.entries(nextSavedMappings)) {
          if ((prev[k] ?? "") === (submittedMappings[k] ?? "")) {
            updated[k] = trimmed;
          }
        }
        return updated;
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
    <div className="space-y-4" data-testid="settings-profile-panel">
      {isDirty && (
        <div className="flex justify-end">
          <Badge variant="warn" className="text-[10px]">
            Unsaved changes
          </Badge>
        </div>
      )}

      <SettingsFeedbackBanner
        error={errorMsg}
        success={successMsg}
        onDismissError={() => setErrorMsg(null)}
        onDismissSuccess={() => setSuccessMsg(null)}
      />

      <SettingsGroup title="Analyst Identity">
        <SettingsRow
          label="Analyst ID"
          htmlFor="profile-analyst-id"
          description="Used for audit trails and queue assignment."
        >
          <Input
            id="profile-analyst-id"
            className="font-mono text-xs"
            value={analystId}
            onChange={(e) => {
              setAnalystId(e.target.value);
              setSuccessMsg(null);
            }}
            placeholder="Blank = OS / DB auto-detect"
          />
        </SettingsRow>

        <SettingsRow
          label="Display Name"
          htmlFor="profile-display-name"
          description="Your name in chats and notes."
        >
          <Input
            id="profile-display-name"
            className="text-xs"
            value={displayName}
            onChange={(e) => {
              setDisplayName(e.target.value);
              setSuccessMsg(null);
            }}
            placeholder="Your name in chats and notes"
          />
        </SettingsRow>

        <SettingsRow
          label="Analyst Email"
          htmlFor="profile-analyst-email"
          description="Used to auto-match your account in DFIR-IRIS & OpenCTI when no override is set."
        >
          <Input
            id="profile-analyst-email"
            className="font-mono text-xs"
            value={analystEmail}
            onChange={(e) => {
              setAnalystEmail(e.target.value);
              setSuccessMsg(null);
            }}
            placeholder="analyst@example.com"
          />
        </SettingsRow>

        <SettingsRow
          label="Default Note Signature"
          htmlFor="profile-note-signature"
          description="Appended to outbound investigation notes."
        >
          <Input
            id="profile-note-signature"
            className="text-xs"
            value={noteSignature}
            onChange={(e) => {
              setNoteSignature(e.target.value);
              setSuccessMsg(null);
            }}
            placeholder="e.g. — Tier 2 SOC"
          />
        </SettingsRow>

        <SettingsRow
          label="Display Timezone"
          htmlFor="profile-display-timezone"
          description="Timezone used for timeline, log, and alert timestamps."
        >
          <TimezoneCombobox
            id="profile-display-timezone"
            ariaLabel="Display Timezone"
            value={timezone}
            onChange={(tz) => {
              setTimezone(tz);
              setErrorMsg(null);
              setSuccessMsg(null);
            }}
          />
        </SettingsRow>
      </SettingsGroup>

      <Card className="sl-card space-y-4 border-border/60 bg-card p-5">
        <IntegrationIdentityMappingsCard
          mappings={DIRECTORY_PROFILE_MAPPINGS}
          values={mappingValues}
          enabledIntegrations={enabledIntegrations}
          esUserLocked={esUserLocked}
          onChangeMapping={(key, value) => {
            setMappingValues((prev) => ({ ...prev, [key]: value }));
            setSuccessMsg(null);
          }}
          onStatus={onStatus}
        />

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
    </div>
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

  const newMasterPassId = useId();
  const currentMasterPassId = useId();
  const orgKeyInputId = useId();
  const [authStatus, setAuthStatus] = useState<AuthStatusPayload | null>(null);
  const [unlockModeDraft, setUnlockModeDraft] = useState<UnlockMode>("os_native");
  const [currentMasterPass, setCurrentMasterPass] = useState("");
  const [newMasterPass, setNewMasterPass] = useState("");
  const [showMasterPass, setShowMasterPass] = useState(false);
  const [savingAuthPrefs, setSavingAuthPrefs] = useState(false);
  const [orgKeyInput, setOrgKeyInput] = useState("");
  const [importingOrgKey, setImportingOrgKey] = useState(false);

  useEffect(() => {
    let cancelled = false;
    void soclensApi
      .getAuthStatus()
      .then((status) => {
        if (cancelled) return;
        setAuthStatus(status);
        setUnlockModeDraft(status.unlock_mode);
      })
      .catch(() => { /* ignore in standalone tests without auth mock */ });
    return () => {
      cancelled = true;
    };
  }, []);

  async function handleSaveAuthPreferences() {
    setErrorMsg(null);
    setSuccessMsg(null);
    if (unlockModeDraft === "master_passphrase" && newMasterPass.trim().length < 12) {
      setErrorMsg("New master passphrase must be at least 12 characters.");
      return;
    }
    setSavingAuthPrefs(true);
    try {
      const next = await soclensApi.updateAuthPreferences({
        unlockMode: unlockModeDraft,
        currentPassphrase: currentMasterPass.trim() || undefined,
        newMasterPassphrase:
          unlockModeDraft === "master_passphrase" ? newMasterPass.trim() : undefined,
      });
      setAuthStatus(next);
      setCurrentMasterPass("");
      setNewMasterPass("");
      const msg =
        next.unlock_mode === "os_native"
          ? "Vault unlock mode set to Native OS Auth."
          : "Vault unlock mode set to Master Passphrase.";
      setSuccessMsg(msg);
      onStatus(msg);
    } catch (err) {
      setErrorMsg(formatIpcError(err));
    } finally {
      setSavingAuthPrefs(false);
    }
  }

  async function handleImportOrgKey() {
    const trimmed = orgKeyInput.trim();
    if (!trimmed) {
      setErrorMsg("Paste the Base64 Org Encryption Key (AdminSettingsKey) to import.");
      return;
    }
    setImportingOrgKey(true);
    setErrorMsg(null);
    setSuccessMsg(null);
    try {
      await soclensApi.setAdminSettingsKey(trimmed);
      setOrgKeyInput("");
      const next = await soclensApi.getAuthStatus().catch(() => null);
      if (next) setAuthStatus(next);
      await onSettingsUpdated();
      const msg = "Org Encryption Key imported into your local vault.";
      setSuccessMsg(msg);
      onStatus(msg);
    } catch (err) {
      setErrorMsg(formatIpcError(err));
    } finally {
      setImportingOrgKey(false);
    }
  }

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
      setVaultPassphrase("");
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
        <div className="flex items-center justify-end">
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

        <form onSubmit={(e) => e.preventDefault()} className="space-y-4">
          {vaultEntries.length === 0 ? (
            <div className="rounded-md border border-dashed border-border/70 px-4 py-4 text-center text-xs text-muted-foreground">
              No personal-override integrations (Splunk, SentinelOne, Recorded Future) are currently enabled.
            </div>
          ) : (
            <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
              {vaultEntries.map(({ id, label, spec, val, set }) => {
                const inputId = `vault-token-${id}`;
                return (
                  <div key={label} className="space-y-1">
                    <div className="flex items-center justify-between gap-1">
                      <label htmlFor={inputId} className="text-xs font-semibold text-bright">{label}</label>
                      {spec && (
                        <Badge variant={describeSettingSource(spec).variant} className="text-[9.5px]">
                          {describeSettingSource(spec).label}
                        </Badge>
                      )}
                    </div>
                    <Input
                      id={inputId}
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
                );
              })}
            </div>
          )}

          <div className="grid grid-cols-1 items-end gap-3 border-t border-border/40 pt-3 sm:grid-cols-[1fr_auto]">
            <div className="space-y-1">
              <label htmlFor="vault-passphrase-input" className="text-xs font-semibold text-bright">
                Local Vault Passphrase (Optional Fallback)
              </label>
              <Input
                id="vault-passphrase-input"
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
        </form>
      </Card>

      {authStatus && (
        <Card className="sl-card space-y-4 border-border/60 bg-card p-5" data-testid="vault-lock-security-card">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <ShieldCheck className="h-4 w-4 text-cyan-bright" aria-hidden="true" />
              <div>
                <strong className="text-xs text-bright">Vault Lock &amp; Security</strong>
                <p className="text-[0.6875rem] text-muted-foreground">
                  Choose how you unlock SOCLens and manage workspace encryption keys.
                </p>
              </div>
            </div>
            <div className="flex items-center gap-2">
              <Badge variant="secondary" data-testid="vault-idle-lock-display">
                Idle Auto-Lock:{" "}
                {authStatus.idle_auto_lock_minutes > 0
                  ? `${authStatus.idle_auto_lock_minutes}m`
                  : "Off (Manual)"}
              </Badge>
              <Button
                type="button"
                variant="outline"
                size="xs"
                data-testid="vault-lock-now-btn"
                onClick={() => void soclensApi.lockWorkspace()}
              >
                <Lock className="h-3 w-3" aria-hidden="true" />
                Lock Now
              </Button>
            </div>
          </div>

          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
            <button
              type="button"
              aria-pressed={unlockModeDraft === "os_native"}
              onClick={() => setUnlockModeDraft("os_native")}
              className={
                unlockModeDraft === "os_native"
                  ? "rounded-md border border-cyan-bright/70 bg-cyan-bg/30 p-3 text-left text-xs font-semibold text-bright"
                  : "rounded-md border border-border/70 bg-surface/50 p-3 text-left text-xs text-muted-foreground hover:bg-hover hover:text-bright"
              }
            >
              <div>Native OS Authentication</div>
              <div className="text-[0.65625rem] font-normal text-dim">
                {authStatus.os_auth.available
                  ? "Touch ID, Windows Hello, or Linux Polkit"
                  : "OS auth helper currently unavailable"}
              </div>
            </button>
            <button
              type="button"
              aria-pressed={unlockModeDraft === "master_passphrase"}
              onClick={() => setUnlockModeDraft("master_passphrase")}
              className={
                unlockModeDraft === "master_passphrase"
                  ? "rounded-md border border-cyan-bright/70 bg-cyan-bg/30 p-3 text-left text-xs font-semibold text-bright"
                  : "rounded-md border border-border/70 bg-surface/50 p-3 text-left text-xs text-muted-foreground hover:bg-hover hover:text-bright"
              }
            >
              <div>Local Master Passphrase</div>
              <div className="text-[0.65625rem] font-normal text-dim">
                Argon2id-derived local vault passphrase (12+ chars)
              </div>
            </button>
          </div>

          {unlockModeDraft === "master_passphrase" && (
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              {authStatus.unlock_mode === "master_passphrase" && (
                <div className="space-y-1">
                  <label htmlFor={currentMasterPassId} className="block text-[0.6875rem] font-semibold text-bright">
                    Current Master Passphrase
                  </label>
                  <Input
                    id={currentMasterPassId}
                    type={showMasterPass ? "text" : "password"}
                    autoComplete="current-password"
                    value={currentMasterPass}
                    onChange={(e) => setCurrentMasterPass(e.target.value)}
                    placeholder="Current passphrase..."
                    className="font-mono text-xs"
                  />
                </div>
              )}
              <div className="space-y-1">
                <label htmlFor={newMasterPassId} className="block text-[0.6875rem] font-semibold text-bright">
                  New Master Passphrase (12+ chars)
                </label>
                <div className="flex items-center gap-1">
                  <Input
                    id={newMasterPassId}
                    type={showMasterPass ? "text" : "password"}
                    autoComplete="new-password"
                    value={newMasterPass}
                    onChange={(e) => setNewMasterPass(e.target.value)}
                    placeholder="Min 12 characters..."
                    className="font-mono text-xs"
                  />
                  <Button
                    type="button"
                    variant="ghost"
                    size="xs"
                    aria-pressed={showMasterPass}
                    aria-label={showMasterPass ? "Hide passphrase" : "Show passphrase"}
                    onClick={() => setShowMasterPass((prev) => !prev)}
                  >
                    {showMasterPass ? <EyeOff className="h-3.5 w-3.5" aria-hidden="true" /> : <Eye className="h-3.5 w-3.5" aria-hidden="true" />}
                  </Button>
                </div>
              </div>
            </div>
          )}

          <div className="flex justify-end">
            <Button
              type="button"
              size="xs"
              disabled={savingAuthPrefs}
              data-testid="vault-save-unlock-mode-btn"
              onClick={() => void handleSaveAuthPreferences()}
            >
              {savingAuthPrefs ? "Updating..." : "Save Unlock Mode"}
            </Button>
          </div>

          {authStatus.backend_kind === "postgres" && (
            <div className="space-y-2 border-t border-border/50 pt-3">
              <div className="flex items-center justify-between gap-2">
                <label htmlFor={orgKeyInputId} className="text-xs font-semibold text-bright">
                  Org Encryption Key (AdminSettingsKey)
                </label>
                <Badge variant={authStatus.admin_settings_key_present ? "ok" : "warn"}>
                  {authStatus.admin_settings_key_present ? "Key Present" : "Key Missing"}
                </Badge>
              </div>
              <p className="text-[0.6875rem] text-muted-foreground">
                Paste the Base64 AdminSettingsKey from your SOC Admin to decrypt shared org
                integration secrets.
              </p>
              <div className="flex items-center gap-2">
                <Input
                  id={orgKeyInputId}
                  type="password"
                  value={orgKeyInput}
                  onChange={(e) => setOrgKeyInput(e.target.value)}
                  placeholder="Paste Base64 Org Encryption Key..."
                  className="font-mono text-xs"
                />
                <Button
                  type="button"
                  variant="outline"
                  size="xs"
                  disabled={importingOrgKey}
                  data-testid="vault-import-org-key-btn"
                  onClick={() => void handleImportOrgKey()}
                >
                  {importingOrgKey ? "Importing..." : "Import Org Key"}
                </Button>
              </div>
            </div>
          )}
        </Card>
      )}

      {userCredentials.length > 0 && (
        <Card className="sl-card space-y-2.5 border-border/60 bg-card p-4">
          <div className="flex items-center justify-between">
            <strong className="text-xs text-bright">
              Hydrated User Credentials ({userCredentials.length})
            </strong>
            <Badge variant="cyan" className="text-[0.625rem]">
              Session Ready
            </Badge>
          </div>
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-3">
            {userCredentials.map((cred) => (
              <div
                key={`${cred.service}-${cred.instance_id}-${cred.username}`}
                className="rounded-md bg-surface p-2.5 text-[0.6875rem]"
              >
                <div className="flex items-center justify-between gap-1">
                  <strong className="font-mono text-bright">{cred.service}</strong>
                  <Badge variant={cred.has_secret ? "ok" : "secondary"} className="text-[0.59375rem]">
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
