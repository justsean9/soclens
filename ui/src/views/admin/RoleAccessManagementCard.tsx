import { useEffect, useId, useState } from "react";
import { Check, Copy, Eye, EyeOff, KeyRound, Lock, Shield, Trash2 } from "lucide-react";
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
import { formatIpcError, soclensApi } from "../../ipc/client";
import type {
  AIPolicyConfig,
  AppPreferences,
  BootstrapState,
  ConnectorSettings,
  RoleElevationStatusPayload,
  UiBranding,
} from "../../types";
import { SettingsFeedbackBanner } from "../settings/SettingsFeedbackBanner";

export interface RoleAccessManagementCardProps {
  bootstrap: BootstrapState;
  settings: ConnectorSettings;
  policy: AIPolicyConfig;
  preferences: AppPreferences;
  branding: UiBranding;
  onBootstrapUpdated?: (next: BootstrapState) => void;
  onStatus: (msg: string) => void;
}

const IDLE_PRESETS = [
  { value: "5", label: "5 minutes" },
  { value: "15", label: "15 minutes" },
  { value: "30", label: "30 minutes" },
  { value: "60", label: "1 hour" },
  { value: "120", label: "2 hours" },
  { value: "240", label: "4 hours" },
  { value: "480", label: "8 hours" },
  { value: "0", label: "Off (Manual only)" },
] as const;

export function RoleAccessManagementCard({
  bootstrap,
  settings,
  policy,
  preferences,
  branding,
  onBootstrapUpdated,
  onStatus,
}: RoleAccessManagementCardProps) {
  const tier2PassId = useId();
  const tier2TtlId = useId();
  const adminPassId = useId();
  const adminTtlId = useId();
  const idleSelectId = useId();

  const [roleStatus, setRoleStatus] = useState<RoleElevationStatusPayload | null>(null);
  const [tier2Password, setTier2Password] = useState("");
  const [tier2Ttl, setTier2Ttl] = useState("60");
  const [showTier2Pass, setShowTier2Pass] = useState(false);

  const [adminPassword, setAdminPassword] = useState("");
  const [adminTtl, setAdminTtl] = useState("30");
  const [showAdminPass, setShowAdminPass] = useState(false);

  const initialIdle = settings.custom_fields?.idle_auto_lock_minutes ?? "15";
  const [idleMinutes, setIdleMinutes] = useState(initialIdle);
  const [exportedKey, setExportedKey] = useState<string | null>(null);
  const [copiedKey, setCopiedKey] = useState(false);

  const [busyRole, setBusyRole] = useState<string | null>(null);
  const [lockingRole, setLockingRole] = useState(false);
  const [savingIdle, setSavingIdle] = useState(false);
  const [exportingKey, setExportingKey] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [successMsg, setSuccessMsg] = useState<string | null>(null);

  const isPostgres = bootstrap.active_workspace?.backend === "postgres";

  async function refreshStatus() {
    try {
      const next = await soclensApi.getRoleElevationStatus();
      setRoleStatus(next);
      const t2 = next.policies.find((p) => p.role_name === "tier2");
      const adm = next.policies.find((p) => p.role_name === "admin");
      if (t2) setTier2Ttl(String(t2.session_ttl_minutes));
      if (adm) setAdminTtl(String(adm.session_ttl_minutes));
    } catch (err) {
      setErrorMsg(formatIpcError(err));
    }
  }

  useEffect(() => {
    void refreshStatus();
  }, []);

  async function handleSaveRolePassword(roleName: "tier2" | "admin") {
    const rawPass = roleName === "tier2" ? tier2Password : adminPassword;
    const rawTtl = roleName === "tier2" ? tier2Ttl : adminTtl;
    if (rawPass.trim().length < 12) {
      setErrorMsg(`${roleName === "tier2" ? "Tier 2" : "Admin"} passphrase must be at least 12 characters.`);
      return;
    }
    const parsedTtl = Number.parseInt(rawTtl, 10);
    const sessionTtlMinutes = Number.isFinite(parsedTtl) && parsedTtl > 0 ? parsedTtl : 60;

    setBusyRole(roleName);
    setErrorMsg(null);
    setSuccessMsg(null);
    try {
      await soclensApi.configureRolePassword({
        roleName,
        password: rawPass,
        sessionTtlMinutes,
      });
      if (roleName === "tier2") setTier2Password("");
      else setAdminPassword("");
      await refreshStatus();
      const msg = `${roleName === "tier2" ? "Tier 2" : "Admin"} elevation passphrase updated.`;
      setSuccessMsg(msg);
      onStatus(msg);
    } catch (err) {
      const msg = formatIpcError(err);
      setErrorMsg(msg);
      onStatus(msg);
    } finally {
      setBusyRole(null);
    }
  }

  async function handleDisableRole(roleName: "tier2" | "admin") {
    setBusyRole(roleName);
    setErrorMsg(null);
    setSuccessMsg(null);
    try {
      await soclensApi.disableRolePassword(roleName);
      await refreshStatus();
      const msg = `${roleName === "tier2" ? "Tier 2" : "Admin"} elevation passphrase disabled.`;
      setSuccessMsg(msg);
      onStatus(msg);
    } catch (err) {
      setErrorMsg(formatIpcError(err));
    } finally {
      setBusyRole(null);
    }
  }

  async function handleLockRole() {
    setLockingRole(true);
    setErrorMsg(null);
    setSuccessMsg(null);
    try {
      await soclensApi.dropElevatedRole();
      await refreshStatus();
      const msg = "Elevated role locked; session dropped back to Tier 1.";
      setSuccessMsg(msg);
      onStatus(msg);
    } catch (err) {
      setErrorMsg(formatIpcError(err));
    } finally {
      setLockingRole(false);
    }
  }

  async function handleSaveIdleLockout() {
    const parsed = Number.parseInt(idleMinutes, 10);
    if (!Number.isFinite(parsed) || parsed < 0 || parsed > 480) {
      setErrorMsg("Idle auto-lockout must be between 0 and 480 minutes (8 hours).");
      return;
    }
    setSavingIdle(true);
    setErrorMsg(null);
    setSuccessMsg(null);
    try {
      const next = await soclensApi.saveSettings({
        settings: {
          ...settings,
          custom_fields: {
            ...settings.custom_fields,
            idle_auto_lock_minutes: String(parsed),
          },
        },
        policy,
        preferences,
        branding,
      });
      onBootstrapUpdated?.(next);
      const msg =
        parsed === 0
          ? "Idle auto-lockout disabled (manual lock only)."
          : `Idle auto-lockout set to ${parsed} minutes.`;
      setSuccessMsg(msg);
      onStatus(msg);
    } catch (err) {
      setErrorMsg(formatIpcError(err));
    } finally {
      setSavingIdle(false);
    }
  }

  async function handleExportOrgKey() {
    setExportingKey(true);
    setErrorMsg(null);
    try {
      const key = await soclensApi.exportAdminSettingsKey();
      setExportedKey(key);
    } catch (err) {
      setErrorMsg(formatIpcError(err));
    } finally {
      setExportingKey(false);
    }
  }

  async function handleCopyOrgKey() {
    if (!exportedKey) return;
    try {
      await navigator.clipboard?.writeText(exportedKey);
      setCopiedKey(true);
      window.setTimeout(() => setCopiedKey(false), 2000);
    } catch {
      setErrorMsg("Unable to copy Org Encryption Key to clipboard.");
    }
  }

  const tier2Policy = roleStatus?.policies.find((p) => p.role_name === "tier2");
  const adminPolicy = roleStatus?.policies.find((p) => p.role_name === "admin");

  return (
    <div className="space-y-4" data-testid="settings-role-access">
      <SettingsFeedbackBanner
        error={errorMsg}
        success={successMsg}
        onDismissError={() => setErrorMsg(null)}
        onDismissSuccess={() => setSuccessMsg(null)}
      />

      <Card className="sl-card space-y-4 border-border/60 p-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Shield className="h-4 w-4 text-cyan-bright" aria-hidden="true" />
            <div>
              <strong className="text-xs text-bright">Role Elevation Passphrases</strong>
              <p className="text-[0.6875rem] text-muted-foreground">
                Allow Tier 1 analysts to temporarily elevate to Tier 2 or Admin on shared Team
                PostgreSQL.
              </p>
            </div>
          </div>
          <Badge variant={isPostgres ? "cyan" : "ok"}>
            {isPostgres ? "Team PostgreSQL" : "Solo SQLite"}
          </Badge>
        </div>

        {!isPostgres ? (
          <div className="rounded-md border border-border/60 bg-surface/50 p-3 text-xs text-muted-foreground">
            You are running in <strong>Solo SQLite</strong> mode. Local workstation users already
            have full local admin access, so extra Tier 2 / Admin role passwords are not required.
          </div>
        ) : (
          <div className="space-y-3">
            {roleStatus && (
              <div
                data-testid="role-access-session-banner"
                className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-border/60 bg-surface/60 px-3 py-2 text-xs"
              >
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-semibold text-bright">Active Session:</span>
                  <Badge variant={roleStatus.effective_role === "admin" ? "cyan" : "secondary"}>
                    {roleStatus.effective_role === "admin"
                      ? "SOC Administrator"
                      : roleStatus.effective_role === "tier2_analyst"
                        ? "Tier 2 Analyst"
                        : "Tier 1 Analyst"}
                  </Badge>
                  <span className="text-[0.6875rem] text-muted-foreground">
                    {roleStatus.elevated_until_epoch_ms != null
                      ? "Elevated (password required on reboot & lock)"
                      : "Base role"}
                  </span>
                </div>
                {roleStatus.elevated_until_epoch_ms != null && (
                  <Button
                    type="button"
                    variant="outline"
                    size="xs"
                    disabled={lockingRole}
                    data-testid="role-access-lock-role-btn"
                    onClick={() => void handleLockRole()}
                    className="gap-1.5 border-warn/60 text-warn-bright hover:bg-warn-bg/30"
                  >
                    <Lock className="h-3 w-3" aria-hidden="true" />
                    {lockingRole ? "Locking..." : "Lock Admin & Drop to Tier 1"}
                  </Button>
                )}
              </div>
            )}
            <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
            {[
              {
                role: "tier2" as const,
                title: "Tier 2 Analyst",
                policySummary: tier2Policy,
                passId: tier2PassId,
                ttlId: tier2TtlId,
                passVal: tier2Password,
                setPassVal: setTier2Password,
                ttlVal: tier2Ttl,
                setTtlVal: setTier2Ttl,
                showPass: showTier2Pass,
                setShowPass: setShowTier2Pass,
              },
              {
                role: "admin" as const,
                title: "SOC Administrator",
                policySummary: adminPolicy,
                passId: adminPassId,
                ttlId: adminTtlId,
                passVal: adminPassword,
                setPassVal: setAdminPassword,
                ttlVal: adminTtl,
                setTtlVal: setAdminTtl,
                showPass: showAdminPass,
                setShowPass: setShowAdminPass,
              },
            ].map((cfg) => (
              <form
                key={cfg.role}
                onSubmit={(e) => {
                  e.preventDefault();
                  void handleSaveRolePassword(cfg.role);
                }}
                className="space-y-3 rounded-md border border-border/60 bg-surface/40 p-3"
              >
                <div className="flex items-center justify-between gap-2">
                  <strong className="text-xs text-bright">{cfg.title}</strong>
                  <Badge variant={cfg.policySummary?.enabled ? "ok" : "secondary"}>
                    {cfg.policySummary?.enabled ? "Enabled" : "Disabled"}
                  </Badge>
                </div>

                <div className="space-y-1">
                  <label htmlFor={cfg.passId} className="block text-[0.6875rem] font-semibold text-bright">
                    New Elevation Passphrase
                  </label>
                  <p className="text-[0.625rem] text-muted-foreground">Minimum 12 characters.</p>
                  <div className="flex items-center gap-1">
                    <Input
                      id={cfg.passId}
                      type={cfg.showPass ? "text" : "password"}
                      autoComplete="new-password"
                      minLength={12}
                      value={cfg.passVal}
                      onChange={(e) => cfg.setPassVal(e.target.value)}
                      placeholder={cfg.policySummary?.configured ? "Enter new passphrase to rotate..." : "Enter 12+ char passphrase..."}
                      className="font-mono text-xs"
                    />
                    <Button
                      type="button"
                      variant="ghost"
                      size="xs"
                      aria-pressed={cfg.showPass}
                      aria-label={cfg.showPass ? "Hide passphrase" : "Show passphrase"}
                      onClick={() => cfg.setShowPass((prev) => !prev)}
                    >
                      {cfg.showPass ? <EyeOff className="h-3.5 w-3.5" aria-hidden="true" /> : <Eye className="h-3.5 w-3.5" aria-hidden="true" />}
                    </Button>
                  </div>
                </div>

                <div className="space-y-1">
                  <label htmlFor={cfg.ttlId} className="block text-[0.6875rem] font-semibold text-bright">
                    Session TTL (minutes)
                  </label>
                  <Input
                    id={cfg.ttlId}
                    type="number"
                    min={5}
                    max={480}
                    value={cfg.ttlVal}
                    onChange={(e) => cfg.setTtlVal(e.target.value)}
                    className="font-mono text-xs"
                  />
                </div>

                <div className="flex items-center justify-between gap-2 pt-1">
                  {cfg.policySummary?.enabled ? (
                    <Button
                      type="button"
                      variant="ghost"
                      size="xs"
                      disabled={busyRole === cfg.role}
                      onClick={() => void handleDisableRole(cfg.role)}
                      className="text-destructive-bright"
                    >
                      <Trash2 className="h-3 w-3" aria-hidden="true" />
                      Disable
                    </Button>
                  ) : (
                    <span />
                  )}
                  <Button type="submit" size="xs" disabled={busyRole === cfg.role}>
                    {busyRole === cfg.role ? "Saving..." : cfg.policySummary?.configured ? "Rotate Passphrase" : "Enable Role"}
                  </Button>
                </div>
              </form>
            ))}
            </div>
          </div>
        )}
      </Card>

      <Card className="sl-card space-y-3 border-border/60 p-4">
        <div className="flex items-center gap-2">
          <Lock className="h-4 w-4 text-cyan-bright" aria-hidden="true" />
          <div>
            <strong className="text-xs text-bright">Idle Auto-Lockout Policy</strong>
            <p className="text-[0.6875rem] text-muted-foreground">
              Automatically lock all analyst sessions after inactivity (up to 8 hours).
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-end gap-3">
          <div className="min-w-[220px] flex-1 space-y-1">
            <label htmlFor={idleSelectId} className="block text-[0.6875rem] font-semibold text-bright">
              Inactivity Timeout
            </label>
            <Select value={idleMinutes} onValueChange={setIdleMinutes}>
              <SelectTrigger id={idleSelectId} data-testid="idle-lockout-select">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {IDLE_PRESETS.map((preset) => (
                  <SelectItem key={preset.value} value={preset.value}>
                    {preset.label}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
          <Button
            type="button"
            size="sm"
            disabled={savingIdle}
            data-testid="save-idle-lockout-btn"
            onClick={() => void handleSaveIdleLockout()}
          >
            {savingIdle ? "Saving..." : "Save Lockout Policy"}
          </Button>
        </div>
      </Card>

      {isPostgres && (
        <Card className="sl-card space-y-3 border-border/60 p-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <KeyRound className="h-4 w-4 text-cyan-bright" aria-hidden="true" />
              <div>
                <strong className="text-xs text-bright">Org Encryption Key (AdminSettingsKey)</strong>
                <p className="text-[0.6875rem] text-muted-foreground">
                  Export the shared workspace key so authorized analysts can decrypt org-level
                  integration secrets.
                </p>
              </div>
            </div>
            <Button
              type="button"
              variant="outline"
              size="xs"
              disabled={exportingKey}
              data-testid="export-org-key-btn"
              onClick={() => void handleExportOrgKey()}
            >
              {exportingKey ? "Exporting..." : "Export Org Key"}
            </Button>
          </div>

          {exportedKey && (
            <div className="space-y-1.5 rounded-md border border-warn/50 bg-warn-bg/20 p-3 text-xs">
              <div className="font-semibold text-warn-bright">
                Handle carefully — share only with authorized SOC analysts over an encrypted channel.
              </div>
              <div className="flex items-center gap-1.5 rounded border border-border/70 bg-deep px-2.5 py-1.5">
                <code className="min-w-0 flex-1 overflow-x-auto whitespace-nowrap font-mono text-[0.6875rem] text-bright">
                  {exportedKey}
                </code>
                <Button
                  type="button"
                  variant="ghost"
                  size="xs"
                  aria-label="Copy Org Encryption Key"
                  onClick={() => void handleCopyOrgKey()}
                >
                  {copiedKey ? <Check className="h-3.5 w-3.5 text-ok-bright" aria-hidden="true" /> : <Copy className="h-3.5 w-3.5" aria-hidden="true" />}
                </Button>
              </div>
            </div>
          )}
        </Card>
      )}
    </div>
  );
}
