import { useEffect, useMemo, useRef, useState } from "react";
import { ArrowLeft, ArrowRight, Check, Shield } from "lucide-react";
import { Button } from "../../components/ui/button";
import { soclensApi } from "../../ipc/client";
import { cn } from "../../lib/utils";
import type {
  AuthStatusPayload,
  BootstrapState,
  CompleteOnboardingPayload,
  PostgresOnboardingProbe,
  UnlockMode,
} from "../../types";
import {
  buildPostgresUrl,
  OnboardingDatabaseStep,
  type PgConnectionFields,
} from "./OnboardingDatabaseStep";
import { OnboardingModeStep, type SetupMode } from "./OnboardingModeStep";
import { OnboardingOrgSecretsStep } from "./OnboardingOrgSecretsStep";
import {
  OnboardingProfileStep,
  type StarterAiProvider,
} from "./OnboardingProfileStep";
import { OnboardingReviewStep } from "./OnboardingReviewStep";
import { OnboardingVaultStep } from "./OnboardingVaultStep";

type StepId =
  | "mode"
  | "vault"
  | "database"
  | "org_secrets"
  | "profile"
  | "review";

interface StepMeta {
  id: StepId;
  label: string;
  heading: string;
  description: string;
}

const ALL_STEPS: StepMeta[] = [
  { id: "mode", label: "Welcome & Mode", heading: "Welcome to SOCLens", description: "Select how this workstation will store investigation state and connect to your team." },
  { id: "vault", label: "System Auth & Vault", heading: "System Auth & Local Vault", description: "Choose how SOCLens unlocks your encrypted local vault and OS keyring." },
  { id: "database", label: "Database Connection", heading: "Database Connection", description: "Configure your encrypted local SQLite store or team PostgreSQL workspace." },
  { id: "org_secrets", label: "Role & Org Secrets", heading: "Role Passwords & Org Secrets", description: "Configure role elevation passphrases or workspace encryption keys." },
  { id: "profile", label: "Profile & Overrides", heading: "Analyst Profile & Preferences", description: "Set your display name, timezone, and optional personal connector or AI keys." },
  { id: "review", label: "Review & Launch", heading: "Review & Launch SOCLens", description: "Confirm your setup summary and unlock your SOCLens workstation." },
];

function validatePassphrase(value: string, required: boolean): string | null {
  const trimmed = value.trim();
  if (!trimmed) {
    return required ? "Master passphrase must be at least 12 characters." : null;
  }
  if (trimmed.length < 12) {
    return "Passphrase must be at least 12 characters.";
  }
  return null;
}

function validatePostgresDsn(dsn: string): string | null {
  const trimmed = dsn.trim();
  if (!trimmed.startsWith("postgres://") && !trimmed.startsWith("postgresql://")) {
    return "PostgreSQL DSN must start with postgres:// or postgresql://.";
  }
  return null;
}

export function OnboardingWizard({
  authStatus,
  onComplete,
}: {
  authStatus: AuthStatusPayload;
  onComplete: (bootstrap: BootstrapState) => void;
}) {
  const [currentAuthStatus, setCurrentAuthStatus] = useState<AuthStatusPayload>(authStatus);
  const [setupMode, setSetupMode] = useState<SetupMode>("local_sqlite");
  const [unlockMode, setUnlockMode] = useState<UnlockMode>(
    authStatus.os_auth.available ? "os_native" : "master_passphrase",
  );
  const [masterPassphrase, setMasterPassphrase] = useState("");
  const [passphraseError, setPassphraseError] = useState<string | null>(null);
  const [recheckingAuth, setRecheckingAuth] = useState(false);

  const [seedDemoAlerts, setSeedDemoAlerts] = useState(false);
  const [allowInsecureCerts, setAllowInsecureCerts] = useState(false);
  const [pgFields, setPgFields] = useState<PgConnectionFields>({
    inputMode: "structured",
    host: "localhost",
    port: "5432",
    database: "soclens",
    username: "soclens",
    password: "",
    tlsMode: "verify-full",
    sslRootCert: "",
    rawUri: "",
  });
  const [dsnError, setDsnError] = useState<string | null>(null);
  const [probing, setProbing] = useState(false);
  const [probeResult, setProbeResult] = useState<PostgresOnboardingProbe | null>(null);
  const [probeError, setProbeError] = useState<string | null>(null);

  const [initialTier2Password, setInitialTier2Password] = useState("");
  const [initialAdminPassword, setInitialAdminPassword] = useState("");
  const [tier2Error, setTier2Error] = useState<string | null>(null);
  const [adminError, setAdminError] = useState<string | null>(null);
  const [roleSessionTtlMinutes, setRoleSessionTtlMinutes] = useState("30");
  const [adminSettingsKeyB64, setAdminSettingsKeyB64] = useState("");
  const [pamToken, setPamToken] = useState("");

  const [displayName, setDisplayName] = useState(authStatus.os_identity || "");
  const [timezone, setTimezone] = useState(() => {
    try {
      return Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC";
    } catch {
      return "UTC";
    }
  });
  const [personalSplunkToken, setPersonalSplunkToken] = useState("");
  const [personalS1Token, setPersonalS1Token] = useState("");
  const [starterAiProvider, setStarterAiProvider] = useState<StarterAiProvider>("openai");
  const [starterAiKey, setStarterAiKey] = useState("");

  const [activeStepId, setActiveStepId] = useState<StepId>("mode");
  const [completing, setCompleting] = useState(false);
  const [submitError, setSubmitError] = useState<string | null>(null);
  const [liveMessage, setLiveMessage] = useState("");

  const headingRef = useRef<HTMLHeadingElement | null>(null);
  const hasNavigatedRef = useRef(false);

  useEffect(() => {
    setCurrentAuthStatus(authStatus);
  }, [authStatus]);

  const visibleSteps = useMemo(
    () => (setupMode === "local_sqlite" ? ALL_STEPS.filter((s) => s.id !== "org_secrets") : ALL_STEPS),
    [setupMode],
  );
  const activeIndex = Math.max(0, visibleSteps.findIndex((s) => s.id === activeStepId));
  const activeStep = visibleSteps[activeIndex] ?? visibleSteps[0];

  useEffect(() => {
    if (hasNavigatedRef.current) headingRef.current?.focus();
  }, [activeStepId]);

  function navigateToStep(nextId: StepId) {
    hasNavigatedRef.current = true;
    setActiveStepId(nextId);
    const meta = visibleSteps.find((s) => s.id === nextId);
    if (meta) setLiveMessage(`Step: ${meta.label}`);
  }

  async function handleRecheckOsAuth() {
    setRecheckingAuth(true);
    try {
      const updated = await soclensApi.getAuthStatus();
      setCurrentAuthStatus(updated);
      if (updated.os_auth.available) {
        setUnlockMode("os_native");
        setPassphraseError(null);
        setLiveMessage("Native OS authentication is now available.");
      } else {
        setLiveMessage(
          "Native OS authentication is still unavailable. You can use a Local Master Passphrase.",
        );
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setLiveMessage(`Re-check failed: ${msg}`);
    } finally {
      setRecheckingAuth(false);
    }
  }

  async function handleProbeDatabase() {
    const url = buildPostgresUrl(pgFields);
    const err = validatePostgresDsn(url);
    if (err) {
      setDsnError(err);
      setLiveMessage(err);
      return;
    }
    setDsnError(null);
    setProbeError(null);
    setProbing(true);
    try {
      const result = await soclensApi.probeOnboardingDatabase(url, allowInsecureCerts);
      setProbeResult(result);
      setLiveMessage(
        `Workspace inspected: ${result.workspace_name || result.pg_session_user}`,
      );
    } catch (errVal) {
      const msg = errVal instanceof Error ? errVal.message : String(errVal);
      setProbeResult(null);
      setProbeError(msg);
      setLiveMessage(`Database probe failed: ${msg}`);
    } finally {
      setProbing(false);
    }
  }

  function validateCurrentStep(): boolean {
    if (activeStep.id === "vault" && unlockMode === "master_passphrase") {
      const err = validatePassphrase(masterPassphrase, true);
      setPassphraseError(err);
      if (err) {
        setLiveMessage(err);
        document.getElementById("master-passphrase")?.focus();
        return false;
      }
    }
    if (activeStep.id === "database" && setupMode !== "local_sqlite") {
      const url = buildPostgresUrl(pgFields);
      const err = validatePostgresDsn(url);
      setDsnError(err);
      if (err) {
        setLiveMessage(err);
        return false;
      }
    }
    if (activeStep.id === "org_secrets" && setupMode === "team_admin") {
      const t2Err = validatePassphrase(initialTier2Password, false);
      const admErr = validatePassphrase(initialAdminPassword, false);
      setTier2Error(t2Err);
      setAdminError(admErr);
      if (t2Err || admErr) {
        setLiveMessage(t2Err || admErr || "");
        if (t2Err) {
          document.getElementById("tier2-elevation-password")?.focus();
        } else {
          document.getElementById("admin-elevation-password")?.focus();
        }
        return false;
      }
    }
    return true;
  }

  function handleNext() {
    if (!validateCurrentStep()) return;
    const next = visibleSteps[activeIndex + 1];
    if (next) navigateToStep(next.id);
  }

  function handleBack() {
    const prev = visibleSteps[activeIndex - 1];
    if (prev) navigateToStep(prev.id);
  }

  async function handleCompleteSetup() {
    setCompleting(true);
    setSubmitError(null);
    const parsedTtl = Number.parseInt(roleSessionTtlMinutes, 10);
    const payload: CompleteOnboardingPayload = {
      setupMode,
      unlockMode,
      masterPassphrase: unlockMode === "master_passphrase" ? masterPassphrase.trim() : null,
      postgresUrl: setupMode === "local_sqlite" ? null : buildPostgresUrl(pgFields),
      seedDemoAlerts: setupMode === "local_sqlite" ? seedDemoAlerts : false,
      adminSettingsKeyB64: setupMode === "team_join" && adminSettingsKeyB64.trim() ? adminSettingsKeyB64.trim() : null,
      initialAdminPassword: setupMode === "team_admin" && initialAdminPassword.trim() ? initialAdminPassword.trim() : null,
      initialTier2Password: setupMode === "team_admin" && initialTier2Password.trim() ? initialTier2Password.trim() : null,
      roleSessionTtlMinutes: setupMode === "team_admin" && Number.isFinite(parsedTtl) ? parsedTtl : null,
      allowInsecureCerts,
    };

    try {
      const bootstrap = await soclensApi.completeOnboarding(payload);
      onComplete(bootstrap);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setSubmitError(msg);
      setLiveMessage(`Setup failed: ${msg}`);
    } finally {
      setCompleting(false);
    }
  }

  return (
    <div className="flex min-h-screen w-full items-center justify-center overflow-y-auto bg-canvas p-4 sm:p-6">
      <div className="w-full max-w-3xl rounded-xl border border-border bg-panel shadow-2xl">
        <header className="flex items-center justify-between border-b border-border px-5 py-4">
          <div className="flex items-center gap-2.5">
            <div className="flex h-8 w-8 items-center justify-center rounded-lg border border-primary-border bg-primary/20 text-accent-bright">
              <Shield className="h-4 w-4" aria-hidden="true" />
            </div>
            <div>
              <p className="text-xs font-semibold text-bright">
                SOCLens v4.0 Setup
              </p>
              <p className="text-[0.6875rem] text-muted-foreground">
                Step {activeIndex + 1} of {visibleSteps.length}
              </p>
            </div>
          </div>
        </header>

        <nav
          aria-label="Onboarding progress"
          className="border-b border-border bg-bar/60 px-5 py-3"
        >
          <ol className="flex flex-wrap items-center gap-2">
            {visibleSteps.map((step, index) => {
              const isCurrent = step.id === activeStep.id;
              const isCompleted = index < activeIndex;
              return (
                <li
                  key={step.id}
                  aria-current={isCurrent ? "step" : undefined}
                  className={cn(
                    "flex items-center gap-1.5 rounded-md border px-2.5 py-1 text-[0.71875rem] transition-colors",
                    isCurrent
                      ? "border-2 border-primary-border bg-active/70 font-semibold text-bright"
                      : isCompleted
                        ? "border-ok/50 bg-ok-bg/40 font-medium text-ok-bright"
                        : "border-border bg-deep/50 text-muted-foreground",
                  )}
                >
                  {isCompleted ? (
                    <Check className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                  ) : (
                    <span className="font-mono text-[0.6875rem]">
                      {index + 1}.
                    </span>
                  )}
                  <span>{step.label}</span>
                </li>
              );
            })}
          </ol>
        </nav>

        <main className="p-5 sm:p-6">
          <div aria-live="polite" className="sr-only">
            {liveMessage}
          </div>

          <form
            noValidate
            onSubmit={(e) => {
              e.preventDefault();
              if (activeStep.id === "review") {
                void handleCompleteSetup();
              } else {
                handleNext();
              }
            }}
            className="space-y-5"
          >
            <div className="space-y-1">
              <h1 ref={headingRef} tabIndex={-1} className="text-base font-bold tracking-tight text-bright focus:outline-none">
                {activeStep.heading}
              </h1>
              <p className="text-xs text-muted-foreground">{activeStep.description}</p>
            </div>

            {activeStep.id === "mode" && (
              <OnboardingModeStep
                authStatus={currentAuthStatus}
                setupMode={setupMode}
                onSelectMode={(mode) => {
                  setSetupMode(mode);
                  setProbeResult(null);
                  setProbeError(null);
                  setDsnError(null);
                }}
              />
            )}

            {activeStep.id === "vault" && (
              <OnboardingVaultStep
                authStatus={currentAuthStatus}
                unlockMode={unlockMode}
                masterPassphrase={masterPassphrase}
                passphraseError={passphraseError}
                rechecking={recheckingAuth}
                onSelectUnlockMode={(mode) => {
                  setUnlockMode(mode);
                  setPassphraseError(null);
                }}
                onChangeMasterPassphrase={(val) => {
                  setMasterPassphrase(val);
                  if (passphraseError) {
                    setPassphraseError(validatePassphrase(val, true));
                  }
                }}
                onBlurMasterPassphrase={() =>
                  setPassphraseError(validatePassphrase(masterPassphrase, true))
                }
                onRecheckOsAuth={() => void handleRecheckOsAuth()}
              />
            )}

            {activeStep.id === "database" && (
              <OnboardingDatabaseStep
                setupMode={setupMode}
                seedDemoAlerts={seedDemoAlerts}
                allowInsecureCerts={allowInsecureCerts}
                pgFields={pgFields}
                probeResult={probeResult}
                probeError={probeError}
                probing={probing}
                dsnError={dsnError}
                onChangeSeedDemoAlerts={setSeedDemoAlerts}
                onChangeAllowInsecureCerts={setAllowInsecureCerts}
                onChangePgFields={(patch) => {
                  setPgFields((prev) => ({ ...prev, ...patch }));
                  setDsnError(null);
                }}
                onProbeDatabase={() => void handleProbeDatabase()}
              />
            )}

            {activeStep.id === "org_secrets" && (
              <OnboardingOrgSecretsStep
                setupMode={setupMode}
                probeResult={probeResult}
                initialTier2Password={initialTier2Password}
                initialAdminPassword={initialAdminPassword}
                roleSessionTtlMinutes={roleSessionTtlMinutes}
                tier2Error={tier2Error}
                adminError={adminError}
                adminSettingsKeyB64={adminSettingsKeyB64}
                pamToken={pamToken}
                onChangeTier2Password={(val) => {
                  setInitialTier2Password(val);
                  if (tier2Error) setTier2Error(validatePassphrase(val, false));
                }}
                onBlurTier2Password={() =>
                  setTier2Error(validatePassphrase(initialTier2Password, false))
                }
                onChangeAdminPassword={(val) => {
                  setInitialAdminPassword(val);
                  if (adminError) setAdminError(validatePassphrase(val, false));
                }}
                onBlurAdminPassword={() =>
                  setAdminError(validatePassphrase(initialAdminPassword, false))
                }
                onChangeRoleSessionTtl={setRoleSessionTtlMinutes}
                onChangeAdminSettingsKey={setAdminSettingsKeyB64}
                onChangePamToken={setPamToken}
              />
            )}

            {activeStep.id === "profile" && (
              <OnboardingProfileStep
                setupMode={setupMode}
                displayName={displayName}
                timezone={timezone}
                personalSplunkToken={personalSplunkToken}
                personalS1Token={personalS1Token}
                starterAiProvider={starterAiProvider}
                starterAiKey={starterAiKey}
                onChangeDisplayName={setDisplayName}
                onChangeTimezone={setTimezone}
                onChangePersonalSplunkToken={setPersonalSplunkToken}
                onChangePersonalS1Token={setPersonalS1Token}
                onChangeStarterAiProvider={setStarterAiProvider}
                onChangeStarterAiKey={setStarterAiKey}
              />
            )}

            {activeStep.id === "review" && (
              <OnboardingReviewStep
                setupMode={setupMode}
                unlockMode={unlockMode}
                osIdentity={currentAuthStatus.os_identity}
                pgFields={pgFields}
                seedDemoAlerts={seedDemoAlerts}
                allowInsecureCerts={allowInsecureCerts}
                probeResult={probeResult}
                hasAdminKey={Boolean(adminSettingsKeyB64.trim())}
                hasTier2Password={Boolean(initialTier2Password.trim())}
                hasAdminPassword={Boolean(initialAdminPassword.trim())}
                displayName={displayName}
                timezone={timezone}
                completing={completing}
                submitError={submitError}
                onCompleteSetup={() => void handleCompleteSetup()}
              />
            )}

            <footer className="flex items-center justify-between border-t border-border pt-4">
              <Button type="button" variant="outline" onClick={handleBack} disabled={activeIndex === 0 || completing}>
                <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" />
                Back
              </Button>
              {activeStep.id !== "review" && (
                <Button type="submit" variant="default">
                  Next
                  <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
                </Button>
              )}
            </footer>
          </form>
        </main>
      </div>
    </div>
  );
}
