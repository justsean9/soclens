import { useEffect, useMemo, useRef, useState } from "react";
import { ArrowLeft, ArrowRight, Check, Shield } from "lucide-react";
import type { InstanceTestState } from "../../components/integrations/IntegrationInstancesEditor";
import { Button } from "../../components/ui/button";
import { soclensApi } from "../../ipc/client";
import {
  createPrimaryInstance,
  type EditableIntegrationInstance,
} from "../../lib/integrationFields";
import { cn } from "../../lib/utils";
import type {
  AuthStatusPayload,
  BootstrapState,
  PostgresOnboardingProbe,
  UnlockMode,
} from "../../types";
import { OnboardingAiStep } from "./OnboardingAiStep";
import { OnboardingChecklistRail } from "./OnboardingChecklistRail";
import {
  buildPostgresUrl,
  OnboardingDatabaseStep,
  type PgConnectionFields,
} from "./OnboardingDatabaseStep";
import { OnboardingIntegrationsStep } from "./OnboardingIntegrationsStep";
import { OnboardingModeStep, type SetupMode } from "./OnboardingModeStep";
import { OnboardingOrgSecretsStep } from "./OnboardingOrgSecretsStep";
import { OnboardingProfileStep } from "./OnboardingProfileStep";
import { OnboardingReviewStep } from "./OnboardingReviewStep";
import { OnboardingVaultStep } from "./OnboardingVaultStep";
import {
  buildCompleteOnboardingPayload,
  buildNetworkConfig,
  createInitialAiDraft,
  createInitialIntegrationsDraft,
  getVisibleSteps,
  summarizeConfiguredIntegrations,
  validateHttpsProxyUrl,
  validateIntegrationsDraft,
  validatePassphrase,
  validatePostgresDsn,
  type OnboardingAiDraft,
  type OnboardingNetworkDraft,
  type OnboardingPamDraft,
  type OnboardingPersonalOverridesDraft,
  type StepId,
} from "./onboardingState";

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

  const [networkDraft, setNetworkDraft] = useState<OnboardingNetworkDraft>({
    caBundle: "",
    httpsProxy: "",
  });
  const [proxyError, setProxyError] = useState<string | null>(null);
  const [pamDraft, setPamDraft] = useState<OnboardingPamDraft>({
    secretProvider: "none",
    url: "",
    token: "",
  });

  const [integrationsDraft, setIntegrationsDraft] = useState<
    Record<string, EditableIntegrationInstance[]>
  >(createInitialIntegrationsDraft);
  const [integrationsError, setIntegrationsError] = useState<string | null>(null);
  const [instanceTestStates, setInstanceTestStates] = useState<
    Record<string, InstanceTestState>
  >({});

  const [aiDraft, setAiDraft] = useState<OnboardingAiDraft>(createInitialAiDraft);

  const [displayName, setDisplayName] = useState(authStatus.os_identity || "");
  const [timezone, setTimezone] = useState(() => {
    try {
      return Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC";
    } catch {
      return "UTC";
    }
  });
  const [personalOverrides, setPersonalOverrides] =
    useState<OnboardingPersonalOverridesDraft>({
      splunkToken: "",
      s1ApiToken: "",
      rfApiToken: "",
    });

  const [activeStepId, setActiveStepId] = useState<StepId>("mode");
  const [skippedSteps, setSkippedSteps] = useState<Set<StepId>>(() => new Set());
  const [completing, setCompleting] = useState(false);
  const [submitError, setSubmitError] = useState<string | null>(null);
  const [liveMessage, setLiveMessage] = useState("");

  const headingRef = useRef<HTMLHeadingElement | null>(null);
  const scrollContainerRef = useRef<HTMLElement | null>(null);
  const hasNavigatedRef = useRef(false);

  useEffect(() => {
    setCurrentAuthStatus(authStatus);
  }, [authStatus]);

  const visibleSteps = useMemo(() => getVisibleSteps(setupMode), [setupMode]);
  const activeIndex = Math.max(
    0,
    visibleSteps.findIndex((s) => s.id === activeStepId),
  );
  const activeStep = visibleSteps[activeIndex] ?? visibleSteps[0];

  const networkConfig = useMemo(
    () => ({
      ...(buildNetworkConfig(networkDraft) ?? {}),
      ...(allowInsecureCerts ? { allowInsecureCerts: true } : {}),
    }),
    [networkDraft, allowInsecureCerts],
  );
  const configuredIntegrations = useMemo(
    () => summarizeConfiguredIntegrations(integrationsDraft),
    [integrationsDraft],
  );

  useEffect(() => {
    scrollContainerRef.current?.scrollTo?.({ top: 0 });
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
      document.getElementById(pgFields.inputMode === "raw" ? "pg-raw-uri" : "pg-host")?.focus();
      return;
    }
    setDsnError(null);
    setProbeError(null);
    setProbing(true);
    try {
      const result = await soclensApi.probeOnboardingDatabase(url, allowInsecureCerts);
      setProbeResult(result);
      if (result.uses_pam_references && result.pam_provider) {
        setPamDraft((prev) => ({
          ...prev,
          secretProvider:
            prev.secretProvider === "none"
              ? result.pam_provider === "vault"
                ? "hashicorp_vault"
                : result.pam_provider || "hashicorp_vault"
              : prev.secretProvider,
          url: prev.url || result.pam_url || "",
        }));
      }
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
        document.getElementById(pgFields.inputMode === "raw" ? "pg-raw-uri" : "pg-host")?.focus();
        return false;
      }
    }
    if (activeStep.id === "org_secrets") {
      if (setupMode === "team_admin") {
        const t2Err = validatePassphrase(initialTier2Password, false);
        const admErr = validatePassphrase(initialAdminPassword, false);
        setTier2Error(t2Err);
        setAdminError(admErr);
        if (t2Err || admErr) {
          setLiveMessage(t2Err || admErr || "");
          if (t2Err) document.getElementById("tier2-elevation-password")?.focus();
          else document.getElementById("admin-elevation-password")?.focus();
          return false;
        }
      }
      const pErr = validateHttpsProxyUrl(networkDraft.httpsProxy);
      setProxyError(pErr);
      if (pErr) {
        setLiveMessage(pErr);
        document.getElementById("onboarding-https-proxy")?.focus();
        return false;
      }
    }
    if (activeStep.id === "integrations") {
      const intErr = validateIntegrationsDraft(integrationsDraft);
      setIntegrationsError(intErr);
      if (intErr) {
        setLiveMessage(intErr);
        return false;
      }
    }
    return true;
  }

  function handleNext() {
    if (!validateCurrentStep()) return;
    setSkippedSteps((prev) => {
      if (!prev.has(activeStep.id)) return prev;
      const next = new Set(prev);
      next.delete(activeStep.id);
      return next;
    });
    const next = visibleSteps[activeIndex + 1];
    if (next) navigateToStep(next.id);
  }

  function handleSkipStep() {
    setSkippedSteps((prev) => new Set(prev).add(activeStep.id));
    setIntegrationsError(null);
    setProxyError(null);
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
    const payload = buildCompleteOnboardingPayload({
      setupMode,
      unlockMode,
      masterPassphrase,
      pgFields,
      seedDemoAlerts,
      allowInsecureCerts,
      adminSettingsKeyB64,
      initialAdminPassword,
      initialTier2Password,
      roleSessionTtlMinutes,
      networkDraft,
      pamDraft,
      integrationsDraft,
      aiDraft,
      displayName,
      timezone,
      personalOverrides,
      instanceTestStates,
    });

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
    <div
      data-testid="onboarding-viewport"
      className="flex h-full w-full items-center justify-center overflow-hidden bg-canvas p-3 sm:p-5"
    >
      <div
        data-testid="onboarding-shell"
        className="sl-onboarding-shell flex max-h-full w-full max-w-5xl flex-col overflow-hidden rounded-xl border border-border bg-panel shadow-2xl"
      >
        {/* Compact Browserbase-style top bar: Back link + Step X of Y + Brand */}
        <header className="flex shrink-0 flex-wrap items-center justify-between gap-3 border-b border-border px-5 py-3.5">
          <div className="flex items-center gap-3">
            <div className="flex h-8 w-8 items-center justify-center rounded-lg border border-primary-border bg-primary/20 text-accent-bright">
              <Shield className="h-4 w-4" aria-hidden="true" />
            </div>
            <div>
              <p className="text-xs font-semibold text-bright">SOCLens v4.0 Setup</p>
              <p className="text-[0.6875rem] text-muted-foreground" data-testid="onboarding-step-counter">
                Step {activeIndex + 1} of {visibleSteps.length}
              </p>
            </div>
          </div>

          <nav aria-label="Onboarding progress" className="min-w-0">
            <ol className="flex flex-wrap items-center gap-1.5">
              {visibleSteps.map((step, index) => {
                const isCurrent = step.id === activeStep.id;
                const isCompleted = index < activeIndex;
                return (
                  <li
                    key={step.id}
                    aria-current={isCurrent ? "step" : undefined}
                    className={cn(
                      "flex items-center gap-1 rounded-md border px-2 py-0.5 text-[0.6875rem] transition-colors",
                      isCurrent
                        ? "border-primary-border bg-active/70 font-semibold text-bright"
                        : isCompleted
                          ? "border-ok/45 bg-ok-bg/35 font-medium text-ok-bright"
                          : "border-border/70 bg-deep/50 text-muted-foreground",
                    )}
                  >
                    {isCompleted ? (
                      <Check className="h-3 w-3 shrink-0" aria-hidden="true" />
                    ) : (
                      <span className="font-mono text-[0.625rem]">{index + 1}.</span>
                    )}
                    <span className="hidden sm:inline">{step.label}</span>
                    <span className="sr-only sm:hidden">{step.label}</span>
                  </li>
                );
              })}
            </ol>
          </nav>
        </header>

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
          className="flex min-h-0 flex-1 flex-col overflow-hidden"
        >
          <main
            ref={scrollContainerRef}
            data-testid="onboarding-scroll-body"
            className="min-h-0 flex-1 overflow-y-auto overscroll-contain p-5 sm:p-6"
          >
            <div aria-live="polite" className="sr-only">
              {liveMessage}
            </div>

            <div className="sl-onboarding-layout">
              {/* Left Primary Focused Column */}
              <div className="min-w-0 space-y-5">
              <div className="space-y-1.5">
                {activeIndex > 0 && (
                  <button
                    type="button"
                    onClick={handleBack}
                    disabled={completing}
                    className="inline-flex items-center gap-1 text-[0.71875rem] font-medium text-muted-foreground transition-colors hover:text-bright disabled:opacity-50"
                  >
                    <ArrowLeft className="h-3 w-3" aria-hidden="true" />
                    <span>Back</span>
                  </button>
                )}
                <h1
                  ref={headingRef}
                  tabIndex={-1}
                  className="text-base font-bold tracking-tight text-bright focus:outline-none"
                >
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
                  networkDraft={networkDraft}
                  proxyError={proxyError}
                  pamDraft={pamDraft}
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
                  onChangeNetworkDraft={(patch) => {
                    setNetworkDraft((prev) => ({ ...prev, ...patch }));
                    if (proxyError) setProxyError(null);
                  }}
                  onBlurHttpsProxy={() =>
                    setProxyError(validateHttpsProxyUrl(networkDraft.httpsProxy))
                  }
                  onChangePamDraft={(patch) =>
                    setPamDraft((prev) => ({ ...prev, ...patch }))
                  }
                />
              )}

              {activeStep.id === "integrations" && (
                <OnboardingIntegrationsStep
                  integrationsDraft={integrationsDraft}
                  testStates={instanceTestStates}
                  networkConfig={networkConfig}
                  validationError={integrationsError}
                  onChangeIntegrationInstances={(integrationId, nextInstances) => {
                    setIntegrationsDraft((prev) => ({ ...prev, [integrationId]: nextInstances }));
                    if (integrationsError) setIntegrationsError(null);
                  }}
                  onAddIntegration={(integrationId) =>
                    setIntegrationsDraft((prev) =>
                      integrationId in prev
                        ? prev
                        : { ...prev, [integrationId]: [createPrimaryInstance(integrationId)] },
                    )
                  }
                  onRemoveIntegration={(integrationId) =>
                    setIntegrationsDraft((prev) => {
                      const copy = { ...prev };
                      delete copy[integrationId];
                      return copy;
                    })
                  }
                  onTestStateChange={(rowKey, state) =>
                    setInstanceTestStates((prev) => ({ ...prev, [rowKey]: state }))
                  }
                />
              )}

              {activeStep.id === "ai" && (
                <OnboardingAiStep
                  aiDraft={aiDraft}
                  networkConfig={networkConfig}
                  onChangeAiDraft={(patch) => setAiDraft((prev) => ({ ...prev, ...patch }))}
                />
              )}

              {activeStep.id === "profile" && (
                <OnboardingProfileStep
                  setupMode={setupMode}
                  displayName={displayName}
                  timezone={timezone}
                  personalOverrides={personalOverrides}
                  onChangeDisplayName={setDisplayName}
                  onChangeTimezone={setTimezone}
                  onChangePersonalOverrides={(patch) =>
                    setPersonalOverrides((prev) => ({ ...prev, ...patch }))
                  }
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
                  networkDraft={networkDraft}
                  pamDraft={pamDraft}
                  configuredIntegrations={configuredIntegrations}
                  instanceTestStates={instanceTestStates}
                  aiDraft={aiDraft}
                  displayName={displayName}
                  timezone={timezone}
                  personalOverrides={personalOverrides}
                  completing={completing}
                  submitError={submitError}
                  onCompleteSetup={() => void handleCompleteSetup()}
                />
              )}

              </div>

              {/* Right Contextual Setup Checklist Rail */}
              <OnboardingChecklistRail
                activeStepId={activeStep.id}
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
                networkDraft={networkDraft}
                pamDraft={pamDraft}
                configuredIntegrations={configuredIntegrations}
                aiDraft={aiDraft}
                displayName={displayName}
                timezone={timezone}
                skippedSteps={skippedSteps}
              />
            </div>
          </main>

          <footer
            data-testid="onboarding-footer"
            className="flex shrink-0 flex-wrap items-center justify-between gap-2 border-t border-border bg-panel px-5 py-3.5"
          >
            <Button
              type="button"
              variant="outline"
              onClick={handleBack}
              disabled={activeIndex === 0 || completing}
            >
              <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" />
              Back
            </Button>

            {activeStep.id !== "review" && (
              <div className="flex items-center gap-2">
                {activeStep.optional && (
                  <Button
                    type="button"
                    variant="ghost"
                    onClick={handleSkipStep}
                    disabled={completing}
                  >
                    Skip for now
                  </Button>
                )}
                <Button type="submit" variant="default">
                  Continue
                  <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
                </Button>
              </div>
            )}
          </footer>
        </form>
      </div>
    </div>
  );
}
