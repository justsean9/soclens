import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { render, screen, cleanup, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import axe from "axe-core";
import { OnboardingWizard } from "./OnboardingWizard";
import type {
  AuthStatusPayload,
  BootstrapState,
  PostgresOnboardingProbe,
} from "../../types";

const mockInvoke = vi.fn();

vi.mock("@tauri-apps/api/core", () => ({
  invoke: (...args: unknown[]) => mockInvoke(...args),
}));

async function expectNoSevereA11yViolations(container: HTMLElement) {
  const results = await axe.run(container, {
    rules: {
      "color-contrast": { enabled: false },
    },
  });
  const severe = results.violations.filter(
    (v) => v.impact === "critical" || v.impact === "serious",
  );
  expect(
    severe.map((v) => `${v.id}: ${v.help} (${v.nodes.length} nodes)`),
  ).toEqual([]);
}

function makeAuthStatus(
  overrides: Partial<AuthStatusPayload> = {},
): AuthStatusPayload {
  return {
    phase: "onboarding_required",
    os_auth: {
      available: true,
      method: "macos_local_auth",
      detail: "Touch ID and macOS LocalAuthentication are ready.",
      install_hint: null,
    },
    unlock_mode: "os_native",
    idle_auto_lock_minutes: 15,
    os_identity: "alex.mercer",
    backend_kind: "sqlite",
    role_elevation: {
      base_role: "analyst",
      effective_role: "analyst",
      elevated_until_epoch_ms: null,
      can_write_admin_settings: false,
    },
    admin_settings_key_present: false,
    db_connection_error: null,
    ...overrides,
  };
}

function makeProbeResult(
  overrides: Partial<PostgresOnboardingProbe> = {},
): PostgresOnboardingProbe {
  return {
    tls_verified: true,
    schema_initialized: true,
    schema_version: 14,
    workspace_name: "SOCLens Team Alpha",
    pg_session_user: "analyst_pg",
    can_write_admin_settings: false,
    db_role_is_admin: false,
    db_role_is_tier2: true,
    admin_settings_count: 4,
    enabled_integrations: ["splunk", "sentinelone"],
    pam_provider: "vault",
    pam_url: "https://vault.example.test:8200",
    uses_pam_references: true,
    has_encrypted_admin_secrets: true,
    tier2_password_configured: true,
    admin_password_configured: true,
    locked_personal_keys: [],
    ...overrides,
  };
}

const MOCK_BOOTSTRAP = {
  identity: {
    analyst_id: "alex.mercer",
    display_name: "Alex Mercer",
    source: "os_identity",
  },
  caller_role: "analyst",
} as unknown as BootstrapState;

describe("OnboardingWizard", () => {
  beforeEach(() => {
    mockInvoke.mockReset();
  });

  afterEach(() => {
    cleanup();
  });

  it("completes full Solo SQLite onboarding with 2 SentinelOne instances, 1 Splunk, 1 RF, AI, Network, Profile, live tests, and passes axe", async () => {
    const user = userEvent.setup();
    const onComplete = vi.fn();
    mockInvoke.mockImplementation(async (cmd: string) => {
      if (cmd === "test_onboarding_integration_connection") {
        return {
          ok: true,
          latency_ms: 142,
          detail: "SentinelOne console reachable.",
          error: null,
        };
      }
      if (cmd === "test_onboarding_ai_connection") {
        return {
          ok: true,
          latency_ms: 84,
          detail: "OpenAI gateway healthy.",
          error: null,
          models: ["gpt-4.1", "o4-mini"],
        };
      }
      if (cmd === "complete_onboarding") {
        return MOCK_BOOTSTRAP;
      }
      return null;
    });

    const { container } = render(
      <OnboardingWizard authStatus={makeAuthStatus()} onComplete={onComplete} />,
    );

    // Initial load must NOT focus the step h1
    const step1Heading = screen.getByRole("heading", {
      level: 1,
      name: /Welcome to SOCLens/i,
    });
    expect(document.activeElement).not.toBe(step1Heading);

    // Stepper nav + live Setup Checklist rail
    const nav = screen.getByRole("navigation", { name: "Onboarding progress" });
    expect(nav.querySelector("ol")).not.toBeNull();
    expect(screen.getByTestId("onboarding-checklist-rail")).toBeInTheDocument();
    expect(screen.getByTestId("onboarding-step-counter")).toHaveTextContent("Step 1 of 8");

    await expectNoSevereA11yViolations(container);

    // Step 1 -> Step 2 (Vault)
    await user.click(screen.getByRole("button", { name: /Continue/i }));
    const step2Heading = screen.getByRole("heading", {
      level: 1,
      name: /System Auth & Local Vault/i,
    });
    expect(document.activeElement).toBe(step2Heading);
    expect(screen.getByText("macOS Touch ID / Password")).toBeInTheDocument();

    // Step 2 -> Step 3 (Database)
    await user.click(screen.getByRole("button", { name: /Continue/i }));
    expect(
      screen.getByRole("heading", { level: 1, name: /Database Connection/i }),
    ).toBeInTheDocument();
    const seedCheckbox = screen.getByLabelText(/Seed sample demo alerts/i);
    await user.click(seedCheckbox);
    expect(seedCheckbox).toBeChecked();

    // Step 3 -> Step 4 (Security, PAM & Network)
    await user.click(screen.getByRole("button", { name: /Continue/i }));
    expect(
      screen.getByRole("heading", { level: 1, name: /Security, PAM & Network/i }),
    ).toBeInTheDocument();
    await user.type(
      screen.getByLabelText(/Custom CA Bundle Path/i),
      "/etc/ssl/certs/test-ca.pem",
    );
    await user.type(
      screen.getByLabelText(/HTTPS Proxy URL/i),
      "https://proxy.example.test:8443",
    );

    // Step 4 -> Step 5 (Integrations)
    await user.click(screen.getByRole("button", { name: /Continue/i }));
    expect(
      screen.getByRole("heading", { level: 1, name: /Connect Your SOC Integrations/i }),
    ).toBeInTheDocument();

    // Configure SentinelOne Primary instance
    const s1Card = screen.getByTestId("onboarding-integration-card-sentinelone");
    const s1PrimaryRow = within(s1Card).getByTestId("instance-row-sentinelone-default");
    await user.type(
      within(s1PrimaryRow).getByLabelText(/^Console URL$/i),
      "https://prod.s1.example.test",
    );
    await user.type(
      within(s1PrimaryRow).getByLabelText(/^API Token$/i),
      "s1-prod-test-token-value",
    );

    // Test connection on SentinelOne Primary
    await user.click(within(s1PrimaryRow).getByTestId("test-instance-sentinelone-default"));
    await waitFor(() => {
      expect(within(s1PrimaryRow).getByText("Connected · 142ms")).toBeInTheDocument();
    });
    expect(mockInvoke).toHaveBeenCalledWith(
      "test_onboarding_integration_connection",
      expect.objectContaining({
        payload: expect.objectContaining({
          integrationId: "sentinelone",
          instanceId: "default",
          network: expect.objectContaining({
            caBundle: "/etc/ssl/certs/test-ca.pem",
            httpsProxy: "https://proxy.example.test:8443",
          }),
        }),
      }),
    );

    // Add 2nd SentinelOne instance ("mssp-eu")
    await user.click(within(s1Card).getByTestId("add-instance-sentinelone"));
    const s1NameInputs = within(s1Card).getAllByLabelText(/Instance Name/i);
    const secondNameInput = s1NameInputs[s1NameInputs.length - 1];
    await user.clear(secondNameInput);
    await user.type(secondNameInput, "MSSP EU");
    // Auto-derived slug becomes "mssp-eu"
    const s1MsspRow = within(s1Card).getByTestId("instance-row-sentinelone-mssp-eu");
    await user.type(
      within(s1MsspRow).getByLabelText(/^Console URL$/i),
      "https://eu.s1.example.test",
    );
    await user.type(
      within(s1MsspRow).getByLabelText(/^API Token$/i),
      "s1-mssp-test-token-value",
    );

    // Configure 1 Splunk instance
    const splunkCard = screen.getByTestId("onboarding-integration-card-splunk");
    await user.click(within(splunkCard).getByTestId("onboarding-expand-splunk"));
    const splunkPrimary = within(splunkCard).getByTestId("instance-row-splunk-default");
    await user.type(
      within(splunkPrimary).getByLabelText(/Management Host URL/i, { selector: "input" }),
      "https://splunk.example.test:8089",
    );
    await user.type(
      within(splunkPrimary).getByLabelText(/^Bearer Token$/i, { selector: "input" }),
      "splunk-test-bearer-value",
    );

    // Configure 1 Recorded Future instance
    const rfCard = screen.getByTestId("onboarding-integration-card-recorded_future");
    await user.click(within(rfCard).getByTestId("onboarding-expand-recorded_future"));
    const rfPrimary = within(rfCard).getByTestId("instance-row-recorded_future-default");
    await user.type(
      within(rfPrimary).getByLabelText(/^Core API Token$/i, { selector: "input" }),
      "rf-test-api-token-value",
    );

    // Checklist rail reflects live integration instance counts!
    const checklist = screen.getByTestId("onboarding-checklist-rail");
    expect(within(checklist).getByText("SentinelOne (2)")).toBeInTheDocument();
    expect(within(checklist).getByText("Splunk (1)")).toBeInTheDocument();
    expect(within(checklist).getByText("Recorded Future (1)")).toBeInTheDocument();

    // Step 5 -> Step 6 (AI & Copilot)
    await user.click(screen.getByRole("button", { name: /Continue/i }));
    expect(
      screen.getByRole("heading", { level: 1, name: /AI & Copilot Provider/i }),
    ).toBeInTheDocument();
    await user.type(screen.getByLabelText(/^API Key$/i), "fixture-onboarding-ai-key");
    await user.click(screen.getByTestId("test-onboarding-ai-btn"));
    await waitFor(() => {
      expect(screen.getByText("Connected · 84ms")).toBeInTheDocument();
      expect(screen.getByRole("button", { name: "o4-mini" })).toBeInTheDocument();
    });
    await user.click(screen.getByRole("button", { name: "o4-mini" }));

    // Step 6 -> Step 7 (Analyst Profile)
    await user.click(screen.getByRole("button", { name: /Continue/i }));
    expect(
      screen.getByRole("heading", { level: 1, name: /Analyst Profile & Preferences/i }),
    ).toBeInTheDocument();
    const displayNameInput = screen.getByLabelText(/Analyst Display Name/i);
    await user.clear(displayNameInput);
    await user.type(displayNameInput, "Jordan Vance");
    await user.selectOptions(screen.getByLabelText(/IANA Timezone/i), "America/New_York");

    // Step 7 -> Step 8 (Review & Launch)
    await user.click(screen.getByRole("button", { name: /Continue/i }));
    expect(
      screen.getByRole("heading", { level: 1, name: /Review & Launch SOCLens/i }),
    ).toBeInTheDocument();
    expect(screen.getByTestId("review-integrations-summary")).toHaveTextContent("MSSP EU");
    expect(screen.getByTestId("review-integrations-summary")).toHaveTextContent("4 instance(s)");

    await expectNoSevereA11yViolations(container);

    await user.click(
      screen.getByRole("button", { name: /Complete Setup & Unlock/i }),
    );

    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("complete_onboarding", {
        payload: expect.objectContaining({
          setupMode: "local_sqlite",
          unlockMode: "os_native",
          seedDemoAlerts: true,
          postgresUrl: null,
          displayName: "Jordan Vance",
          timezone: "America/New_York",
          network: {
            caBundle: "/etc/ssl/certs/test-ca.pem",
            httpsProxy: "https://proxy.example.test:8443",
            verifySsl: true,
          },
          ai: expect.objectContaining({
            provider: "openai",
            model: "o4-mini",
            apiKey: "fixture-onboarding-ai-key",
          }),
          integrations: expect.arrayContaining([
            expect.objectContaining({
              integrationId: "sentinelone",
              enabled: true,
              instances: expect.arrayContaining([
                expect.objectContaining({
                  id: "default",
                  settings: expect.objectContaining({ s1_console_url: "https://prod.s1.example.test" }),
                  secrets: expect.objectContaining({ s1_api_token: "s1-prod-test-token-value" }),
                }),
                expect.objectContaining({
                  id: "mssp-eu",
                  name: "MSSP EU",
                  settings: expect.objectContaining({ s1_console_url: "https://eu.s1.example.test" }),
                  secrets: expect.objectContaining({ s1_api_token: "s1-mssp-test-token-value" }),
                }),
              ]),
            }),
            expect.objectContaining({
              integrationId: "splunk",
              enabled: true,
              instances: [
                expect.objectContaining({
                  id: "default",
                  settings: expect.objectContaining({ splunk_host: "https://splunk.example.test:8089" }),
                  secrets: expect.objectContaining({ splunk_token: "splunk-test-bearer-value" }),
                }),
              ],
            }),
            expect.objectContaining({
              integrationId: "recorded_future",
              enabled: true,
              instances: [
                expect.objectContaining({
                  id: "default",
                  secrets: expect.objectContaining({ rf_api_token: "rf-test-api-token-value" }),
                }),
              ],
            }),
          ]),
        }),
      });
    });
    expect(onComplete).toHaveBeenCalledWith(MOCK_BOOTSTRAP);
  });

  it("handles unavailable OS auth with install_hint, Re-check, and validates 12+ char master passphrase", async () => {
    const user = userEvent.setup();
    const onComplete = vi.fn();
    mockInvoke.mockImplementation(async (cmd: string) => {
      if (cmd === "get_auth_status") {
        return makeAuthStatus({
          os_auth: {
            available: true,
            method: "linux_polkit",
            detail: "Polkit agent is active.",
            install_hint: null,
          },
        });
      }
      return null;
    });

    render(
      <OnboardingWizard
        authStatus={makeAuthStatus({
          os_auth: {
            available: false,
            method: "unavailable",
            detail: "No Polkit authentication agent detected.",
            install_hint: "Install policykit-1-gnome and start polkitd.",
          },
        })}
        onComplete={onComplete}
      />,
    );

    await user.click(screen.getByRole("button", { name: /Continue/i }));

    expect(
      screen.getByText(/Install policykit-1-gnome and start polkitd\./i),
    ).toBeInTheDocument();

    const passphraseInput = screen.getByLabelText(/^Master Passphrase$/i);
    expect(passphraseInput).toHaveAttribute("autocomplete", "new-password");

    const toggleBtn = screen.getByRole("button", {
      name: /Show master passphrase/i,
    });
    expect(toggleBtn).toHaveAttribute("aria-pressed", "false");
    await user.click(toggleBtn);
    expect(passphraseInput).toHaveAttribute("type", "text");

    await user.type(passphraseInput, "short");
    await user.click(screen.getByRole("button", { name: /Continue/i }));
    expect(passphraseInput).toHaveAttribute("aria-invalid", "true");
    expect(document.activeElement).toBe(passphraseInput);
    expect(document.getElementById("master-passphrase-err")).toHaveTextContent(
      /Passphrase must be at least 12 characters\./i,
    );

    await user.click(screen.getByRole("button", { name: /Re-check/i }));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("get_auth_status", undefined);
      expect(screen.getByText("Linux Polkit")).toBeInTheDocument();
    });
  });

  it("supports Team Join probe, skips Integrations & AI steps, and submits Org Key, PAM, and Personal Overrides", async () => {
    const user = userEvent.setup();
    const onComplete = vi.fn();
    mockInvoke.mockImplementation(async (cmd: string) => {
      if (cmd === "probe_onboarding_database") {
        return makeProbeResult();
      }
      if (cmd === "complete_onboarding") {
        return MOCK_BOOTSTRAP;
      }
      return null;
    });

    render(
      <OnboardingWizard authStatus={makeAuthStatus()} onComplete={onComplete} />,
    );

    await user.click(
      screen.getByRole("radio", { name: /Join Existing Team PostgreSQL/i }),
    );
    // Team Join has 6 steps (omits Integrations & AI)
    expect(screen.getByTestId("onboarding-step-counter")).toHaveTextContent("Step 1 of 6");

    // Step 1 -> 2 -> 3
    await user.click(screen.getByRole("button", { name: /Continue/i }));
    await user.click(screen.getByRole("button", { name: /Continue/i }));

    await user.click(screen.getByRole("button", { name: /Use Raw URI/i }));
    await user.type(
      screen.getByLabelText(/PostgreSQL Connection URI/i),
      "postgresql://analyst@db.example.test:5432/soclens?sslmode=verify-full",
    );
    await user.click(screen.getByRole("button", { name: /Test & Inspect Workspace/i }));
    await waitFor(() => {
      expect(screen.getByText("SOCLens Team Alpha")).toBeInTheDocument();
    });

    // Step 3 -> 4 (Role, Org Secrets & Network)
    await user.click(screen.getByRole("button", { name: /Continue/i }));
    await user.type(
      screen.getByLabelText(/Org Encryption Key \(AdminSettingsKey\)/i),
      "test-org-key-fixture",
    );
    await user.type(screen.getByLabelText(/Personal PAM Token/i), "pam-tok-fixture");

    // Step 4 -> 5 (Analyst Profile — Integrations & AI omitted in team_join)
    await user.click(screen.getByRole("button", { name: /Continue/i }));
    expect(
      screen.getByRole("heading", { level: 1, name: /Analyst Profile & Preferences/i }),
    ).toBeInTheDocument();
    await user.type(
      screen.getByLabelText(/Personal Splunk Token/i, { selector: "input" }),
      "my-splunk-tok",
    );
    await user.type(
      screen.getByLabelText(/Personal Recorded Future API Token/i, { selector: "input" }),
      "my-rf-tok",
    );

    // Step 5 -> 6 (Review)
    await user.click(screen.getByRole("button", { name: /Continue/i }));
    await user.click(screen.getByRole("button", { name: /Complete Setup & Unlock/i }));

    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("complete_onboarding", {
        payload: expect.objectContaining({
          setupMode: "team_join",
          postgresUrl:
            "postgresql://analyst@db.example.test:5432/soclens?sslmode=verify-full",
          adminSettingsKeyB64: "test-org-key-fixture",
          pam: expect.objectContaining({
            secretProvider: "hashicorp_vault",
            url: "https://vault.example.test:8200",
            token: "pam-tok-fixture",
          }),
          personalOverrides: {
            splunk_token: "my-splunk-tok",
            rf_api_token: "my-rf-tok",
          },
        }),
      });
    });
    expect(onComplete).toHaveBeenCalledWith(MOCK_BOOTSTRAP);
  });

  it("validates Tier 2 & Admin passphrases in Team Admin mode and allows skipping optional Integrations & AI", async () => {
    const user = userEvent.setup();
    const onComplete = vi.fn();
    mockInvoke.mockImplementation(async (cmd: string) => {
      if (cmd === "complete_onboarding") return MOCK_BOOTSTRAP;
      return null;
    });

    render(
      <OnboardingWizard authStatus={makeAuthStatus()} onComplete={onComplete} />,
    );

    await user.click(
      screen.getByRole("radio", { name: /Initialize New Team PostgreSQL \(Admin\)/i }),
    );
    expect(screen.getByTestId("onboarding-step-counter")).toHaveTextContent("Step 1 of 8");

    // Step 1 -> 2 -> 3 -> 4
    await user.click(screen.getByRole("button", { name: /Continue/i }));
    await user.click(screen.getByRole("button", { name: /Continue/i }));
    await user.click(screen.getByRole("button", { name: /Continue/i }));

    const tier2Input = screen.getByLabelText(/Initial Tier 2 Analyst Elevation Passphrase/i);
    const adminInput = screen.getByLabelText(/Initial Admin Elevation Passphrase/i);

    await user.type(tier2Input, "tooshort");
    await user.click(screen.getByRole("button", { name: /Continue/i }));
    expect(tier2Input).toHaveAttribute("aria-invalid", "true");
    expect(document.activeElement).toBe(tier2Input);

    await user.clear(tier2Input);
    await user.type(tier2Input, "test-tier2-passphrase");
    await user.type(adminInput, "test-admin-passphrase");

    // Step 4 -> 5 (Integrations -> Skip for now) -> 6 (AI -> Skip for now) -> 7 (Profile) -> 8 (Review)
    await user.click(screen.getByRole("button", { name: /Continue/i }));
    await user.click(screen.getByRole("button", { name: /Skip for now/i }));
    await user.click(screen.getByRole("button", { name: /Skip for now/i }));
    await user.click(screen.getByRole("button", { name: /Continue/i }));

    await user.click(screen.getByRole("button", { name: /Complete Setup & Unlock/i }));

    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("complete_onboarding", {
        payload: expect.objectContaining({
          setupMode: "team_admin",
          initialTier2Password: "test-tier2-passphrase",
          initialAdminPassword: "test-admin-passphrase",
          allowInsecureCerts: false,
        }),
      });
    });
    expect(onComplete).toHaveBeenCalledWith(MOCK_BOOTSTRAP);
  });

  it("bounds onboarding shell to viewport height with a scrollable body and pinned footer", () => {
    render(
      <OnboardingWizard authStatus={makeAuthStatus()} onComplete={vi.fn()} />,
    );

    const viewport = screen.getByTestId("onboarding-viewport");
    const shell = screen.getByTestId("onboarding-shell");
    const scrollBody = screen.getByTestId("onboarding-scroll-body");
    const footer = screen.getByTestId("onboarding-footer");

    expect(viewport.className).toContain("h-full");
    expect(viewport.className).toContain("overflow-hidden");
    expect(viewport.className).not.toContain("min-h-screen");

    expect(shell.className).toContain("max-h-full");
    expect(shell.className).toContain("overflow-hidden");

    expect(scrollBody.className).toContain("min-h-0");
    expect(scrollBody.className).toContain("flex-1");
    expect(scrollBody.className).toContain("overflow-y-auto");

    expect(footer.className).toContain("shrink-0");
    expect(scrollBody.contains(footer)).toBe(false);
  });

  it("supports global allowInsecureCerts toggle in local SQLite mode and shows warning badge in Review", async () => {
    const user = userEvent.setup();
    const onComplete = vi.fn();
    mockInvoke.mockImplementation(async (cmd: string) => {
      if (cmd === "complete_onboarding") {
        return MOCK_BOOTSTRAP;
      }
      return null;
    });

    render(
      <OnboardingWizard authStatus={makeAuthStatus()} onComplete={onComplete} />,
    );

    // Step 1 (mode) -> 2 (vault) -> 3 (database)
    await user.click(screen.getByRole("button", { name: /Continue/i }));
    await user.click(screen.getByRole("button", { name: /Continue/i }));

    const tlsCheckbox = screen.getByLabelText(/Allow insecure TLS certificates \(global\)/i);
    expect(tlsCheckbox).not.toBeChecked();
    expect(screen.getByText("Strict TLS 1.2+ Verified")).toBeInTheDocument();

    await user.click(tlsCheckbox);
    expect(tlsCheckbox).toBeChecked();
    expect(screen.getByText("Insecure Certs Allowed")).toBeInTheDocument();

    // Advance through Security/PAM/Network -> Integrations -> AI -> Profile -> Review
    while (screen.queryByRole("button", { name: /Continue/i })) {
      await user.click(screen.getByRole("button", { name: /Continue/i }));
    }

    expect(screen.getByText("Global TLS Verification")).toBeInTheDocument();
    expect(screen.getByText("Insecure Certs Allowed (Global)")).toBeInTheDocument();

    await user.click(
      screen.getByRole("button", { name: /Complete Setup & Unlock/i }),
    );

    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("complete_onboarding", {
        payload: expect.objectContaining({
          setupMode: "local_sqlite",
          allowInsecureCerts: true,
        }),
      });
    });
    expect(onComplete).toHaveBeenCalledWith(MOCK_BOOTSTRAP);
  });

  it("passes allowInsecureCerts to probe_onboarding_database and complete_onboarding in Team Postgres mode", async () => {
    const user = userEvent.setup();
    const onComplete = vi.fn();
    mockInvoke.mockImplementation(async (cmd: string) => {
      if (cmd === "probe_onboarding_database") {
        return makeProbeResult({ tls_verified: false });
      }
      if (cmd === "complete_onboarding") {
        return MOCK_BOOTSTRAP;
      }
      return null;
    });

    render(
      <OnboardingWizard authStatus={makeAuthStatus()} onComplete={onComplete} />,
    );

    await user.click(
      screen.getByRole("radio", { name: /Join Existing Team PostgreSQL/i }),
    );
    await user.click(screen.getByRole("button", { name: /Continue/i }));
    await user.click(screen.getByRole("button", { name: /Continue/i }));

    const tlsCheckbox = screen.getByLabelText(/Allow insecure TLS certificates \(global\)/i);
    await user.click(tlsCheckbox);
    expect(
      screen.getByText(/PostgreSQL connections will skip certificate verification while keeping TLS encryption active/i),
    ).toBeInTheDocument();

    await user.click(
      screen.getByRole("button", { name: /Test & Inspect Workspace/i }),
    );

    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("probe_onboarding_database", {
        postgresUrl: "postgresql://soclens@localhost:5432/soclens?sslmode=verify-full",
        allowInsecureCerts: true,
      });
      expect(screen.getByText("TLS Unverified")).toBeInTheDocument();
    });

    while (screen.queryByRole("button", { name: /Continue/i })) {
      await user.click(screen.getByRole("button", { name: /Continue/i }));
    }

    await user.click(
      screen.getByRole("button", { name: /Complete Setup & Unlock/i }),
    );

    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("complete_onboarding", {
        payload: expect.objectContaining({
          setupMode: "team_join",
          allowInsecureCerts: true,
        }),
      });
    });
  });

  it("supports configuring Copilot Studio (Direct Line v3) with a Direct Line secret", async () => {
    const user = userEvent.setup();
    const onComplete = vi.fn();
    mockInvoke.mockImplementation(async (cmd: string) => {
      if (cmd === "test_onboarding_ai_connection") {
        return {
          ok: true,
          latency_ms: 42,
          models: ["copilot-directline-agent"],
          detail: "Direct Line verified",
          error: null,
        };
      }
      if (cmd === "complete_onboarding") {
        return MOCK_BOOTSTRAP;
      }
      return null;
    });

    render(
      <OnboardingWizard authStatus={makeAuthStatus()} onComplete={onComplete} />,
    );

    // Navigate to AI Provider step
    while (
      !screen.queryByLabelText(/AI Provider/i) &&
      screen.queryByRole("button", { name: /Continue/i })
    ) {
      await user.click(screen.getByRole("button", { name: /Continue/i }));
    }

    await user.selectOptions(screen.getByLabelText(/AI Provider/i), "copilot_directline");
    expect(screen.getByLabelText(/Direct Line Secret/i)).toBeInTheDocument();
    expect(screen.getByLabelText(/Direct Line Base URL/i)).toBeInTheDocument();
    expect(screen.queryByLabelText(/Entra Tenant ID/i)).not.toBeInTheDocument();

    await user.type(screen.getByLabelText(/Direct Line Secret/i), "dl-test-secret-01");
    await user.click(screen.getByTestId("test-onboarding-ai-btn"));

    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith(
        "test_onboarding_ai_connection",
        expect.objectContaining({
          payload: expect.objectContaining({
            provider: "copilot_directline",
            apiKey: "dl-test-secret-01",
          }),
        }),
      );
    });
  });

  it("supports unified Local / Self-Hosted LLM (ollama) with optional bearer key and dialect discovery", async () => {
    const user = userEvent.setup();
    const onComplete = vi.fn();
    mockInvoke.mockImplementation(async (cmd: string) => {
      if (cmd === "test_onboarding_ai_connection") {
        return {
          ok: true,
          latency_ms: 19,
          detail: "Connected via openai_compat (2 model(s) discovered)",
          error: null,
          models: ["qwen2.5-coder-32b", "llama3.1:8b"],
        };
      }
      if (cmd === "complete_onboarding") {
        return MOCK_BOOTSTRAP;
      }
      return null;
    });

    render(
      <OnboardingWizard authStatus={makeAuthStatus()} onComplete={onComplete} />,
    );

    while (
      !screen.queryByLabelText(/AI Provider/i) &&
      screen.queryByRole("button", { name: /Continue/i })
    ) {
      await user.click(screen.getByRole("button", { name: /Continue/i }));
    }

    await user.selectOptions(screen.getByLabelText(/AI Provider/i), "ollama");
    const baseUrlInput = screen.getByLabelText(/Local LLM Base URL/i);
    expect(baseUrlInput).toHaveAttribute(
      "placeholder",
      "127.0.0.1:11434 or 127.0.0.1:1234/v1",
    );
    const apiKeyInput = screen.getByLabelText(/Local LLM API Key \(Optional\)/i);
    expect(apiKeyInput).toBeInTheDocument();

    await user.type(baseUrlInput, "http://127.0.0.1:1234/v1");
    await user.type(apiKeyInput, "local-gateway-token");
    await user.click(screen.getByTestId("test-onboarding-ai-btn"));

    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith(
        "test_onboarding_ai_connection",
        expect.objectContaining({
          payload: expect.objectContaining({
            provider: "ollama",
            baseUrl: "http://127.0.0.1:1234/v1",
            apiKey: "local-gateway-token",
          }),
        }),
      );
      expect(screen.getByRole("button", { name: "qwen2.5-coder-32b" })).toBeInTheDocument();
    });
  });
});
