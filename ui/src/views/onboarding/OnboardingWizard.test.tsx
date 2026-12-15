import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { render, screen, cleanup, waitFor } from "@testing-library/react";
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
    source: "os_identity",
    is_admin: false,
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

  it("completes Solo SQLite onboarding, skips Role Passwords step, manages focus on transition, and passes axe", async () => {
    const user = userEvent.setup();
    const onComplete = vi.fn();
    mockInvoke.mockImplementation(async (cmd: string) => {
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

    // Stepper uses <nav aria-label="Onboarding progress"> + <ol> + aria-current="step"
    const nav = screen.getByRole("navigation", { name: "Onboarding progress" });
    expect(nav.querySelector("ol")).not.toBeNull();
    expect(screen.getByText(/alex\.mercer/)).toBeInTheDocument();

    // Solo mode skips Role & Org Secrets step
    expect(screen.queryByText("Role & Org Secrets")).not.toBeInTheDocument();

    await expectNoSevereA11yViolations(container);

    // Step 1 -> Step 2 (Vault)
    await user.click(screen.getByRole("button", { name: /Next/i }));
    const step2Heading = screen.getByRole("heading", {
      level: 1,
      name: /System Auth & Local Vault/i,
    });
    expect(document.activeElement).toBe(step2Heading);
    expect(screen.getByText("macOS Touch ID / Password")).toBeInTheDocument();

    // Step 2 -> Step 3 (Database)
    await user.click(screen.getByRole("button", { name: /Next/i }));
    expect(
      screen.getByRole("heading", { level: 1, name: /Database Connection/i }),
    ).toBeInTheDocument();
    const seedCheckbox = screen.getByLabelText(/Seed sample demo alerts/i);
    expect(seedCheckbox).not.toBeChecked();
    await user.click(seedCheckbox);
    expect(seedCheckbox).toBeChecked();

    // Step 3 -> Step 5 (Profile — Step 4 skipped!)
    await user.click(screen.getByRole("button", { name: /Next/i }));
    expect(
      screen.getByRole("heading", {
        level: 1,
        name: /Analyst Profile & Preferences/i,
      }),
    ).toBeInTheDocument();

    // Step 5 -> Step 6 (Review)
    await user.click(screen.getByRole("button", { name: /Next/i }));
    expect(
      screen.getByRole("heading", {
        level: 1,
        name: /Review & Launch SOCLens/i,
      }),
    ).toBeInTheDocument();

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

    await user.click(screen.getByRole("button", { name: /Next/i }));

    expect(
      screen.getByText(/Install policykit-1-gnome and start polkitd\./i),
    ).toBeInTheDocument();

    const passphraseInput = screen.getByLabelText(/^Master Passphrase$/i);
    expect(passphraseInput).toHaveAttribute("autocomplete", "new-password");

    // Toggle show/hide password
    const toggleBtn = screen.getByRole("button", {
      name: /Show master passphrase/i,
    });
    expect(toggleBtn).toHaveAttribute("aria-pressed", "false");
    await user.click(toggleBtn);
    expect(passphraseInput).toHaveAttribute("type", "text");
    expect(
      screen.getByRole("button", { name: /Hide master passphrase/i }),
    ).toHaveAttribute("aria-pressed", "true");

    // Negative validation: < 12 chars blocks advancing
    await user.type(passphraseInput, "short");
    await user.click(screen.getByRole("button", { name: /Next/i }));
    expect(passphraseInput).toHaveAttribute("aria-invalid", "true");
    expect(document.getElementById("master-passphrase-err")).toHaveTextContent(
      /Passphrase must be at least 12 characters\./i,
    );

    // Re-check OS auth updates status
    await user.click(screen.getByRole("button", { name: /Re-check/i }));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("get_auth_status", undefined);
      expect(screen.getByText("Linux Polkit")).toBeInTheDocument();
    });
  });

  it("supports Team Join PostgreSQL probe, Org Encryption Key & PAM token, and completes onboarding", async () => {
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

    // Select Team Join
    await user.click(
      screen.getByRole("radio", { name: /Join Existing Team PostgreSQL/i }),
    );
    expect(screen.getByText("Role & Org Secrets")).toBeInTheDocument();

    // Step 1 -> 2 -> 3
    await user.click(screen.getByRole("button", { name: /Next/i }));
    await user.click(screen.getByRole("button", { name: /Next/i }));

    // Toggle Raw URI and back
    const rawToggle = screen.getByRole("button", { name: /Use Raw URI/i });
    await user.click(rawToggle);
    expect(rawToggle).toHaveAttribute("aria-pressed", "true");
    const uriInput = screen.getByLabelText(/PostgreSQL Connection URI/i);
    await user.type(
      uriInput,
      "postgresql://analyst@db.example.test:5432/soclens?sslmode=verify-full",
    );

    await user.click(
      screen.getByRole("button", { name: /Test & Inspect Workspace/i }),
    );

    await waitFor(() => {
      expect(screen.getByText("SOCLens Team Alpha")).toBeInTheDocument();
      expect(screen.getByText("TLS Verified")).toBeInTheDocument();
      expect(screen.getByText("Schema v14")).toBeInTheDocument();
    });

    // Step 3 -> 4 (Org Secrets)
    await user.click(screen.getByRole("button", { name: /Next/i }));
    const orgKeyInput = screen.getByLabelText(
      /Org Encryption Key \(AdminSettingsKey\)/i,
    );
    await user.type(orgKeyInput, "test-org-key-fixture");
    expect(
      screen.getByText(/https:\/\/vault\.example\.test:8200/i),
    ).toBeInTheDocument();

    // Step 4 -> 5 -> 6
    await user.click(screen.getByRole("button", { name: /Next/i }));
    await user.click(screen.getByRole("button", { name: /Next/i }));

    await user.click(
      screen.getByRole("button", { name: /Complete Setup & Unlock/i }),
    );

    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("complete_onboarding", {
        payload: expect.objectContaining({
          setupMode: "team_join",
          postgresUrl:
            "postgresql://analyst@db.example.test:5432/soclens?sslmode=verify-full",
          adminSettingsKeyB64: "test-org-key-fixture",
        }),
      });
    });
    expect(onComplete).toHaveBeenCalledWith(MOCK_BOOTSTRAP);
  });

  it("validates Tier 2 & Admin passphrases in Team Admin mode", async () => {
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

    await user.click(
      screen.getByRole("radio", {
        name: /Initialize New Team PostgreSQL \(Admin\)/i,
      }),
    );

    // Step 1 -> 2 -> 3 -> 4
    await user.click(screen.getByRole("button", { name: /Next/i }));
    await user.click(screen.getByRole("button", { name: /Next/i }));
    await user.click(screen.getByRole("button", { name: /Next/i }));

    const tier2Input = screen.getByLabelText(
      /Initial Tier 2 Analyst Elevation Passphrase/i,
    );
    const adminInput = screen.getByLabelText(
      /Initial Admin Elevation Passphrase/i,
    );

    // Negative check: < 12 chars
    await user.type(tier2Input, "tooshort");
    await user.click(screen.getByRole("button", { name: /Next/i }));
    expect(tier2Input).toHaveAttribute("aria-invalid", "true");

    await user.clear(tier2Input);
    await user.type(tier2Input, "test-tier2-passphrase");
    await user.type(adminInput, "test-admin-passphrase");

    // Step 4 -> 5 -> 6
    await user.click(screen.getByRole("button", { name: /Next/i }));
    await user.click(screen.getByRole("button", { name: /Next/i }));
    await user.click(
      screen.getByRole("button", { name: /Complete Setup & Unlock/i }),
    );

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

    // Step 1 -> 2 -> 3 (Database)
    await user.click(screen.getByRole("button", { name: /Next/i }));
    await user.click(screen.getByRole("button", { name: /Next/i }));

    const tlsCheckbox = screen.getByLabelText(/Allow insecure TLS certificates \(global\)/i);
    expect(tlsCheckbox).not.toBeChecked();
    expect(screen.getByText("Strict TLS 1.2+ Verified")).toBeInTheDocument();

    await user.click(tlsCheckbox);
    expect(tlsCheckbox).toBeChecked();
    expect(screen.getByText("Insecure Certs Allowed")).toBeInTheDocument();

    // Step 3 -> 4 (Profile) -> 5 (Review)
    await user.click(screen.getByRole("button", { name: /Next/i }));
    await user.click(screen.getByRole("button", { name: /Next/i }));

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
    await user.click(screen.getByRole("button", { name: /Next/i }));
    await user.click(screen.getByRole("button", { name: /Next/i }));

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

    // Step 3 -> 4 (Org Secrets) -> 5 (Profile) -> 6 (Review)
    await user.click(screen.getByRole("button", { name: /Next/i }));
    await user.click(screen.getByRole("button", { name: /Next/i }));
    await user.click(screen.getByRole("button", { name: /Next/i }));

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
});
