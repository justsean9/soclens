import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { soclensApi } from "../../ipc/client";
import type { AuthStatusPayload, BootstrapState } from "../../types";
import { LockScreen } from "./LockScreen";

vi.mock("../../ipc/client", async () => {
  const actual = await vi.importActual<typeof import("../../ipc/client")>("../../ipc/client");
  return {
    ...actual,
    soclensApi: {
      ...actual.soclensApi,
      unlockWorkspace: vi.fn(),
      getAuthStatus: vi.fn(),
    },
  };
});

function makeAuthStatus(overrides: Partial<AuthStatusPayload> = {}): AuthStatusPayload {
  return {
    phase: "locked",
    os_auth: {
      available: true,
      method: "linux_polkit",
      detail: "Linux Polkit available",
      install_hint: null,
    },
    unlock_mode: "os_native",
    idle_auto_lock_minutes: 15,
    os_identity: "analyst.alice",
    backend_kind: "postgres",
    role_elevation: {
      base_role: "analyst",
      effective_role: "analyst",
      elevated_until_epoch_ms: null,
      can_write_admin_settings: false,
    },
    admin_settings_key_present: true,
    db_connection_error: null,
    ...overrides,
  };
}

describe("LockScreen", () => {
  afterEach(() => {
    vi.clearAllMocks();
  });

  it("renders OS identity, backend badge, OS auth method, and unlocks via System Auth", async () => {
    const user = userEvent.setup();
    const fakeBootstrap = { is_admin: false } as BootstrapState;
    vi.mocked(soclensApi.unlockWorkspace).mockResolvedValueOnce(fakeBootstrap);

    const onUnlocked = vi.fn();
    render(
      <LockScreen
        authStatus={makeAuthStatus()}
        onUnlocked={onUnlocked}
        onAuthStatusUpdated={vi.fn()}
      />,
    );

    expect(screen.getByTestId("lock-os-identity")).toHaveTextContent("analyst.alice");
    expect(screen.getByTestId("lock-backend-badge")).toHaveTextContent("Team PostgreSQL");
    expect(screen.getByTestId("lock-os-auth-method")).toHaveTextContent(
      "Linux System Password (Polkit)",
    );

    await user.click(screen.getByTestId("lock-os-unlock-btn"));

    await waitFor(() => {
      expect(soclensApi.unlockWorkspace).toHaveBeenCalledWith();
      expect(onUnlocked).toHaveBeenCalledWith(fakeBootstrap);
    });
  });

  it("shows install hint, Re-check button, and passphrase fallback when OS auth is unavailable", async () => {
    const user = userEvent.setup();
    const refreshedStatus = makeAuthStatus({
      os_auth: {
        available: true,
        method: "linux_polkit",
        detail: "Polkit ready",
        install_hint: null,
      },
    });
    vi.mocked(soclensApi.getAuthStatus).mockResolvedValueOnce(refreshedStatus);

    const onAuthStatusUpdated = vi.fn();
    render(
      <LockScreen
        authStatus={makeAuthStatus({
          backend_kind: "sqlite",
          os_auth: {
            available: false,
            method: "unavailable",
            detail: "pkexec not found",
            install_hint: "sudo apt install policykit-1",
          },
        })}
        onUnlocked={vi.fn()}
        onAuthStatusUpdated={onAuthStatusUpdated}
      />,
    );

    expect(screen.getByTestId("lock-backend-badge")).toHaveTextContent("Local SQLite");
    expect(screen.getByTestId("lock-install-hint")).toHaveTextContent(
      "sudo apt install policykit-1",
    );
    expect(screen.getByLabelText("Master Passphrase")).toBeInTheDocument();

    await user.click(screen.getByTestId("lock-recheck-os-auth-btn"));
    await waitFor(() => {
      expect(soclensApi.getAuthStatus).toHaveBeenCalledTimes(1);
      expect(onAuthStatusUpdated).toHaveBeenCalledWith(refreshedStatus);
    });
  });

  it("validates empty passphrase fail-closed, toggles visibility, and unlocks with passphrase", async () => {
    const user = userEvent.setup();
    const fakeBootstrap = { is_admin: true } as BootstrapState;
    vi.mocked(soclensApi.unlockWorkspace).mockResolvedValueOnce(fakeBootstrap);

    const onUnlocked = vi.fn();
    render(
      <LockScreen
        authStatus={makeAuthStatus({ unlock_mode: "master_passphrase" })}
        onUnlocked={onUnlocked}
        onAuthStatusUpdated={vi.fn()}
      />,
    );

    const input = screen.getByLabelText("Master Passphrase") as HTMLInputElement;
    expect(input.type).toBe("password");
    expect(input).toHaveAttribute("autocomplete", "current-password");

    // Empty submit fails closed
    await user.click(screen.getByTestId("lock-passphrase-unlock-btn"));
    expect(soclensApi.unlockWorkspace).not.toHaveBeenCalled();
    expect(input).toHaveAttribute("aria-invalid", "true");
    expect(screen.getByTestId("lock-error-banner")).toBeInTheDocument();

    // Toggle show/hide
    const toggleBtn = screen.getByRole("button", { name: "Show passphrase" });
    await user.click(toggleBtn);
    expect(input.type).toBe("text");
    expect(toggleBtn).toHaveAttribute("aria-pressed", "true");

    // Valid submit
    await user.type(input, "correct-horse-battery-staple");
    await user.click(screen.getByTestId("lock-passphrase-unlock-btn"));

    await waitFor(() => {
      expect(soclensApi.unlockWorkspace).toHaveBeenCalledWith("correct-horse-battery-staple");
      expect(onUnlocked).toHaveBeenCalledWith(fakeBootstrap);
    });
  });

  it("renders settings_load_error alert banner with guidance only when non-empty", () => {
    const { rerender } = render(
      <LockScreen
        authStatus={makeAuthStatus()}
        onUnlocked={vi.fn()}
        onAuthStatusUpdated={vi.fn()}
      />,
    );
    expect(screen.queryByTestId("lock-settings-load-error-banner")).not.toBeInTheDocument();
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();

    rerender(
      <LockScreen
        authStatus={makeAuthStatus({ settings_load_error: null })}
        onUnlocked={vi.fn()}
        onAuthStatusUpdated={vi.fn()}
      />,
    );
    expect(screen.queryByTestId("lock-settings-load-error-banner")).not.toBeInTheDocument();

    rerender(
      <LockScreen
        authStatus={makeAuthStatus({ settings_load_error: "   " })}
        onUnlocked={vi.fn()}
        onAuthStatusUpdated={vi.fn()}
      />,
    );
    expect(screen.queryByTestId("lock-settings-load-error-banner")).not.toBeInTheDocument();

    rerender(
      <LockScreen
        authStatus={makeAuthStatus({
          settings_load_error: "Failed to migrate settings: access denied",
        })}
        onUnlocked={vi.fn()}
        onAuthStatusUpdated={vi.fn()}
      />,
    );
    const banner = screen.getByTestId("lock-settings-load-error-banner");
    expect(banner).toHaveAttribute("role", "alert");
    expect(banner).toHaveTextContent("Failed to migrate settings: access denied");
    expect(banner).toHaveTextContent(/settings\.json/i);
    expect(banner).toHaveTextContent(/restart SOCLens/i);
  });
});
