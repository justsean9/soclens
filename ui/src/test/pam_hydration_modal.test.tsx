import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import {
  PamHydrationModal,
  resolvePamProviderBaseUrl,
} from "../views/settings/PamHydrationModal";

const mockInvoke = vi.fn();

vi.mock("@tauri-apps/api/core", () => ({
  invoke: (cmd: string, args?: unknown) => mockInvoke(cmd, args),
}));

describe("PamHydrationModal Akeyless ergonomics, isolation, and blank-token submission", () => {
  beforeEach(() => {
    mockInvoke.mockReset();
    mockInvoke.mockResolvedValue(3);
  });

  it("defaults secret path to /soclens/secrets, shows Akeyless placeholders, and submits blank authToken", async () => {
    const user = userEvent.setup();
    const onHydrated = vi.fn();
    const onClose = vi.fn();
    const onError = vi.fn();

    render(
      <PamHydrationModal
        open={true}
        onClose={onClose}
        defaultProvider="akeyless"
        defaultBaseUrl="https://api.akeyless.io"
        onHydrated={onHydrated}
        onError={onError}
      />,
    );

    const urlInput = screen.getByPlaceholderText("api.akeyless.io") as HTMLInputElement;
    expect(urlInput.value).toBe("https://api.akeyless.io");

    const tokenInput = screen.getByPlaceholderText(
      "p-<access-id>:<access-key> or t-... (blank = use saved token)",
    ) as HTMLInputElement;
    expect(tokenInput.value).toBe("");

    const pathInput = screen.getByPlaceholderText("/soclens/secrets") as HTMLInputElement;
    expect(pathInput.value).toBe("/soclens/secrets");
    expect(screen.queryByRole("switch")).toBeNull();
    expect(
      screen.getByText(/TLS certificate verification follows your global Network settings/i),
    ).toBeTruthy();
    expect(screen.getByText("ca_bundle")).toBeTruthy();
    expect(screen.getByText("allow_insecure_certs")).toBeTruthy();

    await user.click(screen.getByRole("button", { name: /Hydrate into Memory/i }));

    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("hydrate_pam_secrets", {
        provider: "akeyless",
        baseUrl: "https://api.akeyless.io",
        authToken: "",
        secretPath: "/soclens/secrets",
        verifySsl: true,
      });
      expect(onHydrated).toHaveBeenCalledWith(3);
      expect(onClose).toHaveBeenCalled();
    });
    expect(onError).not.toHaveBeenCalled();
  });

  it("resets stale Akeyless baseUrl, secretPath, and authToken on close and reopen for another provider", async () => {
    const user = userEvent.setup();
    const onHydrated = vi.fn();
    const onClose = vi.fn();
    const onError = vi.fn();
    const providerUrls = {
      hashicorp_vault: "",
      akeyless: "https://api.akeyless.io",
    };

    const { rerender } = render(
      <PamHydrationModal
        open={true}
        onClose={onClose}
        defaultProvider="akeyless"
        defaultBaseUrl="https://api.akeyless.io"
        providerUrls={providerUrls}
        onHydrated={onHydrated}
        onError={onError}
      />,
    );

    const tokenInput = screen.getByPlaceholderText(
      "p-<access-id>:<access-key> or t-... (blank = use saved token)",
    ) as HTMLInputElement;
    await user.type(tokenInput, "p-temp:secret-val");
    expect(tokenInput.value).toBe("p-temp:secret-val");

    // Close modal
    rerender(
      <PamHydrationModal
        open={false}
        onClose={onClose}
        defaultProvider="akeyless"
        defaultBaseUrl="https://api.akeyless.io"
        providerUrls={providerUrls}
        onHydrated={onHydrated}
        onError={onError}
      />,
    );

    // Reopen as hashicorp_vault with empty vault URL -> must NOT retain api.akeyless.io, /soclens/secrets, or prior token
    rerender(
      <PamHydrationModal
        open={true}
        onClose={onClose}
        defaultProvider="hashicorp_vault"
        defaultBaseUrl=""
        providerUrls={providerUrls}
        onHydrated={onHydrated}
        onError={onError}
      />,
    );

    const vaultUrlInput = screen.getByPlaceholderText("vault.example.com:8200") as HTMLInputElement;
    expect(vaultUrlInput.value).toBe("");
    const vaultPathInput = screen.getByPlaceholderText("secret/data/soclens") as HTMLInputElement;
    expect(vaultPathInput.value).toBe("secret/data/soclens");
    const vaultTokenInput = screen.getByPlaceholderText(
      "Enter PAM token (blank = use saved token)",
    ) as HTMLInputElement;
    expect(vaultTokenInput.value).toBe("");
  });

  it("resolvePamProviderBaseUrl never bleeds another provider URL across providers or when none", () => {
    const urls = {
      hashicorp_vault: "https://vault.example.com:8200",
      akeyless: "https://api.akeyless.io",
    };
    expect(resolvePamProviderBaseUrl("akeyless", urls, "https://vault.example.com:8200", "hashicorp_vault")).toBe(
      "https://api.akeyless.io",
    );
    expect(resolvePamProviderBaseUrl("bitwarden", urls, "https://vault.example.com:8200", "hashicorp_vault")).toBe("");
    expect(resolvePamProviderBaseUrl("none", urls, "https://api.akeyless.io", "akeyless")).toBe("");
    expect(resolvePamProviderBaseUrl("hashicorp_vault", {}, "https://vault.example.com:8200", "hashicorp_vault")).toBe(
      "https://vault.example.com:8200",
    );
  });
});
