import { useState } from "react";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { CommandPaletteModal } from "../components/shell/CommandPaletteModal";
import { buildCommandPaletteGroups } from "../components/shell/commandPaletteItems";
import { AiPolicyPanel } from "../views/admin/AiPolicyPanel";
import { PamSecretManagerSection } from "../views/settings/PamSecretManagerSection";
import { SettingsCategoryPanel } from "../views/settings/SettingsCategoryPanel";
import { parseVaultSecretMap, serializeVaultSecretMap } from "../views/settings/VaultSecretMapTable";
import { SettingsView } from "../views/SettingsView";
import { makeBootstrap, makeStructuredSettings, setupSettingsRbacMock } from "./helpers/settingsRbacFixture";

const mockInvoke = vi.fn();
vi.mock("@tauri-apps/api/core", () => ({ invoke: (cmd: string, args?: unknown) => mockInvoke(cmd, args) }));
vi.mock("@tauri-apps/api/event", () => ({ listen: vi.fn(async () => () => {}) }));

function setupMockInvoke(isAdmin?: boolean) {
  setupSettingsRbacMock(mockInvoke, isAdmin);
}

describe("Settings, RBAC & Analyst Tools — Admin & Palette", () => {
  beforeEach(() => setupMockInvoke(true));

  describe("2. Admin Mode", () => {
    it("renders Personal + Administration sidebar, Integrations Hub tabs/pills without QA label, and drills into detail view", async () => {
      const user = userEvent.setup();
      const boot = makeBootstrap(true);
      render(
        <SettingsView
          bootstrap={boot}
          activeThemeId="default"
          preferences={boot.preferences}
          policy={boot.policy}
          branding={boot.branding}
          settings={boot.settings}
          isAdmin={true}
          uiZoom={1}
          textScale={1}
          initialSection="integrations"
          onSelectTheme={vi.fn()}
          onChangeUiZoom={vi.fn()}
          onChangeTextScale={vi.fn()}
          onResetDisplayScale={vi.fn()}
          onSaveDesktopPrefs={vi.fn()}
          onSettingsUpdated={vi.fn()}
          onStatus={vi.fn()}
        />,
      );

      const hub = await screen.findByTestId("integrations-hub");
      const sidebarNav = screen.getByRole("navigation");
      expect(within(sidebarNav).getByText("Personal")).toBeInTheDocument();
      expect(within(sidebarNav).getByText("Administration")).toBeInTheDocument();
      expect(screen.queryByText(/Open & Free-Testable Integrations/i)).not.toBeInTheDocument();

      for (const tab of [/^All\b/i, /^Enabled\b/i, /^Needs Attention\b/i, /^Disabled\b/i]) {
        expect(within(hub).getByRole("tab", { name: tab })).toBeInTheDocument();
      }
      for (const pill of ["SIEM", "EDR & XDR", "Email Security", "ITSM & Response", "Threat Intel", "Cloud & Identity", "OSINT Feeds"]) {
        expect(within(hub).getByRole("button", { name: pill })).toBeInTheDocument();
      }

      const splunkCard = within(hub).getByTestId("integration-card-splunk");
      await user.click(within(splunkCard).getByRole("button", { name: /Configure|Open/i }));
      const detail = await screen.findByTestId("integration-detail-splunk");
      expect(within(detail).getByRole("button", { name: /Integrations/i })).toBeInTheDocument();
    });

    it("toggles PamSecretManagerSection provider fields and supports VaultSecretMapTable round-trip + row/raw editing", async () => {
      const user = userEvent.setup();
      const parsed = parseVaultSecretMap("splunk_token=pam://secret/soc/splunk\ns1_token=pam://secret/soc/s1");
      expect(parsed).toHaveLength(2);
      expect(serializeVaultSecretMap(parsed)).toBe("splunk_token=pam://secret/soc/splunk, s1_token=pam://secret/soc/s1");

      const allSettings = makeStructuredSettings(true).settings;
      function PamHarness() {
        const [draft, setDraft] = useState<Record<string, string>>({
          secret_provider: "none",
          vault_secret_map: "splunk_token=pam://secret/soc/splunk",
        });
        return (
          <PamSecretManagerSection
            allSettings={allSettings}
            draft={draft}
            clearKeys={[]}
            showSecrets={false}
            onChangeDraft={(k, v) => setDraft((p) => ({ ...p, [k]: v }))}
            onClearKey={vi.fn()}
            onOpenPamModal={vi.fn()}
          />
        );
      }

      render(<PamHarness />);
      expect(screen.queryByLabelText(/Vault URL/i)).not.toBeInTheDocument();
      expect(screen.queryByLabelText(/Akeyless Gateway URL/i)).not.toBeInTheDocument();

      await user.click(screen.getByRole("combobox", { name: /Active Secret Provider/i }));
      await user.click(await screen.findByRole("option", { name: "HashiCorp Vault" }));
      expect(screen.getByLabelText(/Vault URL/i)).toBeInTheDocument();
      expect(screen.queryByLabelText(/Akeyless Gateway URL/i)).not.toBeInTheDocument();

      await user.click(screen.getByRole("combobox", { name: /Active Secret Provider/i }));
      await user.click(await screen.findByRole("option", { name: "Akeyless Gateway" }));
      expect(screen.getByLabelText(/Akeyless Gateway URL/i)).toBeInTheDocument();
      expect(screen.queryByLabelText(/Vault URL/i)).not.toBeInTheDocument();

      await user.click(screen.getByRole("button", { name: /Add Mapping/i }));
      const keyInput2 = screen.getByLabelText("Mapping 2 setting key");
      const pathInput2 = screen.getByLabelText("Mapping 2 secret path");
      await user.type(keyInput2, "rf_token");
      await user.clear(pathInput2);
      await user.type(pathInput2, "pam://secret/soc/rf");
      expect(keyInput2).toHaveValue("rf_token");

      await user.click(screen.getByRole("button", { name: /Remove mapping rf_token/i }));
      expect(screen.queryByLabelText("Mapping 2 setting key")).not.toBeInTheDocument();

      await user.click(screen.getByRole("button", { name: /Raw Text/i }));
      expect(screen.getByLabelText("Vault secret mapping raw value")).toBeInTheDocument();
    });

    it("renders single-option verify_ssl as read-only Always Enforced with Custom CA Bundle link", async () => {
      const user = userEvent.setup();
      const onNavigateNetworkPki = vi.fn();
      const boot = makeBootstrap(true);
      render(
        <SettingsCategoryPanel
          data={makeStructuredSettings(true)}
          selectedCat="splunk"
          searchQuery=""
          draft={{ verify_ssl: "true" }}
          clearKeys={[]}
          showSecrets={false}
          showTechnicalKeys={false}
          saving={false}
          allowLocked={true}
          healthCards={[]}
          healthLoading={false}
          onTestHealth={vi.fn()}
          activeThemeId="default"
          preferences={boot.preferences}
          policy={boot.policy}
          branding={boot.branding}
          settings={boot.settings}
          onChangeDraft={vi.fn()}
          onClearKey={vi.fn()}
          onSaveStructured={vi.fn()}
          onResetCategory={vi.fn()}
          onAppliedBootstrap={vi.fn()}
          onSelectTheme={vi.fn()}
          onSaveDesktopPrefs={vi.fn()}
          onSettingsUpdated={vi.fn()}
          onNavigateNetworkPki={onNavigateNetworkPki}
          onStatus={vi.fn()}
        />,
      );

      const tlsRow = screen.getByTestId("tls-enforced-verify_ssl");
      expect(within(tlsRow).getByText(/TLS Verification: Always Enforced/i)).toBeInTheDocument();
      expect(within(tlsRow).queryByRole("combobox")).not.toBeInTheDocument();
      await user.click(within(tlsRow).getByRole("button", { name: /Custom CA Bundle/i }));
      expect(onNavigateNetworkPki).toHaveBeenCalledTimes(1);
    });

    it("shows StickySaveBar on edit, opens UnsavedChangesDialog on navigation, and gates DangerZoneCard Reset Local Overrides", async () => {
      const user = userEvent.setup();
      const boot = makeBootstrap(true);
      render(
        <SettingsView
          bootstrap={boot}
          activeThemeId="default"
          preferences={boot.preferences}
          policy={boot.policy}
          branding={boot.branding}
          settings={boot.settings}
          isAdmin={true}
          uiZoom={1}
          textScale={1}
          initialSection="integrations"
          initialIntegrationId="splunk"
          onSelectTheme={vi.fn()}
          onChangeUiZoom={vi.fn()}
          onChangeTextScale={vi.fn()}
          onResetDisplayScale={vi.fn()}
          onSaveDesktopPrefs={vi.fn()}
          onSettingsUpdated={vi.fn()}
          onStatus={vi.fn()}
        />,
      );

      const detail = await screen.findByTestId("integration-detail-splunk");
      const urlInput = within(detail).getByDisplayValue("https://splunk.example.com:8089");
      await user.clear(urlInput);
      await user.type(urlInput, "https://splunk-new.example.org:8089");

      const saveBar = screen.getByTestId("sticky-save-bar");
      expect(within(saveBar).getByRole("button", { name: /Discard/i })).toBeInTheDocument();
      expect(within(saveBar).getByRole("button", { name: /Save Changes/i })).toBeInTheDocument();

      await user.click(screen.getByTestId("settings-nav-appearance"));
      expect(await screen.findByText("Unsaved Settings Changes")).toBeInTheDocument();
      await user.click(screen.getByRole("button", { name: /Discard Changes/i }));
      await waitFor(() => expect(screen.getByTestId("settings-nav-appearance")).toHaveAttribute("aria-current", "page"));

      await user.click(screen.getByTestId("settings-nav-profiles"));
      await user.click(screen.getByRole("button", { name: /Reset Local Overrides/i }));
      expect(mockInvoke).not.toHaveBeenCalledWith("save_structured_settings", expect.anything());
      const dialog = await screen.findByRole("dialog");
      expect(within(dialog).getByText(/Reset unlocked local overrides\?/i)).toBeInTheDocument();
      await user.click(within(dialog).getByRole("button", { name: /Reset Local Overrides/i }));
      await waitFor(() => expect(mockInvoke).toHaveBeenCalledWith("save_structured_settings", expect.anything()));
    });

    it("keeps AiPolicyPanel tool groups collapsed by default, expands on Expand All / search, bounds numeric inputs, and confirms Kill Switch", async () => {
      const user = userEvent.setup();
      render(<AiPolicyPanel bootstrap={makeBootstrap(true)} onBootstrapUpdated={vi.fn()} onStatus={vi.fn()} />);

      const groupButtons = await screen.findAllByRole("button", { expanded: false });
      expect(groupButtons.length).toBeGreaterThan(5);
      for (const spin of screen.getAllByRole("spinbutton")) {
        expect(spin.className).toContain("max-w-[140px]");
      }

      await user.click(screen.getByRole("button", { name: "Expand All" }));
      expect(screen.getAllByRole("button", { expanded: true }).length).toBeGreaterThan(5);
      await user.click(screen.getByRole("button", { name: "Collapse All" }));
      expect(screen.queryAllByRole("button", { expanded: true })).toHaveLength(0);

      await user.type(screen.getByLabelText("Filter allowlisted tools"), "splunk");
      expect(screen.getAllByRole("button", { expanded: true }).length).toBeGreaterThan(0);

      await user.click(screen.getByRole("switch", { name: "AI Kill Switch Engaged" }));
      expect(await screen.findByText("Engage Global AI Kill Switch?")).toBeInTheDocument();
    });
  });

  describe("3. Command Palette Deep Links", () => {
    it("hides Admin commands and Integration deep links when isAdmin is false", () => {
      const nonAdminItems = buildCommandPaletteGroups({ isAdmin: false }).flatMap((g) => g.items);
      expect(nonAdminItems.some((i) => i.hint === "Admin" || i.id.startsWith("admin-") || i.id.startsWith("integration-"))).toBe(false);
      expect(nonAdminItems.some((i) => i.id === "tools-sigma")).toBe(true);
      expect(nonAdminItems.some((i) => i.id === "tools-osint")).toBe(true);
    });

    it.each([
      ["splunk", /Splunk & Splunk ES/i, { view: "settings", settingsSection: "integrations", integrationId: "splunk" }],
      ["sigma", /Sigma Studio/i, { view: "tools", toolsTab: "sigma" }],
      ["osint", /IOC & OSINT 16-Feed Lookup/i, { view: "tools", toolsTab: "osint" }],
      ["vault", /Secret Manager \(PAM \/ Vault\)/i, { view: "settings", settingsSection: "secret_manager" }],
      ["pam", /Secret Manager \(PAM \/ Vault\)/i, { view: "settings", settingsSection: "secret_manager" }],
    ] as const)("fuzzy searches %s and navigates to exact target", async (query, itemPattern, expectedTarget) => {
      const user = userEvent.setup();
      const onNavigate = vi.fn();
      render(
        <CommandPaletteModal
          open={true}
          isAdmin={true}
          onClose={vi.fn()}
          onSelectView={vi.fn()}
          onNavigate={onNavigate}
          onSelectTheme={vi.fn()}
          onToggleKillSwitch={vi.fn()}
          onSyncQueue={vi.fn()}
        />,
      );

      const input = screen.getByPlaceholderText(/Jump to views, Sigma Studio/i);
      await user.type(input, query);
      await user.click(await screen.findByText(itemPattern));
      expect(onNavigate).toHaveBeenCalledWith(expectedTarget);
    });

    it("fuzzy searches theme and triggers onSelectTheme", async () => {
      const user = userEvent.setup();
      const onSelectTheme = vi.fn();
      render(
        <CommandPaletteModal
          open={true}
          isAdmin={true}
          onClose={vi.fn()}
          onSelectView={vi.fn()}
          onNavigate={vi.fn()}
          onSelectTheme={onSelectTheme}
          onToggleKillSwitch={vi.fn()}
          onSyncQueue={vi.fn()}
        />,
      );

      await user.type(screen.getByPlaceholderText(/Jump to views, Sigma Studio/i), "theme");
      const themeItem = (await screen.findAllByText(/Theme:/i))[0];
      await user.click(themeItem);
      expect(onSelectTheme).toHaveBeenCalledTimes(1);
    });
  });
});
