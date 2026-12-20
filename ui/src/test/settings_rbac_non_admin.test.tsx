import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import App from "../App";
import { SettingsSectionRouter } from "../views/settings/SettingsSectionRouter";
import { SettingsView } from "../views/SettingsView";
import { ToolsView } from "../views/ToolsView";
import { makeBootstrap, makeStructuredSettings, setupSettingsRbacMock } from "./helpers/settingsRbacFixture";

const mockInvoke = vi.fn();
vi.mock("@tauri-apps/api/core", () => ({ invoke: (cmd: string, args?: unknown) => mockInvoke(cmd, args) }));
vi.mock("@tauri-apps/api/event", () => ({ listen: vi.fn(async () => () => {}) }));

function setupMockInvoke(isAdmin?: boolean) {
  setupSettingsRbacMock(mockInvoke, isAdmin);
}

describe("Settings, RBAC & Analyst Tools — Non-Admin", () => {
  beforeEach(() => setupMockInvoke(true));

  describe("1. Non-Admin Analyst Mode", () => {
    it.each([false, undefined])("hides Admin tab, shows Threat (Alt+3) and Knowledge (Alt+4), opens Settings via Mod+,, and fails closed on admin sections (is_admin=%s)", async (roleFlag) => {
      setupMockInvoke(roleFlag);
      render(<App />);
      const sidebar = await screen.findByTestId("app-sidebar");
      expect(within(sidebar).queryByTitle(/Admin/i)).not.toBeInTheDocument();
      expect(within(sidebar).getByTitle("Threat (Alt+3)")).toBeInTheDocument();
      expect(within(sidebar).getByTitle("Knowledge (Alt+4)")).toBeInTheDocument();
      expect(within(sidebar).queryByTitle("Tools (Alt+4)")).not.toBeInTheDocument();
      expect(within(sidebar).queryByTestId("nav-tab-settings")).not.toBeInTheDocument();

      fireEvent.keyDown(window, { key: ",", ctrlKey: true });
      await waitFor(() => expect(screen.getByTestId("settings-nav-profile")).toBeInTheDocument());
      expect(screen.queryByTestId("settings-nav-integrations")).not.toBeInTheDocument();

      const boot = makeBootstrap(roleFlag);
      const structured = makeStructuredSettings(false);
      render(
        <SettingsSectionRouter
          data={structured}
          bootstrap={boot}
          isAdmin={false}
          selectedSection="ai_policy"
          selectedIntegrationId={null}
          searchQuery=""
          draft={{}}
          clearKeys={[]}
          showSecrets={false}
          showTechnicalKeys={false}
          saving={false}
          rehydrating={false}
          healthCards={[]}
          healthLoading={false}
          activeThemeId="default"
          preferences={boot.preferences}
          policy={boot.policy}
          branding={boot.branding}
          settings={boot.settings}
          personas={[]}
          providers={[]}
          onRequestNavigate={vi.fn()}
          onClearSearch={vi.fn()}
          onChangeDraft={vi.fn()}
          onClearKey={vi.fn()}
          onSaveStructured={vi.fn(async () => true)}
          onResetCategory={vi.fn()}
          onResetPersonalOverrides={vi.fn()}
          onAppliedBootstrap={vi.fn()}
          onSelectTheme={vi.fn()}
          onSaveDesktopPrefs={vi.fn()}
          onSettingsUpdated={vi.fn()}
          onSwitchOrCreateProfile={vi.fn()}
          onRehydrate={vi.fn()}
          onImportPath={vi.fn()}
          onOpenPamModal={vi.fn()}
          onTestHealth={vi.fn()}
          onStatus={vi.fn()}
        />,
      );
      expect(screen.getByTestId("settings-admin-denied")).toBeInTheDocument();
    });

    it("lands Settings on Profile, hides Administration sidebar, shows Managed by Org Admin in Connected Services, autosaves Notifications, and opens ToolsView", async () => {
      const user = userEvent.setup();
      setupMockInvoke(false);
      const boot = makeBootstrap(false);
      const onSaveDesktopPrefs = vi.fn(async (prefs) => {
        await mockInvoke("save_settings", { preferences: prefs });
      });

      render(
        <SettingsView
          bootstrap={boot}
          activeThemeId="default"
          preferences={boot.preferences}
          policy={boot.policy}
          branding={boot.branding}
          settings={boot.settings}
          isAdmin={false}
          uiZoom={1}
          textScale={1}
          onSelectTheme={vi.fn()}
          onChangeUiZoom={vi.fn()}
          onChangeTextScale={vi.fn()}
          onResetDisplayScale={vi.fn()}
          onSaveDesktopPrefs={onSaveDesktopPrefs}
          onSettingsUpdated={vi.fn()}
          onStatus={vi.fn()}
        />,
      );

      await waitFor(() => expect(screen.getByTestId("settings-nav-profile")).toHaveAttribute("aria-current", "page"));
      expect(screen.getByText("Account")).toBeInTheDocument();
      expect(screen.queryByText("Access & Governance")).not.toBeInTheDocument();
      expect(screen.queryByTestId("settings-nav-integrations")).not.toBeInTheDocument();

      await user.click(screen.getByTestId("settings-nav-connected_services"));
      const connected = screen.getByTestId("settings-connected-services");
      expect(within(connected).getByText("Splunk & Splunk ES")).toBeInTheDocument();
      expect(within(connected).getByText("Managed by Org Admin")).toBeInTheDocument();
      expect(within(connected).queryByText("SentinelOne EDR")).not.toBeInTheDocument();

      await user.click(screen.getByTestId("settings-nav-notifications"));
      const notifCard = screen.getByTestId("settings-notifications");
      const switches = within(notifCard).getAllByRole("switch");
      await user.click(switches[2]);
      await waitFor(() => expect(onSaveDesktopPrefs).toHaveBeenCalledTimes(1));
      expect(mockInvoke).toHaveBeenCalledWith("save_settings", expect.objectContaining({ preferences: expect.objectContaining({ show_thinking: false }) }));

      render(<ToolsView onStatus={vi.fn()} />);
      expect(screen.getByTestId("tools-view")).toBeInTheDocument();
      expect(screen.getByTestId("tools-tab-sigma")).toBeInTheDocument();
      await user.click(screen.getByTestId("tools-tab-osint"));
      expect(screen.getByTestId("tools-tab-osint")).toHaveAttribute("data-state", "active");
    });
  });

});
