import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, it, expect, vi, beforeEach } from "vitest";
import App from "../App";
import { setupAppMock } from "./helpers/appFixture";

const mockInvoke = vi.fn();

vi.mock("@tauri-apps/api/core", () => ({
  invoke: (cmd: string, args?: unknown) => mockInvoke(cmd, args),
}));

vi.mock("@tauri-apps/api/event", () => ({
  listen: vi.fn(async () => () => {}),
}));

describe("SOCLens App — Profile & Database Regressions", () => {
  let fx: ReturnType<typeof setupAppMock>;
  beforeEach(() => {
    fx = setupAppMock(mockInvoke);
  });

  it("regression: Admin Settings + Profile loads the newly created profile (not workspace slug 'default')", async () => {
    const user = userEvent.setup();
    const baseImpl = mockInvoke.getMockImplementation()!;
    mockInvoke.mockImplementation(async (cmd: string, args?: Record<string, unknown>) => {
      if (cmd === "switch_or_create_profile") {
        return fx.buildBootstrapState();
      }
      return baseImpl(cmd, args);
    });
    render(<App />);
    await waitFor(() => expect(screen.getByTestId("statusbar-settings-btn")).toBeTruthy());
    await user.click(screen.getByTestId("statusbar-settings-btn"));

    await user.click(await screen.findByTestId("settings-nav-profiles"));
    await waitFor(() => {
      expect(screen.getByPlaceholderText("New profile name...")).toBeTruthy();
    });

    mockInvoke.mockClear();
    await user.type(screen.getByPlaceholderText("New profile name..."), "incident-ops");
    await user.click(screen.getByRole("button", { name: /^Create$/i }));

    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("switch_or_create_profile", {
        profile: "incident-ops",
      });
    });
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("get_structured_settings", {
        profile: "incident-ops",
      });
    });
  });

  it("regression: AiSettingsSection keeps custom model input mounted when clearing an existing custom model", async () => {
    const user = userEvent.setup();
    const baseImpl = mockInvoke.getMockImplementation()!;
    mockInvoke.mockImplementation(async (cmd: string, args?: Record<string, unknown>) => {
      const res = await baseImpl(cmd, args);
      if (cmd === "get_structured_settings" && res && typeof res === "object") {
        const typed = res as { settings: Array<Record<string, unknown>> };
        typed.settings = typed.settings.map((s) =>
          s.key === "rf_llm_model" ? { ...s, value: "custom-prior-model" } : s,
        );
      }
      return res;
    });

    render(<App />);
    await waitFor(() => expect(screen.getByTestId("statusbar-settings-btn")).toBeTruthy());
    await user.click(screen.getByTestId("statusbar-settings-btn"));
    await user.click(await screen.findByTestId("settings-nav-ai_policy"));

    const customInput = await screen.findByPlaceholderText(/Enter custom model identifier/i);
    await user.clear(customInput);
    expect(screen.getByPlaceholderText(/Enter custom model identifier/i)).toBeTruthy();
    await user.type(screen.getByPlaceholderText(/Enter custom model identifier/i), "gpt-4.1-custom");

    await user.click(screen.getByRole("button", { name: /Save Changes/i }));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith(
        "save_structured_settings",
        expect.objectContaining({
          updates: expect.objectContaining({ rf_llm_model: "gpt-4.1-custom" }),
        }),
      );
    });
  });

  it("regression: DatabaseSettingsSection preserves masked db_dsn ('********') on Save & Apply", async () => {
    const user = userEvent.setup();
    const baseImpl = mockInvoke.getMockImplementation()!;
    mockInvoke.mockImplementation(async (cmd: string, args?: Record<string, unknown>) => {
      const res = await baseImpl(cmd, args);
      if (cmd === "get_structured_settings" && res && typeof res === "object") {
        const typed = res as { settings: Array<Record<string, unknown>> };
        typed.settings = typed.settings.map((s) => {
          if (s.key === "db_backend") return { ...s, value: "postgres" };
          if (s.key === "db_dsn") return { ...s, value: "********", configured: true };
          return s;
        });
      }
      return res;
    });

    render(<App />);
    await waitFor(() => expect(screen.getByTestId("statusbar-settings-btn")).toBeTruthy());
    await user.click(screen.getByTestId("statusbar-settings-btn"));
    await user.click(await screen.findByTestId("settings-nav-database"));

    await waitFor(() => {
      expect(screen.getByText(/Database Connection & Backend/i)).toBeTruthy();
    });

    mockInvoke.mockClear();
    await user.click(screen.getByRole("button", { name: /Save & Apply/i }));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith(
        "save_structured_settings",
        expect.objectContaining({
          updates: expect.objectContaining({ db_backend: "postgres", db_dsn: "********" }),
        }),
      );
    });
    expect(mockInvoke).not.toHaveBeenCalledWith(
      "configure_database_backend",
      expect.objectContaining({ postgresUrl: "********" }),
    );
  });

  it("DatabaseSettingsSection sends postgresUrl: undefined on Test DB Connection when db_dsn is masked '********'", async () => {
    const user = userEvent.setup();
    const baseImpl = mockInvoke.getMockImplementation()!;
    mockInvoke.mockImplementation(async (cmd: string, args?: Record<string, unknown>) => {
      const res = await baseImpl(cmd, args);
      if (cmd === "get_structured_settings" && res && typeof res === "object") {
        const typed = res as { settings: Array<Record<string, unknown>> };
        typed.settings = typed.settings.map((s) => {
          if (s.key === "db_backend") return { ...s, value: "postgres" };
          if (s.key === "db_dsn") return { ...s, value: "********", configured: true };
          return s;
        });
      }
      return res;
    });

    render(<App />);
    await waitFor(() => expect(screen.getByTestId("statusbar-settings-btn")).toBeTruthy());
    await user.click(screen.getByTestId("statusbar-settings-btn"));
    await user.click(await screen.findByTestId("settings-nav-database"));

    await waitFor(() => {
      expect(screen.getByText("Active: Team PostgreSQL")).toBeTruthy();
    });

    mockInvoke.mockClear();
    await user.click(screen.getByRole("button", { name: /Test DB Connection/i }));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("test_database_connection", {
        dbBackend: "postgres",
        postgresUrl: undefined,
      });
    });
  });
});
