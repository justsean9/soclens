import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { soclensApi } from "../../ipc/client";
import type { BootstrapState, SanitizedSettingItem } from "../../types";
import { DatabaseSettingsSection } from "./DatabaseSettingsSection";

vi.mock("../../ipc/client", async () => {
  const actual = await vi.importActual<typeof import("../../ipc/client")>("../../ipc/client");
  return {
    ...actual,
    soclensApi: {
      ...actual.soclensApi,
      configureDatabaseBackend: vi.fn(),
      testDatabaseConnection: vi.fn(),
      saveStructuredSettings: vi.fn(),
    },
  };
});

function makeItems(backend = "sqlite", dsnConfigured = false): SanitizedSettingItem[] {
  return [
    {
      key: "db_backend",
      label: "Database Backend",
      category: "database",
      value: backend,
      value_type: "choice",
      choices: ["sqlite", "postgres"],
      secret: false,
      configured: true,
      source: "user",
      locked: false,
      description: "Database backend dialect",
    },
    {
      key: "db_dsn",
      label: "PostgreSQL DSN",
      category: "database",
      value: dsnConfigured ? "********" : "",
      value_type: "string",
      choices: [],
      secret: true,
      configured: dsnConfigured,
      source: dsnConfigured ? "vault" : "default",
      locked: false,
      description: "PostgreSQL connection URI",
    },
  ];
}

describe("DatabaseSettingsSection", () => {
  afterEach(() => {
    vi.clearAllMocks();
  });

  it("renders structured Postgres fields, toggles Raw URI, tests connection, and hot-swaps on Save & Apply", async () => {
    const user = userEvent.setup();
    vi.mocked(soclensApi.testDatabaseConnection).mockResolvedValueOnce({
      ok: true,
      dialect: "postgres",
      detail: "Connected to PostgreSQL 16 (TLS verified).",
    });
    vi.mocked(soclensApi.configureDatabaseBackend).mockResolvedValueOnce(
      "Switched to Team PostgreSQL.",
    );
    const nextBootstrap = { is_admin: false } as BootstrapState;
    vi.mocked(soclensApi.saveStructuredSettings).mockResolvedValueOnce(nextBootstrap);

    const onApplied = vi.fn().mockResolvedValue(undefined);
    render(
      <DatabaseSettingsSection
        items={makeItems("postgres", false)}
        targetProfile="default"
        onApplied={onApplied}
        onStatus={vi.fn()}
      />,
    );

    expect(screen.getByTestId("db-active-status-badge")).toHaveTextContent("Active: Team PostgreSQL");
    expect(screen.getByTestId("postgres-connection-fields")).toBeInTheDocument();

    await user.type(screen.getByLabelText("Host"), "db.example.com");
    await user.type(screen.getByLabelText("Username"), "soclens_user");
    await user.type(screen.getByLabelText("Password"), "s3cret#1");

    // Toggle to Raw URI and verify built URI
    await user.click(screen.getByTestId("pg-toggle-raw-uri"));
    const rawInput = screen.getByLabelText("PostgreSQL Connection URI") as HTMLInputElement;
    expect(rawInput.value).toContain("postgres://soclens_user:s3cret%231@db.example.com:5432/soclens");
    expect(rawInput.value).toContain("sslmode=verify-full");

    // Test connection
    await user.click(screen.getByTestId("db-test-connection-btn"));
    await waitFor(() => {
      expect(soclensApi.testDatabaseConnection).toHaveBeenCalledWith(
        expect.stringContaining("db.example.com"),
        "postgres",
      );
      expect(screen.getByTestId("db-test-result")).toHaveTextContent("Connection Verified");
    });

    // Save & Apply
    await user.click(screen.getByTestId("db-save-apply-btn"));
    await waitFor(() => {
      expect(soclensApi.configureDatabaseBackend).toHaveBeenCalledWith(
        expect.stringContaining("db.example.com"),
      );
      expect(soclensApi.saveStructuredSettings).toHaveBeenCalledWith(
        "default",
        expect.objectContaining({ db_backend: "postgres" }),
        [],
      );
      expect(onApplied).toHaveBeenCalledWith(nextBootstrap, "Switched to Team PostgreSQL.");
    });
  });

  it("fails closed when saving postgres backend without a DSN", async () => {
    const user = userEvent.setup();
    render(
      <DatabaseSettingsSection
        items={makeItems("postgres", false)}
        targetProfile="default"
        onApplied={vi.fn()}
        onStatus={vi.fn()}
      />,
    );

    await user.click(screen.getByTestId("db-save-apply-btn"));
    await waitFor(() => {
      expect(soclensApi.configureDatabaseBackend).not.toHaveBeenCalled();
      expect(screen.getByText(/PostgreSQL connection details are required/i)).toBeInTheDocument();
    });
  });
});
