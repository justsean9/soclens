import { render, screen, waitFor, within } from "@testing-library/react";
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

describe("SOCLens App — Settings, Admin, Logs & Knowledge", () => {
  beforeEach(() => {
    setupAppMock(mockInvoke);
  });

  it("verifies User Settings Health Strip, AI dropdowns, Database DSN controls, and no stale saveSettings clobber", async () => {
    const user = userEvent.setup();
    render(<App />);
    await waitFor(() => expect(screen.getByTestId("statusbar-settings-btn")).toBeTruthy());
    await user.click(screen.getByTestId("statusbar-settings-btn"));

    // Integrations Hub: connectors render
    await user.click(await screen.findByTestId("settings-nav-integrations"));
    await waitFor(() => {
      expect(screen.getByText("Splunk & Splunk ES")).toBeTruthy();
      expect(screen.getByText("SentinelOne EDR")).toBeTruthy();
      expect(screen.getByText("Recorded Future")).toBeTruthy();
    });

    // AI & LLM category: dropdowns + Refresh Models
    await user.click(screen.getByTestId("settings-nav-ai_policy"));
    await waitFor(() => {
      expect(screen.getByText(/Default AI Provider/i)).toBeTruthy();
      expect(screen.getByText(/Default AI \/ LLM Model/i)).toBeTruthy();
      expect(screen.getByText(/AI Reasoning Effort/i)).toBeTruthy();
    });
    await user.click(screen.getByRole("button", { name: /Refresh Models/i }));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith(
        "list_ai_models",
        expect.objectContaining({ probe: true }),
      );
    });

    // Change AI Reasoning Effort to trigger StickySaveBar and verify NO save_settings clobber
    await user.click(screen.getAllByText("medium")[0].closest("button")!);
    await user.click(await screen.findByRole("option", { name: "high" }));
    mockInvoke.mockClear();
    await user.click(screen.getByRole("button", { name: /Save Changes/i }));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith(
        "save_structured_settings",
        expect.objectContaining({ profile: "default" }),
      );
    });
    const calledSaveSettings = mockInvoke.mock.calls.some(([cmd]) => cmd === "save_settings");
    expect(calledSaveSettings).toBe(false);

    // Database category: Test DB Connection & Save & Apply
    await user.click(screen.getByTestId("settings-nav-database"));
    await waitFor(() => {
      expect(screen.getByText(/Database Connection & Backend/i)).toBeTruthy();
    });
    await user.click(screen.getByRole("button", { name: /Test DB Connection/i }));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith(
        "test_database_connection",
        expect.objectContaining({ dbBackend: "sqlite" }),
      );
    });
    await user.click(screen.getByRole("button", { name: /Save & Apply/i }));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith(
        "configure_database_backend",
        { postgresUrl: undefined },
      );
    });
  });

  it("verifies Admin sections inside Settings, AI Policy { payload } save, and Personas Studio", async () => {
    const user = userEvent.setup();
    render(<App />);
    await waitFor(() => expect(screen.getByTestId("statusbar-settings-btn")).toBeTruthy());
    await user.click(screen.getByTestId("statusbar-settings-btn"));

    for (const secId of [
      "integrations",
      "ai_policy",
      "personas",
      "database",
      "secret_manager",
      "network",
      "admin_locks",
      "branding",
      "diagnostics",
    ]) {
      expect(await screen.findByTestId(`settings-nav-${secId}`)).toBeTruthy();
    }

    // AI Policy & Tools
    await user.click(screen.getByTestId("settings-nav-ai_policy"));
    await waitFor(() => {
      expect(screen.getByText(/Allowlisted Read-Only Agent Tools/i)).toBeTruthy();
    });
    await user.click(screen.getByRole("button", { name: "Expand All" }));
    await user.click(screen.getByRole("switch", { name: "Allow tool splunk_search" }));
    await user.click(screen.getByRole("button", { name: /Save Changes/i }));
    await waitFor(() => {
      const saveCall = mockInvoke.mock.calls.find(([cmd]) => cmd === "save_settings");
      expect(saveCall).toBeTruthy();
      expect(Object.keys(saveCall?.[1] as Record<string, unknown>)).toEqual(["payload"]);
    });

    // Personas Studio
    await user.click(screen.getByTestId("settings-nav-personas"));
    await waitFor(() => expect(screen.getByText("Threat Hunter")).toBeTruthy());
    await user.click(screen.getByRole("button", { name: /Save Persona/i }));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith(
        "upsert_persona",
        expect.objectContaining({ persona: expect.objectContaining({ name: "Threat Hunter" }) }),
      );
    });
  });

  it("verifies Expanded Logs stream pills, dropdowns, export buttons, and Forensic Inspector", async () => {
    const user = userEvent.setup();
    render(<App />);
    await waitFor(() => expect(screen.getByTestId("statusbar-settings-btn")).toBeTruthy());
    await user.click(screen.getByTestId("statusbar-settings-btn"));
    await waitFor(() => expect(screen.getByRole("button", { name: /Forensic Logs/i })).toBeTruthy());
    await user.click(screen.getByRole("button", { name: /Forensic Logs/i }));

    await waitFor(() => {
      expect(screen.getByRole("button", { name: /All Streams \(2\)/i })).toBeTruthy();
    });
    expect(screen.getByRole("button", { name: /AI Audit/i })).toBeTruthy();
    expect(screen.getByRole("button", { name: /UI Audit/i })).toBeTruthy();
    expect(screen.getByRole("button", { name: /Runtime/i })).toBeTruthy();
    expect(screen.getByRole("button", { name: /API Errors/i })).toBeTruthy();
    expect(screen.getByRole("button", { name: /HTTP Wire/i })).toBeTruthy();

    expect(screen.getByLabelText("Level")).toBeTruthy();
    expect(screen.getByLabelText("Event Type")).toBeTruthy();
    expect(screen.getByLabelText("Service / Module")).toBeTruthy();
    expect(screen.getByRole("button", { name: /Export \.jsonl/i })).toBeTruthy();
    expect(screen.getByRole("button", { name: /Export OCSF/i })).toBeTruthy();

    expect(screen.getByText(/Forensic Inspector —/i)).toBeTruthy();
    expect(screen.getByRole("tab", { name: /Overview & Provenance/i })).toBeTruthy();
    expect(screen.getByRole("tab", { name: /Detail & Payload/i })).toBeTruthy();
    expect(screen.getByRole("tab", { name: /Raw JSON/i })).toBeTruthy();
  });

  it("verifies Knowledge governance bar, Per-Tenant overview, + Teach modal, and Inspector", async () => {
    const user = userEvent.setup();
    render(<App />);
    await waitFor(() => expect(screen.getByTitle("Knowledge (Alt+4)")).toBeTruthy());
    await user.click(screen.getByTitle("Knowledge (Alt+4)"));

    await waitFor(() => {
      expect(screen.getByRole("button", { name: /Learning Policy/i })).toBeTruthy();
    });
    expect(screen.getByRole("tab", { name: /Splunk Telemetry/i })).toBeTruthy();
    await user.click(screen.getByRole("tab", { name: /AI Lessons/i }));
    expect(await screen.findByText(/^Knowledge Inspector/)).toBeTruthy();

    // Open compact Learning Policy drawer to verify Manual-Only Learning & Frozen Prefix
    await user.click(screen.getByRole("button", { name: /Learning Policy/i }));
    const policyDrawer = await screen.findByRole("dialog", { name: /Learning Policy/i });
    expect(within(policyDrawer).getByText(/Manual-Only Learning Active/i)).toBeTruthy();
    expect(within(policyDrawer).getByText(/Frozen Prefix Budget/i)).toBeTruthy();
    await user.click(within(policyDrawer).getByRole("button", { name: /Close drawer/i }));

    // Open Teach Lesson modal & submit
    await user.click(screen.getByRole("button", { name: /Teach Lesson/i }));
    const modal = await screen.findByRole("dialog", { name: /Teach SOC Institutional Knowledge/i });
    await user.type(within(modal).getByPlaceholderText(/e\.g\. ACME-CORP/i), "contoso-prod");
    await user.type(
      within(modal).getByPlaceholderText(/e\.g\. Approved Qualys Scanner/i),
      "Authorized Backup Job",
    );
    await user.type(
      within(modal).getByPlaceholderText(/Describe exact host\/IP\/account/i),
      "SVC-BACKUP-01 runs at 02:00Z on SRV-BACKUP-01.example.com.",
    );
    await user.click(within(modal).getByRole("button", { name: /Save Knowledge Lesson/i }));

    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith(
        "add_knowledge_entry",
        expect.objectContaining({
          tenantId: "contoso-prod",
          title: "Authorized Backup Job",
        }),
      );
    });
  });

});
