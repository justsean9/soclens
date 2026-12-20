import { render, screen, fireEvent, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, it, expect, vi, beforeEach } from "vitest";
import App from "../App";
import { resolveInitialView } from "../hooks/useShellUiSync";
import { NOW_ISO, setupAppMock } from "./helpers/appFixture";

const mockInvoke = vi.fn();

vi.mock("@tauri-apps/api/core", () => ({
  invoke: (cmd: string, args?: unknown) => mockInvoke(cmd, args),
}));

vi.mock("@tauri-apps/api/event", () => ({
  listen: vi.fn(async () => () => {}),
}));

describe("SOCLens App — Shell, Palette, Hunt & Queue", () => {
  let fx: ReturnType<typeof setupAppMock>;
  beforeEach(() => {
    fx = setupAppMock(mockInvoke);
  });

  it("renders 7-tab topbar, Sheet inspector drawer, Sigma Studio, and Settings", async () => {
    const user = userEvent.setup();
    render(<App />);

    await waitFor(() => {
      expect(screen.getByTitle("Hunt (Alt+1)")).toBeTruthy();
    });

    expect(screen.getByTitle("Queue (Alt+2)")).toBeTruthy();
    expect(screen.getByTitle("Threat (Alt+3)")).toBeTruthy();
    expect(screen.getByTitle("Knowledge (Alt+4)")).toBeTruthy();
    expect(screen.getByTitle("Swarm (Alt+5)")).toBeTruthy();
    expect(screen.queryByTestId("nav-tab-tools")).toBeNull();
    expect(screen.queryByTestId("nav-tab-settings")).toBeNull();
    expect(screen.getByTestId("statusbar-settings-btn")).toHaveAttribute(
      "title",
      "Open Settings overlay",
    );
    expect(screen.queryByTitle(/Admin/i)).toBeNull();

    // Open Queue and click alert row to open inspector
    await user.click(screen.getByTestId("nav-tab-queue-chat"));
    await waitFor(() => {
      expect(screen.getByText("Encoded PowerShell Staging")).toBeTruthy();
    });
    await user.click(screen.getByText("Encoded PowerShell Staging"));
    await waitFor(() => {
      expect(screen.getByRole("region", { name: "Alert Details" })).toBeTruthy();
      expect(screen.getAllByText("ES-NOTABLE-4821").length).toBeGreaterThan(1);
      expect(screen.getByRole("tab", { name: "Details" })).toBeTruthy();
      expect(screen.getByRole("tab", { name: "AI Chat" })).toBeTruthy();
      expect(screen.getByRole("tab", { name: "Raw JSON" })).toBeTruthy();
    });

    await user.keyboard("{Escape}");

    // Switch to Knowledge -> Sigma Studio and transpile Sigma
    await user.click(screen.getByTestId("nav-tab-knowledge"));
    await user.click(await screen.findByRole("button", { name: /Sigma Studio/i }));
    await waitFor(() => {
      expect(screen.getByText("Transpile Rule")).toBeTruthy();
    });
    await user.click(screen.getByText("Transpile Rule"));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith(
        "sigma_transpile",
        expect.objectContaining({ yaml: expect.any(String) }),
      );
      expect(screen.getByText(/index=main Image=/i)).toBeTruthy();
    });

    // Open Settings overlay -> Integrations Hub -> Recorded Future
    await user.click(screen.getByTestId("statusbar-settings-btn"));
    expect(await screen.findByTestId("settings-overlay-dialog")).toBeTruthy();
    await user.click(await screen.findByTestId("settings-nav-integrations"));
    await user.click(within(await screen.findByTestId("integration-card-recorded_future")).getByRole("button"));
    await waitFor(() => {
      expect(screen.getByText(/Recorded Future API Token/i)).toBeTruthy();
    });
  });

  it("opens cmdk Command Palette on Ctrl+K and engages Kill Switch", async () => {
    const user = userEvent.setup();
    render(<App />);
    await waitFor(() => {
      expect(screen.getByTestId("nav-tab-free-chat")).toBeTruthy();
    });

    fireEvent.keyDown(window, { key: "k", ctrlKey: true });
    await waitFor(() => {
      expect(screen.getByRole("dialog", { name: "Command Palette" })).toBeTruthy();
    });

    await user.click(screen.getByText("Action: Toggle Emergency AI Kill Switch"));
    const confirmDialog = await screen.findByRole("dialog", {
      name: /Engage Global AI Kill Switch\?/i,
    });
    expect(mockInvoke).not.toHaveBeenCalledWith("set_kill_switch", expect.anything());
    await user.click(within(confirmDialog).getByRole("button", { name: "Engage Kill Switch" }));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("set_kill_switch", { engaged: true });
      expect(screen.getByText(/all outbound LLM calls are blocked/i)).toBeTruthy();
    });
  });

  it("verifies AI Threat Hunt dropdowns, Refresh Models, TRY ASKING chips, matched_findings, and Stop button", async () => {
    const user = userEvent.setup();
    fx.setActiveRuns([
      {
        run_id: "run_hunt_99",
        scope_type: "channel",
        scope_id: "ch_general_hunt",
        sub_id: "default",
        analyst: "alice",
      },
    ]);
    fx.chatMessages["channel:ch_general_hunt:default"] = [
      {
        id: "msg_1",
        scope_type: "channel",
        scope_id: "ch_general_hunt",
        sub_id: "default",
        role: "assistant",
        author: "SOCLens AI",
        content: "Observed encoded PowerShell execution.",
        thinking_steps: ["Querying Splunk ES notables"],
        tool_calls: [{ tool_name: "splunk_search", summary: "2 hits", status: "ok", duration_ms: 42 }],
        matched_findings: ["ES-NOTABLE-4821", "S1-THREAT-9012"],
        created_at: NOW_ISO,
      },
    ];

    render(<App />);
    const densityToggle = await screen.findByTestId("hunt-composer-density-toggle");
    await user.click(within(densityToggle).getByRole("button", { name: "Standard" }));
    const modelPopoverBtn = await screen.findByRole("button", {
      name: "Model and reasoning settings",
    });
    await user.click(modelPopoverBtn);

    expect(screen.getByLabelText("Provider")).toBeTruthy();
    expect(screen.getByLabelText("Model")).toBeTruthy();
    expect(screen.getByLabelText("Reasoning Effort")).toBeTruthy();

    // Refresh Models probes live models
    await user.click(screen.getByRole("button", { name: /Refresh Models/i }));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith(
        "list_ai_models",
        expect.objectContaining({ probe: true }),
      );
    });

    // TRY ASKING chips removed; composer supports / skills
    expect(screen.queryByRole("button", { name: /7d IOC Sweep/i })).toBeNull();
    const composer = screen.getByPlaceholderText(/Message hunt/i) as HTMLTextAreaElement;
    await user.type(composer, "/ioc 203.0.113.88");
    expect(composer.value).toContain("203.0.113.88");

    // matched_findings rendered in DualChat
    expect(screen.getByText("Matched Findings (2):")).toBeTruthy();
    expect(screen.getByText("ES-NOTABLE-4821")).toBeTruthy();

    // Stop button cancels active run
    await user.click(screen.getByRole("button", { name: /^Stop$/i }));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("stop_ai_run", { runId: "run_hunt_99" });
    });
  });

  it("verifies Queue & Closeout filters, Columns & View, Assign to Self, AI Chat dropdowns & matched_findings", async () => {
    const user = userEvent.setup();
    fx.chatMessages["queue:alert_demo_1:default"] = [
      {
        id: "qmsg_1",
        scope_type: "queue",
        scope_id: "alert_demo_1",
        sub_id: "default",
        role: "assistant",
        author: "SOCLens AI",
        content: "Triaged notable alert.",
        thinking_steps: [],
        tool_calls: [],
        matched_findings: ["CORRELATED-HOST-042"],
        created_at: NOW_ISO,
      },
    ];

    render(<App />);
    await waitFor(() => expect(screen.getByTestId("nav-tab-queue-chat")).toBeTruthy());
    await user.click(screen.getByTestId("nav-tab-queue-chat"));

    // Open compact Filters popover & verify faceted checkboxes
    await user.click(await screen.findByRole("button", { name: /^Filters/i }));
    const filtersPopover = screen.getByTestId("queue-filters-popover");
    await waitFor(() => expect(within(filtersPopover).getByText("Site / Tenant")).toBeTruthy());
    expect(within(filtersPopover).getByText("AI Verdict")).toBeTruthy();
    expect(within(filtersPopover).getByLabelText("Timeframe")).toBeTruthy();

    // Filter by Site / Tenant and verify query token sync
    await user.click(within(filtersPopover).getByLabelText("contoso-prod"));
    expect(screen.getByText("Encoded PowerShell Staging")).toBeTruthy();
    expect(screen.queryByText("Suspicious LSASS Access")).toBeNull();

    // Display popover
    await user.click(screen.getByRole("button", { name: /Display/i }));
    expect(screen.getByText("Columns")).toBeTruthy();

    // Open inspector
    await user.click(screen.getByText("Encoded PowerShell Staging"));
    const dialog = await screen.findByRole("region", { name: "Alert Details" });
    await user.click(within(dialog).getByRole("button", { name: /Assign to Self/i }));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("assign_alert_to_self", { alertId: "alert_demo_1" });
    });

    // Switch to AI Chat tab in inspector & verify Plane model picker + matched_findings
    await user.click(within(dialog).getByRole("tab", { name: "AI Chat" }));
    await user.click(within(dialog).getByRole("button", { name: "Model and reasoning settings" }));
    expect(screen.getByLabelText("Provider")).toBeTruthy();
    expect(screen.getByLabelText("Model")).toBeTruthy();
    expect(screen.getByLabelText("Reasoning Effort")).toBeTruthy();
    expect(within(dialog).getByText("Matched Findings (1):")).toBeTruthy();
    expect(within(dialog).getByText("CORRELATED-HOST-042")).toBeTruthy();
  });

  it("normalizes ?view=logs deep link to settings forensic_logs section", () => {
    const prevSearch = window.location.search;
    window.history.replaceState({}, "", "/?view=logs");
    try {
      expect(resolveInitialView()).toEqual({
        activeView: "settings",
        settingsSection: "forensic_logs",
        hasQueryParam: true,
      });
      window.history.replaceState({}, "", "/?view=__proto__");
      expect(resolveInitialView().hasQueryParam).toBe(false);
    } finally {
      window.history.replaceState({}, "", `/${prevSearch}`);
    }
  });

});
