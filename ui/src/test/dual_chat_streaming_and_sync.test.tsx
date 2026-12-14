import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { render, screen, fireEvent, cleanup, act, waitFor } from "@testing-library/react";
import App from "../App";
import { createMinimalBootstrap, createMockTauriController } from "./helpers/mockTauri";
import { makeRoleElevationStatus, makeUnlockedAuthStatus } from "./helpers/authTestFixtures";

const tauriCtrl = createMockTauriController();

vi.mock("@tauri-apps/api/core", () => ({
  invoke: (cmd: string, args?: Record<string, unknown>) => tauriCtrl.invoke(cmd, args),
}));

vi.mock("@tauri-apps/api/event", () => ({
  listen: (evt: string, handler: (e: { event: string; payload: unknown }) => void) =>
    tauriCtrl.listen(evt, handler),
}));

describe("Dual-Chat streaming/sync parity & App bootstrap failure recovery", () => {
  beforeEach(() => {
    tauriCtrl.clearListeners();
    vi.clearAllMocks();
  });

  afterEach(() => {
    cleanup();
  });

  it("recovers cleanly when get_bootstrap_state initially rejects and user clicks Retry", async () => {
    let calls = 0;
    const boot = createMinimalBootstrap();
    tauriCtrl.invoke.mockImplementation(async (cmd: string) => {
      if (cmd === "get_auth_status") return makeUnlockedAuthStatus();
      if (cmd === "get_role_elevation_status") return makeRoleElevationStatus();
      if (cmd === "get_bootstrap_state") {
        calls += 1;
        if (calls === 1) {
          throw new Error("IPC bootstrap transport timeout");
        }
        return boot;
      }
      if (cmd === "get_ui_prefs") return { analyst_theme: "default", nav_layout: "horizontal" };
      if (cmd === "list_custom_themes") return { personal: [], org_themes: [] };
      if (cmd === "list_available_tools") return [];
      if (cmd === "list_chat_skills") return [];
      if (cmd === "list_chat_groups") return [];
      if (cmd === "list_known_analysts") return ["alice.analyst"];
      if (cmd === "list_alert_providers") return [];
      if (cmd === "get_chat_messages") return [];
      if (cmd === "get_live_chat_states") return [];
      if (cmd === "list_knowledge") return [];
      return null;
    });

    render(<App />);
    await screen.findByText(/IPC bootstrap transport timeout/i);

    const retryBtn = screen.getByRole("button", { name: /retry/i });
    fireEvent.click(retryBtn);

    await screen.findAllByText(/general-hunt/i);
    expect(calls).toBe(2);
  });

  it("handles workspace:sync_event live streaming updates across channel and queue scopes", async () => {
    const boot = createMinimalBootstrap();
    const channelLiveStates: unknown[] = [];
    const queueLiveStates: unknown[] = [];

    tauriCtrl.invoke.mockImplementation(async (cmd: string, rawArgs?: unknown) => {
      const args = rawArgs as Record<string, unknown> | undefined;
      if (cmd === "get_auth_status") return makeUnlockedAuthStatus();
      if (cmd === "get_role_elevation_status") return makeRoleElevationStatus();
      if (cmd === "get_bootstrap_state") return boot;
      if (cmd === "get_ui_prefs") return { analyst_theme: "default", nav_layout: "horizontal" };
      if (cmd === "list_custom_themes") return { personal: [], org_themes: [] };
      if (cmd === "list_available_tools") return [];
      if (cmd === "list_chat_skills") return [];
      if (cmd === "list_chat_groups") return [];
      if (cmd === "list_known_analysts") return ["alice.analyst"];
      if (cmd === "list_alert_providers") return [];
      if (cmd === "list_knowledge") return [];
      if (cmd === "get_chat_messages") return [];
      if (cmd === "get_live_chat_states") {
        if (args?.scopeType === "channel") return channelLiveStates;
        if (args?.scopeType === "queue") return queueLiveStates;
        return [];
      }
      if (cmd === "get_alert_threads") {
        return [
          {
            id: "th_demo_1",
            alert_id: "alert_demo_1",
            title: "Triage Thread",
            created_by: "alice.analyst",
            created_at: "2026-01-01T00:00:00Z",
            updated_at: "2026-01-01T00:00:00Z",
          },
        ];
      }
      return null;
    });

    render(<App />);
    await screen.findAllByText(/general-hunt/i);

    // Emit live stream event for channel scope
    channelLiveStates.push({
      scope_type: "channel",
      scope_id: "ch_general_hunt",
      sub_id: "default",
      kind: "stream",
      status: "streaming",
      analyst: "alice.analyst",
      question: "Investigate",
      thinking: ["Checking Splunk"],
      content: "Streaming channel verdict...",
      tool_events: [],
      run_id: "run_ch_1",
      updated_at: "2026-01-01T00:00:01Z",
    });

    await act(async () => {
      tauriCtrl.emit("workspace:sync_event", {
        event_type: "live_chat_updated",
        scope_type: "channel",
        scope_id: "ch_general_hunt",
        sub_id: "default",
      });
    });

    await waitFor(() => {
      expect(tauriCtrl.invoke).toHaveBeenCalledWith(
        "get_live_chat_states",
        expect.objectContaining({ scopeType: "channel", scopeId: "ch_general_hunt" }),
      );
    });

    // Switch to Queue view and verify queue scope sync_event parity
    const queueTab = screen.getByTestId("nav-tab-queue-chat");
    fireEvent.click(queueTab);
    const rows = await screen.findAllByText(/Encoded PowerShell Staging/i);
    fireEvent.click(rows[0]);

    queueLiveStates.push({
      scope_type: "queue",
      scope_id: "alert_demo_1",
      sub_id: "th_demo_1",
      kind: "stream",
      status: "streaming",
      analyst: "alice.analyst",
      question: "Triage",
      thinking: ["Correlating alert"],
      content: "Streaming queue verdict...",
      tool_events: [],
      run_id: "run_q_1",
      updated_at: "2026-01-01T00:00:02Z",
    });

    await act(async () => {
      tauriCtrl.emit("workspace:sync_event", {
        event_type: "live_chat_updated",
        scope_type: "queue",
        scope_id: "alert_demo_1",
        sub_id: "th_demo_1",
      });
    });

    await waitFor(() => {
      expect(tauriCtrl.invoke).toHaveBeenCalledWith(
        "get_live_chat_states",
        expect.objectContaining({ scopeType: "queue", scopeId: "alert_demo_1" }),
      );
    });
  });
});
