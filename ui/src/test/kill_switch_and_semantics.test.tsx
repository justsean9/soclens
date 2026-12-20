import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import App from "../App";
import { makeRoleElevationStatus, makeUnlockedAuthStatus } from "./helpers/authTestFixtures";
import type { BootstrapState } from "../types";
import { AiPolicyPanel } from "../views/admin/AiPolicyPanel";

const mockInvoke = vi.fn();
const eventListeners = new Map<string, Set<(evt: { payload: unknown }) => void>>();

vi.mock("@tauri-apps/api/core", () => ({
  invoke: (cmd: string, args?: unknown) => mockInvoke(cmd, args),
}));

vi.mock("@tauri-apps/api/event", () => ({
  listen: vi.fn(async (eventName: string, handler: (evt: { payload: unknown }) => void) => {
    let set = eventListeners.get(eventName);
    if (!set) {
      set = new Set();
      eventListeners.set(eventName, set);
    }
    set.add(handler);
    return () => {
      eventListeners.get(eventName)?.delete(handler);
    };
  }),
}));

function emitMockEvent(eventName: string, payload: unknown) {
  const listeners = eventListeners.get(eventName);
  if (!listeners) return;
  for (const fn of listeners) {
    fn({ payload });
  }
}

const NOW_ISO = new Date().toISOString();

function createSemanticQueueItems() {
  return [
    {
      id: "alert_crit_tp",
      workspace_id: "ws_default",
      source: "sentinel_one",
      external_id: "S1-CRIT-1001",
      title: "Critical LSASS Dump Attempt",
      severity: "critical",
      status: "new",
      disposition: "undetermined",
      assignee: "",
      tenant_id: "acme-corp",
      entities: ["srv-dc-01.example.com"],
      summary: "Credential dumping attempt detected.",
      raw_json: {},
      occurred_at: NOW_ISO,
      updated_at: NOW_ISO,
      unread: true,
      ai_triage: {
        status: "ready",
        verdict: "true_positive",
        confidence: 97,
        executive_summary: "Confirmed LSASS memory access.",
        reasoning_steps: [],
        recommended_disposition: "true_positive",
        recommended_status: "resolved",
        recommended_action_id: "resolve_tp",
        recommended_actions: ["resolve_tp"],
        draft_closeout_note: "Confirmed true positive.",
        matched_memory_ids: [],
        similar_alert_ids: [],
        triaged_at: NOW_ISO,
      },
    },
    {
      id: "alert_high_susp",
      workspace_id: "ws_default",
      source: "recorded_future",
      external_id: "RF-HIGH-2002",
      title: "High Suspicious Typosquat Domain",
      severity: "high",
      status: "new",
      disposition: "undetermined",
      assignee: "",
      tenant_id: "acme-corp",
      entities: ["login-acme.example"],
      summary: "Suspicious typosquat domain registered.",
      raw_json: {},
      occurred_at: NOW_ISO,
      updated_at: NOW_ISO,
      unread: true,
      ai_triage: {
        status: "ready",
        verdict: "suspicious",
        confidence: 84,
        executive_summary: "Domain needs analyst review.",
        reasoning_steps: [],
        recommended_disposition: "true_positive",
        recommended_status: "resolved",
        recommended_action_id: "resolve_confirmed",
        recommended_actions: ["resolve_confirmed"],
        draft_closeout_note: "Suspicious domain under review.",
        matched_memory_ids: [],
        similar_alert_ids: [],
        triaged_at: NOW_ISO,
      },
    },
    {
      id: "alert_med_benign",
      workspace_id: "ws_default",
      source: "splunk_es",
      external_id: "ES-MED-3003",
      title: "Medium Authorized Vulnerability Scan",
      severity: "medium",
      status: "new",
      disposition: "undetermined",
      assignee: "",
      tenant_id: "acme-corp",
      entities: ["198.51.100.88"],
      summary: "Authorized scanner traffic observed.",
      raw_json: {},
      occurred_at: NOW_ISO,
      updated_at: NOW_ISO,
      unread: false,
      ai_triage: {
        status: "ready",
        verdict: "benign_positive",
        confidence: 92,
        executive_summary: "Expected scheduled scanner activity.",
        reasoning_steps: [],
        recommended_disposition: "benign_positive",
        recommended_status: "closed",
        recommended_action_id: "close_benign_positive",
        recommended_actions: ["close_benign_positive"],
        draft_closeout_note: "Confirmed authorized benign scan.",
        matched_memory_ids: [],
        similar_alert_ids: [],
        triaged_at: NOW_ISO,
      },
    },
    {
      id: "alert_low_fp",
      workspace_id: "ws_default",
      source: "checkpoint_harmony_email",
      external_id: "CP-LOW-4004",
      title: "Low Quarantined Partner PDF",
      severity: "low",
      status: "new",
      disposition: "undetermined",
      assignee: "",
      tenant_id: "acme-corp",
      entities: ["partner@contoso.example"],
      summary: "Legitimate encrypted PDF quarantined.",
      raw_json: {},
      occurred_at: NOW_ISO,
      updated_at: NOW_ISO,
      unread: false,
      ai_triage: {
        status: "ready",
        verdict: "false_positive",
        confidence: 95,
        executive_summary: "Verified legitimate CPA partner email.",
        reasoning_steps: [],
        recommended_disposition: "false_positive",
        recommended_status: "closed",
        recommended_action_id: "restore",
        recommended_actions: ["restore"],
        draft_closeout_note: "Safe to restore false positive.",
        matched_memory_ids: [],
        similar_alert_ids: [],
        triaged_at: NOW_ISO,
      },
    },
    {
      id: "alert_low_untriaged",
      workspace_id: "ws_default",
      source: "splunk_es",
      external_id: "ES-LOW-5005",
      title: "Untriaged Informational Event",
      severity: "low",
      status: "new",
      disposition: "undetermined",
      assignee: "",
      tenant_id: "acme-corp",
      entities: ["host-05.example.com"],
      summary: "Awaiting triage.",
      raw_json: {},
      occurred_at: NOW_ISO,
      updated_at: NOW_ISO,
      unread: false,
    },
  ];
}

describe("AI Kill Switch UX, RBAC gating, passive meta badges, and semantic colors", () => {
  let killSwitch = false;
  let isAdminFlag: boolean | undefined = true;
  let queueItems = createSemanticQueueItems();

  function buildBootstrapState() {
    const base: Record<string, unknown> = {
      workspaces: [
        { id: "ws_default", name: "Default SOC", slug: "default", backend: "sqlite", description: "" },
      ],
      active_workspace: {
        id: "ws_default",
        name: "Default SOC",
        slug: "default",
        backend: "sqlite",
        description: "",
      },
      channels: [
        {
          id: "ch_general_hunt",
          workspace_id: "ws_default",
          slug: "general-hunt",
          name: "general-hunt",
          kind: "hunt_channel",
          is_shared: true,
          owner: "system",
          topic: "Threat hunting",
          unread_count: 0,
        },
      ],
      queue_items: queueItems,
      identity: { analyst_id: "alice", display_name: "alice", source: "os_auto" },
      policy: {
        kill_switch_engaged: killSwitch,
        max_tool_steps: 6,
        learning_mode: "manual",
        env_tenant_fields: ["tenant"],
        disabled_tools: [],
      },
      preferences: {
        minimize_to_tray: true,
        quit_on_close: false,
        desktop_notifications: true,
        timezone: "America/New_York",
        show_thinking: true,
        show_tools: true,
        show_matched_findings: true,
      },
      branding: {
        app_title: "SOCLens",
        subtitle: "Native",
        logo_text: "SL",
        accent_color: "#5865f2",
        banner_text: "",
        banner_tone: "info",
      },
      settings: {
        splunk_base_url: "https://splunk.example.com:8089",
        splunk_verify_ssl: true,
        splunk_ca_bundle: "",
        s1_base_url: "https://s1.example.com",
        s1_verify_ssl: true,
        rf_base_url: "https://rf.example.com",
        llm_provider: "openai",
        llm_base_url: "https://openai.example.com/v1",
        llm_model: "gpt-4.1",
        copilot_transport: "graph",
        copilot_tenant_id: "",
        copilot_client_id: "",
        pam_provider: "none",
        pam_url: "",
        pam_mount: "secret",
        custom_fields: {},
      },
      active_runs: [],
    };
    if (isAdminFlag !== undefined) {
      base.is_admin = isAdminFlag;
    }
    return base;
  }

  beforeEach(() => {
    killSwitch = false;
    isAdminFlag = true;
    queueItems = createSemanticQueueItems();
    eventListeners.clear();
    (window as unknown as Record<string, unknown>).__TAURI_INTERNALS__ = {};
    mockInvoke.mockReset();
    mockInvoke.mockImplementation(async (cmd: string, args?: Record<string, unknown>) => {
      if (cmd === "get_auth_status") return makeUnlockedAuthStatus();
      if (cmd === "get_role_elevation_status") return makeRoleElevationStatus();
      if (cmd === "get_bootstrap_state") return buildBootstrapState();
      if (cmd === "set_kill_switch") {
        killSwitch = Boolean(args?.engaged);
        return killSwitch;
      }
      if (cmd === "get_ui_prefs") return { analyst_theme: "default" };
      if (cmd === "save_ui_prefs") return null;
      if (cmd === "list_active_runs") return [];
      if (cmd === "list_personas") return [];
      if (cmd === "list_chat_skills") return [];
      if (cmd === "list_knowledge") return [];
      if (cmd === "list_alert_providers") return [];
      if (cmd === "get_chat_messages") return [];
      if (cmd === "get_live_chat_states") return [];
      if (cmd === "get_alert_threads") {
        return [
          {
            id: "default",
            alert_id: String(args?.alertId || "alert_med_benign"),
            title: "Initial Triage",
            created_by: "system",
            created_at: NOW_ISO,
          },
        ];
      }
      if (cmd === "find_similar_alerts") return [];
      if (cmd === "get_structured_settings") {
        return {
          categories: [],
          settings: [],
          active_profile: "default",
          target_profile: "default",
          profiles: ["default"],
          settings_path: "settings.json",
          encryption_summary: "AES-256-GCM-SIV | local_keyfile",
          is_admin: Boolean(isAdminFlag),
        };
      }
      return null;
    });
  });

  afterEach(() => {
    delete (window as unknown as Record<string, unknown>).__TAURI_INTERNALS__;
  });

  it("renders calm neutral styling when Kill Switch is OFF and guards engaging with a confirmation dialog", async () => {
    const user = userEvent.setup();
    render(<App />);

    const ksBtnOff = await screen.findByRole("button", { name: /^AI Kill Switch$/i });
    expect(ksBtnOff.getAttribute("data-engaged")).toBe("false");
    expect(ksBtnOff.className).toContain("sl-kill-btn");
    expect(ksBtnOff.className).not.toContain("sl-btn-danger");
    expect(ksBtnOff.className).not.toContain("bg-destructive-bg");
    expect(ksBtnOff.className).not.toContain("text-destructive-bright");

    // Clicking OFF opens Engage confirmation dialog; Cancel must NOT invoke set_kill_switch
    await user.click(ksBtnOff);
    const engageDialog = await screen.findByRole("dialog", {
      name: /Engage Global AI Kill Switch\?/i,
    });
    expect(within(engageDialog).getByText(/Active AI runs will be canceled/i)).toBeTruthy();
    await user.click(within(engageDialog).getByRole("button", { name: "Cancel" }));
    expect(mockInvoke).not.toHaveBeenCalledWith("set_kill_switch", expect.anything());

    // Confirming Engage invokes set_kill_switch(true) and switches button to solid engaged styling
    await user.click(ksBtnOff);
    const engageDialog2 = await screen.findByRole("dialog", {
      name: /Engage Global AI Kill Switch\?/i,
    });
    await user.click(within(engageDialog2).getByRole("button", { name: "Engage Kill Switch" }));

    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("set_kill_switch", { engaged: true });
    });

    const ksBtnOn = await screen.findByRole("button", { name: /^AI KILLED$/i });
    expect(ksBtnOn.getAttribute("data-engaged")).toBe("true");
    expect(ksBtnOn.getAttribute("aria-pressed")).toBe("true");
    expect(ksBtnOn.className).toContain("sl-kill-btn");
    expect(ksBtnOn.className).not.toContain("bg-ok-bg");
    expect(ksBtnOn.className).not.toContain("text-ok-bright");
  });

  it("renders destructive ON styling and guards releasing from #killSwitchBanner with a confirmation dialog", async () => {
    const user = userEvent.setup();
    killSwitch = true;
    render(<App />);

    const ksBtnOn = await screen.findByRole("button", { name: /^AI KILLED$/i });
    expect(ksBtnOn.getAttribute("data-engaged")).toBe("true");
    expect(ksBtnOn.getAttribute("aria-pressed")).toBe("true");
    expect(ksBtnOn.className).toContain("sl-kill-btn");

    const banner = screen.getByRole("alert");
    const bannerReleaseBtn = within(banner).getByRole("button", { name: "Release Kill Switch" });
    await user.click(bannerReleaseBtn);

    const releaseDialog = await screen.findByRole("dialog", {
      name: /Release Global AI Kill Switch\?/i,
    });
    await user.click(within(releaseDialog).getByRole("button", { name: "Cancel" }));
    expect(mockInvoke).not.toHaveBeenCalledWith("set_kill_switch", expect.anything());

    await user.click(bannerReleaseBtn);
    const releaseDialog2 = await screen.findByRole("dialog", {
      name: /Release Global AI Kill Switch\?/i,
    });
    await user.click(within(releaseDialog2).getByRole("button", { name: "Release Kill Switch" }));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("set_kill_switch", { engaged: false });
      expect(screen.queryByRole("alert")).toBeNull();
    });
  });

  it("preserves operator intent against concurrent policy_updated flips and blocks same-tick double-submit & mid-flight Escape", async () => {
    const user = userEvent.setup();
    let rejectPending: ((err: Error) => void) | null = null;
    const baseImpl = mockInvoke.getMockImplementation()!;
    let holdNextKillSwitch = false;
    mockInvoke.mockImplementation(async (cmd: string, args?: Record<string, unknown>) => {
      if (cmd === "set_kill_switch" && holdNextKillSwitch) {
        return new Promise((_resolve, reject) => {
          rejectPending = reject;
        });
      }
      return baseImpl(cmd, args);
    });

    render(<App />);
    const ksBtnOff = await screen.findByRole("button", { name: /^AI Kill Switch$/i });

    // Open Engage confirmation dialog while Kill Switch is OFF
    await user.click(ksBtnOff);
    const engageDialog = await screen.findByRole("dialog", {
      name: /Engage Global AI Kill Switch\?/i,
    });

    // Simulate another admin / tray engaging Kill Switch before operator clicks Confirm
    await waitFor(() => {
      expect(eventListeners.get("workspace:sync_event")?.size ?? 0).toBeGreaterThan(0);
    });
    killSwitch = true;
    await act(async () => {
      emitMockEvent("workspace:sync_event", {
        event_type: "policy_updated",
        scope_type: "policy",
        scope_id: "kill_switch",
        sub_id: "default",
        timestamp: NOW_ISO,
      });
    });

    // Confirm background bootstrap actually refreshed and rendered #killSwitchBanner behind the modal
    await waitFor(() => {
      expect(screen.getByRole("alert", { hidden: true })).toBeTruthy();
      expect(document.getElementById("killSwitchBanner")).toBeTruthy();
    });

    // Also verify settings_updated triggers a bootstrap refresh
    const bsCountBefore = mockInvoke.mock.calls.filter(([cmd]) => cmd === "get_bootstrap_state").length;
    await act(async () => {
      emitMockEvent("workspace:sync_event", {
        event_type: "settings_updated",
        scope_type: "settings",
        scope_id: "admin",
        sub_id: "default",
        timestamp: NOW_ISO,
      });
    });
    await waitFor(() => {
      const bsCountAfter = mockInvoke.mock.calls.filter(([cmd]) => cmd === "get_bootstrap_state").length;
      expect(bsCountAfter).toBeGreaterThan(bsCountBefore);
    });

    // Dialog must still confirm Engage (never silently flip to Release) and send engaged: true
    expect(screen.getByRole("dialog", { name: /Engage Global AI Kill Switch\?/i })).toBeTruthy();
    holdNextKillSwitch = true;
    const confirmBtn = within(engageDialog).getByRole("button", { name: "Engage Kill Switch" });

    // Fire two synchronous clicks in the same tick -> strictly ONE IPC call
    fireEvent.click(confirmBtn);
    fireEvent.click(confirmBtn);

    await waitFor(() => {
      const ksCalls = mockInvoke.mock.calls.filter(([cmd]) => cmd === "set_kill_switch");
      expect(ksCalls).toHaveLength(1);
      expect(ksCalls[0][1]).toEqual({ engaged: true });
    });

    // Escape and Ctrl+K must not dismiss or open palette while submitting
    fireEvent.keyDown(document, { key: "Escape" });
    fireEvent.keyDown(window, { key: "k", ctrlKey: true });
    expect(screen.getByRole("dialog", { name: /Engage Global AI Kill Switch\?/i })).toBeTruthy();
    expect(screen.queryByRole("dialog", { name: "Command Palette" })).toBeNull();

    // Rejecting IPC resets submitting state, closes dialog, and surfaces error banner
    await act(async () => {
      rejectPending?.(new Error("Permission denied: backend RBAC rejected"));
    });
    await waitFor(() => {
      expect(screen.queryByRole("dialog", { name: /Engage Global AI Kill Switch\?/i })).toBeNull();
      expect(screen.getByText(/Kill Switch toggle failed:.*Permission denied/i)).toBeTruthy();
    });
  });

  it("hides kill switch button and Command Palette toggle for non-admin analysts (and omitted is_admin) when OFF", async () => {
    isAdminFlag = false;
    killSwitch = false;
    const { unmount } = render(<App />);

    await screen.findByTestId("nav-tab-free-chat");
    expect(screen.queryByRole("button", { name: /AI Kill Switch/i })).toBeNull();
    const readonlyOffBadge = screen.getByTestId("topbar-kill-switch");
    expect(readonlyOffBadge.tagName).toBe("SPAN");
    expect(readonlyOffBadge).toHaveAttribute("role", "status");
    expect(readonlyOffBadge).toHaveAttribute("aria-disabled", "true");
    expect(readonlyOffBadge).toHaveAttribute("data-engaged", "false");
    expect(readonlyOffBadge.textContent).toContain("AI Kill Switch");

    fireEvent.keyDown(window, { key: "k", ctrlKey: true });
    await screen.findByRole("dialog", { name: "Command Palette" });
    expect(screen.queryByText("Action: Toggle Emergency AI Kill Switch")).toBeNull();
    unmount();

    // Omitted is_admin must also fail closed when OFF
    isAdminFlag = undefined;
    render(<App />);
    await screen.findByTestId("nav-tab-free-chat");
    expect(screen.queryByRole("button", { name: /AI Kill Switch/i })).toBeNull();
    const readonlyOffOmitted = screen.getByTestId("topbar-kill-switch");
    expect(readonlyOffOmitted.tagName).toBe("SPAN");
    expect(readonlyOffOmitted).toHaveAttribute("aria-disabled", "true");
  });

  it("renders read-only non-clickable kill switch badge and banner note for non-admin analysts (and omitted is_admin) when ON", async () => {
    isAdminFlag = false;
    killSwitch = true;
    const { unmount } = render(<App />);

    await screen.findByTestId("nav-tab-free-chat");
    expect(screen.queryByRole("button", { name: /AI Kill Switch/i })).toBeNull();

    const readonlyBadge = screen.getByTitle("AI Kill Switch is engaged by an administrator");
    expect(readonlyBadge.tagName).toBe("SPAN");
    expect(readonlyBadge.textContent).toContain("AI KILLED");
    expect(readonlyBadge).toHaveAttribute("data-engaged", "true");
    expect(readonlyBadge.className).toContain("sl-kill-btn");

    const banner = screen.getByRole("alert");
    expect(within(banner).queryByRole("button", { name: /Release Kill Switch/i })).toBeNull();
    expect(within(banner).getByText("Contact an administrator to release.")).toBeTruthy();

    fireEvent.keyDown(window, { key: "k", ctrlKey: true });
    await screen.findByRole("dialog", { name: "Command Palette" });
    expect(screen.queryByText("Action: Toggle Emergency AI Kill Switch")).toBeNull();
    unmount();

    // Omitted is_admin must also fail closed when ON
    isAdminFlag = undefined;
    killSwitch = true;
    render(<App />);
    await screen.findByTestId("nav-tab-free-chat");
    expect(screen.queryByRole("button", { name: /AI Kill Switch/i })).toBeNull();
    expect(screen.getByTitle("AI Kill Switch is engaged by an administrator").tagName).toBe("SPAN");
    expect(within(screen.getByRole("alert")).queryByRole("button", { name: /Release Kill Switch/i })).toBeNull();
  });

  it("uses quiet meta styling on passive metadata badges and resolves severity, verdict, and Queue SOURCES color collisions", async () => {
    const user = userEvent.setup();
    render(<App />);

    await user.click(await screen.findByTestId("statusbar-settings-btn"));
    expect(screen.queryByText("v4.0")).toBeNull();
    await user.click(await screen.findByTestId("settings-nav-app_status"));
    const appStatus = await screen.findByTestId("settings-app-status");
    const workspaceBadge = within(appStatus).getByText("default · sqlite").closest("span.font-mono")!;
    expect(workspaceBadge.className).toContain("bg-bar");
    expect(workspaceBadge.className).toContain("text-muted-foreground");
    expect(workspaceBadge.className).not.toContain("sl-pill");
    await user.click(screen.getByRole("button", { name: "Close Settings" }));

    // Navigate to Queue
    await user.click(screen.getByTestId("nav-tab-queue-chat"));
    const visibleBadge = await screen.findByTestId("queue-visible-count");
    expect(visibleBadge).toHaveTextContent("5");
    expect(visibleBadge.className).toContain("sl-badge-meta");
    expect(visibleBadge.className).not.toContain("bg-primary/20");

    // Queue SOURCES: chips must NOT use green ok styling
    const splunkSourceChip = screen.getByTestId("queue-sidebar-source-splunk_es");
    expect(splunkSourceChip.className).not.toContain("text-ok-bright");
    expect(splunkSourceChip.className).not.toContain("bg-ok-bg");
    expect(splunkSourceChip.className).not.toContain("border-ok");

    // Toggling a source off switches to dimmed state while active sources keep subtle accent selection (never green ok)
    await user.click(splunkSourceChip);
    await waitFor(() => {
      const s1Chip = screen.getByTestId("queue-sidebar-source-sentinel_one");
      expect(splunkSourceChip.className).toContain("opacity-60");
      expect(splunkSourceChip.className).not.toContain("text-ok-bright");
      expect(s1Chip.className).not.toContain("text-ok-bright");
      const s1Check = s1Chip.querySelector('[aria-hidden="true"]');
      expect(s1Check?.className).toContain("bg-accent-brand");
      expect(s1Check?.className).toContain("border-accent-brand");
    });

    // Re-enable all sources so all 5 alerts render in the table
    await user.click(screen.getByTestId("queue-sidebar-sources-all"));
    const table = screen.getByRole("table");

    // SOURCE table badges use quiet meta styling
    const s1TableBadge = within(table).getByText("S1");
    expect(s1TableBadge.className).toContain("sl-badge-meta");
    expect(s1TableBadge.className).not.toContain("border-border-strong");

    // 4-tier Severity distinction
    const critBadge = within(table).getByText("critical");
    const highBadge = within(table).getByText("high");
    const medBadge = within(table).getByText("medium");
    const lowBadges = within(table).getAllByText("low");

    expect(critBadge.className).toContain("bg-destructive-bg");
    expect(highBadge.className).toContain("border-sev-high-border");
    expect(highBadge.className).toContain("bg-sev-high-bg");
    expect(highBadge.className).toContain("text-sev-high-bright");
    expect(highBadge.className).not.toContain("bg-warn-bg");
    expect(medBadge.className).toContain("bg-primary/20");
    expect(lowBadges[0].className).toContain("sl-badge-meta");

    // 4-tier Verdict distinction + quiet Untriaged
    const tpBadge = within(table).getByText("TP 97%");
    const suspBadge = within(table).getByText("SUSP 84%");
    const benignBadge = within(table).getByText("BENIGN 92%");
    const fpBadge = within(table).getByText("FP 95%");
    const untriagedBadge = within(table).getByText("Untriaged");

    expect(tpBadge.className).toContain("bg-destructive-bg");
    expect(suspBadge.className).toContain("bg-warn-bg");
    expect(benignBadge.className).toContain("border-benign-border");
    expect(benignBadge.className).toContain("bg-benign-bg");
    expect(benignBadge.className).toContain("text-benign-bright");
    expect(benignBadge.className).not.toContain("bg-warn-bg");
    expect(fpBadge.className).toContain("bg-ok-bg");
    expect(untriagedBadge.className).toContain("sl-badge-meta");

    // Inspector AiTriageCloseoutCard also renders BENIGN with dedicated benign tokens
    await user.click(within(table).getByText("Medium Authorized Vulnerability Scan"));
    const dialog = await screen.findByRole("region", { name: "Alert Details" });
    const heroBenign = within(dialog).getByText("BENIGN POSITIVE");
    expect(heroBenign.className).toContain("border-benign-border");
    expect(heroBenign.className).toContain("bg-benign-bg");
    expect(heroBenign.className).toContain("text-benign-bright");
    expect(heroBenign.className).not.toContain("bg-warn-bg");
    expect(dialog.querySelector(".bg-benign")).toBeTruthy();
  });

  it("disables the Admin AiPolicyPanel Kill Switch toggle for non-admin and omitted is_admin callers", async () => {
    isAdminFlag = false;
    const { unmount } = render(
      <AiPolicyPanel
        bootstrap={buildBootstrapState() as unknown as BootstrapState}
        onBootstrapUpdated={vi.fn()}
        onStatus={vi.fn()}
      />,
    );
    const ksSwitch = (await screen.findByRole("switch", {
      name: "AI Kill Switch Engaged",
    })) as HTMLButtonElement;
    expect(ksSwitch.disabled).toBe(true);
    fireEvent.click(ksSwitch);
    expect(ksSwitch.getAttribute("aria-checked")).toBe("false");
    unmount();

    isAdminFlag = undefined;
    render(
      <AiPolicyPanel
        bootstrap={buildBootstrapState() as unknown as BootstrapState}
        onBootstrapUpdated={vi.fn()}
        onStatus={vi.fn()}
      />,
    );
    const ksSwitchOmitted = (await screen.findByRole("switch", {
      name: "AI Kill Switch Engaged",
    })) as HTMLButtonElement;
    expect(ksSwitchOmitted.disabled).toBe(true);
  });
});
