import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { SendNotificationModal } from "../components/dispatch/SendNotificationModal";
import { DEFAULT_BUILT_IN_PROVIDERS } from "../lib/alertProviders";
import type { AlertQueueItem, StructuredSettingsPayload } from "../types";
import { HuntHeaderBar } from "../views/chat/HuntHeaderBar";
import { TrioEscalationBar } from "../views/queue/TrioEscalationBar";
import { IntegrationsHub } from "../views/settings/IntegrationsHub";
import { CasesTicketsPanel } from "../views/tools/CasesTicketsPanel";

const invokeMock = vi.fn(async (cmd: string, _args?: unknown) => {
  if (cmd === "list_notification_targets") {
    return {
      ok: true,
      targets: [
        {
          id: "primary",
          name: "SOC Teams",
          platform: "teams",
          delivery_mode: "workflow_webhook",
          configured: true,
          enabled: true,
        },
        {
          id: "primary",
          name: "SOC Slack",
          platform: "slack",
          delivery_mode: "incoming_webhook",
          configured: true,
          enabled: true,
        },
      ],
      message: "ok",
    };
  }
  if (cmd === "list_webhook_targets") {
    return [
      {
        id: "soar-relay",
        name: "SOAR Relay",
        kind: "generic",
        url: "soar.internal.example/hook",
        method: "POST",
        auth_mode: "bearer",
        auth_header_name: "Authorization",
        username: "",
        signature_header: "X-SOCLens-Signature",
        custom_headers: [],
        payload_template: null,
        default_recipients: "",
        allow_private_network: false,
        allow_insecure_http: false,
        timeout_secs: 15,
        max_retries: 1,
        enabled: true,
        has_auth_token: true,
        has_password: false,
        has_signing_secret: false,
        has_signed_url: false,
        secret_source: "vault",
      },
    ];
  }
  if (cmd === "list_notification_rules") return [];
  if (cmd === "list_xmatters_recipients") return { ok: true, recipients: [], message: "ok" };
  if (cmd === "send_teams_notification") {
    return {
      ok: true,
      platform: "teams",
      target_id: "primary",
      delivery_mode: "workflow_webhook",
      message_id: "msg-1",
      status_code: 202,
      message: "Delivered Teams card",
    };
  }
  if (cmd === "servicenow_search_records") {
    return {
      ok: true,
      table: "sn_customerservice_case",
      records: [
        {
          sys_id: "snow-1",
          number: "CS001001",
          table: "sn_customerservice_case",
          short_description: "Contoso Suspicious PowerShell",
          description: "Alert details",
          state: "10",
          state_label: "Open",
          priority: "2",
          impact: "2",
          urgency: "2",
          category: "Security",
          assignment_group: "SOC",
          assigned_to: "",
          caller_id: "",
          cmdb_ci: "",
          company: "Contoso",
          close_code: "",
          close_notes: "",
          created_on: "2026-12-11T00:00:00Z",
          updated_on: "2026-12-11T00:00:00Z",
          url: "",
        },
      ],
      message: "ok",
    };
  }
  if (cmd === "servicenow_get_record") {
    return {
      ok: true,
      table: "sn_customerservice_case",
      record: {
        sys_id: "snow-1",
        number: "CS001001",
        table: "sn_customerservice_case",
        short_description: "Contoso Suspicious PowerShell",
        description: "Alert details",
        state: "10",
        state_label: "Open",
        priority: "2",
        impact: "2",
        urgency: "2",
        category: "Security",
        assignment_group: "SOC",
        assigned_to: "",
        caller_id: "",
        cmdb_ci: "",
        company: "Contoso",
        close_code: "",
        close_notes: "",
        created_on: "2026-12-11T00:00:00Z",
        updated_on: "2026-12-11T00:00:00Z",
        url: "",
      },
      journal_entries: [],
      attachments: [],
      message: "ok",
    };
  }
  if (cmd === "servicenow_assign_to_me") {
    return { ok: true, record: null, message: "Assigned to analyst" };
  }
  if (cmd === "list_salesforce_instances") return [];
  return {};
});

vi.mock("@tauri-apps/api/core", () => ({
  invoke: (...args: unknown[]) => invokeMock(...(args as [string, unknown?])),
}));

describe("Phase 1 Ticketing & Notifications UI Parity (#11-#14)", () => {
  beforeEach(() => {
    invokeMock.mockClear();
    Object.defineProperty(window, "__TAURI_INTERNALS__", {
      configurable: true,
      writable: true,
      value: { invoke: invokeMock },
    });
  });

  it("requires explicit confirmation in SendNotificationModal before dispatching to Teams", async () => {
    const onDispatched = vi.fn();
    render(
      <SendNotificationModal
        open={true}
        onOpenChange={() => {}}
        onDispatched={onDispatched}
        seed={{
          eventKey: "alert-1",
          source: "splunk_es",
          tenant: "contoso",
          severity: "high",
          status: "open",
          verdict: "suspicious",
          title: "Encoded PowerShell",
          summary: "Detected encoded PowerShell on host.",
          entities: ["192.0.2.10"],
        }}
      />,
    );

    const submitBtn = screen.getByTestId("submit-send-notification") as HTMLButtonElement;
    expect(submitBtn.disabled).toBe(true);

    fireEvent.click(screen.getByTestId("confirm-send-notification"));
    expect(submitBtn.disabled).toBe(false);

    fireEvent.click(submitBtn);
    await waitFor(() => {
      expect(invokeMock).toHaveBeenCalledWith(
        "send_teams_notification",
        expect.objectContaining({
          confirmed: true,
          request: expect.objectContaining({ title: "Encoded PowerShell" }),
        }),
      );
      expect(onDispatched).toHaveBeenCalledWith("Delivered Teams card");
    });
  });

  it("enforces external-comment confirmation guard in CasesTicketsPanel", async () => {
    const onStatus = vi.fn();
    render(<CasesTicketsPanel onStatus={onStatus} />);

    // First returned ServiceNow record is auto-selected on load
    await screen.findByTestId("snow-record-detail");
    expect(screen.getAllByText("Contoso Suspicious PowerShell").length).toBeGreaterThanOrEqual(1);
    expect(screen.getByText("Sync Metadata")).toBeInTheDocument();
    expect(screen.getByLabelText("ServiceNow State")).toBeInTheDocument();

    fireEvent.click(screen.getByTestId("snow-assign-to-me"));
    await waitFor(() =>
      expect(invokeMock).toHaveBeenCalledWith(
        "servicenow_assign_to_me",
        expect.objectContaining({ sysId: "snow-1", table: "sn_customerservice_case" }),
      ),
    );
    await waitFor(() => {
      expect(screen.getByTestId("snow-assign-to-me")).toHaveTextContent("Assigned to You");
      expect(screen.getByTestId("snow-assign-to-me")).toBeDisabled();
    });

    // Toggle external customer-visible comment + enter text -> submit stays blocked until both confirmations
    fireEvent.click(screen.getByTestId("snow-external-comment-toggle"));
    fireEvent.change(screen.getByPlaceholderText("Customer-visible comment..."), {
      target: { value: "Customer update" },
    });
    fireEvent.click(screen.getByTestId("confirm-snow-update"));
    expect((screen.getByTestId("submit-snow-update") as HTMLButtonElement).disabled).toBe(true);

    fireEvent.click(screen.getByTestId("confirm-snow-external-comment"));
    expect((screen.getByTestId("submit-snow-update") as HTMLButtonElement).disabled).toBe(false);
  });

  it("exposes Salesforce Case & Send Notification on both Queue TrioEscalationBar and HuntHeaderBar", () => {
    const sampleAlert: AlertQueueItem = {
      id: "al-1",
      workspace_id: "default",
      source: "splunk_es",
      external_id: "es-1",
      title: "Suspicious Logon",
      severity: "high",
      status: "open",
      disposition: "none",
      assignee: "",
      tenant_id: "contoso",
      entities: ["192.0.2.55"],
      summary: "Summary",
      raw_json: {},
      occurred_at: "2026-12-11T18:00:00Z",
      updated_at: "2026-12-11T18:00:00Z",
      unread: true,
    };

    const { unmount } = render(
      <TrioEscalationBar
        alert={sampleAlert}
        provider={DEFAULT_BUILT_IN_PROVIDERS[0]}
        enabledIntegrations={["salesforce", "teams"]}
      />,
    );
    expect(screen.getByTestId("queue-escalate-and-close")).toBeTruthy();
    expect(screen.getByTestId("queue-send-notification")).toBeTruthy();
    unmount();

    render(
      <HuntHeaderBar
        sidebarOpen={true}
        tiledCount={1}
        layoutPreset="1"
        knowledgeOpen={false}
        pendingKnowledgeCount={0}
        showThinking={true}
        showTools={true}
        showMatchedFindings={true}
        lookback="-24h"
        stepsExpanded={false}
        onToggleSidebar={() => {}}
        onRenameThread={async () => {}}
        onOpenShareModal={() => {}}
        onToggleKnowledgePopover={() => {}}
        onApplyLayoutPreset={() => {}}
        onAddTilePane={() => {}}
        onToggleVisibility={() => {}}
        onLookbackChange={() => {}}
        onExpandSteps={() => {}}
        onCollapseSteps={() => {}}
        onOpenView={() => {}}
        onOpenDispatchNotification={() => {}}
        onOpenCreateSalesforceCase={() => {}}
      />,
    );
    fireEvent.click(screen.getByRole("button", { name: "Hunt Actions" }));
    expect(screen.getByTestId("hunt-send-notification")).toBeTruthy();
    expect(screen.getByTestId("hunt-create-salesforce-case")).toBeTruthy();
  });

  it("mounts structured editors in IntegrationsHub for salesforce, webhooks, and teams", async () => {
    const baseData: StructuredSettingsPayload = {
      active_profile: "default",
      target_profile: "default",
      profiles: ["default"],
      settings_path: "settings.json",
      encryption_summary: "aes-256-gcm-siv",
      settings: [],
      categories: [],
      user_credentials: [],
      enabled_integrations: ["salesforce", "webhooks", "teams"],
    };
    const commonProps = {
      data: baseData,
      draft: {},
      clearKeys: [],
      showSecrets: false,
      showTechnicalKeys: false,
      saving: false,
      allowLocked: true,
      healthCards: [],
      healthLoading: false,
      activeThemeId: "default",
      preferences: {
        minimize_to_tray: true,
        quit_on_close: false,
        desktop_notifications: true,
        timezone: "UTC",
        manual_analyst_id: "alice",
        show_thinking: true,
        show_tools: true,
        show_matched_findings: true,
        env_learning_enabled: false,
      },
      policy: {
        kill_switch_engaged: false,
        max_tool_steps: 10,
        learning_mode: "manual",
        env_tenant_fields: [],
        disabled_tools: [],
        max_identical_tool_calls: 2,
        max_same_tool_failures: 5,
      },
      branding: {
        app_title: "SOCLens",
        subtitle: "v4",
        logo_text: "SL",
        accent_color: "#22d3ee",
        banner_text: "",
        banner_tone: "info",
      },
      settings: {
        splunk_base_url: "",
        splunk_verify_ssl: true,
        splunk_ca_bundle: "",
        s1_base_url: "",
        s1_verify_ssl: true,
        rf_base_url: "",
        llm_provider: "ollama",
        llm_base_url: "",
        llm_model: "",
        copilot_transport: "graph",
        copilot_tenant_id: "",
        copilot_client_id: "",
        pam_provider: "vault",
        pam_url: "",
        pam_mount: "",
        custom_fields: {},
      },
      onSelectIntegration: () => {},
      onTestHealth: () => {},
      onChangeDraft: () => {},
      onClearKey: () => {},
      onSaveStructured: async () => {},
      onResetCategory: async () => {},
      onAppliedBootstrap: async () => {},
      onSelectTheme: () => {},
      onSaveDesktopPrefs: async () => {},
      onSettingsUpdated: async () => {},
      onNavigateNetworkPki: () => {},
      onStatus: () => {},
    };

    const { rerender } = render(<IntegrationsHub {...commonProps} selectedIntegrationId="salesforce" />);
    await screen.findByTestId("salesforce-instances-editor");

    rerender(<IntegrationsHub {...commonProps} selectedIntegrationId="webhooks" />);
    await screen.findByTestId("webhook-targets-rules-editor");

    rerender(<IntegrationsHub {...commonProps} selectedIntegrationId="teams" />);
    await screen.findByTestId("notification-test-bar-teams");
  });
});
