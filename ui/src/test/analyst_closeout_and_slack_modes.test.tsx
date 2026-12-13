import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { SendNotificationModal } from "../components/dispatch/SendNotificationModal";
import { DEFAULT_BUILT_IN_PROVIDERS } from "../lib/alertProviders";
import type { AlertQueueItem, StructuredSettingsPayload } from "../types";
import { QueueActionDock } from "../views/queue/QueueActionDock";
import { SlackSettingsSection } from "../views/settings/SlackSettingsSection";

const mockInvoke = vi.fn();

function installTauriInvoke(handler?: (cmd: string, args?: Record<string, unknown>) => unknown) {
  mockInvoke.mockReset();
  mockInvoke.mockImplementation(async (cmd: string, args?: Record<string, unknown>) => {
    if (handler) {
      const res = handler(cmd, args);
      if (res !== undefined) return res;
    }
    if (cmd === "list_salesforce_instances") {
      return [
        {
          id: "primary",
          name: "SOC Service Cloud",
          api_url: "https://sf.example.com",
          login_url: "https://login.salesforce.example",
          web_base_url: "https://sf.lightning.example",
          api_version: "v61.0",
          auth_mode: "bearer_token",
          client_id: "cid",
          username: "soc@example.com",
          enabled: true,
          has_client_secret: false,
          has_password: false,
          has_refresh_token: false,
          has_access_token: true,
          secret_source: "vault",
        },
      ];
    }
    if (cmd === "get_salesforce_hydrated_reference_data") {
      return {
        instance_id: "primary",
        accounts: [{ id: "001A", name: "Acme Corp", account_type: "Customer", industry: "Tech", account_number: "A1", website: "" }],
        contacts: [{ id: "003A", name: "Jordan Doe", email: "jdoe@acme.example", account_id: "001A", title: "CISO" }],
        users: [{ id: "005A", name: "Alice SOC", email: "alice@soc.example", username: "alice", is_active: true }],
        queues: [],
        picklists: { priority: [{ value: "High", label: "High", active: true, default_value: true }], status: [], case_type: [], origin: [] },
        warnings: [],
        hydrated_at: "2026-12-12T22:00:00Z",
      };
    }
    if (cmd === "list_webhook_targets") return [];
    if (cmd === "list_xmatters_recipients") return { ok: true, recipients: [], message: "ok" };
    if (cmd === "list_slack_channels") {
      return {
        ok: true,
        channels: [{ id: "C01SOC", name: "soc-escalations", is_private: false }],
        message: "ok",
      };
    }
    return null;
  });

  Object.defineProperty(window, "__TAURI_INTERNALS__", {
    configurable: true,
    writable: true,
    value: { invoke: mockInvoke },
  });
}

function makeAlert(): AlertQueueItem {
  return {
    id: "al_story_1",
    workspace_id: "default",
    source: "splunk_es",
    source_label: "Splunk ES",
    external_id: "ES-NOTABLE-4712",
    title: "Suspicious Encoded PowerShell Execution",
    severity: "high",
    status: "new",
    disposition: "undetermined",
    assignee: "",
    tenant_id: "4712",
    entities: ["198.51.100.77", "lucas.meyer"],
    summary: "Detected encoded PowerShell reaching external IP.",
    raw_json: {},
    occurred_at: "2026-12-12T21:00:00Z",
    updated_at: "2026-12-12T21:00:00Z",
    unread: true,
  };
}

describe("Analyst-First Action Dock, Multi-Ticketing Escalate & Close, and Adaptive Slack Modes", () => {
  beforeEach(() => {
    installTauriInvoke();
  });

  afterEach(() => {
    delete (window as unknown as Record<string, unknown>).__TAURI_INTERNALS__;
  });

  it("gates Escalate & Close and Send Notification strictly by enabled integrations", () => {
    const alert = makeAlert();
    const provider = DEFAULT_BUILT_IN_PROVIDERS[0];

    // 1. No ticketing or notification integrations enabled -> neither action spot renders
    const { rerender } = render(
      <QueueActionDock
        alert={alert}
        provider={provider}
        closeoutNote=""
        onAppendNote={() => {}}
        enabledIntegrations={["splunk"]}
        onOpenCloseoutDialog={() => {}}
        onOpenAiChat={() => {}}
      />,
    );
    expect(screen.getByTestId("dock-close-out-btn")).toBeInTheDocument();
    expect(screen.getByTestId("dock-add-note-btn")).toBeInTheDocument();
    expect(screen.getByTestId("dock-ai-chat-btn")).toHaveTextContent("AI Chat");
    expect(screen.queryByTestId("dock-escalate-close-btn")).toBeNull();
    expect(screen.queryByTestId("dock-send-notification-btn")).toBeNull();

    // 2. Only Salesforce enabled -> Escalate & Close renders (SFDC), Send Notification does NOT
    rerender(
      <QueueActionDock
        alert={alert}
        provider={provider}
        closeoutNote=""
        onAppendNote={() => {}}
        enabledIntegrations={["salesforce"]}
        onOpenCloseoutDialog={() => {}}
        onOpenAiChat={() => {}}
      />,
    );
    expect(screen.getByTestId("dock-escalate-close-btn")).toHaveTextContent("SFDC");
    expect(screen.queryByTestId("dock-send-notification-btn")).toBeNull();

    // 3. Only Slack enabled -> Send Notification renders, Escalate & Close does NOT
    rerender(
      <QueueActionDock
        alert={alert}
        provider={provider}
        closeoutNote=""
        onAppendNote={() => {}}
        enabledIntegrations={["slack"]}
        onOpenCloseoutDialog={() => {}}
        onOpenAiChat={() => {}}
      />,
    );
    expect(screen.queryByTestId("dock-escalate-close-btn")).toBeNull();
    expect(screen.getByTestId("dock-send-notification-btn")).toBeInTheDocument();
  });

  it("supports multi-ticketing Escalate & Close switcher (SNOW + Salesforce) and executes Salesforce escalate & close", async () => {
    const user = userEvent.setup();
    installTauriInvoke((cmd) => {
      if (cmd === "escalate_to_salesforce_and_close_source") {
        return {
          ok: true,
          salesforce_ok: true,
          case_id: "500000000000888AAA",
          case_url: "https://sf.lightning.example/500000000000888AAA",
          instance_id: "primary",
          closing_note: "Confirmed C2. Escalated via SF Case 500000000000888AAA",
          source_closed: true,
          source_synced: true,
          source_message: "Closed in Splunk ES",
          message: "Created Salesforce Case 500000000000888AAA.",
        };
      }
      if (cmd === "hydrate_servicenow_options") {
        return {
          ok: true,
          table: "sn_customerservice_case",
          accounts: [],
          contacts: [],
          products: [],
          groups: [],
          assignees: [],
          cis: [],
          catalog_items: [],
          choices: {},
          warnings: [],
          message: "ok",
        };
      }
      return undefined;
    });

    const alert = makeAlert();
    const provider = DEFAULT_BUILT_IN_PROVIDERS[0];

    render(
      <QueueActionDock
        alert={alert}
        provider={provider}
        closeoutNote="Confirmed PowerShell C2 cradle."
        onAppendNote={() => {}}
        enabledIntegrations={["servicenow", "salesforce"]}
        onOpenCloseoutDialog={() => {}}
        onOpenAiChat={() => {}}
      />,
    );

    await user.click(screen.getByTestId("dock-escalate-close-btn"));
    const dialog = await screen.findByTestId("ticket-escalate-dialog");

    // Both ServiceNow and Salesforce tabs appear
    expect(within(dialog).getByRole("tab", { name: "ServiceNow" })).toBeInTheDocument();
    const sfTab = within(dialog).getByRole("tab", { name: "Salesforce" });
    expect(sfTab).toBeInTheDocument();

    // Switch to Salesforce and execute Escalate & Close
    await user.click(sfTab);
    await screen.findByTestId("salesforce-escalate-pane");

    const submitSf = within(dialog).getByTestId("submit-salesforce-escalate");
    expect(submitSf).toBeDisabled();
    await user.click(within(dialog).getByTestId("confirm-create-salesforce-case"));
    expect(submitSf).toBeEnabled();
    await user.click(submitSf);

    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith(
        "escalate_to_salesforce_and_close_source",
        expect.objectContaining({
          input: expect.objectContaining({
            alert_id: "al_story_1",
            close_source: true,
            confirmed_salesforce: true,
          }),
        }),
        undefined,
      );
      expect(within(dialog).getByTestId("salesforce-escalate-result")).toHaveTextContent("500000000000888AAA");
    });
  });

  it("adapts SendNotificationModal Slack UI dynamically for Webhook-only vs Bot-only vs Both", async () => {
    const user = userEvent.setup();
    installTauriInvoke((cmd) => {
      if (cmd === "list_notification_targets") {
        return {
          ok: true,
          targets: [
            {
              id: "default",
              name: "Slack (Default)",
              platform: "slack",
              delivery_mode: "incoming_webhook",
              configured: true,
              enabled: true,
              has_webhook: true,
              has_bot_token: false,
            },
          ],
          message: "ok",
        };
      }
      if (cmd === "send_slack_notification") {
        return {
          ok: true,
          platform: "slack",
          target_id: "default",
          delivery_mode: "incoming_webhook",
          message_id: "",
          status_code: 200,
          message: "Delivered via incoming_webhook",
        };
      }
      return undefined;
    });

    const seed = {
      eventKey: "al_story_1",
      source: "splunk_es",
      tenant: "4712",
      severity: "high",
      status: "new",
      verdict: "true_positive",
      title: "Encoded PowerShell",
      summary: "Confirmed malicious.",
      entities: ["198.51.100.77"],
    };

    // 1. Webhook-only: hides Bot: Channel & War Room, dispatches with prefer_webhook: true
    const { rerender } = render(
      <SendNotificationModal
        open={true}
        onOpenChange={() => {}}
        seed={seed}
        enabledIntegrations={["slack"]}
        configuredSecrets={["slack_webhook_url"]}
      />,
    );

    const modal = await screen.findByTestId("send-notification-modal");
    await waitFor(() => {
      expect(within(modal).getByTestId("slack-notification-pane")).toBeInTheDocument();
    });
    expect(within(modal).queryByRole("button", { name: /Bot: Channel/i })).toBeNull();
    expect(within(modal).queryByRole("button", { name: /War Room/i })).toBeNull();
    expect(within(modal).queryByTestId("notify-tab-teams")).toBeNull();

    await user.click(within(modal).getByTestId("confirm-send-notification"));
    await user.click(within(modal).getByTestId("submit-send-notification"));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith(
        "send_slack_notification",
        expect.objectContaining({
          request: expect.objectContaining({ prefer_webhook: true }),
          confirmed: true,
        }),
        undefined,
      );
    });

    // 2. Both Webhook & Bot configured -> shows mode switcher (Webhook / Bot: Channel / War Room)
    installTauriInvoke((cmd) => {
      if (cmd === "list_notification_targets") {
        return {
          ok: true,
          targets: [
            {
              id: "default",
              name: "Slack (Default)",
              platform: "slack",
              delivery_mode: "incoming_webhook",
              configured: true,
              enabled: true,
              has_webhook: true,
              has_bot_token: true,
            },
          ],
          message: "ok",
        };
      }
      return undefined;
    });

    rerender(
      <SendNotificationModal
        open={false}
        onOpenChange={() => {}}
        seed={seed}
        enabledIntegrations={["slack"]}
        configuredSecrets={["slack_webhook_url", "slack_bot_token"]}
      />,
    );
    rerender(
      <SendNotificationModal
        open={true}
        onOpenChange={() => {}}
        seed={seed}
        enabledIntegrations={["slack"]}
        configuredSecrets={["slack_webhook_url", "slack_bot_token"]}
      />,
    );

    const modal2 = await screen.findByTestId("send-notification-modal");
    await waitFor(() => {
      expect(within(modal2).getByRole("button", { name: /Bot: Channel/i })).toBeInTheDocument();
      expect(within(modal2).getByRole("button", { name: /War Room/i })).toBeInTheDocument();
    });
  });

  it("adapts SlackSettingsSection between Incoming Webhook default and Bot API alternative", async () => {
    const user = userEvent.setup();
    const onChangeDraft = vi.fn();
    const data: StructuredSettingsPayload = {
      active_profile: "default",
      target_profile: "default",
      profiles: ["default"],
      settings_path: "local",
      encryption_summary: "AES-256-GCM-SIV",
      migrated_from_legacy: false,
      categories: [{ id: "slack", label: "Slack" }],
      settings: [
        {
          key: "slack_delivery_mode",
          category: "slack",
          label: "Slack Delivery Mode",
          value: "incoming_webhook",
          secret: false,
          configured: true,
          source: "default",
          value_type: "choice",
          description: "Delivery mode",
          choices: ["incoming_webhook", "bot_api"],
          scope: "workspace",
          privileged: false,
        },
        {
          key: "slack_webhook_url",
          category: "slack",
          label: "Slack Incoming Webhook URL",
          value: "********",
          secret: true,
          configured: true,
          source: "vault",
          value_type: "secret",
          description: "Webhook URL",
          choices: [],
          scope: "workspace",
          privileged: false,
        },
        {
          key: "slack_bot_token",
          category: "slack",
          label: "Slack Bot User OAuth Token (Alternative)",
          value: "",
          secret: true,
          configured: false,
          source: "default",
          value_type: "secret",
          description: "Bot token",
          choices: [],
          scope: "workspace",
          privileged: false,
        },
      ],
    };

    render(
      <SlackSettingsSection
        data={data}
        draft={{}}
        clearKeys={[]}
        showSecrets={false}
        showTechnicalKeys={false}
        allowLocked={true}
        healthCards={[]}
        onChangeDraft={onChangeDraft}
        onClearKey={() => {}}
      />,
    );

    const sec = screen.getByTestId("slack-settings-section");
    expect(within(sec).getByText("Webhook Configured")).toBeInTheDocument();
    expect(within(sec).getByText("No Bot Token")).toBeInTheDocument();
    expect(within(sec).getByRole("radio", { name: /Incoming Webhook/i })).toHaveAttribute("aria-checked", "true");

    await user.click(within(sec).getByRole("radio", { name: /Slack Bot API/i }));
    expect(onChangeDraft).toHaveBeenCalledWith("slack_delivery_mode", "bot_api");
  });
});
