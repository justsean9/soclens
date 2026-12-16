import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { notificationsApi } from "../ipc/notificationsApi";
import { ticketingApi } from "../ipc/ticketingApi";

describe("Tauri v2 IPC Contract: Ticketing & Notifications", () => {
  const invokeSpy = vi.fn();

  beforeEach(() => {
    invokeSpy.mockReset();
    invokeSpy.mockResolvedValue({});
    Object.defineProperty(window, "__TAURI_INTERNALS__", {
      configurable: true,
      writable: true,
      value: { invoke: invokeSpy },
    });
  });

  afterEach(() => {
    delete (window as unknown as Record<string, unknown>).__TAURI_INTERNALS__;
  });

  it("invokes all 6 standalone ServiceNow commands with exact arg keys", async () => {
    await ticketingApi.servicenowSearchRecords({
      table: "sn_customerservice_case",
      query: "short_descriptionLIKEPowerShell",
      limit: 25,
    });
    await ticketingApi.servicenowGetRecord("CS0041920", "sn_customerservice_case");
    await ticketingApi.servicenowCreateRecord({
      table: "sn_customerservice_case",
      short_description: "Test case",
      description: "Details",
      confirmed_snow: true,
    });
    await ticketingApi.servicenowUpdateRecord({
      table: "sn_customerservice_case",
      sys_id: "sys_1",
      state: "2",
      work_notes: "Investigating",
      confirmed_snow: true,
    });
    await ticketingApi.servicenowAssignToMe("sys_1", "sn_customerservice_case");
    await ticketingApi.servicenowRefreshHydrationCache("sn_customerservice_case");

    expect(invokeSpy.mock.calls.map((c) => c[0])).toEqual([
      "servicenow_search_records",
      "servicenow_get_record",
      "servicenow_create_record",
      "servicenow_update_record",
      "servicenow_assign_to_me",
      "servicenow_refresh_hydration_cache",
    ]);
    expect(invokeSpy.mock.calls[1][1]).toEqual({
      table: "sn_customerservice_case",
      sysIdOrNumber: "CS0041920",
    });
    expect(invokeSpy.mock.calls[4][1]).toEqual({
      table: "sn_customerservice_case",
      sysId: "sys_1",
    });
  });

  it("invokes all 12 Salesforce Service Cloud commands with exact arg keys", async () => {
    await ticketingApi.listSalesforceInstances();
    await ticketingApi.saveSalesforceInstances({
      profile: "default",
      instances: [
        {
          id: "primary",
          name: "Primary SF",
          api_url: "https://sf.example.com",
          login_url: "https://login.salesforce.example",
          web_base_url: "https://sf.lightning.example",
          api_version: "v61.0",
          auth_mode: "oauth2_client_credentials",
          client_id: "cid",
          username: "",
          enabled: true,
        },
      ],
    });
    await ticketingApi.testSalesforceConnection("primary");
    await ticketingApi.hydrateSalesforceReferenceData("primary", 100);
    await ticketingApi.getSalesforceHydratedReferenceData("primary");
    await ticketingApi.searchSalesforceCases({ status: "Working", limit: 20 }, "primary");
    await ticketingApi.getSalesforceCase("500000000000001AAA", "primary");
    await ticketingApi.createSalesforceCase({
      instanceId: "primary",
      request: { subject: "Test", description: "Body" },
      confirmed: true,
    });
    await ticketingApi.updateSalesforceCase({
      instanceId: "primary",
      caseId: "500000000000001AAA",
      request: { status: "Closed" },
      confirmed: true,
    });
    await ticketingApi.assignSalesforceCase({
      instanceId: "primary",
      caseId: "500000000000001AAA",
      assignToMe: true,
      confirmed: true,
    });
    await ticketingApi.addSalesforceCaseComment({
      instanceId: "primary",
      request: { case_id: "500000000000001AAA", comment_body: "Note", is_published: false },
      confirmed: true,
      publishedConfirmed: false,
    });
    await ticketingApi.escalateToSalesforceAndCloseSource({
      alert_id: "al-1",
      subject: "Test SF Escalate",
      description: "Body",
      close_source: true,
      confirmed_salesforce: true,
      confirmed_source: true,
    });

    expect(invokeSpy.mock.calls.map((c) => c[0])).toEqual([
      "list_salesforce_instances",
      "save_salesforce_instances",
      "test_salesforce_connection",
      "hydrate_salesforce_reference_data",
      "get_salesforce_hydrated_reference_data",
      "search_salesforce_cases",
      "get_salesforce_case",
      "create_salesforce_case",
      "update_salesforce_case",
      "assign_salesforce_case",
      "add_salesforce_case_comment",
      "escalate_to_salesforce_and_close_source",
    ]);
    expect(invokeSpy).toHaveBeenCalledWith(
      "create_salesforce_case",
      expect.objectContaining({
        instanceId: "primary",
        confirmed: true,
        request: expect.objectContaining({ subject: "Test", description: "Body" }),
      }),
      undefined,
    );
    expect(invokeSpy).toHaveBeenCalledWith(
      "update_salesforce_case",
      expect.objectContaining({
        instanceId: "primary",
        caseId: "500000000000001AAA",
        confirmed: true,
      }),
      undefined,
    );
    expect(invokeSpy).toHaveBeenCalledWith(
      "add_salesforce_case_comment",
      expect.objectContaining({
        instanceId: "primary",
        confirmed: true,
        publishedConfirmed: false,
      }),
      undefined,
    );
    expect(invokeSpy).toHaveBeenCalledWith(
      "escalate_to_salesforce_and_close_source",
      expect.objectContaining({
        input: expect.objectContaining({
          alert_id: "al-1",
          close_source: true,
          confirmed_salesforce: true,
          confirmed_source: true,
        }),
      }),
      undefined,
    );
  });

  it("invokes all 13 Slack, Teams, Webhooks, Routing Rules, and xMatters commands", async () => {
    await notificationsApi.listNotificationTargets();
    await notificationsApi.sendSlackNotification(
      {
        title: "Alert",
        severity: "high",
        source: "splunk_es",
        tenant: "contoso",
        status: "open",
        verdict: "suspicious",
        summary: "Summary",
        entities: ["192.0.2.10"],
      },
      true,
    );
    await notificationsApi.sendTeamsNotification(
      {
        title: "Alert",
        severity: "high",
        source: "splunk_es",
        tenant: "contoso",
        status: "open",
        verdict: "suspicious",
        summary: "Summary",
        entities: ["192.0.2.10"],
      },
      true,
    );
    await notificationsApi.sendTestNotification({
      platform: "teams",
      targetId: "primary",
      confirmed: true,
    });
    await notificationsApi.evaluateNotificationRouting({
      alert_id: "a1",
      fingerprint: "fp1",
      source: "splunk_es",
      tenant: "contoso",
      severity: "critical",
      verdict: "true_positive",
    });
    await notificationsApi.listWebhookTargets();
    await notificationsApi.saveWebhookTargets({ profile: "default", targets: [] });
    await notificationsApi.listNotificationRules();
    await notificationsApi.saveNotificationRules("default", []);
    await notificationsApi.testWebhookTarget("soar-relay", true);
    await notificationsApi.sendWebhookNotification({
      targetId: "soar-relay",
      context: {
        event_key: "evt_1",
        source: "splunk_es",
        tenant: "contoso",
        severity: "high",
        title: "Test",
        entities: [],
        summary: "Summary",
        analyst: "alice",
        deep_link: "",
        recipients: [],
      },
      confirmed: true,
    });
    await notificationsApi.evaluateNotificationRules(
      {
        event_key: "evt_1",
        source: "splunk_es",
        tenant: "contoso",
        severity: "high",
        title: "Test",
        entities: [],
        summary: "Summary",
        analyst: "alice",
        deep_link: "",
        recipients: [],
      },
      true,
    );
    await notificationsApi.listXMattersRecipients("soc");

    expect(invokeSpy.mock.calls.map((c) => c[0])).toEqual([
      "list_notification_targets",
      "send_slack_notification",
      "send_teams_notification",
      "send_test_notification",
      "evaluate_notification_routing",
      "list_webhook_targets",
      "save_webhook_targets",
      "list_notification_rules",
      "save_notification_rules",
      "test_webhook_target",
      "send_webhook_notification",
      "evaluate_notification_rules",
      "list_xmatters_recipients",
    ]);
    expect(invokeSpy).toHaveBeenCalledWith(
      "send_slack_notification",
      expect.objectContaining({ confirmed: true, request: expect.objectContaining({ title: "Alert" }) }),
      undefined,
    );
    expect(invokeSpy).toHaveBeenCalledWith(
      "send_test_notification",
      expect.objectContaining({ platform: "teams", targetId: "primary", confirmed: true }),
      undefined,
    );
    expect(invokeSpy).toHaveBeenCalledWith(
      "send_webhook_notification",
      expect.objectContaining({ targetId: "soar-relay", confirmed: true }),
      undefined,
    );
    expect(invokeSpy).toHaveBeenCalledWith(
      "save_notification_rules",
      expect.objectContaining({ profile: "default", rules: [] }),
      undefined,
    );
  });
});
