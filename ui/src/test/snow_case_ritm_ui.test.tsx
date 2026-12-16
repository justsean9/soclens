import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { buildTrioDevPreviewHandlers } from "../ipc/devPreviewTrio";
import { DEFAULT_BUILT_IN_PROVIDERS } from "../lib/alertProviders";
import { FALLBACK_TOOL_CATALOG } from "../lib/toolCatalog";
import type { AlertQueueItem } from "../types";
import { QueueCloseoutModal } from "../views/queue/QueueCloseoutModal";
import { TrioEscalationBar } from "../views/queue/TrioEscalationBar";

const mockInvoke = vi.fn();

vi.mock("@tauri-apps/api/core", () => ({
  invoke: (cmd: string, args?: unknown) => mockInvoke(cmd, args),
}));

vi.mock("@tauri-apps/api/event", () => ({
  listen: vi.fn(async () => () => {}),
}));

const NOW_ISO = "2026-12-06T22:00:00Z";

function makeSplunkAlert(): AlertQueueItem {
  return {
    id: "alert_es_9910",
    workspace_id: "ws_default",
    source: "splunk_es",
    external_id: "ES-NOTABLE-9910",
    title: "Encoded PowerShell Cradle Contacting C2 203.0.113.42",
    severity: "high",
    status: "in_progress",
    disposition: "undetermined",
    assignee: "alice",
    tenant_id: "acme-corp",
    entities: ["WS-FIN-042.example", "203.0.113.42"],
    summary: "winword.exe spawned powershell.exe -enc contacting 203.0.113.42.",
    raw_json: { rule_name: "Encoded PowerShell Cradle" },
    occurred_at: NOW_ISO,
    updated_at: NOW_ISO,
    unread: true,
    notes: [],
    ai_triage: {
      status: "ready",
      verdict: "true_positive",
      confidence: 95,
      executive_summary: "Confirmed macro-triggered PowerShell C2 cradle on WS-FIN-042.example",
      reasoning_steps: [],
      recommended_disposition: "true_positive",
      recommended_status: "closed",
      recommended_action_id: "close_true_positive",
      recommended_actions: ["close_true_positive"],
      draft_closeout_note: "Draft closeout note.",
      matched_memory_ids: [],
      similar_alert_ids: [],
      triaged_at: NOW_ISO,
    },
  };
}

function makeCheckPointAlert(): AlertQueueItem {
  return {
    ...makeSplunkAlert(),
    id: "alert_cp_3118",
    source: "checkpoint_harmony_email",
    external_id: "CP-EMAIL-3118",
    title: "[Restore Request] Quarterly Audit PDF from External CPA Partner",
    severity: "low",
    ai_triage: {
      status: "ready",
      verdict: "false_positive",
      confidence: 92,
      executive_summary: "Verified expected partner PDF email; safe to release",
      reasoning_steps: [],
      recommended_disposition: "false_positive",
      recommended_status: "closed",
      recommended_action_id: "restore",
      recommended_actions: ["restore"],
      draft_closeout_note: "Partner email verified clean.",
      matched_memory_ids: [],
      similar_alert_ids: [],
      triaged_at: NOW_ISO,
    },
  };
}

function installPreviewMock() {
  const preview = buildTrioDevPreviewHandlers();
  mockInvoke.mockImplementation(async (cmd: string, args?: Record<string, unknown>) => {
    const fn = preview[cmd];
    return fn ? fn(args ?? {}) : null;
  });
}

describe("ServiceNow CSM Case / RITM / Incident / SIR Live Hydration & One-Click Escalate+Close UI", () => {
  beforeEach(() => {
    mockInvoke.mockReset();
  });

  it("registers 88 read-only AI tools (including 4 SNOW, 10 Grafana, and 5 Salesforce tools) and escalate_case/escalate_ritm actions", () => {
    expect(FALLBACK_TOOL_CATALOG).toHaveLength(90);
    const names = new Set(FALLBACK_TOOL_CATALOG.map((t) => t.name));
    expect(names.size).toBe(90);
    expect(names.has("snow_lookup_contacts")).toBe(true);
    expect(names.has("snow_lookup_products")).toBe(true);
    expect(names.has("snow_list_catalog_items")).toBe(true);
    expect(names.has("snow_search_cases_ritms")).toBe(true);

    const snowProvider = DEFAULT_BUILT_IN_PROVIDERS.find((p) => p.id === "servicenow");
    expect(snowProvider).toBeTruthy();
    const actionIds = snowProvider?.actions.map((a) => a.id) ?? [];
    expect(actionIds).toContain("escalate_case");
    expect(actionIds).toContain("escalate_ritm");
    expect(actionIds).toContain("escalate_sir");
  });

  it("hydrates CSM Case pickers, re-hydrates Contacts on Account selection, cascades Subcategory, and executes one-click Escalate to SNOW & Close", async () => {
    const user = userEvent.setup();
    installPreviewMock();
    const alert = makeSplunkAlert();
    const appended: string[] = [];
    const mutated = vi.fn();

    render(
      <TrioEscalationBar
        alert={alert}
        enabledIntegrations={["servicenow"]}
        onAppendNote={(line) => appended.push(line)}
        onQueueMutated={mutated}
      />,
    );

    await user.click(screen.getByRole("button", { name: /Escalate & Close/i }));
    const dialog = await screen.findByRole("dialog");

    // Defaults to CSM Case tab and auto-hydrates live SNOW options
    expect(within(dialog).getByRole("tab", { name: /CSM Case/i })).toHaveAttribute("aria-selected", "true");
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("hydrate_servicenow_options", {
        table: "sn_customerservice_case",
      });
      expect(
        within(within(dialog).getByLabelText("ServiceNow Account")).getByRole("option", {
          name: /Acme Corporation/i,
        }),
      ).toBeInTheDocument();
    });

    // Source closeout checkbox is pre-checked with live closing note preview
    const closeCheckbox = within(dialog).getByRole("checkbox", {
      name: /Close alert in Splunk ES with closing note/i,
    });
    expect(closeCheckbox).toBeChecked();
    expect(within(dialog).getByTestId("snow-closing-note-preview")).toHaveTextContent(
      "Confirmed macro-triggered PowerShell C2 cradle on WS-FIN-042.example. Escalated via <CS NUMBER>",
    );

    // Selecting Account re-hydrates Contacts filtered by accountSysId
    await user.selectOptions(within(dialog).getByLabelText("ServiceNow Account"), "acct_acme");
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("hydrate_servicenow_options", {
        table: "sn_customerservice_case",
        accountSysId: "acct_acme",
      });
    });

    const contactSelect = within(dialog).getByLabelText("ServiceNow Contact");
    expect(within(contactSelect).getByRole("option", { name: /Jordan Doe/i })).toBeInTheDocument();
    expect(within(contactSelect).queryByRole("option", { name: /Hanna Lindholm/i })).toBeNull();

    // Select Contact, Product, CMDB CI, Assignment Group, Assigned To
    await user.selectOptions(contactSelect, "cnt_jdoe");
    await user.selectOptions(within(dialog).getByLabelText("ServiceNow Product"), "prod_splunk");
    await user.selectOptions(within(dialog).getByLabelText("ServiceNow CMDB CI"), "ci_ws_fin_042");
    await user.selectOptions(within(dialog).getByLabelText("ServiceNow Assignment Group"), "grp_soc_t2");
    await user.selectOptions(within(dialog).getByLabelText("ServiceNow Assigned To"), "usr_elena");

    // Category -> Subcategory cascading dependent filter
    await user.selectOptions(within(dialog).getByLabelText("ServiceNow Category"), "security");
    const subcatSelect = within(dialog).getByLabelText("ServiceNow Subcategory");
    expect(within(subcatSelect).getByRole("option", { name: "Malware / C2" })).toBeInTheDocument();
    expect(within(subcatSelect).queryByRole("option", { name: "Detection Tuning" })).toBeNull();
    await user.selectOptions(subcatSelect, "malware_c2");

    // Submit one-click Escalate & Close
    const submitBtn = within(dialog).getByRole("button", { name: /Create CSM Case & Close Splunk ES/i });
    expect(submitBtn).toBeEnabled();
    await user.click(submitBtn);

    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith(
        "escalate_to_servicenow_and_close_source",
        {
          input: expect.objectContaining({
            alert_id: "alert_es_9910",
            table: "sn_customerservice_case",
            account_sys_id: "acct_acme",
            contact_sys_id: "cnt_jdoe",
            product_sys_id: "prod_splunk",
            cmdb_ci_sys_id: "ci_ws_fin_042",
            assignment_group_sys_id: "grp_soc_t2",
            assigned_to_sys_id: "usr_elena",
            category: "security",
            subcategory: "malware_c2",
            close_source: true,
            source_action_id: "close_true_positive",
            source_status: "closed",
            source_disposition: "true_positive",
          }),
        },
      );
      expect(within(dialog).getByTestId("snow-escalate-result")).toHaveTextContent("CS004101");
      expect(within(dialog).getByTestId("snow-escalate-result")).toHaveTextContent("Splunk ES: Closed & Synced");
    });

    // Ensure caller_sys_id / requested_for_sys_id / cat_item_sys_id were omitted for CSM Case
    const submitCall = mockInvoke.mock.calls.find(([c]) => c === "escalate_to_servicenow_and_close_source");
    const submitInput = (submitCall?.[1] as { input?: Record<string, unknown> })?.input;
    expect(submitInput).not.toHaveProperty("caller_sys_id");
    expect(submitInput).not.toHaveProperty("requested_for_sys_id");
    expect(submitInput).not.toHaveProperty("cat_item_sys_id");

    expect(appended[0]).toBe(
      "Confirmed macro-triggered PowerShell C2 cradle on WS-FIN-042.example. Escalated via CS004101",
    );
    expect(mutated).toHaveBeenCalledTimes(1);
  });

  it("loads RITM catalog item dynamic variables, enforces mandatory variable gate, and displays RITM + parent REQ numbers", async () => {
    const user = userEvent.setup();
    installPreviewMock();
    const alert = makeSplunkAlert();

    render(<TrioEscalationBar alert={alert} enabledIntegrations={["servicenow"]} />);

    await user.click(screen.getByRole("button", { name: /Escalate & Close/i }));
    const dialog = await screen.findByRole("dialog");

    // Pre-checked by default for Escalate & Close; uncheck to leave source alert open
    const closeCheck = within(dialog).getByRole("checkbox", {
      name: /Close alert in Splunk ES with closing note/i,
    });
    expect(closeCheck).toBeChecked();
    await user.click(closeCheck);
    expect(closeCheck).not.toBeChecked();

    // Switch to RITM tab
    await user.click(within(dialog).getByRole("tab", { name: /RITM/i }));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("hydrate_servicenow_options", { table: "sc_req_item" });
    });

    // Select Catalog Item -> fetches variable schema dynamically
    await user.selectOptions(within(dialog).getByLabelText("ServiceNow Catalog Item"), "cat_host_iso");
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("get_servicenow_catalog_item", {
        catItemSysId: "cat_host_iso",
      });
      expect(within(dialog).getByLabelText("Target Hostname / IP")).toBeInTheDocument();
    });

    // Mandatory variable gate disables Create RITM until populated
    const createBtn = within(dialog).getByRole("button", { name: /^Create RITM$/i });
    expect(createBtn).toBeDisabled();

    await user.type(within(dialog).getByLabelText("Target Hostname / IP"), "WS-FIN-042.example");
    await user.selectOptions(within(dialog).getByLabelText("ServiceNow Requested For"), "cnt_jdoe");
    expect(createBtn).toBeEnabled();
    await user.click(createBtn);

    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith(
        "escalate_to_servicenow_and_close_source",
        {
          input: expect.objectContaining({
            alert_id: "alert_es_9910",
            table: "sc_req_item",
            requested_for_sys_id: "cnt_jdoe",
            cat_item_sys_id: "cat_host_iso",
            catalog_variables: {
              target_host: "WS-FIN-042.example",
              containment_action: "network_isolate",
              notify_owner: "true",
            },
            close_source: false,
          }),
        },
      );
      const banner = within(dialog).getByTestId("snow-escalate-result");
      expect(banner).toHaveTextContent("RITM004101");
      expect(banner).toHaveTextContent("Parent REQ004101");
    });

    // Omitting Catalog Item supports Direct Table API RITM creation
    await user.selectOptions(within(dialog).getByLabelText("ServiceNow Catalog Item"), "");
    expect(within(dialog).getByText("Direct Table API RITM")).toBeInTheDocument();
    expect(within(dialog).getByRole("button", { name: /^Create RITM$/i })).toBeEnabled();
  });

  it("enforces BOTH SecOps SIR confirmation AND destructive source action confirmation before allowing submit", async () => {
    const user = userEvent.setup();
    installPreviewMock();
    const alert = makeCheckPointAlert();

    render(<TrioEscalationBar alert={alert} enabledIntegrations={["servicenow"]} />);
    await user.click(screen.getByRole("button", { name: /Escalate & Close/i }));
    const dialog = await screen.findByRole("dialog");

    // Switch to SecOps SIR tab; Check Point recommended action is destructive 'restore'
    await user.click(within(dialog).getByRole("tab", { name: /SecOps SIR/i }));

    const submitBtn = within(dialog).getByRole("button", {
      name: /Create SecOps SIR & Close Check Point Harmony Email/i,
    });
    expect(submitBtn).toBeDisabled();

    // Checking only SIR confirmation still blocks submit due to destructive source action
    await user.click(
      within(dialog).getByRole("checkbox", {
        name: /I confirm escalating this alert to a ServiceNow SecOps SIR/i,
      }),
    );
    expect(submitBtn).toBeDisabled();

    // Checking destructive source action confirmation unlocks submit
    await user.click(
      within(dialog).getByRole("checkbox", {
        name: /I confirm executing .*Restore to Mailbox/i,
      }),
    );
    expect(submitBtn).toBeEnabled();
    await user.click(submitBtn);

    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith(
        "escalate_to_servicenow_and_close_source",
        {
          input: expect.objectContaining({
            alert_id: "alert_cp_3118",
            table: "sn_si_incident",
            close_source: true,
            source_action_id: "restore",
            confirmed_snow: true,
            confirmed_source: true,
          }),
        },
      );
      expect(within(dialog).getByTestId("snow-escalate-result")).toHaveTextContent("SIR004101");
    });
  });

  it("supports Refresh / Search SNOW hydration and renders OOTB fallback choices on hydration failure", async () => {
    const user = userEvent.setup();
    mockInvoke.mockImplementation(async (cmd: string) => {
      if (cmd === "hydrate_servicenow_options") {
        return {
          ok: false,
          table: "sn_customerservice_case",
          accounts: [],
          contacts: [],
          products: [],
          groups: [],
          assignees: [],
          cis: [],
          catalog_items: [],
          choices: {},
          warnings: ["Using OOTB choices while ServiceNow is unreachable."],
          message: "ServiceNow instance not configured",
        };
      }
      return null;
    });

    render(
      <QueueCloseoutModal
        open
        targets={[makeSplunkAlert()]}
        providers={DEFAULT_BUILT_IN_PROVIDERS}
        messages={[]}
        enabledIntegrations={["servicenow"]}
        onOpenChange={() => {}}
        onConfirmCloseout={async () => {}}
      />,
    );

    await user.click(screen.getByRole("button", { name: /Escalate & Close/i }));
    const dialogs = await screen.findAllByRole("dialog");
    const snowDialog = dialogs[dialogs.length - 1];

    await waitFor(() => {
      expect(within(snowDialog).getByText(/ServiceNow instance not configured/i)).toBeInTheDocument();
    });

    // OOTB fallback categories and 1-5 urgency/impact remain usable
    expect(within(snowDialog).getByRole("option", { name: "Product" })).toBeInTheDocument();
    expect(within(snowDialog).getByRole("option", { name: "5 - Planning" })).toBeInTheDocument();

    // Refresh / Search SNOW forwards search query
    await user.type(within(snowDialog).getByLabelText("Search ServiceNow Records"), "acme");
    await user.click(within(snowDialog).getByRole("button", { name: /Refresh \/ Search SNOW/i }));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("hydrate_servicenow_options", {
        table: "sn_customerservice_case",
        query: "acme",
      });
    });
  });

  it.each([
    {
      label: "MISP with disposition=false_positive",
      source: "misp",
      alertId: "alert_misp_1",
      safeAction: "add_sighting",
      fieldLabel: "Source Portal Closeout Disposition",
      triggerValue: "false_positive",
      expectedField: "sourceDisposition",
    },
    {
      label: "Wiz with status=rejected",
      source: "wiz",
      alertId: "alert_wiz_1",
      safeAction: "mark_in_progress",
      fieldLabel: "Source Portal Closeout Status",
      triggerValue: "rejected",
      expectedField: "sourceStatus",
    },
    {
      label: "Check Point Harmony Email with disposition=false_positive",
      source: "checkpoint_harmony_email",
      alertId: "alert_cp_fp_1",
      safeAction: "close_malicious_keep_quarantined",
      fieldLabel: "Source Portal Closeout Disposition",
      triggerValue: "false_positive",
      expectedField: "sourceDisposition",
    },
  ])(
    "enforces explicit source confirmation gate for $label even when safe action is chosen (HIGH #4)",
    async ({ source, alertId, safeAction, fieldLabel, triggerValue, expectedField }) => {
      const user = userEvent.setup();
      installPreviewMock();
      const alert: AlertQueueItem = {
        ...makeSplunkAlert(),
        id: alertId,
        source,
        external_id: alertId.toUpperCase(),
        ai_triage: {
          ...makeSplunkAlert().ai_triage!,
          recommended_action_id: safeAction,
          recommended_status: "closed",
          recommended_disposition: "true_positive",
        },
      };

      render(<TrioEscalationBar alert={alert} enabledIntegrations={["servicenow"]} />);
      await user.click(screen.getByRole("button", { name: /Escalate & Close/i }));
      const dialog = await screen.findByRole("dialog");

      // Select safe action explicitly, then independently change disposition/status to trigger gate
      await user.selectOptions(within(dialog).getByLabelText("Source Portal Closeout Action"), safeAction);
      const submitBtn = within(dialog).getByRole("button", { name: /Create CSM Case & Close/i });
      expect(submitBtn).toBeEnabled();

      await user.selectOptions(within(dialog).getByLabelText(fieldLabel), triggerValue);
      expect(submitBtn).toBeDisabled();

      const confirmBox = within(dialog).getByRole("checkbox", { name: /I confirm executing/i });
      expect(confirmBox).not.toBeChecked();
      await user.click(confirmBox);
      expect(submitBtn).toBeEnabled();
      await user.click(submitBtn);

      await waitFor(() => {
        const snakeExpectedField = expectedField === "sourceStatus" ? "source_status" : "source_disposition";
        expect(mockInvoke).toHaveBeenCalledWith(
          "escalate_to_servicenow_and_close_source",
          {
            input: expect.objectContaining({
              alert_id: alertId,
              source_action_id: safeAction,
              [snakeExpectedField]: triggerValue,
              close_source: true,
              confirmed_source: true,
            }),
          },
        );
        expect(within(dialog).getByTestId("snow-escalate-result")).toHaveTextContent("CS004101");
      });
    },
  );

  it("enforces fail-closed SIR & source confirmation gates in devPreviewTrio without incrementing ticket counter (LOW #9)", () => {
    const sourceMap: Record<string, string> = {
      a_misp: "misp",
      a_wiz: "wiz",
      a_cp: "checkpoint_harmony_email",
      a_splunk: "splunk_es",
    };
    const handlers = buildTrioDevPreviewHandlers({
      getAlertSource: (id) => sourceMap[id],
    });

    const deniedCalls = [
      { alertId: "a_splunk", table: "sn_si_incident", shortDescription: "SIR", description: "N", closeSource: false },
      { alertId: "a_misp", table: "sn_customerservice_case", shortDescription: "M", description: "N", closeSource: true, sourceActionId: "add_sighting", sourceDisposition: "false_positive" },
      { alertId: "a_wiz", table: "sn_customerservice_case", shortDescription: "W", description: "N", closeSource: true, sourceActionId: "mark_in_progress", sourceStatus: "rejected" },
      { alertId: "a_cp", table: "sn_customerservice_case", shortDescription: "C", description: "N", closeSource: true, sourceActionId: "close_malicious_keep_quarantined", sourceDisposition: "false_positive" },
    ];
    for (const payload of deniedCalls) {
      const denied = handlers.escalate_to_servicenow_and_close_source(payload) as {
        ok: boolean; snow_ok: boolean; snow_number: string; message: string;
      };
      expect(denied.ok).toBe(false);
      expect(denied.snow_ok).toBe(false);
      expect(denied.snow_number).toBe("");
      expect(denied.message).toMatch(/confirmation/i);
    }

    // First valid call MUST receive CS004101 — proving denied calls never incremented snowCounter
    const caseOk = handlers.escalate_to_servicenow_and_close_source({
      alertId: "a_splunk",
      table: "sn_customerservice_case",
      shortDescription: "Case test",
      description: "Details",
      aiDescription: "Verified C2 beacon on workstation.",
      closeSource: true,
    }) as { ok: boolean; snow_number: string; closing_note: string; source_closed: boolean };
    expect(caseOk.ok).toBe(true);
    expect(caseOk.snow_number).toBe("CS004101");
    expect(caseOk.closing_note).toBe("Verified C2 beacon on workstation. Escalated via CS004101");
    expect(caseOk.source_closed).toBe(true);

    // Confirmed MISP false_positive succeeds with next sequential number CS004102
    const mispConfirmed = handlers.escalate_to_servicenow_and_close_source({
      alertId: "a_misp",
      table: "sn_customerservice_case",
      shortDescription: "MISP FP",
      description: "Details",
      closeSource: true,
      sourceActionId: "add_sighting",
      sourceDisposition: "false_positive",
      confirmedSource: true,
    }) as { ok: boolean; snow_number: string; source_closed: boolean };
    expect(mispConfirmed.ok).toBe(true);
    expect(mispConfirmed.snow_number).toBe("CS004102");
    expect(mispConfirmed.source_closed).toBe(true);
  });
});
