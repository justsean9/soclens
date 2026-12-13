import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { render, screen, cleanup } from "@testing-library/react";
import axe from "axe-core";
import { SalesforceInstancesEditor } from "../views/settings/SalesforceInstancesEditor";
import { WebhookTargetsAndRulesEditor } from "../views/settings/WebhookTargetsAndRulesEditor";
import { SalesforceCaseDialog } from "../components/dispatch/SalesforceCaseDialog";
import { CaseDetailDrawer } from "../views/tools/CaseDetailDrawer";

const mockInvoke = vi.fn();

vi.mock("@tauri-apps/api/core", () => ({
  invoke: (...args: unknown[]) => mockInvoke(...args),
}));

async function expectNoCriticalOrSeriousA11yViolations(container: HTMLElement) {
  const results = await axe.run(container, {
    rules: {
      // jsdom does not compute CSS color contrast
      "color-contrast": { enabled: false },
    },
  });
  const severe = results.violations.filter(
    (v) => v.impact === "critical" || v.impact === "serious",
  );
  expect(
    severe.map((v) => `${v.id}: ${v.help} (${v.nodes.length} nodes)`),
  ).toEqual([]);
}

describe("Untested modals & editors + axe-core accessibility audits", () => {
  beforeEach(() => {
    mockInvoke.mockImplementation(async (cmd: string) => {
      if (cmd === "list_salesforce_instances") {
        return [
          {
            id: "sf_prod",
            name: "SF Prod",
            base_url: "https://sf.sim-corp.test",
            auth_mode: "client_credentials",
            api_version: "v60.0",
            enabled: true,
            username: "",
            client_id: "cid",
            has_client_secret: true,
            has_password: false,
            has_security_token: false,
            has_access_token: false,
          },
        ];
      }
      if (cmd === "list_webhook_targets") {
        return [
          {
            id: "wh_soc",
            name: "SOC Webhook",
            url: "https://hooks.sim-corp.test/soc",
            method: "POST",
            enabled: true,
            has_auth_header: false,
            has_hmac_secret: false,
          },
        ];
      }
      if (cmd === "list_notification_rules") return [];
      if (cmd === "get_salesforce_hydrated_reference_data") {
        return { accounts: [], contacts: [], owners: [], priorities: ["High"], statuses: ["New"], origins: ["SOC"] };
      }
      return null;
    });
  });

  afterEach(() => {
    cleanup();
    vi.clearAllMocks();
  });

  it("SalesforceInstancesEditor passes axe-core critical/serious checks", async () => {
    const { container } = render(
      <SalesforceInstancesEditor
        targetProfile="default"
        onAppliedBootstrap={vi.fn()}
        onStatus={vi.fn()}
      />,
    );
    await screen.findByTestId("salesforce-instances-editor");
    await expectNoCriticalOrSeriousA11yViolations(container);
  });

  it("WebhookTargetsAndRulesEditor passes axe-core critical/serious checks", async () => {
    const { container } = render(
      <WebhookTargetsAndRulesEditor
        targetProfile="default"
        onAppliedBootstrap={vi.fn()}
        onStatus={vi.fn()}
      />,
    );
    await screen.findByTestId("webhook-targets-rules-editor");
    await expectNoCriticalOrSeriousA11yViolations(container);
  });

  it("SalesforceCaseDialog passes axe-core critical/serious checks when open", async () => {
    render(
      <SalesforceCaseDialog
        open={true}
        onOpenChange={vi.fn()}
        defaultSubject="Test Case"
        defaultDescription="Investigating suspicious login"
        onCreated={vi.fn()}
      />,
    );
    const dialog = await screen.findByTestId("salesforce-case-dialog");
    await expectNoCriticalOrSeriousA11yViolations(dialog);
  });

  it("CaseDetailDrawer passes axe-core critical/serious checks", async () => {
    const { container } = render(
      <CaseDetailDrawer
        provider="salesforce"
        snowTable="incident"
        snowDetail={null}
        sfInstanceId="sf_prod"
        sfDetail={{
          case: {
            id: "5001",
            case_number: "0001001",
            subject: "Alert Escalation",
            description: "Investigating host",
            status: "New",
            priority: "High",
            origin: "SOC",
            case_type: "Incident",
            reason: "Security",
            owner_id: "0051",
            owner_name: "SOC Analyst",
            account_id: "0011",
            account_name: "Example Corp",
            contact_id: "0031",
            contact_name: "Jane Doe",
            created_date: "2026-01-01T00:00:00Z",
            last_modified_date: "2026-01-01T00:00:00Z",
            is_closed: false,
            web_url: null,
          },
          comments: [],
        }}
        loading={false}
        onUpdated={vi.fn()}
        onStatus={vi.fn()}
      />,
    );
    expect(screen.getByText(/0001001/)).toBeInTheDocument();
    await expectNoCriticalOrSeriousA11yViolations(container);
  });
});
