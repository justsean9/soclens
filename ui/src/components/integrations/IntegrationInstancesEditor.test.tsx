import { useState } from "react";
import { describe, it, expect, vi, afterEach } from "vitest";
import { render, screen, cleanup, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { IntegrationInstancesEditor } from "./IntegrationInstancesEditor";
import {
  createPrimaryInstance,
  getIntegrationFieldSpecs,
  instanceSecretKey,
  parseInstancesMeta,
  serializeInstancesMeta,
  validateInstanceSlug,
  type EditableIntegrationInstance,
} from "../../lib/integrationFields";

const mockInvoke = vi.fn();

vi.mock("@tauri-apps/api/core", () => ({
  invoke: (...args: unknown[]) => mockInvoke(...args),
}));

function Harness({
  integrationId = "sentinelone",
  integrationLabel = "SentinelOne EDR",
}: {
  integrationId?: string;
  integrationLabel?: string;
}) {
  const [instances, setInstances] = useState<EditableIntegrationInstance[]>([
    createPrimaryInstance(integrationId),
  ]);
  return (
    <IntegrationInstancesEditor
      integrationId={integrationId}
      integrationLabel={integrationLabel}
      instances={instances}
      onChange={setInstances}
      mode="onboarding"
      defaultExpandedRowKey={instances[0]?.rowKey}
    />
  );
}

describe("IntegrationInstancesEditor & zero-secret serialization", () => {
  afterEach(() => {
    cleanup();
    mockInvoke.mockReset();
  });

  it("validates instance slugs fail-closed against reserved names, bad chars, and duplicates", () => {
    expect(validateInstanceSlug("mssp-eu", ["default", "mssp-eu"], 1)).toBeNull();
    expect(validateInstanceSlug("default", ["default", "default"], 1)).toMatch(/reserved/i);
    expect(validateInstanceSlug("all", ["default", "all"], 1)).toMatch(/reserved/i);
    expect(validateInstanceSlug("primary", ["default", "primary"], 1)).toMatch(/reserved/i);
    expect(validateInstanceSlug("../escape", ["default", "../escape"], 1)).toMatch(/lowercase/i);
    expect(validateInstanceSlug("UPPER", ["default", "UPPER"], 1)).toMatch(/lowercase/i);
    expect(validateInstanceSlug("mssp-eu", ["default", "mssp-eu", "mssp-eu"], 2)).toMatch(
      /already in use/i,
    );
  });

  it("strips all secret keys from serialized JSON and maps instance secret keys cleanly", () => {
    const specs = getIntegrationFieldSpecs("sentinelone");
    const instances: EditableIntegrationInstance[] = [
      createPrimaryInstance("sentinelone"),
      {
        rowKey: "r2",
        id: "mssp-eu",
        name: "SentinelOne MSSP EU",
        enabled: true,
        isPrimary: false,
        settings: {
          s1_console_url: "https://eu.s1.example.test",
          s1_api_token: "SHOULD_NEVER_SERIALIZE",
          bearer_secret: "SHOULD_NEVER_SERIALIZE",
        },
        secrets: {
          s1_api_token: "real-secret-token",
        },
      },
    ];

    const rawJson = serializeInstancesMeta(instances, specs);
    expect(rawJson).not.toContain("SHOULD_NEVER_SERIALIZE");
    expect(rawJson).not.toContain("real-secret-token");
    expect(rawJson).not.toContain("s1_api_token");
    expect(rawJson).toContain("https://eu.s1.example.test");
    expect(rawJson).toContain("mssp-eu");

    expect(instanceSecretKey("sentinelone", "default", "s1_api_token")).toBe("s1_api_token");
    expect(instanceSecretKey("sentinelone", "mssp-eu", "s1_api_token")).toBe(
      "sentinelone_instance_mssp-eu_s1_api_token",
    );

    const parsed = parseInstancesMeta(
      JSON.stringify([
        {
          id: "mssp-eu",
          name: "MSSP EU",
          enabled: true,
          settings: {
            s1_console_url: "https://eu.s1.example.test",
            s1_api_token: "smuggled-secret",
          },
        },
      ]),
      specs,
    );
    expect(parsed).toHaveLength(1);
    expect(parsed[0].settings).toEqual({ s1_console_url: "https://eu.s1.example.test" });
  });

  it("adds named instances, validates bad slug on blur, toggles secret unmask, and updates Test Connection badges", async () => {
    const user = userEvent.setup();
    mockInvoke.mockImplementation(async (cmd: string, args?: { payload?: { instanceId?: string } }) => {
      if (cmd === "test_onboarding_integration_connection") {
        if (args?.payload?.instanceId === "default") {
          return { ok: true, latency_ms: 88, detail: "Primary console healthy.", error: null };
        }
        return {
          ok: false,
          latency_ms: 21,
          detail: "Unauthorized",
          error: "HTTP 401 from console",
        };
      }
      return null;
    });

    render(<Harness />);

    // Primary starts Untested; secret input has autocomplete="new-password" and unmask toggle
    const primaryRow = screen.getByTestId("instance-row-sentinelone-default");
    expect(within(primaryRow).getByText("Untested")).toBeInTheDocument();
    const tokenInput = within(primaryRow).getByLabelText(/^API Token$/i);
    expect(tokenInput).toHaveAttribute("autocomplete", "new-password");
    expect(tokenInput).toHaveAttribute("type", "password");

    const revealBtn = within(primaryRow).getByRole("button", { name: /Show API Token/i });
    expect(revealBtn).toHaveAttribute("aria-pressed", "false");
    await user.click(revealBtn);
    expect(tokenInput).toHaveAttribute("type", "text");
    expect(within(primaryRow).getByRole("button", { name: /Hide API Token/i })).toHaveAttribute(
      "aria-pressed",
      "true",
    );

    // Live test on primary -> Connected · 88ms
    await user.click(within(primaryRow).getByTestId("test-instance-sentinelone-default"));
    await waitFor(() => {
      expect(within(primaryRow).getByText("Connected · 88ms")).toBeInTheDocument();
    });

    // Add second instance and test invalid slug validation on blur
    await user.click(screen.getByTestId("add-instance-sentinelone"));
    const slugInput = screen.getByLabelText(/Instance ID \(slug\)/i);
    await user.clear(slugInput);
    await user.type(slugInput, "default");
    await user.tab();
    expect(slugInput).toHaveAttribute("aria-invalid", "true");
    expect(screen.getByText(/reserved/i)).toBeInTheDocument();

    // Fix slug -> clears error on input -> test connection returns Failed badge
    await user.clear(slugInput);
    await user.type(slugInput, "lab-west");
    expect(slugInput).toHaveAttribute("aria-invalid", "false");

    const secondRow = screen.getByTestId("instance-row-sentinelone-lab-west");
    await user.click(within(secondRow).getByTestId("test-instance-sentinelone-lab-west"));
    await waitFor(() => {
      expect(within(secondRow).getByText("Failed")).toBeInTheDocument();
      expect(within(secondRow).getByText("HTTP 401 from console")).toBeInTheDocument();
    });
  });
});
