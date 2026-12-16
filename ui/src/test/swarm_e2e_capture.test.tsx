import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { SwarmView } from "../views/SwarmView";
import type { CallerRbacRoleInfo } from "../types";

const mockInvoke = vi.fn().mockResolvedValue(undefined);

vi.mock("@tauri-apps/api/core", () => {
  class MockChannel<T = unknown> {
    onmessage: (msg: T) => void = () => {};
  }
  return {
    Channel: MockChannel,
    invoke: (...args: unknown[]) => mockInvoke(...args),
  };
});

const ADMIN_RBAC: CallerRbacRoleInfo = {
  role: "admin",
  analystId: "analyst.demo",
  canLaunchSwarm: true,
  canManageStandingCron: true,
  canManageAdminPolicy: true,
};

afterEach(() => {
  cleanup();
  delete document.documentElement.dataset.e2eCapture;
  window.history.replaceState({}, "", "/");
  vi.clearAllMocks();
});

describe("SwarmView E2E capture guard", () => {
  it("renders dev-preview-rbac-switcher in interactive dev preview", async () => {
    render(
      <SwarmView
        workspaceId="default"
        tenantId="acme-corp"
        analystId="analyst.demo"
        callerRbac={ADMIN_RBAC}
        killSwitchEngaged={false}
        enabledIntegrations={["splunk"]}
      />,
    );
    expect(await screen.findByTestId("dev-preview-rbac-switcher")).toBeInTheDocument();
  });

  it("hides dev-preview-rbac-switcher when e2eCapture dataset is active", async () => {
    document.documentElement.dataset.e2eCapture = "true";
    render(
      <SwarmView
        workspaceId="default"
        tenantId="acme-corp"
        analystId="analyst.demo"
        callerRbac={ADMIN_RBAC}
        killSwitchEngaged={false}
        enabledIntegrations={["splunk"]}
      />,
    );
    await screen.findByTestId("swarm-view");
    expect(screen.queryByTestId("dev-preview-rbac-switcher")).toBeNull();
  });

  it("hides dev-preview-rbac-switcher when ?e2e=1 query param is present", async () => {
    window.history.replaceState({}, "", "/?preview=1&e2e=1");
    render(
      <SwarmView
        workspaceId="default"
        tenantId="acme-corp"
        analystId="analyst.demo"
        callerRbac={ADMIN_RBAC}
        killSwitchEngaged={false}
        enabledIntegrations={["splunk"]}
      />,
    );
    await screen.findByTestId("swarm-view");
    expect(screen.queryByTestId("dev-preview-rbac-switcher")).toBeNull();
  });
});
