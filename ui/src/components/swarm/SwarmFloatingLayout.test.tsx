import { describe, expect, it, vi, beforeEach } from "vitest";
import { fireEvent, render, screen } from "@testing-library/react";
import { SwarmView } from "../../views/SwarmView";
import { SwarmCoordinatorChat } from "./SwarmCoordinatorChat";
import type { CallerRbacRoleInfo } from "../../types";

const mockListMissions = vi.fn();
const mockListEscalations = vi.fn();
const mockListSchedules = vi.fn();
const mockListModels = vi.fn();

vi.mock("../../ipc/client", async () => {
  const actual = await vi.importActual<typeof import("../../ipc/client")>("../../ipc/client");
  return {
    ...actual,
    soclensApi: {
      ...actual.soclensApi,
      listSwarmMissions: (...args: unknown[]) => mockListMissions(...args),
      listSwarmEscalations: (...args: unknown[]) => mockListEscalations(...args),
      listSwarmSchedules: (...args: unknown[]) => mockListSchedules(...args),
      listSwarmAccessibleModels: (...args: unknown[]) => mockListModels(...args),
    },
  };
});

const ADMIN_RBAC: CallerRbacRoleInfo = {
  role: "admin",
  analystId: "analyst-1",
  canLaunchSwarm: true,
  canManageStandingCron: true,
  canManageAdminPolicy: true,
};

describe("2-Window Floating Swarm Layout & Tenant Binding", () => {
  beforeEach(() => {
    mockListMissions.mockResolvedValue([]);
    mockListEscalations.mockResolvedValue([]);
    mockListSchedules.mockResolvedValue([]);
    mockListModels.mockResolvedValue({
      models: [{ provider: "ollama", model_id: "llama3.2", label: "Llama 3.2", source: "live_probe", supports_tools: true }],
      configured_providers: ["ollama"],
      probed: true,
      default_provider: "ollama",
      default_model: "llama3.2",
      warnings: [],
    });
  });

  it("renders two independent Elevation 1 floating sheets separated by a 10px gap with resizer clamped to 28%..56%", async () => {
    render(
      <SwarmView
        workspaceId="ws_default"
        tenantId="acme.example"
        analystId="analyst-1"
        callerRbac={ADMIN_RBAC}
        killSwitchEngaged={false}
        enabledIntegrations={[]}
      />,
    );

    const split = await screen.findByTestId("swarm-floating-split");
    expect(split.style.gap).toBe("10px");

    const leftSheet = screen.getByTestId("swarm-sheet-left");
    const rightSheet = screen.getByTestId("swarm-sheet-right");
    expect(leftSheet).toHaveAttribute("data-elevation", "1");
    expect(rightSheet).toHaveAttribute("data-elevation", "1");

    const resizer = screen.getByTestId("swarm-split-resizer");
    expect(resizer).toHaveAttribute("role", "separator");
    expect(resizer).toHaveAttribute("aria-valuemin", "28");
    expect(resizer).toHaveAttribute("aria-valuemax", "56");

    // Keyboard clamping at lower bound (28%) and upper bound (56%)
    fireEvent.keyDown(resizer, { key: "Home" });
    expect(resizer).toHaveAttribute("aria-valuenow", "28");
    fireEvent.keyDown(resizer, { key: "ArrowLeft" });
    expect(resizer).toHaveAttribute("aria-valuenow", "28");

    fireEvent.keyDown(resizer, { key: "End" });
    expect(resizer).toHaveAttribute("aria-valuenow", "56");
    fireEvent.keyDown(resizer, { key: "ArrowRight" });
    expect(resizer).toHaveAttribute("aria-valuenow", "56");

    // Standalone Swarm has zero manual tenant selector and no bound tenant pill
    expect(screen.queryByRole("combobox", { name: /tenant/i })).toBeNull();
    expect(screen.queryByTestId("swarm-bound-tenant-pill")).toBeNull();
  });

  it("hides tenant binding on Hunt-launched Swarm and shows read-only server-bound tenant pill on Queue-alert Swarm", () => {
    const baseProps = {
      killSwitchEngaged: false,
      canLaunch: true,
      isRunning: false,
      planningBusy: false,
      messages: [],
      workers: [],
      draft: null,
      planCollapsed: false,
      planLaunched: false,
      accessibleModels: null,
      modelsLoading: false,
      enabledIntegrations: [],
      onSendMessage: vi.fn(async () => {}),
      onUpdateDraft: vi.fn(),
      onTogglePlanCollapsed: vi.fn(),
      onDismissDraft: vi.fn(),
      onResetConversation: vi.fn(),
      onRefreshModels: vi.fn(),
      onApproveAndLaunch: vi.fn(),
      onStop: vi.fn(),
    };

    const { rerender } = render(
      <SwarmCoordinatorChat
        {...baseProps}
        kickoffContext={{
          scopeType: "channel",
          scopeId: "ch_1",
          scopeLabel: "PowerShell Hunt",
          tenantId: "acme.example",
        }}
      />,
    );

    expect(screen.queryByTestId("swarm-bound-tenant-pill")).toBeNull();
    expect(screen.queryByRole("combobox", { name: /tenant/i })).toBeNull();

    rerender(
      <SwarmCoordinatorChat
        {...baseProps}
        kickoffContext={{
          scopeType: "queue",
          scopeId: "alt_42",
          scopeLabel: "Kerberoasting Alert",
          tenantId: "fabrikam.example",
        }}
      />,
    );

    const pill = screen.getByTestId("swarm-bound-tenant-pill");
    expect(pill).toHaveAttribute("aria-readonly", "true");
    expect(pill).toHaveTextContent("fabrikam.example");
    expect(screen.queryByRole("combobox", { name: /tenant/i })).toBeNull();
  });
});
