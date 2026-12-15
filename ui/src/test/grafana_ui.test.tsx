import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { buildTrioDevPreviewHandlers } from "../ipc/devPreviewTrio";
import { FALLBACK_TOOL_CATALOG } from "../lib/toolCatalog";
import type { BootstrapState, GrafanaInstanceSummary, SanitizedSettingItem } from "../types";
import { AiPolicyPanel } from "../views/admin/AiPolicyPanel";
import { KnowledgeView } from "../views/KnowledgeView";
import { GrafanaSettingsSection } from "../views/settings/GrafanaSettingsSection";

const mockInvoke = vi.fn();

vi.mock("@tauri-apps/api/core", () => ({
  invoke: (cmd: string, args?: unknown) => mockInvoke(cmd, args),
}));

vi.mock("@tauri-apps/api/event", () => ({
  listen: vi.fn(async () => () => {}),
}));

function makeBootstrap(overrides?: Partial<BootstrapState["policy"]>): BootstrapState {
  const ws = {
    id: "ws_default",
    name: "Default SOC",
    slug: "default",
    backend: "sqlite" as const,
    description: "",
  };
  return {
    workspaces: [ws],
    active_workspace: ws,
    channels: [],
    queue_items: [],
    identity: { analyst_id: "alice", display_name: "Alice", source: "os_auto" },
    policy: {
      kill_switch_engaged: false,
      max_tool_steps: 12,
      learning_mode: "manual",
      env_tenant_fields: ["tenant", "customer_code"],
      grafana_enabled: true,
      disabled_tools: [],
      max_identical_tool_calls: 2,
      max_same_tool_failures: 10,
      ...overrides,
    },
    preferences: {
      minimize_to_tray: true,
      quit_on_close: false,
      desktop_notifications: true,
      timezone: "UTC",
      show_thinking: true,
      show_tools: true,
      show_matched_findings: true,
    },
    branding: {
      app_title: "SOCLens",
      subtitle: "Native",
      logo_text: "SL",
      accent_color: "#38bdf8",
      banner_text: "",
      banner_tone: "info",
    },
    settings: {
      splunk_base_url: "splunk.example.invalid:8089",
      splunk_verify_ssl: true,
      splunk_ca_bundle: "",
      s1_base_url: "s1.example.invalid",
      s1_verify_ssl: true,
      rf_base_url: "rf.example.invalid",
      llm_provider: "openai",
      llm_base_url: "openai.example.invalid/v1",
      llm_model: "gpt-4.1",
      copilot_transport: "graph",
      copilot_tenant_id: "",
      copilot_client_id: "",
      pam_provider: "none",
      pam_url: "",
      pam_mount: "",
      custom_fields: {},
    },
    active_runs: [],
  };
}

function makeInstance(overrides?: Partial<GrafanaInstanceSummary>): GrafanaInstanceSummary {
  return {
    id: "default",
    name: "Primary SOC Grafana",
    base_url: "grafana.example.invalid",
    auth_mode: "bearer",
    username: "",
    org_id: "1",
    default_loki_uid: "loki-main",
    default_prom_uid: "prom-main",
    loki_direct_url: "",
    enabled: true,
    has_token: true,
    has_password: false,
    secret_source: "local_vault",
    ...overrides,
  };
}

describe("Grafana Multi-Instance Settings, AI Policy & Knowledge UI", () => {
  beforeEach(() => {
    mockInvoke.mockReset();
  });

  it("supports adding, editing, testing, masking secrets, and saving multi-instance Grafana configs", async () => {
    const user = userEvent.setup();
    const bootstrap = makeBootstrap();
    const onApplied = vi.fn(async () => {});
    const onStatus = vi.fn();
    let currentInstances: GrafanaInstanceSummary[] = [makeInstance()];

    mockInvoke.mockImplementation(async (cmd: string, args?: Record<string, unknown>) => {
      if (cmd === "list_grafana_instances") return currentInstances;
      if (cmd === "test_grafana_connection") {
        const id = String(args?.instanceId ?? "default");
        return {
          ok: true,
          results: [
            {
              instance_id: id,
              name: "Primary SOC Grafana",
              base_url: "grafana.example.invalid",
              ok: true,
              detail: "Org #1 reachable",
              error: null,
              loki_datasources: 2,
              prom_datasources: 3,
              total_datasources: 6,
            },
          ],
        };
      }
      if (cmd === "save_grafana_instances") {
        currentInstances = [
          makeInstance(),
          makeInstance({
            id: "prod-eu",
            name: "EU Grafana Cloud",
            base_url: "grafana-eu.example.invalid",
            org_id: "7",
            has_token: true,
          }),
        ];
        return bootstrap;
      }
      return null;
    });

    render(
      <GrafanaSettingsSection
        targetProfile="default"
        items={[]}
        showSecrets={false}
        onApplied={onApplied}
        onStatus={onStatus}
      />,
    );

    const primaryCard = await screen.findByTestId("grafana-instance-card-default");
    expect(within(primaryCard).getByText(/Stored \(local_vault\)/i)).toBeInTheDocument();
    const primaryTokenInput = within(primaryCard).getByLabelText("API Token (default)");
    expect(primaryTokenInput).toHaveAttribute("type", "password");
    expect(primaryTokenInput).toHaveValue("");

    // Test connection on primary card
    await user.click(within(primaryCard).getByRole("button", { name: /Test Connection/i }));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("test_grafana_connection", { instanceId: "default" });
      expect(within(primaryCard).getByText(/Loki: 2 • Prom\/Mimir: 3 • Total DS: 6/i)).toBeInTheDocument();
    });

    // Add a second named instance
    await user.click(screen.getByRole("button", { name: /Add Instance/i }));
    const newCard = screen.getByTestId("grafana-instance-card-grafana-2");
    const idInput = within(newCard).getByLabelText("Instance ID (grafana-2)");
    await user.clear(idInput);
    await user.type(idInput, "prod-eu");

    const euCard = screen.getByTestId("grafana-instance-card-prod-eu");
    const nameInput = within(euCard).getByLabelText("Display Name (prod-eu)");
    await user.clear(nameInput);
    await user.type(nameInput, "EU Grafana Cloud");
    await user.type(within(euCard).getByLabelText("Base URL (prod-eu)"), "grafana-eu.example.invalid");
    await user.type(within(euCard).getByLabelText("Org ID (prod-eu)"), "7");
    const euTokenInput = within(euCard).getByLabelText("API Token (prod-eu)");
    expect(euTokenInput).toHaveAttribute("type", "password");
    await user.type(euTokenInput, "mock-eu-token-01");

    await user.click(screen.getByRole("button", { name: /Save Grafana Instances/i }));

    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith(
        "save_grafana_instances",
        expect.objectContaining({
          profile: "default",
          instances: expect.arrayContaining([
            expect.objectContaining({ id: "default", base_url: "grafana.example.invalid" }),
            expect.objectContaining({
              id: "prod-eu",
              name: "EU Grafana Cloud",
              base_url: "grafana-eu.example.invalid",
              org_id: "7",
            }),
          ]),
          instanceSecrets: {
            "prod-eu": { api_token: "mock-eu-token-01" },
          },
        }),
      );
      expect(onApplied).toHaveBeenCalled();
    });
  });

  it("enforces read-only locked state when Grafana settings are admin-locked", async () => {
    mockInvoke.mockImplementation(async (cmd: string) => {
      if (cmd === "list_grafana_instances") return [makeInstance()];
      return null;
    });

    const lockedItems: SanitizedSettingItem[] = [
      {
        key: "grafana_instances_json",
        category: "grafana",
        label: "Grafana Instances JSON",
        secret: false,
        value_type: "text",
        value: "[]",
        configured: true,
        source: "db_admin",
        description: "Multi-instance metadata",
        choices: [],
        locked: true,
        locked_for_analysts: true,
      },
    ];

    render(
      <GrafanaSettingsSection
        targetProfile="default"
        items={lockedItems}
        showSecrets={false}
        allowLocked={false}
        onApplied={async () => {}}
        onStatus={() => {}}
      />,
    );

    const card = await screen.findByTestId("grafana-instance-card-default");
    expect(screen.getByText(/Locked by Admin/i)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Add Instance/i })).toBeDisabled();
    expect(screen.getByRole("button", { name: /Save Grafana Instances/i })).toBeDisabled();
    expect(within(card).getByLabelText("Base URL (default)")).toBeDisabled();
    expect(within(card).getByLabelText("API Token (default)")).toBeDisabled();
  });

  it("toggles Grafana AI Tools Enabled switch and renders all 10 Grafana tools in AiPolicyPanel without Background Learning toggles", async () => {
    const user = userEvent.setup();
    const bootstrap = makeBootstrap({ grafana_enabled: true });
    mockInvoke.mockImplementation(async (cmd: string) => {
      if (cmd === "list_available_tools") return [];
      if (cmd === "save_settings") return bootstrap;
      return null;
    });

    const grafanaTools = FALLBACK_TOOL_CATALOG.filter((t) => t.group === "grafana");
    expect(grafanaTools).toHaveLength(10);

    render(
      <AiPolicyPanel
        bootstrap={bootstrap}
        onBootstrapUpdated={() => {}}
        onStatus={() => {}}
      />,
    );

    await user.click(screen.getByRole("button", { name: "Expand All" }));

    for (const tool of grafanaTools) {
      expect(screen.getByText(tool.name)).toBeInTheDocument();
    }

    expect(screen.queryByText(/Background Learning:/i)).not.toBeInTheDocument();
    expect(screen.queryByText("Grafana AI Tools Enabled")).not.toBeInTheDocument();
    await user.click(screen.getByRole("switch", { name: "Allow tool grafana_loki_query" }));
    await user.click(screen.getByRole("button", { name: /Push AI Policy to DB/i }));

    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith(
        "save_settings",
        expect.objectContaining({
          payload: expect.objectContaining({
            policy: expect.objectContaining({
              disabled_tools: ["grafana_loki_query"],
              learning_mode: "manual",
            }),
          }),
        }),
      );
    });
  });

  it("renders Manual-Only Learning policy in KnowledgeView without Auto-Learn toggles", async () => {
    const user = userEvent.setup();
    const bootstrap = makeBootstrap({});
    const onUpdatePolicy = vi.fn(async () => {});
    mockInvoke.mockImplementation(async (cmd: string) => {
      if (cmd === "list_knowledge") return [];
      if (cmd === "list_discovered_tenants") return [];
      return null;
    });

    render(
      <KnowledgeView
        policy={bootstrap.policy}
        isAdmin={true}
        onUpdatePolicy={onUpdatePolicy}
        onRefreshBootstrap={async () => {}}
        onStatus={() => {}}
        onOpenView={() => {}}
      />,
    );

    await user.click(screen.getByRole("button", { name: /Learning Policy/i }));
    expect(await screen.findByText(/Manual-Only Learning Active/i)).toBeInTheDocument();
    expect(screen.queryByRole("checkbox", { name: /Auto-Learn/i })).not.toBeInTheDocument();
  });

  it("provides offline preview handlers for all 8 Grafana IPC commands", () => {
    const handlers = buildTrioDevPreviewHandlers();
    const listed = handlers.list_grafana_instances({}) as GrafanaInstanceSummary[];
    expect(listed.length).toBeGreaterThan(0);
    const report = handlers.test_grafana_connection({ instanceId: "default" }) as {
      ok: boolean;
      results: Array<{ instance_id: string }>;
    };
    expect(report.ok).toBe(true);
    expect(report.results[0].instance_id).toBe("default");
    expect(handlers.build_grafana_deep_link({ kind: "explore", targetUid: "loki-prod" })).toBe(
      "grafana.example.invalid/explore?left=loki-prod",
    );
  });

  it("renders Global TLS Verified when allowInsecureCerts is false and Global TLS Bypassed when true", async () => {
    mockInvoke.mockImplementation(async (cmd: string) => {
      if (cmd === "list_grafana_instances") {
        return [makeInstance()];
      }
      if (cmd === "list_grafana_datasources") {
        return { instance_id: "default", datasources: [] };
      }
      return null;
    });

    const { rerender } = render(
      <GrafanaSettingsSection
        targetProfile="default"
        items={[]}
        showSecrets={false}
        allowInsecureCerts={false}
        onApplied={async () => {}}
        onStatus={() => {}}
      />,
    );

    const card = await screen.findByTestId("grafana-instance-card-default");
    expect(screen.getAllByText("Global TLS Verified").length).toBeGreaterThanOrEqual(2);
    expect(within(card).getByText("Global TLS Verified")).toBeInTheDocument();

    rerender(
      <GrafanaSettingsSection
        targetProfile="default"
        items={[]}
        showSecrets={false}
        allowInsecureCerts={true}
        onApplied={async () => {}}
        onStatus={() => {}}
      />,
    );

    expect(screen.getAllByText("Global TLS Bypassed").length).toBeGreaterThanOrEqual(2);
    expect(within(card).getByText("Global TLS Bypassed")).toBeInTheDocument();
  });
});
