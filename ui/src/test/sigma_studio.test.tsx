import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import {
  sigmaStudioApi,
  type SigmaTranspileResponse,
  type SigmaValidateLiveResponse,
  type SigmaValidationTargetStatus,
} from "../ipc/sigmaStudioApi";
import type { BootstrapState } from "../types";
import { AdminView } from "../views/AdminView";
import { SigmaStudioWorkbench } from "../views/admin/SigmaStudioWorkbench";

const mockInvoke = vi.fn();

vi.mock("@tauri-apps/api/core", () => ({
  invoke: (cmd: string, args?: unknown) => mockInvoke(cmd, args),
}));

vi.mock("@tauri-apps/api/event", () => ({
  listen: vi.fn(async () => () => {}),
}));

const HEALTHY_TARGETS: SigmaValidationTargetStatus[] = [
  {
    target: "splunk",
    label: "Splunk (splunk-dev-splunk-1)",
    endpoint: "https://splunk-dev-splunk-1:8089",
    configured: true,
    healthy: true,
    message: "Connected (Splunk 9.x)",
  },
  {
    target: "loki",
    label: "Grafana Loki",
    endpoint: "https://loki.example.invalid:3100",
    configured: true,
    healthy: true,
    message: "Ready",
  },
];

const SAMPLE_TRANSPILE_RESPONSE: SigmaTranspileResponse = {
  rule_title: "Suspicious Encoded PowerShell Execution",
  rule_id: "9f3c1e72-4a2b-4d6e-9c12-71a04f290001",
  results: [
    {
      target: "spl",
      query: 'index=main Image="*\powershell.exe" CommandLine="*-enc*"',
      warnings: [],
      error: null,
    },
    {
      target: "kql",
      query: 'DeviceProcessEvents | where FileName endswith "powershell.exe"',
      warnings: ["KQL field Image mapped to FileName"],
      error: null,
    },
    {
      target: "logql",
      query: '{job="windows"} |= "powershell.exe" |= "-enc"',
      warnings: ["LogQL stream selector defaulted to job=windows"],
      error: null,
    },
    {
      target: "s1ql",
      query: null,
      warnings: [],
      error: "Unsupported modifier in S1QL backend",
    },
  ],
};

function makeBootstrap(): BootstrapState {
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
    identity: { analyst_id: "admin.soc", display_name: "SOC Admin", source: "os_auto" },
    policy: {
      kill_switch_engaged: false,
      max_tool_steps: 12,
      learning_mode: "manual",
      env_tenant_fields: ["tenant"],
      auto_splunk_learning_enabled: true,
      auto_s1_learning_enabled: false,
      auto_rf_learning_enabled: false,
      disabled_tools: [],
      max_identical_tool_calls: 2,
      max_same_tool_failures: 10,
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
      splunk_base_url: "https://splunk-dev-splunk-1:8089",
      splunk_verify_ssl: true,
      splunk_ca_bundle: "",
      s1_base_url: "https://s1.example.invalid",
      s1_verify_ssl: true,
      rf_base_url: "https://rf.example.invalid",
      llm_provider: "openai",
      llm_base_url: "https://openai.example.invalid/v1",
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

describe("Sigma Studio IPC Contract & Admin UI", () => {
  beforeEach(() => {
    mockInvoke.mockReset();
  });

  it("invokes sigma_transpile, sigma_validate_live, and sigma_validation_targets with exact payload keys", async () => {
    mockInvoke.mockResolvedValueOnce(SAMPLE_TRANSPILE_RESPONSE);
    mockInvoke.mockResolvedValueOnce({
      target: "splunk",
      valid: true,
      syntax_ok: true,
      execution_ms: 85,
      match_count: 2,
      sample_events: [],
      diagnostics: [],
      error: null,
    });
    mockInvoke.mockResolvedValueOnce(HEALTHY_TARGETS);

    await sigmaStudioApi.transpile({
      yaml: "title: Test",
      targets: ["spl", "kql", "logql", "s1ql"],
      pipeline: "splunk_cim",
    });
    await sigmaStudioApi.validateLive({
      target: "splunk",
      query: "index=main | head 1",
      earliest: "-1h",
      latest: "now",
    });
    await sigmaStudioApi.validationTargets();

    expect(mockInvoke.mock.calls).toEqual([
      [
        "sigma_transpile",
        {
          yaml: "title: Test",
          targets: ["spl", "kql", "logql", "s1ql"],
          pipeline: "splunk_cim",
        },
      ],
      [
        "sigma_validate_live",
        {
          target: "splunk",
          query: "index=main | head 1",
          earliest: "-1h",
          latest: "now",
        },
      ],
      ["sigma_validation_targets", {}],
    ]);
  });

  it("registers the 8. Sigma Studio tab in AdminView and renders the workbench", async () => {
    const user = userEvent.setup();
    mockInvoke.mockImplementation(async (cmd: string) => {
      if (cmd === "sigma_validation_targets") return HEALTHY_TARGETS;
      if (cmd === "list_sigma_library") return [];
      return {};
    });

    render(
      <AdminView
        bootstrap={makeBootstrap()}
        activeThemeId="dark"
        personas={[]}
        providers={[]}
        onSelectTheme={vi.fn()}
        onRefresh={vi.fn()}
        onBootstrapUpdated={vi.fn()}
        onRefreshPersonas={vi.fn()}
        onSaveCustomProvider={vi.fn()}
        onDeleteCustomProvider={vi.fn()}
        onStatus={vi.fn()}
      />,
    );

    const tab = screen.getByRole("tab", { name: "8. Sigma Studio" });
    expect(tab).toBeInTheDocument();
    await user.click(tab);

    await waitFor(() => {
      expect(screen.getByTestId("sigma-studio-workbench")).toBeInTheDocument();
      expect(screen.getByText("Splunk (splunk-dev-splunk-1)")).toBeInTheDocument();
    });
  });

  it("transpiles across all 4 dialects, renders warnings/errors, and copies query text", async () => {
    const user = userEvent.setup();
    const onStatus = vi.fn();
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, "clipboard", {
      configurable: true,
      value: { writeText },
    });

    mockInvoke.mockImplementation(async (cmd: string) => {
      if (cmd === "sigma_validation_targets") return HEALTHY_TARGETS;
      if (cmd === "sigma_transpile") return SAMPLE_TRANSPILE_RESPONSE;
      return {};
    });

    render(<SigmaStudioWorkbench onStatus={onStatus} />);

    await waitFor(() => {
      expect(screen.getByText("Splunk (splunk-dev-splunk-1)")).toBeInTheDocument();
    });

    await user.click(screen.getByRole("button", { name: /Transpile Rule/i }));

    await waitFor(() => {
      expect(screen.getByTestId("sigma-query-spl")).toHaveTextContent("index=main");
    });

    // Copy SPL query
    await user.click(screen.getByRole("button", { name: "Copy SPL query" }));
    await waitFor(() => {
      expect(writeText).toHaveBeenCalledWith(
        'index=main Image="*\powershell.exe" CommandLine="*-enc*"',
      );
      expect(onStatus).toHaveBeenCalledWith("Copied SPL query to clipboard.");
    });

    // KQL dialect + warning callout
    await user.click(screen.getByRole("tab", { name: /KQL/i }));
    expect(screen.getByTestId("sigma-query-kql")).toHaveTextContent("DeviceProcessEvents");
    expect(screen.getByText("KQL field Image mapped to FileName")).toBeInTheDocument();

    // LogQL dialect + warning callout
    await user.click(screen.getByRole("tab", { name: /LogQL/i }));
    expect(screen.getByTestId("sigma-query-logql")).toHaveTextContent('{job="windows"}');
    expect(
      screen.getByText("LogQL stream selector defaulted to job=windows"),
    ).toBeInTheDocument();

    // S1QL dialect error callout
    await user.click(screen.getByRole("tab", { name: /S1QL/i }));
    expect(screen.getByText("Unsupported modifier in S1QL backend")).toBeInTheDocument();
  });

  it("displays a syntax/parse error banner when sigma_transpile rejects", async () => {
    const user = userEvent.setup();
    mockInvoke.mockImplementation(async (cmd: string) => {
      if (cmd === "sigma_validation_targets") return HEALTHY_TARGETS;
      if (cmd === "sigma_transpile") {
        throw new Error("YAML parse error at line 4: mapping values are not allowed");
      }
      return {};
    });

    render(<SigmaStudioWorkbench onStatus={vi.fn()} />);
    await user.click(screen.getByRole("button", { name: /Transpile Rule/i }));

    await waitFor(() => {
      expect(screen.getByRole("alert")).toHaveTextContent("YAML parse error at line 4");
    });
  });

  it("runs live validation against Splunk and Loki and expands sample events", async () => {
    const user = userEvent.setup();
    const splunkValidation: SigmaValidateLiveResponse = {
      target: "splunk",
      valid: true,
      syntax_ok: true,
      execution_ms: 128,
      match_count: 3,
      sample_events: [
        { host: "WS-FIN-042.example.com", Image: "powershell.exe" },
      ],
      diagnostics: ["Splunk search job completed within read-only bounds."],
      error: null,
    };
    const lokiValidation: SigmaValidateLiveResponse = {
      target: "loki",
      valid: false,
      syntax_ok: true,
      execution_ms: 64,
      match_count: 0,
      sample_events: [],
      diagnostics: ["Stream returned 0 lines in range."],
      error: "No matching streams found",
    };

    mockInvoke.mockImplementation(async (cmd: string, args?: Record<string, unknown>) => {
      if (cmd === "sigma_validation_targets") return HEALTHY_TARGETS;
      if (cmd === "sigma_transpile") return SAMPLE_TRANSPILE_RESPONSE;
      if (cmd === "sigma_validate_live") {
        return args?.target === "loki" ? lokiValidation : splunkValidation;
      }
      return {};
    });

    render(<SigmaStudioWorkbench onStatus={vi.fn()} />);

    await waitFor(() => {
      expect(screen.getByText("Splunk (splunk-dev-splunk-1)")).toBeInTheDocument();
    });

    // Buttons disabled before transpiling
    expect(screen.getByRole("button", { name: /Validate in Splunk/i })).toBeDisabled();
    expect(screen.getByRole("button", { name: /Validate in Loki/i })).toBeDisabled();

    await user.click(screen.getByRole("button", { name: /Transpile Rule/i }));
    await waitFor(() => {
      expect(screen.getByRole("button", { name: /Validate in Splunk/i })).toBeEnabled();
      expect(screen.getByRole("button", { name: /Validate in Loki/i })).toBeEnabled();
    });

    // Update time range inputs
    const earliestInput = screen.getByLabelText("Validation earliest time");
    await user.clear(earliestInput);
    await user.type(earliestInput, "-4h");

    // Validate in Splunk
    await user.click(screen.getByRole("button", { name: /Validate in Splunk/i }));
    await waitFor(() => {
      const splunkResult = screen.getByTestId("sigma-validation-result-splunk");
      expect(within(splunkResult).getByText("Valid")).toBeInTheDocument();
      expect(within(splunkResult).getByText("128 ms")).toBeInTheDocument();
      expect(within(splunkResult).getByText("3 matches")).toBeInTheDocument();
      expect(
        within(splunkResult).getByText("Splunk search job completed within read-only bounds."),
      ).toBeInTheDocument();
    });

    // Expand sample events preview
    const toggleEvents = screen.getByRole("button", { name: /Sample Events \(1\)/i });
    expect(toggleEvents).toHaveAttribute("aria-expanded", "false");
    await user.click(toggleEvents);
    expect(toggleEvents).toHaveAttribute("aria-expanded", "true");
    expect(screen.getByText(/WS-FIN-042\.example\.com/)).toBeInTheDocument();

    // Validate in Loki
    await user.click(screen.getByRole("button", { name: /Validate in Loki/i }));
    await waitFor(() => {
      const lokiResult = screen.getByTestId("sigma-validation-result-loki");
      expect(within(lokiResult).getByText("Invalid")).toBeInTheDocument();
      expect(within(lokiResult).getByText("64 ms")).toBeInTheDocument();
      expect(within(lokiResult).getByText("No matching streams found")).toBeInTheDocument();
    });

    // Verify earliest parameter was forwarded
    const splunkCall = mockInvoke.mock.calls.find(
      ([cmd, args]) =>
        cmd === "sigma_validate_live" && (args as Record<string, unknown>)?.target === "splunk",
    );
    expect(splunkCall?.[1]).toMatchObject({
      target: "splunk",
      earliest: "-4h",
      latest: "now",
    });
  });

  it("keeps live validation buttons disabled for unconfigured targets", async () => {
    const user = userEvent.setup();
    const unconfiguredTargets: SigmaValidationTargetStatus[] = [
      {
        target: "splunk",
        label: "Splunk (splunk-dev-splunk-1)",
        endpoint: "",
        configured: false,
        healthy: false,
        message: "Configure Splunk URL in Settings",
      },
      {
        target: "loki",
        label: "Grafana Loki",
        endpoint: "",
        configured: false,
        healthy: false,
        message: "Configure Loki URL in Settings",
      },
    ];

    mockInvoke.mockImplementation(async (cmd: string) => {
      if (cmd === "sigma_validation_targets") return unconfiguredTargets;
      if (cmd === "sigma_transpile") return SAMPLE_TRANSPILE_RESPONSE;
      return {};
    });

    render(<SigmaStudioWorkbench onStatus={vi.fn()} />);
    await user.click(screen.getByRole("button", { name: /Transpile Rule/i }));

    await waitFor(() => {
      expect(screen.getByTestId("sigma-query-spl")).toBeInTheDocument();
    });

    expect(screen.getAllByText("Not Configured")).toHaveLength(2);
    expect(screen.getByRole("button", { name: /Validate in Splunk/i })).toBeDisabled();
    expect(screen.getByRole("button", { name: /Validate in Loki/i })).toBeDisabled();
  });
});
