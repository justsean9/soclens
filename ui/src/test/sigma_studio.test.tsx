import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import {
  sigmaStudioApi,
  type SigmaTranspileResponse,
  type SigmaValidateLiveResponse,
  type SigmaValidationTargetStatus,
} from "../ipc/sigmaStudioApi";
import { ToolsView } from "../views/ToolsView";
import { MitreAttackHeatmapPanel } from "../views/tools/MitreAttackHeatmapPanel";
import { OsintLookupPanel } from "../views/tools/OsintLookupPanel";
import { SigmaStudioWorkbench } from "../views/tools/SigmaStudioWorkbench";
import { buildMitreHeatmap } from "../lib/mitreMatrixData";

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
    label: "Splunk (splunk.example.invalid)",
    endpoint: "https://splunk.example.invalid:8089",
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

describe("Sigma Studio IPC Contract & Analyst Tools UI", () => {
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

  it("renders Sigma Studio inside Analyst ToolsView without requiring Admin privileges", async () => {
    const user = userEvent.setup();
    mockInvoke.mockImplementation(async (cmd: string) => {
      if (cmd === "sigma_validation_targets") return HEALTHY_TARGETS;
      if (cmd === "list_sigma_library") return [];
      return {};
    });

    render(<ToolsView onStatus={vi.fn()} />);

    const sigmaTab = screen.getByTestId("tools-tab-sigma");
    expect(sigmaTab).toBeInTheDocument();
    expect(screen.getByTestId("tools-tab-osint")).toBeInTheDocument();

    await waitFor(() => {
      expect(screen.getByTestId("sigma-studio-workbench")).toBeInTheDocument();
      expect(screen.getByText("Splunk (splunk.example.invalid)")).toBeInTheDocument();
    });

    await user.click(screen.getByTestId("tools-tab-osint"));
    expect(screen.getByTestId("osint-lookup-panel")).toBeInTheDocument();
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
      expect(screen.getByText("Splunk (splunk.example.invalid)")).toBeInTheDocument();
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
    mockInvoke.mockImplementation(async (cmd: string) => {
      if (cmd === "sigma_validation_targets") return HEALTHY_TARGETS;
      if (cmd === "sigma_transpile") {
        throw new Error("YAML parse error at line 4: mapping values are not allowed");
      }
      return {};
    });

    render(<SigmaStudioWorkbench onStatus={vi.fn()} />);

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
      expect(screen.getByText("Splunk (splunk.example.invalid)")).toBeInTheDocument();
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
    const unconfiguredTargets: SigmaValidationTargetStatus[] = [
      {
        target: "splunk",
        label: "Splunk (splunk.example.invalid)",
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

    await waitFor(() => {
      expect(screen.getByTestId("sigma-query-spl")).toBeInTheDocument();
    });

    expect(screen.getAllByText("Not Configured")).toHaveLength(2);
    expect(screen.getByRole("button", { name: /Validate in Splunk/i })).toBeDisabled();
    expect(screen.getByRole("button", { name: /Validate in Loki/i })).toBeDisabled();
  });

  it("renders OSINT sample IOC chips, disabled Enrich button, and feed readiness summary", async () => {
    const user = userEvent.setup();
    mockInvoke.mockImplementation(async (cmd: string) => {
      if (cmd === "get_osint_feed_catalog") {
        return { osint_enabled: true, recorded_future_enabled: false, feeds: [] };
      }
      return {};
    });
    render(<OsintLookupPanel onStatus={vi.fn()} />);

    expect(screen.getByTestId("osint-readiness-summary")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /^Enrich/i })).toBeDisabled();

    const input = screen.getByLabelText("IOC indicator");
    await user.type(input, "1.1.1.1");
    expect(input).toHaveValue("1.1.1.1");
    expect(screen.getByRole("button", { name: /^Enrich/i })).toBeEnabled();
  });

  it("extracts MITRE technique IDs from evidence, tags, entities, and title and supports Active Only filter", async () => {
    const user = userEvent.setup();
    mockInvoke.mockResolvedValue([]);
    const alerts = [
      {
        id: "ES-NOTABLE-4821",
        workspace_id: "ws_default",
        source: "splunk_es",
        external_id: "ES-NOTABLE-4821",
        title: "Encoded PowerShell Download Cradle",
        severity: "high",
        status: "in_progress",
        disposition: "",
        assignee: "analyst.demo",
        tenant_id: "acme-corp",
        entities: ["T1059.001", "WS-FIN-042"],
        summary: "PowerShell cradle",
        raw_json: {},
        occurred_at: "2026-12-06T13:45:00Z",
        updated_at: "2026-12-06T13:45:00Z",
        unread: true,
        evidence: {
          ui_card_type: "siem_notable",
          facts: [],
          observables: [],
          network: {
            mitre_techniques: ["T1059.001", "T1071.001"],
          },
        },
      },
    ];

    const summary = buildMitreHeatmap(alerts, []);
    expect(summary.observedCount).toBe(2);
    expect(summary.cellsById["T1059.001"].alertHits).toHaveLength(1);
    expect(summary.cellsById["T1071.001"].alertHits).toHaveLength(1);

    render(<MitreAttackHeatmapPanel queueItems={alerts} />);
    expect(screen.getByText("Observed: 2")).toBeInTheDocument();

    const toggle = screen.getByTestId("mitre-active-only-toggle");
    await user.click(toggle);
    expect(toggle).toHaveAttribute("aria-pressed", "true");
    expect(screen.getByText("Execution")).toBeInTheDocument();
    expect(screen.queryByText("Reconnaissance")).not.toBeInTheDocument();
  });

  it("renders ToolsView without a 1600px max-width cap and switches cleanly across all 4 tabs", async () => {
    const user = userEvent.setup();
    mockInvoke.mockImplementation(async (cmd: string) => {
      if (cmd === "sigma_validation_targets") return HEALTHY_TARGETS;
      if (cmd === "list_sigma_library") return [];
      if (cmd === "get_structured_settings") return { settings: [] };
      if (cmd === "servicenow_search_records") return { records: [] };
      if (cmd === "list_salesforce_instances") return [];
      return {};
    });

    render(<ToolsView onStatus={vi.fn()} />);

    const view = screen.getByTestId("tools-view");
    expect(view.innerHTML).not.toContain("max-w-[1600px]");

    await user.click(screen.getByTestId("tools-tab-osint"));
    expect(screen.getByTestId("osint-lookup-panel")).toBeInTheDocument();

    await user.click(screen.getByTestId("tools-tab-cases"));
    expect(screen.getByTestId("cases-tickets-panel")).toBeInTheDocument();

    await user.click(screen.getByTestId("tools-tab-attack"));
    expect(screen.getByTestId("mitre-attack-heatmap-panel")).toBeInTheDocument();
    expect(screen.getByTestId("mitre-legend")).toBeInTheDocument();
  });

  it("supports OSINT multi-feed verdict filters and Clear reset", async () => {
    const user = userEvent.setup();
    mockInvoke.mockImplementation(async (cmd: string) => {
      if (cmd === "get_osint_feed_catalog") {
        return {
          osint_enabled: true,
          recorded_future_enabled: false,
          feeds: [
            {
              id: "rdap_bgp",
              display_name: "RIPEstat BGP / ASN",
              tier: "zero_key",
              category: "Infrastructure",
              supported_kinds: ["ipv4", "ipv6"],
              description: "BGP routing",
              what_it_returns: "Prefix and ASN",
              enabled: true,
              configured: true,
              setting_key: null,
              setting_label: null,
              cache_note: "Live",
            },
          ],
        };
      }
      if (cmd === "lookup_ioc_intel") {
        return {
          indicator: "1.1.1.1",
          kind: "ipv4",
          feeds: [
            { feed: "threatfox", display_name: "ThreatFox", status: "ok", verdict: "malicious", summary: "C2 hit" },
            { feed: "abuseipdb", display_name: "AbuseIPDB v2", status: "ok", verdict: "suspicious", summary: "Reported IP" },
            { feed: "rdap_bgp", display_name: "RIPEstat BGP / ASN", status: "ok", verdict: "clean", summary: "ASN 64496" },
          ],
        };
      }
      return {};
    });

    render(<OsintLookupPanel onStatus={vi.fn()} />);
    await user.click(screen.getByTestId("osint-sample-1.1.1.1"));

    await waitFor(() => {
      expect(screen.getByTestId("osint-results-section")).toBeInTheDocument();
    });

    expect(screen.getByText("ThreatFox")).toBeInTheDocument();
    expect(screen.getByText("RIPEstat BGP / ASN")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: /Findings \(2\)/i }));
    expect(screen.getByText("ThreatFox")).toBeInTheDocument();
    expect(screen.queryByText("RIPEstat BGP / ASN")).not.toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: /Info & Clean \(1\)/i }));
    expect(screen.getByText("RIPEstat BGP / ASN")).toBeInTheDocument();
    expect(screen.queryByText("ThreatFox")).not.toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: /^Clear$/i }));
    expect(screen.getByTestId("osint-readiness-summary")).toBeInTheDocument();
  });

  it("renders MITRE legend, hides non-matching columns on search, and updates inspector on cell click", async () => {
    const user = userEvent.setup();
    mockInvoke.mockResolvedValue([]);
    render(<MitreAttackHeatmapPanel queueItems={[]} />);

    expect(screen.getByTestId("mitre-legend")).toBeInTheDocument();

    const search = screen.getByLabelText("Filter MITRE techniques");
    await user.type(search, "PowerShell");
    expect(screen.getByTestId("mitre-cell-T1059.001")).toBeInTheDocument();
    expect(screen.queryByText("Reconnaissance")).not.toBeInTheDocument();

    await user.click(screen.getByLabelText("Clear technique filter"));
    expect(screen.getByText("Reconnaissance")).toBeInTheDocument();

    await user.click(screen.getByTestId("mitre-cell-T1595"));
    expect(screen.getByTestId("mitre-technique-inspector")).toHaveTextContent("Active Scanning");
  });
});
