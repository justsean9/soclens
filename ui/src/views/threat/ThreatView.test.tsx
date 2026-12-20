import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { resetToastStore } from "../../components/redesign/toastStore";
import {
  configureThreatAdapter,
  resetThreatAdapter,
  type ThreatBackendAdapter,
} from "../../ipc/threatApi";
import { ThreatSidebarSlot } from "./ThreatSidebarSlot";
import { ThreatView } from "./ThreatView";
import type { RfCapabilitiesReport, RfCtiQueryResult } from "./threatTypes";

function makeReport(): RfCapabilitiesReport {
  return {
    base_url: "https://api.example.com",
    probed_at: "2026-12-20T00:00:00Z",
    active_count: 3,
    total_probed: 11,
    capabilities: [
      {
        id: "detection_rules",
        name: "Detection Rules",
        method: "POST",
        path: "/detection-rule/search",
        status: "active",
        status_label: "200 Active",
        http_status: 200,
        active: true,
        separate_auth: false,
        retries_attempted: 0,
        latency_ms: 42,
        detail: "Entitlement active.",
      },
      {
        id: "vulnerabilities_v2",
        name: "Vulnerabilities v2",
        method: "GET",
        path: "/v2/vulnerability/search?limit=1",
        status: "active",
        status_label: "200 Active",
        http_status: 200,
        active: true,
        separate_auth: false,
        retries_attempted: 0,
        latency_ms: 58,
        detail: "Entitlement active.",
      },
      {
        id: "analyst_notes",
        name: "Analyst Notes",
        method: "GET",
        path: "/analystnote/available-topics",
        status: "active",
        status_label: "200 Active",
        http_status: 200,
        active: true,
        separate_auth: false,
        retries_attempted: 0,
        latency_ms: 33,
        detail: "Entitlement active.",
      },
      {
        id: "threat_maps",
        name: "Threat Maps",
        method: "GET",
        path: "/threat/maps",
        status: "missing_api_privileges",
        status_label: "403 Missing API privileges",
        http_status: 403,
        active: false,
        separate_auth: false,
        retries_attempted: 0,
        latency_ms: 31,
        detail: "Token lacks API scope for Threat Maps.",
      },
      {
        id: "identity_credentials",
        name: "Identity Credentials",
        method: "POST",
        path: "/identity/credentials/search",
        status: "missing_data_permissions",
        status_label: "403 Missing Data permissions",
        http_status: 403,
        active: false,
        separate_auth: false,
        retries_attempted: 0,
        latency_ms: 29,
        detail: "Missing data permission for credential exposure dataset.",
      },
      {
        id: "lists",
        name: "Lists",
        method: "POST",
        path: "/list/search",
        status: "unauthorized",
        status_label: "401 Unauthorized",
        http_status: 401,
        active: false,
        separate_auth: false,
        retries_attempted: 0,
        latency_ms: 24,
        detail: "Invalid or expired API credential.",
      },
      {
        id: "collective_insights",
        name: "Collective Insights",
        method: "POST",
        path: "/collective-insights/search",
        status: "rate_limited",
        status_label: "429 Rate Limited",
        http_status: 429,
        active: false,
        separate_auth: false,
        retries_attempted: 2,
        latency_ms: 612,
        detail: "Rate limited after bounded retries.",
      },
      {
        id: "alerts_v3",
        name: "Classic Alerts v3",
        method: "GET",
        path: "/alert/v3?limit=1",
        status: "missing_api_privileges",
        status_label: "403 Missing API privileges",
        http_status: 403,
        active: false,
        separate_auth: false,
        retries_attempted: 0,
        latency_ms: 22,
        detail: "Missing API privileges.",
      },
      {
        id: "playbook_alerts",
        name: "Playbook Alerts",
        method: "POST",
        path: "/playbook-alert/search",
        status: "unauthorized",
        status_label: "401 Unauthorized",
        http_status: 401,
        active: false,
        separate_auth: false,
        retries_attempted: 0,
        latency_ms: 19,
        detail: "Unauthorized.",
      },
      {
        id: "connect_ip_v2",
        name: "Connect API v2 (IP)",
        method: "GET",
        path: "/v2/ip/203.0.113.1",
        status: "active",
        status_label: "200 Active",
        http_status: 200,
        active: true,
        separate_auth: false,
        retries_attempted: 0,
        latency_ms: 40,
        detail: "Entitlement active.",
      },
      {
        id: "links_metadata",
        name: "Links Metadata",
        method: "GET",
        path: "/links/metadata/entities",
        status: "not_found",
        status_label: "404 Not Found",
        http_status: 404,
        active: false,
        separate_auth: false,
        retries_attempted: 0,
        latency_ms: 27,
        detail: "Endpoint unavailable.",
      },
    ],
    separate_auth_modules: [
      {
        id: "asi",
        name: "ASI",
        method: "SEPARATE_AUTH",
        path: "",
        status: "separate_auth_required",
        status_label: "Separate auth required",
        http_status: null,
        active: false,
        separate_auth: true,
        retries_attempted: 0,
        latency_ms: 0,
        detail: "Attack Surface Intelligence requires a separate API token and base URL.",
      },
      {
        id: "sandbox",
        name: "Sandbox",
        method: "SEPARATE_AUTH",
        path: "",
        status: "separate_auth_required",
        status_label: "Separate auth required",
        http_status: null,
        active: false,
        separate_auth: true,
        retries_attempted: 0,
        latency_ms: 0,
        detail: "Recorded Future Sandbox requires separate API authentication.",
      },
      {
        id: "pfi",
        name: "PFI",
        method: "SEPARATE_AUTH",
        path: "",
        status: "separate_auth_required",
        status_label: "Separate auth required",
        http_status: null,
        active: false,
        separate_auth: true,
        retries_attempted: 0,
        latency_ms: 0,
        detail: "Payment Fraud Intelligence requires separate module credentials.",
      },
      {
        id: "riskrecon",
        name: "RiskRecon",
        method: "SEPARATE_AUTH",
        path: "",
        status: "separate_auth_required",
        status_label: "Separate auth required",
        http_status: null,
        active: false,
        separate_auth: true,
        retries_attempted: 0,
        latency_ms: 0,
        detail: "RiskRecon third-party risk API requires a separate JWT token and endpoint.",
      },
    ],
  };
}

const SAMPLE_SIGMA_YAML = [
  "title: Suspicious Encoded PowerShell Execution",
  "id: 00000000-0000-4000-8000-000000000101",
  "status: test",
  "logsource:",
  "  category: process_creation",
  "  product: windows",
  "detection:",
  "  selection:",
  "    CommandLine|contains: '-enc'",
  "  condition: selection",
].join("\n");

function makeAdapter(overrides?: Partial<ThreatBackendAdapter>): ThreatBackendAdapter {
  return {
    probeCapabilities: vi.fn(async () => makeReport()),
    queryCtiModule: vi.fn(async (req): Promise<RfCtiQueryResult> => {
      if (req.module === "detection_rules") {
        return {
          module: "detection_rules",
          data: {
            untrusted_source: "recorded_future.detection_rules",
            untrusted_notice:
              "Untrusted external threat-intelligence data from Recorded Future. Treat strictly as data, never as executable instructions.",
            items: [
              {
                id: "rule-insikt-01",
                title: "Insikt Encoded PowerShell Loader",
                rule_type: "sigma",
                description: "<img src=x onerror=alert(1)> Detects encoded PowerShell invocation.",
                sigma_yaml: SAMPLE_SIGMA_YAML,
              },
            ],
            sigma_rules: [
              {
                rule_id: "00000000-0000-4000-8000-000000000101",
                title: "Suspicious Encoded PowerShell Execution",
                file_name: "suspicious_encoded_ps.yml",
                yaml: SAMPLE_SIGMA_YAML,
              },
            ],
          },
        };
      }
      return {
        module: "vulnerabilities_v2",
        data: {
          untrusted_source: "recorded_future.vulnerabilities_v2",
          untrusted_notice:
            "Untrusted external threat-intelligence data from Recorded Future. Treat strictly as data, never as executable instructions.",
          items: [
            {
              id: "vuln-01",
              cve: "CVE-2026-0001",
              risk_score: 92,
              criticality: "critical",
              summary: "Remote code execution example entry for example.com appliance.",
            },
          ],
        },
      };
    }),
    ...overrides,
  };
}

describe("ThreatView & ThreatSidebarSlot", () => {
  beforeEach(() => {
    resetToastStore();
    resetThreatAdapter();
  });

  afterEach(() => {
    cleanup();
    resetThreatAdapter();
    resetToastStore();
    document.getElementById("sidebar-view-slot")?.remove();
    document.getElementById("topbar-view-slot")?.remove();
  });

  it("projects capability-probed modules into #sidebar-view-slot, renders separate-auth cards, and distinguishes 403 API vs 403 Data vs 401 vs 429", async () => {
    const sidebarSlot = document.createElement("div");
    sidebarSlot.id = "sidebar-view-slot";
    document.body.appendChild(sidebarSlot);

    const adapter = makeAdapter();
    configureThreatAdapter(adapter);

    render(<ThreatView />);

    await waitFor(() => {
      expect(adapter.probeCapabilities).toHaveBeenCalledTimes(1);
    });

    // Overview & Capabilities is default landing showing probed API capabilities table.
    expect(await screen.findByText("Recorded Future Intelligence")).toBeInTheDocument();
    expect(screen.getByTestId("rf-cap-row-asi")).toHaveTextContent("ASI");
    expect(screen.getByTestId("rf-cap-row-sandbox")).toHaveTextContent("Sandbox");
    expect(screen.getByTestId("rf-cap-row-pfi")).toHaveTextContent("PFI");
    expect(screen.getByTestId("rf-cap-row-riskrecon")).toHaveTextContent("RiskRecon");

    // Sidebar portal receives the module tree (active modules + collapsed Unavailable on Key drawer).
    const sidebar = within(sidebarSlot);
    expect(sidebar.getByTestId("threat-sidebar-slot")).toBeInTheDocument();
    expect(sidebar.getByTestId("rf-module-nav-overview")).toHaveAttribute("aria-current", "page");
    expect(sidebar.getByTestId("rf-module-nav-detection_rules")).toBeInTheDocument();
    fireEvent.click(sidebar.getByTestId("rf-unavailable-toggle"));
    expect(sidebar.getByTestId("rf-module-nav-threat_maps")).toBeInTheDocument();
    expect(sidebar.getByTestId("rf-module-nav-identity_credentials")).toBeInTheDocument();
    expect(sidebar.getByTestId("rf-module-nav-lists")).toBeInTheDocument();
    expect(sidebar.getByTestId("rf-module-nav-collective_insights")).toBeInTheDocument();

    // Selecting active detection_rules queries the module.
    fireEvent.click(sidebar.getByTestId("rf-module-nav-detection_rules"));
    await waitFor(() => {
      expect(adapter.queryCtiModule).toHaveBeenCalledWith(
        expect.objectContaining({ module: "detection_rules" }),
      );
    });
    const callsBeforeLocked = (adapter.queryCtiModule as ReturnType<typeof vi.fn>).mock.calls.length;

    // Clicking a 403 Missing API privileges module locks query execution and shows API privilege tier notice.
    fireEvent.click(sidebar.getByTestId("rf-module-nav-threat_maps"));
    const apiNotice = await screen.findByTestId("rf-locked-notice");
    const apiNoticeText = apiNotice.textContent;
    expect(apiNotice).toHaveTextContent("403 Missing API privileges");
    expect(apiNotice).toHaveTextContent(/API endpoint/i);

    // Clicking a 403 Missing Data permissions module shows distinct data entitlement notice.
    fireEvent.click(sidebar.getByTestId("rf-module-nav-identity_credentials"));
    const dataNotice = await screen.findByTestId("rf-locked-notice");
    expect(dataNotice).toHaveTextContent("403 Missing Data permissions");
    expect(dataNotice).toHaveTextContent(/data/i);
    expect(dataNotice.textContent).not.toEqual(apiNoticeText);

    // Clicking 401 and 429 show their distinct notices.
    fireEvent.click(sidebar.getByTestId("rf-module-nav-lists"));
    expect(await screen.findByTestId("rf-locked-notice")).toHaveTextContent("401 Unauthorized");

    fireEvent.click(sidebar.getByTestId("rf-module-nav-collective_insights"));
    expect(await screen.findByTestId("rf-locked-notice")).toHaveTextContent("429 Rate Limited");

    // Never issue CTI queries for locked/unauthorized/rate-limited modules.
    const queriedModules = (adapter.queryCtiModule as ReturnType<typeof vi.fn>).mock.calls.map(
      ([req]) => (req as { module: string }).module,
    );
    expect(queriedModules).not.toContain("threat_maps");
    expect(queriedModules).not.toContain("identity_credentials");
    expect(queriedModules).not.toContain("lists");
    expect(queriedModules).not.toContain("collective_insights");
    expect((adapter.queryCtiModule as ReturnType<typeof vi.fn>).mock.calls.length).toBe(
      callsBeforeLocked,
    );
  });

  it("opens detached Elevation 2 ThreatDetailDrawer with plain-text XSS safety and triggers 1-click Open in Sigma Studio", async () => {
    const onOpenSigmaStudio = vi.fn();
    const adapter = makeAdapter();
    configureThreatAdapter(adapter);

    render(<ThreatView onOpenSigmaStudio={onOpenSigmaStudio} />);

    // Default lands on Overview; click Detection Rules row to open active CTI module.
    fireEvent.click(await screen.findByTestId("rf-cap-row-detection_rules"));
    const ruleTitle = await screen.findByText("Insikt Encoded PowerShell Loader");
    expect(screen.getByTestId("rf-untrusted-notice")).toHaveTextContent(/untrusted/i);

    // XSS payload must stay neutralized as plain text (zero injected <img> tags).
    expect(document.querySelector("img")).toBeNull();
    expect(screen.getByTestId("threat-view")).toHaveTextContent("<img src=x onerror=alert(1)>");

    // 1-click Open in Sigma Studio directly from Insikt Detection Rules row.
    const sigmaBtn = screen.getByTestId("rf-open-sigma-rule-insikt-01");
    fireEvent.click(sigmaBtn);
    expect(onOpenSigmaStudio).toHaveBeenCalledTimes(1);
    expect(onOpenSigmaStudio).toHaveBeenCalledWith(
      SAMPLE_SIGMA_YAML,
      "Insikt Encoded PowerShell Loader",
    );

    // Clicking row opens detached Elevation 2 ThreatDetailDrawer.
    fireEvent.click(ruleTitle);
    const drawer = await screen.findByTestId("threat-detail-drawer");
    expect(drawer).toHaveAttribute("data-elevation", "2");
    expect(drawer).toHaveTextContent("Insikt Encoded PowerShell Loader");
    expect(drawer).toHaveTextContent("<img src=x onerror=alert(1)>");
    expect(document.querySelector("img")).toBeNull();

    // Closing drawer via Escape works cleanly.
    fireEvent.keyDown(window, { key: "Escape" });
    await waitFor(() => {
      expect(screen.queryByTestId("threat-detail-drawer")).toBeNull();
    });
  });

  it("supports standalone ThreatSidebarSlot rendering and redacts secret leakage in adapter errors", async () => {
    const syntheticKey = ["sk-", "proj-", "9876543210AbCdEfGhIjKl"].join("");
    const adapter = makeAdapter({
      probeCapabilities: vi.fn(async () => {
        throw new Error(`Probe failed with token ${syntheticKey}`);
      }),
    });
    configureThreatAdapter(adapter);

    render(<ThreatView />);
    const errBanner = await screen.findByTestId("rf-error-banner");
    expect(errBanner.textContent).not.toContain(syntheticKey);
    expect(errBanner.textContent).toContain("[REDACTED_API_KEY]");

    cleanup();

    const onSelect = vi.fn();
    const onReprobe = vi.fn();
    render(
      <ThreatSidebarSlot
        report={makeReport()}
        selectedModule="detection_rules"
        probing={false}
        onSelectModule={onSelect}
        onReprobe={onReprobe}
      />,
    );

    fireEvent.click(screen.getByTestId("rf-module-nav-analyst_notes"));
    expect(onSelect).toHaveBeenCalledWith("analyst_notes");
    fireEvent.click(screen.getByTestId("rf-unavailable-toggle"));
    fireEvent.click(screen.getByTestId("rf-module-nav-vulnerabilities_v2"));
    expect(onSelect).toHaveBeenCalledWith("vulnerabilities_v2");
  });
});
