import { cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import axe from "axe-core";
import { afterEach, describe, expect, it, vi } from "vitest";
import { buildDevPreviewOsintCatalog, buildDevPreviewOsintLookup } from "../ipc/devPreviewOsint";
import type { AlertQueueItem } from "../types";
import { OsintLookupPanel } from "../views/tools/OsintLookupPanel";

const mockInvoke = vi.fn();

vi.mock("@tauri-apps/api/core", () => ({
  invoke: (...args: unknown[]) => mockInvoke(...args),
}));

async function expectNoSevereA11y(container: HTMLElement) {
  const results = await axe.run(container, {
    rules: { "color-contrast": { enabled: false } },
  });
  const severe = results.violations.filter(
    (v) => v.impact === "critical" || v.impact === "serious",
  );
  expect(severe.map((v) => `${v.id}: ${v.help}`)).toEqual([]);
}

const SAMPLE_CATALOG = buildDevPreviewOsintCatalog(true, false, new Set());

const SAMPLE_QUEUE_ITEMS: AlertQueueItem[] = [
  {
    id: "al-pub-1",
    workspace_id: "ws_default",
    source: "splunk_es",
    external_id: "EXT-1",
    title: "Exploit attempt for CVE-2024-3094",
    severity: "critical",
    status: "new",
    disposition: "open",
    assignee: "",
    tenant_id: "acme",
    occurred_at: "2026-12-10T10:00:00Z",
    updated_at: "2026-12-10T10:00:00Z",
    unread: true,
    summary: "Public scanner 1.1.1.1 and internal host 10.0.0.5",
    raw_json: {},
    entities: ["1.1.1.1", "10.0.0.5"],
    evidence: {
      ui_card_type: "siem_notable",
      facts: [],
      observables: [],
      network: { src_ip: "1.1.1.1", dest_ip: "10.0.0.5" },
    },
  },
];

describe("OSINT Enrichment Workbench", () => {
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
    mockInvoke.mockReset();
    localStorage.clear();
  });

  it("shows only enabled zero-key feeds by default, collapses optional feeds, and filters private Queue IOCs", async () => {
    const user = userEvent.setup();
    const onOpenSettings = vi.fn();
    mockInvoke.mockImplementation(async (cmd: string) => {
      if (cmd === "get_osint_feed_catalog") return SAMPLE_CATALOG;
      return {};
    });

    const { container } = render(
      <OsintLookupPanel
        queueItems={SAMPLE_QUEUE_ITEMS}
        onOpenOsintSettings={onOpenSettings}
        onStatus={vi.fn()}
      />,
    );

    await waitFor(() => {
      expect(screen.getByTestId("osint-active-feed-shodan_internetdb")).toBeInTheDocument();
    });

    expect(screen.getByTestId("osint-active-feed-rdap_bgp")).toBeInTheDocument();
    expect(screen.getByTestId("osint-active-feed-crt_sh")).toBeInTheDocument();
    expect(screen.getByTestId("osint-active-feed-nvd_epss")).toBeInTheDocument();
    expect(screen.getByTestId("osint-active-feed-cisa_kev")).toBeInTheDocument();
    expect(screen.getByTestId("osint-active-feed-osv_dev")).toBeInTheDocument();
    expect(screen.queryByTestId("osint-active-feed-virustotal")).not.toBeInTheDocument();

    // Queue IOCs rail includes public 1.1.1.1 & CVE-2024-3094, excludes private 10.0.0.5
    const queuePanel = screen.getByRole("tabpanel");
    expect(within(queuePanel).getByText("CVE-2024-3094")).toBeInTheDocument();
    expect(within(queuePanel).getByText("1.1.1.1")).toBeInTheDocument();
    expect(within(queuePanel).queryByText("10.0.0.5")).not.toBeInTheDocument();

    // Optional feeds disclosure is collapsed by default; expand to access Configure button
    const disclosure = screen.getByTestId("osint-optional-feeds-disclosure");
    expect(disclosure).not.toHaveAttribute("open");
    await user.click(disclosure.querySelector("summary")!);
    expect(disclosure).toHaveAttribute("open");

    await user.click(within(disclosure).getByRole("button", { name: /Configure in Settings/i }));
    expect(onOpenSettings).toHaveBeenCalledTimes(1);

    await expectNoSevereA11y(container);
  });

  it("sorts active hits by severity, hides non-applicable & unconfigured feeds, opens inspector, and pivots to AI Hunt", async () => {
    const user = userEvent.setup();
    const onPivotToHunt = vi.fn();
    mockInvoke.mockImplementation(async (cmd: string, args?: Record<string, unknown>) => {
      if (cmd === "get_osint_feed_catalog") return SAMPLE_CATALOG;
      if (cmd === "lookup_ioc_intel") {
        return buildDevPreviewOsintLookup(String(args?.indicator ?? ""), SAMPLE_CATALOG);
      }
      return {};
    });

    const { container } = render(
      <OsintLookupPanel onPivotToHunt={onPivotToHunt} onStatus={vi.fn()} />,
    );

    await waitFor(() => {
      expect(screen.getByTestId("osint-active-feed-nvd_epss")).toBeInTheDocument();
    });

    await user.click(screen.getByTestId("osint-sample-CVE-2024-3094"));

    await waitFor(() => {
      expect(screen.getByTestId("osint-results-section")).toBeInTheDocument();
    });

    // Only CVE-applicable active feeds render as cards (nvd_epss, cisa_kev, osv_dev)
    expect(screen.getByTestId("osint-hit-nvd_epss")).toBeInTheDocument();
    expect(screen.getByTestId("osint-hit-cisa_kev")).toBeInTheDocument();
    expect(screen.getByTestId("osint-hit-osv_dev")).toBeInTheDocument();
    expect(screen.queryByTestId("osint-hit-shodan_internetdb")).not.toBeInTheDocument();
    expect(screen.queryByTestId("osint-hit-virustotal")).not.toBeInTheDocument();

    // Hidden footer summarizes unconfigured + N/A feeds
    expect(screen.getByTestId("osint-hidden-feeds-disclosure")).toBeInTheDocument();

    // Open inspector sheet for NVD
    const nvdCard = screen.getByTestId("osint-hit-nvd_epss");
    await user.click(within(nvdCard).getByRole("button", { name: /Inspect/i }));
    expect(await screen.findByText(/Structured telemetry fields/i)).toBeInTheDocument();

    // Close sheet & pivot to AI Hunt
    await user.keyboard("{Escape}");
    await user.click(screen.getByRole("button", { name: /Hunt in AI Chat/i }));
    expect(onPivotToHunt).toHaveBeenCalledWith(expect.stringContaining("CVE-2024-3094"));

    await expectNoSevereA11y(container);
  });

  it("flags private/RFC 1918 indicators inline in command bar", async () => {
    const user = userEvent.setup();
    mockInvoke.mockImplementation(async (cmd: string) => {
      if (cmd === "get_osint_feed_catalog") return SAMPLE_CATALOG;
      return {};
    });

    render(<OsintLookupPanel onStatus={vi.fn()} />);
    const input = screen.getByLabelText("IOC indicator");
    await user.type(input, "10.0.0.5");
    expect(screen.getByTestId("osint-private-warning")).toBeInTheDocument();
  });
});
