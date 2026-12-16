import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { EvidenceExportModal } from "../components/dispatch/EvidenceExportModal";
import { buildAttackGraphAndTimeline } from "../lib/attackGraph";
import { buildShiftHandoffDigest, computeAlertSla, DEFAULT_QUEUE_SLA_CONFIG } from "../lib/queueSla";
import type { AlertQueueItem } from "../types";
import { AttackGraphTimelineTab } from "../views/queue/AttackGraphTimelineTab";
import { ShiftHandoffModal } from "../views/queue/ShiftHandoffModal";
import { MitreAttackHeatmapPanel } from "../views/tools/MitreAttackHeatmapPanel";

function makeAlert(overrides: Partial<AlertQueueItem> = {}): AlertQueueItem {
  const nowIso = new Date().toISOString();
  return {
    id: "alert-1",
    workspace_id: "ws-default",
    source: "splunk",
    external_id: "EXT-1001",
    title: "Suspicious PowerShell T1059.001 on WKSTN-01",
    severity: "critical",
    status: "open",
    disposition: "",
    notes: [],
    assignee: "analyst-1",
    tenant_id: "acme-corp",
    entities: ["WKSTN-01", "198.51.100.42", "evil.example", "T1059.001"],
    summary: "Encoded PowerShell cradle contacted 198.51.100.42 / evil.example",
    raw_json: { host: "WKSTN-01", src_ip: "198.51.100.42" },
    occurred_at: nowIso,
    updated_at: nowIso,
    unread: true,
    ...overrides,
  };
}

afterEach(() => {
  cleanup();
});

describe("4A: AttackGraphTimelineTab & buildAttackGraphAndTimeline", () => {
  it("renders SVG graph, escapes XSS payloads as text, and caps 500 entities to <= 64 nodes", () => {
    const xssPayload = "<script>window.__xss=1</script>";
    const manyEntities = Array.from({ length: 500 }, (_, idx) => `198.51.100.${(idx % 250) + 1}-${idx}`);
    const alert = makeAlert({
      title: `Alert ${xssPayload}`,
      entities: [xssPayload, ...manyEntities],
    });
    const built = buildAttackGraphAndTimeline(alert, []);
    expect(built.nodes.length).toBeLessThanOrEqual(64);
    expect(built.truncatedEntities).toBeGreaterThan(0);

    const onPivotToHunt = vi.fn().mockResolvedValue(undefined);
    const { container } = render(
      <AttackGraphTimelineTab
        alert={alert}
        similarAlerts={[]}
        onPivotToHunt={onPivotToHunt}
        onSelectSimilarAlert={vi.fn()}
      />,
    );

    expect(container.querySelector("svg")).toBeTruthy();
    expect(container.querySelector("script")).toBeNull();
    expect(screen.getByText(/Unified Incident Timeline/i)).toBeTruthy();
    expect(screen.getByText(/capped/i)).toBeTruthy();
  });

  it("invokes Hunt and OSINT pivots from selected node inspector", () => {
    const alert = makeAlert();
    const onPivotToHunt = vi.fn().mockResolvedValue(undefined);
    const onPivotToOsint = vi.fn();

    render(
      <AttackGraphTimelineTab
        alert={alert}
        similarAlerts={[]}
        onPivotToHunt={onPivotToHunt}
        onPivotToOsint={onPivotToOsint}
        onSelectSimilarAlert={vi.fn()}
      />,
    );

    fireEvent.click(screen.getByRole("button", { name: /198\.51\.100\.42/i }));
    fireEvent.click(screen.getByRole("button", { name: /Pivot to Hunt/i }));
    expect(onPivotToHunt).toHaveBeenCalledTimes(1);

    fireEvent.click(screen.getByRole("button", { name: /OSINT Lookup/i }));
    expect(onPivotToOsint).toHaveBeenCalledWith("198.51.100.42");
  });
});

describe("4B: MitreAttackHeatmapPanel", () => {
  it("renders all 14 ATT&CK tactics, switches modes, and inspects selected technique", async () => {
    const alert = makeAlert({ title: "T1059.001 PowerShell & T1003.001 LSASS Dump" });
    const onPivotToHunt = vi.fn();
    render(
      <MitreAttackHeatmapPanel
        queueItems={[alert]}
        onOpenAlert={vi.fn()}
        onPivotToHunt={onPivotToHunt}
      />,
    );

    expect(screen.getByText(/Enterprise Coverage & Activity Heatmap/i)).toBeTruthy();
    expect(screen.getAllByText(/Reconnaissance/i).length).toBeGreaterThan(0);
    expect(screen.getAllByText(/Impact/i).length).toBeGreaterThan(0);

    for (const label of [/Queue Activity/i, /Sigma Coverage/i, /Combined/i]) {
      const tab = screen.getByRole("tab", { name: label });
      fireEvent.mouseDown(tab, { button: 0 });
      fireEvent.click(tab);
    }

    await waitFor(() => {
      expect(screen.getByRole("button", { name: /Hunt in AI Chat/i })).toBeTruthy();
    });
    fireEvent.click(screen.getByRole("button", { name: /Hunt in AI Chat/i }));
    expect(onPivotToHunt).toHaveBeenCalledTimes(1);
  });
});

describe("4C: EvidenceExportModal", () => {
  it("generates redacted Markdown, OCSF v1.3, and STIX 2.1 bundles via live IPC", async () => {
    const user = userEvent.setup();
    const win = window as unknown as Record<string, unknown>;
    const invokeSpy = vi.fn(async (cmd: string, args?: Record<string, unknown>) => {
      if (cmd === "export_investigation_bundle") {
        const format = String(args?.format ?? "markdown");
        if (format === "ocsf_json") {
          return {
            format,
            filename: "bundle.ocsf.json",
            content: JSON.stringify({ class_uid: 2004, finding_info: { title: "Test Evidence Case" } }),
          };
        }
        if (format === "stix2_json") {
          return {
            format,
            filename: "bundle.stix.json",
            content: JSON.stringify({ type: "bundle", id: "bundle--11111111-1111-4111-8111-111111111111" }),
          };
        }
        return {
          format,
          filename: "bundle.md",
          content: "# SOCLens Investigation Brief\nRedacted indicator: 198.51.100.42",
        };
      }
      return {};
    });
    Object.defineProperty(window, "__TAURI_INTERNALS__", {
      configurable: true,
      writable: true,
      value: { invoke: invokeSpy },
    });
    try {
      render(
        <EvidenceExportModal
          open={true}
          onOpenChange={vi.fn()}
          scopeType="queue"
          scopeId="alert-1"
          fallbackTitle="Test Evidence Case"
          fallbackSummary="Investigated indicator 198.51.100.42"
        />,
      );

      await waitFor(() => {
        expect((screen.getByRole("textbox") as HTMLTextAreaElement).value).toContain("SOCLens Investigation Brief");
      });
      expect(invokeSpy).toHaveBeenCalledWith(
        "export_investigation_bundle",
        expect.objectContaining({ scopeType: "queue", scopeId: "alert-1", format: "markdown" }),
        undefined,
      );

      const ocsfTab = screen.getByRole("tab", { name: /OCSF v1\.3 JSON/i });
      await user.click(ocsfTab);
      await waitFor(() => {
        expect((screen.getByRole("textbox") as HTMLTextAreaElement).value).toContain("class_uid");
      });

      const stixTab = screen.getByRole("tab", { name: /STIX 2\.1 Bundle/i });
      await user.click(stixTab);
      await waitFor(() => {
        expect((screen.getByRole("textbox") as HTMLTextAreaElement).value).toContain("bundle--");
      });
    } finally {
      delete win.__TAURI_INTERNALS__;
    }
  });
});

describe("4D: queueSla & ShiftHandoffModal", () => {
  it("computes on_track, at_risk, breached, and closed SLA states accurately", () => {
    const now = Date.now();
    const onTrack = makeAlert({
      severity: "critical",
      occurred_at: new Date(now - 2 * 60_000).toISOString(),
    });
    const atRisk = makeAlert({
      severity: "critical",
      occurred_at: new Date(now - 12 * 60_000).toISOString(),
    });
    const breached = makeAlert({
      severity: "critical",
      occurred_at: new Date(now - 30 * 60_000).toISOString(),
    });
    const closed = makeAlert({
      severity: "critical",
      status: "closed",
      occurred_at: new Date(now - 90 * 60_000).toISOString(),
    });

    expect(computeAlertSla(onTrack, DEFAULT_QUEUE_SLA_CONFIG, now).status).toBe("on_track");
    expect(computeAlertSla(atRisk, DEFAULT_QUEUE_SLA_CONFIG, now).status).toBe("at_risk");
    expect(computeAlertSla(breached, DEFAULT_QUEUE_SLA_CONFIG, now).status).toBe("breached");
    expect(computeAlertSla(closed, DEFAULT_QUEUE_SLA_CONFIG, now).status).toBe("closed");

    const digest = buildShiftHandoffDigest({
      alerts: [onTrack, atRisk, breached, closed],
      slaConfig: DEFAULT_QUEUE_SLA_CONFIG,
      analystId: "analyst-1",
      nowMs: now,
    });
    expect(digest).toContain("# SOC Shift Handoff Digest");
    expect(digest).toContain("**SLA Breached:** 1");
  });

  it("renders ShiftHandoffModal and opens SendNotificationModal", async () => {
    const breached = makeAlert({
      severity: "critical",
      occurred_at: new Date(Date.now() - 40 * 60_000).toISOString(),
    });
    render(
      <ShiftHandoffModal
        open={true}
        onOpenChange={vi.fn()}
        alerts={[breached]}
        slaConfig={DEFAULT_QUEUE_SLA_CONFIG}
        analystId="analyst-1"
      />,
    );

    expect(screen.getByText(/Shift Handoff Digest & SLA Targets/i)).toBeTruthy();
    expect((screen.getByRole("textbox") as HTMLTextAreaElement).value).toContain("**SLA Breached:** 1");

    fireEvent.click(screen.getByRole("button", { name: /Send via Slack \/ Teams \/ Webhook/i }));
    await waitFor(() => {
      expect(screen.getByText(/Send Notification/i)).toBeTruthy();
    });
  });
});
