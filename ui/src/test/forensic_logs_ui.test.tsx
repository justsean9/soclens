import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { JsonCodeBlock } from "../components/ui/JsonCodeBlock";
import { ForensicLogsView } from "../views/ForensicLogsView";
import type { ForensicAuditLog } from "../types";

const mockListAuditLogs = vi.fn<() => Promise<ForensicAuditLog[]>>();

vi.mock("../ipc/client", () => ({
  soclensApi: {
    listAuditLogs: () => mockListAuditLogs(),
  },
}));

const SAMPLE_LOGS: ForensicAuditLog[] = [
  {
    id: "aud_201",
    action: "spl.guard.blocked",
    actor: "alice",
    target: "run_hunt_4821",
    status: "blocked",
    detail: "Blocked mutating SPL '| delete' (read-only AST guard)",
    created_at: "2026-12-07T02:28:26.946Z",
  },
  {
    id: "aud_202",
    action: "ai.tool.splunk_es_list_notables",
    actor: "alice",
    target: "run_hunt_4821",
    status: "ok",
    detail:
      "Returned 2 Splunk ES notables for IOC 203.0.113.42 in tenant contoso-prod (84ms; StreamingSecretRedactor verified 0 credential leaks).",
    created_at: "2026-12-07T02:27:26.000Z",
  },
  {
    id: "aud_203",
    action: "pam.hydrate.memory",
    actor: "soclens_pam",
    target: "pam_vault_sync",
    status: "ok",
    detail: "Hydrated 6 pam:// secret references into zeroized process memory.",
    created_at: "2026-12-07T02:12:26.000Z",
  },
];

describe("ForensicLogsView & JsonCodeBlock", () => {
  beforeEach(() => {
    mockListAuditLogs.mockReset();
    mockListAuditLogs.mockResolvedValue(SAMPLE_LOGS);
  });

  it("removes duplicate Refresh control while preserving stream pills, live toggle, and exports", async () => {
    render(<ForensicLogsView timezone="UTC" />);

    const table = screen.getByRole("grid", { name: "Forensic audit log events" });
    await within(table).findByText("spl.guard.blocked");

    expect(screen.queryByRole("button", { name: /^refresh$/i })).not.toBeInTheDocument();

    const streamGroup = screen.getByRole("group", { name: "Log streams" });
    for (const label of ["ALL Streams", "AI_AUDIT", "UI_AUDIT", "APP_RUNTIME", "API_ERROR", "HTTP_WIRE"]) {
      expect(
        within(streamGroup).getByRole("button", { name: new RegExp(`^${label}`) }),
      ).toBeInTheDocument();
    }

    expect(screen.getByRole("button", { name: /Live Stream: ON/i })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Export \.jsonl/i })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Export OCSF/i })).toBeInTheDocument();
  });

  it("top-aligns table cells, toggles Compact vs Detailed density, and expands inline rows", async () => {
    const user = userEvent.setup();
    render(<ForensicLogsView timezone="UTC" />);

    const table = screen.getByRole("grid", { name: "Forensic audit log events" });
    const actionEl = await within(table).findByText("spl.guard.blocked");

    const firstRow = actionEl.closest("tr");
    expect(firstRow).not.toBeNull();
    const cells = within(firstRow!).getAllByRole("cell");
    expect(cells.length).toBe(6);
    for (const cell of cells) {
      expect(cell.className).toContain("align-top");
    }

    const compactBtn = screen.getByRole("button", { name: "Compact" });
    const detailedBtn = screen.getByRole("button", { name: "Detailed" });
    expect(compactBtn).toHaveAttribute("aria-pressed", "true");
    expect(detailedBtn).toHaveAttribute("aria-pressed", "false");

    const summaryEl = within(firstRow!).getByText("Blocked mutating SPL '| delete' (read-only AST guard)");
    expect(summaryEl.className).toContain("truncate");

    await user.click(detailedBtn);
    expect(detailedBtn).toHaveAttribute("aria-pressed", "true");
    expect(summaryEl.className).toContain("whitespace-normal");

    const expandButtons = within(table).getAllByRole("button", { name: /^Expand inline detail/i });
    expect(expandButtons[0]).toHaveAttribute("aria-expanded", "false");
    await user.click(expandButtons[0]);

    expect(
      within(table).getByRole("button", { name: /^Collapse inline detail/i }),
    ).toHaveAttribute("aria-expanded", "true");
    expect(screen.getByRole("region", { name: "Inline forensic JSON for aud_201" })).toBeInTheDocument();
  });

  it("renders syntax-highlighted collapsible OCSF JSON and dedicated Copy OCSF button", async () => {
    const user = userEvent.setup();
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, "clipboard", {
      value: { writeText },
      configurable: true,
    });

    render(<ForensicLogsView timezone="UTC" />);
    const table = screen.getByRole("grid", { name: "Forensic audit log events" });
    await within(table).findByText("spl.guard.blocked");

    await user.click(screen.getByRole("tab", { name: /2\. Detail & Payload/i }));

    const ocsfRegion = await screen.findByRole("region", {
      name: "OCSF v1.3.0 Canonical Mapping JSON",
    });
    expect(ocsfRegion.querySelectorAll('[data-json-token="key"]').length).toBeGreaterThan(5);
    expect(ocsfRegion.querySelectorAll('[data-json-token="string"]').length).toBeGreaterThan(3);
    expect(ocsfRegion.querySelectorAll('[data-json-token="number"]').length).toBeGreaterThanOrEqual(2);

    const collapseMetadataBtn = within(ocsfRegion).getByRole("button", {
      name: "Collapse metadata",
    });
    expect(collapseMetadataBtn).toHaveAttribute("aria-expanded", "true");
    await user.click(collapseMetadataBtn);
    expect(
      within(ocsfRegion).getByRole("button", { name: "Expand metadata" }),
    ).toHaveAttribute("aria-expanded", "false");
    expect(within(ocsfRegion).getByText(/2 keys/)).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Copy OCSF" }));
    await waitFor(() => {
      expect(writeText).toHaveBeenCalledTimes(1);
    });
    const copiedPayload = JSON.parse(writeText.mock.calls[0][0] as string);
    expect(copiedPayload.metadata.version).toBe("1.3.0");
    expect(copiedPayload.activity_name).toBe("spl.guard.blocked");
    expect(screen.getByRole("button", { name: "Copied OCSF" })).toBeInTheDocument();
  });

  it("renders booleans, nulls, arrays, and circular structures safely in JsonCodeBlock", () => {
    const cyclic: Record<string, unknown> = {
      ok: true,
      empty: null,
      tags: ["sigma", 42],
    };
    cyclic.self = cyclic;

    const { container } = render(<JsonCodeBlock data={cyclic} ariaLabel="Test JSON" />);
    expect(container.querySelector('[data-json-token="boolean"]')?.textContent).toBe("true");
    expect(container.querySelector('[data-json-token="null-literal"]')?.textContent).toBe("null");
    expect(container.querySelector('[data-json-token="number"]')?.textContent).toBe("42");
    expect(screen.getByText("{…}")).toBeInTheDocument();
  });
});
