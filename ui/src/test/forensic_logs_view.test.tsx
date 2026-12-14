import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { ForensicAuditLog } from "../types";
import { ForensicLogsView } from "../views/ForensicLogsView";
import { ForensicInspector, type NormalizedLogEntry } from "../views/logs/ForensicInspector";
import { classifyLog, downloadTextFile, formatInTimezone } from "../views/logs/logUtils";

const mockInvoke = vi.fn();

vi.mock("@tauri-apps/api/core", () => ({
  invoke: (cmd: string, args?: unknown) => mockInvoke(cmd, args),
}));

const SAMPLE_LOGS: ForensicAuditLog[] = [
  { id: "aud_ai_01", actor: "analyst.a@contoso.example", action: "ai.splunk_query", target: "splunk.contoso.example run_alpha_101", status: "ok", detail: "Read-only SPL search completed for 203.0.113.42", created_at: "2026-04-10T14:05:00Z" },
  { id: "aud_block_02", actor: "analyst.b@contoso.example", action: "policy.spl_guard", target: "index=auth", status: "blocked", detail: "Blocked destructive delete command in run-beta-202", created_at: "2026-04-10T14:06:15Z" },
  { id: "aud_err_03", actor: "connector.svc@contoso.example", action: "s1.endpoint_fetch", target: "host-01.contoso.example", status: "error", detail: "SentinelOne API timeout contacting 198.51.100.14", created_at: "2026-04-10T14:07:30Z" },
  { id: "aud_wire_04", actor: "sync.worker@contoso.example", action: "http.rf_sync", target: "recorded-future.contoso.example", status: "warn", detail: "Recorded Future sync rate limited from 192.0.2.55", created_at: "2026-04-10T14:08:45Z" },
  { id: "aud_ui_05", actor: "analyst.a@contoso.example", action: "ui.theme_pref", target: "theme:dark", status: "ok", detail: "Updated workstation preference", created_at: "2026-04-10T14:09:00Z" },
  { id: "aud_rt_06", actor: "system", action: "vault.bootstrap", target: "local_store", status: "ok", detail: "Initialized runtime cache cleanly", created_at: "2026-04-10T14:10:00Z" },
];

function getSelectableRows(): HTMLTableRowElement[] {
  const stream = screen.getByRole("region", { name: "Forensic log event stream" });
  return Array.from(stream.querySelectorAll<HTMLTableRowElement>("tbody tr[aria-selected]"));
}

function readBlobText(blob: Blob): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(String(reader.result ?? ""));
    reader.onerror = () => reject(reader.error ?? new Error("FileReader failed"));
    reader.readAsText(blob);
  });
}

describe("logUtils unit tests", () => {
  it("classifies all 5 streams, severity levels, blocked flags, services, runIds, and OCSF v1.3.0", () => {
    const entries: NormalizedLogEntry[] = SAMPLE_LOGS.map((l) => classifyLog(l, "UTC"));
    expect(entries.map((e) => e.stream)).toEqual(["AI_AUDIT", "AI_AUDIT", "API_ERROR", "HTTP_WIRE", "UI_AUDIT", "APP_RUNTIME"]);
    expect(entries.map((e) => e.level)).toEqual(["AUDIT", "BLOCKED", "ERROR", "WARN", "INFO", "INFO"]);
    expect(entries[1].blocked).toBe(true);
    expect(entries[0].blocked).toBe(false);
    expect(entries[0].runId).toBe("run_alpha_101");
    expect(entries[1].runId).toBe("run-beta-202");
    expect(entries[5].runId).toBe("");
    expect(entries.map((e) => e.service)).toEqual(["splunk", "ai_orchestrator", "sentinelone", "recorded_future", "soclens_core", "soclens_core"]);
    expect(entries[0].module).toBe("ai");
    expect(entries[0].ocsf).toMatchObject({
      metadata: { version: "1.3.0", product: { name: "SOCLens", vendor_name: "SOCLens" } },
      category_uid: 6,
      class_uid: 6003,
      activity_name: "ai.splunk_query",
      severity: "AUDIT",
      actor: { user: { uid: "analyst.a@contoso.example" } },
      unmapped: { target: "splunk.contoso.example run_alpha_101", stream: "AI_AUDIT", run_id: "run_alpha_101" },
    });

    const denied = classifyLog(
      { id: "aud_denied", actor: "analyst.c@contoso.example", action: "admin.update", target: "policy", status: "denied", detail: "RBAC denied request", created_at: "2026-04-10T15:00:00Z" },
      "UTC",
    );
    expect(denied.stream).toBe("API_ERROR");
    expect(denied.blocked).toBe(true);
    expect(denied.level).toBe("BLOCKED");
  });

  it("formats timestamps in UTC/named/local timezones and falls back on invalid inputs", () => {
    expect(formatInTimezone("2026-04-10T14:05:09Z", "UTC")).toMatch(/04\/10.*02:05:09/);
    expect(formatInTimezone("2026-04-10T14:05:09Z", "America/New_York")).toMatch(/04\/10.*10:05:09/);
    expect(formatInTimezone("2026-04-10T14:05:09Z", "local")).not.toBe("2026-04-10T14:05:09Z");
    expect(formatInTimezone("not-a-timestamp", "UTC")).toBe("not-a-timestamp");
    expect(formatInTimezone("2026-04-10T14:05:09Z", "Mars/Olympus_Mons")).toBe("2026-04-10T14:05:09Z");
  });

  it("cleans up anchor and object URL safely even if click throws in headless environments", () => {
    const createSpy = vi.spyOn(URL, "createObjectURL").mockReturnValue("blob:synthetic-1");
    const revokeSpy = vi.spyOn(URL, "revokeObjectURL").mockImplementation(() => {});
    const clickSpy = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {
      throw new Error("headless click unsupported");
    });
    expect(() => downloadTextFile("test.jsonl", "{}", "application/x-ndjson")).toThrow("headless click unsupported");
    expect(createSpy).toHaveBeenCalledTimes(1);
    expect(revokeSpy).toHaveBeenCalledWith("blob:synthetic-1");
    expect(document.querySelectorAll('a[download="test.jsonl"]').length).toBe(0);
    clickSpy.mockRestore();
    createSpy.mockRestore();
    revokeSpy.mockRestore();
  });
});

describe("ForensicLogsView component", () => {
  beforeEach(() => {
    mockInvoke.mockReset();
    mockInvoke.mockResolvedValue(SAMPLE_LOGS);
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("renders loading, error alert with Retry recovery, and empty filtered state", async () => {
    let resolveFirst!: (val: ForensicAuditLog[]) => void;
    mockInvoke.mockImplementationOnce(
      () => new Promise<ForensicAuditLog[]>((resolve) => { resolveFirst = resolve; }),
    );
    const firstView = render(<ForensicLogsView timezone="UTC" />);
    expect(firstView.container.querySelectorAll(".sl-skeleton").length).toBeGreaterThan(0);
    resolveFirst(SAMPLE_LOGS);
    await waitFor(() => expect(getSelectableRows()).toHaveLength(6));
    firstView.unmount();

    mockInvoke.mockRejectedValueOnce(new Error("sqlite busy"));
    const user = userEvent.setup();
    render(<ForensicLogsView timezone="UTC" />);
    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent(/Failed to load audit logs:.*sqlite busy/i);

    mockInvoke.mockResolvedValueOnce(SAMPLE_LOGS);
    await user.click(within(alert).getByRole("button", { name: "Retry" }));
    await waitFor(() => expect(screen.queryByRole("alert")).not.toBeInTheDocument());
    await waitFor(() => expect(getSelectableRows()).toHaveLength(6));

    const search = screen.getByRole("searchbox", { name: "Search forensic logs" });
    await user.type(search, "no-such-match-xyz.example");
    expect(
      screen.getByText("No forensic log entries match the active stream and filter criteria."),
    ).toBeInTheDocument();
    const streamSection = screen.getByRole("region", { name: "Forensic log event stream" });
    expect(within(streamSection).getByRole("status")).toHaveTextContent("Showing 0 of 6 events");
  });

  it("supports runIdFilter prop, clearing via badge, and Filter Run ID from ForensicInspector", async () => {
    const onClearRunFilter = vi.fn();
    const user = userEvent.setup();
    const { rerender } = render(
      <ForensicLogsView timezone="UTC" runIdFilter="run_alpha_101" onClearRunFilter={onClearRunFilter} />,
    );

    await waitFor(() => expect(getSelectableRows()).toHaveLength(1));
    expect(screen.getByText("Run: run_alpha_101")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Reset (1)" })).toBeEnabled();

    await user.click(screen.getByRole("button", { name: "Clear run filter" }));
    expect(onClearRunFilter).toHaveBeenCalledTimes(1);

    rerender(<ForensicLogsView timezone="UTC" />);
    await waitFor(() => expect(getSelectableRows()).toHaveLength(6));
    expect(screen.getByRole("button", { name: /^Reset$/i })).toBeDisabled();

    // Clicking Filter Run ID in ForensicInspector applies local run filter
    const inspector = screen.getByRole("complementary", { name: "Forensic event inspector" });
    await user.click(within(inspector).getByRole("button", { name: /Filter Run ID/i }));
    expect(getSelectableRows()).toHaveLength(1);
    expect(screen.getByText("Run: run_alpha_101")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Reset (1)" })).toBeEnabled();
  });

  it("filters cleanly across all filter controls and handles Escape stopPropagation + Reset count", async () => {
    const user = userEvent.setup();
    render(<ForensicLogsView timezone="UTC" />);
    await waitFor(() => expect(getSelectableRows()).toHaveLength(6));

    const streamSection = screen.getByRole("region", { name: "Forensic log event stream" });
    expect(within(streamSection).getByRole("status")).toHaveTextContent("6 Events");

    const resetBtn = screen.getByRole("button", { name: /^Reset$/i });
    expect(resetBtn).toBeDisabled();

    const streamGroup = screen.getByRole("group", { name: "Log streams" });
    const allBtn = within(streamGroup).getByRole("button", { name: /All Streams \(6\)/i });
    const aiBtn = within(streamGroup).getByRole("button", { name: /AI Audit \(2\)/i });
    expect(allBtn).toHaveAttribute("aria-pressed", "true");
    expect(aiBtn).toHaveAttribute("aria-pressed", "false");

    await user.click(aiBtn);
    expect(aiBtn).toHaveAttribute("aria-pressed", "true");
    expect(allBtn).toHaveAttribute("aria-pressed", "false");
    expect(getSelectableRows()).toHaveLength(2);
    expect(within(streamSection).getByRole("status")).toHaveTextContent("Showing 2 of 6 events");
    expect(screen.getByRole("button", { name: "Reset (1)" })).toBeEnabled();

    await user.click(screen.getByLabelText("Blocked Only"));
    expect(getSelectableRows()).toHaveLength(1);
    expect(screen.getByRole("button", { name: "Reset (2)" })).toBeEnabled();

    await user.click(screen.getByRole("button", { name: "Reset (2)" }));
    expect(getSelectableRows()).toHaveLength(6);
    expect(screen.getByRole("button", { name: /^Reset$/i })).toBeDisabled();

    await user.click(screen.getByRole("combobox", { name: "Level" }));
    await user.click(await screen.findByRole("option", { name: "WARN" }));
    expect(getSelectableRows()).toHaveLength(1);
    await user.click(screen.getByRole("combobox", { name: "Level" }));
    await user.click(await screen.findByRole("option", { name: "Level: All" }));

    await user.click(screen.getByRole("combobox", { name: "Event Type" }));
    await user.click(await screen.findByRole("option", { name: "ui.theme_pref" }));
    expect(getSelectableRows()).toHaveLength(1);
    await user.click(screen.getByRole("combobox", { name: "Event Type" }));
    await user.click(await screen.findByRole("option", { name: "Event Type: All" }));

    await user.click(screen.getByRole("combobox", { name: "Service / Module" }));
    await user.click(await screen.findByRole("option", { name: "sentinelone" }));
    expect(getSelectableRows()).toHaveLength(1);
    await user.click(screen.getByRole("combobox", { name: "Service / Module" }));
    await user.click(await screen.findByRole("option", { name: "Service / Module: All" }));

    const search = screen.getByRole("searchbox", { name: "Search forensic logs" });
    expect(screen.queryByRole("button", { name: "Clear search" })).not.toBeInTheDocument();
    await user.type(search, "203.0.113.42");
    expect(getSelectableRows()).toHaveLength(1);
    expect(screen.getByRole("button", { name: "Clear search" })).toBeInTheDocument();

    // Escape clears non-empty search and stops propagation to window
    const windowEscape = vi.fn();
    window.addEventListener("keydown", windowEscape);
    try {
      fireEvent.keyDown(search, { key: "Escape" });
      expect(search).toHaveValue("");
      expect(windowEscape).not.toHaveBeenCalled();

      // Escape on empty search propagates normally
      fireEvent.keyDown(search, { key: "Escape" });
      expect(windowEscape).toHaveBeenCalledTimes(1);
    } finally {
      window.removeEventListener("keydown", windowEscape);
    }

    // Clear button clears search text and restores focus to search input
    await user.type(search, "198.51.100.14");
    expect(getSelectableRows()).toHaveLength(1);
    await user.click(screen.getByRole("button", { name: "Clear search" }));
    expect(search).toHaveValue("");
    expect(search).toHaveFocus();
    expect(getSelectableRows()).toHaveLength(6);
  });

  it("supports keyboard roving tabindex navigation, Enter/Space expand without double-toggle, and '/' shortcut", async () => {
    const user = userEvent.setup();
    render(<ForensicLogsView timezone="UTC" />);
    await waitFor(() => expect(getSelectableRows()).toHaveLength(6));

    // Verify landmarks, ARIA grid semantics, & accessible sr-only header
    const streamSection = screen.getByRole("region", { name: "Forensic log event stream" });
    const inspectorAside = screen.getByRole("complementary", { name: "Forensic event inspector" });
    expect(within(streamSection).getByRole("grid", { name: "Forensic audit log events" })).toHaveAttribute("aria-readonly", "true");
    expect(within(streamSection).getByText("Expand row")).toBeInTheDocument();

    const rows = getSelectableRows();
    expect(rows[0]).toHaveAttribute("aria-selected", "true");
    expect(rows[0]).toHaveAttribute("tabindex", "0");
    expect(rows[1]).toHaveAttribute("aria-selected", "false");
    expect(rows[1]).toHaveAttribute("tabindex", "-1");
    expect(inspectorAside).toHaveTextContent("ai.splunk_query");

    // Focus first row and navigate via ArrowDown, j, ArrowUp, k, End, Home
    rows[0].focus();
    expect(rows[0]).toHaveFocus();

    await user.keyboard("{ArrowDown}");
    expect(rows[1]).toHaveAttribute("aria-selected", "true");
    expect(rows[1]).toHaveAttribute("tabindex", "0");
    expect(rows[1]).toHaveFocus();
    expect(inspectorAside).toHaveTextContent("policy.spl_guard");

    await user.keyboard("j");
    expect(rows[2]).toHaveAttribute("aria-selected", "true");
    expect(rows[2]).toHaveFocus();
    expect(inspectorAside).toHaveTextContent("s1.endpoint_fetch");

    await user.keyboard("k");
    expect(rows[1]).toHaveAttribute("aria-selected", "true");
    expect(rows[1]).toHaveFocus();

    await user.keyboard("{ArrowUp}");
    expect(rows[0]).toHaveAttribute("aria-selected", "true");
    expect(rows[0]).toHaveFocus();

    await user.keyboard("{End}");
    expect(rows[5]).toHaveAttribute("aria-selected", "true");
    expect(rows[5]).toHaveFocus();
    expect(inspectorAside).toHaveTextContent("vault.bootstrap");

    await user.keyboard("{Home}");
    expect(rows[0]).toHaveAttribute("aria-selected", "true");
    expect(rows[0]).toHaveFocus();

    // Shift+ArrowDown and Ctrl+/ modifier combos are ignored
    fireEvent.keyDown(rows[0], { key: "ArrowDown", shiftKey: true });
    expect(rows[0]).toHaveAttribute("aria-selected", "true");
    fireEvent.keyDown(rows[0], { key: "/", ctrlKey: true });
    expect(rows[0]).toHaveFocus();

    // Enter and Space toggle inline expansion with aria-expanded and aria-controls
    const expandBtn0 = within(rows[0]).getByRole("button", { name: "Expand inline detail for ai.splunk_query" });
    const detailId = expandBtn0.getAttribute("aria-controls");
    expect(detailId).toBeTruthy();
    expect(expandBtn0).toHaveAttribute("aria-expanded", "false");
    expect(document.getElementById(detailId!)).toBeNull();

    await user.keyboard("{Enter}");
    expect(expandBtn0).toHaveAttribute("aria-expanded", "true");
    expect(expandBtn0).toHaveAttribute("aria-label", "Collapse inline detail for ai.splunk_query");
    expect(document.getElementById(detailId!)).not.toBeNull();

    await user.keyboard(" ");
    expect(expandBtn0).toHaveAttribute("aria-expanded", "false");
    expect(document.getElementById(detailId!)).toBeNull();

    // Activating expand button directly via keyboard Enter must NOT double-toggle
    expandBtn0.focus();
    await user.keyboard("{Enter}");
    expect(expandBtn0).toHaveAttribute("aria-expanded", "true");
    expect(document.getElementById(detailId!)).not.toBeNull();
    await user.click(expandBtn0);
    expect(expandBtn0).toHaveAttribute("aria-expanded", "false");

    // '/' focuses search input when focus is NOT in an editable element
    const search = screen.getByRole("searchbox", { name: "Search forensic logs" });
    rows[0].focus();
    await user.keyboard("/");
    expect(search).toHaveFocus();
    expect(search).toHaveValue("");

    // '/' inside input, select, textarea, or contentEditable does not steal focus
    await user.type(search, "/path");
    expect(search).toHaveValue("/path");
    const levelSelect = screen.getByLabelText("Level");
    levelSelect.focus();
    fireEvent.keyDown(levelSelect, { key: "/" });
    expect(levelSelect).toHaveFocus();

    const editable = document.createElement("div");
    editable.setAttribute("contenteditable", "true");
    editable.tabIndex = 0;
    const textarea = document.createElement("textarea");
    document.body.append(editable, textarea);
    try {
      editable.focus();
      fireEvent.keyDown(editable, { key: "/" });
      expect(editable).toHaveFocus();
      textarea.focus();
      fireEvent.keyDown(textarea, { key: "/" });
      expect(textarea).toHaveFocus();
    } finally {
      editable.remove();
      textarea.remove();
    }
  });

  it("supports Expand All, Live Stream toggle, and Export .jsonl / OCSF downloads", async () => {
    const user = userEvent.setup();
    render(<ForensicLogsView timezone="UTC" />);
    await waitFor(() => expect(getSelectableRows()).toHaveLength(6));

    const expandAllBtn = screen.getByRole("button", { name: "Expand All" });
    expect(expandAllBtn).toHaveAttribute("aria-pressed", "false");
    await user.click(expandAllBtn);
    expect(screen.getByRole("button", { name: "Collapse All" })).toHaveAttribute("aria-pressed", "true");
    expect(document.querySelectorAll('tr[id^="forensic-detail-"]').length).toBe(6);

    await user.click(screen.getByRole("button", { name: "Collapse All" }));
    expect(document.querySelectorAll('tr[id^="forensic-detail-"]').length).toBe(0);

    const liveBtn = screen.getByRole("button", { name: /Live Stream: ON/i });
    expect(liveBtn).toHaveAttribute("aria-pressed", "true");
    await user.click(liveBtn);
    expect(screen.getByRole("button", { name: /Live Stream: PAUSED/i })).toHaveAttribute("aria-pressed", "false");

    const downloaded: { filename: string; content: string; type: string }[] = [];
    const createSpy = vi.spyOn(URL, "createObjectURL").mockImplementation((obj) => {
      const blob = obj as Blob;
      downloaded.push({ filename: "", content: "", type: blob.type });
      return `blob:mock-${downloaded.length}`;
    });
    const revokeSpy = vi.spyOn(URL, "revokeObjectURL").mockImplementation(() => {});
    const clickSpy = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(function (this: HTMLAnchorElement) {
      const last = downloaded[downloaded.length - 1];
      if (last) last.filename = this.download;
    });

    await user.click(screen.getByRole("button", { name: /Export \.jsonl/i }));
    await user.click(screen.getByRole("button", { name: /Export OCSF/i }));

    expect(createSpy).toHaveBeenCalledTimes(2);
    expect(revokeSpy).toHaveBeenCalledTimes(2);
    expect(downloaded[0]).toMatchObject({ filename: "soclens_forensic_logs.jsonl", type: "application/x-ndjson" });
    expect(downloaded[1]).toMatchObject({ filename: "soclens_forensic_logs_ocsf.json", type: "application/json" });
    const jsonlBlob = createSpy.mock.calls[0][0] as Blob;
    const ocsfBlob = createSpy.mock.calls[1][0] as Blob;
    expect((await readBlobText(jsonlBlob)).split("\n")).toHaveLength(6);
    const parsedOcsf = JSON.parse(await readBlobText(ocsfBlob));
    expect(parsedOcsf).toHaveLength(6);
    expect(parsedOcsf[0].metadata.version).toBe("1.3.0");

    clickSpy.mockRestore();
    createSpy.mockRestore();
    revokeSpy.mockRestore();
  });
});

describe("ForensicInspector component", () => {
  const entryA = classifyLog(SAMPLE_LOGS[0], "UTC");
  const entryB = classifyLog(SAMPLE_LOGS[1], "UTC");
  const origClipboardDescriptor = Object.getOwnPropertyDescriptor(navigator, "clipboard");

  afterEach(() => {
    vi.restoreAllMocks();
    if (origClipboardDescriptor) {
      Object.defineProperty(navigator, "clipboard", origClipboardDescriptor);
    } else {
      Object.defineProperty(navigator, "clipboard", { value: undefined, configurable: true });
    }
  });

  it("renders empty state, semantic <dl> metadata, Radix tab switching, and Filter Run ID action", async () => {
    const onFilterByRunId = vi.fn();
    const { rerender, container } = render(
      <ForensicInspector entry={null} onFilterByRunId={onFilterByRunId} />,
    );
    expect(screen.getByText(/Select a forensic audit record/i)).toBeInTheDocument();

    rerender(<ForensicInspector entry={entryA} onFilterByRunId={onFilterByRunId} />);
    const dl = container.querySelector("dl");
    expect(dl).not.toBeNull();
    expect(dl!.querySelectorAll("dt")).toHaveLength(12);
    expect(dl!.querySelectorAll("dd")).toHaveLength(12);
    expect(within(dl!).getByText("Event Type")).toBeInTheDocument();
    expect(within(dl!).getByText("ai.splunk_query")).toBeInTheDocument();
    expect(within(dl!).getByText("run_alpha_101")).toBeInTheDocument();

    const user = userEvent.setup();
    await user.click(screen.getByRole("button", { name: /Filter Run ID/i }));
    expect(onFilterByRunId).toHaveBeenCalledWith("run_alpha_101");

    const overviewTab = screen.getByRole("tab", { name: /Overview & Provenance/i });
    const payloadTab = screen.getByRole("tab", { name: /Detail & Payload/i });
    const rawTab = screen.getByRole("tab", { name: /Raw JSON/i });
    expect(overviewTab).toHaveAttribute("aria-selected", "true");

    await user.click(payloadTab);
    expect(payloadTab).toHaveAttribute("aria-selected", "true");
    expect(screen.getByText("OCSF v1.3.0 Canonical Mapping")).toBeInTheDocument();

    // Radix Tabs keyboard navigation (ArrowRight moves to 3. Raw JSON)
    payloadTab.focus();
    await user.keyboard("{ArrowRight}");
    expect(rawTab).toHaveAttribute("aria-selected", "true");
    expect(screen.getByText("Raw Forensic Record (JSON)")).toBeInTheDocument();
  });

  it("handles Copy Raw JSON success, reset on entry switch, clipboard rejection, and missing API", async () => {
    const user = userEvent.setup();
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, "clipboard", { value: { writeText }, configurable: true });
    const { rerender, unmount } = render(<ForensicInspector entry={entryA} onFilterByRunId={vi.fn()} />);

    await user.click(screen.getByRole("button", { name: /Copy Raw JSON/i }));
    await waitFor(() => expect(screen.getByRole("button", { name: "Copied" })).toBeInTheDocument());
    expect(writeText).toHaveBeenCalledWith(JSON.stringify(entryA.raw, null, 2));
    expect(screen.getByRole("status")).toHaveTextContent(/copied/i);

    // Switching entries resets copied state immediately
    rerender(<ForensicInspector entry={entryB} onFilterByRunId={vi.fn()} />);
    expect(screen.getByRole("button", { name: /Copy Raw JSON/i })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Copied" })).not.toBeInTheDocument();

    // Rejection never shows Copied; displays Copy failed + polite live status
    writeText.mockRejectedValueOnce(new Error("permission denied"));
    await user.click(screen.getByRole("button", { name: /Copy Raw JSON/i }));
    await waitFor(() => expect(screen.getByRole("button", { name: "Copy failed" })).toBeInTheDocument());
    expect(screen.queryByRole("button", { name: "Copied" })).not.toBeInTheDocument();
    expect(screen.getByRole("status")).toHaveTextContent(/copy failed/i);

    // Stale async copy resolution after entry switch must NOT flash Copied on new entry
    rerender(<ForensicInspector entry={entryA} onFilterByRunId={vi.fn()} />);
    let resolvePending!: () => void;
    writeText.mockImplementationOnce(() => new Promise<void>((res) => { resolvePending = res; }));
    await user.click(screen.getByRole("button", { name: /Copy Raw JSON/i }));
    rerender(<ForensicInspector entry={entryB} onFilterByRunId={vi.fn()} />);
    resolvePending();
    await Promise.resolve();
    expect(screen.getByRole("button", { name: /Copy Raw JSON/i })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Copied" })).not.toBeInTheDocument();

    // Missing clipboard API also shows Copy failed cleanly; unmount clears exact pending timeout
    const setTimeoutSpy = vi.spyOn(globalThis, "setTimeout");
    const clearTimeoutSpy = vi.spyOn(globalThis, "clearTimeout");
    Object.defineProperty(navigator, "clipboard", { value: undefined, configurable: true });
    rerender(<ForensicInspector entry={entryA} onFilterByRunId={vi.fn()} />);
    setTimeoutSpy.mockClear();
    await user.click(screen.getByRole("button", { name: /Copy Raw JSON/i }));
    await waitFor(() => expect(screen.getByRole("button", { name: "Copy failed" })).toBeInTheDocument());
    expect(screen.queryByRole("button", { name: "Copied" })).not.toBeInTheDocument();
    const copyTimerIdx = setTimeoutSpy.mock.calls.findIndex(([, delay]) => delay === 1600);
    expect(copyTimerIdx).toBeGreaterThanOrEqual(0);
    const copyTimerId = setTimeoutSpy.mock.results[copyTimerIdx]?.value;
    clearTimeoutSpy.mockClear();
    unmount();
    expect(clearTimeoutSpy).toHaveBeenCalledWith(copyTimerId);
  });
});
