import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { resetToastStore, getToastSnapshot } from "../toastStore";
import { ContextualToolDock } from "./ContextualToolDock";
import {
  getToolDockSnapshot,
  MAX_TOOL_DOCK_PILLS,
  openToolPill,
  resetToolDockStore,
} from "./toolDockStore";

describe("ContextualToolDock & ToolHoverWindow", () => {
  beforeEach(() => {
    resetToastStore();
    resetToolDockStore();
  });

  afterEach(() => {
    cleanup();
    resetToolDockStore();
    resetToastStore();
  });

  it("opens a scratchpad pill via + Tool button and Mod+Shift+T shortcut, with minimize/restore/close controls", () => {
    render(<ContextualToolDock />);

    // Open via + Tool button
    fireEvent.click(screen.getByTestId("tool-dock-add-btn"));
    expect(getToolDockSnapshot().pills).toHaveLength(1);
    expect(screen.getByTestId("tool-hover-window")).toBeInTheDocument();

    // Minimize
    fireEvent.click(screen.getByTestId("tool-window-minimize-btn"));
    expect(screen.queryByTestId("tool-hover-window")).toBeNull();
    const firstId = getToolDockSnapshot().pills[0].id;
    expect(getToolDockSnapshot().pills[0].minimized).toBe(true);

    // Restore from pill
    fireEvent.click(screen.getByTestId(`tool-dock-pill-${firstId}`));
    expect(screen.getByTestId("tool-hover-window")).toBeInTheDocument();

    // Open second scratchpad via Mod+Shift+T (Ctrl+Shift+T on non-mac)
    fireEvent.keyDown(window, { key: "T", code: "KeyT", ctrlKey: true, shiftKey: true });
    expect(getToolDockSnapshot().pills).toHaveLength(2);

    // Close active pill
    fireEvent.click(screen.getByTestId("tool-window-close-btn"));
    expect(getToolDockSnapshot().pills).toHaveLength(1);
  });

  it("enforces a hard maximum of 10 tracked bottom-right pills fail-closed", () => {
    expect(MAX_TOOL_DOCK_PILLS).toBe(10);
    render(<ContextualToolDock />);

    act(() => {
      for (let i = 0; i < 10; i += 1) {
        const res = openToolPill({ kind: "scratchpad", title: `Note ${i + 1}` });
        expect(res.ok).toBe(true);
      }
      const eleventh = openToolPill({ kind: "scratchpad", title: "Note 11" });
      expect(eleventh.ok).toBe(false);
    });

    expect(getToolDockSnapshot().pills).toHaveLength(10);
    expect(screen.getAllByTestId(/^tool-dock-pill-/)).toHaveLength(10);

    // + Tool button is disabled / blocked at cap and warns via toast.
    fireEvent.click(screen.getByTestId("tool-dock-add-btn"));
    expect(getToolDockSnapshot().pills).toHaveLength(10);
    expect(getToastSnapshot().history.some((t) => /10/.test(t.title + (t.message ?? "")))).toBe(
      true,
    );
  });

  it("blocks RFC 1918, loopback, and link-local IPs from external OSINT lookup fail-closed", async () => {
    const onOsintLookup = vi.fn(async () => "external result");
    render(<ContextualToolDock onOsintLookup={onOsintLookup} />);

    fireEvent.click(screen.getByTestId("tool-dock-add-btn"));
    const input = screen.getByTestId("tool-window-input") as HTMLTextAreaElement;

    for (const blockedIp of ["10.0.0.1", "127.0.0.1", "192.168.1.5", "169.254.169.254"]) {
      fireEvent.change(input, { target: { value: blockedIp } });
      fireEvent.click(screen.getByTestId("tool-window-osint-btn"));
      const banner = await screen.findByTestId("tool-window-blocked-banner");
      expect(banner).toHaveTextContent(/blocked/i);
      expect(onOsintLookup).not.toHaveBeenCalled();
    }

    // Public IP is allowed to call onOsintLookup.
    fireEvent.change(input, { target: { value: "1.1.1.1" } });
    fireEvent.click(screen.getByTestId("tool-window-osint-btn"));
    await waitFor(() => {
      expect(onOsintLookup).toHaveBeenCalledTimes(1);
    });
    expect(onOsintLookup).toHaveBeenCalledWith("1.1.1.1");
  });

  it("detects highlighted and right-clicked IOCs & Base64 across views and redacts secrets before toast/history", () => {
    const secret = ["sk-", "proj-", "AbCdEf1234567890GhIjKl"].join("");
    const b64Secret = btoa(`api_key=${secret}`);

    const { container } = render(
      <div>
        <p data-testid="selectable-sample">{`Inspect ${b64Secret} and 1.1.1.1`}</p>
        <ContextualToolDock />
      </div>,
    );

    const sampleEl = screen.getByTestId("selectable-sample");
    const getSelectionSpy = vi.spyOn(window, "getSelection").mockReturnValue({
      toString: () => b64Secret,
    } as unknown as Selection);

    fireEvent.contextMenu(sampleEl);
    const chip = screen.getByTestId("tool-dock-selection-action");
    expect(chip).toHaveTextContent(/base64|decode/i);

    fireEvent.click(chip);
    expect(screen.getByTestId("tool-hover-window")).toBeInTheDocument();

    // Decode triggers history/toast redaction check — secret must NEVER appear unredacted in toast history.
    fireEvent.click(screen.getByTestId("tool-window-decode-btn"));
    const histSerialized = JSON.stringify({
      toasts: getToastSnapshot().history,
      toolHistory: getToolDockSnapshot().history,
    });
    expect(histSerialized).not.toContain(secret);

    // Output container renders decoded value as plain text, zero injected DOM elements.
    expect(container.querySelector("script")).toBeNull();
    getSelectionSpy.mockRestore();
  });
});
