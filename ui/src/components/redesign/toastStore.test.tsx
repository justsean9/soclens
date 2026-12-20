import { act, cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ToastStackOverlay } from "./ToastStackOverlay";
import {
  clearToastHistory,
  dismissToast,
  getToastSnapshot,
  markAllToastsRead,
  markToastRead,
  MAX_TOAST_HISTORY,
  MAX_VISIBLE_TOASTS,
  pushToast,
  resetToastStore,
  setToastBellOpen,
  toggleToastBell,
} from "./toastStore";

describe("toastStore & ToastStackOverlay", () => {
  beforeEach(() => {
    vi.useFakeTimers();
    resetToastStore();
  });

  afterEach(() => {
    cleanup();
    resetToastStore();
    vi.useRealTimers();
  });

  it("caps visible toasts while preserving newest-first bell history up to the history cap", () => {
    expect(MAX_VISIBLE_TOASTS).toBe(4);
    expect(MAX_TOAST_HISTORY).toBe(50);

    for (let i = 1; i <= 55; i += 1) {
      pushToast({ tone: "info", title: `Event ${i}`, durationMs: 0 });
    }

    const snap = getToastSnapshot();
    expect(snap.toasts).toHaveLength(MAX_VISIBLE_TOASTS);
    expect(snap.toasts.map((t) => t.title)).toEqual([
      "Event 52",
      "Event 53",
      "Event 54",
      "Event 55",
    ]);
    expect(snap.history).toHaveLength(MAX_TOAST_HISTORY);
    expect(snap.history[0].title).toBe("Event 55");
    expect(snap.history[snap.history.length - 1].title).toBe("Event 6");
    expect(snap.unreadCount).toBe(MAX_TOAST_HISTORY);

    markToastRead(snap.history[0].id);
    expect(getToastSnapshot().unreadCount).toBe(MAX_TOAST_HISTORY - 1);

    markAllToastsRead();
    expect(getToastSnapshot().unreadCount).toBe(0);

    clearToastHistory();
    expect(getToastSnapshot().history).toHaveLength(0);
    expect(getToastSnapshot().unreadCount).toBe(0);
  });

  it("redacts secret patterns in title, message, source, and action label before storing or displaying", () => {
    const apiKey = ["sk-", "proj-", "AbCdEf1234567890GhIjKl"].join("");
    const slackHook = ["https://hooks.", "slack", ".com/services/T000/B000/secretToken123"].join("");
    const ghToken = ["ghp_", "1234567890AbCdEfGhIjKlMn"].join("");
    const authHeader = ["Bearer ", "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.aaa.bbb"].join("");

    const created = pushToast({
      tone: "error",
      title: `Connector failed with ${apiKey}`,
      message: `Webhook ${slackHook} and token ${ghToken}`,
      source: `auth=${authHeader}`,
      durationMs: 0,
      action: { label: `Retry ${apiKey}`, onClick: vi.fn() },
    });

    const snap = getToastSnapshot();
    const serialized = JSON.stringify({
      createdTitle: created.title,
      createdMessage: created.message,
      toasts: snap.toasts,
      history: snap.history,
    });
    expect(serialized).not.toContain(apiKey);
    expect(serialized).not.toContain(slackHook);
    expect(serialized).not.toContain(ghToken);
    expect(serialized).not.toContain("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9");
    expect(created.title).toContain("[REDACTED_API_KEY]");
    expect(created.message).toContain("[REDACTED_WEBHOOK_URL]");
    expect(created.message).toContain("[REDACTED_GITHUB_TOKEN]");

    render(<ToastStackOverlay />);
    const alert = screen.getByRole("alert");
    expect(alert.textContent).not.toContain(apiKey);
    expect(alert.textContent).not.toContain(slackHook);
    expect(alert.textContent).not.toContain(ghToken);
    expect(alert.textContent).toContain("[REDACTED_API_KEY]");
  });

  it("renders ToastStackOverlay shifted upward above the bottom-right tool dock (bottom: 80px) with accessible dismiss and auto-dismiss", () => {
    const onAction = vi.fn();
    render(<ToastStackOverlay />);
    expect(screen.queryByTestId("toast-stack-overlay")).toBeNull();

    act(() => {
      pushToast({
        tone: "success",
        title: "Playbook exported",
        message: "Saved locally",
        durationMs: 4000,
        action: { label: "Open", onClick: onAction },
      });
      pushToast({
        tone: "warning",
        title: "Rate limit near",
        durationMs: 0,
      });
    });

    const overlay = screen.getByTestId("toast-stack-overlay");
    expect(overlay.style.bottom).toBe("80px");
    expect(overlay.className).toContain("sl-toast-stack");
    expect(screen.getAllByRole("status")).toHaveLength(2);

    fireEvent.click(screen.getByRole("button", { name: "Open" }));
    expect(onAction).toHaveBeenCalledTimes(1);

    const dismissButtons = screen.getAllByRole("button", { name: "Dismiss notification" });
    fireEvent.click(dismissButtons[1]);
    expect(getToastSnapshot().toasts).toHaveLength(1);
    expect(getToastSnapshot().history).toHaveLength(2);

    act(() => {
      vi.advanceTimersByTime(4500);
    });
    expect(getToastSnapshot().toasts).toHaveLength(0);
    expect(screen.queryByTestId("toast-stack-overlay")).toBeNull();
    // History survives auto-dismiss
    expect(getToastSnapshot().history).toHaveLength(2);
  });

  it("supports bell popover state toggle and manual dismiss", () => {
    expect(getToastSnapshot().bellOpen).toBe(false);
    toggleToastBell();
    expect(getToastSnapshot().bellOpen).toBe(true);
    setToastBellOpen(false);
    expect(getToastSnapshot().bellOpen).toBe(false);

    const item = pushToast({ tone: "info", title: "Ping", durationMs: 0 });
    expect(getToastSnapshot().toasts).toHaveLength(1);
    dismissToast(item.id);
    expect(getToastSnapshot().toasts).toHaveLength(0);
  });
});
