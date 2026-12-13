import { describe, it, expect, vi, afterEach } from "vitest";
import { render, screen, fireEvent, cleanup } from "@testing-library/react";
import { ChatMarkdown } from "../components/chat/ChatMarkdown";
import { SourceEvidenceCard } from "../views/queue/SourceEvidenceCard";
import type { AlertQueueItem, ProviderDescriptor } from "../types/soclens";

afterEach(() => {
  cleanup();
  vi.useRealTimers();
});

describe("ChatMarkdown & SourceEvidenceCard XSS and timer safety", () => {
  it("neutralizes javascript:/data: links, raw HTML tags, and cleans up copy timers on unmount", () => {
    vi.useFakeTimers();
    const errSpy = vi.spyOn(console, "error").mockImplementation(() => {});
    const { container, unmount } = render(
      <ChatMarkdown
        content={[
          "Check [bad-js](javascript:alert(1)) and [bad-data](data:text/html,<script>1</script>)",
          "Safe [docs](https://example.com/guide) and inline `ioc_val`",
          "<script>window.__xss=1</script><img src=x onerror=alert(1)>",
          "```spl\nsearch index=main | head 1\n```",
        ].join("\n\n")}
      />,
    );

    // No dangerous DOM elements, clickable <a> links, or javascript:/data: hrefs
    expect(container.querySelector("script")).toBeNull();
    expect(container.querySelector("img")).toBeNull();
    expect(container.querySelectorAll("a")).toHaveLength(0);
    expect(screen.getByText("docs")).toBeInTheDocument();
    expect(screen.getByText("bad-js")).toBeInTheDocument();

    // Trigger copy timer and unmount immediately: must not log React state-on-unmounted warnings
    const copyBtns = screen.getAllByRole("button");
    if (copyBtns.length > 0) {
      fireEvent.click(copyBtns[0]);
    }
    unmount();
    vi.advanceTimersByTime(2000);
    expect(errSpy).not.toHaveBeenCalled();
    errSpy.mockRestore();
  });

  it("renders SourceEvidenceCard safely without executing injected HTML or javascript: URLs", () => {
    const alertItem: AlertQueueItem = {
      id: "al_xss_1",
      workspace_id: "ws_default",
      source: "splunk_es",
      external_id: "ES-XSS-1",
      title: "<img src=x onerror=alert(1)> Suspicious Login",
      severity: "high",
      status: "new",
      disposition: "undecided",
      tenant_id: "tenant-a",
      assignee: null,
      entities: ["198.51.100.10"],
      summary: "<script>alert(1)</script> Detected anomalous logon",
      source_url: "javascript:alert(1)",
      raw_json: { host: "wkstn-01.sim-corp.test" },
      created_at: "2026-01-01T00:00:00Z",
      updated_at: "2026-01-01T00:00:00Z",
      triage_summary: null,
      provider_id: "splunk_es",
      provider_label: "Splunk ES",
      source_meta: {},
    };
    const provider: ProviderDescriptor = {
      id: "splunk_es",
      display_name: "Splunk ES",
      short_badge: "SPL",
      category: "siem",
      is_builtin: true,
      supports_live_poll: true,
      supports_bidirectional_sync: true,
      available_actions: [],
      poll_url: "",
      auth_header: "",
      auth_secret_key: "",
      tenant_path: "",
      severity_path: "",
      title_path: "",
      id_path: "",
      timestamp_path: "",
    };

    const { container } = render(
      <SourceEvidenceCard
        alert={alertItem}
        provider={provider}
        onPivotToHunt={vi.fn()}
        onAskCopilot={vi.fn()}
        onOpenInSource={vi.fn()}
      />,
    );
    expect(container.querySelector("script")).toBeNull();
    expect(container.querySelector("img")).toBeNull();
    expect(container.textContent).toContain("ES-XSS-1");
    expect(container.textContent).toContain("tenant-a");
  });
});
