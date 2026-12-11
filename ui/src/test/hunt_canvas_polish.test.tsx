import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { ChatMarkdown } from "../components/chat/ChatMarkdown";
import { ChatToolsSummaryButton } from "../components/chat/ChatToolsSummaryButton";
import { ChatComposer, ChatTimeline } from "../components/chat/DualChat";
import { DEFAULT_CHAT_TOOL_CONFIG } from "../components/chat/ChatToolPickerModal";
import { HuntHeaderBar } from "../views/chat/HuntHeaderBar";
import { HuntSidebar } from "../views/chat/HuntSidebar";
import type { Channel } from "../types";

const SAMPLE_CHANNEL: Channel = {
  id: "ch_1",
  workspace_id: "ws_default",
  slug: "c2-powershell-sweep",
  name: "C2 PowerShell Sweep",
  kind: "hunt_channel",
  is_shared: true,
  share_scope: "team",
  shared_with: [],
  group_id: null,
  sort_order: 0,
  owner: "alice",
  topic: "IOC sweep",
  unread_count: 0,
  is_pinned: true,
};

describe("AI Threat Hunt canvas polish, markdown table chips & suite-grouped tools", () => {
  it("deduplicates sidebar collapse controls and clarifies workspace Context button", () => {
    const noop = () => {};
    const asyncNoop = async () => {};

    render(
      <div>
        <HuntSidebar
          open
          width={264}
          isNarrowViewport={false}
          channels={[SAMPLE_CHANNEL]}
          chatGroups={[]}
          activeThreadId="ch_1"
          openTileChannelIds={new Set(["ch_1"])}
          scope="all"
          search=""
          activeRuns={[]}
          onResizeWidth={noop}
          onScopeChange={noop}
          onSearchChange={noop}
          onSelectThread={noop}
          onOpenInNewTile={noop}
          onNewThread={noop}
          onRenameThread={asyncNoop}
          onAutoNameThread={asyncNoop}
          onPinThread={asyncNoop}
          onMoveChannelToGroup={asyncNoop}
          onOpenShareModal={noop}
          onOpenToolPicker={noop}
          onDuplicateThread={asyncNoop}
          onExportMarkdown={asyncNoop}
          onClearThread={asyncNoop}
          onDeleteThread={asyncNoop}
          onOpenGroupModal={noop}
          onToggleGroupCollapse={noop}
          onRenameGroup={asyncNoop}
          onDeleteGroup={asyncNoop}
        />
        <HuntHeaderBar
          activeThread={SAMPLE_CHANNEL}
          sidebarOpen
          tiledCount={1}
          layoutPreset="1"
          knowledgeOpen={false}
          pendingKnowledgeCount={2}
          showThinking
          showTools
          showMatchedFindings
          lookback="-7d"
          stepsExpanded={false}
          onToggleSidebar={noop}
          onRenameThread={asyncNoop}
          onOpenShareModal={noop}
          onToggleKnowledgePopover={noop}
          onApplyLayoutPreset={noop}
          onAddTilePane={noop}
          onToggleVisibility={noop}
          onLookbackChange={noop}
          onExpandSteps={noop}
          onCollapseSteps={noop}
          onOpenView={noop}
        />
      </div>,
    );

    // Only one sidebar toggle exists (in HuntHeaderBar), no duplicate in HuntSidebar
    expect(screen.queryByRole("button", { name: "Collapse Chat Sidebar" })).toBeNull();
    expect(screen.getByRole("button", { name: "Toggle Chat Sidebar" })).toBeTruthy();

    // Workspace sub-header button uses clarified Context label without duplicate pending count badge
    const contextBtn = screen.getByRole("button", { name: "Knowledge Context" });
    expect(contextBtn).toHaveTextContent("Context");
    expect(contextBtn.textContent).not.toContain("Knowledge");
    expect(contextBtn.textContent).not.toContain("2");
  });

  it("renders borderless copyable table chips and semantic verdict status pills in ChatMarkdown", async () => {
    const user = userEvent.setup();
    const writeText = vi.fn(async () => {});
    Object.defineProperty(navigator, "clipboard", {
      value: { writeText },
      configurable: true,
    });

    const md = [
      "| Source | ID | Asset | Signal | Verdict |",
      "| --- | --- | --- | --- | --- |",
      "| Splunk ES | `ES-4821` | `ws-fin-042.contoso.example` | `j.miller` -> `203.0.113.42:443` | **TP (94%)** |",
      "| Recorded Future | `RF-5510` | `login-contoso.example` | Risk 88/99 | **Malicious** |",
      "| ServiceNow | `SIR004108` | `cmdb_ci: ws-fin-042` | Owner `alice` | **In Progress** |",
      "| Internal | `CHK-1` | `scanner-01.example` | Scheduled | Benign |",
    ].join("\n");

    const { container } = render(<ChatMarkdown content={md} />);

    // Table chips are borderless soft-tinted monospace chips
    const tableChips = container.querySelectorAll('[data-code-chip="table"]');
    expect(tableChips.length).toBeGreaterThanOrEqual(8);
    for (const chip of Array.from(tableChips)) {
      expect(chip.className).not.toContain("border-border");
    }

    // One-click hover copy for IOC / ticket IDs
    await user.click(screen.getByRole("button", { name: "Copy ES-4821" }));
    expect(writeText).toHaveBeenCalledWith("ES-4821");
    await user.click(screen.getByRole("button", { name: "Copy 203.0.113.42:443" }));
    expect(writeText).toHaveBeenCalledWith("203.0.113.42:443");

    // Semantic verdict status pills
    const tpPill = screen.getByText("TP (94%)").closest("[data-verdict-tone]");
    expect(tpPill).toHaveAttribute("data-verdict-tone", "danger");
    const maliciousPill = screen.getByText("Malicious").closest("[data-verdict-tone]");
    expect(maliciousPill).toHaveAttribute("data-verdict-tone", "danger");
    const inProgressPill = screen.getByText("In Progress").closest("[data-verdict-tone]");
    expect(inProgressPill).toHaveAttribute("data-verdict-tone", "warn");
    const benignPill = screen.getByText("Benign").closest("[data-verdict-tone]");
    expect(benignPill).toHaveAttribute("data-verdict-tone", "ok");
  });

  it("centers single-pane canvas to max-w-4xl with bottom fade & composer separator", () => {
    const { container } = render(
      <div className="flex h-96 flex-col">
        <ChatTimeline
          testId="single-timeline"
          centered
          messages={[]}
          liveStates={[]}
          showThinking
          showTools
        />
        <ChatComposer
          testId="single-composer"
          centered
          placeholder="Message hunt..."
          disabled={false}
          onSend={() => {}}
        />
      </div>,
    );

    const timeline = screen.getByTestId("single-timeline");
    expect(timeline.className).toContain("pb-10");
    expect(timeline.firstElementChild?.className).toContain("max-w-4xl");
    expect(timeline.firstElementChild?.className).toContain("mx-auto");
    expect(screen.getByTestId("timeline-bottom-fade")).toBeTruthy();

    const composer = screen.getByTestId("single-composer");
    expect(composer.className).toContain("border-t");
    expect(composer.firstElementChild?.className).toContain("max-w-4xl");
    expect(container.querySelectorAll("[data-testid='single-composer']")).toHaveLength(1);
  });

  it("renders suite-grouped Tools summary and breakdown popover", async () => {
    const user = userEvent.setup();
    const onOpenPicker = vi.fn();

    const { rerender } = render(
      <ChatToolsSummaryButton config={DEFAULT_CHAT_TOOL_CONFIG} onOpenPicker={onOpenPicker} />,
    );

    const toolsBtn = screen.getByRole("button", { name: "Chat Tools" });
    expect(toolsBtn).toHaveTextContent("15 Suites · 83 Tools");

    // Open suite summary preview popover
    await user.click(screen.getByRole("button", { name: "Preview Tool Suites" }));
    const popover = screen.getByRole("region", { name: "Enabled Tool Suites" });
    expect(within(popover).getByText("Splunk ES / Mission Control")).toBeTruthy();
    expect(within(popover).getByText("SentinelOne EDR")).toBeTruthy();
    expect(within(popover).getByText("15 of 15 suites active")).toBeTruthy();

    // Clicking Configure opens the picker
    await user.click(within(popover).getByRole("button", { name: "Configure..." }));
    expect(onOpenPicker).toHaveBeenCalledTimes(1);

    // Ask-Only state
    rerender(
      <ChatToolsSummaryButton
        config={{ ...DEFAULT_CHAT_TOOL_CONFIG, tools_enabled: false }}
        onOpenPicker={onOpenPicker}
      />,
    );
    expect(screen.getByRole("button", { name: "Chat Tools" })).toHaveTextContent("Ask-Only · 0 Tools");
  });
});
