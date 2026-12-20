import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { ChatMarkdown } from "../components/chat/ChatMarkdown";
import { ChatModelPopover } from "../components/chat/ChatModelPopover";
import { ChatToolsSummaryButton } from "../components/chat/ChatToolsSummaryButton";
import { ChatComposer, ChatTimeline } from "../components/chat/DualChat";
import {
  ChatToolPickerModal,
  DEFAULT_CHAT_TOOL_CONFIG,
} from "../components/chat/ChatToolPickerModal";
import { HuntHeaderBar } from "../views/chat/HuntHeaderBar";
import { HuntSidebar } from "../views/chat/HuntSidebar";
import type { AiModelsCatalog, Channel } from "../types";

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
  it("deduplicates sidebar collapse controls and clarifies workspace Context action inside Hunt Actions", async () => {
    const user = userEvent.setup();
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

    // Workspace Context action is grouped inside the Hunt Actions menu
    await user.click(screen.getByRole("button", { name: "Hunt Actions" }));
    const contextBtn = screen.getByRole("button", { name: "Knowledge Context" });
    expect(contextBtn).toHaveTextContent("Context");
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

    // Table chips are borderless soft-tinted monospace chips only for observables
    const tableChips = container.querySelectorAll('[data-code-chip="table"]');
    expect(tableChips.length).toBeGreaterThanOrEqual(7);
    for (const chip of Array.from(tableChips)) {
      expect(chip.className).not.toContain("border-border");
    }

    // Non-observable backticked table cells render unboxed with tabular-nums and hover copy
    const unboxedCodes = container.querySelectorAll('[data-table-code="unboxed"]');
    expect(unboxedCodes.length).toBeGreaterThanOrEqual(3);
    for (const el of Array.from(unboxedCodes)) {
      expect(el.className).toContain("tabular-nums");
      expect(el.className).not.toContain("bg-accent");
    }
    await user.click(screen.getByRole("button", { name: "Copy alice" }));
    expect(writeText).toHaveBeenCalledWith("alice");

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
    expect(composer.className).toContain("bg-transparent");
    expect(composer.firstElementChild?.className).toContain("max-w-[760px]");
    expect(container.querySelectorAll("[data-testid='single-composer']")).toHaveLength(1);
  });

  it("renders suite-grouped Tools summary and breakdown popover", async () => {
    const user = userEvent.setup();
    const onOpenPicker = vi.fn();

    const { rerender } = render(
      <ChatToolsSummaryButton config={DEFAULT_CHAT_TOOL_CONFIG} onOpenPicker={onOpenPicker} />,
    );

    const toolsBtn = screen.getByRole("button", { name: "Chat Tools" });
    expect(toolsBtn).toHaveTextContent("27 Suites · 90 Tools");

    // Open suite summary preview popover
    await user.click(screen.getByRole("button", { name: "Preview Tool Suites" }));
    const popover = screen.getByRole("region", { name: "Enabled Tool Suites" });
    expect(within(popover).getByText("Splunk & Splunk ES")).toBeTruthy();
    expect(within(popover).getByText("SentinelOne EDR")).toBeTruthy();
    expect(within(popover).getByText("27 of 27 suites active")).toBeTruthy();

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

  it("renders centered DualChat empty state with clickable starter prompt chips", async () => {
    const user = userEvent.setup();
    const onStarterPrompt = vi.fn();

    render(
      <div className="flex h-96 flex-col">
        <ChatTimeline
          testId="empty-starter-timeline"
          centered
          messages={[]}
          liveStates={[]}
          showThinking
          showTools
          onStarterPrompt={onStarterPrompt}
        />
      </div>,
    );

    const group = screen.getByRole("group", { name: "Starter Prompts" });
    expect(group.parentElement?.className).toContain("flex-1");
    expect(group.parentElement?.className).toContain("justify-center");

    await user.click(within(group).getByRole("button", { name: "/lookup 198.51.100.42" }));
    expect(onStarterPrompt).toHaveBeenCalledWith("/lookup 198.51.100.42");
  });

  it("renders ChatToolPickerModal with human-readable heading, subtle tool name, and accessible labels", () => {
    render(
      <ChatToolPickerModal
        open
        onOpenChange={vi.fn()}
        scopeType="channel"
        scopeId="ch_1"
        subId="default"
        chatTitle="C2 Sweep"
        catalog={[
          {
            name: "splunk_search_events",
            label: "Search Splunk Events",
            group: "splunk",
            description: "Run read-only SPL search",
          },
        ]}
        onSaved={vi.fn()}
      />,
    );

    const labelEl = screen.getByText("Search Splunk Events");
    expect(labelEl.className).toContain("font-semibold");
    expect(labelEl.className).toContain("text-bright");

    const nameEl = screen.getByText("splunk_search_events");
    expect(nameEl.className).toContain("font-mono");
    expect(nameEl.className).toContain("text-dim");

    const switchEl = screen.getByRole("switch", { name: "Toggle tool splunk_search_events" });
    expect(switchEl.id).toBe("chat-tool-switch-splunk_search_events");
  });

  it("reconciles ChatModelPopover Auto/Default selection, Ready badge, HuntHeaderBar Export label, and HuntSidebar Clear Filter", async () => {
    const user = userEvent.setup();
    const onSearchChange = vi.fn();
    const onScopeChange = vi.fn();
    const onModelChange = vi.fn();
    const catalog: AiModelsCatalog = {
      default_provider: "openai",
      default_model: "gpt-4o",
      provider_defaults: { openai: "gpt-4o" },
      providers: [
        { provider: "openai", ok: true, models: ["gpt-4o"], base_url: "https://api.openai.com/v1" },
        { provider: "anthropic", ok: false, models: [], base_url: "", error: "Missing API key" },
      ],
    };

    const noop = () => {};
    const asyncNoop = async () => {};

    const { rerender } = render(
      <div>
        <ChatModelPopover
          provider="openai"
          model=""
          reasoningEffort="default"
          catalog={catalog}
          onProviderChange={noop}
          onModelChange={onModelChange}
          onReasoningEffortChange={noop}
          onRefreshModels={noop}
        />
        <HuntHeaderBar
          activeThread={SAMPLE_CHANNEL}
          sidebarOpen
          tiledCount={1}
          layoutPreset="1"
          knowledgeOpen={false}
          pendingKnowledgeCount={0}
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
          onOpenExportEvidence={noop}
        />
        <HuntSidebar
          open
          width={264}
          isNarrowViewport={false}
          channels={[SAMPLE_CHANNEL]}
          chatGroups={[]}
          activeThreadId="ch_1"
          openTileChannelIds={new Set()}
          scope="mine"
          search="nonexistent"
          activeRuns={[]}
          onResizeWidth={noop}
          onScopeChange={onScopeChange}
          onSearchChange={onSearchChange}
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
      </div>,
    );

    // ChatModelPopover opens with Auto / Default selected and Ready badge
    await user.click(screen.getByRole("button", { name: "Model and reasoning settings" }));
    const modelSelect = screen.getByRole("combobox", { name: "Model" }) as HTMLSelectElement;
    expect(modelSelect.value).toBe("__auto__");
    expect(screen.getByText("Ready")).toBeTruthy();

    // HuntHeaderBar Export action lives inside the consolidated Actions menu
    await user.click(screen.getByRole("button", { name: "Hunt Actions" }));
    const exportBtn = screen.getByTestId("hunt-export-evidence");
    expect(exportBtn).toHaveTextContent("Export Evidence Brief");

    // HuntSidebar Clear Filter resets search and scope
    expect(screen.getByText("No chats match this filter.")).toBeTruthy();
    await user.click(screen.getByRole("button", { name: "Clear Filter" }));
    expect(onSearchChange).toHaveBeenCalledWith("");
    expect(onScopeChange).toHaveBeenCalledWith("all");

    // Unavailable provider shows Unavailable badge instead of Ready
    rerender(
      <ChatModelPopover
        provider="anthropic"
        model=""
        reasoningEffort="default"
        catalog={catalog}
        onProviderChange={noop}
        onModelChange={onModelChange}
        onReasoningEffortChange={noop}
        onRefreshModels={noop}
      />,
    );
    await user.click(screen.getByRole("button", { name: "Model and reasoning settings" }));
    expect(screen.getByText("Unavailable")).toBeTruthy();
  });
});
