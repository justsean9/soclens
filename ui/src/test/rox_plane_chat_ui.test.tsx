import { act, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  ChatComposerPlusMenu,
  toggleSuiteInToolConfig,
} from "../components/chat/ChatComposerPlusMenu";
import { ChatComposerScopeBar } from "../components/chat/ChatComposerScopeBar";
import { DEFAULT_CHAT_TOOL_CONFIG } from "../components/chat/ChatToolPickerModal";
import { ChatComposer, ChatTimeline } from "../components/chat/DualChat";
import { InvestigationTraceCard } from "../components/chat/InvestigationTraceCard";
import { SavedCommandsModal } from "../components/chat/SavedCommandsModal";
import { SavedCommandVarsModal } from "../components/chat/SavedCommandVarsModal";
import {
  DEFAULT_BUILTIN_SAVED_COMMANDS,
  type SavedCommandItem,
} from "../lib/savedCommandVars";
import { HuntArtifactDrawer } from "../views/chat/HuntArtifactDrawer";
import { HuntEmptyLanding } from "../views/chat/HuntEmptyLanding";
import { HuntHeaderBar } from "../views/chat/HuntHeaderBar";
import { QueueCopilotShell } from "../views/queue/QueueCopilotShell";
import type {
  AlertQueueItem,
  Channel,
  ChatMessage,
  Persona,
  SigmaEmbedCard,
  ToolDefinition,
} from "../types";

const SAMPLE_TOOLS: ToolDefinition[] = [
  {
    name: "splunk_search",
    group: "splunk_search",
    integration: "splunk",
    label: "Splunk Search",
    description: "Run read-only SPL",
  },
  {
    name: "osint_lookup_ioc",
    group: "watchlists_osint",
    integration: "osint",
    label: "OSINT Lookup IOC",
    description: "Query passive OSINT feeds",
  },
];

const SAMPLE_PERSONA: Persona = {
  id: "threat-hunter",
  name: "Threat Hunter",
  handle: "threat-hunter",
  role_title: "Lead Hunter",
  system_prompt: "Hunt proactively.",
  avatar_badge: "TH",
};

const PERSONAL_CMD: SavedCommandItem = {
  id: "cmd_personal_1",
  workspace_id: "default",
  title: "My Kerberoast Sweep",
  description: "Check 4769 RC4 tickets for a host",
  prompt_template: "Search 4769 RC4 tickets on {{host}} for {{tenant}}",
  category: "hunt",
  scope: "personal",
  owner: "alice",
  default_persona_id: "threat-hunter",
  default_lookback: "-24h",
  is_builtin: false,
  use_count: 2,
  sort_order: 10,
  created_at: "2026-12-10T00:00:00Z",
  updated_at: "2026-12-10T00:00:00Z",
};

const SAMPLE_CHANNEL: Channel = {
  id: "ch_hunt_1",
  workspace_id: "default",
  slug: "powershell-hunt",
  name: "PowerShell Hunt",
  kind: "hunt_channel",
  is_shared: true,
  share_scope: "team",
  shared_with: [],
  group_id: "grp_1",
  owner: "alice",
  topic: "Encoded commands",
  unread_count: 0,
  auto_named: true,
  title_locked: false,
};

const SAMPLE_SIGMA: SigmaEmbedCard = {
  title: "Encoded PowerShell Staging",
  pipeline: "splunk_cim",
  spl: "index=win EventCode=4688 CommandLine=\"*-enc*\"",
  cim_tstats: "| tstats count from datamodel=Endpoint.Processes",
  savedsearch: "[SOCLens - Encoded PowerShell]\nsearch = index=win",
  s1ql: "SrcProcCmdLine contains \"-enc\"",
};

const SAMPLE_ALERT: AlertQueueItem = {
  id: "alert_99",
  workspace_id: "default",
  source: "splunk_es",
  external_id: "ES-9901",
  title: "Suspicious Kerberoasting",
  severity: "high",
  status: "open",
  disposition: "undetermined",
  assignee: "alice",
  tenant_id: "contoso-prod",
  entities: ["dc-01.contoso.example"],
  summary: "RC4 TGS spike",
  raw_json: {},
  occurred_at: "2026-12-14T10:00:00Z",
  updated_at: "2026-12-14T10:00:00Z",
  unread: true,
};

afterEach(() => {
  vi.useRealTimers();
  document.getElementById("topbar-view-slot")?.remove();
});

describe("Rox InvestigationTraceCard", () => {
  it("renders live progress bar, elapsed timer, numbered steps, and tool query pills while streaming", () => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date("2026-12-14T12:00:00Z"));

    render(
      <InvestigationTraceCard
        isStreaming
        startedAt="2026-12-14T12:00:00Z"
        thinking={["Scope query to contoso-prod", "Pivot on host telemetry"]}
        tools={[
          { tool_name: "splunk_search", summary: "14 events", status: "ok", duration_ms: 420 },
          { tool_name: "osint_lookup_ioc", summary: "Rate limited", status: "blocked", duration_ms: 80 },
        ]}
      />,
    );

    expect(screen.getByRole("progressbar", { name: "Investigation progress" })).toBeTruthy();
    expect(screen.getByTestId("trace-elapsed-timer")).toHaveTextContent("0s");
    expect(screen.getByText(/Investigating · Step 2 · 2 tool calls/)).toBeTruthy();

    act(() => {
      vi.advanceTimersByTime(5000);
    });
    expect(screen.getByTestId("trace-elapsed-timer")).toHaveTextContent("5s");

    const pills = screen.getAllByTestId("trace-tool-pill");
    expect(pills).toHaveLength(2);
    expect(pills[0]).toHaveTextContent("splunk_search");
    expect(pills[0]).toHaveTextContent("420ms");
    expect(pills[1]).toHaveTextContent("blocked");
  });

  it("renders completed summary with total duration and honors showThinking/showTools/stepsExpanded", async () => {
    const user = userEvent.setup();
    const { rerender, container } = render(
      <InvestigationTraceCard
        thinking={["Verified hash reputation"]}
        tools={[
          { tool_name: "osint_lookup_ioc", summary: "Malicious", status: "ok", duration_ms: 1400 },
        ]}
        showThinking
        showTools
        stepsExpanded={false}
      />,
    );

    expect(screen.getByText(/Completed · 1 reasoning step · 1 tool call/)).toBeTruthy();
    expect(screen.getByTestId("trace-total-duration")).toHaveTextContent("1.4s");
    expect(screen.queryByText("Verified hash reputation")).toBeNull();

    await user.click(screen.getByRole("button", { name: /Completed/ }));
    expect(screen.getByText("Verified hash reputation")).toBeTruthy();

    rerender(
      <InvestigationTraceCard
        thinking={["Hidden step"]}
        tools={[{ tool_name: "splunk_search", summary: "Hidden", status: "ok", duration_ms: 50 }]}
        showThinking={false}
        showTools={false}
      />,
    );
    expect(container.firstChild).toBeNull();
  });
});

describe("Plane Inline Composer ScopeBar & PlusMenu", () => {
  it("renders Tenant, Lookback, and @Persona chips with quick switch and clear actions", async () => {
    const user = userEvent.setup();
    const onChangeTenant = vi.fn();
    const onChangeLookback = vi.fn();
    const onSelectPersona = vi.fn();

    render(
      <ChatComposerScopeBar
        mode="hunt"
        tenantId="contoso-prod"
        tenants={[{ tenant_id: "contoso-prod" }, { tenant_id: "fabrikam-eu" }]}
        onChangeTenant={onChangeTenant}
        lookback="-24h"
        onChangeLookback={onChangeLookback}
        activePersona={SAMPLE_PERSONA}
        onSelectPersona={onSelectPersona}
      />,
    );

    await user.selectOptions(screen.getByRole("combobox", { name: "Composer Target Tenant" }), "fabrikam-eu");
    expect(onChangeTenant).toHaveBeenCalledWith("fabrikam-eu");

    await user.click(screen.getByRole("button", { name: "Clear tenant scope" }));
    expect(onChangeTenant).toHaveBeenCalledWith("");

    await user.selectOptions(screen.getByRole("combobox", { name: "Composer Lookback" }), "-7d");
    expect(onChangeLookback).toHaveBeenCalledWith("-7d");

    await user.click(screen.getByRole("button", { name: "Clear active persona" }));
    expect(onSelectPersona).toHaveBeenCalledWith(null);
  });

  it("toggles inline Connectors suites, opens Manage all tools, and picks Saved Commands from + menu", async () => {
    const user = userEvent.setup();
    const onToggleSuite = vi.fn();
    const onOpenAllTools = vi.fn();
    const onSelectSavedCommand = vi.fn();

    render(
      <ChatComposerPlusMenu
        toolConfig={DEFAULT_CHAT_TOOL_CONFIG}
        toolCatalog={SAMPLE_TOOLS}
        onToggleSuite={onToggleSuite}
        onOpenAllTools={onOpenAllTools}
        savedCommands={[PERSONAL_CMD]}
        onSelectSavedCommand={onSelectSavedCommand}
      />,
    );

    await user.click(screen.getByTestId("composer-plus-button"));
    await user.click(
      within(screen.getByTestId("composer-plus-popover")).getByRole("button", { name: /Connectors/i }),
    );

    const splunkSwitch = screen.getByRole("switch", { name: "Toggle connector Splunk & Splunk ES" });
    await user.click(splunkSwitch);
    expect(onToggleSuite).toHaveBeenCalledWith("splunk", [SAMPLE_TOOLS[0]], false);

    await user.click(screen.getByRole("button", { name: "Manage all tools..." }));
    expect(onOpenAllTools).toHaveBeenCalledTimes(1);

    await user.click(screen.getByTestId("composer-plus-button"));
    await user.click(
      within(screen.getByTestId("composer-plus-popover")).getByRole("button", {
        name: /Saved Commands/i,
      }),
    );
    await user.click(screen.getByRole("button", { name: /My Kerberoast Sweep/i }));
    expect(onSelectSavedCommand).toHaveBeenCalledWith(PERSONAL_CMD);
  });

  it("updates ChatToolConfig cleanly when toggling suites in all, custom, and Ask-Only modes", () => {
    const disabledSplunk = toggleSuiteInToolConfig(DEFAULT_CHAT_TOOL_CONFIG, [SAMPLE_TOOLS[0]], false);
    expect(disabledSplunk.disabled_tools).toEqual(["splunk_search"]);

    const reEnabled = toggleSuiteInToolConfig(disabledSplunk, [SAMPLE_TOOLS[0]], true);
    expect(reEnabled.disabled_tools).toEqual([]);

    const fromAskOnly = toggleSuiteInToolConfig(
      { ...DEFAULT_CHAT_TOOL_CONFIG, tools_enabled: false },
      [SAMPLE_TOOLS[1]],
      true,
    );
    expect(fromAskOnly.tools_enabled).toBe(true);
    expect(fromAskOnly.mode).toBe("custom");
    expect(fromAskOnly.enabled_tools).toEqual(["osint_lookup_ioc"]);
  });
});

describe("Saved Commands Modals & Variable Fill", () => {
  it("fills template variables in SavedCommandVarsModal with live preview and plain-text insert", async () => {
    const user = userEvent.setup();
    const onInsert = vi.fn();
    const onOpenChange = vi.fn();

    render(
      <SavedCommandVarsModal
        open
        command={PERSONAL_CMD}
        defaultTenant="contoso-prod"
        onOpenChange={onOpenChange}
        onInsert={onInsert}
      />,
    );

    const hostInput = screen.getByLabelText(/Host/i);
    await user.type(hostInput, "dc-01.example.com");
    expect(screen.getByTestId("saved-command-preview")).toHaveTextContent(
      "Search 4769 RC4 tickets on dc-01.example.com for contoso-prod",
    );

    await user.click(screen.getByRole("button", { name: "Insert into Composer" }));
    expect(onInsert).toHaveBeenCalledWith(
      "Search 4769 RC4 tickets on dc-01.example.com for contoso-prod",
      PERSONAL_CMD,
    );
  });

  it("filters tabs, duplicates built-ins to personal, and enforces admin gating for Shared scope", async () => {
    const user = userEvent.setup();
    const onSaveCommand = vi.fn();
    const onDeleteCommand = vi.fn();

    render(
      <SavedCommandsModal
        open
        onOpenChange={vi.fn()}
        commands={[...DEFAULT_BUILTIN_SAVED_COMMANDS, PERSONAL_CMD]}
        currentAnalystId="alice"
        isAdmin={false}
        onSaveCommand={onSaveCommand}
        onDeleteCommand={onDeleteCommand}
      />,
    );

    await user.click(screen.getByRole("tab", { name: "Personal" }));
    expect(screen.getByText("My Kerberoast Sweep")).toBeTruthy();
    expect(screen.queryByText("Triage High-Severity Alerts")).toBeNull();

    await user.click(screen.getByRole("button", { name: "Delete My Kerberoast Sweep" }));
    expect(onDeleteCommand).toHaveBeenCalledWith("cmd_personal_1");

    await user.click(screen.getByRole("tab", { name: "Team" }));
    expect(screen.queryByRole("button", { name: "Delete Triage High-Severity Alerts" })).toBeNull();
    await user.click(screen.getByRole("button", { name: "Duplicate Triage High-Severity Alerts to personal" }));

    const scopeSelect = screen.getByLabelText(/Scope/i) as HTMLSelectElement;
    expect(scopeSelect.value).toBe("personal");
    const sharedOption = within(scopeSelect).getByRole("option", { name: /Shared/i }) as HTMLOptionElement;
    expect(sharedOption.disabled).toBe(true);

    await user.click(screen.getByRole("button", { name: "Create Command" }));
    expect(onSaveCommand).toHaveBeenCalledWith(
      expect.objectContaining({
        title: "Triage High-Severity Alerts (Copy)",
        scope: "personal",
      }),
    );
  });
});

describe("HuntEmptyLanding, HuntArtifactDrawer, HuntHeaderBar & QueueCopilotShell parity", () => {
  it("renders Rox HuntEmptyLanding scope bar, Saved Commands carousel, and collapsible Recent hunts", async () => {
    const user = userEvent.setup();
    const onTenantIdChange = vi.fn();
    const onLookbackChange = vi.fn();
    const onSelectSavedCommand = vi.fn();
    const onSelectThread = vi.fn();

    render(
      <HuntEmptyLanding
        activeThreadId={SAMPLE_CHANNEL.id}
        tenantId=""
        onTenantIdChange={onTenantIdChange}
        discoveredTenants={[{ tenant_id: "contoso-prod" }]}
        lookback="-24h"
        onLookbackChange={onLookbackChange}
        savedCommands={[...DEFAULT_BUILTIN_SAVED_COMMANDS, PERSONAL_CMD]}
        onSelectSavedCommand={onSelectSavedCommand}
        onNewSavedCommand={vi.fn()}
        channels={[SAMPLE_CHANNEL]}
        chatGroups={[
          {
            id: "grp_1",
            workspace_id: "default",
            name: "Incident 42",
            color: "#38bdf8",
            owner: "alice",
            is_shared: true,
            sort_order: 1,
            is_collapsed: false,
            created_at: "2026-12-10T00:00:00Z",
            updated_at: "2026-12-10T00:00:00Z",
          },
        ]}
        onSelectThread={onSelectThread}
        composer={
          <ChatComposer placeholder="Message hunt..." disabled={false} onSend={vi.fn()} />
        }
      />,
    );

    await user.selectOptions(screen.getByRole("combobox", { name: "Target Tenant" }), "contoso-prod");
    expect(onTenantIdChange).toHaveBeenCalledWith("contoso-prod");

    await user.selectOptions(screen.getByRole("combobox", { name: "Target Lookback" }), "-7d");
    expect(onLookbackChange).toHaveBeenCalledWith("-7d");

    await user.click(screen.getByRole("tab", { name: "Personal" }));
    await user.click(screen.getByText("My Kerberoast Sweep"));
    expect(onSelectSavedCommand).toHaveBeenCalledWith(PERSONAL_CMD);

    await user.click(screen.getByRole("button", { name: /Recent hunts/i }));
    expect(screen.getByText("Incident 42")).toBeTruthy();
    await user.click(screen.getByRole("button", { name: /PowerShell Hunt/i }));
    expect(onSelectThread).toHaveBeenCalledWith("ch_hunt_1");
  });

  it("renders HuntArtifactDrawer for popped-out Sigma cards and Evidence Brief markdown", async () => {
    const user = userEvent.setup();
    const onClose = vi.fn();
    const onPopOutSigma = vi.fn();

    const msg: ChatMessage = {
      id: "m_sigma",
      scope_type: "channel",
      scope_id: "ch_1",
      sub_id: "default",
      role: "assistant",
      author: "SOCLens AI",
      content: "Detection ready.",
      thinking_steps: ["Generated Sigma"],
      tool_calls: [],
      matched_findings: [],
      sigma_card: SAMPLE_SIGMA,
      created_at: "2026-12-14T10:00:00Z",
    };

    const { rerender } = render(
      <div className="flex h-96">
        <ChatTimeline
          messages={[msg]}
          liveStates={[]}
          showThinking
          showTools
          onPopOutSigma={onPopOutSigma}
        />
        <HuntArtifactDrawer artifact={{ kind: "sigma", card: SAMPLE_SIGMA }} onClose={onClose} />
      </div>,
    );

    await user.click(screen.getByRole("button", { name: "Pop out Sigma card" }));
    expect(onPopOutSigma).toHaveBeenCalledWith(SAMPLE_SIGMA);

    const drawer = screen.getByTestId("hunt-artifact-drawer");
    await user.click(within(drawer).getByRole("tab", { name: "s1ql" }));
    expect(within(drawer).getByText(/SrcProcCmdLine contains/)).toBeTruthy();

    await user.click(within(drawer).getByRole("button", { name: "Close artifact drawer" }));
    expect(onClose).toHaveBeenCalledTimes(1);

    rerender(
      <HuntArtifactDrawer
        artifact={{ kind: "markdown", title: "Incident Brief", content: "## BLUF\nConfirmed C2." }}
        onClose={onClose}
      />,
    );
    expect(screen.getByText("Confirmed C2.")).toBeTruthy();
  });

  it("portals HuntHeaderBar into #topbar-view-slot when present and groups actions under Actions menu", async () => {
    const user = userEvent.setup();
    const slot = document.createElement("div");
    slot.id = "topbar-view-slot";
    document.body.appendChild(slot);

    const onExport = vi.fn();
    render(
      <HuntHeaderBar
        testId="tile-header"
        activeThread={SAMPLE_CHANNEL}
        sidebarOpen
        tiledCount={1}
        layoutPreset="1"
        knowledgeOpen={false}
        pendingKnowledgeCount={3}
        showThinking
        showTools
        showMatchedFindings
        lookback="-24h"
        stepsExpanded={false}
        onToggleSidebar={vi.fn()}
        onRenameThread={vi.fn(async () => {})}
        onOpenShareModal={vi.fn()}
        onToggleKnowledgePopover={vi.fn()}
        onApplyLayoutPreset={vi.fn()}
        onAddTilePane={vi.fn()}
        onToggleVisibility={vi.fn()}
        onLookbackChange={vi.fn()}
        onExpandSteps={vi.fn()}
        onCollapseSteps={vi.fn()}
        onOpenView={vi.fn()}
        onOpenExportEvidence={onExport}
      />,
    );

    expect(within(slot).getByTestId("tile-header")).toBeTruthy();
    await user.click(within(slot).getByRole("button", { name: "Hunt Actions" }));
    await user.click(screen.getByTestId("hunt-export-evidence"));
    expect(onExport).toHaveBeenCalledTimes(1);
  });

  it("provides Plane inline composer & Rox trace parity in QueueCopilotShell", async () => {
    const user = userEvent.setup();
    const onSetThreadToolConfig = vi.fn();

    render(
      <QueueCopilotShell
        alert={SAMPLE_ALERT}
        provider={null}
        mode="embedded"
        open
        minimized={false}
        expanded={false}
        pinned={false}
        floatingRect={{ x: 0, y: 0, width: 420, height: 520 }}
        dockedWidth={420}
        onChangeMode={vi.fn()}
        onClose={vi.fn()}
        onOpen={vi.fn()}
        onToggleMinimized={vi.fn()}
        onToggleExpanded={vi.fn()}
        onTogglePinned={vi.fn()}
        onChangeFloatingRect={vi.fn()}
        onChangeDockedWidth={vi.fn()}
        threads={[
          {
            id: "_primary",
            alert_id: SAMPLE_ALERT.id,
            title: "Primary Triage",
            created_by: "alice",
            created_at: "2026-12-14T10:00:00Z",
          },
        ]}
        activeThreadId="_primary"
        messages={[
          {
            id: "qm_1",
            scope_type: "queue",
            scope_id: SAMPLE_ALERT.id,
            sub_id: "_primary",
            role: "assistant",
            author: "SOCLens AI",
            content: "Triage findings ready.",
            thinking_steps: ["Correlated Kerberos tickets"],
            tool_calls: [{ tool_name: "splunk_search", summary: "6 tickets", status: "ok", duration_ms: 210 }],
            matched_findings: [],
            created_at: "2026-12-14T10:01:00Z",
          },
        ]}
        liveStates={[]}
        personas={[SAMPLE_PERSONA]}
        currentUserId="alice"
        killSwitchEngaged={false}
        defaultProvider="openai"
        defaultModel="gpt-4o"
        availableModels={["gpt-4o"]}
        providerStatus={{ openai: true }}
        toolCatalog={SAMPLE_TOOLS}
        threadToolConfig={DEFAULT_CHAT_TOOL_CONFIG}
        onSelectThread={vi.fn()}
        onCreateThread={vi.fn()}
        onSetThreadToolConfig={onSetThreadToolConfig}
        onSendMessage={vi.fn()}
        onTyping={vi.fn()}
        savedCommands={[PERSONAL_CMD]}
      />,
    );

    // Rox InvestigationTraceCard rendered in Queue timeline
    expect(screen.getByTestId("investigation-trace-card")).toBeTruthy();
    expect(screen.getByText(/Completed · 1 reasoning step · 1 tool call/)).toBeTruthy();

    // Plane Alert scope chip pinned inside Queue composer
    expect(screen.getByTestId("composer-alert-scope-chip")).toHaveTextContent("ES-9901");

    // Plane inline + Connectors toggle persists thread tool config
    await user.click(screen.getByTestId("composer-plus-button"));
    await user.click(
      within(screen.getByTestId("composer-plus-popover")).getByRole("button", { name: /Connectors/i }),
    );
    await user.click(screen.getByRole("switch", { name: "Toggle connector Splunk & Splunk ES" }));
    expect(onSetThreadToolConfig).toHaveBeenCalledWith(
      "_primary",
      expect.objectContaining({ disabled_tools: ["splunk_search"] }),
    );

    // Saved Commands quick picker triggers variable modal & inserts into Queue composer
    await user.click(screen.getByTestId("composer-plus-button"));
    await user.click(
      within(screen.getByTestId("composer-plus-popover")).getByRole("button", {
        name: /Saved Commands/i,
      }),
    );
    await user.click(screen.getByRole("button", { name: /My Kerberoast Sweep/i }));

    await user.type(screen.getByLabelText(/Host/i), "dc-01");
    await user.click(screen.getByRole("button", { name: "Insert into Composer" }));
    expect((screen.getByRole("combobox", { name: "Message composer" }) as HTMLTextAreaElement).value).toBe(
      "Search 4769 RC4 tickets on dc-01 for contoso-prod",
    );
  });
});
