import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { ChatComposerScopeBar } from "../../components/chat/ChatComposerScopeBar";
import { AppSidebarHuntTree } from "../../components/shell/AppSidebarHuntTree";
import { SavedCommandsDrawer } from "./SavedCommandsDrawer";
import { FreeChatView } from "../FreeChatView";
import { DEFAULT_BUILTIN_SAVED_COMMANDS } from "../../lib/savedCommandVars";
import type { Channel, ConnectorSettings, Persona } from "../../types";

const BASE_SETTINGS: ConnectorSettings = {
  splunk_base_url: "",
  splunk_verify_ssl: true,
  splunk_ca_bundle: "",
  s1_base_url: "",
  s1_verify_ssl: true,
  rf_base_url: "",
  llm_provider: "ollama",
  llm_base_url: "http://127.0.0.1:11434",
  llm_model: "llama3.2",
  copilot_transport: "api",
  copilot_tenant_id: "",
  copilot_client_id: "",
  pam_provider: "none",
  pam_url: "",
  pam_mount: "",
  custom_fields: {},
};

const SAMPLE_PERSONA: Persona = {
  id: "p_ir",
  name: "IR Lead",
  handle: "ir-lead",
  role_title: "Incident Commander",
  system_prompt: "Focus on containment.",
  avatar_badge: "IR",
};

const CHANNELS: Channel[] = [
  {
    id: "ch_old",
    workspace_id: "ws_default",
    name: "Old Sweep",
    slug: "old-sweep",
    kind: "hunt_channel",
    is_shared: false,
    owner: "analyst",
    topic: "",
    unread_count: 0,
    created_at: "2026-12-01T10:00:00Z",
    updated_at: "2026-12-01T10:00:00Z",
  },
  {
    id: "ch_latest",
    workspace_id: "ws_default",
    name: "Latest PowerShell Hunt",
    slug: "latest-ps",
    kind: "hunt_channel",
    is_shared: false,
    owner: "analyst",
    topic: "",
    unread_count: 0,
    created_at: "2026-12-18T10:00:00Z",
    updated_at: "2026-12-19T10:00:00Z",
  },
];

describe("Simplified Unscoped Hunt Redesign", () => {
  beforeEach(() => {
    window.localStorage.clear();
  });

  it("removes Tenant selector in Hunt scope bar and defaults to Lookback-only Last 24h while preserving Queue alert tenant badge", () => {
    const { rerender } = render(
      <ChatComposerScopeBar
        mode="hunt"
        tenantId="contoso-prod"
        tenants={[{ tenant_id: "contoso-prod" }]}
        onChangeTenant={vi.fn()}
        lookback="-24h"
        onChangeLookback={vi.fn()}
      />,
    );

    expect(screen.queryByTestId("composer-tenant-chip")).toBeNull();
    expect(screen.queryByRole("combobox", { name: "Composer Target Tenant" })).toBeNull();
    const lookbackChip = screen.getByTestId("composer-lookback-chip");
    expect(lookbackChip).toHaveTextContent(/Last 24h/i);

    rerender(
      <ChatComposerScopeBar
        mode="queue"
        alertContext={{ externalId: "ALT-9001", title: "Suspicious Logon", tenantId: "acme.example" }}
        lookback="-24h"
      />,
    );
    const alertChip = screen.getByTestId("composer-alert-scope-chip");
    expect(alertChip).toHaveTextContent("ALT-9001");
    expect(alertChip).toHaveTextContent("acme.example");
  });

  it("removes Personas from AppSidebarHuntTree and pins SavedCommandsDrawer collapsed at bottom expanding upward", async () => {
    const user = userEvent.setup();
    const onSelectCmd = vi.fn();

    render(
      <AppSidebarHuntTree
        channels={CHANNELS}
        chatGroups={[]}
        currentAnalystId="analyst"
        activeChannelId="ch_latest"
        personas={[SAMPLE_PERSONA]}
        activePersonaId="p_ir"
        activeRuns={[]}
        availableTools={[]}
        onSelectChannel={vi.fn()}
        onOpenChannelInNewTile={vi.fn()}
        onNewHunt={vi.fn()}
        onSelectPersonaForHunt={vi.fn()}
        onDeleteThread={vi.fn(async () => {})}
        onClearThread={vi.fn(async () => {})}
        onDuplicateThread={vi.fn(async () => {})}
        onPinThread={vi.fn(async () => {})}
        onBootstrapRefresh={vi.fn(async () => {})}
      />,
    );

    expect(screen.queryByTestId("sidebar-personas-section")).toBeNull();
    expect(screen.queryByText("Personas")).toBeNull();

    // Pinned collapsed drawer at bottom
    const toggle = screen.getByTestId("saved-commands-drawer-toggle");
    expect(toggle).toHaveAttribute("aria-expanded", "false");
    expect(screen.queryByTestId("saved-commands-drawer-panel")).toBeNull();

    await user.click(toggle);
    expect(toggle).toHaveAttribute("aria-expanded", "true");
    const panel = screen.getByTestId("saved-commands-drawer-panel");
    expect(panel).toHaveAttribute("data-direction", "upward");

    // Standalone drawer invokes selection cleanly
    render(
      <SavedCommandsDrawer
        commands={DEFAULT_BUILTIN_SAVED_COMMANDS}
        onSelectCommand={onSelectCmd}
        onManageCommands={vi.fn()}
      />,
    );
    const toggles = screen.getAllByTestId("saved-commands-drawer-toggle");
    await user.click(toggles[1]);
    await user.click(within(screen.getAllByTestId("saved-commands-drawer-panel")[1]).getByText(/Hunt Suspicious PowerShell/i));
    expect(onSelectCmd).toHaveBeenCalledWith(
      expect.objectContaining({ id: "builtin_hunt_powershell" }),
    );
  });

  it("renders prominent 28px Hunt title, Compact/Standard composer toggle, no tenant selector, and auto-resumes latest Hunt", async () => {
    const user = userEvent.setup();
    const onSelectThread = vi.fn();
    const onNewThread = vi.fn();

    render(
      <FreeChatView
        channels={CHANNELS}
        activeThreadId=""
        messages={[]}
        liveStates={[]}
        showThinking={true}
        showTools={true}
        showMatchedFindings={true}
        killSwitchEngaged={false}
        pendingKnowledgeCount={0}
        discoveredTenants={[{ tenant_id: "acme.example", tenant_field: "tenant", source: "splunk_es", last_seen_at: "2026-12-19T00:00:00Z" }]}
        settings={BASE_SETTINGS}
        personas={[SAMPLE_PERSONA]}
        activeRuns={[]}
        onSelectThread={onSelectThread}
        onNewThread={onNewThread}
        onSendMessage={vi.fn(async () => {})}
        onStopRun={vi.fn()}
        onTyping={vi.fn()}
        onToggleVisibility={vi.fn()}
        onOpenView={vi.fn()}
      />,
    );

    // Auto-resumes latest Hunt chat
    expect(onSelectThread).toHaveBeenCalledWith("ch_latest");
    expect(onNewThread).not.toHaveBeenCalled();

    // Prominent 28px Hunt landing title
    const title = screen.getByTestId("hunt-view-title");
    expect(title).toHaveTextContent(/^Start a threat hunt$/);
    expect(title.className).toContain("text-[28px]");

    // Zero tenant selector in Hunt landing or composer
    expect(screen.queryByLabelText("Target Tenant")).toBeNull();
    expect(screen.queryByLabelText("Composer Target Tenant")).toBeNull();
    expect(screen.getByTestId("composer-lookback-chip")).toHaveTextContent(/Last 24h/i);

    // Compact / Standard composer toggle (defaults to Compact pill mode)
    const densityToggle = screen.getByTestId("hunt-composer-density-toggle");
    const compactBtn = within(densityToggle).getByRole("button", { name: "Compact" });
    const standardBtn = within(densityToggle).getByRole("button", { name: "Standard" });
    expect(compactBtn).toHaveAttribute("aria-pressed", "true");
    expect(standardBtn).toHaveAttribute("aria-pressed", "false");
    await user.click(standardBtn);
    expect(compactBtn).toHaveAttribute("aria-pressed", "false");
    expect(standardBtn).toHaveAttribute("aria-pressed", "true");

    // Hunt sidebar renamed to Hunt
    expect(screen.getByTestId("hunt-sidebar")).toHaveTextContent("New Hunt");
    expect(screen.queryByText("AI Threat Hunts")).toBeNull();
  });

  it("auto-starts a new Hunt when no existing channels exist", () => {
    const onNewThread = vi.fn();
    render(
      <FreeChatView
        channels={[]}
        activeThreadId=""
        messages={[]}
        liveStates={[]}
        showThinking={true}
        showTools={true}
        showMatchedFindings={true}
        killSwitchEngaged={false}
        pendingKnowledgeCount={0}
        settings={BASE_SETTINGS}
        personas={[]}
        activeRuns={[]}
        onSelectThread={vi.fn()}
        onNewThread={onNewThread}
        onSendMessage={vi.fn(async () => {})}
        onStopRun={vi.fn()}
        onTyping={vi.fn()}
        onToggleVisibility={vi.fn()}
        onOpenView={vi.fn()}
      />,
    );
    expect(onNewThread).toHaveBeenCalledTimes(1);
  });
});
