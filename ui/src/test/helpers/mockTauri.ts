import { vi, type Mock } from "vitest";
import type { BootstrapState } from "../../types";

export type TauriEventHandler = (event: { event: string; payload: unknown }) => void;

export interface MockTauriController {
  invoke: Mock<(cmd: string, args?: Record<string, unknown>) => Promise<unknown>>;
  listen: Mock<(eventName: string, handler: TauriEventHandler) => Promise<() => void>>;
  emit: (eventName: string, payload: unknown) => void;
  clearListeners: () => void;
}

export function createMockTauriController(): MockTauriController {
  const listeners = new Map<string, Set<TauriEventHandler>>();
  const invoke = vi.fn<(cmd: string, args?: Record<string, unknown>) => Promise<unknown>>(
    async () => null,
  );
  const listen = vi.fn<(eventName: string, handler: TauriEventHandler) => Promise<() => void>>(
    async (eventName: string, handler: TauriEventHandler) => {
    let set = listeners.get(eventName);
    if (!set) {
      set = new Set();
      listeners.set(eventName, set);
    }
    set.add(handler);
    return () => {
      set?.delete(handler);
    };
  });

  function emit(eventName: string, payload: unknown) {
    const handlers = listeners.get(eventName);
    if (!handlers) return;
    for (const h of handlers) {
      h({ event: eventName, payload });
    }
  }

  function clearListeners() {
    listeners.clear();
  }

  return { invoke, listen, emit, clearListeners };
}

export function createMinimalBootstrap(overrides: Partial<BootstrapState> = {}): BootstrapState {
  const now = "2026-01-01T00:00:00Z";
  return {
    active_workspace: {
      id: "ws_default",
      name: "Default SOC",
      slug: "default",
      backend: "sqlite",
      description: "SOC",
    },
    is_admin: true,
    identity: {
      analyst_id: "alice.analyst",
      display_name: "Alice",
      source: "manual",
      role: "admin",
    } as BootstrapState["identity"],
    branding: {
      app_title: "SOCLens",
      subtitle: "Native",
      logo_text: "SL",
      accent_color: "#5865f2",
      banner_text: "",
      banner_tone: "info",
    } as BootstrapState["branding"],
    workspaces: [{ id: "ws_default", name: "Default SOC", slug: "default", backend: "sqlite", description: "SOC" }],
    channels: [
      {
        id: "ch_general_hunt",
        workspace_id: "ws_default",
        slug: "general-hunt",
        name: "general-hunt",
        kind: "hunt_channel",
        is_shared: true,
        share_scope: "team",
        shared_with: [],
        group_id: null,
        sort_order: 1,
        is_pinned: false,
        auto_named: false,
        title_locked: true,
        tool_config: { tools_enabled: true, mode: "all", enabled_tools: [], disabled_tools: [] },
        owner: "system",
        topic: "Ad-hoc threat hunting",
        persona_id: null,
        unread_count: 0,
      },
    ],
    queue_items: [
      {
        id: "alert_demo_1",
        workspace_id: "ws_default",
        source: "splunk_es",
        external_id: "ES-NOTABLE-4821",
        title: "Encoded PowerShell Staging",
        severity: "high",
        status: "new",
        disposition: "undetermined",
        assignee: "",
        tenant_id: "tenant-a",
        entities: ["wkstn-01.sim-corp.test", "198.51.100.10"],
        summary: "winword.exe spawned powershell.exe",
        raw_json: { host: "wkstn-01.sim-corp.test" },
        occurred_at: now,
        updated_at: now,
        unread: false,
      },
    ],
    policy: {
      kill_switch_engaged: false,
      max_tool_steps: 10,
      env_tenant_fields: [],
      ai_global_mode: "tools_enabled",
      learning_mode: "manual",
      grafana_enabled: true,
      redaction_enabled: true,
    } as unknown as BootstrapState["policy"],
    preferences: {
      minimize_to_tray: true,
      quit_on_close: false,
      desktop_notifications: true,
      timezone: "UTC",
      manual_analyst_id: "alice.analyst",
      show_thinking: true,
      show_tools: true,
      show_matched_findings: true,
    },
    settings: {
      custom_fields: {},
    } as BootstrapState["settings"],
    configured_secrets: [],
    active_runs: [],
    caller_role: "admin",
    enabled_integrations: ["splunk_es", "grafana"],
    ...overrides,
  };
}
