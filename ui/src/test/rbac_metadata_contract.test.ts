import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { soclensApi } from "../ipc/client";
import type {
  BootstrapState, CallerRole, SanitizedSettingItem, SettingScope, StructuredSettingsPayload,
} from "../types";

function makeSetting(key: string, scope: SettingScope, privileged: boolean): SanitizedSettingItem {
  return {
    key, category: "workspace", label: key, secret: false, value_type: "str", value: "",
    configured: false, source: "default", description: "Setting contract fixture", choices: [],
    scope, privileged,
  };
}

describe("RBAC role & setting scope/privilege metadata contract", () => {
  const invokeSpy = vi.fn();
  const win = window as unknown as Record<string, unknown>;

  beforeEach(() => {
    invokeSpy.mockReset();
    Object.defineProperty(window, "__TAURI_INTERNALS__", {
      configurable: true, writable: true, value: { invoke: invokeSpy },
    });
  });

  afterEach(() => {
    delete win.__TAURI_INTERNALS__;
    delete win.__TAURI_EVENT_PLUGIN_INTERNALS__;
    window.history.pushState({}, "", "/");
  });

  it("preserves is_admin, caller_role, scope, and privileged across soclensApi IPC calls", async () => {
    const role: CallerRole = "analyst";
    const bootstrapFixture: Partial<BootstrapState> = { is_admin: false, caller_role: role };
    const structuredFixture: Partial<StructuredSettingsPayload> = {
      is_admin: false, caller_role: role,
      settings: [
        makeSetting("soclens_timezone", "personal", false),
        makeSetting("rf_llm_model", "workspace", false),
        makeSetting("db_backend", "admin", true),
      ],
    };
    invokeSpy.mockImplementation(async (cmd: string) => {
      if (cmd === "get_bootstrap_state") return bootstrapFixture;
      if (cmd === "get_structured_settings") return structuredFixture;
      return {};
    });

    const bs = await soclensApi.getBootstrapState();
    expect(invokeSpy).toHaveBeenCalledWith("get_bootstrap_state", {}, undefined);
    expect(bs.is_admin).toBe(false);
    expect(bs.caller_role).toBe("analyst");

    const structured = await soclensApi.getStructuredSettings("default");
    expect(invokeSpy).toHaveBeenCalledWith("get_structured_settings", { profile: "default" }, undefined);
    expect(structured.is_admin).toBe(false);
    expect(structured.caller_role).toBe("analyst");
    expect(structured.settings.map((s) => [s.key, s.scope, s.privileged])).toEqual([
      ["soclens_timezone", "personal", false],
      ["rf_llm_model", "workspace", false],
      ["db_backend", "admin", true],
    ]);
  });

  it("activates devPreview admin metadata only in preview mode without real Tauri internals", async () => {
    invokeSpy.mockResolvedValue({ is_admin: false, caller_role: "analyst" });
    window.history.pushState({}, "", "/?preview=1");
    vi.resetModules();
    await import("../ipc/devPreview");
    const realBs = await soclensApi.getBootstrapState();
    expect(realBs.is_admin).toBe(false);
    expect(realBs.caller_role).toBe("analyst");

    delete win.__TAURI_INTERNALS__;
    window.history.pushState({}, "", "/");
    vi.resetModules();
    await import("../ipc/devPreview");
    expect("__TAURI_INTERNALS__" in window).toBe(false);

    window.history.pushState({}, "", "/?preview=1");
    vi.resetModules();
    await import("../ipc/devPreview");
    const bs = await soclensApi.getBootstrapState();
    expect(bs.is_admin).toBe(true);
    expect(bs.caller_role).toBe("admin");
    const structured = await soclensApi.getStructuredSettings();
    expect(structured.is_admin).toBe(true);
    expect(structured.caller_role).toBe("admin");
  });
});
