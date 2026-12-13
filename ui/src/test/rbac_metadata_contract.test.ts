import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { soclensApi } from "../ipc/client";
import type { SanitizedSettingItem, SettingScope } from "../types";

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

  it("fails closed on missing/malformed RBAC fields in bootstrap & structured settings", async () => {
    // Even if backend returns partial/empty fields, client consumers never crash or elevate privileges
    invokeSpy.mockImplementation(async (cmd: string) => {
      if (cmd === "get_bootstrap_state") return {};
      if (cmd === "get_structured_settings") {
        return {
          is_admin: false,
          caller_role: "analyst",
          settings: [makeSetting("db_backend", "admin", true)],
        };
      }
      return {};
    });

    const bs = await soclensApi.getBootstrapState();
    expect(invokeSpy).toHaveBeenCalledWith("get_bootstrap_state", {}, undefined);
    expect(Boolean(bs.is_admin)).toBe(false);
    expect(bs.caller_role ?? "analyst").toBe("analyst");

    const structured = await soclensApi.getStructuredSettings("default");
    expect(invokeSpy).toHaveBeenCalledWith("get_structured_settings", { profile: "default" }, undefined);
    expect(structured.settings.every((s) => s.scope === "admin" ? s.privileged : true)).toBe(true);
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
