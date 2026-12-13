import { Channel } from "@tauri-apps/api/core";
import { beforeEach, describe, expect, it, vi } from "vitest";

const { invokeMock } = vi.hoisted(() => ({
  invokeMock: vi.fn(),
}));

vi.mock("@tauri-apps/api/core", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@tauri-apps/api/core")>();
  class MockChannel<T> {
    onmessage?: (response: T) => void;
    constructor(onmessage?: (response: T) => void) {
      this.onmessage = onmessage;
    }
  }
  return {
    ...actual,
    Channel: MockChannel,
    invoke: invokeMock,
  };
});

import { formatIpcError, IpcClientError, parseIpcError, soclensApi } from "../ipc/client";
import type { ChatStreamEvent } from "../types";

describe("Wave 2 IPC contract (IpcError, Channel<ChatStreamEvent>, SnowEscalateAndCloseInput)", () => {
  beforeEach(() => {
    invokeMock.mockReset();
  });

  it("parses structured IpcError { code, message } and preserves string fallback", async () => {
    invokeMock.mockRejectedValueOnce({ code: "permission_denied", message: "Admin role required" });

    let caught: unknown = null;
    try {
      await soclensApi.getBootstrapState();
    } catch (err) {
      caught = err;
    }
    expect(caught).toBeInstanceOf(IpcClientError);
    expect((caught as IpcClientError).code).toBe("permission_denied");
    expect((caught as IpcClientError).message).toBe("Admin role required");
    expect(formatIpcError(caught)).toBe("Admin role required");

    // String fallback
    expect(parseIpcError("Legacy string failure")).toEqual({
      code: "internal",
      message: "Legacy string failure",
    });
  });

  it("forwards onEvent Channel<ChatStreamEvent> on sendChatMessage", async () => {
    invokeMock.mockResolvedValueOnce({
      id: "m1",
      scope_type: "channel",
      scope_id: "c1",
      sub_id: "default",
      role: "assistant",
      content: "ok",
      created_at: "2026-01-01T00:00:00Z",
    });
    const ch = new Channel<ChatStreamEvent>();
    await soclensApi.sendChatMessage("channel", "c1", "default", "hello", "", "", undefined, ch);

    expect(invokeMock).toHaveBeenCalledWith(
      "send_chat_message",
      expect.objectContaining({
        scopeType: "channel",
        scopeId: "c1",
        subId: "default",
        prompt: "hello",
        onEvent: ch,
      }),
    );
  });

  it("sends single typed { input: SnowEscalateAndCloseInput } with snake_case fields", async () => {
    invokeMock.mockResolvedValueOnce({ ok: true });
    await soclensApi.escalateToServiceNowAndCloseSource({
      alertId: "a-1",
      table: "sn_si_incident",
      shortDescription: "Suspicious login",
      description: "Detailed finding",
      aiDescription: "AI summary",
      closeSource: true,
      confirmedSnow: true,
      confirmedSource: true,
      sourceActionId: "close_true_positive",
    });

    expect(invokeMock).toHaveBeenCalledWith("escalate_to_servicenow_and_close_source", {
      input: expect.objectContaining({
        alert_id: "a-1",
        table: "sn_si_incident",
        short_description: "Suspicious login",
        description: "Detailed finding",
        ai_description: "AI summary",
        close_source: true,
        confirmed_snow: true,
        confirmed_source: true,
        source_action_id: "close_true_positive",
      }),
    });
  });
});
