import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { render, screen, fireEvent, waitFor, cleanup, act, renderHook } from "@testing-library/react";

const mockInvoke = vi.fn();
const mockListen = vi.fn();

vi.mock("@tauri-apps/api/core", () => ({
  invoke: (...args: unknown[]) => mockInvoke(...args),
}));

vi.mock("@tauri-apps/api/event", () => ({
  listen: (...args: unknown[]) => mockListen(...args),
}));

import {
  useProviderFieldMappings,
  resetProviderFieldMappingsStore,
} from "../hooks/useProviderFieldMappings";
import { applyThemeDefinition, type ThemeDefinition } from "../themes/themeRegistry";
import { ChatMarkdown } from "../components/chat/ChatMarkdown";
import { ChatComposer } from "../components/chat/DualChat";
import { Topbar } from "../components/shell/Topbar";
import { KnowledgeView } from "../views/KnowledgeView";
import { CasesTicketsPanel } from "../views/tools/CasesTicketsPanel";
import { HuntSidebar } from "../views/chat/HuntSidebar";
import { ErrorBoundary } from "../components/ErrorBoundary";
import { createMinimalBootstrap } from "./helpers/mockTauri";

describe("Wave 1 ui-p0 TDD suite", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    resetProviderFieldMappingsStore();
    mockInvoke.mockResolvedValue([]);
    mockListen.mockResolvedValue(() => {});
  });

  afterEach(() => {
    delete (window as { __TAURI_INTERNALS__?: unknown }).__TAURI_INTERNALS__;
    vi.useRealTimers();
    cleanup();
  });

  it("Task 1: useProviderFieldMappings invokes UnlistenFn when unmounted before listen() resolves", async () => {
    Object.defineProperty(window, "__TAURI_INTERNALS__", {
      configurable: true,
      writable: true,
      value: { invoke: mockInvoke },
    });

    const unlistenSpy = vi.fn();
    let resolveListen!: (fn: () => void) => void;
    mockListen.mockImplementation(
      () =>
        new Promise<() => void>((res) => {
          resolveListen = res;
        }),
    );

    const { unmount } = renderHook(() => useProviderFieldMappings());
    unmount();

    await act(async () => {
      resolveListen(unlistenSpy);
      await Promise.resolve();
      await Promise.resolve();
    });

    expect(unlistenSpy).toHaveBeenCalledTimes(1);
  });

  it("Task 2: CasesTicketsPanel debounces searchQuery 250ms and ignores stale responses", async () => {
    vi.useFakeTimers();
    Object.defineProperty(window, "__TAURI_INTERNALS__", {
      configurable: true,
      writable: true,
      value: { invoke: mockInvoke },
    });

    let resolveFirst!: (val: unknown) => void;
    let resolveSecond!: (val: unknown) => void;
    let callCount = 0;

    mockInvoke.mockImplementation((cmd: string) => {
      if (cmd === "list_salesforce_instances") return Promise.resolve([]);
      if (cmd === "servicenow_search_records") {
        callCount += 1;
        if (callCount === 1) {
          return new Promise((res) => {
            resolveFirst = res;
          });
        }
        return new Promise((res) => {
          resolveSecond = res;
        });
      }
      return Promise.resolve({});
    });

    render(<CasesTicketsPanel onStatus={vi.fn()} />);
    expect(callCount).toBe(1);

    const searchInput = screen.getByPlaceholderText(/search/i);
    fireEvent.change(searchInput, { target: { value: "ransomware" } });
    expect(callCount).toBe(1);

    await act(async () => {
      vi.advanceTimersByTime(260);
    });
    expect(callCount).toBe(2);

    await act(async () => {
      resolveSecond({
        ok: true,
        table: "sn_customerservice_case",
        records: [{ sys_id: "new-1", number: "CS0002", short_description: "Newer Hit", state: "1", table: "sn_customerservice_case" }],
      });
    });
    expect(screen.getByText("CS0002")).toBeInTheDocument();

    await act(async () => {
      resolveFirst({
        ok: true,
        table: "sn_customerservice_case",
        records: [{ sys_id: "old-1", number: "CS0001", short_description: "Stale Hit", state: "1", table: "sn_customerservice_case" }],
      });
    });

    expect(screen.getByText("CS0002")).toBeInTheDocument();
    expect(screen.queryByText("CS0001")).not.toBeInTheDocument();
  });

  it("Task 3: applyThemeDefinition rejects non-allowlisted keys and unsafe CSS values", () => {
    const evilTheme: ThemeDefinition = {
      id: "evil-test",
      name: "Evil",
      mode: "dark",
      category: "ide",
      description: "Test",
      tokens: {
        "--custom-arbitrary-var": "#112233",
        "--bg-canvas": "url(javascript:alert(1))",
        "--accent": "#549cff",
      },
    };

    applyThemeDefinition(evilTheme);
    const rootStyle = document.documentElement.style;
    expect(rootStyle.getPropertyValue("--custom-arbitrary-var")).toBe("");
    expect(rootStyle.getPropertyValue("--bg-canvas")).toBe("");
    expect(rootStyle.getPropertyValue("--accent")).toBe("#549cff");
  });

  it("Task 5: HuntSidebar removes window resize listeners on unmount and ErrorBoundary catches errors", () => {
    Object.defineProperty(window, "innerWidth", { configurable: true, writable: true, value: 1440 });
    const onResizeWidth = vi.fn();
    const { unmount } = render(
      <HuntSidebar
        open={true}
        isNarrowViewport={false}
        channels={[]}
        chatGroups={[]}
        activeThreadId=""
        openTileChannelIds={new Set()}
        scope="all"
        search=""
        activeRuns={[]}
        width={260}
        onResizeWidth={onResizeWidth}
        onScopeChange={vi.fn()}
        onSearchChange={vi.fn()}
        onSelectThread={vi.fn()}
        onOpenInNewTile={vi.fn()}
        onNewThread={vi.fn(async () => {})}
        onRenameThread={vi.fn(async () => {})}
        onAutoNameThread={vi.fn(async () => {})}
        onPinThread={vi.fn(async () => {})}
        onMoveChannelToGroup={vi.fn(async () => {})}
        onOpenShareModal={vi.fn()}
        onOpenToolPicker={vi.fn()}
        onDuplicateThread={vi.fn(async () => {})}
        onExportMarkdown={vi.fn(async () => {})}
        onClearThread={vi.fn(async () => {})}
        onDeleteThread={vi.fn(async () => {})}
        onOpenGroupModal={vi.fn()}
        onToggleGroupCollapse={vi.fn()}
        onRenameGroup={vi.fn(async () => {})}
        onDeleteGroup={vi.fn(async () => {})}
      />,
    );

    const resizer = screen.getByRole("separator", { name: /resize/i });
    fireEvent.mouseDown(resizer, { clientX: 260 });
    unmount();

    fireEvent.mouseMove(window, { clientX: 300 });
    expect(onResizeWidth).not.toHaveBeenCalled();

    const consoleErrorSpy = vi.spyOn(console, "error").mockImplementation(() => {});
    function Boom(): never {
      throw new Error("Simulated render crash");
    }
    render(
      <ErrorBoundary>
        <Boom />
      </ErrorBoundary>,
    );
    expect(screen.getByRole("alert")).toHaveTextContent("Something went wrong");
    expect(screen.getByText("Simulated render crash")).toBeInTheDocument();
    consoleErrorSpy.mockRestore();
  });

  it("Task 6: KnowledgeView avoids nested interactive controls and defers URL.revokeObjectURL", async () => {
    const boot = createMinimalBootstrap();
    Object.defineProperty(window, "__TAURI_INTERNALS__", {
      configurable: true,
      writable: true,
      value: { invoke: mockInvoke },
    });
    mockInvoke.mockImplementation((cmd: string) => {
      if (cmd === "list_knowledge") {
        return Promise.resolve([
          {
            id: "k1",
            tenant_id: "acme",
            title: "Pending Lesson",
            lesson: "Test lesson body",
            category: "triage",
            source: "manual",
            status: "pending",
            tags: [],
            created_at: "2026-01-01T00:00:00Z",
          },
        ]);
      }
      return Promise.resolve([]);
    });

    const { container } = render(
      <KnowledgeView
        isAdmin={true}
        policy={boot.policy}
        discoveredTenants={[]}
        onUpdatePolicy={vi.fn(async () => {})}
        onOpenView={vi.fn()}
        onRefreshBootstrap={vi.fn(async () => {})}
        onStatus={vi.fn()}
      />,
    );

    await waitFor(() => expect(screen.getAllByText("Pending Lesson").length).toBeGreaterThan(0));

    const roleButtons = container.querySelectorAll('[role="button"]');
    roleButtons.forEach((el) => {
      expect(el.querySelector("button")).toBeNull();
    });

    vi.useFakeTimers();
    const createUrlSpy = vi.spyOn(URL, "createObjectURL").mockReturnValue("blob:test-url");
    const revokeUrlSpy = vi.spyOn(URL, "revokeObjectURL").mockImplementation(() => {});

    fireEvent.click(screen.getByTestId("kb-utilities-menu-btn"));
    const exportBtn = screen.getByRole("menuitem", { name: /Export JSON/i });
    fireEvent.click(exportBtn);

    expect(createUrlSpy).toHaveBeenCalledTimes(1);
    expect(revokeUrlSpy).not.toHaveBeenCalled();

    await act(async () => {
      vi.advanceTimersByTime(1000);
    });
    expect(revokeUrlSpy).toHaveBeenCalledWith("blob:test-url");

    createUrlSpy.mockRestore();
    revokeUrlSpy.mockRestore();
  });

  it("Task 8: ChatComposer edge-triggers onTyping and ChatMarkdown is memoized", () => {
    expect((ChatMarkdown as unknown as { $$typeof?: symbol }).$$typeof).toBe(
      Symbol.for("react.memo"),
    );

    const onTyping = vi.fn();
    render(
      <ChatComposer
        placeholder="Type a message"
        disabled={false}
        onSend={vi.fn(async () => {})}
        onTyping={onTyping}
      />,
    );

    const input = screen.getByPlaceholderText("Type a message");
    fireEvent.change(input, { target: { value: "h" } });
    fireEvent.change(input, { target: { value: "he" } });
    fireEvent.change(input, { target: { value: "hel" } });
    fireEvent.change(input, { target: { value: "hell" } });
    fireEvent.change(input, { target: { value: "hello" } });

    expect(onTyping).toHaveBeenCalledTimes(1);
    expect(onTyping).toHaveBeenCalledWith(true);

    fireEvent.change(input, { target: { value: "" } });
    expect(onTyping).toHaveBeenCalledTimes(2);
    expect(onTyping).toHaveBeenLastCalledWith(false);
  });

  it("Task 8: Topbar updates live SOC clock on 1s ticks", () => {
    vi.useFakeTimers();
    render(
      <Topbar
        activeView="free-chat"
        branding={{
          app_title: "SOCLens",
          subtitle: "Native",
          logo_text: "SL",
          accent_color: "#549cff",
          banner_text: "",
          banner_tone: "info",
        }}
        identity={{ analyst_id: "alice.soc", display_name: "alice", source: "os_auto" }}
        killSwitchEngaged={false}
        timezone="UTC"
        activeRuns={[]}
        onSelectView={vi.fn()}
        onToggleKillSwitch={vi.fn()}
        onStopRun={vi.fn()}
        onOpenCommandPalette={vi.fn()}
        onOpenShortcuts={vi.fn()}
        onOpenAnalystDialog={vi.fn()}
        onOpenTimezoneDialog={vi.fn()}
      />,
    );

    const clockBtn = screen.getByTestId("topbar-soc-clock");
    expect(clockBtn).toHaveAttribute(
      "title",
      "Active SOC display timezone — click to configure",
    );
    const initialText = clockBtn.textContent;
    act(() => {
      vi.advanceTimersByTime(2000);
    });
    const updatedText = screen.getByTestId("topbar-soc-clock").textContent;
    expect(updatedText).not.toBe(initialText);
  });
});
