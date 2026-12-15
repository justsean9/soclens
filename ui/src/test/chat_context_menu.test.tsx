import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import axe from "axe-core";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  ChatContextMenu,
  computeContextMenuPosition,
  type ContextMenuSection,
} from "../components/chat/ChatContextMenu";

const origInnerWidth = window.innerWidth;
const origInnerHeight = window.innerHeight;

function setViewport(width: number, height: number) {
  Object.defineProperty(window, "innerWidth", { value: width, configurable: true });
  Object.defineProperty(window, "innerHeight", { value: height, configurable: true });
}

function makeSections(): ContextMenuSection[] {
  return [
    {
      id: "primary",
      items: [
        { id: "open-tile", label: "Open in New Tile", onSelect: vi.fn() },
        { id: "rename", label: "Rename", onSelect: vi.fn() },
        { id: "auto-name", label: "Auto-Name from Messages", onSelect: vi.fn() },
        { id: "pin", label: "Pin to Top", onSelect: vi.fn() },
      ],
    },
    {
      id: "organize",
      items: [
        {
          id: "move-group",
          label: "Move to Group",
          submenu: [
            { id: "move-soc", label: "SOC Triage", onSelect: vi.fn() },
            { id: "move-ungrouped", label: "Ungrouped", onSelect: vi.fn() },
          ],
        },
        { id: "share", label: "Share...", onSelect: vi.fn() },
        { id: "tools", label: "Configure Tools...", onSelect: vi.fn() },
      ],
    },
    {
      id: "destructive",
      items: [
        { id: "clear", label: "Clear Messages", onSelect: vi.fn() },
        { id: "delete", label: "Delete Chat", destructive: true, onSelect: vi.fn() },
      ],
    },
  ];
}

function mockMenuRect(width: number, height: number) {
  const spy = vi.spyOn(HTMLElement.prototype, "getBoundingClientRect").mockImplementation(function (
    this: HTMLElement,
  ) {
    if (this.getAttribute("role") === "menu") {
      return {
        x: 0,
        y: 0,
        left: 0,
        top: 0,
        right: width,
        bottom: height,
        width,
        height,
        toJSON: () => ({}),
      } as DOMRect;
    }
    return {
      x: 0,
      y: 0,
      left: 0,
      top: 0,
      right: 0,
      bottom: 0,
      width: 0,
      height: 0,
      toJSON: () => ({}),
    } as DOMRect;
  });
  return spy;
}

describe("computeContextMenuPosition", () => {
  it("places menu below-right of cursor when space permits", () => {
    const pos = computeContextMenuPosition({
      anchorX: 120,
      anchorY: 100,
      menuWidth: 220,
      menuHeight: 300,
      viewportWidth: 1280,
      viewportHeight: 800,
    });
    expect(pos).toEqual({ left: 120, top: 100, maxHeight: 784, maxWidth: 1264 });
  });

  it("flips upward when bottom overflows and room exists above", () => {
    const pos = computeContextMenuPosition({
      anchorX: 120,
      anchorY: 700,
      menuWidth: 220,
      menuHeight: 300,
      viewportWidth: 1280,
      viewportHeight: 800,
    });
    expect(pos.left).toBe(120);
    expect(pos.top).toBe(400);
  });

  it("flips leftward when right overflows and room exists left", () => {
    const pos = computeContextMenuPosition({
      anchorX: 1200,
      anchorY: 100,
      menuWidth: 220,
      menuHeight: 300,
      viewportWidth: 1280,
      viewportHeight: 800,
    });
    expect(pos.left).toBe(980);
    expect(pos.top).toBe(100);
  });

  it("flips on both axes in the bottom-right corner", () => {
    const pos = computeContextMenuPosition({
      anchorX: 1220,
      anchorY: 740,
      menuWidth: 220,
      menuHeight: 300,
      viewportWidth: 1280,
      viewportHeight: 800,
    });
    expect(pos.left).toBe(1000);
    expect(pos.top).toBe(440);
  });

  it("clamps top in a short viewport when neither below nor above fits cleanly", () => {
    const pos = computeContextMenuPosition({
      anchorX: 160,
      anchorY: 120,
      menuWidth: 220,
      menuHeight: 400,
      viewportWidth: 900,
      viewportHeight: 480,
    });
    expect(pos.top).toBe(72);
    expect(pos.top + 400).toBeLessThanOrEqual(480 - 8);
  });

  it("constrains maxHeight and sets top=margin when menu exceeds viewport height", () => {
    const pos = computeContextMenuPosition({
      anchorX: 160,
      anchorY: 200,
      menuWidth: 220,
      menuHeight: 400,
      viewportWidth: 900,
      viewportHeight: 340,
    });
    expect(pos.top).toBe(8);
    expect(pos.maxHeight).toBe(324);
  });

  it("scales coordinates and viewport bounds under CSS zoom", () => {
    const pos125 = computeContextMenuPosition({
      anchorX: 200,
      anchorY: 500,
      menuWidth: 220,
      menuHeight: 380,
      viewportWidth: 1000,
      viewportHeight: 600,
      zoom: 1.25,
    });
    // Scaled viewport: 800 x 480, scaled anchor: (160, 400).
    // 400 - 380 = 20 >= 8 -> flips upward to 20.
    expect(pos125.left).toBe(160);
    expect(pos125.top).toBe(20);
    expect(pos125.maxHeight).toBe(464);

    const pos150 = computeContextMenuPosition({
      anchorX: 240,
      anchorY: 150,
      menuWidth: 220,
      menuHeight: 380,
      viewportWidth: 1200,
      viewportHeight: 600,
      zoom: 1.5,
    });
    // Scaled viewport: 800 x 400, maxHeight = 384, maxTop = 400 - 380 - 8 = 12.
    expect(pos150.top).toBe(12);
    expect(pos150.maxHeight).toBe(384);
  });

  it("clamps negative or out-of-bounds click coordinates", () => {
    const pos = computeContextMenuPosition({
      anchorX: -50,
      anchorY: -20,
      menuWidth: 220,
      menuHeight: 240,
      viewportWidth: 800,
      viewportHeight: 600,
    });
    expect(pos.left).toBe(8);
    expect(pos.top).toBe(8);
  });
});

describe("ChatContextMenu", () => {
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
    setViewport(origInnerWidth, origInnerHeight);
    document.documentElement.style.zoom = "";
    document.documentElement.style.removeProperty("--ui-zoom");
  });

  it("does not clobber clamped position after useEffect runs (regression)", async () => {
    setViewport(900, 480);
    mockMenuRect(220, 380);

    render(
      <ChatContextMenu
        open
        x={160}
        y={420}
        sections={makeSections()}
        onClose={vi.fn()}
      />,
    );

    const menu = screen.getByRole("menu", { name: "Chat actions" });
    await act(async () => {
      await new Promise((r) => setTimeout(r, 20));
    });

    const top = Number.parseFloat(menu.style.top);
    expect(top).toBeGreaterThanOrEqual(8);
    expect(top + 380).toBeLessThanOrEqual(480 - 8);
  });

  it("re-clamps position upward when a submenu expands", async () => {
    const user = userEvent.setup();
    setViewport(900, 480);
    let currentHeight = 240;
    vi.spyOn(HTMLElement.prototype, "getBoundingClientRect").mockImplementation(function (
      this: HTMLElement,
    ) {
      if (this.getAttribute("role") === "menu" && this.getAttribute("aria-label") === "Chat actions") {
        return {
          x: 0,
          y: 0,
          left: 0,
          top: 0,
          right: 220,
          bottom: currentHeight,
          width: 220,
          height: currentHeight,
          toJSON: () => ({}),
        } as DOMRect;
      }
      return {
        x: 0,
        y: 0,
        left: 0,
        top: 0,
        right: 0,
        bottom: 0,
        width: 0,
        height: 0,
        toJSON: () => ({}),
      } as DOMRect;
    });

    render(
      <ChatContextMenu
        open
        x={160}
        y={200}
        sections={makeSections()}
        onClose={vi.fn()}
      />,
    );

    const menu = screen.getByRole("menu", { name: "Chat actions" });
    expect(Number.parseFloat(menu.style.top)).toBe(200);

    currentHeight = 380;
    await user.click(screen.getByRole("menuitem", { name: "Move to Group" }));

    await waitFor(() => {
      const top = Number.parseFloat(menu.style.top);
      expect(top).toBeLessThan(200);
      expect(top + 380).toBeLessThanOrEqual(480 - 8);
    });
  });

  it("accounts for root CSS zoom when clamping position and maxHeight", async () => {
    setViewport(1000, 600);
    document.documentElement.style.zoom = "1.25";
    document.documentElement.style.setProperty("--ui-zoom", "1.25");
    // Unzoomed visual rect is 275 x 475 (= 220 x 380 at 1.25x zoom)
    mockMenuRect(275, 475);

    render(
      <ChatContextMenu
        open
        x={200}
        y={500}
        sections={makeSections()}
        onClose={vi.fn()}
      />,
    );

    const menu = screen.getByRole("menu", { name: "Chat actions" });
    await waitFor(() => {
      const top = Number.parseFloat(menu.style.top);
      const maxH = Number.parseFloat(menu.style.maxHeight);
      expect(top).toBeGreaterThanOrEqual(8);
      expect(top + 380).toBeLessThanOrEqual(600 / 1.25 - 8);
      expect(maxH).toBeLessThanOrEqual(600 / 1.25 - 16);
    });
  });

  it("updates position and maxHeight on window resize while open", async () => {
    setViewport(1280, 800);
    mockMenuRect(220, 380);

    render(
      <ChatContextMenu
        open
        x={160}
        y={300}
        sections={makeSections()}
        onClose={vi.fn()}
      />,
    );

    const menu = screen.getByRole("menu", { name: "Chat actions" });
    expect(Number.parseFloat(menu.style.top)).toBe(300);

    act(() => {
      setViewport(1280, 360);
      window.dispatchEvent(new Event("resize"));
    });

    await waitFor(() => {
      expect(Number.parseFloat(menu.style.top)).toBe(8);
      expect(Number.parseFloat(menu.style.maxHeight)).toBe(344);
    });
  });

  it("prevents native contextmenu when right-clicking inside the menu", () => {
    setViewport(1280, 800);
    mockMenuRect(220, 300);

    render(
      <ChatContextMenu
        open
        x={100}
        y={100}
        sections={makeSections()}
        onClose={vi.fn()}
      />,
    );

    const menu = screen.getByRole("menu", { name: "Chat actions" });
    const event = new MouseEvent("contextmenu", { bubbles: true, cancelable: true });
    fireEvent(menu, event);
    expect(event.defaultPrevented).toBe(true);
  });

  it("has zero critical/serious axe violations and closes on Escape", async () => {
    setViewport(1280, 800);
    mockMenuRect(220, 300);
    const onClose = vi.fn();

    const { container } = render(
      <ChatContextMenu
        open
        x={100}
        y={100}
        sections={makeSections()}
        onClose={onClose}
      />,
    );

    const results = await axe.run(container, {
      rules: { "color-contrast": { enabled: false } },
    });
    const severe = results.violations.filter(
      (v) => v.impact === "critical" || v.impact === "serious",
    );
    expect(severe).toEqual([]);

    fireEvent.keyDown(window, { key: "Escape" });
    expect(onClose).toHaveBeenCalledTimes(1);
  });
});
