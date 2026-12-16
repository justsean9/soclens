import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { ChevronRight } from "lucide-react";
import { getEffectiveUiZoom } from "../../lib/uiZoom";
import { cn } from "../../lib/utils";

export interface ContextMenuItem {
  id: string;
  label: string;
  icon?: React.ReactNode;
  shortcut?: string;
  destructive?: boolean;
  disabled?: boolean;
  onSelect?: () => void;
  submenu?: ContextMenuItem[];
}

export interface ContextMenuSection {
  id: string;
  items: ContextMenuItem[];
}

interface ChatContextMenuProps {
  open: boolean;
  x: number;
  y: number;
  sections: ContextMenuSection[];
  ariaLabel?: string;
  onClose: () => void;
}

export interface ContextMenuPositionInput {
  anchorX: number;
  anchorY: number;
  menuWidth: number;
  menuHeight: number;
  viewportWidth: number;
  viewportHeight: number;
  zoom?: number;
  margin?: number;
}

export interface ContextMenuPosition {
  left: number;
  top: number;
  maxHeight: number;
  maxWidth: number;
}

function readEffectiveZoom(): number {
  if (typeof document !== "undefined") {
    const raw = (document.documentElement.style.zoom || "").trim();
    if (raw) {
      const parsed = Number.parseFloat(raw);
      if (Number.isFinite(parsed) && parsed > 0) {
        return raw.endsWith("%") ? parsed / 100 : parsed;
      }
    }
  }
  const effective = getEffectiveUiZoom();
  return Number.isFinite(effective) && effective > 0 ? effective : 1;
}

/**
 * Computes a viewport-aware fixed position (`left`, `top`, `maxHeight`, `maxWidth`)
 * for a context menu in CSS-zoom-adjusted coordinates, flipping upward/leftward
 * when space permits and clamping within viewport bounds otherwise.
 */
export function computeContextMenuPosition({
  anchorX,
  anchorY,
  menuWidth,
  menuHeight,
  viewportWidth,
  viewportHeight,
  zoom = 1,
  margin = 8,
}: ContextMenuPositionInput): ContextMenuPosition {
  const safeZoom = typeof zoom === "number" && Number.isFinite(zoom) && zoom > 0 ? zoom : 1;
  const safeMargin = Number.isFinite(margin) && margin >= 0 ? margin : 8;
  const vw = Math.max(0, viewportWidth / safeZoom);
  const vh = Math.max(0, viewportHeight / safeZoom);
  const x = anchorX / safeZoom;
  const y = anchorY / safeZoom;

  const maxWidth = vw > safeMargin * 2 ? Math.floor(vw - safeMargin * 2) : Math.max(0, Math.floor(vw));
  const maxHeight = vh > safeMargin * 2 ? Math.floor(vh - safeMargin * 2) : Math.max(0, Math.floor(vh));

  const effectiveWidth = Math.min(Math.max(0, menuWidth), maxWidth);
  const effectiveHeight = Math.min(Math.max(0, menuHeight), maxHeight);

  const maxLeft = Math.max(safeMargin, vw - effectiveWidth - safeMargin);
  const maxTop = Math.max(safeMargin, vh - effectiveHeight - safeMargin);

  let left: number;
  if (x + effectiveWidth <= vw - safeMargin) {
    left = Math.max(safeMargin, x);
  } else if (x - effectiveWidth >= safeMargin) {
    left = x - effectiveWidth;
  } else {
    left = Math.min(Math.max(safeMargin, x), maxLeft);
  }
  left = Math.round(Math.min(Math.max(safeMargin, left), maxLeft));

  let top: number;
  if (y + effectiveHeight <= vh - safeMargin) {
    top = Math.max(safeMargin, y);
  } else if (y - effectiveHeight >= safeMargin) {
    top = y - effectiveHeight;
  } else {
    top = Math.min(Math.max(safeMargin, y), maxTop);
  }
  top = Math.round(Math.min(Math.max(safeMargin, top), maxTop));

  return { left, top, maxHeight, maxWidth };
}

export function ChatContextMenu({ open, x, y, sections, ariaLabel = "Chat actions", onClose }: ChatContextMenuProps) {
  const menuRef = useRef<HTMLDivElement>(null);
  const openerRef = useRef<HTMLElement | null>(null);
  const [pos, setPos] = useState<ContextMenuPosition>(() => ({
    left: x,
    top: y,
    maxHeight: 600,
    maxWidth: 260,
  }));
  const [expandedSubmenuId, setExpandedSubmenuId] = useState<string | null>(null);

  useLayoutEffect(() => {
    setExpandedSubmenuId(null);
  }, [open, x, y]);

  useEffect(() => {
    if (!open) return;
    openerRef.current = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    const raf = window.requestAnimationFrame(() => {
      const first = menuRef.current?.querySelector<HTMLButtonElement>('[role="menuitem"]:not([aria-disabled="true"])');
      first?.focus({ preventScroll: true });
    });
    return () => {
      window.cancelAnimationFrame(raf);
      if (openerRef.current && document.contains(openerRef.current)) {
        openerRef.current.focus();
      }
    };
  }, [open]);

  const reposition = useCallback(() => {
    const el = menuRef.current;
    if (!el) return;
    const zoom = readEffectiveZoom();
    const rect = el.getBoundingClientRect();
    const rectWidth = rect.width / zoom;
    const rectHeight = rect.height / zoom;
    const borderY = Math.max(0, el.offsetHeight - el.clientHeight);
    const borderX = Math.max(0, el.offsetWidth - el.clientWidth);
    const naturalHeight =
      el.scrollHeight > 0 ? Math.max(rectHeight, el.scrollHeight + borderY) : rectHeight;
    const naturalWidth =
      el.scrollWidth > 0 ? Math.max(rectWidth, el.offsetWidth || el.scrollWidth + borderX) : rectWidth;
    const next = computeContextMenuPosition({
      anchorX: x,
      anchorY: y,
      menuWidth: naturalWidth,
      menuHeight: naturalHeight,
      viewportWidth: window.innerWidth,
      viewportHeight: window.innerHeight,
      zoom,
      margin: 8,
    });
    setPos((prev) =>
      prev.left === next.left &&
      prev.top === next.top &&
      prev.maxHeight === next.maxHeight &&
      prev.maxWidth === next.maxWidth
        ? prev
        : next,
    );
  }, [x, y]);

  useLayoutEffect(() => {
    if (!open) return;
    reposition();
  }, [open, reposition, sections, expandedSubmenuId]);

  useEffect(() => {
    if (!open) return;
    window.addEventListener("resize", reposition);
    const el = menuRef.current;
    const ro = typeof ResizeObserver !== "undefined" && el ? new ResizeObserver(reposition) : null;
    if (ro && el) {
      ro.observe(el);
    }
    return () => {
      window.removeEventListener("resize", reposition);
      ro?.disconnect();
    };
  }, [open, reposition]);

  useEffect(() => {
    if (!open) return;
    const handlePointerDown = (e: PointerEvent) => {
      if (menuRef.current && !menuRef.current.contains(e.target as Node)) {
        onClose();
      }
    };
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        e.stopPropagation();
        onClose();
        return;
      }
      if (e.key === "Tab") {
        onClose();
      }
    };
    const handleScroll = (e: Event) => {
      if (menuRef.current && e.target instanceof Node && menuRef.current.contains(e.target)) {
        return;
      }
      onClose();
    };

    window.addEventListener("pointerdown", handlePointerDown);
    window.addEventListener("keydown", handleKeyDown, true);
    window.addEventListener("scroll", handleScroll, true);
    return () => {
      window.removeEventListener("pointerdown", handlePointerDown);
      window.removeEventListener("keydown", handleKeyDown, true);
      window.removeEventListener("scroll", handleScroll, true);
    };
  }, [open, onClose]);

  function handleMenuKeyDown(e: React.KeyboardEvent<HTMLDivElement>) {
    const items = Array.from(
      menuRef.current?.querySelectorAll<HTMLButtonElement>('[role="menuitem"]') ?? [],
    );
    if (items.length === 0) return;
    const idx = items.indexOf(document.activeElement as HTMLButtonElement);
    if (e.key === "ArrowDown") {
      e.preventDefault();
      items[(idx + 1 + items.length) % items.length]?.focus();
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      items[(idx - 1 + items.length) % items.length]?.focus();
    } else if (e.key === "Home") {
      e.preventDefault();
      items[0]?.focus();
    } else if (e.key === "End") {
      e.preventDefault();
      items[items.length - 1]?.focus();
    } else if (e.key === "ArrowLeft" && expandedSubmenuId) {
      e.preventDefault();
      const parentId = expandedSubmenuId;
      setExpandedSubmenuId(null);
      menuRef.current?.querySelector<HTMLButtonElement>(`[data-menu-item-id="${parentId}"]`)?.focus();
    }
  }

  if (!open || typeof document === "undefined") return null;

  return createPortal(
    <div
      ref={menuRef}
      role="menu"
      aria-label={ariaLabel}
      onKeyDown={handleMenuKeyDown}
      onContextMenu={(e) => e.preventDefault()}
      style={{
        position: "fixed",
        left: pos.left,
        top: pos.top,
        maxHeight: pos.maxHeight > 0 ? pos.maxHeight : undefined,
        maxWidth: pos.maxWidth > 0 ? Math.min(260, pos.maxWidth) : 260,
      }}
      className="sl-popover sl-scroll-thin z-[70] min-w-[min(205px,calc(100%-16px))] overflow-y-auto overscroll-contain rounded-xl border border-border-strong bg-popover/95 p-1.5 text-xs shadow-2xl backdrop-blur-md"
    >
      {sections.map((section, sIdx) => (
        <div
          key={section.id}
          className={cn(sIdx > 0 && "mt-1 border-t border-border/70 pt-1")}
        >
          {section.items.map((item) => {
            const hasSubmenu = Boolean(item.submenu && item.submenu.length > 0);
            const isExpanded = expandedSubmenuId === item.id;
            return (
              <div key={item.id}>
                <button
                  type="button"
                  role="menuitem"
                  data-menu-item-id={item.id}
                  aria-disabled={item.disabled || undefined}
                  aria-haspopup={hasSubmenu ? "menu" : undefined}
                  aria-expanded={hasSubmenu ? isExpanded : undefined}
                  onKeyDown={(e) => {
                    if (hasSubmenu && e.key === "ArrowRight" && !item.disabled) {
                      e.preventDefault();
                      setExpandedSubmenuId(item.id);
                    }
                  }}
                  onClick={() => {
                    if (item.disabled) return;
                    if (hasSubmenu) {
                      setExpandedSubmenuId((prev) => (prev === item.id ? null : item.id));
                      return;
                    }
                    item.onSelect?.();
                    onClose();
                  }}
                  className={cn(
                    "flex w-full items-center justify-between gap-2 rounded-lg px-2.5 py-1.5 text-left transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring",
                    item.disabled
                      ? "cursor-not-allowed opacity-45"
                      : item.destructive
                        ? "text-destructive-bright hover:bg-destructive-bg"
                        : "text-foreground hover:bg-accent/60 hover:text-bright",
                  )}
                >
                  <span className="flex min-w-0 items-center gap-2">
                    {item.icon && (
                      <span className="shrink-0 opacity-80" aria-hidden="true">
                        {item.icon}
                      </span>
                    )}
                    <span className="truncate">{item.label}</span>
                  </span>
                  <span className="flex shrink-0 items-center gap-1 text-[0.625rem] text-dim">
                    {item.shortcut && <kbd className="font-mono">{item.shortcut}</kbd>}
                    {hasSubmenu && (
                      <ChevronRight
                        aria-hidden="true"
                        className={cn(
                          "h-3 w-3 transition-transform",
                          isExpanded && "rotate-90",
                        )}
                      />
                    )}
                  </span>
                </button>

                {hasSubmenu && isExpanded && item.submenu && (
                  <div role="menu" aria-label={item.label} className="my-0.5 ml-3 space-y-0.5 border-l border-border/80 pl-2">
                    {item.submenu.map((sub) => (
                      <button
                        key={sub.id}
                        type="button"
                        role="menuitem"
                        aria-disabled={sub.disabled || undefined}
                        onClick={() => {
                          if (sub.disabled) return;
                          sub.onSelect?.();
                          onClose();
                        }}
                        className={cn(
                          "flex w-full items-center gap-2 rounded-md px-2 py-1 text-left text-[0.71875rem] transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring",
                          sub.disabled
                            ? "cursor-not-allowed opacity-45"
                            : "text-foreground hover:bg-accent/60 hover:text-bright",
                        )}
                      >
                        {sub.icon && (
                          <span className="shrink-0 opacity-80" aria-hidden="true">
                            {sub.icon}
                          </span>
                        )}
                        <span className="truncate">{sub.label}</span>
                      </button>
                    ))}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      ))}
    </div>,
    document.body,
  );
}
