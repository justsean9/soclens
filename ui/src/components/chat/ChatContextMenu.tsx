import { useEffect, useLayoutEffect, useRef, useState } from "react";
import { ChevronRight } from "lucide-react";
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
  onClose: () => void;
}

export function ChatContextMenu({ open, x, y, sections, onClose }: ChatContextMenuProps) {
  const menuRef = useRef<HTMLDivElement>(null);
  const [pos, setPos] = useState({ left: x, top: y });
  const [expandedSubmenuId, setExpandedSubmenuId] = useState<string | null>(null);

  useEffect(() => {
    setExpandedSubmenuId(null);
  }, [open, x, y]);

  useLayoutEffect(() => {
    if (!open || !menuRef.current) return;
    const rect = menuRef.current.getBoundingClientRect();
    const margin = 8;
    const maxLeft = Math.max(margin, window.innerWidth - rect.width - margin);
    const maxTop = Math.max(margin, window.innerHeight - rect.height - margin);
    setPos({
      left: Math.min(Math.max(margin, x), maxLeft),
      top: Math.min(Math.max(margin, y), maxTop),
    });
  }, [open, x, y, sections, expandedSubmenuId]);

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
        onClose();
      }
    };
    const handleScroll = () => onClose();

    window.addEventListener("pointerdown", handlePointerDown);
    window.addEventListener("keydown", handleKeyDown);
    window.addEventListener("scroll", handleScroll, true);
    return () => {
      window.removeEventListener("pointerdown", handlePointerDown);
      window.removeEventListener("keydown", handleKeyDown);
      window.removeEventListener("scroll", handleScroll, true);
    };
  }, [open, onClose]);

  if (!open) return null;

  return (
    <div
      ref={menuRef}
      role="menu"
      style={{ position: "fixed", left: pos.left, top: pos.top }}
      className="z-50 min-w-[205px] max-w-[260px] rounded-xl border border-border-strong bg-card/98 p-1.5 text-xs shadow-2xl backdrop-blur-md"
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
                  disabled={item.disabled}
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
                    "flex w-full items-center justify-between gap-2 rounded-lg px-2.5 py-1.5 text-left transition-colors",
                    item.disabled
                      ? "pointer-events-none opacity-45"
                      : item.destructive
                        ? "text-rose-400 hover:bg-rose-950/40 hover:text-rose-300"
                        : "text-foreground hover:bg-accent/60 hover:text-bright",
                  )}
                >
                  <span className="flex min-w-0 items-center gap-2">
                    {item.icon && <span className="shrink-0 opacity-80">{item.icon}</span>}
                    <span className="truncate">{item.label}</span>
                  </span>
                  <span className="flex shrink-0 items-center gap-1 text-[0.625rem] text-dim">
                    {item.shortcut && <kbd className="font-mono">{item.shortcut}</kbd>}
                    {hasSubmenu && (
                      <ChevronRight
                        className={cn(
                          "h-3 w-3 transition-transform",
                          isExpanded && "rotate-90",
                        )}
                      />
                    )}
                  </span>
                </button>

                {hasSubmenu && isExpanded && item.submenu && (
                  <div className="my-0.5 ml-3 space-y-0.5 border-l border-border/80 pl-2">
                    {item.submenu.map((sub) => (
                      <button
                        key={sub.id}
                        type="button"
                        role="menuitem"
                        disabled={sub.disabled}
                        onClick={() => {
                          if (sub.disabled) return;
                          sub.onSelect?.();
                          onClose();
                        }}
                        className={cn(
                          "flex w-full items-center gap-2 rounded-md px-2 py-1 text-left text-[0.71875rem] transition-colors",
                          sub.disabled
                            ? "pointer-events-none opacity-45"
                            : "text-foreground hover:bg-accent/60 hover:text-bright",
                        )}
                      >
                        {sub.icon && <span className="shrink-0 opacity-80">{sub.icon}</span>}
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
    </div>
  );
}
