import { useCallback, useEffect, useState } from "react";
import { Binary, ShieldBan, Sparkles, X } from "lucide-react";
import { cn } from "../../../lib/utils";
import { matchActionFromEvent, useKeybindings } from "../keybindingsStore";
import {
  detectContextualIndicators,
  type ContextualIndicatorCandidate,
} from "./offlineDecoders";
import { ToolHoverWindow } from "./ToolHoverWindow";
import {
  closeToolPill,
  MAX_TOOL_DOCK_PILLS,
  minimizeToolPill,
  openScratchpadPill,
  openToolPill,
  toggleToolPill,
  useToolDock,
} from "./toolDockStore";

export interface ContextualToolDockProps {
  onOsintLookup?: (indicator: string) => Promise<string | void> | string | void;
  className?: string;
}

/**
 * Bottom-right contextual hover tool dock:
 * - Auto-scaling pill bar using CSS `@container` queries (hard max 10 pills).
 * - Global `Mod+Shift+T` (`open-tool`) scratchpad shortcut via `keybindingsStore`.
 * - Cross-view selection / right-click IOC & Base64 detector.
 */
export function ContextualToolDock({ onOsintLookup, className }: ContextualToolDockProps) {
  const { pills, activePillId } = useToolDock();
  const { bindings } = useKeybindings();
  const [detected, setDetected] = useState<ContextualIndicatorCandidate | null>(null);

  const activePill = pills.find((p) => p.id === activePillId && !p.minimized) ?? null;
  const atCap = pills.length >= MAX_TOOL_DOCK_PILLS;

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (matchActionFromEvent(e, bindings) === "open-tool") {
        e.preventDefault();
        openScratchpadPill();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [bindings]);

  const inspectSelection = useCallback((target: EventTarget | null) => {
    if (target instanceof HTMLElement && target.closest("[data-testid='contextual-tool-dock']")) {
      return;
    }
    const selectionText = window.getSelection()?.toString() ?? "";
    if (!selectionText.trim()) {
      setDetected(null);
      return;
    }
    const candidates = detectContextualIndicators(selectionText);
    setDetected(candidates[0] ?? null);
  }, []);

  useEffect(() => {
    const handleMouseUp = (e: MouseEvent) => inspectSelection(e.target);
    const handleContextMenu = (e: MouseEvent) => inspectSelection(e.target);
    document.addEventListener("mouseup", handleMouseUp);
    document.addEventListener("contextmenu", handleContextMenu);
    return () => {
      document.removeEventListener("mouseup", handleMouseUp);
      document.removeEventListener("contextmenu", handleContextMenu);
    };
  }, [inspectSelection]);

  const handleOpenDetected = () => {
    if (!detected) return;
    openToolPill({
      kind: detected.suggestedMode ? "decoder" : "osint",
      title: detected.suggestedMode ? `Decode ${detected.kind}` : `Inspect ${detected.kind}`,
      input: detected.value,
      decodeMode: detected.suggestedMode ?? "base64",
    });
    setDetected(null);
  };

  const compactPills = pills.length >= 6;

  return (
    <div
      data-testid="contextual-tool-dock"
      className={cn(
        "pointer-events-none fixed right-4 bottom-8 z-50 flex max-w-[calc(100vw-32px)] flex-col items-end gap-2",
        className,
      )}
    >
      {detected ? (
        <div className="pointer-events-auto flex items-center gap-1.5 rounded-full border border-border-hairline-strong bg-elev-drawer px-2.5 py-1 shadow-[var(--elev-drawer-shadow)]">
          <button
            type="button"
            data-testid="tool-dock-selection-action"
            onClick={handleOpenDetected}
            className="inline-flex items-center gap-1.5 text-[11px] font-medium text-bright focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
          >
            {detected.isPrivateOrReserved ? (
              <ShieldBan className="h-3.5 w-3.5 text-destructive-bright" aria-hidden="true" />
            ) : detected.suggestedMode ? (
              <Binary className="h-3.5 w-3.5 text-accent-secondary" aria-hidden="true" />
            ) : (
              <Sparkles className="h-3.5 w-3.5 text-accent-bright" aria-hidden="true" />
            )}
            <span>
              {detected.suggestedMode
                ? `Decode ${detected.kind.toUpperCase()}`
                : detected.isPrivateOrReserved
                  ? `Private ${detected.kind.toUpperCase()} (OSINT blocked)`
                  : `Inspect ${detected.kind.toUpperCase()}`}
            </span>
          </button>
          <button
            type="button"
            aria-label="Dismiss selection tool action"
            onClick={() => setDetected(null)}
            className="rounded-full p-0.5 text-muted-foreground hover:bg-hover hover:text-bright"
          >
            <X className="h-3 w-3" aria-hidden="true" />
          </button>
        </div>
      ) : null}

      {activePill ? (
        <div className="pointer-events-auto">
          <ToolHoverWindow
            pill={activePill}
            onMinimize={() => minimizeToolPill(activePill.id)}
            onClose={() => closeToolPill(activePill.id)}
            onOsintLookup={onOsintLookup}
          />
        </div>
      ) : null}

      <div
        role="toolbar"
        aria-label="Contextual tool dock"
        className="pointer-events-auto flex max-w-full flex-nowrap items-center justify-end gap-1.5 overflow-x-auto rounded-full border border-border-rim bg-elev-sheet/95 p-1 shadow-[var(--elev-sheet-shadow)] backdrop-blur"
      >
        {pills.map((pill) => {
          const isOpen = pill.id === activePillId && !pill.minimized;
          const dotColor = pill.kind === "decoder" ? "bg-warn" : "bg-cyan-bright";
          return (
            <div
              key={pill.id}
              className={cn(
                "inline-flex items-center gap-1.5 rounded-full py-0.5 pl-2 pr-1 transition-all",
                isOpen
                  ? "bg-accent-active text-bright ring-1 ring-inset ring-accent-secondary"
                  : "bg-surface/80 text-foreground hover:bg-hover",
                compactPills ? "max-w-[116px]" : "max-w-[168px]",
              )}
            >
              <span className={cn("h-1.5 w-1.5 shrink-0 rounded-full", dotColor)} aria-hidden="true" />
              <button
                type="button"
                data-testid={`tool-dock-pill-${pill.id}`}
                aria-pressed={isOpen}
                onClick={() => toggleToolPill(pill.id)}
                className="min-w-0 truncate text-[11px] font-medium focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                title={pill.title}
              >
                {pill.title}
              </button>
              <button
                type="button"
                aria-label={`Close ${pill.title}`}
                data-testid={`tool-dock-close-${pill.id}`}
                onClick={() => closeToolPill(pill.id)}
                className="shrink-0 rounded-full p-0.5 text-muted-foreground hover:bg-hover hover:text-bright"
              >
                <X className="h-2.5 w-2.5" aria-hidden="true" />
              </button>
            </div>
          );
        })}

        <button
          type="button"
          aria-disabled={atCap}
          data-testid="tool-dock-add-btn"
          onClick={() => openScratchpadPill()}
          className={cn(
            "inline-flex h-6 shrink-0 items-center gap-1.5 whitespace-nowrap rounded-full bg-accent-brand/15 px-2.5 text-[11px] font-semibold text-accent-bright transition-colors hover:bg-accent-brand/25",
            atCap && "opacity-65",
          )}
          title="Open offline tool scratchpad"
        >
          <span>+ Tool</span>
          <span className="font-mono text-[10px] opacity-80">
            {pills.length}/{MAX_TOOL_DOCK_PILLS}
          </span>
        </button>
      </div>
    </div>
  );
}
