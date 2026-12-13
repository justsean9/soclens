import { createPortal } from "react-dom";
import { Columns2, FolderInput, GripVertical, MessageSquare } from "lucide-react";
import type { ActivePointerDrag } from "../../hooks/useChatPointerDrag";
import type { TileDropZone } from "./TileDropOverlay";

interface ChatDragGhostProps {
  activeDrag: ActivePointerDrag | null;
}

const ZONE_HINT: Record<TileDropZone, string> = {
  left: "Split Left",
  right: "Split Right",
  bottom: "Split Bottom",
  replace: "Replace Pane",
};

export function ChatDragGhost({ activeDrag }: ChatDragGhostProps) {
  if (!activeDrag || typeof document === "undefined") return null;

  const vw = typeof window !== "undefined" ? window.innerWidth : 1280;
  const vh = typeof window !== "undefined" ? window.innerHeight : 800;
  const clampedLeft = Math.min(Math.max(8, activeDrag.clientX + 14), Math.max(8, vw - 270));
  const clampedTop = Math.min(Math.max(8, activeDrag.clientY + 14), Math.max(8, vh - 64));

  let hint =
    activeDrag.item.kind === "tile"
      ? "Drag over a tile to swap or empty slot to move"
      : "Drag to group or pane";
  let hasTarget = false;

  if (activeDrag.hoverGroupId) {
    hint = "Drop into group";
    hasTarget = true;
  } else if (activeDrag.hoverEmptySlot !== null) {
    hint = activeDrag.item.kind === "tile" ? "Move to Empty Slot" : "Open in Empty Slot";
    hasTarget = true;
  } else if (activeDrag.hoverSwapPaneId) {
    hint = "Swap Tile";
    hasTarget = true;
  } else if (activeDrag.hoverTilePaneId && activeDrag.hoverTileZone) {
    hint = ZONE_HINT[activeDrag.hoverTileZone];
    hasTarget = true;
  }

  return createPortal(
    <div
      aria-hidden="true"
      style={{
        left: clampedLeft,
        top: clampedTop,
      }}
      className="pointer-events-none fixed z-50 flex max-w-[260px] items-center gap-2 rounded-xl border border-accent-brand/70 bg-card/95 px-3 py-1.5 text-xs shadow-2xl backdrop-blur-md"
    >
      <GripVertical className="h-3.5 w-3.5 shrink-0 text-accent-bright" aria-hidden="true" />
      {activeDrag.hoverGroupId ? (
        <FolderInput className="h-3.5 w-3.5 shrink-0 text-cyan-bright" aria-hidden="true" />
      ) : activeDrag.item.kind === "tile" ||
        activeDrag.hoverTilePaneId ||
        activeDrag.hoverEmptySlot !== null ? (
        <Columns2 className="h-3.5 w-3.5 shrink-0 text-cyan-bright" aria-hidden="true" />
      ) : (
        <MessageSquare className="h-3.5 w-3.5 shrink-0 text-accent-bright" aria-hidden="true" />
      )}
      <div className="min-w-0 flex-1">
        <div className="truncate font-semibold text-bright">{activeDrag.item.title}</div>
        <div
          className={
            hasTarget
              ? "truncate text-[0.65625rem] font-medium text-cyan-bright"
              : "truncate text-[0.65625rem] text-dim"
          }
        >
          {hint}
        </div>
      </div>
    </div>,
    document.body,
  );
}
