import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import { computeTileDropZone, type TileDropZone } from "../components/chat/TileDropOverlay";
import { getEffectiveUiZoom } from "../lib/uiZoom";

export type PointerDragItem =
  | {
      kind: "chat";
      scopeType: "channel" | "queue";
      scopeId: string;
      subId: string;
      title: string;
      currentGroupId?: string | null;
    }
  | {
      kind: "tile";
      paneId: string;
      title: string;
    };

export interface ActivePointerDrag {
  item: PointerDragItem;
  clientX: number;
  clientY: number;
  hoverGroupId: string | null;
  hoverTilePaneId: string | null;
  hoverTileZone: TileDropZone | null;
  hoverSwapPaneId: string | null;
  hoverEmptySlot: number | null;
}

export interface UseChatPointerDragOptions {
  onDropOnGroup?: (item: PointerDragItem, groupId: string) => void | Promise<void>;
  onDropOnTile?: (
    item: PointerDragItem,
    paneId: string,
    zone: TileDropZone,
  ) => void | Promise<void>;
  onSwapTiles?: (sourcePaneId: string, targetPaneId: string) => void | Promise<void>;
  onDropOnEmptySlot?: (item: PointerDragItem, slotIndex: number) => void | Promise<void>;
}

const DRAG_THRESHOLD_PX = 6;
const INTERACTIVE_SELECTOR = "button, input, textarea, select, a, [data-no-drag]";

function parseEmptySlot(raw: string | undefined): number | null {
  if (raw === undefined) return null;
  const parsed = Number.parseInt(raw, 10);
  return Number.isFinite(parsed) && parsed >= 0 ? parsed : null;
}

function hitTestTargets(
  item: PointerDragItem,
  clientX: number,
  clientY: number,
): Pick<
  ActivePointerDrag,
  "hoverGroupId" | "hoverTilePaneId" | "hoverTileZone" | "hoverSwapPaneId" | "hoverEmptySlot"
> {
  const zoom = getEffectiveUiZoom();
  const hitX = clientX * zoom;
  const hitY = clientY * zoom;
  const els = document.elementsFromPoint(hitX, hitY);
  let hoverGroupId: string | null = null;
  let hoverTilePaneId: string | null = null;
  let hoverTileZone: TileDropZone | null = null;
  let hoverSwapPaneId: string | null = null;
  let hoverEmptySlot: number | null = null;

  if (item.kind === "chat") {
    for (const el of els) {
      if (!(el instanceof HTMLElement)) continue;
      if (el.dataset.dropGroupId) {
        hoverGroupId = el.dataset.dropGroupId;
        break;
      }
      const emptySlot = parseEmptySlot(el.dataset.dropEmptySlot);
      if (emptySlot !== null) {
        hoverEmptySlot = emptySlot;
        break;
      }
      if (el.dataset.dropTilePaneId) {
        hoverTilePaneId = el.dataset.dropTilePaneId;
        hoverTileZone = computeTileDropZone(el.getBoundingClientRect(), clientX, clientY);
        break;
      }
    }
  } else {
    for (const el of els) {
      if (!(el instanceof HTMLElement)) continue;
      const emptySlot = parseEmptySlot(el.dataset.dropEmptySlot);
      if (emptySlot !== null) {
        hoverEmptySlot = emptySlot;
        break;
      }
      const swapId = el.dataset.dropSwapPaneId;
      if (swapId && swapId !== item.paneId) {
        hoverSwapPaneId = swapId;
        break;
      }
    }
  }

  return { hoverGroupId, hoverTilePaneId, hoverTileZone, hoverSwapPaneId, hoverEmptySlot };
}

export function useChatPointerDrag(options: UseChatPointerDragOptions = {}) {
  const [activeDrag, setActiveDrag] = useState<ActivePointerDrag | null>(null);
  const optionsRef = useRef(options);
  useLayoutEffect(() => {
    optionsRef.current = options;
  });

  const pendingRef = useRef<{
    item: PointerDragItem;
    startX: number;
    startY: number;
    pointerId: number;
  } | null>(null);
  const activeDragRef = useRef<ActivePointerDrag | null>(null);

  const resetDrag = useCallback(() => {
    pendingRef.current = null;
    activeDragRef.current = null;
    setActiveDrag(null);
    if (typeof document !== "undefined") {
      document.body.style.userSelect = "";
    }
  }, []);

  useEffect(() => {
    const handlePointerMove = (e: PointerEvent) => {
      const pending = pendingRef.current;
      const current = activeDragRef.current;

      if (!pending && !current) return;

      if (pending && !current) {
        if (e.pointerId !== pending.pointerId) return;
        const dist = Math.hypot(e.clientX - pending.startX, e.clientY - pending.startY);
        if (dist <= DRAG_THRESHOLD_PX) return;

        document.body.style.userSelect = "none";
        const hits = hitTestTargets(pending.item, e.clientX, e.clientY);
        const next: ActivePointerDrag = {
          item: pending.item,
          clientX: e.clientX,
          clientY: e.clientY,
          ...hits,
        };
        activeDragRef.current = next;
        setActiveDrag(next);
        return;
      }

      if (current) {
        const hits = hitTestTargets(current.item, e.clientX, e.clientY);
        const next: ActivePointerDrag = {
          item: current.item,
          clientX: e.clientX,
          clientY: e.clientY,
          ...hits,
        };
        activeDragRef.current = next;
        setActiveDrag(next);
      }
    };

    const handlePointerUp = () => {
      const current = activeDragRef.current;
      if (current) {
        const { onDropOnGroup, onDropOnTile, onSwapTiles, onDropOnEmptySlot } =
          optionsRef.current;
        if (current.hoverGroupId) {
          void onDropOnGroup?.(current.item, current.hoverGroupId);
        } else if (current.hoverEmptySlot !== null) {
          void onDropOnEmptySlot?.(current.item, current.hoverEmptySlot);
        } else if (current.hoverTilePaneId && current.hoverTileZone) {
          void onDropOnTile?.(current.item, current.hoverTilePaneId, current.hoverTileZone);
        } else if (current.hoverSwapPaneId && current.item.kind === "tile") {
          void onSwapTiles?.(current.item.paneId, current.hoverSwapPaneId);
        }
      }
      if (pendingRef.current || activeDragRef.current) {
        resetDrag();
      }
    };

    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape" && (pendingRef.current || activeDragRef.current)) {
        e.preventDefault();
        resetDrag();
      }
    };

    window.addEventListener("pointermove", handlePointerMove);
    window.addEventListener("pointerup", handlePointerUp);
    window.addEventListener("pointercancel", resetDrag);
    window.addEventListener("keydown", handleKeyDown);
    return () => {
      window.removeEventListener("pointermove", handlePointerMove);
      window.removeEventListener("pointerup", handlePointerUp);
      window.removeEventListener("pointercancel", resetDrag);
      window.removeEventListener("keydown", handleKeyDown);
    };
  }, [resetDrag]);

  const startPointerDrag = useCallback(
    (item: PointerDragItem, event: React.PointerEvent) => {
      if (event.button !== 0) return;
      const target = event.target as HTMLElement | null;
      if (target?.closest(INTERACTIVE_SELECTOR)) return;

      pendingRef.current = {
        item,
        startX: event.clientX,
        startY: event.clientY,
        pointerId: event.pointerId,
      };
    },
    [],
  );

  return {
    activeDrag,
    startPointerDrag,
    cancelPointerDrag: resetDrag,
  };
}
