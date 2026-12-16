import type { ChatTilePane } from "../../types";

export interface TileGridLayout {
  cols: number;
  rows: number;
  stackedScroll: boolean;
}

export interface TileSlotAssignment {
  paneSlots: Map<string, number>;
  emptySlots: number[];
}

export function computeTileGridLayout(paneCount: number, viewportWidth: number): TileGridLayout {
  if (paneCount <= 1) {
    return { cols: 1, rows: 1, stackedScroll: false };
  }
  if (paneCount === 2) {
    if (viewportWidth >= 900) {
      return { cols: 2, rows: 1, stackedScroll: false };
    }
    return { cols: 1, rows: 2, stackedScroll: true };
  }
  if (paneCount === 3 || paneCount === 4) {
    if (viewportWidth >= 720) {
      return { cols: 2, rows: 2, stackedScroll: viewportWidth < 1024 };
    }
    return { cols: 1, rows: paneCount, stackedScroll: true };
  }
  // 5, 6, or more concurrent panes
  if (viewportWidth >= 1360) {
    return { cols: 3, rows: Math.ceil(paneCount / 3), stackedScroll: paneCount > 6 };
  }
  if (viewportWidth >= 860) {
    return { cols: 2, rows: Math.ceil(paneCount / 2), stackedScroll: true };
  }
  return { cols: 1, rows: paneCount, stackedScroll: true };
}

export function resolveTileSlotAssignments(
  panes: ChatTilePane[],
  totalSlots: number,
): TileSlotAssignment {
  const capacity = Math.max(totalSlots, panes.length);
  const paneSlots = new Map<string, number>();
  const occupied = new Set<number>();

  // First pass: honor valid, non-colliding pane.gridSlot
  for (const pane of panes) {
    const slot = pane.gridSlot;
    if (
      typeof slot === "number" &&
      Number.isInteger(slot) &&
      slot >= 0 &&
      slot < capacity &&
      !occupied.has(slot)
    ) {
      paneSlots.set(pane.paneId, slot);
      occupied.add(slot);
    }
  }

  // Second pass: assign remaining panes to lowest unoccupied slot indices
  let cursor = 0;
  for (const pane of panes) {
    if (paneSlots.has(pane.paneId)) continue;
    while (occupied.has(cursor)) {
      cursor += 1;
    }
    paneSlots.set(pane.paneId, cursor);
    occupied.add(cursor);
  }

  const emptySlots: number[] = [];
  for (let i = 0; i < capacity; i += 1) {
    if (!occupied.has(i)) {
      emptySlots.push(i);
    }
  }

  return { paneSlots, emptySlots };
}

export function slotToGridStyle(
  slotIndex: number,
  cols: number,
): { gridColumn: number; gridRow: number } {
  const safeCols = Math.max(1, cols);
  return {
    gridColumn: (slotIndex % safeCols) + 1,
    gridRow: Math.floor(slotIndex / safeCols) + 1,
  };
}

export function paneKey(scopeType: "channel" | "queue", scopeId: string, subId: string): string {
  return `${scopeType}:${scopeId}:${subId}`;
}
