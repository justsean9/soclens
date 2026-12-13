import { useCallback, useEffect, useRef, useState } from "react";
import { resolveTileSlotAssignments } from "../components/chat/tileLayout";
import {
  loadWorkspaceUiState,
  saveWorkspaceUiStatePatch,
  subscribeWorkspaceUiState,
  type ChatUiState,
} from "../lib/workspaceUiState";
import type { Channel, ChatTilePane, PendingTileTarget, TileLayoutPreset } from "../types";

function makePaneId(): string {
  return `pane_${Math.random().toString(36).slice(2, 10)}`;
}

function restoreSavedTiling(
  savedChat: ChatUiState,
  channels: Channel[],
  activeThreadId: string,
): {
  panes: ChatTilePane[];
  activePaneId: string;
  layoutPreset: TileLayoutPreset;
  preMaximizeSnapshot: { panes: ChatTilePane[]; preset: TileLayoutPreset } | null;
} {
  const validIds = new Set(channels.map((c) => c.id));
  const filterPanes = (list: ChatTilePane[]) =>
    channels.length > 0
      ? list.filter((p) => !(p.scopeType === "channel" && p.scopeId && !validIds.has(p.scopeId)))
      : list;

  const surviving = filterPanes(savedChat.tiledPanes);
  if (surviving.length > 0) {
    const activePaneId = surviving.some((p) => p.paneId === savedChat.activePaneId)
      ? savedChat.activePaneId
      : surviving[0].paneId;
    const layoutPreset: TileLayoutPreset = surviving.length <= 1 ? "1" : savedChat.layoutPreset;
    let preMaximizeSnapshot: { panes: ChatTilePane[]; preset: TileLayoutPreset } | null = null;
    if (savedChat.preMaximizeSnapshot) {
      const snapPanes = filterPanes(savedChat.preMaximizeSnapshot.panes);
      if (snapPanes.length > 1) {
        preMaximizeSnapshot = { panes: snapPanes, preset: savedChat.preMaximizeSnapshot.preset };
      }
    }
    return { panes: surviving, activePaneId, layoutPreset, preMaximizeSnapshot };
  }

  const initialChannelId =
    (activeThreadId && (channels.length === 0 || validIds.has(activeThreadId)) ? activeThreadId : "") ||
    channels[0]?.id ||
    "";
  if (!initialChannelId) {
    return { panes: [], activePaneId: "", layoutPreset: "1", preMaximizeSnapshot: null };
  }
  const p: ChatTilePane = { paneId: makePaneId(), scopeType: "channel", scopeId: initialChannelId, subId: "default" };
  return { panes: [p], activePaneId: p.paneId, layoutPreset: "1", preMaximizeSnapshot: null };
}

export function useChatTiling(
  channels: Channel[],
  activeThreadId: string,
  onSelectThread: (id: string) => void,
  pendingTileTarget?: PendingTileTarget | null,
  onConsumePendingTile?: () => void,
) {
  const initialTilingRef = useRef(restoreSavedTiling(loadWorkspaceUiState().chat, channels, activeThreadId));
  const [tiledPanes, setTiledPanes] = useState<ChatTilePane[]>(() => initialTilingRef.current.panes);
  const [activePaneId, setActivePaneId] = useState<string>(() => initialTilingRef.current.activePaneId);
  const [layoutPreset, setLayoutPreset] = useState<TileLayoutPreset>(() => initialTilingRef.current.layoutPreset);
  const [preMaximizeSnapshot, setPreMaximizeSnapshot] = useState<{
    panes: ChatTilePane[];
    preset: TileLayoutPreset;
  } | null>(() => initialTilingRef.current.preMaximizeSnapshot);

  const panesRef = useRef(tiledPanes);
  panesRef.current = tiledPanes;
  const activePaneRef = useRef(activePaneId);
  activePaneRef.current = activePaneId;
  const userMutatedRef = useRef(false);
  const hydratingRef = useRef(false);
  const lastPersistedRef = useRef<string>(
    JSON.stringify({
      tiledPanes: initialTilingRef.current.panes,
      activePaneId: initialTilingRef.current.activePaneId,
      layoutPreset: initialTilingRef.current.layoutPreset,
      preMaximizeSnapshot: initialTilingRef.current.preMaximizeSnapshot,
    }),
  );

  useEffect(() => {
    const serialized = JSON.stringify({ tiledPanes, activePaneId, layoutPreset, preMaximizeSnapshot });
    if (serialized === lastPersistedRef.current) return;
    lastPersistedRef.current = serialized;
    if (hydratingRef.current) {
      hydratingRef.current = false;
      return;
    }
    userMutatedRef.current = true;
    saveWorkspaceUiStatePatch("chat", { tiledPanes, activePaneId, layoutPreset, preMaximizeSnapshot });
  }, [tiledPanes, activePaneId, layoutPreset, preMaximizeSnapshot]);

  useEffect(() => {
    return subscribeWorkspaceUiState((next) => {
      if (userMutatedRef.current || next.chat.tiledPanes.length === 0) return;
      const restored = restoreSavedTiling(next.chat, channels, activeThreadId);
      hydratingRef.current = true;
      setTiledPanes(restored.panes);
      setActivePaneId(restored.activePaneId);
      setLayoutPreset(restored.layoutPreset);
      setPreMaximizeSnapshot(restored.preMaximizeSnapshot);
    });
  }, [channels, activeThreadId]);

  // Keep single-pane or channel-backed panes valid when channels list loads/updates
  useEffect(() => {
    const validIds = new Set(channels.map((c) => c.id));
    setTiledPanes((prev) => {
      if (channels.length === 0) {
        const next = prev.filter((p) => p.scopeType === "queue" && p.scopeId);
        if (next.length === 0) {
          setActivePaneId("");
          setLayoutPreset("1");
        }
        return next.length === prev.length ? prev : next;
      }

      // Auto-close tiles whose channel was deleted
      const surviving = prev.filter(
        (p) => !(p.scopeType === "channel" && p.scopeId && !validIds.has(p.scopeId)),
      );
      const removedAny = surviving.length !== prev.length;

      if (surviving.length === 0) {
        const target =
          (activeThreadId && validIds.has(activeThreadId) ? activeThreadId : "") ||
          channels[0]?.id ||
          "";
        if (!target) return [];
        const p: ChatTilePane = {
          paneId: makePaneId(),
          scopeType: "channel",
          scopeId: target,
          subId: "default",
        };
        setActivePaneId(p.paneId);
        setLayoutPreset("1");
        return [p];
      }

      if (surviving.length === 1 && surviving[0].scopeType === "channel") {
        const wanted =
          (activeThreadId && validIds.has(activeThreadId) ? activeThreadId : "") ||
          channels[0]?.id ||
          "";
        if (wanted && surviving[0].scopeId !== wanted) {
          const updated = [{ ...surviving[0], scopeId: wanted }];
          if (removedAny) {
            setActivePaneId(updated[0].paneId);
            setLayoutPreset("1");
          }
          return updated;
        }
      }

      if (removedAny) {
        if (!surviving.some((p) => p.paneId === activePaneRef.current)) {
          setActivePaneId(surviving[0]?.paneId ?? "");
        }
        if (surviving.length <= 1) setLayoutPreset("1");
        return surviving;
      }
      return prev;
    });
  }, [channels, activeThreadId]);

  // Handle pinning a queue thread or external target into the tile workspace
  useEffect(() => {
    if (!pendingTileTarget || !pendingTileTarget.scopeId) return;
    setPreMaximizeSnapshot(null);
    setTiledPanes((prev) => {
      const existing = prev.find(
        (p) =>
          p.scopeType === pendingTileTarget.scopeType &&
          p.scopeId === pendingTileTarget.scopeId &&
          p.subId === pendingTileTarget.subId,
      );
      if (existing) {
        setActivePaneId(existing.paneId);
        return prev;
      }
      const nextPane: ChatTilePane = {
        paneId: makePaneId(),
        scopeType: pendingTileTarget.scopeType,
        scopeId: pendingTileTarget.scopeId,
        subId: pendingTileTarget.subId,
        titleOverride: pendingTileTarget.title,
      };
      setActivePaneId(nextPane.paneId);
      setLayoutPreset("auto");
      return [...prev, nextPane];
    });
    onConsumePendingTile?.();
  }, [pendingTileTarget, onConsumePendingTile]);

  const openSinglePane = useCallback(
    (scopeType: "channel" | "queue", scopeId: string, subId = "default", titleOverride?: string) => {
      setPreMaximizeSnapshot(null);
      const nextPane: ChatTilePane = {
        paneId: makePaneId(),
        scopeType,
        scopeId,
        subId,
        titleOverride,
      };
      setTiledPanes([nextPane]);
      setActivePaneId(nextPane.paneId);
      setLayoutPreset("1");
      if (scopeType === "channel" && scopeId) {
        onSelectThread(scopeId);
      }
    },
    [onSelectThread],
  );

  const sidebarSelectChannel = useCallback(
    (channelId: string) => {
      const current = panesRef.current;
      if (current.length <= 1) {
        onSelectThread(channelId);
        setTiledPanes((prev) => {
          if (prev.length === 1) {
            return [{ ...prev[0], scopeType: "channel", scopeId: channelId, subId: "default", titleOverride: undefined }];
          }
          const p: ChatTilePane = { paneId: makePaneId(), scopeType: "channel", scopeId: channelId, subId: "default" };
          setActivePaneId(p.paneId);
          return [p];
        });
        return;
      }
      // Multi-tile mode: focus existing pane if open, else replace focused pane
      const existing = current.find((p) => p.scopeType === "channel" && p.scopeId === channelId);
      if (existing) {
        setActivePaneId(existing.paneId);
        onSelectThread(channelId);
        return;
      }
      const targetPaneId = activePaneRef.current || current[0]?.paneId;
      setTiledPanes((prev) =>
        prev.map((p) =>
          p.paneId === targetPaneId
            ? { ...p, scopeType: "channel", scopeId: channelId, subId: "default", titleOverride: undefined }
            : p,
        ),
      );
      onSelectThread(channelId);
    },
    [onSelectThread],
  );

  const openInNewTile = useCallback(
    (scopeType: "channel" | "queue", scopeId: string, subId = "default", titleOverride?: string) => {
      setPreMaximizeSnapshot(null);
      const current = panesRef.current;
      const existing = current.find(
        (p) => p.scopeType === scopeType && p.scopeId === scopeId && p.subId === subId,
      );
      if (existing) {
        setActivePaneId(existing.paneId);
        if (scopeType === "channel" && scopeId) onSelectThread(scopeId);
        return;
      }
      const nextPane: ChatTilePane = {
        paneId: makePaneId(),
        scopeType,
        scopeId,
        subId,
        titleOverride,
      };
      setTiledPanes((prev) => [...prev, nextPane]);
      setActivePaneId(nextPane.paneId);
      setLayoutPreset("auto");
      if (scopeType === "channel" && scopeId) onSelectThread(scopeId);
    },
    [onSelectThread],
  );

  const addTilePane = useCallback(
    (targetSlot?: number, totalSlots?: number) => {
      setPreMaximizeSnapshot(null);
      const openIds = new Set(
        panesRef.current.filter((p) => p.scopeType === "channel" && p.scopeId).map((p) => p.scopeId),
      );
      const nextChannel = channels.find((c) => !openIds.has(c.id));
      const validSlot =
        typeof targetSlot === "number" && Number.isInteger(targetSlot) && targetSlot >= 0
          ? targetSlot
          : undefined;
      const nextPane: ChatTilePane = {
        paneId: makePaneId(),
        scopeType: "channel",
        scopeId: nextChannel?.id ?? "",
        subId: "default",
        ...(validSlot !== undefined ? { gridSlot: validSlot } : {}),
      };
      setTiledPanes((prev) => {
        if (validSlot === undefined) return [...prev, nextPane];
        const { paneSlots } = resolveTileSlotAssignments(prev, totalSlots ?? prev.length);
        const pinned = prev.map((p) => ({
          ...p,
          gridSlot: paneSlots.get(p.paneId) ?? p.gridSlot,
        }));
        return [...pinned, nextPane];
      });
      setActivePaneId(nextPane.paneId);
      setLayoutPreset("auto");
    },
    [channels],
  );

  const applyLayoutPreset = useCallback(
    (preset: TileLayoutPreset) => {
      setPreMaximizeSnapshot(null);
      if (preset === "auto") {
        setLayoutPreset("auto");
        return;
      }
      const targetCount = Number(preset);
      if (targetCount === 1) {
        const focused = panesRef.current.find((p) => p.paneId === activePaneRef.current) ?? panesRef.current[0];
        const fallbackId = focused?.scopeId || activeThreadId || channels[0]?.id || "";
        openSinglePane(
          focused?.scopeType ?? "channel",
          fallbackId,
          focused?.subId ?? "default",
          focused?.titleOverride,
        );
        return;
      }

      const current = panesRef.current.filter((p) => p.scopeId);
      const next: ChatTilePane[] = current
        .slice(0, targetCount)
        .map((p) => ({ ...p, gridSlot: undefined }));
      const usedChannelIds = new Set(
        next.filter((p) => p.scopeType === "channel" && p.scopeId).map((p) => p.scopeId),
      );
      for (const ch of channels) {
        if (next.length >= targetCount) break;
        if (!usedChannelIds.has(ch.id)) {
          usedChannelIds.add(ch.id);
          next.push({ paneId: makePaneId(), scopeType: "channel", scopeId: ch.id, subId: "default" });
        }
      }
      while (next.length < targetCount) {
        next.push({ paneId: makePaneId(), scopeType: "channel", scopeId: "", subId: "default" });
      }
      setTiledPanes(next);
      setLayoutPreset(preset);
      if (!next.some((p) => p.paneId === activePaneRef.current)) {
        setActivePaneId(next[0]?.paneId ?? "");
      }
    },
    [activeThreadId, channels, openSinglePane],
  );

  const closeTilePane = useCallback(
    (paneId: string) => {
      setPreMaximizeSnapshot(null);
      setTiledPanes((prev) => {
        const target = prev.find((p) => p.paneId === paneId);
        if (prev.length <= 1 && target?.scopeType !== "queue") return prev;
        const idx = prev.findIndex((p) => p.paneId === paneId);
        const next = prev.filter((p) => p.paneId !== paneId);
        if (next.length === 0) {
          const fallbackId = activeThreadId || channels[0]?.id || "";
          if (fallbackId) {
            const fallbackPane: ChatTilePane = {
              paneId: makePaneId(),
              scopeType: "channel",
              scopeId: fallbackId,
              subId: "default",
            };
            setActivePaneId(fallbackPane.paneId);
            setLayoutPreset("1");
            return [fallbackPane];
          }
          setActivePaneId("");
          setLayoutPreset("1");
          return [];
        }
        if (activePaneRef.current === paneId) {
          const adjacent = next[Math.min(idx, next.length - 1)] ?? next[0];
          if (adjacent) {
            setActivePaneId(adjacent.paneId);
            if (adjacent.scopeType === "channel" && adjacent.scopeId) {
              onSelectThread(adjacent.scopeId);
            }
          }
        }
        if (next.length === 1) {
          setLayoutPreset("1");
          return [{ ...next[0], gridSlot: undefined }];
        }
        return next;
      });
    },
    [activeThreadId, channels, onSelectThread],
  );

  const focusTilePane = useCallback(
    (paneId: string) => {
      setActivePaneId(paneId);
      const pane = panesRef.current.find((p) => p.paneId === paneId);
      if (pane && pane.scopeType === "channel" && pane.scopeId) {
        onSelectThread(pane.scopeId);
      }
    },
    [onSelectThread],
  );

  const toggleMaximizePane = useCallback((paneId: string) => {
    if (preMaximizeSnapshot) {
      setTiledPanes(preMaximizeSnapshot.panes);
      setLayoutPreset(preMaximizeSnapshot.preset);
      setActivePaneId(paneId);
      setPreMaximizeSnapshot(null);
      const restored = preMaximizeSnapshot.panes.find((p) => p.paneId === paneId);
      if (restored?.scopeType === "channel" && restored.scopeId) onSelectThread(restored.scopeId);
      return;
    }
    const current = panesRef.current;
    if (current.length <= 1) return;
    const target = current.find((p) => p.paneId === paneId);
    if (!target) return;
    setPreMaximizeSnapshot({ panes: current, preset: layoutPreset });
    setTiledPanes([target]);
    setActivePaneId(target.paneId);
    setLayoutPreset("1");
    if (target.scopeType === "channel" && target.scopeId) onSelectThread(target.scopeId);
  }, [layoutPreset, onSelectThread, preMaximizeSnapshot]);

  const replaceTileChat = useCallback(
    (paneId: string, scopeType: "channel" | "queue", scopeId: string, subId = "default", titleOverride?: string) => {
      setTiledPanes((prev) =>
        prev.map((p) =>
          p.paneId === paneId ? { ...p, scopeType, scopeId, subId, titleOverride } : p,
        ),
      );
      setActivePaneId(paneId);
      if (scopeType === "channel" && scopeId) {
        onSelectThread(scopeId);
      }
    },
    [onSelectThread],
  );

  const dropChatIntoTile = useCallback(
    (
      chat: {
        scopeType: "channel" | "queue";
        scopeId: string;
        subId: string;
        titleOverride?: string;
      },
      targetPaneId: string | null,
      zone: "left" | "right" | "bottom" | "replace",
    ) => {
      if (!chat.scopeId) return;
      setPreMaximizeSnapshot(null);

      if (zone === "replace") {
        if (!targetPaneId || panesRef.current.length === 0) {
          openSinglePane(chat.scopeType, chat.scopeId, chat.subId, chat.titleOverride);
          return;
        }
        setTiledPanes((prev) => {
          const deduplicated = prev.filter(
            (p) =>
              p.paneId === targetPaneId ||
              !(
                p.scopeType === chat.scopeType &&
                p.scopeId === chat.scopeId &&
                p.subId === chat.subId
              ),
          );
          const next = deduplicated.map((p) =>
            p.paneId === targetPaneId
              ? {
                  ...p,
                  scopeType: chat.scopeType,
                  scopeId: chat.scopeId,
                  subId: chat.subId,
                  titleOverride: chat.titleOverride,
                }
              : p,
          );
          if (next.length <= 1) setLayoutPreset("1");
          return next;
        });
        setActivePaneId(targetPaneId);
        if (chat.scopeType === "channel") onSelectThread(chat.scopeId);
        return;
      }

      const nextPane: ChatTilePane = {
        paneId: makePaneId(),
        scopeType: chat.scopeType,
        scopeId: chat.scopeId,
        subId: chat.subId,
        titleOverride: chat.titleOverride,
      };

      setTiledPanes((prev) => {
        const base = prev
          .filter(
            (p) =>
              !(
                p.scopeType === chat.scopeType &&
                p.scopeId === chat.scopeId &&
                p.subId === chat.subId
              ),
          )
          .map((p) => ({ ...p, gridSlot: undefined }));
        const targetIdx = targetPaneId
          ? base.findIndex((p) => p.paneId === targetPaneId)
          : -1;
        let next: ChatTilePane[];
        if (targetIdx === -1) {
          next = [...base, nextPane];
        } else {
          const insertAt = zone === "left" ? targetIdx : targetIdx + 1;
          next = [...base.slice(0, insertAt), nextPane, ...base.slice(insertAt)];
        }
        setLayoutPreset(next.length <= 1 ? "1" : "auto");
        return next;
      });
      setActivePaneId(nextPane.paneId);
      if (chat.scopeType === "channel") onSelectThread(chat.scopeId);
    },
    [onSelectThread, openSinglePane],
  );

  const swapTilePanes = useCallback(
    (sourcePaneId: string, targetPaneId: string, totalSlots?: number) => {
      if (!sourcePaneId || !targetPaneId || sourcePaneId === targetPaneId) return;
      setTiledPanes((prev) => {
        const srcIdx = prev.findIndex((p) => p.paneId === sourcePaneId);
        const tgtIdx = prev.findIndex((p) => p.paneId === targetPaneId);
        if (srcIdx === -1 || tgtIdx === -1) return prev;
        const { paneSlots } = resolveTileSlotAssignments(prev, totalSlots ?? prev.length);
        const srcSlot = paneSlots.get(sourcePaneId);
        const tgtSlot = paneSlots.get(targetPaneId);
        const next = [...prev];
        const srcPane = { ...next[srcIdx], gridSlot: tgtSlot };
        const tgtPane = { ...next[tgtIdx], gridSlot: srcSlot };
        next[srcIdx] = tgtPane;
        next[tgtIdx] = srcPane;
        return next;
      });
      setActivePaneId(sourcePaneId);
    },
    [],
  );

  const moveTileToSlot = useCallback(
    (paneId: string, targetSlot: number, totalSlots: number) => {
      if (!paneId || targetSlot < 0) return;
      setPreMaximizeSnapshot(null);
      setTiledPanes((prev) => {
        const targetPane = prev.find((p) => p.paneId === paneId);
        if (!targetPane) return prev;
        const { paneSlots } = resolveTileSlotAssignments(prev, totalSlots);
        const currentSlot = paneSlots.get(paneId);
        if (currentSlot === targetSlot) return prev;
        const occupant = prev.find(
          (p) => p.paneId !== paneId && paneSlots.get(p.paneId) === targetSlot,
        );
        return prev.map((p) => {
          if (p.paneId === paneId) return { ...p, gridSlot: targetSlot };
          if (occupant && p.paneId === occupant.paneId) {
            return { ...p, gridSlot: currentSlot };
          }
          return { ...p, gridSlot: paneSlots.get(p.paneId) ?? p.gridSlot };
        });
      });
      setActivePaneId(paneId);
    },
    [],
  );

  const dropChatIntoEmptySlot = useCallback(
    (
      chat: {
        scopeType: "channel" | "queue";
        scopeId: string;
        subId: string;
        titleOverride?: string;
      },
      targetSlot: number,
      totalSlots: number,
    ) => {
      if (!chat.scopeId || targetSlot < 0) return;
      setPreMaximizeSnapshot(null);
      const newPaneId = makePaneId();
      let focusedId = newPaneId;
      setTiledPanes((prev) => {
        const { paneSlots } = resolveTileSlotAssignments(prev, totalSlots);
        const existing = prev.find(
          (p) =>
            p.scopeType === chat.scopeType &&
            p.scopeId === chat.scopeId &&
            p.subId === chat.subId,
        );
        if (existing) {
          focusedId = existing.paneId;
          const currentSlot = paneSlots.get(existing.paneId);
          return prev.map((p) => {
            if (p.paneId === existing.paneId) return { ...p, gridSlot: targetSlot };
            if (paneSlots.get(p.paneId) === targetSlot) {
              return { ...p, gridSlot: currentSlot };
            }
            return { ...p, gridSlot: paneSlots.get(p.paneId) ?? p.gridSlot };
          });
        }
        const pinned = prev.map((p) => ({
          ...p,
          gridSlot: paneSlots.get(p.paneId) ?? p.gridSlot,
        }));
        const nextPane: ChatTilePane = {
          paneId: newPaneId,
          scopeType: chat.scopeType,
          scopeId: chat.scopeId,
          subId: chat.subId,
          titleOverride: chat.titleOverride,
          gridSlot: targetSlot,
        };
        return [...pinned, nextPane];
      });
      setActivePaneId(focusedId);
      setLayoutPreset("auto");
      if (chat.scopeType === "channel") onSelectThread(chat.scopeId);
    },
    [onSelectThread],
  );

  return {
    tiledPanes,
    activePaneId,
    layoutPreset,
    isMaximizedFromGrid: Boolean(preMaximizeSnapshot),
    openSinglePane,
    sidebarSelectChannel,
    openInNewTile,
    addTilePane,
    applyLayoutPreset,
    closeTilePane,
    focusTilePane,
    toggleMaximizePane,
    replaceTileChat,
    dropChatIntoTile,
    swapTilePanes,
    moveTileToSlot,
    dropChatIntoEmptySlot,
  };
}
