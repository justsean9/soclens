import { type Dispatch, type MutableRefObject, type SetStateAction, useEffect, useMemo, useRef, useState } from "react";
import { type ActivePointerDrag, useChatPointerDrag } from "../../hooks/useChatPointerDrag";
import { soclensApi } from "../../ipc/client";
import {
  getChatDraft,
  saveWorkspaceUiStatePatch,
  updateEphemeralUiState,
} from "../../lib/workspaceUiState";
import type { ChatGroup, ChatTilePane, ConnectorSettings, FocusedQueueContext, Persona } from "../../types";

interface UseFreeChatWorkspaceParams {
  chatGroups: ChatGroup[];
  settings: ConnectorSettings;
  personas: Persona[];
  activeChannelKey: string;
  savedProvider: string;
  savedActivePersonaId: string | null;
  sidebarOpen: boolean;
  sidebarWidth: number;
  scope: "all" | "mine" | "shared";
  lookback: string;
  stepsExpanded: boolean;
  provider: string;
  model: string;
  reasoningEffort: string;
  activePersona: Persona | null;
  search: string;
  tiledPanes: ChatTilePane[];
  activePaneId: string | null;
  totalGridSlotsRef: MutableRefObject<number>;
  setLocalGroups: Dispatch<SetStateAction<ChatGroup[]>>;
  setSidebarOpen: Dispatch<SetStateAction<boolean>>;
  setProvider: Dispatch<SetStateAction<string>>;
  setActivePersona: Dispatch<SetStateAction<Persona | null>>;
  setDraft: Dispatch<SetStateAction<string>>;
  onBootstrapRefresh?: () => Promise<void> | void;
  onFocusedQueueContextChange?: (ctx: FocusedQueueContext | null) => void;
  moveTileToSlot: (paneId: string, slotIndex: number, totalSlots: number) => void;
  dropChatIntoEmptySlot: (
    target: { scopeType: "channel" | "queue"; scopeId: string; subId: string; titleOverride?: string },
    slotIndex: number,
    totalSlots: number,
  ) => void;
  dropChatIntoTile: (
    target: { scopeType: "channel" | "queue"; scopeId: string; subId: string; titleOverride?: string },
    targetPaneId: string | null,
    zone: NonNullable<ActivePointerDrag["hoverTileZone"]>,
  ) => void;
  swapTilePanes: (sourcePaneId: string, targetPaneId: string, totalSlots: number) => void;
}

export function useFreeChatWorkspace({
  chatGroups,
  settings,
  personas,
  activeChannelKey,
  savedProvider,
  savedActivePersonaId,
  sidebarOpen,
  sidebarWidth,
  scope,
  lookback,
  stepsExpanded,
  provider,
  model,
  reasoningEffort,
  activePersona,
  search,
  tiledPanes,
  activePaneId,
  totalGridSlotsRef,
  setLocalGroups,
  setSidebarOpen,
  setProvider,
  setActivePersona,
  setDraft,
  onBootstrapRefresh,
  onFocusedQueueContextChange,
  moveTileToSlot,
  dropChatIntoEmptySlot,
  dropChatIntoTile,
  swapTilePanes,
}: UseFreeChatWorkspaceParams) {
  const [viewportWidth, setViewportWidth] = useState<number>(() =>
    typeof window !== "undefined" ? window.innerWidth : 1440,
  );
  const prevSettingsProviderRef = useRef(settings.llm_provider);
  const chatSetupMountedRef = useRef(false);

  const pointerDrag = useChatPointerDrag({
    onDropOnGroup: async (item, groupId) => {
      if (item.kind !== "chat" || item.scopeType !== "channel") return;
      const targetGroupId = groupId === "__ungrouped__" ? null : groupId;
      await soclensApi.assignChannelGroup(item.scopeId, targetGroupId);
      await onBootstrapRefresh?.();
    },
    onDropOnEmptySlot: (item, slotIndex) => {
      if (item.kind === "tile") {
        moveTileToSlot(item.paneId, slotIndex, totalGridSlotsRef.current);
      } else if (item.kind === "chat") {
        dropChatIntoEmptySlot(
          { scopeType: item.scopeType, scopeId: item.scopeId, subId: item.subId, titleOverride: item.title },
          slotIndex,
          totalGridSlotsRef.current,
        );
      }
    },
    onDropOnTile: (item, paneId, zone) => {
      if (item.kind !== "chat") return;
      const resolvedTarget = paneId === "__single__" ? tiledPanes[0]?.paneId ?? null : paneId;
      dropChatIntoTile(
        { scopeType: item.scopeType, scopeId: item.scopeId, subId: item.subId, titleOverride: item.title },
        resolvedTarget,
        zone,
      );
    },
    onSwapTiles: (sourcePaneId, targetPaneId) => {
      swapTilePanes(sourcePaneId, targetPaneId, totalGridSlotsRef.current);
    },
  });

  const focusedPane = useMemo(
    () => tiledPanes.find((p) => p.paneId === activePaneId) ?? tiledPanes[0] ?? null,
    [tiledPanes, activePaneId],
  );

  const focusedQueueContext = useMemo<FocusedQueueContext | null>(() => {
    if (!focusedPane || focusedPane.scopeType !== "queue" || !focusedPane.scopeId) return null;
    return {
      alertId: focusedPane.scopeId,
      threadId: focusedPane.subId || "default",
      title: focusedPane.titleOverride || `Queue: ${focusedPane.scopeId}`,
    };
  }, [focusedPane]);

  useEffect(() => {
    onFocusedQueueContextChange?.(focusedQueueContext);
  }, [focusedQueueContext, onFocusedQueueContextChange]);

  useEffect(() => () => onFocusedQueueContextChange?.(null), [onFocusedQueueContextChange]);
  useEffect(() => { setLocalGroups(chatGroups); }, [chatGroups, setLocalGroups]);

  useEffect(() => {
    function onResize() { setViewportWidth(window.innerWidth); }
    window.addEventListener("resize", onResize);
    return () => window.removeEventListener("resize", onResize);
  }, []);

  useEffect(() => {
    function onKeyDown(e: KeyboardEvent) {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "b") {
        e.preventDefault();
        setSidebarOpen((prev) => !prev);
      }
    }
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [setSidebarOpen]);

  useEffect(() => {
    if (settings.llm_provider && settings.llm_provider !== prevSettingsProviderRef.current) {
      prevSettingsProviderRef.current = settings.llm_provider;
      if (!savedProvider) setProvider(settings.llm_provider);
    }
  }, [settings.llm_provider, savedProvider, setProvider]);

  useEffect(() => {
    if (!activePersona && savedActivePersonaId && personas.length > 0) {
      const found = personas.find((p) => p.id === savedActivePersonaId);
      if (found) setActivePersona(found);
    }
  }, [personas, activePersona, savedActivePersonaId, setActivePersona]);

  useEffect(() => {
    setDraft(getChatDraft(activeChannelKey));
  }, [activeChannelKey, setDraft]);

  useEffect(() => {
    if (!chatSetupMountedRef.current) {
      chatSetupMountedRef.current = true;
      return;
    }
    saveWorkspaceUiStatePatch("chat", {
      sidebarOpen, sidebarWidth, scope, lookback, stepsExpanded,
      provider, model, reasoningEffort, activePersonaId: activePersona?.id ?? null,
    });
  }, [sidebarOpen, sidebarWidth, scope, lookback, stepsExpanded, provider, model, reasoningEffort, activePersona?.id]);

  useEffect(() => {
    updateEphemeralUiState({ chatSearch: search });
  }, [search]);

  return {
    viewportWidth,
    isNarrowViewport: viewportWidth < 900,
    pointerDrag,
    focusedQueueContext,
  };
}
