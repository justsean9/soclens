import { useEffect, useRef, useState } from "react";
import { usePersistentScroll } from "../../hooks/usePersistentScroll";
import {
  ChevronDown,
  ChevronRight,
  Copy,
  Download,
  Eraser,
  FolderInput,
  FolderPlus,
  GripVertical,
  LayoutGrid,
  MoreHorizontal,
  Pencil,
  Pin,
  PinOff,
  Plus,
  Share2,
  Sparkles,
  Trash2,
  Users,
  UsersRound,
  Wrench,
} from "lucide-react";
import {
  ChatContextMenu,
  type ContextMenuSection,
} from "../../components/chat/ChatContextMenu";
import { resolveChannelShareScope } from "../../components/chat/ChatShareModal";
import { Button } from "../../components/ui/button";
import { Input } from "../../components/ui/input";
import { Tabs, TabsList, TabsTrigger } from "../../components/ui/tabs";
import type { ActivePointerDrag, PointerDragItem } from "../../hooks/useChatPointerDrag";
import { isImeComposing } from "../../lib/keyboard";
import type { SavedCommandItem } from "../../lib/savedCommandVars";
import { cn } from "../../lib/utils";
import type { ActiveRunInfo, Channel, ChatGroup } from "../../types";
import { SavedCommandsDrawer } from "./SavedCommandsDrawer";

interface HuntSidebarProps {
  open: boolean;
  width: number;
  isNarrowViewport: boolean;
  channels: Channel[];
  chatGroups: ChatGroup[];
  activeThreadId: string;
  openTileChannelIds: Set<string>;
  scope: "all" | "mine" | "shared";
  search: string;
  activeRuns: ActiveRunInfo[];
  activeDrag?: ActivePointerDrag | null;
  onStartPointerDrag?: (item: PointerDragItem, e: React.PointerEvent) => void;
  onCloseSidebar?: () => void;
  onResizeWidth: (nextWidth: number) => void;
  onScopeChange: (scope: "all" | "mine" | "shared") => void;
  onSearchChange: (value: string) => void;
  onSelectThread: (id: string) => void;
  onOpenInNewTile: (id: string) => void;
  onNewThread: (groupId?: string | null) => void;
  onRenameThread: (channelId: string, name: string) => Promise<void>;
  onAutoNameThread: (channelId: string) => Promise<void>;
  onPinThread: (channelId: string, pinned: boolean) => Promise<void>;
  onMoveChannelToGroup: (channelId: string, groupId: string | null) => Promise<void>;
  onOpenShareModal: (channel: Channel) => void;
  onOpenToolPicker: (channel: Channel) => void;
  onDuplicateThread: (channelId: string) => Promise<void>;
  onExportMarkdown: (channel: Channel) => Promise<void>;
  onClearThread: (channelId: string) => Promise<void>;
  onDeleteThread: (channelId: string) => Promise<void>;
  onOpenGroupModal: (channel: Channel | null) => void;
  onToggleGroupCollapse: (group: ChatGroup) => void;
  onRenameGroup: (groupId: string, name: string) => Promise<void>;
  onDeleteGroup: (groupId: string) => Promise<void>;
  savedCommands?: SavedCommandItem[];
  onSelectSavedCommand?: (command: SavedCommandItem) => void;
  onManageSavedCommands?: () => void;
}

type ContextTarget =
  | { kind: "channel"; channel: Channel; x: number; y: number }
  | { kind: "group"; group: ChatGroup; x: number; y: number };

export function HuntSidebar({
  open,
  width,
  isNarrowViewport,
  channels,
  chatGroups,
  activeThreadId,
  openTileChannelIds,
  scope,
  search,
  activeRuns,
  onCloseSidebar,
  onResizeWidth,
  onScopeChange,
  onSearchChange,
  onSelectThread,
  onOpenInNewTile,
  onNewThread,
  onRenameThread,
  onAutoNameThread,
  onPinThread,
  onMoveChannelToGroup,
  onOpenShareModal,
  onOpenToolPicker,
  onDuplicateThread,
  onExportMarkdown,
  onClearThread,
  onDeleteThread,
  onOpenGroupModal,
  onToggleGroupCollapse,
  onRenameGroup,
  onDeleteGroup,
  activeDrag = null,
  onStartPointerDrag,
  savedCommands,
  onSelectSavedCommand,
  onManageSavedCommands,
}: HuntSidebarProps) {
  const draggingRef = useRef(false);
  const cleanupDragRef = useRef<(() => void) | null>(null);
  const [contextTarget, setContextTarget] = useState<ContextTarget | null>(null);

  useEffect(() => {
    return () => {
      cleanupDragRef.current?.();
    };
  }, []);

  useEffect(() => {
    if (!open || !isNarrowViewport || !onCloseSidebar) return;
    function onKeyDown(e: KeyboardEvent) {
      if (e.key === "Escape") onCloseSidebar?.();
    }
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [open, isNarrowViewport, onCloseSidebar]);
  const [renamingChannelId, setRenamingChannelId] = useState<string | null>(null);
  const [channelDraft, setChannelDraft] = useState("");
  const [renamingGroupId, setRenamingGroupId] = useState<string | null>(null);
  const [groupDraft, setGroupDraft] = useState("");
  const scrollBind = usePersistentScroll("hunt-sidebar");
  const resizeCleanupRef = useRef<(() => void) | null>(null);

  useEffect(() => {
    return () => {
      resizeCleanupRef.current?.();
      resizeCleanupRef.current = null;
    };
  }, []);

  if (!open) {
    return (
      <aside
        data-testid="hunt-sidebar"
        aria-hidden="true"
        className="w-0 shrink-0 overflow-hidden border-r-0"
      />
    );
  }

  const filtered = channels.filter((c) => {
    const effScope = resolveChannelShareScope(c);
    if (scope === "mine" && effScope !== "private") return false;
    if (scope === "shared" && effScope === "private") return false;
    if (search.trim()) {
      const q = search.toLowerCase();
      return c.name.toLowerCase().includes(q) || (c.topic || "").toLowerCase().includes(q);
    }
    return true;
  });

  const pinned = filtered.filter((c) => Boolean(c.is_pinned));
  const unpinned = filtered.filter((c) => !c.is_pinned);

  const groupIds = new Set(chatGroups.map((g) => g.id));
  const groupedChannels = new Map<string, Channel[]>();
  const ungrouped: Channel[] = [];

  for (const ch of unpinned) {
    if (ch.group_id && groupIds.has(ch.group_id)) {
      const list = groupedChannels.get(ch.group_id) ?? [];
      list.push(ch);
      groupedChannels.set(ch.group_id, list);
    } else {
      ungrouped.push(ch);
    }
  }

  function startResize(e: React.MouseEvent) {
    e.preventDefault();
    resizeCleanupRef.current?.();
    draggingRef.current = true;
    const startX = e.clientX;
    const startW = width;
    function onMove(ev: MouseEvent) {
      if (!draggingRef.current) return;
      const clamped = Math.max(220, Math.min(380, startW + (ev.clientX - startX)));
      onResizeWidth(clamped);
    }
    function cleanupListeners() {
      draggingRef.current = false;
      window.removeEventListener("mousemove", onMove);
      window.removeEventListener("mouseup", cleanupListeners);
      window.removeEventListener("pointercancel", cleanupListeners);
      resizeCleanupRef.current = null;
    }
    resizeCleanupRef.current?.();
    resizeCleanupRef.current = cleanupListeners;
    window.addEventListener("mousemove", onMove);
    window.addEventListener("mouseup", cleanupListeners);
    window.addEventListener("pointercancel", cleanupListeners);
    resizeCleanupRef.current = cleanupListeners;
  }

  async function commitChannelRename(ch: Channel) {
    const trimmed = channelDraft.trim();
    setRenamingChannelId(null);
    if (trimmed && trimmed !== ch.name) {
      await onRenameThread(ch.id, trimmed);
    }
  }

  async function commitGroupRename(group: ChatGroup) {
    const trimmed = groupDraft.trim();
    setRenamingGroupId(null);
    if (trimmed && trimmed !== group.name) {
      await onRenameGroup(group.id, trimmed);
    }
  }

  function buildContextSections(): ContextMenuSection[] {
    if (!contextTarget) return [];
    if (contextTarget.kind === "group") {
      const g = contextTarget.group;
      return [
        {
          id: "group-actions",
          items: [
            {
              id: "new-in-group",
              label: "New Chat in Group",
              icon: <Plus className="h-3.5 w-3.5" />,
              onSelect: () => onNewThread(g.id),
            },
            {
              id: "rename-group",
              label: "Rename Group",
              icon: <Pencil className="h-3.5 w-3.5" />,
              onSelect: () => {
                setGroupDraft(g.name);
                setRenamingGroupId(g.id);
              },
            },
            {
              id: "toggle-collapse",
              label: g.is_collapsed ? "Expand Group" : "Collapse Group",
              icon: g.is_collapsed ? (
                <ChevronDown className="h-3.5 w-3.5" />
              ) : (
                <ChevronRight className="h-3.5 w-3.5" />
              ),
              onSelect: () => onToggleGroupCollapse(g),
            },
          ],
        },
        {
          id: "group-danger",
          items: [
            {
              id: "delete-group",
              label: "Delete Group",
              icon: <Trash2 className="h-3.5 w-3.5" />,
              destructive: true,
              onSelect: () => void onDeleteGroup(g.id),
            },
          ],
        },
      ];
    }

    const ch = contextTarget.channel;
    const moveItems = [
      ...chatGroups.map((g) => ({
        id: `move-${g.id}`,
        label: g.name,
        disabled: ch.group_id === g.id,
        onSelect: () => void onMoveChannelToGroup(ch.id, g.id),
      })),
      {
        id: "move-ungrouped",
        label: "Ungrouped",
        disabled: !ch.group_id,
        onSelect: () => void onMoveChannelToGroup(ch.id, null),
      },
      {
        id: "move-create",
        label: "Create Group...",
        icon: <FolderPlus className="h-3.5 w-3.5" />,
        onSelect: () => onOpenGroupModal(ch),
      },
    ];

    return [
      {
        id: "primary",
        items: [
          {
            id: "open-tile",
            label: "Open in New Tile",
            icon: <LayoutGrid className="h-3.5 w-3.5" />,
            onSelect: () => onOpenInNewTile(ch.id),
          },
          {
            id: "rename",
            label: "Rename",
            icon: <Pencil className="h-3.5 w-3.5" />,
            onSelect: () => {
              setChannelDraft(ch.name);
              setRenamingChannelId(ch.id);
            },
          },
          {
            id: "auto-name",
            label: "Auto-Name from Messages",
            icon: <Sparkles className="h-3.5 w-3.5" />,
            onSelect: () => void onAutoNameThread(ch.id),
          },
          {
            id: "pin",
            label: ch.is_pinned ? "Unpin" : "Pin to Top",
            icon: ch.is_pinned ? <PinOff className="h-3.5 w-3.5" /> : <Pin className="h-3.5 w-3.5" />,
            onSelect: () => void onPinThread(ch.id, !ch.is_pinned),
          },
        ],
      },
      {
        id: "organize",
        items: [
          {
            id: "move-group",
            label: "Move to Group",
            icon: <FolderInput className="h-3.5 w-3.5" />,
            submenu: moveItems,
          },
          {
            id: "share",
            label: "Share...",
            icon: <Share2 className="h-3.5 w-3.5" />,
            onSelect: () => onOpenShareModal(ch),
          },
          {
            id: "tools",
            label: "Configure Tools...",
            icon: <Wrench className="h-3.5 w-3.5" />,
            onSelect: () => onOpenToolPicker(ch),
          },
        ],
      },
      {
        id: "export",
        items: [
          {
            id: "duplicate",
            label: "Duplicate Chat",
            icon: <Copy className="h-3.5 w-3.5" />,
            onSelect: () => void onDuplicateThread(ch.id),
          },
          {
            id: "export-md",
            label: "Export Markdown",
            icon: <Download className="h-3.5 w-3.5" />,
            onSelect: () => void onExportMarkdown(ch),
          },
        ],
      },
      {
        id: "destructive",
        items: [
          {
            id: "clear",
            label: "Clear Messages",
            icon: <Eraser className="h-3.5 w-3.5" />,
            onSelect: () => void onClearThread(ch.id),
          },
          {
            id: "delete",
            label: "Delete Chat",
            icon: <Trash2 className="h-3.5 w-3.5" />,
            destructive: true,
            onSelect: () => void onDeleteThread(ch.id),
          },
        ],
      },
    ];
  }

  function renderChannelRow(ch: Channel) {
    const active = ch.id === activeThreadId;
    const inTile = openTileChannelIds.has(ch.id);
    const isRunning = activeRuns.some(
      (r) => r.scope_type === "channel" && r.scope_id === ch.id,
    );
    const unreadCount = ch.unread_count ?? 0;
    const hasUnread = !isRunning && unreadCount > 0;
    const effScope = resolveChannelShareScope(ch);
    const isRenaming = renamingChannelId === ch.id;

    return (
      <div
        key={ch.id}
        onPointerDown={(e) => {
          if (isRenaming || !onStartPointerDrag) return;
          onStartPointerDrag(
            {
              kind: "chat",
              scopeType: "channel",
              scopeId: ch.id,
              subId: "default",
              title: ch.name,
              currentGroupId: ch.group_id,
            },
            e,
          );
        }}
        onContextMenu={(e) => {
          e.preventDefault();
          e.stopPropagation();
          setContextTarget({ kind: "channel", channel: ch, x: e.clientX, y: e.clientY });
        }}
        className={cn(
          "group relative flex select-none items-center gap-1 rounded-md border px-1.5 py-1.5 transition-colors",
          active
            ? "border-accent-brand bg-accent-active text-bright"
            : inTile
              ? "border-cyan/40 bg-card/90 text-foreground hover:border-border-strong"
              : "border-transparent bg-transparent text-foreground hover:border-border/70 hover:bg-accent",
        )}
      >
        <GripVertical className="h-3 w-3 shrink-0 cursor-grab text-dim opacity-0 transition-opacity group-hover:opacity-70" />

        {isRenaming ? (
          <Input
            value={channelDraft}
            autoFocus
            onChange={(e) => setChannelDraft(e.target.value)}
            onBlur={() => void commitChannelRename(ch)}
            onKeyDown={(e) => {
              if (isImeComposing(e)) return;
              if (e.key === "Enter") {
                e.preventDefault();
                void commitChannelRename(ch);
              } else if (e.key === "Escape") {
                setRenamingChannelId(null);
              }
            }}
            className="h-6 flex-1 px-1.5 text-xs"
            aria-label={`Rename ${ch.name}`}
          />
        ) : (
          <div
            role="button"
            tabIndex={0}
            onClick={() => onSelectThread(ch.id)}
            onKeyDown={(e) => {
              if (e.key === "Enter" || e.key === " ") {
                e.preventDefault();
                onSelectThread(ch.id);
              }
            }}
            className="flex min-w-0 flex-1 cursor-pointer items-center gap-1.5 rounded text-left focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring"
          >
            {isRunning && (
              <span
                className="h-1.5 w-1.5 shrink-0 animate-pulse rounded-full bg-cyan-bright"
                title="AI run in progress"
              />
            )}
            <span
              className={cn(
                "truncate text-xs",
                hasUnread ? "font-semibold text-bright" : "font-medium",
              )}
            >
              {ch.name}
            </span>
            {hasUnread && (
              <span
                data-testid={`unread-badge-${ch.id}`}
                className="inline-flex h-4 min-w-[16px] shrink-0 items-center justify-center rounded-full bg-cyan-bright/20 px-1 text-[0.59375rem] font-bold text-cyan-bright"
                title={`${unreadCount} unread response${unreadCount === 1 ? "" : "s"}`}
              >
                {unreadCount}
              </span>
            )}
            {ch.is_pinned && <Pin className="h-2.5 w-2.5 shrink-0 text-dim" />}
            {effScope === "team" && (
              <UsersRound className="h-2.5 w-2.5 shrink-0 text-cyan-bright/80" />
            )}
            {effScope === "users" && (
              <Users className="h-2.5 w-2.5 shrink-0 text-accent-bright/80" />
            )}
          </div>
        )}

        <button
          type="button"
          aria-label={`Actions for ${ch.name}`}
          title="Chat actions"
          onClick={(e) => {
            e.stopPropagation();
            const rect = e.currentTarget.getBoundingClientRect();
            setContextTarget({ kind: "channel", channel: ch, x: rect.right, y: rect.bottom });
          }}
          className="inline-flex h-6 w-6 shrink-0 items-center justify-center rounded text-dim opacity-0 transition-opacity hover:bg-bar hover:text-bright focus-visible:opacity-100 group-hover:opacity-100"
        >
          <MoreHorizontal className="h-3.5 w-3.5" />
        </button>
      </div>
    );
  }

  return (
    <>
      {isNarrowViewport && onCloseSidebar && (
        <div
          aria-hidden="true"
          onClick={onCloseSidebar}
          className="fixed inset-0 z-20 bg-black/50"
        />
      )}
      <aside
      data-testid="hunt-sidebar"
      style={isNarrowViewport ? undefined : { width: `${width}px` }}
      className={cn(
        "relative flex shrink-0 flex-col gap-2.5 overflow-hidden border-r border-border bg-header p-3",
        isNarrowViewport && "absolute inset-y-0 left-0 z-30 w-72 max-w-[85vw] shadow-2xl",
      )}
    >
      <div className="space-y-2">
        <div className="flex items-center justify-between gap-1.5">
          <strong className="truncate text-xs text-bright">Hunt</strong>
          <div className="flex shrink-0 items-center gap-1">
            <Button
              type="button"
              variant="ghost"
              size="icon"
              aria-label="Manage Chat Groups"
              title="Manage Chat Groups"
              className="h-6 w-6"
              onClick={() => onOpenGroupModal(null)}
            >
              <FolderPlus className="h-3.5 w-3.5" />
            </Button>
          </div>
        </div>

        <Button className="sl-btn-primary w-full" size="sm" onClick={() => onNewThread()}>
          <Plus className="h-3.5 w-3.5" />
          New Hunt
        </Button>

        <Tabs value={scope} onValueChange={(v) => onScopeChange(v as typeof scope)}>
          <TabsList className="grid w-full grid-cols-3">
            <TabsTrigger value="all" className="text-[0.65625rem]">
              All Visible
            </TabsTrigger>
            <TabsTrigger value="mine" className="text-[0.65625rem]">
              My Private
            </TabsTrigger>
            <TabsTrigger value="shared" className="text-[0.65625rem]">
              Shared
            </TabsTrigger>
          </TabsList>
        </Tabs>

        <Input
          type="search"
          value={search}
          onChange={(e) => onSearchChange(e.target.value)}
          placeholder="Filter chats..."
          autoComplete="off"
          className="h-7 text-xs"
        />
      </div>

      <div ref={scrollBind.ref} onScroll={scrollBind.onScroll} className="min-h-0 flex-1 space-y-2 overflow-y-auto pr-0.5">
        {pinned.length > 0 && (
          <div className="space-y-0.5">
            <div className="flex items-center gap-1 px-1 text-[0.625rem] font-semibold uppercase tracking-wide text-dim">
              <Pin className="h-2.5 w-2.5" />
              <span>Pinned</span>
            </div>
            <div className="space-y-0.5">{pinned.map(renderChannelRow)}</div>
          </div>
        )}

        {chatGroups.map((group) => {
          const items = groupedChannels.get(group.id) ?? [];
          if (search.trim() && items.length === 0) return null;
          const isRenamingGroup = renamingGroupId === group.id;
          const isDropTarget = activeDrag?.hoverGroupId === group.id;
          return (
            <div
              key={group.id}
              data-drop-group-id={group.id}
              className={cn(
                "space-y-0.5 rounded-md p-0.5 transition-colors",
                isDropTarget && "bg-cyan-bg ring-2 ring-cyan-bright/70",
              )}
            >
              <div
                onContextMenu={(e) => {
                  e.preventDefault();
                  e.stopPropagation();
                  setContextTarget({ kind: "group", group, x: e.clientX, y: e.clientY });
                }}
                className="flex items-center justify-between gap-1 rounded px-1 py-0.5 text-[0.65625rem] font-semibold uppercase tracking-wide text-muted-foreground"
              >
                {isRenamingGroup ? (
                  <Input
                    value={groupDraft}
                    autoFocus
                    onChange={(e) => setGroupDraft(e.target.value)}
                    onBlur={() => void commitGroupRename(group)}
                    onKeyDown={(e) => {
                      if (isImeComposing(e)) return;
                      if (e.key === "Enter") {
                        e.preventDefault();
                        void commitGroupRename(group);
                      } else if (e.key === "Escape") {
                        setRenamingGroupId(null);
                      }
                    }}
                    className="h-5 flex-1 px-1 text-[0.65625rem]"
                    aria-label={`Rename group ${group.name}`}
                  />
                ) : (
                  <button
                    type="button"
                    aria-expanded={!group.is_collapsed}
                    onClick={() => onToggleGroupCollapse(group)}
                    className="flex min-w-0 flex-1 items-center gap-1 text-left hover:text-bright"
                  >
                    {group.is_collapsed ? (
                      <ChevronRight className="h-3 w-3 shrink-0" />
                    ) : (
                      <ChevronDown className="h-3 w-3 shrink-0" />
                    )}
                    <span className="truncate">{group.name}</span>
                    <span className="text-[0.59375rem] text-dim">({items.length})</span>
                  </button>
                )}
                <button
                  type="button"
                  aria-label={`New chat in ${group.name}`}
                  title={`New chat in ${group.name}`}
                  onClick={() => onNewThread(group.id)}
                  className="inline-flex h-6 w-6 items-center justify-center rounded text-dim hover:bg-accent hover:text-bright"
                >
                  <Plus className="h-3 w-3" />
                </button>
              </div>
              {!group.is_collapsed && (
                <div className="space-y-0.5 pl-1">
                  {items.length === 0 ? (
                    <div className="rounded border border-dashed border-border/60 px-2 py-1 text-[0.625rem] text-dim">
                      Drop chat here
                    </div>
                  ) : (
                    items.map(renderChannelRow)
                  )}
                </div>
              )}
            </div>
          );
        })}

        {ungrouped.length > 0 && (
          <div
            data-drop-group-id="__ungrouped__"
            className={cn(
              "space-y-0.5 rounded-md p-0.5 transition-colors",
              activeDrag?.hoverGroupId === "__ungrouped__" &&
                "bg-cyan-bg ring-2 ring-cyan-bright/70",
            )}
          >
            {chatGroups.length > 0 && (
              <div className="rounded px-1 py-0.5 text-[0.65625rem] font-semibold uppercase tracking-wide text-dim">
                Ungrouped ({ungrouped.length})
              </div>
            )}
            <div className="space-y-0.5">{ungrouped.map(renderChannelRow)}</div>
          </div>
        )}

        {filtered.length === 0 && (
          <div className="rounded border border-dashed border-border p-3 text-center text-[0.6875rem] text-dim">
            {channels.length === 0 ? (
              "No chats yet. Start typing to begin."
            ) : (
              <div className="flex flex-col items-center gap-2">
                <span>No chats match this filter.</span>
                <Button
                  type="button"
                  variant="outline"
                  size="xs"
                  onClick={() => {
                    onSearchChange("");
                    onScopeChange("all");
                  }}
                >
                  Clear Filter
                </Button>
              </div>
            )}
          </div>
        )}
      </div>

      <div className="-mx-3 -mb-3 mt-1">
        <SavedCommandsDrawer
          commands={savedCommands}
          defaultOpen={false}
          onSelectCommand={onSelectSavedCommand}
          onManageCommands={onManageSavedCommands}
        />
      </div>

      {!isNarrowViewport && (
        <div
          role="separator"
          tabIndex={0}
          aria-orientation="vertical"
          aria-label="Resize Chat Sidebar"
          aria-valuenow={width}
          aria-valuemin={220}
          aria-valuemax={380}
          onMouseDown={startResize}
          onKeyDown={(e) => {
            const step = e.shiftKey ? 48 : 16;
            if (e.key === "ArrowLeft") {
              e.preventDefault();
              onResizeWidth(Math.max(220, width - step));
            } else if (e.key === "ArrowRight") {
              e.preventDefault();
              onResizeWidth(Math.min(380, width + step));
            } else if (e.key === "Home") {
              e.preventDefault();
              onResizeWidth(220);
            } else if (e.key === "End") {
              e.preventDefault();
              onResizeWidth(380);
            }
          }}
          className="absolute inset-y-0 right-0 w-1 cursor-col-resize bg-transparent transition-colors hover:bg-accent-brand/60 focus-visible:bg-accent-brand focus-visible:outline-none"
        />
      )}

      <ChatContextMenu
        open={Boolean(contextTarget)}
        x={contextTarget?.x ?? 0}
        y={contextTarget?.y ?? 0}
        sections={buildContextSections()}
        onClose={() => setContextTarget(null)}
      />
    </aside>
    </>
  );
}
