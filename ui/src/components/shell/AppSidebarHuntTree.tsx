import { useEffect, useMemo, useState } from "react";
import {
  ChevronDown, ChevronRight, Copy, Download, Eraser, FolderInput, FolderPlus,
  GripVertical, LayoutGrid, MoreHorizontal, Pencil, Pin, PinOff, Plus,
  Search, Share2, Sparkles, Trash2, UserRound, Users, UsersRound, Wrench,
} from "lucide-react";
import { useChatPointerDrag } from "../../hooks/useChatPointerDrag";
import { usePersistentScroll } from "../../hooks/usePersistentScroll";
import { soclensApi } from "../../ipc/client";
import { isImeComposing } from "../../lib/keyboard";
import { cn } from "../../lib/utils";
import {
  getEphemeralUiState, loadWorkspaceUiState,
  saveWorkspaceUiStatePatch, updateEphemeralUiState,
} from "../../lib/workspaceUiState";
import type { ActiveRunInfo, Channel, ChatGroup, ChatToolConfig, Persona, ToolDefinition } from "../../types";
import { downloadMarkdown, formatMessagesMarkdown } from "../../views/chat/freeChatUtils";
import { ChatContextMenu, type ContextMenuSection } from "../chat/ChatContextMenu";
import { ChatDragGhost } from "../chat/ChatDragGhost";
import { ChatGroupModal } from "../chat/ChatGroupModal";
import { ChatShareModal, resolveChannelShareScope } from "../chat/ChatShareModal";
import { ChatToolPickerModal } from "../chat/ChatToolPickerModal";
import { Button } from "../ui/button";
import { Input } from "../ui/input";

export interface AppSidebarHuntTreeProps {
  channels: Channel[];
  chatGroups: ChatGroup[];
  currentAnalystId: string;
  activeChannelId: string;
  personas: Persona[];
  activePersonaId: string | null;
  activeRuns: ActiveRunInfo[];
  availableTools: ToolDefinition[];
  onSelectChannel: (id: string) => void;
  onOpenChannelInNewTile: (id: string) => void;
  onNewHunt: (groupId?: string | null) => void | Promise<unknown>;
  onSelectPersonaForHunt: (persona: Persona) => void | Promise<void>;
  onDeleteThread: (id: string) => Promise<void>;
  onClearThread: (id: string) => Promise<void>;
  onDuplicateThread: (id: string) => Promise<void>;
  onPinThread: (id: string, pinned: boolean) => Promise<void>;
  onBootstrapRefresh: () => Promise<void>;
  onToolConfigChanged?: () => void;
  onAfterSelect?: () => void;
}

type ContextTarget =
  | { kind: "channel"; channel: Channel; x: number; y: number }
  | { kind: "group"; group: ChatGroup; x: number; y: number };

type DateBucket = "today" | "week" | "older";

function classifyDateBucket(ch: Channel, nowMs: number): DateBucket {
  const raw = ch.updated_at ?? ch.created_at;
  if (!raw) return "today";
  const ts = Date.parse(raw);
  if (!Number.isFinite(ts)) return "today";
  const d = new Date(nowMs);
  const startOfToday = new Date(d.getFullYear(), d.getMonth(), d.getDate()).getTime();
  if (ts >= startOfToday) return "today";
  return nowMs - ts <= 7 * 24 * 60 * 60 * 1000 ? "week" : "older";
}

function safeGroupColor(color?: string): string {
  return color && /^#[0-9a-fA-F]{3,8}$/.test(color.trim()) ? color.trim() : "var(--accent-brand, #549cff)";
}

export function AppSidebarHuntTree({
  channels, chatGroups, currentAnalystId, activeChannelId, personas, activePersonaId,
  activeRuns, availableTools, onSelectChannel, onOpenChannelInNewTile, onNewHunt,
  onSelectPersonaForHunt, onDeleteThread, onClearThread, onDuplicateThread,
  onPinThread, onBootstrapRefresh, onToolConfigChanged, onAfterSelect,
}: AppSidebarHuntTreeProps) {
  const [scope, setScope] = useState<"all" | "mine" | "shared">(() => loadWorkspaceUiState().chat.scope);
  const [search, setSearch] = useState(() => getEphemeralUiState().chatSearch);
  const [localGroups, setLocalGroups] = useState<ChatGroup[]>(chatGroups);
  const [personasOpen, setPersonasOpen] = useState(true);
  const [groupsOpen, setGroupsOpen] = useState(true);
  const [recentsOpen, setRecentsOpen] = useState(true);
  const [contextTarget, setContextTarget] = useState<ContextTarget | null>(null);
  const [renamingChannelId, setRenamingChannelId] = useState<string | null>(null);
  const [channelDraft, setChannelDraft] = useState("");
  const [renamingGroupId, setRenamingGroupId] = useState<string | null>(null);
  const [groupDraft, setGroupDraft] = useState("");
  const [shareModalChannel, setShareModalChannel] = useState<Channel | null>(null);
  const [groupModalOpen, setGroupModalOpen] = useState(false);
  const [groupModalChannel, setGroupModalChannel] = useState<Channel | null>(null);
  const [toolPickerChannel, setToolPickerChannel] = useState<Channel | null>(null);
  const scrollBind = usePersistentScroll("app-sidebar-hunt-tree");

  useEffect(() => { setLocalGroups(chatGroups); }, [chatGroups]);

  const pointerDrag = useChatPointerDrag({
    onDropOnGroup: async (item, groupId) => {
      if (item.kind !== "chat" || item.scopeType !== "channel") return;
      await soclensApi.assignChannelGroup(item.scopeId, groupId === "__ungrouped__" ? null : groupId);
      await onBootstrapRefresh();
    },
    onDropOnTile: (item) => { if (item.kind === "chat" && item.scopeType === "channel") onOpenChannelInNewTile(item.scopeId); },
    onDropOnEmptySlot: (item) => { if (item.kind === "chat" && item.scopeType === "channel") onOpenChannelInNewTile(item.scopeId); },
  });

  const handleScopeChange = (next: "all" | "mine" | "shared") => { setScope(next); saveWorkspaceUiStatePatch("chat", { scope: next }); };
  const handleSearchChange = (next: string) => { setSearch(next); updateEphemeralUiState({ chatSearch: next }); };

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return channels.filter((c) => {
      const effScope = resolveChannelShareScope(c);
      if (scope === "mine" && effScope !== "private") return false;
      if (scope === "shared" && effScope === "private") return false;
      return !q || c.name.toLowerCase().includes(q) || (c.topic || "").toLowerCase().includes(q);
    });
  }, [channels, scope, search]);

  const { pinned, groupedChannels, recentBuckets } = useMemo(() => {
    const pinList = filtered.filter((c) => Boolean(c.is_pinned));
    const unpinned = filtered.filter((c) => !c.is_pinned);
    const groupIds = new Set(localGroups.map((g) => g.id));
    const byGroup = new Map<string, Channel[]>();
    const ungrouped: Channel[] = [];
    for (const ch of unpinned) {
      if (ch.group_id && groupIds.has(ch.group_id)) {
        const list = byGroup.get(ch.group_id) ?? [];
        list.push(ch);
        byGroup.set(ch.group_id, list);
      } else {
        ungrouped.push(ch);
      }
    }
    const nowMs = Date.now();
    const buckets: Record<DateBucket, Channel[]> = { today: [], week: [], older: [] };
    for (const ch of ungrouped) buckets[classifyDateBucket(ch, nowMs)].push(ch);
    return { pinned: pinList, groupedChannels: byGroup, recentBuckets: buckets };
  }, [filtered, localGroups]);

  async function commitChannelRename(ch: Channel) {
    const trimmed = channelDraft.trim();
    setRenamingChannelId(null);
    if (trimmed && trimmed !== ch.name) { await soclensApi.renameChannel(ch.id, trimmed); await onBootstrapRefresh(); }
  }
  async function commitGroupRename(group: ChatGroup) {
    const trimmed = groupDraft.trim();
    setRenamingGroupId(null);
    if (trimmed && trimmed !== group.name) {
      await soclensApi.updateChatGroup(group.id, { name: trimmed });
      const list = await soclensApi.listChatGroups().catch(() => null);
      if (Array.isArray(list)) setLocalGroups(list);
      await onBootstrapRefresh();
    }
  }
  async function handleToggleGroupCollapse(group: ChatGroup) {
    const nextCollapsed = !group.is_collapsed;
    setLocalGroups((prev) => prev.map((g) => (g.id === group.id ? { ...g, is_collapsed: nextCollapsed } : g)));
    try { await soclensApi.updateChatGroup(group.id, { isCollapsed: nextCollapsed }); await onBootstrapRefresh(); } catch { /* optimistic */ }
  }
  async function handleDeleteGroup(groupId: string) {
    await soclensApi.deleteChatGroup(groupId);
    const list = await soclensApi.listChatGroups().catch(() => null);
    if (Array.isArray(list)) setLocalGroups(list);
    await onBootstrapRefresh();
  }
  async function handleExportMarkdown(ch: Channel) {
    try {
      const msgs = await soclensApi.getChatMessages("channel", ch.id, "default");
      const md = formatMessagesMarkdown(ch.name, Array.isArray(msgs) ? msgs : []);
      downloadMarkdown(`${(ch.slug || ch.name || "chat").replace(/[^a-z0-9-_]+/gi, "-").toLowerCase()}.md`, md);
    } catch { /* ignore */ }
  }

  function buildContextSections(): ContextMenuSection[] {
    if (!contextTarget) return [];
    if (contextTarget.kind === "group") {
      const g = contextTarget.group;
      return [
        {
          id: "group-actions",
          items: [
            { id: "new-in-group", label: "New Chat in Group", icon: <Plus className="h-3.5 w-3.5" />, onSelect: () => void onNewHunt(g.id) },
            { id: "rename-group", label: "Rename Group", icon: <Pencil className="h-3.5 w-3.5" />, onSelect: () => { setGroupDraft(g.name); setRenamingGroupId(g.id); } },
            { id: "toggle-collapse", label: g.is_collapsed ? "Expand Group" : "Collapse Group", icon: g.is_collapsed ? <ChevronDown className="h-3.5 w-3.5" /> : <ChevronRight className="h-3.5 w-3.5" />, onSelect: () => void handleToggleGroupCollapse(g) },
          ],
        },
        { id: "group-danger", items: [{ id: "delete-group", label: "Delete Group", icon: <Trash2 className="h-3.5 w-3.5" />, destructive: true, onSelect: () => void handleDeleteGroup(g.id) }] },
      ];
    }

    const ch = contextTarget.channel;
    const moveItems = [
      ...localGroups.map((g) => ({
        id: `move-${g.id}`, label: g.name, disabled: ch.group_id === g.id,
        onSelect: () => void soclensApi.assignChannelGroup(ch.id, g.id).then(() => onBootstrapRefresh()),
      })),
      { id: "move-ungrouped", label: "Ungrouped", disabled: !ch.group_id, onSelect: () => void soclensApi.assignChannelGroup(ch.id, null).then(() => onBootstrapRefresh()) },
      { id: "move-create", label: "Create Group...", icon: <FolderPlus className="h-3.5 w-3.5" />, onSelect: () => { setGroupModalChannel(ch); setGroupModalOpen(true); } },
    ];

    return [
      {
        id: "primary",
        items: [
          { id: "open-tile", label: "Open in New Tile", icon: <LayoutGrid className="h-3.5 w-3.5" />, onSelect: () => { onOpenChannelInNewTile(ch.id); onAfterSelect?.(); } },
          { id: "rename", label: "Rename", icon: <Pencil className="h-3.5 w-3.5" />, onSelect: () => { setChannelDraft(ch.name); setRenamingChannelId(ch.id); } },
          { id: "auto-name", label: "Auto-Name from Messages", icon: <Sparkles className="h-3.5 w-3.5" />, onSelect: () => void soclensApi.autoNameChat("channel", ch.id, "default", true).then(() => onBootstrapRefresh()) },
          { id: "pin", label: ch.is_pinned ? "Unpin" : "Pin to Top", icon: ch.is_pinned ? <PinOff className="h-3.5 w-3.5" /> : <Pin className="h-3.5 w-3.5" />, onSelect: () => void onPinThread(ch.id, !ch.is_pinned) },
        ],
      },
      {
        id: "organize",
        items: [
          { id: "move-group", label: "Move to Group", icon: <FolderInput className="h-3.5 w-3.5" />, submenu: moveItems },
          { id: "share", label: "Share...", icon: <Share2 className="h-3.5 w-3.5" />, onSelect: () => setShareModalChannel(ch) },
          { id: "tools", label: "Configure Tools...", icon: <Wrench className="h-3.5 w-3.5" />, onSelect: () => setToolPickerChannel(ch) },
        ],
      },
      {
        id: "export",
        items: [
          { id: "duplicate", label: "Duplicate Chat", icon: <Copy className="h-3.5 w-3.5" />, onSelect: () => void onDuplicateThread(ch.id) },
          { id: "export-md", label: "Export Markdown", icon: <Download className="h-3.5 w-3.5" />, onSelect: () => void handleExportMarkdown(ch) },
        ],
      },
      {
        id: "destructive",
        items: [
          { id: "clear", label: "Clear Messages", icon: <Eraser className="h-3.5 w-3.5" />, onSelect: () => void onClearThread(ch.id) },
          { id: "delete", label: "Delete Chat", icon: <Trash2 className="h-3.5 w-3.5" />, destructive: true, onSelect: () => void onDeleteThread(ch.id) },
        ],
      },
    ];
  }

  function renderChannelRow(ch: Channel) {
    const active = ch.id === activeChannelId;
    const isRunning = activeRuns.some((r) => r.scope_type === "channel" && r.scope_id === ch.id);
    const unreadCount = ch.unread_count ?? 0;
    const hasUnread = !isRunning && unreadCount > 0;
    const effScope = resolveChannelShareScope(ch);
    const isRenaming = renamingChannelId === ch.id;

    return (
      <div
        key={ch.id}
        onPointerDown={(e) => {
          if (!isRenaming) pointerDrag.startPointerDrag({ kind: "chat", scopeType: "channel", scopeId: ch.id, subId: "default", title: ch.name, currentGroupId: ch.group_id }, e);
        }}
        onContextMenu={(e) => { e.preventDefault(); e.stopPropagation(); setContextTarget({ kind: "channel", channel: ch, x: e.clientX, y: e.clientY }); }}
        className={cn(
          "group relative flex select-none items-center gap-1 rounded-md border px-1.5 py-1 transition-colors",
          active ? "border-accent-brand/70 bg-accent-active text-bright" : "border-transparent bg-transparent text-foreground hover:border-border/60 hover:bg-hover/70",
        )}
      >
        <GripVertical className="h-3 w-3 shrink-0 cursor-grab text-dim opacity-0 transition-opacity group-hover:opacity-70" aria-hidden="true" />
        {isRenaming ? (
          <Input
            value={channelDraft} autoFocus aria-label={`Rename ${ch.name}`} className="h-6 flex-1 px-1.5 text-xs"
            onChange={(e) => setChannelDraft(e.target.value)} onBlur={() => void commitChannelRename(ch)}
            onKeyDown={(e) => {
              if (isImeComposing(e)) return;
              if (e.key === "Enter") { e.preventDefault(); void commitChannelRename(ch); }
              else if (e.key === "Escape") setRenamingChannelId(null);
            }}
          />
        ) : (
          <div
            role="button" tabIndex={0}
            onClick={() => { onSelectChannel(ch.id); onAfterSelect?.(); }}
            onKeyDown={(e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); onSelectChannel(ch.id); onAfterSelect?.(); } }}
            className="flex min-w-0 flex-1 cursor-pointer items-center gap-1.5 rounded text-left focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring"
          >
            {isRunning && <span className="h-1.5 w-1.5 shrink-0 animate-pulse rounded-full bg-cyan-bright" title="AI run in progress" />}
            <span className={cn("truncate text-xs", hasUnread ? "font-semibold text-bright" : "font-medium")}>{ch.name}</span>
            {hasUnread && (
              <span data-testid={`unread-badge-${ch.id}`} className="inline-flex h-4 min-w-[16px] shrink-0 items-center justify-center rounded-full bg-cyan-bright/20 px-1 text-[0.59375rem] font-bold text-cyan-bright" title={`${unreadCount} unread response${unreadCount === 1 ? "" : "s"}`}>
                {unreadCount}
              </span>
            )}
            {ch.is_pinned && <Pin className="h-2.5 w-2.5 shrink-0 text-dim" aria-hidden="true" />}
            {effScope === "team" && <UsersRound className="h-2.5 w-2.5 shrink-0 text-cyan-bright/80" aria-hidden="true" />}
            {effScope === "users" && <Users className="h-2.5 w-2.5 shrink-0 text-accent-bright/80" aria-hidden="true" />}
          </div>
        )}
        <button
          type="button" aria-label={`Actions for ${ch.name}`} title="Chat actions"
          onClick={(e) => { e.stopPropagation(); const r = e.currentTarget.getBoundingClientRect(); setContextTarget({ kind: "channel", channel: ch, x: r.right, y: r.bottom }); }}
          className="inline-flex h-5 w-5 shrink-0 items-center justify-center rounded text-dim opacity-0 transition-opacity hover:bg-bar hover:text-bright focus-visible:opacity-100 group-hover:opacity-100"
        >
          <MoreHorizontal className="h-3.5 w-3.5" aria-hidden="true" />
        </button>
      </div>
    );
  }

  const totalUngrouped = recentBuckets.today.length + recentBuckets.week.length + recentBuckets.older.length;

  return (
    <div data-testid="app-sidebar-hunt-tree" className="flex min-h-0 flex-1 flex-col gap-2 border-t border-border/50 pt-2">
      <div className="space-y-1.5 px-2">
        <div className="flex items-center gap-1">
          <div className="relative flex-1">
            <Search className="pointer-events-none absolute left-2 top-1.5 h-3 w-3 text-dim" aria-hidden="true" />
            <Input type="search" value={search} onChange={(e) => handleSearchChange(e.target.value)} placeholder="Filter hunts..." aria-label="Filter hunts" autoComplete="off" className="h-6 pl-6 text-[0.6875rem]" />
          </div>
          <Button type="button" variant="ghost" size="icon" aria-label="Manage Chat Groups" title="Manage Chat Groups" className="h-6 w-6 shrink-0" onClick={() => { setGroupModalChannel(null); setGroupModalOpen(true); }}>
            <FolderPlus className="h-3.5 w-3.5" aria-hidden="true" />
          </Button>
        </div>
        <div className="grid grid-cols-3 gap-0.5 rounded-md bg-deep/70 p-0.5" role="group" aria-label="Hunt scope filter">
          {(["all", "mine", "shared"] as const).map((s) => (
            <button key={s} type="button" aria-pressed={scope === s} onClick={() => handleScopeChange(s)} className={cn("rounded px-1.5 py-0.5 text-[0.625rem] font-medium capitalize transition-colors", scope === s ? "bg-accent-active text-bright" : "text-muted-foreground hover:text-bright")}>
              {s === "all" ? "All" : s === "mine" ? "Mine" : "Shared"}
            </button>
          ))}
        </div>
      </div>

      <div ref={scrollBind.ref} onScroll={scrollBind.onScroll} className="sl-scroll-thin min-h-0 flex-1 space-y-2.5 overflow-y-auto px-2 pb-2">
        {personas.length > 0 && (
          <div data-testid="sidebar-personas-section" className="space-y-0.5">
            <button type="button" aria-expanded={personasOpen} onClick={() => setPersonasOpen((v) => !v)} className="flex w-full items-center gap-1 px-1 py-0.5 text-[0.625rem] font-bold uppercase tracking-wider text-dim hover:text-bright">
              {personasOpen ? <ChevronDown className="h-3 w-3" aria-hidden="true" /> : <ChevronRight className="h-3 w-3" aria-hidden="true" />}
              <span>Personas</span>
              <span className="ml-auto font-mono text-[0.5625rem]">{personas.length}</span>
            </button>
            {personasOpen && (
              <div className="space-y-0.5">
                {personas.map((persona) => (
                  <button
                    key={persona.id} type="button" data-testid={`sidebar-persona-${persona.id}`}
                    onClick={() => { void onSelectPersonaForHunt(persona); onAfterSelect?.(); }}
                    title={`${persona.name} (@${persona.handle}) — ${persona.role_title}`}
                    className={cn("flex w-full items-center gap-2 rounded-md px-2 py-1 text-left text-xs transition-colors", persona.id === activePersonaId ? "bg-accent-active/80 font-semibold text-bright" : "text-muted-foreground hover:bg-hover/70 hover:text-bright")}
                  >
                    <span className="flex h-4 w-4 shrink-0 items-center justify-center rounded bg-bar text-[0.59375rem] font-bold text-cyan-bright">
                      {persona.avatar_badge ? persona.avatar_badge.slice(0, 2) : <UserRound className="h-2.5 w-2.5" aria-hidden="true" />}
                    </span>
                    <span className="min-w-0 flex-1 truncate">{persona.name}</span>
                    <span className="shrink-0 font-mono text-[0.59375rem] text-dim">@{persona.handle}</span>
                  </button>
                ))}
              </div>
            )}
          </div>
        )}

        {pinned.length > 0 && (
          <div data-testid="sidebar-pinned-section" className="space-y-0.5">
            <div className="flex items-center gap-1 px-1 text-[0.625rem] font-bold uppercase tracking-wider text-dim">
              <Pin className="h-2.5 w-2.5" aria-hidden="true" />
              <span>Pinned</span>
            </div>
            <div className="space-y-0.5">{pinned.map(renderChannelRow)}</div>
          </div>
        )}

        {localGroups.length > 0 && (
          <div data-testid="sidebar-groups-section" className="space-y-0.5">
            <button type="button" aria-expanded={groupsOpen} onClick={() => setGroupsOpen((v) => !v)} className="flex w-full items-center gap-1 px-1 py-0.5 text-[0.625rem] font-bold uppercase tracking-wider text-dim hover:text-bright">
              {groupsOpen ? <ChevronDown className="h-3 w-3" aria-hidden="true" /> : <ChevronRight className="h-3 w-3" aria-hidden="true" />}
              <span>Groups</span>
            </button>
            {groupsOpen && localGroups.map((group) => {
              const items = groupedChannels.get(group.id) ?? [];
              if (search.trim() && items.length === 0) return null;
              return (
                <div key={group.id} data-drop-group-id={group.id} className={cn("space-y-0.5 rounded-md p-0.5 transition-colors", pointerDrag.activeDrag?.hoverGroupId === group.id && "bg-cyan-bg ring-2 ring-cyan-bright/70")}>
                  <div onContextMenu={(e) => { e.preventDefault(); e.stopPropagation(); setContextTarget({ kind: "group", group, x: e.clientX, y: e.clientY }); }} className="flex items-center justify-between gap-1 rounded px-1 py-0.5 text-[0.65625rem] font-semibold text-muted-foreground">
                    {renamingGroupId === group.id ? (
                      <Input
                        value={groupDraft} autoFocus aria-label={`Rename group ${group.name}`} className="h-5 flex-1 px-1 text-[0.65625rem]"
                        onChange={(e) => setGroupDraft(e.target.value)} onBlur={() => void commitGroupRename(group)}
                        onKeyDown={(e) => {
                          if (isImeComposing(e)) return;
                          if (e.key === "Enter") { e.preventDefault(); void commitGroupRename(group); }
                          else if (e.key === "Escape") setRenamingGroupId(null);
                        }}
                      />
                    ) : (
                      <button type="button" aria-expanded={!group.is_collapsed} onClick={() => void handleToggleGroupCollapse(group)} className="flex min-w-0 flex-1 items-center gap-1.5 text-left hover:text-bright">
                        {group.is_collapsed ? <ChevronRight className="h-3 w-3 shrink-0" aria-hidden="true" /> : <ChevronDown className="h-3 w-3 shrink-0" aria-hidden="true" />}
                        <span className="h-2 w-2 shrink-0 rounded-full" style={{ backgroundColor: safeGroupColor(group.color) }} aria-hidden="true" />
                        <span className="truncate">{group.name}</span>
                        <span className="text-[0.59375rem] text-dim">({items.length})</span>
                      </button>
                    )}
                    <button type="button" aria-label={`New chat in ${group.name}`} title={`New chat in ${group.name}`} onClick={() => void onNewHunt(group.id)} className="inline-flex h-5 w-5 items-center justify-center rounded text-dim hover:bg-accent hover:text-bright">
                      <Plus className="h-3 w-3" aria-hidden="true" />
                    </button>
                  </div>
                  {!group.is_collapsed && (
                    <div className="space-y-0.5 pl-1.5">
                      {items.length === 0 ? <div className="rounded border border-dashed border-border/60 px-2 py-1 text-[0.625rem] text-dim">Drop chat here</div> : items.map(renderChannelRow)}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}

        {totalUngrouped > 0 && (
          <div data-testid="sidebar-recents-section" data-drop-group-id="__ungrouped__" className={cn("space-y-1 rounded-md p-0.5 transition-colors", pointerDrag.activeDrag?.hoverGroupId === "__ungrouped__" && "bg-cyan-bg ring-2 ring-cyan-bright/70")}>
            <button type="button" aria-expanded={recentsOpen} onClick={() => setRecentsOpen((v) => !v)} className="flex w-full items-center gap-1 px-1 py-0.5 text-[0.625rem] font-bold uppercase tracking-wider text-dim hover:text-bright">
              {recentsOpen ? <ChevronDown className="h-3 w-3" aria-hidden="true" /> : <ChevronRight className="h-3 w-3" aria-hidden="true" />}
              <span>Recents</span>
            </button>
            {recentsOpen && (
              <div className="space-y-1.5">
                {([["today", "Today", recentBuckets.today], ["week", "Last 7 days", recentBuckets.week], ["older", "Older", recentBuckets.older]] as const).map(([key, label, list]) =>
                  list.length > 0 ? (
                    <div key={key} data-testid={`sidebar-recents-${key}`} className="space-y-0.5">
                      <div className="px-1.5 text-[0.59375rem] font-semibold text-dim">{label}</div>
                      {list.map(renderChannelRow)}
                    </div>
                  ) : null,
                )}
              </div>
            )}
          </div>
        )}

        {filtered.length === 0 && (
          <div className="rounded border border-dashed border-border/70 p-2.5 text-center text-[0.6875rem] text-dim">
            {channels.length === 0 ? "No hunts yet." : (
              <div className="flex flex-col items-center gap-1.5">
                <span>No hunts match filter.</span>
                <Button type="button" variant="outline" size="xs" onClick={() => { handleSearchChange(""); handleScopeChange("all"); }}>Clear Filter</Button>
              </div>
            )}
          </div>
        )}
      </div>

      <ChatContextMenu open={Boolean(contextTarget)} x={contextTarget?.x ?? 0} y={contextTarget?.y ?? 0} sections={buildContextSections()} onClose={() => setContextTarget(null)} />
      <ChatShareModal open={Boolean(shareModalChannel)} onOpenChange={(o) => { if (!o) setShareModalChannel(null); }} channel={shareModalChannel} currentAnalystId={currentAnalystId} onUpdated={() => void onBootstrapRefresh()} />
      <ChatGroupModal
        open={groupModalOpen} onOpenChange={setGroupModalOpen} groups={localGroups} targetChannel={groupModalChannel}
        onChanged={async () => { const list = await soclensApi.listChatGroups().catch(() => null); if (Array.isArray(list)) setLocalGroups(list); await onBootstrapRefresh(); }}
      />
      <ChatToolPickerModal
        open={Boolean(toolPickerChannel)} onOpenChange={(o) => { if (!o) setToolPickerChannel(null); }}
        scopeType="channel" scopeId={toolPickerChannel?.id ?? ""} subId="default"
        chatTitle={toolPickerChannel?.name ?? ""} initialConfig={toolPickerChannel?.tool_config as ChatToolConfig | undefined}
        catalog={availableTools} onSaved={() => { onToolConfigChanged?.(); void onBootstrapRefresh(); }}
      />
      <ChatDragGhost activeDrag={pointerDrag.activeDrag} />
    </div>
  );
}
