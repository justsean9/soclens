import { useEffect, useState } from "react";
import { FolderPlus, Pencil, Trash2 } from "lucide-react";
import { isImeComposing } from "../../lib/keyboard";
import { soclensApi } from "../../ipc/client";
import type { Channel, ChatGroup } from "../../types";
import { Badge } from "../ui/badge";
import { Button } from "../ui/button";
import { Checkbox } from "../ui/checkbox";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "../ui/dialog";
import { Input } from "../ui/input";

interface ChatGroupModalProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  groups: ChatGroup[];
  targetChannel: Channel | null;
  onChanged: () => Promise<void> | void;
}

export function ChatGroupModal({
  open,
  onOpenChange,
  groups,
  targetChannel,
  onChanged,
}: ChatGroupModalProps) {
  const [name, setName] = useState("");
  const [isShared, setIsShared] = useState(true);
  const [editingGroupId, setEditingGroupId] = useState<string | null>(null);
  const [editName, setEditName] = useState("");
  const [selectedGroupId, setSelectedGroupId] = useState<string>("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    if (!open) return;
    setName("");
    setIsShared(true);
    setEditingGroupId(null);
    setEditName("");
    setSelectedGroupId(targetChannel?.group_id ?? "");
    setError("");
  }, [open, targetChannel]);

  async function handleCreateGroup() {
    const trimmed = name.trim();
    if (!trimmed) return;
    setBusy(true);
    setError("");
    try {
      const created = await soclensApi.createChatGroup(trimmed, "", isShared);
      setName("");
      if (targetChannel && created?.id) {
        await soclensApi.assignChannelGroup(targetChannel.id, created.id);
        setSelectedGroupId(created.id);
      }
      await onChanged();
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleRenameGroup(groupId: string) {
    const trimmed = editName.trim();
    if (!trimmed) return;
    setBusy(true);
    setError("");
    try {
      await soclensApi.updateChatGroup(groupId, { name: trimmed });
      setEditingGroupId(null);
      await onChanged();
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleDeleteGroup(groupId: string) {
    setBusy(true);
    setError("");
    try {
      await soclensApi.deleteChatGroup(groupId);
      if (selectedGroupId === groupId) setSelectedGroupId("");
      await onChanged();
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleAssignChannel() {
    if (!targetChannel) return;
    setBusy(true);
    setError("");
    try {
      await soclensApi.assignChannelGroup(targetChannel.id, selectedGroupId || null);
      await onChanged();
      onOpenChange(false);
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-md">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <FolderPlus className="h-4 w-4 text-accent-bright" />
            <span>
              {targetChannel ? `Organize #${targetChannel.name}` : "Manage Chat Groups"}
            </span>
          </DialogTitle>
          <DialogDescription>
            Group related threat hunts and investigations together. Deleting a group safely moves its chats back to Ungrouped.
          </DialogDescription>
        </DialogHeader>

        {targetChannel && (
          <div className="space-y-2 rounded-md border border-border bg-deep p-3">
            <label htmlFor="cgm-assign-group" className="text-[0.6875rem] font-semibold text-bright">
              Assign Chat to Group
            </label>
            <div className="flex items-center gap-2">
              <select
                id="cgm-assign-group"
                value={selectedGroupId}
                onChange={(e) => setSelectedGroupId(e.target.value)}
                className="h-8 flex-1 rounded border border-input bg-card px-2 text-xs text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-1 focus-visible:ring-offset-background"
              >
                <option value="">Ungrouped</option>
                {groups.map((g) => (
                  <option key={g.id} value={g.id}>
                    {g.name} ({g.is_shared ? "Shared" : "Private"})
                  </option>
                ))}
              </select>
              <Button
                type="button"
                size="sm"
                className="sl-btn-primary"
                disabled={busy}
                onClick={() => void handleAssignChannel()}
              >
                Assign
              </Button>
            </div>
          </div>
        )}

        <div className="space-y-2 rounded-md border border-border bg-deep p-3">
          <label htmlFor="cgm-create-group" className="block text-[0.6875rem] font-semibold text-bright">
            Create New Group
          </label>
          <div className="flex gap-1.5">
            <Input
              id="cgm-create-group"
              value={name}
              onChange={(e) => setName(e.target.value)}
              onKeyDown={(e) => {
                if (isImeComposing(e)) return;
                if (e.key === "Enter") {
                  e.preventDefault();
                  if (!busy && name.trim()) void handleCreateGroup();
                }
              }}
              placeholder="Group name (e.g. Ransomware Hunt)..."
              className="h-7 text-xs"
            />
            <Button
              type="button"
              size="xs"
              variant="secondary"
              disabled={busy || !name.trim()}
              onClick={() => void handleCreateGroup()}
            >
              Create
            </Button>
          </div>
          <label className="flex cursor-pointer items-center gap-2 text-[0.6875rem] text-muted-foreground">
            <Checkbox
              checked={isShared}
              onChange={(e) => setIsShared(e.target.checked)}
            />
            <span>Team-shared group (uncheck for private personal folder)</span>
          </label>
        </div>

        <div className="max-h-48 space-y-1.5 overflow-y-auto">
          {groups.length === 0 ? (
            <div className="rounded border border-dashed border-border p-3 text-center text-[0.6875rem] text-dim">
              No chat groups created yet.
            </div>
          ) : (
            groups.map((g) => (
              <div
                key={g.id}
                className="flex items-center justify-between gap-2 rounded border border-border bg-card px-2.5 py-1.5 text-xs"
              >
                {editingGroupId === g.id ? (
                  <div className="flex flex-1 items-center gap-1.5">
                    <Input
                      aria-label={`Rename group ${g.name}`}
                      autoFocus
                      value={editName}
                      onChange={(e) => setEditName(e.target.value)}
                      onKeyDown={(e) => {
                        if (isImeComposing(e)) return;
                        if (e.key === "Enter") {
                          e.preventDefault();
                          if (!busy) void handleRenameGroup(g.id);
                        } else if (e.key === "Escape") {
                          e.preventDefault();
                          e.stopPropagation();
                          setEditingGroupId(null);
                        }
                      }}
                      className="h-6 flex-1 text-xs"
                    />
                    <Button
                      type="button"
                      size="xs"
                      onClick={() => void handleRenameGroup(g.id)}
                      disabled={busy}
                    >
                      Save
                    </Button>
                    <Button
                      type="button"
                      size="xs"
                      variant="ghost"
                      onClick={() => setEditingGroupId(null)}
                    >
                      Cancel
                    </Button>
                  </div>
                ) : (
                  <>
                    <div className="flex min-w-0 items-center gap-1.5">
                      <span className="truncate font-semibold text-bright">{g.name}</span>
                      <Badge variant={g.is_shared ? "cyan" : "secondary"} className="text-[0.5625rem]">
                        {g.is_shared ? "Shared" : "Private"}
                      </Badge>
                    </div>
                    <div className="flex shrink-0 items-center gap-1">
                      <Button
                        type="button"
                        size="icon"
                        variant="ghost"
                        disabled={busy}
                        aria-label={`Rename group ${g.name}`}
                        className="h-6 w-6"
                        onClick={() => {
                          setEditingGroupId(g.id);
                          setEditName(g.name);
                        }}
                      >
                        <Pencil className="h-3 w-3" aria-hidden="true" />
                      </Button>
                      <Button
                        type="button"
                        size="icon"
                        variant="ghost"
                        aria-label={`Delete group ${g.name}`}
                        className="h-6 w-6 text-destructive-bright"
                        disabled={busy}
                        onClick={() => void handleDeleteGroup(g.id)}
                      >
                        <Trash2 className="h-3 w-3" aria-hidden="true" />
                      </Button>
                    </div>
                  </>
                )}
              </div>
            ))
          )}
        </div>

        {error && (
          <div role="alert" className="rounded border border-destructive/60 bg-destructive-bg px-2.5 py-1.5 text-[0.6875rem] text-destructive-bright">
            {error}
          </div>
        )}

        <DialogFooter>
          <Button type="button" variant="ghost" size="sm" onClick={() => onOpenChange(false)}>
            Close
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
