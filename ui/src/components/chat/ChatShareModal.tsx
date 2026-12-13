import { useEffect, useState } from "react";
import { Lock, Plus, Users, UsersRound, X } from "lucide-react";
import { isImeComposing } from "../../lib/keyboard";
import { cn } from "../../lib/utils";
import { soclensApi } from "../../ipc/client";
import type { Channel, ShareScope } from "../../types";
import { Badge } from "../ui/badge";
import { Button } from "../ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "../ui/dialog";
import { Input } from "../ui/input";

interface ChatShareModalProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  channel: Channel | null;
  currentAnalystId: string;
  onUpdated: (channel: Channel) => void;
}

export function resolveChannelShareScope(channel: Channel | null | undefined): ShareScope {
  if (!channel) return "private";
  if (channel.share_scope === "private" || channel.share_scope === "team" || channel.share_scope === "users") {
    return channel.share_scope;
  }
  return channel.is_shared ? "team" : "private";
}

export function ChatShareModal({
  open,
  onOpenChange,
  channel,
  currentAnalystId,
  onUpdated,
}: ChatShareModalProps) {
  const [scope, setScope] = useState<ShareScope>("private");
  const [recipients, setRecipients] = useState<string[]>([]);
  const [knownAnalysts, setKnownAnalysts] = useState<string[]>([]);
  const [newAnalyst, setNewAnalyst] = useState("");
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    if (!open || !channel) return;
    setScope(resolveChannelShareScope(channel));
    setRecipients(Array.isArray(channel.shared_with) ? channel.shared_with : []);
    setNewAnalyst("");
    setError("");
    let cancelled = false;
    void soclensApi
      .listKnownAnalysts()
      .then((list) => {
        if (!cancelled && Array.isArray(list)) setKnownAnalysts(list);
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, [open, channel]);

  if (!channel) return null;

  const isOwner =
    !currentAnalystId ||
    channel.owner.trim().toLowerCase() === currentAnalystId.trim().toLowerCase();
  const canEdit = isOwner;

  function addRecipient(raw: string) {
    const cleaned = raw.trim();
    if (!cleaned) return;
    if (channel && cleaned.toLowerCase() === channel.owner.trim().toLowerCase()) return;
    if (recipients.some((r) => r.toLowerCase() === cleaned.toLowerCase())) return;
    setRecipients((prev) => [...prev, cleaned]);
    setNewAnalyst("");
    setError("");
  }

  function removeRecipient(target: string) {
    setRecipients((prev) => prev.filter((r) => r.toLowerCase() !== target.toLowerCase()));
  }

  async function handleSave() {
    if (!channel) return;
    if (scope === "users" && recipients.length === 0) {
      setError("Select or enter at least one recipient analyst ID.");
      return;
    }
    setSaving(true);
    setError("");
    try {
      const updated = await soclensApi.updateChannelSharing(
        channel.id,
        scope,
        scope === "users" ? recipients : [],
      );
      if (updated) onUpdated(updated);
      onOpenChange(false);
    } catch (err) {
      setError(String(err));
    } finally {
      setSaving(false);
    }
  }

  const suggestions = knownAnalysts.filter(
    (a) =>
      a.trim().toLowerCase() !== channel.owner.trim().toLowerCase() &&
      !recipients.some((r) => r.toLowerCase() === a.toLowerCase()),
  );

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-md">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <Users className="h-4 w-4 text-cyan-bright" />
            <span>Share Chat — #{channel.name}</span>
          </DialogTitle>
          <DialogDescription>
            Owner: <strong className="text-bright">{channel.owner}</strong>. Control whether this chat is private, shared with specific analysts, or shared with the entire SOC team.
          </DialogDescription>
        </DialogHeader>

        {!canEdit && (
          <div className="rounded border border-warn/40 bg-warn-bg px-3 py-2 text-xs text-warn-bright">
            {`Only the channel owner (${channel.owner}) can modify sharing settings.`}
          </div>
        )}

        <fieldset className="space-y-2" disabled={!canEdit}>
          <legend className="sr-only">Share scope</legend>
          <label
            className={cn(
              "flex items-start gap-2.5 rounded-md border border-border bg-deep p-2.5",
              canEdit ? "cursor-pointer hover:bg-accent/40" : "opacity-75",
            )}
          >
            <input
              type="radio"
              name="shareScope"
              value="private"
              checked={scope === "private"}
              disabled={!canEdit}
              onChange={() => setScope("private")}
              className="mt-0.5"
            />
            <div className="min-w-0 flex-1">
              <div className="flex items-center gap-1.5 text-xs font-semibold text-bright">
                <Lock className="h-3.5 w-3.5 text-dim" />
                Private (Owner Only)
              </div>
              <div className="text-[0.6875rem] text-muted-foreground">
                Visible only to {channel.owner}.
              </div>
            </div>
          </label>

          <label
            className="flex cursor-pointer items-start gap-2.5 rounded-md border border-border bg-deep p-2.5 hover:bg-accent/40"
          >
            <input
              type="radio"
              name="shareScope"
              value="team"
              checked={scope === "team"}
              disabled={!canEdit}
              onChange={() => setScope("team")}
              className="mt-0.5"
            />
            <div className="min-w-0 flex-1">
              <div className="flex items-center gap-1.5 text-xs font-semibold text-bright">
                <UsersRound className="h-3.5 w-3.5 text-cyan-bright" />
                Entire Team
              </div>
              <div className="text-[0.6875rem] text-muted-foreground">
                All analysts in this workspace can view and collaborate.
              </div>
            </div>
          </label>

          <label
            className="flex cursor-pointer items-start gap-2.5 rounded-md border border-border bg-deep p-2.5 hover:bg-accent/40"
          >
            <input
              type="radio"
              name="shareScope"
              value="users"
              checked={scope === "users"}
              disabled={!canEdit}
              onChange={() => setScope("users")}
              className="mt-0.5"
            />
            <div className="min-w-0 flex-1">
              <div className="flex items-center gap-1.5 text-xs font-semibold text-bright">
                <Users className="h-3.5 w-3.5 text-accent-bright" />
                Specific Individual Users
              </div>
              <div className="text-[0.6875rem] text-muted-foreground">
                Only you and the listed analysts can access this chat.
              </div>
            </div>
          </label>
        </fieldset>

        {scope === "users" && (
          <div className="space-y-2 rounded-md border border-border bg-deep p-3">
            <div className="flex gap-1.5">
              <Input
                aria-label="Add recipient analyst ID"
                value={newAnalyst}
                disabled={!canEdit}
                onChange={(e) => setNewAnalyst(e.target.value)}
                onKeyDown={(e) => {
                  if (isImeComposing(e)) return;
                  if (e.key === "Enter") {
                    e.preventDefault();
                    addRecipient(newAnalyst);
                  }
                }}
                placeholder="Analyst ID (e.g. bob)..."
                className="h-7 text-xs"
              />
              <Button
                type="button"
                size="xs"
                variant="secondary"
                disabled={!canEdit || !newAnalyst.trim()}
                onClick={() => addRecipient(newAnalyst)}
              >
                <Plus className="h-3 w-3" />
                Add
              </Button>
            </div>

            {suggestions.length > 0 && canEdit && (
              <div className="flex flex-wrap items-center gap-1">
                <span className="text-[0.625rem] text-dim">Known:</span>
                {suggestions.slice(0, 8).map((a) => (
                  <button
                    key={a}
                    type="button"
                    onClick={() => addRecipient(a)}
                    className="rounded border border-border bg-card px-1.5 py-0.5 font-mono text-[0.625rem] text-foreground hover:border-accent-brand hover:text-bright"
                  >
                    + {a}
                  </button>
                ))}
              </div>
            )}

            <div className="flex flex-wrap gap-1.5">
              {recipients.length === 0 ? (
                <span className="text-[0.6875rem] text-dim">No recipients added yet.</span>
              ) : (
                recipients.map((r) => (
                  <Badge key={r} variant="cyan" className="gap-1 font-mono text-[0.65625rem]">
                    {r}
                    {canEdit && (
                      <button
                        type="button"
                        aria-label={`Remove ${r}`}
                        onClick={() => removeRecipient(r)}
                        className="inline-flex h-6 w-6 items-center justify-center rounded-full hover:bg-accent hover:text-bright"
                      >
                        <X className="h-3 w-3" aria-hidden="true" />
                      </button>
                    )}
                  </Badge>
                ))
              )}
            </div>
          </div>
        )}

        {error && (
          <div role="alert" className="rounded border border-destructive/60 bg-destructive-bg px-2.5 py-1.5 text-[0.6875rem] text-destructive-bright">
            {error}
          </div>
        )}

        <DialogFooter>
          <Button type="button" variant="ghost" size="sm" onClick={() => onOpenChange(false)}>
            Close
          </Button>
          {canEdit && (
            <Button
              type="button"
              size="sm"
              className="sl-btn-primary"
              disabled={saving}
              onClick={() => void handleSave()}
            >
              {saving ? "Saving..." : "Save Sharing"}
            </Button>
          )}
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
