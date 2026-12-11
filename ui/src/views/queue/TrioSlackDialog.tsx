import { useEffect, useState } from "react";
import { Hash, Loader2, Lock, RefreshCw } from "lucide-react";
import { Button } from "../../components/ui/button";
import { Checkbox } from "../../components/ui/checkbox";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "../../components/ui/dialog";
import { Input } from "../../components/ui/input";
import { Textarea } from "../../components/ui/textarea";
import { soclensApi } from "../../ipc/client";
import type { AlertQueueItem, SlackChannelInfo, SlackEscalateResult } from "../../types";
import {
  buildDefaultEscalationSummary,
  TRIO_SELECT_CLS,
  type TrioDialogSharedProps,
} from "./TrioSnowXmDialogs";

function buildWarRoomSlug(alert: AlertQueueItem): string {
  const clean = `inc-${alert.external_id || alert.id}`
    .toLowerCase()
    .replace(/[^a-z0-9-_]+/g, "-")
    .replace(/^-+|-+$/g, "");
  return (clean || "inc-soc-alert").slice(0, 80);
}

export function SlackEscalationDialog({
  open,
  alert,
  closeoutNote,
  onOpenChange,
  onAppendNote,
  onEscalated,
}: TrioDialogSharedProps) {
  const [mode, setMode] = useState<"post_alert" | "create_war_room">("post_alert");
  const [channels, setChannels] = useState<SlackChannelInfo[]>([]);
  const [loadingChannels, setLoadingChannels] = useState(false);
  const [channelId, setChannelId] = useState("");
  const [warRoomSlug, setWarRoomSlug] = useState("");
  const [topic, setTopic] = useState("");
  const [inviteUsersInput, setInviteUsersInput] = useState("");
  const [summary, setSummary] = useState("");
  const [confirmWarRoom, setConfirmWarRoom] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState("");
  const [result, setResult] = useState<SlackEscalateResult | null>(null);

  async function fetchChannels() {
    setLoadingChannels(true);
    setError("");
    try {
      const res = await soclensApi.listSlackChannels();
      const list = Array.isArray(res?.channels) ? res.channels : [];
      setChannels(list);
      if (list.length > 0) setChannelId((prev) => prev || list[0].id);
      if (res && !res.ok && res.message) setError(res.message);
    } catch (err) {
      setError(String(err));
    } finally {
      setLoadingChannels(false);
    }
  }

  useEffect(() => {
    if (!open) return;
    setMode("post_alert");
    setWarRoomSlug(buildWarRoomSlug(alert));
    setTopic(`${alert.external_id} | ${alert.title}`.slice(0, 200));
    setInviteUsersInput("");
    setSummary(buildDefaultEscalationSummary(alert, closeoutNote));
    setConfirmWarRoom(false);
    setError("");
    setResult(null);
    void fetchChannels();
  }, [open, alert.id]);

  async function handleSubmit() {
    if (!summary.trim()) return;
    if (mode === "create_war_room" && !confirmWarRoom) return;
    setSubmitting(true);
    setError("");
    try {
      const inviteUsers = inviteUsersInput
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);
      const res = await soclensApi.slackEscalateOrWarRoom({
        alertId: alert.id,
        mode,
        channelId: mode === "post_alert" ? channelId || undefined : undefined,
        warRoomSlug: mode === "create_war_room" ? warRoomSlug.trim() || undefined : undefined,
        topic: mode === "create_war_room" ? topic.trim() || undefined : undefined,
        inviteUsers: mode === "create_war_room" && inviteUsers.length > 0 ? inviteUsers : undefined,
        summary: summary.trim(),
        confirmed: mode === "create_war_room" ? true : undefined,
      });
      if (!res || !res.ok) {
        setError(res?.message || "Slack escalation failed.");
        return;
      }
      setResult(res);
      onEscalated?.(
        `Slack ${mode === "create_war_room" ? "war room" : "alert"} #${res.channel_name} ready.`,
      );
    } catch (err) {
      setError(String(err));
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-lg">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <Hash className="h-4 w-4 text-accent-bright" />
            <span>Slack Escalate / War Room</span>
          </DialogTitle>
          <DialogDescription>
            Post a Block Kit alert card to a Slack channel or spin up a private incident war room.
          </DialogDescription>
        </DialogHeader>

        <div className="space-y-3">
          <div className="flex items-center gap-2">
            <Button
              type="button"
              size="xs"
              variant={mode === "post_alert" ? "default" : "outline"}
              onClick={() => {
                setMode("post_alert");
                setError("");
              }}
            >
              Post Alert to Channel
            </Button>
            <Button
              type="button"
              size="xs"
              variant={mode === "create_war_room" ? "default" : "outline"}
              onClick={() => {
                setMode("create_war_room");
                setConfirmWarRoom(false);
                setError("");
              }}
            >
              Create War Room
            </Button>
          </div>

          {mode === "post_alert" ? (
            <div className="flex items-end gap-2">
              <label className="flex-1 space-y-1">
                <span className="text-[11px] font-semibold text-muted-foreground">Target Slack Channel</span>
                <select
                  aria-label="Slack Target Channel"
                  value={channelId}
                  onChange={(e) => setChannelId(e.target.value)}
                  className={TRIO_SELECT_CLS}
                  disabled={loadingChannels}
                >
                  {channels.length === 0 ? (
                    <option value="">
                      {loadingChannels ? "Loading channels..." : "Default configured channel"}
                    </option>
                  ) : (
                    channels.map((ch) => (
                      <option key={ch.id} value={ch.id}>
                        #{ch.name} {ch.is_private ? "(private)" : "(public)"}
                      </option>
                    ))
                  )}
                </select>
              </label>
              <Button
                type="button"
                size="sm"
                variant="outline"
                disabled={loadingChannels}
                onClick={() => void fetchChannels()}
              >
                <RefreshCw className={loadingChannels ? "h-3.5 w-3.5 animate-spin" : "h-3.5 w-3.5"} />
              </Button>
            </div>
          ) : (
            <div className="space-y-2">
              <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                <label className="space-y-1">
                  <span className="text-[11px] font-semibold text-muted-foreground">
                    War Room Channel Slug
                  </span>
                  <Input
                    aria-label="Slack War Room Slug"
                    className="font-mono"
                    value={warRoomSlug}
                    onChange={(e) => setWarRoomSlug(e.target.value)}
                    placeholder="inc-es-notable-4821"
                  />
                </label>
                <label className="space-y-1">
                  <span className="text-[11px] font-semibold text-muted-foreground">
                    Invite User IDs (optional)
                  </span>
                  <Input
                    aria-label="Slack Invite User IDs"
                    className="font-mono"
                    value={inviteUsersInput}
                    onChange={(e) => setInviteUsersInput(e.target.value)}
                    placeholder="U01SOCLEAD, U02IRENG"
                  />
                </label>
              </div>
              <label className="block space-y-1">
                <span className="text-[11px] font-semibold text-muted-foreground">Channel Topic</span>
                <Input
                  aria-label="Slack War Room Topic"
                  value={topic}
                  onChange={(e) => setTopic(e.target.value)}
                />
              </label>
              <div className="rounded-md border border-warn/60 bg-warn-bg/35 p-2.5 text-[11.5px] text-warn-bright">
                <label className="flex cursor-pointer items-start gap-2">
                  <Checkbox
                    checked={confirmWarRoom}
                    onChange={(e) => setConfirmWarRoom(e.target.checked)}
                    className="mt-0.5"
                  />
                  <span>
                    <Lock className="mr-1 inline h-3.5 w-3.5" />
                    I confirm creating a new private Slack war room channel (#{warRoomSlug || "inc-alert"}).
                  </span>
                </label>
              </div>
            </div>
          )}

          <label className="block space-y-1">
            <span className="text-[11px] font-semibold text-muted-foreground">
              Block Kit Briefing Summary
            </span>
            <Textarea
              aria-label="Slack Escalation Summary"
              rows={3}
              value={summary}
              onChange={(e) => setSummary(e.target.value)}
            />
          </label>

          {error && (
            <div role="alert" className="rounded border border-destructive/60 bg-destructive-bg px-2.5 py-1.5 text-xs text-destructive-bright">
              {error}
            </div>
          )}

          {result && (
            <div role="status" className="space-y-1 rounded border border-ok/50 bg-ok-bg/40 p-2.5 text-xs text-ok-bright">
              <div className="flex items-center justify-between gap-2">
                <span className="font-semibold">
                  Slack Channel: <code className="font-mono text-bright">#{result.channel_name}</code>
                </span>
                {onAppendNote && (
                  <Button
                    type="button"
                    size="xs"
                    variant="outline"
                    onClick={() =>
                      onAppendNote(
                        `Slack ${mode === "create_war_room" ? "war room" : "escalation"} posted in #${result.channel_name} (${result.channel_id}).`,
                      )
                    }
                  >
                    Append to Closeout Note
                  </Button>
                )}
              </div>
              <div className="text-[11px] text-foreground">{result.message}</div>
            </div>
          )}
        </div>

        <DialogFooter>
          <Button type="button" variant="ghost" size="sm" onClick={() => onOpenChange(false)}>
            Cancel
          </Button>
          <Button
            type="button"
            variant="default"
            size="sm"
            disabled={submitting || !summary.trim() || (mode === "create_war_room" && !confirmWarRoom)}
            onClick={() => void handleSubmit()}
          >
            {submitting ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Hash className="h-3.5 w-3.5" />}
            {submitting
              ? "Sending..."
              : mode === "create_war_room"
                ? "Confirm & Create War Room"
                : "Post Block Kit Alert"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
