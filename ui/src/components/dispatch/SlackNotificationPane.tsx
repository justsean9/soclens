import { useEffect, useRef, useState } from "react";
import { Bot, Hash, Lock, RefreshCw, Webhook } from "lucide-react";
import { Badge } from "../ui/badge";
import { Button } from "../ui/button";
import { Checkbox } from "../ui/checkbox";
import { Input } from "../ui/input";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "../ui/select";
import { soclensApi } from "../../ipc/client";
import type { SlackChannelInfo } from "../../types";
import type { NotificationTargetSummary } from "../../types/notifications";

export type SlackDispatchMode = "webhook" | "bot_post" | "bot_war_room";

export interface SlackNotificationPaneProps {
  targets: NotificationTargetSummary[];
  loadingTargets: boolean;
  selectedTargetId: string;
  onSelectTargetId: (id: string) => void;
  hasWebhook: boolean;
  hasBot: boolean;
  defaultMode: "incoming_webhook" | "bot_api";
  dispatchMode: SlackDispatchMode;
  onChangeDispatchMode: (mode: SlackDispatchMode) => void;
  channelId: string;
  onChangeChannelId: (id: string) => void;
  warRoomSlug: string;
  onChangeWarRoomSlug: (slug: string) => void;
  warRoomTopic: string;
  onChangeWarRoomTopic: (topic: string) => void;
  inviteUsersInput: string;
  onChangeInviteUsersInput: (val: string) => void;
  confirmWarRoom: boolean;
  onChangeConfirmWarRoom: (val: boolean) => void;
}

export function SlackNotificationPane({
  targets,
  loadingTargets,
  selectedTargetId,
  onSelectTargetId,
  hasWebhook,
  hasBot,
  defaultMode,
  dispatchMode,
  onChangeDispatchMode,
  channelId,
  onChangeChannelId,
  warRoomSlug,
  onChangeWarRoomSlug,
  warRoomTopic,
  onChangeWarRoomTopic,
  inviteUsersInput,
  onChangeInviteUsersInput,
  confirmWarRoom,
  onChangeConfirmWarRoom,
}: SlackNotificationPaneProps) {
  const [channels, setChannels] = useState<SlackChannelInfo[]>([]);
  const [loadingChannels, setLoadingChannels] = useState(false);
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  async function fetchChannels() {
    if (!hasBot) return;
    setLoadingChannels(true);
    try {
      const res = await soclensApi.listSlackChannels();
      if (!mountedRef.current) return;
      const list = Array.isArray(res?.channels) ? res.channels : [];
      setChannels(list);
      if (list.length > 0 && !channelId) onChangeChannelId(list[0].id);
    } catch {
      /* handled by parent */
    } finally {
      if (mountedRef.current) setLoadingChannels(false);
    }
  }

  useEffect(() => {
    if (hasBot && dispatchMode === "bot_post" && channels.length === 0) {
      void fetchChannels();
    }
  }, [hasBot, dispatchMode]);

  const showModeSwitcher = hasBot || (hasWebhook && hasBot);

  return (
    <div className="space-y-2.5" data-testid="slack-notification-pane">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-1.5">
          {hasWebhook && (
            <Badge variant={dispatchMode === "webhook" ? "ok" : "secondary"} className="text-[0.625rem]">
              <Webhook className="mr-1 h-3 w-3" />
              Incoming Webhook {defaultMode === "incoming_webhook" ? "(Default)" : ""}
            </Badge>
          )}
          {hasBot && (
            <Badge variant={dispatchMode !== "webhook" ? "cyan" : "secondary"} className="text-[0.625rem]">
              <Bot className="mr-1 h-3 w-3" />
              Slack Bot API {defaultMode === "bot_api" ? "(Default)" : "(Alt)"}
            </Badge>
          )}
          {!hasWebhook && !hasBot && (
            <Badge variant="meta" className="text-[0.625rem]">
              Webhook / Bot (Configure in Settings)
            </Badge>
          )}
        </div>

        {showModeSwitcher && (
          <div className="flex flex-wrap items-center gap-1">
            {(hasWebhook || !hasBot) && (
              <Button
                type="button"
                size="xs"
                aria-pressed={dispatchMode === "webhook"}
                variant={dispatchMode === "webhook" ? "default" : "outline"}
                onClick={() => onChangeDispatchMode("webhook")}
              >
                <Webhook className="h-3 w-3" />
                Webhook
              </Button>
            )}
            {hasBot && (
              <>
                <Button
                  type="button"
                  size="xs"
                  aria-pressed={dispatchMode === "bot_post"}
                  variant={dispatchMode === "bot_post" ? "default" : "outline"}
                  onClick={() => onChangeDispatchMode("bot_post")}
                >
                  <Hash className="h-3 w-3" />
                  Bot: Channel
                </Button>
                <Button
                  type="button"
                  size="xs"
                  aria-pressed={dispatchMode === "bot_war_room"}
                  variant={dispatchMode === "bot_war_room" ? "default" : "outline"}
                  onClick={() => onChangeDispatchMode("bot_war_room")}
                >
                  <Lock className="h-3 w-3" />
                  War Room
                </Button>
              </>
            )}
          </div>
        )}
      </div>

      {dispatchMode === "webhook" && (
        <div className="space-y-1 text-xs">
          <span className="block font-medium text-muted-foreground">Webhook Target Profile</span>
          <Select
            value={selectedTargetId || "__default__"}
            onValueChange={(v) => onSelectTargetId(v === "__default__" ? "" : v)}
          >
            <SelectTrigger aria-label="Slack Target Profile">
              <SelectValue placeholder={loadingTargets ? "Loading..." : "Primary Webhook"} />
            </SelectTrigger>
            <SelectContent>
              {targets.length === 0 ? (
                <SelectItem value="__default__">Primary / Default Webhook</SelectItem>
              ) : (
                targets.map((t) => (
                  <SelectItem key={`${t.id}-${t.name}`} value={t.id}>
                    {t.name || t.id}
                  </SelectItem>
                ))
              )}
            </SelectContent>
          </Select>
        </div>
      )}

      {dispatchMode === "bot_post" && hasBot && (
        <div className="flex items-end gap-2">
          <label className="flex-1 space-y-1 text-xs">
            <span className="font-medium text-muted-foreground">Target Slack Channel</span>
            <select
              aria-label="Slack Target Channel"
              value={channelId}
              onChange={(e) => onChangeChannelId(e.target.value)}
              disabled={loadingChannels}
              className="h-8 w-full rounded-md border border-input bg-deep px-2.5 text-xs text-foreground"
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
            aria-label="Refresh Slack channels"
            disabled={loadingChannels}
            onClick={() => void fetchChannels()}
            title="Refresh Slack channels"
          >
            <RefreshCw className={loadingChannels ? "h-3.5 w-3.5 animate-spin" : "h-3.5 w-3.5"} />
          </Button>
        </div>
      )}

      {dispatchMode === "bot_war_room" && hasBot && (
        <div className="space-y-2 rounded-md border border-border/60 bg-deep/50 p-2.5">
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
            <label className="space-y-1 text-xs">
              <span className="font-medium text-muted-foreground">War Room Channel Slug</span>
              <Input
                aria-label="Slack War Room Slug"
                className="font-mono"
                value={warRoomSlug}
                onChange={(e) => onChangeWarRoomSlug(e.target.value)}
                placeholder="inc-es-notable-4821"
              />
            </label>
            <label className="space-y-1 text-xs">
              <span className="font-medium text-muted-foreground">Invite User IDs (optional)</span>
              <Input
                aria-label="Slack Invite User IDs"
                className="font-mono"
                value={inviteUsersInput}
                onChange={(e) => onChangeInviteUsersInput(e.target.value)}
                placeholder="U01SOCLEAD, U02IRENG"
              />
            </label>
          </div>
          <label className="block space-y-1 text-xs">
            <span className="font-medium text-muted-foreground">Channel Topic</span>
            <Input
              aria-label="Slack War Room Topic"
              value={warRoomTopic}
              onChange={(e) => onChangeWarRoomTopic(e.target.value)}
            />
          </label>
          <label className="flex cursor-pointer items-start gap-2 rounded border border-warn/50 bg-warn-bg/30 p-2 text-[0.6875rem] text-warn-bright">
            <Checkbox
              checked={confirmWarRoom}
              onChange={(e) => onChangeConfirmWarRoom(e.target.checked)}
              className="mt-0.5"
            />
            <span>
              I confirm creating a new private Slack war room channel (#{warRoomSlug || "inc-alert"}).
            </span>
          </label>
        </div>
      )}
    </div>
  );
}
