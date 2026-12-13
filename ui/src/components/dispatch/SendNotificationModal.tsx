import { useEffect, useMemo, useRef, useState } from "react";
import { BellRing, CheckCircle2, Loader2, Send, ShieldAlert, Webhook } from "lucide-react";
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
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "../ui/select";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "../ui/tabs";
import { Textarea } from "../ui/textarea";
import { soclensApi } from "../../ipc/client";
import { notificationsApi } from "../../ipc/notificationsApi";
import {
  getEnabledNotificationPlatforms,
  resolveEnabledIntegrationSet,
  resolveSlackRuntimeCapabilities,
} from "../../lib/integrationCapabilities";
import type { AlertQueueItem, ConnectorSettings } from "../../types";
import type {
  NotificationTargetSummary,
  WebhookTargetSummary,
  XMattersRecipientItem,
} from "../../types/notifications";
import { SlackNotificationPane, type SlackDispatchMode } from "./SlackNotificationPane";
import { XMattersNotificationPane } from "./XMattersNotificationPane";

export type NotificationPlatformTab = "slack" | "teams" | "xmatters" | "webhook";

const PLATFORM_LABELS: Record<NotificationPlatformTab, string> = {
  teams: "Microsoft Teams",
  slack: "Slack",
  xmatters: "xMatters",
  webhook: "Webhook",
};

const ALL_NOTIFICATION_TABS: readonly NotificationPlatformTab[] = ["teams", "slack", "xmatters", "webhook"];

export interface DispatchContextSeed {
  eventKey: string;
  source: string;
  tenant: string;
  severity: string;
  status: string;
  verdict: string;
  title: string;
  summary: string;
  entities: string[];
  analyst?: string;
}

export interface SendNotificationModalProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  seed: DispatchContextSeed;
  initialPlatform?: NotificationPlatformTab;
  killSwitchEngaged?: boolean;
  enabledIntegrations?: readonly string[];
  configuredSecrets?: readonly string[];
  settings?: ConnectorSettings;
  alert?: AlertQueueItem;
  onDispatched?: (summary: string) => void;
}

export function SendNotificationModal({
  open,
  onOpenChange,
  seed,
  initialPlatform = "teams",
  killSwitchEngaged = false,
  enabledIntegrations,
  configuredSecrets,
  settings,
  onDispatched,
}: SendNotificationModalProps) {
  const visiblePlatforms = useMemo(() => {
    if (enabledIntegrations === undefined) return [...ALL_NOTIFICATION_TABS];
    const enabledSet = resolveEnabledIntegrationSet(enabledIntegrations, settings);
    return getEnabledNotificationPlatforms(enabledSet);
  }, [enabledIntegrations, settings]);

  const resolvedInitialPlatform: NotificationPlatformTab = visiblePlatforms.includes(initialPlatform)
    ? initialPlatform
    : (visiblePlatforms[0] ?? initialPlatform);

  const [platform, setPlatform] = useState<NotificationPlatformTab>(resolvedInitialPlatform);
  const [title, setTitle] = useState(seed.title);
  const [severity, setSeverity] = useState(seed.severity || "high");
  const [summary, setSummary] = useState(seed.summary);
  const [entitiesRaw, setEntitiesRaw] = useState(seed.entities.join(", "));
  const [confirmed, setConfirmed] = useState(false);

  const [targets, setTargets] = useState<NotificationTargetSummary[]>([]);
  const [webhookTargets, setWebhookTargets] = useState<WebhookTargetSummary[]>([]);
  const [xmRecipients, setXmRecipients] = useState<XMattersRecipientItem[]>([]);

  const [selectedTargetId, setSelectedTargetId] = useState<string>("");
  const [slackDispatchMode, setSlackDispatchMode] = useState<SlackDispatchMode>("webhook");
  const [slackChannelId, setSlackChannelId] = useState<string>("");
  const [warRoomSlug, setWarRoomSlug] = useState<string>("");
  const [warRoomTopic, setWarRoomTopic] = useState<string>("");
  const [inviteUsersInput, setInviteUsersInput] = useState<string>("");
  const [confirmWarRoom, setConfirmWarRoom] = useState(false);
  const [xmTarget, setXmTarget] = useState<string>("");
  const [xmCreateIncident, setXmCreateIncident] = useState(false);
  const [loadingTargets, setLoadingTargets] = useState(false);
  const [sending, setSending] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [resultMsg, setResultMsg] = useState<string | null>(null);
  const wasOpenRef = useRef(false);

  const slackCaps = useMemo(
    () => resolveSlackRuntimeCapabilities(settings, configuredSecrets, targets),
    [settings, configuredSecrets, targets],
  );

  useEffect(() => {
    const justOpened = open && !wasOpenRef.current;
    wasOpenRef.current = open;
    if (!open || !justOpened) return;
    let cancelled = false;
    setPlatform(resolvedInitialPlatform);
    setTitle(seed.title);
    setSeverity(seed.severity || "high");
    setSummary(seed.summary);
    setEntitiesRaw(seed.entities.join(", "));
    setConfirmed(false);
    setConfirmWarRoom(false);
    const slugBase = `inc-${seed.eventKey || "alert"}`
      .toLowerCase()
      .replace(/[^a-z0-9-_]+/g, "-")
      .replace(/^-+|-+$/g, "")
      .slice(0, 80);
    setWarRoomSlug(slugBase || "inc-soc-alert");
    setWarRoomTopic(`${seed.eventKey} | ${seed.title}`.slice(0, 200));
    setInviteUsersInput("");
    setError(null);
    setResultMsg(null);

    setLoadingTargets(true);
    void Promise.allSettled([
      notificationsApi.listNotificationTargets(),
      notificationsApi.listWebhookTargets(),
      notificationsApi.listXMattersRecipients(),
    ])
      .then(([ntRes, whRes, xmRes]) => {
        if (cancelled) return;
        if (ntRes.status === "fulfilled") {
          const list = ntRes.value.targets ?? [];
          setTargets(list);
          const caps = resolveSlackRuntimeCapabilities(settings, configuredSecrets, list);
          setSlackDispatchMode(caps.mode === "bot_api" ? "bot_post" : "webhook");
        }
        if (whRes.status === "fulfilled") {
          setWebhookTargets(whRes.value ?? []);
        }
        if (xmRes.status === "fulfilled") {
          const recs = xmRes.value.recipients ?? [];
          setXmRecipients(recs);
          if (recs[0] && !xmTarget) setXmTarget(recs[0].target_name);
        }
      })
      .finally(() => {
        if (!cancelled) setLoadingTargets(false);
      });
    return () => {
      cancelled = true;
    };
  }, [open, resolvedInitialPlatform, seed.eventKey, seed.title, seed.severity, seed.summary]);

  const filteredTargets = useMemo(() => {
    if (platform === "slack" || platform === "teams") {
      return targets.filter((t) => t.platform === platform && t.enabled);
    }
    if (platform === "webhook") {
      return webhookTargets.filter((w) => w.enabled);
    }
    return [];
  }, [platform, targets, webhookTargets]);

  useEffect(() => {
    if (platform === "slack" || platform === "teams") {
      const first = targets.find((t) => t.platform === platform && t.enabled);
      setSelectedTargetId(first?.id ?? "");
    } else if (platform === "webhook") {
      const first = webhookTargets.find((w) => w.enabled);
      setSelectedTargetId(first?.id ?? "");
    }
  }, [platform, targets, webhookTargets]);

  const parsedEntities = useMemo(
    () =>
      entitiesRaw
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean)
        .slice(0, 20),
    [entitiesRaw],
  );

  async function handleSend() {
    if (!confirmed) return;
    setSending(true);
    setError(null);
    setResultMsg(null);
    try {
      if (platform === "slack") {
        if (slackDispatchMode === "bot_war_room") {
          if (!confirmWarRoom) {
            throw new Error("Confirm creating the private Slack war room channel first.");
          }
          const inviteUsers = inviteUsersInput
            .split(",")
            .map((s) => s.trim())
            .filter(Boolean);
          const res = await soclensApi.slackEscalateOrWarRoom({
            alertId: seed.eventKey,
            mode: "create_war_room",
            warRoomSlug: warRoomSlug.trim() || undefined,
            topic: warRoomTopic.trim() || undefined,
            inviteUsers: inviteUsers.length > 0 ? inviteUsers : undefined,
            summary: summary.trim(),
            confirmed: true,
          });
          if (!res?.ok) throw new Error(res?.message || "Slack war room creation failed.");
          const msg = res.message || `Slack war room #${res.channel_name} ready.`;
          setResultMsg(msg);
          onDispatched?.(msg);
        } else {
          const useWebhook = slackDispatchMode === "webhook";
          const res = await notificationsApi.sendSlackNotification(
            {
              target_id: selectedTargetId || null,
              channel_id: useWebhook ? null : slackChannelId.trim() || null,
              prefer_webhook: useWebhook,
              title: title.trim(),
              severity,
              source: seed.source,
              tenant: seed.tenant,
              status: seed.status,
              verdict: seed.verdict,
              summary: summary.trim(),
              entities: parsedEntities,
            },
            true,
          );
          if (!res.ok) throw new Error(res.message || "Slack delivery failed.");
          const msg = res.message || `Slack delivered (${res.status_code}).`;
          setResultMsg(msg);
          onDispatched?.(msg);
        }
      } else if (platform === "teams") {
        const res = await notificationsApi.sendTeamsNotification(
          {
            target_id: selectedTargetId || null,
            title: title.trim(),
            severity,
            source: seed.source,
            tenant: seed.tenant,
            status: seed.status,
            verdict: seed.verdict,
            summary: summary.trim(),
            entities: parsedEntities,
          },
          true,
        );
        const msg = res.message || `Teams Adaptive Card delivered (${res.status_code}).`;
        setResultMsg(msg);
        onDispatched?.(msg);
      } else if (platform === "xmatters") {
        const res = await soclensApi.pageOnCallXMatters({
          alertId: seed.eventKey,
          targetGroup: xmTarget.trim() || "soc-tier2-oncall",
          priority: severity,
          summary: `${title.trim()} — ${summary.trim()}`,
          createIncident: xmCreateIncident,
          confirmed: true,
        });
        const msg = res.message || `xMatters paged ${xmTarget || "on-call"}.`;
        setResultMsg(msg);
        onDispatched?.(msg);
      } else {
        if (!selectedTargetId) {
          throw new Error("Select an enabled outbound webhook target first.");
        }
        const res = await notificationsApi.sendWebhookNotification({
          targetId: selectedTargetId,
          context: {
            event_key: seed.eventKey,
            source: seed.source,
            tenant: seed.tenant,
            severity,
            title: title.trim(),
            entities: parsedEntities,
            summary: summary.trim(),
            analyst: seed.analyst || "analyst",
            deep_link: "",
            recipients: [],
            verdict: seed.verdict || null,
          },
          confirmed: true,
        });
        const msg = res.detail || `Webhook ${res.target_name} delivered (${res.status_code}).`;
        setResultMsg(msg);
        onDispatched?.(msg);
      }
    } catch (err) {
      setError(String(err));
    } finally {
      setSending(false);
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="flex max-h-[90vh] max-w-2xl flex-col overflow-hidden" data-testid="send-notification-modal">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2 text-sm">
            <Send className="h-4 w-4 text-accent-bright" aria-hidden="true" />
            <span>Send Outbound Notification</span>
            <Badge variant="meta" className="font-mono text-[0.625rem]">
              One-Way · Redacted
            </Badge>
          </DialogTitle>
          <DialogDescription className="text-xs">
            Dispatch a redacted alert or hunt summary to Slack, Microsoft Teams, xMatters, or a
            configured webhook target. All payloads are scrubbed before egress.
          </DialogDescription>
        </DialogHeader>

        {killSwitchEngaged && (
          <div className="flex items-center gap-2 rounded-md border border-warn/40 bg-warn/10 px-3 py-2 text-xs text-warn-bright">
            <ShieldAlert className="h-4 w-4 shrink-0" aria-hidden="true" />
            <span>
              Global AI Kill Switch is active: policy-gated auto-routing is paused, but explicit
              human-confirmed dispatch remains available.
            </span>
          </div>
        )}

        {visiblePlatforms.length === 0 ? (
          <div role="status" className="rounded-md border border-border bg-deep p-3 text-xs text-muted-foreground">
            No outbound notification integrations are currently enabled. Configure Teams, Slack,
            xMatters, or Webhook targets in Settings.
          </div>
        ) : (
          <Tabs
            value={platform}
            onValueChange={(v) => {
              setPlatform(v as NotificationPlatformTab);
              setError(null);
              setResultMsg(null);
            }}
            className="flex min-h-0 flex-1 flex-col overflow-hidden"
          >
            <TabsList
              className="grid w-full shrink-0"
              style={{ gridTemplateColumns: `repeat(${visiblePlatforms.length}, minmax(0, 1fr))` }}
            >
              {visiblePlatforms.map((tab) => (
                <TabsTrigger key={tab} value={tab} data-testid={`notify-tab-${tab}`}>
                  {PLATFORM_LABELS[tab]}
                </TabsTrigger>
              ))}
            </TabsList>

            <TabsContent value={platform} className="mt-2 min-h-0 flex-1 space-y-3 overflow-y-auto py-1 pr-1">
              {platform === "slack" && (
                <SlackNotificationPane
                  targets={filteredTargets as NotificationTargetSummary[]}
                  loadingTargets={loadingTargets}
                  selectedTargetId={selectedTargetId}
                  onSelectTargetId={setSelectedTargetId}
                  hasWebhook={slackCaps.hasWebhook}
                  hasBot={slackCaps.hasBot}
                  defaultMode={slackCaps.mode}
                  dispatchMode={slackDispatchMode}
                  onChangeDispatchMode={setSlackDispatchMode}
                  channelId={slackChannelId}
                  onChangeChannelId={setSlackChannelId}
                  warRoomSlug={warRoomSlug}
                  onChangeWarRoomSlug={setWarRoomSlug}
                  warRoomTopic={warRoomTopic}
                  onChangeWarRoomTopic={setWarRoomTopic}
                  inviteUsersInput={inviteUsersInput}
                  onChangeInviteUsersInput={setInviteUsersInput}
                  confirmWarRoom={confirmWarRoom}
                  onChangeConfirmWarRoom={setConfirmWarRoom}
                />
              )}

              {(platform === "teams" || platform === "webhook") && (
                <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                  <div className="space-y-1 text-xs">
                    <span className="block font-medium text-muted-foreground">Target Profile</span>
                    <Select
                      value={selectedTargetId || "__default__"}
                      onValueChange={(v) => setSelectedTargetId(v === "__default__" ? "" : v)}
                    >
                      <SelectTrigger aria-label="Notification Target">
                        <SelectValue placeholder={loadingTargets ? "Loading..." : "Default target"} />
                      </SelectTrigger>
                      <SelectContent>
                        {filteredTargets.length === 0 ? (
                          <SelectItem value="__default__">Primary / Default Target</SelectItem>
                        ) : (
                          filteredTargets.map((t) => (
                            <SelectItem key={`${t.id}-${t.name}`} value={t.id}>
                              {t.name || t.id}
                            </SelectItem>
                          ))
                        )}
                      </SelectContent>
                    </Select>
                  </div>

                  {platform === "webhook" && (
                    <div className="flex items-end pb-1.5 text-[0.6875rem] text-muted-foreground">
                      <Webhook className="mr-1.5 h-3.5 w-3.5 text-cyan-bright" aria-hidden="true" />
                      <span>SSRF-guarded · HMAC-SHA256 supported</span>
                    </div>
                  )}
                </div>
              )}

              {platform === "xmatters" && (
                <XMattersNotificationPane
                  xmTarget={xmTarget}
                  onChangeXmTarget={setXmTarget}
                  xmRecipients={xmRecipients}
                  createIncident={xmCreateIncident}
                  onChangeCreateIncident={setXmCreateIncident}
                />
              )}

              <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
                <label className="space-y-1 text-xs sm:col-span-2">
                  <span className="font-medium text-muted-foreground">Notification Title</span>
                  <Input value={title} onChange={(e) => setTitle(e.target.value)} />
                </label>
                <div className="space-y-1 text-xs">
                  <span className="block font-medium text-muted-foreground">Severity</span>
                  <Select value={severity} onValueChange={setSeverity}>
                    <SelectTrigger aria-label="Notification Severity">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="critical">Critical</SelectItem>
                      <SelectItem value="high">High</SelectItem>
                      <SelectItem value="medium">Medium</SelectItem>
                      <SelectItem value="low">Low</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
              </div>

              <label className="block space-y-1 text-xs">
                <span className="font-medium text-muted-foreground">Summary (Redacted on Egress)</span>
                <Textarea
                  rows={4}
                  value={summary}
                  onChange={(e) => setSummary(e.target.value)}
                  placeholder="Concise triage or threat hunt summary..."
                />
              </label>

              <label className="block space-y-1 text-xs">
                <span className="font-medium text-muted-foreground">
                  Entities / IOCs (comma-separated)
                </span>
                <Input
                  value={entitiesRaw}
                  onChange={(e) => setEntitiesRaw(e.target.value)}
                  placeholder="192.0.2.55, win-wks-042.contoso.example"
                />
              </label>

              <label className="flex items-start gap-2 rounded-md border border-border/60 bg-surface p-2.5 text-xs">
                <Checkbox
                  checked={confirmed}
                  onChange={(e) => setConfirmed(e.target.checked)}
                  data-testid="confirm-send-notification"
                />
                <span>
                  I have reviewed the recipient, severity, and summary, and confirm sending this one-way
                  outbound notification.
                </span>
              </label>

              {error && (
                <div role="alert" className="rounded-md border border-destructive/40 bg-destructive-bg/30 px-3 py-2 text-xs text-destructive-bright">
                  {error}
                </div>
              )}
              {resultMsg && (
                <div role="status" className="flex items-center gap-2 rounded-md border border-ok/40 bg-ok-bg/30 px-3 py-2 text-xs text-ok-bright">
                  <CheckCircle2 className="h-4 w-4 shrink-0" aria-hidden="true" />
                  <span>{resultMsg}</span>
                </div>
              )}
            </TabsContent>
          </Tabs>
        )}

        <DialogFooter>
          <Button type="button" variant="outline" size="sm" onClick={() => onOpenChange(false)}>
            Close
          </Button>
          <Button
            type="button"
            size="sm"
            disabled={
              visiblePlatforms.length === 0 ||
              !confirmed ||
              sending ||
              !title.trim() ||
              !summary.trim() ||
              (platform === "slack" && slackDispatchMode === "bot_war_room" && !confirmWarRoom)
            }
            onClick={() => void handleSend()}
            data-testid="submit-send-notification"
          >
            {sending ? (
              <Loader2 className="mr-1.5 h-3.5 w-3.5 animate-spin" />
            ) : (
              <BellRing className="mr-1.5 h-3.5 w-3.5" />
            )}
            <span>Send Notification</span>
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
