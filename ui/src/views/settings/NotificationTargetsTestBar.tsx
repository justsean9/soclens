import { useEffect, useState } from "react";
import { CheckCircle2, Send } from "lucide-react";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Card } from "../../components/ui/card";
import { notificationsApi } from "../../ipc/notificationsApi";
import type { NotificationTargetSummary, XMattersRecipientItem } from "../../types/notifications";

export interface NotificationTargetsTestBarProps {
  platform: "slack" | "teams" | "xmatters";
}

export function NotificationTargetsTestBar({ platform }: NotificationTargetsTestBarProps) {
  const [targets, setTargets] = useState<NotificationTargetSummary[]>([]);
  const [xmRecipients, setXmRecipients] = useState<XMattersRecipientItem[]>([]);
  const [testing, setTesting] = useState(false);
  const [result, setResult] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);

  useEffect(() => {
    setResult(null);
    setErr(null);
    if (platform === "xmatters") {
      void notificationsApi
        .listXMattersRecipients()
        .then((res) => setXmRecipients(res.recipients ?? []))
        .catch(() => {});
    } else {
      void notificationsApi
        .listNotificationTargets()
        .then((res) => setTargets((res.targets ?? []).filter((t) => t.platform === platform)))
        .catch(() => {});
    }
  }, [platform]);

  async function handleSendTest() {
    setTesting(true);
    setResult(null);
    setErr(null);
    try {
      if (platform === "xmatters") {
        const res = await notificationsApi.listXMattersRecipients();
        setXmRecipients(res.recipients ?? []);
        setResult(`Loaded ${res.recipients.length} xMatters recipient(s): ${res.message}`);
      } else {
        const res = await notificationsApi.sendTestNotification({
          platform,
          targetId: targets[0]?.id,
          confirmed: true,
        });
        setResult(res.message || `Test ${platform} notification delivered (${res.status_code}).`);
      }
    } catch (e) {
      setErr(String(e));
    } finally {
      setTesting(false);
    }
  }

  return (
    <Card className="space-y-2 p-3.5" data-testid={`notification-test-bar-${platform}`}>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-1.5">
          <span className="text-xs font-semibold text-bright">
            {platform === "teams"
              ? "Microsoft Teams Outbound Targets"
              : platform === "slack"
                ? "Slack Outbound Targets"
                : "xMatters Hydrated Roster"}
          </span>
          {platform !== "xmatters"
            ? targets.map((t) => {
                const modeLabel =
                  platform === "slack"
                    ? t.delivery_mode === "bot_api"
                      ? t.has_webhook
                        ? "Bot API · Webhook alt"
                        : "Bot API"
                      : t.has_bot_token
                        ? "Incoming Webhook · Bot alt"
                        : "Incoming Webhook"
                    : t.delivery_mode;
                return (
                  <Badge key={`${t.id}-${t.name}`} variant={t.configured ? "ok" : "meta"} className="text-[0.625rem]">
                    {t.name || t.id} ({modeLabel})
                  </Badge>
                );
              })
            : xmRecipients.slice(0, 4).map((r) => (
                <Badge key={r.id} variant="cyan" className="text-[0.625rem]">
                  {r.target_name}
                </Badge>
              ))}
        </div>
        <Button
          type="button"
          size="xs"
          variant="outline"
          disabled={testing}
          onClick={() => void handleSendTest()}
          data-testid={`send-test-${platform}`}
        >
          <Send className="mr-1 h-3 w-3" />
          <span>
            {testing
              ? "Testing..."
              : platform === "xmatters"
                ? "Test & Hydrate Roster"
                : "Send Test Notification"}
          </span>
        </Button>
      </div>
      {result && (
        <div className="flex items-center gap-1.5 text-xs text-ok-bright">
          <CheckCircle2 className="h-3.5 w-3.5" />
          <span>{result}</span>
        </div>
      )}
      {err && <div className="text-xs text-destructive">{err}</div>}
    </Card>
  );
}
