import { useEffect, useState } from "react";
import { CheckCircle2, Clock, Copy, Send } from "lucide-react";
import { SendNotificationModal } from "../../components/dispatch/SendNotificationModal";
import { useSafeTimeout } from "../../hooks/useSafeTimeout";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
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
import { copyTextSafely } from "../../lib/clipboard";
import {
  getEnabledNotificationPlatforms,
  resolveEnabledIntegrationSet,
} from "../../lib/integrationCapabilities";
import {
  buildShiftHandoffDigest,
  DEFAULT_QUEUE_SLA_CONFIG,
  type QueueSlaConfig,
} from "../../lib/queueSla";
import type { AlertQueueItem, ConnectorSettings } from "../../types";

export interface ShiftHandoffModalProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  alerts: AlertQueueItem[];
  slaConfig: QueueSlaConfig;
  analystId: string;
  pendingKnowledgeCount?: number;
  activeRunsCount?: number;
  enabledIntegrations?: readonly string[];
  configuredSecrets?: readonly string[];
  settings?: ConnectorSettings;
  onSaveSlaConfig?: (next: QueueSlaConfig) => void;
}

export function ShiftHandoffModal({
  open,
  onOpenChange,
  alerts,
  slaConfig,
  analystId,
  pendingKnowledgeCount = 0,
  activeRunsCount = 0,
  enabledIntegrations,
  configuredSecrets,
  settings,
  onSaveSlaConfig,
}: ShiftHandoffModalProps) {
  const enabledNotifications =
    enabledIntegrations === undefined
      ? (["teams", "slack", "xmatters", "webhook"] as const)
      : getEnabledNotificationPlatforms(resolveEnabledIntegrationSet(enabledIntegrations, settings));
  const [cfg, setCfg] = useState<QueueSlaConfig>(slaConfig);
  const [digest, setDigest] = useState("");
  const [copied, setCopied] = useState(false);
  const [notifyOpen, setNotifyOpen] = useState(false);
  const scheduleTimeout = useSafeTimeout();

  useEffect(() => {
    if (!open) return;
    setCfg(slaConfig);
    setDigest(
      buildShiftHandoffDigest({
        alerts,
        slaConfig,
        analystId,
        pendingKnowledgeCount,
        activeRunsCount,
      }),
    );
    setCopied(false);
  }, [open, alerts, slaConfig, analystId, pendingKnowledgeCount, activeRunsCount]);

  function handleRegenerate(nextCfg: QueueSlaConfig) {
    setCfg(nextCfg);
    onSaveSlaConfig?.(nextCfg);
    setDigest(
      buildShiftHandoffDigest({
        alerts,
        slaConfig: nextCfg,
        analystId,
        pendingKnowledgeCount,
        activeRunsCount,
      }),
    );
  }

  return (
    <>
      <Dialog open={open} onOpenChange={onOpenChange}>
        <DialogContent className="max-w-2xl" data-testid="shift-handoff-modal">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2 text-sm">
              <Clock className="h-4 w-4 text-cyan-bright" />
              <span>Shift Handoff Digest &amp; SLA Targets</span>
              <Badge variant="meta" className="text-[0.625rem]">
                {alerts.length} Total Alerts
              </Badge>
            </DialogTitle>
            <DialogDescription className="text-xs">
              Configure severity SLA thresholds and export or dispatch a redacted shift handoff
              summary.
            </DialogDescription>
          </DialogHeader>

          <div className="grid grid-cols-2 gap-2 rounded border border-border/50 bg-surface p-2.5 text-xs sm:grid-cols-4">
            <label className="space-y-1">
              <span className="text-[0.65625rem] text-muted-foreground">Critical SLA (m)</span>
              <Input
                type="number"
                value={cfg.criticalMins}
                onChange={(e) =>
                  handleRegenerate({
                    ...cfg,
                    criticalMins: Math.max(1, Number(e.target.value) || DEFAULT_QUEUE_SLA_CONFIG.criticalMins),
                  })
                }
                className="h-7 text-xs"
              />
            </label>
            <label className="space-y-1">
              <span className="text-[0.65625rem] text-muted-foreground">High SLA (m)</span>
              <Input
                type="number"
                value={cfg.highMins}
                onChange={(e) =>
                  handleRegenerate({
                    ...cfg,
                    highMins: Math.max(1, Number(e.target.value) || DEFAULT_QUEUE_SLA_CONFIG.highMins),
                  })
                }
                className="h-7 text-xs"
              />
            </label>
            <label className="space-y-1">
              <span className="text-[0.65625rem] text-muted-foreground">Medium SLA (m)</span>
              <Input
                type="number"
                value={cfg.mediumMins}
                onChange={(e) =>
                  handleRegenerate({
                    ...cfg,
                    mediumMins: Math.max(1, Number(e.target.value) || DEFAULT_QUEUE_SLA_CONFIG.mediumMins),
                  })
                }
                className="h-7 text-xs"
              />
            </label>
            <label className="space-y-1">
              <span className="text-[0.65625rem] text-muted-foreground">Low SLA (m)</span>
              <Input
                type="number"
                value={cfg.lowMins}
                onChange={(e) =>
                  handleRegenerate({
                    ...cfg,
                    lowMins: Math.max(1, Number(e.target.value) || DEFAULT_QUEUE_SLA_CONFIG.lowMins),
                  })
                }
                className="h-7 text-xs"
              />
            </label>
          </div>

          <Textarea
            rows={11}
            value={digest}
            onChange={(e) => setDigest(e.target.value)}
            className="font-mono text-[0.6875rem]"
            data-testid="shift-handoff-digest-textarea"
          />

          <DialogFooter>
            <Button type="button" variant="outline" size="sm" onClick={() => onOpenChange(false)}>
              Close
            </Button>
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() => {
                void copyTextSafely(digest).then((ok) => {
                  if (ok) {
                    setCopied(true);
                    scheduleTimeout(() => setCopied(false), 2000);
                  }
                });
              }}
              data-testid="shift-handoff-copy"
            >
              {copied ? (
                <CheckCircle2 className="mr-1.5 h-3.5 w-3.5 text-ok-bright" />
              ) : (
                <Copy className="mr-1.5 h-3.5 w-3.5" />
              )}
              <span>{copied ? "Copied" : "Copy Markdown"}</span>
            </Button>
            {enabledNotifications.length > 0 && (
              <Button
                type="button"
                size="sm"
                onClick={() => setNotifyOpen(true)}
                data-testid="shift-handoff-send-notification"
              >
                <Send className="mr-1.5 h-3.5 w-3.5" />
                <span>Send via Slack / Teams / Webhook</span>
              </Button>
            )}
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {enabledNotifications.length > 0 && (
        <SendNotificationModal
          open={notifyOpen}
          onOpenChange={setNotifyOpen}
          initialPlatform={enabledNotifications[0]}
          enabledIntegrations={enabledIntegrations}
          configuredSecrets={configuredSecrets}
          settings={settings}
          seed={{
          eventKey: `handoff-${new Date().toISOString().slice(0, 10)}`,
          source: "soclens_shift_handoff",
          tenant: "all",
          severity: "medium",
          status: "handoff",
          verdict: "shift_digest",
          title: `SOC Shift Handoff (${analystId || "analyst"})`,
          summary: digest,
          entities: [],
          analyst: analystId,
        }}
      />
      )}
    </>
  );
}
