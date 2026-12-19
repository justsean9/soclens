import { useCallback, useEffect, useId, useMemo, useRef, useState } from "react";
import {
  Check,
  ChevronDown,
  Loader2,
  MessageSquarePlus,
  Play,
  RefreshCw,
  RotateCcw,
  Send,
  ShieldCheck,
  Ticket,
} from "lucide-react";
import { SendNotificationModal } from "../../components/dispatch/SendNotificationModal";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { resolveDispositionDisplayLabel, resolveStatusDisplayLabel } from "../../lib/alertProviders";
import { getQuickWorkflowSummary } from "../../lib/esWorkflow/workflow";
import {
  getEnabledNotificationPlatforms,
  getEnabledTicketingSystems,
  resolveEnabledIntegrationSet,
} from "../../lib/integrationCapabilities";
import { getHydratedAlertDescription, getHydratedAlertTitle } from "../../lib/queueHydrate";
import { cn } from "../../lib/utils";
import type { AlertQueueItem, ConnectorSettings, ProviderDescriptor } from "../../types";
import type { CloseoutDialogMode } from "./QueueCloseoutDialog";
import {
  QueueQuickClosePopover,
  quickCloseAnchorStyle,
  supportsNativeQuickPopover,
} from "./QueueQuickClosePopover";
import { TicketEscalateDialog } from "./TicketEscalateDialog";

export interface QueueActionDockProps {
  alert: AlertQueueItem;
  provider: ProviderDescriptor;
  closeoutNote: string;
  onAppendNote: (line: string) => void;
  enabledIntegrations?: readonly string[];
  configuredSecrets?: readonly string[];
  settings?: ConnectorSettings;
  onOpenCloseoutDialog: (mode: CloseoutDialogMode) => void;
  onOpenCloseoutWithSeed?: (seed: { status?: string; disposition?: string; note?: string }) => void;
  onQuickStartInProgress?: (alert: AlertQueueItem) => Promise<boolean | void>;
  onQuickReopen?: (alert: AlertQueueItem) => Promise<boolean | void>;
  onQuickClose?: (alert: AlertQueueItem, args: { status: string; disposition: string; comment: string }) => Promise<boolean | void>;
  onRefreshEsWorkflow?: () => Promise<unknown> | void;
  refreshingEsWorkflow?: boolean;
  quickActionBusy?: boolean;
  onOpenAiChat?: () => void;
  onQueueMutated?: () => void | Promise<void>;
  hasAddNote?: boolean;
}

export function QueueActionDock({
  alert,
  provider,
  closeoutNote,
  onAppendNote,
  enabledIntegrations,
  configuredSecrets,
  settings,
  onOpenCloseoutDialog,
  onOpenCloseoutWithSeed,
  onQuickStartInProgress,
  onQuickReopen,
  onQuickClose,
  onRefreshEsWorkflow,
  refreshingEsWorkflow = false,
  quickActionBusy = false,
  onQueueMutated,
  hasAddNote = true,
}: QueueActionDockProps) {
  const baseId = useId().replace(/[^a-zA-Z0-9_-]/g, "");
  const quickClosePopId = `qdock-close-${baseId}`;
  const quickCloseBtnRef = useRef<HTMLButtonElement | null>(null);
  const quickCloseWrapRef = useRef<HTMLDivElement | null>(null);
  const suppressQuickClickRef = useRef(false);

  const [quickCloseOpen, setQuickCloseOpen] = useState(false);
  const [ticketOpen, setTicketOpen] = useState(false);
  const [notifyOpen, setNotifyOpen] = useState(false);
  const [lastOutcome, setLastOutcome] = useState("");

  useEffect(() => {
    setLastOutcome("");
    setQuickCloseOpen(false);
  }, [alert.id, alert.status]);

  useEffect(() => {
    if (!quickCloseOpen || supportsNativeQuickPopover()) return;
    const onMouseDown = (e: MouseEvent) => {
      if (quickCloseWrapRef.current && !quickCloseWrapRef.current.contains(e.target as Node)) {
        setQuickCloseOpen(false);
      }
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.stopPropagation();
        setQuickCloseOpen(false);
      }
    };
    document.addEventListener("mousedown", onMouseDown);
    document.addEventListener("keydown", onKeyDown);
    return () => {
      document.removeEventListener("mousedown", onMouseDown);
      document.removeEventListener("keydown", onKeyDown);
    };
  }, [quickCloseOpen]);

  const enabledSet = useMemo(
    () => resolveEnabledIntegrationSet(enabledIntegrations, settings),
    [enabledIntegrations, settings],
  );
  const enabledTicketing = useMemo(() => getEnabledTicketingSystems(enabledSet), [enabledSet]);
  const enabledNotifications = useMemo(
    () => getEnabledNotificationPlatforms(enabledSet),
    [enabledSet],
  );

  const workflow = useMemo(() => getQuickWorkflowSummary(alert, provider), [alert, provider]);
  const isClosed = workflow.isClosed;
  const statusDisplayLabel = resolveStatusDisplayLabel(alert, provider);
  const dispositionDisplayLabel = resolveDispositionDisplayLabel(alert, provider);
  const hydratedTitle = getHydratedAlertTitle(alert);
  const hydratedDesc = getHydratedAlertDescription(alert);
  const hasIntegrationActions = enabledTicketing.length > 0 || enabledNotifications.length > 0;
  const ticketingLabel = enabledTicketing
    .map((id) => (id === "servicenow" ? "SNOW" : "SFDC"))
    .join(" / ");

  const blockedFromClosingOnNew = Boolean(
    !isClosed && provider.workflow_enforced && workflow.closeTargets.all.length === 0,
  );
  const showQuickCloseControl = Boolean(
    onQuickClose && (workflow.closeTargets.all.length > 0 || blockedFromClosingOnNew),
  );

  const handleQuickClosePointerDown = useCallback(() => {
    if (supportsNativeQuickPopover() && quickCloseOpen) {
      suppressQuickClickRef.current = true;
    }
  }, [quickCloseOpen]);

  const handleQuickCloseClick = useCallback(() => {
    if (suppressQuickClickRef.current) {
      suppressQuickClickRef.current = false;
      setQuickCloseOpen(false);
      return;
    }
    setQuickCloseOpen((v) => !v);
  }, []);

  return (
    <div
      data-testid="sticky-closeout-footer"
      className="shrink-0 border-t border-border-strong bg-card/95 px-3.5 py-2 shadow-[0_-6px_20px_rgba(0,0,0,0.16)] backdrop-blur-sm"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-1.5">
          {workflow.canQuickStartInProgress && onQuickStartInProgress && (
            <Button
              type="button"
              variant="secondary"
              size="sm"
              disabled={quickActionBusy}
              onClick={() => void onQuickStartInProgress(alert)}
              data-testid="dock-start-in-progress-btn"
              title={`Move to In-progress and assign to self in ${provider.display_name}`}
            >
              {quickActionBusy ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Play className="h-3.5 w-3.5 text-cyan-bright" />}
              <span>Start (In-progress)</span>
            </Button>
          )}

          {isClosed && workflow.canQuickReopenInProgress && onQuickReopen && (
            <Button
              type="button"
              variant="outline"
              size="sm"
              disabled={quickActionBusy}
              onClick={() => void onQuickReopen(alert)}
              data-testid="dock-reopen-btn"
              title={`Reopen alert to In-progress in ${provider.display_name}`}
            >
              {quickActionBusy ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <RotateCcw className="h-3.5 w-3.5 text-warn-bright" />}
              <span>Reopen</span>
            </Button>
          )}

          {hasAddNote && (
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() => onOpenCloseoutDialog("note")}
              data-testid="dock-add-note-btn"
              title={`Add note to ${provider.display_name} without changing status (e / n)`}
            >
              <MessageSquarePlus className="h-3.5 w-3.5 text-cyan-bright" />
              <span>Add Note</span>
            </Button>
          )}

          {hasIntegrationActions && (
            <div data-testid="dock-action-spots" className="flex flex-wrap items-center gap-1.5">
              {enabledTicketing.length > 0 && (
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  onClick={() => setTicketOpen(true)}
                  data-testid="dock-escalate-close-btn"
                  title={`Escalate to ${ticketingLabel} and close alert`}
                >
                  <Ticket className="h-3.5 w-3.5 text-ok-bright" />
                  <span>Escalate &amp; Close</span>
                  <Badge variant="meta" className="ml-0.5 px-1 py-0 font-mono text-[9px]">
                    {ticketingLabel}
                  </Badge>
                </Button>
              )}

              {enabledNotifications.length > 0 && (
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  onClick={() => setNotifyOpen(true)}
                  data-testid="dock-send-notification-btn"
                  title="Send notification to enabled channels"
                >
                  <Send className="h-3.5 w-3.5 text-accent-bright" />
                  <span>Send Notification</span>
                </Button>
              )}
            </div>
          )}

          {provider.id === "splunk_es" && onRefreshEsWorkflow && (
            <Button
              type="button"
              variant="ghost"
              size="sm"
              disabled={refreshingEsWorkflow}
              onClick={() => void onRefreshEsWorkflow()}
              data-testid="dock-refresh-workflow-btn"
              aria-label="Refresh ES Workflow"
              title="Refresh Splunk ES statuses, custom End Statuses, and dispositions"
              className="px-2 text-dim hover:text-bright"
            >
              <RefreshCw className={cn("h-3.5 w-3.5", refreshingEsWorkflow && "animate-spin")} />
            </Button>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          {showQuickCloseControl && onQuickClose && (
            <div ref={quickCloseWrapRef} className="relative">
              <Button
                ref={quickCloseBtnRef}
                type="button"
                variant="ok"
                size="sm"
                disabled={quickActionBusy || blockedFromClosingOnNew}
                aria-expanded={quickCloseOpen}
                aria-controls={quickClosePopId}
                style={quickCloseAnchorStyle(`--${quickClosePopId}`)}
                onPointerDown={handleQuickClosePointerDown}
                onClick={handleQuickCloseClick}
                data-testid="dock-quick-close-btn"
                title={
                  blockedFromClosingOnNew
                    ? "Move alert to In-progress first before closing"
                    : `Quick close with standard or custom End Status (${workflow.closeTargets.all.length} options)`
                }
              >
                <ShieldCheck className="h-3.5 w-3.5" />
                <span>Quick Close</span>
                <ChevronDown className="h-3 w-3 opacity-80" aria-hidden="true" />
              </Button>

              {quickCloseOpen && !blockedFromClosingOnNew && (
                <QueueQuickClosePopover
                  id={quickClosePopId}
                  anchorName={`--${quickClosePopId}`}
                  triggerRef={quickCloseBtnRef}
                  alert={alert}
                  provider={provider}
                  submitting={quickActionBusy}
                  onQuickClose={(args) => onQuickClose(alert, args)}
                  onOpenFullCloseout={(seed) => {
                    if (onOpenCloseoutWithSeed) onOpenCloseoutWithSeed(seed);
                    else onOpenCloseoutDialog("closeout");
                  }}
                  onClose={() => setQuickCloseOpen(false)}
                />
              )}
            </div>
          )}

          <Button
            type="button"
            variant="default"
            size="sm"
            onClick={() => onOpenCloseoutDialog("closeout")}
            data-testid="dock-close-out-btn"
            title={isClosed ? `Update closeout in ${provider.display_name}` : `Close out alert in ${provider.display_name}`}
          >
            <Check className="h-3.5 w-3.5" />
            <span>{isClosed ? "Update Closeout" : "Close Out"}</span>
          </Button>
        </div>
      </div>

      {(isClosed || lastOutcome || blockedFromClosingOnNew) && (
        <div className="mt-1.5 flex flex-wrap items-center gap-1.5 text-[0.65625rem]">
          {blockedFromClosingOnNew && (
            <span data-testid="dock-workflow-guidance" className="text-[0.65625rem] text-warn-bright">
              Click <strong>Start (In-progress)</strong> first to unlock closeout statuses.
            </span>
          )}
          {isClosed && (
            <>
              <Badge variant="ok" className="text-[0.625rem]" data-testid="closed-status-badge">
                {statusDisplayLabel}
              </Badge>
              {alert.disposition && (
                <Badge variant="secondary" className="text-[0.625rem]" data-testid="closed-disposition-badge">
                  {dispositionDisplayLabel}
                </Badge>
              )}
            </>
          )}
          {lastOutcome && (
            <Badge variant="ok" className="max-w-full truncate text-[0.625rem]">
              {lastOutcome}
            </Badge>
          )}
        </div>
      )}

      {enabledTicketing.length > 0 && (
        <TicketEscalateDialog
          open={ticketOpen}
          alert={alert}
          provider={provider}
          closeoutNote={closeoutNote}
          enabledTicketingSystems={enabledTicketing}
          defaultCloseSource={true}
          onOpenChange={setTicketOpen}
          onAppendNote={onAppendNote}
          onEscalated={(msg) => setLastOutcome(msg)}
          onQueueMutated={onQueueMutated}
        />
      )}

      {enabledNotifications.length > 0 && (
        <SendNotificationModal
          open={notifyOpen}
          onOpenChange={setNotifyOpen}
          initialPlatform={enabledNotifications[0]}
          enabledIntegrations={enabledIntegrations}
          configuredSecrets={configuredSecrets}
          settings={settings}
          alert={alert}
          seed={{
            eventKey: alert.id,
            source: alert.source,
            tenant: alert.tenant_id || "default",
            severity: alert.severity,
            status: alert.status,
            verdict: alert.disposition || "under_investigation",
            title: hydratedTitle,
            summary: closeoutNote?.trim() || hydratedDesc || hydratedTitle,
            entities: alert.entities ?? [],
          }}
          onDispatched={(msg) => {
            onAppendNote(`[Notify] ${msg}`);
            setLastOutcome(msg);
          }}
        />
      )}
    </div>
  );
}
