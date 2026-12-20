import { useEffect, useRef, useState, type RefObject } from "react";
import {
  AlertTriangle, ArrowDown, ArrowRight, ArrowUp, BookOpen, Check, Copy, Database, ExternalLink, FileText, Link2, Loader2, Maximize2,
  Minimize2, MoreHorizontal, Sparkles, UserCheck, X,
} from "lucide-react";
import { soclensApi } from "../../ipc/client";
import type { EntityMappingSuggestion } from "../../types";
import { EvidenceExportModal } from "../../components/dispatch/EvidenceExportModal";
import { useSafeTimeout } from "../../hooks/useSafeTimeout";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Card } from "../../components/ui/card";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "../../components/ui/tabs";
import { resolveDispositionDisplayLabel, resolveStatusDisplayLabel } from "../../lib/alertProviders";
import { isDefaultDisposition } from "../../lib/esWorkflow/workflow";
import { resolveAlertInstanceLabel } from "../../lib/integrationFields";
import {
  formatAgeTimeDisplay,
  formatCompactExternalId,
  formatOwnerDisplay,
} from "../../lib/queueFormatters";
import { cn } from "../../lib/utils";
import {
  getHydratedAlertDescription,
  getHydratedAlertTitle,
  getRawAlertTitleTemplate,
} from "../../lib/queueHydrate";
import type {
  AlertQueueItem, ConnectorSettings, CustomCloseButton, ProviderDescriptor, ViewId,
} from "../../types";
import { AiTriageCloseoutCard, type RefineStyle } from "./AiTriageCloseoutCard";
import { AttackGraphTimelineTab } from "./AttackGraphTimelineTab";
import { QueueActionDock } from "./QueueActionDock";
import { QueueCloseoutDialog, type CloseoutDialogMode } from "./QueueCloseoutDialog";
import { QueueCopilotShell, type QueueCopilotShellProps } from "./QueueCopilotShell";
import { SourceEvidenceCard } from "./SourceEvidenceCard";

export type InspectorTab = "details" | "evidence" | "graph" | "chat" | "raw";
export type CopilotBaseProps = Omit<QueueCopilotShellProps, "mode" | "open" | "onChangeMode" | "onClose">;

export interface QueueInspectorSheetProps {
  alert: AlertQueueItem;
  provider: ProviderDescriptor;
  timezone?: string | null;
  similarAlerts: AlertQueueItem[];
  dockTab: InspectorTab;
  expanded: boolean;
  triaging: boolean;
  submittingCloseout: boolean;
  quickActionBusy?: boolean;
  closeoutNote: string;
  noteDraft?: string;
  selectedActionId: string;
  selectedDisposition: string;
  selectedStatus: string;
  teachKnowledge: boolean;
  safetyConfirmed: boolean;
  noteTextareaRef: RefObject<HTMLTextAreaElement | null>;
  embeddedCopilotProps: CopilotBaseProps;
  notesLoading?: boolean;
  addingNote?: boolean;
  customCloseButtons?: CustomCloseButton[];
  onAddCustomCloseButton?: (btn: CustomCloseButton) => void;
  onDeleteCustomCloseButton?: (id: string) => void;
  onRefreshNotes?: () => Promise<void> | void;
  onAddNoteOnly?: (note: string) => Promise<boolean | void>;
  onQuickStartInProgress?: (alert: AlertQueueItem) => Promise<boolean | void>;
  onQuickReopen?: (alert: AlertQueueItem) => Promise<boolean | void>;
  onQuickClose?: (alert: AlertQueueItem, args: { status: string; disposition: string; comment: string }) => Promise<boolean | void>;
  onOpenCloseoutWithSeed?: (seed: { status?: string; disposition?: string; note?: string }) => void;
  onRefreshEsWorkflow?: () => Promise<unknown> | void;
  refreshingEsWorkflow?: boolean;
  onDockTabChange: (tab: InspectorTab) => void;
  onToggleExpanded: () => void;
  onCloseDrawer: () => void;
  onCloseoutNoteChange: (note: string) => void;
  onNoteDraftChange?: (note: string) => void;
  onSelectActionId: (actionId: string) => void;
  onSelectDisposition: (disposition: string) => void;
  onSelectStatus: (status: string) => void;
  onToggleTeachKnowledge: (next: boolean) => void;
  onSafetyConfirmedChange: (confirmed: boolean) => void;
  onRunAiTriage: (force: boolean) => Promise<void>;
  onRefineNote: (style: RefineStyle) => Promise<void>;
  onApproveAndClose: (confirmedDestructive: boolean) => Promise<boolean | void>;
  onAssignToSelf: (alertId: string) => Promise<void>;
  assigning?: boolean;
  onOpenInSource?: (alertId: string) => Promise<void> | void;
  openingEventLink?: boolean;
  onPivotToHunt: (query: string) => Promise<void>;
  onTeachFromAlert: (entry: { tenantId: string; title: string; lesson: string }) => Promise<void>;
  onOpenView: (v: ViewId) => void;
  onPivotToOsint?: (indicator: string) => void;
  onSelectSimilarAlert: (alert: AlertQueueItem) => void;
  onAskCopilot: (prompt: string) => void;
  onEscalateOpenCopilot?: () => void;
  onQueueMutated?: () => void | Promise<void>;
  enabledIntegrations?: readonly string[];
  configuredSecrets?: readonly string[];
  settings?: ConnectorSettings;
  closeoutDialogOpen?: boolean;
  closeoutDialogMode?: CloseoutDialogMode;
  onCloseoutDialogOpenChange?: (open: boolean) => void;
  onCloseoutDialogModeChange?: (mode: CloseoutDialogMode) => void;
  alertIndex?: number;
  totalVisible?: number;
  onSelectPrevAlert?: () => void;
  onSelectNextAlert?: () => void;
  clusterPeers?: AlertQueueItem[];
  isDrawer?: boolean;
  onSwitchToTab?: (tab: InspectorTab) => void;
}

function severityVariant(sev: string): "destructive" | "sevHigh" | "default" | "meta" {
  const s = sev.toLowerCase();
  if (s === "critical") return "destructive";
  if (s === "high") return "sevHigh";
  if (s === "medium") return "default";
  return "meta";
}

function collectAlertEntityTokens(alert: AlertQueueItem): Set<string> {
  const tokens = new Set<string>();
  const addToken = (raw?: string | null) => {
    const v = raw?.trim().toLowerCase();
    if (!v) return;
    tokens.add(v);
    if (!v.includes("@") && !/^\d{1,3}(\.\d{1,3}){3}$/.test(v) && v.includes(".")) {
      const shortHost = v.split(".")[0];
      if (shortHost && shortHost.length >= 2) tokens.add(shortHost);
    }
  };
  for (const ent of alert.entities) addToken(ent);
  const ep = alert.evidence?.endpoint;
  if (ep) {
    addToken(ep.hostname);
    addToken(ep.username);
    addToken(ep.user);
  }
  const net = alert.evidence?.network;
  if (net) {
    addToken(net.src_ip);
    addToken(net.src_host);
    addToken(net.dest_ip);
    addToken(net.dest_host);
    addToken(net.dest_domain);
  }
  const em = alert.evidence?.email;
  if (em) {
    addToken(em.sender_email);
    addToken(em.sender_domain);
    for (const r of em.recipients ?? []) addToken(r);
  }
  for (const obs of alert.evidence?.observables ?? []) addToken(obs.value);
  return tokens;
}

function computeEvidenceCount(alert: AlertQueueItem): number {
  const seen = new Set<string>();
  for (const obs of alert.evidence?.observables ?? []) {
    const v = obs.value?.trim().toLowerCase();
    if (v) seen.add(v);
  }
  for (const ent of alert.entities) {
    const v = ent?.trim().toLowerCase();
    if (v) seen.add(v);
  }
  return (
    seen.size +
    (alert.evidence?.email?.links?.length ?? 0) +
    (alert.evidence?.email?.attachments?.length ?? 0)
  );
}

export function QueueInspectorSheet({
  alert, provider, timezone, similarAlerts, dockTab, expanded, triaging, submittingCloseout,
  quickActionBusy = false, closeoutNote, noteDraft, selectedActionId, selectedDisposition, selectedStatus, teachKnowledge,
  safetyConfirmed, noteTextareaRef, embeddedCopilotProps,
  notesLoading, addingNote = false, customCloseButtons, onAddCustomCloseButton, onDeleteCustomCloseButton,
  onRefreshNotes, onAddNoteOnly, onQuickStartInProgress, onQuickReopen, onQuickClose, onOpenCloseoutWithSeed,
  onRefreshEsWorkflow, refreshingEsWorkflow = false,
  onDockTabChange, onToggleExpanded, onCloseDrawer, onCloseoutNoteChange, onNoteDraftChange, onSelectActionId,
  onSelectDisposition, onSelectStatus, onToggleTeachKnowledge, onSafetyConfirmedChange,
  onRunAiTriage, onRefineNote, onApproveAndClose,
  onAssignToSelf, assigning = false, onOpenInSource, openingEventLink = false, onPivotToHunt, onTeachFromAlert, onOpenView, onPivotToOsint, onSelectSimilarAlert,
  onAskCopilot, onEscalateOpenCopilot,
  onQueueMutated, enabledIntegrations, configuredSecrets, settings,
  closeoutDialogOpen: controlledDialogOpen, closeoutDialogMode: controlledDialogMode,
  onCloseoutDialogOpenChange, onCloseoutDialogModeChange,
  alertIndex, totalVisible, onSelectPrevAlert, onSelectNextAlert,
  clusterPeers = [], isDrawer = false, onSwitchToTab,
}: QueueInspectorSheetProps) {
  const [localDialogOpen, setLocalDialogOpen] = useState(false);
  const [localDialogMode, setLocalDialogMode] = useState<CloseoutDialogMode>("closeout");
  const dialogOpen = controlledDialogOpen ?? localDialogOpen;
  const dialogMode = controlledDialogMode ?? localDialogMode;
  const setDialogOpen = onCloseoutDialogOpenChange ?? setLocalDialogOpen;
  const setDialogMode = onCloseoutDialogModeChange ?? setLocalDialogMode;
  const [moreOpen, setMoreOpen] = useState(false);
  const [exportOpen, setExportOpen] = useState(false);
  const [copiedJson, setCopiedJson] = useState(false);
  const [copiedId, setCopiedId] = useState(false);
  const scheduleTimeout = useSafeTimeout();
  const moreRef = useRef<HTMLDivElement | null>(null);
  const detailsScrollRef = useRef<HTMLDivElement | null>(null);
  const evidenceScrollRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (detailsScrollRef.current) detailsScrollRef.current.scrollTop = 0;
    if (evidenceScrollRef.current) evidenceScrollRef.current.scrollTop = 0;
  }, [alert.id]);

  useEffect(() => {
    if (!moreOpen) return;
    const onDocClick = (e: MouseEvent) => {
      if (moreRef.current && !moreRef.current.contains(e.target as Node)) setMoreOpen(false);
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") setMoreOpen(false);
    };
    document.addEventListener("mousedown", onDocClick);
    window.addEventListener("keydown", onKeyDown);
    return () => {
      document.removeEventListener("mousedown", onDocClick);
      window.removeEventListener("keydown", onKeyDown);
    };
  }, [moreOpen]);

  const evidenceCount = computeEvidenceCount(alert);
  const switchTab = onSwitchToTab ?? onDockTabChange;

  function copyWithState(val: string, kind: "json" | "id") {
    if (typeof navigator !== "undefined" && navigator.clipboard?.writeText) {
      void navigator.clipboard.writeText(val).catch(() => {});
    }
    if (kind === "json") { setCopiedJson(true); scheduleTimeout(() => setCopiedJson(false), 1400); }
    else { setCopiedId(true); scheduleTimeout(() => setCopiedId(false), 1400); }
  }

  const [alertDrift, setAlertDrift] = useState<EntityMappingSuggestion[]>([]);
  const [driftBusyId, setDriftBusyId] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    soclensApi
      .listEntitySuggestions({ tenantId: alert.tenant_id || undefined, status: "open", limit: 50 })
      .then((list) => {
        if (cancelled || !Array.isArray(list)) return;
        const tokens = collectAlertEntityTokens(alert);
        setAlertDrift(
          list.filter((sg) => {
            const entityName = sg.entity_name.trim().toLowerCase();
            const observedVal = sg.observed_value?.trim().toLowerCase() || "";
            return (
              (entityName.length > 0 && tokens.has(entityName)) ||
              (observedVal.length > 0 && tokens.has(observedVal))
            );
          }),
        );
      })
      .catch(() => {
        if (!cancelled) setAlertDrift([]);
      });
    return () => {
      cancelled = true;
    };
  }, [alert]);

  const handleResolveAlertDrift = async (
    sug: EntityMappingSuggestion,
    action: "map_static" | "teach_lesson",
  ) => {
    setDriftBusyId(sug.suggestion_id);
    try {
      await soclensApi.resolveEntitySuggestion({ suggestionId: sug.suggestion_id, action });
      setAlertDrift((prev) => prev.filter((x) => x.suggestion_id !== sug.suggestion_id));
      onQueueMutated?.();
    } finally {
      setDriftBusyId(null);
    }
  };

  const instanceLabel = resolveAlertInstanceLabel(alert);
  const hydratedTitle = getHydratedAlertTitle(alert);
  const rawTitleTemplate = getRawAlertTitleTemplate(alert);
  const hydratedDesc = getHydratedAlertDescription(alert);
  const compactExternalId = formatCompactExternalId(alert.external_id);
  const ownerDisplay = formatOwnerDisplay(alert.assignee, alert.raw_json);
  const hasAssignedOwner = ownerDisplay !== "Unassigned";
  const ageTime = formatAgeTimeDisplay(alert.occurred_at, timezone);
  const occurredIso = ageTime.iso;
  const occurredHuman = ageTime.fullTitle;
  const occurredRelative = ageTime.age;
  const occurredLabel = ageTime.dateTime ? `${ageTime.age} · ${ageTime.dateTime}` : ageTime.age;
  const configuredTenantField = settings?.custom_fields?.splunk_es_tenant_field;
  const tenantAliases = settings?.custom_fields?.splunk_es_tenant_aliases;

  const rawHighlights: Array<{ label: string; value?: string | null; title?: string; isTime?: boolean }> = [
    { label: "Source", value: provider.display_name || alert.source },
    { label: "Instance", value: instanceLabel ?? undefined },
    { label: "Site / Tenant", value: alert.evidence?.endpoint?.site_name || alert.tenant_id || "global" },
    { label: "Host", value: alert.evidence?.endpoint?.hostname || alert.evidence?.network?.src_host || alert.evidence?.network?.dest_host },
    { label: "User / Sender", value: alert.evidence?.endpoint?.username || alert.evidence?.endpoint?.user || alert.evidence?.email?.sender_email },
    { label: "Process / IP", value: alert.evidence?.endpoint?.process_name || alert.evidence?.network?.src_ip || alert.evidence?.network?.dest_ip },
    { label: "Event ID", value: compactExternalId, title: alert.external_id },
    { label: "Occurred", value: occurredLabel || occurredHuman, title: occurredHuman || alert.occurred_at, isTime: true },
    { label: "Assignee", value: ownerDisplay, title: alert.assignee || ownerDisplay },
  ];
  const highlightFields = rawHighlights.filter(
    (f): f is { label: string; value: string; title?: string; isTime?: boolean } =>
      Boolean(f.value && String(f.value).trim()),
  );

  function openDialog(nextMode: CloseoutDialogMode) {
    setDialogMode(nextMode);
    setDialogOpen(true);
  }

  return (
    <div
      data-drawer={isDrawer ? "true" : undefined}
      data-detached={isDrawer ? "true" : undefined}
      data-elevation={isDrawer ? "2" : undefined}
      style={{ containerType: "inline-size" }}
      className={cn(
        "sl-inspector-shell flex h-full min-h-0 flex-col overflow-hidden",
        isDrawer ? "rounded-xl border border-border-strong bg-panel shadow-2xl" : "bg-background",
      )}
    >
      {/* Row 1: Provider Badge + 2-line Wrapping Hydrated Title + Calm Utility Controls */}
      <div className="shrink-0 border-b border-border/55 bg-header px-3.5 py-2.5">
        <div className="flex items-start justify-between gap-2.5">
          <div className="flex min-w-0 flex-1 items-start gap-2">
            <Badge variant="meta" className="mt-0.5 shrink-0 font-mono text-[0.625rem]">
              {provider.short_badge}
            </Badge>
            {instanceLabel && (
              <Badge
                variant="cyan"
                data-testid="inspector-instance-badge"
                className="mt-0.5 shrink-0 font-mono text-[0.625rem]"
                title={`Originating instance: ${instanceLabel}`}
              >
                {instanceLabel}
              </Badge>
            )}
            <h2
              className="line-clamp-2 min-w-0 text-[0.8125rem] font-bold leading-snug text-bright"
              title={rawTitleTemplate ? `Raw template: ${rawTitleTemplate}` : hydratedTitle}
            >
              {hydratedTitle}
            </h2>
          </div>

          <div className="flex shrink-0 items-center gap-1">
            {onOpenInSource && alert.source !== "demo" && (
              <Button
                type="button" variant="outline" size="xs" disabled={openingEventLink}
                onClick={() => void onOpenInSource(alert.id)}
                aria-label={`Link to Event in ${provider.display_name}`}
                title={`Open this event in ${provider.display_name}`}
              >
                {openingEventLink ? <Loader2 className="h-3 w-3 animate-spin" /> : <ExternalLink className="h-3 w-3 text-cyan-bright" />}
                <span>Link to Event</span>
              </Button>
            )}

            <Button
              type="button" variant={hasAssignedOwner ? "outline" : "secondary"} size="xs"
              disabled={assigning}
              onClick={() => void onAssignToSelf(alert.id)}
              aria-label={hasAssignedOwner ? `Assign to Self (Owner: ${ownerDisplay})` : "Assign to Self"}
              title={hasAssignedOwner ? `Assigned to ${ownerDisplay} — click to assign to self (a)` : "Assign to Self (a)"}
            >
              {assigning ? <Loader2 className="h-3 w-3 animate-spin" /> : <UserCheck className="h-3 w-3 text-ok-bright" />}
              <span className="max-w-[96px] truncate">{assigning ? "Assigning..." : hasAssignedOwner ? ownerDisplay : "Assign to Self"}</span>
            </Button>

            <div className="relative" ref={moreRef}>
              <Button
                type="button" variant="ghost" size="icon" className="h-6 w-6"
                aria-label="More alert actions" title="More actions"
                aria-expanded={moreOpen}
                onClick={() => setMoreOpen((v) => !v)}
              >
                <MoreHorizontal className="h-3.5 w-3.5" />
              </Button>
              {moreOpen && (
                <div role="group" aria-label="Alert actions" className="sl-popover absolute right-0 top-full z-40 mt-1 w-52 rounded-md border border-border-strong bg-popover p-1.5 shadow-2xl">
                  <button type="button" onClick={() => { setMoreOpen(false); void onRunAiTriage(true); }}
                    className="flex w-full items-center gap-2 rounded px-2 py-1.5 text-left text-xs text-foreground hover:bg-accent hover:text-bright">
                    <Sparkles className="h-3.5 w-3.5 text-cyan-bright" />Re-Triage with AI
                  </button>
                  <button type="button" onClick={() => { setMoreOpen(false); onOpenView("free-chat"); }}
                    className="flex w-full items-center gap-2 rounded px-2 py-1.5 text-left text-xs text-foreground hover:bg-accent hover:text-bright">
                    <ExternalLink className="h-3.5 w-3.5 text-accent-soft" />Open in AI Threat Hunt
                  </button>
                  <button type="button" onClick={() => {
                    setMoreOpen(false);
                    void onTeachFromAlert({
                      tenantId: alert.tenant_id || "global",
                      title: `Triage Pattern: ${hydratedTitle}`,
                      lesson: `${alert.ai_triage?.executive_summary || hydratedDesc || hydratedTitle} (Source: ${provider.display_name}).`,
                    });
                  }} className="flex w-full items-center gap-2 rounded px-2 py-1.5 text-left text-xs text-foreground hover:bg-accent hover:text-bright">
                    <BookOpen className="h-3.5 w-3.5 text-ok-bright" />Teach SOC Knowledge
                  </button>
                  <button type="button" onClick={() => { setMoreOpen(false); setExportOpen(true); }}
                    data-testid="queue-export-brief"
                    className="flex w-full items-center gap-2 rounded px-2 py-1.5 text-left text-xs text-foreground hover:bg-accent hover:text-bright">
                    <FileText className="h-3.5 w-3.5 text-cyan-bright" />Export Evidence Brief
                  </button>
                  <button type="button" onClick={() => { setMoreOpen(false); copyWithState(alert.external_id, "id"); }}
                    title={alert.external_id}
                    className="flex w-full items-center gap-2 rounded px-2 py-1.5 text-left text-xs text-foreground hover:bg-accent hover:text-bright">
                    {copiedId ? <Check className="h-3.5 w-3.5 text-ok-bright" /> : <Copy className="h-3.5 w-3.5" />}
                    <span className="truncate">Copy Event ID ({compactExternalId})</span>
                  </button>
                </div>
              )}
            </div>

            {totalVisible != null && totalVisible > 0 && alertIndex != null && alertIndex >= 0 && (
              <div
                data-testid="inspector-alert-stepper"
                className="flex items-center gap-0.5 rounded border border-border/60 bg-deep/60 px-1 py-0.5"
              >
                <Button
                  type="button" variant="ghost" size="icon" className="h-5 w-5"
                  disabled={!onSelectPrevAlert || alertIndex <= 0} onClick={onSelectPrevAlert}
                  aria-label="Previous alert" title="Previous alert (k)"
                >
                  <ArrowUp className="h-3 w-3" />
                </Button>
                <span className="px-1 font-mono text-[0.625rem] tabular-nums text-muted-foreground">
                  {alertIndex + 1} / {totalVisible}
                </span>
                <Button
                  type="button" variant="ghost" size="icon" className="h-5 w-5"
                  disabled={!onSelectNextAlert || alertIndex >= totalVisible - 1} onClick={onSelectNextAlert}
                  aria-label="Next alert" title="Next alert (j)"
                >
                  <ArrowDown className="h-3 w-3" />
                </Button>
              </div>
            )}

            <Button type="button" variant="ghost" size="icon" className="h-6 w-6"
              aria-label={expanded ? "Restore split view" : "Expand Inspector Focus"}
              title={expanded ? "Restore split view" : "Expand Inspector Focus"}
              onClick={onToggleExpanded}>
              {expanded ? <Minimize2 className="h-3.5 w-3.5" /> : <Maximize2 className="h-3.5 w-3.5" />}
            </Button>

            <Button type="button" variant="ghost" size="icon" className="h-6 w-6 text-muted-foreground hover:text-bright"
              aria-label="Close Inspector" title="Hide panel (Esc)" onClick={onCloseDrawer}>
              <X className="h-3.5 w-3.5" />
            </Button>
          </div>
        </div>
      </div>

      {/* Row 2: Metadata Strip + Clean Tabs */}
      <Tabs value={dockTab} onValueChange={(v) => onDockTabChange(v as InspectorTab)} className="flex min-h-0 flex-1 flex-col">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border/55 bg-bar px-3.5 py-1.5">
          <div className="flex flex-wrap items-center gap-1.5 text-[0.65625rem]">
            <Badge variant={severityVariant(alert.severity)} className="capitalize">{alert.severity}</Badge>
            <Badge variant="meta">{resolveStatusDisplayLabel(alert, provider)}</Badge>
            {alert.disposition && !isDefaultDisposition(alert.disposition, provider) && (
              <Badge variant="meta" className="text-[0.625rem]">{resolveDispositionDisplayLabel(alert, provider)}</Badge>
            )}
            {alert.tenant_id && (
              <span className="rounded border border-border bg-deep px-1.5 py-0.5 font-mono text-[0.625rem] text-foreground">
                {alert.tenant_id}
              </span>
            )}
            <time dateTime={occurredIso} className="font-mono text-[0.625rem] text-dim tabular-nums" title={occurredHuman || alert.occurred_at}>
              {occurredRelative}{ageTime.dateTime ? ` · ${ageTime.dateTime}` : ""}
            </time>
          </div>

          <div className="flex shrink-0 items-center gap-1.5">
            <TabsList className="h-7 p-0.5">
              <TabsTrigger value="details" data-testid="inspector-tab-details" className="h-6 px-2.5 py-0 text-[0.71875rem]">Details</TabsTrigger>
              <TabsTrigger value="evidence" data-testid="inspector-tab-evidence" className="h-6 px-2.5 py-0 text-[0.71875rem]">Evidence{evidenceCount > 0 ? ` (${evidenceCount})` : ""}</TabsTrigger>
              <TabsTrigger value="graph" data-testid="inspector-tab-graph" className="h-6 px-2.5 py-0 text-[0.71875rem]">Graph</TabsTrigger>
              <TabsTrigger value="chat" data-testid="inspector-tab-chat" className="h-6 px-2.5 py-0 text-[0.71875rem]">AI Chat</TabsTrigger>
              <TabsTrigger value="raw" data-testid="inspector-tab-raw" className="h-6 px-2.5 py-0 text-[0.71875rem]">Raw JSON</TabsTrigger>
            </TabsList>
          </div>
        </div>

        {/* Details: Scrollable Upper Analysis + Sticky Bottom Action Dock */}
        <TabsContent value="details" className="min-h-0 flex-1 flex-col overflow-hidden data-[state=active]:flex data-[state=inactive]:hidden">
          <div ref={detailsScrollRef} className="sl-scroll-thin min-h-0 flex-1 overflow-y-auto p-3.5">
            <div className="sl-inspector-bento">
              {alertDrift.length > 0 && (
                <div
                  data-testid="queue-entity-drift-notice"
                  className="col-span-full space-y-2 rounded-lg border border-warn/40 bg-warn-bg/30 p-3"
                >
                  <div className="flex items-center justify-between gap-2 text-xs font-semibold text-warn-bright">
                    <span className="flex items-center gap-1.5">
                      <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
                      Entity Exposure / Drift Detected ({alertDrift.length})
                    </span>
                  </div>
                  {alertDrift.slice(0, 2).map((sg) => (
                    <div
                      key={sg.suggestion_id}
                      className="flex flex-wrap items-center justify-between gap-2 rounded border border-border/70 bg-card px-2.5 py-2 text-xs"
                    >
                      <div className="min-w-0">
                        <div className="font-semibold text-bright">{sg.title}</div>
                        <div className="text-[0.6875rem] text-muted-foreground">{sg.reason}</div>
                      </div>
                      <div className="flex shrink-0 items-center gap-1.5">
                        <Button type="button" size="xs" disabled={driftBusyId === sg.suggestion_id} onClick={() => void handleResolveAlertDrift(sg, "map_static")}>
                          <Database className="mr-1 h-3 w-3" /> Map to Static Context
                        </Button>
                        <Button type="button" size="xs" variant="outline" disabled={driftBusyId === sg.suggestion_id} onClick={() => void handleResolveAlertDrift(sg, "teach_lesson")}>
                          <BookOpen className="mr-1 h-3 w-3" /> Teach Lesson
                        </Button>
                      </div>
                    </div>
                  ))}
                </div>
              )}
              <div className="col-span-full space-y-3">
                <AiTriageCloseoutCard
                  alert={alert}
                  provider={provider}
                  timezone={timezone}
                  similarAlerts={similarAlerts}
                  triaging={triaging}
                  notesLoading={notesLoading}
                  addingNote={addingNote}
                  onRefreshNotes={onRefreshNotes}
                  onOpenAddNote={onAddNoteOnly ? () => openDialog("note") : undefined}
                  onAddNoteOnly={onAddNoteOnly}
                  evidenceSlot={
                    <div className="space-y-2.5">
                      <Card data-testid="inspector-key-highlights" className="sl-card border-border/60 bg-card p-2.5">
                        <div className="mb-2 flex items-center justify-between gap-2">
                          <span className="text-[0.6875rem] font-bold uppercase tracking-wider text-dim">
                            Key Highlights
                          </span>
                          <div className="flex items-center gap-2">
                            {onOpenInSource && alert.source !== "demo" && (
                              <button
                                type="button"
                                onClick={() => void onOpenInSource(alert.id)}
                                className="inline-flex items-center gap-1 text-[0.6875rem] font-semibold text-cyan-bright hover:underline"
                              >
                                <ExternalLink className="h-3 w-3" />
                                Open in {provider.display_name}
                              </button>
                            )}
                            <button
                              type="button"
                              onClick={() => switchTab("evidence")}
                              className="inline-flex items-center gap-1 text-[0.6875rem] font-semibold text-accent-soft hover:underline"
                            >
                              View full telemetry <ArrowRight className="h-3 w-3" />
                            </button>
                          </div>
                        </div>
                        <div className="grid grid-cols-2 gap-x-3 gap-y-1.5 text-[0.6875rem] sm:grid-cols-4">
                          {highlightFields.slice(0, 8).map((f) => (
                            <div key={f.label} className="min-w-0">
                              <div className="text-[0.59375rem] uppercase tracking-wider text-dim">{f.label}</div>
                              {f.isTime ? (
                                <time dateTime={occurredIso} className="block truncate font-mono text-bright" title={f.title || f.value}>
                                  {f.value}
                                </time>
                              ) : (
                                <div className="truncate font-mono text-bright" title={f.title || f.value}>{f.value}</div>
                              )}
                            </div>
                          ))}
                        </div>
                      </Card>

                      {clusterPeers.length > 0 && (
                        <Card data-testid="inspector-cluster-peers" className="sl-card border-cyan/30 bg-cyan-bg/10 p-2.5">
                          <div className="mb-1.5 flex items-center justify-between gap-2">
                            <span className="inline-flex items-center gap-1.5 text-[0.6875rem] font-bold text-cyan-bright">
                              <Link2 className="h-3.5 w-3.5" />
                              Clustered Alerts ({clusterPeers.length})
                            </span>
                          </div>
                          <div className="space-y-1">
                            {clusterPeers.slice(0, 4).map((peer) => {
                              const peerTitle = getHydratedAlertTitle(peer);
                              return (
                                <button
                                  key={peer.id}
                                  type="button"
                                  onClick={() => onSelectSimilarAlert(peer)}
                                  className="flex w-full items-center justify-between gap-2 rounded border border-border/60 bg-deep/70 px-2 py-1 text-left text-[0.6875rem] transition-colors hover:border-cyan/60 hover:bg-hover"
                                >
                                  <span className="min-w-0 truncate font-medium text-foreground" title={peerTitle}>
                                    <span className="mr-1.5 font-mono text-[0.625rem] text-dim" title={peer.external_id}>
                                      {formatCompactExternalId(peer.external_id)}
                                    </span>
                                    {peerTitle}
                                  </span>
                                  <Badge variant={severityVariant(peer.severity)} className="shrink-0 px-1.5 py-0 text-[0.59375rem] capitalize">
                                    {peer.severity}
                                  </Badge>
                                </button>
                              );
                            })}
                          </div>
                        </Card>
                      )}
                    </div>
                  }
                  onRunAiTriage={onRunAiTriage}
                  onSelectSimilarAlert={onSelectSimilarAlert}
                />
              </div>
            </div>
          </div>
        </TabsContent>

        <TabsContent ref={evidenceScrollRef} value="evidence" className="sl-scroll-thin flex-1 overflow-y-auto p-3.5 data-[state=inactive]:hidden">
          <SourceEvidenceCard
            alert={alert}
            provider={provider}
            mode="full"
            timezone={timezone}
            configuredTenantField={configuredTenantField}
            tenantAliases={tenantAliases}
            onPivotToHunt={(q) => void onPivotToHunt(q)}
            onAskCopilot={onAskCopilot}
            onOpenInSource={onOpenInSource ? (id) => void onOpenInSource(id) : undefined}
          />
        </TabsContent>

        <TabsContent value="graph" className="sl-scroll-thin flex-1 overflow-y-auto p-3.5 data-[state=inactive]:hidden">
          <AttackGraphTimelineTab
            alert={alert}
            similarAlerts={similarAlerts}
            timezone={timezone}
            onPivotToHunt={onPivotToHunt}
            onPivotToOsint={(ind) => (onPivotToOsint ? onPivotToOsint(ind) : onOpenView("tools"))}
            onSelectSimilarAlert={onSelectSimilarAlert}
          />
        </TabsContent>

        <TabsContent value="chat" className="min-h-0 flex-1 flex-col overflow-hidden data-[state=active]:flex data-[state=inactive]:hidden">
          <QueueCopilotShell
            {...embeddedCopilotProps}
            alert={alert}
            selectedAlert={alert}
            provider={provider}
            mode="embedded"
            open
            onChangeMode={() => {}}
            onClose={() => onDockTabChange("details")}
          />
        </TabsContent>

        <TabsContent value="raw" className="sl-scroll-thin flex-1 overflow-y-auto p-3.5 data-[state=inactive]:hidden">
          <div className="mb-2 flex items-center justify-between">
            <span className="font-mono text-xs text-muted-foreground" title={alert.external_id}>{alert.source} / {compactExternalId}</span>
            <Button type="button" size="xs" variant="outline" onClick={() => copyWithState(JSON.stringify(alert.raw_json, null, 2), "json")}>
              {copiedJson ? <Check className="h-3 w-3 text-ok-bright" /> : <Copy className="h-3 w-3" />}
              {copiedJson ? "Copied JSON" : "Copy Raw JSON"}
            </Button>
          </div>
          <pre className="overflow-x-auto rounded-md border border-border bg-deep p-3 font-mono text-[0.6875rem] leading-relaxed text-foreground">
            {JSON.stringify(alert.raw_json, null, 2)}
          </pre>
        </TabsContent>

        <QueueActionDock
          alert={alert}
          provider={provider}
          closeoutNote={closeoutNote}
          onAppendNote={(line) =>
            onCloseoutNoteChange(closeoutNote.trim() ? `${closeoutNote.trim()}\n${line}` : line)
          }
          enabledIntegrations={enabledIntegrations}
          configuredSecrets={configuredSecrets}
          settings={settings}
          hasAddNote={Boolean(onAddNoteOnly)}
          onOpenCloseoutDialog={openDialog}
          onOpenCloseoutWithSeed={onOpenCloseoutWithSeed}
          onQuickStartInProgress={onQuickStartInProgress}
          onQuickReopen={onQuickReopen}
          onQuickClose={onQuickClose}
          onRefreshEsWorkflow={onRefreshEsWorkflow}
          refreshingEsWorkflow={refreshingEsWorkflow}
          quickActionBusy={quickActionBusy}
          onOpenAiChat={() => {
            if (onEscalateOpenCopilot) onEscalateOpenCopilot();
            else onDockTabChange("chat");
          }}
          onQueueMutated={onQueueMutated}
        />

        <QueueCloseoutDialog
          open={dialogOpen}
          mode={dialogMode}
          onModeChange={setDialogMode}
          onOpenChange={setDialogOpen}
          alert={alert}
          provider={provider}
          closeoutNote={closeoutNote}
          onCloseoutNoteChange={onCloseoutNoteChange}
          noteDraft={noteDraft}
          onNoteDraftChange={onNoteDraftChange}
          selectedActionId={selectedActionId}
          onSelectActionId={onSelectActionId}
          selectedDisposition={selectedDisposition}
          onSelectDisposition={onSelectDisposition}
          selectedStatus={selectedStatus}
          onSelectStatus={onSelectStatus}
          teachKnowledge={teachKnowledge}
          onToggleTeachKnowledge={onToggleTeachKnowledge}
          safetyConfirmed={safetyConfirmed}
          onSafetyConfirmedChange={onSafetyConfirmedChange}
          noteTextareaRef={noteTextareaRef}
          submitting={submittingCloseout}
          addingNote={addingNote}
          customCloseButtons={customCloseButtons}
          onAddCustomCloseButton={onAddCustomCloseButton}
          onDeleteCustomCloseButton={onDeleteCustomCloseButton}
          onAddNoteOnly={onAddNoteOnly}
          onRefineNote={onRefineNote}
          onApproveAndClose={onApproveAndClose}
        />
      </Tabs>
      <EvidenceExportModal
        open={exportOpen}
        onOpenChange={setExportOpen}
        scopeType="queue"
        scopeId={alert.id}
        fallbackTitle={hydratedTitle}
        fallbackSummary={closeoutNote || hydratedDesc}
      />
    </div>
  );
}
