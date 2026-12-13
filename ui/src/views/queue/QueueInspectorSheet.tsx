import { useEffect, useRef, useState, type RefObject } from "react";
import {
  AlertTriangle, ArrowUpRight, BookOpen, Check, Copy, Database, ExternalLink, FileText, Loader2, Maximize2,
  Minimize2, MoreHorizontal, Sparkles, UserCheck, X,
} from "lucide-react";
import { soclensApi } from "../../ipc/client";
import type { EntityMappingSuggestion } from "../../types";
import { EvidenceExportModal } from "../../components/dispatch/EvidenceExportModal";
import { useSafeTimeout } from "../../hooks/useSafeTimeout";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "../../components/ui/tabs";
import { resolveDispositionDisplayLabel, resolveStatusDisplayLabel } from "../../lib/alertProviders";
import type {
  AlertQueueItem, ConnectorSettings, CustomCloseButton, ProviderDescriptor, QueueCopilotMode, ViewId,
} from "../../types";
import { AiTriageCloseoutCard, type RefineStyle } from "./AiTriageCloseoutCard";
import { AttackGraphTimelineTab } from "./AttackGraphTimelineTab";
import type { CloseoutDialogMode } from "./QueueCloseoutDialog";
import { QueueCloseoutFooter } from "./QueueCloseoutFooter";
import { QueueCopilotShell, type QueueCopilotShellProps } from "./QueueCopilotShell";
import { SourceEvidenceCard } from "./SourceEvidenceCard";

export type InspectorTab = "details" | "evidence" | "graph" | "chat" | "raw";
export type CopilotBaseProps = Omit<QueueCopilotShellProps, "mode" | "open" | "onChangeMode" | "onClose">;

export interface QueueInspectorSheetProps {
  alert: AlertQueueItem;
  provider: ProviderDescriptor;
  similarAlerts: AlertQueueItem[];
  dockTab: InspectorTab;
  expanded: boolean;
  triaging: boolean;
  submittingCloseout: boolean;
  closeoutNote: string;
  selectedActionId: string;
  selectedDisposition: string;
  selectedStatus: string;
  teachKnowledge: boolean;
  safetyConfirmed: boolean;
  noteTextareaRef: RefObject<HTMLTextAreaElement | null>;
  copilotOpen: boolean;
  copilotBaseProps: CopilotBaseProps;
  embeddedCopilotProps?: CopilotBaseProps;
  notesLoading?: boolean;
  addingNote?: boolean;
  customCloseButtons?: CustomCloseButton[];
  onAddCustomCloseButton?: (btn: CustomCloseButton) => void;
  onDeleteCustomCloseButton?: (id: string) => void;
  onRefreshNotes?: () => Promise<void> | void;
  onAddNoteOnly?: (note: string) => Promise<boolean | void>;
  onDockTabChange: (tab: InspectorTab) => void;
  onToggleExpanded: () => void;
  onCloseDrawer: () => void;
  onCloseoutNoteChange: (note: string) => void;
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
  onSwitchCopilotMode: (mode: QueueCopilotMode) => void;
  onCloseCopilot: () => void;
  onOpenCopilot: () => void;
  onEscalateOpenCopilot?: () => void;
  onQueueMutated?: () => void | Promise<void>;
  enabledIntegrations?: readonly string[];
  configuredSecrets?: readonly string[];
  settings?: ConnectorSettings;
  closeoutDialogOpen?: boolean;
  closeoutDialogMode?: CloseoutDialogMode;
  onCloseoutDialogOpenChange?: (open: boolean) => void;
  onCloseoutDialogModeChange?: (mode: CloseoutDialogMode) => void;
}

function severityVariant(sev: string): "destructive" | "sevHigh" | "default" | "meta" {
  const s = sev.toLowerCase();
  if (s === "critical") return "destructive";
  if (s === "high") return "sevHigh";
  if (s === "medium") return "default";
  return "meta";
}

function formatAge(iso: string): string {
  const ts = Date.parse(iso);
  if (!Number.isFinite(ts)) return iso;
  const mins = Math.max(0, Math.round((Date.now() - ts) / 60000));
  if (mins < 1) return "just now";
  if (mins < 60) return `${mins}m ago`;
  const hrs = Math.round(mins / 60);
  return hrs < 24 ? `${hrs}h ago` : `${Math.round(hrs / 24)}d ago`;
}

export function QueueInspectorSheet({
  alert, provider, similarAlerts, dockTab, expanded, triaging, submittingCloseout,
  closeoutNote, selectedActionId, selectedDisposition, selectedStatus, teachKnowledge,
  safetyConfirmed, noteTextareaRef, copilotOpen, copilotBaseProps, embeddedCopilotProps,
  notesLoading, addingNote, customCloseButtons, onAddCustomCloseButton, onDeleteCustomCloseButton,
  onRefreshNotes, onAddNoteOnly,
  onDockTabChange, onToggleExpanded, onCloseDrawer, onCloseoutNoteChange, onSelectActionId,
  onSelectDisposition, onSelectStatus, onToggleTeachKnowledge, onSafetyConfirmedChange,
  onRunAiTriage, onRefineNote, onApproveAndClose,
  onAssignToSelf, assigning = false, onOpenInSource, openingEventLink = false, onPivotToHunt, onTeachFromAlert, onOpenView, onPivotToOsint, onSelectSimilarAlert,
  onAskCopilot, onSwitchCopilotMode, onCloseCopilot, onOpenCopilot, onEscalateOpenCopilot,
  onQueueMutated, enabledIntegrations, configuredSecrets, settings,
  closeoutDialogOpen: controlledDialogOpen, closeoutDialogMode: controlledDialogMode,
  onCloseoutDialogOpenChange, onCloseoutDialogModeChange,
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

  const evidenceCount =
    (alert.evidence?.observables?.length ?? 0) +
    (alert.evidence?.email?.links?.length ?? 0) +
    (alert.evidence?.email?.attachments?.length ?? 0) +
    alert.entities.length;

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
        const hay = `${alert.title} ${alert.summary} ${alert.entities.join(" ")}`.toLowerCase();
        setAlertDrift(
          list.filter(
            (sg) =>
              hay.includes(sg.entity_name.toLowerCase()) ||
              (sg.observed_value && hay.includes(sg.observed_value.toLowerCase())),
          ),
        );
      })
      .catch(() => {
        if (!cancelled) setAlertDrift([]);
      });
    return () => {
      cancelled = true;
    };
  }, [alert.id, alert.tenant_id, alert.title, alert.summary, alert.entities]);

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

  return (
    <div className="sl-inspector-shell flex h-full min-h-0 flex-col bg-background">
      {/* Row 1: Provider Badge + 2-line Wrapping Title + Calm Utility Controls */}
      <div className="shrink-0 border-b border-border/55 bg-header px-3.5 py-2.5">
        <div className="flex items-start justify-between gap-2.5">
          <div className="flex min-w-0 flex-1 items-start gap-2">
            <Badge variant="meta" className="mt-0.5 shrink-0 font-mono text-[0.625rem]">
              {provider.short_badge}
            </Badge>
            <h2 className="line-clamp-2 min-w-0 text-[0.8125rem] font-bold leading-snug text-bright">
              {alert.title}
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
              type="button" variant={alert.assignee ? "outline" : "secondary"} size="xs"
              disabled={assigning}
              onClick={() => void onAssignToSelf(alert.id)}
              aria-label={alert.assignee ? `Assign to Self (Owner: ${alert.assignee})` : "Assign to Self"}
              title={alert.assignee ? `Assigned to ${alert.assignee} — click to assign to self (a)` : "Assign to Self (a)"}
            >
              {assigning ? <Loader2 className="h-3 w-3 animate-spin" /> : <UserCheck className="h-3 w-3 text-ok-bright" />}
              <span className="max-w-[96px] truncate">{assigning ? "Assigning..." : alert.assignee || "Assign to Self"}</span>
            </Button>

            <div className="relative" ref={moreRef}>
              <Button
                type="button" variant="ghost" size="icon" className="h-6 w-6"
                aria-label="More alert actions" title="More actions"
                aria-haspopup="menu" aria-expanded={moreOpen}
                onClick={() => setMoreOpen((v) => !v)}
              >
                <MoreHorizontal className="h-3.5 w-3.5" />
              </Button>
              {moreOpen && (
                <div role="menu" aria-label="Alert actions" className="sl-popover absolute right-0 top-full z-40 mt-1 w-52 rounded-md border border-border-strong bg-popover p-1.5 shadow-2xl">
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
                      title: `Triage Pattern: ${alert.title}`,
                      lesson: `${alert.ai_triage?.executive_summary || alert.summary || alert.title} (Source: ${provider.display_name}).`,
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
                    className="flex w-full items-center gap-2 rounded px-2 py-1.5 text-left text-xs text-foreground hover:bg-accent hover:text-bright">
                    {copiedId ? <Check className="h-3.5 w-3.5 text-ok-bright" /> : <Copy className="h-3.5 w-3.5" />}
                    Copy Event ID ({alert.external_id})
                  </button>
                </div>
              )}
            </div>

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

      {/* Row 2: Metadata Strip + Clean Tabs + Copilot Pill */}
      <Tabs value={dockTab} onValueChange={(v) => onDockTabChange(v as InspectorTab)} className="flex min-h-0 flex-1 flex-col">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border/55 bg-bar px-3.5 py-1.5">
          <div className="flex flex-wrap items-center gap-1.5 text-[0.65625rem]">
            <Badge variant={severityVariant(alert.severity)} className="capitalize">{alert.severity}</Badge>
            <Badge variant="meta">{resolveStatusDisplayLabel(alert, provider)}</Badge>
            {alert.disposition && alert.disposition !== "undetermined" && (
              <Badge variant="meta" className="text-[0.625rem]">{resolveDispositionDisplayLabel(alert, provider)}</Badge>
            )}
            {alert.tenant_id && (
              <span className="rounded border border-border bg-deep px-1.5 py-0.5 font-mono text-[0.625rem] text-foreground">
                {alert.tenant_id}
              </span>
            )}
            <span className="text-[0.65625rem] text-dim" title={alert.occurred_at}>{formatAge(alert.occurred_at)}</span>
          </div>

          <div className="flex shrink-0 items-center gap-1.5">
            <TabsList className="h-7 p-0.5">
              <TabsTrigger value="details" data-testid="inspector-tab-details" className="h-6 px-2.5 py-0 text-[0.71875rem]">Details</TabsTrigger>
              <TabsTrigger value="evidence" data-testid="inspector-tab-evidence" className="h-6 px-2.5 py-0 text-[0.71875rem]">Evidence{evidenceCount > 0 ? ` (${evidenceCount})` : ""}</TabsTrigger>
              <TabsTrigger value="graph" data-testid="inspector-tab-graph" className="h-6 px-2.5 py-0 text-[0.71875rem]">Graph</TabsTrigger>
              <TabsTrigger value="chat" data-testid="inspector-tab-chat" className="h-6 px-2.5 py-0 text-[0.71875rem]">AI Chat</TabsTrigger>
              <TabsTrigger value="raw" data-testid="inspector-tab-raw" className="h-6 px-2.5 py-0 text-[0.71875rem]">Raw JSON</TabsTrigger>
            </TabsList>

            <div className="hidden h-4 w-px bg-border sm:block" aria-hidden="true" />

            <Button
              type="button"
              size="xs"
              variant={dockTab !== "chat" && copilotOpen ? "cyan" : "ghost"}
              onClick={() => {
                if (dockTab === "chat") {
                  onDockTabChange("details");
                  onOpenCopilot();
                } else if (copilotOpen) {
                  onCloseCopilot();
                } else {
                  onOpenCopilot();
                }
              }}
              title={
                dockTab === "chat"
                  ? "Pop AI Chat out into hovering or docked Copilot (i)"
                  : copilotOpen
                    ? "Hide floating/docked AI Copilot (i)"
                    : "Pop out AI Copilot into floating/docked window (i)"
              }
              className="hidden h-7 shrink-0 justify-center px-2 sm:inline-flex"
            >
              <ArrowUpRight className="h-3 w-3" />
              <span>{dockTab === "chat" ? "Pop Out" : copilotOpen ? "AI Active" : "Copilot"}</span>
            </Button>
          </div>
        </div>

        {/* Details: Scrollable Upper Analysis + Sticky Bottom Closeout Footer */}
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
                      <div className="flex items-center gap-1.5 shrink-0">
                        <Button
                          type="button"
                          size="xs"
                          disabled={driftBusyId === sg.suggestion_id}
                          onClick={() => void handleResolveAlertDrift(sg, "map_static")}
                        >
                          <Database className="h-3 w-3 mr-1" /> Map to Static Context
                        </Button>
                        <Button
                          type="button"
                          size="xs"
                          variant="outline"
                          disabled={driftBusyId === sg.suggestion_id}
                          onClick={() => void handleResolveAlertDrift(sg, "teach_lesson")}
                        >
                          <BookOpen className="h-3 w-3 mr-1" /> Teach Lesson
                        </Button>
                      </div>
                    </div>
                  ))}
                </div>
              )}
              <div className="space-y-3 col-span-full">
                <AiTriageCloseoutCard
                  alert={alert}
                  similarAlerts={similarAlerts}
                  triaging={triaging}
                  notesLoading={notesLoading}
                  onRefreshNotes={onRefreshNotes}
                  onOpenAddNote={
                    onAddNoteOnly
                      ? () => {
                          setDialogMode("note");
                          setDialogOpen(true);
                        }
                      : undefined
                  }
                  evidenceSlot={
                    <SourceEvidenceCard
                      alert={alert}
                      provider={provider}
                      mode="summary"
                      onPivotToHunt={(q) => void onPivotToHunt(q)}
                      onAskCopilot={onAskCopilot}
                      onOpenInSource={onOpenInSource ? (id) => void onOpenInSource(id) : undefined}
                    />
                  }
                  onRunAiTriage={onRunAiTriage}
                  onSelectSimilarAlert={onSelectSimilarAlert}
                />
              </div>
            </div>
          </div>

          <QueueCloseoutFooter
            alert={alert}
            provider={provider}
            closeoutNote={closeoutNote}
            onCloseoutNoteChange={onCloseoutNoteChange}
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
            onEscalateToCopilot={() => {
              if (onEscalateOpenCopilot) onEscalateOpenCopilot();
              else onOpenCopilot();
            }}
            enabledIntegrations={enabledIntegrations}
            configuredSecrets={configuredSecrets}
            settings={settings}
            onQueueMutated={onQueueMutated}
            dialogOpen={dialogOpen}
            dialogMode={dialogMode}
            onDialogOpenChange={setDialogOpen}
            onDialogModeChange={setDialogMode}
          />
        </TabsContent>

        <TabsContent ref={evidenceScrollRef} value="evidence" className="sl-scroll-thin flex-1 overflow-y-auto p-3.5 data-[state=inactive]:hidden">
          <SourceEvidenceCard
            alert={alert} provider={provider} mode="full"
            onPivotToHunt={(q) => void onPivotToHunt(q)} onAskCopilot={onAskCopilot}
            onOpenInSource={onOpenInSource ? (id) => void onOpenInSource(id) : undefined}
          />
        </TabsContent>

        <TabsContent value="graph" className="sl-scroll-thin flex-1 overflow-y-auto p-3.5 data-[state=inactive]:hidden">
          <AttackGraphTimelineTab
            alert={alert}
            similarAlerts={similarAlerts}
            onPivotToHunt={onPivotToHunt}
            onPivotToOsint={(ind) => (onPivotToOsint ? onPivotToOsint(ind) : onOpenView("tools"))}
            onSelectSimilarAlert={onSelectSimilarAlert}
          />
        </TabsContent>

        <TabsContent value="chat" className="min-h-0 flex-1 flex-col overflow-hidden data-[state=active]:flex data-[state=inactive]:hidden">
          <QueueCopilotShell
            {...(embeddedCopilotProps ?? copilotBaseProps)}
            alert={alert}
            selectedAlert={alert}
            provider={provider}
            mode="embedded"
            open
            onChangeMode={(nextMode) => {
              onSwitchCopilotMode(nextMode);
              if (nextMode !== "embedded") { onDockTabChange("details"); onOpenCopilot(); }
            }}
            onClose={() => onDockTabChange("details")}
          />
        </TabsContent>

        <TabsContent value="raw" className="sl-scroll-thin flex-1 overflow-y-auto p-3.5 data-[state=inactive]:hidden">
          <div className="mb-2 flex items-center justify-between">
            <span className="font-mono text-xs text-muted-foreground">{alert.source} / {alert.external_id}</span>
            <Button type="button" size="xs" variant="outline" onClick={() => copyWithState(JSON.stringify(alert.raw_json, null, 2), "json")}>
              {copiedJson ? <Check className="h-3 w-3 text-ok-bright" /> : <Copy className="h-3 w-3" />}
              {copiedJson ? "Copied JSON" : "Copy Raw JSON"}
            </Button>
          </div>
          <pre className="overflow-x-auto rounded-md border border-border bg-deep p-3 font-mono text-[0.6875rem] leading-relaxed text-foreground">
            {JSON.stringify(alert.raw_json, null, 2)}
          </pre>
        </TabsContent>
      </Tabs>
      <EvidenceExportModal
        open={exportOpen}
        onOpenChange={setExportOpen}
        scopeType="queue"
        scopeId={alert.id}
        fallbackTitle={alert.title}
        fallbackSummary={closeoutNote || alert.summary}
      />
    </div>
  );
}
