import {
  CheckCircle2,
  CheckSquare,
  Copy,
  Eye,
  EyeOff,
  FileText,
  Filter,
  GitMerge,
  Layers,
  PanelRightOpen,
  Play,
  RotateCcw,
  Search,
  Sparkles,
  Trash2,
  UserCheck,
} from "lucide-react";
import type { ContextMenuItem, ContextMenuSection } from "../../components/chat/ChatContextMenu";
import { copyTextSafely } from "../../lib/clipboard";
import {
  canQuickReopenInProgress,
  canQuickStartInProgress,
  isAlertClosedByWorkflow,
} from "../../lib/esWorkflow/workflow";
import { getHydratedAlertTitle } from "../../lib/queueHydrate";
import type { AlertCluster } from "../../lib/queueGrouping";
import type { AlertQueueItem, ProviderDescriptor } from "../../types";
import type { QueueSavedViewItem, QueueSourcePillItem } from "./AppSidebarQueueTree";

export interface BuildSourceMenuParams {
  source: QueueSourcePillItem;
  allSourcesEnabled: boolean;
  noneSourcesEnabled: boolean;
  onToggleSource: (sourceId: string) => void;
  onSoloSource?: (sourceId: string) => void;
  onEnableAllSources: () => void;
  onDisableAllSources?: () => void;
  onFilterSourceInQuery?: (sourceId: string) => void;
}

export function buildSourceContextMenuSections({
  source,
  allSourcesEnabled,
  noneSourcesEnabled,
  onToggleSource,
  onSoloSource,
  onEnableAllSources,
  onDisableAllSources,
  onFilterSourceInQuery,
}: BuildSourceMenuParams): ContextMenuSection[] {
  const toggleItems: ContextMenuItem[] = [
    {
      id: "toggle-source",
      label: source.enabled ? "Turn off source" : "Turn on source",
      icon: source.enabled ? <EyeOff className="h-3.5 w-3.5" /> : <CheckSquare className="h-3.5 w-3.5" />,
      onSelect: () => onToggleSource(source.id),
    },
  ];
  if (onSoloSource) {
    toggleItems.push({
      id: "solo-source",
      label: "Only this source",
      icon: <Filter className="h-3.5 w-3.5" />,
      shortcut: "Alt+Click",
      onSelect: () => onSoloSource(source.id),
    });
  }
  if (onFilterSourceInQuery) {
    toggleItems.push({
      id: "filter-source-query",
      label: "Filter in search",
      icon: <Search className="h-3.5 w-3.5" />,
      onSelect: () => onFilterSourceInQuery(source.id),
    });
  }

  const bulkItems: ContextMenuItem[] = [
    {
      id: "enable-all-sources",
      label: "Turn on all sources",
      icon: <CheckSquare className="h-3.5 w-3.5" />,
      disabled: allSourcesEnabled,
      onSelect: onEnableAllSources,
    },
  ];
  if (onDisableAllSources) {
    bulkItems.push({
      id: "disable-all-sources",
      label: "Turn off all sources",
      icon: <EyeOff className="h-3.5 w-3.5" />,
      disabled: noneSourcesEnabled,
      onSelect: onDisableAllSources,
    });
  }

  return [
    { id: "source-toggle", items: toggleItems },
    { id: "source-bulk", items: bulkItems },
  ];
}

export interface BuildSavedViewMenuParams {
  view: QueueSavedViewItem;
  query?: string;
  onSelectPreset: (presetId: string) => void;
  onDeleteSavedView: (presetId: string) => void;
}

export function buildSavedViewContextMenuSections({
  view,
  query,
  onSelectPreset,
  onDeleteSavedView,
}: BuildSavedViewMenuParams): ContextMenuSection[] {
  return [
    {
      id: "saved-view-open",
      items: [
        {
          id: "apply-saved-view",
          label: "Apply view",
          icon: <Eye className="h-3.5 w-3.5" />,
          onSelect: () => onSelectPreset(view.id),
        },
        {
          id: "copy-saved-view-query",
          label: "Copy query",
          icon: <Copy className="h-3.5 w-3.5" />,
          disabled: !query,
          onSelect: () => {
            if (query) void copyTextSafely(query);
          },
        },
      ],
    },
    {
      id: "saved-view-manage",
      items: [
        {
          id: "delete-saved-view",
          label: "Delete saved view",
          icon: <Trash2 className="h-3.5 w-3.5" />,
          destructive: true,
          onSelect: () => onDeleteSavedView(view.id),
        },
      ],
    },
  ];
}

export interface BuildAlertMenuParams {
  alert: AlertQueueItem;
  provider?: ProviderDescriptor | null;
  sourceLabel: string;
  site?: string;
  isChecked: boolean;
  cluster?: AlertCluster;
  sameTenantSiteAlertIds: string[];
  onOpenInspector: (alert: AlertQueueItem) => void;
  onToggleChecked: (alertId: string) => void;
  onSelectAlertIds?: (alertIds: string[]) => void;
  onAssignToSelf?: (alert: AlertQueueItem) => void;
  onQuickStartInProgress?: (alert: AlertQueueItem) => void;
  onQuickReopen?: (alert: AlertQueueItem) => void;
  onAddNote: (alert: AlertQueueItem) => void;
  onOpenCloseout: (alert: AlertQueueItem) => void;
  onRunAiTriage?: (alert: AlertQueueItem) => void;
  onCorrelateCluster?: (alertIds: string[]) => void;
  onFilterBySite?: (site: string) => void;
  onFilterBySource?: (source: string) => void;
}

export function buildAlertContextMenuSections({
  alert,
  provider,
  sourceLabel,
  site,
  isChecked,
  cluster,
  sameTenantSiteAlertIds,
  onOpenInspector,
  onToggleChecked,
  onSelectAlertIds,
  onAssignToSelf,
  onQuickStartInProgress,
  onQuickReopen,
  onAddNote,
  onOpenCloseout,
  onRunAiTriage,
  onCorrelateCluster,
  onFilterBySite,
  onFilterBySource,
}: BuildAlertMenuParams): ContextMenuSection[] {
  const inspectItems: ContextMenuItem[] = [
    {
      id: "open-inspector",
      label: "Open inspector",
      icon: <PanelRightOpen className="h-3.5 w-3.5" />,
      shortcut: "Enter",
      onSelect: () => onOpenInspector(alert),
    },
    {
      id: "toggle-select-alert",
      label: isChecked ? "Deselect alert" : "Select alert",
      icon: <CheckSquare className="h-3.5 w-3.5" />,
      shortcut: "x",
      onSelect: () => onToggleChecked(alert.id),
    },
  ];
  if (cluster && cluster.alertIds.length > 1 && onSelectAlertIds) {
    inspectItems.push({
      id: "select-cluster",
      label: `Select cluster (${cluster.alertIds.length})`,
      icon: <Layers className="h-3.5 w-3.5" />,
      onSelect: () => onSelectAlertIds(cluster.alertIds),
    });
  }
  if (site && sameTenantSiteAlertIds.length > 1 && onSelectAlertIds) {
    inspectItems.push({
      id: "select-site",
      label: `Select all in ${site}`,
      icon: <Layers className="h-3.5 w-3.5" />,
      onSelect: () => onSelectAlertIds(sameTenantSiteAlertIds),
    });
  }

  const triageItems: ContextMenuItem[] = [];
  if (onQuickStartInProgress && canQuickStartInProgress(alert, provider)) {
    triageItems.push({
      id: "quick-start-in-progress",
      label: "Start (In-progress)",
      icon: <Play className="h-3.5 w-3.5 text-cyan-bright" />,
      onSelect: () => onQuickStartInProgress(alert),
    });
  }
  if (onQuickReopen && isAlertClosedByWorkflow(alert, provider) && canQuickReopenInProgress(alert, provider)) {
    triageItems.push({
      id: "quick-reopen-in-progress",
      label: "Reopen (In-progress)",
      icon: <RotateCcw className="h-3.5 w-3.5 text-warn-bright" />,
      onSelect: () => onQuickReopen(alert),
    });
  }
  if (onAssignToSelf) {
    triageItems.push({
      id: "assign-self",
      label: "Assign to me",
      icon: <UserCheck className="h-3.5 w-3.5" />,
      shortcut: "a",
      onSelect: () => onAssignToSelf(alert),
    });
  }
  triageItems.push(
    {
      id: "add-note",
      label: "Add note...",
      icon: <FileText className="h-3.5 w-3.5" />,
      shortcut: "e / n",
      onSelect: () => onAddNote(alert),
    },
    {
      id: "closeout-alert",
      label: "Close out...",
      icon: <CheckCircle2 className="h-3.5 w-3.5" />,
      shortcut: "c",
      onSelect: () => onOpenCloseout(alert),
    },
  );
  if (onRunAiTriage) {
    triageItems.push({
      id: "run-ai-triage",
      label: "Run AI triage",
      icon: <Sparkles className="h-3.5 w-3.5" />,
      onSelect: () => onRunAiTriage(alert),
    });
  }
  if (cluster && cluster.alertIds.length > 1 && onCorrelateCluster) {
    triageItems.push({
      id: "correlate-cluster",
      label: "Correlate cluster",
      icon: <GitMerge className="h-3.5 w-3.5" />,
      onSelect: () => onCorrelateCluster(cluster.alertIds),
    });
  }

  const pivotItems: ContextMenuItem[] = [];
  if (site && onFilterBySite) {
    pivotItems.push({
      id: "filter-by-site",
      label: `Filter by site: ${site}`,
      icon: <Filter className="h-3.5 w-3.5" />,
      onSelect: () => onFilterBySite(site),
    });
  }
  if (onFilterBySource) {
    pivotItems.push({
      id: "filter-by-source",
      label: `Filter by source: ${sourceLabel}`,
      icon: <Filter className="h-3.5 w-3.5" />,
      onSelect: () => onFilterBySource(alert.source),
    });
  }

  const copyItems: ContextMenuItem[] = [
    {
      id: "copy-event-id",
      label: "Copy Event ID",
      icon: <Copy className="h-3.5 w-3.5" />,
      onSelect: () => {
        void copyTextSafely(alert.external_id || alert.id);
      },
    },
    {
      id: "copy-rule-name",
      label: "Copy Rule Name",
      icon: <Copy className="h-3.5 w-3.5" />,
      onSelect: () => {
        void copyTextSafely(getHydratedAlertTitle(alert));
      },
    },
  ];

  const sections: ContextMenuSection[] = [
    { id: "alert-inspect", items: inspectItems },
    { id: "alert-triage", items: triageItems },
  ];
  if (pivotItems.length > 0) sections.push({ id: "alert-pivot", items: pivotItems });
  sections.push({ id: "alert-copy", items: copyItems });
  return sections;
}

export interface BuildQueueRowMenuParams {
  alert: AlertQueueItem;
  provider?: ProviderDescriptor | null;
  displayAlerts: readonly AlertQueueItem[];
  siteByAlertId: ReadonlyMap<string, string>;
  sourceLabel: string;
  checkedIds: ReadonlySet<string>;
  cluster?: AlertCluster;
  onOpenInspector: (alert: AlertQueueItem) => void;
  onToggleChecked: (alertId: string) => void;
  onSelectAlertIds: (alertIds: string[]) => void;
  onAssignToSelf: (alert: AlertQueueItem) => void;
  onQuickStartInProgress?: (alert: AlertQueueItem) => void;
  onQuickReopen?: (alert: AlertQueueItem) => void;
  onAddNote: (alert: AlertQueueItem) => void;
  onOpenCloseout: (alert: AlertQueueItem) => void;
  onRunAiTriage?: (alert: AlertQueueItem) => void;
  onCorrelateCluster: (alertIds: string[]) => void;
  onFilterBySite: (site: string) => void;
  onFilterBySource: (source: string) => void;
}

export function buildQueueRowContextMenuSections(params: BuildQueueRowMenuParams): ContextMenuSection[] {
  const { alert, displayAlerts, siteByAlertId, checkedIds, ...rest } = params;
  const site = siteByAlertId.get(alert.id) ?? alert.evidence?.endpoint?.site_name ?? "";
  const sameTenantSiteAlertIds = site
    ? displayAlerts
        .filter((a) => a.tenant_id === alert.tenant_id && (siteByAlertId.get(a.id) ?? a.evidence?.endpoint?.site_name ?? "") === site)
        .map((a) => a.id)
    : [];
  return buildAlertContextMenuSections({
    alert,
    site: site || undefined,
    isChecked: checkedIds.has(alert.id),
    sameTenantSiteAlertIds,
    ...rest,
  });
}
