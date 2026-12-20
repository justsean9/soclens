import { soclensApi } from "../ipc/client";
import type { SigmaTranspileResponse } from "../ipc/sigmaStudioApi";
import type {
  ChatTilePane,
  OsintLookupBundle,
  QueueGroupBy,
  QueueSortBy,
  QueueViewMode,
  TileLayoutPreset,
  ViewId,
} from "../types";
import type { LogStreamKind } from "../views/logs/LogsFilterBar";
import type { InspectorTab } from "../views/queue/QueueInspectorSheet";
import type { QueueSortKey } from "../views/queue/QueueTable";
import { isKnownSettingsSection, type SettingsSectionId, type ToolsTabId } from "./navigation";

export const WORKSPACE_UI_STATE_STORAGE_KEY = "soclens_workspace_ui_state_v1";

export type WorkspaceUiSectionKey =
  | "shell"
  | "chat"
  | "queue"
  | "swarm"
  | "settings"
  | "tools"
  | "logs"
  | "knowledge";

export interface ShellUiState {
  activeView: ViewId;
  activeChannelId: string;
  selectedAlertId: string | null;
  activeQueueThreadId: string;
  sidebarCollapsed: boolean;
  sidebarWidth: number;
}

export interface ChatUiState {
  tiledPanes: ChatTilePane[];
  activePaneId: string;
  layoutPreset: TileLayoutPreset;
  preMaximizeSnapshot: { panes: ChatTilePane[]; preset: TileLayoutPreset } | null;
  sidebarOpen: boolean | null;
  sidebarWidth: number;
  scope: "all" | "mine" | "shared";
  lookback: string;
  stepsExpanded: boolean;
  provider: string;
  model: string;
  reasoningEffort: string;
  activePersonaId: string | null;
}

export interface QueueUiState {
  activePresetId: string;
  disabledSources: string[];
  timeframe: string;
  customFrom: string;
  customTo: string;
  tenantFilter: string;
  severity: string;
  lifecycle: string;
  verdictFilter: string;
  sortKey: QueueSortKey;
  sortDir: "asc" | "desc";
  viewMode: QueueViewMode;
  groupBy: QueueGroupBy;
  showVolumeSparkline: boolean;
  dockTab: InspectorTab;
  inspectorExpanded: boolean;
  copilotUserToggled: boolean;
  pinnedAlertId: string | null;
  pinnedThreadId: string;
}

export interface SettingsUiState {
  selectedSection: SettingsSectionId;
  selectedIntegrationId: string | null;
  showTechnicalKeys: boolean;
}

export interface SwarmUiState {
  chatSplitPct: number;
}

export interface ToolsUiState {
  /** Non-persisted compatibility field for untouched ToolsView.tsx. */
  activeTab: ToolsTabId;
  sigmaTemplateId: string;
  sigmaPipeline: string;
  sigmaDialect: string;
  sigmaEarliest: string;
  sigmaLatest: string;
  casesProvider: "servicenow" | "salesforce";
  snowTable: string;
  sfInstanceId: string;
  selectedSnowId: string | null;
  selectedSfId: string | null;
  attackMode: "combined" | "activity" | "sigma";
  attackSelectedId: string;
}

export interface LogsUiState {
  activeStream: LogStreamKind;
  levelFilter: string;
  eventFilter: string;
  moduleFilter: string;
  blockedOnly: boolean;
  liveStream: boolean;
  density: "compact" | "detailed";
  selectedId: string;
}

export interface KnowledgeUiState {
  activeTab: "static" | "library" | "entities" | "tenants";
  statusChip: "all" | "pending" | "approved" | "rejected";
  tenantFilter: string;
  categoryFilter: string;
  sourceFilter: string;
  selectedId: string;
  selectedEntityId: string;
  staticKindFilter: string;
  entityKindFilter: string;
  entityZoom: number;
}

export interface WorkspaceUiState {
  shell: ShellUiState;
  chat: ChatUiState;
  queue: QueueUiState;
  swarm: SwarmUiState;
  settings: SettingsUiState;
  tools: ToolsUiState;
  logs: LogsUiState;
  knowledge: KnowledgeUiState;
}

export interface EphemeralUiState {
  chatDraftsByKey: Record<string, string>;
  chatSearch: string;
  queueSearch: string;
  queueCheckedIds: string[];
  settingsSearch: string;
  sigmaYaml: string | null;
  sigmaTranspileResponse: SigmaTranspileResponse | null;
  osintInput: string;
  osintBundle: OsintLookupBundle | null;
  osintHistory: OsintLookupBundle[];
  casesSearch: string;
  attackSearch: string;
  logsSearch: string;
  logsRunFilter: string;
  logsExpandedIds: string[];
  knowledgeSearch: string;
  staticSearch: string;
  entitySearch: string;
  scrollPositions: Record<string, number>;
}

const VALID_VIEWS = new Set<ViewId>(["free-chat", "queue-chat", "threat", "swarm", "settings", "logs", "knowledge", "tools"]);
const VALID_PRESETS = new Set<TileLayoutPreset>(["auto", "1", "2", "4", "6"]);
const VALID_SCOPES = new Set<"all" | "mine" | "shared">(["all", "mine", "shared"]);
const VALID_SORT_KEYS = new Set<QueueSortBy>([
  "time",
  "source",
  "severity",
  "tenant",
  "rule",
  "status",
  "assignee",
  "verdict",
]);
const VALID_QUEUE_VIEW_MODES = new Set<QueueViewMode>(["table", "split"]);
const VALID_QUEUE_GROUP_BY = new Set<QueueGroupBy>([
  "none",
  "clusters",
  "site",
  "site_prefix",
  "tenant",
  "source",
  "severity",
  "status",
  "entity",
  "verdict",
  "rule",
  "owner",
]);
const VALID_DOCK_TABS = new Set<InspectorTab>(["details", "evidence", "graph", "chat", "raw"]);
const VALID_LOG_STREAMS = new Set<LogStreamKind>(["ALL", "AI_AUDIT", "UI_AUDIT", "APP_RUNTIME", "API_ERROR", "HTTP_WIRE"]);
const VALID_KB_TABS = new Set(["static", "library", "entities", "tenants"]);
const VALID_KB_STATUS = new Set(["all", "pending", "approved", "rejected"]);

const MAX_TILED_PANES = 12;
const MAX_DISABLED_SOURCES = 64;

function isPlainRecord(val: unknown): val is Record<string, unknown> {
  return Boolean(val) && typeof val === "object" && !Array.isArray(val);
}

function own(obj: Record<string, unknown>, key: string): unknown {
  return Object.prototype.hasOwnProperty.call(obj, key) ? obj[key] : undefined;
}

function strOr(val: unknown, fallback: string, maxLen = 256): string {
  return typeof val === "string" ? val.slice(0, maxLen) : fallback;
}

function optStrOr(val: unknown, fallback: string | null, maxLen = 256): string | null {
  if (val === null) return null;
  return typeof val === "string" ? val.slice(0, maxLen) : fallback;
}

function boolOr(val: unknown, fallback: boolean): boolean {
  return typeof val === "boolean" ? val : fallback;
}

function enumOr<T extends string>(val: unknown, allowed: Set<T>, fallback: T): T {
  return typeof val === "string" && allowed.has(val as T) ? (val as T) : fallback;
}

function clampNum(val: unknown, min: number, max: number, fallback: number): number {
  return typeof val === "number" && Number.isFinite(val) ? Math.min(max, Math.max(min, val)) : fallback;
}

function sanitizePane(raw: unknown): ChatTilePane | null {
  if (!isPlainRecord(raw)) return null;
  const paneId = own(raw, "paneId");
  const scopeType = own(raw, "scopeType");
  const scopeId = own(raw, "scopeId");
  const subId = own(raw, "subId");
  if (typeof paneId !== "string" || !paneId.trim()) return null;
  if (scopeType !== "channel" && scopeType !== "queue") return null;
  if (typeof scopeId !== "string") return null;
  const cleanSub = typeof subId === "string" && subId.trim() ? subId.slice(0, 128) : "default";
  const titleOverride = own(raw, "titleOverride");
  const gridSlot = own(raw, "gridSlot");
  const pane: ChatTilePane = {
    paneId: paneId.slice(0, 64),
    scopeType,
    scopeId: scopeId.slice(0, 128),
    subId: cleanSub,
  };
  if (typeof titleOverride === "string" && titleOverride.length > 0) {
    pane.titleOverride = titleOverride.slice(0, 160);
  }
  if (typeof gridSlot === "number" && Number.isInteger(gridSlot) && gridSlot >= 0 && gridSlot < MAX_TILED_PANES) {
    pane.gridSlot = gridSlot;
  }
  return pane;
}

function sanitizePanes(raw: unknown): ChatTilePane[] {
  if (!Array.isArray(raw)) return [];
  const out: ChatTilePane[] = [];
  const seen = new Set<string>();
  for (const item of raw) {
    if (out.length >= MAX_TILED_PANES) break;
    const pane = sanitizePane(item);
    if (pane && !seen.has(pane.paneId)) {
      seen.add(pane.paneId);
      out.push(pane);
    }
  }
  return out;
}

export function createDefaultWorkspaceUiState(): WorkspaceUiState {
  return {
    shell: {
      activeView: "free-chat",
      activeChannelId: "",
      selectedAlertId: null,
      activeQueueThreadId: "default",
      sidebarCollapsed: false,
      sidebarWidth: 260,
    },
    chat: {
      tiledPanes: [],
      activePaneId: "",
      layoutPreset: "1",
      preMaximizeSnapshot: null,
      sidebarOpen: null,
      sidebarWidth: 264,
      scope: "all",
      lookback: "-7d",
      stepsExpanded: false,
      provider: "",
      model: "__auto__",
      reasoningEffort: "__auto__",
      activePersonaId: null,
    },
    queue: {
      activePresetId: "all_open",
      disabledSources: [],
      timeframe: "any",
      customFrom: "",
      customTo: "",
      tenantFilter: "__all__",
      severity: "ALL",
      lifecycle: "ALL",
      verdictFilter: "__all__",
      sortKey: "time",
      sortDir: "desc",
      viewMode: "table",
      groupBy: "none",
      showVolumeSparkline: false,
      dockTab: "details",
      inspectorExpanded: false,
      copilotUserToggled: false,
      pinnedAlertId: null,
      pinnedThreadId: "default",
    },
    swarm: { chatSplitPct: 40 },
    settings: { selectedSection: "profile", selectedIntegrationId: null, showTechnicalKeys: false },
    tools: {
      activeTab: "sigma",
      sigmaTemplateId: "encoded_powershell",
      sigmaPipeline: "__default__",
      sigmaDialect: "spl",
      sigmaEarliest: "-24h",
      sigmaLatest: "now",
      casesProvider: "servicenow",
      snowTable: "sn_customerservice_case",
      sfInstanceId: "",
      selectedSnowId: null,
      selectedSfId: null,
      attackMode: "combined",
      attackSelectedId: "T1059.001",
    },
    logs: {
      activeStream: "ALL",
      levelFilter: "ALL",
      eventFilter: "ALL",
      moduleFilter: "ALL",
      blockedOnly: false,
      liveStream: true,
      density: "compact",
      selectedId: "",
    },
    knowledge: {
      activeTab: "library",
      statusChip: "all",
      tenantFilter: "__all__",
      categoryFilter: "__all__",
      sourceFilter: "__all__",
      selectedId: "",
      selectedEntityId: "",
      staticKindFilter: "all",
      entityKindFilter: "all",
      entityZoom: 1,
    },
  };
}

function createDefaultEphemeralState(): EphemeralUiState {
  return {
    chatDraftsByKey: {},
    chatSearch: "",
    queueSearch: "",
    queueCheckedIds: [],
    settingsSearch: "",
    sigmaYaml: null,
    sigmaTranspileResponse: null,
    osintInput: "",
    osintBundle: null,
    osintHistory: [],
    casesSearch: "",
    attackSearch: "",
    logsSearch: "",
    logsRunFilter: "",
    logsExpandedIds: [],
    knowledgeSearch: "",
    staticSearch: "",
    entitySearch: "",
    scrollPositions: {},
  };
}

export function sanitizeWorkspaceUiState(raw: unknown): WorkspaceUiState {
  const def = createDefaultWorkspaceUiState();
  if (!isPlainRecord(raw)) return def;

  const sh = own(raw, "shell");
  if (isPlainRecord(sh)) {
    def.shell = {
      activeView: enumOr(own(sh, "activeView"), VALID_VIEWS, def.shell.activeView),
      activeChannelId: strOr(own(sh, "activeChannelId"), def.shell.activeChannelId, 128),
      selectedAlertId: optStrOr(own(sh, "selectedAlertId"), def.shell.selectedAlertId, 128),
      activeQueueThreadId: strOr(own(sh, "activeQueueThreadId"), def.shell.activeQueueThreadId, 128) || "default",
      sidebarCollapsed: boolOr(own(sh, "sidebarCollapsed"), def.shell.sidebarCollapsed),
      sidebarWidth: clampNum(own(sh, "sidebarWidth"), 240, 360, def.shell.sidebarWidth),
    };
  }

  const ch = own(raw, "chat");
  if (isPlainRecord(ch)) {
    const rawSnap = own(ch, "preMaximizeSnapshot");
    let preMaximizeSnapshot: ChatUiState["preMaximizeSnapshot"] = null;
    if (isPlainRecord(rawSnap)) {
      const snapPanes = sanitizePanes(own(rawSnap, "panes"));
      if (snapPanes.length > 1) {
        preMaximizeSnapshot = {
          panes: snapPanes,
          preset: enumOr(own(rawSnap, "preset"), VALID_PRESETS, "auto"),
        };
      }
    }
    const rawSbOpen = own(ch, "sidebarOpen");
    def.chat = {
      tiledPanes: sanitizePanes(own(ch, "tiledPanes")),
      activePaneId: strOr(own(ch, "activePaneId"), "", 64),
      layoutPreset: enumOr(own(ch, "layoutPreset"), VALID_PRESETS, "1"),
      preMaximizeSnapshot,
      sidebarOpen: typeof rawSbOpen === "boolean" ? rawSbOpen : null,
      sidebarWidth: clampNum(own(ch, "sidebarWidth"), 180, 480, def.chat.sidebarWidth),
      scope: enumOr(own(ch, "scope"), VALID_SCOPES, def.chat.scope),
      lookback: strOr(own(ch, "lookback"), def.chat.lookback, 32),
      stepsExpanded: boolOr(own(ch, "stepsExpanded"), def.chat.stepsExpanded),
      provider: strOr(own(ch, "provider"), def.chat.provider, 64),
      model: strOr(own(ch, "model"), def.chat.model, 160),
      reasoningEffort: strOr(own(ch, "reasoningEffort"), def.chat.reasoningEffort, 32),
      activePersonaId: optStrOr(own(ch, "activePersonaId"), def.chat.activePersonaId, 128),
    };
  }

  const q = own(raw, "queue");
  if (isPlainRecord(q)) {
    const rawDis = own(q, "disabledSources");
    const disabledSources = Array.isArray(rawDis)
      ? rawDis.filter((x): x is string => typeof x === "string" && x.length > 0).slice(0, MAX_DISABLED_SOURCES)
      : [];
    def.queue = {
      activePresetId: strOr(own(q, "activePresetId"), def.queue.activePresetId, 64),
      disabledSources,
      timeframe: strOr(own(q, "timeframe"), def.queue.timeframe, 32),
      customFrom: strOr(own(q, "customFrom"), def.queue.customFrom, 64),
      customTo: strOr(own(q, "customTo"), def.queue.customTo, 64),
      tenantFilter: strOr(own(q, "tenantFilter"), def.queue.tenantFilter, 128),
      severity: strOr(own(q, "severity"), def.queue.severity, 32),
      lifecycle: strOr(own(q, "lifecycle"), def.queue.lifecycle, 32),
      verdictFilter: strOr(own(q, "verdictFilter"), def.queue.verdictFilter, 64),
      sortKey: enumOr(own(q, "sortKey") ?? own(q, "sortBy"), VALID_SORT_KEYS, def.queue.sortKey) as QueueSortKey,
      sortDir: own(q, "sortDir") === "asc" ? "asc" : "desc",
      viewMode: enumOr(own(q, "viewMode"), VALID_QUEUE_VIEW_MODES, def.queue.viewMode),
      groupBy: enumOr(own(q, "groupBy"), VALID_QUEUE_GROUP_BY, def.queue.groupBy),
      showVolumeSparkline: boolOr(own(q, "showVolumeSparkline"), def.queue.showVolumeSparkline),
      dockTab: enumOr(own(q, "dockTab"), VALID_DOCK_TABS, def.queue.dockTab),
      inspectorExpanded: boolOr(own(q, "inspectorExpanded"), def.queue.inspectorExpanded),
      copilotUserToggled: boolOr(own(q, "copilotUserToggled"), def.queue.copilotUserToggled),
      pinnedAlertId: optStrOr(own(q, "pinnedAlertId"), def.queue.pinnedAlertId, 128),
      pinnedThreadId: strOr(own(q, "pinnedThreadId"), def.queue.pinnedThreadId, 128) || "default",
    };
  }

  const sw = own(raw, "swarm");
  if (isPlainRecord(sw)) {
    def.swarm = {
      chatSplitPct: Math.round(clampNum(own(sw, "chatSplitPct"), 28, 56, def.swarm.chatSplitPct)),
    };
  }

  const st = own(raw, "settings");
  if (isPlainRecord(st)) {
    const sec = own(st, "selectedSection");
    def.settings = {
      selectedSection: typeof sec === "string" && isKnownSettingsSection(sec) ? sec : "profile",
      selectedIntegrationId: optStrOr(own(st, "selectedIntegrationId"), null, 128),
      showTechnicalKeys: boolOr(own(st, "showTechnicalKeys"), false),
    };
  }
  if (def.shell.activeView === "logs") {
    def.shell.activeView = "settings";
    def.settings.selectedSection = "forensic_logs";
    def.settings.selectedIntegrationId = null;
  } else if (def.shell.activeView === "tools") {
    def.shell.activeView = "threat";
  }

  const tl = own(raw, "tools");
  if (isPlainRecord(tl)) {
    const cp = own(tl, "casesProvider");
    const am = own(tl, "attackMode");
    def.tools = {
      activeTab: def.tools.activeTab,
      sigmaTemplateId: strOr(own(tl, "sigmaTemplateId"), def.tools.sigmaTemplateId, 128),
      sigmaPipeline: strOr(own(tl, "sigmaPipeline"), def.tools.sigmaPipeline, 128),
      sigmaDialect: strOr(own(tl, "sigmaDialect"), def.tools.sigmaDialect, 32),
      sigmaEarliest: strOr(own(tl, "sigmaEarliest"), def.tools.sigmaEarliest, 64),
      sigmaLatest: strOr(own(tl, "sigmaLatest"), def.tools.sigmaLatest, 64),
      casesProvider: cp === "salesforce" ? "salesforce" : "servicenow",
      snowTable: strOr(own(tl, "snowTable"), def.tools.snowTable, 128),
      sfInstanceId: strOr(own(tl, "sfInstanceId"), def.tools.sfInstanceId, 128),
      selectedSnowId: optStrOr(own(tl, "selectedSnowId"), def.tools.selectedSnowId, 128),
      selectedSfId: optStrOr(own(tl, "selectedSfId"), def.tools.selectedSfId, 128),
      attackMode: am === "activity" || am === "sigma" ? am : "combined",
      attackSelectedId: strOr(own(tl, "attackSelectedId"), def.tools.attackSelectedId, 64),
    };
  }

  const lg = own(raw, "logs");
  if (isPlainRecord(lg)) {
    def.logs = {
      activeStream: enumOr(own(lg, "activeStream"), VALID_LOG_STREAMS, def.logs.activeStream),
      levelFilter: strOr(own(lg, "levelFilter"), def.logs.levelFilter, 32),
      eventFilter: strOr(own(lg, "eventFilter"), def.logs.eventFilter, 128),
      moduleFilter: strOr(own(lg, "moduleFilter"), def.logs.moduleFilter, 128),
      blockedOnly: boolOr(own(lg, "blockedOnly"), def.logs.blockedOnly),
      liveStream: boolOr(own(lg, "liveStream"), def.logs.liveStream),
      density: own(lg, "density") === "detailed" ? "detailed" : "compact",
      selectedId: strOr(own(lg, "selectedId"), def.logs.selectedId, 128),
    };
  }

  const kb = own(raw, "knowledge");
  if (isPlainRecord(kb)) {
    def.knowledge = {
      activeTab: enumOr(own(kb, "activeTab"), VALID_KB_TABS, def.knowledge.activeTab) as KnowledgeUiState["activeTab"],
      statusChip: enumOr(own(kb, "statusChip"), VALID_KB_STATUS, def.knowledge.statusChip) as KnowledgeUiState["statusChip"],
      tenantFilter: strOr(own(kb, "tenantFilter"), def.knowledge.tenantFilter, 128),
      categoryFilter: strOr(own(kb, "categoryFilter"), def.knowledge.categoryFilter, 64),
      sourceFilter: strOr(own(kb, "sourceFilter"), def.knowledge.sourceFilter, 64),
      selectedId: strOr(own(kb, "selectedId"), def.knowledge.selectedId, 128),
      selectedEntityId: strOr(own(kb, "selectedEntityId"), def.knowledge.selectedEntityId, 128),
      staticKindFilter: strOr(own(kb, "staticKindFilter"), def.knowledge.staticKindFilter, 64),
      entityKindFilter: strOr(own(kb, "entityKindFilter"), def.knowledge.entityKindFilter, 64),
      entityZoom: clampNum(own(kb, "entityZoom"), 0.5, 2.0, def.knowledge.entityZoom),
    };
  }

  return def;
}

let cachedState: WorkspaceUiState | null = null;
let ephemeralState: EphemeralUiState = createDefaultEphemeralState();
const dirtyFields = new Map<WorkspaceUiSectionKey, Set<string>>();
const pendingBackendPatches: Partial<WorkspaceUiState> = {};
let backendSyncTimer: ReturnType<typeof setTimeout> | null = null;
const subscribers = new Set<(state: WorkspaceUiState) => void>();

function readFromLocalStorage(): WorkspaceUiState {
  if (typeof window === "undefined") return createDefaultWorkspaceUiState();
  try {
    const raw = window.localStorage.getItem(WORKSPACE_UI_STATE_STORAGE_KEY);
    if (!raw) return createDefaultWorkspaceUiState();
    return sanitizeWorkspaceUiState(JSON.parse(raw));
  } catch {
    return createDefaultWorkspaceUiState();
  }
}

function stripNonPersistedFields(state: WorkspaceUiState): Record<string, unknown> {
  const { activeTab: _ignoredToolsTab, ...persistedTools } = state.tools;
  void _ignoredToolsTab;
  return { ...state, tools: persistedTools };
}

function writeToLocalStorage(state: WorkspaceUiState): void {
  if (typeof window === "undefined") return;
  try {
    window.localStorage.setItem(WORKSPACE_UI_STATE_STORAGE_KEY, JSON.stringify(stripNonPersistedFields(state)));
  } catch {
    /* ignore storage quota errors */
  }
}

function notifySubscribers(state: WorkspaceUiState): void {
  for (const fn of subscribers) {
    try {
      fn(state);
    } catch {
      /* ignore subscriber errors */
    }
  }
}

export function loadWorkspaceUiState(): WorkspaceUiState {
  if (!cachedState) {
    cachedState = readFromLocalStorage();
  }
  return cachedState;
}

export type WorkspaceUiSectionPatch<K extends WorkspaceUiSectionKey> =
  K extends "queue"
    ? Partial<Omit<QueueUiState, "sortKey"> & { sortKey: QueueSortBy }>
    : Partial<WorkspaceUiState[K]>;

export function saveWorkspaceUiStatePatch<K extends WorkspaceUiSectionKey>(
  section: K,
  patch: WorkspaceUiSectionPatch<K>,
): WorkspaceUiState {
  const current = loadWorkspaceUiState();
  const mergedRaw: WorkspaceUiState = {
    ...current,
    [section]: { ...current[section], ...patch },
  };
  const next = sanitizeWorkspaceUiState(mergedRaw);
  cachedState = next;
  let secDirty = dirtyFields.get(section);
  if (!secDirty) {
    secDirty = new Set<string>();
    dirtyFields.set(section, secDirty);
  }
  for (const k of Object.keys(patch)) {
    secDirty.add(k);
  }
  writeToLocalStorage(next);

  const existingSectionPatch = pendingBackendPatches[section];
  const sectionPayload =
    section === "tools"
      ? (() => {
          const { activeTab: _ignoredToolsTab, ...rest } = next.tools;
          void _ignoredToolsTab;
          return rest;
        })()
      : next[section];
  (pendingBackendPatches as Record<string, unknown>)[section] = {
    ...(isPlainRecord(existingSectionPatch) ? existingSectionPatch : {}),
    ...sectionPayload,
  };

  if (backendSyncTimer) clearTimeout(backendSyncTimer);
  backendSyncTimer = setTimeout(() => {
    backendSyncTimer = null;
    const payload: Partial<WorkspaceUiState> = { ...pendingBackendPatches };
    for (const k of Object.keys(pendingBackendPatches) as WorkspaceUiSectionKey[]) {
      delete pendingBackendPatches[k];
    }
    if (Object.keys(payload).length > 0 && typeof soclensApi.saveWorkspaceUiState === "function") {
      void soclensApi.saveWorkspaceUiState(payload).catch(() => {});
    }
  }, 200);

  return next;
}

export function hydrateWorkspaceUiStateFromBackend(remote: unknown): boolean {
  if (!isPlainRecord(remote) || Object.keys(remote).length === 0) return false;
  const sanitizedRemote = sanitizeWorkspaceUiState(remote);
  const current = loadWorkspaceUiState();
  const next: WorkspaceUiState = { ...current };
  let changed = false;

  for (const section of ["shell", "chat", "queue", "swarm", "settings", "tools", "logs", "knowledge"] as const) {
    if (!Object.prototype.hasOwnProperty.call(remote, section)) {
      continue;
    }
    const rawSec = own(remote, section);
    if (!isPlainRecord(rawSec)) continue;
    const secDirty = dirtyFields.get(section);
    const mergedSec: Record<string, unknown> = { ...(current[section] as unknown as Record<string, unknown>) };
    const remoteSec = sanitizedRemote[section] as unknown as Record<string, unknown>;
    let secChanged = false;
    for (const k of Object.keys(remoteSec)) {
      if (!Object.prototype.hasOwnProperty.call(rawSec, k)) continue;
      if (secDirty?.has(k)) continue;
      if (JSON.stringify(mergedSec[k]) !== JSON.stringify(remoteSec[k])) {
        mergedSec[k] = remoteSec[k];
        secChanged = true;
      }
    }
    if (secChanged) {
      (next as unknown as Record<string, unknown>)[section] = mergedSec;
      changed = true;
    }
  }

  if (changed) {
    cachedState = next;
    writeToLocalStorage(next);
    notifySubscribers(next);
  }
  return changed;
}

export function subscribeWorkspaceUiState(fn: (state: WorkspaceUiState) => void): () => void {
  subscribers.add(fn);
  return () => {
    subscribers.delete(fn);
  };
}

export function getEphemeralUiState(): EphemeralUiState {
  return ephemeralState;
}

export function updateEphemeralUiState(patch: Partial<EphemeralUiState>): void {
  ephemeralState = { ...ephemeralState, ...patch };
}

export function getChatDraft(key: string): string {
  return key ? (ephemeralState.chatDraftsByKey[key] ?? "") : "";
}

export function setChatDraft(key: string, draft: string): void {
  if (!key) return;
  if (!draft) {
    if (Object.prototype.hasOwnProperty.call(ephemeralState.chatDraftsByKey, key)) {
      const next = { ...ephemeralState.chatDraftsByKey };
      delete next[key];
      ephemeralState = { ...ephemeralState, chatDraftsByKey: next };
    }
    return;
  }
  ephemeralState = {
    ...ephemeralState,
    chatDraftsByKey: { ...ephemeralState.chatDraftsByKey, [key]: draft },
  };
}

export function getScrollPosition(key: string): number {
  return ephemeralState.scrollPositions[key] ?? 0;
}

export function setScrollPosition(key: string, top: number): void {
  if (!key || !Number.isFinite(top) || top < 0) return;
  ephemeralState = {
    ...ephemeralState,
    scrollPositions: { ...ephemeralState.scrollPositions, [key]: top },
  };
}

export function resetWorkspaceUiStateStore(opts?: { keepDurable?: boolean }): void {
  if (backendSyncTimer) {
    clearTimeout(backendSyncTimer);
    backendSyncTimer = null;
  }
  for (const k of Object.keys(pendingBackendPatches) as WorkspaceUiSectionKey[]) {
    delete pendingBackendPatches[k];
  }
  ephemeralState = createDefaultEphemeralState();
  if (!opts?.keepDurable) {
    cachedState = null;
    dirtyFields.clear();
  }
}
