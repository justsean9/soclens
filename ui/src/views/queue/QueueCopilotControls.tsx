import { BookOpen, ChevronDown, ChevronUp, LayoutGrid, Pencil, RefreshCw, Square, Wrench } from "lucide-react";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Input } from "../../components/ui/input";
import { Switch } from "../../components/ui/switch";
import type {
  AlertQueueItem, AlertTriageThread, Persona, ProviderDescriptor, QueueFloatingRect, SocLearningEntry,
} from "../../types";

export const AUTO_SENTINEL = "__auto__";
export const MANUAL_MODEL_SENTINEL = "__manual__";
export const MIN_FLOATING_WIDTH = 360;
export const MIN_FLOATING_HEIGHT = 340;
export const MIN_DOCKED_WIDTH = 360;
export const MAX_DOCKED_WIDTH = 680;
export const FLOATING_MARGIN = 16;
export const FLOATING_TOP_MARGIN = 52;
export const FLOATING_BOTTOM_MARGIN = 34;
export const FALLBACK_PROVIDERS = [
  "ollama", "openai", "anthropic", "gemini",
  "m365_copilot", "copilot_studio", "copilot_directline", "security_copilot",
];

export interface QuickPromptChip { id: string; label: string; prompt: string; }

export function resolveEffectiveZoom(uiZoom?: number): number {
  if (typeof uiZoom === "number" && Number.isFinite(uiZoom) && uiZoom > 0) return uiZoom;
  if (typeof document !== "undefined") {
    const raw = (document.documentElement.style.zoom || "").trim();
    if (raw) {
      const parsed = Number.parseFloat(raw);
      if (Number.isFinite(parsed) && parsed > 0) return raw.endsWith("%") ? parsed / 100 : parsed;
    }
  }
  return 1;
}

export function getScaledViewport(uiZoom?: number): { vw: number; vh: number; zoom: number } {
  const zoom = resolveEffectiveZoom(uiZoom);
  if (typeof window === "undefined") return { vw: 1280, vh: 800, zoom };
  return { vw: window.innerWidth / zoom, vh: window.innerHeight / zoom, zoom };
}

export function bindPointerSession(onMove: (ev: PointerEvent) => void, onDone: () => void): () => void {
  const finish = () => {
    window.removeEventListener("pointermove", onMove);
    window.removeEventListener("pointerup", finish);
    window.removeEventListener("pointercancel", finish);
    onDone();
  };
  window.addEventListener("pointermove", onMove);
  window.addEventListener("pointerup", finish);
  window.addEventListener("pointercancel", finish);
  return () => {
    window.removeEventListener("pointermove", onMove);
    window.removeEventListener("pointerup", finish);
    window.removeEventListener("pointercancel", finish);
  };
}

export function clampFloatingRect(rect: QueueFloatingRect, viewportW: number, viewportH: number): QueueFloatingRect {
  const vw = Number.isFinite(viewportW) && viewportW >= 200 ? viewportW : 1280;
  const vh = Number.isFinite(viewportH) && viewportH >= 200 ? viewportH : 800;
  const width = Math.round(Math.min(Math.max(MIN_FLOATING_WIDTH, rect.width || 440), Math.max(MIN_FLOATING_WIDTH, vw - FLOATING_MARGIN * 2)));
  const height = Math.round(Math.min(Math.max(MIN_FLOATING_HEIGHT, rect.height || 580), Math.max(MIN_FLOATING_HEIGHT, vh - FLOATING_TOP_MARGIN - FLOATING_BOTTOM_MARGIN)));
  const x = Math.round(Math.min(Math.max(FLOATING_MARGIN, rect.x), Math.max(FLOATING_MARGIN, vw - width - FLOATING_MARGIN)));
  const y = Math.round(Math.min(Math.max(FLOATING_TOP_MARGIN, rect.y), Math.max(FLOATING_TOP_MARGIN, vh - height - FLOATING_BOTTOM_MARGIN)));
  return { x, y, width, height };
}

export function computeExpandedFloatingRect(viewportW: number, viewportH: number): QueueFloatingRect {
  const vw = Number.isFinite(viewportW) && viewportW >= 200 ? viewportW : 1280;
  const vh = Number.isFinite(viewportH) && viewportH >= 200 ? viewportH : 800;
  const width = Math.round(Math.min(760, Math.max(MIN_FLOATING_WIDTH, vw - 40)));
  const height = Math.round(Math.min(760, Math.max(MIN_FLOATING_HEIGHT, vh - FLOATING_TOP_MARGIN - FLOATING_BOTTOM_MARGIN)));
  const maxY = Math.max(FLOATING_TOP_MARGIN, vh - height - FLOATING_BOTTOM_MARGIN);
  const y = Math.round(Math.min(Math.max(FLOATING_TOP_MARGIN, Math.floor((vh - height) / 2)), maxY));
  return { x: Math.round(Math.max(20, vw - width - 20)), y, width, height };
}

export function clampDockedWidth(width: number): number {
  return Number.isFinite(width) ? Math.round(Math.min(MAX_DOCKED_WIDTH, Math.max(MIN_DOCKED_WIDTH, width))) : 420;
}

export function buildQuickPrompts(alert: AlertQueueItem | null, provider: ProviderDescriptor | null): QuickPromptChip[] {
  if (!alert) return [];
  const cardType = (alert.evidence?.ui_card_type || provider?.ui_card_type || alert.source_category || provider?.category || "").toLowerCase();
  const ref = `${alert.external_id} (${alert.title})`;
  const tenant = alert.tenant_id || "default";
  const entities = alert.entities.slice(0, 5).join(", ") || "none listed";

  if (cardType === "email_security") {
    return [
      { id: "email-auth", label: "Analyze SPF/DKIM/DMARC & Spoofing", prompt: `Analyze SPF, DKIM, DMARC alignment, Reply-To/Return-Path mismatches, and sender spoofing indicators for email alert ${ref} in tenant ${tenant}.` },
      { id: "email-links", label: "Inspect Links & Attachments", prompt: `Inspect all extracted links, domain ages, attachment hashes, and verdicts for email alert ${ref} (entities: ${entities}). Highlight the highest-risk artifacts.` },
      { id: "email-closeout", label: "Draft User Notification & Closeout", prompt: `Draft a brief user notification guidance paragraph and a concise 3-4 line SOC closeout note with recommended disposition for email alert ${ref}.` },
    ];
  }
  if (cardType === "endpoint_process" || cardType === "edr") {
    return [
      { id: "edr-tree", label: "Analyze Process Tree & MITRE", prompt: `Analyze the endpoint process tree, command line, binary hash, and mapped MITRE ATT&CK techniques for ${ref} in tenant ${tenant}.` },
      { id: "edr-lateral", label: "Check 7d Lateral Movement", prompt: `Check the last 7 days of sightings and lateral movement indicators for host/user entities (${entities}) in tenant ${tenant}.` },
      { id: "edr-closeout", label: "Draft Closeout Note", prompt: `Provide a clear verdict (FP vs TP), containment recommendation, and a concise 3-4 line closeout note for endpoint alert ${ref}.` },
    ];
  }
  return [
    { id: "siem-fp-tp", label: "Why FP vs TP?", prompt: `Evaluate the strongest evidence for False Positive vs True Positive on alert ${ref} in tenant ${tenant}, referencing any matching tenant SOC knowledge.` },
    { id: "siem-ioc-7d", label: "Check 7d IOC History", prompt: `Check 7-day IOC sightings, prior alert history, and OSINT reputation for entities (${entities}) in tenant ${tenant}.` },
    { id: "siem-closeout", label: "Draft 3-Line Closeout", prompt: `Draft a crisp 3-line SOC closeout note with verdict, key evidence, and recommended disposition for alert ${ref}.` },
  ];
}

export interface QueueCopilotControlsProps {
  alert: AlertQueueItem | null;
  threads: AlertTriageThread[];
  activeThreadId: string;
  threadTitleOverrides: Record<string, string>;
  renamingThread: boolean;
  threadTitleDraft: string;
  controlsExpanded: boolean;
  investigationMode: "full" | "ask";
  toolCount: number;
  totalTools: number;
  selectedProvider: string;
  providerList: string[];
  providerStatus: Record<string, boolean>;
  selectedModel: string;
  manualModel: string;
  defaultModel: string;
  discoveredModels: string[];
  personaId: string;
  personas: Persona[];
  reasoningEffort: string;
  isProbingModels: boolean;
  effectiveModelError: string;
  selectedProvBaseUrl?: string;
  showThinking: boolean;
  showTools: boolean;
  showMatchedFindings: boolean;
  hasActiveRun: boolean;
  tenantLearnings?: SocLearningEntry[];
  onSelectThread: (threadId: string) => void;
  onCreateThread: () => void;
  onStartRenameThread: () => void;
  onChangeThreadTitleDraft: (val: string) => void;
  onCommitRenameThread: () => void;
  onCancelRenameThread: () => void;
  onThreadContextMenu: (thread: AlertTriageThread, x: number, y: number) => void;
  onOpenToolPicker: () => void;
  onOpenInTileWorkspace?: () => void;
  onStopActiveRun: () => void;
  onToggleControlsExpanded: () => void;
  onChangeInvestigationMode: (mode: "full" | "ask") => void;
  onChangeProvider: (provider: string) => void;
  onChangeModel: (model: string) => void;
  onChangeManualModel: (val: string) => void;
  onChangePersonaId: (id: string) => void;
  onChangeReasoningEffort: (effort: string) => void;
  onRefreshModels: () => void;
  onToggleVisibility: (key: "show_thinking" | "show_tools" | "show_matched_findings", val: boolean) => void;
  onTeachKnowledge?: () => void;
}

const SELECT_CLS = "h-6 rounded border border-input bg-deep px-1.5 text-[0.65625rem] text-foreground";

export function QueueCopilotControls(p: QueueCopilotControlsProps) {
  const activeThread = p.threads.find((t) => t.id === p.activeThreadId);
  const badgeVariant = p.isProbingModels ? "warn" : p.effectiveModelError ? "destructive" : p.discoveredModels.length > 0 ? "ok" : "secondary";
  const badgeText = p.isProbingModels ? "Probing..." : p.effectiveModelError ? `${p.selectedProvider}: error` : `${p.discoveredModels.length} model${p.discoveredModels.length === 1 ? "" : "s"}`;

  return (
    <div className="shrink-0 space-y-1.5 border-b border-border bg-header/90 px-2.5 py-1.5">
      <div className="flex flex-wrap items-center justify-between gap-1">
        <div className="flex min-w-0 flex-wrap items-center gap-1">
          {p.threads.map((th) => (
            <Button
              key={th.id} type="button" size="xs" variant={th.id === p.activeThreadId ? "default" : "ghost"}
              onClick={() => p.onSelectThread(th.id)}
              onContextMenu={(e) => { e.preventDefault(); e.stopPropagation(); p.onThreadContextMenu(th, e.clientX, e.clientY); }}
              className="h-6 max-w-[150px] gap-1 px-2 text-[0.65625rem]"
            >
              <span className="truncate">{p.threadTitleOverrides[th.id] ?? th.title}</span>
              {th.auto_named && !th.title_locked && <Badge variant="purple" className="px-1 py-0 text-[0.53125rem]">Auto</Badge>}
            </Button>
          ))}
          {p.alert && <Button type="button" size="xs" variant="outline" onClick={p.onCreateThread} className="h-6 px-1.5 text-[0.65625rem]">+ Tab</Button>}
          {activeThread && !p.renamingThread && (
            <Button type="button" size="icon" variant="ghost" aria-label="Rename Queue Thread" title="Rename thread" className="h-6 w-6" onClick={p.onStartRenameThread}><Pencil className="h-3 w-3" /></Button>
          )}
        </div>

        <div className="flex shrink-0 items-center gap-1">
          <Button type="button" size="xs" variant={p.toolCount === 0 ? "destructive" : "cyan"} aria-label="Queue Thread Tools" onClick={p.onOpenToolPicker} disabled={!p.alert} className="h-6 px-1.5 text-[0.65625rem]">
            <Wrench className="h-3 w-3" />
            <span>{p.toolCount === 0 ? `Ask-Only (0/${p.totalTools})` : `Tools (${p.toolCount}/${p.totalTools})`}</span>
          </Button>
          {p.onOpenInTileWorkspace && p.alert && (
            <Button type="button" size="xs" variant="outline" onClick={p.onOpenInTileWorkspace} title="Open this queue triage thread in the Multi-Chat Tile Workspace" className="h-6 px-1.5 text-[0.65625rem]">
              <LayoutGrid className="h-3 w-3" /><span>Open in Tile Workspace</span>
            </Button>
          )}
          {p.hasActiveRun && (
            <Button type="button" variant="destructive" size="xs" className="sl-btn-danger h-6 px-2 text-[0.65625rem]" onClick={p.onStopActiveRun}>
              <Square className="h-2.5 w-2.5 fill-current" />Stop
            </Button>
          )}
          <Button type="button" size="xs" variant="ghost" aria-label="Toggle Queue Chat Controls" title="Toggle Queue Chat Controls" aria-expanded={p.controlsExpanded} onClick={p.onToggleControlsExpanded} className="h-6 w-6 px-0">
            {p.controlsExpanded ? <ChevronUp className="h-3.5 w-3.5" /> : <ChevronDown className="h-3.5 w-3.5" />}
          </Button>
        </div>
      </div>

      {p.renamingThread && (
        <div className="flex items-center gap-1.5">
          <Input
            value={p.threadTitleDraft} autoFocus onChange={(e) => p.onChangeThreadTitleDraft(e.target.value)}
            onKeyDown={(e) => { if (e.key === "Enter") { e.preventDefault(); p.onCommitRenameThread(); } else if (e.key === "Escape") p.onCancelRenameThread(); }}
            className="h-6 max-w-xs text-[0.6875rem]" aria-label="Queue Thread Title Input"
          />
          <Button type="button" size="xs" variant="ok" onClick={p.onCommitRenameThread}>Save</Button>
          <Button type="button" size="xs" variant="ghost" onClick={p.onCancelRenameThread}>Cancel</Button>
        </div>
      )}

      {p.controlsExpanded && (
        <div className="space-y-1.5 border-t border-border/60 pt-1.5">
          <div className="flex flex-wrap items-center gap-1.5">
            <select aria-label="Investigation Mode" value={p.investigationMode} onChange={(e) => p.onChangeInvestigationMode(e.target.value as "full" | "ask")} className={SELECT_CLS}>
              <option value="full">Mode: Full Investigation</option>
              <option value="ask">Mode: Ask Only (No Tools)</option>
            </select>
            <select aria-label="Queue AI Provider" value={p.selectedProvider} onChange={(e) => p.onChangeProvider(e.target.value)} className={SELECT_CLS}>
              {p.providerList.map((prov) => <option key={prov} value={prov}>{prov}{p.providerStatus[prov] === true ? " ✓" : ""}</option>)}
            </select>
            <select aria-label="Queue AI Model" value={p.selectedModel} onChange={(e) => p.onChangeModel(e.target.value)} title={p.defaultModel ? `Default: ${p.defaultModel}` : "Model selection"} className={`${SELECT_CLS} max-w-[160px]`}>
              <option value={AUTO_SENTINEL}>Auto Model</option>
              {p.discoveredModels.map((m) => <option key={m} value={m}>{m}</option>)}
              <option value={MANUAL_MODEL_SENTINEL}>(Custom Model)</option>
            </select>
            {p.selectedModel === MANUAL_MODEL_SENTINEL && (
              <Input value={p.manualModel} onChange={(e) => p.onChangeManualModel(e.target.value)} placeholder="Model..." className="h-6 w-28 text-[0.65625rem]" />
            )}
            <select aria-label="Queue AI Persona" value={p.personaId} onChange={(e) => p.onChangePersonaId(e.target.value)} className={`${SELECT_CLS} max-w-[140px]`}>
              <option value={AUTO_SENTINEL}>Default Persona</option>
              {p.personas.map((per) => <option key={per.id} value={per.id}>@{per.handle}</option>)}
            </select>
            <select aria-label="Queue Reasoning Effort" value={p.reasoningEffort} onChange={(e) => p.onChangeReasoningEffort(e.target.value)} className={SELECT_CLS}>
              <option value={AUTO_SENTINEL}>Effort: Auto</option>
              <option value="low">Low</option>
              <option value="medium">Medium</option>
              <option value="high">High</option>
            </select>
            <Button type="button" variant="cyan" size="xs" className="min-h-[24px]" disabled={p.isProbingModels} onClick={p.onRefreshModels} title="Probe live models from selected AI provider">
              <RefreshCw className={p.isProbingModels ? "h-3 w-3 animate-spin" : "h-3 w-3"} />
              {p.isProbingModels ? "Probing..." : "Refresh Models"}
            </Button>
            <Badge variant={badgeVariant} className="font-mono text-[0.625rem]" title={p.effectiveModelError || p.selectedProvBaseUrl || `${p.selectedProvider} models`}>
              {badgeText}
            </Badge>
          </div>

          {p.effectiveModelError && (
            <div role="alert" className="rounded border border-destructive/50 bg-destructive-bg px-2 py-1 text-[0.65625rem] text-destructive-bright">
              AI model probe ({p.selectedProvider}): {p.effectiveModelError}
            </div>
          )}

          <div className="flex flex-wrap items-center justify-between gap-2 text-[0.65625rem] text-muted-foreground">
            <div className="flex flex-wrap items-center gap-3">
              <label className="flex cursor-pointer items-center gap-1.5"><Switch checked={p.showThinking} onCheckedChange={(v) => p.onToggleVisibility("show_thinking", v)} /><span>Thinking</span></label>
              <label className="flex cursor-pointer items-center gap-1.5"><Switch checked={p.showTools} onCheckedChange={(v) => p.onToggleVisibility("show_tools", v)} /><span>Tools</span></label>
              <label className="flex cursor-pointer items-center gap-1.5"><Switch checked={p.showMatchedFindings} onCheckedChange={(v) => p.onToggleVisibility("show_matched_findings", v)} /><span>Matched Findings</span></label>
            </div>
            <div className="flex items-center gap-1.5">
              {p.tenantLearnings && p.tenantLearnings.length > 0 && (
                <Badge variant="cyan" className="gap-1 font-mono text-[0.59375rem]" title={p.tenantLearnings.slice(0, 3).map((l) => l.title).join(" · ")}>
                  <BookOpen className="h-2.5 w-2.5" />{p.tenantLearnings.length} memory
                </Badge>
              )}
              {p.onTeachKnowledge && p.alert && (
                <Button type="button" size="xs" variant="secondary" className="h-5 px-2 text-[0.625rem]" onClick={p.onTeachKnowledge}>Teach Knowledge</Button>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
