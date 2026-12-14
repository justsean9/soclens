import { useEffect, useId, useMemo, useRef, useState } from "react";
import { AtSign, Bookmark, ChevronRight, Plug, Plus, Search, Settings2, Slash, Wrench } from "lucide-react";
import { DEFAULT_BUILTIN_SAVED_COMMANDS, type SavedCommandItem } from "../../lib/savedCommandVars";
import { FALLBACK_TOOL_CATALOG, groupToolsByIntegration } from "../../lib/toolCatalog";
import { cn } from "../../lib/utils";
import type { ChatToolConfig, ToolDefinition } from "../../types";
import { Badge } from "../ui/badge";
import { Switch } from "../ui/switch";
import { summarizeToolSuites } from "./ChatToolsSummaryButton";

type SubPanel = "root" | "connectors" | "commands";

export function toggleSuiteInToolConfig(
  prev: ChatToolConfig,
  suiteTools: ToolDefinition[],
  enabled: boolean,
): ChatToolConfig {
  const suiteNames = suiteTools.map((t) => t.name);
  const suiteLower = new Set(suiteNames.map((n) => n.toLowerCase()));
  if (!prev.tools_enabled && enabled) {
    return { tools_enabled: true, mode: "custom", enabled_tools: Array.from(new Set(suiteNames)), disabled_tools: [] };
  }
  if (prev.mode === "custom") {
    const rest = (prev.enabled_tools ?? []).filter((n) => !suiteLower.has(n.toLowerCase()));
    return { ...prev, tools_enabled: true, enabled_tools: Array.from(new Set(enabled ? [...rest, ...suiteNames] : rest)) };
  }
  const rest = (prev.disabled_tools ?? []).filter((n) => !suiteLower.has(n.toLowerCase()));
  return { ...prev, tools_enabled: true, disabled_tools: Array.from(new Set(enabled ? rest : [...rest, ...suiteNames])) };
}

export interface ChatComposerPlusMenuProps {
  disabled?: boolean;
  toolConfig?: ChatToolConfig;
  toolCatalog?: ToolDefinition[];
  onToggleSuite?: (suiteId: string, suiteTools: ToolDefinition[], enabled: boolean) => void | Promise<void>;
  onOpenAllTools?: () => void;
  savedCommands?: SavedCommandItem[];
  onSelectSavedCommand?: (command: SavedCommandItem) => void;
  onOpenSavedCommandsModal?: () => void;
  onInsertSkill?: () => void;
  onMentionPersona?: () => void;
  showConnectorPill?: boolean;
}

export function ChatComposerPlusMenu({
  disabled = false,
  toolConfig,
  toolCatalog = FALLBACK_TOOL_CATALOG,
  onToggleSuite,
  onOpenAllTools,
  savedCommands = DEFAULT_BUILTIN_SAVED_COMMANDS,
  onSelectSavedCommand,
  onOpenSavedCommandsModal,
  onInsertSkill,
  onMentionPersona,
  showConnectorPill = true,
}: ChatComposerPlusMenuProps) {
  const [open, setOpen] = useState(false);
  const [subPanel, setSubPanel] = useState<SubPanel>("root");
  const [cmdFilter, setCmdFilter] = useState("");
  const rootRef = useRef<HTMLDivElement | null>(null);
  const triggerRef = useRef<HTMLButtonElement | null>(null);
  const menuId = useId();

  useEffect(() => {
    if (!open) return;
    const onDown = (e: MouseEvent) => {
      if (rootRef.current && !rootRef.current.contains(e.target as Node)) { setOpen(false); setSubPanel("root"); }
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") { e.preventDefault(); setOpen(false); setSubPanel("root"); triggerRef.current?.focus(); }
    };
    window.addEventListener("mousedown", onDown);
    window.addEventListener("keydown", onKey);
    return () => { window.removeEventListener("mousedown", onDown); window.removeEventListener("keydown", onKey); };
  }, [open]);

  const toolGroups = useMemo(() => groupToolsByIntegration(toolCatalog), [toolCatalog]);
  const toolSummary = useMemo(() => (toolConfig ? summarizeToolSuites(toolConfig, toolCatalog) : null), [toolConfig, toolCatalog]);
  const suiteCountById = useMemo(
    () => new Map((toolSummary?.suites ?? []).map((s) => [s.id, { enabled: s.enabled, total: s.total }])),
    [toolSummary],
  );
  const filteredCommands = useMemo(() => {
    const q = cmdFilter.trim().toLowerCase();
    return q ? savedCommands.filter((c) => c.title.toLowerCase().includes(q) || c.description.toLowerCase().includes(q) || c.category.toLowerCase().includes(q)) : savedCommands;
  }, [savedCommands, cmdFilter]);

  const hasConnectors = Boolean(toolConfig && (onToggleSuite || onOpenAllTools));
  const hasCommands = Boolean(onSelectSavedCommand || onOpenSavedCommandsModal);
  const openPanel = (panel: SubPanel) => {
    setCmdFilter("");
    if (open && subPanel === panel) { setOpen(false); setSubPanel("root"); return; }
    setSubPanel(panel); setOpen(true);
  };
  const closeMenu = () => { setOpen(false); setSubPanel("root"); };

  return (
    <div ref={rootRef} className="relative inline-flex items-center gap-1">
      <button
        ref={triggerRef}
        type="button"
        disabled={disabled}
        aria-label="Add connectors, saved commands, or skills"
        aria-haspopup="dialog"
        aria-expanded={open}
        aria-controls={open ? menuId : undefined}
        data-testid="composer-plus-button"
        onClick={() => openPanel("root")}
        className={cn(
          "inline-flex h-6 w-6 items-center justify-center rounded-md border transition-colors disabled:pointer-events-none disabled:opacity-40",
          open ? "border-accent-brand/70 bg-accent-active text-bright" : "border-border/70 bg-deep/80 text-muted-foreground hover:border-border-strong hover:bg-accent hover:text-bright",
        )}
      >
        <Plus className="h-3.5 w-3.5" aria-hidden="true" />
      </button>

      {showConnectorPill && hasConnectors && toolSummary && (
        <button
          type="button"
          disabled={disabled}
          aria-label="Quick Connectors"
          data-testid="composer-connectors-pill"
          onClick={() => openPanel("connectors")}
          className={cn(
            "inline-flex h-6 items-center gap-1 rounded-md border px-2 text-[0.65625rem] font-medium transition-colors disabled:pointer-events-none disabled:opacity-40",
            toolSummary.enabledTools === 0 ? "border-destructive/55 bg-destructive-bg/70 text-destructive-bright" : "border-border/70 bg-deep/80 text-muted-foreground hover:border-border-strong hover:bg-accent hover:text-bright",
          )}
        >
          <Plug className="h-3 w-3 shrink-0 text-cyan-bright" aria-hidden="true" />
          <span className="whitespace-nowrap">
            {toolSummary.enabledTools === 0 ? "Ask-Only" : `${toolSummary.activeSuites} ${toolSummary.activeSuites === 1 ? "Suite" : "Suites"}`}
          </span>
        </button>
      )}

      {open && (
        <div
          id={menuId}
          role="dialog"
          aria-label="Composer Add Menu"
          data-testid="composer-plus-popover"
          className="sl-popover absolute bottom-full left-0 z-50 mb-2 flex w-64 flex-col overflow-hidden rounded-xl border border-border-strong bg-popover text-xs text-popover-foreground shadow-2xl sm:w-72"
        >
          {subPanel === "root" && (
            <div className="space-y-0.5 p-1.5">
              {hasConnectors && (
                <button type="button" onClick={() => setSubPanel("connectors")} className="flex w-full items-center justify-between gap-2 rounded-lg px-2.5 py-2 text-left transition-colors hover:bg-accent hover:text-bright">
                  <span className="flex items-center gap-2 font-medium"><Plug className="h-3.5 w-3.5 text-cyan-bright" aria-hidden="true" /><span>Connectors</span></span>
                  <span className="flex items-center gap-1 text-[0.625rem] text-dim">{toolSummary && <span className="font-mono">{toolSummary.activeSuites}/{toolSummary.totalSuites}</span>}<ChevronRight className="h-3.5 w-3.5" aria-hidden="true" /></span>
                </button>
              )}
              {hasCommands && (
                <button type="button" onClick={() => setSubPanel("commands")} className="flex w-full items-center justify-between gap-2 rounded-lg px-2.5 py-2 text-left transition-colors hover:bg-accent hover:text-bright">
                  <span className="flex items-center gap-2 font-medium"><Bookmark className="h-3.5 w-3.5 text-accent-bright" aria-hidden="true" /><span>Saved Commands</span></span>
                  <span className="flex items-center gap-1 text-[0.625rem] text-dim"><span className="font-mono">{savedCommands.length}</span><ChevronRight className="h-3.5 w-3.5" aria-hidden="true" /></span>
                </button>
              )}
              {(onInsertSkill || onMentionPersona) && <div className="my-1 border-t border-border/60" />}
              {onInsertSkill && (
                <button type="button" onClick={() => { closeMenu(); onInsertSkill(); }} className="flex w-full items-center gap-2 rounded-lg px-2.5 py-2 text-left font-medium transition-colors hover:bg-accent hover:text-bright">
                  <Slash className="h-3.5 w-3.5 text-dim" aria-hidden="true" /><span>Insert / Skill</span>
                </button>
              )}
              {onMentionPersona && (
                <button type="button" onClick={() => { closeMenu(); onMentionPersona(); }} className="flex w-full items-center gap-2 rounded-lg px-2.5 py-2 text-left font-medium transition-colors hover:bg-accent hover:text-bright">
                  <AtSign className="h-3.5 w-3.5 text-dim" aria-hidden="true" /><span>Mention @ Persona</span>
                </button>
              )}
            </div>
          )}

          {subPanel === "connectors" && (
            <div className="flex flex-col">
              <div className="flex items-center justify-between border-b border-border/60 px-2.5 py-2">
                <button type="button" onClick={() => setSubPanel("root")} className="text-[0.6875rem] font-semibold text-bright hover:text-cyan-bright">← Connectors</button>
                {toolSummary && <Badge variant="cyan" className="font-mono text-[0.5625rem]">{toolSummary.enabledTools}/{toolSummary.totalTools}</Badge>}
              </div>
              <div className="max-h-60 space-y-1 overflow-y-auto p-2">
                {toolGroups.map((suite) => {
                  const counts = suiteCountById.get(suite.id) ?? { enabled: toolConfig?.tools_enabled ? suite.tools.length : 0, total: suite.tools.length };
                  return (
                    <div key={suite.id} className="flex items-center justify-between gap-2 rounded-lg px-2 py-1.5 hover:bg-accent/50">
                      <div className="min-w-0 flex-1">
                        <div className="truncate text-[0.6875rem] font-medium text-bright">{suite.label}</div>
                        <div className="font-mono text-[0.59375rem] text-dim">{counts.enabled}/{counts.total} tools</div>
                      </div>
                      <Switch aria-label={`Toggle connector ${suite.label}`} checked={counts.enabled > 0} disabled={!onToggleSuite} onCheckedChange={(next) => { void onToggleSuite?.(suite.id, suite.tools, next); }} />
                    </div>
                  );
                })}
              </div>
              {onOpenAllTools && (
                <div className="border-t border-border/60 p-1.5">
                  <button type="button" onClick={() => { closeMenu(); onOpenAllTools(); }} className="flex w-full items-center justify-center gap-1.5 rounded-lg px-2.5 py-1.5 text-[0.6875rem] font-medium text-cyan-bright transition-colors hover:bg-accent">
                    <Wrench className="h-3 w-3" aria-hidden="true" /><span>Manage all tools...</span>
                  </button>
                </div>
              )}
            </div>
          )}

          {subPanel === "commands" && (
            <div className="flex flex-col">
              <div className="flex items-center justify-between border-b border-border/60 px-2.5 py-2">
                <button type="button" onClick={() => setSubPanel("root")} className="text-[0.6875rem] font-semibold text-bright hover:text-accent-bright">← Saved Commands</button>
                <span className="font-mono text-[0.59375rem] text-dim">{filteredCommands.length}</span>
              </div>
              {savedCommands.length > 4 && (
                <div className="relative border-b border-border/50 px-2 py-1.5">
                  <Search className="pointer-events-none absolute left-4 top-3 h-3 w-3 text-dim" aria-hidden="true" />
                  <input type="search" aria-label="Filter saved commands" value={cmdFilter} onChange={(e) => setCmdFilter(e.target.value)} placeholder="Filter commands..." className="h-6 w-full rounded border border-input bg-deep pl-6 pr-2 text-[0.6875rem] text-foreground placeholder:text-dim focus:outline-none focus:ring-1 focus:ring-ring" />
                </div>
              )}
              <div className="max-h-60 space-y-1 overflow-y-auto p-1.5">
                {filteredCommands.length === 0 ? (
                  <div className="px-2 py-3 text-center text-[0.6875rem] text-dim">No matching commands.</div>
                ) : (
                  filteredCommands.map((cmd) => (
                    <button key={cmd.id} type="button" onClick={() => { closeMenu(); onSelectSavedCommand?.(cmd); }} className="flex w-full flex-col gap-0.5 rounded-lg px-2.5 py-1.5 text-left transition-colors hover:bg-accent">
                      <div className="flex items-center justify-between gap-1.5">
                        <span className="truncate text-[0.6875rem] font-semibold text-bright">{cmd.title}</span>
                        <Badge variant={cmd.scope === "shared" ? "cyan" : "secondary"} className="shrink-0 px-1 py-0 text-[0.5625rem]">{cmd.scope === "shared" ? "Team" : "Personal"}</Badge>
                      </div>
                      {cmd.description && <span className="line-clamp-1 text-[0.625rem] text-muted-foreground">{cmd.description}</span>}
                    </button>
                  ))
                )}
              </div>
              {onOpenSavedCommandsModal && (
                <div className="border-t border-border/60 p-1.5">
                  <button type="button" onClick={() => { closeMenu(); onOpenSavedCommandsModal(); }} className="flex w-full items-center justify-center gap-1.5 rounded-lg px-2.5 py-1.5 text-[0.6875rem] font-medium text-accent-bright transition-colors hover:bg-accent">
                    <Settings2 className="h-3 w-3" aria-hidden="true" /><span>Manage Saved Commands...</span>
                  </button>
                </div>
              )}
            </div>
          )}
        </div>
      )}
    </div>
  );
}
