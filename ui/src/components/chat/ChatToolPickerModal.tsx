import { useEffect, useMemo, useState } from "react";
import { Search, ShieldCheck, Wrench } from "lucide-react";
import { soclensApi } from "../../ipc/client";
import {
  FALLBACK_TOOL_CATALOG,
  groupToolsByIntegration,
  READONLY_TOOL_GROUPS,
} from "../../lib/toolCatalog";
import type { ChatToolConfig, ToolDefinition } from "../../types";
import { Badge } from "../ui/badge";
import { Button } from "../ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "../ui/dialog";
import { Input } from "../ui/input";
import { Switch } from "../ui/switch";

export { FALLBACK_TOOL_CATALOG, READONLY_TOOL_GROUPS };

export const DEFAULT_CHAT_TOOL_CONFIG: ChatToolConfig = {
  tools_enabled: true,
  mode: "all",
  enabled_tools: [],
  disabled_tools: [],
};

export function countEnabledTools(
  config: ChatToolConfig | undefined,
  catalogOrTotal: number | ToolDefinition[] = FALLBACK_TOOL_CATALOG.length,
): number {
  const cfg = config ?? DEFAULT_CHAT_TOOL_CONFIG;
  if (!cfg.tools_enabled) return 0;
  if (Array.isArray(catalogOrTotal)) {
    const names = new Set(catalogOrTotal.map((t) => t.name.toLowerCase()));
    if (cfg.mode === "custom") {
      return (cfg.enabled_tools ?? []).filter((t) => names.has(t.toLowerCase())).length;
    }
    const disabledInCatalog = (cfg.disabled_tools ?? []).filter((t) =>
      names.has(t.toLowerCase()),
    ).length;
    return Math.max(0, catalogOrTotal.length - disabledInCatalog);
  }
  if (cfg.mode === "custom") {
    return (cfg.enabled_tools ?? []).length;
  }
  const disabled = new Set((cfg.disabled_tools ?? []).map((t) => t.toLowerCase()));
  return Math.max(0, catalogOrTotal - disabled.size);
}

interface ChatToolPickerModalProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  scopeType: "channel" | "queue";
  scopeId: string;
  subId: string;
  chatTitle: string;
  initialConfig?: ChatToolConfig;
  catalog?: ToolDefinition[];
  onSaved: (config: ChatToolConfig) => void;
}

export function ChatToolPickerModal({
  open,
  onOpenChange,
  scopeType,
  scopeId,
  subId,
  chatTitle,
  initialConfig,
  catalog: catalogProp,
  onSaved,
}: ChatToolPickerModalProps) {
  const [catalog, setCatalog] = useState<ToolDefinition[]>(catalogProp ?? FALLBACK_TOOL_CATALOG);
  const [draft, setDraft] = useState<ChatToolConfig>(initialConfig ?? DEFAULT_CHAT_TOOL_CONFIG);
  const [search, setSearch] = useState("");
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    if (catalogProp) {
      setCatalog(catalogProp);
    }
  }, [catalogProp]);

  useEffect(() => {
    if (!open) return;
    setError("");
    setSearch("");
    setDraft(initialConfig ?? DEFAULT_CHAT_TOOL_CONFIG);
    let cancelled = false;
    if (!catalogProp) {
      void soclensApi
        .listAvailableTools()
        .then((list) => {
          if (!cancelled && Array.isArray(list)) setCatalog(list);
        })
        .catch(() => {});
    }
    if (scopeId) {
      void soclensApi
        .getChatToolConfig(scopeType, scopeId, subId)
        .then((cfg) => {
          if (!cancelled && cfg && typeof cfg.tools_enabled === "boolean") {
            setDraft({
              tools_enabled: cfg.tools_enabled,
              mode: cfg.mode || "all",
              enabled_tools: Array.isArray(cfg.enabled_tools) ? cfg.enabled_tools : [],
              disabled_tools: Array.isArray(cfg.disabled_tools) ? cfg.disabled_tools : [],
            });
          }
        })
        .catch(() => {});
    }
    return () => {
      cancelled = true;
    };
  }, [open, scopeType, scopeId, subId, initialConfig]);

  const filteredTools = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return catalog;
    return catalog.filter(
      (t) =>
        t.name.toLowerCase().includes(q) ||
        t.label.toLowerCase().includes(q) ||
        t.group.toLowerCase().includes(q) ||
        t.description.toLowerCase().includes(q),
    );
  }, [catalog, search]);

  const groups = useMemo(() => {
    return groupToolsByIntegration(filteredTools);
  }, [filteredTools]);

  function isToolActive(name: string): boolean {
    if (!draft.tools_enabled) return false;
    if (draft.mode === "custom") {
      return (draft.enabled_tools ?? []).some((t) => t.toLowerCase() === name.toLowerCase());
    }
    return !(draft.disabled_tools ?? []).some((t) => t.toLowerCase() === name.toLowerCase());
  }

  function toggleTool(name: string, enabled: boolean) {
    setDraft((prev) => {
      if (prev.mode === "custom") {
        const set = new Set(prev.enabled_tools ?? []);
        if (enabled) set.add(name);
        else set.delete(name);
        return { ...prev, tools_enabled: true, enabled_tools: Array.from(set) };
      }
      const disabled = new Set(prev.disabled_tools ?? []);
      if (enabled) disabled.delete(name);
      else disabled.add(name);
      return { ...prev, tools_enabled: true, disabled_tools: Array.from(disabled) };
    });
  }

  function toggleGroup(groupTools: ToolDefinition[], enableAll: boolean) {
    setDraft((prev) => {
      if (prev.mode === "custom") {
        const set = new Set(prev.enabled_tools ?? []);
        for (const t of groupTools) {
          if (enableAll) set.add(t.name);
          else set.delete(t.name);
        }
        return { ...prev, tools_enabled: true, enabled_tools: Array.from(set) };
      }
      const disabled = new Set(prev.disabled_tools ?? []);
      for (const t of groupTools) {
        if (enableAll) disabled.delete(t.name);
        else disabled.add(t.name);
      }
      return { ...prev, tools_enabled: true, disabled_tools: Array.from(disabled) };
    });
  }

  async function handleSave() {
    if (!scopeId) return;
    setSaving(true);
    setError("");
    try {
      const res = await soclensApi.setChatToolConfig(scopeType, scopeId, subId, draft);
      onSaved(res && typeof res.tools_enabled === "boolean" ? res : draft);
      onOpenChange(false);
    } catch (err) {
      setError(String(err));
    } finally {
      setSaving(false);
    }
  }

  const activeCount = countEnabledTools(draft, catalog);

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="flex max-h-[85vh] max-w-2xl flex-col gap-3">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <Wrench className="h-4 w-4 text-cyan-bright" />
            <span>Per-Chat Tools — {chatTitle || "Active Chat"}</span>
            <Badge variant="cyan" className="ml-1 font-mono text-[10px]">
              {activeCount} / {catalog.length} Active
            </Badge>
          </DialogTitle>
          <DialogDescription>
            Customize which read-only SOC tools this chat can invoke. Changes apply only to this chat ({scopeType}) and are available to all analysts.
          </DialogDescription>
        </DialogHeader>

        <div className="flex flex-wrap items-center gap-2">
          <Button
            type="button"
            size="xs"
            variant={draft.tools_enabled && draft.mode === "all" ? "default" : "outline"}
            onClick={() =>
              setDraft((p) => ({ ...p, tools_enabled: true, mode: "all", disabled_tools: [] }))
            }
          >
            All Tools ({catalog.length})
          </Button>
          <Button
            type="button"
            size="xs"
            variant={draft.tools_enabled && draft.mode === "custom" ? "default" : "outline"}
            onClick={() =>
              setDraft((p) => ({
                ...p,
                tools_enabled: true,
                mode: "custom",
                enabled_tools:
                  p.enabled_tools.length > 0
                    ? p.enabled_tools
                    : catalog
                        .filter((t) => !(p.disabled_tools ?? []).includes(t.name))
                        .map((t) => t.name),
              }))
            }
          >
            Custom Subset
          </Button>
          <Button
            type="button"
            size="xs"
            variant={!draft.tools_enabled ? "destructive" : "outline"}
            onClick={() => setDraft((p) => ({ ...p, tools_enabled: false }))}
          >
            Ask-Only (No Tools)
          </Button>

          <div className="relative ml-auto min-w-[190px] flex-1">
            <label htmlFor="chat-tool-picker-search" className="sr-only">
              Filter tools or groups
            </label>
            <Search className="pointer-events-none absolute left-2 top-2 h-3.5 w-3.5 text-dim" />
            <Input
              id="chat-tool-picker-search"
              type="search"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Filter tools or groups..."
              className="h-7 pl-7 text-[11px]"
            />
          </div>
        </div>

        {!draft.tools_enabled ? (
          <div className="rounded-md border border-warn/40 bg-warn-bg p-3 text-xs text-warn-bright">
            <strong>Ask-Only Mode:</strong> All autonomous connector and OSINT tools are disabled for this chat. Switch to All Tools or Custom Subset to re-enable tools.
          </div>
        ) : (
          <div className="min-h-0 flex-1 space-y-3 overflow-y-auto pr-1">
            {groups.map((group) => (
              <div key={group.id} className="rounded-md border border-border bg-deep p-2.5">
                <div className="mb-2 flex items-center justify-between gap-2">
                  <div className="flex items-center gap-1.5">
                    <ShieldCheck className="h-3.5 w-3.5 text-accent-bright" />
                    <span className="font-mono text-[11px] font-bold uppercase text-bright">
                      {group.label}
                    </span>
                    <Badge variant="secondary" className="text-[9.5px]">
                      {group.tools.filter((t) => isToolActive(t.name)).length}/{group.tools.length}
                    </Badge>
                  </div>
                  <div className="flex items-center gap-1">
                    <Button
                      type="button"
                      size="xs"
                      variant="ghost"
                      onClick={() => toggleGroup(group.tools, true)}
                    >
                      All
                    </Button>
                    <Button
                      type="button"
                      size="xs"
                      variant="ghost"
                      onClick={() => toggleGroup(group.tools, false)}
                    >
                      None
                    </Button>
                  </div>
                </div>
                <div className="grid grid-cols-1 gap-1.5 sm:grid-cols-2">
                  {group.tools.map((tool) => {
                    const checked = isToolActive(tool.name);
                    const switchId = `chat-tool-switch-${tool.name}`;
                    return (
                      <label
                        key={tool.name}
                        htmlFor={switchId}
                        className="flex cursor-pointer items-center justify-between gap-2 rounded border border-border bg-card/80 px-2.5 py-1.5 text-xs hover:bg-accent/50"
                        title={tool.description}
                      >
                        <div className="min-w-0">
                          <div className="truncate text-xs font-semibold text-bright">
                            {tool.label}
                          </div>
                          <div className="truncate font-mono text-[10px] text-dim">{tool.name}</div>
                        </div>
                        <Switch
                          id={switchId}
                          aria-label={`Toggle tool ${tool.name}`}
                          checked={checked}
                          onCheckedChange={(v) => toggleTool(tool.name, v)}
                        />
                      </label>
                    );
                  })}
                </div>
              </div>
            ))}
          </div>
        )}

        {error && (
          <div className="rounded border border-destructive/60 bg-destructive-bg px-2.5 py-1.5 text-[11px] text-destructive-bright">
            {error}
          </div>
        )}

        <DialogFooter>
          <Button type="button" variant="outline" size="sm" onClick={() => onOpenChange(false)}>
            Cancel
          </Button>
          <Button
            type="button"
            variant="default"
            size="sm"
            disabled={saving}
            onClick={() => void handleSave()}
          >
            {saving ? "Saving..." : "Save Chat Tools"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
