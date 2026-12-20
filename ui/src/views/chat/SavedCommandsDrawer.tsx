import { useEffect, useMemo, useState } from "react";
import { Bookmark, ChevronDown, ChevronUp, Plus, Search, Settings2 } from "lucide-react";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Input } from "../../components/ui/input";
import {
  DEFAULT_BUILTIN_SAVED_COMMANDS,
  extractTemplateVariables,
  type SavedCommandItem,
} from "../../lib/savedCommandVars";

export interface SavedCommandsDrawerProps {
  commands?: SavedCommandItem[];
  defaultOpen?: boolean;
  onSelectCommand?: (command: SavedCommandItem) => void;
  onManageCommands?: () => void;
  onNewCommand?: () => void;
}

export function SavedCommandsDrawer({
  commands = DEFAULT_BUILTIN_SAVED_COMMANDS,
  defaultOpen = false,
  onSelectCommand,
  onManageCommands,
  onNewCommand,
}: SavedCommandsDrawerProps) {
  const [open, setOpen] = useState(defaultOpen);
  const [query, setQuery] = useState("");

  useEffect(() => {
    if (!open) return;
    function onKeyDown(e: KeyboardEvent) {
      if (e.key === "Escape") setOpen(false);
    }
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [open]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return commands;
    return commands.filter(
      (cmd) =>
        cmd.title.toLowerCase().includes(q) ||
        (cmd.description || "").toLowerCase().includes(q) ||
        cmd.prompt_template.toLowerCase().includes(q),
    );
  }, [commands, query]);

  return (
    <div
      data-testid="saved-commands-drawer"
      className="relative shrink-0 px-2.5 pb-2 pt-1"
    >
      {open && (
        <div
          id="saved-commands-drawer-panel"
          data-testid="saved-commands-drawer-panel"
          data-direction="upward"
          role="region"
          aria-label="Saved Commands"
          style={{
            background: "var(--elev-drawer)",
            boxShadow: "var(--elev-drawer-shadow)",
          }}
          className="absolute bottom-full left-0 right-0 z-30 flex max-h-72 flex-col overflow-hidden rounded-t-lg border border-b-0 border-[var(--border-hairline-strong)]"
        >
          <div className="flex shrink-0 items-center justify-between gap-1.5 border-b border-border/50 px-2.5 py-2">
            <div className="flex items-center gap-1.5 text-[0.6875rem] font-semibold text-bright">
              <Bookmark className="h-3.5 w-3.5 text-accent-bright" aria-hidden="true" />
              <span>Saved Commands</span>
              <span className="font-mono text-[0.59375rem] text-dim">({commands.length})</span>
            </div>
            <div className="flex items-center gap-1">
              {(onNewCommand || onManageCommands) && (
                <Button
                  type="button"
                  size="xs"
                  variant="ghost"
                  onClick={() => (onNewCommand ? onNewCommand() : onManageCommands?.())}
                  aria-label="New saved command"
                  className="h-5 gap-0.5 px-1.5 text-[0.625rem]"
                >
                  <Plus className="h-3 w-3" aria-hidden="true" />
                  New
                </Button>
              )}
              {onManageCommands && (
                <Button
                  type="button"
                  size="xs"
                  variant="ghost"
                  onClick={onManageCommands}
                  aria-label="Manage saved commands"
                  className="h-5 w-5 p-0"
                >
                  <Settings2 className="h-3 w-3" aria-hidden="true" />
                </Button>
              )}
            </div>
          </div>

          <div className="shrink-0 px-2.5 py-1.5">
            <div className="relative">
              <Search
                className="pointer-events-none absolute left-2 top-1.5 h-3 w-3 text-dim"
                aria-hidden="true"
              />
              <Input
                type="search"
                aria-label="Filter saved commands"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Filter commands..."
                className="h-6 pl-6 text-[0.6875rem]"
              />
            </div>
          </div>

          <div className="sl-scroll-thin min-h-0 flex-1 space-y-1 overflow-y-auto px-2 pb-2">
            {filtered.length === 0 ? (
              <div className="rounded border border-dashed border-border/60 p-3 text-center text-[0.6875rem] text-dim">
                No matching saved commands.
              </div>
            ) : (
              filtered.map((cmd) => {
                const varCount = extractTemplateVariables(cmd.prompt_template).length;
                return (
                  <button
                    key={cmd.id}
                    type="button"
                    onClick={() => {
                      onSelectCommand?.(cmd);
                      setOpen(false);
                    }}
                    className="flex w-full flex-col gap-0.5 rounded-md border border-transparent bg-card/65 px-2 py-1.5 text-left transition-colors hover:border-border-strong hover:bg-hover/70"
                  >
                    <div className="flex items-center justify-between gap-1.5">
                      <span className="truncate text-[0.6875rem] font-semibold text-bright">
                        {cmd.title}
                      </span>
                      <div className="flex shrink-0 items-center gap-1">
                        {varCount > 0 && (
                          <span className="font-mono text-[0.5625rem] text-dim">
                            {varCount}v
                          </span>
                        )}
                        <Badge
                          variant={cmd.scope === "shared" ? "cyan" : "secondary"}
                          className="px-1 py-0 text-[0.5625rem]"
                        >
                          {cmd.scope === "shared" ? "Team" : "Mine"}
                        </Badge>
                      </div>
                    </div>
                    {cmd.description && (
                      <span className="line-clamp-1 text-[0.625rem] text-muted-foreground">
                        {cmd.description}
                      </span>
                    )}
                  </button>
                );
              })
            )}
          </div>
        </div>
      )}

      <button
        type="button"
        data-testid="saved-commands-drawer-toggle"
        aria-expanded={open}
        aria-controls="saved-commands-drawer-panel"
        onClick={() => setOpen((prev) => !prev)}
        className="flex w-full items-center justify-between gap-2 rounded-lg border border-border-hairline bg-surface/60 px-2.5 py-1.5 text-left text-[0.71875rem] font-medium text-muted-foreground transition-colors hover:border-border-rim hover:bg-hover hover:text-bright"
      >
        <span className="flex min-w-0 items-center gap-1.5">
          {open ? (
            <ChevronDown className="h-3.5 w-3.5 shrink-0 text-dim" aria-hidden="true" />
          ) : (
            <ChevronUp className="h-3.5 w-3.5 shrink-0 text-dim" aria-hidden="true" />
          )}
          <span className="truncate">Saved Commands</span>
        </span>
        <span className="rounded-full bg-purple-bg px-1.5 py-px font-mono text-[0.59375rem] font-semibold tabular-nums text-cyan-bright">
          {commands.length}
        </span>
      </button>
    </div>
  );
}
