import { useState } from "react";
import { ChevronDown, ChevronRight, Search, ShieldCheck } from "lucide-react";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Card } from "../../components/ui/card";
import { Input } from "../../components/ui/input";
import { Switch } from "../../components/ui/switch";
import type { ToolDefinition } from "../../types";

export interface ToolGroupBucket {
  id: string;
  label: string;
  tools: ToolDefinition[];
}

interface AllowlistedToolsAccordionProps {
  totalToolsCount: number;
  groupedTools: ToolGroupBucket[];
  disabledSet: Set<string>;
  toolSearch: string;
  onToolSearchChange: (value: string) => void;
  onToggleTool: (toolName: string, enabled: boolean) => void;
  onToggleGroupTools: (tools: ToolDefinition[], enableAll: boolean) => void;
  onEnableAll: () => void;
  onDisableAll: () => void;
}

export function AllowlistedToolsAccordion({
  totalToolsCount,
  groupedTools,
  disabledSet,
  toolSearch,
  onToolSearchChange,
  onToggleTool,
  onToggleGroupTools,
  onEnableAll,
  onDisableAll,
}: AllowlistedToolsAccordionProps) {
  const [expandedGroups, setExpandedGroups] = useState<Record<string, boolean>>({});

  function setAllGroupsCollapsed(collapsed: boolean) {
    const next: Record<string, boolean> = {};
    for (const g of groupedTools) next[g.id] = !collapsed;
    setExpandedGroups(next);
  }

  return (
    <Card className="sl-card space-y-3 border-border/60 bg-card p-5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <strong className="text-xs text-bright">
          Allowlisted Read-Only Agent Tools ({groupedTools.length} Groups)
        </strong>
        <div className="flex flex-wrap items-center gap-1.5">
          <div className="relative min-w-[200px]">
            <Search
              className="pointer-events-none absolute left-2 top-2 h-3.5 w-3.5 text-dim"
              aria-hidden="true"
            />
            <Input
              type="search"
              aria-label="Filter allowlisted tools"
              value={toolSearch}
              onChange={(e) => onToolSearchChange(e.target.value)}
              placeholder={`Filter ${totalToolsCount} tools or groups...`}
              className="h-7 pl-7 text-[0.6875rem]"
            />
          </div>
          <Button type="button" variant="ghost" size="xs" onClick={() => setAllGroupsCollapsed(false)}>
            Expand All
          </Button>
          <Button type="button" variant="ghost" size="xs" onClick={() => setAllGroupsCollapsed(true)}>
            Collapse All
          </Button>
          <Button type="button" variant="outline" size="xs" onClick={onEnableAll}>
            Enable All {totalToolsCount}
          </Button>
          <Button type="button" variant="ghost" size="xs" onClick={onDisableAll}>
            Disable All
          </Button>
        </div>
      </div>

      <div className="divide-y divide-border/40">
        {groupedTools.map((group) => {
          const activeInGroup = group.tools.filter(
            (t) => !disabledSet.has(t.name.toLowerCase()),
          ).length;
          const isCollapsed = toolSearch.trim() === "" && !expandedGroups[group.id];

          return (
            <div key={group.id} className="py-2.5 first:pt-0 last:pb-0">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <button
                  type="button"
                  aria-expanded={!isCollapsed}
                  onClick={() =>
                    setExpandedGroups((prev) => ({ ...prev, [group.id]: isCollapsed }))
                  }
                  className="flex items-center gap-1.5 text-left hover:text-bright"
                >
                  {isCollapsed ? (
                    <ChevronRight className="h-3.5 w-3.5 text-muted-foreground" aria-hidden="true" />
                  ) : (
                    <ChevronDown className="h-3.5 w-3.5 text-muted-foreground" aria-hidden="true" />
                  )}
                  <ShieldCheck className="h-3.5 w-3.5 text-accent-bright" aria-hidden="true" />
                  <span className="text-[0.71875rem] font-bold text-bright">{group.label}</span>
                  <Badge variant="secondary" className="font-mono text-[0.59375rem]">
                    {activeInGroup}/{group.tools.length}
                  </Badge>
                </button>
                <div className="flex items-center gap-1">
                  <Button
                    type="button"
                    size="xs"
                    variant="ghost"
                    onClick={() => onToggleGroupTools(group.tools, true)}
                  >
                    All
                  </Button>
                  <Button
                    type="button"
                    size="xs"
                    variant="ghost"
                    onClick={() => onToggleGroupTools(group.tools, false)}
                  >
                    None
                  </Button>
                </div>
              </div>

              {!isCollapsed && (
                <div className="mt-2 grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-3">
                  {group.tools.map((tool) => {
                    const enabled = !disabledSet.has(tool.name.toLowerCase());
                    return (
                      <label
                        key={tool.name}
                        title={tool.description}
                        className="flex cursor-pointer items-center justify-between gap-2 rounded-md bg-surface px-2.5 py-2 text-xs transition-colors hover:bg-hover/70"
                      >
                        <div className="min-w-0">
                          <div className="truncate font-mono text-[0.6875rem] font-semibold text-bright">
                            {tool.name}
                          </div>
                          <div className="truncate text-[0.625rem] text-dim">{tool.label}</div>
                        </div>
                        <Switch
                          aria-label={`Allow tool ${tool.name}`}
                          checked={enabled}
                          onCheckedChange={(checked) => onToggleTool(tool.name, checked)}
                        />
                      </label>
                    );
                  })}
                </div>
              )}
            </div>
          );
        })}
      </div>
    </Card>
  );
}
