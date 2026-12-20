import { Fragment, useMemo } from "react";
import type { NavigationTarget } from "../../lib/navigation";
import type { ActiveRunInfo, ViewId } from "../../types";
import {
  CommandDialog,
  CommandEmpty,
  CommandGroup,
  CommandInput,
  CommandItem,
  CommandList,
  CommandSeparator,
  CommandShortcut,
} from "../ui/command";
import { buildCommandPaletteGroups, type PaletteCommand } from "./commandPaletteItems";

interface Props {
  open: boolean;
  isAdmin?: boolean;
  onClose: () => void;
  onSelectView: (v: ViewId) => void;
  onNavigate?: (target: NavigationTarget) => void;
  onNewHunt?: () => void;
  onOpenShortcuts?: () => void;
  onSelectTheme: (themeId: string) => void;
  onToggleKillSwitch: () => void;
  onSyncQueue: () => void;
  onRefreshWorkspace?: () => void;
  onZoomIn?: () => void;
  onZoomOut?: () => void;
  onZoomReset?: () => void;
  activeRuns?: ActiveRunInfo[];
  onStopRun?: (runId: string) => void | Promise<void>;
}

function scoreCommandMatch(value: string, search: string, keywords?: string[]): number {
  const q = search.trim().toLowerCase();
  if (!q) return 1;
  const label = value.toLowerCase();
  if (label === q) return 1;
  if (label.startsWith(q)) return 0.95;
  const words = label.split(/[\s:/()-]+/);
  if (words.some((w) => w.startsWith(q))) return 0.85;
  if (label.includes(q)) return 0.7;
  if (keywords && keywords.some((kw) => kw.toLowerCase().includes(q))) return 0.35;
  return 0;
}

export function CommandPaletteModal({
  open,
  isAdmin = false,
  onClose,
  onSelectView,
  onNavigate,
  onNewHunt,
  onOpenShortcuts,
  onSelectTheme,
  onToggleKillSwitch,
  onSyncQueue,
  onRefreshWorkspace,
  onZoomIn,
  onZoomOut,
  onZoomReset,
  activeRuns = [],
  onStopRun,
}: Props) {
  const groups = useMemo(
    () =>
      buildCommandPaletteGroups({
        isAdmin,
        activeRuns: onStopRun ? activeRuns : [],
        hasNewHunt: Boolean(onNewHunt),
        hasRefreshWorkspace: Boolean(onRefreshWorkspace),
        hasZoom: Boolean(onZoomIn || onZoomOut || onZoomReset),
        hasShortcuts: Boolean(onOpenShortcuts),
      }),
    [isAdmin, activeRuns, onStopRun, onNewHunt, onRefreshWorkspace, onZoomIn, onZoomOut, onZoomReset, onOpenShortcuts],
  );

  const labelById = useMemo(
    () => new Map(groups.flatMap((g) => g.items.map((i) => [i.id, i.label]))),
    [groups],
  );

  function executeCommand(cmd: PaletteCommand) {
    const { action } = cmd;
    switch (action.kind) {
      case "navigate":
        if (onNavigate) onNavigate(action.target);
        else onSelectView(action.target.view);
        break;
      case "new_hunt":
        onNewHunt?.();
        break;
      case "sync_queue":
        onSyncQueue();
        break;
      case "refresh_workspace":
        onRefreshWorkspace?.();
        break;
      case "toggle_kill_switch":
        if (isAdmin) onToggleKillSwitch();
        break;
      case "zoom_in":
        onZoomIn?.();
        break;
      case "zoom_out":
        onZoomOut?.();
        break;
      case "zoom_reset":
        onZoomReset?.();
        break;
      case "open_shortcuts":
        onOpenShortcuts?.();
        break;
      case "theme":
        onSelectTheme(action.themeId);
        break;
      case "stop_run":
        void onStopRun?.(action.runId);
        break;
    }
    onClose();
  }

  return (
    <CommandDialog
      open={open}
      onOpenChange={(next) => !next && onClose()}
      filter={(value, search, keywords) =>
        scoreCommandMatch(labelById.get(value) ?? value, search, keywords)
      }
    >
      <CommandInput
        placeholder="Jump to views, Sigma Studio, Threat CTI, settings, integrations, or themes..."
        autoFocus
      />
      <CommandList>
        <CommandEmpty>No matching commands.</CommandEmpty>
        {groups.map((group, idx) => (
          <Fragment key={group.id}>
            {idx > 0 && <CommandSeparator />}
            <CommandGroup heading={group.heading}>
              {group.items.map((item) => (
                <CommandItem
                  key={item.id}
                  value={item.id}
                  keywords={item.keywords.split(/\s+/).filter(Boolean)}
                  onSelect={() => executeCommand(item)}
                >
                  <span>{item.label}</span>
                  {(item.shortcut || item.hint) && (
                    <CommandShortcut>{item.shortcut ?? item.hint}</CommandShortcut>
                  )}
                </CommandItem>
              ))}
            </CommandGroup>
          </Fragment>
        ))}
      </CommandList>
      <div className="flex items-center justify-between border-t border-border/60 bg-bar/60 px-3 py-1.5 text-[10.5px] text-dim">
        <span>↑↓ Navigate · ↵ Open · Esc Close</span>
      </div>
    </CommandDialog>
  );
}
