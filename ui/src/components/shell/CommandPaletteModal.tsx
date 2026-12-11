import { SOCLENS_THEMES } from "../../themes";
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

interface Props {
  open: boolean;
  isAdmin?: boolean;
  onClose: () => void;
  onSelectView: (v: ViewId) => void;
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

export function CommandPaletteModal({
  open,
  isAdmin = false,
  onClose,
  onSelectView,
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
  const runAndClose = (fn: () => void) => {
    fn();
    onClose();
  };

  return (
    <CommandDialog open={open} onOpenChange={(next) => !next && onClose()}>
      <CommandInput placeholder="Type a command or search views & themes..." autoFocus />
      <CommandList>
        <CommandEmpty>No matching commands.</CommandEmpty>
        <CommandGroup heading="Views">
          <CommandItem onSelect={() => runAndClose(() => onSelectView("free-chat"))}>
            <span>View: AI Threat Hunt</span>
            <CommandShortcut>Alt+1</CommandShortcut>
          </CommandItem>
          <CommandItem onSelect={() => runAndClose(() => onSelectView("queue-chat"))}>
            <span>View: Queue &amp; Closeout</span>
            <CommandShortcut>Alt+2</CommandShortcut>
          </CommandItem>
          <CommandItem onSelect={() => runAndClose(() => onSelectView("settings"))}>
            <span>View: User Settings</span>
            <CommandShortcut>Alt+3</CommandShortcut>
          </CommandItem>
          <CommandItem onSelect={() => runAndClose(() => onSelectView("admin"))}>
            <span>View: Admin &amp; Sigma Studio</span>
            <CommandShortcut>Alt+4</CommandShortcut>
          </CommandItem>
          <CommandItem onSelect={() => runAndClose(() => onSelectView("logs"))}>
            <span>View: Expanded Logs</span>
            <CommandShortcut>Alt+5</CommandShortcut>
          </CommandItem>
          <CommandItem onSelect={() => runAndClose(() => onSelectView("knowledge"))}>
            <span>View: SOC Knowledge</span>
            <CommandShortcut>Alt+6</CommandShortcut>
          </CommandItem>
        </CommandGroup>

        <CommandSeparator />
        <CommandGroup heading="Actions">
          {isAdmin && (
            <CommandItem onSelect={() => runAndClose(onToggleKillSwitch)}>
              <span>Action: Toggle Emergency AI Kill Switch</span>
            </CommandItem>
          )}
          <CommandItem onSelect={() => runAndClose(onSyncQueue)}>
            <span>Action: Sync Connectors Queue Now</span>
          </CommandItem>
          {onRefreshWorkspace && (
            <CommandItem onSelect={() => runAndClose(onRefreshWorkspace)}>
              <span>Action: Refresh Workspace &amp; Re-hydrate Settings</span>
            </CommandItem>
          )}
          {onZoomIn && (
            <CommandItem onSelect={() => runAndClose(onZoomIn)}>
              <span>Display: Zoom In</span>
              <CommandShortcut>Ctrl/Cmd+=</CommandShortcut>
            </CommandItem>
          )}
          {onZoomOut && (
            <CommandItem onSelect={() => runAndClose(onZoomOut)}>
              <span>Display: Zoom Out</span>
              <CommandShortcut>Ctrl/Cmd+-</CommandShortcut>
            </CommandItem>
          )}
          {onZoomReset && (
            <CommandItem onSelect={() => runAndClose(onZoomReset)}>
              <span>Display: Reset Zoom (100%)</span>
              <CommandShortcut>Ctrl/Cmd+0</CommandShortcut>
            </CommandItem>
          )}
          {onStopRun &&
            activeRuns.map((run) => (
              <CommandItem
                key={run.run_id}
                onSelect={() => runAndClose(() => void onStopRun(run.run_id))}
              >
                <span>
                  Action: Stop AI Run ({run.scope_type}:{run.scope_id})
                </span>
                <CommandShortcut>{run.analyst}</CommandShortcut>
              </CommandItem>
            ))}
        </CommandGroup>

        <CommandSeparator />
        <CommandGroup heading={`Themes (${SOCLENS_THEMES.length})`}>
          {SOCLENS_THEMES.map((t) => (
            <CommandItem key={t.id} onSelect={() => runAndClose(() => onSelectTheme(t.id))}>
              <span>Theme: {t.name}</span>
              <CommandShortcut>{t.mode}</CommandShortcut>
            </CommandItem>
          ))}
        </CommandGroup>
      </CommandList>
    </CommandDialog>
  );
}
