import type { NavigationTarget } from "../../lib/navigation";
import type { ActiveRunInfo, AnalystIdentity, AppPreferences, ViewId } from "../../types";
import { CommandPaletteModal } from "./CommandPaletteModal";
import { KillSwitchConfirmDialog } from "./KillSwitchConfirmDialog";
import { ShellDialogs } from "./ShellDialogs";
import { ShortcutsModal } from "./ShortcutsModal";

export interface AppModalsProps {
  commandOpen: boolean;
  onCommandOpenChange: (open: boolean) => void;
  shortcutsOpen: boolean;
  onShortcutsOpenChange: (open: boolean) => void;
  analystDialogOpen: boolean;
  onAnalystDialogOpenChange: (open: boolean) => void;
  timezoneDialogOpen: boolean;
  onTimezoneDialogOpenChange: (open: boolean) => void;
  isAdmin: boolean;
  activeRuns: ActiveRunInfo[];
  identity: AnalystIdentity;
  preferences: AppPreferences;
  killSwitchTargetEngaged: boolean | null;
  killSwitchSubmitting: boolean;
  killSwitchCurrentEngaged: boolean;
  onCloseKillSwitch: () => void;
  onConfirmKillSwitch: () => void;
  onRequestKillSwitch: (engaged: boolean) => void;
  onSelectView: (view: ViewId) => void;
  onNavigate: (target: NavigationTarget) => void;
  onNewHunt: () => void;
  onSelectTheme: (themeId: string) => void;
  onSyncQueue: () => void;
  onRefreshWorkspace: () => void;
  onZoomIn: () => void;
  onZoomOut: () => void;
  onZoomReset: () => void;
  onStopRun: (runId: string) => void;
  onSaveDesktopPrefs: (prefs: AppPreferences) => void | Promise<boolean>;
}

export function AppModals(props: AppModalsProps) {
  return (
    <>
      <CommandPaletteModal
        open={props.commandOpen}
        isAdmin={props.isAdmin}
        onClose={() => props.onCommandOpenChange(false)}
        onSelectView={props.onSelectView}
        onNavigate={props.onNavigate}
        onNewHunt={props.onNewHunt}
        onOpenShortcuts={() => props.onShortcutsOpenChange(true)}
        onSelectTheme={props.onSelectTheme}
        onToggleKillSwitch={() => props.onRequestKillSwitch(!props.killSwitchCurrentEngaged)}
        onSyncQueue={props.onSyncQueue}
        onRefreshWorkspace={props.onRefreshWorkspace}
        onZoomIn={props.onZoomIn}
        onZoomOut={props.onZoomOut}
        onZoomReset={props.onZoomReset}
        activeRuns={props.activeRuns}
        onStopRun={props.onStopRun}
      />

      <KillSwitchConfirmDialog
        targetEngaged={props.killSwitchTargetEngaged}
        submitting={props.killSwitchSubmitting}
        onClose={props.onCloseKillSwitch}
        onConfirm={props.onConfirmKillSwitch}
      />

      <ShortcutsModal open={props.shortcutsOpen} onClose={() => props.onShortcutsOpenChange(false)} />

      <ShellDialogs
        analystOpen={props.analystDialogOpen}
        onAnalystOpenChange={props.onAnalystDialogOpenChange}
        identity={props.identity}
        onSaveAnalystId={(id) => props.onSaveDesktopPrefs({ ...props.preferences, manual_analyst_id: id })}
        timezoneOpen={props.timezoneDialogOpen}
        onTimezoneOpenChange={props.onTimezoneDialogOpenChange}
        timezone={props.preferences.timezone}
        onSaveTimezone={(tz) => props.onSaveDesktopPrefs({ ...props.preferences, timezone: tz })}
      />
    </>
  );
}
