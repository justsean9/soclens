import type { ViewId } from "../types";

export type ToolsTabId = "sigma" | "osint" | "cases" | "attack";

export type PersonalSettingsSectionId =
  | "profile"
  | "personal_vault"
  | "database"
  | "appearance"
  | "notifications"
  | "keybindings"
  | "workflow"
  | "connected_services"
  | "profiles"
  | "forensic_logs"
  | "app_status";

export type AdminSettingsSectionId =
  | "integrations"
  | "ai_policy"
  | "network"
  | "secret_manager"
  | "role_access"
  | "admin_locks"
  | "branding"
  | "personas"
  | "diagnostics";

export type SettingsSectionId = PersonalSettingsSectionId | AdminSettingsSectionId;

export interface NavigationTarget {
  view: ViewId;
  settingsSection?: SettingsSectionId;
  integrationId?: string;
  toolsTab?: ToolsTabId;
  osintIndicator?: string;
}

export const PERSONAL_SECTION_IDS = new Set<string>([
  "profile",
  "personal_vault",
  "database",
  "appearance",
  "notifications",
  "keybindings",
  "workflow",
  "connected_services",
  "profiles",
  "forensic_logs",
  "app_status",
]);

export const ADMIN_SECTION_IDS = new Set<string>([
  "integrations",
  "ai_policy",
  "network",
  "secret_manager",
  "role_access",
  "admin_locks",
  "branding",
  "personas",
  "diagnostics",
]);

export function isAdminSettingsSection(section?: string | null): boolean {
  return Boolean(section && ADMIN_SECTION_IDS.has(section));
}

export function isKnownSettingsSection(section?: string | null): section is SettingsSectionId {
  return Boolean(section && (PERSONAL_SECTION_IDS.has(section) || ADMIN_SECTION_IDS.has(section)));
}

/**
 * Resolve a deep-link navigation target while enforcing defense-in-depth UI role gating.
 * Backend IPC commands remain the fail-closed security boundary.
 */
export function resolveNavigationForRole(
  target: NavigationTarget,
  isAdmin: boolean,
): NavigationTarget {
  const normalizedTarget: NavigationTarget =
    target.view === "logs"
      ? { ...target, view: "settings", settingsSection: "forensic_logs" }
      : target.view === "tools"
        ? target.toolsTab === "sigma"
          ? { view: "knowledge", toolsTab: "sigma" }
          : { view: "threat", osintIndicator: target.osintIndicator }
        : target;
  if (isAdmin) {
    return normalizedTarget;
  }
  if (
    normalizedTarget.view === "settings" &&
    (isAdminSettingsSection(normalizedTarget.settingsSection) || Boolean(normalizedTarget.integrationId))
  ) {
    return {
      view: "settings",
      settingsSection: normalizedTarget.integrationId ? "connected_services" : "profile",
    };
  }
  return normalizedTarget;
}

export interface ViewMetaItem {
  id: Exclude<ViewId, "logs">;
  label: string;
  shortcut: string;
  shortcutKey: string;
}

export const VIEW_META: readonly ViewMetaItem[] = [
  { id: "free-chat", label: "Hunt", shortcut: "Alt+1", shortcutKey: "1" },
  { id: "queue-chat", label: "Queue", shortcut: "Alt+2", shortcutKey: "2" },
  { id: "threat", label: "Threat", shortcut: "Alt+3", shortcutKey: "3" },
  { id: "knowledge", label: "Knowledge", shortcut: "Alt+4", shortcutKey: "4" },
  { id: "swarm", label: "Swarm", shortcut: "Alt+5", shortcutKey: "5" },
];

export const VIEW_SHORTCUT_KEYS: Record<string, ViewId> = {
  "1": "free-chat",
  "2": "queue-chat",
  "3": "threat",
  "4": "knowledge",
  "5": "swarm",
};

export const VIEW_TITLES: Record<ViewId, string> = {
  "free-chat": "Hunt",
  "queue-chat": "Queue",
  threat: "Threat",
  knowledge: "Knowledge",
  swarm: "Swarm",
  settings: "Settings",
  logs: "Expanded Logs",
  tools: "Threat",
};
