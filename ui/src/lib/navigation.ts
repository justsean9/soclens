import type { ViewId } from "../types";

export type ToolsTabId = "sigma" | "osint" | "cases" | "attack";

export type PersonalSettingsSectionId =
  | "profile"
  | "personal_vault"
  | "appearance"
  | "notifications"
  | "workflow"
  | "connected_services"
  | "profiles";

export type AdminSettingsSectionId =
  | "integrations"
  | "ai_policy"
  | "database"
  | "network"
  | "secret_manager"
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
  "appearance",
  "notifications",
  "workflow",
  "connected_services",
  "profiles",
]);

export const ADMIN_SECTION_IDS = new Set<string>([
  "integrations",
  "ai_policy",
  "database",
  "network",
  "secret_manager",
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
  if (isAdmin) {
    return target;
  }
  if (
    target.view === "settings" &&
    (isAdminSettingsSection(target.settingsSection) || Boolean(target.integrationId))
  ) {
    return {
      view: "settings",
      settingsSection: target.integrationId ? "connected_services" : "profile",
    };
  }
  return target;
}

export const VIEW_SHORTCUT_KEYS: Record<string, ViewId> = {
  "1": "free-chat",
  "2": "queue-chat",
  "3": "settings",
  "4": "logs",
  "5": "knowledge",
  "6": "tools",
};

export const VIEW_TITLES: Record<ViewId, string> = {
  "free-chat": "AI Threat Hunt",
  "queue-chat": "Queue & Closeout",
  settings: "Settings",
  logs: "Expanded Logs",
  knowledge: "Knowledge",
  tools: "Tools",
};
