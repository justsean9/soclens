import type { NavigationTarget } from "../../lib/navigation";
import { getAllThemeDefinitions } from "../../themes";
import type { ActiveRunInfo } from "../../types";
import { domainLabel, INTEGRATION_CATALOG } from "../../views/settings/integrationCatalog";

export interface PaletteCommand {
  id: string;
  label: string;
  keywords: string;
  shortcut?: string;
  hint?: string;
  action:
    | { kind: "navigate"; target: NavigationTarget }
    | { kind: "new_hunt" }
    | { kind: "sync_queue" }
    | { kind: "refresh_workspace" }
    | { kind: "toggle_kill_switch" }
    | { kind: "zoom_in" }
    | { kind: "zoom_out" }
    | { kind: "zoom_reset" }
    | { kind: "open_shortcuts" }
    | { kind: "theme"; themeId: string }
    | { kind: "stop_run"; runId: string };
}

export interface PaletteGroup {
  id: string;
  heading: string;
  items: PaletteCommand[];
}

export function buildCommandPaletteGroups(opts: {
  isAdmin: boolean;
  activeRuns?: ActiveRunInfo[];
  hasNewHunt?: boolean;
  hasRefreshWorkspace?: boolean;
  hasZoom?: boolean;
  hasShortcuts?: boolean;
}): PaletteGroup[] {
  const {
    isAdmin,
    activeRuns = [],
    hasNewHunt = false,
    hasRefreshWorkspace = false,
    hasZoom = false,
    hasShortcuts = false,
  } = opts;

  const viewsAndTools: PaletteCommand[] = [
    {
      id: "view-free-chat",
      label: "Hunt",
      keywords: "view hunt chat investigation threat hunt",
      shortcut: "Alt+1",
      action: { kind: "navigate", target: { view: "free-chat" } },
    },
    {
      id: "view-queue-chat",
      label: "Queue",
      keywords: "view alerts triage queue notables closeout",
      shortcut: "Alt+2",
      action: { kind: "navigate", target: { view: "queue-chat" } },
    },
    {
      id: "view-threat",
      label: "Threat (Recorded Future CTI)",
      keywords: "view threat recorded future cti intel detection rules osint",
      shortcut: "Alt+3",
      action: { kind: "navigate", target: { view: "threat" } },
    },
    {
      id: "view-knowledge",
      label: "Knowledge",
      keywords: "view knowledge lessons memory fp telemetry",
      shortcut: "Alt+4",
      action: { kind: "navigate", target: { view: "knowledge" } },
    },
    {
      id: "view-swarm",
      label: "Swarm",
      keywords: "view swarm multi agent investigation",
      shortcut: "Alt+5",
      action: { kind: "navigate", target: { view: "swarm" } },
    },
    {
      id: "tools-sigma",
      label: "Sigma Studio (SPL / KQL / LogQL / S1QL)",
      keywords: "sigma detection transpile validate spl kql logql s1ql knowledge",
      hint: "Knowledge",
      action: { kind: "navigate", target: { view: "knowledge", toolsTab: "sigma" } },
    },
    {
      id: "tools-osint",
      label: "Threat & OSINT Lookup",
      keywords: "ioc osint enrichment ip domain hash cve virustotal abuseipdb threat",
      hint: "Threat",
      action: { kind: "navigate", target: { view: "threat" } },
    },
    {
      id: "view-settings",
      label: "Settings",
      keywords: "view settings preferences account admin overlay",
      shortcut: "Ctrl/Cmd+,",
      action: { kind: "navigate", target: { view: "settings", settingsSection: "profile" } },
    },
    {
      id: "view-logs",
      label: "Forensic Logs",
      keywords: "view expanded audit logs ocsf settings forensic",
      hint: "Settings",
      action: { kind: "navigate", target: { view: "settings", settingsSection: "forensic_logs" } },
    },
  ];

  const settingsLinks: PaletteCommand[] = [
    {
      id: "settings-profile",
      label: "Settings: Profile & Identity",
      keywords: "settings profile identity analyst display name timezone splunk owner",
      action: { kind: "navigate", target: { view: "settings", settingsSection: "profile" } },
    },
    {
      id: "settings-personal-vault",
      label: "Settings: Personal Credentials & Vault",
      keywords: "settings vault personal token credentials passphrase pam hydrate",
      action: { kind: "navigate", target: { view: "settings", settingsSection: "personal_vault" } },
    },
    {
      id: "settings-appearance",
      label: "Settings: Appearance & Display",
      keywords: "settings appearance theme dark light zoom font text size",
      action: { kind: "navigate", target: { view: "settings", settingsSection: "appearance" } },
    },
    {
      id: "settings-notifications",
      label: "Settings: Notifications & Chat Defaults",
      keywords: "settings notifications tray chat thinking tools findings",
      action: { kind: "navigate", target: { view: "settings", settingsSection: "notifications" } },
    },
    {
      id: "settings-keybindings",
      label: "Settings: Keybindings",
      keywords: "settings keybindings shortcuts hotkeys chords keyboard",
      action: { kind: "navigate", target: { view: "settings", settingsSection: "keybindings" } },
    },
    {
      id: "settings-app-status",
      label: "Settings: App Status",
      keywords: "settings app status backend sqlite postgres keys ready tools redactor",
      action: { kind: "navigate", target: { view: "settings", settingsSection: "app_status" } },
    },
    {
      id: "settings-workflow",
      label: "Settings: Workflow Defaults",
      keywords: "settings workflow defaults sigma expiry",
      action: { kind: "navigate", target: { view: "settings", settingsSection: "workflow" } },
    },
    {
      id: "settings-connected-services",
      label: "Settings: Connected Services",
      keywords: "settings connected services org status overrides",
      action: { kind: "navigate", target: { view: "settings", settingsSection: "connected_services" } },
    },
    {
      id: "settings-profiles",
      label: "Settings: Profiles & Encrypted Storage",
      keywords: "settings profiles storage encryption import danger zone",
      action: { kind: "navigate", target: { view: "settings", settingsSection: "profiles" } },
    },
  ];

  if (isAdmin) {
    settingsLinks.push(
      {
        id: "admin-integrations-hub",
        label: "Admin: Integrations Hub",
        keywords: "admin integrations hub connectors siem edr itsm osint",
        hint: "Admin",
        action: { kind: "navigate", target: { view: "settings", settingsSection: "integrations" } },
      },
      {
        id: "admin-ai-policy",
        label: "Admin: AI Provider & Policy",
        keywords: "admin ai policy llm model openai anthropic gemini ollama copilot tools kill switch",
        hint: "Admin",
        action: { kind: "navigate", target: { view: "settings", settingsSection: "ai_policy" } },
      },
      {
        id: "admin-database",
        label: "Admin: Database & Storage",
        keywords: "admin database postgres sqlite dsn",
        hint: "Admin",
        action: { kind: "navigate", target: { view: "settings", settingsSection: "database" } },
      },
      {
        id: "admin-network",
        label: "Admin: Network & PKI (TLS / CA Bundle)",
        keywords: "admin network pki tls ssl ca bundle proxy certificates",
        hint: "Admin",
        action: { kind: "navigate", target: { view: "settings", settingsSection: "network" } },
      },
      {
        id: "admin-secret-manager",
        label: "Admin: Secret Manager (PAM / Vault)",
        keywords: "admin pam vault hashicorp 1password bitwarden delinea akeyless secret map",
        hint: "Admin",
        action: { kind: "navigate", target: { view: "settings", settingsSection: "secret_manager" } },
      },
      {
        id: "admin-locks",
        label: "Admin: Admin-Locked Overrides",
        keywords: "admin locked overrides db controlled settings pluggable sources",
        hint: "Admin",
        action: { kind: "navigate", target: { view: "settings", settingsSection: "admin_locks" } },
      },
      {
        id: "admin-branding",
        label: "Admin: Interface Branding",
        keywords: "admin branding title logo banner accent",
        hint: "Admin",
        action: { kind: "navigate", target: { view: "settings", settingsSection: "branding" } },
      },
      {
        id: "admin-personas",
        label: "Admin: Personas Studio",
        keywords: "admin personas prompts investigator hunter",
        hint: "Admin",
        action: { kind: "navigate", target: { view: "settings", settingsSection: "personas" } },
      },
      {
        id: "admin-diagnostics",
        label: "Admin: Diagnostics & System Doctor",
        keywords: "admin diagnostics doctor health status",
        hint: "Admin",
        action: { kind: "navigate", target: { view: "settings", settingsSection: "diagnostics" } },
      },
    );
  }

  const integrationItems: PaletteCommand[] = isAdmin
    ? INTEGRATION_CATALOG.map((integ) => ({
        id: `integration-${integ.id}`,
        label: `Integration: ${integ.label}`,
        keywords: `integration connector ${integ.id} ${integ.label} ${domainLabel(integ.domain)} ${integ.description}`,
        hint: domainLabel(integ.domain),
        action: {
          kind: "navigate",
          target: {
            view: "settings",
            settingsSection: "integrations",
            integrationId: integ.id,
          },
        },
      }))
    : [];

  const quickActions: PaletteCommand[] = [];
  if (hasNewHunt) {
    quickActions.push({
      id: "action-new-hunt",
      label: "Action: New Threat Hunt Channel",
      keywords: "action new threat hunt channel chat",
      action: { kind: "new_hunt" },
    });
  }
  quickActions.push({
    id: "action-sync-queue",
    label: "Action: Sync Connectors Queue Now",
    keywords: "action sync queue connectors alerts refresh",
    action: { kind: "sync_queue" },
  });
  if (hasRefreshWorkspace) {
    quickActions.push({
      id: "action-refresh-workspace",
      label: "Action: Refresh Workspace & Re-hydrate Settings",
      keywords: "action refresh workspace rehydrate settings",
      action: { kind: "refresh_workspace" },
    });
  }
  if (isAdmin) {
    quickActions.push({
      id: "action-kill-switch",
      label: "Action: Toggle Emergency AI Kill Switch",
      keywords: "action emergency ai kill switch stop halt",
      hint: "Admin",
      action: { kind: "toggle_kill_switch" },
    });
  }
  if (hasZoom) {
    quickActions.push(
      {
        id: "action-zoom-in",
        label: "Display: Zoom In",
        keywords: "display zoom in larger scale",
        shortcut: "Ctrl/Cmd+=",
        action: { kind: "zoom_in" },
      },
      {
        id: "action-zoom-out",
        label: "Display: Zoom Out",
        keywords: "display zoom out smaller scale",
        shortcut: "Ctrl/Cmd+-",
        action: { kind: "zoom_out" },
      },
      {
        id: "action-zoom-reset",
        label: "Display: Reset Zoom (100%)",
        keywords: "display zoom reset default 100",
        shortcut: "Ctrl/Cmd+0",
        action: { kind: "zoom_reset" },
      },
    );
  }
  if (hasShortcuts) {
    quickActions.push({
      id: "action-shortcuts",
      label: "Open Keyboard Shortcuts",
      keywords: "action keyboard shortcuts help keybindings",
      shortcut: "?",
      action: { kind: "open_shortcuts" },
    });
  }
  for (const run of activeRuns) {
    quickActions.push({
      id: `stop-run-${run.run_id}`,
      label: `Stop AI Run (${run.scope_type}:${run.scope_id})`,
      keywords: `action stop cancel ai run ${run.analyst} ${run.scope_id}`,
      hint: run.analyst,
      action: { kind: "stop_run", runId: run.run_id },
    });
  }

  const themeItems: PaletteCommand[] = getAllThemeDefinitions().map((t) => ({
    id: `theme-${t.id}`,
    label: `Theme: ${t.name}`,
    keywords: `theme color ${t.id} ${t.name} ${t.mode} ${t.description}`,
    hint: t.mode,
    action: { kind: "theme", themeId: t.id },
  }));

  const groups: PaletteGroup[] = [
    { id: "views", heading: "Views & Analyst Tools", items: viewsAndTools },
    { id: "settings", heading: "Settings Deep Links", items: settingsLinks },
  ];
  if (integrationItems.length > 0) {
    groups.push({ id: "integrations", heading: "Integrations", items: integrationItems });
  }
  groups.push(
    { id: "actions", heading: "Quick Actions", items: quickActions },
    { id: "themes", heading: "Themes", items: themeItems },
  );
  return groups;
}
