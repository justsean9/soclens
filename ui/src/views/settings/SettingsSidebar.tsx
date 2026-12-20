import {
  Activity,
  Bell,
  Blocks,
  Bot,
  Database,
  FolderCog,
  GlobeLock,
  Info,
  KeyRound,
  Keyboard,
  Lock,
  Palette,
  ScrollText,
  Search,
  Server,
  Shield,
  Sliders,
  Sparkles,
  User,
  Users,
  X,
} from "lucide-react";
import type { ComponentType } from "react";
import { Badge } from "../../components/ui/badge";
import { Input } from "../../components/ui/input";
import type { SettingsSectionId } from "../../lib/navigation";
import { cn } from "../../lib/utils";

export interface SettingsNavItem {
  id: SettingsSectionId;
  label: string;
  description: string;
  keywords: string;
  icon: ComponentType<{ className?: string }>;
  badge?: string;
  adminOnly?: boolean;
}

export interface SettingsNavGroup {
  id: "account" | "workspace" | "governance" | "observability";
  label: string;
  adminOnly?: boolean;
  items: readonly SettingsNavItem[];
}

export const ACCOUNT_NAV_ITEMS: readonly SettingsNavItem[] = [
  {
    id: "profile",
    label: "Profile & Identity",
    description: "Analyst ID, display name, timezone, and default alert assignees.",
    keywords: "analyst name timezone splunk owner recorded future identity",
    icon: User,
  },
  {
    id: "personal_vault",
    label: "Credentials & Vault",
    description: "Your personal API token overrides and local vault passphrase.",
    keywords: "api token key vault passphrase pam credentials secret",
    icon: KeyRound,
  },
  {
    id: "appearance",
    label: "Appearance & Display",
    description: "Color themes, custom theme builder, UI zoom, and text scaling.",
    keywords: "theme dark light zoom font scale custom builder os appearance",
    icon: Palette,
  },
  {
    id: "notifications",
    label: "Notifications & Chat",
    description: "System tray behavior, OS alerts, and AI chat trace defaults.",
    keywords: "tray alert thinking tools findings notifications chat defaults",
    icon: Bell,
  },
  {
    id: "keybindings",
    label: "Keybindings",
    description: "Customize keyboard shortcuts and shortcut hint visibility.",
    keywords: "shortcuts hotkeys keyboard keybindings chords commands",
    icon: Keyboard,
  },
  {
    id: "workflow",
    label: "Workflow Defaults",
    description: "Workspace behavior, Sigma defaults, and token expiry warnings.",
    keywords: "sigma expiry workspace defaults workflow",
    icon: Sliders,
  },
  {
    id: "connected_services",
    label: "Connected Services",
    description: "Org integration readiness and your unlocked personal overrides.",
    keywords: "org integrations status overrides connected services",
    icon: Server,
  },
];

export const WORKSPACE_NAV_ITEMS: readonly SettingsNavItem[] = [
  {
    id: "database",
    label: "Database & Storage",
    description: "Switch between local SQLite and shared Team PostgreSQL.",
    keywords: "postgres sqlite dsn pool database engine",
    icon: Database,
  },
  {
    id: "profiles",
    label: "Profiles & Storage",
    description: "Local config profiles, vault encryption status, and local resets.",
    keywords: "profile encryption import backup danger zone storage reset",
    icon: FolderCog,
  },
  {
    id: "integrations",
    label: "Integrations Hub",
    description: "Admin: enable, configure, and test org SIEM, EDR, ITSM, and OSINT.",
    keywords: "connectors siem edr itsm osint splunk salesforce servicenow grafana webhooks",
    icon: Blocks,
    adminOnly: true,
  },
  {
    id: "ai_policy",
    label: "AI Models & Policy",
    description: "LLM provider, model selection, tool allowlist, and emergency kill switch.",
    keywords: "llm model openai anthropic gemini ollama local self-hosted lm studio vllm llama.cpp localai litellm ollama_base_url openai_base_url copilot tools kill switch policy",
    icon: Bot,
    adminOnly: true,
  },
  {
    id: "personas",
    label: "Personas Studio",
    description: "Create and customize AI investigation personas and system prompts.",
    keywords: "personas prompts investigator hunter system prompt",
    icon: Users,
    adminOnly: true,
  },
  {
    id: "network",
    label: "Network & PKI",
    description: "Global TLS verification policy, custom PEM CA bundles, and outbound proxy settings.",
    keywords: "tls ssl ca bundle proxy certificates network pki",
    icon: GlobeLock,
    adminOnly: true,
  },
  {
    id: "branding",
    label: "Interface Branding",
    description: "Customize workspace title, logo monogram, and environment banner.",
    keywords: "branding title logo monogram banner accent color",
    icon: Sparkles,
    adminOnly: true,
  },
];

export const GOVERNANCE_NAV_ITEMS: readonly SettingsNavItem[] = [
  {
    id: "role_access",
    label: "Role Access & Lockout",
    description: "Configure Tier 2 / Admin elevation passphrases, idle auto-lockout, and Org Key.",
    keywords: "role tier2 admin password elevation idle auto lock timeout org key",
    icon: Shield,
    adminOnly: true,
  },
  {
    id: "secret_manager",
    label: "Secret Manager (PAM)",
    description: "Admin: connect org PAM (Vault, 1Password, Bitwarden, Delinea, Akeyless).",
    keywords: "pam vault hashicorp 1password bitwarden delinea akeyless secret mapping",
    icon: KeyRound,
    adminOnly: true,
  },
  {
    id: "admin_locks",
    label: "Admin Locks & Sources",
    description: "DB-controlled locked org settings and pluggable custom alert sources.",
    keywords: "db controlled locks rbac pluggable alert sources custom provider",
    icon: Lock,
    adminOnly: true,
  },
];

export const OBSERVABILITY_NAV_ITEMS: readonly SettingsNavItem[] = [
  {
    id: "app_status",
    label: "App Status",
    description: "Profile backend, vault key readiness, read-only tool count, and secret redactor status.",
    keywords: "status health backend sqlite postgres keys ready tools redactor",
    icon: Info,
  },
  {
    id: "forensic_logs",
    label: "Forensic Logs",
    description: "Searchable OCSF audit, AI, UI, and runtime forensic event stream.",
    keywords: "forensic logs audit ocsf trace run stream expanded",
    icon: ScrollText,
  },
  {
    id: "diagnostics",
    label: "Diagnostics & Doctor",
    description: "Verify runtime posture, database health, and connector readiness.",
    keywords: "diagnostics doctor health status sync system",
    icon: Activity,
    adminOnly: true,
  },
];

export const SETTINGS_NAV_GROUPS: readonly SettingsNavGroup[] = [
  { id: "account", label: "Account", items: ACCOUNT_NAV_ITEMS },
  { id: "workspace", label: "Workspace", items: WORKSPACE_NAV_ITEMS },
  {
    id: "governance",
    label: "Access & Governance",
    adminOnly: true,
    items: GOVERNANCE_NAV_ITEMS,
  },
  { id: "observability", label: "Observability", items: OBSERVABILITY_NAV_ITEMS },
];

export const PERSONAL_NAV_ITEMS: readonly SettingsNavItem[] = [
  ...ACCOUNT_NAV_ITEMS,
  ...WORKSPACE_NAV_ITEMS.filter((item) => !item.adminOnly),
];

export const LOGS_NAV_ITEMS: readonly SettingsNavItem[] = OBSERVABILITY_NAV_ITEMS.filter(
  (item) => !item.adminOnly,
);

export const ADMIN_NAV_ITEMS: readonly SettingsNavItem[] = [
  ...WORKSPACE_NAV_ITEMS.filter((item) => item.adminOnly),
  ...GOVERNANCE_NAV_ITEMS,
  ...OBSERVABILITY_NAV_ITEMS.filter((item) => item.adminOnly),
];

interface SettingsSidebarProps {
  embedded?: boolean;
  isAdmin: boolean;
  selectedSection: SettingsSectionId;
  searchQuery: string;
  connectedOrgCount: number;
  dbManagedCount: number;
  onSearchChange: (q: string) => void;
  onSelectSection: (section: SettingsSectionId) => void;
}

export function SettingsSidebar({
  embedded = false,
  isAdmin,
  selectedSection,
  searchQuery,
  connectedOrgCount,
  dbManagedCount,
  onSearchChange,
  onSelectSection,
}: SettingsSidebarProps) {
  const q = searchQuery.trim().toLowerCase();

  const matches = (item: SettingsNavItem) =>
    !q ||
    item.label.toLowerCase().includes(q) ||
    item.description.toLowerCase().includes(q) ||
    item.keywords.includes(q) ||
    item.id.includes(q);

  const visibleGroups = SETTINGS_NAV_GROUPS.filter((g) => !g.adminOnly || isAdmin)
    .map((group) => ({
      ...group,
      visibleItems: group.items.filter((item) => (!item.adminOnly || isAdmin) && matches(item)),
    }))
    .filter((group) => group.visibleItems.length > 0);

  const renderItem = (item: SettingsNavItem) => {
    const Icon = item.icon;
    const active = selectedSection === item.id;
    let badgeText: string | undefined;
    if ((item.id === "connected_services" || item.id === "integrations") && connectedOrgCount > 0) {
      badgeText = String(connectedOrgCount);
    } else if (item.id === "admin_locks" && dbManagedCount > 0) {
      badgeText = String(dbManagedCount);
    }

    return (
      <button
        key={item.id}
        type="button"
        data-testid={`settings-nav-${item.id}`}
        aria-current={active ? "page" : undefined}
        onClick={() => onSelectSection(item.id)}
        className={cn(
          "flex w-full items-center justify-between gap-2 rounded-md px-2.5 py-1.5 text-left text-xs transition-colors",
          active
            ? "bg-accent-active font-semibold text-bright"
            : "text-muted-foreground hover:bg-hover/75 hover:text-bright",
        )}
      >
        <span className="flex min-w-0 items-center gap-2">
          <Icon className="h-3.5 w-3.5 shrink-0 opacity-80" aria-hidden="true" />
          <span className="truncate">{item.label}</span>
        </span>
        {badgeText && (
          <Badge variant="secondary" className="shrink-0 px-1.5 py-0 font-mono text-[0.59375rem]">
            {badgeText}
          </Badge>
        )}
      </button>
    );
  };

  const content = (
    <>
      <div className="relative">
        <Search
          className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-dim"
          aria-hidden="true"
        />
        <Input
          type="text"
          aria-label="Search settings"
          className={cn("h-8 rounded-lg border-border-rim bg-input-bg pl-8 text-xs focus-visible:border-accent-brand", searchQuery ? "pr-7" : "")}
          value={searchQuery}
          onChange={(e) => onSearchChange(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Escape" && searchQuery) {
              e.stopPropagation();
              onSearchChange("");
            }
          }}
          placeholder="Filter settings..."
        />
        {searchQuery && (
          <button
            type="button"
            aria-label="Clear settings search"
            onClick={() => onSearchChange("")}
            className="absolute right-1.5 top-1.5 rounded p-0.5 text-dim hover:bg-hover hover:text-bright"
          >
            <X className="h-3.5 w-3.5" aria-hidden="true" />
          </button>
        )}
      </div>

      <nav className="sl-scroll-thin flex-1 space-y-4 overflow-y-auto pr-0.5">
        {visibleGroups.map((group) => (
          <div key={group.id} className="space-y-0.5">
            <div className="flex items-center gap-1.5 px-2 pb-1 text-[0.625rem] font-bold uppercase tracking-wider text-dim">
              {group.adminOnly && (
                <Shield className="h-3 w-3 text-cyan-bright/80" aria-hidden="true" />
              )}
              <span>{group.label}</span>
            </div>
            {group.visibleItems.map(renderItem)}
          </div>
        ))}

        {q && visibleGroups.length === 0 && (
          <div className="px-2 py-3 text-[11px] text-dim">
            No matching navigation sections.
          </div>
        )}
      </nav>
    </>
  );

  if (embedded) {
    return (
      <div aria-label="Settings Navigation" className="flex min-h-0 flex-1 flex-col gap-3 p-2.5">
        {content}
      </div>
    );
  }

  return (
    <aside
      aria-label="Settings Navigation"
      className="sl-settings-rail flex w-[224px] shrink-0 flex-col gap-3 p-3.5"
    >
      <div className="flex items-center justify-between gap-2 px-1">
        <span className="text-sm font-bold text-bright">Settings</span>
        <span className="rounded-full bg-surface px-1.5 py-px font-mono text-[0.5625rem] font-medium uppercase tracking-wider text-dim">
          Overlay
        </span>
      </div>
      {content}
    </aside>
  );
}
