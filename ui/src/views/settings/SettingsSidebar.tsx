import {
  Activity,
  Bell,
  Blocks,
  Bot,
  Database,
  FolderCog,
  GlobeLock,
  KeyRound,
  Lock,
  Palette,
  Search,
  Server,
  Sliders,
  Sparkles,
  User,
  Users,
} from "lucide-react";
import type { ComponentType } from "react";
import { Badge } from "../../components/ui/badge";
import { Input } from "../../components/ui/input";
import type { SettingsSectionId } from "../../lib/navigation";
import { cn } from "../../lib/utils";

export interface SettingsNavItem {
  id: SettingsSectionId;
  label: string;
  keywords: string;
  icon: ComponentType<{ className?: string }>;
  badge?: string;
}

export const PERSONAL_NAV_ITEMS: readonly SettingsNavItem[] = [
  { id: "profile", label: "Profile & Identity", keywords: "analyst name timezone splunk owner", icon: User },
  { id: "personal_vault", label: "Personal Credentials & Vault", keywords: "api token key vault passphrase pam", icon: KeyRound },
  { id: "appearance", label: "Appearance & Display", keywords: "theme dark light zoom font scale", icon: Palette },
  { id: "notifications", label: "Notifications & Chat", keywords: "tray alert thinking tools findings", icon: Bell },
  { id: "workflow", label: "Workflow Defaults", keywords: "sigma expiry workspace defaults", icon: Sliders },
  { id: "connected_services", label: "Connected Services", keywords: "org integrations status overrides", icon: Server },
  { id: "profiles", label: "Profiles & Storage", keywords: "profile encryption import backup danger", icon: FolderCog },
];

export const ADMIN_NAV_ITEMS: readonly SettingsNavItem[] = [
  { id: "integrations", label: "Integrations Hub", keywords: "connectors siem edr itsm osint splunk salesforce servicenow", icon: Blocks },
  { id: "ai_policy", label: "AI Provider & Policy", keywords: "llm model openai anthropic gemini ollama tools kill switch", icon: Bot },
  { id: "database", label: "Database & Storage", keywords: "postgres sqlite dsn pool", icon: Database },
  { id: "network", label: "Network & PKI", keywords: "tls ssl ca bundle proxy certificates", icon: GlobeLock },
  { id: "secret_manager", label: "Secret Manager (PAM)", keywords: "vault 1password bitwarden delinea akeyless mapping", icon: KeyRound },
  { id: "admin_locks", label: "Admin-Locked Overrides", keywords: "db controlled locks rbac sources", icon: Lock },
  { id: "branding", label: "Interface Branding", keywords: "title logo banner accent", icon: Sparkles },
  { id: "personas", label: "Personas Studio", keywords: "prompts investigator hunter", icon: Users },
  { id: "diagnostics", label: "Diagnostics & Doctor", keywords: "health status sync system", icon: Activity },
];

interface SettingsSidebarProps {
  isAdmin: boolean;
  selectedSection: SettingsSectionId;
  searchQuery: string;
  connectedOrgCount: number;
  dbManagedCount: number;
  onSearchChange: (q: string) => void;
  onSelectSection: (section: SettingsSectionId) => void;
}

export function SettingsSidebar({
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
    item.keywords.includes(q) ||
    item.id.includes(q);

  const visiblePersonal = PERSONAL_NAV_ITEMS.filter(matches);
  const visibleAdmin = isAdmin ? ADMIN_NAV_ITEMS.filter(matches) : [];

  const renderItem = (item: SettingsNavItem) => {
    const Icon = item.icon;
    const active = selectedSection === item.id;
    let badgeText: string | undefined;
    if (item.id === "connected_services" && connectedOrgCount > 0) {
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
          <Badge variant="secondary" className="shrink-0 font-mono text-[9.5px] px-1.5 py-0">
            {badgeText}
          </Badge>
        )}
      </button>
    );
  };

  return (
    <aside
      aria-label="Settings Navigation"
      className="flex w-56 shrink-0 flex-col gap-3 border-r border-border/60 bg-header/60 p-3"
    >
      <div className="relative">
        <Search
          className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-dim"
          aria-hidden="true"
        />
        <Input
          type="search"
          aria-label="Search settings"
          className="h-8 pl-8 text-xs"
          value={searchQuery}
          onChange={(e) => onSearchChange(e.target.value)}
          placeholder="Search settings..."
        />
      </div>

      <nav className="sl-scroll-thin flex-1 space-y-4 overflow-y-auto pr-0.5">
        {visiblePersonal.length > 0 && (
          <div className="space-y-0.5">
            <div className="px-2 pb-1 text-[10px] font-bold uppercase tracking-wider text-dim">
              Personal
            </div>
            {visiblePersonal.map(renderItem)}
          </div>
        )}

        {isAdmin && visibleAdmin.length > 0 && (
          <div className="space-y-0.5 border-t border-border/45 pt-3">
            <div className="px-2 pb-1 text-[10px] font-bold uppercase tracking-wider text-dim">
              Administration
            </div>
            {visibleAdmin.map(renderItem)}
          </div>
        )}
      </nav>
    </aside>
  );
}
