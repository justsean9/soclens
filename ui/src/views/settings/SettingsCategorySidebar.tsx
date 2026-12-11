import { useMemo, useState } from "react";
import { Search, ShieldAlert } from "lucide-react";
import { Button } from "../../components/ui/button";
import { Input } from "../../components/ui/input";
import { cn } from "../../lib/utils";
import type { SanitizedSettingItem, SettingCategoryInfo } from "../../types";

export interface SettingsCategoryGroupDef {
  id: string;
  label: string;
  categoryIds: readonly string[];
}

export const SETTINGS_CATEGORY_GROUPS: readonly SettingsCategoryGroupDef[] = [
  {
    id: "core_soc",
    label: "Core SOC Platforms",
    categoryIds: ["recorded_future", "splunk", "sentinelone", "checkpoint_email", "knowbe4"],
  },
  {
    id: "company_trio",
    label: "Response Trio (SNOW · XM · Slack)",
    categoryIds: ["servicenow", "xmatters", "slack"],
  },
  {
    id: "open_integrations",
    label: "Open & Free-Testable Integrations",
    categoryIds: [
      "wazuh",
      "elastic_security",
      "opensearch_siem",
      "misp",
      "opencti",
      "dfir_iris",
      "jira_cloud",
      "okta",
      "cloudflare",
      "github_security",
      "grafana",
    ],
  },
  {
    id: "enterprise_integrations",
    label: "Enterprise XDR, SIEM & Cloud",
    categoryIds: [
      "crowdstrike",
      "ms_defender_xdr",
      "ms_sentinel",
      "cortex_xdr",
      "wiz",
      "tenable_vm",
      "proofpoint_tap",
    ],
  },
  {
    id: "platform_services",
    label: "Platform & Runtime Services",
    categoryIds: ["ai", "secret_manager", "osint", "database", "network", "workspace"],
  },
];

export const INTEGRATION_CATEGORY_IDS = new Set<string>([
  "recorded_future",
  "splunk",
  "sentinelone",
  "checkpoint_email",
  "knowbe4",
  "servicenow",
  "xmatters",
  "slack",
  "wazuh",
  "elastic_security",
  "opensearch_siem",
  "misp",
  "opencti",
  "dfir_iris",
  "jira_cloud",
  "okta",
  "cloudflare",
  "github_security",
  "grafana",
  "crowdstrike",
  "ms_defender_xdr",
  "ms_sentinel",
  "cortex_xdr",
  "wiz",
  "tenable_vm",
  "proofpoint_tap",
]);

interface SettingsCategorySidebarProps {
  categories: SettingCategoryInfo[];
  settings: SanitizedSettingItem[];
  selectedCat: string;
  searchQuery: string;
  onSelectCategory: (categoryId: string) => void;
  onNavigateAdmin?: () => void;
}

export function SettingsCategorySidebar({
  categories,
  settings,
  selectedCat,
  searchQuery,
  onSelectCategory,
  onNavigateAdmin,
}: SettingsCategorySidebarProps) {
  const [catFilter, setCatFilter] = useState("");

  const configuredByCat = useMemo(() => {
    const counts = new Map<string, number>();
    for (const item of settings) {
      if (item.configured) {
        counts.set(item.category, (counts.get(item.category) ?? 0) + 1);
      }
    }
    return counts;
  }, [settings]);

  const groupedCategories = useMemo(() => {
    const q = catFilter.trim().toLowerCase();
    const filtered = q
      ? categories.filter(
          (c) => c.label.toLowerCase().includes(q) || c.id.toLowerCase().includes(q),
        )
      : categories;
    const byId = new Map(filtered.map((c) => [c.id, c]));
    const sections: Array<{ id: string; label: string; items: SettingCategoryInfo[] }> = [];

    for (const group of SETTINGS_CATEGORY_GROUPS) {
      const matched: SettingCategoryInfo[] = [];
      for (const cid of group.categoryIds) {
        const found = byId.get(cid);
        if (found) {
          matched.push(found);
          byId.delete(cid);
        }
      }
      if (matched.length > 0) {
        sections.push({ id: group.id, label: group.label, items: matched });
      }
    }

    if (byId.size > 0) {
      sections.push({
        id: "other",
        label: "Other Categories",
        items: Array.from(byId.values()),
      });
    }
    return sections;
  }, [categories, catFilter]);

  return (
    <aside data-testid="settings-sidebar" className="flex w-64 shrink-0 flex-col border-r border-border bg-header">
      <div className="space-y-2 border-b border-border p-3">
        <button
          type="button"
          onClick={() => onSelectCategory("_user_profile")}
          className={cn(
            "w-full rounded-md border px-2.5 py-1.5 text-left text-xs font-semibold transition-colors",
            selectedCat === "_user_profile" && !searchQuery
              ? "border-accent-brand bg-accent-active text-bright"
              : "border-transparent text-muted-foreground hover:bg-accent hover:text-bright",
          )}
        >
          0. User Profile &amp; API Keys
        </button>

        <div className="relative">
          <Search className="pointer-events-none absolute left-2 top-2 h-3.5 w-3.5 text-dim" />
          <Input
            type="search"
            aria-label="Filter settings categories"
            value={catFilter}
            onChange={(e) => setCatFilter(e.target.value)}
            placeholder={`Filter ${categories.length} categories...`}
            className="h-7 pl-7 text-[11px]"
          />
        </div>
      </div>

      <div className="sl-scroll-thin flex-1 space-y-2.5 overflow-y-auto p-3">
        {groupedCategories.length === 0 ? (
          <div className="py-2 text-[11px] text-dim">
            No categories matched &ldquo;{catFilter}&rdquo;.
          </div>
        ) : (
          groupedCategories.map((section) => (
            <div key={section.id} className="space-y-0.5">
              <div className="px-1 pt-0.5 text-[10px] font-bold uppercase tracking-wider text-dim">
                {section.label}
              </div>
              {section.items.map((c) => {
                const isConfigured = (configuredByCat.get(c.id) ?? 0) > 0;
                return (
                  <button
                    key={c.id}
                    type="button"
                    data-testid={`settings-cat-${c.id}`}
                    onClick={() => onSelectCategory(c.id)}
                    className={cn(
                      "flex w-full items-center justify-between gap-2 rounded-md border px-2.5 py-1.5 text-left text-xs font-semibold transition-colors",
                      selectedCat === c.id && !searchQuery
                        ? "border-accent-brand bg-accent-active text-bright"
                        : "border-transparent text-muted-foreground hover:bg-accent hover:text-bright",
                    )}
                  >
                    <span className="truncate">{c.label}</span>
                    {isConfigured && (
                      <span
                        aria-hidden="true"
                        className="h-1.5 w-1.5 shrink-0 rounded-full bg-ok"
                      />
                    )}
                  </button>
                );
              })}
            </div>
          ))
        )}

        <div className="border-t border-border/60 pt-2">
          <button
            type="button"
            data-testid="settings-cat-_appearance"
            onClick={() => onSelectCategory("_appearance")}
            className={cn(
              "w-full rounded-md border px-2.5 py-1.5 text-left text-xs font-semibold transition-colors",
              selectedCat === "_appearance" && !searchQuery
                ? "border-accent-brand bg-accent-active text-bright"
                : "border-transparent text-muted-foreground hover:bg-accent hover:text-bright",
            )}
          >
            Appearance &amp; Theme
          </button>

          {onNavigateAdmin && (
            <div className="pt-2">
              <Button
                type="button"
                variant="outline"
                size="xs"
                className="w-full"
                onClick={onNavigateAdmin}
              >
                <ShieldAlert className="h-3.5 w-3.5" />
                Open Admin Workbench →
              </Button>
            </div>
          )}
        </div>
      </div>
    </aside>
  );
}
