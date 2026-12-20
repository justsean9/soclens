import { useState } from "react";
import {
  Bookmark,
  Building2,
  Check,
  ChevronDown,
  ChevronRight,
  Inbox,
  Plus,
  Radio,
  Sparkles,
  X,
} from "lucide-react";
import { ChatContextMenu, type ContextMenuSection } from "../../components/chat/ChatContextMenu";
import { Input } from "../../components/ui/input";
import { usePersistentScroll } from "../../hooks/usePersistentScroll";
import { isOperationalQueueSourceId } from "../../lib/alertProviders";
import { isImeComposing } from "../../lib/keyboard";
import { cn } from "../../lib/utils";
import { buildSavedViewContextMenuSections, buildSourceContextMenuSections } from "./queueContextMenus";

export interface QueueSidebarBucketItem {
  id: string;
  label: string;
  count: number;
  tone?: "default" | "danger" | "ok" | "warn";
}

export interface QueueSourcePillItem {
  id: string;
  label: string;
  shortBadge: string;
  count: number;
  enabled: boolean;
}

export interface QueueSavedViewItem {
  id: string;
  label: string;
  count: number;
  builtin?: boolean;
}

export interface QueueSidebarTenantItem {
  id: string;
  label: string;
  count: number;
  source?: string;
}

export interface AppSidebarQueueTreeProps {
  queues: QueueSidebarBucketItem[];
  aiTriageBuckets: QueueSidebarBucketItem[];
  activePresetId: string;
  onSelectPreset: (presetId: string) => void;
  sources: QueueSourcePillItem[];
  allSourcesEnabled: boolean;
  noneSourcesEnabled?: boolean;
  onToggleSource: (sourceId: string, multi?: boolean) => void;
  onSoloSource?: (sourceId: string) => void;
  onEnableAllSources: () => void;
  onDisableAllSources?: () => void;
  onFilterSourceInQuery?: (sourceId: string) => void;
  tenants?: QueueSidebarTenantItem[];
  activeTenantFilter?: string;
  onSelectTenant?: (tenantId: string) => void;
  savedViews: QueueSavedViewItem[];
  savedViewQueryById?: ReadonlyMap<string, string>;
  onSaveCurrentView: (label: string) => void;
  onDeleteSavedView: (presetId: string) => void;
  onAfterSelect?: () => void;
}

function toneCountClass(tone: QueueSidebarBucketItem["tone"], active: boolean): string {
  if (active) return "bg-accent-brand/25 text-bright";
  if (tone === "danger") return "bg-destructive-bg text-destructive-bright";
  if (tone === "ok") return "bg-ok-bg text-ok-bright";
  if (tone === "warn") return "bg-warn-bg text-warn-bright";
  return "bg-bar text-muted-foreground";
}

export function AppSidebarQueueTree({
  queues,
  aiTriageBuckets,
  activePresetId,
  onSelectPreset,
  sources,
  allSourcesEnabled,
  noneSourcesEnabled = false,
  onToggleSource,
  onSoloSource,
  onEnableAllSources,
  onDisableAllSources,
  onFilterSourceInQuery,
  tenants,
  activeTenantFilter = "__all__",
  onSelectTenant,
  savedViews,
  savedViewQueryById,
  onSaveCurrentView,
  onDeleteSavedView,
  onAfterSelect,
}: AppSidebarQueueTreeProps) {
  const [queuesOpen, setQueuesOpen] = useState(true);
  const [aiTriageOpen, setAiTriageOpen] = useState(true);
  const [tenantsOpen, setTenantsOpen] = useState(true);
  const [sourcesOpen, setSourcesOpen] = useState(true);
  const [savedOpen, setSavedOpen] = useState(true);
  const [addingView, setAddingView] = useState(false);
  const [draftViewName, setDraftViewName] = useState("");
  const [menuState, setMenuState] = useState<{
    x: number;
    y: number;
    ariaLabel: string;
    sections: ContextMenuSection[];
  } | null>(null);
  const scrollBind = usePersistentScroll("app-sidebar-queue-tree");

  const visibleQueues = queues.filter(
    (item) => item.id !== "sla_at_risk" && !/\bsla\s+at\s+risk\b/i.test(item.label),
  );
  const operationalSources = sources.filter((src) => isOperationalQueueSourceId(src.id));
  const showTenantsSection = tenants !== undefined || Boolean(onSelectTenant);
  const tenantList = tenants ?? [];
  const activeTenantNorm = (activeTenantFilter || "__all__").trim().toLowerCase();
  const isAllTenantsActive = !activeTenantNorm || activeTenantNorm === "__all__";
  const totalOpenTenantCount = tenantList.reduce((sum, t) => sum + t.count, 0);

  function handleCommitSaveView() {
    const trimmed = draftViewName.trim();
    if (!trimmed) {
      setAddingView(false);
      return;
    }
    onSaveCurrentView(trimmed);
    setDraftViewName("");
    setAddingView(false);
  }

  function renderBucketRow(item: QueueSidebarBucketItem) {
    const active = activePresetId === item.id;
    return (
      <button
        key={item.id}
        type="button"
        data-testid={`queue-sidebar-bucket-${item.id}`}
        aria-pressed={active}
        aria-current={active ? "page" : undefined}
        onClick={() => {
          onSelectPreset(item.id);
          onAfterSelect?.();
        }}
        className={cn(
          "flex w-full items-center gap-2 rounded-md border px-2 py-1 text-left text-xs transition-colors focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring",
          active
            ? "border-accent-brand/70 bg-accent-active font-semibold text-bright"
            : "border-transparent bg-transparent text-foreground hover:border-border/60 hover:bg-hover/70",
        )}
      >
        <span className="min-w-0 flex-1 truncate">{item.label}</span>
        <span
          className={cn(
            "inline-flex h-4 min-w-[18px] shrink-0 items-center justify-center rounded-full px-1.5 font-mono text-[0.625rem] font-semibold tabular-nums",
            toneCountClass(item.tone, active),
          )}
        >
          {item.count}
        </span>
      </button>
    );
  }

  return (
    <div data-testid="app-sidebar-queue-tree" className="flex min-h-0 flex-1 flex-col border-t border-border/50 pt-2">
      <div ref={scrollBind.ref} onScroll={scrollBind.onScroll} className="sl-scroll-thin min-h-0 flex-1 space-y-2.5 overflow-y-auto px-2 pb-2">
        {/* QUEUES */}
        <section data-testid="queue-sidebar-queues" className="space-y-0.5">
          <button
            type="button"
            aria-expanded={queuesOpen}
            onClick={() => setQueuesOpen((v) => !v)}
            className="flex w-full items-center gap-1 px-1 py-0.5 text-[0.625rem] font-bold uppercase tracking-wider text-dim hover:text-bright"
          >
            {queuesOpen ? <ChevronDown className="h-3 w-3 shrink-0" aria-hidden="true" /> : <ChevronRight className="h-3 w-3 shrink-0" aria-hidden="true" />}
            <Inbox className="h-2.5 w-2.5 shrink-0" aria-hidden="true" />
            <span>Queues</span>
          </button>
          {queuesOpen && <div className="space-y-0.5">{visibleQueues.map(renderBucketRow)}</div>}
        </section>

        {/* AI TRIAGE */}
        <section data-testid="queue-sidebar-ai-triage" className="space-y-0.5">
          <button
            type="button"
            aria-expanded={aiTriageOpen}
            onClick={() => setAiTriageOpen((v) => !v)}
            className="flex w-full items-center gap-1 px-1 py-0.5 text-[0.625rem] font-bold uppercase tracking-wider text-dim hover:text-bright"
          >
            {aiTriageOpen ? <ChevronDown className="h-3 w-3 shrink-0" aria-hidden="true" /> : <ChevronRight className="h-3 w-3 shrink-0" aria-hidden="true" />}
            <Sparkles className="h-2.5 w-2.5 shrink-0 text-cyan-bright/80" aria-hidden="true" />
            <span>AI Triage</span>
          </button>
          {aiTriageOpen && <div className="space-y-0.5">{aiTriageBuckets.map(renderBucketRow)}</div>}
        </section>

        {/* TENANTS (Discovered + Queue Tenants) */}
        {showTenantsSection && (
          <section data-testid="queue-sidebar-tenants" className="space-y-0.5">
            <div className="flex items-center gap-1 px-1 py-0.5">
              <button
                type="button"
                aria-expanded={tenantsOpen}
                onClick={() => setTenantsOpen((v) => !v)}
                className="flex min-w-0 flex-1 items-center gap-1 text-[0.625rem] font-bold uppercase tracking-wider text-dim hover:text-bright"
              >
                {tenantsOpen ? <ChevronDown className="h-3 w-3 shrink-0" aria-hidden="true" /> : <ChevronRight className="h-3 w-3 shrink-0" aria-hidden="true" />}
                <Building2 className="h-2.5 w-2.5 shrink-0" aria-hidden="true" />
                <span>Tenants</span>
              </button>
              {!isAllTenantsActive && onSelectTenant && (
                <button
                  type="button"
                  data-testid="queue-sidebar-tenants-all"
                  onClick={() => {
                    onSelectTenant("__all__");
                    onAfterSelect?.();
                  }}
                  className="rounded px-1 py-0.5 text-[0.59375rem] font-semibold text-accent-bright hover:bg-hover/70"
                  title="Show alerts for all tenants"
                >
                  All
                </button>
              )}
            </div>
            {tenantsOpen && (
              <div className="space-y-0.5">
                <button
                  type="button"
                  data-testid="queue-sidebar-tenant-__all__"
                  aria-pressed={isAllTenantsActive}
                  aria-current={isAllTenantsActive ? "page" : undefined}
                  onClick={() => {
                    onSelectTenant?.("__all__");
                    onAfterSelect?.();
                  }}
                  className={cn(
                    "flex w-full items-center gap-2 rounded-md border px-2 py-1 text-left text-xs transition-colors focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring",
                    isAllTenantsActive
                      ? "border-accent-brand/70 bg-accent-active font-semibold text-bright"
                      : "border-transparent bg-transparent text-foreground hover:border-border/60 hover:bg-hover/70",
                  )}
                >
                  <span className="min-w-0 flex-1 truncate">All Tenants</span>
                  <span className={cn("inline-flex h-4 min-w-[18px] shrink-0 items-center justify-center rounded-full px-1.5 font-mono text-[0.625rem] font-semibold tabular-nums", toneCountClass("default", isAllTenantsActive))}>
                    {totalOpenTenantCount}
                  </span>
                </button>
                {tenantList.length === 0 ? (
                  <p className="px-2 py-1 text-[0.6875rem] text-dim">No tenants discovered</p>
                ) : (
                  tenantList.map((tenant) => {
                    const normId = tenant.id.trim().toLowerCase();
                    const active = !isAllTenantsActive && normId === activeTenantNorm;
                    return (
                      <button
                        key={normId}
                        type="button"
                        data-testid={`queue-sidebar-tenant-${normId}`}
                        aria-pressed={active}
                        aria-current={active ? "page" : undefined}
                        title={tenant.source ? `${tenant.label} (${tenant.source})` : tenant.label}
                        onClick={() => {
                          onSelectTenant?.(active ? "__all__" : tenant.id);
                          onAfterSelect?.();
                        }}
                        className={cn(
                          "flex w-full items-center gap-2 rounded-md border px-2 py-1 text-left text-xs transition-colors focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring",
                          active
                            ? "border-accent-brand/70 bg-accent-active font-semibold text-bright"
                            : "border-transparent bg-transparent text-foreground hover:border-border/60 hover:bg-hover/70",
                        )}
                      >
                        <span className="min-w-0 flex-1 truncate font-mono text-[0.6875rem]">{tenant.label}</span>
                        <span className={cn("inline-flex h-4 min-w-[18px] shrink-0 items-center justify-center rounded-full px-1.5 font-mono text-[0.625rem] font-semibold tabular-nums", toneCountClass("default", active))}>
                          {tenant.count}
                        </span>
                      </button>
                    );
                  })
                )}
              </div>
            )}
          </section>
        )}

        {/* SOURCES (Active-Only — never renders idle/disabled connectors) */}
        <section data-testid="queue-sidebar-sources" className="space-y-0.5">
          <div className="flex items-center gap-1 px-1 py-0.5">
            <button
              type="button"
              aria-expanded={sourcesOpen}
              onClick={() => setSourcesOpen((v) => !v)}
              className="flex min-w-0 flex-1 items-center gap-1 text-[0.625rem] font-bold uppercase tracking-wider text-dim hover:text-bright"
            >
              {sourcesOpen ? <ChevronDown className="h-3 w-3 shrink-0" aria-hidden="true" /> : <ChevronRight className="h-3 w-3 shrink-0" aria-hidden="true" />}
              <Radio className="h-2.5 w-2.5 shrink-0" aria-hidden="true" />
              <span>Sources</span>
            </button>
            <div className="ml-auto flex items-center gap-0.5">
              {!allSourcesEnabled && (
                <button
                  type="button"
                  data-testid="queue-sidebar-sources-all"
                  onClick={onEnableAllSources}
                  className="rounded px-1 py-0.5 text-[0.59375rem] font-semibold text-accent-bright hover:bg-hover/70"
                  title="Turn on all active sources"
                >
                  All
                </button>
              )}
              {onDisableAllSources && !noneSourcesEnabled && operationalSources.length > 0 && (
                <button
                  type="button"
                  data-testid="queue-sidebar-sources-off"
                  onClick={onDisableAllSources}
                  className="rounded px-1 py-0.5 text-[0.59375rem] font-semibold text-dim hover:bg-hover/70 hover:text-foreground"
                  title="Turn off all sources"
                >
                  Off
                </button>
              )}
            </div>
          </div>
          {sourcesOpen && (
            <div className="space-y-0.5">
              {operationalSources.length === 0 ? (
                <p className="px-2 py-1 text-[0.6875rem] text-dim">No active alert sources</p>
              ) : (
                operationalSources.map((src) => {
                  const selected = src.enabled;
                  return (
                    <button
                      key={src.id}
                      type="button"
                      data-testid={`queue-sidebar-source-${src.id}`}
                      aria-pressed={src.enabled}
                      onClick={(e) => {
                        if (e.altKey && onSoloSource) onSoloSource(src.id);
                        else onToggleSource(src.id, true);
                        onAfterSelect?.();
                      }}
                      onContextMenu={(e) => {
                        e.preventDefault();
                        e.stopPropagation();
                        setMenuState({
                          x: e.clientX,
                          y: e.clientY,
                          ariaLabel: `${src.label} source actions`,
                          sections: buildSourceContextMenuSections({
                            source: src,
                            allSourcesEnabled,
                            noneSourcesEnabled: Boolean(noneSourcesEnabled),
                            onToggleSource: (id) => { onToggleSource(id, true); onAfterSelect?.(); },
                            onSoloSource: onSoloSource ? (id) => { onSoloSource(id); onAfterSelect?.(); } : undefined,
                            onEnableAllSources: () => { onEnableAllSources(); onAfterSelect?.(); },
                            onDisableAllSources: onDisableAllSources ? () => { onDisableAllSources(); onAfterSelect?.(); } : undefined,
                            onFilterSourceInQuery,
                          }),
                        });
                      }}
                      title={`${src.label} (Click to toggle, Alt-click for only this source, right-click for menu)`}
                      className={cn(
                        "flex w-full items-center gap-1.5 rounded-md border px-2 py-1 text-left text-xs transition-colors focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring",
                        selected
                          ? "border-accent-brand/50 bg-accent-active/70 font-medium text-bright"
                          : "border-transparent bg-transparent text-dim opacity-60 hover:bg-hover/50 hover:opacity-90",
                      )}
                    >
                      <span
                        aria-hidden="true"
                        className={cn(
                          "flex h-3.5 w-3.5 shrink-0 items-center justify-center rounded-[3px] border transition-colors",
                          selected ? "border-accent-brand bg-accent-brand text-white" : "border-border-strong bg-transparent text-transparent",
                        )}
                      >
                        <Check className="h-2.5 w-2.5" />
                      </span>
                      <span className="inline-flex h-4 shrink-0 items-center rounded bg-bar px-1 font-mono text-[0.5625rem] font-semibold uppercase text-muted-foreground">
                        {src.shortBadge}
                      </span>
                      <span className="min-w-0 flex-1 truncate">{src.label}</span>
                      <span className="shrink-0 font-mono text-[0.625rem] text-muted-foreground tabular-nums">{src.count}</span>
                    </button>
                  );
                })
              )}
            </div>
          )}
        </section>

        {/* SAVED VIEWS */}
        <section data-testid="queue-sidebar-saved-views" className="space-y-0.5">
          <div className="flex items-center gap-1 px-1 py-0.5">
            <button
              type="button"
              aria-expanded={savedOpen}
              onClick={() => setSavedOpen((v) => !v)}
              className="flex min-w-0 flex-1 items-center gap-1 text-[0.625rem] font-bold uppercase tracking-wider text-dim hover:text-bright"
            >
              {savedOpen ? <ChevronDown className="h-3 w-3 shrink-0" aria-hidden="true" /> : <ChevronRight className="h-3 w-3 shrink-0" aria-hidden="true" />}
              <Bookmark className="h-2.5 w-2.5 shrink-0" aria-hidden="true" />
              <span>Saved Views</span>
            </button>
            <button
              type="button"
              aria-label="Save current view"
              title="Save current view"
              onClick={() => { setSavedOpen(true); setAddingView((v) => !v); }}
              className="inline-flex h-4 w-4 items-center justify-center rounded text-dim hover:bg-bar hover:text-bright"
            >
              <Plus className="h-3 w-3" aria-hidden="true" />
            </button>
          </div>

          {savedOpen && (
            <div className="space-y-0.5">
              {addingView && (
                <div className="flex items-center gap-1 px-1 py-0.5">
                  <Input
                    autoFocus
                    value={draftViewName}
                    onChange={(e) => setDraftViewName(e.target.value)}
                    placeholder="View name..."
                    aria-label="New saved view name"
                    maxLength={64}
                    className="h-6 flex-1 px-1.5 text-[0.6875rem]"
                    onKeyDown={(e) => {
                      if (isImeComposing(e)) return;
                      if (e.key === "Enter") { e.preventDefault(); handleCommitSaveView(); }
                      else if (e.key === "Escape") { e.preventDefault(); setAddingView(false); setDraftViewName(""); }
                    }}
                  />
                  <button type="button" onClick={handleCommitSaveView} className="rounded bg-accent-active px-1.5 py-0.5 text-[0.625rem] font-semibold text-bright hover:bg-accent-brand/40">
                    Save
                  </button>
                </div>
              )}

              {savedViews.length === 0 && !addingView ? (
                <p className="px-2 py-1 text-[0.6875rem] text-dim">No saved views yet</p>
              ) : (
                savedViews.map((view) => {
                  const active = activePresetId === view.id;
                  return (
                    <div
                      key={view.id}
                      onContextMenu={(e) => {
                        e.preventDefault();
                        e.stopPropagation();
                        setMenuState({
                          x: e.clientX,
                          y: e.clientY,
                          ariaLabel: `${view.label} saved view actions`,
                          sections: buildSavedViewContextMenuSections({
                            view,
                            query: savedViewQueryById?.get(view.id),
                            onSelectPreset: (id) => { onSelectPreset(id); onAfterSelect?.(); },
                            onDeleteSavedView,
                          }),
                        });
                      }}
                      className={cn(
                        "group flex items-center gap-1 rounded-md border px-2 py-1 transition-colors",
                        active ? "border-accent-brand/70 bg-accent-active text-bright" : "border-transparent bg-transparent text-foreground hover:border-border/60 hover:bg-hover/70",
                      )}
                    >
                      <button
                        type="button"
                        data-testid={`queue-saved-view-${view.id}`}
                        aria-pressed={active}
                        aria-current={active ? "page" : undefined}
                        onClick={() => { onSelectPreset(view.id); onAfterSelect?.(); }}
                        className="flex min-w-0 flex-1 items-center gap-1.5 text-left text-xs focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring"
                      >
                        <span className="min-w-0 flex-1 truncate">{view.label}</span>
                        <span className="shrink-0 font-mono text-[0.625rem] text-muted-foreground tabular-nums">{view.count}</span>
                      </button>
                      {!view.builtin && (
                        <button
                          type="button"
                          aria-label={`Delete saved view ${view.label}`}
                          title="Delete saved view"
                          onClick={(e) => { e.stopPropagation(); onDeleteSavedView(view.id); }}
                          className="inline-flex h-4 w-4 shrink-0 items-center justify-center rounded text-dim opacity-0 transition-opacity hover:bg-bar hover:text-destructive-bright focus-visible:opacity-100 group-hover:opacity-100"
                        >
                          <X className="h-2.5 w-2.5" aria-hidden="true" />
                        </button>
                      )}
                    </div>
                  );
                })
              )}
            </div>
          )}
        </section>
      </div>
      <ChatContextMenu
        open={menuState !== null}
        x={menuState?.x ?? 0}
        y={menuState?.y ?? 0}
        ariaLabel={menuState?.ariaLabel}
        sections={menuState?.sections ?? []}
        onClose={() => setMenuState(null)}
      />
    </div>
  );
}
