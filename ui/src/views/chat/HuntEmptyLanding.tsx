import { useMemo, useRef, useState } from "react";
import {
  AlertTriangle, Bookmark, Building2, ChevronDown, ChevronLeft, ChevronRight,
  Clock, Folder, History, Lock, Pencil, Plus, Shield, Users, UsersRound,
} from "lucide-react";
import { resolveChannelShareScope } from "../../components/chat/ChatShareModal";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import {
  DEFAULT_BUILTIN_SAVED_COMMANDS, extractTemplateVariables,
  SAVED_COMMAND_LOOKBACKS, type SavedCommandItem,
} from "../../lib/savedCommandVars";
import { cn } from "../../lib/utils";
import type { Channel, ChatGroup, DiscoveredTenant, Persona } from "../../types";

export interface HuntEmptyLandingProps {
  activeThreadId?: string;
  activePersona?: Persona | null;
  tenantId: string;
  onTenantIdChange: (tenantId: string) => void;
  discoveredTenants?: ReadonlyArray<Pick<DiscoveredTenant, "tenant_id">>;
  lookback: string;
  onLookbackChange: (lookback: string) => void;
  savedCommands?: SavedCommandItem[];
  onSelectSavedCommand: (command: SavedCommandItem) => void;
  onNewSavedCommand: () => void;
  onEditSavedCommand?: (command: SavedCommandItem) => void;
  channels: Channel[];
  chatGroups?: ChatGroup[];
  onSelectThread: (channelId: string) => void;
  inlineError?: string | null;
  composer?: React.ReactNode;
  section?: "all" | "top" | "bottom";
}

export function HuntEmptyLanding({
  activeThreadId, activePersona = null, tenantId, onTenantIdChange,
  discoveredTenants = [], lookback, onLookbackChange,
  savedCommands = DEFAULT_BUILTIN_SAVED_COMMANDS, onSelectSavedCommand,
  onNewSavedCommand, onEditSavedCommand, channels, chatGroups = [],
  onSelectThread, inlineError = null, composer, section = "all",
}: HuntEmptyLandingProps) {
  const [cmdFilter, setCmdFilter] = useState<"all" | "shared" | "personal">("all");
  const [recentOpen, setRecentOpen] = useState(false);
  const carouselRef = useRef<HTMLDivElement | null>(null);

  const filteredCommands = useMemo(() => {
    if (cmdFilter === "shared") return savedCommands.filter((c) => c.scope === "shared");
    if (cmdFilter === "personal") return savedCommands.filter((c) => c.scope === "personal");
    return savedCommands;
  }, [savedCommands, cmdFilter]);

  const groupNameById = useMemo(() => new Map(chatGroups.map((g) => [g.id, g.name])), [chatGroups]);
  const recentHunts = useMemo(() => channels.slice(0, 5), [channels]);
  const lookbackOptions = SAVED_COMMAND_LOOKBACKS.some((o) => o.value === lookback)
    ? SAVED_COMMAND_LOOKBACKS
    : [{ value: lookback, label: lookback }, ...SAVED_COMMAND_LOOKBACKS];
  const tenantOptions =
    tenantId && !discoveredTenants.some((t) => t.tenant_id === tenantId)
      ? [{ tenant_id: tenantId }, ...discoveredTenants]
      : discoveredTenants;

  const scrollCarousel = (dir: -1 | 1) => carouselRef.current?.scrollBy({ left: dir * 260, behavior: "smooth" });

  const topBlock = (
    <div className="mx-auto flex w-full max-w-3xl flex-col gap-5 px-5 pt-8 pb-2">
      <div className="flex flex-col items-center text-center">
        <div className="mb-2.5 flex h-11 w-11 items-center justify-center rounded-2xl border border-border-strong/70 bg-card/85 text-accent-bright shadow-sm">
          <Shield className="h-5 w-5" aria-hidden="true" />
        </div>
        <h2 className="text-base font-semibold text-bright">
          {activePersona ? `Hunt with @${activePersona.handle}` : "Start a threat hunt"}
        </h2>
        <p className="mt-1 max-w-lg text-xs text-muted-foreground">
          {activePersona?.role_title
            ? `${activePersona.name} · ${activePersona.role_title}`
            : "Scope your tenant and lookback, launch a saved command, or type / for SOC skills."}
        </p>
      </div>

      <div data-testid="hunt-landing-scope-bar" className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-border/75 bg-bar/75 px-3 py-2 text-xs">
        <label className="flex items-center gap-2 text-[0.6875rem] text-muted-foreground">
          <Building2 className="h-3.5 w-3.5 text-cyan-bright" aria-hidden="true" />
          <span className="font-medium">Tenant</span>
          <select aria-label="Target Tenant" value={tenantId} onChange={(e) => onTenantIdChange(e.target.value)} className="h-7 rounded-md border border-input bg-deep px-2 text-xs font-medium text-foreground focus:outline-none focus:ring-1 focus:ring-ring">
            <option value="">All Tenants</option>
            {tenantOptions.map((t) => <option key={t.tenant_id} value={t.tenant_id}>{t.tenant_id}</option>)}
          </select>
        </label>
        <label className="flex items-center gap-2 text-[0.6875rem] text-muted-foreground">
          <Clock className="h-3.5 w-3.5 text-accent-bright" aria-hidden="true" />
          <span className="font-medium">Lookback</span>
          <select aria-label="Target Lookback" value={lookback} onChange={(e) => onLookbackChange(e.target.value)} className="h-7 rounded-md border border-input bg-deep px-2 font-mono text-xs text-foreground focus:outline-none focus:ring-1 focus:ring-ring">
            {lookbackOptions.map((opt) => <option key={opt.value} value={opt.value}>{opt.label}</option>)}
          </select>
        </label>
      </div>
    </div>
  );

  const bottomBlock = (
    <div className="mx-auto flex w-full max-w-3xl flex-col gap-5 px-5 pt-2 pb-8">
      {inlineError && (
        <div role="alert" className="flex items-start gap-2 rounded-xl border border-destructive/45 bg-destructive-bg p-3 text-xs text-destructive-bright">
          <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden="true" />
          <div className="min-w-0 flex-1 break-words">{inlineError}</div>
        </div>
      )}

      <section aria-label="Saved commands" className="space-y-2.5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Bookmark className="h-3.5 w-3.5 text-accent-bright" aria-hidden="true" />
            <h3 className="text-xs font-semibold text-bright">Saved commands</h3>
            <div role="tablist" aria-label="Filter saved commands" className="inline-flex rounded-md border border-border bg-bar p-0.5">
              {([{ id: "all", label: "All" }, { id: "shared", label: "Team" }, { id: "personal", label: "Personal" }] as const).map((tab) => (
                <button
                  key={tab.id} type="button" role="tab" aria-selected={cmdFilter === tab.id} onClick={() => setCmdFilter(tab.id)}
                  className={cn("rounded px-2 py-0.5 text-[0.65625rem] font-medium transition-colors", cmdFilter === tab.id ? "bg-primary text-primary-foreground" : "text-muted-foreground hover:text-bright")}
                >
                  {tab.label}
                </button>
              ))}
            </div>
          </div>
          <div className="flex items-center gap-1">
            <Button type="button" size="xs" variant="outline" onClick={onNewSavedCommand} className="h-6 gap-1 px-2 text-[0.65625rem]">
              <Plus className="h-3 w-3" aria-hidden="true" /><span>New</span>
            </Button>
            <button type="button" aria-label="Scroll saved commands left" onClick={() => scrollCarousel(-1)} className="inline-flex h-6 w-6 items-center justify-center rounded border border-border bg-card text-muted-foreground hover:bg-accent hover:text-bright">
              <ChevronLeft className="h-3.5 w-3.5" aria-hidden="true" />
            </button>
            <button type="button" aria-label="Scroll saved commands right" onClick={() => scrollCarousel(1)} className="inline-flex h-6 w-6 items-center justify-center rounded border border-border bg-card text-muted-foreground hover:bg-accent hover:text-bright">
              <ChevronRight className="h-3.5 w-3.5" aria-hidden="true" />
            </button>
          </div>
        </div>

        <div ref={carouselRef} data-testid="saved-commands-carousel" className="sl-scroll-thin flex gap-2.5 overflow-x-auto pb-1.5">
          {filteredCommands.length === 0 ? (
            <div className="w-full rounded-xl border border-dashed border-border p-4 text-center text-xs text-muted-foreground">No saved commands in this scope yet.</div>
          ) : (
            filteredCommands.map((cmd) => {
              const vars = extractTemplateVariables(cmd.prompt_template);
              return (
                <div key={cmd.id} data-testid={`saved-command-card-${cmd.id}`} className="group relative flex w-56 shrink-0 flex-col justify-between rounded-xl border border-border/80 bg-card/85 p-3 text-left transition-colors hover:border-accent-brand/70 hover:bg-card">
                  <button type="button" onClick={() => onSelectSavedCommand(cmd)} className="flex flex-1 flex-col text-left focus-visible:outline-none">
                    <div className="mb-1 flex items-center justify-between gap-1.5 pr-6">
                      <span className="truncate text-xs font-semibold text-bright">{cmd.title}</span>
                    </div>
                    <p className="line-clamp-2 text-[0.6875rem] leading-relaxed text-muted-foreground">{cmd.description || cmd.prompt_template}</p>
                    <div className="mt-2.5 flex flex-wrap items-center gap-1">
                      <Badge variant={cmd.scope === "shared" ? "cyan" : "secondary"} className="px-1.5 py-0 text-[0.5625rem]">
                        {cmd.scope === "shared" ? "Team" : "Personal"}
                      </Badge>
                      {vars.length > 0 && <span className="font-mono text-[0.5625rem] text-dim">{vars.length} {vars.length === 1 ? "var" : "vars"}</span>}
                    </div>
                  </button>
                  {onEditSavedCommand && (
                    <button
                      type="button" aria-label={`Edit ${cmd.title}`}
                      onClick={(e) => { e.stopPropagation(); onEditSavedCommand(cmd); }}
                      className="absolute right-2 top-2 inline-flex h-6 w-6 items-center justify-center rounded-md text-dim opacity-0 transition-opacity hover:bg-accent hover:text-bright focus:opacity-100 group-hover:opacity-100"
                    >
                      <Pencil className="h-3 w-3" aria-hidden="true" />
                    </button>
                  )}
                </div>
              );
            })
          )}
        </div>
      </section>

      {recentHunts.length > 0 && (
        <section aria-label="Recent hunts" className="rounded-xl border border-border/70 bg-bar/55">
          <button type="button" aria-expanded={recentOpen} onClick={() => setRecentOpen((prev) => !prev)} className="flex w-full items-center justify-between gap-2 px-3 py-2 text-left text-xs font-semibold text-bright hover:bg-accent/40">
            <span className="flex items-center gap-1.5">
              <History className="h-3.5 w-3.5 text-dim" aria-hidden="true" /><span>Recent hunts</span>
              <span className="font-mono text-[0.625rem] text-dim">({recentHunts.length})</span>
            </span>
            {recentOpen ? <ChevronDown className="h-3.5 w-3.5 text-dim" aria-hidden="true" /> : <ChevronRight className="h-3.5 w-3.5 text-dim" aria-hidden="true" />}
          </button>
          {recentOpen && (
            <div className="divide-y divide-border/50 border-t border-border/60">
              {recentHunts.map((ch) => {
                const shareScope = resolveChannelShareScope(ch);
                const groupName = ch.group_id ? groupNameById.get(ch.group_id) : undefined;
                const isCurrent = ch.id === activeThreadId;
                return (
                  <button key={ch.id} type="button" onClick={() => onSelectThread(ch.id)} className={cn("flex w-full items-center justify-between gap-2 px-3 py-2 text-left text-xs transition-colors hover:bg-accent/50", isCurrent && "bg-accent/30")}>
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center gap-1.5">
                        <span className="truncate font-medium text-bright">{ch.name}</span>
                        {isCurrent && <Badge variant="cyan" className="px-1 py-0 text-[0.5625rem]">Active</Badge>}
                      </div>
                      <div className="mt-0.5 flex flex-wrap items-center gap-2 text-[0.625rem] text-muted-foreground">
                        <span className="inline-flex items-center gap-1">
                          {shareScope === "team" ? <UsersRound className="h-2.5 w-2.5 text-cyan-bright" aria-hidden="true" /> : shareScope === "users" ? <Users className="h-2.5 w-2.5 text-accent-bright" aria-hidden="true" /> : <Lock className="h-2.5 w-2.5 text-dim" aria-hidden="true" />}
                          {shareScope === "team" ? "Team" : shareScope === "users" ? `${ch.shared_with?.length ?? 0} Users` : "Private"}
                        </span>
                        {groupName && <span className="inline-flex items-center gap-1"><Folder className="h-2.5 w-2.5 text-dim" aria-hidden="true" />{groupName}</span>}
                        {ch.topic && <span className="truncate text-dim">· {ch.topic}</span>}
                      </div>
                    </div>
                    <span className="shrink-0 font-mono text-[0.625rem] text-dim">{ch.owner || "hunt"}</span>
                  </button>
                );
              })}
            </div>
          )}
        </section>
      )}
    </div>
  );

  if (section === "top") {
    return (
      <div data-testid="tile-timeline" className="mt-auto shrink-0">
        <div data-testid="hunt-empty-landing">{topBlock}</div>
      </div>
    );
  }
  if (section === "bottom") {
    return <div className="mb-auto shrink-0">{bottomBlock}</div>;
  }

  return (
    <div data-testid="tile-timeline" className="flex min-h-0 flex-1 flex-col overflow-y-auto overflow-x-hidden bg-deep">
      <div data-testid="hunt-empty-landing" className="my-auto flex w-full flex-col">
        {topBlock}
        <div className="mx-auto w-full max-w-3xl">{composer}</div>
        {bottomBlock}
      </div>
    </div>
  );
}
