import { useEffect, useMemo, useRef } from "react";
import { AtSign, Sparkles, Terminal } from "lucide-react";
import {
  CHAT_SKILL_CATEGORY_LABELS,
  filterChatSkills,
  filterPersonas,
} from "../../lib/chatSkills";
import { cn } from "../../lib/utils";
import type { ChatSkillDefinition, Persona } from "../../types";

export interface ComposerCommandMenuProps {
  open: boolean;
  kind: "/" | "@";
  query: string;
  skills: ChatSkillDefinition[];
  personas: Persona[];
  selectedIndex: number;
  onSelectIndex: (idx: number) => void;
  onSelectSkill: (skill: ChatSkillDefinition) => void;
  onSelectPersona: (persona: Persona) => void;
  onClose: () => void;
}

const CATEGORY_ORDER: ChatSkillDefinition["category"][] = [
  "soc_skills",
  "detection_query",
  "knowledge_actions",
];

const KIND_BADGE: Record<ChatSkillDefinition["kind"], string> = {
  fast_path: "fast",
  prompt_skill: "skill",
  client_action: "action",
};

export function useComposerMenuItems(
  kind: "/" | "@",
  query: string,
  skills: ChatSkillDefinition[],
  personas: Persona[],
) {
  return useMemo(() => {
    if (kind === "/") {
      const filtered = filterChatSkills(skills, query);
      const grouped = CATEGORY_ORDER.map((cat) => ({
        category: cat,
        label: CHAT_SKILL_CATEGORY_LABELS[cat],
        items: filtered.filter((s) => s.category === cat),
      })).filter((g) => g.items.length > 0);
      const flatSkills = grouped.flatMap((g) => g.items);
      return { grouped, flatSkills, personas: [] as Persona[], count: flatSkills.length };
    }
    const filteredPersonas = filterPersonas(personas, query);
    return {
      grouped: [],
      flatSkills: [] as ChatSkillDefinition[],
      personas: filteredPersonas,
      count: filteredPersonas.length,
    };
  }, [kind, query, skills, personas]);
}

export function ComposerCommandMenu({
  open,
  kind,
  query,
  skills,
  personas,
  selectedIndex,
  onSelectIndex,
  onSelectSkill,
  onSelectPersona,
  onClose,
}: ComposerCommandMenuProps) {
  const listRef = useRef<HTMLDivElement>(null);
  const { grouped, flatSkills, personas: filteredPersonas, count } = useComposerMenuItems(
    kind,
    query,
    skills,
    personas,
  );

  useEffect(() => {
    if (!open) return;
    const activeEl = listRef.current?.querySelector<HTMLElement>('[data-selected="true"]');
    activeEl?.scrollIntoView({ block: "nearest" });
  }, [open, selectedIndex, query]);

  if (!open) return null;

  return (
    <div
      className="absolute bottom-full left-0 right-0 z-40 mb-2 max-h-72 overflow-hidden rounded-xl border border-border-strong bg-card shadow-2xl"
    >
      <div className="flex items-center justify-between border-b border-border bg-bar/80 px-3 py-1.5 text-[0.65625rem] text-muted-foreground">
        <span className="flex items-center gap-1.5 font-semibold text-bright">
          {kind === "/" ? (
            <>
              <Terminal className="h-3 w-3 text-cyan-bright" aria-hidden="true" />
              SOC Skills & Commands
            </>
          ) : (
            <>
              <AtSign className="h-3 w-3 text-accent-bright" aria-hidden="true" />
              Call Analyst Persona
            </>
          )}
        </span>
        <button
          type="button"
          aria-label="Close command menu"
          onClick={onClose}
          className="min-h-[24px] rounded px-1.5 py-0.5 text-[0.625rem] text-dim hover:bg-accent hover:text-bright"
        >
          Esc
        </button>
      </div>

      <div
        ref={listRef}
        role="listbox"
        aria-label={kind === "/" ? "SOC Skills Menu" : "Persona Mention Menu"}
        className="max-h-60 overflow-y-auto p-1.5"
      >
        {count === 0 ? (
          <div className="px-3 py-4 text-center text-xs text-dim">
            No matching {kind === "/" ? "skills" : "personas"} for &ldquo;{query}&rdquo;
          </div>
        ) : kind === "/" ? (
          grouped.map((group) => (
            <div key={group.category} className="mb-1.5 last:mb-0">
              <div className="px-2 py-1 text-[0.625rem] font-semibold uppercase tracking-wider text-dim">
                {group.label}
              </div>
              {group.items.map((skill) => {
                const idx = flatSkills.indexOf(skill);
                const isSelected = idx === selectedIndex;
                return (
                  <button
                    key={skill.command}
                    type="button"
                    role="option"
                    aria-selected={isSelected}
                    data-selected={isSelected}
                    onMouseEnter={() => onSelectIndex(idx)}
                    onMouseDown={(e) => {
                      e.preventDefault();
                      onSelectSkill(skill);
                    }}
                    onClick={() => onSelectSkill(skill)}
                    className={cn(
                      "flex w-full items-center justify-between gap-2 rounded-lg px-2.5 py-1.5 text-left transition-colors",
                      isSelected
                        ? "bg-accent-active text-bright"
                        : "text-foreground hover:bg-accent/50",
                    )}
                  >
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center gap-1.5">
                        <span className="font-mono text-xs font-semibold text-cyan-bright">
                          {skill.command}
                        </span>
                        {skill.arg_hint && (
                          <span className="truncate font-mono text-[0.65625rem] text-dim">
                            {skill.arg_hint}
                          </span>
                        )}
                      </div>
                      <div className="truncate text-[0.6875rem] text-muted-foreground">
                        {skill.description}
                      </div>
                    </div>
                    <span className="shrink-0 rounded border border-border bg-deep px-1.5 py-0.5 font-mono text-[0.59375rem] uppercase text-dim">
                      {KIND_BADGE[skill.kind]}
                    </span>
                  </button>
                );
              })}
            </div>
          ))
        ) : (
          <div className="space-y-0.5">
            {filteredPersonas.map((persona, idx) => {
              const isSelected = idx === selectedIndex;
              return (
                <button
                  key={persona.id}
                  type="button"
                  role="option"
                  aria-selected={isSelected}
                  data-selected={isSelected}
                  onMouseEnter={() => onSelectIndex(idx)}
                  onMouseDown={(e) => {
                    e.preventDefault();
                    onSelectPersona(persona);
                  }}
                  onClick={() => onSelectPersona(persona)}
                  className={cn(
                    "flex w-full items-center gap-2.5 rounded-lg px-2.5 py-1.5 text-left transition-colors",
                    isSelected
                      ? "bg-accent-active text-bright"
                      : "text-foreground hover:bg-accent/50",
                  )}
                >
                  <span className="flex h-6 w-6 shrink-0 items-center justify-center rounded-md border border-border-strong bg-deep text-[0.6875rem] font-bold text-accent-bright">
                    {persona.avatar_badge || <Sparkles className="h-3 w-3" />}
                  </span>
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-1.5">
                      <span className="font-mono text-xs font-semibold text-accent-bright">
                        @{persona.handle}
                      </span>
                      <span className="truncate text-xs font-medium text-bright">
                        {persona.name}
                      </span>
                    </div>
                    <div className="truncate text-[0.6875rem] text-muted-foreground">
                      {persona.role_title}
                    </div>
                  </div>
                </button>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
}
