import type { ChatSkillDefinition, Persona } from "../types";

export const DEFAULT_CHAT_SKILLS: ChatSkillDefinition[] = [
  {
    command: "/ioc",
    aliases: ["/lookup"],
    label: "IOC Enrichment",
    category: "soc_skills",
    arg_hint: "<ip|domain|hash|url>",
    description: "Run 16-feed passive OSINT & IOC enrichment",
    kind: "fast_path",
  },
  {
    command: "/triage",
    aliases: [],
    label: "Alert Triage",
    category: "soc_skills",
    arg_hint: "<alert or IOC context>",
    description: "Structured SOC triage (BLUF, severity, IOCs, MITRE, closeout)",
    kind: "prompt_skill",
  },
  {
    command: "/hunt",
    aliases: [],
    label: "Threat Hunt",
    category: "soc_skills",
    arg_hint: "<hypothesis or TTP>",
    description: "Hypothesis-driven threat hunt queries & pivot plan",
    kind: "prompt_skill",
  },
  {
    command: "/swarm",
    aliases: [],
    label: "Launch Investigation Swarm",
    category: "soc_skills",
    arg_hint: "<mission objective>",
    description: "Open Conversational Investigation Swarm (Tier-2/Admin)",
    kind: "prompt_skill",
  },
  {
    command: "/research",
    aliases: [],
    label: "Deep Research",
    category: "soc_skills",
    arg_hint: "<campaign or actor>",
    description: "Multi-source deep research synthesis across SIEM, EDR, and OSINT",
    kind: "prompt_skill",
  },
  {
    command: "/watch",
    aliases: [],
    label: "Bounded Watch Timer",
    category: "soc_skills",
    arg_hint: "<15m-8h> <objective>",
    description: "Schedule a bounded autonomous /watch hunt (15m–8h TTL)",
    kind: "prompt_skill",
  },
  {
    command: "/report",
    aliases: [],
    label: "Incident Report",
    category: "soc_skills",
    arg_hint: "<incident summary>",
    description: "Executive & technical incident report synthesis",
    kind: "prompt_skill",
  },
  {
    command: "/sigma",
    aliases: [],
    label: "Compile Sigma",
    category: "detection_query",
    arg_hint: "<sigma yaml>",
    description: "Compile Sigma YAML to SPL, CIM tstats, ES stanza, S1QL",
    kind: "fast_path",
  },
  {
    command: "/spl",
    aliases: [],
    label: "Validate SPL",
    category: "detection_query",
    arg_hint: "<splunk query>",
    description: "Validate & normalize read-only Splunk SPL",
    kind: "fast_path",
  },
  {
    command: "/mitre",
    aliases: [],
    label: "MITRE ATT&CK",
    category: "detection_query",
    arg_hint: "<technique or behavior>",
    description: "Map tactics/techniques and suggest detection logic",
    kind: "prompt_skill",
  },
  {
    command: "/decode",
    aliases: [],
    label: "Decode Payload",
    category: "detection_query",
    arg_hint: "<base64|hex|url|defanged>",
    description: "Safe Base64, URL, hex, and defanged indicator decoding",
    kind: "fast_path",
  },
  {
    command: "/learn",
    aliases: [],
    label: "Learn from Chat",
    category: "knowledge_actions",
    arg_hint: "[optional focus or note]",
    description: "AI reviews chat & input, then proposes SOC knowledge for approval",
    kind: "prompt_skill",
  },
  {
    command: "/compact",
    aliases: [],
    label: "Compact Context",
    category: "knowledge_actions",
    arg_hint: "[optional focus note]",
    description: "Compact older turns into an anchored investigation ledger",
    kind: "fast_path",
  },
  {
    command: "/help",
    aliases: [],
    label: "Skills Help",
    category: "knowledge_actions",
    arg_hint: "",
    description: "Show inline reference of / skills & @ personas",
    kind: "fast_path",
  },
  {
    command: "/clear",
    aliases: [],
    label: "Clear Chat",
    category: "knowledge_actions",
    arg_hint: "",
    description: "Clear messages in the current chat",
    kind: "client_action",
  },
];

export const CHAT_SKILL_CATEGORY_LABELS: Record<ChatSkillDefinition["category"], string> = {
  soc_skills: "SOC Skills",
  detection_query: "Detection & Query",
  knowledge_actions: "Knowledge & Actions",
};

export interface ActiveTrigger {
  kind: "/" | "@";
  query: string;
  replaceStart: number;
  replaceEnd: number;
}

/**
 * Detects an active `/` slash skill or `@` persona mention trigger at the cursor.
 * Supports `/` at input start or immediately following a leading `@handle `,
 * and `@` at input start or after whitespace.
 */
export function detectActiveTrigger(text: string, cursorPos: number): ActiveTrigger | null {
  const clamped = Math.max(0, Math.min(cursorPos, text.length));
  const before = text.slice(0, clamped);

  // Check `@` mention at start or after whitespace
  const atMatch = before.match(/(?:^|\s)(@[a-zA-Z0-9_-]*)$/);
  if (atMatch && atMatch.index !== undefined) {
    const token = atMatch[1];
    const offset = atMatch[0].length - token.length;
    return {
      kind: "@",
      query: token.slice(1).toLowerCase(),
      replaceStart: atMatch.index + offset,
      replaceEnd: clamped,
    };
  }

  // Check `/` at start of input (with optional leading whitespace)
  const slashStartMatch = before.match(/^(\s*)(\/[a-zA-Z0-9_-]*)$/);
  if (slashStartMatch) {
    return {
      kind: "/",
      query: slashStartMatch[2].slice(1).toLowerCase(),
      replaceStart: slashStartMatch[1].length,
      replaceEnd: clamped,
    };
  }

  // Check `/` immediately after a leading `@handle `
  const slashAfterPersonaMatch = before.match(/^(\s*@[a-zA-Z0-9_-]+\s+)(\/[a-zA-Z0-9_-]*)$/);
  if (slashAfterPersonaMatch) {
    return {
      kind: "/",
      query: slashAfterPersonaMatch[2].slice(1).toLowerCase(),
      replaceStart: slashAfterPersonaMatch[1].length,
      replaceEnd: clamped,
    };
  }

  return null;
}

export function filterChatSkills(
  skills: ChatSkillDefinition[],
  query: string,
): ChatSkillDefinition[] {
  const q = query.trim().toLowerCase();
  if (!q) return skills;
  return skills.filter((s) => {
    if (s.command.slice(1).toLowerCase().includes(q)) return true;
    if (s.aliases.some((a) => a.slice(1).toLowerCase().includes(q))) return true;
    if (s.label.toLowerCase().includes(q)) return true;
    return s.description.toLowerCase().includes(q);
  });
}

export function parseCompactSlashPrompt(rawPrompt: string): string | null {
  const trimmed = rawPrompt.trim();
  if (trimmed === "/compact") return "";
  if (
    trimmed.startsWith("/compact ") ||
    trimmed.startsWith("/compact\t") ||
    trimmed.startsWith("/compact\n")
  ) {
    return trimmed.slice("/compact".length).trim();
  }
  return null;
}

export function filterPersonas(personas: Persona[], query: string): Persona[] {
  const q = query.trim().toLowerCase();
  if (!q) return personas;
  return personas.filter(
    (p) =>
      p.handle.toLowerCase().includes(q) ||
      p.name.toLowerCase().includes(q) ||
      p.role_title.toLowerCase().includes(q),
  );
}
