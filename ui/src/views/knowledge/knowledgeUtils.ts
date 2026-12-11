export const KNOWLEDGE_CATEGORIES = [
  "environment_fact",
  "false_positive_baseline",
  "triage_runbook",
  "playbook",
  "escalation_rule",
  "benign_tool",
  "watchlist",
  "takeaway",
] as const;

export const SPECULATIVE_TERMS = [
  "maybe",
  "probably",
  "might be",
  "consider checking",
  "could possibly",
];

export const SECRET_PATTERN =
  /(sk-[a-z0-9]{10,}|ghp_[a-z0-9]{10,}|xoxb-[a-z0-9-]+|bearer\s+[a-z0-9._-]{12,})/i;

export interface LessonGuardReport {
  hasSecret: boolean;
  issues: string[];
}

export function evaluateLessonGuard(title: string, lesson: string): LessonGuardReport {
  const issues: string[] = [];
  const hasSecret = SECRET_PATTERN.test(lesson) || SECRET_PATTERN.test(title);
  if (hasSecret) {
    issues.push("Potential secret/token string detected — redact before saving or approving.");
  }
  const lowerLesson = lesson.toLowerCase();
  for (const term of SPECULATIVE_TERMS) {
    if (lowerLesson.includes(term)) {
      issues.push(`Speculative phrasing detected ("${term}") — prefer deterministic facts.`);
      break;
    }
  }
  return { hasSecret, issues };
}

export function formatEntryCount(count: number): string {
  return count === 1 ? "1 entry" : `${count} entries`;
}

export function formatKnowledgeTimestamp(iso: string, timezone?: string): string {
  if (!iso) return "—";
  try {
    const dt = new Date(iso);
    if (Number.isNaN(dt.getTime())) return iso;
    const tz = timezone && timezone !== "local" ? timezone : undefined;
    return dt.toLocaleString("en-US", {
      timeZone: tz,
      month: "short",
      day: "numeric",
      year: "numeric",
      hour: "2-digit",
      minute: "2-digit",
    });
  } catch {
    return iso;
  }
}
