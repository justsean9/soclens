import { Fragment, memo, useEffect, useRef, useState } from "react";
import { Check, Copy, ExternalLink } from "lucide-react";
import { copyTextSafely } from "../../lib/clipboard";
import { cn } from "../../lib/utils";

type VerdictTone = "danger" | "warn" | "ok" | "info";

const VERDICT_HEADER_RE = /^(verdict|status|severity|disposition|risk|classification|state)$/i;
const DANGER_VERDICT_RE =
  /^(malicious|true\s+positive\b|tp\b|critical\b|high\b|compromised\b|confirmed\b|blocked\b|quarantined\b)/i;
const WARN_VERDICT_RE =
  /^(suspicious|in\s+progress|investigating|medium\b|escalated|pending|warning|undetermined|needs\s+review)/i;
const OK_VERDICT_RE =
  /^(benign|false\s+positive\b|fp\b|clean|safe|resolved|closed|mitigated|low\b|authorized)/i;
const INFO_VERDICT_RE = /^(informational|info\b|new\b|open\b|assigned|triaged)/i;

const COPYABLE_OBSERVABLE_RE =
  /^(?:(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?|[a-z0-9][a-z0-9.-]*\.[a-z]{2,}(?::\d+)?|[A-Z]{2,6}-\d{2,}|(?:SIR|INC|RITM|CHG|TASK|CASE|ES-NOTABLE-)[A-Z0-9-]+|CVE-\d{4}-\d{4,}|[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64})$/;

function isCopyableObservable(value: string): boolean {
  const trimmed = value.trim();
  if (/^[a-z]\.[a-z0-9_-]+$/i.test(trimmed)) return false;
  return trimmed.length >= 3 && trimmed.length <= 128 && COPYABLE_OBSERVABLE_RE.test(trimmed);
}

function resolveTableVerdict(
  rawCell: string,
  headerText?: string,
): { label: string; tone: VerdictTone } | null {
  const trimmed = rawCell.trim();
  if (!trimmed || trimmed.includes("`") || trimmed.includes("](")) return null;
  const unwrapped = trimmed.replace(/^\*\*(.+)\*\*$/, "$1").trim();
  if (!unwrapped || unwrapped.length > 32) return null;

  if (DANGER_VERDICT_RE.test(unwrapped)) {
    return { label: unwrapped, tone: "danger" };
  }
  if (WARN_VERDICT_RE.test(unwrapped)) {
    return { label: unwrapped, tone: "warn" };
  }
  if (OK_VERDICT_RE.test(unwrapped)) {
    return { label: unwrapped, tone: "ok" };
  }
  if (headerText && VERDICT_HEADER_RE.test(headerText.trim()) && INFO_VERDICT_RE.test(unwrapped)) {
    return { label: unwrapped, tone: "info" };
  }
  return null;
}

const VERDICT_TONE_STYLES: Record<VerdictTone, { pill: string; dot: string }> = {
  danger: {
    pill: "border-destructive/35 bg-destructive-bg text-destructive-bright",
    dot: "bg-destructive",
  },
  warn: {
    pill: "border-warn/35 bg-warn-bg text-warn-bright",
    dot: "bg-warn",
  },
  ok: {
    pill: "border-ok/35 bg-ok-bg text-ok-bright",
    dot: "bg-ok",
  },
  info: {
    pill: "border-cyan/35 bg-cyan-bg text-cyan-bright",
    dot: "bg-cyan",
  },
};

function CopyableCodeChip({
  value,
  inTable,
  unboxed = false,
}: {
  value: string;
  inTable: boolean;
  unboxed?: boolean;
}) {
  const [copied, setCopied] = useState(false);
  const timerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => {
    return () => {
      if (timerRef.current !== null) clearTimeout(timerRef.current);
    };
  }, []);

  function handleCopy(e: React.MouseEvent<HTMLButtonElement>) {
    e.stopPropagation();
    void copyTextSafely(value).then((ok) => {
      if (!ok) return;
      setCopied(true);
      if (timerRef.current !== null) clearTimeout(timerRef.current);
      timerRef.current = setTimeout(() => setCopied(false), 1200);
    });
  }

  return (
    <span
      data-code-chip={unboxed ? undefined : inTable ? "table" : "inline"}
      data-table-code={unboxed ? "unboxed" : undefined}
      className={cn(
        "group/chip inline-flex max-w-full items-center gap-1 font-mono transition-colors",
        unboxed
          ? "tabular-nums text-[0.9em] text-foreground"
          : inTable
            ? "rounded bg-accent/45 px-1.5 py-0.5 text-[0.86em] text-cyan-bright hover:bg-accent/75"
            : "rounded border border-border/60 bg-deep/80 px-1.5 py-0.5 text-[0.88em] text-cyan-bright hover:border-border-strong",
      )}
    >
      <code className="break-all">{value}</code>
      <button
        type="button"
        aria-label={`Copy ${value}`}
        title={copied ? "Copied" : `Copy ${value}`}
        onClick={handleCopy}
        className={cn(
          "inline-flex h-6 w-6 shrink-0 items-center justify-center rounded text-dim transition-opacity hover:text-bright focus:opacity-100 focus-visible:opacity-100",
          copied ? "opacity-100" : "opacity-0 group-hover/chip:opacity-100",
        )}
      >
        {copied ? (
          <Check className="h-2.5 w-2.5 text-ok-bright" aria-hidden="true" />
        ) : (
          <Copy className="h-2.5 w-2.5" aria-hidden="true" />
        )}
      </button>
    </span>
  );
}

function renderInlineSegments(
  text: string,
  opts: { inTable?: boolean } = {},
): React.ReactNode[] {
  const inTable = Boolean(opts.inTable);
  // Match inline code, links [label](target), bold **x**, strike ~~x~~, italic *x*
  const pattern = /(`[^`]+`|\[[^\]]+\]\([^)]+\)|\*\*[^*]+\*\*|~~[^~]+~~|\*[^*\n]+\*)/g;
  const tokens = text.split(pattern);

  return tokens.map((part, idx) => {
    if (!part) return null;
    if (part.startsWith("`") && part.endsWith("`") && part.length >= 2) {
      const value = part.slice(1, -1);
      if (isCopyableObservable(value)) {
        return <CopyableCodeChip key={idx} value={value} inTable={inTable} />;
      }
      if (inTable) {
        return <CopyableCodeChip key={idx} value={value} inTable unboxed />;
      }
      return (
        <code
          key={idx}
          className="break-all rounded border border-border/60 bg-deep/80 px-1.5 py-0.5 font-mono text-[0.88em] text-cyan-bright"
        >
          {value}
        </code>
      );
    }
    const linkMatch = part.match(/^\[([^\]]+)\]\(([^)]+)\)$/);
    if (linkMatch) {
      return (
        <span
          key={idx}
          title={linkMatch[2]}
          className="inline-flex items-center gap-1 rounded border border-border-strong/70 bg-deep/70 px-1.5 py-0.5 text-[0.9em] text-cyan-bright"
        >
          <span>{linkMatch[1]}</span>
          <ExternalLink className="h-2.5 w-2.5 opacity-75" />
        </span>
      );
    }
    if (part.startsWith("**") && part.endsWith("**") && part.length >= 4) {
      return (
        <strong key={idx} className="font-semibold text-bright">
          {part.slice(2, -2)}
        </strong>
      );
    }
    if (part.startsWith("~~") && part.endsWith("~~") && part.length >= 4) {
      return (
        <del key={idx} className="text-dim line-through">
          {part.slice(2, -2)}
        </del>
      );
    }
    if (part.startsWith("*") && part.endsWith("*") && part.length >= 2) {
      return (
        <em key={idx} className="italic text-foreground/95">
          {part.slice(1, -1)}
        </em>
      );
    }
    return <Fragment key={idx}>{part}</Fragment>;
  });
}

function CodeBlock({ lang, code }: { lang: string; code: string }) {
  const [copied, setCopied] = useState(false);
  const timerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => {
    return () => {
      if (timerRef.current !== null) clearTimeout(timerRef.current);
    };
  }, []);

  function handleCopy() {
    void copyTextSafely(code).then((ok) => {
      if (!ok) return;
      setCopied(true);
      if (timerRef.current !== null) clearTimeout(timerRef.current);
      timerRef.current = setTimeout(() => setCopied(false), 1200);
    });
  }

  return (
    <div className="my-2.5 max-w-full overflow-hidden rounded-lg border border-border bg-deep">
      <div className="flex items-center justify-between border-b border-border bg-bar/80 px-3 py-1 text-[0.65625rem]">
        <span className="font-mono uppercase tracking-wide text-dim">{lang || "code"}</span>
        <button
          type="button"
          onClick={handleCopy}
          className="inline-flex min-h-[24px] items-center gap-1 rounded px-1.5 py-0.5 text-[0.65625rem] text-muted-foreground transition-colors hover:bg-accent hover:text-bright"
        >
          {copied ? <Check className="h-3 w-3 text-ok-bright" aria-hidden="true" /> : <Copy className="h-3 w-3" aria-hidden="true" />}
          {copied ? "Copied" : "Copy"}
        </button>
      </div>
      <pre tabIndex={0} className="max-w-full overflow-x-auto p-3 font-mono text-[0.71875rem] leading-relaxed text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring">
        <code>{code}</code>
      </pre>
    </div>
  );
}

function splitTableRow(line: string): string[] {
  const trimmed = line.trim().replace(/^\|/, "").replace(/\|$/, "");
  const cells: string[] = [];
  let cur = "";
  let inCode = false;
  for (let i = 0; i < trimmed.length; i++) {
    const ch = trimmed[i];
    if (ch === "\\" && trimmed[i + 1] === "|") {
      cur += "|";
      i += 1;
      continue;
    }
    if (ch === "`") inCode = !inCode;
    if (ch === "|" && !inCode) {
      cells.push(cur.trim());
      cur = "";
    } else {
      cur += ch;
    }
  }
  cells.push(cur.trim());
  return cells;
}

function isTableSeparator(line: string): boolean {
  const trimmed = line.trim();
  if (!trimmed.includes("|") && !trimmed.includes("-")) return false;
  const cells = splitTableRow(trimmed);
  return cells.length > 0 && cells.every((c) => /^:?-{2,}:?$/.test(c));
}

function renderTableCell(rawCell: string, headerText?: string): React.ReactNode {
  const verdict = resolveTableVerdict(rawCell, headerText);
  if (verdict) {
    const style = VERDICT_TONE_STYLES[verdict.tone];
    return (
      <span
        data-verdict-tone={verdict.tone}
        className={cn(
          "inline-flex items-center gap-1.5 whitespace-nowrap rounded-full border px-2 py-0.5 text-[0.6875rem] font-semibold",
          style.pill,
        )}
      >
        <span aria-hidden="true" className={cn("h-1.5 w-1.5 shrink-0 rounded-full", style.dot)} />
        <span>{verdict.label}</span>
      </span>
    );
  }
  return renderInlineSegments(rawCell, { inTable: true });
}

function renderProseSegment(prose: string, keyPrefix: string): React.ReactNode {
  const lines = prose.split("\n");
  const elements: React.ReactNode[] = [];
  let i = 0;

  while (i < lines.length) {
    const line = lines[i];
    const trimmed = line.trim();

    if (!trimmed) {
      i += 1;
      continue;
    }

    // GFM Table
    if (
      trimmed.includes("|") &&
      i + 1 < lines.length &&
      isTableSeparator(lines[i + 1])
    ) {
      const headers = splitTableRow(trimmed);
      const rows: string[][] = [];
      i += 2;
      while (i < lines.length && lines[i].trim().includes("|") && lines[i].trim().length > 0) {
        rows.push(splitTableRow(lines[i]));
        i += 1;
      }
      elements.push(
        <div
          key={`${keyPrefix}-tbl-${i}`}
          tabIndex={0}
          role="region"
          aria-label="Markdown table"
          className="my-2.5 max-w-full overflow-x-auto rounded-lg border border-border/80 bg-deep/50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
        >
          <table className="w-full border-collapse text-left text-xs">
            <thead className="border-b border-border bg-bar/75 text-[0.65625rem] font-semibold uppercase tracking-wide text-muted-foreground">
              <tr>
                {headers.map((h, hi) => (
                  <th key={hi} scope="col" className="whitespace-nowrap px-3 py-2">
                    {renderInlineSegments(h)}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody className="divide-y divide-border/50">
              {rows.map((row, ri) => (
                <tr key={ri} className="transition-colors hover:bg-accent/20">
                  {headers.map((header, ci) => (
                    <td key={ci} className="break-words px-3 py-2 align-middle text-foreground">
                      {renderTableCell(row[ci] ?? "", header)}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>,
      );
      continue;
    }

    // Divider
    if (/^(-{3,}|\*{3,}|_{3,})$/.test(trimmed)) {
      elements.push(<hr key={`${keyPrefix}-hr-${i}`} className="my-2.5 border-border" />);
      i += 1;
      continue;
    }

    // Headings
    if (trimmed.startsWith("### ")) {
      elements.push(
        <h4 key={`${keyPrefix}-h3-${i}`} className="pt-1.5 text-[0.78125rem] font-bold text-bright">
          {renderInlineSegments(trimmed.slice(4))}
        </h4>,
      );
      i += 1;
      continue;
    }
    if (trimmed.startsWith("## ")) {
      elements.push(
        <h3 key={`${keyPrefix}-h2-${i}`} className="pt-2 text-[0.84375rem] font-bold text-bright">
          {renderInlineSegments(trimmed.slice(3))}
        </h3>,
      );
      i += 1;
      continue;
    }
    if (trimmed.startsWith("# ")) {
      elements.push(
        <h2 key={`${keyPrefix}-h1-${i}`} className="pt-2 text-[0.9375rem] font-bold text-bright">
          {renderInlineSegments(trimmed.slice(2))}
        </h2>,
      );
      i += 1;
      continue;
    }

    // Blockquote
    if (trimmed.startsWith(">")) {
      const quoteLines: string[] = [];
      while (i < lines.length && lines[i].trim().startsWith(">")) {
        quoteLines.push(lines[i].trim().replace(/^>\s?/, ""));
        i += 1;
      }
      elements.push(
        <blockquote
          key={`${keyPrefix}-bq-${i}`}
          className="my-1.5 space-y-1 rounded-r-md border-l-2 border-accent-brand/70 bg-deep/50 px-3 py-1.5 text-muted-foreground"
        >
          {quoteLines.map((ql, qi) => (
            <div key={qi}>{renderInlineSegments(ql)}</div>
          ))}
        </blockquote>,
      );
      continue;
    }

    // Bullet list
    if (trimmed.startsWith("- ") || trimmed.startsWith("* ")) {
      const items: string[] = [];
      while (
        i < lines.length &&
        (lines[i].trim().startsWith("- ") || lines[i].trim().startsWith("* "))
      ) {
        items.push(lines[i].trim().slice(2));
        i += 1;
      }
      elements.push(
        <ul key={`${keyPrefix}-ul-${i}`} className="my-1 space-y-1 pl-1">
          {items.map((item, ii) => (
            <li key={ii} className="flex gap-2 pl-1.5">
              <span className="mt-0.5 text-accent-bright">•</span>
              <span className="min-w-0 flex-1">{renderInlineSegments(item)}</span>
            </li>
          ))}
        </ul>,
      );
      continue;
    }

    // Numbered list
    if (/^\d+\.\s+/.test(trimmed)) {
      const items: { num: string; text: string }[] = [];
      while (i < lines.length) {
        const m = lines[i].trim().match(/^(\d+\.)\s+(.*)$/);
        if (!m) break;
        items.push({ num: m[1], text: m[2] });
        i += 1;
      }
      elements.push(
        <ol key={`${keyPrefix}-ol-${i}`} className="my-1 space-y-1 pl-1">
          {items.map((item, ii) => (
            <li key={ii} className="flex gap-2 pl-1.5">
              <span className="font-mono text-accent-bright">{item.num}</span>
              <span className="min-w-0 flex-1">{renderInlineSegments(item.text)}</span>
            </li>
          ))}
        </ol>,
      );
      continue;
    }

    // Paragraph
    elements.push(
      <p key={`${keyPrefix}-p-${i}`} className="leading-relaxed">
        {renderInlineSegments(line)}
      </p>,
    );
    i += 1;
  }

  return (
    <div key={keyPrefix} className="space-y-1.5 text-[0.8125rem] leading-relaxed text-foreground">
      {elements}
    </div>
  );
}

export const ChatMarkdown = memo(function ChatMarkdown({ content }: { content: string }) {
  const nodes: React.ReactNode[] = [];
  const fenceRegex = /```([a-zA-Z0-9_-]*)[ \t]*\r?\n([\s\S]*?)```/g;
  let lastIndex = 0;
  let match: RegExpExecArray | null;
  let blockIdx = 0;

  while ((match = fenceRegex.exec(content)) !== null) {
    if (match.index > lastIndex) {
      const prose = content.slice(lastIndex, match.index);
      if (prose.trim()) {
        nodes.push(renderProseSegment(prose, `p-${blockIdx}`));
      }
    }
    nodes.push(
      <CodeBlock
        key={`c-${blockIdx}`}
        lang={match[1] ?? ""}
        code={(match[2] ?? "").replace(/\n$/, "")}
      />,
    );
    lastIndex = match.index + match[0].length;
    blockIdx += 1;
  }

  const tail = content.slice(lastIndex);
  if (tail) {
    const unclosed = tail.match(/```([a-zA-Z0-9_-]*)\n([\s\S]*)$/);
    if (unclosed && unclosed.index !== undefined) {
      const before = tail.slice(0, unclosed.index);
      if (before.trim()) {
        nodes.push(renderProseSegment(before, `p-tail-${blockIdx}`));
      }
      nodes.push(
        <CodeBlock
          key={`c-stream-${blockIdx}`}
          lang={unclosed[1] ?? ""}
          code={(unclosed[2] ?? "").replace(/\n$/, "")}
        />,
      );
    } else if (tail.trim()) {
      nodes.push(renderProseSegment(tail, `p-tail-${blockIdx}`));
    }
  }

  return <div className="space-y-2">{nodes}</div>;
});
