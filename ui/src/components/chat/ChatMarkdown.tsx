import { Fragment, useState } from "react";
import { Check, Copy, ExternalLink } from "lucide-react";

function renderInlineSegments(text: string): React.ReactNode[] {
  // Match inline code, links [label](target), bold **x**, strike ~~x~~, italic *x*
  const pattern = /(`[^`]+`|\[[^\]]+\]\([^)]+\)|\*\*[^*]+\*\*|~~[^~]+~~|\*[^*\n]+\*)/g;
  const tokens = text.split(pattern);

  return tokens.map((part, idx) => {
    if (!part) return null;
    if (part.startsWith("`") && part.endsWith("`") && part.length >= 2) {
      return (
        <code
          key={idx}
          className="rounded border border-border bg-deep px-1.5 py-0.5 font-mono text-[0.88em] text-cyan-bright"
        >
          {part.slice(1, -1)}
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

  function handleCopy() {
    void navigator.clipboard?.writeText(code);
    setCopied(true);
    setTimeout(() => setCopied(false), 1200);
  }

  return (
    <div className="my-2 max-w-full overflow-hidden rounded-lg border border-border bg-deep">
      <div className="flex items-center justify-between border-b border-border bg-bar/80 px-3 py-1 text-[10.5px]">
        <span className="font-mono uppercase tracking-wide text-dim">{lang || "code"}</span>
        <button
          type="button"
          onClick={handleCopy}
          className="inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-[10.5px] text-muted-foreground transition-colors hover:bg-accent hover:text-bright"
        >
          {copied ? <Check className="h-3 w-3 text-ok-bright" /> : <Copy className="h-3 w-3" />}
          {copied ? "Copied" : "Copy"}
        </button>
      </div>
      <pre className="max-w-full overflow-x-auto p-3 font-mono text-[11.5px] leading-relaxed text-foreground">
        <code>{code}</code>
      </pre>
    </div>
  );
}

function splitTableRow(line: string): string[] {
  const trimmed = line.trim();
  const stripped = trimmed.replace(/^\|/, "").replace(/\|$/, "");
  return stripped.split("|").map((cell) => cell.trim());
}

function isTableSeparator(line: string): boolean {
  const trimmed = line.trim();
  if (!trimmed.includes("|") && !trimmed.includes("-")) return false;
  const cells = splitTableRow(trimmed);
  return cells.length > 0 && cells.every((c) => /^:?-{2,}:?$/.test(c));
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
          className="my-2 max-w-full overflow-x-auto rounded-lg border border-border bg-deep/60"
        >
          <table className="w-full border-collapse text-left text-xs">
            <thead className="border-b border-border bg-bar/90 text-[11px] font-semibold text-bright">
              <tr>
                {headers.map((h, hi) => (
                  <th key={hi} className="whitespace-nowrap px-3 py-1.5">
                    {renderInlineSegments(h)}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody className="divide-y divide-border/60">
              {rows.map((row, ri) => (
                <tr key={ri} className="hover:bg-accent/25">
                  {headers.map((_, ci) => (
                    <td key={ci} className="px-3 py-1.5 align-top text-foreground">
                      {renderInlineSegments(row[ci] ?? "")}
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
        <h4 key={`${keyPrefix}-h3-${i}`} className="pt-1.5 text-[12.5px] font-bold text-bright">
          {renderInlineSegments(trimmed.slice(4))}
        </h4>,
      );
      i += 1;
      continue;
    }
    if (trimmed.startsWith("## ")) {
      elements.push(
        <h3 key={`${keyPrefix}-h2-${i}`} className="pt-2 text-[13.5px] font-bold text-bright">
          {renderInlineSegments(trimmed.slice(3))}
        </h3>,
      );
      i += 1;
      continue;
    }
    if (trimmed.startsWith("# ")) {
      elements.push(
        <h2 key={`${keyPrefix}-h1-${i}`} className="pt-2 text-[15px] font-bold text-bright">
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
    <div key={keyPrefix} className="space-y-1.5 text-[13px] leading-relaxed text-foreground">
      {elements}
    </div>
  );
}

export function ChatMarkdown({ content }: { content: string }) {
  const nodes: React.ReactNode[] = [];
  const fenceRegex = /```([a-zA-Z0-9_-]*)\n([\s\S]*?)```/g;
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
}
