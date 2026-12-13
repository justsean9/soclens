import { useState } from "react";
import { ChevronDown, ChevronRight } from "lucide-react";
import { cn } from "../../lib/utils";

const MAX_DEPTH = 12;

export interface JsonCodeBlockProps {
  data: unknown;
  className?: string;
  maxHeightClassName?: string;
  defaultExpandedDepth?: number;
  ariaLabel?: string;
}

interface JsonNodeProps {
  name?: string;
  value: unknown;
  depth: number;
  defaultExpandedDepth: number;
  isLast: boolean;
  ancestors: Set<object>;
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function renderPrimitive(value: unknown) {
  if (value === null || value === undefined) {
    return (
      <span data-json-token="null-literal" className="italic text-[var(--json-null)]">
        null
      </span>
    );
  }
  if (typeof value === "string") {
    return (
      <span data-json-token="string" className="break-all text-[var(--json-string)]">
        {JSON.stringify(value)}
      </span>
    );
  }
  if (typeof value === "number") {
    return (
      <span data-json-token="number" className="text-[var(--json-number)]">
        {Number.isFinite(value) ? String(value) : "null"}
      </span>
    );
  }
  if (typeof value === "boolean") {
    return (
      <span data-json-token="boolean" className="font-medium text-[var(--json-boolean)]">
        {value ? "true" : "false"}
      </span>
    );
  }
  return (
    <span data-json-token="string" className="break-all text-[var(--json-string)]">
      {JSON.stringify(String(value))}
    </span>
  );
}

function JsonNode({
  name,
  value,
  depth,
  defaultExpandedDepth,
  isLast,
  ancestors,
}: JsonNodeProps) {
  const [collapsed, setCollapsed] = useState(() => depth >= defaultExpandedDepth);
  const comma = isLast ? null : <span className="text-[var(--json-punct)]">,</span>;

  const keyPrefix =
    name !== undefined ? (
      <>
        <span data-json-token="key" className="text-[var(--json-key)]">
          {JSON.stringify(name)}
        </span>
        <span className="text-[var(--json-punct)]">: </span>
      </>
    ) : null;

  const isArray = Array.isArray(value);
  const isObj = isPlainRecord(value);

  if (!isArray && !isObj) {
    return (
      <div className="leading-[1.55]">
        {keyPrefix}
        {renderPrimitive(value)}
        {comma}
      </div>
    );
  }

  if (depth >= MAX_DEPTH || ancestors.has(value)) {
    return (
      <div className="leading-[1.55]">
        {keyPrefix}
        <span className="italic text-[var(--json-null)]">
          {isArray ? "[…]" : "{…}"}
        </span>
        {comma}
      </div>
    );
  }

  const entries: Array<[string | undefined, unknown]> = isArray
    ? value.map((item) => [undefined, item])
    : Object.entries(value).filter(([, v]) => v !== undefined);

  const openBracket = isArray ? "[" : "{";
  const closeBracket = isArray ? "]" : "}";

  if (entries.length === 0) {
    return (
      <div className="leading-[1.55]">
        {keyPrefix}
        <span className="text-[var(--json-punct)]">
          {openBracket}
          {closeBracket}
        </span>
        {comma}
      </div>
    );
  }

  const nextAncestors = new Set(ancestors);
  nextAncestors.add(value);
  const nodeLabel = name ?? (depth === 0 ? "root" : isArray ? "array" : "object");
  const summaryText = isArray
    ? `${entries.length} ${entries.length === 1 ? "item" : "items"}`
    : `${entries.length} ${entries.length === 1 ? "key" : "keys"}`;

  return (
    <div className="leading-[1.55]">
      <div className="inline-flex items-center gap-0.5 align-top">
        <button
          type="button"
          aria-expanded={!collapsed}
          aria-label={`${collapsed ? "Expand" : "Collapse"} ${nodeLabel}`}
          onClick={() => setCollapsed((prev) => !prev)}
          className="-ml-5 mr-0.5 inline-flex h-6 w-6 shrink-0 items-center justify-center rounded text-muted-foreground transition-colors hover:bg-accent hover:text-bright focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring"
        >
          {collapsed ? (
            <ChevronRight className="h-3 w-3" aria-hidden="true" />
          ) : (
            <ChevronDown className="h-3 w-3" aria-hidden="true" />
          )}
        </button>
        <span>
          {keyPrefix}
          <span className="text-[var(--json-punct)]">{openBracket}</span>
          {collapsed && (
            <>
              <button
                type="button"
                onClick={() => setCollapsed(false)}
                className="mx-1 rounded bg-bar px-1 py-0 text-[0.625rem] text-muted-foreground hover:bg-accent hover:text-bright"
              >
                … {summaryText}
              </button>
              <span className="text-[var(--json-punct)]">{closeBracket}</span>
              {comma}
            </>
          )}
        </span>
      </div>

      {!collapsed && (
        <>
          <div className="ml-1.5 border-l border-border/50 pl-4">
            {entries.map(([childKey, childVal], idx) => (
              <JsonNode
                key={childKey !== undefined ? `k:${childKey}` : `i:${idx}`}
                name={childKey}
                value={childVal}
                depth={depth + 1}
                defaultExpandedDepth={defaultExpandedDepth}
                isLast={idx === entries.length - 1}
                ancestors={nextAncestors}
              />
            ))}
          </div>
          <div className="leading-[1.55]">
            <span className="text-[var(--json-punct)]">{closeBracket}</span>
            {comma}
          </div>
        </>
      )}
    </div>
  );
}

export function JsonCodeBlock({
  data,
  className,
  maxHeightClassName,
  defaultExpandedDepth = 4,
  ariaLabel = "JSON payload",
}: JsonCodeBlockProps) {
  return (
    <div
      role="region"
      tabIndex={0}
      aria-label={ariaLabel}
      className={cn(
        "sl-scroll-thin overflow-auto rounded border border-border bg-deep py-2 pl-6 pr-3 font-mono text-[0.6875rem] text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring",
        maxHeightClassName,
        className,
      )}
    >
      <JsonNode
        value={data}
        depth={0}
        defaultExpandedDepth={defaultExpandedDepth}
        isLast={true}
        ancestors={new Set()}
      />
    </div>
  );
}
