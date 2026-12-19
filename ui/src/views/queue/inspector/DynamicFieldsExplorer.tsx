import { useMemo, useState } from "react";
import {
  Check, ChevronDown, ChevronRight, Copy, Database, Lock, MapPin, MessageSquare, Search,
} from "lucide-react";
import { Badge } from "../../../components/ui/badge";
import { Button } from "../../../components/ui/button";
import { Card } from "../../../components/ui/card";
import { Input } from "../../../components/ui/input";
import { useSafeTimeout } from "../../../hooks/useSafeTimeout";
import {
  formatStructuredFieldValue,
  type FormattedFieldValue,
} from "../../../lib/queueFormatters";
import { cn } from "../../../lib/utils";
import type { ProviderFieldMapping } from "../../../types";
import type { FlattenedJsonField } from "./rawJsonExplorer";

export interface DynamicFieldsExplorerProps {
  fields: FlattenedJsonField[];
  claimedPaths: Set<string>;
  truncated: boolean;
  tenantId: string;
  externalId: string;
  mode?: "summary" | "full";
  timezone?: string | null;
  onPivotToHunt: (query: string) => void;
  onAskCopilot: (prompt: string) => void;
  onOpenMapField: (fieldPath: string, existing?: ProviderFieldMapping) => void;
  onOpenManageMappings: () => void;
}

const TYPE_TAG: Record<string, string> = {
  str: "str",
  num: "num",
  bool: "bool",
  arr: "arr",
  obj: "obj",
  date: "date",
  empty: "null",
};

function copyText(text: string) {
  if (typeof navigator !== "undefined" && navigator.clipboard?.writeText) {
    void navigator.clipboard.writeText(text).catch(() => {});
  }
}

function renderFormattedValue(f: FlattenedJsonField, formatted: FormattedFieldValue) {
  if (f.isEmpty || formatted.kind === "empty") {
    return <span className="italic text-dim">(empty / null)</span>;
  }

  if (formatted.kind === "timestamp" && formatted.iso) {
    return (
      <span className="inline-flex flex-wrap items-baseline gap-1.5">
        <time
          dateTime={formatted.iso}
          title={`${formatted.iso} · raw: ${formatted.rawText}`}
          className="text-bright"
        >
          {formatted.text}
        </time>
        {formatted.relative && (
          <span className="text-[0.625rem] font-normal text-dim">({formatted.relative})</span>
        )}
      </span>
    );
  }

  if (formatted.kind === "bytes" || formatted.kind === "duration") {
    return (
      <span title={`Raw: ${formatted.rawText}`}>
        {formatted.text}
      </span>
    );
  }

  if (formatted.kind === "status" || formatted.kind === "disposition") {
    return (
      <span className="inline-flex flex-wrap items-center gap-1.5">
        <Badge variant="meta" className="font-mono text-[0.625rem]">
          {formatted.text}
        </Badge>
        {formatted.rawText && formatted.rawText.toLowerCase() !== formatted.text.toLowerCase() && (
          <span className="text-[0.625rem] text-dim">{formatted.rawText}</span>
        )}
      </span>
    );
  }

  if (formatted.kind === "boolean") {
    return (
      <Badge variant={formatted.boolValue ? "cyan" : "outline"} className="font-mono text-[0.625rem]">
        {formatted.text}
      </Badge>
    );
  }

  if (formatted.kind === "sentinel") {
    return <span className="italic text-dim">{formatted.text}</span>;
  }

  if (formatted.kind === "chips" && formatted.items && formatted.items.length > 0) {
    const visible = formatted.items.slice(0, 12);
    const overflow = formatted.items.slice(12);
    return (
      <div className="space-y-1 pt-0.5">
        <div className="flex flex-wrap gap-1">
          {visible.map((item, idx) => (
            <Badge key={`${item}-${idx}`} variant="outline" className="font-mono text-[0.625rem]">
              {item}
            </Badge>
          ))}
        </div>
        {overflow.length > 0 && (
          <details>
            <summary className="cursor-pointer text-[0.625rem] text-dim hover:text-bright">
              +{overflow.length} more items
            </summary>
            <div className="mt-1 flex flex-wrap gap-1">
              {overflow.map((item, idx) => (
                <Badge key={`${item}-more-${idx}`} variant="outline" className="font-mono text-[0.625rem]">
                  {item}
                </Badge>
              ))}
            </div>
          </details>
        )}
      </div>
    );
  }

  if (formatted.kind === "kv_pairs" && formatted.pairs && formatted.pairs.length > 0) {
    return (
      <details className="space-y-1">
        <summary className="cursor-pointer text-[0.6875rem] text-foreground hover:text-cyan-bright">
          {formatted.text}
        </summary>
        <div className="max-h-48 overflow-auto rounded border border-border/50 bg-deep/85 p-2 text-[0.625rem]">
          {formatted.pairs.map(([k, v], idx) => (
            <div
              key={`${k}-${idx}`}
              className="grid grid-cols-[minmax(96px,140px)_1fr] gap-2 border-b border-border/35 py-0.5 last:border-b-0"
            >
              <span className="truncate font-semibold text-accent-soft">{k}</span>
              <span className="break-all text-foreground">{v}</span>
            </div>
          ))}
        </div>
      </details>
    );
  }

  if (
    (formatted.kind === "json_object" || formatted.kind === "json_array") &&
    formatted.parsedJson !== undefined
  ) {
    return (
      <details className="space-y-1">
        <summary className="cursor-pointer text-[0.6875rem] text-foreground hover:text-cyan-bright">
          {formatted.text}
        </summary>
        <pre className="max-h-48 overflow-auto whitespace-pre-wrap break-all rounded border border-border/50 bg-deep/85 p-2 text-[0.625rem] leading-relaxed text-foreground">
          {formatted.rawText}
        </pre>
      </details>
    );
  }

  return formatted.text;
}

export function DynamicFieldsExplorer({
  fields,
  claimedPaths,
  truncated,
  tenantId,
  externalId,
  mode = "summary",
  timezone,
  onPivotToHunt,
  onAskCopilot,
  onOpenMapField,
  onOpenManageMappings,
}: DynamicFieldsExplorerProps) {
  const [search, setSearch] = useState("");
  const [filterKind, setFilterKind] = useState<"all" | "unmapped" | "mapped">("all");
  const [showEmpty, setShowEmpty] = useState(false);
  const [internalExpanded, setInternalExpanded] = useState(false);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const scheduleTimeout = useSafeTimeout();

  const q = search.trim().toLowerCase();

  const { customFields, internalFields, emptyCount } = useMemo(() => {
    const custom: Array<{ field: FlattenedJsonField; formatted: FormattedFieldValue }> = [];
    const internal: Array<{ field: FlattenedJsonField; formatted: FormattedFieldValue }> = [];
    let empties = 0;

    for (const f of fields) {
      if (f.isEmpty) {
        empties += 1;
        if (!showEmpty) continue;
      }
      if (mode === "summary" && claimedPaths.has(f.path.toLowerCase()) && !f.isInternal) {
        continue;
      }
      if (filterKind === "unmapped" && f.mapping) continue;
      if (filterKind === "mapped" && !f.mapping) continue;

      const formatted = formatStructuredFieldValue(f.path, f.rawValue, timezone);
      if (
        q &&
        !f.path.toLowerCase().includes(q) &&
        !f.displayValue.toLowerCase().includes(q) &&
        !formatted.text.toLowerCase().includes(q) &&
        !(f.mapping?.display_label.toLowerCase().includes(q))
      ) {
        continue;
      }

      const entry = { field: f, formatted };
      if (f.isInternal) internal.push(entry);
      else custom.push(entry);
    }

    return { customFields: custom, internalFields: internal, emptyCount: empties };
  }, [fields, claimedPaths, showEmpty, mode, filterKind, q, timezone]);

  if (fields.length === 0) return null;

  const renderRow = ({ field: f, formatted }: { field: FlattenedJsonField; formatted: FormattedFieldValue }) => {
    const copyPayload = formatted.rawText || f.displayValue;
    return (
      <div
        key={f.path}
        data-testid={`dynamic-field-row-${f.path}`}
        className="group flex flex-wrap items-start justify-between gap-2 border-b border-border/40 px-3 py-1.5 text-[0.6875rem] last:border-b-0 hover:bg-hover/40"
      >
        <div className="min-w-0 flex-1 space-y-0.5">
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="rounded border border-border/70 bg-deep px-1 py-0 font-mono text-[0.5625rem] text-dim">
              {TYPE_TAG[f.valueType] ?? "str"}
            </span>
            <span className="font-mono font-semibold text-accent-soft">{f.path}</span>
            {f.fromRawLog && (
              <Badge variant="outline" className="px-1 py-0 text-[0.53125rem]">
                _raw
              </Badge>
            )}
            {f.mapping && (
              <Badge variant="cyan" className="px-1 py-0 text-[0.53125rem]">
                {f.mapping.locked_for_analysts && <Lock className="mr-0.5 h-2 w-2" />}
                {f.mapping.display_label} → {f.mapping.target_section}
              </Badge>
            )}
          </div>
          <div className="break-all font-mono text-[0.6875rem] text-bright">
            {renderFormattedValue(f, formatted)}
          </div>
        </div>

        <div className="flex shrink-0 items-center gap-1">
          <Button
            type="button"
            size="xs"
            variant="ghost"
            title="Copy value"
            onClick={() => {
              copyText(copyPayload);
              setCopiedKey(f.path);
              scheduleTimeout(() => setCopiedKey(null), 1100);
            }}
          >
            {copiedKey === f.path ? <Check className="h-3 w-3 text-ok-bright" /> : <Copy className="h-3 w-3" />}
          </Button>
          {!f.isEmpty && (
            <>
              <Button
                type="button"
                size="xs"
                variant="ghost"
                title="Search in 7d Threat Hunt"
                onClick={() =>
                  onPivotToHunt(`Sweep ${f.path} = ${copyPayload} for tenant ${tenantId || "all"}`)
                }
              >
                <Search className="h-3 w-3" />
              </Button>
              <Button
                type="button"
                size="xs"
                variant="ghost"
                title="Ask AI Copilot"
                onClick={() =>
                  onAskCopilot(`Analyze field ${f.path} = ${copyPayload} on alert ${externalId}`)
                }
              >
                <MessageSquare className="h-3 w-3" />
              </Button>
            </>
          )}
          <Button
            type="button"
            size="xs"
            variant="outline"
            data-testid={`map-field-btn-${f.path}`}
            onClick={() => onOpenMapField(f.path, f.mapping)}
            title={f.mapping ? "Edit shared field mapping" : "Map unmapped field to shared DB"}
            className="h-6 px-1.5 text-[0.625rem]"
          >
            <MapPin className="h-2.5 w-2.5 text-cyan-bright" />
            <span>{f.mapping ? "Edit Map" : "Map Field"}</span>
          </Button>
        </div>
      </div>
    );
  };

  return (
    <Card data-testid="dynamic-fields-explorer" className="sl-card overflow-hidden border-border/60 bg-card">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border/45 bg-surface/75 px-3 py-2">
        <span className="inline-flex items-center gap-1.5 text-xs font-bold text-bright">
          <Database className="h-3.5 w-3.5 text-cyan-bright" />
          {mode === "full" ? "All Response Fields" : "Additional & Custom Fields"} ({customFields.length})
        </span>
        <div className="flex flex-wrap items-center gap-1.5">
          {(["all", "unmapped", "mapped"] as const).map((k) => (
            <button
              key={k}
              type="button"
              onClick={() => setFilterKind(k)}
              className={cn(
                "rounded border px-1.5 py-0.5 text-[0.625rem] capitalize transition-colors",
                filterKind === k
                  ? "border-primary-border bg-accent-active text-bright"
                  : "border-border bg-deep text-muted-foreground hover:text-bright",
              )}
            >
              {k}
            </button>
          ))}
          <Button
            type="button"
            size="xs"
            variant="ghost"
            onClick={onOpenManageMappings}
            className="h-6 px-2 text-[0.65625rem] text-cyan-bright"
          >
            Manage Mappings
          </Button>
        </div>
      </div>

      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border/45 bg-surface/35 px-3 py-1.5">
        <Input
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          placeholder="Filter fields or values..."
          className="h-7 max-w-xs text-[0.6875rem]"
        />
        {emptyCount > 0 && (
          <button
            type="button"
            onClick={() => setShowEmpty((v) => !v)}
            className="text-[0.65625rem] text-muted-foreground underline-offset-2 hover:text-bright hover:underline"
          >
            {showEmpty ? `Hide empty/null (${emptyCount})` : `Show empty & null fields (${emptyCount})`}
          </button>
        )}
      </div>

      {truncated && (
        <div className="border-b border-warn/40 bg-warn-bg/30 px-3 py-1 text-[0.65625rem] text-warn-bright">
          Showing first 500 flattened keys. Use the Raw JSON tab for the complete payload.
        </div>
      )}

      <div className="max-h-96 overflow-y-auto sl-scroll-thin">
        {customFields.length === 0 ? (
          <div className="px-3 py-4 text-center text-[0.6875rem] text-muted-foreground">
            No additional fields match the current filter.
          </div>
        ) : (
          customFields.map(renderRow)
        )}
      </div>

      {internalFields.length > 0 && (
        <div className="border-t border-border/45 bg-surface/40">
          <button
            type="button"
            aria-expanded={internalExpanded}
            onClick={() => setInternalExpanded((v) => !v)}
            className="flex w-full items-center justify-between px-3 py-1.5 text-left text-[0.6875rem] font-semibold text-muted-foreground hover:text-bright"
          >
            <span className="inline-flex items-center gap-1.5">
              {internalExpanded ? (
                <ChevronDown className="h-3.5 w-3.5" />
              ) : (
                <ChevronRight className="h-3.5 w-3.5" />
              )}
              System &amp; Internal Metadata ({internalFields.length})
            </span>
          </button>
          {internalExpanded && (
            <div className="max-h-64 overflow-y-auto border-t border-border/40 sl-scroll-thin">
              {internalFields.map(renderRow)}
            </div>
          )}
        </div>
      )}
    </Card>
  );
}
