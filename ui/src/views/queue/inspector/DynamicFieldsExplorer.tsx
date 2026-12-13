import { useMemo, useState } from "react";
import {
  Check, ChevronDown, ChevronRight, Copy, Database, Lock, MapPin, MessageSquare, Search,
} from "lucide-react";
import { Badge } from "../../../components/ui/badge";
import { Button } from "../../../components/ui/button";
import { Card } from "../../../components/ui/card";
import { Input } from "../../../components/ui/input";
import { cn } from "../../../lib/utils";
import { useSafeTimeout } from "../../../hooks/useSafeTimeout";
import type { ProviderFieldMapping } from "../../../types";
import type { FlattenedJsonField } from "./rawJsonExplorer";

export interface DynamicFieldsExplorerProps {
  fields: FlattenedJsonField[];
  claimedPaths: Set<string>;
  truncated: boolean;
  tenantId: string;
  externalId: string;
  mode?: "summary" | "full";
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

export function DynamicFieldsExplorer({
  fields,
  claimedPaths,
  truncated,
  tenantId,
  externalId,
  mode = "summary",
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
    const custom: FlattenedJsonField[] = [];
    const internal: FlattenedJsonField[] = [];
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

      if (
        q &&
        !f.path.toLowerCase().includes(q) &&
        !f.displayValue.toLowerCase().includes(q) &&
        !(f.mapping?.display_label.toLowerCase().includes(q))
      ) {
        continue;
      }

      if (f.isInternal) internal.push(f);
      else custom.push(f);
    }

    return { customFields: custom, internalFields: internal, emptyCount: empties };
  }, [fields, claimedPaths, showEmpty, mode, filterKind, q]);

  if (fields.length === 0) return null;

  const renderRow = (f: FlattenedJsonField) => (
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
          {f.isEmpty ? <span className="italic text-dim">(empty / null)</span> : f.displayValue}
        </div>
      </div>

      <div className="flex shrink-0 items-center gap-1">
        <Button
          type="button"
          size="xs"
          variant="ghost"
          title="Copy value"
          onClick={() => {
            copyText(f.displayValue);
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
                onPivotToHunt(`Sweep ${f.path} = ${f.displayValue} for tenant ${tenantId || "all"}`)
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
                onAskCopilot(`Analyze field ${f.path} = ${f.displayValue} on alert ${externalId}`)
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

  return (
    <Card
      data-testid="dynamic-fields-explorer"
      className="sl-card overflow-hidden border-border/60 bg-card"
    >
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
