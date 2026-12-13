import { BookOpen, ExternalLink, X } from "lucide-react";
import { Badge } from "../ui/badge";
import { Button } from "../ui/button";

export interface TenantKnowledgeSummary {
  tenantId: string;
  count: number;
}

interface KnowledgeContextPopoverProps {
  open: boolean;
  onClose: () => void;
  activeKnowledgeCount: number;
  pendingKnowledgeCount: number;
  mappedPct: number;
  tenantSummaries: TenantKnowledgeSummary[];
  onSelectTenantPill: (tenantId: string) => void;
  onOpenKnowledge: () => void;
}

export function KnowledgeContextPopover({
  open,
  onClose,
  activeKnowledgeCount,
  pendingKnowledgeCount,
  mappedPct,
  tenantSummaries,
  onSelectTenantPill,
  onOpenKnowledge,
}: KnowledgeContextPopoverProps) {
  if (!open) return null;

  return (
    <div
      role="dialog"
      aria-label="Knowledge & Tenant Context"
      className="sl-popover absolute right-3 top-11 z-40 w-80 max-w-[calc(100vw-24px)] rounded-lg border border-border-strong bg-popover p-3 text-popover-foreground shadow-xl"
    >
      <div className="mb-2 flex items-center justify-between gap-2">
        <div className="flex items-center gap-1.5 text-xs font-semibold text-bright">
          <BookOpen className="h-3.5 w-3.5 text-cyan-bright" />
          <span>Knowledge &amp; Tenant Context</span>
        </div>
        <button
          type="button"
          aria-label="Close Knowledge Context"
          onClick={onClose}
          className="rounded p-0.5 text-muted-foreground hover:bg-accent hover:text-bright"
        >
          <X className="h-3.5 w-3.5" />
        </button>
      </div>

      <div className="grid grid-cols-2 gap-1.5 text-[0.65625rem]">
        <div className="rounded border border-border bg-deep px-2 py-1 text-muted-foreground">
          Tenants: <strong className="text-bright">{tenantSummaries.length}</strong>
        </div>
        <div className="rounded border border-ok/40 bg-ok-bg px-2 py-1 text-ok-bright">
          Active: <strong>{activeKnowledgeCount}</strong>
        </div>
        <div className="rounded border border-border bg-deep px-2 py-1 text-muted-foreground">
          Mapped: <strong className="text-bright">{mappedPct}%</strong>
        </div>
        <div className="rounded border border-warn/40 bg-warn-bg px-2 py-1 text-warn-bright">
          Pending: <strong>{pendingKnowledgeCount}</strong>
        </div>
      </div>

      <div className="mt-2.5 space-y-1">
        <div className="text-[0.65625rem] font-semibold text-muted-foreground">
          Insert Tenant Scope into Prompt
        </div>
        {tenantSummaries.length === 0 ? (
          <div className="rounded border border-dashed border-border p-2 text-[0.6875rem] text-dim">
            No tenant-scoped knowledge entries yet.
          </div>
        ) : (
          <div className="flex flex-wrap gap-1">
            {tenantSummaries.slice(0, 10).map((t) => (
              <button
                key={t.tenantId}
                type="button"
                onClick={() => {
                  onSelectTenantPill(t.tenantId);
                  onClose();
                }}
                className="rounded border border-cyan/40 bg-cyan-bg px-1.5 py-0.5 font-mono text-[0.625rem] text-cyan-bright transition-colors hover:bg-cyan/25"
              >
                {t.tenantId} ({t.count})
              </button>
            ))}
          </div>
        )}
      </div>

      <div className="mt-3 flex items-center justify-between border-t border-border pt-2">
        <Badge variant="secondary" className="text-[0.59375rem]">
          On-Demand Context
        </Badge>
        <Button
          type="button"
          size="xs"
          variant="cyan"
          onClick={() => {
            onClose();
            onOpenKnowledge();
          }}
        >
          Open Knowledge View
          <ExternalLink className="h-3 w-3" />
        </Button>
      </div>
    </div>
  );
}
