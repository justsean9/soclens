import { useEffect } from "react";
import { AlertTriangle, CheckCircle2, Copy, Database, Sparkles, X } from "lucide-react";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { formatKnowledgeTimestamp } from "./knowledgeUtils";

export interface KnowledgeDetailItem {
  kind: "telemetry";
  tenantId: string;
  level: "index" | "sourcetype" | "source";
  title: string;
  index: string;
  sourcetype?: string;
  eventCount: number;
  lastSeenAt: string;
  cimModels: string[];
  silentOver24h: boolean;
  hostCount?: number;
  sampleFields?: string[];
}

export interface KnowledgeDetailDrawerProps {
  item: KnowledgeDetailItem | null;
  timezone?: string;
  onClose: () => void;
  onUseInThreatHunt?: (prompt: string) => Promise<void>;
  onCopy?: (text: string) => void;
}

export function KnowledgeDetailDrawer({
  item,
  timezone,
  onClose,
  onUseInThreatHunt,
  onCopy,
}: KnowledgeDetailDrawerProps) {
  useEffect(() => {
    if (!item) return;
    function onKeyDown(e: KeyboardEvent) {
      if (e.key === "Escape") onClose();
    }
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [item, onClose]);

  if (!item) return null;

  const splSnippet = [
    `index=${item.index}`,
    item.sourcetype ? `sourcetype="${item.sourcetype}"` : "",
    item.level === "source" ? `source="${item.title}"` : "",
  ]
    .filter(Boolean)
    .join(" ");

  return (
    <>
      <div
        aria-hidden="true"
        onClick={onClose}
        className="sl-hover-scrim fixed inset-0 z-30"
      />
      <aside
        role="dialog"
        aria-label="Knowledge Detail Inspector"
        data-testid="knowledge-detail-drawer"
        data-elevation="2"
        className="sl-hover-drawer fixed bottom-4 right-4 top-14 z-40 flex w-[400px] max-w-[calc(100vw-2rem)] flex-col overflow-hidden"
      >
        <div className="flex items-start justify-between gap-2 border-b border-border-hairline px-4 py-3">
        <div className="min-w-0">
          <div className="flex items-center gap-1.5 text-[0.625rem] font-bold uppercase tracking-wider text-dim">
            <Database className="h-3 w-3 text-cyan-bright" aria-hidden="true" />
            <span>{item.level} Inspector</span>
          </div>
          <h3 className="mt-0.5 break-all font-mono text-sm font-bold text-bright">
            {item.title}
          </h3>
        </div>
        <Button
          type="button"
          size="icon"
          variant="ghost"
          aria-label="Close inspector"
          onClick={onClose}
          className="h-7 w-7 shrink-0"
        >
          <X className="h-4 w-4" aria-hidden="true" />
        </Button>
      </div>

      <div className="flex-1 space-y-3 overflow-y-auto p-4 text-xs">
        <div className="flex flex-wrap items-center gap-1.5">
          <Badge variant="cyan" className="font-mono">
            {item.tenantId}
          </Badge>
          {item.silentOver24h ? (
            <Badge variant="warn" className="gap-1">
              <AlertTriangle className="h-3 w-3" aria-hidden="true" />
              Silent &gt;24h
            </Badge>
          ) : (
            <Badge variant="ok" className="gap-1">
              <CheckCircle2 className="h-3 w-3" aria-hidden="true" />
              Active
            </Badge>
          )}
        </div>

        <dl className="grid grid-cols-2 gap-2 rounded-lg border border-border/60 bg-deep/60 p-3">
          <div>
            <dt className="text-[0.625rem] uppercase text-dim">Index</dt>
            <dd className="truncate font-mono text-bright">{item.index}</dd>
          </div>
          {item.sourcetype && (
            <div>
              <dt className="text-[0.625rem] uppercase text-dim">Sourcetype</dt>
              <dd className="truncate font-mono text-bright">{item.sourcetype}</dd>
            </div>
          )}
          <div>
            <dt className="text-[0.625rem] uppercase text-dim">Events</dt>
            <dd className="font-mono text-bright">{item.eventCount.toLocaleString()}</dd>
          </div>
          {typeof item.hostCount === "number" && (
            <div>
              <dt className="text-[0.625rem] uppercase text-dim">Hosts</dt>
              <dd className="font-mono text-bright">{item.hostCount}</dd>
            </div>
          )}
          <div className="col-span-2">
            <dt className="text-[0.625rem] uppercase text-dim">Last Seen</dt>
            <dd className="font-mono text-bright">
              <time dateTime={item.lastSeenAt} title={item.lastSeenAt}>
                {formatKnowledgeTimestamp(item.lastSeenAt, timezone)}
              </time>
            </dd>
          </div>
        </dl>

        {item.cimModels.length > 0 && (
          <div className="space-y-1.5">
            <div className="text-[0.6875rem] font-semibold text-muted-foreground">CIM Models</div>
            <div className="flex flex-wrap gap-1">
              {item.cimModels.map((cim) => (
                <Badge key={cim} variant="subtle" className="font-mono text-[10px]">
                  {cim}
                </Badge>
              ))}
            </div>
          </div>
        )}

        {item.sampleFields && item.sampleFields.length > 0 && (
          <div className="space-y-1.5">
            <div className="text-[0.6875rem] font-semibold text-muted-foreground">Sample Fields</div>
            <div className="flex flex-wrap gap-1">
              {item.sampleFields.map((field) => (
                <code
                  key={field}
                  className="rounded border border-border/60 bg-deep px-1.5 py-0.5 font-mono text-[10px] text-foreground"
                >
                  {field}
                </code>
              ))}
            </div>
          </div>
        )}

        <div className="space-y-1.5">
          <div className="text-[0.6875rem] font-semibold text-muted-foreground">Quick SPL Scope</div>
          <pre className="overflow-x-auto rounded border border-border/60 bg-deep p-2 font-mono text-[11px] text-cyan-bright">
            {splSnippet}
          </pre>
        </div>
      </div>

      <div className="flex items-center justify-end gap-1.5 border-t border-border-hairline px-4 py-2.5">
        <Button
          type="button"
          size="xs"
          variant="outline"
          onClick={() => {
            void navigator.clipboard?.writeText(splSnippet);
            onCopy?.(`Copied SPL scope: ${splSnippet}`);
          }}
          className="gap-1"
        >
          <Copy className="h-3 w-3" aria-hidden="true" />
          Copy SPL
        </Button>
        {onUseInThreatHunt && (
          <Button
            type="button"
            size="xs"
            onClick={() =>
              void onUseInThreatHunt(
                `Inspect Splunk telemetry (${splSnippet}) for tenant ${item.tenantId}`,
              )
            }
            className="gap-1"
          >
            <Sparkles className="h-3 w-3" aria-hidden="true" />
            Pivot in Hunt
          </Button>
        )}
      </div>
      </aside>
    </>
  );
}
