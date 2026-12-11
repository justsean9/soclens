import { useEffect, useRef, useState } from "react";
import { Check, Copy, Filter } from "lucide-react";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Card } from "../../components/ui/card";
import { JsonCodeBlock } from "../../components/ui/JsonCodeBlock";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "../../components/ui/tabs";
import type { ForensicAuditLog } from "../../types";
import type { LogStreamKind } from "./LogsFilterBar";

export interface NormalizedLogEntry {
  raw: ForensicAuditLog;
  id: string;
  stream: Exclude<LogStreamKind, "ALL">;
  level: "INFO" | "WARN" | "ERROR" | "BLOCKED" | "AUDIT";
  blocked: boolean;
  service: string;
  module: string;
  runId: string;
  formattedTime: string;
  ocsf: Record<string, unknown>;
}

interface ForensicInspectorProps {
  entry: NormalizedLogEntry | null;
  onFilterByRunId: (runId: string) => void;
}

export function ForensicInspector({ entry, onFilterByRunId }: ForensicInspectorProps) {
  const [tab, setTab] = useState<"overview" | "payload" | "raw">("overview");
  const [copiedTarget, setCopiedTarget] = useState<"raw" | "ocsf" | null>(null);
  const copyTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => {
    return () => {
      if (copyTimerRef.current) clearTimeout(copyTimerRef.current);
    };
  }, []);

  if (!entry) {
    return (
      <div className="flex h-full items-center justify-center p-6 text-xs text-muted-foreground">
        Select a forensic audit record on the left to inspect provenance, detail payload, and raw JSON.
      </div>
    );
  }

  function copyPayload(target: "raw" | "ocsf", payload: unknown) {
    void navigator.clipboard?.writeText(JSON.stringify(payload, null, 2));
    setCopiedTarget(target);
    if (copyTimerRef.current) clearTimeout(copyTimerRef.current);
    copyTimerRef.current = setTimeout(() => setCopiedTarget(null), 1400);
  }

  const kvItems: [string, string][] = [
    ["Timestamp", entry.formattedTime],
    ["Stream", entry.stream],
    ["Level", entry.level],
    ["Event Type", entry.raw.action],
    ["Service", entry.service],
    ["Module", entry.module],
    ["Run ID", entry.runId || "—"],
    ["Target", entry.raw.target || "—"],
    ["Blocked", entry.blocked ? "TRUE (Policy/Guard)" : "false"],
    ["Actor ID", entry.raw.actor || "system"],
    ["Status", entry.raw.status],
    ["Audit Entry ID", entry.id],
  ];

  return (
    <div className="flex h-full min-h-0 flex-col bg-background">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border/55 bg-header px-3.5 py-2">
        <div className="min-w-0">
          <strong className="block truncate text-xs text-bright">
            Forensic Inspector — {entry.raw.action} ({entry.id.slice(0, 12)})
          </strong>
        </div>
        <div className="flex items-center gap-1.5">
          {entry.runId && (
            <Button
              size="xs"
              variant="cyan"
              className="sl-win98-btn"
              onClick={() => onFilterByRunId(entry.runId)}
            >
              <Filter className="h-3 w-3" aria-hidden="true" />
              Filter Run ID
            </Button>
          )}
          <Button
            size="xs"
            variant="outline"
            className="sl-win98-btn"
            onClick={() => copyPayload("raw", entry.raw)}
          >
            {copiedTarget === "raw" ? (
              <Check className="h-3 w-3 text-ok-bright" aria-hidden="true" />
            ) : (
              <Copy className="h-3 w-3" aria-hidden="true" />
            )}
            {copiedTarget === "raw" ? "Copied" : "Copy Raw JSON"}
          </Button>
        </div>
      </div>

      <Tabs
        value={tab}
        onValueChange={(v) => setTab(v as typeof tab)}
        className="flex min-h-0 flex-1 flex-col"
      >
        <div className="border-b border-border/50 bg-bar px-3 py-1.5">
          <TabsList>
            <TabsTrigger value="overview">1. Overview &amp; Provenance</TabsTrigger>
            <TabsTrigger value="payload">2. Detail &amp; Payload</TabsTrigger>
            <TabsTrigger value="raw">3. Raw JSON</TabsTrigger>
          </TabsList>
        </div>

        <TabsContent value="overview" className="flex-1 space-y-3 overflow-y-auto p-3.5">
          <div className="grid grid-cols-2 gap-px overflow-hidden rounded-lg border border-border/55 bg-border/40 sm:grid-cols-3">
            {kvItems.map(([k, v]) => (
              <div
                key={k}
                className="bg-card px-2.5 py-2"
              >
                <div className="text-[9.5px] font-bold uppercase tracking-wider text-dim">
                  {k}
                </div>
                <div className="mt-0.5 break-all font-mono text-[11px] font-semibold text-bright">
                  {v}
                </div>
              </div>
            ))}
          </div>

          <Card className="sl-card space-y-1.5 border-border/60 bg-card p-3">
            <div className="flex items-center justify-between">
              <strong className="text-xs text-accent-soft">Summary &amp; Reason</strong>
              <Badge variant={entry.blocked ? "destructive" : "secondary"}>{entry.raw.status}</Badge>
            </div>
            <pre className="whitespace-pre-wrap break-words font-mono text-[11px] text-foreground">
              {entry.raw.detail || "No additional detail recorded."}
            </pre>
          </Card>
        </TabsContent>

        <TabsContent value="payload" className="flex-1 space-y-3 overflow-y-auto p-3.5">
          <Card className="sl-card space-y-1.5 border-border/60 bg-card p-3">
            <strong className="text-xs text-accent-soft">Event Detail Payload</strong>
            <pre className="overflow-x-auto whitespace-pre-wrap break-words rounded-md bg-deep/85 p-2.5 font-mono text-[11px] text-foreground">
              {entry.raw.detail || "(empty)"}
            </pre>
          </Card>
          <Card className="sl-card space-y-2 border-border/60 bg-card p-3">
            <div className="flex items-center justify-between gap-2">
              <strong className="text-xs text-cyan-bright">OCSF v1.3.0 Canonical Mapping</strong>
              <Button
                size="xs"
                variant="outline"
                className="sl-win98-btn h-6 px-2 text-[10.5px]"
                onClick={() => copyPayload("ocsf", entry.ocsf)}
              >
                {copiedTarget === "ocsf" ? (
                  <Check className="h-3 w-3 text-ok-bright" aria-hidden="true" />
                ) : (
                  <Copy className="h-3 w-3" aria-hidden="true" />
                )}
                {copiedTarget === "ocsf" ? "Copied OCSF" : "Copy OCSF"}
              </Button>
            </div>
            <JsonCodeBlock
              key={`${entry.id}-ocsf`}
              data={entry.ocsf}
              ariaLabel="OCSF v1.3.0 Canonical Mapping JSON"
            />
          </Card>
        </TabsContent>

        <TabsContent value="raw" className="flex-1 overflow-auto p-3.5">
          <Card className="sl-card space-y-2 border-border/60 bg-card p-3">
            <strong className="text-xs text-accent-soft">Raw Forensic Record (JSON)</strong>
            <JsonCodeBlock
              key={`${entry.id}-raw`}
              data={entry.raw}
              ariaLabel="Raw Forensic Record JSON"
            />
          </Card>
        </TabsContent>
      </Tabs>
    </div>
  );
}
