import { useEffect, useRef, useState } from "react";
import { AlertCircle, Check, Copy, Filter } from "lucide-react";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Card } from "../../components/ui/card";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "../../components/ui/tabs";
import type { NormalizedLogEntry } from "./logUtils";

export type { NormalizedLogEntry };

interface ForensicInspectorProps {
  entry: NormalizedLogEntry | null;
  onFilterByRunId: (runId: string) => void;
}

type CopyStatus = "idle" | "copied" | "failed";

const COPY_FEEDBACK_MS = 1600;

export function ForensicInspector({ entry, onFilterByRunId }: ForensicInspectorProps) {
  const [tab, setTab] = useState<"overview" | "payload" | "raw">("overview");
  const [copyStatus, setCopyStatus] = useState<CopyStatus>("idle");
  const copyTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const copySeqRef = useRef(0);
  const mountedRef = useRef(true);

  function clearCopyTimer() {
    if (copyTimerRef.current !== null) {
      clearTimeout(copyTimerRef.current);
      copyTimerRef.current = null;
    }
  }

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      copySeqRef.current += 1;
      clearCopyTimer();
    };
  }, []);

  useEffect(() => {
    copySeqRef.current += 1;
    setCopyStatus("idle");
    clearCopyTimer();
  }, [entry?.id]);

  if (!entry) {
    return (
      <div className="flex h-full items-center justify-center p-6 text-xs text-muted-foreground">
        Select a forensic audit record to inspect provenance, detail payload, and raw JSON.
      </div>
    );
  }

  async function handleCopyJson() {
    if (!entry) return;
    const seq = ++copySeqRef.current;
    clearCopyTimer();

    const hasClipboard =
      typeof navigator !== "undefined" && typeof navigator.clipboard?.writeText === "function";

    if (!hasClipboard) {
      setCopyStatus("failed");
      copyTimerRef.current = setTimeout(() => {
        if (mountedRef.current && copySeqRef.current === seq) setCopyStatus("idle");
        copyTimerRef.current = null;
      }, COPY_FEEDBACK_MS);
      return;
    }

    try {
      await navigator.clipboard.writeText(JSON.stringify(entry.raw, null, 2));
      if (!mountedRef.current || copySeqRef.current !== seq) return;
      setCopyStatus("copied");
    } catch {
      if (!mountedRef.current || copySeqRef.current !== seq) return;
      setCopyStatus("failed");
    }

    clearCopyTimer();
    copyTimerRef.current = setTimeout(() => {
      if (mountedRef.current && copySeqRef.current === seq) setCopyStatus("idle");
      copyTimerRef.current = null;
    }, COPY_FEEDBACK_MS);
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
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border bg-header px-3.5 py-2.5">
        <div className="min-w-0">
          <strong className="block truncate text-xs text-bright">
            Forensic Inspector — {entry.raw.action} ({(entry.id || "").slice(0, 12)})
          </strong>
        </div>
        <div className="flex items-center gap-1.5">
          {entry.runId && (
            <Button
              type="button"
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
            type="button"
            size="xs"
            variant={copyStatus === "failed" ? "destructive" : "outline"}
            className="sl-win98-btn"
            onClick={() => void handleCopyJson()}
          >
            {copyStatus === "copied" ? (
              <Check className="h-3 w-3 text-ok-bright" aria-hidden="true" />
            ) : copyStatus === "failed" ? (
              <AlertCircle className="h-3 w-3 text-destructive-bright" aria-hidden="true" />
            ) : (
              <Copy className="h-3 w-3" aria-hidden="true" />
            )}
            <span>
              {copyStatus === "copied"
                ? "Copied"
                : copyStatus === "failed"
                  ? "Copy failed"
                  : "Copy Raw JSON"}
            </span>
          </Button>
          <span role="status" aria-live="polite" className="sr-only">
            {copyStatus === "copied"
              ? "Raw JSON copied to clipboard"
              : copyStatus === "failed"
                ? "Clipboard copy failed"
                : ""}
          </span>
        </div>
      </div>

      <Tabs
        value={tab}
        onValueChange={(v) => setTab(v as typeof tab)}
        className="flex min-h-0 flex-1 flex-col"
      >
        <div className="border-b border-border bg-bar px-3 py-1.5">
          <TabsList>
            <TabsTrigger value="overview">1. Overview &amp; Provenance</TabsTrigger>
            <TabsTrigger value="payload">2. Detail &amp; Payload</TabsTrigger>
            <TabsTrigger value="raw">3. Raw JSON</TabsTrigger>
          </TabsList>
        </div>

        <TabsContent value="overview" className="flex-1 space-y-3 overflow-y-auto p-3.5">
          <dl className="grid grid-cols-2 gap-2 sm:grid-cols-3">
            {kvItems.map(([k, v]) => (
              <div
                key={k}
                className="rounded border border-border bg-card px-2.5 py-2"
              >
                <dt className="text-[9.5px] font-bold uppercase tracking-wider text-dim">
                  {k}
                </dt>
                <dd className="mt-0.5 break-all font-mono text-[11px] font-semibold text-bright">
                  {v}
                </dd>
              </div>
            ))}
          </dl>

          <Card className="sl-card space-y-1.5 border-border bg-card p-3">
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
          <Card className="sl-card space-y-1.5 border-border bg-card p-3">
            <strong className="text-xs text-accent-soft">Event Detail Payload</strong>
            <pre className="overflow-x-auto whitespace-pre-wrap break-words rounded border border-border bg-deep p-2.5 font-mono text-[11px] text-foreground">
              {entry.raw.detail || "(empty)"}
            </pre>
          </Card>
          <Card className="sl-card space-y-1.5 border-border bg-card p-3">
            <strong className="text-xs text-cyan-bright">OCSF v1.3.0 Canonical Mapping</strong>
            <pre className="overflow-x-auto rounded border border-border bg-deep p-2.5 font-mono text-[11px] text-foreground">
              {JSON.stringify(entry.ocsf, null, 2)}
            </pre>
          </Card>
        </TabsContent>

        <TabsContent value="raw" className="flex-1 overflow-auto p-3.5">
          <Card className="sl-card space-y-1.5 border-border bg-card p-3">
            <strong className="text-xs text-accent-soft">Raw Forensic Record (JSON)</strong>
            <pre className="overflow-x-auto rounded border border-border bg-deep p-2.5 font-mono text-[11px] text-foreground">
              {JSON.stringify(entry.raw, null, 2)}
            </pre>
          </Card>
        </TabsContent>
      </Tabs>
    </div>
  );
}
