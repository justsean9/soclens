import { useEffect, useRef, useState } from "react";
import { AlertCircle, Check, Copy, Filter, X } from "lucide-react";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Card } from "../../components/ui/card";
import { JsonCodeBlock } from "../../components/ui/JsonCodeBlock";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "../../components/ui/tabs";
import type { NormalizedLogEntry } from "./logUtils";

export type { NormalizedLogEntry };

interface ForensicInspectorProps {
  entry: NormalizedLogEntry | null;
  onFilterByRunId: (runId: string) => void;
  onClose?: () => void;
}

type CopyTarget = "raw" | "ocsf";

interface CopyState {
  target: CopyTarget;
  status: "copied" | "failed";
}

const COPY_FEEDBACK_MS = 1600;

export function ForensicInspector({ entry, onFilterByRunId, onClose }: ForensicInspectorProps) {
  const [tab, setTab] = useState<"overview" | "payload" | "raw">("overview");
  const [copyState, setCopyState] = useState<CopyState | null>(null);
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
    setCopyState(null);
    clearCopyTimer();
  }, [entry?.id]);

  if (!entry) {
    return (
      <div className="flex h-full items-center justify-center p-6 text-xs text-muted-foreground">
        Select a forensic audit record to inspect provenance, detail payload, and raw JSON.
      </div>
    );
  }

  async function copyPayload(target: CopyTarget, payload: unknown) {
    const seq = ++copySeqRef.current;
    clearCopyTimer();

    const hasClipboard =
      typeof navigator !== "undefined" && typeof navigator.clipboard?.writeText === "function";

    if (!hasClipboard) {
      setCopyState({ target, status: "failed" });
      copyTimerRef.current = setTimeout(() => {
        if (mountedRef.current && copySeqRef.current === seq) setCopyState(null);
        copyTimerRef.current = null;
      }, COPY_FEEDBACK_MS);
      return;
    }

    try {
      await navigator.clipboard.writeText(JSON.stringify(payload, null, 2));
      if (!mountedRef.current || copySeqRef.current !== seq) return;
      setCopyState({ target, status: "copied" });
    } catch {
      if (!mountedRef.current || copySeqRef.current !== seq) return;
      setCopyState({ target, status: "failed" });
    }

    clearCopyTimer();
    copyTimerRef.current = setTimeout(() => {
      if (mountedRef.current && copySeqRef.current === seq) setCopyState(null);
      copyTimerRef.current = null;
    }, COPY_FEEDBACK_MS);
  }

  const rawStatus = copyState?.target === "raw" ? copyState.status : "idle";
  const ocsfStatus = copyState?.target === "ocsf" ? copyState.status : "idle";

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

  const liveAnnouncement =
    copyState?.status === "copied"
      ? copyState.target === "ocsf"
        ? "OCSF JSON copied to clipboard"
        : "Raw JSON copied to clipboard"
      : copyState?.status === "failed"
        ? "Clipboard copy failed"
        : "";

  return (
    <div className="flex h-full min-h-0 flex-col bg-background">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border/55 bg-header px-3.5 py-2">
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
            variant={rawStatus === "failed" ? "destructive" : "outline"}
            className="sl-win98-btn"
            onClick={() => void copyPayload("raw", entry.raw)}
          >
            {rawStatus === "copied" ? (
              <Check className="h-3 w-3 text-ok-bright" aria-hidden="true" />
            ) : rawStatus === "failed" ? (
              <AlertCircle className="h-3 w-3 text-destructive-bright" aria-hidden="true" />
            ) : (
              <Copy className="h-3 w-3" aria-hidden="true" />
            )}
            <span>
              {rawStatus === "copied"
                ? "Copied"
                : rawStatus === "failed"
                  ? "Copy failed"
                  : "Copy Raw JSON"}
            </span>
          </Button>
          <span role="status" aria-live="polite" className="sr-only">
            {liveAnnouncement}
          </span>
          {onClose && (
            <Button
              type="button"
              size="xs"
              variant="ghost"
              aria-label="Close inspector"
              onClick={onClose}
              className="h-6 w-6 p-0 text-muted-foreground hover:text-bright"
            >
              <X className="h-3.5 w-3.5" aria-hidden="true" />
            </Button>
          )}
        </div>
      </div>

      <Tabs
        value={tab}
        onValueChange={(v) => setTab(v as typeof tab)}
        className="flex min-h-0 flex-1 flex-col"
      >
        <div className="border-b border-border/50 bg-bar px-3 py-1.5">
          <TabsList>
            <TabsTrigger value="overview">Overview &amp; Provenance</TabsTrigger>
            <TabsTrigger value="payload">Detail &amp; Payload</TabsTrigger>
            <TabsTrigger value="raw">Raw JSON</TabsTrigger>
          </TabsList>
        </div>

        <TabsContent value="overview" className="flex-1 space-y-3 overflow-y-auto p-3.5">
          <dl className="grid grid-cols-2 gap-px overflow-hidden rounded-lg border border-border/55 bg-border/40 sm:grid-cols-3">
            {kvItems.map(([k, v]) => (
              <div key={k} className="bg-card px-2.5 py-2">
                <dt className="text-[0.59375rem] font-bold uppercase tracking-wider text-dim">
                  {k}
                </dt>
                <dd className="mt-0.5 break-all font-mono text-[0.6875rem] font-semibold text-bright">
                  {v}
                </dd>
              </div>
            ))}
          </dl>

          <Card className="sl-card space-y-1.5 border-border/60 bg-card p-3">
            <div className="flex items-center justify-between">
              <strong className="text-xs text-accent-soft">Summary &amp; Reason</strong>
              <Badge variant={entry.blocked ? "destructive" : "secondary"}>{entry.raw.status}</Badge>
            </div>
            <pre className="whitespace-pre-wrap break-words font-mono text-[0.6875rem] text-foreground">
              {entry.raw.detail || "No additional detail recorded."}
            </pre>
          </Card>
        </TabsContent>

        <TabsContent value="payload" className="flex-1 space-y-3 overflow-y-auto p-3.5">
          <Card className="sl-card space-y-1.5 border-border/60 bg-card p-3">
            <strong className="text-xs text-accent-soft">Event Detail Payload</strong>
            <pre className="overflow-x-auto whitespace-pre-wrap break-words rounded-md bg-deep/85 p-2.5 font-mono text-[0.6875rem] text-foreground">
              {entry.raw.detail || "(empty)"}
            </pre>
          </Card>
          <Card className="sl-card space-y-2 border-border/60 bg-card p-3">
            <div className="flex items-center justify-between gap-2">
              <strong className="text-xs text-cyan-bright">OCSF v1.3.0 Canonical Mapping</strong>
              <Button
                type="button"
                size="xs"
                variant={ocsfStatus === "failed" ? "destructive" : "outline"}
                className="sl-win98-btn h-6 px-2 text-[0.65625rem]"
                onClick={() => void copyPayload("ocsf", entry.ocsf)}
              >
                {ocsfStatus === "copied" ? (
                  <Check className="h-3 w-3 text-ok-bright" aria-hidden="true" />
                ) : ocsfStatus === "failed" ? (
                  <AlertCircle className="h-3 w-3 text-destructive-bright" aria-hidden="true" />
                ) : (
                  <Copy className="h-3 w-3" aria-hidden="true" />
                )}
                <span>
                  {ocsfStatus === "copied"
                    ? "Copied OCSF"
                    : ocsfStatus === "failed"
                      ? "Copy failed"
                      : "Copy OCSF"}
                </span>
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
