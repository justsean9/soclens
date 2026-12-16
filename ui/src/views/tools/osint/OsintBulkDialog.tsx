import { useMemo, useState } from "react";
import { Copy, Play } from "lucide-react";
import { Badge } from "../../../components/ui/badge";
import { Button } from "../../../components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "../../../components/ui/dialog";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "../../../components/ui/table";
import { Textarea } from "../../../components/ui/textarea";
import { soclensApi } from "../../../ipc/client";
import { copyTextSafely } from "../../../lib/clipboard";
import type { OsintLookupBundle } from "../../../types";
import {
  computeCompositeVerdict,
  defangIndicator,
  detectIndicatorKind,
  escapeMarkdownInline,
} from "./osintTypes";

interface OsintBulkDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onSelectBundle: (bundle: OsintLookupBundle) => void;
  onStatus: (msg: string) => void;
}

const MAX_BULK_ITEMS = 10;

export function OsintBulkDialog({
  open,
  onOpenChange,
  onSelectBundle,
  onStatus,
}: OsintBulkDialogProps) {
  const [rawText, setRawText] = useState("");
  const [running, setRunning] = useState(false);
  const [progress, setProgress] = useState({ done: 0, total: 0 });
  const [results, setResults] = useState<OsintLookupBundle[]>([]);

  const parsedTargets = useMemo(() => {
    const tokens = rawText
      .split(/[\n,\s]+/)
      .map((t) => t.trim())
      .filter(Boolean);
    const seen = new Set<string>();
    const list: ReturnType<typeof detectIndicatorKind>[] = [];
    for (const tok of tokens) {
      const info = detectIndicatorKind(tok);
      const key = info.normalized.toLowerCase();
      if (!key || seen.has(key)) continue;
      seen.add(key);
      list.push(info);
      if (list.length >= MAX_BULK_ITEMS) break;
    }
    return list;
  }, [rawText]);

  const runnableTargets = parsedTargets.filter((t) => !t.isBlockedPrivate && t.kind !== "unknown");
  const blockedCount = parsedTargets.filter((t) => t.isBlockedPrivate).length;

  async function handleRunBatch() {
    if (runnableTargets.length === 0) return;
    setRunning(true);
    setResults([]);
    setProgress({ done: 0, total: runnableTargets.length });
    const collected: OsintLookupBundle[] = [];
    try {
      for (let i = 0; i < runnableTargets.length; i += 1) {
        const target = runnableTargets[i]!;
        const bundle = await soclensApi.lookupIocIntel(target.normalized);
        collected.push(bundle);
        setResults([...collected]);
        setProgress({ done: i + 1, total: runnableTargets.length });
      }
      onStatus(`Batch OSINT enrichment completed (${collected.length} indicators).`);
    } catch (err) {
      onStatus(`Batch lookup failed: ${String(err)}`);
    } finally {
      setRunning(false);
    }
  }

  function handleCopyBatchMarkdown() {
    const lines = [
      "| Indicator | Kind | Verdict | Active Hits | Max Score |",
      "| :--- | :--- | :--- | ---: | ---: |",
    ];
    for (const b of results) {
      const c = computeCompositeVerdict(b);
      lines.push(
        `| \`${escapeMarkdownInline(defangIndicator(b.indicator))}\` | ${escapeMarkdownInline(b.kind)} | ${escapeMarkdownInline(c.label)} | ${c.activeHits.length} | ${c.maxScore ?? "—"} |`,
      );
    }
    void copyTextSafely(lines.join("\n")).then((ok) =>
      onStatus(ok ? "Copied batch Markdown table." : "Clipboard unavailable."),
    );
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-2xl">
        <DialogHeader>
          <DialogTitle className="text-sm font-semibold text-bright">
            Bulk IOC Enrichment (Up to {MAX_BULK_ITEMS} Indicators)
          </DialogTitle>
          <DialogDescription className="text-xs text-muted-foreground">
            Paste IPs, domains, URLs, hashes, or CVEs separated by newlines or commas. Private RFC
            1918 and local addresses are skipped automatically.
          </DialogDescription>
        </DialogHeader>

        <div className="space-y-3">
          <Textarea
            aria-label="Bulk IOC indicators"
            rows={4}
            className="font-mono text-xs"
            placeholder={"1.1.1.1\nexample.com\nCVE-2024-3094"}
            value={rawText}
            onChange={(e) => setRawText(e.target.value)}
            disabled={running}
          />

          <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
            <div className="flex flex-wrap items-center gap-2 text-muted-foreground">
              <span className="tabular-nums">{runnableTargets.length} ready</span>
              {blockedCount > 0 && (
                <Badge variant="warn" className="text-[0.625rem]">
                  {blockedCount} private/blocked skipped
                </Badge>
              )}
              {running && (
                <span className="font-mono text-[0.6875rem] tabular-nums text-cyan-bright">
                  Enriching {progress.done}/{progress.total}...
                </span>
              )}
            </div>

            <div className="flex items-center gap-2">
              {results.length > 0 && (
                <Button type="button" size="xs" variant="outline" onClick={handleCopyBatchMarkdown}>
                  <Copy className="mr-1 h-3 w-3" aria-hidden="true" />
                  Copy Table MD
                </Button>
              )}
              <Button
                type="button"
                size="sm"
                disabled={running || runnableTargets.length === 0}
                onClick={() => void handleRunBatch()}
              >
                <Play className="mr-1.5 h-3.5 w-3.5" aria-hidden="true" />
                {running ? "Running..." : `Enrich ${runnableTargets.length}`}
              </Button>
            </div>
          </div>

          {results.length > 0 && (
            <div className="max-h-[260px] overflow-y-auto rounded border border-border/60 bg-deep">
              <Table>
                <caption className="sr-only">Bulk IOC enrichment results</caption>
                <TableHeader>
                  <TableRow>
                    <TableHead scope="col" className="text-[0.6875rem]">Indicator</TableHead>
                    <TableHead scope="col" className="text-[0.6875rem]">Type</TableHead>
                    <TableHead scope="col" className="text-[0.6875rem]">Verdict</TableHead>
                    <TableHead scope="col" className="text-right text-[0.6875rem]">Action</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {results.map((b) => {
                    const c = computeCompositeVerdict(b);
                    const varBadge =
                      c.level === "malicious"
                        ? "destructive"
                        : c.level === "suspicious"
                          ? "warn"
                          : c.level === "clean"
                            ? "ok"
                            : "cyan";
                    return (
                      <TableRow key={b.indicator}>
                        <TableCell className="font-mono text-[0.6875rem] text-bright">
                          {b.indicator}
                        </TableCell>
                        <TableCell className="text-[0.6875rem] uppercase text-muted-foreground">
                          {b.kind}
                        </TableCell>
                        <TableCell>
                          <Badge variant={varBadge} className="text-[0.6rem]">
                            {c.label}
                          </Badge>
                        </TableCell>
                        <TableCell className="text-right">
                          <Button
                            type="button"
                            size="xs"
                            variant="ghost"
                            onClick={() => {
                              onSelectBundle(b);
                              onOpenChange(false);
                            }}
                          >
                            Open
                          </Button>
                        </TableCell>
                      </TableRow>
                    );
                  })}
                </TableBody>
              </Table>
            </div>
          )}
        </div>
      </DialogContent>
    </Dialog>
  );
}
