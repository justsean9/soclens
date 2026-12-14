import { Copy, ExternalLink } from "lucide-react";
import { Badge } from "../../../components/ui/badge";
import { Button } from "../../../components/ui/button";
import { JsonCodeBlock } from "../../../components/ui/JsonCodeBlock";
import {
  Sheet,
  SheetContent,
  SheetDescription,
  SheetHeader,
  SheetTitle,
} from "../../../components/ui/sheet";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "../../../components/ui/table";
import { soclensApi } from "../../../ipc/client";
import { copyTextSafely } from "../../../lib/clipboard";
import type { OsintFeedHit } from "../../../types";
import { classifyHitBucket, isSafeExternalHttpsUrl } from "./osintTypes";

interface OsintFeedInspectorSheetProps {
  hit: OsintFeedHit | null;
  onClose: () => void;
  onPivotIndicator: (indicator: string) => void;
  onStatus: (msg: string) => void;
}

export function OsintFeedInspectorSheet({
  hit,
  onClose,
  onPivotIndicator,
  onStatus,
}: OsintFeedInspectorSheetProps) {
  const bucket = hit ? classifyHitBucket(hit) : "info";
  const badgeVariant =
    bucket === "malicious"
      ? "destructive"
      : bucket === "suspicious"
        ? "warn"
        : bucket === "clean"
          ? "ok"
          : bucket === "info"
            ? "cyan"
            : "secondary";

  const rawJson = hit?.raw_data ? JSON.stringify(hit.raw_data, null, 2) : null;

  return (
    <Sheet open={Boolean(hit)} onOpenChange={(open) => { if (!open) onClose(); }}>
      <SheetContent className="flex w-full flex-col gap-4 overflow-y-auto sm:max-w-xl">
        {hit && (
          <>
            <SheetHeader>
              <div className="flex flex-wrap items-center gap-2">
                <SheetTitle className="text-base text-bright">
                  {hit.display_name || hit.feed}
                </SheetTitle>
                <Badge variant={badgeVariant} className="capitalize">
                  {hit.verdict}
                </Badge>
                {typeof hit.latency_ms === "number" && hit.latency_ms > 0 && (
                  <span className="font-mono text-[0.6875rem] tabular-nums text-dim">
                    {hit.latency_ms} ms
                  </span>
                )}
              </div>
              <SheetDescription className="text-xs leading-relaxed text-muted-foreground">
                {hit.summary}
              </SheetDescription>
            </SheetHeader>

            <div className="flex flex-wrap items-center gap-2">
              {rawJson && (
                <Button
                  type="button"
                  size="xs"
                  variant="outline"
                  onClick={() => {
                    void copyTextSafely(rawJson).then((ok) =>
                      onStatus(ok ? "Copied feed JSON payload." : "Clipboard unavailable."),
                    );
                  }}
                >
                  <Copy className="mr-1 h-3 w-3" aria-hidden="true" />
                  Copy JSON
                </Button>
              )}
              {isSafeExternalHttpsUrl(hit.external_url) && (
                <Button
                  type="button"
                  size="xs"
                  variant="outline"
                  onClick={() => {
                    const url = hit.external_url;
                    if (!isSafeExternalHttpsUrl(url)) return;
                    void soclensApi
                      .openOsintExternalUrl(url)
                      .then(() => onStatus(`Opened ${hit.display_name || hit.feed} in browser.`))
                      .catch((err) => onStatus(`Could not open provider portal: ${String(err)}`));
                  }}
                >
                  <ExternalLink className="mr-1 h-3 w-3" aria-hidden="true" />
                  Open Provider Portal
                </Button>
              )}
            </div>

            {hit.metrics && hit.metrics.length > 0 && (
              <div className="rounded border border-border/60 bg-deep">
                <Table>
                  <caption className="sr-only">
                    Structured telemetry fields for {hit.display_name || hit.feed}
                  </caption>
                  <TableHeader>
                    <TableRow>
                      <TableHead scope="col" className="w-[150px] text-[0.6875rem]">
                        Field
                      </TableHead>
                      <TableHead scope="col" className="text-[0.6875rem]">
                        Value
                      </TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {hit.metrics.map((m, idx) => (
                      <TableRow key={`${m.label}-${idx}`}>
                        <TableCell className="align-top text-[0.6875rem] font-medium text-muted-foreground">
                          {m.label}
                        </TableCell>
                        <TableCell className="break-words font-mono text-[0.6875rem] text-bright">
                          {m.value}
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </div>
            )}

            {hit.tags && hit.tags.length > 0 && (
              <div className="space-y-1.5">
                <div className="text-[0.6875rem] font-medium text-muted-foreground">
                  Extracted Tags &amp; Pivotable Indicators
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {hit.tags.map((tag, idx) => {
                    const isPivotable =
                      /^CVE-\d{4}-\d{4,7}$/i.test(tag) ||
                      /^[a-z0-9.-]+\.[a-z]{2,}$/i.test(tag);
                    return isPivotable ? (
                      <button
                        key={`${tag}-${idx}`}
                        type="button"
                        onClick={() => {
                          onClose();
                          onPivotIndicator(tag);
                        }}
                        className="rounded border border-cyan/40 bg-deep px-2 py-0.5 font-mono text-[0.65625rem] text-cyan-bright hover:bg-accent"
                      >
                        {tag}
                      </button>
                    ) : (
                      <Badge key={`${tag}-${idx}`} variant="meta" className="font-mono text-[0.625rem]">
                        {tag}
                      </Badge>
                    );
                  })}
                </div>
              </div>
            )}

            {rawJson && (
              <div className="space-y-1.5">
                <div className="text-[0.6875rem] font-medium text-muted-foreground">
                  Sanitized Provider Response
                </div>
                <JsonCodeBlock data={hit.raw_data} maxHeightClassName="max-h-[280px]" />
              </div>
            )}
          </>
        )}
      </SheetContent>
    </Sheet>
  );
}
