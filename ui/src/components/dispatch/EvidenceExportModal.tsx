import { useEffect, useState } from "react";
import { CheckCircle2, Copy, Download, FileText, Loader2, ShieldCheck } from "lucide-react";
import { Badge } from "../ui/badge";
import { Button } from "../ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "../ui/dialog";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "../ui/tabs";
import { Textarea } from "../ui/textarea";
import { copyTextSafely, downloadBlobSafely } from "../../lib/clipboard";
import {
  caseExportApi,
  type CaseExportFormat,
  type CaseExportOutput,
} from "../../ipc/caseExportApi";
import { useSafeTimeout } from "../../hooks/useSafeTimeout";

export interface EvidenceExportModalProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  scopeType: "queue" | "channel";
  scopeId: string;
  fallbackTitle?: string;
  fallbackSummary?: string;
}

export function EvidenceExportModal({
  open,
  onOpenChange,
  scopeType,
  scopeId,
  fallbackTitle,
  fallbackSummary,
}: EvidenceExportModalProps) {
  const [format, setFormat] = useState<CaseExportFormat>("markdown");
  const [loading, setLoading] = useState(false);
  const [bundle, setBundle] = useState<CaseExportOutput | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);
  const scheduleTimeout = useSafeTimeout();

  useEffect(() => {
    if (!open || !scopeId) return;
    let cancelled = false;
    setLoading(true);
    setError(null);
    setCopied(false);
    void caseExportApi
      .exportBundle({
        scopeType,
        scopeId,
        format,
        fallbackTitle,
        fallbackSummary,
      })
      .then((out) => {
        if (!cancelled) setBundle(out);
      })
      .catch((e) => {
        if (!cancelled) setError(String(e));
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [open, scopeType, scopeId, format, fallbackTitle, fallbackSummary]);

  async function handleCopy() {
    if (!bundle) return;
    const ok = await copyTextSafely(bundle.content);
    if (ok) {
      setCopied(true);
      scheduleTimeout(() => setCopied(false), 2000);
    } else {
      setError("Clipboard copy failed. Use Download or copy from the preview box.");
    }
  }

  function handleDownload() {
    if (!bundle) return;
    downloadBlobSafely(bundle.content, bundle.filename, bundle.mime_type);
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="flex max-h-[90vh] max-w-2xl flex-col overflow-hidden" data-testid="evidence-export-modal">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2 text-sm">
            <FileText className="h-4 w-4 text-cyan-bright" />
            <span>Redacted Evidence Locker &amp; Case Export</span>
            <Badge variant="ok" className="text-[0.625rem]">
              <ShieldCheck className="mr-1 h-3 w-3" />
              Secret-Scrubbed
            </Badge>
          </DialogTitle>
          <DialogDescription className="text-xs">
            Export this {scopeType === "queue" ? "alert investigation" : "threat hunt"} as an
            Executive Markdown Brief, OCSF v1.3.0 Security Finding, or STIX 2.1 Bundle.
          </DialogDescription>
        </DialogHeader>

        <Tabs
          value={format}
          onValueChange={(v) => setFormat(v as CaseExportFormat)}
          className="flex min-h-0 flex-1 flex-col overflow-hidden"
        >
          <TabsList className="grid w-full shrink-0 grid-cols-3">
            <TabsTrigger value="markdown" data-testid="export-fmt-markdown">
              Markdown Brief
            </TabsTrigger>
            <TabsTrigger value="ocsf_json" data-testid="export-fmt-ocsf">
              OCSF v1.3 JSON
            </TabsTrigger>
            <TabsTrigger value="stix2_json" data-testid="export-fmt-stix">
              STIX 2.1 Bundle
            </TabsTrigger>
          </TabsList>

          <TabsContent value={format} className="mt-2 min-h-0 flex-1 overflow-y-auto">
            {loading ? (
              <div role="status" className="flex h-56 items-center justify-center text-xs text-muted-foreground">
                <Loader2 className="mr-2 h-4 w-4 animate-spin" />
                <span>Generating redacted bundle...</span>
              </div>
            ) : error ? (
              <div role="alert" className="rounded border border-destructive/40 bg-destructive-bg/30 p-3 text-xs text-destructive-bright">
                {error}
              </div>
            ) : (
              <div className="space-y-2">
                <div className="flex items-center justify-between text-[0.6875rem] text-muted-foreground">
                  <span className="font-mono">{bundle?.filename}</span>
                  <span>Redactions applied: {bundle?.redaction_count ?? 0}</span>
                </div>
                <Textarea
                  readOnly
                  aria-label="Exported evidence preview"
                  rows={12}
                  value={bundle?.content ?? ""}
                  className="font-mono text-[0.6875rem]"
                  data-testid="evidence-export-preview"
                />
              </div>
            )}
          </TabsContent>
        </Tabs>

        <DialogFooter>
          <Button type="button" variant="outline" size="sm" onClick={() => onOpenChange(false)}>
            Close
          </Button>
          <Button
            type="button"
            variant="outline"
            size="sm"
            disabled={!bundle}
            onClick={() => void handleCopy()}
            data-testid="evidence-export-copy"
          >
            {copied ? (
              <CheckCircle2 className="mr-1.5 h-3.5 w-3.5 text-ok-bright" />
            ) : (
              <Copy className="mr-1.5 h-3.5 w-3.5" />
            )}
            <span>{copied ? "Copied" : "Copy"}</span>
          </Button>
          <Button
            type="button"
            size="sm"
            disabled={!bundle}
            onClick={handleDownload}
            data-testid="evidence-export-download"
          >
            <Download className="mr-1.5 h-3.5 w-3.5" />
            <span>Download</span>
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
