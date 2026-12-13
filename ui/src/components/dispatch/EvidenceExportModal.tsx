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
import { Tabs, TabsList, TabsTrigger } from "../ui/tabs";
import { Textarea } from "../ui/textarea";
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
      .then((out) => setBundle(out))
      .catch((e) => setError(String(e)))
      .finally(() => setLoading(false));
  }, [open, scopeType, scopeId, format, fallbackTitle, fallbackSummary]);

  function handleCopy() {
    if (!bundle) return;
    void navigator.clipboard?.writeText(bundle.content);
    setCopied(true);
    scheduleTimeout(() => setCopied(false), 2000);
  }

  function handleDownload() {
    if (!bundle) return;
    const blob = new Blob([bundle.content], { type: bundle.mime_type });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = bundle.filename;
    a.click();
    URL.revokeObjectURL(url);
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-2xl" data-testid="evidence-export-modal">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2 text-sm">
            <FileText className="h-4 w-4 text-cyan-bright" />
            <span>Redacted Evidence Locker &amp; Case Export</span>
            <Badge variant="ok" className="text-[10px]">
              <ShieldCheck className="mr-1 h-3 w-3" />
              Secret-Scrubbed
            </Badge>
          </DialogTitle>
          <DialogDescription className="text-xs">
            Export this {scopeType === "queue" ? "alert investigation" : "threat hunt"} as an
            Executive Markdown Brief, OCSF v1.3.0 Security Finding, or STIX 2.1 Bundle.
          </DialogDescription>
        </DialogHeader>

        <Tabs value={format} onValueChange={(v) => setFormat(v as CaseExportFormat)}>
          <TabsList className="grid w-full grid-cols-3">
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
        </Tabs>

        {loading ? (
          <div className="flex h-56 items-center justify-center text-xs text-muted-foreground">
            <Loader2 className="mr-2 h-4 w-4 animate-spin" />
            <span>Generating redacted bundle...</span>
          </div>
        ) : error ? (
          <div className="rounded border border-destructive/40 bg-destructive/10 p-3 text-xs text-destructive">
            {error}
          </div>
        ) : (
          <div className="space-y-2">
            <div className="flex items-center justify-between text-[11px] text-muted-foreground">
              <span className="font-mono">{bundle?.filename}</span>
              <span>Redactions applied: {bundle?.redaction_count ?? 0}</span>
            </div>
            <Textarea
              readOnly
              rows={12}
              value={bundle?.content ?? ""}
              className="font-mono text-[11px]"
              data-testid="evidence-export-preview"
            />
          </div>
        )}

        <DialogFooter>
          <Button type="button" variant="outline" size="sm" onClick={() => onOpenChange(false)}>
            Close
          </Button>
          <Button
            type="button"
            variant="outline"
            size="sm"
            disabled={!bundle}
            onClick={handleCopy}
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
