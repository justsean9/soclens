import { useEffect } from "react";
import { Copy, FileCode2, ShieldAlert, X } from "lucide-react";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { pushToast } from "../../components/redesign/toastStore";
import { copyTextSafely } from "../../lib/clipboard";
import { maskOptimisticPrompt } from "../../lib/promptRedaction";
import type { ThreatDetailSelection } from "./threatTypes";

export interface ThreatDetailDrawerProps {
  item: ThreatDetailSelection | null;
  onClose: () => void;
  onOpenSigmaStudio?: (yaml: string, title?: string) => void;
}

/**
 * Detached Elevation 2 inspector drawer for Recorded Future CTI records.
 * Renders all untrusted external threat-intelligence fields strictly as plain text.
 */
export function ThreatDetailDrawer({
  item,
  onClose,
  onOpenSigmaStudio,
}: ThreatDetailDrawerProps) {
  useEffect(() => {
    if (!item) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        onClose();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [item, onClose]);

  if (!item) return null;

  const handleCopySafe = async () => {
    const body = [
      `[${item.moduleLabel}] ${item.title}`,
      ...item.fields.map((f) => `${f.label}: ${f.value}`),
      item.sigmaYaml ? `\n${item.sigmaYaml}` : "",
    ]
      .filter(Boolean)
      .join("\n");
    const redacted = maskOptimisticPrompt(body);
    const ok = await copyTextSafely(redacted);
    pushToast({
      tone: ok ? "success" : "warning",
      title: ok ? "Copied redacted detail" : "Clipboard unavailable",
      message: item.title,
      source: "threat",
    });
  };

  return (
    <aside
      data-testid="threat-detail-drawer"
      data-elevation="2"
      role="dialog"
      aria-modal="false"
      aria-label={item.title}
      className="fixed top-14 right-4 bottom-[calc(var(--dock-offset-bottom,80px)+12px)] z-40 flex w-[min(440px,calc(100vw-32px))] flex-col overflow-hidden rounded-lg border border-border-hairline-strong bg-elev-drawer shadow-[var(--elev-drawer-shadow)] animate-in fade-in-0 slide-in-from-right"
    >
      <header className="flex shrink-0 items-start justify-between gap-2 border-b border-border-hairline px-4 py-3">
        <div className="min-w-0 space-y-1">
          <div className="flex flex-wrap items-center gap-1.5">
            <Badge variant="meta">{item.moduleLabel}</Badge>
            <Badge variant="warn" className="gap-1">
              <ShieldAlert className="h-3 w-3" aria-hidden="true" />
              Untrusted Data
            </Badge>
          </div>
          <h3 className="break-words text-sm font-semibold text-bright">{item.title}</h3>
          {item.subtitle ? (
            <p className="break-words text-xs text-muted-foreground">{item.subtitle}</p>
          ) : null}
        </div>
        <Button
          variant="ghost"
          size="icon"
          aria-label="Close detail drawer"
          data-testid="threat-detail-close-btn"
          onClick={onClose}
        >
          <X className="h-4 w-4" aria-hidden="true" />
        </Button>
      </header>

      <div className="min-h-0 flex-1 space-y-4 overflow-y-auto px-4 py-3 text-xs">
        <div className="rounded-md border border-warn/40 bg-warn-bg px-3 py-2 text-[11px] leading-relaxed text-warn-bright">
          {item.untrustedNotice}
        </div>

        <dl className="space-y-2.5">
          {item.fields.map((field) => (
            <div key={field.label} className="space-y-0.5 rounded-md border border-border-hairline bg-surface p-2.5">
              <dt className="text-[10px] font-semibold uppercase tracking-wider text-dim">
                {field.label}
              </dt>
              <dd className="whitespace-pre-wrap break-words font-mono text-[11px] text-foreground">
                {field.value}
              </dd>
            </div>
          ))}
        </dl>

        {item.sigmaYaml ? (
          <div className="space-y-2">
            <div className="flex items-center justify-between gap-2">
              <span className="text-[10px] font-semibold uppercase tracking-wider text-dim">
                Sigma Rule YAML
              </span>
              <Button
                size="xs"
                data-testid="threat-drawer-open-sigma-btn"
                onClick={() => {
                  if (onOpenSigmaStudio && item.sigmaYaml) {
                    onOpenSigmaStudio(item.sigmaYaml, item.title);
                    pushToast({
                      tone: "success",
                      title: "Opened rule in Sigma Studio",
                      message: item.title,
                      source: "threat",
                    });
                  } else {
                    pushToast({
                      tone: "warning",
                      title: "Sigma Studio unavailable",
                      message: "Connect the Sigma Studio navigation handler to open rules.",
                      source: "threat",
                    });
                  }
                }}
              >
                <FileCode2 className="h-3.5 w-3.5" aria-hidden="true" />
                Open in Sigma Studio
              </Button>
            </div>
            <pre className="max-h-72 overflow-auto rounded-md border border-border-hairline bg-deep p-3 font-mono text-[11px] leading-relaxed text-foreground">
              {item.sigmaYaml}
            </pre>
          </div>
        ) : null}
      </div>

      <footer className="flex shrink-0 items-center justify-between gap-2 border-t border-border-hairline px-4 py-2.5">
        <span className="truncate font-mono text-[10px] text-dim">{item.untrustedSource}</span>
        <Button variant="secondary" size="xs" onClick={handleCopySafe}>
          <Copy className="h-3.5 w-3.5" aria-hidden="true" />
          Copy Redacted
        </Button>
      </footer>
    </aside>
  );
}
