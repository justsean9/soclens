import { useEffect, useId, useRef, useState } from "react";
import { Check, Copy, FileText, Loader2, X } from "lucide-react";
import { formatIpcError, soclensApi } from "../../ipc/client";
import { copyTextSafely } from "../../lib/clipboard";
import { ChatMarkdown } from "../chat/ChatMarkdown";
import { Badge } from "../ui/badge";
import { Button } from "../ui/button";
import type { SwarmArtifactRecord } from "../../types";

export interface SwarmArtifactDrawerProps {
  workspaceId: string;
  tenantId: string;
  artifactId: string | null;
  onClose: () => void;
}

function formatByteLen(bytes: number): string {
  if (bytes >= 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
  return `${bytes} B`;
}

export function SwarmArtifactDrawer({
  workspaceId,
  tenantId,
  artifactId,
  onClose,
}: SwarmArtifactDrawerProps) {
  const dialogRef = useRef<HTMLDialogElement | null>(null);
  const pressedOutsideRef = useRef(false);
  const titleId = useId();
  const [artifact, setArtifact] = useState<SwarmArtifactRecord | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog || !artifactId) return;
    if (!dialog.hasAttribute("open")) {
      if (typeof dialog.showModal === "function") {
        dialog.showModal();
      } else {
        dialog.setAttribute("open", "");
      }
    }
    return () => {
      if (dialog.hasAttribute("open")) {
        if (typeof dialog.close === "function") {
          dialog.close();
        } else {
          dialog.removeAttribute("open");
        }
      }
    };
  }, [artifactId]);

  useEffect(() => {
    if (!artifactId) {
      setArtifact(null);
      setError(null);
      setLoading(false);
      return;
    }
    let cancelled = false;
    setLoading(true);
    setError(null);
    setCopied(false);
    void soclensApi
      .getSwarmArtifact(workspaceId, tenantId, artifactId)
      .then((rec) => {
        if (!cancelled) setArtifact(rec);
      })
      .catch((err) => {
        if (!cancelled) setError(formatIpcError(err));
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [workspaceId, tenantId, artifactId]);

  if (!artifactId) return null;

  function isOutside(e: React.PointerEvent<HTMLDialogElement>): boolean {
    const dialog = dialogRef.current;
    if (!dialog) return false;
    const r = dialog.getBoundingClientRect();
    if (r.width === 0 && r.height === 0) return false;
    return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
  }

  return (
    <dialog
      ref={dialogRef}
      data-testid="swarm-artifact-drawer"
      aria-labelledby={titleId}
      onCancel={(e) => {
        e.preventDefault();
        onClose();
      }}
      onKeyDown={(e) => {
        if (e.key === "Escape") {
          e.preventDefault();
          onClose();
        }
      }}
      onPointerDown={(e) => {
        pressedOutsideRef.current = isOutside(e);
      }}
      onPointerUp={(e) => {
        if (pressedOutsideRef.current && isOutside(e)) onClose();
        pressedOutsideRef.current = false;
      }}
      className="sl-native-dialog m-0 ml-auto h-full max-h-full w-full max-w-2xl flex-col overflow-hidden border-l border-border-strong bg-card p-0 text-foreground shadow-2xl overscroll-contain backdrop:overflow-hidden backdrop:overscroll-contain open:flex"
    >
      <div className="flex shrink-0 items-center justify-between gap-2 border-b border-border bg-bar px-4 py-3">
        <div className="flex min-w-0 items-center gap-2">
          <FileText className="h-4 w-4 shrink-0 text-cyan-bright" aria-hidden="true" />
          <h2 id={titleId} className="truncate text-sm font-bold text-bright">
            Redacted Swarm Artifact
          </h2>
          <code className="rounded border border-border bg-deep px-1.5 py-0.5 font-mono text-[10.5px] text-cyan-bright">
            {artifactId}
          </code>
        </div>
        <div className="flex shrink-0 items-center gap-1.5">
          {artifact && (
            <Button
              type="button"
              size="xs"
              variant="outline"
              onClick={() => {
                void copyTextSafely(artifact.redacted_payload).then((ok) => {
                  if (ok) setCopied(true);
                });
              }}
              className="gap-1"
            >
              {copied ? <Check className="h-3 w-3 text-ok-bright" aria-hidden="true" /> : <Copy className="h-3 w-3" aria-hidden="true" />}
              {copied ? "Copied" : "Copy"}
            </Button>
          )}
          <Button
            type="button"
            size="icon"
            variant="ghost"
            aria-label="Close artifact drawer"
            autoFocus
            onClick={onClose}
          >
            <X className="h-4 w-4" aria-hidden="true" />
          </Button>
        </div>
      </div>

      <div className="min-h-0 flex-1 space-y-3 overflow-y-auto p-4 overscroll-contain">
        {loading && (
          <div className="flex items-center justify-center gap-2 py-12 text-xs text-muted-foreground">
            <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
            Loading redacted artifact...
          </div>
        )}
        {error && (
          <div
            role="alert"
            className="rounded-md border border-destructive/60 bg-destructive-bg/40 p-3 text-xs text-destructive-bright"
          >
            {error}
          </div>
        )}
        {!loading && !error && artifact && (
          <>
            <div className="flex flex-wrap items-center gap-1.5">
              <Badge variant="cyan" className="font-mono">
                {artifact.tool_name}
              </Badge>
              <Badge variant="secondary" className="font-mono">
                {formatByteLen(artifact.byte_len)}
              </Badge>
              {artifact.bisection_window && (
                <Badge variant="purple">{artifact.bisection_window}</Badge>
              )}
              <span className="ml-auto font-mono text-[10px] text-muted-foreground">
                {artifact.created_at}
              </span>
            </div>

            {artifact.summary.trim() && (
              <div className="rounded-md border border-border/70 bg-surface p-3 text-xs">
                <ChatMarkdown content={artifact.summary} />
              </div>
            )}

            {artifact.entities.length > 0 && (
              <div className="space-y-1">
                <div className="text-[10.5px] font-semibold uppercase tracking-wide text-muted-foreground">
                  Extracted Entities ({artifact.entities.length})
                </div>
                <div className="flex flex-wrap gap-1">
                  {artifact.entities.map((ent) => (
                    <span
                      key={ent}
                      className="rounded border border-border/60 bg-deep px-1.5 py-0.5 font-mono text-[10.5px] text-foreground"
                    >
                      {ent}
                    </span>
                  ))}
                </div>
              </div>
            )}

            <div className="space-y-1">
              <div className="text-[10.5px] font-semibold uppercase tracking-wide text-muted-foreground">
                Redacted Payload
              </div>
              <div className="rounded-md border border-border bg-deep/70 p-3">
                <ChatMarkdown content={artifact.redacted_payload} />
              </div>
            </div>
          </>
        )}
      </div>
    </dialog>
  );
}
