import { useEffect, useState } from "react";
import { Check, Copy, Download, FileCode2, FileText, X } from "lucide-react";
import { ChatMarkdown } from "../../components/chat/ChatMarkdown";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "../../components/ui/tabs";
import { useSafeTimeout } from "../../hooks/useSafeTimeout";
import { copyTextSafely } from "../../lib/clipboard";
import type { SigmaEmbedCard } from "../../types";
import { downloadMarkdown } from "./freeChatUtils";

export type HuntArtifact =
  | {
      kind: "sigma";
      card: SigmaEmbedCard;
      title?: string;
    }
  | {
      kind: "markdown";
      title: string;
      content: string;
      author?: string;
      createdAt?: string;
    };

export interface HuntArtifactDrawerProps {
  artifact: HuntArtifact | null;
  onClose: () => void;
}

export function HuntArtifactDrawer({ artifact, onClose }: HuntArtifactDrawerProps) {
  const [sigmaTab, setSigmaTab] = useState<"spl" | "cim" | "stanza" | "s1ql">("spl");
  const [copied, setCopied] = useState(false);
  const scheduleTimeout = useSafeTimeout();

  useEffect(() => {
    setSigmaTab("spl");
    setCopied(false);
  }, [artifact]);

  useEffect(() => {
    if (!artifact) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        onClose();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [artifact, onClose]);

  if (!artifact) return null;

  const title =
    artifact.kind === "sigma"
      ? artifact.title || artifact.card.title
      : artifact.title || "Evidence Brief";

  const activeText =
    artifact.kind === "sigma"
      ? {
          spl: artifact.card.spl,
          cim: artifact.card.cim_tstats,
          stanza: artifact.card.savedsearch,
          s1ql: artifact.card.s1ql,
        }[sigmaTab]
      : artifact.content;

  function handleCopy() {
    void copyTextSafely(activeText).then((ok) => {
      if (ok) {
        setCopied(true);
        scheduleTimeout(() => setCopied(false), 1200);
      }
    });
  }

  function handleExport() {
    const safeSlug = title.replace(/[^a-z0-9-_]+/gi, "-").toLowerCase() || "artifact";
    if (artifact && artifact.kind === "sigma") {
      const md = [
        `# Sigma Conversion: ${artifact.card.title} (${artifact.card.pipeline})`,
        "",
        "## SPL",
        "```spl",
        artifact.card.spl,
        "```",
        "",
        "## CIM tstats",
        "```spl",
        artifact.card.cim_tstats,
        "```",
        "",
        "## savedsearches.conf",
        "```ini",
        artifact.card.savedsearch,
        "```",
        "",
        "## S1QL",
        "```text",
        artifact.card.s1ql,
        "```",
        "",
      ].join("\n");
      downloadMarkdown(`${safeSlug}-sigma.md`, md);
      return;
    }
    downloadMarkdown(`${safeSlug}.md`, `# ${title}\n\n${activeText}\n`);
  }

  return (
    <aside
      role="complementary"
      aria-label="Investigation Artifact Drawer"
      data-testid="hunt-artifact-drawer"
      className="flex h-full min-h-0 w-full max-w-[460px] shrink-0 flex-col border-l border-border bg-bar/95 sm:w-[400px] lg:w-[440px]"
    >
      <div className="flex shrink-0 items-center justify-between gap-2 border-b border-border px-3 py-2.5">
        <div className="flex min-w-0 items-center gap-2">
          {artifact.kind === "sigma" ? (
            <FileCode2 className="h-4 w-4 shrink-0 text-cyan-bright" aria-hidden="true" />
          ) : (
            <FileText className="h-4 w-4 shrink-0 text-accent-bright" aria-hidden="true" />
          )}
          <div className="min-w-0">
            <h3 className="truncate text-xs font-semibold text-bright" title={title}>
              {title}
            </h3>
            <div className="flex items-center gap-1.5 text-[0.625rem] text-muted-foreground">
              <Badge
                variant={artifact.kind === "sigma" ? "cyan" : "secondary"}
                className="px-1 py-0 text-[0.5625rem]"
              >
                {artifact.kind === "sigma" ? artifact.card.pipeline : "Evidence Brief"}
              </Badge>
              {artifact.kind === "markdown" && artifact.author && (
                <span className="truncate">{artifact.author}</span>
              )}
            </div>
          </div>
        </div>

        <div className="flex shrink-0 items-center gap-1">
          <Button
            type="button"
            size="xs"
            variant="outline"
            aria-label="Copy artifact"
            onClick={handleCopy}
            className="h-7 gap-1 px-2 text-[0.65625rem]"
          >
            {copied ? (
              <Check className="h-3 w-3 text-ok-bright" aria-hidden="true" />
            ) : (
              <Copy className="h-3 w-3" aria-hidden="true" />
            )}
            <span>{copied ? "Copied" : "Copy"}</span>
          </Button>
          <Button
            type="button"
            size="xs"
            variant="outline"
            aria-label="Export artifact"
            onClick={handleExport}
            className="h-7 gap-1 px-2 text-[0.65625rem]"
          >
            <Download className="h-3 w-3" aria-hidden="true" />
            <span>Export</span>
          </Button>
          <Button
            type="button"
            size="icon"
            variant="ghost"
            aria-label="Close artifact drawer"
            onClick={onClose}
            className="h-7 w-7"
          >
            <X className="h-3.5 w-3.5" aria-hidden="true" />
          </Button>
        </div>
      </div>

      <div className="min-h-0 flex-1 overflow-y-auto p-3.5">
        {artifact.kind === "sigma" ? (
          <Tabs
            value={sigmaTab}
            onValueChange={(v) => setSigmaTab(v as typeof sigmaTab)}
            className="flex flex-col gap-2"
          >
            <TabsList className="h-8 w-full justify-start p-0.5">
              {(["spl", "cim", "stanza", "s1ql"] as const).map((k) => (
                <TabsTrigger
                  key={k}
                  value={k}
                  className="px-2.5 py-1 text-[0.6875rem] uppercase"
                >
                  {k === "stanza" ? "STANZA" : k}
                </TabsTrigger>
              ))}
            </TabsList>
            {(
              [
                { key: "spl", value: artifact.card.spl },
                { key: "cim", value: artifact.card.cim_tstats },
                { key: "stanza", value: artifact.card.savedsearch },
                { key: "s1ql", value: artifact.card.s1ql },
              ] as const
            ).map((item) => (
              <TabsContent key={item.key} value={item.key} className="mt-1">
                <pre className="overflow-x-auto whitespace-pre-wrap break-words rounded-lg border border-border bg-deep p-3 font-mono text-[0.6875rem] leading-relaxed text-foreground">
                  {item.value}
                </pre>
              </TabsContent>
            ))}
          </Tabs>
        ) : (
          <div className="min-w-0 break-words">
            <ChatMarkdown content={artifact.content} />
          </div>
        )}
      </div>
    </aside>
  );
}
