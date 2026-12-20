import { useState } from "react";
import { AlertTriangle, Binary, Copy, Minus, Radar, ShieldBan, X } from "lucide-react";
import { Badge } from "../../ui/badge";
import { Button } from "../../ui/button";
import { Textarea } from "../../ui/textarea";
import { copyTextSafely } from "../../../lib/clipboard";
import { maskOptimisticPrompt } from "../../../lib/promptRedaction";
import type { ExtractedIoc, OfflineDecodeMode } from "../../../views/threat/threatTypes";
import { pushToast } from "../toastStore";
import { decodeOffline, isPrivateOrReservedTarget } from "./offlineDecoders";
import {
  recordToolHistoryEntry,
  updateToolPill,
  type ToolDockPill,
} from "./toolDockStore";

export interface ToolHoverWindowProps {
  pill: ToolDockPill;
  onMinimize: () => void;
  onClose: () => void;
  onOsintLookup?: (indicator: string) => Promise<string | void> | string | void;
}

const DECODE_MODES: Array<{ id: OfflineDecodeMode; label: string }> = [
  { id: "base64", label: "Base64" },
  { id: "powershell_utf16le", label: "PowerShell UTF-16LE" },
  { id: "url", label: "URL" },
  { id: "hex", label: "Hex" },
  { id: "jwt", label: "JWT (Unverified)" },
];

/**
 * Floating Elevation 2 hover window for offline decoding, IOC inspection, and
 * fail-closed external OSINT lookup from any SOCLens view.
 */
export function ToolHoverWindow({
  pill,
  onMinimize,
  onClose,
  onOsintLookup,
}: ToolHoverWindowProps) {
  const [iocs, setIocs] = useState<ExtractedIoc[]>([]);
  const [decodeWarning, setDecodeWarning] = useState<string | null>(null);
  const [decodeError, setDecodeError] = useState<string | null>(null);
  const [lookingUp, setLookingUp] = useState(false);

  const handleDecode = () => {
    setDecodeError(null);
    setDecodeWarning(null);
    const res = decodeOffline(pill.decodeMode, pill.input);
    if (!res.ok) {
      setIocs([]);
      setDecodeError(res.error);
      updateToolPill(pill.id, { lastOutput: undefined, blockedReason: undefined });
      recordToolHistoryEntry("decoder", pill.title, `Decode rejected: ${res.error}`);
      pushToast({
        tone: "warning",
        title: "Offline decode rejected",
        message: res.error,
        source: "tool-dock",
      });
      return;
    }

    setIocs(res.iocs);
    setDecodeWarning(res.warning ?? null);
    const redactedPreview = maskOptimisticPrompt(res.output);
    updateToolPill(pill.id, { lastOutput: redactedPreview, blockedReason: undefined });
    recordToolHistoryEntry(
      "decoder",
      `${pill.title} (${res.mode})`,
      redactedPreview.slice(0, 120),
    );
    pushToast({
      tone: res.unverified ? "warning" : "success",
      title: `Decoded ${res.mode} (${res.byteLength} B)`,
      message: res.iocs.length > 0 ? `${res.iocs.length} IOCs extracted offline` : redactedPreview.slice(0, 80),
      source: "tool-dock",
    });
  };

  const handleOsintLookup = async () => {
    const target = pill.input.trim();
    if (!target) {
      updateToolPill(pill.id, { blockedReason: "Enter an external indicator before lookup." });
      return;
    }

    // Fail-closed guard: NEVER forward RFC 1918, loopback, link-local, or reserved hosts externally.
    if (isPrivateOrReservedTarget(target)) {
      const reason =
        "Blocked: private, loopback, link-local, or reserved targets cannot be sent to external OSINT feeds.";
      updateToolPill(pill.id, { blockedReason: reason, osintResult: undefined });
      recordToolHistoryEntry("osint", pill.title, reason);
      pushToast({
        tone: "warning",
        title: "OSINT lookup blocked",
        message: reason,
        source: "tool-dock",
      });
      return;
    }

    updateToolPill(pill.id, { blockedReason: undefined });
    if (!onOsintLookup) {
      const msg = "External OSINT handler is not wired in this preview context.";
      updateToolPill(pill.id, { osintResult: msg });
      return;
    }

    setLookingUp(true);
    try {
      const raw = await onOsintLookup(target);
      const safe = maskOptimisticPrompt(typeof raw === "string" ? raw : "Lookup completed.");
      updateToolPill(pill.id, { osintResult: safe });
      recordToolHistoryEntry("osint", pill.title, safe.slice(0, 120));
    } catch (err) {
      const safe = maskOptimisticPrompt(err instanceof Error ? err.message : String(err));
      updateToolPill(pill.id, { blockedReason: safe });
      pushToast({
        tone: "error",
        title: "OSINT lookup failed",
        message: safe,
        source: "tool-dock",
      });
    } finally {
      setLookingUp(false);
    }
  };

  const handleCopyOutput = async () => {
    if (!pill.lastOutput) return;
    const safe = maskOptimisticPrompt(pill.lastOutput);
    const ok = await copyTextSafely(safe);
    pushToast({
      tone: ok ? "success" : "warning",
      title: ok ? "Copied redacted output" : "Clipboard unavailable",
      source: "tool-dock",
    });
  };

  return (
    <section
      data-testid="tool-hover-window"
      data-elevation="2"
      aria-label={pill.title}
      className="sl-hover-drawer flex w-[min(440px,calc(100vw-32px))] flex-col overflow-hidden rounded-2xl"
    >
      <header className="flex items-center justify-between gap-2 border-b border-border-hairline px-3.5 py-2.5">
        <div className="flex min-w-0 items-center gap-2">
          <span
            className={pill.kind === "decoder" ? "h-2 w-2 shrink-0 rounded-full bg-warn" : "h-2 w-2 shrink-0 rounded-full bg-cyan-bright"}
            aria-hidden="true"
          />
          <Binary className="h-3.5 w-3.5 shrink-0 text-accent-secondary" aria-hidden="true" />
          <span className="truncate text-xs font-semibold text-bright">{pill.title}</span>
          <Badge variant="ok" className="text-[10px]">
            Offline Local
          </Badge>
        </div>
        <div className="flex shrink-0 items-center gap-1">
          <Button
            variant="ghost"
            size="icon"
            aria-label="Minimize tool window"
            data-testid="tool-window-minimize-btn"
            onClick={onMinimize}
          >
            <Minus className="h-3.5 w-3.5" aria-hidden="true" />
          </Button>
          <Button
            variant="ghost"
            size="icon"
            aria-label="Close tool window"
            data-testid="tool-window-close-btn"
            onClick={onClose}
          >
            <X className="h-3.5 w-3.5" aria-hidden="true" />
          </Button>
        </div>
      </header>

      <div className="max-h-[55vh] space-y-2.5 overflow-y-auto p-3 text-xs">
        <div className="flex flex-wrap items-center gap-1">
          {DECODE_MODES.map((m) => (
            <button
              key={m.id}
              type="button"
              data-testid={`tool-decode-mode-${m.id}`}
              onClick={() => updateToolPill(pill.id, { decodeMode: m.id })}
              className={
                pill.decodeMode === m.id
                  ? "rounded border border-border-strong bg-accent-active px-2 py-0.5 text-[10px] font-semibold text-bright"
                  : "rounded border border-border-hairline bg-surface px-2 py-0.5 text-[10px] text-muted-foreground hover:bg-hover hover:text-bright"
              }
            >
              {m.label}
            </button>
          ))}
        </div>

        <Textarea
          data-testid="tool-window-input"
          aria-label="Tool input"
          value={pill.input}
          onChange={(e) =>
            updateToolPill(pill.id, { input: e.target.value, blockedReason: undefined })
          }
          placeholder="Paste Base64, PowerShell UTF-16LE, URL-encoded text, Hex, JWT, or external IOC..."
          className="min-h-[84px] font-mono text-[11px]"
        />

        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-1.5">
            <Button size="xs" data-testid="tool-window-decode-btn" onClick={handleDecode}>
              <Binary className="h-3 w-3" aria-hidden="true" />
              Decode Offline
            </Button>
            <Button
              variant="outline"
              size="xs"
              data-testid="tool-window-osint-btn"
              disabled={lookingUp}
              onClick={() => void handleOsintLookup()}
            >
              <Radar className="h-3 w-3" aria-hidden="true" />
              {lookingUp ? "Looking up..." : "OSINT Lookup"}
            </Button>
          </div>
          {pill.lastOutput ? (
            <Button variant="ghost" size="xs" onClick={() => void handleCopyOutput()}>
              <Copy className="h-3 w-3" aria-hidden="true" />
              Copy Redacted
            </Button>
          ) : null}
        </div>

        {pill.blockedReason ? (
          <div
            data-testid="tool-window-blocked-banner"
            role="alert"
            className="flex items-start gap-2 rounded-md border border-destructive bg-destructive-bg px-2.5 py-2 text-[11px] text-destructive-bright"
          >
            <ShieldBan className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden="true" />
            <span>{pill.blockedReason}</span>
          </div>
        ) : null}

        {decodeError ? (
          <div
            role="alert"
            className="flex items-start gap-2 rounded-md border border-warn/50 bg-warn-bg px-2.5 py-2 text-[11px] text-warn-bright"
          >
            <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden="true" />
            <span>{decodeError}</span>
          </div>
        ) : null}

        {decodeWarning ? (
          <div className="rounded-md border border-warn/50 bg-warn-bg px-2.5 py-1.5 text-[11px] text-warn-bright">
            {decodeWarning}
          </div>
        ) : null}

        {pill.lastOutput !== undefined ? (
          <pre
            data-testid="tool-window-output"
            className="max-h-40 overflow-auto whitespace-pre-wrap break-all rounded-md border border-border-hairline bg-deep p-2.5 font-mono text-[11px] text-foreground"
          >
            {pill.lastOutput}
          </pre>
        ) : null}

        {iocs.length > 0 ? (
          <div className="flex flex-wrap gap-1">
            {iocs.slice(0, 12).map((ioc) => (
              <button
                key={`${ioc.kind}:${ioc.value}`}
                type="button"
                onClick={() => updateToolPill(pill.id, { input: ioc.value })}
                className="inline-flex items-center gap-1 rounded border border-border-hairline bg-surface px-1.5 py-0.5 font-mono text-[10px] text-foreground hover:bg-hover"
              >
                <span className="text-dim">{ioc.kind}</span>
                <span>{ioc.value}</span>
                {ioc.isPrivateOrReserved ? (
                  <span className="text-destructive-bright">(private)</span>
                ) : null}
              </button>
            ))}
          </div>
        ) : null}

        {pill.osintResult ? (
          <pre
            data-testid="tool-window-osint-result"
            className="max-h-32 overflow-auto whitespace-pre-wrap break-words rounded-md border border-border-hairline bg-surface p-2 font-mono text-[11px] text-foreground"
          >
            {pill.osintResult}
          </pre>
        ) : null}
      </div>
    </section>
  );
}
