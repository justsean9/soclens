import { Layers, Radar, Search, ShieldAlert, X } from "lucide-react";
import { Badge } from "../../../components/ui/badge";
import { Button } from "../../../components/ui/button";
import { Input } from "../../../components/ui/input";
import type { OsintLookupBundle } from "../../../types";
import { detectIndicatorKind } from "./osintTypes";

interface OsintCommandBarProps {
  iocInput: string;
  onChangeInput: (val: string) => void;
  onSubmit: (indicatorOverride?: string) => void;
  onOpenBulk: () => void;
  busy: boolean;
  activeFeedCount: number;
  recentHistory: OsintLookupBundle[];
  onSelectHistory: (bundle: OsintLookupBundle) => void;
}

const QUICK_SAMPLE_IOCS: Array<{ label: string; value: string; kind: string }> = [
  { label: "1.1.1.1", value: "1.1.1.1", kind: "IPv4" },
  { label: "example.com", value: "example.com", kind: "Domain" },
  { label: "CVE-2024-3094", value: "CVE-2024-3094", kind: "CVE" },
];

export function OsintCommandBar({
  iocInput,
  onChangeInput,
  onSubmit,
  onOpenBulk,
  busy,
  activeFeedCount,
  recentHistory,
  onSelectHistory,
}: OsintCommandBarProps) {
  const detected = detectIndicatorKind(iocInput);
  const isInputEmpty = !iocInput.trim();

  return (
    <div className="shrink-0 rounded-md border border-border/60 bg-card px-3 py-2.5">
      <form
        className="flex flex-wrap items-center gap-2"
        onSubmit={(e) => {
          e.preventDefault();
          onSubmit();
        }}
      >
        <div className="flex items-center gap-1.5 text-xs font-semibold text-bright">
          <Radar className="h-4 w-4 text-cyan-bright" aria-hidden="true" />
          <span className="hidden sm:inline">OSINT Workbench</span>
        </div>

        <div className="relative min-w-[260px] flex-1">
          <Search
            className="pointer-events-none absolute left-2.5 top-2.5 h-3.5 w-3.5 text-dim"
            aria-hidden="true"
          />
          <Input
            aria-label="IOC indicator"
            className="h-8 pl-8 pr-28 font-mono text-xs"
            placeholder="Paste public IP, domain, URL, SHA-256/MD5 hash, or CVE..."
            value={iocInput}
            onChange={(e) => onChangeInput(e.target.value)}
          />
          <div className="absolute right-1.5 top-1 flex items-center gap-1">
            {!isInputEmpty && detected.isBlockedPrivate && (
              <Badge variant="warn" className="text-[0.625rem]" data-testid="osint-private-warning">
                <ShieldAlert className="mr-1 h-2.5 w-2.5" aria-hidden="true" />
                Private Blocked
              </Badge>
            )}
            {!isInputEmpty && !detected.isBlockedPrivate && detected.kind !== "unknown" && (
              <Badge variant="cyan" className="text-[0.625rem] uppercase">
                {detected.kind}
              </Badge>
            )}
            {!isInputEmpty && (
              <button
                type="button"
                aria-label="Clear indicator input"
                onClick={() => onChangeInput("")}
                className="rounded p-1 text-dim hover:bg-accent hover:text-bright"
              >
                <X className="h-3 w-3" aria-hidden="true" />
              </button>
            )}
          </div>
        </div>

        <Button
          type="submit"
          size="sm"
          disabled={busy || isInputEmpty}
          title={detected.blockReason ?? (isInputEmpty ? "Enter an indicator to enable lookup" : undefined)}
        >
          {busy
            ? "Querying..."
            : activeFeedCount > 0
              ? `Enrich (${activeFeedCount} active)`
              : "Enrich"}
        </Button>

        <Button type="button" size="sm" variant="outline" onClick={onOpenBulk}>
          <Layers className="mr-1.5 h-3.5 w-3.5" aria-hidden="true" />
          Bulk Lookup
        </Button>
      </form>

      <div className="mt-2 flex flex-wrap items-center justify-between gap-2 text-[0.6875rem] text-muted-foreground">
        <div className="flex flex-wrap items-center gap-1.5">
          <span className="text-dim">Try:</span>
          {QUICK_SAMPLE_IOCS.map((sample) => (
            <button
              key={sample.value}
              type="button"
              onClick={() => {
                onChangeInput(sample.value);
                onSubmit(sample.value);
              }}
              title={`Enrich sample ${sample.kind}`}
              data-testid={`osint-sample-${sample.value}`}
              className="rounded border border-border/70 bg-deep px-2 py-0.5 font-mono text-[0.65625rem] text-foreground transition-colors hover:border-cyan/60 hover:bg-accent/50"
            >
              {sample.label}
            </button>
          ))}

          {recentHistory.length > 0 && (
            <>
              <span className="ml-2 text-dim">Recent:</span>
              {recentHistory.slice(0, 4).map((item) => (
                <button
                  key={`${item.indicator}-${item.queried_at ?? ""}`}
                  type="button"
                  onClick={() => onSelectHistory(item)}
                  className="max-w-[160px] truncate rounded border border-border/50 bg-surface/60 px-2 py-0.5 font-mono text-[0.65625rem] text-muted-foreground transition-colors hover:border-cyan/50 hover:text-bright"
                >
                  {item.indicator}
                </button>
              ))}
            </>
          )}
        </div>

        <span className="text-[0.65625rem] text-dim">
          Passive read-only · RFC 1918 &amp; local hosts blocked
        </span>
      </div>
    </div>
  );
}
