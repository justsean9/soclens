import { useEffect, useState } from "react";
import { Radar, Search } from "lucide-react";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Card } from "../../components/ui/card";
import { Input } from "../../components/ui/input";
import { soclensApi } from "../../ipc/client";
import { getEphemeralUiState, updateEphemeralUiState } from "../../lib/workspaceUiState";
import type { OsintLookupBundle } from "../../types";

interface OsintLookupPanelProps {
  initialIndicator?: string;
  navigationRevision?: number;
  onStatus: (msg: string) => void;
}

export function OsintLookupPanel({
  initialIndicator,
  navigationRevision = 0,
  onStatus,
}: OsintLookupPanelProps) {
  const [iocInput, setIocInput] = useState(() => initialIndicator?.trim() || getEphemeralUiState().osintInput);
  const [iocBundle, setIocBundle] = useState<OsintLookupBundle | null>(() => getEphemeralUiState().osintBundle);
  const [iocBusy, setIocBusy] = useState(false);

  useEffect(() => {
    if (initialIndicator && initialIndicator.trim()) {
      setIocInput(initialIndicator.trim());
    }
  }, [initialIndicator, navigationRevision]);

  useEffect(() => {
    updateEphemeralUiState({ osintInput: iocInput, osintBundle: iocBundle });
  }, [iocInput, iocBundle]);

  async function handleLookupIoc() {
    const clean = iocInput.trim();
    if (!clean) return;
    setIocBusy(true);
    try {
      const bundle = await soclensApi.lookupIocIntel(clean);
      setIocBundle(bundle);
      onStatus(`OSINT lookup completed for ${bundle.indicator} (${bundle.kind}).`);
    } catch (err) {
      onStatus(`OSINT lookup failed: ${String(err)}`);
    } finally {
      setIocBusy(false);
    }
  }

  return (
    <div className="space-y-4" data-testid="osint-lookup-panel">
      <Card className="sl-card space-y-3 border-border/60 bg-card p-5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="flex items-center gap-2 text-sm font-semibold text-bright">
              <Radar className="h-4 w-4 text-cyan-bright" aria-hidden="true" />
              IOC &amp; 16-Feed Passive OSINT Lookup
            </h3>
            <p className="text-xs text-muted-foreground">
              Query up to 16 passive threat intelligence feeds for public IPs, domains, URLs, file
              hashes, or CVEs. Private RFC 1918 and loopback addresses are blocked automatically.
            </p>
          </div>
          <Badge variant="cyan" className="text-[0.625rem]">
            Passive · Read-Only
          </Badge>
        </div>

        <form
          className="flex flex-wrap gap-2"
          onSubmit={(e) => {
            e.preventDefault();
            void handleLookupIoc();
          }}
        >
          <div className="relative min-w-[260px] flex-1">
            <Search
              className="pointer-events-none absolute left-2.5 top-2.5 h-3.5 w-3.5 text-dim"
              aria-hidden="true"
            />
            <Input
              aria-label="IOC indicator"
              className="pl-8 font-mono text-xs"
              placeholder="Enter public IP, domain, URL, SHA256/MD5 hash, or CVE..."
              value={iocInput}
              onChange={(e) => setIocInput(e.target.value)}
            />
          </div>
          <Button type="submit" size="sm" disabled={iocBusy || !iocInput.trim()}>
            {iocBusy ? "Querying..." : "Run 16-Feed Lookup"}
          </Button>
        </form>
      </Card>

      {iocBundle ? (
        <div className="space-y-2.5">
          <div className="flex items-center gap-2 text-xs">
            <strong className="font-mono text-bright">{iocBundle.indicator}</strong>
            <Badge variant="cyan">{iocBundle.kind}</Badge>
            <span className="text-muted-foreground">
              {iocBundle.feeds.length} feed response{iocBundle.feeds.length === 1 ? "" : "s"}
            </span>
          </div>
          <div className="grid grid-cols-1 gap-2 md:grid-cols-2">
            {iocBundle.feeds.map((r) => (
              <Card key={r.feed} className="space-y-1 border-border/55 bg-card p-3 text-xs">
                <div className="flex items-center justify-between gap-2">
                  <strong className="text-bright">{r.feed}</strong>
                  <Badge
                    variant={
                      r.verdict.toLowerCase().includes("malicious")
                        ? "destructive"
                        : r.verdict.toLowerCase().includes("suspicious")
                          ? "warn"
                          : "secondary"
                    }
                  >
                    {r.status} · {r.verdict}
                  </Badge>
                </div>
                <div className="text-[0.71875rem] text-muted-foreground">{r.summary}</div>
              </Card>
            ))}
          </div>
        </div>
      ) : (
        <Card className="border-dashed border-border/70 p-6 text-center text-xs text-muted-foreground">
          Enter an indicator above to run passive enrichment across configured OSINT feeds.
        </Card>
      )}
    </div>
  );
}
