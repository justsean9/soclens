import { useEffect, useState } from "react";
import { CheckCircle2, Info, KeyRound, Radar, Search } from "lucide-react";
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

const SAMPLE_IOCS: Array<{ label: string; value: string; kind: string }> = [
  { label: "198.51.100.42", value: "198.51.100.42", kind: "IPv4 (RFC 5737)" },
  { label: "malicious.example.com", value: "malicious.example.com", kind: "Domain (RFC 2606)" },
  { label: "CVE-2024-3094", value: "CVE-2024-3094", kind: "CVE" },
];

const PASSIVE_NO_KEY_FEEDS = [
  "URLhaus",
  "ThreatFox",
  "Feodo Tracker",
  "SSLBL",
  "MalwareBazaar",
  "CISA KEV",
  "CIRCL CVE",
  "RDAP / DNS",
];

export function OsintLookupPanel({
  initialIndicator,
  navigationRevision = 0,
  onStatus,
}: OsintLookupPanelProps) {
  const [iocInput, setIocInput] = useState(() => initialIndicator?.trim() || getEphemeralUiState().osintInput);
  const [iocBundle, setIocBundle] = useState<OsintLookupBundle | null>(() => getEphemeralUiState().osintBundle);
  const [iocBusy, setIocBusy] = useState(false);
  const [configuredKeyFeeds, setConfiguredKeyFeeds] = useState<string[]>([]);
  const [unconfiguredKeyFeeds, setUnconfiguredKeyFeeds] = useState<string[]>([]);

  useEffect(() => {
    if (initialIndicator && initialIndicator.trim()) {
      setIocInput(initialIndicator.trim());
    }
  }, [initialIndicator, navigationRevision]);

  useEffect(() => {
    updateEphemeralUiState({ osintInput: iocInput, osintBundle: iocBundle });
  }, [iocInput, iocBundle]);

  useEffect(() => {
    let active = true;
    void soclensApi
      .getStructuredSettings()
      .then((payload) => {
        if (!active || !payload?.settings) return;
        const osintSecrets = payload.settings.filter(
          (item) => item.category === "osint" && item.secret,
        );
        const ready = osintSecrets
          .filter((item) => item.configured || Boolean(item.value))
          .map((item) => item.label);
        const missing = osintSecrets
          .filter((item) => !item.configured && !item.value)
          .map((item) => item.label);
        setConfiguredKeyFeeds(ready);
        setUnconfiguredKeyFeeds(missing);
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, []);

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

  const isInputEmpty = !iocInput.trim();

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
          className="space-y-2"
          onSubmit={(e) => {
            e.preventDefault();
            void handleLookupIoc();
          }}
        >
          <div className="flex flex-wrap gap-2">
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
            <Button
              type="submit"
              size="sm"
              disabled={iocBusy || isInputEmpty}
              title={isInputEmpty ? "Enter an indicator to enable lookup" : undefined}
            >
              {iocBusy ? "Querying..." : "Run 16-Feed Lookup"}
            </Button>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-muted-foreground">
            <div className="flex flex-wrap items-center gap-1.5">
              <span>Sample IOCs:</span>
              {SAMPLE_IOCS.map((sample) => (
                <button
                  key={sample.value}
                  type="button"
                  onClick={() => setIocInput(sample.value)}
                  title={`Use sample ${sample.kind}`}
                  data-testid={`osint-sample-${sample.value}`}
                  className="rounded border border-border/70 bg-deep px-2 py-0.5 font-mono text-[10.5px] text-foreground transition-colors hover:border-cyan/60 hover:bg-accent/50"
                >
                  {sample.label}
                </button>
              ))}
            </div>
            {isInputEmpty && (
              <span className="flex items-center gap-1 text-[11px] text-dim" data-testid="osint-disabled-hint">
                <Info className="h-3 w-3 shrink-0" aria-hidden="true" />
                Enter a public indicator or click a sample IOC to enable lookup.
              </span>
            )}
          </div>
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
        <Card className="space-y-3 border-dashed border-border/70 p-5 text-xs" data-testid="osint-readiness-summary">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="font-semibold text-bright">Feed Readiness Summary</div>
            <div className="flex flex-wrap items-center gap-1.5">
              <Badge variant="ok" className="text-[10px]">
                {PASSIVE_NO_KEY_FEEDS.length} Passive No-Key Ready
              </Badge>
              <Badge variant={configuredKeyFeeds.length > 0 ? "cyan" : "meta"} className="text-[10px]">
                {configuredKeyFeeds.length} API-Key Feed{configuredKeyFeeds.length === 1 ? "" : "s"} Configured
              </Badge>
            </div>
          </div>

          <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
            <div className="space-y-1.5 rounded border border-border/50 bg-deep p-3">
              <div className="flex items-center gap-1.5 font-medium text-bright">
                <CheckCircle2 className="h-3.5 w-3.5 text-ok-bright" aria-hidden="true" />
                <span>Always-On Passive Feeds</span>
              </div>
              <p className="text-[11px] text-muted-foreground">
                Ready immediately with no API key required:
              </p>
              <div className="flex flex-wrap gap-1 pt-0.5">
                {PASSIVE_NO_KEY_FEEDS.map((feed) => (
                  <Badge key={feed} variant="outline" className="text-[10px]">
                    {feed}
                  </Badge>
                ))}
              </div>
            </div>

            <div className="space-y-1.5 rounded border border-border/50 bg-deep p-3">
              <div className="flex items-center gap-1.5 font-medium text-bright">
                <KeyRound className="h-3.5 w-3.5 text-cyan-bright" aria-hidden="true" />
                <span>API-Key Enriched Feeds</span>
              </div>
              {configuredKeyFeeds.length > 0 ? (
                <div className="flex flex-wrap gap-1 pt-0.5">
                  {configuredKeyFeeds.map((name) => (
                    <Badge key={name} variant="cyan" className="text-[10px]">
                      {name}
                    </Badge>
                  ))}
                </div>
              ) : (
                <p className="text-[11px] text-muted-foreground">
                  No optional OSINT API keys configured yet. Passive feeds will still run; add
                  keys in Settings → Integrations → OSINT to expand coverage.
                </p>
              )}
              {unconfiguredKeyFeeds.length > 0 && (
                <p className="text-[10.5px] text-dim">
                  Not configured: {unconfiguredKeyFeeds.slice(0, 4).join(", ")}
                  {unconfiguredKeyFeeds.length > 4
                    ? ` (+${unconfiguredKeyFeeds.length - 4} more)`
                    : ""}
                </p>
              )}
            </div>
          </div>
        </Card>
      )}
    </div>
  );
}
