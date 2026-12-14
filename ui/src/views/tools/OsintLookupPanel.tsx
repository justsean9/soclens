import { useEffect, useMemo, useState } from "react";
import { CheckCircle2, Info, KeyRound, Radar, Search, ShieldAlert, X } from "lucide-react";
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

type VerdictFilter = "all" | "findings" | "clean" | "unavailable";

const SAMPLE_IOCS: Array<{ label: string; value: string; kind: string }> = [
  { label: "198.51.100.42", value: "198.51.100.42", kind: "IPv4 (RFC 5737)" },
  { label: "malicious.example.com", value: "malicious.example.com", kind: "Domain (RFC 2606)" },
  { label: "CVE-2024-3094", value: "CVE-2024-3094", kind: "CVE" },
];

const PASSIVE_NO_KEY_FEEDS: Array<{ name: string; scope: string }> = [
  { name: "URLhaus", scope: "Malicious URLs & payloads" },
  { name: "ThreatFox", scope: "C2 IOCs & malware families" },
  { name: "Feodo Tracker", scope: "Botnet C2 IP blocklist" },
  { name: "SSLBL", scope: "Malicious TLS certificates" },
  { name: "MalwareBazaar", scope: "Sample hashes & signatures" },
  { name: "CISA KEV", scope: "Known exploited CVEs" },
  { name: "CIRCL CVE", scope: "Vulnerability & CVSS intel" },
  { name: "RDAP / DNS", scope: "Registration, ASN & DNS" },
];

const SUPPORTED_INDICATORS: Array<{ kind: string; example: string }> = [
  { kind: "IPv4 / IPv6", example: "198.51.100.42" },
  { kind: "Domain", example: "malicious.example.com" },
  { kind: "URL", example: "https://example.invalid/drop" },
  { kind: "SHA-256 / MD5", example: "64-hex or 32-hex digest" },
  { kind: "CVE ID", example: "CVE-2024-3094" },
];

function classifyVerdict(verdict: string, status: string): "malicious" | "suspicious" | "clean" | "other" {
  const v = verdict.toLowerCase();
  const s = status.toLowerCase();
  if (v.includes("malicious")) return "malicious";
  if (v.includes("suspicious")) return "suspicious";
  if (v.includes("clean") || v.includes("benign") || v.includes("no match") || v.includes("not found")) {
    return "clean";
  }
  if (s.includes("error") || s.includes("skip") || s.includes("unconfigured") || v.includes("unavailable")) {
    return "other";
  }
  return "other";
}

function verdictAccentClass(kind: ReturnType<typeof classifyVerdict>): string {
  if (kind === "malicious") return "border-l-2 border-l-destructive";
  if (kind === "suspicious") return "border-l-2 border-l-warn";
  if (kind === "clean") return "border-l-2 border-l-ok";
  return "border-l-2 border-l-border";
}

export function OsintLookupPanel({
  initialIndicator,
  navigationRevision = 0,
  onStatus,
}: OsintLookupPanelProps) {
  const [iocInput, setIocInput] = useState(() => initialIndicator?.trim() || getEphemeralUiState().osintInput);
  const [iocBundle, setIocBundle] = useState<OsintLookupBundle | null>(() => getEphemeralUiState().osintBundle);
  const [iocBusy, setIocBusy] = useState(false);
  const [verdictFilter, setVerdictFilter] = useState<VerdictFilter>("all");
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
      setVerdictFilter("all");
      onStatus(`OSINT lookup completed for ${bundle.indicator} (${bundle.kind}).`);
    } catch (err) {
      onStatus(`OSINT lookup failed: ${String(err)}`);
    } finally {
      setIocBusy(false);
    }
  }

  const rollup = useMemo(() => {
    const feeds = iocBundle?.feeds ?? [];
    let malicious = 0;
    let suspicious = 0;
    let clean = 0;
    let other = 0;
    for (const f of feeds) {
      const cls = classifyVerdict(f.verdict, f.status);
      if (cls === "malicious") malicious += 1;
      else if (cls === "suspicious") suspicious += 1;
      else if (cls === "clean") clean += 1;
      else other += 1;
    }
    return { malicious, suspicious, clean, other, findings: malicious + suspicious };
  }, [iocBundle]);

  const filteredFeeds = useMemo(() => {
    const feeds = iocBundle?.feeds ?? [];
    if (verdictFilter === "all") return feeds;
    return feeds.filter((f) => {
      const cls = classifyVerdict(f.verdict, f.status);
      if (verdictFilter === "findings") return cls === "malicious" || cls === "suspicious";
      if (verdictFilter === "clean") return cls === "clean";
      return cls === "other";
    });
  }, [iocBundle, verdictFilter]);

  const isInputEmpty = !iocInput.trim();

  return (
    <div className="flex min-h-full flex-1 flex-col gap-4" data-testid="osint-lookup-panel">
      <Card className="sl-card shrink-0 space-y-3 border-border/60 bg-card p-4 xl:p-5">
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
          <div className="flex items-center gap-2">
            {iocBundle && (
              <Button
                type="button"
                size="xs"
                variant="outline"
                onClick={() => {
                  setIocBundle(null);
                  setVerdictFilter("all");
                }}
              >
                <X className="mr-1 h-3 w-3" aria-hidden="true" />
                Clear
              </Button>
            )}
            <Badge variant="cyan" className="text-[0.625rem]">
              Passive · Read-Only
            </Badge>
          </div>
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

          <div className="flex flex-wrap items-center justify-between gap-2 text-[0.6875rem] text-muted-foreground">
            <div className="flex flex-wrap items-center gap-1.5">
              <span>Sample IOCs:</span>
              {SAMPLE_IOCS.map((sample) => (
                <button
                  key={sample.value}
                  type="button"
                  onClick={() => setIocInput(sample.value)}
                  title={`Use sample ${sample.kind}`}
                  data-testid={`osint-sample-${sample.value}`}
                  className="rounded border border-border/70 bg-deep px-2 py-0.5 font-mono text-[0.65625rem] text-foreground transition-colors hover:border-cyan/60 hover:bg-accent/50"
                >
                  {sample.label}
                </button>
              ))}
            </div>
            {isInputEmpty && (
              <span className="flex items-center gap-1 text-[0.6875rem] text-dim" data-testid="osint-disabled-hint">
                <Info className="h-3 w-3 shrink-0" aria-hidden="true" />
                Enter a public indicator or click a sample IOC to enable lookup.
              </span>
            )}
          </div>
        </form>
      </Card>

      {iocBundle ? (
        <div className="flex min-h-0 flex-1 flex-col gap-3" data-testid="osint-results-section">
          <Card className="flex shrink-0 flex-wrap items-center justify-between gap-3 p-3 text-xs">
            <div className="flex flex-wrap items-center gap-2">
              <strong className="font-mono text-sm font-semibold text-bright">{iocBundle.indicator}</strong>
              <Badge variant="cyan">{iocBundle.kind}</Badge>
              <span className="text-muted-foreground">
                {iocBundle.feeds.length} feed response{iocBundle.feeds.length === 1 ? "" : "s"}
              </span>
              {rollup.malicious > 0 && (
                <Badge variant="destructive" className="text-[0.625rem]">
                  Malicious: {rollup.malicious}
                </Badge>
              )}
              {rollup.suspicious > 0 && (
                <Badge variant="warn" className="text-[0.625rem]">
                  Suspicious: {rollup.suspicious}
                </Badge>
              )}
              <Badge variant="ok" className="text-[0.625rem]">
                Clean: {rollup.clean}
              </Badge>
              {rollup.other > 0 && (
                <Badge variant="meta" className="text-[0.625rem]">
                  Other: {rollup.other}
                </Badge>
              )}
            </div>

            <div className="flex flex-wrap items-center gap-1.5">
              {(
                [
                  { id: "all", label: `All (${iocBundle.feeds.length})` },
                  { id: "findings", label: `Findings (${rollup.findings})` },
                  { id: "clean", label: `Clean (${rollup.clean})` },
                  { id: "unavailable", label: `Unavailable (${rollup.other})` },
                ] as const
              ).map((opt) => (
                <Button
                  key={opt.id}
                  type="button"
                  size="xs"
                  variant={verdictFilter === opt.id ? "default" : "outline"}
                  aria-pressed={verdictFilter === opt.id}
                  onClick={() => setVerdictFilter(opt.id)}
                >
                  {opt.label}
                </Button>
              ))}
            </div>
          </Card>

          {filteredFeeds.length === 0 ? (
            <Card className="flex flex-1 flex-col items-center justify-center gap-2 border-dashed p-6 text-xs text-muted-foreground">
              <span>No feed responses match the selected filter.</span>
              <Button type="button" size="xs" variant="outline" onClick={() => setVerdictFilter("all")}>
                Show All Feeds
              </Button>
            </Card>
          ) : (
            <div className="grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-3 wide:grid-cols-4">
              {filteredFeeds.map((r) => {
                const cls = classifyVerdict(r.verdict, r.status);
                return (
                  <Card
                    key={r.feed}
                    className={`flex flex-col justify-between gap-2 border-border/55 bg-card p-3.5 text-xs ${verdictAccentClass(cls)}`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <strong className="text-bright">{r.feed}</strong>
                      <Badge
                        variant={
                          cls === "malicious"
                            ? "destructive"
                            : cls === "suspicious"
                              ? "warn"
                              : cls === "clean"
                                ? "ok"
                                : "secondary"
                        }
                      >
                        {r.status} · {r.verdict}
                      </Badge>
                    </div>
                    <div className="break-words text-[0.71875rem] leading-relaxed text-muted-foreground">
                      {r.summary}
                    </div>
                  </Card>
                );
              })}
            </div>
          )}
        </div>
      ) : (
        <Card className="flex flex-1 flex-col gap-4 border-dashed border-border/70 p-4 text-xs xl:p-5" data-testid="osint-readiness-summary">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="font-semibold text-bright">Feed Readiness Summary</div>
            <div className="flex flex-wrap items-center gap-1.5">
              <Badge variant="ok" className="text-[0.625rem]">
                {PASSIVE_NO_KEY_FEEDS.length} Passive No-Key Ready
              </Badge>
              <Badge variant={configuredKeyFeeds.length > 0 ? "cyan" : "meta"} className="text-[0.625rem]">
                {configuredKeyFeeds.length} API-Key Feed{configuredKeyFeeds.length === 1 ? "" : "s"} Configured
              </Badge>
            </div>
          </div>

          <div className="grid flex-1 grid-cols-1 items-stretch gap-4 lg:grid-cols-2 wide:grid-cols-3">
            <div className="flex flex-col gap-2.5 rounded border border-border/50 bg-deep p-3.5">
              <div className="flex items-center gap-1.5 font-medium text-bright">
                <CheckCircle2 className="h-3.5 w-3.5 text-ok-bright" aria-hidden="true" />
                <span>Always-On Passive Feeds</span>
              </div>
              <p className="text-[0.6875rem] text-muted-foreground">
                Ready immediately with no API key required:
              </p>
              <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                {PASSIVE_NO_KEY_FEEDS.map((feed) => (
                  <div key={feed.name} className="rounded border border-border/40 bg-surface/60 px-2.5 py-1.5">
                    <div className="font-medium text-bright">{feed.name}</div>
                    <div className="text-[0.65625rem] text-muted-foreground">{feed.scope}</div>
                  </div>
                ))}
              </div>
            </div>

            <div className="flex flex-col gap-2.5 rounded border border-border/50 bg-deep p-3.5">
              <div className="flex items-center gap-1.5 font-medium text-bright">
                <KeyRound className="h-3.5 w-3.5 text-cyan-bright" aria-hidden="true" />
                <span>API-Key Enriched Feeds</span>
              </div>
              {configuredKeyFeeds.length > 0 ? (
                <div className="flex flex-wrap gap-1.5">
                  {configuredKeyFeeds.map((name) => (
                    <Badge key={name} variant="cyan" className="text-[0.625rem]">
                      {name}
                    </Badge>
                  ))}
                </div>
              ) : (
                <p className="text-[0.6875rem] leading-relaxed text-muted-foreground">
                  No optional OSINT API keys configured yet. Passive feeds will still run; add
                  keys in Settings → Integrations → OSINT to expand coverage.
                </p>
              )}
              {unconfiguredKeyFeeds.length > 0 && (
                <div className="space-y-1.5 pt-1">
                  <div className="text-[0.65625rem] font-medium text-dim">Not configured:</div>
                  <div className="flex flex-wrap gap-1">
                    {unconfiguredKeyFeeds.map((name) => (
                      <Badge key={name} variant="outline" className="text-[0.625rem] text-muted-foreground">
                        {name}
                      </Badge>
                    ))}
                  </div>
                </div>
              )}
            </div>

            <div className="flex flex-col gap-2.5 rounded border border-border/50 bg-deep p-3.5 lg:col-span-2 wide:col-span-1">
              <div className="flex items-center gap-1.5 font-medium text-bright">
                <ShieldAlert className="h-3.5 w-3.5 text-cyan-bright" aria-hidden="true" />
                <span>Supported Indicators &amp; Guardrails</span>
              </div>
              <div className="space-y-1.5">
                {SUPPORTED_INDICATORS.map((item) => (
                  <div
                    key={item.kind}
                    className="flex items-center justify-between gap-2 rounded border border-border/40 bg-surface/60 px-2.5 py-1.5"
                  >
                    <span className="font-medium text-bright">{item.kind}</span>
                    <span className="font-mono text-[0.65625rem] text-muted-foreground">{item.example}</span>
                  </div>
                ))}
              </div>
              <p className="mt-auto pt-1 text-[0.6875rem] leading-relaxed text-dim">
                SSRF &amp; privacy protection: RFC 1918, loopback, and link-local addresses are
                never sent to external OSINT providers.
              </p>
            </div>
          </div>
        </Card>
      )}
    </div>
  );
}
